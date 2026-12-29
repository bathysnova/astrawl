//! An in-process gNMI target producing predictable data.

// Each test crate includes this module and uses only part of it.
#![allow(dead_code)]

pub mod client;
pub mod directory;
pub mod node;
pub mod proxy;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use astrawl::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
use astrawl::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, GetRequest, GetResponse, Notification,
    SetRequest, SetResponse, SubscribeRequest, SubscribeResponse, SubscriptionList,
    SubscriptionMode, TypedValue, Update, subscribe_request, subscribe_response, subscription_list,
    typed_value,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

/// Waits for something which must happen soon, failing instead of hanging.
#[track_caller]
pub fn soon<F: Future>(expected: F) -> impl Future<Output = F::Output> {
    let caller = std::panic::Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(10), expected)
            .await
            .unwrap_or_else(|_| panic!("too slow: {caller}"))
    }
}

/// Waits until `check` holds, for at most this many seconds.
#[track_caller]
pub fn eventually(seconds: u64, check: impl AsyncFn() -> bool) -> impl Future<Output = ()> {
    let caller = std::panic::Location::caller();
    async move {
        let holds = async {
            while !check().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let holds = tokio::time::timeout(Duration::from_secs(seconds), holds);
        holds.await.unwrap_or_else(|_| panic!("never: {caller}"));
    }
}

/// The only account accepted by a secure target.
pub const USERNAME: &str = "admin";
pub const PASSWORD: &str = "test-password";

/// Used when a subscription does not set a sample interval.
const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// A running fake target, listening on a random local port until dropped.
///
/// Every sample carries one update per subscribed path, whose value is the
/// sample number, starting at 0.
pub struct FakeTarget {
    addr: SocketAddr,
    service: Service,
    server: JoinHandle<()>,
    ca_certificate: Option<String>,
    /// Certificate and key signed by the authority of a secure target.
    client_identity: Option<(String, String)>,
}

impl FakeTarget {
    /// Starts a target serving plaintext gRPC to anyone.
    ///
    /// Panics if no local port can be bound, which only makes sense in tests.
    pub async fn start() -> Self {
        Self::serve(Server::builder(), false, None, None).await
    }

    /// Starts a target behind TLS, with a certificate for `127.0.0.1` signed by
    /// a new authority, which only accepts [`USERNAME`] and [`PASSWORD`].
    pub async fn start_secure() -> Self {
        Self::start_tls(false).await
    }

    /// Same as [`Self::start_secure`], also requiring a client certificate.
    pub async fn start_mutual_tls() -> Self {
        Self::start_tls(true).await
    }

    async fn start_tls(require_client_certificate: bool) -> Self {
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().expect("CA key"))
            .expect("CA certificate");
        let issue = |name: &str| {
            let key = KeyPair::generate().expect("key");
            let certificate = CertificateParams::new(vec![name.to_owned()])
                .expect("certificate names")
                .signed_by(&key, &ca)
                .expect("certificate");
            (certificate.pem(), key.serialize_pem())
        };

        let (certificate, key) = issue("127.0.0.1");
        let mut tls = ServerTlsConfig::new().identity(Identity::from_pem(certificate, key));
        if require_client_certificate {
            tls = tls.client_ca_root(Certificate::from_pem(ca.pem()));
        }
        let server = Server::builder()
            .tls_config(tls)
            .expect("TLS configuration");
        Self::serve(server, true, Some(ca.pem()), Some(issue("client"))).await
    }

    async fn serve(
        mut server: Server,
        require_credentials: bool,
        ca_certificate: Option<String>,
        client_identity: Option<(String, String)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake target");
        let addr = listener.local_addr().expect("fake target address");
        let service = Service {
            require_credentials,
            session_limit: Arc::new(AtomicUsize::new(usize::MAX)),
            ..Default::default()
        };
        let served = GNmiServer::new(service.clone());
        let server = tokio::spawn(async move {
            server
                .add_service(served)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("serve fake target");
        });
        Self {
            addr,
            service,
            server,
            ca_certificate,
            client_identity,
        }
    }

    /// The PEM authority to trust, for a secure target.
    pub fn ca_certificate(&self) -> Option<String> {
        self.ca_certificate.clone()
    }

    /// A PEM certificate and key accepted by a secure target.
    pub fn client_identity(&self) -> Option<(String, String)> {
        self.client_identity.clone()
    }

    /// The `host:port` a client connects to.
    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    /// The subscription lists received so far.
    pub fn requests(&self) -> Vec<SubscriptionList> {
        self.service.requests.lock().unwrap().clone()
    }

    /// How many calls were refused for their credentials.
    pub fn refused_logins(&self) -> usize {
        self.service.refused.load(Ordering::SeqCst)
    }

    /// Refuses [`PASSWORD`] from now on, as after changing it on the device.
    pub fn revoke_password(&self) {
        self.service.revoked.store(true, Ordering::SeqCst);
    }

    /// Calls open now.
    pub fn sessions(&self) -> usize {
        self.service.sessions.load(Ordering::SeqCst)
    }

    /// From now on, a new call ends those already open, as some devices do.
    pub fn keep_newest_session_only(&self) {
        self.service.newest_only.store(true, Ordering::SeqCst);
    }

    /// Refuses further calls once this many are open, as devices do.
    pub fn limit_sessions(&self, limit: usize) {
        self.service.session_limit.store(limit, Ordering::SeqCst);
    }

    /// Makes every `ON_CHANGE` subscription send its next sample.
    pub fn change(&self) {
        self.service.changes.send_replace(());
    }

    /// Stops sending samples, while keeping connections and streams open.
    pub fn set_muted(&self, muted: bool) {
        self.service.muted.send_replace(muted);
    }

    /// Ends every open subscription with an `UNAVAILABLE` status. The target
    /// keeps accepting new ones.
    pub fn disconnect(&self) {
        self.service.cut.send_replace(());
    }
}

impl Drop for FakeTarget {
    fn drop(&mut self) {
        self.disconnect();
        self.server.abort();
    }
}

/// The state of a target, shared with the calls being served.
#[derive(Clone, Default)]
struct Service {
    cut: watch::Sender<()>,
    muted: watch::Sender<bool>,
    changes: watch::Sender<()>,
    requests: Arc<Mutex<Vec<SubscriptionList>>>,
    refused: Arc<AtomicUsize>,
    revoked: Arc<AtomicBool>,
    require_credentials: bool,
    /// Calls open now, and how many are accepted at once.
    sessions: Arc<AtomicUsize>,
    session_limit: Arc<AtomicUsize>,
    /// When set, a call ends the previous one for the same target.
    newest_only: Arc<AtomicBool>,
    newest: watch::Sender<u64>,
}

type Responses = mpsc::Sender<Result<SubscribeResponse, Status>>;

#[tonic::async_trait]
impl GNmi for Service {
    async fn capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<CapabilityResponse>, Status> {
        Ok(Response::new(CapabilityResponse {
            supported_encodings: vec![Encoding::Proto.into()],
            g_nmi_version: "0.10.0".to_owned(),
            ..Default::default()
        }))
    }

    async fn get(&self, _: Request<GetRequest>) -> Result<Response<GetResponse>, Status> {
        Err(Status::unimplemented("Get is not supported"))
    }

    async fn set(&self, _: Request<SetRequest>) -> Result<Response<SetResponse>, Status> {
        Err(Status::unimplemented("Set is not supported"))
    }

    type SubscribeStream = ReceiverStream<Result<SubscribeResponse, Status>>;

    async fn subscribe(
        &self,
        request: Request<Streaming<SubscribeRequest>>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let sent = |key| request.metadata().get(key).and_then(|v| v.to_str().ok());
        if self.require_credentials
            && (self.revoked.load(Ordering::SeqCst)
                || sent("username") != Some(USERNAME)
                || sent("password") != Some(PASSWORD))
        {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err(Status::unauthenticated("wrong username or password"));
        }
        // Subscribe before answering, so that a later `disconnect` is not missed.
        let mut cut = self.cut.subscribe();
        let mut requests = request.into_inner();
        let Some(SubscribeRequest {
            request: Some(subscribe_request::Request::Subscribe(list)),
            ..
        }) = requests.message().await?
        else {
            return Err(Status::invalid_argument(
                "the first message must be a subscription list",
            ));
        };
        if list.encoding() != Encoding::Proto {
            return Err(Status::unimplemented("only PROTO encoding is supported"));
        }
        // Lets tests have one subscription refused.
        let forbidden = |s: &astrawl::proto::gnmi::Subscription| {
            let elems = s.path.iter().flat_map(|p| &p.elem);
            elems.into_iter().any(|e| e.name == "forbidden")
        };
        if list.subscription.iter().any(forbidden) {
            return Err(Status::invalid_argument("forbidden path"));
        }
        if list.mode() == subscription_list::Mode::Poll {
            return Err(Status::unimplemented("POLL mode is not supported"));
        }

        if self.sessions.load(Ordering::SeqCst) >= self.session_limit.load(Ordering::SeqCst) {
            return Err(Status::resource_exhausted("too many sessions"));
        }
        self.sessions.fetch_add(1, Ordering::SeqCst);
        let sessions = self.sessions.clone();
        let newest_only = self.newest_only.load(Ordering::SeqCst);
        if newest_only {
            self.newest.send_modify(|call| *call += 1);
        }
        let mut newer = self.newest.subscribe();
        self.requests.lock().unwrap().push(list.clone());
        let muted = self.muted.subscribe();
        let changes = self.changes.subscribe();
        let (responses, stream) = mpsc::channel(16);
        tokio::spawn(async move {
            tokio::select! {
                _ = cut.changed() => {
                    let status = Status::unavailable("disconnected by the fake target");
                    let _ = responses.send(Err(status)).await;
                }
                () = publish(&list, &responses, muted, changes) => {}
                _ = newer.changed(), if newest_only => {
                    let status = Status::aborted("replaced by a newer session");
                    let _ = responses.send(Err(status)).await;
                }
                // The client may leave while nothing is sent.
                () = responses.closed() => {}
            }
            sessions.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(Response::new(ReceiverStream::new(stream)))
    }
}

/// Sends a first sample, unless only updates are wanted, and the sync marker.
/// In STREAM mode, then keeps sending until the client goes away: periodically,
/// or for `ON_CHANGE` on [`FakeTarget::change`] and at each heartbeat.
async fn publish(
    list: &SubscriptionList,
    responses: &Responses,
    mut muted: watch::Receiver<bool>,
    mut changes: watch::Receiver<()>,
) {
    // An error means the target is gone, which `cut` handles.
    let _ = muted.wait_for(|muted| !muted).await.map(drop);

    let on_change = list
        .subscription
        .iter()
        .all(|s| s.mode() == SubscriptionMode::OnChange);
    let shortest = |nanos: fn(&astrawl::proto::gnmi::Subscription) -> u64| {
        list.subscription
            .iter()
            .map(|s| Duration::from_nanos(nanos(s)))
            .filter(|d| !d.is_zero())
            .min()
    };
    let interval = shortest(|s| s.sample_interval).unwrap_or(DEFAULT_SAMPLE_INTERVAL);
    let heartbeat = shortest(|s| s.heartbeat_interval);
    let sync = SubscribeResponse {
        response: Some(subscribe_response::Response::SyncResponse(true)),
        ..Default::default()
    };

    if !list.updates_only && responses.send(Ok(sample(list, 0))).await.is_err() {
        return;
    }
    if responses.send(Ok(sync)).await.is_err() || list.mode() == subscription_list::Mode::Once {
        return;
    }
    for number in 1.. {
        if on_change {
            let beat = async {
                match heartbeat {
                    Some(heartbeat) => tokio::time::sleep(heartbeat).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = changes.changed() => {}
                () = beat => {}
            }
        } else {
            tokio::time::sleep(interval).await;
        }
        let _ = muted.wait_for(|muted| !muted).await.map(drop);
        if responses.send(Ok(sample(list, number))).await.is_err() {
            return;
        }
    }
}

fn sample(list: &SubscriptionList, number: u64) -> SubscribeResponse {
    let value = TypedValue {
        value: Some(typed_value::Value::UintVal(number)),
    };
    let update = list
        .subscription
        .iter()
        .map(|s| Update {
            path: s.path.clone(),
            val: Some(value.clone()),
            ..Default::default()
        })
        .collect();
    let notification = Notification {
        // Derived from the sample number to keep the output reproducible.
        timestamp: i64::try_from(number).unwrap_or(i64::MAX),
        prefix: list.prefix.clone(),
        update,
        ..Default::default()
    };
    SubscribeResponse {
        response: Some(subscribe_response::Response::Update(notification)),
        ..Default::default()
    }
}

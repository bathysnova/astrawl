//! An in-process gNMI target producing predictable data.

// Each test crate includes this module and uses only part of it.
#![allow(dead_code)]

pub mod proxy;

use std::net::SocketAddr;
use std::time::Duration;

use astrawl::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
use astrawl::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, GetRequest, GetResponse, Notification,
    SetRequest, SetResponse, SubscribeRequest, SubscribeResponse, SubscriptionList, TypedValue,
    Update, subscribe_request, subscribe_response, subscription_list, typed_value,
};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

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
    cut: watch::Sender<()>,
    muted: watch::Sender<bool>,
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
        let (cut, _) = watch::channel(());
        let (muted, _) = watch::channel(false);
        let service = GNmiServer::new(Service {
            cut: cut.clone(),
            muted: muted.clone(),
            require_credentials,
        });
        let server = tokio::spawn(async move {
            server
                .add_service(service)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("serve fake target");
        });
        Self {
            addr,
            cut,
            muted,
            server,
            ca_certificate,
            client_identity,
        }
    }

    /// The PEM authority to trust, for a secure target.
    pub fn ca_certificate(&self) -> Option<Vec<u8>> {
        self.ca_certificate.clone().map(String::into_bytes)
    }

    /// A PEM certificate and key accepted by a secure target.
    pub fn client_identity(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let (certificate, key) = self.client_identity.clone()?;
        Some((certificate.into_bytes(), key.into_bytes()))
    }

    /// The `host:port` a client connects to.
    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    /// Stops sending samples, while keeping connections and streams open.
    pub fn set_muted(&self, muted: bool) {
        self.muted.send_replace(muted);
    }

    /// Ends every open subscription with an `UNAVAILABLE` status. The target
    /// keeps accepting new ones.
    pub fn disconnect(&self) {
        self.cut.send_replace(());
    }
}

impl Drop for FakeTarget {
    fn drop(&mut self) {
        self.disconnect();
        self.server.abort();
    }
}

struct Service {
    cut: watch::Sender<()>,
    muted: watch::Sender<bool>,
    require_credentials: bool,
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
            && (sent("username") != Some(USERNAME) || sent("password") != Some(PASSWORD))
        {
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
        if list.mode() == subscription_list::Mode::Poll {
            return Err(Status::unimplemented("POLL mode is not supported"));
        }

        let muted = self.muted.subscribe();
        let (responses, stream) = mpsc::channel(16);
        tokio::spawn(async move {
            tokio::select! {
                _ = cut.changed() => {
                    let status = Status::unavailable("disconnected by the fake target");
                    let _ = responses.send(Err(status)).await;
                }
                () = publish(&list, &responses, muted) => {}
            }
        });
        Ok(Response::new(ReceiverStream::new(stream)))
    }
}

/// Sends a first sample and the sync marker, then keeps sampling in STREAM mode
/// until the client goes away.
async fn publish(list: &SubscriptionList, responses: &Responses, mut muted: watch::Receiver<bool>) {
    // An error means the target is gone, which `cut` handles.
    let _ = muted.wait_for(|muted| !muted).await.map(drop);

    let interval = list
        .subscription
        .iter()
        .map(|s| Duration::from_nanos(s.sample_interval))
        .filter(|d| !d.is_zero())
        .min()
        .unwrap_or(DEFAULT_SAMPLE_INTERVAL);
    let sync = SubscribeResponse {
        response: Some(subscribe_response::Response::SyncResponse(true)),
        ..Default::default()
    };

    if responses.send(Ok(sample(list, 0))).await.is_err()
        || responses.send(Ok(sync)).await.is_err()
        || list.mode() == subscription_list::Mode::Once
    {
        return;
    }
    for number in 1.. {
        tokio::time::sleep(interval).await;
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

//! An in-process gNMI target producing predictable data.

use std::net::SocketAddr;
use std::time::Duration;

use astrawl::proto::gnmi::g_nmi_server::{GNmi, GNmiServer};
use astrawl::proto::gnmi::{
    CapabilityRequest, CapabilityResponse, Encoding, GetRequest, GetResponse, Notification,
    SetRequest, SetResponse, SubscribeRequest, SubscribeResponse, SubscriptionList, TypedValue,
    Update, subscribe_request, subscribe_response, subscription_list, typed_value,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};

/// Used when a subscription does not set a sample interval.
const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// A running fake target, listening on a random local port until dropped.
///
/// Every sample carries one update per subscribed path, whose value is the
/// sample number, starting at 0.
pub struct FakeTarget {
    addr: SocketAddr,
    cut: watch::Sender<()>,
    server: JoinHandle<()>,
}

impl FakeTarget {
    /// Starts a target serving plaintext gRPC.
    ///
    /// Panics if no local port can be bound, which only makes sense in tests.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake target");
        let addr = listener.local_addr().expect("fake target address");
        let (cut, _) = watch::channel(());
        let service = GNmiServer::new(Service { cut: cut.clone() });
        let server = tokio::spawn(async move {
            Server::builder()
                .add_service(service)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("serve fake target");
        });
        Self { addr, cut, server }
    }

    /// The `host:port` a client connects to.
    pub fn address(&self) -> String {
        self.addr.to_string()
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

        let (responses, stream) = mpsc::channel(16);
        tokio::spawn(async move {
            tokio::select! {
                _ = cut.changed() => {
                    let status = Status::unavailable("disconnected by the fake target");
                    let _ = responses.send(Err(status)).await;
                }
                () = publish(&list, &responses) => {}
            }
        });
        Ok(Response::new(ReceiverStream::new(stream)))
    }
}

/// Sends a first sample and the sync marker, then keeps sampling in STREAM mode
/// until the client goes away.
async fn publish(list: &SubscriptionList, responses: &Responses) {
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

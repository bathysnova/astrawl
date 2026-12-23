//! A node served in the test process, and a client of its API.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use astrawl::api::{self, Answer, Client, Identity};
use astrawl::node::Node;
use astrawl::store::Store;
use axum::http::{HeaderName, Method, StatusCode};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub struct TestNode {
    pub token: String,
    certificate: String,
    address: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

impl TestNode {
    /// Starts a node on a free port, discarding what it collects.
    pub async fn start(directory: &Path) -> Self {
        let store = Store::open(directory, None).expect("open the store");
        let identity = Identity::load_or_create(&store, &[]).expect("identity");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (node, _) = Node::start(store, std::io::sink());
        let (stop, stopped) = oneshot::channel::<()>();
        let token = identity.token.clone();
        let certificate = identity.certificate.clone();
        let server = tokio::spawn(serve(listener, identity, node, stopped));
        Self {
            token,
            certificate,
            address,
            stop,
            server,
        }
    }

    /// The `host:port` of its API.
    pub fn address(&self) -> String {
        self.address.to_string()
    }

    /// Stops the node, releasing its data directory.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(5), self.server)
            .await
            .expect("the node did not stop")
            .expect("server task");
    }

    /// Sends a request with `token`. Returns the status and the JSON body.
    pub async fn request_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let client = Client::new(&self.address(), &self.certificate, token).expect("client");
        let answer = client
            .send(method, path, &[], body.as_ref())
            .await
            .expect("answer");
        (answer.status, answer.body)
    }

    /// Same as [`TestNode::request_as`] with the right token and more headers.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
        body: Option<Value>,
    ) -> Answer {
        let client = Client::new(&self.address(), &self.certificate, &self.token).expect("client");
        client
            .send(method, path, headers, body.as_ref())
            .await
            .expect("answer")
    }

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.request_as(&self.token, Method::GET, path, None).await
    }

    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.request_as(&self.token, Method::PUT, path, Some(body))
            .await
    }

    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.request_as(&self.token, Method::DELETE, path, None)
            .await
    }
}

async fn serve(
    listener: TcpListener,
    identity: Identity,
    node: Arc<Node>,
    stopped: oneshot::Receiver<()>,
) {
    let stop = async move {
        let _ = stopped.await;
    };
    api::serve(listener, &identity, node, stop)
        .await
        .expect("serve");
}

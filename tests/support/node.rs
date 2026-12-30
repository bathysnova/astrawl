//! A node served in the test process, and a client of its API.

use astrawl::api::{self, Answer, Client, Identity};
use astrawl::node::Node;
use axum::http::{HeaderName, Method, StatusCode};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::directory::Directory;
use super::soon;

pub struct TestNode {
    pub directory: Directory,
    pub token: String,
    certificate: String,
    address: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    server: JoinHandle<std::io::Result<()>>,
}

impl TestNode {
    /// Starts a new node on a free port, discarding what it collects.
    pub async fn start() -> Self {
        Self::start_in(Directory::new()).await
    }

    async fn start_in(directory: Directory) -> Self {
        let mut store = directory.open();
        let identity = Identity::load_or_create(&mut store, &[]).expect("identity");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (node, _) = Node::start(store, std::io::sink());
        let (stop, stopped) = oneshot::channel::<()>();
        let (token, certificate) = (identity.token.clone(), identity.authority.clone());
        let server = tokio::spawn(async move {
            let stop = async {
                let _ = stopped.await;
            };
            api::serve(listener, &identity, node, stop).await
        });
        Self {
            directory,
            token,
            certificate,
            address,
            stop,
            server,
        }
    }

    /// Stops the node and starts it again on the same directory.
    pub async fn restart(self) -> Self {
        Self::start_in(self.stop().await).await
    }

    /// The `host:port` of its API.
    pub fn address(&self) -> String {
        self.address.to_string()
    }

    /// The CA certificate of the node, in PEM.
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// Stops the node, releasing its data directory.
    pub async fn stop(self) -> Directory {
        let _ = self.stop.send(());
        let served = soon(self.server).await.expect("server task");
        served.expect("serve");
        self.directory
    }

    /// Sends a request with any token and headers.
    pub async fn send(
        &self,
        token: &str,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
        body: Option<Value>,
    ) -> Answer {
        let client = Client::new(&self.address(), &self.certificate, token).expect("client");
        let answer = client.send(method, path, headers, body.as_ref()).await;
        answer.expect("answer")
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let answer = self.send(&self.token, method, path, &[], body).await;
        (answer.status, answer.body)
    }

    pub async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.request(Method::GET, path, None).await
    }

    pub async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.request(Method::PUT, path, Some(body)).await
    }

    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.request(Method::POST, path, Some(body)).await
    }

    /// How the collections go.
    pub async fn status(&self) -> Value {
        let (status, body) = self.get("/v1/status").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.request(Method::DELETE, path, None).await
    }
}

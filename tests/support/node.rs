//! A node served in the test process, and a client of its API.

use std::sync::{Arc, Weak};

use astrawl::api::{Answer, Client, Identity};
use astrawl::cluster::{self, JoinToken, Joiner};
use astrawl::identity;
use astrawl::node::{Delays, Node};
use astrawl::serve;
use axum::http::{HeaderName, Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::directory::Directory;
use super::proxy::Proxy;
use super::soon;

/// How a test node listens for other nodes.
#[derive(Clone, Copy)]
enum Listen<'a> {
    Never,
    /// As the first node of a cluster, under this name.
    New(&'a str),
    Joining(&'a str, &'a JoinToken),
    /// As before a restart.
    Again(std::net::SocketAddr),
}

pub struct TestNode {
    pub directory: Directory,
    pub token: String,
    certificate: String,
    address: std::net::SocketAddr,
    cluster: Option<std::net::SocketAddr>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<std::io::Result<()>>,
    /// What the others reach it through, when it does not give its own address.
    pub relay: Option<Proxy>,
    /// Weak, so that stopping releases the data directory.
    node: Weak<Node>,
}

impl TestNode {
    /// Starts a new node on a free port, discarding what it collects.
    pub async fn start() -> Self {
        Self::start_in(Directory::new(), Listen::Never).await
    }

    /// A node which joins the cluster of `token` under this name.
    pub async fn join(name: &str, token: &JoinToken) -> Self {
        let directory = Directory::new();
        Self::start_in(directory, Listen::Joining(name, token)).await
    }

    /// Same as [`TestNode::start`], also listening for other nodes under this name.
    pub async fn start_listening(name: &str) -> Self {
        Self::start_in(Directory::new(), Listen::New(name)).await
    }

    /// A node which the others reach through [`TestNode::relay`]: the first of a
    /// cluster without a token, or one joining.
    pub async fn start_relayed(name: &str, token: Option<&JoinToken>) -> Self {
        let listen = token.map_or(Listen::New(name), |token| Listen::Joining(name, token));
        Self::start_as(Directory::new(), listen, true).await
    }

    async fn start_in(directory: Directory, listen: Listen<'_>) -> Self {
        Self::start_as(directory, listen, false).await
    }

    async fn start_as(directory: Directory, listen: Listen<'_>, relayed: bool) -> Self {
        let mut store = directory.open();
        let address = match listen {
            Listen::Never => None,
            Listen::New(_) | Listen::Joining(..) => Some("127.0.0.1:0".to_owned()),
            Listen::Again(address) => Some(address.to_string()),
        };
        let members = match address {
            Some(address) => Some(TcpListener::bind(address).await.expect("bind")),
            None => None,
        };
        let cluster = members
            .as_ref()
            .map(|listener| listener.local_addr().expect("address"));
        let relay = match cluster {
            Some(cluster) if relayed => Some(Proxy::start(cluster.to_string()).await),
            _ => None,
        };
        let announced = relay
            .as_ref()
            .map(Proxy::address)
            .or_else(|| cluster.map(|cluster| cluster.to_string()));
        if let Listen::New(name) | Listen::Joining(name, _) = listen {
            let local = identity::local_node(&store, Some(name)).expect("local node");
            if let Listen::Joining(_, token) = listen {
                let joiner = Joiner {
                    node_id: local.id,
                    name: local.name,
                    address: announced.clone().expect("listening"),
                };
                let joined = cluster::join(&mut store, token, None, &joiner).await;
                joined.expect("join");
            }
        }
        let identity = Identity::load_or_create(&mut store, &[], None).expect("identity");
        if let Some(announced) = &announced {
            cluster::register(&mut store, &identity, announced).expect("registered");
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (node, _) = Node::start(store, std::io::sink());
        let weak = Arc::downgrade(&node);
        let (stop, stopped) = oneshot::channel::<()>();
        let (token, certificate) = (identity.token.clone(), identity.authority.clone());
        let server = tokio::spawn(async move {
            let stop = async {
                let _ = stopped.await;
            };
            serve::serve(listener, members, &identity, node, stop).await
        });
        Self {
            directory,
            token,
            certificate,
            address,
            cluster,
            stop,
            server,
            relay,
            node: weak,
        }
    }

    /// Changes how long the node waits, to not make a test last as long.
    pub fn set_delays(&self, delays: Delays) {
        self.node
            .upgrade()
            .expect("a running node")
            .set_delays(delays);
    }

    /// Stops the node and starts it again on the same directory.
    pub async fn restart(self) -> Self {
        let listen = self.cluster.map_or(Listen::Never, Listen::Again);
        Self::start_in(self.stop().await, listen).await
    }

    /// The directory of a stopped listening node, to be started again at the
    /// address the others know.
    pub async fn start_again(directory: Directory, address: &str) -> Self {
        let address = address.parse().expect("address");
        Self::start_in(directory, Listen::Again(address)).await
    }

    /// The `host:port` of its API.
    pub fn address(&self) -> String {
        self.address.to_string()
    }

    /// The `host:port` other nodes reach it at.
    pub fn cluster_address(&self) -> String {
        self.cluster.expect("a listening node").to_string()
    }

    /// The CA certificate of its cluster, in PEM.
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

    /// Waits for the node to stop on its own, and returns why it did.
    pub async fn failed(self) -> String {
        let served = soon(self.server).await.expect("server task");
        served.expect_err("stopped without a reason").to_string()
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

    /// A new token to join its cluster, and its identifier.
    pub async fn join_token(&self) -> (String, JoinToken) {
        let (status, body) = self.post("/v1/join-tokens", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let text = |field: &str| body[field].as_str().expect("text").to_owned();
        (text("id"), text("token").parse().expect("a valid token"))
    }

    /// Starts another node of its cluster, under this name.
    pub async fn joined_by(&self, name: &str) -> Self {
        Self::join(name, &self.join_token().await.1).await
    }

    /// How its own collections go.
    pub async fn status(&self) -> Value {
        let (status, mut body) = self.get("/v1/status").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let this = body["this"].as_str().expect("its name").to_owned();
        body["nodes"][this].take()
    }

    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.request(Method::DELETE, path, None).await
    }
}

//! A node served in the test process, and a client of its API.

use astrawl::api::{self, Answer, Client, Identity};
use astrawl::cluster::{self, JoinToken, Joiner};
use astrawl::identity;
use astrawl::node::Node;
use axum::http::{HeaderName, Method, StatusCode};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::directory::Directory;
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
    server: JoinHandle<()>,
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

    async fn start_in(directory: Directory, listen: Listen<'_>) -> Self {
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
        if let Listen::New(name) | Listen::Joining(name, _) = listen {
            let local = identity::local_node(&store, Some(name)).expect("local node");
            if let Listen::Joining(_, token) = listen {
                let joiner = Joiner {
                    node_id: local.id,
                    name: local.name,
                    address: cluster.expect("listening").to_string(),
                };
                let joined = cluster::join(&mut store, token, None, &joiner).await;
                joined.expect("join");
            }
        }
        let identity = Identity::load_or_create(&mut store, &[], None).expect("identity");
        if let Some(cluster) = cluster {
            cluster::register(&mut store, &identity, &cluster.to_string()).expect("registered");
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let (node, _) = Node::start(store, std::io::sink());
        let (stop, stopped) = oneshot::channel::<()>();
        let (token, certificate) = (identity.token.clone(), identity.authority.clone());
        let server = tokio::spawn(async move {
            let stop = async {
                let _ = stopped.await;
            };
            let (closing, closed) = oneshot::channel::<()>();
            let stop = async {
                stop.await;
                let _ = closing.send(());
            };
            let others = async {
                match members {
                    Some(listener) => {
                        let closed = async {
                            let _ = closed.await;
                        };
                        cluster::serve(listener, &identity, node.clone(), closed).await
                    }
                    None => Ok(()),
                }
            };
            let served = tokio::join!(api::serve(listener, &identity, node.clone(), stop), others);
            served.0.expect("serve");
            served.1.expect("serve the cluster");
        });
        Self {
            directory,
            token,
            certificate,
            address,
            cluster,
            stop,
            server,
        }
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
        soon(self.server).await.expect("server task");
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

    pub async fn delete(&self, path: &str) -> (StatusCode, Value) {
        self.request(Method::DELETE, path, None).await
    }
}

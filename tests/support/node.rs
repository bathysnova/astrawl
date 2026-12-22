//! A node served in the test process, and a client of its API.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use astrawl::api::{self, Identity};
use astrawl::node::Node;
use astrawl::store::Store;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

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

    /// Sends a request with `token`, over a connection trusting only the
    /// certificate of the node. Returns the status and the JSON body.
    pub async fn request_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut roots = RootCertStore::empty();
        let certificate = CertificateDer::from_pem_slice(self.certificate.as_bytes());
        roots.add(certificate.expect("PEM")).expect("certificate");
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocols")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(self.address).await.expect("connect");
        let name = ServerName::try_from("localhost").expect("name");
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .expect("TLS");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("HTTP");
        tokio::spawn(connection);

        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            // One request per connection, so that the node can stop at once.
            .header(header::CONNECTION, "close")
            .body(body.map_or_else(String::new, |b| b.to_string()))
            .expect("request");
        let response = sender.send_request(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(Body::new(response.into_body()), 1 << 20)
            .await
            .expect("body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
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

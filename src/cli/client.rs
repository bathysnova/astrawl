//! Calls the API of a node.

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use astrawl::api::TOKEN_FILE;
use astrawl::defaults;
use axum::body::{Body, to_bytes};
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use super::flags::read;

type BoxError = Box<dyn Error + Send + Sync>;

/// Environment variable holding the token, instead of a file.
const TOKEN_VARIABLE: &str = "ASTRAWL_TOKEN";

/// Largest answer accepted.
const MAX_ANSWER: usize = 16 * 1024 * 1024;

/// Which node to talk to. On the machine of a node, nothing needs to be given.
#[derive(clap::Args)]
pub(crate) struct ApiFlags {
    /// Data directory of the local node, holding its certificate and token
    #[arg(long, global = true, env = "ASTRAWL_DATA_DIR", default_value = defaults::DATA_DIR)]
    data_dir: PathBuf,

    /// Node to talk to, as host:port [default: the local one]
    #[arg(long, global = true, env = "ASTRAWL_SERVER")]
    server: Option<String>,

    /// Certificate of the node [default: `api.crt` in the data directory]
    #[arg(long, global = true)]
    ca: Option<PathBuf>,

    /// File holding the API token [default: ASTRAWL_TOKEN, else `token` in the
    /// data directory]
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,

    /// Print the answer of the node as JSON
    #[arg(long, global = true)]
    pub(crate) json: bool,
}

pub(crate) struct Client {
    server: String,
    name: ServerName<'static>,
    tls: TlsConnector,
    token: String,
}

impl Client {
    pub(crate) fn new(flags: &ApiFlags) -> Result<Self, BoxError> {
        let server = flags
            .server
            .clone()
            .unwrap_or_else(|| defaults::API_LISTEN.to_string());
        let (host, _) = server
            .rsplit_once(':')
            .ok_or_else(|| format!("--server {server}: expected host:port"))?;
        // IPv6 addresses are bracketed in URLs, but not in server names.
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;

        let local = |file: &str| flags.data_dir.join(file);
        let hint = "on another machine than the node, use --server, --ca and --token-file";
        let ca = flags.ca.clone().unwrap_or_else(|| local("api.crt"));
        let certificate = read(&ca).map_err(|e| format!("{e} ({hint})"))?;
        let token = match (&flags.token_file, std::env::var(TOKEN_VARIABLE)) {
            (Some(file), _) => read(file)?,
            (None, Ok(token)) => token,
            (None, Err(_)) => read(&local(TOKEN_FILE)).map_err(|e| format!("{e} ({hint})"))?,
        };

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(certificate.as_bytes())?)?;
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            server,
            name,
            tls: TlsConnector::from(Arc::new(tls)),
            token: token.trim().to_owned(),
        })
    }

    /// The object at `path`, or `None` if there is none.
    pub(crate) async fn find(&self, path: &str) -> Result<Option<Value>, BoxError> {
        match self.send(Method::GET, path, None).await? {
            (StatusCode::NOT_FOUND, _) => Ok(None),
            answer => Ok(Some(accept(answer)?)),
        }
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value, BoxError> {
        accept(self.send(Method::GET, path, None).await?)
    }

    pub(crate) async fn put(&self, path: &str, object: &Value) -> Result<(), BoxError> {
        accept(self.send(Method::PUT, path, Some(object)).await?)?;
        Ok(())
    }

    pub(crate) async fn delete(&self, path: &str) -> Result<(), BoxError> {
        accept(self.send(Method::DELETE, path, None).await?)?;
        Ok(())
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), BoxError> {
        let exchange = async {
            let tcp = TcpStream::connect(&self.server).await?;
            let tls = self.tls.connect(self.name.clone(), tcp).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection);
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, &self.server)
                .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONNECTION, "close")
                .body(body.map_or_else(String::new, Value::to_string))?;
            let response = sender.send_request(request).await?;
            let status = response.status();
            let bytes = to_bytes(Body::new(response.into_body()), MAX_ANSWER).await?;
            // Only errors and reads have a body.
            let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            Ok::<_, BoxError>((status, body))
        };
        timeout(defaults::API_REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| format!("no answer from {}", self.server))?
            .map_err(|e| format!("cannot reach the node at {}: {e}", self.server).into())
    }
}

/// The body of a successful answer, or the error the node gave.
fn accept((status, body): (StatusCode, Value)) -> Result<Value, BoxError> {
    if status.is_success() {
        return Ok(body);
    }
    match body["error"].as_str() {
        Some(error) => Err(error.into()),
        None => Err(format!("the node answered {status}").into()),
    }
}

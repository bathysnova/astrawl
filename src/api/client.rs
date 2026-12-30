//! Calls the API of a collector.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use hyper::header::{self, HeaderName};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::BoxError;
use crate::defaults;

/// Largest answer accepted.
const MAX_ANSWER: usize = 16 * 1024 * 1024;

/// What a collector answered.
pub struct Answer {
    /// HTTP status.
    pub status: StatusCode,
    /// Version of the object read, to send back in `If-Match`.
    pub etag: Option<String>,
    /// JSON body, `null` if there is none.
    pub body: Value,
}

/// A client of the API of one collector.
pub struct Client {
    server: String,
    name: ServerName<'static>,
    tls: TlsConnector,
    token: String,
}

impl Client {
    /// A client of the collector at `server` (`host:port`), trusting only
    /// `certificate` (PEM).
    pub fn new(server: &str, certificate: &str, token: &str) -> Result<Self, BoxError> {
        let (host, _) = server
            .rsplit_once(':')
            .ok_or_else(|| format!("{server}: expected host:port"))?;
        // IPv6 addresses are bracketed in URLs, but not in server names.
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;
        let mut roots = RootCertStore::empty();
        let certificate = CertificateDer::from_pem_slice(certificate.as_bytes())
            .map_err(|_| "no PEM certificate in it")?;
        roots.add(certificate)?;
        let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            server: server.to_owned(),
            name,
            tls: TlsConnector::from(Arc::new(tls)),
            token: token.trim().to_owned(),
        })
    }

    /// Sends one request.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(HeaderName, &str)],
        body: Option<&Value>,
    ) -> Result<Answer, BoxError> {
        let exchange = async {
            let tcp = TcpStream::connect(&self.server).await?;
            let tls = self.tls.connect(self.name.clone(), tcp).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection);
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, &self.server)
                .header(header::AUTHORIZATION, format!("Bearer {}", self.token))
                .header(header::CONTENT_TYPE, "application/json")
                // One request per connection, so that the collector can stop at once.
                .header(header::CONNECTION, "close");
            for (name, value) in headers {
                request = request.header(name, *value);
            }
            let request = request.body(body.map_or_else(String::new, Value::to_string))?;
            let response = sender.send_request(request).await?;
            let status = response.status();
            let etag = response.headers().get(header::ETAG);
            let etag = etag.and_then(|v| v.to_str().ok()).map(str::to_owned);
            let bytes = to_bytes(Body::new(response.into_body()), MAX_ANSWER).await?;
            let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            Ok::<_, BoxError>(Answer { status, etag, body })
        };
        timeout(defaults::API_REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| format!("no answer from {}", self.server))?
            .map_err(|error| {
                let text = error.to_string();
                let reason = if text.contains("Connection refused") {
                    "connection refused: is it running?"
                } else if text.contains("BadSignature") || text.contains("UnknownIssuer") {
                    "the certificate given is not the one of this collector"
                } else {
                    &text
                };
                format!("cannot reach the collector at {}: {reason}", self.server).into()
            })
    }
}

//! The certificate and token of the API, generated once and kept in the data
//! directory, and the TLS side of its connections.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::server::TlsStream;

use crate::defaults;
use crate::store::{Store, StoreError};

/// Name of the file holding the token, in the data directory.
pub const TOKEN_FILE: &str = "token";
/// Name of the file holding the certificate, in the data directory.
pub const CERTIFICATE_FILE: &str = "api.crt";
const KEY_FILE: &str = "api.key";

/// What the API presents, and what it asks from clients.
pub struct Identity {
    /// Self-signed certificate (PEM), which clients must trust.
    pub certificate: String,
    key: String,
    /// Clients send it as `Authorization: Bearer <token>`.
    pub token: String,
}

impl Identity {
    /// Reads the identity of a node, creating the configuration and whatever
    /// is missing.
    ///
    /// The certificate is valid for the local machine and for `names`, which
    /// only matter when it is generated. The private key is sealed; the token
    /// is in clear, readable by its owner, for the local client to use.
    pub fn load_or_create(store: &mut Store, names: &[String]) -> Result<Self, StoreError> {
        store.initialize()?;
        let generation =
            |e: rcgen::Error| StoreError::Corrupted(CERTIFICATE_FILE.into(), e.to_string());
        let (certificate, key) = match store.read_file(CERTIFICATE_FILE)? {
            Some(certificate) => {
                if !names.is_empty() {
                    eprintln!(
                        "warning: names are ignored, {CERTIFICATE_FILE} exists: remove it \
                         and {KEY_FILE} to generate it again"
                    );
                }
                let sealed = store
                    .read_file(KEY_FILE)?
                    .ok_or_else(|| StoreError::MissingKey(KEY_FILE.into()))?;
                (certificate, store.unseal(&sealed)?)
            }
            None => {
                let names: Vec<_> = defaults::API_NAMES
                    .iter()
                    .map(|&name| name.to_owned())
                    .chain(names.iter().cloned())
                    .collect();
                let generated = rcgen::generate_simple_self_signed(names).map_err(generation)?;
                let key = generated.signing_key.serialize_pem();
                let certificate = generated.cert.pem();
                // The certificate last: it marks both as written.
                store.write_file(KEY_FILE, &store.seal(&key)?)?;
                store.write_file(CERTIFICATE_FILE, &certificate)?;
                (certificate, key)
            }
        };
        let token = match store.read_file(TOKEN_FILE)? {
            Some(token) => token.trim().to_owned(),
            None => {
                let mut bytes = [0; 32];
                ::aws_lc_rs::rand::fill(&mut bytes).map_err(|_| StoreError::Encryption)?;
                let token = URL_SAFE_NO_PAD.encode(bytes);
                store.write_file(TOKEN_FILE, &token)?;
                token
            }
        };
        Ok(Self {
            certificate,
            key,
            token,
        })
    }

    fn server_config(&self) -> io::Result<ServerConfig> {
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let certificates = CertificateDer::pem_slice_iter(self.certificate.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| invalid(e.to_string()))?;
        let key = PrivateKeyDer::from_pem_slice(self.key.as_bytes())
            .map_err(|e| invalid(e.to_string()))?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| invalid(e.to_string()))?
                .with_no_client_auth()
                .with_single_cert(certificates, key)
                .map_err(|e| invalid(e.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

type Connection = (TlsStream<TcpStream>, SocketAddr);

/// Accepts TCP connections and hands over those which complete TLS.
pub(super) struct TlsListener {
    connections: mpsc::Receiver<Connection>,
    address: SocketAddr,
    accepting: JoinHandle<()>,
}

impl TlsListener {
    pub(super) fn new(listener: TcpListener, identity: &Identity) -> io::Result<Self> {
        let acceptor = TlsAcceptor::from(Arc::new(identity.server_config()?));
        let address = listener.local_addr()?;
        let (sender, connections) = mpsc::channel(16);
        let accepting = tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    // Such as too many open files: wait rather than spin.
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let (acceptor, sender) = (acceptor.clone(), sender.clone());
                // Apart, so that a slow client delays nobody.
                tokio::spawn(async move {
                    let handshake = acceptor.accept(stream);
                    if let Ok(Ok(stream)) =
                        timeout(defaults::API_HANDSHAKE_TIMEOUT, handshake).await
                    {
                        let _ = sender.send((stream, peer)).await;
                    }
                });
            }
        });
        Ok(Self {
            connections,
            address,
            accepting,
        })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> Connection {
        match self.connections.recv().await {
            Some(connection) => connection,
            // The accepting task only ends with this listener.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
}

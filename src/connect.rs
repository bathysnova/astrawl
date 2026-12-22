//! How to reach a target and authenticate to it.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

use tonic::Status;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Uri};
use tower::service_fn;

use crate::config::Secret;
use crate::defaults;

type BoxError = Box<dyn Error + Send + Sync>;

/// Protection of the connection to a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    /// TLS.
    Tls {
        /// How the target certificate is checked.
        verification: Verification,
        /// Name sent to the target and expected in its certificate, when it
        /// differs from the host of the address.
        server_name: Option<String>,
        /// Certificate presented to the target, for mutual TLS.
        identity: Option<ClientIdentity>,
    },
    /// No encryption, for labs only.
    Plaintext,
}

/// How the certificate of a target is checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Against the authorities trusted by the system.
    SystemRoots,
    /// Against these PEM authorities *instead of* the system ones.
    Authority(String),
    /// Not at all: the traffic is encrypted, but anyone able to intercept it
    /// can pose as the target and read the credentials.
    Disabled,
}

/// A PEM certificate chain and its private key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIdentity {
    /// Certificate chain, leaf first.
    pub certificate: String,
    /// Private key.
    pub key: Secret,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity").finish_non_exhaustive()
    }
}

fn clear_key(identity: &ClientIdentity) -> Result<&str, BoxError> {
    Ok(identity.key.expose().ok_or("the client key is sealed")?)
}

/// Username and password, sent as gRPC metadata with each call.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// Account on the target.
    pub username: String,
    /// Secret, never printed by the `Debug` implementation.
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Credentials {
    /// Adds the `username` and `password` metadata to a call.
    ///
    /// Fails if one of them holds characters that gRPC metadata cannot carry.
    /// The error does not contain the value.
    pub(crate) fn apply(&self, metadata: &mut MetadataMap) -> Result<(), Status> {
        for (key, value) in [("username", &self.username), ("password", &self.password)] {
            let mut value = MetadataValue::try_from(value.as_str()).map_err(|_| {
                Status::invalid_argument(format!("the {key} holds unsupported characters"))
            })?;
            // Keeps it out of logs and HTTP/2 header compression tables.
            value.set_sensitive(true);
            metadata.insert(key, value);
        }
        Ok(())
    }
}

/// How a silent connection is probed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Keepalive {
    /// Time between two HTTP/2 pings.
    pub(crate) interval: Duration,
    /// Time a ping may stay unanswered.
    pub(crate) timeout: Duration,
}

/// A channel to `address`, given as `host:port`, which connects when first used
/// and again after a failure.
///
/// Fails only on a configuration which cannot work, such as an invalid PEM.
pub(crate) fn channel(
    address: &str,
    transport: &Transport,
    keepalive: Keepalive,
) -> Result<Channel, BoxError> {
    let Transport::Tls {
        verification,
        server_name,
        identity,
    } = transport
    else {
        return Ok(endpoint(format!("http://{address}"), keepalive)?.connect_lazy());
    };

    let mut tls = match verification {
        Verification::SystemRoots => ClientTlsConfig::new().with_native_roots(),
        Verification::Authority(pem) => {
            ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem))
        }
        Verification::Disabled => {
            let (name, identity) = (server_name.as_deref(), identity.as_ref());
            return unverified_channel(address, name, identity, keepalive);
        }
    };
    if let Some(name) = server_name {
        tls = tls.domain_name(name);
    }
    if let Some(identity) = identity {
        let key = clear_key(identity)?;
        tls = tls.identity(Identity::from_pem(&identity.certificate, key));
    }
    let endpoint = endpoint(format!("https://{address}"), keepalive)?.tls_config(tls)?;
    Ok(endpoint.connect_lazy())
}

fn endpoint(url: String, keepalive: Keepalive) -> Result<Endpoint, tonic::transport::Error> {
    Ok(Endpoint::from_shared(url)?
        .connect_timeout(defaults::CONNECT_TIMEOUT)
        .http2_keep_alive_interval(keepalive.interval)
        .keep_alive_timeout(keepalive.timeout)
        // Probes a quiet link without HTTP/2 pings, which servers may refuse.
        .tcp_keepalive(Some(defaults::TCP_KEEPALIVE_IDLE))
        .tcp_keepalive_interval(Some(defaults::TCP_KEEPALIVE_INTERVAL))
        .tcp_keepalive_retries(Some(defaults::TCP_KEEPALIVE_RETRIES)))
}

/// TLS without certificate verification, which tonic does not offer: the
/// handshake is done here and tonic sees an already established stream.
fn unverified_channel(
    address: &str,
    server_name: Option<&str>,
    identity: Option<&ClientIdentity>,
    keepalive: Keepalive,
) -> Result<Channel, BoxError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerification(provider)));
    let mut config = match identity {
        Some(identity) => builder.with_client_auth_cert(
            CertificateDer::pem_slice_iter(identity.certificate.as_bytes())
                .collect::<Result<_, _>>()?,
            PrivateKeyDer::from_pem_slice(clear_key(identity)?.as_bytes())?,
        )?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec()];

    // `http` keeps tonic from adding its own TLS, `origin` restores the scheme
    // announced to the target.
    let endpoint = endpoint(format!("http://{address}"), keepalive)?
        .origin(format!("https://{address}").parse()?);
    let host = match server_name {
        Some(name) => name,
        None => endpoint.uri().host().ok_or("the address has no host")?,
    };
    // IPv6 addresses are bracketed in URLs, but not in server names.
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;

    let connector = TlsConnector::from(Arc::new(config));
    let address = address.to_owned();
    Ok(
        endpoint.connect_with_connector_lazy(service_fn(move |_: Uri| {
            let (connector, address, name) = (connector.clone(), address.clone(), name.clone());
            async move {
                let tcp = TcpStream::connect(address).await?;
                tcp.set_nodelay(true)?;
                // tonic only configures the sockets it opens itself.
                let probes = TcpKeepalive::new()
                    .with_time(defaults::TCP_KEEPALIVE_IDLE)
                    .with_interval(defaults::TCP_KEEPALIVE_INTERVAL)
                    .with_retries(defaults::TCP_KEEPALIVE_RETRIES);
                SockRef::from(&tcp).set_tcp_keepalive(&probes)?;
                let tls = connector.connect(name, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        })),
    )
}

/// Accepts any certificate. Handshake signatures are still checked, so the peer
/// must own the key of the certificate it presents.
#[derive(Debug)]
struct NoVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        verify_tls12_signature(message, cert, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        verify_tls13_signature(message, cert, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

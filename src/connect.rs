//! How to reach a target and authenticate to it.

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, ServerName, TrustAnchor, UnixTime,
};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tonic::Status;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use crate::BoxError;
use crate::config::{Account, Secret};
use crate::defaults;

/// Protection of the connection to a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    /// TLS.
    Tls {
        /// How the target certificate is checked.
        #[serde(default)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Against the authorities trusted by the system.
    #[default]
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

/// Adds the `username` and `password` metadata to a call.
///
/// Fails if one of them is sealed or holds characters that gRPC metadata cannot
/// carry. The error does not contain the value.
pub(crate) fn authenticate(metadata: &mut MetadataMap, account: &Account) -> Result<(), Status> {
    let password = account.password.expose();
    let password = password.ok_or_else(|| Status::invalid_argument("the password is sealed"))?;
    for (key, value) in [
        ("username", account.username.as_str()),
        ("password", password),
    ] {
        let mut value = MetadataValue::try_from(value).map_err(|_| {
            Status::invalid_argument(format!("the {key} holds unsupported characters"))
        })?;
        // Keeps it out of logs and HTTP/2 header compression tables.
        value.set_sensitive(true);
        metadata.insert(key, value);
    }
    Ok(())
}

/// How a silent connection is probed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Keepalive {
    /// Time between two HTTP/2 pings.
    pub(crate) interval: Duration,
    /// Time a ping may stay unanswered.
    pub(crate) timeout: Duration,
}

impl Transport {
    /// Hides the client key, before showing the transport to someone.
    pub(crate) fn redact(&mut self) {
        if let Self::Tls {
            identity: Some(identity),
            ..
        } = self
        {
            identity.key = Secret::redacted();
        }
    }

    /// Whether the certificates, key and server name can be used, so that a
    /// mistake is reported when configured and not when connecting. Everything
    /// wrong is returned.
    pub(crate) fn check(&self) -> Result<(), Vec<String>> {
        let Self::Tls {
            verification,
            server_name,
            identity,
        } = self
        else {
            return Ok(());
        };
        let mut wrong = Vec::new();
        if let Verification::Authority(pem) = verification
            && let Err(error) = check_authority(pem)
        {
            wrong.push(format!("authority: {error}"));
        }
        if let Some(name) = server_name
            && ServerName::try_from(name.as_str()).is_err()
        {
            wrong.push(format!("server name {name:?}"));
        }
        if let Some(identity) = identity
            && let Err(error) = check_identity(identity)
        {
            wrong.push(error);
        }
        if wrong.is_empty() { Ok(()) } else { Err(wrong) }
    }
}

fn check_authority(pem: &str) -> Result<(), String> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(pem)? {
        roots.add(certificate).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn check_identity(identity: &ClientIdentity) -> Result<(), String> {
    let chain =
        certificates(&identity.certificate).map_err(|e| format!("client certificate: {e}"))?;
    let key = identity.key.expose().ok_or("the client key is sealed")?;
    let key =
        PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| format!("client key: {e}"))?;
    // Also checks that the key is the one of the certificate.
    CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider())
        .map(drop)
        .map_err(|e| format!("client certificate and key: {e}"))
}

/// The certificates of a PEM text, which must hold at least one.
fn certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let found: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    if found.is_empty() {
        return Err("no PEM certificate".to_owned());
    }
    Ok(found)
}

/// A channel to `address`, given as `host:port`, which connects when first used
/// and again after a failure.
///
/// Fails on a configuration which cannot work, such as an invalid PEM. Callers
/// are expected to have checked it with [`Transport::check`].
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

    // Without its own timeout, a stuck handshake would hold the channel forever.
    let mut tls = ClientTlsConfig::new().timeout(defaults::CONNECT_TIMEOUT);
    match verification {
        Verification::SystemRoots => tls = tls.trust_anchors(system_roots()?.iter().cloned()),
        Verification::Authority(pem) => tls = tls.ca_certificate(Certificate::from_pem(pem)),
        Verification::Disabled => {}
    }
    if let Some(name) = server_name {
        tls = tls.domain_name(name);
    }
    if let Some(identity) = identity {
        let key = identity.key.expose().ok_or("the client key is sealed")?;
        tls = tls.identity(Identity::from_pem(&identity.certificate, key));
    }
    let endpoint = endpoint(format!("https://{address}"), keepalive)?;
    let endpoint = if *verification == Verification::Disabled {
        let provider = Arc::new(aws_lc_rs::default_provider());
        endpoint.tls_config_with_verifier(tls, Arc::new(NoVerification(provider)))?
    } else {
        endpoint.tls_config(tls)?
    };
    Ok(endpoint.connect_lazy())
}

/// The authorities the system trusts. Reading them takes long enough to matter
/// with many targets, so it is done once: a restart picks up changes.
fn system_roots() -> Result<&'static [TrustAnchor<'static>], &'static str> {
    static ROOTS: OnceLock<Vec<TrustAnchor<'static>>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        roots.roots
    });
    if roots.is_empty() {
        return Err("the system trusts no certificate authority");
    }
    Ok(roots)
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

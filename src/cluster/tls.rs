//! How a node verifies the one it calls.

use std::sync::Arc;

use tokio_rustls::rustls::client::WebPkiServerVerifier;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use tonic::transport::{ClientTlsConfig, Endpoint};

use super::SERVER_NAME;
use super::token::fingerprint;
use crate::defaults;
use crate::identity::node_id;

/// The identifier of the node holding this certificate.
pub(super) fn certificate_node_id(certificate: &CertificateDer<'_>) -> Result<String, Error> {
    let parsed = webpki::EndEntityCert::try_from(certificate)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(node_id(&parsed.subject_public_key_info()))
}

/// A channel to the node at `address`, trusting the CA of this fingerprint and
/// nothing else, and only that node if one is expected. `identity` is the
/// certificate chain and key of the caller, which a joining node lacks.
pub(super) fn channel(
    address: &str,
    authority: [u8; 32],
    expected: Option<&str>,
    identity: Option<(&str, &str)>,
) -> Result<Endpoint, tonic::transport::Error> {
    let verifier = Pinned {
        authority,
        expected: expected.map(str::to_owned),
        provider: Arc::new(aws_lc_rs::default_provider()),
    };
    let mut tls = ClientTlsConfig::new()
        .domain_name(SERVER_NAME)
        .timeout(defaults::CONNECT_TIMEOUT);
    if let Some((chain, key)) = identity {
        tls = tls.identity(tonic::transport::Identity::from_pem(chain, key));
    }
    Endpoint::from_shared(format!("https://{address}"))?
        .connect_timeout(defaults::CONNECT_TIMEOUT)
        .timeout(defaults::CLUSTER_CALL_TIMEOUT)
        // A connection silently lost, as to a firewall forgetting it, would
        // otherwise be reused forever.
        .http2_keep_alive_interval(defaults::CLUSTER_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(defaults::CLUSTER_KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .tls_config_with_verifier(tls, Arc::new(verifier))
}

/// Verifies against a CA known by its fingerprint, whose certificate the server
/// sends along: a joining node does not have it yet.
#[derive(Debug)]
struct Pinned {
    authority: [u8; 32],
    expected: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let authority = intermediates
            .iter()
            .find(|certificate| fingerprint(certificate) == self.authority)
            .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let mut roots = RootCertStore::empty();
        roots.add(authority.clone().into_owned())?;
        let verified =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| Error::General(e.to_string()))?
                .verify_server_cert(end_entity, &[], server_name, ocsp_response, now)?;
        if let Some(expected) = &self.expected
            && certificate_node_id(end_entity)? != *expected
        {
            return Err(Error::General(
                "another node answers at this address".into(),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

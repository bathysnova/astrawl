//! The token a node joins with: which cluster, a secret, and where to go.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::{digest, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;

use crate::store::StoreError;

const PREFIX: &str = "astrawl1.";
const FINGERPRINT: usize = 32;
const SECRET: usize = 16;

/// A join token. It is worth an administrator's password: whoever uses it
/// receives every secret.
#[derive(Clone)]
pub struct JoinToken {
    pub(super) fingerprint: [u8; FINGERPRINT],
    pub(super) secret: [u8; SECRET],
    /// Members to ask, as `host:port`, tried in turn.
    pub addresses: Vec<String>,
}

impl JoinToken {
    /// A token with a new secret, for the cluster of this CA certificate.
    pub(crate) fn generate(authority: &str, addresses: Vec<String>) -> Result<Self, StoreError> {
        let certificate = CertificateDer::from_pem_slice(authority.as_bytes())
            .map_err(|e| StoreError::Corrupted("CA certificate".into(), e.to_string()))?;
        let mut secret = [0; SECRET];
        rand::fill(&mut secret).map_err(|_| StoreError::Encryption)?;
        Ok(Self {
            fingerprint: fingerprint(&certificate),
            secret,
            addresses,
        })
    }

    /// What the cluster keeps of the secret, which also identifies the token.
    pub(crate) fn id(&self) -> String {
        hash(&self.secret)
    }
}

/// Hexadecimal SHA-256.
pub(super) fn hash(bytes: &[u8]) -> String {
    let digest = digest::digest(&digest::SHA256, bytes);
    hex(digest.as_ref())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn fingerprint(certificate: &CertificateDer<'_>) -> [u8; FINGERPRINT] {
    let digest = digest::digest(&digest::SHA256, certificate);
    let mut fingerprint = [0; FINGERPRINT];
    fingerprint.copy_from_slice(digest.as_ref());
    fingerprint
}

impl fmt::Display for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = [&self.fingerprint[..], &self.secret].concat();
        bytes.extend_from_slice(self.addresses.join(",").as_bytes());
        write!(f, "{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }
}

impl FromStr for JoinToken {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const INVALID: &str = "this is not a join token: copy it whole";
        let encoded = text.trim().strip_prefix(PREFIX).ok_or(INVALID)?;
        let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| INVALID)?;
        let (fingerprint, rest) = bytes.split_first_chunk().ok_or(INVALID)?;
        let (secret, addresses) = rest.split_first_chunk().ok_or(INVALID)?;
        let addresses = std::str::from_utf8(addresses).map_err(|_| INVALID)?;
        Ok(Self {
            fingerprint: *fingerprint,
            secret: *secret,
            addresses: addresses
                .split(',')
                .filter(|address| !address.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }
}

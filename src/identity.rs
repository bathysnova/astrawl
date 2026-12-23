//! Who the cluster and the node are: the cluster CA and API token, replicated
//! one day, and the key and certificate of this node, which stay here.

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};

use crate::defaults;
use crate::store::{Store, StoreError};

/// Name of the file holding the token, in the data directory.
pub const TOKEN_FILE: &str = "token";
/// Name of the file holding the certificate of the cluster CA, in the data
/// directory.
pub const CA_FILE: &str = "ca.crt";
const NODE_FILE: &str = "node.json";
/// Version of the layout of `node.json`.
const NODE_FORMAT: u32 = 1;

/// What the nodes of a cluster share. Secrets are in clear.
pub(crate) struct Cluster {
    pub(crate) ca_certificate: String,
    pub(crate) ca_key: String,
    pub(crate) api_token: String,
}

impl Cluster {
    /// A new CA and token.
    pub(crate) fn generate() -> Result<Self, StoreError> {
        let key = KeyPair::generate().map_err(failed)?;
        let certificate = authority().self_signed(&key).map_err(failed)?;
        let mut token = [0; 32];
        rand::fill(&mut token).map_err(|_| StoreError::Encryption)?;
        Ok(Self {
            ca_certificate: certificate.pem(),
            ca_key: key.serialize_pem(),
            api_token: URL_SAFE_NO_PAD.encode(token),
        })
    }
}

/// The CA certificate, the same each time but for its key: signing needs its
/// name, not the certificate itself.
fn authority() -> CertificateParams {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Astrawl cluster CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params
}

fn failed(error: rcgen::Error) -> StoreError {
    StoreError::Corrupted("certificate".into(), error.to_string())
}

/// The layout of `node.json`.
#[derive(Serialize, Deserialize)]
struct NodeFile {
    format: u32,
    /// Sealed with the key of the node. It never changes, nor leaves the node.
    key: String,
    /// Other names and addresses the certificate is valid for.
    names: Vec<String>,
    certificate: String,
}

/// What the node presents, and what it asks from clients of its API.
pub struct Identity {
    /// Certificate of the cluster CA (PEM), which clients must trust.
    pub authority: String,
    /// Certificate of the node, signed by it.
    pub(crate) certificate: String,
    pub(crate) key: String,
    /// Clients send it as `Authorization: Bearer <token>`.
    pub token: String,
}

impl Identity {
    /// Reads the identity of a node, creating the configuration and whatever is
    /// missing, and writes the files local clients use.
    ///
    /// The certificate is valid for the local machine and for `names`. It is
    /// signed again if other names are given, and kept if none are.
    pub fn load_or_create(store: &mut Store, names: &[String]) -> Result<Self, StoreError> {
        store.initialize()?;
        let Some(cluster) = store.cluster() else {
            return Err(StoreError::Corrupted(
                NODE_FILE.into(),
                "the configuration has no cluster".to_owned(),
            ));
        };
        let node = match read_node(store)? {
            Some(node) if names.is_empty() || node.names == names => node,
            known => {
                let key = match &known {
                    Some(node) => store.unseal(&node.key)?,
                    None => KeyPair::generate().map_err(failed)?.serialize_pem(),
                };
                let node = NodeFile {
                    format: NODE_FORMAT,
                    certificate: certify(cluster, &key, names)?,
                    key: store.seal(&key)?,
                    names: names.to_vec(),
                };
                let text = serde_json::to_string_pretty(&node)
                    .map_err(|e| StoreError::Corrupted(NODE_FILE.into(), e.to_string()))?;
                store.write_file(NODE_FILE, &text)?;
                node
            }
        };
        for (file, text) in [
            (CA_FILE, &cluster.ca_certificate),
            (TOKEN_FILE, &cluster.api_token),
        ] {
            if store.read_file(file)?.as_ref() != Some(text) {
                store.write_file(file, text)?;
            }
        }
        Ok(Self {
            authority: cluster.ca_certificate.clone(),
            certificate: node.certificate,
            key: store.unseal(&node.key)?,
            token: cluster.api_token.clone(),
        })
    }
}

fn read_node(store: &Store) -> Result<Option<NodeFile>, StoreError> {
    let Some(text) = store.read_file(NODE_FILE)? else {
        return Ok(None);
    };
    let corrupted = |reason: String| StoreError::Corrupted(NODE_FILE.into(), reason);
    let node: NodeFile = serde_json::from_str(&text).map_err(|e| corrupted(e.to_string()))?;
    if node.format != NODE_FORMAT {
        return Err(StoreError::UnsupportedFormat(node.format));
    }
    Ok(Some(node))
}

/// Signs a certificate for the key of the node, to serve and to connect.
fn certify(cluster: &Cluster, key: &str, names: &[String]) -> Result<String, StoreError> {
    let all: Vec<_> = defaults::API_NAMES
        .iter()
        .map(|&name| name.to_owned())
        .chain(names.iter().cloned())
        .collect();
    let mut params = CertificateParams::new(all).map_err(failed)?;
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.use_authority_key_identifier_extension = true;
    let authority_key = KeyPair::from_pem(&cluster.ca_key).map_err(failed)?;
    let issuer = Issuer::new(authority(), authority_key);
    let key = KeyPair::from_pem(key).map_err(failed)?;
    Ok(params.signed_by(&key, &issuer).map_err(failed)?.pem())
}

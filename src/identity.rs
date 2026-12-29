//! Who the cluster and the node are: the cluster CA and API token, replicated
//! between nodes, and the key and certificate of this node, which stay here.

use aws_lc_rs::{digest, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use serde::{Deserialize, Serialize};

use crate::cluster;
use crate::config::is_valid_name;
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
#[derive(Clone)]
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
        Ok(Self {
            ca_certificate: certificate.pem(),
            ca_key: key.serialize_pem(),
            api_token: Self::new_api_token()?,
        })
    }

    pub(crate) fn new_api_token() -> Result<String, StoreError> {
        let mut token = [0; 32];
        rand::fill(&mut token).map_err(|_| StoreError::Encryption)?;
        Ok(URL_SAFE_NO_PAD.encode(token))
    }
}

/// The identifier of the node holding this public key (`SubjectPublicKeyInfo`,
/// DER).
pub(crate) fn node_id(public_key: &[u8]) -> String {
    cluster::hex(&digest::digest(&digest::SHA256, public_key).as_ref()[..16])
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
    /// For people.
    #[serde(default)]
    name: String,
    /// Other names and addresses the certificate is valid for.
    names: Vec<String>,
    /// Where the others reach the node, which the certificate covers too.
    #[serde(default)]
    advertised: String,
    /// Empty until the node belongs to a cluster.
    certificate: String,
}

/// Who a node is, whatever cluster it belongs to.
pub struct LocalNode {
    /// Derived from its public key, so that it cannot be claimed without it.
    pub id: String,
    /// For people.
    pub name: String,
}

/// Reads who this node is, creating its key if it has none. `name` renames it.
pub fn local_node(store: &Store, name: Option<&str>) -> Result<LocalNode, StoreError> {
    let node = read_node(store)?;
    // Not for a node alone: there is nobody to mistake it for another.
    if node.is_none() && store.nodes().nth(1).is_some() {
        return Err(StoreError::LostIdentity(NODE_FILE.into()));
    }
    let key = match &node {
        Some(node) => store.unseal(&node.key)?,
        None => KeyPair::generate().map_err(failed)?.serialize_pem(),
    };
    let public = KeyPair::from_pem(&key)
        .map_err(failed)?
        .subject_public_key_info();
    let id = node_id(&public);
    let saved = node.as_ref().map(|node| node.name.as_str());
    let name = match name.or(saved.filter(|name| !name.is_empty())) {
        Some(name) => name.to_owned(),
        None => format!("node-{}", &id[..6]),
    };
    if !is_valid_name(&name) {
        return Err(StoreError::InvalidName(name));
    }
    if saved != Some(&name) {
        let node = match node {
            Some(node) => NodeFile {
                name: name.clone(),
                // Signed again, with all a certificate holds now.
                certificate: String::new(),
                ..node
            },
            None => NodeFile {
                format: NODE_FORMAT,
                key: store.seal(&key)?,
                name: name.clone(),
                names: Vec::new(),
                advertised: String::new(),
                certificate: String::new(),
            },
        };
        write_node(store, &node)?;
    }
    Ok(LocalNode { id, name })
}

/// Refuses names a certificate cannot hold.
pub fn check_names(names: &[String]) -> Result<(), StoreError> {
    CertificateParams::new(names.to_vec())
        .map(drop)
        .map_err(failed)
}

/// What the node presents, and what it asks from clients of its API.
#[derive(Clone)]
pub struct Identity {
    /// Certificate of the cluster CA (PEM), which clients must trust.
    pub authority: String,
    /// Certificate of the node, signed by it.
    pub(crate) certificate: String,
    pub(crate) key: String,
    /// Clients send it as `Authorization: Bearer <token>`.
    pub token: String,
    /// Who the node is.
    pub node_id: String,
    /// Its name, for people.
    pub node_name: String,
}

impl Identity {
    /// Reads the identity of a node, creating the configuration and whatever is
    /// missing, and writes the files local clients use.
    ///
    /// The certificate is valid for the local machine, `names` and `advertised`.
    /// It is signed again when they change; no names keeps the previous ones.
    pub fn load_or_create(
        store: &mut Store,
        names: &[String],
        advertised: Option<&str>,
    ) -> Result<Self, StoreError> {
        store.initialize()?;
        let local = local_node(store, None)?;
        store.set_node_id(&local.id);
        let Some(mut node) = read_node(store)? else {
            return Err(StoreError::Corrupted(
                NODE_FILE.into(),
                "missing".to_owned(),
            ));
        };
        let Some(cluster) = store.cluster() else {
            return Err(StoreError::Corrupted(
                NODE_FILE.into(),
                "the configuration has no cluster".to_owned(),
            ));
        };
        let key = store.unseal(&node.key)?;
        let names = if names.is_empty() {
            node.names.clone()
        } else {
            names.to_vec()
        };
        let advertised = advertised.unwrap_or_default();
        if node.certificate.is_empty() || node.names != names || node.advertised != advertised {
            let mut all = names.clone();
            all.extend((!advertised.is_empty()).then(|| advertised.to_owned()));
            node.certificate = certify(cluster, &key, &all)?;
            node.names = names;
            node.advertised = advertised.to_owned();
            write_node(store, &node)?;
        }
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
            key,
            token: cluster.api_token.clone(),
            node_id: local.id,
            node_name: local.name,
        })
    }
}

fn write_node(store: &Store, node: &NodeFile) -> Result<(), StoreError> {
    let text = serde_json::to_string_pretty(node)
        .map_err(|e| StoreError::Corrupted(NODE_FILE.into(), e.to_string()))?;
    store.write_file(NODE_FILE, &text)
}

fn read_node(store: &Store) -> Result<Option<NodeFile>, StoreError> {
    let Some(text) = store.read_file(NODE_FILE)? else {
        return Ok(None);
    };
    let corrupted = |reason: String| StoreError::Corrupted(NODE_FILE.into(), reason);
    let node: NodeFile = serde_json::from_str(&text).map_err(|e| corrupted(e.to_string()))?;
    if node.format != NODE_FORMAT {
        return Err(StoreError::UnsupportedFormat(NODE_FILE.into(), node.format));
    }
    Ok(Some(node))
}

/// Signs a certificate for the key of the node, to serve and to connect.
fn certify(cluster: &Cluster, key: &str, names: &[String]) -> Result<String, StoreError> {
    let all: Vec<_> = defaults::API_NAMES
        .iter()
        .map(|&name| name.to_owned())
        .chain([cluster::SERVER_NAME.to_owned()])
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

//! The whole saved state as messages between nodes. Secrets travel in clear, in
//! a field of their own, so that nothing else ever holds one.

use std::collections::HashMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{Store, StoreError, Versioned};
use crate::config::{
    Config, Object, Output, Secret, Settings, SubscriptionList, Target, is_valid_name,
};
use crate::identity::Cluster;
use crate::proto::cluster;

const CLUSTER: &str = "cluster";
const NODES: &str = "nodes";
const JOIN_TOKENS: &str = "join-tokens";

/// What of [`Cluster`] is not secret.
#[derive(Serialize, Deserialize)]
struct Public {
    ca_certificate: String,
}

fn invalid(reason: impl ToString) -> StoreError {
    StoreError::Corrupted("received objects".into(), reason.to_string())
}

fn message(
    kind: &str,
    name: &str,
    version: u64,
    value: Option<&impl Serialize>,
    secrets: HashMap<String, String>,
) -> Result<cluster::Object, StoreError> {
    Ok(cluster::Object {
        key: Some(cluster::Key {
            kind: kind.to_owned(),
            name: name.to_owned(),
        }),
        version,
        value: value
            .map(serde_json::to_string)
            .transpose()
            .map_err(invalid)?,
        secrets,
    })
}

impl Store {
    /// Every object, removed ones included.
    pub(crate) fn export(&self) -> Result<Vec<cluster::Object>, StoreError> {
        let mut objects = Vec::new();
        if let Some((version, shared)) = &self.cluster {
            let public = Public {
                ca_certificate: shared.ca_certificate.clone(),
            };
            let secrets = HashMap::from([
                ("ca_key".to_owned(), shared.ca_key.clone()),
                ("api_token".to_owned(), shared.api_token.clone()),
            ]);
            objects.push(message(CLUSTER, "", *version, Some(&public), secrets)?);
        }
        self.export_kind::<Settings>(&mut objects)?;
        self.export_kind::<Target>(&mut objects)?;
        self.export_kind::<SubscriptionList>(&mut objects)?;
        self.export_kind::<Output>(&mut objects)?;
        for (id, entry) in &self.nodes {
            let value = entry.value.as_ref();
            objects.push(message(NODES, id, entry.version, value, HashMap::new())?);
        }
        for (hash, entry) in &self.join_tokens {
            let value = entry.value.as_ref();
            objects.push(message(
                JOIN_TOKENS,
                hash,
                entry.version,
                value,
                HashMap::new(),
            )?);
        }
        Ok(objects)
    }

    fn export_kind<T: Object>(&self, into: &mut Vec<cluster::Object>) -> Result<(), StoreError> {
        for ((_, name), &version) in self.versions.iter().filter(|((k, _), _)| *k == T::PATH) {
            let mut value = T::all(&self.config).get(name).cloned();
            let mut secrets = HashMap::new();
            if let Some(settings) = value.as_mut().and_then(Object::settings_mut) {
                for (field, secret) in settings.secrets_mut() {
                    if let Some(clear) = secret.expose() {
                        secrets.insert(field.to_owned(), clear.to_owned());
                        *secret = Secret::redacted();
                    }
                }
            }
            into.push(message(T::PATH, name, version, value.as_ref(), secrets)?);
        }
        Ok(())
    }

    /// Takes the state of the cluster being joined, and saves it. Only for a
    /// store which has none yet.
    pub(crate) fn import(&mut self, objects: Vec<cluster::Object>) -> Result<(), StoreError> {
        if Self::exists(&self.directory) {
            return Err(invalid("there is a configuration already"));
        }
        let mut config = Config::default();
        let mut versions = super::Versions::new();
        let mut shared = None;
        let mut nodes = super::members::Nodes::new();
        let mut join_tokens = super::members::JoinTokens::new();
        for mut object in objects {
            let cluster::Key { kind, name } = object.key.take().ok_or_else(|| invalid("no key"))?;
            let version = object.version;
            match kind.as_str() {
                CLUSTER => {
                    let public: Public = parse(&object)?.ok_or_else(|| invalid("no cluster"))?;
                    let mut secret = |field: &str| {
                        let found = object.secrets.remove(field);
                        found.ok_or_else(|| invalid(format!("no {field}")))
                    };
                    let cluster = Cluster {
                        ca_certificate: public.ca_certificate,
                        ca_key: secret("ca_key")?,
                        api_token: secret("api_token")?,
                    };
                    shared = Some((version, cluster));
                }
                NODES => {
                    let value = parse(&object)?;
                    nodes.insert(name, Versioned { version, value });
                }
                JOIN_TOKENS => {
                    let value = parse(&object)?;
                    join_tokens.insert(name, Versioned { version, value });
                }
                Settings::PATH => {
                    import_kind::<Settings>(name, object, &mut config, &mut versions)?;
                }
                Target::PATH => import_kind::<Target>(name, object, &mut config, &mut versions)?,
                SubscriptionList::PATH => {
                    import_kind::<SubscriptionList>(name, object, &mut config, &mut versions)?;
                }
                Output::PATH => import_kind::<Output>(name, object, &mut config, &mut versions)?,
                _ => return Err(invalid(format!("unknown kind {kind:?}"))),
            }
        }
        if shared.is_none() {
            return Err(invalid("no cluster"));
        }
        self.cluster = shared;
        self.nodes = nodes;
        self.join_tokens = join_tokens;
        if let Err(error) = self.save(&config, &versions) {
            self.cluster = None;
            return Err(error);
        }
        self.problems = config.problems();
        self.config = config.into();
        self.versions = versions;
        Ok(())
    }
}

fn parse<T: DeserializeOwned>(object: &cluster::Object) -> Result<Option<T>, StoreError> {
    let value = object.value.as_deref();
    value.map(serde_json::from_str).transpose().map_err(invalid)
}

fn import_kind<T: Object>(
    name: String,
    mut object: cluster::Object,
    config: &mut Config,
    versions: &mut super::Versions,
) -> Result<(), StoreError> {
    if !is_valid_name(&name) {
        return Err(StoreError::InvalidName(name));
    }
    versions.insert((T::PATH, name.clone()), object.version);
    let Some(mut value) = parse::<T>(&object)? else {
        return Ok(());
    };
    if let Some(settings) = value.settings_mut() {
        for (field, secret) in settings.secrets_mut() {
            let clear = object.secrets.remove(field);
            *secret = Secret::new(clear.ok_or_else(|| invalid(format!("no {field}")))?);
        }
    }
    T::all_mut(config).insert(name, value);
    Ok(())
}

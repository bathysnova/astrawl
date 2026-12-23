//! The saved state as messages between nodes, and how two states merge. Secrets
//! travel in clear, in a field of their own, so that nothing else ever holds one.

use std::collections::{BTreeMap, HashMap};

use aws_lc_rs::digest;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{Store, StoreError, Version, Versioned, Versions};
use crate::config::{
    Config, Object, Output, Secret, Settings, SubscriptionList, Target, is_valid_name,
};
use crate::identity::{Cluster, TOKEN_FILE};
use crate::proto::cluster;

const CLUSTER: &str = "cluster";
const NODES: &str = "nodes";
const JOIN_TOKENS: &str = "join-tokens";

/// What of [`Cluster`] is not secret.
#[derive(Serialize, Deserialize)]
struct Public {
    ca_certificate: String,
}

/// An object known to this node, whatever its kind.
struct Entry<'a> {
    kind: &'static str,
    name: &'a str,
    version: &'a Version,
    removed: bool,
}

fn invalid(reason: impl ToString) -> StoreError {
    StoreError::Corrupted("received objects".into(), reason.to_string())
}

fn key(kind: &str, name: &str) -> cluster::Key {
    cluster::Key {
        kind: kind.to_owned(),
        name: name.to_owned(),
    }
}

fn wire(version: &Version) -> cluster::Version {
    cluster::Version {
        clock: version.clock,
        node_id: version.node.clone(),
    }
}

fn read(version: Option<cluster::Version>) -> Result<Version, StoreError> {
    let version = version.ok_or_else(|| invalid("no version"))?;
    Ok(Version {
        clock: version.clock,
        node: version.node_id,
    })
}

/// Whether a version of an object replaces another: the latest wins, except for
/// nodes, whose removal is final.
fn supersedes(kind: &str, new: (&Version, bool), old: Option<(&Version, bool)>) -> bool {
    let Some(old) = old else {
        return true;
    };
    if kind == NODES && (old.1 || new.1) {
        return !old.1;
    }
    new.0 > old.0
}

impl Store {
    /// Every key and version, removed objects included, in a fixed order.
    fn entries(&self) -> impl Iterator<Item = Entry<'_>> {
        let cluster = self.cluster.iter().map(|(version, _)| Entry {
            kind: CLUSTER,
            name: "",
            version,
            removed: false,
        });
        let config = self.versions.iter().map(|((kind, name), version)| Entry {
            kind,
            name,
            version,
            removed: !self.holds(kind, name),
        });
        let nodes = self.nodes.iter().map(|(name, entry)| Entry {
            kind: NODES,
            name,
            version: &entry.version,
            removed: entry.value.is_none(),
        });
        let tokens = self.join_tokens.iter().map(|(name, entry)| Entry {
            kind: JOIN_TOKENS,
            name,
            version: &entry.version,
            removed: entry.value.is_none(),
        });
        cluster.chain(config).chain(nodes).chain(tokens)
    }

    fn holds(&self, kind: &str, name: &str) -> bool {
        let config = &self.config;
        match kind {
            Settings::PATH => config.templates.contains_key(name),
            Target::PATH => config.targets.contains_key(name),
            SubscriptionList::PATH => config.subscription_lists.contains_key(name),
            Output::PATH => config.outputs.contains_key(name),
            _ => false,
        }
    }

    /// The highest clock of any object.
    pub(crate) fn clock(&self) -> u64 {
        self.entries().map(|e| e.version.clock).max().unwrap_or(0)
    }

    /// Every object, removed ones included.
    pub(crate) fn export(&self) -> Result<Vec<cluster::Object>, StoreError> {
        self.entries().map(|e| self.message(&e)).collect()
    }

    /// The objects written by this node after `clock`.
    pub(crate) fn written_since(&self, clock: u64) -> Result<Vec<cluster::Object>, StoreError> {
        self.entries()
            .filter(|e| e.version.clock > clock && e.version.node == self.node_id)
            .map(|e| self.message(&e))
            .collect()
    }

    /// The objects of these keys which are known.
    pub(crate) fn export_keys(
        &self,
        keys: &[cluster::Key],
    ) -> Result<Vec<cluster::Object>, StoreError> {
        let keys: std::collections::HashSet<_> = keys
            .iter()
            .map(|k| (k.kind.as_str(), k.name.as_str()))
            .collect();
        self.entries()
            .filter(|e| keys.contains(&(e.kind, e.name)))
            .map(|e| self.message(&e))
            .collect()
    }

    /// Equal for two nodes holding the same versions.
    pub(crate) fn digest(&self) -> Vec<u8> {
        let mut context = digest::Context::new(&digest::SHA256);
        for e in self.entries() {
            let line = format!("{}/{} {}\n", e.kind, e.name, e.version);
            context.update(line.as_bytes());
        }
        context.finish().as_ref().to_vec()
    }

    /// Every key with its version, to compare with another node.
    pub(crate) fn versions(&self) -> Vec<cluster::VersionedKey> {
        self.entries()
            .map(|e| cluster::VersionedKey {
                key: Some(key(e.kind, e.name)),
                version: Some(wire(e.version)),
                removed: e.removed,
            })
            .collect()
    }

    /// Compares with what another node holds: the objects it lacks, and the keys
    /// of those this one lacks.
    pub(crate) fn difference(
        &self,
        theirs: Vec<cluster::VersionedKey>,
    ) -> Result<(Vec<cluster::Object>, Vec<cluster::Key>), StoreError> {
        let mut theirs: BTreeMap<_, _> = theirs
            .into_iter()
            .map(|entry| {
                let key = entry.key.ok_or_else(|| invalid("no key"))?;
                Ok(((key.kind, key.name), (read(entry.version)?, entry.removed)))
            })
            .collect::<Result<_, StoreError>>()?;
        let mut objects = Vec::new();
        let mut wanted = Vec::new();
        for e in self.entries() {
            let other = theirs.remove(&(e.kind.to_owned(), e.name.to_owned()));
            let mine = (e.version, e.removed);
            let other = other.as_ref().map(|(version, removed)| (version, *removed));
            if supersedes(e.kind, mine, other) {
                objects.push(self.message(&e)?);
            } else if other.is_some_and(|other| supersedes(e.kind, other, Some(mine))) {
                wanted.push(key(e.kind, e.name));
            }
        }
        wanted.extend(theirs.into_keys().map(|(kind, name)| key(&kind, &name)));
        Ok((objects, wanted))
    }

    fn message(&self, entry: &Entry<'_>) -> Result<cluster::Object, StoreError> {
        let mut secrets = HashMap::new();
        let value = match entry.kind {
            CLUSTER => self
                .cluster
                .as_ref()
                .map(|(_, shared)| {
                    secrets.insert("ca_key".to_owned(), shared.ca_key.clone());
                    secrets.insert("api_token".to_owned(), shared.api_token.clone());
                    json(&Public {
                        ca_certificate: shared.ca_certificate.clone(),
                    })
                })
                .transpose()?,
            NODES => present(&self.nodes, entry.name)?,
            JOIN_TOKENS => present(&self.join_tokens, entry.name)?,
            Settings::PATH => self.value::<Settings>(entry.name, &mut secrets)?,
            Target::PATH => self.value::<Target>(entry.name, &mut secrets)?,
            SubscriptionList::PATH => self.value::<SubscriptionList>(entry.name, &mut secrets)?,
            Output::PATH => self.value::<Output>(entry.name, &mut secrets)?,
            kind => return Err(invalid(format!("unknown kind {kind:?}"))),
        };
        Ok(cluster::Object {
            key: Some(key(entry.kind, entry.name)),
            version: Some(wire(entry.version)),
            value,
            secrets,
        })
    }

    /// The JSON of a configuration object, its secrets moved to `secrets`.
    fn value<T: Object>(
        &self,
        name: &str,
        secrets: &mut HashMap<String, String>,
    ) -> Result<Option<String>, StoreError> {
        let Some(mut value) = T::all(&self.config).get(name).cloned() else {
            return Ok(None);
        };
        if let Some(settings) = value.settings_mut() {
            for (field, secret) in settings.secrets_mut() {
                if let Some(clear) = secret.expose() {
                    secrets.insert(field.to_owned(), clear.to_owned());
                    *secret = Secret::redacted();
                }
            }
        }
        json(&value).map(Some)
    }

    /// Takes what is newer than what is here, and saves it. Returns whether
    /// anything was. The order in which objects arrive does not matter, and
    /// nothing is refused for breaking the configuration: nodes would diverge.
    pub(crate) fn merge(&mut self, objects: Vec<cluster::Object>) -> Result<bool, StoreError> {
        let mut config = Config::clone(&self.config);
        let mut versions = self.versions.clone();
        let before = (
            self.cluster.clone(),
            self.nodes.clone(),
            self.join_tokens.clone(),
        );
        let merged = objects.into_iter().try_fold(false, |changed, object| {
            Ok::<_, StoreError>(self.take(object, &mut config, &mut versions)? || changed)
        });
        let saved = match merged {
            Ok(true) => self.save(&config, &versions).map(|()| true),
            other => other,
        };
        let changed = match saved {
            Ok(changed) => changed,
            Err(error) => {
                (self.cluster, self.nodes, self.join_tokens) = before;
                return Err(error);
            }
        };
        if changed {
            self.problems = config.problems();
            self.config = config.into();
            self.versions = versions;
            self.write_token()?;
        }
        Ok(changed)
    }

    /// Takes the state of the cluster being joined. Only for a store which has
    /// none yet.
    pub(crate) fn import(&mut self, objects: Vec<cluster::Object>) -> Result<(), StoreError> {
        if Self::exists(&self.directory) {
            return Err(invalid("there is a configuration already"));
        }
        let shared = |o: &cluster::Object| o.key.as_ref().is_some_and(|k| k.kind == CLUSTER);
        if !objects.iter().any(shared) {
            return Err(invalid("no cluster"));
        }
        self.merge(objects).map(drop)
    }

    /// Keeps the copy of the API token for local clients up to date.
    pub(super) fn write_token(&self) -> Result<(), StoreError> {
        match &self.cluster {
            Some((_, shared)) => self.write_file(TOKEN_FILE, &shared.api_token),
            None => Ok(()),
        }
    }

    /// Applies one object to the state being built, if it is newer.
    fn take(
        &mut self,
        mut object: cluster::Object,
        config: &mut Config,
        versions: &mut Versions,
    ) -> Result<bool, StoreError> {
        let cluster::Key { kind, name } = object.key.take().ok_or_else(|| invalid("no key"))?;
        let version = read(object.version.take())?;
        let new = (&version, object.value.is_none());
        match kind.as_str() {
            CLUSTER => {
                let old = self.cluster.as_ref().map(|(version, _)| (version, false));
                if !supersedes(CLUSTER, new, old) {
                    return Ok(false);
                }
                let public: Public = parse(&object)?.ok_or_else(|| invalid("no cluster"))?;
                let mut secret = |field: &str| {
                    let found = object.secrets.remove(field);
                    found.ok_or_else(|| invalid(format!("no {field}")))
                };
                let shared = Cluster {
                    ca_certificate: public.ca_certificate,
                    ca_key: secret("ca_key")?,
                    api_token: secret("api_token")?,
                };
                self.cluster = Some((version, shared));
                Ok(true)
            }
            NODES => take_entry(&mut self.nodes, NODES, name, &object, version),
            JOIN_TOKENS => take_entry(&mut self.join_tokens, JOIN_TOKENS, name, &object, version),
            Settings::PATH => take_object::<Settings>(name, object, version, config, versions),
            Target::PATH => take_object::<Target>(name, object, version, config, versions),
            SubscriptionList::PATH => {
                take_object::<SubscriptionList>(name, object, version, config, versions)
            }
            Output::PATH => take_object::<Output>(name, object, version, config, versions),
            _ => Err(invalid(format!("unknown kind {kind:?}"))),
        }
    }
}

fn json(value: &impl Serialize) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(invalid)
}

fn present<T: Serialize>(
    entries: &BTreeMap<String, Versioned<T>>,
    name: &str,
) -> Result<Option<String>, StoreError> {
    let value = entries.get(name).and_then(|entry| entry.value.as_ref());
    value.map(json).transpose()
}

fn parse<T: DeserializeOwned>(object: &cluster::Object) -> Result<Option<T>, StoreError> {
    let value = object.value.as_deref();
    value.map(serde_json::from_str).transpose().map_err(invalid)
}

fn take_entry<T: DeserializeOwned>(
    entries: &mut BTreeMap<String, Versioned<T>>,
    kind: &str,
    name: String,
    object: &cluster::Object,
    version: Version,
) -> Result<bool, StoreError> {
    let old = entries.get(&name);
    let old = old.map(|entry| (&entry.version, entry.value.is_none()));
    if !supersedes(kind, (&version, object.value.is_none()), old) {
        return Ok(false);
    }
    let value = parse(object)?;
    entries.insert(name, Versioned { version, value });
    Ok(true)
}

fn take_object<T: Object>(
    name: String,
    mut object: cluster::Object,
    version: Version,
    config: &mut Config,
    versions: &mut Versions,
) -> Result<bool, StoreError> {
    if !is_valid_name(&name) {
        return Err(StoreError::InvalidName(name));
    }
    let slot = (T::PATH, name.clone());
    if versions.get(&slot).is_some_and(|old| *old >= version) {
        return Ok(false);
    }
    versions.insert(slot, version);
    let Some(mut value) = parse::<T>(&object)? else {
        T::all_mut(config).remove(&name);
        return Ok(true);
    };
    if let Some(settings) = value.settings_mut() {
        for (field, secret) in settings.secrets_mut() {
            let clear = object.secrets.remove(field);
            *secret = Secret::new(clear.ok_or_else(|| invalid(format!("no {field}")))?);
        }
    }
    T::all_mut(config).insert(name, value);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    struct Replica {
        _directory: TempDir,
        store: Store,
    }

    impl Replica {
        fn empty(node: &str) -> Self {
            let directory = TempDir::new();
            let mut store = Store::open(directory.path(), None).expect("store");
            store.set_node_id(node);
            Self {
                _directory: directory,
                store,
            }
        }

        fn new(node: &str) -> Self {
            let mut replica = Self::empty(node);
            replica.store.initialize().expect("initialize");
            replica
        }

        /// A second node holding all this one does.
        fn copy(&self, node: &str) -> Self {
            let mut copy = Self::empty(node);
            let objects = self.store.export().expect("export");
            copy.store.import(objects).expect("import");
            copy
        }

        fn add_output(&mut self, name: &str) {
            let name = name.to_owned();
            self.store
                .update(|config| {
                    config.outputs.insert(name, Output::Stdout);
                })
                .expect("saved");
        }

        fn remove_output(&mut self, name: &str) {
            self.store
                .update(|config| {
                    config.outputs.remove(name);
                })
                .expect("saved");
        }
    }

    /// What `from` holds and `to` lacks goes to `to`, and the other way round.
    fn synchronise(from: &mut Replica, to: &mut Replica) {
        let (objects, wanted) = from
            .store
            .difference(to.store.versions())
            .expect("difference");
        to.store.merge(objects).expect("merge");
        let back = to.store.export_keys(&wanted).expect("export");
        from.store.merge(back).expect("merge");
    }

    #[test]
    fn two_nodes_end_up_alike_with_the_latest_of_each_object() {
        let mut first = Replica::new("a");
        first.add_output("kept");
        first.add_output("removed");
        let mut second = first.copy("b");
        second.remove_output("removed");
        second.add_output("new");
        first.add_output("other");

        synchronise(&mut first, &mut second);

        assert_eq!(first.store.digest(), second.store.digest());
        assert_eq!(first.store.config().outputs, second.store.config().outputs);
        let outputs: Vec<_> = first.store.config().outputs.keys().collect();
        assert_eq!(outputs, ["kept", "new", "other"]);
    }

    #[test]
    fn the_order_and_repetition_of_objects_do_not_matter() {
        let mut source = Replica::new("a");
        source.add_output("one");
        let early = source.store.export().expect("export");
        source.remove_output("one");
        source.add_output("two");
        let late = source.store.export().expect("export");

        let mut replica = Replica::empty("b");
        replica.store.import(late.clone()).expect("import");
        let before = replica.store.digest();
        assert!(!replica.store.merge(early).expect("merge"));
        assert!(!replica.store.merge(late).expect("merge"));

        assert_eq!(replica.store.digest(), before);
        assert_eq!(
            replica.store.config().outputs,
            source.store.config().outputs
        );
    }

    #[test]
    fn a_removed_node_never_comes_back() {
        let member = |name: &str| crate::store::Member {
            name: name.to_owned(),
            address: "127.0.0.1:1".to_owned(),
            software: "test".to_owned(),
            level: 1,
        };
        let mut first = Replica::new("a");
        first
            .store
            .set_node("gone", Some(member("c")))
            .expect("set");
        let mut second = first.copy("b");
        first.store.set_node("gone", None).expect("removed");
        // Written after the removal, by a node which had not heard of it.
        second
            .store
            .set_node("gone", Some(member("d")))
            .expect("set");
        second
            .store
            .set_node("gone", Some(member("e")))
            .expect("set");

        synchronise(&mut second, &mut first);

        assert_eq!(first.store.node("gone"), Some(None));
        assert_eq!(second.store.node("gone"), Some(None));
        assert_eq!(first.store.digest(), second.store.digest());
    }

    #[test]
    fn a_later_write_has_a_later_version_whatever_the_clock_says() {
        let mut first = Replica::new("a");
        first.add_output("one");
        let ahead = first.store.clock() + (3_600_000 << 16);
        let mut objects = first
            .store
            .export_keys(&[key(Output::PATH, "one")])
            .expect("export");
        objects[0].version.as_mut().expect("version").clock = ahead;
        first.store.merge(objects).expect("merge");

        first.remove_output("one");

        assert!(first.store.clock() > ahead);
    }
}

//! The saved state as messages between nodes, and how two states merge. Secrets
//! travel in clear, in a field of their own, so that nothing else ever holds one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use aws_lc_rs::digest;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{CLUSTER, JOIN_TOKENS, NODES, State, Store, StoreError, Version};
use crate::config::{
    Config, Object, Output, Secret, Settings, SubscriptionList, Target, is_valid_name,
};
use crate::identity::{Cluster, TOKEN_FILE};
use crate::proto::cluster;

/// What of [`Cluster`] is not secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Whether a version of an object replaces another: the latest wins, except that
/// the removal of a node is final.
fn supersedes(kind: &str, new: (&Version, bool), old: Option<(&Version, bool)>) -> bool {
    let Some(old) = old else {
        return true;
    };
    // Between two removals the latest wins too, or each side would keep its own.
    if kind == NODES && old.1 != new.1 {
        return new.1;
    }
    new.0 > old.0
}

impl Store {
    /// Every key and version, removed objects included, in a fixed order.
    fn entries(&self) -> impl Iterator<Item = Entry<'_>> {
        let versions = self.state.versions.iter();
        versions.map(|((kind, name), version)| Entry {
            kind,
            name,
            version,
            removed: !self.holds(kind, name),
        })
    }

    fn holds(&self, kind: &str, name: &str) -> bool {
        let state = &self.state;
        match kind {
            CLUSTER => state.cluster.is_some(),
            NODES => state.nodes.contains_key(name),
            JOIN_TOKENS => state.join_tokens.contains_key(name),
            Settings::PATH => state.config.templates.contains_key(name),
            Target::PATH => state.config.targets.contains_key(name),
            SubscriptionList::PATH => state.config.subscription_lists.contains_key(name),
            Output::PATH => state.config.outputs.contains_key(name),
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
        self.digest.get_or_init(|| self.compute_digest()).clone()
    }

    fn compute_digest(&self) -> Vec<u8> {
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
                .state
                .cluster
                .as_ref()
                .map(|shared| {
                    secrets.insert("ca_key".to_owned(), shared.ca_key.clone());
                    secrets.insert("api_token".to_owned(), shared.api_token.clone());
                    json(&Public {
                        ca_certificate: shared.ca_certificate.clone(),
                    })
                })
                .transpose()?,
            NODES => self.state.nodes.get(entry.name).map(json).transpose()?,
            JOIN_TOKENS => self
                .state
                .join_tokens
                .get(entry.name)
                .map(json)
                .transpose()?,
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
        let Some(mut value) = T::all(self.config()).get(name).cloned() else {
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
    ///
    /// An object which cannot be read, such as one of a newer version, is left
    /// aside and reported once; it is asked for again at each synchronisation.
    pub(crate) fn merge(&mut self, objects: Vec<cluster::Object>) -> Result<bool, StoreError> {
        let mut next = self.state.clone();
        let mut changed = false;
        for object in objects {
            let label = object
                .key
                .as_ref()
                .map(|k| format!("{}/{}", k.kind, k.name));
            match take(&mut next, object) {
                Ok(taken) => changed |= taken,
                Err(error) => {
                    let label = label.unwrap_or_default();
                    if self.skipped.insert(label.clone()) {
                        eprintln!("warning: {label} of another node is left aside: {error}");
                    }
                }
            }
        }
        if changed {
            self.commit(next)?;
            self.refresh_token();
        }
        Ok(changed)
    }

    /// Takes the state of the cluster being joined, entirely or not at all. Only
    /// for a store which has none yet.
    pub(crate) fn import(&mut self, objects: Vec<cluster::Object>) -> Result<(), StoreError> {
        if Self::exists(&self.directory) {
            return Err(invalid("there is a configuration already"));
        }
        let mut next = self.state.clone();
        for object in objects {
            take(&mut next, object)?;
        }
        if next.cluster.is_none() {
            return Err(invalid("no cluster"));
        }
        self.commit(next)?;
        self.refresh_token();
        Ok(())
    }

    /// Keeps the copy of the API token for local clients up to date. The token is
    /// saved whether or not this works, so a failure is only reported.
    pub(super) fn refresh_token(&self) {
        if let Some(shared) = &self.state.cluster
            && let Err(error) = self.write_file(TOKEN_FILE, &shared.api_token)
        {
            eprintln!("warning: the API token file was not updated: {error}");
        }
    }
}

/// Applies one object to a state being built, if it is newer. Changes nothing
/// when it fails.
fn take(state: &mut State, mut object: cluster::Object) -> Result<bool, StoreError> {
    let cluster::Key { kind, name } = object.key.take().ok_or_else(|| invalid("no key"))?;
    let kind = [
        CLUSTER,
        NODES,
        JOIN_TOKENS,
        Settings::PATH,
        Target::PATH,
        SubscriptionList::PATH,
        Output::PATH,
    ]
    .into_iter()
    .find(|known| *known == kind)
    .ok_or_else(|| invalid(format!("unknown kind {kind:?}")))?;
    let version = read(object.version.take())?;
    let slot = (kind, name);
    let old = state.versions.get(&slot);
    // Only nodes care about removals: theirs are final.
    let removed = kind == NODES && old.is_some() && !state.nodes.contains_key(&slot.1);
    let new = (&version, object.value.is_none());
    if !supersedes(kind, new, old.map(|old| (old, removed))) {
        return Ok(false);
    }
    let name = slot.1.clone();
    match kind {
        CLUSTER => {
            let public: Public = parse(&object)?.ok_or_else(|| invalid("no cluster"))?;
            let mut secret = |field: &str| {
                let found = object.secrets.remove(field);
                found.ok_or_else(|| invalid(format!("no {field}")))
            };
            state.cluster = Some(Cluster {
                ca_certificate: public.ca_certificate,
                ca_key: secret("ca_key")?,
                api_token: secret("api_token")?,
            });
        }
        NODES => put(&mut state.nodes, name, parse(&object)?),
        JOIN_TOKENS => put(&mut state.join_tokens, name, parse(&object)?),
        Settings::PATH => take_object::<Settings>(name, object, &mut state.config)?,
        Target::PATH => take_object::<Target>(name, object, &mut state.config)?,
        SubscriptionList::PATH => {
            take_object::<SubscriptionList>(name, object, &mut state.config)?;
        }
        _ => take_object::<Output>(name, object, &mut state.config)?,
    }
    state.versions.insert(slot, version);
    Ok(true)
}

fn json(value: &impl Serialize) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(invalid)
}

fn parse<T: DeserializeOwned>(object: &cluster::Object) -> Result<Option<T>, StoreError> {
    let value = object.value.as_deref();
    value.map(serde_json::from_str).transpose().map_err(invalid)
}

/// Sets or removes an entry.
fn put<T>(entries: &mut BTreeMap<String, T>, name: String, value: Option<T>) {
    match value {
        Some(value) => entries.insert(name, value),
        None => entries.remove(&name),
    };
}

fn take_object<T: Object>(
    name: String,
    mut object: cluster::Object,
    config: &mut Arc<Config>,
) -> Result<(), StoreError> {
    if !is_valid_name(&name) {
        return Err(StoreError::InvalidName(name));
    }
    let mut value = parse::<T>(&object)?;
    if let Some(settings) = value.as_mut().and_then(T::settings_mut) {
        for (field, secret) in settings.secrets_mut() {
            let clear = object.secrets.remove(field);
            *secret = Secret::new(clear.ok_or_else(|| invalid(format!("no {field}")))?);
        }
    }
    put(T::all_mut(Arc::make_mut(config)), name, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn an_unreadable_object_does_not_hold_the_others_back() {
        let mut source = Replica::new("a");
        source.add_output("one");
        source.add_output("strange");
        source.add_output("two");
        let mut objects = source.store.export().expect("export");
        for object in &mut objects {
            if object.key.as_ref().is_some_and(|k| k.name == "strange") {
                object.value = Some("\"of a later version\"".to_owned());
            }
        }

        let mut replica = Replica::empty("b");
        replica.store.merge(objects).expect("merge");

        let outputs: Vec<_> = replica.store.config().outputs.keys().collect();
        assert_eq!(outputs, ["one", "two"]);
        let (_, wanted) = replica
            .store
            .difference(source.store.versions())
            .expect("difference");
        assert_eq!(wanted, [key(Output::PATH, "strange")]);
    }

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
    fn two_removals_of_one_node_end_up_alike() {
        let member = crate::store::Member {
            name: "c".to_owned(),
            address: "127.0.0.1:1".to_owned(),
            software: "test".to_owned(),
            level: 1,
        };
        let mut first = Replica::new("a");
        first.store.set_node("gone", Some(member)).expect("set");
        let mut second = first.copy("b");
        first.store.set_node("gone", None).expect("removed");
        second.store.set_node("gone", None).expect("removed");

        synchronise(&mut first, &mut second);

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

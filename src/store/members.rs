//! The nodes of the cluster and the tokens to join it: replicated like the
//! configuration, without being part of it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Store, StoreError, Versioned};
use crate::time::now_millis;

/// A node of the cluster, as the others know it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Member {
    /// For people; unique among the nodes.
    pub name: String,
    /// Where other nodes reach it, as `host:port`. Empty if it does not listen.
    pub address: String,
    /// Version of its binary.
    pub software: String,
    /// Protocol level it speaks.
    pub level: u32,
}

/// Members by node identifier.
pub(super) type Nodes = BTreeMap<String, Versioned<Member>>;
/// Expiry, in milliseconds since the Unix epoch, by hexadecimal hash of the
/// secret of the token.
pub(super) type JoinTokens = BTreeMap<String, Versioned<u64>>;

/// Sets or removes an entry, and tells whether that changed anything.
fn set<T: Clone + PartialEq>(
    entries: &mut BTreeMap<String, Versioned<T>>,
    key: &str,
    value: Option<T>,
) -> bool {
    let old = entries.get(key);
    if old.and_then(|entry| entry.value.as_ref()) == value.as_ref() {
        return false;
    }
    let version = old.map_or(0, |entry| entry.version + 1).max(now_millis());
    entries.insert(key.to_owned(), Versioned { version, value });
    true
}

fn present<T>(entries: &BTreeMap<String, Versioned<T>>) -> impl Iterator<Item = (&String, &T)> {
    entries
        .iter()
        .filter_map(|(key, entry)| Some((key, entry.value.as_ref()?)))
}

impl Store {
    /// Every node not removed, by identifier.
    pub fn nodes(&self) -> impl Iterator<Item = (&String, &Member)> {
        present(&self.nodes)
    }

    /// Every token not revoked, as the hash of its secret and its expiry.
    pub fn join_tokens(&self) -> impl Iterator<Item = (&String, u64)> {
        present(&self.join_tokens).map(|(hash, &expiry)| (hash, expiry))
    }

    /// Adds, changes or removes a node, and saves.
    pub fn set_node(&mut self, id: &str, member: Option<Member>) -> Result<(), StoreError> {
        let before = self.nodes.clone();
        if !set(&mut self.nodes, id, member) {
            return Ok(());
        }
        self.save(&self.config, &self.versions)
            .inspect_err(|_| self.nodes = before)
    }

    /// Adds or revokes a join token, and saves.
    pub fn set_join_token(&mut self, hash: &str, expiry: Option<u64>) -> Result<(), StoreError> {
        let before = self.join_tokens.clone();
        if !set(&mut self.join_tokens, hash, expiry) {
            return Ok(());
        }
        self.save(&self.config, &self.versions)
            .inspect_err(|_| self.join_tokens = before)
    }
}

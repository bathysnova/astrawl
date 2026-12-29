//! The nodes of the cluster and the tokens to join it: replicated like the
//! configuration, without being part of it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{JOIN_TOKENS, NODES, State, Store, StoreError};

/// A node of the cluster, as the others know it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

impl Store {
    /// Every node not removed, by identifier.
    pub fn nodes(&self) -> impl Iterator<Item = (&String, &Member)> {
        self.state.nodes.iter()
    }

    /// The node of this identifier: `None` if unknown, `Some(None)` if removed.
    pub fn node(&self, id: &str) -> Option<Option<&Member>> {
        let slot = (NODES, id.to_owned());
        let known = self.state.versions.contains_key(&slot);
        known.then(|| self.state.nodes.get(id))
    }

    /// Every token not revoked, as the hash of its secret and its expiry.
    pub fn join_tokens(&self) -> impl Iterator<Item = (&String, u64)> {
        let tokens = self.state.join_tokens.iter();
        tokens.map(|(hash, &expiry)| (hash, expiry))
    }

    /// Adds, changes or removes a node, and saves. A removal is final.
    pub fn set_node(&mut self, id: &str, member: Option<Member>) -> Result<(), StoreError> {
        if member.is_some() && self.node(id) == Some(None) {
            return Err(StoreError::RemovedNode);
        }
        self.set(NODES, id, member, |state| &mut state.nodes)
    }

    /// Removes a node and revokes every join token, as it may know them, in one
    /// change.
    pub fn remove_node(&mut self, id: &str) -> Result<(), StoreError> {
        let mut next = self.state.clone();
        let version = self.next_version();
        for token in std::mem::take(&mut next.join_tokens).into_keys() {
            next.versions.insert((JOIN_TOKENS, token), version.clone());
        }
        next.nodes.remove(id);
        next.versions.insert((NODES, id.to_owned()), version);
        self.commit(next)
    }

    /// Adds or revokes a join token, and saves.
    pub fn set_join_token(&mut self, hash: &str, expiry: Option<u64>) -> Result<(), StoreError> {
        self.set(JOIN_TOKENS, hash, expiry, |state| &mut state.join_tokens)
    }

    /// Sets or removes an entry, and saves if that changed anything.
    fn set<T: PartialEq>(
        &mut self,
        kind: &'static str,
        key: &str,
        value: Option<T>,
        entries: fn(&mut State) -> &mut BTreeMap<String, T>,
    ) -> Result<(), StoreError> {
        let mut next = self.state.clone();
        let entries = entries(&mut next);
        if entries.get(key) == value.as_ref() {
            return Ok(());
        }
        match value {
            Some(value) => entries.insert(key.to_owned(), value),
            None => entries.remove(key),
        };
        let version = self.next_version();
        next.versions.insert((kind, key.to_owned()), version);
        self.commit(next)
    }
}

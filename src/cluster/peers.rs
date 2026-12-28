//! The other nodes, seen from this one: writes are pushed to them at once, and
//! a periodic synchronisation repairs whatever a push missed.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};

use serde::Serialize;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout_at};
use tonic::transport::Channel;
use tonic::{Code, Status};

use super::tls;
use crate::collect::describe;
use crate::defaults;
use crate::node::{Node, lock};
use crate::proto::cluster::cluster_client::ClusterClient;
use crate::proto::cluster::{Object, PushRequest, SyncRequest};
use crate::store::Store;
use crate::time::now_millis;

/// A node which did not confirm a write. It gets it at its next synchronisation.
#[derive(Debug, Clone, Serialize)]
pub struct Missing {
    /// Name of the node.
    pub node: String,
    /// Why it did not confirm.
    pub reason: String,
}

#[derive(Clone)]
struct Peer {
    id: String,
    name: String,
    address: String,
}

pub(crate) struct Peers {
    /// Weak, as the node holds this too.
    node: Weak<Node>,
    id: String,
    /// Certificate chain and key this node presents.
    chain: String,
    key: String,
    authority: [u8; 32],
    /// By node identifier, with the address they lead to.
    channels: Mutex<HashMap<String, (String, Channel)>>,
    /// Nodes whose last call failed, with whether they called since. Writes do
    /// not wait for those which did not.
    unreachable: Mutex<HashMap<String, bool>>,
    /// Set to synchronise with every node at once.
    pub(super) wake: Notify,
}

impl Peers {
    pub(super) fn new(
        node: &Arc<Node>,
        id: &str,
        chain: String,
        key: String,
        authority: [u8; 32],
    ) -> Self {
        Self {
            node: Arc::downgrade(node),
            id: id.to_owned(),
            chain,
            key,
            authority,
            channels: Mutex::default(),
            unreachable: Mutex::default(),
            wake: Notify::new(),
        }
    }

    /// The other nodes, including those which cannot be called.
    fn list(&self) -> Vec<Peer> {
        let Some(node) = self.node.upgrade() else {
            return Vec::new();
        };
        node.read(|store| {
            store
                .nodes()
                .filter(|(id, _)| **id != self.id)
                .map(|(id, member)| Peer {
                    id: id.clone(),
                    name: member.name.clone(),
                    address: member.address.clone(),
                })
                .collect()
        })
    }

    /// The other nodes which can be called.
    fn callable(&self) -> Vec<Peer> {
        let mut peers = self.list();
        peers.retain(|peer| !peer.address.is_empty());
        peers
    }

    fn client(&self, peer: &Peer) -> Result<ClusterClient<Channel>, Status> {
        let mut channels = lock(&self.channels);
        let known = channels.get(&peer.id);
        let channel = match known.filter(|(address, _)| *address == peer.address) {
            Some((_, channel)) => channel.clone(),
            None => {
                let identity = Some((self.chain.as_str(), self.key.as_str()));
                let endpoint =
                    tls::channel(&peer.address, self.authority, Some(&peer.id), identity)
                        .map_err(|e| Status::unavailable(describe(&e)))?;
                let channel = endpoint.connect_lazy();
                channels.insert(peer.id.clone(), (peer.address.clone(), channel.clone()));
                channel
            }
        };
        Ok(ClusterClient::new(channel)
            .max_decoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE)
            .max_encoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE))
    }

    /// Remembers whether a node answers, and says so when that changes.
    fn answered(&self, peer: &Peer, failure: Option<&Status>) {
        let removed = failure.is_some_and(|status| status.code() == Code::PermissionDenied);
        if removed && let Some(node) = self.node.upgrade() {
            // Only a member refuses like this, and only a removed node.
            node.set_removed();
        }
        let mut unreachable = lock(&self.unreachable);
        match failure {
            Some(status) => {
                if unreachable.insert(peer.id.clone(), false).is_none() {
                    let (name, address) = (&peer.name, &peer.address);
                    eprintln!("node {name} ({address}): {}", describe(status));
                }
            }
            None => {
                if unreachable.remove(&peer.id).is_some() {
                    eprintln!("node {}: answering again", peer.name);
                }
            }
        }
    }

    /// A node which calls may be back: the next write waits for it again. That
    /// it calls does not tell that it can be called, so nothing is said yet.
    pub(super) fn heard(&self, id: &str) {
        if let Some(called) = lock(&self.unreachable).get_mut(id) {
            *called = true;
        }
    }

    /// Identifiers of the nodes whose last call failed, and which did not call
    /// since.
    pub(crate) fn unreachable(&self) -> HashSet<String> {
        let unreachable = lock(&self.unreachable);
        let silent = unreachable.iter().filter(|(_, called)| !**called);
        silent.map(|(id, _)| id.clone()).collect()
    }

    /// Whether the node of this identifier answers a call now.
    pub(crate) async fn answers(self: &Arc<Self>, id: &str) -> bool {
        match self.callable().into_iter().find(|peer| peer.id == id) {
            Some(peer) => self.synchronise(&peer).await.is_ok(),
            None => false,
        }
    }

    async fn push_to(&self, peer: &Peer, objects: Vec<Object>) -> Result<(), Status> {
        let pushed = match self.client(peer) {
            Ok(mut client) => client.push(PushRequest { objects }).await.map(drop),
            Err(status) => Err(status),
        };
        self.answered(peer, pushed.as_ref().err());
        pushed
    }

    /// Sends objects to every node, and waits for them a moment. Returns those
    /// which did not confirm.
    pub(crate) async fn push(
        self: &Arc<Self>,
        objects: Vec<Object>,
        except: Option<&str>,
    ) -> Vec<Missing> {
        let deadline = Instant::now() + defaults::PUSH_WAIT;
        let sent: Vec<_> = self
            .list()
            .into_iter()
            .filter(|peer| Some(peer.id.as_str()) != except)
            .map(|peer| {
                let down = lock(&self.unreachable).get(&peer.id) == Some(&false);
                let call = (!peer.address.is_empty()).then(|| {
                    let (peers, objects, to) = (self.clone(), objects.clone(), peer.clone());
                    tokio::spawn(async move { peers.push_to(&to, objects).await })
                });
                (peer, down, call)
            })
            .collect();
        let mut missing = Vec::new();
        for (peer, down, call) in sent {
            let reason = match call {
                None => Some("does not listen for others".to_owned()),
                Some(_) if down => Some("unreachable".to_owned()),
                Some(call) => match timeout_at(deadline, call).await {
                    Ok(Ok(Ok(()))) => None,
                    Ok(Ok(Err(status))) => Some(describe(&status)),
                    Ok(Err(_)) | Err(_) => {
                        // The call goes on, and tells if it succeeds. Until
                        // then, later writes are not slowed down.
                        let late = Status::deadline_exceeded("no answer in time");
                        self.answered(&peer, Some(&late));
                        Some(late.message().to_owned())
                    }
                },
            };
            missing.extend(reason.map(|reason| Missing {
                node: peer.name,
                reason,
            }));
        }
        missing
    }

    /// Reads the store of the node, unless it is gone.
    fn read<T>(&self, read: impl FnOnce(&Store) -> T) -> Option<T> {
        self.node.upgrade().map(|node| node.read(read))
    }

    /// Exchanges with one node whatever either of them lacks.
    ///
    /// The node is not held during the calls: stopping it must release its data
    /// directory, however long the other one takes to answer.
    async fn synchronise(self: &Arc<Self>, peer: &Peer) -> Result<(), Status> {
        let mut client = self.client(peer)?;
        let Some(digest) = self.read(Store::digest) else {
            return Ok(());
        };
        let request = |versions| SyncRequest {
            digest: digest.clone(),
            now: now_millis(),
            versions,
        };
        let answer = client.sync(request(Vec::new())).await?.into_inner();
        let skew = now_millis().abs_diff(answer.now);
        if u128::from(skew) > defaults::CLOCK_WARNING.as_millis() {
            eprintln!(
                "node {}: the clocks differ by {} s, which decides unfairly between changes",
                peer.name,
                skew / 1000
            );
        }
        if answer.same {
            return Ok(());
        }
        let Some(versions) = self.read(Store::versions) else {
            return Ok(());
        };
        let answer = client.sync(request(versions)).await?.into_inner();
        let failed = |e: String| Status::internal(e);
        let Some(node) = self.node.upgrade() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || node.merge(answer.objects))
            .await
            .map_err(|e| failed(e.to_string()))?
            .map_err(|e| failed(e.to_string()))?;
        if !answer.wanted.is_empty() {
            let Some(objects) = self.read(|store| store.export_keys(&answer.wanted)) else {
                return Ok(());
            };
            let objects = objects.map_err(|e| failed(e.to_string()))?;
            client.push(PushRequest { objects }).await?;
        }
        Ok(())
    }

    async fn synchronise_all(self: &Arc<Self>) {
        // Aborted if this is dropped: nothing goes on once the node stops.
        let mut calls = JoinSet::new();
        for peer in self.callable() {
            let peers = self.clone();
            calls.spawn(async move {
                let synchronised = peers.synchronise(&peer).await;
                peers.answered(&peer, synchronised.as_ref().err());
            });
        }
        // Fails only if a call panicked, which it reports itself.
        while calls.join_next().await.is_some() {}
    }

    /// Synchronises with every node at start and when woken, and with one of
    /// them in turn from time to time.
    pub(super) async fn run(self: Arc<Self>) {
        self.synchronise_all().await;
        let mut ticks = interval(defaults::SYNC_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticks.tick().await;
        let mut turn = 0;
        loop {
            tokio::select! {
                _ = ticks.tick() => {
                    let peers = self.callable();
                    if let Some(peer) = peers.get(turn % peers.len().max(1)) {
                        let synchronised = self.synchronise(peer).await;
                        self.answered(peer, synchronised.as_ref().err());
                    }
                    turn = turn.wrapping_add(1);
                }
                () = self.wake.notified() => self.synchronise_all().await,
            }
        }
    }
}

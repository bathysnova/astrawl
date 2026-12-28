//! The other nodes, seen from this one: writes are pushed to them at once, and
//! a periodic synchronisation repairs whatever a push missed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout, timeout_at};
use tonic::transport::Channel;
use tonic::{Code, Status};

use super::liveness::{Health, Liveness};
use super::tls;
use crate::collect::describe;
use crate::defaults;
use crate::node::{Node, lock};
use crate::proto::cluster::cluster_client::ClusterClient;
use crate::proto::cluster::{
    HandoverRequest, HeldTarget, Level, Object, PingRequest, PingResponse, PushRequest, SyncRequest,
};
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
    /// Nodes whose last call failed. Writes do not wait for them.
    unreachable: Mutex<HashSet<String>>,
    /// Set to synchronise with every node at once.
    pub(super) wake: Notify,
    liveness: Mutex<Liveness>,
    /// New at each start, to tell this process from another one using the same
    /// data directory.
    instance: u64,
    /// Set once this node is stopping.
    leaving: AtomicBool,
    /// Failed pings in a row.
    failures: Mutex<HashMap<String, u32>>,
    /// Nodes whose last answer to a ping showed other versions than ours.
    differed: Mutex<HashSet<String>>,
    /// Nodes to synchronise with without waiting, and what tells so.
    behind: Mutex<HashSet<String>>,
    lagging: Notify,
    /// Nodes reported dead or stopped, to say so once.
    gone: Mutex<HashSet<String>>,
}

impl Peers {
    pub(super) fn new(
        node: &Arc<Node>,
        id: &str,
        chain: String,
        key: String,
        authority: [u8; 32],
        instance: u64,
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
            liveness: Mutex::new(Liveness::new(Instant::now())),
            instance,
            leaving: AtomicBool::new(false),
            failures: Mutex::default(),
            differed: Mutex::default(),
            behind: Mutex::default(),
            lagging: Notify::new(),
            gone: Mutex::default(),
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
                if unreachable.insert(peer.id.clone()) {
                    let (name, address) = (&peer.name, &peer.address);
                    eprintln!("node {name} ({address}): {}", describe(status));
                }
            }
            None => {
                if unreachable.remove(&peer.id) {
                    eprintln!("node {}: answering again", peer.name);
                }
            }
        }
    }

    /// Identifiers of the nodes whose last call failed.
    pub(crate) fn unreachable(&self) -> HashSet<String> {
        lock(&self.unreachable).clone()
    }

    /// What is known of the node of this identifier, and whether two processes
    /// use it.
    pub(crate) fn health(&self, id: &str) -> (Health, bool) {
        let liveness = lock(&self.liveness);
        let now = Instant::now();
        (liveness.health(id, now), liveness.duplicated(id, now))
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
                let down = lock(&self.unreachable).contains(&peer.id);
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

    /// Records what a node said of itself when asking or answering.
    fn said(&self, id: &str, name: &str, instance: u64, leaving: bool) {
        let duplicated = lock(&self.liveness).said(id, instance, leaving, Instant::now());
        if duplicated {
            eprintln!(
                "node {name}: two processes use its identity, probably a copied data \
                 directory: stop one and give it an empty one"
            );
        }
    }

    /// Answers the ping of the node of this identifier.
    pub(super) fn pinged(&self, id: &str, request: PingRequest) -> Option<PingResponse> {
        let name = self.read(|store| store.node(id).flatten().map(|n| n.name.clone()));
        let name = name.flatten().unwrap_or_else(|| id.to_owned());
        self.said(id, &name, request.instance, request.leaving);
        let reached = lock(&self.liveness)
            .reached(Instant::now())
            .map(|(id, age)| {
                let age = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
                (id.clone(), age)
            })
            .collect();
        Some(PingResponse {
            instance: self.instance,
            leaving: self.leaving.load(Ordering::SeqCst),
            digest: self.read(Store::digest)?,
            reached,
        })
    }

    async fn ping(self: Arc<Self>, peer: Peer) {
        let request = PingRequest {
            instance: self.instance,
            leaving: self.leaving.load(Ordering::SeqCst),
        };
        let asked = Instant::now();
        let answer = match self.client(&peer) {
            Ok(mut client) => timeout(defaults::PING_TIMEOUT, client.ping(request))
                .await
                .unwrap_or_else(|_| Err(Status::deadline_exceeded("no answer in time"))),
            Err(status) => Err(status),
        };
        self.answered(&peer, answer.as_ref().err());
        let Ok(answer) = answer.map(tonic::Response::into_inner) else {
            let mut failures = lock(&self.failures);
            let failed = failures.entry(peer.id.clone()).or_default();
            *failed += 1;
            // The connection may be lost without either side knowing.
            if *failed >= defaults::PING_FAILURES_TO_RECONNECT {
                *failed = 0;
                lock(&self.channels).remove(&peer.id);
            }
            return;
        };
        lock(&self.failures).remove(&peer.id);
        self.said(&peer.id, &peer.name, answer.instance, answer.leaving);
        let reached = answer.reached.into_iter();
        let reached = reached.map(|(id, age)| (id, Duration::from_millis(age)));
        lock(&self.liveness).answered(&peer.id, asked, reached, &self.id);
        if self.read(Store::digest).is_some_and(|d| d == answer.digest) {
            lock(&self.differed).remove(&peer.id);
        } else if !lock(&self.differed).insert(peer.id.clone()) {
            // Twice in a row: not only a write on its way.
            lock(&self.differed).remove(&peer.id);
            lock(&self.behind).insert(peer.id);
            self.lagging.notify_one();
        }
    }

    /// Says which nodes are now considered gone, and which are back.
    fn report(&self) {
        for peer in self.callable() {
            let (health, _) = self.health(&peer.id);
            let mut gone = lock(&self.gone);
            match health {
                Health::Dead(_) | Health::Stopped => {
                    if gone.insert(peer.id) {
                        let what = match health {
                            Health::Stopped => "has stopped",
                            _ => "is considered dead",
                        };
                        eprintln!("node {} {what}", peer.name);
                    }
                }
                Health::Alive => {
                    if gone.remove(&peer.id) {
                        eprintln!("node {} is alive again", peer.name);
                    }
                }
                Health::Leaving | Health::Unknown => {}
            }
        }
    }

    /// Pings every other node, each second.
    async fn ping_all(self: &Arc<Self>) {
        // Aborted if this is dropped.
        let mut calls = JoinSet::new();
        let mut ticks = interval(defaults::PING_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            while calls.try_join_next().is_some() {}
            for peer in self.callable() {
                calls.spawn(self.clone().ping(peer));
            }
            self.report();
        }
    }

    /// Tells every node that this one is stopping, so that they do not wait to
    /// find out. Takes [`defaults::PING_TIMEOUT`] at most.
    pub(super) async fn leave(self: &Arc<Self>) {
        self.leaving.store(true, Ordering::SeqCst);
        let mut calls = JoinSet::new();
        for peer in self.callable() {
            calls.spawn(self.clone().ping(peer));
        }
        while calls.join_next().await.is_some() {}
    }

    /// Synchronises with every node at start and when woken, with those which
    /// pings show to differ, and with one of them in turn from time to time.
    async fn synchronise_in_turn(self: &Arc<Self>) {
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
                () = self.lagging.notified() => {
                    let behind = std::mem::take(&mut *lock(&self.behind));
                    for peer in self.callable() {
                        if behind.contains(&peer.id) {
                            let synchronised = self.synchronise(&peer).await;
                            self.answered(&peer, synchronised.as_ref().err());
                        }
                    }
                }
            }
        }
    }

    /// Asks the owner which of these targets it took over.
    async fn ask_to_take(&self, owner: &Peer, targets: Vec<HeldTarget>) -> Vec<String> {
        let Ok(mut client) = self.client(owner) else {
            return Vec::new();
        };
        let call = client.handover(HandoverRequest { targets });
        // A failure is told by the pings: the question is asked again.
        let answer = timeout(defaults::PING_TIMEOUT, call).await;
        answer
            .ok()
            .and_then(Result::ok)
            .map_or_else(Vec::new, |answer| answer.into_inner().accepted)
    }

    /// Tells the node which others can own targets, and hands over to them what
    /// this one no longer owns.
    async fn share_targets(&self) {
        let started = Instant::now();
        let mut settled = false;
        // Since when the owner of each target has been collecting it well enough.
        let mut taken = HashMap::<String, (String, Instant)>::new();
        let mut ticks = interval(defaults::HANDOVER_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let peers = self.callable();
            let health: Vec<_> = peers.iter().map(|p| self.health(&p.id).0).collect();
            settled = settled
                || started.elapsed() >= defaults::STARTUP_WAIT
                || !health.contains(&Health::Unknown);
            let Some(node) = self.node.upgrade() else {
                return;
            };
            if !settled {
                continue;
            }
            let alive = peers.iter().zip(&health);
            let alive = alive.filter(|(_, health)| **health == Health::Alive);
            let mut nodes: BTreeSet<_> = alive.map(|(peer, _)| peer.id.clone()).collect();
            nodes.insert(self.id.clone());
            node.share(nodes);
            let wanted = node.to_hand_over();
            drop(node);

            let mut release = Vec::new();
            let mut still = HashMap::new();
            for (owner, targets) in wanted {
                let Some(peer) = peers.iter().find(|peer| peer.id == owner) else {
                    continue;
                };
                // Nothing is lost by stopping what does not work anyway.
                let idle: HashSet<_> = targets
                    .iter()
                    .filter(|t| t.lists.values().all(|&l| l == Level::NotWorking as i32))
                    .map(|t| t.name.clone())
                    .collect();
                for name in self.ask_to_take(peer, targets).await {
                    let since = match taken.get(&name) {
                        Some((before, since)) if *before == owner => *since,
                        _ => Instant::now(),
                    };
                    if idle.contains(&name) || since.elapsed() >= defaults::HANDOVER_OVERLAP {
                        release.push(name);
                    } else {
                        still.insert(name, (owner.clone(), since));
                    }
                }
            }
            // Refused or unanswered: the overlap starts over.
            taken = still;
            if !release.is_empty()
                && let Some(node) = self.node.upgrade()
            {
                node.release(&release);
            }
        }
    }

    /// Keeps up with the other nodes and shares the targets until dropped.
    pub(super) async fn run(self: Arc<Self>) {
        tokio::join!(
            self.ping_all(),
            self.synchronise_in_turn(),
            self.share_targets()
        );
    }
}

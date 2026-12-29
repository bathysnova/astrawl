//! The other nodes, seen from this one: writes are pushed to them at once, and
//! a periodic synchronisation repairs whatever a push missed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout, timeout_at};
use tonic::transport::Channel;
use tonic::{Code, Status};

use super::liveness::{Health, Liveness};
use super::tls;
use crate::collect::{describe, describe_status};
use crate::defaults;
use crate::node::{Node, lock};
use crate::proto::cluster::cluster_client::ClusterClient;
use crate::proto::cluster::{
    HandoverRequest, HeldTarget, Object, PingRequest, PingResponse, Progress, PushRequest,
    StatusRequest, SyncRequest,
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
    /// What was noticed of each node, by identifier.
    noticed: Mutex<HashMap<String, Noticed>>,
    liveness: Mutex<Liveness>,
    /// New at each start, to tell this process from another one using the same
    /// data directory.
    instance: u64,
    /// Set once this node is stopping.
    leaving: AtomicBool,
    /// Set while this node waits after a crash before taking targets.
    returning: AtomicBool,
    /// Set once another node says it had declared this one dead.
    declared_dead: AtomicBool,
}

/// An owner, and the targets it says it took over.
type Accepted = (String, Vec<String>);

/// What this node noticed of another one while calling it.
#[derive(Default)]
struct Noticed {
    /// With the address it leads to.
    channel: Option<(String, Channel)>,
    /// Its last call failed. Writes do not wait for it.
    unreachable: bool,
    /// Failed pings in a row.
    failures: u32,
    /// Its last answer showed the versions we hold.
    alike: bool,
    synchronising: bool,
    /// The two digests of the last synchronisation started, and when.
    tried: Option<(Vec<u8>, Vec<u8>, Instant)>,
    /// Reported dead or stopped, to say so once.
    gone: bool,
    /// Its clock was reported wrong, to say so once.
    skewed: bool,
}

impl Noticed {
    /// Whether to synchronise, now that a node shows the digest `theirs` while
    /// this one holds `ours`.
    fn due(&mut self, theirs: &[u8], ours: &[u8], now: Instant) -> bool {
        let alike = theirs == ours;
        // Not at the first difference: a write may be on its way.
        let again = !alike && !self.alike;
        self.alike = alike;
        if !again || self.synchronising {
            return false;
        }
        // Once more would settle no more than the last time.
        if let Some((t, o, at)) = &self.tried
            && t == theirs
            && o == ours
            && now.duration_since(*at) < defaults::RESYNC_DELAY
        {
            return false;
        }
        self.tried = Some((theirs.to_vec(), ours.to_vec(), now));
        self.synchronising = true;
        true
    }
}

/// Whether a node which crashed stops waiting: the others never missed it, it has
/// waited long enough, or nobody else can collect in the meantime.
fn may_return(declared_dead: bool, waited: Duration, delay: Duration, others: &[Health]) -> bool {
    !declared_dead || waited >= delay || !others.contains(&Health::Alive)
}

/// Tells an owner as much as a brief failure is worth: it must do better than
/// receiving nothing to take over, until the failure lasts.
fn claim(
    target: &mut HeldTarget,
    failing: &mut HashMap<String, Instant>,
    let_go: Duration,
) -> bool {
    let failed = |progress: &i32| *progress == Progress::NotWorking as i32;
    if !target.lists.values().all(failed) {
        failing.remove(&target.name);
        return false;
    }
    let since = failing
        .entry(target.name.clone())
        .or_insert_with(Instant::now);
    if since.elapsed() >= let_go || target.lists.is_empty() {
        return true;
    }
    for progress in target.lists.values_mut() {
        *progress = Progress::Receiving as i32;
    }
    false
}

impl Peers {
    pub(super) fn new(
        node: &Arc<Node>,
        id: &str,
        chain: String,
        key: String,
        authority: [u8; 32],
        instance: u64,
        unclean: bool,
    ) -> Self {
        Self {
            node: Arc::downgrade(node),
            id: id.to_owned(),
            chain,
            key,
            authority,
            noticed: Mutex::default(),
            liveness: Mutex::new(Liveness::new(Instant::now())),
            instance,
            leaving: AtomicBool::new(false),
            returning: AtomicBool::new(unclean),
            declared_dead: AtomicBool::new(false),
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

    fn notice<T>(&self, peer: &Peer, change: impl FnOnce(&mut Noticed) -> T) -> T {
        change(lock(&self.noticed).entry(peer.id.clone()).or_default())
    }

    fn client(&self, peer: &Peer) -> Result<ClusterClient<Channel>, Status> {
        let channel = self.notice(peer, |noticed| {
            if let Some((address, channel)) = &noticed.channel
                && *address == peer.address
            {
                return Ok(channel.clone());
            }
            let identity = Some((self.chain.as_str(), self.key.as_str()));
            let endpoint = tls::channel(&peer.address, self.authority, Some(&peer.id), identity)
                .map_err(|e| Status::unavailable(describe(&e)))?;
            let channel = endpoint.connect_lazy();
            noticed.channel = Some((peer.address.clone(), channel.clone()));
            Ok::<_, Status>(channel)
        })?;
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
        let (before, gone) = self.notice(peer, |n| {
            let before = std::mem::replace(&mut n.unreachable, failure.is_some());
            (before, n.gone)
        });
        match failure {
            Some(status) if !before => {
                let (name, address) = (&peer.name, &peer.address);
                eprintln!("node {name} ({address}): {}", describe_status(status));
            }
            // A node reported gone is reported back by `report`.
            None if before && !gone => eprintln!("node {}: answering again", peer.name),
            _ => {}
        }
    }

    /// Identifiers of the nodes whose last call failed.
    pub(crate) fn unreachable(&self) -> HashSet<String> {
        let noticed = lock(&self.noticed);
        let failed = noticed.iter().filter(|(_, n)| n.unreachable);
        failed.map(|(id, _)| id.clone()).collect()
    }

    /// Whether this node waits after a crash before taking targets.
    pub(crate) fn returning(&self) -> bool {
        self.returning.load(Ordering::SeqCst)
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
            Some(peer) => self.clone().ping(peer).await,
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
                let down = self.notice(&peer, |n| n.unreachable);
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
                    Ok(Ok(Err(status))) => Some(describe_status(&status)),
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
            versions,
        };
        let answer = client.sync(request(Vec::new())).await?.into_inner();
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
        let declared_dead = {
            let mut liveness = lock(&self.liveness);
            let now = Instant::now();
            liveness.returning(id, request.returning, now);
            liveness.declared_dead(id, now)
        };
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
            now: now_millis(),
            returning: self.returning(),
            declared_dead,
        })
    }

    /// Asks a node for a proof of life, and synchronises with it if its answer
    /// shows other versions twice in a row, or the first time. Returns whether it
    /// answered.
    async fn ping(self: Arc<Self>, peer: Peer) -> bool {
        let request = PingRequest {
            instance: self.instance,
            leaving: self.leaving.load(Ordering::SeqCst),
            returning: self.returning(),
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
            self.notice(&peer, |noticed| {
                noticed.failures += 1;
                // The connection may be lost without either side knowing.
                if noticed.failures >= defaults::PING_FAILURES_TO_RECONNECT {
                    noticed.failures = 0;
                    noticed.channel = None;
                }
            });
            return false;
        };
        self.said(&peer.id, &peer.name, answer.instance, answer.leaving);
        let reached = answer.reached.into_iter();
        let reached = reached.map(|(id, age)| (id, Duration::from_millis(age)));
        {
            let mut liveness = lock(&self.liveness);
            liveness.returning(&peer.id, answer.returning, Instant::now());
            // A returning node is not to be given targets yet.
            if !answer.returning {
                if answer.declared_dead {
                    self.declared_dead.store(true, Ordering::SeqCst);
                }
                liveness.answered(&peer.id, asked, reached, &self.id);
            }
        }
        let skew = Duration::from_millis(now_millis().abs_diff(answer.now));
        let ours = self.read(Store::digest);
        let (synchronise, warn) = self.notice(&peer, |noticed| {
            noticed.failures = 0;
            let synchronise =
                ours.is_some_and(|ours| noticed.due(&answer.digest, &ours, Instant::now()));
            let skewed = skew > defaults::CLOCK_WARNING;
            (
                synchronise,
                skewed && !std::mem::replace(&mut noticed.skewed, skewed),
            )
        });
        if warn {
            let (name, skew) = (&peer.name, skew.as_secs());
            eprintln!(
                "node {name}: the clocks differ by {skew} s, which decides unfairly between changes"
            );
        }
        if synchronise {
            let synchronised = self.synchronise(&peer).await;
            self.answered(&peer, synchronised.as_ref().err());
            self.notice(&peer, |noticed| {
                noticed.synchronising = false;
                if synchronised.is_err() {
                    // Nothing was compared: try again at once.
                    noticed.tried = None;
                }
            });
        }
        true
    }

    /// Says which nodes are now considered gone, and which are back.
    fn report(&self) {
        for peer in self.callable() {
            let (health, _) = self.health(&peer.id);
            let gone = match health {
                Health::Dead(_) | Health::Stopped => true,
                Health::Alive => false,
                Health::Leaving | Health::Returning | Health::Unknown => continue,
            };
            if self.notice(&peer, |n| std::mem::replace(&mut n.gone, gone)) != gone {
                let what = match health {
                    Health::Stopped => "has stopped",
                    Health::Dead(_) => "is considered dead",
                    _ => "is alive again",
                };
                eprintln!("node {} {what}", peer.name);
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

    /// How the collections of each of the other nodes go, by identifier and
    /// name. Those which do not tell in time come without it.
    pub(crate) async fn statuses(self: &Arc<Self>) -> Vec<(String, String, Option<Value>)> {
        let mut calls = JoinSet::new();
        for peer in self.list() {
            let peers = self.clone();
            calls.spawn(async move {
                let answer = match peers.client(&peer) {
                    Ok(mut client) if !peer.address.is_empty() => {
                        let call = client.status(StatusRequest {});
                        timeout(defaults::STATUS_WAIT, call).await.ok()
                    }
                    _ => None,
                };
                let told = answer.and_then(Result::ok);
                let status = told.and_then(|t| serde_json::from_str(&t.into_inner().json).ok());
                (peer.id, peer.name, status)
            });
        }
        let mut statuses = Vec::new();
        while let Some(answered) = calls.join_next().await {
            // Fails only if a call panicked, which it reports itself.
            statuses.extend(answered);
        }
        statuses
    }

    /// Asks the owner which of these targets it took over.
    async fn ask_to_take(self: Arc<Self>, owner: Peer, targets: Vec<HeldTarget>) -> Accepted {
        let answer = match self.client(&owner) {
            // A failure is told by the pings: the question is asked again.
            Ok(mut client) => {
                let call = client.handover(HandoverRequest { targets });
                timeout(defaults::PING_TIMEOUT, call).await.ok()
            }
            Err(_) => None,
        };
        let accepted = answer
            .and_then(Result::ok)
            .map_or_else(Vec::new, |answer| answer.into_inner().accepted);
        (owner.id, accepted)
    }

    /// Tells the node which others can own targets, and hands over to them what
    /// this one no longer owns.
    async fn share_targets(self: &Arc<Self>) {
        let started = Instant::now();
        let mut settled = false;
        // Whether the wait after a crash was announced.
        let mut told = false;
        // Since when the owner of each target has been collecting it well enough.
        let mut taken = HashMap::<String, (String, Instant)>::new();
        // Since when nothing of each target has been working here.
        let mut failing = HashMap::<String, Instant>::new();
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
            if self.returning() {
                let declared_dead = self.declared_dead.load(Ordering::SeqCst);
                let delay = node.delays().stability;
                if !may_return(declared_dead, started.elapsed(), delay, &health) {
                    if !told {
                        let delay = delay.as_secs();
                        eprintln!(
                            "back after a crash: waiting {delay} s before taking targets back"
                        );
                        told = true;
                    }
                    continue;
                }
                self.returning.store(false, Ordering::SeqCst);
            }
            let alive = peers.iter().zip(&health);
            let alive = alive.filter(|(_, health)| **health == Health::Alive);
            let mut nodes: BTreeSet<_> = alive.map(|(peer, _)| peer.id.clone()).collect();
            nodes.insert(self.id.clone());
            node.share(nodes);
            let wanted = node.to_hand_over();
            let let_go = node.delays().let_go;
            drop(node);

            let mut release = Vec::new();
            let mut held = HashSet::new();
            // All at once: a slow owner must not delay the others.
            let mut questions = JoinSet::new();
            for (owner, mut targets) in wanted {
                let Some(peer) = peers.iter().find(|peer| peer.id == owner) else {
                    continue;
                };
                // Nothing is lost by stopping what has long not worked anyway.
                let mut idle = HashSet::new();
                for target in &mut targets {
                    held.insert(target.name.clone());
                    if claim(target, &mut failing, let_go) {
                        idle.insert(target.name.clone());
                    }
                }
                let question = self.clone().ask_to_take(peer.clone(), targets);
                questions.spawn(async move { (question.await, idle) });
            }
            failing.retain(|name, _| held.contains(name));
            let mut still = HashMap::new();
            while let Some(answered) = questions.join_next().await {
                // Fails only if a call panicked, which it reports itself.
                let Ok(((owner, accepted), idle)) = answered else {
                    continue;
                };
                for name in accepted {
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
        tokio::join!(self.ping_all(), self.share_targets());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_difference_which_stays_is_not_synchronised_again_and_again() {
        let start = Instant::now();
        let mut noticed = Noticed::default();
        assert!(noticed.due(b"theirs", b"ours", start));
        noticed.synchronising = false;

        // Settled nothing: not again before long.
        assert!(!noticed.due(b"theirs", b"ours", start));
        assert!(!noticed.due(b"theirs", b"ours", start));
        let later = start + defaults::RESYNC_DELAY;
        assert!(noticed.due(b"theirs", b"ours", later));
        noticed.synchronising = false;

        // Anything new is settled at once.
        assert!(noticed.due(b"other", b"ours", later));
    }

    #[test]
    fn a_node_waits_only_when_missed_and_covered() {
        let delay = Duration::from_secs(30);
        let covered = [Health::Alive];
        assert!(!may_return(true, Duration::ZERO, delay, &covered));
        assert!(may_return(false, Duration::ZERO, delay, &covered));
        assert!(may_return(true, delay, delay, &covered));
        // Nobody left to collect in the meantime.
        assert!(may_return(
            true,
            Duration::ZERO,
            delay,
            &[Health::Returning]
        ));
    }

    #[test]
    fn a_brief_failure_is_claimed_as_receiving() {
        let target = || HeldTarget {
            name: "leaf".to_owned(),
            lists: [("system".to_owned(), Progress::NotWorking as i32)].into(),
        };
        let mut failing = HashMap::new();

        let mut brief = target();
        assert!(!claim(&mut brief, &mut failing, Duration::from_secs(30)));
        assert_eq!(brief.lists["system"], Progress::Receiving as i32);

        let mut lasting = target();
        assert!(claim(&mut lasting, &mut failing, Duration::ZERO));
        assert_eq!(lasting.lists["system"], Progress::NotWorking as i32);
    }
}

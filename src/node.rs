//! A running node: the saved configuration, what is collected from it, and how
//! it goes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{mpsc, oneshot, watch};

use crate::cluster::{self, Missing, Peers};
use crate::collect::{Event, OnEvent, TargetNotification, Timing, describe};
use crate::config::{Config, Name};
use crate::defaults;
use crate::output;
use crate::proto::cluster::{HeldTarget, Object, Progress};
use crate::reconcile::{Changes, Collector};
use crate::store::{Store, StoreError};
use crate::time::now_millis;

/// Notifications waiting to be written before the collections slow down.
const QUEUE: usize = 1024;

/// How the collection of one subscription list goes.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Collection {
    /// Milliseconds since the Unix epoch of the last data.
    pub last_received: Option<u64>,
    /// The target has sent its whole state, possibly without any data, and the
    /// call has not failed since. A `ONCE` list ends there, and tells nothing of
    /// the target afterwards.
    pub synced: bool,
    /// Why the last attempt failed, until the subscription works again.
    pub error: Option<String>,
    /// Milliseconds since the Unix epoch of the next attempt, after a failure.
    pub retry_at: Option<u64>,
    /// As [`Collection::synced`], and the whole state is also written to the
    /// output, which may lag behind. Only then can another collector of the
    /// same target be stopped without losing data.
    pub written: bool,
}

impl Collection {
    /// How well it does, to compare two nodes collecting the same target.
    pub(crate) fn progress(&self) -> Progress {
        if self.error.is_some() {
            Progress::NotWorking
        } else if self.synced && self.written {
            Progress::Synced
        } else if self.synced || self.last_received.is_some() {
            Progress::Receiving
        } else {
            Progress::NotWorking
        }
    }
}

/// State of the collections of a node.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    /// Running collections, by target then subscription list.
    pub targets: BTreeMap<Name, BTreeMap<Name, Collection>>,
    /// Targets which cannot be collected as configured, and why.
    pub invalid: BTreeMap<Name, String>,
    /// Targets collected although their templates disagree, and on what.
    pub warnings: BTreeMap<Name, Vec<String>>,
    /// How many targets this node holds, working or not.
    pub holds: usize,
    /// Those of them another node owns, and is about to take over.
    pub handing_over: Vec<Name>,
}

struct State {
    store: Store,
    /// None once the node is stopping.
    collector: Option<Collector>,
    sharing: Sharing,
    /// Targets this node collects: those it owns, and those it has not handed
    /// over yet.
    held: BTreeSet<Name>,
    /// Targets owned by another node, with its identifier.
    others: BTreeMap<Name, String>,
}

/// Whom the targets are shared between.
#[derive(PartialEq)]
enum Sharing {
    /// A node alone collects everything.
    Alone,
    /// A starting node collects nothing before it knows who else is there.
    Waiting,
    /// The identifiers of the nodes which can own targets.
    Among(BTreeSet<String>),
}

/// A node collecting what its configuration says.
pub struct Node {
    state: Mutex<State>,
    status: Arc<Mutex<Status>>,
    /// The other nodes, once this one serves them.
    peers: OnceLock<Arc<Peers>>,
    /// Set once another node tells this one that it was removed.
    removed: watch::Sender<bool>,
    /// Closes once the writing thread has written everything.
    written: Mutex<Option<oneshot::Receiver<()>>>,
    delays: Mutex<Delays>,
    output_failed: Arc<AtomicBool>,
}

/// How long a node of a cluster waits before acting.
#[derive(Debug, Clone, Copy)]
pub struct Delays {
    /// See [`defaults::LET_GO_AFTER`].
    pub let_go: Duration,
    /// See [`defaults::STABILITY_DELAY`].
    pub stability: Duration,
}

impl Default for Delays {
    fn default() -> Self {
        Self {
            let_go: defaults::LET_GO_AFTER,
            stability: defaults::STABILITY_DELAY,
        }
    }
}

impl Node {
    /// Starts collecting the saved configuration, writing what arrives to `out`.
    ///
    /// The receiver gets the error if `out` fails: the node is useless then.
    ///
    /// # Panics
    ///
    /// Outside of a Tokio runtime.
    pub fn start(
        store: Store,
        out: impl Write + Send + 'static,
    ) -> (Arc<Self>, oneshot::Receiver<io::Error>) {
        // Flushed at the end of each notification, not at each of its lines.
        let mut out = io::BufWriter::new(out);
        let status = Arc::new(Mutex::new(Status::default()));
        let (notifications, mut received) = mpsc::channel::<TargetNotification>(QUEUE);
        let (failed, failure) = oneshot::channel();

        let seen = status.clone();
        let (done, written) = oneshot::channel::<()>();
        let output_failed = Arc::new(AtomicBool::new(false));
        let broken = output_failed.clone();
        // A thread of its own, as writing may block.
        std::thread::spawn(move || {
            // Dropped when the thread ends.
            let _done = done;
            while let Some(item) = received.blocking_recv() {
                update_collection(&seen, &item.target, &item.subscription_list, |c| {
                    if item.notification.is_some() {
                        c.last_received = Some(now_millis());
                    } else {
                        // What the output took before is written and flushed.
                        c.written = c.synced;
                    }
                });
                // `stdout` is the only kind of output so far, so writing once
                // serves all of them.
                if let Err(error) = output::write_json(&mut out, &item) {
                    broken.store(true, Ordering::SeqCst);
                    let _ = failed.send(error);
                    break;
                }
            }
        });

        let told = status.clone();
        let on_event: OnEvent = Arc::new(move |target, list, event| {
            let synced = matches!(event, Event::Synced);
            let (error, retry_at) = match event {
                Event::Synced => (None, None),
                Event::Retrying { error, delay } => {
                    let delay = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                    let at = now_millis().saturating_add(delay);
                    (Some(describe(error)), Some(at))
                }
            };
            update_collection(&told, target, list, |c| {
                // Only news, not every attempt at an unreachable target.
                if c.error != error {
                    match &error {
                        Some(error) => eprintln!("{target}/{list}: {error}; retrying"),
                        None => eprintln!("{target}/{list}: working again"),
                    }
                }
                c.synced = synced;
                c.written = c.written && synced;
                c.error = error;
                c.retry_at = retry_at;
            });
        });
        let collector = Collector::new(Timing::default(), notifications, on_event);
        // Others which listen may be collecting already.
        let shared = store
            .nodes()
            .any(|(id, member)| id != store.node_id() && !member.address.is_empty());
        let sharing = if shared {
            Sharing::Waiting
        } else {
            Sharing::Alone
        };
        let node = Arc::new(Self {
            state: Mutex::new(State {
                store,
                collector: Some(collector),
                sharing,
                held: BTreeSet::new(),
                others: BTreeMap::new(),
            }),
            status,
            peers: OnceLock::new(),
            removed: watch::Sender::new(false),
            written: Mutex::new(Some(written)),
            delays: Mutex::default(),
            output_failed,
        });
        node.reconcile(&mut lock(&node.state));
        (node, failure)
    }

    /// Whether the output failed, which leaves the node useless.
    pub(crate) fn output_failed(&self) -> bool {
        self.output_failed.load(Ordering::SeqCst)
    }

    /// Changes how long the node waits, as tests do.
    pub fn set_delays(&self, delays: Delays) {
        *lock(&self.delays) = delays;
    }

    pub(crate) fn delays(&self) -> Delays {
        *lock(&self.delays)
    }

    /// Stops collecting, and returns once everything received is written. Later
    /// changes are saved, but not collected.
    ///
    /// This lasts as long as the output takes: the caller bounds it. Only the
    /// first call waits.
    pub async fn stop(&self) {
        // The last senders go with the collections, which ends the thread.
        lock(&self.state).collector = None;
        let written = lock(&self.written).take();
        if let Some(written) = written {
            // Only ever fails: the thread drops its sender without using it.
            let _ = written.await;
        }
    }

    pub(crate) fn set_peers(&self, peers: Arc<Peers>) {
        // A node serves its peers once.
        let _ = self.peers.set(peers);
    }

    pub(crate) fn peers(&self) -> Option<&Arc<Peers>> {
        self.peers.get()
    }

    pub(crate) fn set_removed(&self) {
        self.removed.send_replace(true);
    }

    /// Completes once this node learns that it was removed from the cluster.
    pub async fn removed(&self) {
        // The sender lives as long as the node: this cannot fail.
        let _ = self.removed.subscribe().wait_for(|removed| *removed).await;
    }

    /// Writes to the store away from the threads serving requests, collects
    /// accordingly, and sends the others what was written, waiting for them a
    /// moment. Returns those which did not confirm.
    ///
    /// Every write goes through here: one made otherwise would not be sent.
    pub(crate) async fn write<T: Send + 'static, E: Send + 'static>(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Store) -> Result<T, E> + Send + 'static,
    ) -> Result<(T, Vec<Missing>), E> {
        self.write_except(None, change).await
    }

    /// Same as [`Node::write`], not sending to the node of identifier `except`,
    /// which gets it by other means.
    pub(crate) async fn write_except<T: Send + 'static, E: Send + 'static>(
        self: &Arc<Self>,
        except: Option<String>,
        change: impl FnOnce(&mut Store) -> Result<T, E> + Send + 'static,
    ) -> Result<(T, Vec<Missing>), E> {
        let node = self.clone();
        let written = tokio::task::spawn_blocking(move || {
            let mut state = lock(&node.state);
            let (clock, config) = (state.store.clock(), state.store.snapshot());
            let answer = change(&mut state.store)?;
            if !Arc::ptr_eq(&config, &state.store.snapshot()) {
                node.reconcile(&mut state);
            }
            Ok((answer, state.store.written_since(clock)))
        });
        let (answer, objects) = match written.await {
            Ok(written) => written?,
            // Nothing cancels this task: the change panicked.
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        };
        let missing = match objects {
            Ok(objects) => self.send(objects, except.as_deref()).await,
            // The synchronisation will try again, and fail there too.
            Err(error) => {
                eprintln!("cannot replicate: {error}");
                Vec::new()
            }
        };
        Ok((answer, missing))
    }

    async fn send(&self, objects: Vec<Object>, except: Option<&str>) -> Vec<Missing> {
        if objects.is_empty() {
            return Vec::new();
        }
        if let Some(peers) = self.peers.get() {
            return peers.push(objects, except).await;
        }
        // Not to report success to a node which reaches none of the others.
        self.read(|store| {
            let others = store
                .nodes()
                .filter(|(id, _)| id.as_str() != store.node_id());
            others
                .map(|(_, member)| Missing {
                    node: member.name.clone(),
                    reason: "this node is not connected to the cluster".to_owned(),
                })
                .collect()
        })
    }

    /// Takes what another node holds, saves it and collects accordingly.
    pub(crate) fn merge(&self, objects: Vec<Object>) -> Result<(), StoreError> {
        let mut state = lock(&self.state);
        if state.store.merge(objects)? {
            self.reconcile(&mut state);
        }
        Ok(())
    }

    /// Shares the targets between the nodes of these identifiers, this one
    /// included.
    pub(crate) fn share(&self, nodes: BTreeSet<String>) {
        let mut state = lock(&self.state);
        let sharing = Sharing::Among(nodes);
        if state.sharing != sharing {
            state.sharing = sharing;
            self.reconcile(&mut state);
        }
    }

    /// The targets this node collects for another one to take over, by the
    /// identifier of that one.
    pub(crate) fn to_hand_over(&self) -> BTreeMap<String, Vec<HeldTarget>> {
        let state = lock(&self.state);
        let status = lock(&self.status);
        let mut wanted = BTreeMap::<_, Vec<_>>::new();
        for name in &state.held {
            let Some(owner) = state.others.get(name) else {
                continue;
            };
            let lists = status.targets.get(name).into_iter().flatten();
            let lists = lists
                .map(|(list, collection)| (list.clone(), collection.progress().into()))
                .collect();
            wanted.entry(owner.clone()).or_default().push(HeldTarget {
                name: name.clone(),
                lists,
            });
        }
        wanted
    }

    /// Whether another node may stop collecting a target it holds this way: this
    /// one owns it, and collects it at least as well.
    pub(crate) fn takes_over(&self, held: &HeldTarget) -> bool {
        let state = lock(&self.state);
        let name = &held.name;
        if state.collector.is_none()
            || !state.held.contains(name)
            || state.others.contains_key(name)
        {
            return false;
        }
        let status = lock(&self.status);
        let lists = status.targets.get(name);
        held.lists.iter().all(|(list, &level)| {
            let mine = lists.and_then(|lists| lists.get(list));
            mine.map_or(Progress::NotWorking, Collection::progress) as i32 >= level
        })
    }

    /// Stops collecting targets another node took over.
    pub(crate) fn release(&self, targets: &[Name]) {
        let mut state = lock(&self.state);
        for name in targets {
            // It may have become ours again meanwhile.
            if state.others.contains_key(name) {
                state.held.remove(name);
            }
        }
        self.reconcile(&mut state);
    }

    /// The current configuration, secrets included.
    pub fn config(&self) -> Arc<Config> {
        lock(&self.state).store.snapshot()
    }

    /// Reads the store while nothing changes it.
    pub fn read<T>(&self, read: impl FnOnce(&Store) -> T) -> T {
        read(&lock(&self.state).store)
    }

    /// How the collections go.
    pub fn status(&self) -> Status {
        // In the order `reconcile` takes them.
        let state = lock(&self.state);
        let mut status = lock(&self.status).clone();
        status.holds = state.held.len();
        let leaving = state
            .held
            .iter()
            .filter(|name| state.others.contains_key(*name));
        status.handing_over = leaving.cloned().collect();
        status
    }

    fn reconcile(&self, state: &mut State) {
        // Held while collections start, so that their first news is not lost.
        let mut status = lock(&self.status);
        let State {
            store,
            collector,
            sharing,
            held,
            others,
        } = state;
        let Some(collector) = collector else {
            return;
        };
        let targets = &store.config().targets;
        others.clear();
        match sharing {
            Sharing::Alone => held.extend(targets.keys().cloned()),
            Sharing::Waiting => held.clear(),
            Sharing::Among(nodes) => {
                held.retain(|name| targets.contains_key(name));
                let owners = cluster::owners(targets.keys().map(String::as_str), nodes);
                for (name, owner) in owners {
                    if owner == store.node_id() {
                        held.insert(name.to_owned());
                    } else {
                        others.insert(name.to_owned(), owner.to_owned());
                    }
                }
            }
        }
        let Changes {
            started,
            stopped,
            invalid,
            conflicts,
        } = collector.apply_where(store.config(), |name| held.contains(name));
        collector.yield_to_others(|name| others.contains_key(name));
        for (target, list) in stopped {
            if let Some(lists) = status.targets.get_mut(&target) {
                lists.remove(&list);
                if lists.is_empty() {
                    status.targets.remove(&target);
                }
            }
        }
        for (target, list) in started {
            let lists = status.targets.entry(target).or_default();
            lists.insert(list, Collection::default());
        }
        let invalid: BTreeMap<_, _> = invalid
            .into_iter()
            .map(|(target, error)| (target, error.to_string()))
            .collect();
        let warnings: BTreeMap<_, Vec<_>> = conflicts
            .into_iter()
            .map(|(target, found)| (target, found.iter().map(ToString::to_string).collect()))
            .collect();
        // Only what changed, not to repeat everything at each write.
        for (target, error) in &invalid {
            if status.invalid.get(target) != Some(error) {
                eprintln!("{target}: not collected: {error}");
            }
        }
        for (target, found) in &warnings {
            if status.warnings.get(target) != Some(found) {
                for warning in found {
                    eprintln!("{target}: {warning}; the first one wins");
                }
            }
        }
        status.invalid = invalid;
        status.warnings = warnings;
    }
}

/// Changes the status of a collection, unless it is gone.
fn update_collection(
    status: &Mutex<Status>,
    target: &str,
    list: &str,
    change: impl FnOnce(&mut Collection),
) {
    let mut status = lock(status);
    if let Some(collection) = status.targets.get_mut(target).and_then(|l| l.get_mut(list)) {
        change(collection);
    }
}

/// Every change under these locks leaves a usable state, even after a panic.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

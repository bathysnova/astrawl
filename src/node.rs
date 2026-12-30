//! A running node: the saved configuration, what is collected from it, and how
//! it goes.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

use crate::collect::{Event, OnEvent, TargetNotification, Timing, describe};
use crate::config::{Config, Name};
use crate::output;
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

/// State of the collections of a node.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    /// Running collections, by target then subscription list.
    pub targets: BTreeMap<Name, BTreeMap<Name, Collection>>,
    /// Targets which cannot be collected as configured, and why.
    pub invalid: BTreeMap<Name, String>,
    /// Targets collected although their templates disagree, and on what.
    pub warnings: BTreeMap<Name, Vec<String>>,
}

struct State {
    store: Store,
    /// None once the node is stopping.
    collector: Option<Collector>,
}

/// A node collecting what its configuration says.
pub struct Node {
    state: Mutex<State>,
    status: Arc<Mutex<Status>>,
    /// Closes once the writing thread has written everything.
    written: Mutex<Option<oneshot::Receiver<()>>>,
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
        let node = Arc::new(Self {
            state: Mutex::new(State {
                store,
                collector: Some(collector),
            }),
            status,
            written: Mutex::new(Some(written)),
        });
        node.reconcile(&mut lock(&node.state));
        (node, failure)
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

    /// The current configuration, secrets included.
    pub fn config(&self) -> Arc<Config> {
        lock(&self.state).store.snapshot()
    }

    /// Reads the store while nothing changes it.
    pub fn read<T>(&self, read: impl FnOnce(&Store) -> T) -> T {
        read(&lock(&self.state).store)
    }

    /// Saves a change, then collects accordingly. See [`Store::update`]. Returns
    /// how many targets it changed the behaviour of.
    ///
    /// `change` also sees the store as it is, and can refuse.
    pub fn update<E: From<StoreError>>(
        &self,
        change: impl FnOnce(&Store, &mut Config) -> Result<(), E>,
    ) -> Result<usize, E> {
        let mut state = lock(&self.state);
        let before = state.store.snapshot();
        state.store.try_update(change)?;
        let changed = before.targets_changed(state.store.config());
        self.reconcile(&mut state);
        Ok(changed)
    }

    /// How the collections go.
    pub fn status(&self) -> Status {
        lock(&self.status).clone()
    }

    fn reconcile(&self, state: &mut State) {
        // Held while collections start, so that their first news is not lost.
        let mut status = lock(&self.status);
        let State { store, collector } = state;
        let Some(collector) = collector else {
            return;
        };
        let Changes {
            started,
            stopped,
            invalid,
            conflicts,
        } = collector.apply(store.config());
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
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

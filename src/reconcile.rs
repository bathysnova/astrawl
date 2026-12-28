//! Keeps the running collections in line with the configuration.
//!
//! A change only restarts what it affects: a subscription list whose request
//! changed, or a whole target whose connection did. A target is also restarted
//! when its remaining lists call for less frequent pings.

use crate::BoxError;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::collect::{Call, Connection, OnEvent, Session, TargetNotification, Timing};
use crate::config::{Config, Name, ResolveError, ResolvedSubscriptionList, ResolvedTarget};

/// What applying a configuration did. A restarted subscription list is both
/// stopped and started.
#[derive(Debug, Default)]
pub struct Changes {
    /// Target and subscription list of each collection started.
    pub started: Vec<(Name, Name)>,
    /// Target and subscription list of each collection stopped.
    pub stopped: Vec<(Name, Name)>,
    /// Targets which cannot be collected as configured, and why.
    pub invalid: BTreeMap<Name, BoxError>,
    /// Targets collected although their templates disagree.
    pub conflicts: BTreeMap<Name, Vec<ResolveError>>,
}

/// Collects every target of the last configuration applied.
///
/// A collection which is stopped, or all of them when the collector is dropped,
/// finishes by itself: it queues what has arrived, then releases its sender.
/// `notifications` thus closes once nothing is left to come.
pub struct Collector {
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
    on_event: OnEvent,
    targets: BTreeMap<Name, Target>,
}

struct Target {
    session: Session,
    retry_max: watch::Sender<Duration>,
    ping_interval: Duration,
    lists: BTreeMap<Name, List>,
}

struct List {
    running: ResolvedSubscriptionList,
    outputs: watch::Sender<Arc<BTreeSet<Name>>>,
    /// Dropping it asks the collection to finish.
    _stop: watch::Sender<()>,
}

impl Collector {
    /// What is collected goes to `notifications`, and what else happens to `on_event`.
    pub fn new(
        timing: Timing,
        notifications: mpsc::Sender<TargetNotification>,
        on_event: OnEvent,
    ) -> Self {
        Self {
            timing,
            notifications,
            on_event,
            targets: BTreeMap::new(),
        }
    }

    /// Starts, stops and restarts collections to match `config`.
    ///
    /// An invalid target is stopped, even if it ran before: a node which just
    /// started could not collect it, and all nodes must behave alike. The other
    /// targets are not affected.
    ///
    /// # Panics
    ///
    /// Outside of a Tokio runtime.
    pub fn apply(&mut self, config: &Config) -> Changes {
        self.apply_where(config, |_| true)
    }

    /// Same as [`Collector::apply`], only collecting the targets `collect` keeps.
    pub(crate) fn apply_where(
        &mut self,
        config: &Config,
        collect: impl Fn(&str) -> bool,
    ) -> Changes {
        let mut changes = Changes::default();
        let mut previous = std::mem::take(&mut self.targets);
        let mut resolver = config.resolver();
        for name in config.targets.keys().filter(|name| collect(name)) {
            let running = previous.remove(name);
            let resolved = match resolver.resolve(name) {
                Ok(resolved) => resolved,
                Err(error) => {
                    if let Some(running) = running {
                        changes.stop(name, running.lists);
                    }
                    changes.invalid.insert(name.clone(), error.into());
                    continue;
                }
            };
            if !resolved.conflicts.is_empty() {
                changes
                    .conflicts
                    .insert(name.clone(), resolved.conflicts.clone());
            }
            match self.reconcile(resolved, running, &mut changes) {
                Ok(target) => {
                    self.targets.insert(name.clone(), target);
                }
                Err(error) => {
                    changes.invalid.insert(name.clone(), error);
                }
            }
        }
        for (name, removed) in previous {
            changes.stop(&name, removed.lists);
        }
        changes
    }

    /// Marks the targets another node owns, whose collections then leave it the
    /// time to take them over before reconnecting.
    pub(crate) fn yield_to_others(&self, owned_elsewhere: impl Fn(&str) -> bool) {
        for (name, target) in &self.targets {
            let yielding = &target.session.yielding;
            yielding.store(owned_elsewhere(name), Ordering::SeqCst);
        }
    }

    fn reconcile(
        &self,
        resolved: ResolvedTarget,
        running: Option<Target>,
        changes: &mut Changes,
    ) -> Result<Target, BoxError> {
        let connection = Connection::from(&resolved);
        let keepalive = self.timing.keepalive(&resolved);
        let name = &resolved.name;

        let mut target = match running {
            // Pinging less often than needed only delays the detection of a dead
            // link, whereas servers close connections which ping too often. It is
            // not worth cutting the streams for, even if the delay then depends
            // on the order of the changes.
            Some(running)
                if *running.session.connection == connection
                    && running.ping_interval >= keepalive.interval =>
            {
                running
            }
            outdated => {
                if let Some(outdated) = outdated {
                    changes.stop(name, outdated.lists);
                }
                let (session, retry_max) = Session::new(&resolved, keepalive)?;
                Target {
                    session,
                    retry_max,
                    ping_interval: keepalive.interval,
                    lists: BTreeMap::new(),
                }
            }
        };

        target.retry_max.send_replace(resolved.retry_max);

        let mut previous = std::mem::take(&mut target.lists);
        for wanted in resolved.subscription_lists {
            let list = match previous.remove(&wanted.name) {
                Some(list) if same_request(&list.running, &wanted) => {
                    list.outputs.send_replace(Arc::new(wanted.outputs));
                    list
                }
                outdated => {
                    let key = (name.clone(), wanted.name.clone());
                    if outdated.is_some() {
                        changes.stopped.push(key.clone());
                    }
                    changes.started.push(key);
                    self.start(&target, wanted)
                }
            };
            target.lists.insert(list.running.name.clone(), list);
        }
        changes.stop(name, previous);
        Ok(target)
    }

    fn start(&self, target: &Target, list: ResolvedSubscriptionList) -> List {
        let (stop, stopped) = watch::channel(());
        let (call, outputs) = Call::new(
            target.session.clone(),
            list.clone(),
            self.timing.clone(),
            self.notifications.clone(),
            stopped,
        );
        let call = call.marking();
        let on_event = self.on_event.clone();
        tokio::spawn(async move {
            // Only ends once a `Once` list is served, or if nobody reads.
            let _ = call.keep(Some(on_event)).await;
        });
        List {
            running: list,
            outputs,
            _stop: stop,
        }
    }
}

impl Changes {
    /// Records the lists as stopped, which dropping them does.
    fn stop(&mut self, target: &str, lists: BTreeMap<Name, List>) {
        self.stopped
            .extend(lists.into_keys().map(|list| (target.to_owned(), list)));
    }
}

/// Whether both ask the target for the same data. Outputs are not sent to it.
fn same_request(a: &ResolvedSubscriptionList, b: &ResolvedSubscriptionList) -> bool {
    a.prefix == b.prefix
        && a.paths == b.paths
        && a.mode == b.mode
        && a.updates_only == b.updates_only
}

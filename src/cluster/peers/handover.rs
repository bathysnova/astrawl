//! Which targets this node owns, and how it hands the others over: it stops
//! collecting one only once its owner does at least as well.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use super::{Health, Peer, Peers};
use crate::defaults;
use crate::proto::cluster::{HandoverRequest, HeldTarget, Progress};
use tokio::task::JoinSet;

/// An owner, and the targets it says it took over.
type Accepted = (String, Vec<String>);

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
    pub(super) async fn share_targets(self: &Arc<Self>) {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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

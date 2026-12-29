//! Who is alive, from the dated proofs of life each node gathers by pinging the
//! others. Only instants go in and states come out, so that it can be tested
//! without waiting.

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

use crate::defaults;

/// What is known of another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    /// Proved alive lately.
    Alive,
    /// Alive, and said that it is stopping.
    Leaving,
    /// Said that it was stopping, and is not heard of anymore.
    Stopped,
    /// Back after a crash, and waiting before taking targets.
    Returning,
    /// No proof of life for too long, since this long if there ever was one.
    Dead(Option<Duration>),
    /// Not heard of yet, by a node which has only just started.
    Unknown,
}

#[derive(Default)]
struct Seen {
    /// When this node got an answer from it, dated from the question.
    direct: Option<Instant>,
    /// When a node which answered this one had got an answer from it.
    relayed: Option<Instant>,
    /// Number it took at its last start.
    instance: Option<u64>,
    previous: Option<u64>,
    /// Instance which said that it is stopping.
    leaving: Option<u64>,
    /// When two processes were last seen using its identifier.
    duplicated: Option<Instant>,
    /// When it last said that it is returning.
    returning: Option<Instant>,
}

impl Seen {
    fn proof(&self) -> Option<Instant> {
        self.direct.max(self.relayed)
    }
}

/// The proofs of life of the other nodes, by identifier.
pub(crate) struct Liveness {
    started: Instant,
    seen: HashMap<String, Seen>,
}

impl Liveness {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            started: now,
            seen: HashMap::new(),
        }
    }

    /// A node answered a question asked at `asked`, and tells how long ago it got
    /// an answer from others. `this` node is not told about itself.
    ///
    /// Only what the answering node saw itself is taken, never what it heard, so
    /// that two nodes cannot keep a third one alive between them.
    pub(crate) fn answered(
        &mut self,
        id: &str,
        asked: Instant,
        reached: impl IntoIterator<Item = (String, Duration)>,
        this: &str,
    ) {
        self.entry(id).direct = Some(asked);
        for (other, age) in reached {
            if other == this || other == id {
                continue;
            }
            // Dated from the question too: never younger than it is.
            if let Some(at) = asked.checked_sub(age) {
                let seen = self.entry(&other);
                seen.relayed = seen.relayed.max(Some(at));
            }
        }
    }

    /// What a node says of itself, in a question or an answer: proof of nothing,
    /// as it does not tell that the node can be reached.
    ///
    /// Returns whether two processes turn out to use its identifier.
    pub(crate) fn said(&mut self, id: &str, instance: u64, leaving: bool, now: Instant) -> bool {
        let seen = self.entry(id);
        let mut duplicated = false;
        if seen.instance != Some(instance) {
            // A restart never goes back to an earlier number.
            duplicated = seen.previous == Some(instance);
            seen.previous = seen.instance.replace(instance);
        }
        if duplicated {
            seen.duplicated = Some(now);
        }
        if leaving {
            seen.leaving = Some(instance);
        }
        duplicated
    }

    /// What a node says of its return after a crash.
    pub(crate) fn returning(&mut self, id: &str, returning: bool, now: Instant) {
        self.entry(id).returning = returning.then_some(now);
    }

    /// Whether this node has had no proof of life from that one for too long,
    /// whatever that one says of itself.
    pub(crate) fn declared_dead(&self, id: &str, now: Instant) -> bool {
        let proof = self.seen.get(id).and_then(Seen::proof);
        let since = proof.unwrap_or(self.started);
        now.saturating_duration_since(since) >= defaults::DEAD_AFTER
    }

    pub(crate) fn health(&self, id: &str, now: Instant) -> Health {
        let seen = self.seen.get(id);
        let said = seen.and_then(|seen| seen.returning);
        if said.is_some_and(|at| now.saturating_duration_since(at) < defaults::DEAD_AFTER) {
            return Health::Returning;
        }
        let proof = seen.and_then(Seen::proof);
        let age = proof.map(|at| now.saturating_duration_since(at));
        let fresh = age.is_some_and(|age| age < defaults::DEAD_AFTER);
        // Only of the instance which said so: the next one is back.
        let leaving = seen.is_some_and(|s| s.leaving.is_some() && s.leaving == s.instance);
        match (fresh, leaving) {
            (true, false) => Health::Alive,
            (true, true) => Health::Leaving,
            (false, true) => Health::Stopped,
            (false, false)
                if age.is_none()
                    && now.saturating_duration_since(self.started) < defaults::DEAD_AFTER =>
            {
                Health::Unknown
            }
            (false, false) => Health::Dead(age),
        }
    }

    /// Whether two processes were lately seen using this identifier.
    pub(crate) fn duplicated(&self, id: &str, now: Instant) -> bool {
        let last = self.seen.get(id).and_then(|seen| seen.duplicated);
        last.is_some_and(|at| now.saturating_duration_since(at) < defaults::DUPLICATE_MEMORY)
    }

    /// How long ago this node itself got an answer from each node, for those
    /// which still count.
    pub(crate) fn reached(&self, now: Instant) -> impl Iterator<Item = (&String, Duration)> {
        self.seen.iter().filter_map(move |(id, seen)| {
            let age = now.saturating_duration_since(seen.direct?);
            (age < defaults::DEAD_AFTER).then_some((id, age))
        })
    }

    fn entry(&mut self, id: &str) -> &mut Seen {
        self.seen.entry(id.to_owned()).or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn at(start: Instant, seconds: u64) -> Instant {
        start + Duration::from_secs(seconds)
    }

    fn answered(liveness: &mut Liveness, id: &str, asked: Instant) {
        liveness.answered(id, asked, [], "me");
    }

    #[test]
    fn a_node_is_dead_once_its_last_proof_is_too_old() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);
        assert_eq!(liveness.health("b", start), Health::Unknown);
        assert_eq!(liveness.health("b", at(start, 4)), Health::Dead(None));

        answered(&mut liveness, "b", at(start, 10));

        assert_eq!(liveness.health("b", at(start, 13)), Health::Alive);
        let age = Some(Duration::from_secs(4));
        assert_eq!(liveness.health("b", at(start, 14)), Health::Dead(age));
    }

    #[test]
    fn a_node_reached_by_another_is_alive() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);

        let reached = [("c".to_owned(), SECOND), ("me".to_owned(), SECOND)];
        liveness.answered("b", at(start, 10), reached, "me");

        assert_eq!(liveness.health("c", at(start, 12)), Health::Alive);
        // Counted from when the other one saw it, not from when it told.
        assert!(matches!(
            liveness.health("c", at(start, 13)),
            Health::Dead(_)
        ));
        // What was heard is not told further.
        let told: Vec<_> = liveness.reached(at(start, 11)).map(|(id, _)| id).collect();
        assert_eq!(told, ["b"]);
    }

    #[test]
    fn a_node_which_says_it_leaves_is_back_only_once_restarted() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);
        liveness.said("b", 1, true, start);
        answered(&mut liveness, "b", start);
        // Sent before it decided to leave, received after.
        liveness.said("b", 1, false, at(start, 1));

        assert_eq!(liveness.health("b", at(start, 1)), Health::Leaving);
        assert_eq!(liveness.health("b", at(start, 9)), Health::Stopped);

        liveness.said("b", 2, false, at(start, 10));
        answered(&mut liveness, "b", at(start, 10));
        assert_eq!(liveness.health("b", at(start, 11)), Health::Alive);
    }

    #[test]
    fn two_processes_under_one_identifier_are_told_from_a_restart() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);

        assert!(!liveness.said("b", 1, false, start));
        assert!(!liveness.said("b", 2, false, start));
        assert!(!liveness.duplicated("b", start));
        assert!(liveness.said("b", 1, false, at(start, 1)));

        assert!(liveness.duplicated("b", at(start, 2)));
        assert!(!liveness.duplicated("b", at(start, 120)));
    }

    #[test]
    fn a_returning_node_is_not_alive_and_stays_declared_dead() {
        let start = Instant::now();
        let mut liveness = Liveness::new(start);
        let later = start + defaults::DEAD_AFTER;

        liveness.returning("b", true, later);

        assert_eq!(liveness.health("b", later), Health::Returning);
        assert!(liveness.declared_dead("b", later));
        liveness.returning("b", false, later);
        assert_ne!(liveness.health("b", later), Health::Returning);
    }
}

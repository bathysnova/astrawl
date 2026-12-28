//! Which node collects each target: rendezvous hashing with a bound on the load.
//!
//! Every node computes it from the same names, so that they agree without talking.
//! Changing anything here moves targets during an upgrade, and lets nodes of two
//! versions disagree.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;

/// Owner of each target among the eligible nodes, by identifier. Empty without any.
///
/// Each target ranks the nodes by a score, and goes to the first one with room
/// left: a node takes at most a tenth more than its share. The other targets
/// barely move when one is added, and a node which leaves only spreads its own.
pub(crate) fn owners<'a, 'b>(
    targets: impl IntoIterator<Item = &'a str>,
    nodes: &'b BTreeSet<String>,
) -> BTreeMap<&'a str, &'b str> {
    let mut targets: Vec<(u64, &str)> = targets.into_iter().map(|t| (hash(t), t)).collect();
    targets.sort_unstable();
    let mut owners = BTreeMap::new();
    if nodes.is_empty() {
        return owners;
    }
    // ceil(targets / nodes * 1.1), in integers.
    let room = (targets.len() * 11).div_ceil(nodes.len() * 10);
    let mut loads: Vec<(u64, &str, usize)> =
        nodes.iter().map(|n| (hash(n), n.as_str(), 0)).collect();
    for (seed, target) in targets {
        let best = loads
            .iter_mut()
            .filter(|(_, _, load)| *load < room)
            .max_by_key(|(node, id, _)| (mix(seed.wrapping_add(*node)), *id));
        // There is room for every target, as the bound is above the mean.
        if let Some((_, id, load)) = best {
            *load += 1;
            owners.insert(target, *id);
        }
    }
    owners
}

/// The first 8 bytes of SHA-256: the hasher of the standard library may change
/// between versions.
fn hash(text: &str) -> u64 {
    let digest = digest::digest(&digest::SHA256, text.as_bytes());
    let mut first = [0; 8];
    first.copy_from_slice(&digest.as_ref()[..8]);
    u64::from_be_bytes(first)
}

/// The finalizer of SplitMix64.
fn mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|i| format!("{prefix}{i}")).collect()
    }

    fn placed(targets: &[String], nodes: usize) -> BTreeMap<String, String> {
        let nodes: BTreeSet<_> = names("node", nodes).into_iter().collect();
        owners(targets.iter().map(String::as_str), &nodes)
            .into_iter()
            .map(|(t, n)| (t.to_owned(), n.to_owned()))
            .collect()
    }

    fn moved(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> usize {
        a.iter().filter(|(t, n)| b.get(*t) != Some(n)).count()
    }

    #[test]
    fn every_target_has_an_owner_and_no_node_is_overloaded() {
        let targets = names("leaf", 1000);

        let owners = placed(&targets, 10);

        assert_eq!(owners.len(), 1000);
        let mut loads = BTreeMap::<&str, usize>::new();
        for node in owners.values() {
            *loads.entry(node).or_default() += 1;
        }
        assert!(loads.values().all(|load| *load <= 110), "{loads:?}");
        assert_eq!(loads.len(), 10);
    }

    #[test]
    fn few_targets_move_when_a_node_or_a_target_is_added() {
        let mut targets = names("leaf", 1000);
        let before = placed(&targets, 10);

        // 91 is the least which can move.
        let joined = moved(&before, &placed(&targets, 11));
        assert!(joined < 130, "{joined}");

        targets.push("another".to_owned());
        let added = moved(&before, &placed(&targets, 10));
        assert!(added < 20, "{added}");
    }

    #[test]
    fn without_nodes_nothing_is_owned() {
        assert!(placed(&names("leaf", 3), 0).is_empty());
    }

    /// Changing one result would split a cluster during an upgrade.
    #[test]
    fn placement_does_not_change_between_versions() {
        let owners = placed(&names("leaf", 6), 3);

        let owners: Vec<_> = owners.values().map(String::as_str).collect();
        let expected = ["node0", "node1", "node1", "node0", "node1", "node2"];
        assert_eq!(owners, expected);
    }
}

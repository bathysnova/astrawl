//! Targets shared between the nodes of a cluster.

mod support;

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use astrawl::cluster::JoinToken;
use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use support::FakeTarget;
use support::node::TestNode;

const TARGETS: usize = 10;

/// A first node collecting [`TARGETS`] targets, spread over these devices.
async fn collecting(fakes: &[FakeTarget]) -> TestNode {
    let node = TestNode::start_listening("first").await;
    let put = async |path: &str, body: Value| {
        let (status, answer) = node.put(path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
    };
    put("/v1/outputs/out", json!("stdout")).await;
    let list = json!({
        "paths": ["/system"],
        "mode": {"STREAM": {"SAMPLE": {"sample_interval": "50ms"}}},
    });
    put("/v1/subscription-lists/system", list).await;
    let template = json!({
        "transport": "plaintext",
        "outputs": ["out"],
        "subscription_lists": ["system"],
        "retry_max": 1_000_000_000,
    });
    put("/v1/templates/lab", template).await;
    for i in 0..TARGETS {
        let address = fakes[i % fakes.len()].address();
        let (host, port) = address.rsplit_once(':').expect("port");
        let target = json!({
            "address": host,
            "port": port.parse::<u16>().expect("port number"),
            "templates": ["lab"],
        });
        put(&format!("/v1/targets/leaf{i}"), target).await;
    }
    node
}

async fn token(node: &TestNode) -> JoinToken {
    let answer = node
        .send(
            &node.token,
            Method::POST,
            "/v1/join-tokens",
            &[],
            Some(json!({})),
        )
        .await;
    let text = answer.body["token"].as_str().expect("token");
    text.parse().expect("a valid token")
}

/// The targets a node collects and receives data from.
async fn collects(node: &TestNode) -> BTreeSet<String> {
    let (_, status) = node.get("/v1/status").await;
    let targets = status["targets"].as_object().expect("targets").iter();
    targets
        .filter(|(_, lists)| lists["system"]["synced"] == true)
        .map(|(name, _)| name.clone())
        .collect()
}

/// Waits until each target is collected by exactly one of the nodes, and by each
/// node at least one.
async fn shared(nodes: &[&TestNode], fakes: &[FakeTarget]) {
    let expected: BTreeSet<_> = (0..TARGETS).map(|i| format!("leaf{i}")).collect();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut held = Vec::new();
            for node in nodes {
                held.push(collects(node).await);
            }
            let total: usize = held.iter().map(BTreeSet::len).sum();
            let all: BTreeSet<_> = held.iter().flatten().cloned().collect();
            if total == TARGETS
                && all == expected
                && held.iter().all(|h| !h.is_empty())
                && fakes.iter().map(FakeTarget::sessions).sum::<usize>() == TARGETS
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("never shared");
}

#[tokio::test]
async fn targets_are_shared_with_a_joining_node_and_taken_back_when_it_stops() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    shared(&[&first], &fakes).await;

    let second = TestNode::join("second", &token(&first).await).await;
    shared(&[&first, &second], &fakes).await;

    let _directory = second.stop().await;
    shared(&[&first], &fakes).await;
}

#[tokio::test]
async fn a_target_is_not_let_go_before_its_new_owner_collects_it() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    shared(&[&first], &fakes).await;
    // As a device which refuses a second session: the new owner cannot work.
    fakes[0].limit_sessions(TARGETS);

    let second = TestNode::join("second", &token(&first).await).await;
    tokio::time::sleep(Duration::from_secs(4)).await;

    assert_eq!(collects(&first).await.len(), TARGETS);
    assert!(collects(&second).await.is_empty());

    fakes[0].limit_sessions(usize::MAX);
    shared(&[&first, &second], &fakes).await;
}

#[tokio::test]
async fn targets_move_from_a_device_which_closes_the_older_session() {
    // One per target, as each such device only accepts one session.
    let mut fakes = Vec::new();
    for _ in 0..TARGETS {
        fakes.push(FakeTarget::start().await);
    }
    fakes.iter().for_each(FakeTarget::keep_newest_session_only);
    let first = collecting(&fakes).await;
    shared(&[&first], &fakes).await;

    let second = TestNode::join("second", &token(&first).await).await;

    // The two nodes do not take the sessions back from each other forever.
    shared(&[&first, &second], &fakes).await;
}

#[tokio::test]
async fn a_node_waits_before_reconnecting_to_a_target_it_no_longer_owns() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    shared(&[&first], &fakes).await;
    // The new owner cannot work, so that the first node keeps every target.
    fakes[0].limit_sessions(TARGETS);
    let second = TestNode::join("second", &token(&first).await).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    fakes[0].disconnect();

    // Longer than `retry_max`: the delay left to ask the owner.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, status) = first.get("/v1/status").await;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
            let targets = status["targets"].as_object().expect("targets").values();
            let waits = targets.filter_map(|lists| lists["system"]["retry_at"].as_u64());
            if waits
                .into_iter()
                .any(|at| u128::from(at) > now.as_millis() + 1500)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("never waited");
    drop(second);
}

/// The number of targets a node holds, whether they work or not.
async fn holds(node: &TestNode) -> usize {
    let (_, status) = node.get("/v1/status").await;
    status["targets"].as_object().expect("targets").len()
}

/// Waits until each node holds a part of the targets, and no target is held twice.
async fn split(first: &TestNode, second: &TestNode) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (mine, theirs) = (holds(first).await, holds(second).await);
            if mine > 0 && theirs > 0 && mine + theirs == TARGETS {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("never split");
}

#[tokio::test]
async fn targets_which_are_down_are_let_go() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    shared(&[&first], &fakes).await;
    fakes[0].limit_sessions(0);
    fakes[0].disconnect();

    let second = TestNode::join("second", &token(&first).await).await;

    split(&first, &second).await;
}

#[tokio::test]
async fn a_subscription_list_the_device_refuses_does_not_hold_a_target_back() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    let refused = json!({"paths": ["/forbidden"], "mode": "ONCE"});
    let (status, answer) = first.put("/v1/subscription-lists/refused", refused).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let template = json!({
        "transport": "plaintext",
        "outputs": ["out"],
        "subscription_lists": ["system", "refused"],
        "retry_max": 1_000_000_000,
    });
    let (status, answer) = first.put("/v1/templates/lab", template).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    shared(&[&first], &fakes).await;

    let second = TestNode::join("second", &token(&first).await).await;

    shared(&[&first, &second], &fakes).await;
}

#[tokio::test]
async fn a_node_taken_for_dead_is_covered_until_it_is_seen_again() {
    let fakes = [FakeTarget::start().await];
    let first = collecting(&fakes).await;
    let second = TestNode::start_relayed("second", Some(&token(&first).await)).await;
    shared(&[&first, &second], &fakes).await;
    let relay = second.relay.as_ref().expect("relayed");

    // Nobody reaches it, while it still collects and reaches the other one.
    relay.cut();
    tokio::time::timeout(Duration::from_secs(20), async {
        while collects(&first).await.len() < TARGETS {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("never covered");
    // Twice rather than not at all.
    assert!(fakes[0].sessions() > TARGETS);

    relay.restore();
    shared(&[&first, &second], &fakes).await;
}

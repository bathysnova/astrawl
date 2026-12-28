//! A node joining a cluster over the network.

mod support;

use std::time::Duration;

use std::fs;

use astrawl::cluster::{self, JoinToken, Joiner};
use astrawl::identity::{self, Identity};
use astrawl::store::Store;
use axum::http::{Method, StatusCode};
use serde_json::json;
use support::directory::Directory;
use support::node::TestNode;
use support::soon;

/// A new token of the node, as `join-token create` gets it.
async fn token(node: &TestNode) -> (String, JoinToken) {
    let answer = node
        .send(
            &node.token,
            Method::POST,
            "/v1/join-tokens",
            &[],
            Some(json!({})),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let text = answer.body["token"].as_str().expect("token");
    let id = answer.body["id"].as_str().expect("id").to_owned();
    (id, text.parse().expect("a valid token"))
}

/// Joins with what `directory` holds, as `astrawl start --join` does.
async fn join(
    directory: &Directory,
    token: &JoinToken,
    peer: Option<&str>,
    name: &str,
) -> Result<(), String> {
    let mut store = directory.open();
    let local = identity::local_node(&store, Some(name)).expect("local node");
    let joiner = Joiner {
        node_id: local.id,
        name: local.name,
        address: "127.0.0.1:1".to_owned(),
    };
    let joined = soon(cluster::join(&mut store, token, peer, &joiner)).await;
    joined.map_err(|e| e.to_string())
}

#[tokio::test]
async fn a_node_joins_and_holds_the_same_objects() {
    let member = TestNode::start_listening("first").await;
    let template = json!({
        "credentials": {"username": "admin", "password": "hunter2"},
        "outputs": [],
    });
    let (status, body) = member.put("/v1/templates/lab", template).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, token) = token(&member).await;
    let directory = Directory::new();

    join(&directory, &token, None, "second")
        .await
        .expect("join");

    let mut store = directory.open();
    let lab = &store.config().templates["lab"];
    let credentials = lab.credentials.as_ref().expect("credentials");
    assert_eq!(credentials.password.expose(), Some("hunter2"));
    let saved = fs::read_to_string(directory.0.join("config.json")).expect("saved");
    assert!(!saved.contains("hunter2") && !saved.contains("PRIVATE KEY"));
    let identity = Identity::load_or_create(&mut store, &[], None).expect("identity");
    assert_eq!(identity.authority, member.certificate());
    assert_eq!(identity.token, member.token);
    let (_, nodes) = member.get("/v1/nodes").await;
    assert_eq!(nodes[&identity.node_id]["name"], "second", "{nodes}");
    assert_eq!(nodes.as_object().expect("nodes").len(), 2, "{nodes}");
}

#[tokio::test]
async fn an_interrupted_join_can_be_tried_again() {
    let member = TestNode::start_listening("first").await;
    let (_, token) = token(&member).await;
    let directory = Directory::new();
    join(&directory, &token, None, "second")
        .await
        .expect("join");
    // As if the answer had been lost: the key of the node is still there.
    fs::remove_file(directory.0.join("config.json")).expect("remove");

    join(&directory, &token, None, "second")
        .await
        .expect("again");

    let (_, nodes) = member.get("/v1/nodes").await;
    assert_eq!(nodes.as_object().expect("nodes").len(), 2, "{nodes}");
}

#[tokio::test]
async fn a_member_of_another_cluster_is_not_told_the_secret() {
    let member = TestNode::start_listening("first").await;
    let other = TestNode::start_listening("other").await;
    let (_, token) = token(&member).await;
    let directory = Directory::new();

    let refused = join(&directory, &token, Some(&other.cluster_address()), "second").await;

    let error = refused.expect_err("joined");
    assert!(error.contains("cannot join"), "{error}");
    assert!(!Store::exists(&directory.0), "something was saved");
}

#[tokio::test]
async fn a_revoked_token_is_refused() {
    let member = TestNode::start_listening("first").await;
    let (id, token) = token(&member).await;
    let (status, _) = member.delete(&format!("/v1/join-tokens/{id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let directory = Directory::new();

    let refused = join(&directory, &token, None, "second").await;

    let error = refused.expect_err("joined");
    assert!(error.contains("revoked"), "{error}");
    assert!(!Store::exists(&directory.0), "something was saved");
}

#[tokio::test]
async fn a_node_which_does_not_listen_gives_no_token() {
    let node = TestNode::start().await;

    let answer = node
        .send(
            &node.token,
            Method::POST,
            "/v1/join-tokens",
            &[],
            Some(json!({})),
        )
        .await;

    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
}

/// Waits until the object at `path` of the node is, or is not, there.
async fn wait_until(node: &TestNode, path: &str, there: bool) {
    soon(async {
        while (node.get(path).await.0 == StatusCode::OK) != there {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

async fn add_output(node: &TestNode, name: &str) -> serde_json::Value {
    let (status, body) = node
        .put(&format!("/v1/outputs/{name}"), json!("stdout"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn a_write_on_any_node_is_on_the_others_when_it_answers() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;

    let body = add_output(&first, "one").await;
    assert_eq!(body.get("missing"), None, "{body}");
    assert_eq!(second.get("/v1/outputs/one").await.0, StatusCode::OK);
    add_output(&second, "two").await;
    assert_eq!(first.get("/v1/outputs/two").await.0, StatusCode::OK);

    let (status, body) = second.delete("/v1/outputs/one").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(first.get("/v1/outputs/one").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_version_read_on_one_node_holds_on_another() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;
    add_output(&first, "one").await;
    let read = first
        .send(&first.token, Method::GET, "/v1/outputs/one", &[], None)
        .await;
    let etag = read.etag.expect("a version");

    let current = [(axum::http::header::IF_MATCH, etag.as_str())];
    let answer = second
        .send(
            &second.token,
            Method::DELETE,
            "/v1/outputs/one",
            &current,
            None,
        )
        .await;

    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
}

#[tokio::test]
async fn nodes_admitted_by_different_members_get_to_know_each_other() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;
    let (_, later) = self::token(&second).await;

    let third = TestNode::join("third", &later).await;
    add_output(&third, "from-third").await;

    wait_until(&first, "/v1/outputs/from-third", true).await;
    wait_until(&second, "/v1/outputs/from-third", true).await;
    let (_, nodes) = first.get("/v1/nodes").await;
    assert_eq!(nodes.as_object().expect("nodes").len(), 3, "{nodes}");
}

#[tokio::test]
async fn a_node_which_was_away_is_reported_and_catches_up() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;
    add_output(&first, "before").await;
    let address = second.cluster_address();
    let directory = second.stop().await;

    let body = add_output(&first, "meanwhile").await;
    let (status, _) = first.delete("/v1/outputs/before").await;
    let second = TestNode::start_again(directory, &address).await;

    assert_eq!(body["missing"][0]["node"], "second", "{body}");
    assert_eq!(status, StatusCode::OK);
    wait_until(&second, "/v1/outputs/meanwhile", true).await;
    wait_until(&second, "/v1/outputs/before", false).await;
    // Waited for again, once a call reached it: it can be seen alive just
    // before.
    soon(async {
        while add_output(&first, "after").await.get("missing").is_some() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_replaced_api_token_is_replaced_everywhere() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;

    let answer = first
        .send(
            &first.token,
            Method::POST,
            "/v1/api-token",
            &[],
            Some(json!({})),
        )
        .await;

    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let old = second
        .send(&second.token, Method::GET, "/v1/outputs", &[], None)
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let renewed = fs::read_to_string(second.directory.0.join("token")).expect("token");
    assert_ne!(renewed, second.token);
    let new = second
        .send(&renewed, Method::GET, "/v1/outputs", &[], None)
        .await;
    assert_eq!(new.status, StatusCode::OK);
}

/// The identifier of the node of this name, as `node` knows it.
async fn id_of(node: &TestNode, name: &str) -> Option<String> {
    let (_, nodes) = node.get("/v1/nodes").await;
    let mut nodes = nodes.as_object().expect("nodes").iter();
    let found = nodes.find(|(_, node)| node["name"] == name);
    found.map(|(id, _)| id.clone())
}

#[tokio::test]
async fn a_connection_lost_without_a_word_is_replaced() {
    // Both directions: one left alone would repair the other.
    let first = TestNode::start_relayed("first", None).await;
    let (_, token) = token(&first).await;
    let second = TestNode::start_relayed("second", Some(&token)).await;
    add_output(&first, "before").await;
    add_output(&second, "also").await;

    for node in [&first, &second] {
        node.relay.as_ref().expect("relayed").freeze();
    }
    add_output(&first, "after").await;

    tokio::time::timeout(Duration::from_secs(40), async {
        while second.get("/v1/outputs/after").await.0 != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("never received");
}

#[tokio::test]
async fn stopping_releases_the_data_directory_during_a_synchronisation() {
    let first = TestNode::start_relayed("first", None).await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;
    let address = second.cluster_address();
    let directory = second.stop().await;
    // The synchronisation a node starts with now never ends.
    first.relay.as_ref().expect("relayed").freeze();

    let second = TestNode::start_again(directory, &address).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let directory = second.stop().await;

    directory.try_open().expect("still locked");
}

/// Waits for `node` to report `state` for the node of this name, and returns how
/// long it took.
async fn wait_state(node: &TestNode, name: &str, state: &str) -> Duration {
    let start = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (_, nodes) = node.get("/v1/nodes").await;
            let mut nodes = nodes.as_object().expect("nodes").values();
            if nodes.any(|n| n["name"] == name && n["state"] == state) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name} never {state}"));
    start.elapsed()
}

#[tokio::test]
async fn a_node_which_stops_is_seen_as_such_at_once() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;
    wait_state(&first, "second", "alive").await;
    wait_state(&second, "first", "alive").await;
    let address = second.cluster_address();

    let directory = second.stop().await;

    // Told by the node itself, well before its silence would tell.
    let taken = wait_state(&first, "second", "leaving").await;
    assert!(taken < Duration::from_secs(2), "{taken:?}");
    wait_state(&first, "second", "stopped").await;

    let _second = TestNode::start_again(directory, &address).await;
    wait_state(&first, "second", "alive").await;
}

#[tokio::test]
async fn an_unreachable_node_is_dead_until_it_answers_again() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::start_relayed("second", Some(&token)).await;
    wait_state(&first, "second", "alive").await;
    let relay = second.relay.as_ref().expect("relayed");

    relay.cut();
    let taken = wait_state(&first, "second", "dead").await;
    assert!(taken > Duration::from_secs(2), "{taken:?}");
    // It still reaches the other one.
    wait_state(&second, "first", "alive").await;

    relay.restore();
    wait_state(&first, "second", "alive").await;
}

#[tokio::test]
async fn a_missed_write_is_caught_up_by_the_next_pings() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::start_relayed("second", Some(&token)).await;
    wait_state(&first, "second", "alive").await;

    // The push cannot reach it: it finds out by asking.
    second.relay.as_ref().expect("relayed").cut();
    add_output(&first, "missed").await;

    // Well before the periodic synchronisation.
    tokio::time::timeout(Duration::from_secs(5), async {
        while second.get("/v1/outputs/missed").await.0 != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("not caught up");
}

#[tokio::test]
async fn a_node_which_answers_is_removed_only_by_force_and_then_stops() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;

    let (status, body) = first.delete("/v1/nodes/second").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = first.delete("/v1/nodes/first").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = first.delete("/v1/nodes/second?force=true").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(id_of(&first, "second").await, None);
    let (_, tokens) = first.get("/v1/join-tokens").await;
    assert_eq!(tokens, json!({}), "tokens it knew are still valid");

    // It learns it at its next call.
    add_output(&second, "too-late").await;
    let reason = second.failed().await;
    assert!(reason.contains("removed"), "{reason}");
    assert_eq!(
        first.get("/v1/outputs/too-late").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_token_names_the_node_which_created_it_first() {
    let first = TestNode::start_listening("first").await;
    let (_, token) = token(&first).await;
    let second = TestNode::join("second", &token).await;

    for node in [&first, &second] {
        let (_, token) = self::token(node).await;
        assert_eq!(token.addresses[0], node.cluster_address());
        assert_eq!(token.addresses.len(), 2);
    }
}

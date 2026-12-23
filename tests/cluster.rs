//! A node joining a cluster over the network.

mod support;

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
    assert_eq!(nodes["second"]["id"], identity.node_id.as_str());
    assert!(nodes["first"].is_object(), "{nodes}");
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

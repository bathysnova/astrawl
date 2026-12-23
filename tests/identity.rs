//! The identity of the cluster and of the node, in its data directory.

mod support;

use std::fs;

use astrawl::api::{CA_FILE, Client, Identity, TOKEN_FILE};
use axum::http::Method;
use serde_json::Value;
use support::directory::Directory;
use support::node::TestNode;

fn file(directory: &Directory, name: &str) -> String {
    fs::read_to_string(directory.0.join(name)).expect(name)
}

fn load(directory: &Directory, names: &[String]) -> Identity {
    Identity::load_or_create(&mut directory.open(), names, None).expect("identity")
}

fn node_certificate(directory: &Directory) -> Value {
    let node: Value = serde_json::from_str(&file(directory, "node.json")).expect("JSON");
    node["certificate"].clone()
}

#[test]
fn the_identity_is_kept_and_its_secrets_sealed() {
    let directory = Directory::new();
    let first = load(&directory, &[]);
    let certificate = node_certificate(&directory);
    // The copy for local clients comes back if lost.
    fs::remove_file(directory.0.join(TOKEN_FILE)).expect("token file");

    let second = load(&directory, &[]);

    assert_eq!(second.authority, first.authority);
    assert_eq!(second.token, first.token);
    assert_eq!(node_certificate(&directory), certificate);
    assert_eq!(file(&directory, CA_FILE), first.authority);
    assert_eq!(file(&directory, TOKEN_FILE), first.token);
    for name in ["config.json", "node.json"] {
        let text = file(&directory, name);
        assert!(!text.contains("PRIVATE KEY"), "{name} holds a key");
        assert!(!text.contains(&first.token), "{name} holds the token");
    }
}

#[test]
fn new_names_are_signed_by_the_same_authority() {
    let directory = Directory::new();
    let first = load(&directory, &[]);
    let certificate = node_certificate(&directory);
    let names = ["node1.test".to_owned()];

    let second = load(&directory, &names);
    let renamed = node_certificate(&directory);

    assert_ne!(renamed, certificate);
    assert_eq!(second.authority, first.authority);
    // Kept when none are given.
    load(&directory, &[]);
    assert_eq!(node_certificate(&directory), renamed);
}

#[tokio::test]
async fn a_client_trusting_another_cluster_is_refused() {
    let node = TestNode::start().await;
    let other = TestNode::start().await;

    let client = Client::new(&node.address(), other.certificate(), &node.token).expect("client");
    let answer = client.send(Method::GET, "/v1/status", &[], None).await;

    assert!(answer.is_err(), "the certificate was accepted");
}

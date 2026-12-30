//! The identity of the node, in its data directory.

mod support;

use std::fs;

use astrawl::api::{CERTIFICATE_FILE, Client, Identity, TOKEN_FILE};
use axum::http::Method;
use support::directory::Directory;
use support::node::TestNode;

fn file(directory: &Directory, name: &str) -> String {
    fs::read_to_string(directory.0.join(name)).expect(name)
}

fn load(directory: &Directory, names: &[String]) -> Identity {
    Identity::load_or_create(&mut directory.open(), names).expect("identity")
}

#[test]
fn the_identity_is_kept_and_its_key_sealed() {
    let directory = Directory::new();
    let first = load(&directory, &[]);

    let second = load(&directory, &["node1.test".to_owned()]);

    // Names are only read when the certificate is generated.
    assert_eq!(second.certificate, first.certificate);
    assert_eq!(second.token, first.token);
    assert_eq!(file(&directory, CERTIFICATE_FILE), first.certificate);
    assert_eq!(file(&directory, TOKEN_FILE), first.token);
    assert!(!file(&directory, "api.key").contains("PRIVATE KEY"));
}

#[tokio::test]
async fn a_client_trusting_another_node_is_refused() {
    let node = TestNode::start().await;
    let other = TestNode::start().await;

    let client = Client::new(&node.address(), other.certificate(), &node.token).expect("client");
    let answer = client.send(Method::GET, "/v1/status", &[], None).await;

    assert!(answer.is_err(), "the certificate was accepted");
}

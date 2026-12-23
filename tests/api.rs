//! A node configured through its API, against the fake target.

mod support;

use std::time::Duration;

use axum::http::{Method, StatusCode, header};
use serde_json::{Value, json};
use support::directory::Directory;
use support::node::TestNode;
use support::{FakeTarget, PASSWORD, USERNAME};

async fn created(node: &TestNode, path: &str, body: Value) {
    let (status, response) = node.put(path, body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{path}: {response}");
}

/// Makes the node collect `/system` from a secured fake target, as `leaf`.
async fn configure(node: &TestNode, fake: &FakeTarget) {
    let address = fake.address();
    let (host, port) = address.rsplit_once(':').expect("port");
    created(node, "/v1/outputs/out", json!("stdout")).await;
    let list = json!({
        "paths": ["/system"],
        "mode": {"STREAM": {"SAMPLE": {"sample_interval": "20ms"}}},
    });
    created(node, "/v1/subscription-lists/system", list).await;
    let template = json!({
        "transport": {"tls": {"verification": "disabled"}},
        "credentials": {"username": USERNAME, "password": PASSWORD},
        "outputs": ["out"],
    });
    created(node, "/v1/templates/lab", template).await;
    let target = json!({
        "address": host,
        "port": port.parse::<u16>().expect("port number"),
        "templates": ["lab"],
        "subscription_lists": ["system"],
    });
    created(node, "/v1/targets/leaf", target).await;
}

/// Waits until the status of the node satisfies `done`.
async fn wait_for_status(node: &TestNode, done: impl Fn(&Value) -> bool) -> Value {
    let reached = async {
        loop {
            let (status, body) = node.get("/v1/status").await;
            assert_eq!(status, StatusCode::OK);
            if done(&body) {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), reached)
        .await
        .expect("status not reached")
}

fn receives(status: &Value) -> bool {
    status["targets"]["leaf"]["system"]["last_received"].is_u64()
}

#[tokio::test]
async fn nothing_answers_without_the_token() {
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;

    for path in ["/v1/status", "/v1/templates", "/nowhere"] {
        for token in ["", "wrong"] {
            let (status, _) = node.request_as(token, Method::GET, path, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }
    let body = Some(json!("stdout"));
    let (status, _) = node
        .request_as("wrong", Method::PUT, "/v1/outputs/out", body)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(node.get("/v1/outputs").await.1, json!({}));
    assert_eq!(node.get("/nowhere").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_target_added_through_the_api_is_collected() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;

    configure(&node, &fake).await;

    let status = wait_for_status(&node, receives).await;
    assert_eq!(status["targets"]["leaf"]["system"]["error"], Value::Null);
}

#[tokio::test]
async fn a_restarted_node_collects_again() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;
    wait_for_status(&node, receives).await;
    let token = node.token.clone();

    node.stop().await;
    let node = TestNode::start(&directory.0).await;

    assert_eq!(node.token, token);
    wait_for_status(&node, receives).await;
}

#[tokio::test]
async fn secrets_are_not_returned_and_survive_being_sent_back() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;

    for path in [
        "/v1/templates",
        "/v1/templates/lab",
        "/v1/targets/leaf/resolved",
    ] {
        let (status, body) = node.get(path).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.to_string().contains(PASSWORD), "{path}: {body}");
    }
    let (_, mut template) = node.get("/v1/templates/lab").await;
    assert_eq!(template["credentials"]["password"], json!({"sealed": ""}));

    // Changes something else, sending the redacted password back.
    template["retry_max"] = json!("1s");
    created(&node, "/v1/templates/lab", template).await;

    // The change restarted the collection, which still authenticates.
    wait_for_status(&node, receives).await;
    let (_, resolved) = node.get("/v1/targets/leaf/resolved").await;
    assert_eq!(resolved["retry_max"], json!(1_000_000_000_u64));
    assert_eq!(resolved["username"], json!(USERNAME));
}

#[tokio::test]
async fn a_redacted_secret_cannot_create_an_object() {
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;

    let template = json!({"credentials": {"username": "admin", "password": {"sealed": ""}}});
    let (status, _) = node.put("/v1/templates/new", template).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mistakes_are_refused_and_change_nothing() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;
    let (_, before) = node.get("/v1/targets").await;

    let (status, body) = node.delete("/v1/templates/lab").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].as_str().unwrap().contains("target leaf"));

    // Misspelled fields are not silently ignored.
    for (path, body) in [
        (
            "/v1/targets/spine",
            json!({"address": "spine", "pasword": "x"}),
        ),
        ("/v1/templates/other", json!({"usernme": "x"})),
        // Half an account.
        (
            "/v1/templates/other",
            json!({"credentials": {"username": "x"}}),
        ),
        (
            "/v1/subscription-lists/other",
            json!({"paths": ["/a"], "mode": "ONCE", "update_only": true}),
        ),
    ] {
        let (status, response) = node.put(path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {response}");
    }

    assert_eq!(node.get("/v1/targets").await.1, before);
    assert_eq!(node.get("/v1/targets/spine").await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        node.delete("/v1/targets/spine").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_deleted_target_is_no_longer_collected() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;
    wait_for_status(&node, receives).await;

    let (status, _) = node.delete("/v1/targets/leaf").await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(node.get("/v1/status").await.1["targets"], json!({}));
}

#[tokio::test]
async fn the_status_tells_why_a_collection_fails() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;

    let (_, mut template) = node.get("/v1/templates/lab").await;
    template["credentials"]["password"] = json!("wrong");
    created(&node, "/v1/templates/lab", template).await;

    let failed = |s: &Value| s["targets"]["leaf"]["system"]["error"].is_string();
    let status = wait_for_status(&node, failed).await;
    let error = status["targets"]["leaf"]["system"]["error"].as_str();
    assert!(error.unwrap().contains("Unauthenticated"), "{status}");
}

#[tokio::test]
async fn the_status_forgets_an_error_once_subscribed_again() {
    let fake = FakeTarget::start_secure().await;
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    configure(&node, &fake).await;
    wait_for_status(&node, receives).await;
    // A list which gets no data after reconnecting, only the end of the state.
    let quiet = json!({
        "paths": ["/system"],
        "mode": {"STREAM": "ON_CHANGE"},
        "updates_only": true,
    });
    created(&node, "/v1/subscription-lists/system", quiet).await;
    while fake.requests().len() < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let error = |status: &Value| status["targets"]["leaf"]["system"]["error"].clone();

    fake.disconnect();
    wait_for_status(&node, |status| !error(status).is_null()).await;

    wait_for_status(&node, |status| error(status).is_null()).await;
}

#[tokio::test]
async fn a_write_on_an_outdated_version_is_refused() {
    let directory = Directory::new();
    let node = TestNode::start(&directory.0).await;
    let path = "/v1/templates/lab";
    let body = |port: u16| Some(json!({ "port": port }));
    let absent = [(header::IF_NONE_MATCH, "*")];

    let created = node.send(Method::PUT, path, &absent, body(1)).await;
    assert_eq!(created.status, StatusCode::NO_CONTENT);
    let again = node.send(Method::PUT, path, &absent, body(2)).await;
    assert_eq!(again.status, StatusCode::PRECONDITION_FAILED);

    let read = node.send(Method::GET, path, &[], None).await;
    let version = read.etag.expect("a version");
    let current = [(header::IF_MATCH, version.as_str())];
    let changed = node.send(Method::PUT, path, &current, body(3)).await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);

    // As a second administrator who read before that change.
    let lost = node.send(Method::PUT, path, &current, body(4)).await;
    assert_eq!(lost.status, StatusCode::PRECONDITION_FAILED);
    let deleted = node.send(Method::DELETE, path, &current, None).await;
    assert_eq!(deleted.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(node.get(path).await.1["port"], json!(3));

    let unreadable = [(header::IF_MATCH, "3")];
    let refused = node.send(Method::PUT, path, &unreadable, body(5)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
}

//! A node configured through its API, against the fake target.

mod support;

use std::sync::Arc;
use std::time::Duration;

use astrawl::defaults::API_SHUTDOWN_TIMEOUT;
use axum::http::{Method, StatusCode, header};
use serde_json::{Value, json};
use support::node::TestNode;
use support::{FakeTarget, PASSWORD, USERNAME, soon};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

async fn created(node: &TestNode, path: &str, body: Value) {
    let (status, response) = node.put(path, body).await;
    assert_eq!(status, StatusCode::OK, "{path}: {response}");
}

/// A node collecting `/system` from a secured fake target, as `leaf`.
async fn configured() -> (FakeTarget, TestNode) {
    let fake = FakeTarget::start_secure().await;
    let node = TestNode::start().await;
    let address = fake.address();
    let (host, port) = address.rsplit_once(':').expect("port");
    created(&node, "/v1/outputs/out", json!("stdout")).await;
    let list = json!({
        "paths": ["/system"],
        "mode": {"STREAM": {"SAMPLE": {"sample_interval": "20ms"}}},
    });
    created(&node, "/v1/subscription-lists/system", list).await;
    let template = json!({
        "transport": {"tls": {"verification": "disabled"}},
        "credentials": {"username": USERNAME, "password": PASSWORD},
        "outputs": ["out"],
    });
    created(&node, "/v1/templates/lab", template).await;
    let target = json!({
        "address": host,
        "port": port.parse::<u16>().expect("port number"),
        "templates": ["lab"],
        "subscription_lists": ["system"],
    });
    created(&node, "/v1/targets/leaf", target).await;
    (fake, node)
}

/// Waits until the status of the node satisfies `done`.
async fn wait_for_status(node: &TestNode, done: impl Fn(&Value) -> bool) -> Value {
    soon(async {
        loop {
            let (status, body) = node.get("/v1/status").await;
            assert_eq!(status, StatusCode::OK);
            if done(&body) {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

fn receives(status: &Value) -> bool {
    status["targets"]["leaf"]["system"]["last_received"].is_u64()
}

#[tokio::test]
async fn nothing_answers_without_the_token() {
    let node = TestNode::start().await;

    for (method, path) in [
        (Method::GET, "/v1/status"),
        (Method::GET, "/v1/templates"),
        (Method::GET, "/nowhere"),
        (Method::PUT, "/v1/outputs/out"),
    ] {
        for token in ["", "wrong"] {
            let body = Some(json!("stdout"));
            let answer = node.send(token, method.clone(), path, &[], body).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
        }
    }
    assert_eq!(node.get("/v1/outputs").await.1, json!({}));
    assert_eq!(node.get("/nowhere").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_target_added_through_the_api_is_collected() {
    let (_fake, node) = configured().await;

    let status = wait_for_status(&node, receives).await;
    assert_eq!(status["targets"]["leaf"]["system"]["error"], Value::Null);
}

#[tokio::test]
async fn a_list_without_data_is_synced() {
    let (_fake, node) = configured().await;
    // Only the end of the initial state is sent, until something changes.
    let list = json!({
        "paths": ["/system"],
        "mode": {"STREAM": {"ON_CHANGE": {}}},
        "updates_only": true,
    });
    // A list of its own: nothing received before can be counted for it.
    created(&node, "/v1/subscription-lists/quiet", list).await;
    let (_, mut target) = node.get("/v1/targets/leaf").await;
    target["subscription_lists"] = json!(["quiet"]);
    node.put("/v1/targets/leaf", target).await;

    let synced = |status: &Value| status["targets"]["leaf"]["quiet"]["synced"] == true;
    let status = wait_for_status(&node, synced).await;

    let collection = &status["targets"]["leaf"]["quiet"];
    assert_eq!(collection["last_received"], Value::Null);
    assert_eq!(collection["error"], Value::Null);
}

#[tokio::test]
async fn a_restarted_node_collects_again() {
    let (_fake, node) = configured().await;
    wait_for_status(&node, receives).await;
    let token = node.token.clone();

    let node = node.restart().await;

    assert_eq!(node.token, token);
    wait_for_status(&node, receives).await;
}

#[tokio::test]
async fn secrets_are_not_returned_and_survive_being_sent_back() {
    let (fake, node) = configured().await;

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
    wait_for_status(&node, receives).await;
    let subscribed = fake.requests().len();
    template["retry_max"] = json!("1s");
    template["transport"]["tls"]["server_name"] = json!("localhost");
    created(&node, "/v1/templates/lab", template).await;

    // The new server name restarted the collection, which still authenticates.
    soon(async {
        while fake.requests().len() == subscribed {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let (_, resolved) = node.get("/v1/targets/leaf/resolved").await;
    assert_eq!(resolved["retry_max"], json!(1_000_000_000_u64));
    assert_eq!(resolved["username"], json!(USERNAME));
}

#[tokio::test]
async fn a_redacted_secret_cannot_create_an_object() {
    let node = TestNode::start().await;

    let template = json!({"credentials": {"username": "admin", "password": {"sealed": ""}}});
    let (status, _) = node.put("/v1/templates/new", template).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mistakes_are_refused_and_change_nothing() {
    let (_fake, node) = configured().await;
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
    let (_fake, node) = configured().await;
    wait_for_status(&node, receives).await;

    let (status, _) = node.delete("/v1/targets/leaf").await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(node.get("/v1/status").await.1["targets"], json!({}));
}

#[tokio::test]
async fn the_status_tells_why_a_collection_fails() {
    let (_fake, node) = configured().await;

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
    let (fake, node) = configured().await;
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
    let node = TestNode::start().await;
    let path = "/v1/templates/lab";
    let body = |port: u16| Some(json!({ "port": port }));
    let absent = [(header::IF_NONE_MATCH, "*")];

    let send = async |method, headers: &[_], body| {
        let answer = node.send(&node.token, method, path, headers, body).await;
        (answer.status.as_u16(), answer.etag)
    };

    assert_eq!(send(Method::PUT, &absent, body(1)).await.0, 200);
    assert_eq!(send(Method::PUT, &absent, body(2)).await.0, 412);

    let version = send(Method::GET, &[], None).await.1.expect("a version");
    let current = [(header::IF_MATCH, version.as_str())];
    assert_eq!(send(Method::PUT, &current, body(3)).await.0, 200);

    // As a second administrator who read before that change.
    assert_eq!(send(Method::PUT, &current, body(4)).await.0, 412);
    assert_eq!(send(Method::DELETE, &current, None).await.0, 412);
    let unreadable = [(header::IF_MATCH, "3")];
    assert_eq!(send(Method::PUT, &unreadable, body(5)).await.0, 412);
    assert_eq!(node.get(path).await.1["port"], json!(3));
}

#[tokio::test]
async fn an_unfinished_request_does_not_hold_the_shutdown() {
    let node = TestNode::start().await;
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(node.certificate().as_bytes()) {
        roots.add(certificate.expect("certificate")).expect("root");
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = TcpStream::connect(node.address()).await.expect("connect");
    let name = ServerName::try_from("localhost").expect("name");
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector.connect(name, stream).await.expect("handshake");
    stream
        .write_all(b"GET /v1/status HTTP/1.1\r\n")
        .await
        .expect("write");
    stream.flush().await.expect("flush");
    // Lets the server start reading the request.
    sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    let _ = node.stop().await;

    // It waited for the client, but not forever.
    let waited = started.elapsed();
    assert!(waited >= API_SHUTDOWN_TIMEOUT, "{waited:?}");
}

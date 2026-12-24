//! What `astrawl start` refuses, before anything others could see of it.

mod support;

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use support::directory::Directory;
use support::node::TestNode;

/// Runs `astrawl start`, which must fail, and returns what it says.
async fn refused(directory: &Path, arguments: &str, join: Option<String>) -> String {
    let directory = directory.to_owned();
    let arguments = arguments.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_astrawl"));
        command
            .arg("start")
            .args(arguments.split_whitespace())
            .env("ASTRAWL_DATA_DIR", directory)
            .env_remove("ASTRAWL_CLUSTER_LISTEN")
            .env_remove("ASTRAWL_JOIN")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(join) = join {
            command.env("ASTRAWL_JOIN", join);
        }
        let mut child = command.spawn().expect("run astrawl");
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("child").is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("it started: {arguments}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().expect("output");
        assert!(!output.status.success(), "it succeeded: {arguments}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    })
    .await
    .expect("command task")
}

/// A token of the cluster of `member`, as text.
async fn token(member: &TestNode) -> String {
    let client = member
        .send(
            &member.token,
            axum::http::Method::POST,
            "/v1/join-tokens",
            &[],
            Some(json!({})),
        )
        .await;
    client.body["token"].as_str().expect("token").to_owned()
}

#[tokio::test]
async fn joining_with_a_local_mistake_leaves_no_trace_in_the_cluster() {
    let member = TestNode::start_listening("first").await;
    let token = token(&member).await;
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let taken = taken.local_addr().map(|a| (taken, a)).expect("address");
    let listen = "--cluster-listen 127.0.0.1:0 --node-name second";

    for mistake in [
        "--listen 127.0.0.1:0 --advertise nohostport".to_owned(),
        format!("--listen {}", taken.1),
    ] {
        let directory = Directory::new();
        let arguments = format!("{listen} {mistake}");
        refused(&directory.0, &arguments, Some(token.clone())).await;

        let (_, nodes) = member.get("/v1/nodes").await;
        let count = nodes.as_object().expect("nodes").len();
        assert_eq!(count, 1, "{mistake}: {nodes}");
    }
}

#[tokio::test]
async fn an_empty_join_variable_is_no_variable() {
    let directory = Directory::new();

    let error = refused(&directory.0, "", Some(String::new())).await;

    assert!(error.contains("use --init"), "{error}");
}

#[tokio::test]
async fn a_member_does_not_restart_in_a_way_which_harms_the_cluster() {
    let first = TestNode::start_listening("first").await;
    let text = token(&first).await;
    let second = TestNode::join("second", &text.parse().expect("token")).await;
    let directory = second.stop().await;
    let common = "--listen 127.0.0.1:0";
    let listening = format!("{common} --cluster-listen 127.0.0.1:0");

    let silent = refused(&directory.0, common, None).await;
    let renamed = refused(
        &directory.0,
        &format!("{listening} --node-name first"),
        None,
    )
    .await;
    std::fs::remove_file(directory.0.join("node.json")).expect("node.json");
    let anonymous = refused(&directory.0, &listening, None).await;

    assert!(silent.contains("--cluster-listen"), "{silent}");
    assert!(renamed.contains("another node is named first"), "{renamed}");
    assert!(anonymous.contains("node.json is missing"), "{anonymous}");
}

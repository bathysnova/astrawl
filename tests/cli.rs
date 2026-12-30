//! The configuration commands, run as a user would against a node.

mod support;

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use support::node::TestNode;
use support::{FakeTarget, PASSWORD, USERNAME, soon};

/// The binary, set up to reach one node.
#[derive(Clone)]
struct Cli {
    data_dir: PathBuf,
    server: String,
}

struct Ran {
    success: bool,
    stdout: String,
    stderr: String,
}

impl Cli {
    fn new(node: &TestNode) -> Self {
        Self {
            data_dir: node.directory.0.clone(),
            server: node.address(),
        }
    }

    /// Runs `astrawl` with arguments separated by spaces.
    async fn run_with(&self, arguments: &str, input: &str) -> Ran {
        let cli = self.clone();
        let (arguments, input) = (arguments.to_owned(), input.to_owned());
        // Blocking, while the node keeps being served.
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new(env!("CARGO_BIN_EXE_astrawl"))
                .args(arguments.split_whitespace())
                .env("ASTRAWL_DATA_DIR", &cli.data_dir)
                .env("ASTRAWL_SERVER", &cli.server)
                .env_remove("ASTRAWL_TOKEN")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run astrawl");
            // A command which fails early does not read it.
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
            let output = child.wait_with_output().expect("astrawl output");
            Ran {
                success: output.status.success(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        })
        .await
        .expect("command task")
    }

    /// Runs a command which must succeed, returning what it prints.
    async fn ok(&self, arguments: &str) -> String {
        let ran = self.run_with(arguments, "").await;
        assert!(ran.success, "{arguments}: {}", ran.stderr);
        ran.stdout
    }

    /// Runs a command which must fail, returning its error.
    async fn fails(&self, arguments: &str) -> String {
        let ran = self.run_with(arguments, "").await;
        assert!(!ran.success, "{arguments} succeeded: {}", ran.stdout);
        ran.stderr
    }

    async fn json(&self, arguments: &str) -> Value {
        let printed = self.ok(&format!("{arguments} --json")).await;
        serde_json::from_str(&printed).expect("JSON")
    }
}

/// A node with an output, a list, a template with the credentials and target
/// `leaf`, all to be kept while the commands run.
async fn configured() -> ((FakeTarget, TestNode), Cli) {
    let fake = FakeTarget::start_secure().await;
    let node = TestNode::start().await;
    let cli = Cli::new(&node);
    let address = fake.address();
    let (host, port) = address.rsplit_once(':').expect("port");
    cli.ok("output add out").await;
    cli.ok("subscription-list add system --path /system --sample-interval 20ms")
        .await;
    let add = format!(
        "template add lab --tls-skip-verify --output out --username {USERNAME} --password-stdin"
    );
    let ran = cli.run_with(&add, &format!("{PASSWORD}\n")).await;
    assert!(ran.success, "{}", ran.stderr);
    cli.ok(&format!(
        "target add leaf {host} --port {port} --template lab --subscription-list system"
    ))
    .await;
    ((fake, node), cli)
}

#[tokio::test]
async fn a_target_is_added_and_collected() {
    let (_running, cli) = configured().await;

    let status = soon(async {
        loop {
            let status = cli.ok("status").await;
            if status.lines().any(|line| line.ends_with("ok")) {
                return status;
            }
        }
    })
    .await;
    assert!(status.contains("leaf"), "{status}");

    let list = cli.ok("target list").await;
    assert!(list.contains("lab") && list.contains("system"), "{list}");
    let resolved = cli.ok("target show leaf --resolved").await;
    assert!(resolved.contains("sample_interval: 20ms"), "{resolved}");
}

#[tokio::test]
async fn a_change_keeps_what_it_does_not_name() {
    let (_running, cli) = configured().await;

    cli.ok("template set lab --retry-max 1m30s").await;

    let template = cli.json("template show lab").await;
    assert_eq!(template["retry_max"], json!(90_000_000_000_u64));
    assert_eq!(template["credentials"]["username"], json!(USERNAME));
    let shown = cli.ok("template show lab").await;
    assert!(shown.contains("password: <hidden>"), "{shown}");
    assert!(!shown.contains(PASSWORD), "{shown}");

    cli.ok("template set lab --unset retry-max").await;
    let template = cli.json("template show lab").await;
    assert!(template.get("retry_max").is_none(), "{template}");

    cli.ok("subscription-list set system --updates-only").await;
    let list = cli.json("subscription-list show system").await;
    assert_eq!(list["updates_only"], json!(true));
    // The mode was not mentioned, so it stays.
    assert_eq!(
        list["mode"]["STREAM"]["SAMPLE"]["sample_interval"],
        json!(20_000_000)
    );
}

#[tokio::test]
async fn mistakes_are_explained() {
    let (_running, cli) = configured().await;

    for (arguments, expected) in [
        ("target add leaf other", "already exists"),
        ("target set spine --port 1", "no target named spine"),
        ("target delete spine", "no target named spine"),
        ("target show ../status", "invalid name"),
        ("output delete out", "output out is used by template lab"),
        ("template add other --username x", "--password-stdin"),
        (
            "subscription-list set system --mode once --sample-interval 1s",
            "does not apply",
        ),
    ] {
        let error = cli.fails(arguments).await;
        assert!(error.contains(expected), "{arguments}: {error}");
    }

    cli.ok("target delete leaf").await;
    let list = cli.ok("target list").await;
    assert!(!list.contains("leaf"), "{list}");
}

#[tokio::test]
async fn a_node_which_is_not_there_is_reported() {
    let node = TestNode::start().await;
    let cli = Cli::new(&node);
    let _directory = node.stop().await;

    let error = cli.fails("status").await;

    assert!(error.contains("cannot reach the node"), "{error}");
}

#[tokio::test]
async fn a_tls_flag_keeps_the_other_tls_settings() {
    let (_running, cli) = configured().await;

    cli.ok("template set lab --tls-server-name localhost").await;

    let template = cli.json("template show lab").await;
    let tls = &template["transport"]["tls"];
    assert_eq!(tls["server_name"], json!("localhost"));
    assert_eq!(tls["verification"], json!("disabled"));
}

#[tokio::test]
async fn a_change_is_shown_without_secrets_and_keeps_the_mode() {
    let (_running, cli) = configured().await;

    let printed = cli
        .ok("subscription-list set system --suppress-redundant")
        .await;
    assert!(
        printed.contains("mode.STREAM.SAMPLE.suppress_redundant: false -> true"),
        "{printed}"
    );
    // The interval was not named, so it stays.
    assert!(!printed.contains("sample_interval"), "{printed}");

    let set = "template set lab --password-stdin";
    let ran = cli.run_with(set, "another-secret\n").await;
    assert!(ran.success, "{}", ran.stderr);
    assert!(
        ran.stdout.contains("credentials.password: replaced"),
        "{}",
        ran.stdout
    );
    assert!(!ran.stdout.contains("another-secret"), "{}", ran.stdout);
    assert!(ran.stdout.contains("applied to 1 target"), "{}", ran.stdout);

    // Run again, the same command succeeds and says it did nothing.
    cli.ok("template set lab --retry-max 90s").await;
    let again = cli.ok("template set lab --retry-max 1m30s").await;
    assert_eq!(again, "template lab unchanged\n");
}

#[test]
fn a_completion_script_is_printed_without_the_environment() {
    for shell in ["bash", "zsh", "fish"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_astrawl"))
            .args(["completion", shell])
            .env("ASTRAWL_TOKEN", "not-to-be-printed")
            .env("ASTRAWL_JOIN", "nor-this-one")
            .output()
            .expect("run astrawl");
        let script = String::from_utf8(output.stdout).expect("text");

        assert!(output.status.success(), "{shell}");
        assert!(script.contains("subscription-list"), "{shell}");
        assert!(!script.contains("not-to-be-printed"), "{shell}");
        assert!(!script.contains("nor-this-one"), "{shell}");
    }
}

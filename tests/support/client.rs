//! Builds resolved targets pointing at a fake target.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use astrawl::collect::{TargetNotification, Timing, attempt_target};
use astrawl::config::{Mode, ResolvedSubscriptionList, ResolvedTarget, SubscriptionMode};
use astrawl::connect::Transport;
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use tokio::sync::mpsc;

/// Sampled often enough for tests.
pub const FAST_SAMPLE: Mode = Mode::Stream(SubscriptionMode::Sample {
    sample_interval: Duration::from_millis(20),
    suppress_redundant: false,
    heartbeat_interval: None,
});

pub fn path(text: &str) -> Path {
    Path {
        elem: path::parse(text).expect("path"),
        ..Default::default()
    }
}

pub fn subscription_list(name: &str, text: &str, mode: Mode) -> ResolvedSubscriptionList {
    ResolvedSubscriptionList {
        name: name.to_owned(),
        prefix: None,
        paths: vec![path(text)],
        mode,
        updates_only: false,
        outputs: BTreeSet::from(["stdout".to_owned()]),
    }
}

/// A plaintext target with a single subscription list named `system`.
pub fn target(address: String, mode: Mode) -> ResolvedTarget {
    ResolvedTarget {
        name: "leaf".to_owned(),
        address,
        transport: Transport::Plaintext,
        credentials: None,
        encoding: Encoding::Proto,
        retry_max: Duration::from_millis(500),
        subscription_lists: vec![subscription_list("system", "/system", mode)],
        conflicts: Vec::new(),
    }
}

/// Makes one attempt, returning everything received until it ends.
pub async fn attempt(
    target: ResolvedTarget,
) -> (
    Vec<TargetNotification>,
    Result<(), Box<dyn std::error::Error + Send + Sync>>,
) {
    let (sender, mut receiver) = mpsc::channel(16);
    let collection = tokio::spawn(attempt_target(Arc::new(target), Timing::default(), sender));
    let mut notifications = Vec::new();
    let drain = async {
        while let Some(item) = receiver.recv().await {
            notifications.push(item);
        }
    };
    tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .expect("the collection did not end");
    (notifications, collection.await.expect("collection task"))
}

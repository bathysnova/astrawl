//! Builds resolved targets pointing at a fake target.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use astrawl::BoxError;
use astrawl::collect::{TargetNotification, Timing, collect_target};
use astrawl::config::{
    Account, Mode, Name, ResolvedSubscriptionList, ResolvedTarget, Secret, SubscriptionMode,
};
use astrawl::connect::{ClientIdentity, Transport, Verification};
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path, typed_value};
use tokio::sync::mpsc;

use super::{FakeTarget, USERNAME, soon};

/// Sampled often enough for tests.
pub const FAST_SAMPLE: Mode = Mode::Stream(SubscriptionMode::Sample {
    sample_interval: Duration::from_millis(20),
    suppress_redundant: false,
    heartbeat_interval: None,
});

/// Sends only what changes.
pub const ON_CHANGE: Mode = Mode::Stream(SubscriptionMode::OnChange {
    heartbeat_interval: None,
});

pub fn names(names: &[&str]) -> BTreeSet<Name> {
    names.iter().map(|&name| name.to_owned()).collect()
}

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
        outputs: names(&["stdout"]),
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

pub fn tls(verification: Verification, identity: Option<ClientIdentity>) -> Transport {
    Transport::Tls {
        verification,
        server_name: None,
        identity,
    }
}

pub fn authority(fake: &FakeTarget) -> Verification {
    Verification::Authority(fake.ca_certificate().expect("a secure target"))
}

/// Same as [`target`] for a secure one, trusting its authority.
pub fn secure_target(fake: &FakeTarget, password: &str, mode: Mode) -> ResolvedTarget {
    ResolvedTarget {
        transport: tls(authority(fake), None),
        credentials: Some(Account {
            username: USERNAME.to_owned(),
            password: Secret::new(password),
        }),
        ..target(fake.address(), mode)
    }
}

/// Makes one attempt, returning everything received until it ends.
pub async fn attempt(target: ResolvedTarget) -> (Vec<TargetNotification>, Result<(), BoxError>) {
    let (sender, mut receiver) = mpsc::channel(1024);
    let collection = collect_target(Arc::new(target), Timing::default(), sender, None);
    let result = soon(collection).await;
    let mut notifications = Vec::new();
    while let Ok(item) = receiver.try_recv() {
        notifications.push(item);
    }
    (notifications, result)
}

/// The sample number carried by a notification of the fake target.
pub fn number(item: &TargetNotification) -> u64 {
    let notification = item.notification.as_ref().expect("data");
    match notification.update[0].val.as_ref().unwrap().value {
        Some(typed_value::Value::UintVal(number)) => number,
        ref other => panic!("unexpected value {other:?}"),
    }
}

/// The next thing received, which must come soon.
pub async fn receive<T>(receiver: &mut mpsc::Receiver<T>) -> T {
    soon(receiver.recv()).await.expect("the collection stopped")
}

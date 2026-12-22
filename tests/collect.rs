//! End to end: the collector against the fake target.

mod support;

use std::sync::Arc;
use std::time::Duration;

use astrawl::collect::{CollectError, TargetNotification, Timing, attempt_target};
use astrawl::config::{Mode, ResolvedTarget, Secret, SubscriptionMode};
use astrawl::connect::{ClientIdentity, Credentials, Transport, Verification};
use astrawl::output;
use astrawl::proto::gnmi::{
    SubscriptionMode as ProtoSubscriptionMode, subscription_list, typed_value,
};
use support::client::{FAST_SAMPLE, attempt, path, subscription_list, target};
use support::{FakeTarget, PASSWORD, USERNAME};
use tokio::sync::mpsc;

/// The sample number carried by the fake target.
fn number(item: &TargetNotification) -> u64 {
    match item.notification.update[0]
        .val
        .as_ref()
        .and_then(|v| v.value.as_ref())
    {
        Some(typed_value::Value::UintVal(n)) => *n,
        other => panic!("unexpected value {other:?}"),
    }
}

async fn receive(receiver: &mut mpsc::Receiver<TargetNotification>) -> TargetNotification {
    tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("no item in time")
        .expect("the collection stopped")
}

type Collection = tokio::task::JoinHandle<Result<(), String>>;

/// Starts collecting in the background, without retries.
fn start(target: ResolvedTarget) -> (mpsc::Receiver<TargetNotification>, Collection) {
    let (sender, receiver) = mpsc::channel(16);
    let collection = tokio::spawn(async move {
        attempt_target(Arc::new(target), Timing::default(), sender)
            .await
            .map_err(|e| e.to_string())
    });
    (receiver, collection)
}

#[tokio::test]
async fn once_gets_the_current_state() {
    let fake = FakeTarget::start().await;
    let target = target(fake.address(), Mode::Once);

    let (notifications, result) = attempt(target).await;

    result.unwrap();
    let mut out = Vec::new();
    for item in &notifications {
        output::write_json(&mut out, item).unwrap();
    }
    assert_eq!(
        String::from_utf8(out).unwrap(),
        concat!(
            r#"{"path":"/system","source":"leaf","subscription_list":"system","#,
            r#""timestamp":0,"value":0}"#,
            "\n"
        )
    );
}

#[tokio::test]
async fn a_cut_stream_is_an_error() {
    let fake = FakeTarget::start().await;
    let (mut notifications, collection) = start(target(fake.address(), FAST_SAMPLE));
    receive(&mut notifications).await;
    receive(&mut notifications).await;

    fake.disconnect();

    // The collection ends, closing the channel.
    let ended = async { while notifications.recv().await.is_some() {} };
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("the collection did not end");
    let error = collection.await.unwrap().unwrap_err();
    assert!(error.contains("disconnected by the fake target"), "{error}");
}

#[tokio::test]
async fn the_request_reflects_the_subscription() {
    let fake = FakeTarget::start().await;
    let heartbeat = Duration::from_secs(60);
    let mut target = target(
        fake.address(),
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval: Duration::from_secs(5),
            suppress_redundant: true,
            heartbeat_interval: Some(heartbeat),
        }),
    );
    target.subscription_lists[0].prefix = Some(path("/network"));
    target.subscription_lists[0].updates_only = true;
    let _samples = start(target);

    let received = async {
        while fake.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), received)
        .await
        .expect("no request in time");

    let list = fake.requests().remove(0);
    assert_eq!(list.mode(), subscription_list::Mode::Stream);
    assert_eq!(list.prefix, Some(path("/network")));
    assert!(list.updates_only);
    let requested = &list.subscription[0];
    assert_eq!(requested.mode(), ProtoSubscriptionMode::Sample);
    assert_eq!(requested.sample_interval, 5_000_000_000);
    assert_eq!(requested.heartbeat_interval, 60_000_000_000);
    assert!(requested.suppress_redundant);
}

#[tokio::test]
async fn on_change_sends_when_something_changes() {
    let fake = FakeTarget::start().await;
    let mode = Mode::Stream(SubscriptionMode::OnChange {
        heartbeat_interval: None,
    });
    let (mut notifications, _collection) = start(target(fake.address(), mode));
    assert_eq!(number(&receive(&mut notifications).await), 0);

    let early = tokio::time::timeout(Duration::from_millis(300), notifications.recv()).await;
    assert!(early.is_err(), "sent without a change");

    fake.change();
    assert_eq!(number(&receive(&mut notifications).await), 1);
}

#[tokio::test]
async fn updates_only_skips_the_initial_state() {
    let fake = FakeTarget::start().await;
    let mut target = target(fake.address(), FAST_SAMPLE);
    target.subscription_lists[0].updates_only = true;
    let (mut notifications, _collection) = start(target);

    assert_eq!(number(&receive(&mut notifications).await), 1);
}

#[tokio::test]
async fn every_subscription_is_collected() {
    let fake = FakeTarget::start().await;
    let mut target = target(fake.address(), Mode::Once);
    target
        .subscription_lists
        .push(subscription_list("interfaces", "/interfaces", Mode::Once));

    let (notifications, result) = attempt(target).await;

    result.unwrap();
    let mut names: Vec<_> = notifications
        .iter()
        .map(|s| s.subscription_list.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["interfaces", "system"]);
    assert!(notifications.iter().all(|s| s.outputs.contains("stdout")));
}

fn tls(verification: Verification, identity: Option<ClientIdentity>) -> Transport {
    Transport::Tls {
        verification,
        server_name: None,
        identity,
    }
}

fn authority(fake: &FakeTarget) -> Verification {
    Verification::Authority(fake.ca_certificate().expect("a secure target"))
}

/// A one-shot collection of a secure target, trusting its authority.
fn secure_target(fake: &FakeTarget, password: &str) -> ResolvedTarget {
    ResolvedTarget {
        transport: tls(authority(fake), None),
        credentials: Some(Credentials {
            username: USERNAME.to_owned(),
            password: password.to_owned(),
        }),
        ..target(fake.address(), Mode::Once)
    }
}

#[tokio::test]
async fn collects_over_tls_with_credentials() {
    let fake = FakeTarget::start_secure().await;

    let (notifications, result) = attempt(secure_target(&fake, PASSWORD)).await;

    result.unwrap();
    assert!(!notifications.is_empty());
}

#[tokio::test]
async fn a_wrong_password_is_rejected() {
    let fake = FakeTarget::start_secure().await;

    let (_, result) = attempt(secure_target(&fake, "wrong")).await;

    let error = result.unwrap_err();
    let Some(CollectError::Target(status)) = error.downcast_ref::<CollectError>() else {
        panic!("unexpected error {error:?}");
    };
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn an_unknown_authority_is_rejected() {
    let fake = FakeTarget::start_secure().await;
    let mut target = secure_target(&fake, PASSWORD);
    // Only the system authorities, which did not sign the target certificate.
    target.transport = tls(Verification::SystemRoots, None);

    let (_, result) = attempt(target).await;

    let error = result.unwrap_err();
    assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");
}

#[tokio::test]
async fn skipping_verification_accepts_an_unknown_authority() {
    let fake = FakeTarget::start_secure().await;
    let mut target = secure_target(&fake, PASSWORD);
    target.transport = tls(Verification::Disabled, None);

    let (notifications, result) = attempt(target).await;

    result.unwrap();
    assert!(!notifications.is_empty());
}

#[tokio::test]
async fn mutual_tls_requires_the_client_certificate() {
    let fake = FakeTarget::start_mutual_tls().await;
    let (certificate, key) = fake.client_identity().expect("a secure target");
    let identity = ClientIdentity {
        certificate,
        key: Secret::new(key),
    };

    // With and without server verification, which use different TLS stacks.
    for verification in [authority(&fake), Verification::Disabled] {
        let mut target = secure_target(&fake, PASSWORD);

        target.transport = tls(verification.clone(), None);
        assert!(attempt(target.clone()).await.1.is_err());

        target.transport = tls(verification, Some(identity.clone()));
        attempt(target).await.1.unwrap();
    }
}

#[test]
fn the_password_is_not_printed() {
    let credentials = Credentials {
        username: USERNAME.to_owned(),
        password: PASSWORD.to_owned(),
    };

    assert!(!format!("{credentials:?}").contains(PASSWORD));
}

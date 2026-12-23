//! Failures the collector must notice and recover from.

mod support;

use std::sync::Arc;
use std::time::Duration;

use astrawl::collect::{Event, OnEvent, TargetNotification, Timing, collect_target};
use astrawl::config::{Account, Mode, ResolvedTarget, Secret, SubscriptionMode};
use astrawl::connect::{Transport, Verification};
use astrawl::proto::gnmi::typed_value;
use support::client::{FAST_SAMPLE, subscription_list, target};
use support::proxy::Proxy;
use support::{FakeTarget, PASSWORD, USERNAME};
use tokio::sync::mpsc;

struct Retry {
    subscription_list: String,
    error: String,
    delay: Duration,
}

struct Collector {
    notifications: mpsc::Receiver<TargetNotification>,
    retries: mpsc::UnboundedReceiver<Retry>,
}

/// Short delays, and no stall detection before a minute.
fn timing() -> Timing {
    Timing {
        stall_min_interval: Duration::from_secs(60),
        retry_min: Duration::from_millis(10),
        ..Default::default()
    }
}

/// Makes silence be noticed after 300 ms.
fn impatient() -> Timing {
    Timing {
        stall_min_interval: Duration::from_millis(100),
        ..timing()
    }
}

fn start(target: ResolvedTarget, timing: Timing) -> Collector {
    let (sender, notifications) = mpsc::channel(1024);
    let (retried, retries) = mpsc::unbounded_channel();
    let on_event: OnEvent = Arc::new(move |_, subscription_list, event| {
        if let Event::Retrying { error, delay } = event {
            let _ = retried.send(Retry {
                subscription_list: subscription_list.to_owned(),
                error: error.to_string(),
                delay,
            });
        }
    });
    tokio::spawn(async move {
        collect_target(Arc::new(target), timing, sender, on_event)
            .await
            .map_err(|e| e.to_string())
    });
    Collector {
        notifications,
        retries,
    }
}

impl Collector {
    /// Waits for the first sample of a subscription list, the fake target numbering
    /// them from 0, failing instead of hanging.
    async fn wait_for_subscription(&mut self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let item = self
                    .notifications
                    .recv()
                    .await
                    .expect("the collector stopped");
                let value = item.notification.update[0].val.as_ref();
                if value.and_then(|v| v.value.as_ref()) == Some(&typed_value::Value::UintVal(0)) {
                    return;
                }
            }
        })
        .await
        .expect("no new subscription in time");
    }

    async fn next_retry(&mut self) -> Retry {
        tokio::time::timeout(Duration::from_secs(10), self.retries.recv())
            .await
            .expect("no retry in time")
            .expect("the collector stopped")
    }

    /// Fails if anything is retried within the time.
    async fn expect_no_retry(&mut self, time: Duration) {
        if let Ok(Some(retry)) = tokio::time::timeout(time, self.retries.recv()).await {
            panic!("unexpected retry: {}", retry.error);
        }
    }
}

#[tokio::test]
async fn resubscribes_after_a_disconnect() {
    let fake = FakeTarget::start().await;
    let mut collector = start(target(fake.address(), FAST_SAMPLE), timing());
    collector.wait_for_subscription().await;

    fake.disconnect();

    let retry = collector.next_retry().await;
    assert!(
        retry.error.contains("disconnected by the fake target"),
        "{}",
        retry.error
    );
    collector.wait_for_subscription().await;
}

#[tokio::test]
async fn a_silent_link_is_detected_by_keepalive() {
    let fake = FakeTarget::start().await;
    let proxy = Proxy::start(fake.address()).await;
    let timing = Timing {
        keepalive_interval: Some(Duration::from_millis(100)),
        keepalive_timeout: Duration::from_millis(200),
        ..timing()
    };
    let mut collector = start(target(proxy.address(), FAST_SAMPLE), timing);
    collector.wait_for_subscription().await;

    proxy.freeze();

    let retry = collector.next_retry().await;
    assert!(!retry.error.contains("nothing received"), "{}", retry.error);
    collector.wait_for_subscription().await;
}

#[tokio::test]
async fn a_target_which_stops_sending_is_detected() {
    let fake = FakeTarget::start().await;
    let mut collector = start(target(fake.address(), FAST_SAMPLE), impatient());
    collector.wait_for_subscription().await;

    // Pings are still answered: only the lack of data gives it away.
    fake.set_muted(true);

    let retry = collector.next_retry().await;
    assert!(retry.error.contains("nothing received"), "{}", retry.error);
    fake.set_muted(false);
    collector.wait_for_subscription().await;
}

#[tokio::test]
async fn a_quiet_on_change_subscription_is_not_stalled() {
    let fake = FakeTarget::start().await;
    let mode = Mode::Stream(SubscriptionMode::OnChange {
        heartbeat_interval: None,
    });
    let mut collector = start(target(fake.address(), mode), impatient());
    collector.wait_for_subscription().await;

    collector.expect_no_retry(Duration::from_millis(800)).await;
}

#[tokio::test]
async fn an_ignored_heartbeat_does_not_stall() {
    let fake = FakeTarget::start().await;
    let mode = Mode::Stream(SubscriptionMode::OnChange {
        heartbeat_interval: Some(Duration::from_millis(50)),
    });
    let mut collector = start(target(fake.address(), mode), impatient());
    collector.wait_for_subscription().await;

    // As a target which does not honour the heartbeat would.
    fake.set_muted(true);

    collector.expect_no_retry(Duration::from_millis(800)).await;
}

#[tokio::test]
async fn a_refused_subscription_does_not_stop_the_others() {
    let fake = FakeTarget::start().await;
    let mut target = target(fake.address(), FAST_SAMPLE);
    target
        .subscription_lists
        .push(subscription_list("refused", "/forbidden", FAST_SAMPLE));
    let mut collector = start(target, timing());

    let retry = collector.next_retry().await;

    assert_eq!(retry.subscription_list, "refused");
    // Retrying will not help: the longest delay is used at once.
    assert!(
        retry.delay >= Duration::from_millis(250),
        "{:?}",
        retry.delay
    );
    collector.wait_for_subscription().await;
    let item = collector.notifications.recv().await.expect("a sample");
    assert_eq!(item.subscription_list, "system");
}

#[tokio::test]
async fn a_wrong_password_waits_the_longest_delay() {
    let fake = FakeTarget::start_secure().await;
    let mut target = target(fake.address(), FAST_SAMPLE);
    target.transport = Transport::Tls {
        verification: Verification::Disabled,
        server_name: None,
        identity: None,
    };
    target.credentials = Some(Account {
        username: USERNAME.to_owned(),
        password: Secret::new("wrong"),
    });
    target
        .subscription_lists
        .push(subscription_list("other", "/other", FAST_SAMPLE));
    let mut collector = start(target, timing());

    let first = collector.next_retry().await;
    let second = collector.next_retry().await;

    // Far longer than `retry_max`, and only one list tried the password.
    for retry in [first, second] {
        assert!(retry.delay > Duration::from_secs(60), "{:?}", retry.delay);
    }
    assert_eq!(fake.refused_logins(), 1);
}

#[tokio::test]
async fn a_password_revoked_later_is_tried_once() {
    let fake = FakeTarget::start_secure().await;
    let mut target = target(fake.address(), FAST_SAMPLE);
    target.transport = Transport::Tls {
        verification: Verification::Disabled,
        server_name: None,
        identity: None,
    };
    target.credentials = Some(Account {
        username: USERNAME.to_owned(),
        password: Secret::new(PASSWORD),
    });
    for name in ["second", "third", "fourth"] {
        let list = subscription_list(name, "/other", FAST_SAMPLE);
        target.subscription_lists.push(list);
    }
    let mut collector = start(target, timing());
    collector.wait_for_subscription().await;
    // Time for every list to be served.
    tokio::time::sleep(Duration::from_millis(300)).await;

    fake.revoke_password();
    fake.disconnect();
    tokio::time::sleep(Duration::from_secs(1)).await;

    assert_eq!(fake.refused_logins(), 1);
}

#[tokio::test]
async fn failures_after_some_data_are_still_backed_off() {
    let fake = FakeTarget::start().await;
    let mut collector = start(target(fake.address(), FAST_SAMPLE), timing());

    let mut delays = Vec::new();
    for _ in 0..4 {
        collector.wait_for_subscription().await;
        fake.disconnect();
        delays.push(collector.next_retry().await.delay);
    }

    // Each step doubles from 10 ms: no call held long enough to start over.
    assert!(delays[3] >= Duration::from_millis(40), "{delays:?}");
}

/// Slow: waits for the handshake timeout.
#[tokio::test]
async fn a_stuck_tls_handshake_is_abandoned() {
    let fake = FakeTarget::start_secure().await;
    let proxy = Proxy::start_stuck_once(fake.address()).await;
    let mut target = target(proxy.address(), FAST_SAMPLE);
    target.transport = Transport::Tls {
        verification: Verification::Authority(fake.ca_certificate().expect("secure target")),
        server_name: None,
        identity: None,
    };
    target.credentials = Some(Account {
        username: USERNAME.to_owned(),
        password: Secret::new(PASSWORD),
    });
    let mut collector = start(target, timing());

    let item = tokio::time::timeout(Duration::from_secs(30), collector.notifications.recv()).await;

    assert!(item.expect("still stuck").is_some());
}

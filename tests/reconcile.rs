//! Configuration changes against the fake target.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use astrawl::collect::{Event, OnEvent, TargetNotification, Timing};
use astrawl::config::{
    Config, Mode, Name, Output, Settings, SubscriptionList, SubscriptionMode, Target,
};
use astrawl::connect::Transport;
use astrawl::reconcile::{Changes, Collector};
use support::FakeTarget;
use support::client::{FAST_SAMPLE, path};
use tokio::sync::mpsc;

fn names(names: &[&str]) -> BTreeSet<Name> {
    names.iter().map(|&n| n.to_owned()).collect()
}

fn list(text: &str) -> SubscriptionList {
    SubscriptionList {
        paths: vec![text.to_owned()],
        origin: None,
        prefix: None,
        mode: FAST_SAMPLE,
        updates_only: false,
        outputs: BTreeSet::new(),
    }
}

/// Target `leaf` collecting `system`; `interfaces` exists but is not used.
fn config(fake: &FakeTarget) -> Config {
    let (host, port) = fake.address().rsplit_once(':').map(split).expect("port");
    let settings = Settings {
        port: Some(port),
        transport: Some(Transport::Plaintext),
        subscription_lists: names(&["system"]),
        outputs: names(&["stdout"]),
        ..Default::default()
    };
    Config {
        subscription_lists: BTreeMap::from([
            ("system".to_owned(), list("/system")),
            ("interfaces".to_owned(), list("/interfaces")),
        ]),
        outputs: BTreeMap::from([
            ("stdout".to_owned(), Output::Stdout),
            ("other".to_owned(), Output::Stdout),
        ]),
        targets: BTreeMap::from([(
            "leaf".to_owned(),
            Target {
                address: host,
                templates: Vec::new(),
                settings,
            },
        )]),
        ..Default::default()
    }
}

fn split((host, port): (&str, &str)) -> (String, u16) {
    (host.to_owned(), port.parse().expect("port number"))
}

fn settings(config: &mut Config) -> &mut Settings {
    &mut config.targets.get_mut("leaf").unwrap().settings
}

struct Running {
    fake: FakeTarget,
    config: Config,
    collector: Collector,
    notifications: mpsc::Receiver<TargetNotification>,
}

/// Applies the configuration returned by [`config`], after `adjust`.
async fn start(adjust: impl FnOnce(&mut Config)) -> Running {
    let fake = FakeTarget::start().await;
    let mut config = config(&fake);
    adjust(&mut config);
    let (sender, notifications) = mpsc::channel(1024);
    let mut collector = Collector::new(Timing::default(), sender, Arc::new(|_, _, _| {}));
    collector.apply(&config);
    Running {
        fake,
        config,
        collector,
        notifications,
    }
}

impl Running {
    fn apply(&mut self) -> Changes {
        self.collector.apply(&self.config)
    }

    async fn next(&mut self) -> TargetNotification {
        tokio::time::timeout(Duration::from_secs(5), self.notifications.recv())
            .await
            .expect("nothing received in time")
            .expect("the collector is gone")
    }

    /// Waits until the list sends something with these outputs.
    async fn expect_data(&mut self, list: &str, outputs: &[&str]) {
        let outputs = names(outputs);
        let found = async {
            loop {
                let item = self.next().await;
                if item.subscription_list == list && *item.outputs == outputs {
                    return;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), found)
            .await
            .expect("no such data in time");
    }

    /// Fails if the list still sends something.
    async fn expect_silence(&mut self, list: &str) {
        // What was queued or on its way when the change was applied.
        tokio::time::sleep(Duration::from_millis(100)).await;
        while self.notifications.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_millis(200)).await;
        while let Ok(item) = self.notifications.try_recv() {
            assert_ne!(item.subscription_list, list);
        }
    }

    /// Number of `Subscribe` calls the target received, once at least `count`.
    async fn calls(&self, count: usize) -> usize {
        let reached = async {
            while self.fake.requests().len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), reached)
            .await
            .expect("calls missing");
        // Leaves unexpected ones the time to arrive.
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.fake.requests().len()
    }
}

fn keys(lists: &[&str]) -> Vec<(Name, Name)> {
    lists
        .iter()
        .map(|&l| ("leaf".to_owned(), l.to_owned()))
        .collect()
}

#[track_caller]
fn assert_changes(changes: &Changes, started: &[&str], stopped: &[&str]) {
    assert_eq!(changes.started, keys(started), "started");
    assert_eq!(changes.stopped, keys(stopped), "stopped");
    assert!(changes.invalid.is_empty(), "{:?}", changes.invalid);
}

#[tokio::test]
async fn applying_the_same_configuration_changes_nothing() {
    let mut running = start(|config| {
        config.subscription_lists.get_mut("system").unwrap().mode = Mode::Once;
    })
    .await;
    running.expect_data("system", &["stdout"]).await;

    assert_changes(&running.apply(), &[], &[]);

    // A `ONCE` list already served is not collected again.
    assert_eq!(running.calls(1).await, 1);
}

#[tokio::test]
async fn adding_and_removing_a_list_leaves_the_others_running() {
    let mut running = start(|_| {}).await;
    running.expect_data("system", &["stdout"]).await;

    settings(&mut running.config)
        .subscription_lists
        .insert("interfaces".to_owned());
    assert_changes(&running.apply(), &["interfaces"], &[]);
    running.expect_data("interfaces", &["stdout"]).await;
    assert_eq!(running.calls(2).await, 2);

    settings(&mut running.config)
        .subscription_lists
        .remove("interfaces");
    assert_changes(&running.apply(), &[], &["interfaces"]);
    running.expect_silence("interfaces").await;
    running.expect_data("system", &["stdout"]).await;
    assert_eq!(running.calls(2).await, 2);
}

#[tokio::test]
async fn a_changed_list_is_subscribed_again() {
    let mut running = start(|config| {
        settings(config)
            .subscription_lists
            .insert("interfaces".to_owned());
    })
    .await;
    running.calls(2).await;

    let system = running.config.subscription_lists.get_mut("system").unwrap();
    system.paths = vec!["/system/state".to_owned()];
    assert_changes(&running.apply(), &["system"], &["system"]);

    assert_eq!(running.calls(3).await, 3);
    let request = running.fake.requests().pop().unwrap();
    assert_eq!(request.subscription[0].path, Some(path("/system/state")));
}

#[tokio::test]
async fn new_outputs_do_not_interrupt_the_stream() {
    let mut running = start(|_| {}).await;
    running.expect_data("system", &["stdout"]).await;

    settings(&mut running.config).outputs = names(&["other"]);
    assert_changes(&running.apply(), &[], &[]);

    running.expect_data("system", &["other"]).await;
    assert_eq!(running.calls(1).await, 1);
}

#[tokio::test]
async fn a_new_connection_setting_restarts_the_whole_target() {
    let mut running = start(|config| {
        settings(config)
            .subscription_lists
            .insert("interfaces".to_owned());
    })
    .await;
    running.calls(2).await;

    // Another name for the same host.
    running.config.targets.get_mut("leaf").unwrap().address = "localhost".to_owned();
    let both = ["interfaces", "system"];
    assert_changes(&running.apply(), &both, &both);

    assert_eq!(running.calls(4).await, 4);
}

#[tokio::test]
async fn a_new_retry_max_interrupts_nothing() {
    let mut running = start(|_| {}).await;
    running.expect_data("system", &["stdout"]).await;

    settings(&mut running.config).retry_max = Some(Duration::from_secs(1));

    assert_changes(&running.apply(), &[], &[]);
    running.expect_data("system", &["stdout"]).await;
    assert_eq!(running.calls(1).await, 1);
}

#[tokio::test]
async fn removing_the_most_frequent_list_reconnects_to_ping_less() {
    let mut running = start(|config| {
        config
            .subscription_lists
            .get_mut("interfaces")
            .unwrap()
            .mode = Mode::Stream(SubscriptionMode::OnChange {
            heartbeat_interval: None,
        });
        settings(config)
            .subscription_lists
            .insert("interfaces".to_owned());
    })
    .await;
    running.calls(2).await;

    settings(&mut running.config)
        .subscription_lists
        .remove("system");

    assert_changes(&running.apply(), &["interfaces"], &["interfaces", "system"]);
}

#[tokio::test]
async fn an_invalid_target_is_stopped_and_the_others_keep_running() {
    let mut running = start(|config| {
        let spine = config.targets["leaf"].clone();
        config.targets.insert("spine".to_owned(), spine);
    })
    .await;
    running.calls(2).await;

    // A reference to a list which does not exist.
    settings(&mut running.config)
        .subscription_lists
        .insert("ghost".to_owned());
    let changes = running.apply();

    assert_eq!(changes.stopped, keys(&["system"]));
    assert!(changes.started.is_empty());
    assert!(changes.invalid["leaf"].to_string().contains("ghost"));
    let item = running.next().await;
    assert!(["leaf", "spine"].contains(&item.target.as_str()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    while running.notifications.try_recv().is_ok() {}
    for _ in 0..3 {
        assert_eq!(running.next().await.target, "spine");
    }
}

#[tokio::test]
async fn a_removed_target_is_stopped() {
    let mut running = start(|_| {}).await;
    running.expect_data("system", &["stdout"]).await;

    running.config.targets.clear();

    assert_changes(&running.apply(), &[], &["system"]);
    running.expect_silence("system").await;
}

#[tokio::test]
async fn dropping_the_collector_stops_everything() {
    let mut running = start(|_| {}).await;
    running.expect_data("system", &["stdout"]).await;

    drop(running.collector);

    // The channel closes once every collection is gone.
    let ended = async { while running.notifications.recv().await.is_some() {} };
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("something is still collecting");
}

async fn next_delay(retries: &mut mpsc::UnboundedReceiver<Duration>) -> Duration {
    tokio::time::timeout(Duration::from_secs(5), retries.recv())
        .await
        .expect("still waiting")
        .expect("open")
}

#[tokio::test]
async fn a_lower_retry_max_applies_to_the_wait_in_progress() {
    let fake = FakeTarget::start().await;
    let mut config = config(&fake);
    config
        .subscription_lists
        .insert("system".to_owned(), list("/forbidden"));
    settings(&mut config).retry_max = Some(Duration::from_secs(3600));
    let (sender, _notifications) = mpsc::channel(16);
    let (retried, mut retries) = mpsc::unbounded_channel();
    let on_event: OnEvent = Arc::new(move |_, _, event| {
        if let Event::Retrying { delay, .. } = event {
            let _ = retried.send(delay);
        }
    });
    let mut collector = Collector::new(Timing::default(), sender, on_event);
    collector.apply(&config);
    // Refused paths wait the longest delay at once.
    let first = next_delay(&mut retries).await;
    assert!(first > Duration::from_secs(60), "{first:?}");

    settings(&mut config).retry_max = Some(Duration::from_secs(1));
    collector.apply(&config);

    next_delay(&mut retries).await;
}

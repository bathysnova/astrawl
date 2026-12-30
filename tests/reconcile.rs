//! Configuration changes against the fake target.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use astrawl::collect::{Event, OnEvent, TargetNotification, Timing};
use astrawl::config::{Config, Mode, Name, Output, Settings, SubscriptionList, Target};
use astrawl::connect::Transport;
use astrawl::node::Node;
use astrawl::proto::gnmi::typed_value;
use astrawl::reconcile::{Changes, Collector};
use support::client::{FAST_SAMPLE, ON_CHANGE, names, path, receive};
use support::directory::Directory;
use support::{FakeTarget, eventually, soon};
use tokio::sync::mpsc;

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
        loop {
            let item = receive(&mut self.notifications).await;
            if item.notification.is_some() {
                return item;
            }
        }
    }

    /// Waits until the list sends something with these outputs.
    async fn expect_data(&mut self, list: &str, outputs: &[&str]) {
        let outputs = names(outputs);
        soon(async {
            loop {
                let item = self.next().await;
                if item.subscription_list == list && *item.outputs == outputs {
                    return;
                }
            }
        })
        .await;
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
        soon(async {
            while self.fake.requests().len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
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
        let interfaces = config.subscription_lists.get_mut("interfaces");
        interfaces.unwrap().mode = ON_CHANGE;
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
    while soon(running.notifications.recv()).await.is_some() {}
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
    let first = soon(retries.recv()).await.unwrap();
    assert!(first > Duration::from_secs(60), "{first:?}");

    settings(&mut config).retry_max = Some(Duration::from_secs(1));
    collector.apply(&config);

    soon(retries.recv()).await.unwrap();
}

/// The number of each sample the fake target sent.
fn number(item: &TargetNotification) -> u64 {
    let notification = item.notification.as_ref().expect("data");
    let value = notification.update[0].val.as_ref();
    match value.and_then(|v| v.value.as_ref()) {
        Some(typed_value::Value::UintVal(number)) => *number,
        other => panic!("not a sample: {other:?}"),
    }
}

#[tokio::test]
async fn a_released_list_hands_over_what_it_received() {
    let fake = FakeTarget::start().await;
    // A reader which is late: almost everything waits in the connection.
    let (sender, mut notifications) = mpsc::channel(1);
    let mut collector = Collector::new(Timing::default(), sender, Arc::new(|_, _, _| {}));
    collector.apply(&config(&fake));
    tokio::time::sleep(Duration::from_millis(500)).await;

    drop(collector);

    let mut numbers = Vec::new();
    soon(async {
        while let Some(item) = notifications.recv().await {
            // Not the mark of the end of the initial state.
            if item.notification.is_some() {
                numbers.push(number(&item));
            }
        }
    })
    .await;
    // Samples come every 20 ms.
    assert!(numbers.len() >= 10, "{numbers:?}");
    assert_eq!(numbers, (0..numbers.len() as u64).collect::<Vec<_>>());
}

/// An output which blocks until opened, then keeps what it got.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<Gated>, Condvar)>);

#[derive(Default)]
struct Gated {
    open: bool,
    written: Vec<u8>,
}

impl Gate {
    fn open(&self) {
        self.0.0.lock().unwrap().open = true;
        self.0.1.notify_all();
    }

    fn lines(&self) -> Vec<serde_json::Value> {
        let gated = self.0.0.lock().unwrap();
        String::from_utf8_lossy(&gated.written)
            .lines()
            .map(|line| serde_json::from_str(line).expect("a whole line"))
            .collect()
    }
}

impl io::Write for Gate {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let (gated, opened) = &*self.0;
        let mut gated = gated.lock().unwrap();
        while !gated.open {
            gated = opened.wait(gated).unwrap();
        }
        gated.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_stopping_node_writes_everything_it_received() {
    let fake = FakeTarget::start().await;
    let directory = Directory::new();
    let gate = Gate::default();
    let mut store = directory.open();
    let wanted = config(&fake);
    store.update(|config| *config = wanted).expect("saved");
    let (node, _failure) = Node::start(store, gate.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let stopping = tokio::spawn(async move { node.stop().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!stopping.is_finished(), "stopped before writing");
    gate.open();
    soon(stopping).await.expect("stop");

    let numbers: Vec<u64> = gate
        .lines()
        .iter()
        .map(|line| line["value"].as_u64().expect("sample number"))
        .collect();
    assert!(numbers.len() >= 10, "{numbers:?}");
    assert_eq!(numbers, (0..numbers.len() as u64).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_blocked_output_shows_synced_without_written() {
    let fake = FakeTarget::start().await;
    let directory = Directory::new();
    let gate = Gate::default();
    let mut store = directory.open();
    let wanted = config(&fake);
    store.update(|config| *config = wanted).expect("saved");
    let (node, _failure) = Node::start(store, gate.clone());
    // Whether every collection of the node is synced, and whether it is written.
    let told = || {
        let status = node.status();
        let all: Vec<_> = status.targets.values().flat_map(|l| l.values()).collect();
        (
            !all.is_empty() && all.iter().all(|c| c.synced),
            !all.is_empty() && all.iter().all(|c| c.written),
        )
    };

    eventually(10, async || told().0).await;
    assert_eq!(told(), (true, false));

    gate.open();
    eventually(10, async || told() == (true, true)).await;
    soon(node.stop()).await;
}

#[tokio::test]
async fn a_stopped_collection_ends_its_call_on_the_target() {
    let mut tap = start(|_| {}).await;
    tap.expect_data("system", &["stdout"]).await;
    assert_eq!(tap.fake.sessions(), 1);

    tap.config.targets.clear();
    tap.apply();

    eventually(10, async || tap.fake.sessions() == 0).await;
}

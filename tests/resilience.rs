//! Failures the collector must notice and recover from.

mod support;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use astrawl::collect::{Request, Timing, keep_collecting};
use astrawl::connect::{Credentials, Transport, Verification};
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use support::proxy::Proxy;
use support::{FakeTarget, USERNAME};
use tokio::sync::mpsc;

/// Long enough to never trigger during a test.
const NEVER: Duration = Duration::from_secs(60);

/// Collects the output of a collector running in another task.
#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl io::Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output {
    /// How many subscriptions delivered their first sample.
    fn first_samples(&self) -> usize {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .matches("\"value\":0}")
            .count()
    }

    /// Waits for a number of subscriptions, failing instead of hanging.
    async fn wait_for_subscriptions(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.first_samples() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no new subscription in time");
    }
}

fn request(address: String) -> Request {
    Request {
        address,
        transport: Transport::Plaintext,
        credentials: None,
        paths: vec![Path {
            elem: path::parse("/system").unwrap(),
            ..Default::default()
        }],
        encoding: Encoding::Proto,
        sample_interval: Duration::from_millis(20),
        once: false,
        timing: Timing {
            keepalive_interval: NEVER,
            keepalive_timeout: NEVER,
            stall_timeout: NEVER,
            retry_min: Duration::from_millis(10),
            retry_max: Duration::from_millis(500),
        },
    }
}

/// Runs a collector in the background, reporting every retry.
fn start(request: Request) -> (Output, mpsc::UnboundedReceiver<(String, Duration)>) {
    let output = Output::default();
    let (retries, received) = mpsc::unbounded_channel();
    let mut out = output.clone();
    tokio::spawn(async move {
        keep_collecting(&request, &mut out, |error, delay| {
            let _ = retries.send((error.to_string(), delay));
        })
        .await
        .map_err(|e| e.to_string())
    });
    (output, received)
}

async fn next_retry(
    retries: &mut mpsc::UnboundedReceiver<(String, Duration)>,
) -> (String, Duration) {
    tokio::time::timeout(Duration::from_secs(10), retries.recv())
        .await
        .expect("no retry in time")
        .expect("the collector stopped")
}

#[tokio::test]
async fn resubscribes_after_a_disconnect() {
    let target = FakeTarget::start().await;
    let (output, mut retries) = start(request(target.address()));
    output.wait_for_subscriptions(1).await;

    target.disconnect();

    let (error, _) = next_retry(&mut retries).await;
    assert!(error.contains("disconnected by the fake target"), "{error}");
    output.wait_for_subscriptions(2).await;
}

#[tokio::test]
async fn a_silent_link_is_detected_by_keepalive() {
    let target = FakeTarget::start().await;
    let proxy = Proxy::start(target.address()).await;
    let mut request = request(proxy.address());
    request.timing.keepalive_interval = Duration::from_millis(100);
    request.timing.keepalive_timeout = Duration::from_millis(200);
    let (output, mut retries) = start(request);
    output.wait_for_subscriptions(1).await;

    proxy.freeze();

    next_retry(&mut retries).await;
    output.wait_for_subscriptions(2).await;
}

#[tokio::test]
async fn a_target_which_stops_sending_is_detected() {
    let target = FakeTarget::start().await;
    let mut request = request(target.address());
    request.timing.stall_timeout = Duration::from_millis(300);
    let (output, mut retries) = start(request);
    output.wait_for_subscriptions(1).await;

    // Pings are still answered: only the lack of data gives it away.
    target.set_muted(true);

    let (error, _) = next_retry(&mut retries).await;
    assert!(error.contains("nothing received"), "{error}");
    target.set_muted(false);
    output.wait_for_subscriptions(2).await;
}

#[tokio::test]
async fn a_wrong_password_waits_the_longest_delay() {
    let target = FakeTarget::start_secure().await;
    let mut request = request(target.address());
    request.transport = Transport::Tls {
        verification: Verification::Disabled,
        server_name: None,
        identity: None,
    };
    request.credentials = Some(Credentials {
        username: USERNAME.to_owned(),
        password: "wrong".to_owned(),
    });
    let (_, mut retries) = start(request);

    let (_, delay) = next_retry(&mut retries).await;

    assert!(delay >= Duration::from_millis(250), "{delay:?}");
}

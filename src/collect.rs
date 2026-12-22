//! Collects the subscription lists of one resolved target.
//!
//! Each subscription list is its own gRPC call, retried on its own, so that a path
//! the target refuses does not stop the others. The calls share a connection.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_stream::StreamExt;
use tonic::Code;
use tonic::transport::Channel;

use crate::backoff::Backoff;
use crate::config::{Mode, Name, ResolvedSubscriptionList, ResolvedTarget, SubscriptionMode};
use crate::connect::{Keepalive, channel};
use crate::defaults;
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    Notification, SubscribeRequest, Subscription, SubscriptionList,
    SubscriptionMode as ProtoSubscriptionMode, subscribe_request, subscribe_response,
    subscription_list,
};

type BoxError = Box<dyn Error + Send + Sync>;

/// A notification received from a target, and where it must go.
#[derive(Debug)]
pub struct TargetNotification {
    /// Target which sent it.
    pub target: Name,
    /// Subscription list it answers.
    pub subscription_list: Name,
    /// Outputs of that subscription list.
    pub outputs: Arc<BTreeSet<Name>>,
    /// The data, as received.
    pub notification: Notification,
}

/// How fast failures are detected and retried.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Time between two HTTP/2 pings, derived from the subscription lists if unset.
    pub keepalive_interval: Option<Duration>,
    /// How long a ping may stay unanswered before the link is declared dead.
    pub keepalive_timeout: Duration,
    /// Shortest period the stall detection is computed from.
    pub stall_min_interval: Duration,
    /// Expected periods without data before a subscription list is stalled.
    pub stall_intervals: u32,
    /// First delay before reconnecting. The longest is a target setting.
    pub retry_min: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            keepalive_interval: None,
            keepalive_timeout: defaults::KEEPALIVE_TIMEOUT,
            stall_min_interval: defaults::STALL_MIN_INTERVAL,
            stall_intervals: defaults::STALL_INTERVALS,
            retry_min: defaults::RETRY_MIN,
        }
    }
}

impl Timing {
    /// Longest silence accepted from a subscription list sending every `period`.
    fn stall_after(&self, period: Duration) -> Duration {
        period
            .max(self.stall_min_interval)
            .saturating_mul(self.stall_intervals)
    }

    /// Pings are never more frequent than the data: common gRPC servers close
    /// connections which ping repeatedly while they have nothing to send.
    fn keepalive(&self, target: &ResolvedTarget) -> Keepalive {
        let interval = self.keepalive_interval.unwrap_or_else(|| {
            target
                .subscription_lists
                .iter()
                .filter_map(|s| period(s.mode))
                .min()
                .map_or(defaults::QUIET_KEEPALIVE_INTERVAL, |p| {
                    p.max(defaults::KEEPALIVE_INTERVAL)
                })
        });
        Keepalive {
            interval,
            timeout: self.keepalive_timeout,
        }
    }
}

/// How often a target must send something, if the mode guarantees anything.
///
/// Heartbeats are requested but not relied on: a target ignoring them would be
/// declared stalled, and resubscribed to, again and again.
fn period(mode: Mode) -> Option<Duration> {
    match mode {
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval,
            suppress_redundant: false,
            ..
        }) => Some(sample_interval),
        _ => None,
    }
}

/// Why a subscription list stopped.
#[derive(Debug)]
pub enum CollectError {
    /// The target or the link to it.
    Target(tonic::Status),
    /// Nothing received for longer than the mode allows.
    Stalled(Duration),
    /// The target ended a subscription list which should go on.
    Closed,
    /// Nobody reads the notifications anymore, which retrying cannot fix.
    NoReader,
}

impl fmt::Display for CollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(status) => write!(f, "{:?}: {}", status.code(), status.message()),
            Self::Stalled(after) => write!(f, "nothing received for {after:?}"),
            Self::Closed => f.write_str("the target closed the subscription"),
            Self::NoReader => f.write_str("the notifications are no longer read"),
        }
    }
}

impl Error for CollectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            // The status is already displayed: only report what caused it.
            Self::Target(status) => status.source(),
            _ => None,
        }
    }
}

/// Told the subscription list which failed, why, and when the next attempt is.
pub type OnRetry = Arc<dyn Fn(&str, &CollectError, Duration) + Send + Sync>;

/// Collects every subscription list of a target, reconnecting after failures, and
/// sends what arrives to `notifications`.
///
/// Failures which only a configuration change can fix, such as a wrong
/// password, wait the longest delay to avoid locking the account on the device.
///
/// Returns once every `Once` subscription list got the current state, which never
/// happens with streaming ones. Dropping the future stops the collection.
/// Fails on a configuration which cannot work, or if `notifications` is closed.
pub async fn collect_target(
    target: Arc<ResolvedTarget>,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
    on_retry: OnRetry,
) -> Result<(), BoxError> {
    run(target, timing, notifications, Some(on_retry)).await
}

/// Same as [`collect_target`], with a single attempt: the first failure of any
/// subscription list is returned.
pub async fn attempt_target(
    target: Arc<ResolvedTarget>,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
) -> Result<(), BoxError> {
    run(target, timing, notifications, None).await
}

async fn run(
    target: Arc<ResolvedTarget>,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
    on_retry: Option<OnRetry>,
) -> Result<(), BoxError> {
    let channel = channel(
        &target.address,
        &target.transport,
        timing.keepalive(&target),
    )?;

    // Aborts the remaining subscription lists when dropped.
    let mut tasks = JoinSet::new();
    for index in 0..target.subscription_lists.len() {
        let call = Call {
            channel: channel.clone(),
            target: target.clone(),
            index,
            timing: timing.clone(),
            notifications: notifications.clone(),
        };
        tasks.spawn(call.keep(on_retry.clone()));
    }
    while let Some(finished) = tasks.join_next().await {
        finished??;
    }
    Ok(())
}

/// One subscription list of a target.
struct Call {
    channel: Channel,
    target: Arc<ResolvedTarget>,
    index: usize,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
}

impl Call {
    fn subscription_list(&self) -> &ResolvedSubscriptionList {
        &self.target.subscription_lists[self.index]
    }

    /// Attempts until success, or once without `on_retry`.
    async fn keep(self, on_retry: Option<OnRetry>) -> Result<(), CollectError> {
        let mut backoff = Backoff::new(self.timing.retry_min, self.target.retry_max);
        loop {
            let mut received = false;
            let error = match self.attempt(&mut received).await {
                Ok(()) => return Ok(()),
                Err(CollectError::NoReader) => return Err(CollectError::NoReader),
                Err(error) => error,
            };
            let Some(on_retry) = &on_retry else {
                return Err(error);
            };
            if received {
                backoff.reset();
            }
            if matches!(&error, CollectError::Target(status) if is_permanent(status.code())) {
                backoff.saturate();
            }
            let delay = backoff.delay();
            on_retry(&self.subscription_list().name, &error, delay);
            tokio::time::sleep(delay).await;
        }
    }

    /// One `Subscribe` call. `received` is set once the target has sent
    /// something.
    async fn attempt(&self, received: &mut bool) -> Result<(), CollectError> {
        let subscription_list = self.subscription_list();
        let mut client = GNmiClient::new(self.channel.clone())
            .max_decoding_message_size(defaults::MAX_MESSAGE_SIZE);

        // The request side stays open: some targets treat its end as a
        // cancellation.
        let requests = tokio_stream::once(request(&self.target, subscription_list))
            .chain(tokio_stream::pending());
        let mut call = tonic::Request::new(requests);
        if let Some(credentials) = &self.target.credentials {
            credentials
                .apply(call.metadata_mut())
                .map_err(CollectError::Target)?;
        }

        // The initial state is always expected, whatever the mode.
        let initial = self
            .timing
            .stall_after(period(subscription_list.mode).unwrap_or(defaults::SAMPLE_INTERVAL));
        let mut stall = Some(initial);
        let mut responses = expect(stall, client.subscribe(call)).await?.into_inner();

        let outputs = Arc::new(subscription_list.outputs.clone());
        while let Some(response) = expect(stall, responses.message()).await? {
            *received = true;
            match response.response {
                Some(subscribe_response::Response::Update(notification)) => {
                    let item = TargetNotification {
                        target: self.target.name.clone(),
                        subscription_list: subscription_list.name.clone(),
                        outputs: outputs.clone(),
                        notification,
                    };
                    self.notifications
                        .send(item)
                        .await
                        .map_err(|_| CollectError::NoReader)?;
                }
                Some(subscribe_response::Response::SyncResponse(_)) => {
                    if subscription_list.mode == Mode::Once {
                        return Ok(());
                    }
                    stall = period(subscription_list.mode).map(|p| self.timing.stall_after(p));
                }
                _ => {}
            }
        }
        Err(CollectError::Closed)
    }
}

/// Waits for an answer of the target, for at most `stall` if set.
async fn expect<T>(
    stall: Option<Duration>,
    answer: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, CollectError> {
    let answer = match stall {
        Some(stall) => timeout(stall, answer)
            .await
            .map_err(|_| CollectError::Stalled(stall))?,
        None => answer.await,
    };
    answer.map_err(CollectError::Target)
}

/// Failures which retrying alone will not fix.
fn is_permanent(code: Code) -> bool {
    matches!(
        code,
        Code::Unauthenticated
            | Code::PermissionDenied
            | Code::InvalidArgument
            | Code::Unimplemented
    )
}

fn request(
    target: &ResolvedTarget,
    subscription_list: &ResolvedSubscriptionList,
) -> SubscribeRequest {
    let nanos = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    // The mode of each path is ignored by a `ONCE` list.
    let (list_mode, stream) = match subscription_list.mode {
        Mode::Once => (
            subscription_list::Mode::Once,
            SubscriptionMode::TargetDefined,
        ),
        Mode::Stream(mode) => (subscription_list::Mode::Stream, mode),
    };
    let (mode, sample_interval, suppress_redundant, heartbeat_interval) = match stream {
        SubscriptionMode::Sample {
            sample_interval,
            suppress_redundant,
            heartbeat_interval,
        } => (
            ProtoSubscriptionMode::Sample,
            sample_interval,
            suppress_redundant,
            heartbeat_interval,
        ),
        SubscriptionMode::OnChange { heartbeat_interval } => (
            ProtoSubscriptionMode::OnChange,
            Duration::ZERO,
            false,
            heartbeat_interval,
        ),
        SubscriptionMode::TargetDefined => (
            ProtoSubscriptionMode::TargetDefined,
            Duration::ZERO,
            false,
            None,
        ),
    };
    let paths = subscription_list
        .paths
        .iter()
        .map(|path| Subscription {
            path: Some(path.clone()),
            mode: mode.into(),
            sample_interval: nanos(sample_interval),
            suppress_redundant,
            heartbeat_interval: heartbeat_interval.map_or(0, nanos),
        })
        .collect();
    let list = SubscriptionList {
        prefix: subscription_list.prefix.clone(),
        subscription: paths,
        mode: list_mode.into(),
        encoding: target.encoding.into(),
        updates_only: subscription_list.updates_only,
        ..Default::default()
    };
    SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(list)),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(modes: &[Mode]) -> ResolvedTarget {
        let subscription_lists = modes
            .iter()
            .map(|&mode| ResolvedSubscriptionList {
                name: "s".to_owned(),
                prefix: None,
                paths: Vec::new(),
                mode,
                updates_only: false,
                outputs: BTreeSet::new(),
            })
            .collect();
        ResolvedTarget {
            name: "t".to_owned(),
            address: "t:1".to_owned(),
            transport: defaults::TRANSPORT,
            credentials: None,
            encoding: defaults::ENCODING,
            retry_max: defaults::RETRY_MAX,
            subscription_lists,
        }
    }

    fn sample(seconds: u64) -> Mode {
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval: Duration::from_secs(seconds),
            suppress_redundant: false,
            heartbeat_interval: None,
        })
    }

    fn on_change(heartbeat_interval: Option<Duration>) -> Mode {
        Mode::Stream(SubscriptionMode::OnChange { heartbeat_interval })
    }

    #[test]
    fn pings_follow_the_most_frequent_data() {
        let interval = |modes: &[Mode]| Timing::default().keepalive(&target(modes)).interval;
        let quiet = on_change(None);

        assert_eq!(interval(&[sample(1)]), defaults::KEEPALIVE_INTERVAL);
        assert_eq!(interval(&[sample(60), sample(30)]), Duration::from_secs(30));
        assert_eq!(interval(&[quiet, sample(60)]), Duration::from_secs(60));
        assert_eq!(interval(&[quiet]), defaults::QUIET_KEEPALIVE_INTERVAL);
    }

    #[test]
    fn only_some_modes_promise_data() {
        let heartbeat = Some(Duration::from_secs(60));
        let suppressed = |heartbeat_interval| {
            Mode::Stream(SubscriptionMode::Sample {
                sample_interval: Duration::from_secs(10),
                suppress_redundant: true,
                heartbeat_interval,
            })
        };

        assert_eq!(period(sample(10)), Some(Duration::from_secs(10)));
        assert_eq!(period(suppressed(None)), None);
        assert_eq!(period(suppressed(heartbeat)), None);
        assert_eq!(period(on_change(None)), None);
        assert_eq!(period(on_change(heartbeat)), None);
        assert_eq!(period(Mode::Stream(SubscriptionMode::TargetDefined)), None);
        assert_eq!(period(Mode::Once), None);
    }
}

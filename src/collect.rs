//! Collects the subscription lists of one resolved target.
//!
//! Each subscription list is its own gRPC call, retried on its own, so that a path
//! the target refuses does not stop the others. The calls share a connection.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::Channel;

use crate::BoxError;
use crate::backoff::Backoff;
use crate::config::{
    Account, Mode, Name, ResolvedSubscriptionList, ResolvedTarget, SubscriptionMode,
};
use crate::connect::{self, Keepalive, Transport, channel};
use crate::defaults;
use crate::duration::nanos;
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    Encoding, Notification, SubscribeRequest, Subscription, SubscriptionList,
    SubscriptionMode as ProtoSubscriptionMode, subscribe_request, subscribe_response,
    subscription_list,
};

/// A notification received from a target, and where it must go.
#[derive(Debug)]
pub struct TargetNotification {
    /// Target which sent it.
    pub target: Name,
    /// Subscription list it answers.
    pub subscription_list: Name,
    /// Outputs of that subscription list.
    pub outputs: Arc<BTreeSet<Name>>,
    /// The data, as received. Without any, marks that the whole initial state of
    /// the target came before.
    pub notification: Option<Notification>,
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
    /// Longest wait between two messages of the initial state.
    pub initial_state_timeout: Duration,
    /// Time before trying refused credentials again.
    pub auth_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            keepalive_interval: None,
            keepalive_timeout: defaults::KEEPALIVE_TIMEOUT,
            stall_min_interval: defaults::STALL_MIN_INTERVAL,
            stall_intervals: defaults::STALL_INTERVALS,
            retry_min: defaults::RETRY_MIN,
            initial_state_timeout: defaults::INITIAL_STATE_TIMEOUT,
            auth_retry: defaults::AUTH_RETRY,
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

    /// Pings follow the most frequent data the lists promise, as common gRPC
    /// servers close connections which ping repeatedly while they have nothing
    /// to send. A list the target refuses still counts.
    pub(crate) fn keepalive(&self, target: &ResolvedTarget) -> Keepalive {
        let interval = self.keepalive_interval.unwrap_or_else(|| {
            target
                .subscription_lists
                .iter()
                .filter_map(|s| period(s.mode))
                .min()
                .map_or(defaults::QUIET_KEEPALIVE_INTERVAL, |p| {
                    p.clamp(
                        defaults::KEEPALIVE_INTERVAL,
                        defaults::QUIET_KEEPALIVE_INTERVAL,
                    )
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

/// An error followed by its causes, as transport errors hide them. Causes which
/// only repeat what is already said are skipped.
pub fn describe(error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let message = error.to_string();
        if !text.contains(&message) {
            text = format!("{text}: {message}");
        }
        cause = error.source();
    }
    match error.downcast_ref() {
        Some(CollectError::Target(_)) => explain(text),
        _ => text,
    }
}

/// Usual failures to reach anyone, whose causes are obscure.
const NETWORK_CAUSES: [(&str, &str); 3] = [
    ("Connection refused", "connection refused"),
    ("close_notify", "the connection was closed without warning"),
    ("failed to lookup address", "cannot resolve the address"),
];

/// Why a call between nodes failed. A status displays its causes in their debug
/// form, so only those are told when there are any.
pub(crate) fn describe_status(status: &tonic::Status) -> String {
    let text = match status.source() {
        Some(source) => describe(source),
        None => status.message().to_owned(),
    };
    reword(&NETWORK_CAUSES, &text).unwrap_or(text)
}

fn reword(causes: &[(&str, &str)], text: &str) -> Option<String> {
    let found = causes.iter().find(|(cause, _)| text.contains(cause));
    found.map(|(_, plain)| (*plain).to_owned())
}

/// Rewords the usual failures to reach a target.
fn explain(text: String) -> String {
    const CAUSES: [(&str, &str); 3] = [
        (
            "InvalidContentType",
            "the target does not speak TLS: see --insecure",
        ),
        (
            "frame with invalid size",
            "no valid gRPC answer: the target may expect TLS",
        ),
        (
            "UnknownIssuer",
            "the target certificate is signed by an unknown authority: see --tls-ca",
        ),
    ];
    if let Some(plain) = reword(&NETWORK_CAUSES, &text).or_else(|| reword(&CAUSES, &text)) {
        plain
    } else if text.contains("not valid for name") {
        format!("{text}: see --tls-server-name")
    } else {
        text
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

/// What happens to a subscription list, apart from its data.
#[derive(Debug)]
pub enum Event<'a> {
    /// The target sent its current state: the subscription works.
    Synced,
    /// The call failed, and is tried again after `delay`.
    Retrying {
        error: &'a CollectError,
        delay: Duration,
    },
}

/// Told the target, the subscription list and what happens to it.
pub type OnEvent = Arc<dyn Fn(&str, &str, Event<'_>) + Send + Sync>;

/// Collects every subscription list of a target, reconnecting after failures, and
/// sends what arrives to `notifications`.
///
/// Failures which retrying alone will not fix wait the longest delay. Refused
/// credentials are tried again by one list at a time, after
/// [`Timing::auth_retry`], to avoid locking the account on the device.
///
/// Without `on_event`, makes a single attempt: the first failure of any
/// subscription list is returned.
///
/// Returns once every `Once` subscription list got the current state, which never
/// happens with streaming ones. Dropping the future stops the collection.
/// Fails on a configuration which cannot work, or if `notifications` is closed.
pub async fn collect_target(
    target: Arc<ResolvedTarget>,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
    on_event: Option<OnEvent>,
) -> Result<(), BoxError> {
    // The caller may have built the target by hand.
    target
        .transport
        .check()
        .map_err(|reasons| reasons.join("; "))?;
    // Aborts the remaining subscription lists when dropped.
    let mut tasks = JoinSet::new();
    // Held until the end: the lists are never asked to finish here.
    let (_keep, stop) = watch::channel(());
    let (session, _retry_max) = Session::new(&target, timing.keepalive(&target))?;
    for list in &target.subscription_lists {
        let (call, _) = Call::new(
            session.clone(),
            list.clone(),
            timing.clone(),
            notifications.clone(),
            stop.clone(),
        );
        tasks.spawn(call.keep(on_event.clone()));
    }
    while let Some(finished) = tasks.join_next().await {
        finished??;
    }
    Ok(())
}

/// What the subscription lists of a target share: changing any of it requires
/// subscribing again to all of them.
#[derive(Debug, PartialEq)]
pub(crate) struct Connection {
    name: Name,
    address: String,
    transport: Transport,
    credentials: Option<Account>,
    encoding: Encoding,
}

impl From<&ResolvedTarget> for Connection {
    fn from(target: &ResolvedTarget) -> Self {
        Self {
            name: target.name.clone(),
            address: target.address.clone(),
            transport: target.transport.clone(),
            credentials: target.credentials.clone(),
            encoding: target.encoding,
        }
    }
}

/// What the target said of the credentials, shared by its subscription lists.
#[derive(Default)]
pub(crate) enum Credential {
    /// Not tried yet: one list at a time may find out.
    #[default]
    Unproven,
    Accepted,
    /// Not to be tried again before `until`.
    Refused {
        until: Instant,
        message: String,
    },
}

pub(crate) type Login = Arc<Mutex<Credential>>;

/// What the calls to one target use together.
#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) channel: Channel,
    pub(crate) connection: Arc<Connection>,
    pub(crate) login: Login,
    /// Longest delay before reconnecting, which can change at any time.
    pub(crate) retry_max: watch::Receiver<Duration>,
    /// Set while another node owns the target.
    pub(crate) yielding: Arc<AtomicBool>,
}

impl Session {
    /// Also returns what changes the longest delay before reconnecting.
    pub(crate) fn new(
        target: &ResolvedTarget,
        keepalive: Keepalive,
    ) -> Result<(Self, watch::Sender<Duration>), BoxError> {
        let (retry_max, longest) = watch::channel(target.retry_max);
        let session = Self {
            channel: channel(&target.address, &target.transport, keepalive)?,
            connection: Arc::new(Connection::from(target)),
            login: Login::default(),
            retry_max: longest,
            yielding: Arc::default(),
        };
        Ok((session, retry_max))
    }
}

/// One subscription list of a target.
pub(crate) struct Call {
    session: Session,
    list: ResolvedSubscriptionList,
    /// Can change without subscribing again.
    outputs: watch::Receiver<Arc<BTreeSet<Name>>>,
    timing: Timing,
    notifications: mpsc::Sender<TargetNotification>,
    /// Closed to ask the call to finish.
    stop: watch::Receiver<()>,
    /// Whether to queue a mark at the end of the initial state.
    marks: bool,
}

impl Call {
    /// The call finishes once the sender of `stop` is dropped: it queues what
    /// has already arrived, then ends.
    ///
    /// Also returns what changes the outputs of the data still to come.
    pub(crate) fn new(
        session: Session,
        list: ResolvedSubscriptionList,
        timing: Timing,
        notifications: mpsc::Sender<TargetNotification>,
        stop: watch::Receiver<()>,
    ) -> (Self, watch::Sender<Arc<BTreeSet<Name>>>) {
        let (sender, outputs) = watch::channel(Arc::new(list.outputs.clone()));
        let call = Self {
            session,
            list,
            outputs,
            timing,
            notifications,
            stop,
            marks: false,
        };
        (call, sender)
    }

    /// Also queues a [`TargetNotification`] without data once the whole initial
    /// state is queued, for a reader which must know when it has it all.
    pub(crate) fn marking(mut self) -> Self {
        self.marks = true;
        self
    }

    /// Attempts until success, or once without `on_event`.
    pub(crate) async fn keep(self, on_event: Option<OnEvent>) -> Result<(), CollectError> {
        let mut backoff = Backoff::new(self.timing.retry_min, *self.session.retry_max.borrow());
        loop {
            let started = Instant::now();
            let mut received = false;
            let error = match self.attempt(&mut received, on_event.as_ref()).await {
                Ok(()) => return Ok(()),
                Err(CollectError::NoReader) => return Err(CollectError::NoReader),
                Err(error) => error,
            };
            if self.stopping() {
                return Ok(());
            }
            let Some(on_event) = &on_event else {
                return Err(error);
            };
            let retry_max = *self.session.retry_max.borrow();
            backoff.set_max(retry_max);
            // Only a call which held shows that the target recovered: one which
            // sends a message and fails would otherwise be retried at once.
            if received && started.elapsed() >= retry_max {
                backoff.reset();
            }
            let code = match &error {
                CollectError::Target(status) => Some(status.code()),
                _ => None,
            };
            if code.is_some_and(is_permanent) {
                backoff.saturate();
            }
            let mut delay = backoff.delay();
            if self.session.yielding.load(Ordering::SeqCst) {
                delay = delay.max(defaults::HANDOVER_RETRY);
            }
            if code == Some(Code::Unauthenticated)
                && let Credential::Refused { until, .. } = &*self.session.login.lock().await
            {
                delay = until.saturating_duration_since(Instant::now());
            }
            self.tell(
                on_event,
                Event::Retrying {
                    error: &error,
                    delay,
                },
            );
            // Refused credentials keep their own delay.
            tokio::select! {
                () = closed(self.stop.clone()) => return Ok(()),
                () = self.wait(delay, code != Some(Code::Unauthenticated)) => {}
            }
        }
    }

    fn stopping(&self) -> bool {
        self.stop.has_changed().is_err()
    }

    fn tell(&self, on_event: &OnEvent, event: Event<'_>) {
        // The list may already run again: its status is no longer ours.
        if self.stopping() {
            return;
        }
        on_event(&self.session.connection.name, &self.list.name, event);
    }

    /// Sleeps for `delay`, cut short if `shortens` and `retry_max` is lowered
    /// meanwhile.
    async fn wait(&self, delay: Duration, shortens: bool) {
        let mut retry_max = self.session.retry_max.clone();
        let started = Instant::now();
        let mut left = delay;
        loop {
            tokio::select! {
                () = tokio::time::sleep(left.saturating_sub(started.elapsed())) => return,
                Ok(()) = retry_max.changed(), if shortens => {
                    left = left.min(started.elapsed().saturating_add(*retry_max.borrow()));
                }
            }
        }
    }

    /// One `Subscribe` call. `received` is set once the target has sent
    /// something.
    async fn attempt(
        &self,
        received: &mut bool,
        on_event: Option<&OnEvent>,
    ) -> Result<(), CollectError> {
        let list = &self.list;
        let connection = &self.session.connection;
        let mut client = GNmiClient::new(self.session.channel.clone())
            .max_decoding_message_size(defaults::MAX_MESSAGE_SIZE);

        // The request side stays open as long as this attempt, as some targets
        // treat its end as a cancellation. It must end with it: the call would
        // otherwise stay open on the target.
        let (open, requests) = mpsc::channel(1);
        // Cannot fail: the channel is empty.
        let _ = open.try_send(request(connection.encoding, list));
        let mut call = tonic::Request::new(ReceiverStream::new(requests));
        let mut login = None;
        if let Some(credentials) = &connection.credentials {
            connect::authenticate(call.metadata_mut(), credentials)
                .map_err(CollectError::Target)?;
            let state = self.session.login.lock().await;
            match &*state {
                Credential::Refused { until, message } if *until > Instant::now() => {
                    let status = tonic::Status::unauthenticated(message.clone());
                    return Err(CollectError::Target(status));
                }
                Credential::Accepted => {}
                // Held until the target answers, so that the others wait.
                _ => login = Some(state),
            }
        }

        // The target must send its state, or its end, whatever the mode.
        let mut stall = Some(self.timing.initial_state_timeout);
        let subscribed = tokio::select! {
            biased;
            () = closed(self.stop.clone()) => return Ok(()),
            subscribed = expect(stall, client.subscribe(call)) => subscribed,
        };
        match (login, &subscribed) {
            (Some(mut state), Ok(_)) => *state = Credential::Accepted,
            (Some(mut state), Err(error)) => self.note_failure(&mut state, error),
            (None, Err(error)) => self.failed(error).await,
            (None, Ok(_)) => {}
        }
        let mut responses = subscribed?.into_inner();

        loop {
            // Never raced against the sending below, which would lose the
            // notification being queued.
            let next = tokio::select! {
                biased;
                () = closed(self.stop.clone()) => break,
                next = expect(stall, responses.message()) => next,
            };
            let response = match next {
                Ok(Some(response)) => response,
                Ok(None) => return Err(CollectError::Closed),
                Err(error) => {
                    self.failed(&error).await;
                    return Err(error);
                }
            };
            *received = true;
            #[allow(deprecated)] // Older devices report errors in the stream.
            match response.response {
                Some(subscribe_response::Response::Update(notification)) => {
                    self.queue(Some(notification)).await?;
                }
                Some(subscribe_response::Response::SyncResponse(_)) => {
                    if let Some(on_event) = on_event {
                        self.tell(on_event, Event::Synced);
                    }
                    // Through the same queue: whoever reads it has all the state.
                    if self.marks {
                        self.queue(None).await?;
                    }
                    if list.mode == Mode::Once {
                        return Ok(());
                    }
                    stall = period(list.mode).map(|p| self.timing.stall_after(p));
                }
                Some(subscribe_response::Response::Error(error)) => {
                    let status = tonic::Status::unknown(error.message);
                    return Err(CollectError::Target(status));
                }
                None => {}
            }
        }

        // Only what has already arrived, and within a bound as a busy target
        // never stops sending.
        let end = Instant::now() + defaults::FINISH_READ;
        while Instant::now() < end {
            let Ok(Ok(Some(response))) = timeout(Duration::ZERO, responses.message()).await else {
                break;
            };
            if let Some(subscribe_response::Response::Update(notification)) = response.response {
                self.queue(Some(notification)).await?;
            }
        }
        Ok(())
    }

    async fn queue(&self, notification: Option<Notification>) -> Result<(), CollectError> {
        let item = TargetNotification {
            target: self.session.connection.name.clone(),
            subscription_list: self.list.name.clone(),
            outputs: self.outputs.borrow().clone(),
            notification,
        };
        self.notifications
            .send(item)
            .await
            .map_err(|_| CollectError::NoReader)
    }

    /// Same as [`Call::note_failure`], for a call not holding the login.
    async fn failed(&self, error: &CollectError) {
        if self.session.connection.credentials.is_some() {
            self.note_failure(&mut *self.session.login.lock().await, error);
        }
    }

    /// Records what a failure says of the credentials.
    fn note_failure(&self, state: &mut Credential, error: &CollectError) {
        match error {
            CollectError::Target(status) if status.code() == Code::Unauthenticated => {
                *state = Credential::Refused {
                    until: Instant::now() + self.timing.auth_retry,
                    message: status.message().to_owned(),
                };
            }
            // The password may have changed on the device while the link was
            // lost: one list at a time finds out again.
            _ if matches!(state, Credential::Accepted) => *state = Credential::Unproven,
            _ => {}
        }
    }
}

/// Completes once the sender is dropped.
async fn closed(mut stop: watch::Receiver<()>) {
    while stop.changed().await.is_ok() {}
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

fn request(encoding: Encoding, list: &ResolvedSubscriptionList) -> SubscribeRequest {
    // The mode of each path is ignored by a `ONCE` list.
    let (list_mode, stream) = match list.mode {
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
    let paths = list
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
    let request = SubscriptionList {
        prefix: list.prefix.clone(),
        subscription: paths,
        mode: list_mode.into(),
        encoding: encoding.into(),
        updates_only: list.updates_only,
        ..Default::default()
    };
    SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(request)),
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
            conflicts: Vec::new(),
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

    #[test]
    fn a_cut_connection_is_said_plainly() {
        let cause = "h2 protocol error: peer closed connection without sending TLS close_notify";
        let error = CollectError::Target(tonic::Status::unknown(cause));
        assert_eq!(
            describe(&error),
            "the connection was closed without warning"
        );
    }
}

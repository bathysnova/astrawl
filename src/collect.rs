//! Collects one subscription from one target.

use std::error::Error;
use std::io;
use std::time::Duration;

use tokio::time::timeout;

use tokio_stream::StreamExt;
use tonic::Code;

use crate::backoff::Backoff;
use crate::connect::{Credentials, Transport, connect};
use crate::output;
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    Encoding, Path, SubscribeRequest, Subscription, SubscriptionList, SubscriptionMode,
    subscribe_request, subscribe_response, subscription_list,
};

/// A single notification can exceed the 4 MiB gRPC default on large devices.
const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

type BoxError = Box<dyn Error + Send + Sync>;

/// How fast failures are detected and retried.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Time between two HTTP/2 pings.
    pub keepalive_interval: Duration,
    /// How long a ping may stay unanswered before the link is declared dead.
    pub keepalive_timeout: Duration,
    /// How long the target may send nothing before the subscription is
    /// declared stalled.
    pub stall_timeout: Duration,
    /// First delay before reconnecting.
    pub retry_min: Duration,
    /// Longest delay before reconnecting.
    pub retry_max: Duration,
}

impl Timing {
    /// Values suited to a subscription sampled at this interval.
    ///
    /// Pings are never more frequent than samples: common gRPC servers close
    /// connections which ping repeatedly while they have nothing to send.
    pub fn for_sample_interval(sample_interval: Duration) -> Self {
        Self {
            keepalive_interval: sample_interval.max(Duration::from_secs(10)),
            keepalive_timeout: Duration::from_secs(5),
            stall_timeout: sample_interval
                .max(Duration::from_secs(5))
                .saturating_mul(3),
            retry_min: Duration::from_millis(100),
            retry_max: Duration::from_secs(10),
        }
    }
}

/// The output could not be written, which reconnecting cannot fix.
#[derive(Debug)]
pub struct OutputError(io::Error);

impl std::fmt::Display for OutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot write the output: {}", self.0)
    }
}

impl Error for OutputError {}

/// What to collect, and from where.
#[derive(Debug, Clone)]
pub struct Request {
    /// `host:port` of the target.
    pub address: String,
    /// Protection of the connection.
    pub transport: Transport,
    /// Sent to the target when set.
    pub credentials: Option<Credentials>,
    /// Paths to subscribe to.
    pub paths: Vec<Path>,
    /// Encoding asked from the target.
    pub encoding: Encoding,
    /// Time between two samples, ignored when `once` is set.
    pub sample_interval: Duration,
    /// Stop after the current state has been received.
    pub once: bool,
    /// Failure detection and retry delays.
    pub timing: Timing,
}

/// Makes one attempt at subscribing to a target, writing what it sends to `out`
/// as JSON lines.
///
/// Returns once the current state is received when `once` is set. A streaming
/// subscription only returns with an error: the target closed it, stopped
/// answering, or sent nothing for too long.
pub async fn collect(request: &Request, out: &mut impl io::Write) -> Result<(), BoxError> {
    session(request, out, &mut false).await
}

/// Same as [`collect`], reconnecting after every failure, for streaming
/// subscriptions.
///
/// `on_retry` is told why an attempt failed and how long the next one waits.
/// Failures which only a configuration change can fix, such as a wrong
/// password, wait the longest delay to avoid locking the account on the device.
///
/// Only returns when `once` is set and satisfied, or if `out` fails.
pub async fn keep_collecting(
    request: &Request,
    out: &mut impl io::Write,
    mut on_retry: impl FnMut(&(dyn Error + Send + Sync), Duration),
) -> Result<(), BoxError> {
    let mut backoff = Backoff::new(request.timing.retry_min, request.timing.retry_max);
    loop {
        let mut received = false;
        let error = match session(request, out, &mut received).await {
            Ok(()) => return Ok(()),
            Err(error) if error.is::<OutputError>() => return Err(error),
            Err(error) => error,
        };
        if received {
            backoff.reset();
        }
        if error.downcast_ref::<tonic::Status>().is_some_and(|s| {
            matches!(
                s.code(),
                Code::Unauthenticated
                    | Code::PermissionDenied
                    | Code::InvalidArgument
                    | Code::Unimplemented
            )
        }) {
            backoff.saturate();
        }
        let delay = backoff.delay();
        on_retry(error.as_ref(), delay);
        tokio::time::sleep(delay).await;
    }
}

/// One connection and subscription. `received` is set once the target has sent
/// something.
async fn session(
    request: &Request,
    out: &mut impl io::Write,
    received: &mut bool,
) -> Result<(), BoxError> {
    let channel = connect(&request.address, &request.transport, &request.timing).await?;
    let mut client = GNmiClient::new(channel).max_decoding_message_size(MAX_MESSAGE_SIZE);

    // The request side stays open: some targets treat its end as a cancellation.
    let requests = tokio_stream::once(subscribe_message(request)).chain(tokio_stream::pending());
    let mut call = tonic::Request::new(requests);
    if let Some(credentials) = &request.credentials {
        credentials.apply(call.metadata_mut())?;
    }

    // Catches what pings cannot: a target which answers them but sends nothing.
    let stall = request.timing.stall_timeout;
    let stalled = |_| format!("nothing received for {stall:?}");
    let mut responses = timeout(stall, client.subscribe(call))
        .await
        .map_err(stalled)??
        .into_inner();

    while let Some(response) = timeout(stall, responses.message())
        .await
        .map_err(stalled)??
    {
        *received = true;
        match response.response {
            Some(subscribe_response::Response::Update(notification)) => {
                output::write_json(out, &notification).map_err(OutputError)?;
            }
            Some(subscribe_response::Response::SyncResponse(_)) if request.once => return Ok(()),
            _ => {}
        }
    }
    Err("the target closed the subscription".into())
}

fn subscribe_message(request: &Request) -> SubscribeRequest {
    let sample_interval = u64::try_from(request.sample_interval.as_nanos()).unwrap_or(u64::MAX);
    let subscription = request
        .paths
        .iter()
        .map(|path| Subscription {
            path: Some(path.clone()),
            mode: SubscriptionMode::Sample.into(),
            sample_interval,
            ..Default::default()
        })
        .collect();
    let mode = if request.once {
        subscription_list::Mode::Once
    } else {
        subscription_list::Mode::Stream
    };
    let list = SubscriptionList {
        subscription,
        mode: mode.into(),
        encoding: request.encoding.into(),
        ..Default::default()
    };
    SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(list)),
        ..Default::default()
    }
}

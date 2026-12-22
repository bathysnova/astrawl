//! Collects one subscription from one target.

use std::error::Error;
use std::io;
use std::time::Duration;

use tokio_stream::StreamExt;

use crate::connect::{Credentials, Transport, connect};
use crate::output;
use crate::proto::gnmi::g_nmi_client::GNmiClient;
use crate::proto::gnmi::{
    Encoding, Path, SubscribeRequest, Subscription, SubscriptionList, SubscriptionMode,
    subscribe_request, subscribe_response, subscription_list,
};

/// A single notification can exceed the 4 MiB gRPC default on large devices.
const MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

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
}

/// Subscribes to a target and writes what it sends to `out` as JSON lines.
///
/// Returns once the current state is received when `once` is set. A streaming
/// subscription only returns with an error, including when the target closes it.
pub async fn collect(
    request: &Request,
    out: &mut impl io::Write,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let channel = connect(&request.address, &request.transport).await?;
    let mut client = GNmiClient::new(channel).max_decoding_message_size(MAX_MESSAGE_SIZE);

    // The request side stays open: some targets treat its end as a cancellation.
    let requests = tokio_stream::once(subscribe_message(request)).chain(tokio_stream::pending());
    let mut call = tonic::Request::new(requests);
    if let Some(credentials) = &request.credentials {
        credentials.apply(call.metadata_mut())?;
    }
    let mut responses = client.subscribe(call).await?.into_inner();

    while let Some(response) = responses.message().await? {
        match response.response {
            Some(subscribe_response::Response::Update(notification)) => {
                output::write_json(out, &notification)?;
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

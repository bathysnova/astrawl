//! Checks the fake target itself, so that later tests can rely on it.

mod support;

use std::time::Duration;

use astrawl::proto::gnmi::g_nmi_client::GNmiClient;
use astrawl::proto::gnmi::{
    Encoding, Path, PathElem, SubscribeRequest, SubscribeResponse, Subscription, SubscriptionList,
    subscribe_request, subscribe_response, typed_value,
};
use support::FakeTarget;
use tonic::{Code, Status, Streaming};

/// Opens a STREAM subscription on a single path.
async fn subscribe(target: &FakeTarget) -> Streaming<SubscribeResponse> {
    let path = Path {
        elem: vec![PathElem {
            name: "interfaces".to_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let list = SubscriptionList {
        subscription: vec![Subscription {
            path: Some(path),
            sample_interval: 10_000_000,
            ..Default::default()
        }],
        encoding: Encoding::Proto.into(),
        ..Default::default()
    };
    let request = SubscribeRequest {
        request: Some(subscribe_request::Request::Subscribe(list)),
        ..Default::default()
    };
    let mut client = GNmiClient::connect(format!("http://{}", target.address()))
        .await
        .expect("connect");
    client
        .subscribe(tokio_stream::once(request))
        .await
        .expect("subscribe")
        .into_inner()
}

/// Reads the next message, failing instead of hanging if none comes.
async fn next(
    stream: &mut Streaming<SubscribeResponse>,
) -> Result<subscribe_response::Response, Status> {
    let message = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("no message in time")?;
    Ok(message
        .and_then(|m| m.response)
        .expect("stream ended early"))
}

fn value(response: subscribe_response::Response) -> u64 {
    let subscribe_response::Response::Update(notification) = response else {
        panic!("expected an update, got {response:?}");
    };
    match notification.update[0]
        .val
        .as_ref()
        .and_then(|v| v.value.as_ref())
    {
        Some(typed_value::Value::UintVal(n)) => *n,
        other => panic!("unexpected value {other:?}"),
    }
}

#[tokio::test]
async fn streams_samples_around_the_sync_marker() {
    let target = FakeTarget::start().await;
    let mut stream = subscribe(&target).await;

    assert_eq!(value(next(&mut stream).await.unwrap()), 0);
    assert_eq!(
        next(&mut stream).await.unwrap(),
        subscribe_response::Response::SyncResponse(true)
    );
    assert_eq!(value(next(&mut stream).await.unwrap()), 1);
}

#[tokio::test]
async fn disconnect_ends_the_subscription() {
    let target = FakeTarget::start().await;
    let mut stream = subscribe(&target).await;
    next(&mut stream).await.unwrap();

    target.disconnect();

    // Messages already in flight may still arrive before the error.
    let status = loop {
        if let Err(status) = next(&mut stream).await {
            break status;
        }
    };
    assert_eq!(status.code(), Code::Unavailable);
}

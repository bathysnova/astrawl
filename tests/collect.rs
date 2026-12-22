//! End to end: the collector against the fake target.

mod support;

use std::time::Duration;

use astrawl::collect::{Request, collect};
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use support::FakeTarget;

fn request(target: &FakeTarget, once: bool) -> Request {
    let elem = path::parse("/interfaces/interface[name=ethernet-1/1]/state").unwrap();
    Request {
        address: target.address(),
        paths: vec![Path {
            origin: "openconfig".to_owned(),
            elem,
            ..Default::default()
        }],
        encoding: Encoding::Proto,
        sample_interval: Duration::from_millis(10),
        once,
    }
}

#[tokio::test]
async fn once_prints_the_current_state() {
    let target = FakeTarget::start().await;
    let mut out = Vec::new();

    collect(&request(&target, true), &mut out).await.unwrap();

    assert_eq!(
        String::from_utf8(out).unwrap(),
        concat!(
            r#"{"origin":"openconfig","path":"/interfaces/interface[name=ethernet-1/1]/state","#,
            r#""timestamp":0,"value":0}"#,
            "\n"
        )
    );
}

#[tokio::test]
async fn a_cut_stream_is_an_error() {
    let target = FakeTarget::start().await;
    let request = request(&target, false);
    let mut out = Vec::new();

    let cut = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        target.disconnect();
    };
    let limit = Duration::from_secs(5);
    let (result, ()) = tokio::join!(
        tokio::time::timeout(limit, collect(&request, &mut out)),
        cut
    );

    let error = result.expect("collect did not return").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("disconnected by the fake target"),
        "{error}"
    );
    assert!(
        out.iter().filter(|&&b| b == b'\n').count() > 1,
        "expected several samples"
    );
}

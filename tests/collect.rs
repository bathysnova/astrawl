//! End to end: the collector against the fake target.

mod support;

use std::time::Duration;

use astrawl::collect::{Request, Timing, collect};
use astrawl::connect::{ClientIdentity, Credentials, Transport, Verification};
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use support::{FakeTarget, PASSWORD, USERNAME};

fn request(target: &FakeTarget, once: bool) -> Request {
    let elem = path::parse("/interfaces/interface[name=ethernet-1/1]/state").unwrap();
    Request {
        address: target.address(),
        transport: Transport::Plaintext,
        credentials: None,
        paths: vec![Path {
            origin: "openconfig".to_owned(),
            elem,
            ..Default::default()
        }],
        encoding: Encoding::Proto,
        sample_interval: Duration::from_millis(10),
        once,
        timing: Timing::for_sample_interval(Duration::from_millis(10)),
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

fn tls(verification: Verification, identity: Option<ClientIdentity>) -> Transport {
    Transport::Tls {
        verification,
        server_name: None,
        identity,
    }
}

fn identity(target: &FakeTarget) -> ClientIdentity {
    let (certificate, key) = target.client_identity().expect("a secure target");
    ClientIdentity { certificate, key }
}

/// A one-shot request to a secure target, trusting its authority.
fn secure_request(target: &FakeTarget, password: &str) -> Request {
    Request {
        transport: tls(
            Verification::Authority(target.ca_certificate().expect("a secure target")),
            None,
        ),
        credentials: Some(Credentials {
            username: USERNAME.to_owned(),
            password: password.to_owned(),
        }),
        ..request(target, true)
    }
}

#[tokio::test]
async fn collects_over_tls_with_credentials() {
    let target = FakeTarget::start_secure().await;
    let mut out = Vec::new();

    collect(&secure_request(&target, PASSWORD), &mut out)
        .await
        .unwrap();

    assert!(!out.is_empty());
}

#[tokio::test]
async fn a_wrong_password_is_rejected() {
    let target = FakeTarget::start_secure().await;
    let mut out = Vec::new();

    let error = collect(&secure_request(&target, "wrong"), &mut out)
        .await
        .unwrap_err();

    let status = error
        .downcast_ref::<tonic::Status>()
        .expect("a gRPC status");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}

#[tokio::test]
async fn an_unknown_authority_is_rejected() {
    let target = FakeTarget::start_secure().await;
    let mut request = secure_request(&target, PASSWORD);
    // Only the system authorities, which did not sign the target certificate.
    request.transport = tls(Verification::SystemRoots, None);

    let error = collect(&request, &mut Vec::new()).await.unwrap_err();

    assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");
}

#[test]
fn the_password_is_not_printed() {
    let credentials = Credentials {
        username: USERNAME.to_owned(),
        password: PASSWORD.to_owned(),
    };

    assert!(!format!("{credentials:?}").contains(PASSWORD));
}

#[tokio::test]
async fn skipping_verification_accepts_an_unknown_authority() {
    let target = FakeTarget::start_secure().await;
    let mut request = secure_request(&target, PASSWORD);
    request.transport = tls(Verification::Disabled, None);
    let mut out = Vec::new();

    collect(&request, &mut out).await.unwrap();

    assert!(!out.is_empty());
}

#[tokio::test]
async fn mutual_tls_requires_the_client_certificate() {
    let target = FakeTarget::start_mutual_tls().await;
    let authority = Verification::Authority(target.ca_certificate().expect("a secure target"));

    // With and without server verification, which use different TLS stacks.
    for verification in [authority, Verification::Disabled] {
        let mut request = secure_request(&target, PASSWORD);

        request.transport = tls(verification.clone(), None);
        assert!(collect(&request, &mut Vec::new()).await.is_err());

        request.transport = tls(verification, Some(identity(&target)));
        collect(&request, &mut Vec::new()).await.unwrap();
    }
}

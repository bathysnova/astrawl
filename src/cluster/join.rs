//! Joining a cluster, on both sides.

use tonic::{Code, Status};

use super::LEVEL;
use super::tls;
use super::token::{JoinToken, hash, hex};
use crate::BoxError;
use crate::config::is_valid_name;
use crate::defaults;
use crate::identity::Identity;
use crate::proto::cluster::joining_client::JoiningClient;
use crate::proto::cluster::{JoinRequest, Object};
use crate::store::{Member, Store, StoreError};
use crate::time::now_millis;

/// Adds the node to the cluster if it may join, and gives it everything.
pub(super) fn admit(store: &mut Store, request: &JoinRequest) -> Result<Vec<Object>, Status> {
    let now = now_millis();
    let token = hash(&request.secret);
    // First: nothing about the cluster is told without a token.
    if !store
        .join_tokens()
        .any(|(id, expiry)| *id == token && expiry > now)
    {
        return Err(Status::permission_denied(
            "the join token is unknown, expired or revoked",
        ));
    }
    if request.min_level > LEVEL || request.max_level < LEVEL {
        return Err(Status::failed_precondition(format!(
            "this cluster speaks protocol level {LEVEL}, not {} to {}: use the same version",
            request.min_level, request.max_level
        )));
    }
    let skew = now.abs_diff(request.now);
    if u128::from(skew) > defaults::MAX_CLOCK_SKEW.as_millis() {
        return Err(Status::failed_precondition(format!(
            "the clocks of the two nodes differ by {} s: set them",
            skew / 1000
        )));
    }
    if request.node_id.len() != 16 || !is_valid_name(&request.name) || request.address.is_empty() {
        return Err(Status::invalid_argument(
            "invalid node identifier, name or address",
        ));
    }
    let id = hex(&request.node_id);
    if store
        .nodes()
        .any(|(other, member)| *other != id && member.name == request.name)
    {
        return Err(Status::already_exists(format!(
            "another node is named {}: use --node-name",
            request.name
        )));
    }
    let failed = |e: StoreError| Status::internal(e.to_string());
    let member = Member {
        name: request.name.clone(),
        address: request.address.clone(),
        software: request.software.clone(),
        level: request.max_level.min(LEVEL),
    };
    store.set_node(&id, Some(member)).map_err(failed)?;
    store.export().map_err(failed)
}

/// What a joining node says of itself.
pub struct Joiner {
    /// Its identifier, derived from its key.
    pub node_id: String,
    /// Its name, for people.
    pub name: String,
    /// Where other nodes reach it, as `host:port`.
    pub address: String,
}

/// Joins the cluster of `token`, saving everything it holds in `store`, which
/// must have no configuration yet. Nothing is saved unless it succeeds, and
/// trying again is safe.
///
/// `peer` replaces the addresses of the token. Each is tried until one answers;
/// a refusal ends the attempts.
pub async fn join(
    store: &mut Store,
    token: &JoinToken,
    peer: Option<&str>,
    joiner: &Joiner,
) -> Result<(), BoxError> {
    let objects = ask(token, peer, joiner).await?;
    Ok(store.import(objects)?)
}

/// Records how this node is reached now, `address` being empty if it does not
/// listen for others.
pub fn register(store: &mut Store, identity: &Identity, address: &str) -> Result<(), StoreError> {
    let member = Member {
        name: identity.node_name.clone(),
        address: address.to_owned(),
        software: env!("CARGO_PKG_VERSION").to_owned(),
        level: LEVEL,
    };
    store.set_node(&identity.node_id, Some(member))
}

/// Asks a member to take this node in, and returns everything the cluster holds.
async fn ask(
    token: &JoinToken,
    peer: Option<&str>,
    joiner: &Joiner,
) -> Result<Vec<Object>, BoxError> {
    let addresses = match peer {
        Some(peer) => vec![peer.to_owned()],
        None => token.addresses.clone(),
    };
    let node_id = (0..joiner.node_id.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(joiner.node_id.get(at..at + 2).unwrap_or(""), 16))
        .collect::<Result<Vec<_>, _>>()?;
    let mut unreachable = Vec::new();
    for address in &addresses {
        let endpoint = tls::channel(address, token.fingerprint, None, None);
        let channel = match endpoint {
            Ok(endpoint) => endpoint.connect().await,
            Err(error) => Err(error),
        };
        let channel = match channel {
            Ok(channel) => channel,
            Err(error) => {
                let reason = crate::collect::describe(&error);
                unreachable.push(format!("{address}: {reason}"));
                continue;
            }
        };
        let request = JoinRequest {
            secret: token.secret.to_vec(),
            node_id: node_id.clone(),
            name: joiner.name.clone(),
            address: joiner.address.clone(),
            min_level: LEVEL,
            max_level: LEVEL,
            software: env!("CARGO_PKG_VERSION").to_owned(),
            now: now_millis(),
        };
        let mut client = JoiningClient::new(channel)
            .max_decoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE);
        match client.join(request).await {
            Ok(answer) => return Ok(answer.into_inner().objects),
            Err(status) if status.code() == Code::Unavailable => {
                unreachable.push(format!("{address}: {}", status.message()));
            }
            Err(status) => {
                return Err(format!("{address} refused: {}", status.message()).into());
            }
        }
    }
    if unreachable.is_empty() {
        return Err("the token names no node: give one with --peer".into());
    }
    Err(format!("cannot join:\n  {}", unreachable.join("\n  ")).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    /// A member able to admit nodes.
    struct Fixture {
        _directory: TempDir,
        store: Store,
        token: JoinToken,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = TempDir::new();
            let mut store = Store::open(directory.path(), None).expect("store");
            store.initialize().expect("initialize");
            let authority = store.cluster().expect("cluster").ca_certificate.clone();
            let token = JoinToken::generate(&authority, Vec::new()).expect("token");
            let expiry = now_millis() + 60_000;
            store
                .set_join_token(&token.id(), Some(expiry))
                .expect("saved");
            Self {
                _directory: directory,
                store,
                token,
            }
        }

        fn request(&self) -> JoinRequest {
            JoinRequest {
                secret: self.token.secret.to_vec(),
                node_id: vec![1; 16],
                name: "second".to_owned(),
                address: "127.0.0.1:7444".to_owned(),
                min_level: LEVEL,
                max_level: LEVEL,
                software: "test".to_owned(),
                now: now_millis(),
            }
        }

        fn refusal(&mut self, request: &JoinRequest) -> Status {
            let refused = admit(&mut self.store, request).expect_err("admitted");
            assert_eq!(self.store.nodes().count(), 0, "a refused node was kept");
            refused
        }
    }

    #[test]
    fn a_valid_request_is_admitted_once_however_often_it_is_sent() {
        let mut fixture = Fixture::new();
        let request = fixture.request();

        admit(&mut fixture.store, &request).expect("admitted");
        let objects = admit(&mut fixture.store, &request).expect("admitted again");

        assert_eq!(fixture.store.nodes().count(), 1);
        assert!(!objects.is_empty());
    }

    #[test]
    fn unknown_expired_and_revoked_tokens_are_told_the_same() {
        let mut fixture = Fixture::new();
        let id = fixture.token.id();
        let mut request = fixture.request();
        request.secret = vec![0; 16];
        let unknown = fixture.refusal(&request);
        request = fixture.request();
        fixture
            .store
            .set_join_token(&id, Some(now_millis() - 1))
            .expect("saved");
        let expired = fixture.refusal(&request);
        fixture.store.set_join_token(&id, None).expect("saved");
        let revoked = fixture.refusal(&request);

        for refused in [&unknown, &expired, &revoked] {
            assert_eq!(refused.code(), Code::PermissionDenied);
            assert_eq!(refused.message(), unknown.message());
        }
    }

    #[test]
    fn another_protocol_level_or_clock_is_refused() {
        let mut fixture = Fixture::new();
        let mut request = fixture.request();
        (request.min_level, request.max_level) = (LEVEL + 1, LEVEL + 2);
        assert_eq!(fixture.refusal(&request).code(), Code::FailedPrecondition);

        for offset in [-120_000_i64, 120_000] {
            let mut request = fixture.request();
            request.now = request.now.saturating_add_signed(offset);
            assert!(fixture.refusal(&request).message().contains("clocks"));
        }
    }

    #[test]
    fn invalid_requests_are_refused() {
        let mut fixture = Fixture::new();
        for spoil in [
            |request: &mut JoinRequest| request.node_id = vec![1; 4],
            |request: &mut JoinRequest| request.name = "a b".to_owned(),
            |request: &mut JoinRequest| request.address.clear(),
        ] {
            let mut request = fixture.request();
            spoil(&mut request);
            assert_eq!(fixture.refusal(&request).code(), Code::InvalidArgument);
        }
    }

    #[test]
    fn the_name_of_another_node_is_refused() {
        let mut fixture = Fixture::new();
        let mut request = fixture.request();
        admit(&mut fixture.store, &request).expect("admitted");
        request.node_id = vec![2; 16];

        let refused = admit(&mut fixture.store, &request).expect_err("admitted");

        assert_eq!(refused.code(), Code::AlreadyExists);
        assert_eq!(fixture.store.nodes().count(), 1);
    }
}

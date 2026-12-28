//! What a node answers to the others, and to those which want to join.

use std::io;
use std::sync::Arc;

use aws_lc_rs::rand;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tonic::service::Interceptor;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};

use super::join::admit;
use super::peers::Peers;
use super::tls::certificate_node_id;
use super::token::fingerprint;
use crate::defaults;
use crate::identity::Identity;
use crate::node::Node;
use crate::proto::cluster::cluster_server::{Cluster, ClusterServer};
use crate::proto::cluster::joining_server::{Joining, JoiningServer};
use crate::proto::cluster::{
    HandoverRequest, HandoverResponse, JoinRequest, JoinResponse, PingRequest, PingResponse,
    PushRequest, PushResponse, SyncRequest, SyncResponse,
};
use crate::store::StoreError;
use crate::time::now_millis;

/// Serves the other nodes and keeps up with them until `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    identity: &Identity,
    node: Arc<Node>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let chain = [identity.certificate.as_str(), &identity.authority].concat();
    let authority =
        CertificateDer::from_pem_slice(identity.authority.as_bytes()).map_err(io::Error::other)?;
    let peers = Arc::new(Peers::new(
        &node,
        &identity.node_id,
        chain.clone(),
        identity.key.clone(),
        fingerprint(&authority),
        instance()?,
    ));
    node.set_peers(peers.clone());

    let tls = ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(chain, &identity.key))
        .client_ca_root(Certificate::from_pem(&identity.authority))
        // Joining nodes have none yet. The other calls require one.
        .client_auth_optional(true)
        .timeout(defaults::API_HANDSHAKE_TIMEOUT);
    // Anyone can call: nothing large is read before the token is checked.
    let joining = JoiningServer::new(Door(node.clone()))
        .max_decoding_message_size(defaults::MAX_JOIN_REQUEST_SIZE)
        .max_encoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE);
    let members = ClusterServer::new(Members(node.clone()))
        .max_decoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE)
        .max_encoding_message_size(defaults::MAX_CLUSTER_MESSAGE_SIZE);
    // Before anything of a request is read.
    let known = Known {
        node,
        peers: peers.clone(),
    };
    let members = tonic::service::interceptor::InterceptedService::new(members, known);

    let (stopping, stopped) = oneshot::channel();
    // The others learn at once that this node is stopping.
    let leaving = peers.clone();
    let server = Server::builder()
        .timeout(defaults::CLUSTER_CALL_TIMEOUT)
        .tls_config(tls)
        .map_err(io::Error::other)?
        .add_service(joining)
        .add_service(members)
        .serve_with_incoming_shutdown(TcpIncoming::from(listener), async move {
            shutdown.await;
            leaving.leave().await;
            let _ = stopping.send(());
        });
    tokio::select! {
        served = server => served.map_err(io::Error::other),
        // Another node which never ends its call must not hold this one, and
        // nothing is synchronised past the request to stop.
        () = async {
            tokio::select! {
                () = peers.run() => {}
                _ = stopped => sleep(defaults::API_SHUTDOWN_TIMEOUT).await,
            }
        } => Ok(()),
    }
}

/// A number telling this process from any other.
fn instance() -> io::Result<u64> {
    let mut bytes = [0; 8];
    rand::fill(&mut bytes).map_err(|_| io::Error::other("no random number"))?;
    Ok(u64::from_le_bytes(bytes))
}

/// Identifier of the node calling, taken from its certificate.
#[derive(Clone)]
struct Caller(String);

/// Lets through the calls of the nodes of the cluster, checked at each request so
/// that a removal applies to open connections.
#[derive(Clone)]
struct Known {
    node: Arc<Node>,
    peers: Arc<Peers>,
}

impl Interceptor for Known {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        // Signed by the CA of the cluster: TLS refuses any other.
        let certificates = request.peer_certs();
        let certificate = certificates
            .as_ref()
            .and_then(|certificates| certificates.first())
            .ok_or_else(|| Status::unauthenticated("a node certificate is required"))?;
        let id =
            certificate_node_id(certificate).map_err(|e| Status::unauthenticated(e.to_string()))?;
        match self
            .node
            .read(|store| store.node(&id).map(|node| node.is_some()))
        {
            Some(true) => {
                request.extensions_mut().insert(Caller(id));
                Ok(request)
            }
            Some(false) => Err(Status::permission_denied("this node was removed")),
            None => {
                // It may have joined through another node a moment ago.
                self.peers.wake.notify_one();
                Err(Status::failed_precondition("this node is not known yet"))
            }
        }
    }
}

/// Runs what writes to disk away from the threads serving requests.
async fn blocking<T: Send + 'static>(
    change: impl FnOnce() -> Result<T, Status> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(change)
        .await
        .map_err(|e| Status::internal(e.to_string()))?
}

fn internal(error: StoreError) -> Status {
    Status::internal(error.to_string())
}

/// The only call open to a node without a certificate.
struct Door(Arc<Node>);

#[tonic::async_trait]
impl Joining for Door {
    async fn join(&self, request: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        let request = request.into_inner();
        // Sent to the others too, so that they accept the newcomer when it calls
        // them. Not to the newcomer: it listens once it has this answer.
        let newcomer = Some(request.node_id.clone());
        let admitted = self
            .0
            .write_except(newcomer, move |store| admit(store, &request));
        let (objects, _) = admitted.await?;
        Ok(Response::new(JoinResponse { objects }))
    }
}

struct Members(Arc<Node>);

#[tonic::async_trait]
impl Cluster for Members {
    async fn push(&self, request: Request<PushRequest>) -> Result<Response<PushResponse>, Status> {
        let (node, objects) = (self.0.clone(), request.into_inner().objects);
        blocking(move || node.merge(objects).map_err(internal)).await?;
        Ok(Response::new(PushResponse {}))
    }

    async fn sync(&self, request: Request<SyncRequest>) -> Result<Response<SyncResponse>, Status> {
        let request = request.into_inner();
        let answer = self.0.read(|store| {
            let mut answer = SyncResponse {
                same: request.digest == store.digest(),
                now: now_millis(),
                ..Default::default()
            };
            if !answer.same && !request.versions.is_empty() {
                (answer.objects, answer.wanted) = store.difference(request.versions)?;
            }
            Ok::<_, StoreError>(answer)
        });
        Ok(Response::new(answer.map_err(internal)?))
    }

    async fn handover(
        &self,
        request: Request<HandoverRequest>,
    ) -> Result<Response<HandoverResponse>, Status> {
        let targets = request.into_inner().targets.into_iter();
        let taken = targets.filter(|target| self.0.takes_over(target));
        let accepted = taken.map(|target| target.name).collect();
        Ok(Response::new(HandoverResponse { accepted }))
    }

    async fn ping(&self, request: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        let Caller(id) = request
            .extensions()
            .get()
            .cloned()
            .ok_or_else(|| Status::internal("unidentified caller"))?;
        let answer = self
            .0
            .peers()
            .and_then(|peers| peers.pinged(&id, request.into_inner()));
        answer
            .map(Response::new)
            .ok_or_else(|| Status::unavailable("not serving yet"))
    }
}

#[cfg(test)]
mod tests {
    use tonic::Code;

    use super::*;
    use crate::cluster::tls;
    use crate::proto::cluster::cluster_client::ClusterClient;
    use crate::store::{Member, Store};
    use crate::testing::TempDir;

    /// A node with a certificate of the cluster, which the member may not know.
    struct Caller {
        _directory: TempDir,
        chain: String,
        identity: Identity,
    }

    fn caller(cluster: Option<Vec<crate::proto::cluster::Object>>) -> (Store, Caller) {
        let directory = TempDir::new();
        let mut store = Store::open(directory.path(), None).expect("store");
        if let Some(objects) = cluster {
            store.import(objects).expect("import");
        }
        let identity = Identity::load_or_create(&mut store, &[], None).expect("identity");
        let chain = [identity.certificate.as_str(), &identity.authority].concat();
        let caller = Caller {
            _directory: directory,
            chain,
            identity,
        };
        (store, caller)
    }

    async fn push(
        address: &str,
        member: &Caller,
        expected: &str,
        identity: Option<&Caller>,
    ) -> Result<(), Status> {
        let authority = CertificateDer::from_pem_slice(member.identity.authority.as_bytes());
        let identity = identity.map(|c| (c.chain.as_str(), c.identity.key.as_str()));
        let authority = fingerprint(&authority.expect("CA"));
        let endpoint = tls::channel(address, authority, Some(expected), identity);
        let channel = endpoint
            .expect("endpoint")
            .connect()
            .await
            .map_err(|e| Status::unavailable(crate::collect::describe(&e)))?;
        let request = PushRequest {
            objects: Vec::new(),
        };
        ClusterClient::new(channel).push(request).await.map(drop)
    }

    async fn set_node(node: &Arc<Node>, id: &str, member: Option<Member>) {
        let id = id.to_owned();
        let written = node.write(move |store| store.set_node(&id, member));
        written.await.expect("saved");
    }

    #[tokio::test]
    async fn only_nodes_in_the_table_are_heard() {
        let (store, member) = caller(None);
        let objects = store.export().expect("export");
        let (_stranger_store, stranger) = caller(Some(objects));
        let (node, _) = Node::start(store, std::io::sink());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let served = node.clone();
        let id = member.identity.node_id.clone();
        let identity = Identity {
            authority: member.identity.authority.clone(),
            certificate: member.identity.certificate.clone(),
            key: member.identity.key.clone(),
            token: member.identity.token.clone(),
            node_id: id.clone(),
            node_name: member.identity.node_name.clone(),
        };
        tokio::spawn(
            async move { serve(listener, &identity, served, std::future::pending()).await },
        );

        let anonymous = push(&address, &member, &id, None).await;
        assert_eq!(anonymous.expect_err("heard").code(), Code::Unauthenticated);
        let unknown = push(&address, &member, &id, Some(&stranger)).await;
        assert_eq!(unknown.expect_err("heard").code(), Code::FailedPrecondition);

        let stranger_id = stranger.identity.node_id.clone();
        let described = Member {
            name: "second".to_owned(),
            address: String::new(),
            software: "test".to_owned(),
            level: 1,
        };
        set_node(&node, &stranger_id, Some(described)).await;
        push(&address, &member, &id, Some(&stranger))
            .await
            .expect("heard");

        // The caller expects another node at this address.
        let elsewhere = push(&address, &member, &stranger_id, Some(&stranger)).await;
        assert_eq!(elsewhere.expect_err("trusted").code(), Code::Unavailable);

        set_node(&node, &stranger_id, None).await;
        let removed = push(&address, &member, &id, Some(&stranger)).await;
        assert_eq!(removed.expect_err("heard").code(), Code::PermissionDenied);
    }
}

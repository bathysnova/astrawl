//! Serving a node: its API, and the other nodes of the cluster.

use std::io;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::api;
use crate::cluster;
use crate::identity::Identity;
use crate::node::Node;
use crate::store::Store;

/// Serves the API and, with a listener for them, the other nodes, until
/// `shutdown` completes.
///
/// The failure of either stops both, as a node without one of them looks fine
/// while it is not. So does learning that the node was removed from the cluster,
/// which is recorded: it does not start again.
pub async fn serve(
    api: TcpListener,
    members: Option<TcpListener>,
    identity: &Identity,
    node: Arc<Node>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let stopping = watch::Sender::new(false);
    let stopped = || {
        let mut stopping = stopping.subscribe();
        async move {
            // The sender outlives every future waiting here.
            let _ = stopping.wait_for(|stopping| *stopping).await;
        }
    };
    let others = async {
        let Some(listener) = members else {
            return Ok(());
        };
        // Only matters to the others: a node alone has no target to take back.
        let unclean = node.read(Store::mark_running).map_err(io::Error::other)?;
        let served = cluster::serve(listener, identity, node.clone(), unclean, stopped()).await;
        stopping.send_replace(true);
        served
    };
    let clients = async {
        let served = api::serve(api, identity, node.clone(), stopped()).await;
        stopping.send_replace(true);
        served
    };
    let asked = async {
        let removed = tokio::select! {
            () = shutdown => false,
            () = node.removed() => true,
            () = stopped() => false,
        };
        stopping.send_replace(true);
        if !removed {
            return Ok(());
        }
        node.read(|store| store.mark_removed())
            .map_err(io::Error::other)?;
        Err(io::Error::other(
            "this node was removed from the cluster: empty its data directory to use it again",
        ))
    };
    // In this order: the node knows its peers before its API takes writes.
    let (others, clients, asked) = tokio::join!(others, clients, asked);
    let served = asked.and(others).and(clients);
    // A failing output is a crash for the others: it may repeat at each start.
    if served.is_ok() && !node.output_failed() {
        node.read(Store::mark_stopped).map_err(io::Error::other)?;
    }
    served
}

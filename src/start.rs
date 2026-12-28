//! `astrawl start`: a node serving its API until it is told to stop.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

use astrawl::BoxError;
use astrawl::api::{CA_FILE, Identity, TOKEN_FILE};
use astrawl::cluster::{self, JoinToken, Joiner};
use astrawl::identity;
use astrawl::node::Node;
use astrawl::store::Store;
use astrawl::{defaults, duration, serve};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the configuration of the node
    #[arg(long, env = "ASTRAWL_DATA_DIR", default_value = defaults::DATA_DIR)]
    data_dir: PathBuf,

    /// Key encrypting the secrets [default: `key` in the data directory]
    #[arg(long)]
    key_file: Option<PathBuf>,

    /// Create the configuration, and a new cluster, if the data directory has
    /// none
    #[arg(long)]
    init: bool,

    /// Join the cluster this token was created on, if the data directory has no
    /// configuration. Prefer the variable: other users see command lines
    #[arg(long, env = "ASTRAWL_JOIN", hide_env_values = true)]
    // Parsed later: an error from here would print the value, a secret.
    join: Option<String>,

    /// Member to join through, as host:port [default: those of the token]
    #[arg(long, requires = "join")]
    peer: Option<String>,

    /// Address and port other nodes connect to; without it, no node can
    #[arg(long, env = "ASTRAWL_CLUSTER_LISTEN")]
    cluster_listen: Option<String>,

    /// How other nodes reach this one, as host:port [default: its address on
    /// the network]
    #[arg(long)]
    advertise: Option<String>,

    /// Name of the node [default: node- and part of its identifier]
    #[arg(long)]
    node_name: Option<String>,

    /// Address and port the API listens on
    #[arg(long, default_value_t = defaults::API_LISTEN, value_parser = listen_address)]
    listen: SocketAddr,

    /// Another name or IP address of this node, for its certificate
    /// (repeatable); the last ones given are kept
    #[arg(long = "name")]
    names: Vec<String>,

    /// Longest time to write out what was received, when stopping
    #[arg(long, value_parser = duration::parse, default_value = defaults::STOP_TIMEOUT)]
    stop_timeout: Duration,
}

pub(crate) async fn run(args: Args) -> Result<(), BoxError> {
    // A variable set to nothing, as Compose does with an undefined one, is as if
    // it were not set.
    let join = args.join.as_deref().filter(|text| !text.is_empty());
    let cluster_listen = args.cluster_listen.as_deref().filter(|a| !a.is_empty());
    let cluster_listen = cluster_listen.map(listen_address).transpose()?;
    if args.init && join.is_some() {
        return Err("--init creates a cluster, --join enters one: give only one".into());
    }
    if args.advertise.is_some() && cluster_listen.is_none() {
        return Err("--advertise needs --cluster-listen".into());
    }
    let directory = args.data_dir.display();
    if Store::was_removed(&args.data_dir) {
        return Err(format!(
            "this node was removed from the cluster: empty {directory} to use it again"
        )
        .into());
    }
    let first_start = !Store::exists(&args.data_dir);
    // Never implicitly: a node whose volume is gone must not come back empty.
    if first_start && !args.init && join.is_none() {
        return Err(format!(
            "no configuration in {directory}: use --init to create one, or --join"
        )
        .into());
    }
    // Ignored once the node belongs to a cluster, even if no longer readable.
    // Parsed here: an error from clap would print the value, a secret.
    let token: Option<JoinToken> = match join {
        Some(text) if first_start => Some(text.parse()?),
        _ => None,
    };
    if token.is_some() && cluster_listen.is_none() {
        return Err("--join needs --cluster-listen".into());
    }

    // All which can fail on this node alone, before the others learn about it.
    identity::check_names(&args.names)?;
    if let Some(advertise) = &args.advertise {
        cluster::host_of(advertise)?;
    }
    let mut store = Store::open(&args.data_dir, args.key_file.as_deref())?;
    let mut local = identity::local_node(&store, None)?;
    if let Some(name) = &args.node_name {
        cluster::check_name(&store, &local.id, name)?;
        local = identity::local_node(&store, Some(name))?;
    }
    let others: Vec<String> = store
        .nodes()
        .filter(|(id, member)| **id != local.id && !member.address.is_empty())
        .map(|(_, member)| member.address.clone())
        .collect();
    if cluster_listen.is_none() && !others.is_empty() {
        return Err(
            "this node belongs to a cluster: give --cluster-listen, or the others \
             would not hear from it"
                .into(),
        );
    }
    let listener = bind(args.listen).await?;
    let cluster_listener = match cluster_listen {
        Some(address) => Some(bind(address).await?),
        None => None,
    };

    let advertised = match &cluster_listener {
        Some(listener) => Some(match &args.advertise {
            Some(advertise) => advertise.clone(),
            None => {
                let mut peers: Vec<String> = args.peer.iter().cloned().collect();
                peers.extend(token.iter().flat_map(|token| token.addresses.clone()));
                peers.extend(others);
                reachable(listener.local_addr()?, &peers)?
            }
        }),
        None => None,
    };
    let host = advertised.as_deref().map(cluster::host_of).transpose()?;
    let loopback =
        |host: &str| host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if host.is_some_and(loopback) {
        eprintln!(
            "warning: other nodes are told to reach this one at a loopback address: \
             only those of this machine can (see --advertise)"
        );
    }
    if let (Some(token), Some(address)) = (&token, &advertised) {
        let joiner = Joiner {
            node_id: local.id,
            name: local.name,
            address: address.clone(),
        };
        cluster::join(&mut store, token, args.peer.as_deref(), &joiner).await?;
    }
    let identity = Identity::load_or_create(&mut store, &args.names, host)?;
    cluster::register(&mut store, &identity, advertised.as_deref().unwrap_or(""))?;
    let address = listener.local_addr()?;

    let (node, output_failure) = Node::start(store, std::io::stdout());
    eprintln!("node ready: API on https://{address}, data in {directory}");
    if let Some(advertised) = &advertised {
        eprintln!(
            "{} listens for other nodes as {advertised}",
            identity.node_name
        );
    }
    if first_start && token.is_none() {
        eprintln!(
            "to manage it from another machine, take {CA_FILE} and {TOKEN_FILE} \
             from there"
        );
    }
    let config = node.config();
    let invalid = node.status().invalid.len();
    eprintln!(
        "{} targets configured, {invalid} of them invalid (see astrawl status)",
        config.targets.len()
    );

    let (failed, failure) = oneshot::channel();
    // Set once stopping, also when serving fails on its own and drops it.
    let (stopping, stopped) = watch::channel(false);
    let stop = async move {
        tokio::select! {
            () = signal() => {}
            Ok(error) = output_failure => {
                let _ = failed.send(error);
            }
        }
        stopping.send_replace(true);
    };
    let begun = |mut stopped: watch::Receiver<bool>| async move {
        let _ = stopped.wait_for(|stopped| *stopped).await;
    };
    let serving = serve::serve(listener, cluster_listener, &identity, node.clone(), stop);
    // While the servers finish their requests, not after.
    let finishing = async {
        begun(stopped.clone()).await;
        eprintln!("stopping");
        tokio::time::timeout(args.stop_timeout, node.stop())
            .await
            .map_err(|_| {
                "the output did not take everything in time: the rest is lost (see --stop-timeout)"
            })
    };
    let forced = async {
        begun(stopped.clone()).await;
        signal().await;
    };
    tokio::select! {
        (served, finished) = async { tokio::join!(serving, finishing) } => {
            served?;
            finished?;
        }
        () = forced => return Err("stopped at once: what was not written is lost".into()),
    }
    match failure.await {
        Ok(error) => Err(format!("cannot write the output: {error}").into()),
        Err(_) => Ok(()),
    }
}

async fn bind(address: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(address)
        .await
        .map_err(|e| format!("cannot listen on {address}: {e}"))
}

/// The address others can use to reach a node listening on `listening`: the one
/// of the interface which leads to the first of `peers` there is a way to, or to
/// the default route.
fn reachable(listening: SocketAddr, peers: &[String]) -> Result<String, BoxError> {
    let mut address = listening;
    if address.ip().is_unspecified() {
        let any: IpAddr = address.ip();
        let socket = UdpSocket::bind((any, 0))?;
        // Sends nothing: only chooses a route. The fallback is a documentation
        // address, reached like any other distant one.
        let fallback = "192.0.2.1:9".to_owned();
        let mut ways = peers.iter().chain([&fallback]);
        let found = ways.try_for_each(|peer| match socket.connect(peer.as_str()) {
            Ok(()) => Err(socket.local_addr()),
            Err(error) => {
                eprintln!("warning: no way to {peer}: {error}");
                Ok(())
            }
        });
        let local = match found {
            Err(Ok(local)) => local,
            _ => return Err("cannot tell how others reach this node, use --advertise".into()),
        };
        address.set_ip(local.ip());
    }
    Ok(address.to_string())
}

fn listen_address(text: &str) -> Result<SocketAddr, String> {
    text.parse()
        .map_err(|_| "expected address:port, such as 0.0.0.0:7443".to_owned())
}

/// Completes on Ctrl-C or, on Unix, when asked to terminate.
async fn signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                () = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    interrupt.await;
}

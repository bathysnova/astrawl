//! `astrawl start`: a node serving its API until it is told to stop.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

use astrawl::BoxError;
use astrawl::api::{self, CA_FILE, Identity, TOKEN_FILE};
use astrawl::cluster::{self, JoinToken, Joiner};
use astrawl::identity;
use astrawl::node::Node;
use astrawl::store::Store;
use astrawl::{defaults, duration};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
    #[arg(long, conflicts_with = "join")]
    init: bool,

    /// Join the cluster this token was created on, if the data directory has no
    /// configuration. Prefer the variable: other users see command lines
    #[arg(
        long,
        env = "ASTRAWL_JOIN",
        hide_env_values = true,
        requires = "cluster_listen"
    )]
    // Parsed later: an error from here would print the value, a secret.
    join: Option<String>,

    /// Member to join through, as host:port [default: those of the token]
    #[arg(long, requires = "join")]
    peer: Option<String>,

    /// Address and port other nodes connect to; without it, no node can
    #[arg(long, value_parser = listen_address)]
    cluster_listen: Option<SocketAddr>,

    /// How other nodes reach this one, as host:port [default: its address on
    /// the network]
    #[arg(long, requires = "cluster_listen")]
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
    // Never implicitly: a node whose volume is gone must not come back empty.
    if !args.init && args.join.is_none() && !Store::exists(&args.data_dir) {
        return Err(format!(
            "no configuration in {}: use --init to create one, or --join",
            args.data_dir.display()
        )
        .into());
    }
    let first_start = !Store::exists(&args.data_dir);
    // Ignored once the node belongs to a cluster, even if no longer readable.
    let token: Option<JoinToken> = match &args.join {
        Some(text) if first_start => Some(text.parse()?),
        _ => None,
    };
    let mut store = Store::open(&args.data_dir, args.key_file.as_deref())?;
    let local = identity::local_node(&store, args.node_name.as_deref())?;
    let cluster_listener = match args.cluster_listen {
        Some(address) => Some(bind(address).await?),
        None => None,
    };
    let advertised = match &cluster_listener {
        Some(listener) => {
            let peer = args.peer.as_deref();
            let peer = peer.or_else(|| token.as_ref()?.addresses.first().map(String::as_str));
            Some(match args.advertise {
                Some(advertise) => advertise,
                None => reachable(listener.local_addr()?, peer)?,
            })
        }
        None => None,
    };
    if let (Some(token), Some(address)) = (&token, &advertised) {
        let joiner = Joiner {
            node_id: local.id,
            name: local.name,
            address: address.clone(),
        };
        cluster::join(&mut store, token, args.peer.as_deref(), &joiner).await?;
    }
    let host = advertised.as_deref().map(host_of).transpose()?;
    let identity = Identity::load_or_create(&mut store, &args.names, host)?;
    cluster::register(&mut store, &identity, advertised.as_deref().unwrap_or(""))?;
    let listener = bind(args.listen).await?;
    let address = listener.local_addr()?;

    let (node, output_failure) = Node::start(store, std::io::stdout());
    let directory = args.data_dir.display();
    eprintln!("node ready: API on https://{address}, data in {directory}");
    if let Some(advertised) = &advertised {
        eprintln!(
            "{} listens for other nodes as {advertised}",
            identity.node_name
        );
    }
    if first_start && args.join.is_none() {
        eprintln!(
            "to manage it from another machine, take {CA_FILE} and {TOKEN_FILE} \
             from there"
        );
    }
    let config = node.config();
    let invalid = node.status().invalid.len();
    eprintln!(
        "{} targets, {invalid} of them not collected (see astrawl status)",
        config.targets.len()
    );
    let (failed, failure) = oneshot::channel();
    let stop = async move {
        tokio::select! {
            () = signal() => {}
            Ok(error) = output_failure => {
                let _ = failed.send(error);
            }
        }
    };
    let (stopping, stopped) = oneshot::channel();
    let (closing, closed) = oneshot::channel::<()>();
    let stop = async {
        stop.await;
        eprintln!("stopping");
        let _ = stopping.send(());
        let _ = closing.send(());
    };
    // While the API finishes its requests, not after.
    let finishing = async {
        if stopped.await.is_err() {
            return Ok(());
        }
        tokio::select! {
            done = tokio::time::timeout(args.stop_timeout, node.stop()) => done.map_err(|_| {
                "the output did not take everything in time: the rest is lost (see --stop-timeout)"
            }),
            () = signal() => Err("stopped at once: what was not written is lost"),
        }
    };
    let serving = api::serve(listener, &identity, node.clone(), stop);
    let members = async {
        match cluster_listener {
            Some(listener) => {
                let closed = async {
                    let _ = closed.await;
                };
                cluster::serve(listener, &identity, node.clone(), closed).await
            }
            None => Ok(()),
        }
    };
    let (served, joined, finished) = tokio::join!(serving, members, finishing);
    served?;
    joined?;
    finished?;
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
/// of the interface which leads to `peer`, or to the default route.
fn reachable(listening: SocketAddr, peer: Option<&str>) -> Result<String, BoxError> {
    let mut address = listening;
    if address.ip().is_unspecified() {
        let any: IpAddr = address.ip();
        let socket = UdpSocket::bind((any, 0))?;
        // Sends nothing: only chooses a route. The fallback is a documentation
        // address, reached like any other distant one.
        socket
            .connect(peer.unwrap_or("192.0.2.1:9"))
            .and_then(|()| socket.local_addr())
            .map(|local| address.set_ip(local.ip()))
            .map_err(|e| format!("cannot tell how others reach this node, use --advertise: {e}"))?;
    }
    Ok(address.to_string())
}

/// The host of a `host:port`, without the brackets of an IPv6 address.
fn host_of(address: &str) -> Result<&str, String> {
    let host = address.rsplit_once(':').and_then(|(host, port)| {
        port.parse::<u16>().ok()?;
        Some(host.trim_start_matches('[').trim_end_matches(']'))
    });
    host.filter(|host| !host.is_empty())
        .ok_or_else(|| format!("{address}: expected host:port"))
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

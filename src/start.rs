//! `astrawl start`: a node serving its API until it is told to stop.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use astrawl::BoxError;
use astrawl::api::{self, CERTIFICATE_FILE, Identity, TOKEN_FILE};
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

    /// Create the configuration if the data directory has none
    #[arg(long)]
    init: bool,

    /// Address and port the API listens on
    #[arg(long, default_value_t = defaults::API_LISTEN, value_parser = listen_address)]
    listen: SocketAddr,

    /// Another name or IP address of this node, for the API certificate
    /// generated at first start (repeatable)
    #[arg(long = "name")]
    names: Vec<String>,

    /// Longest time to write out what was received, when stopping
    #[arg(long, value_parser = duration::parse, default_value = defaults::STOP_TIMEOUT)]
    stop_timeout: Duration,
}

pub(crate) async fn run(args: Args) -> Result<(), BoxError> {
    // Never implicitly: a node whose volume is gone must not come back empty.
    if !args.init && !Store::exists(&args.data_dir) {
        return Err(format!(
            "no configuration in {}: use --init to create one",
            args.data_dir.display()
        )
        .into());
    }
    let first_start = !Store::exists(&args.data_dir);
    let mut store = Store::open(&args.data_dir, args.key_file.as_deref())?;
    store.initialize()?;
    let identity = Identity::load_or_create(&store, &args.names)?;
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.listen))?;
    let address = listener.local_addr()?;

    let (node, output_failure) = Node::start(store, std::io::stdout());
    let directory = args.data_dir.display();
    eprintln!("node ready: API on https://{address}, data in {directory}");
    if first_start {
        eprintln!(
            "to manage it from another machine, take {CERTIFICATE_FILE} and {TOKEN_FILE} \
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
    let stop = async {
        stop.await;
        eprintln!("stopping");
        let _ = stopping.send(());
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
    let (served, finished) = tokio::join!(serving, finishing);
    served?;
    finished?;
    match failure.await {
        Ok(error) => Err(format!("cannot write the output: {error}").into()),
        Err(_) => Ok(()),
    }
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

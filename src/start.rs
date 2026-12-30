//! `astrawl start`: a collector serving its API until it is told to stop.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use astrawl::BoxError;
use astrawl::api::{self, CERTIFICATE_FILE, Identity, TOKEN_FILE};
use astrawl::node::Node;
use astrawl::store::Store;
use astrawl::{defaults, duration};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the configuration of the collector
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

    /// Another name or IP address of this collector, for its certificate
    /// (repeatable); only read when the certificate is generated
    #[arg(long = "name")]
    names: Vec<String>,

    /// Longest time to write out what was received, when stopping
    #[arg(long, value_parser = duration::parse, default_value = defaults::STOP_TIMEOUT)]
    stop_timeout: Duration,
}

pub(crate) async fn run(args: Args) -> Result<(), BoxError> {
    let directory = args.data_dir.display();
    let first_start = !Store::exists(&args.data_dir);
    // Never implicitly: a collector whose volume is gone must not come back empty.
    if first_start && !args.init {
        return Err(format!("no configuration in {directory}: use --init to create one").into());
    }
    let mut store = Store::open(&args.data_dir, args.key_file.as_deref())?;
    let identity = Identity::load_or_create(&mut store, &args.names)?;
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", args.listen))?;
    let address = listener.local_addr()?;

    let (node, output_failure) = Node::start(store, std::io::stdout());
    eprintln!("collector ready: API on https://{address}, data in {directory}");
    if first_start {
        eprintln!(
            "to manage it from another machine, take {CERTIFICATE_FILE} and {TOKEN_FILE} \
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
    let serving = api::serve(listener, &identity, node.clone(), stop);
    // While the API finishes its requests, not after.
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

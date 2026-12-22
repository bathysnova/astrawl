//! `astrawl start`: a node serving its API until it is told to stop.

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;

use astrawl::api::{self, Identity};
use astrawl::defaults;
use astrawl::node::Node;
use astrawl::store::Store;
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
    #[arg(long, default_value_t = defaults::API_LISTEN)]
    listen: SocketAddr,

    /// Another name or IP address of this node, for the API certificate
    /// generated at first start (repeatable)
    #[arg(long = "name")]
    names: Vec<String>,
}

pub(crate) async fn run(args: Args) -> Result<(), Box<dyn Error + Send + Sync>> {
    // Never implicitly: a node whose volume is gone must not come back empty.
    if !args.init && !Store::exists(&args.data_dir) {
        return Err(format!(
            "no configuration in {}: use --init to create one",
            args.data_dir.display()
        )
        .into());
    }
    let mut store = Store::open(&args.data_dir, args.key_file.as_deref())?;
    store.initialize()?;
    let identity = Identity::load_or_create(&store, &args.names)?;
    let listener = TcpListener::bind(args.listen).await?;
    let address = listener.local_addr()?;

    let (node, output_failure) = Node::start(store, std::io::stdout());
    eprintln!("API on https://{address}");
    let (failed, failure) = oneshot::channel();
    let stop = async move {
        tokio::select! {
            () = signal() => {}
            Ok(error) = output_failure => {
                let _ = failed.send(error);
            }
        }
    };
    api::serve(listener, &identity, node, stop).await?;
    match failure.await {
        Ok(error) => Err(format!("cannot write the output: {error}").into()),
        Err(_) => Ok(()),
    }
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

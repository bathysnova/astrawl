use std::error::Error;
use std::time::Duration;

use astrawl::collect::{Request, collect};
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use clap::{Parser, ValueEnum};

/// Subscribes to a gNMI target and prints what it sends as JSON lines.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Target as host:port
    #[arg(long)]
    address: String,

    /// Path to subscribe to, may be repeated
    #[arg(long = "path", required = true)]
    paths: Vec<String>,

    /// Schema origin of the paths, such as openconfig
    #[arg(long, default_value = "")]
    origin: String,

    /// Encoding asked from the target
    #[arg(long, value_enum, default_value_t = EncodingArg::Proto)]
    encoding: EncodingArg,

    /// Seconds between two samples
    #[arg(long, default_value_t = 10)]
    sample_interval: u64,

    /// Stop after receiving the current state
    #[arg(long)]
    once: bool,

    /// Connect without TLS, which is the only supported way for now
    #[arg(long, required = true)]
    insecure: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum EncodingArg {
    Proto,
    Json,
    JsonIetf,
}

impl From<EncodingArg> for Encoding {
    fn from(arg: EncodingArg) -> Self {
        match arg {
            EncodingArg::Proto => Self::Proto,
            EncodingArg::Json => Self::Json,
            EncodingArg::JsonIetf => Self::JsonIetf,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let args = Args::parse();
    let paths = args
        .paths
        .iter()
        .map(|p| {
            Ok(Path {
                origin: args.origin.clone(),
                elem: path::parse(p)?,
                ..Default::default()
            })
        })
        .collect::<Result<_, path::ParseError>>()?;
    let request = Request {
        address: args.address,
        paths,
        encoding: args.encoding.into(),
        sample_interval: Duration::from_secs(args.sample_interval),
        once: args.once,
    };
    collect(&request, &mut std::io::stdout()).await
}

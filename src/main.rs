use std::error::Error;
use std::path::PathBuf;
use std::time::Duration;

use astrawl::collect::{Request, Timing, collect, keep_collecting};
use astrawl::connect::{ClientIdentity, Credentials, Transport, Verification};
use astrawl::defaults;
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use clap::{Parser, ValueEnum};

/// Environment variable holding the password, which must not show in the
/// process list as an argument would.
const PASSWORD_VARIABLE: &str = "ASTRAWL_PASSWORD";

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

    /// Encoding asked from the target [default: proto]
    #[arg(long, value_enum)]
    encoding: Option<EncodingArg>,

    /// Seconds between two samples
    #[arg(long, default_value_t = defaults::SAMPLE_INTERVAL.as_secs())]
    sample_interval: u64,

    /// Stop after receiving the current state
    #[arg(long)]
    once: bool,

    /// Certificate authority (PEM) to trust instead of the system ones
    #[arg(long)]
    tls_ca: Option<PathBuf>,

    /// Do not verify the target certificate: exposes the session to interception
    #[arg(long, conflicts_with = "tls_ca")]
    tls_skip_verify: bool,

    /// Client certificate (PEM) for mutual TLS
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// Private key (PEM) of the client certificate
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,

    /// Name expected in the target certificate, if not the host of the address
    #[arg(long)]
    tls_server_name: Option<String>,

    /// Account on the target, with its password in ASTRAWL_PASSWORD
    #[arg(long)]
    username: Option<String>,

    /// Connect without TLS, for labs only
    #[arg(long, conflicts_with_all = [
        "tls_ca",
        "tls_skip_verify",
        "tls_cert",
        "tls_key",
        "tls_server_name",
        "username",
    ])]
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
    let transport = if args.insecure {
        Transport::Plaintext
    } else {
        let verification = match args.tls_ca {
            _ if args.tls_skip_verify => Verification::Disabled,
            Some(path) => Verification::Authority(std::fs::read(path)?),
            None => Verification::SystemRoots,
        };
        // clap guarantees that both or none are given.
        let identity = match (args.tls_cert, args.tls_key) {
            (Some(certificate), Some(key)) => Some(ClientIdentity {
                certificate: std::fs::read(certificate)?,
                key: std::fs::read(key)?,
            }),
            _ => None,
        };
        Transport::Tls {
            verification,
            server_name: args.tls_server_name,
            identity,
        }
    };
    let credentials = args
        .username
        .map(|username| {
            std::env::var(PASSWORD_VARIABLE)
                .map(|password| Credentials { username, password })
                .map_err(|e| format!("{PASSWORD_VARIABLE}: {e}"))
        })
        .transpose()?;
    let sample_interval = Duration::from_secs(args.sample_interval);
    let request = Request {
        address: args.address,
        transport,
        credentials,
        paths,
        encoding: args.encoding.map_or(defaults::ENCODING, Encoding::from),
        sample_interval,
        once: args.once,
        timing: Timing::for_sample_interval(sample_interval),
    };
    let mut out = std::io::stdout();
    // A one-shot command reports failures instead of retrying.
    if request.once {
        return collect(&request, &mut out).await;
    }
    keep_collecting(&request, &mut out, |error, delay| {
        eprintln!("{}; retrying in {delay:.1?}", describe(error));
    })
    .await
}

/// An error followed by its causes, as transport errors hide them.
fn describe(error: &(dyn Error + Send + Sync)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}

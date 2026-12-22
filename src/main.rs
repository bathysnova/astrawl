use std::collections::BTreeSet;
use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use astrawl::collect::{OnRetry, Timing, attempt_target, collect_target};
use astrawl::config::{Mode, ResolvedSubscriptionList, ResolvedTarget, Secret, SubscriptionMode};
use astrawl::connect::{ClientIdentity, Credentials, Transport, Verification};
use astrawl::defaults;
use astrawl::duration;
use astrawl::output;
use astrawl::path;
use astrawl::proto::gnmi::{Encoding, Path};
use clap::{Parser, ValueEnum};
use tokio::sync::mpsc;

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

    /// Time between two samples, such as 30s or 1m [default: 10s]
    #[arg(long, value_parser = duration::parse)]
    sample_interval: Option<Duration>,

    /// Mode of the subscription list
    #[arg(long, value_enum, default_value_t = ModeArg::Stream)]
    mode: ModeArg,

    /// When a stream subscription sends data [default: sample]
    #[arg(long, value_enum)]
    subscription_mode: Option<SubscriptionModeArg>,

    /// Skip samples of values which did not change
    #[arg(long)]
    suppress_redundant: bool,

    /// Time after which unchanged values are sent anyway, such as 1m
    #[arg(long, value_parser = duration::parse)]
    heartbeat_interval: Option<Duration>,

    /// Only receive changes, without the initial state
    #[arg(long)]
    updates_only: bool,

    /// Path the other paths are relative to
    #[arg(long)]
    prefix: Option<String>,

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
enum ModeArg {
    Stream,
    Once,
}

#[derive(Clone, Copy, ValueEnum)]
enum SubscriptionModeArg {
    TargetDefined,
    OnChange,
    Sample,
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
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {}", describe(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error + Send + Sync>> {
    // With a prefix, the origin belongs to it.
    let (prefix_origin, path_origin) = match args.prefix {
        Some(_) => (args.origin.as_str(), ""),
        None => ("", args.origin.as_str()),
    };
    let parse = |text: &String, origin: &str| {
        Ok::<_, path::ParseError>(Path {
            origin: origin.to_owned(),
            elem: path::parse(text)?,
            ..Default::default()
        })
    };
    let prefix = args
        .prefix
        .as_ref()
        .map(|p| parse(p, prefix_origin))
        .transpose()?;
    let paths = args
        .paths
        .iter()
        .map(|p| parse(p, path_origin))
        .collect::<Result<_, _>>()?;
    let heartbeat_interval = args.heartbeat_interval;
    let once = matches!(args.mode, ModeArg::Once);
    let subscription_mode = args
        .subscription_mode
        .unwrap_or(SubscriptionModeArg::Sample);
    let sampled = !once && matches!(subscription_mode, SubscriptionModeArg::Sample);
    let on_change = !once && matches!(subscription_mode, SubscriptionModeArg::OnChange);
    // Flags which the mode would silently ignore are mistakes.
    let ignored = [
        (
            "--subscription-mode",
            once && args.subscription_mode.is_some(),
        ),
        (
            "--sample-interval",
            !sampled && args.sample_interval.is_some(),
        ),
        ("--suppress-redundant", !sampled && args.suppress_redundant),
        (
            "--heartbeat-interval",
            !(on_change || sampled && args.suppress_redundant) && heartbeat_interval.is_some(),
        ),
    ];
    if let Some((flag, _)) = ignored.iter().find(|(_, ignored)| *ignored) {
        return Err(format!("{flag} does not apply to this mode").into());
    }
    let mode = match subscription_mode {
        _ if once => Mode::Once,
        SubscriptionModeArg::Sample => Mode::Stream(SubscriptionMode::Sample {
            sample_interval: args.sample_interval.unwrap_or(defaults::SAMPLE_INTERVAL),
            suppress_redundant: args.suppress_redundant,
            heartbeat_interval,
        }),
        SubscriptionModeArg::OnChange => {
            Mode::Stream(SubscriptionMode::OnChange { heartbeat_interval })
        }
        SubscriptionModeArg::TargetDefined => Mode::Stream(SubscriptionMode::TargetDefined),
    };
    let transport = if args.insecure {
        Transport::Plaintext
    } else {
        let verification = match args.tls_ca {
            _ if args.tls_skip_verify => Verification::Disabled,
            Some(path) => Verification::Authority(std::fs::read_to_string(path)?),
            None => Verification::SystemRoots,
        };
        // clap guarantees that both or none are given.
        let identity = match (args.tls_cert, args.tls_key) {
            (Some(certificate), Some(key)) => Some(ClientIdentity {
                certificate: std::fs::read_to_string(certificate)?,
                key: Secret::new(std::fs::read_to_string(key)?),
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
    let target = Arc::new(ResolvedTarget {
        name: args.address.clone(),
        address: args.address,
        transport,
        credentials,
        encoding: args.encoding.map_or(defaults::ENCODING, Encoding::from),
        retry_max: defaults::RETRY_MAX,
        subscription_lists: vec![ResolvedSubscriptionList {
            name: "cli".to_owned(),
            prefix,
            paths,
            mode,
            updates_only: args.updates_only,
            outputs: BTreeSet::new(),
        }],
    });

    let (samples, mut received) = mpsc::channel(64);
    let collection = tokio::spawn(async move {
        // A one-shot command reports failures instead of retrying.
        if once {
            return attempt_target(target, Timing::default(), samples).await;
        }
        let on_retry: OnRetry = Arc::new(|_, subscription_list, error, delay| {
            eprintln!(
                "{subscription_list}: {}; retrying in {delay:.1?}",
                describe(error)
            );
        });
        collect_target(target, Timing::default(), samples, on_retry).await
    });
    let mut out = std::io::stdout();
    // Ends when the collection drops its side of the channel.
    while let Some(sample) = received.recv().await {
        output::write_json(&mut out, &sample)?;
    }
    collection.await?
}

/// An error followed by its causes, as transport errors hide them. Causes which
/// only repeat what is already said are skipped.
fn describe(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let message = error.to_string();
        if !text.contains(&message) {
            text = format!("{text}: {message}");
        }
        cause = error.source();
    }
    text
}

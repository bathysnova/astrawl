//! Flags which `subscribe` and the configuration commands share.

use std::path::{Path, PathBuf};
use std::time::Duration;

use astrawl::config::{Mode, SubscriptionMode};
use astrawl::defaults;
use astrawl::duration;
use astrawl::proto::gnmi::Encoding;
use clap::ValueEnum;
use serde_json::{Value, json};

/// How to protect the connection to a target.
#[derive(clap::Args)]
#[command(next_help_heading = "Connection to the target (verified TLS by default)")]
pub(crate) struct TlsFlags {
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

impl TlsFlags {
    /// Whether any of these flags is used.
    pub(crate) fn given(&self) -> bool {
        self.insecure
            || self.tls_skip_verify
            || self.tls_ca.is_some()
            || self.tls_cert.is_some()
            || self.tls_server_name.is_some()
    }

    /// Changes a transport as the API reads it, keeping what no flag names. Built
    /// by hand, as the library refuses to serialize a client key in clear.
    pub(crate) fn merge(&self, transport: Option<&Value>) -> Result<Value, String> {
        if self.insecure {
            return Ok(json!("plaintext"));
        }
        let mut tls = transport
            .and_then(|t| t.get("tls"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        if self.tls_skip_verify {
            tls["verification"] = json!("disabled");
        }
        if let Some(path) = &self.tls_ca {
            tls["verification"] = json!({ "authority": read(path)? });
        }
        if let Some(name) = &self.tls_server_name {
            tls["server_name"] = json!(name);
        }
        // clap guarantees that both or none are given.
        if let (Some(certificate), Some(key)) = (&self.tls_cert, &self.tls_key) {
            tls["identity"] = json!({ "certificate": read(certificate)?, "key": read(key)? });
        }
        Ok(json!({ "tls": tls }))
    }
}

/// The content of a file, with its name in the error.
pub(crate) fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ModeArg {
    Stream,
    Once,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub(crate) enum SubscriptionModeArg {
    TargetDefined,
    OnChange,
    Sample,
}

impl SubscriptionModeArg {
    fn of(mode: SubscriptionMode) -> Self {
        match mode {
            SubscriptionMode::TargetDefined => Self::TargetDefined,
            SubscriptionMode::OnChange { .. } => Self::OnChange,
            SubscriptionMode::Sample { .. } => Self::Sample,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum EncodingArg {
    Proto,
    Json,
    JsonIetf,
    Bytes,
    Ascii,
}

impl From<EncodingArg> for Encoding {
    fn from(arg: EncodingArg) -> Self {
        match arg {
            EncodingArg::Proto => Self::Proto,
            EncodingArg::Json => Self::Json,
            EncodingArg::JsonIetf => Self::JsonIetf,
            EncodingArg::Bytes => Self::Bytes,
            EncodingArg::Ascii => Self::Ascii,
        }
    }
}

/// When data is sent.
#[derive(clap::Args)]
#[command(next_help_heading = "Mode")]
pub(crate) struct ModeFlags {
    /// Mode of the subscription list [default: stream]
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,

    /// When a stream subscription sends data [default: sample]
    #[arg(long, value_enum)]
    subscription_mode: Option<SubscriptionModeArg>,

    /// Time between two samples, such as 30s or 1m [default: 10s]
    #[arg(long, value_parser = duration::parse)]
    sample_interval: Option<Duration>,

    /// Skip samples of values which did not change
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    suppress_redundant: Option<bool>,

    /// Time after which unchanged values are sent anyway, such as 1m; 0s for never
    #[arg(long, value_parser = duration::parse)]
    heartbeat_interval: Option<Duration>,
}

impl ModeFlags {
    /// Whether any of these flags is used.
    pub(crate) fn given(&self) -> bool {
        self.mode.is_some()
            || self.subscription_mode.is_some()
            || self.sample_interval.is_some()
            || self.suppress_redundant.is_some()
            || self.heartbeat_interval.is_some()
    }

    /// Whether these flags ask for the current state only.
    pub(crate) fn once(&self) -> bool {
        matches!(self.mode, Some(ModeArg::Once))
    }

    /// The mode obtained by applying these flags to `base`, which keeps what
    /// they do not name as long as the kind of mode stays. Flags which would be
    /// silently ignored are mistakes.
    pub(crate) fn mode(&self, base: Option<Mode>) -> Result<Mode, String> {
        let once = match self.mode {
            Some(mode) => matches!(mode, ModeArg::Once),
            None => base == Some(Mode::Once),
        };
        let base = match base {
            Some(Mode::Stream(subscription_mode)) => Some(subscription_mode),
            _ => None,
        };
        let kind = self
            .subscription_mode
            .or_else(|| base.map(SubscriptionModeArg::of))
            .unwrap_or(SubscriptionModeArg::Sample);
        // Settings of another subscription mode do not carry over.
        let (mut interval, mut suppress, mut heartbeat) =
            match base.filter(|b| SubscriptionModeArg::of(*b) == kind) {
                Some(SubscriptionMode::Sample {
                    sample_interval,
                    suppress_redundant,
                    heartbeat_interval,
                }) => (sample_interval, suppress_redundant, heartbeat_interval),
                Some(SubscriptionMode::OnChange { heartbeat_interval }) => {
                    (defaults::SAMPLE_INTERVAL, false, heartbeat_interval)
                }
                _ => (defaults::SAMPLE_INTERVAL, false, None),
            };
        let sampled = !once && kind == SubscriptionModeArg::Sample;
        let on_change = !once && kind == SubscriptionModeArg::OnChange;
        interval = self.sample_interval.unwrap_or(interval);
        suppress = self.suppress_redundant.unwrap_or(suppress);
        let beats = on_change || sampled && suppress;
        let ignored = [
            (
                "--subscription-mode",
                self.subscription_mode.is_some() && once,
            ),
            (
                "--sample-interval",
                self.sample_interval.is_some() && !sampled,
            ),
            (
                "--suppress-redundant",
                self.suppress_redundant.is_some() && !sampled,
            ),
            (
                "--heartbeat-interval",
                self.heartbeat_interval.is_some() && !beats,
            ),
        ];
        if let Some((flag, _)) = ignored.iter().find(|(_, ignored)| *ignored) {
            let mode = match kind {
                _ if once => "ONCE",
                SubscriptionModeArg::Sample => "SAMPLE without --suppress-redundant",
                SubscriptionModeArg::OnChange => "ON_CHANGE",
                SubscriptionModeArg::TargetDefined => "TARGET_DEFINED",
            };
            return Err(format!("{flag} does not apply to {mode}"));
        }
        heartbeat = self.heartbeat_interval.or(heartbeat);
        let heartbeat_interval = heartbeat.filter(|h| beats && !h.is_zero());
        Ok(match kind {
            _ if once => Mode::Once,
            SubscriptionModeArg::Sample => Mode::Stream(SubscriptionMode::Sample {
                sample_interval: interval,
                suppress_redundant: suppress,
                heartbeat_interval,
            }),
            SubscriptionModeArg::OnChange => {
                Mode::Stream(SubscriptionMode::OnChange { heartbeat_interval })
            }
            SubscriptionModeArg::TargetDefined => Mode::Stream(SubscriptionMode::TargetDefined),
        })
    }
}

//! Flags which `subscribe` and the configuration commands share.

use std::path::{Path, PathBuf};
use std::time::Duration;

use astrawl::config::{Mode, Secret, SubscriptionMode};
use astrawl::connect::{ClientIdentity, Transport, Verification};
use astrawl::defaults;
use astrawl::duration;
use astrawl::proto::gnmi::Encoding;
use clap::ValueEnum;
use serde_json::{Value, json};

/// How to protect the connection to a target.
#[derive(clap::Args)]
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

    /// The whole transport these flags describe, reading the files they name.
    pub(crate) fn transport(&self) -> Result<Transport, String> {
        if self.insecure {
            return Ok(Transport::Plaintext);
        }
        let verification = match &self.tls_ca {
            _ if self.tls_skip_verify => Verification::Disabled,
            Some(path) => Verification::Authority(read(path)?),
            None => Verification::SystemRoots,
        };
        let identity = self.identity()?.map(|(certificate, key)| ClientIdentity {
            certificate,
            key: Secret::new(key),
        });
        Ok(Transport::Tls {
            verification,
            server_name: self.tls_server_name.clone(),
            identity,
        })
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
        if let Some((certificate, key)) = self.identity()? {
            tls["identity"] = json!({ "certificate": certificate, "key": key });
        }
        Ok(json!({ "tls": tls }))
    }

    /// The client certificate and key, which clap wants both or none of.
    fn identity(&self) -> Result<Option<(String, String)>, String> {
        match (&self.tls_cert, &self.tls_key) {
            (Some(certificate), Some(key)) => Ok(Some((read(certificate)?, read(key)?))),
            _ => Ok(None),
        }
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

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum SubscriptionModeArg {
    TargetDefined,
    OnChange,
    Sample,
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
    #[arg(long)]
    suppress_redundant: bool,

    /// Time after which unchanged values are sent anyway, such as 1m
    #[arg(long, value_parser = duration::parse)]
    heartbeat_interval: Option<Duration>,
}

impl ModeFlags {
    /// Whether any of these flags is used.
    pub(crate) fn given(&self) -> bool {
        self.mode.is_some()
            || self.subscription_mode.is_some()
            || self.sample_interval.is_some()
            || self.suppress_redundant
            || self.heartbeat_interval.is_some()
    }

    /// Whether these flags ask for the current state only.
    pub(crate) fn once(&self) -> bool {
        matches!(self.mode, Some(ModeArg::Once))
    }

    /// The whole mode these flags describe. Flags which it would silently ignore
    /// are mistakes.
    pub(crate) fn mode(&self) -> Result<Mode, String> {
        let once = self.once();
        let subscription_mode = self
            .subscription_mode
            .unwrap_or(SubscriptionModeArg::Sample);
        let sampled = !once && matches!(subscription_mode, SubscriptionModeArg::Sample);
        let on_change = !once && matches!(subscription_mode, SubscriptionModeArg::OnChange);
        let ignored = [
            (
                "--subscription-mode",
                once && self.subscription_mode.is_some(),
            ),
            (
                "--sample-interval",
                !sampled && self.sample_interval.is_some(),
            ),
            ("--suppress-redundant", !sampled && self.suppress_redundant),
            (
                "--heartbeat-interval",
                !(on_change || sampled && self.suppress_redundant)
                    && self.heartbeat_interval.is_some(),
            ),
        ];
        if let Some((flag, _)) = ignored.iter().find(|(_, ignored)| *ignored) {
            return Err(format!("{flag} does not apply to this mode"));
        }
        let heartbeat_interval = self.heartbeat_interval;
        Ok(match subscription_mode {
            _ if once => Mode::Once,
            SubscriptionModeArg::Sample => Mode::Stream(SubscriptionMode::Sample {
                sample_interval: self.sample_interval.unwrap_or(defaults::SAMPLE_INTERVAL),
                suppress_redundant: self.suppress_redundant,
                heartbeat_interval,
            }),
            SubscriptionModeArg::OnChange => {
                Mode::Stream(SubscriptionMode::OnChange { heartbeat_interval })
            }
            SubscriptionModeArg::TargetDefined => Mode::Stream(SubscriptionMode::TargetDefined),
        })
    }
}

//! What to collect, from whom, and where to send it.
//!
//! These objects are meant to be identical on every node of a cluster: they
//! never refer to files, environment variables or node-local defaults.

mod resolve;
mod serial;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize, Serializer, ser};

use crate::connect::Transport;
use crate::proto::gnmi::Encoding;

pub use resolve::{Problem, ResolveError, ResolvedSubscriptionList, ResolvedTarget};

/// Identifier of an object, unique among objects of the same kind.
pub type Name = String;

/// The whole configuration.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Settings shared by targets.
    pub templates: BTreeMap<Name, Settings>,
    /// The devices to collect from.
    pub targets: BTreeMap<Name, Target>,
    /// The data to collect.
    pub subscription_lists: BTreeMap<Name, SubscriptionList>,
    /// The destinations of the data.
    pub outputs: BTreeMap<Name, Output>,
}

/// What a target holds itself or inherits from templates. A template is a named
/// `Settings`.
///
/// Unset values are inherited. Lists add up, without duplicates.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Port the target listens on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Inherited as a whole: mixing parts of two TLS setups makes no sense.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    /// Account on the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Secret of the account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// Encoding asked from the target.
    #[serde(
        with = "serial::optional_encoding",
        skip_serializing_if = "Option::is_none"
    )]
    pub encoding: Option<Encoding>,
    /// Longest delay before reconnecting.
    #[serde(
        with = "serial::optional_duration",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_max: Option<Duration>,
    /// Subscription lists to collect.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub subscription_lists: BTreeSet<Name>,
    /// Outputs of the subscription lists which do not name their own.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub outputs: BTreeSet<Name>,
}

impl Settings {
    /// Every secret held, to seal or open them.
    pub(crate) fn secrets_mut(&mut self) -> impl Iterator<Item = &mut Secret> {
        let key = match &mut self.transport {
            Some(Transport::Tls {
                identity: Some(identity),
                ..
            }) => Some(&mut identity.key),
            _ => None,
        };
        self.password.iter_mut().chain(key)
    }
}

/// A device to collect from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Target {
    /// Host name or IP address, without a port. It cannot be inherited.
    pub address: String,
    /// Templates to inherit from. Their order does not matter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub templates: Vec<Name>,
    /// Settings of this target, which take precedence over the templates.
    #[serde(flatten)]
    pub settings: Settings,
}

/// Data to collect with one gNMI `Subscribe` call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionList {
    /// Path strings, such as `/interfaces/interface[name=ethernet-1/1]/state`.
    pub paths: Vec<String>,
    /// Schema origin of the prefix and paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Path the other paths are relative to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// How the data is served.
    pub mode: Mode,
    /// Only send changes, without the initial state.
    #[serde(default)]
    pub updates_only: bool,
    /// Replaces the outputs of the target when not empty.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub outputs: BTreeSet<Name>,
}

/// How a subscription list is served, mirroring `SubscriptionList.Mode`. `POLL` is
/// not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Mode {
    /// `ONCE`: the current state, once.
    Once,
    /// `STREAM`: values sent over time.
    Stream(SubscriptionMode),
}

/// When a `STREAM` subscription list sends data, mirroring the protobuf enum of the
/// same name with the settings each value uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SubscriptionMode {
    /// `TARGET_DEFINED`: as the target sees fit for each path.
    TargetDefined,
    /// `ON_CHANGE`: when a value changes.
    OnChange {
        /// Send unchanged values anyway after this long.
        #[serde(default, with = "serial::optional_duration")]
        heartbeat_interval: Option<Duration>,
    },
    /// `SAMPLE`: periodically.
    Sample {
        /// Time between two samples.
        #[serde(with = "serial::duration")]
        sample_interval: Duration,
        /// Skip values which did not change since the previous sample.
        #[serde(default)]
        suppress_redundant: bool,
        /// With `suppress_redundant`, send unchanged values anyway after this
        /// long.
        #[serde(default, with = "serial::optional_duration")]
        heartbeat_interval: Option<Duration>,
    },
}

/// A destination of the collected data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Output {
    /// JSON lines on the standard output.
    Stdout,
}

/// A sensitive value: never printed, and never serialized in clear.
///
/// It is deserialized from a plain string, or from `{"sealed": "..."}` as
/// written by the store.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "SecretForm")]
pub struct Secret(SecretForm);

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum SecretForm {
    Clear(String),
    Sealed { sealed: String },
}

impl From<SecretForm> for Secret {
    fn from(form: SecretForm) -> Self {
        Self(form)
    }
}

impl Secret {
    /// Wraps a sensitive value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(SecretForm::Clear(value.into()))
    }

    /// An encrypted value, as only the store produces.
    pub(crate) fn from_sealed(sealed: String) -> Self {
        Self(SecretForm::Sealed { sealed })
    }

    /// The sensitive value, to be used and not logged. `None` while sealed.
    pub fn expose(&self) -> Option<&str> {
        match &self.0 {
            SecretForm::Clear(value) => Some(value),
            SecretForm::Sealed { .. } => None,
        }
    }

    pub(crate) fn sealed(&self) -> Option<&str> {
        match &self.0 {
            SecretForm::Sealed { sealed } => Some(sealed),
            SecretForm::Clear(_) => None,
        }
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        use ser::SerializeStruct;

        let sealed = self
            .sealed()
            .ok_or_else(|| ser::Error::custom("refusing to serialize a secret in clear"))?;
        let mut form = to.serialize_struct("Secret", 1)?;
        form.serialize_field("sealed", sealed)?;
        form.end()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

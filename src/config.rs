//! What to collect, from whom, and where to send it.
//!
//! These objects are meant to be identical on every node of a cluster: they
//! never refer to files, environment variables or node-local defaults.

mod resolve;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use crate::connect::Transport;
use crate::proto::gnmi::Encoding;

pub use resolve::{ResolveError, ResolvedSubscriptionList, ResolvedTarget};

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
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Port the target listens on.
    pub port: Option<u16>,
    /// Inherited as a whole: mixing parts of two TLS setups makes no sense.
    pub transport: Option<Transport>,
    /// Account on the target.
    pub username: Option<String>,
    /// Secret of the account.
    pub password: Option<Secret>,
    /// Encoding asked from the target.
    pub encoding: Option<Encoding>,
    /// Longest delay before reconnecting.
    pub retry_max: Option<Duration>,
    /// Subscription lists to collect.
    pub subscription_lists: BTreeSet<Name>,
    /// Outputs of the subscription lists which do not name their own.
    pub outputs: BTreeSet<Name>,
}

/// A device to collect from.
#[derive(Debug, Clone, Default)]
pub struct Target {
    /// Host name or IP address, without a port. It cannot be inherited.
    pub address: String,
    /// Templates to inherit from. Their order does not matter.
    pub templates: Vec<Name>,
    /// Settings of this target, which take precedence over the templates.
    pub settings: Settings,
}

/// Data to collect with one gNMI `Subscribe` call.
#[derive(Debug, Clone)]
pub struct SubscriptionList {
    /// Path strings, such as `/interfaces/interface[name=ethernet-1/1]/state`.
    pub paths: Vec<String>,
    /// Schema origin of the prefix and paths.
    pub origin: Option<String>,
    /// Path the other paths are relative to.
    pub prefix: Option<String>,
    /// How the data is served.
    pub mode: Mode,
    /// Only send changes, without the initial state.
    pub updates_only: bool,
    /// Replaces the outputs of the target when not empty.
    pub outputs: BTreeSet<Name>,
}

/// How a subscription list is served, mirroring `SubscriptionList.Mode`. `POLL` is
/// not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `ONCE`: the current state, once.
    Once,
    /// `STREAM`: values sent over time.
    Stream(SubscriptionMode),
}

/// When a `STREAM` subscription list sends data, mirroring the protobuf enum of the
/// same name with the settings each value uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionMode {
    /// `TARGET_DEFINED`: as the target sees fit for each path.
    TargetDefined,
    /// `ON_CHANGE`: when a value changes.
    OnChange {
        /// Send unchanged values anyway after this long.
        heartbeat_interval: Option<Duration>,
    },
    /// `SAMPLE`: periodically.
    Sample {
        /// Time between two samples.
        sample_interval: Duration,
        /// Skip values which did not change since the previous sample.
        suppress_redundant: bool,
        /// With `suppress_redundant`, send unchanged values anyway after this
        /// long.
        heartbeat_interval: Option<Duration>,
    },
}

/// A destination of the collected data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// JSON lines on the standard output.
    Stdout,
}

/// A value never printed by the `Debug` implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a sensitive value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The sensitive value, to be used and not logged.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

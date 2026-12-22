//! Applies the inheritance rules to obtain what a target actually does.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use super::{Config, Mode, Name, Secret, Settings, SubscriptionList, SubscriptionMode, Target};
use crate::connect::{Credentials, Transport};
use crate::defaults;
use crate::path;
use crate::proto::gnmi::{Encoding, Path};

/// A target with everything it inherits, ready to be collected.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTarget {
    /// Name in the configuration.
    pub name: Name,
    /// `host:port`.
    pub address: String,
    /// Verified TLS unless configured otherwise.
    pub transport: Transport,
    /// Sent to the target when set.
    pub credentials: Option<Credentials>,
    /// `PROTO` unless configured otherwise.
    pub encoding: Encoding,
    /// Longest delay before reconnecting.
    pub retry_max: Duration,
    /// Never empty, sorted by name.
    pub subscription_lists: Vec<ResolvedSubscriptionList>,
}

/// A subscription list of a given target.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedSubscriptionList {
    /// Name in the configuration.
    pub name: Name,
    /// Set when the subscription list has a prefix, and then carries the origin.
    pub prefix: Option<Path>,
    /// Paths to subscribe to.
    pub paths: Vec<Path>,
    /// How the data is served.
    pub mode: Mode,
    /// Only send changes, without the initial state.
    pub updates_only: bool,
    /// Never empty.
    pub outputs: BTreeSet<Name>,
}

/// Why a target cannot be collected as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// There is no target of this name.
    UnknownTarget(Name),
    /// A reference to an object which does not exist.
    Missing {
        /// Kind of object, such as `template`.
        kind: &'static str,
        /// The missing name.
        name: Name,
    },
    /// Two templates disagree, and the target does not settle it.
    Conflict {
        /// The setting they define differently.
        setting: &'static str,
        /// The two templates.
        templates: [Name; 2],
    },
    /// The address is not a host name or an IP address alone.
    InvalidAddress(String),
    /// A username without a password, or the reverse.
    IncompleteCredentials,
    /// Credentials would be readable on the network.
    CredentialsInPlaintext,
    /// The target collects nothing.
    NoSubscriptionList,
    /// A subscription list whose data has nowhere to go.
    NoOutput(Name),
    /// A subscription list which cannot be sent to a target.
    InvalidSubscriptionList {
        /// The faulty subscription list.
        name: Name,
        /// What is wrong with it.
        reason: String,
    },
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTarget(name) => write!(f, "unknown target {name}"),
            Self::Missing { kind, name } => write!(f, "unknown {kind} {name}"),
            Self::Conflict {
                setting,
                templates: [first, second],
            } => write!(
                f,
                "templates {first} and {second} set different values of {setting}"
            ),
            Self::InvalidAddress(address) => {
                write!(
                    f,
                    "{address} is not a host: the port goes in its own setting"
                )
            }
            Self::IncompleteCredentials => f.write_str("username and password go together"),
            Self::CredentialsInPlaintext => {
                f.write_str("credentials are not sent over a plaintext connection")
            }
            Self::NoSubscriptionList => f.write_str("no subscription list"),
            Self::NoOutput(name) => write!(f, "no output for subscription list {name}"),
            Self::InvalidSubscriptionList { name, reason } => {
                write!(f, "subscription list {name}: {reason}")
            }
        }
    }
}

impl Error for ResolveError {}

/// A target and the templates it names.
struct Layers<'a> {
    own: &'a Settings,
    templates: Vec<(&'a Name, &'a Settings)>,
}

impl<'a> Layers<'a> {
    fn new(config: &'a Config, target: &'a Target) -> Result<Self, ResolveError> {
        let templates = target
            .templates
            .iter()
            .map(|name| {
                let settings = find(&config.templates, "template", name)?;
                Ok((name, settings))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            own: &target.settings,
            templates,
        })
    }

    /// The value of a setting: the target's own, else the one its templates
    /// agree on.
    fn value<T: PartialEq + Clone>(
        &self,
        setting: &'static str,
        get: impl Fn(&Settings) -> &Option<T>,
    ) -> Result<Option<T>, ResolveError> {
        if let Some(own) = get(self.own) {
            return Ok(Some(own.clone()));
        }
        let mut found: Option<(&Name, &T)> = None;
        for &(name, settings) in &self.templates {
            let Some(value) = get(settings) else {
                continue;
            };
            match found {
                Some((first, other)) if other != value => {
                    return Err(ResolveError::Conflict {
                        setting,
                        templates: [first.clone(), name.clone()],
                    });
                }
                _ => found = Some((name, value)),
            }
        }
        Ok(found.map(|(_, value)| value.clone()))
    }

    /// All the names listed by the target and its templates.
    fn union(&self, get: impl Fn(&Settings) -> &BTreeSet<Name>) -> BTreeSet<Name> {
        let templates = self.templates.iter().map(|&(_, settings)| settings);
        std::iter::once(self.own)
            .chain(templates)
            .flat_map(|settings| get(settings).iter().cloned())
            .collect()
    }
}

impl Config {
    /// Computes what a target does, or why it cannot be collected.
    pub fn resolve(&self, target_name: &str) -> Result<ResolvedTarget, ResolveError> {
        let target = self
            .targets
            .get(target_name)
            .ok_or_else(|| ResolveError::UnknownTarget(target_name.to_owned()))?;
        let layers = Layers::new(self, target)?;

        let port = layers.value("port", |s| &s.port)?;
        let transport = layers
            .value("transport", |s| &s.transport)?
            .unwrap_or(defaults::TRANSPORT);
        let username = layers.value("username", |s| &s.username)?;
        let password = layers.value::<Secret>("password", |s| &s.password)?;
        let credentials = match (username, password) {
            (Some(username), Some(password)) => Some(Credentials {
                username,
                // A sealed secret never leaves the store.
                password: password
                    .expose()
                    .ok_or(ResolveError::IncompleteCredentials)?
                    .to_owned(),
            }),
            (None, None) => None,
            _ => return Err(ResolveError::IncompleteCredentials),
        };
        if credentials.is_some() && matches!(transport, Transport::Plaintext) {
            return Err(ResolveError::CredentialsInPlaintext);
        }

        let outputs = layers.union(|s| &s.outputs);
        let subscription_lists = layers
            .union(|s| &s.subscription_lists)
            .into_iter()
            .map(|name| self.resolve_subscription_list(name, &outputs))
            .collect::<Result<Vec<_>, _>>()?;
        if subscription_lists.is_empty() {
            return Err(ResolveError::NoSubscriptionList);
        }

        Ok(ResolvedTarget {
            name: target_name.to_owned(),
            address: join(&target.address, port.unwrap_or(defaults::PORT))?,
            transport,
            credentials,
            encoding: layers
                .value("encoding", |s| &s.encoding)?
                .unwrap_or(defaults::ENCODING),
            retry_max: layers
                .value("retry_max", |s| &s.retry_max)?
                .unwrap_or(defaults::RETRY_MAX),
            subscription_lists,
        })
    }

    fn resolve_subscription_list(
        &self,
        name: Name,
        target_outputs: &BTreeSet<Name>,
    ) -> Result<ResolvedSubscriptionList, ResolveError> {
        let subscription_list = find(&self.subscription_lists, "subscription list", &name)?;
        let invalid = |reason: String| ResolveError::InvalidSubscriptionList {
            name: name.clone(),
            reason,
        };

        if subscription_list.paths.is_empty() {
            return Err(invalid("no path".to_owned()));
        }
        if matches!(
            subscription_list.mode,
            Mode::Stream(SubscriptionMode::Sample { sample_interval, .. }) if sample_interval.is_zero()
        ) {
            return Err(invalid("the sample interval is zero".to_owned()));
        }

        let (prefix, paths) = parse_paths(subscription_list).map_err(invalid)?;

        let outputs = if subscription_list.outputs.is_empty() {
            target_outputs.clone()
        } else {
            subscription_list.outputs.clone()
        };
        if outputs.is_empty() {
            return Err(ResolveError::NoOutput(name));
        }
        for output in &outputs {
            find(&self.outputs, "output", output)?;
        }

        Ok(ResolvedSubscriptionList {
            name,
            prefix,
            paths,
            mode: subscription_list.mode,
            updates_only: subscription_list.updates_only,
            outputs,
        })
    }
}

/// Something which does not work in a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The faulty object, such as `target leaf1`.
    pub object: String,
    /// What is wrong with it.
    pub error: ResolveError,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.object, self.error)
    }
}

impl Config {
    /// Everything wrong: references to objects which do not exist, invalid
    /// subscription lists, and targets which cannot be collected.
    ///
    /// Objects nothing uses are checked too.
    pub fn problems(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut report = |object: String, result: Result<(), ResolveError>| {
            if let Err(error) = result {
                problems.push(Problem { object, error });
            }
        };
        let references = |settings: &Settings| {
            for name in &settings.subscription_lists {
                find(&self.subscription_lists, "subscription list", name)?;
            }
            for name in &settings.outputs {
                find(&self.outputs, "output", name)?;
            }
            Ok(())
        };
        for (name, template) in &self.templates {
            report(format!("template {name}"), references(template));
        }
        for (name, list) in &self.subscription_lists {
            let object = format!("subscription list {name}");
            let outputs = list
                .outputs
                .iter()
                .try_for_each(|output| find(&self.outputs, "output", output).map(|_| ()));
            report(object.clone(), outputs);
            let paths = parse_paths(list).map(|_| ()).map_err(|reason| {
                ResolveError::InvalidSubscriptionList {
                    name: name.clone(),
                    reason,
                }
            });
            report(object, paths);
        }
        for name in self.targets.keys() {
            report(format!("target {name}"), self.resolve(name).map(|_| ()));
        }
        problems
    }
}

/// The prefix and paths to send, or what is wrong with them.
fn parse_paths(list: &SubscriptionList) -> Result<(Option<Path>, Vec<Path>), String> {
    // The origin goes on the prefix when there is one, else on each path.
    let origin = list.origin.clone().unwrap_or_default();
    let (prefix_origin, path_origin) = match list.prefix {
        Some(_) => (origin, String::new()),
        None => (String::new(), origin),
    };
    let parse = |text: &String, origin: &String| {
        let elem = path::parse(text).map_err(|e| format!("{text}: {e}"))?;
        Ok::<_, String>(Path {
            origin: origin.clone(),
            elem,
            ..Default::default()
        })
    };
    let prefix = list
        .prefix
        .as_ref()
        .map(|text| parse(text, &prefix_origin))
        .transpose()?;
    let paths = list
        .paths
        .iter()
        .map(|text| parse(text, &path_origin))
        .collect::<Result<_, _>>()?;
    Ok((prefix, paths))
}

fn find<'a, T>(
    objects: &'a std::collections::BTreeMap<Name, T>,
    kind: &'static str,
    name: &str,
) -> Result<&'a T, ResolveError> {
    objects.get(name).ok_or_else(|| ResolveError::Missing {
        kind,
        name: name.to_owned(),
    })
}

/// Builds `host:port`, adding the brackets IPv6 addresses need.
fn join(host: &str, port: u16) -> Result<String, ResolveError> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => Ok(format!("[{ip}]:{port}")),
        // A colon outside an IPv6 address is most likely a port.
        _ if !host.is_empty() && !host.contains([':', '/', '[', ']']) => {
            Ok(format!("{host}:{port}"))
        }
        _ => Err(ResolveError::InvalidAddress(host.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_joined_with_the_port() {
        for (host, expected) in [
            ("leaf1", "leaf1:9339"),
            ("10.0.0.1", "10.0.0.1:9339"),
            ("2001:db8::1", "[2001:db8::1]:9339"),
            ("[2001:db8::1]", "[2001:db8::1]:9339"),
        ] {
            assert_eq!(join(host, 9339).unwrap(), expected);
        }
    }

    #[test]
    fn a_port_in_the_address_is_rejected() {
        for host in ["leaf1:9339", "10.0.0.1:9339", "[2001:db8::1]:9339", ""] {
            assert!(join(host, 9339).is_err(), "{host} was accepted");
        }
    }
}

//! Applies the inheritance rules to obtain what a target actually does.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use super::{Config, Mode, Name, Settings, SubscriptionList, SubscriptionMode, Target};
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
    /// Settings on which templates disagree, the first one having won.
    pub conflicts: Vec<ResolveError>,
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
    /// Two templates disagree, and the target does not settle it. Refused when
    /// configured, but not a reason to stop collecting.
    Conflict {
        /// The setting they define differently.
        setting: &'static str,
        /// The two templates.
        templates: [Name; 2],
    },
    /// The address is not a host name or an IP address alone.
    InvalidAddress(String),
    /// A setting holds a value which cannot work.
    InvalidSetting {
        /// The faulty setting.
        setting: &'static str,
        /// What is wrong with it.
        reason: String,
    },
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
            Self::InvalidAddress(address) => write!(
                f,
                "{address:?} is not a host name or an IP address (no zone): \
                 the port goes in its own setting"
            ),
            Self::InvalidSetting { setting, reason } => write!(f, "{setting}: {reason}"),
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
    /// Unknown templates are reported and left out.
    fn new(config: &'a Config, target: &'a Target, errors: &mut Vec<ResolveError>) -> Self {
        let templates = target
            .templates
            .iter()
            .filter_map(|name| {
                let settings = keep(errors, find(&config.templates, "template", name))?;
                Some((name, settings))
            })
            .collect();
        Self {
            own: &target.settings,
            templates,
        }
    }

    /// The value of a setting: the target's own, else the one of its first
    /// template which has it. Templates disagreeing with it are reported.
    fn value<T: PartialEq + Clone>(
        &self,
        setting: &'static str,
        get: impl Fn(&Settings) -> &Option<T>,
        conflicts: &mut Vec<ResolveError>,
    ) -> Option<T> {
        if let Some(own) = get(self.own) {
            return Some(own.clone());
        }
        let mut set = self
            .templates
            .iter()
            .filter_map(|&(name, settings)| Some((name, get(settings).as_ref()?)));
        let (first, value) = set.next()?;
        if let Some((second, _)) = set.find(|&(_, other)| other != value) {
            conflicts.push(ResolveError::Conflict {
                setting,
                templates: [first.clone(), second.clone()],
            });
        }
        Some(value.clone())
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
    ///
    /// Templates which disagree do not prevent it: see
    /// [`ResolvedTarget::conflicts`].
    pub fn resolve(&self, target_name: &str) -> Result<ResolvedTarget, ResolveError> {
        self.evaluate(target_name).map_err(|errors| {
            let unknown = || ResolveError::UnknownTarget(target_name.to_owned());
            errors.into_iter().next().unwrap_or_else(unknown)
        })
    }

    /// Same as [`Config::resolve`], with everything wrong with the target rather
    /// than the first problem, so that repairing one does not seem to add another.
    fn evaluate(&self, target_name: &str) -> Result<ResolvedTarget, Vec<ResolveError>> {
        let Some(target) = self.targets.get(target_name) else {
            return Err(vec![ResolveError::UnknownTarget(target_name.to_owned())]);
        };
        let mut errors = Vec::new();
        let mut conflicts = Vec::new();
        let layers = Layers::new(self, target, &mut errors);

        let port = layers.value("port", |s| &s.port, &mut conflicts);
        let transport = layers
            .value("transport", |s| &s.transport, &mut conflicts)
            .unwrap_or(defaults::TRANSPORT);
        keep(&mut errors, check_transport(&transport));
        let account = layers.value("credentials", |s| &s.credentials, &mut conflicts);
        let credentials = account.and_then(|account| {
            let Some(password) = account.password.expose() else {
                errors.push(ResolveError::InvalidSetting {
                    setting: "password",
                    reason: "it is sealed, give its value".to_owned(),
                });
                return None;
            };
            Some(Credentials {
                username: account.username.clone(),
                password: password.to_owned(),
            })
        });
        if credentials.is_some() && matches!(transport, Transport::Plaintext) {
            errors.push(ResolveError::CredentialsInPlaintext);
        }

        let outputs = layers.union(|s| &s.outputs);
        let names = layers.union(|s| &s.subscription_lists);
        if names.is_empty() {
            errors.push(ResolveError::NoSubscriptionList);
        }
        let subscription_lists: Vec<_> = names
            .into_iter()
            .filter_map(|name| keep(&mut errors, self.resolve_subscription_list(name, &outputs)))
            .collect();

        if port == Some(0) {
            errors.push(invalid_port());
        }
        let address = keep(
            &mut errors,
            join(&target.address, port.unwrap_or(defaults::PORT)),
        );
        let encoding = layers
            .value("encoding", |s| &s.encoding, &mut conflicts)
            .unwrap_or(defaults::ENCODING);
        let retry_max = layers
            .value("retry_max", |s| &s.retry_max, &mut conflicts)
            .unwrap_or(defaults::RETRY_MAX);
        keep(&mut errors, check_retry_max(retry_max));

        match address {
            Some(address) if errors.is_empty() => Ok(ResolvedTarget {
                name: target_name.to_owned(),
                address,
                transport,
                credentials,
                encoding,
                retry_max,
                subscription_lists,
                conflicts,
            }),
            _ => {
                errors.append(&mut conflicts);
                Err(errors)
            }
        }
    }

    fn resolve_subscription_list(
        &self,
        name: Name,
        target_outputs: &BTreeSet<Name>,
    ) -> Result<ResolvedSubscriptionList, ResolveError> {
        let subscription_list = find(&self.subscription_lists, "subscription list", &name)?;
        let (prefix, paths) = check_list(&name, subscription_list)?;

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

/// Records the error of `result`, if any.
fn keep<T>(errors: &mut Vec<ResolveError>, result: Result<T, ResolveError>) -> Option<T> {
    result.map_err(|error| errors.push(error)).ok()
}

/// What a subscription list sends, checked on its own: used or not.
fn check_list(
    name: &str,
    list: &SubscriptionList,
) -> Result<(Option<Path>, Vec<Path>), ResolveError> {
    let invalid = |reason: String| ResolveError::InvalidSubscriptionList {
        name: name.to_owned(),
        reason,
    };
    if list.paths.is_empty() {
        return Err(invalid("no path".to_owned()));
    }
    let ineffective = match list.mode {
        Mode::Once if list.updates_only => Some("ONCE with updates_only returns no data"),
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval, ..
        }) if sample_interval.is_zero() => Some("the sample interval is zero"),
        Mode::Stream(SubscriptionMode::Sample {
            suppress_redundant: false,
            heartbeat_interval: Some(_),
            ..
        }) => Some("a sampled heartbeat_interval needs suppress_redundant"),
        _ => None,
    };
    if let Some(reason) = ineffective {
        return Err(invalid(reason.to_owned()));
    }
    parse_paths(list).map_err(invalid)
}

fn check_transport(transport: &Transport) -> Result<(), ResolveError> {
    transport
        .check()
        .map_err(|reason| ResolveError::InvalidSetting {
            setting: "transport",
            reason,
        })
}

fn check_retry_max(retry_max: Duration) -> Result<(), ResolveError> {
    if retry_max < defaults::RETRY_MAX_FLOOR {
        return Err(ResolveError::InvalidSetting {
            setting: "retry_max",
            reason: format!("at least {:?}", defaults::RETRY_MAX_FLOOR),
        });
    }
    Ok(())
}

fn invalid_port() -> ResolveError {
    ResolveError::InvalidSetting {
        setting: "port",
        reason: "0 is not a port".to_owned(),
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
    /// settings and subscription lists, and targets which cannot be collected.
    ///
    /// Objects nothing uses are checked too.
    pub fn problems(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut report = |object: String, errors: Vec<ResolveError>| {
            problems.extend(errors.into_iter().map(|error| Problem {
                object: object.clone(),
                error,
            }));
        };
        for (name, template) in &self.templates {
            report(format!("template {name}"), self.settings_errors(template));
        }
        for (name, list) in &self.subscription_lists {
            let mut errors = Vec::new();
            keep(&mut errors, check_list(name, list));
            for output in &list.outputs {
                keep(&mut errors, find(&self.outputs, "output", output));
            }
            report(format!("subscription list {name}"), errors);
        }
        for name in self.targets.keys() {
            let errors = match self.evaluate(name) {
                Ok(resolved) => resolved.conflicts,
                Err(errors) => errors,
            };
            report(format!("target {name}"), errors);
        }
        problems
    }

    /// What is wrong with settings, whoever ends up using them.
    fn settings_errors(&self, settings: &Settings) -> Vec<ResolveError> {
        let mut errors = Vec::new();
        for name in &settings.subscription_lists {
            keep(
                &mut errors,
                find(&self.subscription_lists, "subscription list", name),
            );
        }
        for name in &settings.outputs {
            keep(&mut errors, find(&self.outputs, "output", name));
        }
        if settings.port == Some(0) {
            errors.push(invalid_port());
        }
        if let Some(transport) = &settings.transport {
            keep(&mut errors, check_transport(transport));
        }
        if let Some(retry_max) = settings.retry_max {
            keep(&mut errors, check_retry_max(retry_max));
        }
        errors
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
    // It ends up in a URL, where characters such as `?` or `@` change the host.
    let is_name = |host: &str| {
        !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => Ok(format!("[{ip}]:{port}")),
        _ if is_name(host) => Ok(format!("{host}:{port}")),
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

    #[test]
    fn hosts_which_would_change_the_url_are_rejected() {
        for host in ["leaf1?x", "leaf1#x", "user@evil", "leaf 1", "fe80::1%eth0"] {
            assert!(join(host, 9339).is_err(), "{host} was accepted");
        }
    }
}

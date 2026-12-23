//! Applies the inheritance rules to obtain what a target actually does.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use super::{Account, Config, Mode, Name, Settings, SubscriptionList, SubscriptionMode, Target};
use crate::connect::Transport;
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
    pub credentials: Option<Account>,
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
                "templates {first} and {second} set different values of {setting}: \
                 set it on the target to settle it"
            ),
            Self::InvalidAddress(address) => match address.rsplit_once(':') {
                Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => write!(
                    f,
                    "{address} holds a port: give {host} as the address and {port} as the port"
                ),
                _ => write!(f, "{address:?} is not a host name or an IP address"),
            },
            Self::InvalidSetting { setting, reason } => write!(f, "{setting} {reason}"),
            Self::CredentialsInPlaintext => f.write_str(
                "it has credentials, of its own or from a template, \
                 which are not sent without TLS",
            ),
            Self::NoSubscriptionList => {
                f.write_str("collects nothing: give it or its template a subscription list")
            }
            Self::NoOutput(name) => write!(
                f,
                "no output for subscription list {name}: give the target or its template one"
            ),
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
        self.resolver().resolve(target_name)
    }

    /// How many targets of `after` do not behave as they do in `self`.
    pub(crate) fn targets_changed(&self, after: &Config) -> usize {
        let (mut old, mut new) = (self.resolver(), after.resolver());
        let names = after.targets.keys();
        names
            .filter(|name| old.resolve(name) != new.resolve(name))
            .count()
    }

    /// To resolve many targets, doing the work they share once.
    pub(crate) fn resolver(&self) -> Resolver<'_> {
        Resolver {
            config: self,
            lists: BTreeMap::new(),
            transports: Vec::new(),
        }
    }
}

/// The prefix and paths of a subscription list, or what is wrong with them.
type Parsed = Result<(Option<Path>, Vec<Path>), Vec<ResolveError>>;

/// Resolves targets of one configuration, parsing each subscription list and
/// checking each transport only once.
pub(crate) struct Resolver<'a> {
    config: &'a Config,
    lists: BTreeMap<Name, Parsed>,
    transports: Vec<(Transport, Vec<ResolveError>)>,
}

impl Resolver<'_> {
    /// Same as [`Config::resolve`].
    pub(crate) fn resolve(&mut self, target_name: &str) -> Result<ResolvedTarget, ResolveError> {
        self.evaluate(target_name).map_err(|errors| {
            let unknown = || ResolveError::UnknownTarget(target_name.to_owned());
            errors.into_iter().next().unwrap_or_else(unknown)
        })
    }

    /// Same as [`Resolver::resolve`], with everything wrong with the target rather
    /// than the first problem, so that repairing one does not seem to add another.
    fn evaluate(&mut self, target_name: &str) -> Result<ResolvedTarget, Vec<ResolveError>> {
        let config = self.config;
        let Some(target) = config.targets.get(target_name) else {
            return Err(vec![ResolveError::UnknownTarget(target_name.to_owned())]);
        };
        let mut errors = Vec::new();
        let mut conflicts = Vec::new();
        let layers = Layers::new(config, target, &mut errors);

        let port = layers.value("port", |s| &s.port, &mut conflicts);
        let transport = layers
            .value("transport", |s| &s.transport, &mut conflicts)
            .unwrap_or(defaults::TRANSPORT);
        errors.extend(self.transport_errors(&transport));
        let credentials = layers.value("credentials", |s| &s.credentials, &mut conflicts);
        if credentials
            .as_ref()
            .is_some_and(|account| account.password.expose().is_none())
        {
            errors.push(ResolveError::InvalidSetting {
                setting: "password",
                reason: "is sealed, give its value".to_owned(),
            });
        }
        if credentials.is_some() && matches!(transport, Transport::Plaintext) {
            errors.push(ResolveError::CredentialsInPlaintext);
        }

        let outputs = layers.union(|s| &s.outputs);
        let names = layers.union(|s| &s.subscription_lists);
        if names.is_empty() {
            errors.push(ResolveError::NoSubscriptionList);
        }
        let mut subscription_lists = Vec::new();
        for name in names {
            match self.subscription_list(name, &outputs) {
                Ok(list) => subscription_lists.push(list),
                Err(wrong) => errors.extend(wrong),
            }
        }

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

    fn subscription_list(
        &mut self,
        name: Name,
        target_outputs: &BTreeSet<Name>,
    ) -> Result<ResolvedSubscriptionList, Vec<ResolveError>> {
        let config = self.config;
        let list = find(&config.subscription_lists, "subscription list", &name)
            .map_err(|error| vec![error])?;
        let outputs = if list.outputs.is_empty() {
            target_outputs.clone()
        } else {
            list.outputs.clone()
        };
        let mut errors = Vec::new();
        if outputs.is_empty() {
            errors.push(ResolveError::NoOutput(name.clone()));
        }
        for output in &outputs {
            keep(&mut errors, find(&config.outputs, "output", output));
        }
        match self.parsed(&name, list) {
            Ok((prefix, paths)) if errors.is_empty() => Ok(ResolvedSubscriptionList {
                prefix: prefix.clone(),
                paths: paths.clone(),
                mode: list.mode,
                updates_only: list.updates_only,
                outputs,
                name,
            }),
            Ok(_) => Err(errors),
            Err(wrong) => {
                errors.extend(wrong.iter().cloned());
                Err(errors)
            }
        }
    }

    fn parsed(&mut self, name: &str, list: &SubscriptionList) -> &Parsed {
        self.lists
            .entry(name.to_owned())
            .or_insert_with(|| check_list(name, list))
    }

    fn transport_errors(&mut self, transport: &Transport) -> Vec<ResolveError> {
        if let Some((_, errors)) = self.transports.iter().find(|(known, _)| known == transport) {
            return errors.clone();
        }
        let errors = check_transport(transport);
        self.transports.push((transport.clone(), errors.clone()));
        errors
    }
}

/// Records the error of `result`, if any.
fn keep<T>(errors: &mut Vec<ResolveError>, result: Result<T, ResolveError>) -> Option<T> {
    result.map_err(|error| errors.push(error)).ok()
}

/// What a subscription list sends, checked on its own: used or not.
fn check_list(name: &str, list: &SubscriptionList) -> Parsed {
    let invalid = |reason: String| ResolveError::InvalidSubscriptionList {
        name: name.to_owned(),
        reason,
    };
    let mut reasons = Vec::new();
    if list.paths.is_empty() {
        reasons.push("no path".to_owned());
    }
    match list.mode {
        Mode::Once if list.updates_only => {
            reasons.push("ONCE with updates_only returns no data".to_owned());
        }
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval, ..
        }) if sample_interval.is_zero() => reasons.push("the sample interval is zero".to_owned()),
        Mode::Stream(SubscriptionMode::Sample {
            suppress_redundant: false,
            heartbeat_interval: Some(_),
            ..
        }) => reasons.push("a sampled heartbeat_interval needs suppress_redundant".to_owned()),
        _ => {}
    }
    match parse_paths(list) {
        Ok(parsed) if reasons.is_empty() => Ok(parsed),
        parsed => {
            reasons.extend(parsed.err().into_iter().flatten());
            Err(reasons.into_iter().map(invalid).collect())
        }
    }
}

fn check_transport(transport: &Transport) -> Vec<ResolveError> {
    let reasons = transport.check().err().unwrap_or_default();
    reasons
        .into_iter()
        .map(|reason| ResolveError::InvalidSetting {
            setting: "transport",
            reason,
        })
        .collect()
}

fn check_retry_max(retry_max: Duration) -> Result<(), ResolveError> {
    if retry_max < defaults::RETRY_MAX_FLOOR {
        return Err(ResolveError::InvalidSetting {
            setting: "retry_max",
            reason: format!("must be at least {:?}", defaults::RETRY_MAX_FLOOR),
        });
    }
    Ok(())
}

fn invalid_port() -> ResolveError {
    ResolveError::InvalidSetting {
        setting: "port",
        reason: "must be between 1 and 65535".to_owned(),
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
        match &self.error {
            // The error already names the object.
            ResolveError::InvalidSubscriptionList { .. } => self.error.fmt(f),
            error => write!(f, "{}: {error}", self.object),
        }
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
        let mut resolver = self.resolver();
        for (name, template) in &self.templates {
            report(format!("template {name}"), self.settings_errors(template));
        }
        for (name, list) in &self.subscription_lists {
            let mut errors = resolver
                .parsed(name, list)
                .clone()
                .err()
                .unwrap_or_default();
            for output in &list.outputs {
                keep(&mut errors, find(&self.outputs, "output", output));
            }
            report(format!("subscription list {name}"), errors);
        }
        for name in self.targets.keys() {
            let errors = match resolver.evaluate(name) {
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
            errors.extend(check_transport(transport));
        }
        if let Some(retry_max) = settings.retry_max {
            keep(&mut errors, check_retry_max(retry_max));
        }
        errors
    }
}

/// The prefix and paths to send, or everything wrong with them.
fn parse_paths(list: &SubscriptionList) -> Result<(Option<Path>, Vec<Path>), Vec<String>> {
    // The origin goes on the prefix when there is one, else on each path.
    let origin = list.origin.clone().unwrap_or_default();
    let (prefix_origin, path_origin) = match list.prefix {
        Some(_) => (origin, String::new()),
        None => (String::new(), origin),
    };
    let mut wrong = Vec::new();
    let mut parse = |text: &String, origin: &String| match path::parse(text) {
        Ok(elem) => Some(Path {
            origin: origin.clone(),
            elem,
            ..Default::default()
        }),
        Err(error) => {
            wrong.push(format!("{text}: {error}"));
            None
        }
    };
    let prefix = list
        .prefix
        .as_ref()
        .and_then(|text| parse(text, &prefix_origin));
    let paths = list
        .paths
        .iter()
        .filter_map(|text| parse(text, &path_origin))
        .collect();
    if wrong.is_empty() {
        Ok((prefix, paths))
    } else {
        Err(wrong)
    }
}

fn find<'a, T>(
    objects: &'a BTreeMap<Name, T>,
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

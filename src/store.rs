//! Keeps the configuration on disk, in a data directory.
//!
//! `config.json` holds every object with a version, and a tombstone for the
//! removed ones, which replication needs. Secrets are encrypted with the key of
//! the node. The file is not meant to be edited by hand.

mod crypto;
mod members;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

use crate::config::{
    Config, Name, Object, Output, Problem, Secret, Settings, SubscriptionList, Target,
    is_valid_name,
};
use crate::identity::Cluster;
use crate::time::now_millis;
use crypto::Key;
pub use members::Member;

/// Version of the layout of `config.json`.
const FORMAT: u32 = 5;

const CONFIG_FILE: &str = "config.json";
const KEY_FILE: &str = "key";
const LOCK_FILE: &str = "lock";
/// Left by a node removed from its cluster.
const RUNNING_FILE: &str = "running";
const REMOVED_FILE: &str = "removed";
/// Where the secrets of [`Store::seal`] are considered to be.
const FILE_PLACE: &str = "file";

/// Problems listed in an error message.
const SHOWN_PROBLEMS: usize = 10;

/// When and where an object was last written, compared in that order.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    /// Hybrid logical clock: milliseconds since the Unix epoch, then a counter
    /// in the 16 low bits. It never goes back, whatever the wall clock does.
    pub clock: u64,
    /// The node which wrote, settling ties.
    pub node: String,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.clock, self.node)
    }
}

/// An object, or the fact that it was removed.
#[derive(Clone, Serialize, Deserialize)]
struct Versioned<T> {
    version: Version,
    /// `None` once removed.
    value: Option<T>,
}

type Objects<T> = BTreeMap<Name, Versioned<T>>;

/// Versions by kind, then name. Removed objects keep one.
type Versions = BTreeMap<(&'static str, Name), Version>;

/// Kinds of replicated objects which are not part of the configuration; those of
/// the configuration are named [`Object::PATH`].
const CLUSTER: &str = "cluster";
const NODES: &str = "nodes";
const JOIN_TOKENS: &str = "join-tokens";

/// Everything which is saved and replicated, replaced as a whole.
#[derive(Clone, Default)]
struct State {
    /// Shared with readers. Secrets are in clear.
    config: Arc<Config>,
    /// What the nodes share which is not configuration.
    cluster: Option<Cluster>,
    /// Members by node identifier.
    nodes: BTreeMap<String, Member>,
    /// Expiry, in milliseconds since the Unix epoch, by hexadecimal hash of the
    /// secret of the token.
    join_tokens: BTreeMap<String, u64>,
    /// Of every object of every kind: one without a value was removed.
    versions: Versions,
}

/// The objects of a kind as saved, removed ones included.
fn saved<T: Clone>(values: &BTreeMap<String, T>, kind: &str, versions: &Versions) -> Objects<T> {
    let of_kind = versions.iter().filter(|((k, _), _)| *k == kind);
    of_kind
        .map(|((_, name), version)| {
            let version = version.clone();
            let value = values.get(name).cloned();
            (name.clone(), Versioned { version, value })
        })
        .collect()
}

/// The reverse of [`saved`].
fn loaded<T>(
    objects: Objects<T>,
    kind: &'static str,
    versions: &mut Versions,
) -> BTreeMap<String, T> {
    let present = objects
        .into_iter()
        .filter_map(|(name, Versioned { version, value })| {
            versions.insert((kind, name.clone()), version);
            Some((name, value?))
        });
    present.collect()
}

/// [`Cluster`] as saved.
#[derive(Serialize, Deserialize)]
struct SavedCluster {
    ca_certificate: String,
    ca_key: Secret,
    api_token: Secret,
}

/// The layout of `config.json`.
#[derive(Serialize, Deserialize)]
struct Document {
    format: u32,
    /// Absent until [`Store::initialize`].
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster: Option<Versioned<SavedCluster>>,
    templates: Objects<Settings>,
    targets: Objects<Target>,
    subscription_lists: Objects<SubscriptionList>,
    outputs: Objects<Output>,
    #[serde(default)]
    nodes: Objects<Member>,
    #[serde(default)]
    join_tokens: Objects<u64>,
}

impl Document {
    /// `cluster` is given sealed, and `config` too.
    fn new(config: &Config, cluster: Option<SavedCluster>, state: &State) -> Self {
        let versions = &state.versions;
        let version = versions.get(&(CLUSTER, String::new()));
        Self {
            format: FORMAT,
            cluster: version.cloned().map(|version| Versioned {
                version,
                value: cluster,
            }),
            templates: saved(&config.templates, Settings::PATH, versions),
            targets: saved(&config.targets, Target::PATH, versions),
            subscription_lists: saved(&config.subscription_lists, SubscriptionList::PATH, versions),
            outputs: saved(&config.outputs, Output::PATH, versions),
            nodes: saved(&state.nodes, NODES, versions),
            join_tokens: saved(&state.join_tokens, JOIN_TOKENS, versions),
        }
    }

    /// The state, its secrets still sealed, and the cluster apart.
    fn load(self) -> (State, Config, Option<SavedCluster>) {
        let mut versions = Versions::new();
        let cluster = self.cluster.and_then(|Versioned { version, value }| {
            versions.insert((CLUSTER, String::new()), version);
            value
        });
        let v = &mut versions;
        let config = Config {
            templates: loaded(self.templates, Settings::PATH, v),
            targets: loaded(self.targets, Target::PATH, v),
            subscription_lists: loaded(self.subscription_lists, SubscriptionList::PATH, v),
            outputs: loaded(self.outputs, Output::PATH, v),
        };
        let state = State {
            nodes: loaded(self.nodes, NODES, v),
            join_tokens: loaded(self.join_tokens, JOIN_TOKENS, v),
            versions,
            ..State::default()
        };
        (state, config, cluster)
    }
}

/// Gives `version` to the objects which differ between two configurations.
fn mark<T: Object>(
    old: &Config,
    new: &Config,
    version: &Version,
    versions: &mut Versions,
) -> Result<(), StoreError> {
    let (old, new) = (T::all(old), T::all(new));
    for name in old.keys().chain(new.keys()) {
        if old.get(name) == new.get(name) {
            continue;
        }
        if !old.contains_key(name) && !is_valid_name(name) {
            return Err(StoreError::InvalidName(name.clone()));
        }
        versions.insert((T::PATH, name.clone()), version.clone());
    }
    Ok(())
}

/// Applies `change` to every secret, with the place it is kept at.
fn each_secret(
    config: &mut Config,
    change: impl Fn(&str, &mut Secret) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let templates = config.templates.iter_mut();
    let templates = templates.map(|(name, settings)| (Settings::PATH, name, settings));
    let targets = config.targets.iter_mut();
    let targets = targets.map(|(name, target)| (Target::PATH, name, &mut target.settings));
    for (kind, name, settings) in templates.chain(targets) {
        for (field, secret) in settings.secrets_mut() {
            change(&format!("{kind}/{name}/{field}"), secret)?;
        }
    }
    Ok(())
}

/// Why the configuration could not be read or written.
#[derive(Debug)]
pub enum StoreError {
    /// A file or directory could not be accessed.
    Io(PathBuf, io::Error),
    /// Another process uses the data directory.
    Locked(PathBuf),
    /// A file does not hold what it should.
    Corrupted(PathBuf, String),
    /// Written by a version of Astrawl using another layout.
    UnsupportedFormat(PathBuf, u32),
    /// A removed node cannot be written again.
    RemovedNode,
    /// The configuration belongs to a cluster, but who this node is was lost.
    LostIdentity(PathBuf),
    /// There is a configuration, but its key is not there.
    MissingKey(PathBuf),
    /// A secret cannot be decrypted: this is not the key which sealed it.
    WrongKey,
    /// Encryption failed.
    Encryption,
    /// A name is empty or holds unsupported characters.
    InvalidName(Name),
    /// A change holds an encrypted secret instead of its value.
    SealedSecret,
    /// A change would break the configuration.
    Invalid(Vec<Problem>),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, error) => write!(f, "{}: {error}", path.display()),
            Self::Locked(path) => write!(f, "{} is used by another process", path.display()),
            Self::Corrupted(path, reason) => write!(f, "{}: {reason}", path.display()),
            Self::UnsupportedFormat(path, format) => write!(
                f,
                "{}: format {format} is not one this version reads: recreate the data directory",
                path.display()
            ),
            Self::LostIdentity(path) => write!(
                f,
                "{} is missing, and with it who this node is: restore it, \
                 or empty the data directory and join again",
                path.display()
            ),
            Self::RemovedNode => f.write_str("this node was removed from the cluster"),
            Self::MissingKey(path) => write!(f, "the key {} is missing", path.display()),
            Self::WrongKey => f.write_str("the key does not open the secrets"),
            Self::Encryption => f.write_str("cannot encrypt"),
            Self::InvalidName(name) => write!(
                f,
                "invalid name {name:?}: use letters, digits, '.', '_' and '-'"
            ),
            Self::SealedSecret => f.write_str("a secret must be given in clear"),
            Self::Invalid(problems) => {
                // One broken template is reported by every target using it.
                let shown: Vec<_> = problems.iter().take(SHOWN_PROBLEMS).collect();
                let shown: Vec<_> = shown.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "change refused, nothing was saved:\n  {}",
                    shown.join("\n  ")
                )?;
                match problems.len().saturating_sub(SHOWN_PROBLEMS) {
                    0 => Ok(()),
                    more => write!(f, "\n  and {more} more"),
                }
            }
        }
    }
}

impl Error for StoreError {}

/// The configuration of a node, as saved in its data directory.
pub struct Store {
    directory: PathBuf,
    key: Key,
    state: State,
    /// What is wrong with the configuration.
    problems: Vec<Problem>,
    /// Stamped on what is written here.
    node_id: String,
    /// Objects of other nodes already reported as unreadable.
    skipped: BTreeSet<String>,
    /// Of the current state, once asked for.
    digest: OnceLock<Vec<u8>>,
    /// Locked as long as it is open.
    _lock: File,
}

impl Store {
    /// Opens a data directory, creating it if needed.
    ///
    /// The encryption key is `key_file`, or `key` in the directory. It is
    /// generated if there is no configuration yet, and never replaced
    /// afterwards. Fails if another process has the directory open.
    pub fn open(directory: &Path, key_file: Option<&Path>) -> Result<Self, StoreError> {
        let at = |path: &Path| {
            let path = path.to_owned();
            move |error| StoreError::Io(path, error)
        };
        create_private_directory(directory).map_err(at(directory))?;

        let lock_path = directory.join(LOCK_FILE);
        let lock = private(OpenOptions::new().write(true).create(true))
            .open(&lock_path)
            .map_err(at(&lock_path))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => StoreError::Locked(directory.to_owned()),
            TryLockError::Error(error) => StoreError::Io(lock_path.clone(), error),
        })?;
        warn_if_exposed(directory);

        let config_path = directory.join(CONFIG_FILE);
        let key_path = key_file.map_or_else(|| directory.join(KEY_FILE), Path::to_owned);
        let saved = read_optional(&config_path)?
            .map(|text| parse(&config_path, text.as_bytes()))
            .transpose()?;
        let key = match Key::read(&key_path)? {
            Some(key) => key,
            None if saved.is_none() => Key::generate(&key_path)?,
            None => return Err(StoreError::MissingKey(key_path)),
        };
        warn_if_exposed(&key_path);
        let (mut state, mut config, cluster) = saved.map(Document::load).unwrap_or_default();
        let clear = |place: &str, secret: &Secret| {
            let Some(sealed) = secret.sealed() else {
                let reason = format!("{place} is in clear: this file is not edited by hand");
                return Err(StoreError::Corrupted(config_path.clone(), reason));
            };
            key.open(place, sealed)
        };
        state.cluster = cluster
            .map(|saved| {
                Ok::<_, StoreError>(Cluster {
                    ca_key: clear("cluster/ca_key", &saved.ca_key)?,
                    api_token: clear("cluster/api_token", &saved.api_token)?,
                    ca_certificate: saved.ca_certificate,
                })
            })
            .transpose()?;
        each_secret(&mut config, |place, secret| {
            *secret = Secret::new(clear(place, secret)?);
            Ok(())
        })?;
        let problems = config.problems();
        state.config = Arc::new(config);

        Ok(Self {
            directory: directory.to_owned(),
            key,
            state,
            problems,
            node_id: String::new(),
            skipped: BTreeSet::new(),
            digest: OnceLock::new(),
            _lock: lock,
        })
    }

    /// Whether a data directory already holds a configuration.
    pub fn exists(directory: &Path) -> bool {
        directory.join(CONFIG_FILE).exists()
    }

    /// Records that this node was removed from its cluster.
    pub(crate) fn mark_removed(&self) -> Result<(), StoreError> {
        self.write_file(REMOVED_FILE, "removed from the cluster\n")
    }

    /// Records that the node runs. Returns whether it already was recorded so:
    /// its previous run did not stop cleanly.
    pub(crate) fn mark_running(&self) -> Result<bool, StoreError> {
        let unclean = self.read_file(RUNNING_FILE)?.is_some();
        self.write_file(RUNNING_FILE, "not stopped cleanly if still there\n")?;
        Ok(unclean)
    }

    /// Records a clean stop.
    pub(crate) fn mark_stopped(&self) -> Result<(), StoreError> {
        let path = self.directory.join(RUNNING_FILE);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(StoreError::Io(path, error))
            }
            _ => Ok(()),
        }
    }

    /// Whether the node of this data directory was removed from its cluster.
    pub fn was_removed(directory: &Path) -> bool {
        directory.join(REMOVED_FILE).exists()
    }

    /// Writes the configuration, even empty, if the directory has none yet, and
    /// creates the CA and token of the cluster if it has none.
    pub fn initialize(&mut self) -> Result<(), StoreError> {
        if self.state.cluster.is_some() {
            return Ok(());
        }
        let mut next = self.state.clone();
        next.cluster = Some(Cluster::generate()?);
        let version = self.next_version();
        next.versions.insert((CLUSTER, String::new()), version);
        self.commit(next)
    }

    /// Names the node writing from now on.
    pub(crate) fn set_node_id(&mut self, id: &str) {
        self.node_id = id.to_owned();
    }

    /// The identifier of this node, once named.
    pub(crate) fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Later than any version known here.
    fn next_version(&self) -> Version {
        Version {
            clock: (now_millis() << 16).max(self.clock().saturating_add(1)),
            node: self.node_id.clone(),
        }
    }

    /// Replaces the token of the API, on this node and, once replicated, on all.
    pub(crate) fn rotate_api_token(&mut self) -> Result<(), StoreError> {
        let mut next = self.state.clone();
        let Some(shared) = &mut next.cluster else {
            return Ok(());
        };
        shared.api_token = Cluster::new_api_token()?;
        let version = self.next_version();
        next.versions.insert((CLUSTER, String::new()), version);
        self.commit(next)?;
        self.refresh_token();
        Ok(())
    }

    /// What the nodes of the cluster share, once initialized.
    pub(crate) fn cluster(&self) -> Option<&Cluster> {
        self.state.cluster.as_ref()
    }

    /// Reads a file of the data directory, if it exists.
    pub(crate) fn read_file(&self, name: &str) -> Result<Option<String>, StoreError> {
        read_optional(&self.directory.join(name))
    }

    /// Atomically writes a file of the data directory, readable by its owner.
    pub(crate) fn write_file(&self, name: &str, text: &str) -> Result<(), StoreError> {
        let path = self.directory.join(name);
        write_atomically(&path, text.as_bytes()).map_err(|e| StoreError::Io(path, e))
    }

    /// Encrypts a text with the key of the node.
    pub(crate) fn seal(&self, clear: &str) -> Result<String, StoreError> {
        self.key.seal(FILE_PLACE, clear)
    }

    /// Decrypts what [`Store::seal`] produced.
    pub(crate) fn unseal(&self, sealed: &str) -> Result<String, StoreError> {
        self.key.open(FILE_PLACE, sealed.trim())
    }

    /// The current configuration.
    pub fn config(&self) -> &Config {
        &self.state.config
    }

    /// Same as [`Store::config`], kept as it is whatever changes later.
    pub fn snapshot(&self) -> Arc<Config> {
        self.state.config.clone()
    }

    /// The version of an object, which every change of it increases.
    pub fn version<T: Object>(&self, name: &str) -> Option<Version> {
        T::all(self.config()).get(name)?;
        let slot = (T::PATH, name.to_owned());
        self.state.versions.get(&slot).cloned()
    }

    /// Applies a change and saves it, entirely or not at all.
    ///
    /// Refused if it introduces a problem, such as removing an object still in
    /// use. Problems already there, which concurrent changes on two nodes could
    /// cause, do not block other changes.
    pub fn update(&mut self, change: impl FnOnce(&mut Config)) -> Result<(), StoreError> {
        self.try_update(|_, config| {
            change(config);
            Ok(())
        })
    }

    /// Same as [`Store::update`], for a change which can be refused after seeing
    /// the store as it is.
    pub fn try_update<E: From<StoreError>>(
        &mut self,
        change: impl FnOnce(&Self, &mut Config) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut config = Config::clone(self.config());
        change(self, &mut config)?;
        Ok(self.replace(config)?)
    }

    fn replace(&mut self, config: Config) -> Result<(), StoreError> {
        // Fails to compile when a kind is added, which must be marked below.
        let Config {
            templates: _,
            targets: _,
            subscription_lists: _,
            outputs: _,
        } = &config;
        let version = &self.next_version();
        let old = self.config();
        let mut versions = self.state.versions.clone();
        mark::<Settings>(old, &config, version, &mut versions)?;
        mark::<Target>(old, &config, version, &mut versions)?;
        mark::<SubscriptionList>(old, &config, version, &mut versions)?;
        mark::<Output>(old, &config, version, &mut versions)?;
        if versions == self.state.versions {
            return Ok(());
        }
        let targets = config.targets.values().map(|target| &target.settings);
        let mut settings = config.templates.values().chain(targets);
        if settings.any(Settings::holds_sealed_secret) {
            return Err(StoreError::SealedSecret);
        }
        let problems = config.problems();
        let mut introduced = problems.clone();
        introduced.retain(|problem| !self.problems.contains(problem));
        if !introduced.is_empty() {
            return Err(StoreError::Invalid(introduced));
        }
        self.commit(State {
            config: Arc::new(config),
            versions,
            ..self.state.clone()
        })
    }

    /// Saves a state, then makes it the current one: a failure changes nothing.
    fn commit(&mut self, next: State) -> Result<(), StoreError> {
        self.save(&next)?;
        if !Arc::ptr_eq(&next.config, &self.state.config) {
            self.problems = next.config.problems();
        }
        self.state = next;
        self.digest = OnceLock::new();
        Ok(())
    }

    /// Replaces `config.json` atomically: a crash leaves the old or the new one.
    fn save(&self, state: &State) -> Result<(), StoreError> {
        let mut sealed = Config::clone(&state.config);
        each_secret(&mut sealed, |place, secret| {
            if let Some(clear) = secret.expose() {
                *secret = Secret::from_sealed(self.key.seal(place, clear)?);
            }
            Ok(())
        })?;
        let seal = |place: &str, clear: &str| {
            let sealed = self.key.seal(place, clear)?;
            Ok::<_, StoreError>(Secret::from_sealed(sealed))
        };
        let cluster = state.cluster.as_ref().map(|cluster| {
            Ok::<_, StoreError>(SavedCluster {
                ca_certificate: cluster.ca_certificate.clone(),
                ca_key: seal("cluster/ca_key", &cluster.ca_key)?,
                api_token: seal("cluster/api_token", &cluster.api_token)?,
            })
        });
        let path = self.directory.join(CONFIG_FILE);
        let document = Document::new(&sealed, cluster.transpose()?, state);
        let bytes = serde_json::to_vec_pretty(&document)
            .map_err(|e| StoreError::Corrupted(path.clone(), e.to_string()))?;
        write_atomically(&path, &bytes).map_err(|e| StoreError::Io(path, e))
    }
}

fn parse(path: &Path, bytes: &[u8]) -> Result<Document, StoreError> {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
    }
    let corrupted = |e: serde_json::Error| StoreError::Corrupted(path.to_owned(), e.to_string());
    // Checked first: another layout would only give a confusing error.
    let header: Header = serde_json::from_slice(bytes).map_err(corrupted)?;
    if header.format != FORMAT {
        return Err(StoreError::UnsupportedFormat(
            path.to_owned(),
            header.format,
        ));
    }
    serde_json::from_slice(bytes).map_err(corrupted)
}

/// The content of a file, if it exists.
fn read_optional(path: &Path) -> Result<Option<String>, StoreError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StoreError::Io(path.to_owned(), error)),
    }
}

/// Restricts what is created to the user running Astrawl.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Appended, not substituted: `x.key` must not claim an unrelated `x.tmp`.
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    // A leftover could have other permissions.
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = private(OpenOptions::new().write(true).create_new(true)).open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // Makes the rename itself durable. The new file is already in place, so a
    // failure here must not be reported as if nothing had changed.
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Err(error) = File::open(parent).and_then(|directory| directory.sync_all())
    {
        eprintln!("warning: {}: cannot sync: {error}", parent.display());
    }
    Ok(())
}

/// Warns when others than its owner can access what holds secrets. Not refused:
/// mounted secrets, as Docker provides them, are often readable by all.
fn warn_if_exposed(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path)
            && metadata.permissions().mode() & 0o077 != 0
        {
            eprintln!("warning: {} is accessible to other users", path.display());
        }
    }
}

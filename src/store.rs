//! Keeps the configuration on disk, in a data directory.
//!
//! `config.json` holds every object with a version, and a tombstone for the
//! removed ones, which replication will need. Secrets are encrypted with the
//! key of the node. The file is not meant to be edited by hand.

mod crypto;
mod members;
mod wire;

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::config::{
    Config, Name, Object, Output, Problem, Secret, Settings, SubscriptionList, Target,
    is_valid_name,
};
use crate::identity::Cluster;
use crate::time::now_millis;
use crypto::Key;
pub use members::Member;
use members::{JoinTokens, Nodes};

/// Version of the layout of `config.json`.
const FORMAT: u32 = 4;

const CONFIG_FILE: &str = "config.json";
const KEY_FILE: &str = "key";
const LOCK_FILE: &str = "lock";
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

/// Versions by kind, as [`Object::PATH`], then name. Removed objects keep one.
type Versions = BTreeMap<(&'static str, Name), Version>;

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
    nodes: Nodes,
    #[serde(default)]
    join_tokens: JoinTokens,
}

impl Document {
    fn new(config: &Config, versions: &Versions) -> Self {
        fn saved<T: Object>(config: &Config, versions: &Versions) -> Objects<T> {
            let of_kind = versions.iter().filter(|((kind, _), _)| *kind == T::PATH);
            of_kind
                .map(|((_, name), version)| {
                    let version = version.clone();
                    let value = T::all(config).get(name).cloned();
                    (name.clone(), Versioned { version, value })
                })
                .collect()
        }
        Self {
            format: FORMAT,
            cluster: None,
            templates: saved(config, versions),
            targets: saved(config, versions),
            subscription_lists: saved(config, versions),
            outputs: saved(config, versions),
            nodes: Nodes::new(),
            join_tokens: JoinTokens::new(),
        }
    }

    fn load(self) -> (Config, Versions) {
        fn load<T: Object>(saved: Objects<T>, (config, versions): &mut (Config, Versions)) {
            for (name, Versioned { version, value }) in saved {
                versions.insert((T::PATH, name.clone()), version);
                T::all_mut(config).extend(value.map(|value| (name, value)));
            }
        }
        let mut loaded = Default::default();
        load(self.templates, &mut loaded);
        load(self.targets, &mut loaded);
        load(self.subscription_lists, &mut loaded);
        load(self.outputs, &mut loaded);
        loaded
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
    UnsupportedFormat(u32),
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
            Self::UnsupportedFormat(format) => write!(f, "unsupported format {format}"),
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
    /// Shared with readers, and replaced at each change. Secrets are in clear.
    config: Arc<Config>,
    /// What is wrong with `config`.
    problems: Vec<Problem>,
    versions: Versions,
    /// Not part of the configuration: it has its own rules. With its version.
    cluster: Option<(Version, Cluster)>,
    /// Stamped on what is written here.
    node_id: String,
    nodes: Nodes,
    join_tokens: JoinTokens,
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
        let mut saved = saved;
        let cluster = saved.as_mut().and_then(|document| document.cluster.take());
        let cluster = cluster
            .and_then(|Versioned { version, value }| value.map(|value| (version, value)))
            .map(|(version, saved)| {
                let open = |field: &str, secret: &Secret| {
                    let place = format!("cluster/{field}");
                    let Some(sealed) = secret.sealed() else {
                        let reason =
                            format!("{place} is in clear: this file is not edited by hand");
                        return Err(StoreError::Corrupted(config_path.clone(), reason));
                    };
                    key.open(&place, sealed)
                };
                let cluster = Cluster {
                    ca_key: open("ca_key", &saved.ca_key)?,
                    api_token: open("api_token", &saved.api_token)?,
                    ca_certificate: saved.ca_certificate,
                };
                Ok::<_, StoreError>((version, cluster))
            })
            .transpose()?;
        let (nodes, join_tokens) = saved
            .as_mut()
            .map(|document| {
                let nodes = std::mem::take(&mut document.nodes);
                (nodes, std::mem::take(&mut document.join_tokens))
            })
            .unwrap_or_default();
        let (mut config, versions) = saved.map(Document::load).unwrap_or_default();
        each_secret(&mut config, |place, secret| {
            let Some(sealed) = secret.sealed() else {
                let reason = format!("{place} is in clear: this file is not edited by hand");
                return Err(StoreError::Corrupted(config_path.clone(), reason));
            };
            *secret = Secret::new(key.open(place, sealed)?);
            Ok(())
        })?;

        Ok(Self {
            directory: directory.to_owned(),
            key,
            problems: config.problems(),
            config: Arc::new(config),
            versions,
            cluster,
            node_id: String::new(),
            nodes,
            join_tokens,
            _lock: lock,
        })
    }

    /// Whether a data directory already holds a configuration.
    pub fn exists(directory: &Path) -> bool {
        directory.join(CONFIG_FILE).exists()
    }

    /// Writes the configuration, even empty, if the directory has none yet, and
    /// creates the CA and token of the cluster if it has none.
    pub fn initialize(&mut self) -> Result<(), StoreError> {
        if self.cluster.is_some() {
            return Ok(());
        }
        self.cluster = Some((self.next_version(), Cluster::generate()?));
        let saved = self.save(&self.config, &self.versions);
        if saved.is_err() {
            self.cluster = None;
        }
        saved
    }

    /// Names the node writing from now on.
    pub(crate) fn set_node_id(&mut self, id: &str) {
        self.node_id = id.to_owned();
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
        let version = self.next_version();
        let Some(before) = self.cluster.clone() else {
            return Ok(());
        };
        let mut shared = before.1.clone();
        shared.api_token = Cluster::new_api_token()?;
        self.cluster = Some((version, shared));
        self.save(&self.config, &self.versions)
            .inspect_err(|_| self.cluster = Some(before))?;
        self.write_token()
    }

    /// What the nodes of the cluster share, once initialized.
    pub(crate) fn cluster(&self) -> Option<&Cluster> {
        self.cluster.as_ref().map(|(_, cluster)| cluster)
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
        &self.config
    }

    /// Same as [`Store::config`], kept as it is whatever changes later.
    pub fn snapshot(&self) -> Arc<Config> {
        self.config.clone()
    }

    /// The version of an object, which every change of it increases.
    pub fn version<T: Object>(&self, name: &str) -> Option<Version> {
        T::all(&self.config).get(name)?;
        self.versions.get(&(T::PATH, name.to_owned())).cloned()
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
        let mut config = Config::clone(&self.config);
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
        let mut versions = self.versions.clone();
        mark::<Settings>(&self.config, &config, version, &mut versions)?;
        mark::<Target>(&self.config, &config, version, &mut versions)?;
        mark::<SubscriptionList>(&self.config, &config, version, &mut versions)?;
        mark::<Output>(&self.config, &config, version, &mut versions)?;
        if versions == self.versions {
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
        self.save(&config, &versions)?;
        self.versions = versions;
        self.config = Arc::new(config);
        self.problems = problems;
        Ok(())
    }

    /// Replaces `config.json` atomically: a crash leaves the old or the new one.
    fn save(&self, config: &Config, versions: &Versions) -> Result<(), StoreError> {
        let mut sealed = config.clone();
        each_secret(&mut sealed, |place, secret| {
            if let Some(clear) = secret.expose() {
                *secret = Secret::from_sealed(self.key.seal(place, clear)?);
            }
            Ok(())
        })?;
        let path = self.directory.join(CONFIG_FILE);
        let mut document = Document::new(&sealed, versions);
        if let Some((version, cluster)) = &self.cluster {
            let version = version.clone();
            let seal = |field: &str, clear: &str| {
                let sealed = self.key.seal(&format!("cluster/{field}"), clear)?;
                Ok::<_, StoreError>(Secret::from_sealed(sealed))
            };
            let value = SavedCluster {
                ca_certificate: cluster.ca_certificate.clone(),
                ca_key: seal("ca_key", &cluster.ca_key)?,
                api_token: seal("api_token", &cluster.api_token)?,
            };
            document.cluster = Some(Versioned {
                version,
                value: Some(value),
            });
        }
        document.nodes = self.nodes.clone();
        document.join_tokens = self.join_tokens.clone();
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
        return Err(StoreError::UnsupportedFormat(header.format));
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

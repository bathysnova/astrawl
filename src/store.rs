//! Keeps the configuration on disk, in a data directory.
//!
//! `config.json` holds every object with a version, and a tombstone for the
//! removed ones, which replication will need. Secrets are encrypted with the
//! key of the node. The file is not meant to be edited by hand.

mod crypto;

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
use crate::time::now_millis;
use crypto::Key;

/// Version of the layout of `config.json`.
const FORMAT: u32 = 2;

const CONFIG_FILE: &str = "config.json";
const KEY_FILE: &str = "key";
const LOCK_FILE: &str = "lock";
/// Where the secrets of [`Store::seal`] are considered to be.
const FILE_PLACE: &str = "file";

/// Problems listed in an error message.
const SHOWN_PROBLEMS: usize = 10;

/// An object, or the fact that it was removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Versioned<T> {
    /// Milliseconds since the Unix epoch of the last change, kept increasing
    /// even if the clock goes back.
    version: u64,
    /// `None` once removed.
    value: Option<T>,
}

type Objects<T> = BTreeMap<Name, Versioned<T>>;

/// Versions by kind, as [`Object::PATH`], then name.
type Versions = BTreeMap<(&'static str, Name), u64>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Document {
    format: u32,
    templates: Objects<Settings>,
    targets: Objects<Target>,
    subscription_lists: Objects<SubscriptionList>,
    outputs: Objects<Output>,
}

/// What the store does to each kind of object.
trait EachKind {
    fn visit<T: Object + PartialEq>(
        &mut self,
        saved: &mut Objects<T>,
        live: &mut BTreeMap<Name, T>,
    );
}

impl Document {
    /// Runs `operation` on the saved and live objects of each kind.
    ///
    /// The only list of the kinds: every field is named, so that the compiler
    /// points here when one is added.
    fn each_kind(&mut self, config: &mut Config, operation: &mut impl EachKind) {
        let Self {
            format: _,
            templates,
            targets,
            subscription_lists,
            outputs,
        } = self;
        let Config {
            templates: live_templates,
            targets: live_targets,
            subscription_lists: live_subscription_lists,
            outputs: live_outputs,
        } = config;
        operation.visit(templates, live_templates);
        operation.visit(targets, live_targets);
        operation.visit(subscription_lists, live_subscription_lists);
        operation.visit(outputs, live_outputs);
    }

    fn versions(&mut self) -> Versions {
        let mut index = Index(Versions::new());
        self.each_kind(&mut Config::default(), &mut index);
        index.0
    }

    /// The objects which were not removed.
    fn config(&mut self) -> Config {
        let mut config = Config::default();
        self.each_kind(&mut config, &mut Load);
        config
    }

    fn newest_version(&mut self) -> u64 {
        let mut newest = Newest(0);
        self.each_kind(&mut Config::default(), &mut newest);
        newest.0
    }

    /// Applies `change` to every secret, with the place it is kept at.
    fn each_secret(
        &mut self,
        change: impl Fn(&str, &mut Secret) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut secrets = Secrets {
            change,
            result: Ok(()),
        };
        self.each_kind(&mut Config::default(), &mut secrets);
        secrets.result
    }
}

/// Copies the live objects out of the saved ones.
struct Load;

impl EachKind for Load {
    fn visit<T: Object + PartialEq>(
        &mut self,
        saved: &mut Objects<T>,
        live: &mut BTreeMap<Name, T>,
    ) {
        live.extend(
            saved
                .iter()
                .filter_map(|(name, object)| Some((name.clone(), object.value.clone()?))),
        );
    }
}

/// Lists the versions of the objects which were not removed.
struct Index(Versions);

impl EachKind for Index {
    fn visit<T: Object + PartialEq>(&mut self, saved: &mut Objects<T>, _: &mut BTreeMap<Name, T>) {
        let live = saved.iter().filter(|(_, object)| object.value.is_some());
        self.0
            .extend(live.map(|(name, object)| ((T::PATH, name.clone()), object.version)));
    }
}

/// Finds the highest version.
struct Newest(u64);

impl EachKind for Newest {
    fn visit<T: Object + PartialEq>(&mut self, saved: &mut Objects<T>, _: &mut BTreeMap<Name, T>) {
        let newest = saved.values().map(|o| o.version).max().unwrap_or(0);
        self.0 = self.0.max(newest);
    }
}

/// Changes the secrets of every kind which holds some.
struct Secrets<F> {
    change: F,
    /// The first failure.
    result: Result<(), StoreError>,
}

impl<F: Fn(&str, &mut Secret) -> Result<(), StoreError>> EachKind for Secrets<F> {
    fn visit<T: Object + PartialEq>(&mut self, saved: &mut Objects<T>, _: &mut BTreeMap<Name, T>) {
        for (name, object) in saved {
            let settings = object.value.as_mut().and_then(Object::settings_mut);
            for (field, secret) in settings.into_iter().flat_map(Settings::secrets_mut) {
                if self.result.is_ok() {
                    self.result = (self.change)(&format!("{}/{name}/{field}", T::PATH), secret);
                }
            }
        }
    }
}

/// Gives `version` to what differs from the live objects.
struct Update {
    version: u64,
    changed: bool,
    /// A new name which cannot be used.
    invalid_name: Option<Name>,
    /// A secret was given encrypted.
    sealed: bool,
}

impl EachKind for Update {
    fn visit<T: Object + PartialEq>(
        &mut self,
        saved: &mut Objects<T>,
        wanted: &mut BTreeMap<Name, T>,
    ) {
        let version = self.version;
        for (name, object) in saved.iter_mut() {
            if object.value.is_some() && !wanted.contains_key(name) {
                *object = Versioned {
                    version,
                    value: None,
                };
                self.changed = true;
            }
        }
        for (name, value) in wanted {
            self.sealed |= value
                .settings_mut()
                .is_some_and(|settings| settings.holds_sealed_secret());
            let current = saved.get(name).and_then(|o| o.value.as_ref());
            if current == Some(value) {
                continue;
            }
            if current.is_none() && !is_valid_name(name) {
                self.invalid_name.get_or_insert_with(|| name.clone());
            }
            let value = Some(value.clone());
            saved.insert(name.clone(), Versioned { version, value });
            self.changed = true;
        }
    }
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
                write!(f, "invalid configuration: {}", shown.join("; "))?;
                match problems.len().saturating_sub(SHOWN_PROBLEMS) {
                    0 => Ok(()),
                    more => write!(f, "; and {more} more"),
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
    /// Secrets are in clear in memory.
    document: Document,
    /// Shared with readers, and replaced at each change.
    config: Arc<Config>,
    /// What is wrong with `config`.
    problems: Vec<Problem>,
    /// Version of each object of `config`.
    versions: Versions,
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
        let mut document = saved.unwrap_or_else(|| Document {
            format: FORMAT,
            ..Default::default()
        });
        document.each_secret(|place, secret| {
            let Some(sealed) = secret.sealed() else {
                let reason = format!("{place} is in clear: this file is not edited by hand");
                return Err(StoreError::Corrupted(config_path.clone(), reason));
            };
            *secret = Secret::new(key.open(place, sealed)?);
            Ok(())
        })?;
        let config = document.config();
        let versions = document.versions();

        Ok(Self {
            directory: directory.to_owned(),
            key,
            problems: config.problems(),
            config: Arc::new(config),
            document,
            versions,
            _lock: lock,
        })
    }

    /// Whether a data directory already holds a configuration.
    pub fn exists(directory: &Path) -> bool {
        directory.join(CONFIG_FILE).exists()
    }

    /// Writes the configuration, even empty, if the directory has none yet.
    pub fn initialize(&mut self) -> Result<(), StoreError> {
        if Self::exists(&self.directory) {
            return Ok(());
        }
        self.save(&self.document)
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
    pub fn version<T: Object>(&self, name: &str) -> Option<u64> {
        self.versions.get(&(T::PATH, name.to_owned())).copied()
    }

    /// Applies a change and saves it, entirely or not at all.
    ///
    /// Refused if it introduces a problem, such as removing an object still in
    /// use. Problems already there, which concurrent changes on two nodes could
    /// cause, do not block other changes.
    pub fn update(&mut self, change: impl FnOnce(&mut Config)) -> Result<(), StoreError> {
        let mut config = Config::clone(&self.config);
        change(&mut config);

        let mut document = self.document.clone();
        let mut update = Update {
            version: now_millis().max(document.newest_version().saturating_add(1)),
            changed: false,
            invalid_name: None,
            sealed: false,
        };
        document.each_kind(&mut config, &mut update);
        if let Some(name) = update.invalid_name {
            return Err(StoreError::InvalidName(name));
        }
        if update.sealed {
            return Err(StoreError::SealedSecret);
        }
        if !update.changed {
            return Ok(());
        }
        let problems = config.problems();
        let introduced: Vec<_> = problems
            .iter()
            .filter(|problem| !self.problems.contains(problem))
            .cloned()
            .collect();
        if !introduced.is_empty() {
            return Err(StoreError::Invalid(introduced));
        }
        self.save(&document)?;
        self.versions = document.versions();
        self.document = document;
        self.config = Arc::new(config);
        self.problems = problems;
        Ok(())
    }

    /// Replaces `config.json` atomically: a crash leaves the old or the new one.
    fn save(&self, document: &Document) -> Result<(), StoreError> {
        let mut sealed = document.clone();
        sealed.each_secret(|place, secret| {
            if let Some(clear) = secret.expose() {
                *secret = Secret::from_sealed(self.key.seal(place, clear)?);
            }
            Ok(())
        })?;
        let path = self.directory.join(CONFIG_FILE);
        let bytes = serde_json::to_vec_pretty(&sealed)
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

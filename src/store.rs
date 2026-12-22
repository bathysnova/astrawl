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
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{Config, Name, Output, Problem, Secret, Settings, SubscriptionList, Target};
use crypto::Key;

/// Version of the layout of `config.json`.
const FORMAT: u32 = 1;

const CONFIG_FILE: &str = "config.json";
const KEY_FILE: &str = "key";
const LOCK_FILE: &str = "lock";
/// Where the secrets of [`Store::seal`] are considered to be.
const FILE_PLACE: &str = "file";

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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Document {
    format: u32,
    templates: Objects<Settings>,
    targets: Objects<Target>,
    subscription_lists: Objects<SubscriptionList>,
    outputs: Objects<Output>,
}

impl Document {
    fn config(&self) -> Config {
        fn live<T: Clone>(objects: &Objects<T>) -> BTreeMap<Name, T> {
            objects
                .iter()
                .filter_map(|(name, object)| Some((name.clone(), object.value.clone()?)))
                .collect()
        }
        Config {
            templates: live(&self.templates),
            targets: live(&self.targets),
            subscription_lists: live(&self.subscription_lists),
            outputs: live(&self.outputs),
        }
    }

    fn newest_version(&self) -> u64 {
        fn newest<T>(objects: &Objects<T>) -> u64 {
            objects.values().map(|o| o.version).max().unwrap_or(0)
        }
        newest(&self.templates)
            .max(newest(&self.targets))
            .max(newest(&self.subscription_lists))
            .max(newest(&self.outputs))
    }

    /// Gives `version` to what differs from `config`. Returns whether anything
    /// did.
    fn update(&mut self, config: &Config, version: u64) -> bool {
        fn update<T: Clone + PartialEq>(
            objects: &mut Objects<T>,
            wanted: &BTreeMap<Name, T>,
            version: u64,
        ) -> bool {
            let mut changed = false;
            for (name, object) in objects.iter_mut() {
                if object.value.is_some() && !wanted.contains_key(name) {
                    *object = Versioned {
                        version,
                        value: None,
                    };
                    changed = true;
                }
            }
            for (name, value) in wanted {
                let current = objects.get(name).and_then(|o| o.value.as_ref());
                if current != Some(value) {
                    let value = Some(value.clone());
                    objects.insert(name.clone(), Versioned { version, value });
                    changed = true;
                }
            }
            changed
        }
        // `|` and not `||`: every kind must be updated.
        update(&mut self.templates, &config.templates, version)
            | update(&mut self.targets, &config.targets, version)
            | update(
                &mut self.subscription_lists,
                &config.subscription_lists,
                version,
            )
            | update(&mut self.outputs, &config.outputs, version)
    }

    /// The settings of every object, with the place they are kept at.
    fn settings_mut(&mut self) -> impl Iterator<Item = (String, &mut Settings)> {
        let templates = self
            .templates
            .iter_mut()
            .filter_map(|(name, o)| Some((format!("templates/{name}"), o.value.as_mut()?)));
        let targets = self.targets.iter_mut().filter_map(|(name, o)| {
            Some((format!("targets/{name}"), &mut o.value.as_mut()?.settings))
        });
        templates.chain(targets)
    }

    /// Applies `change` to every secret, with the place it is kept at.
    fn each_secret(
        &mut self,
        change: impl Fn(&str, &mut Secret) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        for (place, settings) in self.settings_mut() {
            for (field, secret) in settings.secrets_mut() {
                change(&format!("{place}/{field}"), secret)?;
            }
        }
        Ok(())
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
                let problems: Vec<_> = problems.iter().map(ToString::to_string).collect();
                write!(f, "invalid configuration: {}", problems.join("; "))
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
    config: Config,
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
        let saved = match fs::read(&config_path) {
            Ok(bytes) => Some(parse(&config_path, &bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(StoreError::Io(config_path.clone(), error)),
        };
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
            if secret.expose().is_some() {
                let reason = format!("{place} is in clear: this file is not edited by hand");
                return Err(StoreError::Corrupted(config_path.clone(), reason));
            }
            key.open(place, secret)
        })?;

        Ok(Self {
            directory: directory.to_owned(),
            key,
            config: document.config(),
            document,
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
        let path = self.directory.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StoreError::Io(path, error)),
        }
    }

    /// Atomically writes a file of the data directory, readable by its owner.
    pub(crate) fn write_file(&self, name: &str, text: &str) -> Result<(), StoreError> {
        let path = self.directory.join(name);
        write_atomically(&path, text.as_bytes()).map_err(|e| StoreError::Io(path, e))
    }

    /// Encrypts a text with the key of the node.
    pub(crate) fn seal(&self, clear: &str) -> Result<String, StoreError> {
        let mut secret = Secret::new(clear);
        self.key.seal(FILE_PLACE, &mut secret)?;
        secret
            .sealed()
            .map(str::to_owned)
            .ok_or(StoreError::Encryption)
    }

    /// Decrypts what [`Store::seal`] produced.
    pub(crate) fn unseal(&self, sealed: &str) -> Result<String, StoreError> {
        let mut secret = Secret::from_sealed(sealed.trim().to_owned());
        self.key.open(FILE_PLACE, &mut secret)?;
        secret
            .expose()
            .map(str::to_owned)
            .ok_or(StoreError::WrongKey)
    }

    /// The current configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Applies a change and saves it, entirely or not at all.
    ///
    /// Refused if it introduces a problem, such as removing an object still in
    /// use. Problems already there, which concurrent changes on two nodes could
    /// cause, do not block other changes.
    pub fn update(&mut self, change: impl FnOnce(&mut Config)) -> Result<(), StoreError> {
        let mut config = self.config.clone();
        change(&mut config);
        self.check(&config)?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let version = now.max(self.document.newest_version().saturating_add(1));
        let mut document = self.document.clone();
        if !document.update(&config, version) {
            return Ok(());
        }
        self.save(&document)?;
        self.document = document;
        self.config = config;
        Ok(())
    }

    fn check(&self, config: &Config) -> Result<(), StoreError> {
        fn new_names<'a, T>(
            new: &'a BTreeMap<Name, T>,
            old: &'a BTreeMap<Name, T>,
        ) -> impl Iterator<Item = &'a Name> {
            new.keys().filter(|name| !old.contains_key(*name))
        }
        let old = &self.config;
        let mut names = new_names(&config.templates, &old.templates)
            .chain(new_names(&config.targets, &old.targets))
            .chain(new_names(
                &config.subscription_lists,
                &old.subscription_lists,
            ))
            .chain(new_names(&config.outputs, &old.outputs));
        let valid = |name: &Name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
                // Normalized away in URLs.
                && name != "."
                && name != ".."
        };
        if let Some(name) = names.find(|name| !valid(name)) {
            return Err(StoreError::InvalidName(name.clone()));
        }

        let mut settings = config
            .templates
            .values()
            .chain(config.targets.values().map(|t| &t.settings));
        if settings.any(|s| s.clone().secrets_mut().any(|(_, s)| s.expose().is_none())) {
            return Err(StoreError::SealedSecret);
        }

        let known = old.problems();
        let mut introduced = config.problems();
        introduced.retain(|problem| !known.contains(problem));
        if introduced.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Invalid(introduced))
        }
    }

    /// Replaces `config.json` atomically: a crash leaves the old or the new one.
    fn save(&self, document: &Document) -> Result<(), StoreError> {
        let mut sealed = document.clone();
        sealed.each_secret(|place, secret| self.key.seal(place, secret))?;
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

//! What the kinds of configuration objects have in common.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{Config, Name, Output, Settings, SubscriptionList, Target};

/// Whether an object can be given this name, which also becomes part of URLs.
pub fn is_valid_name(name: &str) -> bool {
    // `.` and `..` are normalized away in URLs.
    !matches!(name, "" | "." | "..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A kind of configuration object.
pub trait Object: Clone + PartialEq + Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Its collection in URLs, such as `subscription-lists`.
    const PATH: &'static str;
    /// Its name in messages.
    const LABEL: &'static str;

    /// Every object of this kind.
    fn all(config: &Config) -> &BTreeMap<Name, Self>;

    /// Same as [`Object::all`], to change them.
    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self>;

    /// The part which may hold secrets.
    fn settings_mut(&mut self) -> Option<&mut Settings> {
        None
    }
}

impl Object for Settings {
    const PATH: &'static str = "templates";
    const LABEL: &'static str = "template";

    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.templates
    }

    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.templates
    }

    fn settings_mut(&mut self) -> Option<&mut Settings> {
        Some(self)
    }
}

impl Object for Target {
    const PATH: &'static str = "targets";
    const LABEL: &'static str = "target";

    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.targets
    }

    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.targets
    }

    fn settings_mut(&mut self) -> Option<&mut Settings> {
        Some(&mut self.settings)
    }
}

impl Object for SubscriptionList {
    const PATH: &'static str = "subscription-lists";
    const LABEL: &'static str = "subscription list";

    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.subscription_lists
    }

    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.subscription_lists
    }
}

impl Object for Output {
    const PATH: &'static str = "outputs";
    const LABEL: &'static str = "output";

    fn all(config: &Config) -> &BTreeMap<Name, Self> {
        &config.outputs
    }

    fn all_mut(config: &mut Config) -> &mut BTreeMap<Name, Self> {
        &mut config.outputs
    }
}

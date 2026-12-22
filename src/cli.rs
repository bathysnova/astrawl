//! The commands which read and change the configuration of a node, through its
//! API.

mod client;
pub(crate) mod flags;
mod render;

use std::error::Error;
use std::io::{self, BufRead, IsTerminal};
use std::time::Duration;

use astrawl::connect::Transport;
use astrawl::duration;
use astrawl::proto::gnmi::Encoding;
use clap::{Subcommand, ValueEnum};
use serde_json::{Map, Value, json};

use client::{ApiFlags, Client};
use flags::{EncodingArg, ModeFlags, TlsFlags};

type BoxError = Box<dyn Error + Send + Sync>;
type Fields = Map<String, Value>;

#[derive(clap::Args)]
pub(crate) struct TargetCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: TargetAction,
}

#[derive(Subcommand)]
enum TargetAction {
    /// Add a target
    Add {
        name: String,
        /// Host name or IP address, without a port
        address: String,
        /// Template to inherit from, may be repeated
        #[arg(long = "template")]
        templates: Vec<String>,
        #[command(flatten)]
        settings: Box<SettingsFlags>,
    },
    /// Change the given settings of a target; lists are replaced
    Set {
        name: String,
        /// Host name or IP address, without a port
        #[arg(long)]
        address: Option<String>,
        /// Template to inherit from, may be repeated
        #[arg(long = "template")]
        templates: Vec<String>,
        #[command(flatten)]
        settings: Box<SettingsFlags>,
        /// Setting to remove, may be repeated
        #[arg(long, value_enum)]
        unset: Vec<TargetField>,
    },
    /// List the targets
    List,
    /// Show a target
    Show {
        name: String,
        /// Show what it does once its templates are applied
        #[arg(long)]
        resolved: bool,
    },
    /// Remove a target
    Delete { name: String },
}

#[derive(clap::Args)]
pub(crate) struct TemplateCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: TemplateAction,
}

#[derive(Subcommand)]
enum TemplateAction {
    /// Add a template
    Add {
        name: String,
        #[command(flatten)]
        settings: Box<SettingsFlags>,
    },
    /// Change the given settings of a template; lists are replaced
    Set {
        name: String,
        #[command(flatten)]
        settings: Box<SettingsFlags>,
        /// Setting to remove, may be repeated
        #[arg(long, value_enum)]
        unset: Vec<SettingField>,
    },
    /// List the templates
    List,
    /// Show a template
    Show { name: String },
    /// Remove a template
    Delete { name: String },
}

#[derive(clap::Args)]
pub(crate) struct SubscriptionListCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: SubscriptionListAction,
}

#[derive(Subcommand)]
enum SubscriptionListAction {
    /// Add a subscription list
    Add {
        name: String,
        #[command(flatten)]
        list: Box<ListFlags>,
    },
    /// Change the given settings; any mode flag replaces the whole mode
    Set {
        name: String,
        #[command(flatten)]
        list: Box<ListFlags>,
        /// Setting to remove, may be repeated
        #[arg(long, value_enum)]
        unset: Vec<ListField>,
    },
    /// List the subscription lists
    List,
    /// Show a subscription list
    Show { name: String },
    /// Remove a subscription list
    Delete { name: String },
}

#[derive(clap::Args)]
pub(crate) struct OutputCommand {
    #[command(flatten)]
    api: ApiFlags,
    #[command(subcommand)]
    action: OutputAction,
}

#[derive(Subcommand)]
enum OutputAction {
    /// Add an output
    Add {
        name: String,
        #[arg(long = "type", value_enum, default_value_t = OutputType::Stdout)]
        kind: OutputType,
    },
    /// Change an output
    Set {
        name: String,
        #[arg(long = "type", value_enum)]
        kind: OutputType,
    },
    /// List the outputs
    List,
    /// Show an output
    Show { name: String },
    /// Remove an output
    Delete { name: String },
}

#[derive(clap::Args)]
pub(crate) struct StatusCommand {
    #[command(flatten)]
    api: ApiFlags,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputType {
    Stdout,
}

/// What a target or a template can be given.
#[derive(clap::Args)]
struct SettingsFlags {
    /// Port of the target
    #[arg(long)]
    port: Option<u16>,

    /// Account on the target; its password is asked for, never an argument
    #[arg(long)]
    username: Option<String>,

    /// Read the password from the standard input
    #[arg(long)]
    password_stdin: bool,

    /// Encoding asked from the target
    #[arg(long, value_enum)]
    encoding: Option<EncodingArg>,

    /// Longest delay before reconnecting, such as 30s
    #[arg(long, value_parser = duration::parse)]
    retry_max: Option<Duration>,

    /// Subscription list to collect, may be repeated
    #[arg(long = "subscription-list")]
    subscription_lists: Vec<String>,

    /// Output of the collected data, may be repeated
    #[arg(long = "output")]
    outputs: Vec<String>,

    #[command(flatten)]
    tls: TlsFlags,
}

#[derive(Clone, Copy, ValueEnum)]
enum SettingField {
    Port,
    Transport,
    Credentials,
    Encoding,
    RetryMax,
    SubscriptionLists,
    Outputs,
}

#[derive(Clone, Copy, ValueEnum)]
enum TargetField {
    Port,
    Transport,
    Credentials,
    Encoding,
    RetryMax,
    SubscriptionLists,
    Outputs,
    Templates,
}

#[derive(Clone, Copy, ValueEnum)]
enum ListField {
    Origin,
    Prefix,
    Outputs,
}

impl SettingField {
    fn key(self) -> &'static str {
        match self {
            Self::Port => "port",
            Self::Transport => "transport",
            Self::Credentials => "credentials",
            Self::Encoding => "encoding",
            Self::RetryMax => "retry_max",
            Self::SubscriptionLists => "subscription_lists",
            Self::Outputs => "outputs",
        }
    }
}

impl TargetField {
    fn key(self) -> &'static str {
        match self {
            Self::Port => "port",
            Self::Transport => "transport",
            Self::Credentials => "credentials",
            Self::Encoding => "encoding",
            Self::RetryMax => "retry_max",
            Self::SubscriptionLists => "subscription_lists",
            Self::Outputs => "outputs",
            Self::Templates => "templates",
        }
    }
}

impl ListField {
    fn key(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Prefix => "prefix",
            Self::Outputs => "outputs",
        }
    }
}

impl SettingsFlags {
    /// Puts what was given into `object`, asking for the password if needed.
    fn apply(&self, object: &mut Fields) -> Result<(), BoxError> {
        if let Some(port) = self.port {
            object.insert("port".to_owned(), port.into());
        }
        if self.username.is_some() || self.password_stdin {
            let username = match &self.username {
                Some(username) => username.clone(),
                None => object
                    .get("credentials")
                    .and_then(|c| c["username"].as_str())
                    .ok_or("--password-stdin needs --username")?
                    .to_owned(),
            };
            let password = password(self.password_stdin)?;
            let account = json!({ "username": username, "password": password });
            object.insert("credentials".to_owned(), account);
        }
        if let Some(encoding) = self.encoding {
            let name = Encoding::from(encoding).as_str_name();
            object.insert("encoding".to_owned(), name.into());
        }
        if let Some(retry_max) = self.retry_max {
            object.insert("retry_max".to_owned(), duration::format(retry_max).into());
        }
        insert_names(object, "subscription_lists", &self.subscription_lists);
        insert_names(object, "outputs", &self.outputs);
        if self.tls.given() {
            object.insert("transport".to_owned(), transport(&self.tls)?);
        }
        Ok(())
    }
}

/// What a subscription list can be given.
#[derive(clap::Args)]
struct ListFlags {
    /// Path to subscribe to, may be repeated
    #[arg(long = "path")]
    paths: Vec<String>,

    /// Schema origin of the paths, such as openconfig
    #[arg(long)]
    origin: Option<String>,

    /// Path the other paths are relative to
    #[arg(long)]
    prefix: Option<String>,

    /// Only receive changes, without the initial state
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    updates_only: Option<bool>,

    /// Output replacing those of the targets, may be repeated
    #[arg(long = "output")]
    outputs: Vec<String>,

    #[command(flatten)]
    mode: ModeFlags,
}

impl ListFlags {
    fn apply(&self, object: &mut Fields) -> Result<(), BoxError> {
        insert_names(object, "paths", &self.paths);
        insert_names(object, "outputs", &self.outputs);
        for (key, value) in [("origin", &self.origin), ("prefix", &self.prefix)] {
            if let Some(value) = value {
                object.insert(key.to_owned(), value.as_str().into());
            }
        }
        if let Some(updates_only) = self.updates_only {
            object.insert("updates_only".to_owned(), updates_only.into());
        }
        if self.mode.given() || !object.contains_key("mode") {
            object.insert("mode".to_owned(), serde_json::to_value(self.mode.mode()?)?);
        }
        Ok(())
    }
}

/// Replaces a list, if any name was given.
fn insert_names(object: &mut Fields, key: &str, names: &[String]) {
    if !names.is_empty() {
        object.insert(key.to_owned(), json!(names));
    }
}

/// The transport as the API reads it. Built by hand around the client key,
/// which the library refuses to serialize in clear.
fn transport(flags: &TlsFlags) -> Result<Value, BoxError> {
    let mut transport = flags.transport()?;
    let identity = match &mut transport {
        Transport::Tls { identity, .. } => identity.take(),
        Transport::Plaintext => None,
    };
    let mut value = serde_json::to_value(transport)?;
    if let Some(identity) = identity {
        let key = identity.key.expose().ok_or("the client key is sealed")?;
        value["tls"]["identity"] = json!({ "certificate": identity.certificate, "key": key });
    }
    Ok(value)
}

/// Reads a password from the standard input, or asks for it without echo.
fn password(from_stdin: bool) -> Result<String, BoxError> {
    let password = if from_stdin {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    } else if io::stdin().is_terminal() {
        rpassword::prompt_password("Password: ")?
    } else {
        return Err("no terminal to ask for the password: use --password-stdin".into());
    };
    if password.is_empty() {
        return Err("the password is empty".into());
    }
    Ok(password)
}

/// One kind of configuration object, as the API and the messages name it.
struct Kind {
    path: &'static str,
    label: &'static str,
}

const TARGETS: Kind = Kind {
    path: "targets",
    label: "target",
};
const TEMPLATES: Kind = Kind {
    path: "templates",
    label: "template",
};
const SUBSCRIPTION_LISTS: Kind = Kind {
    path: "subscription-lists",
    label: "subscription list",
};
const OUTPUTS: Kind = Kind {
    path: "outputs",
    label: "output",
};

struct Objects {
    client: Client,
    kind: Kind,
    json: bool,
}

impl Objects {
    fn new(api: &ApiFlags, kind: Kind) -> Result<Self, BoxError> {
        Ok(Self {
            client: Client::new(api)?,
            kind,
            json: api.json,
        })
    }

    /// Where an object is. Names are checked as they become part of a URL.
    fn path(&self, name: &str) -> Result<String, BoxError> {
        let valid = !matches!(name, "" | "." | "..")
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !valid {
            return Err(
                format!("invalid name {name:?}: use letters, digits, '.', '_' and '-'").into(),
            );
        }
        Ok(format!("/v1/{}/{name}", self.kind.path))
    }

    fn missing(&self, name: &str) -> BoxError {
        format!("no {} named {name}", self.kind.label).into()
    }

    fn done(&self, name: &str, what: &str) -> Result<(), BoxError> {
        render::print(&format!("{} {name} {what}\n", self.kind.label))?;
        Ok(())
    }

    /// Creates the object `build` returns, unless one has this name.
    async fn add(
        &self,
        name: &str,
        build: impl FnOnce() -> Result<Value, BoxError>,
    ) -> Result<(), BoxError> {
        let path = self.path(name)?;
        if self.client.find(&path).await?.is_some() {
            return Err(format!("{} {name} already exists: use set", self.kind.label).into());
        }
        self.client.put(&path, &build()?).await?;
        self.done(name, "added")
    }

    /// Sends back an existing object once `change` has edited it. Secrets come
    /// back hidden, which keeps them.
    async fn set(
        &self,
        name: &str,
        change: impl FnOnce(&mut Value) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let path = self.path(name)?;
        let found = self.client.find(&path).await?;
        let mut object = found.ok_or_else(|| self.missing(name))?;
        let before = object.clone();
        change(&mut object)?;
        if object == before {
            return Err("nothing to change".into());
        }
        self.client.put(&path, &object).await?;
        self.done(name, "changed")
    }

    async fn delete(&self, name: &str) -> Result<(), BoxError> {
        let path = self.path(name)?;
        if self.client.find(&path).await?.is_none() {
            return Err(self.missing(name));
        }
        self.client.delete(&path).await?;
        self.done(name, "deleted")
    }

    async fn show(&self, name: &str, resolved: bool) -> Result<(), BoxError> {
        let mut path = self.path(name)?;
        if resolved {
            path.push_str("/resolved");
        }
        let found = self.client.find(&path).await?;
        let object = found.ok_or_else(|| self.missing(name))?;
        let text = if self.json {
            render::json(&object)
        } else {
            render::object(&object)
        };
        render::print(&text)?;
        Ok(())
    }

    /// Prints every object, with the columns `row` gives after the name.
    async fn list(
        &self,
        titles: &[&str],
        row: impl Fn(&Value) -> Vec<String>,
    ) -> Result<(), BoxError> {
        let all = self.client.get(&format!("/v1/{}", self.kind.path)).await?;
        if self.json {
            render::print(&render::json(&all))?;
            return Ok(());
        }
        let rows: Vec<_> = all
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, object)| std::iter::once(name.clone()).chain(row(object)).collect())
            .collect();
        let titles: Vec<_> = std::iter::once("NAME")
            .chain(titles.iter().copied())
            .collect();
        render::print(&render::table(&titles, &rows))?;
        Ok(())
    }
}

/// The names of a list field, for a table.
fn joined(value: &Value) -> String {
    let names: Vec<_> = value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if names.is_empty() {
        "-".to_owned()
    } else {
        names.join(",")
    }
}

/// The object as fields to edit.
fn fields(object: &mut Value) -> Result<&mut Fields, BoxError> {
    Ok(object
        .as_object_mut()
        .ok_or("unexpected answer of the node")?)
}

pub(crate) async fn target(command: TargetCommand) -> Result<(), BoxError> {
    let objects = Objects::new(&command.api, TARGETS)?;
    match command.action {
        TargetAction::Add {
            name,
            address,
            templates,
            settings,
        } => {
            objects
                .add(&name, || {
                    let mut object = Fields::new();
                    object.insert("address".to_owned(), address.into());
                    insert_names(&mut object, "templates", &templates);
                    settings.apply(&mut object)?;
                    Ok(object.into())
                })
                .await
        }
        TargetAction::Set {
            name,
            address,
            templates,
            settings,
            unset,
        } => {
            objects
                .set(&name, |object| {
                    let object = fields(object)?;
                    for field in unset {
                        object.remove(field.key());
                    }
                    if let Some(address) = address {
                        object.insert("address".to_owned(), address.into());
                    }
                    insert_names(object, "templates", &templates);
                    settings.apply(object)
                })
                .await
        }
        TargetAction::List => {
            objects
                .list(&["ADDRESS", "TEMPLATES", "SUBSCRIPTION LISTS"], |target| {
                    vec![
                        target["address"].as_str().unwrap_or("-").to_owned(),
                        joined(&target["templates"]),
                        joined(&target["subscription_lists"]),
                    ]
                })
                .await
        }
        TargetAction::Show { name, resolved } => objects.show(&name, resolved).await,
        TargetAction::Delete { name } => objects.delete(&name).await,
    }
}

pub(crate) async fn template(command: TemplateCommand) -> Result<(), BoxError> {
    let objects = Objects::new(&command.api, TEMPLATES)?;
    match command.action {
        TemplateAction::Add { name, settings } => {
            objects
                .add(&name, || {
                    let mut object = Fields::new();
                    settings.apply(&mut object)?;
                    Ok(object.into())
                })
                .await
        }
        TemplateAction::Set {
            name,
            settings,
            unset,
        } => {
            objects
                .set(&name, |object| {
                    let object = fields(object)?;
                    for field in unset {
                        object.remove(field.key());
                    }
                    settings.apply(object)
                })
                .await
        }
        TemplateAction::List => {
            objects
                .list(&["USERNAME", "SUBSCRIPTION LISTS", "OUTPUTS"], |template| {
                    vec![
                        template["credentials"]["username"]
                            .as_str()
                            .unwrap_or("-")
                            .to_owned(),
                        joined(&template["subscription_lists"]),
                        joined(&template["outputs"]),
                    ]
                })
                .await
        }
        TemplateAction::Show { name } => objects.show(&name, false).await,
        TemplateAction::Delete { name } => objects.delete(&name).await,
    }
}

pub(crate) async fn subscription_list(command: SubscriptionListCommand) -> Result<(), BoxError> {
    let objects = Objects::new(&command.api, SUBSCRIPTION_LISTS)?;
    match command.action {
        SubscriptionListAction::Add { name, list } => {
            objects
                .add(&name, || {
                    let mut object = Fields::new();
                    list.apply(&mut object)?;
                    Ok(object.into())
                })
                .await
        }
        SubscriptionListAction::Set { name, list, unset } => {
            objects
                .set(&name, |object| {
                    let object = fields(object)?;
                    for field in unset {
                        object.remove(field.key());
                    }
                    list.apply(object)
                })
                .await
        }
        SubscriptionListAction::List => {
            objects
                .list(&["MODE", "PATHS"], |list| {
                    let mode = match &list["mode"] {
                        Value::Object(stream) => match &stream["STREAM"] {
                            Value::Object(mode) => mode.keys().next().cloned().unwrap_or_default(),
                            mode => mode.as_str().unwrap_or("-").to_owned(),
                        },
                        mode => mode.as_str().unwrap_or("-").to_owned(),
                    };
                    vec![mode, joined(&list["paths"])]
                })
                .await
        }
        SubscriptionListAction::Show { name } => objects.show(&name, false).await,
        SubscriptionListAction::Delete { name } => objects.delete(&name).await,
    }
}

pub(crate) async fn output(command: OutputCommand) -> Result<(), BoxError> {
    let objects = Objects::new(&command.api, OUTPUTS)?;
    let value = |kind: OutputType| match kind {
        OutputType::Stdout => Value::from("stdout"),
    };
    match command.action {
        OutputAction::Add { name, kind } => objects.add(&name, || Ok(value(kind))).await,
        OutputAction::Set { name, kind } => {
            objects
                .set(&name, |object| {
                    *object = value(kind);
                    Ok(())
                })
                .await
        }
        OutputAction::List => {
            objects
                .list(&["TYPE"], |output| {
                    vec![output.as_str().unwrap_or("-").to_owned()]
                })
                .await
        }
        OutputAction::Show { name } => objects.show(&name, false).await,
        OutputAction::Delete { name } => objects.delete(&name).await,
    }
}

pub(crate) async fn status(command: StatusCommand) -> Result<(), BoxError> {
    let status = Client::new(&command.api)?.get("/v1/status").await?;
    let text = if command.api.json {
        render::json(&status)
    } else {
        render::status(&status)
    };
    render::print(&text)?;
    Ok(())
}

//! The commands which read and change the configuration of a node, through its
//! API.

mod client;
pub(crate) mod flags;
mod render;

use astrawl::BoxError;
use std::io::{self, BufRead, IsTerminal};
use std::marker::PhantomData;
use std::time::Duration;

use astrawl::config::{Object, Output, Settings, SubscriptionList, Target, is_valid_name};
use astrawl::duration;
use astrawl::proto::gnmi::Encoding;
use astrawl::store::StoreError;
use clap::{Subcommand, ValueEnum};
use hyper::header;
use serde_json::{Map, Value, json};

use client::{ApiFlags, Found, Node, Written};
use flags::{EncodingArg, ModeFlags, TlsFlags};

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

/// Removes the named settings, whose keys are the flag names with underscores.
fn remove<F: ValueEnum>(object: &mut Fields, fields: &[F]) {
    for value in fields.iter().filter_map(ValueEnum::to_possible_value) {
        object.remove(&value.get_name().replace('-', "_"));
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
            let transport = self.tls.merge(object.get("transport"))?;
            object.insert("transport".to_owned(), transport);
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

struct Objects<T> {
    node: Node,
    json: bool,
    kind: PhantomData<T>,
}

impl<T: Object> Objects<T> {
    fn new(api: &ApiFlags) -> Result<Self, BoxError> {
        Ok(Self {
            node: Node::new(api)?,
            json: api.json,
            kind: PhantomData,
        })
    }

    /// Where an object is. Names are checked as they become part of a URL.
    fn path(&self, name: &str) -> Result<String, BoxError> {
        if !is_valid_name(name) {
            let error = StoreError::InvalidName(name.to_owned());
            return Err(error.into());
        }
        Ok(format!("/v1/{}/{name}", T::PATH))
    }

    fn missing(&self, name: &str) -> BoxError {
        format!("no {} named {name}", T::LABEL).into()
    }

    fn done(&self, name: &str, what: &str) -> Result<(), BoxError> {
        render::print(&format!("{} {name} {what}\n", T::LABEL))?;
        Ok(())
    }

    /// Creates the object `build` returns, unless one has this name.
    async fn add(
        &self,
        name: &str,
        build: impl FnOnce(&mut Value) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let path = self.path(name)?;
        let exists = || format!("{} {name} already exists: use set", T::LABEL);
        // Before building, which may ask for a password.
        if self.node.find(&path).await?.is_some() {
            return Err(exists().into());
        }
        let mut object = Value::Object(Fields::new());
        build(&mut object)?;
        let headers = [(header::IF_NONE_MATCH, "*")];
        match self.node.put(&path, &object, &headers).await? {
            Written::Done => self.done(name, "added"),
            Written::Stale => Err(exists().into()),
        }
    }

    /// Sends back an existing object once `change` has edited it. Secrets come
    /// back hidden, which keeps them.
    async fn set(
        &self,
        name: &str,
        change: impl FnOnce(&mut Value) -> Result<(), BoxError>,
    ) -> Result<(), BoxError> {
        let path = self.path(name)?;
        let found = self.node.find(&path).await?;
        let Found { etag, mut body } = found.ok_or_else(|| self.missing(name))?;
        let before = body.clone();
        change(&mut body)?;
        if body == before {
            return Err("nothing to change".into());
        }
        let etag = etag.ok_or("the node gave no version")?;
        let headers = [(header::IF_MATCH, etag.as_str())];
        match self.node.put(&path, &body, &headers).await? {
            Written::Done => self.done(name, "changed"),
            Written::Stale => {
                Err(format!("{} {name} changed meanwhile: try again", T::LABEL).into())
            }
        }
    }

    async fn delete(&self, name: &str) -> Result<(), BoxError> {
        if !self.node.delete(&self.path(name)?).await? {
            return Err(self.missing(name));
        }
        self.done(name, "deleted")
    }

    async fn show(&self, name: &str, resolved: bool) -> Result<(), BoxError> {
        let mut path = self.path(name)?;
        if resolved {
            path.push_str("/resolved");
        }
        let found = self.node.find(&path).await?;
        let object = found.ok_or_else(|| self.missing(name))?.body;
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
        let all = self.node.get(&format!("/v1/{}", T::PATH)).await?;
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

/// Edits the fields of an object, for the kinds which have some.
fn fields(
    edit: impl FnOnce(&mut Fields) -> Result<(), BoxError>,
) -> impl FnOnce(&mut Value) -> Result<(), BoxError> {
    |object| {
        edit(
            object
                .as_object_mut()
                .ok_or("unexpected answer of the node")?,
        )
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

pub(crate) async fn target(command: TargetCommand) -> Result<(), BoxError> {
    let objects = Objects::<Target>::new(&command.api)?;
    match command.action {
        TargetAction::Add {
            name,
            address,
            templates,
            settings,
        } => {
            objects
                .add(
                    &name,
                    fields(|object| {
                        object.insert("address".to_owned(), address.into());
                        insert_names(object, "templates", &templates);
                        settings.apply(object)
                    }),
                )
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
                .set(
                    &name,
                    fields(|object| {
                        remove(object, &unset);
                        if let Some(address) = address {
                            object.insert("address".to_owned(), address.into());
                        }
                        insert_names(object, "templates", &templates);
                        settings.apply(object)
                    }),
                )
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
    let objects = Objects::<Settings>::new(&command.api)?;
    match command.action {
        TemplateAction::Add { name, settings } => {
            objects
                .add(&name, fields(|object| settings.apply(object)))
                .await
        }
        TemplateAction::Set {
            name,
            settings,
            unset,
        } => {
            objects
                .set(
                    &name,
                    fields(|object| {
                        remove(object, &unset);
                        settings.apply(object)
                    }),
                )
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
    let objects = Objects::<SubscriptionList>::new(&command.api)?;
    match command.action {
        SubscriptionListAction::Add { name, list } => {
            objects
                .add(&name, fields(|object| list.apply(object)))
                .await
        }
        SubscriptionListAction::Set { name, list, unset } => {
            objects
                .set(
                    &name,
                    fields(|object| {
                        remove(object, &unset);
                        list.apply(object)
                    }),
                )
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
    let objects = Objects::<Output>::new(&command.api)?;
    let write = |kind: OutputType| {
        move |object: &mut Value| {
            *object = match kind {
                OutputType::Stdout => Value::from("stdout"),
            };
            Ok(())
        }
    };
    match command.action {
        OutputAction::Add { name, kind } => objects.add(&name, write(kind)).await,
        OutputAction::Set { name, kind } => objects.set(&name, write(kind)).await,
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
    let status = Node::new(&command.api)?.get("/v1/status").await?;
    let text = if command.api.json {
        render::json(&status)
    } else {
        render::status(&status)
    };
    render::print(&text)?;
    Ok(())
}

//! The inheritance and reference rules of the configuration.

use std::collections::BTreeSet;
use std::time::Duration;

use astrawl::config::{
    Config, Mode, Name, Output, ResolveError, Secret, Settings, Subscription, Target,
};
use astrawl::connect::Transport;
use astrawl::path;
use astrawl::proto::gnmi::Encoding;

fn names(list: &[&str]) -> BTreeSet<Name> {
    list.iter().map(|&s| s.to_owned()).collect()
}

fn subscription(outputs: &[&str]) -> Subscription {
    Subscription {
        paths: vec!["/interfaces".to_owned()],
        origin: None,
        prefix: None,
        mode: Mode::Sample {
            interval: Duration::from_secs(10),
            suppress_redundant: false,
            heartbeat: None,
        },
        updates_only: false,
        outputs: names(outputs),
    }
}

/// A target `leaf` inheriting from the templates `access` and `collect`.
fn config() -> Config {
    let access = Settings {
        port: Some(57400),
        username: Some("admin".to_owned()),
        password: Some(Secret::new("template-password")),
        ..Default::default()
    };
    let collect = Settings {
        subscriptions: names(&["interfaces", "events"]),
        outputs: names(&["metrics"]),
        ..Default::default()
    };
    let target = Target {
        address: "leaf1".to_owned(),
        templates: vec!["access".to_owned(), "collect".to_owned()],
        settings: Settings::default(),
    };
    Config {
        templates: [
            ("access".to_owned(), access),
            ("collect".to_owned(), collect),
        ]
        .into(),
        targets: [("leaf".to_owned(), target)].into(),
        subscriptions: [
            ("interfaces".to_owned(), subscription(&[])),
            ("events".to_owned(), subscription(&["logs"])),
        ]
        .into(),
        outputs: [
            ("metrics".to_owned(), Output::Stdout),
            ("logs".to_owned(), Output::Stdout),
        ]
        .into(),
    }
}

fn target(config: &mut Config) -> &mut Target {
    config.targets.get_mut("leaf").unwrap()
}

fn template<'a>(config: &'a mut Config, name: &str) -> &'a mut Settings {
    config.templates.get_mut(name).unwrap()
}

#[test]
fn settings_come_from_every_template() {
    let resolved = config().resolve("leaf").unwrap();

    assert_eq!(resolved.address, "leaf1:57400");
    assert_eq!(resolved.credentials.unwrap().username, "admin");
    assert_eq!(resolved.encoding, Encoding::Proto);
    assert_eq!(resolved.subscriptions.len(), 2);
}

#[test]
fn lists_add_up_without_duplicates() {
    let mut config = config();
    config
        .subscriptions
        .insert("bgp".to_owned(), subscription(&[]));
    target(&mut config).settings.subscriptions = names(&["bgp", "interfaces"]);

    let resolved = config.resolve("leaf").unwrap();

    let collected: Vec<_> = resolved.subscriptions.iter().map(|s| &s.name).collect();
    assert_eq!(collected, ["bgp", "events", "interfaces"]);
}

#[test]
fn subscription_outputs_replace_those_of_the_target() {
    let resolved = config().resolve("leaf").unwrap();

    // Sorted by name: `events`, then `interfaces`.
    assert_eq!(resolved.subscriptions[0].outputs, names(&["logs"]));
    assert_eq!(resolved.subscriptions[1].outputs, names(&["metrics"]));
}

#[test]
fn templates_must_agree_unless_the_target_decides() {
    let mut config = config();
    template(&mut config, "access").encoding = Some(Encoding::Proto);
    template(&mut config, "collect").encoding = Some(Encoding::JsonIetf);

    assert_eq!(
        config.resolve("leaf").unwrap_err(),
        ResolveError::Conflict {
            setting: "encoding",
            templates: ["access".to_owned(), "collect".to_owned()],
        }
    );

    target(&mut config).settings.encoding = Some(Encoding::Json);
    assert_eq!(config.resolve("leaf").unwrap().encoding, Encoding::Json);
}

#[test]
fn templates_setting_the_same_value_do_not_conflict() {
    let mut config = config();
    template(&mut config, "collect").port = Some(57400);

    assert!(config.resolve("leaf").is_ok());
}

#[test]
fn the_target_overrides_its_templates() {
    let mut config = config();
    target(&mut config).settings.password = Some(Secret::new("own-password"));

    let credentials = config.resolve("leaf").unwrap().credentials.unwrap();

    assert_eq!(credentials.password, "own-password");
}

#[test]
fn references_must_exist() {
    let missing = |kind, name: &str| ResolveError::Missing {
        kind,
        name: name.to_owned(),
    };

    let mut broken = config();
    broken.templates.remove("access");
    assert_eq!(
        broken.resolve("leaf").unwrap_err(),
        missing("template", "access")
    );

    let mut broken = config();
    broken.subscriptions.remove("events");
    assert_eq!(
        broken.resolve("leaf").unwrap_err(),
        missing("subscription", "events")
    );

    let mut broken = config();
    broken.outputs.remove("logs");
    assert_eq!(
        broken.resolve("leaf").unwrap_err(),
        missing("output", "logs")
    );
}

#[test]
fn every_subscription_needs_an_output() {
    let mut config = config();
    template(&mut config, "collect").outputs.clear();

    assert_eq!(
        config.resolve("leaf").unwrap_err(),
        ResolveError::NoOutput("interfaces".to_owned())
    );
}

#[test]
fn a_target_must_collect_something() {
    let mut config = config();
    template(&mut config, "collect").subscriptions.clear();

    assert_eq!(
        config.resolve("leaf").unwrap_err(),
        ResolveError::NoSubscription
    );
}

#[test]
fn credentials_are_complete_and_never_in_plaintext() {
    let mut incomplete = config();
    template(&mut incomplete, "access").password = None;
    assert_eq!(
        incomplete.resolve("leaf").unwrap_err(),
        ResolveError::IncompleteCredentials
    );

    let mut plaintext = config();
    target(&mut plaintext).settings.transport = Some(Transport::Plaintext);
    assert_eq!(
        plaintext.resolve("leaf").unwrap_err(),
        ResolveError::CredentialsInPlaintext
    );
}

#[test]
fn the_origin_goes_on_the_prefix_when_there_is_one() {
    let mut config = config();
    let interfaces = config.subscriptions.get_mut("interfaces").unwrap();
    interfaces.origin = Some("openconfig".to_owned());

    let resolved = config.resolve("leaf").unwrap();
    assert_eq!(resolved.subscriptions[1].paths[0].origin, "openconfig");

    let interfaces = config.subscriptions.get_mut("interfaces").unwrap();
    interfaces.prefix = Some("/network".to_owned());

    let resolved = config.resolve("leaf").unwrap();
    let subscription = &resolved.subscriptions[1];
    let prefix = subscription.prefix.as_ref().unwrap();
    assert_eq!(prefix.origin, "openconfig");
    assert_eq!(path::format(&prefix.elem), "/network");
    assert_eq!(subscription.paths[0].origin, "");
}

#[test]
fn invalid_subscriptions_are_reported() {
    let mut config = config();
    config.subscriptions.get_mut("events").unwrap().paths = vec!["/a[".to_owned()];

    let error = config.resolve("leaf").unwrap_err();

    assert!(
        matches!(&error, ResolveError::InvalidSubscription { name, .. } if name == "events"),
        "{error}"
    );
}

#[test]
fn secrets_are_not_printed() {
    let printed = format!("{:?}", config());

    assert!(!printed.contains("template-password"), "{printed}");
}

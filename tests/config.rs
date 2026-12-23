//! The inheritance and reference rules of the configuration.

use std::collections::BTreeSet;
use std::time::Duration;

use astrawl::config::{
    Account, Config, Mode, Name, Output, ResolveError, Secret, Settings, SubscriptionList,
    SubscriptionMode, Target,
};
use astrawl::connect::Transport;
use astrawl::path;
use astrawl::proto::gnmi::Encoding;

fn names(list: &[&str]) -> BTreeSet<Name> {
    list.iter().map(|&s| s.to_owned()).collect()
}

fn subscription_list(outputs: &[&str]) -> SubscriptionList {
    SubscriptionList {
        paths: vec!["/interfaces".to_owned()],
        origin: None,
        prefix: None,
        mode: Mode::Stream(SubscriptionMode::Sample {
            sample_interval: Duration::from_secs(10),
            suppress_redundant: false,
            heartbeat_interval: None,
        }),
        updates_only: false,
        outputs: names(outputs),
    }
}

fn account(username: &str, password: &str) -> Account {
    Account {
        username: username.to_owned(),
        password: Secret::new(password),
    }
}

/// A target `leaf` inheriting from the templates `access` and `collect`.
fn config() -> Config {
    let access = Settings {
        port: Some(57400),
        credentials: Some(account("admin", "template-password")),
        ..Default::default()
    };
    let collect = Settings {
        subscription_lists: names(&["interfaces", "events"]),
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
        subscription_lists: [
            ("interfaces".to_owned(), subscription_list(&[])),
            ("events".to_owned(), subscription_list(&["logs"])),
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
    assert_eq!(resolved.subscription_lists.len(), 2);
}

#[test]
fn lists_add_up_without_duplicates() {
    let mut config = config();
    config
        .subscription_lists
        .insert("bgp".to_owned(), subscription_list(&[]));
    target(&mut config).settings.subscription_lists = names(&["bgp", "interfaces"]);

    let resolved = config.resolve("leaf").unwrap();

    let collected: Vec<_> = resolved
        .subscription_lists
        .iter()
        .map(|s| &s.name)
        .collect();
    assert_eq!(collected, ["bgp", "events", "interfaces"]);
}

#[test]
fn subscription_outputs_replace_those_of_the_target() {
    let resolved = config().resolve("leaf").unwrap();

    // Sorted by name: `events`, then `interfaces`.
    assert_eq!(resolved.subscription_lists[0].outputs, names(&["logs"]));
    assert_eq!(resolved.subscription_lists[1].outputs, names(&["metrics"]));
}

#[test]
fn templates_must_agree_unless_the_target_decides() {
    let mut config = config();
    template(&mut config, "access").encoding = Some(Encoding::Proto);
    template(&mut config, "collect").encoding = Some(Encoding::JsonIetf);

    // Reported, so that writing it is refused, but the first template wins.
    let conflict = ResolveError::Conflict {
        setting: "encoding",
        templates: ["access".to_owned(), "collect".to_owned()],
    };
    let resolved = config.resolve("leaf").unwrap();
    assert_eq!(resolved.encoding, Encoding::Proto);
    assert_eq!(resolved.conflicts, std::slice::from_ref(&conflict));
    assert!(config.problems().iter().any(|p| p.error == conflict));

    target(&mut config).templates.reverse();
    assert_eq!(config.resolve("leaf").unwrap().encoding, Encoding::JsonIetf);

    target(&mut config).settings.encoding = Some(Encoding::Json);
    let resolved = config.resolve("leaf").unwrap();
    assert_eq!(resolved.encoding, Encoding::Json);
    assert!(resolved.conflicts.is_empty());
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
    target(&mut config).settings.credentials = Some(account("own", "own-password"));

    let credentials = config.resolve("leaf").unwrap().credentials.unwrap();

    assert_eq!(credentials.username, "own");
    assert_eq!(credentials.password.expose(), Some("own-password"));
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
    broken.subscription_lists.remove("events");
    assert_eq!(
        broken.resolve("leaf").unwrap_err(),
        missing("subscription list", "events")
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
    template(&mut config, "collect").subscription_lists.clear();

    assert_eq!(
        config.resolve("leaf").unwrap_err(),
        ResolveError::NoSubscriptionList
    );
}

#[test]
fn credentials_are_never_sent_in_plaintext() {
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
    let interfaces = config.subscription_lists.get_mut("interfaces").unwrap();
    interfaces.origin = Some("openconfig".to_owned());

    let resolved = config.resolve("leaf").unwrap();
    assert_eq!(resolved.subscription_lists[1].paths[0].origin, "openconfig");

    let interfaces = config.subscription_lists.get_mut("interfaces").unwrap();
    interfaces.prefix = Some("/network".to_owned());

    let resolved = config.resolve("leaf").unwrap();
    let subscription_list = &resolved.subscription_lists[1];
    let prefix = subscription_list.prefix.as_ref().unwrap();
    assert_eq!(prefix.origin, "openconfig");
    assert_eq!(path::format(&prefix.elem), "/network");
    assert_eq!(subscription_list.paths[0].origin, "");
}

#[test]
fn invalid_subscriptions_are_reported() {
    let mut config = config();
    config.subscription_lists.get_mut("events").unwrap().paths = vec!["/a[".to_owned()];

    let error = config.resolve("leaf").unwrap_err();

    assert!(
        matches!(&error, ResolveError::InvalidSubscriptionList { name, .. } if name == "events"),
        "{error}"
    );
}

#[test]
fn secrets_are_not_printed() {
    let printed = format!("{:?}", config());

    assert!(!printed.contains("template-password"), "{printed}");
}

#[test]
fn what_has_a_default_can_be_left_out() {
    let settings: Settings = serde_json::from_str(r#"{"transport": {"tls": {}}}"#).unwrap();
    assert_eq!(settings.transport, Some(astrawl::defaults::TRANSPORT));

    let mode: Mode = serde_json::from_str(r#"{"STREAM": {"SAMPLE": {}}}"#).unwrap();
    assert_eq!(
        mode,
        Mode::Stream(SubscriptionMode::Sample {
            sample_interval: Duration::from_secs(10),
            suppress_redundant: false,
            heartbeat_interval: None,
        })
    );
}

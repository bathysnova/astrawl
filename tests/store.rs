//! The configuration saved on disk.

mod support;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use astrawl::config::{
    Account, Config, Mode, Name, Output, Secret, Settings, SubscriptionList, SubscriptionMode,
    Target,
};
use astrawl::connect::{ClientIdentity, Transport, Verification};
use astrawl::proto::gnmi::Encoding;
use astrawl::store::{Store, StoreError};
use serde_json::Value;
use support::directory::Directory;

fn names(names: &[&str]) -> BTreeSet<Name> {
    names.iter().map(|&n| n.to_owned()).collect()
}

/// A target using every kind of object, setting and secret.
fn fill(config: &mut Config) {
    let pem = rcgen::generate_simple_self_signed(["client".to_owned()]).expect("certificate");
    let identity = ClientIdentity {
        certificate: pem.cert.pem(),
        key: Secret::new(pem.signing_key.serialize_pem()),
    };
    config.outputs.insert("stdout".to_owned(), Output::Stdout);
    config.subscription_lists.insert(
        "system".to_owned(),
        SubscriptionList {
            paths: vec!["/system".to_owned()],
            origin: Some("openconfig".to_owned()),
            prefix: None,
            mode: Mode::Stream(SubscriptionMode::Sample {
                sample_interval: Duration::from_millis(500),
                suppress_redundant: true,
                heartbeat_interval: Some(Duration::from_secs(60)),
            }),
            updates_only: true,
            outputs: BTreeSet::new(),
        },
    );
    config.templates.insert(
        "lab".to_owned(),
        Settings {
            transport: Some(Transport::Tls {
                verification: Verification::Authority(pem.cert.pem()),
                server_name: None,
                identity: Some(identity),
            }),
            credentials: Some(Account {
                username: "admin".to_owned(),
                password: Secret::new("secret-password"),
            }),
            encoding: Some(Encoding::JsonIetf),
            retry_max: Some(Duration::from_secs(30)),
            outputs: names(&["stdout"]),
            ..Default::default()
        },
    );
    config.targets.insert(
        "leaf".to_owned(),
        Target {
            address: "leaf.example".to_owned(),
            templates: vec!["lab".to_owned()],
            settings: Settings {
                port: Some(57400),
                subscription_lists: names(&["system"]),
                ..Default::default()
            },
        },
    );
}

fn filled(directory: &Directory) -> Store {
    let mut store = directory.open();
    store.update(fill).expect("a valid configuration");
    store
}

#[test]
fn the_configuration_survives_a_restart() {
    let directory = Directory::new();
    let before = filled(&directory).config().clone();

    let store = directory.open();

    assert_eq!(store.config().templates, before.templates);
    assert_eq!(store.config().targets, before.targets);
    assert_eq!(store.config().subscription_lists, before.subscription_lists);
    assert_eq!(store.config().outputs, before.outputs);
}

#[test]
fn secrets_are_never_written_in_clear() {
    let directory = Directory::new();
    filled(&directory);

    let saved = directory.saved();

    assert!(saved.contains("sealed"));
    assert!(!saved.contains("secret-password"));
    assert!(!saved.contains("PRIVATE KEY"));
    let secret = Secret::new("secret-password");
    assert!(serde_json::to_string(&secret).is_err());
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_files() {
    use std::os::unix::fs::PermissionsExt;

    let directory = Directory::new();
    filled(&directory);

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&directory.0), 0o700);
    assert_eq!(mode(&directory.0.join("config.json")), 0o600);
    assert_eq!(mode(&directory.0.join("key")), 0o600);
}

#[test]
fn a_change_which_breaks_something_is_refused_entirely() {
    let directory = Directory::new();
    let mut store = filled(&directory);
    let saved = directory.saved();

    // The template provides the outputs and the credentials of the target.
    let error = store
        .update(|config| {
            config.templates.clear();
            config.outputs.insert("other".to_owned(), Output::Stdout);
        })
        .unwrap_err();

    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    assert!(error.to_string().contains("target leaf"), "{error}");
    assert_eq!(directory.saved(), saved);
    assert!(store.config().templates.contains_key("lab"));
    assert!(!store.config().outputs.contains_key("other"));
}

#[test]
fn an_unused_object_cannot_hold_a_broken_reference() {
    let directory = Directory::new();
    let mut store = filled(&directory);

    let error = store
        .update(|config| {
            let template = Settings {
                subscription_lists: names(&["ghost"]),
                ..Default::default()
            };
            config.templates.insert("unused".to_owned(), template);
        })
        .unwrap_err();

    assert!(error.to_string().contains("ghost"), "{error}");
}

#[test]
fn names_are_restricted() {
    let directory = Directory::new();
    let mut store = directory.open();

    for name in ["", "a b", "a/b"] {
        let result = store.update(|config| {
            config.outputs.insert(name.to_owned(), Output::Stdout);
        });
        assert!(matches!(result, Err(StoreError::InvalidName(_))), "{name}");
    }
}

#[test]
fn removed_objects_leave_a_tombstone_and_only_changes_get_a_new_version() {
    let directory = Directory::new();
    let mut store = filled(&directory);
    let version = |kind: &str, name: &str| directory.object(kind, name)["version"].as_u64();
    let output = version("outputs", "stdout");
    let target = version("targets", "leaf");

    store.update(|config| config.targets.clear()).unwrap();

    let removed = directory.object("targets", "leaf");
    assert!(removed["value"].is_null());
    assert!(removed["version"].as_u64() > target);
    assert_eq!(version("outputs", "stdout"), output);
    drop(store);
    assert!(directory.open().config().targets.is_empty());
}

#[test]
fn a_lost_or_foreign_key_is_not_replaced() {
    let directory = Directory::new();
    filled(&directory);
    let other = Directory::new();
    filled(&other);
    let key = directory.0.join("key");

    fs::copy(other.0.join("key"), &key).unwrap();
    let result = Store::open(&directory.0, None);
    assert!(matches!(result, Err(StoreError::WrongKey)));

    fs::remove_file(&key).unwrap();
    let result = Store::open(&directory.0, None);
    assert!(matches!(result, Err(StoreError::MissingKey(_))));
    assert!(!key.exists());
}

#[test]
fn the_key_can_be_kept_elsewhere() {
    let directory = Directory::new();
    let elsewhere = Directory::new();
    fs::create_dir_all(&elsewhere.0).unwrap();
    let key = elsewhere.0.join("key");

    let mut store = Store::open(&directory.0, Some(&key)).unwrap();
    store.update(fill).unwrap();
    drop(store);

    assert!(key.exists());
    assert!(!directory.0.join("key").exists());
    Store::open(&directory.0, Some(&key)).unwrap();
}

#[test]
fn a_directory_has_a_single_user() {
    let directory = Directory::new();
    let _store = directory.open();

    let result = Store::open(&directory.0, None);

    assert!(matches!(result, Err(StoreError::Locked(_))));
}

#[test]
fn another_format_is_refused() {
    let directory = Directory::new();
    filled(&directory);
    let saved = directory.saved().replace("\"format\": 2", "\"format\": 3");
    fs::write(directory.0.join("config.json"), saved).unwrap();

    let result = Store::open(&directory.0, None);

    assert!(matches!(result, Err(StoreError::UnsupportedFormat(3))));
}

#[test]
fn objects_are_written_with_protobuf_names() {
    let directory = Directory::new();
    filled(&directory);

    let list = directory.object("subscription_lists", "system")["value"].clone();
    let expected: Value = serde_json::json!({
        "paths": ["/system"],
        "origin": "openconfig",
        "mode": {"STREAM": {"SAMPLE": {
            "sample_interval": 500_000_000,
            "suppress_redundant": true,
            "heartbeat_interval": 60_000_000_000_u64,
        }}},
        "updates_only": true,
    });
    assert_eq!(list, expected);
    let template = directory.object("templates", "lab")["value"].clone();
    assert_eq!(template["encoding"], "JSON_IETF");
}

#[test]
fn durations_written_by_hand_are_accepted() {
    let settings: Settings = serde_json::from_str(r#"{"retry_max": "1m30s"}"#).unwrap();

    assert_eq!(settings.retry_max, Some(Duration::from_secs(90)));
}

#[test]
fn an_empty_change_writes_nothing() {
    let directory = Directory::new();
    let mut store = directory.open();

    store.update(|_| {}).unwrap();

    assert!(!directory.0.join("config.json").exists());
}

#[test]
fn a_secret_moved_elsewhere_does_not_open() {
    let directory = Directory::new();
    filled(&directory);
    let mut saved: Value = serde_json::from_str(&directory.saved()).unwrap();
    let account = saved["templates"]["lab"]["value"]["credentials"].clone();
    saved["targets"]["leaf"]["value"]["credentials"] = account;
    fs::write(directory.0.join("config.json"), saved.to_string()).unwrap();

    let result = Store::open(&directory.0, None);

    assert!(matches!(result, Err(StoreError::WrongKey)));
}

#[test]
fn settings_which_cannot_work_are_refused() {
    let directory = Directory::new();
    let mut store = filled(&directory);
    let authority = |pem: &str| Transport::Tls {
        verification: Verification::Authority(pem.to_owned()),
        server_name: None,
        identity: None,
    };
    let template = |change: fn(&mut Settings)| {
        move |config: &mut Config| {
            let mut settings = Settings::default();
            change(&mut settings);
            config.templates.insert("unused".to_owned(), settings);
        }
    };

    for transport in [authority(""), authority("garbage")] {
        let result = store.update(|config| {
            config.templates.get_mut("lab").unwrap().transport = Some(transport);
        });
        assert!(matches!(result, Err(StoreError::Invalid(_))));
    }
    for change in [
        |s: &mut Settings| s.retry_max = Some(Duration::ZERO),
        |s: &mut Settings| s.port = Some(0),
    ] {
        let result = store.update(template(change));
        assert!(matches!(result, Err(StoreError::Invalid(_))));
    }
    let result = store.update(|config| {
        let mut list = config.subscription_lists["system"].clone();
        list.paths.clear();
        config.subscription_lists.insert("unused".to_owned(), list);
    });
    assert!(matches!(result, Err(StoreError::Invalid(_))));
    let result = store.update(|config| {
        config.outputs.insert("..".to_owned(), Output::Stdout);
    });
    assert!(matches!(result, Err(StoreError::InvalidName(_))));
}

#[test]
fn a_broken_target_can_be_repaired_but_not_broken_further() {
    let directory = Directory::new();
    filled(&directory);
    // As concurrent changes on two nodes could leave it: two things wrong.
    let mut saved: Value = serde_json::from_str(&directory.saved()).unwrap();
    let target = &mut saved["targets"]["leaf"]["value"];
    target["address"] = "leaf.example:1".into();
    target["port"] = 0.into();
    target["templates"] = serde_json::json!([]);
    fs::write(directory.0.join("config.json"), saved.to_string()).unwrap();
    let mut store = directory.open();

    let result = store.update(|config| {
        let settings = &mut config.targets.get_mut("leaf").unwrap().settings;
        settings.subscription_lists.clear();
    });
    assert!(matches!(result, Err(StoreError::Invalid(_))));

    store
        .update(|config| config.targets.get_mut("leaf").unwrap().settings.port = None)
        .expect("repairing one problem");
}

#[test]
fn a_secret_written_by_hand_is_refused() {
    let directory = Directory::new();
    filled(&directory);
    let mut saved: Value = serde_json::from_str(&directory.saved()).unwrap();
    saved["templates"]["lab"]["value"]["credentials"]["password"] = "typed".into();
    fs::write(directory.0.join("config.json"), saved.to_string()).unwrap();

    let result = Store::open(&directory.0, None);

    assert!(matches!(result, Err(StoreError::Corrupted(..))));
}

#[test]
fn disagreeing_templates_cannot_be_written() {
    let directory = Directory::new();
    let mut store = filled(&directory);

    let result = store.update(|config| {
        let other = Settings {
            encoding: Some(Encoding::Proto),
            ..Default::default()
        };
        config.templates.insert("other".to_owned(), other);
        let target = config.targets.get_mut("leaf").unwrap();
        target.templates.push("other".to_owned());
    });

    assert!(matches!(result, Err(StoreError::Invalid(_))));
}

#[test]
fn everything_wrong_is_found_so_that_repairs_go_one_at_a_time() {
    let directory = Directory::new();
    drop(filled(&directory));
    // As concurrent deletions on two nodes could leave it.
    let mut saved: Value = serde_json::from_str(&directory.saved()).unwrap();
    saved["subscription_lists"]["system"]["value"]["paths"] = serde_json::json!(["/a[", "/b["]);
    saved["subscription_lists"]["system"]["value"]["outputs"] = serde_json::json!(["gone", "lost"]);
    std::fs::write(directory.0.join("config.json"), saved.to_string()).unwrap();
    let mut store = directory.open();

    store
        .update(|config| {
            config.outputs.insert("gone".to_owned(), Output::Stdout);
        })
        .expect("one missing output repaired");
    store
        .update(|config| {
            let list = config.subscription_lists.get_mut("system").unwrap();
            list.paths = vec!["/a".to_owned(), "/b[".to_owned()];
        })
        .expect("one path repaired");
}

//! Renders notifications as JSON lines.

use std::borrow::Cow;
use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde_json::{Value, json};

use crate::collect::TargetNotification;
use crate::path;
use crate::proto::gnmi::{Encoding, Path, PathElem, Update, typed_value::Value as Typed};

/// Writes one JSON object per line for each update and deletion of a
/// notification, then flushes.
///
/// Every line holds the configured target as `source`, the `subscription_list`, the
/// device `timestamp` in nanoseconds and the full `path`, plus `target` and
/// `origin` when the device sets them. Updates carry `value`, deletions carry
/// `"deleted": true`.
pub fn write_json(out: &mut impl io::Write, item: &TargetNotification) -> io::Result<()> {
    let Some(notification) = &item.notification else {
        return Ok(());
    };
    let prefix = notification.prefix.as_ref();

    for deleted in &notification.delete {
        write_line(out, item, notification.timestamp, prefix, deleted, None)?;
    }
    for update in &notification.update {
        let Some(updated) = &update.path else {
            continue;
        };
        let value = Some(update_value(update));
        write_line(out, item, notification.timestamp, prefix, updated, value)?;
    }
    out.flush()
}

/// One line. Borrows what it can, as this runs for every update. Its fields are
/// in alphabetical order.
#[derive(Serialize)]
struct Line<'a> {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'a str>,
    path: String,
    source: &'a str,
    subscription_list: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    timestamp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
}

/// Writes an update, or a deletion without `value`.
fn write_line(
    out: &mut impl io::Write,
    item: &TargetNotification,
    timestamp: i64,
    prefix: Option<&Path>,
    path: &Path,
    value: Option<Value>,
) -> io::Result<()> {
    let origin = [Some(path), prefix]
        .into_iter()
        .flatten()
        .map(|p| p.origin.as_str())
        .find(|o| !o.is_empty());
    let elems: Vec<_> = prefix
        .into_iter()
        .chain([path])
        .flat_map(elements)
        .collect();
    let line = Line {
        source: &item.target,
        subscription_list: &item.subscription_list,
        timestamp,
        target: prefix.map(|p| p.target.as_str()).filter(|t| !t.is_empty()),
        origin,
        path: path::format(elems.iter().map(|e| e.as_ref())),
        deleted: value.is_none(),
        value,
    };
    serde_json::to_writer(&mut *out, &line)?;
    out.write_all(b"\n")
}

/// The elements of a path. Older devices send them as strings in `element`.
#[allow(deprecated)]
fn elements(path: &Path) -> Vec<Cow<'_, PathElem>> {
    if !path.elem.is_empty() {
        return path.elem.iter().map(Cow::Borrowed).collect();
    }
    path.element
        .iter()
        .map(|name| {
            Cow::Owned(PathElem {
                name: name.clone(),
                ..Default::default()
            })
        })
        .collect()
}

/// The value of an update, which older devices send in `value`.
#[allow(deprecated)]
fn update_value(update: &Update) -> Value {
    if let Some(value) = update.val.as_ref().and_then(|v| v.value.as_ref()) {
        return to_json(value);
    }
    let Some(old) = &update.value else {
        return Value::Null;
    };
    match Encoding::try_from(old.r#type) {
        Ok(Encoding::Json | Encoding::JsonIetf) => from_json(&old.value),
        Ok(Encoding::Ascii) => String::from_utf8_lossy(&old.value).into(),
        _ => STANDARD.encode(&old.value).into(),
    }
}

/// A device sending invalid JSON should not lose the data.
fn from_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|_| String::from_utf8_lossy(bytes).into())
}

/// Converts a gNMI value. Bytes are base64 encoded, and non finite floats
/// become `null` as JSON cannot express them.
#[allow(deprecated)] // Older devices still send `float` and `decimal`.
fn to_json(value: &Typed) -> Value {
    match value {
        Typed::StringVal(s) | Typed::AsciiVal(s) => s.as_str().into(),
        Typed::IntVal(n) => (*n).into(),
        Typed::UintVal(n) => (*n).into(),
        Typed::BoolVal(b) => (*b).into(),
        Typed::BytesVal(b) | Typed::ProtoBytes(b) => STANDARD.encode(b).into(),
        // Through its text, so that `0.1` does not read `0.10000000149011612`.
        Typed::FloatVal(f) => f
            .to_string()
            .parse::<f64>()
            .map_or(Value::Null, Value::from),
        Typed::DoubleVal(f) => (*f).into(),
        Typed::DecimalVal(d) => {
            let scale = i32::try_from(d.precision).unwrap_or(i32::MAX);
            (d.digits as f64 / 10f64.powi(scale)).into()
        }
        Typed::LeaflistVal(list) => list
            .element
            .iter()
            .map(|v| v.value.as_ref().map_or(Value::Null, to_json))
            .collect(),
        Typed::JsonVal(bytes) | Typed::JsonIetfVal(bytes) => from_json(bytes),
        Typed::AnyVal(any) => {
            json!({ "type_url": any.type_url, "value": STANDARD.encode(&any.value) })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use super::*;
    use crate::proto::gnmi::{Notification, TypedValue, Value as OldValue};

    fn lines(notification: Notification) -> Vec<Value> {
        let item = TargetNotification {
            target: "t".to_owned(),
            subscription_list: "s".to_owned(),
            outputs: Arc::new(BTreeSet::new()),
            notification: Some(notification),
        };
        let mut out = Vec::new();
        write_json(&mut out, &item).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn path(text: &str) -> Path {
        Path {
            elem: path::parse(text).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    #[allow(deprecated)]
    fn writes_deletions_and_floats() {
        let written = lines(Notification {
            prefix: Some(Path {
                origin: "openconfig".to_owned(),
                target: "device".to_owned(),
                ..path("/a")
            }),
            delete: vec![path("b")],
            update: vec![Update {
                path: Some(path("c")),
                val: Some(TypedValue {
                    value: Some(Typed::FloatVal(0.1)),
                }),
                ..Default::default()
            }],
            ..Default::default()
        });

        assert_eq!(written[0]["path"], "/a/b");
        assert_eq!(written[0]["deleted"], true);
        assert_eq!(written[0]["target"], "device");
        assert_eq!(written[0]["origin"], "openconfig");
        assert_eq!(written[1]["value"], json!(0.1));
    }

    #[test]
    #[allow(deprecated)]
    fn reads_what_older_devices_send() {
        let written = lines(Notification {
            update: vec![Update {
                path: Some(Path {
                    element: vec!["a".to_owned(), "b".to_owned()],
                    ..Default::default()
                }),
                value: Some(OldValue {
                    value: b"{\"up\":true}".to_vec(),
                    r#type: Encoding::Json.into(),
                }),
                ..Default::default()
            }],
            ..Default::default()
        });

        assert_eq!(written[0]["path"], "/a/b");
        assert_eq!(written[0]["value"], json!({ "up": true }));
    }
}

//! Renders notifications as JSON lines.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::collect::TargetNotification;
use crate::path;
use crate::proto::gnmi::{Path, typed_value::Value as Typed};

/// Writes one JSON object per line for each update and deletion of a
/// notification, then flushes.
///
/// Every line holds the configured target as `source`, the `subscription_list`, the
/// device `timestamp` in nanoseconds and the full `path`, plus `target` and
/// `origin` when the device sets them. Updates carry `value`, deletions carry
/// `"deleted": true`.
pub fn write_json(out: &mut impl io::Write, item: &TargetNotification) -> io::Result<()> {
    let notification = &item.notification;
    let prefix = notification.prefix.as_ref();

    for deleted in &notification.delete {
        let mut line = header(item, prefix, deleted);
        line.insert("deleted".to_owned(), Value::Bool(true));
        writeln!(out, "{}", Value::Object(line))?;
    }
    for update in &notification.update {
        let Some(updated) = &update.path else {
            continue;
        };
        let mut line = header(item, prefix, updated);
        let value = update.val.as_ref().and_then(|v| v.value.as_ref());
        line.insert("value".to_owned(), value.map_or(Value::Null, to_json));
        writeln!(out, "{}", Value::Object(line))?;
    }
    out.flush()
}

/// The fields common to updates and deletions.
fn header(item: &TargetNotification, prefix: Option<&Path>, path: &Path) -> Map<String, Value> {
    let mut line = Map::new();
    line.insert("source".to_owned(), item.target.as_str().into());
    line.insert(
        "subscription_list".to_owned(),
        item.subscription_list.as_str().into(),
    );
    line.insert("timestamp".to_owned(), item.notification.timestamp.into());

    if let Some(target) = prefix.map(|p| &p.target).filter(|t| !t.is_empty()) {
        line.insert("target".to_owned(), target.as_str().into());
    }
    let origin = [Some(path), prefix]
        .into_iter()
        .flatten()
        .map(|p| &p.origin)
        .find(|o| !o.is_empty());
    if let Some(origin) = origin {
        line.insert("origin".to_owned(), origin.as_str().into());
    }

    let elems = prefix.into_iter().flat_map(|p| &p.elem).chain(&path.elem);
    line.insert("path".to_owned(), path::format(elems).into());
    line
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
        Typed::FloatVal(f) => f64::from(*f).into(),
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
        // A device sending invalid JSON should not lose the data.
        Typed::JsonVal(bytes) | Typed::JsonIetfVal(bytes) => {
            serde_json::from_slice(bytes).unwrap_or_else(|_| String::from_utf8_lossy(bytes).into())
        }
        Typed::AnyVal(any) => {
            json!({ "type_url": any.type_url, "value": STANDARD.encode(&any.value) })
        }
    }
}

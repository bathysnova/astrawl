//! Prints the answers of a node for people.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write};
use std::io::{self, Write as _};
use std::time::Duration;

use astrawl::duration;
use astrawl::time::now_millis;
use serde_json::Value;

/// Writes to the standard output. A reader which has all it wanted, such as
/// `head`, is not an error.
pub(crate) fn print(text: &str) -> io::Result<()> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        written => written,
    }
}

pub(crate) fn json(value: &Value) -> String {
    format!("{value:#}\n")
}

/// Aligned columns, under their titles.
pub(crate) fn table(titles: &[&str], rows: &[Vec<String>]) -> String {
    let widths: Vec<usize> = titles
        .iter()
        .enumerate()
        .map(|(column, title)| {
            let cells = rows.iter().map(|row| row[column].chars().count());
            cells.chain([title.len()]).max().unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    let titles: Vec<String> = titles.iter().map(|&t| t.to_owned()).collect();
    for row in std::iter::once(&titles).chain(rows) {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(&widths) {
            // Writing to a `String` cannot fail.
            let _ = write!(line, "{cell:width$}  ");
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// An object as indented `key: value` lines, without its secrets and
/// certificates.
pub(crate) fn object(value: &Value) -> String {
    if value.as_object().is_some_and(serde_json::Map::is_empty) {
        return "no setting\n".to_owned();
    }
    let mut out = String::new();
    write_value(&mut out, "", value, 0);
    out
}

fn write_value(out: &mut String, key: &str, value: &Value, depth: usize) {
    let indent = "  ".repeat(depth);
    let label = if key.is_empty() {
        indent.clone()
    } else {
        format!("{indent}{key}: ")
    };
    match value {
        Value::Object(fields) if fields.contains_key("sealed") => {
            let _ = writeln!(out, "{label}<hidden>");
        }
        Value::Object(fields) if !fields.is_empty() => {
            let mut depth = depth;
            if !key.is_empty() {
                let _ = writeln!(out, "{indent}{key}:");
                depth += 1;
            }
            // Unset settings only add noise.
            let set = |value: &Value| {
                !value.is_null() && value.as_array().is_none_or(|items| !items.is_empty())
            };
            for (key, value) in fields.iter().filter(|(_, value)| set(value)) {
                write_value(out, key, value, depth);
            }
        }
        Value::Array(items) if items.iter().any(Value::is_object) => {
            let _ = writeln!(out, "{indent}{key}:");
            for item in items {
                let _ = writeln!(out, "{indent}  -");
                write_value(out, "", item, depth + 2);
            }
        }
        Value::Array(items) => {
            let items: Vec<_> = items.iter().map(scalar).collect();
            let _ = writeln!(out, "{label}{}", items.join(", "));
        }
        _ => {
            let _ = writeln!(out, "{label}{}", leaf(key, value));
        }
    }
}

/// A single value, with durations readable.
fn leaf(key: &str, value: &Value) -> String {
    match value.as_u64() {
        Some(nanos) if key.ends_with("_interval") || key == "retry_max" => {
            duration::format(Duration::from_nanos(nanos))
        }
        _ => scalar(value),
    }
}

/// A setting which a write changed, `None` standing for unset.
pub(crate) struct Change {
    pub(crate) field: String,
    pub(crate) from: Option<String>,
    pub(crate) to: Option<String>,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = &self.field;
        match (&self.from, &self.to) {
            // Secrets and certificates read the same before and after.
            (Some(from), Some(to)) if from == to => write!(f, "{field}: replaced"),
            (Some(from), Some(to)) => write!(f, "{field}: {from} -> {to}"),
            (None, Some(to)) => write!(f, "{field}: set to {to}"),
            (Some(from), None) => write!(f, "{field}: removed (was {from})"),
            (None, None) => Ok(()),
        }
    }
}

/// What differs between an object and what replaces it. Secrets never show.
pub(crate) fn changes(before: &Value, after: &Value) -> Vec<Change> {
    let (before, after) = (leaves(before), leaves(after));
    let fields: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    fields
        .into_iter()
        .filter(|field| before.get(*field) != after.get(*field))
        .map(|field| {
            let text = |leaves: &BTreeMap<String, &Value>| {
                let name = field.rsplit('.').next().unwrap_or(field);
                let value = leaves.get(field)?;
                Some(match name {
                    "password" | "key" => "<hidden>".to_owned(),
                    _ if value.is_array() => {
                        let items = value.as_array().into_iter().flatten();
                        items.map(scalar).collect::<Vec<_>>().join(", ")
                    }
                    name => leaf(name, value),
                })
            };
            Change {
                field: field.clone(),
                from: text(&before),
                to: text(&after),
            }
        })
        // `90s` sent for a stored number of nanoseconds reads the same: only
        // what is never shown can change without its text changing.
        .filter(|change| {
            change.from != change.to || matches!(change.from.as_deref(), Some("<hidden>" | "<PEM>"))
        })
        .collect()
}

/// The values of an object by dotted field, leaving out the unset ones.
fn leaves(value: &Value) -> BTreeMap<String, &Value> {
    fn walk<'a>(field: String, value: &'a Value, into: &mut BTreeMap<String, &'a Value>) {
        match value {
            Value::Object(fields) if !fields.contains_key("sealed") => {
                for (key, value) in fields {
                    let field = match field.as_str() {
                        "" => key.clone(),
                        parent => format!("{parent}.{key}"),
                    };
                    walk(field, value, into);
                }
            }
            Value::Null => {}
            Value::Array(items) if items.is_empty() => {}
            // An object which is a single value, as an output is.
            _ if field.is_empty() => {
                into.insert("type".to_owned(), value);
            }
            _ => {
                into.insert(field, value);
            }
        }
    }
    let mut leaves = BTreeMap::new();
    walk(String::new(), value, &mut leaves);
    leaves
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) if text.starts_with("-----BEGIN") => "<PEM>".to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// How the collections of the cluster go, of one target or of all of them.
pub(crate) fn status(status: &Value, only: Option<&str>) -> String {
    let now = now_millis();
    let wanted = |target: &str| only.is_none_or(|only| only == target);
    let nodes: Vec<_> = status["nodes"].as_object().into_iter().flatten().collect();
    let unanswered: Vec<_> = status["unanswered"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    // Which node only matters when there are several.
    let several = nodes.len() + unanswered.len() > 1;
    let mut rows = Vec::new();
    let mut notes = String::new();
    let (mut ok, mut failing, mut waiting) = (0, 0, 0);
    for (node, told) in &nodes {
        let targets = told["targets"].as_object().into_iter().flatten();
        for (target, lists) in targets.filter(|(target, _)| wanted(target)) {
            for (list, collection) in lists.as_object().into_iter().flatten() {
                let last = collection["last_received"].as_u64().map(|at| {
                    let age = Duration::from_secs(now.saturating_sub(at) / 1000);
                    format!("{} ago", duration::format(age))
                });
                let state = match collection["error"].as_str() {
                    Some(error) => {
                        failing += 1;
                        let at = collection["retry_at"].as_u64().unwrap_or(now);
                        let left = Duration::from_secs(at.saturating_sub(now) / 1000);
                        if left.is_zero() {
                            format!("{error} (retrying)")
                        } else {
                            format!("{error} (retrying in {})", duration::format(left))
                        }
                    }
                    None if last.is_some() || collection["synced"] == true => {
                        ok += 1;
                        "ok".to_owned()
                    }
                    None => {
                        waiting += 1;
                        "waiting".to_owned()
                    }
                };
                let mut row = vec![target.clone(), list.clone()];
                row.extend(several.then(|| (*node).clone()));
                row.extend([last.unwrap_or_else(|| "-".to_owned()), state]);
                rows.push(row);
            }
        }
        let invalid = told["invalid"].as_object().into_iter().flatten();
        for (target, error) in invalid.filter(|(target, _)| wanted(target)) {
            let _ = writeln!(notes, "{target}: not collected: {}", scalar(error));
        }
        let warnings = told["warnings"].as_object().into_iter().flatten();
        for (target, warnings) in warnings.filter(|(target, _)| wanted(target)) {
            for warning in warnings.as_array().into_iter().flatten() {
                let _ = writeln!(notes, "{target}: warning: {}", scalar(warning));
            }
        }
    }
    if !unanswered.is_empty() {
        let names: Vec<_> = unanswered.iter().map(|name| scalar(name)).collect();
        let _ = writeln!(notes, "no answer from: {}", names.join(", "));
    }
    if rows.is_empty() {
        if !notes.is_empty() {
            return notes;
        }
        return match only {
            Some(target) => format!("no collection for a target named {target}\n"),
            None => "no target yet: add one with astrawl target add\n".to_owned(),
        };
    }
    rows.sort();
    let mut titles = vec!["TARGET", "SUBSCRIPTION LIST"];
    titles.extend(several.then_some("NODE"));
    titles.extend(["LAST DATA", "STATE"]);
    let mut out = table(&titles, &rows);
    let _ = writeln!(out, "{ok} ok, {failing} failing, {waiting} waiting");
    out + &notes
}

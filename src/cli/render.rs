//! Prints the answers of a node for people.

use std::fmt::Write;
use std::io::{self, Write as _};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use astrawl::duration;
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
        Value::Number(number) if key.ends_with("_interval") || key == "retry_max" => {
            let nanos = number.as_u64().unwrap_or(0);
            let text = duration::format(Duration::from_nanos(nanos));
            let _ = writeln!(out, "{label}{text}");
        }
        _ => {
            let _ = writeln!(out, "{label}{}", scalar(value));
        }
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) if text.starts_with("-----BEGIN") => "<PEM>".to_owned(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// How the collections of a node go.
pub(crate) fn status(status: &Value) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut rows = Vec::new();
    for (target, lists) in status["targets"].as_object().into_iter().flatten() {
        for (list, collection) in lists.as_object().into_iter().flatten() {
            let last = collection["last_received"].as_u64().map(|at| {
                let age = Duration::from_secs(now.saturating_sub(at) / 1000);
                format!("{} ago", duration::format(age))
            });
            let state = match (collection["error"].as_str(), &last) {
                (Some(error), _) => error.to_owned(),
                (None, Some(_)) => "ok".to_owned(),
                (None, None) => "waiting".to_owned(),
            };
            rows.push(vec![
                target.clone(),
                list.clone(),
                last.unwrap_or_else(|| "-".to_owned()),
                state,
            ]);
        }
    }
    let mut out = table(
        &["TARGET", "SUBSCRIPTION LIST", "LAST DATA", "STATE"],
        &rows,
    );
    for (target, error) in status["invalid"].as_object().into_iter().flatten() {
        let _ = writeln!(out, "{target}: not collected: {}", scalar(error));
    }
    for (target, warnings) in status["warnings"].as_object().into_iter().flatten() {
        for warning in warnings.as_array().into_iter().flatten() {
            let _ = writeln!(out, "{target}: warning: {}", scalar(warning));
        }
    }
    out
}

//! Conversion between gNMI paths and their string form, such as
//! `/interfaces/interface[name=ethernet-1/1]/state`.

use std::fmt::Write;

use crate::proto::gnmi::PathElem;

/// Why a path string could not be parsed.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(&'static str);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid path: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parses a path string into its elements. The leading slash is optional and
/// `/` alone is the root. Inside a key value, `/` is literal and `]` and `\`
/// are escaped with `\`. The origin is not part of the path string.
pub fn parse(path: &str) -> Result<Vec<PathElem>, ParseError> {
    // Would silently subscribe to the whole tree.
    if path.is_empty() {
        return Err(ParseError("empty path, the root is written /"));
    }
    let mut elems = Vec::new();
    let mut chars = path.strip_prefix('/').unwrap_or(path).chars().peekable();

    while chars.peek().is_some() {
        let mut elem = PathElem::default();
        while let Some(c) = chars.next_if(|&c| c != '/' && c != '[') {
            elem.name.push(c);
        }
        if elem.name.is_empty() {
            return Err(ParseError("empty element name"));
        }
        if elem.name.contains(']') {
            return Err(ParseError("unexpected ]"));
        }
        if elems.is_empty() && elem.name.ends_with(':') {
            return Err(ParseError("the origin goes in its own setting"));
        }

        while chars.next_if_eq(&'[').is_some() {
            let mut key = String::new();
            loop {
                match chars.next() {
                    Some('=') => break,
                    Some(']' | '[' | '/') => return Err(ParseError("key without a value")),
                    Some(c) => key.push(c),
                    None => return Err(ParseError("key without a value")),
                }
            }
            let mut value = String::new();
            loop {
                match chars.next() {
                    Some(']') => break,
                    Some('\\') => value.extend(chars.next()),
                    Some(c) => value.push(c),
                    None => return Err(ParseError("unterminated key")),
                }
            }
            if key.is_empty() {
                return Err(ParseError("empty key name"));
            }
            if elem.key.insert(key, value).is_some() {
                return Err(ParseError("key given twice"));
            }
        }

        if chars.next().is_some_and(|c| c != '/') {
            return Err(ParseError("unexpected character after a key"));
        }
        elems.push(elem);
    }
    Ok(elems)
}

/// Formats path elements as a string, with keys sorted so that a given path
/// always reads the same.
pub fn format<'a>(elems: impl IntoIterator<Item = &'a PathElem>) -> String {
    let mut out = String::new();
    for elem in elems {
        out.push('/');
        out.push_str(&elem.name);
        let mut keys: Vec<_> = elem.key.iter().collect();
        keys.sort();
        for (key, value) in keys {
            let value = value.replace('\\', r"\\").replace(']', r"\]");
            // Writing to a `String` cannot fail.
            let _ = write!(out, "[{key}={value}]");
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_may_contain_slashes_and_brackets() {
        let text = r"/interfaces/interface[name=ethernet-1/1]/a[k=x\]y]";
        let elems = parse(text).unwrap();

        assert_eq!(elems.len(), 3);
        assert_eq!(elems[1].key["name"], "ethernet-1/1");
        assert_eq!(elems[2].key["k"], "x]y");
        assert_eq!(format(&elems), text);
    }

    #[test]
    fn root() {
        assert!(parse("/").unwrap().is_empty());
        assert_eq!(format([]), "/");
    }

    #[test]
    fn rejects_malformed_paths() {
        for path in [
            "",
            "//a",
            "a//b",
            "a[k]",
            "a[k]/b[c=d]",
            "a[k=v",
            "a[=v]",
            "a[k=v]b",
            "a[k=1][k=2]",
            "openconfig:/interfaces",
            "/a]b",
        ] {
            assert!(parse(path).is_err(), "{path} was accepted");
        }
    }
}

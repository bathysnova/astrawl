//! Durations as users write them.
//!
//! In code they are [`Duration`]s; the API and the saved files write them as
//! texts such as `30s`. gNMI itself counts nanoseconds.

use std::time::Duration;

/// The units, longest first, with their length in nanoseconds.
const UNITS: [(&str, u64); 6] = [
    ("h", 3_600_000_000_000),
    ("m", 60_000_000_000),
    ("s", 1_000_000_000),
    ("ms", 1_000_000),
    ("us", 1_000),
    ("ns", 1),
];

/// Parses a duration made of numbers with their unit, such as `30s`, `500ms`
/// or `1m30s`. The units are `h`, `m`, `s`, `ms`, `us` and `ns`.
///
/// Each unit appears once at most, the longest first. A number without a unit is
/// rejected, as is anything above what 64-bit nanoseconds hold, about 584 years.
pub fn parse(text: &str) -> Result<Duration, ParseError> {
    total_nanos(text)
        .map(Duration::from_nanos)
        .ok_or_else(|| ParseError(text.to_owned()))
}

/// The nanoseconds of a duration, as gNMI counts them: 64 bits, saturated.
pub fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Writes a duration the way [`parse`] reads it, such as `1m30s`.
pub fn format(duration: Duration) -> String {
    let mut rest = duration.as_nanos();
    let mut text = String::new();
    for (unit, size) in UNITS {
        let size = u128::from(size);
        if rest >= size {
            text.push_str(&std::format!("{}{unit}", rest / size));
            rest %= size;
        }
    }
    if text.is_empty() {
        text.push_str("0s");
    }
    text
}

fn total_nanos(mut rest: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut previous = u64::MAX;
    loop {
        let (number, tail) = rest.split_at(rest.find(|c: char| !c.is_ascii_digit())?);
        let end = tail.find(|c: char| c.is_ascii_digit());
        let (unit, tail) = tail.split_at(end.unwrap_or(tail.len()));
        let &(_, size) = UNITS.iter().find(|(known, _)| *known == unit)?;
        if size >= previous {
            return None;
        }
        previous = size;
        total = total.checked_add(number.parse::<u64>().ok()?.checked_mul(size)?)?;
        if tail.is_empty() {
            return Some(total);
        }
        rest = tail;
    }
}

/// The text is not a duration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid duration {:?}, expected such as 30s or 1m",
            self.0
        )
    }
}

impl std::error::Error for ParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_numbers_with_their_unit() {
        for (text, nanos) in [
            ("0s", 0),
            ("7ns", 7),
            ("20ms", 20_000_000),
            ("30s", 30_000_000_000),
            ("1m30s", 90_000_000_000),
            ("2h", 7_200_000_000_000),
        ] {
            assert_eq!(parse(text), Ok(Duration::from_nanos(nanos)), "{text}");
        }
        for invalid in [
            "",
            "10",
            "s",
            "-1s",
            "1.5s",
            "10 s",
            "1m30",
            "30s1m",
            "1s1s",
            "1d",
            "99999999999999999h",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn writes_what_it_reads() {
        for text in ["0s", "7ns", "20ms", "1m30s", "2h"] {
            assert_eq!(format(parse(text).unwrap()), text);
        }
    }
}

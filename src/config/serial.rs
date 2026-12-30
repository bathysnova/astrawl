//! How the types which serde cannot derive are written.

/// A duration, written as a text such as `30s`. A number is refused: nothing
/// would tell its unit, and `10` meant as seconds would be nanoseconds.
pub(super) mod duration {
    use std::fmt;
    use std::time::Duration;

    use serde::de::{Error, Visitor};
    use serde::{Deserializer, Serializer};

    struct Text;

    impl Visitor<'_> for Text {
        type Value = Duration;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a duration with its unit, such as \"30s\"")
        }

        fn visit_str<E: Error>(self, text: &str) -> Result<Duration, E> {
            crate::duration::parse(text).map_err(E::custom)
        }
    }

    pub fn serialize<S: Serializer>(value: &Duration, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&crate::duration::format(*value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Duration, D::Error> {
        from.deserialize_str(Text)
    }
}

/// Same as [`duration`], for an optional value.
pub(super) mod optional_duration {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    struct Wrapper(#[serde(with = "super::duration")] Duration);

    pub fn serialize<S: Serializer>(value: &Option<Duration>, to: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => super::duration::serialize(value, to),
            None => to.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Duration>, D::Error> {
        Ok(Option::<Wrapper>::deserialize(from)?.map(|w| w.0))
    }
}

/// An encoding under its protobuf name, such as `JSON_IETF`.
pub(super) mod optional_encoding {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use crate::proto::gnmi::Encoding;

    pub fn serialize<S: Serializer>(value: &Option<Encoding>, to: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => to.serialize_str(value.as_str_name()),
            None => to.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Encoding>, D::Error> {
        Option::<String>::deserialize(from)?
            .map(|name| {
                Encoding::from_str_name(&name)
                    .ok_or_else(|| D::Error::custom(format!("unknown encoding {name:?}")))
            })
            .transpose()
    }
}

/// A subscription mode, whose name alone stands for its default settings.
pub(super) fn subscription_mode<'de, D: serde::Deserializer<'de>>(
    from: D,
) -> Result<super::SubscriptionMode, D::Error> {
    use serde::{Deserialize, de::Error};
    use serde_json::{Value, json};

    let mut written = Value::deserialize(from)?;
    if let Some(name @ ("ON_CHANGE" | "SAMPLE")) = written.as_str() {
        written = json!({ name: {} });
    }
    super::SubscriptionMode::deserialize(written).map_err(D::Error::custom)
}

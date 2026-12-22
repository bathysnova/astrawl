//! How the types which serde cannot derive are written.

/// A duration, written as nanoseconds. Also read from a text such as `30s`, for
/// configurations written by hand.
pub(super) mod duration {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Nanoseconds(u64),
        Text(String),
    }

    pub fn serialize<S: Serializer>(value: &Duration, to: S) -> Result<S::Ok, S::Error> {
        // gNMI intervals are 64-bit nanoseconds.
        to.serialize_u64(u64::try_from(value.as_nanos()).unwrap_or(u64::MAX))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Duration, D::Error> {
        match Written::deserialize(from)? {
            Written::Nanoseconds(nanos) => Ok(Duration::from_nanos(nanos)),
            Written::Text(text) => crate::duration::parse(&text).map_err(D::Error::custom),
        }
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

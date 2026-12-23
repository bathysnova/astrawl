//! Conditions on writes, against changes made meanwhile.

use axum::http::{HeaderMap, StatusCode, header};

use super::ApiError;

/// What a write expects of the object it changes, from `If-Match` and
/// `If-None-Match`.
pub(super) enum Precondition {
    None,
    /// `If-None-Match: *`: there is no such object.
    Absent,
    /// `If-Match`: it is still at this version.
    Version(u64),
}

/// How a version is written in `ETag` and `If-Match`.
pub(super) fn etag(version: u64) -> String {
    format!("\"{version}\"")
}

impl Precondition {
    pub(super) fn read(headers: &HeaderMap) -> Result<Self, ApiError> {
        let invalid = || {
            let message = "expected If-None-Match: * or If-Match with an ETag of this API";
            ApiError(StatusCode::BAD_REQUEST, message.to_owned())
        };
        if let Some(value) = headers.get(header::IF_NONE_MATCH) {
            return if value == "*" {
                Ok(Self::Absent)
            } else {
                Err(invalid())
            };
        }
        let Some(value) = headers.get(header::IF_MATCH) else {
            return Ok(Self::None);
        };
        value
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix('"')?.strip_suffix('"')?.parse().ok())
            .map(Self::Version)
            .ok_or_else(invalid)
    }

    /// `version` is the one of the object, `None` if there is none.
    pub(super) fn check(&self, version: Option<u64>) -> Result<(), ApiError> {
        let met = match self {
            Self::None => true,
            Self::Absent => version.is_none(),
            Self::Version(expected) => version == Some(*expected),
        };
        if met {
            Ok(())
        } else {
            let message = "the object changed meanwhile: read it again";
            Err(ApiError(
                StatusCode::PRECONDITION_FAILED,
                message.to_owned(),
            ))
        }
    }
}

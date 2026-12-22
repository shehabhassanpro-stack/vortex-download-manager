//! Distributed correlation identifier (`TraceId`) backed by time-sortable `UUIDv7` (`C1-007`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use uuid::{NoContext, Timestamp, Uuid};

/// Maximum 48-bit millisecond timestamp encodable in RFC 9562 `UUIDv7`.
const MAX_UUIDV7_UNIX_MS: u64 = (1_u64 << 48) - 1;

/// Returned when constructing or parsing an invalid [`TraceId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTraceIdError {
    /// Nil UUID (`00000000-0000-0000-0000-000000000000`) is forbidden as a correlation trace ID.
    #[error("trace_id cannot be nil UUID")]
    NilUuid,
    /// Input string did not parse as a valid RFC 9562 UUID.
    #[error("invalid trace_id UUID syntax: {0}")]
    InvalidUuid(#[from] uuid::Error),
}

/// Distributed trace identifier propagated across Extension, Bridge, Core, and UI.
///
/// Guaranteed non-nil on construction, parsing, and deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[cfg_attr(feature = "specta", specta(transparent))]
pub struct TraceId(#[cfg_attr(feature = "specta", specta(type = String))] Uuid);

impl TraceId {
    /// Generates a new time-sortable `UUIDv7` trace identifier from the wall clock.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Generates an RFC 9562 `UUIDv7` embedding `unix_ms` (clamping negative timestamps to `0`).
    ///
    /// Guaranteed non-nil with version `7`, enabling deterministic `Clock`-backed IDs (`C1-007`).
    #[must_use]
    pub fn from_unix_ms(unix_ms: i64) -> Self {
        let clamped_ms = u64::try_from(unix_ms).unwrap_or(0).min(MAX_UUIDV7_UNIX_MS);
        let secs = clamped_ms / 1_000;
        let rem_ms = u32::try_from(clamped_ms % 1_000).unwrap_or(0);
        let subsec_nanos = rem_ms.saturating_mul(1_000_000);
        let ts = Timestamp::from_unix(NoContext, secs, subsec_nanos);
        Self(Uuid::new_v7(ts))
    }

    /// Wraps an existing [`Uuid`], rejecting `Uuid::nil()`.
    ///
    /// # Errors
    /// Returns [`InvalidTraceIdError::NilUuid`] if `id.is_nil()`.
    pub const fn try_from_uuid(id: Uuid) -> Result<Self, InvalidTraceIdError> {
        if id.is_nil() {
            Err(InvalidTraceIdError::NilUuid)
        } else {
            Ok(Self(id))
        }
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }

    /// Returns `true` if the underlying UUID is nil (defense-in-depth invariant check).
    #[must_use]
    pub const fn is_nil(self) -> bool {
        self.0.is_nil()
    }
}

impl Default for TraceId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for TraceId {
    type Err = InvalidTraceIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let id = Uuid::parse_str(s)?;
        Self::try_from_uuid(id)
    }
}

impl TryFrom<Uuid> for TraceId {
    type Error = InvalidTraceIdError;

    fn try_from(id: Uuid) -> Result<Self, Self::Error> {
        Self::try_from_uuid(id)
    }
}

impl From<TraceId> for Uuid {
    fn from(id: TraceId) -> Self {
        id.0
    }
}

impl Serialize for TraceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.is_nil() {
            return Err(serde::ser::Error::custom(InvalidTraceIdError::NilUuid));
        }
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TraceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Uuid::deserialize(deserializer)?;
        Self::try_from_uuid(raw).map_err(de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn trace_id_round_trips_string_and_json() {
        let id = TraceId::new();
        let text = id.to_string();
        let parsed: TraceId = text.parse().unwrap();
        assert_eq!(id, parsed);

        let json = serde_json::to_string(&id).unwrap();
        let decoded: TraceId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, decoded);
    }

    #[test]
    fn trace_id_uses_uuid_v7_and_rejects_nil() {
        let id = TraceId::default();
        assert_eq!(id.as_uuid().get_version_num(), 7);
        assert_eq!(TraceId::try_from_uuid(id.as_uuid()).unwrap(), id);
        assert_eq!(
            TraceId::try_from_uuid(Uuid::nil()).unwrap_err(),
            InvalidTraceIdError::NilUuid
        );
        assert!(
            "00000000-0000-0000-0000-000000000000"
                .parse::<TraceId>()
                .is_err()
        );
        assert!(
            serde_json::from_str::<TraceId>("\"00000000-0000-0000-0000-000000000000\"").is_err()
        );
    }

    #[test]
    fn trace_id_from_unix_ms_clamps_and_embeds_timestamp() {
        let known = TraceId::from_unix_ms(1_764_094_000_456);
        assert_eq!(known.as_uuid().get_version_num(), 7);
        let (secs, nanos) = known.as_uuid().get_timestamp().unwrap().to_unix();
        assert_eq!(
            secs * 1_000 + u64::from(nanos / 1_000_000),
            1_764_094_000_456
        );

        let neg = TraceId::from_unix_ms(-99_999);
        assert_eq!(neg.as_uuid().get_version_num(), 7);
        assert!(!neg.is_nil());
        assert_eq!(neg.as_uuid().get_timestamp().unwrap().to_unix(), (0, 0));

        let max_clamped = TraceId::from_unix_ms(i64::MAX);
        assert_eq!(max_clamped.as_uuid().get_version_num(), 7);
        assert!(!max_clamped.is_nil());
    }
}

//! Monotonically ordered download lifecycle [`Timestamps`] (`C1-037`).

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, VortexError};

use crate::DomainResult;
use crate::clock::domain_validation_trace_id;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct TimestampsWire {
    created_at_ms: i64,
    started_at_ms: Option<i64>,
    updated_at_ms: i64,
    completed_at_ms: Option<i64>,
}

/// Lifecycle Unix millisecond timestamps attached to a `Download` (`C1-037`).
///
/// Guarantees monotonic ordering across construction, mutation, and serde deserialization:
/// - `updated_at_ms >= created_at_ms`
/// - `started_at_ms >= created_at_ms` (when `Some`)
/// - `completed_at_ms >= started_at_ms.unwrap_or(created_at_ms)` (when `Some`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[allow(clippy::struct_field_names)]
pub struct Timestamps {
    /// Creation Unix timestamp (ms).
    created_at_ms: i64,
    /// First active byte transfer timestamp (ms).
    started_at_ms: Option<i64>,
    /// Last state mutation timestamp (ms).
    updated_at_ms: i64,
    /// Completion Unix timestamp (ms).
    completed_at_ms: Option<i64>,
}

impl Timestamps {
    /// Initializes timestamps at `now_ms`.
    #[must_use]
    pub const fn new(now_ms: i64) -> Self {
        Self {
            created_at_ms: now_ms,
            started_at_ms: None,
            updated_at_ms: now_ms,
            completed_at_ms: None,
        }
    }

    /// Constructs validated [`Timestamps`] from persisted columns, enforcing monotonic invariants.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if any timestamp violates monotonic lifecycle ordering.
    pub fn from_parts(
        created_at_ms: i64,
        started_at_ms: Option<i64>,
        updated_at_ms: i64,
        completed_at_ms: Option<i64>,
    ) -> DomainResult<Self> {
        validate_order(created_at_ms, started_at_ms, updated_at_ms, completed_at_ms).map_err(
            |msg| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    domain_validation_trace_id(),
                    msg,
                )
            },
        )?;
        Ok(Self {
            created_at_ms,
            started_at_ms,
            updated_at_ms,
            completed_at_ms,
        })
    }

    /// Creation Unix timestamp (ms).
    #[must_use]
    pub const fn created_at_ms(self) -> i64 {
        self.created_at_ms
    }

    /// First active byte transfer timestamp (ms).
    #[must_use]
    pub const fn started_at_ms(self) -> Option<i64> {
        self.started_at_ms
    }

    /// Last state mutation timestamp (ms).
    #[must_use]
    pub const fn updated_at_ms(self) -> i64 {
        self.updated_at_ms
    }

    /// Completion Unix timestamp (ms).
    #[must_use]
    pub const fn completed_at_ms(self) -> Option<i64> {
        self.completed_at_ms
    }

    /// Updates `updated_at_ms` while preserving `updated_at_ms >= created_at_ms` under NTP skew.
    pub fn touch_updated(&mut self, now_ms: i64) {
        self.updated_at_ms = now_ms.max(self.created_at_ms);
    }

    /// Records `started_at_ms` on first transfer start while preserving `started_at_ms >= created_at_ms`.
    pub fn mark_started(&mut self, now_ms: i64) {
        if self.started_at_ms.is_none() {
            self.started_at_ms = Some(now_ms.max(self.created_at_ms));
        }
        self.touch_updated(now_ms);
    }

    /// Records `completed_at_ms` while preserving `completed_at_ms >= started_at_ms.unwrap_or(created_at_ms)`.
    pub fn mark_completed(&mut self, now_ms: i64) {
        let floor = self.started_at_ms.unwrap_or(self.created_at_ms);
        self.completed_at_ms = Some(now_ms.max(floor));
        self.touch_updated(now_ms);
    }
}

fn validate_order(
    created_at_ms: i64,
    started_at_ms: Option<i64>,
    updated_at_ms: i64,
    completed_at_ms: Option<i64>,
) -> Result<(), String> {
    if updated_at_ms < created_at_ms {
        return Err(format!(
            "Timestamps invariant violated: updated_at_ms ({updated_at_ms}) < created_at_ms ({created_at_ms})"
        ));
    }
    if let Some(started) = started_at_ms
        && started < created_at_ms
    {
        return Err(format!(
            "Timestamps invariant violated: started_at_ms ({started}) < created_at_ms ({created_at_ms})"
        ));
    }
    if let Some(completed) = completed_at_ms {
        let floor = started_at_ms.unwrap_or(created_at_ms);
        if completed < floor {
            return Err(format!(
                "Timestamps invariant violated: completed_at_ms ({completed}) < floor ({floor})"
            ));
        }
    }
    Ok(())
}

impl TryFrom<TimestampsWire> for Timestamps {
    type Error = String;

    fn try_from(wire: TimestampsWire) -> Result<Self, Self::Error> {
        validate_order(
            wire.created_at_ms,
            wire.started_at_ms,
            wire.updated_at_ms,
            wire.completed_at_ms,
        )?;
        Ok(Self {
            created_at_ms: wire.created_at_ms,
            started_at_ms: wire.started_at_ms,
            updated_at_ms: wire.updated_at_ms,
            completed_at_ms: wire.completed_at_ms,
        })
    }
}

impl<'de> Deserialize<'de> for Timestamps {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = TimestampsWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_enforce_monotonic_invariants_across_constructors_and_serde() {
        let mut ts = Timestamps::new(1_000);
        ts.mark_started(1_100);
        ts.mark_completed(1_500);
        assert_eq!(ts.created_at_ms(), 1_000);
        assert_eq!(ts.started_at_ms(), Some(1_100));
        assert_eq!(ts.updated_at_ms(), 1_500);
        assert_eq!(ts.completed_at_ms(), Some(1_500));

        let roundtrip: Timestamps =
            serde_json::from_str(&serde_json::to_string(&ts).unwrap()).unwrap();
        assert_eq!(roundtrip, ts);

        assert!(Timestamps::from_parts(2_000, None, 1_000, None).is_err());
        assert!(Timestamps::from_parts(2_000, Some(1_500), 2_000, None).is_err());
        assert!(Timestamps::from_parts(1_000, Some(1_500), 2_000, Some(1_400)).is_err());
    }
}

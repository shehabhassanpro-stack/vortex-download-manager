//! Invariant-checked half-open byte interval `[start, end)` (`C1-039`).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawByteRange {
    start: u64,
    end: u64,
}

/// Half-open byte interval `[start, end)` guaranteed by type invariant to satisfy `start < end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ByteRange {
    start: u64,
    end: u64,
}

impl ByteRange {
    /// Constructs a validated half-open byte interval `[start, end)`, preserving caller `trace_id`
    /// with zero wall-clock syscalls (`C1-039`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` (`ErrorCode::BugInternalIsolated`) with `trace_id` if `start >= end`.
    pub fn new(start: u64, end: u64, trace_id: TraceId) -> DomainResult<Self> {
        if start >= end {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("ByteRange invariant violated: start ({start}) must be < end ({end})"),
            ));
        }
        Ok(Self { start, end })
    }

    /// Constructs a validated half-open byte interval `[start, end)` without allocating an error.
    #[must_use]
    pub const fn try_new(start: u64, end: u64) -> Option<Self> {
        if start < end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Exclusive end byte offset (`end > start`).
    #[must_use]
    pub const fn end(self) -> u64 {
        self.end
    }

    /// Inclusive last byte offset (`end - 1`), guaranteed overflow-free by `start < end`.
    #[must_use]
    pub const fn last_inclusive(self) -> u64 {
        self.end - 1
    }

    /// Strictly positive length in bytes (`>= 1`).
    #[must_use]
    pub const fn len(self) -> u64 {
        self.end - self.start
    }

    /// Always returns `false` because [`ByteRange`] enforces `start < end` by type invariant.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Formats as an RFC 9110 HTTP `Range` header value (`bytes=start-last_inclusive`).
    #[must_use]
    pub fn to_http_range_header(self) -> String {
        format!("bytes={}-{}", self.start, self.last_inclusive())
    }

    /// Returns `true` if `offset` lies inside `[start, end)`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn contains_offset(self, offset: u64) -> bool {
        offset >= self.start && offset < self.end
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// Returns `true` if `self` and `other` overlap or are immediately adjacent (`end == other.start`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn touches_or_overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Splits `[start, end)` at `mid` into `([start, mid), [mid, end))` if `start < mid < end`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn split_at(self, mid: u64) -> Option<(Self, Self)> {
        if self.start < mid && mid < self.end {
            Some((
                Self {
                    start: self.start,
                    end: mid,
                },
                Self {
                    start: mid,
                    end: self.end,
                },
            ))
        } else {
            None
        }
    }

    /// Computes the exact midpoint if `len() >= 2`.
    #[must_use]
    pub const fn midpoint(self) -> Option<u64> {
        if self.end - self.start >= 2 {
            Some(self.start + (self.end - self.start) / 2)
        } else {
            None
        }
    }
}

impl TryFrom<RawByteRange> for ByteRange {
    type Error = String;

    fn try_from(raw: RawByteRange) -> Result<Self, Self::Error> {
        Self::try_new(raw.start, raw.end).ok_or_else(|| {
            format!(
                "ByteRange invariant violated: start ({}) must be < end ({})",
                raw.start, raw.end
            )
        })
    }
}

impl<'de> Deserialize<'de> for ByteRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawByteRange::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.start, self.end)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::clock::{Clock, FakeClock};

    #[test]
    fn byte_range_enforces_start_lt_end_propagates_trace_id_and_validates_serde() {
        let clock = FakeClock::new(1_764_094_000_000);
        let trace = clock.next_trace_id();
        let eq_err = ByteRange::new(10, 10, trace).unwrap_err();
        assert_eq!(eq_err.code(), ErrorCode::BugInternalIsolated);
        assert_eq!(eq_err.trace_id(), trace);

        let inv_err = ByteRange::new(500, 100, trace).unwrap_err();
        assert_eq!(inv_err.code(), ErrorCode::BugInternalIsolated);
        assert_eq!(inv_err.trace_id(), trace);

        let r = ByteRange::new(100, 200, trace).unwrap();
        assert_eq!(r.len(), 100);
        assert_eq!(r.last_inclusive(), 199);
        assert_eq!(r.to_http_range_header(), "bytes=100-199");
        assert!(r.contains_offset(100));
        assert!(!r.contains_offset(200));
        assert_eq!(r.midpoint(), Some(150));

        let corrupted_json = r#"{"start":500,"end":500}"#;
        assert!(serde_json::from_str::<ByteRange>(corrupted_json).is_err());
    }
}

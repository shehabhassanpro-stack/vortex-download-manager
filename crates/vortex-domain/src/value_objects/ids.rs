//! Strongly typed domain identifiers (`DownloadId`, `EventId`, `QueueId`, `CategoryId`, `WorkerId`)
//! with invariant-enforced construction and serde deserialization (`C1-037`, `C1-038`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, de};
use uuid::Uuid;
use vortex_error::{ErrorCode, VortexError};

use crate::DomainResult;
use crate::clock::{Clock, domain_validation_trace_id, system_uuid_v7, uuid_v7_from_unix_ms};

macro_rules! define_uuid_id {
    ($(#[$meta:meta])* pub struct $name:ident ($label:literal);) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "Uuid", into = "Uuid")]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a time-ordered `UUIDv7` anchored to `clock` (`C1-038`).
            #[must_use]
            pub fn from_clock(clock: &dyn Clock) -> Self {
                Self(uuid_v7_from_unix_ms(clock.now_unix_ms()))
            }

            /// Generates a time-ordered `UUIDv7` embedding `unix_ms` (clamping negative to `0`).
            #[must_use]
            pub fn from_unix_ms(unix_ms: i64) -> Self {
                Self(uuid_v7_from_unix_ms(unix_ms))
            }

            /// Generates a time-ordered `UUIDv7` from [`SystemClock`](crate::SystemClock).
            #[must_use]
            pub fn new() -> Self {
                Self(system_uuid_v7())
            }

            /// Wraps an existing [`Uuid`], rejecting `Uuid::nil()` (`C1-037`).
            ///
            /// # Errors
            /// Returns `VTX-SEC-001` if `id.is_nil()`.
            pub fn try_from_uuid(id: Uuid) -> DomainResult<Self> {
                if id.is_nil() {
                    return Err(VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        domain_validation_trace_id(),
                        concat!($label, " cannot be nil UUID"),
                    ));
                }
                Ok(Self(id))
            }

            /// Parses a canonical hyphenated non-nil UUID string.
            ///
            /// # Errors
            /// Returns `VTX-SEC-001` if `raw` is malformed or the nil UUID.
            pub fn parse(raw: &str) -> DomainResult<Self> {
                let id = Uuid::parse_str(raw).map_err(|err| {
                    VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        domain_validation_trace_id(),
                        format!("Invalid {} UUID: {err}", $label),
                    )
                })?;
                Self::try_from_uuid(id)
            }

            /// Returns the underlying non-nil [`Uuid`].
            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self { Self::new() }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.fmt(f) }
        }
        impl FromStr for $name {
            type Err = VortexError;
            fn from_str(s: &str) -> Result<Self, Self::Err> { Self::parse(s) }
        }
        impl TryFrom<Uuid> for $name {
            type Error = VortexError;
            fn try_from(id: Uuid) -> Result<Self, Self::Error> { Self::try_from_uuid(id) }
        }
        impl From<$name> for Uuid {
            fn from(id: $name) -> Self { id.0 }
        }
    };
}

macro_rules! impl_slug_traits {
    ($ty:ident) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl FromStr for $ty {
            type Err = VortexError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }
        impl TryFrom<String> for $ty {
            type Error = VortexError;
            fn try_from(raw: String) -> Result<Self, Self::Error> {
                Self::new(raw)
            }
        }
        impl From<$ty> for String {
            fn from(id: $ty) -> Self {
                id.0
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::try_from(String::deserialize(deserializer)?).map_err(de::Error::custom)
            }
        }
    };
}

define_uuid_id! {
    /// Time-sortable `UUIDv7` primary identifier for a `Download` aggregate (guaranteed non-nil).
    pub struct DownloadId("DownloadId");
}

define_uuid_id! {
    /// Time-sortable `UUIDv7` identifier for an immutable `DomainEvent` (guaranteed non-nil).
    pub struct EventId("EventId");
}

fn validate_slug(raw: &str, label: &'static str) -> DomainResult<()> {
    let count = raw.chars().count();
    if count == 0 || count > 64 || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            domain_validation_trace_id(),
            format!("{label} must be 1..=64 non-whitespace, non-control characters"),
        ));
    }
    Ok(())
}

/// Identifier of a download scheduling queue (e.g., `"main"`, `"night"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[cfg_attr(feature = "specta", specta(transparent))]
#[serde(transparent)]
pub struct QueueId(String);

impl QueueId {
    /// Built-in default queue identifier (`"main"`).
    pub const MAIN_ID: &'static str = "main";

    /// Returns the default main queue identifier.
    #[must_use]
    pub fn main_queue() -> Self {
        Self(Self::MAIN_ID.to_owned())
    }

    /// Creates a validated non-empty [`QueueId`] (`1..=64` chars, no whitespace or CTLs).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if empty, exceeding 64 chars, or containing whitespace/CTLs.
    pub fn new(raw: impl Into<String>) -> DomainResult<Self> {
        let s = raw.into();
        validate_slug(&s, "QueueId")?;
        Ok(Self(s))
    }

    /// Borrows the raw string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for QueueId {
    fn default() -> Self {
        Self::main_queue()
    }
}
impl_slug_traits!(QueueId);

/// Identifier of a download file category (e.g., `"video"`, `"compressed"`, `"programs"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[cfg_attr(feature = "specta", specta(transparent))]
#[serde(transparent)]
pub struct CategoryId(String);

macro_rules! define_builtin_categories {
    ($($fn_name:ident => $const_name:ident ($doc:literal)),+ $(,)?) => {
        $(
            #[doc = $doc]
            #[must_use]
            pub fn $fn_name() -> Self { Self::builtin(Self::$const_name) }
        )+
    };
}

impl CategoryId {
    /// Video files category ID (`"video"`).
    pub const VIDEO: &'static str = "video";
    /// Audio files category ID (`"audio"`).
    pub const AUDIO: &'static str = "audio";
    /// Archives and disk images category ID (`"compressed"`).
    pub const COMPRESSED: &'static str = "compressed";
    /// Executables and installers category ID (`"programs"`).
    pub const PROGRAMS: &'static str = "programs";
    /// Office and text documents category ID (`"documents"`).
    pub const DOCUMENTS: &'static str = "documents";
    /// Raster and vector images category ID (`"images"`).
    pub const IMAGES: &'static str = "images";
    /// Fallback category ID (`"other"`).
    pub const OTHER: &'static str = "other";

    /// Creates a validated lowercase [`CategoryId`] (`1..=64` chars, no whitespace or CTLs).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if empty, longer than 64 chars, or containing whitespace/CTLs.
    pub fn new(raw: impl Into<String>) -> DomainResult<Self> {
        let s = raw.into();
        validate_slug(&s, "CategoryId")?;
        let normalized = s.to_ascii_lowercase();
        validate_slug(&normalized, "CategoryId")?;
        Ok(Self(normalized))
    }
    define_builtin_categories! {
        video => VIDEO("Built-in `\"video\"` category ID."),
        audio => AUDIO("Built-in `\"audio\"` category ID."),
        compressed => COMPRESSED("Built-in `\"compressed\"` category ID."),
        programs => PROGRAMS("Built-in `\"programs\"` category ID."),
        documents => DOCUMENTS("Built-in `\"documents\"` category ID."),
        images => IMAGES("Built-in `\"images\"` category ID."),
        other => OTHER("Built-in `\"other\"` category ID."),
    }
    /// Creates one of the built-in category IDs infallibly inside `vortex-domain` (`C1-037`).
    #[must_use]
    pub(crate) fn builtin(id: &'static str) -> Self {
        Self(id.to_owned())
    }
    /// Borrows the category slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for CategoryId {
    fn default() -> Self {
        Self::other()
    }
}
impl_slug_traits!(CategoryId);

/// 1-based identifier of a concurrent connection worker strictly bounded to `1..=32` (`C1-037`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[cfg_attr(feature = "specta", specta(transparent))]
#[serde(transparent)]
pub struct WorkerId(u16);

impl WorkerId {
    /// Minimum valid 1-based worker identifier.
    pub const MIN: u16 = 1;
    /// Maximum valid 1-based worker identifier (maps bijectively to `2..=33` visual markers).
    pub const MAX: u16 = 32;

    /// Constructs a [`WorkerId`] if `index` lies strictly within `1..=32` (`C1-037`).
    #[must_use]
    pub const fn try_new(index: u16) -> Option<Self> {
        if index >= Self::MIN && index <= Self::MAX {
            Some(Self(index))
        } else {
            None
        }
    }

    /// Creates a [`WorkerId`] clamped into the valid `1..=32` range.
    #[must_use]
    pub const fn new(index: u16) -> Self {
        if index < Self::MIN {
            Self(Self::MIN)
        } else if index > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(index)
        }
    }

    /// Underlying 1-based worker number (`1..=32`).
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Encodes this worker into the unique `2..=33` visual bin state byte (`Design-System.md` §4.2).
    #[must_use]
    pub const fn as_bin_marker(self) -> u8 {
        #[allow(clippy::cast_possible_truncation)]
        let marker = (self.0 as u8) + 1;
        marker
    }
}

impl fmt::Display for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "W{}", self.0)
    }
}

impl TryFrom<u16> for WorkerId {
    type Error = VortexError;
    fn try_from(index: u16) -> Result<Self, Self::Error> {
        Self::try_new(index).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                domain_validation_trace_id(),
                format!(
                    "WorkerId must be in {}..={} (got {index})",
                    Self::MIN,
                    Self::MAX
                ),
            )
        })
    }
}

impl From<WorkerId> for u16 {
    fn from(id: WorkerId) -> Self {
        id.0
    }
}

impl<'de> Deserialize<'de> for WorkerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(u16::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;

    #[test]
    fn ids_enforce_invariants_and_clock_backed_minting() {
        let clock = FakeClock::new(1_764_094_000_789);
        let d1 = DownloadId::from_clock(&clock);
        assert_eq!(d1, d1.to_string().parse().unwrap());
        assert!(DownloadId::parse("bad").is_err());
        assert!(DownloadId::try_from_uuid(Uuid::nil()).is_err());

        let e1 = EventId::from_clock(&clock);
        assert_eq!(e1, e1.to_string().parse().unwrap());
        assert_eq!(e1.as_uuid().get_version_num(), 7);
        assert!(EventId::try_from_uuid(Uuid::nil()).is_err());

        assert_eq!(WorkerId::try_new(0), None);
        assert_eq!(WorkerId::try_new(33), None);
        assert_eq!(WorkerId::try_new(1).unwrap().as_bin_marker(), 2);
        assert_eq!(WorkerId::try_new(32).unwrap().as_bin_marker(), 33);
    }
}

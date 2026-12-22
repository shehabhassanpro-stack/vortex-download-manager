//! IEEE-754 JavaScript safe-integer wrappers (`SafeJsUint`, `SafeJsInt`) for wire contracts (`C1-006`).
//!
//! Guarantees every integer crossing JSON / Tauri IPC / Specta boundaries stays strictly within
//! `-(2^53 - 1)..=(2^53 - 1)` and exports to TypeScript as non-nullable `number`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Error returned when converting an integer outside IEEE-754 safe-integer bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("integer value {value} is outside JavaScript safe-integer range [{min}, {max}]")]
pub struct SafeJsIntRangeError {
    /// Out-of-range value formatted as signed 128-bit integer.
    pub value: i128,
    /// Inclusive lower bound.
    pub min: i64,
    /// Inclusive upper bound.
    pub max: u64,
}

/// Non-negative integer bounded strictly to IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
///
/// Exports to TypeScript via `specta` as non-nullable `number` (never `number | null`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeJsUint(u64);

impl SafeJsUint {
    /// Maximum exact unsigned integer representable in IEEE-754 `f64` (`9_007_199_254_740_991`).
    pub const MAX: u64 = (1_u64 << 53) - 1;

    /// Constructs a [`SafeJsUint`] if `value <= Self::MAX`.
    #[must_use]
    pub const fn try_new(value: u64) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Constructs a [`SafeJsUint`], clamping values above `Self::MAX` to `Self::MAX`.
    #[must_use]
    pub const fn saturating_new(value: u64) -> Self {
        if value <= Self::MAX {
            Self(value)
        } else {
            Self(Self::MAX)
        }
    }

    /// Returns the validated inner `u64`.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SafeJsUint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u8> for SafeJsUint {
    fn from(v: u8) -> Self {
        Self(u64::from(v))
    }
}

impl From<u16> for SafeJsUint {
    fn from(v: u16) -> Self {
        Self(u64::from(v))
    }
}

impl From<u32> for SafeJsUint {
    fn from(v: u32) -> Self {
        Self(u64::from(v))
    }
}

impl From<SafeJsUint> for u64 {
    fn from(v: SafeJsUint) -> Self {
        v.0
    }
}

impl TryFrom<u64> for SafeJsUint {
    type Error = SafeJsIntRangeError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_new(value).ok_or(SafeJsIntRangeError {
            value: i128::from(value),
            min: 0,
            max: Self::MAX,
        })
    }
}

impl Serialize for SafeJsUint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 > Self::MAX {
            return Err(serde::ser::Error::custom(format!(
                "SafeJsUint {} exceeds MAX_SAFE_INTEGER ({})",
                self.0,
                Self::MAX
            )));
        }
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for SafeJsUint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SafeJsUintVisitor;

        impl de::Visitor<'_> for SafeJsUintVisitor {
            type Value = SafeJsUint;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a non-negative integer in 0..={}", SafeJsUint::MAX)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                SafeJsUint::try_new(v)
                    .ok_or_else(|| E::invalid_value(de::Unexpected::Unsigned(v), &self))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                let Ok(unsigned) = u64::try_from(v) else {
                    return Err(E::invalid_value(de::Unexpected::Signed(v), &self));
                };
                self.visit_u64(unsigned)
            }
        }

        deserializer.deserialize_any(SafeJsUintVisitor)
    }
}

#[cfg(feature = "specta")]
impl specta::Type for SafeJsUint {
    fn definition(types: &mut specta::Types) -> specta::datatype::DataType {
        // `u32` exports strictly as non-null TypeScript `number` under `specta-typescript 0.0.15`.
        <u32 as specta::Type>::definition(types)
    }
}

/// Signed integer bounded strictly to IEEE-754 safe-integer range `[-(2^53 - 1), 2^53 - 1]`.
///
/// Exports to TypeScript via `specta` as non-nullable `number` (never `number | null`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeJsInt(i64);

impl SafeJsInt {
    /// Maximum exact signed integer representable in IEEE-754 `f64` (`9_007_199_254_740_991`).
    pub const MAX: i64 = (1_i64 << 53) - 1;
    /// Minimum exact signed integer representable in IEEE-754 `f64` (`-9_007_199_254_740_991`).
    pub const MIN: i64 = -Self::MAX;

    /// Constructs a [`SafeJsInt`] if `value` is within `Self::MIN..=Self::MAX`.
    #[must_use]
    pub const fn try_new(value: i64) -> Option<Self> {
        if value >= Self::MIN && value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Constructs a [`SafeJsInt`], clamping out-of-range values into `Self::MIN..=Self::MAX`.
    #[must_use]
    pub const fn saturating_new(value: i64) -> Self {
        if value < Self::MIN {
            Self(Self::MIN)
        } else if value > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(value)
        }
    }

    /// Returns the validated inner `i64`.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl fmt::Display for SafeJsInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i8> for SafeJsInt {
    fn from(v: i8) -> Self {
        Self(i64::from(v))
    }
}

impl From<i16> for SafeJsInt {
    fn from(v: i16) -> Self {
        Self(i64::from(v))
    }
}

impl From<i32> for SafeJsInt {
    fn from(v: i32) -> Self {
        Self(i64::from(v))
    }
}

impl From<SafeJsInt> for i64 {
    fn from(v: SafeJsInt) -> Self {
        v.0
    }
}

impl TryFrom<i64> for SafeJsInt {
    type Error = SafeJsIntRangeError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::try_new(value).ok_or(SafeJsIntRangeError {
            value: i128::from(value),
            min: Self::MIN,
            max: SafeJsUint::MAX,
        })
    }
}

impl Serialize for SafeJsInt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 < Self::MIN || self.0 > Self::MAX {
            return Err(serde::ser::Error::custom(format!(
                "SafeJsInt {} is outside safe integer range [{}..={}]",
                self.0,
                Self::MIN,
                Self::MAX
            )));
        }
        serializer.serialize_i64(self.0)
    }
}

impl<'de> Deserialize<'de> for SafeJsInt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SafeJsIntVisitor;

        impl de::Visitor<'_> for SafeJsIntVisitor {
            type Value = SafeJsInt;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a signed integer in {}..={}",
                    SafeJsInt::MIN,
                    SafeJsInt::MAX
                )
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                SafeJsInt::try_new(v)
                    .ok_or_else(|| E::invalid_value(de::Unexpected::Signed(v), &self))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let Ok(signed) = i64::try_from(v) else {
                    return Err(E::invalid_value(de::Unexpected::Unsigned(v), &self));
                };
                self.visit_i64(signed)
            }
        }

        deserializer.deserialize_any(SafeJsIntVisitor)
    }
}

#[cfg(feature = "specta")]
impl specta::Type for SafeJsInt {
    fn definition(types: &mut specta::Types) -> specta::datatype::DataType {
        // `i32` exports strictly as non-null TypeScript `number` under `specta-typescript 0.0.15`.
        <i32 as specta::Type>::definition(types)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn safe_js_uint_round_trip_and_rejections() {
        assert_eq!(SafeJsUint::try_new(0).unwrap().get(), 0);
        assert_eq!(SafeJsUint::from(42_u32).to_string(), "42");
        assert_eq!(SafeJsUint::saturating_new(u64::MAX).get(), SafeJsUint::MAX);
        assert!(SafeJsUint::try_from(SafeJsUint::MAX + 1).is_err());

        let max = SafeJsUint::try_new(SafeJsUint::MAX).unwrap();
        let json = serde_json::to_string(&max).unwrap();
        assert_eq!(json, "9007199254740991");
        assert_eq!(serde_json::from_str::<SafeJsUint>(&json).unwrap(), max);

        for invalid in ["null", "true", "\"1\"", "-1", "1.5", "9007199254740992"] {
            assert!(
                serde_json::from_str::<SafeJsUint>(invalid).is_err(),
                "expected SafeJsUint rejection for `{invalid}`"
            );
        }
    }

    #[test]
    fn safe_js_int_round_trip_and_rejections() {
        assert_eq!(SafeJsInt::from(-7_i32).to_string(), "-7");
        assert_eq!(SafeJsInt::saturating_new(i64::MIN).get(), SafeJsInt::MIN);
        assert_eq!(SafeJsInt::saturating_new(i64::MAX).get(), SafeJsInt::MAX);
        assert!(SafeJsInt::try_from(SafeJsInt::MAX + 1).is_err());
        assert!(SafeJsInt::try_from(SafeJsInt::MIN - 1).is_err());

        for edge in [SafeJsInt::MIN, 0, SafeJsInt::MAX] {
            let val = SafeJsInt::try_new(edge).unwrap();
            let json = serde_json::to_string(&val).unwrap();
            assert_eq!(serde_json::from_str::<SafeJsInt>(&json).unwrap(), val);
        }

        for invalid in [
            "null",
            "false",
            "\"0\"",
            "0.5",
            "9007199254740992",
            "-9007199254740992",
        ] {
            assert!(
                serde_json::from_str::<SafeJsInt>(invalid).is_err(),
                "expected SafeJsInt rejection for `{invalid}`"
            );
        }
    }

    #[cfg(feature = "specta")]
    #[test]
    fn safe_js_integers_export_as_non_null_numbers() {
        let mut types = specta::Types::default();
        let u_dt = <SafeJsUint as specta::Type>::definition(&mut types);
        let i_dt = <SafeJsInt as specta::Type>::definition(&mut types);
        assert_eq!(u_dt, <u32 as specta::Type>::definition(&mut types));
        assert_eq!(i_dt, <i32 as specta::Type>::definition(&mut types));
    }
}

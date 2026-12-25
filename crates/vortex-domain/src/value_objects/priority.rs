//! Download queue scheduling [`Priority`] (`Critical > High > Normal > Low`).

use serde::{Deserialize, Serialize};

/// Scheduling priority inside a `Queue` (`Critical > High > Normal > Low`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// Background / lowest priority.
    Low = 1,
    /// Default user download priority.
    #[default]
    Normal = 2,
    /// Elevated priority scheduled ahead of `Normal`.
    High = 3,
    /// Immediate top-of-queue priority.
    Critical = 4,
}

impl Priority {
    /// Numeric priority weight (`1..=4`) for SQLite storage.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Restores [`Priority`] from its numeric weight (`<=1` -> `Low`, `2` -> `Normal`, `3` -> `High`, `>=4` -> `Critical`).
    #[must_use]
    pub const fn from_i32(val: i32) -> Self {
        match val {
            ..=1 => Self::Low,
            2 => Self::Normal,
            3 => Self::High,
            4.. => Self::Critical,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_orders_and_roundtrips_i32() {
        assert!(Priority::Critical > Priority::High);
        assert!(Priority::High > Priority::Normal);
        assert!(Priority::Normal > Priority::Low);
        assert_eq!(Priority::from_i32(Priority::High.as_i32()), Priority::High);
    }
}

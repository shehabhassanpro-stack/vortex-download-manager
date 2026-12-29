//! Validated [`QueueSchedule`] time-window evaluator supporting intra-day (`end == 1440`),
//! overnight midnight-spanning windows (`Sun -> Mon`), and DST-aware local time (`C1-057`, `W1-R3-09`).

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, VortexError};

use crate::DomainResult;
#[cfg(any(test, feature = "test-utils"))]
use crate::clock::Clock;
use crate::queue::civil_time::{
    CivilScheduleTime, LocalTimezone, MAX_UTC_OFFSET_MINUTES, MIN_UTC_OFFSET_MINUTES,
    MINUTES_PER_DAY, WEEKDAY_ALL_MASK, Weekday, unix_ms_to_weekday_and_minute,
};

/// Daily/weekly active time window for a scheduling queue (`SADD §8.10` / `C1-057`).
///
/// - When `start_minute_of_day < end_minute_of_day` (including `end_minute_of_day == 1440` for
///   `24:00`), the window is open on enabled days for `[start, end)`.
/// - When `start_minute_of_day > end_minute_of_day` (e.g., `22:00..06:00` overnight), the window
///   is open on an enabled day `D` from `[start, 24:00)` and continues across midnight onto
///   `D.next()` from `[00:00, end)`.
/// - Full-day windows on enabled days are expressed explicitly as `start = 0, end = 1440`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct QueueSchedule {
    /// Active days bitmask (`1..=0b0111_1111`; `bit 0 = Mon`, ..., `bit 6 = Sun`).
    pub days_mask: u8,
    /// Window start minute of day (`0..1440`, e.g., `22:00` = `1320`).
    pub start_minute_of_day: u16,
    /// Window end minute of day (`1..=1440`, e.g., `06:00` = `360` or `24:00` = `1440`).
    pub end_minute_of_day: u16,
    /// Optional fixed UTC offset in minutes (`-720..=840`, `0` = evaluate in local clock timezone).
    pub utc_offset_minutes: i16,
}

#[derive(Deserialize)]
struct RawQueueSchedule {
    days_mask: u8,
    start_minute_of_day: u16,
    end_minute_of_day: u16,
    #[serde(default)]
    utc_offset_minutes: i16,
}

impl TryFrom<RawQueueSchedule> for QueueSchedule {
    type Error = VortexError;

    fn try_from(raw: RawQueueSchedule) -> Result<Self, Self::Error> {
        let sched = Self {
            days_mask: raw.days_mask,
            start_minute_of_day: raw.start_minute_of_day,
            end_minute_of_day: raw.end_minute_of_day,
            utc_offset_minutes: raw.utc_offset_minutes,
        };
        sched.validate()?;
        Ok(sched)
    }
}

impl<'de> Deserialize<'de> for QueueSchedule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawQueueSchedule::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

impl QueueSchedule {
    /// Creates a validated [`QueueSchedule`] (`utc_offset_minutes = 0`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if any mask, minute, equality, or offset bound is violated.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new(
        days_mask: u8,
        start_minute_of_day: u16,
        end_minute_of_day: u16,
    ) -> DomainResult<Self> {
        let sched = Self {
            days_mask,
            start_minute_of_day,
            end_minute_of_day,
            utc_offset_minutes: 0,
        };
        sched.validate()?;
        Ok(sched)
    }

    /// Creates a daily (all 7 days) schedule for `[start_minute_of_day, end_minute_of_day)`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if start or end bounds are invalid.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn daily(start_minute_of_day: u16, end_minute_of_day: u16) -> DomainResult<Self> {
        Self::new(WEEKDAY_ALL_MASK, start_minute_of_day, end_minute_of_day)
    }

    /// Creates a schedule enabled only on the specified `days`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `days` is empty or time bounds are invalid.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn from_days(
        days: &[Weekday],
        start_minute_of_day: u16,
        end_minute_of_day: u16,
    ) -> DomainResult<Self> {
        let mask = days.iter().fold(0_u8, |acc, &d| acc | d.bit());
        Self::new(mask, start_minute_of_day, end_minute_of_day)
    }

    /// Attaches a fixed UTC timezone offset in minutes (`-720..=840`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `utc_offset_minutes` is outside `-720..=840`.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_utc_offset(mut self, utc_offset_minutes: i16) -> DomainResult<Self> {
        self.utc_offset_minutes = utc_offset_minutes;
        self.validate()?;
        Ok(self)
    }

    /// Validates schedule bounds (`1 <= days_mask <= 0x7F`, `start < 1440`, `1 <= end <= 1440`,
    /// `start != end`, and `utc_offset_minutes` in `-720..=840`) (`C1-057`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if any field falls outside permitted bounds.
    pub fn validate(&self) -> DomainResult<()> {
        if self.days_mask == 0 || (self.days_mask & !WEEKDAY_ALL_MASK) != 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "QueueSchedule days_mask must be non-zero using only bits 0..=6 (got {:#04x})",
                    self.days_mask
                ),
            ));
        }
        if self.start_minute_of_day >= MINUTES_PER_DAY {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "QueueSchedule start_minute_of_day must be < 1440 (got {})",
                    self.start_minute_of_day
                ),
            ));
        }
        if self.end_minute_of_day == 0 || self.end_minute_of_day > MINUTES_PER_DAY {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "QueueSchedule end_minute_of_day must be in 1..=1440 (got {})",
                    self.end_minute_of_day
                ),
            ));
        }
        if self.start_minute_of_day == self.end_minute_of_day {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "QueueSchedule start and end must differ (got {}; use 0..1440 for full day)",
                    self.start_minute_of_day
                ),
            ));
        }
        if !(MIN_UTC_OFFSET_MINUTES..=MAX_UTC_OFFSET_MINUTES).contains(&self.utc_offset_minutes) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "QueueSchedule utc_offset_minutes must be in -720..=840 (got {})",
                    self.utc_offset_minutes
                ),
            ));
        }
        Ok(())
    }

    /// Returns `true` if `day` is enabled in `days_mask`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_day_enabled(&self, day: Weekday) -> bool {
        self.is_day_enabled_inner(day)
    }

    const fn is_day_enabled_inner(self, day: Weekday) -> bool {
        (self.days_mask & day.bit()) != 0
    }

    /// Returns `true` if this schedule crosses midnight (`start_minute_of_day > end_minute_of_day`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_overnight(&self) -> bool {
        self.start_minute_of_day > self.end_minute_of_day
    }

    /// Evaluates whether the schedule window is open at `(day, minute_of_day)`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_open_at_day_minute(&self, day: Weekday, minute_of_day: u16) -> bool {
        self.is_open_at_day_minute_inner(day, minute_of_day)
    }

    const fn is_open_at_day_minute_inner(self, day: Weekday, minute_of_day: u16) -> bool {
        if self.days_mask == 0
            || (self.days_mask & !WEEKDAY_ALL_MASK) != 0
            || minute_of_day >= MINUTES_PER_DAY
            || self.start_minute_of_day >= MINUTES_PER_DAY
            || self.end_minute_of_day == 0
            || self.end_minute_of_day > MINUTES_PER_DAY
            || self.start_minute_of_day == self.end_minute_of_day
        {
            return false;
        }
        if self.start_minute_of_day < self.end_minute_of_day {
            self.is_day_enabled_inner(day)
                && minute_of_day >= self.start_minute_of_day
                && minute_of_day < self.end_minute_of_day
        } else {
            (minute_of_day >= self.start_minute_of_day && self.is_day_enabled_inner(day))
                || (minute_of_day < self.end_minute_of_day && self.is_day_enabled_inner(day.prev()))
        }
    }

    /// Evaluates whether the schedule window is active at a resolved local [`CivilScheduleTime`].
    #[must_use]
    pub const fn is_active_at(&self, civil: CivilScheduleTime) -> bool {
        if civil.weekday_mon0 >= 7 {
            return false;
        }
        self.is_open_at_day_minute_inner(
            Weekday::from_mon0(civil.weekday_mon0),
            civil.minute_of_day,
        )
    }

    /// Deterministically evaluates whether the window is open at `unix_ms` using `self.utc_offset_minutes`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_open_at(&self, unix_ms: i64) -> bool {
        self.is_open_at_inner(unix_ms)
    }

    pub(crate) const fn is_open_at_inner(self, unix_ms: i64) -> bool {
        let (day, minute_of_day) = unix_ms_to_weekday_and_minute(unix_ms, self.utc_offset_minutes);
        self.is_open_at_day_minute_inner(day, minute_of_day)
    }

    /// Evaluates whether the window is open at `unix_ms` in the given DST-capable [`LocalTimezone`].
    #[must_use]
    pub const fn is_open_at_timezone(&self, unix_ms: i64, tz: LocalTimezone) -> bool {
        self.is_active_at(tz.resolve_unix_ms(unix_ms))
    }

    /// Deterministically evaluates whether the window is open at `clock`'s local civil time (`C1-057`).
    ///
    /// When `self.utc_offset_minutes == 0`, delegates to `clock.local_civil_time()` (honoring
    /// configured local UTC offsets and DST rules); when a non-zero fixed offset was explicitly
    /// pinned on the schedule, honors `self.utc_offset_minutes`.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn is_open_now(&self, clock: &dyn Clock) -> bool {
        if self.utc_offset_minutes == 0 {
            self.is_active_at(clock.local_civil_time())
        } else {
            self.is_open_at_inner(clock.now_unix_ms())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::clock::FakeClock;
    use crate::queue::civil_time::{DstRule, DstTransitionPoint, days_from_civil};

    fn utc_ms_for(day: Weekday, hour: u16, minute: u16) -> i64 {
        let days_since_epoch = 4_i64 + i64::from(day as u8);
        let secs = days_since_epoch * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60;
        secs * 1_000
    }

    fn utc_ms_ymd_hm(year: i32, month: u8, day: u8, hour: u16, minute: u16) -> i64 {
        let days = days_from_civil(year, month, day);
        (days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60) * 1_000
    }

    #[test]
    fn overnight_midnight_spanning_schedule_handles_day_boundaries_and_sunday_wrap() {
        let sched = QueueSchedule::from_days(&[Weekday::Fri, Weekday::Sun], 23 * 60, 5 * 60)
            .expect("valid overnight schedule");
        assert!(sched.is_overnight());

        assert!(!sched.is_open_at(utc_ms_for(Weekday::Fri, 22, 59)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Fri, 23, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Fri, 23, 59)));

        assert!(sched.is_open_at(utc_ms_for(Weekday::Sat, 0, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Sat, 4, 59)));
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sat, 5, 0)));
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sat, 23, 30)));

        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sun, 1, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Sun, 23, 0)));

        assert!(sched.is_open_at(utc_ms_for(Weekday::Mon, 0, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Mon, 4, 59)));
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Mon, 5, 0)));

        let clock = FakeClock::new(utc_ms_for(Weekday::Mon, 3, 15));
        assert!(sched.is_open_now(&clock));
        clock.advance_ms(2 * 3_600 * 1_000);
        assert!(!sched.is_open_now(&clock));
    }

    #[test]
    fn dst_rule_evaluates_local_time_and_end_1440_accurately_across_transitions() {
        let eet_dst = LocalTimezone::Dst(DstRule {
            standard_offset_minutes: 120,
            dst_offset_minutes: 180,
            dst_start: DstTransitionPoint {
                month: 3,
                week: 5,
                weekday: Weekday::Sun,
                transition_minute: 3 * 60,
            },
            dst_end: DstTransitionPoint {
                month: 10,
                week: 5,
                weekday: Weekday::Sun,
                transition_minute: 4 * 60,
            },
        });
        let sched = QueueSchedule::new(Weekday::Mon.bit(), 22 * 60, 1440).unwrap();

        let clock = FakeClock::with_timezone(utc_ms_ymd_hm(2026, 7, 6, 20, 30), eet_dst);
        assert!(sched.is_open_now(&clock));
        assert_eq!(clock.local_civil_time().utc_offset_minutes, 180);

        clock.set_unix_ms(utc_ms_ymd_hm(2026, 7, 6, 21, 0));
        assert!(!sched.is_open_now(&clock));

        clock.set_unix_ms(utc_ms_ymd_hm(2026, 7, 6, 23, 30));
        assert!(!sched.is_open_now(&clock));

        clock.set_unix_ms(utc_ms_ymd_hm(2026, 1, 5, 21, 30));
        assert_eq!(clock.local_civil_time().utc_offset_minutes, 120);
        assert!(sched.is_open_now(&clock));
    }

    proptest! {
        #[test]
        fn proptest_overnight_schedule_total_open_minutes_per_week_matches_exact_duration(
            days_mask in 1_u8..=WEEKDAY_ALL_MASK,
            start in 2_u16..MINUTES_PER_DAY,
            end_raw in 1_u16..MINUTES_PER_DAY,
        ) {
            let end = (end_raw % (start - 1)) + 1;
            let sched = QueueSchedule::new(days_mask, start, end).unwrap();
            prop_assert!(sched.is_overnight());

            let enabled_days = days_mask.count_ones();
            let expected_open_minutes = enabled_days * u32::from(MINUTES_PER_DAY - start + end);

            let mut actual_open = 0_u32;
            for day in Weekday::ALL {
                for minute in 0..MINUTES_PER_DAY {
                    let ts = utc_ms_for(day, minute / 60, minute % 60);
                    let open_by_ts = sched.is_open_at(ts);
                    let open_by_dm = sched.is_open_at_day_minute(day, minute);
                    prop_assert_eq!(open_by_ts, open_by_dm);
                    if open_by_ts {
                        actual_open += 1;
                    }
                }
            }
            prop_assert_eq!(actual_open, expected_open_minutes);
        }

        #[test]
        fn proptest_intraday_schedule_including_1440_matches_exact_open_minutes(
            days_mask in 1_u8..=WEEKDAY_ALL_MASK,
            start in 0_u16..MINUTES_PER_DAY,
            span in 1_u16..=MINUTES_PER_DAY,
        ) {
            let end = start.saturating_add(span).min(MINUTES_PER_DAY);
            let sched = QueueSchedule::new(days_mask, start, end).unwrap();
            prop_assert!(!sched.is_overnight());

            let enabled_days = days_mask.count_ones();
            let expected_open_minutes = enabled_days * u32::from(end - start);

            let mut actual_open = 0_u32;
            for day in Weekday::ALL {
                for minute in 0..MINUTES_PER_DAY {
                    if sched.is_open_at_day_minute(day, minute) {
                        actual_open += 1;
                    }
                }
            }
            prop_assert_eq!(actual_open, expected_open_minutes);
        }
    }
}

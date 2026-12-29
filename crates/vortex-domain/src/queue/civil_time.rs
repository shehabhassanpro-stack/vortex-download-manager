//! Pure proleptic Gregorian civil calendar math, [`Weekday`], [`CivilScheduleTime`],
//! and zero-dependency [`DstRule`] / [`LocalTimezone`] resolution (`C1-057`, `W1-R3-09`).

use serde::{Deserialize, Serialize};

/// Total minutes in a 24-hour calendar day (`0..=1440`, with `1440` = `24:00` end-of-day).
pub(crate) const MINUTES_PER_DAY: u16 = 1_440;

/// Bitmask enabling all seven days of the week (`Mon..=Sun`).
pub const WEEKDAY_ALL_MASK: u8 = 0b0111_1111;

/// Minimum supported UTC offset in minutes (`UTC-12:00`).
pub(crate) const MIN_UTC_OFFSET_MINUTES: i16 = -720;

/// Maximum supported UTC offset in minutes (`UTC+14:00`).
pub(crate) const MAX_UTC_OFFSET_MINUTES: i16 = 840;

/// Days of the week ordered Monday (`bit 0`) through Sunday (`bit 6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    /// Monday (`bit 0`).
    Mon = 0,
    /// Tuesday (`bit 1`).
    Tue = 1,
    /// Wednesday (`bit 2`).
    Wed = 2,
    /// Thursday (`bit 3`).
    Thu = 3,
    /// Friday (`bit 4`).
    Fri = 4,
    /// Saturday (`bit 5`).
    Sat = 5,
    /// Sunday (`bit 6`).
    Sun = 6,
}

impl Weekday {
    /// All weekdays in canonical Monday-first order.
    pub const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    /// Single-bit mask (`1 << idx`) for this weekday inside `QueueSchedule::days_mask`.
    #[must_use]
    pub const fn bit(self) -> u8 {
        1_u8 << (self as u8)
    }

    /// Previous calendar day (`Mon.prev() == Sun`), used for overnight window continuation.
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Next calendar day (`Sun.next() == Mon`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Mon => Self::Tue,
            Self::Tue => Self::Wed,
            Self::Wed => Self::Thu,
            Self::Thu => Self::Fri,
            Self::Fri => Self::Sat,
            Self::Sat => Self::Sun,
            Self::Sun => Self::Mon,
        }
    }

    /// Maps a Monday-based day index (`0..=6`, modulo 7) to [`Weekday`].
    #[must_use]
    pub const fn from_mon0(index: u8) -> Self {
        match index % 7 {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// Pure local civil wall-clock timestamp used for DST-aware schedule evaluation (`C1-057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CivilScheduleTime {
    /// Proleptic Gregorian year (e.g., `2026`).
    pub year: i32,
    /// Calendar month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Monday-based weekday index (`0 = Mon .. 6 = Sun`).
    pub weekday_mon0: u8,
    /// Local wall-clock minute of day (`0..1440`).
    pub minute_of_day: u16,
    /// Active UTC offset in minutes at this instant (including any DST adjustment).
    pub utc_offset_minutes: i16,
    /// `true` when this local civil minute lies inside a fall-back DST fold (ambiguous hour).
    pub is_dst_ambiguous: bool,
}

/// Alias matching `BP03 §2.1.1` prose terminology.
pub type LocalCivilTime = CivilScheduleTime;

impl CivilScheduleTime {
    /// Converts `unix_ms` to [`CivilScheduleTime`] using a fixed `utc_offset_minutes`.
    #[must_use]
    pub const fn from_unix_ms_with_offset(
        unix_ms: i64,
        utc_offset_minutes: i16,
        is_dst_ambiguous: bool,
    ) -> Self {
        let offset_ms = (utc_offset_minutes as i64) * 60_000;
        let shifted_ms = unix_ms.saturating_add(offset_ms);
        let total_secs = shifted_ms.div_euclid(1_000);
        let days_since_epoch = total_secs.div_euclid(86_400);
        let secs_in_day = total_secs.rem_euclid(86_400);
        let minute_of_day = i64_to_u16_clamped(secs_in_day / 60);
        let weekday_mon0 = i64_to_u8_clamped((days_since_epoch + 3).rem_euclid(7));
        let (year, month, day) = civil_from_days(days_since_epoch);
        Self {
            year,
            month,
            day,
            weekday_mon0,
            minute_of_day,
            utc_offset_minutes,
            is_dst_ambiguous,
        }
    }

    /// Converts `unix_ms` to UTC [`CivilScheduleTime`].
    #[must_use]
    pub const fn from_unix_ms_utc(unix_ms: i64) -> Self {
        Self::from_unix_ms_with_offset(unix_ms, 0, false)
    }

    /// Strongly typed [`Weekday`] corresponding to `weekday_mon0`.
    #[must_use]
    pub const fn weekday(self) -> Weekday {
        Weekday::from_mon0(self.weekday_mon0)
    }
}

/// POSIX / RFC 8536 `Mm.w.d` annual daylight-saving transition point (`C1-057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DstTransitionPoint {
    /// Calendar month (`1..=12`).
    pub month: u8,
    /// Occurrence of `weekday` within `month`: `1..=4` for Nth, `5` for last occurrence.
    pub week: u8,
    /// Target weekday of the transition.
    pub weekday: Weekday,
    /// Local wall-clock minute at which the transition triggers (e.g. `120` for `02:00`).
    pub transition_minute: u16,
}

/// Pure annual standard/DST rule supporting both Northern and Southern hemispheres (`C1-057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DstRule {
    /// Standard-time UTC offset in minutes (e.g. `+120` for `UTC+02:00`).
    pub standard_offset_minutes: i16,
    /// Daylight-saving UTC offset in minutes (e.g. `+180` for `UTC+03:00`).
    pub dst_offset_minutes: i16,
    /// Transition from standard time into DST (spring forward).
    pub dst_start: DstTransitionPoint,
    /// Transition from DST back into standard time (fall back).
    pub dst_end: DstTransitionPoint,
}

impl DstRule {
    /// Resolves `unix_ms` into local [`CivilScheduleTime`] applying this DST rule deterministically.
    #[must_use]
    pub const fn resolve_unix_ms(self, unix_ms: i64) -> CivilScheduleTime {
        let utc_s = unix_ms.div_euclid(1_000);
        let approx_local_s = utc_s.saturating_add((self.standard_offset_minutes as i64) * 60);
        let (year, _, _) = civil_from_days(approx_local_s.div_euclid(86_400));

        let start_utc_s = transition_utc_secs(year, self.dst_start, self.standard_offset_minutes);
        let end_utc_s = transition_utc_secs(year, self.dst_end, self.dst_offset_minutes);

        let in_dst = if start_utc_s <= end_utc_s {
            utc_s >= start_utc_s && utc_s < end_utc_s
        } else {
            utc_s >= start_utc_s || utc_s < end_utc_s
        };

        let shift_s = ((self.dst_offset_minutes as i64) - (self.standard_offset_minutes as i64))
            .abs()
            .saturating_mul(60);
        let is_dst_ambiguous = shift_s > 0
            && utc_s >= end_utc_s.saturating_sub(shift_s)
            && utc_s < end_utc_s.saturating_add(shift_s);

        let active_offset = if in_dst {
            self.dst_offset_minutes
        } else {
            self.standard_offset_minutes
        };
        CivilScheduleTime::from_unix_ms_with_offset(unix_ms, active_offset, is_dst_ambiguous)
    }
}

/// Pure timezone configuration for deterministic local civil time resolution (`C1-057`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LocalTimezone {
    /// Coordinated Universal Time (`UTC+00:00`).
    #[default]
    Utc,
    /// Fixed UTC offset in minutes (`-720..=840`, no DST transitions).
    FixedOffsetMinutes(i16),
    /// Annual standard/DST rule (zero OS I/O, supports Spring-Forward & Fall-Back).
    Dst(DstRule),
}

impl LocalTimezone {
    /// Resolves `unix_ms` into local [`CivilScheduleTime`].
    #[must_use]
    pub const fn resolve_unix_ms(self, unix_ms: i64) -> CivilScheduleTime {
        match self {
            Self::Utc => CivilScheduleTime::from_unix_ms_utc(unix_ms),
            Self::FixedOffsetMinutes(offset) => {
                let clamped = if offset < MIN_UTC_OFFSET_MINUTES {
                    MIN_UTC_OFFSET_MINUTES
                } else if offset > MAX_UTC_OFFSET_MINUTES {
                    MAX_UTC_OFFSET_MINUTES
                } else {
                    offset
                };
                CivilScheduleTime::from_unix_ms_with_offset(unix_ms, clamped, false)
            }
            Self::Dst(rule) => rule.resolve_unix_ms(unix_ms),
        }
    }
}

/// Decomposes a Unix epoch millisecond timestamp (adjusted by `utc_offset_minutes`) into
/// `(Weekday, minute_of_day)` using overflow-safe Euclidean arithmetic.
///
/// `1970-01-01T00:00:00Z` was a Thursday (`Weekday::Thu`).
#[must_use]
pub(crate) const fn unix_ms_to_weekday_and_minute(
    unix_ms: i64,
    utc_offset_minutes: i16,
) -> (Weekday, u16) {
    let civil = CivilScheduleTime::from_unix_ms_with_offset(unix_ms, utc_offset_minutes, false);
    (civil.weekday(), civil.minute_of_day)
}

/// Converts a proleptic Gregorian `(year, month, day)` date to signed days since `1970-01-01`.
#[must_use]
pub(crate) const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let m_clamped = if month < 1 {
        1
    } else if month > 12 {
        12
    } else {
        month
    };
    let y = (year as i64) - if m_clamped <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m_clamped as i64;
    let d = (if day < 1 { 1 } else { day }) as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts signed days since `1970-01-01` to proleptic Gregorian `(year, month, day)`.
#[must_use]
pub(crate) const fn civil_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (
        i64_to_i32_clamped(year),
        i64_to_u8_clamped(m),
        i64_to_u8_clamped(d),
    )
}

const fn i64_to_u8_clamped(v: i64) -> u8 {
    let clamped = if v < 0 {
        0
    } else if v > 255 {
        255
    } else {
        v
    };
    let [b0, ..] = clamped.to_le_bytes();
    b0
}

const fn i64_to_u16_clamped(v: i64) -> u16 {
    let clamped = if v < 0 {
        0
    } else if v > 65_535 {
        65_535
    } else {
        v
    };
    let [b0, b1, ..] = clamped.to_le_bytes();
    u16::from_le_bytes([b0, b1])
}

const fn i64_to_i32_clamped(v: i64) -> i32 {
    let clamped = if v < -2_147_483_648 {
        -2_147_483_648
    } else if v > 2_147_483_647 {
        2_147_483_647
    } else {
        v
    };
    let [b0, b1, b2, b3, ..] = clamped.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

const fn nth_weekday_of_month(year: i32, month: u8, weekday: Weekday, week: u8) -> u8 {
    let dim = days_in_month(year, month);
    let first_days = days_from_civil(year, month, 1);
    let first_mon0 = i64_to_u8_clamped((first_days + 3).rem_euclid(7));
    let target = weekday as u8;
    let first_occ = 1 + ((target + 7 - first_mon0) % 7);
    if week >= 5 {
        let mut d = first_occ;
        while d + 7 <= dim {
            d += 7;
        }
        d
    } else {
        let shift = if week <= 1 { 0 } else { (week - 1) * 7 };
        let cand = first_occ + shift;
        if cand > dim { dim } else { cand }
    }
}

const fn transition_utc_secs(year: i32, pt: DstTransitionPoint, pre_offset_min: i16) -> i64 {
    let day = nth_weekday_of_month(year, pt.month, pt.weekday, pt.week);
    let days = days_from_civil(year, pt.month, day);
    let local_s = days * 86_400 + (pt.transition_minute as i64) * 60;
    local_s - (pre_offset_min as i64) * 60
}

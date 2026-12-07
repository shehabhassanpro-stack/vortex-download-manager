//! Pure domain scheduling queue, time-window schedule (including overnight midnight-spanning
//! windows), safe post-completion action, and `(Priority DESC, FIFO)` binary-heap models
//! (`P2-T13` / `SADD §7.2`, `§8.10`, `§9`).
//!
//! 100% pure Rust with zero OS I/O and `#![forbid(unsafe_code)]`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use serde::{Deserialize, Serialize};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::DomainResult;
use crate::clock::Clock;
use crate::value_objects::{DownloadId, Priority, QueueId};

/// Mandatory cancellable countdown duration before any queue post-completion action executes (`SADD §8.10`).
pub const POST_ACTION_COUNTDOWN_SECS: u32 = 30;

/// Total minutes in a 24-hour calendar day (`0..1440`).
pub const MINUTES_PER_DAY: u16 = 1_440;

/// Maximum permitted per-queue concurrency (`1..=32`).
pub const MAX_QUEUE_PARALLEL: u8 = 32;

/// Bitmask enabling all seven days of the week (`Mon..=Sun`).
pub const WEEKDAY_ALL_MASK: u8 = 0b0111_1111;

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

    /// Single-bit mask (`1 << idx`) for this weekday inside [`QueueSchedule::days_mask`].
    #[must_use]
    pub const fn bit(self) -> u8 {
        1_u8 << (self as u8)
    }

    /// Previous calendar day (`Mon.prev() == Sun`), used for overnight window continuation after midnight.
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

/// Decomposes a Unix epoch millisecond timestamp (adjusted by `utc_offset_minutes`) into
/// `(Weekday, minute_of_day)` using overflow-safe Euclidean arithmetic.
///
/// `1970-01-01T00:00:00Z` was a Thursday (`Weekday::Thu`).
#[must_use]
pub const fn unix_ms_to_weekday_and_minute(
    unix_ms: i64,
    utc_offset_minutes: i16,
) -> (Weekday, u16) {
    let offset_ms = (utc_offset_minutes as i64) * 60_000;
    let shifted_ms = unix_ms.saturating_add(offset_ms);
    let total_secs = shifted_ms.div_euclid(1_000);
    let days_since_epoch = total_secs.div_euclid(86_400);
    let secs_in_day = total_secs.rem_euclid(86_400);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let minute_of_day = (secs_in_day / 60) as u16;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let mon0 = (days_since_epoch + 3).rem_euclid(7) as u8;
    (Weekday::from_mon0(mon0), minute_of_day)
}

/// Daily/weekly active time window for a scheduling queue (`SADD §8.10`).
///
/// - When `start_minute_of_day < end_minute_of_day` (e.g., `08:00..18:00`), the window is open
///   on enabled days for `[start, end)`.
/// - When `start_minute_of_day > end_minute_of_day` (e.g., `22:00..06:00` overnight), the window
///   is open on an enabled day `D` from `[start, 24:00)` and continues across midnight onto
///   `D.next()` from `[00:00, end)`.
/// - When `start_minute_of_day == end_minute_of_day`, enabled days are open for the full 24 hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct QueueSchedule {
    /// Active days bitmask (`bit 0 = Mon`, ..., `bit 6 = Sun`; `0b0111_1111` = daily).
    pub days_mask: u8,
    /// Window start minute of day (`0..1440`, e.g., `22:00` = `1320`).
    pub start_minute_of_day: u16,
    /// Window end minute of day (`0..1440`, e.g., `06:00` = `360`).
    pub end_minute_of_day: u16,
    /// Optional fixed UTC offset in minutes (`-720..=840`, default `0` = UTC).
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl QueueSchedule {
    /// Creates a validated [`QueueSchedule`] in UTC (`utc_offset_minutes = 0`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if any minute or mask bound is invalid.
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
    /// Returns `VTX-SEC-001` if start or end minute is `>= 1440`.
    pub fn daily(start_minute_of_day: u16, end_minute_of_day: u16) -> DomainResult<Self> {
        Self::new(WEEKDAY_ALL_MASK, start_minute_of_day, end_minute_of_day)
    }

    /// Creates a schedule enabled only on the specified `days`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if start or end minute is `>= 1440`.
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
    pub fn with_utc_offset(mut self, utc_offset_minutes: i16) -> DomainResult<Self> {
        self.utc_offset_minutes = utc_offset_minutes;
        self.validate()?;
        Ok(self)
    }

    /// Validates schedule bounds (`days_mask <= 0x7F`, minutes `< 1440`, UTC offset in `-720..=840`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if any field falls outside permitted bounds.
    pub fn validate(&self) -> DomainResult<()> {
        if self.days_mask & !WEEKDAY_ALL_MASK != 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "QueueSchedule days_mask must only use bits 0..=6 (got {:#04x})",
                    self.days_mask
                ),
            ));
        }
        if self.start_minute_of_day >= MINUTES_PER_DAY {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "QueueSchedule start_minute_of_day must be < 1440 (got {})",
                    self.start_minute_of_day
                ),
            ));
        }
        if self.end_minute_of_day >= MINUTES_PER_DAY {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "QueueSchedule end_minute_of_day must be < 1440 (got {})",
                    self.end_minute_of_day
                ),
            ));
        }
        if !(-720..=840).contains(&self.utc_offset_minutes) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "QueueSchedule utc_offset_minutes must be in -720..=840 (got {})",
                    self.utc_offset_minutes
                ),
            ));
        }
        Ok(())
    }

    /// Returns `true` if `day` is enabled in `days_mask`.
    #[must_use]
    pub const fn is_day_enabled(&self, day: Weekday) -> bool {
        (self.days_mask & day.bit()) != 0
    }

    /// Returns `true` if this schedule crosses midnight (`start_minute_of_day > end_minute_of_day`).
    #[must_use]
    pub const fn is_overnight(&self) -> bool {
        self.start_minute_of_day > self.end_minute_of_day
    }

    /// Evaluates whether the schedule window is open at `(day, minute_of_day)`.
    #[must_use]
    pub const fn is_open_at_day_minute(&self, day: Weekday, minute_of_day: u16) -> bool {
        if self.days_mask == 0 || minute_of_day >= MINUTES_PER_DAY {
            return false;
        }
        if self.start_minute_of_day < self.end_minute_of_day {
            self.is_day_enabled(day)
                && minute_of_day >= self.start_minute_of_day
                && minute_of_day < self.end_minute_of_day
        } else if self.start_minute_of_day > self.end_minute_of_day {
            (minute_of_day >= self.start_minute_of_day && self.is_day_enabled(day))
                || (minute_of_day < self.end_minute_of_day && self.is_day_enabled(day.prev()))
        } else {
            self.is_day_enabled(day)
        }
    }

    /// Deterministically evaluates whether the window is open at `unix_ms`.
    #[must_use]
    pub const fn is_open_at(&self, unix_ms: i64) -> bool {
        let (day, minute_of_day) = unix_ms_to_weekday_and_minute(unix_ms, self.utc_offset_minutes);
        self.is_open_at_day_minute(day, minute_of_day)
    }

    /// Deterministically evaluates whether the window is open at `clock.now_unix_ms()`.
    #[must_use]
    pub fn is_open_now(&self, clock: &dyn Clock) -> bool {
        self.is_open_at(clock.now_unix_ms())
    }
}

/// Strictly enumerated safe post-completion actions executed only after a cancellable `30s`
/// countdown (`SADD §8.10`, zero arbitrary shell strings -> eliminates `TH-19` injection surface).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum PostCompleteAction {
    /// Do nothing when the queue completes.
    #[default]
    None,
    /// Gracefully flush and exit Vortex.
    ExitVortex,
    /// Put the operating system to sleep (`SetSuspendState` on Windows).
    SleepSystem,
    /// Gracefully shut down the operating system (`InitiateSystemShutdownExW` on Windows).
    ShutdownSystem,
}

impl PostCompleteAction {
    /// Canonical lowercase storage/wire slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ExitVortex => "exit_vortex",
            Self::SleepSystem => "sleep_system",
            Self::ShutdownSystem => "shutdown_system",
        }
    }

    /// Parses canonical and legacy `v1` SQLite action slugs safely (unknown values default to `None`).
    #[must_use]
    pub fn parse_compat(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exit_vortex" | "exit" => Self::ExitVortex,
            "sleep_system" | "sleep" => Self::SleepSystem,
            "shutdown_system" | "shutdown" => Self::ShutdownSystem,
            _ => Self::None,
        }
    }

    /// Returns `true` if completing a queue run should trigger the `30s` cancellable countdown.
    #[must_use]
    pub const fn is_actionable(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Domain entity modeling a multi-queue scheduling policy (`SADD §7.2` & `§8.10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct Queue {
    /// Unique queue slug (`"main"`, `"night"`, ...).
    pub id: QueueId,
    /// Human-readable display name.
    pub name: String,
    /// Maximum simultaneous active downloads in this queue (`1..=32`).
    pub max_parallel: u8,
    /// Optional per-queue bandwidth ceiling in bytes/sec (`None` = unlimited).
    #[cfg_attr(feature = "specta", specta(type = Option<f64>))]
    pub speed_limit_bps: Option<u64>,
    /// Master enable switch for scheduling this queue.
    pub enabled: bool,
    /// Optional daily/weekly time window (supports overnight midnight-spanning windows).
    pub schedule: Option<QueueSchedule>,
    /// Safe post-completion action triggered after a cancellable `30s` countdown.
    pub post_action: PostCompleteAction,
}

impl Queue {
    /// Built-in default Main Queue (`id = "main"`, `max_parallel = 3`, always open, no post-action).
    #[must_use]
    pub fn main_default() -> Self {
        Self {
            id: QueueId::main_queue(),
            name: "Main Queue".to_owned(),
            max_parallel: 3,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        }
    }

    /// Returns `true` if this is the protected built-in Main Queue (`"main"`).
    #[must_use]
    pub fn is_main(&self) -> bool {
        self.id.as_str() == QueueId::MAIN_ID
    }

    /// Enforces that the built-in Main Queue (`"main"`) can never be deleted.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` when `id` is the default Main Queue.
    pub fn ensure_deletable(id: &QueueId) -> DomainResult<()> {
        if id.as_str() == QueueId::MAIN_ID {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Cannot delete the built-in Main Queue",
            ));
        }
        Ok(())
    }

    /// Validates all domain invariants on [`Queue`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `name`, `max_parallel`, or `schedule` violate invariants.
    pub fn validate(&self) -> DomainResult<()> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Queue name must be 1..=64 non-whitespace characters",
            ));
        }
        if !(1..=MAX_QUEUE_PARALLEL).contains(&self.max_parallel) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                format!(
                    "Queue max_parallel must be in 1..={MAX_QUEUE_PARALLEL} (got {})",
                    self.max_parallel
                ),
            ));
        }
        if let Some(sched) = &self.schedule {
            sched.validate()?;
        }
        Ok(())
    }

    /// Evaluates whether this queue is permitted to run transfers at `unix_ms`.
    #[must_use]
    pub const fn is_window_open_at(&self, unix_ms: i64) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.schedule {
            Some(sched) => sched.is_open_at(unix_ms),
            None => true,
        }
    }

    /// Evaluates whether this queue is permitted to run transfers at `clock.now_unix_ms()`.
    #[must_use]
    pub fn is_window_open_now(&self, clock: &dyn Clock) -> bool {
        self.is_window_open_at(clock.now_unix_ms())
    }
}

/// Fair `(Priority DESC, created_seq ASC)` queue backed by `BinaryHeap<(Priority, Reverse<u64>, DownloadId)>`
/// (`SADD §9`) with O(1) lazy tombstone removal and FIFO-preserving re-prioritization.
#[derive(Debug, Default)]
pub struct QueuePriorityHeap {
    next_seq: u64,
    heap: BinaryHeap<(Priority, Reverse<u64>, DownloadId)>,
    live: HashMap<DownloadId, (Priority, u64)>,
}

impl QueuePriorityHeap {
    /// Creates an empty [`QueuePriorityHeap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            heap: BinaryHeap::new(),
            live: HashMap::new(),
        }
    }

    /// Enqueues `id` with `priority` assigning the next monotonic FIFO sequence number.
    /// If `id` is already present, updates its priority while preserving its original FIFO sequence.
    pub fn push(&mut self, id: DownloadId, priority: Priority) -> u64 {
        if let Some(&(existing_prio, existing_seq)) = self.live.get(&id) {
            if existing_prio != priority {
                self.live.insert(id, (priority, existing_seq));
                self.heap.push((priority, Reverse(existing_seq), id));
            }
            return existing_seq;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.push_with_seq(id, priority, seq);
        seq
    }

    /// Enqueues `id` with an explicit caller-supplied global FIFO sequence number `seq`.
    pub fn push_with_seq(&mut self, id: DownloadId, priority: Priority, seq: u64) {
        self.next_seq = self.next_seq.max(seq.saturating_add(1));
        self.live.insert(id, (priority, seq));
        self.heap.push((priority, Reverse(seq), id));
    }

    /// Updates `id`'s priority in place while preserving its original FIFO creation sequence.
    /// Returns `true` if `id` was present in the queue.
    pub fn update_priority(&mut self, id: DownloadId, new_priority: Priority) -> bool {
        let Some(&(old_prio, seq)) = self.live.get(&id) else {
            return false;
        };
        if old_prio != new_priority {
            self.live.insert(id, (new_priority, seq));
            self.heap.push((new_priority, Reverse(seq), id));
        }
        true
    }

    /// Removes `id` from the queue if present, returning its `(Priority, created_seq)`.
    pub fn remove(&mut self, id: DownloadId) -> Option<(Priority, u64)> {
        self.live.remove(&id)
    }

    /// Peeks the highest `(Priority DESC, created_seq ASC)` live entry without removing it.
    pub fn peek(&mut self) -> Option<(Priority, u64, DownloadId)> {
        self.discard_stale_top();
        self.heap
            .peek()
            .map(|&(prio, Reverse(seq), id)| (prio, seq, id))
    }

    /// Pops the next `(Priority, created_seq, DownloadId)` in strict `(Priority DESC, FIFO)` order.
    pub fn pop_entry(&mut self) -> Option<(Priority, u64, DownloadId)> {
        self.discard_stale_top();
        let (prio, Reverse(seq), id) = self.heap.pop()?;
        let _ = self.live.remove(&id);
        Some((prio, seq, id))
    }

    /// Pops the next [`DownloadId`] in strict `(Priority DESC, FIFO)` order.
    pub fn pop(&mut self) -> Option<DownloadId> {
        self.pop_entry().map(|(_, _, id)| id)
    }

    /// Returns `true` if `id` is currently queued.
    #[must_use]
    pub fn contains(&self, id: DownloadId) -> bool {
        self.live.contains_key(&id)
    }

    /// Number of live queued downloads.
    #[must_use]
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Returns `true` if no live downloads are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Removes all queued downloads and returns their IDs.
    pub fn drain_all(&mut self) -> Vec<DownloadId> {
        self.heap.clear();
        self.live.drain().map(|(id, _)| id).collect()
    }

    fn discard_stale_top(&mut self) {
        while let Some(&(prio, Reverse(seq), id)) = self.heap.peek() {
            if self.live.get(&id).copied() == Some((prio, seq)) {
                break;
            }
            let _ = self.heap.pop();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::clock::FakeClock;

    /// Helper: builds a UTC Unix ms timestamp for `day` (using the week of 1970-01-05 Mon .. 1970-01-11 Sun)
    /// at `(hour, minute)`.
    fn utc_ms_for(day: Weekday, hour: u16, minute: u16) -> i64 {
        // 1970-01-05T00:00:00Z = day 4 since epoch = Monday
        let days_since_epoch = 4_i64 + i64::from(day as u8);
        let secs = days_since_epoch * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60;
        secs * 1_000
    }

    #[test]
    fn overnight_midnight_spanning_schedule_handles_day_boundaries_and_sunday_wrap() {
        // Window 23:00 -> 05:00 enabled ONLY on Friday and Sunday
        let sched = QueueSchedule::from_days(&[Weekday::Fri, Weekday::Sun], 23 * 60, 5 * 60)
            .expect("valid overnight schedule");
        assert!(sched.is_overnight());

        // Friday 22:59 -> closed; 23:00 -> open; 23:59 -> open
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Fri, 22, 59)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Fri, 23, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Fri, 23, 59)));

        // Saturday 00:00..04:59 -> continuation of Friday's overnight window -> open!
        assert!(sched.is_open_at(utc_ms_for(Weekday::Sat, 0, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Sat, 4, 59)));
        // Saturday 05:00 -> closed! Saturday 23:30 -> closed (Sat itself is not enabled)!
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sat, 5, 0)));
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sat, 23, 30)));

        // Sunday 01:00 -> closed (Sat was not enabled); Sunday 23:00 -> open
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Sun, 1, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Sun, 23, 0)));

        // Monday 00:00..04:59 -> continuation of Sunday's overnight window (Sun -> Mon wrap)!
        assert!(sched.is_open_at(utc_ms_for(Weekday::Mon, 0, 0)));
        assert!(sched.is_open_at(utc_ms_for(Weekday::Mon, 4, 59)));
        assert!(!sched.is_open_at(utc_ms_for(Weekday::Mon, 5, 0)));

        // FakeClock integration check
        let clock = FakeClock::new(utc_ms_for(Weekday::Mon, 3, 15));
        assert!(sched.is_open_now(&clock));
        clock.advance_ms(2 * 3_600 * 1_000); // 05:15
        assert!(!sched.is_open_now(&clock));
    }

    #[test]
    fn default_main_queue_deletion_is_rejected_and_post_action_compat_parses_safely() {
        let err = Queue::ensure_deletable(&QueueId::main_queue()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert!(Queue::ensure_deletable(&QueueId::new("night").unwrap()).is_ok());

        let main = Queue::main_default();
        assert!(main.is_main());
        assert!(main.validate().is_ok());

        assert_eq!(
            PostCompleteAction::parse_compat("shutdown"),
            PostCompleteAction::ShutdownSystem
        );
        assert_eq!(
            PostCompleteAction::parse_compat("sleep_system"),
            PostCompleteAction::SleepSystem
        );
        assert_eq!(
            PostCompleteAction::parse_compat("exit"),
            PostCompleteAction::ExitVortex
        );
        // Arbitrary shell strings collapse strictly to None (`TH-19`)
        assert_eq!(
            PostCompleteAction::parse_compat("cmd.exe /c calc"),
            PostCompleteAction::None
        );
    }

    #[test]
    fn priority_heap_enforces_priority_desc_then_fifo_and_preserves_seq_on_reprioritize() {
        let mut heap = QueuePriorityHeap::new();
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();
        let d3 = DownloadId::new();
        let d4 = DownloadId::new();

        heap.push(d1, Priority::Normal); // seq 1
        heap.push(d2, Priority::High); // seq 2
        heap.push(d3, Priority::Normal); // seq 3
        heap.push(d4, Priority::Critical); // seq 4

        // Promote d1 to High: original seq=1 beats d2's seq=2!
        assert!(heap.update_priority(d1, Priority::High));
        // Remove d3
        assert!(heap.remove(d3).is_some());

        assert_eq!(heap.pop(), Some(d4)); // Critical
        assert_eq!(heap.pop(), Some(d1)); // High (seq 1)
        assert_eq!(heap.pop(), Some(d2)); // High (seq 2)
        assert_eq!(heap.pop(), None);
        assert!(heap.is_empty());
    }

    proptest! {
        #[test]
        fn proptest_overnight_schedule_total_open_minutes_per_week_matches_exact_duration(
            days_mask in 0_u8..=WEEKDAY_ALL_MASK,
            start in 1_u16..MINUTES_PER_DAY,
            end_offset in 1_u16..MINUTES_PER_DAY,
        ) {
            // Ensure start > end (strictly overnight)
            let end = end_offset % start;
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
        fn proptest_priority_heap_always_dequeues_priority_desc_then_fifo(
            priorities in prop::collection::vec(1_i32..=4_i32, 1..64)
        ) {
            let mut heap = QueuePriorityHeap::new();
            let mut expected: Vec<(Priority, u64, DownloadId)> = Vec::with_capacity(priorities.len());

            for raw_p in priorities {
                let p = Priority::from_i32(raw_p);
                let id = DownloadId::new();
                let seq = heap.push(id, p);
                expected.push((p, seq, id));
            }

            expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

            let mut actual = Vec::with_capacity(expected.len());
            while let Some(entry) = heap.pop_entry() {
                actual.push(entry);
            }
            prop_assert_eq!(actual, expected);
        }
    }
}

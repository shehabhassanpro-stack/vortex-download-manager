//! Deterministic time abstraction (`Clock` trait — `P1-T01` / `ADR-018` / `C1-038`).
//!
//! Pure `std::time` + atomics with zero async or OS I/O dependencies so domain policies,
//! EWMA estimators, and engine backoff schedules are 100% deterministic in tests.

#[cfg(any(test, feature = "test-utils"))]
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering, fence};
#[cfg(any(test, feature = "test-utils"))]
use std::sync::{Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use uuid::{NoContext, Timestamp, Uuid};
use vortex_error::TraceId;

use crate::queue::{CivilScheduleTime, LocalTimezone};

/// Maximum 48-bit millisecond timestamp encodable in RFC 9562 `UUIDv7`.
const MAX_UUIDV7_UNIX_MS: u64 = (1_u64 << 48) - 1;

/// Pure time source for monotonic elapsed measurements and Unix wall-clock timestamps.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Current wall-clock timestamp in milliseconds since Unix epoch (`1970-01-01T00:00:00Z`).
    fn now_unix_ms(&self) -> i64;

    /// Monotonically non-decreasing nanoseconds since clock creation.
    fn monotonic_ns(&self) -> u64;

    /// Monotonically non-decreasing milliseconds since clock creation.
    fn monotonic_ms(&self) -> u64 {
        self.monotonic_ns() / 1_000_000
    }

    /// Mints a deterministic RFC 9562 `UUIDv7` [`TraceId`] anchored to this clock's wall time.
    fn next_trace_id(&self) -> TraceId {
        TraceId::from_unix_ms(self.now_unix_ms())
    }

    /// Resolves the current local civil wall-clock time (`C1-057`) for DST-aware queue scheduling.
    fn local_civil_time(&self) -> CivilScheduleTime {
        CivilScheduleTime::from_unix_ms_utc(self.now_unix_ms())
    }
}

/// Builds an RFC 9562 `UUIDv7` embedding `unix_ms` (clamping negative values to `0`).
///
/// Guaranteed non-nil with version `7`, enabling deterministic `Clock`-backed domain IDs.
#[must_use]
pub(crate) fn uuid_v7_from_unix_ms(unix_ms: i64) -> Uuid {
    let clamped_ms = u64::try_from(unix_ms).unwrap_or(0).min(MAX_UUIDV7_UNIX_MS);
    let secs = clamped_ms / 1_000;
    let rem_ms = u32::try_from(clamped_ms % 1_000).unwrap_or(0);
    let subsec_nanos = rem_ms.saturating_mul(1_000_000);
    let ts = Timestamp::from_unix(NoContext, secs, subsec_nanos);
    Uuid::new_v7(ts)
}

/// Mints a non-nil `UUIDv7` anchored to [`SystemClock`] wall time (for legacy `::new()` helpers).
#[must_use]
pub(crate) fn system_uuid_v7() -> Uuid {
    uuid_v7_from_unix_ms(SystemClock::system_time_to_unix_ms(SystemTime::now()))
}

/// Mints a deterministic, non-nil, zero-syscall `TraceId` for pure validation APIs that do not
/// receive a caller [`TraceId`].
#[must_use]
pub(crate) fn domain_validation_trace_id() -> TraceId {
    TraceId::from_unix_ms(0)
}

/// Production clock backed by `std::time::SystemTime` and `std::time::Instant`.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
    timezone: LocalTimezone,
}

impl SystemClock {
    /// Creates a new [`SystemClock`] anchored at the current monotonic instant (UTC civil time).
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            timezone: LocalTimezone::Utc,
        }
    }

    /// Creates a [`SystemClock`] configured with a pure [`LocalTimezone`] / DST rule (`C1-057`).
    #[must_use]
    pub fn with_timezone(timezone: LocalTimezone) -> Self {
        Self {
            origin: Instant::now(),
            timezone,
        }
    }

    /// Converts a [`SystemTime`] into signed Unix epoch milliseconds, preserving exact negative
    /// timestamps prior to `1970-01-01T00:00:00Z` without collapsing them to `0` (`C1-038`).
    #[must_use]
    pub fn system_time_to_unix_ms(time: SystemTime) -> i64 {
        match time.duration_since(UNIX_EPOCH) {
            Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
            Err(err) => {
                let before_ms = err.duration().as_millis();
                if before_ms > i64::MAX as u128 {
                    i64::MIN
                } else {
                    let pos = i64::try_from(before_ms).unwrap_or(i64::MAX);
                    pos.saturating_neg()
                }
            }
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> i64 {
        Self::system_time_to_unix_ms(SystemTime::now())
    }

    fn monotonic_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn local_civil_time(&self) -> CivilScheduleTime {
        self.timezone.resolve_unix_ms(self.now_unix_ms())
    }
}

/// Lock-free seqlock deterministic clock for fast, zero-flakiness unit and integration tests.
///
/// Readers observe tear-free `(unix_ms, mono_ns)` snapshots via a generation seqlock (`seq`),
/// while writers serialize updates and saturate cleanly on overflow (`C1-038`). Supports
/// configurable pure [`LocalTimezone`] / DST rules for deterministic schedule tests (`C1-057`).
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug)]
pub struct FakeClock {
    writer_lock: Mutex<LocalTimezone>,
    seq: AtomicU64,
    unix_ms: AtomicI64,
    mono_ns: AtomicU64,
}

#[cfg(any(test, feature = "test-utils"))]
impl FakeClock {
    /// Creates a [`FakeClock`] starting at the specified Unix epoch millisecond timestamp (UTC).
    #[must_use]
    pub const fn new(initial_unix_ms: i64) -> Self {
        Self::with_timezone(initial_unix_ms, LocalTimezone::Utc)
    }

    /// Creates a [`FakeClock`] configured with an explicit [`LocalTimezone`] or DST rule (`C1-057`).
    #[must_use]
    pub const fn with_timezone(initial_unix_ms: i64, timezone: LocalTimezone) -> Self {
        Self {
            writer_lock: Mutex::new(timezone),
            seq: AtomicU64::new(0),
            unix_ms: AtomicI64::new(initial_unix_ms),
            mono_ns: AtomicU64::new(0),
        }
    }

    /// Updates the deterministic [`LocalTimezone`] used by [`Clock::local_civil_time`].
    pub fn set_timezone(&self, timezone: LocalTimezone) {
        let mut guard = self
            .writer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = timezone;
    }

    /// Returns the currently configured [`LocalTimezone`].
    #[must_use]
    pub fn timezone(&self) -> LocalTimezone {
        *self
            .writer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads an atomic, tear-free `(unix_ms, monotonic_ns)` pair via lock-free seqlock retries.
    #[must_use]
    pub fn snapshot(&self) -> (i64, u64) {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            fence(Ordering::SeqCst);
            let unix = self.unix_ms.load(Ordering::Acquire);
            let mono = self.mono_ns.load(Ordering::Acquire);
            fence(Ordering::SeqCst);
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return (unix, mono);
            }
            std::hint::spin_loop();
        }
    }

    /// Advances both the monotonic counter and Unix wall clock by `delta_ms` milliseconds
    /// using saturating arithmetic so extreme jumps never wrap around (`C1-038`).
    pub fn advance_ms(&self, delta_ms: u64) {
        let _guard = self
            .writer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev_mono = self.mono_ns.load(Ordering::Relaxed);
        let prev_unix = self.unix_ms.load(Ordering::Relaxed);
        let nanos_to_add = delta_ms.saturating_mul(1_000_000);
        let next_mono = prev_mono.saturating_add(nanos_to_add);
        let signed_ms = i64::try_from(delta_ms).unwrap_or(i64::MAX);
        let next_unix = prev_unix.saturating_add(signed_ms);
        self.write_seqlock(next_unix, next_mono);
    }

    /// Advances both clocks by `delta_ns` nanoseconds (updating wall clock by whole ms)
    /// using saturating arithmetic.
    pub fn advance_ns(&self, delta_ns: u64) {
        let _guard = self
            .writer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev_mono = self.mono_ns.load(Ordering::Relaxed);
        let prev_unix = self.unix_ms.load(Ordering::Relaxed);
        let next_mono = prev_mono.saturating_add(delta_ns);
        let prev_ms = prev_mono / 1_000_000;
        let next_ms = next_mono / 1_000_000;
        let diff_ms = i64::try_from(next_ms.saturating_sub(prev_ms)).unwrap_or(i64::MAX);
        let next_unix = prev_unix.saturating_add(diff_ms);
        self.write_seqlock(next_unix, next_mono);
    }

    /// Explicitly sets the Unix wall-clock timestamp (simulating NTP / user clock skew)
    /// without violating monotonic clock monotonicity.
    pub fn set_unix_ms(&self, unix_ms: i64) {
        let _guard = self
            .writer_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mono = self.mono_ns.load(Ordering::Relaxed);
        self.write_seqlock(unix_ms, mono);
    }

    fn write_seqlock(&self, next_unix: i64, next_mono: u64) {
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::SeqCst);
        self.mono_ns.store(next_mono, Ordering::Release);
        self.unix_ms.store(next_unix, Ordering::Release);
        self.seq.store(s.wrapping_add(2), Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Default for FakeClock {
    fn default() -> Self {
        Self::new(1_764_094_000_000)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Clock for FakeClock {
    fn now_unix_ms(&self) -> i64 {
        self.snapshot().0
    }

    fn monotonic_ns(&self) -> u64 {
        self.snapshot().1
    }

    fn local_civil_time(&self) -> CivilScheduleTime {
        let tz = self.timezone();
        tz.resolve_unix_ms(self.snapshot().0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn system_clock_is_monotonic_positive_and_handles_pre_1970() {
        let clock = SystemClock::new();
        let t0 = clock.monotonic_ns();
        let w0 = clock.now_unix_ms();
        let t1 = clock.monotonic_ns();
        assert!(t1 >= t0);
        assert!(w0 > 1_700_000_000_000);
        assert!(SystemClock::default().monotonic_ms() <= 1_000);

        let pre_1970 = UNIX_EPOCH - Duration::from_hours(24);
        assert_eq!(SystemClock::system_time_to_unix_ms(pre_1970), -86_400_000);
        let one_ms_before = UNIX_EPOCH - Duration::from_millis(1);
        assert_eq!(SystemClock::system_time_to_unix_ms(one_ms_before), -1);
        assert_eq!(SystemClock::system_time_to_unix_ms(UNIX_EPOCH), 0);
    }

    #[test]
    fn fake_clock_advances_deterministically_saturates_and_isolates_wall_skew() {
        let clock = FakeClock::default();
        let start_unix = clock.now_unix_ms();
        assert_eq!(clock.monotonic_ns(), 0);

        clock.advance_ms(250);
        assert_eq!(clock.monotonic_ms(), 250);
        assert_eq!(clock.now_unix_ms(), start_unix + 250);

        clock.advance_ns(1_500_000);
        assert_eq!(clock.monotonic_ns(), 251_500_000);
        assert_eq!(clock.now_unix_ms(), start_unix + 251);

        clock.set_unix_ms(1_000);
        assert_eq!(clock.now_unix_ms(), 1_000);
        assert_eq!(clock.monotonic_ns(), 251_500_000);

        let trace = clock.next_trace_id();
        assert_eq!(trace.as_uuid().get_version_num(), 7);
        let (secs, nanos) = trace.as_uuid().get_timestamp().unwrap().to_unix();
        assert_eq!(secs * 1_000 + u64::from(nanos / 1_000_000), 1_000);
    }
}

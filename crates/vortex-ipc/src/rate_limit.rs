//! Per-client IPC token-bucket rate limiter, decaying strike window, and shared aggregate
//! flood budget (`Protocol-Spec.md` §5 / `TH-32` / `C3-060`).

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, TraceId, VortexError};

/// Default maximum steady-state IPC message rate per connected client (`100 msg/s`).
pub(crate) const DEFAULT_IPC_RATE_LIMIT_PER_SEC: f64 = 100.0;

/// Tightened initial token-bucket burst capacity (`40` frames — `TH-32`).
pub(crate) const DEFAULT_IPC_BURST_CAPACITY: f64 = 40.0;

/// Aggregate steady-state IPC message rate across all concurrent pipe slots (`400 msg/s`).
#[cfg(any(test, feature = "server"))]
const DEFAULT_GLOBAL_IPC_RATE_LIMIT_PER_SEC: f64 = 400.0;

/// Aggregate initial burst capacity across all concurrent pipe slots (`120` frames).
#[cfg(any(test, feature = "server"))]
const DEFAULT_GLOBAL_IPC_BURST_CAPACITY: f64 = 120.0;

/// Violation-free elapsed window required to decay one strike point (`5.0s`, `C3-060`).
pub(crate) const STRIKE_DECAY_WINDOW: Duration = Duration::from_secs(5);

/// Cumulative strike threshold triggering immediate client disconnection (`TH-32`).
pub(crate) const MAX_STRIKE_POINTS: u32 = 3;

fn sanitize_rate_param(raw: f64, fallback: f64) -> f64 {
    if raw.is_finite() && raw >= 1.0 {
        raw
    } else {
        fallback
    }
}

/// Token-bucket rate limiter with decaying strike accounting protecting `Vortex Core` from
/// runaway, oscillating, or malicious IPC clients (`C3-060`).
#[derive(Debug)]
pub struct IpcRateLimiter {
    rate_per_sec: f64,
    burst_capacity: f64,
    tokens: f64,
    last_refill: Instant,
    strike_points: u32,
    last_violation: Option<Instant>,
}

impl IpcRateLimiter {
    /// Creates a new [`IpcRateLimiter`] initialized with equal burst capacity and steady-state rate.
    ///
    /// Non-finite or `< 1.0` inputs safely clamp to [`DEFAULT_IPC_RATE_LIMIT_PER_SEC`].
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn new(rate_per_sec: f64, now: Instant) -> Self {
        let clamped_rate = sanitize_rate_param(rate_per_sec, DEFAULT_IPC_RATE_LIMIT_PER_SEC);
        Self::with_burst(clamped_rate, clamped_rate, now)
    }

    /// Creates a new [`IpcRateLimiter`] with explicit steady-state rate and initial burst capacity.
    #[must_use]
    pub fn with_burst(rate_per_sec: f64, burst_capacity: f64, now: Instant) -> Self {
        let clamped_rate = sanitize_rate_param(rate_per_sec, DEFAULT_IPC_RATE_LIMIT_PER_SEC);
        let clamped_burst = sanitize_rate_param(burst_capacity, DEFAULT_IPC_BURST_CAPACITY);
        Self {
            rate_per_sec: clamped_rate,
            burst_capacity: clamped_burst,
            tokens: clamped_burst,
            last_refill: now,
            strike_points: 0,
            last_violation: None,
        }
    }

    /// Creates a standard `Protocol-Spec.md` §5 + `TH-32` limiter (`100 msg/s`, burst `40`).
    #[must_use]
    pub fn protocol_default(now: Instant) -> Self {
        Self::with_burst(
            DEFAULT_IPC_RATE_LIMIT_PER_SEC,
            DEFAULT_IPC_BURST_CAPACITY,
            now,
        )
    }

    /// Decays accumulated strike points by `1` per complete [`STRIKE_DECAY_WINDOW`] without violations.
    pub fn decay_strikes(&mut self, now: Instant) {
        let Some(last) = self.last_violation else {
            return;
        };
        let elapsed = now.saturating_duration_since(last);
        let step_secs = STRIKE_DECAY_WINDOW.as_secs().max(1);
        let steps = elapsed.as_secs() / step_secs;
        if steps == 0 {
            return;
        }
        let decayed = u32::try_from(steps).unwrap_or(u32::MAX);
        self.strike_points = self.strike_points.saturating_sub(decayed);
        if self.strike_points == 0 {
            self.last_violation = None;
        } else {
            let advance_secs = steps.saturating_mul(step_secs);
            self.last_violation = last.checked_add(Duration::from_secs(advance_secs));
        }
    }

    /// Records a rate-limit or malformed-envelope violation and returns `true` when the client
    /// has reached [`MAX_STRIKE_POINTS`] and MUST be disconnected (`C3-060`).
    pub fn record_violation(&mut self, now: Instant) -> bool {
        self.decay_strikes(now);
        self.strike_points = self.strike_points.saturating_add(1);
        self.last_violation = Some(now);
        self.strike_points >= MAX_STRIKE_POINTS
    }

    /// Current undecayed strike count.
    #[must_use]
    pub const fn strike_points(&self) -> u32 {
        self.strike_points
    }

    /// Computes ceiling milliseconds until at least `1.0` token becomes available.
    #[must_use]
    pub fn retry_after_ms(&self) -> u64 {
        let deficit = (1.0 - self.tokens).max(0.0);
        let raw_ms = (deficit / self.rate_per_sec * 1000.0).ceil();
        if !raw_ms.is_finite() || raw_ms < 1.0 {
            return 1;
        }
        let max_safe = f64::from(u32::MAX);
        if raw_ms >= max_safe {
            return u64::from(u32::MAX);
        }
        // Exact integer ceiling without float-to-int cast (`f64::from(u32)` is lossless).
        let (mut lo, mut hi) = (1_u32, u32::MAX);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if f64::from(mid) < raw_ms {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        u64::from(lo)
    }

    /// Consumes 1 message token at instant `now`, or rejects with `VTX-IPC-004` (`IpcRateLimited`)
    /// carrying a computed `retry_after_ms` hint.
    ///
    /// # Errors
    /// Returns `VTX-IPC-004` when the client exceeds its permitted message budget.
    pub fn check_and_consume(
        &mut self,
        now: Instant,
        trace_id: TraceId,
    ) -> Result<(), VortexError> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 && elapsed.is_finite() {
            self.tokens = elapsed
                .mul_add(self.rate_per_sec, self.tokens)
                .min(self.burst_capacity);
            self.last_refill = now;
        }

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let retry_ms = self.retry_after_ms();
            let api = ApiError::new(ErrorCode::IpcRateLimited, trace_id)
                .with_recoverability(Recoverability::Transient {
                    retry_after_ms: SafeJsUint::try_new(retry_ms),
                })
                .with_technical_detail(format!(
                    "IPC client exceeded {:.0} messages/second rate limit",
                    self.rate_per_sec
                ));
            Err(VortexError::new(api))
        }
    }
}

/// Shared aggregate flood budget across all `MAX_CONCURRENT_PIPE_CLIENTS` server tasks (`C3-060`).
///
/// Prevents rapid reconnect loops from multiplying the per-client `40`-token burst across slots.
#[cfg(any(test, feature = "server"))]
#[derive(Debug)]
pub(crate) struct GlobalPipeFloodBudget {
    aggregate: Mutex<IpcRateLimiter>,
}

#[cfg(any(test, feature = "server"))]
impl GlobalPipeFloodBudget {
    /// Creates a new aggregate flood budget (`400 msg/s`, burst `120`).
    #[must_use]
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            aggregate: Mutex::new(IpcRateLimiter::with_burst(
                DEFAULT_GLOBAL_IPC_RATE_LIMIT_PER_SEC,
                DEFAULT_GLOBAL_IPC_BURST_CAPACITY,
                now,
            )),
        }
    }

    /// Consumes 1 token from the shared aggregate budget.
    ///
    /// # Errors
    /// Returns `VTX-IPC-004` (`IpcRateLimited`) with `retry_after_ms` when global budget is empty.
    pub(crate) fn check_and_consume(
        &self,
        now: Instant,
        trace_id: TraceId,
    ) -> Result<(), VortexError> {
        let mut guard = self
            .aggregate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.check_and_consume(now, trace_id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn enforces_40_burst_and_100_messages_per_second_refill_over_time() {
        let t0 = Instant::now();
        let tid = TraceId::new();
        let mut limiter = IpcRateLimiter::protocol_default(t0);

        for _ in 0..40 {
            limiter.check_and_consume(t0, tid).unwrap();
        }
        let err = limiter.check_and_consume(t0, tid).unwrap_err();
        assert_eq!(err.code(), ErrorCode::IpcRateLimited);
        assert!(
            err.as_api_error()
                .recoverability()
                .retry_after_ms()
                .unwrap()
                >= 1
        );

        let t1 = t0 + Duration::from_millis(50);
        for _ in 0..5 {
            limiter.check_and_consume(t1, tid).unwrap();
        }
        assert_eq!(
            limiter.check_and_consume(t1, tid).unwrap_err().code(),
            ErrorCode::IpcRateLimited
        );
    }

    #[test]
    fn guards_non_finite_rates_and_decays_strikes_without_resetting_on_valid_frames() {
        let t0 = Instant::now();
        let tid = TraceId::new();

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -5.0] {
            let mut l = IpcRateLimiter::new(bad, t0);
            assert!(l.check_and_consume(t0, tid).is_ok());
        }

        let mut l = IpcRateLimiter::protocol_default(t0);
        assert!(!l.record_violation(t0));
        assert!(!l.record_violation(t0 + Duration::from_millis(10)));
        assert_eq!(l.strike_points(), 2);
        // Valid token consumption MUST NOT clear strikes.
        assert!(
            l.check_and_consume(t0 + Duration::from_millis(20), tid)
                .is_ok()
        );
        assert_eq!(l.strike_points(), 2);
        // 3rd violation disconnects.
        assert!(l.record_violation(t0 + Duration::from_millis(30)));

        // After 5s violation-free elapsed time, exactly 1 strike decays.
        l.decay_strikes(t0 + Duration::from_millis(30) + STRIKE_DECAY_WINDOW);
        assert_eq!(l.strike_points(), 2);
    }
}

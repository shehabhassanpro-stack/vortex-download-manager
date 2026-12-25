//! Exact fixed-point monotonic single-tier [`TokenBucket`] with fair `O(1)` FIFO waiter queue
//! (`ADR-018` / `C2-003` / `C2-004` / `C2-011`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_domain::Clock;

/// Minimum burst floor (`64 KiB` — matches `SADD §8.9` and max read permit quantum).
pub const MIN_BURST_BYTES: u64 = 65_536;

/// Fixed-point scale factor (`1 byte = 1_000_000_000` nanosecond-byte units, zero `f64` drift).
pub(super) const NS_PER_SEC: i128 = 1_000_000_000;
const MIN_WAIT_NS: u64 = 100_000;
const MAX_WAIT_NS: u64 = 3_600_000_000_000;

#[inline]
pub(super) fn lock_mut<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Computes burst capacity for a positive `limit_bps`: `max(limit_bps / 4, 65_536)`.
#[must_use]
pub const fn burst_capacity_bytes(limit_bps: u64) -> u64 {
    let q = limit_bps / 4;
    if q > MIN_BURST_BYTES {
        q
    } else {
        MIN_BURST_BYTES
    }
}

#[derive(Debug)]
pub(super) struct BucketState {
    pub(super) limit_bps: Option<u64>,
    pub(super) burst_bytes: u64,
    pub(super) available_fp: i128,
    pub(super) last_refill_ns: u64,
    pub(super) fifo_waiters: VecDeque<Arc<Notify>>,
}

impl BucketState {
    pub(super) fn new(limit_bps: Option<u64>, initial_mono_ns: u64) -> Self {
        let burst = limit_bps.map_or(0, burst_capacity_bytes);
        Self {
            limit_bps,
            burst_bytes: burst,
            available_fp: i128::from(burst).saturating_mul(NS_PER_SEC),
            last_refill_ns: initial_mono_ns,
            fifo_waiters: VecDeque::new(),
        }
    }

    /// Samples `clock.monotonic_ns()` strictly UNDER the bucket mutex and clamps monotonically
    /// against `last_refill_ns` so stale/reordered timestamps mint `0` phantom tokens (`C2-003`).
    pub(super) fn refill(&mut self, clock: &dyn Clock) {
        let now = clock.monotonic_ns().max(self.last_refill_ns);
        if let Some(lim) = self.limit_bps
            && now > self.last_refill_ns
        {
            let dt_ns = i128::from(now - self.last_refill_ns);
            let added_fp = dt_ns.saturating_mul(i128::from(lim));
            let cap_fp = i128::from(self.burst_bytes).saturating_mul(NS_PER_SEC);
            self.available_fp = self.available_fp.saturating_add(added_fp).min(cap_fp);
        }
        self.last_refill_ns = now;
    }

    pub(super) fn required_wait_for(&self, effective_bytes: u64) -> Duration {
        let Some(lim) = self.limit_bps else {
            return Duration::ZERO;
        };
        let need_fp = i128::from(effective_bytes).saturating_mul(NS_PER_SEC);
        if self.available_fp >= need_fp {
            return Duration::ZERO;
        }
        let deficit_fp = need_fp.saturating_sub(self.available_fp);
        let lim_i128 = i128::from(lim);
        let wait_ns = deficit_fp.saturating_add(lim_i128 - 1) / lim_i128;
        let clamped = u64::try_from(wait_ns)
            .unwrap_or(MAX_WAIT_NS)
            .clamp(MIN_WAIT_NS, MAX_WAIT_NS);
        Duration::from_nanos(clamped)
    }

    pub(super) fn is_fifo_head_or_unblocked(&self, waiter: Option<&Arc<Notify>>) -> bool {
        match (self.fifo_waiters.front(), waiter) {
            (None, _) => true,
            (Some(head), Some(me)) => Arc::ptr_eq(head, me),
            (Some(_), None) => false,
        }
    }

    pub(super) fn enqueue_waiter(&mut self, waiter: &Arc<Notify>) {
        if !self.fifo_waiters.iter().any(|w| Arc::ptr_eq(w, waiter)) {
            self.fifo_waiters.push_back(Arc::clone(waiter));
        }
    }

    pub(super) fn remove_waiter(&mut self, waiter: &Arc<Notify>) -> bool {
        if let Some(pos) = self
            .fifo_waiters
            .iter()
            .position(|w| Arc::ptr_eq(w, waiter))
        {
            self.fifo_waiters.remove(pos);
            pos == 0
        } else {
            false
        }
    }

    pub(super) fn wake_head(&self) {
        if let Some(head) = self.fifo_waiters.front() {
            head.notify_one();
        }
    }

    pub(super) fn wake_all_waiters(&mut self) {
        for w in self.fifo_waiters.drain(..) {
            w.notify_one();
        }
    }
}

/// RAII cleanup guard ensuring a cancelled or finished waiter leaves the FIFO queue and passes
/// its wakeup baton to the next queued waiter without ever losing a wakeup (`C2-011`).
pub(super) struct FifoWaiterGuard<'a> {
    bucket: Option<&'a TokenBucket>,
    waiter: Arc<Notify>,
}

impl<'a> FifoWaiterGuard<'a> {
    pub(super) fn new(waiter: Arc<Notify>) -> Self {
        Self {
            bucket: None,
            waiter,
        }
    }

    pub(super) fn track(&mut self, bucket: &'a TokenBucket) {
        if let Some(prev) = self.bucket
            && !std::ptr::eq(prev, bucket)
        {
            prev.detach_waiter(&self.waiter, true);
        }
        self.bucket = Some(bucket);
    }

    pub(super) fn clear_after_acquire(&mut self) {
        if let Some(prev) = self.bucket.take() {
            prev.detach_waiter(&self.waiter, false);
        }
    }
}

impl Drop for FifoWaiterGuard<'_> {
    fn drop(&mut self) {
        if let Some(prev) = self.bucket.take() {
            prev.detach_waiter(&self.waiter, true);
        }
    }
}

/// Owned-Arc variant of [`FifoWaiterGuard`] for cross-tier hierarchical acquisition (`C2-011`).
pub(super) struct ArcWaiterGuard {
    bucket: Option<Arc<TokenBucket>>,
    waiter: Arc<Notify>,
}

impl ArcWaiterGuard {
    pub(super) fn new(waiter: Arc<Notify>) -> Self {
        Self {
            bucket: None,
            waiter,
        }
    }

    pub(super) fn track(&mut self, bucket: Arc<TokenBucket>) {
        if let Some(prev) = &self.bucket
            && !Arc::ptr_eq(prev, &bucket)
        {
            prev.detach_waiter(&self.waiter, true);
        }
        self.bucket = Some(bucket);
    }

    pub(super) fn clear_after_acquire(&mut self) {
        if let Some(prev) = self.bucket.take() {
            prev.detach_waiter(&self.waiter, false);
        }
    }
}

impl Drop for ArcWaiterGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.bucket.take() {
            prev.detach_waiter(&self.waiter, true);
        }
    }
}

/// Evaluates deficit wait and FIFO head eligibility across locked `(Global, Queue, Download)` tiers.
pub(super) fn evaluate_tier_waits(
    guards: &mut [Option<MutexGuard<'_, BucketState>>; 3],
    effective: u64,
    waiter: Option<&Arc<Notify>>,
) -> Option<(Duration, usize)> {
    let mut max_wait = Duration::ZERO;
    let mut bottleneck_idx: Option<usize> = None;
    let mut fifo_blocked_idx: Option<usize> = None;

    for (idx, g_opt) in guards.iter().enumerate() {
        if let Some(st) = g_opt
            && st.limit_bps.is_some()
        {
            let w = st.required_wait_for(effective);
            if w > max_wait {
                max_wait = w;
                bottleneck_idx = Some(idx);
            }
            if waiter.is_some()
                && !st.is_fifo_head_or_unblocked(waiter)
                && fifo_blocked_idx.is_none()
            {
                fifo_blocked_idx = Some(idx);
            }
        }
    }

    if let Some(idx) = bottleneck_idx {
        if let (Some(w), Some(Some(st))) = (waiter, guards.get_mut(idx)) {
            st.enqueue_waiter(w);
        }
        return Some((max_wait, idx));
    }
    if let Some(idx) = fifo_blocked_idx {
        if let (Some(w), Some(Some(st))) = (waiter, guards.get_mut(idx)) {
            st.enqueue_waiter(w);
            st.wake_head();
        }
        return Some((Duration::from_micros(100), idx));
    }
    None
}

/// Single-tier monotonic Token-Bucket rate limiter (`ADR-018`, `C2-003`, `C2-004`, `C2-011`).
#[derive(Debug)]
pub struct TokenBucket {
    pub(super) limit_atomic: AtomicU64,
    pub(super) state: Mutex<BucketState>,
    clock: Arc<dyn Clock>,
}

impl TokenBucket {
    /// Creates a new [`TokenBucket`] (`None` or `Some(0)` = unlimited).
    #[must_use]
    pub fn new(limit_bps: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        let norm = limit_bps.filter(|&v| v > 0);
        let init_ns = clock.monotonic_ns();
        Self {
            limit_atomic: AtomicU64::new(norm.unwrap_or(0)),
            state: Mutex::new(BucketState::new(norm, init_ns)),
            clock,
        }
    }

    /// Configured limit in bytes/sec via lock-free `Relaxed` load (`None` = unlimited).
    #[must_use]
    pub fn limit_bps(&self) -> Option<u64> {
        let v = self.limit_atomic.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    /// Dynamically updates the rate limit and wakes queued waiters so deadlines recompute immediately.
    pub fn set_limit(&self, limit_bps: Option<u64>) {
        let norm = limit_bps.filter(|&v| v > 0);
        let mut st = lock_mut(&self.state);
        st.refill(self.clock.as_ref());
        let new_burst = norm.map_or(0, burst_capacity_bytes);
        let new_cap_fp = i128::from(new_burst).saturating_mul(NS_PER_SEC);
        st.available_fp = match (st.limit_bps, norm) {
            (_, None) => 0,
            (None, Some(_)) => new_cap_fp,
            (Some(_), Some(_)) => st.available_fp.min(new_cap_fp),
        };
        st.limit_bps = norm;
        st.burst_bytes = new_burst;
        self.limit_atomic
            .store(norm.unwrap_or(0), Ordering::Release);
        st.wake_all_waiters();
    }

    /// Attempts to acquire up to `requested_bytes` clamped to this bucket's burst ceiling.
    ///
    /// # Errors
    /// Returns the remaining [`Duration`] needed for the bucket to refill enough tokens.
    pub fn try_acquire(&self, requested_bytes: u64) -> Result<(), Duration> {
        self.try_acquire_clamped(requested_bytes).map(|_| ())
    }

    /// Clamps `requested_bytes` to `burst_bytes`, returning granted bytes or deficit wait (`C2-004`).
    ///
    /// # Errors
    /// Returns the remaining [`Duration`] needed for enough tokens to refill.
    pub fn try_acquire_clamped(&self, requested_bytes: u64) -> Result<u64, Duration> {
        if requested_bytes == 0 || self.limit_atomic.load(Ordering::Relaxed) == 0 {
            return Ok(requested_bytes);
        }
        let mut st = lock_mut(&self.state);
        st.refill(self.clock.as_ref());
        let Some(_) = st.limit_bps else {
            return Ok(requested_bytes);
        };
        let effective = requested_bytes.min(st.burst_bytes).max(1);
        let wait = st.required_wait_for(effective);
        if !wait.is_zero() {
            return Err(wait);
        }
        st.available_fp = st
            .available_fp
            .saturating_sub(i128::from(effective).saturating_mul(NS_PER_SEC));
        if st.available_fp > 0 {
            st.wake_head();
        }
        Ok(effective)
    }

    pub(super) fn adjust_bytes(&self, delta_bytes: i128, cap_burst: bool) {
        if self.limit_atomic.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut st = lock_mut(&self.state);
        st.refill(self.clock.as_ref());
        if st.limit_bps.is_some() {
            let delta_fp = delta_bytes.saturating_mul(NS_PER_SEC);
            st.available_fp = st.available_fp.saturating_add(delta_fp);
            if cap_burst {
                let cap_fp = i128::from(st.burst_bytes).saturating_mul(NS_PER_SEC);
                st.available_fp = st.available_fp.min(cap_fp);
            }
            if delta_bytes > 0 {
                st.wake_head();
            }
        }
    }

    /// Refunds unused bytes (short trailing read or EOF) and wakes ONLY the FIFO head waiter (`C2-011`).
    pub fn refund(&self, unused_bytes: u64) {
        if unused_bytes > 0 && self.limit_atomic.load(Ordering::Relaxed) > 0 {
            self.adjust_bytes(i128::from(unused_bytes), true);
        }
    }

    /// Acquires `bytes`, waiting in strict FIFO order until available or returning `false` on cancel.
    pub async fn acquire(&self, bytes: u64, cancel: &CancellationToken) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        if bytes == 0 || self.limit_atomic.load(Ordering::Relaxed) == 0 {
            return true;
        }
        let waiter = Arc::new(Notify::new());
        let mut guard = FifoWaiterGuard::new(Arc::clone(&waiter));
        loop {
            if cancel.is_cancelled() {
                return false;
            }
            let wait_res = {
                let mut st = lock_mut(&self.state);
                st.refill(self.clock.as_ref());
                if st.limit_bps.is_none() {
                    Ok(())
                } else {
                    let effective = bytes.min(st.burst_bytes).max(1);
                    let wait = st.required_wait_for(effective);
                    if wait.is_zero() && st.is_fifo_head_or_unblocked(Some(&waiter)) {
                        st.available_fp = st
                            .available_fp
                            .saturating_sub(i128::from(effective).saturating_mul(NS_PER_SEC));
                        st.remove_waiter(&waiter);
                        if st.available_fp > 0 {
                            st.wake_head();
                        }
                        Ok(())
                    } else {
                        st.enqueue_waiter(&waiter);
                        if wait.is_zero() {
                            st.wake_head();
                            Err(Duration::from_nanos(MIN_WAIT_NS))
                        } else {
                            Err(wait)
                        }
                    }
                }
            };
            match wait_res {
                Ok(()) => {
                    guard.clear_after_acquire();
                    return true;
                }
                Err(wait) => {
                    guard.track(self);
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return false,
                        () = waiter.notified() => {}
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
    }

    pub(super) fn detach_waiter(&self, waiter: &Arc<Notify>, pass_baton_if_head: bool) {
        let mut st = lock_mut(&self.state);
        let was_head = st.remove_waiter(waiter);
        if pass_baton_if_head && was_head {
            st.wake_head();
        }
    }
}

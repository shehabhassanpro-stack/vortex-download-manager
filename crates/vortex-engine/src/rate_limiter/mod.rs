//! Hierarchical 3-tier Token-Bucket bandwidth limiter (`Global -> Queue -> Download`) driven by
//! `Arc<dyn Clock>` with exact fixed-point under-lock refill, burst-clamped atomic multi-tier
//! reservation, RAII [`RatePermitGuard`], fair FIFO waiters, and pause-preserving per-download
//! caps (`ADR-018` / `SADD §8.9` / `P2-T03` / `C2-003`..`C2-005` / `C2-011`).

mod bucket;

use std::collections::HashMap;
use std::hash::Hash;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_domain::{Clock, DownloadId, QueueId};

use bucket::{ArcWaiterGuard, NS_PER_SEC, TokenBucket, evaluate_tier_waits, lock_mut};
#[cfg(test)]
use bucket::{MIN_BURST_BYTES, burst_capacity_bytes};

#[derive(Debug, Default)]
struct TierMap<K> {
    buckets: RwLock<HashMap<K, Arc<TokenBucket>>>,
    active_count: AtomicU64,
}

impl<K: Eq + Hash> TierMap<K> {
    fn is_empty(&self) -> bool {
        self.active_count.load(Ordering::Relaxed) == 0
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn len(&self) -> usize {
        usize::try_from(self.active_count.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
    }

    fn get(&self, key: &K) -> Option<Arc<TokenBucket>> {
        if self.is_empty() {
            return None;
        }
        let guard = self.buckets.read().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    fn set(&self, key: K, limit_bps: Option<u64>, clock: &Arc<dyn Clock>) {
        let mut map = self.buckets.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(lim) = limit_bps.filter(|&v| v > 0) {
            map.entry(key)
                .and_modify(|b| b.set_limit(Some(lim)))
                .or_insert_with(|| Arc::new(TokenBucket::new(Some(lim), Arc::clone(clock))));
        } else if let Some(removed) = map.remove(&key) {
            removed.set_limit(None);
        }
        self.active_count.store(map.len() as u64, Ordering::Release);
    }
}

/// RAII bandwidth permit that automatically refunds unused bytes across active tiers if dropped
/// early on cancellation or short socket read (`C2-004`).
#[derive(Debug)]
pub struct RatePermitGuard<'a> {
    limiter: &'a HierarchicalRateLimiter,
    queue_id: QueueId,
    download_id: DownloadId,
    granted_bytes: u64,
    consumed_bytes: u64,
    reconciled: bool,
}

impl RatePermitGuard<'_> {
    /// Bytes reserved by this permit (`<= min_tier_burst`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn granted_bytes(&self) -> u64 {
        self.granted_bytes
    }

    /// Records the exact `actual_bytes` read from the socket, refunding unused bytes or debiting
    /// any overage cleanly.
    pub fn consume(mut self, actual_bytes: u64) {
        self.consumed_bytes = actual_bytes;
        self.reconciled = true;
        self.limiter.reconcile(
            &self.queue_id,
            self.download_id,
            self.granted_bytes,
            actual_bytes,
        );
    }

    /// Marks the entire granted permit as consumed without refunding.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn commit_all(mut self) {
        self.consumed_bytes = self.granted_bytes;
        self.reconciled = true;
    }
}

impl Drop for RatePermitGuard<'_> {
    fn drop(&mut self) {
        if !self.reconciled {
            let unused = self.granted_bytes.saturating_sub(self.consumed_bytes);
            if unused > 0 {
                self.limiter
                    .refund(&self.queue_id, self.download_id, unused);
            }
        }
    }
}

/// Hierarchical 3-tier bandwidth limiter (`Global -> Queue -> Download`) with lock-free unlimited
/// fast path, under-lock monotonic refill, fair FIFO waiters, and pause-safe download caps
/// (`P2-T03`, `C2-003`..`C2-005`, `C2-011`).
#[derive(Debug)]
pub struct HierarchicalRateLimiter {
    global: Arc<TokenBucket>,
    queues: TierMap<QueueId>,
    downloads: TierMap<DownloadId>,
    configured_caps: RwLock<HashMap<DownloadId, NonZeroU64>>,
    clock: Arc<dyn Clock>,
}

impl HierarchicalRateLimiter {
    /// Creates a new [`HierarchicalRateLimiter`] (`None`/`Some(0)` = unlimited).
    #[must_use]
    pub fn new(global_limit_bps: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            global: Arc::new(TokenBucket::new(global_limit_bps, Arc::clone(&clock))),
            queues: TierMap::default(),
            downloads: TierMap::default(),
            configured_caps: RwLock::new(HashMap::new()),
            clock,
        }
    }

    fn all_unlimited(&self) -> bool {
        self.global.limit_atomic.load(Ordering::Relaxed) == 0
            && self.queues.is_empty()
            && self.downloads.is_empty()
    }

    /// Current global speed limit (`None` = unlimited).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn global_limit_bps(&self) -> Option<u64> {
        self.global.limit_bps()
    }

    /// Returns the configured per-download speed limit preserved across pause/hold (`C2-005`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn download_limit_bps(&self, download_id: DownloadId) -> Option<u64> {
        let caps = self
            .configured_caps
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        caps.get(&download_id).map(|v| v.get())
    }

    /// Count of tracked per-download speed caps retained in `configured_caps` (`C2-005`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn tracked_download_caps_count(&self) -> usize {
        self.configured_caps
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Count of active per-download buckets in the download `TierMap` (`C2-005`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn active_download_buckets_count(&self) -> usize {
        self.downloads.len()
    }

    /// Hot-reloads the global bandwidth cap and wakes waiting workers immediately.
    pub fn set_global_limit(&self, limit_bps: Option<u64>) {
        self.global.set_limit(limit_bps);
    }

    /// Sets or clears a per-queue bandwidth cap and wakes waiting workers immediately.
    pub fn set_queue_limit(&self, queue_id: QueueId, limit_bps: Option<u64>) {
        self.queues.set(queue_id, limit_bps, &self.clock);
    }

    /// Sets or clears a per-download bandwidth cap (retained across `Pause`/`Hold`, `C2-005`).
    pub fn set_download_limit(&self, download_id: DownloadId, limit_bps: Option<u64>) {
        let norm = limit_bps.and_then(NonZeroU64::new);
        {
            let mut caps = self
                .configured_caps
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(nz) = norm {
                caps.insert(download_id, nz);
            } else {
                caps.remove(&download_id);
            }
        }
        self.downloads
            .set(download_id, norm.map(NonZeroU64::get), &self.clock);
    }

    /// Purges per-download cap and bucket state ONLY on terminal `Cancel`, `Delete`, or
    /// `Completed` (`C2-005`). Preserved across `Pause` and scheduler/metered `Hold`!
    pub fn purge_download_state(&self, download_id: DownloadId) {
        let removed_cap = {
            let mut caps = self
                .configured_caps
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            caps.remove(&download_id).is_some()
        };
        if removed_cap || !self.downloads.is_empty() {
            self.downloads.set(download_id, None, &self.clock);
        }
    }

    /// Returns `true` whenever any active tier (`Global`, `Queue`, or `Download`) throttles this transfer.
    #[must_use]
    pub fn is_throttled(&self, q: &QueueId, d: DownloadId) -> bool {
        !self.all_unlimited()
            && (self.global.limit_atomic.load(Ordering::Relaxed) > 0
                || self.queues.get(q).is_some()
                || self.downloads.get(&d).is_some())
    }

    /// Atomically tries to acquire up to `bytes` (clamped to `min_tier_burst`) across
    /// `Global -> Queue -> Download` in strict lock order (`C2-003`, `C2-004`).
    ///
    /// # Errors
    /// Returns the maximum deficit [`Duration`] across all limiting tiers without mutating any tier.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn try_acquire(&self, q: &QueueId, d: DownloadId, bytes: u64) -> Result<(), Duration> {
        self.try_acquire_clamped(q, d, bytes).map(|_| ())
    }

    /// Atomically reserves `1..=min(requested, min_tier_burst)` bytes across active tiers,
    /// returning the granted byte count or the deficit wait without partial-tier mutation (`C2-004`).
    ///
    /// # Errors
    /// Returns the maximum deficit [`Duration`] across active tiers.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn try_acquire_clamped(
        &self,
        q: &QueueId,
        d: DownloadId,
        requested: u64,
    ) -> Result<u64, Duration> {
        if requested == 0 || self.all_unlimited() {
            return Ok(requested);
        }
        self.try_reserve_inner(q, d, requested, None)
            .map_err(|(wait, _)| wait)
    }

    /// Acquires `1..=min(requested, min_tier_burst)` bytes wrapped in an RAII [`RatePermitGuard`]
    /// in strict FIFO waiter order (`C2-003`, `C2-004`, `C2-011`). Returns `None` if cancelled.
    pub async fn acquire_guarded(
        &self,
        q: &QueueId,
        d: DownloadId,
        requested: u64,
        cancel: &CancellationToken,
    ) -> Option<RatePermitGuard<'_>> {
        if cancel.is_cancelled() {
            return None;
        }
        if requested == 0 || self.all_unlimited() {
            return Some(RatePermitGuard {
                limiter: self,
                queue_id: q.clone(),
                download_id: d,
                granted_bytes: requested,
                consumed_bytes: requested,
                reconciled: true,
            });
        }
        let granted = self.acquire_bytes_fifo(q, d, requested, cancel).await?;
        Some(RatePermitGuard {
            limiter: self,
            queue_id: q.clone(),
            download_id: d,
            granted_bytes: granted,
            consumed_bytes: 0,
            reconciled: false,
        })
    }

    /// Acquires `bytes` across `Global -> Queue -> Download` strictly before socket read.
    /// Returns `false` immediately if `cancel` fires.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn acquire(
        &self,
        q: &QueueId,
        d: DownloadId,
        bytes: u64,
        cancel: &CancellationToken,
    ) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        if bytes == 0 || self.all_unlimited() {
            return true;
        }
        self.acquire_bytes_fifo(q, d, bytes, cancel).await.is_some()
    }

    async fn acquire_bytes_fifo(
        &self,
        q: &QueueId,
        d: DownloadId,
        requested: u64,
        cancel: &CancellationToken,
    ) -> Option<u64> {
        let waiter = Arc::new(Notify::new());
        let mut guard = ArcWaiterGuard::new(Arc::clone(&waiter));
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            match self.try_reserve_inner(q, d, requested, Some(&waiter)) {
                Ok(granted) => {
                    guard.clear_after_acquire();
                    return Some(granted);
                }
                Err((wait, bottleneck)) => {
                    guard.track(bottleneck);
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return None,
                        () = waiter.notified() => {}
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            }
        }
    }

    fn try_reserve_inner(
        &self,
        q: &QueueId,
        d: DownloadId,
        requested: u64,
        waiter: Option<&Arc<Notify>>,
    ) -> Result<u64, (Duration, Arc<TokenBucket>)> {
        let gb = (self.global.limit_atomic.load(Ordering::Relaxed) > 0)
            .then(|| Arc::clone(&self.global));
        let qb = self.queues.get(q);
        let db = self.downloads.get(&d);
        if gb.is_none() && qb.is_none() && db.is_none() {
            return Ok(requested);
        }

        // Strict lock-ordering lattice L4: `Global -> Queue -> Download` (`LOCK-2`).
        let mut guards = [
            gb.as_deref().map(|b| lock_mut(&b.state)),
            qb.as_deref().map(|b| lock_mut(&b.state)),
            db.as_deref().map(|b| lock_mut(&b.state)),
        ];

        let mut min_burst = u64::MAX;
        for st in guards.iter_mut().flatten() {
            st.refill(self.clock.as_ref());
            if st.limit_bps.is_some() {
                min_burst = min_burst.min(st.burst_bytes);
            }
        }
        if min_burst == u64::MAX {
            return Ok(requested);
        }

        let effective = requested.min(min_burst).max(1);
        let pick_tier = |idx: usize| -> Arc<TokenBucket> {
            match idx {
                0 => gb
                    .as_ref()
                    .map_or_else(|| Arc::clone(&self.global), Arc::clone),
                1 => qb
                    .as_ref()
                    .map_or_else(|| Arc::clone(&self.global), Arc::clone),
                _ => db
                    .as_ref()
                    .map_or_else(|| Arc::clone(&self.global), Arc::clone),
            }
        };

        if let Some((wait, idx)) = evaluate_tier_waits(&mut guards, effective, waiter) {
            return Err((wait, pick_tier(idx)));
        }

        let deduct_fp = i128::from(effective).saturating_mul(NS_PER_SEC);
        for st in guards.iter_mut().flatten() {
            if st.limit_bps.is_some() {
                st.available_fp = st.available_fp.saturating_sub(deduct_fp);
                if let Some(w) = waiter {
                    st.remove_waiter(w);
                }
                if st.available_fp > 0 {
                    st.wake_head();
                }
            }
        }
        Ok(effective)
    }

    fn apply_delta(&self, q: &QueueId, d: DownloadId, delta_bytes: i128, cap_burst: bool) {
        let gb = (self.global.limit_atomic.load(Ordering::Relaxed) > 0).then_some(&self.global);
        let (qb, db) = (self.queues.get(q), self.downloads.get(&d));
        for bkt in [gb.map(Arc::as_ref), qb.as_deref(), db.as_deref()]
            .into_iter()
            .flatten()
        {
            bkt.adjust_bytes(delta_bytes, cap_burst);
        }
    }

    /// Refunds `unused_bytes` (short trailing read or EOF) across active tiers and wakes FIFO heads.
    pub fn refund(&self, q: &QueueId, d: DownloadId, unused_bytes: u64) {
        if unused_bytes > 0 && !self.all_unlimited() {
            self.apply_delta(q, d, i128::from(unused_bytes), true);
        }
    }

    /// Reconciles a pre-read `granted` permit against `actual` bytes received from the socket.
    pub fn reconcile(&self, q: &QueueId, d: DownloadId, granted: u64, actual: u64) {
        if granted == actual || self.all_unlimited() {
            return;
        }
        let (delta, cap) = if actual < granted {
            (i128::from(granted - actual), true)
        } else {
            (-i128::from(actual - granted), false)
        };
        self.apply_delta(q, d, delta, cap);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use tokio_util::sync::CancellationToken;
    use vortex_domain::{Clock, DownloadId, QueueId, SystemClock};

    use super::*;

    #[derive(Debug)]
    struct ManualClock {
        ns: AtomicU64,
    }

    impl ManualClock {
        fn new() -> Self {
            Self {
                ns: AtomicU64::new(1_000_000_000),
            }
        }

        fn advance(&self, dur: Duration) {
            let delta = u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX);
            self.ns.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn now_unix_ms(&self) -> i64 {
            i64::try_from(self.ns.load(Ordering::SeqCst) / 1_000_000).unwrap_or(0)
        }

        fn monotonic_ns(&self) -> u64 {
            self.ns.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn burst_window_is_quarter_second_with_64kib_floor() {
        assert_eq!(burst_capacity_bytes(16_384), 65_536);
        assert_eq!(burst_capacity_bytes(32_768), 65_536);
        assert_eq!(burst_capacity_bytes(262_144), 65_536);
        assert_eq!(burst_capacity_bytes(1_048_576), 262_144);

        let clock = Arc::new(ManualClock::new());
        let bucket = TokenBucket::new(Some(1_048_576), Arc::clone(&clock) as Arc<dyn Clock>);

        assert!(bucket.try_acquire(262_144).is_ok());
        let wait = bucket.try_acquire(65_536).unwrap_err();
        assert!(
            wait >= Duration::from_millis(60) && wait <= Duration::from_millis(66),
            "expected ~62.5ms wait, got {wait:?}"
        );
        clock.advance(Duration::from_millis(63));
        assert!(bucket.try_acquire(65_536).is_ok());
    }

    #[test]
    fn hierarchical_global_queue_download_strictest_tier_precedence() {
        let clock = Arc::new(ManualClock::new());
        let rl =
            HierarchicalRateLimiter::new(Some(4_000_000), Arc::clone(&clock) as Arc<dyn Clock>);
        let q = QueueId::main_queue();
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();

        rl.set_queue_limit(q.clone(), Some(2_000_000));
        rl.set_download_limit(d1, Some(500_000));

        assert!(rl.is_throttled(&q, d1));
        assert!(rl.is_throttled(&q, d2));

        assert!(rl.try_acquire(&q, d1, 125_000).is_ok());
        let d1_wait = rl.try_acquire(&q, d1, 65_536).unwrap_err();
        assert!(
            d1_wait >= Duration::from_millis(125) && d1_wait <= Duration::from_millis(138),
            "expected d1 strictest tier wait ~131ms, got {d1_wait:?}"
        );

        assert!(rl.try_acquire(&q, d2, 250_000).is_ok());

        rl.purge_download_state(d1);
        assert!(rl.try_acquire(&q, d1, 65_536).is_ok());

        rl.set_queue_limit(q.clone(), None);
        rl.set_global_limit(None);
        assert!(!rl.is_throttled(&q, d1));
        assert!(rl.try_acquire(&q, d1, 65_536).is_ok());
    }

    #[test]
    fn low_cap_32kib_per_sec_never_deadlocks_with_64kib_quantum_and_refund() {
        let clock = Arc::new(ManualClock::new());
        let rl = HierarchicalRateLimiter::new(Some(32_768), Arc::clone(&clock) as Arc<dyn Clock>);
        let q = QueueId::main_queue();
        let d = DownloadId::new();

        assert!(rl.try_acquire(&q, d, MIN_BURST_BYTES).is_ok());
        rl.refund(&q, d, MIN_BURST_BYTES - 16_384);

        let wait = rl.try_acquire(&q, d, MIN_BURST_BYTES).unwrap_err();
        assert!(
            wait >= Duration::from_millis(490) && wait <= Duration::from_millis(510),
            "expected ~500ms wait after refund, got {wait:?}"
        );

        clock.advance(Duration::from_millis(500));
        assert!(rl.try_acquire(&q, d, MIN_BURST_BYTES).is_ok());
    }

    #[tokio::test]
    async fn acquire_guarded_clamps_to_min_burst_and_refunds_on_drop() {
        let clock = Arc::new(ManualClock::new());
        let rl =
            HierarchicalRateLimiter::new(Some(512 * 1024), Arc::clone(&clock) as Arc<dyn Clock>);
        let q = QueueId::main_queue();
        let d = DownloadId::new();
        rl.set_queue_limit(q.clone(), Some(256 * 1024));
        let cancel = CancellationToken::new();

        let guard = rl
            .acquire_guarded(&q, d, 2 * 1024 * 1024, &cancel)
            .await
            .unwrap();
        assert_eq!(guard.granted_bytes(), MIN_BURST_BYTES);
        // Dropping without `consume`/`commit_all` refunds all 64 KiB automatically!
        drop(guard);
        assert!(rl.try_acquire(&q, d, MIN_BURST_BYTES).is_ok());
    }

    #[tokio::test]
    async fn hot_reload_limit_increase_wakes_waiter_under_50ms() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let rl = Arc::new(HierarchicalRateLimiter::new(Some(16_384), clock));
        let q = QueueId::main_queue();
        let d = DownloadId::new();
        let cancel = CancellationToken::new();

        assert!(rl.acquire(&q, d, 65_536, &cancel).await);

        let rl_wait = Arc::clone(&rl);
        let cancel_wait = cancel.clone();
        let handle = tokio::spawn(async move {
            let t0 = Instant::now();
            let ok = rl_wait.acquire(&q, d, 65_536, &cancel_wait).await;
            (ok, t0.elapsed())
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        let reload_t0 = Instant::now();
        rl.set_global_limit(None);

        let (ok, total_elapsed) = handle.await.unwrap();
        let wake_latency = reload_t0.elapsed();
        assert!(ok, "waiter should succeed immediately once cap is removed");
        assert!(
            wake_latency < Duration::from_millis(50),
            "expected hot-reload wake < 50ms, took {wake_latency:?} (total={total_elapsed:?})"
        );
    }

    #[tokio::test]
    async fn cancellation_token_aborts_rate_limit_wait_immediately() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let rl = Arc::new(HierarchicalRateLimiter::new(Some(16_384), clock));
        let q = QueueId::main_queue();
        let d = DownloadId::new();
        let cancel = CancellationToken::new();

        assert!(rl.acquire(&q, d, 65_536, &cancel).await);

        let rl_wait = Arc::clone(&rl);
        let cancel_wait = cancel.clone();
        let handle =
            tokio::spawn(async move { rl_wait.acquire(&q, d, 65_536, &cancel_wait).await });

        tokio::time::sleep(Duration::from_millis(15)).await;
        let cancel_t0 = Instant::now();
        cancel.cancel();

        let acquired = handle.await.unwrap();
        let abort_latency = cancel_t0.elapsed();
        assert!(!acquired, "cancelled acquire must return false");
        assert!(
            abort_latency < Duration::from_millis(50),
            "expected instant cancel abort < 50ms, took {abort_latency:?}"
        );
    }
}

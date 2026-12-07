//! Hierarchical 3-tier Token-Bucket bandwidth limiter (`Global -> Queue -> Download`) driven by
//! `Arc<dyn Clock>` (`ADR-018` / `SADD §8.9` / `P2-T03`).

#![forbid(unsafe_code)]
#![allow(clippy::cast_precision_loss)]

use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use rustc_hash::FxHashMap;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_domain::{Clock, DownloadId, QueueId};

/// Minimum burst floor (`64 KiB` — matches `SADD §8.9` and max read permit quantum).
pub const MIN_BURST_BYTES: u64 = 65_536;

#[inline]
fn lock_mut<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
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

async fn await_permit(
    notify: &Notify,
    cancel: &CancellationToken,
    mut try_fn: impl FnMut() -> Result<(), Duration>,
) -> bool {
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match try_fn() {
            Ok(()) => return true,
            Err(wait) => tokio::select! {
                biased;
                () = cancel.cancelled() => return false,
                () = notified => {}
                () = tokio::time::sleep(wait) => {}
            },
        }
    }
}

#[derive(Debug)]
struct BucketState {
    limit_bps: Option<u64>,
    tokens: f64,
    last_refill_ns: u64,
}

impl BucketState {
    fn refill(&mut self, now_ns: u64) {
        if let Some(lim) = self.limit_bps
            && now_ns > self.last_refill_ns
        {
            let added = ((now_ns - self.last_refill_ns) as f64 / 1e9) * (lim as f64);
            self.tokens = (self.tokens + added).min(burst_capacity_bytes(lim) as f64);
        }
        self.last_refill_ns = now_ns;
    }

    fn required_wait(&mut self, requested: u64, now_ns: u64) -> Duration {
        self.refill(now_ns);
        let Some(lim) = self.limit_bps else {
            return Duration::ZERO;
        };
        let threshold = requested.min(burst_capacity_bytes(lim)) as f64;
        if self.tokens >= threshold {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(((threshold - self.tokens) / (lim as f64)).clamp(0.000_1, 3_600.0))
    }
}

/// Single-tier monotonic Token-Bucket rate limiter (`ADR-018`).
#[derive(Debug)]
pub struct TokenBucket {
    limit_atomic: AtomicU64,
    state: Mutex<BucketState>,
    clock: Arc<dyn Clock>,
    notify: Notify,
}

impl TokenBucket {
    /// Creates a new [`TokenBucket`] (`None` or `Some(0)` = unlimited).
    #[must_use]
    pub fn new(limit_bps: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        let norm = limit_bps.filter(|&v| v > 0);
        let state = BucketState {
            limit_bps: norm,
            tokens: norm.map_or(0.0, |lim| burst_capacity_bytes(lim) as f64),
            last_refill_ns: clock.monotonic_ns(),
        };
        Self {
            limit_atomic: AtomicU64::new(norm.unwrap_or(0)),
            state: Mutex::new(state),
            clock,
            notify: Notify::new(),
        }
    }

    /// Configured limit in bytes/sec via lock-free `Relaxed` load (`None` = unlimited).
    #[must_use]
    pub fn limit_bps(&self) -> Option<u64> {
        let v = self.limit_atomic.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    /// Dynamically updates the rate limit and wakes all waiting tasks immediately.
    pub fn set_limit(&self, limit_bps: Option<u64>) {
        let norm = limit_bps.filter(|&v| v > 0);
        {
            let mut st = lock_mut(&self.state);
            st.refill(self.clock.monotonic_ns());
            st.tokens = match (st.limit_bps, norm) {
                (_, None) => 0.0,
                (None, Some(lim)) => burst_capacity_bytes(lim) as f64,
                (Some(_), Some(lim)) => st.tokens.min(burst_capacity_bytes(lim) as f64),
            };
            st.limit_bps = norm;
            self.limit_atomic
                .store(norm.unwrap_or(0), Ordering::Release);
        }
        self.notify.notify_waiters();
    }

    /// Attempts to acquire `requested_bytes` immediately; returns `Err(wait)` if tokens are short.
    ///
    /// # Errors
    /// Returns the remaining [`Duration`] needed for the bucket to refill enough tokens.
    pub fn try_acquire(&self, requested_bytes: u64) -> Result<(), Duration> {
        if requested_bytes == 0 || self.limit_atomic.load(Ordering::Relaxed) == 0 {
            return Ok(());
        }
        let mut st = lock_mut(&self.state);
        let wait = st.required_wait(requested_bytes, self.clock.monotonic_ns());
        if !wait.is_zero() {
            return Err(wait);
        }
        if st.limit_bps.is_some() {
            st.tokens -= requested_bytes as f64;
        }
        Ok(())
    }

    fn adjust(&self, delta: f64, cap_burst: bool) {
        if self.limit_atomic.load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut st = lock_mut(&self.state);
        st.refill(self.clock.monotonic_ns());
        if let Some(lim) = st.limit_bps {
            st.tokens += delta;
            if cap_burst {
                st.tokens = st.tokens.min(burst_capacity_bytes(lim) as f64);
            }
        }
    }

    /// Refunds unused bytes (short trailing read or EOF) and wakes waiting tasks.
    pub fn refund(&self, unused_bytes: u64) {
        if unused_bytes > 0 && self.limit_atomic.load(Ordering::Relaxed) > 0 {
            self.adjust(unused_bytes as f64, true);
            self.notify.notify_waiters();
        }
    }

    /// Acquires `bytes`, sleeping until available or returning `false` on cancellation.
    pub async fn acquire(&self, bytes: u64, cancel: &CancellationToken) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        bytes == 0
            || self.limit_atomic.load(Ordering::Relaxed) == 0
            || await_permit(&self.notify, cancel, || self.try_acquire(bytes)).await
    }
}

#[derive(Debug, Default)]
struct TierMap<K> {
    buckets: RwLock<FxHashMap<K, Arc<TokenBucket>>>,
    active_count: AtomicU64,
}

impl<K: Eq + Hash> TierMap<K> {
    fn is_empty(&self) -> bool {
        self.active_count.load(Ordering::Relaxed) == 0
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

/// Hierarchical 3-tier bandwidth limiter (`Global -> Queue -> Download`) with lock-free unlimited
/// fast path (`P2-T03`).
#[derive(Debug)]
pub struct HierarchicalRateLimiter {
    global: TokenBucket,
    queues: TierMap<QueueId>,
    downloads: TierMap<DownloadId>,
    clock: Arc<dyn Clock>,
    wake_notify: Notify,
}

impl HierarchicalRateLimiter {
    /// Creates a new [`HierarchicalRateLimiter`] (`None`/`Some(0)` = unlimited).
    #[must_use]
    pub fn new(global_limit_bps: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            global: TokenBucket::new(global_limit_bps, Arc::clone(&clock)),
            queues: TierMap::default(),
            downloads: TierMap::default(),
            clock,
            wake_notify: Notify::new(),
        }
    }

    fn all_unlimited(&self) -> bool {
        self.global.limit_atomic.load(Ordering::Relaxed) == 0
            && self.queues.is_empty()
            && self.downloads.is_empty()
    }

    /// Current global speed limit (`None` = unlimited).
    #[must_use]
    pub fn global_limit_bps(&self) -> Option<u64> {
        self.global.limit_bps()
    }

    /// Hot-reloads the global bandwidth cap and wakes all sleeping workers immediately.
    pub fn set_global_limit(&self, limit_bps: Option<u64>) {
        self.global.set_limit(limit_bps);
        self.wake_notify.notify_waiters();
    }

    /// Sets or clears a per-queue bandwidth cap and wakes sleeping workers immediately.
    pub fn set_queue_limit(&self, queue_id: QueueId, limit_bps: Option<u64>) {
        self.queues.set(queue_id, limit_bps, &self.clock);
        self.wake_notify.notify_waiters();
    }

    /// Sets or clears a per-download bandwidth cap and wakes sleeping workers immediately.
    pub fn set_download_limit(&self, download_id: DownloadId, limit_bps: Option<u64>) {
        self.downloads.set(download_id, limit_bps, &self.clock);
        self.wake_notify.notify_waiters();
    }

    /// Removes any per-download bucket when its `DownloadActor` exits (`on_actor_exited`).
    pub fn remove_download(&self, download_id: DownloadId) {
        if !self.downloads.is_empty() {
            self.set_download_limit(download_id, None);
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

    /// Atomically tries to acquire `bytes` across `Global -> Queue -> Download` in fixed
    /// lock order; deducts nothing if any tier requires waiting.
    ///
    /// # Errors
    /// Returns the maximum deficit [`Duration`] across all limiting tiers.
    pub fn try_acquire(&self, q: &QueueId, d: DownloadId, bytes: u64) -> Result<(), Duration> {
        if bytes == 0 || self.all_unlimited() {
            return Ok(());
        }
        let gb = (self.global.limit_atomic.load(Ordering::Relaxed) > 0).then_some(&self.global);
        let (qb, db) = (self.queues.get(q), self.downloads.get(&d));
        if gb.is_none() && qb.is_none() && db.is_none() {
            return Ok(());
        }
        let now = self.clock.monotonic_ns();
        let mut guards = [gb, qb.as_deref(), db.as_deref()].map(|o| o.map(|b| lock_mut(&b.state)));
        let max_wait = guards.iter_mut().flatten().fold(Duration::ZERO, |acc, st| {
            acc.max(st.required_wait(bytes, now))
        });
        if !max_wait.is_zero() {
            return Err(max_wait);
        }
        for st in guards.iter_mut().flatten() {
            st.tokens -= bytes as f64;
        }
        Ok(())
    }

    /// Acquires `bytes` across `Global -> Queue -> Download` strictly before socket read.
    /// Returns `false` immediately if `cancel` fires.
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
        bytes == 0
            || self.all_unlimited()
            || await_permit(&self.wake_notify, cancel, || self.try_acquire(q, d, bytes)).await
    }

    fn apply_delta(&self, q: &QueueId, d: DownloadId, delta: f64, cap_burst: bool) {
        let gb = (self.global.limit_atomic.load(Ordering::Relaxed) > 0).then_some(&self.global);
        let (qb, db) = (self.queues.get(q), self.downloads.get(&d));
        let mut hit = false;
        for bkt in [gb, qb.as_deref(), db.as_deref()].into_iter().flatten() {
            bkt.adjust(delta, cap_burst);
            hit = true;
        }
        if hit && cap_burst {
            self.wake_notify.notify_waiters();
        }
    }

    /// Refunds `unused_bytes` (short trailing read or EOF) across active tiers and wakes waiters.
    pub fn refund(&self, q: &QueueId, d: DownloadId, unused_bytes: u64) {
        if unused_bytes > 0 && !self.all_unlimited() {
            self.apply_delta(q, d, unused_bytes as f64, true);
        }
    }

    /// Reconciles a pre-read `granted` permit against `actual` bytes received from the socket.
    pub fn reconcile(&self, q: &QueueId, d: DownloadId, granted: u64, actual: u64) {
        if granted == actual || self.all_unlimited() {
            return;
        }
        let (delta, cap) = if actual < granted {
            ((granted - actual) as f64, true)
        } else {
            (-((actual - granted) as f64), false)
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

        rl.remove_download(d1);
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

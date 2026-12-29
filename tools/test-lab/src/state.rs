//! Bounded server state, telemetry counters, digest LRU cache, and RAII guards (`C5-022`, `C5-023`).

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::streaming::{deterministic_blake3_bytes, deterministic_sha256_bytes};

/// Hard cap on tracked keys per in-memory `LabState` registry (`INV-TL01`).
pub(crate) const MAX_REGISTRY_KEYS: usize = 1_024;

/// Hard cap on cached full-entity digests in `LabState` (`BP05 §2.4.2`).
pub(crate) const MAX_DIGEST_CACHE_ENTRIES: usize = 64;

/// Default upper bound on virtual file size hashed by HTTP digest endpoints (`256 MiB`).
pub(crate) const DEFAULT_MAX_HTTP_DIGEST_BYTES: u64 = 256 * 1024 * 1024;

/// Per-resource telemetry counters exposed by `/stats` for deterministic Playwright E2E assertions.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TokenEndpointStats {
    /// Count of initial `200`/`206` streams served to the browser.
    pub ok_streams: u64,
    /// Count of subsequent probes rejected (`410 Gone` or `403 cf-mitigated: challenge`).
    pub rejected_probes: u64,
}

/// Snapshot returned by `GET /stats` and [`crate::TestLabServer::telemetry`].
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LabTelemetrySnapshot {
    /// Total `206 Partial Content` requests served on `/throttled/{size}`.
    pub throttled_partial_requests: u64,
    /// Total secondary-connection `403` rejections emitted by `/concurrency-capped/{max_streams}/{size}`.
    pub concurrency_capped_rejections: u64,
    /// Peak simultaneous active streams observed on `/per-conn-cap/{bps}/{size}` (`P1.7-T10`).
    pub per_conn_cap_peak_streams: u64,
    /// Total requests served on `/per-conn-cap/{bps}/{size}` (`P1.7-T10`).
    pub per_conn_cap_requests: u64,
    /// Count of simulated mid-stream resets injected on `/transient-reset-once/{size}` (`P1.7-T10`).
    pub transient_reset_drops: u64,
    /// Count of successful subsequent requests after a transient drop (`P1.7-T10`).
    pub transient_reset_recoveries: u64,
    /// Count of intentionally stalled tail streams on `/tail-straggler/{size}` (`P1.7-T10`).
    pub tail_straggler_slow_hits: u64,
    /// Count of fast hedged rescue streams on `/tail-straggler/{size}` (`P1.7-T10`).
    pub tail_straggler_fast_rescues: u64,
    /// Peak simultaneous active streams observed on `/aggregate-cap/{bps}/{size}` (`P1.8-T09`).
    pub aggregate_cap_peak_streams: u64,
    /// Total requests served on `/aggregate-cap/{bps}/{size}` (`P1.8-T09`).
    pub aggregate_cap_requests: u64,
    /// Peak simultaneous active streams observed on the HTTP/2 test server (`P1.8-T09`).
    pub h2_peak_streams: u64,
    /// Total valid bounded `Range` requests served on `/max-range-policed/{max_range_bytes}/{size}` (`P2-T08a`).
    pub range_policed_requests: u64,
    /// Total `Range` policy violations (missing, open-ended, or `> max_range_bytes`) detected (`P2-T08a`).
    pub range_policy_violations: u64,
    /// Per-token counters for `/single-use/{token}/{size}`.
    pub single_use: HashMap<String, TokenEndpointStats>,
    /// Per-id counters for `/browser-ja4/{id}/{size}`.
    pub browser_ja4: HashMap<String, TokenEndpointStats>,
}

/// Bounded FIFO/LRU map enforcing `O(1)` memory for long-running standalone `test-lab` sessions.
#[derive(Debug)]
pub(crate) struct BoundedMap<K, V> {
    cap: usize,
    order: VecDeque<K>,
    entries: HashMap<K, V>,
}

impl<K: Eq + Hash + Clone, V> BoundedMap<K, V> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        if self.entries.contains_key(&key) {
            self.touch(&key);
            self.entries.insert(key, value);
            return;
        }
        self.evict_for_insert();
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    pub(crate) fn get_or_insert_with(&mut self, key: K, f: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(&key) {
            self.evict_for_insert();
            self.order.push_back(key.clone());
        }
        self.entries.entry(key).or_insert_with(f)
    }

    pub(crate) fn get_lru(&mut self, key: &K) -> Option<V>
    where
        V: Copy,
    {
        let val = self.entries.get(key).copied()?;
        self.touch(key);
        Some(val)
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let removed = self.entries.remove(key)?;
        self.order.retain(|k| k != key);
        Some(removed)
    }

    pub(crate) fn clone_entries(&self) -> HashMap<K, V>
    where
        V: Clone,
    {
        self.entries.clone()
    }

    fn touch(&mut self, key: &K) {
        self.order.retain(|k| k != key);
        self.order.push_back(key.clone());
    }

    fn evict_for_insert(&mut self) {
        while self.entries.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

impl<K: Eq + Hash + Clone, V> Default for BoundedMap<K, V> {
    fn default() -> Self {
        Self::new(MAX_REGISTRY_KEYS)
    }
}

/// Bounded FIFO set enforcing `<= MAX_REGISTRY_KEYS` entries.
#[derive(Debug)]
pub(crate) struct BoundedSet<K> {
    inner: BoundedMap<K, ()>,
}

impl<K: Eq + Hash + Clone> BoundedSet<K> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            inner: BoundedMap::new(cap),
        }
    }

    pub(crate) fn insert(&mut self, key: K) -> bool {
        if self.inner.contains_key(&key) {
            return false;
        }
        self.inner.insert(key, ());
        true
    }

    pub(crate) fn contains(&self, key: &K) -> bool {
        self.inner.contains_key(key)
    }
}

impl<K: Eq + Hash + Clone> Default for BoundedSet<K> {
    fn default() -> Self {
        Self::new(MAX_REGISTRY_KEYS)
    }
}

/// Supported hash algorithms cached in `LabState`'s digest LRU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DigestAlgo {
    Sha256,
    Blake3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct DigestCacheKey {
    seed: u64,
    size: u64,
    algo: DigestAlgo,
}

/// Shared pacing bucket simulating a fixed-bandwidth ISP pipe across all concurrent streams (`P1.8-T09`).
pub(crate) struct SharedPipePacer {
    pub(crate) next_release: Instant,
}

/// RAII slot reservation guard refunding unused reserved pipe time on client disconnect/drop (`C5-022`).
pub(crate) struct PacerSlotGuard {
    pacer: Arc<Mutex<SharedPipePacer>>,
    reserved: Duration,
    armed: bool,
}

impl PacerSlotGuard {
    pub(crate) fn reserve(
        pacer: Arc<Mutex<SharedPipePacer>>,
        chunk_micros: u64,
    ) -> (Self, Instant) {
        let reserved = Duration::from_micros(chunk_micros);
        let slot = pacer.lock().map_or_else(
            |_| Instant::now(),
            |mut p| {
                let now = Instant::now();
                let start_slot = p.next_release.max(now);
                p.next_release = start_slot + reserved;
                start_slot
            },
        );
        (
            Self {
                pacer,
                reserved,
                armed: true,
            },
            slot,
        )
    }

    pub(crate) const fn commit(&mut self) {
        self.armed = false;
    }
}

impl Drop for PacerSlotGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut p) = self.pacer.lock()
        {
            let now = Instant::now();
            p.next_release = p
                .next_release
                .checked_sub(self.reserved)
                .map_or(now, |t| t.max(now));
        }
    }
}

/// RAII guard decrementing an atomic counter on stream exit.
pub(crate) struct AtomicCounterGuard {
    counter: Arc<AtomicU64>,
}

impl AtomicCounterGuard {
    pub(crate) fn new(counter: Arc<AtomicU64>) -> Self {
        Self { counter }
    }
}

impl Drop for AtomicCounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII guard releasing a `/concurrency-capped` slot on stream exit.
pub(crate) struct ConcurrencySlotGuard {
    pub(crate) state: Arc<LabState>,
    pub(crate) key: String,
}

impl Drop for ConcurrencySlotGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.active_capped_streams.lock()
            && let Some(cnt) = map.get_mut(&self.key)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                let _ = map.remove(&self.key);
            }
        }
    }
}

/// Shared mutable state tracking tokens, rate-limit counters, digests, and active stream guards.
pub(crate) struct LabState {
    pub(crate) cancel: CancellationToken,
    pub(crate) consumed_tokens: Mutex<BoundedSet<String>>,
    pub(crate) consumed_ja4_sessions: Mutex<BoundedSet<String>>,
    pub(crate) single_use_stats: Mutex<BoundedMap<String, TokenEndpointStats>>,
    pub(crate) browser_ja4_stats: Mutex<BoundedMap<String, TokenEndpointStats>>,
    pub(crate) throttled_partial_requests: AtomicU64,
    pub(crate) concurrency_capped_rejections: AtomicU64,
    pub(crate) active_capped_streams: Mutex<BoundedMap<String, usize>>,
    pub(crate) per_conn_cap_active: Arc<AtomicU64>,
    pub(crate) per_conn_cap_peak_streams: AtomicU64,
    pub(crate) per_conn_cap_requests: AtomicU64,
    pub(crate) aggregate_cap_active: Arc<AtomicU64>,
    pub(crate) aggregate_cap_peak_streams: AtomicU64,
    pub(crate) aggregate_cap_requests: AtomicU64,
    pub(crate) aggregate_pacers: Mutex<BoundedMap<String, Arc<Mutex<SharedPipePacer>>>>,
    pub(crate) h2_active_streams: Arc<AtomicU64>,
    pub(crate) h2_peak_streams: AtomicU64,
    pub(crate) range_policed_requests: AtomicU64,
    pub(crate) range_policy_violations: AtomicU64,
    pub(crate) transient_reset_seen: Mutex<BoundedMap<String, u64>>,
    pub(crate) transient_reset_drops: AtomicU64,
    pub(crate) transient_reset_recoveries: AtomicU64,
    pub(crate) tail_straggler_seen: Mutex<BoundedSet<String>>,
    pub(crate) tail_straggler_slow_hits: AtomicU64,
    pub(crate) tail_straggler_fast_rescues: AtomicU64,
    pub(crate) rate_limit_hits: Mutex<BoundedMap<String, u64>>,
    pub(crate) expiring_created: Mutex<BoundedMap<String, Instant>>,
    pub(crate) expired_tokens: Mutex<BoundedSet<String>>,
    pub(crate) token_delivered_bytes: Mutex<BoundedMap<String, u64>>,
    pub(crate) token_requested_ranges: Mutex<BoundedMap<String, Vec<(u64, u64)>>>,
    pub(crate) token_received_cookies: Mutex<BoundedMap<String, Vec<String>>>,
    pub(crate) mutating_versions: Mutex<BoundedMap<String, u64>>,
    pub(crate) digest_cache: Mutex<BoundedMap<DigestCacheKey, [u8; 32]>>,
}

impl Default for LabState {
    fn default() -> Self {
        Self {
            cancel: CancellationToken::new(),
            consumed_tokens: Mutex::new(BoundedSet::default()),
            consumed_ja4_sessions: Mutex::new(BoundedSet::default()),
            single_use_stats: Mutex::new(BoundedMap::default()),
            browser_ja4_stats: Mutex::new(BoundedMap::default()),
            throttled_partial_requests: AtomicU64::new(0),
            concurrency_capped_rejections: AtomicU64::new(0),
            active_capped_streams: Mutex::new(BoundedMap::default()),
            per_conn_cap_active: Arc::new(AtomicU64::new(0)),
            per_conn_cap_peak_streams: AtomicU64::new(0),
            per_conn_cap_requests: AtomicU64::new(0),
            aggregate_cap_active: Arc::new(AtomicU64::new(0)),
            aggregate_cap_peak_streams: AtomicU64::new(0),
            aggregate_cap_requests: AtomicU64::new(0),
            aggregate_pacers: Mutex::new(BoundedMap::default()),
            h2_active_streams: Arc::new(AtomicU64::new(0)),
            h2_peak_streams: AtomicU64::new(0),
            range_policed_requests: AtomicU64::new(0),
            range_policy_violations: AtomicU64::new(0),
            transient_reset_seen: Mutex::new(BoundedMap::default()),
            transient_reset_drops: AtomicU64::new(0),
            transient_reset_recoveries: AtomicU64::new(0),
            tail_straggler_seen: Mutex::new(BoundedSet::default()),
            tail_straggler_slow_hits: AtomicU64::new(0),
            tail_straggler_fast_rescues: AtomicU64::new(0),
            rate_limit_hits: Mutex::new(BoundedMap::default()),
            expiring_created: Mutex::new(BoundedMap::default()),
            expired_tokens: Mutex::new(BoundedSet::default()),
            token_delivered_bytes: Mutex::new(BoundedMap::default()),
            token_requested_ranges: Mutex::new(BoundedMap::default()),
            token_received_cookies: Mutex::new(BoundedMap::default()),
            mutating_versions: Mutex::new(BoundedMap::default()),
            digest_cache: Mutex::new(BoundedMap::new(MAX_DIGEST_CACHE_ENTRIES)),
        }
    }
}

impl LabState {
    pub(crate) fn snapshot(&self) -> LabTelemetrySnapshot {
        let single_use = self
            .single_use_stats
            .lock()
            .map_or_default(|m| m.clone_entries());
        let browser_ja4 = self
            .browser_ja4_stats
            .lock()
            .map_or_default(|m| m.clone_entries());
        LabTelemetrySnapshot {
            throttled_partial_requests: self.throttled_partial_requests.load(Ordering::Relaxed),
            concurrency_capped_rejections: self
                .concurrency_capped_rejections
                .load(Ordering::Relaxed),
            per_conn_cap_peak_streams: self.per_conn_cap_peak_streams.load(Ordering::Relaxed),
            per_conn_cap_requests: self.per_conn_cap_requests.load(Ordering::Relaxed),
            transient_reset_drops: self.transient_reset_drops.load(Ordering::Relaxed),
            transient_reset_recoveries: self.transient_reset_recoveries.load(Ordering::Relaxed),
            tail_straggler_slow_hits: self.tail_straggler_slow_hits.load(Ordering::Relaxed),
            tail_straggler_fast_rescues: self.tail_straggler_fast_rescues.load(Ordering::Relaxed),
            aggregate_cap_peak_streams: self.aggregate_cap_peak_streams.load(Ordering::Relaxed),
            aggregate_cap_requests: self.aggregate_cap_requests.load(Ordering::Relaxed),
            h2_peak_streams: self.h2_peak_streams.load(Ordering::Relaxed),
            range_policed_requests: self.range_policed_requests.load(Ordering::Relaxed),
            range_policy_violations: self.range_policy_violations.load(Ordering::Relaxed),
            single_use,
            browser_ja4,
        }
    }

    pub(crate) async fn cached_digest_blocking(
        &self,
        seed: u64,
        size: u64,
        algo: DigestAlgo,
    ) -> [u8; 32] {
        let key = DigestCacheKey { seed, size, algo };
        if let Ok(mut cache) = self.digest_cache.lock()
            && let Some(hit) = cache.get_lru(&key)
        {
            return hit;
        }
        let computed = tokio::task::spawn_blocking(move || match algo {
            DigestAlgo::Sha256 => deterministic_sha256_bytes(seed, size),
            DigestAlgo::Blake3 => deterministic_blake3_bytes(seed, size),
        })
        .await
        .unwrap_or_else(|_| match algo {
            DigestAlgo::Sha256 => deterministic_sha256_bytes(seed, size),
            DigestAlgo::Blake3 => deterministic_blake3_bytes(seed, size),
        });
        if let Ok(mut cache) = self.digest_cache.lock() {
            cache.insert(key, computed);
        }
        computed
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn bounded_map_and_set_evict_oldest_at_cap() {
        let mut map = BoundedMap::new(3);
        map.insert("a", 1);
        map.insert("b", 2);
        map.insert("c", 3);
        assert_eq!(map.get_lru(&"a"), Some(1));
        map.insert("d", 4);
        assert!(map.contains_key(&"a"));
        assert!(!map.contains_key(&"b"));
        assert_eq!(map.get(&"d"), Some(&4));

        let mut set = BoundedSet::new(2);
        assert!(set.insert("x"));
        assert!(!set.insert("x"));
        assert!(set.insert("y"));
        assert!(set.insert("z"));
        assert!(!set.contains(&"x"));
        assert!(set.contains(&"z"));
    }

    #[test]
    fn pacer_slot_guard_refunds_uncommitted_slot_on_drop() {
        let pacer = Arc::new(Mutex::new(SharedPipePacer {
            next_release: Instant::now(),
        }));
        let (guard, slot_before) = PacerSlotGuard::reserve(Arc::clone(&pacer), 500_000);
        let reserved_release = pacer.lock().unwrap().next_release;
        assert!(reserved_release >= slot_before + Duration::from_millis(500));
        drop(guard);
        let after_refund = pacer.lock().unwrap().next_release;
        assert!(after_refund < reserved_release);
    }

    #[tokio::test]
    async fn digest_lru_cache_offloads_and_reuses_entries() {
        let state = LabState::default();
        let d1 = state
            .cached_digest_blocking(42, 4096, DigestAlgo::Sha256)
            .await;
        let d2 = state
            .cached_digest_blocking(42, 4096, DigestAlgo::Sha256)
            .await;
        assert_eq!(d1, d2);
        assert_eq!(d1, deterministic_sha256_bytes(42, 4096));
    }
}

//! Smart per-origin profile cache (`SmartHostProfileCache` / `HostCapabilityCache` — `P1.6-T04`,
//! `P1.7-T06`, `C2-010`).
//!
//! Backed by an `O(1)` access-ordered [`BoundedLruMap`] (`capacity = 1,024`), keyed strictly by
//! canonical `(scheme, host, port)` [`OriginKey`], driven exclusively by `Clock::monotonic_ns()`
//! (100% immune to NTP wall-clock jumps), and requiring a sustained `>= 2.0s` Half-Open probe
//! before clearing an active server concurrency cap.

#![forbid(unsafe_code)]

mod lru;

use std::sync::{Arc, Mutex, PoisonError};

use vortex_domain::{Clock, OriginKey};

use lru::BoundedLruMap;

/// Default profile TTL (`30 minutes`) for cached per-origin entries (`P1.6-T04` / `P1.7-T06`).
pub const DEFAULT_HOST_CAPABILITY_TTL_MS: i64 = 30 * 60 * 1_000;

/// Monotonic decay TTL (`10 minutes`) for discovered server concurrency caps (`C2-010`).
pub const DEFAULT_CAP_DECAY_TTL_MS: i64 = 10 * 60 * 1_000;

/// Half-Open recovery probe interval (`5 minutes`) before gently trying `hard_cap + 1` (`P1.7-T06`).
pub const HALF_OPEN_PROBE_INTERVAL_MS: i64 = 5 * 60 * 1_000;

/// Maximum distinct origins retained in the `O(1)` access-ordered LRU (`1,024` — `C2-010`).
pub const MAX_HOST_CAPABILITY_ENTRIES: usize = 1_024;

/// Minimum sustained duration (`2.0s`) a Half-Open probe must survive without `429`/`503`
/// before clearing an active `hard_cap` (`C2-010`).
pub const VERIFIED_PROBE_MIN_NS: u64 = 2_000_000_000;

#[derive(Debug, Clone, Copy)]
struct HostProfileEntry {
    hard_cap: Option<u16>,
    cap_expires_mono_ns: u64,
    half_open_probe_after_mono_ns: u64,
    half_open_probe_started_mono_ns: Option<u64>,
    proven_optimal_workers: Option<u16>,
    prefers_h2: bool,
    expires_mono_ns: u64,
}

/// Thread-safe, monotonic-clock, `O(1)` LRU per-origin capability & throughput cache (`C2-010`).
#[derive(Clone)]
pub struct SmartHostProfileCache {
    clock: Arc<dyn Clock>,
    ttl_ns: u64,
    cap_ttl_ns: u64,
    half_open_interval_ns: u64,
    entries: Arc<Mutex<BoundedLruMap<String, HostProfileEntry>>>,
}

/// Backward-compatible alias retained from Phase 1.6 (`P1.6-T04`).
pub type HostCapabilityCache = SmartHostProfileCache;

impl std::fmt::Debug for SmartHostProfileCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartHostProfileCache")
            .field("ttl_ms", &(self.ttl_ns / 1_000_000))
            .field("cap_ttl_ms", &(self.cap_ttl_ns / 1_000_000))
            .field(
                "half_open_interval_ms",
                &(self.half_open_interval_ns / 1_000_000),
            )
            .finish_non_exhaustive()
    }
}

impl SmartHostProfileCache {
    /// Creates a new [`SmartHostProfileCache`] (`30 min` profile TTL, `10 min` cap decay, `5 min` Half-Open).
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let ttl_ns = ms_to_ns(DEFAULT_HOST_CAPABILITY_TTL_MS);
        let cap_ttl_ns = ms_to_ns(DEFAULT_CAP_DECAY_TTL_MS);
        let half_open_interval_ns = ms_to_ns(HALF_OPEN_PROBE_INTERVAL_MS);
        Self {
            clock,
            ttl_ns,
            cap_ttl_ns,
            half_open_interval_ns,
            entries: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_HOST_CAPABILITY_ENTRIES,
            ))),
        }
    }

    /// Creates a new [`SmartHostProfileCache`] with an explicit monotonic TTL in milliseconds.
    #[must_use]
    pub fn with_ttl_ms(clock: Arc<dyn Clock>, ttl_ms: i64) -> Self {
        let clamped_ms = ttl_ms.max(1_000);
        let half_open_ms = HALF_OPEN_PROBE_INTERVAL_MS.min((clamped_ms / 2).max(500));
        let profile_ttl_ns = ms_to_ns(clamped_ms);
        Self {
            clock,
            ttl_ns: profile_ttl_ns,
            cap_ttl_ns: profile_ttl_ns,
            half_open_interval_ns: ms_to_ns(half_open_ms),
            entries: Arc::new(Mutex::new(BoundedLruMap::with_capacity(
                MAX_HOST_CAPABILITY_ENTRIES,
            ))),
        }
    }

    /// Number of currently cached origins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when zero origins are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `requested` clamped to any active discovered hard cap for `origin`.
    #[must_use]
    pub fn effective_limit(&self, origin: &str, requested: u16) -> u16 {
        if requested <= 1 {
            return requested;
        }
        self.hard_cap(origin)
            .map_or(requested, |cap| requested.min(cap).max(1))
    }

    /// Returns the currently valid cached hard concurrency ceiling for `origin`, if any.
    #[must_use]
    pub fn cached_limit(&self, origin: &str) -> Option<u16> {
        self.hard_cap(origin)
    }

    /// Returns the currently valid discovered `hard_cap` for `origin`, promoting it to MRU (`C2-010`).
    #[must_use]
    pub fn hard_cap(&self, origin: &str) -> Option<u16> {
        let key = normalize_origin_key(origin)?;
        let now = self.clock.monotonic_ns();
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.get_mut(&key)?;
        if now >= entry.expires_mono_ns {
            map.remove(&key);
            return None;
        }
        if let Some(cap) = entry.hard_cap {
            if now < entry.cap_expires_mono_ns {
                return Some(cap);
            }
            entry.hard_cap = None;
            entry.half_open_probe_started_mono_ns = None;
        }
        None
    }

    /// Returns the cached proven optimal worker count for an uncapped fast origin (`0ms` parallel burst).
    #[must_use]
    pub fn proven_concurrency(&self, origin: &str) -> Option<u16> {
        let key = normalize_origin_key(origin)?;
        let now = self.clock.monotonic_ns();
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = *map.get_mut(&key)?;
        if now >= entry.expires_mono_ns {
            map.remove(&key);
            return None;
        }
        if entry.hard_cap.is_some() && now < entry.cap_expires_mono_ns {
            return None;
        }
        entry.proven_optimal_workers
    }

    /// Returns whether `origin` previously negotiated HTTP/2 successfully within the TTL window.
    #[must_use]
    pub fn prefers_h2(&self, origin: &str) -> bool {
        let Some(key) = normalize_origin_key(origin) else {
            return false;
        };
        let now = self.clock.monotonic_ns();
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = map.get_mut(&key).copied() else {
            return false;
        };
        if now >= entry.expires_mono_ns {
            map.remove(&key);
            return false;
        }
        entry.prefers_h2
    }

    /// If `origin` has an active `hard_cap` whose Half-Open probe window elapsed, atomically claims
    /// one gentle `hard_cap + 1` recovery probe and stamps its monotonic start timestamp (`C2-010`).
    #[must_use]
    pub fn try_claim_half_open_probe(&self, origin: &str) -> Option<u16> {
        let key = normalize_origin_key(origin)?;
        let now = self.clock.monotonic_ns();
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.get_mut(&key)?;
        if now >= entry.expires_mono_ns {
            map.remove(&key);
            return None;
        }
        let cap = entry.hard_cap?;
        if now >= entry.cap_expires_mono_ns {
            entry.hard_cap = None;
            entry.half_open_probe_started_mono_ns = None;
            return None;
        }
        if now >= entry.half_open_probe_after_mono_ns {
            entry.half_open_probe_after_mono_ns = now.saturating_add(self.half_open_interval_ns);
            entry.half_open_probe_started_mono_ns = Some(now);
            return Some(cap.saturating_add(1).min(32));
        }
        None
    }

    /// Records a discovered strict server concurrency cap (`403`/`429`/`503` — NEVER transient TCP drops).
    pub fn record_concurrency_cap(&self, origin: &str, safe_limit: u16) {
        let Some(key) = normalize_origin_key(origin) else {
            return;
        };
        let clamped = safe_limit.clamp(1, 32);
        let now = self.clock.monotonic_ns();
        let expires = now.saturating_add(self.ttl_ns);
        let cap_expires = now.saturating_add(self.cap_ttl_ns);
        let next_probe = now.saturating_add(self.half_open_interval_ns);

        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = map
            .get_mut(&key)
            .copied()
            .filter(|p| now < p.expires_mono_ns);
        let next_cap = prev
            .filter(|p| now < p.cap_expires_mono_ns)
            .and_then(|p| p.hard_cap)
            .map_or(clamped, |prev_cap| prev_cap.min(clamped).max(1));
        let prefers_h2 = prev.is_some_and(|p| p.prefers_h2);

        map.insert(
            key,
            HostProfileEntry {
                hard_cap: Some(next_cap),
                cap_expires_mono_ns: cap_expires,
                half_open_probe_after_mono_ns: next_probe,
                half_open_probe_started_mono_ns: None,
                proven_optimal_workers: None,
                prefers_h2,
                expires_mono_ns: expires,
            },
        );
    }

    /// Records a probe-verified multi-stream result, clearing an active `hard_cap` ONLY when
    /// `active_streams > cap` survived `sustained_ns >= VERIFIED_PROBE_MIN_NS` (`2.0s`) without
    /// `429`/`503` (`C2-010`). Returns `true` if the origin is uncapped after recording.
    pub fn record_verified_probe_success(
        &self,
        origin: &str,
        active_streams: u16,
        sustained_ns: u64,
        prefers_h2: bool,
    ) -> bool {
        let Some(key) = normalize_origin_key(origin) else {
            return false;
        };
        let clean_workers = active_streams.clamp(1, 32);
        let now = self.clock.monotonic_ns();
        let expires = now.saturating_add(self.ttl_ns);

        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = map
            .get_mut(&key)
            .copied()
            .filter(|p| now < p.expires_mono_ns);
        let active_cap = prev
            .filter(|p| now < p.cap_expires_mono_ns)
            .and_then(|p| p.hard_cap);

        let cap_cleared = match active_cap {
            Some(cap) => clean_workers > cap && sustained_ns >= VERIFIED_PROBE_MIN_NS,
            None => true,
        };

        let (hard_cap, cap_expires_mono_ns, half_open_probe_after_mono_ns, probe_started) =
            if cap_cleared {
                (None, 0, 0, None)
            } else {
                (
                    active_cap,
                    prev.map_or(expires, |p| p.cap_expires_mono_ns),
                    prev.map_or(now, |p| p.half_open_probe_after_mono_ns),
                    prev.and_then(|p| p.half_open_probe_started_mono_ns),
                )
            };

        let proven = if hard_cap.is_none() && clean_workers >= 2 {
            Some(
                prev.and_then(|p| p.proven_optimal_workers)
                    .map_or(clean_workers, |p| p.max(clean_workers)),
            )
        } else {
            None
        };

        map.insert(
            key,
            HostProfileEntry {
                hard_cap,
                cap_expires_mono_ns,
                half_open_probe_after_mono_ns,
                half_open_probe_started_mono_ns: probe_started,
                proven_optimal_workers: proven,
                prefers_h2: prefers_h2 || prev.is_some_and(|p| p.prefers_h2),
                expires_mono_ns: expires,
            },
        );
        hard_cap.is_none()
    }

    /// Records proven fast multi-stream concurrency after a clean completion.
    /// When a Half-Open probe is active, enforces the `>= 2.0s` monotonic sustained gate (`C2-010`).
    pub fn record_proven_concurrency(&self, origin: &str, workers: u16, prefers_h2: bool) {
        let Some(key) = normalize_origin_key(origin) else {
            return;
        };
        let now = self.clock.monotonic_ns();
        let sustained_ns = {
            let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            map.get_mut(&key)
                .and_then(|e| e.half_open_probe_started_mono_ns)
                .map_or(0, |start| now.saturating_sub(start))
        };
        let _ = self.record_verified_probe_success(origin, workers, sustained_ns, prefers_h2);
    }
}

fn ms_to_ns(ms: i64) -> u64 {
    u64::try_from(ms.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000)
}

fn normalize_origin_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        return OriginKey::from_url(trimmed).map(String::from);
    }
    let clean = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(format!("host://{clean}"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use vortex_domain::FakeClock;

    use super::*;

    #[test]
    fn caches_clamps_half_open_probes_and_expires_origin_profiles_monotonically() {
        let clock = Arc::new(FakeClock::new(10_000));
        let cache = SmartHostProfileCache::with_ttl_ms(clock.clone(), 60_000);

        assert!(format!("{cache:?}").contains("SmartHostProfileCache"));
        cache.record_concurrency_cap("   .", 2);
        cache.record_proven_concurrency("", 8, true);
        assert_eq!(cache.cached_limit(""), None);
        assert_eq!(cache.proven_concurrency(""), None);
        assert!(!cache.prefers_h2(""));
        assert_eq!(cache.try_claim_half_open_probe(""), None);

        // Uncapped fast origin remembers proven concurrency + HTTP/2 preference
        cache.record_proven_concurrency("https://cdn.fast.test:443", 12, true);
        assert_eq!(
            cache.proven_concurrency("https://cdn.fast.test/file.bin"),
            Some(12)
        );
        assert!(cache.prefers_h2("https://cdn.fast.test:443"));
        assert_eq!(cache.effective_limit("https://cdn.fast.test:443", 16), 16);

        // Distinct port and scheme are isolated (never cross-poisoned!)
        cache.record_concurrency_cap("https://pixeldrain.com:443", 2);
        assert_eq!(cache.effective_limit("https://pixeldrain.com/u/abc", 8), 2);
        assert_eq!(cache.effective_limit("https://pixeldrain.com:8443", 8), 8);
        assert_eq!(cache.effective_limit("http://pixeldrain.com:80", 8), 8);

        // Narrower cap tightens ceiling and suppresses proven concurrency
        cache.record_concurrency_cap("https://pixeldrain.com:443", 1);
        assert_eq!(cache.cached_limit("https://pixeldrain.com:443"), Some(1));
        assert_eq!(cache.proven_concurrency("https://pixeldrain.com:443"), None);

        // Before Half-Open interval (`30s` for `60s` TTL): no probe yet
        assert_eq!(
            cache.try_claim_half_open_probe("https://pixeldrain.com:443"),
            None
        );

        // Advance past Half-Open interval: allows ONE gentle `cap + 1 = 2` probe
        clock.advance_ms(30_001);
        assert_eq!(
            cache.try_claim_half_open_probe("https://pixeldrain.com:443"),
            Some(2)
        );
        assert_eq!(
            cache.try_claim_half_open_probe("https://pixeldrain.com:443"),
            None
        );

        // Single transient 206 (< 2.0s) keeps hard_cap intact!
        assert!(!cache.record_verified_probe_success(
            "https://pixeldrain.com:443",
            2,
            500_000_000,
            true
        ));
        assert_eq!(cache.hard_cap("https://pixeldrain.com:443"), Some(1));

        // Sustained >= 2.0s probe promotes origin back to uncapped!
        assert!(cache.record_verified_probe_success(
            "https://pixeldrain.com:443",
            2,
            2_500_000_000,
            true
        ));
        assert_eq!(cache.hard_cap("https://pixeldrain.com:443"), None);
        assert_eq!(
            cache.proven_concurrency("https://pixeldrain.com:443"),
            Some(2)
        );
        assert!(cache.prefers_h2("https://pixeldrain.com:443"));

        // Advancing monotonic clock past TTL clears expiration cleanly across all accessors
        clock.advance_ms(60_001);
        assert_eq!(cache.cached_limit("https://pixeldrain.com:443"), None);
        assert_eq!(cache.proven_concurrency("https://pixeldrain.com:443"), None);
        assert!(!cache.prefers_h2("https://pixeldrain.com:443"));
        assert_eq!(cache.effective_limit("https://pixeldrain.com:443", 8), 8);
    }

    #[test]
    fn access_ordered_lru_retains_hot_origin_and_evicts_cold_past_1024_cap() {
        let clock = Arc::new(FakeClock::new(1_000));
        let cache = HostCapabilityCache::new(clock.clone());
        assert_eq!(MAX_HOST_CAPABILITY_ENTRIES, 1_024);

        cache.record_concurrency_cap("https://hot.example:443", 2);
        for idx in 0..1_030_usize {
            clock.advance_ms(1);
            cache.record_concurrency_cap(&format!("https://cold-{idx}.example:443"), 3);
            if idx % 250 == 0 {
                assert_eq!(cache.hard_cap("https://hot.example:443"), Some(2));
            }
        }

        assert_eq!(cache.len(), MAX_HOST_CAPABILITY_ENTRIES);
        assert_eq!(cache.hard_cap("https://hot.example:443"), Some(2));
        assert_eq!(cache.hard_cap("https://cold-0.example:443"), None);
        assert_eq!(cache.hard_cap("https://cold-1029.example:443"), Some(3));
    }
}

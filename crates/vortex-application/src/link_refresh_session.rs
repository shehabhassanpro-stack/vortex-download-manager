//! Active Link Refresh capture session registry & per-download refresh mutex table
//! (`SADD §8.7` / `P2-T14` / `C1-088` / `C1-092`).
//!
//! Tracks armed `10-minute` TTL sessions using monotonic [`vortex_domain::Clock::monotonic_ns`]
//! timestamps (immune to NTP/wall-clock jumps) with bounded `Anti-DoS` capacity
//! (`MAX_ACTIVE_LINK_REFRESH_SESSIONS = 32`), per-`DownloadId` async serialization locks, and
//! zero persisted secrets (`TH-08`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as SyncMutex, PoisonError, Weak};
use std::time::Duration;

use ahash::AHashMap;
use tokio::sync::Mutex as AsyncMutex;
use vortex_domain::DownloadId;
use vortex_observability::SecretString;

/// Active Link Refresh capture session lifetime in wall-clock milliseconds (`10 minutes`).
pub const LINK_REFRESH_SESSION_TTL_MS: i64 = 10 * 60 * 1_000;

/// Active Link Refresh capture session lifetime in monotonic nanoseconds (`10 minutes` — `C1-088`).
pub(crate) const LINK_REFRESH_SESSION_TTL_NS: u64 = 10 * 60 * 1_000_000_000;

/// Maximum simultaneous armed Link Refresh sessions tracked in memory (`Anti-DoS` cap).
pub(crate) const MAX_ACTIVE_LINK_REFRESH_SESSIONS: usize = 32;

/// Strict budget for verifying an IPC `linkRefresh.candidate` inside Extension's `2.0s`
/// `SafeSuggestGuard` window (`Protocol-Spec.md` §4 & `P2-T11` / `C1-087`).
pub(crate) const LINK_REFRESH_CANDIDATE_BUDGET: Duration = Duration::from_millis(1_500);

/// Probe/prefix verification timeout for user-initiated manual Link Refresh (`20s` — `C1-088`).
pub const LINK_REFRESH_MANUAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Probe/prefix verification timeout for automated non-IPC Link Refresh (`8s` — `C1-088`).
#[cfg(any(test, feature = "test-utils"))]
pub const LINK_REFRESH_AUTO_TIMEOUT: Duration = Duration::from_secs(8);

/// Active in-memory Link Refresh session tracked by [`LinkRefreshCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRefreshSession {
    /// Target expired/paused download ID.
    pub download_id: DownloadId,
    /// Expected total byte size, if known.
    pub expected_size: Option<u64>,
    /// Expected MIME type (empty if unknown).
    pub expected_mime: String,
    /// Expected sanitized filename.
    pub file_name: String,
    /// Validated `http(s)://` referrer URL, if available.
    pub referrer_url: Option<String>,
    /// Creation timestamp (Unix ms, `Clock`-driven, for UI display).
    pub created_at_ms: i64,
    /// Expiration timestamp (Unix ms, `created_at_ms + 10 min`, for UI display).
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone)]
struct MonotonicSessionEntry {
    session: LinkRefreshSession,
    created_mono_ns: u64,
    expires_mono_ns: u64,
}

/// Thread-safe registry of active Link Refresh capture sessions and per-download refresh locks
/// (`P2-T14` / `C1-088` / `C1-093`).
#[derive(Debug, Default)]
pub(crate) struct LinkRefreshCoordinator {
    sessions: AsyncMutex<AHashMap<DownloadId, MonotonicSessionEntry>>,
    refresh_locks: SyncMutex<HashMap<DownloadId, Weak<AsyncMutex<()>>>>,
}

impl LinkRefreshCoordinator {
    /// Creates an empty [`LinkRefreshCoordinator`].
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            sessions: AsyncMutex::new(AHashMap::new()),
            refresh_locks: SyncMutex::new(HashMap::new()),
        }
    }

    /// Acquires (or creates) the per-`DownloadId` async mutex serializing concurrent refresh
    /// attempts on the same download while allowing distinct downloads to refresh concurrently
    /// (`C1-088`). Prunes dead [`Weak`] entries automatically.
    #[must_use]
    pub(crate) fn lock_for_download(&self, download_id: DownloadId) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .refresh_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = guard.get(&download_id).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(AsyncMutex::new(()));
        guard.insert(download_id, Arc::downgrade(&lock));
        lock
    }

    /// Registers or refreshes a session for `session.download_id` anchored to `now_mono_ns`,
    /// evicting expired entries first and oldest monotonic entry when at capacity (`C1-088`).
    pub(crate) async fn register(&self, session: LinkRefreshSession, now_mono_ns: u64) {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_mono_ns < entry.expires_mono_ns);
        if guard.len() >= MAX_ACTIVE_LINK_REFRESH_SESSIONS
            && !guard.contains_key(&session.download_id)
            && let Some(oldest_id) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.created_mono_ns)
                .map(|(id, _)| *id)
        {
            let _ = guard.remove(&oldest_id);
        }
        let entry = MonotonicSessionEntry {
            created_mono_ns: now_mono_ns,
            expires_mono_ns: now_mono_ns.saturating_add(LINK_REFRESH_SESSION_TTL_NS),
            session,
        };
        guard.insert(entry.session.download_id, entry);
    }

    /// Returns the active non-expired session for `download_id` at monotonic timestamp `now_mono_ns`.
    pub(crate) async fn get_active(
        &self,
        download_id: DownloadId,
        now_mono_ns: u64,
    ) -> Option<LinkRefreshSession> {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_mono_ns < entry.expires_mono_ns);
        guard.get(&download_id).map(|entry| entry.session.clone())
    }

    /// Removes any active session for `download_id`. Returns `true` if one existed.
    pub(crate) async fn cancel(&self, download_id: DownloadId) -> bool {
        self.sessions.lock().await.remove(&download_id).is_some()
    }

    /// Evicts expired sessions (`now_mono_ns >= expires_mono_ns`) and returns the number removed.
    pub(crate) async fn evict_expired(&self, now_mono_ns: u64) -> usize {
        let mut guard = self.sessions.lock().await;
        let before = guard.len();
        guard.retain(|_, entry| now_mono_ns < entry.expires_mono_ns);
        before.saturating_sub(guard.len())
    }

    /// Returns count of currently active non-expired sessions at `now_mono_ns`.
    #[cfg(test)]
    async fn active_count(&self, now_mono_ns: u64) -> usize {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_mono_ns < entry.expires_mono_ns);
        guard.len()
    }

    /// Returns the number of live tracked per-download lock slots (pruning dead entries first).
    #[cfg(test)]
    fn live_lock_count(&self) -> usize {
        let mut guard = self
            .refresh_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, weak| weak.strong_count() > 0);
        guard.len()
    }
}

/// Candidate fresh URL + optional browser auth/headers submitted for `64 KiB` Link Refresh verification.
#[derive(Debug, Clone)]
pub struct LinkRefreshCandidateCommand {
    /// Target existing download to refresh.
    pub download_id: DownloadId,
    /// Fresh candidate `http://` or `https://` URL.
    pub url: String,
    /// Optional resolved final URL observed by the browser.
    pub final_url: Option<String>,
    /// Optional refreshed HTTP `Referer` URL.
    pub referrer: Option<String>,
    /// Optional refreshed browser `User-Agent`.
    pub user_agent: Option<String>,
    /// Optional fresh cookies (`normal + CHIPS`), immediately wrapped in [`SecretString`].
    pub cookies: Option<SecretString>,
    /// Optional fresh `Authorization` header wrapped in [`SecretString`].
    pub authorization: Option<SecretString>,
    /// Optional replacement non-secret custom headers.
    pub headers: BTreeMap<String, String>,
    /// Optional CHIPS `top_level_site` origin.
    pub top_level_site: Option<String>,
    /// `true` when submitted by the MV3 browser extension (`linkRefresh.candidate` IPC path).
    pub is_browser_candidate: bool,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_session(download_id: DownloadId, created_ms: i64) -> LinkRefreshSession {
        LinkRefreshSession {
            download_id,
            expected_size: Some(1_048_576),
            expected_mime: "application/zip".to_owned(),
            file_name: "archive.zip".to_owned(),
            referrer_url: Some("https://example.com/dl".to_owned()),
            created_at_ms: created_ms,
            expires_at_ms: created_ms + LINK_REFRESH_SESSION_TTL_MS,
        }
    }

    #[tokio::test]
    async fn coordinator_enforces_monotonic_ttl_expiry_and_eviction() {
        let coord = LinkRefreshCoordinator::new();
        let d1 = DownloadId::new();
        let t0 = 5_000_000_000_u64;
        coord.register(sample_session(d1, 1_000), t0).await;

        assert!(coord.get_active(d1, t0 + 1_000_000).await.is_some());
        assert_eq!(coord.active_count(t0 + 1_000_000).await, 1);
        assert_eq!(
            coord
                .evict_expired(t0 + LINK_REFRESH_SESSION_TTL_NS - 1)
                .await,
            0
        );

        let expired_t = t0 + LINK_REFRESH_SESSION_TTL_NS;
        assert!(coord.get_active(d1, expired_t).await.is_none());
        assert_eq!(coord.active_count(expired_t).await, 0);
    }

    #[tokio::test]
    async fn coordinator_caps_capacity_at_32_evicting_oldest_monotonic_entry() {
        let coord = LinkRefreshCoordinator::new();
        let mut ids = Vec::new();
        for i in 0..MAX_ACTIVE_LINK_REFRESH_SESSIONS {
            let id = DownloadId::new();
            let mono = 1_000_000 + u64::try_from(i).unwrap() * 1_000;
            coord.register(sample_session(id, 10_000), mono).await;
            ids.push(id);
        }
        assert_eq!(
            coord.active_count(2_000_000).await,
            MAX_ACTIVE_LINK_REFRESH_SESSIONS
        );

        let extra = DownloadId::new();
        coord
            .register(sample_session(extra, 10_000), 2_000_000)
            .await;
        assert_eq!(
            coord.active_count(2_000_001).await,
            MAX_ACTIVE_LINK_REFRESH_SESSIONS
        );
        let first_id = *ids.first().unwrap();
        assert!(coord.get_active(first_id, 2_000_001).await.is_none());
        assert!(coord.get_active(extra, 2_000_001).await.is_some());
        assert!(coord.cancel(extra).await);
        assert!(!coord.cancel(extra).await);
    }

    #[tokio::test]
    async fn per_download_locks_reuse_live_arc_isolate_siblings_and_prune_dead_weak_refs() {
        let coord = LinkRefreshCoordinator::new();
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();

        let first_lock = coord.lock_for_download(d1);
        let duplicate_lock = coord.lock_for_download(d1);
        let sibling_lock = coord.lock_for_download(d2);
        assert!(Arc::ptr_eq(&first_lock, &duplicate_lock));
        assert!(!Arc::ptr_eq(&first_lock, &sibling_lock));
        assert_eq!(coord.live_lock_count(), 2);

        let guard1 = first_lock.try_lock().expect("first lock succeeds");
        assert!(
            duplicate_lock.try_lock().is_err(),
            "same download lock must serialize"
        );
        let guard2 = sibling_lock
            .try_lock()
            .expect("distinct download lock must not block");
        drop(guard1);
        drop(guard2);
        drop(first_lock);
        drop(duplicate_lock);
        drop(sibling_lock);

        assert_eq!(coord.live_lock_count(), 0);
    }
}

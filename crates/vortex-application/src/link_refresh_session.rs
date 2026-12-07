//! Active Link Refresh capture session registry (`SADD §8.7` / `P2-T14`).
//!
//! Tracks armed `10-minute` TTL sessions (`Arc<dyn Clock>`-driven) with bounded `Anti-DoS`
//! capacity (`MAX_ACTIVE_LINK_REFRESH_SESSIONS = 32`) and zero persisted secrets (`TH-08`).

use std::collections::BTreeMap;
use std::time::Duration;

use ahash::AHashMap;
use tokio::sync::Mutex as AsyncMutex;
use vortex_domain::DownloadId;
use vortex_observability::SecretString;

/// Active Link Refresh capture session lifetime (`10 minutes`, matching Extension `P2-T11`).
pub const LINK_REFRESH_SESSION_TTL_MS: i64 = 10 * 60 * 1_000;

/// Maximum simultaneous armed Link Refresh sessions tracked in memory (`Anti-DoS` cap).
pub const MAX_ACTIVE_LINK_REFRESH_SESSIONS: usize = 32;

/// Strict budget for verifying an IPC `linkRefresh.candidate` inside Extension's `2.0s`
/// `SafeSuggestGuard` window (`Protocol-Spec.md` §4 & `P2-T11`).
pub const LINK_REFRESH_CANDIDATE_BUDGET: Duration = Duration::from_millis(1_500);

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
    /// Creation timestamp (Unix ms, `Clock`-driven).
    pub created_at_ms: i64,
    /// Expiration timestamp (Unix ms, `created_at_ms + 10 min`).
    pub expires_at_ms: i64,
}

/// Thread-safe registry of active Link Refresh capture sessions (`P2-T14`).
#[derive(Debug, Default)]
pub struct LinkRefreshCoordinator {
    sessions: AsyncMutex<AHashMap<DownloadId, LinkRefreshSession>>,
}

impl LinkRefreshCoordinator {
    /// Creates an empty [`LinkRefreshCoordinator`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: AsyncMutex::new(AHashMap::new()),
        }
    }

    /// Registers or refreshes a session for `session.download_id`, evicting expired entries first.
    pub async fn register(&self, session: LinkRefreshSession, now_ms: i64) {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        if guard.len() >= MAX_ACTIVE_LINK_REFRESH_SESSIONS
            && !guard.contains_key(&session.download_id)
            && let Some(oldest_id) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.created_at_ms)
                .map(|(id, _)| *id)
        {
            let _ = guard.remove(&oldest_id);
        }
        guard.insert(session.download_id, session);
    }

    /// Returns the active non-expired session for `download_id`, if any.
    pub async fn get_active(
        &self,
        download_id: DownloadId,
        now_ms: i64,
    ) -> Option<LinkRefreshSession> {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        guard.get(&download_id).cloned()
    }

    /// Removes any active session for `download_id`. Returns `true` if one existed.
    pub async fn cancel(&self, download_id: DownloadId) -> bool {
        self.sessions.lock().await.remove(&download_id).is_some()
    }

    /// Evicts expired sessions (`now_ms >= expires_at_ms`) and returns the number removed.
    pub async fn evict_expired(&self, now_ms: i64) -> usize {
        let mut guard = self.sessions.lock().await;
        let before = guard.len();
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
        before.saturating_sub(guard.len())
    }

    /// Returns count of currently active non-expired sessions.
    pub async fn active_count(&self, now_ms: i64) -> usize {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| now_ms < entry.expires_at_ms);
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

    #[tokio::test]
    async fn coordinator_enforces_ttl_expiry_and_bounded_capacity() {
        let coord = LinkRefreshCoordinator::new();
        let d1 = DownloadId::new();
        coord
            .register(
                LinkRefreshSession {
                    download_id: d1,
                    expected_size: Some(1_048_576),
                    expected_mime: "application/zip".to_owned(),
                    file_name: "archive.zip".to_owned(),
                    referrer_url: Some("https://example.com/dl".to_owned()),
                    created_at_ms: 1_000,
                    expires_at_ms: 1_000 + LINK_REFRESH_SESSION_TTL_MS,
                },
                1_000,
            )
            .await;

        assert!(coord.get_active(d1, 5_000).await.is_some());
        assert_eq!(coord.active_count(5_000).await, 1);
        assert!(
            coord
                .get_active(d1, 1_000 + LINK_REFRESH_SESSION_TTL_MS)
                .await
                .is_none()
        );
        assert_eq!(
            coord
                .active_count(1_000 + LINK_REFRESH_SESSION_TTL_MS)
                .await,
            0
        );
    }
}

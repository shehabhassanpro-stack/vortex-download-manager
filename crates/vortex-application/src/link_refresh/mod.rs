//! Core Link-Refresh Orchestrator (`SADD §8.7`, `P2-T14`, `C1-087`, `C1-088`).
//!
//! Decomposed into cohesive modules (`<= 250` Prod LOC each, `<= 80` Fn LOC):
//! - `mod`: session lifecycle (`begin`/`cancel`/`evict`) & public manual/IPC refresh entry points
//! - `verification`: read-only Phase A URL/header validation, `TH-28` probe stripping & `64 KiB` prefix check
//! - `apply`: cancel-safe Phase B SQLite-first commit & compensating `SecretStore` rollback.

mod apply;
mod verification;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use vortex_domain::{DownloadId, FilenameSanitizer};
use vortex_error::{ErrorCode, SafeJsInt, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::AppResult;
use crate::dto::{
    BrowserHandoffResultDto, DownloadSummaryDto, LinkRefreshLaunchMode, LinkRefreshSessionDto,
};
use crate::link_refresh_session::LINK_REFRESH_CANDIDATE_BUDGET;
pub use crate::link_refresh_session::LinkRefreshCandidateCommand;
#[cfg(any(test, feature = "test-utils"))]
pub use crate::link_refresh_session::{
    LINK_REFRESH_AUTO_TIMEOUT, LINK_REFRESH_MANUAL_TIMEOUT, LINK_REFRESH_SESSION_TTL_MS,
    LinkRefreshSession,
};
#[cfg(not(any(test, feature = "test-utils")))]
use crate::link_refresh_session::{
    LINK_REFRESH_MANUAL_TIMEOUT, LINK_REFRESH_SESSION_TTL_MS, LinkRefreshSession,
};
use crate::ports::{AppEvent, LinkRefreshBeginPayload};
use crate::use_cases::{ApplicationService, run_blocking_io};

use self::verification::validate_candidate_urls_and_headers;

impl ApplicationService {
    /// Arms Link Refresh for `download_id`, broadcasts `linkRefresh.begin` to connected browser
    /// extensions, and opens the `TH-03`-validated `http(s)://` referrer page offloaded via
    /// `spawn_blocking` (`SADD §8.7`, `C1-082`, `C1-088`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `download_id` does not exist or `VTX-SEC-001` if active/completed.
    pub async fn begin_link_refresh(
        &self,
        download_id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<LinkRefreshSessionDto> {
        let download = self
            .load_refreshable_download(download_id, trace_id)
            .await?;
        let safe_referrer = download
            .resource()
            .referrer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && FilenameSanitizer::validate_http_url(s).is_ok())
            .map(str::to_owned);

        let now_ms = self.clock.now_unix_ms();
        let now_mono_ns = self.clock.monotonic_ns();
        let expires_at_ms = now_ms.saturating_add(LINK_REFRESH_SESSION_TTL_MS);
        let expected_mime = download.resource().mime_type.clone().unwrap_or_default();

        self.link_refresh
            .register(
                LinkRefreshSession {
                    download_id,
                    expected_size: download.total_size(),
                    expected_mime: expected_mime.clone(),
                    file_name: download.file_name().to_owned(),
                    referrer_url: safe_referrer.clone(),
                    created_at_ms: now_ms,
                    expires_at_ms,
                },
                now_mono_ns,
            )
            .await;

        self.event_bus
            .publish(AppEvent::LinkRefreshRequested(Box::new(
                LinkRefreshBeginPayload {
                    download_id,
                    referrer_url: safe_referrer.clone().unwrap_or_default(),
                    expected_name: download.file_name().to_owned(),
                    expected_mime,
                    expected_size_bytes: download.total_size(),
                    trace_id,
                },
            )));

        let mode = self
            .launch_refresh_referrer(download_id, safe_referrer.as_deref(), trace_id)
            .await;

        Ok(LinkRefreshSessionDto {
            download_id: download_id.to_string(),
            mode,
            referrer_url: safe_referrer
                .as_deref()
                .map(|r| RedactedUrl::parse(r).to_string()),
            expires_at_ms: SafeJsInt::saturating_new(expires_at_ms),
        })
    }

    async fn launch_refresh_referrer(
        &self,
        download_id: DownloadId,
        safe_referrer: Option<&str>,
        trace_id: TraceId,
    ) -> LinkRefreshLaunchMode {
        let Some(ref_url) = safe_referrer else {
            return LinkRefreshLaunchMode::ArmedManual;
        };
        let platform = Arc::clone(&self.platform);
        let owned_url = ref_url.to_owned();
        let open_res = run_blocking_io(trace_id, move || {
            platform.open_url_in_browser(&owned_url, trace_id)
        })
        .await;
        match open_res {
            Ok(()) => LinkRefreshLaunchMode::ReferrerOpened,
            Err(err) => {
                tracing::warn!(
                    %trace_id,
                    %download_id,
                    referrer = %RedactedUrl::parse(ref_url),
                    error_code = %err.code(),
                    "Could not launch referrer in browser; Link Refresh remains armed"
                );
                LinkRefreshLaunchMode::ArmedManual
            }
        }
    }

    /// Cancels an armed Link Refresh session for `download_id`.
    pub async fn cancel_link_refresh(&self, download_id: DownloadId) -> bool {
        self.link_refresh.cancel(download_id).await
    }

    /// Queries the currently active non-expired Link Refresh session for `download_id`
    /// using monotonic clock evaluation (`C1-088`).
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn active_link_refresh_session(
        &self,
        download_id: DownloadId,
    ) -> Option<LinkRefreshSession> {
        self.link_refresh
            .get_active(download_id, self.clock.monotonic_ns())
            .await
    }

    /// Evicts expired Link Refresh sessions (`> 10 min` monotonic TTL — `C1-088`).
    pub async fn evict_expired_link_refresh_sessions(&self) -> usize {
        self.link_refresh
            .evict_expired(self.clock.monotonic_ns())
            .await
    }

    /// Verifies and applies a manually pasted fresh URL from the Desktop UI under the `20s`
    /// manual timeout (`P2-T14`, `C1-088`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unsafe URL or active/completed download, `VTX-DISK-006` if
    /// `.vortex` is missing, `VTX-NET-002` on timeout/short-read, `VTX-RES-003` on byte-prefix
    /// mismatch, or `VTX-RES-004` if Range is unsupported.
    pub async fn apply_manual_link_refresh(
        &self,
        download_id: DownloadId,
        new_url: String,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        Box::pin(self.verify_and_apply_with_budget(
            LinkRefreshCandidateCommand {
                download_id,
                url: new_url,
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: BTreeMap::new(),
                top_level_site: None,
                is_browser_candidate: false,
            },
            LINK_REFRESH_MANUAL_TIMEOUT,
            trace_id,
        ))
        .await
    }

    /// Evaluates an IPC `linkRefresh.candidate`: requires an armed non-expired session in
    /// [`LinkRefreshCoordinator`] (`C1-088`), bounds ONLY Phase A (lock + network probe + `64 KiB`
    /// prefix verification) inside the `1,500ms` budget, and executes Phase B (SQLite-before-DPAPI
    /// commit + rollback) OUTSIDE the cancellation timeout (`C1-087`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` only when security policy rejects the candidate.
    pub async fn submit_ipc_link_refresh_candidate(
        &self,
        cmd: LinkRefreshCandidateCommand,
        trace_id: TraceId,
    ) -> AppResult<BrowserHandoffResultDto> {
        let _ = validate_candidate_urls_and_headers(&cmd, trace_id)?;
        let now_mono_ns = self.clock.monotonic_ns();
        if self
            .link_refresh
            .get_active(cmd.download_id, now_mono_ns)
            .await
            .is_none()
        {
            return Ok(rejected_fallback("session_inactive"));
        }

        let per_dl_lock = self.link_refresh.lock_for_download(cmd.download_id);
        let phase_a = tokio::time::timeout(LINK_REFRESH_CANDIDATE_BUDGET, async {
            let guard = per_dl_lock.lock_owned().await;
            let verified = self.verify_candidate_phase_a(cmd, trace_id).await?;
            Ok::<_, VortexError>((guard, verified))
        })
        .await;

        let (guard, verified) = match phase_a {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) if err.code() == ErrorCode::SecPolicyViolation => return Err(err),
            Ok(Err(err)) => {
                let reason = fallback_reason_for_refresh_error(&err);
                tracing::warn!(%trace_id, error_code = %err.code(), fallback_reason = reason, "Link Refresh candidate rejected -> browser fallback");
                return Ok(rejected_fallback(reason));
            }
            Err(_) => {
                tracing::warn!(%trace_id, "Link Refresh candidate exceeded 1500ms budget -> browser fallback");
                return Ok(rejected_fallback("probe_timeout"));
            }
        };

        // Phase B executes OUTSIDE the 1,500ms cancellation timeout while holding per-download lock.
        let commit_res = Box::pin(self.apply_verified_candidate(verified, trace_id)).await;
        drop(guard);
        match commit_res {
            Ok(summary) => Ok(BrowserHandoffResultDto {
                download_id: Some(summary.id),
                accepted: true,
                duplicate_found: false,
                fallback_to_browser: false,
                fallback_reason: None,
            }),
            Err(err) if err.code() == ErrorCode::SecPolicyViolation => Err(err),
            Err(err) => {
                let reason = fallback_reason_for_refresh_error(&err);
                tracing::warn!(%trace_id, error_code = %err.code(), fallback_reason = reason, "Link Refresh commit failed -> browser fallback");
                Ok(rejected_fallback(reason))
            }
        }
    }

    /// Verifies and applies a candidate refresh serialized per `download_id`, using the `20s`
    /// manual timeout or `8s` automated timeout (`C1-087`, `C1-088`).
    ///
    /// # Errors
    /// Returns typed [`VortexError`] without mutating `.vortex`, `SecretStore`, or SQLite on error.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn verify_and_apply_candidate(
        &self,
        cmd: LinkRefreshCandidateCommand,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let budget = if cmd.is_browser_candidate {
            LINK_REFRESH_AUTO_TIMEOUT
        } else {
            LINK_REFRESH_MANUAL_TIMEOUT
        };
        Box::pin(self.verify_and_apply_with_budget(cmd, budget, trace_id)).await
    }

    async fn verify_and_apply_with_budget(
        &self,
        cmd: LinkRefreshCandidateCommand,
        probe_budget: Duration,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let _ = validate_candidate_urls_and_headers(&cmd, trace_id)?;
        let per_dl_lock = self.link_refresh.lock_for_download(cmd.download_id);
        let guard = per_dl_lock.lock_owned().await;

        let verified =
            tokio::time::timeout(probe_budget, self.verify_candidate_phase_a(cmd, trace_id))
                .await
                .map_err(|_| {
                    VortexError::coded(
                        ErrorCode::NetConnectionLost,
                        trace_id,
                        format!(
                            "Link Refresh probe timed out after {}ms",
                            probe_budget.as_millis()
                        ),
                    )
                })??;

        let summary = Box::pin(self.apply_verified_candidate(verified, trace_id)).await?;
        drop(guard);
        Ok(summary)
    }
}

fn rejected_fallback(reason: &str) -> BrowserHandoffResultDto {
    BrowserHandoffResultDto {
        download_id: None,
        accepted: false,
        duplicate_found: false,
        fallback_to_browser: true,
        fallback_reason: Some(reason.to_owned()),
    }
}

fn fallback_reason_for_refresh_error(err: &VortexError) -> &'static str {
    match err.code() {
        ErrorCode::ResResourceChanged => "prefix_mismatch",
        ErrorCode::ResRangeUnsupported => "range_unsupported",
        ErrorCode::DiskPartialFileMissing => "temp_file_missing",
        ErrorCode::ResNotFound => "download_not_found",
        ErrorCode::NetConnectionLost => "probe_connection_lost",
        ErrorCode::ResLinkExpired => {
            let detail = err.as_api_error().technical_detail();
            if detail.starts_with("waf_tls_bound") {
                "waf_tls_bound"
            } else if detail.starts_with("single_use_token") {
                "single_use_token"
            } else if detail.starts_with("auth_challenge") {
                "auth_challenge"
            } else {
                "candidate_expired"
            }
        }
        _ => "probe_error",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fallback_reason_maps_transient_and_resource_codes_cleanly() {
        let tid = TraceId::new();
        assert_eq!(
            fallback_reason_for_refresh_error(&VortexError::coded(
                ErrorCode::NetConnectionLost,
                tid,
                "eof"
            )),
            "probe_connection_lost"
        );
        assert_eq!(
            fallback_reason_for_refresh_error(&VortexError::coded(
                ErrorCode::ResResourceChanged,
                tid,
                "diff"
            )),
            "prefix_mismatch"
        );
        assert_eq!(
            fallback_reason_for_refresh_error(&VortexError::coded(
                ErrorCode::ResLinkExpired,
                tid,
                "single_use_token:403:used"
            )),
            "single_use_token"
        );
    }
}

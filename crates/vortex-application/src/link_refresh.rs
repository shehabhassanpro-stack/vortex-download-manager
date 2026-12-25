//! Core Link-Refresh Orchestrator, 10-minute Session Registry, `64 KiB` Byte-Prefix Sanity
//! Verifier, and `TH-28` Origin-Pinned Secret Rotation (`SADD §8.7` / `P2-T14`).

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use vortex_domain::{
    ByteRange, Download, DownloadId, FilenameSanitizer, LinkRefreshUpdate, ResumeValidators,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, SecretString};

use crate::AppResult;
use crate::dto::{
    BrowserHandoffResultDto, DownloadSummaryDto, LinkRefreshLaunchMode, LinkRefreshSessionDto,
};
pub use crate::link_refresh_session::{
    LINK_REFRESH_CANDIDATE_BUDGET, LINK_REFRESH_SESSION_TTL_MS, LinkRefreshCandidateCommand,
    LinkRefreshCoordinator, LinkRefreshSession, MAX_ACTIVE_LINK_REFRESH_SESSIONS,
};
use crate::ports::{
    AppEvent, ByteStream, LinkRefreshBeginPayload, ProbeOutcome, ResourceInfo, ResourceRequest,
    SecretCredentials,
};
use crate::use_cases::{ApplicationService, PrependByteStream};

impl ApplicationService {
    /// Arms Link Refresh for `download_id`, broadcasts `linkRefresh.begin` to connected browser
    /// extensions, and opens the `TH-03`-validated `http(s)://` referrer page when available (`SADD §8.7`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `download_id` does not exist or `VTX-BUG-001` if not refreshable.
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
                now_ms,
            )
            .await;

        self.event_bus
            .publish(AppEvent::LinkRefreshRequested(LinkRefreshBeginPayload {
                download_id,
                referrer_url: safe_referrer.clone().unwrap_or_default(),
                expected_name: download.file_name().to_owned(),
                expected_mime,
                expected_size_bytes: download.total_size(),
                trace_id,
            }));

        let mode = match safe_referrer.as_deref() {
            Some(ref_url) => match self.platform.open_url_in_browser(ref_url, trace_id) {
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
            },
            None => LinkRefreshLaunchMode::ArmedManual,
        };

        Ok(LinkRefreshSessionDto {
            download_id: download_id.to_string(),
            mode,
            referrer_url: safe_referrer
                .as_deref()
                .map(|r| RedactedUrl::parse(r).to_string()),
            expires_at_ms,
        })
    }

    /// Cancels an armed Link Refresh session for `download_id`.
    pub async fn cancel_link_refresh(&self, download_id: DownloadId) -> bool {
        self.link_refresh.cancel(download_id).await
    }

    /// Queries the currently active non-expired Link Refresh session for `download_id`.
    pub async fn active_link_refresh_session(
        &self,
        download_id: DownloadId,
    ) -> Option<LinkRefreshSession> {
        self.link_refresh
            .get_active(download_id, self.clock.now_unix_ms())
            .await
    }

    /// Evicts expired Link Refresh sessions (`> 10 min` TTL).
    pub async fn evict_expired_link_refresh_sessions(&self) -> usize {
        self.link_refresh
            .evict_expired(self.clock.now_unix_ms())
            .await
    }

    /// Verifies and applies a manually pasted fresh URL from the Desktop UI (`P2-T14`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on unsafe URL, `VTX-DISK-006` if `.vortex` is missing, `VTX-RES-003`
    /// on `total_size` or `64 KiB` prefix mismatch, or `VTX-RES-004` if Range is unsupported.
    pub async fn apply_manual_link_refresh(
        &self,
        download_id: DownloadId,
        new_url: String,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        self.verify_and_apply_candidate(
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
            trace_id,
        )
        .await
    }

    /// Evaluates an IPC `linkRefresh.candidate` inside the `1,500ms` budget so the MV3 Extension
    /// receives a correlated `DownloadHandoffAck` within its `2.0s` `SafeSuggestGuard`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` only when security policy (unsafe scheme / SSRF) rejects the candidate.
    pub async fn submit_ipc_link_refresh_candidate(
        &self,
        cmd: LinkRefreshCandidateCommand,
        trace_id: TraceId,
    ) -> AppResult<BrowserHandoffResultDto> {
        let probe_target = candidate_probe_url(&cmd);
        let _ = FilenameSanitizer::validate_http_url(&cmd.url)?;
        let _ = FilenameSanitizer::validate_http_url(probe_target)?;

        match tokio::time::timeout(
            LINK_REFRESH_CANDIDATE_BUDGET,
            self.verify_and_apply_candidate(cmd, trace_id),
        )
        .await
        {
            Ok(Ok(summary)) => Ok(BrowserHandoffResultDto {
                download_id: Some(summary.id),
                accepted: true,
                duplicate_found: false,
                fallback_to_browser: false,
                fallback_reason: None,
            }),
            Ok(Err(err)) if err.code() == ErrorCode::SecPolicyViolation => Err(err),
            Ok(Err(err)) => {
                let reason = fallback_reason_for_refresh_error(&err);
                tracing::warn!(%trace_id, error_code = %err.code(), fallback_reason = reason, "Link Refresh candidate rejected -> browser fallback");
                Ok(rejected_fallback(reason))
            }
            Err(_) => {
                tracing::warn!(%trace_id, "Link Refresh candidate exceeded 1500ms budget -> browser fallback");
                Ok(rejected_fallback("probe_timeout"))
            }
        }
    }

    /// Verifies `TH-03`/`TH-26`, `.vortex` existence (`VTX-DISK-006`), `206` Range + `total_size`,
    /// mandatory `64 KiB` on-disk byte-prefix match (`VTX-RES-003`), rotates `TH-28` origin-pinned
    /// secrets, persists updated metadata while preserving `SegmentMap::completed`, and auto-resumes.
    ///
    /// # Errors
    /// Returns typed [`VortexError`] without mutating `.vortex`, `SecretStore`, or SQLite on mismatch.
    pub async fn verify_and_apply_candidate(
        &self,
        cmd: LinkRefreshCandidateCommand,
        trace_id: TraceId,
    ) -> AppResult<DownloadSummaryDto> {
        let probe_target = validate_candidate_urls(&cmd)?;
        let mut download = self
            .load_refreshable_download(cmd.download_id, trace_id)
            .await?;
        let old_origin =
            SecretCredentials::origin_key_from_url(download.resource().effective_url())
                .or_else(|| SecretCredentials::origin_key_from_url(&download.resource().url));

        let expected_window_bytes = self.load_expected_prefix_bytes(&download, trace_id).await?;
        let probe_req = self
            .build_candidate_probe_request(&download, &cmd, &probe_target, trace_id)
            .await?;

        let (info, mut warm_stream) = match self.byte_source.probe_and_stream(&probe_req).await? {
            ProbeOutcome::Transferable {
                info,
                initial_stream,
            } => (info, initial_stream),
            ProbeOutcome::FallbackToBrowser {
                reason,
                status_code,
                detail,
            } => {
                return Err(VortexError::coded(
                    ErrorCode::ResLinkExpired,
                    trace_id,
                    format!("{}:{status_code}:{detail}", reason.as_str()),
                ));
            }
        };

        let probe_origin = SecretCredentials::origin_key_from_url(&probe_target);
        let final_origin = SecretCredentials::origin_key_from_url(&info.final_url);

        if let Some((window, expected_disk_bytes)) = expected_window_bytes {
            warm_stream = self
                .verify_candidate_prefix_bytes(
                    &download,
                    &info,
                    &probe_req,
                    warm_stream,
                    window,
                    &expected_disk_bytes,
                    final_origin != probe_origin,
                    trace_id,
                )
                .await?;
        }

        let has_secret_credentials = self
            .rotate_origin_pinned_secrets(
                download.id(),
                old_origin.as_deref(),
                probe_origin,
                final_origin,
                cmd.cookies,
                cmd.authorization,
                trace_id,
            )
            .await?;

        let now_ms = self.clock.now_unix_ms();
        let update = LinkRefreshUpdate {
            new_url_redacted: RedactedUrl::parse(&cmd.url).to_string(),
            new_url: cmd.url,
            final_url: Some(info.final_url.clone()),
            referrer: cmd.referrer.filter(|s| !s.trim().is_empty()),
            top_level_site: cmd.top_level_site.filter(|s| !s.trim().is_empty()),
            user_agent: cmd.user_agent.filter(|s| !s.trim().is_empty()),
            headers: (!cmd.headers.is_empty()).then_some(cmd.headers),
            has_secret_credentials,
            validators: info.validators.clone(),
            supports_range: info.supports_range,
            total_size: info.total_size.or_else(|| download.total_size()),
        };
        let events = download.apply_link_refresh(update, now_ms, trace_id)?;

        self.download_repo.save(&download, trace_id).await?;
        self.event_repo.append(&events, trace_id).await?;
        for ev in events {
            self.event_bus.publish(AppEvent::Domain(ev));
        }
        let _ = self.link_refresh.cancel(download.id()).await;

        let summary = DownloadSummaryDto::from_domain(&download);
        self.engine
            .start_download(download, Some((info, warm_stream)), trace_id)
            .await?;
        Ok(summary)
    }

    async fn load_refreshable_download(
        &self,
        download_id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<Download> {
        let Some(download) = self.download_repo.find(download_id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {download_id} not found for Link Refresh"),
            ));
        };
        if !download.can_refresh_link() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!(
                    "Download {download_id} in `{}` state cannot perform Link Refresh",
                    download.state().as_slug()
                ),
            ));
        }
        Ok(download)
    }

    async fn load_expected_prefix_bytes(
        &self,
        download: &Download,
        trace_id: TraceId,
    ) -> AppResult<Option<(ByteRange, Bytes)>> {
        let Some(window) = download.link_refresh_prefix_window() else {
            return Ok(None);
        };
        let expected_len = usize::try_from(window.len()).unwrap_or(64 * 1024);
        let temp_path = download.temp_path();
        let meta_path = download.meta_sidecar_path();
        let disk_bytes = if let Some(factory) = &self.sink_factory {
            factory
                .read_existing_slice(
                    &temp_path,
                    &meta_path,
                    window.start(),
                    expected_len,
                    trace_id,
                )
                .await?
        } else {
            self.engine
                .read_partial_file_slice(
                    &temp_path,
                    &meta_path,
                    window.start(),
                    expected_len,
                    trace_id,
                )
                .await?
        };
        if disk_bytes.len() < expected_len {
            return Err(VortexError::coded(
                ErrorCode::DiskPartialFileMissing,
                trace_id,
                format!(
                    "Partial .vortex file at {} had only {} of {} expected bytes at {window}",
                    temp_path.display(),
                    disk_bytes.len(),
                    expected_len,
                ),
            ));
        }
        Ok(Some((window, disk_bytes)))
    }

    async fn build_candidate_probe_request(
        &self,
        download: &Download,
        cmd: &LinkRefreshCandidateCommand,
        probe_target: &str,
        trace_id: TraceId,
    ) -> AppResult<ResourceRequest> {
        let (probe_cookies, probe_auth) = if cmd.cookies.is_some() || cmd.authorization.is_some() {
            (cmd.cookies.clone(), cmd.authorization.clone())
        } else if download.resource().has_secret_credentials
            && let Some(stored) = self.secret_store.load(download.id(), trace_id).await?
            && stored.origin_matches(probe_target)
        {
            (stored.cookies, stored.authorization)
        } else {
            (None, None)
        };

        let mut req = ResourceRequest::new(download.id(), probe_target.to_owned(), trace_id);
        req.referrer = cmd
            .referrer
            .clone()
            .or_else(|| download.resource().referrer.clone());
        req.top_level_site = cmd
            .top_level_site
            .clone()
            .or_else(|| download.resource().top_level_site.clone());
        req.user_agent = cmd
            .user_agent
            .clone()
            .or_else(|| download.resource().user_agent.clone());
        req.headers = if cmd.headers.is_empty() {
            download.resource().headers.clone()
        } else {
            cmd.headers.clone()
        };
        req.cookies = probe_cookies;
        req.authorization = probe_auth;
        req.validators = ResumeValidators::default();
        req.is_browser_handoff = cmd.is_browser_candidate;
        Ok(req)
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_candidate_prefix_bytes(
        &self,
        download: &Download,
        info: &ResourceInfo,
        probe_req: &ResourceRequest,
        mut warm_stream: Box<dyn ByteStream>,
        window: ByteRange,
        expected_disk_bytes: &Bytes,
        cross_origin_redirected: bool,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ByteStream>> {
        if !info.supports_range {
            return Err(VortexError::coded(
                ErrorCode::ResRangeUnsupported,
                trace_id,
                "Link Refresh candidate server does not support HTTP Range (206 Partial Content)",
            ));
        }
        if let Some(expected_total) = download.total_size()
            && info.total_size != Some(expected_total)
        {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Link Refresh candidate total_size mismatch: expected {expected_total}, got {:?}",
                    info.total_size
                ),
            ));
        }

        let expected_len = expected_disk_bytes.len();
        let candidate_bytes = if window.start() == 0 {
            let (bytes, rewound) = read_stream_slice(warm_stream, expected_len, true).await?;
            warm_stream = rewound;
            bytes
        } else {
            let mut range_req = probe_req.clone();
            range_req.url.clone_from(&info.final_url);
            range_req.validators.clone_from(&info.validators);
            range_req.is_browser_handoff = false;
            if cross_origin_redirected {
                range_req.cookies = None;
                range_req.authorization = None;
            }
            let (range_stream, _) = self.byte_source.open_range(&range_req, window).await?;
            let (bytes, _) = read_stream_slice(range_stream, expected_len, false).await?;
            bytes
        };

        if !slices_equal_ct(&candidate_bytes, expected_disk_bytes) {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Link Refresh 64 KiB byte-prefix sanity check failed at {window} (candidate bytes differ from partial .vortex file)"
                ),
            ));
        }
        Ok(warm_stream)
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_origin_pinned_secrets(
        &self,
        download_id: DownloadId,
        old_origin: Option<&str>,
        probe_origin: Option<String>,
        final_origin: Option<String>,
        new_cookies: Option<SecretString>,
        new_auth: Option<SecretString>,
        trace_id: TraceId,
    ) -> AppResult<Option<bool>> {
        let effective_new_origin = final_origin.clone().or_else(|| probe_origin.clone());
        let origin_changed = old_origin != effective_new_origin.as_deref();
        if new_cookies.is_some() || new_auth.is_some() {
            if origin_changed {
                self.secret_store.delete(download_id, trace_id).await?;
            }
            let pinned_origin = if final_origin == probe_origin {
                effective_new_origin
            } else {
                probe_origin
            };
            self.secret_store
                .store(
                    download_id,
                    &SecretCredentials {
                        cookies: new_cookies,
                        authorization: new_auth,
                        origin_key: pinned_origin,
                    },
                    trace_id,
                )
                .await?;
            Ok(Some(true))
        } else if origin_changed {
            self.secret_store.delete(download_id, trace_id).await?;
            Ok(Some(false))
        } else {
            Ok(None)
        }
    }
}

fn validate_candidate_urls(cmd: &LinkRefreshCandidateCommand) -> AppResult<String> {
    let _ = FilenameSanitizer::validate_http_url(&cmd.url)?;
    let probe_target = candidate_probe_url(cmd).to_owned();
    let _ = FilenameSanitizer::validate_http_url(&probe_target)?;
    if let Some(ref raw_ref) = cmd.referrer
        && !raw_ref.trim().is_empty()
    {
        let _ = FilenameSanitizer::validate_http_url(raw_ref)?;
    }
    Ok(probe_target)
}

fn candidate_probe_url(cmd: &LinkRefreshCandidateCommand) -> &str {
    cmd.final_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cmd.url.trim())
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

async fn read_stream_slice(
    mut stream: Box<dyn ByteStream>,
    expected_len: usize,
    preserve_chunks: bool,
) -> AppResult<(Vec<u8>, Box<dyn ByteStream>)> {
    let mut prefix = VecDeque::new();
    let mut collected = Vec::with_capacity(expected_len);

    while collected.len() < expected_len {
        match stream.next_chunk().await? {
            Some(chunk) => {
                if !chunk.is_empty() {
                    let take = (expected_len - collected.len()).min(chunk.len());
                    if let Some(slice) = chunk.get(..take) {
                        collected.extend_from_slice(slice);
                    }
                    if preserve_chunks {
                        prefix.push_back(chunk);
                    }
                }
            }
            None => break,
        }
    }

    let wrapped: Box<dyn ByteStream> = if prefix.is_empty() {
        stream
    } else {
        Box::new(PrependByteStream::new(prefix, stream))
    };
    Ok((collected, wrapped))
}

#[must_use]
fn slices_equal_ct(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_slice_equality_detects_single_bit_flip_and_length_diff() {
        let base = vec![0xA5_u8; 64 * 1024];
        assert!(slices_equal_ct(&base, &base));

        let mut flipped = base.clone();
        if let Some(last) = flipped.last_mut() {
            *last ^= 0x01;
        }
        assert!(!slices_equal_ct(&base, &flipped));
        assert!(!slices_equal_ct(&base, base.get(..64 * 1024 - 1).unwrap()));
    }
}

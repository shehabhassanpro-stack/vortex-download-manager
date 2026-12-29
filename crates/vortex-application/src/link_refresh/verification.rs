//! Phase A read-only Link Refresh verification (`C1-087`, `C1-088`).
//!
//! Performs ZERO mutations to SQLite, `SecretStore`, or `EngineControlPort` so timeouts or
//! cancellations can never corrupt persisted state.

use std::collections::VecDeque;

use bytes::Bytes;
use vortex_domain::{
    ByteRange, Download, DownloadId, DownloadState, FilenameSanitizer, OriginKey, ResumeValidators,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::link_refresh_session::LinkRefreshCandidateCommand;
use crate::ports::{
    ByteStream, OriginPinnedCredentials, ProbeOutcome, ResourceInfo, ResourceRequest,
};
use crate::use_cases::{ApplicationService, PrependByteStream};

/// Verified Phase A bundle handed to Phase B cancel-safe commit (`apply.rs`).
pub(super) struct VerifiedRefreshCandidate {
    pub(super) cmd: LinkRefreshCandidateCommand,
    pub(super) original_download: Download,
    pub(super) info: Box<ResourceInfo>,
    pub(super) warm_stream: Box<dyn ByteStream>,
    pub(super) cmd_url_origin: OriginKey,
    pub(super) probe_origin: OriginKey,
}

#[derive(Debug)]
pub(super) struct ValidatedCandidateUrls {
    pub(super) probe_target: String,
    pub(super) cmd_url_origin: OriginKey,
    pub(super) probe_origin: OriginKey,
}

struct PrefixCheckInput<'a> {
    download: &'a Download,
    info: &'a ResourceInfo,
    probe_req: &'a ResourceRequest,
    window: ByteRange,
    expected_disk_bytes: &'a Bytes,
    cross_origin_redirected: bool,
}

impl ApplicationService {
    pub(super) async fn load_refreshable_download(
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
        let active_in_engine = self
            .engine
            .active_snapshots()
            .await
            .iter()
            .any(|snap| DownloadId::parse(&snap.download_id).ok() == Some(download_id));

        if active_in_engine || download.state().is_active() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Pause download before refreshing link",
            ));
        }
        if matches!(download.state(), DownloadState::Completed { .. }) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Cannot refresh link of a completed download",
            ));
        }
        if !download.can_refresh_link() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Download {download_id} in `{}` state cannot perform Link Refresh",
                    download.state().as_slug()
                ),
            ));
        }
        Ok(download)
    }

    pub(super) async fn verify_candidate_phase_a(
        &self,
        cmd: LinkRefreshCandidateCommand,
        trace_id: TraceId,
    ) -> AppResult<VerifiedRefreshCandidate> {
        let validated = validate_candidate_urls_and_headers(&cmd, trace_id)?;
        let original_download = self
            .load_refreshable_download(cmd.download_id, trace_id)
            .await?;
        let expected_window_bytes = self
            .load_expected_prefix_bytes(&original_download, trace_id)
            .await?;

        let probe_req = self
            .build_candidate_probe_request(&original_download, &cmd, &validated, trace_id)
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

        let _ = FilenameSanitizer::validate_http_url(&info.final_url)?;
        let final_origin = OriginPinnedCredentials::origin_key_from_url(&info.final_url);
        let crossed_origin = validated.cmd_url_origin != validated.probe_origin
            || final_origin.as_ref() != Some(&validated.probe_origin);

        if let Some((window, expected_disk_bytes)) = expected_window_bytes {
            warm_stream = self
                .verify_candidate_prefix_bytes(
                    PrefixCheckInput {
                        download: &original_download,
                        info: &info,
                        probe_req: &probe_req,
                        window,
                        expected_disk_bytes: &expected_disk_bytes,
                        cross_origin_redirected: crossed_origin,
                    },
                    warm_stream,
                    trace_id,
                )
                .await?;
        }

        Ok(VerifiedRefreshCandidate {
            cmd,
            original_download,
            info,
            warm_stream,
            cmd_url_origin: validated.cmd_url_origin,
            probe_origin: validated.probe_origin,
        })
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
        validated: &ValidatedCandidateUrls,
        trace_id: TraceId,
    ) -> AppResult<ResourceRequest> {
        let same_origin_probe = validated.cmd_url_origin == validated.probe_origin;
        // C1-087: NEVER attach `cmd.cookies`/`cmd.authorization` (which belong to `cmd.url`)
        // when `cmd.final_url` already crossed to a different origin!
        let (probe_cookies, probe_auth) = if cmd.cookies.is_some() || cmd.authorization.is_some() {
            if same_origin_probe {
                (cmd.cookies.clone(), cmd.authorization.clone())
            } else {
                (None, None)
            }
        } else if download.resource().has_secret_credentials
            && let Some(stored) = self.secret_store.load(download.id(), trace_id).await?
            && stored.origin_matches(&cmd.url)
            && stored.origin_matches(&validated.probe_target)
        {
            (stored.cookies().cloned(), stored.authorization().cloned())
        } else {
            (None, None)
        };

        let mut req = ResourceRequest::new(download.id(), validated.probe_target.clone(), trace_id);
        req.referrer = cmd.referrer.clone().or_else(|| {
            same_origin_probe
                .then(|| download.resource().referrer.clone())
                .flatten()
        });
        req.top_level_site = cmd.top_level_site.clone().or_else(|| {
            same_origin_probe
                .then(|| download.resource().top_level_site.clone())
                .flatten()
        });
        req.user_agent = cmd
            .user_agent
            .clone()
            .or_else(|| download.resource().user_agent.clone());
        req.headers = if !cmd.headers.is_empty() {
            if same_origin_probe {
                cmd.headers.clone()
            } else {
                std::collections::BTreeMap::new()
            }
        } else if same_origin_probe {
            download.resource().headers.clone()
        } else {
            std::collections::BTreeMap::new()
        };
        req.cookies = probe_cookies;
        req.authorization = probe_auth;
        req.validators = ResumeValidators::default();
        req.is_browser_handoff = cmd.is_browser_candidate;
        Ok(req)
    }

    async fn verify_candidate_prefix_bytes(
        &self,
        check: PrefixCheckInput<'_>,
        mut warm_stream: Box<dyn ByteStream>,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ByteStream>> {
        validate_candidate_size_and_range(check.download, check.info, trace_id)?;
        let expected_len = check.expected_disk_bytes.len();
        let candidate_bytes = if check.window.start() == 0 {
            let (bytes, rewound) = read_stream_slice(warm_stream, expected_len, true).await?;
            warm_stream = rewound;
            bytes
        } else {
            let range_req = build_range_check_request(
                check.probe_req,
                check.info,
                check.cross_origin_redirected,
            );
            let (range_stream, _) = self
                .byte_source
                .open_range(&range_req, check.window)
                .await?;
            let (bytes, _) = read_stream_slice(range_stream, expected_len, false).await?;
            bytes
        };

        // C1-088: Short read / premature EOF (< expected overlap) is a transient network drop,
        // NOT a permanent `ResResourceChanged` mismatch!
        if candidate_bytes.len() < expected_len {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!(
                    "Link Refresh overlap read truncated at {} of {} bytes (premature EOF)",
                    candidate_bytes.len(),
                    expected_len
                ),
            ));
        }

        if !slices_equal_ct(&candidate_bytes, check.expected_disk_bytes) {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Link Refresh 64 KiB byte-prefix sanity check failed at {} (candidate bytes differ from partial .vortex file)",
                    check.window
                ),
            ));
        }
        Ok(warm_stream)
    }
}

fn validate_candidate_size_and_range(
    download: &Download,
    info: &ResourceInfo,
    trace_id: TraceId,
) -> AppResult<()> {
    if !info.supports_range {
        return Err(VortexError::coded(
            ErrorCode::ResRangeUnsupported,
            trace_id,
            "Link Refresh candidate server does not support HTTP Range (206 Partial Content)",
        ));
    }
    match download.total_size() {
        Some(expected_total) if info.total_size != Some(expected_total) => {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Link Refresh candidate total_size mismatch: expected {expected_total}, got {:?}",
                    info.total_size
                ),
            ));
        }
        None if info
            .total_size
            .is_some_and(|t| t < download.segments().completed().max_end()) =>
        {
            return Err(VortexError::coded(
                ErrorCode::ResResourceChanged,
                trace_id,
                format!(
                    "Link Refresh candidate total_size {:?} is smaller than on-disk byte end {}",
                    info.total_size,
                    download.segments().completed().max_end()
                ),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn build_range_check_request(
    probe_req: &ResourceRequest,
    info: &ResourceInfo,
    cross_origin_redirected: bool,
) -> ResourceRequest {
    let mut range_req = probe_req.clone();
    range_req.url.clone_from(&info.final_url);
    range_req.validators.clone_from(&info.validators);
    range_req.is_browser_handoff = false;
    if cross_origin_redirected {
        range_req.cookies = None;
        range_req.authorization = None;
        range_req.referrer = None;
        range_req.headers.clear();
    }
    range_req
}

pub(super) fn validate_candidate_urls_and_headers(
    cmd: &LinkRefreshCandidateCommand,
    trace_id: TraceId,
) -> AppResult<ValidatedCandidateUrls> {
    let _ = FilenameSanitizer::validate_http_url(&cmd.url)?;
    let probe_target = candidate_probe_url(cmd).to_owned();
    let _ = FilenameSanitizer::validate_http_url(&probe_target)?;
    if let Some(ref raw_ref) = cmd.referrer
        && !raw_ref.trim().is_empty()
    {
        let _ = FilenameSanitizer::validate_http_url(raw_ref)?;
    }
    validate_optional_header_text(cmd.user_agent.as_deref(), "user_agent", trace_id)?;
    validate_optional_header_text(cmd.top_level_site.as_deref(), "top_level_site", trace_id)?;
    for (name, value) in &cmd.headers {
        if has_ctl_chars(name) || has_ctl_chars(value) || name.trim().is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Link Refresh custom header contains empty name or forbidden control characters",
            ));
        }
        if is_forbidden_smuggled_header(name) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Forbidden sensitive header `{name}` smuggled in Link Refresh headers"),
            ));
        }
    }

    let Some(cmd_url_origin) = OriginPinnedCredentials::origin_key_from_url(&cmd.url) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Link Refresh candidate URL lacks a valid canonical OriginKey (TH-28)",
        ));
    };
    let Some(probe_origin) = OriginPinnedCredentials::origin_key_from_url(&probe_target) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Link Refresh probe target URL lacks a valid canonical OriginKey (TH-28)",
        ));
    };
    Ok(ValidatedCandidateUrls {
        probe_target,
        cmd_url_origin,
        probe_origin,
    })
}

fn validate_optional_header_text(
    val: Option<&str>,
    field: &'static str,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(s) = val
        && has_ctl_chars(s)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Link Refresh `{field}` contains forbidden control characters"),
        ));
    }
    Ok(())
}

fn has_ctl_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1F || b == 0x7F)
}

fn is_forbidden_smuggled_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "cookie" | "authorization" | "proxy-authorization" | "host"
    )
}

fn candidate_probe_url(cmd: &LinkRefreshCandidateCommand) -> &str {
    cmd.final_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cmd.url.trim())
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
pub(super) fn slices_equal_ct(a: &[u8], b: &[u8]) -> bool {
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
    use std::collections::BTreeMap;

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

    #[test]
    fn candidate_header_validation_blocks_crlf_and_smuggled_auth_headers() {
        let tid = TraceId::new();
        let mut crlf = BTreeMap::new();
        crlf.insert("X-Custom".to_owned(), "ok\r\nInjected: bad".to_owned());
        let cmd_crlf = LinkRefreshCandidateCommand {
            download_id: DownloadId::new(),
            url: "https://origin.test/f.zip".to_owned(),
            final_url: None,
            referrer: None,
            user_agent: None,
            cookies: None,
            authorization: None,
            headers: crlf,
            top_level_site: None,
            is_browser_candidate: false,
        };
        assert_eq!(
            validate_candidate_urls_and_headers(&cmd_crlf, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut smuggled = BTreeMap::new();
        smuggled.insert("Cookie".to_owned(), "sid=evil".to_owned());
        let cmd_smuggled = LinkRefreshCandidateCommand {
            headers: smuggled,
            ..cmd_crlf
        };
        assert_eq!(
            validate_candidate_urls_and_headers(&cmd_smuggled, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

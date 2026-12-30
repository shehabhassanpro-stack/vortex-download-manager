//! Origin-scoped HTTP/HTTPS stream request builder, anti-downgrade redirect checks, and
//! byte-semaphore-bounded response streaming (`C3-043`, `C3-044`, `C3-054`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceRequest};
use vortex_domain::{ByteRange, CanonicalUrl, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, SecretString};

use crate::hls::MAX_STREAM_MANIFEST_BYTES;
use crate::models::{MediaAuthContext, is_valid_http_header_name};
use crate::segment_fetcher::budget::{RangedResourceCache, SegmentWindowBudget};
use crate::segment_fetcher::key_cache::StreamFetchScope;
use crate::stream_catalog::SegmentByteRange;

const HEAD_STREAMING_THRESHOLD_BYTES: usize = 16 * 1024 * 1024;

/// Bounded HTTP response payload returned by manifest or segment fetches.
pub(crate) struct FetchedPayload {
    pub(crate) bytes: Vec<u8>,
    pub(crate) final_url: String,
    pub(crate) mime_type: Option<String>,
}

/// Bundled parameters for opening a bounded segment or manifest stream (`C3-054`).
struct StreamOpenParams<'a> {
    byte_source: &'a Arc<dyn ByteSource>,
    raw_url: &'a str,
    byte_range: Option<SegmentByteRange>,
    auth: &'a MediaAuthContext,
    scope: Option<&'a StreamFetchScope>,
    ranged_cache: Option<&'a RangedResourceCache>,
    max_bytes: usize,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
}

/// Bundled parameters for budgeted segment fetching (`C3-054`).
pub(crate) struct SegmentFetchParams<'a> {
    pub(crate) seg_idx: usize,
    pub(crate) byte_source: &'a Arc<dyn ByteSource>,
    pub(crate) raw_url: &'a str,
    pub(crate) byte_range: Option<SegmentByteRange>,
    pub(crate) auth: &'a MediaAuthContext,
    pub(crate) scope: Option<&'a StreamFetchScope>,
    pub(crate) ranged_cache: Option<&'a RangedResourceCache>,
    pub(crate) budget: &'a SegmentWindowBudget,
    pub(crate) max_bytes: usize,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) trace_id: TraceId,
}

struct OpenedSegmentStream {
    stream: Box<dyn ByteStream>,
    final_url: String,
    mime_type: Option<String>,
    expected_len: Option<u64>,
}

/// Fetches a manifest (`.m3u8` / `.mpd`) strictly capped at `4 MiB` (`MAX_STREAM_MANIFEST_BYTES`),
/// enforcing origin-pinned credentials and blocking `https -> http` downgrades (`C3-043`).
pub(crate) async fn fetch_bounded_manifest(
    byte_source: &Arc<dyn ByteSource>,
    manifest_url: &str,
    auth: &MediaAuthContext,
    scope: Option<&StreamFetchScope>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<FetchedPayload> {
    let owned_scope;
    let effective_scope = if let Some(s) = scope {
        s
    } else {
        owned_scope = StreamFetchScope::from_url(manifest_url, trace_id)?;
        &owned_scope
    };
    let open = StreamOpenParams {
        byte_source,
        raw_url: manifest_url,
        byte_range: None,
        auth,
        scope: Some(effective_scope),
        ranged_cache: None,
        max_bytes: MAX_STREAM_MANIFEST_BYTES,
        cancel,
        trace_id,
    };
    let opened = open_segment_stream(&open).await?;
    let bytes = read_bounded_stream_plain(
        opened.stream,
        MAX_STREAM_MANIFEST_BYTES,
        opened.expected_len,
        cancel,
        trace_id,
    )
    .await?;
    Ok(FetchedPayload {
        bytes,
        final_url: opened.final_url,
        mime_type: opened.mime_type,
    })
}

/// Fetches a segment while acquiring incremental byte permits from `budget` (`<= 32 MiB` window — `C3-044`).
pub(crate) async fn fetch_segment_with_budget(
    params: &SegmentFetchParams<'_>,
) -> AppResult<(Vec<u8>, Vec<OwnedSemaphorePermit>)> {
    let open = StreamOpenParams {
        byte_source: params.byte_source,
        raw_url: params.raw_url,
        byte_range: params.byte_range,
        auth: params.auth,
        scope: params.scope,
        ranged_cache: params.ranged_cache,
        max_bytes: params.max_bytes,
        cancel: params.cancel,
        trace_id: params.trace_id,
    };
    let opened = open_segment_stream(&open).await?;
    read_bounded_stream_with_budget(
        params.seg_idx,
        opened.stream,
        params.budget,
        params.max_bytes,
        opened.expected_len,
        params.cancel,
        params.trace_id,
    )
    .await
}

async fn open_segment_stream(params: &StreamOpenParams<'_>) -> AppResult<OpenedSegmentStream> {
    if params.cancel.is_cancelled() {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            params.trace_id,
            "Cancelled stream resource fetch",
        ));
    }
    if let Some(sub) = params.byte_range {
        return open_ranged_segment_stream(params, sub).await;
    }

    let req = build_stream_request(params.raw_url, params.auth, params.scope, params.trace_id)?;
    let require_https =
        params.scope.is_some_and(|s| s.manifest_is_https) || req.url.starts_with("https://");
    let probe = tokio::select! {
        biased;
        () = params.cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                params.trace_id,
                "Cancelled stream probe fetch",
            ));
        }
        res = params.byte_source.probe_and_stream(&req) => res?,
    };
    validate_probe_transfer(probe, require_https, params.max_bytes, params.trace_id)
}

fn validate_probe_transfer(
    probe: ProbeOutcome,
    require_https: bool,
    max_bytes: usize,
    trace_id: TraceId,
) -> AppResult<OpenedSegmentStream> {
    let (info, stream) = match probe {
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
                format!(
                    "Stream fetch fell back to browser ({}, HTTP {status_code}): {detail}",
                    reason.as_str()
                ),
            ));
        }
    };
    let _ = verify_final_url_no_downgrade(&info.final_url, require_https, trace_id)?;
    if let Some(sz) = info.total_size
        && sz > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Remote stream payload ({sz} bytes) exceeds {max_bytes}-byte cap (TH-27)"),
        ));
    }
    Ok(OpenedSegmentStream {
        stream,
        final_url: info.final_url,
        mime_type: info.mime_type,
        expected_len: info.total_size,
    })
}

async fn open_ranged_segment_stream(
    params: &StreamOpenParams<'_>,
    sub: SegmentByteRange,
) -> AppResult<OpenedSegmentStream> {
    let trace_id = params.trace_id;
    if usize::try_from(sub.length).unwrap_or(usize::MAX) > params.max_bytes {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Segment byte range ({} bytes) exceeds {}-byte cap",
                sub.length, params.max_bytes
            ),
        ));
    }
    let end = sub.offset.checked_add(sub.length).ok_or_else(|| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Segment byte range overflow",
        )
    })?;
    let range = ByteRange::new(sub.offset, end, trace_id)?;

    let mut req = if let Some(cache) = params.ranged_cache {
        let meta = cache
            .get_or_probe(
                params.raw_url,
                params.byte_source,
                params.auth,
                params.scope,
                params.cancel,
                trace_id,
            )
            .await?;
        let mut r = build_stream_request(&meta.final_url, params.auth, params.scope, trace_id)?;
        r.validators = meta.validators;
        r
    } else {
        build_stream_request(params.raw_url, params.auth, params.scope, trace_id)?
    };
    let (stream, _) = tokio::select! {
        biased;
        () = params.cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled segment range fetch",
            ));
        }
        res = params.byte_source.open_range(&req, range) => res?,
    };
    let final_url = std::mem::take(&mut req.url);
    Ok(OpenedSegmentStream {
        stream,
        final_url,
        mime_type: None,
        expected_len: Some(sub.length),
    })
}

async fn read_bounded_stream_plain(
    mut stream: Box<dyn ByteStream>,
    max_bytes: usize,
    expected_len: Option<u64>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let initial_cap = expected_len
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes).min(1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled stream body read",
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Stream response exceeded {max_bytes}-byte safety cap (TH-27)"),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    verify_not_truncated(out.len(), expected_len, trace_id)?;
    Ok(out)
}

async fn read_bounded_stream_with_budget(
    seg_idx: usize,
    mut stream: Box<dyn ByteStream>,
    budget: &SegmentWindowBudget,
    max_bytes: usize,
    expected_len: Option<u64>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, Vec<OwnedSemaphorePermit>)> {
    let initial_cap = expected_len
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes).min(1024 * 1024));
    let mut out = Vec::with_capacity(initial_cap);
    let mut permits: Vec<OwnedSemaphorePermit> = Vec::new();
    let mut permits_held = 0_usize;

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled stream body read",
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Stream response exceeded {max_bytes}-byte safety cap (TH-27)"),
            ));
        }
        let need = chunk
            .len()
            .min(budget.max_bytes.saturating_sub(permits_held));
        if need > 0 {
            let acquired = budget
                .acquire_chunk_permits(seg_idx, need, cancel, trace_id)
                .await?;
            permits.extend(acquired);
            permits_held = permits_held.saturating_add(need);
        } else if out.len() >= HEAD_STREAMING_THRESHOLD_BYTES
            && budget.head_idx.load(Ordering::Acquire) != seg_idx
        {
            let extra = budget
                .acquire_chunk_permits(seg_idx, chunk.len().min(budget.max_bytes), cancel, trace_id)
                .await?;
            permits.extend(extra);
        }
        out.extend_from_slice(&chunk);
    }

    verify_not_truncated(out.len(), expected_len, trace_id)?;
    Ok((out, permits))
}

fn verify_not_truncated(
    actual_len: usize,
    expected_len: Option<u64>,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(exp) = expected_len
        && u64::try_from(actual_len).unwrap_or(u64::MAX) < exp
    {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("Premature EOF on stream response: read {actual_len}/{exp} bytes"),
        ));
    }
    Ok(())
}

/// Validates post-redirect `final_url` as canonical HTTP(S) and blocks `https -> http` downgrades (`C3-043`).
pub(crate) fn verify_final_url_no_downgrade(
    final_url: &str,
    require_https: bool,
    trace_id: TraceId,
) -> AppResult<CanonicalUrl> {
    let canonical = CanonicalUrl::parse_http(final_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Rejected unsafe post-redirect stream URL `{}`: {err}",
                RedactedUrl::parse(final_url)
            ),
        )
    })?;
    if require_https && canonical.url().scheme() != "https" {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Blocked post-redirect https -> {} stream downgrade `{}` (TH-28)",
                canonical.url().scheme(),
                RedactedUrl::parse(canonical.as_str())
            ),
        ));
    }
    Ok(canonical)
}

/// Constructs an origin-scoped [`ResourceRequest`], stripping `Cookie`, `Authorization`, `Referer`,
/// and custom auth headers on any cross-origin request and blocking `https -> http` downgrades (`C3-043`).
pub(crate) fn build_stream_request(
    raw_url: &str,
    auth: &MediaAuthContext,
    scope: Option<&StreamFetchScope>,
    trace_id: TraceId,
) -> AppResult<ResourceRequest> {
    let canonical = CanonicalUrl::parse_http(raw_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Rejected unsafe stream URL `{}`: {err}",
                RedactedUrl::parse(raw_url)
            ),
        )
    })?;
    if scope.is_some_and(|s| s.manifest_is_https) && canonical.url().scheme() != "https" {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Blocked insecure https -> {} stream request downgrade `{}` (TH-28)",
                canonical.url().scheme(),
                RedactedUrl::parse(canonical.as_str())
            ),
        ));
    }

    let same_origin = scope.is_none_or(|s| canonical.origin_key() == &s.manifest_origin);
    let mut req = ResourceRequest::new(DownloadId::new(), canonical.as_str(), trace_id);
    req.allow_private_redirect = auth.allow_private_redirect;
    req.user_agent.clone_from(&auth.user_agent);

    if same_origin {
        req.referrer.clone_from(&auth.referrer);
        req.top_level_site.clone_from(&auth.top_level_site);
        req.cookies.clone_from(&auth.cookies);
        for (k, v) in &auth.headers {
            if !is_valid_http_header_name(k) {
                continue;
            }
            if k.eq_ignore_ascii_case("authorization") {
                req.authorization = Some(SecretString::from(v.clone()));
            } else if !k.eq_ignore_ascii_case("cookie") {
                req.headers.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(req)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn build_stream_request_strips_cross_origin_creds_and_blocks_downgrade() {
        let trace = TraceId::new();
        let scope = StreamFetchScope::from_url("https://origin-a.test/live.m3u8", trace).unwrap();
        let auth = MediaAuthContext {
            cookies: Some(SecretString::from("sid=secret")),
            referrer: Some("https://origin-a.test/watch".to_owned()),
            ..MediaAuthContext::default()
        };

        let same =
            build_stream_request("https://origin-a.test/seg0.ts", &auth, Some(&scope), trace)
                .unwrap();
        assert!(same.cookies.is_some());
        assert!(same.referrer.is_some());

        let cross =
            build_stream_request("https://origin-b.test/seg0.ts", &auth, Some(&scope), trace)
                .unwrap();
        assert!(cross.cookies.is_none());
        assert!(cross.referrer.is_none());

        let downgrade =
            build_stream_request("http://origin-a.test/seg0.ts", &auth, Some(&scope), trace)
                .unwrap_err();
        assert_eq!(downgrade.code(), ErrorCode::SecPolicyViolation);
    }
}

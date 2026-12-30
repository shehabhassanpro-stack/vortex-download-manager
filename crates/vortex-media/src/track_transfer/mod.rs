//! Parallel `9 MiB`-capped track downloader with `TH-28` cross-origin redirect credential
//! stripping, `https -> http` anti-downgrade, unknown-total `206` streaming, short-probe resume,
//! and dynamic `2x` space growth (`C3-050`, `C3-052`, `C3-054`).

mod ranges;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSink, FileSinkFactory, ProbeOutcome, ResourceInfo,
    ResourceRequest,
};
use vortex_domain::{CanonicalUrl, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{RedactedUrl, SecretString};

use crate::fs_guard::ensure_no_reparse_components;
use crate::media_paths::{append_path_suffix, purge_temp_paths};
use crate::models::{
    MediaAuthContext, YOUTUBE_RANGE_LEASE_CAP_BYTES, contains_ctl_or_crlf,
    dedup_media_request_headers, is_valid_http_header_name,
};
use crate::orchestrator::space::SpaceReservationGuard;
use ranges::{
    run_parallel_known_total_workers, transfer_unknown_total_ranged, write_stream_bounded,
};

/// Constructs a `9 MiB`-capped [`ResourceRequest`] for a validated HTTP(S) media stream URL,
/// promoting `Authorization` into [`SecretString`] and preventing `stream_headers` from
/// overwriting managed security/auth headers (`C3-050`, `C3-039`).
pub(crate) fn build_track_request(
    raw_url: &str,
    stream_headers: &BTreeMap<String, String>,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<ResourceRequest> {
    let canonical = CanonicalUrl::parse_http(raw_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Rejected unsafe media stream URL `{}`: {err}",
                RedactedUrl::parse(raw_url)
            ),
        )
    })?;
    let mut req = ResourceRequest::new(DownloadId::new(), canonical.as_str(), trace_id);
    req.max_chunk_lease_bytes = Some(YOUTUBE_RANGE_LEASE_CAP_BYTES);
    req.allow_private_redirect = auth.allow_private_redirect;
    apply_validated_auth_fields(&mut req, auth, trace_id)?;
    for (k, v) in dedup_media_request_headers(&auth.headers) {
        req.headers.insert(k, v);
    }
    for (k, v) in dedup_media_request_headers(stream_headers) {
        req.headers.entry(k).or_insert(v);
    }
    Ok(req)
}

fn apply_validated_auth_fields(
    req: &mut ResourceRequest,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(ua) = &auth.user_agent {
        if contains_ctl_or_crlf(ua) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected control characters in media track User-Agent",
            ));
        }
        req.user_agent = Some(ua.clone());
    }
    if let Some(ref_url) = &auth.referrer {
        let valid_ref = CanonicalUrl::parse_http(ref_url).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected non-HTTP(S) media track Referer URL",
            )
        })?;
        req.referrer = Some(valid_ref.as_str().to_owned());
    }
    if let Some(top_url) = &auth.top_level_site {
        let valid_top = CanonicalUrl::parse_http(top_url).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected non-HTTP(S) media track top_level_site URL",
            )
        })?;
        req.top_level_site = Some(valid_top.as_str().to_owned());
    }
    req.cookies.clone_from(&auth.cookies);
    for (k, v) in &auth.headers {
        let key = k.trim();
        if is_valid_http_header_name(key) && key.eq_ignore_ascii_case("authorization") {
            req.authorization = Some(SecretString::from(v.trim().to_owned()));
        }
    }
    Ok(())
}

/// Parameters for transferring a single track via [`ByteSource`] and [`FileSinkFactory`].
pub(crate) struct TrackDownloadJob {
    pub(crate) byte_source: Arc<dyn ByteSource>,
    pub(crate) sink_factory: Arc<dyn FileSinkFactory>,
    pub(crate) space_guard: Option<Arc<SpaceReservationGuard>>,
    pub(crate) req: ResourceRequest,
    pub(crate) dest_path: PathBuf,
    pub(crate) max_workers: usize,
    pub(crate) cancel: CancellationToken,
    pub(crate) trace_id: TraceId,
}

/// Downloads a single video, audio, or subtitle track with `<= 9 MiB` bounded ranges (`C3-050`).
pub(crate) async fn download_single_track_capped(mut job: TrackDownloadJob) -> AppResult<u64> {
    let trace_id = job.trace_id;
    let initial_canonical = CanonicalUrl::parse_http(&job.req.url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid initial track URL: {err}"),
        )
    })?;
    verify_dest_path_off_worker(&job.dest_path, trace_id).await?;
    let vortex_path = append_path_suffix(&job.dest_path, ".vortex");
    let meta_path = append_path_suffix(&job.dest_path, ".vortex.meta");

    let (info, initial_stream) =
        probe_track_stream(&job.byte_source, &job.req, &job.cancel, trace_id).await?;
    apply_post_probe_redirect_security(
        &mut job.req,
        &initial_canonical,
        &info.final_url,
        trace_id,
    )?;
    job.req.validators.clone_from(&info.validators);

    if let (Some(total), Some(space)) = (info.total_size, job.space_guard.as_ref()) {
        space
            .ensure_discovered_track_size_async(total, trace_id)
            .await?;
    }

    let sink = job
        .sink_factory
        .open(&vortex_path, &meta_path, trace_id)
        .await?;
    let transfer_res = async {
        sink.prepare(info.total_size, trace_id).await?;
        transfer_with_capped_ranges(
            &job,
            &sink,
            info.total_size,
            info.supports_range,
            initial_stream,
        )
        .await?;
        sink.finalize(&job.dest_path, trace_id).await
    }
    .await;

    if let Err(err) = transfer_res {
        drop(sink);
        purge_temp_paths(&[vortex_path, meta_path, job.dest_path], trace_id).await;
        return Err(err);
    }
    transfer_res
}

async fn probe_track_stream(
    byte_source: &Arc<dyn ByteSource>,
    req: &ResourceRequest,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Box<ResourceInfo>, Box<dyn ByteStream>)> {
    let probe = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled media track download during probe",
            ));
        }
        res = byte_source.probe_and_stream(req) => res?,
    };
    match probe {
        ProbeOutcome::Transferable {
            info,
            initial_stream,
        } => Ok((info, initial_stream)),
        ProbeOutcome::FallbackToBrowser {
            reason,
            status_code,
            detail,
        } => Err(VortexError::coded(
            ErrorCode::ResLinkExpired,
            trace_id,
            format!(
                "Media stream probe fell back to browser ({}, HTTP {status_code}): {detail}",
                reason.as_str()
            ),
        )),
    }
}

/// Enforces `TH-28` post-redirect security on `info.final_url` (`C3-050`).
fn apply_post_probe_redirect_security(
    req: &mut ResourceRequest,
    initial: &CanonicalUrl,
    final_url: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    let final_canonical = CanonicalUrl::parse_http(final_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Rejected unsafe post-redirect track URL `{}`: {err}",
                RedactedUrl::parse(final_url)
            ),
        )
    })?;
    if initial.url().scheme() == "https" && final_canonical.url().scheme() != "https" {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Blocked post-redirect https -> {} track downgrade `{}` (TH-28)",
                final_canonical.url().scheme(),
                RedactedUrl::parse(final_canonical.as_str())
            ),
        ));
    }
    if final_canonical.origin_key() != initial.origin_key() {
        req.cookies = None;
        req.authorization = None;
        req.referrer = None;
        req.top_level_site = None;
        req.headers.clear();
    }
    final_canonical.as_str().clone_into(&mut req.url);
    Ok(())
}

async fn transfer_with_capped_ranges(
    job: &TrackDownloadJob,
    sink: &Arc<dyn FileSink>,
    total_size: Option<u64>,
    supports_range: bool,
    initial_stream: Box<dyn ByteStream>,
) -> AppResult<()> {
    let cap = job
        .req
        .max_chunk_lease_bytes
        .unwrap_or(YOUTUBE_RANGE_LEASE_CAP_BYTES);
    let trace_id = job.trace_id;

    if !supports_range {
        let written = write_stream_bounded(
            initial_stream,
            sink,
            job.space_guard.as_ref(),
            0,
            total_size,
            &job.cancel,
            trace_id,
        )
        .await?;
        return verify_exact_expected(written, total_size, 0, trace_id);
    }

    let Some(total) = total_size else {
        return transfer_unknown_total_ranged(job, sink, cap, initial_stream).await;
    };

    if total == 0 {
        let _ = write_stream_bounded(
            initial_stream,
            sink,
            job.space_guard.as_ref(),
            0,
            Some(0),
            &job.cancel,
            trace_id,
        )
        .await?;
        return Ok(());
    }

    let probe_limit = cap.min(total);
    let probe_written = write_stream_bounded(
        initial_stream,
        sink,
        job.space_guard.as_ref(),
        0,
        Some(probe_limit),
        &job.cancel,
        trace_id,
    )
    .await?;
    if probe_written == 0 {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!("Premature EOF on initial media probe (0/{total} bytes)"),
        ));
    }
    if probe_written >= total {
        return Ok(());
    }

    run_parallel_known_total_workers(job, sink, probe_written, total, cap).await
}

fn verify_exact_expected(
    written: u64,
    expected: Option<u64>,
    start_offset: u64,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(exp) = expected
        && written < exp
    {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!(
                "Premature EOF on media track at offset {start_offset}: wrote {written}/{exp} bytes"
            ),
        ));
    }
    Ok(())
}

async fn verify_dest_path_off_worker(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || ensure_no_reparse_components(&owned, trace_id))
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Track dest path guard panicked: {err}"),
            )
        })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn post_probe_redirect_strips_cross_origin_and_blocks_downgrade() {
        let trace = TraceId::new();
        let initial = CanonicalUrl::parse_http("https://origin-a.test/video.mp4").unwrap();
        let auth = MediaAuthContext {
            cookies: Some(SecretString::from("sid=abc")),
            headers: BTreeMap::from([("Authorization".to_owned(), "Bearer tok".to_owned())]),
            ..MediaAuthContext::default()
        };
        let mut req =
            build_track_request(initial.as_str(), &BTreeMap::new(), &auth, trace).unwrap();
        assert!(req.cookies.is_some());
        assert!(req.authorization.is_some());

        apply_post_probe_redirect_security(&mut req, &initial, "https://cdn-b.test/v.mp4", trace)
            .unwrap();
        assert!(req.cookies.is_none());
        assert!(req.authorization.is_none());

        let err = apply_post_probe_redirect_security(
            &mut req,
            &initial,
            "http://origin-a.test/v.mp4",
            trace,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}

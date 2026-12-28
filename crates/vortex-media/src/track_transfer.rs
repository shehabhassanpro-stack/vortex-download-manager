//! Parallel `9 MiB`-capped track downloader built on Level 2 [`ByteSource`] + [`FileSinkFactory`] (`P2-T08a`).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSink, FileSinkFactory, ProbeOutcome, ResourceRequest,
};
use vortex_domain::{ByteRange, DownloadId, FilenameSanitizer};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{MediaAuthContext, YOUTUBE_RANGE_LEASE_CAP_BYTES};
use crate::toolchain::ensure_no_reparse_components;

/// Constructs a `9 MiB`-capped [`ResourceRequest`] for a single validated media stream URL.
pub(crate) fn build_track_request(
    raw_url: &str,
    stream_headers: &BTreeMap<String, String>,
    auth: &MediaAuthContext,
    trace_id: TraceId,
) -> AppResult<ResourceRequest> {
    let valid_url = FilenameSanitizer::validate_http_url(raw_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Rejected unsafe media stream URL: {err}"),
        )
    })?;
    let mut req = ResourceRequest::new(DownloadId::new(), valid_url.to_string(), trace_id);
    req.max_chunk_lease_bytes = Some(YOUTUBE_RANGE_LEASE_CAP_BYTES);
    req.allow_private_redirect = auth.allow_private_redirect;
    req.user_agent.clone_from(&auth.user_agent);
    req.referrer.clone_from(&auth.referrer);
    req.top_level_site.clone_from(&auth.top_level_site);
    req.cookies.clone_from(&auth.cookies);

    for (k, v) in crate::models::dedup_media_request_headers(&auth.headers) {
        req.headers.insert(k, v);
    }
    for (k, v) in crate::models::dedup_media_request_headers(stream_headers) {
        req.headers.insert(k, v);
    }
    Ok(req)
}

/// Parameters for transferring a single track via [`ByteSource`] and [`FileSinkFactory`].
pub(crate) struct TrackDownloadJob {
    pub(crate) byte_source: Arc<dyn ByteSource>,
    pub(crate) sink_factory: Arc<dyn FileSinkFactory>,
    pub(crate) req: ResourceRequest,
    pub(crate) dest_path: PathBuf,
    pub(crate) max_workers: usize,
    pub(crate) cancel: CancellationToken,
    pub(crate) trace_id: TraceId,
}

/// Downloads a single video, audio, or subtitle track with strict `<= 9 MiB` bounded ranges.
pub(crate) async fn download_single_track_capped(mut job: TrackDownloadJob) -> AppResult<u64> {
    let trace_id = job.trace_id;
    ensure_no_reparse_components(&job.dest_path, trace_id)?;
    let vortex_path = append_ext(&job.dest_path, ".vortex");
    let meta_path = append_ext(&job.dest_path, ".vortex.meta");

    let probe = tokio::select! {
        biased;
        () = job.cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled media track download during probe",
            ));
        }
        res = job.byte_source.probe_and_stream(&job.req) => res?,
    };

    let (info, initial_stream) = match probe {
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
                    "Media stream probe fell back to browser ({}, HTTP {status_code}): {detail}",
                    reason.as_str()
                ),
            ));
        }
    };

    job.req.url.clone_from(&info.final_url);
    job.req.validators.clone_from(&info.validators);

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
        purge_paths(&[vortex_path, meta_path, job.dest_path], trace_id).await;
        return Err(err);
    }
    transfer_res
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

    let Some(total) = total_size.filter(|&sz| supports_range && sz > cap) else {
        return write_stream_range(initial_stream, sink, 0, total_size, &job.cancel, trace_id)
            .await;
    };

    let next_offset = Arc::new(AtomicU64::new(cap));
    let mut set: JoinSet<AppResult<()>> = JoinSet::new();

    let s0 = Arc::clone(sink);
    let c0 = job.cancel.clone();
    set.spawn(
        async move { write_stream_range(initial_stream, &s0, 0, Some(cap), &c0, trace_id).await },
    );

    let extra_workers = job.max_workers.saturating_sub(1).max(1);
    for _ in 0..extra_workers {
        let ctx = RangeWorkerCtx {
            byte_source: Arc::clone(&job.byte_source),
            sink: Arc::clone(sink),
            req: job.req.clone(),
            cursor: Arc::clone(&next_offset),
            cap,
            total,
            cancel: job.cancel.clone(),
            trace_id,
        };
        set.spawn(run_range_worker(ctx));
    }

    let mut first_err: Option<VortexError> = None;
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                    job.cancel.cancel();
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Media range worker panicked: {join_err}"),
                    ));
                    job.cancel.cancel();
                }
            }
        }
    }

    first_err.map_or(Ok(()), Err)
}

struct RangeWorkerCtx {
    byte_source: Arc<dyn ByteSource>,
    sink: Arc<dyn FileSink>,
    req: ResourceRequest,
    cursor: Arc<AtomicU64>,
    cap: u64,
    total: u64,
    cancel: CancellationToken,
    trace_id: TraceId,
}

async fn run_range_worker(ctx: RangeWorkerCtx) -> AppResult<()> {
    let trace_id = ctx.trace_id;
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled range worker",
            ));
        }
        let start = ctx.cursor.fetch_add(ctx.cap, Ordering::AcqRel);
        if start >= ctx.total {
            return Ok(());
        }
        let end = start.saturating_add(ctx.cap).min(ctx.total);
        let range = ByteRange::new(start, end, trace_id)?;
        let (stream, _metrics) = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled range open",
                ));
            }
            r = ctx.byte_source.open_range(&ctx.req, range) => r?,
        };
        write_stream_range(
            stream,
            &ctx.sink,
            start,
            Some(range.len()),
            &ctx.cancel,
            trace_id,
        )
        .await?;
    }
}

async fn write_stream_range(
    mut stream: Box<dyn ByteStream>,
    sink: &Arc<dyn FileSink>,
    start_offset: u64,
    expected_len: Option<u64>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<()> {
    let mut offset = start_offset;
    let mut written: u64 = 0;

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled media track stream",
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(mut chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if let Some(exp) = expected_len {
            let rem = exp.saturating_sub(written);
            if rem == 0 {
                break;
            }
            let max_take = usize::try_from(rem).unwrap_or(usize::MAX);
            if chunk.len() > max_take {
                chunk = chunk.slice(..max_take);
            }
        }
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        sink.write_at(offset, chunk, trace_id).await?;
        offset = offset.saturating_add(chunk_len);
        written = written.saturating_add(chunk_len);
        if expected_len.is_some_and(|exp| written >= exp) {
            break;
        }
    }

    if let Some(exp) = expected_len
        && written < exp
    {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!(
                "Premature EOF on media track range at offset {start_offset}: wrote {written}/{exp} bytes"
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn purge_paths(paths: &[PathBuf], trace_id: TraceId) {
    for path in paths {
        if let Err(err) = tokio::fs::remove_file(path).await
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(
                trace_id = %trace_id,
                path = %path.display(),
                error = %err,
                "Failed to clean temporary media track artifact"
            );
        }
    }
}

fn append_ext(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

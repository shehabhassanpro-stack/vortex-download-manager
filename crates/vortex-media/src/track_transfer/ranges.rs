//! Bounded range workers, unknown-total `206` streaming, per-range retry, and strict over-delivery
//! verification for [`crate::track_transfer`] (`C3-050`, `C3-052`, `C3-054`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteSource, ByteStream, FileSink, ResourceRequest};
use vortex_domain::ByteRange;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::orchestrator::space::SpaceReservationGuard;
use crate::track_transfer::TrackDownloadJob;

const MAX_RANGE_FETCH_ATTEMPTS: usize = 3;

struct StreamWriteTarget<'a> {
    sink: &'a Arc<dyn FileSink>,
    space_guard: Option<&'a Arc<SpaceReservationGuard>>,
    start_offset: u64,
    max_allowed: Option<u64>,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
}

pub(crate) async fn transfer_unknown_total_ranged(
    job: &TrackDownloadJob,
    sink: &Arc<dyn FileSink>,
    cap: u64,
    initial_stream: Box<dyn ByteStream>,
) -> AppResult<()> {
    let trace_id = job.trace_id;
    let probe_written = write_stream_bounded(
        initial_stream,
        sink,
        job.space_guard.as_ref(),
        0,
        Some(cap),
        &job.cancel,
        trace_id,
    )
    .await?;
    if probe_written == 0 {
        return Ok(());
    }

    let mut offset = probe_written;
    loop {
        if job.cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled unknown-total ranged media download",
            ));
        }
        let end = offset.checked_add(cap).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Unknown-total media track offset overflow",
            )
        })?;
        let range = ByteRange::new(offset, end, trace_id)?;
        let stream =
            match open_range_with_retry(&job.byte_source, &job.req, range, &job.cancel, trace_id)
                .await
            {
                Ok(s) => s,
                Err(err) if err.code() == ErrorCode::ResRangeUnsupported => return Ok(()),
                Err(err) => return Err(err),
            };
        let chunk_written = write_stream_bounded(
            stream,
            sink,
            job.space_guard.as_ref(),
            offset,
            Some(cap),
            &job.cancel,
            trace_id,
        )
        .await?;
        if chunk_written == 0 {
            return Ok(());
        }
        offset = offset.checked_add(chunk_written).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Unknown-total media track byte length overflow",
            )
        })?;
    }
}

pub(crate) async fn run_parallel_known_total_workers(
    job: &TrackDownloadJob,
    sink: &Arc<dyn FileSink>,
    start_offset: u64,
    total: u64,
    cap: u64,
) -> AppResult<()> {
    let trace_id = job.trace_id;
    let next_offset = Arc::new(AtomicU64::new(start_offset));
    let range_cancel = job.cancel.child_token();
    let worker_count = job.max_workers.max(1);
    let mut set: JoinSet<AppResult<()>> = JoinSet::new();

    for _ in 0..worker_count {
        let ctx = RangeWorkerCtx {
            byte_source: Arc::clone(&job.byte_source),
            sink: Arc::clone(sink),
            space_guard: job.space_guard.clone(),
            req: job.req.clone(),
            cursor: Arc::clone(&next_offset),
            cap,
            total,
            cancel: range_cancel.clone(),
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
                    range_cancel.cancel();
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Media range worker panicked: {join_err}"),
                    ));
                    range_cancel.cancel();
                }
            }
        }
    }

    first_err.map_or(Ok(()), Err)
}

struct RangeWorkerCtx {
    byte_source: Arc<dyn ByteSource>,
    sink: Arc<dyn FileSink>,
    space_guard: Option<Arc<SpaceReservationGuard>>,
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
        fill_range_slice(&ctx, start, end).await?;
    }
}

async fn fill_range_slice(ctx: &RangeWorkerCtx, start: u64, end: u64) -> AppResult<()> {
    let mut cur = start;
    let mut attempts = 0_usize;
    while cur < end {
        let range = ByteRange::new(cur, end, ctx.trace_id)?;
        let stream =
            open_range_with_retry(&ctx.byte_source, &ctx.req, range, &ctx.cancel, ctx.trace_id)
                .await?;
        let mut partial_written = 0_u64;
        let target = StreamWriteTarget {
            sink: &ctx.sink,
            space_guard: ctx.space_guard.as_ref(),
            start_offset: cur,
            max_allowed: Some(range.len()),
            cancel: &ctx.cancel,
            trace_id: ctx.trace_id,
        };
        match write_stream_bounded_tracking(stream, &target, &mut partial_written).await {
            Ok(()) if partial_written == 0 => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    ctx.trace_id,
                    format!(
                        "Premature EOF on media track range at offset {cur} (0 bytes returned)"
                    ),
                ));
            }
            Ok(()) => {
                cur = cur.saturating_add(partial_written);
                attempts = 0;
            }
            Err(err)
                if err.as_api_error().recoverability().is_retryable()
                    && attempts + 1 < MAX_RANGE_FETCH_ATTEMPTS
                    && !ctx.cancel.is_cancelled() =>
            {
                cur = cur.saturating_add(partial_written);
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(
                    20_u64.saturating_mul(attempts as u64),
                ))
                .await;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn open_range_with_retry(
    byte_source: &Arc<dyn ByteSource>,
    req: &ResourceRequest,
    range: ByteRange,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Box<dyn ByteStream>> {
    let mut attempt = 0_usize;
    loop {
        attempt += 1;
        let res = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "Cancelled range open",
                ));
            }
            r = byte_source.open_range(req, range) => r,
        };
        match res {
            Ok((stream, _)) => return Ok(stream),
            Err(err) => {
                let retryable = err.as_api_error().recoverability().is_retryable();
                if !retryable || attempt >= MAX_RANGE_FETCH_ATTEMPTS || cancel.is_cancelled() {
                    return Err(err);
                }
                let backoff = Duration::from_millis(20_u64.saturating_mul(attempt as u64));
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(VortexError::coded(
                            ErrorCode::NetConnectionLost,
                            trace_id,
                            "Cancelled during range retry backoff",
                        ));
                    }
                    () = tokio::time::sleep(backoff) => {}
                }
            }
        }
    }
}

pub(crate) async fn write_stream_bounded(
    stream: Box<dyn ByteStream>,
    sink: &Arc<dyn FileSink>,
    space_guard: Option<&Arc<SpaceReservationGuard>>,
    start_offset: u64,
    max_allowed: Option<u64>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<u64> {
    let mut written = 0_u64;
    let target = StreamWriteTarget {
        sink,
        space_guard,
        start_offset,
        max_allowed,
        cancel,
        trace_id,
    };
    write_stream_bounded_tracking(stream, &target, &mut written).await?;
    Ok(written)
}

async fn write_stream_bounded_tracking(
    mut stream: Box<dyn ByteStream>,
    target: &StreamWriteTarget<'_>,
    written: &mut u64,
) -> AppResult<()> {
    let mut offset = target.start_offset;
    loop {
        let next = tokio::select! {
            biased;
            () = target.cancel.cancelled() => {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    target.trace_id,
                    "Cancelled media track stream",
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
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let next_written = written.checked_add(chunk_len).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::NetMalformedResponse,
                target.trace_id,
                "Media track byte count overflow",
            )
        })?;
        if let Some(limit) = target.max_allowed
            && next_written > limit
        {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                target.trace_id,
                format!(
                    "Media track server over-delivered bytes at offset {}: {next_written} > {limit}",
                    target.start_offset
                ),
            ));
        }
        if let Some(space) = target.space_guard {
            space
                .record_written_and_grow_async(chunk_len, target.trace_id)
                .await?;
        }
        target.sink.write_at(offset, chunk, target.trace_id).await?;
        offset = offset.saturating_add(chunk_len);
        *written = next_written;
    }

    Ok(())
}

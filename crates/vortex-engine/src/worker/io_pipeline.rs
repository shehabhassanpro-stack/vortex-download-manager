//! Double-buffered async `2 MiB` write coalescing pipeline under a global `32 MiB` byte-weighted
//! semaphore (`P1.7-T08`, `P1.8-T07` / `ADR-022`), unbounded non-range stream worker, and
//! [`SinglePrefixStream`] zero-copy prefix wrapper.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::{ByteRange, WorkerId};
use vortex_error::{ErrorCode, VortexError};

use super::env::{SharedWorkerEnv, WorkerReport};
use super::tracker::WorkerLiveTracker;
use super::{
    LIVE_RTT_POLL_INTERVAL_MS, MAX_INFLIGHT_WRITES_PER_WORKER, PERMIT_QUANTUM_BYTES,
    SLOW_LINK_FLUSH_MAX_MS, SLOW_LINK_FLUSH_MIN_BYTES, TOTAL_WRITE_PERMITS, WORKER_COALESCE_BYTES,
};

/// Result returned by an in-flight double-buffered async `write_at` task so the owning worker
/// commits `SegmentMap::record_written` and `WorkerReport::ChunkWritten` in strict FIFO byte order!
pub(super) struct PendingDiskWrite {
    pub(super) handle: tokio::task::JoinHandle<AppResult<()>>,
    range: ByteRange,
    speed_bps: f64,
    update_shared_map: bool,
}

/// Per-worker coalescing slab + FIFO double-buffered async write queue (`depth = 2`).
pub(super) struct WorkerWriteQueue {
    pub(super) coalesced: BytesMut,
    pub(super) inflight: VecDeque<PendingDiskWrite>,
}

impl WorkerWriteQueue {
    pub(super) fn new() -> Self {
        Self {
            coalesced: BytesMut::with_capacity(WORKER_COALESCE_BYTES),
            inflight: VecDeque::with_capacity(MAX_INFLIGHT_WRITES_PER_WORKER),
        }
    }

    pub(super) fn should_flush(&self, force: bool, last_flush: Instant) -> bool {
        force
            || self.coalesced.len() >= WORKER_COALESCE_BYTES
            || (self.coalesced.len() >= SLOW_LINK_FLUSH_MIN_BYTES
                && last_flush.elapsed() >= Duration::from_millis(SLOW_LINK_FLUSH_MAX_MS))
    }

    pub(super) async fn enqueue(
        &mut self,
        worker_id: WorkerId,
        slab_offset: u64,
        speed_bps: f64,
        update_shared_map: bool,
        env: &SharedWorkerEnv,
    ) -> AppResult<()> {
        enqueue_coalesced_slab(
            worker_id,
            slab_offset,
            &mut self.coalesced,
            speed_bps,
            update_shared_map,
            &mut self.inflight,
            env,
        )
        .await
    }

    pub(super) async fn drain(
        &mut self,
        worker_id: WorkerId,
        env: &SharedWorkerEnv,
    ) -> AppResult<()> {
        drain_inflight_writes(worker_id, &mut self.inflight, env).await
    }
}

pub(super) async fn commit_resolved_write(
    worker_id: WorkerId,
    pending: PendingDiskWrite,
    join_res: Result<AppResult<()>, tokio::task::JoinError>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    join_res.map_err(|e| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            env.trace_id,
            format!("Async disk write task panicked: {e}"),
        )
    })??;

    if pending.update_shared_map {
        let mut map = env.shared_map.lock().await;
        let _ = map.record_written(worker_id, pending.range);
        if pending.speed_bps.is_finite() && pending.speed_bps > 0.0 {
            map.update_worker_speed(worker_id, pending.speed_bps);
        }
    }
    env.send_chunk_written(WorkerReport::ChunkWritten {
        worker_id,
        range: pending.range,
        speed_bps: pending.speed_bps,
    })
    .await;
    Ok(())
}

pub(super) async fn commit_completed_write(
    worker_id: WorkerId,
    mut pending: PendingDiskWrite,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    let join_res = (&mut pending.handle).await;
    commit_resolved_write(worker_id, pending, join_res, env).await
}

/// Opportunistically commits any already-finished front disk writes in strict FIFO order without waiting.
pub(super) async fn collect_finished_writes(
    worker_id: WorkerId,
    inflight: &mut VecDeque<PendingDiskWrite>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    while inflight.front().is_some_and(|w| w.handle.is_finished()) {
        if let Some(front) = inflight.pop_front() {
            commit_completed_write(worker_id, front, env).await?;
        }
    }
    Ok(())
}

/// Drains ALL in-flight async writes for `worker_id` in strict FIFO order (`Pause` / exit / gap switch).
pub(super) async fn drain_inflight_writes(
    worker_id: WorkerId,
    inflight: &mut VecDeque<PendingDiskWrite>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    let mut first_err: Option<VortexError> = None;
    while let Some(front) = inflight.pop_front() {
        if let Err(err) = commit_completed_write(worker_id, front, env).await
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    if let Some(err) = first_err {
        Err(err)
    } else {
        Ok(())
    }
}

/// Enqueues a coalesced slab (`<= 2 MiB`) into the worker's double-buffered async write pipeline
/// (`MAX_INFLIGHT_WRITES_PER_WORKER = 2`, bounded globally by the `32 MiB` byte-weighted `Semaphore`),
/// returning immediately so the worker resumes `stream.next_chunk()` with `0 ms` disk wait (`P1.8-T07`)!
pub(super) async fn enqueue_coalesced_slab(
    worker_id: WorkerId,
    slab_offset: u64,
    buf: &mut BytesMut,
    speed_bps: f64,
    update_shared_map: bool,
    inflight: &mut VecDeque<PendingDiskWrite>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    collect_finished_writes(worker_id, inflight, env).await?;
    if buf.is_empty() {
        return Ok(());
    }
    while inflight.len() >= MAX_INFLIGHT_WRITES_PER_WORKER {
        if let Some(oldest) = inflight.pop_front() {
            commit_completed_write(worker_id, oldest, env).await?;
        }
    }

    let len = buf.len();
    let end = slab_offset.saturating_add(len as u64);
    let Some(range) = ByteRange::try_new(slab_offset, end) else {
        buf.clear();
        return Ok(());
    };
    let frozen = buf.split().freeze();
    let needed_permits = u32::try_from(len.div_ceil(PERMIT_QUANTUM_BYTES).max(1))
        .unwrap_or(1)
        .min(u32::try_from(TOTAL_WRITE_PERMITS).unwrap_or(512));

    let permit = Arc::clone(&env.write_permits)
        .acquire_many_owned(needed_permits)
        .await
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                env.trace_id,
                "Write backpressure semaphore closed",
            )
        })?;

    let sink = Arc::clone(&env.sink);
    let trace_id = env.trace_id;
    let handle = tokio::spawn(async move {
        let _permit = permit;
        sink.write_at(slab_offset, frozen, trace_id).await
    });

    inflight.push_back(PendingDiskWrite {
        handle,
        range,
        speed_bps,
        update_shared_map,
    });
    Ok(())
}

/// Flushes a contiguous coalesced slab (`<= 2 MiB`) synchronously (used by `End-Game` hedged races).
pub(super) async fn flush_coalesced_slab(
    worker_id: WorkerId,
    slab_offset: u64,
    buf: &mut BytesMut,
    speed_bps: f64,
    update_shared_map: bool,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    let mut one = VecDeque::with_capacity(1);
    enqueue_coalesced_slab(
        worker_id,
        slab_offset,
        buf,
        speed_bps,
        update_shared_map,
        &mut one,
        env,
    )
    .await?;
    drain_inflight_writes(worker_id, &mut one, env).await
}

const MIN_READ_PERMIT_BYTES: u64 = 16_384;
const MAX_READ_PERMIT_BYTES: u64 = 65_536;

/// Acquires a hierarchical bandwidth permit strictly BEFORE `stream.next_chunk()`, concurrently
/// committing any finishing `WorkerWriteQueue` slabs while waiting on the socket so `SegmentMap`
/// and `End-Game` tail detection never lag behind completed disk writes (`C2-016`, `P2-T03`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn read_chunk_paced_draining_writes(
    worker_id: WorkerId,
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    writes: &mut WorkerWriteQueue,
    env: &SharedWorkerEnv,
    cancel: &CancellationToken,
) -> Option<AppResult<Option<Bytes>>> {
    let base = (*last_chunk_len).clamp(MIN_READ_PERMIT_BYTES, MAX_READ_PERMIT_BYTES);
    let permit_bytes = remaining.map_or(base, |rem| base.min(rem).max(1));
    let qid = env.current_queue_id();
    if !env
        .rate_limiter
        .acquire(&qid, env.download_id, permit_bytes, cancel)
        .await
    {
        return None;
    }

    let next_res = loop {
        let has_inflight = !writes.inflight.is_empty();
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                env.rate_limiter.refund(&qid, env.download_id, permit_bytes);
                return None;
            }
            join_res = async {
                match writes.inflight.front_mut() {
                    Some(front) => (&mut front.handle).await,
                    None => std::future::pending().await,
                }
            }, if has_inflight => {
                if let Some(front) = writes.inflight.pop_front()
                    && let Err(disk_err) = commit_resolved_write(worker_id, front, join_res, env).await
                {
                    env.rate_limiter.refund(&qid, env.download_id, permit_bytes);
                    return Some(Err(disk_err));
                }
            }
            r = stream.next_chunk() => break r,
        }
    };

    match &next_res {
        Ok(Some(chunk)) => {
            let actual = chunk.len() as u64;
            if actual > 0 {
                *last_chunk_len = actual;
            }
            env.rate_limiter
                .reconcile(&qid, env.download_id, permit_bytes, actual);
        }
        Ok(None) | Err(_) => {
            env.rate_limiter.refund(&qid, env.download_id, permit_bytes);
        }
    }
    Some(next_res)
}

/// Acquires a hierarchical bandwidth permit strictly BEFORE `stream.next_chunk()`, returning `None`
/// if `cancel` fires, and reconciles/refunds unused bytes immediately after reading (`P2-T03`, `C2-016`).
pub(super) async fn read_chunk_paced_with_cancel(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
    cancel: &CancellationToken,
) -> Option<AppResult<Option<Bytes>>> {
    let base = (*last_chunk_len).clamp(MIN_READ_PERMIT_BYTES, MAX_READ_PERMIT_BYTES);
    let permit_bytes = remaining.map_or(base, |rem| base.min(rem).max(1));
    // Snapshot live queue ID once per chunk so acquire + reconcile/refund hit the exact same bucket (`C2-019`).
    let qid = env.current_queue_id();
    if !env
        .rate_limiter
        .acquire(&qid, env.download_id, permit_bytes, cancel)
        .await
    {
        return None;
    }
    let next_res = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            env.rate_limiter.refund(&qid, env.download_id, permit_bytes);
            return None;
        }
        r = stream.next_chunk() => r,
    };
    match &next_res {
        Ok(Some(chunk)) => {
            let actual = chunk.len() as u64;
            if actual > 0 {
                *last_chunk_len = actual;
            }
            env.rate_limiter
                .reconcile(&qid, env.download_id, permit_bytes, actual);
        }
        Ok(None) | Err(_) => {
            env.rate_limiter.refund(&qid, env.download_id, permit_bytes);
        }
    }
    Some(next_res)
}

/// Acquires a hierarchical bandwidth permit using the session-wide cancel token.
pub(super) async fn read_chunk_paced(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
) -> Option<AppResult<Option<Bytes>>> {
    read_chunk_paced_with_cancel(stream, last_chunk_len, remaining, env, &env.cancel).await
}

/// Drains a non-range or unknown-size `initial_stream` sequentially from byte `0` to EOF on Worker #1.
pub(super) async fn run_unbounded_worker(
    worker_id: WorkerId,
    tracker: Arc<WorkerLiveTracker>,
    env: SharedWorkerEnv,
) {
    let Some(mut stream) = take_unbounded_stream(worker_id, &env).await else {
        return;
    };
    let mut writes = WorkerWriteQueue::new();
    let mut slab_start = 0_u64;
    let mut last_flush = Instant::now();
    let mut last_rtt_poll = Instant::now();
    let mut announced_open = false;
    let mut last_chunk_len = MIN_READ_PERMIT_BYTES;

    loop {
        let Some(chunk_res) =
            read_chunk_paced(stream.as_mut(), &mut last_chunk_len, None, &env).await
        else {
            finish_unbounded_exit(worker_id, slab_start, &mut writes, None, &env).await;
            return;
        };
        match chunk_res {
            Ok(Some(bytes)) => {
                if bytes.is_empty() {
                    continue;
                }
                poll_unbounded_metrics(
                    worker_id,
                    stream.as_ref(),
                    &tracker,
                    &env,
                    &mut announced_open,
                    &mut last_rtt_poll,
                );
                if !append_unbounded_bytes(
                    worker_id,
                    &bytes,
                    &mut writes,
                    &mut slab_start,
                    &mut last_flush,
                    &env,
                )
                .await
                {
                    return;
                }
            }
            Ok(None) => {
                finish_unbounded_eof(worker_id, slab_start, &mut writes, &env).await;
                return;
            }
            Err(err) => {
                finish_unbounded_exit(worker_id, slab_start, &mut writes, Some(err), &env).await;
                return;
            }
        }
    }
}

async fn take_unbounded_stream(
    worker_id: WorkerId,
    env: &SharedWorkerEnv,
) -> Option<Box<dyn ByteStream>> {
    if worker_id.get() == 1
        && let Some(stream) = env.preopened_holder.lock().await.take()
    {
        return Some(stream);
    }
    env.send_report(WorkerReport::WorkerExited {
        worker_id,
        retired_via_cas: false,
    })
    .await;
    None
}

async fn finish_unbounded_eof(
    worker_id: WorkerId,
    slab_start: u64,
    writes: &mut WorkerWriteQueue,
    env: &SharedWorkerEnv,
) {
    let res = writes
        .enqueue(worker_id, slab_start, 0.0, false, env)
        .await
        .and(writes.drain(worker_id, env).await);
    let report = match res {
        Ok(()) => WorkerReport::WorkerExited {
            worker_id,
            retired_via_cas: false,
        },
        Err(error) => WorkerReport::WorkerError { worker_id, error },
    };
    env.send_report(report).await;
}

async fn append_unbounded_bytes(
    worker_id: WorkerId,
    bytes: &Bytes,
    writes: &mut WorkerWriteQueue,
    slab_start: &mut u64,
    last_flush: &mut Instant,
    env: &SharedWorkerEnv,
) -> bool {
    let len = bytes.len() as u64;
    env.session_live_bytes.fetch_add(len, Ordering::Relaxed);
    env.worker_one_live_bytes.fetch_add(len, Ordering::Relaxed);
    if writes.coalesced.is_empty() {
        *last_flush = Instant::now();
    }
    writes.coalesced.extend_from_slice(bytes);
    if writes.should_flush(false, *last_flush) {
        let written_len = writes.coalesced.len() as u64;
        if let Err(err) = writes
            .enqueue(worker_id, *slab_start, 0.0, false, env)
            .await
        {
            let _ = writes.drain(worker_id, env).await;
            env.send_report(WorkerReport::WorkerError {
                worker_id,
                error: err,
            })
            .await;
            return false;
        }
        *slab_start = slab_start.saturating_add(written_len);
        *last_flush = Instant::now();
    }
    true
}

fn poll_unbounded_metrics(
    worker_id: WorkerId,
    stream: &dyn ByteStream,
    tracker: &WorkerLiveTracker,
    env: &SharedWorkerEnv,
    announced_open: &mut bool,
    last_rtt_poll: &mut Instant,
) {
    if !*announced_open {
        *announced_open = true;
        let m = stream.transport_metrics();
        tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        let _ = env.report_tx.try_send(WorkerReport::StreamOpened {
            worker_id,
            is_http2: m.is_http2,
            rtt_us: m.rtt_us,
            min_rtt_us: m.min_rtt_us,
            remote_ip: m.remote_ip,
        });
    } else if last_rtt_poll.elapsed() >= Duration::from_millis(LIVE_RTT_POLL_INTERVAL_MS) {
        let m = stream.transport_metrics();
        tracker.record_rtt(m.rtt_us, m.min_rtt_us);
        *last_rtt_poll = Instant::now();
    }
}

async fn finish_unbounded_exit(
    worker_id: WorkerId,
    slab_start: u64,
    writes: &mut WorkerWriteQueue,
    err_opt: Option<VortexError>,
    env: &SharedWorkerEnv,
) {
    let _ = writes.enqueue(worker_id, slab_start, 0.0, false, env).await;
    let _ = writes.drain(worker_id, env).await;
    let report = match err_opt {
        Some(error) => WorkerReport::WorkerError { worker_id, error },
        None => WorkerReport::WorkerExited {
            worker_id,
            retired_via_cas: false,
        },
    };
    env.send_report(report).await;
}

/// Prepends one leftover `Bytes` prefix slice ahead of an existing [`ByteStream`] with zero copies.
pub(super) struct SinglePrefixStream {
    pub(super) prefix: Option<Bytes>,
    pub(super) inner: Box<dyn ByteStream>,
}

impl ByteStream for SinglePrefixStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if let Some(chunk) = self.prefix.take() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        Pin::new(&mut *self.inner).poll_next_chunk(cx)
    }

    fn transport_metrics(&self) -> TransportMetrics {
        self.inner.transport_metrics()
    }

    fn set_stop_offset(&self, stop_offset: u64) {
        self.inner.set_stop_offset(stop_offset);
    }
}

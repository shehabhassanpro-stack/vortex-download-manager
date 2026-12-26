//! Ordered zero-hole double-buffered async `2 MiB` write coalescing pipeline (`C2-032`),
//! process-global `32–64 MiB` `WriteSlabPort` / `EngineWriteBudget` (`C2-038`), RAII
//! `RatePermitGuard` paced chunk reads (`C2-037`), and monotonic `Clock` flush pacing (`C2-038`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream, WriteSlabMut};
use vortex_domain::{ByteRange, WorkerId};
use vortex_error::{ErrorCode, VortexError};

use super::env::{SharedWorkerEnv, WorkerReport};
use super::{
    MAX_INFLIGHT_WRITES_PER_WORKER, PERMIT_QUANTUM_BYTES, SLOW_LINK_FLUSH_MAX_NS,
    SLOW_LINK_FLUSH_MIN_BYTES, TOTAL_WRITE_PERMITS, WORKER_COALESCE_BYTES,
};

const MIN_READ_PERMIT_BYTES: u64 = 16_384;
const MAX_READ_PERMIT_BYTES: u64 = 65_536;

/// Result returned by an in-flight double-buffered async `write_at` task so the owning worker
/// commits `SegmentMap::record_written` and `WorkerReport::ChunkWritten` in strict FIFO byte order.
///
/// Implements [`Drop`] (`AbortOnDrop`) so cancelling a worker or aborting `inflight[1]` on
/// `inflight[0]` failure cancels the underlying write task cleanly (`C2-032`).
pub(super) struct PendingDiskWrite {
    pub(super) handle: tokio::task::JoinHandle<AppResult<()>>,
    range: ByteRange,
    speed_bps: f64,
    update_shared_map: bool,
}

impl Drop for PendingDiskWrite {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

enum StagingBuffer {
    Empty,
    Pooled(Box<dyn WriteSlabMut>),
    Fallback(BytesMut),
}

impl StagingBuffer {
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Pooled(slab) => slab.len(),
            Self::Fallback(buf) => buf.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn capacity(&self) -> usize {
        match self {
            Self::Pooled(slab) => slab.capacity(),
            Self::Empty | Self::Fallback(_) => WORKER_COALESCE_BYTES,
        }
    }

    fn remaining_capacity(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    fn truncate(&mut self, new_len: usize) {
        match self {
            Self::Empty => {}
            Self::Pooled(slab) => slab.truncate(new_len),
            Self::Fallback(buf) => buf.truncate(new_len),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Empty => {}
            Self::Pooled(slab) => slab.clear(),
            Self::Fallback(buf) => buf.clear(),
        }
    }
}

/// Per-worker coalescing staging slab + strict FIFO zero-hole async write queue (`depth = 2`).
pub(super) struct WorkerWriteQueue {
    staging: StagingBuffer,
    pub(super) inflight: VecDeque<PendingDiskWrite>,
    poisoned: bool,
}

impl WorkerWriteQueue {
    pub(super) fn new() -> Self {
        Self {
            staging: StagingBuffer::Empty,
            inflight: VecDeque::with_capacity(MAX_INFLIGHT_WRITES_PER_WORKER),
            poisoned: false,
        }
    }

    pub(super) fn staged_len(&self) -> usize {
        self.staging.len()
    }

    pub(super) fn is_staged_empty(&self) -> bool {
        self.staging.is_empty()
    }

    pub(super) fn remaining_slab_capacity(&self) -> usize {
        self.staging.remaining_capacity()
    }

    pub(super) fn truncate_staged(&mut self, new_len: usize) {
        self.staging.truncate(new_len);
    }

    pub(super) fn clear_staged(&mut self) {
        self.staging.clear();
    }

    /// Appends `bytes` into the active `4 KiB`-aligned pooled slab (or global-budget fallback),
    /// lazily leasing a slab from `env.slab_port` on the first byte written (`C2-038`).
    pub(super) async fn append_staged(
        &mut self,
        bytes: &[u8],
        cancel: &CancellationToken,
        env: &SharedWorkerEnv,
    ) -> AppResult<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if matches!(self.staging, StagingBuffer::Empty) {
            self.staging = if let Some(port) = &env.slab_port {
                StagingBuffer::Pooled(port.acquire_slab(cancel, env.trace_id).await?)
            } else {
                StagingBuffer::Fallback(BytesMut::with_capacity(
                    WORKER_COALESCE_BYTES.min(bytes.len().max(65_536)),
                ))
            };
        }
        match &mut self.staging {
            StagingBuffer::Pooled(slab) => {
                if !slab.try_append(bytes) {
                    return Err(VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        env.trace_id,
                        "Staged chunk exceeded 4 KiB-aligned slab capacity",
                    ));
                }
            }
            StagingBuffer::Fallback(buf) => buf.extend_from_slice(bytes),
            StagingBuffer::Empty => {}
        }
        Ok(())
    }

    pub(super) fn should_flush(&self, force: bool, last_flush_ns: u64, now_ns: u64) -> bool {
        let len = self.staging.len();
        let cap = self.staging.capacity().min(WORKER_COALESCE_BYTES);
        force
            || len >= cap
            || (len >= SLOW_LINK_FLUSH_MIN_BYTES
                && now_ns.saturating_sub(last_flush_ns) >= SLOW_LINK_FLUSH_MAX_NS)
    }

    /// Enqueues the currently staged slab into the double-buffered async write pipeline.
    ///
    /// On any front write error, immediately aborts all subsequent `inflight` tasks so zero
    /// out-of-order byte holes can enter `SegmentMap` (`C2-032` / `W2-T14`).
    pub(super) async fn enqueue(
        &mut self,
        worker_id: WorkerId,
        slab_offset: u64,
        speed_bps: f64,
        update_shared_map: bool,
        env: &SharedWorkerEnv,
    ) -> AppResult<()> {
        if self.poisoned {
            self.staging = StagingBuffer::Empty;
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                env.trace_id,
                "WorkerWriteQueue poisoned by earlier contiguous slab write failure",
            ));
        }
        if let Err(err) = collect_finished_writes(worker_id, &mut self.inflight, env).await {
            self.poison_and_abort().await;
            return Err(err);
        }
        if self.staging.is_empty() {
            return Ok(());
        }
        while self.inflight.len() >= MAX_INFLIGHT_WRITES_PER_WORKER {
            if let Some(oldest) = self.inflight.pop_front()
                && let Err(err) = commit_completed_write(worker_id, oldest, env).await
            {
                self.poison_and_abort().await;
                return Err(err);
            }
        }

        let len = self.staging.len();
        let Some(end) = slab_offset.checked_add(len as u64) else {
            self.staging = StagingBuffer::Empty;
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                env.trace_id,
                "Slab write offset overflowed u64",
            ));
        };
        let Some(range) = ByteRange::try_new(slab_offset, end) else {
            self.staging = StagingBuffer::Empty;
            return Ok(());
        };

        let staged = std::mem::replace(&mut self.staging, StagingBuffer::Empty);
        let handle = match staged {
            StagingBuffer::Pooled(slab) => {
                // `AlignedSlabOwner` holds its global `EngineWriteBudget` permit inside `Bytes`!
                let frozen = slab.freeze();
                let sink = Arc::clone(&env.sink);
                let trace_id = env.trace_id;
                tokio::spawn(async move { sink.write_at(slab_offset, frozen, trace_id).await })
            }
            StagingBuffer::Fallback(mut buf) => {
                let frozen = buf.split().freeze();
                spawn_fallback_budgeted_write(slab_offset, frozen, env).await?
            }
            StagingBuffer::Empty => return Ok(()),
        };

        self.inflight.push_back(PendingDiskWrite {
            handle,
            range,
            speed_bps,
            update_shared_map,
        });
        Ok(())
    }

    /// Drains ALL in-flight async writes in strict FIFO order, aborting remaining slabs
    /// immediately on the first error with zero out-of-order `SegmentMap` commits (`C2-032`).
    pub(super) async fn drain(
        &mut self,
        worker_id: WorkerId,
        env: &SharedWorkerEnv,
    ) -> AppResult<()> {
        if self.poisoned {
            self.poison_and_abort().await;
            return Ok(());
        }
        if let Err(err) = drain_inflight_writes(worker_id, &mut self.inflight, env).await {
            self.poison_and_abort().await;
            return Err(err);
        }
        Ok(())
    }

    pub(super) async fn poison_and_abort(&mut self) {
        self.poisoned = true;
        self.staging = StagingBuffer::Empty;
        abort_and_reap_inflight(&mut self.inflight).await;
    }
}

async fn spawn_fallback_budgeted_write(
    slab_offset: u64,
    frozen: Bytes,
    env: &SharedWorkerEnv,
) -> AppResult<tokio::task::JoinHandle<AppResult<()>>> {
    let needed_permits = u32::try_from(frozen.len().div_ceil(PERMIT_QUANTUM_BYTES).max(1))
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
    Ok(tokio::spawn(async move {
        let _permit = permit;
        sink.write_at(slab_offset, frozen, trace_id).await
    }))
}

pub(super) async fn abort_and_reap_inflight(inflight: &mut VecDeque<PendingDiskWrite>) {
    for mut pending in inflight.drain(..) {
        pending.handle.abort();
        let _ = (&mut pending.handle).await;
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
        let completed_now = {
            let mut map = env.shared_map.lock().await;
            let _ = map.record_written(worker_id, pending.range);
            if pending.speed_bps.is_finite() && pending.speed_bps > 0.0 {
                map.update_worker_speed(worker_id, pending.speed_bps);
            }
            map.is_complete()
        };
        if completed_now {
            env.work_notify.notify_waiters();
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

/// Opportunistically commits finished front writes in strict FIFO order, aborting all trailing
/// slabs immediately on the first error so zero unwritten gaps enter `SegmentMap` (`C2-032`).
pub(super) async fn collect_finished_writes(
    worker_id: WorkerId,
    inflight: &mut VecDeque<PendingDiskWrite>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    while inflight.front().is_some_and(|w| w.handle.is_finished()) {
        if let Some(front) = inflight.pop_front()
            && let Err(err) = commit_completed_write(worker_id, front, env).await
        {
            abort_and_reap_inflight(inflight).await;
            return Err(err);
        }
    }
    Ok(())
}

/// Drains ALL in-flight writes in strict FIFO order; on the first failure (`inflight[0]`), aborts
/// every subsequent slab (`inflight[1..]`) immediately WITHOUT committing them (`C2-032` / `W2-T14`).
pub(super) async fn drain_inflight_writes(
    worker_id: WorkerId,
    inflight: &mut VecDeque<PendingDiskWrite>,
    env: &SharedWorkerEnv,
) -> AppResult<()> {
    while let Some(front) = inflight.pop_front() {
        if let Err(err) = commit_completed_write(worker_id, front, env).await {
            abort_and_reap_inflight(inflight).await;
            return Err(err);
        }
    }
    Ok(())
}

/// Enqueues a raw `BytesMut` slab under the process-global fallback `EngineWriteBudget` (used by
/// `End-Game` hedged races and unit tests).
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
        if let Some(oldest) = inflight.pop_front()
            && let Err(err) = commit_completed_write(worker_id, oldest, env).await
        {
            abort_and_reap_inflight(inflight).await;
            buf.clear();
            return Err(err);
        }
    }

    let len = buf.len();
    let Some(end) = slab_offset.checked_add(len as u64) else {
        buf.clear();
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            env.trace_id,
            "Slab write offset overflowed u64",
        ));
    };
    let Some(range) = ByteRange::try_new(slab_offset, end) else {
        buf.clear();
        return Ok(());
    };
    let frozen = buf.split().freeze();
    let handle = spawn_fallback_budgeted_write(slab_offset, frozen, env).await?;

    inflight.push_back(PendingDiskWrite {
        handle,
        range,
        speed_bps,
        update_shared_map,
    });
    Ok(())
}

/// Flushes a contiguous coalesced slab synchronously (used by `End-Game` hedged races).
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

/// Acquires an RAII [`crate::RatePermitGuard`] strictly BEFORE `stream.next_chunk()`, concurrently
/// draining finishing `WorkerWriteQueue` slabs while waiting on the socket (`C2-016`, `C2-032`, `C2-037`).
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
    let permit = env
        .rate_limiter
        .acquire_guarded(&qid, env.download_id, permit_bytes, cancel)
        .await?;

    let next_res = loop {
        let has_inflight = !writes.inflight.is_empty();
        tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            join_res = async {
                match writes.inflight.front_mut() {
                    Some(front) => (&mut front.handle).await,
                    None => std::future::pending().await,
                }
            }, if has_inflight => {
                if let Some(front) = writes.inflight.pop_front()
                    && let Err(disk_err) = commit_resolved_write(worker_id, front, join_res, env).await
                {
                    writes.poison_and_abort().await;
                    return Some(Err(disk_err));
                }
            }
            r = stream.next_chunk() => break r,
        }
    };

    if let Ok(Some(chunk)) = &next_res {
        let actual = chunk.len() as u64;
        if actual > 0 {
            *last_chunk_len = actual;
        }
        permit.consume(actual);
    }
    // On `Ok(None)`, `Err(_)`, or external drop, `RatePermitGuard::drop` refunds 100% automatically!
    Some(next_res)
}

/// Acquires an RAII [`crate::RatePermitGuard`] strictly BEFORE `stream.next_chunk()` (`C2-037`).
pub(super) async fn read_chunk_paced_with_cancel(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
    cancel: &CancellationToken,
) -> Option<AppResult<Option<Bytes>>> {
    let base = (*last_chunk_len).clamp(MIN_READ_PERMIT_BYTES, MAX_READ_PERMIT_BYTES);
    let permit_bytes = remaining.map_or(base, |rem| base.min(rem).max(1));
    let qid = env.current_queue_id();
    let permit = env
        .rate_limiter
        .acquire_guarded(&qid, env.download_id, permit_bytes, cancel)
        .await?;

    let next_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        r = stream.next_chunk() => r,
    };
    if let Ok(Some(chunk)) = &next_res {
        let actual = chunk.len() as u64;
        if actual > 0 {
            *last_chunk_len = actual;
        }
        permit.consume(actual);
    }
    Some(next_res)
}

/// Acquires an RAII bandwidth permit using the session-wide cancel token.
pub(super) async fn read_chunk_paced(
    stream: &mut dyn ByteStream,
    last_chunk_len: &mut u64,
    remaining: Option<u64>,
    env: &SharedWorkerEnv,
) -> Option<AppResult<Option<Bytes>>> {
    read_chunk_paced_with_cancel(stream, last_chunk_len, remaining, env, &env.cancel).await
}

#[cfg(test)]
#[path = "io_pipeline_test.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

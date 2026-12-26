//! Bounded `AbortOnDrop` `HTTP/2 85%` lookahead stream prefetch (`C2-037` / `W2-R3-13`) and
//! clean worker failure teardown.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::{ByteRange, SegmentationPolicy, WorkerId};
use vortex_error::{ErrorCode, VortexError};

use super::env::{SharedWorkerEnv, WorkerReport};
use super::io_pipeline::{PendingDiskWrite, drain_inflight_writes};
use super::tracker::WorkerLiveTracker;

/// RAII concurrency slot released immediately when an H2 prefetch completes, fails, or aborts (`C2-037`).
pub(super) struct PrefetchSlotGuard {
    counter: Arc<AtomicU16>,
}

impl Drop for PrefetchSlotGuard {
    fn drop(&mut self) {
        let _ = self
            .counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                Some(c.saturating_sub(1))
            });
    }
}

/// `AbortOnDrop` background `HTTP/2 85%` lookahead stream-open handle (`C2-037` / `W2-R3-13`).
pub(super) struct PrefetchedStreamHandle {
    handle: tokio::task::JoinHandle<AppResult<(Box<dyn ByteStream>, TransportMetrics)>>,
    _slot: Option<PrefetchSlotGuard>,
}

impl PrefetchedStreamHandle {
    pub(super) fn new(
        handle: tokio::task::JoinHandle<AppResult<(Box<dyn ByteStream>, TransportMetrics)>>,
        slot: Option<PrefetchSlotGuard>,
    ) -> Self {
        Self {
            handle,
            _slot: slot,
        }
    }

    pub(super) fn abort(&self) {
        self.handle.abort();
    }
}

impl Drop for PrefetchedStreamHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Atomically reserves one H2 prefetch slot ONLY when `max(active_workers, desired) + active_prefetches < cap` (`C2-037`).
fn try_acquire_prefetch_slot(env: &SharedWorkerEnv) -> Option<PrefetchSlotGuard> {
    let cap = env.effective_hard_cap.load(Ordering::Acquire);
    let active = env.active_worker_count.load(Ordering::Acquire);
    let desired = env.target_workers_atomic.load(Ordering::Acquire);
    let reserved_workers = active.max(desired);
    env.active_prefetch_count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |pf| {
            (reserved_workers.saturating_add(pf) < cap).then_some(pf.saturating_add(1))
        })
        .ok()?;
    Some(PrefetchSlotGuard {
        counter: Arc::clone(&env.active_prefetch_count),
    })
}

/// Aborts any pending `HTTP/2 85%` lookahead stream open, rolls back its unused lease tail,
/// and wakes idle workers waiting for reclaimed work (`C2-037`, `C2-038`).
pub(super) async fn abort_prefetch_if_any(
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    worker_id: WorkerId,
    env: &SharedWorkerEnv,
) {
    if let Some((pf_range, pf_handle)) = prefetched.take() {
        pf_handle.abort();
        drop(pf_handle);
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
        drop(map);
        env.work_notify.notify_waiters();
    }
}

/// Cleanly aborts any prefetched handle, drains all in-flight writes (aborting trailing slabs on
/// error), clears the live tracker, flushes local byte deltas, and reports `err` (`C2-030`, `C2-032`).
pub(super) async fn fail_worker_cleanly(
    worker_id: WorkerId,
    err: VortexError,
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    inflight: &mut std::collections::VecDeque<PendingDiskWrite>,
    tracker: &WorkerLiveTracker,
    env: &SharedWorkerEnv,
) {
    abort_prefetch_if_any(prefetched, worker_id, env).await;
    let _ = drain_inflight_writes(worker_id, inflight, env).await;
    tracker.flush_live_bytes(&env.session_live_bytes);
    tracker.clear_lease();
    env.send_report(WorkerReport::WorkerError {
        worker_id,
        error: err,
    })
    .await;
}

/// Awaits a previously spawned `HTTP/2` lookahead prefetch handle cancel-safely (`C2-037`).
pub(super) async fn await_prefetched_stream(
    worker_id: WorkerId,
    pf_range: ByteRange,
    mut pf_handle: PrefetchedStreamHandle,
    worker_cancel: &CancellationToken,
    env: &SharedWorkerEnv,
) -> Option<AppResult<(Box<dyn ByteStream>, TransportMetrics)>> {
    let join_res = tokio::select! {
        biased;
        () = worker_cancel.cancelled() => {
            pf_handle.abort();
            drop(pf_handle);
            let mut map = env.shared_map.lock().await;
            SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
            drop(map);
            env.work_notify.notify_waiters();
            return None;
        }
        r = &mut pf_handle.handle => r,
    };
    drop(pf_handle);
    let opened = join_res.unwrap_or_else(|e| {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            env.trace_id,
            format!("H2 lookahead prefetch task panicked: {e}"),
        ))
    });
    if opened.is_err() {
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
        drop(map);
        env.work_notify.notify_waiters();
    }
    Some(opened)
}

/// Spawns one `HTTP/2 85%` lookahead stream open strictly bounded by
/// `active_workers + active_prefetches < effective_hard_cap` with `AbortOnDrop` (`C2-037`).
pub(super) async fn try_spawn_h2_prefetch(
    worker_id: WorkerId,
    worker_speed_bps: f64,
    next_span: u64,
    env: &SharedWorkerEnv,
) -> Option<(ByteRange, PrefetchedStreamHandle)> {
    let active_cnt = env.active_worker_count.load(Ordering::Acquire);
    let desired = env.target_workers_atomic.load(Ordering::Acquire);
    if env.cancel.is_cancelled()
        || env.hard_cap_single_stream.load(Ordering::Acquire)
        || active_cnt > desired
    {
        return None;
    }
    // Atomically enforce `active_workers + active_prefetches <= effective_hard_cap` (`C2-037`)!
    let slot_guard = try_acquire_prefetch_slot(env)?;

    let next_lease = {
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::advance_active_lease(&mut map, worker_id, next_span, worker_speed_bps)
    }?;
    if next_lease.start() >= next_lease.end() {
        return None;
    }

    let pf_source = Arc::clone(&env.byte_source);
    let pf_req = env.req.clone();
    let handle = tokio::spawn(async move { pf_source.open_range(&pf_req, next_lease).await });
    Some((
        next_lease,
        PrefetchedStreamHandle::new(handle, Some(slot_guard)),
    ))
}

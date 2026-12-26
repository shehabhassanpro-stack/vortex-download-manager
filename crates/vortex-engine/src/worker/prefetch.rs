//! `HTTP/2 85%` lookahead stream prefetch lifecycle and clean worker failure teardown
//! (extracted from `range_loop.rs` to keep every worker module `<= 450` Prod LOC).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio_util::sync::CancellationToken;
use vortex_application::{AppResult, ByteStream, TransportMetrics};
use vortex_domain::{ByteRange, SegmentationPolicy, WorkerId};
use vortex_error::{ErrorCode, VortexError};

use super::env::{SharedWorkerEnv, WorkerReport};
use super::io_pipeline::{PendingDiskWrite, drain_inflight_writes};
use super::tracker::WorkerLiveTracker;

/// Background `HTTP/2 85%` lookahead stream-open handle (`P1.8-T07` / `ADR-022`).
pub(super) type PrefetchedStreamHandle =
    tokio::task::JoinHandle<AppResult<(Box<dyn ByteStream>, TransportMetrics)>>;

/// Aborts any pending `HTTP/2 85%` lookahead stream open and rolls back its unused lease tail.
pub(super) async fn abort_prefetch_if_any(
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    worker_id: WorkerId,
    env: &SharedWorkerEnv,
) {
    if let Some((pf_range, pf_handle)) = prefetched.take() {
        pf_handle.abort();
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
    }
}

/// Cleanly aborts any prefetched handle, drains all in-flight writes, clears the live tracker,
/// flushes local byte deltas, and reports `err` cancel-safely to `DownloadActor` (`C2-030`).
pub(super) async fn fail_worker_cleanly(
    worker_id: WorkerId,
    err: VortexError,
    prefetched: &mut Option<(ByteRange, PrefetchedStreamHandle)>,
    inflight: &mut VecDeque<PendingDiskWrite>,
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

/// Awaits a previously spawned `HTTP/2` lookahead prefetch handle cancel-safely.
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
            let mut map = env.shared_map.lock().await;
            SegmentationPolicy::rollback_prefetched_lease(&mut map, worker_id, pf_range);
            return None;
        }
        r = &mut pf_handle => r,
    };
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
    }
    Some(opened)
}

/// Spawns one `HTTP/2 85%` lookahead stream open when the worker is eligible and below target cap.
pub(super) async fn try_spawn_h2_prefetch(
    worker_id: WorkerId,
    worker_speed_bps: f64,
    next_span: u64,
    env: &SharedWorkerEnv,
) -> Option<(ByteRange, PrefetchedStreamHandle)> {
    let active_cnt = env.active_worker_count.load(Ordering::Acquire);
    let desired = env.target_workers_atomic.load(Ordering::Acquire);
    if env.hard_cap_single_stream.load(Ordering::Acquire) || active_cnt > desired {
        return None;
    }
    let next_lease = {
        let mut map = env.shared_map.lock().await;
        SegmentationPolicy::advance_active_lease(&mut map, worker_id, next_span, worker_speed_bps)
    }?;
    let pf_source = Arc::clone(&env.byte_source);
    let pf_req = env.req.clone();
    let pf_handle = tokio::spawn(async move { pf_source.open_range(&pf_req, next_lease).await });
    Some((next_lease, pf_handle))
}

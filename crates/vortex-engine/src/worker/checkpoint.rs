//! Non-blocking Epoch-Snapshot background checkpointer (`ADR-008` + `ADR-022`), strict post-loop
//! drain barrier, durable `Pause`/`Cancel`/`Finalize` transitions, and Windows `MotW` handoff.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;
use vortex_application::{AppConfig, AppResult, FileSink};
use vortex_domain::{
    DomainEventEnvelope, Download, DownloadCommand, DownloadState, PostProcessStage, RangeSet,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::actors::build_sidecar_snapshot;

use super::session::{SessionState, WorkerReport};
use super::{
    CHECKPOINT_DIRTY_BYTES_THRESHOLD, CHECKPOINT_PACING_MAX_SECS, CHECKPOINT_PACING_MIN_SECS,
    EngineContext, SessionExit,
};

/// Coordinates single-in-flight Epoch-Snapshot background checkpoints (`S_bg <= S_final`).
pub(super) struct CheckpointCoordinator {
    durable_ranges: RangeSet,
    last_checkpoint_ns: u64,
    in_flight: Option<tokio::task::JoinHandle<AppResult<RangeSet>>>,
}

impl CheckpointCoordinator {
    pub(super) const fn new(initial_durable: RangeSet, now_ns: u64) -> Self {
        Self {
            durable_ranges: initial_durable,
            last_checkpoint_ns: now_ns,
            in_flight: None,
        }
    }

    /// Cancel-safe future awaiting completion of the active background checkpoint (if any).
    pub(super) async fn next_join(
        &mut self,
    ) -> Result<AppResult<RangeSet>, tokio::task::JoinError> {
        if let Some(handle) = self.in_flight.as_mut() {
            handle.await
        } else {
            std::future::pending().await
        }
    }

    /// Commits a resolved background checkpoint join into durable state.
    pub(super) fn finish_join(
        &mut self,
        res: Result<AppResult<RangeSet>, tokio::task::JoinError>,
        now_ns: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.in_flight = None;
        let committed = resolve_checkpoint_join(res, trace_id)?;
        self.durable_ranges = committed;
        self.last_checkpoint_ns = now_ns;
        Ok(())
    }

    /// Evaluates dirty-page pacing (`>= 128 MiB` after `4s`, or `max_secs`) and spawns at most one
    /// detached background checkpoint task (`P1.8-T06` / `ADR-022`).
    pub(super) fn maybe_spawn_paced(
        &mut self,
        download: &Download,
        sink: &Arc<dyn FileSink>,
        cfg: &AppConfig,
        ctx: &EngineContext,
        trace_id: TraceId,
    ) {
        if self.in_flight.is_some() {
            return;
        }
        let dirty_bytes = download
            .segments()
            .completed()
            .total_bytes()
            .saturating_sub(self.durable_ranges.total_bytes());
        let elapsed_secs = ctx
            .clock
            .monotonic_ns()
            .saturating_sub(self.last_checkpoint_ns)
            / 1_000_000_000;
        let max_secs = cfg
            .checkpoint_interval_secs
            .get()
            .clamp(1, CHECKPOINT_PACING_MAX_SECS);
        let min_dirty_secs = CHECKPOINT_PACING_MIN_SECS.min(max_secs);

        let should_flush = dirty_bytes > 0
            && (elapsed_secs >= max_secs
                || (dirty_bytes >= CHECKPOINT_DIRTY_BYTES_THRESHOLD
                    && elapsed_secs >= min_dirty_secs));

        if should_flush {
            let candidate = download.segments().completed().clone();
            self.in_flight = Some(spawn_background_checkpoint(
                download, candidate, sink, ctx, trace_id,
            ));
        }
    }

    /// Strictly awaits any in-flight background checkpoint before `Cancel`/`Pause`/`Finalize`
    /// so `.vortex.meta` and SQLite WAL commits remain strictly monotonic (`S_bg <= S_final`).
    pub(super) async fn await_inflight(&mut self, trace_id: TraceId) -> AppResult<()> {
        if let Some(handle) = self.in_flight.take() {
            let committed = resolve_checkpoint_join(handle.await, trace_id)?;
            self.durable_ranges = committed;
        }
        Ok(())
    }

    pub(super) fn durable_total_bytes(&self) -> u64 {
        self.durable_ranges.total_bytes()
    }
}

pub(super) struct FinalizeContext<'a> {
    pub(super) state: &'a mut SessionState,
    pub(super) download: &'a mut Download,
    pub(super) sink: Arc<dyn FileSink>,
    pub(super) temp_path: PathBuf,
    pub(super) meta_path: PathBuf,
    pub(super) cp_coord: &'a mut CheckpointCoordinator,
    pub(super) report_rx: &'a mut mpsc::Receiver<WorkerReport>,
    pub(super) ctx: &'a EngineContext,
    pub(super) trace_id: TraceId,
}

/// Runs the post-loop worker join, `report_rx` drain, `checkpoint_task` barrier, and
/// `Cancel` / `Pause` / error-flush / `Finalize` + `MotW` handoff (`ADR-008` + `ADR-022`).
pub(super) async fn finalize_transfer_session(fctx: FinalizeContext<'_>) -> AppResult<SessionExit> {
    let FinalizeContext {
        state,
        download,
        sink,
        temp_path,
        meta_path,
        cp_coord,
        report_rx,
        ctx,
        trace_id,
    } = fctx;

    state.worker_env.cancel.cancel();
    drain_workers_and_reports(state, download, report_rx, trace_id).await;

    // Strictly await any in-flight background checkpoint BEFORE Pause / Cancel / Finalize so
    // `.vortex.meta` and SQLite WAL commits remain strictly monotonic (`S_bg <= S_final`, `ADR-008` + `ADR-022`)!
    if let Err(err) = cp_coord.await_inflight(trace_id).await
        && state.fatal_worker_err.is_none()
        && state.cancel_req_opt.is_none()
    {
        state.fatal_worker_err = Some(err);
    }

    if let Some(early_res) = handle_early_session_exit(
        state, download, &sink, &temp_path, &meta_path, cp_coord, ctx, trace_id,
    )
    .await
    {
        drop(sink);
        return early_res;
    }

    // Unknown-size stream finished cleanly: lock in its actual total byte length!
    if download.total_size().is_none() {
        let actual_total = download.downloaded_bytes();
        let _ = download.lock_unknown_total_size(actual_total, trace_id);
    }

    // Verify 100% range completeness before finalizing
    if let Some(total) = download.total_size()
        && !download.segments().completed().is_complete(total)
    {
        drop(sink);
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!(
                "Incomplete transfer before finalize: {} of {total} bytes",
                download.downloaded_bytes()
            ),
        ));
    }

    complete_and_finalize_file(state, download, sink, ctx, trace_id).await
}

/// Drains `report_rx` CONCURRENTLY while reaping `worker_joins` & `hedge_joins` (`C2-030` / `W2-T12`),
/// then reconciles `shared_map.completed()` so zero committed bytes are lost on Pause/Shutdown.
async fn drain_workers_and_reports(
    state: &mut SessionState,
    download: &mut Download,
    report_rx: &mut mpsc::Receiver<WorkerReport>,
    trace_id: TraceId,
) {
    while !state.worker_joins.is_empty() || !state.hedge_joins.is_empty() {
        tokio::select! {
            maybe_rep = report_rx.recv() => {
                if let Some(WorkerReport::ChunkWritten { range, .. }) = maybe_rep {
                    let _ = download.record_completed_range(range, trace_id);
                }
            }
            Some(join_res) = state.worker_joins.join_next(), if !state.worker_joins.is_empty() => {
                record_post_loop_worker_panic(join_res, state, download, trace_id);
            }
            Some(hedge_res) = state.hedge_joins.join_next(), if !state.hedge_joins.is_empty() => {
                if let Err(join_err) = hedge_res && join_err.is_panic() {
                    tracing::error!(
                        error_code = %ErrorCode::BugInternalIsolated,
                        download_id = %download.id(),
                        %trace_id,
                        "End-Game hedge task panicked during post-loop drain; isolated cleanly (C2-016)"
                    );
                }
            }
        }
    }

    while let Ok(rep) = report_rx.try_recv() {
        if let WorkerReport::ChunkWritten { range, .. } = rep {
            let _ = download.record_completed_range(range, trace_id);
        }
    }
    let map_guard = state.worker_env.shared_map.lock().await;
    for range in map_guard.completed().iter() {
        let _ = download.record_completed_range(range, trace_id);
    }
}

fn record_post_loop_worker_panic(
    join_res: Result<(), tokio::task::JoinError>,
    state: &mut SessionState,
    download: &Download,
    trace_id: TraceId,
) {
    if let Err(join_err) = join_res
        && join_err.is_panic()
        && state.fatal_worker_err.is_none()
        && state.cancel_req_opt.is_none()
        && state.pause_ack_opt.is_none()
        && !state.os_shutdown_triggered
    {
        tracing::error!(
            error_code = %ErrorCode::BugInternalIsolated,
            download_id = %download.id(),
            %trace_id,
            "Worker task panicked during post-loop drain; isolating session as VTX-BUG-001"
        );
        state.fatal_worker_err = Some(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Isolated panic inside worker task: {join_err}"),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_early_session_exit(
    state: &mut SessionState,
    download: &mut Download,
    sink: &Arc<dyn FileSink>,
    temp_path: &std::path::Path,
    meta_path: &std::path::Path,
    cp_coord: &CheckpointCoordinator,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> Option<AppResult<SessionExit>> {
    if let Some((delete_partial, _c_trace, ack)) = state.cancel_req_opt.take() {
        if delete_partial {
            let _ = tokio::fs::remove_file(temp_path).await;
            let _ = tokio::fs::remove_file(meta_path).await;
        }
        let _ = ack.send(Ok(()));
        return Some(Ok(SessionExit::PausedOrCancelled));
    }

    if state.pause_ack_opt.is_some() || state.os_shutdown_triggered {
        let p_trace = state.pause_ack_opt.as_ref().map_or(trace_id, |(t, _)| *t);
        let now_ms = ctx.clock.now_unix_ms();
        let evs = match download.apply(DownloadCommand::Pause, now_ms, p_trace) {
            Ok(evs) => evs,
            Err(err) => return Some(Err(err)),
        };
        let candidate = download.segments().completed().clone();
        let res = execute_durable_checkpoint(download, &candidate, sink, ctx, evs, p_trace).await;
        if let Some((_, ack)) = state.pause_ack_opt.take() {
            let _ = ack.send(res);
        }
        return Some(Ok(SessionExit::PausedOrCancelled));
    }

    if let Some(err) = state.fatal_worker_err.take() {
        let candidate = download.segments().completed().clone();
        if candidate.total_bytes() > cp_coord.durable_total_bytes() {
            let _ =
                execute_durable_checkpoint(download, &candidate, sink, ctx, vec![], trace_id).await;
        }
        return Some(Err(err));
    }
    None
}

enum PreRenameHashCheck {
    Proceed(Option<String>),
    MismatchPersisted,
}

async fn complete_and_finalize_file(
    state: &SessionState,
    download: &mut Download,
    sink: Arc<dyn FileSink>,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> AppResult<SessionExit> {
    if !state.scaling.origin_host.is_empty()
        && download.supports_range()
        && state.scaling.hard_cap_active.is_none()
        && state.peak_healthy_workers >= 2
    {
        ctx.host_capabilities.record_proven_concurrency(
            &state.scaling.origin_host,
            state.peak_healthy_workers,
            state.scaling.saw_http2,
        );
    }

    let full_completed = download.segments().completed().clone();
    let post_evs = download.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    execute_durable_checkpoint(download, &full_completed, &sink, ctx, post_evs, trace_id).await?;

    let computed_hash_opt = match verify_pre_rename_hash(download, &sink, ctx, trace_id).await? {
        PreRenameHashCheck::Proceed(hash_opt) => hash_opt,
        PreRenameHashCheck::MismatchPersisted => {
            drop(sink);
            return Ok(SessionExit::Completed);
        }
    };

    let final_path = download.final_path();
    let final_size_bytes = sink.finalize(&final_path, trace_id).await?;
    drop(sink);

    ctx.platform
        .apply_motw_and_av_scan(
            &final_path,
            download.resource().effective_url(),
            download.resource().referrer.as_deref(),
            trace_id,
        )
        .await?;

    let mut final_events = download.apply(
        DownloadCommand::AdvanceAfterPostProcessing { final_size_bytes },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    if let Some(actual_hex) = computed_hash_opt {
        let verify_evs = download.apply(
            DownloadCommand::CompleteVerification {
                actual_hex,
                final_size_bytes,
            },
            ctx.clock.now_unix_ms(),
            trace_id,
        )?;
        final_events.extend(verify_evs);
    }

    if matches!(download.state(), DownloadState::Completed { .. }) {
        let _ = ctx.secret_store.delete(download.id(), trace_id).await;
    }

    ctx.persistence
        .save_and_wait(download.clone(), final_events, trace_id)
        .await?;
    Ok(SessionExit::Completed)
}

async fn verify_pre_rename_hash(
    download: &mut Download,
    sink: &Arc<dyn FileSink>,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> AppResult<PreRenameHashCheck> {
    let Some(expected) = download.expected_hash().cloned() else {
        return Ok(PreRenameHashCheck::Proceed(None));
    };
    let actual_hex = sink.verify_hash(expected.algorithm(), trace_id).await?;
    if expected.matches_hex(&actual_hex) {
        return Ok(PreRenameHashCheck::Proceed(Some(actual_hex)));
    }
    tracing::error!(
        error_code = %ErrorCode::IntgHashMismatch,
        download_id = %download.id(),
        algorithm = expected.algorithm().as_str(),
        %trace_id,
        "Pre-finalize cryptographic integrity verification failed; aborting rename to final path"
    );
    let now_ms = ctx.clock.now_unix_ms();
    let staged_size_bytes = download.downloaded_bytes();
    let mut fail_events = download.apply(
        DownloadCommand::AdvanceAfterPostProcessing {
            final_size_bytes: staged_size_bytes,
        },
        now_ms,
        trace_id,
    )?;
    let verify_fail_evs = download.apply(
        DownloadCommand::CompleteVerification {
            actual_hex,
            final_size_bytes: staged_size_bytes,
        },
        now_ms,
        trace_id,
    )?;
    fail_events.extend(verify_fail_evs);
    ctx.persistence
        .save_and_wait(download.clone(), fail_events, trace_id)
        .await?;
    Ok(PreRenameHashCheck::MismatchPersisted)
}

/// Executes the strict Two-Tier Durable Checkpoint Protocol (`ADR-008` / `P1-T20` / `P1.7-T02`):
/// 1. `FileSink::flush_durable` acquires exclusive `RwLock::write()` Flush Barrier (draining all
///    in-flight overlapped writes), calls OS `FlushFileBuffers`, and writes atomic `.vortex.meta`.
/// 2. Optional test failpoint hook runs strictly between `FlushFileBuffers` and `SQLite COMMIT`.
/// 3. `PersistenceActor` commits `completed` + `state` inside a single SQLite WAL transaction.
pub(super) async fn execute_durable_checkpoint(
    download: &Download,
    durable_completed: &RangeSet,
    sink: &Arc<dyn FileSink>,
    ctx: &EngineContext,
    events: Vec<DomainEventEnvelope>,
    trace_id: TraceId,
) -> AppResult<()> {
    let now_ms = ctx.clock.now_unix_ms();
    let sidecar = build_sidecar_snapshot(download, durable_completed.clone(), now_ms);

    // STEP 1: Exclusive Flush Barrier + `FlushFileBuffers` FIRST!
    sink.flush_durable(&sidecar, trace_id).await?;

    // Optional fault-injection hook right between `FlushFileBuffers` and `SQLite COMMIT` (`P1-T20`)!
    if let Some(hook) = &ctx.mid_checkpoint_hook {
        hook()?;
    }

    // STEP 2: `SQLite COMMIT` ONLY AFTER `FlushFileBuffers` succeeded!
    ctx.persistence
        .commit_checkpoint(
            download.id(),
            durable_completed.clone(),
            download.state().clone(),
            now_ms,
            events,
            trace_id,
        )
        .await
}

/// Spawns the single-in-flight Epoch-Snapshot Non-Blocking Background Checkpointer (`P1.8-T06` / `ADR-008` + `ADR-022`):
/// 1. `candidate` was cloned from `download.segments.completed` at `T0` (strictly containing ranges whose
///    `WriteFile` already returned `Ok` into the OS Page Cache before `T0`).
/// 2. `FileSink::flush_durable_concurrent` acquires shared `RwLock::read()` (zero user-space blocking of
///    parallel `write_at`!), calls `FlushFileBuffers`, and atomically writes `.vortex.meta`.
/// 3. Optional test failpoint runs strictly between `FlushFileBuffers` and `SQLite COMMIT`.
/// 4. `PersistenceActor` commits `candidate` to SQLite WAL.
pub(super) fn spawn_background_checkpoint(
    download: &Download,
    candidate: RangeSet,
    sink: &Arc<dyn FileSink>,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> tokio::task::JoinHandle<AppResult<RangeSet>> {
    let now_ms = ctx.clock.now_unix_ms();
    let sidecar = build_sidecar_snapshot(download, candidate.clone(), now_ms);
    let download_id = download.id();
    let state_snapshot = download.state().clone();
    let sink_bg = Arc::clone(sink);
    let persistence_bg = ctx.persistence.clone();
    let hook_bg = ctx.mid_checkpoint_hook.clone();

    tokio::spawn(async move {
        sink_bg.flush_durable_concurrent(&sidecar, trace_id).await?;

        if let Some(hook) = hook_bg {
            hook()?;
        }

        persistence_bg
            .commit_checkpoint(
                download_id,
                candidate.clone(),
                state_snapshot,
                now_ms,
                vec![],
                trace_id,
            )
            .await?;

        Ok(candidate)
    })
}

/// Flattens the `JoinHandle<AppResult<RangeSet>>` outcome of a detached background checkpoint.
pub(super) fn resolve_checkpoint_join(
    res: Result<AppResult<RangeSet>, tokio::task::JoinError>,
    trace_id: TraceId,
) -> AppResult<RangeSet> {
    match res {
        Ok(inner) => inner,
        Err(join_err) => Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Background checkpoint task panicked: {join_err}"),
        )),
    }
}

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
            .segments
            .completed
            .total_bytes()
            .saturating_sub(self.durable_ranges.total_bytes());
        let elapsed_secs = ctx
            .clock
            .monotonic_ns()
            .saturating_sub(self.last_checkpoint_ns)
            / 1_000_000_000;
        let max_secs = cfg
            .checkpoint_interval_secs
            .clamp(1, CHECKPOINT_PACING_MAX_SECS);
        let min_dirty_secs = CHECKPOINT_PACING_MIN_SECS.min(max_secs);

        let should_flush = dirty_bytes > 0
            && (elapsed_secs >= max_secs
                || (dirty_bytes >= CHECKPOINT_DIRTY_BYTES_THRESHOLD
                    && elapsed_secs >= min_dirty_secs));

        if should_flush {
            let candidate = download.segments.completed.clone();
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
    while let Some(join_res) = state.worker_joins.join_next().await {
        if let Err(join_err) = join_res
            && join_err.is_panic()
            && state.fatal_worker_err.is_none()
            && state.cancel_req_opt.is_none()
            && state.pause_ack_opt.is_none()
            && !state.os_shutdown_triggered
        {
            tracing::error!(
                error_code = %ErrorCode::BugInternalIsolated,
                download_id = %download.id,
                %trace_id,
                "Worker/hedge task panicked during post-loop drain; isolating session as VTX-BUG-001"
            );
            state.fatal_worker_err = Some(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Isolated panic inside worker/hedge task: {join_err}"),
            ));
        }
    }

    // Drain any remaining `ChunkWritten` notifications already written cleanly to `FileSink`
    while let Ok(rep) = report_rx.try_recv() {
        if let WorkerReport::ChunkWritten {
            worker_id, range, ..
        } = rep
        {
            let _ = download.segments.record_written(worker_id, range);
        }
    }

    // Strictly await any in-flight background checkpoint BEFORE Pause / Cancel / Finalize so
    // `.vortex.meta` and SQLite WAL commits remain strictly monotonic (`S_bg <= S_final`, `ADR-008` + `ADR-022`)!
    if let Err(err) = cp_coord.await_inflight(trace_id).await
        && state.fatal_worker_err.is_none()
        && state.cancel_req_opt.is_none()
    {
        state.fatal_worker_err = Some(err);
    }

    // Handle explicit `Cancel`
    if let Some((delete_partial, _c_trace, ack)) = state.cancel_req_opt.take() {
        drop(sink);
        if delete_partial {
            let _ = tokio::fs::remove_file(&temp_path).await;
            let _ = tokio::fs::remove_file(&meta_path).await;
        }
        let _ = ack.send(Ok(()));
        return Ok(SessionExit::PausedOrCancelled);
    }

    // Handle explicit `Pause` or OS `Graceful Shutdown` (`WM_QUERYENDSESSION`): MANDATORY Durable Checkpoint!
    if state.pause_ack_opt.is_some() || state.os_shutdown_triggered {
        let p_trace = state.pause_ack_opt.as_ref().map_or(trace_id, |(t, _)| *t);
        let now_ms = ctx.clock.now_unix_ms();
        let evs = download.apply(DownloadCommand::Pause, now_ms, p_trace)?;
        let candidate = download.segments.completed.clone();
        let res = execute_durable_checkpoint(download, &candidate, &sink, ctx, evs, p_trace).await;
        drop(sink);
        if let Some((_, ack)) = state.pause_ack_opt.take() {
            let _ = ack.send(res);
        }
        return Ok(SessionExit::PausedOrCancelled);
    }

    // Handle worker error: flush whatever bytes already landed safely so zero progress is wasted!
    if let Some(err) = state.fatal_worker_err.take() {
        let candidate = download.segments.completed.clone();
        if candidate.total_bytes() > cp_coord.durable_total_bytes() {
            let _ = execute_durable_checkpoint(download, &candidate, &sink, ctx, vec![], trace_id)
                .await;
        }
        drop(sink);
        return Err(err);
    }

    // Unknown-size stream finished cleanly: lock in its actual total byte length!
    if download.total_size.is_none() {
        let actual_total = download.downloaded_bytes();
        download.total_size = Some(actual_total);
        download.segments.total_size = Some(actual_total);
    }

    // Verify 100% range completeness before finalizing
    if let Some(total) = download.total_size
        && !download.segments.completed.is_complete(total)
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

async fn complete_and_finalize_file(
    state: &SessionState,
    download: &mut Download,
    sink: Arc<dyn FileSink>,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> AppResult<SessionExit> {
    // Record proven multi-stream concurrency in `SmartHostProfileCache` (`P1.7-T06`)!
    if !state.scaling.origin_host.is_empty()
        && download.supports_range
        && state.scaling.hard_cap_active.is_none()
        && state.peak_healthy_workers >= 2
    {
        ctx.host_capabilities.record_proven_concurrency(
            &state.scaling.origin_host,
            state.peak_healthy_workers,
            state.scaling.saw_http2,
        );
    }

    // MANDATORY 100% Completion Durable Checkpoint (`FlushFileBuffers` -> `SQLite COMMIT`) BEFORE rename!
    let full_completed = download.segments.completed.clone();
    let post_evs = download.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    execute_durable_checkpoint(download, &full_completed, &sink, ctx, post_evs, trace_id).await?;

    // CRITICAL ATOMIC SAFETY (`P2-T04`): Verify cryptographic digest STRICTLY BEFORE calling
    // `sink.finalize(&final_path)` so a corrupted `.vortex` temp file is NEVER renamed over `final_path`!
    let final_path = download.final_path();
    let computed_hash_opt = if let Some(expected) = download.expected_hash.clone() {
        let actual_hex = sink.verify_hash(expected.algorithm, trace_id).await?;
        if !expected.matches_hex(&actual_hex) {
            tracing::error!(
                error_code = %ErrorCode::IntgHashMismatch,
                download_id = %download.id,
                algorithm = expected.algorithm.as_str(),
                %trace_id,
                "Pre-finalize cryptographic integrity verification failed; aborting rename to final path"
            );
            drop(sink);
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
            return Ok(SessionExit::Completed);
        }
        Some(actual_hex)
    } else {
        None
    };

    let final_size_bytes = sink.finalize(&final_path, trace_id).await?;
    drop(sink);

    // Apply Windows Mark-of-the-Web (`:Zone.Identifier`) + `IAttachmentExecute` AV scan (`TH-07`)
    ctx.platform
        .apply_motw_and_av_scan(
            &final_path,
            download.resource.effective_url(),
            download.resource.referrer.as_deref(),
            trace_id,
        )
        .await?;

    // Advance FSM to `Verifying` / `Completed` (or `Failed` on hash mismatch!)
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

    // Delete stored secret cookies once download has completed (`TH-08` least-retention!)
    if matches!(download.state, DownloadState::Completed { .. }) {
        let _ = ctx.secret_store.delete(download.id, trace_id).await;
    }

    ctx.persistence
        .save_and_wait(download.clone(), final_events, trace_id)
        .await?;

    Ok(SessionExit::Completed)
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
            download.id,
            durable_completed.clone(),
            download.state.clone(),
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
    let download_id = download.id;
    let state_snapshot = download.state.clone();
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

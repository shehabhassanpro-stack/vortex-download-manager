//! Post-session worker/report drain barrier (`C2-030`), fenced `Cancel`/`Pause`/error exit
//! (`C2-035`), and strict fail-closed pre-rename integrity + `MotW`/AV finalization (`C2-034`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::mpsc;
use vortex_application::{AppResult, FileSink};
use vortex_domain::{Download, DownloadCommand, DownloadState, PostProcessStage};
use vortex_error::{ErrorCode, Recoverability, TraceId, VortexError};

use super::EngineContext;
use super::checkpoint::{CheckpointCoordinator, execute_durable_checkpoint};
use super::session::{SessionState, WorkerReport};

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

struct StagingPaths<'a> {
    temp_path: &'a Path,
    meta_path: &'a Path,
}

/// Runs post-loop worker join, concurrent `report_rx` drain, `CheckpointCoordinator` barrier,
/// and `Cancel` / `Pause` / error-flush / pre-rename `MotW` + `Finalize` handoff (`C2-034`, `C2-035`).
pub(super) async fn finalize_transfer_session(mut fctx: FinalizeContext<'_>) -> AppResult<()> {
    fctx.state.worker_env.cancel.cancel();
    fctx.state.worker_env.work_notify.notify_waiters();
    drain_workers_and_reports(fctx.state, fctx.download, fctx.report_rx, fctx.trace_id).await;

    if fctx.state.cancel_req_opt.is_some() {
        fctx.cp_coord.abort_and_fence_for_cancel(&fctx.sink).await;
    } else if let Err(err) = fctx.cp_coord.await_inflight(fctx.trace_id).await
        && fctx.state.fatal_worker_err.is_none()
    {
        fctx.state.fatal_worker_err = Some(err);
    }

    if let Some(early_res) = handle_early_session_exit(&mut fctx).await {
        drop(fctx.sink);
        return early_res;
    }

    if fctx.download.total_size().is_none() {
        let actual_total = fctx.download.downloaded_bytes();
        let _ = fctx
            .download
            .lock_unknown_total_size(actual_total, fctx.trace_id);
    }

    if let Some(total) = fctx.download.total_size()
        && !fctx.download.segments().completed().is_complete(total)
    {
        drop(fctx.sink);
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            fctx.trace_id,
            format!(
                "Incomplete transfer before finalize: {} of {total} bytes",
                fctx.download.downloaded_bytes()
            ),
        ));
    }

    complete_and_finalize_file(fctx).await
}

/// Drains `report_rx` CONCURRENTLY while reaping `worker_joins` & `hedge_joins` (`C2-030`).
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

async fn handle_early_session_exit(fctx: &mut FinalizeContext<'_>) -> Option<AppResult<()>> {
    if let Some((delete_partial, _c_trace, ack)) = fctx.state.cancel_req_opt.take() {
        if delete_partial {
            let _ = tokio::fs::remove_file(&fctx.temp_path).await;
            let _ = tokio::fs::remove_file(&fctx.meta_path).await;
        }
        let _ = ack.send(Ok(()));
        return Some(Ok(()));
    }

    if fctx.state.pause_ack_opt.is_some() || fctx.state.os_shutdown_triggered {
        return Some(handle_pause_or_shutdown_exit(fctx).await);
    }

    if let Some(err) = fctx.state.fatal_worker_err.take() {
        let candidate = fctx.download.segments().completed().clone();
        if candidate.total_bytes() > fctx.cp_coord.durable_total_bytes() {
            let epoch = fctx.cp_coord.next_epoch();
            if let Err(cp_err) = execute_durable_checkpoint(
                fctx.download,
                &candidate,
                epoch,
                &fctx.sink,
                fctx.ctx,
                vec![],
                fctx.trace_id,
            )
            .await
            {
                tracing::warn!(
                    error_code = %cp_err.code(),
                    download_id = %fctx.download.id(),
                    trace_id = %fctx.trace_id,
                    "Best-effort error checkpoint failed; preserving primary WorkerError (C2-035)"
                );
            }
        }
        return Some(Err(err));
    }
    None
}

async fn handle_pause_or_shutdown_exit(fctx: &mut FinalizeContext<'_>) -> AppResult<()> {
    let p_trace = fctx
        .state
        .pause_ack_opt
        .as_ref()
        .map_or(fctx.trace_id, |(t, _)| *t);
    let now_ms = fctx.ctx.clock.now_unix_ms();
    let evs = fctx
        .download
        .apply(DownloadCommand::Pause, now_ms, p_trace)?;
    let candidate = fctx.download.segments().completed().clone();
    let epoch = fctx.cp_coord.next_epoch();
    let res = execute_durable_checkpoint(
        fctx.download,
        &candidate,
        epoch,
        &fctx.sink,
        fctx.ctx,
        evs,
        p_trace,
    )
    .await;

    if let Err(ref db_err) = res {
        tracing::error!(
            error_code = %db_err.code(),
            download_id = %fctx.download.id(),
            trace_id = %p_trace,
            "Pause/shutdown durable checkpoint commit failed; surfacing error (C2-035)"
        );
    }
    if let Some((_, ack)) = fctx.state.pause_ack_opt.take() {
        match ack.send(res) {
            Err(Err(unsent_err)) => Err(unsent_err),
            Ok(()) | Err(Ok(())) => Ok(()),
        }
    } else {
        res
    }
}

enum PreRenameHashCheck {
    Proceed(Option<String>),
    MismatchPurged,
}

/// Executes the strict fail-closed pre-rename pipeline (`C2-034` / `BP01 §2.4.4`):
/// 1. Durable checkpoint (`100%` bytes flushed to `.vortex`).
/// 2. Pre-rename hash verification (purging `.vortex`, `.vortex.meta`, `segments`, & secrets on mismatch).
/// 3. Record proven host concurrency only AFTER integrity passes.
/// 4. Close write handle (`sink.close_for_scan`), then run `apply_motw_and_av_scan` on `.vortex`
///    strictly BEFORE atomic rename (purging `.vortex`, `.vortex.meta`, `segments`, & secrets on block!).
/// 5. Atomic same-volume rename `.vortex -> final_path` preserving `:Zone.Identifier` ADS!
async fn complete_and_finalize_file(fctx: FinalizeContext<'_>) -> AppResult<()> {
    let FinalizeContext {
        state,
        download,
        sink,
        temp_path,
        meta_path,
        cp_coord,
        ctx,
        trace_id,
        ..
    } = fctx;
    let paths = StagingPaths {
        temp_path: &temp_path,
        meta_path: &meta_path,
    };

    let full_completed = download.segments().completed().clone();
    let post_evs = download.apply(
        DownloadCommand::BeginPostProcessing {
            stage: PostProcessStage::FinalizeFile,
        },
        ctx.clock.now_unix_ms(),
        trace_id,
    )?;
    let epoch = cp_coord.next_epoch();
    execute_durable_checkpoint(
        download,
        &full_completed,
        epoch,
        &sink,
        ctx,
        post_evs,
        trace_id,
    )
    .await?;

    let computed_hash_opt =
        match verify_pre_rename_hash(download, &sink, &paths, ctx, trace_id).await? {
            PreRenameHashCheck::Proceed(hash_opt) => hash_opt,
            PreRenameHashCheck::MismatchPurged => {
                drop(sink);
                return Ok(());
            }
        };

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

    sink.close_for_scan(trace_id).await?;
    if let Err(av_err) = ctx
        .platform
        .apply_motw_and_av_scan(
            paths.temp_path,
            download.resource().effective_url(),
            download.resource().referrer.as_deref(),
            trace_id,
        )
        .await
    {
        return handle_quarantine_or_scan_error(download, sink, &paths, av_err, ctx, trace_id)
            .await;
    }

    let final_path = download.final_path();
    let final_size_bytes = sink.finalize(&final_path, trace_id).await?;
    drop(sink);

    persist_completed_download(download, computed_hash_opt, final_size_bytes, ctx, trace_id).await
}

async fn handle_quarantine_or_scan_error(
    download: &mut Download,
    sink: Arc<dyn FileSink>,
    paths: &StagingPaths<'_>,
    av_err: VortexError,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> AppResult<()> {
    sink.fence_cancelled().await;
    drop(sink);
    purge_rejected_staging_files(download, paths, ctx, trace_id).await;

    if matches!(
        av_err.as_api_error().recoverability(),
        Recoverability::Permanent
    ) {
        let evs = download.apply(
            DownloadCommand::Fail {
                error: av_err.as_api_error().clone(),
            },
            ctx.clock.now_unix_ms(),
            trace_id,
        )?;
        ctx.persistence
            .save_and_wait(download.clone(), evs, trace_id)
            .await?;
        return Ok(());
    }
    Err(av_err)
}

async fn verify_pre_rename_hash(
    download: &mut Download,
    sink: &Arc<dyn FileSink>,
    paths: &StagingPaths<'_>,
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
        "Pre-finalize cryptographic integrity verification failed; purging corrupt staging file (C2-034)"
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

    sink.fence_cancelled().await;
    let _ = sink.close_for_scan(trace_id).await;
    purge_rejected_staging_files(download, paths, ctx, trace_id).await;

    ctx.persistence
        .save_and_wait(download.clone(), fail_events, trace_id)
        .await?;
    Ok(PreRenameHashCheck::MismatchPurged)
}

async fn purge_rejected_staging_files(
    download: &mut Download,
    paths: &StagingPaths<'_>,
    ctx: &EngineContext,
    trace_id: TraceId,
) {
    let _ = tokio::fs::remove_file(paths.temp_path).await;
    let _ = tokio::fs::remove_file(paths.meta_path).await;
    download.reset_missing_partial_progress();
    let _ = ctx.secret_store.delete(download.id(), trace_id).await;
}

async fn persist_completed_download(
    download: &mut Download,
    computed_hash_opt: Option<String>,
    final_size_bytes: u64,
    ctx: &EngineContext,
    trace_id: TraceId,
) -> AppResult<()> {
    let now_ms = ctx.clock.now_unix_ms();
    let mut final_events = download.apply(
        DownloadCommand::AdvanceAfterPostProcessing { final_size_bytes },
        now_ms,
        trace_id,
    )?;
    if let Some(actual_hex) = computed_hash_opt {
        let verify_evs = download.apply(
            DownloadCommand::CompleteVerification {
                actual_hex,
                final_size_bytes,
            },
            now_ms,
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
    Ok(())
}

//! `AbortOnDrop` Epoch-Snapshot background checkpointer (`ADR-008`, `ADR-022`, `C2-035`, `C2-040`).
//!
//! Guarantees monotonic sidecar/SQLite epoch fencing (`S_bg <= S_final`), honors configured
//! `checkpoint_interval_secs` (`1..=120s`), aborts detached background checkpoints immediately on
//! `Cancel` or `Drop`, and invokes compile-gated `failpoints::eval("engine::mid_checkpoint")`.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vortex_application::{AppConfig, AppResult, FileSink};
use vortex_domain::{DomainEventEnvelope, Download, RangeSet};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::actors::build_sidecar_snapshot;

use super::{
    CHECKPOINT_DIRTY_BYTES_THRESHOLD, CHECKPOINT_PACING_MAX_SECS, CHECKPOINT_PACING_MIN_SECS,
    EngineContext,
};

/// Coordinates single-in-flight Epoch-Snapshot background checkpoints (`S_bg <= S_final`).
///
/// Implements [`Drop`] (`AbortOnDrop`) so no detached background checkpoint can ever outlive an
/// aborted, panicked, or cancelled `DownloadActor` (`C2-035`).
pub(super) struct CheckpointCoordinator {
    durable_bytes: u64,
    last_checkpoint_ns: u64,
    epoch: u64,
    bg_cancel: CancellationToken,
    in_flight: Option<tokio::task::JoinHandle<AppResult<u64>>>,
}

impl Drop for CheckpointCoordinator {
    fn drop(&mut self) {
        self.bg_cancel.cancel();
        if let Some(handle) = self.in_flight.take() {
            handle.abort();
        }
    }
}

impl CheckpointCoordinator {
    pub(super) fn new(initial_durable: &RangeSet, now_ns: u64) -> Self {
        Self {
            durable_bytes: initial_durable.total_bytes(),
            last_checkpoint_ns: now_ns,
            epoch: 0,
            bg_cancel: CancellationToken::new(),
            in_flight: None,
        }
    }

    /// Allocates the next strictly increasing monotonic sidecar epoch (`C2-035`).
    pub(super) fn next_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }

    /// Cancel-safe future awaiting completion of the active background checkpoint (if any).
    pub(super) async fn next_join(&mut self) -> Result<AppResult<u64>, tokio::task::JoinError> {
        if let Some(handle) = self.in_flight.as_mut() {
            handle.await
        } else {
            std::future::pending().await
        }
    }

    /// Commits a resolved background checkpoint join into durable state.
    pub(super) fn finish_join(
        &mut self,
        res: Result<AppResult<u64>, tokio::task::JoinError>,
        now_ns: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.in_flight = None;
        let committed_bytes = resolve_checkpoint_join(res, trace_id)?;
        self.durable_bytes = committed_bytes;
        self.last_checkpoint_ns = now_ns;
        Ok(())
    }

    /// Evaluates dirty-page pacing (`>= 128 MiB` after `4s`, or `cfg.checkpoint_interval_secs`
    /// clamped cleanly to `1..=120s`) and spawns at most one background checkpoint task (`C2-035`).
    pub(super) fn maybe_spawn_paced(
        &mut self,
        download: &Download,
        sink: &Arc<dyn FileSink>,
        cfg: &AppConfig,
        ctx: &EngineContext,
        trace_id: TraceId,
    ) {
        if self.in_flight.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let dirty_bytes = download
            .segments()
            .completed()
            .total_bytes()
            .saturating_sub(self.durable_bytes);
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
            let epoch = self.next_epoch();
            let candidate = download.segments().completed().clone();
            let cancel = self.bg_cancel.child_token();
            self.in_flight = Some(spawn_background_checkpoint(BgCheckpointRequest {
                download,
                candidate,
                epoch,
                sink,
                cancel,
                ctx,
                trace_id,
            }));
        }
    }

    /// Strictly awaits any in-flight background checkpoint before `Pause`/`Finalize` so
    /// `.vortex.meta` and SQLite WAL commits remain strictly monotonic (`S_bg <= S_final`).
    pub(super) async fn await_inflight(&mut self, trace_id: TraceId) -> AppResult<()> {
        if let Some(handle) = self.in_flight.take() {
            let committed_bytes = resolve_checkpoint_join(handle.await, trace_id)?;
            self.durable_bytes = committed_bytes;
        }
        Ok(())
    }

    /// Aborts any delayed background checkpoint immediately and permanently fences sidecar writes
    /// on `sink` before `Cancel` unlinks `.vortex` / `.vortex.meta` (`C2-035` / `W2-T15`).
    pub(super) async fn abort_and_fence_for_cancel(&mut self, sink: &Arc<dyn FileSink>) {
        self.bg_cancel.cancel();
        if let Some(handle) = self.in_flight.take() {
            handle.abort();
            let _ = handle.await;
        }
        sink.fence_cancelled().await;
    }

    pub(super) fn durable_total_bytes(&self) -> u64 {
        self.durable_bytes
    }
}

/// Executes the strict Two-Tier Durable Checkpoint Protocol (`ADR-008` / `P1-T20` / `C2-035` / `C2-040`):
/// 1. `FileSink::flush_durable_fenced` acquires exclusive `RwLock::write()` Flush Barrier, calls
///    OS `FlushFileBuffers`, and atomically writes `.vortex.meta` at monotonic `epoch`.
/// 2. Compile-gated `failpoints::eval("engine::mid_checkpoint")` executes strictly between
///    `FlushFileBuffers` and `SQLite COMMIT` (zero-cost no-op in release builds!).
/// 3. `PersistenceActor` commits `completed` + `state` inside a single SQLite WAL transaction.
pub(super) async fn execute_durable_checkpoint(
    download: &Download,
    durable_completed: &RangeSet,
    epoch: u64,
    sink: &Arc<dyn FileSink>,
    ctx: &EngineContext,
    events: Vec<DomainEventEnvelope>,
    trace_id: TraceId,
) -> AppResult<()> {
    let now_ms = ctx.clock.now_unix_ms();
    let sidecar = build_sidecar_snapshot(download, durable_completed.clone(), now_ms);

    // STEP 1: Exclusive Flush Barrier + `FlushFileBuffers` + fenced `.vortex.meta` FIRST!
    sink.flush_durable_fenced(&sidecar, epoch, false, trace_id)
        .await?;

    // Compile-gated fault-injection hook strictly between Flush and SQLite COMMIT (`C2-040`)!
    crate::failpoints::eval_failpoint!("engine::mid_checkpoint", trace_id)?;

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

struct BgCheckpointRequest<'a> {
    download: &'a Download,
    candidate: RangeSet,
    epoch: u64,
    sink: &'a Arc<dyn FileSink>,
    cancel: CancellationToken,
    ctx: &'a EngineContext,
    trace_id: TraceId,
}

/// Spawns the single-in-flight Epoch-Snapshot Non-Blocking Background Checkpointer (`C2-035`, `C2-040`).
fn spawn_background_checkpoint(
    req: BgCheckpointRequest<'_>,
) -> tokio::task::JoinHandle<AppResult<u64>> {
    let BgCheckpointRequest {
        download,
        candidate,
        epoch,
        sink,
        cancel,
        ctx,
        trace_id,
    } = req;
    let now_ms = ctx.clock.now_unix_ms();
    let candidate_bytes = candidate.total_bytes();
    let sidecar = build_sidecar_snapshot(download, candidate.clone(), now_ms);
    let download_id = download.id();
    let state_snapshot = download.state().clone();
    let sink_bg = Arc::clone(sink);
    let persistence_bg = ctx.persistence.clone();

    tokio::spawn(async move {
        let flush_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(0),
            r = sink_bg.flush_durable_fenced(&sidecar, epoch, true, trace_id) => r,
        };
        flush_res?;

        if cancel.is_cancelled() {
            return Ok(0);
        }
        crate::failpoints::eval_failpoint!("engine::mid_checkpoint", trace_id)?;

        if cancel.is_cancelled() {
            return Ok(0);
        }
        persistence_bg
            .commit_checkpoint(
                download_id,
                candidate,
                state_snapshot,
                now_ms,
                vec![],
                trace_id,
            )
            .await?;

        Ok(candidate_bytes)
    })
}

/// Flattens the `JoinHandle<AppResult<u64>>` outcome of a detached background checkpoint.
pub(super) fn resolve_checkpoint_join(
    res: Result<AppResult<u64>, tokio::task::JoinError>,
    trace_id: TraceId,
) -> AppResult<u64> {
    match res {
        Ok(inner) => inner,
        Err(join_err) => Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Background checkpoint task panicked: {join_err}"),
        )),
    }
}

#[cfg(test)]
#[path = "checkpoint_test.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

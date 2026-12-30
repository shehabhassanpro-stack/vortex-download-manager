//! [`EngineControlPort`] implementation on [`EngineSupervisor`] enforcing single-flight
//! [`ActorSlot`] admission, RAII [`SlotReservationGuard`] rollback, and lock-free `.await`
//! boundaries (`C2-001`, `C2-002`, `C2-005`, `C2-006`, `C2-007`, `C2-008`).

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, BandwidthControlPort, ByteStream, DiskInspectionPort, DownloadLifecyclePort,
    ProgressSnapshotDto, QueueSchedulingPort, ResourceInfo,
};
use vortex_domain::{
    DomainEventEnvelope, Download, DownloadCommand, DownloadId, DownloadState, Priority, Queue,
    QueueId,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::scheduler::SubmitDecision;

use super::{
    ActorSlot, EngineSupervisor, PreopenedProbe, QueuedRollbackGuard, SlotReservationGuard,
    SupervisorCore, WaitingDownload,
};

enum StartAdmission {
    AlreadyTracked,
    StartNow {
        cancel: CancellationToken,
        slot_guard: SlotReservationGuard,
        events: Vec<vortex_application::AppEvent>,
    },
    Queued {
        events: Vec<vortex_application::AppEvent>,
    },
}

impl SupervisorCore {
    pub(crate) async fn start_download_inner(
        self: &Arc<Self>,
        download: Download,
        preopened_probe: PreopenedProbe,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if matches!(download.state(), DownloadState::Completed { .. }) {
            return Ok(());
        }
        let id = download.id();
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();

        match self.admit_start_under_lock(&download, now_ms, metered_hold, trace_id)? {
            StartAdmission::AlreadyTracked => Ok(()),
            StartAdmission::StartNow {
                cancel,
                slot_guard,
                events,
            } => {
                for ev in events {
                    self.event_bus.publish(ev);
                }
                self.finalize_actor_spawn(download, preopened_probe, cancel, slot_guard, trace_id)
            }
            StartAdmission::Queued { events } => {
                for ev in events {
                    self.event_bus.publish(ev);
                }
                self.persist_and_park_waiting(id, download, preopened_probe, now_ms, trace_id)
                    .await
            }
        }
    }

    pub(crate) async fn resume_download_inner(
        self: &Arc<Self>,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        // Phase 1 (`C2-002`): Reserve `ActorSlot::Spawning` under `L1` BEFORE `.await`ing SQLite.
        let Some((slot_cancel, mut slot_guard)) = self.try_reserve_spawning_slot(id, trace_id)?
        else {
            return Ok(());
        };
        let Some(mut stored) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        // C2-006: Terminal rows roll back `SlotReservationGuard` with 0 writes and 0 spawns.
        if matches!(stored.state(), DownloadState::Completed { .. }) {
            return Ok(());
        }
        let now_ms = self.ctx.clock.now_unix_ms();
        let evs = apply_resume_transition(&mut stored, now_ms, trace_id)?;
        self.ctx
            .persistence
            .save_and_wait(stored.clone(), evs, trace_id)
            .await?;

        let Some(decision) =
            self.submit_resumed_slot(&stored, &slot_cancel, &mut slot_guard, now_ms, trace_id)
        else {
            return Ok(());
        };
        if decision == SubmitDecision::StartNow {
            return self.finalize_actor_spawn(stored, None, slot_cancel, slot_guard, trace_id);
        }
        slot_guard.release_to_queued();
        self.persist_and_park_waiting(id, stored, None, now_ms, trace_id)
            .await
    }

    fn admit_start_under_lock(
        self: &Arc<Self>,
        download: &Download,
        now_ms: i64,
        metered_hold: bool,
        trace_id: TraceId,
    ) -> AppResult<StartAdmission> {
        let id = download.id();
        let mut guard = self.lock_inner();
        if guard.shutting_down {
            return Err(VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                "EngineSupervisor is shutting down",
            ));
        }
        if guard.has_live_slot(id)
            || guard.waiting.contains_key(&id)
            || guard.scheduler.is_tracked(id)
        {
            return Ok(StartAdmission::AlreadyTracked);
        }
        let cfg_max = usize::from(self.ctx.config_rx.borrow().max_concurrent_downloads);
        guard.scheduler.set_global_max_parallel(cfg_max);
        let (decision, events) = guard.scheduler.try_reserve_slot(
            id,
            download.queue_id(),
            download.priority(),
            now_ms,
            metered_hold,
        );
        if decision == SubmitDecision::StartNow {
            let cancel = self.root_cancel.child_token();
            guard.actors.insert(
                id,
                ActorSlot::Spawning {
                    cancel: cancel.clone(),
                    done: Arc::new(Notify::new()),
                },
            );
            guard.ensure_sleep_guard(self, trace_id);
            let slot_guard = SlotReservationGuard::new(Arc::clone(self), id, true);
            Ok(StartAdmission::StartNow {
                cancel,
                slot_guard,
                events,
            })
        } else {
            Ok(StartAdmission::Queued { events })
        }
    }

    fn try_reserve_spawning_slot(
        self: &Arc<Self>,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<Option<(CancellationToken, SlotReservationGuard)>> {
        let mut guard = self.lock_inner();
        if guard.shutting_down {
            return Err(VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                "EngineSupervisor is shutting down",
            ));
        }
        if guard.has_live_slot(id)
            || guard.waiting.contains_key(&id)
            || guard.scheduler.is_tracked(id)
        {
            return Ok(None);
        }
        let cancel = self.root_cancel.child_token();
        guard.actors.insert(
            id,
            ActorSlot::Spawning {
                cancel: cancel.clone(),
                done: Arc::new(Notify::new()),
            },
        );
        Ok(Some((
            cancel,
            SlotReservationGuard::new(Arc::clone(self), id, false),
        )))
    }

    fn submit_resumed_slot(
        &self,
        stored: &Download,
        slot_cancel: &CancellationToken,
        slot_guard: &mut SlotReservationGuard,
        now_ms: i64,
        trace_id: TraceId,
    ) -> Option<SubmitDecision> {
        let (metered_hold, _) = self.current_metered_flags();
        let (decision, events) = {
            let mut guard = self.lock_inner();
            if guard.shutting_down || slot_cancel.is_cancelled() {
                return None;
            }
            let cfg_max = usize::from(self.ctx.config_rx.borrow().max_concurrent_downloads);
            guard.scheduler.set_global_max_parallel(cfg_max);
            let res = guard.scheduler.try_reserve_slot(
                stored.id(),
                stored.queue_id(),
                stored.priority(),
                now_ms,
                metered_hold,
            );
            if res.0 == SubmitDecision::StartNow {
                slot_guard.mark_scheduler_reserved();
                guard.ensure_sleep_guard(self, trace_id);
            }
            res
        };
        for ev in events {
            self.event_bus.publish(ev);
        }
        Some(decision)
    }

    async fn persist_and_park_waiting(
        self: &Arc<Self>,
        id: DownloadId,
        mut download: Download,
        preopened_probe: PreopenedProbe,
        now_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut queued_guard = QueuedRollbackGuard::new(Arc::clone(self), id);
        download.mark_queued(now_ms);
        self.ctx
            .persistence
            .save_and_wait(download.clone(), Vec::new(), trace_id)
            .await?;

        let mut guard = self.lock_inner();
        if guard.shutting_down {
            return Err(VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                "EngineSupervisor shut down while queueing download",
            ));
        }
        guard.waiting.insert(
            id,
            WaitingDownload {
                download,
                preopened_probe,
                trace_id,
            },
        );
        queued_guard.commit();
        Ok(())
    }
}

fn apply_resume_transition(
    stored: &mut Download,
    now_ms: i64,
    trace_id: TraceId,
) -> AppResult<Vec<DomainEventEnvelope>> {
    let evs = match stored.state() {
        DownloadState::Paused { .. } => stored.apply(DownloadCommand::Resume, now_ms, trace_id)?,
        DownloadState::Failed { .. } | DownloadState::Pending | DownloadState::Queued { .. } => {
            stored.apply(DownloadCommand::StartProbe, now_ms, trace_id)?
        }
        _ => Vec::new(),
    };
    Ok(evs)
}

#[async_trait]
impl DownloadLifecyclePort for EngineSupervisor {
    async fn start_download(
        &self,
        download: Download,
        preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.core
            .start_download_inner(download, preopened_probe, trace_id)
            .await
    }

    async fn pause_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.core.run_pause_download(id, trace_id).await
    }

    async fn pause_all(&self, trace_id: TraceId) -> AppResult<()> {
        self.core.run_pause_all(trace_id).await
    }

    async fn resume_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.core.resume_download_inner(id, trace_id).await
    }

    async fn cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.core
            .run_cancel_download(id, delete_partial_files, trace_id)
            .await
    }

    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        self.core.collect_snapshots()
    }

    async fn shutdown_gracefully(&self, trace_id: TraceId) -> AppResult<()> {
        self.execute_tiered_shutdown(trace_id).await
    }
}

impl BandwidthControlPort for EngineSupervisor {
    fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>) {
        self.core.ctx.rate_limiter.set_download_limit(id, limit_bps);
    }

    fn set_queue_speed_limit(&self, queue_id: QueueId, limit_bps: Option<u64>) {
        self.core
            .ctx
            .rate_limiter
            .set_queue_limit(queue_id, limit_bps);
    }
}

#[async_trait]
impl QueueSchedulingPort for EngineSupervisor {
    async fn sync_queue(&self, queue: Queue, trace_id: TraceId) -> AppResult<()> {
        self.core.run_sync_queue(queue, trace_id).await
    }

    async fn remove_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<()> {
        self.core.run_remove_queue(queue_id, trace_id).await
    }

    async fn start_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.core.run_start_queue(queue_id, trace_id).await
    }

    async fn stop_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.core.run_stop_queue(queue_id, trace_id).await
    }

    async fn move_download_to_queue(
        &self,
        id: DownloadId,
        new_queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.core
            .run_move_download_to_queue(id, new_queue_id, trace_id)
            .await
    }

    async fn set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.core
            .run_set_download_priority(id, priority, trace_id)
            .await
    }

    async fn cancel_post_action(&self, queue_id: QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(self.core.run_cancel_post_action(&queue_id))
    }

    async fn tick_scheduler(&self, trace_id: TraceId) -> AppResult<()> {
        self.core.run_tick_scheduler(trace_id).await
    }

    async fn queue_runtime_stats(&self, queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        self.core.run_queue_runtime_stats(queue_id)
    }
}

#[async_trait]
impl DiskInspectionPort for EngineSupervisor {
    async fn compute_file_hash(
        &self,
        path: &std::path::Path,
        algorithm: vortex_domain::HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        self.core
            .ctx
            .sink_factory
            .compute_file_hash(path, algorithm, trace_id)
            .await
    }

    async fn read_partial_file_slice(
        &self,
        temp_path: &std::path::Path,
        meta_path: &std::path::Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<bytes::Bytes> {
        self.core
            .ctx
            .sink_factory
            .read_existing_slice(temp_path, meta_path, offset, len, trace_id)
            .await
    }
}

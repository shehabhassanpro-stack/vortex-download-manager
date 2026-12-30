//! Deadlock-free `EngineSupervisor` implementing the global lock-ordering lattice
//! (`L1: std::sync::Mutex<SupervisorInner>` -> `L2: MultiQueueScheduler`), single-flight
//! [`ActorSlot`] reservation, RAII [`SlotReservationGuard`] rollback, cycle-free
//! `Weak<SupervisorCore>` supervision, and tiered `4.5s` graceful shutdown (`C2-001`, `C2-002`,
//! `C2-005`, `C2-006`, `C2-007`, `C2-008`, `C2-012`).

mod bootstrap;
mod metered;
mod port_impl;
mod reaper;
mod slots;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, MutexGuard, OnceLock, PoisonError};

use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteStream, DatabaseHealthPort, DownloadRepository, EventBus, ProgressSnapshotDto,
    ResourceInfo,
};
use vortex_domain::{Download, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::worker::{EngineContext, run_download_actor_with_disposition};

pub use bootstrap::SupervisorConfig;
use metered::MeteredNetworkWatcher;
use reaper::ReaperActorReg;
pub(crate) use slots::{
    ActorSlot, QueuedRollbackGuard, ReservedPromotion, SlotReservationGuard, SupervisorInner,
    WaitingDownload,
};

pub(crate) type PreopenedProbe = Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>;

/// RAII live-task counter guard held by every supervised engine background/actor task (`W2-T17`).
pub(crate) struct TaskCountGuard {
    counter: Arc<AtomicUsize>,
}

impl TaskCountGuard {
    pub(crate) fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for TaskCountGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared supervisor internals owned strongly by [`EngineSupervisor`] and held strictly via
/// `Weak<SupervisorCore>` inside all background tasks so dropping [`EngineSupervisor`] breaks
/// every reference cycle cleanly (`C2-008`).
pub(crate) struct SupervisorCore {
    pub(crate) inner: SyncMutex<SupervisorInner>,
    pub(crate) reaper_tx: mpsc::UnboundedSender<ReaperActorReg>,
    pub(crate) download_repo: Arc<dyn DownloadRepository>,
    pub(crate) event_bus: Arc<dyn EventBus>,
    pub(crate) ctx: EngineContext,
    pub(crate) metered_watcher: Arc<MeteredNetworkWatcher>,
    pub(crate) db_health: OnceLock<Arc<dyn DatabaseHealthPort>>,
    pub(crate) root_cancel: CancellationToken,
    pub(crate) hard_kill_cancel: CancellationToken,
    pub(crate) live_tasks: Arc<AtomicUsize>,
}

impl SupervisorCore {
    #[inline]
    pub(crate) fn track_task(&self) -> TaskCountGuard {
        TaskCountGuard::new(Arc::clone(&self.live_tasks))
    }

    #[inline]
    pub(crate) fn lock_inner(&self) -> MutexGuard<'_, SupervisorInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lock-free `O(1)` metered-network state read backed by [`MeteredNetworkWatcher`] (`0` COM
    /// calls on Tokio worker threads — `C2-017` / `W2-T09`).
    #[inline]
    pub(crate) fn current_metered_flags(&self) -> (bool, bool) {
        let pause_on_metered = self.ctx.config_rx.borrow().pause_on_metered_network;
        if !pause_on_metered {
            return (false, false);
        }
        let raw_metered = self.metered_watcher.is_metered();
        (raw_metered, raw_metered)
    }

    /// Atomically reserves `ActorSlot::Spawning` + RAII [`SlotReservationGuard`]s for every
    /// download ID returned in `SchedulerActions::to_promote` under the caller's `L1` lock.
    pub(crate) fn reserve_promoted_slots(
        self: &Arc<Self>,
        guard: &mut SupervisorInner,
        promoted_ids: Vec<DownloadId>,
    ) -> Vec<ReservedPromotion> {
        if guard.shutting_down {
            let now_ms = self.ctx.clock.now_unix_ms();
            let (metered_hold, _) = self.current_metered_flags();
            for pid in promoted_ids {
                let _ = guard
                    .scheduler
                    .rollback_reserved_slot(pid, now_ms, metered_hold);
            }
            guard.maybe_release_sleep_guard();
            return Vec::new();
        }
        let mut out = Vec::with_capacity(promoted_ids.len());
        for pid in promoted_ids {
            if guard.has_live_slot(pid) {
                continue;
            }
            let cancel = self.root_cancel.child_token();
            guard.actors.insert(
                pid,
                ActorSlot::Spawning {
                    cancel: cancel.clone(),
                    done: Arc::new(Notify::new()),
                },
            );
            out.push(ReservedPromotion {
                id: pid,
                cancel,
                guard: SlotReservationGuard::new(Arc::clone(self), pid, true),
            });
        }
        out
    }

    /// Spawns `run_download_actor_with_disposition` directly (zero bounded `spawn_tx` backpressure
    /// cycle!), registers its `JoinHandle` on the unbounded Reaper queue, and upgrades
    /// `ActorSlot::Spawning -> ActorSlot::Active` (`C2-001`, `C2-002`, `C2-006`, `C2-012`).
    pub(crate) fn finalize_actor_spawn(
        self: &Arc<Self>,
        download: Download,
        preopened_probe: PreopenedProbe,
        slot_cancel: CancellationToken,
        mut slot_guard: SlotReservationGuard,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let id = download.id();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let (snap_tx, snap_rx) = watch::channel(None);
        let actor_task_guard = self.track_task();
        let actor_cancel = slot_cancel.clone();
        let actor_ctx = self.ctx.clone();
        let inner_handle = tokio::spawn(async move {
            let _task_guard = actor_task_guard;
            run_download_actor_with_disposition(
                download,
                preopened_probe,
                ctrl_rx,
                snap_tx,
                actor_cancel,
                actor_ctx,
                trace_id,
            )
            .await
        });
        let abort_handle = inner_handle.abort_handle();

        {
            let mut guard = self.lock_inner();
            if guard.shutting_down || slot_cancel.is_cancelled() {
                abort_handle.abort();
                return Err(VortexError::coded(
                    ErrorCode::IpcCoreUnreachable,
                    trace_id,
                    "EngineSupervisor shutting down or slot cancelled before spawn commit",
                ));
            }
            let done = guard
                .actors
                .get(&id)
                .map_or_else(|| Arc::new(Notify::new()), |s| Arc::clone(s.done_notify()));
            guard.actors.insert(
                id,
                ActorSlot::Active {
                    ctrl_tx,
                    snapshot_rx: snap_rx,
                    cancel: slot_cancel,
                    abort_handle: abort_handle.clone(),
                    done,
                },
            );
            let _ = guard.scheduler.commit_reserved_slot(id);
            guard.ensure_sleep_guard(self, trace_id);
        }

        if self
            .reaper_tx
            .send(ReaperActorReg {
                download_id: id,
                trace_id,
                handle: inner_handle,
            })
            .is_err()
        {
            abort_handle.abort();
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Supervisor reaper channel closed",
            ));
        }

        slot_guard.commit_active();
        Ok(())
    }

    pub(crate) fn collect_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        let guard = self.lock_inner();
        let mut out = Vec::with_capacity(guard.actors.len());
        for slot in guard.actors.values() {
            if let ActorSlot::Active { snapshot_rx, .. } = slot
                && let Some(snap) = snapshot_rx.borrow().clone()
            {
                out.push(snap);
            }
        }
        out
    }
}

/// Top-level Engine Supervisor implementing [`vortex_application::EngineControlPort`] with
/// deadlock-free Bulkhead panic isolation, cycle-free `Weak` background ownership, and tiered
/// `4.5s` graceful shutdown (`ADR-004`, `C2-001`, `C2-002`, `C2-006`..`C2-008`).
pub struct EngineSupervisor {
    pub(crate) core: Arc<SupervisorCore>,
    reaper_done_rx: AsyncMutex<Option<oneshot::Receiver<()>>>,
    persistence_join: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
    persistence_alive: AtomicBool,
    bg_task_joins: AsyncMutex<Vec<tokio::task::JoinHandle<()>>>,
    bg_abort_handles: SyncMutex<Vec<tokio::task::AbortHandle>>,
}

impl std::fmt::Debug for EngineSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSupervisor").finish_non_exhaustive()
    }
}

impl Drop for EngineSupervisor {
    fn drop(&mut self) {
        {
            let mut guard = self.core.lock_inner();
            guard.shutting_down = true;
            for (_, slot) in guard.actors.drain() {
                slot.cancel_token().cancel();
                slot.abort_if_active();
                slot.done_notify().notify_waiters();
            }
            guard.waiting.clear();
            guard.sleep_guard = None;
        }
        self.core.root_cancel.cancel();
        self.core.hard_kill_cancel.cancel();
        self.core.metered_watcher.shutdown();
        self.core.ctx.persistence.signal_stop_immediate();
        let mut handles = self
            .bg_abort_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for h in handles.drain(..) {
            h.abort();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn task_count_guard_increments_and_decrements_deterministically() {
        let counter = Arc::new(AtomicUsize::new(0));
        {
            let _g1 = TaskCountGuard::new(Arc::clone(&counter));
            let _g2 = TaskCountGuard::new(Arc::clone(&counter));
            assert_eq!(counter.load(Ordering::Acquire), 2);
        }
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }
}

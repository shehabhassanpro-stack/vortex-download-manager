//! Single-flight [`ActorSlot`] state machine, rank-`L1` [`SupervisorInner`], and RAII
//! [`SlotReservationGuard`] / [`QueuedRollbackGuard`] rollback guards (`C2-002`, `C2-006`).

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{ProgressSnapshotDto, SleepInhibitorGuard};
use vortex_domain::{Download, DownloadId};
use vortex_error::TraceId;

use crate::scheduler::MultiQueueScheduler;
use crate::worker::ActorControlMsg;

use super::{PreopenedProbe, SupervisorCore};

/// Single-flight actor lifecycle slot (`INV-ENG-1`, `C2-002`, `C2-006`).
pub(crate) enum ActorSlot {
    Spawning {
        cancel: CancellationToken,
        done: Arc<Notify>,
    },
    Active {
        ctrl_tx: mpsc::Sender<ActorControlMsg>,
        snapshot_rx: watch::Receiver<Option<ProgressSnapshotDto>>,
        cancel: CancellationToken,
        abort_handle: tokio::task::AbortHandle,
        done: Arc<Notify>,
    },
}

impl ActorSlot {
    pub(crate) fn done_notify(&self) -> &Arc<Notify> {
        match self {
            Self::Spawning { done, .. } | Self::Active { done, .. } => done,
        }
    }

    pub(crate) fn cancel_token(&self) -> &CancellationToken {
        match self {
            Self::Spawning { cancel, .. } | Self::Active { cancel, .. } => cancel,
        }
    }

    pub(crate) fn ctrl_tx(&self) -> Option<mpsc::Sender<ActorControlMsg>> {
        match self {
            Self::Active { ctrl_tx, .. } => Some(ctrl_tx.clone()),
            Self::Spawning { .. } => None,
        }
    }

    pub(crate) fn abort_if_active(&self) {
        if let Self::Active { abort_handle, .. } = self {
            abort_handle.abort();
        }
    }
}

pub(crate) struct WaitingDownload {
    pub(crate) download: Download,
    pub(crate) preopened_probe: PreopenedProbe,
    pub(crate) trace_id: TraceId,
}

/// Rank-`L1` synchronous supervisor state (`std::sync::Mutex` — NEVER held across `.await`!).
pub(crate) struct SupervisorInner {
    pub(crate) scheduler: MultiQueueScheduler,
    pub(crate) actors: HashMap<DownloadId, ActorSlot>,
    pub(crate) waiting: HashMap<DownloadId, WaitingDownload>,
    pub(crate) sleep_guard: Option<Box<dyn SleepInhibitorGuard>>,
    pub(crate) shutting_down: bool,
}

impl SupervisorInner {
    pub(crate) fn has_live_slot(&self, id: DownloadId) -> bool {
        self.actors.contains_key(&id)
    }

    pub(crate) fn active_ctrl_tx(&self, id: DownloadId) -> Option<mpsc::Sender<ActorControlMsg>> {
        self.actors.get(&id).and_then(ActorSlot::ctrl_tx)
    }

    pub(crate) fn maybe_release_sleep_guard(&mut self) {
        if self.actors.is_empty() && self.scheduler.total_active_count() == 0 {
            self.sleep_guard = None;
        }
    }

    pub(crate) fn ensure_sleep_guard(&mut self, core: &SupervisorCore, trace_id: TraceId) {
        if self.sleep_guard.is_none() && core.ctx.config_rx.borrow().prevent_sleep_while_active {
            self.sleep_guard = core.ctx.platform.acquire_sleep_inhibitor(trace_id).ok();
        }
    }
}

pub(crate) struct ReservedPromotion {
    pub(crate) id: DownloadId,
    pub(crate) cancel: CancellationToken,
    pub(crate) guard: SlotReservationGuard,
}

/// Two-phase RAII concurrency & single-flight slot reservation guard (`INV-ENG-2`, `C2-002`, `C2-006`).
///
/// If dropped without calling [`Self::commit_active`] or [`Self::release_to_queued`], synchronously
/// removes `ActorSlot::Spawning`, rolls back the reserved `MultiQueueScheduler` slot, releases
/// `sleep_guard` when idle, wakes `done` waiters, and spawns promotion of any newly eligible item.
pub(crate) struct SlotReservationGuard {
    core: Arc<SupervisorCore>,
    id: DownloadId,
    scheduler_reserved: bool,
    committed: bool,
}

impl SlotReservationGuard {
    pub(crate) fn new(core: Arc<SupervisorCore>, id: DownloadId, scheduler_reserved: bool) -> Self {
        Self {
            core,
            id,
            scheduler_reserved,
            committed: false,
        }
    }

    pub(crate) fn mark_scheduler_reserved(&mut self) {
        self.scheduler_reserved = true;
    }

    pub(crate) fn commit_active(&mut self) {
        self.committed = true;
    }

    pub(crate) fn release_to_queued(mut self) {
        self.committed = true;
        let mut guard = self.core.lock_inner();
        if let Some(slot) = guard.actors.remove(&self.id) {
            slot.done_notify().notify_waiters();
        }
        guard.maybe_release_sleep_guard();
    }
}

impl Drop for SlotReservationGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let now_ms = self.core.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.core.current_metered_flags();
        let next_promotions = {
            let mut guard = self.core.lock_inner();
            if let Some(slot) = guard.actors.remove(&self.id) {
                slot.done_notify().notify_waiters();
            }
            let promoted = if self.scheduler_reserved {
                guard
                    .scheduler
                    .rollback_reserved_slot(self.id, now_ms, metered_hold)
            } else {
                Vec::new()
            };
            let reserved = self.core.reserve_promoted_slots(&mut guard, promoted);
            guard.maybe_release_sleep_guard();
            reserved
        };
        if !next_promotions.is_empty()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let weak = Arc::downgrade(&self.core);
            handle.spawn(async move {
                if let Some(core) = weak.upgrade() {
                    core.promote_reserved_downloads(next_promotions, TraceId::new())
                        .await;
                }
            });
        }
    }
}

/// RAII rollback guard for queued submissions awaiting SQLite persistence before entering `waiting`.
pub(crate) struct QueuedRollbackGuard {
    core: Arc<SupervisorCore>,
    id: DownloadId,
    committed: bool,
}

impl QueuedRollbackGuard {
    pub(crate) fn new(core: Arc<SupervisorCore>, id: DownloadId) -> Self {
        Self {
            core,
            id,
            committed: false,
        }
    }

    pub(crate) fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for QueuedRollbackGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let now_ms = self.core.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.core.current_metered_flags();
        let mut guard = self.core.lock_inner();
        let _ = guard
            .scheduler
            .remove_download(self.id, now_ms, metered_hold);
        guard.maybe_release_sleep_guard();
    }
}

//! Deadlock-free `EngineSupervisor` implementing the global lock-ordering lattice
//! (`L1: std::sync::Mutex<SupervisorInner>` -> `L2: MultiQueueScheduler`), single-flight
//! [`ActorSlot`] reservation, RAII [`SlotReservationGuard`] rollback, cycle-free
//! `Weak<SupervisorCore>` supervision, and tiered `4.5s` graceful shutdown (`C2-001`, `C2-002`,
//! `C2-005`, `C2-006`, `C2-007`, `C2-008`).

mod metered;
mod port_impl;
mod reaper;
mod slots;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ConfigPort, DatabaseHealthPort, DownloadRepository,
    EventBus, EventLogRepository, FileSinkFactory, PlatformIntegration, ProgressSnapshotDto,
    ResourceInfo, SecretStore,
};
use vortex_domain::{Clock, Download, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::actors::PersistenceHandle;
use crate::host_capability::HostCapabilityCache;
use crate::rate_limiter::HierarchicalRateLimiter;
use crate::scheduler::MultiQueueScheduler;
use crate::worker::{EngineContext, TOTAL_WRITE_PERMITS, run_download_actor};

use metered::MeteredNetworkWatcher;
use reaper::{ReaperActorReg, spawn_background_tasks};
pub(crate) use slots::{
    ActorSlot, QueuedRollbackGuard, ReservedPromotion, SlotReservationGuard, SupervisorInner,
    WaitingDownload,
};

pub(crate) type PreopenedProbe = Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>;

const SHUTDOWN_PHASE1_GRACEFUL_MS: u64 = 3_500;
const SHUTDOWN_PHASE2_HARD_KILL_MS: u64 = 300;
const SHUTDOWN_PHASE3_PERSISTENCE_MS: u64 = 600;
const SHUTDOWN_WATCHER_JOIN_MS: u64 = 500;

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

    /// Spawns `run_download_actor` directly (zero bounded `spawn_tx` backpressure cycle!),
    /// registers its `JoinHandle` on the unbounded Reaper queue, and upgrades
    /// `ActorSlot::Spawning -> ActorSlot::Active` (`C2-001`, `C2-002`, `C2-006`).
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
            run_download_actor(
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

impl EngineSupervisor {
    /// Boots the Actor Supervision Tree (`PersistenceActor`, cycle-free `Weak`-held Bulkhead
    /// Reaper, `10 Hz` UI Projection publisher, and Config/Scheduler watcher).
    #[must_use]
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
    pub fn start(
        byte_source: Arc<dyn ByteSource>,
        sink_factory: Arc<dyn FileSinkFactory>,
        download_repo: Arc<dyn DownloadRepository>,
        event_repo: Arc<dyn EventLogRepository>,
        secret_store: Arc<dyn SecretStore>,
        platform: Arc<dyn PlatformIntegration>,
        config_port: Arc<dyn ConfigPort>,
        event_bus: Arc<dyn EventBus>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        let (persistence, persist_join) = PersistenceHandle::spawn(
            Arc::clone(&download_repo),
            event_repo,
            Arc::clone(&event_bus),
        );
        let config_rx = config_port.subscribe();
        let initial_max = usize::from(config_rx.borrow().max_concurrent_downloads);
        let initial_pause_metered = config_rx.borrow().pause_on_metered_network;
        let metered_watcher =
            MeteredNetworkWatcher::spawn(Arc::clone(&platform), initial_pause_metered);
        let rate_limiter = Arc::new(HierarchicalRateLimiter::new(
            config_rx
                .borrow()
                .global_speed_limit_bps
                .map(vortex_error::SafeJsUint::get),
            Arc::clone(&clock),
        ));
        let ctx = build_engine_context(
            byte_source,
            sink_factory,
            persistence,
            secret_store,
            platform,
            clock,
            config_rx.clone(),
            Arc::clone(&rate_limiter),
        );
        let root_cancel = CancellationToken::new();
        let hard_kill_cancel = CancellationToken::new();
        let (reaper_tx, reaper_rx) = mpsc::unbounded_channel();
        let (reaper_done_tx, reaper_done_rx) = oneshot::channel();
        let core = build_supervisor_core(
            initial_max,
            reaper_tx,
            download_repo,
            Arc::clone(&event_bus),
            ctx,
            Arc::clone(&metered_watcher),
            root_cancel.clone(),
            hard_kill_cancel.clone(),
        );
        let bg_joins = spawn_background_tasks(
            &core,
            reaper_rx,
            event_bus,
            rate_limiter,
            config_rx,
            metered_watcher.subscribe(),
            root_cancel,
            hard_kill_cancel,
            reaper_done_tx,
        );
        let bg_aborts = bg_joins
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();

        Arc::new(Self {
            core,
            reaper_done_rx: AsyncMutex::new(Some(reaper_done_rx)),
            persistence_join: AsyncMutex::new(Some(persist_join)),
            persistence_alive: AtomicBool::new(true),
            bg_task_joins: AsyncMutex::new(bg_joins),
            bg_abort_handles: SyncMutex::new(bg_aborts),
        })
    }

    /// Attaches a [`DatabaseHealthPort`] so `30s` post-completion OS power actions execute
    /// `PRAGMA wal_checkpoint(TRUNCATE)` strictly AFTER `PersistenceActor::flush_all` and strictly
    /// BEFORE invoking OS sleep/shutdown/exit (`C2-018` / `W2-R3-06`).
    pub fn attach_db_health(&self, db_health: Arc<dyn DatabaseHealthPort>) {
        let _ = self.core.db_health.set(db_health);
    }

    /// Attaches an external `watch::Receiver<bool>` metered-network feed (e.g., Wave 3
    /// `vortex-win32-mta` or deterministic test channel), stopping internal OS polling (`C2-017`).
    pub fn attach_metered_watch(&self, metered_rx: watch::Receiver<bool>) {
        self.core
            .metered_watcher
            .attach_external_watch(metered_rx, self.core.root_cancel.clone());
    }

    /// Returns the shared 3-tier [`HierarchicalRateLimiter`] (`Global -> Queue -> Download`).
    #[must_use]
    pub fn rate_limiter(&self) -> &Arc<HierarchicalRateLimiter> {
        &self.core.ctx.rate_limiter
    }

    /// Total `BBRv3` `ProbeSaturationRollback` events observed by this supervisor instance.
    #[must_use]
    pub fn bbr_saturation_rollbacks(&self) -> u64 {
        self.core
            .ctx
            .bbr_saturation_rollbacks
            .load(Ordering::Relaxed)
    }

    /// Number of currently live background & actor Tokio tasks owned by this supervisor
    /// (`0` deterministically once [`Self::shutdown_gracefully`] or [`Self::abort_abruptly`] returns — `W2-T17`).
    #[must_use]
    pub fn live_engine_tasks(&self) -> usize {
        self.core.live_tasks.load(Ordering::Acquire)
            + usize::from(self.persistence_alive.load(Ordering::Acquire))
    }

    /// Aborts all running actor tasks immediately **without** flushing buffers or committing SQLite
    /// checkpoints — used in crash-recovery torture tests (`P1-T20`) to simulate abrupt power loss.
    pub async fn abort_abruptly(&self) {
        {
            let mut guard = self.core.lock_inner();
            guard.shutting_down = true;
            for slot in guard.actors.values() {
                slot.cancel_token().cancel();
                slot.abort_if_active();
            }
            guard.waiting.clear();
        }
        self.core.hard_kill_cancel.cancel();
        self.core.root_cancel.cancel();
        self.core.metered_watcher.shutdown();
        self.core.ctx.persistence.signal_stop_immediate();
        if let Some(rx) = self.reaper_done_rx.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
        if let Some(pj) = self.persistence_join.lock().await.take() {
            pj.abort();
            let _ = pj.await;
        }
        self.persistence_alive.store(false, Ordering::Release);
        self.abort_and_join_background_watchers().await;
        self.core.lock_inner().sleep_guard = None;
    }

    pub(crate) async fn execute_tiered_shutdown(&self, trace_id: TraceId) -> AppResult<()> {
        {
            let mut guard = self.core.lock_inner();
            guard.shutting_down = true;
            for slot in guard.actors.values() {
                slot.cancel_token().cancel();
            }
            guard.waiting.clear();
        }
        // Phase 1 (`0..3,500ms`): Graceful actor checkpoint flush.
        self.core.root_cancel.cancel();
        if let Some(mut rx) = self.reaper_done_rx.lock().await.take() {
            let phase1 =
                tokio::time::timeout(Duration::from_millis(SHUTDOWN_PHASE1_GRACEFUL_MS), &mut rx)
                    .await;
            if phase1.is_err() {
                // Phase 2 (`3,500..3,800ms`): Hard-kill fallback for wedged actors (`C2-008`).
                tracing::warn!(
                    %trace_id,
                    "Graceful shutdown Phase 1 (3.5s) timed out; escalating to hard-kill abort"
                );
                self.core.hard_kill_cancel.cancel();
                {
                    let guard = self.core.lock_inner();
                    for slot in guard.actors.values() {
                        slot.abort_if_active();
                    }
                }
                let _ = tokio::time::timeout(
                    Duration::from_millis(SHUTDOWN_PHASE2_HARD_KILL_MS),
                    &mut rx,
                )
                .await;
            }
        }
        self.abort_and_join_background_watchers().await;
        self.core.metered_watcher.shutdown();

        // Phase 3 (`3,800..4,400ms`): FIFO drain and join `PersistenceActor` (`C2-007`, `C2-008`).
        let mut persist_handle = self.persistence_join.lock().await.take();
        let phase3 = tokio::time::timeout(
            Duration::from_millis(SHUTDOWN_PHASE3_PERSISTENCE_MS),
            async {
                let _ = self.core.ctx.persistence.shutdown_and_flush(trace_id).await;
                if let Some(pj) = persist_handle.take() {
                    let _ = pj.await;
                }
            },
        )
        .await;
        if phase3.is_err() {
            self.core.ctx.persistence.signal_stop_immediate();
            if let Some(pj) = persist_handle.take() {
                pj.abort();
                let _ = pj.await;
            }
        }
        self.persistence_alive.store(false, Ordering::Release);
        self.core.lock_inner().sleep_guard = None;
        Ok(())
    }

    async fn abort_and_join_background_watchers(&self) {
        {
            let mut handles = self
                .bg_abort_handles
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for h in handles.drain(..) {
                h.abort();
            }
        }
        let joins: Vec<_> = {
            let mut guard = self.bg_task_joins.lock().await;
            std::mem::take(&mut *guard)
        };
        for j in joins {
            let _ = tokio::time::timeout(Duration::from_millis(SHUTDOWN_WATCHER_JOIN_MS), j).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_supervisor_core(
    initial_max: usize,
    reaper_tx: mpsc::UnboundedSender<ReaperActorReg>,
    download_repo: Arc<dyn DownloadRepository>,
    event_bus: Arc<dyn EventBus>,
    ctx: EngineContext,
    metered_watcher: Arc<MeteredNetworkWatcher>,
    root_cancel: CancellationToken,
    hard_kill_cancel: CancellationToken,
) -> Arc<SupervisorCore> {
    Arc::new(SupervisorCore {
        inner: SyncMutex::new(SupervisorInner {
            scheduler: MultiQueueScheduler::new(initial_max),
            actors: HashMap::new(),
            waiting: HashMap::new(),
            sleep_guard: None,
            shutting_down: false,
        }),
        reaper_tx,
        download_repo,
        event_bus,
        ctx,
        metered_watcher,
        db_health: OnceLock::new(),
        root_cancel,
        hard_kill_cancel,
        live_tasks: Arc::new(AtomicUsize::new(0)),
    })
}

#[allow(clippy::too_many_arguments)]
fn build_engine_context(
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    persistence: PersistenceHandle,
    secret_store: Arc<dyn SecretStore>,
    platform: Arc<dyn PlatformIntegration>,
    clock: Arc<dyn Clock>,
    config_rx: watch::Receiver<Arc<vortex_application::AppConfig>>,
    rate_limiter: Arc<HierarchicalRateLimiter>,
) -> EngineContext {
    let host_capabilities = Arc::new(HostCapabilityCache::new(Arc::clone(&clock)));
    EngineContext {
        byte_source,
        sink_factory,
        persistence,
        secret_store,
        platform,
        clock,
        config_rx,
        host_capabilities,
        rate_limiter,
        bbr_saturation_rollbacks: Arc::new(AtomicU64::new(0)),
        write_budget: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
    }
}

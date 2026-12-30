//! `EngineSupervisor` bootstrap (`SupervisorConfig`), background wiring, and tiered `4.5s`
//! graceful shutdown (`C2-008`, `C2-012`, `C2-013`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ConfigPort, DatabaseHealthPort, DownloadRepository, EventBus,
    EventLogRepository, FileSinkFactory, PlatformIntegration, SecretStore,
};
use vortex_domain::Clock;
use vortex_error::TraceId;

use crate::actors::PersistenceHandle;
use crate::host_capability::SmartHostProfileCache;
use crate::rate_limiter::HierarchicalRateLimiter;
use crate::scheduler::MultiQueueScheduler;
use crate::worker::{EngineContext, TOTAL_WRITE_PERMITS};

use super::metered::MeteredNetworkWatcher;
use super::reaper::{BackgroundTaskDeps, ReaperActorReg, spawn_background_tasks};
use super::slots::SupervisorInner;
use super::{EngineSupervisor, SupervisorCore};

const SHUTDOWN_PHASE1_GRACEFUL_MS: u64 = 3_500;
const SHUTDOWN_PHASE2_HARD_KILL_MS: u64 = 300;
const SHUTDOWN_PHASE3_PERSISTENCE_MS: u64 = 600;
const SHUTDOWN_WATCHER_JOIN_MS: u64 = 500;

/// Dependency bundle passed to [`EngineSupervisor::start`] (`C2-012`).
pub struct SupervisorConfig {
    /// Network adapter (`HttpByteSource` / `ProtocolRouterByteSource`).
    pub byte_source: Arc<dyn ByteSource>,
    /// Sparse disk sink factory + `VolumeSpaceLedger`.
    pub sink_factory: Arc<dyn FileSinkFactory>,
    /// Persistent download repository.
    pub download_repo: Arc<dyn DownloadRepository>,
    /// Audit event log repository.
    pub event_repo: Arc<dyn EventLogRepository>,
    /// Encrypted credential store (`DPAPI`).
    pub secret_store: Arc<dyn SecretStore>,
    /// OS integration adapter (`MotW`, `IAttachmentExecute`, sleep inhibitor, metered probe).
    pub platform: Arc<dyn PlatformIntegration>,
    /// Hot-reloaded application configuration port.
    pub config_port: Arc<dyn ConfigPort>,
    /// Dual-plane engine event bus.
    pub event_bus: Arc<dyn EventBus>,
    /// Monotonic/wall clock source.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SupervisorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupervisorConfig").finish_non_exhaustive()
    }
}

struct CoreBuildArgs {
    initial_max: usize,
    reaper_tx: mpsc::UnboundedSender<ReaperActorReg>,
    download_repo: Arc<dyn DownloadRepository>,
    event_bus: Arc<dyn EventBus>,
    ctx: EngineContext,
    metered_watcher: Arc<MeteredNetworkWatcher>,
    root_cancel: CancellationToken,
    hard_kill_cancel: CancellationToken,
}

struct EngineRuntimeInit {
    initial_max: usize,
    download_repo: Arc<dyn DownloadRepository>,
    event_bus: Arc<dyn EventBus>,
    ctx: EngineContext,
    metered_watcher: Arc<MeteredNetworkWatcher>,
    rate_limiter: Arc<HierarchicalRateLimiter>,
    config_rx: watch::Receiver<Arc<vortex_application::AppConfig>>,
    persist_join: tokio::task::JoinHandle<()>,
}

fn init_engine_runtime(config: SupervisorConfig) -> EngineRuntimeInit {
    let SupervisorConfig {
        byte_source,
        sink_factory,
        download_repo,
        event_repo,
        secret_store,
        platform,
        config_port,
        event_bus,
        clock,
    } = config;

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
    let host_capabilities = Arc::new(SmartHostProfileCache::new(Arc::clone(&clock)));
    let ctx = EngineContext {
        byte_source,
        sink_factory,
        persistence,
        secret_store,
        platform,
        clock,
        config_rx: config_rx.clone(),
        host_capabilities,
        rate_limiter: Arc::clone(&rate_limiter),
        bbr_saturation_rollbacks: Arc::new(AtomicU64::new(0)),
        write_budget: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
    };

    EngineRuntimeInit {
        initial_max,
        download_repo,
        event_bus,
        ctx,
        metered_watcher,
        rate_limiter,
        config_rx,
        persist_join,
    }
}

impl EngineSupervisor {
    /// Boots the Actor Supervision Tree (`PersistenceActor`, cycle-free `Weak`-held Bulkhead
    /// Reaper, `10 Hz` UI Projection publisher, and Config/Scheduler watcher).
    #[must_use]
    pub fn start(config: SupervisorConfig) -> Arc<Self> {
        let init = init_engine_runtime(config);
        let root_cancel = CancellationToken::new();
        let hard_kill_cancel = CancellationToken::new();
        let (reaper_tx, reaper_rx) = mpsc::unbounded_channel();
        let (reaper_done_tx, reaper_done_rx) = oneshot::channel();
        let core = build_supervisor_core(CoreBuildArgs {
            initial_max: init.initial_max,
            reaper_tx,
            download_repo: init.download_repo,
            event_bus: Arc::clone(&init.event_bus),
            ctx: init.ctx,
            metered_watcher: Arc::clone(&init.metered_watcher),
            root_cancel: root_cancel.clone(),
            hard_kill_cancel: hard_kill_cancel.clone(),
        });
        let bg_joins = spawn_background_tasks(
            &core,
            BackgroundTaskDeps {
                reaper_rx,
                event_bus: init.event_bus,
                rate_limiter: init.rate_limiter,
                config_rx: init.config_rx,
                metered_rx: init.metered_watcher.subscribe(),
                root_cancel,
                hard_kill_cancel,
                reaper_done_tx,
            },
        );
        let bg_aborts = bg_joins
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();

        Arc::new(Self {
            core,
            reaper_done_rx: AsyncMutex::new(Some(reaper_done_rx)),
            persistence_join: AsyncMutex::new(Some(init.persist_join)),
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
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn rate_limiter(&self) -> &Arc<HierarchicalRateLimiter> {
        &self.core.ctx.rate_limiter
    }

    /// Total `BBRv3` `ProbeSaturationRollback` events observed by this supervisor instance.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn bbr_saturation_rollbacks(&self) -> u64 {
        self.core
            .ctx
            .bbr_saturation_rollbacks
            .load(Ordering::Relaxed)
    }

    /// Number of currently live background & actor Tokio tasks owned by this supervisor
    /// (`0` deterministically once `shutdown_gracefully` or `abort_abruptly` returns — `W2-T17`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn live_engine_tasks(&self) -> usize {
        self.core.live_tasks.load(Ordering::Acquire)
            + usize::from(self.persistence_alive.load(Ordering::Acquire))
    }

    /// Aborts all running actor tasks immediately **without** flushing buffers or committing SQLite
    /// checkpoints — used in crash-recovery torture tests (`P1-T20`) to simulate abrupt power loss.
    #[cfg(any(test, feature = "test-utils"))]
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
        self.core.root_cancel.cancel();
        if let Some(mut rx) = self.reaper_done_rx.lock().await.take() {
            let phase1 =
                tokio::time::timeout(Duration::from_millis(SHUTDOWN_PHASE1_GRACEFUL_MS), &mut rx)
                    .await;
            if phase1.is_err() {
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

fn build_supervisor_core(args: CoreBuildArgs) -> Arc<SupervisorCore> {
    Arc::new(SupervisorCore {
        inner: SyncMutex::new(SupervisorInner {
            scheduler: MultiQueueScheduler::new(args.initial_max),
            actors: HashMap::new(),
            waiting: HashMap::new(),
            sleep_guard: None,
            shutting_down: false,
        }),
        reaper_tx: args.reaper_tx,
        download_repo: args.download_repo,
        event_bus: args.event_bus,
        ctx: args.ctx,
        metered_watcher: args.metered_watcher,
        db_health: OnceLock::new(),
        root_cancel: args.root_cancel,
        hard_kill_cancel: args.hard_kill_cancel,
        live_tasks: Arc::new(AtomicUsize::new(0)),
    })
}

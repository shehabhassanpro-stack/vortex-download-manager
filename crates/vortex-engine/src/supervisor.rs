//! `Supervisor` actor orchestration, Bulkhead panic isolation (`JoinError::is_panic`),
//! `<= 10Hz` UI Projection throttling, and `EngineControlPort` implementation (`P1-T18`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use rustc_hash::FxHashMap;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, AppResult, ByteSource, ByteStream, ConfigPort, DownloadRepository, EngineControlPort,
    EventBus, EventLogRepository, FileSinkFactory, PlatformIntegration, PostActionCountdownDto,
    ProgressSnapshotDto, ResourceInfo, SecretStore,
};
use vortex_domain::{
    Clock, Download, DownloadCommand, DownloadId, DownloadState, Priority, Queue, QueueId,
};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::actors::PersistenceHandle;
use crate::host_capability::HostCapabilityCache;
use crate::rate_limiter::HierarchicalRateLimiter;
use crate::scheduler::{MultiQueueScheduler, SubmitDecision};
use crate::worker::{ActorControlMsg, EngineContext, MidCheckpointHook, run_download_actor};

type PreopenedProbe = Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>;
type ActorSpawnMsg = (
    Download,
    PreopenedProbe,
    mpsc::Receiver<ActorControlMsg>,
    watch::Sender<Option<ProgressSnapshotDto>>,
    TraceId,
);

pub(crate) struct ActiveActorEntry {
    pub(crate) ctrl_tx: mpsc::Sender<ActorControlMsg>,
    pub(crate) snapshot_rx: watch::Receiver<Option<ProgressSnapshotDto>>,
}

pub(crate) struct WaitingDownload {
    pub(crate) download: Download,
    pub(crate) preopened_probe: PreopenedProbe,
    pub(crate) trace_id: TraceId,
}

pub(crate) struct SupervisorInner {
    pub(crate) scheduler: MultiQueueScheduler,
    pub(crate) active: FxHashMap<DownloadId, ActiveActorEntry>,
    pub(crate) waiting: FxHashMap<DownloadId, WaitingDownload>,
    pub(crate) sleep_guard: Option<Box<dyn vortex_application::SleepInhibitorGuard>>,
}

/// Top-level Engine Supervisor implementing [`EngineControlPort`] with Bulkhead panic isolation (`ADR-004`).
pub struct EngineSupervisor {
    pub(crate) inner: Arc<AsyncMutex<SupervisorInner>>,
    spawn_tx: mpsc::Sender<ActorSpawnMsg>,
    pub(crate) download_repo: Arc<dyn DownloadRepository>,
    pub(crate) event_bus: Arc<dyn EventBus>,
    pub(crate) ctx: EngineContext,
    root_cancel: CancellationToken,
    hard_kill_cancel: CancellationToken,
    reaper_done_rx: AsyncMutex<Option<oneshot::Receiver<()>>>,
}

impl std::fmt::Debug for EngineSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSupervisor").finish_non_exhaustive()
    }
}

impl EngineSupervisor {
    /// Boots the complete Actor Supervision Tree (`PersistenceActor`, `Supervisor` reaper with
    /// `JoinError::is_panic()` Bulkhead isolation, and `10Hz` UI Projection publisher).
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::needless_pass_by_value
    )]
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
        mid_checkpoint_hook: Option<MidCheckpointHook>,
    ) -> Arc<Self> {
        let (persistence, _persist_join) = PersistenceHandle::spawn(
            Arc::clone(&download_repo),
            event_repo,
            Arc::clone(&event_bus),
        );

        let config_rx = config_port.subscribe();
        let initial_cfg = Arc::clone(&config_rx.borrow());
        let mut limit_cfg_rx = config_rx.clone();

        let host_capabilities = Arc::new(HostCapabilityCache::new(Arc::clone(&clock)));
        let rate_limiter = Arc::new(HierarchicalRateLimiter::new(
            initial_cfg
                .global_speed_limit_bps
                .map(vortex_error::SafeJsUint::get),
            Arc::clone(&clock),
        ));
        let bbr_saturation_rollbacks = Arc::new(AtomicU64::new(0));
        let ctx = EngineContext {
            byte_source,
            sink_factory,
            persistence,
            secret_store,
            platform,
            clock,
            config_rx,
            host_capabilities,
            rate_limiter: Arc::clone(&rate_limiter),
            bbr_saturation_rollbacks,
            mid_checkpoint_hook,
        };

        let inner = Arc::new(AsyncMutex::new(SupervisorInner {
            scheduler: MultiQueueScheduler::new(usize::from(initial_cfg.max_concurrent_downloads)),
            active: FxHashMap::default(),
            waiting: FxHashMap::default(),
            sleep_guard: None,
        }));

        let root_cancel = CancellationToken::new();
        let hard_kill_cancel = CancellationToken::new();
        let (spawn_tx, mut spawn_rx) = mpsc::channel(128);
        let (reaper_done_tx, reaper_done_rx) = oneshot::channel();

        let sup = Arc::new(Self {
            inner: Arc::clone(&inner),
            spawn_tx,
            download_repo,
            event_bus: Arc::clone(&event_bus),
            ctx: ctx.clone(),
            root_cancel: root_cancel.clone(),
            hard_kill_cancel: hard_kill_cancel.clone(),
            reaper_done_rx: AsyncMutex::new(Some(reaper_done_tx_pair_rx(reaper_done_rx))),
        });

        // 1. Spawn Supervised Bulkhead Reaper Loop (`JoinSet<(DownloadId, TraceId)>`)
        let reaper_sup = Arc::clone(&sup);
        let reaper_cancel = root_cancel.clone();
        let reaper_hard_kill = hard_kill_cancel;
        tokio::spawn(async move {
            let mut join_set: JoinSet<(DownloadId, TraceId, AppResult<()>)> = JoinSet::new();
            let mut spawned_handles: FxHashMap<DownloadId, tokio::task::AbortHandle> =
                FxHashMap::default();

            loop {
                tokio::select! {
                    biased;

                    () = reaper_hard_kill.cancelled() => {
                        for (_, h) in spawned_handles.drain() {
                            h.abort();
                        }
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        break;
                    }

                    Some((dl, pre, ctrl_rx, snap_tx, tid)) = spawn_rx.recv() => {
                        let dl_id = dl.id();
                        let actor_ctx = reaper_sup.ctx.clone();
                        let child_cancel = reaper_cancel.child_token();
                        let inner_handle = tokio::spawn(run_download_actor(
                            dl,
                            pre,
                            ctrl_rx,
                            snap_tx,
                            child_cancel,
                            actor_ctx,
                            tid,
                        ));
                        spawned_handles.insert(dl_id, inner_handle.abort_handle());
                        join_set.spawn(async move {
                            // `JoinError::is_panic()` captures any panic inside `run_download_actor`!
                            match inner_handle.await {
                                Ok(res) => (dl_id, tid, res),
                                Err(join_err) if join_err.is_panic() => {
                                    tracing::error!(
                                        error_code = %ErrorCode::BugInternalIsolated,
                                        %tid,
                                        download_id = %dl_id,
                                        "BULKHEAD ISOLATION: Caught panic inside DownloadActor; sibling downloads unaffected"
                                    );
                                    let bug = VortexError::coded(
                                        ErrorCode::BugInternalIsolated,
                                        tid,
                                        "Isolated internal panic inside DownloadActor",
                                    );
                                    (dl_id, tid, Err(bug))
                                }
                                Err(join_err) => {
                                    let bug = VortexError::coded(
                                        ErrorCode::BugInternalIsolated,
                                        tid,
                                        format!("DownloadActor cancelled unexpectedly: {join_err}"),
                                    );
                                    (dl_id, tid, Err(bug))
                                }
                            }
                        });
                    }

                    Some(joined) = join_set.join_next() => {
                        if let Ok((dl_id, tid, outcome)) = joined {
                            spawned_handles.remove(&dl_id);
                            if let Err(err) = &outcome
                                && err.code() == ErrorCode::BugInternalIsolated
                            {
                                // Persist isolated panic failure so UI shows `VTX-BUG-001` on that row alone!
                                if let Ok(Some(mut persisted)) = reaper_sup.download_repo.find(dl_id, tid).await {
                                    let now = reaper_sup.ctx.clock.now_unix_ms();
                                    let api_err = ApiError::new(ErrorCode::BugInternalIsolated, tid)
                                        .with_technical_detail(err.as_api_error().technical_detail());
                                    if let Ok(evs) = persisted.apply(DownloadCommand::Fail { error: api_err }, now, tid) {
                                        let _ = reaper_sup.ctx.persistence.save_and_wait(persisted, evs, tid).await;
                                    }
                                }
                            }
                            reaper_sup.on_actor_exited(dl_id, tid).await;
                        }
                    }

                    () = reaper_cancel.cancelled(), if join_set.is_empty() => {
                        break;
                    }
                }
            }
            let _ = reaper_done_tx.send(());
        });

        // 2. Spawn Throttled `10Hz` (`100ms`) UI Projection Publisher (`§10.2.5`)
        let proj_inner = Arc::clone(&inner);
        let proj_bus = event_bus;
        let proj_cancel = root_cancel.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let batch = collect_snapshots(&proj_inner).await;
                        if !batch.is_empty() {
                            proj_bus.publish(AppEvent::ProgressBatch(batch));
                        }
                    }
                    () = proj_cancel.cancelled() => break,
                }
            }
        });

        // 3. Spawn Live Config Hot-Reload Watcher + 1s MultiQueueScheduler Ticker (`P2-T03` + `P2-T13`)
        let limit_cancel = root_cancel;
        let sched_sup = Arc::clone(&sup);
        tokio::spawn(async move {
            let mut sched_ticker = tokio::time::interval(Duration::from_secs(1));
            sched_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = limit_cancel.cancelled() => break,
                    res = limit_cfg_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let (new_limit, new_max) = {
                            let cfg = limit_cfg_rx.borrow_and_update();
                            (
                                cfg.global_speed_limit_bps
                                    .map(vortex_error::SafeJsUint::get),
                                usize::from(cfg.max_concurrent_downloads),
                            )
                        };
                        rate_limiter.set_global_limit(new_limit);
                        sched_sup.inner.lock().await.scheduler.set_global_max_parallel(new_max);
                        let _ = sched_sup.tick_scheduler(TraceId::new()).await;
                    }
                    _ = sched_ticker.tick() => {
                        let _ = sched_sup.tick_scheduler(TraceId::new()).await;
                    }
                }
            }
        });

        sup
    }

    /// Returns the shared 3-tier [`HierarchicalRateLimiter`] (`Global -> Queue -> Download`).
    #[must_use]
    pub const fn rate_limiter(&self) -> &Arc<HierarchicalRateLimiter> {
        &self.ctx.rate_limiter
    }

    /// Total `BBRv3` `ProbeSaturationRollback` events observed by this supervisor instance.
    #[must_use]
    pub fn bbr_saturation_rollbacks(&self) -> u64 {
        self.ctx.bbr_saturation_rollbacks.load(Ordering::Relaxed)
    }

    pub(crate) async fn spawn_actor_now(
        &self,
        download: Download,
        preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let id = download.id();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let (snap_tx, snap_rx) = watch::channel(None);

        {
            let mut guard = self.inner.lock().await;
            guard.active.insert(
                id,
                ActiveActorEntry {
                    ctrl_tx,
                    snapshot_rx: snap_rx,
                },
            );
            if guard.sleep_guard.is_none() && self.ctx.config_rx.borrow().prevent_sleep_while_active
            {
                guard.sleep_guard = self.ctx.platform.acquire_sleep_inhibitor(trace_id).ok();
            }
        }

        self.spawn_tx
            .send((download, preopened_probe, ctrl_rx, snap_tx, trace_id))
            .await
            .map_err(|_| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "Supervisor spawn channel closed",
                )
            })
    }

    async fn on_actor_exited(&self, finished_id: DownloadId, trace_id: TraceId) {
        self.ctx.rate_limiter.remove_download(finished_id);
        let was_completed = self
            .download_repo
            .find(finished_id, trace_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|dl| matches!(dl.state(), DownloadState::Completed { .. }));
        let now_unix_ms = self.ctx.clock.now_unix_ms();
        let now_mono_ms = self.ctx.clock.monotonic_ms();
        let (metered_hold, _) = self.current_metered_flags();

        let actions = {
            let mut guard = self.inner.lock().await;
            guard.active.remove(&finished_id);
            let acts = guard.scheduler.on_actor_exited(
                finished_id,
                was_completed,
                now_unix_ms,
                now_mono_ms,
                metered_hold,
            );
            if guard.active.is_empty() && acts.to_promote.is_empty() {
                guard.sleep_guard = None; // Release `SetThreadExecutionState` when idle!
            }
            acts
        };

        self.apply_scheduler_actions(actions, trace_id).await;
    }

    /// Aborts all running actor tasks immediately **without** flushing buffers or committing SQLite
    /// checkpoints — used in crash-recovery torture tests (`P1-T20`) to simulate abrupt `SIGKILL` / power loss.
    pub async fn abort_abruptly(&self) {
        self.hard_kill_cancel.cancel();
        self.root_cancel.cancel();
        let rx_opt = self.reaper_done_rx.lock().await.take();
        if let Some(rx) = rx_opt {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
        self.inner.lock().await.sleep_guard = None;
    }
}

const fn reaper_done_tx_pair_rx(rx: oneshot::Receiver<()>) -> oneshot::Receiver<()> {
    rx
}

async fn collect_snapshots(inner: &AsyncMutex<SupervisorInner>) -> Vec<ProgressSnapshotDto> {
    let guard = inner.lock().await;
    let mut out = Vec::with_capacity(guard.active.len());
    for entry in guard.active.values() {
        if let Some(snap) = entry.snapshot_rx.borrow().clone() {
            out.push(snap);
        }
    }
    out
}

#[async_trait]
impl EngineControlPort for EngineSupervisor {
    async fn start_download(
        &self,
        mut download: Download,
        preopened_probe: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.ctx.clock.now_unix_ms();
        let (metered_hold, _) = self.current_metered_flags();
        let (decision, events) = {
            let mut guard = self.inner.lock().await;
            let cfg_max = usize::from(self.ctx.config_rx.borrow().max_concurrent_downloads);
            guard.scheduler.set_global_max_parallel(cfg_max);
            guard.scheduler.submit(
                download.id(),
                download.queue_id(),
                download.priority(),
                now_ms,
                metered_hold,
            )
        };
        for ev in events {
            self.event_bus.publish(ev);
        }

        if decision == SubmitDecision::StartNow {
            self.spawn_actor_now(download, preopened_probe, trace_id)
                .await
        } else {
            download.mark_queued(now_ms);
            self.ctx
                .persistence
                .save_and_wait(download.clone(), vec![], trace_id)
                .await?;
            self.inner.lock().await.waiting.insert(
                download.id(),
                WaitingDownload {
                    download,
                    preopened_probe,
                    trace_id,
                },
            );
            Ok(())
        }
    }

    async fn pause_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.run_pause_download(id, trace_id).await
    }

    async fn pause_all(&self, trace_id: TraceId) -> AppResult<()> {
        let ids: Vec<DownloadId> = {
            let guard = self.inner.lock().await;
            guard
                .active
                .keys()
                .chain(guard.waiting.keys())
                .copied()
                .collect()
        };
        for id in ids {
            let _ = self.pause_download(id, trace_id).await;
        }
        Ok(())
    }

    async fn resume_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        let is_running = self.inner.lock().await.active.contains_key(&id);
        if is_running {
            return Ok(());
        }
        let Some(mut stored) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        let now_ms = self.ctx.clock.now_unix_ms();
        let evs = match stored.state() {
            vortex_domain::DownloadState::Paused { .. } => {
                stored.apply(DownloadCommand::Resume, now_ms, trace_id)?
            }
            vortex_domain::DownloadState::Failed { .. }
            | vortex_domain::DownloadState::Pending
            | vortex_domain::DownloadState::Queued { .. } => {
                stored.apply(DownloadCommand::StartProbe, now_ms, trace_id)?
            }
            _ => vec![],
        };
        self.ctx
            .persistence
            .save_and_wait(stored.clone(), evs, trace_id)
            .await?;
        self.start_download(stored, None, trace_id).await
    }

    async fn cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.run_cancel_download(id, delete_partial_files, trace_id)
            .await
    }

    async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
        collect_snapshots(&self.inner).await
    }

    fn set_download_speed_limit(&self, id: DownloadId, limit_bps: Option<u64>) {
        self.ctx.rate_limiter.set_download_limit(id, limit_bps);
    }

    fn set_queue_speed_limit(&self, queue_id: QueueId, limit_bps: Option<u64>) {
        self.ctx.rate_limiter.set_queue_limit(queue_id, limit_bps);
    }

    async fn sync_queue(&self, queue: Queue, trace_id: TraceId) -> AppResult<()> {
        self.run_sync_queue(queue, trace_id).await
    }

    async fn remove_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<()> {
        self.run_remove_queue(queue_id, trace_id).await
    }

    async fn start_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.run_start_queue(queue_id, trace_id).await
    }

    async fn stop_queue(&self, queue_id: QueueId, trace_id: TraceId) -> AppResult<usize> {
        self.run_stop_queue(queue_id, trace_id).await
    }

    async fn move_download_to_queue(
        &self,
        id: DownloadId,
        new_queue_id: QueueId,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.run_move_download_to_queue(id, new_queue_id, trace_id)
            .await
    }

    async fn set_download_priority(
        &self,
        id: DownloadId,
        priority: Priority,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.run_set_download_priority(id, priority, trace_id).await
    }

    async fn cancel_post_action(&self, queue_id: QueueId, _trace_id: TraceId) -> AppResult<bool> {
        Ok(self.run_cancel_post_action(queue_id).await)
    }

    async fn tick_scheduler(&self, trace_id: TraceId) -> AppResult<()> {
        self.run_tick_scheduler(trace_id).await
    }

    async fn queue_runtime_stats(&self, queue_id: &QueueId) -> (u32, u32, Option<u32>) {
        self.run_queue_runtime_stats(queue_id).await
    }

    async fn active_post_action_countdowns(&self) -> Vec<PostActionCountdownDto> {
        self.run_active_post_action_countdowns().await
    }

    async fn compute_file_hash(
        &self,
        path: &std::path::Path,
        algorithm: vortex_domain::HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        self.ctx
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
        self.ctx
            .sink_factory
            .read_existing_slice(temp_path, meta_path, offset, len, trace_id)
            .await
    }

    async fn shutdown_gracefully(&self, _trace_id: TraceId) -> AppResult<()> {
        self.root_cancel.cancel();
        let rx_opt = self.reaper_done_rx.lock().await.take();
        if let Some(rx) = rx_opt {
            // Enforce strict `<= 5s` Graceful Shutdown budget (`§24.3` & `ADR-017`)!
            let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
        }
        self.inner.lock().await.sleep_guard = None;
        Ok(())
    }
}

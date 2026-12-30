//! Cycle-free `Weak<SupervisorCore>` Bulkhead Reaper, `10 Hz` UI Projection Publisher, and
//! Config/Scheduler watcher tasks (`C2-001`, `C2-005`, `C2-008`).

use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppConfig, AppEvent, AppResult, EventBus};
use vortex_domain::{DownloadCommand, DownloadId};
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

use crate::rate_limiter::HierarchicalRateLimiter;
use crate::scheduler::ActorExitDisposition;

use super::{SupervisorCore, TaskCountGuard};

pub(crate) struct ReaperActorReg {
    pub(crate) download_id: DownloadId,
    pub(crate) trace_id: TraceId,
    pub(crate) handle: tokio::task::JoinHandle<AppResult<ActorExitDisposition>>,
}

pub(crate) struct BackgroundTaskDeps {
    pub(crate) reaper_rx: mpsc::UnboundedReceiver<ReaperActorReg>,
    pub(crate) event_bus: Arc<dyn EventBus>,
    pub(crate) rate_limiter: Arc<HierarchicalRateLimiter>,
    pub(crate) config_rx: watch::Receiver<Arc<AppConfig>>,
    pub(crate) metered_rx: watch::Receiver<bool>,
    pub(crate) root_cancel: CancellationToken,
    pub(crate) hard_kill_cancel: CancellationToken,
    pub(crate) reaper_done_tx: oneshot::Sender<()>,
}

struct ConfigLoopDeps {
    weak_core: Weak<SupervisorCore>,
    rate_limiter: Arc<HierarchicalRateLimiter>,
    limit_cfg_rx: watch::Receiver<Arc<AppConfig>>,
    metered_rx: watch::Receiver<bool>,
    event_rx: broadcast::Receiver<AppEvent>,
    root_cancel: CancellationToken,
    task_guard: TaskCountGuard,
}

pub(crate) fn spawn_reaper_loop(
    weak_core: Weak<SupervisorCore>,
    mut reaper_rx: mpsc::UnboundedReceiver<ReaperActorReg>,
    root_cancel: CancellationToken,
    hard_kill_cancel: CancellationToken,
    reaper_done_tx: oneshot::Sender<()>,
    task_guard: TaskCountGuard,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let mut actor_joins: JoinSet<(DownloadId, TraceId, AppResult<ActorExitDisposition>)> =
            JoinSet::new();
        let mut exit_tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                biased;

                () = hard_kill_cancel.cancelled() => {
                    abort_all_reaper_work(&weak_core, &mut reaper_rx, &mut actor_joins, &mut exit_tasks).await;
                    break;
                }

                Some(reg) = reaper_rx.recv() => {
                    enqueue_actor_monitor(&mut actor_joins, reg);
                }

                Some(joined) = actor_joins.join_next() => {
                    if let Ok((dl_id, tid, outcome)) = joined {
                        let wc = weak_core.clone();
                        exit_tasks.spawn(async move {
                            if let Some(core) = wc.upgrade() {
                                handle_actor_exit(&core, dl_id, tid, outcome).await;
                            }
                        });
                    }
                }

                Some(_) = exit_tasks.join_next() => {}

                () = root_cancel.cancelled(), if actor_joins.is_empty() && exit_tasks.is_empty() => {
                    if !drain_pending_registrations(&mut reaper_rx, &mut actor_joins) {
                        break;
                    }
                }
            }
        }
        let _ = reaper_done_tx.send(());
    })
}

fn enqueue_actor_monitor(
    actor_joins: &mut JoinSet<(DownloadId, TraceId, AppResult<ActorExitDisposition>)>,
    reg: ReaperActorReg,
) {
    let ReaperActorReg {
        download_id,
        trace_id,
        handle,
    } = reg;
    actor_joins.spawn(async move {
        match handle.await {
            Ok(res) => (download_id, trace_id, res),
            Err(join_err) if join_err.is_panic() => {
                tracing::error!(
                    error_code = %ErrorCode::BugInternalIsolated,
                    %trace_id,
                    download_id = %download_id,
                    "BULKHEAD ISOLATION: Caught panic inside DownloadActor; sibling downloads unaffected"
                );
                let bug = VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "Isolated internal panic inside DownloadActor",
                );
                (download_id, trace_id, Err(bug))
            }
            Err(join_err) => {
                let bug = VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("DownloadActor cancelled unexpectedly: {join_err}"),
                );
                (download_id, trace_id, Err(bug))
            }
        }
    });
}

fn drain_pending_registrations(
    reaper_rx: &mut mpsc::UnboundedReceiver<ReaperActorReg>,
    actor_joins: &mut JoinSet<(DownloadId, TraceId, AppResult<ActorExitDisposition>)>,
) -> bool {
    let mut found = false;
    while let Ok(reg) = reaper_rx.try_recv() {
        enqueue_actor_monitor(actor_joins, reg);
        found = true;
    }
    found
}

async fn abort_all_reaper_work(
    weak_core: &Weak<SupervisorCore>,
    reaper_rx: &mut mpsc::UnboundedReceiver<ReaperActorReg>,
    actor_joins: &mut JoinSet<(DownloadId, TraceId, AppResult<ActorExitDisposition>)>,
    exit_tasks: &mut JoinSet<()>,
) {
    if let Some(core) = weak_core.upgrade() {
        let mut guard = core.lock_inner();
        for (_, slot) in guard.actors.drain() {
            slot.cancel_token().cancel();
            slot.abort_if_active();
            slot.done_notify().notify_waiters();
        }
        guard.sleep_guard = None;
    }
    while let Ok(reg) = reaper_rx.try_recv() {
        reg.handle.abort();
    }
    actor_joins.abort_all();
    exit_tasks.abort_all();
    while actor_joins.join_next().await.is_some() {}
    while exit_tasks.join_next().await.is_some() {}
}

async fn handle_actor_exit(
    core: &Arc<SupervisorCore>,
    finished_id: DownloadId,
    trace_id: TraceId,
    outcome: AppResult<ActorExitDisposition>,
) {
    // C2-012: Actor returns its exact terminal/intermediate `ActorExitDisposition` directly,
    // avoiding a redundant SQLite `download_repo.find` round-trip on every normal exit.
    let disposition = match outcome {
        Ok(disp) => disp,
        Err(err) => {
            if err.code() == ErrorCode::BugInternalIsolated
                && let Ok(Some(mut persisted)) =
                    core.download_repo.find(finished_id, trace_id).await
            {
                let now = core.ctx.clock.now_unix_ms();
                let api_err = ApiError::new(ErrorCode::BugInternalIsolated, trace_id)
                    .with_technical_detail(err.as_api_error().technical_detail());
                if let Ok(evs) =
                    persisted.apply(DownloadCommand::Fail { error: api_err }, now, trace_id)
                {
                    let _ = core
                        .ctx
                        .persistence
                        .save_and_wait(persisted, evs, trace_id)
                        .await;
                }
            }
            ActorExitDisposition::FailedOrAttention
        }
    };

    // C2-005: Preserve per-download speed caps across Pause / Hold / Retry; purge ONLY on
    // terminal completion (and Cancel / Delete)!
    if disposition == ActorExitDisposition::Completed {
        core.ctx.rate_limiter.purge_download_state(finished_id);
    }

    let now_unix_ms = core.ctx.clock.now_unix_ms();
    let now_mono_ms = core.ctx.clock.monotonic_ms();
    let (metered_hold, _) = core.current_metered_flags();

    let (actions, reserved_promotions) = {
        let mut guard = core.lock_inner();
        if let Some(slot) = guard.actors.remove(&finished_id) {
            slot.done_notify().notify_waiters();
        }
        let mut acts = guard.scheduler.on_actor_exited_with_disposition(
            finished_id,
            disposition,
            now_unix_ms,
            now_mono_ms,
            metered_hold,
        );
        let to_promote = std::mem::take(&mut acts.to_promote);
        let reserved = core.reserve_promoted_slots(&mut guard, to_promote);
        if guard.actors.is_empty() && reserved.is_empty() {
            guard.maybe_release_sleep_guard();
        }
        (acts, reserved)
    };

    core.apply_scheduler_actions_with_promotions(actions, reserved_promotions, trace_id)
        .await;
}

pub(crate) fn spawn_projection_loop(
    weak_core: Weak<SupervisorCore>,
    event_bus: Arc<dyn EventBus>,
    root_cancel: CancellationToken,
    task_guard: TaskCountGuard,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = root_cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let Some(core) = weak_core.upgrade() else {
                        break;
                    };
                    let batch = core.collect_snapshots();
                    if !batch.is_empty() {
                        event_bus.publish(AppEvent::ProgressBatch(batch));
                    }
                }
            }
        }
    })
}

async fn apply_live_config_reload(
    weak_core: &Weak<SupervisorCore>,
    rate_limiter: &HierarchicalRateLimiter,
    limit_cfg_rx: &mut watch::Receiver<Arc<AppConfig>>,
) -> bool {
    let Some(core) = weak_core.upgrade() else {
        return false;
    };
    let (new_limit, new_max, pause_metered) = {
        let cfg = limit_cfg_rx.borrow_and_update();
        (
            cfg.global_speed_limit_bps
                .map(vortex_error::SafeJsUint::get),
            usize::from(cfg.max_concurrent_downloads),
            cfg.pause_on_metered_network,
        )
    };
    rate_limiter.set_global_limit(new_limit);
    core.metered_watcher.set_enabled(pause_metered);
    core.lock_inner().scheduler.set_global_max_parallel(new_max);
    let _ = core.run_tick_scheduler_cached(TraceId::new()).await;
    true
}

fn spawn_config_scheduler_loop(deps: ConfigLoopDeps) -> tokio::task::JoinHandle<()> {
    let ConfigLoopDeps {
        weak_core,
        rate_limiter,
        mut limit_cfg_rx,
        mut metered_rx,
        mut event_rx,
        root_cancel,
        task_guard,
    } = deps;
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let mut sched_ticker = tokio::time::interval(Duration::from_secs(1));
        sched_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (mut cfg_closed, mut metered_closed, mut events_closed) = (false, false, false);

        loop {
            tokio::select! {
                biased;
                () = root_cancel.cancelled() => break,
                res = limit_cfg_rx.changed(), if !cfg_closed => {
                    if res.is_err() {
                        cfg_closed = true;
                        continue;
                    }
                    if !apply_live_config_reload(&weak_core, &rate_limiter, &mut limit_cfg_rx).await {
                        break;
                    }
                }
                res = metered_rx.changed(), if !metered_closed => {
                    if res.is_err() {
                        metered_closed = true;
                        continue;
                    }
                    let _ = metered_rx.borrow_and_update();
                    let Some(core) = weak_core.upgrade() else { break };
                    let _ = core.run_tick_scheduler_cached(TraceId::new()).await;
                }
                res = event_rx.recv(), if !events_closed => {
                    match res {
                        Ok(AppEvent::LowDiskSpace { free_bytes, .. }) => {
                            let Some(core) = weak_core.upgrade() else { break };
                            tracing::warn!(
                                free_bytes,
                                "LowDiskSpace event received; auto-pausing active downloads cleanly"
                            );
                            let _ = core.run_pause_all(TraceId::new()).await;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => events_closed = true,
                    }
                }
                _ = sched_ticker.tick() => {
                    let Some(core) = weak_core.upgrade() else { break };
                    // Lock-free cached metered read (`0` COM calls on Tokio worker threads — `C2-017`).
                    let _ = core.run_tick_scheduler_cached(TraceId::new()).await;
                }
            }
        }
    })
}

pub(crate) fn spawn_background_tasks(
    core: &Arc<SupervisorCore>,
    deps: BackgroundTaskDeps,
) -> Vec<tokio::task::JoinHandle<()>> {
    let BackgroundTaskDeps {
        reaper_rx,
        event_bus,
        rate_limiter,
        config_rx,
        metered_rx,
        root_cancel,
        hard_kill_cancel,
        reaper_done_tx,
    } = deps;
    let event_rx = event_bus.subscribe();
    vec![
        spawn_reaper_loop(
            Arc::downgrade(core),
            reaper_rx,
            root_cancel.clone(),
            hard_kill_cancel,
            reaper_done_tx,
            core.track_task(),
        ),
        spawn_projection_loop(
            Arc::downgrade(core),
            event_bus,
            root_cancel.clone(),
            core.track_task(),
        ),
        spawn_config_scheduler_loop(ConfigLoopDeps {
            weak_core: Arc::downgrade(core),
            rate_limiter,
            limit_cfg_rx: config_rx,
            metered_rx,
            event_rx,
            root_cancel,
            task_guard: core.track_task(),
        }),
    ]
}

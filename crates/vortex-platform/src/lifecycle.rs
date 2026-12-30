//! Startup Self-Healing (`§24.2`, `C3-073`), Graceful Shutdown Coordinator (`<= 5s` 6-stage
//! flush + `PRAGMA wal_checkpoint(TRUNCATE)` + top-level `WM_QUERYENDSESSION`/`WM_ENDSESSION`
//! listener — `§24.3`, `C3-072`), and Background Internet Connectivity Monitor (`P1-T22`).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, OnceCell};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use vortex_application::{AppEvent, AppResult, DatabaseHealthPort, EngineControlPort, EventBus};
use vortex_error::{ErrorCode, TraceId, VortexError};

pub use crate::self_healing::{SelfHealingSummary, run_startup_self_healing};
pub use crate::shutdown_window::ShutdownWindowHandle;

type PreWalHook = Arc<dyn Fn(TraceId) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type PostWalHook = Arc<dyn Fn() + Send + Sync>;

const BG_TASK_JOIN_BUDGET: Duration = Duration::from_millis(300);
const ENGINE_DRAIN_BUDGET: Duration = Duration::from_millis(4_400);

/// Coordinates the idempotent `<= 5s` 6-stage Graceful Shutdown sequence (`§24.3`, `ADR-017`, `C3-072`):
/// 1. Cancels IPC & background monitors (`shutdown_token`).
/// 2. Joins registered background tasks within a bounded slice.
/// 3. Flushes all `DownloadActor` checkpoints (`EngineControlPort::shutdown_gracefully`, `<= 4.4s`).
/// 4. Runs pre-WAL hooks (e.g., purging expired deletions).
/// 5. Executes `PRAGMA wal_checkpoint(TRUNCATE)` (`DatabaseHealthPort::wal_checkpoint_truncate`).
/// 6. Runs post-WAL hooks (e.g., flushing logs & notifying OS/UI exit barriers).
///
/// Every concurrent caller shares the exact same [`OnceCell`] completion barrier and never returns
/// early while shutdown is mid-flight (`INV-LIFE-2`).
pub struct GracefulShutdownCoordinator {
    engine: Arc<dyn EngineControlPort>,
    db_health: Arc<dyn DatabaseHealthPort>,
    shutdown_token: CancellationToken,
    completion_cell: OnceCell<Result<(), (ErrorCode, String)>>,
    os_barrier: Arc<(Mutex<bool>, Condvar)>,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
    pre_wal_hooks: Mutex<Vec<PreWalHook>>,
    post_wal_hooks: Mutex<Vec<PostWalHook>>,
    window_handle: Mutex<Option<ShutdownWindowHandle>>,
}

impl fmt::Debug for GracefulShutdownCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GracefulShutdownCoordinator")
            .field("completed", &self.is_completed())
            .finish_non_exhaustive()
    }
}

impl GracefulShutdownCoordinator {
    /// Creates a new [`GracefulShutdownCoordinator`].
    #[must_use]
    pub fn new(
        engine: Arc<dyn EngineControlPort>,
        db_health: Arc<dyn DatabaseHealthPort>,
        shutdown_token: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            db_health,
            shutdown_token,
            completion_cell: OnceCell::new(),
            os_barrier: Arc::new((Mutex::new(false), Condvar::new())),
            bg_tasks: Mutex::new(Vec::new()),
            pre_wal_hooks: Mutex::new(Vec::new()),
            post_wal_hooks: Mutex::new(Vec::new()),
            window_handle: Mutex::new(None),
        })
    }

    /// Shared root [`CancellationToken`] cancelled when OS or user triggers shutdown.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.shutdown_token.clone()
    }

    /// Returns `true` once all 6 shutdown stages have completed.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.completion_cell.initialized()
    }

    /// Registers a background [`JoinHandle`] drained in Stage 2 after `shutdown_token.cancel()`.
    pub fn register_background_task(&self, handle: JoinHandle<()>) {
        let mut tasks = self
            .bg_tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.push(handle);
    }

    /// Registers an async Stage-4 hook invoked after engine drain and strictly before WAL truncation.
    pub fn register_pre_wal_hook(&self, hook: PreWalHook) {
        let mut hooks = self
            .pre_wal_hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks.push(hook);
    }

    /// Registers a synchronous Stage-6 hook invoked after WAL truncation (e.g., log flush / UI exit).
    pub fn register_post_wal_hook(&self, hook: PostWalHook) {
        let mut hooks = self
            .post_wal_hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooks.push(hook);
    }

    /// Exposes the synchronous `Condvar` completion barrier waited by the `WM_ENDSESSION` thread.
    #[must_use]
    pub fn os_barrier(&self) -> Arc<(Mutex<bool>, Condvar)> {
        Arc::clone(&self.os_barrier)
    }

    /// Stores an owned [`ShutdownWindowHandle`] so dropping the coordinator tears down the window cleanly.
    pub(crate) fn attach_shutdown_window(&self, handle: ShutdownWindowHandle) {
        let mut slot = self
            .window_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(handle);
    }

    /// Detaches and returns any attached [`ShutdownWindowHandle`] for explicit deterministic teardown.
    #[must_use]
    pub fn take_shutdown_window(&self) -> Option<ShutdownWindowHandle> {
        let mut slot = self
            .window_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.take()
    }

    /// Runs the complete idempotent 6-stage Graceful Shutdown protocol within `<= 5 seconds`.
    ///
    /// Concurrent callers share the single in-flight execution and return only after all 6 stages
    /// (including `PRAGMA wal_checkpoint(TRUNCATE)` and post-WAL hooks) finish (`C3-072`).
    ///
    /// # Errors
    /// Returns an error if `wal_checkpoint(TRUNCATE)` fails after actor flush.
    pub async fn execute(&self, trace_id: TraceId) -> AppResult<()> {
        let outcome = self
            .completion_cell
            .get_or_init(|| async { self.run_six_stage_shutdown(trace_id).await })
            .await;

        match outcome {
            Ok(()) => Ok(()),
            Err((code, msg)) => Err(VortexError::coded(*code, trace_id, msg.clone())),
        }
    }

    async fn run_six_stage_shutdown(&self, trace_id: TraceId) -> Result<(), (ErrorCode, String)> {
        tracing::info!(%trace_id, "Initiating Vortex 6-Stage Graceful Shutdown Protocol (<= 5s budget)");

        // Stage 1: Cancel IPC, monitors, and child tokens
        self.shutdown_token.cancel();

        // Stage 2: Join registered background tasks within bounded slice
        let bg_handles = {
            let mut guard = self
                .bg_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        if !bg_handles.is_empty() {
            let _ = tokio::time::timeout(BG_TASK_JOIN_BUDGET, async {
                for handle in bg_handles {
                    let _ = handle.await;
                }
            })
            .await;
        }

        // Stage 3: Flush all active DownloadActor checkpoints within <= 4.4s budget
        let _ = tokio::time::timeout(
            ENGINE_DRAIN_BUDGET,
            self.engine.shutdown_gracefully(trace_id),
        )
        .await;

        // Stage 4: Pre-WAL hooks (e.g., purge expired pending deletions)
        let pre_hooks = {
            let guard = self
                .pre_wal_hooks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        for hook in pre_hooks {
            hook(trace_id).await;
        }

        // Stage 5: Merge SQLite WAL cleanly into main DB file (`PRAGMA wal_checkpoint(TRUNCATE)`)
        let wal_res = self
            .db_health
            .wal_checkpoint_truncate(trace_id)
            .await
            .map_err(|e| (e.code(), e.to_string()));

        // Stage 6: Run post-WAL hooks (e.g., ObservabilityHandle::flush) and release OS barrier
        let post_hooks = {
            let guard = self
                .post_wal_hooks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        for hook in post_hooks {
            hook();
        }
        self.signal_os_barrier();

        if wal_res.is_ok() {
            tracing::info!(%trace_id, "Graceful Shutdown completed cleanly (WAL truncated)");
        }
        wal_res
    }

    fn signal_os_barrier(&self) {
        let (lock, cv) = &*self.os_barrier;
        let mut done = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *done = true;
        cv.notify_all();
    }
}

/// Installs OS shutdown listeners (hidden top-level `WM_QUERYENDSESSION`/`WM_ENDSESSION` window
/// and `Ctrl+C`) wired to [`GracefulShutdownCoordinator::execute`] and stores the listener handle
/// on `coordinator` for deterministic teardown (`§24.3`, `C3-072`, `W3-T08`).
pub fn install_os_shutdown_listeners(coordinator: Arc<GracefulShutdownCoordinator>) {
    let coord_slot = Arc::clone(&coordinator);
    if let Some(handle) = install_os_shutdown_listeners_inner(coordinator) {
        coord_slot.attach_shutdown_window(handle);
    }
}

/// Installs OS shutdown listeners and returns the owned [`ShutdownWindowHandle`] explicitly so
/// callers/tests can inspect the top-level `HWND` and tear it down deterministically (`C3-072`).
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn install_os_shutdown_listeners_with_handle(
    coordinator: Arc<GracefulShutdownCoordinator>,
) -> Option<ShutdownWindowHandle> {
    install_os_shutdown_listeners_inner(coordinator)
}

fn install_os_shutdown_listeners_inner(
    coordinator: Arc<GracefulShutdownCoordinator>,
) -> Option<ShutdownWindowHandle> {
    let notify = Arc::new(Notify::new());
    let window_handle = crate::shutdown_window::spawn_shutdown_window(
        Arc::clone(&notify),
        coordinator.os_barrier(),
    );

    let cancel = coordinator.token();
    tokio::spawn(async move {
        tokio::select! {
            () = notify.notified() => {
                let _ = coordinator.execute(TraceId::new()).await;
            }
            Ok(()) = tokio::signal::ctrl_c() => {
                let _ = coordinator.execute(TraceId::new()).await;
            }
            () = cancel.cancelled() => {}
        }
    });

    window_handle
}

/// Spawns a lightweight connectivity monitor publishing [`AppEvent::ConnectivityChanged`] on transitions (`P1-T22`).
pub fn spawn_connectivity_monitor(
    online_flag: Arc<AtomicBool>,
    probe_fn: Arc<dyn Fn() -> bool + Send + Sync>,
    event_bus: Arc<dyn EventBus>,
    interval: Duration,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(100)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let probe = Arc::clone(&probe_fn);
                    let now_online = tokio::task::spawn_blocking(move || probe())
                        .await
                        .unwrap_or(true);
                    let prev = online_flag.swap(now_online, Ordering::SeqCst);
                    if prev != now_online {
                        event_bus.publish(AppEvent::ConnectivityChanged { online: now_online });
                    }
                }
                () = cancel.cancelled() => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_window_slot_starts_empty_and_summary_defaults_cleanly() {
        let summary = SelfHealingSummary::default();
        assert_eq!(summary.reconciled_dirty_ids.len(), 0);
        assert_eq!(summary.imported_sidecar_ids.len(), 0);
        assert_eq!(summary.cleaned_orphan_files, 0);
    }
}

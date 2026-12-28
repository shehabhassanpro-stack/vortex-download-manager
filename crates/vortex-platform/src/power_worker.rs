//! Dedicated `vortex-win32-power` OS worker thread for reference-counted, thread-affine
//! `SetThreadExecutionState` sleep inhibition (`C3-070`, `BP02 §2.6.3`, `W3-T07`).
//!
//! `SetThreadExecutionState` tracks state strictly per OS thread; running every `0 -> 1`
//! (`ES_CONTINUOUS | ES_SYSTEM_REQUIRED`) and `1 -> 0` (`ES_CONTINUOUS`) transition on one
//! dedicated thread eliminates Tokio worker thread pollution and permanently stuck sleep locks.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle, ThreadId};

use vortex_application::{AppResult, SleepInhibitorGuard};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Win32 `ES_CONTINUOUS` execution state flag (`0x8000_0000`).
pub const ES_CONTINUOUS_FLAG: u32 = 0x8000_0000;
/// Win32 `ES_SYSTEM_REQUIRED` execution state flag (`0x0000_0001`).
pub const ES_SYSTEM_REQUIRED_FLAG: u32 = 0x0000_0001;

type StateExecutor = Box<dyn FnMut(u32) -> u32 + Send + 'static>;

enum PowerCmd {
    Acquire(mpsc::SyncSender<()>),
    Release,
    SyncBarrier(mpsc::SyncSender<()>),
    Shutdown,
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn apply_win32_execution_state(flags: u32) -> u32 {
    use windows_sys::Win32::System::Power::SetThreadExecutionState;

    // SAFETY: `SetThreadExecutionState` takes only a `u32` bitmask, mutates only the calling
    // dedicated `vortex-win32-power` OS thread's execution-state mask, and dereferences no pointers.
    unsafe { SetThreadExecutionState(flags) }
}

#[cfg(not(windows))]
fn apply_win32_execution_state(flags: u32) -> u32 {
    flags
}

struct PowerWorkerInner {
    tx: mpsc::Sender<PowerCmd>,
    active_leases: Arc<AtomicUsize>,
    worker_tid: ThreadId,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for PowerWorkerInner {
    fn drop(&mut self) {
        let _ = self.tx.send(PowerCmd::Shutdown);
        if let Ok(mut slot) = self.join_handle.lock()
            && let Some(handle) = slot.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

/// Owns the dedicated `vortex-win32-power` OS thread servicing all [`WindowsSleepGuard`] leases (`C3-070`).
#[derive(Clone)]
pub struct PowerExecutionWorker {
    inner: Arc<PowerWorkerInner>,
}

impl fmt::Debug for PowerExecutionWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerExecutionWorker")
            .field("active_leases", &self.active_leases())
            .field("worker_tid", &self.inner.worker_tid)
            .finish()
    }
}

impl PowerExecutionWorker {
    /// Spawns a production `vortex-win32-power` OS worker executing real `SetThreadExecutionState`.
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if spawning the dedicated OS thread fails.
    pub fn spawn(trace_id: TraceId) -> AppResult<Self> {
        Self::spawn_with_executor(Box::new(apply_win32_execution_state), trace_id)
    }

    /// Spawns a `vortex-win32-power` OS worker with a custom execution-state callback for deterministic tests (`W3-T07`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if spawning the dedicated OS thread fails.
    pub fn spawn_with_executor<F>(executor: F, trace_id: TraceId) -> AppResult<Self>
    where
        F: FnMut(u32) -> u32 + Send + 'static,
    {
        Self::spawn_boxed(Box::new(executor), trace_id)
    }

    fn spawn_boxed(mut executor: StateExecutor, trace_id: TraceId) -> AppResult<Self> {
        let (tx, rx) = mpsc::channel::<PowerCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<ThreadId>(1);
        let active_leases = Arc::new(AtomicUsize::new(0));
        let active_clone = Arc::clone(&active_leases);

        let handle = thread::Builder::new()
            .name("vortex-win32-power".to_owned())
            .spawn(move || {
                let _ = ready_tx.send(thread::current().id());
                run_power_worker_loop(&rx, &active_clone, &mut *executor);
            })
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Failed spawning vortex-win32-power thread: {e}"),
                )
            })?;

        let worker_tid = ready_rx.recv().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-power thread exited before initialization",
            )
        })?;

        Ok(Self {
            inner: Arc::new(PowerWorkerInner {
                tx,
                active_leases,
                worker_tid,
                join_handle: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Acquires a reference-counted [`WindowsSleepGuard`], synchronously transitioning `0 -> 1` on
    /// `vortex-win32-power` before returning (`C3-070`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if the power worker thread has shut down.
    pub fn acquire_guard(&self, trace_id: TraceId) -> AppResult<WindowsSleepGuard> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.inner.tx.send(PowerCmd::Acquire(ack_tx)).map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-power command channel closed",
            )
        })?;
        ack_rx.recv().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-power failed acknowledging sleep guard acquisition",
            )
        })?;
        Ok(WindowsSleepGuard {
            inner: Arc::clone(&self.inner),
            released: false,
        })
    }

    /// Current active sleep-inhibitor lease reference count.
    #[must_use]
    pub fn active_leases(&self) -> usize {
        self.inner.active_leases.load(Ordering::Acquire)
    }

    /// OS [`ThreadId`] of the single dedicated `vortex-win32-power` worker thread.
    #[must_use]
    pub fn worker_thread_id(&self) -> ThreadId {
        self.inner.worker_tid
    }

    /// Synchronously waits until all queued `Acquire`/`Release` transitions have executed on `vortex-win32-power`.
    pub fn flush_barrier(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.inner.tx.send(PowerCmd::SyncBarrier(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

fn run_power_worker_loop(
    rx: &mpsc::Receiver<PowerCmd>,
    active_mirror: &AtomicUsize,
    executor: &mut dyn FnMut(u32) -> u32,
) {
    let mut active_count = 0_usize;
    while let Ok(cmd) = rx.recv() {
        match cmd {
            PowerCmd::Acquire(ack) => {
                if active_count == 0 {
                    let _ = executor(ES_CONTINUOUS_FLAG | ES_SYSTEM_REQUIRED_FLAG);
                }
                active_count = active_count.saturating_add(1);
                active_mirror.store(active_count, Ordering::Release);
                let _ = ack.send(());
            }
            PowerCmd::Release => {
                if active_count > 0 {
                    active_count -= 1;
                    active_mirror.store(active_count, Ordering::Release);
                    if active_count == 0 {
                        let _ = executor(ES_CONTINUOUS_FLAG);
                    }
                }
            }
            PowerCmd::SyncBarrier(ack) => {
                let _ = ack.send(());
            }
            PowerCmd::Shutdown => break,
        }
    }
    if active_count > 0 {
        active_mirror.store(0, Ordering::Release);
        let _ = executor(ES_CONTINUOUS_FLAG);
    }
}

fn global_fallback_power_worker() -> Option<&'static PowerExecutionWorker> {
    static WORKER: OnceLock<PowerExecutionWorker> = OnceLock::new();
    if let Some(existing) = WORKER.get() {
        return Some(existing);
    }
    let spawned = PowerExecutionWorker::spawn(TraceId::from_unix_ms(0)).ok()?;
    let _ = WORKER.set(spawned);
    WORKER.get()
}

/// Thread-safe RAII sleep-prevention lease backed by [`PowerExecutionWorker`] (`C3-070`, `§24.3`).
///
/// May be acquired on any thread and dropped on any other thread without polluting Tokio worker
/// threads: every `SetThreadExecutionState` transition executes strictly on `vortex-win32-power`.
pub struct WindowsSleepGuard {
    inner: Arc<PowerWorkerInner>,
    released: bool,
}

impl fmt::Debug for WindowsSleepGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsSleepGuard")
            .field("released", &self.released)
            .field("worker_tid", &self.inner.worker_tid)
            .finish()
    }
}

impl WindowsSleepGuard {
    /// Acquires a sleep-inhibitor lease from the process-wide `vortex-win32-power` worker.
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if the dedicated power worker could not be initialized.
    pub fn try_acquire(trace_id: TraceId) -> AppResult<Self> {
        let Some(worker) = global_fallback_power_worker() else {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "Failed initializing vortex-win32-power worker",
            ));
        };
        worker.acquire_guard(trace_id)
    }
}

impl Drop for WindowsSleepGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            let _ = self.inner.tx.send(PowerCmd::Release);
        }
    }
}

impl SleepInhibitorGuard for WindowsSleepGuard {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn w3_t07_cross_thread_acquire_and_drop_executes_exclusively_on_single_power_thread() {
        let trace = TraceId::new();
        let transitions: Arc<Mutex<Vec<(ThreadId, u32)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&transitions);
        let worker = PowerExecutionWorker::spawn_with_executor(
            move |flags| {
                sink.lock().unwrap().push((thread::current().id(), flags));
                flags
            },
            trace,
        )
        .unwrap();

        let expected_tid = worker.worker_thread_id();
        assert_ne!(expected_tid, thread::current().id());

        // Acquire `guard_a` on OS Thread 1
        let w1 = worker.clone();
        let guard_a = thread::spawn(move || w1.acquire_guard(TraceId::new()).unwrap())
            .join()
            .unwrap();
        assert_eq!(worker.active_leases(), 1);

        // Acquire `guard_b` on OS Thread 2
        let w2 = worker.clone();
        let guard_b = thread::spawn(move || w2.acquire_guard(TraceId::new()).unwrap())
            .join()
            .unwrap();
        assert_eq!(worker.active_leases(), 2);

        // Drop `guard_a` on OS Thread 3 -> refcount stays 1, ES_SYSTEM_REQUIRED stays active!
        thread::spawn(move || drop(guard_a)).join().unwrap();
        worker.flush_barrier();
        assert_eq!(worker.active_leases(), 1);
        assert_eq!(transitions.lock().unwrap().len(), 1);

        // Drop `guard_b` on OS Thread 4 -> refcount hits 0, clears back to ES_CONTINUOUS!
        thread::spawn(move || drop(guard_b)).join().unwrap();
        worker.flush_barrier();
        assert_eq!(worker.active_leases(), 0);

        let recorded = transitions.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                (expected_tid, ES_CONTINUOUS_FLAG | ES_SYSTEM_REQUIRED_FLAG),
                (expected_tid, ES_CONTINUOUS_FLAG),
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn c3_070_real_sleep_guard_never_pollutes_caller_thread_execution_state() {
        use windows_sys::Win32::System::Power::{
            ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
        };

        let trace = TraceId::new();
        let worker = PowerExecutionWorker::spawn(trace).unwrap();
        let w_clone = worker.clone();

        let prev_on_caller = thread::spawn(move || {
            // Reset this fresh thread's baseline state to ES_CONTINUOUS
            // SAFETY: Resets fresh test thread execution-state mask to `ES_CONTINUOUS`.
            let _ = unsafe { SetThreadExecutionState(ES_CONTINUOUS) };

            let guard = w_clone.acquire_guard(trace).unwrap();
            // Drop guard on a DIFFERENT thread
            thread::spawn(move || drop(guard)).join().unwrap();
            w_clone.flush_barrier();

            // Query caller thread's execution state by setting `ES_CONTINUOUS` and reading prior mask
            // SAFETY: Reads and resets fresh test thread's previous execution-state bitmask.
            unsafe { SetThreadExecutionState(ES_CONTINUOUS) }
        })
        .join()
        .unwrap();

        assert_eq!(
            prev_on_caller & ES_SYSTEM_REQUIRED,
            0,
            "Caller thread must NEVER have ES_SYSTEM_REQUIRED set by WindowsSleepGuard"
        );
    }
}

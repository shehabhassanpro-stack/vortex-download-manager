//! Dedicated `vortex-win32-mta` OS watcher thread publishing metered-network and connectivity state
//! via lock-free `tokio::sync::watch` channels (`C3-075`, `C4-005`, `W3-T10`).

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::Duration;

use tokio::sync::watch;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::power_com::NLM_CONNECTIVITY_IPV4_INTERNET;
#[cfg(windows)]
use super::power_com::win_com::{
    ComApartmentGuard, NetworkCostManagerComPtr, NetworkListManagerComPtr,
};

/// Default polling cadence on the dedicated `vortex-win32-mta` watcher thread (`3s`).
pub(crate) const MTA_METERED_POLL_INTERVAL: Duration = Duration::from_secs(3);

struct MtaControlState {
    shutdown: bool,
    refresh_seq: u64,
}

struct MtaWorkerInner {
    rx: watch::Receiver<bool>,
    connectivity_rx: watch::Receiver<u32>,
    control: Arc<(Mutex<MtaControlState>, Condvar)>,
    worker_tid: ThreadId,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for MtaWorkerInner {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.control;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.shutdown = true;
            cv.notify_all();
        }
        if let Ok(mut slot) = self.join_handle.lock()
            && let Some(handle) = slot.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

/// Dedicated `vortex-win32-mta` OS thread polling `INetworkCostManager::GetCost` every `3s` and
/// publishing metered state via lock-free [`watch::Receiver<bool>`] (`C3-075`, `C2-017`, `W3-T10`).
#[derive(Clone)]
pub(crate) struct MtaNetworkCostWorker {
    inner: Arc<MtaWorkerInner>,
}

impl fmt::Debug for MtaNetworkCostWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtaNetworkCostWorker")
            .field("metered", &self.is_metered())
            .field("worker_tid", &self.inner.worker_tid)
            .finish()
    }
}

impl MtaNetworkCostWorker {
    /// Spawns the dedicated `vortex-win32-mta` watcher thread with cached `INetworkCostManager`.
    pub(crate) fn spawn(poll_interval: Duration, trace_id: TraceId) -> AppResult<Self> {
        let interval = poll_interval.max(Duration::from_millis(50));
        let (tx, rx) = watch::channel(false);
        let (conn_tx, connectivity_rx) = watch::channel(NLM_CONNECTIVITY_IPV4_INTERNET);
        let control = Arc::new((
            Mutex::new(MtaControlState {
                shutdown: false,
                refresh_seq: 0,
            }),
            Condvar::new(),
        ));
        let control_bg = Arc::clone(&control);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<ThreadId>(1);

        let handle = thread::Builder::new()
            .name("vortex-win32-mta".to_owned())
            .spawn(move || {
                run_mta_watcher_loop(&tx, &conn_tx, &control_bg, interval, &ready_tx);
            })
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Failed spawning vortex-win32-mta thread: {e}"),
                )
            })?;

        let worker_tid = ready_rx.recv().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-mta thread exited before initialization",
            )
        })?;

        Ok(Self {
            inner: Arc::new(MtaWorkerInner {
                rx,
                connectivity_rx,
                control,
                worker_tid,
                join_handle: Mutex::new(Some(handle)),
            }),
        })
    }

    #[must_use]
    pub(crate) fn is_metered(&self) -> bool {
        *self.inner.rx.borrow()
    }

    #[must_use]
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.inner.rx.clone()
    }

    #[must_use]
    pub(crate) fn subscribe_connectivity(&self) -> watch::Receiver<u32> {
        self.inner.connectivity_rx.clone()
    }
}

fn publish_if_changed<T: Copy + PartialEq>(tx: &watch::Sender<T>, next: T) {
    tx.send_if_modified(|cur| {
        if *cur == next {
            false
        } else {
            *cur = next;
            true
        }
    });
}

#[cfg(windows)]
fn sample_mta_state(
    cached_cost_mgr: &mut Option<NetworkCostManagerComPtr>,
    cached_list_mgr: &mut Option<NetworkListManagerComPtr>,
) -> (bool, u32) {
    if cached_cost_mgr.is_none() {
        *cached_cost_mgr = NetworkCostManagerComPtr::create_local();
    }
    let metered = cached_cost_mgr
        .as_ref()
        .and_then(NetworkCostManagerComPtr::is_metered)
        .unwrap_or_else(|| {
            *cached_cost_mgr = None;
            false
        });
    if cached_list_mgr.is_none() {
        *cached_list_mgr = NetworkListManagerComPtr::create_local();
    }
    let conn = cached_list_mgr
        .as_ref()
        .and_then(NetworkListManagerComPtr::connectivity_flags)
        .unwrap_or_else(|| {
            *cached_list_mgr = None;
            NLM_CONNECTIVITY_IPV4_INTERNET
        });
    (metered, conn)
}

fn run_mta_watcher_loop(
    tx: &watch::Sender<bool>,
    conn_tx: &watch::Sender<u32>,
    control: &(Mutex<MtaControlState>, Condvar),
    interval: Duration,
    ready_tx: &std::sync::mpsc::SyncSender<ThreadId>,
) {
    #[cfg(windows)]
    let _apt = ComApartmentGuard::enter_mta();
    #[cfg(windows)]
    let mut cached_cost_mgr = NetworkCostManagerComPtr::create_local();
    #[cfg(windows)]
    let mut cached_list_mgr = NetworkListManagerComPtr::create_local();

    let mut sample_once = || -> (bool, u32) {
        #[cfg(windows)]
        {
            sample_mta_state(&mut cached_cost_mgr, &mut cached_list_mgr)
        }
        #[cfg(not(windows))]
        {
            (false, NLM_CONNECTIVITY_IPV4_INTERNET)
        }
    };

    let (init_metered, init_conn) = sample_once();
    publish_if_changed(tx, init_metered);
    publish_if_changed(conn_tx, init_conn);
    let _ = ready_tx.send(thread::current().id());

    let (lock, cv) = control;
    let mut last_seq = 0_u64;
    loop {
        let should_exit = {
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (guard, _) = cv
                .wait_timeout_while(guard, interval, |st| {
                    !st.shutdown && st.refresh_seq == last_seq
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            last_seq = guard.refresh_seq;
            guard.shutdown
        };
        if should_exit {
            break;
        }
        let (next_metered, next_conn) = sample_once();
        publish_if_changed(tx, next_metered);
        publish_if_changed(conn_tx, next_conn);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    impl MtaNetworkCostWorker {
        fn worker_thread_id(&self) -> ThreadId {
            self.inner.worker_tid
        }

        fn trigger_refresh(&self) {
            let (lock, cv) = &*self.inner.control;
            let mut st = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.refresh_seq = st.refresh_seq.wrapping_add(1);
            cv.notify_all();
        }
    }

    #[test]
    fn w3_t10_mta_worker_serves_8_concurrent_threads_and_joins_cleanly() {
        let trace = TraceId::new();
        let worker = MtaNetworkCostWorker::spawn(Duration::from_millis(200), trace).unwrap();
        let mta_tid = worker.worker_thread_id();
        assert_ne!(mta_tid, thread::current().id());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let w = worker.clone();
            handles.push(thread::spawn(move || {
                let rx = w.subscribe();
                let a = w.is_metered();
                let b = *rx.borrow();
                assert_eq!(a, b);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        worker.trigger_refresh();
        drop(worker);
    }
}

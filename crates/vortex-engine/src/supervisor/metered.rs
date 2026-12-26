//! Off-Tokio background metered-network watcher (`C2-017` / `W2-T09` / `BP02 §2.2.10`).
//!
//! Executes `PlatformIntegration::is_metered_connection()` strictly on a dedicated non-Tokio OS
//! thread (`vortex-metered-watcher`) and publishes transitions into a lock-free
//! `tokio::sync::watch::Receiver<bool>` so Tokio worker threads execute **zero** synchronous COM
//! `INetworkCostManager` calls.

#![forbid(unsafe_code)]

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use vortex_application::PlatformIntegration;

const METERED_POLL_INTERVAL: Duration = Duration::from_secs(3);
const REFRESH_AWAIT_TIMEOUT: Duration = Duration::from_millis(500);

struct WatcherState {
    enabled: bool,
    external_override: bool,
    shutdown: bool,
    pending_refresh: Vec<oneshot::Sender<bool>>,
}

/// Dedicated background OS-thread watcher keeping an `O(1)` lock-free `watch::Receiver<bool>`
/// mirror of [`PlatformIntegration::is_metered_connection`] (`C2-017`).
pub(crate) struct MeteredNetworkWatcher {
    rx: watch::Receiver<bool>,
    tx: watch::Sender<bool>,
    ctrl: Arc<(Mutex<WatcherState>, Condvar)>,
    thread: Mutex<Option<JoinHandle<()>>>,
    ext_forwarder: Mutex<Option<tokio::task::AbortHandle>>,
}

impl MeteredNetworkWatcher {
    /// Starts the dedicated `"vortex-metered-watcher"` OS thread (zero COM calls on Tokio threads).
    #[must_use]
    pub(crate) fn spawn(
        platform: Arc<dyn PlatformIntegration>,
        initially_enabled: bool,
    ) -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        let ctrl = Arc::new((
            Mutex::new(WatcherState {
                enabled: initially_enabled,
                external_override: false,
                shutdown: false,
                pending_refresh: Vec::new(),
            }),
            Condvar::new(),
        ));

        let tx_bg = tx.clone();
        let ctrl_bg = Arc::clone(&ctrl);
        let handle = std::thread::Builder::new()
            .name("vortex-metered-watcher".to_owned())
            .spawn(move || run_metered_os_thread(&platform, &tx_bg, &ctrl_bg))
            .ok();

        Arc::new(Self {
            rx,
            tx,
            ctrl,
            thread: Mutex::new(handle),
            ext_forwarder: Mutex::new(None),
        })
    }

    /// Lock-free `O(1)` read of the latest cached metered-network state (`0` COM calls on caller).
    #[inline]
    pub(crate) fn is_metered(&self) -> bool {
        *self.rx.borrow()
    }

    /// Subscribes a cloned `watch::Receiver<bool>` notified immediately on metered transitions.
    #[must_use]
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    /// Updates whether periodic OS polling is active (`AppConfig::pause_on_metered_network`).
    pub(crate) fn set_enabled(&self, enabled: bool) {
        let (lock, cvar) = &*self.ctrl;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.enabled != enabled {
            guard.enabled = enabled;
            cvar.notify_all();
        }
    }

    /// Attaches an external `watch::Receiver<bool>` (e.g., Wave 3 `vortex-win32-mta` feed or
    /// deterministic test channel), halting internal `platform.is_metered_connection()` polling.
    pub(crate) fn attach_external_watch(
        &self,
        mut ext_rx: watch::Receiver<bool>,
        root_cancel: CancellationToken,
    ) {
        {
            let (lock, cvar) = &*self.ctrl;
            let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            guard.external_override = true;
            for waiter in guard.pending_refresh.drain(..) {
                let _ = waiter.send(*ext_rx.borrow());
            }
            cvar.notify_all();
        }
        let initial = *ext_rx.borrow_and_update();
        publish_if_changed(&self.tx, initial);

        let tx_fwd = self.tx.clone();
        let fwd_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = root_cancel.cancelled() => break,
                    res = ext_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let next = *ext_rx.borrow_and_update();
                        publish_if_changed(&tx_fwd, next);
                    }
                }
            }
        });
        let mut slot = self
            .ext_forwarder
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = slot.replace(fwd_handle.abort_handle()) {
            prev.abort();
        }
    }

    /// Requests an immediate off-Tokio sample on the dedicated OS thread (no-op if disabled or
    /// externally driven), awaiting the cached result asynchronously.
    pub(crate) async fn refresh_off_tokio(&self) -> bool {
        let rx = {
            let (lock, cvar) = &*self.ctrl;
            let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.shutdown || guard.external_override || !guard.enabled {
                return self.is_metered();
            }
            let (tx, rx) = oneshot::channel();
            guard.pending_refresh.push(tx);
            cvar.notify_one();
            rx
        };
        tokio::time::timeout(REFRESH_AWAIT_TIMEOUT, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(|| self.is_metered())
    }

    /// Signals shutdown and joins the dedicated OS thread cleanly (zero leaked OS threads).
    pub(crate) fn shutdown(&self) {
        {
            let (lock, cvar) = &*self.ctrl;
            let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shutdown = true;
            guard.pending_refresh.clear();
            cvar.notify_all();
        }
        if let Some(abort) = self
            .ext_forwarder
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            abort.abort();
        }
        if let Some(handle) = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for MeteredNetworkWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn publish_if_changed(tx: &watch::Sender<bool>, value: bool) {
    let _ = tx.send_if_modified(|cur| {
        if *cur == value {
            false
        } else {
            *cur = value;
            true
        }
    });
}

fn run_metered_os_thread(
    platform: &Arc<dyn PlatformIntegration>,
    tx: &watch::Sender<bool>,
    ctrl: &Arc<(Mutex<WatcherState>, Condvar)>,
) {
    let (lock, cvar) = &**ctrl;
    let mut initial_sample_pending = true;

    loop {
        let waiters = {
            let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if guard.shutdown || guard.external_override {
                    return;
                }
                if !guard.pending_refresh.is_empty() {
                    break std::mem::take(&mut guard.pending_refresh);
                }
                if guard.enabled && initial_sample_pending {
                    initial_sample_pending = false;
                    break Vec::new();
                }
                if guard.enabled {
                    let (next_guard, wait_res) = cvar
                        .wait_timeout(guard, METERED_POLL_INTERVAL)
                        .unwrap_or_else(PoisonError::into_inner);
                    guard = next_guard;
                    if guard.shutdown || guard.external_override {
                        return;
                    }
                    if !guard.pending_refresh.is_empty() {
                        break std::mem::take(&mut guard.pending_refresh);
                    }
                    if wait_res.timed_out() && guard.enabled {
                        break Vec::new();
                    }
                } else {
                    initial_sample_pending = true;
                    guard = cvar.wait(guard).unwrap_or_else(PoisonError::into_inner);
                }
            }
        };

        let sample = platform.is_metered_connection();
        publish_if_changed(tx, sample);
        for waiter in waiters {
            let _ = waiter.send(sample);
        }
    }
}

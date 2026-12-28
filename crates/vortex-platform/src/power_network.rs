//! Windows Metered-Network MTA watcher (`INetworkCostManager::GetCost`) and re-exported scoped-
//! privilege OS power actions (`P2-T13`, `C3-075`, `BP02 §2.6.4`, `W3-T10`).
//!
//! Runs a dedicated `vortex-win32-mta` OS thread (`COINIT_MULTITHREADED`, `CLSCTX_INPROC_SERVER |
//! CLSCTX_LOCAL_SERVER` — never `CLSCTX_ALL`, RAII `ComApartmentGuard` & `NetworkCostManagerComPtr`)
//! publishing into a lock-free `tokio::sync::watch::Receiver<bool>` (`0` COM calls on Tokio workers).

use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::Duration;

use tokio::sync::watch;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

pub use crate::power_privilege::{
    ScopedShutdownPrivilegeGuard, is_shutdown_privilege_enabled, request_windows_shutdown,
    request_windows_sleep,
};

/// `NLM_CONNECTION_COST_FIXED` (fixed data cap).
pub const NLM_COST_FIXED: u32 = 0x0002;
/// `NLM_CONNECTION_COST_VARIABLE` (pay-per-byte metered connection).
pub const NLM_COST_VARIABLE: u32 = 0x0004;
/// `NLM_CONNECTION_COST_OVERDATALIMIT` (data cap exceeded).
pub const NLM_COST_OVER_DATA_LIMIT: u32 = 0x0001_0000;
/// `NLM_CONNECTION_COST_ROAMING` (roaming connection).
pub const NLM_COST_ROAMING: u32 = 0x0004_0000;

/// `NLM_CONNECTIVITY_IPV4_LOCALNETWORK` (`0x0020`).
pub const NLM_CONNECTIVITY_IPV4_LOCALNETWORK: u32 = 0x0020;
/// `NLM_CONNECTIVITY_IPV4_INTERNET` (`0x0040`).
pub const NLM_CONNECTIVITY_IPV4_INTERNET: u32 = 0x0040;
/// `NLM_CONNECTIVITY_IPV6_LOCALNETWORK` (`0x0200`).
pub const NLM_CONNECTIVITY_IPV6_LOCALNETWORK: u32 = 0x0200;
/// `NLM_CONNECTIVITY_IPV6_INTERNET` (`0x0400`).
pub const NLM_CONNECTIVITY_IPV6_INTERNET: u32 = 0x0400;

/// Default polling cadence on the dedicated `vortex-win32-mta` watcher thread (`3s`).
pub const MTA_METERED_POLL_INTERVAL: Duration = Duration::from_secs(3);

const NLM_METERED_MASK: u32 =
    NLM_COST_FIXED | NLM_COST_VARIABLE | NLM_COST_OVER_DATA_LIMIT | NLM_COST_ROAMING;

/// Pure bitmask predicate classifying a Windows `NLM_CONNECTION_COST` bitfield as metered.
#[must_use]
pub const fn is_nlm_cost_metered(cost_flags: u32) -> bool {
    (cost_flags & NLM_METERED_MASK) != 0
}

/// Pure bitmask predicate classifying a Windows `NLM_CONNECTIVITY` bitfield as online (`C4-005`).
#[must_use]
pub const fn is_nlm_connectivity_online(flags: u32, allow_private_network: bool) -> bool {
    let internet = NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET;
    let local = NLM_CONNECTIVITY_IPV4_LOCALNETWORK | NLM_CONNECTIVITY_IPV6_LOCALNETWORK;
    if allow_private_network {
        (flags & (internet | local)) != 0
    } else {
        (flags & internet) != 0
    }
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance,
        CoInitializeEx, CoUninitialize,
    };
    use windows_sys::core::{GUID, HRESULT};

    use super::is_nlm_cost_metered;

    /// `RPC_E_CHANGED_MODE` (`0x80010106`): COM is already initialized on this thread in another apartment.
    const RPC_E_CHANGED_MODE: HRESULT = -2_147_417_850;

    /// Restricts COM activation strictly to local in-proc / out-of-proc servers (never remote DCOM).
    const LOCAL_COM_CLSCTX: u32 = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER;

    static CLSID_NETWORK_LIST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0C01,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    static IID_INETWORK_COST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0008,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    static IID_INETWORK_LIST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0000,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    /// `INetworkListManager` inherits from `IDispatch` (`netlistmgr.h`), so `GetConnectivity` is slot 13.
    #[repr(C)]
    struct INetworkListManagerVtbl {
        query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: extern "system" fn(*mut c_void) -> u32,
        release: extern "system" fn(*mut c_void) -> u32,
        get_type_info_count: *const c_void,
        get_type_info: *const c_void,
        get_ids_of_names: *const c_void,
        invoke: *const c_void,
        get_networks: *const c_void,
        get_network: *const c_void,
        get_network_connections: *const c_void,
        get_network_connection: *const c_void,
        is_connected_to_internet: *const c_void,
        is_connected: *const c_void,
        get_connectivity: extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    }

    #[repr(C)]
    struct INetworkListManagerRaw {
        lp_vtbl: *const INetworkListManagerVtbl,
    }

    /// `INetworkCostManager` inherits directly from `IUnknown` (`netlistmgr.h`), so `GetCost` is vtable slot 3.
    #[repr(C)]
    struct INetworkCostManagerVtbl {
        query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: extern "system" fn(*mut c_void) -> u32,
        release: extern "system" fn(*mut c_void) -> u32,
        get_cost: extern "system" fn(*mut c_void, *mut u32, *const c_void) -> HRESULT,
    }

    #[repr(C)]
    struct INetworkCostManagerRaw {
        lp_vtbl: *const INetworkCostManagerVtbl,
    }

    /// RAII COM apartment guard calling `CoUninitialize()` iff `CoInitializeEx` returned `S_OK`/`S_FALSE`.
    pub(super) struct ComApartmentGuard {
        should_uninit: bool,
    }

    impl ComApartmentGuard {
        #[allow(unsafe_code, clippy::cast_sign_loss)]
        pub(super) fn enter_mta() -> Option<Self> {
            // SAFETY: Initializes COM in MTA mode on the calling thread; `should_uninit` tracks
            // balanced `CoUninitialize` strictly on `S_OK`/`S_FALSE` (skipping `RPC_E_CHANGED_MODE`).
            let init_hr = unsafe { CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32) };
            if init_hr < 0 && init_hr != RPC_E_CHANGED_MODE {
                return None;
            }
            Some(Self {
                should_uninit: init_hr >= 0,
            })
        }
    }

    impl Drop for ComApartmentGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Balances the successful `CoInitializeEx` on this exact OS thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    /// RAII COM interface pointer wrapper guaranteeing `IUnknown::Release()` on every exit path.
    pub(super) struct NetworkCostManagerComPtr {
        ptr: *mut c_void,
    }

    impl NetworkCostManagerComPtr {
        #[allow(unsafe_code)]
        pub(super) fn create_local() -> Option<Self> {
            let mut mgr_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `CLSID_NETWORK_LIST_MANAGER` and `IID_INETWORK_COST_MANAGER` are valid static
            // GUIDs; `LOCAL_COM_CLSCTX` restricts activation to in-proc/local servers (no remote DCOM).
            let hr = unsafe {
                CoCreateInstance(
                    &raw const CLSID_NETWORK_LIST_MANAGER,
                    ptr::null_mut(),
                    LOCAL_COM_CLSCTX,
                    &raw const IID_INETWORK_COST_MANAGER,
                    &raw mut mgr_ptr,
                )
            };
            if hr >= 0 && !mgr_ptr.is_null() {
                Some(Self { ptr: mgr_ptr })
            } else {
                None
            }
        }

        #[allow(unsafe_code)]
        pub(super) fn is_metered(&self) -> Option<bool> {
            let mut cost_flags: u32 = 0;
            // SAFETY: `self.ptr` is a live `INetworkCostManager` COM object owned until `Drop`.
            let hr = unsafe {
                let vtbl = &*(*self.ptr.cast::<INetworkCostManagerRaw>()).lp_vtbl;
                (vtbl.get_cost)(self.ptr, &raw mut cost_flags, ptr::null())
            };
            if hr >= 0 {
                Some(is_nlm_cost_metered(cost_flags))
            } else {
                None
            }
        }
    }

    impl Drop for NetworkCostManagerComPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: Releases the live `INetworkCostManager` COM interface exactly once.
                unsafe {
                    let vtbl = &*(*self.ptr.cast::<INetworkCostManagerRaw>()).lp_vtbl;
                    let _ = (vtbl.release)(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    /// RAII COM wrapper for `INetworkListManager` guaranteeing `Release()` on drop (`C4-005`).
    pub(super) struct NetworkListManagerComPtr {
        ptr: *mut c_void,
    }

    impl NetworkListManagerComPtr {
        #[allow(unsafe_code)]
        pub(super) fn create_local() -> Option<Self> {
            let mut mgr_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: Static CLSID/IID pointers are valid; `LOCAL_COM_CLSCTX` forbids remote DCOM.
            let hr = unsafe {
                CoCreateInstance(
                    &raw const CLSID_NETWORK_LIST_MANAGER,
                    ptr::null_mut(),
                    LOCAL_COM_CLSCTX,
                    &raw const IID_INETWORK_LIST_MANAGER,
                    &raw mut mgr_ptr,
                )
            };
            if hr >= 0 && !mgr_ptr.is_null() {
                Some(Self { ptr: mgr_ptr })
            } else {
                None
            }
        }

        #[allow(unsafe_code, clippy::cast_sign_loss)]
        pub(super) fn connectivity_flags(&self) -> Option<u32> {
            let mut raw_flags: i32 = 0;
            // SAFETY: `self.ptr` is a live `INetworkListManager` COM interface owned until `Drop`.
            let hr = unsafe {
                let vtbl = &*(*self.ptr.cast::<INetworkListManagerRaw>()).lp_vtbl;
                (vtbl.get_connectivity)(self.ptr, &raw mut raw_flags)
            };
            if hr >= 0 {
                Some(raw_flags as u32)
            } else {
                None
            }
        }
    }

    impl Drop for NetworkListManagerComPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: Releases the live `INetworkListManager` COM interface exactly once.
                unsafe {
                    let vtbl = &*(*self.ptr.cast::<INetworkListManagerRaw>()).lp_vtbl;
                    let _ = (vtbl.release)(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    pub(super) fn query_metered_once() -> bool {
        let Some(_apt) = ComApartmentGuard::enter_mta() else {
            return false;
        };
        let Some(mgr) = NetworkCostManagerComPtr::create_local() else {
            return false;
        };
        mgr.is_metered().unwrap_or(false)
    }

    pub(super) fn query_connectivity_once() -> u32 {
        let Some(_apt) = ComApartmentGuard::enter_mta() else {
            return super::NLM_CONNECTIVITY_IPV4_INTERNET;
        };
        let Some(mgr) = NetworkListManagerComPtr::create_local() else {
            return super::NLM_CONNECTIVITY_IPV4_INTERNET;
        };
        mgr.connectivity_flags()
            .unwrap_or(super::NLM_CONNECTIVITY_IPV4_INTERNET)
    }
}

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
pub struct MtaNetworkCostWorker {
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
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` if spawning the OS thread fails.
    pub fn spawn(poll_interval: Duration, trace_id: TraceId) -> AppResult<Self> {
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

    /// Lock-free `O(1)` read of the latest metered-network state (`0` COM calls on caller threads).
    #[must_use]
    pub fn is_metered(&self) -> bool {
        *self.inner.rx.borrow()
    }

    /// Lock-free `O(1)` read of the latest `NLM_CONNECTIVITY` bitmask (`0` COM calls on caller threads).
    #[must_use]
    pub fn connectivity_flags(&self) -> u32 {
        *self.inner.connectivity_rx.borrow()
    }

    /// Clones a `tokio::sync::watch::Receiver<bool>` updated by `vortex-win32-mta`.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.inner.rx.clone()
    }

    /// Clones a `tokio::sync::watch::Receiver<u32>` carrying `NLM_CONNECTIVITY` flags (`C4-005`).
    #[must_use]
    pub fn subscribe_connectivity(&self) -> watch::Receiver<u32> {
        self.inner.connectivity_rx.clone()
    }

    /// OS [`ThreadId`] of the dedicated `vortex-win32-mta` worker thread.
    #[must_use]
    pub fn worker_thread_id(&self) -> ThreadId {
        self.inner.worker_tid
    }

    /// Wakes `vortex-win32-mta` immediately to refresh metered status (e.g., on connectivity change).
    pub fn trigger_refresh(&self) {
        let (lock, cv) = &*self.inner.control;
        let mut st = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.refresh_seq = st.refresh_seq.wrapping_add(1);
        cv.notify_all();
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
    cached_cost_mgr: &mut Option<win_impl::NetworkCostManagerComPtr>,
    cached_list_mgr: &mut Option<win_impl::NetworkListManagerComPtr>,
) -> (bool, u32) {
    if cached_cost_mgr.is_none() {
        *cached_cost_mgr = win_impl::NetworkCostManagerComPtr::create_local();
    }
    let metered = cached_cost_mgr
        .as_ref()
        .and_then(win_impl::NetworkCostManagerComPtr::is_metered)
        .unwrap_or_else(|| {
            *cached_cost_mgr = None;
            false
        });
    if cached_list_mgr.is_none() {
        *cached_list_mgr = win_impl::NetworkListManagerComPtr::create_local();
    }
    let conn = cached_list_mgr
        .as_ref()
        .and_then(win_impl::NetworkListManagerComPtr::connectivity_flags)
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
    let _apt = win_impl::ComApartmentGuard::enter_mta();
    #[cfg(windows)]
    let mut cached_cost_mgr = win_impl::NetworkCostManagerComPtr::create_local();
    #[cfg(windows)]
    let mut cached_list_mgr = win_impl::NetworkListManagerComPtr::create_local();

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

/// Queries `INetworkListManager::GetConnectivity` once on local-only MTA COM (`C4-005`).
#[must_use]
pub fn query_windows_connectivity_flags() -> u32 {
    #[cfg(windows)]
    {
        win_impl::query_connectivity_once()
    }
    #[cfg(not(windows))]
    {
        NLM_CONNECTIVITY_IPV4_INTERNET
    }
}

/// Queries the Windows Network List Manager (`INetworkCostManager::GetCost`) once using local-only
/// COM activation (`CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER`) and RAII COM guards.
#[must_use]
pub fn query_windows_metered_connection() -> bool {
    #[cfg(windows)]
    {
        win_impl::query_metered_once()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn nlm_cost_bitmask_classifies_metered_and_unmetered_flags() {
        assert!(!is_nlm_cost_metered(0x0000));
        assert!(!is_nlm_cost_metered(0x0001));
        assert!(is_nlm_cost_metered(NLM_COST_FIXED));
        assert!(is_nlm_cost_metered(NLM_COST_VARIABLE));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_OVER_DATA_LIMIT));
        assert!(is_nlm_cost_metered(0x0001 | NLM_COST_ROAMING));
    }

    #[test]
    fn nlm_connectivity_bitmask_classifies_internet_local_and_offline() {
        assert!(!is_nlm_connectivity_online(0x0000, false));
        assert!(!is_nlm_connectivity_online(0x0000, true));
        assert!(!is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_LOCALNETWORK,
            false
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_LOCALNETWORK,
            true
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV4_INTERNET,
            false
        ));
        assert!(is_nlm_connectivity_online(
            NLM_CONNECTIVITY_IPV6_INTERNET,
            false
        ));
    }

    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code, clippy::cast_sign_loss)]
    fn query_metered_connection_survives_both_mta_and_existing_sta_apartments() {
        use std::ptr;
        use windows_sys::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize,
        };

        let mta_res = thread::spawn(query_windows_metered_connection).join();
        assert!(mta_res.is_ok());

        let sta_res = thread::spawn(|| {
            // SAFETY: Dedicated test thread initializes STA COM, exercises RPC_E_CHANGED_MODE, and uninitializes.
            unsafe {
                let hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
                let _metered = query_windows_metered_connection();
                if hr >= 0 {
                    CoUninitialize();
                }
            }
        })
        .join();
        assert!(sta_res.is_ok());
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

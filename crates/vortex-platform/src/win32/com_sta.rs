//! Dedicated `vortex-win32-sta` COM STA worker thread and RAII COM pointer guards (`C3-069`, `C3-080`).
//!
//! Eliminates Tokio worker STA/MTA apartment pollution (`RPC_E_CHANGED_MODE`), enforces RAII
//! COM pointer cleanup with `unsafe extern "system" fn` vtable typing, and avoids lossy casts.

#[cfg(any(test, feature = "test-utils"))]
use std::thread::ThreadId;

#[cfg(any(test, feature = "test-utils"))]
use vortex_application::AppResult;
#[cfg(any(test, feature = "test-utils"))]
use vortex_error::TraceId;

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::ptr;
    use std::sync::{OnceLock, mpsc};
    use std::thread::ThreadId;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree,
        CoUninitialize,
    };
    use windows_sys::core::HRESULT;

    /// `IUnknown::Release` COM ABI function pointer type (`C3-080`).
    // SAFETY: Caller must pass a valid live COM interface pointer matching the owning vtable.
    pub(crate) type ComReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;

    /// Zero-arg COM method returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a valid live COM interface pointer on its owning apartment thread.
    pub(crate) type ComHrVoidFn = unsafe extern "system" fn(*mut c_void) -> HRESULT;

    /// Single-wide-string COM method returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a live COM object pointer and valid NUL-terminated UTF-16 pointer.
    pub(crate) type ComHrWideFn = unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT;

    /// Single-pointer COM method returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a live COM object pointer and valid interface/HWND pointer.
    pub(crate) type ComHrPtrFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT;

    /// Out-pointer COM method returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a live COM object pointer and valid writable out-pointer slot.
    pub(crate) type ComHrOutPtrFn =
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;

    /// Single-`u32` COM setter returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a valid live COM object pointer on its owning apartment thread.
    pub(crate) type ComHrU32Fn = unsafe extern "system" fn(*mut c_void, u32) -> HRESULT;

    /// Single-`u32` COM getter returning `HRESULT` (`C3-080`).
    // SAFETY: Caller must pass a live COM object pointer and valid writable `u32` out-pointer.
    pub(crate) type ComHrOutU32Fn = unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT;

    /// RAII COM interface pointer guaranteeing `IUnknown::Release()` on every exit path.
    pub(crate) struct ComPtr {
        ptr: *mut c_void,
        release_fn: ComReleaseFn,
    }

    impl ComPtr {
        pub(crate) fn new(ptr: *mut c_void, release_fn: ComReleaseFn) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self { ptr, release_fn })
            }
        }

        pub(crate) const fn as_ptr(&self) -> *mut c_void {
            self.ptr
        }
    }

    impl Drop for ComPtr {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` is an exclusively owned live COM interface pointer whose
                // `IUnknown::Release` vtable slot is `self.release_fn`, invoked once on drop.
                unsafe {
                    let _ = (self.release_fn)(self.ptr);
                }
                self.ptr = ptr::null_mut();
            }
        }
    }

    /// RAII guard for COM task-allocator buffers (`CoTaskMemFree`).
    pub(crate) struct CoTaskMemGuard(*mut c_void);

    impl CoTaskMemGuard {
        pub(crate) fn from_ptr(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }

        pub(crate) const fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for CoTaskMemGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by COM task allocator (`GetDisplayName`).
                unsafe {
                    CoTaskMemFree(self.0);
                }
            }
        }
    }

    type StaJob = Box<dyn FnOnce() + Send + 'static>;

    struct StaDispatcher {
        tx: mpsc::SyncSender<StaJob>,
        #[cfg(any(test, feature = "test-utils"))]
        thread_id: ThreadId,
        init_hr: HRESULT,
    }

    #[allow(unsafe_code)]
    fn sta_dispatcher() -> &'static StaDispatcher {
        static DISPATCHER: OnceLock<StaDispatcher> = OnceLock::new();
        DISPATCHER.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<StaJob>(64);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<(ThreadId, HRESULT)>(1);
            let _ = std::thread::Builder::new()
                .name("vortex-win32-sta".to_owned())
                .spawn(move || {
                    let flags = u32::from_ne_bytes(
                        (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).to_ne_bytes(),
                    );
                    // SAFETY: Dedicated OS thread initializes STA COM once before serving jobs.
                    let init_hr = unsafe { CoInitializeEx(ptr::null(), flags) };
                    let tid = std::thread::current().id();
                    let _ = ready_tx.send((tid, init_hr));
                    if init_hr < 0 {
                        return;
                    }
                    while let Ok(job) = rx.recv() {
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                    }
                    // SAFETY: Balances the successful `CoInitializeEx` on this same OS thread.
                    unsafe {
                        CoUninitialize();
                    }
                });
            let (thread_id, init_hr) = ready_rx
                .recv()
                .unwrap_or((std::thread::current().id(), -2_147_467_259));
            #[cfg(not(any(test, feature = "test-utils")))]
            let _ = thread_id;
            StaDispatcher {
                tx,
                #[cfg(any(test, feature = "test-utils"))]
                thread_id,
                init_hr,
            }
        })
    }

    pub(crate) fn run_on_sta_thread<T, F>(trace_id: TraceId, job: F) -> AppResult<T>
    where
        T: Send + 'static,
        F: FnOnce() -> AppResult<T> + Send + 'static,
    {
        let dispatcher = sta_dispatcher();
        if dispatcher.init_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "vortex-win32-sta CoInitializeEx failed closed ({:#X})",
                    dispatcher.init_hr
                ),
            ));
        }
        let (res_tx, res_rx) = mpsc::sync_channel::<AppResult<T>>(1);
        dispatcher
            .tx
            .send(Box::new(move || {
                let _ = res_tx.send(job());
            }))
            .map_err(|_| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "vortex-win32-sta worker channel disconnected",
                )
            })?;
        res_rx.recv().map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-sta job terminated without reply",
            )
        })?
    }

    pub(crate) async fn run_on_sta_async<T, F>(trace_id: TraceId, job: F) -> AppResult<T>
    where
        T: Send + 'static,
        F: FnOnce() -> AppResult<T> + Send + 'static,
    {
        let dispatcher = sta_dispatcher();
        if dispatcher.init_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "vortex-win32-sta CoInitializeEx failed closed ({:#X})",
                    dispatcher.init_hr
                ),
            ));
        }
        let (res_tx, res_rx) = tokio::sync::oneshot::channel::<AppResult<T>>();
        let tx = dispatcher.tx.clone();
        tokio::task::spawn_blocking(move || {
            tx.send(Box::new(move || {
                let _ = res_tx.send(job());
            }))
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("STA enqueue task panicked: {e}"),
            )
        })?
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-sta worker channel disconnected",
            )
        })?;
        res_rx.await.map_err(|_| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "vortex-win32-sta async job terminated without reply",
            )
        })?
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn sta_worker_thread_id(trace_id: TraceId) -> AppResult<ThreadId> {
        let dispatcher = sta_dispatcher();
        if dispatcher.init_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("STA init failed ({:#X})", dispatcher.init_hr),
            ));
        }
        Ok(dispatcher.thread_id)
    }
}

#[cfg(windows)]
pub(crate) use win_impl::{
    CoTaskMemGuard, ComHrOutPtrFn, ComHrOutU32Fn, ComHrPtrFn, ComHrU32Fn, ComHrVoidFn, ComHrWideFn,
    ComPtr, ComReleaseFn, run_on_sta_async, run_on_sta_thread,
};

/// Returns the dedicated `vortex-win32-sta` worker [`ThreadId`] (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` if the STA thread failed COM initialization.
#[cfg(any(test, feature = "test-utils"))]
pub fn sta_worker_thread_id(trace_id: TraceId) -> AppResult<ThreadId> {
    #[cfg(windows)]
    {
        win_impl::sta_worker_thread_id(trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = trace_id;
        Ok(std::thread::current().id())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn sta_worker_runs_on_dedicated_os_thread() {
        let tid = sta_worker_thread_id(TraceId::new()).unwrap();
        assert_ne!(tid, std::thread::current().id());
    }
}

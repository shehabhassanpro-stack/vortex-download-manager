//! Dedicated `vortex-win32-sta` COM STA worker thread, RAII COM guards, and `IFileOpenDialog` (`C3-069`).
//!
//! Eliminates Tokio worker STA/MTA apartment pollution (`RPC_E_CHANGED_MODE`), enforces RAII
//! COM pointer cleanup, and exposes hardened Shell operations via [`crate::shell_ops`].

use std::path::{Path, PathBuf};

use vortex_application::AppResult;
use vortex_error::TraceId;

pub use crate::shell_ops::{
    build_explorer_select_command, open_file_with_shell_execute, open_safe_url_with_shell_execute,
    query_free_disk_bytes, resolve_system_explorer_exe, reveal_in_windows_explorer,
    validate_and_canonicalize_browser_url, validate_open_file_target,
};

/// `IFileOpenDialog` flags enforcing folder pick, filesystem-only, existing path, and `FOS_NOCHANGEDIR` (`C3-069`).
pub const FOLDER_DIALOG_OPTIONS: u32 = 0x0000_0020 | 0x0000_0040 | 0x0000_0800 | 0x0000_0008;

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::{OnceLock, mpsc};
    use std::thread::ThreadId;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::SHCreateItemFromParsingName;
    use windows_sys::core::{GUID, HRESULT};

    use super::FOLDER_DIALOG_OPTIONS;
    use crate::win32_security::{try_os_to_wide_nul, try_to_wide_nul, validate_local_path_lexical};

    const SIGDN_FILESYSPATH: i32 = -2_147_123_200; // 0x80058000
    const HR_ERROR_CANCELLED: HRESULT = -2_147_023_673; // 0x800704C7

    static CLSID_FILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xDC1C_5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };
    static IID_IFILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xD57C_7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };
    static IID_ISHELL_ITEM: GUID = GUID {
        data1: 0x4382_6D1E,
        data2: 0xE718,
        data3: 0x42EE,
        data4: [0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE],
    };

    /// RAII COM interface pointer guaranteeing `IUnknown::Release()` on every exit path.
    pub(crate) struct ComPtr {
        ptr: *mut c_void,
        release_fn: extern "system" fn(*mut c_void) -> u32,
    }

    impl ComPtr {
        pub(crate) fn new(
            ptr: *mut c_void,
            release_fn: extern "system" fn(*mut c_void) -> u32,
        ) -> Option<Self> {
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
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                let _ = (self.release_fn)(self.ptr);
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
        thread_id: ThreadId,
        init_hr: HRESULT,
    }

    #[allow(unsafe_code, clippy::cast_sign_loss)]
    fn sta_dispatcher() -> &'static StaDispatcher {
        static DISPATCHER: OnceLock<StaDispatcher> = OnceLock::new();
        DISPATCHER.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<StaJob>(64);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<(ThreadId, HRESULT)>(1);
            let _ = std::thread::Builder::new()
                .name("vortex-win32-sta".to_owned())
                .spawn(move || {
                    let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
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
            StaDispatcher {
                tx,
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

    #[repr(C)]
    struct IFileDialogVtbl {
        query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: extern "system" fn(*mut c_void) -> u32,
        release: extern "system" fn(*mut c_void) -> u32,
        show: extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        set_file_types: extern "system" fn(*mut c_void, u32, *const c_void) -> HRESULT,
        set_file_type_index: extern "system" fn(*mut c_void, u32) -> HRESULT,
        get_file_type_index: extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        advise: extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> HRESULT,
        unadvise: extern "system" fn(*mut c_void, u32) -> HRESULT,
        set_options: extern "system" fn(*mut c_void, u32) -> HRESULT,
        get_options: extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        set_default_folder: extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        set_folder: extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        get_folder: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_current_selection: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        set_file_name: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        get_file_name: extern "system" fn(*mut c_void, *mut *mut u16) -> HRESULT,
        set_title: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_ok_button_label: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_file_name_label: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        get_result: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IFileDialogRaw {
        lp_vtbl: *const IFileDialogVtbl,
    }

    #[repr(C)]
    struct IShellItemVtbl {
        query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: extern "system" fn(*mut c_void) -> u32,
        release: extern "system" fn(*mut c_void) -> u32,
        bind_to_handler: extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const GUID,
            *const GUID,
            *mut *mut c_void,
        ) -> HRESULT,
        get_parent: extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_display_name: extern "system" fn(*mut c_void, i32, *mut *mut u16) -> HRESULT,
    }

    #[repr(C)]
    struct IShellItemRaw {
        lp_vtbl: *const IShellItemVtbl,
    }

    #[allow(unsafe_code)]
    fn configure_folder_dialog(
        dialog: &ComPtr,
        dlg_vtbl: &IFileDialogVtbl,
        initial_dir: Option<&Path>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut opts: u32 = 0;
        let get_hr = (dlg_vtbl.get_options)(dialog.as_ptr(), &raw mut opts);
        if get_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::GetOptions failed ({get_hr:#X})"),
            ));
        }
        let set_hr = (dlg_vtbl.set_options)(dialog.as_ptr(), opts | FOLDER_DIALOG_OPTIONS);
        if set_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::SetOptions failed ({set_hr:#X})"),
            ));
        }
        let title_w = try_to_wide_nul("Vortex — Select Download Folder", trace_id)?;
        let _ = (dlg_vtbl.set_title)(dialog.as_ptr(), title_w.as_ptr());

        if let Some(dir) =
            initial_dir.filter(|p| p.exists() && validate_local_path_lexical(p, trace_id).is_ok())
        {
            let dir_w = try_os_to_wide_nul(dir.as_os_str(), trace_id)?;
            let mut folder_item: *mut c_void = ptr::null_mut();
            // SAFETY: `dir_w` is NUL-terminated UTF-16; owned `IShellItem` is wrapped in `ComPtr`.
            let item_hr = unsafe {
                SHCreateItemFromParsingName(
                    dir_w.as_ptr(),
                    ptr::null_mut(),
                    &raw const IID_ISHELL_ITEM,
                    &raw mut folder_item,
                )
            };
            if item_hr >= 0 && !folder_item.is_null() {
                // SAFETY: `folder_item` is a valid `IShellItem` COM pointer.
                let item_vtbl = unsafe { &*(*folder_item.cast::<IShellItemRaw>()).lp_vtbl };
                if let Some(item_guard) = ComPtr::new(folder_item, item_vtbl.release) {
                    let _ = (dlg_vtbl.set_folder)(dialog.as_ptr(), item_guard.as_ptr());
                }
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn read_dialog_result(
        dialog: &ComPtr,
        dlg_vtbl: &IFileDialogVtbl,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        let mut result_item: *mut c_void = ptr::null_mut();
        let res_hr = (dlg_vtbl.get_result)(dialog.as_ptr(), &raw mut result_item);
        if res_hr < 0 || result_item.is_null() {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::GetResult failed ({res_hr:#X})"),
            ));
        }
        // SAFETY: `result_item` is a valid `IShellItem` returned by `GetResult`.
        let item_vtbl = unsafe { &*(*result_item.cast::<IShellItemRaw>()).lp_vtbl };
        let Some(item_guard) = ComPtr::new(result_item, item_vtbl.release) else {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "IFileOpenDialog::GetResult returned null IShellItem",
            ));
        };
        let mut wide_path_ptr: *mut u16 = ptr::null_mut();
        let name_hr = (item_vtbl.get_display_name)(
            item_guard.as_ptr(),
            SIGDN_FILESYSPATH,
            &raw mut wide_path_ptr,
        );
        let Some(mem_guard) = CoTaskMemGuard::from_ptr(wide_path_ptr.cast::<c_void>()) else {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IShellItem::GetDisplayName failed ({name_hr:#X})"),
            ));
        };
        if name_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IShellItem::GetDisplayName failed ({name_hr:#X})"),
            ));
        }
        let u16_ptr = mem_guard.as_ptr().cast::<u16>();
        // SAFETY: `u16_ptr` is NUL-terminated UTF-16 owned by live `mem_guard`.
        Ok(unsafe {
            let mut len = 0_usize;
            while len < 32_767 && *u16_ptr.add(len) != 0 {
                len += 1;
            }
            PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
                u16_ptr, len,
            )))
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn pick_folder_com_sta(
        initial_dir: Option<&Path>,
        owner_hwnd: Option<isize>,
        trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        let initial = initial_dir.map(Path::to_path_buf);
        let hwnd_raw = owner_hwnd.unwrap_or(0);
        run_on_sta_thread(trace_id, move || {
            let mut dialog_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: Runs on `vortex-win32-sta`; creates `IFileOpenDialog` wrapped in `ComPtr`.
            let create_hr = unsafe {
                CoCreateInstance(
                    &raw const CLSID_FILE_OPEN_DIALOG,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &raw const IID_IFILE_OPEN_DIALOG,
                    &raw mut dialog_ptr,
                )
            };
            if create_hr < 0 || dialog_ptr.is_null() {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("CoCreateInstance(CLSID_FileOpenDialog) failed ({create_hr:#X})"),
                ));
            }
            // SAFETY: `dialog_ptr` is a valid `IFileOpenDialog` COM object.
            let dlg_vtbl = unsafe { &*(*dialog_ptr.cast::<IFileDialogRaw>()).lp_vtbl };
            let Some(dialog) = ComPtr::new(dialog_ptr, dlg_vtbl.release) else {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "CoCreateInstance returned null dialog",
                ));
            };
            configure_folder_dialog(&dialog, dlg_vtbl, initial.as_deref(), trace_id)?;
            let show_hr = (dlg_vtbl.show)(dialog.as_ptr(), hwnd_raw as *mut c_void);
            if show_hr == HR_ERROR_CANCELLED {
                return Ok(None);
            }
            if show_hr < 0 {
                return Err(VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("IFileOpenDialog::Show failed ({show_hr:#X})"),
                ));
            }
            read_dialog_result(&dialog, dlg_vtbl, trace_id).map(Some)
        })
    }
}

#[cfg(not(windows))]
mod non_win_impl {
    use std::path::{Path, PathBuf};
    use std::thread::ThreadId;

    use vortex_application::AppResult;
    use vortex_error::TraceId;

    pub(crate) fn sta_worker_thread_id(_trace_id: TraceId) -> AppResult<ThreadId> {
        Ok(std::thread::current().id())
    }

    pub(crate) fn pick_folder_com_sta(
        _initial_dir: Option<&Path>,
        _owner_hwnd: Option<isize>,
        _trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        Ok(None)
    }
}

#[cfg(windows)]
pub(crate) use win_impl::{ComPtr, run_on_sta_async, run_on_sta_thread};

/// Returns the dedicated `vortex-win32-sta` worker [`std::thread::ThreadId`] (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` if the STA thread failed COM initialization.
pub fn sta_worker_thread_id(trace_id: TraceId) -> AppResult<std::thread::ThreadId> {
    #[cfg(windows)]
    {
        win_impl::sta_worker_thread_id(trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::sta_worker_thread_id(trace_id)
    }
}

/// Runs `IFileOpenDialog` (`FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR`)
/// on the dedicated `vortex-win32-sta` OS thread (`C3-069`).
///
/// # Errors
/// Returns `VTX-BUG-001` or `VTX-SEC-001` on STA or COM failure.
pub fn pick_folder_com_sta(
    initial_dir: Option<&Path>,
    owner_hwnd: Option<isize>,
    trace_id: TraceId,
) -> AppResult<Option<PathBuf>> {
    #[cfg(windows)]
    {
        win_impl::pick_folder_com_sta(initial_dir, owner_hwnd, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::pick_folder_com_sta(initial_dir, owner_hwnd, trace_id)
    }
}

//! Windows Shell & COM dialog helpers extracted from `windows_os.rs`.

use core::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use windows_sys::Win32::Foundation::FALSE;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows_sys::Win32::UI::Shell::{
    ILCreateFromPathW, ILFree, SHCreateItemFromParsingName, SHOpenFolderAndSelectItems,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::core::{GUID, HRESULT};

use crate::windows_os_security::to_wide_nul;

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

const FOS_PICKFOLDERS: u32 = 0x0000_0020;
const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;
const SIGDN_FILESYSPATH: i32 = -2_147_123_200; // 0x80058000
const HR_ERROR_CANCELLED: HRESULT = -2_147_023_673; // 0x800704C7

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

/// Queries free bytes available to the caller on the volume hosting `target_dir` (`GetDiskFreeSpaceExW`).
#[must_use]
#[allow(unsafe_code)]
pub fn query_free_disk_bytes(target_dir: &Path) -> Option<u64> {
    let mut probe = target_dir;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let wide = to_wide_nul(&probe.display().to_string());
    let mut free_avail: u64 = 0;
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path and `free_avail` is a valid stack `u64`.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut free_avail,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    (ok != FALSE).then_some(free_avail)
}

#[allow(unsafe_code)]
fn configure_folder_dialog(
    dialog_ptr: *mut c_void,
    dlg_vtbl: &IFileDialogVtbl,
    initial_dir: Option<&Path>,
) {
    let mut opts: u32 = 0;
    let _ = (dlg_vtbl.get_options)(dialog_ptr, &raw mut opts);
    let _ = (dlg_vtbl.set_options)(
        dialog_ptr,
        opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST,
    );
    let title_w = to_wide_nul("Vortex — اختر مجلد الحفظ / Select Download Folder");
    let _ = (dlg_vtbl.set_title)(dialog_ptr, title_w.as_ptr());

    if let Some(dir) = initial_dir.filter(|p| p.exists()) {
        let dir_w = to_wide_nul(&dir.display().to_string());
        let mut folder_item: *mut c_void = ptr::null_mut();
        // SAFETY: `dir_w` is NUL-terminated UTF-16 and `folder_item` receives an owned `IShellItem`.
        let item_hr = unsafe {
            SHCreateItemFromParsingName(
                dir_w.as_ptr(),
                ptr::null_mut(),
                &raw const IID_ISHELL_ITEM,
                &raw mut folder_item,
            )
        };
        if item_hr >= 0 && !folder_item.is_null() {
            let _ = (dlg_vtbl.set_folder)(dialog_ptr, folder_item);
            // SAFETY: `folder_item` is a valid `IShellItem` returned by `SHCreateItemFromParsingName`.
            let item_vtbl = unsafe { &*(*folder_item.cast::<IShellItemRaw>()).lp_vtbl };
            let _ = (item_vtbl.release)(folder_item);
        }
    }
}

#[allow(unsafe_code)]
fn read_dialog_result_path(dialog_ptr: *mut c_void, dlg_vtbl: &IFileDialogVtbl) -> Option<PathBuf> {
    let mut result_item: *mut c_void = ptr::null_mut();
    let res_hr = (dlg_vtbl.get_result)(dialog_ptr, &raw mut result_item);
    if res_hr < 0 || result_item.is_null() {
        return None;
    }
    // SAFETY: `result_item` is a valid `IShellItem` COM pointer returned by `IFileDialog::GetResult`.
    let item_vtbl = unsafe { &*(*result_item.cast::<IShellItemRaw>()).lp_vtbl };
    let mut wide_path_ptr: *mut u16 = ptr::null_mut();
    let name_hr =
        (item_vtbl.get_display_name)(result_item, SIGDN_FILESYSPATH, &raw mut wide_path_ptr);
    let selected = if name_hr >= 0 && !wide_path_ptr.is_null() {
        // SAFETY: `wide_path_ptr` is NUL-terminated UTF-16 allocated by COM; freed via `CoTaskMemFree`.
        unsafe {
            let mut len = 0_usize;
            while *wide_path_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_path_ptr, len);
            let path_str = String::from_utf16_lossy(slice);
            CoTaskMemFree(wide_path_ptr.cast::<c_void>());
            Some(PathBuf::from(path_str))
        }
    } else {
        None
    };
    let _ = (item_vtbl.release)(result_item);
    selected
}

#[allow(unsafe_code, clippy::cast_sign_loss)]
pub(crate) fn pick_folder_com_sta(
    initial_dir: Option<&Path>,
    trace_id: TraceId,
) -> AppResult<Option<PathBuf>> {
    // SAFETY: Dedicated STA thread initializes COM, creates `IFileOpenDialog`, releases it, and uninitializes COM.
    unsafe {
        let init_hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let should_uninit = init_hr >= 0;

        let mut dialog_ptr: *mut c_void = ptr::null_mut();
        let create_hr = CoCreateInstance(
            &raw const CLSID_FILE_OPEN_DIALOG,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &raw const IID_IFILE_OPEN_DIALOG,
            &raw mut dialog_ptr,
        );
        if create_hr < 0 || dialog_ptr.is_null() {
            if should_uninit {
                CoUninitialize();
            }
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("CoCreateInstance(CLSID_FileOpenDialog) failed (HRESULT {create_hr:#X})"),
            ));
        }

        let dlg_vtbl = &*(*dialog_ptr.cast::<IFileDialogRaw>()).lp_vtbl;
        configure_folder_dialog(dialog_ptr, dlg_vtbl, initial_dir);

        let show_hr = (dlg_vtbl.show)(dialog_ptr, ptr::null_mut());
        let outcome = if show_hr == HR_ERROR_CANCELLED {
            Ok(None)
        } else if show_hr < 0 {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::Show failed (HRESULT {show_hr:#X})"),
            ))
        } else {
            Ok(read_dialog_result_path(dialog_ptr, dlg_vtbl))
        };

        let _ = (dlg_vtbl.release)(dialog_ptr);
        if should_uninit {
            CoUninitialize();
        }
        outcome
    }
}

#[allow(unsafe_code, clippy::cast_sign_loss)]
pub(crate) fn reveal_in_windows_explorer(path: &Path, trace_id: TraceId) -> AppResult<()> {
    if !path.exists() {
        return Err(VortexError::coded(
            ErrorCode::ResNotFound,
            trace_id,
            format!("Path does not exist on disk: {}", path.display()),
        ));
    }

    let wide = to_wide_nul(&path.display().to_string());
    // SAFETY: Initializes STA COM on current call, allocates PIDL via `ILCreateFromPathW`,
    // calls `SHOpenFolderAndSelectItems`, always frees PIDL via `ILFree`, and balances `CoUninitialize`.
    let hr = unsafe {
        let init_hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let should_uninit = init_hr >= 0;
        let pidl = ILCreateFromPathW(wide.as_ptr());
        let res_hr = if pidl.is_null() {
            -1
        } else {
            let h = SHOpenFolderAndSelectItems(pidl, 0, ptr::null(), 0);
            ILFree(pidl);
            h
        };
        if should_uninit {
            CoUninitialize();
        }
        res_hr
    };

    if hr >= 0 {
        return Ok(());
    }

    std::process::Command::new("explorer.exe")
        .arg(format!("/select,{}", path.display()))
        .spawn()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed launching Explorer for {}: {e}", path.display()),
            )
        })?;
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
    if !path.exists() {
        return Err(VortexError::coded(
            ErrorCode::ResNotFound,
            trace_id,
            format!("File does not exist on disk: {}", path.display()),
        ));
    }
    let verb = to_wide_nul("open");
    let file = to_wide_nul(&path.display().to_string());
    // SAFETY: `verb` and `file` are NUL-terminated UTF-16 strings; `ShellExecuteW` honors MotW SmartScreen.
    let hinst = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst as isize) <= 32 {
        return Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!(
                "ShellExecuteW failed opening {} (code {})",
                path.display(),
                hinst as isize
            ),
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(crate) fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
    let trimmed = url.trim();
    let is_safe_os_settings = matches!(
        trimmed,
        "ms-settings:dateandtime" | "windowsdefender://threat"
    );
    if !is_safe_os_settings {
        let _ = vortex_domain::FilenameSanitizer::validate_http_url(trimmed)?;
    }

    let verb = to_wide_nul("open");
    let target = to_wide_nul(trimmed);
    // SAFETY: `verb` and `target` are NUL-terminated UTF-16 strings validated against the allowlist.
    let hinst = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst as isize) <= 32 {
        return Err(VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("ShellExecuteW failed opening URL (code {})", hinst as isize),
        ));
    }
    Ok(())
}

//! Win32 `IFileOpenDialog` folder picker executed on `vortex-win32-sta` (`C3-069`, `C3-080`).
//!
//! All handwritten COM vtable pointers are typed `unsafe extern "system" fn` with per-call `// SAFETY:` proofs.

use std::path::{Path, PathBuf};

use vortex_application::AppResult;
use vortex_error::TraceId;

/// `IFileOpenDialog` flags enforcing folder pick, filesystem-only, existing path, and `FOS_NOCHANGEDIR` (`C3-069`).
pub const FOLDER_DIALOG_OPTIONS: u32 = 0x0000_0020 | 0x0000_0040 | 0x0000_0800 | 0x0000_0008;

/// Returns the localized folder picker dialog title for the requested UI language tag (`C3-080`).
#[must_use]
pub(crate) fn folder_picker_title(language: Option<&str>) -> &'static str {
    match language.map(str::trim) {
        Some(lang) if lang.eq_ignore_ascii_case("ar") || lang.starts_with("ar-") => {
            "Vortex — اختر مجلد التنزيل"
        }
        _ => "Vortex — Select Download Folder",
    }
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows_sys::Win32::UI::Shell::SHCreateItemFromParsingName;
    use windows_sys::core::{GUID, HRESULT};

    use super::{FOLDER_DIALOG_OPTIONS, folder_picker_title};
    use crate::win32::com_sta::{
        CoTaskMemGuard, ComHrOutPtrFn, ComHrOutU32Fn, ComHrPtrFn, ComHrU32Fn, ComHrWideFn, ComPtr,
        ComReleaseFn, run_on_sta_thread,
    };
    use crate::win32::path::validate_local_path_lexical;
    use crate::win32::sid::{try_os_to_wide_nul, try_to_wide_nul};

    const SIGDN_FILESYSPATH: i32 = -2_147_123_200;
    const HR_ERROR_CANCELLED: HRESULT = -2_147_023_673;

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

    // SAFETY: Caller must pass a live `IShellItem` pointer, valid SIGDN enum, and writable out-pointer.
    type GetDisplayNameFn = unsafe extern "system" fn(*mut c_void, i32, *mut *mut u16) -> HRESULT;

    #[repr(C)]
    struct IFileDialogVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: ComReleaseFn,
        show: ComHrPtrFn,
        set_file_types: *const c_void,
        set_file_type_index: *const c_void,
        get_file_type_index: *const c_void,
        advise: *const c_void,
        unadvise: *const c_void,
        set_options: ComHrU32Fn,
        get_options: ComHrOutU32Fn,
        set_default_folder: *const c_void,
        set_folder: ComHrPtrFn,
        get_folder: *const c_void,
        get_current_selection: *const c_void,
        set_file_name: *const c_void,
        get_file_name: *const c_void,
        set_title: ComHrWideFn,
        set_ok_button_label: *const c_void,
        set_file_name_label: *const c_void,
        get_result: ComHrOutPtrFn,
    }

    #[repr(C)]
    struct IFileDialogRaw {
        lp_vtbl: *const IFileDialogVtbl,
    }

    #[repr(C)]
    struct IShellItemVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: ComReleaseFn,
        bind_to_handler: *const c_void,
        get_parent: *const c_void,
        get_display_name: GetDisplayNameFn,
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
        // SAFETY: `dialog` owns a live `IFileOpenDialog` on `vortex-win32-sta`; `opts` is valid stack storage.
        let get_hr = unsafe { (dlg_vtbl.get_options)(dialog.as_ptr(), &raw mut opts) };
        if get_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::GetOptions failed ({get_hr:#X})"),
            ));
        }
        // SAFETY: `dialog` is live on `vortex-win32-sta`; updates folder-picker option flags.
        let set_hr =
            unsafe { (dlg_vtbl.set_options)(dialog.as_ptr(), opts | FOLDER_DIALOG_OPTIONS) };
        if set_hr < 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IFileOpenDialog::SetOptions failed ({set_hr:#X})"),
            ));
        }
        let title_w = try_to_wide_nul(folder_picker_title(None), trace_id)?;
        // SAFETY: `dialog` is live on STA and `title_w` is NUL-terminated UTF-16.
        unsafe {
            let _ = (dlg_vtbl.set_title)(dialog.as_ptr(), title_w.as_ptr());
        }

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
                    // SAFETY: Both `dialog` and `item_guard` are live COM pointers on STA.
                    unsafe {
                        let _ = (dlg_vtbl.set_folder)(dialog.as_ptr(), item_guard.as_ptr());
                    }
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
        // SAFETY: `dialog` is live on STA after `Show` succeeded; receives owned `IShellItem`.
        let res_hr = unsafe { (dlg_vtbl.get_result)(dialog.as_ptr(), &raw mut result_item) };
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
        // SAFETY: `item_guard` is live on STA; allocates CoTaskMem string freed by `CoTaskMemGuard`.
        let name_hr = unsafe {
            (item_vtbl.get_display_name)(
                item_guard.as_ptr(),
                SIGDN_FILESYSPATH,
                &raw mut wide_path_ptr,
            )
        };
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
    pub(super) fn pick_folder_com_sta(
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
            // SAFETY: `dialog` is live on STA; `hwnd_raw` is optional parent HWND (or NULL).
            let show_hr = unsafe { (dlg_vtbl.show)(dialog.as_ptr(), hwnd_raw as *mut c_void) };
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
        let _ = (initial_dir, owner_hwnd, trace_id);
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_picker_title_supports_english_and_arabic() {
        assert_eq!(folder_picker_title(None), "Vortex — Select Download Folder");
        assert_eq!(
            folder_picker_title(Some("ar")),
            "Vortex — اختر مجلد التنزيل"
        );
        assert_eq!(
            folder_picker_title(Some("ar-EG")),
            "Vortex — اختر مجلد التنزيل"
        );
    }
}

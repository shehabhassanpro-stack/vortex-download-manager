//! Handle-anchored NTFS Owner-Only DACL hardening (`SetSecurityInfo`, `C3-068`, `TH-31`).

use std::path::Path;

use vortex_application::AppResult;
use vortex_error::TraceId;

#[cfg(windows)]
mod win_impl {
    use std::path::Path;
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::sanitize_path_for_export;
    use windows_sys::Win32::Foundation::FALSE;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };

    use crate::win32::path::{reject_ancestor_reparse_points, to_extended_wide_nul};
    use crate::win32::sid::{
        LocalAllocGuard, OwnedWin32Handle, compile_sddl_sd, query_current_user_validated_sid,
        sec_err,
    };

    const MAX_ACL_WALK_DEPTH: usize = 16;

    #[allow(unsafe_code)]
    fn extract_dacl_ptr(sd: &LocalAllocGuard, trace_id: TraceId) -> AppResult<*mut ACL> {
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl_ptr: *mut ACL = ptr::null_mut();
        // SAFETY: `sd.as_ptr()` is a valid security descriptor owned by `sd`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(
                sd.as_ptr(),
                &raw mut present,
                &raw mut dacl_ptr,
                &raw mut defaulted,
            )
        };
        if ok == FALSE || present == FALSE || dacl_ptr.is_null() {
            return Err(sec_err(trace_id, "Failed extracting DACL from SDDL"));
        }
        Ok(dacl_ptr)
    }

    #[allow(unsafe_code)]
    fn apply_handle_dacl(
        path: &Path,
        expect_dir: bool,
        dacl_ptr: *mut ACL,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let wide = to_extended_wide_nul(path, trace_id)?;
        let flags = if expect_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        // SAFETY: `wide` is NUL-terminated UTF-16; opens target without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedWin32Handle::from_raw(raw) else {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!(
                    "Failed opening handle for DACL hardening on {}",
                    sanitize_path_for_export(&path.display().to_string(), None)
                ),
            ));
        };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle.raw()` is live and `info` is valid stack storage.
        let info_ok = unsafe { GetFileInformationByHandle(handle.raw(), &raw mut info) };
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if info_ok == FALSE || is_reparse || is_dir != expect_dir {
            return Err(sec_err(
                trace_id,
                "Refused DACL update on reparse point or mismatched file type (TH-29)",
            ));
        }
        // SAFETY: `handle.raw()` is open with `WRITE_DAC` and `dacl_ptr` lives inside caller SD.
        let status = unsafe {
            SetSecurityInfo(
                handle.raw(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl_ptr,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("SetSecurityInfo failed (Win32 {status})"),
            ));
        }
        Ok(())
    }

    fn harden_children_recursive(
        dir: &Path,
        dir_dacl: *mut ACL,
        file_dacl: *mut ACL,
        depth: usize,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if depth >= MAX_ACL_WALK_DEPTH {
            return Err(sec_err(trace_id, "Directory nesting exceeded DACL bound"));
        }
        let entries = std::fs::read_dir(dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed enumerating directory entries: {e}"),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    format!("Failed reading directory entry: {e}"),
                )
            })?;
            let child_path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|_| sec_err(trace_id, "Failed reading child file type"))?;
            if ft.is_symlink() {
                return Err(sec_err(
                    trace_id,
                    "Rejected symlink/reparse child inside protected directory (TH-29)",
                ));
            }
            if ft.is_dir() {
                apply_handle_dacl(&child_path, true, dir_dacl, trace_id)?;
                harden_children_recursive(&child_path, dir_dacl, file_dacl, depth + 1, trace_id)?;
            } else if ft.is_file() {
                apply_handle_dacl(&child_path, false, file_dacl, trace_id)?;
            }
        }
        Ok(())
    }

    pub(super) fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
        reject_ancestor_reparse_points(dir, trace_id)?;
        std::fs::create_dir_all(dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!(
                    "Failed creating protected directory {}: {e}",
                    sanitize_path_for_export(&dir.display().to_string(), None)
                ),
            )
        })?;
        reject_ancestor_reparse_points(dir, trace_id)?;
        let user_sid = query_current_user_validated_sid(trace_id)?;
        let dir_sddl = format!("D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)", user_sid.as_str());
        let file_sddl = format!("D:P(A;;FA;;;{})(A;;FA;;;SY)", user_sid.as_str());
        let dir_sd = compile_sddl_sd(&dir_sddl, trace_id)?;
        let file_sd = compile_sddl_sd(&file_sddl, trace_id)?;
        let dir_dacl = extract_dacl_ptr(&dir_sd, trace_id)?;
        let file_dacl = extract_dacl_ptr(&file_sd, trace_id)?;

        apply_handle_dacl(dir, true, dir_dacl, trace_id)?;
        harden_children_recursive(dir, dir_dacl, file_dacl, 0, trace_id)
    }
}

#[cfg(not(windows))]
mod non_win_impl {
    use std::path::Path;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    pub(super) fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
        std::fs::create_dir_all(dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed creating protected directory: {e}"),
            )
        })
    }
}

/// Applies an Owner-Only Protected NTFS DACL (`Owner SID` + `SYSTEM` only, `SE_DACL_PROTECTED`)
/// via handle-based `SetSecurityInfo` (`FILE_FLAG_OPEN_REPARSE_POINT`) (`C3-068` / `TH-31`).
///
/// # Errors
/// Returns `VTX-SEC-001` on junctions/symlinks/traversal or `VTX-DISK-002` on Win32 ACL failure.
pub fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::enforce_owner_only_directory_acl(dir, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::enforce_owner_only_directory_acl(dir, trace_id)
    }
}

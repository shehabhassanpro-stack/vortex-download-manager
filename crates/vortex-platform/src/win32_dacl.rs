//! Handle-anchored NTFS Owner-Only DACL hardening (`SetSecurityInfo`) & `GetSecurityInfo`
//! kernel DACL auditor (`C3-068`, `C3-079`, `TH-31`).

use std::path::Path;

use vortex_application::AppResult;
use vortex_error::TraceId;

/// Summary of a kernel object's DACL obtained via Win32 `GetSecurityInfo` (`C3-068`, `C3-079`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelDaclAudit {
    /// `true` when `SE_DACL_PROTECTED` (`0x1000`) is set on the security descriptor control bits.
    pub dacl_protected: bool,
    /// Canonical trustee SID strings (`S-1-...`) present across all ACEs in the DACL.
    pub ace_sids: Vec<String>,
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::os::windows::io::RawHandle;
    use std::path::Path;
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::sanitize_path_for_export;
    use windows_sys::Win32::Foundation::{
        FALSE, GlobalFree, HANDLE, HGLOBAL, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
        AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };

    use super::KernelDaclAudit;
    use crate::win32_security::{
        LocalAllocGuard, OwnedWin32Handle, compile_sddl_sd, query_current_user_validated_sid,
        reject_ancestor_reparse_points, sec_err, sid_ptr_to_string, to_extended_wide_nul,
    };

    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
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

    pub(crate) fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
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

    #[allow(unsafe_code)]
    fn parse_dacl_aces(dacl_ptr: *mut ACL, trace_id: TraceId) -> AppResult<Vec<String>> {
        if dacl_ptr.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: `ACL_SIZE_INFORMATION` is a plain Win32 POD struct.
        let mut size_info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        let info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(12);
        // SAFETY: `dacl_ptr` is a valid ACL borrowed from a live security descriptor.
        let ok = unsafe {
            GetAclInformation(
                dacl_ptr,
                (&raw mut size_info).cast(),
                info_len,
                AclSizeInformation,
            )
        };
        if ok == FALSE {
            return Err(sec_err(trace_id, "GetAclInformation failed"));
        }
        let mut sids = Vec::with_capacity(size_info.AceCount as usize);
        for idx in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `idx < size_info.AceCount` within valid `dacl_ptr`.
            if unsafe { GetAce(dacl_ptr, idx, &raw mut ace_ptr) } == FALSE || ace_ptr.is_null() {
                return Err(sec_err(trace_id, "GetAce failed"));
            }
            // SAFETY: Every Win32 ACE starts with `ACE_HEADER`.
            let header = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
            let sid_ptr: PSID = match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE_U8 => {
                    // SAFETY: `ACCESS_ALLOWED_ACE` starts with `Header`, `Mask`, `SidStart`.
                    unsafe { (&raw mut (*ace_ptr.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast() }
                }
                ACCESS_DENIED_ACE_TYPE_U8 => {
                    // SAFETY: `ACCESS_DENIED_ACE` starts with `Header`, `Mask`, `SidStart`.
                    unsafe { (&raw mut (*ace_ptr.cast::<ACCESS_DENIED_ACE>()).SidStart).cast() }
                }
                _ => continue,
            };
            sids.push(sid_ptr_to_string(sid_ptr, trace_id)?);
        }
        Ok(sids)
    }

    #[allow(unsafe_code)]
    pub(crate) fn inspect_handle_kernel_dacl(
        raw_handle: RawHandle,
        is_kernel_object: bool,
        trace_id: TraceId,
    ) -> AppResult<KernelDaclAudit> {
        let handle: HANDLE = raw_handle.cast();
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(sec_err(trace_id, "Cannot inspect DACL of invalid handle"));
        }
        let mut dacl_ptr: *mut ACL = ptr::null_mut();
        let mut sd_ptr: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let obj_type = if is_kernel_object {
            SE_KERNEL_OBJECT
        } else {
            SE_FILE_OBJECT
        };
        // SAFETY: Queries `DACL_SECURITY_INFORMATION` on caller-supplied valid handle.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                obj_type,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut dacl_ptr,
                ptr::null_mut(),
                &raw mut sd_ptr,
            )
        };
        let Some(sd_guard) = LocalAllocGuard::from_ptr(sd_ptr) else {
            return Err(sec_err(
                trace_id,
                format!("GetSecurityInfo returned null SD (Win32 {status})"),
            ));
        };
        if status != 0 {
            return Err(sec_err(
                trace_id,
                format!("GetSecurityInfo failed (Win32 {status})"),
            ));
        }
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor owned by `sd_guard`.
        let ctrl_ok = unsafe {
            GetSecurityDescriptorControl(sd_guard.as_ptr(), &raw mut control, &raw mut revision)
        };
        if ctrl_ok == FALSE {
            return Err(sec_err(trace_id, "GetSecurityDescriptorControl failed"));
        }
        let ace_sids = parse_dacl_aces(dacl_ptr, trace_id)?;
        Ok(KernelDaclAudit {
            dacl_protected: (control & SE_DACL_PROTECTED) != 0,
            ace_sids,
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn inspect_path_kernel_dacl(
        path: &Path,
        trace_id: TraceId,
    ) -> AppResult<KernelDaclAudit> {
        let wide = to_extended_wide_nul(path, trace_id)?;
        // SAFETY: Opens path with `READ_CONTROL` without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedWin32Handle::from_raw(raw) else {
            return Err(sec_err(trace_id, "Failed opening handle for DACL audit"));
        };
        inspect_handle_kernel_dacl(handle.raw().cast(), false, trace_id)
    }

    #[allow(unsafe_code)]
    fn alloc_and_set_clipboard_format(format: u32, payload: &[u8]) -> bool {
        // SAFETY: Allocates moveable global block for clipboard transfer.
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, payload.len()) };
        if hmem.is_null() {
            return false;
        }
        // SAFETY: Locks `hmem` to copy `payload` bytes.
        let locked = unsafe { GlobalLock(hmem) };
        if locked.is_null() {
            // SAFETY: Frees unlocked allocation on failure.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return false;
        }
        // SAFETY: `locked` has `payload.len()` writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(payload.as_ptr(), locked.cast::<u8>(), payload.len());
            let _ = GlobalUnlock(hmem);
        }
        // SAFETY: Clipboard is open on caller thread; ownership moves to OS on non-null return.
        let placed = unsafe { SetClipboardData(format, hmem) };
        if placed.is_null() {
            // SAFETY: Ownership was not transferred; free `hmem`.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return false;
        }
        true
    }

    #[allow(unsafe_code)]
    pub(crate) fn run_with_excluded_clipboard_for_test<R>(
        text: &str,
        probe: impl FnOnce() -> R,
    ) -> Option<R> {
        let formats = crate::clipboard::cached_privacy_formats()?;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();
        let mut opened = false;
        for _ in 0..10 {
            // SAFETY: `OpenClipboard(NULL)` attempts to open the task clipboard.
            if unsafe { OpenClipboard(ptr::null_mut()) } != FALSE {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        if !opened {
            return None;
        }
        // SAFETY: Empties currently open clipboard before writing test formats.
        let ok = unsafe { EmptyClipboard() } != FALSE
            && alloc_and_set_clipboard_format(crate::clipboard::CF_UNICODETEXT_FORMAT, &bytes)
            && alloc_and_set_clipboard_format(formats.exclude_from_monitor, &[0_u8; 4]);
        // SAFETY: Always close clipboard before running `probe` (or exiting on error).
        unsafe {
            let _ = CloseClipboard();
        }
        if !ok {
            return None;
        }
        let result = probe();
        // SAFETY: Best-effort cleanup of test clipboard state after `probe`.
        unsafe {
            if OpenClipboard(ptr::null_mut()) != FALSE {
                let _ = EmptyClipboard();
                let _ = CloseClipboard();
            }
        }
        Some(result)
    }
}

#[cfg(not(windows))]
mod non_win_impl {
    use std::path::Path;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::KernelDaclAudit;

    pub(crate) fn enforce_owner_only_directory_acl(dir: &Path, trace_id: TraceId) -> AppResult<()> {
        std::fs::create_dir_all(dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed creating protected directory: {e}"),
            )
        })
    }

    pub(crate) fn inspect_path_kernel_dacl(
        _path: &Path,
        trace_id: TraceId,
    ) -> AppResult<KernelDaclAudit> {
        Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Kernel DACL audit is Windows-only",
        ))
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

/// Inspects a filesystem path's kernel DACL via `GetSecurityInfo` without following reparse points (`C3-068`, `C3-079`).
///
/// # Errors
/// Returns `VTX-SEC-001` if opening the path or querying its security descriptor fails.
pub fn inspect_path_kernel_dacl(path: &Path, trace_id: TraceId) -> AppResult<KernelDaclAudit> {
    #[cfg(windows)]
    {
        win_impl::inspect_path_kernel_dacl(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::inspect_path_kernel_dacl(path, trace_id)
    }
}

/// Inspects an open Win32 kernel/file handle's DACL via `GetSecurityInfo` (`C3-079`).
///
/// # Errors
/// Returns `VTX-SEC-001` if querying the handle's security descriptor fails.
#[cfg(windows)]
pub fn inspect_handle_kernel_dacl(
    raw_handle: std::os::windows::io::RawHandle,
    is_kernel_object: bool,
    trace_id: TraceId,
) -> AppResult<KernelDaclAudit> {
    win_impl::inspect_handle_kernel_dacl(raw_handle, is_kernel_object, trace_id)
}

/// Safe live-clipboard ADR-019 exclusion test helper (`C3-079`; zero `unsafe` in integration tests).
#[cfg(windows)]
#[doc(hidden)]
pub fn run_with_excluded_clipboard_for_test<R>(text: &str, probe: impl FnOnce() -> R) -> Option<R> {
    win_impl::run_with_excluded_clipboard_for_test(text, probe)
}

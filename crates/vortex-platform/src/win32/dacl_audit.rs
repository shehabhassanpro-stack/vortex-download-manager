//! `GetSecurityInfo` kernel DACL auditor and test-only excluded-clipboard helper (`C3-068`, `C3-079`, `C3-081`).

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
    use vortex_error::TraceId;
    use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
        AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        READ_CONTROL,
    };

    use super::KernelDaclAudit;
    use crate::win32::path::to_extended_wide_nul;
    use crate::win32::sid::{LocalAllocGuard, OwnedWin32Handle, sec_err, sid_ptr_to_string};

    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;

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
    pub(super) fn inspect_handle_kernel_dacl(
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
    pub(super) fn inspect_path_kernel_dacl(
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

    #[cfg(any(test, feature = "test-utils"))]
    #[allow(unsafe_code)]
    fn alloc_and_set_clipboard_format(format: u32, payload: &[u8]) -> bool {
        use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL};
        use windows_sys::Win32::System::DataExchange::SetClipboardData;
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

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

    #[cfg(any(test, feature = "test-utils"))]
    #[allow(unsafe_code)]
    pub(super) fn run_with_excluded_clipboard_for_test<R>(
        text: &str,
        probe: impl FnOnce() -> R,
    ) -> Option<R> {
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard,
        };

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
        let _ = path;
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "Kernel DACL audit is Windows-only",
        ))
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

/// Safe live-clipboard ADR-019 exclusion test helper (`C3-079`, gated behind `test-utils`).
#[cfg(all(windows, any(test, feature = "test-utils")))]
#[doc(hidden)]
pub fn run_with_excluded_clipboard_for_test<R>(text: &str, probe: impl FnOnce() -> R) -> Option<R> {
    win_impl::run_with_excluded_clipboard_for_test(text, probe)
}

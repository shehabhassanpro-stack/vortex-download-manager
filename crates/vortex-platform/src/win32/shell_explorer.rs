//! Hardened Windows Explorer reveal (`SHOpenFolderAndSelectItems` + `%SystemRoot%\explorer.exe`
//! fallback immune to CWD planting — `C3-069`, `TH-29`).

use std::path::Path;
#[cfg(any(test, feature = "test-utils"))]
use std::path::PathBuf;

use vortex_application::AppResult;
use vortex_error::TraceId;

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::sanitize_path_for_export;
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows_sys::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};

    use crate::win32::com_sta::run_on_sta_thread;
    use crate::win32::path::to_extended_os_path;
    use crate::win32::shell::win_impl::verify_existing_non_reparse_target;
    use crate::win32::sid::try_os_to_wide_nul;

    struct PidlGuard(*mut ITEMIDLIST);

    impl Drop for PidlGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ILCreateFromPathW`.
                unsafe {
                    ILFree(self.0);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn resolve_system_explorer_exe(trace_id: TraceId) -> AppResult<PathBuf> {
        let mut buf = vec![0_u16; 32_767];
        let cap = u32::try_from(buf.len()).unwrap_or(32_767);
        // SAFETY: `buf` has `cap` writable UTF-16 code units.
        let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), cap) } as usize;
        if len == 0 || len >= buf.len() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "GetWindowsDirectoryW failed while resolving system explorer.exe",
            ));
        }
        let win_dir = PathBuf::from(OsString::from_wide(buf.get(..len).unwrap_or(&[])));
        let explorer = win_dir.join("explorer.exe");
        if !explorer.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "System explorer.exe missing under Windows directory",
            ));
        }
        Ok(explorer)
    }

    pub(super) fn build_explorer_select_command(
        path: &Path,
        trace_id: TraceId,
    ) -> AppResult<(PathBuf, String)> {
        verify_existing_non_reparse_target(path, true, trace_id)?;
        let explorer = resolve_system_explorer_exe(trace_id)?;
        let ext_path = to_extended_os_path(path);
        let ext_str = ext_path.to_string_lossy();
        if ext_str.contains('"') || ext_str.chars().any(char::is_control) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected unsafe characters in Explorer selection path",
            ));
        }
        Ok((explorer, format!("/select,\"{ext_str}\"")))
    }

    #[allow(unsafe_code)]
    pub(super) fn reveal_in_windows_explorer(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let (explorer_exe, select_arg) = build_explorer_select_command(path, trace_id)?;
        let wide_path = try_os_to_wide_nul(path.as_os_str(), trace_id)?;
        let sta_hr = run_on_sta_thread(trace_id, move || {
            // SAFETY: Running on `vortex-win32-sta`; `wide_path` is NUL-terminated UTF-16.
            let pidl = unsafe { ILCreateFromPathW(wide_path.as_ptr()) };
            if pidl.is_null() {
                return Ok(-1);
            }
            let guard = PidlGuard(pidl);
            // SAFETY: `guard.0` is a valid PIDL freed by `PidlGuard::drop`.
            let hr = unsafe { SHOpenFolderAndSelectItems(guard.0, 0, ptr::null(), 0) };
            Ok(hr)
        })?;
        if sta_hr >= 0 {
            return Ok(());
        }
        std::process::Command::new(&explorer_exe)
            .raw_arg(&select_arg)
            .spawn()
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    format!(
                        "Failed launching Explorer for {}: {e}",
                        sanitize_path_for_export(&path.display().to_string(), None)
                    ),
                )
            })?;
        Ok(())
    }
}

/// Resolves the canonical OS `%SystemRoot%\explorer.exe` path immune to CWD planting (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` if the Windows directory or `explorer.exe` cannot be resolved.
#[cfg(any(test, feature = "test-utils"))]
pub fn resolve_system_explorer_exe(trace_id: TraceId) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        win_impl::resolve_system_explorer_exe(trace_id)
    }
    #[cfg(not(windows))]
    {
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows Explorer is Windows-only",
        ))
    }
}

/// Builds the verified `(%SystemRoot%\explorer.exe, /select,"<extended_path>")` command (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-RES-001` if the path is invalid, missing, UNC, or a reparse point.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_explorer_select_command(
    path: &Path,
    trace_id: TraceId,
) -> AppResult<(PathBuf, String)> {
    #[cfg(windows)]
    {
        win_impl::build_explorer_select_command(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "Windows Explorer is Windows-only",
        ))
    }
}

/// Reveals `path` in Windows Explorer on `vortex-win32-sta` with `%SystemRoot%\explorer.exe` fallback (`C3-069`).
pub(crate) fn reveal_in_windows_explorer(path: &Path, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::reveal_in_windows_explorer(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(vortex_error::VortexError::coded(
            vortex_error::ErrorCode::SecPolicyViolation,
            trace_id,
            "reveal_in_windows_explorer is Windows-only",
        ))
    }
}

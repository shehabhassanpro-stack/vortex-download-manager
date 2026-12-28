//! Hardened Windows Explorer, `ShellExecuteW`, URL canonicalization, and volume-space helpers
//! executed on the dedicated `vortex-win32-sta` worker thread (`C3-069`, `TH-03`, `TH-23`, `TH-29`).

use std::path::{Path, PathBuf};

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Validates and canonicalizes a browser URL for `ShellExecuteW` (`C3-069`, `TH-03`).
///
/// Permits only explicit OS settings allowlist entries or canonical `http`/`https` URLs
/// (userinfo forbidden; quotes/spaces percent-encoded via `CanonicalUrl::parse_http`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) for forbidden schemes, userinfo, NUL, or syntax errors.
pub fn validate_and_canonicalize_browser_url(url: &str, trace_id: TraceId) -> AppResult<String> {
    let trimmed = url.trim();
    if trimmed.contains('\0') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected URL containing embedded NUL byte",
        ));
    }
    if matches!(
        trimmed,
        "ms-settings:dateandtime" | "windowsdefender://threat"
    ) {
        return Ok(trimmed.to_owned());
    }
    let canonical = vortex_domain::CanonicalUrl::parse_http(trimmed).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Blocked invalid or disallowed URL for external browser launch (TH-03)",
        )
    })?;
    Ok(canonical.as_str().to_owned())
}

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
    use windows_sys::Win32::Foundation::{FALSE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetDiskFreeSpaceExW, GetFileInformationByHandle, OPEN_EXISTING, ReadFile,
    };
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows_sys::Win32::UI::Shell::{
        ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems, ShellExecuteW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::validate_and_canonicalize_browser_url;
    use crate::com_sta::run_on_sta_thread;
    use crate::win32_security::{
        OwnedWin32Handle, reject_ancestor_reparse_points, to_extended_os_path,
        to_extended_wide_nul, try_os_to_wide_nul, try_to_wide_nul, validate_local_path_lexical,
    };

    const GENERIC_READ_FLAG: u32 = 0x8000_0000;
    const MAX_ZONE_ADS_READ: usize = 8_192;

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
    pub(crate) fn resolve_system_explorer_exe(trace_id: TraceId) -> AppResult<PathBuf> {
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

    #[allow(unsafe_code)]
    fn verify_existing_non_reparse_target(
        path: &Path,
        allow_dir: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        reject_ancestor_reparse_points(path, trace_id)?;
        let wide = to_extended_wide_nul(path, trace_id)?;
        // SAFETY: Opens attributes handle without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedWin32Handle::from_raw(raw) else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!(
                    "Target path does not exist: {}",
                    sanitize_path_for_export(&path.display().to_string(), None)
                ),
            ));
        };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle.raw()` is live and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(handle.raw(), &raw mut info) };
        if ok == FALSE || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Blocked shell operation on reparse point or symlink (TH-29)",
            ));
        }
        if !allow_dir && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Blocked shell file execution on directory target",
            ));
        }
        Ok(())
    }

    pub(crate) fn build_explorer_select_command(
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
    pub(crate) fn reveal_in_windows_explorer(path: &Path, trace_id: TraceId) -> AppResult<()> {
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

    #[allow(unsafe_code)]
    fn verify_motw_zone_present(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let mut ads_os = to_extended_os_path(path);
        ads_os.push(":Zone.Identifier");
        let ads_wide = try_os_to_wide_nul(&ads_os, trace_id)?;
        // SAFETY: Opens `:Zone.Identifier` read-only without following reparse points.
        let raw = unsafe {
            CreateFileW(
                ads_wide.as_ptr(),
                GENERIC_READ_FLAG,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedWin32Handle::from_raw(raw) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Blocked launch of high-risk executable lacking :Zone.Identifier MotW (TH-23)",
            ));
        };
        let mut buf = vec![0_u8; MAX_ZONE_ADS_READ];
        let mut read_bytes: u32 = 0;
        let cap = u32::try_from(buf.len()).unwrap_or(8_192);
        // SAFETY: `handle.raw()` is open for read and `buf` holds `cap` writable bytes.
        let ok = unsafe {
            ReadFile(
                handle.raw(),
                buf.as_mut_ptr(),
                cap,
                &raw mut read_bytes,
                ptr::null_mut(),
            )
        };
        if ok == FALSE || read_bytes == 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Blocked launch of high-risk executable with unreadable :Zone.Identifier (TH-23)",
            ));
        }
        let text = String::from_utf8_lossy(buf.get(..read_bytes as usize).unwrap_or(&[]));
        let has_internet_zone = text.lines().any(|line| {
            line.trim()
                .strip_prefix("ZoneId=")
                .and_then(|v| v.trim().parse::<u32>().ok())
                .is_some_and(|id| id >= 3)
        });
        if !has_internet_zone {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Blocked launch of high-risk executable lacking ZoneId>=3 MotW (TH-23)",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_open_file_target(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
        verify_existing_non_reparse_target(path, false, trace_id)?;
        let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target file has invalid filename",
            )
        })?;
        if vortex_domain::is_high_risk_executable_extension(file_name) {
            verify_motw_zone_present(path, trace_id)?;
        }
        let ext = to_extended_os_path(path);
        let normalized = ext.to_string_lossy();
        let stripped = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
        if stripped.encode_utf16().count() < 260 {
            Ok(PathBuf::from(stripped))
        } else {
            Ok(PathBuf::from(ext))
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let launch_path = validate_open_file_target(path, trace_id)?;
        let wide_file = try_os_to_wide_nul(launch_path.as_os_str(), trace_id)?;
        let safe_display = sanitize_path_for_export(&path.display().to_string(), None);
        run_on_sta_thread(trace_id, move || {
            // SAFETY: Runs on `vortex-win32-sta`; `ptr::null()` uses default verb honoring MotW.
            let hinst = unsafe {
                ShellExecuteW(
                    ptr::null_mut(),
                    ptr::null(),
                    wide_file.as_ptr(),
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
                        "ShellExecuteW failed opening {safe_display} (code {})",
                        hinst as isize
                    ),
                ));
            }
            Ok(())
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
        let canonical = validate_and_canonicalize_browser_url(url, trace_id)?;
        let wide_target = try_to_wide_nul(&canonical, trace_id)?;
        let wide_verb = try_to_wide_nul("open", trace_id)?;
        run_on_sta_thread(trace_id, move || {
            // SAFETY: Runs on `vortex-win32-sta`; `wide_target` is canonicalized URL UTF-16.
            let hinst = unsafe {
                ShellExecuteW(
                    ptr::null_mut(),
                    wide_verb.as_ptr(),
                    wide_target.as_ptr(),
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
        })
    }

    #[allow(unsafe_code)]
    pub(crate) fn query_free_disk_bytes(target_dir: &Path) -> Option<u64> {
        let tid = TraceId::new();
        validate_local_path_lexical(target_dir, tid).ok()?;
        let mut probe = target_dir;
        while !probe.exists() {
            probe = probe.parent()?;
        }
        if probe.is_file() {
            probe = probe.parent()?;
        }
        reject_ancestor_reparse_points(probe, tid).ok()?;
        let wide = to_extended_wide_nul(probe, tid).ok()?;
        // SAFETY: Verifies existing directory is non-reparse before querying volume space.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return None;
        }
        let handle = OwnedWin32Handle::from_raw(raw)?;
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle.raw()` is live and `info` is valid stack storage.
        let info_ok = unsafe { GetFileInformationByHandle(handle.raw(), &raw mut info) };
        if info_ok == FALSE
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return None;
        }
        drop(handle);

        let mut free_avail: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 path and `free_avail` is stack `u64`.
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
}

#[cfg(not(windows))]
mod non_win_impl {
    use std::path::{Path, PathBuf};

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::validate_and_canonicalize_browser_url;

    fn win_only(trace_id: TraceId, op: &str) -> VortexError {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("{op} is Windows-only"),
        )
    }

    pub(crate) fn resolve_system_explorer_exe(trace_id: TraceId) -> AppResult<PathBuf> {
        Err(win_only(trace_id, "Windows Explorer"))
    }
    pub(crate) fn build_explorer_select_command(
        _: &Path,
        trace_id: TraceId,
    ) -> AppResult<(PathBuf, String)> {
        Err(win_only(trace_id, "Windows Explorer"))
    }
    pub(crate) fn reveal_in_windows_explorer(_: &Path, trace_id: TraceId) -> AppResult<()> {
        Err(win_only(trace_id, "reveal_in_windows_explorer"))
    }
    pub(crate) fn validate_open_file_target(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
        if !path.is_file() {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                "Target file missing",
            ));
        }
        Ok(path.to_path_buf())
    }
    pub(crate) fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let _ = validate_open_file_target(path, trace_id)?;
        Err(win_only(trace_id, "ShellExecuteW"))
    }
    pub(crate) fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
        let _ = validate_and_canonicalize_browser_url(url, trace_id)?;
        Err(win_only(trace_id, "ShellExecuteW"))
    }
    pub(crate) fn query_free_disk_bytes(_: &Path) -> Option<u64> {
        None
    }
}

/// Resolves the canonical OS `%SystemRoot%\explorer.exe` path immune to CWD planting (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` if the Windows directory or `explorer.exe` cannot be resolved.
pub fn resolve_system_explorer_exe(trace_id: TraceId) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        win_impl::resolve_system_explorer_exe(trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::resolve_system_explorer_exe(trace_id)
    }
}

/// Builds the verified `(%SystemRoot%\explorer.exe, /select,"<extended_path>")` command (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-RES-001` if the path is invalid, missing, UNC, or a reparse point.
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
        non_win_impl::build_explorer_select_command(path, trace_id)
    }
}

/// Reveals `path` in Windows Explorer on `vortex-win32-sta` with `%SystemRoot%\explorer.exe` fallback (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001`, `VTX-RES-001`, or `VTX-DISK-002` on validation or shell launch failure.
pub fn reveal_in_windows_explorer(path: &Path, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::reveal_in_windows_explorer(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::reveal_in_windows_explorer(path, trace_id)
    }
}

/// Validates a target file for safe shell opening (`TH-23`, `TH-29`, `C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` for UNC/reparse/untagged high-risk executables or `VTX-RES-001` if missing.
pub fn validate_open_file_target(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        win_impl::validate_open_file_target(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::validate_open_file_target(path, trace_id)
    }
}

/// Opens a validated local file via `ShellExecuteW` on `vortex-win32-sta` (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001`, `VTX-RES-001`, or `VTX-DISK-002` on validation or launch failure.
pub fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::open_file_with_shell_execute(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::open_file_with_shell_execute(path, trace_id)
    }
}

/// Opens a validated canonical `http`/`https` URL via `ShellExecuteW` on `vortex-win32-sta` (`C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-DISK-002` on disallowed URL or launch failure.
pub fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::open_safe_url_with_shell_execute(url, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::open_safe_url_with_shell_execute(url, trace_id)
    }
}

/// Queries free bytes on the local volume hosting `target_dir` while blocking UNC/reparse paths (`C3-069`).
#[must_use]
pub fn query_free_disk_bytes(target_dir: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        win_impl::query_free_disk_bytes(target_dir)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::query_free_disk_bytes(target_dir)
    }
}

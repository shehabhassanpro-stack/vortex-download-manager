//! Hardened Windows `ShellExecuteW`, URL canonicalization, `TH-23` `MotW` executable checks,
//! and local volume free-space queries (`C3-069`, `TH-03`, `TH-23`, `TH-29`).

use std::path::Path;
#[cfg(any(test, feature = "test-utils"))]
use std::path::PathBuf;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Validates and canonicalizes a browser URL for `ShellExecuteW` (`C3-069`, `TH-03`).
///
/// Permits only explicit OS settings allowlist entries or canonical `http`/`https` URLs.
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
pub(super) mod win_impl {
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
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::validate_and_canonicalize_browser_url;
    use crate::win32::com_sta::run_on_sta_thread;
    use crate::win32::path::{
        reject_ancestor_reparse_points, to_extended_os_path, to_extended_wide_nul,
        validate_local_path_lexical,
    };
    use crate::win32::sid::{OwnedWin32Handle, try_os_to_wide_nul, try_to_wide_nul};

    const GENERIC_READ_FLAG: u32 = 0x8000_0000;
    const MAX_ZONE_ADS_READ: usize = 8_192;

    #[allow(unsafe_code)]
    pub(crate) fn verify_existing_non_reparse_target(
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

    pub(super) fn validate_open_file_target(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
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
    pub(super) fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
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
    pub(super) fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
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
    pub(super) fn query_free_disk_bytes(target_dir: &Path) -> Option<u64> {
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

/// Validates a target file for safe shell opening (`TH-23`, `TH-29`, `C3-069`).
///
/// # Errors
/// Returns `VTX-SEC-001` for UNC/reparse/untagged high-risk executables or `VTX-RES-001` if missing.
#[cfg(any(test, feature = "test-utils"))]
pub fn validate_open_file_target(path: &Path, trace_id: TraceId) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        win_impl::validate_open_file_target(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        if !path.is_file() {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                "Target file missing",
            ));
        }
        Ok(path.to_path_buf())
    }
}

/// Opens a validated local file via `ShellExecuteW` on `vortex-win32-sta` (`C3-069`).
pub(crate) fn open_file_with_shell_execute(path: &Path, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::open_file_with_shell_execute(path, trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = validate_open_file_target(path, trace_id)?;
        Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "ShellExecuteW is Windows-only",
        ))
    }
}

/// Opens a validated canonical `http`/`https` URL via `ShellExecuteW` on `vortex-win32-sta` (`C3-069`).
pub(crate) fn open_safe_url_with_shell_execute(url: &str, trace_id: TraceId) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::open_safe_url_with_shell_execute(url, trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = validate_and_canonicalize_browser_url(url, trace_id)?;
        Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "ShellExecuteW is Windows-only",
        ))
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
        let _ = target_dir;
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn browser_url_validator_allows_safe_targets_and_blocks_schemes_or_nul() {
        let tid = TraceId::new();
        assert_eq!(
            validate_and_canonicalize_browser_url("ms-settings:dateandtime", tid).unwrap(),
            "ms-settings:dateandtime"
        );
        assert!(validate_and_canonicalize_browser_url("https://example.com/a", tid).is_ok());
        for bad in [
            "file:///C:/Windows/cmd.exe",
            "javascript:alert(1)",
            "https://a.test/\0x",
        ] {
            assert_eq!(
                validate_and_canonicalize_browser_url(bad, tid)
                    .unwrap_err()
                    .code(),
                ErrorCode::SecPolicyViolation
            );
        }
    }
}

//! Local Win32 lexical path validation, extended `\\?\` path helpers, ancestor reparse-point
//! checks, and local volume space queries (`TH-29`, `C3-068`, `C3-069`, `C3-074`, `UI-03`).

use std::path::{Component, Path, Prefix};

/// Normalizes a local path to its uppercase volume root key (e.g., `"C:\\"` or `"/"`).
#[must_use]
pub(crate) fn normalize_volume_root(path: &Path) -> String {
    for comp in path.components() {
        if let Component::Prefix(prefix) = comp {
            match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
                    let upper = letter.to_ascii_uppercase() as char;
                    return format!("{upper}:\\");
                }
                _ => {}
            }
        }
    }
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if let [drive, b':', ..] = stripped.as_bytes()
        && drive.is_ascii_alphabetic()
    {
        let upper = drive.to_ascii_uppercase() as char;
        return format!("{upper}:\\");
    }
    if path.has_root() {
        return "/".to_owned();
    }
    String::new()
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::TraceId;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FALSE, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FindClose,
        FindFirstFileW, GetDiskFreeSpaceExW, GetFileInformationByHandle, OPEN_EXISTING,
        WIN32_FIND_DATAW,
    };

    use super::super::sid::{OwnedWin32Handle, sec_err, try_os_to_wide_nul};

    fn is_benign_cloud_reparse_tag(tag: u32) -> bool {
        (tag & 0xFFFF_0FFF) == 0x9000_001A
    }

    pub(crate) fn validate_local_path_lexical(path: &Path, trace_id: TraceId) -> AppResult<()> {
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(sec_err(trace_id, "Path must be absolute (TH-29)"));
        }
        let _ = try_os_to_wide_nul(path.as_os_str(), trace_id)?;
        for comp in path.components() {
            match comp {
                Component::ParentDir | Component::CurDir => {
                    return Err(sec_err(trace_id, "Rejected path traversal segment (TH-29)"));
                }
                Component::Prefix(p)
                    if matches!(
                        p.kind(),
                        Prefix::UNC(..)
                            | Prefix::VerbatimUNC(..)
                            | Prefix::DeviceNS(_)
                            | Prefix::Verbatim(_)
                    ) =>
                {
                    return Err(sec_err(
                        trace_id,
                        "Rejected UNC or Win32 device namespace path (TH-29)",
                    ));
                }
                Component::Prefix(_) | Component::Normal(_) | Component::RootDir => {}
            }
        }
        Ok(())
    }

    pub(crate) fn to_extended_os_path(path: &Path) -> OsString {
        let has_verbatim = path
            .components()
            .next()
            .is_some_and(|c| matches!(c, Component::Prefix(p) if p.kind().is_verbatim()));
        if has_verbatim || !path.is_absolute() {
            return path.as_os_str().to_os_string();
        }
        let mut out = OsString::from(r"\\?\");
        out.push(path.as_os_str());
        out
    }

    pub(crate) fn to_extended_wide_nul(path: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        try_os_to_wide_nul(&to_extended_os_path(path), trace_id)
    }

    #[allow(unsafe_code)]
    fn reject_single_entry_reparse(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let mut units: Vec<u16> = to_extended_os_path(path).encode_wide().collect();
        if units.contains(&0) {
            return Err(sec_err(trace_id, "Embedded NUL in path (TH-29)"));
        }
        while matches!(units.last(), Some(&0x5C | &0x2F)) {
            units.pop();
        }
        if units.len() <= 3 || units.last() == Some(&u16::from(b':')) {
            return Ok(());
        }
        units.push(0);
        // SAFETY: `WIN32_FIND_DATAW` is a plain Win32 POD struct where all-zeroes is valid.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `units` is NUL-terminated UTF-16 and `data` is valid stack storage.
        let handle = unsafe { FindFirstFileW(units.as_ptr(), &raw mut data) };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: Reads thread-local Win32 error immediately after `FindFirstFileW`.
            let err = unsafe { GetLastError() };
            if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                return Ok(());
            }
            return Err(sec_err(
                trace_id,
                format!("FindFirstFileW failed closed on ancestor (Win32 {err}, TH-29)"),
            ));
        }
        // SAFETY: `handle` is valid and closed exactly once.
        unsafe {
            let _ = FindClose(handle);
        }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && !is_benign_cloud_reparse_tag(data.dwReserved0)
        {
            return Err(sec_err(
                trace_id,
                format!(
                    "Rejected NTFS reparse point/junction (tag {:#X}, TH-29)",
                    data.dwReserved0
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn reject_ancestor_reparse_points(path: &Path, trace_id: TraceId) -> AppResult<()> {
        validate_local_path_lexical(path, trace_id)?;
        let mut acc = PathBuf::new();
        for comp in path.components() {
            acc.push(comp.as_os_str());
            if matches!(comp, Component::Normal(_)) {
                reject_single_entry_reparse(&acc, trace_id)?;
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn query_volume_space_stats(target_dir: &Path) -> Option<(u64, u64)> {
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
        // SAFETY: Opens existing directory attributes handle without following reparse points.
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
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct where zeroes are valid.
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
        let mut total_bytes: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and both output pointers reference stack `u64`s.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &raw mut free_avail,
                &raw mut total_bytes,
                ptr::null_mut(),
            )
        };
        (ok != FALSE).then_some((free_avail, total_bytes))
    }
}

#[cfg(windows)]
pub(crate) use win_impl::{
    reject_ancestor_reparse_points, to_extended_os_path, to_extended_wide_nul,
    validate_local_path_lexical,
};

/// Queries `(free_bytes, total_bytes)` on the local volume hosting `target_dir` while blocking
/// UNC, relative, traversal, and reparse-point paths (`TH-29`, `UI-03`).
#[must_use]
pub(crate) fn query_volume_space_stats(target_dir: &Path) -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        win_impl::query_volume_space_stats(target_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = target_dir;
        None
    }
}

#[cfg(test)]
#[cfg(windows)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;
    use vortex_error::{ErrorCode, TraceId};

    use super::*;

    #[test]
    fn lexical_path_validator_blocks_unc_device_and_traversal() {
        let tid = TraceId::new();
        for bad in [
            Path::new(r"relative\path"),
            Path::new(r"C:\Downloads\..\evil"),
            Path::new(r"\\server\share\file.bin"),
            Path::new(r"\\.\PhysicalDrive0"),
        ] {
            assert_eq!(
                validate_local_path_lexical(bad, tid).unwrap_err().code(),
                ErrorCode::SecPolicyViolation
            );
        }
        assert!(validate_local_path_lexical(Path::new(r"C:\Downloads\file.bin"), tid).is_ok());
        assert_eq!(normalize_volume_root(Path::new(r"c:\Downloads")), r"C:\");
        let (free, total) = query_volume_space_stats(&std::env::temp_dir()).unwrap();
        assert!(total > 0);
        assert!(free <= total);
        assert_eq!(query_volume_space_stats(Path::new(r"\\evil\share")), None);
    }
}

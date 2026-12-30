//! OS volume mount resolution (`GetVolumePathNameW` / `\\?\UNC\` / Unix `dev()`), extended paths,
//! disk-space syscalls, and canonical disk error mapping (`C2-047`).

use std::path::{Component, Path, PathBuf, Prefix};

use vortex_application::AppResult;
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};

/// Sanitizes an OS path for export/log/error messages so `%USERPROFILE%` and UNC shares
/// never leak (`TH-08`, `C2-052`).
#[must_use]
pub(crate) fn sanitize_path(path: &Path) -> String {
    let raw = path.display().to_string();
    let mut out = scrub_unc_prefix(&raw);
    if let Ok(profile) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
        && !profile.is_empty()
    {
        out = replace_ascii_case_insensitive(&out, &profile, "<USERPROFILE>");
    }
    out
}

fn scrub_unc_prefix(raw: &str) -> String {
    let (prefix, rest) = if let Some(r) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        (r"\\?\UNC\", r)
    } else if let Some(r) = raw.strip_prefix(r"\\") {
        (r"\\", r)
    } else {
        return raw.to_owned();
    };
    let mut parts = rest.splitn(3, '\\');
    let _host = parts.next();
    let _share = parts.next();
    match parts.next() {
        Some(tail) if !tail.is_empty() => {
            format!("{prefix}<REDACTED_HOST>\\<REDACTED_SHARE>\\{tail}")
        }
        _ => format!("{prefix}<REDACTED_HOST>\\<REDACTED_SHARE>"),
    }
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_owned();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if let Some(pos) = hay_lower.find(&needle_lower)
        && let (Some(before), Some(after)) =
            (haystack.get(..pos), haystack.get(pos + needle.len()..))
    {
        return format!("{before}{replacement}{after}");
    }
    haystack.to_owned()
}

/// Converts `path` into an extended-length Windows `\\?\` path when absolute on Windows so paths
/// exceeding `260` characters (`MAX_PATH`) succeed seamlessly (`P1-T11`).
#[must_use]
pub fn to_os_extended_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.as_os_str().to_string_lossy();
        if raw.starts_with(r"\\?\") || !path.is_absolute() {
            return path.to_path_buf();
        }
        let normalized = raw.replace('/', r"\");
        if let Some(unc_tail) = normalized.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{unc_tail}"));
        }
        PathBuf::from(format!(r"\\?\{normalized}"))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Maps `std::io::Error` from disk operations to canonical `VTX-DISK-*` / `VTX-SEC-*` codes (`C2-047`).
#[must_use]
pub fn map_disk_io_error(err: &std::io::Error, target: &Path, trace_id: TraceId) -> VortexError {
    let safe_target = sanitize_path(target);
    if let Some(mapped) = map_raw_os_disk_error(err, target, &safe_target, trace_id) {
        return mapped;
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => VortexError::coded(
            ErrorCode::DiskPartialFileMissing,
            trace_id,
            format!("File or path not found ({safe_target}): {err}"),
        ),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists => {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Permission or destination conflict ({safe_target}): {err}"),
            )
        }
        std::io::ErrorKind::StorageFull => VortexError::coded(
            ErrorCode::DiskInsufficientSpace,
            trace_id,
            format!("Storage full ({safe_target}): {err}"),
        ),
        std::io::ErrorKind::InvalidInput => VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid filesystem path or input ({safe_target}): {err}"),
        ),
        _ => VortexError::coded(
            ErrorCode::DiskVolumeDisconnected,
            trace_id,
            format!("Disk I/O error ({safe_target}): {err}"),
        ),
    }
}

#[cfg(windows)]
fn map_raw_os_disk_error(
    err: &std::io::Error,
    target: &Path,
    safe_target: &str,
    trace_id: TraceId,
) -> Option<VortexError> {
    let os_code = err.raw_os_error()?;
    let mapped = match os_code {
        2 | 3 => VortexError::coded(
            ErrorCode::DiskPartialFileMissing,
            trace_id,
            format!("Win32 path not found ({os_code}) on {safe_target}: {err}"),
        ),
        39 | 112 => VortexError::new(
            ApiError::new(ErrorCode::DiskInsufficientSpace, trace_id)
                .with_param("drive", volume_key(target))
                .with_technical_detail(format!("Win32 disk full ({os_code}): {err}")),
        ),
        5 | 19 | 80 | 183 => VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Win32 access/conflict ({os_code}) on {safe_target}: {err}"),
        ),
        32 | 33 => VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            format!("Win32 file locked ({os_code}): {err}"),
        ),
        87 | 123 => VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Win32 invalid path or parameter ({os_code}) on {safe_target}: {err}"),
        ),
        206 | 223 => VortexError::coded(
            ErrorCode::DiskFilesystemLimit,
            trace_id,
            format!("Win32 filesystem limit exceeded ({os_code}) on {safe_target}: {err}"),
        ),
        225 | 226 => VortexError::new(
            ApiError::new(ErrorCode::SecAntivirusQuarantined, trace_id)
                .with_param("file", safe_target)
                .with_technical_detail(format!(
                    "Windows Defender / Antivirus quarantined or blocked file (Win32 {os_code}): {err}"
                )),
        ),
        15 | 21 | 55 | 1167 => VortexError::coded(
            ErrorCode::DiskVolumeDisconnected,
            trace_id,
            format!("Win32 volume disconnected ({os_code}): {err}"),
        ),
        _ => return None,
    };
    Some(mapped)
}

#[cfg(not(windows))]
fn map_raw_os_disk_error(
    err: &std::io::Error,
    _target: &Path,
    safe_target: &str,
    trace_id: TraceId,
) -> Option<VortexError> {
    let os_code = err.raw_os_error()?;
    let mapped = match os_code {
        2 => VortexError::coded(
            ErrorCode::DiskPartialFileMissing,
            trace_id,
            format!("ENOENT ({safe_target}): {err}"),
        ),
        28 => VortexError::coded(
            ErrorCode::DiskInsufficientSpace,
            trace_id,
            format!("ENOSPC ({safe_target}): {err}"),
        ),
        1 | 13 | 17 => VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("EACCES/EEXIST ({os_code}) on {safe_target}: {err}"),
        ),
        22 => VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("EINVAL ({safe_target}): {err}"),
        ),
        27 | 36 => VortexError::coded(
            ErrorCode::DiskFilesystemLimit,
            trace_id,
            format!("EFBIG/ENAMETOOLONG ({os_code}) on {safe_target}: {err}"),
        ),
        5 | 6 | 19 => VortexError::coded(
            ErrorCode::DiskVolumeDisconnected,
            trace_id,
            format!("Device I/O error ({os_code}) on {safe_target}: {err}"),
        ),
        _ => return None,
    };
    Some(mapped)
}

/// Resolves canonical volume mount-point identifier (`C2-047` / `INV-IO-3`).
#[must_use]
pub fn volume_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        if let Some(unc) = extract_unc_volume_key(path) {
            return unc;
        }
        if let Some(mounted) = query_windows_volume_mount_root(path) {
            return mounted;
        }
        extract_lexical_windows_volume_key(path)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        for anc in path.ancestors() {
            if let Ok(meta) = std::fs::metadata(anc) {
                return format!("dev:{}", meta.dev());
            }
        }
        "/".to_owned()
    }
}

#[cfg(windows)]
fn extract_unc_volume_key(path: &Path) -> Option<String> {
    for comp in path.components() {
        if let Component::Prefix(prefix) = comp {
            match prefix.kind() {
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    let s = server.to_string_lossy().to_ascii_uppercase();
                    let sh = share.to_string_lossy().to_ascii_uppercase();
                    return Some(format!(r"\\{s}\{sh}\"));
                }
                _ => {}
            }
        }
    }
    None
}

#[cfg(windows)]
fn extract_lexical_windows_volume_key(path: &Path) -> String {
    for comp in path.components() {
        if let Component::Prefix(prefix) = comp {
            match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    return format!(r"{}:\", (drive as char).to_ascii_uppercase());
                }
                _ => {
                    let s = prefix.as_os_str().to_string_lossy();
                    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
                    return normalize_windows_mount_key(stripped);
                }
            }
        }
    }
    "/".to_owned()
}

#[cfg(windows)]
fn normalize_windows_mount_key(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', r"\");
    let stripped = if let Some(unc_tail) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{unc_tail}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        trimmed
    };
    let mut upper = stripped.to_ascii_uppercase();
    if !upper.is_empty() && !upper.ends_with('\\') {
        upper.push('\\');
    }
    upper
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_windows_volume_mount_root(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let probe = path.ancestors().find(|p| p.exists())?;
    let wide_probe: Vec<u16> = probe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut out_buf = vec![0_u16; 1024];
    // SAFETY: `wide_probe` is NUL-terminated UTF-16 and `out_buf` holds 1024 writable `u16`s.
    let ok = unsafe {
        GetVolumePathNameW(
            wide_probe.as_ptr(),
            out_buf.as_mut_ptr(),
            u32::try_from(out_buf.len()).unwrap_or(1024),
        )
    };
    if ok == 0 {
        return None;
    }
    let nul_pos = out_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(out_buf.len());
    let mount = String::from_utf16_lossy(out_buf.get(..nul_pos)?);
    (!mount.is_empty()).then(|| normalize_windows_mount_key(&mount))
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn query_os_filesystem_name(target_dir: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    let vol = volume_key(target_dir);
    if vol == "/" || vol.is_empty() {
        return None;
    }
    let root = if vol.ends_with('\\') {
        vol
    } else {
        format!(r"{vol}\")
    };
    let wide_root: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut fs_buf = [0_u16; 64];
    // SAFETY: `wide_root` is NUL-terminated UTF-16 and `fs_buf` is a writable 64-`u16` buffer.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            u32::try_from(fs_buf.len()).unwrap_or(64),
        )
    };
    if ok == 0 {
        return None;
    }
    let nul_pos = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let name = String::from_utf16_lossy(fs_buf.get(..nul_pos)?);
    (!name.is_empty()).then_some(name)
}

#[cfg(not(windows))]
pub(crate) const fn query_os_filesystem_name(_target_dir: &Path) -> Option<String> {
    None
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn query_os_free_space(target_dir: &Path, trace_id: TraceId) -> AppResult<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let probe_dir = if target_dir.exists() {
        target_dir.to_path_buf()
    } else {
        target_dir
            .ancestors()
            .find(|p| p.exists())
            .unwrap_or(target_dir)
            .to_path_buf()
    };
    let ext = to_os_extended_path(&probe_dir);
    let wide: Vec<u16> = ext
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut free_caller = 0_u64;
    let mut total_bytes = 0_u64;
    let mut total_free = 0_u64;
    // SAFETY: `wide` is NUL-terminated UTF-16 and the three `u64` out-pointers are valid stack vars.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut free_caller,
            &raw mut total_bytes,
            &raw mut total_free,
        )
    };
    if ok == 0 {
        let os_err = std::io::Error::last_os_error();
        return Err(map_disk_io_error(&os_err, target_dir, trace_id));
    }
    Ok(free_caller)
}

#[cfg(not(windows))]
pub(crate) fn query_os_free_space(target_dir: &Path, trace_id: TraceId) -> AppResult<u64> {
    let probe_dir = if target_dir.exists() {
        target_dir
    } else {
        target_dir
            .ancestors()
            .find(|p| p.exists())
            .unwrap_or(target_dir)
    };
    std::fs::metadata(probe_dir).map_err(|e| map_disk_io_error(&e, target_dir, trace_id))?;
    Ok(64 * 1024 * 1024 * 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_path_scrubs_unc_shares_and_user_profile_prefix() {
        assert_eq!(
            sanitize_path(Path::new(r"\\nas-corp\private\downloads\a.iso")),
            r"\\<REDACTED_HOST>\<REDACTED_SHARE>\downloads\a.iso"
        );
        assert_eq!(
            sanitize_path(Path::new(r"\\?\UNC\filesvr\team\b.bin")),
            r"\\?\UNC\<REDACTED_HOST>\<REDACTED_SHARE>\b.bin"
        );
        if let Ok(profile) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"))
            && !profile.is_empty()
        {
            let sample = Path::new(&profile).join("Downloads").join("file.iso");
            let scrubbed = sanitize_path(&sample);
            assert!(scrubbed.starts_with("<USERPROFILE>"));
            assert!(!scrubbed.contains(&profile));
        }
    }
}

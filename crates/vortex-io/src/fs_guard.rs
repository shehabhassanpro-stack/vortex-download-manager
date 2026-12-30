//! Fail-closed handle-anchored NTFS `TH-29` reparse-point & TOCTOU guard (`C2-045` / `BP01 §2.4`).
//!
//! Enforces full lexical validation (zero `..`/`.`/UNC/`\\.\`/ADS/reserved Windows devices),
//! full ancestor directory reparse-point walking, `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`
//! on Unix) handle opens, fail-closed `GetFileInformationByHandle`, `32,767`-UTF16
//! `GetFinalPathNameByHandleW` separator-bounded prefix checks via `CompareStringOrdinal`, and
//! per-retry verified non-overwriting atomic renames (`MoveFileExW`).

use std::fs::{self, File};
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Duration;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::failpoints::check_failpoint;
use crate::fs_guard_os::{
    move_file_once, open_verified_os, reject_dir_entry_reparse, verify_dst_parent_in_anchor,
};
use crate::space::{map_disk_io_error, sanitize_path, to_os_extended_path};

/// Maximum extended NTFS path length in UTF-16 code units (`C2-045` / `BP01 §2.4`).
pub const NTFS_MAX_EXTENDED_PATH_UTF16: usize = 32_767;

/// File open mode enforced by [`open_verified_regular_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeOpenMode {
    /// Existing regular file read-only (`create = false` — never creates missing `.vortex`!).
    ReadExisting,
    /// Read/write create (`.vortex` or staging sidecar), truncating strictly after verification.
    ReadWriteCreate {
        /// Truncate the verified handle to 0 bytes after handle validation succeeds.
        truncate_after_verify: bool,
        /// Open with `FILE_FLAG_OVERLAPPED` on Windows for true IOCP scatter-write parallelism.
        overlapped: bool,
    },
}

const RESERVED_WINDOWS_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9",
];

pub(crate) fn sec_violation(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

fn has_embedded_nul(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().any(|u| u == 0)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
}

fn is_reserved_windows_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    RESERVED_WINDOWS_DEVICES
        .iter()
        .any(|&dev| stem.eq_ignore_ascii_case(dev))
}

/// Validates `path` lexically before touching the filesystem (`C2-045`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) on relative paths, `..`/`.` traversal,
/// device prefixes (`\\.\`), disallowed UNC paths, embedded NUL, NTFS ADS `:`, or reserved
/// Windows device names.
pub fn validate_lexical_path(
    path: &Path,
    allow_unc: bool,
    check_leaf_name: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    if path.as_os_str().is_empty() || !path.is_absolute() || has_embedded_nul(path) {
        return Err(sec_violation(
            trace_id,
            format!(
                "Rejected non-absolute or NUL-bearing path (TH-29): {}",
                sanitize_path(path)
            ),
        ));
    }
    for comp in path.components() {
        validate_path_component(comp, path, allow_unc, trace_id)?;
    }
    if check_leaf_name {
        let Some(leaf) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(sec_violation(
                trace_id,
                "Missing or invalid target filename (TH-29)",
            ));
        };
        if leaf.is_empty() || is_reserved_windows_name(leaf) {
            return Err(sec_violation(
                trace_id,
                format!("Rejected reserved Windows device filename (TH-29): {leaf}"),
            ));
        }
    }
    Ok(())
}

fn validate_path_component(
    comp: Component<'_>,
    path: &Path,
    allow_unc: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    match comp {
        Component::ParentDir | Component::CurDir => Err(sec_violation(
            trace_id,
            format!(
                "Rejected path traversal component (TH-29): {}",
                sanitize_path(path)
            ),
        )),
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::DeviceNS(_) | Prefix::Verbatim(_) => Err(sec_violation(
                trace_id,
                "Rejected Win32 device or opaque verbatim namespace path (TH-29)",
            )),
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) if !allow_unc => Err(sec_violation(
                trace_id,
                "Rejected UNC network path where local-only storage is required (TH-29)",
            )),
            _ => Ok(()),
        },
        Component::Normal(seg) => {
            let s = seg.to_string_lossy();
            if s.contains(':') || s.chars().any(char::is_control) {
                return Err(sec_violation(
                    trace_id,
                    "Rejected NTFS Alternate Data Stream or control character in path (TH-29)",
                ));
            }
            Ok(())
        }
        Component::RootDir => Ok(()),
    }
}

fn component_eq(a: Component<'_>, b: Component<'_>) -> bool {
    #[cfg(windows)]
    {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Verifies lexically that `candidate` resides at or strictly inside `anchor_dir` (`C2-045`).
///
/// # Errors
/// Returns `VTX-SEC-001` if `candidate` escapes `anchor_dir` (including sibling prefixes like
/// `<root>_evil`).
pub fn validate_lexical_containment(
    anchor_dir: &Path,
    candidate: &Path,
    require_strict_child: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    let anchor_comps: Vec<Component<'_>> = anchor_dir.components().collect();
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    let len_ok = if require_strict_child {
        cand_comps.len() > anchor_comps.len()
    } else {
        cand_comps.len() >= anchor_comps.len()
    };
    if !len_ok
        || !anchor_comps
            .iter()
            .zip(cand_comps.iter())
            .all(|(&a, &b)| component_eq(a, b))
    {
        return Err(sec_violation(
            trace_id,
            format!(
                "Path escaped expected anchor directory (TH-29): {}",
                sanitize_path(candidate)
            ),
        ));
    }
    Ok(())
}

/// Creates `target_dir` inside `anchor_dir` step-by-step while rejecting any symlink/junction
/// ancestor (`C2-045`).
///
/// # Errors
/// Returns `VTX-SEC-001` on any reparse point or traversal, or `VTX-DISK-*` on OS failure.
pub fn ensure_verified_dir(
    anchor_dir: &Path,
    target_dir: &Path,
    allow_unc: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_path(anchor_dir, allow_unc, false, trace_id)?;
    validate_lexical_path(target_dir, allow_unc, false, trace_id)?;
    validate_lexical_containment(anchor_dir, target_dir, false, trace_id)?;
    walk_ancestors_reject_reparse(target_dir, trace_id)?;

    let ext_target = to_os_extended_path(target_dir);
    if !ext_target.exists() {
        let mut cursor = PathBuf::new();
        for comp in target_dir.components() {
            cursor.push(comp);
            let ext_cur = to_os_extended_path(&cursor);
            if !ext_cur.exists() {
                match fs::create_dir(&ext_cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(map_disk_io_error(&e, &cursor, trace_id)),
                }
            }
            reject_dir_entry_reparse(&cursor, trace_id)?;
        }
    }
    walk_ancestors_reject_reparse(target_dir, trace_id)
}

/// Opens `target_path` strictly inside `anchor_dir` with zero TOCTOU window (`C2-045`).
///
/// # Errors
/// Returns `VTX-SEC-001` on reparse-point/junction/prefix escape, `VTX-DISK-006` if `ReadExisting`
/// target does not exist, or `VTX-DISK-*` on other OS I/O errors.
pub fn open_verified_regular_file(
    anchor_dir: &Path,
    target_path: &Path,
    mode: SafeOpenMode,
    allow_unc: bool,
    trace_id: TraceId,
) -> AppResult<File> {
    validate_lexical_path(anchor_dir, allow_unc, false, trace_id)?;
    validate_lexical_path(target_path, allow_unc, true, trace_id)?;
    validate_lexical_containment(anchor_dir, target_path, true, trace_id)?;

    let parent = target_path
        .parent()
        .ok_or_else(|| sec_violation(trace_id, "Target path has no parent directory (TH-29)"))?;
    walk_ancestors_reject_reparse(parent, trace_id)?;
    open_verified_os(anchor_dir, parent, target_path, mode, trace_id)
}

/// Policy options controlling verified atomic renames (`C2-045`).
#[derive(Debug, Clone, Copy)]
pub struct RenamePolicy<'a> {
    /// Permit replacing an existing regular file at `dst`.
    pub overwrite_existing: bool,
    /// Permit UNC paths (must remain `false` for local-only storage).
    pub allow_unc: bool,
    /// Retry `ERROR_ACCESS_DENIED` (5) alongside sharing violations (e.g., transient AV locks).
    pub retry_access_denied: bool,
    /// Delay schedule (in ms) between bounded retry attempts.
    pub delays_ms: &'a [u64],
}

/// Verifies `src` and `dst` parents on EVERY retry attempt and renames atomically via
/// `MoveFileExW(MOVEFILE_WRITE_THROUGH)` without `MOVEFILE_REPLACE_EXISTING` unless
/// `policy.overwrite_existing == true` (`C2-045`).
///
/// # Errors
/// Returns `VTX-SEC-001` on reparse-point swap or traversal, `VTX-DISK-003` if locked past
/// retries, `VTX-DISK-002` if destination already exists when `!policy.overwrite_existing`, or `VTX-DISK-*`.
pub fn rename_verified_no_overwrite(
    anchor_dir: &Path,
    src: &Path,
    dst: &Path,
    policy: RenamePolicy<'_>,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_path(anchor_dir, policy.allow_unc, false, trace_id)?;
    validate_lexical_path(src, policy.allow_unc, true, trace_id)?;
    validate_lexical_path(dst, policy.allow_unc, true, trace_id)?;
    validate_lexical_containment(anchor_dir, src, true, trace_id)?;
    validate_lexical_containment(anchor_dir, dst, true, trace_id)?;

    for (attempt, &delay_ms) in policy.delays_ms.iter().enumerate() {
        verify_rename_endpoints(anchor_dir, src, dst, trace_id)?;
        if check_failpoint!("io.rename_sharing_violation", trace_id).is_err() {
            tracing::warn!(
                error_code = %ErrorCode::DiskFileLocked,
                %trace_id,
                attempt = attempt + 1,
                "Simulated ERROR_SHARING_VIOLATION during verified rename; retrying"
            );
            std::thread::sleep(Duration::from_millis(delay_ms));
            continue;
        }
        match move_file_once(src, dst, policy.overwrite_existing) {
            Ok(()) => return Ok(()),
            Err(err) if is_retryable_rename_err(&err, policy.retry_access_denied) => {
                tracing::warn!(
                    error_code = %ErrorCode::DiskFileLocked,
                    %trace_id,
                    attempt = attempt + 1,
                    "File temporarily locked during verified rename; retrying"
                );
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(other) => return Err(map_disk_io_error(&other, dst, trace_id)),
        }
    }

    verify_rename_endpoints(anchor_dir, src, dst, trace_id)?;
    if check_failpoint!("io.rename_sharing_violation", trace_id).is_err() {
        return Err(VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            "Verified rename remained locked by ERROR_SHARING_VIOLATION after retries",
        ));
    }
    move_file_once(src, dst, policy.overwrite_existing)
        .map_err(|e| map_disk_io_error(&e, dst, trace_id))
}

/// Verifies `path` is not a symlink/reparse point before unlinking a sidecar/temp artifact.
///
/// # Errors
/// Returns `VTX-SEC-001` if `path` is a reparse point or outside `anchor_dir`.
pub fn remove_verified_regular_file(
    anchor_dir: &Path,
    path: &Path,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_path(anchor_dir, false, false, trace_id)?;
    validate_lexical_path(path, false, true, trace_id)?;
    validate_lexical_containment(anchor_dir, path, true, trace_id)?;
    if let Some(parent) = path.parent() {
        walk_ancestors_reject_reparse(parent, trace_id)?;
    }
    reject_existing_file_reparse(path, trace_id)?;
    let ext = to_os_extended_path(path);
    match fs::remove_file(&ext) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(map_disk_io_error(&e, path, trace_id)),
    }
}

fn is_retryable_rename_err(err: &std::io::Error, retry_access_denied: bool) -> bool {
    match err.raw_os_error() {
        Some(32 | 33) => true,
        Some(5) if retry_access_denied => true,
        _ => false,
    }
}

fn verify_rename_endpoints(
    anchor_dir: &Path,
    src: &Path,
    dst: &Path,
    trace_id: TraceId,
) -> AppResult<()> {
    let src_parent = src
        .parent()
        .ok_or_else(|| sec_violation(trace_id, "Rename source missing parent (TH-29)"))?;
    let dst_parent = dst
        .parent()
        .ok_or_else(|| sec_violation(trace_id, "Rename destination missing parent (TH-29)"))?;
    walk_ancestors_reject_reparse(src_parent, trace_id)?;
    walk_ancestors_reject_reparse(dst_parent, trace_id)?;
    reject_existing_file_reparse(dst, trace_id)?;
    let src_file =
        open_verified_regular_file(anchor_dir, src, SafeOpenMode::ReadExisting, false, trace_id)?;
    drop(src_file);
    verify_dst_parent_in_anchor(anchor_dir, dst_parent, trace_id)
}

fn walk_ancestors_reject_reparse(dir: &Path, trace_id: TraceId) -> AppResult<()> {
    let mut ancestors: Vec<&Path> = dir.ancestors().collect();
    ancestors.reverse();
    for anc in ancestors {
        reject_dir_entry_reparse(anc, trace_id)?;
    }
    Ok(())
}

fn reject_existing_file_reparse(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let ext = to_os_extended_path(path);
    match fs::symlink_metadata(&ext) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(sec_violation(
            trace_id,
            "Failed verifying target file metadata (TH-29 fail-closed)",
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(sec_violation(
                    trace_id,
                    "Refused symlink file target (TH-29)",
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0 {
                    return Err(sec_violation(
                        trace_id,
                        "Refused NTFS reparse point file target (TH-29)",
                    ));
                }
            }
            Ok(())
        }
    }
}

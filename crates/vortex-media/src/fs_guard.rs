//! Safe-Rust (`#![forbid(unsafe_code)]`) handle-anchored NTFS `TH-29` reparse-point, traversal,
//! and TOCTOU filesystem guard for `vortex-media` (`C3-028` / `BP01 §2.4`).

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::Arc;

use vortex_application::{AppResult, PlatformIntegration};
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag (`0x0400`).
#[cfg(windows)]
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows `FILE_FLAG_OPEN_REPARSE_POINT` flag (`0x0020_0000`) preventing symlink/junction follow.
#[cfg(windows)]
pub(crate) const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Windows `FILE_SHARE_READ | FILE_SHARE_DELETE` share mask for exclusive-write reader-shared files.
#[cfg(windows)]
pub(crate) const FILE_SHARE_READ_DELETE: u32 = 0x0000_0001 | 0x0000_0004;

/// Unix `O_NOFOLLOW` open flag preventing symlink follow.
#[cfg(all(
    not(windows),
    any(target_os = "macos", target_os = "freebsd", target_os = "openbsd")
))]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    not(windows),
    not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))
))]
pub(crate) const O_NOFOLLOW: i32 = 0x0002_0000;

fn sec_violation(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

fn has_embedded_nul(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        path.as_os_str().encode_wide().any(|u| u == 0)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStrExt as _;
        path.as_os_str().as_bytes().contains(&0)
    }
}

/// Validates ALL lexical components of `path` unconditionally BEFORE any filesystem syscall (`C3-028`).
///
/// Rejects empty paths, relative paths, embedded NULs, `..`, `.`, UNC paths (`\\server\share`),
/// Win32 device namespaces (`\\.\`), opaque verbatim prefixes, NTFS ADS (`:`), and control chars.
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if any lexical security invariant is violated.
pub fn validate_lexical_path(path: &Path, trace_id: TraceId) -> AppResult<()> {
    if path.as_os_str().is_empty() || !path.is_absolute() || has_embedded_nul(path) {
        return Err(sec_violation(
            trace_id,
            "Rejected empty, relative, or NUL-bearing toolchain path (TH-29)",
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(sec_violation(
                    trace_id,
                    "Path traversal segment (`..` or `.`) is prohibited in toolchain paths (TH-29)",
                ));
            }
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::UNC(..)
                | Prefix::VerbatimUNC(..)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_) => {
                    return Err(sec_violation(
                        trace_id,
                        "UNC and device namespace paths are prohibited in media toolchains (TH-29)",
                    ));
                }
                _ => {}
            },
            Component::Normal(seg) => {
                let text = seg.to_string_lossy();
                if text.contains(':') || text.chars().any(char::is_control) {
                    return Err(sec_violation(
                        trace_id,
                        "NTFS Alternate Data Stream (`:`) or control char prohibited in path (TH-29)",
                    ));
                }
            }
            Component::RootDir => {}
        }
    }
    Ok(())
}

fn component_eq(left: Component<'_>, right: Component<'_>) -> bool {
    #[cfg(windows)]
    {
        left.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

/// Verifies lexically that `candidate` is anchored inside `anchor_root` (blocking sibling prefixes
/// such as `<root>_evil` as well as root escapes — `C3-028`).
///
/// # Errors
/// Returns `VTX-SEC-001` if `candidate` is not contained within `anchor_root`.
pub fn validate_lexical_containment(
    anchor_root: &Path,
    candidate: &Path,
    require_strict_child: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    let anchor_comps: Vec<Component<'_>> = anchor_root.components().collect();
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
            "Target path escaped configured toolchains anchor root (TH-29)",
        ));
    }
    Ok(())
}

/// Walks ALL lexical components FIRST (zero `NotFound` early-return bypass!) and then rejects
/// any existing symlink, NTFS directory junction, or reparse-point ancestor (`C3-028`).
///
/// # Errors
/// Returns `VTX-SEC-001` on any lexical violation or reparse point, or `VTX-DISK-*` on OS failure.
pub fn validate_lexical_and_ancestors(
    anchor_root: &Path,
    target_path: &Path,
    require_strict_child: bool,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_path(anchor_root, trace_id)?;
    validate_lexical_path(target_path, trace_id)?;
    validate_lexical_containment(anchor_root, target_path, require_strict_child, trace_id)?;
    walk_existing_components_reject_reparse(target_path, trace_id)
}

/// Validates every lexical component of `path` first, then rejects any existing symlink/reparse
/// component along `path` (`C3-028`).
pub(crate) fn ensure_no_reparse_components(path: &Path, trace_id: TraceId) -> AppResult<()> {
    validate_lexical_path(path, trace_id)?;
    walk_existing_components_reject_reparse(path, trace_id)
}

fn walk_existing_components_reject_reparse(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(component, Component::Normal(_)) {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_reparse_or_symlink(&meta) {
                        return Err(sec_violation(
                            trace_id,
                            format!(
                                "Refused symlink/junction/reparse-point component at {}",
                                current.display()
                            ),
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(map_io_error(&err, &current, trace_id)),
            }
        }
    }
    Ok(())
}

/// Safely creates `root` and every strictly validated `relative_segments` entry step-by-step,
/// rejecting reparse points, traversal segments, and reserved Windows device names (`C3-028`).
pub(crate) fn ensure_safe_directory(
    root: &Path,
    relative_segments: &[&str],
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    ensure_no_reparse_components(root, trace_id)?;
    for &segment in relative_segments {
        if segment.starts_with('.') {
            return Err(sec_violation(
                trace_id,
                format!("Rejected leading-dot relative segment `{segment}` (TH-29)"),
            ));
        }
        FilenameSanitizer::validate_strict_filename(segment).map_err(|_| {
            sec_violation(
                trace_id,
                format!("Rejected unsafe directory segment `{segment}` (TH-29)"),
            )
        })?;
    }

    create_non_reparse_dir_chain(root, trace_id)?;
    let mut current = root.to_path_buf();
    for &segment in relative_segments {
        current.push(segment);
        ensure_single_dir(&current, trace_id)?;
    }
    Ok(current)
}

fn create_non_reparse_dir_chain(target: &Path, trace_id: TraceId) -> AppResult<()> {
    let mut cursor = PathBuf::new();
    for comp in target.components() {
        cursor.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_)) {
            ensure_single_dir(&cursor, trace_id)?;
        }
    }
    Ok(())
}

fn ensure_single_dir(dir: &Path, trace_id: TraceId) -> AppResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(sec_violation(
                    trace_id,
                    format!(
                        "Toolchain directory {} is not a safe non-reparse directory",
                        dir.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match fs::create_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(map_io_error(&e, dir, trace_id)),
            }
            let created = fs::symlink_metadata(dir).map_err(|e| map_io_error(&e, dir, trace_id))?;
            if is_reparse_or_symlink(&created) || !created.is_dir() {
                return Err(sec_violation(
                    trace_id,
                    format!(
                        "Newly created directory {} failed reparse verification",
                        dir.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(err) => Err(map_io_error(&err, dir, trace_id)),
    }
}

/// Opens an existing regular file ONCE with `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW` on Unix),
/// verifies handle metadata and (when provided) OS handle-to-anchor containment (`C3-028`).
///
/// # Errors
/// - `VTX-SEC-001` (`SecPolicyViolation`): lexical violation, reparse point, non-regular file, or escape.
/// - `VTX-DISK-*`: underlying OS open failure (`NotFound` mapped cleanly by caller when optional).
pub fn open_verified_regular_file(
    anchor_root: &Path,
    target_path: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<File> {
    validate_lexical_and_ancestors(anchor_root, target_path, true, trace_id)?;
    let file = open_no_reparse_read(target_path)
        .map_err(|err| map_io_error(&err, target_path, trace_id))?;
    verify_open_regular_handle(&file, anchor_root, platform, trace_id)?;
    Ok(file)
}

/// Like [`open_verified_regular_file`], returning `Ok(None)` strictly when `target_path` does not exist.
pub(crate) fn open_verified_regular_file_if_exists(
    anchor_root: &Path,
    target_path: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<Option<File>> {
    validate_lexical_and_ancestors(anchor_root, target_path, true, trace_id)?;
    let file = match open_no_reparse_read(target_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(map_io_error(&err, target_path, trace_id)),
    };
    verify_open_regular_handle(&file, anchor_root, platform, trace_id)?;
    Ok(Some(file))
}

/// Exclusively creates a new regular file with `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`),
/// verifying the opened handle against `anchor_root` before returning it (`C3-028`, `C3-034`).
pub(crate) fn create_verified_new_file(
    anchor_root: &Path,
    target_path: &Path,
    owner_only_unix_mode: u32,
    reader_shared_windows: bool,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<File> {
    validate_lexical_and_ancestors(anchor_root, target_path, true, trace_id)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        if reader_shared_windows {
            opts.share_mode(FILE_SHARE_READ_DELETE);
        }
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = reader_shared_windows;
        opts.mode(owner_only_unix_mode).custom_flags(O_NOFOLLOW);
    }
    #[cfg(windows)]
    let _ = owner_only_unix_mode;

    let file = opts
        .open(target_path)
        .map_err(|err| map_io_error(&err, target_path, trace_id))?;
    if let Err(err) = verify_open_regular_handle(&file, anchor_root, platform, trace_id) {
        drop(file);
        let _ = fs::remove_file(target_path);
        return Err(err);
    }
    Ok(file)
}

pub(crate) fn open_no_reparse_read(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(O_NOFOLLOW);
    }
    opts.open(path)
}

pub(crate) fn verify_open_regular_handle(
    file: &File,
    anchor_root: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<()> {
    let meta = file.metadata().map_err(|_| {
        sec_violation(
            trace_id,
            "Failed reading metadata from open file handle (TH-29)",
        )
    })?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(sec_violation(
            trace_id,
            "Open file handle is a symlink, reparse point, or non-regular file (TH-29)",
        ));
    }
    if let Some(plat) = platform {
        let _ = plat.verify_open_file_handle(file, anchor_root, trace_id)?;
    }
    Ok(())
}

/// Reads at most `max_bytes` from an already-verified open [`File`] handle, failing closed if larger.
pub(crate) fn read_bounded_from_file(
    file: &mut File,
    max_bytes: usize,
    path: &Path,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let cap_plus_one = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    file.take(cap_plus_one)
        .read_to_end(&mut out)
        .map_err(|err| map_io_error(&err, path, trace_id))?;
    if out.len() > max_bytes {
        return Err(sec_violation(
            trace_id,
            format!(
                "Toolchain metadata file {} exceeds bounded ceiling of {max_bytes} bytes (TH-27)",
                path.display()
            ),
        ));
    }
    Ok(out)
}

pub(crate) fn is_reparse_or_symlink(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

pub(crate) fn map_io_error(err: &io::Error, path: &Path, trace_id: TraceId) -> VortexError {
    let code = match err.kind() {
        io::ErrorKind::PermissionDenied => ErrorCode::DiskPermissionDenied,
        io::ErrorKind::StorageFull => ErrorCode::DiskInsufficientSpace,
        _ => ErrorCode::DiskFileLocked,
    };
    VortexError::coded(
        code,
        trace_id,
        format!("Toolchain filesystem error at {}: {err}", path.display()),
    )
}

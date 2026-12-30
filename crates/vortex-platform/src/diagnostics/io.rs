//! Safe-Rust (`0` `unsafe`) bounded log-tail streaming, export destination validation, and atomic
//! ZIP writing for [`super::DiagnosticBundleBuilder`] (`C3-076`, `BP01 §2.1`, `TH-29`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf, Prefix};

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::handle_guard::verify_open_file_handle;

/// Maximum log lines included per on-disk `.jsonl` file (`C3-076`).
pub(crate) const MAX_LOG_TAIL_LINES: usize = 1_000;

/// Maximum raw tail bytes read per on-disk `.jsonl` file (`2 MiB` — `C3-076`).
pub(crate) const MAX_LOG_TAIL_BYTES: usize = 2 * 1024 * 1024;

const TAIL_READ_CHUNK_BYTES: usize = 64 * 1024;

const PROTECTED_VORTEX_FILENAMES: &[&str] = &[
    "config.toml",
    "config.toml.bak",
    "vortex.db",
    "vortex.db-wal",
    "vortex.db-shm",
    "core.jsonl",
    "bridge.jsonl",
    "com.vortex.bridge.json",
    "com.vortex.bridge.firefox.json",
    ".vortex.master.key",
];

fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Streams at most the final `max_bytes` (`<= 2 MiB`) and `max_lines` (`<= 1,000`) from `log_file`
/// after verifying the open handle stays strictly inside `log_dir` (`TH-29`, `C3-076`).
pub(crate) fn read_verified_tail_lines<F>(
    log_file: &Path,
    log_dir: &Path,
    max_lines: usize,
    max_bytes: usize,
    scrub_line: F,
    trace_id: TraceId,
) -> AppResult<Option<String>>
where
    F: Fn(&str) -> String,
{
    let mut file = match open_nofollow_readonly(log_file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed opening diagnostic log file: {e}"),
            ));
        }
    };

    let _verified = verify_open_file_handle(&file, log_dir, trace_id)?;
    let file_len = file
        .metadata()
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed reading diagnostic log metadata: {e}"),
            )
        })?
        .len();

    let raw_tail = read_bounded_tail_bytes(&mut file, file_len, max_bytes, trace_id)?;
    let drop_first_partial = file_len > u64::try_from(max_bytes).unwrap_or(u64::MAX);
    Ok(Some(extract_and_scrub_tail_lines(
        &raw_tail,
        drop_first_partial,
        max_lines,
        max_bytes,
        &scrub_line,
    )))
}

fn read_bounded_tail_bytes(
    file: &mut File,
    file_len: u64,
    max_bytes: usize,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let start_offset = file_len.saturating_sub(max_u64);
    file.seek(SeekFrom::Start(start_offset)).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed seeking diagnostic log tail: {e}"),
        )
    })?;

    let expected = usize::try_from(file_len.saturating_sub(start_offset))
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut out = Vec::with_capacity(expected);
    let mut chunk = vec![0_u8; TAIL_READ_CHUNK_BYTES];
    while out.len() < max_bytes {
        let want = (max_bytes - out.len()).min(chunk.len());
        let Some(slice) = chunk.get_mut(..want) else {
            break;
        };
        let n = file.read(slice).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed reading diagnostic log tail: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        if let Some(read_bytes) = slice.get(..n) {
            out.extend_from_slice(read_bytes);
        }
    }
    Ok(out)
}

fn extract_and_scrub_tail_lines<F>(
    raw_tail: &[u8],
    drop_first_partial: bool,
    max_lines: usize,
    max_bytes: usize,
    scrub_line: &F,
) -> String
where
    F: Fn(&str) -> String,
{
    let text = String::from_utf8_lossy(raw_tail);
    let body = if drop_first_partial {
        text.find('\n')
            .and_then(|idx| text.get(idx + 1..))
            .unwrap_or(text.as_ref())
    } else {
        text.as_ref()
    };

    let mut ring: VecDeque<String> = VecDeque::with_capacity(max_lines.min(1024));
    let mut total_bytes = 0_usize;

    for raw_line in body.lines() {
        let scrubbed = scrub_line(raw_line);
        let add_len = scrubbed.len().saturating_add(usize::from(!ring.is_empty()));
        while ring.len() >= max_lines || (!ring.is_empty() && total_bytes + add_len > max_bytes) {
            if let Some(evicted) = ring.pop_front() {
                total_bytes = total_bytes.saturating_sub(evicted.len().saturating_add(1));
            }
        }
        if scrubbed.len() <= max_bytes {
            total_bytes =
                total_bytes.saturating_add(scrubbed.len() + usize::from(!ring.is_empty()));
            ring.push_back(scrubbed);
        }
    }

    let mut joined = String::with_capacity(total_bytes);
    for (idx, line) in ring.into_iter().enumerate() {
        if idx > 0 {
            joined.push('\n');
        }
        joined.push_str(&line);
    }
    joined
}

/// Validates a diagnostic `.zip` export destination against UNC/device prefixes, traversal,
/// non-`.zip` extensions, protected Vortex directories/files, and NTFS reparse traps (`C3-076`, `TH-29`).
pub(crate) fn validate_export_destination(
    dest_zip_path: &Path,
    protected_dirs: &[PathBuf],
    trace_id: TraceId,
) -> AppResult<()> {
    validate_export_lexical(dest_zip_path, trace_id)?;
    let is_zip = dest_zip_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
    if !is_zip {
        return Err(sec_err(
            trace_id,
            "Diagnostic export destination must have a `.zip` extension",
        ));
    }
    if let Some(file_name) = dest_zip_path.file_name().and_then(|n| n.to_str())
        && PROTECTED_VORTEX_FILENAMES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(file_name))
    {
        return Err(sec_err(
            trace_id,
            "Refusing to overwrite protected Vortex configuration or database file",
        ));
    }

    #[cfg(windows)]
    crate::win32::path::reject_ancestor_reparse_points(dest_zip_path, trace_id)?;
    #[cfg(not(windows))]
    reject_unix_ancestor_symlinks(dest_zip_path, trace_id)?;

    reject_protected_dir_target(dest_zip_path, protected_dirs, trace_id)
}

fn validate_export_lexical(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || raw.contains('\0')
        || raw.starts_with(r"\\")
        || raw.starts_with("//")
    {
        return Err(sec_err(
            trace_id,
            "Diagnostic export path must be an absolute local path (no UNC/device/NUL)",
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(sec_err(
                    trace_id,
                    "Diagnostic export path must not contain traversal segments",
                ));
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
                    "Diagnostic export rejects UNC and device namespace prefixes",
                ));
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_unix_ancestor_symlinks(path: &Path, trace_id: TraceId) -> AppResult<()> {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        acc.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&acc)
            && meta.file_type().is_symlink()
        {
            return Err(sec_err(
                trace_id,
                "Rejected symlink in diagnostic export destination (TH-29)",
            ));
        }
    }
    Ok(())
}

fn reject_protected_dir_target(
    dest_zip_path: &Path,
    protected_dirs: &[PathBuf],
    trace_id: TraceId,
) -> AppResult<()> {
    let normalized_dest = dest_zip_path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .map_or_else(
            || dest_zip_path.to_path_buf(),
            |canon_parent| {
                dest_zip_path
                    .file_name()
                    .map_or(canon_parent.clone(), |name| canon_parent.join(name))
            },
        );
    let dest_lower = normalized_dest.to_string_lossy().to_ascii_lowercase();

    for protected in protected_dirs {
        let canon = fs::canonicalize(protected).unwrap_or_else(|_| protected.clone());
        let mut prefix = canon.to_string_lossy().to_ascii_lowercase();
        if !prefix.ends_with(['\\', '/']) {
            prefix.push(std::path::MAIN_SEPARATOR);
        }
        if dest_lower.starts_with(&prefix) {
            return Err(sec_err(
                trace_id,
                "Refusing to write diagnostic archive inside protected Vortex runtime directory",
            ));
        }
    }
    Ok(())
}

struct TempFileCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileCleanupGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically writes `zip_bytes` to `dest_zip_path` via a trace-unique `.tmp` sibling +
/// `File::sync_all()` + `rename`, removing the `.tmp` on any failure (`C3-076`).
pub(crate) fn atomic_write_verified_zip(
    dest_zip_path: &Path,
    zip_bytes: &[u8],
    protected_dirs: &[PathBuf],
    trace_id: TraceId,
) -> AppResult<()> {
    validate_export_destination(dest_zip_path, protected_dirs, trace_id)?;
    if let Some(parent) = dest_zip_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create diagnostic export parent dir: {e}"),
            )
        })?;
    }
    #[cfg(windows)]
    crate::win32::path::reject_ancestor_reparse_points(dest_zip_path, trace_id)?;

    let file_name = dest_zip_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("diagnostics.zip");
    let tmp_path = dest_zip_path.with_file_name(format!("{file_name}.{trace_id}.tmp"));
    let mut cleanup = TempFileCleanupGuard::new(tmp_path.clone());

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(&tmp_path).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed creating diagnostic bundle temp file: {e}"),
        )
    })?;
    file.write_all(zip_bytes).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed writing diagnostic bundle temp file: {e}"),
        )
    })?;
    file.sync_all().map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed flushing diagnostic bundle temp file: {e}"),
        )
    })?;
    drop(file);

    fs::rename(&tmp_path, dest_zip_path).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed committing diagnostic bundle: {e}"),
        )
    })?;
    cleanup.disarm();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn export_destination_rejects_unc_non_zip_and_protected_dirs() {
        let tid = TraceId::new();
        let tmp = tempfile::tempdir().unwrap();
        let protected = vec![tmp.path().join("logs")];

        assert_eq!(
            validate_export_destination(Path::new(r"\\evil\share\diag.zip"), &protected, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_export_destination(&tmp.path().join("diag.exe"), &protected, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_export_destination(&tmp.path().join("logs").join("diag.zip"), &protected, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert!(validate_export_destination(&tmp.path().join("ok.zip"), &protected, tid).is_ok());
    }
}

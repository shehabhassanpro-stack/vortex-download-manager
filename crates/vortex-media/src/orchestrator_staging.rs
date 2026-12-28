//! Isolated per-job staging directory with RAII [`StagingCleanupGuard`], slash-preserving title
//! sanitization, and atomic non-overwriting file commit (`C3-052`, `C3-039`).

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::warn;
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    ensure_no_reparse_components, ensure_safe_directory, is_reparse_or_symlink, map_io_error,
    open_no_reparse_read,
};
use crate::stream_catalog::sniff_container_from_magic;

static FALLBACK_COMMIT_LOCK: Mutex<()> = Mutex::new(());

/// RAII guard owning an isolated `<save_dir>/.vortex_media_<id>/` staging directory (`C3-052`).
///
/// Deletes the entire staging directory deterministically on [`Self::cleanup_now`] or [`Drop`],
/// guaranteeing `0` orphan temp files on failure, cancellation, or future drop.
pub(crate) struct StagingCleanupGuard {
    dir: PathBuf,
    armed: AtomicBool,
    trace_id: TraceId,
}

impl StagingCleanupGuard {
    /// Creates an isolated non-reparse staging directory `<save_dir>/.vortex_media_<trace_id>/`
    /// off the Tokio worker (`C3-052`, `TH-29`).
    pub(crate) async fn create_isolated_async(
        save_dir: PathBuf,
        trace_id: TraceId,
    ) -> AppResult<Self> {
        let dir = tokio::task::spawn_blocking(move || -> AppResult<PathBuf> {
            ensure_safe_directory(&save_dir, &[], trace_id)?;
            let staging_dir = save_dir.join(format!(".vortex_media_{trace_id}"));
            ensure_safe_directory(&staging_dir, &[], trace_id)?;
            Ok(staging_dir)
        })
        .await
        .map_err(|err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Media staging dir setup task panicked: {err}"),
            )
        })??;
        Ok(Self {
            dir,
            armed: AtomicBool::new(true),
            trace_id,
        })
    }

    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }

    /// Removes the isolated staging directory asynchronously and disarms the synchronous `Drop`.
    pub(crate) async fn cleanup_now(&self) {
        if !self.armed.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Err(err) = tokio::fs::remove_dir_all(&self.dir).await
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(
                trace_id = %self.trace_id,
                dir = %self.dir.display(),
                error = %err,
                "Failed cleaning isolated media staging directory"
            );
        }
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Sanitizes an untrusted media display title into a safe filename stem WITHOUT discarding text
/// before `/` or `\` separators (e.g. `"Lecture 1/2: Intro\\Basics"` -> `"Lecture 1_2_ Intro_Basics"` — `C3-052`).
#[must_use]
pub fn sanitize_media_title(raw_title: &str) -> String {
    let slash_safe = raw_title.replace(['/', '\\'], "_");
    FilenameSanitizer::sanitize_untrusted(&slash_safe)
}

/// Computes the sanitized base output filename (`<stem>.<ext>` or validated explicit basename).
pub(crate) fn resolve_base_media_filename(
    title: &str,
    container_ext: &str,
    explicit: Option<&str>,
) -> AppResult<String> {
    if let Some(name) = explicit {
        return FilenameSanitizer::validate_strict_filename(name);
    }
    let stem = sanitize_media_title(title);
    let ext = safe_ext(container_ext);
    Ok(FilenameSanitizer::sanitize_untrusted(&format!(
        "{stem}.{ext}"
    )))
}

/// Sanitizes a file extension to `1..=10` lowercase ASCII alphanumeric characters.
#[must_use]
pub(crate) fn safe_ext(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(10)
        .collect();
    if clean.is_empty() {
        "bin".to_owned()
    } else {
        clean.to_ascii_lowercase()
    }
}

/// Atomically commits `staged_file` into `save_dir` under `base_filename`, resolving any existing
/// or concurrent collision via [`FilenameSanitizer::resolve_collision`] WITHOUT silently
/// overwriting an existing file (`C3-052` / `W3-R3-23`).
pub(crate) async fn commit_staged_file_no_overwrite_async(
    staged_file: PathBuf,
    save_dir: PathBuf,
    base_filename: String,
    trace_id: TraceId,
) -> AppResult<(PathBuf, u64)> {
    tokio::task::spawn_blocking(move || {
        commit_staged_file_no_overwrite_sync(&staged_file, &save_dir, &base_filename, trace_id)
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Media atomic commit task panicked: {err}"),
        )
    })?
}

fn commit_staged_file_no_overwrite_sync(
    staged_file: &Path,
    save_dir: &Path,
    base_filename: &str,
    trace_id: TraceId,
) -> AppResult<(PathBuf, u64)> {
    ensure_no_reparse_components(staged_file, trace_id)?;
    let file =
        open_no_reparse_read(staged_file).map_err(|e| map_io_error(&e, staged_file, trace_id))?;
    let meta = file
        .metadata()
        .map_err(|e| map_io_error(&e, staged_file, trace_id))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Staged media file {} is not a safe non-reparse regular file (TH-29)",
                staged_file.display()
            ),
        ));
    }
    let size = meta.len();
    drop(file);

    for _attempt in 0..64 {
        let candidate = FilenameSanitizer::resolve_collision(base_filename, |name| {
            save_dir.join(name).exists()
        });
        let target = FilenameSanitizer::safe_join(save_dir, &candidate)?;
        ensure_no_reparse_components(&target, trace_id)?;
        match fs::hard_link(staged_file, &target) {
            Ok(()) => {
                let _ = fs::remove_file(staged_file);
                return Ok((target, size));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => {
                return fallback_serialized_rename(
                    staged_file,
                    save_dir,
                    base_filename,
                    size,
                    trace_id,
                );
            }
        }
    }

    fallback_serialized_rename(staged_file, save_dir, base_filename, size, trace_id)
}

fn fallback_serialized_rename(
    staged_file: &Path,
    save_dir: &Path,
    base_filename: &str,
    size: u64,
    trace_id: TraceId,
) -> AppResult<(PathBuf, u64)> {
    let _guard = FALLBACK_COMMIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let candidate =
        FilenameSanitizer::resolve_collision(base_filename, |name| save_dir.join(name).exists());
    let target = FilenameSanitizer::safe_join(save_dir, &candidate)?;
    ensure_no_reparse_components(&target, trace_id)?;
    fs::rename(staged_file, &target).map_err(|e| map_io_error(&e, &target, trace_id))?;
    Ok((target, size))
}

/// Sniffs leading magic bytes of a staged track off-worker (`C3-039`).
pub(crate) async fn sniff_staged_container_magic_async(
    path: PathBuf,
    trace_id: TraceId,
) -> AppResult<Option<&'static str>> {
    tokio::task::spawn_blocking(move || {
        ensure_no_reparse_components(&path, trace_id)?;
        let mut file =
            open_no_reparse_read(&path).map_err(|e| map_io_error(&e, &path, trace_id))?;
        let mut buf = [0_u8; 64];
        let n = file
            .read(&mut buf)
            .map_err(|e| map_io_error(&e, &path, trace_id))?;
        Ok(sniff_container_from_magic(buf.get(..n).unwrap_or_default()))
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Staged magic sniff task panicked: {err}"),
        )
    })?
}

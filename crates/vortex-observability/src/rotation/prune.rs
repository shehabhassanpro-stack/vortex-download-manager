//! Archive filename matching, symlink/reparse path hardening, and expired archive pruning
//! (`R1-T03`, `C1-014`, `C1-020`, `C1-021`).

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::RotatingFileConfig;

/// Returns `true` when `err` indicates an out-of-disk-space condition (`ENOSPC` / Win32 `112` / `39`).
#[must_use]
pub fn is_storage_full_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(112 | 39))
    }
    #[cfg(not(windows))]
    {
        matches!(err.raw_os_error(), Some(28 | 122))
    }
}

/// Returns `true` iff `file_name` strictly matches `{stem}.{N}.jsonl.gz` or `{stem}.{N}.jsonl`
/// where `N` is a positive base-10 integer without leading zeros (`C1-020`, `C1-021`).
#[must_use]
pub fn is_numbered_archive_filename(file_name: &str, stem: &str) -> bool {
    let Some(after_stem) = file_name.strip_prefix(stem) else {
        return false;
    };
    let Some(after_dot) = after_stem.strip_prefix('.') else {
        return false;
    };
    let Some(digits) = after_dot
        .strip_suffix(".jsonl.gz")
        .or_else(|| after_dot.strip_suffix(".jsonl"))
    else {
        return false;
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    digits.parse::<u32>().is_ok_and(|n| n >= 1)
}

fn is_prunable_log_artifact(file_name: &str, stem: &str) -> bool {
    is_numbered_archive_filename(file_name, stem)
        || is_numbered_archive_filename(file_name, "panic-report")
        || file_name == "panic-flight-latest.jsonl"
}

pub(super) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub(super) fn reject_symlink_or_reparse(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink/reparse log path: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn validate_file_stem(stem: &str) -> io::Result<()> {
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.contains("..")
        || stem
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b':' | b'\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log file_stem contains forbidden path characters",
        ));
    }
    Ok(())
}

pub(super) fn prepare_hardened_log_dir(config: &RotatingFileConfig) -> io::Result<()> {
    validate_file_stem(&config.file_stem)?;
    reject_symlink_or_reparse(&config.log_dir)?;
    fs::create_dir_all(&config.log_dir)?;
    let meta = fs::symlink_metadata(&config.log_dir)?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "log_dir must be a non-reparse directory",
        ));
    }
    Ok(())
}

/// Removes a regular non-reparse file if it exists, returning `(removed, had_error)`.
pub(super) fn remove_regular_file_checked(path: &Path) -> (bool, bool) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !is_symlink_or_reparse(&meta) => {
            match fs::remove_file(path) {
                Ok(()) => (true, false),
                Err(err) if err.kind() == io::ErrorKind::NotFound => (false, false),
                Err(_) => (false, true),
            }
        }
        Ok(_) => (false, false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => (false, false),
        Err(_) => (false, true),
    }
}

/// Prunes expired log archives and returns the number of failed unlink attempts (`C1-021`).
pub(super) fn prune_expired_archives(config: &RotatingFileConfig) -> u64 {
    prune_expired_archives_at(config, SystemTime::now())
}

pub(super) fn prune_expired_archives_at(config: &RotatingFileConfig, now: SystemTime) -> u64 {
    let effective_days = config.retention_days.max(1);
    let max_age = Duration::from_secs(effective_days.saturating_mul(86_400));

    let Ok(entries) = fs::read_dir(&config.log_dir) else {
        return 1;
    };

    let mut errors = 0_u64;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_prunable_log_artifact(name, &config.file_stem) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || is_symlink_or_reparse(&meta) {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let expired = match now.duration_since(modified) {
            Ok(age) => age > max_age,
            Err(future_skew) => future_skew.duration() > max_age,
        };
        if expired
            && let Err(err) = fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            errors = errors.saturating_add(1);
        }
    }
    errors
}

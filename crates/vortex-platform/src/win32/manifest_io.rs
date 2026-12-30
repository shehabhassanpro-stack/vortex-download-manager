//! Atomic Native Messaging manifest file writes, reparse-point checks, and canonical path comparison (`C3-071`).

use std::path::Path;

#[cfg(windows)]
mod win_io {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::sanitize_path_for_export;
    use windows_sys::Win32::Foundation::{FALSE, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    };

    use crate::win32::path::{
        reject_ancestor_reparse_points, to_extended_wide_nul, validate_local_path_lexical,
    };
    use crate::win32::sid::OwnedWin32Handle;

    #[allow(unsafe_code)]
    pub(crate) fn verify_regular_non_reparse_file(path: &Path, trace_id: TraceId) -> AppResult<()> {
        reject_ancestor_reparse_points(path, trace_id)?;
        let wide = to_extended_wide_nul(path, trace_id)?;
        // SAFETY: Checks file attributes without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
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
                format!(
                    "Expected regular file is missing or inaccessible: {}",
                    sanitize_path_for_export(&path.display().to_string(), None)
                ),
            ));
        };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle.raw()` is live and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(handle.raw(), &raw mut info) };
        if ok == FALSE
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target is a reparse point or directory rather than a regular file (TH-29)",
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn write_staging_and_swap(
        tmp_path: &Path,
        final_path: &Path,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(tmp_path)
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    format!(
                        "Failed creating staging manifest {}: {e}",
                        sanitize_path_for_export(&tmp_path.display().to_string(), None)
                    ),
                )
            })?;
        file.write_all(content.as_bytes()).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing staging manifest: {e}"),
            )
        })?;
        file.sync_all().map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed flushing staging manifest: {e}"),
            )
        })?;
        drop(file);

        let src_w = to_extended_wide_nul(tmp_path, trace_id)?;
        let dst_w = to_extended_wide_nul(final_path, trace_id)?;
        // SAFETY: Both paths are NUL-terminated UTF-16; atomically swaps manifest in place.
        let (moved, last_err) = unsafe {
            let ok = MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            );
            (ok, GetLastError())
        };
        if moved == FALSE {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!(
                    "Atomic MoveFileExW failed for {} (Win32 {last_err})",
                    sanitize_path_for_export(&final_path.display().to_string(), None)
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn write_manifest_atomically(
        manifest_dir: &Path,
        file_name: &str,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        reject_ancestor_reparse_points(manifest_dir, trace_id)?;
        std::fs::create_dir_all(manifest_dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create manifest dir: {e}"),
            )
        })?;
        reject_ancestor_reparse_points(manifest_dir, trace_id)?;

        let final_path = manifest_dir.join(file_name);
        if final_path.exists() {
            verify_regular_non_reparse_file(&final_path, trace_id)?;
        }
        let tmp_path = manifest_dir.join(format!("{file_name}.tmp.{trace_id}"));
        let write_res = write_staging_and_swap(&tmp_path, &final_path, content, trace_id);
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_res?;
        Ok(final_path)
    }

    pub(crate) fn canonical_casefold_path(path: &Path) -> Option<String> {
        let tid = TraceId::new();
        validate_local_path_lexical(path, tid).ok()?;
        let canonical = std::fs::canonicalize(path).ok()?;
        let s = canonical.to_string_lossy();
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        Some(trimmed.to_ascii_lowercase())
    }
}

#[cfg(not(windows))]
mod non_win_io {
    use std::path::{Path, PathBuf};

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    pub(crate) fn verify_regular_non_reparse_file(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target file missing",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target file is symlink or non-regular file",
            ));
        }
        Ok(())
    }

    pub(crate) fn write_manifest_atomically(
        manifest_dir: &Path,
        file_name: &str,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        std::fs::create_dir_all(manifest_dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create manifest dir: {e}"),
            )
        })?;
        let final_path = manifest_dir.join(file_name);
        std::fs::write(&final_path, content).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing manifest: {e}"),
            )
        })?;
        Ok(final_path)
    }

    pub(crate) fn canonical_casefold_path(path: &Path) -> Option<String> {
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
    }
}

#[cfg(not(windows))]
pub(super) use non_win_io::{
    canonical_casefold_path, verify_regular_non_reparse_file, write_manifest_atomically,
};
#[cfg(windows)]
pub(super) use win_io::{
    canonical_casefold_path, verify_regular_non_reparse_file, write_manifest_atomically,
};

pub(super) fn canonical_path_eq(a: &Path, b: &Path) -> bool {
    canonical_casefold_path(a)
        .zip(canonical_casefold_path(b))
        .is_some_and(|(lhs, rhs)| lhs == rhs)
}

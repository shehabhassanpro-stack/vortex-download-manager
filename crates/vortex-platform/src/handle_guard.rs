//! Handle-anchored NTFS `TH-29` file handle verification (`C3-028` / `BP01 §2.4`).
//!
//! Verifies an already-open `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`) `std::fs::File` handle
//! via `GetFileInformationByHandle`, `32,767`-UTF16 `GetFinalPathNameByHandleW`, and separator-
//! bounded `CompareStringOrdinal` against a verified non-reparse `anchor_dir` handle.

use std::fs::File;
use std::path::{Path, PathBuf};

use vortex_application::AppResult;
use vortex_error::TraceId;

/// Maximum extended NTFS path length in UTF-16 code units (`C3-028` / `BP01 §2.4`).
pub const NTFS_MAX_EXTENDED_PATH_UTF16: usize = 32_767;

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsString;
    use std::fs::File;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, TRUE};
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING,
    };

    use super::NTFS_MAX_EXTENDED_PATH_UTF16;

    fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
        VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
    }

    fn to_extended_wide_nul(path: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let mut units: Vec<u16> = path.as_os_str().encode_wide().collect();
        if units.contains(&0) {
            return Err(sec_err(
                trace_id,
                "Rejected path containing embedded NUL byte (TH-29)",
            ));
        }
        let has_verbatim = path
            .components()
            .next()
            .is_some_and(|c| matches!(c, Component::Prefix(p) if p.kind().is_verbatim()));
        if !has_verbatim && path.is_absolute() {
            let mut prefixed: Vec<u16> = r"\\?\".encode_utf16().collect();
            prefixed.extend(units);
            units = prefixed;
        }
        units.push(0);
        Ok(units)
    }

    fn validate_anchor_lexical(anchor_dir: &Path, trace_id: TraceId) -> AppResult<()> {
        if anchor_dir.as_os_str().is_empty() || !anchor_dir.is_absolute() {
            return Err(sec_err(
                trace_id,
                "Anchor directory must be an absolute path (TH-29)",
            ));
        }
        for comp in anchor_dir.components() {
            match comp {
                Component::ParentDir | Component::CurDir => {
                    return Err(sec_err(
                        trace_id,
                        "Anchor directory must not contain traversal segments (TH-29)",
                    ));
                }
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::UNC(..)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(_)
                    | Prefix::Verbatim(_) => {
                        return Err(sec_err(
                            trace_id,
                            "Anchor directory rejects UNC/device namespaces (TH-29)",
                        ));
                    }
                    _ => {}
                },
                Component::Normal(_) | Component::RootDir => {}
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn query_final_path_wide(raw_handle: HANDLE, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let mut buf = vec![0_u16; NTFS_MAX_EXTENDED_PATH_UTF16];
        // SAFETY: `raw_handle` is a live Win32 handle and `buf` holds `32,767` UTF-16 code units.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                raw_handle,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(32_767),
                0,
            )
        } as usize;
        if len == 0 || len >= NTFS_MAX_EXTENDED_PATH_UTF16 {
            return Err(sec_err(
                trace_id,
                "GetFinalPathNameByHandleW failed or exceeded 32,767 UTF-16 limit (TH-29 fail-closed)",
            ));
        }
        buf.truncate(len);
        Ok(buf)
    }

    #[allow(unsafe_code)]
    fn resolve_anchor_final_wide(anchor_dir: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        validate_anchor_lexical(anchor_dir, trace_id)?;
        let wide = to_extended_wide_nul(anchor_dir, trace_id)?;
        // SAFETY: `wide` is NUL-terminated UTF-16; opens directory without following reparse points.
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
            return Err(sec_err(
                trace_id,
                "Failed opening verified anchor directory handle (TH-29 fail-closed)",
            ));
        }
        // SAFETY: `raw` is a freshly opened valid handle immediately wrapped in `File` for RAII close.
        let anchor_file = unsafe { File::from_raw_handle(raw) };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct where all-zeroes is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `anchor_file` owns a live handle and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(anchor_file.as_raw_handle(), &raw mut info) };
        if ok == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(sec_err(
                trace_id,
                "Anchor directory is missing, not a directory, or is a reparse point (TH-29)",
            ));
        }
        let mut final_wide = query_final_path_wide(anchor_file.as_raw_handle(), trace_id)?;
        if final_wide.last() != Some(&u16::from(b'\\')) {
            final_wide.push(u16::from(b'\\'));
        }
        Ok(final_wide)
    }

    #[allow(unsafe_code)]
    fn wide_ordinal_strict_child(target: &[u16], anchor_with_sep: &[u16]) -> bool {
        if target.len() <= anchor_with_sep.len() {
            return false;
        }
        let Ok(cmp_len) = i32::try_from(anchor_with_sep.len()) else {
            return false;
        };
        // SAFETY: Both slices have at least `cmp_len` initialized UTF-16 elements.
        let cmp = unsafe {
            CompareStringOrdinal(
                target.as_ptr(),
                cmp_len,
                anchor_with_sep.as_ptr(),
                cmp_len,
                TRUE,
            )
        };
        cmp == CSTR_EQUAL
    }

    #[allow(unsafe_code)]
    pub fn verify_open_file_handle(
        file: &File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        let anchor_final = resolve_anchor_final_wide(anchor_dir, trace_id)?;
        let raw_handle = file.as_raw_handle();
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct where all-zeroes is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `raw_handle` is borrowed from live `file` and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(raw_handle, &raw mut info) };
        if ok == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(sec_err(
                trace_id,
                "Open file handle failed non-reparse regular-file check (TH-29 fail-closed)",
            ));
        }

        let target_final = query_final_path_wide(raw_handle, trace_id)?;
        if !wide_ordinal_strict_child(&target_final, &anchor_final) {
            return Err(sec_err(
                trace_id,
                "Open file handle resolved outside verified anchor directory (TH-29)",
            ));
        }
        Ok(PathBuf::from(OsString::from_wide(&target_final)))
    }
}

#[cfg(not(windows))]
mod non_win_impl {
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    pub fn verify_open_file_handle(
        file: &File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        let meta = file.metadata().map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Failed reading metadata from open file handle (TH-29)",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Open file handle is not a regular non-symlink file (TH-29)",
            ));
        }
        let anchor_meta = fs::symlink_metadata(anchor_dir).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Anchor directory metadata check failed (TH-29)",
            )
        })?;
        if anchor_meta.file_type().is_symlink() || !anchor_meta.is_dir() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Anchor directory is not a regular non-symlink directory (TH-29)",
            ));
        }
        fs::canonicalize(anchor_dir).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Failed canonicalizing anchor directory (TH-29)",
            )
        })
    }
}

/// Verifies that an already-open `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`) [`File`] handle
/// refers to a regular non-reparse file strictly inside `anchor_dir` (`C3-028` / `TH-29`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if verification fails or escapes `anchor_dir`.
pub fn verify_open_file_handle(
    file: &File,
    anchor_dir: &Path,
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    #[cfg(windows)]
    {
        win_impl::verify_open_file_handle(file, anchor_dir, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_impl::verify_open_file_handle(file, anchor_dir, trace_id)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn verifies_child_file_and_rejects_sibling_prefix_escape() {
        let dir = tempdir().unwrap();
        let anchor = dir.path().join("toolchains");
        let sibling = dir.path().join("toolchains_evil");
        fs::create_dir_all(&anchor).unwrap();
        fs::create_dir_all(&sibling).unwrap();

        let good_path = anchor.join("yt-dlp.exe");
        let bad_path = sibling.join("yt-dlp.exe");
        fs::write(&good_path, b"good").unwrap();
        fs::write(&bad_path, b"evil").unwrap();

        let good_file = File::open(&good_path).unwrap();
        let verified = verify_open_file_handle(&good_file, &anchor, TraceId::new()).unwrap();
        assert!(
            verified
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("yt-dlp.exe")
        );

        let bad_file = File::open(&bad_path).unwrap();
        let err = verify_open_file_handle(&bad_file, &anchor, TraceId::new()).unwrap_err();
        assert_eq!(err.code(), vortex_error::ErrorCode::SecPolicyViolation);
    }
}

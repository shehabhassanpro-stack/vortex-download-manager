//! OS-specific handle-anchored `TH-29` verification primitives (`C2-045` / `BP01 §2.4`).

use crate::fs_guard::{NTFS_MAX_EXTENDED_PATH_UTF16, SafeOpenMode, sec_violation};
use crate::space::map_disk_io_error;

#[cfg(windows)]
mod win_impl {
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;

    use vortex_application::AppResult;
    use vortex_error::TraceId;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        TRUE,
    };
    use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FindClose, FindFirstFileW, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        OPEN_EXISTING, WIN32_FIND_DATAW,
    };

    use super::{NTFS_MAX_EXTENDED_PATH_UTF16, SafeOpenMode, map_disk_io_error, sec_violation};
    use crate::space::to_os_extended_path;

    fn is_benign_cloud_reparse_tag(tag: u32) -> bool {
        matches!(
            tag,
            0x9000_001A
                | 0x9000_101A
                | 0x9000_201A
                | 0x9000_301A
                | 0x9000_401A
                | 0x9000_501A
                | 0x9000_601A
                | 0x9000_701A
                | 0x9000_801A
                | 0x9000_901A
                | 0x9000_A01A
                | 0x9000_B01A
                | 0x9000_C01A
                | 0x9000_D01A
                | 0x9000_E01A
                | 0x9000_F01A
        )
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[allow(unsafe_code)]
    pub(crate) fn reject_dir_entry_reparse(dir: &Path, trace_id: TraceId) -> AppResult<()> {
        let ext = to_os_extended_path(dir);
        let raw = ext.to_string_lossy();
        let trimmed = raw.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() || trimmed.ends_with(':') || trimmed == r"\\?" {
            return Ok(());
        }
        let wide = to_wide_nul(Path::new(trimmed));
        // SAFETY: `WIN32_FIND_DATAW` is a plain Win32 POD struct where all-zeroes is valid.
        let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: `wide` is NUL-terminated UTF-16 and `data` is valid stack storage.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &raw mut data) };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: Reads thread-local Win32 error immediately after `FindFirstFileW`.
            let err = unsafe { GetLastError() };
            if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                return Ok(());
            }
            return Err(sec_violation(
                trace_id,
                format!("FindFirstFileW failed closed on ancestor directory (Win32 {err}, TH-29)"),
            ));
        }
        // SAFETY: `handle` is valid and closed exactly once.
        unsafe {
            let _ = FindClose(handle);
        }
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && !is_benign_cloud_reparse_tag(data.dwReserved0)
        {
            return Err(sec_violation(
                trace_id,
                format!(
                    "Refused NTFS directory junction or symlink reparse point (tag {:#X}, TH-29)",
                    data.dwReserved0
                ),
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn query_final_path_wide(raw_handle: HANDLE, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let mut buf = vec![0_u16; NTFS_MAX_EXTENDED_PATH_UTF16];
        // SAFETY: `raw_handle` is live and `buf` holds `32,767` `u16` elements (`VOLUME_NAME_DOS = 0`).
        let len = unsafe {
            GetFinalPathNameByHandleW(
                raw_handle,
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(32_767),
                0,
            )
        } as usize;
        if len == 0 || len >= NTFS_MAX_EXTENDED_PATH_UTF16 {
            return Err(sec_violation(
                trace_id,
                "GetFinalPathNameByHandleW failed or exceeded 32,767 UTF-16 limit (TH-29 fail-closed)",
            ));
        }
        buf.truncate(len);
        Ok(buf)
    }

    #[allow(unsafe_code)]
    fn resolve_verified_dir_final_path(dir: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let wide = to_wide_nul(&to_os_extended_path(dir));
        // SAFETY: `wide` is NUL-terminated UTF-16; opens directory attributes handle without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let io_err = std::io::Error::last_os_error();
            return Err(map_disk_io_error(&io_err, dir, trace_id));
        }
        // SAFETY: `raw` is a newly created owned Win32 handle wrapped immediately in `File` for RAII close.
        let dir_file = unsafe { File::from_raw_handle(raw) };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct where all-zeroes is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_file` owns a live Win32 handle and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(dir_file.as_raw_handle(), &raw mut info) };
        if ok == 0 || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(sec_violation(
                trace_id,
                "Anchor directory handle failed verification (TH-29 fail-closed)",
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            reject_dir_entry_reparse(dir, trace_id)?;
        }
        let mut final_wide = query_final_path_wide(dir_file.as_raw_handle(), trace_id)?;
        if final_wide.last() != Some(&(u16::from(b'\\'))) {
            final_wide.push(u16::from(b'\\'));
        }
        Ok(final_wide)
    }

    #[allow(unsafe_code)]
    fn wide_ordinal_prefix_eq(haystack: &[u16], prefix: &[u16], strict_longer: bool) -> bool {
        let len_ok = if strict_longer {
            haystack.len() > prefix.len()
        } else {
            haystack.len() >= prefix.len()
        };
        if !len_ok {
            return false;
        }
        let Ok(cmp_len) = i32::try_from(prefix.len()) else {
            return false;
        };
        // SAFETY: Both slices have at least `cmp_len` initialized `u16` elements; ordinal ignore-case matches NTFS.
        let res = unsafe {
            CompareStringOrdinal(haystack.as_ptr(), cmp_len, prefix.as_ptr(), cmp_len, TRUE)
        };
        res == CSTR_EQUAL
    }

    pub(crate) fn verify_dst_parent_in_anchor(
        anchor_dir: &Path,
        dst_parent: &Path,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let anchor_final = resolve_verified_dir_final_path(anchor_dir, trace_id)?;
        let dst_final = resolve_verified_dir_final_path(dst_parent, trace_id)?;
        if !wide_ordinal_prefix_eq(&dst_final, &anchor_final, false) {
            return Err(sec_violation(
                trace_id,
                "Rename destination parent escaped anchor via reparse point (TH-29)",
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn verify_opened_file_handle(
        file: &File,
        anchor_final: &[u16],
        parent_final: &[u16],
        trace_id: TraceId,
    ) -> AppResult<()> {
        let raw_handle = file.as_raw_handle();
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct where all-zeroes is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `raw_handle` is a live handle owned by `file` and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(raw_handle, &raw mut info) };
        if ok == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(sec_violation(
                trace_id,
                "Opened handle failed regular-file/non-reparse verification (TH-29 fail-closed)",
            ));
        }
        let target_final = query_final_path_wide(raw_handle, trace_id)?;
        if !wide_ordinal_prefix_eq(&target_final, anchor_final, true)
            || !wide_ordinal_prefix_eq(&target_final, parent_final, true)
        {
            return Err(sec_violation(
                trace_id,
                "Opened file handle escaped verified anchor directory (TH-29)",
            ));
        }
        Ok(())
    }

    pub(crate) fn open_verified_os(
        anchor_dir: &Path,
        parent: &Path,
        target_path: &Path,
        mode: SafeOpenMode,
        trace_id: TraceId,
    ) -> AppResult<File> {
        let anchor_final = resolve_verified_dir_final_path(anchor_dir, trace_id)?;
        let parent_final = resolve_verified_dir_final_path(parent, trace_id)?;
        if !wide_ordinal_prefix_eq(&parent_final, &anchor_final, false) {
            return Err(sec_violation(
                trace_id,
                "Target parent directory escaped anchor directory via reparse point (TH-29)",
            ));
        }

        let mut opts = OpenOptions::new();
        let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
        let mut truncate_after = false;
        match mode {
            SafeOpenMode::ReadExisting => {
                opts.read(true).write(false).create(false);
            }
            SafeOpenMode::ReadWriteCreate {
                truncate_after_verify,
                overlapped,
            } => {
                opts.read(true).write(true).create(true).truncate(false);
                if overlapped {
                    flags |= FILE_FLAG_OVERLAPPED;
                }
                truncate_after = truncate_after_verify;
            }
            SafeOpenMode::CreateNewExclusive => {
                opts.read(false).write(true).create_new(true);
            }
        }
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(flags);

        let file = opts
            .open(to_os_extended_path(target_path))
            .map_err(|e| map_disk_io_error(&e, target_path, trace_id))?;
        verify_opened_file_handle(&file, &anchor_final, &parent_final, trace_id)?;
        if truncate_after {
            file.set_len(0)
                .map_err(|e| map_disk_io_error(&e, target_path, trace_id))?;
        }
        Ok(file)
    }

    #[allow(unsafe_code)]
    pub(crate) fn move_file_once(
        src: &Path,
        dst: &Path,
        overwrite_existing: bool,
    ) -> std::io::Result<()> {
        let src_wide = to_wide_nul(&to_os_extended_path(src));
        let dst_wide = to_wide_nul(&to_os_extended_path(dst));
        let flags = if overwrite_existing {
            MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING
        } else {
            MOVEFILE_WRITE_THROUGH
        };
        // SAFETY: Both `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 strings.
        let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), flags) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    use vortex_application::AppResult;
    use vortex_error::TraceId;

    use super::{SafeOpenMode, map_disk_io_error, sec_violation};

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd")))]
    const O_NOFOLLOW: i32 = 0x0002_0000;

    pub(crate) fn reject_dir_entry_reparse(dir: &Path, trace_id: TraceId) -> AppResult<()> {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(sec_violation(
                trace_id,
                "Failed inspecting ancestor directory metadata (TH-29 fail-closed)",
            )),
            Ok(meta) if meta.file_type().is_symlink() => Err(sec_violation(
                trace_id,
                "Refused symlink ancestor directory (TH-29)",
            )),
            Ok(_) => Ok(()),
        }
    }

    pub(crate) fn verify_dst_parent_in_anchor(
        anchor_dir: &Path,
        dst_parent: &Path,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let canon_anchor = fs::canonicalize(anchor_dir)
            .map_err(|e| map_disk_io_error(&e, anchor_dir, trace_id))?;
        let canon_dst = fs::canonicalize(dst_parent)
            .map_err(|e| map_disk_io_error(&e, dst_parent, trace_id))?;
        if !canon_dst.starts_with(&canon_anchor) {
            return Err(sec_violation(
                trace_id,
                "Rename destination parent escaped anchor directory (TH-29)",
            ));
        }
        Ok(())
    }

    pub(crate) fn open_verified_os(
        anchor_dir: &Path,
        parent: &Path,
        target_path: &Path,
        mode: SafeOpenMode,
        trace_id: TraceId,
    ) -> AppResult<File> {
        verify_dst_parent_in_anchor(anchor_dir, parent, trace_id)?;
        let mut opts = OpenOptions::new();
        let mut truncate_after = false;
        match mode {
            SafeOpenMode::ReadExisting => {
                opts.read(true).write(false).create(false);
            }
            SafeOpenMode::ReadWriteCreate {
                truncate_after_verify,
                ..
            } => {
                opts.read(true).write(true).create(true).truncate(false);
                truncate_after = truncate_after_verify;
            }
            SafeOpenMode::CreateNewExclusive => {
                opts.read(false).write(true).create_new(true);
            }
        }
        opts.custom_flags(O_NOFOLLOW);
        let file = opts
            .open(target_path)
            .map_err(|e| map_disk_io_error(&e, target_path, trace_id))?;
        let meta = file.metadata().map_err(|_| {
            sec_violation(trace_id, "Failed inspecting opened file metadata (TH-29)")
        })?;
        if !meta.is_file() {
            return Err(sec_violation(
                trace_id,
                "Opened target is not a regular file (TH-29)",
            ));
        }
        if truncate_after {
            file.set_len(0)
                .map_err(|e| map_disk_io_error(&e, target_path, trace_id))?;
        }
        Ok(file)
    }

    pub(crate) fn move_file_once(
        src: &Path,
        dst: &Path,
        overwrite_existing: bool,
    ) -> std::io::Result<()> {
        if overwrite_existing {
            fs::rename(src, dst)
        } else {
            fs::hard_link(src, dst)?;
            fs::remove_file(src)
        }
    }
}

#[cfg(windows)]
pub(crate) use win_impl::{
    move_file_once, open_verified_os, reject_dir_entry_reparse, verify_dst_parent_in_anchor,
};

#[cfg(not(windows))]
pub(crate) use unix_impl::{
    move_file_once, open_verified_os, reject_dir_entry_reparse, verify_dst_parent_in_anchor,
};

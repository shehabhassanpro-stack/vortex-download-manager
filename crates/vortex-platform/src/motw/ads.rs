//! NTFS `:Zone.Identifier` Alternate Data Stream writing with `TH-29` reparse checks (`C3-074`, `C3-080`).

#[cfg(windows)]
pub(super) mod win_ads {
    use std::path::Path;
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, FALSE, GetLastError, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FlushFileBuffers, GetFileInformationByHandle, GetVolumeInformationByHandleW, OPEN_EXISTING,
        WriteFile,
    };

    use crate::win32::path::{
        reject_ancestor_reparse_points, to_extended_os_path, to_extended_wide_nul,
    };
    use crate::win32::sid::{OwnedWin32Handle, try_os_to_wide_nul};

    const GENERIC_WRITE_FLAG: u32 = 0x4000_0000;
    const FILE_NAMED_STREAMS_FLAG: u32 = 0x0004_0000;

    #[allow(unsafe_code)]
    fn verify_regular_non_reparse_file(
        file_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<OwnedWin32Handle> {
        reject_ancestor_reparse_points(file_path, trace_id)?;
        if file_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(':'))
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected pre-existing ADS suffix in MotW target filename",
            ));
        }
        let wide = to_extended_wide_nul(file_path, trace_id)?;
        // SAFETY: Opens file attributes without following reparse points.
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
                "MotW target file does not exist or cannot be opened fail-closed",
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
                "MotW rejected reparse point or directory target (TH-29)",
            ));
        }
        Ok(handle)
    }

    #[allow(unsafe_code)]
    fn volume_lacks_named_streams(file_handle: HANDLE) -> bool {
        let mut fs_flags: u32 = 0;
        // SAFETY: Queries volume feature flags into stack `fs_flags`.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file_handle,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut fs_flags,
                ptr::null_mut(),
                0,
            )
        };
        ok != FALSE && (fs_flags & FILE_NAMED_STREAMS_FLAG) == 0
    }

    #[allow(unsafe_code)]
    fn write_all_win32(handle: HANDLE, bytes: &[u8], trace_id: TraceId) -> AppResult<()> {
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let chunk = bytes.get(offset..).unwrap_or(&[]);
            let to_write = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            let mut written: u32 = 0;
            // SAFETY: `handle` is open for write and `chunk` holds `to_write` readable bytes.
            let ok = unsafe {
                WriteFile(
                    handle,
                    chunk.as_ptr(),
                    to_write,
                    &raw mut written,
                    ptr::null_mut(),
                )
            };
            if ok == FALSE || written == 0 {
                // SAFETY: Captures Win32 error immediately after failed `WriteFile`.
                let err = unsafe { GetLastError() };
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("WriteFile(:Zone.Identifier) failed closed (Win32 {err})"),
                ));
            }
            offset = offset.saturating_add(written as usize);
        }
        // SAFETY: Flushes `:Zone.Identifier` ADS bytes before closing.
        let _ = unsafe { FlushFileBuffers(handle) };
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn write_zone_identifier_ads(
        file_path: &Path,
        zone_text: &str,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let target_handle = verify_regular_non_reparse_file(file_path, trace_id)?;
        let mut ads_os = to_extended_os_path(file_path);
        ads_os.push(":Zone.Identifier");
        let ads_wide = try_os_to_wide_nul(&ads_os, trace_id)?;

        // SAFETY: `ads_wide` is NUL-terminated UTF-16; opens ADS without following reparse points.
        let (raw, last_err) = unsafe {
            let h = CreateFileW(
                ads_wide.as_ptr(),
                GENERIC_WRITE_FLAG,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            );
            (h, GetLastError())
        };
        let Some(ads_handle) = OwnedWin32Handle::from_raw(raw) else {
            if matches!(last_err, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
                && volume_lacks_named_streams(target_handle.raw())
            {
                tracing::warn!(
                    %trace_id,
                    win32_error = last_err,
                    "Filesystem does not support NTFS Alternate Data Streams (FAT32/exFAT)"
                );
                return Ok(());
            }
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!("Failed creating :Zone.Identifier ADS fail-closed (Win32 {last_err})"),
            ));
        };
        write_all_win32(ads_handle.raw(), zone_text.as_bytes(), trace_id)
    }
}

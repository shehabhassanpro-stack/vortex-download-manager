//! Fail-closed Windows Mark-of-the-Web (`:Zone.Identifier`) and dedicated STA `IAttachmentExecute`
//! Antivirus integration (`TH-07`, `C3-074`, `BP01 §2.4`).

use std::path::Path;

use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

/// `HRESULT_FROM_WIN32(ERROR_VIRUS_INFECTED)` (`0x800700E1`).
pub const HR_VIRUS_INFECTED: i32 = -2_147_024_671;
/// `HRESULT_FROM_WIN32(ERROR_VIRUS_DELETED)` (`0x800700E2`).
pub const HR_VIRUS_DELETED: i32 = -2_147_024_670;
/// `INET_E_SECURITY_PROBLEM` (`0x800C000E`).
pub const HR_SECURITY_PROBLEM: i32 = -2_146_697_202;
/// `E_ACCESSDENIED` (`0x80070005`).
pub const HR_ACCESS_DENIED: i32 = -2_147_024_891;

/// Stage of the `IAttachmentExecute` COM call pipeline for deterministic error classification (`C3-074`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentExecuteStage {
    /// `CoInitializeEx(COINIT_APARTMENTTHREADED)`.
    CoInitialize,
    /// `CoCreateInstance(CLSID_AttachmentServices)`.
    CoCreateInstance,
    /// `SetClientTitle`.
    SetClientTitle,
    /// `SetClientGuid`.
    SetClientGuid,
    /// `SetLocalPath`.
    SetLocalPath,
    /// `SetFileName`.
    SetFileName,
    /// `SetSource`.
    SetSource,
    /// `SetReferrer`.
    SetReferrer,
    /// `Save` (invokes AV / Windows Defender and writes `MotW`).
    Save,
}

fn strip_ini_controls(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
        .collect()
}

fn sanitize_zone_url(raw: &str) -> String {
    let pre_clean = strip_ini_controls(raw.trim());
    strip_ini_controls(&RedactedUrl::parse(&pre_clean).to_string())
}

/// Builds a strictly sanitized `[ZoneTransfer]` INI payload (`ZoneId=3`), stripping all `\r`, `\n`,
/// `\0`, and ASCII control characters before formatting to block INI section/key injection (`C3-074`).
#[must_use]
pub fn build_zone_identifier_content(source_url: &str, referrer_url: Option<&str>) -> String {
    let clean_host = sanitize_zone_url(source_url);
    let mut content = String::from("[ZoneTransfer]\r\nZoneId=3\r\n");
    if let Some(ref_raw) = referrer_url {
        let clean_ref = sanitize_zone_url(ref_raw);
        if !clean_ref.is_empty() {
            content.push_str("ReferrerUrl=");
            content.push_str(&clean_ref);
            content.push_str("\r\n");
        }
    }
    content.push_str("HostUrl=");
    content.push_str(&clean_host);
    content.push_str("\r\n");
    content
}

/// Evaluates an `IAttachmentExecute` stage `HRESULT` strictly fail-closed (`C3-074`).
///
/// # Errors
/// Returns `VTX-SEC-003` on AV/quarantine block or `VTX-SEC-001` on any other negative `HRESULT`.
pub fn map_attachment_execute_hresult(
    stage: AttachmentExecuteStage,
    hr: i32,
    trace_id: TraceId,
) -> AppResult<()> {
    if hr >= 0 {
        return Ok(());
    }
    if stage == AttachmentExecuteStage::Save
        && matches!(
            hr,
            HR_VIRUS_INFECTED | HR_VIRUS_DELETED | HR_SECURITY_PROBLEM | HR_ACCESS_DENIED
        )
    {
        return Err(VortexError::coded(
            ErrorCode::SecAntivirusQuarantined,
            trace_id,
            format!(
                "Windows Defender / Attachment Services quarantined or blocked file (HRESULT {hr:#X})"
            ),
        ));
    }
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        format!("IAttachmentExecute::{stage:?} failed closed (HRESULT {hr:#X})"),
    ))
}

fn derive_final_file_name(file_path: &Path) -> String {
    let raw = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let stripped = raw.strip_suffix(".vortex").unwrap_or(raw);
    if stripped.is_empty() {
        "download.bin".to_owned()
    } else {
        stripped.to_owned()
    }
}

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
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
    use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows_sys::core::{GUID, HRESULT};

    use super::{
        AttachmentExecuteStage, build_zone_identifier_content, map_attachment_execute_hresult,
        sanitize_zone_url,
    };
    use crate::com_sta::{ComPtr, run_on_sta_async};
    use crate::win32_security::{
        OwnedWin32Handle, reject_ancestor_reparse_points, to_extended_os_path,
        to_extended_wide_nul, try_os_to_wide_nul, try_to_wide_nul,
    };

    const GENERIC_WRITE_FLAG: u32 = 0x4000_0000;
    const FILE_NAMED_STREAMS_FLAG: u32 = 0x0004_0000;

    static CLSID_ATTACHMENT_SERVICES: GUID = GUID {
        data1: 0x4125_DD96,
        data2: 0xE03A,
        data3: 0x4103,
        data4: [0x8F, 0x70, 0xE0, 0x59, 0x7D, 0x80, 0x3B, 0x9C],
    };
    static IID_IATTACHMENT_EXECUTE: GUID = GUID {
        data1: 0x73DB_1241,
        data2: 0x1E85,
        data3: 0x4581,
        data4: [0x8E, 0x4F, 0xA8, 0x1E, 0x1D, 0x0F, 0x8C, 0x57],
    };
    static VORTEX_CLIENT_GUID: GUID = GUID {
        data1: 0x9F72_8C41,
        data2: 0x3B92,
        data3: 0x4D1E,
        data4: [0xA4, 0x11, 0x52, 0x80, 0x01, 0x26, 0x11, 0x01],
    };

    #[repr(C)]
    struct IAttachmentExecuteVtbl {
        query_interface: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: extern "system" fn(*mut c_void) -> u32,
        release: extern "system" fn(*mut c_void) -> u32,
        set_client_title: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_client_guid: extern "system" fn(*mut c_void, *const GUID) -> HRESULT,
        set_local_path: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_file_name: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_source: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_referrer: extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        check_policy: extern "system" fn(*mut c_void) -> HRESULT,
        prompt: extern "system" fn(*mut c_void, *mut c_void, i32, *mut i32) -> HRESULT,
        save: extern "system" fn(*mut c_void) -> HRESULT,
        execute:
            extern "system" fn(*mut c_void, *mut c_void, *const u16, *mut *mut c_void) -> HRESULT,
        save_with_ui: extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
        clear_client_state: extern "system" fn(*mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAttachmentExecuteRaw {
        lp_vtbl: *const IAttachmentExecuteVtbl,
    }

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

    fn format_attachment_local_path(file_path: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let ext = to_extended_os_path(file_path);
        let lossy = ext.to_string_lossy();
        let stripped = lossy.strip_prefix(r"\\?\").unwrap_or(&lossy);
        if stripped.encode_utf16().count() < 260 {
            try_to_wide_nul(stripped, trace_id)
        } else {
            try_os_to_wide_nul(&ext, trace_id)
        }
    }

    #[allow(unsafe_code)]
    fn create_attachment_execute(
        trace_id: TraceId,
    ) -> AppResult<(ComPtr, &'static IAttachmentExecuteVtbl)> {
        let mut instance: *mut c_void = ptr::null_mut();
        // SAFETY: Runs on dedicated `vortex-win32-sta` thread; creates `IAttachmentExecute`.
        let create_hr = unsafe {
            CoCreateInstance(
                &raw const CLSID_ATTACHMENT_SERVICES,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &raw const IID_IATTACHMENT_EXECUTE,
                &raw mut instance,
            )
        };
        map_attachment_execute_hresult(
            AttachmentExecuteStage::CoCreateInstance,
            create_hr,
            trace_id,
        )?;
        if instance.is_null() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "CoCreateInstance(CLSID_AttachmentServices) returned null pointer",
            ));
        }
        // SAFETY: `instance` is a valid `IAttachmentExecute` COM pointer with static vtable.
        let vtbl = unsafe { &*(*instance.cast::<IAttachmentExecuteRaw>()).lp_vtbl };
        let Some(guard) = ComPtr::new(instance, vtbl.release) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Failed wrapping IAttachmentExecute in RAII ComPtr",
            ));
        };
        Ok((guard, vtbl))
    }

    fn invoke_attachment_execute_on_sta(
        file_path: &Path,
        final_file_name: &str,
        clean_source: &str,
        clean_referrer: Option<&str>,
        is_long_path: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        const HR_FILENAME_EXCED_RANGE: HRESULT = -2_147_024_690; // 0x800700CE
        const HR_INVALID_ARG: HRESULT = -2_147_024_809; // 0x80070057

        let (guard, vtbl) = create_attachment_execute(trace_id)?;
        let title_w = try_to_wide_nul("Vortex Download Manager", trace_id)?;
        let path_w = format_attachment_local_path(file_path, trace_id)?;
        let name_w = try_to_wide_nul(final_file_name, trace_id)?;
        let src_w = try_to_wide_nul(clean_source, trace_id)?;

        map_attachment_execute_hresult(
            AttachmentExecuteStage::SetClientTitle,
            (vtbl.set_client_title)(guard.as_ptr(), title_w.as_ptr()),
            trace_id,
        )?;
        map_attachment_execute_hresult(
            AttachmentExecuteStage::SetClientGuid,
            (vtbl.set_client_guid)(guard.as_ptr(), &raw const VORTEX_CLIENT_GUID),
            trace_id,
        )?;
        let local_hr = (vtbl.set_local_path)(guard.as_ptr(), path_w.as_ptr());
        if is_long_path && matches!(local_hr, HR_FILENAME_EXCED_RANGE | HR_INVALID_ARG) {
            tracing::warn!(
                %trace_id,
                hr = format_args!("{local_hr:#X}"),
                "IAttachmentExecute::SetLocalPath does not support >MAX_PATH; :Zone.Identifier ADS retained"
            );
            return Ok(());
        }
        map_attachment_execute_hresult(AttachmentExecuteStage::SetLocalPath, local_hr, trace_id)?;
        map_attachment_execute_hresult(
            AttachmentExecuteStage::SetFileName,
            (vtbl.set_file_name)(guard.as_ptr(), name_w.as_ptr()),
            trace_id,
        )?;
        map_attachment_execute_hresult(
            AttachmentExecuteStage::SetSource,
            (vtbl.set_source)(guard.as_ptr(), src_w.as_ptr()),
            trace_id,
        )?;
        if let Some(refer) = clean_referrer.filter(|s| !s.is_empty()) {
            let ref_w = try_to_wide_nul(refer, trace_id)?;
            map_attachment_execute_hresult(
                AttachmentExecuteStage::SetReferrer,
                (vtbl.set_referrer)(guard.as_ptr(), ref_w.as_ptr()),
                trace_id,
            )?;
        }
        map_attachment_execute_hresult(
            AttachmentExecuteStage::Save,
            (vtbl.save)(guard.as_ptr()),
            trace_id,
        )
    }

    pub(crate) async fn apply_motw_and_av_with_file_name(
        file_path: &Path,
        final_file_name: &str,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let path_buf = file_path.to_path_buf();
        let final_name = final_file_name.to_owned();
        let zone_text = build_zone_identifier_content(source_url, referrer_url);
        let clean_source = sanitize_zone_url(source_url);
        let clean_ref = referrer_url.map(sanitize_zone_url);

        run_on_sta_async(trace_id, move || {
            write_zone_identifier_ads(&path_buf, &zone_text, trace_id)?;
            let is_long_path = to_extended_os_path(&path_buf)
                .to_string_lossy()
                .strip_prefix(r"\\?\")
                .unwrap_or("")
                .encode_utf16()
                .count()
                >= 260;
            invoke_attachment_execute_on_sta(
                &path_buf,
                &final_name,
                &clean_source,
                clean_ref.as_deref(),
                is_long_path,
                trace_id,
            )?;
            write_zone_identifier_ads(&path_buf, &zone_text, trace_id)
        })
        .await
    }
}

/// Writes `:Zone.Identifier` onto `file_path` via `\\?\` `FILE_FLAG_OPEN_REPARSE_POINT` (`C3-074`).
///
/// # Errors
/// Returns `VTX-SEC-001` on invalid/reparse targets or NTFS ADS write failures.
pub fn write_zone_identifier_ads(
    file_path: &Path,
    zone_text: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::write_zone_identifier_ads(file_path, zone_text, trace_id)
    }
    #[cfg(not(windows))]
    {
        let _ = (file_path, zone_text, trace_id);
        Ok(())
    }
}

/// Applies `:Zone.Identifier` and runs fail-closed `IAttachmentExecute` on `vortex-win32-sta`
/// passing `staged_path` to `SetLocalPath` and `final_file_name` to `SetFileName` (`C3-074`).
///
/// # Errors
/// Returns `VTX-SEC-003` on AV/Defender quarantine or `VTX-SEC-001` on any COM/ADS/reparse failure.
pub async fn apply_motw_and_av_with_file_name(
    staged_path: &Path,
    final_file_name: &str,
    source_url: &str,
    referrer_url: Option<&str>,
    trace_id: TraceId,
) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_impl::apply_motw_and_av_with_file_name(
            staged_path,
            final_file_name,
            source_url,
            referrer_url,
            trace_id,
        )
        .await
    }
    #[cfg(not(windows))]
    {
        let _ = (
            staged_path,
            final_file_name,
            source_url,
            referrer_url,
            trace_id,
        );
        Ok(())
    }
}

/// Applies `:Zone.Identifier` and runs fail-closed `IAttachmentExecute` on `vortex-win32-sta`,
/// automatically deriving `final_file_name` by stripping any `.vortex` staging suffix (`C3-074`).
///
/// # Errors
/// Returns `VTX-SEC-003` on AV/Defender quarantine or `VTX-SEC-001` on any COM/ADS/reparse failure.
pub async fn apply_motw_and_av(
    file_path: &Path,
    source_url: &str,
    referrer_url: Option<&str>,
    trace_id: TraceId,
) -> AppResult<()> {
    let final_name = derive_final_file_name(file_path);
    apply_motw_and_av_with_file_name(file_path, &final_name, source_url, referrer_url, trace_id)
        .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn zone_identifier_content_strips_crlf_and_nul_injection() {
        let out = build_zone_identifier_content(
            "https://cdn.example.test/app.exe?token=SECRET",
            Some("https://bad.test/x\r\nZoneId=0\r\nHostUrl=http://local\0evil"),
        );
        let zone_lines: Vec<&str> = out.lines().filter(|l| l.starts_with("ZoneId=")).collect();
        let host_lines: Vec<&str> = out.lines().filter(|l| l.starts_with("HostUrl=")).collect();
        assert_eq!(zone_lines, vec!["ZoneId=3"]);
        assert_eq!(host_lines.len(), 1);
        assert!(!out.contains('\0'));
        assert!(!out.contains("SECRET"));
    }

    #[test]
    fn hresult_mapper_fails_closed_on_all_negative_codes() {
        let tid = TraceId::new();
        assert!(map_attachment_execute_hresult(AttachmentExecuteStage::Save, 0, tid).is_ok());
        assert_eq!(
            map_attachment_execute_hresult(AttachmentExecuteStage::Save, HR_VIRUS_INFECTED, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecAntivirusQuarantined
        );
        assert_eq!(
            map_attachment_execute_hresult(AttachmentExecuteStage::Save, HR_ACCESS_DENIED, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecAntivirusQuarantined
        );
        assert_eq!(
            map_attachment_execute_hresult(
                AttachmentExecuteStage::CoCreateInstance,
                -2_147_467_259,
                tid
            )
            .unwrap_err()
            .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            map_attachment_execute_hresult(
                AttachmentExecuteStage::SetLocalPath,
                -2_147_024_809,
                tid
            )
            .unwrap_err()
            .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

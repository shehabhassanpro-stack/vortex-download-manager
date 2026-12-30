//! Fail-closed Windows Mark-of-the-Web (`:Zone.Identifier`) and dedicated STA `IAttachmentExecute`
//! Antivirus integration (`TH-07`, `C3-074`, `C3-080`, `BP01 §2.4`).

mod ads;
mod attachment_com;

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
    #[cfg(any(test, feature = "test-utils"))]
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

pub(super) fn sanitize_zone_url(raw: &str) -> String {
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

/// Writes `:Zone.Identifier` onto `file_path` via `\\?\` `FILE_FLAG_OPEN_REPARSE_POINT` (`C3-074`).
///
/// # Errors
/// Returns `VTX-SEC-001` on invalid/reparse targets or NTFS ADS write failures.
#[cfg(any(test, feature = "test-utils"))]
pub fn write_zone_identifier_ads(
    file_path: &Path,
    zone_text: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    #[cfg(windows)]
    {
        ads::win_ads::write_zone_identifier_ads(file_path, zone_text, trace_id)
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
pub(crate) async fn apply_motw_and_av_with_file_name(
    staged_path: &Path,
    final_file_name: &str,
    source_url: &str,
    referrer_url: Option<&str>,
    trace_id: TraceId,
) -> AppResult<()> {
    #[cfg(windows)]
    {
        attachment_com::win_com::apply_motw_and_av_with_file_name(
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

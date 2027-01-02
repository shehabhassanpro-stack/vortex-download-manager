//! Desktop media inspection and download dispatch Tauri v2 Specta commands (`UI-03`, `UI-05`).
//!
//! Bridges manual and clipboard-detected `YouTube` / HLS (`.m3u8`) / DASH (`.mpd`) / direct media
//! URLs in the Desktop confirmation dialog directly to `ApplicationService` / `MediaEnginePort`
//! while enforcing `WindowAuthorizationGuard` (`MainOrConfirm`), strict HTTP(S) allowlisting,
//! `TH-28` origin pinning, and local non-UNC save path bounds.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use vortex_application::{
    DownloadSummaryDto, MediaDownloadDispatchCommand, MediaInspectCommand, MediaInspectResultDto,
    MediaSourceKind, OriginPinnedCredentials,
};
use vortex_domain::FilenameSanitizer;
use vortex_error::{ApiError, ErrorCode, TraceId};

use crate::authz::{CmdResult, WindowRole, authorize_window, box_api_err, map_vortex_err};
use crate::command_helpers::validate_optional_save_dir;
use crate::commands::CoreState;

const MAX_MEDIA_URL_BYTES: usize = 8_192;
const MAX_FORMAT_ID_BYTES: usize = 128;
const MAX_SUBTITLE_LANGS: usize = 16;
const MAX_SUBTITLE_LANG_BYTES: usize = 32;
const MAX_TITLE_BYTES: usize = 512;

/// Typed input DTO for `cmd_start_media_download` (`tauri-specta`, `UI-03`, `UI-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, specta::Type)]
pub struct DesktopMediaDownloadReqDto {
    /// Target `http://` or `https://` media webpage, HLS `.m3u8`, DASH `.mpd`, or direct stream URL.
    pub url: String,
    /// Selected stream profile identifier from `MediaInspectResultDto.options` (e.g. `"best"`, `"137+140"`, `"audio-mp3"`).
    pub format_id: String,
    /// Requested subtitle language tags (e.g. `["en", "ar"]`).
    pub subtitle_langs: Vec<String>,
    /// Optional explicit local save directory (defaults to `Video/` or `Music/` when `None`).
    pub save_dir: Option<String>,
    /// Optional sanitized display title (defaults to URL/resolved title when `None`).
    pub title: Option<String>,
    /// Optional media pipeline classification hint from `MediaInspectResultDto.resolved_kind`.
    pub media_kind: Option<MediaSourceKind>,
    /// Whether dispatching as a multi-item playlist download.
    pub is_playlist: bool,
}

fn validate_media_http_url(
    raw: &str,
    trace_id: TraceId,
) -> CmdResult<(String, vortex_domain::OriginKey)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_MEDIA_URL_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                "Media URL must be non-empty, <= 8192 bytes, and free of control characters",
            ),
        ));
    }
    if FilenameSanitizer::validate_http_url(trimmed).is_err() {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Media URL rejected by strict http(s) allowlist (TH-03)"),
        ));
    }
    let Some(origin_key) = OriginPinnedCredentials::origin_key_from_url(trimmed) else {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Media URL lacks a valid canonical origin (TH-28)"),
        ));
    };
    Ok((trimmed.to_owned(), origin_key))
}

fn infer_is_playlist_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("/playlist?")
        || ((lower.contains("youtube.com/") || lower.contains("youtu.be/"))
            && lower.contains("list=")
            && !lower.contains("v="))
}

fn validate_subtitle_langs(raw_langs: Vec<String>, trace_id: TraceId) -> CmdResult<Vec<String>> {
    if raw_langs.len() > MAX_SUBTITLE_LANGS {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("subtitle_langs exceeds maximum of 16 language tags"),
        ));
    }
    let mut out = Vec::with_capacity(raw_langs.len());
    for raw in raw_langs {
        let tag = raw.trim();
        let valid = !tag.is_empty()
            && tag.len() <= MAX_SUBTITLE_LANG_BYTES
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid {
            return Err(box_api_err(
                ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                    .with_technical_detail("Invalid subtitle language tag format"),
            ));
        }
        out.push(tag.to_owned());
    }
    Ok(out)
}

pub(crate) fn build_validated_media_inspect_command(
    url: &str,
    trace_id: TraceId,
) -> CmdResult<MediaInspectCommand> {
    let (media_url, origin_key) = validate_media_http_url(url, trace_id)?;
    let is_playlist = infer_is_playlist_url(&media_url);
    Ok(MediaInspectCommand {
        page_url: None,
        media_url,
        origin_key,
        referrer: None,
        user_agent: None,
        cookies: None,
        top_level_site: None,
        is_playlist,
        media_kind: None,
    })
}

pub(crate) fn build_validated_media_download_command(
    req: DesktopMediaDownloadReqDto,
    trace_id: TraceId,
) -> CmdResult<MediaDownloadDispatchCommand> {
    let (media_url, origin_key) = validate_media_http_url(&req.url, trace_id)?;
    let format_id = req.format_id.trim();
    if format_id.is_empty()
        || format_id.len() > MAX_FORMAT_ID_BYTES
        || format_id.chars().any(char::is_control)
    {
        return Err(box_api_err(
            ApiError::new(ErrorCode::SecPolicyViolation, trace_id)
                .with_technical_detail("Media format_id must be non-empty without control chars"),
        ));
    }
    let subtitle_langs = validate_subtitle_langs(req.subtitle_langs, trace_id)?;
    let save_dir = validate_optional_save_dir(req.save_dir, trace_id)?.unwrap_or_else(PathBuf::new);
    let title = match req.title {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > MAX_TITLE_BYTES || trimmed.chars().any(char::is_control) {
                return Err(box_api_err(
                    ApiError::new(ErrorCode::SecPolicyViolation, trace_id).with_technical_detail(
                        "Media title exceeds 512 bytes or contains control characters",
                    ),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
    };

    Ok(MediaDownloadDispatchCommand {
        page_url: None,
        media_url,
        origin_key,
        format_id: format_id.to_owned(),
        subtitle_langs,
        referrer: None,
        user_agent: None,
        cookies: None,
        top_level_site: None,
        is_playlist: req.is_playlist,
        title,
        media_kind: req.media_kind,
        save_dir,
    })
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_inspect_media_url(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    url: String,
) -> CmdResult<MediaInspectResultDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let cmd = build_validated_media_inspect_command(&url, tid)?;
    state
        .app
        .inspect_media(cmd, tid)
        .await
        .map_err(map_vortex_err)
}

#[tauri::command]
#[specta::specta]
pub(crate) async fn cmd_start_media_download(
    window: WebviewWindow,
    state: State<'_, CoreState>,
    req: DesktopMediaDownloadReqDto,
) -> CmdResult<DownloadSummaryDto> {
    let tid = TraceId::new();
    authorize_window(&window, WindowRole::MainOrConfirm, tid)?;
    let cmd = build_validated_media_download_command(req, tid)?;
    state
        .app
        .start_media_download(cmd, tid)
        .await
        .map_err(map_vortex_err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn media_command_validators_enforce_http_allowlist_origin_pin_and_bounds() {
        let tid = TraceId::new();

        for bad_url in [
            "",
            "   ",
            "file:///C:/Windows/cmd.exe?secret=LEAK1",
            "javascript:alert(1)//LEAK2",
            r"\\evil\share\video.mp4",
            "https://www.youtube.com/watch?v=abc\r\nX-Injected: 1",
        ] {
            let err = build_validated_media_inspect_command(bad_url, tid).unwrap_err();
            assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
            assert_eq!(err.trace_id(), tid);
            assert!(!err.technical_detail().contains("LEAK1"));
            assert!(!err.technical_detail().contains("LEAK2"));
        }

        let single = build_validated_media_inspect_command(
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            tid,
        )
        .unwrap();
        assert!(!single.is_playlist);
        assert_eq!(single.origin_key.as_str(), "https://www.youtube.com:443");

        let playlist = build_validated_media_inspect_command(
            "https://www.youtube.com/playlist?list=PL123456",
            tid,
        )
        .unwrap();
        assert!(playlist.is_playlist);

        let valid_req = DesktopMediaDownloadReqDto {
            url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            format_id: "137+140".to_owned(),
            subtitle_langs: vec!["en".to_owned(), "ar-EG".to_owned()],
            save_dir: None,
            title: Some("Sample 4K Video".to_owned()),
            media_kind: Some(MediaSourceKind::Youtube),
            is_playlist: false,
        };
        let encoded = serde_json::to_string(&valid_req).unwrap();
        let decoded: DesktopMediaDownloadReqDto = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, valid_req);

        let cmd = build_validated_media_download_command(valid_req.clone(), tid).unwrap();
        assert_eq!(cmd.format_id, "137+140");
        assert_eq!(cmd.subtitle_langs, vec!["en", "ar-EG"]);
        assert!(cmd.save_dir.as_os_str().is_empty());

        let mut bad_fmt = valid_req.clone();
        bad_fmt.format_id = "   ".to_owned();
        assert_eq!(
            build_validated_media_download_command(bad_fmt, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_sub = valid_req.clone();
        bad_sub.subtitle_langs = vec!["../evil".to_owned()];
        assert_eq!(
            build_validated_media_download_command(bad_sub, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mut bad_dir = valid_req;
        bad_dir.save_dir = Some(r"\\evil\share".to_owned());
        assert_eq!(
            build_validated_media_download_command(bad_dir, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

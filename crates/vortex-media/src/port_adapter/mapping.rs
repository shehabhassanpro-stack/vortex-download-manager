//! Pure DTO projection, strict direct-extension validation, source classification, and
//! quality-profile selection helpers for [`super::VortexMediaEngineAdapter`] (`P2-T09`, `C3-037`..`C3-039`).

use std::ffi::OsStr;
use std::path::Path;

use url::Url;
use vortex_application::{
    AppResult, MediaInspectResultDto, MediaPlaylistEntryDto, MediaSourceKind, MediaStreamOptionDto,
    MediaSubtitleOptionDto,
};
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::media_paths::{f64_round_to_u32_capped, f64_round_to_u64_capped};
use crate::models::{
    QualityProfile, QualityProfileKind, ResolvedPlaylist, ResolvedVideo, sanitize_subtitle_lang_tag,
};
use crate::stream_catalog::{ResolvedStreamManifest, StreamManifestFormat, StreamProfile};

/// Upper bound used when projecting `f64` media durations into `SafeJsUint` (`1e15` seconds).
const MAX_DURATION_SECS_CAP: u64 = 1_000_000_000_000_000;

/// Strict media-extension allowlist permitted on [`MediaSourceKind::Direct`] jobs (`C3-037`).
pub const ALLOWED_DIRECT_MEDIA_EXTENSIONS: &[&str] = &[
    "mp4", "mkv", "webm", "mov", "m4v", "avi", "ts", "mp3", "m4a", "flac", "wav", "ogg", "opus",
    "aac",
];

pub(crate) fn classify_source_kind(
    media_url: &str,
    hint: Option<MediaSourceKind>,
    is_playlist: bool,
) -> MediaSourceKind {
    if let Some(explicit) = hint {
        return explicit;
    }
    if let Ok(parsed) = Url::parse(media_url) {
        let path = Path::new(parsed.path());
        if let Some(ext) = path.extension().and_then(OsStr::to_str) {
            if ext.eq_ignore_ascii_case("m3u8") {
                return MediaSourceKind::Hls;
            }
            if ext.eq_ignore_ascii_case("mpd") {
                return MediaSourceKind::Dash;
            }
            if is_direct_media_ext(ext) {
                return MediaSourceKind::Direct;
            }
        }
    }
    if is_playlist {
        MediaSourceKind::Playlist
    } else {
        MediaSourceKind::Youtube
    }
}

/// Returns `true` when `ext` is on [`ALLOWED_DIRECT_MEDIA_EXTENSIONS`] (ASCII case-insensitive).
#[must_use]
pub fn is_direct_media_ext(ext: &str) -> bool {
    ALLOWED_DIRECT_MEDIA_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

/// Validates and extracts a strictly allowlisted media extension for [`MediaSourceKind::Direct`]
/// URLs, rejecting executables/scripts/masquerades (`.exe`, `.bat`, `.ps1`, `.mp4.exe`, `.exe.`,
/// `:ads`, etc.) fail-closed with `VTX-SEC-001` (`C3-037`).
///
/// # Errors
/// Returns `ErrorCode::SecPolicyViolation` when the URL path carries a disallowed extension.
pub fn validate_direct_media_ext(raw_url: &str, trace_id: TraceId) -> AppResult<String> {
    let parsed = Url::parse(raw_url).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid direct media URL: {err}"),
        )
    })?;
    let Some(last_seg) = parsed
        .path_segments()
        .and_then(Iterator::last)
        .filter(|s| !s.is_empty())
    else {
        return Ok("mp4".to_owned());
    };
    // Strip NTFS ADS suffix (`:stream`) and Win32 trailing dots/spaces before checking extension!
    let base_seg = last_seg
        .split(':')
        .next()
        .unwrap_or(last_seg)
        .trim_end_matches(['.', ' ']);
    let Some((_, raw_ext)) = base_seg.rsplit_once('.') else {
        return Ok("mp4".to_owned());
    };
    let lower = raw_ext.to_ascii_lowercase();
    if is_direct_media_ext(&lower) {
        return Ok(lower);
    }
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        format!(
            "Blocked direct media download with non-allowlisted extension `.{lower}` (C3-037 / TH-23)"
        ),
    ))
}

pub(crate) fn title_from_url(raw_url: &str) -> String {
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(seg) = parsed
            .path_segments()
            .and_then(Iterator::last)
            .filter(|s| !s.is_empty())
    {
        let stem = seg.rsplit_once('.').map_or(seg, |(s, _)| s);
        let sanitized = FilenameSanitizer::sanitize_untrusted(stem);
        if !sanitized.is_empty() {
            return sanitized;
        }
    }
    "media".to_owned()
}

pub(crate) fn inspect_direct_stream(
    media_url: &str,
    page_url: Option<&str>,
    trace_id: TraceId,
) -> AppResult<MediaInspectResultDto> {
    let ext = validate_direct_media_ext(media_url, trace_id)?;
    let audio_only = matches!(
        ext.as_str(),
        "mp3" | "m4a" | "opus" | "flac" | "wav" | "ogg" | "aac"
    );
    let title = title_from_url(media_url);
    Ok(MediaInspectResultDto {
        page_url: page_url.unwrap_or_default().to_owned(),
        media_url: media_url.to_owned(),
        title,
        duration_secs: None,
        uploader: None,
        thumbnail_url: None,
        is_playlist: false,
        playlist_count: 0,
        playlist_title: None,
        playlist_entries: Vec::new(),
        options: vec![MediaStreamOptionDto {
            format_id: "direct".to_owned(),
            label: if audio_only {
                format!("Original Audio ({})", ext.to_ascii_uppercase())
            } else {
                format!("Original Video ({})", ext.to_ascii_uppercase())
            },
            container: ext,
            approx_size_bytes: None,
            audio_only,
            height: None,
            fps: None,
        }],
        subtitles: Vec::new(),
        resolved_kind: MediaSourceKind::Direct,
    })
}

pub(crate) fn stream_manifest_to_dto(
    manifest: &ResolvedStreamManifest,
    page_url: Option<&str>,
) -> MediaInspectResultDto {
    let resolved_kind = match manifest.format {
        StreamManifestFormat::Hls => MediaSourceKind::Hls,
        StreamManifestFormat::Dash => MediaSourceKind::Dash,
    };
    let options = manifest
        .profiles
        .iter()
        .map(|p| MediaStreamOptionDto {
            format_id: p.id.clone(),
            label: p.label.clone(),
            container: p.container_ext.clone(),
            approx_size_bytes: p.estimated_size_bytes.map(SafeJsUint::saturating_new),
            audio_only: p.video.is_none() && p.audio.is_some(),
            height: p.height,
            fps: p.frame_rate.and_then(f64_round_to_u32_capped),
        })
        .collect();
    let subtitles = manifest
        .subtitles
        .iter()
        .map(|s| MediaSubtitleOptionDto {
            language: s
                .language
                .as_deref()
                .and_then(sanitize_subtitle_lang_tag)
                .unwrap_or_else(|| "und".to_owned()),
            label: s.name.clone(),
            is_auto_generated: false,
        })
        .collect();

    MediaInspectResultDto {
        page_url: page_url.unwrap_or_default().to_owned(),
        media_url: manifest.source_url.clone(),
        title: manifest.sanitized_title.clone(),
        duration_secs: manifest
            .duration_secs
            .and_then(|v| f64_round_to_u64_capped(v, MAX_DURATION_SECS_CAP))
            .map(SafeJsUint::saturating_new),
        uploader: None,
        thumbnail_url: None,
        is_playlist: false,
        playlist_count: 0,
        playlist_title: None,
        playlist_entries: Vec::new(),
        options,
        subtitles,
        resolved_kind,
    }
}

pub(crate) fn resolved_video_to_dto(
    video: &ResolvedVideo,
    page_url: Option<&str>,
) -> MediaInspectResultDto {
    let options = video
        .profiles
        .iter()
        .map(|p| MediaStreamOptionDto {
            format_id: p.id.clone(),
            label: p.label.clone(),
            container: p.container_ext.clone(),
            approx_size_bytes: p.total_size_bytes.map(SafeJsUint::saturating_new),
            audio_only: matches!(p.kind, QualityProfileKind::AudioOnly),
            height: p.height,
            fps: p.fps.and_then(f64_round_to_u32_capped),
        })
        .collect();
    let subtitles = video
        .subtitles
        .iter()
        .map(|s| MediaSubtitleOptionDto {
            language: s.language.clone(),
            label: s.name.clone().unwrap_or_else(|| s.language.clone()),
            is_auto_generated: s.is_auto_generated,
        })
        .collect();

    MediaInspectResultDto {
        page_url: page_url.unwrap_or_default().to_owned(),
        media_url: video.source_url.clone(),
        title: video.title.clone(),
        duration_secs: video
            .duration_secs
            .and_then(|v| f64_round_to_u64_capped(v, MAX_DURATION_SECS_CAP))
            .map(SafeJsUint::saturating_new),
        uploader: video.uploader.clone(),
        thumbnail_url: video.thumbnail_url.clone(),
        is_playlist: false,
        playlist_count: 0,
        playlist_title: None,
        playlist_entries: Vec::new(),
        options,
        subtitles,
        resolved_kind: MediaSourceKind::Youtube,
    }
}

/// Projects a [`ResolvedPlaylist`] into [`MediaInspectResultDto`] with redacted `display_url`
/// entries populated in `playlist_entries` (`C3-038`).
#[must_use]
pub fn resolved_playlist_to_dto(
    playlist: &ResolvedPlaylist,
    page_url: Option<&str>,
) -> MediaInspectResultDto {
    let playlist_entries: Vec<MediaPlaylistEntryDto> = playlist
        .entries
        .iter()
        .map(|e| MediaPlaylistEntryDto {
            index: u32::try_from(e.index).unwrap_or(u32::MAX),
            entry_id: e.id.clone(),
            title: e.sanitized_title.clone(),
            duration_secs: e.duration_secs.and_then(f64_round_to_u32_capped),
            display_url: RedactedUrl::parse(&e.url).to_string(),
            thumbnail_url: e.thumbnail_url.clone(),
        })
        .collect();
    let count = u32::try_from(playlist_entries.len()).unwrap_or(u32::MAX);
    MediaInspectResultDto {
        page_url: page_url.unwrap_or_default().to_owned(),
        media_url: playlist.source_url.clone(),
        title: playlist.title.clone(),
        duration_secs: None,
        uploader: playlist.uploader.clone(),
        thumbnail_url: None,
        is_playlist: true,
        playlist_count: count,
        playlist_title: Some(playlist.title.clone()),
        playlist_entries,
        options: Vec::new(),
        subtitles: Vec::new(),
        resolved_kind: MediaSourceKind::Playlist,
    }
}

pub(crate) fn select_stream_profile(
    profiles: &[StreamProfile],
    format_id: &str,
) -> Option<StreamProfile> {
    let trimmed = format_id.trim();
    if trimmed.eq_ignore_ascii_case("best") {
        return profiles.first().cloned();
    }
    if let Some(max_h) = parse_best_max_height(trimmed) {
        return profiles
            .iter()
            .find(|p| p.height.is_some_and(|h| h <= max_h))
            .or_else(|| profiles.first())
            .cloned();
    }
    if trimmed.eq_ignore_ascii_case("audio-opus") {
        return profiles
            .iter()
            .find(|p| p.video.is_none() && p.container_ext.eq_ignore_ascii_case("opus"))
            .or_else(|| {
                profiles
                    .iter()
                    .find(|p| p.video.is_none() && p.audio.is_some())
            })
            .cloned();
    }
    if trimmed.eq_ignore_ascii_case("audio-m4a") {
        return profiles
            .iter()
            .find(|p| p.video.is_none() && p.container_ext.eq_ignore_ascii_case("m4a"))
            .or_else(|| {
                profiles
                    .iter()
                    .find(|p| p.video.is_none() && p.audio.is_some())
            })
            .cloned();
    }
    profiles.iter().find(|p| p.id == trimmed).cloned()
}

pub(crate) fn select_video_profile(
    profiles: &[QualityProfile],
    format_id: &str,
) -> Option<QualityProfile> {
    let trimmed = format_id.trim();
    if trimmed.eq_ignore_ascii_case("best") {
        return profiles.first().cloned();
    }
    if let Some(max_h) = parse_best_max_height(trimmed) {
        return profiles
            .iter()
            .find(|p| p.height.is_some_and(|h| h <= max_h))
            .or_else(|| profiles.iter().find(|p| p.video.is_some()))
            .cloned();
    }
    if trimmed.eq_ignore_ascii_case("audio-opus") {
        return profiles
            .iter()
            .find(|p| p.kind == QualityProfileKind::AudioOnly && p.container_ext == "opus")
            .cloned();
    }
    if trimmed.eq_ignore_ascii_case("audio-m4a") {
        return profiles
            .iter()
            .find(|p| p.kind == QualityProfileKind::AudioOnly && p.container_ext == "m4a")
            .cloned();
    }
    if trimmed.eq_ignore_ascii_case("mp3-best") || trimmed.eq_ignore_ascii_case("audio-mp3") {
        return profiles
            .iter()
            .find(|p| p.kind == QualityProfileKind::AudioOnly && p.container_ext == "mp3")
            .cloned();
    }
    profiles.iter().find(|p| p.id == trimmed).cloned()
}

fn parse_best_max_height(format_id: &str) -> Option<u32> {
    let lower = format_id.to_ascii_lowercase();
    let rest = lower.strip_prefix("best-")?.strip_suffix('p')?;
    rest.parse::<u32>().ok().filter(|&h| h > 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::models::PlaylistEntry;

    #[test]
    fn classify_source_kind_respects_hint_and_extensions() {
        assert_eq!(
            classify_source_kind("https://cdn.test/live.M3U8", None, false),
            MediaSourceKind::Hls
        );
        assert_eq!(
            classify_source_kind("https://cdn.test/stream.mpd", None, false),
            MediaSourceKind::Dash
        );
        assert_eq!(
            classify_source_kind("https://cdn.test/clip.mkv", None, false),
            MediaSourceKind::Direct
        );
        assert_eq!(
            classify_source_kind("https://youtube.com/playlist?list=1", None, true),
            MediaSourceKind::Playlist
        );
        assert_eq!(
            classify_source_kind(
                "https://cdn.test/clip.mp4",
                Some(MediaSourceKind::Hls),
                false
            ),
            MediaSourceKind::Hls
        );
    }

    #[test]
    fn validate_direct_media_ext_blocks_masquerades_and_ads() {
        let trace = TraceId::new();
        assert_eq!(
            validate_direct_media_ext("https://cdn.test/clip.MP4", trace).unwrap(),
            "mp4"
        );
        assert_eq!(
            validate_direct_media_ext("https://cdn.test/clip.mp4:stream", trace).unwrap(),
            "mp4"
        );
        assert_eq!(
            validate_direct_media_ext("https://cdn.test/dropper.exe...", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            validate_direct_media_ext("https://cdn.test/video.mp4.ps1", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }

    #[test]
    fn resolved_playlist_to_dto_redacts_entry_query_secrets() {
        let playlist = ResolvedPlaylist {
            id: "pl-1".to_owned(),
            title: "My Mix".to_owned(),
            sanitized_title: "My Mix".to_owned(),
            uploader: Some("Channel".to_owned()),
            source_url: "https://example.test/playlist?list=1".to_owned(),
            entries: vec![PlaylistEntry {
                index: 1,
                id: "v1".to_owned(),
                title: "First".to_owned(),
                sanitized_title: "First".to_owned(),
                url: "https://example.test/watch?v=1&token=TOPSECRET".to_owned(),
                duration_secs: Some(90.4),
                uploader: Some("Channel".to_owned()),
                thumbnail_url: None,
            }],
        };
        let dto = resolved_playlist_to_dto(&playlist, Some("https://example.test/page"));
        assert!(dto.is_playlist);
        assert_eq!(dto.playlist_count, 1);
        let entry = dto.playlist_entries.first().unwrap();
        assert!(!entry.display_url.contains("TOPSECRET"));
        assert_eq!(entry.duration_secs, Some(90));
    }
}

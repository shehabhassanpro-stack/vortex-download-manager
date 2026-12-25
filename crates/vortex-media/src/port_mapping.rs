//! Pure mapping, profile-selection, and URL classification helpers for [`crate::VortexMediaEngineAdapter`] (`P2-T09`).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use url::Url;
use vortex_application::{
    MediaInspectResultDto, MediaSourceKind, MediaStreamOptionDto, MediaSubtitleOptionDto,
};
use vortex_domain::FilenameSanitizer;
use vortex_error::SafeJsUint;

use crate::models::{
    QualityProfile, QualityProfileKind, ResolvedPlaylist, ResolvedVideo, SubtitleTrack,
};
use crate::stream_catalog::{
    ResolvedStreamManifest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
};
use crate::toolchain::{InstalledTool, InstalledToolchains};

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

fn is_direct_media_ext(ext: &str) -> bool {
    [
        "mp4", "webm", "mkv", "mov", "mp3", "m4a", "opus", "flac", "ogg",
    ]
    .iter()
    .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

pub(crate) fn infer_media_ext(raw_url: &str) -> String {
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(seg) = parsed.path_segments().and_then(Iterator::last)
        && let Some((_, ext)) = seg.rsplit_once('.')
    {
        let clean: String = ext
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(8)
            .collect();
        if !clean.is_empty() {
            return clean.to_ascii_lowercase();
        }
    }
    "mp4".to_owned()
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

pub(crate) fn inspect_direct_stream(media_url: &str, page_url: &str) -> MediaInspectResultDto {
    let ext = infer_media_ext(media_url);
    let audio_only = matches!(
        ext.as_str(),
        "mp3" | "m4a" | "opus" | "flac" | "wav" | "ogg"
    );
    let title = title_from_url(media_url);
    MediaInspectResultDto {
        page_url: page_url.to_owned(),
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
    }
}

pub(crate) fn stream_manifest_to_dto(
    manifest: &ResolvedStreamManifest,
    page_url: &str,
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
            fps: p.frame_rate.and_then(safe_round_u32),
        })
        .collect();
    let subtitles = manifest
        .subtitles
        .iter()
        .map(|s| MediaSubtitleOptionDto {
            language: s.language.clone().unwrap_or_else(|| "und".to_owned()),
            label: s.name.clone(),
            is_auto_generated: false,
        })
        .collect();

    MediaInspectResultDto {
        page_url: page_url.to_owned(),
        media_url: manifest.source_url.clone(),
        title: manifest.sanitized_title.clone(),
        duration_secs: manifest
            .duration_secs
            .and_then(safe_round_u64)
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
    page_url: &str,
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
            fps: p.fps.and_then(safe_round_u32),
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
        page_url: page_url.to_owned(),
        media_url: video.source_url.clone(),
        title: video.title.clone(),
        duration_secs: video
            .duration_secs
            .and_then(safe_round_u64)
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

pub(crate) fn resolved_playlist_to_dto(
    playlist: &ResolvedPlaylist,
    page_url: &str,
) -> MediaInspectResultDto {
    let count = u32::try_from(playlist.entries.len()).unwrap_or(u32::MAX);
    MediaInspectResultDto {
        page_url: page_url.to_owned(),
        media_url: playlist.source_url.clone(),
        title: playlist.title.clone(),
        duration_secs: None,
        uploader: playlist.uploader.clone(),
        thumbnail_url: None,
        is_playlist: true,
        playlist_count: count,
        playlist_title: Some(playlist.title.clone()),
        playlist_entries: Vec::new(),
        options: Vec::new(),
        subtitles: Vec::new(),
        resolved_kind: MediaSourceKind::Playlist,
    }
}

pub(crate) fn select_stream_profile(
    profiles: &[StreamProfile],
    format_id: &str,
) -> Option<StreamProfile> {
    if format_id.eq_ignore_ascii_case("best") {
        return profiles.first().cloned();
    }
    profiles.iter().find(|p| p.id == format_id).cloned()
}

pub(crate) fn select_video_profile(
    profiles: &[QualityProfile],
    format_id: &str,
) -> Option<QualityProfile> {
    if format_id.eq_ignore_ascii_case("best") {
        return profiles.first().cloned();
    }
    profiles.iter().find(|p| p.id == format_id).cloned()
}

pub(crate) fn select_stream_subtitles(
    available: &[StreamSubtitleOption],
    requested: &[String],
) -> Vec<StreamSubtitleOption> {
    if requested.is_empty() {
        return Vec::new();
    }
    available
        .iter()
        .filter(|sub| {
            let lang = sub.language.as_deref().unwrap_or("");
            requested.iter().any(|r| r.eq_ignore_ascii_case(lang))
        })
        .cloned()
        .collect()
}

pub(crate) fn select_video_subtitles(
    available: &[SubtitleTrack],
    requested: &[String],
) -> Vec<SubtitleTrack> {
    if requested.is_empty() {
        return Vec::new();
    }
    available
        .iter()
        .filter(|sub| {
            requested
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&sub.language))
        })
        .cloned()
        .collect()
}

pub(crate) fn predict_target_path(save_dir: &Path, title: &str, ext: &str) -> Option<String> {
    let safe_name = FilenameSanitizer::sanitize_untrusted(&format!("{title}.{ext}"));
    FilenameSanitizer::safe_join(save_dir, &safe_name)
        .ok()
        .map(|p| p.display().to_string())
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn safe_round_u64(val: f64) -> Option<u64> {
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(val.round().min(1e15) as u64)
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn safe_round_u32(val: f64) -> Option<u32> {
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(val.round().min(f64::from(u32::MAX)) as u32)
}

pub(crate) fn unused_toolchains_placeholder() -> InstalledToolchains {
    let empty_tool = |name: &str| InstalledTool {
        tool: name.to_owned(),
        version: String::new(),
        executable_path: PathBuf::new(),
        sha256: String::new(),
        size_bytes: 0,
        license: String::new(),
    };
    InstalledToolchains {
        target_triple: String::new(),
        manifest_epoch: 0,
        yt_dlp: empty_tool("yt-dlp"),
        ffmpeg_min: empty_tool("ffmpeg-min"),
    }
}

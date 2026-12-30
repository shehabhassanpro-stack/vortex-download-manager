//! `BCP-47` subtitle selection, sanitized path prediction, optional URL validation, and
//! direct-stream profile builders for [`super::VortexMediaEngineAdapter`] (`C3-037`..`C3-039`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{
    AudioTranscodeTarget, QualityProfile, QualityProfileKind, StreamSource, SubtitleTrack,
    sanitize_subtitle_lang_tag,
};
use crate::stream_catalog::StreamSubtitleOption;
use crate::toolchain::{InstalledTool, InstalledToolchains};

/// Selects matching stream subtitle tracks using exact `BCP-47` match first, then primary
/// language subtag fallback (`"en"` -> `"en-US"`, `"ar"` -> `"ar-EG"`), preserving `"und"` (`C3-038`).
#[must_use]
pub fn select_stream_subtitles(
    available: &[StreamSubtitleOption],
    requested: &[String],
) -> Vec<StreamSubtitleOption> {
    let mut selected = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for raw_req in requested {
        let Some(req) = sanitize_subtitle_lang_tag(raw_req) else {
            continue;
        };
        let req_lower = req.to_ascii_lowercase();
        let exact = available.iter().find(|sub| {
            let lang = sub.language.as_deref().unwrap_or("und");
            sanitize_subtitle_lang_tag(lang)
                .is_some_and(|clean| clean.eq_ignore_ascii_case(&req_lower))
        });
        let matched = exact.or_else(|| {
            if req_lower == "und" || req_lower.contains('-') {
                return None;
            }
            let prefix = format!("{req_lower}-");
            available.iter().find(|sub| {
                let lang = sub.language.as_deref().unwrap_or("und");
                sanitize_subtitle_lang_tag(lang)
                    .is_some_and(|clean| clean.to_ascii_lowercase().starts_with(&prefix))
            })
        });
        if let Some(sub) = matched
            && seen_ids.insert(sub.id.clone())
        {
            selected.push(sub.clone());
        }
    }
    selected
}

/// Selects matching `yt-dlp` subtitle tracks using exact `BCP-47` match first, then primary
/// language subtag fallback (`"en"` -> `"en-US"`, `"ar"` -> `"ar-EG"`), preferring manual tracks
/// over auto-generated captions and preserving `"und"` verbatim (`C3-038`, `C3-039`).
#[must_use]
pub fn select_video_subtitles(
    available: &[SubtitleTrack],
    requested: &[String],
) -> Vec<SubtitleTrack> {
    let mut selected = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for raw_req in requested {
        let Some(req) = sanitize_subtitle_lang_tag(raw_req) else {
            continue;
        };
        let req_lower = req.to_ascii_lowercase();
        let exact = available
            .iter()
            .filter(|sub| {
                sanitize_subtitle_lang_tag(&sub.language)
                    .is_some_and(|clean| clean.eq_ignore_ascii_case(&req_lower))
            })
            .min_by_key(|sub| sub.is_auto_generated);
        let matched = exact.or_else(|| {
            if req_lower == "und" || req_lower.contains('-') {
                return None;
            }
            let prefix = format!("{req_lower}-");
            available
                .iter()
                .filter(|sub| {
                    sanitize_subtitle_lang_tag(&sub.language)
                        .is_some_and(|clean| clean.to_ascii_lowercase().starts_with(&prefix))
                })
                .min_by_key(|sub| sub.is_auto_generated)
        });
        if let Some(sub) = matched {
            let dedupe_key = (sub.language.to_ascii_lowercase(), sub.url.clone());
            if seen_keys.insert(dedupe_key) {
                selected.push(sub.clone());
            }
        }
    }
    selected
}

pub(crate) fn predict_target_path(save_dir: &Path, title: &str, ext: &str) -> Option<String> {
    let safe_name = FilenameSanitizer::sanitize_untrusted(&format!("{title}.{ext}"));
    FilenameSanitizer::safe_join(save_dir, &safe_name)
        .ok()
        .map(|p| p.display().to_string())
}

pub(crate) fn validate_optional_http_url(
    raw: Option<&str>,
    field_name: &str,
    trace_id: TraceId,
) -> AppResult<Option<String>> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let canonical = vortex_domain::CanonicalUrl::parse_http(val).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Invalid `{field_name}` HTTP(S) URL: {err}"),
        )
    })?;
    Ok(Some(canonical.as_str().to_owned()))
}

pub(crate) fn resolve_sanitized_title(
    override_title: Option<&str>,
    fallback: impl FnOnce() -> String,
) -> String {
    override_title
        .filter(|t| !t.trim().is_empty())
        .map_or_else(fallback, FilenameSanitizer::sanitize_untrusted)
}

pub(crate) fn build_direct_quality_profile(media_url: &str, ext: &str) -> QualityProfile {
    let is_audio = matches!(ext, "mp3" | "m4a" | "opus" | "flac" | "wav" | "ogg" | "aac");
    let stream_src = StreamSource {
        format_id: "direct".to_owned(),
        url: media_url.to_owned(),
        ext: ext.to_owned(),
        vcodec: None,
        acodec: None,
        width: None,
        height: None,
        fps: None,
        tbr_kbps: None,
        filesize_bytes: None,
        is_estimated_size: true,
        http_headers: std::collections::BTreeMap::new(),
    };
    QualityProfile {
        id: "direct".to_owned(),
        label: if is_audio {
            format!("Original Audio ({})", ext.to_ascii_uppercase())
        } else {
            format!("Original Stream ({})", ext.to_ascii_uppercase())
        },
        container_ext: ext.to_owned(),
        kind: if is_audio {
            QualityProfileKind::AudioOnly
        } else {
            QualityProfileKind::Progressive
        },
        height: None,
        fps: None,
        video: (!is_audio).then(|| stream_src.clone()),
        audio: is_audio.then_some(stream_src),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: None,
        is_estimated_size: true,
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn select_video_subtitles_prefers_manual_over_auto_and_falls_back_primary_tag() {
        let available = vec![
            SubtitleTrack {
                language: "en-US".to_owned(),
                name: Some("English Auto".to_owned()),
                url: "https://cdn.test/en-auto.vtt".to_owned(),
                ext: "vtt".to_owned(),
                is_auto_generated: true,
            },
            SubtitleTrack {
                language: "en-US".to_owned(),
                name: Some("English Manual".to_owned()),
                url: "https://cdn.test/en-manual.vtt".to_owned(),
                ext: "vtt".to_owned(),
                is_auto_generated: false,
            },
            SubtitleTrack {
                language: "ar-EG".to_owned(),
                name: Some("Arabic".to_owned()),
                url: "https://cdn.test/ar.vtt".to_owned(),
                ext: "vtt".to_owned(),
                is_auto_generated: false,
            },
        ];

        let picked = select_video_subtitles(
            &available,
            &["en".to_owned(), "ar".to_owned(), "en-US".to_owned()],
        );
        assert_eq!(picked.len(), 2);
        assert_eq!(
            picked.first().map(|s| s.url.as_str()),
            Some("https://cdn.test/en-manual.vtt")
        );
        assert_eq!(
            picked.get(1).map(|s| s.url.as_str()),
            Some("https://cdn.test/ar.vtt")
        );
    }

    #[test]
    fn validate_optional_http_url_rejects_non_http_schemes() {
        let trace = TraceId::new();
        assert_eq!(
            validate_optional_http_url(Some("   "), "referrer", trace).unwrap(),
            None
        );
        assert_eq!(
            validate_optional_http_url(Some("file:///etc/passwd"), "referrer", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}

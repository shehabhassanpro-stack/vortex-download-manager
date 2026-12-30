//! `yt-dlp --dump-single-json` catalog parser, `ADR-011` DRM rejection (`VTX-SEC-002`),
//! managed header deduplication, and strict subtitle tag hygiene (`P2-T08a`, `C3-038`, `C3-039`, `C3-041`).

mod profiles;
mod streams;

use serde_json::{Map, Value};
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{
    MediaChapter, PlaylistEntry, ResolvedMedia, ResolvedPlaylist, ResolvedVideo, SubtitleTrack,
    sanitize_subtitle_lang_tag,
};
use streams::parse_quality_profiles;

const PREFERRED_SUBTITLE_EXTS: &[&str] = &["vtt", "srt", "ass", "ttml", "srv3"];
const STDERR_DRM_MARKERS: &[&str] = &[
    "drm protected",
    "drm-protected",
    "widevine",
    "playready",
    "fairplay",
];

/// Parses raw `yt-dlp --dump-single-json` output into a [`ResolvedMedia`] model while strictly
/// enforcing the `ADR-011` DRM guard (`VTX-SEC-002`) and URL/header/subtitle sanitization.
///
/// # Errors
/// - `VTX-SEC-002` (`ErrorCode::SecDrmUnsupported`): DRM protection detected (`_drm`/`drm`/`has_drm`
///   or only Widevine/`PlayReady`/`FairPlay` streams available).
/// - `VTX-NET-005` (`ErrorCode::NetMalformedResponse`): invalid JSON payload or zero usable direct streams.
pub fn parse_ytdlp_json(
    raw_json: &[u8],
    source_url: &str,
    trace_id: TraceId,
) -> AppResult<ResolvedMedia> {
    let root: Value = serde_json::from_slice(raw_json)
        .map_err(|err| malformed_err(trace_id, format!("Invalid yt-dlp JSON: {err}")))?;
    let Some(obj) = root.as_object() else {
        return Err(malformed_err(
            trace_id,
            "yt-dlp metadata root is not a JSON object",
        ));
    };
    if has_drm_flag(obj) {
        return Err(drm_unsupported_err(
            trace_id,
            "DRM-protected media detected (_drm/drm flag)",
        ));
    }

    let is_playlist = obj
        .get("_type")
        .and_then(Value::as_str)
        .is_some_and(|t| t == "playlist" || t == "multi_video")
        || obj.get("entries").and_then(Value::as_array).is_some();

    if is_playlist {
        parse_playlist(obj, source_url, trace_id).map(|pl| ResolvedMedia::Playlist(Box::new(pl)))
    } else {
        parse_single_video(obj, source_url, trace_id).map(|v| ResolvedMedia::Video(Box::new(v)))
    }
}

/// Checks whether `yt-dlp` stderr text indicates DRM-protected content (`ADR-011`).
#[must_use]
pub(crate) fn text_indicates_drm(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    STDERR_DRM_MARKERS.iter().any(|kw| lower.contains(kw))
}

pub(crate) fn malformed_err(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::NetMalformedResponse, trace_id, detail)
}

pub(crate) fn drm_unsupported_err(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecDrmUnsupported, trace_id, detail)
}

fn parse_playlist(
    obj: &Map<String, Value>,
    source_url: &str,
    trace_id: TraceId,
) -> AppResult<ResolvedPlaylist> {
    let title = str_field(obj, "title").unwrap_or_else(|| "Playlist".to_owned());
    let raw_entries = obj
        .get("entries")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut entries = Vec::with_capacity(raw_entries.len());

    for (idx, item) in raw_entries.iter().enumerate() {
        let Some(entry) = item.as_object() else {
            continue;
        };
        if has_drm_flag(entry) {
            return Err(drm_unsupported_err(
                trace_id,
                "Playlist contains DRM-protected media entry",
            ));
        }
        let Some(url) = resolve_playlist_entry_url(entry) else {
            continue;
        };
        let entry_title = str_field(entry, "title").unwrap_or_else(|| format!("Video {}", idx + 1));
        entries.push(PlaylistEntry {
            index: idx + 1,
            id: str_field(entry, "id").unwrap_or_else(|| format!("entry-{}", idx + 1)),
            sanitized_title: FilenameSanitizer::sanitize_untrusted(&entry_title),
            title: entry_title,
            url,
            duration_secs: finite_f64(entry.get("duration")),
            uploader: str_field(entry, "uploader").or_else(|| str_field(entry, "channel")),
            thumbnail_url: extract_validated_thumbnail(entry),
        });
    }

    Ok(ResolvedPlaylist {
        id: str_field(obj, "id").unwrap_or_else(|| "playlist".to_owned()),
        source_url: source_url.to_owned(),
        sanitized_title: FilenameSanitizer::sanitize_untrusted(&title),
        title,
        uploader: str_field(obj, "uploader").or_else(|| str_field(obj, "channel")),
        entries,
    })
}

fn extract_validated_thumbnail(obj: &Map<String, Value>) -> Option<String> {
    if let Some(raw) = str_field(obj, "thumbnail")
        && let Ok(valid) = FilenameSanitizer::validate_http_url(&raw)
    {
        return Some(valid.to_string());
    }
    obj.get("thumbnails")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|t| str_field(t, "url"))
                .find_map(|raw| {
                    FilenameSanitizer::validate_http_url(&raw)
                        .ok()
                        .map(|u| u.to_string())
                })
        })
}

fn resolve_playlist_entry_url(entry: &Map<String, Value>) -> Option<String> {
    for key in ["webpage_url", "url"] {
        if let Some(raw) = str_field(entry, key)
            && let Ok(valid) = FilenameSanitizer::validate_http_url(&raw)
        {
            return Some(valid.to_string());
        }
    }
    if str_field(entry, "ie_key").is_some_and(|k| k.eq_ignore_ascii_case("youtube"))
        && let Some(vid) = str_field(entry, "id")
        && !vid.is_empty()
        && vid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Some(format!("https://www.youtube.com/watch?v={vid}"));
    }
    None
}

fn parse_single_video(
    obj: &Map<String, Value>,
    source_url: &str,
    trace_id: TraceId,
) -> AppResult<ResolvedVideo> {
    let title = str_field(obj, "title").unwrap_or_else(|| "video".to_owned());
    let duration_secs = finite_f64(obj.get("duration"));
    let thumbnail_url = extract_validated_thumbnail(obj);

    Ok(ResolvedVideo {
        id: str_field(obj, "id").unwrap_or_else(|| "video".to_owned()),
        source_url: source_url.to_owned(),
        sanitized_title: FilenameSanitizer::sanitize_untrusted(&title),
        title,
        duration_secs,
        uploader: str_field(obj, "uploader").or_else(|| str_field(obj, "channel")),
        thumbnail_url,
        chapters: parse_chapters(obj),
        subtitles: parse_subtitles(obj),
        profiles: parse_quality_profiles(obj, duration_secs, trace_id)?,
    })
}

fn parse_chapters(obj: &Map<String, Value>) -> Vec<MediaChapter> {
    let Some(raw_list) = obj.get("chapters").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut chapters: Vec<MediaChapter> = raw_list
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|c| {
            let start = finite_f64(c.get("start_time")).filter(|&v| v >= 0.0)?;
            let end = finite_f64(c.get("end_time")).filter(|&v| v >= start)?;
            Some(MediaChapter {
                start_time_secs: start,
                end_time_secs: end,
                title: str_field(c, "title").unwrap_or_else(|| "Chapter".to_owned()),
            })
        })
        .collect();
    chapters.sort_by(|a, b| a.start_time_secs.total_cmp(&b.start_time_secs));
    chapters
}

fn parse_subtitles(obj: &Map<String, Value>) -> Vec<SubtitleTrack> {
    let mut tracks = Vec::new();
    collect_subtitle_map(obj.get("subtitles"), false, &mut tracks);
    collect_subtitle_map(obj.get("automatic_captions"), true, &mut tracks);
    tracks.sort_by(|a, b| {
        subtitle_priority(a)
            .cmp(&subtitle_priority(b))
            .then_with(|| a.language.cmp(&b.language))
    });
    tracks
}

fn subtitle_priority(t: &SubtitleTrack) -> (u8, u8) {
    let lang = t.language.to_ascii_lowercase();
    let lang_rank = if lang == "en" || lang.starts_with("en-") {
        0
    } else if lang == "ar" || lang.starts_with("ar-") {
        1
    } else {
        2
    };
    (u8::from(t.is_auto_generated), lang_rank)
}

fn collect_subtitle_map(raw_map: Option<&Value>, is_auto: bool, out: &mut Vec<SubtitleTrack>) {
    let Some(map) = raw_map.and_then(Value::as_object) else {
        return;
    };
    for (lang, entries_val) in map {
        let Some(clean_lang) = sanitize_subtitle_lang_tag(lang) else {
            continue;
        };
        if let Some(entries) = entries_val.as_array()
            && let Some((name, ext, url)) = pick_best_subtitle_entry(entries)
        {
            out.push(SubtitleTrack {
                language: clean_lang,
                name,
                ext,
                url,
                is_auto_generated: is_auto,
            });
        }
    }
}

fn pick_best_subtitle_entry(entries: &[Value]) -> Option<(Option<String>, String, String)> {
    entries
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|obj| {
            let valid = FilenameSanitizer::validate_http_url(&str_field(obj, "url")?).ok()?;
            let ext = str_field(obj, "ext")
                .unwrap_or_else(|| "vtt".to_owned())
                .to_ascii_lowercase();
            let rank = PREFERRED_SUBTITLE_EXTS.iter().position(|&e| e == ext)?;
            Some((rank, (str_field(obj, "name"), ext, valid.to_string())))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, entry)| entry)
}

pub(crate) fn has_drm_flag(obj: &Map<String, Value>) -> bool {
    ["_drm", "drm", "has_drm"]
        .iter()
        .any(|k| obj.get(*k).is_some_and(is_truthy_json))
}

fn is_truthy_json(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|v| v != 0.0),
        Value::String(s) => !matches!(s.trim().to_ascii_lowercase().as_str(), "" | "false" | "0"),
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

pub(crate) fn str_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn finite_f64(val: Option<&Value>) -> Option<f64> {
    val.and_then(Value::as_f64).filter(|v| v.is_finite())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_video_prioritizes_manual_en_ar_subtitles_and_rejects_drm() {
        let trace = TraceId::new();
        let drm_json = br#"{"id":"x","_drm":true,"title":"Protected"}"#;
        assert_eq!(
            parse_ytdlp_json(drm_json, "https://example.test/v", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecDrmUnsupported
        );

        let ok_json = br#"{
            "id": "vid1",
            "title": "Sample Video",
            "duration": 100.0,
            "subtitles": {
                "ar": [{"url": "https://cdn.test/ar.vtt", "ext": "vtt", "name": "Arabic"}],
                "en": [{"url": "https://cdn.test/en.vtt", "ext": "vtt", "name": "English"}]
            },
            "formats": [
                {"format_id": "137", "url": "https://cdn.test/v.mp4", "ext": "mp4", "vcodec": "avc1", "acodec": "none", "height": 1080, "tbr": 4000.0},
                {"format_id": "140", "url": "https://cdn.test/a.m4a", "ext": "m4a", "vcodec": "none", "acodec": "mp4a.40.2", "tbr": 128.0}
            ]
        }"#;
        let parsed = parse_ytdlp_json(ok_json, "https://example.test/v", trace).unwrap();
        let v = match parsed {
            ResolvedMedia::Video(v) => Some(v),
            ResolvedMedia::Playlist(_) => None,
        }
        .expect("expected single video");
        assert_eq!(v.subtitles.first().map(|s| s.language.as_str()), Some("en"));
        assert_eq!(v.subtitles.get(1).map(|s| s.language.as_str()), Some("ar"));
        assert!(v.profiles.iter().any(|p| p.id == "split-137+140"));
        assert!(text_indicates_drm("ERROR: Widevine DRM protected stream"));
    }
}

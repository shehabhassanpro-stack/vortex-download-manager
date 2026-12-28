//! `yt-dlp --dump-single-json` catalog parser, `ADR-011` DRM rejection (`VTX-SEC-002`),
//! managed header deduplication, and strict subtitle tag hygiene (`P2-T08a`, `C3-038`, `C3-039`).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::catalog_profiles::{append_audio_profiles, build_ranked_video_profiles};
use crate::models::{
    MediaChapter, PlaylistEntry, QualityProfile, ResolvedMedia, ResolvedPlaylist, ResolvedVideo,
    StreamSource, SubtitleTrack, dedup_media_request_headers, sanitize_subtitle_lang_tag,
};

const PREFERRED_SUBTITLE_EXTS: &[&str] = &["vtt", "srt", "ass", "ttml", "srv3"];
const NON_DIRECT_PROTOCOLS: &[&str] = &[
    "m3u8",
    "m3u8_native",
    "http_dash_segments",
    "rtmp",
    "rtsp",
    "rtmpe",
    "ism",
    "f4m",
];
const DRM_KEYWORDS: &[&str] = &["widevine", "playready", "fairplay", "drm", "cenc", "cbcs"];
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

fn malformed_err(trace_id: TraceId, detail: impl Into<String>) -> VortexError {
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

struct CollectedStreams {
    saw_drm: bool,
    video_only: Vec<StreamSource>,
    audio_only: Vec<StreamSource>,
    progressive: Vec<StreamSource>,
}

fn parse_quality_profiles(
    obj: &Map<String, Value>,
    duration_secs: Option<f64>,
    trace_id: TraceId,
) -> AppResult<Vec<QualityProfile>> {
    let c = collect_direct_streams(obj, duration_secs);
    if c.video_only.is_empty() && c.audio_only.is_empty() && c.progressive.is_empty() {
        return Err(if c.saw_drm {
            drm_unsupported_err(
                trace_id,
                "All formats are DRM-protected with zero unencrypted streams",
            )
        } else {
            malformed_err(trace_id, "No direct HTTP(S) media formats found")
        });
    }

    let mut profiles = build_ranked_video_profiles(&c.video_only, &c.audio_only, &c.progressive);
    append_audio_profiles(&c.audio_only, &c.progressive, &mut profiles);
    if profiles.is_empty() && c.saw_drm {
        return Err(drm_unsupported_err(
            trace_id,
            "Only DRM-protected formats remain",
        ));
    }
    Ok(profiles)
}

fn collect_direct_streams(
    obj: &Map<String, Value>,
    duration_secs: Option<f64>,
) -> CollectedStreams {
    let mut out = CollectedStreams {
        saw_drm: false,
        video_only: Vec::new(),
        audio_only: Vec::new(),
        progressive: Vec::new(),
    };
    if let Some(formats) = obj.get("formats").and_then(Value::as_array) {
        for fmt in formats.iter().filter_map(Value::as_object) {
            if format_indicates_drm(fmt) {
                out.saw_drm = true;
                continue;
            }
            if let Some(s) = parse_stream_source(fmt, duration_secs) {
                match (s.vcodec.is_some(), s.acodec.is_some()) {
                    (true, true) => out.progressive.push(s),
                    (true, false) => out.video_only.push(s),
                    (false, true) => out.audio_only.push(s),
                    (false, false) => {}
                }
            }
        }
    } else if let Some(direct) = parse_stream_source(obj, duration_secs) {
        if direct.vcodec.is_some() || direct.height.is_some() {
            out.progressive.push(direct);
        } else {
            out.audio_only.push(direct);
        }
    }
    out
}

fn parse_stream_source(
    obj: &Map<String, Value>,
    duration_secs: Option<f64>,
) -> Option<StreamSource> {
    let proto = str_field(obj, "protocol")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !proto.is_empty() && NON_DIRECT_PROTOCOLS.contains(&proto.as_str()) {
        return None;
    }
    let valid_url = FilenameSanitizer::validate_http_url(&str_field(obj, "url")?).ok()?;
    let tbr = finite_f64(obj.get("tbr"))
        .or_else(|| finite_f64(obj.get("vbr")))
        .or_else(|| finite_f64(obj.get("abr")))
        .filter(|&b| b > 0.0);
    let (filesize_bytes, is_estimated_size) = estimate_stream_size(obj, tbr, duration_secs);
    let raw_ext = str_field(obj, "ext").unwrap_or_else(|| "mp4".to_owned());
    let clean_ext: String = raw_ext
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(10)
        .collect();
    let ext = if clean_ext.is_empty() {
        "mp4".to_owned()
    } else {
        clean_ext.to_ascii_lowercase()
    };

    Some(StreamSource {
        format_id: str_field(obj, "format_id").unwrap_or_else(|| "direct".to_owned()),
        url: valid_url.to_string(),
        ext,
        vcodec: clean_codec(obj.get("vcodec")),
        acodec: clean_codec(obj.get("acodec")),
        width: u32_field(obj, "width"),
        height: u32_field(obj, "height"),
        fps: finite_f64(obj.get("fps")).filter(|&f| f > 0.0),
        tbr_kbps: tbr,
        filesize_bytes,
        is_estimated_size,
        http_headers: parse_sanitized_headers(obj.get("http_headers")),
    })
}

fn estimate_stream_size(
    obj: &Map<String, Value>,
    tbr_kbps: Option<f64>,
    duration_secs: Option<f64>,
) -> (Option<u64>, bool) {
    let pos_u64 = |k| obj.get(k).and_then(Value::as_u64).filter(|&s| s > 0);
    if let Some(exact) = pos_u64("filesize") {
        return (Some(exact), false);
    }
    if let Some(approx) = pos_u64("filesize_approx") {
        return (Some(approx), true);
    }
    if let (Some(kbps), Some(dur)) = (tbr_kbps, duration_secs.filter(|&d| d > 0.0)) {
        let est = (kbps * 1_000.0 / 8.0) * dur;
        if est.is_finite() && (1.0..=1e15).contains(&est) {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return (Some(est as u64), true);
        }
    }
    (None, true)
}

fn has_drm_flag(obj: &Map<String, Value>) -> bool {
    ["_drm", "drm", "has_drm"]
        .iter()
        .any(|k| obj.get(*k).is_some_and(is_truthy_json))
}

fn format_indicates_drm(obj: &Map<String, Value>) -> bool {
    has_drm_flag(obj)
        || ["format_note", "protocol", "ext"].iter().any(|key| {
            str_field(obj, key).is_some_and(|val| {
                let lower = val.to_ascii_lowercase();
                DRM_KEYWORDS.iter().any(|kw| lower.contains(kw))
            })
        })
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

fn parse_sanitized_headers(val: Option<&Value>) -> BTreeMap<String, String> {
    let Some(map) = val.and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    let raw: BTreeMap<String, String> = map
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|vs| (k.clone(), vs.to_owned())))
        .collect();
    dedup_media_request_headers(&raw)
}

fn clean_codec(val: Option<&Value>) -> Option<String> {
    let raw = val.and_then(Value::as_str)?.trim();
    (!raw.is_empty() && !raw.eq_ignore_ascii_case("none")).then(|| raw.to_owned())
}

fn str_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn u32_field(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn finite_f64(val: Option<&Value>) -> Option<f64> {
    val.and_then(Value::as_f64).filter(|v| v.is_finite())
}

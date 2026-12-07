//! `yt-dlp --dump-single-json` catalog parser, `ADR-011` DRM rejection (`VTX-SEC-002`),
//! and ranked quality profile builder (`P2-T08a`).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{
    AudioTranscodeTarget, MediaChapter, PlaylistEntry, QualityProfile, QualityProfileKind,
    ResolvedMedia, ResolvedPlaylist, ResolvedVideo, StreamSource, SubtitleTrack,
    contains_ctl_or_crlf,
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
/// enforcing the `ADR-011` DRM guard (`VTX-SEC-002`) and URL/header sanitization.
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
    let thumbnail_url = str_field(obj, "thumbnail")
        .and_then(|raw| FilenameSanitizer::validate_http_url(&raw).ok())
        .map(|u| u.to_string());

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
        if let Some(entries) = entries_val.as_array()
            && let Some((name, ext, url)) = pick_best_subtitle_entry(entries)
        {
            out.push(SubtitleTrack {
                language: lang.trim().to_owned(),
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

    Some(StreamSource {
        format_id: str_field(obj, "format_id").unwrap_or_else(|| "direct".to_owned()),
        url: valid_url.to_string(),
        ext: str_field(obj, "ext")
            .unwrap_or_else(|| "mp4".to_owned())
            .to_ascii_lowercase(),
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

fn build_ranked_video_profiles(
    video_only: &[StreamSource],
    audio_only: &[StreamSource],
    progressive: &[StreamSource],
) -> Vec<QualityProfile> {
    let mut by_tier: BTreeMap<(u32, bool), QualityProfile> = BTreeMap::new();
    for v in video_only {
        let Some(audio) = best_audio_for_video(v, audio_only) else {
            continue;
        };
        let height = v.height.unwrap_or(0);
        let tier = (height, v.fps.is_some_and(|f| f >= 48.0));
        let (total_size_bytes, is_estimated_size) = combine_sizes(v, audio);
        let candidate = QualityProfile {
            id: format!("split-{}+{}", v.format_id, audio.format_id),
            label: format_video_label(height, v.fps),
            container_ext: pick_mux_container(v, audio).to_owned(),
            kind: QualityProfileKind::SplitVideoAudio,
            height: v.height,
            fps: v.fps,
            video: Some(v.clone()),
            audio: Some(audio.clone()),
            audio_transcode: AudioTranscodeTarget::Copy,
            total_size_bytes,
            is_estimated_size,
        };
        if by_tier
            .get(&tier)
            .is_none_or(|c| video_tbr(&candidate).unwrap_or(0.0) > video_tbr(c).unwrap_or(0.0))
        {
            by_tier.insert(tier, candidate);
        }
    }
    for p in progressive {
        let height = p.height.unwrap_or(0);
        let tier = (height, p.fps.is_some_and(|f| f >= 48.0));
        by_tier.entry(tier).or_insert_with(|| QualityProfile {
            id: format!("prog-{}", p.format_id),
            label: format_video_label(height, p.fps),
            container_ext: p.ext.clone(),
            kind: QualityProfileKind::Progressive,
            height: p.height,
            fps: p.fps,
            video: Some(p.clone()),
            audio: None,
            audio_transcode: AudioTranscodeTarget::Copy,
            total_size_bytes: p.filesize_bytes,
            is_estimated_size: p.is_estimated_size,
        });
    }
    let mut ranked: Vec<QualityProfile> = by_tier.into_values().collect();
    ranked.sort_by(|a, b| {
        b.height
            .unwrap_or(0)
            .cmp(&a.height.unwrap_or(0))
            .then_with(|| b.fps.unwrap_or(0.0).total_cmp(&a.fps.unwrap_or(0.0)))
            .then_with(|| {
                video_tbr(b)
                    .unwrap_or(0.0)
                    .total_cmp(&video_tbr(a).unwrap_or(0.0))
            })
    });
    ranked
}

fn append_audio_profiles(
    audio_only: &[StreamSource],
    progressive: &[StreamSource],
    profiles: &mut Vec<QualityProfile>,
) {
    let best_m4a = best_audio_matching(audio_only, is_aac_stream);
    let best_opus = best_audio_matching(audio_only, is_opus_stream);
    let mp3_src = best_opus
        .or(best_m4a)
        .or_else(|| best_audio_matching(audio_only, |_| true))
        .or_else(|| best_audio_matching(progressive, |_| true));
    let copy = AudioTranscodeTarget::Copy;
    let audio_candidates = [
        (best_m4a, "audio-m4a", "Audio M4A", "m4a", copy),
        (best_opus, "audio-opus", "Audio Opus", "opus", copy),
        (
            mp3_src,
            "audio-mp3",
            "Audio MP3",
            "mp3",
            AudioTranscodeTarget::Mp3Best,
        ),
    ];
    for (src_opt, prefix, label, ext, transcode) in audio_candidates {
        if let Some(src) = src_opt {
            let est = matches!(transcode, AudioTranscodeTarget::Mp3Best) || src.is_estimated_size;
            profiles.push(QualityProfile {
                id: format!("{prefix}-{}", src.format_id),
                label: label.to_owned(),
                container_ext: ext.to_owned(),
                kind: QualityProfileKind::AudioOnly,
                height: None,
                fps: None,
                video: None,
                audio: Some(src.clone()),
                audio_transcode: transcode,
                total_size_bytes: src.filesize_bytes,
                is_estimated_size: est,
            });
        }
    }
}

fn best_audio_for_video<'a>(
    v: &StreamSource,
    audios: &'a [StreamSource],
) -> Option<&'a StreamSource> {
    let wants_mp4 = v.ext == "mp4"
        || v.vcodec
            .as_deref()
            .is_some_and(|c| c.starts_with("avc") || c.starts_with("av01") || c.starts_with("hvc"));
    let pref = if wants_mp4 {
        is_aac_stream
    } else {
        is_opus_stream
    };
    best_audio_matching(audios, pref).or_else(|| best_audio_matching(audios, |_| true))
}

fn is_aac_stream(a: &StreamSource) -> bool {
    a.ext == "m4a"
        || a.acodec
            .as_deref()
            .is_some_and(|c| c.starts_with("mp4a") || c.contains("aac"))
}

fn is_opus_stream(a: &StreamSource) -> bool {
    matches!(a.ext.as_str(), "opus" | "webm")
        || a.acodec.as_deref().is_some_and(|c| c.contains("opus"))
}

fn best_audio_matching<F: Fn(&StreamSource) -> bool>(
    audios: &[StreamSource],
    pred: F,
) -> Option<&StreamSource> {
    audios.iter().filter(|a| pred(a)).max_by(|a, b| {
        a.tbr_kbps
            .unwrap_or(0.0)
            .total_cmp(&b.tbr_kbps.unwrap_or(0.0))
            .then_with(|| a.filesize_bytes.cmp(&b.filesize_bytes))
    })
}

fn pick_mux_container(v: &StreamSource, a: &StreamSource) -> &'static str {
    match (v.ext.as_str(), is_aac_stream(a), is_opus_stream(a)) {
        ("mp4", true, _) => "mp4",
        ("webm", _, true) => "webm",
        _ => "mkv",
    }
}

fn combine_sizes(v: &StreamSource, a: &StreamSource) -> (Option<u64>, bool) {
    let total = match (v.filesize_bytes, a.filesize_bytes) {
        (Some(vb), Some(ab)) => Some(vb.saturating_add(ab)),
        (left, right) => left.or(right),
    };
    (total, v.is_estimated_size || a.is_estimated_size)
}

fn video_tbr(profile: &QualityProfile) -> Option<f64> {
    profile.video.as_ref().and_then(|v| v.tbr_kbps)
}

fn format_video_label(height: u32, fps: Option<f64>) -> String {
    let tag = if fps.is_some_and(|f| f >= 48.0) {
        "60"
    } else {
        ""
    };
    match height {
        2160.. => format!("{height}p{tag} 4K"),
        1440..=2159 => format!("{height}p{tag} 2K"),
        1..=1439 => format!("{height}p{tag}"),
        0 => "Video".to_owned(),
    }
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
    map.iter()
        .filter_map(|(k, v)| {
            let vs = v.as_str()?;
            let ok = !k.is_empty()
                && !contains_ctl_or_crlf(k)
                && !contains_ctl_or_crlf(vs)
                && !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization");
            ok.then(|| (k.clone(), vs.to_owned()))
        })
        .collect()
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

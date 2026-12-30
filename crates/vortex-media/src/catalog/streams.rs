//! Stream-format collection, bitrate size estimation, and DRM filtering for [`crate::catalog`]
//! (`C3-039`, `C3-041`).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::TraceId;

use crate::catalog::profiles::{append_audio_profiles, build_ranked_video_profiles};
use crate::catalog::{drm_unsupported_err, finite_f64, has_drm_flag, malformed_err, str_field};
use crate::media_paths::f64_trunc_to_u64;
use crate::models::{QualityProfile, StreamSource, dedup_media_request_headers};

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

struct CollectedStreams {
    saw_drm: bool,
    video_only: Vec<StreamSource>,
    audio_only: Vec<StreamSource>,
    progressive: Vec<StreamSource>,
}

pub(crate) fn parse_quality_profiles(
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
        if est.is_finite()
            && (1.0..=1e15).contains(&est)
            && let Some(bytes) = f64_trunc_to_u64(est)
        {
            return (Some(bytes), true);
        }
    }
    (None, true)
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

fn u32_field(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

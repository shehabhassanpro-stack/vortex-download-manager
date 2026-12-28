//! `HLS` (`RFC 8216`) tag parsers (`#EXT-X-KEY`, `#EXT-X-MAP`, `#EXT-X-MEDIA`, `#EXT-X-STREAM-INF`)
//! and `ADR-011` `DRM` classification extracted to keep `hls.rs <= 450` Prod LOC (`C3-043`, `C3-045`).

use std::collections::BTreeMap;

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::catalog::drm_unsupported_err;
use crate::hls::{
    HlsByteRange, HlsEncryption, HlsInitSegment, HlsRendition, HlsRenditionKind, HlsVariant,
};
use crate::hls_crypto::{
    malformed_err, parse_attribute_list, parse_hex_iv, parse_raw_byterange,
    resolve_and_validate_stream_url,
};

const HLS_DRM_KEYFORMATS: &[&str] = &[
    "com.apple.streamingkeydelivery",
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed",
    "9a04f079-9840-4286-ab92-e65be0885f95",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2",
    "e2719d58-a985-b3c9-781a-b030af78d30e",
    "com.microsoft.playready",
    "widevine",
    "playready",
    "fairplay",
];

pub(crate) fn parse_key_tag(rest: &str, base: &Url, trace_id: TraceId) -> AppResult<HlsEncryption> {
    let attrs = parse_attribute_list(rest, trace_id)?;
    let method = attrs
        .get("METHOD")
        .map_or_default(|s| s.to_ascii_uppercase());
    let keyformat = attrs
        .get("KEYFORMAT")
        .map_or_default(|s| s.to_ascii_lowercase());
    let raw_uri = attrs.get("URI").map(String::as_str);

    if is_drm_key(&method, &keyformat, raw_uri) {
        return Err(drm_unsupported_err(
            trace_id,
            format!("DRM-protected HLS stream detected (METHOD={method}, KEYFORMAT={keyformat})"),
        ));
    }
    match method.as_str() {
        "NONE" => Ok(HlsEncryption::None),
        "AES-128" => {
            if !keyformat.is_empty() && keyformat != "identity" {
                return Err(drm_unsupported_err(
                    trace_id,
                    format!("Unsupported HLS KEYFORMAT `{keyformat}`"),
                ));
            }
            let uri_str = raw_uri.ok_or_else(|| {
                malformed_err(trace_id, "HLS AES-128 #EXT-X-KEY is missing required URI")
            })?;
            let key_uri = resolve_and_validate_stream_url(base, uri_str, trace_id)?;
            let iv = attrs
                .get("IV")
                .map(|raw_iv| parse_hex_iv(raw_iv, trace_id))
                .transpose()?;
            Ok(HlsEncryption::Aes128 { key_uri, iv })
        }
        other => Err(drm_unsupported_err(
            trace_id,
            format!("Unsupported HLS encryption METHOD `{other}`"),
        )),
    }
}

fn is_drm_key(method_upper: &str, keyformat_lower: &str, raw_uri: Option<&str>) -> bool {
    if matches!(
        method_upper,
        "SAMPLE-AES" | "SAMPLE-AES-CTR" | "SAMPLE-AES-CENC"
    ) || HLS_DRM_KEYFORMATS
        .iter()
        .any(|pat| keyformat_lower.contains(pat))
    {
        return true;
    }
    raw_uri.is_some_and(|uri| {
        let lower = uri.to_ascii_lowercase();
        lower.starts_with("skd://") || HLS_DRM_KEYFORMATS.iter().any(|pat| lower.contains(pat))
    })
}

/// Parses `#EXT-X-MAP` per `RFC 8216 §4.3.2.5` (omitted `@offset` defaults to `0`, without altering
/// media segment `#EXT-X-BYTERANGE` offset state — `C3-045`).
pub(crate) fn parse_map_tag(
    rest: &str,
    base: &Url,
    encryption: &HlsEncryption,
    trace_id: TraceId,
) -> AppResult<HlsInitSegment> {
    let attrs = parse_attribute_list(rest, trace_id)?;
    let raw_uri = attrs
        .get("URI")
        .ok_or_else(|| malformed_err(trace_id, "#EXT-X-MAP is missing required URI attribute"))?;
    let uri = resolve_and_validate_stream_url(base, raw_uri, trace_id)?;
    let byte_range = match attrs.get("BYTERANGE") {
        Some(raw) => {
            let parsed = parse_raw_byterange(raw, trace_id)?;
            let offset = parsed.offset.unwrap_or(0);
            let _ = offset
                .checked_add(parsed.length)
                .ok_or_else(|| malformed_err(trace_id, "HLS #EXT-X-MAP BYTERANGE overflow"))?;
            Some(HlsByteRange {
                length: parsed.length,
                offset,
            })
        }
        None => None,
    };
    Ok(HlsInitSegment {
        uri,
        byte_range,
        encryption: encryption.clone(),
    })
}

pub(crate) fn parse_media_rendition(
    rest: &str,
    base: &Url,
    trace_id: TraceId,
) -> AppResult<Option<HlsRendition>> {
    let attrs = parse_attribute_list(rest, trace_id)?;
    let kind = match attrs.get("TYPE").map(String::as_str) {
        Some("AUDIO") => HlsRenditionKind::Audio,
        Some("SUBTITLES") => HlsRenditionKind::Subtitles,
        _ => return Ok(None),
    };
    let uri = match attrs.get("URI") {
        Some(raw) if !raw.trim().is_empty() => {
            Some(resolve_and_validate_stream_url(base, raw, trace_id)?)
        }
        _ => None,
    };
    Ok(Some(HlsRendition {
        kind,
        group_id: attrs.get("GROUP-ID").cloned().unwrap_or_default(),
        name: attrs.get("NAME").cloned().unwrap_or_default(),
        language: attrs.get("LANGUAGE").cloned(),
        uri,
        is_default: attrs.get("DEFAULT").is_some_and(|v| v == "YES"),
        autoselect: attrs.get("AUTOSELECT").is_some_and(|v| v == "YES"),
    }))
}

pub(crate) fn build_variant(
    uri: String,
    attrs: &BTreeMap<String, String>,
    trace_id: TraceId,
) -> AppResult<HlsVariant> {
    let bandwidth = attrs
        .get("BANDWIDTH")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| malformed_err(trace_id, "#EXT-X-STREAM-INF missing valid BANDWIDTH"))?;
    let (width, height) = attrs
        .get("RESOLUTION")
        .and_then(|s| parse_resolution(s))
        .map_or((None, None), |(w, h)| (Some(w), Some(h)));
    Ok(HlsVariant {
        uri,
        bandwidth,
        average_bandwidth: attrs
            .get("AVERAGE-BANDWIDTH")
            .and_then(|s| s.parse::<u64>().ok()),
        width,
        height,
        frame_rate: attrs
            .get("FRAME-RATE")
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0),
        codecs: attrs.get("CODECS").cloned(),
        audio_group: attrs.get("AUDIO").cloned(),
        subtitles_group: attrs.get("SUBTITLES").cloned(),
    })
}

fn parse_resolution(raw: &str) -> Option<(u32, u32)> {
    let (w, h) = raw.split_once('x').or_else(|| raw.split_once('X'))?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

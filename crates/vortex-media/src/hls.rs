//! Native `HLS` (`.m3u8`) master & `VOD` media playlist parser with `ADR-011` `DRM` guard (`P2-T08b`).

use std::collections::BTreeMap;

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::catalog::drm_unsupported_err;
pub use crate::hls_crypto::{
    HLS_AES128_IV_LEN, HLS_AES128_KEY_LEN, decrypt_aes128_cbc, resolve_hls_iv,
};
use crate::hls_crypto::{
    RawByteRange, malformed_err, parse_attribute_list, parse_hex_iv, parse_raw_byterange,
    resolve_and_validate_stream_url, sec_err, validate_base_url,
};

/// Maximum accepted `HLS` / `DASH` manifest payload size (`4 MiB` — `TH-27`).
pub const MAX_STREAM_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum segments accepted in a single `HLS` or `DASH` track (`20,000` — `DoS` cap).
pub const MAX_STREAM_SEGMENTS: usize = 20_000;

/// Maximum variant or rendition entries accepted in an `HLS` master playlist.
pub const MAX_HLS_VARIANTS: usize = 1_024;

const HLS_DRM_KEYFORMATS: &[&str] = &[
    "com.apple.streamingkeydelivery",
    "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed",
    "9a04f079-9840-4286-ab92-e65be0885f95",
    "94ce86fb-07ff-4f43-adb8-93d2fa968ca2",
    "com.microsoft.playready",
    "widevine",
    "playready",
    "fairplay",
];

/// Resolved inclusive-offset byte range for an `HLS` segment or `#EXT-X-MAP` init header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlsByteRange {
    /// Byte length of the sub-range (`>= 1`).
    pub length: u64,
    /// Starting byte offset within the target resource.
    pub offset: u64,
}

/// Segment encryption mode parsed from `#EXT-X-KEY`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HlsEncryption {
    /// Unencrypted (`METHOD=NONE` or no `#EXT-X-KEY`).
    #[default]
    None,
    /// Standard `RFC 8216` `AES-128-CBC` encryption with validated key `URI` and optional explicit `IV`.
    Aes128 {
        /// Validated `http`/`https` key fetch `URL`.
        key_uri: String,
        /// Optional explicit 16-byte `IV`; when `None`, use [`resolve_hls_iv`] with media sequence.
        iv: Option<[u8; HLS_AES128_IV_LEN]>,
    },
}

/// Initialization segment (`#EXT-X-MAP`) prepended to fragmented `MP4` (`fMP4`) `HLS` tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsInitSegment {
    /// Validated `http`/`https` initialization segment `URL`.
    pub uri: String,
    /// Optional sub-range within the initialization resource.
    pub byte_range: Option<HlsByteRange>,
    /// Encryption active at the `#EXT-X-MAP` declaration point.
    pub encryption: HlsEncryption,
}

/// Single media segment inside an `HLS` media playlist.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsSegment {
    /// `RFC 8216` media sequence number (`media_sequence + index`).
    pub sequence: u64,
    /// Validated `http`/`https` segment `URL`.
    pub uri: String,
    /// Segment duration in seconds from `#EXTINF`.
    pub duration_secs: f64,
    /// Optional resolved `#EXT-X-BYTERANGE`.
    pub byte_range: Option<HlsByteRange>,
    /// Active `#EXT-X-MAP` initialization segment, if any.
    pub init: Option<HlsInitSegment>,
    /// Active `#EXT-X-KEY` encryption specification.
    pub encryption: HlsEncryption,
}

/// Parsed `VOD` `HLS` media playlist containing bounded segments and `#EXT-X-ENDLIST`.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsMediaPlaylist {
    /// Validated `URL` of this media playlist.
    pub url: String,
    /// Declared `#EXT-X-TARGETDURATION`, if present.
    pub target_duration_secs: Option<f64>,
    /// Starting `#EXT-X-MEDIA-SEQUENCE` number (default `0`).
    pub media_sequence: u64,
    /// Sum of all segment durations in seconds.
    pub total_duration_secs: f64,
    /// Ordered list of media segments (`1..=20,000`).
    pub segments: Vec<HlsSegment>,
}

/// Supported `#EXT-X-MEDIA` alternative rendition types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HlsRenditionKind {
    /// Separate audio rendition (`TYPE=AUDIO`).
    Audio,
    /// Subtitle/caption rendition (`TYPE=SUBTITLES`).
    Subtitles,
}

/// Alternative audio or subtitle rendition parsed from `#EXT-X-MEDIA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsRendition {
    /// Audio or subtitles rendition type.
    pub kind: HlsRenditionKind,
    /// Group identifier referenced by `#EXT-X-STREAM-INF`.
    pub group_id: String,
    /// Human-readable rendition name.
    pub name: String,
    /// Optional `BCP-47` / `ISO` language tag.
    pub language: Option<String>,
    /// Optional validated `http`/`https` playlist `URL` (absent when muxed into main stream).
    pub uri: Option<String>,
    /// `true` when `DEFAULT=YES`.
    pub is_default: bool,
    /// `true` when `AUTOSELECT=YES`.
    pub autoselect: bool,
}

/// Selectable variant stream parsed from `#EXT-X-STREAM-INF`.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsVariant {
    /// Validated `http`/`https` media playlist `URL`.
    pub uri: String,
    /// Peak bitrate in bits per second (`BANDWIDTH`).
    pub bandwidth: u64,
    /// Optional average bitrate in bits per second (`AVERAGE-BANDWIDTH`).
    pub average_bandwidth: Option<u64>,
    /// Video width in pixels from `RESOLUTION`, if present.
    pub width: Option<u32>,
    /// Video height in pixels from `RESOLUTION`, if present.
    pub height: Option<u32>,
    /// Frame rate from `FRAME-RATE`, if present.
    pub frame_rate: Option<f64>,
    /// Declared `CODECS` attribute, if present.
    pub codecs: Option<String>,
    /// Referenced `#EXT-X-MEDIA` audio `GROUP-ID`, if present.
    pub audio_group: Option<String>,
    /// Referenced `#EXT-X-MEDIA` subtitles `GROUP-ID`, if present.
    pub subtitles_group: Option<String>,
}

/// Parsed `HLS` master (multivariant) playlist.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsMasterPlaylist {
    /// Validated `URL` of this master playlist.
    pub url: String,
    /// Selectable stream variants.
    pub variants: Vec<HlsVariant>,
    /// Declared alternative audio and subtitle renditions.
    pub renditions: Vec<HlsRendition>,
}

/// Top-level parsed `HLS` playlist classification.
#[derive(Debug, Clone, PartialEq)]
pub enum HlsPlaylist {
    /// Multivariant master playlist referencing media playlists.
    Master(HlsMasterPlaylist),
    /// Self-contained `VOD` media playlist with direct segments.
    Media(HlsMediaPlaylist),
}

/// Parses and validates an `HLS` (`.m3u8`) master or `VOD` media playlist.
///
/// # Errors
/// - `VTX-SEC-001`: oversized manifest (`> 4 MiB`), `> 20,000` segments, unsafe/non-`HTTP(S)` `URL`,
///   or unsupported live/infinite stream lacking `#EXT-X-ENDLIST`.
/// - `VTX-SEC-002`: `DRM` encryption (`SAMPLE-AES`, `SAMPLE-AES-CTR`, `FairPlay`, `Widevine`, `PlayReady`).
/// - `VTX-NET-005`: invalid `UTF-8`, missing `#EXTM3U` header, malformed attributes, or empty playlist.
pub fn parse_hls_playlist(
    raw_bytes: &[u8],
    base_url: &str,
    trace_id: TraceId,
) -> AppResult<HlsPlaylist> {
    if raw_bytes.len() > MAX_STREAM_MANIFEST_BYTES {
        return Err(sec_err(
            trace_id,
            format!(
                "HLS manifest size {} exceeds {MAX_STREAM_MANIFEST_BYTES}-byte cap (TH-27)",
                raw_bytes.len()
            ),
        ));
    }
    let base = validate_base_url(base_url, trace_id)?;
    let text = std::str::from_utf8(raw_bytes).map_err(|err| {
        malformed_err(trace_id, format!("HLS manifest is not valid UTF-8: {err}"))
    })?;
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if lines.first().copied() != Some("#EXTM3U") {
        return Err(malformed_err(
            trace_id,
            "HLS playlist must start with #EXTM3U header",
        ));
    }

    let is_master = lines
        .iter()
        .any(|l| l.starts_with("#EXT-X-STREAM-INF:") || l.starts_with("#EXT-X-MEDIA:"));

    if is_master {
        parse_master_playlist(&lines, &base, trace_id).map(HlsPlaylist::Master)
    } else {
        parse_media_playlist(&lines, &base, trace_id).map(HlsPlaylist::Media)
    }
}

fn parse_master_playlist(
    lines: &[&str],
    base: &Url,
    trace_id: TraceId,
) -> AppResult<HlsMasterPlaylist> {
    let mut variants = Vec::new();
    let mut renditions = Vec::new();
    let mut pending_stream: Option<BTreeMap<String, String>> = None;

    for &line in lines.iter().skip(1) {
        if let Some(rest) = line
            .strip_prefix("#EXT-X-SESSION-KEY:")
            .or_else(|| line.strip_prefix("#EXT-X-KEY:"))
        {
            let _ = parse_key_tag(rest, base, trace_id)?;
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA:") {
            if renditions.len() >= MAX_HLS_VARIANTS {
                return Err(sec_err(
                    trace_id,
                    "HLS master rendition count exceeds limit",
                ));
            }
            if let Some(rend) = parse_media_rendition(rest, base, trace_id)? {
                renditions.push(rend);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            pending_stream = Some(parse_attribute_list(rest, trace_id)?);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(attrs) = pending_stream.take() {
            if variants.len() >= MAX_HLS_VARIANTS {
                return Err(sec_err(trace_id, "HLS master variant count exceeds limit"));
            }
            let uri = resolve_and_validate_stream_url(base, line, trace_id)?;
            variants.push(build_variant(uri, &attrs, trace_id)?);
        }
    }

    if variants.is_empty() {
        return Err(malformed_err(
            trace_id,
            "HLS master playlist contains zero usable stream variants",
        ));
    }
    Ok(HlsMasterPlaylist {
        url: base.to_string(),
        variants,
        renditions,
    })
}

#[derive(Default)]
struct MediaParseState {
    target_duration: Option<f64>,
    media_sequence: u64,
    has_endlist: bool,
    encryption: HlsEncryption,
    init_map: Option<HlsInitSegment>,
    pending_duration: Option<f64>,
    pending_range: Option<RawByteRange>,
    last_range_end: Option<(String, u64)>,
    total_duration: f64,
    segments: Vec<HlsSegment>,
}

fn parse_media_playlist(
    lines: &[&str],
    base: &Url,
    trace_id: TraceId,
) -> AppResult<HlsMediaPlaylist> {
    let mut st = MediaParseState::default();
    for &line in lines.iter().skip(1) {
        if line == "#EXT-X-ENDLIST" {
            st.has_endlist = true;
            continue;
        }
        if line.starts_with('#') {
            apply_media_tag(&mut st, line, base, trace_id)?;
        } else {
            push_media_segment(&mut st, line, base, trace_id)?;
        }
    }

    if !st.has_endlist {
        return Err(sec_err(
            trace_id,
            "Live or infinite HLS stream lacking #EXT-X-ENDLIST is unsupported",
        ));
    }
    if st.segments.is_empty() {
        return Err(malformed_err(
            trace_id,
            "HLS media playlist contains zero segments",
        ));
    }
    Ok(HlsMediaPlaylist {
        url: base.to_string(),
        target_duration_secs: st.target_duration,
        media_sequence: st.media_sequence,
        total_duration_secs: st.total_duration,
        segments: st.segments,
    })
}

fn apply_media_tag(
    st: &mut MediaParseState,
    line: &str,
    base: &Url,
    trace_id: TraceId,
) -> AppResult<()> {
    if let Some(rest) = line
        .strip_prefix("#EXT-X-KEY:")
        .or_else(|| line.strip_prefix("#EXT-X-SESSION-KEY:"))
    {
        st.encryption = parse_key_tag(rest, base, trace_id)?;
    } else if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
        st.init_map = Some(parse_map_tag(rest, base, &st.encryption, trace_id)?);
    } else if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
        st.media_sequence = rest.trim().parse::<u64>().map_err(|_| {
            malformed_err(trace_id, format!("Invalid #EXT-X-MEDIA-SEQUENCE `{rest}`"))
        })?;
    } else if let Some(rest) = line.strip_prefix("#EXT-X-TARGETDURATION:") {
        st.target_duration = rest
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0);
    } else if let Some(rest) = line.strip_prefix("#EXT-X-BYTERANGE:") {
        st.pending_range = Some(parse_raw_byterange(rest.trim(), trace_id)?);
    } else if let Some(rest) = line.strip_prefix("#EXTINF:") {
        let dur_s = rest.split(',').next().unwrap_or("").trim();
        let dur = dur_s
            .parse::<f64>()
            .map_err(|_| malformed_err(trace_id, format!("Invalid #EXTINF duration `{dur_s}`")))?;
        if !dur.is_finite() || dur < 0.0 {
            return Err(malformed_err(
                trace_id,
                format!("Non-finite or negative #EXTINF duration `{dur_s}`"),
            ));
        }
        st.pending_duration = Some(dur);
    }
    Ok(())
}

fn push_media_segment(
    st: &mut MediaParseState,
    line: &str,
    base: &Url,
    trace_id: TraceId,
) -> AppResult<()> {
    if st.segments.len() >= MAX_STREAM_SEGMENTS {
        return Err(sec_err(
            trace_id,
            format!("HLS playlist exceeds maximum {MAX_STREAM_SEGMENTS} segments"),
        ));
    }
    let uri = resolve_and_validate_stream_url(base, line, trace_id)?;
    let byte_range = resolve_segment_byterange(st, &uri, trace_id)?;
    let duration_secs = st.pending_duration.take().unwrap_or(0.0);
    st.total_duration += duration_secs;
    let idx = u64::try_from(st.segments.len()).unwrap_or(u64::MAX);
    st.segments.push(HlsSegment {
        sequence: st.media_sequence.saturating_add(idx),
        uri,
        duration_secs,
        byte_range,
        init: st.init_map.clone(),
        encryption: st.encryption.clone(),
    });
    Ok(())
}

fn resolve_segment_byterange(
    st: &mut MediaParseState,
    uri: &str,
    trace_id: TraceId,
) -> AppResult<Option<HlsByteRange>> {
    let Some(raw) = st.pending_range.take() else {
        return Ok(None);
    };
    let offset = match raw.offset {
        Some(explicit) => explicit,
        None => match &st.last_range_end {
            Some((prev_uri, prev_end)) if prev_uri == uri => *prev_end,
            _ => {
                return Err(malformed_err(
                    trace_id,
                    "HLS #EXT-X-BYTERANGE omitted offset without preceding range for same URI",
                ));
            }
        },
    };
    let end = offset
        .checked_add(raw.length)
        .ok_or_else(|| malformed_err(trace_id, "HLS #EXT-X-BYTERANGE offset overflow"))?;
    st.last_range_end = Some((uri.to_owned(), end));
    Ok(Some(HlsByteRange {
        length: raw.length,
        offset,
    }))
}

fn parse_key_tag(rest: &str, base: &Url, trace_id: TraceId) -> AppResult<HlsEncryption> {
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

fn parse_map_tag(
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
            Some(HlsByteRange {
                length: parsed.length,
                offset: parsed.offset.unwrap_or(0),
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

fn parse_media_rendition(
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

fn build_variant(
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

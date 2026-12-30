//! `HLS` (`RFC 8216`) master & `VOD` media playlist parser (`C3-043`, `C3-045`, `C3-054`).

use std::collections::BTreeMap;

use url::Url;
use vortex_application::AppResult;
use vortex_error::TraceId;

use crate::hls::crypto::{
    RawByteRange, malformed_err, parse_attribute_list, parse_raw_byterange,
    resolve_and_validate_stream_url, sec_err, validate_base_url,
};
use crate::hls::tags::{build_variant, parse_key_tag, parse_map_tag, parse_media_rendition};
use crate::hls::{
    HlsByteRange, HlsEncryption, HlsInitSegment, HlsMasterPlaylist, HlsMediaPlaylist, HlsPlaylist,
    HlsSegment, MAX_HLS_VARIANTS, MAX_STREAM_MANIFEST_BYTES, MAX_STREAM_SEGMENTS,
};

/// Parses and validates an `HLS` (`.m3u8`) master or `VOD` media playlist.
///
/// # Errors
/// - `VTX-SEC-001`: oversized manifest (`> 4 MiB`), `> 20,000` segments, unsafe/non-`HTTP(S)` `URL`,
///   `https -> http` scheme downgrade, or unsupported live/infinite stream lacking `#EXT-X-ENDLIST`.
/// - `VTX-SEC-002`: `DRM` encryption (`SAMPLE-AES`, `SAMPLE-AES-CTR`, `FairPlay`, `Widevine`, `PlayReady`).
/// - `VTX-NET-005`: invalid `UTF-8`, missing `#EXTM3U` header, malformed attributes, post-segment
///   `#EXT-X-MEDIA-SEQUENCE`, invalid implicit `#EXT-X-BYTERANGE`, or empty playlist.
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
    media_sequence: u64,
    seen_media_sequence: bool,
    seen_first_segment: bool,
    discontinuity_epoch: u32,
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
    if line == "#EXT-X-DISCONTINUITY" {
        st.discontinuity_epoch = st
            .discontinuity_epoch
            .checked_add(1)
            .ok_or_else(|| malformed_err(trace_id, "HLS discontinuity epoch overflow"))?;
        st.last_range_end = None;
        return Ok(());
    }
    if let Some(rest) = line
        .strip_prefix("#EXT-X-KEY:")
        .or_else(|| line.strip_prefix("#EXT-X-SESSION-KEY:"))
    {
        st.encryption = parse_key_tag(rest, base, trace_id)?;
    } else if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
        st.init_map = Some(parse_map_tag(rest, base, &st.encryption, trace_id)?);
    } else if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
        if st.seen_first_segment || st.seen_media_sequence {
            return Err(malformed_err(
                trace_id,
                "#EXT-X-MEDIA-SEQUENCE must appear at most once and before the first media segment (RFC 8216 §4.3.3.2)",
            ));
        }
        st.media_sequence = rest.trim().parse::<u64>().map_err(|_| {
            malformed_err(trace_id, format!("Invalid #EXT-X-MEDIA-SEQUENCE `{rest}`"))
        })?;
        st.seen_media_sequence = true;
    } else if line.starts_with("#EXT-X-DISCONTINUITY-SEQUENCE:") {
        if st.seen_first_segment {
            return Err(malformed_err(
                trace_id,
                "#EXT-X-DISCONTINUITY-SEQUENCE must appear before the first media segment (RFC 8216 §4.3.3.3)",
            ));
        }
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
    let next_total_dur = st.total_duration + duration_secs;
    if !next_total_dur.is_finite() {
        return Err(malformed_err(trace_id, "HLS total duration overflow"));
    }
    st.total_duration = next_total_dur;
    st.seen_first_segment = true;
    let idx = u64::try_from(st.segments.len()).unwrap_or(u64::MAX);
    let sequence = st
        .media_sequence
        .checked_add(idx)
        .ok_or_else(|| malformed_err(trace_id, "HLS #EXT-X-MEDIA-SEQUENCE arithmetic overflow"))?;
    st.segments.push(HlsSegment {
        sequence,
        discontinuity_epoch: st.discontinuity_epoch,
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
        st.last_range_end = None;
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use vortex_error::ErrorCode;

    use super::*;

    #[test]
    fn rejects_live_missing_endlist_and_post_segment_media_sequence() {
        let trace = TraceId::new();
        let live = b"#EXTM3U\n#EXTINF:4.0,\nseg0.ts\n";
        assert_eq!(
            parse_hls_playlist(live, "https://cdn.test/live.m3u8", trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let mid_seq = b"#EXTM3U\n#EXTINF:4.0,\nseg0.ts\n#EXT-X-MEDIA-SEQUENCE:5\n#EXT-X-ENDLIST\n";
        assert_eq!(
            parse_hls_playlist(mid_seq, "https://cdn.test/vod.m3u8", trace)
                .unwrap_err()
                .code(),
            ErrorCode::NetMalformedResponse
        );

        let vod = concat!(
            "#EXTM3U\n",
            "#EXT-X-MEDIA-SEQUENCE:10\n",
            "#EXTINF:4.0,\n",
            "#EXT-X-BYTERANGE:100@0\n",
            "all.ts\n",
            "#EXTINF:4.0,\n",
            "#EXT-X-BYTERANGE:50\n",
            "all.ts\n",
            "#EXT-X-ENDLIST\n"
        );
        let parsed =
            parse_hls_playlist(vod.as_bytes(), "https://cdn.test/vod.m3u8", trace).unwrap();
        let pl = match parsed {
            HlsPlaylist::Media(pl) => Some(pl),
            HlsPlaylist::Master(_) => None,
        }
        .expect("expected media playlist");
        assert_eq!(pl.segments.len(), 2);
        assert_eq!(pl.segments.first().map(|s| s.sequence), Some(10));
        assert_eq!(
            pl.segments.get(1).and_then(|s| s.byte_range),
            Some(HlsByteRange {
                length: 50,
                offset: 100
            })
        );
    }
}

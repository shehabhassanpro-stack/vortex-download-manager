//! Container magic-byte sniffing, staging extension inference, and allow-free bitrate size
//! estimation for [`crate::stream_catalog`] (`C3-040`, `C3-041`).

use vortex_domain::{CanonicalUrl, OriginKey};

use crate::dash::DashRepresentation;
use crate::hls::HlsMediaPlaylist;
use crate::media_paths::{f64_ceil_to_u64_checked, u64_to_f64};

pub(crate) fn origin_and_https_from_url(raw_url: &str) -> (Option<OriginKey>, bool) {
    CanonicalUrl::parse_http(raw_url).map_or((None, false), |c| {
        let is_https = c.url().scheme() == "https";
        (Some(c.into_origin_key()), is_https)
    })
}

/// Sniffs a container extension from leading container magic bytes (`C3-040`).
#[must_use]
pub fn sniff_container_from_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 12 && bytes.get(4..8) == Some(b"ftyp") {
        return Some("mp4");
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return if bytes.windows(4).any(|w| w == b"webm") {
            Some("webm")
        } else {
            Some("mkv")
        };
    }
    if bytes.starts_with(b"OggS") {
        return if bytes.windows(8).any(|w| w == b"OpusHead") {
            Some("opus")
        } else {
            Some("ogg")
        };
    }
    if bytes.starts_with(b"fLaC") {
        return Some("flac");
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2
            && bytes.first() == Some(&0xFF)
            && bytes.get(1).is_some_and(|b| (b & 0xE0) == 0xE0))
    {
        return Some("mp3");
    }
    if bytes.first() == Some(&0x47) && (bytes.len() < 189 || bytes.get(188) == Some(&0x47)) {
        return Some("ts");
    }
    None
}

/// Infers a target container extension from magic bytes, `MIME` type, and `CODECS` (`C3-040`).
#[must_use]
pub fn sniff_container_ext(
    codecs: Option<&str>,
    mime_type: Option<&str>,
    magic_bytes: Option<&[u8]>,
    is_audio_only: bool,
) -> &'static str {
    if let Some(ext) = magic_bytes.and_then(sniff_container_from_magic) {
        return ext;
    }
    if let Some(mime) = mime_type.map(str::to_ascii_lowercase) {
        if mime.contains("webm") {
            return "webm";
        }
        if mime.contains("matroska") {
            return "mkv";
        }
        if mime.starts_with("audio/opus") {
            return "opus";
        }
        if mime.starts_with("audio/ogg") {
            return "ogg";
        }
        if mime.starts_with("audio/mpeg") {
            return "mp3";
        }
        if mime.starts_with("audio/flac") {
            return "flac";
        }
        if mime.starts_with("audio/mp4") {
            return "m4a";
        }
    }
    if let Some(raw_codecs) = codecs {
        let lower = raw_codecs.to_ascii_lowercase();
        let has_webm_video =
            lower.contains("vp09") || lower.contains("vp9") || lower.contains("vp8");
        let has_opus_or_vorbis = lower.contains("opus") || lower.contains("vorbis");
        let has_mp4_video = lower.contains("avc")
            || lower.contains("hvc")
            || lower.contains("hev")
            || lower.contains("av01");
        if is_audio_only {
            if lower.contains("opus") {
                return "opus";
            }
            if lower.contains("flac") {
                return "flac";
            }
            if lower.contains("mp4a") {
                return "m4a";
            }
            if lower.contains("mp3") {
                return "mp3";
            }
        } else if has_webm_video && !has_mp4_video {
            return "webm";
        } else if has_mp4_video && has_opus_or_vorbis {
            return "mkv";
        }
    }
    if is_audio_only { "m4a" } else { "mp4" }
}

pub(crate) fn infer_hls_staging_ext(playlist: &HlsMediaPlaylist) -> String {
    if playlist.segments.iter().any(|s| s.init.is_some()) {
        return "mp4".to_owned();
    }
    let ext = playlist
        .segments
        .first()
        .and_then(|first| first.uri.split('?').next())
        .and_then(|p| std::path::Path::new(p).extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("m4s" | "mp4") => "mp4",
        Some("m4a" | "aac") => "m4a",
        Some("vtt" | "webvtt") => "vtt",
        _ => "ts",
    }
    .to_owned()
}

pub(crate) fn infer_dash_staging_ext(rep: &DashRepresentation) -> String {
    let mime = rep
        .mime_type
        .as_deref()
        .map_or_default(str::to_ascii_lowercase);
    if mime.contains("webm") {
        "webm".to_owned()
    } else if mime.starts_with("audio/mp4") {
        "m4a".to_owned()
    } else if mime.starts_with("text/vtt") {
        "vtt".to_owned()
    } else if mime.contains("ttml") {
        "ttml".to_owned()
    } else {
        "mp4".to_owned()
    }
}

pub(crate) fn estimate_bytes_from_bitrate(
    bandwidth_bps: Option<u64>,
    duration_secs: Option<f64>,
) -> Option<u64> {
    let bps = bandwidth_bps.filter(|&b| b > 0)?;
    let secs = duration_secs.filter(|&d| d.is_finite() && d > 0.0)?;
    let est = u64_to_f64(bps) * secs / 8.0;
    f64_ceil_to_u64_checked(est)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_magic_and_bitrate_estimation_fail_closed_on_overflow() {
        assert_eq!(
            sniff_container_from_magic(b"\x00\x00\x00\x18ftypisom"),
            Some("mp4")
        );
        assert_eq!(
            sniff_container_from_magic(b"OggS....OpusHead"),
            Some("opus")
        );
        assert_eq!(
            sniff_container_ext(Some("vp09.00.10.08"), None, None, false),
            "webm"
        );
        assert_eq!(
            estimate_bytes_from_bitrate(Some(8_000_000), Some(10.0)),
            Some(10_000_000)
        );
        assert_eq!(
            estimate_bytes_from_bitrate(Some(u64::MAX), Some(1e12)),
            None
        );
    }
}

//! Unified `HLS`/`DASH` stream quality models and profile catalog builder
//! (`P2-T08b`, `C3-040`, `C3-041`, `C3-043`, `C3-046`).

pub(crate) mod hls_builder;
pub(crate) mod plan;
pub(crate) mod sniff;

use std::path::PathBuf;

use vortex_application::AppResult;
use vortex_domain::{FilenameSanitizer, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};

pub(crate) use crate::dash::multiperiod::build_resolved_dash;
use crate::media_paths::f64_round_to_u32_capped;
use crate::models::{MediaAuthContext, MediaChapter};
use crate::segment_fetcher::DEFAULT_SEGMENT_CONCURRENCY;
pub(crate) use hls_builder::build_resolved_hls;
pub use plan::{
    MultiPeriodTrackPlan, SegmentByteRange, SegmentEncryption, SegmentSpec, TrackSegmentPlan,
};
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use sniff::sniff_container_from_magic;
#[cfg(any(test, feature = "test-utils"))]
pub use sniff::{sniff_container_ext, sniff_container_from_magic};

/// Detected adaptive streaming manifest protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamManifestFormat {
    /// Apple `HTTP` Live Streaming (`.m3u8`).
    Hls,
    /// `MPEG-DASH` Media Presentation Description (`.mpd`).
    Dash,
}

/// Concrete, multi-period, or lazy segment source for a single video, audio, or subtitle stream track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamTrackSource {
    /// Materialized or lazy-template segment plan ready for bounded parallel download.
    Resolved(TrackSegmentPlan),
    /// Multi-`<Period>` `MPEG-DASH` track plan aggregating continuity across all periods (`C3-040`).
    MultiPeriod(MultiPeriodTrackPlan),
    /// Validated `HLS` media playlist `URL` resolved lazily before downloading segments.
    HlsPlaylistUrl {
        /// Validated `http`/`https` media playlist `URL`.
        url: String,
        /// Optional declared variant bitrate in bits per second for disk-space estimation.
        bandwidth_bps: Option<u64>,
    },
}

impl StreamTrackSource {
    /// Number of periods represented by this track source (`1` for single-period/HLS, `N` for multi-period DASH).
    #[must_use]
    pub fn period_count(&self) -> usize {
        match self {
            Self::Resolved(_) | Self::HlsPlaylistUrl { .. } => 1,
            Self::MultiPeriod(mp) => mp.period_count(),
        }
    }

    /// Estimated total byte size of this track source, if known.
    #[must_use]
    pub const fn estimated_bytes(&self) -> Option<u64> {
        match self {
            Self::Resolved(p) => p.estimated_total_bytes,
            Self::MultiPeriod(mp) => mp.estimated_total_bytes,
            Self::HlsPlaylistUrl { .. } => None,
        }
    }
}

/// Optional subtitle track advertised in an `HLS` master playlist or `DASH` `.mpd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSubtitleOption {
    /// Stable subtitle identifier.
    pub id: String,
    /// Optional `BCP-47` / `ISO` language tag.
    pub language: Option<String>,
    /// Display name.
    pub name: String,
    /// Segment source for the subtitle track.
    pub source: StreamTrackSource,
}

/// Ranked user-selectable quality profile produced from an `HLS` or `DASH` manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamProfile {
    /// Stable profile identifier.
    pub id: String,
    /// Human-readable quality label (e.g., `"1080p60"`, `"720p"`, `"Audio"`).
    pub label: String,
    /// Originating manifest protocol (`HLS` or `DASH`).
    pub format: StreamManifestFormat,
    /// Target output container extension (e.g., `"mp4"`, `"mkv"`, `"webm"`, `"m4a"`, `"opus"`).
    pub container_ext: String,
    /// Video width in pixels, if video.
    pub width: Option<u32>,
    /// Video height in pixels, if video.
    pub height: Option<u32>,
    /// Video frame rate, if known.
    pub frame_rate: Option<f64>,
    /// Combined peak bitrate in bits per second, if known.
    pub bandwidth: Option<u64>,
    /// Declared codec string, if present.
    pub codecs: Option<String>,
    /// Estimated total byte size for upfront disk guard, if known.
    pub estimated_size_bytes: Option<u64>,
    /// Video (or muxed `HLS`) track source.
    pub video: Option<StreamTrackSource>,
    /// Separate audio track source, if split.
    pub audio: Option<StreamTrackSource>,
    /// `true` when audio is muxed inside the video transport stream (`C3-040`).
    pub has_muxed_audio: bool,
    /// Originating manifest canonical [`OriginKey`] (`TH-28`, `C3-043`).
    pub manifest_origin: Option<OriginKey>,
    /// `true` when the originating manifest used `https://` (`C3-043`).
    pub manifest_is_https: bool,
}

/// Inspected `HLS` or `DASH` manifest catalog ready for user quality selection.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedStreamManifest {
    /// Detected protocol (`HLS` or `DASH`).
    pub format: StreamManifestFormat,
    /// Final validated `URL` of the fetched manifest.
    pub source_url: String,
    /// Sanitized default output title derived from the manifest `URL`.
    pub sanitized_title: String,
    /// Total presentation duration in seconds, if known.
    pub duration_secs: Option<f64>,
    /// Ranked selectable quality profiles (highest quality first).
    pub profiles: Vec<StreamProfile>,
    /// Optional advertised subtitle tracks.
    pub subtitles: Vec<StreamSubtitleOption>,
}

/// Download & mux job specification for [`crate::MediaDownloadOrchestrator::download_stream_profile`].
#[derive(Debug, Clone)]
pub struct StreamDownloadRequest {
    /// Display/fallback title used to build a sanitized output filename when `output_filename` is `None`.
    pub title: String,
    /// User-selected `HLS` or `DASH` quality profile.
    pub profile: StreamProfile,
    /// Optional subtitle tracks to download and embed.
    pub selected_subtitles: Vec<StreamSubtitleOption>,
    /// Optional chapter markers embedded via `FFMETADATA1`.
    pub chapters: Vec<MediaChapter>,
    /// Target output directory (also hosts same-volume temporary staging files).
    pub save_dir: PathBuf,
    /// Optional explicit destination filename validated via [`FilenameSanitizer::safe_join`].
    pub output_filename: Option<String>,
    /// Optional browser authentication context forwarded to manifest, key, and segment fetches.
    pub auth: MediaAuthContext,
    /// Bounded concurrent segment workers per track (clamped to `1..=8`; defaults to `4`).
    pub max_segment_concurrency: usize,
}

impl StreamDownloadRequest {
    /// Creates a [`StreamDownloadRequest`] with default concurrency (`4` workers) and empty auth.
    #[must_use]
    pub fn new(title: impl Into<String>, profile: StreamProfile, save_dir: PathBuf) -> Self {
        Self {
            title: title.into(),
            profile,
            selected_subtitles: Vec::new(),
            chapters: Vec::new(),
            save_dir,
            output_filename: None,
            auth: MediaAuthContext::default(),
            max_segment_concurrency: DEFAULT_SEGMENT_CONCURRENCY,
        }
    }
}

pub(crate) fn detect_manifest_format(
    bytes: &[u8],
    mime_type: Option<&str>,
    url: &str,
    trace_id: TraceId,
) -> AppResult<StreamManifestFormat> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
        if trimmed.starts_with("#EXTM3U") {
            return Ok(StreamManifestFormat::Hls);
        }
        if trimmed.starts_with("<MPD")
            || trimmed.starts_with("<mpd:")
            || (trimmed.starts_with("<?xml")
                && (trimmed.contains("<MPD") || trimmed.contains("<mpd:")))
        {
            return Ok(StreamManifestFormat::Dash);
        }
    }
    if let Some(mime) = mime_type.map(str::to_ascii_lowercase) {
        if mime.contains("mpegurl") {
            return Ok(StreamManifestFormat::Hls);
        }
        if mime.contains("dash+xml") {
            return Ok(StreamManifestFormat::Dash);
        }
    }
    let ext = url
        .split(['?', '#'])
        .next()
        .and_then(|p| std::path::Path::new(p).extension())
        .and_then(|e| e.to_str());
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("m3u8") || e.eq_ignore_ascii_case("m3u")) {
        return Ok(StreamManifestFormat::Hls);
    }
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("mpd")) {
        return Ok(StreamManifestFormat::Dash);
    }
    Err(VortexError::coded(
        ErrorCode::NetMalformedResponse,
        trace_id,
        "Unable to identify manifest as HLS (.m3u8) or DASH (.mpd)",
    ))
}

pub(crate) fn derive_manifest_title(url_str: &str) -> String {
    let raw_name = url::Url::parse(url_str).map_or_else(
        |_| "stream".to_owned(),
        |u| FilenameSanitizer::filename_from_url(&u),
    );
    let path = std::path::Path::new(&raw_name);
    let is_manifest_ext = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("m3u8")
                || ext.eq_ignore_ascii_case("m3u")
                || ext.eq_ignore_ascii_case("mpd")
        });
    let stem = if is_manifest_ext {
        path.file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or(&raw_name)
    } else {
        &raw_name
    };
    FilenameSanitizer::sanitize_untrusted(stem)
}

pub(crate) fn format_quality_label(
    height: Option<u32>,
    fps: Option<f64>,
    bandwidth: Option<u64>,
) -> String {
    if let Some(h) = height {
        let fps_tag = fps
            .filter(|&f| f.is_finite() && f >= 48.0)
            .and_then(f64_round_to_u32_capped)
            .map_or_default(|rounded| format!("{rounded}"));
        return format!("{h}p{fps_tag}");
    }
    bandwidth.map_or_else(
        || "Stream".to_owned(),
        |bps| format!("{} kbps", bps / 1_000),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn detect_manifest_format_rejects_generic_xml_and_strips_fragments() {
        let trace = TraceId::new();
        let s3_err = b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code></Error>";
        assert_eq!(
            detect_manifest_format(
                s3_err,
                Some("application/xml"),
                "https://cdn.test/file",
                trace
            )
            .unwrap_err()
            .code(),
            ErrorCode::NetMalformedResponse
        );
        assert_eq!(
            detect_manifest_format(b"", None, "https://cdn.test/stream.MPD#frag", trace).unwrap(),
            StreamManifestFormat::Dash
        );
        assert_eq!(derive_manifest_title("https://cdn.test/Demo.M3U8"), "Demo");
        assert_eq!(
            format_quality_label(Some(1080), Some(f64::INFINITY), None),
            "1080p"
        );
        assert_eq!(
            format_quality_label(Some(1080), Some(59.94), None),
            "1080p60"
        );
    }
}

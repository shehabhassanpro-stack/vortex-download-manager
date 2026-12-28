//! Unified `HLS`/`DASH` stream quality models and profile catalog builder (`P2-T08b`, `C3-040`, `C3-043`, `C3-046`).

use std::path::PathBuf;

use vortex_application::AppResult;
use vortex_domain::{FilenameSanitizer, OriginKey};
use vortex_error::{ErrorCode, TraceId, VortexError};

pub(crate) use crate::dash_multiperiod::build_resolved_dash;
use crate::hls::{HlsMasterPlaylist, HlsPlaylist, HlsRendition, HlsRenditionKind};
use crate::models::{MediaAuthContext, MediaChapter};
use crate::segment_fetcher::DEFAULT_SEGMENT_CONCURRENCY;
use crate::stream_plan::origin_and_https_from_url;
pub use crate::stream_plan::{
    MultiPeriodTrackPlan, SegmentByteRange, SegmentEncryption, SegmentSpec, TrackSegmentPlan,
    sniff_container_ext, sniff_container_from_magic,
};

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
    /// `true` when audio is muxed inside the video transport stream (e.g., `HLS` `CODECS` with audio
    /// or a `URI`-less `DEFAULT=YES` `#EXT-X-MEDIA:TYPE=AUDIO` rendition — `C3-040`).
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
        if trimmed.starts_with("<?xml")
            || trimmed.starts_with("<MPD")
            || trimmed.starts_with("<mpd:")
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
        .split('?')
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

pub(crate) fn build_resolved_hls(
    parsed: HlsPlaylist,
    source_url: String,
    sanitized_title: String,
    pinned_origin: Option<OriginKey>,
    pinned_https: bool,
) -> ResolvedStreamManifest {
    let (derived_origin, derived_https) = origin_and_https_from_url(&source_url);
    let manifest_origin = pinned_origin.or(derived_origin);
    let manifest_is_https = pinned_https || derived_https;

    match parsed {
        HlsPlaylist::Media(media) => {
            let duration = (media.total_duration_secs > 0.0).then_some(media.total_duration_secs);
            let plan = TrackSegmentPlan::from_hls_media(&media, None)
                .with_manifest_scope(manifest_origin.clone(), manifest_is_https);
            let container_ext = if plan.ext == "m4a" { "m4a" } else { "mp4" }.to_owned();
            let profile = StreamProfile {
                id: "hls-media-direct".to_owned(),
                label: "HLS Stream".to_owned(),
                format: StreamManifestFormat::Hls,
                container_ext,
                width: None,
                height: None,
                frame_rate: None,
                bandwidth: None,
                codecs: None,
                estimated_size_bytes: plan.estimated_total_bytes,
                video: Some(StreamTrackSource::Resolved(plan)),
                audio: None,
                has_muxed_audio: true,
                manifest_origin,
                manifest_is_https,
            };
            ResolvedStreamManifest {
                format: StreamManifestFormat::Hls,
                source_url,
                sanitized_title,
                duration_secs: duration,
                profiles: vec![profile],
                subtitles: Vec::new(),
            }
        }
        HlsPlaylist::Master(master) => build_resolved_hls_master(
            master,
            source_url,
            sanitized_title,
            manifest_origin.as_ref(),
            manifest_is_https,
        ),
    }
}

fn build_resolved_hls_master(
    master: HlsMasterPlaylist,
    source_url: String,
    sanitized_title: String,
    manifest_origin: Option<&OriginKey>,
    manifest_is_https: bool,
) -> ResolvedStreamManifest {
    let mut variants = master.variants;
    variants.sort_by(|a, b| {
        b.height
            .cmp(&a.height)
            .then_with(|| b.bandwidth.cmp(&a.bandwidth))
    });

    let profiles = variants
        .into_iter()
        .enumerate()
        .map(|(idx, var)| {
            hls_variant_to_profile(
                idx,
                var,
                &master.renditions,
                manifest_origin,
                manifest_is_https,
            )
        })
        .collect();

    let subtitles = master
        .renditions
        .into_iter()
        .enumerate()
        .filter(|(_, r)| matches!(r.kind, HlsRenditionKind::Subtitles))
        .filter_map(|(idx, r)| {
            let url = r.uri?;
            Some(StreamSubtitleOption {
                id: format!("hls-sub-{idx}"),
                language: r.language,
                name: r.name,
                source: StreamTrackSource::HlsPlaylistUrl {
                    url,
                    bandwidth_bps: None,
                },
            })
        })
        .collect();

    ResolvedStreamManifest {
        format: StreamManifestFormat::Hls,
        source_url,
        sanitized_title,
        duration_secs: None,
        profiles,
        subtitles,
    }
}

fn hls_variant_to_profile(
    idx: usize,
    var: crate::hls::HlsVariant,
    renditions: &[HlsRendition],
    manifest_origin: Option<&OriginKey>,
    manifest_is_https: bool,
) -> StreamProfile {
    let (audio_uri, muxed_from_group) = var.audio_group.as_deref().map_or((None, false), |grp| {
        select_hls_audio_rendition(renditions, grp)
    });
    let is_audio_only =
        var.height.is_none() && var.width.is_none() && codecs_is_audio_only(var.codecs.as_deref());
    let has_muxed_audio = audio_uri.is_none()
        && (muxed_from_group
            || codecs_includes_audio(var.codecs.as_deref())
            || (var.audio_group.is_none() && var.codecs.is_none()));
    let container_ext =
        sniff_container_ext(var.codecs.as_deref(), None, None, is_audio_only).to_owned();
    let track_src = StreamTrackSource::HlsPlaylistUrl {
        url: var.uri,
        bandwidth_bps: Some(var.bandwidth),
    };
    StreamProfile {
        id: format!("hls-v{idx}"),
        label: format_quality_label(var.height, var.frame_rate, Some(var.bandwidth)),
        format: StreamManifestFormat::Hls,
        container_ext,
        width: var.width,
        height: var.height,
        frame_rate: var.frame_rate,
        bandwidth: Some(var.bandwidth),
        codecs: var.codecs,
        estimated_size_bytes: None,
        video: (!is_audio_only).then(|| track_src.clone()),
        audio: if is_audio_only {
            Some(track_src)
        } else {
            audio_uri.map(|url| StreamTrackSource::HlsPlaylistUrl {
                url,
                bandwidth_bps: None,
            })
        },
        has_muxed_audio,
        manifest_origin: manifest_origin.cloned(),
        manifest_is_https,
    }
}

/// Resolves the winning `#EXT-X-MEDIA:TYPE=AUDIO` rendition for `group_id` (`C3-040`).
///
/// Per `RFC 8216 §4.3.4.1`, a winning `DEFAULT=YES` (or `AUTOSELECT=YES`) rendition that omits
/// `URI` indicates audio is muxed inside the video variant — returning `(None, true)` rather than
/// falling through to a secondary rendition's external URI.
fn select_hls_audio_rendition(
    renditions: &[HlsRendition],
    group_id: &str,
) -> (Option<String>, bool) {
    let matching = || {
        renditions
            .iter()
            .filter(|r| matches!(r.kind, HlsRenditionKind::Audio) && r.group_id == group_id)
    };
    let winner = matching()
        .find(|r| r.is_default)
        .or_else(|| matching().find(|r| r.autoselect))
        .or_else(|| matching().next());
    match winner {
        Some(r) => match &r.uri {
            Some(uri) => (Some(uri.clone()), false),
            None => (None, true),
        },
        None => (None, false),
    }
}

fn codecs_includes_audio(codecs: Option<&str>) -> bool {
    let Some(raw) = codecs else {
        return false;
    };
    raw.split(',').any(|part| {
        let c = part.trim().to_ascii_lowercase();
        c.starts_with("mp4a")
            || c.starts_with("ac-3")
            || c.starts_with("ec-3")
            || c.starts_with("opus")
            || c.starts_with("vorbis")
            || c.starts_with("flac")
            || c.starts_with("alac")
            || c == "mp3"
    })
}

fn codecs_is_audio_only(codecs: Option<&str>) -> bool {
    let Some(raw) = codecs else {
        return false;
    };
    let has_video = raw.split(',').any(|part| {
        let c = part.trim().to_ascii_lowercase();
        c.starts_with("avc")
            || c.starts_with("hvc")
            || c.starts_with("hev")
            || c.starts_with("av01")
            || c.starts_with("vp09")
            || c.starts_with("vp9")
            || c.starts_with("vp8")
    });
    !has_video && codecs_includes_audio(Some(raw))
}

pub(crate) fn derive_manifest_title(url_str: &str) -> String {
    let raw_name = url::Url::parse(url_str).map_or_else(
        |_| "stream".to_owned(),
        |u| FilenameSanitizer::filename_from_url(&u),
    );
    let stem = raw_name
        .strip_suffix(".m3u8")
        .or_else(|| raw_name.strip_suffix(".m3u"))
        .or_else(|| raw_name.strip_suffix(".mpd"))
        .unwrap_or(&raw_name);
    FilenameSanitizer::sanitize_untrusted(stem)
}

pub(crate) fn format_quality_label(
    height: Option<u32>,
    fps: Option<f64>,
    bandwidth: Option<u64>,
) -> String {
    if let Some(h) = height {
        let fps_tag = fps.filter(|&f| f >= 48.0).map_or_default(|f| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let rounded = f.round() as u32;
            format!("{rounded}")
        });
        return format!("{h}p{fps_tag}");
    }
    bandwidth.map_or_else(
        || "Stream".to_owned(),
        |bps| format!("{} kbps", bps / 1_000),
    )
}

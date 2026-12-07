//! Unified `HLS`/`DASH` segment plans, stream quality models, and profile catalog builder (`P2-T08b`).

use std::path::PathBuf;

use vortex_application::AppResult;
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::dash::{DashManifest, DashMediaKind, DashRepresentation};
use crate::hls::{
    HlsEncryption, HlsInitSegment, HlsMasterPlaylist, HlsMediaPlaylist, HlsPlaylist, HlsRendition,
    HlsRenditionKind,
};
use crate::hls_crypto::{HLS_AES128_IV_LEN, resolve_hls_iv};
use crate::models::{MediaAuthContext, MediaChapter};
use crate::segment_fetcher::DEFAULT_SEGMENT_CONCURRENCY;

/// Inclusive-offset byte sub-range for a segment fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentByteRange {
    /// Starting byte offset.
    pub offset: u64,
    /// Number of bytes to fetch (`>= 1`).
    pub length: u64,
}

/// Segment decryption instruction applied strictly in memory before writing to staging.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SegmentEncryption {
    /// Unencrypted segment bytes.
    #[default]
    None,
    /// `AES-128-CBC` (`PKCS#7`) decryption using cached 16-byte key from `key_uri` and `iv`.
    Aes128Cbc {
        /// Validated `http`/`https` key endpoint `URL`.
        key_uri: String,
        /// Resolved 16-byte big-endian `IV` (explicit or implicit media sequence).
        iv: [u8; HLS_AES128_IV_LEN],
    },
}

/// Single fetchable initialization or media segment within a [`TrackSegmentPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSpec {
    /// Validated `http`/`https` segment `URL`.
    pub url: String,
    /// Optional sub-range within `url`.
    pub byte_range: Option<SegmentByteRange>,
    /// In-memory decryption mode.
    pub encryption: SegmentEncryption,
}

/// Ordered sequence of initialization and media segments composing one elementary or muxed track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackSegmentPlan {
    /// Ordered fetch items (optional `#EXT-X-MAP` / `Initialization` followed by media segments).
    pub items: Vec<SegmentSpec>,
    /// Number of media segments excluding initialization headers.
    pub media_segment_count: usize,
    /// Suggested staging track extension (e.g., `"mp4"`, `"m4a"`, `"ts"`, `"vtt"`).
    pub ext: String,
    /// Estimated total byte size for upfront disk reservation, if known.
    pub estimated_total_bytes: Option<u64>,
}

impl TrackSegmentPlan {
    /// Converts a validated `VOD` [`HlsMediaPlaylist`] into an ordered [`TrackSegmentPlan`].
    #[must_use]
    pub fn from_hls_media(playlist: &HlsMediaPlaylist, bandwidth_bps: Option<u64>) -> Self {
        let mut items = Vec::with_capacity(playlist.segments.len() + 1);
        let mut last_init: Option<HlsInitSegment> = None;

        let mut push_hls =
            |url: &str, br: Option<crate::hls::HlsByteRange>, enc: &HlsEncryption, seq: u64| {
                items.push(SegmentSpec {
                    url: url.to_owned(),
                    byte_range: br.map(|r| SegmentByteRange {
                        offset: r.offset,
                        length: r.length,
                    }),
                    encryption: to_segment_encryption(enc, seq),
                });
            };
        for seg in &playlist.segments {
            if let Some(init) = &seg.init
                && last_init.as_ref() != Some(init)
            {
                push_hls(&init.uri, init.byte_range, &init.encryption, seg.sequence);
                last_init = Some(init.clone());
            }
            push_hls(&seg.uri, seg.byte_range, &seg.encryption, seg.sequence);
        }

        Self {
            items,
            media_segment_count: playlist.segments.len(),
            ext: infer_hls_staging_ext(playlist),
            estimated_total_bytes: estimate_bytes_from_bitrate(
                bandwidth_bps,
                Some(playlist.total_duration_secs),
            ),
        }
    }

    /// Converts a validated unencrypted [`DashRepresentation`] into an ordered [`TrackSegmentPlan`].
    #[must_use]
    pub fn from_dash_representation(
        rep: &DashRepresentation,
        period_duration_secs: Option<f64>,
    ) -> Self {
        let mut items =
            Vec::with_capacity(rep.segments.len() + usize::from(rep.init_segment.is_some()));
        let mut push_dash = |seg: &crate::dash::DashSegment| {
            items.push(SegmentSpec {
                url: seg.url.clone(),
                byte_range: seg.byte_range.map(|r| SegmentByteRange {
                    offset: r.offset,
                    length: r.length,
                }),
                encryption: SegmentEncryption::None,
            });
        };
        if let Some(init) = &rep.init_segment {
            push_dash(init);
        }
        for seg in &rep.segments {
            push_dash(seg);
        }
        let seg_sum: f64 = rep.segments.iter().filter_map(|s| s.duration_secs).sum();
        let dur = period_duration_secs.or_else(|| (seg_sum > 0.0).then_some(seg_sum));
        Self {
            items,
            media_segment_count: rep.segments.len(),
            ext: infer_dash_staging_ext(rep),
            estimated_total_bytes: estimate_bytes_from_bitrate(Some(rep.bandwidth), dur),
        }
    }
}

/// Detected adaptive streaming manifest protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamManifestFormat {
    /// Apple `HTTP` Live Streaming (`.m3u8`).
    Hls,
    /// `MPEG-DASH` Media Presentation Description (`.mpd`).
    Dash,
}

/// Concrete or lazy segment source for a single video, audio, or subtitle stream track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamTrackSource {
    /// Materialized segment list ready for bounded parallel download.
    Resolved(TrackSegmentPlan),
    /// Validated `HLS` media playlist `URL` resolved lazily before downloading segments.
    HlsPlaylistUrl {
        /// Validated `http`/`https` media playlist `URL`.
        url: String,
        /// Optional declared variant bitrate in bits per second for disk-space estimation.
        bandwidth_bps: Option<u64>,
    },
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
    /// Target output container extension (e.g., `"mp4"`, `"mkv"`, `"m4a"`).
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
) -> ResolvedStreamManifest {
    match parsed {
        HlsPlaylist::Media(media) => {
            let duration = (media.total_duration_secs > 0.0).then_some(media.total_duration_secs);
            let plan = TrackSegmentPlan::from_hls_media(&media, None);
            let profile = StreamProfile {
                id: "hls-media-direct".to_owned(),
                label: "HLS Stream".to_owned(),
                format: StreamManifestFormat::Hls,
                container_ext: "mp4".to_owned(),
                width: None,
                height: None,
                frame_rate: None,
                bandwidth: None,
                codecs: None,
                estimated_size_bytes: plan.estimated_total_bytes,
                video: Some(StreamTrackSource::Resolved(plan)),
                audio: None,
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
        HlsPlaylist::Master(master) => {
            build_resolved_hls_master(master, source_url, sanitized_title)
        }
    }
}

fn build_resolved_hls_master(
    master: HlsMasterPlaylist,
    source_url: String,
    sanitized_title: String,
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
            let audio_uri = var
                .audio_group
                .as_deref()
                .and_then(|grp| select_hls_audio_uri(&master.renditions, grp));
            StreamProfile {
                id: format!("hls-v{idx}"),
                label: format_quality_label(var.height, var.frame_rate, Some(var.bandwidth)),
                format: StreamManifestFormat::Hls,
                container_ext: "mp4".to_owned(),
                width: var.width,
                height: var.height,
                frame_rate: var.frame_rate,
                bandwidth: Some(var.bandwidth),
                codecs: var.codecs,
                estimated_size_bytes: None,
                video: Some(StreamTrackSource::HlsPlaylistUrl {
                    url: var.uri,
                    bandwidth_bps: Some(var.bandwidth),
                }),
                audio: audio_uri.map(|url| StreamTrackSource::HlsPlaylistUrl {
                    url,
                    bandwidth_bps: None,
                }),
            }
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

fn select_hls_audio_uri(renditions: &[HlsRendition], group_id: &str) -> Option<String> {
    let matching = || {
        renditions.iter().filter(|r| {
            matches!(r.kind, HlsRenditionKind::Audio) && r.group_id == group_id && r.uri.is_some()
        })
    };
    matching()
        .find(|r| r.is_default)
        .or_else(|| matching().find(|r| r.autoselect))
        .or_else(|| matching().next())
        .and_then(|r| r.uri.clone())
}

pub(crate) fn build_resolved_dash(
    manifest: &DashManifest,
    source_url: String,
    sanitized_title: String,
) -> ResolvedStreamManifest {
    let Some(period) = manifest.periods.first() else {
        return ResolvedStreamManifest {
            format: StreamManifestFormat::Dash,
            source_url,
            sanitized_title,
            duration_secs: manifest.duration_secs,
            profiles: Vec::new(),
            subtitles: Vec::new(),
        };
    };

    let dur = period.duration_secs.or(manifest.duration_secs);
    let (mut videos, mut audios, texts) = partition_dash_reps(period);
    videos.sort_by(|a, b| {
        b.height
            .cmp(&a.height)
            .then_with(|| b.bandwidth.cmp(&a.bandwidth))
    });
    audios.sort_by_key(|a| std::cmp::Reverse(a.bandwidth));
    let best_audio = audios.first().copied();

    let mut profiles: Vec<StreamProfile> = videos
        .iter()
        .map(|v| build_dash_video_profile(v, best_audio, dur))
        .collect();
    if let Some(a) = best_audio {
        profiles.push(build_dash_audio_profile(a, dur));
    }

    let subtitles = texts
        .into_iter()
        .map(|t| StreamSubtitleOption {
            id: format!("dash-sub-{}", t.id),
            language: t.language.clone(),
            name: t.language.clone().unwrap_or_else(|| t.id.clone()),
            source: StreamTrackSource::Resolved(TrackSegmentPlan::from_dash_representation(t, dur)),
        })
        .collect();

    ResolvedStreamManifest {
        format: StreamManifestFormat::Dash,
        source_url,
        sanitized_title,
        duration_secs: dur,
        profiles,
        subtitles,
    }
}

fn build_dash_audio_profile(a: &DashRepresentation, dur: Option<f64>) -> StreamProfile {
    let plan = TrackSegmentPlan::from_dash_representation(a, dur);
    let container_ext = if plan.ext == "webm" { "webm" } else { "m4a" }.to_owned();
    StreamProfile {
        id: format!("dash-audio-{}", a.id),
        label: "Audio".to_owned(),
        format: StreamManifestFormat::Dash,
        container_ext,
        width: None,
        height: None,
        frame_rate: None,
        bandwidth: Some(a.bandwidth),
        codecs: a.codecs.clone(),
        estimated_size_bytes: plan.estimated_total_bytes,
        video: None,
        audio: Some(StreamTrackSource::Resolved(plan)),
    }
}

fn partition_dash_reps(
    period: &crate::dash::DashPeriod,
) -> (
    Vec<&DashRepresentation>,
    Vec<&DashRepresentation>,
    Vec<&DashRepresentation>,
) {
    let (mut videos, mut audios, mut texts) = (Vec::new(), Vec::new(), Vec::new());
    for aset in &period.adaptation_sets {
        for rep in &aset.representations {
            match rep.kind {
                DashMediaKind::Video => videos.push(rep),
                DashMediaKind::Audio => audios.push(rep),
                DashMediaKind::Text => texts.push(rep),
            }
        }
    }
    (videos, audios, texts)
}

fn build_dash_video_profile(
    v: &DashRepresentation,
    best_audio: Option<&DashRepresentation>,
    dur: Option<f64>,
) -> StreamProfile {
    let v_plan = TrackSegmentPlan::from_dash_representation(v, dur);
    let a_plan = best_audio.map(|a| TrackSegmentPlan::from_dash_representation(a, dur));
    let total_bw = v
        .bandwidth
        .saturating_add(best_audio.map_or(0, |a| a.bandwidth));
    let container_ext = if v_plan.ext == "webm" && a_plan.as_ref().is_none_or(|a| a.ext == "webm") {
        "webm".to_owned()
    } else if v_plan.ext == "webm" || a_plan.as_ref().is_some_and(|a| a.ext == "webm") {
        "mkv".to_owned()
    } else {
        "mp4".to_owned()
    };
    let id = match best_audio {
        Some(a) => format!("dash-{}+{}", v.id, a.id),
        None => format!("dash-{}", v.id),
    };
    StreamProfile {
        id,
        label: format_quality_label(v.height, v.frame_rate, Some(v.bandwidth)),
        format: StreamManifestFormat::Dash,
        container_ext,
        width: v.width,
        height: v.height,
        frame_rate: v.frame_rate,
        bandwidth: Some(total_bw),
        codecs: v.codecs.clone(),
        estimated_size_bytes: estimate_bytes_from_bitrate(Some(total_bw), dur),
        video: Some(StreamTrackSource::Resolved(v_plan)),
        audio: a_plan.map(StreamTrackSource::Resolved),
    }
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

fn format_quality_label(height: Option<u32>, fps: Option<f64>, bandwidth: Option<u64>) -> String {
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

fn to_segment_encryption(enc: &HlsEncryption, sequence: u64) -> SegmentEncryption {
    match enc {
        HlsEncryption::None => SegmentEncryption::None,
        HlsEncryption::Aes128 { key_uri, iv } => SegmentEncryption::Aes128Cbc {
            key_uri: key_uri.clone(),
            iv: resolve_hls_iv(*iv, sequence),
        },
    }
}

fn infer_hls_staging_ext(playlist: &HlsMediaPlaylist) -> String {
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

fn infer_dash_staging_ext(rep: &DashRepresentation) -> String {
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

fn estimate_bytes_from_bitrate(
    bandwidth_bps: Option<u64>,
    duration_secs: Option<f64>,
) -> Option<u64> {
    let bps = bandwidth_bps.filter(|&b| b > 0)?;
    let secs = duration_secs.filter(|&d| d.is_finite() && d > 0.0)?;
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    {
        let est = (bps as f64) * secs / 8.0;
        (est.is_finite() && est > 0.0 && est <= (u64::MAX as f64)).then_some(est.ceil() as u64)
    }
}

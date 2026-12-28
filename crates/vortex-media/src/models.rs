//! Media domain models for the 3-stage hybrid `YouTube` & general-site pipeline (`P2-T08a`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use vortex_observability::SecretString;

/// Bounded per-request HTTP `Range` lease cap (`9 MiB`) bypassing `YouTube` (`googlevideo.com`)
/// server-side throttling on open-ended or large (`32–64 MiB`) range requests (`ADR-020`).
pub const YOUTUBE_RANGE_LEASE_CAP_BYTES: u64 = 9 * 1024 * 1024;

/// Maximum length in bytes of a validated HTTP header name forwarded to `yt-dlp`.
pub(crate) const MAX_HTTP_HEADER_NAME_BYTES: usize = 128;

/// Maximum length in bytes of a validated HTTP header value forwarded to `yt-dlp`.
pub(crate) const MAX_HTTP_HEADER_VALUE_BYTES: usize = 4_096;

/// Optional browser authentication context forwarded safely to `yt-dlp` and native stream fetches.
///
/// Secret cookie fields are stored in [`SecretString`] (zeroized on drop) and strictly redacted
/// in [`fmt::Debug`].
#[derive(Clone, Default)]
pub struct MediaAuthContext {
    /// Optional browser `User-Agent` header.
    pub user_agent: Option<String>,
    /// Optional validated `http`/`https` `Referer` URL.
    pub referrer: Option<String>,
    /// Optional validated `http`/`https` CHIPS `partitionKey.topLevelSite` origin (`C3-037`).
    pub top_level_site: Option<String>,
    /// Optional raw `Cookie:` header string (`name=value; ...`) converted to Netscape format.
    pub cookies: Option<SecretString>,
    /// Optional pre-formatted Netscape `cookies.txt` payload.
    pub netscape_cookies: Option<SecretString>,
    /// Additional HTTP headers forwarded to stream and `yt-dlp` requests after strict validation.
    pub headers: BTreeMap<String, String>,
    /// Explicit opt-in allowing loopback/private redirects (`false` in production — `TH-26`).
    pub allow_private_redirect: bool,
}

impl fmt::Debug for MediaAuthContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaAuthContext")
            .field("has_user_agent", &self.user_agent.is_some())
            .field("has_referrer", &self.referrer.is_some())
            .field("has_top_level_site", &self.top_level_site.is_some())
            .field("has_cookies", &self.cookies.is_some())
            .field("has_netscape_cookies", &self.netscape_cookies.is_some())
            .field("header_count", &self.headers.len())
            .field("allow_private_redirect", &self.allow_private_redirect)
            .finish()
    }
}

/// Chapter timestamp marker embedded into muxed output via `FFMETADATA1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaChapter {
    /// Chapter start timestamp in seconds (`>= 0.0`).
    pub start_time_secs: f64,
    /// Chapter end timestamp in seconds (`>= start_time_secs`).
    pub end_time_secs: f64,
    /// Display title of the chapter.
    pub title: String,
}

/// Selectable subtitle track resolved from `yt-dlp` metadata (`ar`, `en`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtitleTrack {
    /// Normalized language tag (e.g., `"en"`, `"ar"`).
    pub language: String,
    /// Optional human-readable language display name.
    pub name: Option<String>,
    /// Subtitle format extension (e.g., `"vtt"`, `"srt"`).
    pub ext: String,
    /// Validated `http`/`https` subtitle download URL.
    pub url: String,
    /// `true` when sourced from `automatic_captions` rather than manual `subtitles`.
    pub is_auto_generated: bool,
}

/// Direct HTTP(S) elementary or progressive stream descriptor extracted from `yt-dlp`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamSource {
    /// `yt-dlp` format identifier (e.g., `"299"`, `"140"`, `"251"`).
    pub format_id: String,
    /// Validated `http`/`https` direct stream URL.
    pub url: String,
    /// Container/track extension (e.g., `"mp4"`, `"webm"`, `"m4a"`).
    pub ext: String,
    /// Video codec string when present (e.g., `"avc1.64002a"`, `"av01.0.12M.08"`).
    pub vcodec: Option<String>,
    /// Audio codec string when present (e.g., `"mp4a.40.2"`, `"opus"`).
    pub acodec: Option<String>,
    /// Encoded frame width in pixels, if video.
    pub width: Option<u32>,
    /// Encoded frame height in pixels, if video.
    pub height: Option<u32>,
    /// Frame rate in frames per second, if video.
    pub fps: Option<f64>,
    /// Total or track bitrate in kbps, if reported.
    pub tbr_kbps: Option<f64>,
    /// Exact or estimated stream byte length.
    pub filesize_bytes: Option<u64>,
    /// `true` when `filesize_bytes` came from `filesize_approx` or bitrate × duration estimate.
    pub is_estimated_size: bool,
    /// Sanitized per-stream HTTP headers required by the origin CDN.
    pub http_headers: BTreeMap<String, String>,
}

/// Audio encoding behavior applied during `FFmpeg` post-processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioTranscodeTarget {
    /// Zero-reencode stream copy (`-c copy`).
    Copy,
    /// Explicit user-selected high-quality `MP3` extraction (`-vn -c:a libmp3lame -q:a 0`).
    Mp3Best,
}

/// Structure of a selectable media download quality profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QualityProfileKind {
    /// Separate high-resolution video + audio streams downloaded in parallel and muxed via `FFmpeg`.
    SplitVideoAudio,
    /// Single pre-muxed video+audio stream.
    Progressive,
    /// Pure audio track (`M4A`, `Opus`, or `MP3`).
    AudioOnly,
}

/// Ranked user-selectable quality option derived from `yt-dlp` format catalogs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualityProfile {
    /// Stable profile identifier (e.g., `"split-299+140"`, `"audio-mp3-251"`).
    pub id: String,
    /// User-facing quality label (e.g., `"2160p60 4K"`, `"1080p60"`, `"Audio MP3"`).
    pub label: String,
    /// Target output container extension (e.g., `"mp4"`, `"mkv"`, `"m4a"`, `"opus"`, `"mp3"`).
    pub container_ext: String,
    /// Profile stream topology.
    pub kind: QualityProfileKind,
    /// Video vertical resolution in pixels, if applicable.
    pub height: Option<u32>,
    /// Video frame rate in fps, if applicable.
    pub fps: Option<f64>,
    /// Video stream source (for [`QualityProfileKind::SplitVideoAudio`] or [`QualityProfileKind::Progressive`]).
    pub video: Option<StreamSource>,
    /// Audio stream source (for [`QualityProfileKind::SplitVideoAudio`] or [`QualityProfileKind::AudioOnly`]).
    pub audio: Option<StreamSource>,
    /// Audio mux/transcode policy (`Copy` by default; `Mp3Best` for explicit `MP3` selection).
    pub audio_transcode: AudioTranscodeTarget,
    /// Combined exact or estimated total byte size across participating tracks.
    pub total_size_bytes: Option<u64>,
    /// `true` if any component track size was estimated rather than exact.
    pub is_estimated_size: bool,
}

impl QualityProfile {
    /// Returns `true` when this profile requires running `FFmpeg` (split mux, `MP3` transcode,
    /// container-converting `AudioOnly` `.opus` remux from `WebM`/`MP4`, or embedding chapters/subtitles — `C3-039`).
    #[must_use]
    pub fn requires_muxing(&self, embed_chapters: bool, embed_subtitles: bool) -> bool {
        let opus_remux_required = matches!(self.kind, QualityProfileKind::AudioOnly)
            && self.container_ext.eq_ignore_ascii_case("opus")
            && self.audio.as_ref().is_some_and(|a| {
                !a.ext.eq_ignore_ascii_case("opus") && !a.ext.eq_ignore_ascii_case("ogg")
            });
        matches!(self.kind, QualityProfileKind::SplitVideoAudio)
            || matches!(self.audio_transcode, AudioTranscodeTarget::Mp3Best)
            || opus_remux_required
            || embed_chapters
            || embed_subtitles
    }
}

/// Single entry resolved from a playlist URL (`--flat-playlist`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaylistEntry {
    /// 1-based position inside the playlist.
    pub index: usize,
    /// Upstream entry identifier.
    pub id: String,
    /// Raw entry title.
    pub title: String,
    /// Safe filename stem sanitized via [`vortex_domain::FilenameSanitizer`].
    pub sanitized_title: String,
    /// Validated `http`/`https` watch URL.
    pub url: String,
    /// Optional entry duration in seconds.
    pub duration_secs: Option<f64>,
    /// Optional channel/uploader name.
    pub uploader: Option<String>,
    /// Optional validated `http`/`https` thumbnail URL (`C3-038`).
    #[serde(default)]
    pub thumbnail_url: Option<String>,
}

/// Fully parsed single-video metadata and selectable quality catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedVideo {
    /// Upstream video identifier.
    pub id: String,
    /// Validated source webpage URL.
    pub source_url: String,
    /// Original display title.
    pub title: String,
    /// Filename-safe sanitized title produced by [`vortex_domain::FilenameSanitizer`].
    pub sanitized_title: String,
    /// Video duration in seconds, if known.
    pub duration_secs: Option<f64>,
    /// Channel or uploader name, if known.
    pub uploader: Option<String>,
    /// Validated `http`/`https` thumbnail URL, if available.
    pub thumbnail_url: Option<String>,
    /// Parsed chapter markers ordered by start time.
    pub chapters: Vec<MediaChapter>,
    /// Available text subtitle tracks (`en` and `ar` manual tracks prioritized first).
    pub subtitles: Vec<SubtitleTrack>,
    /// Ranked selectable video and audio quality profiles.
    pub profiles: Vec<QualityProfile>,
}

/// Parsed playlist metadata and validated member entries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPlaylist {
    /// Upstream playlist identifier.
    pub id: String,
    /// Validated playlist URL.
    pub source_url: String,
    /// Original playlist title.
    pub title: String,
    /// Filename-safe sanitized playlist title.
    pub sanitized_title: String,
    /// Playlist owner or channel name, if known.
    pub uploader: Option<String>,
    /// Validated playlist items.
    pub entries: Vec<PlaylistEntry>,
}

/// Top-level media resolution outcome produced by [`crate::YtDlpResolver`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ResolvedMedia {
    /// Single video with full quality catalog, chapters, and subtitles.
    Video(Box<ResolvedVideo>),
    /// Playlist containing individual resolvable entries.
    Playlist(Box<ResolvedPlaylist>),
}

/// Returns `true` if `s` contains CR, LF, NUL, Unicode line separators, or any control char (`TH-19`).
#[must_use]
pub(crate) fn contains_ctl_or_crlf(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c, '\r' | '\n' | '\0' | '\u{0085}' | '\u{2028}' | '\u{2029}') || c.is_control()
    })
}

/// Validates an RFC 9110 `tchar` HTTP header name, rejecting leading `-` (`TH-19`, `C3-032`).
#[must_use]
pub(crate) fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HTTP_HEADER_NAME_BYTES
        && !name.starts_with('-')
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Returns `true` for hop-by-hop or secret-bearing headers that MUST NOT be passed on CLI (`C3-032`).
#[must_use]
pub(crate) fn is_forbidden_cli_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "cookie"
            | "proxy-authorization"
            | "keep-alive"
            | "te"
            | "upgrade"
    )
}

/// Returns `true` for managed transport/auth headers stripped by [`dedup_media_request_headers`] (`C3-039`).
#[must_use]
pub(crate) fn is_managed_media_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "user-agent"
            | "referer"
            | "cookie"
            | "authorization"
            | "proxy-authorization"
            | "range"
            | "host"
            | "accept-encoding"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "upgrade"
    )
}

/// Strips managed/hop-by-hop colliding headers and deduplicates case-insensitively (`C3-039`).
#[must_use]
pub fn dedup_media_request_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut seen_lower = std::collections::BTreeSet::new();
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let trimmed_k = k.trim();
        let trimmed_v = v.trim();
        if !is_valid_http_header_name(trimmed_k)
            || is_managed_media_header(trimmed_k)
            || trimmed_v.len() > MAX_HTTP_HEADER_VALUE_BYTES
            || contains_ctl_or_crlf(trimmed_k)
            || contains_ctl_or_crlf(trimmed_v)
        {
            continue;
        }
        let lower = trimmed_k.to_ascii_lowercase();
        if seen_lower.insert(lower) {
            out.insert(trimmed_k.to_owned(), trimmed_v.to_owned());
        }
    }
    out
}

/// Validates and normalizes a `BCP-47` subtitle language tag to strictly `[A-Za-z0-9-]{1,16}`
/// (preserving `"und"` verbatim and rejecting path traversal or control characters — `C3-038`, `C3-039`).
#[must_use]
pub fn sanitize_subtitle_lang_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 16
        || contains_ctl_or_crlf(trimmed)
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return None;
    }
    let normalized = trimmed.replace('_', "-");
    if normalized.starts_with('-')
        || normalized.ends_with('-')
        || normalized.contains("--")
        || !normalized
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(normalized)
}

//! Hexagonal Media Engine Port (`MediaEnginePort` — Level 2, `P2-T09`).
//!
//! Isolates `vortex-application` and `vortex-ipc` from Level 3 `vortex-media` (`ADR-020`),
//! supporting page/manifest inspection (`yt-dlp` hybrid + native `HLS`/`DASH`) and quality
//! profile download dispatch with zeroized `SecretString` browser credentials (`TH-28`).

use std::fmt;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::AppResult;

/// Classification of a detected or resolved media stream/page source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaSourceKind {
    /// Native `HLS` playlist (`.m3u8`).
    Hls,
    /// Native `MPEG-DASH` manifest (`.mpd`).
    Dash,
    /// `YouTube` watch/shorts or general supported video webpage.
    Youtube,
    /// Multi-item playlist webpage.
    Playlist,
    /// Direct progressive `video/*` or `audio/*` HTTP(S) stream.
    Direct,
}

impl MediaSourceKind {
    /// Canonical lowercase wire slug (`"hls"`, `"dash"`, `"youtube"`, `"playlist"`, `"direct"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hls => "hls",
            Self::Dash => "dash",
            Self::Youtube => "youtube",
            Self::Playlist => "playlist",
            Self::Direct => "direct",
        }
    }

    /// Parses a canonical wire slug into [`Self`].
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hls" => Some(Self::Hls),
            "dash" => Some(Self::Dash),
            "youtube" => Some(Self::Youtube),
            "playlist" => Some(Self::Playlist),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

/// Request command for inspecting a detected page or manifest URL (`media.inspect`).
#[derive(Clone, Default)]
pub struct MediaInspectCommand {
    /// Originating browser tab URL, if available.
    pub page_url: Option<String>,
    /// Target media page, manifest (`.m3u8`/`.mpd`), or direct stream URL (`http`/`https`).
    pub media_url: String,
    /// Optional sanitized `Referer` header URL.
    pub referrer: Option<String>,
    /// Optional browser `User-Agent` string.
    pub user_agent: Option<String>,
    /// Merged normal + CHIPS cookies wrapped immediately in [`SecretString`] (`TH-28`).
    pub cookies: Option<SecretString>,
    /// Optional CHIPS `partitionKey.topLevelSite` origin.
    pub top_level_site: Option<String>,
    /// Whether the target URL should be inspected as a playlist.
    pub is_playlist: bool,
    /// Optional source classification hint from the browser detector.
    pub media_kind: Option<MediaSourceKind>,
}

impl fmt::Debug for MediaInspectCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaInspectCommand")
            .field("has_page_url", &self.page_url.is_some())
            .field("has_referrer", &self.referrer.is_some())
            .field("has_user_agent", &self.user_agent.is_some())
            .field("has_cookies", &self.cookies.is_some())
            .field("is_playlist", &self.is_playlist)
            .field("media_kind", &self.media_kind)
            .finish_non_exhaustive()
    }
}

/// Selectable quality profile returned by [`MediaEnginePort::inspect_media`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaStreamOptionDto {
    /// Stable profile identifier passed back in `media.download` (`format_id`).
    pub format_id: String,
    /// Human-readable quality label (e.g., `"2160p60 4K"`, `"1080p60"`, `"Audio MP3"`).
    pub label: String,
    /// Target output container extension (e.g., `"mp4"`, `"mkv"`, `"mp3"`, `"m4a"`).
    pub container: String,
    /// Exact or estimated output byte size, if known.
    pub approx_size_bytes: Option<u64>,
    /// `true` for audio-only profiles (`MP3` / `M4A` / `Opus`).
    pub audio_only: bool,
    /// Vertical video resolution in pixels, if applicable.
    pub height: Option<u32>,
    /// Rounded video frame rate in fps, if applicable.
    pub fps: Option<u32>,
}

/// Selectable subtitle track returned by [`MediaEnginePort::inspect_media`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSubtitleOptionDto {
    /// Normalized `BCP-47`/`ISO` language tag (e.g., `"en"`, `"ar"`).
    pub language: String,
    /// Display name for the subtitle track.
    pub label: String,
    /// `true` when sourced from automatic captions rather than manual subtitles.
    pub is_auto_generated: bool,
}

/// Full inspection catalog returned to the Extension / UI (`media.inspectResp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInspectResultDto {
    /// Originating page URL.
    pub page_url: String,
    /// Inspected media/manifest URL.
    pub media_url: String,
    /// Sanitized display title.
    pub title: String,
    /// Total duration in seconds, if known.
    pub duration_secs: Option<u64>,
    /// Channel or uploader name, if known.
    pub uploader: Option<String>,
    /// Validated `http`/`https` thumbnail URL, if available.
    pub thumbnail_url: Option<String>,
    /// `true` when inspected target is a multi-entry playlist.
    pub is_playlist: bool,
    /// Number of playlist items when `is_playlist == true` (`0` otherwise).
    pub playlist_count: u32,
    /// Ranked selectable video and audio quality profiles.
    pub options: Vec<MediaStreamOptionDto>,
    /// Available text subtitle tracks (`en` and `ar` prioritized).
    pub subtitles: Vec<MediaSubtitleOptionDto>,
    /// Resolved media pipeline classification.
    pub resolved_kind: MediaSourceKind,
}

/// Command to dispatch a user-selected quality profile download (`media.download`).
#[derive(Clone, Default)]
pub struct MediaDownloadDispatchCommand {
    /// Originating browser tab URL, if available.
    pub page_url: Option<String>,
    /// Target media page, manifest, or direct stream URL (`http`/`https`).
    pub media_url: String,
    /// Selected [`MediaStreamOptionDto::format_id`] (or `"best"`).
    pub format_id: String,
    /// Requested subtitle language tags (e.g., `["en", "ar"]`).
    pub subtitle_langs: Vec<String>,
    /// Optional sanitized `Referer` header URL.
    pub referrer: Option<String>,
    /// Optional browser `User-Agent` string.
    pub user_agent: Option<String>,
    /// Merged normal + CHIPS cookies wrapped immediately in [`SecretString`] (`TH-28`).
    pub cookies: Option<SecretString>,
    /// Optional CHIPS `partitionKey.topLevelSite` origin.
    pub top_level_site: Option<String>,
    /// Whether dispatching a playlist download.
    pub is_playlist: bool,
    /// Optional preferred output title (sanitized before path join).
    pub title: Option<String>,
    /// Optional source classification hint.
    pub media_kind: Option<MediaSourceKind>,
    /// Target save directory resolved by [`crate::ApplicationService`].
    pub save_dir: PathBuf,
}

impl fmt::Debug for MediaDownloadDispatchCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaDownloadDispatchCommand")
            .field("format_id", &self.format_id)
            .field("subtitle_langs", &self.subtitle_langs)
            .field("has_cookies", &self.cookies.is_some())
            .field("is_playlist", &self.is_playlist)
            .field("media_kind", &self.media_kind)
            .field("save_dir", &self.save_dir)
            .finish_non_exhaustive()
    }
}

/// Immediate acknowledgement returned when a media download job is dispatched (`media.downloadAck`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDownloadDispatchAckDto {
    /// `UUIDv7` tracking identifier for the dispatched media download job.
    pub job_id: String,
    /// `true` when the job was accepted and queued/started.
    pub accepted: bool,
    /// Confirmed selected `format_id`.
    pub format_id: String,
    /// Sanitized title of the media item.
    pub title: String,
    /// Predicted sanitized output file path, if determined upfront.
    pub target_path: Option<String>,
}

/// Passive media-detected notice forwarded from the browser extension (`media.detected`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDetectedNoticeDto {
    /// Browser tab page URL.
    pub page_url: String,
    /// Detected media/manifest URL.
    pub media_url: String,
    /// Sanitized media or tab title.
    pub title: String,
    /// Observed MIME type, if available.
    pub mime_type: String,
    /// Detected media classification, if available.
    pub media_kind: Option<MediaSourceKind>,
    /// Observed direct stream byte length, if known.
    pub size_bytes: Option<u64>,
    /// Originating browser tab identifier, if provided.
    pub tab_id: Option<i32>,
}

/// Level 2 Hexagonal Port implemented by `vortex-media` (`VortexMediaEngineAdapter`) for
/// inspecting detected media URLs and dispatching quality profile downloads.
#[async_trait]
pub trait MediaEnginePort: Send + Sync {
    /// Inspects a detected video page, `HLS` (`.m3u8`), `DASH` (`.mpd`), or direct stream URL
    /// and returns selectable quality profiles, subtitles, title, and duration.
    async fn inspect_media(
        &self,
        cmd: MediaInspectCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaInspectResultDto>;

    /// Dispatches a user-selected quality profile download (with optional subtitles and browser
    /// auth context) to the media download pipeline.
    async fn dispatch_media_download(
        &self,
        cmd: MediaDownloadDispatchCommand,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadDispatchAckDto>;
}

//! Hexagonal Media Engine Port (`MediaEnginePort` — Level 2, `P2-T09`, `C1-073`, `C1-074`).
//!
//! Isolates `vortex-application` and `vortex-ipc` from Level 3 `vortex-media` (`ADR-020`),
//! supporting page/manifest inspection (`yt-dlp` hybrid + native `HLS`/`DASH`), playlist batch
//! dispatch DTOs (`BP03`), strict `OriginKey` credential pinning (`TH-28`), and redacted `Debug`.

use std::fmt;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vortex_domain::OriginKey;
use vortex_error::{SafeJsUint, TraceId};
use vortex_observability::{
    RedactedUrl, SecretString, redact_sensitive_text, sanitize_path_for_export,
};

use crate::AppResult;

/// Classification of a detected or resolved media stream/page source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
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

/// Canonical media format selection for single-video and playlist batch dispatch (`BP03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediaFormatChoice {
    /// Best available video+audio profile.
    BestVideo,
    /// Best video+audio profile capped at `max_height` vertical pixels (e.g., `2160`, `1080`, `720`).
    MaxHeight {
        /// Maximum vertical pixel height.
        max_height: u32,
    },
    /// Specific resolved profile identifier from [`MediaInspectResultDto::options`].
    FormatId {
        /// Exact [`MediaStreamOptionDto::format_id`].
        format_id: String,
    },
    /// Audio-only Opus profile (routes to `CategoryId::audio()`).
    AudioOnlyOpus,
    /// Audio-only M4A/AAC profile (routes to `CategoryId::audio()`).
    AudioOnlyM4a,
    /// High-quality MP3 audio profile (routes to `CategoryId::audio()`).
    Mp3Best,
}

impl MediaFormatChoice {
    /// Returns `true` for audio-only format selections routed to `Music/` (`C1-090`).
    #[must_use]
    pub const fn is_audio_only(&self) -> bool {
        matches!(
            self,
            Self::AudioOnlyOpus | Self::AudioOnlyM4a | Self::Mp3Best
        )
    }

    /// Converts this structured choice into a canonical `format_id` token (`C1-090`).
    #[must_use]
    pub fn to_format_id(&self) -> String {
        match self {
            Self::BestVideo => "best".to_owned(),
            Self::MaxHeight { max_height } => format!("best-{max_height}p"),
            Self::FormatId { format_id } => format_id.clone(),
            Self::AudioOnlyOpus => "audio-opus".to_owned(),
            Self::AudioOnlyM4a => "audio-m4a".to_owned(),
            Self::Mp3Best => "mp3-best".to_owned(),
        }
    }
}

/// Request command for inspecting a detected page or manifest URL (`media.inspect`).
#[derive(Clone)]
pub struct MediaInspectCommand {
    /// Originating browser tab URL, if available.
    pub page_url: Option<String>,
    /// Target media page, manifest (`.m3u8`/`.mpd`), or direct stream URL (`http`/`https`).
    pub media_url: String,
    /// Mandatory validated origin pin binding `cookies` strictly to the source origin (`TH-28` / `C1-074`).
    pub origin_key: OriginKey,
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
            .field("origin_key", &self.origin_key)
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
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaStreamOptionDto {
    /// Stable profile identifier passed back in `media.download` (`format_id`).
    pub format_id: String,
    /// Human-readable quality label (e.g., `"2160p60 4K"`, `"1080p60"`, `"Audio MP3"`).
    pub label: String,
    /// Target output container extension (e.g., `"mp4"`, `"mkv"`, `"mp3"`, `"m4a"`).
    pub container: String,
    /// Exact or estimated output byte size, if known.
    pub approx_size_bytes: Option<SafeJsUint>,
    /// `true` for audio-only profiles (`MP3` / `M4A` / `Opus`).
    pub audio_only: bool,
    /// Vertical video resolution in pixels, if applicable.
    pub height: Option<u32>,
    /// Rounded video frame rate in fps, if applicable.
    pub fps: Option<u32>,
}

/// Selectable subtitle track returned by [`MediaEnginePort::inspect_media`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaSubtitleOptionDto {
    /// Normalized `BCP-47`/`ISO` language tag (e.g., `"en"`, `"ar"`, `"und"`).
    pub language: String,
    /// Display name for the subtitle track.
    pub label: String,
    /// `true` when sourced from automatic captions rather than manual subtitles.
    pub is_auto_generated: bool,
}

/// Single playlist item surfaced during playlist inspection (`BP03 §3.2.1` / `C1-073`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaPlaylistEntryDto {
    /// 1-based position in the playlist.
    pub index: u32,
    /// Stable upstream video/entry identifier.
    pub entry_id: String,
    /// Sanitized display title.
    pub title: String,
    /// Entry duration in seconds, if known.
    pub duration_secs: Option<u32>,
    /// Redacted URL safe for UI display (`RedactedUrl`).
    pub display_url: String,
    /// Optional validated `http`/`https` thumbnail URL.
    pub thumbnail_url: Option<String>,
}

impl fmt::Debug for MediaPlaylistEntryDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaPlaylistEntryDto")
            .field("index", &self.index)
            .field("entry_id", &self.entry_id)
            .field("title", &redact_sensitive_text(&self.title))
            .field("duration_secs", &self.duration_secs)
            .field("display_url", &RedactedUrl::parse(&self.display_url))
            .field(
                "thumbnail_url",
                &self.thumbnail_url.as_deref().map(RedactedUrl::parse),
            )
            .finish()
    }
}

/// Batch playlist dispatch payload (`<= 500` items — `BP03 §3.2.1` / `C1-073`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaBatchDispatchRequestDto {
    /// Target playlist URL (`http`/`https`).
    pub source_url: String,
    /// Selected 1-based playlist entry indices (capped at `<= 500` items).
    pub selected_indices: Vec<u32>,
    /// Chosen video/audio format policy applied to selected entries.
    pub format_choice: MediaFormatChoice,
    /// Requested subtitle language tags (`"und"` and `BCP-47` tags preserved).
    pub subtitle_languages: Vec<String>,
    /// Optional user-chosen save directory path.
    pub save_dir: Option<String>,
    /// Optional target queue identifier.
    pub queue_id: Option<String>,
}

impl fmt::Debug for MediaBatchDispatchRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaBatchDispatchRequestDto")
            .field("source_url", &RedactedUrl::parse(&self.source_url))
            .field("selected_indices_len", &self.selected_indices.len())
            .field("format_choice", &self.format_choice)
            .field("subtitle_languages", &self.subtitle_languages)
            .field(
                "save_dir",
                &self
                    .save_dir
                    .as_deref()
                    .map(|p| sanitize_path_for_export(p, None)),
            )
            .field("queue_id", &self.queue_id)
            .finish()
    }
}

/// Full inspection catalog returned to the Extension / UI (`media.inspectResp`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct MediaInspectResultDto {
    /// Originating page URL.
    pub page_url: String,
    /// Inspected media/manifest URL.
    pub media_url: String,
    /// Sanitized display title.
    pub title: String,
    /// Total duration in seconds, if known.
    pub duration_secs: Option<SafeJsUint>,
    /// Channel or uploader name, if known.
    pub uploader: Option<String>,
    /// Validated `http`/`https` thumbnail URL, if available.
    pub thumbnail_url: Option<String>,
    /// `true` when inspected target is a multi-entry playlist.
    pub is_playlist: bool,
    /// Number of playlist items when `is_playlist == true` (`0` otherwise).
    pub playlist_count: u32,
    /// Optional playlist title when `is_playlist == true`.
    pub playlist_title: Option<String>,
    /// Resolved playlist entries when `is_playlist == true` (empty for single videos).
    pub playlist_entries: Vec<MediaPlaylistEntryDto>,
    /// Ranked selectable video and audio quality profiles.
    pub options: Vec<MediaStreamOptionDto>,
    /// Available text subtitle tracks (`en` and `ar` prioritized).
    pub subtitles: Vec<MediaSubtitleOptionDto>,
    /// Resolved media pipeline classification.
    pub resolved_kind: MediaSourceKind,
}

impl fmt::Debug for MediaInspectResultDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaInspectResultDto")
            .field("page_url", &RedactedUrl::parse(&self.page_url))
            .field("media_url", &RedactedUrl::parse(&self.media_url))
            .field("title", &redact_sensitive_text(&self.title))
            .field("duration_secs", &self.duration_secs)
            .field(
                "uploader",
                &self.uploader.as_deref().map(redact_sensitive_text),
            )
            .field(
                "thumbnail_url",
                &self.thumbnail_url.as_deref().map(RedactedUrl::parse),
            )
            .field("is_playlist", &self.is_playlist)
            .field("playlist_count", &self.playlist_count)
            .field(
                "playlist_title",
                &self.playlist_title.as_deref().map(redact_sensitive_text),
            )
            .field("playlist_entries_len", &self.playlist_entries.len())
            .field("options_len", &self.options.len())
            .field("subtitles_len", &self.subtitles.len())
            .field("resolved_kind", &self.resolved_kind)
            .finish()
    }
}

/// Command to dispatch a user-selected quality profile download (`media.download`).
#[derive(Clone)]
pub struct MediaDownloadDispatchCommand {
    /// Originating browser tab URL, if available.
    pub page_url: Option<String>,
    /// Target media page, manifest, or direct stream URL (`http`/`https`).
    pub media_url: String,
    /// Mandatory validated origin pin binding `cookies` strictly to the source origin (`TH-28` / `C1-074`).
    pub origin_key: OriginKey,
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
            .field("origin_key", &self.origin_key)
            .field("format_id", &self.format_id)
            .field("subtitle_langs", &self.subtitle_langs)
            .field("has_cookies", &self.cookies.is_some())
            .field("is_playlist", &self.is_playlist)
            .field("media_kind", &self.media_kind)
            .field(
                "save_dir",
                &sanitize_path_for_export(&self.save_dir.to_string_lossy(), None),
            )
            .finish_non_exhaustive()
    }
}

/// Immediate acknowledgement returned when a media download job is dispatched (`media.downloadAck`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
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

impl fmt::Debug for MediaDownloadDispatchAckDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaDownloadDispatchAckDto")
            .field("job_id", &self.job_id)
            .field("accepted", &self.accepted)
            .field("format_id", &redact_sensitive_text(&self.format_id))
            .field("title", &redact_sensitive_text(&self.title))
            .field(
                "target_path",
                &self
                    .target_path
                    .as_deref()
                    .map(|p| redact_sensitive_text(&sanitize_path_for_export(p, None))),
            )
            .finish()
    }
}

/// Passive media-detected notice forwarded from the browser extension (`media.detected`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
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
    pub size_bytes: Option<SafeJsUint>,
    /// Originating browser tab identifier, if provided.
    pub tab_id: Option<i32>,
}

impl fmt::Debug for MediaDetectedNoticeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaDetectedNoticeDto")
            .field("page_url", &RedactedUrl::parse(&self.page_url))
            .field("media_url", &RedactedUrl::parse(&self.media_url))
            .field("title", &redact_sensitive_text(&self.title))
            .field("mime_type", &self.mime_type)
            .field("media_kind", &self.media_kind)
            .field("size_bytes", &self.size_bytes)
            .field("tab_id", &self.tab_id)
            .finish()
    }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn media_source_kind_format_choice_and_redacted_debug_invariants() {
        assert_eq!(
            MediaSourceKind::from_wire(" HLS "),
            Some(MediaSourceKind::Hls)
        );
        assert_eq!(
            MediaSourceKind::from_wire("dash"),
            Some(MediaSourceKind::Dash)
        );
        assert_eq!(
            MediaSourceKind::from_wire("youtube"),
            Some(MediaSourceKind::Youtube)
        );
        assert_eq!(MediaSourceKind::from_wire("unknown"), None);
        assert!(MediaFormatChoice::AudioOnlyOpus.is_audio_only());
        assert!(!MediaFormatChoice::BestVideo.is_audio_only());
        assert_eq!(
            MediaFormatChoice::MaxHeight { max_height: 1080 }.to_format_id(),
            "best-1080p"
        );

        let notice = MediaDetectedNoticeDto {
            page_url: "https://video.example.com/watch?token=PAGE_TOK".to_owned(),
            media_url: "https://cdn.example.com/index.m3u8?sig=MEDIA_SIG".to_owned(),
            title: "Sample".to_owned(),
            mime_type: "application/vnd.apple.mpegurl".to_owned(),
            media_kind: Some(MediaSourceKind::Hls),
            size_bytes: None,
            tab_id: Some(1),
        };
        let dbg = format!("{notice:?}");
        assert!(!dbg.contains("PAGE_TOK"));
        assert!(!dbg.contains("MEDIA_SIG"));

        let inspect_cmd = MediaInspectCommand {
            page_url: None,
            media_url: "https://video.example.com/v?token=CMD_TOK".to_owned(),
            origin_key: OriginKey::from_url("https://video.example.com/v").unwrap(),
            referrer: None,
            user_agent: None,
            cookies: Some(SecretString::from("SID=COOKIE_SECRET")),
            top_level_site: None,
            is_playlist: false,
            media_kind: None,
        };
        let cmd_dbg = format!("{inspect_cmd:?}");
        assert!(!cmd_dbg.contains("COOKIE_SECRET"));
        assert!(!cmd_dbg.contains("CMD_TOK"));
    }
}

//! Native `HLS` (`.m3u8`) master & `VOD` media playlist types and parser
//! (`P2-T08b`, `C3-043`, `C3-045`, `C3-054`, `C3-055`).

pub(crate) mod crypto;
mod playlist;
mod tags;

#[cfg(any(test, feature = "test-utils"))]
pub use crypto::{decrypt_aes128_cbc, decrypt_aes128_cbc_in_place, resolve_hls_iv};
pub use playlist::parse_hls_playlist;

/// Maximum accepted `HLS` / `DASH` manifest payload size (`4 MiB` — `TH-27`).
pub const MAX_STREAM_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum segments accepted in a single `HLS` track (`20,000` — `DoS` cap).
pub const MAX_STREAM_SEGMENTS: usize = 20_000;

/// Maximum variant or rendition entries accepted in an `HLS` master playlist.
pub(crate) const MAX_HLS_VARIANTS: usize = 1_024;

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
        /// Optional explicit 16-byte `IV`; when `None`, use `resolve_hls_iv` with media sequence.
        iv: Option<[u8; crypto::HLS_AES128_IV_LEN]>,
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
    /// Discontinuity epoch incremented on every `#EXT-X-DISCONTINUITY` tag (`C3-045`).
    pub discontinuity_epoch: u32,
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

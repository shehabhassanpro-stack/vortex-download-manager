//! Vortex Level 3 Media Toolchain Manager, `YouTube` Hybrid Pipeline & Native `HLS`/`DASH` Engine (`P2-T07` & `P2-T08`).
//!
//! Provides:
//! - On-demand, cryptographically verified installation and pre-execution integrity re-verification
//!   of external media sidecar binaries (`yt-dlp` and GPLv3-only `ffmpeg-min`) under
//!   `%LOCALAPPDATA%\Vortex\toolchains\` (`P2-T07`);
//! - Hardened, shell-free `yt-dlp` metadata & playlist extraction with `TH-19` argument-injection
//!   guards, `TH-28`/`TH-31` RAII zero-leak ephemeral Netscape cookies, bounded stdout/stderr, and
//!   strict `ADR-011` `DRM` rejection (`VTX-SEC-002`) (`P2-T08a`);
//! - Pre-flight `2x` disk space reservation (`VTX-DISK-001`), parallel `9 MiB`-capped range
//!   downloads bypassing `googlevideo.com` throttling, and atomic `FFmpeg` stream-copy / `MP3`
//!   muxing (`P2-T08a`);
//! - Native, bounded `HLS` (`.m3u8`) and `MPEG-DASH` (`.mpd`) parsers with in-memory `AES-128-CBC`
//!   segment decryption (`Zeroizing<[u8; 16]>`), `VTX-SEC-002` `DRM` guards, bounded parallel
//!   segment assembly (`1..=8` workers), and atomic `FFmpeg -c copy` muxing (`P2-T08b`).

#![forbid(unsafe_code)]

pub mod catalog;
pub mod cookies;
pub mod dash;
mod dash_segments;
mod dash_xml;
pub mod hls;
mod hls_crypto;
pub mod manifest;
pub mod models;
pub mod muxer;
pub mod orchestrator;
pub mod port_adapter;
mod port_mapping;
pub mod segment_fetcher;
pub mod stream_catalog;
mod streaming;
pub mod toolchain;
mod track_transfer;
pub mod ytdlp;

pub use catalog::parse_ytdlp_json;
pub use cookies::{EphemeralCookieFile, cookie_header_to_netscape};
pub use dash::{
    DashAdaptationSet, DashByteRange, DashManifest, DashMediaKind, DashPeriod, DashRepresentation,
    DashSegment, MAX_DASH_REPRESENTATIONS, MAX_DASH_XML_DEPTH, MAX_DASH_XML_NODES, parse_dash_mpd,
    parse_iso8601_duration_secs,
};
pub use hls::{
    HLS_AES128_IV_LEN, HLS_AES128_KEY_LEN, HlsByteRange, HlsEncryption, HlsInitSegment,
    HlsMasterPlaylist, HlsMediaPlaylist, HlsPlaylist, HlsRendition, HlsRenditionKind, HlsSegment,
    HlsVariant, MAX_HLS_VARIANTS, MAX_STREAM_MANIFEST_BYTES, MAX_STREAM_SEGMENTS,
    decrypt_aes128_cbc, parse_hls_playlist, resolve_hls_iv,
};
pub use manifest::{
    ALLOWED_ARTIFACT_LICENSES, ArtifactSpec, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_HEX_LEN,
    ED25519_SIGNATURE_LEN, MAX_ARTIFACT_SIZE_BYTES, MAX_MANIFEST_BYTES,
    TARGET_AARCH64_WINDOWS_MSVC, TARGET_X86_64_WINDOWS_MSVC, TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
    TargetToolchains, ToolchainManifest, current_target_triple, verify_and_parse_manifest,
    verify_detached_ed25519_signature,
};
pub use models::{
    AudioTranscodeTarget, MediaAuthContext, MediaChapter, PlaylistEntry, QualityProfile,
    QualityProfileKind, ResolvedMedia, ResolvedPlaylist, ResolvedVideo, StreamSource,
    SubtitleTrack, YOUTUBE_RANGE_LEASE_CAP_BYTES,
};
pub use muxer::{
    FFMPEG_DEFAULT_TIMEOUT_SECS, FFMPEG_MAX_STDERR_BYTES, FfmpegMuxer, LocalSubtitleInput,
    MuxConfig, MuxOutput, MuxRequest, render_ffmetadata_chapters,
};
pub use orchestrator::{
    DEFAULT_WORKERS_PER_MEDIA_TRACK, MEDIA_MUX_SAFETY_FLOOR_BYTES, MediaDownloadOrchestrator,
    MediaDownloadRequest, MediaDownloadResult, MediaOrchestratorConfig, required_media_disk_bytes,
};
pub use port_adapter::VortexMediaEngineAdapter;
pub use segment_fetcher::{
    AesKeyCache, DEFAULT_SEGMENT_CONCURRENCY, MAX_SEGMENT_CONCURRENCY, MAX_SINGLE_SEGMENT_BYTES,
    MIN_SEGMENT_CONCURRENCY, SegmentTrackJob, download_segmented_track,
};
pub use stream_catalog::{
    ResolvedStreamManifest, SegmentByteRange, SegmentEncryption, SegmentSpec,
    StreamDownloadRequest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
    StreamTrackSource, TrackSegmentPlan,
};
pub use toolchain::{
    FFMPEG_MIN_TOOL_NAME, InstalledTool, InstalledToolchains, MediaToolchainConfig,
    MediaToolchainManager, ToolchainStatus, YT_DLP_TOOL_NAME, default_toolchains_root,
};
pub use ytdlp::{
    ResolveMode, YTDLP_DEFAULT_TIMEOUT_SECS, YTDLP_MAX_STDERR_BYTES,
    YTDLP_PLAYLIST_MAX_STDOUT_BYTES, YTDLP_SINGLE_VIDEO_MAX_STDOUT_BYTES,
    YTDLP_SOCKET_TIMEOUT_SECS, YtDlpConfig, YtDlpResolver, validate_ytdlp_target_url,
};

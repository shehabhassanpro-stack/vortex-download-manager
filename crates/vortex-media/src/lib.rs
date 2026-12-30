//! Vortex Level 3 Media Toolchain Manager, `YouTube` Hybrid Pipeline & Native `HLS`/`DASH` Engine (`P2-T07` & `P2-T08`).
//!
//! Provides:
//! - On-demand, cryptographically verified installation and pre-execution integrity re-verification
//!   of external media sidecar binaries (`yt-dlp` and GPLv3-only `ffmpeg-min`) under
//!   `%LOCALAPPDATA%\Vortex\toolchains\` (`P2-T07`, `C3-028`..`C3-030`, `C3-035`);
//! - Hardened, shell-free `yt-dlp` metadata & playlist extraction with `TH-19` argument-injection
//!   guards, `TH-26` pre-spawn SSRF guards, Win32 Job-Object process-tree containment, `TH-28`/`TH-31`
//!   RAII handle-wiped ephemeral Netscape cookies, bounded stdout/stderr, and strict `ADR-011` `DRM`
//!   rejection (`VTX-SEC-002`) (`P2-T08a`, `C3-032`..`C3-034`);
//! - Pre-flight `2x` disk space reservation (`VTX-DISK-001`), parallel `9 MiB`-capped range
//!   downloads bypassing `googlevideo.com` throttling, and atomic `FFmpeg` stream-copy / `MP3`
//!   muxing (`P2-T08a`);
//! - Native, bounded `HLS` (`.m3u8`) and lazy `u128` `MPEG-DASH` (`.mpd`) parsers with origin-pinned
//!   credentials, anti-downgrade (`https -> http`) defense, fail-closed `ADR-011` `DRM` guards,
//!   bounded `32 MiB` windowed segment assembly with `spawn_blocking` in-place `AES-128-CBC`
//!   decryption, `.ckpt` bitset resume, and atomic `FFmpeg -c copy` muxing (`P2-T08b`, `C3-043`..`C3-048`).

#![forbid(unsafe_code)]

mod catalog;
mod cookies;
mod dash;
mod fs_guard;
mod hls;
mod lru_map;
mod manifest;
mod media_paths;
mod models;
mod muxer;
mod orchestrator;
mod port_adapter;
mod segment_fetcher;
mod stream_catalog;
mod supervisor_bridge;
mod supervisor_control;
mod supervisor_runner;
mod toolchain;
mod track_transfer;
mod trust_state;
mod ytdlp;

// Curated production public API surface (`BP05 §2.5.4`, `C3-042`, `C3-055`).
pub use dash::{DashAddressingPlan, DashManifest, parse_dash_mpd};
pub use manifest::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains,
    ToolchainManifest, current_target_triple, is_all_zero_public_key,
};
pub use models::{
    AudioTranscodeTarget, MediaAuthContext, MediaChapter, PlaylistEntry, QualityProfile,
    QualityProfileKind, ResolvedMedia, ResolvedPlaylist, ResolvedVideo, StreamSource,
    SubtitleTrack,
};
pub use muxer::{LocalSubtitleInput, MuxConfig};
pub use orchestrator::{
    MediaDownloadOrchestrator, MediaDownloadRequest, MediaDownloadResult, MediaOrchestratorConfig,
};
pub use port_adapter::{
    ALLOWED_DIRECT_MEDIA_EXTENSIONS, MAX_PLAYLIST_BATCH_ITEMS, VortexMediaEngineAdapter,
    is_direct_media_ext, resolved_playlist_to_dto, select_stream_subtitles, select_video_subtitles,
    validate_direct_media_ext,
};
pub use stream_catalog::{
    MultiPeriodTrackPlan, ResolvedStreamManifest, SegmentByteRange, SegmentEncryption, SegmentSpec,
    StreamDownloadRequest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
    StreamTrackSource, TrackSegmentPlan,
};
pub use supervisor_bridge::{DEFAULT_MAX_CONCURRENT_MEDIA_JOBS, MediaJobSupervisor};
pub use supervisor_control::MediaAwareEngineControl;
pub use toolchain::{
    InstalledTool, InstalledToolchains, MediaToolchainConfig, MediaToolchainManager, RequiredTool,
    ToolchainStatus,
};
pub use ytdlp::{ResolveMode, YtDlpConfig, YtDlpResolver};

// Test-only & integration-harness surface gated behind `test-utils` (`C3-042`, `C3-055`).
#[cfg(any(test, feature = "test-utils"))]
pub use catalog::parse_ytdlp_json;
#[cfg(any(test, feature = "test-utils"))]
pub use cookies::{EphemeralCookieFile, cookie_header_to_netscape, purge_orphaned_cookie_files};
#[cfg(any(test, feature = "test-utils"))]
pub use dash::DashLazyTemplateCursor;
#[cfg(any(test, feature = "test-utils"))]
pub use hls::{
    HlsPlaylist, MAX_STREAM_MANIFEST_BYTES, MAX_STREAM_SEGMENTS, decrypt_aes128_cbc,
    decrypt_aes128_cbc_in_place, parse_hls_playlist, resolve_hls_iv,
};
#[cfg(any(test, feature = "test-utils"))]
pub use manifest::verify_detached_ed25519_signature;
#[cfg(any(test, feature = "test-utils"))]
pub use models::{
    YOUTUBE_RANGE_LEASE_CAP_BYTES, dedup_media_request_headers, sanitize_subtitle_lang_tag,
};
#[cfg(any(test, feature = "test-utils"))]
pub use muxer::{
    FfmpegMuxer, MuxOutput, MuxRequest, normalize_segmented_webvtt_chunk,
    select_subtitle_codec_for_container,
};
#[cfg(any(test, feature = "test-utils"))]
pub use orchestrator::{
    MEDIA_MUX_SAFETY_FLOOR_BYTES, SpaceReservationGuard, required_media_disk_bytes,
};
#[cfg(any(test, feature = "test-utils"))]
pub use segment_fetcher::{AesKeyCache, SegmentTrackJob, download_segmented_track};
#[cfg(any(test, feature = "test-utils"))]
pub use stream_catalog::{sniff_container_ext, sniff_container_from_magic};
#[cfg(any(test, feature = "test-utils"))]
pub use toolchain::default_toolchains_root;
#[cfg(any(test, feature = "test-utils"))]
pub use ytdlp::HostResolverFn;

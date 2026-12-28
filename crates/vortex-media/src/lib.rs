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

pub mod catalog;
mod catalog_profiles;
pub mod cookies;
pub mod dash;
mod dash_multiperiod;
mod dash_resolve;
mod dash_segments;
mod dash_xml;
pub mod fs_guard;
pub mod hls;
mod hls_crypto;
mod hls_tags;
mod inspection_cache;
pub mod lru_map;
pub mod manifest;
pub mod models;
pub mod muxer;
mod muxer_args;
mod muxer_process;
mod muxer_staging;
mod muxer_subtitles;
pub mod orchestrator;
mod orchestrator_space;
mod orchestrator_staging;
mod orchestrator_tracks;
mod playlist_dispatch;
pub mod port_adapter;
pub mod port_mapping;
mod segment_budget;
mod segment_checkpoint;
pub mod segment_fetcher;
mod segment_http;
mod segment_key_cache;
pub mod stream_catalog;
mod stream_plan;
mod streaming;
pub mod supervisor_bridge;
pub mod supervisor_control;
mod supervisor_runner;
pub mod toolchain;
mod toolchain_install;
mod toolchain_types;
mod toolchain_verify;
mod track_transfer;
mod track_transfer_ranges;
pub mod trust_state;
pub mod ytdlp;
mod ytdlp_process;

pub use catalog::parse_ytdlp_json;
pub use cookies::{
    EphemeralCookieFile, MAX_EPHEMERAL_COOKIE_BYTES, cookie_header_to_netscape,
    purge_orphaned_cookie_files,
};
pub use dash::{
    DashAdaptationSet, DashAddressingPlan, DashByteRange, DashLazyTemplateCursor, DashManifest,
    DashMediaKind, DashPeriod, DashRepresentation, DashSegment, DashSegmentIter, DashTimelineRun,
    MAX_DASH_PRINTF_WIDTH, MAX_DASH_REPRESENTATIONS, MAX_DASH_SEGMENTS_PER_REPRESENTATION,
    MAX_DASH_TOTAL_JOB_SEGMENTS, MAX_DASH_XML_DEPTH, MAX_DASH_XML_NODES, parse_dash_mpd,
    parse_iso8601_duration_ms, parse_iso8601_duration_secs,
};
pub use fs_guard::{
    open_verified_regular_file, validate_lexical_and_ancestors, validate_lexical_containment,
    validate_lexical_path,
};
pub use hls::{
    HLS_AES128_IV_LEN, HLS_AES128_KEY_LEN, HlsByteRange, HlsEncryption, HlsInitSegment,
    HlsMasterPlaylist, HlsMediaPlaylist, HlsPlaylist, HlsRendition, HlsRenditionKind, HlsSegment,
    HlsVariant, MAX_HLS_VARIANTS, MAX_STREAM_MANIFEST_BYTES, MAX_STREAM_SEGMENTS,
    decrypt_aes128_cbc, decrypt_aes128_cbc_in_place, parse_hls_playlist, resolve_hls_iv,
};
pub use lru_map::BoundedLruMap;
pub use manifest::{
    ALLOWED_ARTIFACT_LICENSES, ArtifactSpec, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_HEX_LEN,
    ED25519_SIGNATURE_LEN, MAX_ARTIFACT_SIZE_BYTES, MAX_MANIFEST_BYTES,
    TARGET_AARCH64_APPLE_DARWIN, TARGET_AARCH64_UNKNOWN_LINUX_GNU, TARGET_AARCH64_WINDOWS_MSVC,
    TARGET_X86_64_APPLE_DARWIN, TARGET_X86_64_UNKNOWN_LINUX_GNU, TARGET_X86_64_WINDOWS_MSVC,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest, current_target_triple,
    is_all_zero_public_key, verify_and_parse_manifest, verify_detached_ed25519_signature,
};
pub use models::{
    AudioTranscodeTarget, MediaAuthContext, MediaChapter, PlaylistEntry, QualityProfile,
    QualityProfileKind, ResolvedMedia, ResolvedPlaylist, ResolvedVideo, StreamSource,
    SubtitleTrack, YOUTUBE_RANGE_LEASE_CAP_BYTES, dedup_media_request_headers,
    sanitize_subtitle_lang_tag,
};
pub use muxer::{
    FFMPEG_DEFAULT_TIMEOUT_SECS, FFMPEG_MAX_STDERR_BYTES, FfmpegMuxer, LocalSubtitleInput,
    MuxConfig, MuxOutput, MuxRequest, normalize_segmented_webvtt_chunk, render_ffmetadata_chapters,
    select_subtitle_codec_for_container,
};
pub use orchestrator::{
    DEFAULT_WORKERS_PER_MEDIA_TRACK, DYNAMIC_SPACE_GROWTH_QUANTUM_BYTES,
    MEDIA_MUX_SAFETY_FLOOR_BYTES, MediaDownloadOrchestrator, MediaDownloadRequest,
    MediaDownloadResult, MediaOrchestratorConfig, SpaceReservationGuard,
    UNKNOWN_SIZE_INITIAL_RESERVE_BYTES, required_media_disk_bytes, sanitize_media_title,
};
pub use playlist_dispatch::MAX_PLAYLIST_BATCH_ITEMS;
pub use port_adapter::VortexMediaEngineAdapter;
pub use port_mapping::{
    ALLOWED_DIRECT_MEDIA_EXTENSIONS, is_direct_media_ext, resolved_playlist_to_dto,
    select_stream_subtitles, select_video_subtitles, validate_direct_media_ext,
};
pub use segment_fetcher::{
    AesKeyCache, DEFAULT_AES_KEY_CACHE_CAPACITY, DEFAULT_SEGMENT_CONCURRENCY,
    MAX_AES_KEY_CACHE_CAPACITY, MAX_SEGMENT_CONCURRENCY, MAX_SEGMENT_FETCH_ATTEMPTS,
    MAX_SINGLE_SEGMENT_BYTES, MEDIA_SEGMENT_WINDOW_BUDGET_BYTES, MIN_SEGMENT_CONCURRENCY,
    SegmentTrackJob, StreamFetchScope, download_segmented_track,
};
pub use stream_catalog::{
    MultiPeriodTrackPlan, ResolvedStreamManifest, SegmentByteRange, SegmentEncryption, SegmentSpec,
    StreamDownloadRequest, StreamManifestFormat, StreamProfile, StreamSubtitleOption,
    StreamTrackSource, TrackSegmentPlan, sniff_container_ext, sniff_container_from_magic,
};
pub use supervisor_bridge::{
    DEFAULT_MAX_CONCURRENT_MEDIA_JOBS, MEDIA_PROGRESS_TICK_MS, MediaJobSupervisor,
};
pub use supervisor_control::MediaAwareEngineControl;
pub use toolchain::{
    FFMPEG_MIN_TOOL_NAME, InstalledTool, InstalledToolchains, MediaToolchainConfig,
    MediaToolchainManager, RequiredTool, ToolchainStatus, YT_DLP_TOOL_NAME,
    default_toolchains_root,
};
pub use trust_state::{
    AuthenticatedToolchainBundle, MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, STATE_FILENAME,
};
pub use ytdlp::{
    HostResolverFn, ResolveMode, YTDLP_DEFAULT_TIMEOUT_SECS, YTDLP_MAX_STDERR_BYTES,
    YTDLP_PLAYLIST_MAX_STDOUT_BYTES, YTDLP_SINGLE_VIDEO_MAX_STDOUT_BYTES,
    YTDLP_SOCKET_TIMEOUT_SECS, YtDlpConfig, YtDlpResolver, validate_ytdlp_target_url,
};

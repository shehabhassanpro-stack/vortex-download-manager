//! 3-Stage Hybrid `YouTube` & General-Site Media Orchestrator (`P2-T08a`, `C3-049`..`C3-052`, `C3-039`).
//!
//! Coordinates:
//! 1. **Metadata Extraction:** Hardened [`YtDlpResolver`] (`VTX-SEC-001` / `VTX-SEC-002` DRM guard).
//! 2. **Dynamic `2x` Disk Space Guard & Parallel `9 MiB`-Capped Native Transfer:** Reserves
//!    `2 * (S_video + S_audio) + 256 MiB` (or grows in `64 MiB` quanta for unknown sizes) via
//!    [`SpaceReservationGuard`], staging tracks inside an isolated `.vortex_media_<id>/` folder.
//! 3. **Sandboxed Atomic Post-Processing:** Runs single-tool-verified [`FfmpegMuxer`] (`-c:s mov_text`,
//!    `-f opus`, `-protocol_whitelist file`) and commits without overwriting pre-existing files.

use std::path::PathBuf;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, FileSinkFactory};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{
    MediaAuthContext, MediaChapter, QualityProfile, QualityProfileKind, ResolvedMedia,
    SubtitleTrack,
};
use crate::muxer::{FfmpegMuxer, MuxConfig, MuxRequest};
pub use crate::orchestrator_space::{
    DYNAMIC_SPACE_GROWTH_QUANTUM_BYTES, SpaceReservationGuard, UNKNOWN_SIZE_INITIAL_RESERVE_BYTES,
};
pub use crate::orchestrator_staging::sanitize_media_title;
use crate::orchestrator_staging::{
    StagingCleanupGuard, commit_staged_file_no_overwrite_async, resolve_base_media_filename,
    sniff_staged_container_magic_async,
};
use crate::orchestrator_tracks::{DownloadedTracks, download_profile_tracks_concurrently};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::streaming::{
    StreamPipelineContext, download_stream_profile_impl, inspect_stream_manifest_impl,
};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp::{ResolveMode, YtDlpConfig, YtDlpResolver};

/// Mandatory free-space safety floor (`256 MiB`) added on top of the `2x` muxing headroom.
pub const MEDIA_MUX_SAFETY_FLOOR_BYTES: u64 = 256 * 1024 * 1024;

/// Default parallel bounded-range workers per individual video/audio track.
pub const DEFAULT_WORKERS_PER_MEDIA_TRACK: usize = 4;

/// Configuration for [`MediaDownloadOrchestrator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaOrchestratorConfig {
    /// Hardened `yt-dlp` resolver limits.
    pub ytdlp: YtDlpConfig,
    /// Atomic `FFmpeg` muxer limits.
    pub muxer: MuxConfig,
    /// Maximum concurrent `9 MiB`-capped range workers per track (`>= 1`).
    pub max_workers_per_track: usize,
    /// Minimum free disk reserve floor (`256 MiB` by default).
    pub safety_floor_bytes: u64,
}

impl Default for MediaOrchestratorConfig {
    fn default() -> Self {
        Self {
            ytdlp: YtDlpConfig::default(),
            muxer: MuxConfig::default(),
            max_workers_per_track: DEFAULT_WORKERS_PER_MEDIA_TRACK,
            safety_floor_bytes: MEDIA_MUX_SAFETY_FLOOR_BYTES,
        }
    }
}

/// Download & mux job specification submitted to [`MediaDownloadOrchestrator::download_profile`].
#[derive(Debug, Clone)]
pub struct MediaDownloadRequest {
    /// Video title used to build a sanitized destination filename when `output_filename` is `None`.
    pub video_title: String,
    /// User-selected quality profile (split video+audio, progressive, or audio-only).
    pub profile: QualityProfile,
    /// Selected subtitle tracks (`en`, `ar`, etc.) to download in parallel and embed.
    pub selected_subtitles: Vec<SubtitleTrack>,
    /// Chapter markers to embed into the muxed container via `FFMETADATA1`.
    pub chapters: Vec<MediaChapter>,
    /// Target output directory (also hosts isolated same-volume `.vortex_media_<id>/` staging).
    pub save_dir: PathBuf,
    /// Optional explicit output basename (validated strictly; never silently overwrites existing files).
    pub output_filename: Option<String>,
    /// Optional browser authentication context forwarded to stream fetches.
    pub auth: MediaAuthContext,
}

/// Completed output summary returned by [`MediaDownloadOrchestrator::download_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDownloadResult {
    /// Final committed media file path on disk.
    pub final_path: PathBuf,
    /// Verified final file byte length.
    pub final_size_bytes: u64,
    /// Selected [`QualityProfile::id`].
    pub profile_id: String,
    /// `true` when `FFmpeg` muxed or transcoded the final container.
    pub muxed_with_ffmpeg: bool,
    /// Exact number of embedded subtitle streams (`0` for `Mp3Best`).
    pub embedded_subtitles: usize,
    /// Exact number of embedded chapter markers (`0` for `Mp3Best`).
    pub embedded_chapters: usize,
}

/// Computes the total logical disk space bytes to reserve before starting a media job.
///
/// Split/muxed jobs require **`2 * (S_video + S_audio)`** (plus the `256 MiB` safety floor passed
/// to [`vortex_application::VolumeSpaceLedger::reserve`]) because temporary tracks and muxing
/// output coexist briefly during `ffmpeg`.
#[must_use]
pub fn required_media_disk_bytes(profile: &QualityProfile, requires_muxing: bool) -> u64 {
    let single_pass = estimated_single_pass_bytes(profile);
    if requires_muxing {
        single_pass.saturating_mul(2)
    } else {
        single_pass
    }
}

fn estimated_single_pass_bytes(profile: &QualityProfile) -> u64 {
    let video_bytes = profile
        .video
        .as_ref()
        .and_then(|v| v.filesize_bytes)
        .unwrap_or(0);
    let audio_bytes = profile
        .audio
        .as_ref()
        .and_then(|a| a.filesize_bytes)
        .unwrap_or(0);
    let summed = video_bytes.saturating_add(audio_bytes);
    if summed > 0 {
        summed
    } else {
        profile.total_size_bytes.unwrap_or(0)
    }
}

/// Coordinates Stage 1 (`yt-dlp` resolve), Stage 2 (`9 MiB`-capped parallel track transfers +
/// dynamic `2x` disk guard), and Stage 3 (sandboxed atomic `FFmpeg` muxing).
pub struct MediaDownloadOrchestrator {
    toolchain_manager: Arc<MediaToolchainManager>,
    byte_source: Arc<dyn ByteSource>,
    sink_factory: Arc<dyn FileSinkFactory>,
    resolver: YtDlpResolver,
    muxer: FfmpegMuxer,
    config: MediaOrchestratorConfig,
}

impl std::fmt::Debug for MediaDownloadOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaDownloadOrchestrator")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl MediaDownloadOrchestrator {
    /// Creates a new [`MediaDownloadOrchestrator`] wired to verified toolchains and native ports.
    #[must_use]
    pub fn new(
        toolchain_manager: Arc<MediaToolchainManager>,
        byte_source: Arc<dyn ByteSource>,
        sink_factory: Arc<dyn FileSinkFactory>,
        config: MediaOrchestratorConfig,
    ) -> Self {
        let resolver = YtDlpResolver::new(Arc::clone(&toolchain_manager), config.ytdlp);
        let muxer = FfmpegMuxer::new(Arc::clone(&toolchain_manager), config.muxer);
        Self {
            toolchain_manager,
            byte_source,
            sink_factory,
            resolver,
            muxer,
            config,
        }
    }

    /// Stage 1: Resolves a single video or playlist URL via hardened `yt-dlp` (`TH-19`, `VTX-SEC-002`).
    ///
    /// # Errors
    /// Propagates [`YtDlpResolver::resolve_url`] security, DRM, integrity, or network errors.
    pub async fn resolve_url(
        &self,
        toolchains: &InstalledToolchains,
        raw_url: &str,
        mode: ResolveMode,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedMedia> {
        self.resolver
            .resolve_url(toolchains, raw_url, mode, auth, cancel, trace_id)
            .await
    }

    /// Inspects a native `HLS` (`.m3u8`) or `MPEG-DASH` (`.mpd`) manifest (`<= 4 MiB`), enforcing
    /// `VTX-SEC-001` URL/bounds/live-stream guards and `VTX-SEC-002` `DRM` rejection (`P2-T08b`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-SEC-002`, `VTX-NET-005`, or transport errors.
    pub async fn inspect_stream_manifest(
        &self,
        manifest_url: &str,
        auth: &MediaAuthContext,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<ResolvedStreamManifest> {
        inspect_stream_manifest_impl(&self.byte_source, manifest_url, auth, cancel, trace_id).await
    }

    /// Downloads a selected `HLS` or `DASH` quality profile using bounded parallel segment workers
    /// (`1..=8`), in-memory `AES-128-CBC` decryption, dynamic `2x` disk reservation, and sandboxed
    /// atomic `FFmpeg` muxing (`P2-T08b`, `C3-049`, `C3-051`, `C3-052`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-SEC-002`, `VTX-DISK-001`, `VTX-INTG-001`, or transfer/mux errors.
    pub async fn download_stream_profile(
        &self,
        toolchains: &InstalledToolchains,
        request: StreamDownloadRequest,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadResult> {
        let ctx = StreamPipelineContext {
            toolchain_manager: &self.toolchain_manager,
            byte_source: &self.byte_source,
            sink_factory: &self.sink_factory,
            muxer: &self.muxer,
            safety_floor_bytes: self.config.safety_floor_bytes,
        };
        download_stream_profile_impl(&ctx, toolchains, request, cancel, trace_id).await
    }

    /// Stages 2 & 3: Enforces the upfront + dynamic `2x` disk space guard (`VTX-DISK-001`),
    /// downloads video, audio, and selected subtitle tracks concurrently with `9 MiB` range caps
    /// inside an isolated staging directory, and atomically commits without overwriting (`C3-049`..`C3-052`).
    ///
    /// # Errors
    /// - `VTX-DISK-001` / `VTX-DISK-005`: insufficient `2x` disk space or `FAT32` limit.
    /// - `VTX-SEC-001`: unsafe filename, non-HTTP(S) stream URL, or `TH-29` reparse point.
    /// - `VTX-INTG-001`: `ffmpeg` integrity failure or empty mux output.
    /// - `VTX-NET-*` / `VTX-DISK-*`: transfer, cancellation, or local I/O error.
    pub async fn download_profile(
        &self,
        toolchains: &InstalledToolchains,
        request: MediaDownloadRequest,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadResult> {
        let base_filename = resolve_base_media_filename(
            &request.video_title,
            &request.profile.container_ext,
            request.output_filename.as_deref(),
        )?;
        let initial_requires_muxing = request.profile.requires_muxing(
            !request.chapters.is_empty(),
            !request.selected_subtitles.is_empty(),
        );
        let single_pass_bytes = estimated_single_pass_bytes(&request.profile);

        // Upfront space check BEFORE creating staging dir or issuing network calls (`C3-052`).
        let space_guard = SpaceReservationGuard::reserve_initial_async(
            self.sink_factory.space_ledger(),
            request.save_dir.clone(),
            single_pass_bytes,
            self.config.safety_floor_bytes,
            initial_requires_muxing,
            trace_id,
        )
        .await?;

        // Single-tool `FfmpegOnly` verification ONCE upfront on `spawn_blocking` (`C3-049`).
        if initial_requires_muxing {
            self.toolchain_manager
                .verify_required_tool_async(toolchains, RequiredTool::FfmpegOnly, trace_id)
                .await?;
        }

        let staging =
            StagingCleanupGuard::create_isolated_async(request.save_dir.clone(), trace_id).await?;

        info!(
            trace_id = %trace_id,
            profile_id = %request.profile.id,
            kind = ?request.profile.kind,
            reserved_bytes = space_guard.reserved_bytes(),
            requires_muxing = initial_requires_muxing,
            subtitles = request.selected_subtitles.len(),
            "Starting parallel 9 MiB-capped media track downloads"
        );

        let downloaded = download_profile_tracks_concurrently(
            &self.byte_source,
            &self.sink_factory,
            &space_guard,
            staging.path(),
            &request,
            self.config.max_workers_per_track,
            cancel,
            trace_id,
        )
        .await?;

        let result = self
            .finalize_downloaded_tracks(
                toolchains,
                &request,
                downloaded,
                &staging,
                base_filename,
                initial_requires_muxing,
                cancel,
                trace_id,
            )
            .await;

        staging.cleanup_now().await;
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_downloaded_tracks(
        &self,
        toolchains: &InstalledToolchains,
        request: &MediaDownloadRequest,
        downloaded: DownloadedTracks,
        staging: &StagingCleanupGuard,
        base_filename: String,
        initial_requires_muxing: bool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadResult> {
        let force_opus_remux = !initial_requires_muxing
            && should_force_opus_remux_from_magic(&request.profile, &downloaded, trace_id).await?;
        if initial_requires_muxing || force_opus_remux {
            return self
                .mux_and_commit_profile(
                    toolchains,
                    request,
                    downloaded,
                    staging,
                    base_filename,
                    initial_requires_muxing,
                    cancel,
                    trace_id,
                )
                .await;
        }

        let single_path = downloaded
            .video_path
            .or(downloaded.audio_path)
            .ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Selected quality profile contains neither video nor audio stream",
                )
            })?;
        let (final_path, final_size_bytes) = commit_staged_file_no_overwrite_async(
            single_path,
            request.save_dir.clone(),
            base_filename,
            trace_id,
        )
        .await?;
        Ok(MediaDownloadResult {
            final_path,
            final_size_bytes,
            profile_id: request.profile.id.clone(),
            muxed_with_ffmpeg: false,
            embedded_subtitles: 0,
            embedded_chapters: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn mux_and_commit_profile(
        &self,
        toolchains: &InstalledToolchains,
        request: &MediaDownloadRequest,
        downloaded: DownloadedTracks,
        staging: &StagingCleanupGuard,
        base_filename: String,
        ffmpeg_preverified: bool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MediaDownloadResult> {
        let staged_mux_target = staging.path().join(&base_filename);
        let mux_req = MuxRequest {
            video_path: downloaded.video_path,
            audio_path: downloaded.audio_path,
            subtitles: downloaded.subtitles,
            chapters: request.chapters.clone(),
            audio_transcode: request.profile.audio_transcode,
            final_path: staged_mux_target,
            cleanup_temp_inputs: true,
        };
        let out = self
            .muxer
            .mux_in_staging(
                toolchains,
                &mux_req,
                staging.path(),
                ffmpeg_preverified,
                cancel,
                trace_id,
            )
            .await?;
        let (final_path, final_size_bytes) = commit_staged_file_no_overwrite_async(
            out.final_path,
            request.save_dir.clone(),
            base_filename,
            trace_id,
        )
        .await?;
        Ok(MediaDownloadResult {
            final_path,
            final_size_bytes,
            profile_id: request.profile.id.clone(),
            muxed_with_ffmpeg: true,
            embedded_subtitles: out.embedded_subtitles,
            embedded_chapters: out.embedded_chapters,
        })
    }
}

/// Detects lying `.opus` audio metadata whose wire payload is actually WebM/Matroska or MP4 (`C3-039`).
async fn should_force_opus_remux_from_magic(
    profile: &QualityProfile,
    downloaded: &DownloadedTracks,
    trace_id: TraceId,
) -> AppResult<bool> {
    if !matches!(profile.kind, QualityProfileKind::AudioOnly)
        || !profile.container_ext.eq_ignore_ascii_case("opus")
    {
        return Ok(false);
    }
    let Some(audio_path) = downloaded.audio_path.as_ref() else {
        return Ok(false);
    };
    let magic = sniff_staged_container_magic_async(audio_path.clone(), trace_id).await?;
    Ok(matches!(magic, Some("webm" | "mkv" | "mp4")))
}

//! 3-Stage Hybrid `YouTube` & General-Site Media Orchestrator
//! (`P2-T08a`, `C3-039`, `C3-049`..`C3-052`, `C3-054`, `C3-055`).

pub(crate) mod space;
pub(crate) mod staging;
mod streaming;
mod streaming_plans;
mod tracks;

#[cfg(any(test, feature = "test-utils"))]
pub use space::SpaceReservationGuard;
#[cfg(not(any(test, feature = "test-utils")))]
use space::SpaceReservationGuard;

use std::path::PathBuf;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteSource, FileSinkFactory};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::media_paths::CollectedMediaTracks;
use crate::models::{
    MediaAuthContext, MediaChapter, QualityProfile, QualityProfileKind, ResolvedMedia,
    SubtitleTrack,
};
use crate::muxer::{FfmpegMuxer, MuxConfig, MuxRequest};
use crate::orchestrator::staging::{
    StagingCleanupGuard, commit_staged_file_no_overwrite_async, resolve_base_media_filename,
    sniff_staged_container_magic_async,
};
use crate::orchestrator::streaming::{
    StreamPipelineContext, download_stream_profile_impl, inspect_stream_manifest_impl,
};
use crate::orchestrator::tracks::{ProfileTrackRunCtx, download_profile_tracks_concurrently};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};
use crate::ytdlp::{ResolveMode, YtDlpConfig, YtDlpResolver};

/// Mandatory free-space safety floor (`256 MiB`) added on top of the `2x` muxing headroom.
pub(crate) const MEDIA_MUX_SAFETY_FLOOR_BYTES_DEFAULT: u64 = 256 * 1024 * 1024;

/// Mandatory free-space safety floor (`256 MiB`) exported for test suites (`C3-055`).
#[cfg(any(test, feature = "test-utils"))]
pub const MEDIA_MUX_SAFETY_FLOOR_BYTES: u64 = MEDIA_MUX_SAFETY_FLOOR_BYTES_DEFAULT;

/// Default parallel bounded-range workers per individual video/audio track.
const DEFAULT_WORKERS_PER_MEDIA_TRACK: usize = 4;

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
            safety_floor_bytes: MEDIA_MUX_SAFETY_FLOOR_BYTES_DEFAULT,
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

/// Computes the total logical disk space bytes to reserve before starting a media job (`C3-055`).
#[cfg(any(test, feature = "test-utils"))]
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

struct FinalizeProfileCtx<'a> {
    toolchains: &'a InstalledToolchains,
    request: &'a MediaDownloadRequest,
    staging: &'a StagingCleanupGuard,
    base_filename: String,
    initial_requires_muxing: bool,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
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

    /// Inspects a native `HLS` (`.m3u8`) or `MPEG-DASH` (`.mpd`) manifest (`<= 4 MiB`).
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

    /// Downloads a selected `HLS` or `DASH` quality profile using bounded parallel segment workers.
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
    /// downloads tracks concurrently inside an isolated staging directory, and commits atomically.
    ///
    /// # Errors
    /// Returns `VTX-DISK-*`, `VTX-SEC-001`, `VTX-INTG-001`, or `VTX-NET-*`.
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

        let space_guard = SpaceReservationGuard::reserve_initial_async(
            self.sink_factory.space_ledger(),
            request.save_dir.clone(),
            single_pass_bytes,
            self.config.safety_floor_bytes,
            initial_requires_muxing,
            trace_id,
        )
        .await?;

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

        let run_ctx = ProfileTrackRunCtx {
            byte_source: &self.byte_source,
            sink_factory: &self.sink_factory,
            space_guard: &space_guard,
            staging_dir: staging.path(),
            request: &request,
            max_workers_per_track: self.config.max_workers_per_track,
            parent_cancel: cancel,
            trace_id,
        };
        let downloaded = download_profile_tracks_concurrently(&run_ctx).await?;

        let fin_ctx = FinalizeProfileCtx {
            toolchains,
            request: &request,
            staging: &staging,
            base_filename,
            initial_requires_muxing,
            cancel,
            trace_id,
        };
        let result = self.finalize_downloaded_tracks(downloaded, fin_ctx).await;

        staging.cleanup_now().await;
        result
    }

    async fn finalize_downloaded_tracks(
        &self,
        downloaded: CollectedMediaTracks,
        ctx: FinalizeProfileCtx<'_>,
    ) -> AppResult<MediaDownloadResult> {
        let force_opus_remux = !ctx.initial_requires_muxing
            && should_force_opus_remux_from_magic(&ctx.request.profile, &downloaded, ctx.trace_id)
                .await?;
        if ctx.initial_requires_muxing || force_opus_remux {
            return self.mux_and_commit_profile(downloaded, ctx).await;
        }

        let single_path = downloaded
            .video_path
            .or(downloaded.audio_path)
            .ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    ctx.trace_id,
                    "Selected quality profile contains neither video nor audio stream",
                )
            })?;
        let (final_path, final_size_bytes) = commit_staged_file_no_overwrite_async(
            single_path,
            ctx.request.save_dir.clone(),
            ctx.base_filename,
            ctx.trace_id,
        )
        .await?;
        Ok(MediaDownloadResult {
            final_path,
            final_size_bytes,
            profile_id: ctx.request.profile.id.clone(),
            muxed_with_ffmpeg: false,
            embedded_subtitles: 0,
            embedded_chapters: 0,
        })
    }

    async fn mux_and_commit_profile(
        &self,
        downloaded: CollectedMediaTracks,
        ctx: FinalizeProfileCtx<'_>,
    ) -> AppResult<MediaDownloadResult> {
        let staged_mux_target = ctx.staging.path().join(&ctx.base_filename);
        let mux_req = MuxRequest {
            video_path: downloaded.video_path,
            audio_path: downloaded.audio_path,
            subtitles: downloaded.subtitles,
            chapters: ctx.request.chapters.clone(),
            audio_transcode: ctx.request.profile.audio_transcode,
            final_path: staged_mux_target,
            cleanup_temp_inputs: true,
        };
        let out = self
            .muxer
            .mux_in_staging(
                ctx.toolchains,
                &mux_req,
                ctx.staging.path(),
                ctx.initial_requires_muxing,
                ctx.cancel,
                ctx.trace_id,
            )
            .await?;
        let (final_path, final_size_bytes) = commit_staged_file_no_overwrite_async(
            out.final_path,
            ctx.request.save_dir.clone(),
            ctx.base_filename,
            ctx.trace_id,
        )
        .await?;
        Ok(MediaDownloadResult {
            final_path,
            final_size_bytes,
            profile_id: ctx.request.profile.id.clone(),
            muxed_with_ffmpeg: true,
            embedded_subtitles: out.embedded_subtitles,
            embedded_chapters: out.embedded_chapters,
        })
    }
}

async fn should_force_opus_remux_from_magic(
    profile: &QualityProfile,
    downloaded: &CollectedMediaTracks,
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

//! Sandboxed atomic `FFmpeg` stream-copy muxer & audio extractor (`P2-T08a`, `C3-049`, `C3-051`, `C3-039`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{AudioTranscodeTarget, MediaChapter};
use crate::muxer_args::build_hardened_ffmpeg_command;
use crate::muxer_process::run_sandboxed_ffmpeg_process;
use crate::muxer_staging::{
    MuxTempFilesGuard, cleanup_request_inputs, prepare_mux_inputs_async,
    verify_and_commit_muxed_output,
};
pub use crate::muxer_subtitles::{
    normalize_segmented_webvtt_chunk, render_ffmetadata_chapters,
    select_subtitle_codec_for_container,
};
use crate::toolchain::{InstalledToolchains, MediaToolchainManager, RequiredTool};

/// Default wall-clock timeout for an `FFmpeg` mux/transcode operation (`10` minutes).
pub const FFMPEG_DEFAULT_TIMEOUT_SECS: u64 = 600;

/// Maximum `FFmpeg` stderr bytes retained for redacted diagnostics (`256 KiB` — `TH-27`).
pub const FFMPEG_MAX_STDERR_BYTES: usize = 256 * 1024;

/// Verified local subtitle file input passed to [`FfmpegMuxer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSubtitleInput {
    /// ISO / BCP-47 language code (e.g., `"en"`, `"ar"`, `"und"`).
    pub language: String,
    /// Verified local path to the downloaded subtitle track.
    pub path: PathBuf,
}

/// Configurable execution limits for [`FfmpegMuxer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxConfig {
    /// Hard wall-clock timeout before killing `ffmpeg`.
    pub timeout: Duration,
    /// Maximum stderr diagnostic bytes retained.
    pub max_stderr_bytes: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(FFMPEG_DEFAULT_TIMEOUT_SECS),
            max_stderr_bytes: FFMPEG_MAX_STDERR_BYTES,
        }
    }
}

/// Specification for a single atomic `FFmpeg` mux or audio extraction job.
#[derive(Debug, Clone)]
pub struct MuxRequest {
    /// Optional local video track path (split video or progressive video).
    pub video_path: Option<PathBuf>,
    /// Optional local audio track path (split audio or audio-only source).
    pub audio_path: Option<PathBuf>,
    /// Optional local subtitle track files (`en`, `ar`, etc.) to embed.
    pub subtitles: Vec<LocalSubtitleInput>,
    /// Optional chapter markers embedded via `FFMETADATA1`.
    pub chapters: Vec<MediaChapter>,
    /// Stream-copy vs explicit `MP3` transcode policy.
    pub audio_transcode: AudioTranscodeTarget,
    /// Final destination file path (`.mp4`, `.mkv`, `.webm`, `.m4a`, `.opus`, `.mp3`).
    pub final_path: PathBuf,
    /// Whether temporary downloaded input track files should be deleted after atomic commit.
    pub cleanup_temp_inputs: bool,
}

/// Result of a completed atomic `FFmpeg` mux operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxOutput {
    /// Final committed destination file path.
    pub final_path: PathBuf,
    /// Verified non-zero byte length of the committed output file.
    pub final_size_bytes: u64,
    /// Expected number of media/subtitle streams written to the output container (`C3-051`).
    pub expected_output_streams: usize,
    /// Exact number of subtitle tracks embedded (always `0` for `Mp3Best` — `C3-051`).
    pub embedded_subtitles: usize,
    /// Exact number of chapter markers embedded (always `0` for `Mp3Best` — `C3-051`).
    pub embedded_chapters: usize,
}

/// Safe atomic `FFmpeg` muxer bound to a verified [`MediaToolchainManager`].
#[derive(Debug, Clone)]
pub struct FfmpegMuxer {
    toolchain_manager: Arc<MediaToolchainManager>,
    config: MuxConfig,
}

impl FfmpegMuxer {
    /// Creates a new [`FfmpegMuxer`] backed by `toolchain_manager` and `config`.
    #[must_use]
    pub const fn new(toolchain_manager: Arc<MediaToolchainManager>, config: MuxConfig) -> Self {
        Self {
            toolchain_manager,
            config,
        }
    }

    /// Executes sandboxed `FFmpeg` to mux or transcode local tracks into an isolated `.vortex.muxing`
    /// file, verifies non-empty output, atomically commits to `final_path`, and cleans temps (`C3-049`).
    ///
    /// # Errors
    /// - `VTX-SEC-001`: missing inputs, unsupported extension, or `TH-29` symlink/reparse point.
    /// - `VTX-INTG-001`: pre-exec `ffmpeg` integrity failure or empty output file.
    /// - `VTX-NET-002`: cancelled or timed out while muxing.
    /// - `VTX-NET-005`: `FFmpeg` exited with non-zero status on invalid/rejected media.
    /// - `VTX-DISK-*`: local I/O or atomic rename error.
    pub async fn mux(
        &self,
        toolchains: &InstalledToolchains,
        request: &MuxRequest,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MuxOutput> {
        self.mux_internal(toolchains, request, None, false, cancel, trace_id)
            .await
    }

    /// Orchestrator-internal entrypoint allowing isolated staging directory reuse and avoiding
    /// duplicate `SHA-256` hashing when `RequiredTool::FfmpegOnly` was already verified once (`C3-049`).
    pub(crate) async fn mux_in_staging(
        &self,
        toolchains: &InstalledToolchains,
        request: &MuxRequest,
        staging_dir: &Path,
        ffmpeg_preverified: bool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MuxOutput> {
        self.mux_internal(
            toolchains,
            request,
            Some(staging_dir),
            ffmpeg_preverified,
            cancel,
            trace_id,
        )
        .await
    }

    async fn mux_internal(
        &self,
        toolchains: &InstalledToolchains,
        request: &MuxRequest,
        staging_dir: Option<&Path>,
        ffmpeg_preverified: bool,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<MuxOutput> {
        if cancel.is_cancelled() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "Cancelled FFmpeg muxing before spawn",
            ));
        }
        if !ffmpeg_preverified {
            self.toolchain_manager
                .verify_required_tool_async(toolchains, RequiredTool::FfmpegOnly, trace_id)
                .await?;
        }

        let prepared = prepare_mux_inputs_async(
            &self.toolchain_manager,
            request,
            staging_dir.map(Path::to_path_buf),
            trace_id,
        )
        .await?;
        let temp_guard = MuxTempFilesGuard::new(prepared.temp_paths);

        let mut built = build_hardened_ffmpeg_command(
            toolchains.ffmpeg_path(),
            &prepared.sandbox_tmp_dir,
            &prepared.plan,
            &prepared.muxing_path,
            request.chapters.len(),
        );
        info!(
            trace_id = %trace_id,
            final_path = %request.final_path.display(),
            subtitles = built.embedded_subtitles,
            chapters = built.embedded_chapters,
            mode = ?request.audio_transcode,
            "Spawning sandboxed FFmpeg for atomic muxing"
        );

        let final_size_bytes = self
            .execute_and_commit_mux(
                &mut built.cmd,
                &prepared.muxing_path,
                request,
                &temp_guard,
                cancel,
                trace_id,
            )
            .await?;

        Ok(MuxOutput {
            final_path: request.final_path.clone(),
            final_size_bytes,
            expected_output_streams: built.expected_output_streams,
            embedded_subtitles: built.embedded_subtitles,
            embedded_chapters: built.embedded_chapters,
        })
    }

    async fn execute_and_commit_mux(
        &self,
        cmd: &mut tokio::process::Command,
        muxing_path: &Path,
        request: &MuxRequest,
        temp_guard: &MuxTempFilesGuard,
        cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<u64> {
        if let Err(err) = run_sandboxed_ffmpeg_process(
            &self.toolchain_manager,
            cmd,
            self.config.max_stderr_bytes,
            self.config.timeout,
            cancel,
            trace_id,
        )
        .await
        {
            temp_guard.purge_now(trace_id).await;
            return Err(err);
        }

        let final_size_bytes = match verify_and_commit_muxed_output(
            muxing_path,
            &request.final_path,
            trace_id,
        )
        .await
        {
            Ok(sz) => sz,
            Err(err) => {
                temp_guard.purge_now(trace_id).await;
                return Err(err);
            }
        };

        temp_guard.purge_now(trace_id).await;
        if request.cleanup_temp_inputs {
            cleanup_request_inputs(request, trace_id).await;
        }
        info!(
            trace_id = %trace_id,
            final_path = %request.final_path.display(),
            final_size_bytes,
            "Atomic FFmpeg muxing committed"
        );
        Ok(final_size_bytes)
    }
}

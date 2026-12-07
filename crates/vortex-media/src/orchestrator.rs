//! 3-Stage Hybrid `YouTube` & General-Site Media Orchestrator (`P2-T08a` / `ADR-020`).
//!
//! Coordinates:
//! 1. **Metadata Extraction:** Hardened [`YtDlpResolver`] (`VTX-SEC-001` / `VTX-SEC-002` DRM guard).
//! 2. **Pre-Flight `2x` Disk Space Guard & Parallel `9 MiB`-Capped Native Transfer:** Verifies
//!    `2 * (S_video + S_audio) + 256 MiB` free via [`VolumeSpaceLedger`] (`VTX-DISK-001` upfront),
//!    then downloads video, audio, and selected subtitle tracks concurrently through [`ByteSource`]
//!    and [`FileSinkFactory`] with `max_chunk_lease_bytes = Some(YOUTUBE_RANGE_LEASE_CAP_BYTES)`.
//! 3. **Atomic Post-Processing:** Runs verified [`FfmpegMuxer`] into `<final_path>.vortex.muxing`,
//!    atomically renames to `<final_path>`, and purges all temporary track artifacts.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{
    AppResult, ByteSource, FileSinkFactory, SpaceReservationId, VolumeSpaceLedger,
};
use vortex_domain::FilenameSanitizer;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{
    MediaAuthContext, MediaChapter, QualityProfile, QualityProfileKind, ResolvedMedia,
    SubtitleTrack,
};
use crate::muxer::{FfmpegMuxer, LocalSubtitleInput, MuxConfig, MuxRequest};
use crate::stream_catalog::{ResolvedStreamManifest, StreamDownloadRequest};
use crate::streaming::{
    StreamPipelineContext, download_stream_profile_impl, inspect_stream_manifest_impl,
};
use crate::toolchain::{
    InstalledToolchains, MediaToolchainManager, ensure_no_reparse_components,
    ensure_safe_directory, map_io_error,
};
use crate::track_transfer::{
    TrackDownloadJob, build_track_request, download_single_track_capped, purge_paths,
};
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
    /// Target output directory (also used for same-volume temporary track staging).
    pub save_dir: PathBuf,
    /// Optional explicit output basename (validated strictly via [`FilenameSanitizer::safe_join`]).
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
    /// Number of embedded subtitle streams.
    pub embedded_subtitles: usize,
    /// Number of embedded chapter markers.
    pub embedded_chapters: usize,
}

/// Computes the total logical disk space bytes to reserve before starting a media job.
///
/// Split/muxed jobs require **`2 * (S_video + S_audio)`** (plus the `256 MiB` safety floor passed
/// to [`VolumeSpaceLedger::reserve`]) because temporary tracks and the muxing output coexist
/// briefly during `ffmpeg -c copy`.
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

pub(crate) struct SpaceReservationGuard {
    pub(crate) ledger: Arc<dyn VolumeSpaceLedger>,
    pub(crate) reservation_id: SpaceReservationId,
}

impl Drop for SpaceReservationGuard {
    fn drop(&mut self) {
        self.ledger.release(self.reservation_id);
    }
}

/// Coordinates Stage 1 (`yt-dlp` resolve), Stage 2 (`9 MiB`-capped parallel track transfers +
/// `2x` disk guard), and Stage 3 (atomic `FFmpeg` stream-copy muxing).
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
    /// (`1..=8`), in-memory `AES-128-CBC` decryption, upfront `2x` disk reservation, and atomic
    /// `FFmpeg -c copy` muxing (`P2-T08b`).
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

    /// Stages 2 & 3: Enforces the upfront `2x` disk space guard (`VTX-DISK-001`), downloads
    /// video, audio, and selected subtitle tracks concurrently with `9 MiB` range lease caps,
    /// and atomically muxes/commits the final output file.
    ///
    /// # Errors
    /// - `VTX-DISK-001` / `VTX-DISK-005`: insufficient `2x + 256 MiB` disk space or `FAT32` limit.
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
        ensure_safe_directory(&request.save_dir, &[], trace_id)?;
        let final_filename = resolve_output_filename(&request)?;
        let final_path = FilenameSanitizer::safe_join(&request.save_dir, &final_filename)?;
        ensure_no_reparse_components(&final_path, trace_id)?;

        let requires_muxing = request.profile.requires_muxing(
            !request.chapters.is_empty(),
            !request.selected_subtitles.is_empty(),
        );

        let ledger = self.sink_factory.space_ledger();
        let single_pass_bytes = estimated_single_pass_bytes(&request.profile);
        if single_pass_bytes > 0 {
            ledger.check_file_size_supported(&request.save_dir, single_pass_bytes, trace_id)?;
        }
        let reserve_bytes = required_media_disk_bytes(&request.profile, requires_muxing);
        let reservation_id = ledger.reserve(
            &request.save_dir,
            reserve_bytes,
            self.config.safety_floor_bytes,
            trace_id,
        )?;
        let _space_guard = SpaceReservationGuard {
            ledger,
            reservation_id,
        };

        if requires_muxing {
            self.toolchain_manager
                .verify_installed(toolchains, trace_id)?;
        }

        info!(
            trace_id = %trace_id,
            profile_id = %request.profile.id,
            kind = ?request.profile.kind,
            reserve_bytes,
            requires_muxing,
            subtitles = request.selected_subtitles.len(),
            "Starting parallel 9 MiB-capped media track downloads"
        );

        let downloaded = self
            .download_tracks_concurrently(&request, cancel, trace_id)
            .await?;

        self.finalize_downloaded_tracks(FinalizeArgs {
            toolchains,
            request: &request,
            downloaded,
            final_path,
            requires_muxing,
            cancel,
            trace_id,
        })
        .await
    }

    async fn finalize_downloaded_tracks(
        &self,
        args: FinalizeArgs<'_>,
    ) -> AppResult<MediaDownloadResult> {
        let FinalizeArgs {
            toolchains,
            request,
            downloaded,
            final_path,
            requires_muxing,
            cancel,
            trace_id,
        } = args;
        if requires_muxing {
            let mux_req = MuxRequest {
                video_path: downloaded.video_path,
                audio_path: downloaded.audio_path,
                subtitles: downloaded.subtitles,
                chapters: request.chapters.clone(),
                audio_transcode: request.profile.audio_transcode,
                final_path,
                cleanup_temp_inputs: true,
            };
            match self.muxer.mux(toolchains, &mux_req, cancel, trace_id).await {
                Ok(out) => Ok(MediaDownloadResult {
                    final_path: out.final_path,
                    final_size_bytes: out.final_size_bytes,
                    profile_id: request.profile.id.clone(),
                    muxed_with_ffmpeg: true,
                    embedded_subtitles: mux_req.subtitles.len(),
                    embedded_chapters: request.chapters.len(),
                }),
                Err(err) => {
                    purge_paths(&mux_req_paths(&mux_req), trace_id).await;
                    Err(err)
                }
            }
        } else {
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
            ensure_no_reparse_components(&single_path, trace_id)?;
            ensure_no_reparse_components(&final_path, trace_id)?;
            tokio::fs::rename(&single_path, &final_path)
                .await
                .map_err(|err| map_io_error(&err, &final_path, trace_id))?;
            let meta = std::fs::symlink_metadata(&final_path)
                .map_err(|err| map_io_error(&err, &final_path, trace_id))?;
            Ok(MediaDownloadResult {
                final_path,
                final_size_bytes: meta.len(),
                profile_id: request.profile.id.clone(),
                muxed_with_ffmpeg: false,
                embedded_subtitles: 0,
                embedded_chapters: 0,
            })
        }
    }

    async fn download_tracks_concurrently(
        &self,
        request: &MediaDownloadRequest,
        parent_cancel: &CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<DownloadedTracks> {
        let job_cancel = parent_cancel.child_token();
        let workers = self.config.max_workers_per_track.max(1);
        let mut all_temp_paths = Vec::new();
        let mut join_set: JoinSet<AppResult<TrackOutcome>> = JoinSet::new();

        if let Some(src) = &request.profile.video {
            let dest = request.save_dir.join(format!(
                ".vortex-media-{trace_id}-video.{}",
                safe_ext(&src.ext)
            ));
            all_temp_paths.push(dest.clone());
            let req = build_track_request(&src.url, &src.http_headers, &request.auth, trace_id)?;
            self.spawn_track(
                &mut join_set,
                SpawnTrackSpec {
                    req,
                    dest_path: dest,
                    max_workers: workers,
                    cancel: &job_cancel,
                    trace_id,
                    kind: TrackKind::Video,
                },
            );
        }

        if let Some(src) = &request.profile.audio {
            let dest = request.save_dir.join(format!(
                ".vortex-media-{trace_id}-audio.{}",
                safe_ext(&src.ext)
            ));
            all_temp_paths.push(dest.clone());
            let req = build_track_request(&src.url, &src.http_headers, &request.auth, trace_id)?;
            self.spawn_track(
                &mut join_set,
                SpawnTrackSpec {
                    req,
                    dest_path: dest,
                    max_workers: workers,
                    cancel: &job_cancel,
                    trace_id,
                    kind: TrackKind::Audio,
                },
            );
        }

        for (order, sub) in request.selected_subtitles.iter().enumerate() {
            let dest = request.save_dir.join(format!(
                ".vortex-media-{trace_id}-sub-{order}.{}",
                safe_ext(&sub.ext)
            ));
            all_temp_paths.push(dest.clone());
            let req = build_track_request(&sub.url, &BTreeMap::new(), &request.auth, trace_id)?;
            let kind = TrackKind::Subtitle {
                order,
                language: sub.language.clone(),
            };
            self.spawn_track(
                &mut join_set,
                SpawnTrackSpec {
                    req,
                    dest_path: dest,
                    max_workers: 1,
                    cancel: &job_cancel,
                    trace_id,
                    kind,
                },
            );
        }

        collect_track_outcomes(
            &mut join_set,
            &all_temp_paths,
            request.profile.kind,
            &job_cancel,
            trace_id,
        )
        .await
    }

    fn spawn_track(
        &self,
        join_set: &mut JoinSet<AppResult<TrackOutcome>>,
        spec: SpawnTrackSpec<'_>,
    ) {
        let dest_path = spec.dest_path;
        let kind = spec.kind;
        let job = TrackDownloadJob {
            byte_source: Arc::clone(&self.byte_source),
            sink_factory: Arc::clone(&self.sink_factory),
            req: spec.req,
            dest_path: dest_path.clone(),
            max_workers: spec.max_workers,
            cancel: spec.cancel.clone(),
            trace_id: spec.trace_id,
        };
        join_set.spawn(async move {
            download_single_track_capped(job).await?;
            Ok(match kind {
                TrackKind::Video => TrackOutcome::Video(dest_path),
                TrackKind::Audio => TrackOutcome::Audio(dest_path),
                TrackKind::Subtitle { order, language } => TrackOutcome::Subtitle {
                    order,
                    input: LocalSubtitleInput {
                        language,
                        path: dest_path,
                    },
                },
            })
        });
    }
}

struct FinalizeArgs<'a> {
    toolchains: &'a InstalledToolchains,
    request: &'a MediaDownloadRequest,
    downloaded: DownloadedTracks,
    final_path: PathBuf,
    requires_muxing: bool,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
}

struct SpawnTrackSpec<'a> {
    req: vortex_application::ResourceRequest,
    dest_path: PathBuf,
    max_workers: usize,
    cancel: &'a CancellationToken,
    trace_id: TraceId,
    kind: TrackKind,
}

enum TrackKind {
    Video,
    Audio,
    Subtitle { order: usize, language: String },
}

#[derive(Default)]
struct DownloadedTracks {
    video_path: Option<PathBuf>,
    audio_path: Option<PathBuf>,
    subtitles: Vec<LocalSubtitleInput>,
}

enum TrackOutcome {
    Video(PathBuf),
    Audio(PathBuf),
    Subtitle {
        order: usize,
        input: LocalSubtitleInput,
    },
}

async fn collect_track_outcomes(
    join_set: &mut JoinSet<AppResult<TrackOutcome>>,
    all_temp_paths: &[PathBuf],
    kind: QualityProfileKind,
    job_cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<DownloadedTracks> {
    let mut out = DownloadedTracks::default();
    let mut ordered_subs: Vec<(usize, LocalSubtitleInput)> = Vec::new();
    let mut first_err: Option<VortexError> = None;

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(TrackOutcome::Video(p))) => out.video_path = Some(p),
            Ok(Ok(TrackOutcome::Audio(p))) => out.audio_path = Some(p),
            Ok(Ok(TrackOutcome::Subtitle { order, input })) => ordered_subs.push((order, input)),
            Ok(Err(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                    job_cancel.cancel();
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        format!("Media track worker task panicked: {join_err}"),
                    ));
                    job_cancel.cancel();
                }
            }
        }
    }

    if let Some(err) = first_err {
        purge_paths(all_temp_paths, trace_id).await;
        return Err(err);
    }

    ordered_subs.sort_by_key(|(idx, _)| *idx);
    out.subtitles = ordered_subs.into_iter().map(|(_, s)| s).collect();

    if matches!(kind, QualityProfileKind::SplitVideoAudio)
        && (out.video_path.is_none() || out.audio_path.is_none())
    {
        purge_paths(all_temp_paths, trace_id).await;
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Split video+audio profile is missing either video or audio track",
        ));
    }

    Ok(out)
}

fn resolve_output_filename(request: &MediaDownloadRequest) -> AppResult<String> {
    if let Some(explicit) = &request.output_filename {
        return FilenameSanitizer::validate_strict_filename(explicit);
    }
    let clean_stem = FilenameSanitizer::sanitize_untrusted(&request.video_title);
    let ext = safe_ext(&request.profile.container_ext);
    Ok(FilenameSanitizer::sanitize_untrusted(&format!(
        "{clean_stem}.{ext}"
    )))
}

pub(crate) fn safe_ext(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(10)
        .collect();
    if clean.is_empty() {
        "bin".to_owned()
    } else {
        clean.to_ascii_lowercase()
    }
}

fn mux_req_paths(req: &MuxRequest) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(v) = &req.video_path {
        paths.push(v.clone());
    }
    if let Some(a) = &req.audio_path {
        paths.push(a.clone());
    }
    for sub in &req.subtitles {
        paths.push(sub.path.clone());
    }
    paths
}

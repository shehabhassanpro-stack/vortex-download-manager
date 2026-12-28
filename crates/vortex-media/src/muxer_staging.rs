//! Off-worker `TH-29` input/output staging, `WebVTT` normalization, `FFMETADATA1` staging,
//! verified non-empty commit, and RAII temp cleanup for [`crate::muxer`] (`C3-049`, `C3-051`, `C3-052`).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tracing::warn;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    ensure_no_reparse_components, ensure_safe_directory, is_reparse_or_symlink, map_io_error,
    open_no_reparse_read,
};
use crate::models::AudioTranscodeTarget;
use crate::muxer::{LocalSubtitleInput, MuxRequest};
use crate::muxer_args::{
    PreparedMuxPlan, ResolvedMuxInput, ResolvedSubtitleInput, ffmpeg_format_for_ext,
    infer_input_demuxer, normalize_mux_lang_tag, path_ext_lower,
};
use crate::muxer_subtitles::{normalize_webvtt_document, render_ffmetadata_chapters};
use crate::toolchain::MediaToolchainManager;

const MAGIC_PEEK_BYTES: usize = 64;
const MAX_SUBTITLE_NORMALIZE_BYTES: u64 = 32 * 1024 * 1024;

static MUX_NONCE: AtomicU64 = AtomicU64::new(1);

/// RAII staging cleaner guaranteeing temporary muxing/ffmeta/normalized subtitle files are removed
/// even on error, timeout, cancel, or dropped future (`C3-049`, `C3-052`).
pub(crate) struct MuxTempFilesGuard {
    paths: Vec<PathBuf>,
    armed: AtomicBool,
}

impl MuxTempFilesGuard {
    pub(crate) fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            armed: AtomicBool::new(true),
        }
    }

    pub(crate) async fn purge_now(&self, trace_id: TraceId) {
        self.armed.store(false, Ordering::Release);
        for p in &self.paths {
            remove_file_best_effort(p, trace_id).await;
        }
    }
}

impl Drop for MuxTempFilesGuard {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) {
            for p in &self.paths {
                let _ = fs::remove_file(p);
            }
        }
    }
}

pub(crate) struct PreparedMuxWorkspace {
    pub(crate) plan: PreparedMuxPlan,
    pub(crate) muxing_path: PathBuf,
    pub(crate) sandbox_tmp_dir: PathBuf,
    pub(crate) temp_paths: Vec<PathBuf>,
}

pub(crate) async fn prepare_mux_inputs_async(
    toolchain_manager: &MediaToolchainManager,
    request: &MuxRequest,
    staging_dir: Option<PathBuf>,
    trace_id: TraceId,
) -> AppResult<PreparedMuxWorkspace> {
    let req_owned = request.clone();
    let tc_root = toolchain_manager.config().toolchains_root.clone();
    tokio::task::spawn_blocking(move || {
        prepare_mux_inputs_sync(&tc_root, &req_owned, staging_dir.as_deref(), trace_id)
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("FFmpeg pre-spawn preparation panicked: {err}"),
        )
    })?
}

fn prepare_mux_inputs_sync(
    tc_root: &Path,
    request: &MuxRequest,
    staging_dir: Option<&Path>,
    trace_id: TraceId,
) -> AppResult<PreparedMuxWorkspace> {
    if request.video_path.is_none() && request.audio_path.is_none() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FFmpeg mux request must include at least one video or audio input path",
        ));
    }

    let out_ext = path_ext_lower(&request.final_path);
    let out_format = ffmpeg_format_for_ext(&out_ext, request.audio_transcode, trace_id)?;
    verify_safe_output_parent(&request.final_path, trace_id)?;

    let sandbox_tmp_dir = ensure_safe_directory(tc_root, &["tmp"], trace_id)?;
    let nonce = MUX_NONCE.fetch_add(1, Ordering::Relaxed);
    let work_dir =
        resolve_mux_work_dir(staging_dir, &request.final_path, &sandbox_tmp_dir, trace_id)?;

    let mut temp_paths = Vec::new();
    let video = request
        .video_path
        .as_deref()
        .map(|p| inspect_safe_input(p, "video", false, trace_id))
        .transpose()?;
    let audio = request
        .audio_path
        .as_deref()
        .map(|p| inspect_safe_input(p, "audio", false, trace_id))
        .transpose()?;
    let subtitles = prepare_subtitle_inputs(
        &request.subtitles,
        &work_dir,
        nonce,
        &mut temp_paths,
        trace_id,
    )?;
    let ffmeta_path =
        stage_optional_ffmetadata(request, &work_dir, nonce, &mut temp_paths, trace_id)?;
    let muxing_path =
        build_unique_staging_path(&work_dir, &request.final_path, nonce, ".vortex.muxing");
    ensure_no_reparse_components(&muxing_path, trace_id)?;
    temp_paths.push(muxing_path.clone());

    Ok(PreparedMuxWorkspace {
        plan: PreparedMuxPlan {
            video,
            audio,
            subtitles,
            ffmeta_path,
            audio_transcode: request.audio_transcode,
            out_ext,
            out_format,
        },
        muxing_path,
        sandbox_tmp_dir,
        temp_paths,
    })
}

fn resolve_mux_work_dir(
    staging_dir: Option<&Path>,
    final_path: &Path,
    sandbox_tmp_dir: &Path,
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    if let Some(dir) = staging_dir {
        ensure_safe_directory(dir, &[], trace_id)?;
        return Ok(dir.to_path_buf());
    }
    Ok(final_path.parent().unwrap_or(sandbox_tmp_dir).to_path_buf())
}

fn prepare_subtitle_inputs(
    subtitles: &[LocalSubtitleInput],
    work_dir: &Path,
    nonce: u64,
    temp_paths: &mut Vec<PathBuf>,
    trace_id: TraceId,
) -> AppResult<Vec<ResolvedSubtitleInput>> {
    let mut out = Vec::with_capacity(subtitles.len());
    for (idx, sub) in subtitles.iter().enumerate() {
        let mut resolved = inspect_safe_input(&sub.path, "subtitle", true, trace_id)?;
        if resolved.demuxer == "webvtt"
            && let Some(norm_path) =
                maybe_stage_normalized_vtt(&resolved.path, work_dir, nonce, idx, trace_id)?
        {
            temp_paths.push(norm_path.clone());
            resolved.path = norm_path;
        }
        out.push(ResolvedSubtitleInput {
            input: resolved,
            language: normalize_mux_lang_tag(&sub.language),
        });
    }
    Ok(out)
}

fn stage_optional_ffmetadata(
    request: &MuxRequest,
    work_dir: &Path,
    nonce: u64,
    temp_paths: &mut Vec<PathBuf>,
    trace_id: TraceId,
) -> AppResult<Option<PathBuf>> {
    if matches!(request.audio_transcode, AudioTranscodeTarget::Mp3Best)
        || request.chapters.is_empty()
    {
        return Ok(None);
    }
    let path = build_unique_staging_path(work_dir, &request.final_path, nonce, ".vortex.ffmeta");
    ensure_no_reparse_components(&path, trace_id)?;
    let contents = render_ffmetadata_chapters(&request.chapters);
    fs::write(&path, contents.as_bytes()).map_err(|e| map_io_error(&e, &path, trace_id))?;
    temp_paths.push(path.clone());
    Ok(Some(path))
}

fn inspect_safe_input(
    path: &Path,
    label: &str,
    is_subtitle: bool,
    trace_id: TraceId,
) -> AppResult<ResolvedMuxInput> {
    ensure_no_reparse_components(path, trace_id)?;
    let mut file = open_no_reparse_read(path).map_err(|e| map_io_error(&e, path, trace_id))?;
    let meta = file
        .metadata()
        .map_err(|e| map_io_error(&e, path, trace_id))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Mux {label} input {} is not a safe non-reparse regular file (TH-29)",
                path.display()
            ),
        ));
    }
    let mut header = [0_u8; MAGIC_PEEK_BYTES];
    let n = file
        .read(&mut header)
        .map_err(|e| map_io_error(&e, path, trace_id))?;
    let header_slice = header.get(..n).unwrap_or_default();
    let demuxer = infer_input_demuxer(path, header_slice, is_subtitle, trace_id)?;
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok(ResolvedMuxInput {
        path: canonical,
        demuxer,
        ext: path_ext_lower(path),
    })
}

fn maybe_stage_normalized_vtt(
    src_path: &Path,
    work_dir: &Path,
    nonce: u64,
    idx: usize,
    trace_id: TraceId,
) -> AppResult<Option<PathBuf>> {
    let mut file =
        open_no_reparse_read(src_path).map_err(|e| map_io_error(&e, src_path, trace_id))?;
    let meta = file
        .metadata()
        .map_err(|e| map_io_error(&e, src_path, trace_id))?;
    if meta.len() > MAX_SUBTITLE_NORMALIZE_BYTES {
        return Ok(None);
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| map_io_error(&e, src_path, trace_id))?;
    let normalized = normalize_webvtt_document(&raw);
    if normalized == raw {
        return Ok(None);
    }
    let staged = work_dir.join(format!(".vortex-sub-norm-{nonce}-{idx}.vtt"));
    ensure_no_reparse_components(&staged, trace_id)?;
    fs::write(&staged, &normalized).map_err(|e| map_io_error(&e, &staged, trace_id))?;
    Ok(Some(staged))
}

fn verify_safe_output_parent(final_path: &Path, trace_id: TraceId) -> AppResult<()> {
    ensure_no_reparse_components(final_path, trace_id)?;
    let parent = final_path.parent().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Mux output path has no parent directory",
        )
    })?;
    let meta = fs::symlink_metadata(parent).map_err(|e| map_io_error(&e, parent, trace_id))?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Mux output parent directory {} is not a safe non-reparse directory (TH-29)",
                parent.display()
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn verify_and_commit_muxed_output(
    muxing_path: &Path,
    final_path: &Path,
    trace_id: TraceId,
) -> AppResult<u64> {
    let mux_owned = muxing_path.to_path_buf();
    let final_owned = final_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        ensure_no_reparse_components(&mux_owned, trace_id)?;
        let file =
            open_no_reparse_read(&mux_owned).map_err(|e| map_io_error(&e, &mux_owned, trace_id))?;
        let meta = file
            .metadata()
            .map_err(|e| map_io_error(&e, &mux_owned, trace_id))?;
        if is_reparse_or_symlink(&meta) || !meta.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Muxing output {} is not a safe regular file",
                    mux_owned.display()
                ),
            ));
        }
        let output_size = meta.len();
        drop(file);
        if output_size == 0 {
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "FFmpeg produced an empty 0-byte output at {}",
                    mux_owned.display()
                ),
            ));
        }
        ensure_no_reparse_components(&final_owned, trace_id)?;
        fs::rename(&mux_owned, &final_owned)
            .map_err(|e| map_io_error(&e, &final_owned, trace_id))?;
        Ok(output_size)
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("FFmpeg output commit task panicked: {err}"),
        )
    })?
}

fn build_unique_staging_path(
    work_dir: &Path,
    final_path: &Path,
    nonce: u64,
    suffix: &str,
) -> PathBuf {
    let base_name = final_path
        .file_name()
        .map_or_else(|| OsString::from("output"), OsString::from);
    let mut file_name = OsString::from(format!(".vortex-{nonce}-"));
    file_name.push(base_name);
    file_name.push(suffix);
    work_dir.join(file_name)
}

pub(crate) async fn cleanup_request_inputs(request: &MuxRequest, trace_id: TraceId) {
    if let Some(v) = &request.video_path {
        remove_file_best_effort(v, trace_id).await;
    }
    if let Some(a) = &request.audio_path {
        remove_file_best_effort(a, trace_id).await;
    }
    for sub in &request.subtitles {
        remove_file_best_effort(&sub.path, trace_id).await;
    }
}

async fn remove_file_best_effort(path: &Path, trace_id: TraceId) {
    if let Err(err) = tokio::fs::remove_file(path).await
        && err.kind() != io::ErrorKind::NotFound
    {
        warn!(
            trace_id = %trace_id,
            path = %path.display(),
            error = %err,
            "Failed to remove temp media file"
        );
    }
}

//! Atomic `FFmpeg` stream-copy muxer & optional `MP3` extractor (`P2-T08a` / `TH-19` / `TH-29`).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::redact_sensitive_text;

use crate::models::{AudioTranscodeTarget, MediaChapter};
use crate::toolchain::{
    InstalledToolchains, MediaToolchainManager, ensure_no_reparse_components,
    is_reparse_or_symlink, map_io_error,
};

/// Default wall-clock timeout for an `FFmpeg` mux/transcode operation (`10` minutes).
pub const FFMPEG_DEFAULT_TIMEOUT_SECS: u64 = 600;

/// Maximum `FFmpeg` stderr bytes retained for redacted diagnostics (`256 KiB` — `TH-27`).
pub const FFMPEG_MAX_STDERR_BYTES: usize = 256 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Verified local subtitle file input passed to [`FfmpegMuxer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSubtitleInput {
    /// ISO language code (e.g., `"en"`, `"ar"`).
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

    /// Executes `FFmpeg` to mux or transcode local tracks into `<final_path>.vortex.muxing`,
    /// verifies non-empty output, atomically renames to `final_path`, and cleans temporary files.
    ///
    /// # Errors
    /// - `VTX-SEC-001`: missing inputs, unsupported extension, or `TH-29` symlink/reparse point.
    /// - `VTX-INTG-001`: pre-exec `ffmpeg` integrity failure or empty/corrupt output file.
    /// - `VTX-NET-002`: cancelled or timed out while muxing.
    /// - `VTX-DISK-*`: local I/O or atomic rename error.
    pub async fn mux(
        &self,
        toolchains: &InstalledToolchains,
        request: &MuxRequest,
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

        // 1. Mandatory pre-exec integrity check on `ffmpeg` binary (`P2-T07`).
        self.toolchain_manager
            .verify_installed(toolchains, trace_id)?;

        // 2. Validate inputs, parent dir, target, and staging paths (`TH-29`).
        validate_mux_paths(request, trace_id)?;
        let muxing_path = append_path_suffix(&request.final_path, ".vortex.muxing");
        ensure_no_reparse_components(&muxing_path, trace_id)?;

        let ffmeta_path = write_optional_ffmetadata(request, trace_id).await?;
        let mut cmd = build_ffmpeg_command(
            toolchains.ffmpeg_path(),
            request,
            ffmeta_path.as_deref(),
            &muxing_path,
            trace_id,
        )?;

        info!(
            trace_id = %trace_id,
            final_path = %request.final_path.display(),
            subtitles = request.subtitles.len(),
            chapters = request.chapters.len(),
            mode = ?request.audio_transcode,
            "Spawning verified FFmpeg for atomic muxing"
        );

        let run_res = run_ffmpeg_process(
            &mut cmd,
            self.config.max_stderr_bytes,
            self.config.timeout,
            cancel,
            trace_id,
        )
        .await;
        let (stderr_bytes, status) = match run_res {
            Ok(outcome) => outcome,
            Err(err) => {
                purge_mux_staging(&muxing_path, ffmeta_path.as_deref(), trace_id).await;
                return Err(err);
            }
        };

        if !status.success() {
            purge_mux_staging(&muxing_path, ffmeta_path.as_deref(), trace_id).await;
            let stderr_redacted = redact_sensitive_text(&String::from_utf8_lossy(&stderr_bytes));
            warn!(trace_id = %trace_id, exit_code = ?status.code(), stderr = %stderr_redacted, "FFmpeg failed; staging purged");
            return Err(VortexError::coded(
                ErrorCode::DiskFileLocked,
                trace_id,
                format!(
                    "FFmpeg muxing failed (exit {:?}): {}",
                    status.code(),
                    stderr_redacted.trim()
                ),
            ));
        }

        let final_size_bytes =
            match verify_and_commit_muxed_output(&muxing_path, &request.final_path, trace_id).await
            {
                Ok(size) => size,
                Err(err) => {
                    purge_mux_staging(&muxing_path, ffmeta_path.as_deref(), trace_id).await;
                    return Err(err);
                }
            };

        if let Some(meta_path) = ffmeta_path.as_deref() {
            remove_file_best_effort(meta_path, trace_id).await;
        }
        if request.cleanup_temp_inputs {
            cleanup_request_inputs(request, trace_id).await;
        }

        info!(trace_id = %trace_id, final_path = %request.final_path.display(), final_size_bytes, "Atomic FFmpeg muxing committed");
        Ok(MuxOutput {
            final_path: request.final_path.clone(),
            final_size_bytes,
        })
    }
}

/// Renders chapter markers in `FFmpeg` `FFMETADATA1` format with millisecond timebase.
#[must_use]
pub fn render_ffmetadata_chapters(chapters: &[MediaChapter]) -> String {
    let mut out = String::from(";FFMETADATA1\n");
    for ch in chapters {
        let start_ms = secs_to_millis(ch.start_time_secs);
        let end_ms = secs_to_millis(ch.end_time_secs).max(start_ms);
        let title = escape_ffmetadata_value(&ch.title);
        let _ = writeln!(
            out,
            "[CHAPTER]\nTIMEBASE=1/1000\nSTART={start_ms}\nEND={end_ms}\ntitle={title}"
        );
    }
    out
}

async fn write_optional_ffmetadata(
    request: &MuxRequest,
    trace_id: TraceId,
) -> AppResult<Option<PathBuf>> {
    if request.chapters.is_empty() {
        return Ok(None);
    }
    let meta_path = append_path_suffix(&request.final_path, ".vortex.ffmeta");
    ensure_no_reparse_components(&meta_path, trace_id)?;
    let contents = render_ffmetadata_chapters(&request.chapters);
    tokio::fs::write(&meta_path, contents.as_bytes())
        .await
        .map_err(|err| map_io_error(&err, &meta_path, trace_id))?;
    Ok(Some(meta_path))
}

fn secs_to_millis(secs: f64) -> u64 {
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    let ms = (secs * 1_000.0).round().min(1e15);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        ms as u64
    }
}

fn escape_ffmetadata_value(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '=' | ';' | '#' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '\n' | '\r' => escaped.push(' '),
            other if !other.is_control() => escaped.push(other),
            _ => {}
        }
    }
    escaped
}

fn validate_mux_paths(request: &MuxRequest, trace_id: TraceId) -> AppResult<()> {
    if request.video_path.is_none() && request.audio_path.is_none() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "FFmpeg mux request must include at least one video or audio input path",
        ));
    }
    if let Some(video) = &request.video_path {
        verify_safe_local_input(video, "video", trace_id)?;
    }
    if let Some(audio) = &request.audio_path {
        verify_safe_local_input(audio, "audio", trace_id)?;
    }
    for sub in &request.subtitles {
        verify_safe_local_input(&sub.path, "subtitle", trace_id)?;
    }
    ensure_no_reparse_components(&request.final_path, trace_id)?;
    let parent = request.final_path.parent().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Mux output path has no parent directory",
        )
    })?;
    let meta = fs::symlink_metadata(parent).map_err(|err| map_io_error(&err, parent, trace_id))?;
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

fn verify_safe_local_input(path: &Path, label: &str, trace_id: TraceId) -> AppResult<()> {
    ensure_no_reparse_components(path, trace_id)?;
    let meta = fs::symlink_metadata(path).map_err(|err| map_io_error(&err, path, trace_id))?;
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
    Ok(())
}

struct InputIndices {
    video: Option<usize>,
    audio: Option<usize>,
    subs: Vec<(usize, String)>,
    meta: Option<usize>,
}

fn build_ffmpeg_command(
    ffmpeg_exe: &Path,
    request: &MuxRequest,
    ffmeta_path: Option<&Path>,
    muxing_path: &Path,
    trace_id: TraceId,
) -> AppResult<Command> {
    let ext = request
        .final_path
        .extension()
        .and_then(|e| e.to_str())
        .map_or_default(str::to_ascii_lowercase);
    let muxer_format = ffmpeg_format_for_ext(&ext, request.audio_transcode, trace_id)?;

    let mut cmd = Command::new(ffmpeg_exe);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(["-nostdin", "-y", "-loglevel", "error"]);

    let indices = push_input_args(&mut cmd, request, ffmeta_path);
    apply_stream_mapping(&mut cmd, &indices, request.audio_transcode, &ext);
    cmd.arg("-f").arg(muxer_format).arg(muxing_path);
    Ok(cmd)
}

fn push_input_args(cmd: &mut Command, req: &MuxRequest, ffmeta: Option<&Path>) -> InputIndices {
    let mut next = 0_usize;
    let is_mp3 = matches!(req.audio_transcode, AudioTranscodeTarget::Mp3Best);
    let mut push = |p: &Path| {
        cmd.arg("-i").arg(p);
        let idx = next;
        next += 1;
        idx
    };

    let video = (!is_mp3)
        .then_some(req.video_path.as_deref())
        .flatten()
        .map(&mut push);
    let audio_src = req
        .audio_path
        .as_deref()
        .or_else(|| is_mp3.then_some(req.video_path.as_deref()).flatten());
    let audio = audio_src.map(&mut push);

    let mut subs = Vec::new();
    if !is_mp3 {
        for sub in &req.subtitles {
            subs.push((push(&sub.path), sanitize_lang_tag(&sub.language)));
        }
    }
    let meta = ffmeta.map(push);
    InputIndices {
        video,
        audio,
        subs,
        meta,
    }
}

fn apply_stream_mapping(
    cmd: &mut Command,
    idx: &InputIndices,
    transcode: AudioTranscodeTarget,
    ext: &str,
) {
    match transcode {
        AudioTranscodeTarget::Mp3Best => {
            if let Some(a) = idx.audio {
                cmd.arg("-map").arg(format!("{a}:a:0"));
            }
            if let Some(m) = idx.meta {
                cmd.arg("-map_metadata").arg(m.to_string());
            }
            cmd.args(["-vn", "-c:a", "libmp3lame", "-q:a", "0"]);
        }
        AudioTranscodeTarget::Copy => {
            match (idx.video, idx.audio) {
                (Some(v), Some(a)) => {
                    cmd.arg("-map")
                        .arg(format!("{v}:v:0"))
                        .arg("-map")
                        .arg(format!("{a}:a:0"));
                }
                (Some(v), None) => {
                    cmd.arg("-map")
                        .arg(format!("{v}:v:0"))
                        .arg("-map")
                        .arg(format!("{v}:a?"));
                }
                (None, Some(a)) => {
                    cmd.arg("-map").arg(format!("{a}:a:0"));
                }
                (None, None) => {}
            }
            for (out_i, (in_i, lang)) in idx.subs.iter().enumerate() {
                cmd.arg("-map").arg(format!("{in_i}:0"));
                cmd.arg(format!("-metadata:s:s:{out_i}"))
                    .arg(format!("language={lang}"));
            }
            if let Some(m) = idx.meta {
                cmd.arg("-map_metadata")
                    .arg(m.to_string())
                    .arg("-map_chapters")
                    .arg(m.to_string());
            }
            cmd.args(["-c", "copy"]);
            if matches!(ext, "mp4" | "m4a" | "m4v") {
                cmd.args(["-movflags", "+faststart"]);
            }
        }
    }
}

fn ffmpeg_format_for_ext(
    ext: &str,
    transcode: AudioTranscodeTarget,
    trace_id: TraceId,
) -> AppResult<&'static str> {
    if matches!(transcode, AudioTranscodeTarget::Mp3Best) {
        return Ok("mp3");
    }
    match ext {
        "mp4" | "m4a" | "m4v" => Ok("mp4"),
        "mkv" => Ok("matroska"),
        "webm" => Ok("webm"),
        "mp3" => Ok("mp3"),
        "opus" => Ok("opus"),
        "ogg" => Ok("ogg"),
        _ => Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Unsupported FFmpeg output container extension `{ext}`"),
        )),
    }
}

fn sanitize_lang_tag(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    if clean.is_empty() {
        "und".to_owned()
    } else {
        clean.to_ascii_lowercase()
    }
}

async fn run_ffmpeg_process(
    cmd: &mut Command,
    max_stderr: usize,
    timeout: Duration,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, std::process::ExitStatus)> {
    let mut child = cmd.spawn().map_err(|err| {
        VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            format!("Failed to spawn verified FFmpeg: {err}"),
        )
    })?;
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill().await;
        return Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "FFmpeg stderr pipe unavailable",
        ));
    };
    let stderr_task = tokio::spawn(read_capped_stderr(stderr, max_stderr));
    let stderr_abort = stderr_task.abort_handle();

    let (err_join, status_res) = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_abort.abort();
            return Err(VortexError::coded(ErrorCode::NetConnectionLost, trace_id, "Cancelled FFmpeg muxing"));
        }
        () = tokio::time::sleep(timeout) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_abort.abort();
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("FFmpeg muxing timed out after {}s", timeout.as_secs()),
            ));
        }
        res = async { (stderr_task.await, child.wait().await) } => res,
    };

    let status = status_res.map_err(|err| {
        VortexError::coded(
            ErrorCode::DiskFileLocked,
            trace_id,
            format!("Failed waiting for FFmpeg: {err}"),
        )
    })?;
    Ok((err_join.unwrap_or_default(), status))
}

async fn read_capped_stderr<R: AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 16 * 1024];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let rem = max_bytes.saturating_sub(out.len());
        if rem > 0
            && let Some(head) = buf.get(..n.min(rem))
        {
            out.extend_from_slice(head);
        }
    }
    out
}

async fn verify_and_commit_muxed_output(
    muxing_path: &Path,
    final_path: &Path,
    trace_id: TraceId,
) -> AppResult<u64> {
    ensure_no_reparse_components(muxing_path, trace_id)?;
    let meta = fs::symlink_metadata(muxing_path)
        .map_err(|err| map_io_error(&err, muxing_path, trace_id))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Muxing output {} is not a safe regular file",
                muxing_path.display()
            ),
        ));
    }
    let output_size = meta.len();
    if output_size == 0 {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "FFmpeg produced an empty 0-byte output at {}",
                muxing_path.display()
            ),
        ));
    }
    ensure_no_reparse_components(final_path, trace_id)?;
    tokio::fs::rename(muxing_path, final_path)
        .await
        .map_err(|err| map_io_error(&err, final_path, trace_id))?;
    Ok(output_size)
}

async fn purge_mux_staging(muxing_path: &Path, ffmeta_path: Option<&Path>, trace_id: TraceId) {
    remove_file_best_effort(muxing_path, trace_id).await;
    if let Some(meta) = ffmeta_path {
        remove_file_best_effort(meta, trace_id).await;
    }
}

async fn cleanup_request_inputs(request: &MuxRequest, trace_id: TraceId) {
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
        warn!(trace_id = %trace_id, path = %path.display(), error = %err, "Failed to remove temp media file");
    }
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

//! Hardened `FFmpeg` command builder with `env_clear()`, `-nostdin`, per-input
//! `-protocol_whitelist file` + explicit `-f <demuxer>` + `file:`-prefixed paths, `-c:s mov_text`,
//! and genuine `-f opus` / `Mp3Best` stream mapping (`C3-049`, `C3-051`, `C3-039`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::process::Command;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::models::{AudioTranscodeTarget, sanitize_subtitle_lang_tag};
use crate::muxer_subtitles::select_subtitle_codec_for_container;
use crate::stream_catalog::sniff_container_from_magic;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Verified local input paired with its explicit `ffmpeg-min` demuxer name (`C3-049`).
pub(crate) struct ResolvedMuxInput {
    pub(crate) path: PathBuf,
    pub(crate) demuxer: &'static str,
    pub(crate) ext: String,
}

/// Verified subtitle input with normalized BCP-47 language tag.
pub(crate) struct ResolvedSubtitleInput {
    pub(crate) input: ResolvedMuxInput,
    pub(crate) language: String,
}

/// Fully validated inputs ready for hardened `FFmpeg` command assembly.
pub(crate) struct PreparedMuxPlan {
    pub(crate) video: Option<ResolvedMuxInput>,
    pub(crate) audio: Option<ResolvedMuxInput>,
    pub(crate) subtitles: Vec<ResolvedSubtitleInput>,
    pub(crate) ffmeta_path: Option<PathBuf>,
    pub(crate) audio_transcode: AudioTranscodeTarget,
    pub(crate) out_ext: String,
    pub(crate) out_format: &'static str,
}

/// Hardened `Command` plus exact reported stream/subtitle/chapter metadata (`C3-051`).
pub(crate) struct BuiltMuxCommand {
    pub(crate) cmd: Command,
    pub(crate) expected_output_streams: usize,
    pub(crate) embedded_subtitles: usize,
    pub(crate) embedded_chapters: usize,
}

/// Validates output extension against `transcode` and returns the explicit `ffmpeg-min` muxer (`C3-051`).
pub(crate) fn ffmpeg_format_for_ext(
    ext: &str,
    transcode: AudioTranscodeTarget,
    trace_id: TraceId,
) -> AppResult<&'static str> {
    if matches!(transcode, AudioTranscodeTarget::Mp3Best) {
        if ext == "mp3" {
            return Ok("mp3");
        }
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Mp3Best transcode requires `.mp3` output extension, rejected `.{ext}`"),
        ));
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

/// Infers an explicit `ffmpeg-min`-supported demuxer from leading magic bytes and extension (`C3-049`).
///
/// Never emits `hls` or `dash` demuxers; rejects unknown extensions without recognized magic.
pub(crate) fn infer_input_demuxer(
    path: &Path,
    header_bytes: &[u8],
    is_subtitle: bool,
    trace_id: TraceId,
) -> AppResult<&'static str> {
    let ext = path_ext_lower(path);
    if is_subtitle {
        return Ok(match ext.as_str() {
            "vtt" | "webvtt" => "webvtt",
            "srt" => "srt",
            "ass" | "ssa" => "ass",
            "ttml" | "xml" | "dfxp" => "ttml",
            _ if header_bytes.starts_with(b"WEBVTT")
                || header_bytes.starts_with(b"\xEF\xBB\xBFWEBVTT") =>
            {
                "webvtt"
            }
            _ => "srt",
        });
    }

    if let Some(demuxer) = demuxer_from_magic(header_bytes) {
        return Ok(demuxer);
    }

    match ext.as_str() {
        "mp4" | "m4a" | "m4v" | "mov" | "m4s" => Ok("mov"),
        "mkv" | "webm" => Ok("matroska"),
        "ts" | "m2ts" => Ok("mpegts"),
        "ogg" | "opus" => Ok("ogg"),
        "mp3" => Ok("mp3"),
        "flac" => Ok("flac"),
        "aac" => Ok("aac"),
        "wav" => Ok("wav"),
        "ac3" => Ok("ac3"),
        "eac3" => Ok("eac3"),
        _ => Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Unsupported FFmpeg input container extension `{ext}`"),
        )),
    }
}

fn demuxer_from_magic(header: &[u8]) -> Option<&'static str> {
    if let Some(ext) = sniff_container_from_magic(header) {
        return Some(match ext {
            "mp4" => "mov",
            "webm" | "mkv" => "matroska",
            "opus" | "ogg" => "ogg",
            "ts" => "mpegts",
            "mp3" => "mp3",
            "flac" => "flac",
            _ => return None,
        });
    }
    if header.len() >= 12 && header.get(0..4) == Some(b"RIFF") && header.get(8..12) == Some(b"WAVE")
    {
        return Some("wav");
    }
    if header.len() >= 2
        && header.first() == Some(&0xFF)
        && header.get(1).is_some_and(|b| (b & 0xF6) == 0xF0)
    {
        return Some("aac");
    }
    None
}

/// Builds a sandboxed `FFmpeg` [`Command`] with `env_clear()`, `-nostdin`, per-input
/// `-protocol_whitelist file -f <demuxer> -i file:<path>`, container-faithful codecs, and
/// `file:<muxing_path>` output (`C3-049`, `C3-051`, `C3-039`).
pub(crate) fn build_hardened_ffmpeg_command(
    ffmpeg_exe: &Path,
    sandbox_tmp_dir: &Path,
    plan: &PreparedMuxPlan,
    muxing_path: &Path,
    chapter_count: usize,
) -> BuiltMuxCommand {
    let mut cmd = Command::new(ffmpeg_exe);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.env_clear();
    apply_minimal_ffmpeg_env(&mut cmd, sandbox_tmp_dir);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(["-nostdin", "-y", "-loglevel", "error"]);

    let indices = push_sandboxed_inputs(&mut cmd, plan);
    let counts = apply_hardened_stream_mapping(&mut cmd, &indices, plan, chapter_count);
    cmd.arg("-f")
        .arg(plan.out_format)
        .arg(format_ffmpeg_file_arg(muxing_path));

    BuiltMuxCommand {
        cmd,
        expected_output_streams: counts.0,
        embedded_subtitles: counts.1,
        embedded_chapters: counts.2,
    }
}

struct InputIndices {
    video: Option<usize>,
    audio: Option<(usize, &'static str)>,
    subs: Vec<(usize, String, String)>,
    meta: Option<usize>,
}

fn push_sandboxed_inputs(cmd: &mut Command, plan: &PreparedMuxPlan) -> InputIndices {
    let mut next = 0_usize;
    let is_mp3 = matches!(plan.audio_transcode, AudioTranscodeTarget::Mp3Best);
    let mut push = |demuxer: &str, path: &Path| {
        cmd.args(["-protocol_whitelist", "file", "-f", demuxer, "-i"])
            .arg(format_ffmpeg_file_arg(path));
        let idx = next;
        next += 1;
        idx
    };

    let video = (!is_mp3)
        .then_some(plan.video.as_ref())
        .flatten()
        .map(|v| push(v.demuxer, &v.path));

    let audio_src = plan
        .audio
        .as_ref()
        .or_else(|| is_mp3.then_some(plan.video.as_ref()).flatten());
    let audio = audio_src.map(|a| (push(a.demuxer, &a.path), a.demuxer));

    let mut subs = Vec::new();
    if !is_mp3 {
        for sub in &plan.subtitles {
            let idx = push(sub.input.demuxer, &sub.input.path);
            subs.push((idx, sub.language.clone(), sub.input.ext.clone()));
        }
    }

    let meta = (!is_mp3)
        .then_some(plan.ffmeta_path.as_deref())
        .flatten()
        .map(|m| push("ffmetadata", m));

    InputIndices {
        video,
        audio,
        subs,
        meta,
    }
}

fn apply_hardened_stream_mapping(
    cmd: &mut Command,
    idx: &InputIndices,
    plan: &PreparedMuxPlan,
    chapter_count: usize,
) -> (usize, usize, usize) {
    match plan.audio_transcode {
        AudioTranscodeTarget::Mp3Best => {
            if let Some((a, demuxer)) = idx.audio {
                cmd.arg("-map").arg(format!("{a}:a:0")).arg("-vn");
                if demuxer == "mp3" {
                    cmd.args(["-c:a", "copy"]);
                } else {
                    cmd.args(["-c:a", "libmp3lame", "-q:a", "0"]);
                }
            }
            (1, 0, 0)
        }
        AudioTranscodeTarget::Copy => apply_copy_stream_mapping(cmd, idx, plan, chapter_count),
    }
}

fn apply_copy_stream_mapping(
    cmd: &mut Command,
    idx: &InputIndices,
    plan: &PreparedMuxPlan,
    chapter_count: usize,
) -> (usize, usize, usize) {
    let base_streams = match (idx.video, idx.audio) {
        (Some(v), Some((a, _))) => {
            cmd.arg("-map")
                .arg(format!("{v}:v:0"))
                .arg("-map")
                .arg(format!("{a}:a:0"));
            2_usize
        }
        (Some(v), None) => {
            cmd.arg("-map")
                .arg(format!("{v}:v:0"))
                .arg("-map")
                .arg(format!("{v}:a?"));
            1_usize
        }
        (None, Some((a, _))) => {
            cmd.arg("-map").arg(format!("{a}:a:0")).arg("-vn");
            1_usize
        }
        (None, None) => 0_usize,
    };

    for (out_i, (in_i, lang, _)) in idx.subs.iter().enumerate() {
        cmd.arg("-map").arg(format!("{in_i}:0"));
        cmd.arg(format!("-metadata:s:s:{out_i}"))
            .arg(format!("language={lang}"));
    }

    let embedded_chapters = if let Some(m) = idx.meta {
        cmd.arg("-map_metadata")
            .arg(m.to_string())
            .arg("-map_chapters")
            .arg(m.to_string());
        chapter_count
    } else {
        0
    };

    apply_copy_codecs(cmd, idx, &plan.out_ext);
    if matches!(plan.out_ext.as_str(), "mp4" | "m4a" | "m4v") {
        cmd.args(["-movflags", "+faststart"]);
    }

    (
        base_streams.saturating_add(idx.subs.len()),
        idx.subs.len(),
        embedded_chapters,
    )
}

fn apply_copy_codecs(cmd: &mut Command, idx: &InputIndices, out_ext: &str) {
    if idx.video.is_none() && idx.audio.is_some() && idx.subs.is_empty() {
        cmd.args(["-c:a", "copy"]);
        return;
    }
    if idx.subs.is_empty() {
        cmd.args(["-c", "copy"]);
        return;
    }

    if idx.video.is_some() {
        cmd.args(["-c:v", "copy"]);
    }
    cmd.args(["-c:a", "copy"]);
    let primary_codec = idx.subs.first().map_or("mov_text", |(_, _, sub_ext)| {
        select_subtitle_codec_for_container(out_ext, sub_ext)
    });
    cmd.args(["-c:s", primary_codec]);
    for (out_i, (_, _, sub_ext)) in idx.subs.iter().enumerate() {
        let codec = select_subtitle_codec_for_container(out_ext, sub_ext);
        if codec != primary_codec {
            cmd.arg(format!("-c:s:{out_i}")).arg(codec);
        }
    }
}

fn apply_minimal_ffmpeg_env(cmd: &mut Command, sandbox_tmp_dir: &Path) {
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "SYSTEMDRIVE", "WINDIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("TEMP", sandbox_tmp_dir);
        cmd.env("TMP", sandbox_tmp_dir);
    }
    #[cfg(not(windows))]
    {
        cmd.env("PATH", "/usr/bin:/bin");
        cmd.env("LC_ALL", "C.UTF-8");
        cmd.env("TMPDIR", sandbox_tmp_dir);
    }
}

/// Formats a verified local path with `file:` prefix so `FFmpeg` never parses leading `-` or
/// remote/filter protocols (`C3-049`).
pub(crate) fn format_ffmpeg_file_arg(path: &Path) -> OsString {
    let mut arg = OsString::from("file:");
    let normalized = strip_win_verbatim_prefix_if_short(path);
    arg.push(normalized.as_os_str());
    arg
}

fn strip_win_verbatim_prefix_if_short(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_prefix(r"\\?\")
            && stripped.len() < 248
            && stripped.as_bytes().get(1) == Some(&b':')
        {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

pub(crate) fn normalize_mux_lang_tag(raw: &str) -> String {
    sanitize_subtitle_lang_tag(raw).map_or_else(|| "und".to_owned(), |s| s.to_ascii_lowercase())
}

pub(crate) fn path_ext_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map_or_default(str::to_ascii_lowercase)
}

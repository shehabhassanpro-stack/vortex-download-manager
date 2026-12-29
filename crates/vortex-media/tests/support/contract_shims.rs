//! Strict contract-verifying `FFmpeg` & `yt-dlp` test shims and deterministic mock fixtures
//! for `R3-T08` (`C3-049`..`C3-053` + `C3-039`).

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ChildJobGuard,
    DesktopShellPort, FileSink, FileSinkFactory, NativeHostRegistryPort, OsClipboardPort,
    OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort, PlatformIntegration,
    ProbeOutcome, ResourceInfo, ResourceRequest, SleepInhibitorGuard, SpaceReservationId,
    TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{ByteRange, HashAlgorithm, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, InstalledToolchains, MediaToolchainConfig,
    MediaToolchainManager, TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest,
    current_target_triple,
};

/// Minimal valid ISO BMFF `ftyp` header accepted by strict contract shims & magic sniffers.
pub const VALID_MP4_MAGIC: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41";

/// Minimal valid `WebM` EBML header (`1A 45 DF A3` + `webm`).
pub const VALID_WEBM_MAGIC: &[u8] =
    b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\x82\x84webm\x42\x87\x81\x02";

/// Minimal valid Ogg Opus header (`OggS` + `OpusHead`).
pub const VALID_OGG_OPUS_MAGIC: &[u8] = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x13OpusHead\x01\x02\x38\x01\x80\xBB\x00\x00\x00\x00\x00";

/// Minimal valid MPEG-TS 188-byte packet starting with sync byte `0x47`.
#[must_use]
pub fn valid_mpegts_bytes(packets: usize) -> Vec<u8> {
    let mut out = vec![0_u8; packets.max(1) * 188];
    for i in 0..packets.max(1) {
        out[i * 188] = 0x47;
    }
    out
}

/// Strict contract-verifying `FFmpeg` executable compiled once per test process (`C3-053`).
///
/// Fails with non-zero exit code (`2`) whenever ANY `C3-049`/`C3-051`/`C3-039` contract is broken:
/// - Missing `-nostdin`, `-y`, or `-loglevel error`
/// - Leaked parent Cargo/proxy/FFREPORT environment variables (`env_clear()` missing)
/// - Any `-i` lacking preceding `-protocol_whitelist file` and explicit `-f <demuxer>`
/// - Any `-i` or output argument lacking `file:` prefix or starting with `-`
/// - Forbidden demuxers (`hls`, `dash`) or demuxers/muxers absent from `build-ffmpeg-min.sh`
/// - `.mp4` output with subtitle input lacking `-c:s mov_text`
/// - `.mkv` output with `.srt` input lacking `-c:s srt` (or `-c:s:0 srt`)
/// - `.opus` output lacking `-f opus`, `-vn`, or `-c:a copy`
/// - Unstripped duplicate mid-file `WEBVTT` or `X-TIMESTAMP-MAP` headers in `WebVTT` inputs
/// - Mismatched container magic bytes (e.g., `WebM` EBML passed with `-f mov`)
pub const STRICT_CONTRACT_FFMPEG_SRC: &str = r#"
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

const ALLOWED_DEMUXERS: &[&str] = &[
    "mov", "matroska", "mpegts", "mp3", "ogg", "flac", "aac", "ac3", "eac3",
    "wav", "concat", "ffmetadata", "srt", "webvtt", "ass", "ttml",
];
const ALLOWED_MUXERS: &[&str] = &[
    "mp4", "mov", "ipod", "matroska", "webm", "mpegts", "mp3", "ogg", "opus",
    "flac", "adts", "wav", "ffmetadata", "srt", "webvtt", "ass",
];

fn fail(code: i32, msg: &str) -> ! {
    eprintln!("CONTRACT_SHIM_ERROR: {msg}");
    std::process::exit(code);
}

fn has_pair(args: &[String], k: &str, v: &str) -> bool {
    args.windows(2).any(|w| w[0] == k && w[1] == v)
}

fn check_magic(demuxer: &str, data: &[u8], path: &str) {
    if data.is_empty() {
        return;
    }
    match demuxer {
        "mov" => {
            if data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
                fail(2, &format!("raw WebM EBML bytes passed as -f mov: {path}"));
            }
            if data.len() >= 8 && &data[4..8] != b"ftyp" && !data.starts_with(b"FTYP") {
                fail(2, &format!("invalid mov/mp4 magic bytes for {path}"));
            }
        }
        "matroska" => {
            if !data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
                fail(2, &format!("invalid matroska/webm EBML magic bytes for {path}"));
            }
        }
        "ogg" => {
            if !data.starts_with(b"OggS") {
                fail(2, &format!("invalid ogg magic bytes for {path}"));
            }
        }
        "mpegts" => {
            if data[0] != 0x47 {
                fail(2, &format!("invalid mpegts 0x47 sync byte for {path}"));
            }
        }
        "webvtt" => {
            let text = String::from_utf8_lossy(data);
            if text.starts_with("WEBVTT") {
                let rest = &text[6..];
                if rest.contains("\nWEBVTT") || text.contains("X-TIMESTAMP-MAP") {
                    fail(2, &format!("unstripped duplicate WEBVTT or X-TIMESTAMP-MAP header in {path}"));
                }
            }
        }
        "ffmetadata" => {
            if !data.starts_with(b";FFMETADATA1") {
                fail(2, &format!("invalid ffmetadata header in {path}"));
            }
        }
        _ => {}
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    // 1. Mandatory global flags
    if !args.iter().any(|a| a == "-nostdin") {
        fail(2, "missing -nostdin");
    }
    if !args.iter().any(|a| a == "-y") {
        fail(2, "missing -y");
    }
    if !has_pair(&args, "-loglevel", "error") {
        fail(2, "missing -loglevel error");
    }

    // 2. Environment scrubbing verification (env_clear() MUST drop Cargo & proxy vars)
    for forbidden_env in ["CARGO_MANIFEST_DIR", "CARGO_PKG_NAME", "FFREPORT", "HTTP_PROXY", "HTTPS_PROXY", "VORTEX_POISON_ENV"] {
        if env::var_os(forbidden_env).is_some() {
            fail(2, &format!("leaked forbidden parent environment variable: {forbidden_env}"));
        }
    }

    // 3. Parse and strictly validate every -i input and output
    let mut inputs: Vec<(String, String)> = Vec::new();
    let mut cur_whitelist: Option<String> = None;
    let mut cur_fmt: Option<String> = None;
    let mut last_output_fmt: Option<String> = None;
    let mut seen_any_input = false;
    let mut i = 0_usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-protocol_whitelist" && i + 1 < args.len() {
            if seen_any_input && i > args.iter().rposition(|a| a == "-i").unwrap_or(0) {
                fail(2, "-protocol_whitelist passed as output option after last -i");
            }
            cur_whitelist = Some(args[i + 1].clone());
            i += 2;
        } else if arg == "-f" && i + 1 < args.len() {
            cur_fmt = Some(args[i + 1].clone());
            last_output_fmt = Some(args[i + 1].clone());
            i += 2;
        } else if arg == "-i" && i + 1 < args.len() {
            seen_any_input = true;
            let raw_in = &args[i + 1];
            if cur_whitelist.as_deref() != Some("file") {
                fail(2, &format!("input `{raw_in}` missing preceding `-protocol_whitelist file`"));
            }
            let Some(demuxer) = cur_fmt.take() else {
                fail(2, &format!("input `{raw_in}` missing preceding explicit `-f <demuxer>`"));
            };
            if !ALLOWED_DEMUXERS.contains(&demuxer.as_str()) {
                fail(2, &format!("disallowed input demuxer `{demuxer}`"));
            }
            if raw_in.starts_with('-') || !raw_in.starts_with("file:") {
                fail(2, &format!("input `{raw_in}` missing `file:` prefix or starts with `-`"));
            }
            cur_whitelist = None;
            inputs.push((demuxer, raw_in.clone()));
            i += 2;
        } else {
            i += 1;
        }
    }

    if inputs.is_empty() {
        fail(2, "no -i inputs supplied");
    }

    let Some(raw_output) = args.last() else {
        fail(2, "missing output path");
    };
    if raw_output.starts_with('-') || !raw_output.starts_with("file:") {
        fail(2, &format!("output `{raw_output}` missing `file:` prefix or starts with `-`"));
    }
    let out_fs_path = PathBuf::from(&raw_output["file:".len()..]);
    let out_str = out_fs_path.to_string_lossy().to_string();
    if !out_str.ends_with(".vortex.muxing") {
        fail(2, &format!("output `{out_str}` does not end with .vortex.muxing"));
    }
    let Some(out_fmt) = last_output_fmt else {
        fail(2, "missing output `-f <muxer>` flag");
    };
    if !ALLOWED_MUXERS.contains(&out_fmt.as_str()) {
        fail(2, &format!("disallowed output muxer `{out_fmt}`"));
    }

    // 4. Adversarial test triggers embedded in output stem
    if out_str.contains("FORCE_HANG") {
        thread::sleep(Duration::from_secs(60));
        return;
    }
    if out_str.contains("FORCE_NOISY_STDERR") {
        let mut stderr = std::io::stderr().lock();
        let line = b"ffmpeg error Cookie: sid=SECRET_STDERR_TOKEN_99 Authorization: Bearer SECRET_BEARER_88 noisy frame padding\n";
        for _ in 0..25_000 {
            let _ = stderr.write_all(line);
        }
        let _ = stderr.flush();
        std::process::exit(7);
    }
    if out_str.contains("FORCE_FAIL") {
        let _ = fs::write(&out_fs_path, b"partial-corrupt-mux");
        eprintln!("simulated ffmpeg failure");
        std::process::exit(9);
    }
    if out_str.contains("FORCE_EMPTY") {
        let _ = fs::File::create(&out_fs_path);
        return;
    }

    // 5. Subtitle & codec contracts (C3-051 / C3-039)
    let has_sub = inputs.iter().any(|(d, _)| matches!(d.as_str(), "webvtt" | "srt" | "ass" | "ttml"));
    if out_fmt == "mp4" && has_sub && !has_pair(&args, "-c:s", "mov_text") {
        fail(2, "MP4 output with text subtitles MUST pass `-c:s mov_text`");
    }
    if out_fmt == "matroska" && inputs.iter().any(|(d, _)| d == "srt") {
        let has_srt = has_pair(&args, "-c:s", "srt") || has_pair(&args, "-c:s:0", "srt");
        if !has_srt {
            fail(2, "MKV output with SRT subtitle MUST pass `-c:s srt`");
        }
    }
    if out_str.contains(".opus.vortex.muxing") {
        if out_fmt != "opus" {
            fail(2, "output targeting .opus MUST pass `-f opus`");
        }
        if !args.iter().any(|a| a == "-vn") {
            fail(2, ".opus remux MUST pass `-vn`");
        }
        let has_audio_copy = has_pair(&args, "-c:a", "copy") || has_pair(&args, "-c", "copy");
        if !has_audio_copy {
            fail(2, ".opus remux MUST pass `-c:a copy`");
        }
    }
    if out_fmt == "mp3" {
        if !args.iter().any(|a| a == "-vn") {
            fail(2, "mp3 output MUST pass `-vn`");
        }
        let ok_mp3_codec = has_pair(&args, "-c:a", "libmp3lame") || has_pair(&args, "-c:a", "copy");
        if !ok_mp3_codec {
            fail(2, "mp3 output MUST pass `-c:a libmp3lame` or `-c:a copy`");
        }
        if has_sub {
            fail(2, "mp3 output MUST NOT map subtitle inputs");
        }
    }

    // 6. Verify every input file exists and obeys magic/WebVTT/ffmetadata contracts
    let mut summaries = Vec::new();
    for (demuxer, raw_in) in &inputs {
        let path_str = &raw_in["file:".len()..];
        let data = fs::read(path_str).unwrap_or_else(|e| fail(2, &format!("cannot read `{path_str}`: {e}")));
        check_magic(demuxer, &data, path_str);
        summaries.push(format!("{demuxer}:{}", data.len()));
    }

    // 7. Write syntactically valid output container magic + audit trailer
    let mut payload: Vec<u8> = match out_fmt.as_str() {
        "mp4" | "mov" | "ipod" => b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41\x00\x00\x00\x08moov".to_vec(),
        "opus" => b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x13OpusHead\x01\x02\x38\x01\x80\xBB\x00\x00\x00\x00\x00".to_vec(),
        "ogg" => b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x04vorb".to_vec(),
        "webm" => b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\x82\x84webm".to_vec(),
        "matroska" => b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\x82\x88matroska".to_vec(),
        "mp3" => b"ID3\x03\x00\x00\x00\x00\x00\x00\xFF\xFB\x90\x00".to_vec(),
        _ => b"VTXOUT".to_vec(),
    };
    let trailer = format!("\nVTX_CONTRACT_ARGS:{}\nVTX_CONTRACT_INPUTS:{}\n", args.join("|"), summaries.join(","));
    payload.extend_from_slice(trailer.as_bytes());

    let mut out = fs::File::create(&out_fs_path).unwrap_or_else(|e| fail(2, &format!("create output failed: {e}")));
    out.write_all(&payload).unwrap_or_else(|e| fail(2, &format!("write output failed: {e}")));
    out.sync_all().unwrap_or_else(|e| fail(2, &format!("sync output failed: {e}")));
}
"#;

pub struct CompiledContractShims {
    _dir: TempDir,
    pub ffmpeg_exe_path: PathBuf,
    pub ffmpeg_bytes: Vec<u8>,
    pub ytdlp_placeholder_bytes: Vec<u8>,
}

/// Compiles [`STRICT_CONTRACT_FFMPEG_SRC`] once per test binary and caches the binary path + bytes.
pub fn compiled_contract_shims() -> &'static CompiledContractShims {
    static CACHE: OnceLock<CompiledContractShims> = OnceLock::new();
    CACHE.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for contract shims");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;
        let src = dir.path().join("contract_ffmpeg.rs");
        let exe = dir.path().join(format!("ffmpeg{suffix}"));
        fs::write(&src, STRICT_CONTRACT_FFMPEG_SRC).expect("write contract_ffmpeg.rs");
        let status = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .expect("invoke rustc for contract ffmpeg shim");
        assert!(
            status.success(),
            "rustc failed building contract ffmpeg shim"
        );
        let ffmpeg_bytes = fs::read(&exe).expect("read compiled contract ffmpeg");
        CompiledContractShims {
            _dir: dir,
            ffmpeg_exe_path: exe,
            ffmpeg_bytes,
            ytdlp_placeholder_bytes: b"YTDLP_CONTRACT_PLACEHOLDER_BIN".to_vec(),
        }
    })
}

pub fn sha256_lower_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

/// Spy [`ChildJobGuard`] counting active and dropped Win32 Job Object bindings.
#[derive(Debug)]
struct SpyJobGuard {
    dropped_counter: Arc<AtomicUsize>,
}

impl ChildJobGuard for SpyJobGuard {}

impl Drop for SpyJobGuard {
    fn drop(&mut self) {
        self.dropped_counter.fetch_add(1, Ordering::SeqCst);
    }
}

/// Spy [`PlatformIntegration`] recording Job-Object bindings, ACL calls, and handle verifications.
#[derive(Debug, Default)]
pub struct SpyPlatformIntegration {
    pub job_bind_calls: AtomicUsize,
    pub job_drop_calls: Arc<AtomicUsize>,
    pub bound_pids: Mutex<Vec<u32>>,
    pub acl_calls: AtomicUsize,
}

impl OsIdentityPort for SpyPlatformIntegration {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-0-0-0-1000".to_owned())
    }
}

impl OsPowerPort for SpyPlatformIntegration {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        struct NoopSleep;
        impl SleepInhibitorGuard for NoopSleep {}
        Ok(Box::new(NoopSleep))
    }

    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

#[async_trait]
impl OsSecurityPort for SpyPlatformIntegration {
    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        self.acl_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn verify_open_file_handle(
        &self,
        _file: &fs::File,
        anchor_dir: &Path,
        _trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        Ok(anchor_dir.to_path_buf())
    }

    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>> {
        self.job_bind_calls.fetch_add(1, Ordering::SeqCst);
        self.bound_pids.lock().unwrap().push(pid);
        Ok(Box::new(SpyJobGuard {
            dropped_counter: Arc::clone(&self.job_drop_calls),
        }))
    }
}

impl NativeHostRegistryPort for SpyPlatformIntegration {
    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
}

impl OsNetworkProbePort for SpyPlatformIntegration {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for SpyPlatformIntegration {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        Some(10 * 1024 * 1024 * 1024)
    }

    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        Ok(None)
    }

    fn reveal_in_file_manager(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_file_safely(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_url_in_browser(&self, _url: &str, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

impl OsClipboardPort for SpyPlatformIntegration {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }

    fn read_clipboard_unprotected_text(
        &self,
        _max_utf16_units: usize,
    ) -> Option<vortex_observability::SecretString> {
        None
    }

    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0xA5);
        Ok(())
    }
}

struct MemoryBlobStream(Option<Bytes>);

impl ByteStream for MemoryBlobStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(self.0.take()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct SignedToolBlobSource {
    blobs: BTreeMap<String, Vec<u8>>,
}

#[async_trait]
impl ByteSource for SignedToolBlobSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let Some(bytes) = self.blobs.get(&req.url) else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                "unknown tool url",
            ));
        };
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(bytes.len()).unwrap()),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(MemoryBlobStream(Some(Bytes::copy_from_slice(bytes)))),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            req.trace_id,
            "unused",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(
        &self,
        _scheme: &str,
        _ip: std::net::IpAddr,
        _ttl: std::time::Duration,
    ) {
    }
}

/// Installs signed `ContractFfmpegShim` + placeholder `yt-dlp` under `toolchains_root`.
pub async fn install_signed_contract_toolchains(
    toolchains_root: &Path,
) -> (
    Arc<MediaToolchainManager>,
    InstalledToolchains,
    Arc<SpyPlatformIntegration>,
) {
    let shims = compiled_contract_shims();
    let suffix = std::env::consts::EXE_SUFFIX;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_key: [u8; ED25519_PUBLIC_KEY_LEN] = kp.public_key().as_ref().try_into().unwrap();

    let ytdlp_url = format!("https://releases.vortex.test/yt-dlp{suffix}");
    let ffmpeg_url = format!("https://releases.vortex.test/ffmpeg{suffix}");
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.12.28".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: ytdlp_url.clone(),
                sha256: sha256_lower_hex(&shims.ytdlp_placeholder_bytes),
                size_bytes: u64::try_from(shims.ytdlp_placeholder_bytes.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ffmpeg_url.clone(),
                sha256: sha256_lower_hex(&shims.ffmpeg_bytes),
                size_bytes: u64::try_from(shims.ffmpeg_bytes.len()).unwrap(),
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );
    let manifest = ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: 1,
        published_at_ms: 1_766_000_000_000,
        artifacts,
    };
    let raw_manifest = serde_json::to_vec(&manifest).unwrap();
    let sig_hex = hex::encode(kp.sign(&raw_manifest).as_ref());

    let mut blobs = BTreeMap::new();
    blobs.insert(ytdlp_url, shims.ytdlp_placeholder_bytes.clone());
    blobs.insert(ffmpeg_url, shims.ffmpeg_bytes.clone());
    let tool_source: Arc<dyn ByteSource> = Arc::new(SignedToolBlobSource { blobs });

    let spy_platform = Arc::new(SpyPlatformIntegration::default());
    let mut cfg = MediaToolchainConfig::try_new(toolchains_root.to_path_buf(), pub_key, 1).unwrap();
    cfg.allow_private_redirect = true;
    let mgr = Arc::new(MediaToolchainManager::new(
        cfg,
        tool_source,
        Some(spy_platform.clone() as Arc<dyn PlatformIntegration>),
    ));
    let installed = mgr
        .ensure_installed(
            &raw_manifest,
            &sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("install signed contract toolchains");
    (mgr, installed, spy_platform)
}

/// Deterministic mock [`VolumeSpaceLedger`] accurately tracking active reservations, releases,
/// peak reservations, and optional FAT32 file-size cap (`C3-052`, `C3-053`).
#[derive(Debug)]
pub struct TrackingVolumeSpaceLedger {
    free_bytes: u64,
    max_file_bytes: Option<u64>,
    next_id: AtomicU64,
    active: Mutex<HashMap<SpaceReservationId, u64>>,
    peak_reserved: AtomicU64,
    reserve_calls: AtomicUsize,
}

impl TrackingVolumeSpaceLedger {
    #[must_use]
    pub fn new(free_bytes: u64) -> Self {
        Self {
            free_bytes,
            max_file_bytes: None,
            next_id: AtomicU64::new(1),
            active: Mutex::new(HashMap::new()),
            peak_reserved: AtomicU64::new(0),
            reserve_calls: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_file_bytes = Some(max_bytes);
        self
    }

    #[must_use]
    pub fn active_reserved_bytes(&self) -> u64 {
        self.active.lock().unwrap().values().copied().sum()
    }

    #[must_use]
    pub fn active_reservation_count(&self) -> usize {
        self.active.lock().unwrap().len()
    }

    #[must_use]
    pub fn peak_reserved_bytes(&self) -> u64 {
        self.peak_reserved.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn reserve_call_count(&self) -> usize {
        self.reserve_calls.load(Ordering::Acquire)
    }
}

impl VolumeSpaceLedger for TrackingVolumeSpaceLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        self.reserve_calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.active.lock().unwrap();
        let current: u64 = guard.values().copied().sum();
        let Some(new_total) = current.checked_add(bytes) else {
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                "space reservation overflow",
            ));
        };
        let Some(needed) = new_total.checked_add(min_free_reserve) else {
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                "space safety reserve overflow",
            ));
        };
        if self.free_bytes < needed {
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                format!("free {} < required {needed}", self.free_bytes),
            ));
        }
        let id = SpaceReservationId(self.next_id.fetch_add(1, Ordering::SeqCst));
        guard.insert(id, bytes);
        let _ = self.peak_reserved.fetch_max(new_total, Ordering::AcqRel);
        Ok(id)
    }

    fn record_written(&self, id: SpaceReservationId, written_bytes: u64) {
        let mut guard = self.active.lock().unwrap();
        if let Some(rem) = guard.get_mut(&id) {
            *rem = rem.saturating_sub(written_bytes);
        }
    }

    fn release(&self, id: SpaceReservationId) {
        self.active.lock().unwrap().remove(&id);
    }

    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(self.free_bytes)
    }

    fn check_file_size_supported(
        &self,
        _target_dir: &Path,
        total_size: u64,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if let Some(max) = self.max_file_bytes
            && total_size > max
        {
            return Err(VortexError::coded(
                ErrorCode::DiskFilesystemLimit,
                trace_id,
                format!("size {total_size} exceeds filesystem max {max}"),
            ));
        }
        Ok(())
    }
}

/// [`FileSinkFactory`] delegating file operations to [`SparseFileSinkFactory`] while exposing a
/// programmable [`TrackingVolumeSpaceLedger`].
pub struct CustomLedgerSinkFactory {
    pub ledger: Arc<TrackingVolumeSpaceLedger>,
    pub inner: SparseFileSinkFactory,
}

#[async_trait]
impl FileSinkFactory for CustomLedgerSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        self.inner.open(temp_path, meta_path, trace_id).await
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::clone(&self.ledger) as Arc<dyn VolumeSpaceLedger>
    }

    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        self.inner
            .compute_file_hash(path, algorithm, trace_id)
            .await
    }

    async fn read_existing_slice(
        &self,
        temp_path: &Path,
        meta_path: &Path,
        offset: u64,
        len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        self.inner
            .read_existing_slice(temp_path, meta_path, offset, len, trace_id)
            .await
    }
}

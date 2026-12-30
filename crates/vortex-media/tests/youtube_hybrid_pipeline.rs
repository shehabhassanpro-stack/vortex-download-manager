//! Deterministic offline & `TestLab` integration tests for `P2-T08a` (`YouTube` & general-site
//! 3-stage hybrid media pipeline — `ADR-020`).
//!
//! Covers:
//! 1. `9 MiB` range lease cap proof on `TestLab` (`/max-range-policed/{max_range_bytes}/{size}`)
//!    driving parallel `22 MiB` video + `4 MiB` audio tracks through `EngineSupervisor` with `0`
//!    range violations and exact `SHA-256` digests (plus negative control for uncapped requests).
//! 2. End-to-end 3-stage hybrid orchestrator test with signed native offline fake `yt-dlp.exe` and
//!    `ffmpeg.exe` binaries (single video + `en`/`ar` subtitles + `FFMETADATA1` chapters + atomic
//!    `.vortex.muxing` -> `.mp4` commit & temp cleanup, plus playlist resolution & `MP3` transcode).
//! 3. Strict `ADR-011` DRM rejection (`VTX-SEC-002`) before any stream download.
//! 4. `TH-19` argument-injection URL & header rejection (`VTX-SEC-001`) + `TH-28`/`TH-31` RAII
//!    ephemeral cookie zeroization & unlink on both success and mid-run `CancellationToken` abort.
//! 5. Upfront `2x` disk space guard (`VTX-DISK-001`) via mock `VolumeSpaceLedger`.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber as _;
use vortex_application::{
    AppConfig, AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, ConfigPort as _,
    DesktopShellPort, DownloadLifecyclePort as _, DownloadRepository as _, EventBus, FileSink,
    FileSinkFactory, NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort,
    OsPowerPort, OsSecurityPort, PlatformIntegration, ProbeOutcome, ResourceInfo, ResourceRequest,
    SleepInhibitorGuard, SpaceReservationId, TransportMetrics, VolumeSpaceLedger,
};
use vortex_domain::{
    ByteRange, CategoryId, Download, DownloadId, DownloadState, Priority, QueueId, Resource,
    ResumeValidators, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ArtifactSpec, AudioTranscodeTarget, ED25519_PUBLIC_KEY_LEN, InstalledToolchains,
    MEDIA_MUX_SAFETY_FLOOR_BYTES, MediaAuthContext, MediaChapter, MediaDownloadOrchestrator,
    MediaDownloadRequest, MediaOrchestratorConfig, MediaToolchainConfig, MediaToolchainManager,
    MuxConfig, QualityProfile, QualityProfileKind, ResolveMode, ResolvedMedia, StreamSource,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest,
    YOUTUBE_RANGE_LEASE_CAP_BYTES, YtDlpConfig, YtDlpResolver, current_target_triple,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

// ============================================================================
// Offline Native Fake `yt-dlp` & `ffmpeg` Executables (Compiled Once via `rustc`)
// ============================================================================

struct CompiledFakeBinaries {
    _dir: TempDir,
    yt_dlp_bytes: Vec<u8>,
    ffmpeg_bytes: Vec<u8>,
}

const FAKE_YTDLP_SRC: &str = r##"
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let required = [
        "--dump-single-json",
        "--no-exec",
        "--no-config-locations",
        "--ignore-config",
        "--no-warnings",
        "--no-progress",
        "--socket-timeout",
        "20",
        "--",
    ];
    for flag in required {
        if !args.iter().any(|a| a == flag) {
            eprintln!("missing mandatory hardening flag: {flag}");
            std::process::exit(2);
        }
    }

    let dash_pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let target_url = args.get(dash_pos + 1).cloned().unwrap_or_default();
    if target_url.starts_with('-') || !(target_url.starts_with("http://") || target_url.starts_with("https://")) {
        eprintln!("invalid target url after --: {target_url}");
        std::process::exit(3);
    }

    // Verify cookie file exists and is Netscape-formatted if `--cookies` was supplied.
    if let Some(c_idx) = args.iter().position(|a| a == "--cookies") {
        let cookie_path = args.get(c_idx + 1).cloned().unwrap_or_default();
        let contents = fs::read_to_string(&cookie_path).unwrap_or_default();
        if !contents.contains("# Netscape HTTP Cookie File") {
            eprintln!("cookie file missing Netscape header");
            std::process::exit(4);
        }
        if let Some(marker) = extract_query_param(&target_url, "cookie_marker") {
            let decoded = percent_decode(&marker);
            let _ = fs::write(&decoded, format!("seen:{cookie_path}\n{contents}"));
        }
    }

    if let Some(delay_str) = extract_query_param(&target_url, "sleep_ms") {
        if let Ok(ms) = delay_str.parse::<u64>() {
            thread::sleep(Duration::from_millis(ms));
        }
    }

    if let Some(fixture_raw) = extract_query_param(&target_url, "fixture") {
        let fixture_path = PathBuf::from(percent_decode(&fixture_raw));
        let json = fs::read(&fixture_path).expect("fixture JSON missing");
        std::io::stdout().write_all(&json).expect("stdout write");
        return;
    }

    if target_url.contains("mode=drm") {
        println!(r#"{{"id":"drm1","title":"Protected Movie","_drm":"widevine","formats":[]}}"#);
        return;
    }

    println!(r#"{{"id":"ok1","title":"Simple Video","url":"https://cdn.example.invalid/v.mp4","ext":"mp4","vcodec":"avc1","acodec":"mp4a","height":720,"filesize":1024}}"#);
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let prefix = format!("{key}=");
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix(&prefix) {
            return Some(v.to_owned());
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
"##;

const FAKE_FFMPEG_SRC: &str = r#"
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

fn strip_file_prefix(raw: &str) -> PathBuf {
    let stripped = raw.strip_prefix("file:").unwrap_or_else(|| {
        eprintln!("expected file: prefix on path arg: {raw}");
        std::process::exit(6);
    });
    PathBuf::from(stripped)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if !args.iter().any(|a| a == "-nostdin") || !args.iter().any(|a| a == "-y") {
        eprintln!("missing mandatory -nostdin / -y flags");
        std::process::exit(2);
    }
    if env::var_os("CARGO_MANIFEST_DIR").is_some() {
        eprintln!("leaked parent CARGO_MANIFEST_DIR env var");
        std::process::exit(2);
    }

    let mut inputs: Vec<(String, PathBuf)> = Vec::new();
    let mut cur_wl = false;
    let mut cur_fmt: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-protocol_whitelist" && i + 1 < args.len() {
            cur_wl = args[i + 1] == "file";
            i += 2;
        } else if args[i] == "-f" && i + 1 < args.len() {
            cur_fmt = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "-i" && i + 1 < args.len() {
            if !cur_wl {
                eprintln!("input missing -protocol_whitelist file");
                std::process::exit(2);
            }
            let fmt = cur_fmt.take().unwrap_or_else(|| {
                eprintln!("input missing explicit -f <demuxer>");
                std::process::exit(2);
            });
            inputs.push((fmt, strip_file_prefix(&args[i + 1])));
            cur_wl = false;
            i += 2;
        } else {
            i += 1;
        }
    }
    if inputs.is_empty() {
        eprintln!("no -i inputs provided");
        std::process::exit(3);
    }
    let output_path = strip_file_prefix(args.last().expect("missing output path"));
    if !output_path.to_string_lossy().ends_with(".vortex.muxing") {
        eprintln!("expected atomic .vortex.muxing output staging path, got {}", output_path.display());
        std::process::exit(4);
    }

    if output_path.to_string_lossy().contains("FORCE_FAIL") {
        let _ = fs::write(&output_path, b"partial-corrupt-muxing-payload");
        eprintln!("simulated ffmpeg mux failure");
        std::process::exit(9);
    }

    let is_mp3 = args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "libmp3lame");
    let is_copy = args.windows(2).any(|w| w[0] == "-c" && w[1] == "copy")
        || (args.windows(2).any(|w| w[0] == "-c:v" && w[1] == "copy")
            && args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "copy"));
    if !is_mp3 && !is_copy {
        eprintln!("expected either stream copy or -c:a libmp3lame");
        std::process::exit(5);
    }
    let has_subs = inputs.iter().any(|(d, _)| matches!(d.as_str(), "webvtt" | "srt" | "ass" | "ttml"));
    if cur_fmt.as_deref() == Some("mp4") && has_subs && !args.windows(2).any(|w| w[0] == "-c:s" && w[1] == "mov_text") {
        eprintln!("MP4 output with subtitles MUST pass -c:s mov_text");
        std::process::exit(5);
    }

    let mut out = fs::File::create(&output_path).expect("create mux output");
    let mode = if is_mp3 { "MP3_TRANSCODE" } else { "STREAM_COPY" };
    writeln!(out, "VORTEX_MUX_OK:{mode}").expect("write header");
    writeln!(out, "ARGS:{}", args.join("|")).expect("write args");
    writeln!(out, "INPUT_COUNT:{}", inputs.len()).expect("write count");
    for (_fmt, inp) in &inputs {
        let data = fs::read(inp).expect("read mux input");
        let sum: u64 = data.iter().fold(0_u64, |acc, &b| acc.wrapping_add(u64::from(b)));
        writeln!(out, "INPUT_LEN={}:SUM={}", data.len(), sum).expect("write input summary");
        if data.starts_with(b";FFMETADATA1") {
            let text = String::from_utf8_lossy(&data);
            writeln!(out, "CHAPTERS_EMBEDDED:{}", text.matches("[CHAPTER]").count()).expect("write chapters");
        }
    }
    out.sync_all().expect("sync mux output");
}
"#;

fn compiled_fake_binaries() -> &'static CompiledFakeBinaries {
    static CACHE: OnceLock<CompiledFakeBinaries> = OnceLock::new();
    CACHE.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for fake binaries");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let exe_suffix = std::env::consts::EXE_SUFFIX;

        let ytdlp_rs = dir.path().join("fake_ytdlp.rs");
        let ytdlp_exe = dir.path().join(format!("yt-dlp{exe_suffix}"));
        fs::write(&ytdlp_rs, FAKE_YTDLP_SRC).expect("write fake_ytdlp.rs");
        let st1 = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&ytdlp_rs)
            .arg("-o")
            .arg(&ytdlp_exe)
            .status()
            .expect("invoke rustc for fake yt-dlp");
        assert!(st1.success(), "rustc failed building fake yt-dlp");

        let ffmpeg_rs = dir.path().join("fake_ffmpeg.rs");
        let ffmpeg_exe = dir.path().join(format!("ffmpeg{exe_suffix}"));
        fs::write(&ffmpeg_rs, FAKE_FFMPEG_SRC).expect("write fake_ffmpeg.rs");
        let st2 = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&ffmpeg_rs)
            .arg("-o")
            .arg(&ffmpeg_exe)
            .status()
            .expect("invoke rustc for fake ffmpeg");
        assert!(st2.success(), "rustc failed building fake ffmpeg");

        CompiledFakeBinaries {
            yt_dlp_bytes: fs::read(&ytdlp_exe).expect("read compiled fake yt-dlp"),
            ffmpeg_bytes: fs::read(&ffmpeg_exe).expect("read compiled fake ffmpeg"),
            _dir: dir,
        }
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn file_sha256_hex(path: &Path) -> String {
    let data = fs::read(path).expect("read file for sha256");
    sha256_hex(&data)
}

fn percent_encode_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() * 3);
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(*b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

// ============================================================================
// Mock Helpers for Signed Toolchain Install, Platform & Disk Space Ledger
// ============================================================================

struct MemStream {
    chunks: VecDeque<Bytes>,
}

impl ByteStream for MemStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(self.chunks.pop_front()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct InMemoryToolchainByteSource {
    blobs: BTreeMap<String, Vec<u8>>,
    probe_calls: AtomicUsize,
}

#[async_trait]
impl ByteSource for InMemoryToolchainByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        let Some(payload) = self.blobs.get(&req.url) else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                format!("No mock blob for {}", req.url),
            ));
        };
        let mut chunks = VecDeque::new();
        for slice in payload.chunks(64 * 1024) {
            chunks.push_back(Bytes::copy_from_slice(slice));
        }
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(payload.len() as u64),
                supports_range: false,
                mime_type: Some("application/octet-stream".to_owned()),
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(MemStream { chunks }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::ResRangeUnsupported,
            req.trace_id,
            "open_range unused for toolchain mock",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

struct DummySleepGuard;
impl SleepInhibitorGuard for DummySleepGuard {}

struct TestPlatform {
    acl_calls: AtomicUsize,
}

impl OsIdentityPort for TestPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for TestPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        _trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Ok(Box::new(DummySleepGuard))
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
impl OsSecurityPort for TestPlatform {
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
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<std::path::PathBuf> {
        vortex_platform::verify_open_file_handle(file, anchor_dir, trace_id)
    }

    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        vortex_platform::bind_pid_to_kill_on_close_job(pid, trace_id)
    }
}

impl NativeHostRegistryPort for TestPlatform {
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

impl OsNetworkProbePort for TestPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for TestPlatform {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        None
    }

    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<std::path::PathBuf>> {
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

impl OsClipboardPort for TestPlatform {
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

async fn install_signed_fake_toolchains(
    root: &Path,
) -> (
    Arc<MediaToolchainManager>,
    InstalledToolchains,
    Arc<TestPlatform>,
) {
    let bins = compiled_fake_binaries();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_key = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pub_key.copy_from_slice(kp.public_key().as_ref());

    let ytdlp_url = "https://releases.vortex.invalid/yt-dlp.exe".to_owned();
    let ffmpeg_url = "https://releases.vortex.invalid/ffmpeg.exe".to_owned();
    let exe_suffix = std::env::consts::EXE_SUFFIX;

    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.12.01".to_owned(),
                filename: format!("yt-dlp{exe_suffix}"),
                url: ytdlp_url.clone(),
                sha256: sha256_hex(&bins.yt_dlp_bytes),
                size_bytes: bins.yt_dlp_bytes.len() as u64,
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{exe_suffix}"),
                url: ffmpeg_url.clone(),
                sha256: sha256_hex(&bins.ffmpeg_bytes),
                size_bytes: bins.ffmpeg_bytes.len() as u64,
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );

    let manifest = ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: 1,
        published_at_ms: 1_765_000_000_000,
        artifacts,
    };
    let raw_manifest = serde_json::to_vec(&manifest).unwrap();
    let sig_hex = hex::encode(kp.sign(&raw_manifest).as_ref());

    let mut blobs = BTreeMap::new();
    blobs.insert(ytdlp_url, bins.yt_dlp_bytes.clone());
    blobs.insert(ffmpeg_url, bins.ffmpeg_bytes.clone());
    let tc_bs: Arc<dyn ByteSource> = Arc::new(InMemoryToolchainByteSource {
        blobs,
        probe_calls: AtomicUsize::new(0),
    });

    let platform = Arc::new(TestPlatform {
        acl_calls: AtomicUsize::new(0),
    });
    let mgr = Arc::new(MediaToolchainManager::new(
        MediaToolchainConfig::new(root.to_path_buf(), pub_key, 1),
        tc_bs,
        Some(platform.clone() as Arc<dyn PlatformIntegration>),
    ));
    let installed = mgr
        .ensure_installed(
            &raw_manifest,
            &sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("install signed fake toolchains");
    (mgr, installed, platform)
}

/// Mock [`VolumeSpaceLedger`] with programmable physical free space for upfront `2x` guard tests.
struct FixedFreeSpaceLedger {
    free_bytes: u64,
    active: Mutex<BTreeMap<u64, u64>>,
    next_id: AtomicU64,
    last_requested_reserve: Mutex<Option<(u64, u64)>>,
}

impl FixedFreeSpaceLedger {
    fn new(free_bytes: u64) -> Self {
        Self {
            free_bytes,
            active: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            last_requested_reserve: Mutex::new(None),
        }
    }
}

impl VolumeSpaceLedger for FixedFreeSpaceLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        bytes: u64,
        min_free_reserve: u64,
        trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        *self.last_requested_reserve.lock().unwrap() = Some((bytes, min_free_reserve));
        let mut guard = self.active.lock().unwrap();
        let current: u64 = guard.values().copied().sum();
        let needed = current
            .saturating_add(bytes)
            .saturating_add(min_free_reserve);
        if self.free_bytes < needed {
            return Err(VortexError::coded(
                ErrorCode::DiskInsufficientSpace,
                trace_id,
                format!(
                    "Insufficient disk space for 2x media muxing: free={} < required={needed}",
                    self.free_bytes
                ),
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        guard.insert(id, bytes);
        Ok(SpaceReservationId(id))
    }

    fn record_written(&self, id: SpaceReservationId, written_bytes: u64) {
        if let Some(rem) = self.active.lock().unwrap().get_mut(&id.0) {
            *rem = rem.saturating_sub(written_bytes);
        }
    }

    fn release(&self, id: SpaceReservationId) {
        self.active.lock().unwrap().remove(&id.0);
    }

    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(self.free_bytes)
    }

    fn check_file_size_supported(
        &self,
        _target_dir: &Path,
        _total_size: u64,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }
}

struct CustomLedgerSinkFactory {
    ledger: Arc<dyn VolumeSpaceLedger>,
    inner: SparseFileSinkFactory,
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
        Arc::clone(&self.ledger)
    }

    async fn compute_file_hash(
        &self,
        path: &Path,
        algorithm: vortex_domain::HashAlgorithm,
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

// ============================================================================
// Test 1: `9 MiB` Lease Cap Proof on `TestLab` via `EngineSupervisor`
// ============================================================================

async fn spawn_test_supervisor(
    dir: &Path,
    dl_dir: &Path,
    byte_source: Arc<dyn ByteSource>,
    clock: Arc<SystemClock>,
    trace: TraceId,
) -> (Arc<EngineSupervisor>, Arc<SqliteDownloadRepository>) {
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.join("vortex.db"),
        &[],
        dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    let cfg = AppConfig {
        default_download_dir: dl_dir.to_path_buf(),
        max_connections_per_download: 4,
        max_concurrent_downloads: 4,
        auto_scale_connections: true,
        ..AppConfig::default()
    };
    cfg_mgr.update(cfg, trace).await.unwrap();

    let bus = Arc::new(BroadcastEventBus::default());
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::default());
    let platform: Arc<dyn PlatformIntegration> = Arc::new(TestPlatform {
        acl_calls: AtomicUsize::new(0),
    });
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform,
        config_port: cfg_mgr,
        event_bus: bus as Arc<dyn EventBus>,
        clock,
    });
    (sup, repo)
}

fn new_capped_download(
    url: String,
    dl_dir: &Path,
    filename: &str,
    category: &'static str,
    cap: u64,
    trace: TraceId,
) -> Download {
    let mut res = Resource::new(url.clone());
    res.max_chunk_lease_bytes = Some(cap);
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: res,
        url_redacted: url,
        save_dir: dl_dir.to_path_buf(),
        file_name: filename.to_owned(),
        category_id: CategoryId::new(category).unwrap(),
        queue_id: QueueId::main_queue(),
        priority: Priority::High,
        expected_hash: None,
        now_ms: 1_765_000_000_000,
        trace_id: trace,
    })
    .unwrap();
    dl
}

#[tokio::test]
async fn test_1_nine_mib_lease_cap_proof_on_testlab_via_engine_supervisor() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = TempDir::new().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );

    let cap = YOUTUBE_RANGE_LEASE_CAP_BYTES;
    let video_size: u64 = 22 * 1024 * 1024;
    let audio_size: u64 = 4 * 1024 * 1024;
    let video_url = format!(
        "{}/max-range-policed/{cap}/{video_size}?seed=101",
        lab.base_url()
    );
    let audio_url = format!(
        "{}/max-range-policed/{cap}/{audio_size}?seed=202",
        lab.base_url()
    );

    let uncapped_req = ResourceRequest::new(DownloadId::new(), video_url.clone(), TraceId::new());
    let uncapped_err = byte_source
        .probe_and_stream(&uncapped_req)
        .await
        .expect_err("uncapped open-ended probe must violate max-range policy");
    assert_eq!(uncapped_err.code(), ErrorCode::ResLinkExpired);
    let violations_before = lab.telemetry().range_policy_violations;
    assert_eq!(violations_before, 1);

    let trace = TraceId::new();
    let (sup, repo) = spawn_test_supervisor(dir.path(), &dl_dir, byte_source, clock, trace).await;
    let video_dl = new_capped_download(
        video_url,
        &dl_dir,
        "video_22mib.mp4",
        CategoryId::VIDEO,
        cap,
        trace,
    );
    let audio_dl = new_capped_download(
        audio_url,
        &dl_dir,
        "audio_4mib.m4a",
        CategoryId::AUDIO,
        cap,
        trace,
    );
    let (video_id, audio_id) = (video_dl.id(), audio_dl.id());

    tokio::try_join!(
        sup.start_download(video_dl, None, trace),
        sup.start_download(audio_dl, None, trace)
    )
    .expect("start parallel video + audio downloads");

    wait_download_completed(&repo, video_id, Duration::from_secs(30)).await;
    wait_download_completed(&repo, audio_id, Duration::from_secs(30)).await;
    sup.shutdown_gracefully(trace).await.unwrap();

    let stats = lab.telemetry();
    assert_eq!(stats.range_policy_violations, violations_before);
    assert!(stats.range_policed_requests >= 4);

    let (video_path, audio_path) = (
        dl_dir.join("video_22mib.mp4"),
        dl_dir.join("audio_4mib.m4a"),
    );
    assert_eq!(fs::metadata(&video_path).unwrap().len(), video_size);
    assert_eq!(fs::metadata(&audio_path).unwrap().len(), audio_size);
    assert_eq!(
        file_sha256_hex(&video_path),
        deterministic_sha256(101, video_size)
    );
    assert_eq!(
        file_sha256_hex(&audio_path),
        deterministic_sha256(202, audio_size)
    );
}

async fn wait_download_completed(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(dl) = repo.find(id, TraceId::new()).await.unwrap() {
            match dl.state() {
                DownloadState::Completed { .. } => return,
                DownloadState::Failed { error, .. } => {
                    panic!("download {id} failed unexpectedly: {error:?}");
                }
                DownloadState::NeedsAttention {
                    reason_code,
                    detail,
                    ..
                } => {
                    panic!("download {id} entered NeedsAttention ({reason_code}): {detail}");
                }
                _ => {}
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for download {id} completion"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ============================================================================
// Test 2: End-to-End 3-Stage Hybrid Orchestrator + Playlist + MP3 Transcode
// ============================================================================

fn write_video_fixture(
    dir: &Path,
    base_url: &str,
    video_size: u64,
    audio_size: u64,
) -> std::path::PathBuf {
    let cap = YOUTUBE_RANGE_LEASE_CAP_BYTES;
    let fixture_json = serde_json::json!({
        "id": "vtx4k60",
        "title": "Demo \u{202E}Video: 4K/HDR Benchmark",
        "duration": 180.0,
        "uploader": "Vortex Media Lab",
        "thumbnail": "https://i.ytimg.com/vi/vtx4k60/maxresdefault.jpg",
        "chapters": [
            { "start_time": 0.0, "end_time": 60.0, "title": "Intro & Setup" },
            { "start_time": 60.0, "end_time": 180.0, "title": "4K=60fps;Benchmark#1" }
        ],
        "subtitles": {
            "ar": [{ "ext": "vtt", "url": format!("{base_url}/max-range-policed/{cap}/2048?seed=606"), "name": "Arabic" }],
            "en": [{ "ext": "vtt", "url": format!("{base_url}/max-range-policed/{cap}/2048?seed=505"), "name": "English" }]
        },
        "formats": [
            {
                "format_id": "315",
                "url": format!("{base_url}/max-range-policed/{cap}/{video_size}?seed=303"),
                "ext": "mp4",
                "vcodec": "av01.0.12M.08",
                "acodec": "none",
                "width": 3840,
                "height": 2160,
                "fps": 60.0,
                "tbr": 18000.0,
                "filesize": video_size,
                "protocol": "https",
                "http_headers": { "X-Stream-Token": "ok-video" }
            },
            {
                "format_id": "140",
                "url": format!("{base_url}/max-range-policed/{cap}/{audio_size}?seed=404"),
                "ext": "m4a",
                "vcodec": "none",
                "acodec": "mp4a.40.2",
                "abr": 128.0,
                "tbr": 128.0,
                "filesize": audio_size,
                "protocol": "https"
            }
        ]
    });
    let fixture_path = dir.join("video_fixture.json");
    fs::write(&fixture_path, serde_json::to_vec(&fixture_json).unwrap()).unwrap();
    fixture_path
}

async fn verify_mp3_failure_cleanup_and_playlist(
    orchestrator: &MediaDownloadOrchestrator,
    toolchains: &InstalledToolchains,
    video: &vortex_media::ResolvedVideo,
    dir: &Path,
    save_dir: &Path,
    auth: &MediaAuthContext,
) {
    let cancel = CancellationToken::new();
    let mp3_profile = video
        .profiles
        .iter()
        .find(|p| p.audio_transcode == AudioTranscodeTarget::Mp3Best)
        .expect("audio MP3 profile")
        .clone();

    let mp3_result = orchestrator
        .download_profile(
            toolchains,
            MediaDownloadRequest {
                video_title: video.title.clone(),
                profile: mp3_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.to_path_buf(),
                output_filename: Some("audio_extract.mp3".to_owned()),
                auth: auth.clone(),
            },
            &cancel,
            TraceId::new(),
        )
        .await
        .expect("explicit MP3 transcode");
    let mp3_report = fs::read_to_string(&mp3_result.final_path).unwrap();
    assert!(mp3_report.contains("VORTEX_MUX_OK:MP3_TRANSCODE"));
    assert!(mp3_report.contains("-vn|-c:a|libmp3lame|-q:a|0"));

    let fail_res = orchestrator
        .download_profile(
            toolchains,
            MediaDownloadRequest {
                video_title: "Fail Test".to_owned(),
                profile: video.profiles.first().unwrap().clone(),
                selected_subtitles: Vec::new(),
                chapters: video.chapters.clone(),
                save_dir: save_dir.to_path_buf(),
                output_filename: Some("FORCE_FAIL.mp4".to_owned()),
                auth: auth.clone(),
            },
            &cancel,
            TraceId::new(),
        )
        .await
        .expect_err("forced FFmpeg failure must return structured error");
    assert_eq!(fail_res.code(), ErrorCode::NetMalformedResponse);
    assert!(!save_dir.join("FORCE_FAIL.mp4").exists());
    assert!(!save_dir.join("FORCE_FAIL.mp4.vortex.muxing").exists());
    assert!(!save_dir.join("FORCE_FAIL.mp4.vortex.ffmeta").exists());

    let pl_json = serde_json::json!({
        "_type": "playlist",
        "id": "PL12345",
        "title": "Rust Systems Course",
        "uploader": "Vortex Academy",
        "entries": [
            { "id": "abcDEF12345", "ie_key": "Youtube", "title": "Lecture 1", "duration": 600.0 },
            { "id": "xyz98765432", "url": "https://www.youtube.com/watch?v=xyz98765432", "title": "Lecture 2", "duration": 900.0 }
        ]
    });
    let pl_fixture = dir.join("playlist_fixture.json");
    fs::write(&pl_fixture, serde_json::to_vec(&pl_json).unwrap()).unwrap();
    let pl_url = format!(
        "https://www.youtube.com/playlist?list=PL12345&fixture={}",
        percent_encode_path(&pl_fixture)
    );
    let ResolvedMedia::Playlist(pl) = orchestrator
        .resolve_url(
            toolchains,
            &pl_url,
            ResolveMode::Playlist,
            auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .expect("resolve playlist")
    else {
        panic!("expected ResolvedMedia::Playlist");
    };
    assert_eq!(pl.entries.len(), 2);
    assert_eq!(
        pl.entries[0].url,
        "https://www.youtube.com/watch?v=abcDEF12345"
    );
    assert_eq!(
        pl.entries[1].url,
        "https://www.youtube.com/watch?v=xyz98765432"
    );
}

#[tokio::test]
async fn test_2_end_to_end_three_stage_hybrid_orchestrator_playlist_and_mp3() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = TempDir::new().unwrap();
    let tc_root = dir.path().join("toolchains");
    let save_dir = dir.path().join("output");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, toolchains, _platform) = install_signed_fake_toolchains(&tc_root).await;
    let video_size: u64 = 12 * 1024 * 1024;
    let audio_size: u64 = 2 * 1024 * 1024;
    let fixture_path = write_video_fixture(dir.path(), &lab.base_url(), video_size, audio_size);

    let clock = Arc::new(SystemClock::new());
    let byte_source: Arc<dyn ByteSource> =
        Arc::new(HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap());
    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        byte_source,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );

    let trace = TraceId::new();
    let cancel = CancellationToken::new();
    let watch_url = format!(
        "https://www.youtube.com/watch?v=vtx4k60&fixture={}",
        percent_encode_path(&fixture_path)
    );
    let auth = MediaAuthContext {
        user_agent: Some("VortexTestAgent/1.0".to_owned()),
        referrer: Some("https://www.youtube.com/".to_owned()),
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    let ResolvedMedia::Video(video) = orchestrator
        .resolve_url(
            &toolchains,
            &watch_url,
            ResolveMode::SingleVideo,
            &auth,
            &cancel,
            trace,
        )
        .await
        .expect("stage 1 resolve_url")
    else {
        panic!("expected ResolvedMedia::Video");
    };
    assert_eq!(video.id, "vtx4k60");
    assert!(!video.sanitized_title.contains('\u{202E}'));
    assert_eq!(video.subtitles[0].language, "en");
    assert_eq!(video.subtitles[1].language, "ar");

    let top_profile = video.profiles.first().expect("ranked 4K profile").clone();
    assert_eq!(top_profile.label, "2160p60 4K");
    assert_eq!(top_profile.kind, QualityProfileKind::SplitVideoAudio);
    assert_eq!(top_profile.total_size_bytes, Some(video_size + audio_size));

    let result = orchestrator
        .download_profile(
            &toolchains,
            MediaDownloadRequest {
                video_title: video.title.clone(),
                profile: top_profile,
                selected_subtitles: video.subtitles.clone(),
                chapters: video.chapters.clone(),
                save_dir: save_dir.clone(),
                output_filename: Some("final_4k_muxed.mp4".to_owned()),
                auth: auth.clone(),
            },
            &cancel,
            trace,
        )
        .await
        .expect("stages 2 & 3 hybrid download + mux");

    assert!(result.muxed_with_ffmpeg);
    assert_eq!(result.embedded_subtitles, 2);
    assert_eq!(result.embedded_chapters, 2);
    let muxed_report = fs::read_to_string(&result.final_path).unwrap();
    assert!(muxed_report.contains("VORTEX_MUX_OK:STREAM_COPY"));
    assert!(muxed_report.contains("-c:v|copy|-c:a|copy|-c:s|mov_text"));
    assert!(muxed_report.contains("-protocol_whitelist|file"));
    assert!(muxed_report.contains("-movflags|+faststart"));
    assert!(muxed_report.contains("INPUT_COUNT:5"));
    assert!(muxed_report.contains(&format!("INPUT_LEN={video_size}:")));
    assert!(muxed_report.contains(&format!("INPUT_LEN={audio_size}:")));
    assert!(muxed_report.contains("CHAPTERS_EMBEDDED:2"));

    let stats = lab.telemetry();
    assert_eq!(stats.range_policy_violations, 0);
    assert!(stats.range_policed_requests >= 5);
    let remaining: Vec<String> = fs::read_dir(&save_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining, vec!["final_4k_muxed.mp4".to_owned()]);

    verify_mp3_failure_cleanup_and_playlist(
        &orchestrator,
        &toolchains,
        &video,
        dir.path(),
        &save_dir,
        &auth,
    )
    .await;
}

// ============================================================================
// Test 3: DRM Rejection (`VTX-SEC-002`) Before Any Stream Download
// ============================================================================

#[tokio::test]
async fn test_3_drm_rejection_returns_vtx_sec_002_before_any_download() {
    let dir = TempDir::new().unwrap();
    let tc_root = dir.path().join("toolchains");
    let (tc_mgr, toolchains, _platform) = install_signed_fake_toolchains(&tc_root).await;

    let spy_bs = Arc::new(InMemoryToolchainByteSource {
        blobs: BTreeMap::new(),
        probe_calls: AtomicUsize::new(0),
    });
    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        spy_bs.clone(),
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );

    // Case A: Top-level `"_drm": "widevine"` (offline fake binary; bypass live DNS via allow_private_redirect)
    let offline_auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let err = orchestrator
        .resolve_url(
            &toolchains,
            "https://www.youtube.com/watch?v=drm1&mode=drm",
            ResolveMode::SingleVideo,
            &offline_auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("DRM video must be rejected");
    assert_eq!(err.code(), ErrorCode::SecDrmUnsupported);
    assert_eq!(spy_bs.probe_calls.load(Ordering::SeqCst), 0);

    // Case B: Per-format Widevine/PlayReady/FairPlay with zero unencrypted direct streams
    let per_fmt_drm = serde_json::json!({
        "id": "drm2",
        "title": "Encrypted Stream",
        "formats": [
            {
                "format_id": "wv1",
                "url": "https://cdn.example.invalid/enc.mp4",
                "ext": "mp4",
                "vcodec": "avc1",
                "acodec": "mp4a",
                "has_drm": true,
                "format_note": "Widevine L1"
            },
            {
                "format_id": "fp1",
                "url": "https://cdn.example.invalid/enc2.mp4",
                "ext": "mp4",
                "vcodec": "hvc1",
                "acodec": "mp4a",
                "format_note": "FairPlay DRM"
            }
        ]
    });
    let fixture = dir.path().join("per_fmt_drm.json");
    fs::write(&fixture, serde_json::to_vec(&per_fmt_drm).unwrap()).unwrap();
    let url = format!(
        "https://streaming.example.invalid/watch?v=drm2&fixture={}",
        percent_encode_path(&fixture)
    );
    let err2 = orchestrator
        .resolve_url(
            &toolchains,
            &url,
            ResolveMode::SingleVideo,
            &offline_auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("formats-only DRM video must be rejected");
    assert_eq!(err2.code(), ErrorCode::SecDrmUnsupported);
    assert_eq!(spy_bs.probe_calls.load(Ordering::SeqCst), 0);
}

// ============================================================================
// Test 4: Argument Injection (`TH-19`) & Ephemeral Cookie Zeroization (`TH-31`)
// ============================================================================

async fn assert_hostile_urls_and_headers_rejected(
    resolver: &YtDlpResolver,
    toolchains: &InstalledToolchains,
) {
    for bad in [
        "-o evil.exe",
        "--exec calc.exe",
        "  --config-locations /etc/passwd",
        "file:///C:/Windows/System32/calc.exe",
        "ftp://mirror.example.org/video.mp4",
        "javascript:alert(1)",
        "https://example.com/ok\r\n--exec calc",
    ] {
        let err = resolver
            .resolve_url(
                toolchains,
                bad,
                ResolveMode::SingleVideo,
                &MediaAuthContext::default(),
                &CancellationToken::new(),
                TraceId::new(),
            )
            .await
            .expect_err("hostile URL must be blocked");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation, "for `{bad}`");
    }

    let bad_auth = MediaAuthContext {
        user_agent: Some("Mozilla/5.0\r\nX-Injected: evil".to_owned()),
        ..MediaAuthContext::default()
    };
    let hdr_err = resolver
        .resolve_url(
            toolchains,
            "https://www.youtube.com/watch?v=clean1",
            ResolveMode::SingleVideo,
            &bad_auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("CRLF in User-Agent must be blocked");
    assert_eq!(hdr_err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn test_4_argument_injection_and_ephemeral_cookie_zeroization() {
    let dir = TempDir::new().unwrap();
    let tc_root = dir.path().join("toolchains");
    let (tc_mgr, toolchains, platform) = install_signed_fake_toolchains(&tc_root).await;
    let resolver = YtDlpResolver::new(tc_mgr, YtDlpConfig::default()).with_host_resolver(Arc::new(
        |_host, _port| {
            Ok(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                93, 184, 216, 34,
            ))])
        },
    ));

    assert_hostile_urls_and_headers_rejected(&resolver, &toolchains).await;

    let secret_cookie = "SID=SUPER_SECRET_COOKIE_XYZ987; HSID=ANOTHER_SECRET_42";
    let auth = MediaAuthContext {
        user_agent: Some("VortexBrowser/1.0".to_owned()),
        referrer: Some("https://www.youtube.com/".to_owned()),
        cookies: Some(SecretString::from(secret_cookie.to_owned())),
        ..MediaAuthContext::default()
    };
    assert!(!format!("{auth:?}").contains("SUPER_SECRET_COOKIE_XYZ987"));

    let marker_ok = dir.path().join("cookie_seen_ok.txt");
    let ok_url = format!(
        "https://www.youtube.com/watch?v=auth1&cookie_marker={}",
        percent_encode_path(&marker_ok)
    );
    let trace_ok = TraceId::new();
    let (log_sub, captured_logs) = LogCaptureSubscriber::new();
    let res = resolver
        .resolve_url(
            &toolchains,
            &ok_url,
            ResolveMode::SingleVideo,
            &auth,
            &CancellationToken::new(),
            trace_ok,
        )
        .with_subscriber(log_sub)
        .await
        .expect("authenticated yt-dlp resolution");
    assert!(matches!(res, ResolvedMedia::Video(_)));

    let emitted_logs = captured_logs.lock().unwrap().clone();
    assert_ne!(emitted_logs, "");
    assert!(
        !emitted_logs.contains("SUPER_SECRET_COOKIE_XYZ987")
            && !emitted_logs.contains("ANOTHER_SECRET_42")
    );
    let seen = fs::read_to_string(&marker_ok).expect("fake yt-dlp must have read cookies");
    assert!(seen.contains("www.youtube.com\tFALSE\t/\tTRUE\t0\tSID\tSUPER_SECRET_COOKIE_XYZ987"));
    let remaining_cookies: Vec<_> = fs::read_dir(tc_root.join("tmp"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("cookies-"))
        .collect();
    assert!(remaining_cookies.is_empty());
    assert!(platform.acl_calls.load(Ordering::SeqCst) >= 2);

    let marker_cancel = dir.path().join("cookie_seen_cancel.txt");
    let slow_url = format!(
        "https://www.youtube.com/watch?v=slow1&sleep_ms=10000&cookie_marker={}",
        percent_encode_path(&marker_cancel)
    );
    let trace_cancel = TraceId::new();
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        for _ in 0..100 {
            if marker_cancel.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        trigger.cancel();
    });

    let cancel_err = resolver
        .resolve_url(
            &toolchains,
            &slow_url,
            ResolveMode::SingleVideo,
            &auth,
            &cancel,
            trace_cancel,
        )
        .await
        .expect_err("cancelled yt-dlp run must return error");
    assert_eq!(cancel_err.code(), ErrorCode::NetConnectionLost);
    let remaining_after_cancel: Vec<_> = fs::read_dir(tc_root.join("tmp"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("cookies-"))
        .collect();
    assert!(remaining_after_cancel.is_empty());
}

/// Minimal in-memory `tracing::Subscriber` asserting zero secret cookie leakage into logs.
struct LogCaptureSubscriber {
    buf: Arc<Mutex<String>>,
    next_span_id: AtomicU64,
}

impl LogCaptureSubscriber {
    fn new() -> (Self, Arc<Mutex<String>>) {
        let buf = Arc::new(Mutex::new(String::new()));
        (
            Self {
                buf: Arc::clone(&buf),
                next_span_id: AtomicU64::new(1),
            },
            buf,
        )
    }
}

struct LogFieldVisitor<'a>(&'a mut String);

impl tracing::field::Visit for LogFieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for LogCaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(self.next_span_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = format!("[{}]", event.metadata().target());
        event.record(&mut LogFieldVisitor(&mut line));
        line.push('\n');
        self.buf.lock().unwrap().push_str(&line);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

// ============================================================================
// Test 5: Upfront `2x` Disk Space Guard (`VTX-DISK-001`)
// ============================================================================

#[tokio::test]
async fn test_5_upfront_2x_disk_space_guard_rejects_with_vtx_disk_001() {
    let dir = TempDir::new().unwrap();
    let tc_root = dir.path().join("toolchains");
    let save_dir = dir.path().join("save");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, toolchains, _platform) = install_signed_fake_toolchains(&tc_root).await;

    // Video = 100 MiB, Audio = 20 MiB => single-pass = 120 MiB, 2x muxing headroom = 240 MiB.
    // Free space = 420 MiB:
    //   - Enough for 1x + 256 MiB (376 MiB <= 420 MiB),
    //   - NOT enough for 2x + 256 MiB (496 MiB > 420 MiB) -> MUST fail upfront with VTX-DISK-001!
    let s_video: u64 = 100 * 1024 * 1024;
    let s_audio: u64 = 20 * 1024 * 1024;
    let mock_free: u64 = 420 * 1024 * 1024;

    let ledger = Arc::new(FixedFreeSpaceLedger::new(mock_free));
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(CustomLedgerSinkFactory {
        ledger: ledger.clone(),
        inner: SparseFileSinkFactory::default(),
    });
    let spy_bs = Arc::new(InMemoryToolchainByteSource {
        blobs: BTreeMap::new(),
        probe_calls: AtomicUsize::new(0),
    });

    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        spy_bs.clone(),
        sink_factory,
        MediaOrchestratorConfig {
            muxer: MuxConfig::default(),
            ..MediaOrchestratorConfig::default()
        },
    );

    let split_profile = QualityProfile {
        id: "split-315+140".to_owned(),
        label: "2160p60 4K".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::SplitVideoAudio,
        height: Some(2160),
        fps: Some(60.0),
        video: Some(StreamSource {
            format_id: "315".to_owned(),
            url: "https://cdn.example.invalid/video.mp4".to_owned(),
            ext: "mp4".to_owned(),
            vcodec: Some("av01".to_owned()),
            acodec: None,
            width: Some(3840),
            height: Some(2160),
            fps: Some(60.0),
            tbr_kbps: Some(18000.0),
            filesize_bytes: Some(s_video),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: Some(StreamSource {
            format_id: "140".to_owned(),
            url: "https://cdn.example.invalid/audio.m4a".to_owned(),
            ext: "m4a".to_owned(),
            vcodec: None,
            acodec: Some("mp4a.40.2".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: Some(128.0),
            filesize_bytes: Some(s_audio),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(s_video + s_audio),
        is_estimated_size: false,
    };

    let err = orchestrator
        .download_profile(
            &toolchains,
            MediaDownloadRequest {
                video_title: "Large 4K Video".to_owned(),
                profile: split_profile,
                selected_subtitles: Vec::new(),
                chapters: vec![MediaChapter {
                    start_time_secs: 0.0,
                    end_time_secs: 10.0,
                    title: "Start".to_owned(),
                }],
                save_dir,
                output_filename: Some("large_4k.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("insufficient 2x muxing disk space must be rejected upfront");

    assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);
    assert_eq!(
        *ledger.last_requested_reserve.lock().unwrap(),
        Some((2 * (s_video + s_audio), MEDIA_MUX_SAFETY_FLOOR_BYTES))
    );
    assert_eq!(
        spy_bs.probe_calls.load(Ordering::SeqCst),
        0,
        "must fail upfront before making any network requests"
    );
}

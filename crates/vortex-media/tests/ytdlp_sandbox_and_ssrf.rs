//! Adversarial `yt-dlp` SSRF, CLI/env sandboxing, and `W3-T02` Win32 Job-Object + `TH-27`
//! immediate stdout-overflow kill tests (`C3-032`, `C3-033` — `BP01 §2.5, §4.3`, `BP02 §2.6.2`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, DesktopShellPort,
    NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, ProbeOutcome, ResourceInfo, ResourceRequest, SleepInhibitorGuard,
    TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_media::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, InstalledToolchains, MediaAuthContext,
    MediaToolchainConfig, MediaToolchainManager, ResolveMode, ResolvedMedia,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest, YtDlpConfig,
    YtDlpResolver, current_target_triple,
};

const SPY_YTDLP_SRC: &str = r##"
use std::env;
use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let dash_pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let target_url = args.get(dash_pos + 1).cloned().unwrap_or_default();

    // Child mode for W3-T02 grandchild process-tree verification.
    if args.first().map(String::as_str) == Some("--vortex-grandchild-sleep") {
        thread::sleep(Duration::from_secs(30));
        return;
    }

    // Overflow + grandchild mode (`W3-T02`): spawn a sleeping grandchild, record its PID,
    // stream 20 MiB to stdout (> 16 MiB TH-27 cap), then sleep 20s!
    if let Some(pid_file) = extract_query_param(&target_url, "grandchild_pid_file") {
        let exe = env::current_exe().expect("current_exe");
        let child = Command::new(exe)
            .arg("--vortex-grandchild-sleep")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn grandchild");
        let _ = fs::write(percent_decode(&pid_file), child.id().to_string());
        let chunk = vec![b'A'; 64 * 1024];
        let mut stdout = std::io::stdout().lock();
        for _ in 0..320 {
            if stdout.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = stdout.flush();
        thread::sleep(Duration::from_secs(20));
        return;
    }

    // Record received CLI args and selected env vars if requested.
    if let Some(dump_file) = extract_query_param(&target_url, "dump_file") {
        let mut report = String::new();
        for a in &args {
            report.push_str("ARG:");
            report.push_str(a);
            report.push('\n');
        }
        for (k, v) in env::vars() {
            report.push_str("ENV:");
            report.push_str(&k);
            report.push('=');
            report.push_str(&v);
            report.push('\n');
        }
        let _ = fs::write(percent_decode(&dump_file), report);
    }

    println!(r#"{{"id":"spy1","title":"Spy OK","url":"https://93.184.216.34/v.mp4","ext":"mp4","vcodec":"avc1","acodec":"mp4a","height":720,"filesize":1024}}"#);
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

struct CompiledSpyBinaries {
    _dir: TempDir,
    yt_dlp_bytes: Vec<u8>,
    ffmpeg_bytes: Vec<u8>,
}

fn compiled_spy_binaries() -> &'static CompiledSpyBinaries {
    static CACHE: OnceLock<CompiledSpyBinaries> = OnceLock::new();
    CACHE.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;
        let src = dir.path().join("spy_ytdlp.rs");
        let exe = dir.path().join(format!("spy-ytdlp{suffix}"));
        fs::write(&src, SPY_YTDLP_SRC).unwrap();
        let status = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap();
        assert!(status.success(), "rustc failed compiling spy_ytdlp.rs");
        let yt_dlp_bytes = fs::read(&exe).unwrap();
        CompiledSpyBinaries {
            _dir: dir,
            yt_dlp_bytes,
            ffmpeg_bytes: b"MZ-stub-ffmpeg-unused-for-ytdlp".repeat(16),
        }
    })
}

fn percent_encode_path(path: &Path) -> String {
    use std::fmt::Write as _;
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

struct VecStream(Option<Bytes>);

impl ByteStream for VecStream {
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

struct MapByteSource(HashMap<String, Vec<u8>>);

#[async_trait]
impl ByteSource for MapByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let payload = self.0.get(&req.url).cloned().ok_or_else(|| {
            VortexError::coded(ErrorCode::ResNotFound, req.trace_id, "missing mock url")
        })?;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(payload.len()).unwrap()),
            supports_range: true,
            mime_type: Some("application/octet-stream".to_owned()),
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(VecStream(Some(Bytes::from(payload)))),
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

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

struct TestPlatform;

impl OsIdentityPort for TestPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for TestPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "unused",
        ))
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
        Ok(())
    }

    fn verify_open_file_handle(
        &self,
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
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

async fn install_spy_toolchains(root: &Path) -> (Arc<MediaToolchainManager>, InstalledToolchains) {
    let bins = compiled_spy_binaries();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let suffix = std::env::consts::EXE_SUFFIX;
    let yt_url = "https://releases.test/spy-yt-dlp.exe".to_owned();
    let ff_url = "https://releases.test/spy-ffmpeg.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.yt_dlp_bytes).as_ref()),
                size_bytes: u64::try_from(bins.yt_dlp_bytes.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.ffmpeg_bytes).as_ref()),
                size_bytes: u64::try_from(bins.ffmpeg_bytes.len()).unwrap(),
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
    let raw = serde_json::to_vec(&manifest).unwrap();
    let sig = hex::encode(kp.sign(&raw).as_ref());

    let bs: Arc<dyn ByteSource> = Arc::new(MapByteSource(HashMap::from([
        (yt_url, bins.yt_dlp_bytes.clone()),
        (ff_url, bins.ffmpeg_bytes.clone()),
    ])));
    let mgr = Arc::new(MediaToolchainManager::new(
        MediaToolchainConfig::new(root.to_path_buf(), pk, 1),
        bs,
        Some(Arc::new(TestPlatform)),
    ));
    let installed = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .unwrap();
    (mgr, installed)
}

#[tokio::test]
async fn ytdlp_blocks_ssrf_targets_passes_isolation_flags_scrubs_env_and_forwards_origin_headers() {
    let dir = TempDir::new().unwrap();
    let (mgr, toolchains) = install_spy_toolchains(&dir.path().join("tc")).await;
    let resolver = YtDlpResolver::new(Arc::clone(&mgr), YtDlpConfig::default());

    // 1. C3-032: Pre-spawn SSRF rejection on IPv4 IMDS, loopback, and NAT64 IPv6-mapped loopback!
    for ssrf_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://[64:ff9b::127.0.0.1]/v",
        "http://127.0.0.1:8080/private",
        "http://localhost/internal",
    ] {
        let err = resolver
            .resolve_url(
                &toolchains,
                ssrf_url,
                ResolveMode::SingleVideo,
                &MediaAuthContext::default(),
                &CancellationToken::new(),
                TraceId::new(),
            )
            .await
            .expect_err("C3-032: SSRF target MUST be blocked pre-spawn");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "expected SecPolicyViolation for {ssrf_url}, got {err:?}"
        );
    }

    // 1b. C3-032: DNS pre-resolution resolving a domain to private/IMDS IP MUST fail closed pre-spawn!
    let rebind_resolver = YtDlpResolver::new(Arc::clone(&mgr), YtDlpConfig::default())
        .with_host_resolver(Arc::new(|_host, _port| {
            Ok(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                169, 254, 169, 254,
            ))])
        }));
    let dns_err = rebind_resolver
        .resolve_url(
            &toolchains,
            "https://rebind.evil.test/watch?v=1",
            ResolveMode::SingleVideo,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-032: domain resolving to IMDS IP MUST fail closed pre-spawn");
    assert_eq!(dns_err.code(), ErrorCode::SecPolicyViolation);

    // 2. C3-032: Isolation flags, scrubbed environment, and validated `auth.headers` forwarding.
    //    Use a public IP literal (`93.184.216.34`) so the test makes ZERO external DNS calls.
    let dump_file = dir.path().join("spy_dump.txt");
    let public_url = format!(
        "https://93.184.216.34/watch?v=ok&dump_file={}",
        percent_encode_path(&dump_file)
    );
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_owned(), "Bearer TOK_1".to_owned());
    headers.insert("X-Vortex-Test".to_owned(), "hello-world".to_owned());
    let auth = MediaAuthContext {
        headers,
        ..MediaAuthContext::default()
    };

    let media_output = resolver
        .resolve_url(
            &toolchains,
            &public_url,
            ResolveMode::SingleVideo,
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("public literal IP resolution must succeed");
    assert!(matches!(media_output, ResolvedMedia::Video(_)));

    let dump = fs::read_to_string(&dump_file).expect("spy dump file missing");
    assert!(
        dump.contains("ARG:--no-plugin-dirs\n"),
        "C3-032: missing --no-plugin-dirs in:\n{dump}"
    );
    assert!(
        dump.contains("ARG:--no-netrc\n"),
        "C3-032: missing --no-netrc in:\n{dump}"
    );
    assert!(
        dump.contains("ARG:--compat-options\nARG:no-external-downloader\n"),
        "C3-032: missing --compat-options no-external-downloader in:\n{dump}"
    );
    assert!(
        dump.contains("ARG:--add-header\nARG:Authorization:Bearer TOK_1\n"),
        "C3-032: missing forwarded Authorization header in:\n{dump}"
    );
    assert!(
        dump.contains("ARG:--add-header\nARG:X-Vortex-Test:hello-world\n"),
        "C3-032: missing forwarded custom header in:\n{dump}"
    );
    // Parent cargo/rust environment variables MUST be scrubbed by `env_clear()`.
    assert!(
        !dump.contains("ENV:CARGO_PKG_NAME="),
        "C3-032: parent env leaked into yt-dlp subprocess:\n{dump}"
    );
}

#[tokio::test]
async fn ytdlp_aborts_immediately_on_th27_stdout_overflow_without_waiting_20s() {
    let dir = TempDir::new().unwrap();
    let (mgr, toolchains) = install_spy_toolchains(&dir.path().join("tc")).await;
    let cfg = YtDlpConfig {
        timeout: Duration::from_secs(20),
        ..YtDlpConfig::default()
    };
    let resolver = YtDlpResolver::new(mgr, cfg);

    let pid_file = dir.path().join("grandchild.pid");
    let url = format!(
        "https://93.184.216.34/playlist?grandchild_pid_file={}",
        percent_encode_path(&pid_file)
    );
    let started = Instant::now();
    let err = resolver
        .resolve_url(
            &toolchains,
            &url,
            ResolveMode::Playlist,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("W3-T02: 20 MiB stdout MUST fail TH-27 16 MiB cap");
    let elapsed = started.elapsed();

    assert_eq!(
        err.code(),
        ErrorCode::SecPolicyViolation,
        "W3-T02: expected immediate SecPolicyViolation on 16 MiB cap, got {err:?} after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "W3-T02: TH-27 stdout overflow hung for {elapsed:?} instead of killing child immediately"
    );

    // W3-T02: Verify Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ALREADY terminated the grandchild
    // PID automatically (no manual taskkill needed!).
    #[cfg(windows)]
    {
        let pid_str =
            fs::read_to_string(&pid_file).expect("grandchild PID must have been recorded");
        let grandchild_pid: u32 = pid_str.trim().parse().expect("valid grandchild PID");
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {grandchild_pid}"), "/NH"])
            .output()
            .expect("query tasklist");
        let listing = String::from_utf8_lossy(&output.stdout);
        assert!(
            !listing.contains(&grandchild_pid.to_string()),
            "W3-T02: grandchild PID {grandchild_pid} survived Job Object close:\n{listing}"
        );
    }

    // C3-033: `YtDlpResolver` verifies ONLY `yt-dlp` (NOT `ffmpeg-min`) on `spawn_blocking`!
    fs::remove_file(toolchains.ffmpeg_path()).unwrap();
    let ok = resolver
        .resolve_url(
            &toolchains,
            "https://93.184.216.34/watch?v=only_ytdlp",
            ResolveMode::SingleVideo,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-033: yt-dlp inspection must succeed even when ffmpeg-min is absent");
    assert!(matches!(ok, ResolvedMedia::Video(_)));
}

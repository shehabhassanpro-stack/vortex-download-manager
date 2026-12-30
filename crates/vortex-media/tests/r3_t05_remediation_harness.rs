//! Comprehensive `R3-T05` Adversarial Security, Subprocess, Concurrency & Boundary Harness.
//!
//! Maps every single defect ID on the `R3-T05` row (`C3-028`, `C3-029`, `C3-030`, `C3-032`,
//! `C3-033` / `W3-T02`, `C3-034`, `C3-035`) to deterministic offline failing regressions,
//! plus concurrency, noisy stderr pipe backpressure, cancellation, and zero-leakage checks.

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
use tempfile::{TempDir, tempdir};
use tokio_util::sync::CancellationToken;
use url::Url;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, ByteSource, ByteStream, DesktopShellPort,
    NativeHostRegistryPort, OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort,
    OsSecurityPort, PlatformIntegration, ProbeOutcome, ResourceInfo, ResourceRequest,
    SleepInhibitorGuard, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_media::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, EphemeralCookieFile, InstalledToolchains,
    MediaAuthContext, MediaDownloadOrchestrator, MediaOrchestratorConfig, MediaToolchainConfig,
    MediaToolchainManager, RequiredTool, ResolveMode, ResolvedMedia,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest,
    VortexMediaEngineAdapter, YtDlpConfig, YtDlpResolver, cookie_header_to_netscape,
    current_target_triple, default_toolchains_root,
};
use vortex_observability::SecretString;

const HARNESS_YTDLP_SRC: &str = r##"
use std::env;
use std::io::Write as _;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let dash_pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let url = args.get(dash_pos + 1).cloned().unwrap_or_default();

    if url.contains("mode=noisy_stderr") {
        let mut err = std::io::stderr().lock();
        let line = vec![b'E'; 4096];
        for _ in 0..160 {
            let _ = err.write_all(&line);
        }
        let _ = err.flush();
        println!(r#"{{"id":"noisy1","title":"Noisy OK","url":"https://93.184.216.34/a.mp4","ext":"mp4","vcodec":"avc1","acodec":"mp4a","height":720,"filesize":512}}"#);
        return;
    }

    if url.contains("mode=overflow_hang") {
        let mut out = std::io::stdout().lock();
        let chunk = vec![b'X'; 64 * 1024];
        for _ in 0..160 {
            if out.write_all(&chunk).is_err() {
                break;
            }
        }
        let _ = out.flush();
        thread::sleep(Duration::from_secs(15));
        return;
    }

    if url.contains("mode=check_env_and_flags") {
        let has_no_plugin = args.iter().any(|a| a == "--no-plugin-dirs");
        let has_no_netrc = args.iter().any(|a| a == "--no-netrc");
        let has_compat = args
            .windows(2)
            .any(|w| w[0] == "--compat-options" && w[1] == "no-external-downloader");
        let has_hdr = args
            .windows(2)
            .any(|w| w[0] == "--add-header" && w[1] == "X-Origin-Auth:VAL99");
        let leaked_cargo = env::var_os("CARGO_MANIFEST_DIR").is_some();
        if !has_no_plugin || !has_no_netrc || !has_compat || !has_hdr || leaked_cargo {
            eprintln!("sandbox check failed: plugin={has_no_plugin} netrc={has_no_netrc} compat={has_compat} hdr={has_hdr} leaked={leaked_cargo}");
            std::process::exit(42);
        }
    }

    println!(r#"{{"id":"ok9","title":"Harness OK","url":"https://93.184.216.34/a.mp4","ext":"mp4","vcodec":"avc1","acodec":"mp4a","height":720,"filesize":512}}"#);
}
"##;

struct HarnessBins {
    _dir: TempDir,
    yt_dlp: Vec<u8>,
    ffmpeg: Vec<u8>,
}

fn harness_bins() -> &'static HarnessBins {
    static BINS: OnceLock<HarnessBins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;
        let src = dir.path().join("harness_ytdlp.rs");
        let exe = dir.path().join(format!("harness-ytdlp{suffix}"));
        fs::write(&src, HARNESS_YTDLP_SRC).unwrap();
        let st = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap();
        assert!(st.success());
        HarnessBins {
            _dir: dir,
            yt_dlp: fs::read(&exe).unwrap(),
            ffmpeg: b"MZ-harness-ffmpeg-binary".repeat(32),
        }
    })
}

struct OneShotStream(Option<Bytes>);

impl ByteStream for OneShotStream {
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

struct StubByteSource(HashMap<String, (Vec<u8>, String)>);

#[async_trait]
impl ByteSource for StubByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let (bytes, final_url) =
            self.0.get(&req.url).cloned().ok_or_else(|| {
                VortexError::coded(ErrorCode::ResNotFound, req.trace_id, "missing")
            })?;
        let info = ResourceInfo {
            final_url,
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
            initial_stream: Box::new(OneShotStream(Some(Bytes::from(bytes)))),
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

struct HarnessPlatform;

impl OsIdentityPort for HarnessPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-HARNESS".to_owned())
    }
}

impl OsPowerPort for HarnessPlatform {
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
impl OsSecurityPort for HarnessPlatform {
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

impl NativeHostRegistryPort for HarnessPlatform {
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

impl OsNetworkProbePort for HarnessPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for HarnessPlatform {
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

impl OsClipboardPort for HarnessPlatform {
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

async fn setup_installed_manager(
    root: &Path,
) -> (
    Arc<MediaToolchainManager>,
    InstalledToolchains,
    Vec<u8>,
    String,
) {
    let bins = harness_bins();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let suffix = std::env::consts::EXE_SUFFIX;
    let yt_url = "https://releases.test/h-ytdlp.exe".to_owned();
    let ff_url = "https://releases.test/h-ffmpeg.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.yt_dlp).as_ref()),
                size_bytes: u64::try_from(bins.yt_dlp.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.ffmpeg).as_ref()),
                size_bytes: u64::try_from(bins.ffmpeg.len()).unwrap(),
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

    let bs: Arc<dyn ByteSource> = Arc::new(StubByteSource(HashMap::from([
        (yt_url.clone(), (bins.yt_dlp.clone(), yt_url)),
        (ff_url.clone(), (bins.ffmpeg.clone(), ff_url)),
    ])));
    let mgr = Arc::new(MediaToolchainManager::new(
        MediaToolchainConfig::new(root.to_path_buf(), pk, 1),
        bs,
        Some(Arc::new(HarnessPlatform)),
    ));
    let installed = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .unwrap();
    (mgr, installed, raw, sig)
}

#[tokio::test]
async fn r3_t05_c3_028_missing_dir_dotdot_and_ads_escape_blocked() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (mgr, installed, _, _) = setup_installed_manager(&root).await;

    let outside = dir.path().join("escaped.exe");
    fs::write(&outside, &harness_bins().yt_dlp).unwrap();

    let mut evil = installed.clone();
    evil.yt_dlp.executable_path = root
        .join("nonexistent")
        .join("..")
        .join("..")
        .join("escaped.exe");
    let err = mgr
        .verify_installed(&evil, TraceId::new())
        .expect_err("C3-028: missing segment + .. traversal MUST fail closed");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

    let mut ads = installed;
    ads.yt_dlp.executable_path = root.join("yt-dlp.exe:hidden_stream");
    let ads_err = mgr
        .verify_installed(&ads, TraceId::new())
        .expect_err("C3-028: NTFS ADS stream path MUST fail closed");
    assert_eq!(ads_err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn r3_t05_c3_029_state_json_tamper_cannot_redirect_to_unsigned_binary() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (mgr, mut installed, _, _) = setup_installed_manager(&root).await;

    let rogue = root.join("rogue.exe");
    let rogue_bytes = b"MZ-rogue-unsigned-sidecar".repeat(16);
    fs::write(&rogue, &rogue_bytes).unwrap();
    installed.yt_dlp.executable_path = rogue;
    installed.yt_dlp.sha256 = hex::encode(digest(&SHA256, &rogue_bytes).as_ref());
    installed.yt_dlp.size_bytes = u64::try_from(rogue_bytes.len()).unwrap();

    let forged_state = serde_json::json!({
        "schema_version": 1,
        "highest_epoch": 999,
        "installed": installed,
    });
    fs::write(
        root.join("state.json"),
        serde_json::to_vec(&forged_state).unwrap(),
    )
    .unwrap();

    assert!(
        !mgr.status().is_installed(),
        "C3-029: unsigned forged state.json MUST NOT pass status()"
    );
    let err = mgr
        .verify_installed(&installed, TraceId::new())
        .expect_err("C3-029: forged binary MUST fail Ed25519-backed verify_installed");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn r3_t05_c3_030_https_post_redirect_downgrade_rejected() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let yt = b"MZ-yt-payload".repeat(32);
    let ff = b"MZ-ff-payload".repeat(32);
    let yt_url = "https://releases.test/yt.exe".to_owned();
    let ff_url = "https://releases.test/ff.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: "yt-dlp.exe".to_owned(),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &yt).as_ref()),
                size_bytes: u64::try_from(yt.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: "ffmpeg.exe".to_owned(),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &ff).as_ref()),
                size_bytes: u64::try_from(ff.len()).unwrap(),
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

    let bs: Arc<dyn ByteSource> = Arc::new(StubByteSource(HashMap::from([
        (yt_url, (yt, "http://downgraded.test/yt.exe".to_owned())),
        (ff_url.clone(), (ff, ff_url)),
    ])));
    let mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root, pk, 1),
        bs,
        Some(Arc::new(HarnessPlatform)),
    );
    let err = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .expect_err("C3-030: post-redirect http:// downgrade MUST fail");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn r3_t05_c3_032_ytdlp_ssrf_sandbox_env_and_headers_enforced() {
    let dir = tempdir().unwrap();
    let (mgr, installed, _, _) = setup_installed_manager(&dir.path().join("tc")).await;
    let resolver = YtDlpResolver::new(mgr, YtDlpConfig::default());

    let ssrf_err = resolver
        .resolve_url(
            &installed,
            "http://169.254.169.254/latest/meta-data",
            ResolveMode::SingleVideo,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-032: IMDS SSRF MUST fail closed pre-spawn");
    assert_eq!(ssrf_err.code(), ErrorCode::SecPolicyViolation);

    let mut headers = BTreeMap::new();
    headers.insert("X-Origin-Auth".to_owned(), "VAL99".to_owned());
    let auth = MediaAuthContext {
        headers,
        ..MediaAuthContext::default()
    };
    let ok = resolver
        .resolve_url(
            &installed,
            "https://93.184.216.34/watch?mode=check_env_and_flags",
            ResolveMode::SingleVideo,
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-032: sandbox flags, env_clear, and custom headers must all be active");
    assert!(matches!(ok, ResolvedMedia::Video(_)));

    // Header injection via CRLF or forbidden Cookie header MUST be rejected!
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("X-Bad\r\nInject".to_owned(), "1".to_owned());
    let bad_auth = MediaAuthContext {
        headers: bad_headers,
        ..MediaAuthContext::default()
    };
    let hdr_err = resolver
        .resolve_url(
            &installed,
            "https://93.184.216.34/watch?v=1",
            ResolveMode::SingleVideo,
            &bad_auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-032: malformed header name MUST fail closed");
    assert_eq!(hdr_err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn r3_t05_c3_033_immediate_overflow_kill_and_noisy_stderr_no_deadlock() {
    let dir = tempdir().unwrap();
    let (mgr, installed, _, _) = setup_installed_manager(&dir.path().join("tc")).await;
    let cfg = YtDlpConfig {
        timeout: Duration::from_secs(15),
        single_video_max_stdout_bytes: 2 * 1024 * 1024,
        ..YtDlpConfig::default()
    };
    let resolver = YtDlpResolver::new(mgr, cfg);

    // 1. Noisy 640 KiB stderr MUST NOT deadlock pipe reading.
    let noisy = resolver
        .resolve_url(
            &installed,
            "https://93.184.216.34/watch?mode=noisy_stderr",
            ResolveMode::SingleVideo,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("noisy stderr must drain cleanly without pipe deadlock");
    assert!(matches!(noisy, ResolvedMedia::Video(_)));

    // 2. C3-033: 10 MiB stdout (> 2 MiB cap) + 15s sleep MUST kill child immediately (< 2s).
    let t0 = Instant::now();
    let err = resolver
        .resolve_url(
            &installed,
            "https://93.184.216.34/watch?mode=overflow_hang",
            ResolveMode::SingleVideo,
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-033: stdout overflow MUST fail with SecPolicyViolation");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "C3-033: overflow hung for {:?} instead of immediate kill",
        t0.elapsed()
    );
}

#[test]
fn r3_t05_c3_034_cookies_domain_isolation_host_only_and_zero_leakage_debug() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let platform: Arc<dyn PlatformIntegration> = Arc::new(HarnessPlatform);
    let url = Url::parse("https://cdn.example.org/video").unwrap();

    let netscape = cookie_header_to_netscape("token=TOP_SECRET_999", &url, TraceId::new()).unwrap();
    let text = String::from_utf8(netscape.to_vec()).unwrap();
    assert!(
        text.contains("cdn.example.org\tFALSE\t/\tTRUE\t0\ttoken\tTOP_SECRET_999\n"),
        "C3-034: must emit host-only FALSE row without leading dot, got:\n{text}"
    );

    let auth = MediaAuthContext {
        cookies: Some(SecretString::from("token=TOP_SECRET_999".to_owned())),
        netscape_cookies: Some(SecretString::from(
            ".evil.attacker\tTRUE\t/\tTRUE\t0\tx\t1\n".to_owned(),
        )),
        ..MediaAuthContext::default()
    };
    assert!(!format!("{auth:?}").contains("TOP_SECRET_999"));
    let err = EphemeralCookieFile::create(&root, Some(&platform), &url, &auth, TraceId::new())
        .expect_err("C3-034: third-party Netscape cookie MUST be rejected");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert!(!err.to_string().contains("TOP_SECRET_999"));
}

#[test]
fn r3_t05_c3_035_manifest_rejects_dot_collision_reserved_devices_and_http() {
    let trace = TraceId::new();
    let mut spec = ArtifactSpec {
        version: "CON".to_owned(),
        filename: ".verified.json".to_owned(),
        url: "http://example.com/tool.exe".to_owned(),
        sha256: "b".repeat(64),
        size_bytes: 128,
        license: "MIT".to_owned(),
    };
    assert_eq!(
        spec.validate("yt-dlp", trace).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );

    spec.version = "2026.06.01".to_owned();
    assert_eq!(
        spec.validate("yt-dlp", trace).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );

    spec.filename = "AUX .exe".to_owned();
    assert_eq!(
        spec.validate("yt-dlp", trace).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );

    spec.filename = "yt-dlp.exe".to_owned();
    assert_eq!(
        spec.validate("yt-dlp", trace).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );
}

#[tokio::test]
async fn r3_t05_single_flight_embedded_install_zero_key_try_new_and_adapter_orphan_purge() {
    let dir = tempdir().unwrap();
    let zero_err =
        MediaToolchainConfig::try_new(dir.path().join("zero"), [0_u8; ED25519_PUBLIC_KEY_LEN], 1)
            .expect_err("C3-029: try_new MUST reject all-zero Ed25519 public key");
    assert_eq!(zero_err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        default_toolchains_root().is_some_and(|p| !p.as_os_str().is_empty()),
        "C3-030: default_toolchains_root must return non-empty path when env is set"
    );

    let root = dir.path().join("sf_toolchains");
    let (_, _, raw, sig) = setup_installed_manager(&dir.path().join("seed")).await;
    let bins = harness_bins();

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let parsed: ToolchainManifest = serde_json::from_slice(&raw).unwrap();
    let resigned_raw = serde_json::to_vec(&parsed).unwrap();
    let resigned_sig = hex::encode(kp.sign(&resigned_raw).as_ref());
    let _ = sig;

    let yt_url = "https://releases.test/h-ytdlp.exe".to_owned();
    let ff_url = "https://releases.test/h-ffmpeg.exe".to_owned();
    let bs: Arc<dyn ByteSource> = Arc::new(StubByteSource(HashMap::from([
        (yt_url.clone(), (bins.yt_dlp.clone(), yt_url)),
        (ff_url.clone(), (bins.ffmpeg.clone(), ff_url)),
    ])));
    let platform: Arc<dyn PlatformIntegration> = Arc::new(HarnessPlatform);
    let mgr = Arc::new(
        MediaToolchainManager::new(
            MediaToolchainConfig::try_new(root.clone(), pk, 1).unwrap(),
            Arc::clone(&bs),
            Some(Arc::clone(&platform)),
        )
        .with_signed_manifest(resigned_raw, resigned_sig),
    );

    // Concurrent single-flight `ensure_verified_tool` calls must install once & verify cleanly.
    let cancel = CancellationToken::new();
    let (a, b) = tokio::join!(
        mgr.ensure_verified_tool(RequiredTool::YtDlpOnly, &cancel, TraceId::new()),
        mgr.ensure_verified_tool(RequiredTool::Both, &cancel, TraceId::new()),
    );
    let installed_a = a.expect("concurrent single-flight call A must succeed");
    let installed_b = b.expect("concurrent single-flight call B must succeed");
    assert_eq!(
        installed_a.yt_dlp.executable_path,
        installed_b.yt_dlp.executable_path
    );

    // Plant crash-orphaned cookie file under `<root>/tmp` and prove `VortexMediaEngineAdapter::new` purges it.
    let orphan = root.join("tmp").join("cookies-crash-orphan.txt");
    fs::create_dir_all(root.join("tmp")).unwrap();
    fs::write(&orphan, b"STALE_SECRET_COOKIE_DATA").unwrap();
    assert!(orphan.exists());

    let sink_factory = Arc::new(vortex_io::SparseFileSinkFactory::default());
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&mgr),
        bs,
        sink_factory,
        MediaOrchestratorConfig::default(),
    ));
    let _adapter =
        VortexMediaEngineAdapter::new(mgr, orchestrator, CancellationToken::new(), false);
    assert!(
        !orphan.exists(),
        "C3-034: VortexMediaEngineAdapter::new MUST purge crash-orphaned cookies-*.txt on startup"
    );
}

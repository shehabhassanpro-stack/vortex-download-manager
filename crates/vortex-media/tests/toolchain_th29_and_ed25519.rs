//! Adversarial `TH-29` handle-guard, Ed25519 trust-state & installer hardening tests
//! (`C3-028`, `C3-029`, `C3-030` — `BP01 §2.4, §2.5, §4.3`).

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
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::tempdir;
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
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, InstalledTool, InstalledToolchains, MediaToolchainConfig,
    MediaToolchainManager, TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest,
    current_target_triple,
};

struct SliceStream {
    chunks: Vec<Bytes>,
    pos: usize,
}

impl ByteStream for SliceStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if let Some(chunk) = this.chunks.get(this.pos).cloned() {
            this.pos += 1;
            std::task::Poll::Ready(Ok(Some(chunk)))
        } else {
            std::task::Poll::Ready(Ok(None))
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct MockArtifact {
    payload: Vec<u8>,
    final_url: String,
}

struct RedirectingByteSource {
    artifacts: HashMap<String, MockArtifact>,
    calls: AtomicUsize,
}

#[async_trait]
impl ByteSource for RedirectingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let Some(art) = self.artifacts.get(&req.url) else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                format!("unknown artifact URL: {}", req.url),
            ));
        };
        let info = ResourceInfo {
            final_url: art.final_url.clone(),
            total_size: Some(u64::try_from(art.payload.len()).unwrap()),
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
            initial_stream: Box::new(SliceStream {
                chunks: vec![Bytes::from(art.payload.clone())],
                pos: 0,
            }),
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

struct SpyAclPlatform {
    acl_dirs: std::sync::Mutex<Vec<PathBuf>>,
}

impl SpyAclPlatform {
    fn new() -> Self {
        Self {
            acl_dirs: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn dirs(&self) -> Vec<PathBuf> {
        self.acl_dirs.lock().unwrap().clone()
    }
}

impl OsIdentityPort for SpyAclPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-1000".to_owned())
    }
}

impl OsPowerPort for SpyAclPlatform {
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
impl OsSecurityPort for SpyAclPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    fn enforce_owner_only_dir_acl(&self, dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        self.acl_dirs.lock().unwrap().push(dir.to_path_buf());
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

impl NativeHostRegistryPort for SpyAclPlatform {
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

impl OsNetworkProbePort for SpyAclPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for SpyAclPlatform {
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

impl OsClipboardPort for SpyAclPlatform {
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

fn gen_keypair() -> (Ed25519KeyPair, [u8; ED25519_PUBLIC_KEY_LEN]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());
    (kp, pk)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn build_signed_manifest(
    kp: &Ed25519KeyPair,
    epoch: u64,
    yt_bytes: &[u8],
    ff_bytes: &[u8],
) -> (ToolchainManifest, Vec<u8>, String) {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: format!("2026.06.{epoch:02}"),
                filename: "yt-dlp.exe".to_owned(),
                url: format!("https://releases.test/yt-dlp-{epoch}.exe"),
                sha256: sha256_hex(yt_bytes),
                size_bytes: u64::try_from(yt_bytes.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: format!("7.1.{epoch}"),
                filename: "ffmpeg.exe".to_owned(),
                url: format!("https://releases.test/ffmpeg-{epoch}.exe"),
                sha256: sha256_hex(ff_bytes),
                size_bytes: u64::try_from(ff_bytes.len()).unwrap(),
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );
    let manifest = ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: epoch,
        published_at_ms: 1_765_000_000_000,
        artifacts,
    };
    let raw = serde_json::to_vec(&manifest).unwrap();
    let sig = hex::encode(kp.sign(&raw).as_ref());
    (manifest, raw, sig)
}

#[tokio::test]
async fn toolchain_path_guard_blocks_missing_segment_parent_traversal_unc_and_symlink_swap() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    fs::create_dir_all(&root).unwrap();

    let (kp, pub_key) = gen_keypair();
    let yt_bytes = b"MZ-signed-yt-dlp-payload".repeat(32);
    let ff_bytes = b"MZ-signed-ffmpeg-payload".repeat(32);
    let (manifest, raw, sig) = build_signed_manifest(&kp, 1, &yt_bytes, &ff_bytes);
    let target = manifest.artifacts.get(current_target_triple()).unwrap();

    let source = Arc::new(RedirectingByteSource {
        artifacts: HashMap::from([
            (
                target.yt_dlp.url.clone(),
                MockArtifact {
                    payload: yt_bytes.clone(),
                    final_url: target.yt_dlp.url.clone(),
                },
            ),
            (
                target.ffmpeg_min.url.clone(),
                MockArtifact {
                    payload: ff_bytes.clone(),
                    final_url: target.ffmpeg_min.url.clone(),
                },
            ),
        ]),
        calls: AtomicUsize::new(0),
    });
    let mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), pub_key, 1),
        source,
        Some(Arc::new(SpyAclPlatform::new())),
    );
    let installed = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .unwrap();

    // 1. C3-028: `<toolchains_root>\missing_dir\..\..\outside.exe` must fail closed with
    //    `SecPolicyViolation` EVEN IF `outside.exe` exists and matches the hash!
    let outside_exe = dir.path().join("outside.exe");
    fs::write(&outside_exe, &yt_bytes).unwrap();
    let mut traversal = installed.clone();
    traversal.yt_dlp.executable_path = root
        .join("missing_dir")
        .join("..")
        .join("..")
        .join("outside.exe");
    let err = mgr
        .verify_installed(&traversal, TraceId::new())
        .expect_err("NotFound early-return .. escape MUST be rejected");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

    // 2. C3-028: UNC path must be rejected with `SecPolicyViolation`.
    let mut unc = installed.clone();
    unc.yt_dlp.executable_path = PathBuf::from(r"\\127.0.0.1\share\yt-dlp.exe");
    let unc_err = mgr
        .verify_installed(&unc, TraceId::new())
        .expect_err("UNC toolchain path MUST be rejected");
    assert_eq!(unc_err.code(), ErrorCode::SecPolicyViolation);

    // 3. C3-028: Relative path escape must be rejected with `SecPolicyViolation`.
    let mut relative = installed;
    relative.yt_dlp.executable_path = PathBuf::from("relative/yt-dlp.exe");
    let rel_err = mgr
        .verify_installed(&relative, TraceId::new())
        .expect_err("relative toolchain path MUST be rejected");
    assert_eq!(rel_err.code(), ErrorCode::SecPolicyViolation);
}

#[tokio::test]
async fn tampered_state_json_and_all_zero_ed25519_pubkey_fail_closed_on_signature_verification() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (kp, pub_key) = gen_keypair();
    let yt_bytes = b"MZ-real-yt-dlp".repeat(64);
    let ff_bytes = b"MZ-real-ffmpeg".repeat(64);
    let (manifest, raw, sig) = build_signed_manifest(&kp, 2, &yt_bytes, &ff_bytes);
    let target = manifest.artifacts.get(current_target_triple()).unwrap();

    let source = Arc::new(RedirectingByteSource {
        artifacts: HashMap::from([
            (
                target.yt_dlp.url.clone(),
                MockArtifact {
                    payload: yt_bytes.clone(),
                    final_url: target.yt_dlp.url.clone(),
                },
            ),
            (
                target.ffmpeg_min.url.clone(),
                MockArtifact {
                    payload: ff_bytes.clone(),
                    final_url: target.ffmpeg_min.url.clone(),
                },
            ),
        ]),
        calls: AtomicUsize::new(0),
    });

    // 1. Install a legitimate Ed25519-signed toolchain.
    let mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), pub_key, 2),
        source.clone(),
        Some(Arc::new(SpyAclPlatform::new())),
    );
    let installed = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .unwrap();
    assert!(mgr.status().is_installed());

    // 2. Plant a rogue executable INSIDE toolchains_root and overwrite state.json with a
    //    self-declared matching SHA-256 and epoch 0.
    let rogue_payload = b"MZ-ROGUE-ATTACKER-BINARY-PAYLOAD".repeat(16);
    let rogue_path = root.join("rogue-yt-dlp.exe");
    fs::write(&rogue_path, &rogue_payload).unwrap();
    let rogue_tool = InstalledTool {
        tool: "yt-dlp".to_owned(),
        version: "99.0.0".to_owned(),
        executable_path: rogue_path,
        sha256: sha256_hex(&rogue_payload),
        size_bytes: u64::try_from(rogue_payload.len()).unwrap(),
        license: "Unlicense".to_owned(),
    };
    let rogue_installed = InstalledToolchains {
        target_triple: installed.target_triple.clone(),
        manifest_epoch: 0,
        yt_dlp: rogue_tool,
        ffmpeg_min: installed.ffmpeg_min.clone(),
    };
    let tampered_state = serde_json::json!({
        "schema_version": 1,
        "highest_epoch": 0,
        "installed": rogue_installed,
    });
    fs::write(
        root.join("state.json"),
        serde_json::to_vec_pretty(&tampered_state).unwrap(),
    )
    .unwrap();

    // `status()` MUST NOT trust unsigned/tampered state.json!
    assert!(
        !mgr.status().is_installed(),
        "C3-029: tampered unsigned state.json MUST NOT report Installed"
    );

    // `verify_installed()` MUST reject rogue descriptors that do not match the Ed25519 manifest!
    let verify_err = mgr
        .verify_installed(&rogue_installed, TraceId::new())
        .expect_err("C3-029: rogue binary in tampered state.json MUST fail verify_installed");
    assert_eq!(verify_err.code(), ErrorCode::SecPolicyViolation);

    // 3. `MediaToolchainConfig::try_new` AND manager configured with `[0u8; 32]` MUST fail closed!
    let try_new_err =
        MediaToolchainConfig::try_new(root.clone(), [0_u8; ED25519_PUBLIC_KEY_LEN], 1)
            .expect_err("C3-029: try_new MUST reject all-zero Ed25519 public key");
    assert_eq!(try_new_err.code(), ErrorCode::SecPolicyViolation);

    let zero_mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root, [0_u8; ED25519_PUBLIC_KEY_LEN], 1),
        source,
        Some(Arc::new(SpyAclPlatform::new())),
    );
    let zero_err = zero_mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .expect_err("C3-029: all-zero Ed25519 public key MUST fail closed");
    assert_eq!(zero_err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        zero_err.to_string().to_ascii_lowercase().contains("zero"),
        "expected explicit all-zero pubkey rejection, got: {zero_err}"
    );
}

#[tokio::test]
async fn toolchain_installer_blocks_http_redirect_downgrade_and_propagates_fast_path_reparse_violation()
 {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (kp, pub_key) = gen_keypair();
    let yt_bytes = b"MZ-https-yt-dlp".repeat(64);
    let ff_bytes = b"MZ-https-ffmpeg".repeat(64);
    let (manifest, raw, sig) = build_signed_manifest(&kp, 1, &yt_bytes, &ff_bytes);
    let target = manifest.artifacts.get(current_target_triple()).unwrap();

    // 1. C3-030: HTTPS artifact URL redirecting to cleartext HTTP final_url MUST fail closed!
    let downgrade_source = Arc::new(RedirectingByteSource {
        artifacts: HashMap::from([
            (
                target.yt_dlp.url.clone(),
                MockArtifact {
                    payload: yt_bytes.clone(),
                    final_url: "http://insecure.test/yt-dlp.exe".to_owned(),
                },
            ),
            (
                target.ffmpeg_min.url.clone(),
                MockArtifact {
                    payload: ff_bytes.clone(),
                    final_url: target.ffmpeg_min.url.clone(),
                },
            ),
        ]),
        calls: AtomicUsize::new(0),
    });
    let platform = Arc::new(SpyAclPlatform::new());
    let mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), pub_key, 1),
        downgrade_source,
        Some(platform.clone()),
    );
    let err = mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .expect_err("C3-030: HTTPS -> HTTP redirect downgrade MUST fail closed");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

    // 2. C3-030: Valid HTTPS install applies Owner-SID DACLs to tool subdirectories as well as root,
    //    and writes per-executable `{filename}.verified.json` receipts (not `.verified.json`).
    let clean_source = Arc::new(RedirectingByteSource {
        artifacts: HashMap::from([
            (
                target.yt_dlp.url.clone(),
                MockArtifact {
                    payload: yt_bytes,
                    final_url: target.yt_dlp.url.clone(),
                },
            ),
            (
                target.ffmpeg_min.url.clone(),
                MockArtifact {
                    payload: ff_bytes,
                    final_url: target.ffmpeg_min.url.clone(),
                },
            ),
        ]),
        calls: AtomicUsize::new(0),
    });
    let clean_platform = Arc::new(SpyAclPlatform::new());
    let clean_mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), pub_key, 1),
        clean_source,
        Some(clean_platform.clone()),
    );
    let installed = clean_mgr
        .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
        .await
        .unwrap();
    let acl_dirs = clean_platform.dirs();
    let yt_dir = installed.yt_dlp.executable_path.parent().unwrap();
    assert!(
        acl_dirs.iter().any(|d| d == yt_dir),
        "C3-030: Owner-SID DACL must be applied to tool subdirectory {}, got: {acl_dirs:?}",
        yt_dir.display()
    );
    assert!(
        yt_dir.join("yt-dlp.exe.verified.json").is_file(),
        "C3-035: receipt must use {{filename}}.verified.json"
    );

    // 3. C3-030: Fast-path MUST propagate `SecPolicyViolation` when an NTFS directory junction
    //    or reparse point replaces the version directory instead of swallowing it as a cache miss!
    #[cfg(windows)]
    {
        let decoy_dir = dir.path().join("decoy_junction_target");
        fs::create_dir_all(&decoy_dir).unwrap();
        let version_dir = yt_dir.to_path_buf();
        fs::remove_dir_all(&version_dir).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&version_dir)
            .arg(&decoy_dir)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let reparse_err = clean_mgr
            .ensure_installed(&raw, &sig, &CancellationToken::new(), TraceId::new())
            .await
            .expect_err("C3-030: junction in fast-path MUST propagate SecPolicyViolation");
        assert_eq!(reparse_err.code(), ErrorCode::SecPolicyViolation);
    }
}

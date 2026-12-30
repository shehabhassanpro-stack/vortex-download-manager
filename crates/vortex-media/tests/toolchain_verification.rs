//! Deterministic offline verification suite for `vortex-media` (`P2-T07`).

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
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, MediaToolchainConfig, MediaToolchainManager,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest, ToolchainStatus,
    current_target_triple,
};

struct MockByteStream {
    chunks: Vec<Bytes>,
    index: usize,
    chunk_delay: Option<Duration>,
    delay_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl ByteStream for MockByteStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        let this = self.as_mut().get_mut();
        if let Some(delay) = this.chunk_delay {
            let sleep = this
                .delay_sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(delay)));
            if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                return std::task::Poll::Pending;
            }
            this.delay_sleep = None;
        }
        if let Some(chunk) = this.chunks.get(this.index).cloned() {
            this.index += 1;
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

struct MockEntry {
    chunks: Vec<Bytes>,
    advertised_size: Option<u64>,
    chunk_delay: Option<Duration>,
}

struct MockByteSource {
    entries: HashMap<String, MockEntry>,
    probe_calls: AtomicUsize,
}

impl MockByteSource {
    fn new(entries: HashMap<String, MockEntry>) -> Self {
        Self {
            entries,
            probe_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.probe_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ByteSource for MockByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        let Some(entry) = self.entries.get(&req.url) else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                format!("Mock URL not found: {}", req.url),
            ));
        };

        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: entry.advertised_size,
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
            initial_stream: Box::new(MockByteStream {
                chunks: entry.chunks.clone(),
                index: 0,
                chunk_delay: entry.chunk_delay,
                delay_sleep: None,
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
            "open_range is unused in toolchain verification tests",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

struct MockPlatformAcl {
    acl_calls: AtomicUsize,
}

impl MockPlatformAcl {
    fn new() -> Self {
        Self {
            acl_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.acl_calls.load(Ordering::SeqCst)
    }
}

impl OsIdentityPort for MockPlatformAcl {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for MockPlatformAcl {
    fn acquire_sleep_inhibitor(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "unused in test",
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
impl OsSecurityPort for MockPlatformAcl {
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

impl NativeHostRegistryPort for MockPlatformAcl {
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

impl OsNetworkProbePort for MockPlatformAcl {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for MockPlatformAcl {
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

impl OsClipboardPort for MockPlatformAcl {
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

fn generate_ed25519_keypair() -> (Ed25519KeyPair, [u8; ED25519_PUBLIC_KEY_LEN]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut public_key = [0_u8; ED25519_PUBLIC_KEY_LEN];
    public_key.copy_from_slice(keypair.public_key().as_ref());
    (keypair, public_key)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn sign_manifest(manifest: &ToolchainManifest, keypair: &Ed25519KeyPair) -> (Vec<u8>, String) {
    let raw = serde_json::to_vec(manifest).unwrap();
    let sig = hex::encode(keypair.sign(&raw).as_ref());
    (raw, sig)
}

fn build_manifest(
    epoch: u64,
    yt_dlp_bytes: &[u8],
    ffmpeg_bytes: &[u8],
    yt_dlp_filename: &str,
    ffmpeg_filename: &str,
) -> ToolchainManifest {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: format!("2026.05.{epoch:02}"),
                filename: yt_dlp_filename.to_owned(),
                url: format!("https://releases.vortex.invalid/yt-dlp/epoch-{epoch}.exe"),
                sha256: sha256_hex(yt_dlp_bytes),
                size_bytes: u64::try_from(yt_dlp_bytes.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: format!("7.1.{epoch}"),
                filename: ffmpeg_filename.to_owned(),
                url: format!("https://releases.vortex.invalid/ffmpeg/epoch-{epoch}.exe"),
                sha256: sha256_hex(ffmpeg_bytes),
                size_bytes: u64::try_from(ffmpeg_bytes.len()).unwrap(),
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );

    ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: epoch,
        published_at_ms: 1_765_000_000_000 + epoch * 1_000,
        artifacts,
    }
}

fn split_chunks(data: &[u8], chunk_size: usize) -> Vec<Bytes> {
    data.chunks(chunk_size)
        .map(Bytes::copy_from_slice)
        .collect()
}

fn collect_staging_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if !dir.exists() {
        return found;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".staging."))
                {
                    found.push(path);
                }
            }
        }
    }
    found
}

#[tokio::test]
async fn valid_signed_install_hits_verified_fast_path_and_re_verifies_on_disk() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (keypair, public_key) = generate_ed25519_keypair();

    let yt_payload = b"MZ-mock-yt-dlp-signed-payload-0001".repeat(256);
    let ff_payload = b"MZ-mock-ffmpeg-min-gplv3-payload-0002".repeat(512);
    let manifest = build_manifest(1, &yt_payload, &ff_payload, "yt-dlp.exe", "ffmpeg.exe");
    let (raw_manifest, sig_hex) = sign_manifest(&manifest, &keypair);

    let target = manifest.artifacts.get(current_target_triple()).unwrap();
    let source = Arc::new(MockByteSource::new(HashMap::from([
        (
            target.yt_dlp.url.clone(),
            MockEntry {
                chunks: split_chunks(&yt_payload, 1_024),
                advertised_size: Some(target.yt_dlp.size_bytes),
                chunk_delay: None,
            },
        ),
        (
            target.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: split_chunks(&ff_payload, 2_048),
                advertised_size: Some(target.ffmpeg_min.size_bytes),
                chunk_delay: None,
            },
        ),
    ])));
    let platform = Arc::new(MockPlatformAcl::new());

    let manager = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), public_key, 1),
        source.clone(),
        Some(platform.clone()),
    );

    assert!(matches!(
        manager.status(),
        ToolchainStatus::NotInstalled {
            highest_epoch: 0,
            ..
        }
    ));

    let cancel = CancellationToken::new();
    let installed = manager
        .ensure_installed(&raw_manifest, &sig_hex, &cancel, TraceId::new())
        .await
        .unwrap();

    assert_eq!(source.calls(), 2);
    assert!(
        platform.calls() >= 5,
        "Owner-SID DACL must harden toolchains_root and tool subdirectories (C3-030)"
    );
    assert!(installed.yt_dlp.executable_path.is_file());
    assert!(installed.ffmpeg_min.executable_path.is_file());
    assert!(
        installed
            .yt_dlp
            .executable_path
            .parent()
            .unwrap()
            .join("yt-dlp.exe.verified.json")
            .is_file()
    );
    assert!(
        installed
            .ffmpeg_min
            .executable_path
            .parent()
            .unwrap()
            .join("ffmpeg.exe.verified.json")
            .is_file()
    );
    assert!(root.join("state.json").is_file());
    assert!(root.join("manifest.json").is_file());
    assert!(root.join("manifest.sig").is_file());
    assert_eq!(collect_staging_files(&root), Vec::<PathBuf>::new());

    // Pre-execution verification succeeds.
    manager
        .verify_installed(&installed, TraceId::new())
        .unwrap();

    // Status reflects installed binaries and persisted epoch.
    let status = manager.status();
    assert!(status.is_installed());
    assert_eq!(status.highest_epoch(), 1);
    assert_eq!(status.installed(), Some(&installed));

    // Second call MUST hit the verified fast-path with ZERO redundant network fetches!
    let installed_again = manager
        .ensure_installed(&raw_manifest, &sig_hex, &cancel, TraceId::new())
        .await
        .unwrap();
    assert_eq!(installed_again, installed);
    assert_eq!(source.calls(), 2, "fast-path must issue 0 network fetches");

    // Mutating a single byte of ffmpeg.exe after install MUST be caught by verify_installed!
    let mut tampered = fs::read(&installed.ffmpeg_min.executable_path).unwrap();
    tampered[0] ^= 0x01;
    fs::write(&installed.ffmpeg_min.executable_path, &tampered).unwrap();
    let err = manager
        .verify_installed(&installed, TraceId::new())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::IntgHashMismatch);
}

#[tokio::test]
async fn tampered_manifest_signature_is_blocked_pre_network_with_zero_calls() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (keypair, public_key) = generate_ed25519_keypair();

    let yt_payload = b"yt-dlp-bytes";
    let ff_payload = b"ffmpeg-bytes";
    let manifest = build_manifest(2, yt_payload, ff_payload, "yt-dlp.exe", "ffmpeg.exe");
    let (raw_manifest, sig_hex) = sign_manifest(&manifest, &keypair);

    let source = Arc::new(MockByteSource::new(HashMap::new()));
    let manager = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), public_key, 1),
        source.clone(),
        None,
    );
    let cancel = CancellationToken::new();

    // 1. 1-bit flip in raw manifest JSON bytes -> VTX-SEC-001, 0 network calls.
    let mut flipped_manifest = raw_manifest.clone();
    flipped_manifest[10] ^= 0x01;
    let err = manager
        .ensure_installed(&flipped_manifest, &sig_hex, &cancel, TraceId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(source.calls(), 0);
    assert!(!root.exists());

    // 2. 1-bit flip in detached Ed25519 signature -> VTX-SEC-001, 0 network calls.
    let mut sig_bytes = hex::decode(&sig_hex).unwrap();
    sig_bytes[0] ^= 0x01;
    let flipped_sig = hex::encode(sig_bytes);
    let err = manager
        .ensure_installed(&raw_manifest, &flipped_sig, &cancel, TraceId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(source.calls(), 0);
    assert!(!root.exists());
}

async fn assert_ffmpeg_stream_rejected_as_integrity_mismatch(
    raw_manifest: &[u8],
    sig_hex: &str,
    public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    target: &TargetToolchains,
    yt_payload: &[u8],
    bad_ff_payload: &[u8],
    advertised_size: Option<u64>,
) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");

    let source = Arc::new(MockByteSource::new(HashMap::from([
        (
            target.yt_dlp.url.clone(),
            MockEntry {
                chunks: split_chunks(yt_payload, 256),
                advertised_size: advertised_size.map(|_| target.yt_dlp.size_bytes),
                chunk_delay: None,
            },
        ),
        (
            target.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: split_chunks(bad_ff_payload, 256),
                advertised_size,
                chunk_delay: None,
            },
        ),
    ])));
    let manager = MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), public_key, 1),
        source,
        None,
    );

    let err = manager
        .ensure_installed(
            raw_manifest,
            sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::IntgHashMismatch);

    let ff_final = root
        .join("ffmpeg-min")
        .join(&target.ffmpeg_min.version)
        .join(&target.ffmpeg_min.filename);
    assert!(!ff_final.exists(), "invalid binary must never be renamed");
    assert_eq!(
        collect_staging_files(&root),
        Vec::<PathBuf>::new(),
        "staging file must be deleted immediately on integrity failure"
    );
}

#[tokio::test]
async fn tampered_binary_sha256_mismatch_and_oversize_stream_purge_staging_without_renaming() {
    let (keypair, public_key) = generate_ed25519_keypair();
    let yt_payload = b"valid-yt-dlp-binary".repeat(32);
    let ff_payload = b"expected-ffmpeg-binary".repeat(64);
    let manifest = build_manifest(3, &yt_payload, &ff_payload, "yt-dlp.exe", "ffmpeg.exe");
    let (raw_manifest, sig_hex) = sign_manifest(&manifest, &keypair);
    let target = manifest.artifacts.get(current_target_triple()).unwrap();

    // Case A: 1 corrupted byte in ffmpeg.exe stream -> VTX-INTG-001, staging deleted, final .exe absent.
    let mut corrupted_ff = ff_payload.clone();
    corrupted_ff[17] ^= 0xFF;
    assert_ffmpeg_stream_rejected_as_integrity_mismatch(
        &raw_manifest,
        &sig_hex,
        public_key,
        target,
        &yt_payload,
        &corrupted_ff,
        Some(target.ffmpeg_min.size_bytes),
    )
    .await;

    // Case B: +1 extra byte streamed beyond signed size_bytes -> VTX-INTG-001.
    let mut oversize_ff = ff_payload.clone();
    oversize_ff.push(0x42);
    assert_ffmpeg_stream_rejected_as_integrity_mismatch(
        &raw_manifest,
        &sig_hex,
        public_key,
        target,
        &yt_payload,
        &oversize_ff,
        None,
    )
    .await;

    // Case C: Truncated stream (short EOF by 1 byte) -> VTX-INTG-001.
    let short_ff = ff_payload[..ff_payload.len() - 1].to_vec();
    assert_ffmpeg_stream_rejected_as_integrity_mismatch(
        &raw_manifest,
        &sig_hex,
        public_key,
        target,
        &yt_payload,
        &short_ff,
        None,
    )
    .await;
}

#[tokio::test]
async fn manifest_epoch_downgrade_is_blocked_with_sec_policy_violation() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (keypair, public_key) = generate_ed25519_keypair();

    let yt_v5 = b"yt-dlp-epoch-5".repeat(32);
    let ff_v5 = b"ffmpeg-epoch-5".repeat(32);
    let manifest_v5 = build_manifest(5, &yt_v5, &ff_v5, "yt-dlp.exe", "ffmpeg.exe");
    let (raw_v5, sig_v5) = sign_manifest(&manifest_v5, &keypair);

    let yt_v4 = b"yt-dlp-epoch-4".repeat(32);
    let ff_v4 = b"ffmpeg-epoch-4".repeat(32);
    let manifest_v4 = build_manifest(4, &yt_v4, &ff_v4, "yt-dlp.exe", "ffmpeg.exe");
    let (raw_v4, sig_v4) = sign_manifest(&manifest_v4, &keypair);

    let target_v5 = manifest_v5.artifacts.get(current_target_triple()).unwrap();
    let target_v4 = manifest_v4.artifacts.get(current_target_triple()).unwrap();

    let source = Arc::new(MockByteSource::new(HashMap::from([
        (
            target_v5.yt_dlp.url.clone(),
            MockEntry {
                chunks: vec![Bytes::from(yt_v5)],
                advertised_size: Some(target_v5.yt_dlp.size_bytes),
                chunk_delay: None,
            },
        ),
        (
            target_v5.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: vec![Bytes::from(ff_v5)],
                advertised_size: Some(target_v5.ffmpeg_min.size_bytes),
                chunk_delay: None,
            },
        ),
        (
            target_v4.yt_dlp.url.clone(),
            MockEntry {
                chunks: vec![Bytes::from(yt_v4)],
                advertised_size: Some(target_v4.yt_dlp.size_bytes),
                chunk_delay: None,
            },
        ),
        (
            target_v4.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: vec![Bytes::from(ff_v4)],
                advertised_size: Some(target_v4.ffmpeg_min.size_bytes),
                chunk_delay: None,
            },
        ),
    ])));

    let manager = MediaToolchainManager::new(
        MediaToolchainConfig::new(root, public_key, 1),
        source.clone(),
        None,
    );
    let cancel = CancellationToken::new();

    // Install epoch 5 successfully.
    let installed = manager
        .ensure_installed(&raw_v5, &sig_v5, &cancel, TraceId::new())
        .await
        .unwrap();
    assert_eq!(installed.manifest_epoch, 5);
    assert_eq!(source.calls(), 2);

    // Attempt rollback to validly signed epoch 4 -> MUST fail with VTX-SEC-001 and 0 new network calls.
    let err = manager
        .ensure_installed(&raw_v4, &sig_v4, &cancel, TraceId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(
        source.calls(),
        2,
        "downgrade attempt must be blocked before any network call"
    );
}

#[tokio::test]
async fn path_traversal_and_windows_directory_junction_are_rejected_with_sec_policy_violation() {
    let dir = tempdir().unwrap();
    let (keypair, public_key) = generate_ed25519_keypair();
    let yt_payload = b"yt-dlp-safe".repeat(16);
    let ff_payload = b"ffmpeg-safe".repeat(16);
    let cancel = CancellationToken::new();

    // 1. Manifest filename containing `../` traversal -> rejected with VTX-SEC-001 pre-network.
    {
        let bad_manifest = build_manifest(
            1,
            &yt_payload,
            &ff_payload,
            "../evil-yt-dlp.exe",
            "ffmpeg.exe",
        );
        let (raw, sig) = sign_manifest(&bad_manifest, &keypair);
        let source = Arc::new(MockByteSource::new(HashMap::new()));
        let manager = MediaToolchainManager::new(
            MediaToolchainConfig::new(dir.path().join("clean-root"), public_key, 1),
            source.clone(),
            None,
        );

        let err = manager
            .ensure_installed(&raw, &sig, &cancel, TraceId::new())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(source.calls(), 0);
    }

    // 2. Windows NTFS directory junction (`cmd /c mklink /J`) in toolchains_root -> VTX-SEC-001 (`TH-29`).
    #[cfg(windows)]
    {
        use std::process::Command;

        let real_target = dir.path().join("real-target");
        fs::create_dir_all(&real_target).unwrap();
        let junction_root = dir.path().join("junction-toolchains");

        let status = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction_root.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed in temp test dir");

        let good_manifest = build_manifest(1, &yt_payload, &ff_payload, "yt-dlp.exe", "ffmpeg.exe");
        let (raw, sig) = sign_manifest(&good_manifest, &keypair);
        let source = Arc::new(MockByteSource::new(HashMap::new()));
        let manager = MediaToolchainManager::new(
            MediaToolchainConfig::new(junction_root, public_key, 1),
            source.clone(),
            None,
        );

        let err = manager
            .ensure_installed(&raw, &sig, &cancel, TraceId::new())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(
            source.calls(),
            0,
            "junction root must be rejected before any network call"
        );

        // 3. Nested junction inside `<toolchains_root>/yt-dlp` -> VTX-SEC-001.
        let parent_root = dir.path().join("nested-root");
        fs::create_dir_all(&parent_root).unwrap();
        let nested_junction = parent_root.join("yt-dlp");
        let nested_status = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &nested_junction.to_string_lossy(),
                &real_target.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(nested_status.success());

        let nested_manager = MediaToolchainManager::new(
            MediaToolchainConfig::new(parent_root, public_key, 1),
            source.clone(),
            None,
        );
        let err = nested_manager
            .ensure_installed(&raw, &sig, &cancel, TraceId::new())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert_eq!(source.calls(), 0);
    }
}

#[tokio::test]
async fn single_flight_serializes_concurrent_installs_and_cancellation_cleans_staging() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let (keypair, public_key) = generate_ed25519_keypair();

    let yt_payload = b"concurrent-yt-dlp-data".repeat(64);
    let ff_payload = b"concurrent-ffmpeg-data".repeat(64);
    let manifest = build_manifest(1, &yt_payload, &ff_payload, "yt-dlp.exe", "ffmpeg.exe");
    let (raw, sig) = sign_manifest(&manifest, &keypair);
    let target = manifest.artifacts.get(current_target_triple()).unwrap();

    // Part A: Two concurrent callers race -> single-flight installs once (2 fetches total, not 4).
    let source = Arc::new(MockByteSource::new(HashMap::from([
        (
            target.yt_dlp.url.clone(),
            MockEntry {
                chunks: split_chunks(&yt_payload, 256),
                advertised_size: Some(target.yt_dlp.size_bytes),
                chunk_delay: Some(Duration::from_millis(5)),
            },
        ),
        (
            target.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: split_chunks(&ff_payload, 256),
                advertised_size: Some(target.ffmpeg_min.size_bytes),
                chunk_delay: Some(Duration::from_millis(5)),
            },
        ),
    ])));

    let manager = Arc::new(MediaToolchainManager::new(
        MediaToolchainConfig::new(root.clone(), public_key, 1),
        source.clone(),
        None,
    ));

    let cancel = CancellationToken::new();
    let (res_a, res_b) = tokio::join!(
        manager.ensure_installed(&raw, &sig, &cancel, TraceId::new()),
        manager.ensure_installed(&raw, &sig, &cancel, TraceId::new()),
    );
    let a = res_a.unwrap();
    let b = res_b.unwrap();
    assert_eq!(a, b);
    assert_eq!(
        source.calls(),
        2,
        "single-flight mutex must prevent duplicate downloads"
    );

    // Part B: Mid-stream cancellation deletes staging file cleanly.
    let cancel_root = dir.path().join("cancel-toolchains");
    let slow_source = Arc::new(MockByteSource::new(HashMap::from([
        (
            target.yt_dlp.url.clone(),
            MockEntry {
                chunks: split_chunks(&yt_payload, 64),
                advertised_size: Some(target.yt_dlp.size_bytes),
                chunk_delay: Some(Duration::from_millis(30)),
            },
        ),
        (
            target.ffmpeg_min.url.clone(),
            MockEntry {
                chunks: split_chunks(&ff_payload, 64),
                advertised_size: Some(target.ffmpeg_min.size_bytes),
                chunk_delay: Some(Duration::from_millis(30)),
            },
        ),
    ])));
    let cancel_mgr = MediaToolchainManager::new(
        MediaToolchainConfig::new(cancel_root.clone(), public_key, 1),
        slow_source,
        None,
    );
    let cancel_tok = CancellationToken::new();
    let killer = cancel_tok.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(45)).await;
        killer.cancel();
    });

    let err = cancel_mgr
        .ensure_installed(&raw, &sig, &cancel_tok, TraceId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NetConnectionLost);
    assert_eq!(
        collect_staging_files(&cancel_root),
        Vec::<PathBuf>::new(),
        "cancelled download must delete its staging file"
    );
}

fn strip_bash_comments(script: &str) -> String {
    script
        .lines()
        .map(|line| {
            let mut out = String::with_capacity(line.len());
            let (mut in_s, mut in_d, mut esc) = (false, false, false);
            for ch in line.chars() {
                if esc {
                    out.push(ch);
                    esc = false;
                } else if ch == '\\' && !in_s {
                    out.push(ch);
                    esc = true;
                } else if ch == '\'' && !in_d {
                    in_s = !in_s;
                    out.push(ch);
                } else if ch == '"' && !in_s {
                    in_d = !in_d;
                    out.push(ch);
                } else if ch == '#' && !in_s && !in_d {
                    break;
                } else {
                    out.push(ch);
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("\n")
}

const REQUIRED_RECIPE_FLAGS: &[&str] = &[
    "--prefix=\"../prefix\"",
    "--enable-gpl",
    "--enable-version3",
    "--disable-everything",
    "--disable-debug",
    "--disable-doc",
    "--disable-autodetect",
    "--disable-network",
    "--disable-ffplay",
    "--disable-ffprobe",
    "--disable-pthreads",
    "--enable-w32threads",
    "--enable-libmp3lame",
    "--enable-libopus",
    "-specs=../repro.specs",
    "-Wl,--no-insert-timestamp",
    "unset PKG_CONFIG_PATH",
    "PKG_CONFIG_LIBDIR=",
    "ffmetadata",
    "mov_text",
    "ttml",
    "concat",
    "opus",
    "av1_metadata",
];

const REQUIRED_VERIFIER_TOKENS: &[&str] = &[
    "--enable-gpl",
    "--enable-version3",
    "--disable-gpl",
    "--disable-version3",
    "--enable-nonfree",
    "libfdk_aac",
    "fdk-aac",
    "openssl",
    "libnpp",
    "cuda-nvcc",
    "decklink",
    "libndi_newtek",
    "GPL version 3 or later",
    "15728640",
    "RequireBinary",
    "COPYING.LAME-LGPLv2.1",
    "COPYING.OPUS-BSD3",
    "exit 1",
];

#[test]
fn gplv3_recipe_static_compliance_enforces_gpl_version3_and_forbids_nonfree_flags() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let recipe_dir = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tools")
        .join("ffmpeg-min-build");

    let build_sh = fs::read_to_string(recipe_dir.join("build-ffmpeg-min.sh")).unwrap();
    let verify_ps1_path = recipe_dir.join("verify-gpl-compliance.ps1");
    let verify_ps1 = fs::read_to_string(&verify_ps1_path).unwrap();
    let versions_env = fs::read_to_string(recipe_dir.join("versions.env")).unwrap();
    let readme = fs::read_to_string(recipe_dir.join("README.md")).unwrap();

    // Whole-script comment-stripped audit (eliminating marker-window bypass, C5-025).
    let active_build_sh = strip_bash_comments(&build_sh);
    for required_flag in REQUIRED_RECIPE_FLAGS {
        assert!(
            active_build_sh.contains(required_flag),
            "build-ffmpeg-min.sh missing required active flag/directive `{required_flag}`"
        );
    }

    let non_guard_active: String = active_build_sh
        .lines()
        .filter(|l| {
            l.trim()
                != r#"if [[ "${lowered}" == *"--disable-gpl"* || "${lowered}" == *"--disable-version3"* ]]; then"#
        })
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in [
        "--disable-gpl",
        "--disable-version3",
        "--enable-nonfree",
        ",hls,",
        ",dash,",
        ",crypto",
        "--toolchain=msvc",
    ] {
        assert!(
            !non_guard_active.contains(forbidden),
            "forbidden token `{forbidden}` must NEVER appear active in build-ffmpeg-min.sh"
        );
    }

    for guard_token in REQUIRED_VERIFIER_TOKENS {
        assert!(
            verify_ps1.contains(guard_token),
            "verify-gpl-compliance.ps1 guard missing `{guard_token}`"
        );
    }

    assert!(versions_env.contains("FFMPEG_VERSION="));
    assert!(versions_env.contains("FFMPEG_TARBALL_SHA256="));
    assert!(versions_env.contains("LAME_TARBALL_SHA256="));
    assert!(versions_env.contains("OPUS_TARBALL_SHA256="));
    assert!(versions_env.contains("LICENSE_SPDX=\"GPL-3.0-or-later\""));
    assert!(versions_env.contains("MINGW_TARGET_TRIPLE=\"x86_64-pc-windows-gnu\""));
    assert!(!versions_env.contains("x86_64-pc-windows-msvc"));

    assert!(readme.contains("Complete Corresponding Source"));
    assert!(readme.contains("GPL-3.0-or-later"));
    assert!(readme.contains("powershell.exe"));
    assert!(!readme.contains("pwsh -File"));

    #[cfg(windows)]
    {
        let out = std::process::Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&verify_ps1_path)
            .output()
            .expect("failed to execute verify-gpl-compliance.ps1");
        assert!(
            out.status.success(),
            "verify-gpl-compliance.ps1 failed on repository recipe:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

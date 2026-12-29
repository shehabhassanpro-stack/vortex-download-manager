//! Green security & hexagonal port contract regression suite for `R1-T08`
//! (`C1-071`, `C1-072`, `C1-074`, `C1-076`, `C1-077`, `W1-R4-04`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use vortex_application::{
    AppConfig, AppResult, ByteSource, ByteStream, ByteStreamExt, ClipboardDetectedKind,
    ClipboardUrlDetectedDto, DownloadSummaryDto, FileSink, FileSinkFactory, MediaDetectedNoticeDto,
    MediaDownloadDispatchAckDto, MediaDownloadDispatchCommand, MediaInspectCommand,
    MediaInspectResultDto, MediaSourceKind, OriginPinnedCredentials, ProbeOutcome,
    ProgressSnapshotDto, ProtocolRouterByteSource, QueueRecord, ResourceInfo, ResourceRequest,
    SidecarMetadata, SpaceReservationId, StagedDownloadDto, TransportMetrics, VolumeSpaceLedger,
    next_stream_chunk,
};
use vortex_domain::{
    ByteRange, CategoryId, ContentSecurityAssessment, Download, DownloadCommand, DownloadId,
    HashAlgorithm, OriginKey, Priority, QueueId, Resource, ResumeValidators, RiskLevel,
};
use vortex_error::{ErrorCode, SafeJsInt, SafeJsUint, TraceId, VortexError};
use vortex_observability::SecretString;

struct DummyLedger;

impl VolumeSpaceLedger for DummyLedger {
    fn reserve(
        &self,
        _target_dir: &Path,
        _bytes: u64,
        _min_free_reserve: u64,
        _trace_id: TraceId,
    ) -> AppResult<SpaceReservationId> {
        Ok(SpaceReservationId(1))
    }

    fn record_written(&self, _id: SpaceReservationId, _written_bytes: u64) {}

    fn release(&self, _id: SpaceReservationId) {}

    fn available_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(1024 * 1024 * 1024)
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

struct StrictSink {
    path: PathBuf,
}

#[async_trait]
impl FileSink for StrictSink {
    async fn prepare(&self, _total_size: Option<u64>, _trace_id: TraceId) -> AppResult<bool> {
        Ok(false)
    }

    async fn truncate_to_zero(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn write_at(&self, _offset: u64, _data: Bytes, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn flush_durable(&self, _sidecar: &SidecarMetadata, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    async fn flush_durable_concurrent(
        &self,
        sidecar: &SidecarMetadata,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.flush_durable(sidecar, trace_id).await
    }

    async fn read_at(&self, _offset: u64, _len: usize, _trace_id: TraceId) -> AppResult<Bytes> {
        let data = std::fs::read(&self.path).unwrap_or_default();
        Ok(Bytes::from(data))
    }

    async fn verify_hash(
        &self,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }

    async fn finalize(&self, _final_path: &Path, _trace_id: TraceId) -> AppResult<u64> {
        Ok(0)
    }

    fn write_syscall_count(&self) -> u64 {
        0
    }

    fn total_bytes_written(&self) -> u64 {
        0
    }
}

struct StrictSinkFactory {
    open_called: AtomicBool,
}

#[async_trait]
impl FileSinkFactory for StrictSinkFactory {
    async fn open(
        &self,
        temp_path: &Path,
        _meta_path: &Path,
        _trace_id: TraceId,
    ) -> AppResult<Arc<dyn FileSink>> {
        self.open_called.store(true, Ordering::SeqCst);
        let _ = std::fs::write(temp_path, b"");
        Ok(Arc::new(StrictSink {
            path: temp_path.to_path_buf(),
        }))
    }

    fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
        Arc::new(DummyLedger)
    }

    async fn compute_file_hash(
        &self,
        _path: &Path,
        _algorithm: HashAlgorithm,
        _trace_id: TraceId,
    ) -> AppResult<String> {
        Ok(String::new())
    }

    async fn read_existing_slice(
        &self,
        temp_path: &Path,
        _meta_path: &Path,
        _offset: u64,
        _len: usize,
        trace_id: TraceId,
    ) -> AppResult<Bytes> {
        if !temp_path.exists() {
            return Err(VortexError::coded(
                ErrorCode::DiskPartialFileMissing,
                trace_id,
                "Partial file does not exist on disk",
            ));
        }
        let data = std::fs::read(temp_path).unwrap_or_default();
        Ok(Bytes::from(data))
    }
}

#[tokio::test]
async fn origin_pinned_credentials_cannot_fail_open_and_read_existing_slice_never_creates_file() {
    // C1-071: Invalid/unparseable origins fail construction (`None` / `Err`)
    assert!(
        OriginPinnedCredentials::new(
            "not-a-valid-url",
            Some(SecretString::from("sid=SECRET_99".to_owned())),
            None,
        )
        .is_none()
    );
    assert!(
        OriginPinnedCredentials::new(
            "file:///C:/Windows/win.ini",
            Some(SecretString::from("sid=SECRET_99".to_owned())),
            None,
        )
        .is_none()
    );
    assert!(
        OriginPinnedCredentials::try_new(
            "javascript:alert(1)",
            Some(SecretString::from("sid=SECRET_99".to_owned())),
            None,
        )
        .is_err()
    );
    // Empty secrets produce Ok(None) / None
    assert!(OriginPinnedCredentials::new("https://origin.test/a.bin", None, None).is_none());
    assert!(
        OriginPinnedCredentials::try_new("https://origin.test/a.bin", None, None)
            .unwrap()
            .is_none()
    );

    // Valid pinned origin matches same origin (with trailing dot / explicit default port)
    // and fails closed on cross-origin, scheme downgrade (`https -> http`), or malformed target!
    let creds = OriginPinnedCredentials::new(
        "https://origin.test/path/file.bin?token=abc",
        Some(SecretString::from("sid=SECRET_COOKIE_XYZ".to_owned())),
        Some(SecretString::from("Bearer SECRET_JWT_XYZ".to_owned())),
    )
    .unwrap();
    assert!(creds.matches_target_url("https://origin.test/other.bin"));
    assert!(creds.matches_target_url("https://ORIGIN.TEST.:443/other.bin"));
    assert!(!creds.matches_target_url("https://other-origin.test/file.bin"));
    assert!(!creds.matches_target_url("http://origin.test/file.bin"));
    assert!(!creds.matches_target_url("https://origin.test:8443/file.bin"));
    assert!(!creds.matches_target_url("not-a-url"));

    // Debug must NEVER leak secret values
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("SECRET_COOKIE_XYZ"));
    assert!(!dbg.contains("SECRET_JWT_XYZ"));
    assert!(dbg.contains("https://origin.test:443"));

    // Explicit `read_existing_slice` contract: missing `.vortex` returns DiskPartialFileMissing
    // and NEVER creates the file on disk.
    let dir = std::env::temp_dir().join(format!("vortex-r1t08-green-{}", TraceId::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let temp_path = dir.join("missing.vortex");
    let meta_path = dir.join("missing.vortex.meta");
    let factory = StrictSinkFactory {
        open_called: AtomicBool::new(false),
    };
    let res = factory
        .read_existing_slice(&temp_path, &meta_path, 0, 64, TraceId::new())
        .await;
    let exists_after = temp_path.exists();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(matches!(
        res,
        Err(err) if err.code() == ErrorCode::DiskPartialFileMissing
    ));
    assert!(!exists_after);
    assert!(!factory.open_called.load(Ordering::SeqCst));
}

#[test]
fn app_config_serde_and_validate_block_unc_traversal_and_bad_rules() {
    // W1-R4-04 / C1-072
    let tid = TraceId::new();
    let base = AppConfig::default();
    assert!(base.default_download_dir.is_absolute());
    base.validate(tid).unwrap();

    // 1. Unsupported schema_version -> DbCorruptOrIncompatible carrying caller TraceId
    let bad_schema = AppConfig {
        schema_version: 99,
        ..base.clone()
    };
    let schema_err = bad_schema.validate(tid).unwrap_err();
    assert_eq!(schema_err.code(), ErrorCode::DbCorruptOrIncompatible);
    assert_eq!(schema_err.trace_id(), tid);
    assert!(
        serde_json::from_str::<AppConfig>(&serde_json::to_string(&bad_schema).unwrap()).is_err()
    );

    // 2. UNC, Win32 device, relative traversal, and interior NUL default_download_dir
    for bad_path in [
        r"\\evil\share",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\Users\Victim\Downloads",
        "../../Windows",
        "relative/downloads",
        "",
    ] {
        let cfg = AppConfig {
            default_download_dir: PathBuf::from(bad_path),
            ..base.clone()
        };
        let err = cfg.validate(tid).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "path `{bad_path}` must fail with VTX-SEC-001"
        );
        assert_eq!(err.trace_id(), tid);
        assert!(serde_json::from_str::<AppConfig>(&serde_json::to_string(&cfg).unwrap()).is_err());
    }

    // 3. global_speed_limit_bps: Some(0) rejected
    let zero_speed = AppConfig {
        global_speed_limit_bps: Some(SafeJsUint::from(0_u32)),
        ..base.clone()
    };
    let speed_err = zero_speed.validate(tid).unwrap_err();
    assert_eq!(speed_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(speed_err.trace_id(), tid);
    assert!(
        serde_json::from_str::<AppConfig>(&serde_json::to_string(&zero_speed).unwrap()).is_err()
    );

    // 4. capture_rules.min_file_size_bytes == 0 rejected
    let mut zero_min = base.clone();
    zero_min.capture_rules.min_file_size_bytes = SafeJsUint::from(0_u32);
    let min_err = zero_min.validate(tid).unwrap_err();
    assert_eq!(min_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(min_err.trace_id(), tid);
    assert!(serde_json::from_str::<AppConfig>(&serde_json::to_string(&zero_min).unwrap()).is_err());

    // 5. capture_rules.extensions = ["*"] rejected
    let mut wildcard_ext = base;
    wildcard_ext.capture_rules.extensions = vec!["*".to_owned()];
    let ext_err = wildcard_ext.validate(tid).unwrap_err();
    assert_eq!(ext_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(ext_err.trace_id(), tid);
    assert!(
        serde_json::from_str::<AppConfig>(&serde_json::to_string(&wildcard_ext).unwrap()).is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn dtos_omit_raw_secret_urls_redact_debug_output_and_reject_corrupt_queue_schedules() {
    // C1-074: Media DTO Debug redaction
    let secret_url = "https://cdn.test/v.m3u8?token=SECRET_99";
    let inspect = MediaInspectResultDto {
        page_url: secret_url.to_owned(),
        media_url: secret_url.to_owned(),
        title: "Demo".to_owned(),
        duration_secs: Some(SafeJsUint::from(60_u32)),
        uploader: None,
        thumbnail_url: Some(secret_url.to_owned()),
        is_playlist: false,
        playlist_count: 0,
        playlist_title: None,
        playlist_entries: Vec::new(),
        options: Vec::new(),
        subtitles: Vec::new(),
        resolved_kind: MediaSourceKind::Hls,
    };
    let inspect_dbg = format!("{inspect:?}");
    assert!(!inspect_dbg.contains("SECRET_99"));
    assert!(inspect_dbg.contains("[REDACTED]"));

    let ack = MediaDownloadDispatchAckDto {
        job_id: "job-1".to_owned(),
        accepted: true,
        format_id: "best".to_owned(),
        title: secret_url.to_owned(),
        target_path: Some(secret_url.to_owned()),
    };
    let ack_dbg = format!("{ack:?}");
    assert!(!ack_dbg.contains("SECRET_99"));
    assert!(ack_dbg.contains("[REDACTED]"));

    let notice = MediaDetectedNoticeDto {
        page_url: secret_url.to_owned(),
        media_url: secret_url.to_owned(),
        title: "Demo".to_owned(),
        mime_type: "application/vnd.apple.mpegurl".to_owned(),
        media_kind: Some(MediaSourceKind::Hls),
        size_bytes: Some(SafeJsUint::from(1024_u32)),
        tab_id: Some(1),
    };
    let notice_dbg = format!("{notice:?}");
    assert!(!notice_dbg.contains("SECRET_99"));
    assert!(notice_dbg.contains("[REDACTED]"));

    // Mandatory OriginKey on MediaInspectCommand & MediaDownloadDispatchCommand
    let origin_key = OriginKey::from_url(secret_url).unwrap();
    let inspect_cmd = MediaInspectCommand {
        page_url: Some(secret_url.to_owned()),
        media_url: secret_url.to_owned(),
        origin_key: origin_key.clone(),
        referrer: None,
        user_agent: None,
        cookies: Some(SecretString::from("session=SECRET_COOKIE".to_owned())),
        top_level_site: None,
        is_playlist: false,
        media_kind: Some(MediaSourceKind::Hls),
    };
    assert!(!format!("{inspect_cmd:?}").contains("SECRET_COOKIE"));

    let dispatch_cmd = MediaDownloadDispatchCommand {
        page_url: Some(secret_url.to_owned()),
        media_url: secret_url.to_owned(),
        origin_key,
        format_id: "best".to_owned(),
        subtitle_langs: Vec::new(),
        referrer: None,
        user_agent: None,
        cookies: Some(SecretString::from("session=SECRET_COOKIE".to_owned())),
        top_level_site: None,
        is_playlist: false,
        title: None,
        media_kind: Some(MediaSourceKind::Hls),
        save_dir: PathBuf::from("C:/Downloads"),
    };
    assert!(!format!("{dispatch_cmd:?}").contains("SECRET_COOKIE"));

    // C1-074: StagedDownloadDto & ClipboardUrlDetectedDto JSON emit ONLY redacted display_url
    let staged = StagedDownloadDto {
        staged_id: DownloadId::new().to_string(),
        display_url: "https://cdn.test/v.m3u8?token=[REDACTED]".to_owned(),
        suggested_file_name: "v.m3u8".to_owned(),
        category_id: CategoryId::video(),
        suggested_save_dir: "C:/Downloads".to_owned(),
        total_size: Some(SafeJsUint::from(1024_u32)),
        supports_range: true,
        free_disk_bytes: Some(SafeJsUint::from(1_048_576_u32)),
        security: ContentSecurityAssessment {
            risk_level: RiskLevel::Safe,
            warnings: Vec::new(),
            detected_signature: None,
            block_auto_start: false,
            block_enter_shortcut: false,
            origin_host: "cdn.test".to_owned(),
            referrer_host: None,
            cross_origin_redirected: false,
        },
        duplicate: None,
        source: "manual".to_owned(),
        burst_quarantined: false,
        created_at_ms: SafeJsInt::from(1_000_i32),
        expires_at_ms: SafeJsInt::from(121_000_i32),
        server_checksum: None,
    };
    let staged_json = serde_json::to_string(&staged).unwrap();
    assert!(!staged_json.contains("SECRET_99"));
    assert!(staged_json.contains("[REDACTED]"));

    let clip = ClipboardUrlDetectedDto::try_new(
        secret_url,
        ClipboardDetectedKind::MediaUrl,
        None,
        None,
        None,
        SafeJsInt::from(1_000_i32),
        TraceId::new(),
    )
    .unwrap();
    assert!(!clip.auto_start());
    let clip_json = serde_json::to_string(&clip).unwrap();
    assert!(!clip_json.contains("SECRET_99"));
    assert!(clip_json.contains("[REDACTED]"));
    let clip_dbg = format!("{clip:?}");
    assert!(!clip_dbg.contains("SECRET_99"));
    assert!(clip_dbg.contains("[REDACTED]"));

    // C1-074: ClipboardUrlDetectedDto rejects auto_start=true on deserialize
    let evil_clip = r#"{"display_url":"https://cdn.test/a.zip","kind":"direct_file","suggested_filename":"a.zip","extension":"zip","media_kind":null,"auto_start":true,"detected_at_ms":1000}"#;
    assert!(serde_json::from_str::<ClipboardUrlDetectedDto>(evil_clip).is_err());

    // C1-074: Non-finite speeds clamp to 0.0 on ProgressSnapshotDto serialization
    let snap = ProgressSnapshotDto {
        download_id: DownloadId::new().to_string(),
        state_slug: "downloading".to_owned(),
        downloaded_bytes: SafeJsUint::from(100_u32),
        total_size: Some(SafeJsUint::from(1000_u32)),
        speed_fast_bps: f64::NAN,
        speed_slow_bps: f64::INFINITY,
        eta_secs: None,
        active_workers: 1,
        protocol: Some("HTTP/2".to_owned()),
        concurrency_mode: Some("auto".to_owned()),
        bins: vec![0; 512],
    };
    let snap_json = serde_json::to_string(&snap).unwrap();
    let decoded_snap: ProgressSnapshotDto = serde_json::from_str(&snap_json).unwrap();
    assert_eq!(decoded_snap.speed_fast_bps.to_bits(), 0.0_f64.to_bits());
    assert_eq!(decoded_snap.speed_slow_bps.to_bits(), 0.0_f64.to_bits());

    // C1-074: NeedsAttention projection preserves stable TraceId across repeated UI polls
    let original_trace = TraceId::new();
    let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new("https://cdn.test/archive.zip"),
        url_redacted: "https://cdn.test/archive.zip".to_owned(),
        save_dir: PathBuf::from("C:/Downloads"),
        file_name: "archive.zip".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: original_trace,
    })
    .unwrap();
    let _ = dl
        .apply(DownloadCommand::StartProbe, 1_100, original_trace)
        .unwrap();
    let attention_trace = TraceId::new();
    let _ = dl
        .apply(
            DownloadCommand::MarkNeedsAttention {
                reason_code: ErrorCode::ResLinkExpired,
                detail: "410 Gone".to_owned(),
            },
            1_200,
            attention_trace,
        )
        .unwrap();
    let poll1 = DownloadSummaryDto::from_domain(&dl);
    let poll2 = DownloadSummaryDto::from_domain(&dl);
    assert_eq!(poll1.error.as_ref().unwrap().trace_id(), attention_trace);
    assert_eq!(
        poll1.error.as_ref().unwrap().trace_id(),
        poll2.error.as_ref().unwrap().trace_id()
    );

    // C1-074: QueueRecord::to_domain fails closed on corrupt schedule_json & bad post_action
    let tid = TraceId::new();
    let corrupt_rec = QueueRecord {
        id: QueueId::new("night").unwrap(),
        name: "Night".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule_json: Some("{corrupt".to_owned()),
        post_action: Some("none".to_owned()),
    };
    let rec_err = corrupt_rec.to_domain(tid).unwrap_err();
    assert_eq!(rec_err.code(), ErrorCode::DbCorruptOrIncompatible);
    assert_eq!(rec_err.trace_id(), tid);

    let bad_action_rec = QueueRecord {
        schedule_json: None,
        post_action: Some("cmd.exe /c calc".to_owned()),
        ..corrupt_rec
    };
    assert_eq!(
        bad_action_rec.to_domain(tid).unwrap_err().code(),
        ErrorCode::DbCorruptOrIncompatible
    );
}

struct VecChunkStream {
    chunks: VecDeque<Bytes>,
}

impl ByteStream for VecChunkStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(self.chunks.pop_front()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct SpyAdapter {
    slow_calls: AtomicUsize,
    quarantine_calls: AtomicUsize,
}

impl SpyAdapter {
    fn new() -> Self {
        Self {
            slow_calls: AtomicUsize::new(0),
            quarantine_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ByteSource for SpyAdapter {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        Ok(ProbeOutcome::Transferable {
            info: Box::new(ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(10),
                supports_range: true,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            }),
            initial_stream: Box::new(VecChunkStream {
                chunks: VecDeque::from([
                    Bytes::from_static(b"hello"),
                    Bytes::from_static(b"world"),
                ]),
            }),
        })
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Ok((
            Box::new(VecChunkStream {
                chunks: VecDeque::from([Bytes::from_static(b"range")]),
            }),
            TransportMetrics::default(),
        ))
    }

    fn report_slow_peer(&self, _ip: IpAddr) {
        self.slow_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: IpAddr, _ttl: Duration) {
        self.quarantine_calls.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn c1_076_c1_077_zero_box_stream_and_protocol_router_validation_and_scoped_quarantine() {
    let http = Arc::new(SpyAdapter::new());
    let ftp = Arc::new(SpyAdapter::new());
    let router = ProtocolRouterByteSource::new(http.clone(), ftp.clone());

    // C1-076: Zero-box poll_next_chunk via both `next_stream_chunk` and `.next_chunk()`
    let ok_req = ResourceRequest::new(DownloadId::new(), "https://cdn.test/a.bin", TraceId::new());
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = router.probe_and_stream(&ok_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    assert_eq!(
        next_stream_chunk(&mut *initial_stream).await.unwrap(),
        Some(Bytes::from_static(b"hello"))
    );
    assert_eq!(
        initial_stream.next_chunk().await.unwrap(),
        Some(Bytes::from_static(b"world"))
    );
    assert_eq!(initial_stream.next_chunk().await.unwrap(), None);

    // Concrete ByteStreamExt zero-box path
    let mut concrete = VecChunkStream {
        chunks: VecDeque::from([Bytes::from_static(b"ok")]),
    };
    assert_eq!(
        concrete.next_chunk().await.unwrap(),
        Some(Bytes::from_static(b"ok"))
    );

    // C1-077: Backslash authority confusion rejected by CanonicalUrl::parse_download
    let backslash_req = ResourceRequest::new(
        DownloadId::new(),
        "http://good.test\\@evil.test/file.bin",
        TraceId::new(),
    );
    let backslash_outcome = router.probe_and_stream(&backslash_req).await;
    assert!(matches!(
        backslash_outcome,
        Err(err) if err.code() == ErrorCode::SecPolicyViolation
    ));

    // C1-077: Unsupported-scheme error does NOT echo untrusted scheme text and preserves TraceId
    let req_tid = TraceId::new();
    let secret_scheme_req = ResourceRequest::new(
        DownloadId::new(),
        "secret_token_99://evil.test/file.bin",
        req_tid,
    );
    let err = router
        .probe_and_stream(&secret_scheme_req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(err.trace_id(), req_tid);
    assert!(
        !err.as_api_error()
            .technical_detail()
            .contains("secret_token_99")
    );

    // C1-077: Protocol-scoped quarantine_slow_peer never cross-pollutes sibling protocol
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    router.quarantine_slow_peer("https", ip, Duration::from_secs(60));
    assert_eq!(http.quarantine_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ftp.quarantine_calls.load(Ordering::SeqCst), 0);

    router.quarantine_slow_peer("ftps", ip, Duration::from_secs(60));
    assert_eq!(http.quarantine_calls.load(Ordering::SeqCst), 1);
    assert_eq!(ftp.quarantine_calls.load(Ordering::SeqCst), 1);
}

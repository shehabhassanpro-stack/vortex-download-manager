//! End-to-End IPC `linkRefresh.begin` -> `linkRefresh.candidate` Roundtrip & Channel A JSON Bridge
//! Tests (`P2-T14` / `Protocol-Spec.md` §2.1–2.2).
//!
//! Verifies:
//! 1. Channel A JSON (`camelCase`) ↔ Protobuf v3 roundtrip for `linkRefresh.begin` and `linkRefresh.candidate`.
//! 2. Full `serve_ipc_stream` flow over `tokio::io::duplex`:
//!    - `Hello` -> `HelloAck` negotiates `"link-refresh"` capability
//!    - `ApplicationService::begin_link_refresh` pushes `linkRefresh.begin` to the connected client
//!    - Mismatched `linkRefresh.candidate` (same size, wrong `64 KiB` prefix) replies with correlated
//!      `DownloadHandoffAck { accepted: false, fallback_to_browser: true, fallback_reason: "prefix_mismatch" }`
//!    - Matching `linkRefresh.candidate` replies with correlated
//!      `DownloadHandoffAck { accepted: true, fallback_to_browser: false, download_id }` and updates/resumes!

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;

use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::{
    PROTOCOL_VERSION, ValidatedUuidStr, json_bytes_to_proto_envelope, proto,
    proto_envelope_to_json_bytes, validate_link_refresh_candidate,
};

#[test]
fn channel_a_json_roundtrips_link_refresh_begin_and_candidate_faithfully() {
    let tid = TraceId::new().to_string();
    let dl_id = "0192f3a4-7000-7000-8000-000000000001".to_owned();

    let begin_env = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: "0192f3a4-7000-7000-8000-000000000002".to_owned(),
        reply_to: String::new(),
        trace_id: tid.clone(),
        timestamp_ms: 1_764_000_000_000,
        body: Some(proto::envelope::Body::LinkRefreshBegin(
            proto::LinkRefreshBegin {
                download_id: dl_id.clone(),
                referrer_url: "https://example.com/downloads".to_owned(),
                expected_name: "archive.iso".to_owned(),
                expected_mime: "application/octet-stream".to_owned(),
                expected_size_bytes: Some(2_097_152),
            },
        )),
    };

    let begin_json = proto_envelope_to_json_bytes(&begin_env).unwrap();
    let begin_text = std::str::from_utf8(&begin_json).unwrap();
    assert!(begin_text.contains(r#""type":"linkRefresh.begin""#));
    assert!(begin_text.contains(r#""downloadId""#));
    assert!(begin_text.contains(r#""referrerUrl":"https://example.com/downloads""#));
    assert!(begin_text.contains(r#""expectedSizeBytes":2097152"#));

    let decoded_begin = json_bytes_to_proto_envelope(&begin_json).unwrap();
    assert_eq!(decoded_begin, begin_env);

    let cand_env = proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: "0192f3a4-7000-7000-8000-000000000003".to_owned(),
        reply_to: String::new(),
        trace_id: tid,
        timestamp_ms: 1_764_000_001_000,
        body: Some(proto::envelope::Body::LinkRefreshCand(
            proto::LinkRefreshCandidate {
                download_id: dl_id,
                candidate: Some(proto::DownloadHandoff {
                    url: "https://cdn-b.test/archive.iso?token=fresh".to_owned(),
                    final_url: "https://cdn-b.test/edge/archive.iso?token=fresh".to_owned(),
                    referrer: "https://example.com/downloads".to_owned(),
                    suggested_name: "archive.iso".to_owned(),
                    mime_type: "application/octet-stream".to_owned(),
                    size_bytes: Some(2_097_152),
                    user_agent: "Mozilla/5.0".to_owned(),
                    cookies: "sid=fresh123".to_owned(),
                    headers: BTreeMap::new(),
                    incognito: false,
                    source: "determining-filename".to_owned(),
                    auto_start: true,
                    top_level_site: "https://example.com".to_owned(),
                }),
            },
        )),
    };

    let cand_json = proto_envelope_to_json_bytes(&cand_env).unwrap();
    let cand_text = std::str::from_utf8(&cand_json).unwrap();
    assert!(cand_text.contains(r#""type":"linkRefresh.candidate""#));
    assert!(cand_text.contains(r#""candidate""#));

    let decoded_cand = json_bytes_to_proto_envelope(&cand_json).unwrap();
    assert_eq!(decoded_cand, cand_env);
}

#[test]
fn client_feature_validates_link_refresh_uuid_without_uuid_crate() {
    let tid = TraceId::new();
    let base_handoff = || proto::DownloadHandoff {
        url: "https://cdn.example.test/archive.iso?token=fresh".to_owned(),
        final_url: "https://cdn.example.test/edge/archive.iso?token=fresh".to_owned(),
        referrer: "https://example.test/downloads".to_owned(),
        suggested_name: "archive.iso".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        size_bytes: Some(2_097_152),
        user_agent: "Mozilla/5.0".to_owned(),
        cookies: String::new(),
        headers: BTreeMap::new(),
        incognito: false,
        source: "determining-filename".to_owned(),
        auto_start: true,
        top_level_site: "https://example.test".to_owned(),
    };

    // Nil UUID MUST be rejected with VTX-SEC-001
    assert!(!ValidatedUuidStr::is_valid_rfc9562_non_nil(
        b"00000000-0000-0000-0000-000000000000"
    ));
    let nil_cand = proto::LinkRefreshCandidate {
        download_id: "00000000-0000-0000-0000-000000000000".to_owned(),
        candidate: Some(base_handoff()),
    };
    assert_eq!(
        validate_link_refresh_candidate(&nil_cand, tid)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    // Malformed UUIDs MUST be rejected with VTX-SEC-001
    for bad in [
        "",
        "not-a-uuid",
        "0192f3a4700070008000000000000001",
        "0192f3a4-7000-7000-8000-00000000000g",
        "0192f3a4-7000-7000-8000-000000000001\n",
    ] {
        let cand = proto::LinkRefreshCandidate {
            download_id: bad.to_owned(),
            candidate: Some(base_handoff()),
        };
        assert_eq!(
            validate_link_refresh_candidate(&cand, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation,
            "must reject malformed UUID `{bad}`"
        );
    }

    // Valid RFC 9562 UUID (lowercase & uppercase normalization) MUST succeed without `uuid` crate
    assert!(ValidatedUuidStr::is_valid_rfc9562_non_nil(
        b"0192f3a4-7000-7000-8000-000000000001"
    ));
    let valid_lower = proto::LinkRefreshCandidate {
        download_id: "0192f3a4-7000-7000-8000-000000000001".to_owned(),
        candidate: Some(base_handoff()),
    };
    let parsed_lower = validate_link_refresh_candidate(&valid_lower, tid).unwrap();
    assert_eq!(
        parsed_lower.as_str(),
        "0192f3a4-7000-7000-8000-000000000001"
    );

    let valid_upper = proto::LinkRefreshCandidate {
        download_id: "0192F3A4-7000-7000-8000-000000000001".to_owned(),
        candidate: Some(base_handoff()),
    };
    let parsed_upper = validate_link_refresh_candidate(&valid_upper, tid).unwrap();
    assert_eq!(parsed_upper, parsed_lower);
}

#[cfg(feature = "server")]
mod server_roundtrip {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{broadcast, watch};
    use tokio_util::bytes::Bytes;
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppConfig, AppEvent, AppResult, ApplicationService, BrowserIntegrationStatusDto,
        ByteSource, ByteStream, CategoryRecord, CategoryRepository, ConfigPort,
        DiagnosticBundleReportDto, DiagnosticsPort, DownloadRepository, EngineControlPort,
        EventBus, EventLogRepository, FileSink, FileSinkFactory, HealthStatusDto, LogEntryDto,
        PlatformIntegration, ProbeOutcome, ProgressSnapshotDto, ResourceInfo, ResourceRequest,
        SecretCredentials, SecretStore, SidecarMetadata, SleepInhibitorGuard, SpaceReservationId,
        TransportMetrics, VolumeSpaceLedger,
    };
    use vortex_domain::{
        ByteRange, CategoryId, DomainEventEnvelope, Download, DownloadCommand, DownloadId,
        DownloadState, EtagValidator, FakeClock, HashAlgorithm, Priority, QueueId, RangeSet,
        Resource, ResumeValidators, WorkerId,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_ipc::{
        MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, decode_frame, encode_frame,
        json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes, serve_ipc_stream,
    };

    struct MemEventBus(broadcast::Sender<AppEvent>);
    impl EventBus for MemEventBus {
        fn publish(&self, event: AppEvent) {
            let _ = self.0.send(event);
        }
        fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
            self.0.subscribe()
        }
    }

    struct MemRepo(Mutex<BTreeMap<DownloadId, Download>>);
    #[async_trait]
    impl DownloadRepository for MemRepo {
        async fn save(&self, dl: &Download, _t: TraceId) -> AppResult<()> {
            self.0.lock().unwrap().insert(dl.id(), dl.clone());
            Ok(())
        }
        async fn checkpoint(
            &self,
            _id: DownloadId,
            _c: &RangeSet,
            _s: &DownloadState,
            _u: i64,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn find(&self, id: DownloadId, _t: TraceId) -> AppResult<Option<Download>> {
            Ok(self.0.lock().unwrap().get(&id).cloned())
        }
        async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
            Ok(self.0.lock().unwrap().values().cloned().collect())
        }
        async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<bool> {
            Ok(self.0.lock().unwrap().remove(&id).is_some())
        }
        fn quarantined_count(&self) -> u64 {
            0
        }
    }

    struct MemCatRepo;
    #[async_trait]
    impl CategoryRepository for MemCatRepo {
        async fn list_all(&self, _t: TraceId) -> AppResult<Vec<CategoryRecord>> {
            Ok(vec![])
        }
        async fn upsert(&self, _r: &CategoryRecord, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn find(&self, _id: &CategoryId, _t: TraceId) -> AppResult<Option<CategoryRecord>> {
            Ok(None)
        }
    }

    struct MemEvRepo;
    #[async_trait]
    impl EventLogRepository for MemEvRepo {
        async fn append(&self, _e: &[DomainEventEnvelope], _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn list_for_download(
            &self,
            _id: DownloadId,
            _l: usize,
            _t: TraceId,
        ) -> AppResult<Vec<DomainEventEnvelope>> {
            Ok(vec![])
        }
        async fn prune_before(&self, _c: i64, _t: TraceId) -> AppResult<u64> {
            Ok(0)
        }
    }

    struct MemSecrets(Mutex<BTreeMap<DownloadId, SecretCredentials>>);
    #[async_trait]
    impl SecretStore for MemSecrets {
        async fn store(&self, id: DownloadId, c: &SecretCredentials, _t: TraceId) -> AppResult<()> {
            self.0.lock().unwrap().insert(id, c.clone());
            Ok(())
        }
        async fn load(&self, id: DownloadId, _t: TraceId) -> AppResult<Option<SecretCredentials>> {
            Ok(self.0.lock().unwrap().get(&id).cloned())
        }
        async fn delete(&self, id: DownloadId, _t: TraceId) -> AppResult<()> {
            self.0.lock().unwrap().remove(&id);
            Ok(())
        }
    }

    struct StaticCfg(watch::Sender<Arc<AppConfig>>);
    #[async_trait]
    impl ConfigPort for StaticCfg {
        fn current(&self) -> Arc<AppConfig> {
            Arc::clone(&self.0.borrow())
        }
        fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
            self.0.subscribe()
        }
        async fn update(&self, c: AppConfig, _t: TraceId) -> AppResult<Arc<AppConfig>> {
            let a = Arc::new(c);
            let _ = self.0.send(Arc::clone(&a));
            Ok(a)
        }
    }

    struct DummyGuard;
    impl SleepInhibitorGuard for DummyGuard {}
    struct NoopPlatform;
    #[async_trait]
    impl PlatformIntegration for NoopPlatform {
        fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-IPC".to_owned())
        }
        fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(DummyGuard))
        }
        async fn apply_motw_and_av_scan(
            &self,
            _p: &Path,
            _u: &str,
            _r: Option<&str>,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn register_native_hosts(
            &self,
            _b: &Path,
            _a: &[String],
            _t: TraceId,
        ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
            Ok(vec![])
        }
        fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
            vec![]
        }
        fn is_internet_available(&self) -> bool {
            true
        }
    }

    struct NoopDiag;
    #[async_trait]
    impl DiagnosticsPort for NoopDiag {
        async fn check_health(&self, _t: TraceId) -> AppResult<HealthStatusDto> {
            Ok(HealthStatusDto {
                core_ok: true,
                db_ok: true,
                pipe_ok: true,
                free_disk_bytes: 1_000_000,
                quarantined_records: 0,
                debug_mode_active: false,
                browsers: vec![],
            })
        }
        async fn preview_bundle(&self, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
            Ok(DiagnosticBundleReportDto {
                bundle_path: String::new(),
                files: vec![],
                total_zip_bytes: 0,
            })
        }
        async fn export_bundle(
            &self,
            _p: &Path,
            _t: TraceId,
        ) -> AppResult<DiagnosticBundleReportDto> {
            Ok(DiagnosticBundleReportDto {
                bundle_path: String::new(),
                files: vec![],
                total_zip_bytes: 0,
            })
        }
        fn recent_logs(&self, _l: usize) -> Vec<LogEntryDto> {
            vec![]
        }
        fn set_debug_mode(&self, e: bool, _t: TraceId) -> AppResult<bool> {
            Ok(e)
        }
        fn is_debug_mode_active(&self) -> bool {
            false
        }
    }

    struct RecordingEngine {
        started: Mutex<Vec<DownloadId>>,
    }
    #[async_trait]
    impl EngineControlPort for RecordingEngine {
        async fn start_download(
            &self,
            dl: Download,
            _p: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
            _t: TraceId,
        ) -> AppResult<()> {
            self.started.lock().unwrap().push(dl.id());
            Ok(())
        }
        async fn pause_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn pause_all(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn resume_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn cancel_download(&self, _id: DownloadId, _d: bool, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
            vec![]
        }
        async fn shutdown_gracefully(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
    }

    struct InMemLedger;
    impl VolumeSpaceLedger for InMemLedger {
        fn reserve(
            &self,
            _d: &Path,
            _b: u64,
            _m: u64,
            _t: TraceId,
        ) -> AppResult<SpaceReservationId> {
            Ok(SpaceReservationId(1))
        }
        fn record_written(&self, _id: SpaceReservationId, _w: u64) {}
        fn release(&self, _id: SpaceReservationId) {}
        fn available_bytes(&self, _d: &Path, _t: TraceId) -> AppResult<u64> {
            Ok(u64::MAX)
        }
    }

    struct MemSink(Bytes);
    #[async_trait]
    impl FileSink for MemSink {
        async fn prepare(&self, _s: Option<u64>, _t: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        async fn write_at(&self, _o: u64, _d: Bytes, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn flush_durable(&self, _s: &SidecarMetadata, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn read_at(&self, offset: u64, len: usize, _t: TraceId) -> AppResult<Bytes> {
            let start = usize::try_from(offset).unwrap_or(0);
            let end = start.saturating_add(len).min(self.0.len());
            Ok(self.0.slice(start..end))
        }
        async fn verify_hash(&self, _a: HashAlgorithm, _t: TraceId) -> AppResult<String> {
            Ok(String::new())
        }
        async fn finalize(&self, _p: &Path, _t: TraceId) -> AppResult<u64> {
            Ok(self.0.len() as u64)
        }
    }

    struct MemSinkFactory(Bytes);
    #[async_trait]
    impl FileSinkFactory for MemSinkFactory {
        async fn open(&self, _tp: &Path, _mp: &Path, _t: TraceId) -> AppResult<Arc<dyn FileSink>> {
            Ok(Arc::new(MemSink(self.0.clone())))
        }
        fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
            Arc::new(InMemLedger)
        }
    }

    struct VecStream(Option<Bytes>);
    #[async_trait]
    impl ByteStream for VecStream {
        async fn next_chunk(&mut self) -> AppResult<Option<Bytes>> {
            Ok(self.0.take())
        }
        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }
    }

    struct MockByteSource {
        good_bytes: Bytes,
        bad_bytes: Bytes,
        total_size: u64,
    }
    #[async_trait]
    impl ByteSource for MockByteSource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            let payload = if req.url.contains("good") {
                self.good_bytes.clone()
            } else if req.url.contains("wrong") {
                self.bad_bytes.clone()
            } else {
                return Err(VortexError::coded(
                    ErrorCode::ResNotFound,
                    req.trace_id,
                    "unknown mock URL",
                ));
            };
            Ok(ProbeOutcome::Transferable {
                info: Box::new(ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(self.total_size),
                    supports_range: true,
                    mime_type: Some("application/octet-stream".to_owned()),
                    suggested_filename: Some("video.bin".to_owned()),
                    raw_suggested_filename: Some("video.bin".to_owned()),
                    validators: ResumeValidators {
                        etag: EtagValidator::parse(r#""fresh-ipc-etag""#),
                        last_modified: None,
                        content_length: Some(self.total_size),
                    },
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                }),
                initial_stream: Box::new(VecStream(Some(payload))),
            })
        }

        async fn open_range(
            &self,
            _req: &ResourceRequest,
            _range: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            Ok((
                Box::new(VecStream(Some(self.good_bytes.clone()))),
                TransportMetrics::default(),
            ))
        }
    }

    async fn write_env(io: &mut tokio::io::DuplexStream, env: &proto::Envelope) {
        let raw = encode_frame(env, MAX_PIPE_FRAME_BYTES).unwrap();
        io.write_all(&raw).await.unwrap();
        io.flush().await.unwrap();
    }

    async fn read_env(io: &mut tokio::io::DuplexStream) -> proto::Envelope {
        let mut hdr = [0_u8; 4];
        io.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_le_bytes(hdr) as usize;
        let mut body = vec![0_u8; len];
        io.read_exact(&mut body).await.unwrap();
        decode_frame(&[&hdr[..], &body[..]].concat(), MAX_PIPE_FRAME_BYTES).unwrap()
    }

    #[tokio::test]
    async fn ipc_link_refresh_begin_push_and_candidate_accept_vs_prefix_mismatch_fallback() {
        let total_size: u64 = 128 * 1024;
        let good_bytes = Bytes::from(vec![0x5A_u8; 128 * 1024]);
        let bad_bytes = Bytes::from(vec![0x33_u8; 128 * 1024]);

        let repo = Arc::new(MemRepo(Mutex::new(BTreeMap::new())));
        let engine = Arc::new(RecordingEngine {
            started: Mutex::new(vec![]),
        });
        let (bus_tx, _) = broadcast::channel(64);
        let bus: Arc<dyn EventBus> = Arc::new(MemEventBus(bus_tx));
        let (cfg_tx, _) = watch::channel(Arc::new(AppConfig::default()));
        let clock = Arc::new(FakeClock::new(1_764_000_000_000));

        let app = Arc::new(
            ApplicationService::new(
                Arc::new(MockByteSource {
                    good_bytes: good_bytes.clone(),
                    bad_bytes,
                    total_size,
                }),
                engine.clone(),
                repo.clone(),
                Arc::new(MemCatRepo),
                Arc::new(MemEvRepo),
                Arc::new(MemSecrets(Mutex::new(BTreeMap::new()))),
                Arc::new(StaticCfg(cfg_tx)),
                Arc::new(NoopPlatform),
                Arc::new(NoopDiag),
                Arc::clone(&bus),
                clock,
            )
            .with_sink_factory(Arc::new(MemSinkFactory(good_bytes))),
        );

        // Seed a `NeedsAttention` download with 64 KiB already on disk
        let trace = TraceId::new();
        let mut res = Resource::new("https://cdn-old.test/video.bin?sig=expired");
        res.referrer = Some("https://portal.test/download/42".to_owned());
        res.mime_type = Some("video/mp4".to_owned());
        let (mut dl, _) = Download::new_pending(
            DownloadId::new(),
            res,
            "https://cdn-old.test/video.bin?sig=[REDACTED]".to_owned(),
            PathBuf::from("C:/Downloads"),
            "video.bin".to_owned(),
            CategoryId::video(),
            QueueId::main_queue(),
            Priority::Normal,
            None,
            1_000,
            trace,
        )
        .unwrap();
        dl.apply(DownloadCommand::StartProbe, 1_010, trace).unwrap();
        dl.apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(total_size),
                supports_range: true,
                validators: ResumeValidators {
                    etag: EtagValidator::parse(r#""old-etag""#),
                    last_modified: None,
                    content_length: Some(total_size),
                },
                final_url: None,
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            1_020,
            trace,
        )
        .unwrap();
        dl.apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::try_new(0, 65_536).unwrap(),
                speed_fast_bps: 50_000.0,
                speed_slow_bps: 50_000.0,
                eta_secs: Some(1),
            },
            1_030,
            trace,
        )
        .unwrap();
        dl.apply(
            DownloadCommand::MarkNeedsAttention {
                reason_code: ErrorCode::ResLinkExpired,
                detail: "403 expired".to_owned(),
            },
            1_040,
            trace,
        )
        .unwrap();
        repo.save(&dl, trace).await.unwrap();

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&app),
            Arc::clone(&bus),
            cancel.clone(),
        ));

        // 1. Handshake negotiates `"link-refresh"` capability
        let hello_id = uuid::Uuid::now_v7().to_string();
        write_env(
            &mut client,
            &proto::Envelope {
                protocol_version: PROTOCOL_VERSION,
                message_id: hello_id.clone(),
                reply_to: String::new(),
                trace_id: trace.to_string(),
                timestamp_ms: 1_000,
                body: Some(proto::envelope::Body::Hello(proto::HelloRequest {
                    client_kind: "extension-chrome".to_owned(),
                    client_version: "0.1.1".to_owned(),
                    min_supported_v: PROTOCOL_VERSION,
                    max_supported_v: PROTOCOL_VERSION,
                    capabilities: vec!["handoff".to_owned(), "link-refresh".to_owned()],
                })),
            },
        )
        .await;
        let hello_ack = read_env(&mut client).await;
        assert_eq!(hello_ack.reply_to, hello_id);
        let Some(proto::envelope::Body::HelloAck(ack)) = hello_ack.body else {
            panic!("Expected HelloAck");
        };
        assert!(ack.capabilities.contains(&"link-refresh".to_owned()));

        // 2. Trigger `begin_link_refresh` -> IPC server pushes `linkRefresh.begin`!
        let _session = app.begin_link_refresh(dl.id(), trace).await.unwrap();
        let pushed = tokio::time::timeout(Duration::from_secs(2), read_env(&mut client))
            .await
            .expect("Must receive server-pushed linkRefresh.begin");
        let pushed_json = proto_envelope_to_json_bytes(&pushed).unwrap();
        assert!(
            std::str::from_utf8(&pushed_json)
                .unwrap()
                .contains(r#""type":"linkRefresh.begin""#)
        );
        let Some(proto::envelope::Body::LinkRefreshBegin(begin_body)) = pushed.body else {
            panic!("Expected LinkRefreshBegin");
        };
        assert_eq!(begin_body.download_id, dl.id().to_string());
        assert_eq!(begin_body.referrer_url, "https://portal.test/download/42");
        assert_eq!(begin_body.expected_size_bytes, Some(total_size));

        // 3. Submit MISMATCHED `linkRefresh.candidate` via Channel A JSON -> fallback_to_browser=true!
        let mismatch_msg_id = uuid::Uuid::now_v7().to_string();
        let mismatch_json = serde_json::json!({
            "v": PROTOCOL_VERSION,
            "id": mismatch_msg_id,
            "replyTo": "",
            "traceId": trace.to_string(),
            "timestampMs": 2_000,
            "type": "linkRefresh.candidate",
            "payload": {
                "downloadId": dl.id().to_string(),
                "candidate": {
                    "url": "https://cdn-other.test/wrong.bin",
                    "finalUrl": "https://cdn-other.test/wrong.bin",
                    "referrer": "https://portal.test/download/42",
                    "suggestedName": "video.bin",
                    "mimeType": "video/mp4",
                    "sizeBytes": total_size,
                    "userAgent": "Mozilla/5.0",
                    "cookies": "",
                    "headers": {},
                    "incognito": false,
                    "source": "determining-filename",
                    "autoStart": true,
                    "topLevelSite": "https://portal.test"
                }
            }
        });
        let mismatch_env =
            json_bytes_to_proto_envelope(&serde_json::to_vec(&mismatch_json).unwrap()).unwrap();
        write_env(&mut client, &mismatch_env).await;
        let mismatch_reply = read_env(&mut client).await;
        assert_eq!(mismatch_reply.reply_to, mismatch_msg_id);
        let Some(proto::envelope::Body::DownloadHandoffAck(mismatch_ack)) = mismatch_reply.body
        else {
            panic!("Expected DownloadHandoffAck on mismatch");
        };
        assert!(!mismatch_ack.accepted);
        assert!(mismatch_ack.fallback_to_browser);
        assert_eq!(mismatch_ack.fallback_reason, "prefix_mismatch");
        assert!(engine.started.lock().unwrap().is_empty());

        // 4. Submit MATCHING `linkRefresh.candidate` -> accepted=true, fallback_to_browser=false, resumed!
        let match_msg_id = uuid::Uuid::now_v7().to_string();
        let match_json = serde_json::json!({
            "v": PROTOCOL_VERSION,
            "id": match_msg_id,
            "replyTo": "",
            "traceId": trace.to_string(),
            "timestampMs": 2_100,
            "type": "linkRefresh.candidate",
            "payload": {
                "downloadId": dl.id().to_string(),
                "candidate": {
                    "url": "https://cdn-new.test/good.bin?sig=fresh",
                    "finalUrl": "https://cdn-new.test/good.bin?sig=fresh",
                    "referrer": "https://portal.test/download/42",
                    "suggestedName": "video.bin",
                    "mimeType": "video/mp4",
                    "sizeBytes": total_size,
                    "userAgent": "Mozilla/5.0",
                    "cookies": "auth=rotated_cookie",
                    "headers": {},
                    "incognito": false,
                    "source": "determining-filename",
                    "autoStart": true,
                    "topLevelSite": "https://portal.test"
                }
            }
        });
        let match_env =
            json_bytes_to_proto_envelope(&serde_json::to_vec(&match_json).unwrap()).unwrap();
        write_env(&mut client, &match_env).await;
        let match_reply = read_env(&mut client).await;
        assert_eq!(match_reply.reply_to, match_msg_id);
        let Some(proto::envelope::Body::DownloadHandoffAck(match_ack)) = match_reply.body else {
            panic!("Expected DownloadHandoffAck on match");
        };
        assert!(match_ack.accepted);
        assert!(!match_ack.fallback_to_browser);
        assert_eq!(match_ack.download_id, dl.id().to_string());
        assert_eq!(engine.started.lock().unwrap().as_slice(), &[dl.id()]);

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}

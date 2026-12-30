//! End-to-End IPC `linkRefresh.begin` -> `linkRefresh.candidate` Roundtrip & Channel A JSON Bridge
//! Tests (`P2-T14` / `Protocol-Spec.md` §2.1–2.2).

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

#[cfg(all(feature = "server", feature = "test-utils"))]
mod common;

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

#[cfg(all(feature = "server", feature = "test-utils"))]
mod server_roundtrip {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio_util::bytes::Bytes;
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppResult, ByteSource, ByteStream, DownloadRepository, EventBus, FileSink, FileSinkFactory,
        ProbeOutcome, ResourceInfo, ResourceRequest, SpaceReservationId, TransportMetrics,
        VolumeSpaceLedger,
    };
    use vortex_domain::{
        ByteRange, CategoryId, Download, DownloadCommand, DownloadId, EtagValidator, FakeClock,
        HashAlgorithm, Priority, QueueId, Resource, ResumeValidators, WorkerId,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_ipc::{
        PROTOCOL_VERSION, json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes,
        serve_ipc_stream,
    };

    use super::common::{build_test_app_bundle, read_env, write_env};

    struct DummySpaceLedger;
    impl VolumeSpaceLedger for DummySpaceLedger {
        fn reserve(
            &self,
            _p: &Path,
            _b: u64,
            _min_free: u64,
            _t: TraceId,
        ) -> AppResult<SpaceReservationId> {
            Ok(SpaceReservationId(1))
        }
        fn record_written(&self, _id: SpaceReservationId, _written: u64) {}
        fn release(&self, _id: SpaceReservationId) {}
        fn available_bytes(&self, _p: &Path, _t: TraceId) -> AppResult<u64> {
            Ok(u64::MAX / 2)
        }
        fn check_file_size_supported(&self, _p: &Path, _sz: u64, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
    }

    struct MemSinkFactory(Bytes);
    #[async_trait]
    impl FileSinkFactory for MemSinkFactory {
        async fn open(&self, _tp: &Path, _mp: &Path, t: TraceId) -> AppResult<Arc<dyn FileSink>> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                t,
                "unused",
            ))
        }
        fn space_ledger(&self) -> Arc<dyn VolumeSpaceLedger> {
            Arc::new(DummySpaceLedger)
        }
        async fn compute_file_hash(
            &self,
            _p: &Path,
            _alg: HashAlgorithm,
            t: TraceId,
        ) -> AppResult<String> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                t,
                "unused",
            ))
        }
        async fn read_existing_slice(
            &self,
            _tp: &Path,
            _mp: &Path,
            offset: u64,
            len: usize,
            _t: TraceId,
        ) -> AppResult<Bytes> {
            let start = usize::try_from(offset).unwrap_or(0);
            let end = start.saturating_add(len).min(self.0.len());
            Ok(self.0.slice(start..end))
        }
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

    struct MockByteSource {
        good_bytes: Bytes,
        bad_bytes: Bytes,
        total_size: u64,
        recorded_auth: Mutex<Vec<Option<String>>>,
    }
    #[async_trait]
    impl ByteSource for MockByteSource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            use vortex_observability::ExposeSecret;
            self.recorded_auth.lock().unwrap().push(
                req.authorization
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned()),
            );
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
        fn report_slow_peer(&self, _ip: std::net::IpAddr) {}
        fn quarantine_slow_peer(
            &self,
            _scheme: &str,
            _ip: std::net::IpAddr,
            _ttl: std::time::Duration,
        ) {
        }
    }

    #[tokio::test]
    async fn ipc_link_refresh_begin_push_and_candidate_accept_vs_prefix_mismatch_fallback() {
        let total_size: u64 = 128 * 1024;
        let good_bytes = Bytes::from(vec![0x5A_u8; 128 * 1024]);
        let bad_bytes = Bytes::from(vec![0x33_u8; 128 * 1024]);

        let byte_source = Arc::new(MockByteSource {
            good_bytes: good_bytes.clone(),
            bad_bytes,
            total_size,
            recorded_auth: Mutex::new(Vec::new()),
        });
        let tmp = tempfile::tempdir().unwrap();
        let bundle = build_test_app_bundle(
            tmp.path(),
            byte_source.clone(),
            None,
            Some(Arc::new(MemSinkFactory(good_bytes))),
            Arc::new(FakeClock::new(1_764_000_000_000)),
            Vec::new(),
            64,
        );
        let bus: Arc<dyn EventBus> = bundle.bus.clone();

        let trace = TraceId::new();
        let mut res = Resource::new("https://cdn-old.test/video.bin?sig=expired");
        res.referrer = Some("https://portal.test/download/42".to_owned());
        res.mime_type = Some("video/mp4".to_owned());
        let (mut dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
            id: DownloadId::new(),
            resource: res,
            url_redacted: "https://cdn-old.test/video.bin?sig=[REDACTED]".to_owned(),
            save_dir: PathBuf::from("C:/Downloads"),
            file_name: "video.bin".to_owned(),
            category_id: CategoryId::video(),
            queue_id: QueueId::main_queue(),
            priority: Priority::Normal,
            expected_hash: None,
            now_ms: 1_000,
            trace_id: trace,
        })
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
        bundle.repo.save(&dl, trace).await.unwrap();

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&bundle.app),
            Arc::clone(&bus),
            cancel.clone(),
        ));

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
        .await
        .unwrap();
        let hello_ack = read_env(&mut client).await.unwrap();
        assert_eq!(hello_ack.reply_to, hello_id);
        let Some(proto::envelope::Body::HelloAck(ack)) = hello_ack.body else {
            panic!("Expected HelloAck");
        };
        assert!(ack.capabilities.contains(&"link-refresh".to_owned()));

        let _session = bundle.app.begin_link_refresh(dl.id(), trace).await.unwrap();
        let pushed = tokio::time::timeout(Duration::from_secs(2), read_env(&mut client))
            .await
            .expect("Must receive server-pushed linkRefresh.begin")
            .unwrap();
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
        write_env(&mut client, &mismatch_env).await.unwrap();
        let mismatch_reply = read_env(&mut client).await.unwrap();
        assert_eq!(mismatch_reply.reply_to, mismatch_msg_id);
        let Some(proto::envelope::Body::DownloadHandoffAck(mismatch_ack)) = mismatch_reply.body
        else {
            panic!("Expected DownloadHandoffAck on mismatch");
        };
        assert!(!mismatch_ack.accepted);
        assert!(mismatch_ack.fallback_to_browser);
        assert_eq!(mismatch_ack.fallback_reason, "prefix_mismatch");
        assert!(bundle.engine.started.lock().unwrap().is_empty());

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
                    "headers": {
                        "Proxy-Authorization": "Basic CORP_PROXY_SECRET_MUST_NOT_LEAK"
                    },
                    "incognito": false,
                    "source": "determining-filename",
                    "autoStart": true,
                    "topLevelSite": "https://portal.test"
                }
            }
        });
        let match_env =
            json_bytes_to_proto_envelope(&serde_json::to_vec(&match_json).unwrap()).unwrap();
        write_env(&mut client, &match_env).await.unwrap();
        let match_reply = read_env(&mut client).await.unwrap();
        assert_eq!(match_reply.reply_to, match_msg_id);
        let Some(proto::envelope::Body::DownloadHandoffAck(match_ack)) = match_reply.body else {
            panic!("Expected DownloadHandoffAck on match");
        };
        assert!(match_ack.accepted);
        assert!(!match_ack.fallback_to_browser);
        assert_eq!(match_ack.download_id, dl.id().to_string());
        assert_eq!(bundle.engine.started.lock().unwrap().as_slice(), &[dl.id()]);

        {
            let seen_auth = byte_source.recorded_auth.lock().unwrap();
            assert!(
                seen_auth.iter().all(Option::is_none),
                "Proxy-Authorization leaked into origin ResourceRequest.authorization: {seen_auth:?}"
            );
        }

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}

//! End-to-end tests for `vortex-ipc` Channel A JSON ↔ Channel B Protobuf bridge,
//! `SyncPipeClient`, and Native Messaging `1 MiB` / `4 MiB` `DoS` bounds (`P1-T24` & `P1-T25`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Cursor;
use std::time::Duration;

use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::{
    MAX_NATIVE_HOST_TO_EXT_BYTES, PROTOCOL_VERSION, SyncPipeClient, decode_frame, encode_frame,
    json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes, read_native_json_frame,
    write_native_json_frame,
};

#[test]
fn channel_a_json_round_trips_all_phase1_envelope_types_and_enforces_1mib_cap() {
    // 1. Frozen `v1_download_handoff.json` -> `proto::Envelope` -> JSON round-trip!
    let golden_json = include_bytes!("golden/v1_download_handoff.json");
    let env = json_bytes_to_proto_envelope(golden_json).unwrap();
    assert_eq!(env.protocol_version, 1);
    assert_eq!(env.trace_id, "0192f3a4-0000-7000-8000-000000000001");

    let back_json = proto_envelope_to_json_bytes(&env).unwrap();
    let env2 = json_bytes_to_proto_envelope(&back_json).unwrap();
    assert_eq!(env, env2);

    // 2. Round-trip `Hello`, `HelloAck`, `Ping`, `Pong`, `DownloadHandoffAck`, `SettingsChanged`, `HealthCheckResp`, `BringToFront`
    let samples = vec![
        proto::envelope::Body::Hello(proto::HelloRequest {
            client_kind: "extension-brave".to_owned(),
            client_version: "0.1.0".to_owned(),
            min_supported_v: 1,
            max_supported_v: 1,
            capabilities: vec!["handoff".to_owned()],
        }),
        proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 12345 }),
        proto::envelope::Body::Pong(proto::Pong {
            echo_sent_at_ms: 12345,
        }),
        proto::envelope::Body::DownloadHandoffAck(proto::DownloadHandoffAck {
            download_id: String::new(),
            accepted: false,
            duplicate_found: false,
            fallback_to_browser: true,
            fallback_reason: "waf_tls_bound".to_owned(),
        }),
        proto::envelope::Body::SettingsChanged(proto::SettingsChanged {
            capture_rules: Some(proto::CaptureRules {
                enabled: true,
                min_file_size_bytes: 1_048_576,
                extensions: vec!["iso".to_owned()],
                mime_types: vec!["application/octet-stream".to_owned()],
                excluded_hosts: vec!["localhost".to_owned()],
                capture_in_incognito: false,
            }),
            language: Some("en".to_owned()),
        }),
        proto::envelope::Body::HealthResp(proto::HealthCheckResp {
            core_ok: true,
            db_ok: true,
            pipe_ok: true,
            free_disk_bytes: 99_000_000,
        }),
        proto::envelope::Body::BringToFront(proto::BringToFront {
            open_url: Some("https://example.com/a.zip".to_owned()),
        }),
    ];

    for body in samples {
        let orig = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: TraceId::new().to_string(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 1_765_000_000_000,
            body: Some(body),
        };
        let mut stdio_buf = Vec::new();
        let j = proto_envelope_to_json_bytes(&orig).unwrap();
        write_native_json_frame(&mut stdio_buf, &j).unwrap();

        let mut cursor = Cursor::new(stdio_buf);
        let read_back = read_native_json_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(json_bytes_to_proto_envelope(&read_back).unwrap(), orig);
        assert!(read_native_json_frame(&mut cursor).unwrap().is_none());
    }

    // 3. Enforce strict Chromium `1 MiB` outbound cap (`VTX-IPC-003`)!
    let mut sink = Vec::new();
    let oversized = vec![b'a'; MAX_NATIVE_HOST_TO_EXT_BYTES + 1];
    assert_eq!(
        write_native_json_frame(&mut sink, &oversized)
            .unwrap_err()
            .code(),
        ErrorCode::IpcFrameInvalid
    );
}

#[test]
fn sync_pipe_client_times_out_cleanly_with_ipc_core_unreachable() {
    let missing_pipe = format!(r"\\.\pipe\vortex-core-missing-{}", TraceId::new());
    let err = SyncPipeClient::connect_with_timeout(
        &missing_pipe,
        Duration::from_millis(60),
        TraceId::new(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::IpcCoreUnreachable);

    // Frame encode/decode sanity check
    let ping = proto::Envelope {
        protocol_version: 1,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: TraceId::new().to_string(),
        timestamp_ms: 42,
        body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 42 })),
    };
    let raw = encode_frame(&ping, 1024).unwrap();
    assert_eq!(decode_frame(&raw, 1024).unwrap(), ping);
}

#[cfg(all(feature = "server", feature = "test-utils"))]
mod common;

#[cfg(all(feature = "server", feature = "test-utils"))]
mod batch_and_capabilities {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;
    use vortex_application::{EventBus, LinkRefreshBeginPayload, LogEntryDto};
    use vortex_domain::DownloadId;
    use vortex_error::{ErrorCode, TraceId};
    use vortex_ipc::{CORE_CAPABILITIES, proto, serve_ipc_stream};

    use super::common::{
        DelayedMediaEngine, RecordingByteSource, build_test_app_and_bus, do_hello, make_env,
        read_env, write_env,
    };

    fn make_handoff(idx: usize) -> proto::DownloadHandoff {
        proto::DownloadHandoff {
            url: format!("https://example.com/file-{idx}.zip"),
            final_url: format!("https://cdn.example.com/file-{idx}.zip"),
            referrer: "https://example.com/page".to_owned(),
            suggested_name: format!("file-{idx}.zip"),
            mime_type: "application/zip".to_owned(),
            size_bytes: Some(2_097_152),
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: String::new(),
            headers: BTreeMap::new(),
            incognito: false,
            source: "context-menu".to_owned(),
            auto_start: true,
            top_level_site: "https://example.com".to_owned(),
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn server_handles_download_batch_diagnostics_and_enforces_capabilities() {
        assert!(CORE_CAPABILITIES.contains(&"batch-grabber"));

        let tmp = tempfile::tempdir().unwrap();
        let sample_log = LogEntryDto {
            timestamp: "2026-12-28T00:00:00Z".to_owned(),
            level: "INFO".to_owned(),
            target: "vortex_core".to_owned(),
            message: "Authorization: Bearer SUPER_SECRET_LOG_TOKEN".to_owned(),
            trace_id: Some(TraceId::new().to_string()),
        };
        let (app, bus) = build_test_app_and_bus(
            tmp.path(),
            Arc::new(RecordingByteSource::new()),
            Arc::new(DelayedMediaEngine {
                delay: Duration::ZERO,
            }),
            vec![sample_log],
            32,
        );
        let bus_dyn: Arc<dyn EventBus> = bus.clone();
        let cancel = CancellationToken::new();

        // 1. Authorized client with ["handoff", "batch-grabber", "diag-dump"]
        let (mut ext_client, ext_server) = tokio::io::duplex(256 * 1024);
        let ext_srv = tokio::spawn(serve_ipc_stream(
            ext_server,
            Arc::clone(&app),
            Arc::clone(&bus_dyn),
            cancel.child_token(),
        ));
        let ack = do_hello(
            &mut ext_client,
            "extension-brave",
            &["handoff", "batch-grabber", "diag-dump"],
        )
        .await;
        assert!(ack.capabilities.iter().any(|c| c == "batch-grabber"));

        // Valid 3-item DownloadBatch -> accepted=true
        write_env(
            &mut ext_client,
            &make_env(
                "batch-ok",
                proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                    items: (0..3).map(make_handoff).collect(),
                }),
            ),
        )
        .await
        .unwrap();
        let batch_reply = read_env(&mut ext_client).await.unwrap();
        assert!(matches!(
            batch_reply.body,
            Some(proto::envelope::Body::DownloadHandoffAck(a)) if a.accepted
        ));

        // Oversized 501-item DownloadBatch -> VTX-SEC-001
        write_env(
            &mut ext_client,
            &make_env(
                "batch-501",
                proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                    items: (0..501).map(make_handoff).collect(),
                }),
            ),
        )
        .await
        .unwrap();
        let over_reply = read_env(&mut ext_client).await.unwrap();
        assert!(matches!(
            over_reply.body,
            Some(proto::envelope::Body::Error(e)) if e.code == ErrorCode::SecPolicyViolation.as_str()
        ));

        // DiagnosticsDumpReq -> redacted DiagnosticsDumpResp
        write_env(
            &mut ext_client,
            &make_env(
                "diag-1",
                proto::envelope::Body::DiagnosticsReq(proto::DiagnosticsDumpReq {
                    max_entries: 50,
                }),
            ),
        )
        .await
        .unwrap();
        let diag_reply = read_env(&mut ext_client).await.unwrap();
        match diag_reply.body {
            Some(proto::envelope::Body::DiagnosticsResp(r)) => {
                assert!(r.extension_logs_jsonl.contains("vortex_core"));
                assert!(!r.extension_logs_jsonl.contains("SUPER_SECRET_LOG_TOKEN"));
            }
            other => panic!("expected DiagnosticsResp, got {other:?}"),
        }

        // 2. Unnegotiated "cli" client with only ["health-check"]
        let (mut cli_client, cli_server) = tokio::io::duplex(64 * 1024);
        let cli_srv = tokio::spawn(serve_ipc_stream(
            cli_server,
            Arc::clone(&app),
            Arc::clone(&bus_dyn),
            cancel.child_token(),
        ));
        let _cli_ack = do_hello(&mut cli_client, "cli", &["health-check"]).await;

        // Publish LinkRefreshRequested -> cli MUST receive 0 unsolicited LinkRefreshBegin pushes!
        bus.publish(vortex_application::AppEvent::LinkRefreshRequested(
            Box::new(LinkRefreshBeginPayload {
                download_id: DownloadId::new(),
                referrer_url: "https://portal.test/dl".to_owned(),
                expected_name: "a.bin".to_owned(),
                expected_mime: "application/octet-stream".to_owned(),
                expected_size_bytes: Some(1_024),
                trace_id: TraceId::new(),
            }),
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(120), read_env(&mut cli_client))
                .await
                .is_err(),
            "unnegotiated cli client must NOT receive unsolicited LinkRefreshBegin pushes"
        );

        // Unnegotiated DownloadBatch -> VTX-IPC-003
        write_env(
            &mut cli_client,
            &make_env(
                "cli-batch",
                proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                    items: vec![make_handoff(0)],
                }),
            ),
        )
        .await
        .unwrap();
        let cli_reply = read_env(&mut cli_client).await.unwrap();
        assert!(matches!(
            cli_reply.body,
            Some(proto::envelope::Body::Error(e)) if e.code == ErrorCode::IpcFrameInvalid.as_str()
        ));

        // 3. P2 #17: Client negotiating ONLY ["settings-sync"] receives it in HelloAck AND can sync settings!
        let (mut sync_client, sync_server) = tokio::io::duplex(64 * 1024);
        let sync_srv = tokio::spawn(serve_ipc_stream(
            sync_server,
            Arc::clone(&app),
            Arc::clone(&bus_dyn),
            cancel.child_token(),
        ));
        let sync_ack = do_hello(&mut sync_client, "extension-vivaldi", &["settings-sync"]).await;
        assert_eq!(sync_ack.capabilities, vec!["settings-sync".to_owned()]);
        write_env(
            &mut sync_client,
            &make_env(
                "sync-settings-1",
                proto::envelope::Body::SettingsChanged(proto::SettingsChanged {
                    capture_rules: Some(proto::CaptureRules {
                        enabled: true,
                        min_file_size_bytes: 524_288,
                        extensions: vec!["zip".to_owned()],
                        mime_types: vec!["application/zip".to_owned()],
                        excluded_hosts: vec!["localhost".to_owned()],
                        capture_in_incognito: false,
                    }),
                    language: Some("en".to_owned()),
                }),
            ),
        )
        .await
        .unwrap();
        let mut saw_sync_ack = false;
        for _ in 0..3 {
            let reply = read_env(&mut sync_client).await.unwrap();
            if reply.reply_to == "sync-settings-1" {
                assert!(matches!(reply.body, Some(proto::envelope::Body::Pong(_))));
                saw_sync_ack = true;
                break;
            }
        }
        assert!(
            saw_sync_ack,
            "settings-sync client must be allowed to update settings"
        );

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), ext_srv).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), cli_srv).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), sync_srv).await;
    }
}

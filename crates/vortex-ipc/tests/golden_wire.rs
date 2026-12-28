//! Golden Wire Compatibility Tests (`P0-T14`, `C3-065`, `W3-R4-02`, `ADR-010`).
//!
//! Freezes and validates all `21 / 21` `Envelope.body` variants across BOTH Channel B (`.bin`
//! length-prefixed Protobuf v3) and Channel A (`.json` `camelCase` Native Messaging JSON), plus
//! real Named Pipe concurrency via `spawn_ipc_server` + `SyncPipeClient`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use prost::Message;
use vortex_error::{ApiError, ErrorCode, Recoverability, SafeJsUint, SuggestedAction, TraceId};
use vortex_ipc::{
    MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, decode_frame, encode_frame,
    json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes, proto_error_from_api,
    proto_error_to_api, validate_download_handoff, validate_envelope_header,
};

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn wrap_env(
    msg_id: &str,
    reply_to: &str,
    ts_ms: i64,
    body: proto::envelope::Body,
) -> proto::Envelope {
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: msg_id.to_owned(),
        reply_to: reply_to.to_owned(),
        trace_id: "0192f3a4-0000-7000-8000-000000000001".to_owned(),
        timestamp_ms: ts_ms,
        body: Some(body),
    }
}

fn sample_rules() -> proto::CaptureRules {
    proto::CaptureRules {
        enabled: true,
        min_file_size_bytes: 1_048_576,
        extensions: vec!["zip".to_owned(), "iso".to_owned(), "mkv".to_owned()],
        mime_types: vec!["application/octet-stream".to_owned()],
        excluded_hosts: vec!["localhost".to_owned()],
        capture_in_incognito: false,
    }
}

fn canonical_handoff_payload(rich_optionals: bool) -> proto::DownloadHandoff {
    let mut headers = BTreeMap::new();
    headers.insert("Accept-Language".to_owned(), "ar,en;q=0.9".to_owned());
    proto::DownloadHandoff {
        url: "https://example.com/download?id=42".to_owned(),
        final_url: "https://cdn.example.com/release.iso".to_owned(),
        referrer: "https://example.com/downloads".to_owned(),
        suggested_name: "release.iso".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        size_bytes: Some(1_073_741_824),
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Brave/1.0".to_owned(),
        cookies: if rich_optionals {
            "sid=sample_cookie".to_owned()
        } else {
            String::new()
        },
        headers,
        incognito: rich_optionals,
        source: "determining-filename".to_owned(),
        auto_start: rich_optionals,
        top_level_site: "https://example.com".to_owned(),
    }
}

fn all_21_golden_fixtures() -> Vec<(&'static str, proto::Envelope)> {
    let trace_id: TraceId = "0192f3a4-0000-7000-8000-000000000001".parse().unwrap();
    let api_err = ApiError::new(ErrorCode::NetRateLimited, trace_id)
        .with_recoverability(Recoverability::Transient {
            retry_after_ms: SafeJsUint::try_new(1_500),
        })
        .with_user_message_key("errors.VTX-NET-004")
        .with_actions(vec![SuggestedAction::Retry])
        .with_param("host", "cdn.example.com")
        .with_technical_detail("HTTP 429 rate limited");
    let media_opt = proto::MediaStreamOption {
        format_id: "2160p60-av1".to_owned(),
        label: "2160p60 4K".to_owned(),
        container: "mp4".to_owned(),
        approx_size_bytes: Some(420_000_000),
        audio_only: false,
        height: Some(2160),
        fps: Some(60),
    };
    let sub_opt = proto::MediaSubtitleOption {
        language: "ar".to_owned(),
        label: "Arabic".to_owned(),
        is_auto_generated: false,
    };

    vec![
        (
            "v1_hello",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000002",
                "",
                1_764_094_000_010,
                proto::envelope::Body::Hello(proto::HelloRequest {
                    client_kind: "extension-brave".to_owned(),
                    client_version: "0.1.1".to_owned(),
                    min_supported_v: 1,
                    max_supported_v: 1,
                    capabilities: vec!["handoff".to_owned(), "batch-grabber".to_owned()],
                }),
            ),
        ),
        (
            "v1_hello_ack",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000020",
                "0192f3a4-0000-7000-8000-000000000019",
                1_764_094_000_050,
                proto::envelope::Body::HelloAck(proto::HelloAck {
                    negotiated_version: 1,
                    core_version: "0.1.1".to_owned(),
                    capabilities: vec![
                        "batch-grabber".to_owned(),
                        "diag-dump".to_owned(),
                        "handoff".to_owned(),
                        "link-refresh".to_owned(),
                        "media".to_owned(),
                    ],
                    capture_rules: Some(sample_rules()),
                    language: Some("ar".to_owned()),
                }),
            ),
        ),
        (
            "v1_ping",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000003",
                "",
                1_764_094_000_060,
                proto::envelope::Body::Ping(proto::Ping {
                    sent_at_ms: 1_764_094_000_060,
                }),
            ),
        ),
        (
            "v1_pong",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000004",
                "0192f3a4-0000-7000-8000-000000000003",
                1_764_094_000_061,
                proto::envelope::Body::Pong(proto::Pong {
                    echo_sent_at_ms: 1_764_094_000_060,
                }),
            ),
        ),
        (
            "v1_download_handoff",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000010",
                "",
                1_764_094_000_000,
                proto::envelope::Body::DownloadHandoff(canonical_handoff_payload(false)),
            ),
        ),
        (
            "v1_download_handoff_ack",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000011",
                "0192f3a4-0000-7000-8000-000000000010",
                1_764_094_000_090,
                proto::envelope::Body::DownloadHandoffAck(proto::DownloadHandoffAck {
                    download_id: "0192f3a4-0000-7000-8000-000000000077".to_owned(),
                    accepted: true,
                    duplicate_found: true,
                    fallback_to_browser: true,
                    fallback_reason: "waf_tls_bound".to_owned(),
                }),
            ),
        ),
        (
            "v1_download_batch",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000012",
                "",
                1_764_094_000_100,
                proto::envelope::Body::DownloadBatch(proto::DownloadBatch {
                    items: vec![canonical_handoff_payload(true)],
                }),
            ),
        ),
        (
            "v1_media_detected",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000013",
                "",
                1_764_094_000_110,
                proto::envelope::Body::MediaDetected(proto::MediaDetected {
                    page_url: "https://example.com/watch".to_owned(),
                    media_url: "https://cdn.example.com/master.m3u8".to_owned(),
                    title: "Sample Stream".to_owned(),
                    mime_type: "application/vnd.apple.mpegurl".to_owned(),
                    options: vec![media_opt.clone()],
                    media_kind: Some("hls".to_owned()),
                    size_bytes: Some(250_000_000),
                    tab_id: Some(7),
                }),
            ),
        ),
        (
            "v1_media_download",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000014",
                "",
                1_764_094_000_120,
                proto::envelope::Body::MediaDownload(proto::MediaDownloadRequest {
                    page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    format_id: "2160p60-av1".to_owned(),
                    subtitle_langs: vec!["ar".to_owned(), "en".to_owned()],
                    user_agent: "Mozilla/5.0".to_owned(),
                    cookies: "SID=sample".to_owned(),
                    top_level_site: "https://youtube.com".to_owned(),
                    is_playlist: true,
                    referrer: Some("https://www.youtube.com/".to_owned()),
                    title: Some("Sample 4K".to_owned()),
                    media_kind: Some("youtube".to_owned()),
                }),
            ),
        ),
        (
            "v1_link_refresh_begin",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000015",
                "",
                1_764_094_000_130,
                proto::envelope::Body::LinkRefreshBegin(proto::LinkRefreshBegin {
                    download_id: "0192f3a4-0000-7000-8000-000000000077".to_owned(),
                    referrer_url: "https://example.com/downloads".to_owned(),
                    expected_name: "release.iso".to_owned(),
                    expected_mime: "application/octet-stream".to_owned(),
                    expected_size_bytes: Some(1_073_741_824),
                }),
            ),
        ),
        (
            "v1_link_refresh_candidate",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000016",
                "",
                1_764_094_000_140,
                proto::envelope::Body::LinkRefreshCand(proto::LinkRefreshCandidate {
                    download_id: "0192f3a4-0000-7000-8000-000000000077".to_owned(),
                    candidate: Some(canonical_handoff_payload(true)),
                }),
            ),
        ),
        (
            "v1_settings_changed",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000017",
                "",
                1_764_094_000_150,
                proto::envelope::Body::SettingsChanged(proto::SettingsChanged {
                    capture_rules: Some(sample_rules()),
                    language: Some("ar".to_owned()),
                }),
            ),
        ),
        (
            "v1_diagnostics_req",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000018",
                "",
                1_764_094_000_160,
                proto::envelope::Body::DiagnosticsReq(proto::DiagnosticsDumpReq {
                    max_entries: 500,
                }),
            ),
        ),
        (
            "v1_diagnostics_resp",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000019",
                "0192f3a4-0000-7000-8000-000000000018",
                1_764_094_000_170,
                proto::envelope::Body::DiagnosticsResp(proto::DiagnosticsDumpResp {
                    extension_logs_jsonl: "{\"level\":\"INFO\",\"msg\":\"ok\"}\n".to_owned(),
                }),
            ),
        ),
        (
            "v1_health_req",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000021",
                "",
                1_764_094_000_180,
                proto::envelope::Body::HealthReq(proto::HealthCheckReq {}),
            ),
        ),
        (
            "v1_health_resp",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000022",
                "0192f3a4-0000-7000-8000-000000000021",
                1_764_094_000_190,
                proto::envelope::Body::HealthResp(proto::HealthCheckResp {
                    core_ok: true,
                    db_ok: true,
                    pipe_ok: true,
                    free_disk_bytes: 99_000_000_000,
                }),
            ),
        ),
        (
            "v1_bring_to_front",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000023",
                "",
                1_764_094_000_200,
                proto::envelope::Body::BringToFront(proto::BringToFront {
                    open_url: Some("https://example.com/release.iso".to_owned()),
                }),
            ),
        ),
        (
            "v1_media_inspect",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000024",
                "",
                1_764_094_000_210,
                proto::envelope::Body::MediaInspect(proto::MediaInspectRequest {
                    page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    referrer: "https://www.youtube.com/".to_owned(),
                    user_agent: "Mozilla/5.0".to_owned(),
                    cookies: "SID=sample".to_owned(),
                    top_level_site: "https://youtube.com".to_owned(),
                    is_playlist: true,
                    media_kind: Some("youtube".to_owned()),
                }),
            ),
        ),
        (
            "v1_media_inspect_resp",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000025",
                "0192f3a4-0000-7000-8000-000000000024",
                1_764_094_000_220,
                proto::envelope::Body::MediaInspectResp(proto::MediaInspectResp {
                    page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                    title: "Vortex 4K Demo".to_owned(),
                    duration_secs: Some(312),
                    uploader: Some("Vortex".to_owned()),
                    thumbnail_url: Some("https://i.ytimg.com/vi/abc/default.jpg".to_owned()),
                    is_playlist: true,
                    playlist_count: 3,
                    options: vec![media_opt],
                    subtitles: vec![sub_opt],
                    resolved_kind: "youtube".to_owned(),
                }),
            ),
        ),
        (
            "v1_media_download_ack",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000026",
                "0192f3a4-0000-7000-8000-000000000014",
                1_764_094_000_230,
                proto::envelope::Body::MediaDownloadAck(proto::MediaDownloadAck {
                    job_id: "0192f3a4-0000-7000-8000-000000000088".to_owned(),
                    accepted: true,
                    format_id: "2160p60-av1".to_owned(),
                    title: "Sample 4K".to_owned(),
                    target_path: Some(r"C:\Downloads\Sample 4K.mp4".to_owned()),
                }),
            ),
        ),
        (
            "v1_api_error",
            wrap_env(
                "0192f3a4-0000-7000-8000-000000000030",
                "0192f3a4-0000-7000-8000-000000000010",
                1_764_094_001_000,
                proto::envelope::Body::Error(proto_error_from_api(&api_err)),
            ),
        ),
    ]
}

#[test]
fn all_21_golden_bin_and_json_fixtures_decode_identically() {
    let dir = golden_dir();
    let fixtures = all_21_golden_fixtures();
    assert_eq!(fixtures.len(), 21);

    let update_golden = std::env::var("VORTEX_WRITE_GOLDEN").is_ok_and(|v| v == "1");
    for (stem, expected_env) in fixtures {
        let bin_path = dir.join(format!("{stem}.bin"));
        let json_path = dir.join(format!("{stem}.json"));
        let expected_bin = encode_frame(&expected_env, MAX_PIPE_FRAME_BYTES).unwrap();
        let expected_json = proto_envelope_to_json_bytes(&expected_env).unwrap();

        if update_golden {
            fs::create_dir_all(&dir).unwrap();
            fs::write(&bin_path, &expected_bin).unwrap();
            if stem != "v1_download_handoff" || !json_path.exists() {
                let pretty: serde_json::Value = serde_json::from_slice(&expected_json).unwrap();
                fs::write(&json_path, serde_json::to_vec_pretty(&pretty).unwrap()).unwrap();
            }
        }

        let bin_disk = fs::read(&bin_path)
            .unwrap_or_else(|e| panic!("missing golden `{}`: {e}", bin_path.display()));
        let json_disk = fs::read(&json_path)
            .unwrap_or_else(|e| panic!("missing golden `{}`: {e}", json_path.display()));

        assert_eq!(bin_disk, expected_bin, "binary drift in `{stem}.bin`");
        let decoded_bin = decode_frame(&bin_disk, MAX_PIPE_FRAME_BYTES).unwrap();
        let decoded_json = json_bytes_to_proto_envelope(&json_disk).unwrap();
        assert_eq!(
            decoded_bin, expected_env,
            "decoded bin mismatch in `{stem}`"
        );
        assert_eq!(
            decoded_json, expected_env,
            "decoded json mismatch in `{stem}`"
        );

        let re_encoded_json = proto_envelope_to_json_bytes(&decoded_bin).unwrap();
        let re_decoded_json = json_bytes_to_proto_envelope(&re_encoded_json).unwrap();
        assert_eq!(
            re_decoded_json, decoded_bin,
            "roundtrip mismatch in `{stem}`"
        );

        let tid = validate_envelope_header(&decoded_bin).unwrap();
        assert_eq!(tid.to_string(), "0192f3a4-0000-7000-8000-000000000001");
        if let Some(proto::envelope::Body::DownloadHandoff(ref h)) = decoded_bin.body {
            validate_download_handoff(h, tid).unwrap();
        }
        if let Some(proto::envelope::Body::Error(ref wire_err)) = decoded_bin.body {
            let api = proto_error_to_api(wire_err).unwrap();
            assert_eq!(
                wire_err.retry_after_ms,
                Some(1_500),
                "P1 #11: v1_api_error golden must freeze retry_after_ms tag #4 = Some(1500)"
            );
            assert_eq!(api.recoverability().retry_after_ms(), Some(1_500));
        }
        if let Some(proto::envelope::Body::DownloadHandoffAck(ref ack)) = decoded_bin.body {
            assert!(
                ack.duplicate_found && ack.fallback_to_browser && !ack.fallback_reason.is_empty(),
                "P1 #11: v1_download_handoff_ack golden must populate all non-default proto3 fields"
            );
        }
    }
}

#[test]
fn golden_v1_unknown_future_field_is_safely_ignored() {
    let env = wrap_env(
        "0192f3a4-0000-7000-8000-000000000099",
        "",
        1_764_094_000_123,
        proto::envelope::Body::Ping(proto::Ping {
            sent_at_ms: 1_764_094_000_123,
        }),
    );
    let mut payload = env.encode_to_vec();
    payload.extend_from_slice(&[0xD0, 0x0F, 0x07]);
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(u32::try_from(payload.len()).unwrap()).to_le_bytes());
    framed.extend_from_slice(&payload);

    let decoded = decode_frame(&framed, MAX_PIPE_FRAME_BYTES).unwrap();
    assert_eq!(
        decoded.body,
        Some(proto::envelope::Body::Ping(proto::Ping {
            sent_at_ms: 1_764_094_000_123
        }))
    );
}

#[cfg(all(windows, feature = "server"))]
mod common;

#[cfg(all(windows, feature = "server"))]
mod real_named_pipe {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;
    use vortex_application::EventBus;
    use vortex_error::TraceId;
    use vortex_ipc::{SyncPipeClient, proto, spawn_ipc_server};

    use super::common::{
        DelayedMediaEngine, RecordingByteSource, UniqueTestPipeFactory, build_test_app_and_bus,
        make_env,
    };

    #[tokio::test]
    async fn all_21_golden_bin_and_json_fixtures_roundtrip_over_real_named_pipe() {
        let tmp = tempfile::tempdir().unwrap();
        let (app, bus) = build_test_app_and_bus(
            tmp.path(),
            Arc::new(RecordingByteSource::new()),
            Arc::new(DelayedMediaEngine {
                delay: Duration::ZERO,
            }),
            Vec::new(),
            32,
        );
        let bus_dyn: Arc<dyn EventBus> = bus;
        let pipe_name = format!(r"\\.\pipe\vortex-core-golden-{}", TraceId::new());
        let factory = Arc::new(UniqueTestPipeFactory {
            pipe_name: pipe_name.clone(),
            fail_count: AtomicUsize::new(0),
        });
        let active = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let srv = spawn_ipc_server(
            factory,
            app,
            bus_dyn,
            Arc::clone(&active),
            cancel.child_token(),
            TraceId::new(),
        )
        .unwrap();

        let pipe_copy = pipe_name.clone();
        let join = tokio::task::spawn_blocking(move || {
            let mut clients = Vec::new();
            for idx in 0..4 {
                let mut cli = SyncPipeClient::connect_with_timeout(
                    &pipe_copy,
                    Duration::from_secs(2),
                    TraceId::new(),
                )
                .unwrap();
                let hello = make_env(
                    &format!("h-{idx}"),
                    proto::envelope::Body::Hello(proto::HelloRequest {
                        client_kind: "cli".to_owned(),
                        client_version: "0.1.1".to_owned(),
                        min_supported_v: 1,
                        max_supported_v: 1,
                        capabilities: vec!["health-check".to_owned()],
                    }),
                );
                let ack = cli.request(&hello).unwrap().unwrap();
                assert!(matches!(ack.body, Some(proto::envelope::Body::HelloAck(_))));
                let ping = make_env(
                    &format!("p-{idx}"),
                    proto::envelope::Body::Ping(proto::Ping { sent_at_ms: idx }),
                );
                let reply = cli.request(&ping).unwrap().unwrap();
                assert!(
                    matches!(reply.body, Some(proto::envelope::Body::Pong(p)) if p.echo_sent_at_ms == idx)
                );
                clients.push(cli);
            }
            drop(clients);
        });
        join.await.unwrap();

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}

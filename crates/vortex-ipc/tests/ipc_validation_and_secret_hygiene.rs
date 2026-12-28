//! Red -> Green validation & zero-leakage hygiene tests (`C3-061`).

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use vortex_application::EventBus;
use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::{proto, serve_ipc_stream, validate_download_handoff, validate_media_download};

use common::{
    DelayedMediaEngine, RecordingByteSource, build_test_app_and_bus, do_hello, make_env, read_env,
    write_env,
};

#[tokio::test]
async fn ipc_blocks_pre_hello_bring_to_front_validates_all_fields_extracts_auth_headers_and_redacts_errors()
 {
    let tid = TraceId::new();

    // 1. Rejected `data:` URL MUST NOT echo its payload in `technical_detail`.
    let mut data_handoff = proto::DownloadHandoff {
        url: "data:text/plain;base64,TOP_SECRET_PAYLOAD".to_owned(),
        final_url: String::new(),
        referrer: String::new(),
        suggested_name: "f.bin".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        size_bytes: None,
        user_agent: "Mozilla/5.0".to_owned(),
        cookies: String::new(),
        headers: BTreeMap::new(),
        incognito: false,
        source: "determining-filename".to_owned(),
        auto_start: false,
        top_level_site: String::new(),
    };
    let err = validate_download_handoff(&data_handoff, tid).unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        !err.as_api_error()
            .technical_detail()
            .contains("TOP_SECRET_PAYLOAD"),
        "raw data: URL leaked into ApiError: {}",
        err.as_api_error().technical_detail()
    );

    // 2. Leading-space scheme bypass, invalid header name (not RFC 9110 tchar), invalid source MUST fail.
    data_handoff.url = " https://example.com/a.zip".to_owned();
    assert_eq!(
        validate_download_handoff(&data_handoff, tid)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
    data_handoff.url = "https://example.com/a.zip".to_owned();
    data_handoff.source = "evil-source".to_owned();
    assert_eq!(
        validate_download_handoff(&data_handoff, tid)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
    data_handoff.source = "determining-filename".to_owned();
    data_handoff
        .headers
        .insert("Bad Header:Name".to_owned(), "v".to_owned());
    assert_eq!(
        validate_download_handoff(&data_handoff, tid)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    // 3. `subtitle_langs: ["--exec"]` MUST be rejected (`TH-19`).
    let bad_media = proto::MediaDownloadRequest {
        page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
        media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
        format_id: "best".to_owned(),
        subtitle_langs: vec!["--exec".to_owned()],
        user_agent: "Mozilla/5.0".to_owned(),
        cookies: String::new(),
        top_level_site: String::new(),
        is_playlist: false,
        referrer: None,
        title: None,
        media_kind: Some("youtube".to_owned()),
    };
    assert_eq!(
        validate_media_download(&bad_media, tid).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );

    // 4. Pre-Hello BringToFront MUST be rejected and disconnect immediately.
    let tmp = tempfile::tempdir().unwrap();
    let byte_source = Arc::new(RecordingByteSource::new());
    let (app, bus) = build_test_app_and_bus(
        tmp.path(),
        byte_source.clone(),
        Arc::new(DelayedMediaEngine {
            delay: Duration::ZERO,
        }),
        Vec::new(),
        64,
    );
    let bus_dyn: Arc<dyn EventBus> = bus;
    let cancel = CancellationToken::new();

    let (mut pre_client, pre_server) = tokio::io::duplex(64 * 1024);
    let pre_srv = tokio::spawn(serve_ipc_stream(
        pre_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    write_env(
        &mut pre_client,
        &make_env(
            &TraceId::new().to_string(),
            proto::envelope::Body::BringToFront(proto::BringToFront {
                open_url: Some("javascript:alert(1)".to_owned()),
            }),
        ),
    )
    .await
    .unwrap();
    let pre_reply = read_env(&mut pre_client)
        .await
        .expect("expected error reply");
    assert!(matches!(
        pre_reply.body,
        Some(proto::envelope::Body::Error(e)) if e.code == ErrorCode::IpcFrameInvalid.as_str()
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pre_srv)
            .await
            .is_ok(),
        "pre-Hello BringToFront must disconnect immediately"
    );

    // 5. Post-Hello BringToFront rejects `file:///`, accepts `https://` and `vortex://staged/<uuid>`.
    let (mut client, server) = tokio::io::duplex(128 * 1024);
    let srv = tokio::spawn(serve_ipc_stream(
        server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let _ack = do_hello(
        &mut client,
        "extension-brave",
        &["handoff", "bring-to-front"],
    )
    .await;

    write_env(
        &mut client,
        &make_env(
            &TraceId::new().to_string(),
            proto::envelope::Body::BringToFront(proto::BringToFront {
                open_url: Some("file:///C:/secret.txt".to_owned()),
            }),
        ),
    )
    .await
    .unwrap();
    let file_reply = read_env(&mut client).await.unwrap();
    assert!(matches!(
        file_reply.body,
        Some(proto::envelope::Body::Error(e)) if e.code == ErrorCode::SecPolicyViolation.as_str()
    ));

    write_env(
        &mut client,
        &make_env(
            &TraceId::new().to_string(),
            proto::envelope::Body::BringToFront(proto::BringToFront {
                open_url: Some("vortex://staged/0192f3a4-7000-7000-8000-000000000001".to_owned()),
            }),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(
        read_env(&mut client).await.and_then(|e| e.body),
        Some(proto::envelope::Body::Pong(_))
    ));

    // 6. Authorization / Proxy-Authorization / Cookie headers MUST be stripped from plaintext `headers`.
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_owned(), "Bearer SEC_H".to_owned());
    headers.insert("Proxy-Authorization".to_owned(), "Basic PSEC".to_owned());
    headers.insert("Cookie".to_owned(), "c=SECRET_C".to_owned());
    headers.insert("Accept-Language".to_owned(), "en-US".to_owned());
    write_env(
        &mut client,
        &make_env(
            &TraceId::new().to_string(),
            proto::envelope::Body::DownloadHandoff(proto::DownloadHandoff {
                url: "https://example.com/archive.zip".to_owned(),
                final_url: String::new(),
                referrer: String::new(),
                suggested_name: "archive.zip".to_owned(),
                mime_type: "application/zip".to_owned(),
                size_bytes: Some(2_097_152),
                user_agent: "Mozilla/5.0".to_owned(),
                cookies: String::new(),
                headers,
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: String::new(),
            }),
        ),
    )
    .await
    .unwrap();
    let _handoff_ack = read_env(&mut client).await.unwrap();
    {
        let captured_headers = byte_source.recorded_headers.lock().unwrap();
        assert_eq!(captured_headers.len(), 1);
        let h0 = captured_headers.first().unwrap();
        assert!(
            !h0.contains_key("Authorization")
                && !h0.contains_key("Proxy-Authorization")
                && !h0.contains_key("Cookie"),
            "sensitive headers remained in plaintext handoff.headers: {h0:?}"
        );
        assert_eq!(h0.get("Accept-Language").map(String::as_str), Some("en-US"));
    }
    assert_eq!(
        byte_source
            .recorded_cookies_present
            .lock()
            .unwrap()
            .as_slice(),
        &[true]
    );
    assert_eq!(
        byte_source
            .recorded_authorization
            .lock()
            .unwrap()
            .as_slice(),
        &[Some("Bearer SEC_H".to_owned())],
        "P1 #5: Authorization header must be forwarded via BrowserHandoffCommand into ResourceRequest.authorization"
    );

    // 7. P1 #9: Opera & Vivaldi client_kind allowlist parity with @vortex/protocol
    for browser_kind in ["extension-opera", "extension-vivaldi"] {
        let hello = proto::HelloRequest {
            client_kind: browser_kind.to_owned(),
            client_version: "0.1.1".to_owned(),
            min_supported_v: 1,
            max_supported_v: 1,
            capabilities: vec!["handoff".to_owned()],
        };
        assert!(
            vortex_ipc::validate_hello_request(&hello, tid).is_ok(),
            "P1 #9: HelloRequest.client_kind `{browser_kind}` must be accepted"
        );
    }

    // 8. P2 #15: Embedded whitespace in host/authority and non-empty health.checkReq payloads must be rejected.
    let mut ws_host = data_handoff.clone();
    ws_host.headers.clear();
    ws_host.url = "https://exa mple.com/file.zip".to_owned();
    assert_eq!(
        validate_download_handoff(&ws_host, tid).unwrap_err().code(),
        ErrorCode::SecPolicyViolation
    );
    let bad_health_json = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "id": "0192f3a4-7000-7000-8000-000000000090",
        "replyTo": "",
        "traceId": tid.to_string(),
        "timestampMs": 1_764_094_000_000_i64,
        "type": "health.checkReq",
        "payload": { "unexpected": true }
    }))
    .unwrap();
    assert_eq!(
        vortex_ipc::json_bytes_to_proto_envelope(&bad_health_json)
            .unwrap_err()
            .code(),
        ErrorCode::IpcFrameInvalid
    );

    // 9. P2 #17: settings-sync capability advertised and negotiable 1:1 with server_rpc.rs.
    assert!(
        vortex_ipc::CORE_CAPABILITIES.contains(&"settings-sync"),
        "P2 #17: CORE_CAPABILITIES must advertise settings-sync"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}

//! Red -> Green `DoS` regression suite for cumulative `2.0s` `Hello` deadline, pre-validation
//! rate limiting, decaying strike window, and `VTX-IPC-004` `retry_after_ms` (`C3-060`).

#![cfg(feature = "server")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use vortex_application::EventBus;
use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::{
    IpcRateLimiter, MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, encode_frame, proto, serve_ipc_stream,
};

use common::{
    DelayedMediaEngine, RecordingByteSource, build_test_app_and_bus, do_hello, make_env, read_env,
    write_env,
};

#[tokio::test]
async fn ipc_enforces_cumulative_2s_hello_deadline_pre_validation_rate_limit_and_sliding_violation_disconnect()
 {
    // 1. Non-finite rate_per_sec guard (NaN / Infinity must clamp safely, never poison tokens).
    let now = tokio::time::Instant::now().into_std();
    let mut nan_limiter = IpcRateLimiter::new(f64::NAN, now);
    assert!(nan_limiter.check_and_consume(now, TraceId::new()).is_ok());

    let tmp = tempfile::tempdir().unwrap();
    let (app, bus) = build_test_app_and_bus(
        tmp.path(),
        Arc::new(RecordingByteSource::new()),
        Arc::new(DelayedMediaEngine {
            delay: Duration::ZERO,
        }),
        Vec::new(),
        64,
    );
    let bus_dyn: Arc<dyn EventBus> = bus;

    // 2. Open 16 un-handshaked connections, send `Ping` (or version=0) at t=100ms, verify ALL close <= 2.4s.
    let cancel = CancellationToken::new();
    let mut servers = Vec::new();
    let mut clients = Vec::new();
    for _ in 0..16 {
        let (client, server) = tokio::io::duplex(64 * 1024);
        servers.push(tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&app),
            Arc::clone(&bus_dyn),
            cancel.child_token(),
        )));
        clients.push(client);
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    for (idx, client) in clients.iter_mut().enumerate() {
        let mut env = make_env(
            &TraceId::new().to_string(),
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 1 }),
        );
        if idx % 2 == 0 {
            env.protocol_version = 0;
        }
        let _ = write_env(client, &env).await;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(2_300);
    for (idx, srv) in servers.into_iter().enumerate() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            tokio::time::timeout(rem, srv).await.is_ok(),
            "un-handshaked connection #{idx} must close cleanly on non-Hello / 2.0s deadline"
        );
    }

    // 3a. Invalid-header (`protocol_version = 0`) flood disconnects promptly at strike threshold.
    let (mut invalid_client, invalid_server) = tokio::io::duplex(64 * 1024);
    let invalid_srv = tokio::spawn(serve_ipc_stream(
        invalid_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let _ack = do_hello(&mut invalid_client, "extension-brave", &["handoff"]).await;
    for i in 0..4 {
        let mut bad = make_env(
            &format!("inv-{i}"),
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i }),
        );
        bad.protocol_version = 0;
        let raw = encode_frame(&bad, MAX_PIPE_FRAME_BYTES).unwrap();
        if invalid_client.write_all(&raw).await.is_err() {
            break;
        }
        let _ = read_env(&mut invalid_client).await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), invalid_srv)
            .await
            .is_ok(),
        "invalid-header flooder must disconnect on strike threshold"
    );

    // 3b. Exhaust 40-token burst with valid Pings, THEN send `protocol_version = 0`:
    //     MUST emit `VTX-IPC-004` (with `retry_after_ms`), NOT `VTX-IPC-003`, proving
    //     rate limiting executes strictly BEFORE `validate_envelope_header`!
    let (mut flood_client, flood_server) = tokio::io::duplex(256 * 1024);
    let flood_srv = tokio::spawn(serve_ipc_stream(
        flood_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let _ack = do_hello(&mut flood_client, "extension-brave", &["handoff"]).await;
    for i in 0..40 {
        let ping = make_env(
            &format!("ok-{i}"),
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i }),
        );
        write_env(&mut flood_client, &ping).await.unwrap();
    }
    let mut bad_after_empty = make_env(
        "bad-rate-first",
        proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 999 }),
    );
    bad_after_empty.protocol_version = 0;
    write_env(&mut flood_client, &bad_after_empty)
        .await
        .unwrap();
    let mut saw_rate_limit_on_bad = false;
    for _ in 0..41 {
        let reply = read_env(&mut flood_client).await.expect("expected reply");
        if reply.reply_to == "bad-rate-first" {
            match reply.body {
                Some(proto::envelope::Body::Error(e)) => {
                    assert_eq!(
                        e.code,
                        ErrorCode::IpcRateLimited.as_str(),
                        "rate limiter MUST run before validate_envelope_header"
                    );
                    assert!(
                        e.retry_after_ms.is_some_and(|ms| ms >= 1),
                        "VTX-IPC-004 must carry retry_after_ms"
                    );
                    saw_rate_limit_on_bad = true;
                }
                other => panic!("expected VTX-IPC-004 Error, got {other:?}"),
            }
        }
    }
    assert!(saw_rate_limit_on_bad);
    drop(flood_client);
    let _ = tokio::time::timeout(Duration::from_millis(200), flood_srv).await;

    // 4. Alternating 2 violations + 1 valid Ping MUST NOT reset decaying strike counter!
    let (mut alt_client, alt_server) = tokio::io::duplex(256 * 1024);
    let alt_srv = tokio::spawn(serve_ipc_stream(
        alt_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let _ack = do_hello(&mut alt_client, "extension-brave", &["handoff"]).await;

    // Send 2 bad-header frames (2 strikes), then 1 valid Ping (must NOT reset strikes!), then 1 bad-header frame (strike 3 -> disconnect!)
    for bad_idx in 0..2 {
        let mut bad = make_env(
            &format!("s-{bad_idx}"),
            proto::envelope::Body::Ping(proto::Ping {
                sent_at_ms: bad_idx,
            }),
        );
        bad.protocol_version = PROTOCOL_VERSION + 99;
        write_env(&mut alt_client, &bad).await.unwrap();
        let _ = read_env(&mut alt_client).await;
    }
    let valid_ping = make_env(
        &TraceId::new().to_string(),
        proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 42 }),
    );
    write_env(&mut alt_client, &valid_ping).await.unwrap();
    let pong = read_env(&mut alt_client).await;
    assert!(matches!(
        pong.and_then(|e| e.body),
        Some(proto::envelope::Body::Pong(_))
    ));
    let mut strike3 = make_env(
        "s-3",
        proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 3 }),
    );
    strike3.protocol_version = PROTOCOL_VERSION + 99;
    let _ = write_env(&mut alt_client, &strike3).await;
    let _ = read_env(&mut alt_client).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), alt_srv)
            .await
            .is_ok(),
        "alternating 2 violations + 1 valid Ping + 1 violation must disconnect via decaying strike window"
    );

    // 5. P1 #8: Pre-validation errors MUST sanitize reply_to (no 4 MiB / CTL reflection) and
    //    align outer Envelope.trace_id == inner ApiError.trace_id.
    let (mut pre_err_client, pre_err_server) = tokio::io::duplex(64 * 1024);
    let pre_err_srv = tokio::spawn(serve_ipc_stream(
        pre_err_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let mut bad_pre = make_env(
        &"X".repeat(512),
        proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 1 }),
    );
    bad_pre.protocol_version = 0;
    write_env(&mut pre_err_client, &bad_pre).await.unwrap();
    let pre_err_reply = read_env(&mut pre_err_client).await.expect("error reply");
    assert_eq!(
        pre_err_reply.reply_to, "",
        "oversized pre-validation message_id must not be reflected in reply_to"
    );
    match pre_err_reply.body {
        Some(proto::envelope::Body::Error(e)) => {
            assert_eq!(
                pre_err_reply.trace_id, e.trace_id,
                "P1 #8: outer Envelope.trace_id must match inner ApiError.trace_id"
            );
        }
        other => panic!("expected Error reply, got {other:?}"),
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), pre_err_srv).await;

    // Rate-limit reflection check with 4096-byte unvalidated message_id after exhausting burst.
    let (mut rl_client, rl_server) = tokio::io::duplex(256 * 1024);
    let rl_srv = tokio::spawn(serve_ipc_stream(
        rl_server,
        Arc::clone(&app),
        Arc::clone(&bus_dyn),
        cancel.child_token(),
    ));
    let _ack = do_hello(&mut rl_client, "extension-brave", &["handoff"]).await;
    // Drain remaining burst tokens sequentially so every Pong completes cleanly before the flood frame.
    let mut i = 0_i64;
    loop {
        write_env(
            &mut rl_client,
            &make_env(
                &format!("rl-ok-{i}"),
                proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i }),
            ),
        )
        .await
        .unwrap();
        let reply = read_env(&mut rl_client).await.expect("drain reply");
        if matches!(
            reply.body,
            Some(proto::envelope::Body::Error(ref e)) if e.code == ErrorCode::IpcRateLimited.as_str()
        ) {
            assert_eq!(reply.reply_to, format!("rl-ok-{i}"));
            break;
        }
        i += 1;
        assert!(i <= 60, "expected burst to exhaust within 60 rapid Pings");
    }
    let huge_id = "R".repeat(4096);
    write_env(
        &mut rl_client,
        &make_env(
            &huge_id,
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 999 }),
        ),
    )
    .await
    .unwrap();
    let rl_reply = read_env(&mut rl_client)
        .await
        .expect("rate-limit reply for oversized id");
    match rl_reply.body {
        Some(proto::envelope::Body::Error(e)) => {
            assert_eq!(e.code, ErrorCode::IpcRateLimited.as_str());
            assert_eq!(
                rl_reply.reply_to,
                "",
                "P1 #8: rate-limit reply reflected {} bytes of unvalidated message_id!",
                rl_reply.reply_to.len()
            );
            assert_eq!(rl_reply.trace_id, e.trace_id);
        }
        other => panic!("expected VTX-IPC-004 Error for huge_id, got {other:?}"),
    }
    drop(rl_client);
    let _ = tokio::time::timeout(Duration::from_millis(200), rl_srv).await;

    cancel.cancel();
}

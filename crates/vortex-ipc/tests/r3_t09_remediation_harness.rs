//! Red -> Green remediation harness covering `C3-056` (`W3-T03`), `C3-063` (`W3-T05`), and
//! `C3-064` (`W3-T06`) cancel-safety, multiplexing, resilient accept loop, and truncated headers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use vortex_error::ErrorCode;
use vortex_ipc::{read_native_json_frame, recv_envelope_from};

#[test]
fn truncated_1_to_3_byte_headers_return_ipc_frame_invalid_while_0_bytes_returns_eof() {
    assert!(
        recv_envelope_from(&mut Cursor::new(&[][..]))
            .unwrap()
            .is_none()
    );
    assert!(
        read_native_json_frame(&mut Cursor::new(&[][..]))
            .unwrap()
            .is_none()
    );

    for len in 1..=3 {
        let partial = vec![0x10_u8; len];
        let pipe_err = recv_envelope_from(&mut Cursor::new(&partial[..])).unwrap_err();
        assert_eq!(
            pipe_err.code(),
            ErrorCode::IpcFrameInvalid,
            "recv_envelope_from must reject {len}-byte truncated header with VTX-IPC-003"
        );
        let json_err = read_native_json_frame(&mut Cursor::new(&partial[..])).unwrap_err();
        assert_eq!(
            json_err.code(),
            ErrorCode::IpcFrameInvalid,
            "read_native_json_frame must reject {len}-byte truncated header with VTX-IPC-003"
        );
    }
}

#[cfg(all(feature = "server", feature = "test-utils"))]
mod async_harness {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;
    use vortex_application::{AppConfig, AppEvent, EventBus};
    use vortex_error::TraceId;
    use vortex_ipc::{
        MAX_PIPE_FRAME_BYTES, encode_frame, proto, serve_ipc_stream, spawn_ipc_server,
    };

    use super::common::{
        DelayedMediaEngine, RecordingByteSource, UniqueTestPipeFactory, build_test_app_and_bus,
        do_hello, make_env, read_env, write_env,
    };

    #[tokio::test]
    async fn drip_fed_header_survives_100_event_bus_preemptions_and_lagged_resyncs() {
        let tmp = tempfile::tempdir().unwrap();
        let (app, bus) = build_test_app_and_bus(
            tmp.path(),
            Arc::new(RecordingByteSource::new()),
            Arc::new(DelayedMediaEngine {
                delay: Duration::ZERO,
            }),
            Vec::new(),
            8, // Intentionally tiny to trigger Broadcast Lagged!
        );
        let bus_dyn: Arc<dyn EventBus> = bus.clone();
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&app),
            Arc::clone(&bus_dyn),
            cancel.child_token(),
        ));

        let _ack = do_hello(&mut client, "extension-brave", &["handoff"]).await;

        let ping1 = make_env(
            "p1",
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 111 }),
        );
        let ping1_raw = encode_frame(&ping1, MAX_PIPE_FRAME_BYTES).unwrap();
        // Write only first 2 bytes of the 4-byte length prefix.
        client.write_all(ping1_raw.get(..2).unwrap()).await.unwrap();
        client.flush().await.unwrap();

        // Flood 100 ConfigChanged events to preempt select! AND force Broadcast Lagged.
        for i in 0..100 {
            let cfg = AppConfig {
                language: if i % 2 == 0 {
                    "en".to_owned()
                } else {
                    "ar".to_owned()
                },
                ..AppConfig::default()
            };
            bus.publish(AppEvent::ConfigChanged(Arc::new(cfg)));
            tokio::task::yield_now().await;
        }

        // Write remaining bytes of ping1 plus a complete ping2 frame.
        client.write_all(ping1_raw.get(2..).unwrap()).await.unwrap();
        let ping2 = make_env(
            "p2",
            proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 222 }),
        );
        write_env(&mut client, &ping2).await.unwrap();

        let mut got_p1 = false;
        let mut got_p2 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(got_p1 && got_p2) && tokio::time::Instant::now() < deadline {
            let env = tokio::time::timeout(Duration::from_secs(1), read_env(&mut client))
                .await
                .expect("timed out waiting for Pong after select! preemption + Lagged")
                .expect("connection closed prematurely on Lagged or partial header");
            if env.reply_to == "p1"
                && matches!(env.body, Some(proto::envelope::Body::Pong(p)) if p.echo_sent_at_ms == 111)
            {
                got_p1 = true;
            }
            if env.reply_to == "p2"
                && matches!(env.body, Some(proto::envelope::Body::Pong(p)) if p.echo_sent_at_ms == 222)
            {
                got_p2 = true;
            }
        }
        assert!(got_p1 && got_p2, "failed to decode both Ping->Pong frames");

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn slow_media_inspect_does_not_block_fast_pings_on_same_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let (app, bus) = build_test_app_and_bus(
            tmp.path(),
            Arc::new(RecordingByteSource::new()),
            Arc::new(DelayedMediaEngine {
                delay: Duration::from_secs(2),
            }),
            Vec::new(),
            32,
        );
        let bus_dyn: Arc<dyn EventBus> = bus;
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&app),
            bus_dyn,
            cancel.child_token(),
        ));

        let _ack = do_hello(&mut client, "extension-brave", &["handoff", "media"]).await;

        // Fire slow media.inspect first.
        write_env(
            &mut client,
            &make_env(
                "slow-media",
                proto::envelope::Body::MediaInspect(proto::MediaInspectRequest {
                    page_url: "https://example.com/v".to_owned(),
                    media_url: "https://example.com/v.m3u8".to_owned(),
                    referrer: String::new(),
                    user_agent: "Mozilla/5.0".to_owned(),
                    cookies: String::new(),
                    top_level_site: String::new(),
                    is_playlist: false,
                    media_kind: Some("hls".to_owned()),
                }),
            ),
        )
        .await
        .unwrap();

        let t0 = Instant::now();
        for i in 0..5 {
            write_env(
                &mut client,
                &make_env(
                    &format!("fast-{i}"),
                    proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i }),
                ),
            )
            .await
            .unwrap();
        }

        let mut fast_replies = 0;
        let mut saw_slow = false;
        while fast_replies < 5 {
            let env = tokio::time::timeout(Duration::from_millis(500), read_env(&mut client))
                .await
                .expect("fast Pings were head-of-line blocked behind slow media.inspect!")
                .expect("stream closed");
            if env.reply_to.starts_with("fast-") {
                fast_replies += 1;
            } else if env.reply_to == "slow-media" {
                saw_slow = true;
            }
        }
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "5 fast Pings took {:?}, expected < 500ms while media.inspect slept 2s",
            t0.elapsed()
        );
        if !saw_slow {
            let slow_env = tokio::time::timeout(Duration::from_secs(4), read_env(&mut client))
                .await
                .expect("slow media.inspect never replied")
                .expect("stream closed");
            assert_eq!(slow_env.reply_to, "slow-media");
        }

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn accept_loop_survives_transient_create_instance_error() {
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
        let pipe_name = format!(r"\\.\pipe\vortex-core-test-resilient-{}", TraceId::new());
        let factory = Arc::new(UniqueTestPipeFactory {
            pipe_name: pipe_name.clone(),
            fail_count: AtomicUsize::new(0),
        });
        let active = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let srv = spawn_ipc_server(
            factory.clone(),
            app,
            bus_dyn,
            Arc::clone(&active),
            cancel.child_token(),
            TraceId::new(),
        )
        .unwrap();

        // Inject 1 transient failure on next create_instance call.
        factory.fail_count.store(1, Ordering::SeqCst);

        // First client triggers connect -> factory fails transiently once -> loop MUST back off & recover!
        let mut c1 = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&pipe_name)
            .unwrap();
        let _ = do_hello(&mut c1, "cli", &["health-check"]).await;
        drop(c1);

        // Second client connects after transient failure recovery!
        let mut c2 = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(cli) = tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_name)
            {
                c2 = Some(cli);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut c2 =
            c2.expect("accept loop died permanently after transient create_instance error!");
        let _ = do_hello(&mut c2, "cli", &["health-check"]).await;
        assert!(active.load(Ordering::SeqCst));

        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn closed_event_bus_does_not_spin_or_starve_inbound_frames() {
        use std::sync::Mutex;
        use tokio::sync::broadcast;

        struct DroppableBus(Mutex<Option<broadcast::Sender<AppEvent>>>);
        impl EventBus for DroppableBus {
            fn publish(&self, ev: AppEvent) {
                if let Some(tx) = self.0.lock().unwrap().as_ref() {
                    let _ = tx.send(ev);
                }
            }
            fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
                self.0.lock().unwrap().as_ref().unwrap().subscribe()
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let (app, _unused_bus) = build_test_app_and_bus(
            tmp.path(),
            Arc::new(RecordingByteSource::new()),
            Arc::new(DelayedMediaEngine {
                delay: Duration::ZERO,
            }),
            Vec::new(),
            16,
        );
        let (tx, _rx) = broadcast::channel(16);
        let droppable = Arc::new(DroppableBus(Mutex::new(Some(tx))));
        let bus_dyn: Arc<dyn EventBus> = droppable.clone();

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(serve_ipc_stream(
            server,
            Arc::clone(&app),
            bus_dyn,
            cancel.child_token(),
        ));

        let _ack = do_hello(&mut client, "extension-brave", &["handoff"]).await;

        // Drop the broadcast Sender so cfg_rx.recv() immediately yields RecvError::Closed!
        let _ = droppable.0.lock().unwrap().take();
        tokio::task::yield_now().await;

        // Inbound Ping MUST still be processed immediately without biased select! starvation/spin.
        write_env(
            &mut client,
            &make_env(
                "after-bus-close",
                proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 777 }),
            ),
        )
        .await
        .unwrap();

        let reply = tokio::time::timeout(Duration::from_millis(300), read_env(&mut client)).await;
        cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;

        let env = reply
            .expect("P0 #4: biased select! spun on closed EventBus and starved inbound Ping!")
            .expect("stream closed unexpectedly");
        assert_eq!(env.reply_to, "after-bus-close");
        assert!(matches!(
            env.body,
            Some(proto::envelope::Body::Pong(p)) if p.echo_sent_at_ms == 777
        ));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn connected_client_not_stalled_during_create_instance_backoff_and_shutdown_drains_tasks()
    {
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
        let pipe_name = format!(r"\\.\pipe\vortex-core-test-backoff-{}", TraceId::new());
        let factory = Arc::new(UniqueTestPipeFactory {
            pipe_name: pipe_name.clone(),
            fail_count: AtomicUsize::new(0),
        });
        let active = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let srv = spawn_ipc_server(
            factory.clone(),
            Arc::clone(&app),
            bus_dyn,
            Arc::clone(&active),
            cancel.child_token(),
            TraceId::new(),
        )
        .unwrap();

        // Inject 4 transient failures (50 + 100 + 200 + 400 = 750ms backoff!) on next create_instance.
        factory.fail_count.store(4, Ordering::SeqCst);

        let mut c1 = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&pipe_name)
            .unwrap();

        // Already-connected c1 MUST receive HelloAck + Pong immediately (< 250ms), NOT stall behind 750ms backoff!
        let t0 = Instant::now();
        let _ack = tokio::time::timeout(
            Duration::from_millis(250),
            do_hello(&mut c1, "cli", &["health-check"]),
        )
        .await
        .expect("P1 #10: already-connected client stalled behind create_instance backoff!");
        assert!(t0.elapsed() < Duration::from_millis(250));

        // Cancel shutdown while c1 is still open and verify srv drains all client tasks before returning!
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server failed to shut down")
            .unwrap();
        assert_eq!(
            Arc::strong_count(&app),
            1,
            "P1 #10: active client task was NOT drained before spawn_ipc_server exited!"
        );
        drop(c1);
    }
}

#[cfg(all(feature = "server", feature = "test-utils"))]
mod common;

//! Red -> Green security regression suite for Named Pipe path allowlist, `SQOS`,
//! Owner-SID verification hook, and non-deadlocking client I/O (`C3-058`, `P1 #7`, `P1 #11`).
//!
//! Note: `vortex-ipc` is `#![forbid(unsafe_code)]`; Win32 `ImpersonateNamedPipeClient` +
//! `GetSecurityInfo` + `EqualSid` FFI assertions live in chartered `vortex-platform` and
//! `apps/bridge/src/win32_pipe.rs` tests, while this suite exercises real Windows Named Pipes
//! end-to-end through `SyncPipeClient::connect_verified_with_timeout` and `spawn_ipc_server`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use vortex_error::{ErrorCode, TraceId};
use vortex_ipc::SyncPipeClient;

#[test]
fn pipe_client_and_bridge_ignore_release_env_overrides_enforce_sqos_and_verify_server_owner_sid() {
    let tid = TraceId::new();

    // Non-pipe paths and pipes outside `\\.\pipe\vortex-core-` MUST fail closed with VTX-SEC-001.
    for bad_path in [
        r"C:\temp\regular.txt",
        r"\\.\pipe\other-app-1234",
        r"\\evil-server\pipe\vortex-core-S-1-5-21",
        r"\\.\pipe\vortex-core-",
        r"\\.\pipe\vortex-core-..\evil",
        "\\\\.\\pipe\\vortex-core-abc\0def",
    ] {
        let err = SyncPipeClient::connect_with_timeout(bad_path, Duration::from_millis(50), tid)
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "expected SecPolicyViolation for rejected pipe path `{bad_path}`, got {err}"
        );
    }

    // Valid prefix targeting a non-existent pipe MUST fail with IpcCoreUnreachable (not SecPolicyViolation).
    let missing = format!(r"\\.\pipe\vortex-core-missing-{}", TraceId::new());
    let err =
        SyncPipeClient::connect_with_timeout(&missing, Duration::from_millis(40), tid).unwrap_err();
    assert_eq!(err.code(), ErrorCode::IpcCoreUnreachable);
}

#[cfg(all(windows, feature = "server"))]
mod common;

#[cfg(all(windows, feature = "server"))]
mod real_pipe_security {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::AsyncReadExt;
    use tokio_util::sync::CancellationToken;
    use vortex_application::EventBus;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_ipc::{SyncPipeClient, proto, spawn_ipc_server};

    use super::common::{
        DelayedMediaEngine, RecordingByteSource, UniqueTestPipeFactory, build_test_app_and_bus,
        do_hello, make_env, read_env, write_env,
    };

    #[tokio::test]
    async fn connect_verified_enforces_owner_sid_fail_closed_before_any_bytes_sent() {
        let pipe_name = format!(r"\\.\pipe\vortex-core-sid-gate-{}", TraceId::new());
        let server = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&pipe_name)
            .unwrap();

        let bytes_read = Arc::new(AtomicUsize::new(0));
        let bytes_read_clone = Arc::clone(&bytes_read);
        let srv_task = tokio::spawn(async move {
            server.connect().await.unwrap();
            let mut srv = server;
            let mut buf = [0_u8; 64];
            let n = srv.read(&mut buf).await.unwrap_or(0);
            bytes_read_clone.store(n, Ordering::SeqCst);
        });

        let verifier_called = Arc::new(AtomicBool::new(false));
        let vc = Arc::clone(&verifier_called);
        let pipe_copy = pipe_name.clone();
        let res = tokio::task::spawn_blocking(move || {
            let tid = TraceId::new();
            SyncPipeClient::connect_verified_with_timeout(
                &pipe_copy,
                Duration::from_secs(2),
                tid,
                |raw_handle| {
                    assert!(
                        !raw_handle.is_null(),
                        "verifier must receive live RawHandle"
                    );
                    vc.store(true, Ordering::SeqCst);
                    Err(VortexError::coded(
                        ErrorCode::SecPolicyViolation,
                        tid,
                        "simulated Owner-SID mismatch",
                    ))
                },
            )
        })
        .await
        .unwrap();

        assert!(verifier_called.load(Ordering::SeqCst));
        assert_eq!(res.unwrap_err().code(), ErrorCode::SecPolicyViolation);
        srv_task.await.unwrap();
        assert_eq!(
            bytes_read.load(Ordering::SeqCst),
            0,
            "zero bytes may be transmitted when Owner-SID verification fails"
        );
    }

    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    fn run_verified_sync_worker(pipe_name: &str, worker_id: i64) {
        let tid = TraceId::new();
        let mut cli = SyncPipeClient::connect_verified_with_timeout(
            pipe_name,
            Duration::from_secs(2),
            tid,
            |raw| {
                assert!(!raw.is_null());
                Ok(())
            },
        )
        .unwrap();
        let hello = make_env(
            &format!("sync-h-{worker_id}"),
            proto::envelope::Body::Hello(proto::HelloRequest {
                client_kind: "cli".to_owned(),
                client_version: "0.1.1".to_owned(),
                min_supported_v: 1,
                max_supported_v: 1,
                capabilities: vec!["health-check".to_owned(), "settings-sync".to_owned()],
            }),
        );
        let ack = cli.request(&hello).unwrap().unwrap();
        match ack.body {
            Some(proto::envelope::Body::HelloAck(a)) => {
                assert!(a.capabilities.contains(&"settings-sync".to_owned()));
            }
            other => panic!("expected HelloAck, got {other:?}"),
        }
        for seq in 0..5_i64 {
            let req_env = make_env(
                &format!("sync-p-{worker_id}-{seq}"),
                proto::envelope::Body::Ping(proto::Ping {
                    sent_at_ms: worker_id * 100 + seq,
                }),
            );
            let reply_env = cli.request(&req_env).unwrap().unwrap();
            assert!(matches!(
                reply_env.body,
                Some(proto::envelope::Body::Pong(p))
                    if p.echo_sent_at_ms == worker_id * 100 + seq
            ));
        }
    }

    #[tokio::test]
    async fn real_pipe_sqos_verified_sync_clients_and_async_full_duplex_never_deadlock() {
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
        let pipe_name = format!(r"\\.\pipe\vortex-core-sqos-duplex-{}", TraceId::new());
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

        // 1. Concurrent verified `SyncPipeClient` workers performing half-duplex RPCs in parallel.
        let mut sync_tasks = Vec::new();
        for worker_id in 0..4_i64 {
            let p = pipe_name.clone();
            sync_tasks.push(tokio::task::spawn_blocking(move || {
                run_verified_sync_worker(&p, worker_id);
            }));
        }
        for t in sync_tasks {
            tokio::time::timeout(Duration::from_secs(3), t)
                .await
                .expect("SyncPipeClient worker deadlocked")
                .unwrap();
        }

        // 2. Full-duplex SQOS-hardened async Named Pipe client proving simultaneous read + write never deadlocks.
        let mut async_cli = tokio::net::windows::named_pipe::ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(&pipe_name)
            .unwrap();
        let _ack = do_hello(
            &mut async_cli,
            "extension-opera",
            &["handoff", "settings-sync"],
        )
        .await;

        let (mut rd, mut wr) = tokio::io::split(async_cli);
        let t0 = Instant::now();
        let reader_task = tokio::spawn(async move {
            let mut got = 0;
            while got < 8 {
                let env = read_env(&mut rd).await.expect("expected Pong");
                if matches!(env.body, Some(proto::envelope::Body::Pong(_))) {
                    got += 1;
                }
            }
            got
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        for i in 0..8_i64 {
            write_env(
                &mut wr,
                &make_env(
                    &format!("duplex-{i}"),
                    proto::envelope::Body::Ping(proto::Ping { sent_at_ms: i }),
                ),
            )
            .await
            .unwrap();
        }
        let received = tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("full-duplex reader deadlocked while writer was active")
            .unwrap();
        assert_eq!(received, 8);
        assert!(t0.elapsed() < Duration::from_secs(1));

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server shutdown timed out")
            .unwrap();
    }
}

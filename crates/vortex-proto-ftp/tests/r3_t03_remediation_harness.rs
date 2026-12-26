//! Unified Adversarial Security, Protocol, Concurrency & Boundary Remediation Harness for `R3-T03`
//! (`C3-018`, `C3-019`, `C3-020`, `C3-021`, `C3-022`, `C3-023`, `C3-024`, `C3-025` &
//! `W3-R3-10`..`W3-R3-13`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::Barrier;
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{ByteRange, DownloadId, FakeClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_proto_ftp::{
    FtpByteSource, FtpClientConfig, FtpUrlTarget, FtpsMode, IMPLICIT_FTPS_PORT,
    interleave_rfc8305_families, parse_epsv_port, parse_pasv_addr, race_happy_eyeballs_with,
};

/// `W3-R3-10` (`C3-019`): Mandatory `226`/`250` completion, `426`/`452` propagation, `+1 B`
/// `TH-27` over-delivery rejection, and `ABOR` + `QUIT` teardown on bounded lease cancel.
#[tokio::test]
async fn w3_r3_10_c3_019_completion_226_overdelivery_and_abor_quit_teardown() {
    let trace = TraceId::new();
    let payload = Arc::new(support::deterministic_payload(4096, 19));

    // (1) Server reports `SIZE -> 213 4096`, sends 4096 bytes, closes data socket, then writes
    //     `426 Transfer aborted: disk read error\r\n` on control -> MUST fail (`NetConnectionLost`)!
    let state_426 = support::TestFtpServerState {
        completion_fault: support::CompletionFault::Abort426AfterData,
        ..support::TestFtpServerState::default()
    };
    state_426.files.lock().unwrap().insert(
        "/pub/f426.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_426 = support::TestFtpServer::spawn(state_426, None).await;
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();
    let req_426 = ResourceRequest::new(
        DownloadId::new(),
        srv_426.url("ftp", "/pub/f426.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp.probe_and_stream(&req_426).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut err_426 = None;
    loop {
        match initial_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                err_426 = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        err_426
            .expect("426 after exact 4096 bytes MUST fail with NetConnectionLost")
            .code(),
        ErrorCode::NetConnectionLost
    );

    // (1b) `452` insufficient storage after data -> `DiskInsufficientSpace`!
    let state_452 = support::TestFtpServerState {
        completion_fault: support::CompletionFault::DiskFull452AfterData,
        ..support::TestFtpServerState::default()
    };
    state_452.files.lock().unwrap().insert(
        "/pub/f452.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_452 = support::TestFtpServer::spawn(state_452, None).await;
    let req_452 = ResourceRequest::new(
        DownloadId::new(),
        srv_452.url("ftp", "/pub/f452.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp.probe_and_stream(&req_452).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut err_452 = None;
    loop {
        match initial_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                err_452 = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        err_452
            .expect("452 completion reply must map to DiskInsufficientSpace")
            .code(),
        ErrorCode::DiskInsufficientSpace
    );

    // (2) Server reports `SIZE -> 213 4096` but sends `4097` bytes (`+1 B` `TH-27` over-delivery)
    //     -> MUST fail with `ErrorCode::NetMalformedResponse`!
    let state_over = support::TestFtpServerState {
        completion_fault: support::CompletionFault::OverDeliverBytes(1),
        ..support::TestFtpServerState::default()
    };
    state_over.files.lock().unwrap().insert(
        "/pub/over4097.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_over = support::TestFtpServer::spawn(state_over, None).await;
    let req_over = ResourceRequest::new(
        DownloadId::new(),
        srv_over.url("ftp", "/pub/over4097.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp.probe_and_stream(&req_over).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut err_over = None;
    loop {
        match initial_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                err_over = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        err_over
            .expect("+1 B over-delivery MUST fail with NetMalformedResponse")
            .code(),
        ErrorCode::NetMalformedResponse
    );

    // (3) Bounded 2048 B lease on a 4096 B file -> MUST send `ABOR\r\n`, drain reply, and send
    //     `QUIT\r\n` on teardown!
    let state_abor = support::TestFtpServerState::default();
    state_abor.files.lock().unwrap().insert(
        "/pub/bounded.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_abor = support::TestFtpServer::spawn(state_abor.clone(), None).await;
    {
        let scoped_ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();
        let mut req_b = ResourceRequest::new(
            DownloadId::new(),
            srv_abor.url("ftp", "/pub/bounded.bin"),
            trace,
        );
        req_b.validators.content_length = Some(4096);
        let (mut range_stream, _) = scoped_ftp
            .open_range(&req_b, ByteRange::try_new(0, 2048).unwrap())
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = range_stream.next_chunk().await.unwrap() {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got.len(), 2048);
        assert_eq!(&got[..], &payload[..2048]);
        drop(range_stream);
        drop(scoped_ftp);
    }

    // Give spawned teardown task up to 1s to deliver QUIT cleanly
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < deadline
        && (state_abor.abor_count.load(Ordering::Relaxed) == 0
            || state_abor.quit_count.load(Ordering::Relaxed) == 0)
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        state_abor.abor_count.load(Ordering::Relaxed) >= 1,
        "bounded 2048 B lease MUST send ABOR on early completion"
    );
    assert!(
        state_abor.quit_count.load(Ordering::Relaxed) >= 1,
        "control session teardown MUST send QUIT"
    );
}

/// `W3-R3-11` (`C3-020`): `ftps://` default port `990` + 4 concurrent FTPS workers synchronized
/// via `Barrier` against a `require_ssl_reuse=YES` server that accepts data TLS BEFORE sending `150`.
#[tokio::test]
async fn w3_r3_11_c3_020_ftps_default_port_990_and_concurrent_per_session_tls_resumption() {
    let trace = TraceId::new();

    // (1) `ftps://files.example/a.bin` MUST default to port `990` and Implicit TLS in `Auto` mode!
    let req_default = ResourceRequest::new(DownloadId::new(), "ftps://files.example/a.bin", trace);
    let target = FtpUrlTarget::from_request(&req_default).unwrap();
    assert_eq!(target.port, IMPLICIT_FTPS_PORT);
    assert!(target.is_implicit_tls(FtpsMode::Auto));

    // (2) 4 concurrent FTPS workers synchronized by a 4-party `Barrier` during data TLS handshake
    //     against a server enforcing `HandshakeKind::Resumed` AND accepting data TLS BEFORE `150`!
    let payload = Arc::new(support::deterministic_payload(256 * 1024, 20));
    let (srv_tls, cli_tls) = support::build_test_tls_configs();
    let state = support::TestFtpServerState {
        tls_mode: support::ServerTlsMode::ExplicitAuthTls,
        require_tls_resumption: true,
        accept_data_tls_before_150: true,
        data_tls_barrier: Some(Arc::new(Barrier::new(4))),
        ..support::TestFtpServerState::default()
    };
    state.files.lock().unwrap().insert(
        "/pub/concurrent.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state.clone(), Some(srv_tls)).await;
    let ftp = Arc::new(
        FtpByteSource::new(FtpClientConfig {
            ftps_mode: FtpsMode::Explicit,
            custom_tls_config: Some(cli_tls),
            ..FtpClientConfig::for_local_testing()
        })
        .unwrap(),
    );

    let mut handles = Vec::new();
    for worker_idx in 0_u64..4 {
        let ftp_w = Arc::clone(&ftp);
        let url = server.url("ftps", "/pub/concurrent.bin");
        let expected = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            let start = worker_idx * 65_536;
            let end = start + 65_536;
            let mut req = ResourceRequest::new(DownloadId::new(), url, TraceId::new());
            req.validators.content_length = Some(256 * 1024);
            let (mut stream, _) = ftp_w
                .open_range(&req, ByteRange::try_new(start, end).unwrap())
                .await
                .expect("concurrent FTPS worker must not deadlock or fail 522");
            let mut got = Vec::new();
            while let Some(chunk) = stream.next_chunk().await.unwrap() {
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got.len(), 65_536);
            assert_eq!(
                &got[..],
                &expected[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()]
            );
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(state.non_resumed_rejections_522.load(Ordering::Relaxed), 0);
    assert_eq!(state.resumed_data_handshakes.load(Ordering::Relaxed), 4);
}

/// `W3-R3-12` (`C3-023`): Last-tuple `PASV`/`EPSV` parsers, stateful `EPSV -> 502` skip on lease 2,
/// fractional `MDTM` `.789` preservation + mandatory resume continuity, and RFC 1738 `/dir/a%2Fb.bin;type=i`.
#[tokio::test]
async fn w3_r3_12_c3_023_pasv_epsv_stateful_fallback_fractional_mdtm_and_rfc1738_paths() {
    let trace = TraceId::new();

    // (1) Last-tuple `PASV` with decoy parens & `EPSV` with custom delimiter `~`
    let (ip, port) =
        parse_pasv_addr("227 Entering (1,2) Passive (198,51,100,7,8,77)", trace).unwrap();
    assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    assert_eq!(port, 8 * 256 + 77); // 2125
    assert_eq!(
        parse_epsv_port("229 Extended (~~~2125~)", trace).unwrap(),
        2125
    );

    // (2) Stateful `EPSV -> 502` fallback: lease 1 discovers `502`, lease 2 skips `EPSV` directly!
    let payload = Arc::new(support::deterministic_payload(16 * 1024, 23));
    let state = support::TestFtpServerState {
        support_epsv: false,
        pasv_extra_parens: true,
        ..support::TestFtpServerState::default()
    };
    state.files.lock().unwrap().insert(
        "/dir/a/b.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530.789".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state.clone(), None).await;
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();

    // (4) RFC 1738 `/dir/a%2Fb.bin;type=i`: strips `;type=i`, issues `CWD dir` + `RETR a/b.bin`!
    let url = server.url("ftp", "/dir/a%2Fb.bin;type=i");
    let req = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    let ProbeOutcome::Transferable {
        info,
        mut initial_stream,
    } = ftp.probe_and_stream(&req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    drop(initial_stream);

    assert_eq!(
        state.epsv_count.load(Ordering::Relaxed),
        1,
        "lease 1 should probe EPSV once"
    );

    // Verify `CWD dir` and `RETR a/b.bin` (with `;type=i` stripped!) were sent on the wire
    {
        let cmds = state.commands_seen.lock().unwrap();
        assert!(
            cmds.iter().any(|c| c == "CWD dir"),
            "expected `CWD dir` in commands: {cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| c == "RETR a/b.bin"),
            "expected `RETR a/b.bin` (with ;type=i stripped) in commands: {cmds:?}"
        );
        assert!(
            !cmds.iter().any(|c| c.contains(";type=i")),
            ";type=i parameter MUST be stripped from FTP wire commands: {cmds:?}"
        );
    }

    // Lease 2 with unchanged fractional MDTM `20261221041530.789` MUST succeed AND skip `EPSV`!
    let mut lease2_req = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    lease2_req.validators = info.validators.clone();
    let (mut s2, _metrics2) = ftp
        .open_range(&lease2_req, ByteRange::try_new(1024, 4096).unwrap())
        .await
        .unwrap();
    let mut b2 = Vec::new();
    while let Some(c) = s2.next_chunk().await.unwrap() {
        b2.extend_from_slice(&c);
    }
    assert_eq!(b2, &payload[1024..4096]);
    drop(s2);
    assert_eq!(
        state.epsv_count.load(Ordering::Relaxed),
        1,
        "lease 2 MUST skip EPSV directly to PASV after stateful 502 discovery"
    );
    assert!(state.pasv_count.load(Ordering::Relaxed) >= 2);

    // (3) Sub-second fractional MDTM mutation (`20261221041530.789` -> `20261221041530.123`)
    //     MUST be detected on `REST 1024` and fail closed with `ResResourceChanged`!
    state
        .files
        .lock()
        .unwrap()
        .get_mut("/dir/a/b.bin")
        .unwrap()
        .mdtm = "20261221041530.123".to_owned();
    let mut lease3_req = ResourceRequest::new(DownloadId::new(), url, trace);
    lease3_req.validators = info.validators;
    let mdtm_err = ftp
        .open_range(&lease3_req, ByteRange::try_new(1024, 4096).unwrap())
        .await
        .err()
        .expect("sub-second fractional MDTM change MUST fail with ResResourceChanged");
    assert_eq!(mdtm_err.code(), ErrorCode::ResResourceChanged);

    // (3b) Unsupported `SIZE` (`502`) on `open_range` with `offset > 0` MUST fail closed (`ResResourceChanged`)!
    let nosize_state = support::TestFtpServerState {
        support_size: false,
        ..support::TestFtpServerState::default()
    };
    nosize_state.files.lock().unwrap().insert(
        "/pub/nosize.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let nosize_srv = support::TestFtpServer::spawn(nosize_state, None).await;
    let nosize_req = ResourceRequest::new(
        DownloadId::new(),
        nosize_srv.url("ftp", "/pub/nosize.bin"),
        trace,
    );
    let nosize_err = ftp
        .open_range(&nosize_req, ByteRange::try_new(1024, 4096).unwrap())
        .await
        .err()
        .expect("unsupported SIZE on offset > 0 resume MUST fail closed with ResResourceChanged");
    assert_eq!(nosize_err.code(), ErrorCode::ResResourceChanged);
}

/// `C3-025`: Authenticated `FtpControlPool` reuse across sequential leases + `WindowedMinFilter` RTT.
#[tokio::test]
async fn c3_025_control_pool_reuse_and_rtt_metrics() {
    let trace = TraceId::new();
    let payload = Arc::new(support::deterministic_payload(32 * 1024, 25));
    let state = support::TestFtpServerState::default();
    state.files.lock().unwrap().insert(
        "/pub/pooled.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state.clone(), None).await;
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();
    let url = server.url("ftp", "/pub/pooled.bin");

    // Lease 1: full probe_and_stream -> completes with 226 -> returns control session to pool!
    let req1 = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    let ProbeOutcome::Transferable {
        info,
        mut initial_stream,
    } = ftp.probe_and_stream(&req1).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    drop(initial_stream);
    assert_eq!(state.login_count.load(Ordering::Relaxed), 1);

    // Lease 2: sequential open_range -> MUST check out pooled control session (`0` extra logins!)
    let mut req2 = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    req2.validators = info.validators.clone();
    let (mut s2, m2) = ftp
        .open_range(&req2, ByteRange::try_new(16_384, 32_768).unwrap())
        .await
        .unwrap();
    let mut got2 = Vec::new();
    while let Some(c) = s2.next_chunk().await.unwrap() {
        got2.extend_from_slice(&c);
    }
    assert_eq!(got2, &payload[16_384..32_768]);
    assert!(
        m2.reused_connection,
        "lease 2 MUST report reused_connection == true from FtpControlPool"
    );
    assert!(m2.rtt_us.is_some());
    assert!(m2.min_rtt_us.is_some());
    assert_eq!(
        state.login_count.load(Ordering::Relaxed),
        1,
        "pooled control session MUST NOT re-login on sequential lease"
    );
}

/// Boundary & cancellation torture: `0`-byte file (`226` verified), `0`-byte `+1 B` over-delivery,
/// `u64::MAX` size safety, and abrupt mid-stream drop triggering clean `ABOR` + `QUIT`.
#[tokio::test]
async fn adversarial_boundaries_zero_byte_u64_max_and_abrupt_cancellation_teardown() {
    let trace = TraceId::new();
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();

    // (1) Clean 0-byte file transfer succeeds and verifies 226!
    let zero_state = support::TestFtpServerState::default();
    zero_state.files.lock().unwrap().insert(
        "/pub/empty.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::new(Vec::new()),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let zero_srv = support::TestFtpServer::spawn(zero_state, None).await;
    let req_zero = ResourceRequest::new(
        DownloadId::new(),
        zero_srv.url("ftp", "/pub/empty.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        info,
        mut initial_stream,
    } = ftp.probe_and_stream(&req_zero).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    assert_eq!(info.total_size, Some(0));
    assert!(initial_stream.next_chunk().await.unwrap().is_none());

    // (2) 0-byte `SIZE` with `+1 B` over-delivery MUST fail with `NetMalformedResponse`!
    let zero_over_state = support::TestFtpServerState {
        completion_fault: support::CompletionFault::OverDeliverBytes(1),
        ..support::TestFtpServerState::default()
    };
    zero_over_state.files.lock().unwrap().insert(
        "/pub/empty_over.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::new(Vec::new()),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let zero_over_srv = support::TestFtpServer::spawn(zero_over_state, None).await;
    let req_zo = ResourceRequest::new(
        DownloadId::new(),
        zero_over_srv.url("ftp", "/pub/empty_over.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp.probe_and_stream(&req_zo).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let zo_err = initial_stream
        .next_chunk()
        .await
        .expect_err("0-byte file delivering +1 extra byte MUST fail with NetMalformedResponse");
    assert_eq!(zo_err.code(), ErrorCode::NetMalformedResponse);

    // (3) Abrupt mid-stream drop (cancellation) triggers background `ABOR` + `QUIT` without hang!
    let cancel_state = support::TestFtpServerState {
        chunk_delay: Some(Duration::from_millis(5)),
        ..support::TestFtpServerState::default()
    };
    cancel_state.files.lock().unwrap().insert(
        "/pub/cancel.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::new(support::deterministic_payload(512 * 1024, 99)),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let cancel_srv = support::TestFtpServer::spawn(cancel_state.clone(), None).await;
    let req_c = ResourceRequest::new(
        DownloadId::new(),
        cancel_srv.url("ftp", "/pub/cancel.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp.probe_and_stream(&req_c).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let first = initial_stream.next_chunk().await.unwrap().unwrap();
    assert!(!first.is_empty());
    // Abruptly drop stream mid-transfer!
    drop(initial_stream);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline
        && (cancel_state.abor_count.load(Ordering::Relaxed) == 0
            || cancel_state.quit_count.load(Ordering::Relaxed) == 0)
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        cancel_state.abor_count.load(Ordering::Relaxed) >= 1,
        "abrupt mid-stream cancellation drop MUST send ABOR"
    );
    assert!(
        cancel_state.quit_count.load(Ordering::Relaxed) >= 1,
        "abrupt mid-stream cancellation drop MUST send QUIT"
    );

    // (4) `u64::MAX` SIZE boundary safety (premature EOF after 0 bytes -> NetConnectionLost, 0 overflow!)
    let u64max_state = support::TestFtpServerState::default();
    u64max_state.files.lock().unwrap().insert(
        "/pub/huge.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::new(Vec::new()),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: Some(u64::MAX),
        },
    );
    let u64max_srv = support::TestFtpServer::spawn(u64max_state, None).await;
    let req_huge = ResourceRequest::new(
        DownloadId::new(),
        u64max_srv.url("ftp", "/pub/huge.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        info: huge_info,
        mut initial_stream,
    } = ftp.probe_and_stream(&req_huge).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    assert_eq!(huge_info.total_size, Some(u64::MAX));
    let trunc_err = initial_stream
        .next_chunk()
        .await
        .expect_err("truncated u64::MAX stream must fail closed without arithmetic overflow");
    assert_eq!(trunc_err.code(), ErrorCode::NetConnectionLost);
}

/// `C3-025`: Deterministic `FakeClock` verification of `15s` `NOOP` health probe, `45s` idle TTL
/// eviction, and RFC 8305 Happy Eyeballs v2 family interleaving + immediate early-error advance.
#[tokio::test]
async fn c3_025_fake_clock_pool_noop_ttl_and_happy_eyeballs_v2() {
    let trace = TraceId::new();
    let payload = Arc::new(support::deterministic_payload(8192, 71));
    let state = support::TestFtpServerState::default();
    state.files.lock().unwrap().insert(
        "/pub/ttl.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261221041530".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state.clone(), None).await;
    let clock = Arc::new(FakeClock::new(1_765_000_000_000));
    let ftp =
        FtpByteSource::with_clock(FtpClientConfig::for_local_testing(), clock.clone()).unwrap();
    let url = server.url("ftp", "/pub/ttl.bin");

    // 1. Complete transfer #1 -> returns control session to pool (`idle_sessions == 1`)
    let req1 = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    let ProbeOutcome::Transferable {
        info,
        mut initial_stream,
    } = ftp.probe_and_stream(&req1).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    drop(initial_stream);
    assert_eq!(ftp.pool_stats().idle_sessions, 1);
    assert_eq!(state.login_count.load(Ordering::Relaxed), 1);

    // 2. Advance FakeClock by 20s (> 15s NOOP threshold, <= 45s TTL) -> checkout probes `NOOP` & reuses!
    clock.advance_ms(20_000);
    let mut req2 = ResourceRequest::new(DownloadId::new(), url.clone(), trace);
    req2.validators = info.validators.clone();
    let (mut s2, m2) = ftp
        .open_range(&req2, ByteRange::try_new(0, 8192).unwrap())
        .await
        .unwrap();
    while s2.next_chunk().await.unwrap().is_some() {}
    drop(s2);
    assert!(m2.reused_connection);
    assert!(
        state.noop_count.load(Ordering::Relaxed) >= 1,
        "idle > 15s checkout MUST issue NOOP health check"
    );
    assert_eq!(state.login_count.load(Ordering::Relaxed), 1);

    // 3. Advance FakeClock by 46s (> 45s TTL) -> pooled session evicted & fresh dial occurs!
    clock.advance_ms(46_000);
    let (mut s3, m3) = ftp
        .open_range(&req2, ByteRange::try_new(0, 8192).unwrap())
        .await
        .unwrap();
    while s3.next_chunk().await.unwrap().is_some() {}
    drop(s3);
    assert!(
        !m3.reused_connection,
        "idle > 45s session MUST be evicted instead of reused"
    );
    assert_eq!(state.login_count.load(Ordering::Relaxed), 2);

    // 4. RFC 8305 Happy Eyeballs v2: family interleaving + immediate advance on early connect error!
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let v4_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(
        interleave_rfc8305_families(vec![v6_a, v6_b, v4_a, v4_b]),
        vec![v6_a, v4_a, v6_b, v4_b]
    );

    let failed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failed_clone = Arc::clone(&failed);
    let t0 = Instant::now();
    let (winner, ()) = race_happy_eyeballs_with(
        &[v6_a, v4_a],
        21,
        Duration::from_millis(500),
        trace,
        move |addr| async move {
            if addr.ip() == v6_a {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "unreachable v6",
                ))
            } else {
                Ok(())
            }
        },
        move |bad| failed_clone.lock().unwrap().push(bad),
    )
    .await
    .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(winner, v4_a);
    assert_eq!(*failed.lock().unwrap(), vec![v6_a]);
    assert!(
        elapsed < Duration::from_millis(200),
        "early failure MUST advance immediately without waiting 500ms stagger (elapsed={elapsed:?})"
    );
}

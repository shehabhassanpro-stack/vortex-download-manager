//! `C3-022` (`BP01 §2.5`, `BP01 §4.3`) — `FtpResolver` `O(1)` `BoundedLruMap` Pins, Trailing-Dot
//! FQDN Normalization, Direct-FTP SSRF Isolation, Privileged/Control-Port PASV Bounce Blocking &
//! Non-`Basic` Authorization Rejection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ResourceRequest};
use vortex_domain::DownloadId;
use vortex_error::{ErrorCode, TraceId};
use vortex_observability::SecretString;
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig, FtpUrlTarget, verify_passive_data_target};

#[tokio::test]
async fn ftp_enforces_lru_pins_blocks_privileged_pasv_bounce_and_rejects_bearer_leak_on_cleartext()
{
    let trace = TraceId::new();

    // (1) Direct FTP connect with `allow_private_network = false` MUST ignore HTTP's
    //     `req.allow_private_redirect = true` and reject `127.0.0.1` with `VTX-SEC-001`!
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        if let Ok((_s, _)) = trap_listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let prod_ftp = FtpByteSource::new(FtpClientConfig::default()).unwrap();
    let mut direct_req = ResourceRequest::new(
        DownloadId::new(),
        format!("ftp://127.0.0.1:{}/a.bin", trap_addr.port()),
        trace,
    );
    direct_req.allow_private_redirect = true;
    let ssrf_err = prod_ftp
        .probe_and_stream(&direct_req)
        .await
        .expect_err("direct FTP must ignore req.allow_private_redirect and block 127.0.0.1");
    assert_eq!(ssrf_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "zero TCP connections may hit loopback trap"
    );
    trap_task.abort();

    // (2) Privileged passive data ports (`1..=1023`, e.g., `22`, `21`, `80`, `1023`) MUST be
    //     rejected by `verify_passive_data_target` (`VTX-SEC-001`)!
    let public_peer = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    for bad_port in [21_u16, 22, 80, 443, 1023] {
        let err = verify_passive_data_target(public_peer, public_peer, bad_port, false, trace)
            .expect_err("privileged PASV/EPSV data port < 1024 must be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "expected VTX-SEC-001 for privileged port {bad_port}"
        );
    }

    // Also verify live mock FTP server advertising `data_port == control_port` (even when >= 1024)
    // is blocked with `VTX-SEC-001` before `RETR`!
    let bounce_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bounce_addr = bounce_listener.local_addr().unwrap();
    let bounce_port = bounce_addr.port();
    let bounce_retr = Arc::new(AtomicUsize::new(0));
    let retr_clone = Arc::clone(&bounce_retr);
    let bounce_task = tokio::spawn(async move {
        let (stream, _) = bounce_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let _ = reader.get_mut().write_all(b"220 Bounce Mock\r\n").await;
        let mut line = String::new();
        loop {
            line.clear();
            let Ok(n) = reader.read_line(&mut line).await else {
                break;
            };
            if n == 0 {
                break;
            }
            let upper = line.trim().to_ascii_uppercase();
            let reply = if upper.starts_with("USER") {
                "331 OK\r\n".to_owned()
            } else if upper.starts_with("PASS") {
                "230 OK\r\n".to_owned()
            } else if upper.starts_with("TYPE") {
                "200 OK\r\n".to_owned()
            } else if upper.starts_with("CWD") {
                "502 No CWD\r\n".to_owned()
            } else if upper.starts_with("SIZE") {
                "213 64\r\n".to_owned()
            } else if upper.starts_with("MDTM") {
                "213 20261201120000\r\n".to_owned()
            } else if upper.starts_with("REST") {
                "350 OK\r\n".to_owned()
            } else if upper.starts_with("EPSV") {
                format!("229 Extended (|||{bounce_port}|)\r\n")
            } else if upper.starts_with("RETR") {
                retr_clone.fetch_add(1, Ordering::SeqCst);
                "550 Should not reach RETR\r\n".to_owned()
            } else {
                "502 Nope\r\n".to_owned()
            };
            if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let local_ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();
    let bounce_req = ResourceRequest::new(
        DownloadId::new(),
        format!("ftp://127.0.0.1:{bounce_port}/pub/bounce.bin"),
        trace,
    );
    let ctrl_port_err = local_ftp
        .probe_and_stream(&bounce_req)
        .await
        .expect_err("EPSV advertising data_port == control_port MUST be rejected");
    assert_eq!(ctrl_port_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(bounce_retr.load(Ordering::SeqCst), 0);
    bounce_task.abort();

    // (3) Non-`Basic` `Bearer SECRET_JWT` authorization header MUST NEVER be sent as `USER Bearer ...`!
    let mut bearer_req = ResourceRequest::new(DownloadId::new(), "ftp://public.test/a.bin", trace);
    bearer_req.authorization = Some(SecretString::from("Bearer SECRET_JWT".to_owned()));
    let bearer_err = FtpUrlTarget::from_request(&bearer_req)
        .expect_err("non-Basic Bearer authorization header must be rejected on FTP");
    assert_eq!(bearer_err.code(), ErrorCode::SecPolicyViolation);
    let err_dbg = format!("{bearer_err:?} {bearer_err}");
    assert!(
        !err_dbg.contains("SECRET_JWT"),
        "error output must never leak Bearer secret: {err_dbg}"
    );

    // (4) Anti-DNS-Rebinding trailing-dot normalization & LRU pin retention (no `.clear()` wipe-all):
    //     Pin `127.0.0.1` (representing a previously-public host), insert 2,200 distinct hosts,
    //     and confirm the pin is STILL enforced (and trailing-dot `"localhost."` normalizes to
    //     pinned `"localhost"`).
    let resolver = prod_ftp.resolver();
    resolver.pin_host_as_public_for_test("127.0.0.1");
    resolver.pin_host_as_public_for_test("localhost");
    for i in 0..2_200_usize {
        resolver.pin_host_as_public_for_test(&format!("host-{i}.example.org"));
    }
    let rebind_err = resolver
        .resolve_and_validate("127.0.0.1", false, trace)
        .await
        .expect_err("pinned host MUST remain pinned past 2,048 entries (no pins.clear() wipe-all)");
    assert_eq!(rebind_err.code(), ErrorCode::SecPolicyViolation);

    let dot_err = resolver
        .resolve_and_validate("localhost.", false, trace)
        .await
        .expect_err("trailing-dot FQDN `localhost.` MUST hit normalized `localhost` pin");
    assert_eq!(dot_err.code(), ErrorCode::SecPolicyViolation);
}

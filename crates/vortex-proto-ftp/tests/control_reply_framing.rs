//! `C3-021` (`BP01 §2.5`, `BP01 §4.3`) — FTP Control-Reply Total Deadline, Strict CRLF Framing,
//! Status Code Range (`100..=599`), Telnet `IAC` (`0xFF`) Rejection & Multiline `229-` Preservation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncWriteExt, BufReader};
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::DownloadId;
use vortex_error::{ErrorCode, TraceId};
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig, FtpUrlTarget, read_ftp_reply};

#[tokio::test]
async fn ftp_control_enforces_total_reply_deadline_strict_crlf_valid_codes_and_multiline_epsv() {
    let trace = TraceId::new();

    // 1. Single monotonic total-reply deadline (Slowloris 1-byte trickle defense):
    //    Trickle 1 byte every 55ms across 10 bytes (550ms total) with total timeout = 180ms.
    //    A buggy per-read timeout resets 180ms on every byte and never times out;
    //    a single total monotonic deadline MUST abort at ~180ms with `NetConnectionLost`.
    let (mut writer, reader_half) = tokio::io::duplex(64);
    let trickle = tokio::spawn(async move {
        for &b in b"220 Slow\r\n" {
            tokio::time::sleep(Duration::from_millis(55)).await;
            if writer.write_all(&[b]).await.is_err() {
                break;
            }
        }
    });
    let t0 = Instant::now();
    let mut slow_reader = BufReader::new(reader_half);
    let slow_err = read_ftp_reply(&mut slow_reader, Duration::from_millis(180), trace)
        .await
        .expect_err("1-byte Slowloris trickle MUST abort at total monotonic deadline");
    let elapsed = t0.elapsed();
    trickle.abort();
    assert_eq!(slow_err.code(), ErrorCode::NetConnectionLost);
    assert!(
        elapsed < Duration::from_millis(420),
        "Slowloris trickle exceeded total deadline budget: {elapsed:?}"
    );

    // 2. Premature mid-line EOF without `\r\n` ("220") MUST fail closed (`NetConnectionLost`)!
    let mid_eof = b"220";
    let mut mid_reader = BufReader::new(&mid_eof[..]);
    let mid_err = read_ftp_reply(&mut mid_reader, Duration::from_secs(2), trace)
        .await
        .expect_err("truncated mid-line EOF '220' without CRLF must be rejected");
    assert_eq!(mid_err.code(), ErrorCode::NetConnectionLost);

    // 3. Bare LF without CR ("220 ok\n") MUST fail closed (`NetMalformedResponse`)!
    let bare_lf = b"220 ok\n";
    let mut lf_reader = BufReader::new(&bare_lf[..]);
    let lf_err = read_ftp_reply(&mut lf_reader, Duration::from_secs(2), trace)
        .await
        .expect_err("bare LF without CR must be rejected");
    assert_eq!(lf_err.code(), ErrorCode::NetMalformedResponse);

    // 4. Embedded bare CR ("220 ok\r550 err\r\n") MUST fail closed (`NetMalformedResponse`)!
    let embedded_cr = b"220 ok\r550 err\r\n";
    let mut cr_reader = BufReader::new(&embedded_cr[..]);
    let cr_err = read_ftp_reply(&mut cr_reader, Duration::from_secs(2), trace)
        .await
        .expect_err("embedded bare CR must be rejected");
    assert_eq!(cr_err.code(), ErrorCode::NetMalformedResponse);

    // 5. Invalid status codes outside `100..=599` ("999 bad\r\n", "000 bad\r\n") MUST fail closed!
    for bad_code in [b"999 bad\r\n".as_slice(), b"000 bad\r\n".as_slice()] {
        let mut bad_reader = BufReader::new(bad_code);
        let code_err = read_ftp_reply(&mut bad_reader, Duration::from_secs(2), trace)
            .await
            .expect_err("status code outside 100..=599 must be rejected");
        assert_eq!(code_err.code(), ErrorCode::NetMalformedResponse);
    }

    // 6. Telnet IAC (`0xFF`) in reply AND in URL credentials/path MUST fail closed!
    let iac_reply = b"220 Hello\xFFWorld\r\n";
    let mut iac_reader = BufReader::new(&iac_reply[..]);
    let iac_reply_err = read_ftp_reply(&mut iac_reader, Duration::from_secs(2), trace)
        .await
        .expect_err("Telnet IAC 0xFF in FTP reply must be rejected");
    assert_eq!(iac_reply_err.code(), ErrorCode::NetMalformedResponse);

    let iac_user_req = ResourceRequest::new(
        DownloadId::new(),
        "ftp://alice%FF:pass@files.example.org/pub/a.bin",
        trace,
    );
    let iac_user_err = FtpUrlTarget::from_request(&iac_user_req)
        .expect_err("Telnet IAC 0xFF in FTP USER credential must be rejected");
    assert_eq!(iac_user_err.code(), ErrorCode::SecPolicyViolation);

    // 7. Multiline `229-Entering Extended Passive Mode (|||port|)\r\n229 OK\r\n` MUST preserve
    //    line-1 payload and complete the transfer cleanly!
    let payload = Arc::new(support::deterministic_payload(32 * 1024, 21));
    let state = support::TestFtpServerState {
        multiline_epsv: true,
        ..support::TestFtpServerState::default()
    };
    state.files.lock().unwrap().insert(
        "/pub/multi.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261201120000".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state, None).await;
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();
    let req = ResourceRequest::new(
        DownloadId::new(),
        server.url("ftp", "/pub/multi.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp
        .probe_and_stream(&req)
        .await
        .expect("multiline 229- EPSV reply must preserve line-1 port cleanly")
    else {
        panic!("expected Transferable");
    };
    let mut got = Vec::new();
    while let Some(chunk) = initial_stream.next_chunk().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, *payload);
}

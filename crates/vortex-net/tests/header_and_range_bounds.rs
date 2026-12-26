//! `C3-006` (`BP01 §2.5`, `BP01 §4.3`) — Pre-Parse HTTP/1.1 `64 KiB` Header & Trailer Bombs,
//! `u64::MAX` `Content-Range` Overflow, Strict `206` on `open_range`, and `200 OK` Lease Cap Tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fmt::Write as _;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{ByteRange, DownloadId, EtagValidator, ResumeValidators, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{HttpByteSource, HttpClientConfig, parse_content_range};

async fn spawn_hostile_bounds_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    if path == "/header-bomb" {
                        let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                        let pad = "A".repeat(1024);
                        for i in 0..95 {
                            let _ = write!(resp, "X-Pad-{i:02}: {pad}\r\n");
                        }
                        resp.push_str("Content-Length: 2\r\nConnection: close\r\n\r\nOK");
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/trailer-bomb" {
                        let mut resp = String::from(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nDATA\r\n0\r\n",
                        );
                        let pad = "T".repeat(1024);
                        for i in 0..80 {
                            let _ = write!(resp, "X-Trl-{i:02}: {pad}\r\n");
                        }
                        resp.push_str("\r\n");
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/range-204" {
                        let resp = "HTTP/1.1 204 No Content\r\nContent-Range: bytes 0-511/1024\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/range-cl-mismatch" {
                        let resp = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-511/1024\r\nContent-Length: 1024\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/ignore-range-200" {
                        let body = vec![0x55_u8; 256 * 1024];
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn http1_rejects_pre_parse_header_and_trailer_bombs_and_u64_max_content_range() {
    let (addr, server_task) = spawn_hostile_bounds_server().await;
    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let trace = TraceId::new();

    // 1. `95 × 1 KiB` header bomb (> 64 KiB) rejected with `VTX-NET-005`!
    let hdr_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/header-bomb", addr.port()),
        trace,
    );
    let hdr_err = client
        .probe_and_stream(&hdr_req)
        .await
        .expect_err("95 KiB header bomb must fail closed at 64 KiB ceiling");
    assert_eq!(hdr_err.code(), ErrorCode::NetMalformedResponse);

    // 2. Chunked `80 KiB` trailer bomb rejected with `VTX-NET-005`!
    let trl_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/trailer-bomb", addr.port()),
        trace,
    );
    let trl_outcome = client.probe_and_stream(&trl_req).await;
    let trl_err = match trl_outcome {
        Err(err) => err,
        Ok(ProbeOutcome::Transferable {
            mut initial_stream, ..
        }) => {
            let mut got_err = None;
            loop {
                match initial_stream.next_chunk().await {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => {
                        got_err = Some(e);
                        break;
                    }
                }
            }
            got_err.expect("80 KiB chunked trailer bomb MUST fail instead of returning clean EOF")
        }
        Ok(other) => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(trl_err.code(), ErrorCode::NetMalformedResponse);

    // 3. `Content-Range: bytes 0-18446744073709551615/*` MUST fail overflow check!
    let cr_err = parse_content_range("bytes 0-18446744073709551615/*", trace)
        .expect_err("end_inclusive == u64::MAX must be rejected to prevent length overflow");
    assert_eq!(cr_err.code(), ErrorCode::NetMalformedResponse);

    // 4. `open_range` receiving `204 No Content` (even with `Content-Range`) MUST fail closed!
    let mut r204 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/range-204", addr.port()),
        trace,
    );
    r204.validators = ResumeValidators {
        etag: EtagValidator::parse("\"v1\""),
        last_modified: None,
        content_length: Some(1024),
    };
    let err_204 = client
        .open_range(&r204, ByteRange::new(0, 512, trace).unwrap())
        .await
        .err()
        .expect("open_range must reject 204 No Content");
    assert_eq!(err_204.code(), ErrorCode::NetMalformedResponse);

    // 5. `open_range` receiving `206` with mismatched `Content-Length` MUST fail closed!
    let mut r_cl = r204.clone();
    r_cl.url = format!("http://127.0.0.1:{}/range-cl-mismatch", addr.port());
    let err_cl = client
        .open_range(&r_cl, ByteRange::new(0, 512, trace).unwrap())
        .await
        .err()
        .expect("open_range must reject 206 with Content-Length != range.len()");
    assert_eq!(err_cl.code(), ErrorCode::NetMalformedResponse);

    // 6. `max_chunk_lease_bytes` MUST cap `200 OK` fallback when server ignores `Range`!
    let mut capped_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/ignore-range-200", addr.port()),
        trace,
    );
    capped_req.max_chunk_lease_bytes = Some(65_536);
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&capped_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut received = 0_usize;
    while let Some(chunk) = initial_stream.next_chunk().await.unwrap() {
        received += chunk.len();
    }
    assert_eq!(
        received, 65_536,
        "200 OK fallback must still honor max_chunk_lease_bytes cap"
    );

    server_task.abort();
}

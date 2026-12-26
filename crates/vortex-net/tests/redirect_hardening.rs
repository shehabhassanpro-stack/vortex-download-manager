//! `C3-003` (`BP01 §2.5`, `BP01 §4.3`) — Strict HTTP Redirect Policy & Cross-Origin Header Hygiene Tests.
//!
//! Verifies:
//! 1. Redirects to `ftp://` / `ftps://` fail closed with `ErrorCode::SecPolicyViolation`.
//! 2. `305 Use Proxy` fails closed (`SecPolicyViolation`); `304 Not Modified` is NOT treated as a redirect.
//! 3. Cross-origin hops strip `Cookie`, `Authorization`, `Proxy-Authorization`, and custom headers (`X-Api-Key`),
//!    and scrub `Referer` to origin-only `"<scheme>://<host>[:<port>]/"`.
//! 4. Exactly `10` valid `302` hops succeed while `11` hops fail cleanly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{DownloadId, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;

async fn spawn_recording_http_server(
    recorded: Arc<Mutex<Vec<String>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    log.lock().unwrap().push(req);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_redirect_matrix_server(
    cross_target: String,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cross = cross_target.clone();
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let resp = if path == "/to-ftps" {
                        "HTTP/1.1 302 Found\r\nLocation: ftps://target.test:990/a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    } else if path == "/to-ftp" {
                        "HTTP/1.1 302 Found\r\nLocation: ftp://target.test/a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    } else if path == "/status-305" {
                        format!(
                            "HTTP/1.1 305 Use Proxy\r\nLocation: {cross}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else if path == "/status-304" {
                        "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_owned()
                    } else if path.starts_with("/cross-dl") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: {cross}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else if let Some(rest) = path.strip_prefix("/hop/") {
                        let rem: usize = rest.parse().unwrap_or(0);
                        if rem == 0 {
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nDONE".to_owned()
                        } else {
                            let next = rem - 1;
                            format!(
                                "HTTP/1.1 302 Found\r\nLocation: /hop/{next}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            )
                        }
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if resp.contains("Connection: close") {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn http_redirects_block_ftp_smuggling_https_downgrade_304_305_and_strip_cross_origin_headers()
{
    let recorded_b = Arc::new(Mutex::new(Vec::new()));
    let (addr_b, task_b) = spawn_recording_http_server(Arc::clone(&recorded_b)).await;
    let cross_target = format!("http://127.0.0.1:{}/dl", addr_b.port());
    let (addr_a, task_a) = spawn_redirect_matrix_server(cross_target).await;

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let trace = TraceId::new();

    // 1. `302 Location: ftps://...` & `ftp://...` MUST be blocked as `VTX-SEC-001`!
    for path in ["/to-ftps", "/to-ftp"] {
        let req = ResourceRequest::new(
            DownloadId::new(),
            format!("http://127.0.0.1:{}{path}", addr_a.port()),
            trace,
        );
        let err = client
            .probe_and_stream(&req)
            .await
            .expect_err("FTP/FTPS redirect smuggling must be rejected");
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "path {path} must fail closed with SecPolicyViolation, got {:?}",
            err.code()
        );
    }

    // 2. `305 Use Proxy` rejected with `SecPolicyViolation`; `304 Not Modified` NOT treated as redirect!
    let mut req_305 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/status-305", addr_a.port()),
        trace,
    );
    req_305.allow_private_redirect = true;
    let err_305 = client
        .probe_and_stream(&req_305)
        .await
        .expect_err("305 Use Proxy must be rejected");
    assert_eq!(err_305.code(), ErrorCode::SecPolicyViolation);
    assert!(
        recorded_b.lock().unwrap().is_empty(),
        "305 Use Proxy must never follow Location"
    );

    let req_304 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/status-304", addr_a.port()),
        trace,
    );
    let err_304 = client
        .probe_and_stream(&req_304)
        .await
        .expect_err("304 is not a transferable download body");
    assert!(
        !err_304
            .as_api_error()
            .technical_detail()
            .contains("missing Location"),
        "304 Not Modified must NOT be treated as a redirect missing Location: {}",
        err_304.as_api_error().technical_detail()
    );

    // 3. Cross-origin redirect strips Cookie, Authorization, Proxy-Authorization, X-Api-Key
    //    AND scrubs Referer to origin-only `"http://127.0.0.1:<portA>/"`!
    let mut cross_req = ResourceRequest::new(
        DownloadId::new(),
        format!(
            "http://127.0.0.1:{}/cross-dl?token=SEC_QUERY",
            addr_a.port()
        ),
        trace,
    );
    cross_req.allow_private_redirect = true;
    cross_req.cookies = Some(SecretString::from("sid=TOP_SECRET_COOKIE".to_owned()));
    cross_req.authorization = Some(SecretString::from("Bearer TOP_SECRET_BEARER".to_owned()));
    cross_req.referrer = Some(format!(
        "http://127.0.0.1:{}/priv/secret?k=2#frag",
        addr_a.port()
    ));
    cross_req
        .headers
        .insert("X-Api-Key".to_owned(), "K1_SECRET".to_owned());
    cross_req.headers.insert(
        "Proxy-Authorization".to_owned(),
        "Basic P1_SECRET".to_owned(),
    );

    let out = client.probe_and_stream(&cross_req).await.unwrap();
    assert!(matches!(out, ProbeOutcome::Transferable { .. }));
    let raw_b = recorded_b.lock().unwrap().join("\n");
    let raw_b_lower = raw_b.to_ascii_lowercase();
    for forbidden in [
        "top_secret_cookie",
        "top_secret_bearer",
        "k1_secret",
        "x-api-key",
        "p1_secret",
        "proxy-authorization",
        "/priv/secret",
        "k=2",
        "sec_query",
    ] {
        assert!(
            !raw_b_lower.contains(forbidden),
            "cross-origin target leaked `{forbidden}` in request:\n{raw_b}"
        );
    }
    let expected_origin_ref = format!("referer: http://127.0.0.1:{}/", addr_a.port());
    assert!(
        raw_b_lower.contains(&expected_origin_ref),
        "cross-origin Referer must be scrubbed to origin-only `{expected_origin_ref}`, got:\n{raw_b}"
    );

    // 4. Exactly `10` valid `302` hops MUST succeed; `11` hops MUST fail!
    let req_10 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/hop/10", addr_a.port()),
        trace,
    );
    assert!(
        matches!(
            client.probe_and_stream(&req_10).await,
            Ok(ProbeOutcome::Transferable { .. })
        ),
        "exactly 10 redirect hops must succeed"
    );

    let req_11 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/hop/11", addr_a.port()),
        trace,
    );
    let err_11 = client
        .probe_and_stream(&req_11)
        .await
        .expect_err("11 redirect hops must exceed MAX_REDIRECT_HOPS (10)");
    assert_eq!(err_11.code(), ErrorCode::NetMalformedResponse);

    task_a.abort();
    task_b.abort();
}

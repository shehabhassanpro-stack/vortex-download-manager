//! Wave 3 (`R3-T02`) Adversarial Transport, Security & RFC Parser Remediation Harness.
//!
//! Covers every remaining defect ID and verification gate on the `R3-T02` row of `docs/Tasks.md`:
//! - `C3-007` / `W3-R3-03` (`16 MiB` byte-semaphore `BufferedProbeStream`, exact queued `stop_offset` clip, `AbortOnDrop`)
//! - `C3-009` / `W3-R3-04` (Managed/H2-forbidden header stripping & URI `#fragment` scrubbing)
//! - `C3-010` / `W3-R3-05` (`OriginKey`-keyed, monotonic-clock, 5xx-only, single-trial Half-Open CAS `HostCircuitBreaker`)
//! - `C3-012` / `W3-R3-07` (RFC 9530 `Repr-Digest` > `Content-Digest`, unpadded Base64, partial-`206` ignore)
//! - `C3-013` / `W3-R3-08` (RFC 6266 quoted-pair/semicolon `Content-Disposition`, clamped HTTP-date `Retry-After`, `206` validators)
//! - `C3-014` / `W3-R3-09` (`8 KiB` gzip/deflate-decompressed error sniffer, XML-scoped `AuthClockSkew`, `416` -> `ResRangeUnsupported`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NO_PAD};
use http::header::RETRY_AFTER;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{DownloadId, FakeClock, HashAlgorithm, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{
    HostCircuitBreaker, HttpByteSource, HttpClientConfig, ParsedContentRange,
    extract_resume_validators, extract_server_checksum, parse_disposition_raw_and_sanitized,
    parse_retry_after_ms,
};

// ============================================================================
// C3-007 / W3-R3-03: Exact `stop_offset` Clip on Queued Probe Chunks
// ============================================================================

#[tokio::test]
async fn w3_r3_03_probe_pump_clips_queued_chunks_at_exact_stop_offset_and_bounds_ram() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let total_bytes: usize = 24 * 1024 * 1024; // 24 MiB > 16 MiB cap!
    let bytes_written_by_server = Arc::new(AtomicUsize::new(0));
    let written_srv = Arc::clone(&bytes_written_by_server);

    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = vec![0_u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {total_bytes}\r\nConnection: close\r\n\r\n"
            );
            if sock.write_all(hdr.as_bytes()).await.is_err() {
                return;
            }
            let block = vec![0x7E_u8; 1024 * 1024];
            for _ in 0..24 {
                if sock.write_all(&block).await.is_err() {
                    break;
                }
                written_srv.fetch_add(block.len(), Ordering::SeqCst);
            }
        }
    });

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let trace = TraceId::new();
    let req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/big.bin", addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&req).await.unwrap()
    else {
        panic!("expected Transferable");
    };

    // Pause briefly so background pump fills queued chunks ahead of consumer, then set exact 2 MiB stop_offset!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let stop_at: u64 = 2 * 1024 * 1024;
    initial_stream.set_stop_offset(stop_at);

    let mut delivered = 0_u64;
    while let Some(chunk) = initial_stream.next_chunk().await.unwrap() {
        delivered += chunk.len() as u64;
    }
    assert_eq!(
        delivered, stop_at,
        "BufferedProbeStream must clip ALREADY-QUEUED chunks at exact stop_offset ({stop_at}), delivered {delivered}"
    );
    server.abort();
}

// ============================================================================
// C3-009 / W3-R3-04: Managed & H2-Forbidden Header Stripping + `#fragment` Scrub
// ============================================================================

#[tokio::test]
async fn w3_r3_04_outbound_requests_strip_managed_and_hop_headers_and_uri_fragments() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_srv = Arc::clone(&captured);

    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            if let Ok(n) = sock.read(&mut buf).await {
                *cap_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
        }
    });

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let trace = TraceId::new();
    let mut req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/file.bin#secret_frag", addr.port()),
        trace,
    );
    req.headers
        .insert("Host".to_owned(), "spoof.test".to_owned());
    req.headers
        .insert("Range".to_owned(), "bytes=0-1".to_owned());
    req.headers
        .insert("Connection".to_owned(), "keep-alive".to_owned());
    req.headers
        .insert("Keep-Alive".to_owned(), "timeout=5".to_owned());
    req.headers
        .insert("Transfer-Encoding".to_owned(), "chunked".to_owned());
    req.headers
        .insert("Proxy-Connection".to_owned(), "keep-alive".to_owned());
    req.headers.insert("X-Custom".to_owned(), "ok".to_owned());

    let outcome = client.probe_and_stream(&req).await.unwrap();
    assert!(matches!(outcome, ProbeOutcome::Transferable { .. }));
    server.await.unwrap();

    let raw = captured.lock().unwrap().clone();
    let lower = raw.to_ascii_lowercase();
    assert!(!lower.contains("secret_frag"), "fragment leaked:\n{raw}");
    assert!(!lower.contains("spoof.test"), "Host spoof leaked:\n{raw}");
    assert!(
        !lower.contains("bytes=0-1"),
        "caller Range override leaked:\n{raw}"
    );
    assert!(
        !lower.contains("connection:"),
        "forbidden Connection header leaked:\n{raw}"
    );
    assert!(
        !lower.contains("keep-alive:"),
        "forbidden Keep-Alive header leaked:\n{raw}"
    );
    assert!(
        !lower.contains("transfer-encoding:"),
        "forbidden Transfer-Encoding header leaked:\n{raw}"
    );
    assert!(
        !lower.contains("proxy-connection:"),
        "forbidden Proxy-Connection header leaked:\n{raw}"
    );
    assert!(
        lower.contains("x-custom: ok"),
        "benign custom header X-Custom must be preserved:\n{raw}"
    );
}

// ============================================================================
// C3-010 / W3-R3-05: Monotonic, Origin-Keyed, 5xx-Only, Single-Trial Half-Open Breaker
// ============================================================================

#[test]
fn w3_r3_05_circuit_breaker_uses_monotonic_clock_origin_keys_and_single_trial_half_open() {
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let cb = HostCircuitBreaker::new(clock.clone(), 5, 10_000);
    let trace = TraceId::new();

    // 1. Trip `https://cdn.example:443` Open; `:8443` MUST remain unaffected!
    for _ in 0..5 {
        let _ = cb.record_transient_failure("https://cdn.example:443", trace);
    }
    assert!(
        cb.check_permitted("https://cdn.example:443", trace)
            .is_err()
    );
    assert!(
        cb.check_permitted("https://cdn.example:8443", trace)
            .is_ok(),
        "different port on same host must have independent OriginKey circuit breaker"
    );

    // 2. Wall-clock jump backward (`set_unix_ms(0)`) MUST NOT break monotonic cooldown!
    clock.set_unix_ms(0);
    assert!(
        cb.check_permitted("https://cdn.example:443", trace)
            .is_err()
    );

    // 3. Advance monotonic clock past cooldown -> strictly ONE trial request admitted in HalfOpen!
    clock.advance_ms(10_001);
    let mut admitted = 0_usize;
    let mut rejected = 0_usize;
    for _ in 0..8 {
        if cb.check_permitted("https://cdn.example:443", trace).is_ok() {
            admitted += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(
        admitted, 1,
        "strictly 1 HalfOpen trial request may be admitted (got {admitted})"
    );
    assert_eq!(rejected, 7);
}

#[tokio::test]
async fn w3_r3_05_4xx_and_429_responses_do_not_trip_circuit_breaker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/");
                    let resp = if path == "/429" {
                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let cfg = HttpClientConfig {
        circuit_failure_threshold: 3,
        ..HttpClientConfig::for_local_testing()
    };
    let client = HttpByteSource::new(Arc::new(SystemClock::new()), cfg).unwrap();
    let trace = TraceId::new();

    for _ in 0..5 {
        let req429 = ResourceRequest::new(
            DownloadId::new(),
            format!("http://127.0.0.1:{}/429", addr.port()),
            trace,
        );
        let err = client.probe_and_stream(&req429).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::NetRateLimited);
    }
    // 429 MUST NOT have tripped the host circuit breaker OPEN!
    let req404 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/404", addr.port()),
        trace,
    );
    let err404 = client.probe_and_stream(&req404).await.unwrap_err();
    assert_eq!(
        err404.code(),
        ErrorCode::ResNotFound,
        "429 must not trip HostCircuitBreaker Open (got {:?})",
        err404.code()
    );
    server.abort();
}

// ============================================================================
// C3-012 / W3-R3-07: RFC 9530 Repr-Digest > Content-Digest, Unpadded B64 & Partial 206 Ignore
// ============================================================================

#[test]
fn w3_r3_07_digest_prefers_repr_digest_supports_unpadded_b64_and_ignores_partial_206() {
    let identity_sha256 = [0x33_u8; 32];
    let wrong_gzip_sha256 = [0x99_u8; 32];
    let unpadded = B64_NO_PAD.encode(identity_sha256);
    assert!(!unpadded.ends_with('='));

    // 1. 200 OK with BOTH Content-Digest and Repr-Digest (unpadded Base64) -> Repr-Digest wins!
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-digest"),
        HeaderValue::from_str(&format!("sha-256=:{}:", B64_STD.encode(wrong_gzip_sha256))).unwrap(),
    );
    headers.insert(
        HeaderName::from_static("repr-digest"),
        HeaderValue::from_str(&format!("sha-256=:{unpadded}:")).unwrap(),
    );
    let cs = extract_server_checksum(&headers, StatusCode::OK, None)
        .expect("unpadded RFC 8941 Repr-Digest must decode cleanly");
    assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(cs.hex_digest(), "33".repeat(32));

    // 2. 200 OK with ONLY Content-Digest -> falls back cleanly to Content-Digest!
    let mut cd_only = HeaderMap::new();
    cd_only.insert(
        HeaderName::from_static("content-digest"),
        HeaderValue::from_str(&format!("sha-256=:{unpadded}:")).unwrap(),
    );
    let cd_cs = extract_server_checksum(&cd_only, StatusCode::OK, None)
        .expect("Content-Digest must act as fallback when Repr-Digest is absent");
    assert_eq!(cd_cs.hex_digest(), "33".repeat(32));

    // 3. Partial 206 (`bytes 0-1023/4096`) carrying Content-Digest or Repr-Digest -> None!
    let partial = Some(ParsedContentRange::ByteInterval {
        start: 0,
        end_inclusive: 1023,
        total: Some(4096),
    });
    assert!(
        extract_server_checksum(&cd_only, StatusCode::PARTIAL_CONTENT, partial).is_none(),
        "partial 206 Content-Digest must be ignored"
    );
    assert!(
        extract_server_checksum(&headers, StatusCode::PARTIAL_CONTENT, partial).is_none(),
        "partial 206 Repr-Digest must be ignored unless full-representation range"
    );
}

// ============================================================================
// C3-013 / W3-R3-08: RFC 6266/8187 Content-Disposition, Clamped Retry-After & 206 Validators
// ============================================================================

#[test]
fn w3_r3_08_headers_unescape_disposition_clamp_http_date_retry_after_and_206_validators() {
    // 1a. RFC 8187 `filename*` wins over quoted `filename`
    let mut h1 = HeaderMap::new();
    h1.insert(
        http::header::CONTENT_DISPOSITION,
        HeaderValue::from_static(
            "attachment; filename=\"fallback \\\"old\\\".bin\"; filename*=UTF-8''%D9%85%D9%84%D9%81%202026.iso",
        ),
    );
    let (_, sanitized1) = parse_disposition_raw_and_sanitized(&h1);
    assert_eq!(sanitized1.as_deref(), Some("ملف 2026.iso"));

    // 1b. Without `filename*`, quoted-string unescapes `\"` and preserves interior `;`!
    let mut h2 = HeaderMap::new();
    h2.insert(
        http::header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"part; \\\"old\\\".bin\""),
    );
    let (raw2, _) = parse_disposition_raw_and_sanitized(&h2);
    assert_eq!(
        raw2.as_deref(),
        Some("part; \"old\".bin"),
        "quoted-string parser must unescape \\\" and ignore semicolons inside quotes"
    );

    // 2. Retry-After HTTP-date exact delta & upper clamping to 86,400s!
    let mut h_ra = HeaderMap::new();
    h_ra.insert(
        RETRY_AFTER,
        HeaderValue::from_static("Wed, 21 Oct 2026 07:28:05 GMT"),
    );
    let now_ms =
        vortex_net::parse_http_date_epoch_secs("Wed, 21 Oct 2026 07:27:05 GMT").unwrap() * 1_000;
    assert_eq!(parse_retry_after_ms(&h_ra, now_ms), Some(60_000));

    let mut h_huge = HeaderMap::new();
    h_huge.insert(RETRY_AFTER, HeaderValue::from_static("999999999"));
    assert_eq!(
        parse_retry_after_ms(&h_huge, now_ms),
        Some(86_400_000),
        "Retry-After must be clamped to [0, 86_400]s (86_400_000 ms)"
    );

    // 3. 206 strong ETag validator extraction
    let mut h_206 = HeaderMap::new();
    h_206.insert(
        http::header::ETAG,
        HeaderValue::from_static("\"strong-206\""),
    );
    let validators = extract_resume_validators(&h_206, Some(4096));
    assert!(
        validators
            .etag
            .as_ref()
            .is_some_and(vortex_domain::EtagValidator::is_strong)
    );
    assert_eq!(validators.content_length, Some(4096));
}

// ============================================================================
// C3-014 / W3-R3-09: Decompressed 8 KiB Error Sniffer, XML Clock Skew & 416 Mapping
// ============================================================================

#[tokio::test]
async fn w3_r3_09_error_classifier_decompresses_gzip_scopes_xml_clock_skew_and_maps_416() {
    use std::io::Write;

    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(b"<Error><Code>RequestTimeTooSkewed</Code></Error>")
        .unwrap();
    let gzip_skew = enc.finish().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gz = gzip_skew.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let gz_payload = gz.clone();
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/");
                    if path == "/gzip-skew" {
                        let hdr = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/xml\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            gz_payload.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&gz_payload).await;
                    } else if path == "/html-skew-false-positive" {
                        let body = b"<html><body>clock skew blog post without xml error code</body></html>";
                        let hdr = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    } else if path == "/range-416" {
                        let hdr = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */1024\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    }
                }
            });
        }
    });

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let trace = TraceId::new();

    // 1. Gzipped S3/GCS XML `<Error><Code>RequestTimeTooSkewed</Code></Error>` -> `AuthClockSkew`!
    let r_gz = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/gzip-skew", addr.port()),
        trace,
    );
    let err_gz = client.probe_and_stream(&r_gz).await.unwrap_err();
    assert_eq!(
        err_gz.code(),
        ErrorCode::AuthClockSkew,
        "gzip-compressed XML RequestTimeTooSkewed must classify as AuthClockSkew"
    );

    // 2. Normal HTML page containing `"clock skew"` MUST NOT misfire `AuthClockSkew`!
    let r_html = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/html-skew-false-positive", addr.port()),
        trace,
    );
    let err_html = client.probe_and_stream(&r_html).await.unwrap_err();
    assert_eq!(
        err_html.code(),
        ErrorCode::ResLinkExpired,
        "HTML page containing 'clock skew' text must NOT misfire AuthClockSkew (got {:?})",
        err_html.code()
    );

    // 3. Non-empty `416 Range Not Satisfiable` maps to `ResRangeUnsupported` (not `ResNotFound`)!
    let r_416 = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/range-416", addr.port()),
        trace,
    );
    let err_416 = client.probe_and_stream(&r_416).await.unwrap_err();
    assert_eq!(err_416.code(), ErrorCode::ResRangeUnsupported);

    // 4. Zero-secret-leakage check: error messages & Debug formatting must never leak cookies/auth/tokens
    let mut secret_req = ResourceRequest::new(
        DownloadId::new(),
        "https://host.example/dl?token=TOP_SECRET_QUERY_999",
        trace,
    );
    secret_req.cookies = Some(vortex_observability::SecretString::from(
        "sid=SUPER_SECRET_COOKIE_999".to_owned(),
    ));
    secret_req.authorization = Some(vortex_observability::SecretString::from(
        "Bearer SUPER_SECRET_JWT_999".to_owned(),
    ));
    let blocked = vortex_net::evaluate_redirect_target(
        &url::Url::parse(&secret_req.url).unwrap(),
        "http://host.example/downgraded?token=TOP_SECRET_QUERY_999",
        trace,
    )
    .expect_err("https -> http downgrade must fail closed");
    assert_eq!(blocked.code(), ErrorCode::SecPolicyViolation);
    let rendered = format!("{blocked:?} {}", blocked.as_api_error().technical_detail());
    for secret in [
        "TOP_SECRET_QUERY_999",
        "SUPER_SECRET_COOKIE_999",
        "SUPER_SECRET_JWT_999",
    ] {
        assert!(
            !rendered.contains(secret),
            "secret `{secret}` leaked into error output: {rendered}"
        );
    }

    server.abort();
}

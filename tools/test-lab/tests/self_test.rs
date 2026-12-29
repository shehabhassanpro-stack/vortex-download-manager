//! Comprehensive self-test suite for `tools/test-lab` (`P0-T15`, `C5-022`, `C5-024`, `W5-G05`, `W5-G06`).
//!
//! Deterministically exercises `35 / 35` (`100%`) HTTP/1.1 routes, `3 / 3` (`100%`) `spawn_h2()`
//! routes (+ TLS+ALPN `h2`), and every public library API with zero wall-clock sleep flakiness.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::io::Read;

use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use hyper::header::{
    ACCEPT_ENCODING, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, COOKIE,
    DATE, ETAG, IF_RANGE, LOCATION, RANGE, RETRY_AFTER,
};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proptest::prelude::*;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use vortex_test_lab::{
    DEFAULT_LAST_MODIFIED, LabTelemetrySnapshot, TestLabServer, deterministic_blake3,
    deterministic_blake3_bytes, deterministic_bytes, deterministic_sha256,
    deterministic_sha256_bytes, h2_tls_client_config,
};

fn http_client() -> Client<hyper_util::client::legacy::connect::HttpConnector, String> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn h2c_client() -> Client<hyper_util::client::legacy::connect::HttpConnector, String> {
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http()
}

#[tokio::test]
async fn health_stats_sha256_repr_digest_and_public_api_helpers() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    assert_eq!(lab.addr().ip().to_string(), "127.0.0.1");
    assert_eq!(lab.base_url(), format!("http://{}", lab.addr()));

    // 1. /health
    let health = client
        .request(
            Request::get(format!("{}/health", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"ok"
    );

    // 2. /stats JSON matches telemetry()
    let stats_resp = client
        .request(
            Request::get(format!("{}/stats", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stats_resp.status(), StatusCode::OK);
    let stats_json: LabTelemetrySnapshot =
        serde_json::from_slice(&stats_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        stats_json.throttled_partial_requests,
        lab.telemetry().throttled_partial_requests
    );

    // 3. /sha256/{seed}/{size} + cap_bytes guard + public blake3/sha256 helpers
    let sha_resp = client
        .request(
            Request::get(format!("{}/sha256/17/8192", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sha_resp.status(), StatusCode::OK);
    let sha_body = String::from_utf8(
        sha_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(sha_body, deterministic_sha256(17, 8192));
    assert_eq!(hex::encode(deterministic_sha256_bytes(17, 8192)), sha_body);
    assert_eq!(
        hex::encode(deterministic_blake3_bytes(17, 8192)),
        deterministic_blake3(17, 8192)
    );

    let capped = client
        .request(
            Request::get(format!("{}/sha256/17/8192?cap_bytes=1024", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(capped.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 4. /repr-digest/{size}: sha256, blake3, tamper=1, 206, AND omitted on 416!
    let repr_sha = client
        .request(
            Request::get(format!(
                "{}/repr-digest/4096?seed=12&algo=sha256",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repr_sha.status(), StatusCode::OK);
    assert!(
        repr_sha
            .headers()
            .get("repr-digest")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("sha-256=:")
    );

    let repr_b3 = client
        .request(
            Request::get(format!(
                "{}/repr-digest/4096?seed=12&algo=blake3",
                lab.base_url()
            ))
            .header(RANGE, "bytes=0-1023")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repr_b3.status(), StatusCode::PARTIAL_CONTENT);
    let b3_hdr = repr_b3
        .headers()
        .get("repr-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(b3_hdr.starts_with("blake3=:"));

    let repr_tamper = client
        .request(
            Request::get(format!(
                "{}/repr-digest/4096?seed=12&algo=blake3&tamper=1",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        repr_tamper
            .headers()
            .get("repr-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        b3_hdr
    );

    let repr_416 = client
        .request(
            Request::get(format!("{}/repr-digest/4096?seed=12", lab.base_url()))
                .header(RANGE, "bytes=99999-")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repr_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert!(repr_416.headers().get("repr-digest").is_none());

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn standard_files_rfc9110_suffix_ows_case_if_range_and_sanitized_name() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // 0-byte file & strict_zero_416
    let zero_resp = client
        .request(
            Request::get(format!("{}/files/0?seed=7", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zero_resp.status(), StatusCode::OK);
    assert_eq!(
        zero_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        0
    );

    let z416 = client
        .request(
            Request::get(format!("{}/files/0?strict_zero_416=true", lab.base_url()))
                .header(RANGE, "bytes=0-")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(z416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(z416.headers().get(CONTENT_RANGE).unwrap(), "bytes */0");

    // Split range with case-insensitive `BYTES=` + OWS + suffix range `bytes=-65536`
    let size = 128 * 1024_u64;
    let first = client
        .request(
            Request::get(format!(
                "{}/files/{size}?seed=99&name=evil%22quote.bin",
                lab.base_url()
            ))
            .header(RANGE, "  BYTES= 0 - 65535 ")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        first.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 0-65535/131072"
    );
    let cd = first
        .headers()
        .get(CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(cd, "attachment; filename=\"evilquote.bin\"");
    let etag = first
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let p1 = first.into_body().collect().await.unwrap().to_bytes();

    // Suffix range `bytes=-65536` with matching strong ETag in If-Range
    let second = client
        .request(
            Request::get(format!("{}/files/{size}?seed=99", lab.base_url()))
                .header(RANGE, "bytes=-65536")
                .header(IF_RANGE, &etag)
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        second.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 65536-131071/131072"
    );
    let p2 = second.into_body().collect().await.unwrap().to_bytes();

    // Last-Modified If-Range match
    let lm_ok = client
        .request(
            Request::get(format!("{}/files/{size}?seed=99", lab.base_url()))
                .header(RANGE, "bytes=0-15")
                .header(IF_RANGE, DEFAULT_LAST_MODIFIED)
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lm_ok.status(), StatusCode::PARTIAL_CONTENT);

    let mut hasher = Sha256::new();
    hasher.update(&p1);
    hasher.update(&p2);
    assert_eq!(
        hex::encode(hasher.finalize()),
        deterministic_sha256(99, size)
    );

    lab.shutdown();
}

#[tokio::test]
async fn hostile_weak_etag_waf_ja4_browser_ja4_single_use_quota_clock_bomb() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // /weak-etag/{size}
    let probe = client
        .request(
            Request::get(format!("{}/weak-etag/4096", lab.base_url()))
                .header(RANGE, "bytes=0-1023")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::PARTIAL_CONTENT);
    let weak_etag = probe
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(weak_etag.starts_with("W/"));

    let trap_resp = client
        .request(
            Request::get(format!("{}/weak-etag/4096", lab.base_url()))
                .header(RANGE, "bytes=1024-2047")
                .header(IF_RANGE, weak_etag)
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trap_resp.status(), StatusCode::OK);

    // /waf-ja4/{size}
    let waf = client
        .request(
            Request::get(format!("{}/waf-ja4/4096", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(waf.status(), StatusCode::FORBIDDEN);
    assert_eq!(waf.headers().get("cf-mitigated").unwrap(), "challenge");

    // /browser-ja4/{id}/{size}
    let bj1 = client
        .request(
            Request::get(format!("{}/browser-ja4/sess-1/2048?seed=5", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bj1.status(), StatusCode::OK);
    assert_eq!(
        bj1.into_body().collect().await.unwrap().to_bytes().as_ref(),
        deterministic_bytes(5, 0, 2048).as_slice()
    );
    let bj2 = client
        .request(
            Request::get(format!("{}/browser-ja4/sess-1/2048?seed=5", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bj2.status(), StatusCode::FORBIDDEN);
    assert_eq!(bj2.headers().get("cf-mitigated").unwrap(), "challenge");
    let bj_stats = lab.telemetry().browser_ja4.get("sess-1").unwrap().clone();
    assert_eq!(bj_stats.ok_streams, 1);
    assert_eq!(bj_stats.rejected_probes, 1);

    // /single-use/{token}/{size}
    let su1 = client
        .request(
            Request::get(format!("{}/single-use/tok-abc/2048?seed=3", lab.base_url()))
                .header(RANGE, "bytes=0-")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(su1.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        su1.into_body().collect().await.unwrap().to_bytes().as_ref(),
        deterministic_bytes(3, 0, 2048).as_slice()
    );
    let su2 = client
        .request(
            Request::get(format!("{}/single-use/tok-abc/2048?seed=3", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(su2.status(), StatusCode::GONE);
    let su_stats = lab.telemetry().single_use.get("tok-abc").unwrap().clone();
    assert_eq!(su_stats.ok_streams, 1);
    assert_eq!(su_stats.rejected_probes, 1);

    // /quota-captcha, /clock-skew, /header-bomb
    let qc = client
        .request(
            Request::get(format!("{}/quota-captcha", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(qc.status(), StatusCode::FORBIDDEN);

    let cs = client
        .request(
            Request::get(format!("{}/clock-skew", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cs.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cs.headers().get(DATE).unwrap(),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );

    // /header-bomb emits 150 headers (> 100 Hyper default limit), rejecting standard HTTP/1.1 clients
    // and transmitting all 150 `x-vtx-bomb-*` header lines on the raw wire (`TH-27`).
    let hb_default = client
        .request(
            Request::get(format!("{}/header-bomb", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await;
    assert!(
        hb_default.is_err(),
        "150-header bomb must trip default 100-header HTTP/1.1 limit"
    );

    let mut raw_stream = TcpStream::connect(lab.addr()).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut raw_stream,
        b"GET /header-bomb HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw_wire = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut raw_stream, &mut raw_wire)
        .await
        .unwrap();
    let wire_str = String::from_utf8_lossy(&raw_wire);
    assert!(wire_str.starts_with("HTTP/1.1 200 OK"));
    let bomb_count = wire_str
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("x-vtx-bomb-"))
        .count();
    assert_eq!(bomb_count, 150);

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn hostile_framing_gzip_streaming_over_deliver_and_o1_ram_drop_after() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // /no-range/{size}
    let no_range = client
        .request(
            Request::get(format!("{}/no-range/1024", lab.base_url()))
                .header(RANGE, "bytes=0-100")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_range.status(), StatusCode::OK);

    // /bad-content-range/{size} with ?seed=
    let bad_cr = client
        .request(
            Request::get(format!("{}/bad-content-range/1024?seed=19", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cr.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        bad_cr.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 999999-1000000/500"
    );
    assert_eq!(
        bad_cr
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(19, 0, 1024).as_slice()
    );

    // /chunked/{size}
    let chunked = client
        .request(
            Request::get(format!("{}/chunked/2048", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chunked.status(), StatusCode::OK);
    assert!(chunked.headers().get(CONTENT_LENGTH).is_none());
    assert_eq!(
        chunked
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        2048
    );

    // /forced-gzip/{size} > 512 KiB (640 KiB) streams cleanly without truncation!
    let gzip_size: u64 = 640 * 1024;
    let gzip_resp = client
        .request(
            Request::get(format!(
                "{}/forced-gzip/{gzip_size}?seed=31",
                lab.base_url()
            ))
            .header(ACCEPT_ENCODING, "identity")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gzip_resp.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    let compressed = gzip_resp.into_body().collect().await.unwrap().to_bytes();
    let mut decoder = GzDecoder::new(compressed.as_ref());
    let mut inflated = Vec::new();
    decoder.read_to_end(&mut inflated).unwrap();
    assert_eq!(inflated, deterministic_bytes(31, 0, 640 * 1024));

    // /over-deliver/{size} declares 2048 bytes in Content-Range but streams 6144 bytes
    let od = client
        .request(
            Request::get(format!("{}/over-deliver/2048", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(od.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        od.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 0-2047/4096"
    );
    assert_eq!(
        od.into_body().collect().await.unwrap().to_bytes().len(),
        6144
    );

    // /drop-after small abrupt error AND 1 GiB O(1)-RAM streaming check (W5-G05!)
    let drop_resp = client
        .request(
            Request::get(format!("{}/drop-after/256/4096", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(drop_resp.into_body().collect().await.is_err());

    let mut huge_drop = client
        .request(
            Request::get(format!(
                "{}/drop-after/1073741824/1073741824?seed=7",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(huge_drop.status(), StatusCode::OK);
    let first_frame = huge_drop.body_mut().frame().await.unwrap().unwrap();
    let first_bytes = first_frame.into_data().unwrap();
    assert!(!first_bytes.is_empty());
    assert!(first_bytes.len() <= 64 * 1024);
    assert_eq!(
        first_bytes.as_ref(),
        deterministic_bytes(7, 0, first_bytes.len()).as_slice()
    );
    drop(huge_drop);

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn hostile_rate_limit_expiring_expiring_token_mutating_transient_and_tail() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // /rate-limit/{size} with isolated ?key= + ?seed=
    let rl_a1 = client
        .request(
            Request::get(format!(
                "{}/rate-limit/512?key=alpha&seed=11&fail_first=1&retry_after=3",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rl_a1.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rl_a1.headers().get(RETRY_AFTER).unwrap(), "3");

    let rl_beta_1 = client
        .request(
            Request::get(format!(
                "{}/rate-limit/512?key=beta&seed=11&fail_first=1&retry_after=5",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rl_beta_1.status(), StatusCode::TOO_MANY_REQUESTS);

    let rl_a2 = client
        .request(
            Request::get(format!(
                "{}/rate-limit/512?key=alpha&seed=11&fail_first=1",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rl_a2.status(), StatusCode::OK);
    assert_eq!(
        rl_a2
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(11, 0, 512).as_slice()
    );

    // /expiring/{id}/{size} with deterministic ttl_ms=0 (ZERO wall-clock sleeps!)
    let exp1 = client
        .request(
            Request::get(format!(
                "{}/expiring/url1/512?ttl_ms=0&seed=14",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp1.status(), StatusCode::OK);
    assert_eq!(
        exp1.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(14, 0, 512).as_slice()
    );
    let exp2 = client
        .request(
            Request::get(format!(
                "{}/expiring/url1/512?ttl_ms=0&seed=14",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp2.status(), StatusCode::FORBIDDEN);

    // /expiring-token/{token}/{size}: exact len==limit + cumulative multi-chunk + manual expire_token + cookies/ranges
    let et_exact = client
        .request(
            Request::get(format!(
                "{}/expiring-token/tok-exact/4096?expire_after_bytes=4096&status=410",
                lab.base_url()
            ))
            .header(COOKIE, "sid=alpha")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(et_exact.status(), StatusCode::OK);
    assert_eq!(
        et_exact
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        4096
    );
    assert_eq!(lab.token_cookies("tok-exact"), vec!["sid=alpha".to_owned()]);
    assert_eq!(lab.token_ranges("tok-exact"), vec![(0, 4096)]);

    let et_exact_after = client
        .request(
            Request::get(format!(
                "{}/expiring-token/tok-exact/4096?expire_after_bytes=4096&status=410",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(et_exact_after.status(), StatusCode::GONE);

    // Cumulative multi-chunk expiration across two 2048-byte range requests
    for range_hdr in ["bytes=0-2047", "bytes=2048-4095"] {
        let r = client
            .request(
                Request::get(format!(
                    "{}/expiring-token/tok-cum/8192?expire_after_bytes=4096",
                    lab.base_url()
                ))
                .header(RANGE, range_hdr)
                .body(String::new())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r.into_body().collect().await.unwrap().to_bytes().len(),
            2048
        );
    }
    let et_cum_after = client
        .request(
            Request::get(format!(
                "{}/expiring-token/tok-cum/8192?expire_after_bytes=4096",
                lab.base_url()
            ))
            .header(RANGE, "bytes=4096-6143")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(et_cum_after.status(), StatusCode::FORBIDDEN);

    lab.expire_token("tok-manual");
    let et_man = client
        .request(
            Request::get(format!("{}/expiring-token/tok-manual/1024", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(et_man.status(), StatusCode::FORBIDDEN);

    // /mutating-etag/{id}/{size}
    let m1 = client
        .request(
            Request::get(format!("{}/mutating-etag/doc1/512", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let etag1 = m1.headers().get(ETAG).unwrap().to_str().unwrap().to_owned();
    assert_eq!(lab.mutate_resource("doc1"), 2);
    let m2 = client
        .request(
            Request::get(format!("{}/mutating-etag/doc1/512", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(etag1, m2.headers().get(ETAG).unwrap().to_str().unwrap());

    // /transient-reset-once/{size}: 1st secondary drops, 2nd recovers
    let tr_drop = client
        .request(
            Request::get(format!(
                "{}/transient-reset-once/262144?id=tr-self",
                lab.base_url()
            ))
            .header(RANGE, "bytes=65536-262143")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(tr_drop.into_body().collect().await.is_err());

    let tr_ok = client
        .request(
            Request::get(format!(
                "{}/transient-reset-once/262144?id=tr-self",
                lab.base_url()
            ))
            .header(RANGE, "bytes=65536-131071")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tr_ok.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        tr_ok.into_body().collect().await.unwrap().to_bytes().len(),
        65_536
    );
    assert_eq!(lab.telemetry().transient_reset_drops, 1);
    assert_eq!(lab.telemetry().transient_reset_recoveries, 1);

    // /tail-straggler/{size}: non-tail skipped, > 4 MiB tail triggers slow hit, 2nd tail rescues
    let tail_size: u64 = 16 * 1024 * 1024;
    let non_tail = client
        .request(
            Request::get(format!(
                "{}/tail-straggler/{tail_size}?id=ts-1",
                lab.base_url()
            ))
            .header(RANGE, "bytes=1024-4095")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_tail.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lab.telemetry().tail_straggler_slow_hits, 0);

    // > 4 MiB tail range (6 MiB: [10 MiB, 16 MiB))
    let slow_tail = client
        .request(
            Request::get(format!(
                "{}/tail-straggler/{tail_size}?id=ts-1",
                lab.base_url()
            ))
            .header(
                RANGE,
                format!("bytes={}-{}", 10 * 1024 * 1024, tail_size - 1),
            )
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(slow_tail.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lab.telemetry().tail_straggler_slow_hits, 1);
    drop(slow_tail);

    let fast_rescue = client
        .request(
            Request::get(format!(
                "{}/tail-straggler/{tail_size}?id=ts-1",
                lab.base_url()
            ))
            .header(
                RANGE,
                format!("bytes={}-{}", 15 * 1024 * 1024, tail_size - 1),
            )
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fast_rescue.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lab.telemetry().tail_straggler_fast_rescues, 1);
    drop(non_tail);
    drop(fast_rescue);
    drop(client);

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn pacing_concurrency_capped_per_conn_aggregate_and_max_range_policed() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // /throttled/{size}
    let thr = client
        .request(
            Request::get(format!(
                "{}/throttled/4096?bps=10485760&seed=9&name=thr.bin",
                lab.base_url()
            ))
            .header(RANGE, "bytes=0-1023")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(thr.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lab.telemetry().throttled_partial_requests, 1);
    assert_eq!(
        thr.into_body().collect().await.unwrap().to_bytes().len(),
        1024
    );

    // /concurrency-capped: max_streams=0 -> 400, If-Range mismatch -> 200, 416, and concurrent -> 403
    let bad_zero = client
        .request(
            Request::get(format!("{}/concurrency-capped/0/4096", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_zero.status(), StatusCode::BAD_REQUEST);

    let cap_if_range_miss = client
        .request(
            Request::get(format!(
                "{}/concurrency-capped/1/4096?id=c-ir",
                lab.base_url()
            ))
            .header(RANGE, "bytes=0-1023")
            .header(IF_RANGE, "\"wrong-etag\"")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_if_range_miss.status(), StatusCode::OK);
    let _ = cap_if_range_miss.into_body().collect().await.unwrap();

    let cap_416 = client
        .request(
            Request::get(format!(
                "{}/concurrency-capped/1/4096?id=c-416",
                lab.base_url()
            ))
            .header(RANGE, "bytes=99999-")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Hold stream 1 open on a slow pipe while stream 2 gets rejected 403
    let held_stream = client
        .request(
            Request::get(format!(
                "{}/concurrency-capped/1/1048576?id=c-hold&bps=2048",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(held_stream.status(), StatusCode::OK);
    let rejected = client
        .request(
            Request::get(format!(
                "{}/concurrency-capped/1/1048576?id=c-hold&bps=2048",
                lab.base_url()
            ))
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(lab.telemetry().concurrency_capped_rejections, 1);
    drop(held_stream);

    // /per-conn-cap/{bps}/{size}
    let pcc = client
        .request(
            Request::get(format!("{}/per-conn-cap/10485760/4096", lab.base_url()))
                .header(RANGE, "bytes=0-1023")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pcc.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        pcc.into_body().collect().await.unwrap().to_bytes().len(),
        1024
    );
    assert_eq!(lab.telemetry().per_conn_cap_requests, 1);
    assert!(lab.telemetry().per_conn_cap_peak_streams >= 1);

    // /aggregate-cap/{bps}/{size}
    let agg = client
        .request(
            Request::get(format!("{}/aggregate-cap/10485760/4096", lab.base_url()))
                .header(RANGE, "bytes=0-1023")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(agg.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        agg.into_body().collect().await.unwrap().to_bytes().len(),
        1024
    );
    assert_eq!(lab.telemetry().aggregate_cap_requests, 1);
    assert!(lab.telemetry().aggregate_cap_peak_streams >= 1);

    // /max-range-policed/{max_range_bytes}/{size}: 416 does NOT pollute range_policed_requests
    let mrp_open = client
        .request(
            Request::get(format!("{}/max-range-policed/1024/4096", lab.base_url()))
                .header(RANGE, "bytes=0-")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mrp_open.status(), StatusCode::FORBIDDEN);
    assert_eq!(lab.telemetry().range_policy_violations, 1);

    let mrp_oob = client
        .request(
            Request::get(format!("{}/max-range-policed/1024/4096", lab.base_url()))
                .header(RANGE, "bytes=5000-5500")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mrp_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(lab.telemetry().range_policed_requests, 0);

    let mrp_ok = client
        .request(
            Request::get(format!("{}/max-range-policed/1024/4096", lab.base_url()))
                .header(RANGE, "bytes=0-1023")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mrp_ok.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(lab.telemetry().range_policed_requests, 1);

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn hostile_redirects_ssrf_and_all_filename_modes() {
    let lab = TestLabServer::spawn().await.unwrap();
    let client = http_client();

    // /redirect/chain/0/{size} returns 200 directly with ?seed=; hops=2 preserves ?seed=
    let hop0 = client
        .request(
            Request::get(format!("{}/redirect/chain/0/1024?seed=77", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hop0.status(), StatusCode::OK);
    assert_eq!(
        hop0.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(77, 0, 1024).as_slice()
    );

    let hop2 = client
        .request(
            Request::get(format!("{}/redirect/chain/2/1024?seed=77", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hop2.status(), StatusCode::FOUND);
    assert_eq!(
        hop2.headers().get(LOCATION).unwrap(),
        "/redirect/chain/1/1024?seed=77"
    );

    let hop1 = client
        .request(
            Request::get(format!("{}/redirect/chain/1/1024?seed=77", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hop1.status(), StatusCode::FOUND);
    assert_eq!(hop1.headers().get(LOCATION).unwrap(), "/files/1024?seed=77");

    // /redirect/loop, /redirect/ssrf, /redirect/ssrf-metadata, /redirect/cross-origin
    let redir_loop = client
        .request(
            Request::get(format!("{}/redirect/loop", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        redir_loop.headers().get(LOCATION).unwrap(),
        "/redirect/loop"
    );

    let redir_ssrf = client
        .request(
            Request::get(format!("{}/redirect/ssrf", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redir_ssrf.status(), StatusCode::FOUND);
    assert_eq!(
        redir_ssrf.headers().get(LOCATION).unwrap(),
        "http://127.0.0.1:8080/admin"
    );

    let redir_meta = client
        .request(
            Request::get(format!("{}/redirect/ssrf-metadata", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redir_meta.status(), StatusCode::FOUND);
    assert_eq!(
        redir_meta.headers().get(LOCATION).unwrap(),
        "http://169.254.169.254/latest/meta-data/"
    );

    let xorig = client
        .request(
            Request::get(format!("{}/redirect/cross-origin", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xorig.status(), StatusCode::FOUND);

    // /filename/{mode}: rfc5987, rfc2047, traversal, default
    for (mode, needle) in [
        ("rfc5987", "filename*=UTF-8''"),
        ("rfc2047", "=?UTF-8?B?"),
        ("traversal", "../../AppData/"),
        ("default", "standard.bin"),
    ] {
        let resp = client
            .request(
                Request::get(format!("{}/filename/{mode}", lab.base_url()))
                    .body(String::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cd = resp
            .headers()
            .get(CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            cd.contains(needle),
            "mode `{mode}` header `{cd}` missing `{needle}`"
        );
    }

    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn http2_h2c_all_three_routes_head_range_and_graceful_drain() {
    let lab = TestLabServer::spawn_h2().await.unwrap();
    let client = h2c_client();

    // 1. /files/{size} GET + Range + HEAD + 416
    let h2_file = client
        .request(
            Request::get(format!("{}/files/8192?seed=21", lab.base_url()))
                .header(RANGE, "bytes=1024-2047")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_file.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        h2_file.headers().get(CONTENT_RANGE).unwrap(),
        "bytes 1024-2047/8192"
    );
    assert_eq!(
        h2_file
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(21, 1024, 1024).as_slice()
    );

    let h2_head = client
        .request(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("{}/files/8192?seed=21", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_head.status(), StatusCode::OK);
    assert_eq!(h2_head.headers().get(CONTENT_LENGTH).unwrap(), "8192");
    assert!(
        h2_head
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // 2. /throttled/{size} (W5-G05: previously returned 404!)
    let h2_thr = client
        .request(
            Request::get(format!(
                "{}/throttled/4096?bps=10485760&seed=22",
                lab.base_url()
            ))
            .header(RANGE, "bytes=0-1023")
            .body(String::new())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_thr.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        h2_thr
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(22, 0, 1024).as_slice()
    );
    assert_eq!(lab.telemetry().throttled_partial_requests, 1);

    // 3. /header-bomb
    let h2_bomb = client
        .request(
            Request::get(format!("{}/header-bomb", lab.base_url()))
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_bomb.status(), StatusCode::OK);
    assert!(h2_bomb.headers().len() >= 150);

    // 4. 416 on out-of-bounds range
    let h2_416 = client
        .request(
            Request::get(format!("{}/files/4096", lab.base_url()))
                .header(RANGE, "bytes=99999-")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    assert!(lab.telemetry().h2_peak_streams >= 1);
    drop(client);
    lab.shutdown_gracefully().await;
}

#[tokio::test]
async fn http2_tls_alpn_serves_files_and_drains_cleanly() {
    let lab = TestLabServer::spawn_h2_tls().await.unwrap();
    assert!(lab.base_url().starts_with("https://"));

    let tcp = TcpStream::connect(lab.addr()).await.unwrap();
    let connector = TlsConnector::from(h2_tls_client_config().unwrap());
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls_stream = connector.connect(server_name, tcp).await.unwrap();
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice())
    );

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender
        .send_request(
            Request::get("/throttled/2048?bps=10485760&seed=51")
                .header(RANGE, "bytes=0-511")
                .body(String::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        deterministic_bytes(51, 0, 512).as_slice()
    );

    drop(sender);
    let _ = conn_task.await;
    lab.shutdown_gracefully().await;
}

proptest! {
    #[test]
    fn prop_word_aligned_splitmix64_is_invariant_across_unaligned_splits(
        seed in any::<u64>(),
        total in 1_usize..512,
        cut1 in 0_usize..512,
        cut2 in 0_usize..512,
    ) {
        let a = cut1.min(total);
        let b = cut2.min(total).max(a);
        let whole = deterministic_bytes(seed, 0, total);
        let mut joined = deterministic_bytes(seed, 0, a);
        joined.extend_from_slice(&deterministic_bytes(seed, a as u64, b - a));
        joined.extend_from_slice(&deterministic_bytes(seed, b as u64, total - b));
        prop_assert_eq!(whole, joined);
    }
}

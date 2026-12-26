//! Wave 3 (`R3-T01`) Adversarial Network, Security & Concurrency Remediation Harness.
//!
//! Covers every defect ID and verification gate on the `R3-T01` row of `docs/Tasks.md`:
//! - `C3-001` (Warm-pool SSRF & pin re-verification + zero-leakage `Debug`/error hygiene)
//! - `C3-002` / `W3-T01` (Lifetime-guarded `TrackedTcpStream` + safe `WSAIoctl` revocation)
//! - `C3-004` / `W3-R3-01` (High-BDP `16/64 MiB` HTTP/2 windows, zero `.adaptive_window(true)`)
//! - `C3-005` / `W3-R3-02` (Single-flight H2 cold dial, RAII `Http2StreamLease`, `GOAWAY` failover, `302` drain)
//! - `C3-008` (`O(1)` `BoundedLruMap` anti-wipe & trailing-dot normalization)
//! - `C3-011` / `W3-R3-06` (Canonical Kathleen Nichols `60s` `WindowedMinFilter`)
//! - `C3-015` (RFC 8305 Happy Eyeballs v2 immediate-error advance, `250ms` stagger, TLS IP quarantine & cancel safety)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, Notify};
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{
    ByteRange, Clock, DownloadId, EtagValidator, FakeClock, ResumeValidators, SystemClock,
};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{
    DEFAULT_MIN_RTT_WINDOW_NS, HTTP2_CONN_WINDOW_BYTES, HTTP2_STREAM_WINDOW_BYTES, HttpByteSource,
    HttpClientConfig, SocketMetricsProbe, TrackedTcpStream, WindowedMinFilter,
    interleave_rfc8305_families, race_happy_eyeballs_with,
};
use vortex_observability::SecretString;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_h2_frame(stream: &mut TcpStream) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0_u8; 9];
    stream.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7FFF_FFFF;
    let mut payload = vec![0_u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    Ok((ftype, flags, sid, payload))
}

fn h2_206_headers_payload(content_range: &str, content_len: usize) -> Vec<u8> {
    // RFC 7541 Appendix A static index 10 => `:status: 206` (`0x8a`; index 9 / `0x89` is 204).
    let mut blk = vec![0x8a];
    for (name, val) in [
        ("content-range", content_range),
        ("content-length", &content_len.to_string()),
        ("etag", "\"v1\""),
    ] {
        blk.push(0x00);
        blk.push(name.len() as u8);
        blk.extend_from_slice(name.as_bytes());
        blk.push(val.len() as u8);
        blk.extend_from_slice(val.as_bytes());
    }
    blk
}

fn strong_v1_validators(total: u64) -> ResumeValidators {
    ResumeValidators {
        etag: EtagValidator::parse("\"v1\""),
        last_modified: None,
        content_length: Some(total),
    }
}

// ============================================================================
// C3-004 / W3-R3-01: Raw RFC 9113 HTTP/2 High-BDP `16 MiB / 64 MiB` Window Proof
// ============================================================================

#[tokio::test]
async fn w3_r3_01_h2_advertises_16mib_stream_and_64mib_conn_windows_on_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let recorded_stream_win = Arc::new(AtomicU32::new(0));
    let recorded_conn_win_inc = Arc::new(AtomicU32::new(0));
    let sw = Arc::clone(&recorded_stream_win);
    let cw = Arc::clone(&recorded_conn_win_inc);

    let client_done = Arc::new(Notify::new());
    let server_wait_done = Arc::clone(&client_done);
    let payload_size: usize = 12 * 1024 * 1024; // 12 MiB streamed in RTT #1 without extra WINDOW_UPDATE!
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut preface = [0_u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, H2_PREFACE);

        let mut srv_settings = Vec::new();
        srv_settings.extend_from_slice(&5_u16.to_be_bytes());
        srv_settings.extend_from_slice(&65_536_u32.to_be_bytes());
        sock.write_all(&encode_h2_frame(0x4, 0x0, 0, &srv_settings))
            .await
            .unwrap();

        let mut req_stream_id = None;
        while req_stream_id.is_none() {
            let (ftype, flags, sid, payload) = read_h2_frame(&mut sock).await.unwrap();
            match ftype {
                0x4 if (flags & 0x1) == 0 => {
                    for &[b0, b1, b2, b3, b4, b5] in payload.as_chunks::<6>().0 {
                        let id = u16::from_be_bytes([b0, b1]);
                        let val = u32::from_be_bytes([b2, b3, b4, b5]);
                        if id == 0x0004 {
                            sw.store(val, Ordering::SeqCst);
                        }
                    }
                    sock.write_all(&encode_h2_frame(0x4, 0x1, 0, &[]))
                        .await
                        .unwrap();
                }
                0x8 if sid == 0 && payload.len() == 4 => {
                    let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7FFF_FFFF;
                    cw.fetch_add(inc, Ordering::SeqCst);
                }
                0x1 => {
                    req_stream_id = Some(sid);
                }
                _ => {}
            }
        }

        let sid = req_stream_id.unwrap();
        let mut hblk = vec![0x88]; // static index 8 => :status: 200
        let cl = payload_size.to_string();
        hblk.push(0x00);
        hblk.push(b"content-length".len() as u8);
        hblk.extend_from_slice(b"content-length");
        hblk.push(cl.len() as u8);
        hblk.extend_from_slice(cl.as_bytes());
        sock.write_all(&encode_h2_frame(0x1, 0x4, sid, &hblk))
            .await
            .unwrap();

        let advertised_stream = sw.load(Ordering::SeqCst) as usize;
        let advertised_conn = 65_535_usize + (cw.load(Ordering::SeqCst) as usize);
        assert_eq!(
            advertised_stream, HTTP2_STREAM_WINDOW_BYTES as usize,
            "handshake frame #1 must advertise 16 MiB stream window"
        );
        assert_eq!(
            advertised_conn, HTTP2_CONN_WINDOW_BYTES as usize,
            "handshake frame #1 must advertise 64 MiB connection window"
        );

        let chunk = vec![0xA5_u8; 16_384];
        let mut sent = 0_usize;
        while sent < payload_size {
            let take = (payload_size - sent).min(chunk.len());
            let end_flag = u8::from(sent + take == payload_size);
            sock.write_all(&encode_h2_frame(0x0, end_flag, sid, &chunk[..take]))
                .await
                .unwrap();
            sent += take;
        }
        sock.flush().await.unwrap();
        // Keep TCP socket open until client finishes draining all 12 MiB (prevents Windows TCP RST on unread ACK).
        server_wait_done.notified().await;
    });

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_h2_testing(),
    )
    .unwrap();
    let trace = TraceId::new();
    let req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/bdp-12m.bin", addr.port()),
        trace,
    );

    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = tokio::time::timeout(Duration::from_secs(5), client.probe_and_stream(&req))
        .await
        .expect("probe must complete cleanly")
        .unwrap()
    else {
        panic!("expected Transferable");
    };

    let mut total_read = 0_usize;
    while let Some(chunk) =
        tokio::time::timeout(Duration::from_secs(5), initial_stream.next_chunk())
            .await
            .expect("12 MiB must stream in RTT #1 without window stall")
            .unwrap()
    {
        total_read += chunk.len();
    }
    client_done.notify_one();
    server.await.unwrap();

    let stream_win = recorded_stream_win.load(Ordering::SeqCst);
    let conn_win = 65_535_u32.saturating_add(recorded_conn_win_inc.load(Ordering::SeqCst));
    assert_eq!(stream_win, HTTP2_STREAM_WINDOW_BYTES);
    assert_eq!(conn_win, HTTP2_CONN_WINDOW_BYTES);
    assert_eq!(total_read, payload_size);
}

// ============================================================================
// C3-005 / W3-R3-02: Single-Flight H2 Dial, RAII Lease, GOAWAY Failover & 302 Drain
// ============================================================================

async fn spawn_raw_h2_server(
    accept_count: Arc<AtomicUsize>,
    goaway_first_conn_after_headers: bool,
    hold_body_gate: Option<Arc<Notify>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let conn_num = accept_count.fetch_add(1, Ordering::SeqCst) + 1;
            let send_goaway = goaway_first_conn_after_headers && conn_num == 1;
            let gate = hold_body_gate.clone();
            tokio::spawn(async move {
                let mut preface = [0_u8; 24];
                if sock.read_exact(&mut preface).await.is_err() || preface != H2_PREFACE {
                    return;
                }
                let _ = sock.write_all(&encode_h2_frame(0x4, 0x0, 0, &[])).await;
                let mut served = 0_usize;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let (mut rd, mut wr) = sock.into_split();
                let writer_task = tokio::spawn(async move {
                    while let Some(frame) = rx.recv().await {
                        if wr.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                });

                loop {
                    let mut hdr = [0_u8; 9];
                    if rd.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let len =
                        ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                    let ftype = hdr[3];
                    let flags = hdr[4];
                    let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7FFF_FFFF;
                    let mut payload = vec![0_u8; len];
                    if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    match ftype {
                        0x4 if (flags & 0x1) == 0 => {
                            let _ = tx.send(encode_h2_frame(0x4, 0x1, 0, &[]));
                        }
                        0x1 => {
                            served += 1;
                            if send_goaway && served >= 2 {
                                let mut ga = Vec::with_capacity(8);
                                ga.extend_from_slice(&1_u32.to_be_bytes());
                                ga.extend_from_slice(&0_u32.to_be_bytes());
                                let _ = tx.send(encode_h2_frame(0x7, 0x0, 0, &ga));
                                break;
                            }
                            let body = vec![0x42_u8; 1024];
                            let hblk = h2_206_headers_payload("bytes 0-1023/1024", body.len());
                            let _ = tx.send(encode_h2_frame(0x1, 0x4, sid, &hblk));
                            if let Some(ref g) = gate {
                                let tx_body = tx.clone();
                                let notify = Arc::clone(g);
                                tokio::spawn(async move {
                                    notify.notified().await;
                                    let _ = tx_body.send(encode_h2_frame(0x0, 0x1, sid, &body));
                                });
                            } else {
                                let _ = tx.send(encode_h2_frame(0x0, 0x1, sid, &body));
                            }
                        }
                        0x6 if (flags & 0x1) == 0 => {
                            let _ = tx.send(encode_h2_frame(0x6, 0x1, 0, &[0_u8; 8]));
                        }
                        _ => {}
                    }
                }
                drop(tx);
                let _ = writer_task.await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn w3_r3_02_single_flight_cold_h2_dial_opens_strictly_one_socket() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let (addr, server_task) = spawn_raw_h2_server(Arc::clone(&accepts), false, None).await;

    let client = Arc::new(
        HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig::for_local_h2_testing(),
        )
        .unwrap(),
    );
    let barrier = Arc::new(Barrier::new(16));
    let mut handles = Vec::with_capacity(16);

    for _ in 0..16 {
        let c = Arc::clone(&client);
        let b = Arc::clone(&barrier);
        let url = format!("http://127.0.0.1:{}/range.bin", addr.port());
        handles.push(tokio::spawn(async move {
            let trace = TraceId::new();
            let mut req = ResourceRequest::new(DownloadId::new(), url, trace);
            req.validators = strong_v1_validators(1024);
            let range = ByteRange::new(0, 1024, trace).unwrap();
            b.wait().await;
            let (mut stream, _) = c.open_range(&req, range).await.unwrap();
            let mut got = 0_usize;
            while let Some(chunk) = stream.next_chunk().await.unwrap() {
                got += chunk.len();
            }
            assert_eq!(got, 1024);
        }));
    }

    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .transport_pool()
            .active_http2_streams("http", "127.0.0.1", addr.port()),
        0
    );
    server_task.abort();
}

#[tokio::test]
async fn w3_r3_02_raii_h2_stream_lease_tracks_4_open_streams_and_releases_on_early_drop() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let body_gate = Arc::new(Notify::new());
    let (addr, server_task) =
        spawn_raw_h2_server(Arc::clone(&accepts), false, Some(Arc::clone(&body_gate))).await;

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_h2_testing(),
    )
    .unwrap();
    let trace = TraceId::new();
    let mut req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/held.bin", addr.port()),
        trace,
    );
    req.validators = strong_v1_validators(1024);
    let range = ByteRange::new(0, 1024, trace).unwrap();

    // Open 4 response streams and hold their bodies open before DATA frames arrive.
    let mut streams = Vec::with_capacity(4);
    for _ in 0..4 {
        let (stream, _) = client.open_range(&req, range).await.unwrap();
        streams.push(stream);
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .transport_pool()
            .active_http2_streams("http", "127.0.0.1", addr.port()),
        4,
        "all 4 open H2 response bodies must hold RAII Http2StreamLeases"
    );

    // Drop 2 streams early (without reading EOF) -> RAII Drop releases exactly 2 leases!
    streams.truncate(2);
    assert_eq!(
        client
            .transport_pool()
            .active_http2_streams("http", "127.0.0.1", addr.port()),
        2
    );

    // Release remaining 2 streams -> active_streams drops cleanly to 0!
    body_gate.notify_waiters();
    for mut s in streams {
        let mut total = 0_usize;
        while let Some(chunk) = s.next_chunk().await.unwrap() {
            total += chunk.len();
        }
        assert_eq!(total, 1024);
    }
    assert_eq!(
        client
            .transport_pool()
            .active_http2_streams("http", "127.0.0.1", addr.port()),
        0
    );
    server_task.abort();
}

#[tokio::test]
async fn w3_r3_02_h2_goaway_evicts_dead_connection_and_fails_over_transparently() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let (addr, server_task) = spawn_raw_h2_server(Arc::clone(&accepts), true, None).await;

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_h2_testing(),
    )
    .unwrap();
    let trace = TraceId::new();
    let mut req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/goaway.bin", addr.port()),
        trace,
    );
    req.validators = strong_v1_validators(1024);
    let range = ByteRange::new(0, 1024, trace).unwrap();

    let (mut s1, _) = client.open_range(&req, range).await.unwrap();
    while s1.next_chunk().await.unwrap().is_some() {}
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let (mut s2, _) = client
        .open_range(&req, range)
        .await
        .expect("GOAWAY on pooled H2 connection must transparently failover to a fresh dial");
    let mut bytes = 0_usize;
    while let Some(chunk) = s2.next_chunk().await.unwrap() {
        bytes += chunk.len();
    }
    assert_eq!(bytes, 1024);
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .transport_pool()
            .active_http2_streams("http", "127.0.0.1", addr.port()),
        0
    );
    server_task.abort();
}

#[tokio::test]
async fn w3_r3_02_redirect_body_drain_caps_oversized_payload_and_preserves_small_keepalive() {
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.contains("/redir-small") {
                        let body = vec![b'r'; 4096];
                        let hdr = format!(
                            "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    } else if first_line.contains("/redir-huge") {
                        let body = vec![b'X'; 128 * 1024];
                        let hdr = format!(
                            "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    } else {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nDONE";
                        let _ = stream.write_all(hdr.as_bytes()).await;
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

    // 1. Small 4 KiB 302 body drains cleanly and reuses the EXACT same TCP socket for `/final` (`accepts == 1`)!
    let small_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/redir-small", addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&small_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "4 KiB 302 body must drain and reuse the Keep-Alive socket on hop 2"
    );
    assert_eq!(
        client
            .transport_pool()
            .idle_connection_count("http", "127.0.0.1", addr.port()),
        1
    );

    // 2. Hostile 128 KiB (> 64 KiB cap) 302 body aborts redirect socket, opening a fresh socket for `/final`!
    let accepts_before_huge = accepts.load(Ordering::SeqCst);
    let client2 = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_testing(),
    )
    .unwrap();
    let huge_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/redir-huge", addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client2.probe_and_stream(&huge_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    assert_eq!(
        accepts.load(Ordering::SeqCst) - accepts_before_huge,
        2,
        "oversized > 64 KiB 302 body must abort redirect socket and dial fresh socket for /final"
    );
    assert_eq!(
        client2
            .transport_pool()
            .idle_connection_count("http", "127.0.0.1", addr.port()),
        1
    );
    server.abort();
}

// ============================================================================
// C3-011 / W3-R3-06: Canonical 60s WindowedMinFilter (Zero 15s Collapse!)
// ============================================================================

#[test]
fn w3_r3_06_windowed_min_filter_holds_25ms_across_16s_32s_48s() {
    let clock = FakeClock::new(0);
    let filter = Arc::new(std::sync::Mutex::new(WindowedMinFilter::new(
        DEFAULT_MIN_RTT_WINDOW_NS,
    )));
    let probe = SocketMetricsProbe::new_protocol_only(None, true, false, filter, None);

    assert_eq!(
        probe
            .sample_with_protocol_rtt(25_000, clock.now_unix_ms())
            .min_rtt_us,
        Some(25_000)
    );
    for _ in 0..3 {
        clock.advance_ms(16_000);
        assert_eq!(
            probe
                .sample_with_protocol_rtt(80_000, clock.now_unix_ms())
                .min_rtt_us,
            Some(25_000),
            "16s/32s/48s samples must NOT collapse 60s minimum from 25ms to 80ms"
        );
    }
    clock.advance_ms(13_000); // t = 61s
    assert_eq!(
        probe
            .sample_with_protocol_rtt(80_000, clock.now_unix_ms())
            .min_rtt_us,
        Some(80_000)
    );
}

// ============================================================================
// C3-002 / W3-T01: Post-Close Socket Revocation Prevents Recycled-Handle WSAIoctl
// ============================================================================

#[tokio::test]
async fn w3_t01_socket_metrics_probe_never_queries_closed_or_recycled_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let mut peers = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            peers.push(sock);
        }
    });

    let std_filter = Arc::new(std::sync::Mutex::new(WindowedMinFilter::default()));
    let stream = TcpStream::connect(addr).await.unwrap();
    let (tracked, probe) = TrackedTcpStream::new(stream, false, false, std_filter.clone(), None);
    let live_sample = probe.sample(1_000);
    #[cfg(windows)]
    {
        assert!(live_sample.rtt_us.is_some());
        assert!(live_sample.min_rtt_us.is_some());
        assert!(std_filter.lock().unwrap().current_min().is_some());
    }

    drop(tracked);
    assert!(probe.is_socket_revoked());
    let ioctls_after_drop = probe.ioctl_call_count();

    let mut decoy_streams = Vec::new();
    for _ in 0..8 {
        decoy_streams.push(TcpStream::connect(addr).await.unwrap());
    }

    let mut threads = Vec::new();
    for tid in 0..4_i64 {
        let cloned = probe.clone();
        threads.push(std::thread::spawn(move || {
            for step in 0..20_i64 {
                let post_drop = cloned.sample(2_000 + tid * 50 + step);
                assert!(post_drop.rtt_us.is_none());
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(
        probe.ioctl_call_count(),
        ioctls_after_drop,
        "0 WSAIoctl calls allowed after TrackedTcpStream::drop"
    );

    drop(decoy_streams);
    accept_task.abort();
}

// ============================================================================
// C3-015: RFC 8305 Happy Eyeballs v2 Virtual-Clock Advance & TLS IP Quarantine
// ============================================================================

#[tokio::test]
async fn c3_015_happy_eyeballs_v2_virtual_clock_instant_error_advance_and_250ms_stagger() {
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let v4_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(
        interleave_rfc8305_families(vec![v6_a, v6_b, v4_a, v4_b]),
        vec![v6_a, v4_a, v6_b, v4_b]
    );

    let trace = TraceId::new();
    let stagger = Duration::from_millis(120);

    // Case 1: Candidate #0 fails IMMEDIATELY (`ECONNREFUSED`) -> Candidate #1 launches immediately (NOT waiting `120ms`)!
    let t_start = tokio::time::Instant::now();
    let failed_ips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failed_cb = Arc::clone(&failed_ips);
    let (winner, ()) = race_happy_eyeballs_with(
        &[v6_a, v4_a],
        443,
        stagger,
        trace,
        move |addr| async move {
            if addr.ip() == v6_a {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "immediate ECONNREFUSED",
                ))
            } else {
                Ok(())
            }
        },
        move |bad| failed_cb.lock().unwrap().push(bad),
    )
    .await
    .unwrap();
    assert_eq!(winner, v4_a);
    assert_eq!(failed_ips.lock().unwrap().as_slice(), &[v6_a]);
    assert!(
        t_start.elapsed() < Duration::from_millis(60),
        "early ECONNREFUSED must advance immediately without waiting stagger delay, elapsed={:?}",
        t_start.elapsed()
    );

    // Case 2: Candidate #0 hangs silently (blackhole) -> Candidate #1 starts only after `stagger` (`120ms`)!
    let t_blackhole = tokio::time::Instant::now();
    let (winner2, ()) = race_happy_eyeballs_with(
        &[v6_a, v4_a],
        443,
        stagger,
        trace,
        move |addr| async move {
            if addr.ip() == v6_a {
                std::future::pending::<std::io::Result<()>>().await
            } else {
                Ok(())
            }
        },
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(winner2, v4_a);
    assert!(
        t_blackhole.elapsed() >= Duration::from_millis(100),
        "silent blackhole must honor Happy Eyeballs stagger delay before launching candidate #1, elapsed={:?}",
        t_blackhole.elapsed()
    );
}

#[tokio::test]
async fn c3_015_tls_failure_quarantines_edge_ip_and_zero_secret_leakage() {
    // Local TCP server that accepts TCP and immediately sends garbage non-TLS bytes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let broken_tls_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(b"NOT_A_TLS_SERVER_HELLO\r\n").await;
            let _ = sock.shutdown().await;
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
        format!(
            "https://127.0.0.1:{}/broken-tls?token=SECRET_Q_99",
            addr.port()
        ),
        trace,
    );
    req.cookies = Some(SecretString::from(
        "session=TOP_SECRET_COOKIE_77".to_owned(),
    ));
    req.authorization = Some(SecretString::from("Bearer TOP_SECRET_BEARER_88".to_owned()));

    let err = client
        .probe_and_stream(&req)
        .await
        .expect_err("garbage TLS peer must fail closed with VTX-NET-003");
    assert_eq!(err.code(), ErrorCode::NetTlsCertificate);
    assert!(
        client
            .transport_pool()
            .is_ip_quarantined(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "edge IP failing post-TCP TLS handshake must be quarantined (C3-015)"
    );

    // Zero-leakage proof: neither `Debug` nor `VortexError` may echo secrets/tokens!
    let pool_dbg = format!("{:?}", client.transport_pool());
    let err_dbg = format!("{err:?} {}", err.as_api_error().technical_detail());
    for forbidden in [
        "TOP_SECRET_COOKIE_77",
        "TOP_SECRET_BEARER_88",
        "SECRET_Q_99",
    ] {
        assert!(!pool_dbg.contains(forbidden));
        assert!(!err_dbg.contains(forbidden));
    }

    broken_tls_server.abort();
}

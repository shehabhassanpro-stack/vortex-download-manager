//! `C3-001` (`BP01 §2.5`, `BP01 §4.3`) — Warm-Pool Peer-IP SSRF & Pin Isolation Tests.
//!
//! Verifies that checking out a pooled HTTP/1.1 or HTTP/2 connection enforces identical
//! `is_forbidden_ssrf_ip(peer_ip)` and `public_pinned_hosts` checks as a cold TCP dial.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vortex_application::{ByteSource, ProbeOutcome, ResourceRequest};
use vortex_domain::{DownloadId, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_net::{HttpByteSource, HttpClientConfig};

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

async fn read_h2_frame(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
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

async fn spawn_admin_server(
    admin_hits: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&admin_hits);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let body: &[u8] = if first_line.contains("/admin") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        b"TOP_SECRET_ADMIN"
                    } else {
                        b"WARM_OK"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err()
                        || stream.write_all(body).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_h2_admin_server(
    stream_hits: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&stream_hits);
            tokio::spawn(async move {
                let mut preface = [0_u8; 24];
                if sock.read_exact(&mut preface).await.is_err() || preface != H2_PREFACE {
                    return;
                }
                let _ = sock.write_all(&encode_h2_frame(0x4, 0x0, 0, &[])).await;
                loop {
                    let Ok((ftype, flags, sid, _payload)) = read_h2_frame(&mut sock).await else {
                        break;
                    };
                    match ftype {
                        0x4 if (flags & 0x1) == 0 => {
                            let _ = sock.write_all(&encode_h2_frame(0x4, 0x1, 0, &[])).await;
                        }
                        0x1 => {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let body = b"H2_OK";
                            let mut hblk = vec![0x88]; // :status: 200
                            let cl = body.len().to_string();
                            hblk.push(0x00);
                            hblk.push(b"content-length".len() as u8);
                            hblk.extend_from_slice(b"content-length");
                            hblk.push(cl.len() as u8);
                            hblk.extend_from_slice(cl.as_bytes());
                            let _ = sock.write_all(&encode_h2_frame(0x1, 0x4, sid, &hblk)).await;
                            let _ = sock.write_all(&encode_h2_frame(0x0, 0x1, sid, body)).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_redirect_server(
    target_url: String,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let loc = target_url.clone();
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_h2_redirect_server(
    target_url: String,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let loc = target_url.clone();
            tokio::spawn(async move {
                let mut preface = [0_u8; 24];
                if sock.read_exact(&mut preface).await.is_err() || preface != H2_PREFACE {
                    return;
                }
                let _ = sock.write_all(&encode_h2_frame(0x4, 0x0, 0, &[])).await;
                loop {
                    let Ok((ftype, flags, sid, _)) = read_h2_frame(&mut sock).await else {
                        break;
                    };
                    match ftype {
                        0x4 if (flags & 0x1) == 0 => {
                            let _ = sock.write_all(&encode_h2_frame(0x4, 0x1, 0, &[])).await;
                        }
                        0x1 => {
                            // `:status: 302` literal + `location` header
                            let mut hblk = Vec::new();
                            for (name, val) in [(":status", "302"), ("location", loc.as_str())] {
                                hblk.push(0x00);
                                hblk.push(name.len() as u8);
                                hblk.extend_from_slice(name.as_bytes());
                                hblk.push(val.len() as u8);
                                hblk.extend_from_slice(val.as_bytes());
                            }
                            let _ = sock.write_all(&encode_h2_frame(0x1, 0x5, sid, &hblk)).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn cross_origin_redirect_never_reuses_warm_private_pooled_connection() {
    let admin_hits = Arc::new(AtomicUsize::new(0));
    let (admin_addr, admin_task) = spawn_admin_server(Arc::clone(&admin_hits)).await;
    let admin_target = format!("http://127.0.0.1:{}/admin", admin_addr.port());
    let (redir_addr, redir_task) = spawn_redirect_server(admin_target).await;

    let clock = Arc::new(SystemClock::new());
    let client = HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap();
    let trace = TraceId::new();

    let warm_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/warm", admin_addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&warm_req).await.unwrap()
    else {
        panic!("expected Transferable warm response");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    assert_eq!(
        client
            .transport_pool()
            .idle_connection_count("http", "127.0.0.1", admin_addr.port()),
        1
    );

    let redir_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/dl", redir_addr.port()),
        trace,
    );
    let err = client.probe_and_stream(&redir_req).await.expect_err(
        "cross-origin redirect to private IP must fail closed even with a warm pooled socket",
    );
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    admin_task.abort();
    redir_task.abort();
}

#[tokio::test]
async fn post_warm_public_pin_blocks_reusing_existing_private_pooled_socket() {
    let admin_hits = Arc::new(AtomicUsize::new(0));
    let (admin_addr, admin_task) = spawn_admin_server(Arc::clone(&admin_hits)).await;
    let clock = Arc::new(SystemClock::new());
    let client = HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap();
    let trace = TraceId::new();

    let warm_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/warm", admin_addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&warm_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    assert_eq!(
        client
            .transport_pool()
            .idle_connection_count("http", "127.0.0.1", admin_addr.port()),
        1
    );

    client
        .transport_pool()
        .pin_host_as_public_for_test("127.0.0.1");
    let admin_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/admin", admin_addr.port()),
        trace,
    );
    let err = client
        .probe_and_stream(&admin_req)
        .await
        .expect_err("public-pinned host must never reuse a warm private socket");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    admin_task.abort();
}

#[tokio::test]
async fn cross_origin_redirect_and_public_pin_never_reuse_warm_private_h2_connection() {
    let h2_hits = Arc::new(AtomicUsize::new(0));
    let (admin_addr, admin_task) = spawn_h2_admin_server(Arc::clone(&h2_hits)).await;
    let admin_target = format!("http://127.0.0.1:{}/admin", admin_addr.port());
    let (redir_addr, redir_task) = spawn_h2_redirect_server(admin_target).await;

    let client = HttpByteSource::new(
        Arc::new(SystemClock::new()),
        HttpClientConfig::for_local_h2_testing(),
    )
    .unwrap();
    let trace = TraceId::new();

    // 1. Establish warm pooled H2 socket to `127.0.0.1:<admin_port>`.
    let warm_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/warm", admin_addr.port()),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = client.probe_and_stream(&warm_req).await.unwrap()
    else {
        panic!("expected Transferable H2 response");
    };
    while initial_stream.next_chunk().await.unwrap().is_some() {}
    assert_eq!(h2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        client
            .transport_pool()
            .idle_connection_count("http", "127.0.0.1", admin_addr.port()),
        1
    );

    // 2. Cross-origin H2 302 redirect to `127.0.0.1:<admin_port>/admin` MUST fail closed!
    let redir_req = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/dl", redir_addr.port()),
        trace,
    );
    let err = client
        .probe_and_stream(&redir_req)
        .await
        .expect_err("cross-origin redirect must never reuse warm private H2 socket");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(h2_hits.load(Ordering::SeqCst), 1);

    // 3. Pinning `127.0.0.1` as public MUST evict & reject the warm private H2 socket!
    client
        .transport_pool()
        .pin_host_as_public_for_test("127.0.0.1");
    let direct_after_pin = ResourceRequest::new(
        DownloadId::new(),
        format!("http://127.0.0.1:{}/admin", admin_addr.port()),
        trace,
    );
    let pin_err = client
        .probe_and_stream(&direct_after_pin)
        .await
        .expect_err("public-pinned host must evict and reject warm private H2 socket");
    assert_eq!(pin_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(h2_hits.load(Ordering::SeqCst), 1);

    admin_task.abort();
    redir_task.abort();
}

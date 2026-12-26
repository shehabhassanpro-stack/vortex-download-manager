//! Shared deterministic mock FTP/FTPS test server & loopback Ed25519 TLS fixture (`R3-T03`).
//!
//! Test-only ephemeral loopback (`127.0.0.1` / `localhost`) X.509 v3 CA + leaf certificate chain
//! used solely for in-process `rustls::ServerConfig` / `rustls::ClientConfig` verification.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::struct_excessive_bools
)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerSessionMemoryCache;
use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

/// Test-only loopback Root CA DER (Ed25519, valid 2025-2099, never used in production).
const TEST_CA_CERT_DER_B64: &str = "MIIBLDCB36ADAgECAgVWVFgAATAFBgMrZXAwKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWxob3N0IFRlc3QgUm9vdCBDQTAeFw0yNTAxMDEwMDAwMDBaFw0yMDk5MTIzMTAwMDAwMFowKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWxob3N0IFRlc3QgUm9vdCBDQTAqMAUGAytlcAMhANbSqaZi5NpBvSUcHSYD0l5UAg1ExTWvB64wAIJc8dBroyYwJDAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAFBgMrZXADQQAJDfmDav8gczl7WbA3zZE6TKm6GcPTuRfCF/ddEfG1ISOMZ+2ER+pGWiclnhMlNWugUUhn/hcWzu7Cd3CU1kAA";

/// Wait — keep exact verified DER bytes generated for CA + Leaf + Key!
const CA_DER_B64: &str = "MIIBLDCB36ADAgECAgVWVFgAATAFBgMrZXAwKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWwgVGVzdCBSb290IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIwOTkxMjMxMDAwMDAwWjApMScwJQYDVQQDDB5Wb3J0ZXggRlRQUyBMb2NhbCBUZXN0IFJvb3QgQ0EwKjAFBgMrZXADIQDW0qmmYuTaQb0lHB0mA9JeVAINRMU1rweuMACCXPHQa6MmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAYYwBQYDK2VwA0EACQ35g2r/IHM5e1mwN82ROkypuhnD07kXwhf3XRHxtSEjjGfthEfqRloXJZ5oTJU1roFFIZ/4XFs7uwndwlNZAA==";

const LEAF_DER_B64: &str = "MIIBQjCB9aADAgECAgVWVFgAAjAFBgMrZXAwKTEnMCUGA1UEAwweVm9ydGV4IEZUUFMgTG9jYWwgVGVzdCBSb290IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIwOTkxMjMxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQAdVv135XxDing42z707Qv22AJB0H37TORHngwH4U5VF6NRME8wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAUGAytlcANBABVQkrwZkd02Hz8dYrN+ZCxzxk0e5gGRyRP7FzV/C/0KW+VlMny3kNApIpLj2wPiS73w8XzA53a70UhcAZ6L3wc=";

const LEAF_KEY_PKCS8_DER_B64: &str =
    "MC4CAQAwBQYDK2VwBCIEIM76Xj0xXLudnpVVNOwsGDQGs50Mf6e47nPwkNuEoOcK";

/// Builds matching `rustls` server & client configs trusting the loopback test CA (`127.0.0.1` / `localhost`).
pub fn build_test_tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let _ = TEST_CA_CERT_DER_B64;
    let ca_der = BASE64.decode(CA_DER_B64).unwrap();
    let leaf_der = BASE64.decode(LEAF_DER_B64).unwrap();
    let key_der = BASE64.decode(LEAF_KEY_PKCS8_DER_B64).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(leaf_der),
                CertificateDer::from(ca_der.clone()),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    server_cfg.session_storage = ServerSessionMemoryCache::new(64);
    server_cfg.send_tls13_tickets = 4;

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerTlsMode {
    Plain,
    ExplicitAuthTls,
    ImplicitTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionFault {
    None,
    /// Send `426 Transfer aborted: disk read error` after streaming all bytes.
    Abort426AfterData,
    /// Send `452 Insufficient storage space` after streaming all bytes.
    DiskFull452AfterData,
    /// Append `extra_bytes` beyond the `SIZE`-reported payload (`TH-27` over-delivery).
    OverDeliverBytes(usize),
    /// Drop the underlying TCP socket abruptly without sending TLS `close_notify`.
    AbruptCloseWithoutTlsCloseNotify,
}

#[derive(Clone)]
pub struct TestFtpFile {
    pub data: Arc<Vec<u8>>,
    pub mdtm: String,
    pub reported_size_override: Option<u64>,
}

#[derive(Clone)]
pub struct TestFtpServerState {
    pub files: Arc<Mutex<BTreeMap<String, TestFtpFile>>>,
    pub tls_mode: ServerTlsMode,
    pub require_tls_resumption: bool,
    /// When `true`, the server completes data-socket TLS `accept()` BEFORE sending `150`,
    /// reproducing servers that deadlock naive sequential clients (`C3-020`).
    pub accept_data_tls_before_150: bool,
    pub support_epsv: bool,
    pub support_size: bool,
    pub support_cwd: bool,
    pub multiline_epsv: bool,
    pub pasv_extra_parens: bool,
    pub completion_fault: CompletionFault,
    pub chunk_delay: Option<Duration>,
    pub data_tls_barrier: Option<Arc<tokio::sync::Barrier>>,
    pub commands_seen: Arc<Mutex<Vec<String>>>,
    pub login_count: Arc<AtomicUsize>,
    pub epsv_count: Arc<AtomicUsize>,
    pub pasv_count: Arc<AtomicUsize>,
    pub noop_count: Arc<AtomicUsize>,
    pub abor_count: Arc<AtomicUsize>,
    pub quit_count: Arc<AtomicUsize>,
    pub retr_count: Arc<AtomicUsize>,
    pub rest_nonzero_count: Arc<AtomicUsize>,
    pub resumed_data_handshakes: Arc<AtomicUsize>,
    pub non_resumed_rejections_522: Arc<AtomicUsize>,
}

impl Default for TestFtpServerState {
    fn default() -> Self {
        Self {
            files: Arc::new(Mutex::new(BTreeMap::new())),
            tls_mode: ServerTlsMode::Plain,
            require_tls_resumption: false,
            accept_data_tls_before_150: false,
            support_epsv: true,
            support_size: true,
            support_cwd: true,
            multiline_epsv: false,
            pasv_extra_parens: false,
            completion_fault: CompletionFault::None,
            chunk_delay: None,
            data_tls_barrier: None,
            commands_seen: Arc::new(Mutex::new(Vec::new())),
            login_count: Arc::new(AtomicUsize::new(0)),
            epsv_count: Arc::new(AtomicUsize::new(0)),
            pasv_count: Arc::new(AtomicUsize::new(0)),
            noop_count: Arc::new(AtomicUsize::new(0)),
            abor_count: Arc::new(AtomicUsize::new(0)),
            quit_count: Arc::new(AtomicUsize::new(0)),
            retr_count: Arc::new(AtomicUsize::new(0)),
            rest_nonzero_count: Arc::new(AtomicUsize::new(0)),
            resumed_data_handshakes: Arc::new(AtomicUsize::new(0)),
            non_resumed_rejections_522: Arc::new(AtomicUsize::new(0)),
        }
    }
}

pub struct TestFtpServer {
    pub addr: SocketAddr,
    pub state: TestFtpServerState,
    cancel: CancellationToken,
}

impl TestFtpServer {
    pub async fn spawn(state: TestFtpServerState, server_tls: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv_cancel = cancel.clone();
        let srv_state = state.clone();
        let acceptor = server_tls.map(TlsAcceptor::from);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = srv_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let st = srv_state.clone();
                        let acc = acceptor.clone();
                        let cc = srv_cancel.child_token();
                        tokio::spawn(handle_conn(stream, st, acc, cc));
                    }
                }
            }
        });

        Self {
            addr,
            state,
            cancel,
        }
    }

    pub fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://127.0.0.1:{}{path}", self.addr.port())
    }
}

impl Drop for TestFtpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

enum SrvStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SrvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SrvStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn write_line(reader: &mut BufReader<SrvStream>, line: &str) -> std::io::Result<()> {
    let inner = reader.get_mut();
    inner.write_all(line.as_bytes()).await?;
    inner.write_all(b"\r\n").await?;
    inner.flush().await
}

async fn handle_conn(
    tcp: TcpStream,
    state: TestFtpServerState,
    acceptor: Option<TlsAcceptor>,
    cancel: CancellationToken,
) {
    let stream = match state.tls_mode {
        ServerTlsMode::ImplicitTls => {
            let Some(ref acc) = acceptor else { return };
            let Ok(tls) = acc.accept(tcp).await else {
                return;
            };
            SrvStream::Tls(Box::new(tls))
        }
        ServerTlsMode::Plain | ServerTlsMode::ExplicitAuthTls => SrvStream::Plain(tcp),
    };

    let mut reader = BufReader::new(stream);
    if write_line(&mut reader, "220 Vortex FTPS Test Server Ready")
        .await
        .is_err()
    {
        return;
    }

    let mut cwd_parts: Vec<String> = Vec::new();
    let mut rest_offset: u64 = 0;
    let mut prot_p = false;
    let mut data_listener: Option<TcpListener> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            r = reader.read_line(&mut line) => r,
        };
        let Ok(n) = read_res else { return };
        if n == 0 {
            return;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        state.commands_seen.lock().unwrap().push(trimmed.to_owned());

        let (cmd_raw, arg) = trimmed
            .split_once(' ')
            .map_or((trimmed, ""), |(c, a)| (c, a));
        let cmd = cmd_raw.to_ascii_uppercase();

        let reply_res = match cmd.as_str() {
            "AUTH" if arg.eq_ignore_ascii_case("TLS") => {
                if state.tls_mode == ServerTlsMode::ExplicitAuthTls {
                    if write_line(&mut reader, "234 Proceed with TLS negotiation")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Some(ref acc) = acceptor else { return };
                    let SrvStream::Plain(raw_tcp) = reader.into_inner() else {
                        return;
                    };
                    let Ok(tls) = acc.accept(raw_tcp).await else {
                        return;
                    };
                    reader = BufReader::new(SrvStream::Tls(Box::new(tls)));
                    Ok(())
                } else {
                    write_line(&mut reader, "502 AUTH TLS disabled").await
                }
            }
            "USER" => write_line(&mut reader, "331 Password required").await,
            "PASS" => {
                state.login_count.fetch_add(1, Ordering::Relaxed);
                write_line(&mut reader, "230 Logged in").await
            }
            "PBSZ" => write_line(&mut reader, "200 PBSZ=0").await,
            "PROT" => {
                prot_p = arg.eq_ignore_ascii_case("P");
                write_line(&mut reader, "200 Protection level set").await
            }
            "TYPE" => write_line(&mut reader, "200 Binary mode").await,
            "NOOP" => {
                state.noop_count.fetch_add(1, Ordering::Relaxed);
                write_line(&mut reader, "200 NOOP ok").await
            }
            "CWD" => {
                if !state.support_cwd {
                    write_line(&mut reader, "502 CWD disabled").await
                } else if arg == "/" {
                    cwd_parts.clear();
                    write_line(&mut reader, "250 Directory changed to /").await
                } else {
                    cwd_parts.push(arg.to_owned());
                    write_line(&mut reader, "250 Directory changed").await
                }
            }
            "SIZE" => {
                if state.support_size {
                    let key = resolve_key(&cwd_parts, arg);
                    let size_opt = state.files.lock().unwrap().get(&key).map(|f| {
                        f.reported_size_override
                            .unwrap_or_else(|| f.data.len() as u64)
                    });
                    match size_opt {
                        Some(sz) => write_line(&mut reader, &format!("213 {sz}")).await,
                        None => write_line(&mut reader, "550 File not found").await,
                    }
                } else {
                    write_line(&mut reader, "502 SIZE unsupported").await
                }
            }
            "MDTM" => {
                let key = resolve_key(&cwd_parts, arg);
                let mdtm_opt = state
                    .files
                    .lock()
                    .unwrap()
                    .get(&key)
                    .map(|f| f.mdtm.clone());
                match mdtm_opt {
                    Some(ts) => write_line(&mut reader, &format!("213 {ts}")).await,
                    None => write_line(&mut reader, "550 File not found").await,
                }
            }
            "REST" => {
                if let Ok(off) = arg.parse::<u64>() {
                    rest_offset = off;
                    if off > 0 {
                        state.rest_nonzero_count.fetch_add(1, Ordering::Relaxed);
                    }
                    write_line(&mut reader, &format!("350 Restarting at {off}")).await
                } else {
                    write_line(&mut reader, "501 Invalid REST").await
                }
            }
            "EPSV" => {
                state.epsv_count.fetch_add(1, Ordering::Relaxed);
                if state.support_epsv {
                    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = dl.local_addr().unwrap().port();
                    data_listener = Some(dl);
                    if state.multiline_epsv {
                        write_line(
                            &mut reader,
                            &format!("229-Entering Extended Passive Mode (|||{port}|)\r\n229 OK"),
                        )
                        .await
                    } else {
                        write_line(
                            &mut reader,
                            &format!("229 Entering Extended Passive Mode (|||{port}|)"),
                        )
                        .await
                    }
                } else {
                    write_line(&mut reader, "502 EPSV disabled").await
                }
            }
            "PASV" => {
                state.pasv_count.fetch_add(1, Ordering::Relaxed);
                let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = dl.local_addr().unwrap().port();
                let p1 = port >> 8;
                let p2 = port & 0xff;
                data_listener = Some(dl);
                let msg = if state.pasv_extra_parens {
                    format!("227 Entering (1,2) Passive Mode (127,0,0,1,{p1},{p2}).")
                } else {
                    format!("227 Entering Passive Mode (127,0,0,1,{p1},{p2}).")
                };
                write_line(&mut reader, &msg).await
            }
            "RETR" => {
                state.retr_count.fetch_add(1, Ordering::Relaxed);
                let key = resolve_key(&cwd_parts, arg);
                let file_opt = state.files.lock().unwrap().get(&key).cloned();
                match (file_opt, data_listener.take()) {
                    (None, _) => {
                        rest_offset = 0;
                        write_line(&mut reader, "550 File not found").await
                    }
                    (Some(_), None) => {
                        rest_offset = 0;
                        write_line(&mut reader, "425 Use EPSV/PASV first").await
                    }
                    (Some(file), Some(dl)) => {
                        let offset = usize::try_from(rest_offset)
                            .unwrap_or(file.data.len())
                            .min(file.data.len());
                        rest_offset = 0;
                        handle_retr(
                            &mut reader,
                            &state,
                            acceptor.as_ref(),
                            prot_p,
                            dl,
                            file,
                            offset,
                        )
                        .await
                    }
                }
            }
            "ABOR" => {
                state.abor_count.fetch_add(1, Ordering::Relaxed);
                write_line(&mut reader, "226 Abort successful").await
            }
            "QUIT" => {
                state.quit_count.fetch_add(1, Ordering::Relaxed);
                let _ = write_line(&mut reader, "221 Goodbye").await;
                let _ = reader.get_mut().shutdown().await;
                return;
            }
            _ => write_line(&mut reader, "502 Command not implemented").await,
        };

        if reply_res.is_err() {
            return;
        }
    }
}

async fn handle_retr(
    reader: &mut BufReader<SrvStream>,
    state: &TestFtpServerState,
    acceptor: Option<&TlsAcceptor>,
    prot_p: bool,
    dl: TcpListener,
    file: TestFtpFile,
    offset: usize,
) -> std::io::Result<()> {
    if !state.accept_data_tls_before_150 {
        write_line(reader, "150 Opening binary data connection").await?;
    }

    let Ok(Ok((data_tcp, _))) = tokio::time::timeout(Duration::from_secs(5), dl.accept()).await
    else {
        return write_line(reader, "425 Data connection accept timed out").await;
    };

    if let Some(ref barrier) = state.data_tls_barrier {
        barrier.wait().await;
    }

    let mut data_stream = if prot_p {
        let Some(acc) = acceptor else {
            return write_line(reader, "522 Missing TLS acceptor").await;
        };
        let Ok(tls) = tokio::time::timeout(Duration::from_secs(5), acc.accept(data_tcp)).await
        else {
            return write_line(reader, "522 Data TLS handshake timed out").await;
        };
        let Ok(tls) = tls else {
            return write_line(reader, "522 Data TLS handshake failed").await;
        };
        let resumed = tls.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);
        if resumed {
            state
                .resumed_data_handshakes
                .fetch_add(1, Ordering::Relaxed);
        } else if state.require_tls_resumption {
            state
                .non_resumed_rejections_522
                .fetch_add(1, Ordering::Relaxed);
            drop(tls);
            return write_line(reader, "522 SSL connection failed: session reuse required").await;
        }
        SrvStream::Tls(Box::new(tls))
    } else {
        SrvStream::Plain(data_tcp)
    };

    if state.accept_data_tls_before_150 {
        write_line(reader, "150 Opening binary data connection").await?;
    }

    let payload = file.data.get(offset..).unwrap_or_default();
    let mut broken = false;
    for chunk in payload.chunks(64 * 1024) {
        if let Some(d) = state.chunk_delay {
            tokio::time::sleep(d).await;
        }
        if data_stream.write_all(chunk).await.is_err() {
            broken = true;
            break;
        }
    }

    if !broken && let CompletionFault::OverDeliverBytes(extra) = state.completion_fault {
        let _ = data_stream.write_all(&vec![0xAB; extra]).await;
    }

    if !broken && state.completion_fault == CompletionFault::AbruptCloseWithoutTlsCloseNotify {
        let _ = data_stream.flush().await;
        // Drop WITHOUT calling `shutdown()` so rustls never emits `close_notify`!
        drop(data_stream);
        return write_line(reader, "226 Transfer complete").await;
    }

    let _ = data_stream.flush().await;
    let _ = data_stream.shutdown().await;
    drop(data_stream);

    if broken {
        write_line(reader, "426 Connection closed; transfer aborted").await
    } else {
        match state.completion_fault {
            CompletionFault::Abort426AfterData => {
                write_line(reader, "426 Transfer aborted: disk read error").await
            }
            CompletionFault::DiskFull452AfterData => {
                write_line(reader, "452 Transfer aborted: insufficient storage").await
            }
            CompletionFault::None
            | CompletionFault::OverDeliverBytes(_)
            | CompletionFault::AbruptCloseWithoutTlsCloseNotify => {
                write_line(reader, "226 Transfer complete").await
            }
        }
    }
}

fn resolve_key(cwd_parts: &[String], arg: &str) -> String {
    if arg.starts_with('/') {
        arg.to_owned()
    } else if cwd_parts.is_empty() {
        format!("/{arg}")
    } else {
        format!("/{}/{arg}", cwd_parts.join("/"))
    }
}

pub fn deterministic_payload(size: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    let mut x = u64::from(seed).wrapping_add(0x9E37_79B9_7F4A_7C15);
    for _ in 0..size {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let [b, ..] = x.to_le_bytes();
        out.push(b);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

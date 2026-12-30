//! Deterministic end-to-end integration tests for `crates/vortex-proto-ftp` (`P2-T06`).
//!
//! Spawns a lightweight in-process async mock FTP server (`127.0.0.1:0`) exercising:
//! - Multi-worker parallel ranged download through `EngineSupervisor` (`SIZE` + `MDTM` + `EPSV` +
//!   `REST` + `RETR`) completing `100%` with exact `SHA-256` verification.
//! - `PASV` fallback when `EPSV` returns `502`, plus strict **Anti-FTP-Bounce** rejection
//!   (`VTX-SEC-001`) when `227` returns a spoofed cross-IP address (`169.254.169.254`).
//! - `TH-26` control-socket loopback/IMDS rejection (`allow_private_network: false` -> `VTX-SEC-001`).
//! - Error code mapping: `550` -> `VTX-RES-001`, `530` -> `VTX-AUTH-001`, remote `MDTM`/`SIZE`
//!   change -> `VTX-RES-003`, idle data stall -> `VTX-NET-002`.
//! - Zero-Leakage URL credential redaction, `set_stop_offset` early abort, `TH-27` range cap, and
//!   `ProtocolRouterByteSource` dispatch.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppEvent, ByteSource, ConfigPort, DownloadLifecyclePort, DownloadRepository, EventBus,
    ProbeOutcome, ProtocolRouterByteSource, ResourceRequest,
};
use vortex_domain::{
    ByteRange, CategoryId, Checksum, DomainEvent, Download, DownloadId, DownloadState,
    HashAlgorithm, Priority, QueueId, Resource, SystemClock,
};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_platform::WindowsPlatform;
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

#[derive(Clone)]
struct MockFtpFile {
    data: Arc<Vec<u8>>,
    mdtm: String,
}

#[derive(Clone)]
struct MockFtpState {
    files: Arc<Mutex<BTreeMap<String, MockFtpFile>>>,
    required_creds: Option<(String, String)>,
    support_epsv: bool,
    support_rest: bool,
    spoofed_pasv: Option<(Ipv4Addr, u16)>,
    stall_after_bytes: Option<usize>,
    chunk_delay: Option<Duration>,
    epsv_calls: Arc<AtomicUsize>,
    pasv_calls: Arc<AtomicUsize>,
    rest_nonzero_calls: Arc<AtomicUsize>,
    retr_calls: Arc<AtomicUsize>,
}

impl Default for MockFtpState {
    fn default() -> Self {
        Self {
            files: Arc::new(Mutex::new(BTreeMap::new())),
            required_creds: None,
            support_epsv: true,
            support_rest: true,
            spoofed_pasv: None,
            stall_after_bytes: None,
            chunk_delay: None,
            epsv_calls: Arc::new(AtomicUsize::new(0)),
            pasv_calls: Arc::new(AtomicUsize::new(0)),
            rest_nonzero_calls: Arc::new(AtomicUsize::new(0)),
            retr_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

struct MockFtpServer {
    addr: SocketAddr,
    state: MockFtpState,
    cancel: CancellationToken,
}

impl MockFtpServer {
    async fn spawn(state: MockFtpState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv_cancel = cancel.clone();
        let srv_state = state.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = srv_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break; };
                        let conn_state = srv_state.clone();
                        let conn_cancel = srv_cancel.child_token();
                        tokio::spawn(handle_ftp_connection(stream, conn_state, conn_cancel));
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

    fn url(&self, path: &str) -> String {
        format!("ftp://127.0.0.1:{}{path}", self.addr.port())
    }

    fn url_with_creds(&self, user: &str, pass: &str, path: &str) -> String {
        format!("ftp://{user}:{pass}@127.0.0.1:{}{path}", self.addr.port())
    }
}

impl Drop for MockFtpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn handle_ftp_connection(stream: TcpStream, state: MockFtpState, cancel: CancellationToken) {
    let mut reader = BufReader::new(stream);
    if write_line(&mut reader, "220 Vortex Deterministic Mock FTP Ready")
        .await
        .is_err()
    {
        return;
    }

    let mut username = String::new();
    let mut authed = false;
    let mut rest_offset: u64 = 0;
    let mut data_listener: Option<TcpListener> = None;

    let mut line = String::new();
    loop {
        line.clear();
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            r = reader.read_line(&mut line) => r,
        };
        let Ok(bytes_read) = read_res else { return };
        if bytes_read == 0 {
            return;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let (cmd_raw, arg) = trimmed
            .split_once(' ')
            .map_or((trimmed, ""), |(c, a)| (c, a));
        let cmd = cmd_raw.to_ascii_uppercase();

        let reply_res = match cmd.as_str() {
            "USER" => {
                username = arg.to_owned();
                write_line(&mut reader, "331 Password required").await
            }
            "PASS" => {
                let ok = match &state.required_creds {
                    Some((req_u, req_p)) => username == *req_u && arg == *req_p,
                    None => true,
                };
                if ok {
                    authed = true;
                    write_line(&mut reader, "230 Login successful").await
                } else {
                    write_line(&mut reader, "530 Login incorrect").await
                }
            }
            "TYPE" => {
                if authed {
                    write_line(&mut reader, "200 Switching to Binary mode").await
                } else {
                    write_line(&mut reader, "530 Please login first").await
                }
            }
            "SIZE" => {
                if authed {
                    let size_opt = state.files.lock().unwrap().get(arg).map(|f| f.data.len());
                    match size_opt {
                        Some(sz) => write_line(&mut reader, &format!("213 {sz}")).await,
                        None => write_line(&mut reader, "550 Could not get file size").await,
                    }
                } else {
                    write_line(&mut reader, "530 Please login first").await
                }
            }
            "MDTM" => {
                if authed {
                    let mdtm_opt = state.files.lock().unwrap().get(arg).map(|f| f.mdtm.clone());
                    match mdtm_opt {
                        Some(ts) => write_line(&mut reader, &format!("213 {ts}")).await,
                        None => write_line(&mut reader, "550 File not found").await,
                    }
                } else {
                    write_line(&mut reader, "530 Please login first").await
                }
            }
            "REST" => {
                if !authed {
                    write_line(&mut reader, "530 Please login first").await
                } else if !state.support_rest {
                    write_line(&mut reader, "502 REST not implemented").await
                } else if let Ok(off) = arg.parse::<u64>() {
                    rest_offset = off;
                    if off > 0 {
                        state.rest_nonzero_calls.fetch_add(1, Ordering::Relaxed);
                    }
                    write_line(
                        &mut reader,
                        &format!("350 Restart position accepted ({off})"),
                    )
                    .await
                } else {
                    write_line(&mut reader, "501 Invalid REST offset").await
                }
            }
            "EPSV" => {
                state.epsv_calls.fetch_add(1, Ordering::Relaxed);
                if state.support_epsv {
                    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = dl.local_addr().unwrap().port();
                    data_listener = Some(dl);
                    write_line(
                        &mut reader,
                        &format!("229 Entering Extended Passive Mode (|||{port}|)"),
                    )
                    .await
                } else {
                    write_line(&mut reader, "502 EPSV disabled").await
                }
            }
            "PASV" => {
                state.pasv_calls.fetch_add(1, Ordering::Relaxed);
                if let Some((spoof_ip, spoof_port)) = state.spoofed_pasv {
                    let [h1, h2, h3, h4] = spoof_ip.octets();
                    let p1 = spoof_port >> 8;
                    let p2 = spoof_port & 0xff;
                    write_line(
                        &mut reader,
                        &format!("227 Entering Passive Mode ({h1},{h2},{h3},{h4},{p1},{p2})."),
                    )
                    .await
                } else {
                    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = dl.local_addr().unwrap().port();
                    let p1 = port >> 8;
                    let p2 = port & 0xff;
                    data_listener = Some(dl);
                    write_line(
                        &mut reader,
                        &format!("227 Entering Passive Mode (127,0,0,1,{p1},{p2})."),
                    )
                    .await
                }
            }
            "RETR" => {
                state.retr_calls.fetch_add(1, Ordering::Relaxed);
                if authed {
                    let file_opt = state.files.lock().unwrap().get(arg).cloned();
                    match (file_opt, data_listener.take()) {
                        (None, _) => {
                            rest_offset = 0;
                            write_line(&mut reader, "550 Failed to open file").await
                        }
                        (Some(_), None) => {
                            rest_offset = 0;
                            write_line(&mut reader, "425 Use EPSV or PASV first").await
                        }
                        (Some(file), Some(dl)) => {
                            let offset = usize::try_from(rest_offset)
                                .unwrap_or(file.data.len())
                                .min(file.data.len());
                            rest_offset = 0;
                            if write_line(&mut reader, "150 Opening BINARY mode data connection")
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let Ok(Ok((mut data_sock, _))) =
                                tokio::time::timeout(Duration::from_secs(3), dl.accept()).await
                            else {
                                return;
                            };

                            let payload = file.data.get(offset..).unwrap_or_default();
                            if let Some(stall_at) = state.stall_after_bytes {
                                let head = payload
                                    .get(..stall_at.min(payload.len()))
                                    .unwrap_or_default();
                                let _ = data_sock.write_all(head).await;
                                let _ = data_sock.flush().await;
                                // Intentionally stall until client times out or test ends
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    cancel.cancelled(),
                                )
                                .await;
                                return;
                            }

                            // Stream in 64 KiB chunks until EOF or client closes data socket early
                            let mut broken = false;
                            for chunk in payload.chunks(64 * 1024) {
                                if let Some(delay) = state.chunk_delay {
                                    tokio::time::sleep(delay).await;
                                }
                                if data_sock.write_all(chunk).await.is_err() {
                                    broken = true;
                                    break;
                                }
                            }
                            let _ = data_sock.shutdown().await;
                            drop(data_sock);
                            if broken {
                                write_line(&mut reader, "426 Connection closed; transfer aborted")
                                    .await
                            } else {
                                write_line(&mut reader, "226 Transfer complete").await
                            }
                        }
                    }
                } else {
                    write_line(&mut reader, "530 Please login first").await
                }
            }
            "QUIT" => {
                let _ = write_line(&mut reader, "221 Goodbye").await;
                return;
            }
            _ => write_line(&mut reader, "502 Command not implemented").await,
        };

        if reply_res.is_err() {
            return;
        }
    }
}

async fn write_line(reader: &mut BufReader<TcpStream>, line: &str) -> std::io::Result<()> {
    let inner = reader.get_mut();
    inner.write_all(line.as_bytes()).await?;
    inner.write_all(b"\r\n").await?;
    inner.flush().await
}

fn deterministic_payload(size: usize, seed: u8) -> Vec<u8> {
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

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn engine_supervisor_multi_worker_ranged_ftp_download_exact_sha256() {
    // 8 MiB payload triggers 4 parallel 2 MiB workers (`probe_and_stream` + 3 `REST` `open_range`s)
    let payload = Arc::new(deterministic_payload(8 * 1024 * 1024, 42));
    let expected_sha256 = sha256_hex(&payload);

    let state = MockFtpState {
        chunk_delay: Some(Duration::from_millis(2)),
        ..MockFtpState::default()
    };
    state.files.lock().unwrap().insert(
        "/pub/release-8m.bin".to_owned(),
        MockFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261201103000".to_owned(),
        },
    );
    let server = MockFtpServer::spawn(state.clone()).await;

    let tmp = tempfile::tempdir().unwrap();
    let save_dir = tmp.path().join("downloads");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&save_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();
    let (cfg_mgr_raw, _) =
        ConfigManager::load_or_init(&data_dir.join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr_raw);
    let mut cfg = (*cfg_mgr.current()).clone();
    cfg.default_download_dir.clone_from(&save_dir);
    cfg.max_connections_per_download = 4;
    cfg.auto_scale_connections = false;
    cfg.allow_private_network = true;
    cfg_mgr.update(cfg, trace).await.unwrap();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &data_dir.join("vortex.db"),
        std::slice::from_ref(&save_dir),
        &save_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let dl_repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let platform = Arc::new(WindowsPlatform::new(data_dir.join("manifests")));
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let event_bus = Arc::new(BroadcastEventBus::default());
    let bus_dyn: Arc<dyn EventBus> = event_bus.clone();

    let ftp_source: Arc<dyn ByteSource> =
        Arc::new(FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap());
    // Dispatch through ProtocolRouterByteSource just like production bootstrap.rs!
    let router: Arc<dyn ByteSource> = Arc::new(ProtocolRouterByteSource::new(
        Arc::clone(&ftp_source),
        Arc::clone(&ftp_source),
    ));

    let supervisor = EngineSupervisor::start(SupervisorConfig {
        byte_source: router,
        sink_factory,
        download_repo: dl_repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform,
        config_port: cfg_mgr,
        event_bus: bus_dyn,
        clock,
    });

    let url = server.url("/pub/release-8m.bin");
    let dl_id = DownloadId::new();
    let expected_checksum = Checksum::new(HashAlgorithm::Sha256, &expected_sha256).unwrap();
    let (download, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: dl_id,
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: save_dir.clone(),
        file_name: "release-8m.bin".to_owned(),
        category_id: CategoryId::other(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: Some(expected_checksum),
        now_ms: 1_700_000_000_000,
        trace_id: trace,
    })
    .unwrap();
    dl_repo.save(&download, trace).await.unwrap();

    let mut rx = event_bus.subscribe();
    supervisor
        .start_download(download, None, trace)
        .await
        .unwrap();

    let completed = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match rx.recv().await {
                Ok(AppEvent::Domain(env)) if env.download_id == dl_id => match env.event {
                    DomainEvent::DownloadCompleted { .. } => return Ok(()),
                    DomainEvent::DownloadFailed { error, .. } => return Err(format!("{error}")),
                    _ => {}
                },
                Ok(_) => {}
                Err(e) => return Err(format!("event bus error: {e}")),
            }
        }
    })
    .await
    .expect("FTP multi-worker download timed out");
    assert!(completed.is_ok(), "FTP download failed: {completed:?}");

    // Verify exact on-disk SHA-256 and completed state!
    let final_path: PathBuf = save_dir.join("release-8m.bin");
    let disk_bytes = std::fs::read(&final_path).unwrap();
    assert_eq!(disk_bytes.len(), payload.len());
    assert_eq!(sha256_hex(&disk_bytes), expected_sha256);

    let persisted = dl_repo.find(dl_id, trace).await.unwrap().unwrap();
    assert!(matches!(persisted.state(), DownloadState::Completed { .. }));
    assert!(
        server.state.rest_nonzero_calls.load(Ordering::Relaxed) >= 1,
        "expected multi-worker FTP ranged REST > 0 calls"
    );
    assert!(
        server.state.epsv_calls.load(Ordering::Relaxed) >= 2,
        "expected EPSV data channels across probe + ranged workers"
    );

    supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test]
async fn pasv_fallback_anti_bounce_block_and_th26_control_ssrf_guard() {
    let payload = Arc::new(deterministic_payload(128 * 1024, 9));

    // 1. Control-socket TH-26 block with default config (`allow_private_network == false`)
    let prod_ftp = FtpByteSource::new(FtpClientConfig::default()).unwrap();
    for blocked_url in [
        "ftp://127.0.0.1:2121/secret.bin",
        "ftp://169.254.169.254/latest/meta-data",
        "ftps://10.0.0.5/internal.tar",
    ] {
        let req = ResourceRequest::new(DownloadId::new(), blocked_url, TraceId::new());
        let err = prod_ftp.probe_and_stream(&req).await.unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SecPolicyViolation,
            "expected VTX-SEC-001 for `{blocked_url}`"
        );
    }

    // 2. PASV fallback (EPSV disabled -> 502) works cleanly when 227 matches control peer IP
    let pasv_state = MockFtpState {
        support_epsv: false,
        ..MockFtpState::default()
    };
    pasv_state.files.lock().unwrap().insert(
        "/pub/sample.bin".to_owned(),
        MockFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261125120000".to_owned(),
        },
    );
    let pasv_server = MockFtpServer::spawn(pasv_state).await;
    let local_ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();

    let req = ResourceRequest::new(
        DownloadId::new(),
        pasv_server.url("/pub/sample.bin"),
        TraceId::new(),
    );
    let ProbeOutcome::Transferable {
        info,
        mut initial_stream,
    } = local_ftp.probe_and_stream(&req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    assert_eq!(info.total_size, Some(128 * 1024));
    assert!(info.supports_range);
    assert!(pasv_server.state.pasv_calls.load(Ordering::Relaxed) >= 1);

    // Verify `set_stop_offset` early abort stops reading cleanly at 32 KiB
    initial_stream.set_stop_offset(32 * 1024);
    let mut got = Vec::new();
    while let Some(chunk) = initial_stream.next_chunk().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got.len(), 32 * 1024);
    assert_eq!(&got[..], &payload[..32 * 1024]);

    // Verify `open_range` strictly caps output at exact `range.len()` (`TH-27` over-delivery guard)
    let mut ranged_req = req.clone();
    ranged_req.validators = info.validators.clone();
    let (mut range_stream, _) = local_ftp
        .open_range(&ranged_req, ByteRange::try_new(16_384, 49_152).unwrap())
        .await
        .unwrap();
    let mut range_bytes = Vec::new();
    while let Some(chunk) = range_stream.next_chunk().await.unwrap() {
        range_bytes.extend_from_slice(&chunk);
    }
    assert_eq!(range_bytes.len(), 32_768);
    assert_eq!(&range_bytes[..], &payload[16_384..49_152]);

    // 3. Hostile PASV FTP-Bounce pointing at AWS IMDS `169.254.169.254:80` -> `VTX-SEC-001`!
    let bounce_state = MockFtpState {
        support_epsv: false,
        spoofed_pasv: Some((Ipv4Addr::new(169, 254, 169, 254), 80)),
        ..MockFtpState::default()
    };
    bounce_state.files.lock().unwrap().insert(
        "/pub/trap.bin".to_owned(),
        MockFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261125120000".to_owned(),
        },
    );
    let bounce_server = MockFtpServer::spawn(bounce_state).await;
    let bounce_req = ResourceRequest::new(
        DownloadId::new(),
        bounce_server.url("/pub/trap.bin"),
        TraceId::new(),
    );
    let bounce_err = local_ftp.probe_and_stream(&bounce_req).await.unwrap_err();
    assert_eq!(bounce_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(
        bounce_server.state.retr_calls.load(Ordering::Relaxed),
        0,
        "anti-bounce MUST abort BEFORE issuing RETR or opening data socket"
    );
}

#[tokio::test]
async fn maps_530_auth_550_not_found_validator_change_stall_and_redacts_creds() {
    let payload = Arc::new(deterministic_payload(64 * 1024, 77));
    let state = MockFtpState {
        required_creds: Some(("alice".to_owned(), "SuperSecretPass99".to_owned())),
        ..MockFtpState::default()
    };
    state.files.lock().unwrap().insert(
        "/private/doc.bin".to_owned(),
        MockFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261125120000".to_owned(),
        },
    );
    let server = MockFtpServer::spawn(state.clone()).await;
    let ftp = FtpByteSource::new(FtpClientConfig::for_local_testing()).unwrap();

    // 530 wrong credentials -> VTX-AUTH-001
    let bad_auth_req = ResourceRequest::new(
        DownloadId::new(),
        server.url_with_creds("alice", "WrongPass", "/private/doc.bin"),
        TraceId::new(),
    );
    let auth_err = ftp.probe_and_stream(&bad_auth_req).await.unwrap_err();
    assert_eq!(auth_err.code(), ErrorCode::AuthRequired);

    // 550 missing file -> VTX-RES-001
    let missing_req = ResourceRequest::new(
        DownloadId::new(),
        server.url_with_creds("alice", "SuperSecretPass99", "/private/missing.bin"),
        TraceId::new(),
    );
    let missing_err = ftp.probe_and_stream(&missing_req).await.unwrap_err();
    assert_eq!(missing_err.code(), ErrorCode::ResNotFound);

    // Valid credentials succeed AND `final_url` strictly redacts `alice:SuperSecretPass99@`!
    let ok_req = ResourceRequest::new(
        DownloadId::new(),
        server.url_with_creds("alice", "SuperSecretPass99", "/private/doc.bin"),
        TraceId::new(),
    );
    let ProbeOutcome::Transferable { info, .. } = ftp.probe_and_stream(&ok_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    assert!(!info.final_url.contains("SuperSecretPass99"));
    assert!(!info.final_url.contains("alice"));
    assert!(info.validators.last_modified.is_some());

    // Mutate remote MDTM -> `open_range` rejects with `VTX-RES-003` (ResourceChanged)!
    state
        .files
        .lock()
        .unwrap()
        .get_mut("/private/doc.bin")
        .unwrap()
        .mdtm = "20261206180000".to_owned();
    let mut changed_req = ok_req.clone();
    changed_req.validators = info.validators;
    let changed_err = ftp
        .open_range(&changed_req, ByteRange::try_new(0, 16_384).unwrap())
        .await
        .err()
        .unwrap();
    assert_eq!(changed_err.code(), ErrorCode::ResResourceChanged);

    // Idle data stall timeout -> `VTX-NET-002` (NetConnectionLost)
    let stall_state = MockFtpState {
        stall_after_bytes: Some(4096),
        ..MockFtpState::default()
    };
    stall_state.files.lock().unwrap().insert(
        "/pub/stalled.bin".to_owned(),
        MockFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261125120000".to_owned(),
        },
    );
    let stall_server = MockFtpServer::spawn(stall_state).await;
    let stall_ftp = FtpByteSource::new(FtpClientConfig {
        stall_timeout: Duration::from_millis(250),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();
    let stall_req = ResourceRequest::new(
        DownloadId::new(),
        stall_server.url("/pub/stalled.bin"),
        TraceId::new(),
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = stall_ftp.probe_and_stream(&stall_req).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let first = initial_stream.next_chunk().await.unwrap().unwrap();
    assert_eq!(first.len(), 4096);
    let stall_err = initial_stream.next_chunk().await.unwrap_err();
    assert_eq!(stall_err.code(), ErrorCode::NetConnectionLost);
}

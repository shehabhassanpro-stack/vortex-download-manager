//! `C3-020`, `C3-024`, `C3-025` (`W3-R3-11`, `W3-R3-13`) — Full Explicit & Implicit FTPS
//! End-to-End Integration Suite against in-process `rustls::ServerConfig` (`require_ssl_reuse=YES`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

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
use vortex_proto_ftp::{FtpByteSource, FtpClientConfig, FtpsMode};
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};

async fn run_16mib_segmented_ftps_e2e_with_pause_resume(
    tls_mode: support::ServerTlsMode,
    scheme: &str,
    client_mode: FtpsMode,
    accept_data_tls_before_150: bool,
) {
    let payload = Arc::new(support::deterministic_payload(16 * 1024 * 1024, 91));
    let expected_sha256 = support::sha256_hex(&payload);
    let (server_tls, client_tls) = support::build_test_tls_configs();

    let state = support::TestFtpServerState {
        tls_mode,
        require_tls_resumption: true,
        accept_data_tls_before_150,
        chunk_delay: Some(Duration::from_millis(1)),
        ..support::TestFtpServerState::default()
    };
    state.files.lock().unwrap().insert(
        "/pub/archive-16m.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261215093000.500".to_owned(),
            reported_size_override: None,
        },
    );
    let server = support::TestFtpServer::spawn(state.clone(), Some(server_tls)).await;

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

    let ftp_source: Arc<dyn ByteSource> = Arc::new(
        FtpByteSource::new(FtpClientConfig {
            ftps_mode: client_mode,
            custom_tls_config: Some(client_tls),
            ..FtpClientConfig::for_local_testing()
        })
        .unwrap(),
    );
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

    let url = server.url(scheme, "/pub/archive-16m.bin");
    let dl_id = DownloadId::new();
    let expected_checksum = Checksum::new(HashAlgorithm::Sha256, &expected_sha256).unwrap();
    let (download, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: dl_id,
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: save_dir.clone(),
        file_name: "archive-16m.bin".to_owned(),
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

    // Pause once initial bytes arrive, then resume cleanly to exercise MDTM/SIZE continuity + pool reuse!
    let mut paused_once = false;
    let pause_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < pause_deadline {
        if let Some(row) = dl_repo.find(dl_id, trace).await.unwrap()
            && matches!(row.state(), DownloadState::Downloading { .. })
            && row.downloaded_bytes() >= 512 * 1024
        {
            supervisor.pause_download(dl_id, trace).await.unwrap();
            paused_once = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if paused_once {
        let resume_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < resume_deadline {
            if let Some(row) = dl_repo.find(dl_id, trace).await.unwrap()
                && matches!(row.state(), DownloadState::Paused { .. })
            {
                supervisor.resume_download(dl_id, trace).await.unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let completed = tokio::time::timeout(Duration::from_secs(20), async {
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
    .expect("16 MiB FTPS multi-worker download timed out");
    assert!(
        completed.is_ok(),
        "FTPS download ({tls_mode:?}) failed: {completed:?}"
    );

    let final_path: PathBuf = save_dir.join("archive-16m.bin");
    let disk_bytes = std::fs::read(&final_path).unwrap();
    assert_eq!(disk_bytes.len(), payload.len());
    assert_eq!(support::sha256_hex(&disk_bytes), expected_sha256);

    assert_eq!(
        state.non_resumed_rejections_522.load(Ordering::Relaxed),
        0,
        "FTPS data channels MUST resume their own control TLS session with zero 522 collisions"
    );
    assert!(
        state.resumed_data_handshakes.load(Ordering::Relaxed) >= 4,
        "expected >= 4 resumed FTPS data handshakes, got {}",
        state.resumed_data_handshakes.load(Ordering::Relaxed)
    );
    assert!(
        state.rest_nonzero_count.load(Ordering::Relaxed) >= 1,
        "expected multi-worker REST > 0 calls"
    );
    let logins = state.login_count.load(Ordering::Relaxed);
    let retrs = state.retr_count.load(Ordering::Relaxed);
    assert!(
        logins < retrs,
        "expected pooled control-session reuse (logins={logins} < retrs={retrs})"
    );

    supervisor.shutdown_gracefully(trace).await.unwrap();
}

#[tokio::test]
async fn explicit_ftps_4_worker_16mib_download_pause_resume_and_resumption() {
    run_16mib_segmented_ftps_e2e_with_pause_resume(
        support::ServerTlsMode::ExplicitAuthTls,
        "ftp",
        FtpsMode::Explicit,
        true,
    )
    .await;
}

#[tokio::test]
async fn implicit_ftps_4_worker_16mib_download_pause_resume_and_resumption() {
    run_16mib_segmented_ftps_e2e_with_pause_resume(
        support::ServerTlsMode::ImplicitTls,
        "ftps",
        FtpsMode::Implicit,
        false,
    )
    .await;
}

#[tokio::test]
async fn ftps_426_abort_overdelivery_and_missing_close_notify_fail_closed() {
    let payload = Arc::new(support::deterministic_payload(8192, 55));
    let trace = TraceId::new();

    // (1) FTPS `426` mid-stream abort after all bytes MUST fail (`NetConnectionLost`)!
    let (srv_tls_1, cli_tls_1) = support::build_test_tls_configs();
    let state_426 = support::TestFtpServerState {
        tls_mode: support::ServerTlsMode::ImplicitTls,
        require_tls_resumption: true,
        completion_fault: support::CompletionFault::Abort426AfterData,
        ..support::TestFtpServerState::default()
    };
    state_426.files.lock().unwrap().insert(
        "/pub/abort.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261215093000".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_426 = support::TestFtpServer::spawn(state_426, Some(srv_tls_1)).await;
    let ftp_426 = FtpByteSource::new(FtpClientConfig {
        ftps_mode: FtpsMode::Implicit,
        custom_tls_config: Some(cli_tls_1),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();
    let req_426 = ResourceRequest::new(
        DownloadId::new(),
        srv_426.url("ftps", "/pub/abort.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp_426.probe_and_stream(&req_426).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut saw_err = None;
    loop {
        match initial_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                saw_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        saw_err
            .expect("FTPS 426 completion reply MUST NOT succeed silently")
            .code(),
        ErrorCode::NetConnectionLost
    );

    // (2) FTPS `+1 B` over-delivery MUST fail (`NetMalformedResponse`)!
    let (srv_tls_2, cli_tls_2) = support::build_test_tls_configs();
    let state_over = support::TestFtpServerState {
        tls_mode: support::ServerTlsMode::ExplicitAuthTls,
        require_tls_resumption: true,
        completion_fault: support::CompletionFault::OverDeliverBytes(1),
        ..support::TestFtpServerState::default()
    };
    state_over.files.lock().unwrap().insert(
        "/pub/over.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261215093000".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_over = support::TestFtpServer::spawn(state_over, Some(srv_tls_2)).await;
    let ftp_over = FtpByteSource::new(FtpClientConfig {
        ftps_mode: FtpsMode::Explicit,
        custom_tls_config: Some(cli_tls_2),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();
    let req_over = ResourceRequest::new(
        DownloadId::new(),
        srv_over.url("ftps", "/pub/over.bin"),
        trace,
    );
    let ProbeOutcome::Transferable {
        mut initial_stream, ..
    } = ftp_over.probe_and_stream(&req_over).await.unwrap()
    else {
        panic!("expected Transferable");
    };
    let mut over_err = None;
    loop {
        match initial_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                over_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        over_err
            .expect("FTPS +1 B over-delivery MUST fail with NetMalformedResponse")
            .code(),
        ErrorCode::NetMalformedResponse
    );

    // (3) FTPS abrupt close without TLS `close_notify` MUST fail (`NetConnectionLost`)!
    let (srv_tls_3, cli_tls_3) = support::build_test_tls_configs();
    let state_trunc = support::TestFtpServerState {
        tls_mode: support::ServerTlsMode::ImplicitTls,
        require_tls_resumption: true,
        completion_fault: support::CompletionFault::AbruptCloseWithoutTlsCloseNotify,
        ..support::TestFtpServerState::default()
    };
    state_trunc.files.lock().unwrap().insert(
        "/pub/noclose.bin".to_owned(),
        support::TestFtpFile {
            data: Arc::clone(&payload),
            mdtm: "20261215093000".to_owned(),
            reported_size_override: None,
        },
    );
    let srv_trunc = support::TestFtpServer::spawn(state_trunc, Some(srv_tls_3)).await;
    let ftp_trunc = FtpByteSource::new(FtpClientConfig {
        ftps_mode: FtpsMode::Implicit,
        custom_tls_config: Some(cli_tls_3),
        ..FtpClientConfig::for_local_testing()
    })
    .unwrap();
    let mut req_trunc = ResourceRequest::new(
        DownloadId::new(),
        srv_trunc.url("ftps", "/pub/noclose.bin"),
        trace,
    );
    req_trunc.validators.content_length = Some(8192);
    let (mut range_stream, _) = ftp_trunc
        .open_range(&req_trunc, ByteRange::try_new(0, 8192).unwrap())
        .await
        .unwrap();
    let mut trunc_err = None;
    loop {
        match range_stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                trunc_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        trunc_err
            .expect("FTPS TCP EOF without TLS close_notify MUST fail with NetConnectionLost")
            .code(),
        ErrorCode::NetConnectionLost
    );
}

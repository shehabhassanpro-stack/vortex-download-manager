//! Phase 1.6 Integration Tests: Host Resilience (Slow-Start + Non-Fatal Step-Down + Continuous
//! Worker #1 Stream), Error Classification (`VTX-RES-006`, `VTX-AUTH-002`, `VTX-NET-005`),
//! User-Misuse Guards (`UX-M02` FAT32, `UX-M03` missing `.vortex`), and Security (`TH-27`, `TH-28`,
//! `TH-31`, `TH-32`) (`P1.6-T11` & `P1.6-T12`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::time::Duration;

use tempfile::tempdir;
use vortex_application::{
    AppConfig, ByteSource, ConfigPort, DiskInspectionPort, DownloadLifecyclePort,
    DownloadRepository, EventBus, OriginPinnedCredentials, ProbeOutcome, ResourceRequest,
    SecretStore,
};
use vortex_domain::{CategoryId, Download, DownloadId, Priority, QueueId, Resource, SystemClock};
use vortex_engine::{BroadcastEventBus, EngineSupervisor, SupervisorConfig};
use vortex_error::{ErrorCode, SuggestedAction, TraceId};
use vortex_io::{AlignedSlabPool, SparseFileSinkFactory, VolumeSpaceManager};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;
use vortex_storage::{
    ConfigManager, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
    SqliteEventLogRepository,
};
use vortex_test_lab::{TestLabServer, deterministic_sha256};

mod support;
use support::{NetworkMetricsSpySource, StubPlatform, sha256_file_hex};

async fn wait_download_state(
    repo: &SqliteDownloadRepository,
    id: DownloadId,
    pred: impl Fn(&str) -> bool,
) -> Download {
    for _ in 0..300 {
        if let Ok(Some(dl)) = repo.find(id, TraceId::new()).await
            && pred(dl.state().as_slug())
        {
            return dl;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let last = repo.find(id, TraceId::new()).await.unwrap();
    panic!(
        "Timed out waiting for download state; last={:?}",
        last.map(|d| d.state().clone())
    );
}

#[tokio::test]
async fn concurrency_capped_1_stream_host_completes_100_percent_with_exact_sha256_via_slow_start_step_down()
 {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 8,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform: Arc::new(StubPlatform::default()),
        config_port: cfg_mgr,
        event_bus: bus,
        clock,
    });

    // 8 MiB leaves >= 5 MiB unleased after Worker #1's initial 3 MiB lease so Worker #2 genuinely
    // steals a tail, requests stream #2, receives `403`, triggers Non-Fatal Concurrency Step-Down,
    // reclaims its lease, and records the host ceiling in `HostCapabilityCache`!
    let size: u64 = 8 * 1024 * 1024;
    let seed: u64 = 77;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!(
        "{}/concurrency-capped/1/{size}?id=test-pd-1&bps=4194304&seed={seed}&name=pixeldrain-file.zip",
        lab.base_url()
    );

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "pixeldrain-file.zip".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    let final_path = dl_dir.join("pixeldrain-file.zip");
    assert!(final_path.exists());
    assert_eq!(sha256_file_hex(&final_path), expected_sha);

    // 2nd download on the same host should start at capped concurrency (`HostCapabilityCache`) and finish cleanly too!
    let url2 = format!(
        "{}/concurrency-capped/1/{size}?id=test-pd-2&bps=4194304&seed=78&name=pixeldrain-file-2.zip",
        lab.base_url()
    );
    let (dl2, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url2.clone()),
        url_redacted: url2,
        save_dir: dl_dir.clone(),
        file_name: "pixeldrain-file-2.zip".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let id2 = dl2.id();
    repo.save(&dl2, trace).await.unwrap();
    sup.start_download(dl2, None, trace).await.unwrap();
    let done2 = wait_download_state(&repo, id2, |s| s == "completed").await;
    assert_eq!(done2.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("pixeldrain-file-2.zip")),
        deterministic_sha256(78, size)
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn classifies_quota_captcha_clock_skew_header_bomb_and_over_delivery_under_th27() {
    let lab = TestLabServer::spawn().await.unwrap();
    let clock = Arc::new(SystemClock::new());
    let client = HttpByteSource::new(clock, HttpClientConfig::for_local_testing()).unwrap();
    let trace = TraceId::new();

    // 1. Pixeldrain quota / CAPTCHA JSON -> `VTX-RES-006` + `OpenReferrerInBrowser`
    let mut quota_req = ResourceRequest::new(
        DownloadId::new(),
        format!("{}/quota-captcha", lab.base_url()),
        trace,
    );
    quota_req.is_browser_handoff = false;
    let Err(quota_err) = client.probe_and_stream(&quota_req).await else {
        panic!("expected VTX-RES-006");
    };
    assert_eq!(quota_err.code(), ErrorCode::ResQuotaOrCaptcha);
    assert!(
        quota_err
            .as_api_error()
            .suggested_actions()
            .contains(&SuggestedAction::OpenReferrerInBrowser)
    );

    // 2. Clock skew `403 RequestTimeTooSkewed` -> `VTX-AUTH-002` + `SyncSystemClock`
    let skew_req = ResourceRequest::new(
        DownloadId::new(),
        format!("{}/clock-skew", lab.base_url()),
        trace,
    );
    let Err(skew_err) = client.probe_and_stream(&skew_req).await else {
        panic!("expected VTX-AUTH-002");
    };
    assert_eq!(skew_err.code(), ErrorCode::AuthClockSkew);
    assert!(
        skew_err
            .as_api_error()
            .suggested_actions()
            .contains(&SuggestedAction::SyncSystemClock)
    );

    // 3. Header bomb (> 100 headers) -> `VTX-NET-005` (`TH-27`)
    let bomb_req = ResourceRequest::new(
        DownloadId::new(),
        format!("{}/header-bomb", lab.base_url()),
        trace,
    );
    let Err(bomb_err) = client.probe_and_stream(&bomb_req).await else {
        panic!("expected VTX-NET-005 on header bomb");
    };
    assert_eq!(bomb_err.code(), ErrorCode::NetMalformedResponse);

    // 4. Over-delivery (> declared Content-Range length) -> `VTX-NET-005` (`TH-27`)
    let over_req = ResourceRequest::new(
        DownloadId::new(),
        format!("{}/over-deliver/2048", lab.base_url()),
        trace,
    );
    let outcome = client.probe_and_stream(&over_req).await.unwrap();
    let mut stream = match outcome {
        ProbeOutcome::Transferable { initial_stream, .. } => initial_stream,
        ProbeOutcome::FallbackToBrowser { .. } => panic!("unexpected fallback"),
    };
    let mut saw_over_deliver_err = false;
    loop {
        match stream.next_chunk().await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::NetMalformedResponse);
                saw_over_deliver_err = true;
                break;
            }
        }
    }
    assert!(
        saw_over_deliver_err,
        "HyperBodyStream must abort over-delivering response with VTX-NET-005 (TH-27)"
    );
    lab.shutdown();
}

#[tokio::test]
async fn missing_partial_vortex_file_on_resume_resets_cleanly_with_zero_sparse_holes_ux_m03() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 4,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform: Arc::new(StubPlatform::default()),
        config_port: cfg_mgr,
        event_bus: bus,
        clock,
    });

    let size: u64 = 2 * 1024 * 1024;
    let seed: u64 = 55;
    let expected_sha = deterministic_sha256(seed, size);
    let url = format!("{}/throttled/{size}?bps=524288&seed={seed}", lab.base_url());

    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "resume-clean.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    // Wait until some bytes are written, then pause cleanly
    for _ in 0..80 {
        if let Some(snap) = sup
            .active_snapshots()
            .await
            .into_iter()
            .find(|s| s.download_id == id.to_string())
            && snap.downloaded_bytes.get() >= 128 * 1024
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sup.pause_download(id, trace).await.unwrap();
    let paused = wait_download_state(&repo, id, |s| s == "paused").await;
    assert!(paused.downloaded_bytes() > 0);

    // Simulate user / CCleaner deleting `.vortex` while paused (`UX-M03`)!
    let temp_file = dl_dir.join("resume-clean.bin.vortex");
    if temp_file.exists() {
        std::fs::remove_file(&temp_file).unwrap();
    }
    assert!(!temp_file.exists());

    // Resume MUST detect missing `.vortex`, reset completed ranges to byte 0, and produce 100% valid SHA-256!
    sup.resume_download(id, trace).await.unwrap();
    let done = wait_download_state(&repo, id, |s| s == "completed").await;
    assert_eq!(done.downloaded_bytes(), size);
    assert_eq!(
        sha256_file_hex(&dl_dir.join("resume-clean.bin")),
        expected_sha
    );

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn fat32_4gib_limit_fails_pre_flight_with_vtx_disk_005_ux_m02() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("fat32_usb");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();

    let space_mgr = Arc::new(VolumeSpaceManager::new());
    space_mgr.set_simulated_fs_name(Some("FAT32".to_owned()));
    let sink_factory = Arc::new(SparseFileSinkFactory::new(
        space_mgr,
        Arc::new(AlignedSlabPool::default()),
    ));
    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform: Arc::new(StubPlatform::default()),
        config_port: Arc::new(cfg_mgr),
        event_bus: bus,
        clock,
    });

    // Virtual 5 GiB file on Test Lab -> blocked immediately before disk allocation!
    let five_gib: u64 = 5 * 1024 * 1024 * 1024;
    let url = format!("{}/files/{five_gib}", lab.base_url());
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "big-image.iso".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let id = dl.id();
    repo.save(&dl, trace).await.unwrap();
    sup.start_download(dl, None, trace).await.unwrap();

    let needs_attn = wait_download_state(&repo, id, |s| s == "needs_attention").await;
    match needs_attn.state() {
        vortex_domain::DownloadState::NeedsAttention { reason_code, .. } => {
            assert_eq!(*reason_code, ErrorCode::DiskFilesystemLimit);
        }
        other => panic!("expected NeedsAttention(VTX-DISK-005), got {other:?}"),
    }
    assert!(!dl_dir.join("big-image.iso.vortex").exists());

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn origin_pinned_secrets_enforce_th28() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        dir.path(),
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = SqliteDownloadRepository::new(db.clone());
    let secrets = DpapiSecretStore::new(db, clock);
    let dl_id = DownloadId::new();
    let (dl, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: dl_id,
        resource: Resource::new("https://downloads.trusted.example/f.zip"),
        url_redacted: "https://downloads.trusted.example/f.zip".to_owned(),
        save_dir: dir.path().to_path_buf(),
        file_name: "f.zip".to_owned(),
        category_id: CategoryId::compressed(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_764_094_000_000,
        trace_id: trace,
    })
    .unwrap();
    repo.save(&dl, trace).await.unwrap();
    let creds = OriginPinnedCredentials::new(
        "https://downloads.trusted.example/f.zip",
        Some(SecretString::from("session=pinned_secret_token")),
        Some(SecretString::from("Bearer pinned_jwt")),
    )
    .unwrap();
    secrets.store(dl_id, &creds, trace).await.unwrap();
    let loaded = secrets.load(dl_id, trace).await.unwrap().unwrap();
    assert!(loaded.origin_matches("https://downloads.trusted.example/other.zip"));
    assert!(!loaded.origin_matches("https://ad-redirect.evil.example/f.zip"));
    assert!(!loaded.origin_matches("http://downloads.trusted.example/f.zip"));
}

#[tokio::test]
async fn worker_strips_cross_origin_secrets_and_freezes_retries_offline_ux_m10_th28() {
    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let clock = Arc::new(SystemClock::new());
    let trace = TraceId::new();

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 2,
                max_retries: 1,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let platform = Arc::new(StubPlatform::default());
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let spy = NetworkMetricsSpySource::wrap(http);
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: Arc::clone(&spy) as Arc<dyn ByteSource>,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets.clone(),
        platform: platform.clone(),
        config_port: cfg_mgr,
        event_bus: bus,
        clock,
    });

    // 1. Cross-Origin Secret Stripping in `worker.rs` (`TH-28`, `C2-041`): stored creds belong to
    // another origin; inspect EVERY outgoing request via spy to prove zero Cookie/Authorization leak!
    let size: u64 = 65_536;
    let url = format!("{}/files/{size}?seed=13", lab.base_url());
    let (dl_sec, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url.clone()),
        url_redacted: url,
        save_dir: dl_dir.clone(),
        file_name: "origin-guard.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let mismatched_creds = OriginPinnedCredentials::new(
        "https://other.trusted.example/a.bin",
        Some(SecretString::from("session=never_leak_me")),
        Some(SecretString::from("Bearer never_leak_me")),
    )
    .unwrap();
    let sec_id = dl_sec.id();
    repo.save(&dl_sec, trace).await.unwrap();
    secrets
        .store(sec_id, &mismatched_creds, trace)
        .await
        .unwrap();
    sup.start_download(dl_sec, None, trace).await.unwrap();
    let done_sec = wait_download_state(&repo, sec_id, |s| s == "completed").await;
    assert_eq!(done_sec.downloaded_bytes(), size);
    let observed = spy.observed_requests();
    assert!(
        !observed.is_empty(),
        "C2-041: NetworkMetricsSpySource must observe outgoing probe/range requests"
    );
    for (req_url, cookie, auth) in &observed {
        assert!(
            cookie.is_none() && auth.is_none(),
            "TH-28 violation: cross-origin credentials leaked on request to {req_url}"
        );
    }

    // 2. Offline Network Freeze (`UX-M10`): allocate an unbound loopback port to trigger transient
    // `NetConnectionLost` while offline, then verify Pause, Cancel, and Online-Restoration!
    let unbound_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = unbound_listener.local_addr().unwrap().port();
    drop(unbound_listener);
    let dead_url = format!("http://127.0.0.1:{dead_port}/unreachable.bin");

    platform.set_online(false);

    // 2a. Pause while offline-frozen (deterministic state wait, no blind sleep!)
    let (dl_pause, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(dead_url.clone()),
        url_redacted: dead_url.clone(),
        save_dir: dl_dir.clone(),
        file_name: "offline-pause.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let pause_id = dl_pause.id();
    repo.save(&dl_pause, trace).await.unwrap();
    sup.start_download(dl_pause, None, trace).await.unwrap();
    let _ = wait_download_state(&repo, pause_id, |s| s == "retrying").await;
    sup.pause_download(pause_id, trace).await.unwrap();
    let paused = wait_download_state(&repo, pause_id, |s| s == "paused").await;
    assert_eq!(paused.state().as_slug(), "paused");

    // 2b. Cancel while offline-frozen
    let (dl_cancel, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(dead_url.clone()),
        url_redacted: dead_url.clone(),
        save_dir: dl_dir.clone(),
        file_name: "offline-cancel.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 3_000,
        trace_id: trace,
    })
    .unwrap();
    let cancel_id = dl_cancel.id();
    repo.save(&dl_cancel, trace).await.unwrap();
    sup.start_download(dl_cancel, None, trace).await.unwrap();
    let _ = wait_download_state(&repo, cancel_id, |s| s == "retrying").await;
    sup.cancel_download(cancel_id, true, trace).await.unwrap();

    // 2c. Online restoration wakes offline freeze and resumes retry lifecycle cleanly
    let (dl_wake, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(dead_url.clone()),
        url_redacted: dead_url,
        save_dir: dl_dir.clone(),
        file_name: "offline-wake.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 4_000,
        trace_id: trace,
    })
    .unwrap();
    let wake_id = dl_wake.id();
    repo.save(&dl_wake, trace).await.unwrap();
    sup.start_download(dl_wake, None, trace).await.unwrap();
    let mid = wait_download_state(&repo, wake_id, |s| s == "retrying").await;
    assert_ne!(mid.state().as_slug(), "failed");

    // Flip internet back online -> offline freeze exits (`Ok(true)`) and proceeds to normal retry/fail
    platform.set_online(true);
    let woken = wait_download_state(&repo, wake_id, |s| s == "failed").await;
    assert_eq!(woken.state().as_slug(), "failed");

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

#[tokio::test]
async fn repr_digest_auto_capture_passes_and_tampered_digest_blocks_finalize_with_vtx_intg_001() {
    use vortex_domain::{Checksum, DownloadState, HashAlgorithm};
    use vortex_test_lab::{deterministic_blake3, deterministic_sha256};

    let lab = TestLabServer::spawn().await.unwrap();
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let trace = TraceId::new();
    let clock = Arc::new(SystemClock::new());

    let (db, _) = SqliteDatabase::open_with_self_healing(
        &dir.path().join("vortex.db"),
        &[],
        &dl_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    let repo = Arc::new(SqliteDownloadRepository::new(db.clone()));
    let ev_repo = Arc::new(SqliteEventLogRepository::new(db.clone()));
    let secrets = Arc::new(DpapiSecretStore::new(db, clock.clone()));
    let (cfg_mgr, _) = ConfigManager::load_or_init(&dir.path().join("config.toml"), trace).unwrap();
    let cfg_mgr = Arc::new(cfg_mgr);
    cfg_mgr
        .update(
            AppConfig {
                max_connections_per_download: 4,
                max_retries: 1,
                default_download_dir: dl_dir.clone(),
                ..AppConfig::default()
            },
            trace,
        )
        .await
        .unwrap();

    let platform = Arc::new(StubPlatform::default());
    let http = Arc::new(
        HttpByteSource::new(clock.clone(), HttpClientConfig::for_local_testing()).unwrap(),
    );
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let bus: Arc<dyn EventBus> = Arc::new(BroadcastEventBus::default());
    let sup = EngineSupervisor::start(SupervisorConfig {
        byte_source: http,
        sink_factory,
        download_repo: repo.clone(),
        event_repo: ev_repo,
        secret_store: secrets,
        platform,
        config_port: cfg_mgr,
        event_bus: bus,
        clock,
    });

    // 1a. Automatic RFC 9530 `Repr-Digest: sha-256=:...:` capture & verification pass
    let size_sha: u64 = 1_048_576;
    let url_sha = format!(
        "{}/repr-digest/{size_sha}?seed=41&algo=sha256",
        lab.base_url()
    );
    let (dl_sha, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url_sha.clone()),
        url_redacted: url_sha,
        save_dir: dl_dir.clone(),
        file_name: "auto-sha256.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_000,
        trace_id: trace,
    })
    .unwrap();
    let sha_id = dl_sha.id();
    let sha_final_path = dl_sha.final_path();
    repo.save(&dl_sha, trace).await.unwrap();
    sup.start_download(dl_sha, None, trace).await.unwrap();

    let done_sha = wait_download_state(&repo, sha_id, |s| s == "completed" || s == "failed").await;
    let expected_sha = deterministic_sha256(41, size_sha);
    match done_sha.state() {
        DownloadState::Completed {
            verified_checksum: Some(cs),
            final_size_bytes,
            ..
        } => {
            assert_eq!(*final_size_bytes, size_sha);
            assert_eq!(cs.algorithm(), HashAlgorithm::Sha256);
            assert_eq!(cs.hex_digest(), expected_sha);
        }
        other => panic!("Expected Completed with verified SHA-256 Repr-Digest, got {other:?}"),
    }
    assert!(sha_final_path.exists());
    // On-demand EngineControlPort::compute_file_hash matches exact finalized disk bytes
    let on_demand = sup
        .compute_file_hash(&sha_final_path, HashAlgorithm::Sha256, trace)
        .await
        .unwrap();
    assert_eq!(on_demand, expected_sha);

    // 1b. Automatic RFC 9530 `Repr-Digest: blake3=:...:` capture & multi-core `update_rayon` pass
    let size_b3: u64 = 524_288;
    let url_b3 = format!(
        "{}/repr-digest/{size_b3}?seed=42&algo=blake3",
        lab.base_url()
    );
    let (dl_b3, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url_b3.clone()),
        url_redacted: url_b3,
        save_dir: dl_dir.clone(),
        file_name: "auto-blake3.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 2_000,
        trace_id: trace,
    })
    .unwrap();
    let b3_id = dl_b3.id();
    repo.save(&dl_b3, trace).await.unwrap();
    sup.start_download(dl_b3, None, trace).await.unwrap();

    let done_b3 = wait_download_state(&repo, b3_id, |s| s == "completed" || s == "failed").await;
    let expected_b3 = deterministic_blake3(42, size_b3);
    match done_b3.state() {
        DownloadState::Completed {
            verified_checksum: Some(cs),
            ..
        } => {
            assert_eq!(cs.algorithm(), HashAlgorithm::Blake3);
            assert_eq!(cs.hex_digest(), expected_b3);
        }
        other => panic!("Expected Completed with verified BLAKE3 Repr-Digest, got {other:?}"),
    }

    // 2. Tampered `Repr-Digest` MUST fail with `VTX-INTG-001` and NEVER create `final_path` on disk!
    let size_bad: u64 = 524_288;
    let url_bad = format!(
        "{}/repr-digest/{size_bad}?seed=43&algo=sha256&tamper=1",
        lab.base_url()
    );
    let (dl_bad, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url_bad.clone()),
        url_redacted: url_bad,
        save_dir: dl_dir.clone(),
        file_name: "tampered-artifact.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 3_000,
        trace_id: trace,
    })
    .unwrap();
    let bad_id = dl_bad.id();
    let bad_final_path = dl_bad.final_path();
    let bad_temp_path = dl_bad.temp_path();
    repo.save(&dl_bad, trace).await.unwrap();
    sup.start_download(dl_bad, None, trace).await.unwrap();

    let failed = wait_download_state(&repo, bad_id, |s| s == "failed" || s == "completed").await;
    match failed.state() {
        DownloadState::Failed { error, .. } => {
            assert_eq!(error.code(), ErrorCode::IntgHashMismatch);
        }
        other => panic!("Expected Failed(VTX-INTG-001) on tampered Repr-Digest, got {other:?}"),
    }
    assert!(
        !bad_final_path.exists(),
        "Corrupted file MUST NEVER be renamed to final_path on VTX-INTG-001 mismatch!"
    );
    assert!(
        !bad_temp_path.exists(),
        "Corrupt .vortex staging file must be purged on pre-rename VTX-INTG-001 mismatch (C2-034)"
    );

    // 3. User-provided `expected_hash` ALWAYS takes precedence over a tampered server `Repr-Digest`!
    let size_user: u64 = 262_144;
    let url_user = format!(
        "{}/repr-digest/{size_user}?seed=44&algo=sha256&tamper=1",
        lab.base_url()
    );
    let user_cs =
        Checksum::new(HashAlgorithm::Sha256, &deterministic_sha256(44, size_user)).unwrap();
    let (dl_user, _) = Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url_user.clone()),
        url_redacted: url_user,
        save_dir: dl_dir.clone(),
        file_name: "user-hash-wins.bin".to_owned(),
        category_id: CategoryId::default(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: Some(user_cs.clone()),
        now_ms: 4_000,
        trace_id: trace,
    })
    .unwrap();
    let user_id = dl_user.id();
    let user_final_path = dl_user.final_path();
    repo.save(&dl_user, trace).await.unwrap();
    sup.start_download(dl_user, None, trace).await.unwrap();

    let done_user =
        wait_download_state(&repo, user_id, |s| s == "completed" || s == "failed").await;
    match done_user.state() {
        DownloadState::Completed {
            verified_checksum: Some(cs),
            ..
        } => {
            assert_eq!(cs, &user_cs);
        }
        other => {
            panic!("Expected user-provided hash to override tampered Repr-Digest, got {other:?}")
        }
    }
    assert!(user_final_path.exists());

    sup.shutdown_gracefully(trace).await.unwrap();
    assert_eq!(sup.live_engine_tasks(), 0);
    lab.shutdown();
}

//! Blueprint 01 §4.1 `TH-28` credential pinning regression gates (`C1-079`, `C1-087`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::time::Duration;

use vortex_application::{
    AddDownloadCommand, BrowserHandoffCommand, LinkRefreshCandidateCommand, PrepareAddInput,
    SecretStore,
};
use vortex_domain::{
    ByteRange, Clock, DownloadCommand, DownloadId, Priority, ResumeValidators, WorkerId,
};
use vortex_error::ErrorCode;
use vortex_observability::{ExposeSecret, SecretString};

use crate::common::{ContractHarness, empty_headers};

#[tokio::test]
async fn redirected_and_canonicalized_downloads_pin_secrets_to_initial_origin_never_redirect_target()
 {
    let h = ContractHarness::new("th28-pinning");
    let trace = h.clock.next_trace_id();
    *h.byte_source.redirect_final_url.lock().unwrap() =
        Some("https://cdn-b.other.net/blob.bin".to_owned());

    // 1. Browser handoff redirecting from auth-a.example -> cdn-b.other.net
    let ack = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://auth-a.example/dl".to_owned(),
                final_url: None,
                referrer: Some("https://auth-a.example/page".to_owned()),
                suggested_name: Some("blob.bin".to_owned()),
                mime_type: Some("application/octet-stream".to_owned()),
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: Some(SecretString::from("sid=SECRET_A".to_owned())),
                authorization: Some(SecretString::from("Bearer AUTH_A".to_owned())),
                headers: empty_headers(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: true,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(ack.accepted);
    let dl_id = DownloadId::parse(ack.download_id.as_deref().unwrap()).unwrap();
    let creds = h
        .secrets
        .0
        .lock()
        .unwrap()
        .get(&dl_id)
        .cloned()
        .expect("stored credentials");
    assert_eq!(creds.pinned_origin().as_str(), "https://auth-a.example:443");
    assert_eq!(
        creds.authorization().unwrap().expose_secret(),
        "Bearer AUTH_A"
    );
    assert!(!creds.matches_target_url("https://cdn-b.other.net/blob.bin"));

    // 2. prepare_add_download canonicalizing github.com/blob -> raw.githubusercontent.com
    *h.byte_source.redirect_final_url.lock().unwrap() =
        Some("https://raw.githubusercontent.com/vortex/repo/main/pkg.zip".to_owned());
    let preview = h
        .app
        .prepare_add_download(
            PrepareAddInput {
                url: "https://github.com/vortex/repo/blob/main/pkg.zip".to_owned(),
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=SECRET_A".to_owned())),
                authorization: Some(SecretString::from("Bearer TOK_A".to_owned())),
            },
            trace,
        )
        .await
        .unwrap();

    let last_probe = h.byte_source.seen_requests.lock().unwrap().pop().unwrap();
    assert!(last_probe.cookies.is_none());
    assert!(last_probe.authorization.is_none());

    let staged_id = DownloadId::parse(&preview.staged_id).unwrap();
    let added = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(staged_id),
                url: "https://github.com/vortex/repo/blob/main/pkg.zip".to_owned(),
                referrer: None,
                user_agent: None,
                headers: empty_headers(),
                cookies: None,
                authorization: None,
                file_name: None,
                save_dir: Some(h.dir.0.clone()),
                category_id: None,
                queue_id: None,
                priority: Priority::Normal,
                expected_hash: None,
                auto_start: false,
                overwrite_existing: false,
            },
            trace,
        )
        .await
        .unwrap();
    let added_id = DownloadId::parse(&added.id).unwrap();
    let gh_creds = h
        .secrets
        .0
        .lock()
        .unwrap()
        .get(&added_id)
        .cloned()
        .expect("github credentials");
    assert_eq!(gh_creds.pinned_origin().as_str(), "https://github.com:443");
    assert!(
        !gh_creds.matches_target_url("https://raw.githubusercontent.com/vortex/repo/main/pkg.zip")
    );
}

#[tokio::test]
async fn link_refresh_strips_cross_origin_probe_creds_and_preserves_secret_store_on_db_fail_or_timeout()
 {
    let h = ContractHarness::new("c1-087-link-refresh");
    let trace = h.clock.next_trace_id();
    let now = h.clock.now_unix_ms();

    let (mut dl, _) = vortex_domain::Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::from_clock(h.clock.as_ref()),
        resource: vortex_domain::Resource::new("https://origin-a.test/dl?sig=old".to_owned()),
        url_redacted: "https://origin-a.test/dl?sig=[REDACTED]".to_owned(),
        save_dir: h.dir.0.clone(),
        file_name: "f.bin".to_owned(),
        category_id: vortex_domain::CategoryId::compressed(),
        queue_id: vortex_domain::QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: now,
        trace_id: trace,
    })
    .unwrap();
    let _ = dl.apply(DownloadCommand::StartProbe, now, trace).unwrap();
    let _ = dl
        .apply(
            DownloadCommand::CompleteProbe {
                total_size: Some(1_024),
                supports_range: true,
                validators: ResumeValidators::default(),
                final_url: Some("https://origin-a.test/dl?sig=old".to_owned()),
                resolved_file_name: None,
                queue_full: false,
                final_url_redacted: None,
            },
            now,
            trace,
        )
        .unwrap();
    let _ = dl
        .apply(
            DownloadCommand::RecordProgress {
                worker_id: WorkerId::new(1),
                chunk: ByteRange::new(0, 512, trace).unwrap(),
                speed_fast_bps: 100_000.0,
                speed_slow_bps: 100_000.0,
                eta_secs: Some(1),
            },
            now,
            trace,
        )
        .unwrap();
    let _ = dl
        .apply(
            DownloadCommand::MarkNeedsAttention {
                reason_code: ErrorCode::ResLinkExpired,
                detail: "expired".to_owned(),
            },
            now,
            trace,
        )
        .unwrap();
    h.repo.rows.lock().unwrap().insert(dl.id(), dl.clone());

    let orig_creds = vortex_application::OriginPinnedCredentials::new(
        "https://origin-a.test/dl",
        Some(SecretString::from("sid=ORIG_A")),
        None,
    )
    .unwrap();
    h.secrets.store(dl.id(), &orig_creds, trace).await.unwrap();
    let _ = h.app.begin_link_refresh(dl.id(), trace).await.unwrap();

    // (1) Cross-origin `final_url` + failing `download_repo.save` (`DiskInsufficientSpace`)
    *h.repo.fail_next_save.lock().unwrap() = Some(ErrorCode::DiskInsufficientSpace);
    let ack_db_fail = h
        .app
        .submit_ipc_link_refresh_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-a.test/dl".to_owned(),
                final_url: Some("https://cdn-b.test/f.bin".to_owned()),
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=SEC_A")),
                authorization: Some(SecretString::from("Bearer TOK_A")),
                headers: empty_headers(),
                top_level_site: None,
                is_browser_candidate: true,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(!ack_db_fail.accepted);
    assert!(ack_db_fail.fallback_to_browser);

    // Probe to `cdn-b.test` MUST transmit cookies == None and authorization == None!
    let probe = h.byte_source.seen_requests.lock().unwrap().pop().unwrap();
    assert_eq!(probe.url, "https://cdn-b.test/f.bin");
    assert!(probe.cookies.is_none());
    assert!(probe.authorization.is_none());

    // Original SecretStore credentials & SQLite Download state MUST remain 100% intact!
    let creds_after_db_fail = h.secrets.load(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(
        creds_after_db_fail.cookies().unwrap().expose_secret(),
        "sid=ORIG_A"
    );
    assert_eq!(
        h.repo
            .rows
            .lock()
            .unwrap()
            .get(&dl.id())
            .unwrap()
            .resource()
            .url,
        "https://origin-a.test/dl?sig=old"
    );

    // (2) 1,500ms probe timeout (`tokio::time::pause()`) -> fallback `probe_timeout` & secrets intact!
    *h.byte_source.probe_delay.lock().unwrap() = Some(Duration::from_millis(2_000));
    let ack_timeout = h
        .app
        .submit_ipc_link_refresh_candidate(
            LinkRefreshCandidateCommand {
                download_id: dl.id(),
                url: "https://origin-a.test/dl?sig=slow".to_owned(),
                final_url: None,
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=SEC_SLOW")),
                authorization: None,
                headers: empty_headers(),
                top_level_site: None,
                is_browser_candidate: true,
            },
            trace,
        )
        .await
        .unwrap();
    assert!(!ack_timeout.accepted);
    assert!(ack_timeout.fallback_to_browser);
    assert_eq!(
        ack_timeout.fallback_reason.as_deref(),
        Some("probe_timeout")
    );
    let creds_after_timeout = h.secrets.load(dl.id(), trace).await.unwrap().unwrap();
    assert_eq!(
        creds_after_timeout.cookies().unwrap().expose_secret(),
        "sid=ORIG_A"
    );
}

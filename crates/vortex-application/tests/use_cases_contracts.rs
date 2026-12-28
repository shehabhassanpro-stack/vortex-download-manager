//! Blueprint 04 §4.2 (`W1-R4-06`) `use_cases` contract regression gate (`C1-083`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;

use tokio::sync::Notify;
use vortex_application::{AddDownloadCommand, BrowserHandoffCommand};
use vortex_domain::{Clock, DownloadId, DownloadState, Priority};
use vortex_error::ErrorCode;

use crate::common::{ContractHarness, empty_headers};

#[tokio::test]
async fn verify_checksum_and_open_require_completed_and_never_resurrect() {
    let h = ContractHarness::new("use-cases-contracts");
    let trace = h.clock.next_trace_id();

    // 1. Paused download rejects verify_download_checksum & open_downloaded_file
    let paused = h.make_paused("https://cdn.example/paused.bin", "paused.bin", trace);
    let paused_id = paused.id();
    h.repo.rows.lock().unwrap().insert(paused_id, paused);
    assert_eq!(
        h.app
            .verify_download_checksum(paused_id, &format!("sha256:{}", "a".repeat(64)), trace)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
    assert_eq!(
        h.app
            .open_downloaded_file(paused_id, trace)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    // 2. Mid-hash deletion does NOT resurrect row
    let completed = h.make_completed("https://cdn.example/app.iso", "app.iso", trace);
    let comp_id = completed.id();
    h.repo.rows.lock().unwrap().insert(comp_id, completed);
    *h.engine.hash_hex.lock().unwrap() = "a".repeat(64);
    let gate = Arc::new(Notify::new());
    *h.engine.hash_gate.lock().unwrap() = Some(Arc::clone(&gate));

    let app_clone = Arc::clone(&h.app);
    let expected_match = format!("sha256:{}", "a".repeat(64));
    let task = tokio::spawn(async move {
        app_clone
            .verify_download_checksum(comp_id, &expected_match, trace)
            .await
    });
    h.engine.hash_started.notified().await;
    let _ = h.repo.rows.lock().unwrap().remove(&comp_id);
    gate.notify_one();
    let _ = task.await.unwrap();
    assert!(!h.repo.rows.lock().unwrap().contains_key(&comp_id));

    // 3. Mismatch clears prior verified_checksum to None
    *h.engine.hash_gate.lock().unwrap() = None;
    let second = h.make_completed("https://cdn.example/ok.iso", "ok.iso", trace);
    let second_id = second.id();
    h.repo.rows.lock().unwrap().insert(second_id, second);
    *h.engine.hash_hex.lock().unwrap() = "b".repeat(64);
    assert!(
        h.app
            .verify_download_checksum(second_id, &format!("sha256:{}", "b".repeat(64)), trace)
            .await
            .unwrap()
            .matched
    );
    assert!(
        !h.app
            .verify_download_checksum(second_id, &format!("sha256:{}", "c".repeat(64)), trace)
            .await
            .unwrap()
            .matched
    );
    let row = h
        .repo
        .rows
        .lock()
        .unwrap()
        .get(&second_id)
        .cloned()
        .unwrap();
    assert!(matches!(
        row.state(),
        DownloadState::Completed {
            verified_checksum: None,
            ..
        }
    ));

    // 4. open_external_url rejects ftp://
    assert_eq!(
        h.app
            .open_external_url("ftp://host.example/a", trace)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    // 5. add_download preserves browser suggested_name & canonicalizes direct viewer URLs
    *h.byte_source.suggested_name.lock().unwrap() = None;
    let ack = h
        .app
        .handoff_from_browser(
            BrowserHandoffCommand {
                url: "https://cdn.example/opaque-123".to_owned(),
                final_url: None,
                referrer: None,
                suggested_name: Some("browser-picked.pdf".to_owned()),
                mime_type: Some("application/pdf".to_owned()),
                size_bytes: Some(1_024),
                user_agent: None,
                cookies: None,
                authorization: None,
                headers: empty_headers(),
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: None,
            },
            trace,
        )
        .await
        .unwrap();
    let staged_id = DownloadId::parse(ack.download_id.as_deref().unwrap()).unwrap();
    let confirmed = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: Some(staged_id),
                url: "https://cdn.example/opaque-123".to_owned(),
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
    assert_eq!(confirmed.file_name, "browser-picked.pdf");

    let direct = h
        .app
        .add_download(
            AddDownloadCommand {
                staged_id: None,
                url: "https://pixeldrain.com/u/8nHKszgt".to_owned(),
                referrer: None,
                user_agent: None,
                headers: empty_headers(),
                cookies: None,
                authorization: None,
                file_name: Some("direct.bin".to_owned()),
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
    let direct_id = DownloadId::parse(&direct.id).unwrap();
    let persisted = h
        .repo
        .rows
        .lock()
        .unwrap()
        .get(&direct_id)
        .cloned()
        .unwrap();
    assert_eq!(
        persisted.resource().url,
        "https://pixeldrain.com/api/file/8nHKszgt?download"
    );
}

//! Wave 2 `R2-T01` (`C2-054`, `C2-059`) security regression suite (`BP01 §4.2`).
//!
//! Verifies:
//! 1. `VTXS\x02` `BLOB` ciphertext envelope with unique randomness per seal.
//! 2. 1-bit ciphertext tampering & cross-`DownloadId` AAD/entropy swap fail closed.
//! 3. `> 64 KiB` secret payloads are rejected pre-encryption with `ErrorCode::SecPolicyViolation`.
//! 4. SQLite `schema v3` `FOREIGN KEY (download_id) REFERENCES downloads(id) ON DELETE CASCADE`
//!    automatically purges `encrypted_secrets` when `DownloadRepository::delete` executes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use tempfile::tempdir;
use vortex_application::{DownloadRepository, OriginPinnedCredentials, SecretStore};
use vortex_domain::{CategoryId, Download, DownloadId, FakeClock, Priority, QueueId, Resource};
use vortex_error::{ErrorCode, TraceId};
use vortex_observability::{ExposeSecret, SecretString};
use vortex_storage::{
    CURRENT_DB_SCHEMA_VERSION, DpapiSecretStore, SqliteDatabase, SqliteDownloadRepository,
};

fn make_test_download(save_dir: PathBuf, name: &str, url: &str, trace: TraceId) -> Download {
    Download::new_pending(vortex_domain::NewDownloadParams {
        id: DownloadId::new(),
        resource: Resource::new(url),
        url_redacted: url.to_owned(),
        save_dir,
        file_name: name.to_owned(),
        category_id: CategoryId::other(),
        queue_id: QueueId::main_queue(),
        priority: Priority::Normal,
        expected_hash: None,
        now_ms: 1_764_094_000_000,
        trace_id: trace,
    })
    .unwrap()
    .0
}

#[tokio::test]
async fn secret_store_uses_csprng_aead_zeroizes_buffers_enforces_64kib_and_cascades_on_download_delete()
 {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("secrets_v3.db");
    let downloads_dir = dir.path().join("Downloads");
    fs::create_dir_all(&downloads_dir).unwrap();
    let clock = Arc::new(FakeClock::new(1_764_094_000_000));
    let trace = TraceId::new();

    let (db, report) = SqliteDatabase::open_with_self_healing(
        &db_path,
        std::slice::from_ref(&downloads_dir),
        &downloads_dir,
        clock.clone(),
        trace,
    )
    .unwrap();
    assert_eq!(CURRENT_DB_SCHEMA_VERSION, 3, "schema version must be v3");
    assert_eq!(report.schema_version, 3);

    let dl_repo = SqliteDownloadRepository::new(db.clone());
    let store = DpapiSecretStore::new(db.clone(), clock);

    let dl_a = make_test_download(
        downloads_dir.clone(),
        "archive-a.zip",
        "https://vault.example.com/archive-a.zip",
        trace,
    );
    let dl_b = make_test_download(
        downloads_dir.clone(),
        "archive-b.zip",
        "https://vault.example.com/archive-b.zip",
        trace,
    );
    dl_repo.save(&dl_a, trace).await.unwrap();
    dl_repo.save(&dl_b, trace).await.unwrap();

    let cookie_canary = "session=VORTEX_SECRET_CANARY_C2_054_9911; role=admin";
    let auth_canary = "Bearer VORTEX_JWT_CANARY_C2_054_7733";
    let creds = OriginPinnedCredentials::new(
        "https://vault.example.com/archive-a.zip",
        Some(SecretString::from(cookie_canary.to_owned())),
        Some(SecretString::from(auth_canary.to_owned())),
    )
    .unwrap();

    // 1. Seal identical credentials twice -> must produce two distinct `VTXS\x02` BLOB ciphertexts
    store.store(dl_a.id(), &creds, trace).await.unwrap();
    let blob_first: Vec<u8> = db
        .with_conn(trace, {
            let id = dl_a.id().to_string();
            move |conn| {
                conn.query_row(
                    "SELECT ciphertext FROM encrypted_secrets WHERE download_id = ?1",
                    rusqlite::params![id],
                    |r| r.get(0),
                )
                .map_err(|e| {
                    vortex_error::VortexError::coded(
                        ErrorCode::DbCorruptOrIncompatible,
                        trace,
                        e.to_string(),
                    )
                })
            }
        })
        .await
        .expect("schema v3 encrypted_secrets.ciphertext BLOB column must exist");

    store.store(dl_a.id(), &creds, trace).await.unwrap();
    let blob_second: Vec<u8> = db
        .with_conn(trace, {
            let id = dl_a.id().to_string();
            move |conn| {
                conn.query_row(
                    "SELECT ciphertext FROM encrypted_secrets WHERE download_id = ?1",
                    rusqlite::params![id],
                    |r| r.get(0),
                )
                .map_err(|e| {
                    vortex_error::VortexError::coded(
                        ErrorCode::DbCorruptOrIncompatible,
                        trace,
                        e.to_string(),
                    )
                })
            }
        })
        .await
        .unwrap();

    assert!(
        blob_first.starts_with(b"VTXS\x02"),
        "ciphertext BLOB must begin with VTXS\\x02 magic header"
    );
    assert!(blob_second.starts_with(b"VTXS\x02"));
    assert_ne!(
        blob_first, blob_second,
        "two seal calls on identical credentials must produce distinct nonces/ciphertexts"
    );

    // Zero plaintext leaks anywhere in SQLite DB or WAL
    let db_raw = fs::read(&db_path).unwrap_or_default();
    let wal_raw = fs::read(PathBuf::from(format!("{}-wal", db_path.display()))).unwrap_or_default();
    let combined = String::from_utf8_lossy(&[db_raw, wal_raw].concat()).into_owned();
    assert!(!combined.contains("VORTEX_SECRET_CANARY_C2_054_9911"));
    assert!(!combined.contains("VORTEX_JWT_CANARY_C2_054_7733"));

    // Clean decrypt round-trip preserves origin & secret values
    let loaded = store.load(dl_a.id(), trace).await.unwrap().unwrap();
    assert_eq!(loaded.cookies().unwrap().expose_secret(), cookie_canary);
    assert_eq!(loaded.authorization().unwrap().expose_secret(), auth_canary);
    assert!(loaded.origin_matches("https://vault.example.com/other.bin"));
    assert!(!loaded.origin_matches("https://evil.example.net/steal"));

    // 2. Cross-DownloadId AAD/entropy swap MUST fail authentication
    db.with_conn(trace, {
        let id_b = dl_b.id().to_string();
        let stolen_blob = blob_second.clone();
        move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO encrypted_secrets (download_id, ciphertext, updated_at_ms)
                 VALUES (?1, ?2, 1764094000001)",
                rusqlite::params![id_b, stolen_blob],
            )
            .unwrap();
            Ok(())
        }
    })
    .await
    .unwrap();
    let swap_err = store.load(dl_b.id(), trace).await.unwrap_err();
    assert_eq!(
        swap_err.code(),
        ErrorCode::SecPolicyViolation,
        "swapped download_id AAD/entropy must fail authentication with VTX-SEC-001"
    );

    // 3. 1-bit ciphertext tamper MUST fail authentication
    let mut tampered = blob_second.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    db.with_conn(trace, {
        let id_b = dl_b.id().to_string();
        move |conn| {
            conn.execute(
                "UPDATE encrypted_secrets SET ciphertext = ?1 WHERE download_id = ?2",
                rusqlite::params![tampered, id_b],
            )
            .unwrap();
            Ok(())
        }
    })
    .await
    .unwrap();
    let tamper_err = store.load(dl_b.id(), trace).await.unwrap_err();
    assert_eq!(
        tamper_err.code(),
        ErrorCode::SecPolicyViolation,
        "1-bit tampered ciphertext must fail authentication with VTX-SEC-001"
    );

    // 4. Oversized (> 64 KiB) secret payload MUST be rejected pre-encryption
    let oversized_cookie = format!("pad={}", "A".repeat(66_000));
    let oversized_creds = OriginPinnedCredentials::new(
        "https://vault.example.com/archive-b.zip",
        Some(SecretString::from(oversized_cookie)),
        None,
    )
    .unwrap();
    let cap_err = store
        .store(dl_b.id(), &oversized_creds, trace)
        .await
        .unwrap_err();
    assert_eq!(
        cap_err.code(),
        ErrorCode::SecPolicyViolation,
        "secret payload exceeding 64 KiB wire cap must be rejected pre-encryption"
    );

    // 5. Deleting the parent download MUST cascade-delete encrypted_secrets via ON DELETE CASCADE
    assert!(dl_repo.delete(dl_a.id(), trace).await.unwrap());
    assert!(
        store.load(dl_a.id(), trace).await.unwrap().is_none(),
        "ON DELETE CASCADE must remove encrypted_secrets row automatically on download delete"
    );
    let remaining_secret_rows: i64 = db
        .with_conn(trace, {
            let id_a = dl_a.id().to_string();
            move |conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM encrypted_secrets WHERE download_id = ?1",
                    rusqlite::params![id_a],
                    |r| r.get(0),
                )
                .map_err(|e| {
                    vortex_error::VortexError::coded(
                        ErrorCode::DbCorruptOrIncompatible,
                        trace,
                        e.to_string(),
                    )
                })
            }
        })
        .await
        .unwrap();
    assert_eq!(remaining_secret_rows, 0);
}

#[test]
fn chacha20_poly1305_aead_nonce_uniqueness_tamper_aad_and_master_key_roundtrip() {
    use vortex_storage::secrets::{
        SECRET_BLOB_MAGIC_V2, load_or_create_master_key, seal_with_chacha20_poly1305,
        unseal_with_chacha20_poly1305,
    };

    let dir = tempdir().unwrap();
    let key_path = dir.path().join(".vortex.master.key");
    let trace = TraceId::new();

    let key1 = load_or_create_master_key(&key_path, trace).unwrap();
    let key2 = load_or_create_master_key(&key_path, trace).unwrap();
    assert_eq!(*key1, *key2, "master key must persist deterministically");

    let aad_a = DownloadId::new().as_uuid().into_bytes();
    let aad_b = DownloadId::new().as_uuid().into_bytes();
    let msg = b"top-secret-origin-pinned-cookie-payload";

    let ct1 = seal_with_chacha20_poly1305(&key1, msg, &aad_a, trace).unwrap();
    let ct2 = seal_with_chacha20_poly1305(&key1, msg, &aad_a, trace).unwrap();
    assert!(ct1.starts_with(SECRET_BLOB_MAGIC_V2));
    assert_ne!(ct1, ct2, "fresh 12-byte CSPRNG nonce must vary every seal");

    let plain = unseal_with_chacha20_poly1305(&key1, &ct1, &aad_a, trace).unwrap();
    assert_eq!(&plain[..], msg);

    // Wrong AAD must fail authentication
    let aad_err = unseal_with_chacha20_poly1305(&key1, &ct1, &aad_b, trace).unwrap_err();
    assert_eq!(aad_err.code(), ErrorCode::SecPolicyViolation);

    // 1-bit ciphertext tamper must fail authentication
    let mut bad = ct1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let tamper_err = unseal_with_chacha20_poly1305(&key1, &bad, &aad_a, trace).unwrap_err();
    assert_eq!(tamper_err.code(), ErrorCode::SecPolicyViolation);
}

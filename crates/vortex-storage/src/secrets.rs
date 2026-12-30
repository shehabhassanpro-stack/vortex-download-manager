//! Encrypted `SecretStore` (`P1-T10`, `TH-08`, `C2-054` — zero plaintext on disk,
//! zero-reallocation `Zeroizing` wire encoding, `spawn_blocking` DPAPI with LLVM-DSE-proof
//! volatile zeroization prior to `LocalFree`, and `ring::aead::CHACHA20_POLY1305` on non-Windows).

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use vortex_application::{AppResult, OriginPinnedCredentials, SecretStore};
use vortex_domain::{Clock, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use zeroize::Zeroizing;

use crate::db::{SqliteDatabase, map_sql_err};
#[cfg(not(any(test, feature = "test-utils")))]
use crate::secrets_codec::SECRET_BLOB_MAGIC_V2;
#[cfg(any(test, feature = "test-utils"))]
pub use crate::secrets_codec::{
    SECRET_BLOB_MAGIC_V2, load_or_create_master_key, seal_with_chacha20_poly1305,
    unseal_with_chacha20_poly1305,
};
use crate::secrets_codec::{
    decode_legacy_json_envelope, decode_secret_envelope_fixed, encode_secret_envelope_fixed,
};
#[cfg(all(not(windows), not(any(test, feature = "test-utils"))))]
use crate::secrets_codec::{
    load_or_create_master_key, seal_with_chacha20_poly1305, unseal_with_chacha20_poly1305,
};

/// DPAPI/AEAD-backed encrypted secret store persisting opaque `BLOB` ciphertext in SQLite's
/// `encrypted_secrets` table (`ON DELETE CASCADE` referencing `downloads(id)` — `C2-054`).
#[derive(Debug, Clone)]
pub struct DpapiSecretStore {
    db: SqliteDatabase,
    clock: Arc<dyn Clock>,
    master_key_path: PathBuf,
}

impl DpapiSecretStore {
    /// Creates a new [`DpapiSecretStore`].
    #[must_use]
    pub fn new(db: SqliteDatabase, clock: Arc<dyn Clock>) -> Self {
        let master_key_path = db
            .db_path()
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
            .join(".vortex.master.key");
        Self {
            db,
            clock,
            master_key_path,
        }
    }
}

#[async_trait]
impl SecretStore for DpapiSecretStore {
    async fn store(
        &self,
        download_id: DownloadId,
        creds: &OriginPinnedCredentials,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if !creds.has_secrets() {
            return self.delete(download_id, trace_id).await;
        }

        let plaintext = encode_secret_envelope_fixed(creds, trace_id)?;
        let entropy = download_id.as_uuid().into_bytes();
        let key_path = self.master_key_path.clone();

        // Offload blocking DPAPI ALPC / AEAD key I/O off Tokio worker threads (`INV-MEM-02`).
        let ciphertext = tokio::task::spawn_blocking(move || {
            seal_secret_blob(plaintext, entropy, &key_path, trace_id)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Secret sealing blocking task panicked: {join_err}"),
            )
        })??;

        let now_ms = self.clock.now_unix_ms();
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.execute(
                    "INSERT INTO encrypted_secrets (download_id, ciphertext, updated_at_ms)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(download_id) DO UPDATE SET
                        ciphertext = excluded.ciphertext,
                        updated_at_ms = excluded.updated_at_ms",
                    params![download_id.to_string(), ciphertext, now_ms],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))
            })
            .await
    }

    async fn load(
        &self,
        download_id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>> {
        let blob_opt: Option<Vec<u8>> = self
            .db
            .with_reader(trace_id, move |conn| {
                conn.query_row(
                    "SELECT ciphertext FROM encrypted_secrets WHERE download_id = ?1",
                    params![download_id.to_string()],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|e| map_sql_err(&e, trace_id))
            })
            .await?;

        let Some(blob) = blob_opt else {
            return Ok(None);
        };

        let is_v2 = blob.starts_with(SECRET_BLOB_MAGIC_V2);
        let entropy = download_id.as_uuid().into_bytes();
        let key_path = self.master_key_path.clone();

        let decrypted = tokio::task::spawn_blocking(move || {
            unseal_secret_blob(&blob, is_v2, entropy, &key_path, trace_id)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("Secret unsealing blocking task panicked: {join_err}"),
            )
        })??;

        if is_v2 {
            decode_secret_envelope_fixed(&decrypted, trace_id)
        } else {
            decode_legacy_json_envelope(&decrypted, trace_id)
        }
    }

    async fn delete(&self, download_id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.db
            .with_conn(trace_id, move |conn| {
                conn.execute(
                    "DELETE FROM encrypted_secrets WHERE download_id = ?1",
                    params![download_id.to_string()],
                )
                .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }
}

#[cfg(windows)]
struct DpapiLocalBlobGuard {
    ptr: *mut u8,
    len: usize,
    zeroize_on_drop: bool,
}

#[cfg(windows)]
impl DpapiLocalBlobGuard {
    #[allow(unsafe_code)]
    fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: `self.ptr` was returned by a successful Win32 `CryptProtectData` or
        // `CryptUnprotectData` call and remains valid for `self.len` bytes until `Drop` calls `LocalFree`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(windows)]
impl Drop for DpapiLocalBlobGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if !self.ptr.is_null() {
            if self.zeroize_on_drop && self.len > 0 {
                // SAFETY: `self.ptr` points to `self.len` writable bytes allocated by Win32
                // `LocalAlloc` inside `CryptUnprotectData`; `Zeroize::zeroize` performs volatile
                // writes immune to LLVM ThinLTO Dead-Store Elimination prior to `LocalFree`.
                unsafe {
                    std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                }
            }
            // SAFETY: Releases the Win32 `LocalAlloc` buffer returned by DPAPI exactly once
            // across all normal return, error, and panic-unwind paths.
            unsafe {
                let _ = windows_sys::Win32::Foundation::LocalFree(self.ptr.cast());
            }
            self.ptr = std::ptr::null_mut();
            self.len = 0;
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn seal_secret_blob(
    mut plaintext: Zeroizing<Vec<u8>>,
    entropy: [u8; 16],
    _master_key_path: &std::path::Path,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let cb_data = u32::try_from(plaintext.len()).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Secret payload exceeds Win32 DPAPI u32 length limit",
        )
    })?;
    let mut ent_buf = Zeroizing::new(entropy);
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: plaintext.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: 16,
        pbData: ent_buf.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: `in_blob` and `ent_blob` point to valid initialized mutable buffers whose lengths
    // fit in `u32` and outlive the synchronous `CryptProtectData` Win32 call; `out_blob` is
    // zero-initialized and wrapped immediately in `DpapiLocalBlobGuard`.
    let ok = unsafe {
        CryptProtectData(
            &raw const in_blob,
            std::ptr::null(),
            &raw const ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    drop(plaintext);
    drop(ent_buf);

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Windows DPAPI CryptProtectData failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }

    let guard = DpapiLocalBlobGuard {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
        zeroize_on_drop: false,
    };
    let mut out = Vec::with_capacity(SECRET_BLOB_MAGIC_V2.len() + guard.len);
    out.extend_from_slice(SECRET_BLOB_MAGIC_V2);
    out.extend_from_slice(guard.as_slice());
    Ok(out)
}

#[cfg(windows)]
fn extract_dpapi_ciphertext(
    blob: &[u8],
    is_v2: bool,
    trace_id: TraceId,
) -> AppResult<(Vec<u8>, u32)> {
    let raw_dpapi = if is_v2 {
        blob.get(SECRET_BLOB_MAGIC_V2.len()..).unwrap_or(&[])
    } else {
        blob
    };
    if raw_dpapi.is_empty() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Encrypted secret blob is empty",
        ));
    }
    let cb_data = u32::try_from(raw_dpapi.len()).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Encrypted secret blob exceeds Win32 DPAPI u32 length limit",
        )
    })?;
    Ok((raw_dpapi.to_vec(), cb_data))
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn unseal_secret_blob(
    blob: &[u8],
    is_v2: bool,
    entropy: [u8; 16],
    _master_key_path: &std::path::Path,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let (mut in_buf, cb_data) = extract_dpapi_ciphertext(blob, is_v2, trace_id)?;
    let mut ent_buf = Zeroizing::new(entropy);
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: in_buf.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: 16,
        pbData: ent_buf.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: `in_blob` and `ent_blob` point to valid initialized mutable buffers outliving
    // `CryptUnprotectData`; `out_blob` is wrapped immediately in `DpapiLocalBlobGuard` with
    // `zeroize_on_drop = true` so the Win32 `LocalAlloc` plaintext is volatile-wiped before `LocalFree`.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const in_blob,
            std::ptr::null_mut(),
            &raw const ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    drop(ent_buf);

    if ok == 0 || out_blob.pbData.is_null() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Windows DPAPI CryptUnprotectData failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }

    let guard = DpapiLocalBlobGuard {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
        zeroize_on_drop: true,
    };
    Ok(Zeroizing::new(guard.as_slice().to_vec()))
}

#[cfg(not(windows))]
fn seal_secret_blob(
    plaintext: Zeroizing<Vec<u8>>,
    entropy: [u8; 16],
    master_key_path: &std::path::Path,
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let key = load_or_create_master_key(master_key_path, trace_id)?;
    seal_with_chacha20_poly1305(&key, &plaintext, &entropy, trace_id)
}

#[cfg(not(windows))]
fn unseal_secret_blob(
    blob: &[u8],
    is_v2: bool,
    entropy: [u8; 16],
    master_key_path: &std::path::Path,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    if !is_v2 {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Legacy non-AEAD secret blobs are unsupported on non-Windows targets",
        ));
    }
    let key = load_or_create_master_key(master_key_path, trace_id)?;
    unseal_with_chacha20_poly1305(&key, blob, &entropy, trace_id)
}

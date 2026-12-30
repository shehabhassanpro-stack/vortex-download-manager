//! Zero-reallocation fixed-capacity secret envelope codec (`INV-MEM-01`) and CSPRNG
//! `ring::aead::CHACHA20_POLY1305` authenticated encryption (`INV-MEM-03`, `C2-054`).

#[cfg(any(not(windows), test, feature = "test-utils"))]
use std::fs::{self, File, OpenOptions};
#[cfg(any(not(windows), test, feature = "test-utils"))]
use std::io::Write;
#[cfg(any(not(windows), test, feature = "test-utils"))]
use std::path::Path;

#[cfg(any(not(windows), test, feature = "test-utils"))]
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
#[cfg(any(not(windows), test, feature = "test-utils"))]
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use vortex_application::{AppResult, OriginPinnedCredentials};
use vortex_domain::OriginKey;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

/// Maximum permitted encoded secret envelope size (`64 KiB` — `C2-054`).
const MAX_SECRET_WIRE_BYTES: usize = 64 * 1024;

/// Versioned magic prefix on every `v3` `encrypted_secrets.ciphertext` `BLOB` (`C2-054`).
pub const SECRET_BLOB_MAGIC_V2: &[u8; 5] = b"VTXS\x02";

const WIRE_VERSION_V2: u8 = 0x02;
const WIRE_HEADER_LEN: usize = 1 + 2 + 4 + 4;
#[cfg(any(not(windows), test, feature = "test-utils"))]
const AEAD_NONCE_LEN: usize = 12;
#[cfg(any(not(windows), test, feature = "test-utils"))]
const MASTER_KEY_LEN: usize = 32;

/// Encodes [`OriginPinnedCredentials`] into an exact-capacity `Zeroizing<Vec<u8>>` binary
/// envelope with ZERO heap reallocations and strict `<= 64 KiB` enforcement (`INV-MEM-01`).
///
/// Format: `[version: 1B = 0x02][origin_len: u16 LE][cookies_len: u32 LE][auth_len: u32 LE][origin][cookies][auth]`.
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if encoded length exceeds [`MAX_SECRET_WIRE_BYTES`].
pub(crate) fn encode_secret_envelope_fixed(
    creds: &OriginPinnedCredentials,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let origin = creds.pinned_origin().as_str().as_bytes();
    let cookies = creds
        .cookies()
        .map_or(&[][..], |s| s.expose_secret().as_bytes());
    let auth = creds
        .authorization()
        .map_or(&[][..], |s| s.expose_secret().as_bytes());

    let origin_len = u16::try_from(origin.len()).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Pinned origin length exceeds binary wire limit",
        )
    })?;
    let cookies_len = u32::try_from(cookies.len()).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Cookies length exceeds binary wire limit",
        )
    })?;
    let auth_len = u32::try_from(auth.len()).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Authorization length exceeds binary wire limit",
        )
    })?;

    let total_len = WIRE_HEADER_LEN
        .checked_add(origin.len())
        .and_then(|v| v.checked_add(cookies.len()))
        .and_then(|v| v.checked_add(auth.len()))
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Secret payload length overflow",
            )
        })?;

    if total_len > MAX_SECRET_WIRE_BYTES {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Secret payload ({total_len} bytes) exceeds maximum {MAX_SECRET_WIRE_BYTES} bytes"
            ),
        ));
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(total_len));
    buf.push(WIRE_VERSION_V2);
    buf.extend_from_slice(&origin_len.to_le_bytes());
    buf.extend_from_slice(&cookies_len.to_le_bytes());
    buf.extend_from_slice(&auth_len.to_le_bytes());
    buf.extend_from_slice(origin);
    buf.extend_from_slice(cookies);
    buf.extend_from_slice(auth);
    debug_assert_eq!(buf.len(), total_len);
    debug_assert_eq!(buf.capacity(), total_len);
    Ok(buf)
}

/// Decodes a `V2` binary secret envelope directly into exact-capacity [`SecretString`]s (`INV-MEM-01`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if framing, bounds, UTF-8, or origin validation fails.
pub(crate) fn decode_secret_envelope_fixed(
    plaintext: &[u8],
    trace_id: TraceId,
) -> AppResult<Option<OriginPinnedCredentials>> {
    if plaintext.len() < WIRE_HEADER_LEN || plaintext.len() > MAX_SECRET_WIRE_BYTES {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Decrypted secret envelope has invalid length",
        ));
    }
    if plaintext.first().copied() != Some(WIRE_VERSION_V2) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Decrypted secret envelope version mismatch",
        ));
    }

    let origin_len = usize::from(read_u16_le(plaintext, 1, trace_id)?);
    let cookies_len = usize::try_from(read_u32_le(plaintext, 3, trace_id)?).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Invalid cookies length in secret envelope",
        )
    })?;
    let auth_len = usize::try_from(read_u32_le(plaintext, 7, trace_id)?).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Invalid authorization length in secret envelope",
        )
    })?;

    let expected_total = WIRE_HEADER_LEN
        .checked_add(origin_len)
        .and_then(|v| v.checked_add(cookies_len))
        .and_then(|v| v.checked_add(auth_len));
    if expected_total != Some(plaintext.len()) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Decrypted secret envelope length framing mismatch",
        ));
    }

    let origin_end = WIRE_HEADER_LEN + origin_len;
    let cookies_end = origin_end + cookies_len;
    let origin_slice = plaintext.get(WIRE_HEADER_LEN..origin_end).unwrap_or(&[]);
    let cookies_slice = plaintext.get(origin_end..cookies_end).unwrap_or(&[]);
    let auth_slice = plaintext.get(cookies_end..).unwrap_or(&[]);

    let origin_str = std::str::from_utf8(origin_slice).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Secret envelope origin is not valid UTF-8",
        )
    })?;
    let Ok(origin_key) = OriginKey::try_from(origin_str.to_owned()) else {
        return Ok(None);
    };

    let cookies = secret_string_from_exact_slice(cookies_slice, trace_id)?;
    let authorization = secret_string_from_exact_slice(auth_slice, trace_id)?;
    Ok(OriginPinnedCredentials::with_verified_origin(
        origin_key,
        cookies,
        authorization,
    ))
}

/// Converts a non-empty UTF-8 secret slice into a [`SecretString`] with exact `capacity == len`
/// so `String::into_boxed_str` performs ZERO `shrink_to_fit()` heap copies (`INV-MEM-01`).
fn secret_string_from_exact_slice(
    slice: &[u8],
    trace_id: TraceId,
) -> AppResult<Option<SecretString>> {
    if slice.is_empty() {
        return Ok(None);
    }
    if std::str::from_utf8(slice).is_err() {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Secret envelope field is not valid UTF-8",
        ));
    }
    let mut exact: Box<[u8]> = vec![0_u8; slice.len()].into_boxed_slice();
    exact.copy_from_slice(slice);
    match String::from_utf8(Vec::from(exact)) {
        Ok(valid) => {
            debug_assert_eq!(valid.len(), valid.capacity());
            Ok(Some(SecretString::new(valid.into_boxed_str())))
        }
        Err(err) => {
            let mut leaked = err.into_bytes();
            leaked.zeroize();
            Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Secret envelope UTF-8 conversion failed",
            ))
        }
    }
}

#[derive(Deserialize)]
struct LegacyWireSecretPayload {
    cookies: Option<String>,
    authorization: Option<String>,
    #[serde(default)]
    origin_key: Option<String>,
}

impl Drop for LegacyWireSecretPayload {
    fn drop(&mut self) {
        if let Some(c) = &mut self.cookies {
            c.zeroize();
        }
        if let Some(a) = &mut self.authorization {
            a.zeroize();
        }
        if let Some(o) = &mut self.origin_key {
            o.zeroize();
        }
    }
}

/// Decodes a migrated legacy `v2` JSON secret payload into [`OriginPinnedCredentials`].
pub(crate) fn decode_legacy_json_envelope(
    plaintext: &[u8],
    trace_id: TraceId,
) -> AppResult<Option<OriginPinnedCredentials>> {
    let wire: LegacyWireSecretPayload = serde_json::from_slice(plaintext).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Legacy secret payload JSON invalid",
        )
    })?;
    let Some(raw_origin) = wire.origin_key.as_deref() else {
        return Ok(None);
    };
    let Ok(origin_key) = OriginKey::try_from(raw_origin.to_owned()) else {
        return Ok(None);
    };
    let cookies = match wire.cookies.as_deref() {
        Some(c) => secret_string_from_exact_slice(c.as_bytes(), trace_id)?,
        None => None,
    };
    let authorization = match wire.authorization.as_deref() {
        Some(a) => secret_string_from_exact_slice(a.as_bytes(), trace_id)?,
        None => None,
    };
    Ok(OriginPinnedCredentials::with_verified_origin(
        origin_key,
        cookies,
        authorization,
    ))
}

/// Seals `plaintext` with `ring::aead::CHACHA20_POLY1305`, a fresh 12-byte CSPRNG nonce,
/// `Aad::from(download_id)`, and the `VTXS\x02` header (`INV-MEM-03`, `C2-054`).
///
/// # Errors
/// Returns `VTX-SEC-001` on CSPRNG or AEAD sealing failure.
#[cfg(any(not(windows), test, feature = "test-utils"))]
pub fn seal_with_chacha20_poly1305(
    master_key: &[u8; MASTER_KEY_LEN],
    plaintext: &[u8],
    aad_download_id: &[u8; 16],
    trace_id: TraceId,
) -> AppResult<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0_u8; AEAD_NONCE_LEN];
    rng.fill(&mut nonce_bytes).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "CSPRNG failed generating AEAD nonce",
        )
    })?;

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, master_key).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Invalid ChaCha20-Poly1305 master key",
        )
    })?;
    let key = LessSafeKey::new(unbound);

    let mut in_out = Zeroizing::new(Vec::with_capacity(
        plaintext.len() + CHACHA20_POLY1305.tag_len(),
    ));
    in_out.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad_download_id.as_slice()),
        &mut *in_out,
    )
    .map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "ChaCha20-Poly1305 sealing failed",
        )
    })?;

    let mut out = Vec::with_capacity(SECRET_BLOB_MAGIC_V2.len() + AEAD_NONCE_LEN + in_out.len());
    out.extend_from_slice(SECRET_BLOB_MAGIC_V2);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Unseals a `VTXS\x02 || nonce(12) || ciphertext || tag(16)` AEAD blob (`INV-MEM-03`, `C2-054`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) on header mismatch, truncation, or tag/AAD failure.
#[cfg(any(not(windows), test, feature = "test-utils"))]
pub fn unseal_with_chacha20_poly1305(
    master_key: &[u8; MASTER_KEY_LEN],
    blob: &[u8],
    aad_download_id: &[u8; 16],
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let min_len = SECRET_BLOB_MAGIC_V2.len() + AEAD_NONCE_LEN + CHACHA20_POLY1305.tag_len();
    if blob.len() < min_len || !blob.starts_with(SECRET_BLOB_MAGIC_V2) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "AEAD secret blob header or length invalid",
        ));
    }

    let nonce_start = SECRET_BLOB_MAGIC_V2.len();
    let ct_start = nonce_start + AEAD_NONCE_LEN;
    let nonce_slice = blob.get(nonce_start..ct_start).unwrap_or(&[]);
    let nonce_bytes: [u8; AEAD_NONCE_LEN] = nonce_slice.try_into().map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "AEAD secret blob missing 12-byte nonce",
        )
    })?;
    let ct_and_tag = blob.get(ct_start..).unwrap_or(&[]);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, master_key).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Invalid ChaCha20-Poly1305 master key",
        )
    })?;
    let key = LessSafeKey::new(unbound);

    let mut work = Zeroizing::new(ct_and_tag.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_download_id.as_slice()),
            &mut work,
        )
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "AEAD secret authentication failed",
            )
        })?
        .len();
    work.truncate(plain_len);
    Ok(work)
}

/// Loads or atomically creates a `32`-byte CSPRNG master key file (`0600` on Unix, rejecting symlinks).
///
/// # Errors
/// Returns `VTX-SEC-001` if the key file is a symlink, corrupt, or cannot be created securely.
#[cfg(any(not(windows), test, feature = "test-utils"))]
pub fn load_or_create_master_key(
    key_path: &Path,
    trace_id: TraceId,
) -> AppResult<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    if let Ok(meta) = fs::symlink_metadata(key_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Secret master key path must be a regular non-symlink file",
            ));
        }
        let raw = Zeroizing::new(fs::read(key_path).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed reading secret master key: {e}"),
            )
        })?);
        let key: [u8; MASTER_KEY_LEN] = raw.as_slice().try_into().map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Secret master key file has invalid length",
            )
        })?;
        return Ok(Zeroizing::new(key));
    }

    let rng = SystemRandom::new();
    let mut key = Zeroizing::new([0_u8; MASTER_KEY_LEN]);
    rng.fill(&mut *key).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "CSPRNG failed generating 256-bit secret master key",
        )
    })?;

    write_master_key_atomic(key_path, &key, trace_id)?;
    Ok(key)
}

#[cfg(any(not(windows), test, feature = "test-utils"))]
fn write_master_key_atomic(
    key_path: &Path,
    key: &[u8; MASTER_KEY_LEN],
    trace_id: TraceId,
) -> AppResult<()> {
    let tmp_path = key_path.with_extension("key.tmp");
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts.open(&tmp_path).map_err(|e| {
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed creating temporary master key file: {e}"),
        )
    })?;
    if let Err(e) = file.write_all(key).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(VortexError::coded(
            ErrorCode::DiskInsufficientSpace,
            trace_id,
            format!("Failed writing secret master key: {e}"),
        ));
    }
    drop(file);
    fs::rename(&tmp_path, key_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        VortexError::coded(
            ErrorCode::DiskPermissionDenied,
            trace_id,
            format!("Failed installing secret master key: {e}"),
        )
    })
}

fn read_u16_le(buf: &[u8], offset: usize, trace_id: TraceId) -> AppResult<u16> {
    let bytes: [u8; 2] = buf
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Truncated u16 in secret envelope",
            )
        })?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize, trace_id: TraceId) -> AppResult<u32> {
    let bytes: [u8; 4] = buf
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Truncated u32 in secret envelope",
            )
        })?;
    Ok(u32::from_le_bytes(bytes))
}

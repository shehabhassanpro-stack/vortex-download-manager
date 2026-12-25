//! High-speed, 100% safe cryptographic [`IntegrityVerifier`] (`P2-T04`).
//!
//! Avoids `unsafe` memory mapping (`mmap`) on Windows `.vortex` handles so antivirus scanners and
//! atomic rename transitions never suffer handle-lock races. Instead, streams large filled buffers
//! inside `tokio::task::spawn_blocking`:
//! - `BLAKE3`: `4 MiB` read buffer fed into `blake3::Hasher::update_rayon` (multi-core AVX2/AVX-512
//!   Merkle tree parallelism, zero `unsafe`).
//! - `SHA-256` (SHA-NI), `SHA-1`, `MD5`: `2 MiB` read buffer with hardware-accelerated digest crates.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::Path;

use vortex_application::AppResult;
use vortex_domain::{Checksum, HashAlgorithm};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::space::{map_disk_io_error, to_os_extended_path};

/// Streaming read buffer size for multi-core `BLAKE3` (`update_rayon`) hashing (`4 MiB`).
pub const BLAKE3_RAYON_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Streaming read buffer size for `SHA-256`, `SHA-1`, and `MD5` hashing (`2 MiB`).
pub const STREAM_HASH_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Stateless cryptographic file digest & verification engine (`P2-T04`).
#[derive(Debug, Clone, Copy, Default)]
pub struct IntegrityVerifier;

impl IntegrityVerifier {
    /// Computes the lowercase hexadecimal digest of `path` synchronously using safe buffered I/O.
    ///
    /// # Errors
    /// Returns a typed `VTX-DISK-*` error if `path` cannot be opened or read.
    pub fn compute_file_digest_sync(
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let ext = to_os_extended_path(path);
        let mut file = File::open(&ext).map_err(|e| map_disk_io_error(&e, path, trace_id))?;

        match algorithm {
            HashAlgorithm::Blake3 => compute_blake3_rayon(&mut file, path, trace_id),
            HashAlgorithm::Sha256 => {
                compute_streaming_digest::<sha2::Sha256>(&mut file, path, trace_id)
            }
            HashAlgorithm::Sha1 => {
                compute_streaming_digest::<sha1::Sha1>(&mut file, path, trace_id)
            }
            HashAlgorithm::Md5 => compute_streaming_digest::<md5::Md5>(&mut file, path, trace_id),
        }
    }

    /// Computes the lowercase hexadecimal digest of `path` on Tokio's blocking thread pool.
    ///
    /// # Errors
    /// Returns a typed `VTX-DISK-*` error on I/O failure or `VTX-BUG-001` on worker panic.
    pub async fn compute_file_digest(
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let owned_path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            Self::compute_file_digest_sync(&owned_path, algorithm, trace_id)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IntegrityVerifier blocking task panicked: {e}"),
            )
        })?
    }

    /// Verifies `path` synchronously against `expected`, returning the verified lowercase hex digest.
    ///
    /// # Errors
    /// Returns `VTX-INTG-001` (`IntgHashMismatch`) on digest mismatch, or `VTX-DISK-*` on I/O failure.
    pub fn verify_file_sync(
        path: &Path,
        expected: &Checksum,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let actual_hex = Self::compute_file_digest_sync(path, expected.algorithm(), trace_id)?;
        if expected.matches_hex(&actual_hex) {
            return Ok(actual_hex);
        }
        Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Cryptographic digest mismatch for {}: expected {expected}, computed {}:{}",
                path.display(),
                expected.algorithm().as_str(),
                actual_hex
            ),
        ))
    }

    /// Verifies `path` asynchronously against `expected`, returning the verified lowercase hex digest.
    ///
    /// # Errors
    /// Returns `VTX-INTG-001` (`IntgHashMismatch`) on digest mismatch, `VTX-DISK-*` on I/O failure,
    /// or `VTX-BUG-001` on blocking worker panic.
    pub async fn verify_file(
        path: &Path,
        expected: &Checksum,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let owned_path = path.to_path_buf();
        let expected_owned = expected.clone();
        tokio::task::spawn_blocking(move || {
            Self::verify_file_sync(&owned_path, &expected_owned, trace_id)
        })
        .await
        .map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("IntegrityVerifier verify task panicked: {e}"),
            )
        })?
    }
}

fn compute_blake3_rayon(file: &mut File, path: &Path, trace_id: TraceId) -> AppResult<String> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0_u8; BLAKE3_RAYON_BUF_BYTES];

    loop {
        let n = read_chunk_filled(file, &mut buf, path, trace_id)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update_rayon(chunk);
        }
    }

    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_streaming_digest<D: sha2::Digest>(
    file: &mut File,
    path: &Path,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut hasher = D::new();
    let mut buf = vec![0_u8; STREAM_HASH_BUF_BYTES];

    loop {
        let n = read_chunk_filled(file, &mut buf, path, trace_id)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }

    Ok(hex_lower(&hasher.finalize()))
}

/// Fills `buf` up to capacity or EOF so multi-core `BLAKE3` (`update_rayon`) always receives large
/// contiguous blocks without short-read under-utilization.
fn read_chunk_filled(
    file: &mut File,
    buf: &mut [u8],
    path: &Path,
    trace_id: TraceId,
) -> AppResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(slot) = buf.get_mut(filled..) else {
            break;
        };
        match file.read(slot) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(map_disk_io_error(&err, path, trace_id)),
        }
    }
    Ok(filled)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Write as _;

    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn computes_and_verifies_multi_mib_blake3_rayon_sha256_sha1_and_md5() {
        use sha2::Digest as _;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("payload-5.5mib.bin");
        // 5.5 MiB spans multiple 4 MiB `update_rayon` chunks + multiple 2 MiB streaming chunks!
        let payload_len: usize = (5 * 1024 * 1024) + (512 * 1024);
        let payload: Vec<u8> = (0_usize..payload_len)
            .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(17)) & 0xFF).unwrap())
            .collect();
        {
            let mut f = File::create(&file_path).unwrap();
            f.write_all(&payload).unwrap();
            f.sync_all().unwrap();
        }

        let expected_b3 = blake3::hash(&payload).to_hex().to_string();
        let expected_sha256 = hex_lower(&sha2::Sha256::digest(&payload));
        let expected_sha1 = hex_lower(&sha1::Sha1::digest(&payload));
        let expected_md5 = hex_lower(&md5::Md5::digest(&payload));
        let trace = TraceId::new();

        for (algo, expected_hex) in [
            (HashAlgorithm::Blake3, expected_b3),
            (HashAlgorithm::Sha256, expected_sha256),
            (HashAlgorithm::Sha1, expected_sha1),
            (HashAlgorithm::Md5, expected_md5),
        ] {
            let computed = IntegrityVerifier::compute_file_digest(&file_path, algo, trace)
                .await
                .unwrap();
            assert_eq!(computed, expected_hex, "digest mismatch for {algo:?}");

            let cs = Checksum::new(algo, &expected_hex).unwrap();
            let verified = IntegrityVerifier::verify_file(&file_path, &cs, trace)
                .await
                .unwrap();
            assert_eq!(verified, expected_hex);

            // Flip first nibble -> MUST fail with `VTX-INTG-001`!
            let tampered_prefix = if expected_hex.starts_with('0') {
                '1'
            } else {
                '0'
            };
            let tampered_hex = format!("{tampered_prefix}{}", expected_hex.get(1..).unwrap());
            let bad_cs = Checksum::new(algo, &tampered_hex).unwrap();
            let err = IntegrityVerifier::verify_file(&file_path, &bad_cs, trace)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::IntgHashMismatch);
        }
    }

    #[test]
    fn empty_file_matches_standard_rfc_and_blake3_vectors() {
        let dir = tempdir().unwrap();
        let empty_path = dir.path().join("empty.bin");
        File::create(&empty_path).unwrap();
        let trace = TraceId::new();

        assert_eq!(
            IntegrityVerifier::compute_file_digest_sync(&empty_path, HashAlgorithm::Blake3, trace)
                .unwrap(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            IntegrityVerifier::compute_file_digest_sync(&empty_path, HashAlgorithm::Sha256, trace)
                .unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            IntegrityVerifier::compute_file_digest_sync(&empty_path, HashAlgorithm::Sha1, trace)
                .unwrap(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            IntegrityVerifier::compute_file_digest_sync(&empty_path, HashAlgorithm::Md5, trace)
                .unwrap(),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
    }
}

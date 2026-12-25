//! Cancel-aware, concurrency-bounded, 100% safe cryptographic [`IntegrityVerifier`] (`C2-048` & `C2-045`).
//!
//! Enforces:
//! - `#![forbid(unsafe_code)]` (zero `mmap` / zero `unsafe`).
//! - `Semaphore(2)` process concurrency cap (`MAX_CONCURRENT_VERIFIERS = 2`) so simultaneous
//!   hash verifications never starve active downloads or saturate all CPU cores via unbounded Rayon.
//! - Reusable `4 × 2 MiB` buffer pool (`MAX_POOLED_HASH_BUFFERS = 4`) returned via RAII on completion,
//!   error, or cancellation.
//! - `CancellationToken` checked before permit acquisition and on every `2 MiB` chunk boundary.
//! - Handle-anchored `TH-29` opens via `fs_guard::open_verified_regular_file(ReadExisting)`.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use crate::fs_guard::{SafeOpenMode, open_verified_regular_file};
use crate::space::{map_disk_io_error, sanitize_path};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use vortex_application::AppResult;
use vortex_domain::{Checksum, HashAlgorithm};
use vortex_error::{ErrorCode, TraceId, VortexError};

/// Maximum simultaneous file hash verifications (`C2-048`).
pub const MAX_CONCURRENT_VERIFIERS: usize = 2;

/// Maximum `2 MiB` heap buffers cached in the verifier buffer pool (`C2-048`).
pub const MAX_POOLED_HASH_BUFFERS: usize = 4;

/// Streaming read buffer size for `BLAKE3`, `SHA-256`, `SHA-1`, and `MD5` hashing (`2 MiB`).
pub const STREAM_HASH_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Legacy exported constant alias retained for crate-root compatibility.
pub const BLAKE3_RAYON_BUF_BYTES: usize = STREAM_HASH_BUF_BYTES;

static VERIFY_LIMITER: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFIERS)));
static HASH_BUF_POOL: LazyLock<Mutex<Vec<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(Vec::with_capacity(MAX_POOLED_HASH_BUFFERS)));
static ACTIVE_VERIFIERS: AtomicUsize = AtomicUsize::new(0);
static TOTAL_BUF_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

struct PooledHashBuffer {
    buf: Vec<u8>,
}

impl PooledHashBuffer {
    fn checkout() -> Self {
        if let Ok(mut guard) = HASH_BUF_POOL.lock()
            && let Some(buf) = guard.pop()
        {
            return Self { buf };
        }
        TOTAL_BUF_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        Self {
            buf: vec![0_u8; STREAM_HASH_BUF_BYTES],
        }
    }
}

impl Drop for PooledHashBuffer {
    fn drop(&mut self) {
        if self.buf.len() != STREAM_HASH_BUF_BYTES {
            return;
        }
        if let Ok(mut guard) = HASH_BUF_POOL.lock()
            && guard.len() < MAX_POOLED_HASH_BUFFERS
        {
            let recycled = std::mem::take(&mut self.buf);
            guard.push(recycled);
        }
    }
}

struct ActiveVerifierGuard;

impl ActiveVerifierGuard {
    fn enter() -> Self {
        ACTIVE_VERIFIERS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for ActiveVerifierGuard {
    fn drop(&mut self) {
        ACTIVE_VERIFIERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Stateless handle-to the bounded cryptographic file digest & verification engine (`C2-048`).
#[derive(Debug, Clone, Copy, Default)]
pub struct IntegrityVerifier;

impl IntegrityVerifier {
    /// Current number of active concurrent file verifiers (`<= MAX_CONCURRENT_VERIFIERS`).
    #[must_use]
    pub fn active_verifier_count() -> usize {
        ACTIVE_VERIFIERS.load(Ordering::Acquire)
    }

    /// Number of reusable `2 MiB` buffers currently held in the pool (`<= MAX_POOLED_HASH_BUFFERS`).
    #[must_use]
    pub fn pooled_buffer_count() -> usize {
        HASH_BUF_POOL.lock().map_or(0, |g| g.len())
    }

    /// Cumulative `2 MiB` hash buffer allocations performed across the process.
    #[must_use]
    pub fn total_buffer_allocations() -> u64 {
        TOTAL_BUF_ALLOCATIONS.load(Ordering::Relaxed)
    }

    /// Computes the lowercase hexadecimal digest of `path` synchronously using `TH-29`-verified
    /// handle opening and a pooled `2 MiB` buffer.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on reparse-point violation or `VTX-DISK-*` on I/O failure.
    pub fn compute_file_digest_sync(
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        compute_file_digest_sync_with_cancel(path, algorithm, &CancellationToken::new(), trace_id)
    }

    /// Computes the lowercase hexadecimal digest of `path` asynchronously under `Semaphore(2)`.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001`, `VTX-DISK-*`, or `VTX-BUG-001` on failure.
    pub async fn compute_file_digest(
        path: &Path,
        algorithm: HashAlgorithm,
        trace_id: TraceId,
    ) -> AppResult<String> {
        Self::compute_file_digest_cancellable(path, algorithm, CancellationToken::new(), trace_id)
            .await
    }

    /// Cancel-aware bounded digest computation (`Semaphore(2)` + `4 × 2 MiB` buffer pool — `C2-048`).
    ///
    /// # Errors
    /// Returns `VTX-BUG-001` on cancellation or panic, `VTX-SEC-001` on `TH-29` violation, or
    /// `VTX-DISK-*` on I/O failure.
    pub async fn compute_file_digest_cancellable(
        path: &Path,
        algorithm: HashAlgorithm,
        cancel: CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<String> {
        if cancel.is_cancelled() {
            return Err(cancelled_error(trace_id));
        }
        let _permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled_error(trace_id)),
            acquired = Arc::clone(&VERIFY_LIMITER).acquire_owned() => {
                acquired.map_err(|_| {
                    VortexError::coded(
                        ErrorCode::BugInternalIsolated,
                        trace_id,
                        "IntegrityVerifier concurrency limiter closed",
                    )
                })?
            }
        };
        let owned_path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let _active = ActiveVerifierGuard::enter();
            compute_file_digest_sync_with_cancel(&owned_path, algorithm, &cancel, trace_id)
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
    /// Returns `VTX-INTG-001` on digest mismatch, `VTX-SEC-001` on `TH-29`, or `VTX-DISK-*`.
    pub fn verify_file_sync(
        path: &Path,
        expected: &Checksum,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let actual_hex = Self::compute_file_digest_sync(path, expected.algorithm(), trace_id)?;
        check_expected_digest(path, expected, actual_hex, trace_id)
    }

    /// Verifies `path` asynchronously against `expected` under `Semaphore(2)`.
    ///
    /// # Errors
    /// Returns `VTX-INTG-001`, `VTX-SEC-001`, `VTX-DISK-*`, or `VTX-BUG-001`.
    pub async fn verify_file(
        path: &Path,
        expected: &Checksum,
        trace_id: TraceId,
    ) -> AppResult<String> {
        Self::verify_file_cancellable(path, expected, CancellationToken::new(), trace_id).await
    }

    /// Cancel-aware bounded file verification (`Semaphore(2)` + `4 × 2 MiB` pool — `C2-048`).
    ///
    /// # Errors
    /// Returns `VTX-INTG-001` on mismatch, `VTX-BUG-001` on cancellation/panic, `VTX-SEC-001`, or `VTX-DISK-*`.
    pub async fn verify_file_cancellable(
        path: &Path,
        expected: &Checksum,
        cancel: CancellationToken,
        trace_id: TraceId,
    ) -> AppResult<String> {
        let actual_hex =
            Self::compute_file_digest_cancellable(path, expected.algorithm(), cancel, trace_id)
                .await?;
        check_expected_digest(path, expected, actual_hex, trace_id)
    }
}

fn cancelled_error(trace_id: TraceId) -> VortexError {
    VortexError::coded(
        ErrorCode::BugInternalIsolated,
        trace_id,
        "Integrity verification cancelled",
    )
}

fn check_expected_digest(
    path: &Path,
    expected: &Checksum,
    actual_hex: String,
    trace_id: TraceId,
) -> AppResult<String> {
    if expected.matches_hex(&actual_hex) {
        return Ok(actual_hex);
    }
    Err(VortexError::coded(
        ErrorCode::IntgHashMismatch,
        trace_id,
        format!(
            "Cryptographic digest mismatch for {}: expected {expected}, computed {}:{}",
            sanitize_path(path),
            expected.algorithm().as_str(),
            actual_hex
        ),
    ))
}

fn compute_file_digest_sync_with_cancel(
    path: &Path,
    algorithm: HashAlgorithm,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<String> {
    if cancel.is_cancelled() {
        return Err(cancelled_error(trace_id));
    }
    let anchor_dir = path.parent().ok_or_else(|| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "IntegrityVerifier target path missing parent directory (TH-29)",
        )
    })?;
    let mut file = open_verified_regular_file(
        anchor_dir,
        path,
        SafeOpenMode::ReadExisting,
        false,
        trace_id,
    )?;
    let mut pooled = PooledHashBuffer::checkout();

    match algorithm {
        HashAlgorithm::Blake3 => {
            compute_blake3_bounded(&mut file, &mut pooled.buf, path, cancel, trace_id)
        }
        HashAlgorithm::Sha256 => compute_streaming_digest::<sha2::Sha256>(
            &mut file,
            &mut pooled.buf,
            path,
            cancel,
            trace_id,
        ),
        HashAlgorithm::Sha1 => compute_streaming_digest::<sha1::Sha1>(
            &mut file,
            &mut pooled.buf,
            path,
            cancel,
            trace_id,
        ),
        HashAlgorithm::Md5 => {
            compute_streaming_digest::<md5::Md5>(&mut file, &mut pooled.buf, path, cancel, trace_id)
        }
    }
}

fn compute_blake3_bounded(
    file: &mut File,
    buf: &mut [u8],
    path: &Path,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut hasher = blake3::Hasher::new();
    loop {
        if cancel.is_cancelled() {
            return Err(cancelled_error(trace_id));
        }
        let n = read_chunk_filled(file, buf, path, cancel, trace_id)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            // Single-threaded SIMD AVX2/AVX-512 update avoids saturating all cores via Rayon (`C2-048`).
            hasher.update(chunk);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_streaming_digest<D: sha2::Digest>(
    file: &mut File,
    buf: &mut [u8],
    path: &Path,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<String> {
    let mut hasher = D::new();
    loop {
        if cancel.is_cancelled() {
            return Err(cancelled_error(trace_id));
        }
        let n = read_chunk_filled(file, buf, path, cancel, trace_id)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn read_chunk_filled(
    file: &mut File,
    buf: &mut [u8],
    path: &Path,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        if cancel.is_cancelled() {
            return Err(cancelled_error(trace_id));
        }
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
    async fn computes_and_verifies_multi_mib_blake3_sha256_sha1_and_md5() {
        use sha2::Digest as _;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("payload-5.5mib.bin");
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

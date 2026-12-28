//! Handle-anchored SHA-256 verification and fail-closed fast-path receipt checks (`C3-028`, `C3-030`, `C3-035`).

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use vortex_application::{AppResult, PlatformIntegration};
use vortex_domain::{Checksum, HashAlgorithm};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    map_io_error, open_no_reparse_read, read_bounded_from_file, validate_lexical_and_ancestors,
    verify_open_regular_handle,
};
use crate::manifest::{ArtifactSpec, TOOLCHAIN_MANIFEST_SCHEMA_VERSION};

/// Streaming buffer size (`512 KiB`) for on-disk `SHA-256` verification.
const HASH_READ_BUF_BYTES: usize = 512 * 1024;

/// Maximum receipt file byte length (`16 KiB`).
const MAX_RECEIPT_BYTES: usize = 16 * 1024;

/// Persisted `<toolchains_root>/<tool>/<version>/<exe>.verified.json` verification receipt (`C3-035`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VerifiedReceipt {
    pub(crate) schema_version: u32,
    pub(crate) tool: String,
    pub(crate) version: String,
    pub(crate) filename: String,
    pub(crate) sha256: String,
    pub(crate) size_bytes: u64,
    pub(crate) license: String,
    pub(crate) manifest_epoch: u64,
    pub(crate) verified_at_ms: u64,
}

/// Offloads the fail-closed verified fast-path check onto `tokio::task::spawn_blocking`.
pub(crate) async fn try_verified_fast_path_async(
    root: PathBuf,
    tool_name: String,
    spec: ArtifactSpec,
    target_exe: PathBuf,
    receipt_path: PathBuf,
    platform: Option<Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<bool> {
    tokio::task::spawn_blocking(move || {
        try_verified_fast_path_sync(
            &root,
            &tool_name,
            &spec,
            &target_exe,
            &receipt_path,
            platform.as_ref(),
            trace_id,
        )
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Toolchain fast-path task panicked: {err}"),
        )
    })?
}

/// Fail-closed fast-path check (`C3-030`): propagates `SecPolicyViolation` and
/// `DiskPermissionDenied` immediately rather than swallowing security errors as cache misses.
fn try_verified_fast_path_sync(
    root: &Path,
    tool_name: &str,
    spec: &ArtifactSpec,
    target_exe: &Path,
    receipt_path: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<bool> {
    validate_lexical_and_ancestors(root, target_exe, true, trace_id)?;
    validate_lexical_and_ancestors(root, receipt_path, true, trace_id)?;

    let mut receipt_file = match open_no_reparse_read(receipt_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(map_io_error(&err, receipt_path, trace_id)),
    };
    verify_open_regular_handle(&receipt_file, root, platform, trace_id)?;
    let receipt_bytes =
        read_bounded_from_file(&mut receipt_file, MAX_RECEIPT_BYTES, receipt_path, trace_id)?;
    let Ok(receipt) = serde_json::from_slice::<VerifiedReceipt>(&receipt_bytes) else {
        return Ok(false);
    };

    let receipt_matches = receipt.schema_version == TOOLCHAIN_MANIFEST_SCHEMA_VERSION
        && receipt.tool == tool_name
        && receipt.version == spec.version
        && receipt.filename == spec.filename
        && receipt.sha256 == spec.sha256
        && receipt.size_bytes == spec.size_bytes
        && receipt.license == spec.license;
    if !receipt_matches {
        return Ok(false);
    }

    match verify_open_file_bytes_and_sha256(
        root,
        target_exe,
        spec.size_bytes,
        &spec.sha256,
        platform,
        trace_id,
    ) {
        Ok(()) => Ok(true),
        Err(err)
            if matches!(
                err.code(),
                ErrorCode::SecPolicyViolation | ErrorCode::DiskPermissionDenied
            ) =>
        {
            Err(err)
        }
        Err(_) => Ok(false),
    }
}

/// Opens `path` ONCE with `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`), verifies handle metadata
/// & anchor containment (`TH-29`), and stream-hashes that exact open handle (`C3-028`, `C3-030`).
pub(crate) fn verify_open_file_bytes_and_sha256(
    anchor_root: &Path,
    path: &Path,
    expected_size: u64,
    expected_sha256_hex: &str,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_and_ancestors(anchor_root, path, true, trace_id)?;
    let expected = Checksum::new(HashAlgorithm::Sha256, expected_sha256_hex).map_err(|_| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Expected sha256 digest is not valid hex",
        )
    })?;

    let mut file = open_no_reparse_read(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!("Expected toolchain binary is missing: {}", path.display()),
            )
        } else {
            map_io_error(&err, path, trace_id)
        }
    })?;
    verify_open_regular_handle(&file, anchor_root, platform, trace_id)?;

    let meta = file
        .metadata()
        .map_err(|err| map_io_error(&err, path, trace_id))?;
    if meta.len() != expected_size {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary size mismatch for {}: found {} bytes, expected {expected_size}",
                path.display(),
                meta.len()
            ),
        ));
    }

    let actual_digest = hash_open_file_exact(&mut file, path, expected_size, trace_id)?;
    let actual_hex = hex::encode(actual_digest);
    if !expected.matches_hex(&actual_hex) {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary SHA-256 mismatch for {}: expected {expected_sha256_hex}, computed {actual_hex}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn hash_open_file_exact(
    file: &mut fs::File,
    path: &Path,
    expected_size: u64,
    trace_id: TraceId,
) -> AppResult<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; HASH_READ_BUF_BYTES];
    let mut total_read: u64 = 0;

    loop {
        let read_n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_io_error(&err, path, trace_id)),
        };
        let Some(slice) = buf.get(..read_n) else {
            break;
        };
        let chunk_u64 = u64::try_from(read_n).unwrap_or(u64::MAX);
        total_read = total_read.saturating_add(chunk_u64);
        if total_read > expected_size {
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "Toolchain binary {} grew beyond expected {expected_size} bytes during verification",
                    path.display()
                ),
            ));
        }
        hasher.update(slice);
    }

    if total_read != expected_size {
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Toolchain binary {} read length {total_read} != expected {expected_size}",
                path.display()
            ),
        ));
    }
    Ok(hasher.finalize().into())
}

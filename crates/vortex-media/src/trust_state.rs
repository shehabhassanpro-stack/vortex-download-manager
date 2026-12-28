//! Authenticated Ed25519 on-disk toolchain trust state (`C3-029`, `C3-030`, `C3-035`).
//!
//! Persists the exact raw signed manifest JSON and detached Ed25519 hex signature inside
//! `state.json` (plus `manifest.json` / `manifest.sig`), re-verifying the cryptographic
//! signature, monotonic anti-rollback epoch, target triple, and derived tool paths on every load.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use vortex_application::{AppResult, PlatformIntegration};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{
    create_verified_new_file, map_io_error, open_verified_regular_file_if_exists,
    read_bounded_from_file, validate_lexical_and_ancestors,
};
use crate::manifest::{
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, ToolchainManifest, is_all_zero_public_key,
    verify_and_parse_manifest,
};
use crate::toolchain::{
    FFMPEG_MIN_TOOL_NAME, InstalledTool, InstalledToolchains, MediaToolchainConfig,
    YT_DLP_TOOL_NAME,
};

/// Authenticated persisted trust state file under `toolchains_root`.
pub const STATE_FILENAME: &str = "state.json";

/// Persisted copy of the exact signed release manifest JSON under `toolchains_root`.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Persisted detached Ed25519 hex signature matching [`MANIFEST_FILENAME`].
pub const MANIFEST_SIG_FILENAME: &str = "manifest.sig";

/// Upper bound for reading `state.json` into RAM (`512 KiB` — `TH-27`).
const MAX_STATE_FILE_BYTES: usize = 512 * 1024;

static STAGING_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Cryptographically self-authenticating toolchain state persisted to `<toolchains_root>/state.json` (`C3-029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedToolchainBundle {
    /// State file schema version (`TOOLCHAIN_MANIFEST_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Exact canonical UTF-8 JSON of the signed release manifest.
    pub raw_manifest_json: String,
    /// Lowercase 128-char hex detached Ed25519 signature over `raw_manifest_json`.
    pub detached_signature_hex: String,
    /// Highest verified anti-rollback epoch observed on this installation.
    pub highest_seen_epoch: u64,
}

/// Verified in-memory trust state derived strictly from an authenticated Ed25519 manifest.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedTrustState {
    pub(crate) highest_seen_epoch: u64,
    pub(crate) expected: InstalledToolchains,
}

/// Generates an unpredictable per-operation staging suffix combining CSPRNG entropy, a monotonic
/// atomic sequence number, and `trace_id` (`C3-030`).
#[must_use]
pub(crate) fn unique_staging_suffix(trace_id: TraceId) -> String {
    let seq = STAGING_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0_u8; 8];
    let rng = SystemRandom::new();
    if rng.fill(&mut rnd).is_ok() {
        format!("{trace_id}.{seq}.{}", hex::encode(rnd))
    } else {
        format!("{trace_id}.{seq}")
    }
}

/// Derives authoritative [`InstalledToolchains`] strictly from `toolchains_root` and a verified
/// [`ToolchainManifest`] — NEVER trusting unauthenticated self-declared paths or hashes (`C3-029`).
pub(crate) fn derive_installed_toolchains(
    toolchains_root: &Path,
    target_triple: &str,
    manifest: &ToolchainManifest,
    trace_id: TraceId,
) -> AppResult<InstalledToolchains> {
    let target_tools = manifest.for_target(target_triple, trace_id)?;
    let yt_path = toolchains_root
        .join(YT_DLP_TOOL_NAME)
        .join(&target_tools.yt_dlp.version)
        .join(&target_tools.yt_dlp.filename);
    let ff_path = toolchains_root
        .join(FFMPEG_MIN_TOOL_NAME)
        .join(&target_tools.ffmpeg_min.version)
        .join(&target_tools.ffmpeg_min.filename);

    Ok(InstalledToolchains {
        target_triple: target_triple.to_owned(),
        manifest_epoch: manifest.manifest_epoch,
        yt_dlp: InstalledTool {
            tool: YT_DLP_TOOL_NAME.to_owned(),
            version: target_tools.yt_dlp.version.clone(),
            executable_path: yt_path,
            sha256: target_tools.yt_dlp.sha256.clone(),
            size_bytes: target_tools.yt_dlp.size_bytes,
            license: target_tools.yt_dlp.license.clone(),
        },
        ffmpeg_min: InstalledTool {
            tool: FFMPEG_MIN_TOOL_NAME.to_owned(),
            version: target_tools.ffmpeg_min.version.clone(),
            executable_path: ff_path,
            sha256: target_tools.ffmpeg_min.sha256.clone(),
            size_bytes: target_tools.ffmpeg_min.size_bytes,
            license: target_tools.ffmpeg_min.license.clone(),
        },
    })
}

/// Loads and cryptographically re-verifies `<toolchains_root>/state.json` (`C3-029`).
///
/// Fails closed with `VTX-SEC-001` if:
/// - `config.public_key` is `[0u8; 32]`;
/// - `state.json` is a symlink/reparse point, exceeds `512 KiB`, or is unsigned/corrupt;
/// - the detached Ed25519 signature fails verification;
/// - `highest_seen_epoch < config.min_accepted_epoch` or `manifest_epoch < config.min_accepted_epoch`;
/// - `config.target_triple` is missing from the signed manifest.
pub(crate) fn load_verified_trust_state(
    config: &MediaToolchainConfig,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<Option<VerifiedTrustState>> {
    if is_all_zero_public_key(&config.public_key) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected all-zero Ed25519 public key placeholder (C3-029)",
        ));
    }

    let state_path = config.toolchains_root.join(STATE_FILENAME);
    let Some(mut file) = open_verified_regular_file_if_exists(
        &config.toolchains_root,
        &state_path,
        platform,
        trace_id,
    )?
    else {
        return Ok(None);
    };

    let bytes = read_bounded_from_file(&mut file, MAX_STATE_FILE_BYTES, &state_path, trace_id)?;
    parse_and_verify_bundle(&bytes, config, trace_id).map(Some)
}

fn parse_and_verify_bundle(
    bytes: &[u8],
    config: &MediaToolchainConfig,
    trace_id: TraceId,
) -> AppResult<VerifiedTrustState> {
    let bundle: AuthenticatedToolchainBundle = serde_json::from_slice(bytes).map_err(|err| {
        VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!("Unsigned or corrupt toolchain trust state rejected fail-closed: {err}"),
        )
    })?;

    if bundle.schema_version != TOOLCHAIN_MANIFEST_SCHEMA_VERSION {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Unsupported authenticated trust state schema_version {}",
                bundle.schema_version
            ),
        ));
    }
    if bundle.highest_seen_epoch < config.min_accepted_epoch {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            format!(
                "Toolchain trust state epoch {} is below minimum floor {}",
                bundle.highest_seen_epoch, config.min_accepted_epoch
            ),
        ));
    }

    let manifest = verify_and_parse_manifest(
        bundle.raw_manifest_json.as_bytes(),
        &bundle.detached_signature_hex,
        &config.public_key,
        config.min_accepted_epoch,
        trace_id,
    )?;

    if manifest.manifest_epoch > bundle.highest_seen_epoch {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Authenticated trust state highest_seen_epoch is inconsistent with signed manifest",
        ));
    }

    let expected = derive_installed_toolchains(
        &config.toolchains_root,
        &config.target_triple,
        &manifest,
        trace_id,
    )?;

    Ok(VerifiedTrustState {
        highest_seen_epoch: bundle.highest_seen_epoch,
        expected,
    })
}

/// Atomically persists `manifest.json`, `manifest.sig`, and `state.json` (`AuthenticatedToolchainBundle`).
pub(crate) fn persist_authenticated_state_sync(
    toolchains_root: &Path,
    raw_manifest_bytes: &[u8],
    signature_hex: &str,
    highest_seen_epoch: u64,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<()> {
    let raw_manifest_json = std::str::from_utf8(raw_manifest_bytes)
        .map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Signed toolchain manifest bytes are not valid UTF-8",
            )
        })?
        .to_owned();

    let bundle = AuthenticatedToolchainBundle {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        raw_manifest_json,
        detached_signature_hex: signature_hex.to_owned(),
        highest_seen_epoch,
    };
    let state_bytes = serde_json::to_vec_pretty(&bundle).map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Failed serializing authenticated toolchain bundle: {err}"),
        )
    })?;

    write_bytes_atomic_sync(
        toolchains_root,
        &toolchains_root.join(MANIFEST_FILENAME),
        raw_manifest_bytes,
        platform,
        trace_id,
    )?;
    write_bytes_atomic_sync(
        toolchains_root,
        &toolchains_root.join(MANIFEST_SIG_FILENAME),
        signature_hex.as_bytes(),
        platform,
        trace_id,
    )?;
    write_bytes_atomic_sync(
        toolchains_root,
        &toolchains_root.join(STATE_FILENAME),
        &state_bytes,
        platform,
        trace_id,
    )
}

/// Verifies that caller-supplied [`InstalledTool`] matches the Ed25519-derived expectation exactly.
pub(crate) fn assert_tool_matches_signed(
    actual: &InstalledTool,
    expected: &InstalledTool,
    trace_id: TraceId,
) -> AppResult<()> {
    if actual == expected {
        return Ok(());
    }
    Err(VortexError::coded(
        ErrorCode::SecPolicyViolation,
        trace_id,
        format!(
            "Toolchain descriptor for `{}` does not match Ed25519-signed manifest (C3-029)",
            expected.tool
        ),
    ))
}

/// Writes `payload` into a unique non-reparse staging file, syncs to disk, and commits atomically.
pub(crate) fn write_bytes_atomic_sync(
    anchor_root: &Path,
    target_path: &Path,
    payload: &[u8],
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<()> {
    validate_lexical_and_ancestors(anchor_root, target_path, true, trace_id)?;
    let Some(parent) = target_path.parent() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Atomic write target missing parent directory",
        ));
    };
    let Some(file_name) = target_path.file_name().and_then(|n| n.to_str()) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Atomic write target has invalid UTF-8 filename",
        ));
    };

    let staging_path = parent.join(format!(
        "{file_name}.staging.{}",
        unique_staging_suffix(trace_id)
    ));
    let mut file =
        create_verified_new_file(anchor_root, &staging_path, 0o600, false, platform, trace_id)?;

    if let Err(err) = file.write_all(payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&staging_path);
        return Err(map_io_error(&err, &staging_path, trace_id));
    }
    drop(file);

    if let Err(err) = validate_lexical_and_ancestors(anchor_root, target_path, true, trace_id) {
        let _ = fs::remove_file(&staging_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&staging_path, target_path) {
        let _ = fs::remove_file(&staging_path);
        return Err(map_io_error(&err, target_path, trace_id));
    }
    Ok(())
}

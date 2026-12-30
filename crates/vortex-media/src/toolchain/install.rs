//! Atomic installation & receipt commit coordinator for `MediaToolchainManager`
//! (`C3-028`, `C3-030`, `C3-031`, `C3-035`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use vortex_application::{AppResult, ByteSource, PlatformIntegration};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::fs_guard::{ensure_safe_directory, map_io_error, validate_lexical_and_ancestors};
use crate::manifest::{ArtifactSpec, TOOLCHAIN_MANIFEST_SCHEMA_VERSION, receipt_filename_for};
use crate::media_paths::{purge_temp_file, sha256_digest_eq_hex};
use crate::toolchain::stream::{open_verified_tool_stream, stream_and_hash_to_staging};
use crate::toolchain::types::{InstalledTool, MediaToolchainConfig};
use crate::toolchain::verify::{VerifiedReceipt, try_verified_fast_path_async};
use crate::trust_state::{unique_staging_suffix, write_bytes_atomic_sync};

pub(crate) struct InstallToolCtx<'a> {
    pub(crate) config: &'a MediaToolchainConfig,
    pub(crate) byte_source: &'a Arc<dyn ByteSource>,
    pub(crate) platform: Option<&'a Arc<dyn PlatformIntegration>>,
    pub(crate) tool_name: &'a str,
    pub(crate) spec: &'a ArtifactSpec,
    pub(crate) manifest_epoch: u64,
}

/// Ensures a single sidecar tool is installed, Owner-SID ACL hardened, and SHA-256 verified.
pub(crate) async fn ensure_single_tool(
    ctx: &InstallToolCtx<'_>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<InstalledTool> {
    let tool_dir = prepare_tool_directories_async(
        ctx.config.toolchains_root.clone(),
        ctx.tool_name.to_owned(),
        ctx.spec.version.clone(),
        ctx.platform.cloned(),
        trace_id,
    )
    .await?;

    let target_exe = tool_dir.join(&ctx.spec.filename);
    let receipt_path = tool_dir.join(receipt_filename_for(&ctx.spec.filename));

    if try_verified_fast_path_async(
        ctx.config.toolchains_root.clone(),
        ctx.tool_name.to_owned(),
        ctx.spec.clone(),
        target_exe.clone(),
        receipt_path.clone(),
        ctx.platform.cloned(),
        trace_id,
    )
    .await?
    {
        info!(
            trace_id = %trace_id,
            tool = ctx.tool_name,
            version = %ctx.spec.version,
            "Media toolchain verified fast-path hit (0 network fetches)"
        );
        return Ok(installed_tool_from_spec(
            ctx.tool_name,
            ctx.spec,
            target_exe,
        ));
    }

    if cancel.is_cancelled() {
        return Err(VortexError::coded(
            ErrorCode::NetConnectionLost,
            trace_id,
            format!(
                "Cancelled installation of {} before transfer",
                ctx.tool_name
            ),
        ));
    }

    download_verify_and_commit_tool(ctx, &tool_dir, &target_exe, &receipt_path, cancel, trace_id)
        .await
}

async fn prepare_tool_directories_async(
    root: PathBuf,
    tool_name: String,
    version: String,
    platform: Option<Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<PathBuf> {
    tokio::task::spawn_blocking(move || {
        let tool_parent = ensure_safe_directory(&root, &[&tool_name], trace_id)?;
        if let Some(plat) = &platform {
            plat.enforce_owner_only_dir_acl(&tool_parent, trace_id)?;
        }
        let version_dir = ensure_safe_directory(&root, &[&tool_name, &version], trace_id)?;
        if let Some(plat) = &platform {
            plat.enforce_owner_only_dir_acl(&version_dir, trace_id)?;
        }
        Ok(version_dir)
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Toolchain directory setup task panicked: {err}"),
        )
    })?
}

async fn download_verify_and_commit_tool(
    ctx: &InstallToolCtx<'_>,
    tool_dir: &Path,
    target_exe: &Path,
    receipt_path: &Path,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<InstalledTool> {
    let mut stream = open_verified_tool_stream(ctx, cancel, trace_id).await?;
    let staging_path = tool_dir.join(format!(
        "{}.staging.{}",
        ctx.spec.filename,
        unique_staging_suffix(trace_id)
    ));
    validate_lexical_and_ancestors(&ctx.config.toolchains_root, &staging_path, true, trace_id)?;

    let actual_digest = match stream_and_hash_to_staging(
        &mut *stream,
        &staging_path,
        ctx.spec.size_bytes,
        ctx.tool_name,
        cancel,
        trace_id,
    )
    .await
    {
        Ok(digest) => digest,
        Err(err) => {
            purge_temp_file(&staging_path, trace_id).await;
            return Err(err);
        }
    };

    verify_digest_or_purge(
        ctx.tool_name,
        ctx.spec,
        &actual_digest,
        &staging_path,
        trace_id,
    )
    .await?;

    let receipt = VerifiedReceipt {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        tool: ctx.tool_name.to_owned(),
        version: ctx.spec.version.clone(),
        filename: ctx.spec.filename.clone(),
        sha256: ctx.spec.sha256.clone(),
        size_bytes: ctx.spec.size_bytes,
        license: ctx.spec.license.clone(),
        manifest_epoch: ctx.manifest_epoch,
        verified_at_ms: unix_now_ms(),
    };
    commit_staged_tool_async(
        ctx.config.toolchains_root.clone(),
        staging_path,
        target_exe.to_path_buf(),
        receipt_path.to_path_buf(),
        receipt,
        ctx.platform.cloned(),
        trace_id,
    )
    .await?;

    Ok(installed_tool_from_spec(
        ctx.tool_name,
        ctx.spec,
        target_exe.to_path_buf(),
    ))
}

async fn verify_digest_or_purge(
    tool_name: &str,
    spec: &ArtifactSpec,
    actual_digest: &[u8; 32],
    staging_path: &Path,
    trace_id: TraceId,
) -> AppResult<()> {
    if !sha256_digest_eq_hex(actual_digest, &spec.sha256, trace_id)? {
        purge_temp_file(staging_path, trace_id).await;
        let actual_hex = hex::encode(actual_digest);
        warn!(
            trace_id = %trace_id,
            tool = tool_name,
            expected_sha256 = %spec.sha256,
            actual_sha256 = %actual_hex,
            "Toolchain binary SHA-256 mismatch; staging file purged"
        );
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "SHA-256 verification failed for {tool_name}: expected {}, computed {actual_hex}",
                spec.sha256
            ),
        ));
    }
    Ok(())
}

async fn commit_staged_tool_async(
    root: PathBuf,
    staging_path: PathBuf,
    target_exe: PathBuf,
    receipt_path: PathBuf,
    receipt: VerifiedReceipt,
    platform: Option<Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<()> {
    tokio::task::spawn_blocking(move || {
        let res = (|| -> AppResult<()> {
            validate_lexical_and_ancestors(&root, &staging_path, true, trace_id)?;
            validate_lexical_and_ancestors(&root, &target_exe, true, trace_id)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let perms = fs::Permissions::from_mode(0o755);
                fs::set_permissions(&staging_path, perms)
                    .map_err(|err| map_io_error(&err, &staging_path, trace_id))?;
            }
            fs::rename(&staging_path, &target_exe)
                .map_err(|err| map_io_error(&err, &target_exe, trace_id))?;
            let receipt_bytes = serde_json::to_vec_pretty(&receipt).map_err(|err| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    format!("Failed serializing verified receipt JSON: {err}"),
                )
            })?;
            write_bytes_atomic_sync(
                &root,
                &receipt_path,
                &receipt_bytes,
                platform.as_ref(),
                trace_id,
            )
        })();
        if res.is_err() {
            let _ = fs::remove_file(&staging_path);
        }
        res
    })
    .await
    .map_err(|err| {
        VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            format!("Toolchain commit task panicked: {err}"),
        )
    })?
}

fn installed_tool_from_spec(
    tool_name: &str,
    spec: &ArtifactSpec,
    executable_path: PathBuf,
) -> InstalledTool {
    InstalledTool {
        tool: tool_name.to_owned(),
        version: spec.version.clone(),
        executable_path,
        sha256: spec.sha256.clone(),
        size_bytes: spec.size_bytes,
        license: spec.license.clone(),
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

//! Bounded HTTPS artifact streaming & incremental `ring::digest::SHA256` staging writer
//! (`C3-030`, `C3-031`).

use std::path::Path;

use ring::digest::{Context, SHA256};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;
use tracing::info;
use vortex_application::{AppResult, ByteStream, ProbeOutcome, ResourceRequest};
use vortex_domain::{CanonicalUrl, DownloadId};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::RedactedUrl;

use crate::fs_guard::map_io_error;
use crate::media_paths::finish_sha256_array;
use crate::toolchain::install::InstallToolCtx;

pub(crate) async fn open_verified_tool_stream(
    ctx: &InstallToolCtx<'_>,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<Box<dyn ByteStream>> {
    let mut req = ResourceRequest::new(DownloadId::new(), ctx.spec.url.clone(), trace_id);
    req.allow_private_redirect = ctx.config.allow_private_redirect;

    let redacted_url = RedactedUrl::parse(&ctx.spec.url);
    info!(
        trace_id = %trace_id,
        tool = ctx.tool_name,
        version = %ctx.spec.version,
        url = %redacted_url,
        expected_bytes = ctx.spec.size_bytes,
        "Streaming signed media toolchain artifact"
    );

    let probe_outcome = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                format!("Cancelled download of {} while probing source", ctx.tool_name),
            ));
        }
        res = ctx.byte_source.probe_and_stream(&req) => res?,
    };
    validate_probe_outcome(probe_outcome, ctx.tool_name, ctx.spec.size_bytes, trace_id)
}

fn validate_probe_outcome(
    outcome: ProbeOutcome,
    tool_name: &str,
    expected_size: u64,
    trace_id: TraceId,
) -> AppResult<Box<dyn ByteStream>> {
    match outcome {
        ProbeOutcome::Transferable {
            info,
            initial_stream,
        } => {
            let final_canonical = CanonicalUrl::parse_http(&info.final_url).map_err(|err| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("Artifact {tool_name} redirected to unsafe URL: {err}"),
                )
            })?;
            if final_canonical.url().scheme() != "https" {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!("Artifact {tool_name} redirected to cleartext non-HTTPS URL (C3-030)"),
                ));
            }
            if let Some(reported_size) = info.total_size
                && reported_size != expected_size
            {
                return Err(VortexError::coded(
                    ErrorCode::IntgHashMismatch,
                    trace_id,
                    format!(
                        "Artifact {tool_name} server Content-Length {reported_size} mismatches signed manifest size_bytes {expected_size}"
                    ),
                ));
            }
            Ok(initial_stream)
        }
        ProbeOutcome::FallbackToBrowser {
            reason,
            status_code,
            detail,
        } => Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!(
                "Artifact {tool_name} download returned browser fallback ({}, HTTP {status_code}): {detail}",
                reason.as_str()
            ),
        )),
    }
}

pub(crate) async fn stream_and_hash_to_staging(
    stream: &mut dyn ByteStream,
    staging_path: &Path,
    expected_size: u64,
    tool_name: &str,
    cancel: &CancellationToken,
    trace_id: TraceId,
) -> AppResult<[u8; 32]> {
    let mut file = open_async_staging_file(staging_path, trace_id).await?;
    let mut hasher = Context::new(&SHA256);
    let mut bytes_written: u64 = 0;

    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                drop(file);
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("Cancelled download of {tool_name} during streaming"),
                ));
            }
            chunk = stream.next_chunk() => chunk?,
        };
        let Some(chunk) = next else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let new_total = bytes_written.checked_add(chunk_len).ok_or_else(|| {
            VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!("Artifact {tool_name} byte counter overflowed"),
            )
        })?;
        if new_total > expected_size {
            drop(file);
            return Err(VortexError::coded(
                ErrorCode::IntgHashMismatch,
                trace_id,
                format!(
                    "Artifact {tool_name} exceeded signed size_bytes cap ({new_total} > {expected_size})"
                ),
            ));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|err| map_io_error(&err, staging_path, trace_id))?;
        bytes_written = new_total;
    }

    if bytes_written != expected_size {
        drop(file);
        return Err(VortexError::coded(
            ErrorCode::IntgHashMismatch,
            trace_id,
            format!(
                "Artifact {tool_name} truncated stream: received {bytes_written} bytes, expected {expected_size}"
            ),
        ));
    }
    file.sync_all()
        .await
        .map_err(|err| map_io_error(&err, staging_path, trace_id))?;
    drop(file);
    Ok(finish_sha256_array(hasher))
}

async fn open_async_staging_file(
    staging_path: &Path,
    trace_id: TraceId,
) -> AppResult<tokio::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        opts.custom_flags(crate::fs_guard::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    {
        opts.mode(0o600).custom_flags(crate::fs_guard::O_NOFOLLOW);
    }
    opts.open(staging_path)
        .await
        .map_err(|err| map_io_error(&err, staging_path, trace_id))
}

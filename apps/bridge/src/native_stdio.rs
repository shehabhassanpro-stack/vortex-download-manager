//! Channel A `stdio` Native Messaging framing, error synthesis, and zero-leak `bridge.jsonl`
//! logging for `vortex-bridge.exe` (`P1-T25`, `C3-064`, `C3-066`).

#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use vortex_error::{ApiError, ErrorCode, TraceId, VortexError};
use vortex_ipc::{
    MAX_NATIVE_HOST_TO_EXT_BYTES, PROTOCOL_VERSION, json_bytes_to_proto_envelope, proto,
    proto_envelope_to_json_bytes, proto_error_from_api, read_native_json_frame, safe_reply_to,
    write_native_json_frame,
};
use vortex_observability::{
    RotatingFileConfig, SizeRotatingFile, redact_sensitive_text, sanitize_path_for_export,
};

const MAX_LOG_ID_BYTES: usize = 128;

pub(crate) struct BridgeLogger {
    inner: Option<Mutex<SizeRotatingFile>>,
    dropped_records: AtomicU64,
}

impl BridgeLogger {
    pub(crate) fn init() -> Self {
        let log_dir = std::env::var_os("VORTEX_LOG_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(|base| PathBuf::from(base).join("Vortex").join("logs"))
            });
        let inner = log_dir.and_then(|dir| {
            SizeRotatingFile::open(RotatingFileConfig::production_defaults(dir, "bridge"))
                .ok()
                .map(Mutex::new)
        });
        Self {
            inner,
            dropped_records: AtomicU64::new(0),
        }
    }

    pub(crate) fn log(&self, level: &str, trace_id: &str, msg_id: &str, message: &str) {
        let Some(lock) = &self.inner else {
            return;
        };
        let clean_trace = scrub_log_id(trace_id);
        let clean_msg_id = scrub_log_id(msg_id);
        let clean_msg = redact_sensitive_text(&sanitize_path_for_export(message, None));
        let line = json!({
            "ts_ms": unix_now_ms(),
            "level": level,
            "target": "vortex_bridge",
            "trace_id": clean_trace,
            "msg_id": clean_msg_id,
            "message": clean_msg,
        });
        let Ok(mut file) = lock.lock() else {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(mut bytes) = serde_json::to_vec(&line) else {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
            return;
        };
        bytes.push(b'\n');
        if file.write_record(&bytes).is_err() {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) fn scrub_log_id(raw: &str) -> String {
    let redacted = redact_sensitive_text(&sanitize_path_for_export(raw, None));
    let mut out = String::with_capacity(redacted.len().min(MAX_LOG_ID_BYTES));
    for b in redacted.bytes() {
        if out.len() >= MAX_LOG_ID_BYTES {
            break;
        }
        if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        }
    }
    out
}

pub(crate) fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn write_envelope_to_stdout<W: Write>(
    writer: &mut W,
    env: &proto::Envelope,
) -> Result<(), VortexError> {
    let tid = env
        .trace_id
        .parse::<TraceId>()
        .unwrap_or_else(|_| TraceId::new());
    let json_bytes = proto_envelope_to_json_bytes(env)?;
    if json_bytes.len() <= MAX_NATIVE_HOST_TO_EXT_BYTES {
        return write_native_json_frame(writer, &json_bytes);
    }

    // C3-064: Synthesize compact `< 512B` VTX-IPC-003 error reply instead of silent drop!
    let reply_target = if env.reply_to.is_empty() {
        env.message_id.as_str()
    } else {
        env.reply_to.as_str()
    };
    let err = VortexError::new(
        ApiError::new(ErrorCode::IpcFrameInvalid, tid)
            .with_technical_detail("Core response exceeded 1 MiB Native Messaging limit"),
    );
    let err_env = make_error_envelope(reply_target, &err);
    let small_bytes = proto_envelope_to_json_bytes(&err_env)?;
    write_native_json_frame(writer, &small_bytes)
}

pub(crate) fn make_error_envelope(reply_to: &str, err: &VortexError) -> proto::Envelope {
    let api = err.as_api_error();
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: safe_reply_to(reply_to).to_owned(),
        trace_id: api.trace_id().to_string(),
        timestamp_ms: unix_now_ms(),
        body: Some(proto::envelope::Body::Error(proto_error_from_api(api))),
    }
}

pub(crate) fn write_ipc_error_to_stdout<W: Write>(
    stdout_lock: &Mutex<W>,
    logger: &BridgeLogger,
    reply_to: &str,
    err: &VortexError,
) {
    let err_env = make_error_envelope(reply_to, err);
    if let Ok(mut out) = stdout_lock.lock()
        && let Err(write_err) = write_envelope_to_stdout(&mut *out, &err_env)
    {
        logger.log(
            "WARN",
            &err_env.trace_id,
            &err_env.message_id,
            &format!("Failed writing error reply to stdout: {write_err}"),
        );
    }
}

pub(crate) fn read_initial_envelope(
    stdin: &mut io::StdinLock<'_>,
    stdout_shared: &Mutex<io::Stdout>,
    logger: &BridgeLogger,
    boot_tid: TraceId,
) -> Result<Option<(proto::Envelope, TraceId)>, std::process::ExitCode> {
    let first_raw = match read_native_json_frame(stdin) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(err) => {
            logger.log(
                "WARN",
                &boot_tid.to_string(),
                "",
                &format!("Invalid initial Native Messaging frame: {err}"),
            );
            return Err(std::process::ExitCode::from(2));
        }
    };
    let first_env = match json_bytes_to_proto_envelope(&first_raw) {
        Ok(env) => env,
        Err(err) => {
            write_ipc_error_to_stdout(stdout_shared, logger, "", &err);
            return Err(std::process::ExitCode::from(2));
        }
    };
    let first_tid = first_env.trace_id.parse::<TraceId>().unwrap_or(boot_tid);
    Ok(Some((first_env, first_tid)))
}

#[cfg(test)]
impl BridgeLogger {
    pub(crate) fn disabled() -> Self {
        Self {
            inner: None,
            dropped_records: AtomicU64::new(0),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn scrub_log_id_bounds_length_strips_ctls_and_redacts_secrets() {
        let dirty = format!("Bearer BRIDGE_SEC\r\n{}", "x".repeat(200));
        let clean = scrub_log_id(&dirty);
        assert!(clean.len() <= MAX_LOG_ID_BYTES);
        assert!(!clean.contains("BRIDGE_SEC"));
        assert!(!clean.contains(['\r', '\n']));
    }

    #[test]
    fn oversized_outbound_envelope_synthesizes_compact_vtx_ipc_003_reply() {
        let tid = TraceId::new();
        let big = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "resp-1".to_owned(),
            reply_to: "req-99".to_owned(),
            trace_id: tid.to_string(),
            timestamp_ms: 100,
            body: Some(proto::envelope::Body::DiagnosticsResp(
                proto::DiagnosticsDumpResp {
                    extension_logs_jsonl: "a".repeat(MAX_NATIVE_HOST_TO_EXT_BYTES + 2048),
                },
            )),
        };
        let mut out = Vec::new();
        write_envelope_to_stdout(&mut out, &big).unwrap();
        let mut cursor = io::Cursor::new(out);
        let json_frame = read_native_json_frame(&mut cursor).unwrap().unwrap();
        assert!(json_frame.len() < 512);
        let parsed = json_bytes_to_proto_envelope(&json_frame).unwrap();
        assert_eq!(parsed.reply_to, "req-99");
        assert_eq!(parsed.trace_id, tid.to_string());
        assert!(matches!(
            parsed.body,
            Some(proto::envelope::Body::Error(e))
                if e.code == ErrorCode::IpcFrameInvalid.as_str() && e.trace_id == parsed.trace_id
        ));
    }

    #[test]
    fn make_error_envelope_aligns_trace_id_and_sanitizes_oversized_reply_to() {
        let err = VortexError::coded(ErrorCode::IpcFrameInvalid, TraceId::new(), "bad json");
        let env = make_error_envelope(&"Z".repeat(256), &err);
        assert_eq!(env.reply_to, "");
        assert_eq!(env.trace_id, err.trace_id().to_string());
        match env.body {
            Some(proto::envelope::Body::Error(e)) => assert_eq!(e.trace_id, env.trace_id),
            other => panic!("expected Error body, got {other:?}"),
        }
    }
}

//! Lightweight synchronous Named Pipe / Unix Domain Socket IPC client (`client` feature —
//! zero Tokio/SQLite/Engine deps so `vortex-bridge.exe` compiles to `< 1 MB`, `P1-T24`, `C3-058`, `C3-064`).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use prost::Message;
use vortex_error::{ErrorCode, TraceId, VortexError};
use zeroize::Zeroizing;

use crate::framing::{MAX_PIPE_FRAME_BYTES, encode_frame, read_header_or_clean_eof};
use crate::proto;

/// Canonical Windows Named Pipe prefix required for all Vortex IPC client connections (`TH-05`).
pub const VORTEX_PIPE_PREFIX: &str = r"\\.\pipe\vortex-core-";

#[cfg(windows)]
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
#[cfg(windows)]
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// Validates that `pipe_path` strictly targets a per-user `\\.\pipe\vortex-core-<suffix>` pipe
/// with zero traversal, NUL bytes, or path separators in the suffix (`C3-058`).
///
/// # Errors
/// Returns `VTX-SEC-001` (`SecPolicyViolation`) if `pipe_path` violates the allowlist.
pub fn validate_pipe_path(pipe_path: &str, trace_id: TraceId) -> Result<(), VortexError> {
    if pipe_path.contains('\0') || pipe_path.chars().any(char::is_control) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Named Pipe path contains control or NUL characters",
        ));
    }
    let Some(suffix) = pipe_path.strip_prefix(VORTEX_PIPE_PREFIX) else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Named Pipe path must start with \\\\.\\pipe\\vortex-core-",
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 160
        || suffix.contains(['\\', '/'])
        || suffix.contains("..")
        || suffix.trim() != suffix
    {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Named Pipe suffix is empty, oversized, or contains invalid characters",
        ));
    }
    Ok(())
}

/// Encodes and writes `envelope` (`4B LE + Protobuf`, `<= 4 MiB`) into any [`Write`] stream.
///
/// Wire bytes are wrapped in [`Zeroizing`] so credential payloads are scrubbed on return (`C3-061`).
///
/// # Errors
/// Returns `VTX-IPC-003` or `VTX-IPC-001` on framing or write error.
pub fn send_envelope_to<W: Write>(
    writer: &mut W,
    envelope: &proto::Envelope,
) -> Result<(), VortexError> {
    let framed = Zeroizing::new(encode_frame(envelope, MAX_PIPE_FRAME_BYTES)?);
    let tid = envelope
        .trace_id
        .parse::<TraceId>()
        .unwrap_or_else(|_| TraceId::new());
    writer.write_all(framed.as_slice()).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcCoreUnreachable,
            tid,
            format!("Named Pipe write failed: {e}"),
        )
    })
}

/// Reads and decodes the next `proto::Envelope` from any [`Read`] stream (`Ok(None)` on clean `0`-byte EOF).
///
/// Rejects `1..=3` truncated header bytes with `VTX-IPC-003` (`C3-064`) and volatile-zeroizes the
/// temporary wire payload buffer on drop (`C3-061`).
///
/// # Errors
/// Returns `VTX-IPC-003` on truncated/oversized/malformed frame or `VTX-IPC-001` on I/O failure.
pub fn recv_envelope_from<R: Read>(reader: &mut R) -> Result<Option<proto::Envelope>, VortexError> {
    let trace_id = TraceId::new();
    let Some(hdr) = read_header_or_clean_eof(reader, trace_id)? else {
        return Ok(None);
    };

    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_PIPE_FRAME_BYTES {
        return Err(VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!("Named Pipe frame length {len} outside [1, {MAX_PIPE_FRAME_BYTES}]"),
        ));
    }

    let mut payload = Zeroizing::new(vec![0_u8; len]);
    reader.read_exact(payload.as_mut_slice()).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!("Named Pipe payload truncated: {e}"),
        )
    })?;

    let decoded = proto::Envelope::decode(payload.as_slice()).map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcFrameInvalid,
            trace_id,
            format!("Protobuf decode error on Named Pipe: {e}"),
        )
    })?;
    Ok(Some(decoded))
}

#[cfg(windows)]
type InnerStream = File;
#[cfg(unix)]
type InnerStream = std::os::unix::net::UnixStream;

/// Synchronous framed Protobuf client connected to `\\.\pipe\vortex-core-<USER_SID>` (or `0600` UDS on Unix).
///
/// Serializes handle access across [`Self::try_clone`] clones via `Arc<Mutex<_>>` so synchronous
/// Windows pipe handles never deadlock in kernel `FO_SYNCHRONOUS_IO` (`C3-058`).
#[derive(Debug)]
pub struct SyncPipeClient {
    stream: Arc<Mutex<InnerStream>>,
}

impl SyncPipeClient {
    /// Connects to `pipe_path` with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on Windows
    /// (blocking `ImpersonateNamedPipeClient` privilege abuse, `C3-058`) and bounded retry/backoff.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid pipe path or `VTX-IPC-001` if unreachable within `timeout`.
    pub fn connect_with_timeout(
        pipe_path: &str,
        timeout: Duration,
        trace_id: TraceId,
    ) -> Result<Self, VortexError> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            validate_pipe_path(pipe_path, trace_id)?;
            let deadline = Instant::now() + timeout;
            loop {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(pipe_path)
                {
                    Ok(file) => {
                        return Ok(Self {
                            stream: Arc::new(Mutex::new(file)),
                        });
                    }
                    Err(err) => {
                        if Instant::now() >= deadline {
                            return Err(VortexError::coded(
                                ErrorCode::IpcCoreUnreachable,
                                trace_id,
                                format!("Could not connect to Named Pipe {pipe_path}: {err}"),
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        }
        #[cfg(unix)]
        {
            Self::connect_unix_with_timeout(pipe_path, timeout, trace_id)
        }
    }

    #[cfg(unix)]
    fn connect_unix_with_timeout(
        socket_path: &str,
        timeout: Duration,
        trace_id: TraceId,
    ) -> Result<Self, VortexError> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;

        let meta = std::fs::metadata(socket_path).map_err(|e| {
            VortexError::coded(
                ErrorCode::IpcCoreUnreachable,
                trace_id,
                format!("Unix socket unreachable: {e}"),
            )
        })?;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Unix IPC socket permissions must be owner-only (0600)",
            ));
        }
        let deadline = Instant::now() + timeout;
        loop {
            match UnixStream::connect(socket_path) {
                Ok(sock) => {
                    let _ = sock.set_read_timeout(Some(timeout));
                    let _ = sock.set_write_timeout(Some(timeout));
                    return Ok(Self {
                        stream: Arc::new(Mutex::new(sock)),
                    });
                }
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(VortexError::coded(
                            ErrorCode::IpcCoreUnreachable,
                            trace_id,
                            format!("Could not connect to Unix IPC socket: {err}"),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }

    /// Connects and invokes caller-supplied OS ownership verification (`GetSecurityInfo` + `EqualSid`
    /// in privileged callers) before returning the handle (`C3-058`).
    ///
    /// # Errors
    /// Returns any error produced by [`Self::connect_with_timeout`] or `verifier`.
    #[cfg(windows)]
    pub fn connect_verified_with_timeout<F>(
        pipe_path: &str,
        timeout: Duration,
        trace_id: TraceId,
        verifier: F,
    ) -> Result<Self, VortexError>
    where
        F: FnOnce(std::os::windows::io::RawHandle) -> Result<(), VortexError>,
    {
        use std::os::windows::io::AsRawHandle;
        let client = Self::connect_with_timeout(pipe_path, timeout, trace_id)?;
        let raw = {
            let guard = client.stream.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_raw_handle()
        };
        verifier(raw)?;
        Ok(client)
    }

    /// Returns a synchronized handle clone sharing the serialized pipe lock (`C3-058`).
    ///
    /// # Errors
    /// Never fails in safe serialized mode; returns `Result` for API stability.
    pub fn try_clone(&self, _trace_id: TraceId) -> Result<Self, VortexError> {
        Ok(Self {
            stream: Arc::clone(&self.stream),
        })
    }

    /// Encodes and writes `envelope` (`4B LE + Protobuf`, `<= 4 MiB`) to the IPC pipe.
    ///
    /// # Errors
    /// Returns `VTX-IPC-003` or `VTX-IPC-001` on framing or write error.
    pub fn send_envelope(&mut self, envelope: &proto::Envelope) -> Result<(), VortexError> {
        let mut guard = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        send_envelope_to(&mut *guard, envelope)
    }

    /// Reads and decodes the next `proto::Envelope` from the IPC pipe (`Ok(None)` on clean EOF).
    ///
    /// # Errors
    /// Returns `VTX-IPC-003` on truncated/oversized/malformed frame or `VTX-IPC-001` on broken pipe.
    pub fn recv_envelope(&mut self) -> Result<Option<proto::Envelope>, VortexError> {
        let mut guard = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        recv_envelope_from(&mut *guard)
    }
}

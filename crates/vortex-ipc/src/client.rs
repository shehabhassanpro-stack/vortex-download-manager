//! Lightweight synchronous Named Pipe / Unix Domain Socket IPC client (`client` feature —
//! zero Tokio/SQLite/Engine deps so `vortex-bridge.exe` compiles to `< 1 MB`, `P1-T24`, `C3-058`, `C3-064`).

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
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

/// Encodes, writes, and flushes `envelope` (`4B LE + Protobuf`, `<= 4 MiB`) into any [`Write`] stream.
///
/// Wire bytes are wrapped in [`Zeroizing`] so credential payloads are scrubbed on return (`C3-061`).
///
/// # Errors
/// Returns `VTX-IPC-003` or `VTX-IPC-001` on framing, write, or flush error.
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
    })?;
    writer.flush().map_err(|e| {
        VortexError::coded(
            ErrorCode::IpcCoreUnreachable,
            tid,
            format!("Named Pipe flush failed: {e}"),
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

/// Single-owner half-duplex synchronous framed Protobuf client connected to
/// `\\.\pipe\vortex-core-<USER_SID>` (or `0600` UDS on Unix).
///
/// Intentionally non-cloneable (`&mut self` request/response) because Windows synchronous
/// `FO_SYNCHRONOUS_IO` pipe handles serialize reads and writes in the kernel and would deadlock
/// under concurrent full-duplex sharing; full-duplex callers use overlapped I/O (`vortex-bridge`)
/// or async IOCP (`tokio::net::windows::named_pipe::ClientOptions`).
#[derive(Debug)]
pub struct SyncPipeClient {
    stream: InnerStream,
}

impl SyncPipeClient {
    /// Connects to `pipe_path` with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on Windows
    /// (blocking `ImpersonateNamedPipeClient` privilege abuse, `C3-058`) and bounded retry/backoff.
    ///
    /// Fails fast with `VTX-SEC-001` on `ERROR_ACCESS_DENIED (5)`. Privileged callers with Win32
    /// FFI access SHOULD prefer [`Self::connect_verified_with_timeout`] to verify server Owner SID.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid path / access denied or `VTX-IPC-001` if unreachable.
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
                    Ok(file) => return Ok(Self { stream: file }),
                    Err(err) => {
                        if err.kind() == ErrorKind::PermissionDenied
                            || err.raw_os_error() == Some(5)
                        {
                            return Err(VortexError::coded(
                                ErrorCode::SecPolicyViolation,
                                trace_id,
                                format!("Access denied opening Named Pipe {pipe_path}: {err}"),
                            ));
                        }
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
                    return Ok(Self { stream: sock });
                }
                Err(err) => {
                    if err.kind() == ErrorKind::PermissionDenied {
                        return Err(VortexError::coded(
                            ErrorCode::SecPolicyViolation,
                            trace_id,
                            format!("Access denied opening Unix IPC socket: {err}"),
                        ));
                    }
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
    /// in privileged callers) before returning the handle (`BP01 §2.6.1`, `INV-IPC-01`, `C3-058`).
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
        let raw = client.stream.as_raw_handle();
        verifier(raw)?;
        Ok(client)
    }

    /// Encodes, writes, and flushes `envelope` (`4B LE + Protobuf`, `<= 4 MiB`) to the IPC pipe.
    ///
    /// # Errors
    /// Returns `VTX-IPC-003` or `VTX-IPC-001` on framing, write, or flush error.
    pub fn send_envelope(&mut self, envelope: &proto::Envelope) -> Result<(), VortexError> {
        send_envelope_to(&mut self.stream, envelope)
    }

    /// Reads and decodes the next `proto::Envelope` from the IPC pipe (`Ok(None)` on clean EOF).
    ///
    /// # Errors
    /// Returns `VTX-IPC-003` on truncated/oversized/malformed frame or `VTX-IPC-001` on broken pipe.
    pub fn recv_envelope(&mut self) -> Result<Option<proto::Envelope>, VortexError> {
        recv_envelope_from(&mut self.stream)
    }

    /// Performs a single half-duplex request-response roundtrip (`send_envelope` then `recv_envelope`).
    ///
    /// # Errors
    /// Returns any error from [`Self::send_envelope`] or [`Self::recv_envelope`].
    pub fn request(
        &mut self,
        envelope: &proto::Envelope,
    ) -> Result<Option<proto::Envelope>, VortexError> {
        self.send_envelope(envelope)?;
        self.recv_envelope()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::framing::PROTOCOL_VERSION;

    struct FlushTrackingWriter {
        buf: Vec<u8>,
        flushed: usize,
    }

    impl Write for FlushTrackingWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushed += 1;
            Ok(())
        }
    }

    #[test]
    fn send_envelope_to_flushes_underlying_writer() {
        let mut writer = FlushTrackingWriter {
            buf: Vec::new(),
            flushed: 0,
        };
        let env = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: "flush-check-1".to_owned(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 123,
            body: Some(proto::envelope::Body::Ping(proto::Ping { sent_at_ms: 123 })),
        };
        send_envelope_to(&mut writer, &env).unwrap();
        assert_eq!(writer.flushed, 1);
        assert_ne!(writer.buf, [] as [u8; 0]);
    }
}

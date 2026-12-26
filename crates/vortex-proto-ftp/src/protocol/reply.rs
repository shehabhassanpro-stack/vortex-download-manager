//! Bounded monotonic RFC 959 FTP control-reply framing (`C3-021`).

use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use super::{MAX_CONTROL_LINE_BYTES, MAX_CONTROL_REPLY_LINES};

/// Structured RFC 959 FTP control-channel reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpReply {
    /// Validated 3-digit numeric FTP reply code (`100..=599`).
    pub code: u16,
    /// Full reply lines (strictly `\r\n`-terminated on wire, stripped of `\r\n`).
    pub lines: Vec<String>,
}

impl FtpReply {
    /// Returns the first raw line (including 3-digit status code and separator).
    #[must_use]
    pub fn first_line(&self) -> &str {
        self.lines.first().map_or("", String::as_str)
    }

    /// Returns the full final raw line (including the 3-digit status code).
    #[must_use]
    pub fn last_line(&self) -> &str {
        self.lines.last().map_or("", String::as_str)
    }

    /// Returns the final reply text (stripped of the 3-digit status code and separator).
    #[must_use]
    pub fn message(&self) -> &str {
        self.lines
            .last()
            .and_then(|line| line.get(4..))
            .unwrap_or("")
            .trim()
    }

    /// Returns all lines joined by `\n`, preserving line-1 payloads in multiline `213-`/`227-`/`229-`
    /// replies (`C3-021`).
    #[must_use]
    pub fn all_text(&self) -> String {
        self.lines.join("\n")
    }

    /// Returns candidate payload text slices (first line body, intermediate lines, final line body)
    /// for parsers such as `SIZE` / `MDTM` across both single-line and multiline `213-` replies.
    #[must_use]
    pub fn payload_lines(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(self.lines.len());
        for (idx, line) in self.lines.iter().enumerate() {
            let text = if idx == 0 || idx + 1 == self.lines.len() {
                line.get(4..).unwrap_or(line.as_str()).trim()
            } else {
                line.trim()
            };
            if !text.is_empty() {
                out.push(text);
            }
        }
        out
    }
}

/// Reads one bounded RFC 959 single- or multi-line reply under a **single monotonic total-reply
/// deadline** (`C3-021`), enforcing strict `\r\n` framing, `100..=599` status codes, zero interior
/// bare `\r`, and zero Telnet `IAC` (`0xFF`) bytes.
///
/// # Errors
/// - `VTX-NET-002` on total deadline expiration, premature mid-line EOF, or transport I/O error.
/// - `VTX-NET-005` on bare `\n`, interior `\r`, Telnet `IAC` (`0xFF`), code outside `100..=599`,
///   or line/line-count overflow (`TH-27`).
pub async fn read_ftp_reply<R>(
    reader: &mut R,
    timeout: Duration,
    trace_id: TraceId,
) -> AppResult<FtpReply>
where
    R: AsyncBufRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let first_line = read_bounded_line(reader, deadline, trace_id).await?;
    let (code, is_multiline) = parse_status_prefix(&first_line, trace_id)?;
    let mut lines = vec![first_line];

    if is_multiline {
        let end_prefix = format!("{code:03}");
        loop {
            if lines.len() >= MAX_CONTROL_REPLY_LINES {
                return Err(VortexError::coded(
                    ErrorCode::NetMalformedResponse,
                    trace_id,
                    format!(
                        "FTP multi-line reply exceeded {MAX_CONTROL_REPLY_LINES}-line limit (TH-27)"
                    ),
                ));
            }
            let next_line = read_bounded_line(reader, deadline, trace_id).await?;
            let is_terminator = next_line.starts_with(&end_prefix)
                && matches!(next_line.as_bytes().get(3), None | Some(b' '));
            lines.push(next_line);
            if is_terminator {
                break;
            }
        }
    }

    Ok(FtpReply { code, lines })
}

async fn read_bounded_line<R>(
    reader: &mut R,
    deadline: tokio::time::Instant,
    trace_id: TraceId,
) -> AppResult<String>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = tokio::time::timeout_at(deadline, reader.fill_buf())
            .await
            .map_err(|_| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    "FTP control reply exceeded total monotonic deadline",
                )
            })?
            .map_err(|err| {
                VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    trace_id,
                    format!("FTP control channel read error: {err}"),
                )
            })?;

        if available.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                trace_id,
                "FTP server closed control channel prematurely before CRLF",
            ));
        }

        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(nl_pos) => (nl_pos + 1, true),
            None => (available.len(), false),
        };
        if buf.len().saturating_add(take) > MAX_CONTROL_LINE_BYTES {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                format!(
                    "FTP control reply line exceeded {MAX_CONTROL_LINE_BYTES}-byte limit (TH-27)"
                ),
            ));
        }
        if let Some(slice) = available.get(..take) {
            buf.extend_from_slice(slice);
        }
        reader.consume(take);
        if done {
            break;
        }
    }

    validate_and_strip_crlf(buf, trace_id)
}

fn validate_and_strip_crlf(mut buf: Vec<u8>, trace_id: TraceId) -> AppResult<String> {
    if !buf.ends_with(b"\r\n") {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "FTP control reply line missing strict CRLF terminator",
        ));
    }
    let _ = buf.pop();
    let _ = buf.pop();
    if buf.iter().any(|&b| matches!(b, b'\r' | b'\0' | 0xFF)) {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "FTP control reply line contains forbidden bare CR, NUL, or Telnet IAC byte",
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_status_prefix(line: &str, trace_id: TraceId) -> AppResult<(u16, bool)> {
    let bytes = line.as_bytes();
    let Some(code_bytes) = bytes.get(..3) else {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed FTP reply shorter than 3 bytes",
        ));
    };
    if !code_bytes.iter().all(u8::is_ascii_digit) {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Malformed FTP non-numeric status code",
        ));
    }
    let code_str = line.get(..3).unwrap_or_default();
    let code = code_str.parse::<u16>().map_err(|_| {
        VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            "Invalid FTP status code",
        )
    })?;
    if !(100..=599).contains(&code) {
        return Err(VortexError::coded(
            ErrorCode::NetMalformedResponse,
            trace_id,
            format!("FTP status code {code} outside RFC 959 100..=599 range"),
        ));
    }
    let is_multiline = match bytes.get(3).copied() {
        None | Some(b' ') => false,
        Some(b'-') => true,
        Some(_) => {
            return Err(VortexError::coded(
                ErrorCode::NetMalformedResponse,
                trace_id,
                "Malformed FTP status separator",
            ));
        }
    };
    Ok((code, is_multiline))
}

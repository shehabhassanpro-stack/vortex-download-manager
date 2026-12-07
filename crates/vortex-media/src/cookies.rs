//! Zero-leak RAII [`EphemeralCookieFile`] guard & Netscape cookie serializer (`TH-28` / `TH-31`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use url::Url;
use vortex_application::{AppResult, PlatformIntegration};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::ExposeSecret as _;
use zeroize::Zeroizing;

use crate::models::{MediaAuthContext, contains_ctl_or_crlf};
use crate::toolchain::{
    ensure_no_reparse_components, ensure_safe_directory, is_reparse_or_symlink, map_io_error,
};

const EPHEMERAL_TMP_SUBDIR: &str = "tmp";
const ZERO_WIPE_CHUNK_BYTES: usize = 8 * 1024;

/// RAII owner-only ephemeral Netscape cookie file under `<toolchains_root>/tmp/cookies-<trace_id>.txt`.
///
/// Overwrites all on-disk bytes with zeros and unlinks the file on [`Drop`] across all exit paths
/// (success, error, timeout, or `CancellationToken` abort — `TH-28` / `TH-31`).
pub struct EphemeralCookieFile {
    path: PathBuf,
    written_len: u64,
}

impl fmt::Debug for EphemeralCookieFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralCookieFile")
            .field("path", &self.path)
            .field("written_len", &self.written_len)
            .finish()
    }
}

impl EphemeralCookieFile {
    /// Creates an owner-only ephemeral Netscape cookie file if `auth` contains cookies.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on CR/LF/NUL injection or reparse-point tampering (`TH-29`), or
    /// `VTX-DISK-*` on filesystem errors.
    pub fn create(
        toolchains_root: &Path,
        platform: Option<&Arc<dyn PlatformIntegration>>,
        target_url: &Url,
        auth: &MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<Option<Self>> {
        let payload = if let Some(netscape) = &auth.netscape_cookies {
            normalize_netscape_payload(netscape.expose_secret(), trace_id)?
        } else if let Some(header) = &auth.cookies {
            cookie_header_to_netscape(header.expose_secret(), target_url, trace_id)?
        } else {
            return Ok(None);
        };

        if payload.is_empty() {
            return Ok(None);
        }

        let tmp_dir = ensure_safe_directory(toolchains_root, &[EPHEMERAL_TMP_SUBDIR], trace_id)?;
        if let Some(plat) = platform {
            plat.enforce_owner_only_dir_acl(&tmp_dir, trace_id)?;
        }

        let cookie_path = tmp_dir.join(format!("cookies-{trace_id}.txt"));
        ensure_no_reparse_components(&cookie_path, trace_id)?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&cookie_path)
            .map_err(|err| map_io_error(&err, &cookie_path, trace_id))?;

        let guard = Self {
            path: cookie_path.clone(),
            written_len: u64::try_from(payload.len()).unwrap_or(0),
        };

        file.write_all(&payload)
            .map_err(|err| map_io_error(&err, &cookie_path, trace_id))?;
        file.sync_all()
            .map_err(|err| map_io_error(&err, &cookie_path, trace_id))?;
        drop(file);

        Ok(Some(guard))
    }

    /// Returns the path of the temporary Netscape cookie file for `--cookies`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralCookieFile {
    fn drop(&mut self) {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if !is_reparse_or_symlink(&meta) && meta.is_file() {
            let target_len = meta.len().max(self.written_len);
            if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path)
                && file.seek(SeekFrom::Start(0)).is_ok()
            {
                let zeros = [0_u8; ZERO_WIPE_CHUNK_BYTES];
                let mut remaining = target_len;
                while remaining > 0 {
                    let chunk = usize::try_from(remaining.min(ZERO_WIPE_CHUNK_BYTES as u64))
                        .unwrap_or(ZERO_WIPE_CHUNK_BYTES);
                    let Some(slice) = zeros.get(..chunk) else {
                        break;
                    };
                    if file.write_all(slice).is_err() {
                        break;
                    }
                    remaining = remaining.saturating_sub(chunk as u64);
                }
                let _ = file.flush();
                let _ = file.sync_all();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn normalize_netscape_payload(raw: &str, trace_id: TraceId) -> AppResult<Zeroizing<Vec<u8>>> {
    if raw.contains('\0') {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected Netscape cookie payload containing NUL bytes",
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len() + 32));
    if !raw.starts_with("# Netscape HTTP Cookie File") {
        out.extend_from_slice(b"# Netscape HTTP Cookie File\n");
    }
    out.extend_from_slice(raw.as_bytes());
    if !raw.ends_with('\n') {
        out.push(b'\n');
    }
    Ok(out)
}

/// Converts a browser `Cookie:` header string (`k1=v1; k2=v2`) into Netscape `cookies.txt` bytes
/// bound to `target_url`'s validated host and HTTPS security flag (`TH-28`).
///
/// # Errors
/// Returns `VTX-SEC-001` if any cookie entry contains CR/LF, NUL, or tab control characters.
pub fn cookie_header_to_netscape(
    cookie_header: &str,
    target_url: &Url,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    if contains_ctl_or_crlf(cookie_header) {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Rejected cookie header containing CR/LF or control characters",
        ));
    }
    let Some(host) = target_url.host_str() else {
        return Err(VortexError::coded(
            ErrorCode::SecPolicyViolation,
            trace_id,
            "Cannot scope cookies to a URL without a host",
        ));
    };
    let secure_flag = if target_url.scheme() == "https" {
        "TRUE"
    } else {
        "FALSE"
    };
    let domain = if host.starts_with('.')
        || host.contains(':')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        host.to_owned()
    } else {
        format!(".{host}")
    };
    let include_subdomains = if domain.starts_with('.') {
        "TRUE"
    } else {
        "FALSE"
    };

    let mut out = Zeroizing::new(Vec::with_capacity(cookie_header.len() + 128));
    out.extend_from_slice(b"# Netscape HTTP Cookie File\n");
    let mut wrote_any = false;
    for pair in cookie_header.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, val)) = trimmed.split_once('=') else {
            continue;
        };
        let (clean_name, clean_val) = (name.trim(), val.trim());
        if clean_name.is_empty() || clean_name.contains('\t') || clean_val.contains('\t') {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Rejected malformed cookie entry containing tab or empty name",
            ));
        }
        let line = Zeroizing::new(format!(
            "{domain}\t{include_subdomains}\t/\t{secure_flag}\t0\t{clean_name}\t{clean_val}\n"
        ));
        out.extend_from_slice(line.as_bytes());
        wrote_any = true;
    }

    if !wrote_any {
        out.clear();
    }
    Ok(out)
}

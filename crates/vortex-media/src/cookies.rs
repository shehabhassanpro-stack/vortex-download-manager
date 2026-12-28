//! Zero-leak RAII [`EphemeralCookieFile`] guard, domain-scoped Netscape validation,
//! host-only `Cookie:` serializer & crash-orphan cookie purge (`TH-28`, `TH-31`, `C3-034`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek as _, SeekFrom, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use url::Url;
use vortex_application::{AppResult, PlatformIntegration};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::ExposeSecret as _;
use zeroize::Zeroizing;

use crate::fs_guard::{
    create_verified_new_file, ensure_no_reparse_components, ensure_safe_directory,
    is_reparse_or_symlink, map_io_error, validate_lexical_and_ancestors,
    verify_open_regular_handle,
};
use crate::models::{MediaAuthContext, contains_ctl_or_crlf};
use crate::trust_state::unique_staging_suffix;

const EPHEMERAL_TMP_SUBDIR: &str = "tmp";
const ZERO_WIPE_CHUNK_BYTES: usize = 8 * 1024;
const NETSCAPE_HEADER: &[u8] = b"# Netscape HTTP Cookie File\n";

/// Maximum serialized cookie input or output payload accepted (`64 KiB` — `C3-034`).
pub const MAX_EPHEMERAL_COOKIE_BYTES: usize = 64 * 1024;

/// RAII owner-only ephemeral Netscape cookie file under `<toolchains_root>/tmp/cookies-*.txt`.
///
/// Retains the verified open [`File`] handle to perform TOCTOU-free zero-wiping on [`Drop`] across
/// every exit path (success, error, timeout, or `CancellationToken` abort — `TH-28`, `TH-31`, `C3-034`).
pub struct EphemeralCookieFile {
    path: PathBuf,
    file: Option<File>,
    written_len: u64,
}

impl fmt::Debug for EphemeralCookieFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralCookieFile")
            .field("path", &self.path)
            .field("written_len", &self.written_len)
            .finish_non_exhaustive()
    }
}

impl EphemeralCookieFile {
    /// Creates an owner-only ephemeral Netscape cookie file if `auth` contains valid cookies.
    ///
    /// Merges both `auth.netscape_cookies` and `auth.cookies` when both are provided, validates
    /// 7-column domain scoping against `target_url`, enforces `<= 64 KiB`, requires a Windows
    /// Owner-SID DACL (`platform.is_some()` on Windows), and holds the open handle for zero-wipe.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid/third-party cookies, oversize payloads, missing Windows
    /// DACL platform, or `TH-29` reparse-point tampering; returns `VTX-DISK-*` on filesystem errors.
    pub fn create(
        toolchains_root: &Path,
        platform: Option<&Arc<dyn PlatformIntegration>>,
        target_url: &Url,
        auth: &MediaAuthContext,
        trace_id: TraceId,
    ) -> AppResult<Option<Self>> {
        let payload = merge_cookie_sources(auth, target_url, trace_id)?;
        if payload.is_empty() {
            return Ok(None);
        }

        #[cfg(windows)]
        let plat = platform.ok_or_else(|| {
            sec_err(
                trace_id,
                "Windows Owner-SID DACL PlatformIntegration is mandatory for ephemeral cookies (C3-034)",
            )
        })?;
        #[cfg(not(windows))]
        let plat_opt = platform;

        let tmp_dir = ensure_safe_directory(toolchains_root, &[EPHEMERAL_TMP_SUBDIR], trace_id)?;
        #[cfg(windows)]
        plat.enforce_owner_only_dir_acl(&tmp_dir, trace_id)?;
        #[cfg(not(windows))]
        if let Some(plat) = plat_opt {
            plat.enforce_owner_only_dir_acl(&tmp_dir, trace_id)?;
        }

        let cookie_path = tmp_dir.join(format!("cookies-{}.txt", unique_staging_suffix(trace_id)));
        let mut file =
            create_verified_new_file(&tmp_dir, &cookie_path, 0o600, true, platform, trace_id)?;

        if let Err(err) = file
            .write_all(&payload)
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all())
        {
            zero_wipe_open_handle(&mut file, u64::try_from(payload.len()).unwrap_or(0));
            drop(file);
            let _ = fs::remove_file(&cookie_path);
            return Err(map_io_error(&err, &cookie_path, trace_id));
        }

        Ok(Some(Self {
            path: cookie_path,
            file: Some(file),
            written_len: u64::try_from(payload.len()).unwrap_or(0),
        }))
    }

    /// Returns the path of the temporary Netscape cookie file for `--cookies`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralCookieFile {
    fn drop(&mut self) {
        if let Some(mut file) = self.file.take() {
            let target_len = file
                .metadata()
                .map_or(self.written_len, |m| m.len().max(self.written_len));
            zero_wipe_open_handle(&mut file, target_len);
            drop(file);
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && !is_reparse_or_symlink(&meta)
            && meta.is_file()
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Zero-wipes (without following symlinks/reparse points) and deletes crash-orphaned
/// `cookies-*.txt` files left under `<toolchains_root>/tmp` (`C3-034`).
///
/// # Errors
/// Returns `VTX-SEC-001` if `toolchains_root` or `tmp` fails `TH-29` reparse verification, or
/// `VTX-DISK-*` on directory read errors.
pub fn purge_orphaned_cookie_files(
    toolchains_root: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> AppResult<usize> {
    if !toolchains_root.exists() {
        return Ok(0);
    }
    ensure_no_reparse_components(toolchains_root, trace_id)?;
    let tmp_dir = toolchains_root.join(EPHEMERAL_TMP_SUBDIR);
    let tmp_meta = match fs::symlink_metadata(&tmp_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(map_io_error(&err, &tmp_dir, trace_id)),
    };
    if is_reparse_or_symlink(&tmp_meta) || !tmp_meta.is_dir() {
        return Err(sec_err(
            trace_id,
            "Refused unsafe reparse/non-dir tmp folder during orphan cookie purge (C3-034)",
        ));
    }

    let mut purged = 0_usize;
    let entries = fs::read_dir(&tmp_dir).map_err(|err| map_io_error(&err, &tmp_dir, trace_id))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !(name_str.starts_with("cookies-") && name_str.ends_with(".txt")) {
            continue;
        }
        let path = entry.path();
        if purge_single_orphan(&tmp_dir, &path, platform, trace_id) {
            purged = purged.saturating_add(1);
        }
    }
    Ok(purged)
}

fn purge_single_orphan(
    tmp_dir: &Path,
    path: &Path,
    platform: Option<&Arc<dyn PlatformIntegration>>,
    trace_id: TraceId,
) -> bool {
    if validate_lexical_and_ancestors(tmp_dir, path, true, trace_id).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return false;
    }
    if let Ok(mut file) = open_no_reparse_write(path)
        && verify_open_regular_handle(&file, tmp_dir, platform, trace_id).is_ok()
    {
        let len = file.metadata().map_or(meta.len(), |m| m.len());
        zero_wipe_open_handle(&mut file, len);
        drop(file);
        return fs::remove_file(path).is_ok();
    }
    false
}

fn open_no_reparse_write(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::fs_guard::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::fs_guard::O_NOFOLLOW);
    }
    opts.open(path)
}

fn zero_wipe_open_handle(file: &mut File, target_len: u64) {
    if file.seek(SeekFrom::Start(0)).is_err() {
        return;
    }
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

fn merge_cookie_sources(
    auth: &MediaAuthContext,
    target_url: &Url,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(Vec::new());
    if let Some(netscape) = &auth.netscape_cookies {
        let rows = validate_netscape_rows(netscape.expose_secret(), target_url, trace_id)?;
        body.extend_from_slice(&rows);
    }
    if let Some(header) = &auth.cookies {
        let from_hdr = cookie_header_to_netscape(header.expose_secret(), target_url, trace_id)?;
        if let Some(stripped) = from_hdr.strip_prefix(NETSCAPE_HEADER) {
            body.extend_from_slice(stripped);
        }
    }
    if body.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let total_len = NETSCAPE_HEADER.len().saturating_add(body.len());
    if total_len > MAX_EPHEMERAL_COOKIE_BYTES {
        return Err(sec_err(
            trace_id,
            format!(
                "Merged ephemeral cookie payload exceeds {MAX_EPHEMERAL_COOKIE_BYTES}-byte limit (C3-034)"
            ),
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(total_len));
    out.extend_from_slice(NETSCAPE_HEADER);
    out.extend_from_slice(&body);
    Ok(out)
}

fn validate_netscape_rows(
    raw: &str,
    target_url: &Url,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    if raw.len() > MAX_EPHEMERAL_COOKIE_BYTES {
        return Err(sec_err(
            trace_id,
            format!("Netscape cookie payload exceeds {MAX_EPHEMERAL_COOKIE_BYTES}-byte limit"),
        ));
    }
    if raw.contains('\0') {
        return Err(sec_err(
            trace_id,
            "Rejected Netscape cookie payload containing NUL bytes",
        ));
    }
    let target_host = normalized_target_host(target_url, trace_id)?;
    let mut rows = Zeroizing::new(Vec::with_capacity(raw.len()));

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') && !trimmed.starts_with("#HttpOnly_") {
            continue;
        }
        validate_single_netscape_row(line, &target_host, trace_id)?;
        rows.extend_from_slice(line.as_bytes());
        rows.push(b'\n');
    }
    Ok(rows)
}

fn validate_single_netscape_row(line: &str, target_host: &str, trace_id: TraceId) -> AppResult<()> {
    let cols: Vec<&str> = line.split('\t').collect();
    let [raw_domain, include_sub, path, secure, expires, name, value] = cols.as_slice() else {
        return Err(sec_err(
            trace_id,
            "Rejected malformed Netscape cookie row (expected strictly 7 tab-separated columns)",
        ));
    };
    if !matches!(*include_sub, "TRUE" | "FALSE") {
        return Err(sec_err(
            trace_id,
            "Rejected Netscape cookie row with invalid include_subdomains flag (C3-034)",
        ));
    }
    let domain_part = raw_domain.strip_prefix("#HttpOnly_").unwrap_or(raw_domain);
    if !cookie_domain_matches_host(domain_part, *include_sub == "TRUE", target_host) {
        return Err(sec_err(
            trace_id,
            "Rejected Netscape cookie row scoped to third-party, public-suffix, or invalid domain (C3-034)",
        ));
    }
    if !matches!(*secure, "TRUE" | "FALSE")
        || !path.starts_with('/')
        || contains_ctl_or_crlf(path)
        || expires.parse::<u64>().is_err()
        || name.is_empty()
        || contains_ctl_or_crlf(name)
        || name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '='))
        || contains_ctl_or_crlf(value)
    {
        return Err(sec_err(
            trace_id,
            "Rejected Netscape cookie row with invalid field syntax (C3-034)",
        ));
    }
    Ok(())
}

fn cookie_domain_matches_host(
    raw_domain: &str,
    include_subdomains: bool,
    target_host: &str,
) -> bool {
    if raw_domain.is_empty() || contains_ctl_or_crlf(raw_domain) {
        return false;
    }
    let normalized = raw_domain
        .trim_matches(['[', ']'])
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    if !include_subdomains {
        return !raw_domain.starts_with('.') && normalized == target_host;
    }
    if target_host.parse::<IpAddr>().is_ok()
        || normalized.parse::<IpAddr>().is_ok()
        || vortex_domain::registrable_domain(&normalized).is_none()
    {
        return false;
    }
    normalized == target_host
        || target_host
            .strip_suffix(&normalized)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn normalized_target_host(target_url: &Url, trace_id: TraceId) -> AppResult<String> {
    let raw = target_url
        .host_str()
        .ok_or_else(|| sec_err(trace_id, "Cannot scope cookies to a URL without a host"))?;
    let host = raw
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(sec_err(trace_id, "Cannot scope cookies to an empty host"));
    }
    Ok(host)
}

/// Converts a browser `Cookie:` header string (`k1=v1; k2=v2`) into host-only Netscape
/// `cookies.txt` bytes bound strictly to `target_url`'s unbracketed host (`FALSE`, no leading `.`,
/// `<= 64 KiB` — `TH-28`, `C3-034`).
///
/// # Errors
/// Returns `VTX-SEC-001` if the header exceeds `64 KiB`, contains CR/LF/NUL/tab/control chars,
/// or includes malformed cookie segments.
pub fn cookie_header_to_netscape(
    cookie_header: &str,
    target_url: &Url,
    trace_id: TraceId,
) -> AppResult<Zeroizing<Vec<u8>>> {
    if cookie_header.len() > MAX_EPHEMERAL_COOKIE_BYTES {
        return Err(sec_err(
            trace_id,
            format!("Cookie header exceeds {MAX_EPHEMERAL_COOKIE_BYTES}-byte limit (C3-034)"),
        ));
    }
    if contains_ctl_or_crlf(cookie_header) {
        return Err(sec_err(
            trace_id,
            "Rejected cookie header containing CR/LF or control characters",
        ));
    }
    let host = normalized_target_host(target_url, trace_id)?;
    let secure_flag = if target_url.scheme() == "https" {
        "TRUE"
    } else {
        "FALSE"
    };

    let mut out = Zeroizing::new(Vec::with_capacity(cookie_header.len() + 128));
    out.extend_from_slice(NETSCAPE_HEADER);
    let mut wrote_any = false;
    for pair in cookie_header.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, val)) = trimmed.split_once('=') else {
            return Err(sec_err(
                trace_id,
                "Rejected malformed Cookie header entry missing `=` delimiter",
            ));
        };
        let (clean_name, clean_val) = (name.trim(), val.trim());
        if clean_name.is_empty()
            || clean_name.contains('\t')
            || clean_val.contains('\t')
            || clean_name.chars().any(char::is_whitespace)
        {
            return Err(sec_err(
                trace_id,
                "Rejected malformed cookie entry containing tab, whitespace, or empty name",
            ));
        }
        let line = Zeroizing::new(format!(
            "{host}\tFALSE\t/\t{secure_flag}\t0\t{clean_name}\t{clean_val}\n"
        ));
        if out.len().saturating_add(line.len()) > MAX_EPHEMERAL_COOKIE_BYTES {
            return Err(sec_err(
                trace_id,
                format!("Serialized cookies exceed {MAX_EPHEMERAL_COOKIE_BYTES}-byte limit"),
            ));
        }
        out.extend_from_slice(line.as_bytes());
        wrote_any = true;
    }

    if !wrote_any {
        out.clear();
    }
    Ok(out)
}

fn sec_err(trace_id: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::SecPolicyViolation, trace_id, msg)
}

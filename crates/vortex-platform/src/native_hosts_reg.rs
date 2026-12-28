//! Low-level `HKCU` Registry I/O (`ERROR_MORE_DATA` + `REG_EXPAND_SZ`), atomic manifest writes,
//! and RAII [`HkcuTestKeyGuard`] (`C3-071`, `C3-079`).

use std::path::Path;

use vortex_application::AppResult;
use vortex_error::TraceId;

/// Strict prefix enforced by [`HkcuTestKeyGuard`] so automated tests can never mutate live keys.
pub const TEST_REGISTRY_PREFIX_ROOT: &str = r"Software\VortexAutomatedTest\";

#[cfg(windows)]
mod win_reg {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_observability::sanitize_path_for_export;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, FALSE, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
        REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    };

    use super::TEST_REGISTRY_PREFIX_ROOT;
    use crate::win32_security::{
        OwnedWin32Handle, reject_ancestor_reparse_points, to_extended_wide_nul, try_to_wide_nul,
        validate_local_path_lexical,
    };

    const MAX_REG_VALUE_BYTES: usize = 32_768;

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid opened Win32 registry `HKEY`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    fn write_hkcu_default_value(
        subkey_path: &str,
        value: &str,
        reg_type: u32,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let wide_subkey = try_to_wide_nul(subkey_path, trace_id)?;
        let wide_val = try_to_wide_nul(value, trace_id)?;
        let byte_len = wide_val
            .len()
            .checked_mul(2)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| (n as usize) <= MAX_REG_VALUE_BYTES)
            .ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "Registry value byte length overflow or exceeded 32 KiB bound",
                )
            })?;
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: Opens/creates subkey under `HKCU` without Admin privileges.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide_subkey.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                ptr::null(),
                &raw mut hkey,
                ptr::null_mut(),
            )
        };
        if status != 0 || hkey.is_null() {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("RegCreateKeyExW failed for HKCU key (Win32 {status})"),
            ));
        }
        let key_guard = OwnedHkey(hkey);
        // SAFETY: `key_guard.0` is open with `KEY_WRITE`; `wide_val` has `byte_len` bytes.
        let set_status = unsafe {
            RegSetValueExW(
                key_guard.0,
                ptr::null(),
                0,
                reg_type,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if set_status != 0 {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("RegSetValueExW failed for HKCU key (Win32 {set_status})"),
            ));
        }
        Ok(())
    }

    pub(crate) fn write_hkcu_default_sz(
        subkey_path: &str,
        value: &str,
        trace_id: TraceId,
    ) -> AppResult<()> {
        write_hkcu_default_value(subkey_path, value, REG_SZ, trace_id)
    }

    pub(crate) fn write_hkcu_default_expand_sz(
        subkey_path: &str,
        value: &str,
        trace_id: TraceId,
    ) -> AppResult<()> {
        if !subkey_path.starts_with(TEST_REGISTRY_PREFIX_ROOT) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "write_hkcu_default_expand_sz is restricted to Software\\VortexAutomatedTest\\",
            ));
        }
        write_hkcu_default_value(subkey_path, value, REG_EXPAND_SZ, trace_id)
    }

    #[allow(unsafe_code)]
    fn expand_env_wide(raw_wide: &[u16]) -> Option<String> {
        let mut src = raw_wide.to_vec();
        if src.last() != Some(&0) {
            src.push(0);
        }
        // SAFETY: First call queries required UTF-16 length including NUL.
        let needed =
            unsafe { ExpandEnvironmentStringsW(src.as_ptr(), ptr::null_mut(), 0) } as usize;
        if needed == 0 || needed > MAX_REG_VALUE_BYTES / 2 {
            return None;
        }
        let mut out = vec![0_u16; needed];
        let cap = u32::try_from(out.len()).ok()?;
        // SAFETY: `out` holds `cap` writable UTF-16 code units.
        let written =
            unsafe { ExpandEnvironmentStringsW(src.as_ptr(), out.as_mut_ptr(), cap) } as usize;
        if written == 0 || written > out.len() {
            return None;
        }
        let slice = out.get(..written)?;
        let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Some(String::from_utf16_lossy(slice.get(..nul_pos)?))
    }

    #[allow(unsafe_code)]
    pub(crate) fn read_hkcu_default_sz(subkey_path: &str) -> Option<String> {
        let wide_subkey = try_to_wide_nul(subkey_path, TraceId::new()).ok()?;
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: Opens `HKCU\<subkey_path>` read-only.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide_subkey.as_ptr(),
                0,
                KEY_READ,
                &raw mut hkey,
            )
        };
        if status != 0 || hkey.is_null() {
            return None;
        }
        let key_guard = OwnedHkey(hkey);

        let mut buf: Vec<u16> = vec![0_u16; 256];
        let mut kind: u32 = 0;
        for _ in 0..8 {
            let mut byte_len = u32::try_from(buf.len().saturating_mul(2)).ok()?;
            // SAFETY: `key_guard.0` is open with `KEY_READ` and `buf` holds `byte_len` bytes.
            let q_status = unsafe {
                RegQueryValueExW(
                    key_guard.0,
                    ptr::null(),
                    ptr::null(),
                    &raw mut kind,
                    buf.as_mut_ptr().cast::<u8>(),
                    &raw mut byte_len,
                )
            };
            if q_status == ERROR_MORE_DATA {
                let needed_bytes = (byte_len as usize).saturating_add(2);
                if needed_bytes > MAX_REG_VALUE_BYTES {
                    return None;
                }
                buf.resize(needed_bytes.div_ceil(2), 0);
                continue;
            }
            if q_status != 0 || byte_len < 2 || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
                return None;
            }
            let u16_len = (byte_len as usize / 2).min(buf.len());
            let slice = buf.get(..u16_len)?;
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let trimmed = slice.get(..nul_pos)?;
            return if kind == REG_EXPAND_SZ {
                expand_env_wide(trimmed)
            } else {
                Some(String::from_utf16_lossy(trimmed))
            };
        }
        None
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify_regular_non_reparse_file(path: &Path, trace_id: TraceId) -> AppResult<()> {
        reject_ancestor_reparse_points(path, trace_id)?;
        let wide = to_extended_wide_nul(path, trace_id)?;
        // SAFETY: Checks file attributes without following reparse points.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(handle) = OwnedWin32Handle::from_raw(raw) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Expected regular file is missing or inaccessible: {}",
                    sanitize_path_for_export(&path.display().to_string(), None)
                ),
            ));
        };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 POD struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle.raw()` is live and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(handle.raw(), &raw mut info) };
        if ok == FALSE
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target is a reparse point or directory rather than a regular file (TH-29)",
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn write_staging_and_swap(
        tmp_path: &Path,
        final_path: &Path,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(tmp_path)
            .map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    format!(
                        "Failed creating staging manifest {}: {e}",
                        sanitize_path_for_export(&tmp_path.display().to_string(), None)
                    ),
                )
            })?;
        file.write_all(content.as_bytes()).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing staging manifest: {e}"),
            )
        })?;
        file.sync_all().map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed flushing staging manifest: {e}"),
            )
        })?;
        drop(file);

        let src_w = to_extended_wide_nul(tmp_path, trace_id)?;
        let dst_w = to_extended_wide_nul(final_path, trace_id)?;
        // SAFETY: Both paths are NUL-terminated UTF-16; atomically swaps manifest in place.
        let (moved, last_err) = unsafe {
            let ok = MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            );
            (ok, GetLastError())
        };
        if moved == FALSE {
            return Err(VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!(
                    "Atomic MoveFileExW failed for {} (Win32 {last_err})",
                    sanitize_path_for_export(&final_path.display().to_string(), None)
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn write_manifest_atomically(
        manifest_dir: &Path,
        file_name: &str,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        reject_ancestor_reparse_points(manifest_dir, trace_id)?;
        std::fs::create_dir_all(manifest_dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create manifest dir: {e}"),
            )
        })?;
        reject_ancestor_reparse_points(manifest_dir, trace_id)?;

        let final_path = manifest_dir.join(file_name);
        if final_path.exists() {
            verify_regular_non_reparse_file(&final_path, trace_id)?;
        }
        let tmp_path = manifest_dir.join(format!("{file_name}.tmp.{trace_id}"));
        let write_res = write_staging_and_swap(&tmp_path, &final_path, content, trace_id);
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_res?;
        Ok(final_path)
    }

    pub(crate) fn canonical_casefold_path(path: &Path) -> Option<String> {
        let tid = TraceId::new();
        validate_local_path_lexical(path, tid).ok()?;
        let canonical = std::fs::canonicalize(path).ok()?;
        let s = canonical.to_string_lossy();
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        Some(trimmed.to_ascii_lowercase())
    }

    /// RAII drop guard deleting an isolated `HKCU\Software\VortexAutomatedTest\...` subtree via `RegDeleteTreeW` (`C3-079`).
    #[derive(Debug)]
    pub struct HkcuTestKeyGuard {
        subkey: String,
    }

    impl HkcuTestKeyGuard {
        /// Creates a drop guard strictly scoped under `Software\VortexAutomatedTest\`.
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` if `subkey` is not strictly beneath `Software\VortexAutomatedTest\`.
        pub fn new(subkey: impl Into<String>, trace_id: TraceId) -> AppResult<Self> {
            let subkey = subkey.into();
            if !subkey.starts_with(TEST_REGISTRY_PREFIX_ROOT)
                || subkey.len() <= TEST_REGISTRY_PREFIX_ROOT.len()
                || subkey.contains("..")
                || subkey.contains('\0')
            {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "HkcuTestKeyGuard refuses keys outside Software\\VortexAutomatedTest\\",
                ));
            }
            Ok(Self { subkey })
        }

        /// Returns the guarded `HKCU` relative subkey prefix.
        #[must_use]
        pub fn subkey(&self) -> &str {
            &self.subkey
        }
    }

    impl Drop for HkcuTestKeyGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if let Ok(wide) = try_to_wide_nul(&self.subkey, TraceId::new()) {
                // SAFETY: `wide` is NUL-terminated UTF-16 strictly under `Software\VortexAutomatedTest\`.
                unsafe {
                    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr());
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod non_win_reg {
    use std::path::{Path, PathBuf};

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::TEST_REGISTRY_PREFIX_ROOT;

    pub(crate) fn write_hkcu_default_sz(_: &str, _: &str, _: TraceId) -> AppResult<()> {
        Ok(())
    }

    pub(crate) fn write_hkcu_default_expand_sz(_: &str, _: &str, _: TraceId) -> AppResult<()> {
        Ok(())
    }

    pub(crate) fn read_hkcu_default_sz(_: &str) -> Option<String> {
        None
    }

    pub(crate) fn verify_regular_non_reparse_file(path: &Path, trace_id: TraceId) -> AppResult<()> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target file missing",
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Target file is symlink or non-regular file",
            ));
        }
        Ok(())
    }

    pub(crate) fn write_manifest_atomically(
        manifest_dir: &Path,
        file_name: &str,
        content: &str,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        std::fs::create_dir_all(manifest_dir).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Cannot create manifest dir: {e}"),
            )
        })?;
        let final_path = manifest_dir.join(file_name);
        std::fs::write(&final_path, content).map_err(|e| {
            VortexError::coded(
                ErrorCode::DiskPermissionDenied,
                trace_id,
                format!("Failed writing manifest: {e}"),
            )
        })?;
        Ok(final_path)
    }

    pub(crate) fn canonical_casefold_path(path: &Path) -> Option<String> {
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
    }

    /// Non-Windows RAII registry test guard stub (`C3-079`).
    #[derive(Debug)]
    pub struct HkcuTestKeyGuard {
        subkey: String,
    }

    impl HkcuTestKeyGuard {
        /// Creates a drop guard scoped to `Software\VortexAutomatedTest\`.
        ///
        /// # Errors
        /// Returns `VTX-SEC-001` on invalid prefix.
        pub fn new(subkey: impl Into<String>, trace_id: TraceId) -> AppResult<Self> {
            let subkey = subkey.into();
            if !subkey.starts_with(TEST_REGISTRY_PREFIX_ROOT)
                || subkey.len() <= TEST_REGISTRY_PREFIX_ROOT.len()
            {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    "HkcuTestKeyGuard refuses keys outside Software\\VortexAutomatedTest\\",
                ));
            }
            Ok(Self { subkey })
        }

        /// Returns the guarded subkey string.
        #[must_use]
        pub fn subkey(&self) -> &str {
            &self.subkey
        }
    }
}

#[cfg(not(windows))]
pub use non_win_reg::HkcuTestKeyGuard;
#[cfg(windows)]
pub use win_reg::HkcuTestKeyGuard;

#[cfg(not(windows))]
pub(crate) use non_win_reg::{
    canonical_casefold_path, verify_regular_non_reparse_file, write_hkcu_default_sz,
    write_manifest_atomically,
};
#[cfg(windows)]
pub(crate) use win_reg::{
    canonical_casefold_path, verify_regular_non_reparse_file, write_hkcu_default_sz,
    write_manifest_atomically,
};

pub(crate) fn canonical_path_eq(a: &Path, b: &Path) -> bool {
    canonical_casefold_path(a)
        .zip(canonical_casefold_path(b))
        .is_some_and(|(lhs, rhs)| lhs == rhs)
}

/// Reads an `HKCU` `(Default)` `REG_SZ` or `REG_EXPAND_SZ` value dynamically up to `32 KiB` (`C3-071`).
#[must_use]
pub fn read_hkcu_default_sz(subkey_path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        win_reg::read_hkcu_default_sz(subkey_path)
    }
    #[cfg(not(windows))]
    {
        non_win_reg::read_hkcu_default_sz(subkey_path)
    }
}

/// Writes an `HKCU` `(Default)` `REG_EXPAND_SZ` value strictly under `Software\VortexAutomatedTest\` (`C3-071`).
///
/// # Errors
/// Returns `VTX-SEC-001` or `VTX-DISK-002` if key path is outside test prefix or registry write fails.
pub fn write_hkcu_default_expand_sz(
    subkey_path: &str,
    value: &str,
    trace_id: TraceId,
) -> AppResult<()> {
    #[cfg(windows)]
    {
        win_reg::write_hkcu_default_expand_sz(subkey_path, value, trace_id)
    }
    #[cfg(not(windows))]
    {
        non_win_reg::write_hkcu_default_expand_sz(subkey_path, value, trace_id)
    }
}

//! Privacy-first Windows Clipboard adapter (`P2-T15`, `ADR-019`, `SADD §17.2`).
//!
//! Enforces:
//! - Fast-path change detection via `GetClipboardSequenceNumber()` (zero clipboard lock when idle)
//! - Immediate non-blocking `OpenClipboard(NULL)` wrapped in an RAII `CloseClipboard` guard
//! - Mandatory ADR-019 privacy gate BEFORE ever calling `GetClipboardData(CF_UNICODETEXT)`:
//!   aborts immediately (`None`) if `ExcludeClipboardContentFromMonitorProcessing` or
//!   `ClipboardViewerIgnore` is available, or if `CanIncludeInClipboardHistory` is available and
//!   null / `< 4` bytes / `u32 == 0`
//! - Bounded UTF-16 read (`<= max_utf16_units` or NUL) via RAII `GlobalLock`/`GlobalUnlock` guard
//!   into a zeroized [`SecretString`], with ZERO raw clipboard logging anywhere.

#![allow(unsafe_code)]

use core::ffi::c_void;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::OnceLock;

use vortex_observability::SecretString;
use windows_sys::Win32::Foundation::{FALSE, HGLOBAL};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
    OpenClipboard, RegisterClipboardFormatW,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use zeroize::Zeroizing;

/// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
pub const CF_UNICODETEXT_FORMAT: u32 = 13;

/// Windows Cloud Clipboard / password manager monitor exclusion format (`ADR-019`).
pub const FORMAT_EXCLUDE_FROM_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// Legacy password manager (e.g., `KeePass`) clipboard viewer exclusion format (`ADR-019`).
pub const FORMAT_VIEWER_IGNORE: &str = "ClipboardViewerIgnore";

/// Windows Clipboard History DWORD (`0` = exclude from history & monitors — `ADR-019`).
pub const FORMAT_CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";

/// Registered Win32 clipboard format IDs cached once per process via [`OnceLock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardPrivacyFormats {
    /// Registered ID for `ExcludeClipboardContentFromMonitorProcessing`.
    pub exclude_from_monitor: u32,
    /// Registered ID for `ClipboardViewerIgnore`.
    pub viewer_ignore: u32,
    /// Registered ID for `CanIncludeInClipboardHistory`.
    pub can_include_in_history: u32,
}

static PRIVACY_FORMATS: OnceLock<Option<ClipboardPrivacyFormats>> = OnceLock::new();

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn register_format(name: &str) -> u32 {
    let wide = to_wide_nul(name);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string pointer for the duration of the call;
    // `RegisterClipboardFormatW` returns `0` on failure or a stable non-zero format atom ID.
    unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
}

/// Registers and caches the three mandatory ADR-019 password-manager exclusion format IDs.
///
/// Returns `None` (fail-closed) if Windows refuses to register any of the three formats.
#[must_use]
pub fn cached_privacy_formats() -> Option<ClipboardPrivacyFormats> {
    *PRIVACY_FORMATS.get_or_init(|| {
        let exclude_from_monitor = register_format(FORMAT_EXCLUDE_FROM_MONITOR);
        let viewer_ignore = register_format(FORMAT_VIEWER_IGNORE);
        let can_include_in_history = register_format(FORMAT_CAN_INCLUDE_IN_HISTORY);
        if exclude_from_monitor == 0 || viewer_ignore == 0 || can_include_in_history == 0 {
            return None;
        }
        Some(ClipboardPrivacyFormats {
            exclude_from_monitor,
            viewer_ignore,
            can_include_in_history,
        })
    })
}

/// RAII guard guaranteeing `CloseClipboard()` runs on every exit path (including panic unwind).
struct ClipboardOpenGuard;

impl ClipboardOpenGuard {
    fn try_open() -> Option<Self> {
        // SAFETY: Passing `NULL` (`ptr::null_mut()`) associates the open clipboard with the
        // current task; returns `FALSE` (`0`) immediately if another process holds the clipboard.
        let opened = unsafe { OpenClipboard(ptr::null_mut()) };
        if opened == FALSE { None } else { Some(Self) }
    }
}

impl Drop for ClipboardOpenGuard {
    fn drop(&mut self) {
        // SAFETY: Constructed exclusively after a successful `OpenClipboard(NULL)` call on this
        // thread, so closing it once here restores clipboard availability for all other processes.
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// RAII guard pairing `GlobalLock` with guaranteed `GlobalUnlock` on drop.
struct GlobalLockGuard {
    hmem: HGLOBAL,
    ptr: *const c_void,
}

impl GlobalLockGuard {
    fn try_lock(hmem: HGLOBAL) -> Option<Self> {
        if hmem.is_null() {
            return None;
        }
        // SAFETY: `hmem` is a non-null clipboard global memory handle returned by `GetClipboardData`
        // while the clipboard is open; `GlobalLock` returns NULL on error and is balanced in `Drop`.
        let ptr = unsafe { GlobalLock(hmem) };
        if ptr.is_null() {
            None
        } else {
            Some(Self { hmem, ptr })
        }
    }

    const fn as_ptr(&self) -> *const c_void {
        self.ptr
    }
}

impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.hmem` was locked successfully by `GlobalLock` in `try_lock` and remains
        // valid while `ClipboardOpenGuard` is held in the caller's stack frame.
        unsafe {
            let _ = GlobalUnlock(self.hmem);
        }
    }
}

trait ClipboardBackend {
    type OpenGuard;

    fn privacy_formats(&self) -> Option<ClipboardPrivacyFormats>;
    fn try_open(&self) -> Option<Self::OpenGuard>;
    fn is_format_available(&self, guard: &Self::OpenGuard, format: u32) -> bool;
    fn read_raw_format_bytes(
        &self,
        guard: &Self::OpenGuard,
        format: u32,
        max_bytes: usize,
    ) -> Option<Zeroizing<Vec<u8>>>;
}

struct Win32ClipboardBackend;

impl ClipboardBackend for Win32ClipboardBackend {
    type OpenGuard = ClipboardOpenGuard;

    fn privacy_formats(&self) -> Option<ClipboardPrivacyFormats> {
        cached_privacy_formats()
    }

    fn try_open(&self) -> Option<Self::OpenGuard> {
        ClipboardOpenGuard::try_open()
    }

    fn is_format_available(&self, _guard: &Self::OpenGuard, format: u32) -> bool {
        // SAFETY: `IsClipboardFormatAvailable` takes only a `u32` format ID and performs no
        // pointer dereferences.
        unsafe { IsClipboardFormatAvailable(format) != FALSE }
    }

    fn read_raw_format_bytes(
        &self,
        _guard: &Self::OpenGuard,
        format: u32,
        max_bytes: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        // SAFETY: Caller holds `_guard` (`ClipboardOpenGuard`), guaranteeing the clipboard is open
        // on this thread; handle remains valid until `CloseClipboard` runs on guard drop.
        let handle = unsafe { GetClipboardData(format) };
        if handle.is_null() {
            return None;
        }
        let hmem: HGLOBAL = handle;

        // SAFETY: `hmem` is a non-null global handle owned by the clipboard while open.
        let alloc_bytes = unsafe { GlobalSize(hmem) };
        let to_read = alloc_bytes.min(max_bytes);
        if to_read == 0 {
            return Some(Zeroizing::new(Vec::new()));
        }

        let lock = GlobalLockGuard::try_lock(hmem)?;
        // SAFETY: `lock.as_ptr()` is valid for at least `alloc_bytes >= to_read` readable bytes
        // until `lock` drops (`GlobalUnlock`), and `u8` has alignment 1.
        let bytes = unsafe { std::slice::from_raw_parts(lock.as_ptr().cast::<u8>(), to_read) };
        Some(Zeroizing::new(bytes.to_vec()))
    }
}

/// Evaluates the `CanIncludeInClipboardHistory` DWORD payload (`ADR-019`).
///
/// Fails closed (`false`) if payload is shorter than 4 bytes or its little-endian `u32` equals `0`.
#[must_use]
pub fn can_include_in_history_allows(raw_bytes: &[u8]) -> bool {
    let Some(first_four) = raw_bytes.get(..4) else {
        return false;
    };
    let Ok(arr) = <[u8; 4]>::try_from(first_four) else {
        return false;
    };
    u32::from_le_bytes(arr) != 0
}

/// Decodes bounded little-endian UTF-16 bytes up to the first NUL (`0x0000`) or `max_utf16_units`
/// into a zeroized [`SecretString`].
#[must_use]
pub fn decode_bounded_utf16le_secret(
    raw_bytes: &[u8],
    max_utf16_units: usize,
) -> Option<SecretString> {
    if max_utf16_units == 0 {
        return None;
    }
    let mut units = Zeroizing::new(Vec::with_capacity(
        (raw_bytes.len() / 2).min(max_utf16_units),
    ));
    let (pairs, _remainder) = raw_bytes.as_chunks::<2>();
    for &pair in pairs.iter().take(max_utf16_units) {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    let decoded = String::from_utf16_lossy(&units);
    Some(SecretString::from(decoded))
}

fn read_unprotected_text_with_backend<B: ClipboardBackend>(
    backend: &B,
    max_utf16_units: usize,
) -> Option<SecretString> {
    if max_utf16_units == 0 {
        return None;
    }
    let formats = backend.privacy_formats()?;
    let guard = backend.try_open()?;

    // MANDATORY ADR-019 PRIVACY GATE — MUST execute strictly BEFORE `GetClipboardData(CF_UNICODETEXT)`!
    if backend.is_format_available(&guard, formats.exclude_from_monitor) {
        return None;
    }
    if backend.is_format_available(&guard, formats.viewer_ignore) {
        return None;
    }
    if backend.is_format_available(&guard, formats.can_include_in_history) {
        let flag_bytes =
            backend.read_raw_format_bytes(&guard, formats.can_include_in_history, 4)?;
        if !can_include_in_history_allows(&flag_bytes) {
            return None;
        }
    }

    if !backend.is_format_available(&guard, CF_UNICODETEXT_FORMAT) {
        return None;
    }
    let max_bytes = max_utf16_units.saturating_mul(2);
    let raw_utf16 = backend.read_raw_format_bytes(&guard, CF_UNICODETEXT_FORMAT, max_bytes)?;
    decode_bounded_utf16le_secret(&raw_utf16, max_utf16_units)
}

/// Fast-path Windows clipboard sequence counter (`GetClipboardSequenceNumber`).
#[must_use]
pub fn get_windows_clipboard_sequence_number() -> u32 {
    // SAFETY: `GetClipboardSequenceNumber` is thread-safe, takes no pointers, and does not require
    // opening the clipboard.
    unsafe { GetClipboardSequenceNumber() }
}

/// Reads bounded unprotected UTF-16 text from the Windows clipboard into [`SecretString`]
/// after strictly enforcing the ADR-019 password-manager exclusion gate.
#[must_use]
pub fn read_windows_clipboard_unprotected_text(max_utf16_units: usize) -> Option<SecretString> {
    read_unprotected_text_with_backend(&Win32ClipboardBackend, max_utf16_units)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use vortex_observability::ExposeSecret;

    use super::*;

    const TEST_FORMATS: ClipboardPrivacyFormats = ClipboardPrivacyFormats {
        exclude_from_monitor: 0xC101,
        viewer_ignore: 0xC102,
        can_include_in_history: 0xC103,
    };

    struct FakeClipboardBackend {
        open_succeeds: bool,
        formats_available: BTreeMap<u32, Option<Vec<u8>>>,
        unicode_text_reads: AtomicUsize,
        open_count: AtomicUsize,
        close_count: ArcCounter,
    }

    #[derive(Clone, Default)]
    struct ArcCounter(std::sync::Arc<AtomicUsize>);

    struct FakeOpenGuard(ArcCounter);

    impl Drop for FakeOpenGuard {
        fn drop(&mut self) {
            self.0.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl FakeClipboardBackend {
        fn with_text(text: &str) -> Self {
            let mut bytes = Vec::with_capacity((text.len() + 1) * 2);
            for unit in text.encode_utf16().chain(std::iter::once(0)) {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            let mut map = BTreeMap::new();
            map.insert(CF_UNICODETEXT_FORMAT, Some(bytes));
            Self {
                open_succeeds: true,
                formats_available: map,
                unicode_text_reads: AtomicUsize::new(0),
                open_count: AtomicUsize::new(0),
                close_count: ArcCounter::default(),
            }
        }
    }

    impl ClipboardBackend for FakeClipboardBackend {
        type OpenGuard = FakeOpenGuard;

        fn privacy_formats(&self) -> Option<ClipboardPrivacyFormats> {
            Some(TEST_FORMATS)
        }

        fn try_open(&self) -> Option<Self::OpenGuard> {
            if self.open_succeeds {
                self.open_count.fetch_add(1, Ordering::SeqCst);
                Some(FakeOpenGuard(self.close_count.clone()))
            } else {
                None
            }
        }

        fn is_format_available(&self, _guard: &Self::OpenGuard, format: u32) -> bool {
            self.formats_available.contains_key(&format)
        }

        fn read_raw_format_bytes(
            &self,
            _guard: &Self::OpenGuard,
            format: u32,
            max_bytes: usize,
        ) -> Option<Zeroizing<Vec<u8>>> {
            if format == CF_UNICODETEXT_FORMAT {
                self.unicode_text_reads.fetch_add(1, Ordering::SeqCst);
            }
            let entry = self.formats_available.get(&format)?;
            let data = entry.as_ref()?;
            let to_read = data.len().min(max_bytes);
            Some(Zeroizing::new(data.get(..to_read)?.to_vec()))
        }
    }

    #[test]
    fn aborts_before_reading_unicode_text_when_exclude_from_monitor_is_present() {
        let mut backend = FakeClipboardBackend::with_text("SuperSecretPassword!123");
        backend
            .formats_available
            .insert(TEST_FORMATS.exclude_from_monitor, Some(vec![1, 0, 0, 0]));

        assert!(read_unprotected_text_with_backend(&backend, 4096).is_none());
        assert_eq!(backend.unicode_text_reads.load(Ordering::SeqCst), 0);
        assert_eq!(backend.open_count.load(Ordering::SeqCst), 1);
        assert_eq!(backend.close_count.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn aborts_before_reading_unicode_text_when_viewer_ignore_is_present() {
        let mut backend = FakeClipboardBackend::with_text("KeePassMasterSecret!");
        backend
            .formats_available
            .insert(TEST_FORMATS.viewer_ignore, Some(Vec::new()));

        assert!(read_unprotected_text_with_backend(&backend, 4096).is_none());
        assert_eq!(backend.unicode_text_reads.load(Ordering::SeqCst), 0);
        assert_eq!(backend.close_count.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn enforces_can_include_in_clipboard_history_zero_null_and_malformed_under_4_bytes() {
        // DWORD == 0 -> abort without reading CF_UNICODETEXT
        let mut zero_backend = FakeClipboardBackend::with_text("BitwardenSecret");
        zero_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, Some(vec![0, 0, 0, 0]));
        assert!(read_unprotected_text_with_backend(&zero_backend, 4096).is_none());
        assert_eq!(zero_backend.unicode_text_reads.load(Ordering::SeqCst), 0);

        // Null HGLOBAL handle -> abort without reading CF_UNICODETEXT
        let mut null_backend = FakeClipboardBackend::with_text("NullHistorySecret");
        null_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, None);
        assert!(read_unprotected_text_with_backend(&null_backend, 4096).is_none());
        assert_eq!(null_backend.unicode_text_reads.load(Ordering::SeqCst), 0);

        // Malformed < 4 bytes (0, 1, 2, 3 bytes) -> fail closed without reading CF_UNICODETEXT
        for short_payload in [vec![], vec![1], vec![1, 0], vec![1, 0, 0]] {
            let mut bad_backend = FakeClipboardBackend::with_text("MalformedHistorySecret");
            bad_backend
                .formats_available
                .insert(TEST_FORMATS.can_include_in_history, Some(short_payload));
            assert!(read_unprotected_text_with_backend(&bad_backend, 4096).is_none());
            assert_eq!(bad_backend.unicode_text_reads.load(Ordering::SeqCst), 0);
        }

        // Valid DWORD == 1 -> allowed!
        let mut allow_backend =
            FakeClipboardBackend::with_text("https://cdn.example.com/archive.zip");
        allow_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, Some(vec![1, 0, 0, 0]));
        let secret = read_unprotected_text_with_backend(&allow_backend, 4096).unwrap();
        assert_eq!(
            secret.expose_secret(),
            "https://cdn.example.com/archive.zip"
        );
        assert_eq!(allow_backend.unicode_text_reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn respects_busy_clipboard_and_bounded_utf16_truncation_with_nul_stop() {
        let mut busy = FakeClipboardBackend::with_text("https://cdn.example.com/file.iso");
        busy.open_succeeds = false;
        assert!(read_unprotected_text_with_backend(&busy, 4096).is_none());
        assert_eq!(busy.unicode_text_reads.load(Ordering::SeqCst), 0);

        let bounded = FakeClipboardBackend::with_text("https://cdn.example.com/file.iso");
        let short = read_unprotected_text_with_backend(&bounded, 12).unwrap();
        assert_eq!(short.expose_secret(), "https://cdn.");

        // Embedded NUL terminates early cleanly.
        let mut nul_bytes = Vec::new();
        for unit in "https://ok.test/a.zip\0TRAILING_JUNK".encode_utf16() {
            nul_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_bounded_utf16le_secret(&nul_bytes, 128).unwrap();
        assert_eq!(decoded.expose_secret(), "https://ok.test/a.zip");
    }

    #[test]
    fn real_win32_privacy_format_registration_and_sequence_query_succeed() {
        let formats =
            cached_privacy_formats().expect("Win32 clipboard privacy formats must register");
        assert_ne!(formats.exclude_from_monitor, 0);
        assert_ne!(formats.viewer_ignore, 0);
        assert_ne!(formats.can_include_in_history, 0);
        assert_ne!(formats.exclude_from_monitor, formats.viewer_ignore);
        assert_ne!(formats.exclude_from_monitor, formats.can_include_in_history);
        let _seq = get_windows_clipboard_sequence_number();
    }
}

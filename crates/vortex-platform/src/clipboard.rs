//! Privacy-first Windows Clipboard adapter (`P2-T15`, `ADR-019`, `C3-077`, `SADD §17.2`).
//!
//! Enforces:
//! - Fast-path change detection via `GetClipboardSequenceNumber()` (zero clipboard lock when idle)
//! - Thread-affine `!Send + !Sync` RAII `ClipboardOpenGuard` / `GlobalLockGuard` with bounded
//!   `OpenClipboard` retry (`<= 3` attempts × `15ms`) and explicit `TransientLockBusy` reporting
//! - Retryable ADR-019 format registration (`OnceLock<ClipboardPrivacyFormats>` — never permanently
//!   bricked by a transient `RegisterClipboardFormatW == 0` boot failure)
//! - Mandatory ADR-019 privacy gate strictly BEFORE `GetClipboardData(CF_UNICODETEXT)`
//! - Two-pass exact-length UTF-16LE transcoding inside `Zeroizing<Vec<u8>>` -> exact-capacity
//!   `Box<[u8]>` [`SecretString`] (`capacity == len`, zero `shrink_to_fit` heap copy), rejecting
//!   oversized (`> max_utf16_units`) and split/unpaired surrogate payloads as `None`.

use std::sync::OnceLock;
use std::time::Duration;

use vortex_application::{AppResult, ClipboardPollOutcome};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_observability::SecretString;
use zeroize::{Zeroize, Zeroizing};

/// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
pub const CF_UNICODETEXT_FORMAT: u32 = 13;

/// Windows Cloud Clipboard / password manager monitor exclusion format (`ADR-019`).
pub const FORMAT_EXCLUDE_FROM_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// Legacy password manager (e.g., `KeePass`) clipboard viewer exclusion format (`ADR-019`).
pub const FORMAT_VIEWER_IGNORE: &str = "ClipboardViewerIgnore";

/// Windows Clipboard History DWORD (`0` = exclude from history & monitors — `ADR-019`).
pub const FORMAT_CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";

/// Maximum bounded `OpenClipboard` retry attempts on transient contention (`<= 45ms` total).
pub const MAX_OPEN_CLIPBOARD_ATTEMPTS: usize = 3;

/// Sleep backoff between transient `OpenClipboard` contention retries (`15ms`).
const OPEN_CLIPBOARD_RETRY_BACKOFF: Duration = Duration::from_millis(15);

/// Registered Win32 clipboard format IDs cached once all three succeed (`C3-077`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardPrivacyFormats {
    /// Registered ID for `ExcludeClipboardContentFromMonitorProcessing`.
    pub exclude_from_monitor: u32,
    /// Registered ID for `ClipboardViewerIgnore`.
    pub viewer_ignore: u32,
    /// Registered ID for `CanIncludeInClipboardHistory`.
    pub can_include_in_history: u32,
}

/// Retryable one-time cache for the three ADR-019 clipboard format atoms (`C3-077`).
///
/// Never caches a transient `0` failure, allowing subsequent polls to recover automatically.
#[derive(Debug, Default)]
pub struct ClipboardFormatCache {
    cell: OnceLock<ClipboardPrivacyFormats>,
}

impl ClipboardFormatCache {
    /// Creates an empty [`ClipboardFormatCache`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cell: OnceLock::new(),
        }
    }

    /// Returns cached format IDs, or invokes `registrar` and caches ONLY when all 3 IDs are non-zero.
    #[must_use]
    pub fn get_or_try_init<F>(&self, mut registrar: F) -> Option<ClipboardPrivacyFormats>
    where
        F: FnMut(&str) -> u32,
    {
        if let Some(&cached) = self.cell.get() {
            return Some(cached);
        }
        let exclude_from_monitor = registrar(FORMAT_EXCLUDE_FROM_MONITOR);
        let viewer_ignore = registrar(FORMAT_VIEWER_IGNORE);
        let can_include_in_history = registrar(FORMAT_CAN_INCLUDE_IN_HISTORY);
        if exclude_from_monitor == 0 || viewer_ignore == 0 || can_include_in_history == 0 {
            return None;
        }
        let formats = ClipboardPrivacyFormats {
            exclude_from_monitor,
            viewer_ignore,
            can_include_in_history,
        };
        let _ = self.cell.set(formats);
        self.cell.get().copied().or(Some(formats))
    }
}

static PRIVACY_FORMATS: ClipboardFormatCache = ClipboardFormatCache::new();

#[cfg(windows)]
mod win_impl {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::marker::PhantomData;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{FALSE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
        OpenClipboard, RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use zeroize::Zeroizing;

    use super::{ClipboardBackend, ClipboardPrivacyFormats, cached_privacy_formats};

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[allow(unsafe_code)]
    pub(super) fn register_format_win(name: &str) -> u32 {
        let wide = to_wide_nul(name);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string pointer for the call duration;
        // `RegisterClipboardFormatW` returns `0` on failure or a stable non-zero format atom ID.
        unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
    }

    /// Thread-affine (`!Send + !Sync`) RAII guard ensuring `CloseClipboard()` runs on every exit path.
    pub(super) struct ClipboardOpenGuard {
        _not_send_sync: PhantomData<*const ()>,
    }

    impl ClipboardOpenGuard {
        #[allow(unsafe_code)]
        pub(super) fn try_open() -> Option<Self> {
            // SAFETY: Passing `NULL` (`ptr::null_mut()`) associates the open clipboard with the
            // current thread; returns `FALSE` (`0`) immediately if another process holds the lock.
            let opened = unsafe { OpenClipboard(ptr::null_mut()) };
            if opened == FALSE {
                None
            } else {
                Some(Self {
                    _not_send_sync: PhantomData,
                })
            }
        }
    }

    impl Drop for ClipboardOpenGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: Constructed exclusively after a successful `OpenClipboard(NULL)` on this
            // exact thread (`!Send + !Sync`), balancing the lock on normal return and panic unwind.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Thread-affine (`!Send + !Sync`) RAII guard pairing `GlobalLock` with guaranteed `GlobalUnlock`.
    pub(super) struct GlobalLockGuard {
        hmem: HGLOBAL,
        ptr: *const c_void,
        _not_send_sync: PhantomData<*const ()>,
    }

    impl GlobalLockGuard {
        #[allow(unsafe_code)]
        pub(super) fn try_lock(hmem: HGLOBAL) -> Option<Self> {
            if hmem.is_null() {
                return None;
            }
            // SAFETY: `hmem` is a non-null global handle returned by `GetClipboardData` while the
            // clipboard is open on this thread; unlocked unconditionally in `Drop`.
            let ptr = unsafe { GlobalLock(hmem) };
            if ptr.is_null() {
                None
            } else {
                Some(Self {
                    hmem,
                    ptr,
                    _not_send_sync: PhantomData,
                })
            }
        }

        const fn as_ptr(&self) -> *const c_void {
            self.ptr
        }
    }

    impl Drop for GlobalLockGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `self.hmem` was locked successfully by `GlobalLock` in `try_lock` on this
            // thread while `ClipboardOpenGuard` remains live on the stack.
            unsafe {
                let _ = GlobalUnlock(self.hmem);
            }
        }
    }

    pub(super) struct Win32ClipboardBackend;

    impl ClipboardBackend for Win32ClipboardBackend {
        type OpenGuard = ClipboardOpenGuard;

        fn privacy_formats(&self) -> Option<ClipboardPrivacyFormats> {
            cached_privacy_formats()
        }

        fn try_open(&self) -> Option<Self::OpenGuard> {
            ClipboardOpenGuard::try_open()
        }

        #[allow(unsafe_code)]
        fn is_format_available(&self, _guard: &Self::OpenGuard, format: u32) -> bool {
            // SAFETY: `IsClipboardFormatAvailable` takes only a `u32` format ID (no pointers).
            unsafe { IsClipboardFormatAvailable(format) != FALSE }
        }

        #[allow(unsafe_code)]
        fn read_raw_format_bytes(
            &self,
            _guard: &Self::OpenGuard,
            format: u32,
            max_bytes: usize,
        ) -> Option<Zeroizing<Vec<u8>>> {
            // SAFETY: Caller holds `_guard` (`ClipboardOpenGuard`), keeping the clipboard open on
            // this thread until guard drop.
            let handle = unsafe { GetClipboardData(format) };
            if handle.is_null() {
                return None;
            }
            let hmem: HGLOBAL = handle;

            // SAFETY: `hmem` is a non-null clipboard global handle valid while clipboard is open.
            let alloc_bytes = unsafe { GlobalSize(hmem) };
            let to_read = alloc_bytes.min(max_bytes);
            if to_read == 0 {
                return Some(Zeroizing::new(Vec::new()));
            }

            let lock = GlobalLockGuard::try_lock(hmem)?;
            // SAFETY: `lock.as_ptr()` is valid for `alloc_bytes >= to_read` readable bytes until
            // `lock` drops (`GlobalUnlock`), and `u8` has alignment 1.
            let bytes = unsafe { std::slice::from_raw_parts(lock.as_ptr().cast::<u8>(), to_read) };
            Some(Zeroizing::new(bytes.to_vec()))
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn sequence_number() -> u32 {
        // SAFETY: `GetClipboardSequenceNumber` is thread-safe and takes no pointer arguments.
        unsafe { GetClipboardSequenceNumber() }
    }
}

/// Registers and caches the three mandatory ADR-019 password-manager exclusion format IDs (`C3-077`).
///
/// Fails closed (`None`) if Windows refuses any registration, retrying cleanly on subsequent calls.
#[must_use]
pub fn cached_privacy_formats() -> Option<ClipboardPrivacyFormats> {
    #[cfg(windows)]
    {
        PRIVACY_FORMATS.get_or_try_init(win_impl::register_format_win)
    }
    #[cfg(not(windows))]
    {
        PRIVACY_FORMATS.get_or_try_init(|_| 0)
    }
}

enum OpenAttemptOutcome<T> {
    Opened(T),
    Busy,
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

/// Converts a `Zeroizing<Vec<u8>>` into a [`SecretString`] via an exact-sized `Box<[u8]>` so
/// `String::into_boxed_str()` performs zero `shrink_to_fit()` reallocation (`capacity == len`, `C3-077`).
fn secret_string_from_exact_zeroizing_utf8(mut raw: Zeroizing<Vec<u8>>) -> Option<SecretString> {
    if raw.is_empty() || std::str::from_utf8(&raw).is_err() {
        raw.zeroize();
        return None;
    }
    let mut exact: Box<[u8]> = vec![0_u8; raw.len()].into_boxed_slice();
    exact.copy_from_slice(&raw);
    raw.zeroize();

    match String::from_utf8(Vec::from(exact)) {
        Ok(s) => {
            debug_assert_eq!(s.len(), s.capacity());
            Some(SecretString::new(s.into_boxed_str()))
        }
        Err(err) => {
            let mut leaked = err.into_bytes();
            leaked.zeroize();
            None
        }
    }
}

/// Two-pass exact-length UTF-16LE decoder producing a zero-reallocation [`SecretString`] (`C3-077`).
///
/// Enforces:
/// - Rejects empty payloads and oversized payloads exceeding `max_utf16_units` before NUL (`None`)
///   so truncated URLs or split surrogate pairs are NEVER silently classified!
/// - Rejects any unpaired/split UTF-16 surrogate code unit (`0xD800..=0xDFFF`) as `None`.
/// - Transcodes into exact-capacity `Zeroizing<Vec<u8>>` -> exact-sized `Box<[u8]>` (`capacity == len`).
#[must_use]
pub fn decode_bounded_utf16le_secret(
    raw_bytes: &[u8],
    max_utf16_units: usize,
) -> Option<SecretString> {
    if max_utf16_units == 0 {
        return None;
    }
    let (pairs, trailing_odd_byte) = raw_bytes.as_chunks::<2>();
    let mut units = Zeroizing::new(Vec::with_capacity(
        pairs.len().min(max_utf16_units.saturating_add(1)),
    ));
    let mut hit_nul = false;
    for &pair in pairs.iter().take(max_utf16_units.saturating_add(1)) {
        let unit = u16::from_le_bytes(pair);
        if unit == 0 {
            hit_nul = true;
            break;
        }
        units.push(unit);
    }
    if units.is_empty() || units.len() > max_utf16_units {
        return None;
    }
    if !hit_nul && (pairs.len() > max_utf16_units || !trailing_odd_byte.is_empty()) {
        return None;
    }

    // Pass 1: validate surrogate pairs strictly and compute exact UTF-8 byte length (0 allocs)
    let mut exact_utf8_len = 0_usize;
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.ok()?;
        exact_utf8_len = exact_utf8_len.checked_add(ch.len_utf8())?;
    }
    if exact_utf8_len == 0 {
        return None;
    }

    // Pass 2: transcode directly into exact-capacity zeroized buffer (0 reallocations!)
    let mut utf8 = Zeroizing::new(Vec::with_capacity(exact_utf8_len));
    let mut enc_buf = [0_u8; 4];
    for decoded in char::decode_utf16(units.iter().copied()) {
        let ch = decoded.ok()?;
        let encoded = ch.encode_utf8(&mut enc_buf);
        utf8.extend_from_slice(encoded.as_bytes());
    }
    enc_buf.zeroize();
    debug_assert_eq!(utf8.len(), exact_utf8_len);
    debug_assert_eq!(utf8.capacity(), exact_utf8_len);

    secret_string_from_exact_zeroizing_utf8(utf8)
}

fn try_open_with_bounded_retry<B: ClipboardBackend>(
    backend: &B,
    attempts: usize,
    backoff: Duration,
) -> OpenAttemptOutcome<B::OpenGuard> {
    let total = attempts.max(1);
    for attempt in 0..total {
        if let Some(guard) = backend.try_open() {
            return OpenAttemptOutcome::Opened(guard);
        }
        if attempt + 1 < total && !backoff.is_zero() {
            std::thread::sleep(backoff);
        }
    }
    OpenAttemptOutcome::Busy
}

enum BackendReadResult {
    Busy,
    Read(Option<SecretString>),
}

fn read_unprotected_with_backend_status<B: ClipboardBackend>(
    backend: &B,
    max_utf16_units: usize,
    attempts: usize,
    backoff: Duration,
) -> BackendReadResult {
    if max_utf16_units == 0 {
        return BackendReadResult::Read(None);
    }
    let Some(formats) = backend.privacy_formats() else {
        return BackendReadResult::Read(None);
    };
    let guard = match try_open_with_bounded_retry(backend, attempts, backoff) {
        OpenAttemptOutcome::Opened(g) => g,
        OpenAttemptOutcome::Busy => return BackendReadResult::Busy,
    };

    // MANDATORY ADR-019 PRIVACY GATE — MUST execute strictly BEFORE `GetClipboardData(CF_UNICODETEXT)`!
    if backend.is_format_available(&guard, formats.exclude_from_monitor)
        || backend.is_format_available(&guard, formats.viewer_ignore)
    {
        return BackendReadResult::Read(None);
    }
    if backend.is_format_available(&guard, formats.can_include_in_history) {
        let Some(flag_bytes) =
            backend.read_raw_format_bytes(&guard, formats.can_include_in_history, 4)
        else {
            return BackendReadResult::Read(None);
        };
        if !can_include_in_history_allows(&flag_bytes) {
            return BackendReadResult::Read(None);
        }
    }

    if !backend.is_format_available(&guard, CF_UNICODETEXT_FORMAT) {
        return BackendReadResult::Read(None);
    }
    // Read one extra UTF-16 code unit so oversized clipboard entries (> max_utf16_units) are
    // explicitly detected and rejected rather than silently truncated mid-URL or mid-surrogate!
    let max_bytes = max_utf16_units.saturating_add(1).saturating_mul(2);
    let Some(raw_utf16) = backend.read_raw_format_bytes(&guard, CF_UNICODETEXT_FORMAT, max_bytes)
    else {
        return BackendReadResult::Read(None);
    };
    BackendReadResult::Read(decode_bounded_utf16le_secret(&raw_utf16, max_utf16_units))
}

/// Fast-path Windows clipboard sequence counter (`GetClipboardSequenceNumber`).
#[must_use]
pub fn get_windows_clipboard_sequence_number() -> u32 {
    #[cfg(windows)]
    {
        win_impl::sequence_number()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Reads bounded unprotected UTF-16 text from the Windows clipboard into [`SecretString`]
/// after strictly enforcing the ADR-019 password-manager exclusion gate (`C3-077`).
#[must_use]
pub fn read_windows_clipboard_unprotected_text(max_utf16_units: usize) -> Option<SecretString> {
    #[cfg(windows)]
    {
        match read_unprotected_with_backend_status(
            &win_impl::Win32ClipboardBackend,
            max_utf16_units,
            MAX_OPEN_CLIPBOARD_ATTEMPTS,
            OPEN_CLIPBOARD_RETRY_BACKOFF,
        ) {
            BackendReadResult::Read(text) => text,
            BackendReadResult::Busy => None,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = max_utf16_units;
        None
    }
}

/// Polls the Windows clipboard only if its sequence number changed since `last_seq`, surfacing
/// [`ClipboardPollOutcome::TransientLockBusy`] if bounded `OpenClipboard` retries hit contention (`C3-077`).
#[must_use]
pub fn poll_windows_clipboard_if_changed(
    last_seq: Option<u32>,
    max_utf16_units: usize,
) -> ClipboardPollOutcome {
    let seq = get_windows_clipboard_sequence_number();
    if last_seq == Some(seq) {
        return ClipboardPollOutcome::Unchanged;
    }
    #[cfg(windows)]
    {
        match read_unprotected_with_backend_status(
            &win_impl::Win32ClipboardBackend,
            max_utf16_units,
            MAX_OPEN_CLIPBOARD_ATTEMPTS,
            OPEN_CLIPBOARD_RETRY_BACKOFF,
        ) {
            BackendReadResult::Busy => ClipboardPollOutcome::TransientLockBusy { current_seq: seq },
            BackendReadResult::Read(text) => ClipboardPollOutcome::Read { seq, text },
        }
    }
    #[cfg(not(windows))]
    {
        let _ = max_utf16_units;
        ClipboardPollOutcome::Read { seq, text: None }
    }
}

/// Async helper offloading [`read_windows_clipboard_unprotected_text`] onto `tokio::task::spawn_blocking`
/// so thread-affine `!Send + !Sync` clipboard guards never execute on async worker threads (`C3-077`).
pub async fn read_windows_clipboard_unprotected_text_async(
    max_utf16_units: usize,
) -> Option<SecretString> {
    tokio::task::spawn_blocking(move || read_windows_clipboard_unprotected_text(max_utf16_units))
        .await
        .ok()
        .flatten()
}

/// Fills `dest` with cryptographically strong OS entropy (`BCryptGenRandom` on Windows /
/// `/dev/urandom` on Unix) for ephemeral clipboard deduplication keying (`C1-078`).
///
/// # Errors
/// Returns `VTX-BUG-001` if the OS CSPRNG call fails.
pub fn fill_windows_clipboard_salt(dest: &mut [u8]) -> AppResult<()> {
    if dest.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let len = u32::try_from(dest.len()).map_err(|_| {
            VortexError::coded(
                ErrorCode::SecPolicyViolation,
                TraceId::new(),
                "Clipboard salt buffer exceeds u32::MAX",
            )
        })?;
        // SAFETY: `dest` is a valid, uniquely borrowed mutable slice of `len` bytes; passing
        // `NULL` algorithm handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is documented by Win32
        // CNG to fill `dest` using the OS system-preferred CSPRNG and return NTSTATUS `0` on success.
        #[allow(unsafe_code)]
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                dest.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("BCryptGenRandom failed with NTSTATUS 0x{status:08X}"),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("Failed opening /dev/urandom for clipboard salt: {e}"),
            )
        })?;
        f.read_exact(dest).map_err(|e| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                format!("Failed reading /dev/urandom for clipboard salt: {e}"),
            )
        })
    }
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

    fn read_test_backend(backend: &FakeClipboardBackend, max_units: usize) -> Option<SecretString> {
        match read_unprotected_with_backend_status(backend, max_units, 1, Duration::ZERO) {
            BackendReadResult::Read(s) => s,
            BackendReadResult::Busy => None,
        }
    }

    #[test]
    fn aborts_before_reading_unicode_text_when_exclude_from_monitor_is_present() {
        let mut backend = FakeClipboardBackend::with_text("SuperSecretPassword!123");
        backend
            .formats_available
            .insert(TEST_FORMATS.exclude_from_monitor, Some(vec![1, 0, 0, 0]));

        assert!(read_test_backend(&backend, 4096).is_none());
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

        assert!(read_test_backend(&backend, 4096).is_none());
        assert_eq!(backend.unicode_text_reads.load(Ordering::SeqCst), 0);
        assert_eq!(backend.close_count.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn enforces_can_include_in_clipboard_history_zero_null_and_malformed_under_4_bytes() {
        let mut zero_backend = FakeClipboardBackend::with_text("BitwardenSecret");
        zero_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, Some(vec![0, 0, 0, 0]));
        assert!(read_test_backend(&zero_backend, 4096).is_none());
        assert_eq!(zero_backend.unicode_text_reads.load(Ordering::SeqCst), 0);

        let mut null_backend = FakeClipboardBackend::with_text("NullHistorySecret");
        null_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, None);
        assert!(read_test_backend(&null_backend, 4096).is_none());
        assert_eq!(null_backend.unicode_text_reads.load(Ordering::SeqCst), 0);

        for short_payload in [vec![], vec![1], vec![1, 0], vec![1, 0, 0]] {
            let mut bad_backend = FakeClipboardBackend::with_text("MalformedHistorySecret");
            bad_backend
                .formats_available
                .insert(TEST_FORMATS.can_include_in_history, Some(short_payload));
            assert!(read_test_backend(&bad_backend, 4096).is_none());
            assert_eq!(bad_backend.unicode_text_reads.load(Ordering::SeqCst), 0);
        }

        let mut allow_backend =
            FakeClipboardBackend::with_text("https://cdn.example.com/archive.zip");
        allow_backend
            .formats_available
            .insert(TEST_FORMATS.can_include_in_history, Some(vec![1, 0, 0, 0]));
        let secret = read_test_backend(&allow_backend, 4096).unwrap();
        assert_eq!(
            secret.expose_secret(),
            "https://cdn.example.com/archive.zip"
        );
        assert_eq!(allow_backend.unicode_text_reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn respects_busy_clipboard_rejects_oversized_and_stops_at_embedded_nul() {
        let mut busy = FakeClipboardBackend::with_text("https://cdn.example.com/file.iso");
        busy.open_succeeds = false;
        assert!(matches!(
            read_unprotected_with_backend_status(&busy, 4096, 2, Duration::ZERO),
            BackendReadResult::Busy
        ));
        assert_eq!(busy.unicode_text_reads.load(Ordering::SeqCst), 0);

        // Oversized text (> max_utf16_units) MUST be rejected as None rather than truncated (`C3-077`)
        let oversized = FakeClipboardBackend::with_text("https://cdn.example.com/file.iso");
        assert!(read_test_backend(&oversized, 12).is_none());

        // Embedded NUL terminates early cleanly within bound
        let mut nul_bytes = Vec::new();
        for unit in "https://ok.test/a.zip\0TRAILING_JUNK".encode_utf16() {
            nul_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_bounded_utf16le_secret(&nul_bytes, 128).unwrap();
        assert_eq!(decoded.expose_secret(), "https://ok.test/a.zip");
    }

    #[test]
    fn clipboard_utf16_decoder_zeroizes_exact_slab_rejects_oversized_surrogates_and_retries_format_init()
     {
        // (1) Valid UTF-16LE URL secret decodes via exact-capacity path
        let raw_url = "https://cdn.test/f.zip?token=CLIP_SEC_77";
        let mut url_bytes = Vec::new();
        for unit in raw_url.encode_utf16().chain(std::iter::once(0)) {
            url_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let secret = decode_bounded_utf16le_secret(&url_bytes, 256).unwrap();
        assert_eq!(secret.expose_secret(), raw_url);
        assert_eq!(secret.expose_secret().len(), raw_url.len());

        // (2) Oversized payload (`max_utf16_units + 1`) splitting surrogate pair (0xD83D, 0xDE80) -> None!
        let mut split_surrogate = Vec::new();
        for unit in [0x0061_u16, 0x0062, 0xD83D, 0xDE80, 0x0000] {
            split_surrogate.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(decode_bounded_utf16le_secret(&split_surrogate, 3).is_none());
        // Valid within bound decodes emoji cleanly
        let ok_emoji = decode_bounded_utf16le_secret(&split_surrogate, 4).unwrap();
        assert_eq!(ok_emoji.expose_secret(), "ab\u{1F680}");
        // Unpaired lone high surrogate inside bound -> None!
        let mut unpaired = Vec::new();
        for unit in [0x0061_u16, 0xD83D, 0x0000] {
            unpaired.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(decode_bounded_utf16le_secret(&unpaired, 8).is_none());

        // (3) Transient `RegisterClipboardFormatW == 0` on attempt 1 retries and succeeds on attempt 2!
        let cache = ClipboardFormatCache::new();
        let attempt = AtomicUsize::new(0);
        let first = cache.get_or_try_init(|_| {
            attempt.fetch_add(1, Ordering::SeqCst);
            0
        });
        assert!(first.is_none());
        let second = cache.get_or_try_init(|name| match name {
            FORMAT_EXCLUDE_FROM_MONITOR => 0xC201,
            FORMAT_VIEWER_IGNORE => 0xC202,
            FORMAT_CAN_INCLUDE_IN_HISTORY => 0xC203,
            _ => 0,
        });
        assert_eq!(
            second,
            Some(ClipboardPrivacyFormats {
                exclude_from_monitor: 0xC201,
                viewer_ignore: 0xC202,
                can_include_in_history: 0xC203,
            })
        );
        // Cached hit never re-invokes registrar
        let third = cache.get_or_try_init(|_| 0);
        assert_eq!(third, second);
    }

    #[cfg(windows)]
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

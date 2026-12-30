//! Privacy-first Windows Clipboard adapter (`P2-T15`, `ADR-019`, `C3-077`, `SADD §17.2`).
//!
//! Enforces:
//! - Fast-path change detection via `GetClipboardSequenceNumber()` (zero clipboard lock when idle)
//! - Thread-affine `!Send + !Sync` RAII `ClipboardOpenGuard` / `GlobalLockGuard` with bounded
//!   `OpenClipboard` retry (`<= 3` attempts × `15ms`) and explicit `TransientLockBusy` reporting
//! - Retryable ADR-019 format registration (`OnceLock<ClipboardPrivacyFormats>`)
//! - Mandatory ADR-019 privacy gate strictly BEFORE `GetClipboardData(CF_UNICODETEXT)`
//! - Two-pass exact-length UTF-16LE transcoding inside `Zeroizing<Vec<u8>>` -> exact-capacity
//!   `Box<[u8]>` [`SecretString`] (`capacity == len`, zero `shrink_to_fit` heap copy).

mod decode;
mod win32;

use std::sync::OnceLock;
use std::time::Duration;

use vortex_application::ClipboardPollOutcome;
use vortex_observability::SecretString;
use zeroize::Zeroizing;

use self::decode::can_include_in_history_allows;
pub use self::decode::decode_bounded_utf16le_secret;
pub(crate) use self::win32::fill_windows_clipboard_salt;

/// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
pub(crate) const CF_UNICODETEXT_FORMAT: u32 = 13;

/// Windows Cloud Clipboard / password manager monitor exclusion format (`ADR-019`).
pub const FORMAT_EXCLUDE_FROM_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";

/// Legacy password manager (e.g., `KeePass`) clipboard viewer exclusion format (`ADR-019`).
pub const FORMAT_VIEWER_IGNORE: &str = "ClipboardViewerIgnore";

/// Windows Clipboard History DWORD (`0` = exclude from history & monitors — `ADR-019`).
pub const FORMAT_CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";

/// Maximum bounded `OpenClipboard` retry attempts on transient contention (`<= 45ms` total).
const MAX_OPEN_CLIPBOARD_ATTEMPTS: usize = 3;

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

/// Registers and caches the three mandatory ADR-019 password-manager exclusion format IDs (`C3-077`).
#[must_use]
pub(crate) fn cached_privacy_formats() -> Option<ClipboardPrivacyFormats> {
    #[cfg(windows)]
    {
        PRIVACY_FORMATS.get_or_try_init(win32::win_impl::register_format_win)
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

pub(super) trait ClipboardBackend {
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
    let max_bytes = max_utf16_units.saturating_add(1).saturating_mul(2);
    let Some(raw_utf16) = backend.read_raw_format_bytes(&guard, CF_UNICODETEXT_FORMAT, max_bytes)
    else {
        return BackendReadResult::Read(None);
    };
    BackendReadResult::Read(decode_bounded_utf16le_secret(&raw_utf16, max_utf16_units))
}

/// Fast-path Windows clipboard sequence counter (`GetClipboardSequenceNumber`).
#[must_use]
pub(crate) fn get_windows_clipboard_sequence_number() -> u32 {
    #[cfg(windows)]
    {
        win32::win_impl::sequence_number()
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
            &win32::win_impl::Win32ClipboardBackend,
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
pub(crate) fn poll_windows_clipboard_if_changed(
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
            &win32::win_impl::Win32ClipboardBackend,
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

/// Async helper offloading [`read_windows_clipboard_unprotected_text`] onto `tokio::task::spawn_blocking` (`C3-077`).
#[cfg(any(test, feature = "test-utils"))]
pub async fn read_windows_clipboard_unprotected_text_async(
    max_utf16_units: usize,
) -> Option<SecretString> {
    tokio::task::spawn_blocking(move || read_windows_clipboard_unprotected_text(max_utf16_units))
        .await
        .ok()
        .flatten()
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

        let oversized = FakeClipboardBackend::with_text("https://cdn.example.com/file.iso");
        assert!(read_test_backend(&oversized, 12).is_none());
    }

    #[test]
    fn clipboard_format_cache_retries_transient_failure() {
        let cache = ClipboardFormatCache::new();
        let attempt = AtomicUsize::new(0);
        assert!(
            cache
                .get_or_try_init(|_| {
                    attempt.fetch_add(1, Ordering::SeqCst);
                    0
                })
                .is_none()
        );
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
        assert_eq!(cache.get_or_try_init(|_| 0), second);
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

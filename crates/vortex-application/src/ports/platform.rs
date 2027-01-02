//! Segregated OS platform integration capability ports (`ISP` — `C1-075`, `INV-MOD03`).
//!
//! Decomposes the former monolithic `21`-method `PlatformIntegration` trait into `7` narrow,
//! single-responsibility traits (`6` purely synchronous without `#[async_trait]`, and `1` async
//! security trait for `apply_motw_and_av_scan`), composed via a zero-cost blanket supertrait
//! [`PlatformIntegration`] for ergonomic composition-root wiring.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use vortex_error::TraceId;
use vortex_observability::SecretString;

use crate::AppResult;
use crate::dto::BrowserIntegrationStatusDto;

/// RAII token keeping `ES_CONTINUOUS | ES_SYSTEM_REQUIRED` active until dropped (`§24.3`).
pub trait SleepInhibitorGuard: Send + Sync {}

/// RAII token binding an external child process PID to a kernel kill-on-close Job Object (`C3-033`).
pub trait ChildJobGuard: Send + Sync {}

/// Outcome of a single offloaded OS clipboard poll (`C1-091` / `ADR-019`).
pub enum ClipboardPollOutcome {
    /// OS clipboard sequence counter matches `last_seq`; clipboard was NOT opened.
    Unchanged,
    /// Another process transiently held the clipboard lock (`ERROR_ACCESS_DENIED`);
    /// caller MUST NOT commit `current_seq` yet so the next tick retries cleanly.
    TransientLockBusy {
        /// Observed sequence number at the time of transient lock contention.
        current_seq: u32,
    },
    /// Clipboard was read (or skipped by ADR-019 privacy exclusion / non-text content);
    /// caller may now safely commit `seq`.
    Read {
        /// Sequence number corresponding to the completed read.
        seq: u32,
        /// Unprotected UTF-16 text wrapped in [`SecretString`], or `None` if empty/excluded/non-text.
        text: Option<SecretString>,
    },
}

impl std::fmt::Debug for ClipboardPollOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unchanged => f.write_str("ClipboardPollOutcome::Unchanged"),
            Self::TransientLockBusy { current_seq } => f
                .debug_struct("ClipboardPollOutcome::TransientLockBusy")
                .field("current_seq", current_seq)
                .finish(),
            Self::Read { seq, text } => f
                .debug_struct("ClipboardPollOutcome::Read")
                .field("seq", seq)
                .field("has_text", &text.is_some())
                .finish(),
        }
    }
}

/// OS user identity capability port (synchronous — `C1-075`).
pub trait OsIdentityPort: Send + Sync {
    /// Resolves the current OS user security identifier (`Owner SID` on Windows) for Named Pipe & Mutex naming.
    ///
    /// # Errors
    /// Returns an error if the OS process token cannot be queried.
    fn current_user_sid(&self, trace_id: TraceId) -> AppResult<String>;
}

/// OS sleep inhibition and post-completion power/exit orchestration port (synchronous — `C1-075`).
pub trait OsPowerPort: Send + Sync {
    /// Prevents system idle sleep while active downloads are transferring.
    ///
    /// # Errors
    /// Returns an error if the OS power state call fails.
    fn acquire_sleep_inhibitor(&self, trace_id: TraceId)
    -> AppResult<Box<dyn SleepInhibitorGuard>>;

    /// Requests OS system sleep (`SetSuspendState(false, false, false)` on Windows — `P2-T13`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if OS sleep invocation fails or is denied.
    fn request_system_sleep(&self, trace_id: TraceId) -> AppResult<()>;

    /// Requests graceful OS system shutdown (`InitiateSystemShutdownExW` with `SE_SHUTDOWN_NAME` check — `P2-T13`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if unprivileged or OS shutdown fails (never panics).
    fn request_system_shutdown(&self, trace_id: TraceId) -> AppResult<()>;

    /// Requests graceful exit of Vortex after a completed queue run (`PostCompleteAction::ExitVortex`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if exit orchestration fails.
    fn request_app_exit(&self, trace_id: TraceId) -> AppResult<()>;
}

/// OS security enforcement port: MotW/AV scanning, Owner-Only NTFS DACLs, `TH-29` handle guards,
/// and kill-on-close Job Objects (`TH-07`, `TH-29`, `TH-31`, `C1-075`).
#[async_trait]
pub trait OsSecurityPort: Send + Sync {
    /// Writes Windows Mark-of-the-Web (`:Zone.Identifier`) and triggers `IAttachmentExecute` AV scan (`TH-07`).
    async fn apply_motw_and_av_scan(
        &self,
        file_path: &Path,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Hardens `dir` with a restrictive current-user-only NTFS DACL (`Owner SID` + `SYSTEM` — `TH-31`).
    ///
    /// # Errors
    /// Returns [`AppResult`] if applying the directory ACL fails unexpectedly.
    fn enforce_owner_only_dir_acl(&self, dir: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Verifies an already-open `FILE_FLAG_OPEN_REPARSE_POINT` (`O_NOFOLLOW`) file handle is a
    /// regular non-reparse file canonically anchored inside `anchor_dir` (`TH-29` / `C3-028`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` (`SecPolicyViolation`) if the handle is a directory, reparse point,
    /// symlink, or resolves outside `anchor_dir`.
    fn verify_open_file_handle(
        &self,
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf>;

    /// Assigns child process `pid` to a dedicated RAII kill-on-close Job Object (`C3-033`).
    ///
    /// Dropping the returned guard immediately terminates the child process and all its
    /// descendants (such as unpacked `PyInstaller` workers) via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if the Job Object cannot be created or assigned.
    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn ChildJobGuard>>;
}

/// Native Messaging host registration and audit port (synchronous — `C1-075`).
pub trait NativeHostRegistryPort: Send + Sync {
    /// Registers `com.vortex.bridge` Native Messaging manifests in `HKCU` for Brave, Chrome, Edge, and Firefox (`no Admin`).
    ///
    /// # Errors
    /// Returns an error if writing manifest files or `HKCU` registry keys fails.
    fn register_native_hosts(
        &self,
        bridge_exe: &Path,
        allowed_extension_ids: &[String],
        trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>>;

    /// Audits Native Messaging manifest status across Brave, Chrome, Edge, and Firefox.
    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto>;
}

/// OS network connectivity and metered-cost probe port (synchronous — `C1-075`).
pub trait OsNetworkProbePort: Send + Sync {
    /// Checks whether general internet connectivity is currently available.
    fn is_internet_available(&self) -> bool;

    /// Returns `true` when the active OS network connection is metered/cellular (`SADD §8.10` / `P2-T13`).
    fn is_metered_connection(&self) -> bool;
}

/// Desktop OS shell, native folder picker, volume free-space, and safe browser launch port (synchronous — `C1-075`).
pub trait DesktopShellPort: Send + Sync {
    /// Queries free bytes available on the volume hosting `target_dir` (`GetDiskFreeSpaceExW` on Windows).
    fn free_disk_bytes(&self, target_dir: &Path, trace_id: TraceId) -> Option<u64>;

    /// Queries `(free_bytes, total_bytes)` on the volume hosting `path` (`GetDiskFreeSpaceExW` on Windows — `UI-03`).
    ///
    /// Defaults to `None` so existing platform test mocks remain source-compatible.
    fn volume_space_stats(&self, _path: &Path) -> Option<(u64, u64)> {
        None
    }

    /// Opens the native OS folder picker dialog (`IFileOpenDialog` / `FOS_PICKFOLDERS` on Windows — `P1.5-T05`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the OS shell dialog fails unexpectedly.
    fn pick_folder(
        &self,
        initial_dir: Option<&Path>,
        trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>>;

    /// Reveals `path` inside the native OS file manager (`SHOpenFolderAndSelectItems` on Windows — `P1.5-T05`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the file does not exist or Explorer cannot be launched.
    fn reveal_in_file_manager(&self, path: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Opens a completed file using the OS shell (`ShellExecuteW` respecting `MotW` `SmartScreen` — `TH-07` / `TH-23`).
    ///
    /// # Errors
    /// Returns [`AppResult`] error if the file does not exist or launching fails.
    fn open_file_safely(&self, path: &Path, trace_id: TraceId) -> AppResult<()>;

    /// Opens a validated `http://` or `https://` URL in the user's default browser (`VTX-RES-006` / `UX-M01`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `url` is not a valid `http`/`https` URL or launching fails.
    fn open_url_in_browser(&self, url: &str, trace_id: TraceId) -> AppResult<()>;
}

/// Privacy-first OS clipboard access and OS CSPRNG salt port (synchronous — `ADR-019`, `C1-075`, `C1-078`).
pub trait OsClipboardPort: Send + Sync {
    /// Returns the monotonic OS clipboard change sequence counter (`GetClipboardSequenceNumber` on Windows — `P2-T15`).
    fn clipboard_sequence_number(&self) -> u32;

    /// Reads bounded UTF-16 clipboard text into a zeroized [`SecretString`] ONLY after passing
    /// password-manager privacy exclusion checks (`ADR-019`, `P2-T15`).
    fn read_clipboard_unprotected_text(&self, max_utf16_units: usize) -> Option<SecretString>;

    /// Polls the OS clipboard only if its sequence number differs from `last_seq`, distinguishing
    /// transient `OpenClipboard` lock contention ([`ClipboardPollOutcome::TransientLockBusy`])
    /// from an authoritative read or ADR-019 exclusion ([`ClipboardPollOutcome::Read`]) (`C1-091`).
    fn poll_clipboard_if_changed(
        &self,
        last_seq: Option<u32>,
        max_utf16_units: usize,
    ) -> ClipboardPollOutcome {
        let seq = self.clipboard_sequence_number();
        if last_seq == Some(seq) {
            return ClipboardPollOutcome::Unchanged;
        }
        let text = self.read_clipboard_unprotected_text(max_utf16_units);
        ClipboardPollOutcome::Read { seq, text }
    }

    /// Fills `dest` with cryptographically strong OS entropy (`BCryptGenRandom` on Windows /
    /// `/dev/urandom` on Unix) to key the ephemeral in-memory BLAKE3 clipboard deduplication LRU
    /// without pulling native C/ASM crypto crates into Level 2 (`C1-078`).
    ///
    /// # Errors
    /// Returns a typed [`vortex_error::VortexError`] if the OS CSPRNG fails.
    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()>;
}

/// Zero-cost composite OS integration facade aggregating all `7` ISP capability ports (`INV-MOD03`).
///
/// Consumers requiring a single OS subsystem should accept the narrow capability trait directly
/// (e.g., `Arc<dyn OsClipboardPort>` or `Arc<dyn OsSecurityPort>`); composition roots wire the
/// full blanket [`PlatformIntegration`] without boilerplate.
pub trait PlatformIntegration:
    OsIdentityPort
    + OsPowerPort
    + OsSecurityPort
    + NativeHostRegistryPort
    + OsNetworkProbePort
    + DesktopShellPort
    + OsClipboardPort
{
}

impl<T> PlatformIntegration for T where
    T: OsIdentityPort
        + OsPowerPort
        + OsSecurityPort
        + NativeHostRegistryPort
        + OsNetworkProbePort
        + DesktopShellPort
        + OsClipboardPort
        + ?Sized
{
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_poll_outcome_debug_redacts_secret_payload() {
        let outcome = ClipboardPollOutcome::Read {
            seq: 7,
            text: Some(SecretString::from(
                "https://secret.example/token=SUPERSECRET",
            )),
        };
        let rendered = format!("{outcome:?}");
        assert!(rendered.contains("has_text: true"));
        assert!(!rendered.contains("SUPERSECRET"));
    }

    #[test]
    fn os_clipboard_port_default_poll_detects_unchanged_and_changed_sequences() {
        struct MiniClipboard {
            seq: u32,
        }
        impl OsClipboardPort for MiniClipboard {
            fn clipboard_sequence_number(&self) -> u32 {
                self.seq
            }
            fn read_clipboard_unprotected_text(&self, _max: usize) -> Option<SecretString> {
                Some(SecretString::from("https://example.com/a.zip"))
            }
            fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
                dest.fill(0x5A);
                Ok(())
            }
        }

        let clip = MiniClipboard { seq: 11 };
        assert!(matches!(
            clip.poll_clipboard_if_changed(Some(11), 64),
            ClipboardPollOutcome::Unchanged
        ));
        assert!(matches!(
            clip.poll_clipboard_if_changed(Some(10), 64),
            ClipboardPollOutcome::Read {
                seq: 11,
                text: Some(_)
            }
        ));
    }
}

//! Crash-safe size-rotating JSONL log file with streaming gzip pre-rotation, `ENOSPC`
//! circuit-breaker, strict archive retention pruning, and symlink/reparse hardening
//! (`P0-T11`, `R1-T03`, `C1-011`, `C1-014`, `C1-020`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use flate2::Compression;
use flate2::write::GzEncoder;

/// Default per-file rotation limit: `10 MiB` (`10 MiB × 5 = 50 MiB` cap).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Default maximum rotated archives kept alongside the active file.
pub const DEFAULT_MAX_FILES: usize = 5;

/// Default retention window for archived log files (`14 days`).
pub const DEFAULT_RETENTION_DAYS: u64 = 14;

/// Monotonic cooldown window (`5,000ms`) after encountering `ENOSPC` (`C1-011`).
const ENOSPC_COOLDOWN_NS: u64 = 5_000_000_000;

/// Streaming gzip copy buffer size (`8 KiB` — prevents `10 MiB` rotation RAM spikes).
const GZIP_STREAM_BUF_BYTES: usize = 8 * 1024;

/// Outcome of a single [`SizeRotatingFile::write_line`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Record was written to the active log file.
    Written,
    /// Record was dropped in `O(1)` while the `ENOSPC` circuit breaker is open.
    DroppedCircuitOpen,
}

/// Configuration for [`SizeRotatingFile`] and [`crate::NonBlockingLogSink`].
#[derive(Debug, Clone)]
pub struct RotatingFileConfig {
    /// Directory where log files are written.
    pub log_dir: PathBuf,
    /// Base filename stem (e.g. `"core"` → `core.jsonl`).
    pub file_stem: String,
    /// Maximum size of the active `.jsonl` file before rotating.
    pub max_file_bytes: u64,
    /// Maximum number of log files (active + compressed archives).
    pub max_files: usize,
    /// Maximum age of archived `.jsonl.gz` files in days (clamped to `>= 1`).
    pub retention_days: u64,
}

impl RotatingFileConfig {
    /// Builds a configuration with Vortex production defaults (`10 MiB × 5`, `14 days`).
    #[must_use]
    pub fn production_defaults(log_dir: PathBuf, file_stem: impl Into<String>) -> Self {
        Self {
            log_dir,
            file_stem: file_stem.into(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }

    /// Path to the active JSONL file.
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.log_dir.join(format!("{}.jsonl", self.file_stem))
    }

    /// Path to rotated compressed archive slot `index` (`1..max_files`).
    #[must_use]
    pub fn archive_path(&self, index: usize) -> PathBuf {
        self.log_dir
            .join(format!("{}.{index}.jsonl.gz", self.file_stem))
    }

    /// Temporary staging path used for atomic gzip pre-rotation (`C1-011`).
    #[must_use]
    pub(crate) fn archive_tmp_path(&self) -> PathBuf {
        self.log_dir
            .join(format!("{}.1.jsonl.gz.tmp", self.file_stem))
    }
}

/// Returns `true` when `err` indicates an out-of-disk-space condition (`ENOSPC` / Win32 `112` / `39`).
#[must_use]
pub fn is_storage_full_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(112 | 39))
    }
    #[cfg(not(windows))]
    {
        matches!(err.raw_os_error(), Some(28 | 122))
    }
}

/// Returns `true` iff `file_name` strictly matches `{stem}.{N}.jsonl.gz` where `N` is a positive
/// base-10 integer without leading zeros (`C1-020`).
#[must_use]
pub fn is_numbered_archive_filename(file_name: &str, stem: &str) -> bool {
    let Some(after_stem) = file_name.strip_prefix(stem) else {
        return false;
    };
    let Some(after_dot) = after_stem.strip_prefix('.') else {
        return false;
    };
    let Some(digits) = after_dot.strip_suffix(".jsonl.gz") else {
        return false;
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    digits.parse::<u32>().is_ok_and(|n| n >= 1)
}

fn is_prunable_log_artifact(file_name: &str, stem: &str) -> bool {
    is_numbered_archive_filename(file_name, stem)
        || is_numbered_archive_filename(file_name, "panic-report")
        || file_name == "panic-flight-latest.jsonl"
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn reject_symlink_or_reparse(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink/reparse log path: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn validate_file_stem(stem: &str) -> io::Result<()> {
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.contains("..")
        || stem
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b':' | b'\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log file_stem contains forbidden path characters",
        ));
    }
    Ok(())
}

fn prepare_hardened_log_dir(config: &RotatingFileConfig) -> io::Result<()> {
    validate_file_stem(&config.file_stem)?;
    reject_symlink_or_reparse(&config.log_dir)?;
    fs::create_dir_all(&config.log_dir)?;
    let meta = fs::symlink_metadata(&config.log_dir)?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "log_dir must be a non-reparse directory",
        ));
    }
    Ok(())
}

fn saturating_atomic_add(atom: &AtomicU64, delta: u64) {
    let _ = atom.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
        Some(cur.saturating_add(delta))
    });
}

/// Monotonic `5,000ms` circuit breaker tripped on `ENOSPC` to prevent per-line disk retry storms.
#[derive(Debug, Default)]
struct DiskFullCircuitBreaker {
    cooldown_until_mono_ns: AtomicU64,
    dropped_lines: AtomicU64,
}

impl DiskFullCircuitBreaker {
    fn is_tripped(&self, now_mono_ns: u64) -> bool {
        let until = self.cooldown_until_mono_ns.load(Ordering::Acquire);
        until != 0 && now_mono_ns < until
    }

    fn trip(&self, until_mono_ns: u64) {
        self.cooldown_until_mono_ns
            .store(until_mono_ns.max(1), Ordering::Release);
    }

    fn record_drop(&self) {
        saturating_atomic_add(&self.dropped_lines, 1);
    }

    fn restore_drops(&self, count: u64) {
        saturating_atomic_add(&self.dropped_lines, count);
    }

    fn take_recovered_drops(&self) -> u64 {
        self.cooldown_until_mono_ns.store(0, Ordering::Release);
        self.dropped_lines.swap(0, Ordering::AcqRel)
    }

    #[cfg(test)]
    fn dropped_count(&self) -> u64 {
        self.dropped_lines.load(Ordering::Relaxed)
    }
}

/// Crash-safe synchronous size-rotating JSONL log file writer (`C1-011`, `C1-014`, `C1-020`).
///
/// The active [`File`] handle is non-optional and is never closed before a replacement handle is
/// open. Gzip rotation pre-compresses into `.1.jsonl.gz.tmp` + `sync_all()` + atomic rename, and
/// `ENOSPC` trips a `5,000ms` monotonic circuit breaker emitting a single recovery notice.
pub struct SizeRotatingFile {
    config: RotatingFileConfig,
    active_file: File,
    current_bytes: u64,
    epoch: Instant,
    breaker: DiskFullCircuitBreaker,
    #[cfg(test)]
    inject_tmp_enospc: Arc<AtomicBool>,
    #[cfg(test)]
    disk_write_syscalls: Arc<AtomicU64>,
}

impl SizeRotatingFile {
    /// Opens or creates the active JSONL file, cleans stale `.tmp` files, and prunes expired archives.
    ///
    /// # Errors
    /// Returns an I/O error if `log_dir`/`file_stem` fails validation, targets a symlink/reparse
    /// point, or cannot be opened.
    pub fn open(config: RotatingFileConfig) -> io::Result<Self> {
        prepare_hardened_log_dir(&config)?;
        let stale_tmp = config.archive_tmp_path();
        if fs::symlink_metadata(&stale_tmp).is_ok_and(|m| m.is_file() && !is_symlink_or_reparse(&m))
        {
            let _ = fs::remove_file(&stale_tmp);
        }
        prune_expired_archives(&config);

        let active = config.active_path();
        reject_symlink_or_reparse(&active)?;
        let active_file = OpenOptions::new().create(true).append(true).open(&active)?;
        let meta = active_file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "active log path is not a regular file",
            ));
        }

        Ok(Self {
            config,
            active_file,
            current_bytes: meta.len(),
            epoch: Instant::now(),
            breaker: DiskFullCircuitBreaker::default(),
            #[cfg(test)]
            inject_tmp_enospc: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            disk_write_syscalls: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Writes `bytes` to the active file using the internal monotonic clock, rotating cleanly
    /// when `max_file_bytes` is exceeded.
    ///
    /// # Errors
    /// Returns a non-`ENOSPC` I/O error if writing or rotating fails.
    pub fn write_record(&mut self, bytes: &[u8]) -> io::Result<()> {
        let now_mono_ns = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let _ = self.write_line(bytes, now_mono_ns)?;
        Ok(())
    }

    /// Writes `line` at explicit monotonic timestamp `now_mono_ns`, enforcing the `5,000ms`
    /// `ENOSPC` circuit breaker and recovery drop summary (`C1-011`).
    ///
    /// # Errors
    /// Returns non-`ENOSPC` I/O errors encountered during rotation or active file writes.
    pub fn write_line(&mut self, line: &[u8], now_mono_ns: u64) -> io::Result<WriteOutcome> {
        if self.breaker.is_tripped(now_mono_ns) {
            self.breaker.record_drop();
            return Ok(WriteOutcome::DroppedCircuitOpen);
        }

        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if self.current_bytes > 0
            && self.current_bytes.saturating_add(line_len) > self.config.max_file_bytes
            && let Err(err) = self.try_rotate_safely()
        {
            if is_storage_full_error(&err) {
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                self.breaker.record_drop();
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }

        let recovered_drops = self.breaker.take_recovered_drops();
        if recovered_drops > 0
            && let Err(err) = self.write_recovery_notice(recovered_drops)
        {
            if is_storage_full_error(&err) {
                self.breaker
                    .restore_drops(recovered_drops.saturating_add(1));
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }

        if let Err(err) = self.write_raw_to_active(line) {
            if is_storage_full_error(&err) {
                self.breaker
                    .trip(now_mono_ns.saturating_add(ENOSPC_COOLDOWN_NS));
                self.breaker.record_drop();
                return Ok(WriteOutcome::DroppedCircuitOpen);
            }
            return Err(err);
        }
        Ok(WriteOutcome::Written)
    }

    /// Flushes OS buffers for the active log file.
    ///
    /// # Errors
    /// Returns an I/O error if flushing fails.
    pub fn flush(&mut self) -> io::Result<()> {
        self.active_file.flush()
    }

    fn write_recovery_notice(&mut self, dropped_lines: u64) -> io::Result<()> {
        let notice = format!(
            "{{\"level\":\"WARN\",\"target\":\"vortex_observability::rotation\",\"msg\":\"dropped {dropped_lines} lines due to ENOSPC\",\"dropped_lines\":{dropped_lines}}}\n"
        );
        self.write_raw_to_active(notice.as_bytes())
    }

    fn write_raw_to_active(&mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        self.disk_write_syscalls.fetch_add(1, Ordering::Relaxed);
        self.active_file.write_all(bytes)?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.current_bytes = self.current_bytes.saturating_add(len);
        Ok(())
    }

    fn try_rotate_safely(&mut self) -> io::Result<()> {
        // Flush active file while keeping the handle open so any failure never strands it.
        self.active_file.flush()?;
        let active = self.config.active_path();
        let max_archives = self.config.max_files.saturating_sub(1);

        if max_archives > 0 {
            self.compress_active_to_tmp_with_reclaim(max_archives)?;
            shift_archives_and_promote_tmp(&self.config, max_archives)?;
        }

        // Open a fresh truncated handle BEFORE swapping so `self.active_file` is never closed/None.
        reject_symlink_or_reparse(&active)?;
        let reopened = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&active)?;
        self.active_file = reopened;
        self.current_bytes = 0;

        prune_expired_archives(&self.config);
        Ok(())
    }

    fn compress_active_to_tmp_with_reclaim(&self, max_archives: usize) -> io::Result<()> {
        let tmp_path = self.config.archive_tmp_path();
        match self.compress_active_to_tmp(&tmp_path) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                if is_storage_full_error(&err) {
                    let oldest = self.config.archive_path(max_archives);
                    if remove_regular_file_if_exists(&oldest) {
                        if let Err(retry_err) = self.compress_active_to_tmp(&tmp_path) {
                            let _ = fs::remove_file(&tmp_path);
                            return Err(retry_err);
                        }
                        return Ok(());
                    }
                }
                Err(err)
            }
        }
    }

    fn compress_active_to_tmp(&self, tmp_path: &Path) -> io::Result<()> {
        reject_symlink_or_reparse(tmp_path)?;
        let active = self.config.active_path();
        reject_symlink_or_reparse(&active)?;

        let src_file = File::open(&active)?;
        let mut reader = BufReader::with_capacity(GZIP_STREAM_BUF_BYTES, src_file);
        let tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp_path)?;

        #[cfg(test)]
        if self.inject_tmp_enospc.load(Ordering::Acquire) {
            drop(tmp_file);
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected ENOSPC inside .1.jsonl.gz.tmp writer",
            ));
        }

        let mut encoder = GzEncoder::new(tmp_file, Compression::default());
        io::copy(&mut reader, &mut encoder)?;
        let mut finished = encoder.finish()?;
        finished.flush()?;
        finished.sync_all()?;
        Ok(())
    }
}

fn remove_regular_file_if_exists(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !is_symlink_or_reparse(&meta) => {
            fs::remove_file(path).is_ok()
        }
        _ => false,
    }
}

fn shift_archives_and_promote_tmp(
    config: &RotatingFileConfig,
    max_archives: usize,
) -> io::Result<()> {
    let tmp_path = config.archive_tmp_path();
    let oldest = config.archive_path(max_archives);
    reject_symlink_or_reparse(&oldest)?;
    let _ = remove_regular_file_if_exists(&oldest);

    for slot in (1..max_archives).rev() {
        let src = config.archive_path(slot);
        let dst = config.archive_path(slot + 1);
        reject_symlink_or_reparse(&src)?;
        reject_symlink_or_reparse(&dst)?;
        if fs::symlink_metadata(&src).is_ok_and(|m| m.is_file() && !is_symlink_or_reparse(&m)) {
            let _ = remove_regular_file_if_exists(&dst);
            fs::rename(&src, &dst)?;
        }
    }

    let first_archive = config.archive_path(1);
    reject_symlink_or_reparse(&first_archive)?;
    if let Ok(meta) = fs::symlink_metadata(&first_archive) {
        if !meta.is_file() || is_symlink_or_reparse(&meta) {
            let _ = fs::remove_file(&tmp_path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive slot 1 path is not a regular file",
            ));
        }
        let _ = fs::remove_file(&first_archive);
    }

    if let Err(err) = fs::rename(&tmp_path, &first_archive) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn prune_expired_archives(config: &RotatingFileConfig) {
    prune_expired_archives_at(config, SystemTime::now());
}

fn prune_expired_archives_at(config: &RotatingFileConfig, now: SystemTime) {
    let effective_days = config.retention_days.max(1);
    let max_age = Duration::from_secs(effective_days.saturating_mul(86_400));

    let Ok(entries) = fs::read_dir(&config.log_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_prunable_log_artifact(name, &config.file_stem) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || is_symlink_or_reparse(&meta) {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let expired = match now.duration_since(modified) {
            Ok(age) => age > max_age,
            Err(future_skew) => future_skew.duration() > max_age,
        };
        if expired {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn size_rotating_file_rotates_and_streams_gzip_archives() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 120,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();

        for i in 0..8 {
            let line = format!("{{\"seq\":{i},\"msg\":\"payload-line-for-rotation-test\"}}\n");
            writer.write_record(line.as_bytes()).unwrap();
        }
        writer.flush().unwrap();

        assert!(cfg.active_path().is_file());
        assert!(cfg.archive_path(1).is_file());
        assert!(cfg.archive_path(2).is_file());
        assert!(!cfg.archive_path(3).exists());
        assert!(!cfg.archive_tmp_path().exists());

        let gz_file = File::open(cfg.archive_path(1)).unwrap();
        let mut decoder = flate2::read::GzDecoder::new(gz_file);
        let mut content = String::new();
        io::Read::read_to_string(&mut decoder, &mut content).unwrap();
        assert!(content.contains("payload-line-for-rotation-test"));
    }

    #[test]
    fn w1_t01_enospc_rotation_preserves_active_handle_and_circuit_breaker_recovers() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 60,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();
        let seed = b"{\"seq\":0,\"msg\":\"fill-active-to-rotation-threshold\"}\n";
        assert_eq!(
            writer.write_line(seed, 1_000_000).unwrap(),
            WriteOutcome::Written
        );

        // Inject ENOSPC into `.1.jsonl.gz.tmp` compression writer.
        writer.inject_tmp_enospc.store(true, Ordering::Release);
        let syscalls_before_enospc = writer.disk_write_syscalls.load(Ordering::Relaxed);

        // Triggering line crosses max_file_bytes -> hits ENOSPC, unlinks .tmp, trips 5s breaker!
        let trigger_t = 10_000_000_u64;
        assert_eq!(
            writer
                .write_line(b"{\"seq\":1,\"msg\":\"trigger-enospc-line\"}\n", trigger_t)
                .unwrap(),
            WriteOutcome::DroppedCircuitOpen
        );
        assert!(
            !cfg.archive_tmp_path().exists(),
            "failed .1.jsonl.gz.tmp must be unlinked immediately"
        );

        // Write 99 more lines during the 5,000ms cooldown (100 total dropped) with ZERO disk syscalls!
        for i in 0..99_u64 {
            let ts = trigger_t + (i + 1) * 40_000_000; // < trigger_t + 5,000ms
            let line = format!(
                "{{\"seq\":{},\"msg\":\"dropped-during-cooldown\"}}\n",
                i + 2
            );
            assert_eq!(
                writer.write_line(line.as_bytes(), ts).unwrap(),
                WriteOutcome::DroppedCircuitOpen
            );
        }
        assert_eq!(writer.breaker.dropped_count(), 100);
        assert_eq!(
            writer.disk_write_syscalls.load(Ordering::Relaxed),
            syscalls_before_enospc,
            "lines dropped during ENOSPC cooldown must perform 0 disk write syscalls"
        );

        // Clear ENOSPC and advance monotonic clock +5,001ms -> rotation succeeds & emits notice!
        writer.inject_tmp_enospc.store(false, Ordering::Release);
        let recovered_t = trigger_t + 5_001_000_000;
        assert_eq!(
            writer
                .write_line(b"{\"seq\":101,\"msg\":\"resumed-cleanly\"}\n", recovered_t)
                .unwrap(),
            WriteOutcome::Written
        );
        writer.flush().unwrap();

        assert!(cfg.archive_path(1).is_file());
        assert!(!cfg.archive_tmp_path().exists());

        let active_content = fs::read_to_string(cfg.active_path()).unwrap();
        assert!(
            active_content.contains("dropped 100 lines due to ENOSPC"),
            "expected recovery notice in active log: `{active_content}`"
        );
        assert!(
            active_content.contains("resumed-cleanly"),
            "expected resumed line in active log: `{active_content}`"
        );
        for line in active_content.lines() {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
    }

    #[test]
    fn c1_011_failed_rotation_must_not_strand_active_file_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 40,
            max_files: 3,
            retention_days: 14,
        };
        let mut writer = SizeRotatingFile::open(cfg.clone()).unwrap();
        writer
            .write_record(b"{\"seq\":1,\"msg\":\"seed-record-for-fill\"}\n")
            .unwrap();

        // Block archive_path(1) with a directory so promotion fails cleanly without closing active_file!
        fs::create_dir(cfg.archive_path(1)).unwrap();
        assert!(
            writer
                .write_record(b"{\"seq\":2,\"msg\":\"trigger-rotate-fail\"}\n")
                .is_err()
        );
        assert!(!cfg.archive_tmp_path().exists());

        // Remove obstacle; subsequent write MUST still land on disk (handle was never stranded).
        fs::remove_dir(cfg.archive_path(1)).unwrap();
        writer
            .write_record(b"{\"seq\":3,\"msg\":\"after-failed-rotate\"}\n")
            .unwrap();
        writer.flush().unwrap();

        let active = fs::read_to_string(cfg.active_path()).unwrap();
        assert!(
            active.contains("after-failed-rotate"),
            "active handle was stranded after failed rotation! active=`{active}`"
        );
    }

    #[test]
    fn c1_020_prune_expired_archives_strict_matching_and_retention_clamp() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = RotatingFileConfig {
            log_dir: tmp.path().to_path_buf(),
            file_stem: "core".to_owned(),
            max_file_bytes: 120,
            max_files: 3,
            retention_days: 0, // must clamp to >= 1 day!
        };
        let unrelated = tmp.path().join("core.backup.gz");
        let zero_archive = tmp.path().join("core.0.jsonl.gz");
        let fresh_archive = cfg.archive_path(1);
        let panic_archive = tmp.path().join("panic-report.1.jsonl.gz");
        let panic_flight = tmp.path().join("panic-flight-latest.jsonl");

        fs::write(&unrelated, b"keep-me").unwrap();
        fs::write(&zero_archive, b"keep-zero").unwrap();
        fs::write(&fresh_archive, b"fresh-gz").unwrap();
        fs::write(&panic_archive, b"panic-gz").unwrap();
        fs::write(&panic_flight, b"panic-flight").unwrap();

        // Fresh artifacts survive even with retention_days = 0 (clamped to 1 day).
        prune_expired_archives(&cfg);
        assert!(unrelated.is_file(), "unrelated .gz file was wrongly pruned");
        assert!(
            zero_archive.is_file(),
            "non-positive archive slot was wrongly pruned"
        );
        assert!(
            fresh_archive.is_file(),
            "retention_days=0 pruned a brand-new archive instead of clamping to >= 1 day"
        );

        // Advance synthetic `now` by +2 days -> prunable artifacts expire, unrelated stays!
        let future_now = SystemTime::now() + Duration::from_hours(48);
        prune_expired_archives_at(&cfg, future_now);
        assert!(unrelated.is_file(), "unrelated .gz must never be pruned");
        assert!(zero_archive.is_file(), "invalid slot must never be pruned");
        assert!(
            !fresh_archive.exists(),
            "expired numbered archive must prune"
        );
        assert!(
            !panic_archive.exists(),
            "expired panic-report archive must prune"
        );
        assert!(
            !panic_flight.exists(),
            "expired panic-flight-latest.jsonl must prune"
        );

        // Backward clock jump (now = mtime - 2 days, > 1 day skew) must NOT leak permanently!
        fs::write(&fresh_archive, b"future-skew-gz").unwrap();
        let past_now = SystemTime::now() - Duration::from_hours(48);
        prune_expired_archives_at(&cfg, past_now);
        assert!(
            !fresh_archive.exists(),
            "archive with > max_age future clock skew must be pruned"
        );
    }

    #[test]
    fn c1_014_open_rejects_traversal_file_stems() {
        let tmp = tempfile::tempdir().unwrap();
        for bad_stem in ["", ".", "..", "../escape", r"sub\core", "sub/core", "a:b"] {
            let cfg = RotatingFileConfig::production_defaults(tmp.path().to_path_buf(), bad_stem);
            assert!(
                SizeRotatingFile::open(cfg).is_err(),
                "must reject invalid stem `{bad_stem}`"
            );
        }
    }
}

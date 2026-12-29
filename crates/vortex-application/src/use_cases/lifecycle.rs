//! Transfer lifecycle controls, settings updates, `Completed`-only integrity verification, and
//! `spawn_blocking`-offloaded OS shell integrations (`C1-082`, `C1-083`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use vortex_domain::{
    CanonicalUrl, Checksum, DomainEvent, DomainEventEnvelope, DownloadId, DownloadState,
    parse_checksum_manifest,
};
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::AppResult;
use crate::config::AppConfig;
use crate::dto::{BrowserIntegrationStatusDto, ChecksumVerificationDto};
use crate::ports::AppEvent;
use crate::use_cases::{ApplicationService, EVENT_LOG_RETENTION_MS, run_blocking_io};

impl ApplicationService {
    /// Durably pauses an active or queued download.
    ///
    /// # Errors
    /// Returns [`VortexError`] if checkpointing fails.
    pub async fn pause_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.engine.pause_download(id, trace_id).await
    }

    /// Durably pauses all active and queued downloads.
    ///
    /// # Errors
    /// Returns [`VortexError`] if pausing fails.
    pub async fn pause_all(&self, trace_id: TraceId) -> AppResult<()> {
        self.engine.pause_all(trace_id).await
    }

    /// Resumes a paused or failed download.
    ///
    /// # Errors
    /// Returns [`VortexError`] if `id` is missing or cannot resume.
    pub async fn resume_download(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        self.engine.resume_download(id, trace_id).await
    }

    /// Cancels an active download and optionally deletes partial `.vortex` files.
    ///
    /// # Errors
    /// Returns [`VortexError`] on cancellation failure.
    pub async fn cancel_download(
        &self,
        id: DownloadId,
        delete_partial_files: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        self.engine
            .cancel_download(id, delete_partial_files, trace_id)
            .await?;
        let _ = self.take_active_filename_guard(id);
        Ok(())
    }

    /// Validates, atomically saves, and hot-reloads `new_config` (`P1-T09` & `P1-T21`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if validation or atomic disk save fails.
    pub async fn update_settings(
        &self,
        new_config: AppConfig,
        trace_id: TraceId,
    ) -> AppResult<Arc<AppConfig>> {
        let updated = self.config_port.update(new_config, trace_id).await?;
        self.event_bus
            .publish(AppEvent::ConfigChanged(Arc::clone(&updated)));
        if let Err(err) = self.engine.tick_scheduler(trace_id).await {
            tracing::warn!(
                %trace_id,
                error_code = %err.code(),
                "Scheduler refresh tick after settings update returned error"
            );
        }
        Ok(updated)
    }

    /// Prunes persisted audit event log entries older than `90` days (`EVENT_LOG_RETENTION_MS`, `C1-078`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if the underlying event repository pruning query fails.
    pub async fn prune_expired_event_logs(&self, trace_id: TraceId) -> AppResult<u64> {
        let cutoff = self
            .clock
            .now_unix_ms()
            .saturating_sub(EVENT_LOG_RETENTION_MS);
        self.event_repo.prune_before(cutoff, trace_id).await
    }

    /// Current immutable [`AppConfig`] snapshot.
    #[must_use]
    pub fn current_config(&self) -> Arc<AppConfig> {
        self.config_port.current()
    }

    /// Queries free bytes on the disk volume hosting `target_dir` offloaded to `spawn_blocking` (`C1-082`).
    pub async fn free_disk_bytes_for_dir(
        &self,
        target_dir: &Path,
        trace_id: TraceId,
    ) -> Option<u64> {
        let platform = Arc::clone(&self.platform);
        let dir = target_dir.to_path_buf();
        run_blocking_io(trace_id, move || {
            Ok(platform.free_disk_bytes(&dir, trace_id))
        })
        .await
        .ok()
        .flatten()
    }

    /// Opens the native OS folder picker dialog offloaded to `spawn_blocking` (`P1.5-T05`, `C1-082`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if the OS dialog fails unexpectedly.
    pub async fn pick_folder(
        &self,
        initial_dir: Option<&Path>,
        trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        let platform = Arc::clone(&self.platform);
        let init = initial_dir.map(Path::to_path_buf);
        run_blocking_io(trace_id, move || {
            platform.pick_folder(init.as_deref(), trace_id)
        })
        .await
    }

    /// Repairs `HKCU` Native Messaging manifests for Brave, Chrome, and Edge on `spawn_blocking` (`C1-082`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if registry or manifest update fails.
    pub async fn repair_browser_integration(
        &self,
        bridge_exe: &Path,
        allowed_extension_ids: &[String],
        trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        let platform = Arc::clone(&self.platform);
        let exe = bridge_exe.to_path_buf();
        let ext_ids = allowed_extension_ids.to_vec();
        run_blocking_io(trace_id, move || {
            platform.register_native_hosts(&exe, &ext_ids, trace_id)
        })
        .await
    }

    /// Reveals a download's final file, partial `.vortex` file, or save folder in the OS file
    /// manager offloaded to `spawn_blocking` (`P1.5-T05`, `C1-082`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if the download does not exist or OS shell launch fails.
    pub async fn reveal_in_folder(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        }
        let Some(dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        let final_path = dl.final_path();
        let temp_path = dl.temp_path();
        let save_dir = dl.save_dir().to_path_buf();
        let platform = Arc::clone(&self.platform);
        run_blocking_io(trace_id, move || {
            let target = if final_path.exists() {
                final_path
            } else if temp_path.exists() {
                temp_path
            } else {
                save_dir
            };
            platform.reveal_in_file_manager(&target, trace_id)
        })
        .await
    }

    /// Opens a **`Completed`** file safely via OS Shell on `spawn_blocking` (`C1-082`, `C1-083`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if missing, or `VTX-SEC-001` if the download is not in `Completed` state.
    pub async fn open_downloaded_file(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        }
        let Some(dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        if !matches!(dl.state(), DownloadState::Completed { .. }) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Cannot open non-completed download in `{}` state",
                    dl.state().as_slug()
                ),
            ));
        }
        let _ = self.take_active_filename_guard(id);
        let final_path = dl.final_path();
        let platform = Arc::clone(&self.platform);
        run_blocking_io(trace_id, move || {
            if !final_path.exists() {
                return Err(VortexError::coded(
                    ErrorCode::ResNotFound,
                    trace_id,
                    format!(
                        "Completed file does not exist on disk: {}",
                        final_path.display()
                    ),
                ));
            }
            platform.open_file_safely(&final_path, trace_id)
        })
        .await
    }

    /// Opens the source/referrer webpage of `id` in the user's browser (`http`/`https` only — `C1-083`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if `id` is not found or `VTX-SEC-001` if the URL is not `http`/`https`.
    pub async fn open_download_referrer(&self, id: DownloadId, trace_id: TraceId) -> AppResult<()> {
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        }
        let Some(dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        let target = dl
            .resource()
            .referrer
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(dl.resource().effective_url())
            .to_owned();
        self.open_external_url(&target, trace_id).await
    }

    /// Validates `url` strictly via [`CanonicalUrl::parse_http`] (`http`/`https` only, or exact
    /// hardcoded safe Windows settings URI) and launches it on `spawn_blocking` (`C1-082`, `C1-083`).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on scheme/policy violation (`ftp://`, `file://`, userinfo, CTLs) or OS launch failure.
    pub async fn open_external_url(&self, url: &str, trace_id: TraceId) -> AppResult<()> {
        let trimmed = url.trim();
        let launch_target = if matches!(
            trimmed,
            "ms-settings:dateandtime" | "windowsdefender://threat"
        ) {
            trimmed.to_owned()
        } else {
            CanonicalUrl::parse_http(trimmed)?.as_str().to_owned()
        };
        let platform = Arc::clone(&self.platform);
        run_blocking_io(trace_id, move || {
            platform.open_url_in_browser(&launch_target, trace_id)
        })
        .await
    }

    /// Performs on-demand cryptographic verification on a **`Completed`** download, persisting via a
    /// narrow atomic `update_verified_checksum` update (never resurrecting mid-hash deleted rows and
    /// clearing stale `verified_checksum` on mismatch — `C1-083`).
    ///
    /// # Errors
    /// Returns `VTX-RES-001` if missing, `VTX-SEC-001` if non-completed or invalid checksum syntax,
    /// or `VTX-DISK-*` on I/O failure.
    pub async fn verify_download_checksum(
        &self,
        id: DownloadId,
        expected_raw: &str,
        trace_id: TraceId,
    ) -> AppResult<ChecksumVerificationDto> {
        let dl = self
            .load_completed_download_for_action(id, trace_id)
            .await?;
        let expected = Checksum::parse_user_input(expected_raw).or_else(|parse_err| {
            parse_checksum_manifest(expected_raw, dl.file_name(), None).ok_or(parse_err)
        })?;
        let final_path = dl.final_path();
        let exists_path = final_path.clone();
        if !run_blocking_io(trace_id, move || Ok(exists_path.exists())).await? {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!(
                    "Completed file does not exist on disk for verification: {}",
                    final_path.display()
                ),
            ));
        }

        let actual_hex = self
            .engine
            .compute_file_hash(&final_path, expected.algorithm(), trace_id)
            .await?;
        let matched = expected.matches_hex(&actual_hex);
        self.record_verification_outcome(id, &expected, &actual_hex, matched, trace_id)
            .await?;

        Ok(ChecksumVerificationDto {
            algorithm: expected.algorithm(),
            expected_hex: expected.hex_digest().to_owned(),
            actual_hex,
            matched,
        })
    }

    async fn load_completed_download_for_action(
        &self,
        id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<vortex_domain::Download> {
        if self.is_pending_deletion(id).await {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        }
        let Some(dl) = self.download_repo.find(id, trace_id).await? else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                trace_id,
                format!("Download {id} not found"),
            ));
        };
        if !matches!(dl.state(), DownloadState::Completed { .. }) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                format!(
                    "Checksum verification requires a completed download (current state: `{}`)",
                    dl.state().as_slug()
                ),
            ));
        }
        let _ = self.take_active_filename_guard(id);
        Ok(dl)
    }

    async fn record_verification_outcome(
        &self,
        id: DownloadId,
        expected: &Checksum,
        actual_hex: &str,
        matched: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let now_ms = self.clock.now_unix_ms();
        // C1-083: Narrow atomic UPDATE (0 resurrection if deleted mid-hash; clears badge on mismatch).
        let updated = self
            .download_repo
            .update_verified_checksum(id, matched.then_some(expected), now_ms, trace_id)
            .await?;
        if updated {
            let domain_ev = if matched {
                DomainEvent::VerificationPassed {
                    checksum: expected.clone(),
                }
            } else {
                DomainEvent::VerificationFailed {
                    expected: expected.clone(),
                    actual_hex: actual_hex.to_owned(),
                }
            };
            let envelope = DomainEventEnvelope::new(id, trace_id, now_ms, domain_ev);
            self.event_repo
                .append(std::slice::from_ref(&envelope), trace_id)
                .await?;
            self.event_bus.publish(AppEvent::Domain(Box::new(envelope)));
        }
        Ok(())
    }
}

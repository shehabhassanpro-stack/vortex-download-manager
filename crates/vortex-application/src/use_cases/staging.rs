//! Staged confirmation queue management, burst quarantine, and monotonic TTL eviction
//! (`P1.5-T03`..`T04`, `TH-20`, `TH-31`, `C1-081`).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use vortex_domain::{CategoryId, ContentSecurityAssessment, DownloadId, OriginKey};
use vortex_error::{ErrorCode, SafeJsInt, SafeJsUint, TraceId, VortexError};

use crate::AppResult;
use crate::config::AppConfig;
use crate::dto::{DuplicateMatchDto, StagedDownloadDto};
use crate::ports::{AppEvent, ByteStream, OriginPinnedCredentials, ResourceInfo};
use crate::use_cases::filename_reservation::{FilenameReservationGuard, SpaceReservationGuard};
use crate::use_cases::{ApplicationService, BURST_WINDOW_NS, run_blocking_io};

/// Internal source tag distinguishing manual Add-Dialog warm previews from queued browser captures.
pub(crate) const MANUAL_PREVIEW_SOURCE: &str = "manual_preview";

pub(crate) struct StagedProbeEntry {
    pub(crate) seq: u64,
    pub(crate) created_at_ms: i64,
    pub(crate) expires_at_ms: i64,
    pub(crate) expires_mono_ns: u64,
    pub(crate) initial_origin: OriginKey,
    pub(crate) url: String,
    pub(crate) display_url: String,
    pub(crate) suggested_file_name: String,
    pub(crate) category_id: CategoryId,
    pub(crate) suggested_save_dir: PathBuf,
    pub(crate) free_disk_bytes: Option<u64>,
    pub(crate) security: ContentSecurityAssessment,
    pub(crate) duplicate: Option<DuplicateMatchDto>,
    pub(crate) source: String,
    pub(crate) burst_quarantined: bool,
    pub(crate) referrer: Option<String>,
    pub(crate) top_level_site: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) creds: Option<OriginPinnedCredentials>,
    pub(crate) info: Box<ResourceInfo>,
    pub(crate) stream: Box<dyn ByteStream>,
    pub(crate) filename_guard: Option<FilenameReservationGuard>,
    pub(crate) space_guard: Option<SpaceReservationGuard>,
}

impl StagedProbeEntry {
    pub(crate) fn is_browser_capture(&self) -> bool {
        self.source != MANUAL_PREVIEW_SOURCE
    }

    pub(crate) fn to_dto(&self, id: DownloadId) -> StagedDownloadDto {
        StagedDownloadDto {
            staged_id: id.to_string(),
            display_url: self.display_url.clone(),
            suggested_file_name: self.suggested_file_name.clone(),
            category_id: self.category_id.clone(),
            suggested_save_dir: self.suggested_save_dir.display().to_string(),
            total_size: self.info.total_size.map(SafeJsUint::saturating_new),
            supports_range: self.info.supports_range,
            free_disk_bytes: self.free_disk_bytes.map(SafeJsUint::saturating_new),
            security: self.security.clone(),
            duplicate: self.duplicate.clone(),
            source: self.source.clone(),
            burst_quarantined: self.burst_quarantined,
            created_at_ms: SafeJsInt::saturating_new(self.created_at_ms),
            expires_at_ms: SafeJsInt::saturating_new(self.expires_at_ms),
            server_checksum: self.info.server_checksum.clone(),
        }
    }
}

impl ApplicationService {
    /// Lists all pending browser-captured downloads awaiting explicit user confirmation in FIFO order.
    pub async fn list_staged_downloads(&self) -> Vec<StagedDownloadDto> {
        let _ = self.evict_expired_staged_probes().await;
        let guard = self.staged_probes.lock().await;
        let mut items: Vec<(u64, StagedDownloadDto)> = guard
            .iter()
            .filter(|(_, entry)| entry.is_browser_capture())
            .map(|(id, entry)| (entry.seq, entry.to_dto(*id)))
            .collect();
        items.sort_by_key(|(seq, _)| *seq);
        items.into_iter().map(|(_, dto)| dto).collect()
    }

    /// Immediately discards a staged download, releasing its socket, filename guard, space guard,
    /// RAM buffer, and zeroizing its in-memory credentials (`P1.5-T03`, `C1-086`).
    ///
    /// Staged probes never persist secrets to `SecretStore`, avoiding redundant SQLite deletes.
    ///
    /// # Errors
    /// Returns [`VortexError`] only on unexpected cleanup failure.
    pub async fn discard_staged_download(
        &self,
        staged_id: DownloadId,
        _trace_id: TraceId,
    ) -> AppResult<bool> {
        let (removed, snapshot) = {
            let mut guard = self.staged_probes.lock().await;
            let entry = guard.remove(&staged_id);
            let snap = entry
                .as_ref()
                .is_some_and(StagedProbeEntry::is_browser_capture)
                .then(|| summarize_browser_staged(&guard));
            (entry.is_some(), snap)
        };
        if let Some((pending_count, latest_staged_id, burst_detected)) = snapshot {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
        Ok(removed)
    }

    /// Discards ALL pending browser-captured downloads at once (`TH-20`, `C1-086`).
    ///
    /// # Errors
    /// Returns [`VortexError`] only on unexpected cleanup failure.
    pub async fn discard_all_staged_downloads(&self, _trace_id: TraceId) -> AppResult<usize> {
        let (count, snapshot) = {
            let mut guard = self.staged_probes.lock().await;
            let keys: Vec<DownloadId> = guard
                .iter()
                .filter_map(|(k, v)| v.is_browser_capture().then_some(*k))
                .collect();
            for k in &keys {
                let _ = guard.remove(k);
            }
            let snap = (!keys.is_empty()).then(|| summarize_browser_staged(&guard));
            (keys.len(), snap)
        };
        if let Some((pending_count, latest_staged_id, burst_detected)) = snapshot {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
        Ok(count)
    }

    /// Adds `host` to `capture_rules.excluded_hosts` and discards matching staged captures (`P1.5-T04`).
    ///
    /// # Errors
    /// Returns [`VortexError`] if `host` is empty or settings persistence fails.
    pub async fn block_capture_host_and_discard(
        &self,
        staged_id: DownloadId,
        host: String,
        trace_id: TraceId,
    ) -> AppResult<Arc<AppConfig>> {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Cannot block an empty hostname",
            ));
        }

        let mut next_cfg = (*self.config_port.current()).clone();
        if !next_cfg
            .capture_rules
            .excluded_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&normalized))
        {
            next_cfg
                .capture_rules
                .excluded_hosts
                .push(normalized.clone());
        }
        let updated = self.update_settings(next_cfg, trace_id).await?;
        self.discard_staged_matching_host(staged_id, &normalized)
            .await;
        Ok(updated)
    }

    async fn discard_staged_matching_host(&self, staged_id: DownloadId, normalized_host: &str) {
        let snapshot = {
            let mut guard = self.staged_probes.lock().await;
            let keys: Vec<DownloadId> = guard
                .iter()
                .filter_map(|(k, v)| {
                    let matches_host = v.security.origin_host.eq_ignore_ascii_case(normalized_host)
                        || v.security
                            .referrer_host
                            .as_deref()
                            .is_some_and(|r| r.eq_ignore_ascii_case(normalized_host));
                    (*k == staged_id || (v.is_browser_capture() && matches_host)).then_some(*k)
                })
                .collect();
            for k in &keys {
                let _ = guard.remove(k);
            }
            (!keys.is_empty()).then(|| summarize_browser_staged(&guard))
        };
        if let Some((pending_count, latest_staged_id, burst_detected)) = snapshot {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
    }

    pub(crate) async fn contains_staged_url(&self, normalized_target_url: &str) -> bool {
        let _ = self.evict_expired_staged_probes().await;
        let guard = self.staged_probes.lock().await;
        guard.values().any(|entry| {
            crate::clipboard_monitor::normalize_url_for_dedupe(&entry.url) == normalized_target_url
                || crate::clipboard_monitor::normalize_url_for_dedupe(&entry.info.final_url)
                    == normalized_target_url
        })
    }

    /// Actively evicts expired staged probes (`> 120s` monotonic TTL) and stale burst timestamps,
    /// closing sockets, releasing filename & space reservations, and zeroizing in-memory credentials (`TH-31`, `C1-084`).
    pub async fn evict_expired_staged_probes(&self) -> usize {
        let now_mono = self.clock.monotonic_ns();
        {
            let mut recent = self.recent_handoff_mono_ns.lock().await;
            while let Some(&front) = recent.front() {
                if now_mono.saturating_sub(front) > BURST_WINDOW_NS {
                    let _ = recent.pop_front();
                } else {
                    break;
                }
            }
        }
        let (evicted_count, notify) = {
            let mut guard = self.staged_probes.lock().await;
            let before_total = guard.len();
            let before_browser = guard.values().filter(|v| v.is_browser_capture()).count();
            guard.retain(|_, v| now_mono < v.expires_mono_ns);
            let after_browser = guard.values().filter(|v| v.is_browser_capture()).count();
            let evicted = before_total.saturating_sub(guard.len());
            let snap = (after_browser != before_browser).then(|| summarize_browser_staged(&guard));
            (evicted, snap)
        };
        if let Some((pending_count, latest_staged_id, burst_detected)) = notify {
            self.event_bus.publish(AppEvent::StagedDownloadsChanged {
                pending_count,
                latest_staged_id,
                burst_detected,
            });
        }
        evicted_count
    }

    pub(crate) async fn check_duplicate_with_fallback(
        &self,
        primary_url: &str,
        fallback_url: &str,
        file_name: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<Option<DuplicateMatchDto>> {
        if let Some(hit) = self
            .check_duplicate(primary_url, file_name, trace_id)
            .await?
        {
            return Ok(Some(hit));
        }
        if fallback_url != primary_url {
            return self.check_duplicate(fallback_url, None, trace_id).await;
        }
        Ok(None)
    }

    pub(crate) async fn ensure_dir_exists(dir: PathBuf, trace_id: TraceId) -> AppResult<()> {
        run_blocking_io(trace_id, move || {
            std::fs::create_dir_all(&dir).map_err(|e| {
                VortexError::coded(
                    ErrorCode::DiskPermissionDenied,
                    trace_id,
                    format!("Cannot create save directory {}: {e}", dir.display()),
                )
            })
        })
        .await
    }
}

pub(crate) fn summarize_browser_staged(
    map: &HashMap<DownloadId, StagedProbeEntry>,
) -> (usize, Option<String>, bool) {
    let mut pending_count = 0_usize;
    let mut latest: Option<(u64, DownloadId)> = None;
    let mut burst_detected = false;
    for (&id, entry) in map {
        if !entry.is_browser_capture() {
            continue;
        }
        pending_count += 1;
        if entry.burst_quarantined {
            burst_detected = true;
        }
        if latest.is_none_or(|(seq, _)| entry.seq >= seq) {
            latest = Some((entry.seq, id));
        }
    }
    if pending_count > 1 {
        burst_detected = true;
    }
    (
        pending_count,
        latest.map(|(_, id)| id.to_string()),
        burst_detected,
    )
}

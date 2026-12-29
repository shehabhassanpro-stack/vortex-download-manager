//! Persistence, configuration, and origin-pinned secret store ports (`vortex-storage`, `C1-071`, `C1-073`, `C1-074`).

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use vortex_domain::{
    CategoryId, Checksum, DomainEventEnvelope, Download, DownloadId, PostCompleteAction, Priority,
    Queue, QueueId, QueueSchedule, RangeSet,
};
use vortex_error::{ErrorCode, SafeJsUint, TraceId, VortexError};

use crate::AppResult;
use crate::config::AppConfig;
use crate::origin_credentials::OriginPinnedCredentials;

/// Stored category configuration row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct CategoryRecord {
    /// Category ID.
    pub id: CategoryId,
    /// Display name.
    pub name: String,
    /// Associated lowercase extensions.
    pub extensions: Vec<String>,
    /// Target directory path.
    pub folder: PathBuf,
}

/// Stored scheduling queue configuration row (`P1-T08` + `P2-T13`, `C1-073`, `C1-074`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct QueueRecord {
    /// Queue ID.
    pub id: QueueId,
    /// Display name.
    pub name: String,
    /// Max parallel active downloads (`1..=32`).
    pub max_parallel: u8,
    /// Optional per-queue bandwidth cap in bytes/sec (`None` = unlimited).
    pub speed_limit_bps: Option<SafeJsUint>,
    /// Whether scheduling is enabled for this queue.
    pub enabled: bool,
    /// Optional serialized [`QueueSchedule`] JSON.
    pub schedule_json: Option<String>,
    /// Optional post-completion action slug (`"none"`, `"exit_vortex"`, `"sleep_system"`, `"shutdown_system"`).
    pub post_action: Option<String>,
}

impl QueueRecord {
    /// Projects a validated domain [`Queue`] into a storage [`QueueRecord`] (`C1-074` — fail-closed).
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` on invalid queue invariants or `VTX-DB-001` if schedule serialization fails.
    pub fn from_domain(queue: &Queue, trace_id: TraceId) -> AppResult<Self> {
        queue.validate()?;
        let speed_limit_bps = match queue.speed_limit_bps {
            None => None,
            Some(0) => {
                return Err(VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!(
                        "Queue `{}` speed_limit_bps must be None or >= 1 byte/sec",
                        queue.id
                    ),
                ));
            }
            Some(v) => Some(SafeJsUint::try_new(v).ok_or_else(|| {
                VortexError::coded(
                    ErrorCode::SecPolicyViolation,
                    trace_id,
                    format!(
                        "Queue `{}` speed_limit_bps ({v}) exceeds SafeJsUint::MAX",
                        queue.id
                    ),
                )
            })?),
        };
        let schedule_json = match &queue.schedule {
            Some(sched) => Some(serde_json::to_string(sched).map_err(|e| {
                VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    trace_id,
                    format!("Failed serializing schedule for queue `{}`: {e}", queue.id),
                )
            })?),
            None => None,
        };
        Ok(Self {
            id: queue.id.clone(),
            name: queue.name.clone(),
            max_parallel: queue.max_parallel,
            speed_limit_bps,
            enabled: queue.enabled,
            schedule_json,
            post_action: Some(queue.post_action.as_str().to_owned()),
        })
    }

    /// Converts this storage row into a validated domain [`Queue`], failing closed on corrupt
    /// `schedule_json`, unrecognized `post_action`, or out-of-range queue invariants (`C1-074`).
    ///
    /// # Errors
    /// Returns `VTX-DB-001` on corrupt schedule/action payload or `VTX-SEC-001` on invalid queue invariants.
    pub fn to_domain(&self, trace_id: TraceId) -> AppResult<Queue> {
        let speed_limit_bps = match self.speed_limit_bps {
            None => None,
            Some(v) if v.get() == 0 => {
                return Err(VortexError::coded(
                    ErrorCode::DbCorruptOrIncompatible,
                    trace_id,
                    format!(
                        "Corrupt queue `{}` row has speed_limit_bps=0 instead of NULL",
                        self.id
                    ),
                ));
            }
            Some(v) => Some(v.get()),
        };

        let schedule = match self.schedule_json.as_deref() {
            Some(raw) => {
                let parsed: QueueSchedule = serde_json::from_str(raw).map_err(|e| {
                    VortexError::coded(
                        ErrorCode::DbCorruptOrIncompatible,
                        trace_id,
                        format!("Corrupt schedule_json in queue `{}`: {e}", self.id),
                    )
                })?;
                parsed.validate()?;
                Some(parsed)
            }
            None => None,
        };

        let post_action =
            parse_strict_post_action(self.post_action.as_deref(), &self.id, trace_id)?;
        let queue = Queue {
            id: self.id.clone(),
            name: self.name.clone(),
            max_parallel: self.max_parallel,
            speed_limit_bps,
            enabled: self.enabled,
            schedule,
            post_action,
        };
        queue.validate()?;
        Ok(queue)
    }
}

fn parse_strict_post_action(
    raw: Option<&str>,
    queue_id: &QueueId,
    trace_id: TraceId,
) -> AppResult<PostCompleteAction> {
    let Some(raw) = raw else {
        return Ok(PostCompleteAction::None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(PostCompleteAction::None),
        "exit_vortex" | "exit" => Ok(PostCompleteAction::ExitVortex),
        "sleep_system" | "sleep" => Ok(PostCompleteAction::SleepSystem),
        "shutdown_system" | "shutdown" => Ok(PostCompleteAction::ShutdownSystem),
        other => Err(VortexError::coded(
            ErrorCode::DbCorruptOrIncompatible,
            trace_id,
            format!("Corrupt post_action `{other}` in queue `{queue_id}`"),
        )),
    }
}

/// Indexed repository query filter pushed down to SQLite `WHERE` / `LIMIT` clauses (`C1-085`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadListFilter {
    /// Optional state slug (`"downloading"`, `"completed"`, `"paused"`, `"failed"`, ...).
    pub state_slug: Option<String>,
    /// Optional category ID string.
    pub category_id: Option<String>,
    /// Optional queue ID string.
    pub queue_id: Option<String>,
    /// Optional maximum row count.
    pub limit: Option<usize>,
    /// Optional row offset.
    pub offset: Option<usize>,
}

/// Repository port for `Download` aggregates and durable `RangeSet` checkpoints (`P1-T08`, `C1-083`, `C1-085`).
#[async_trait]
pub trait DownloadRepository: Send + Sync {
    /// Inserts or updates the full [`Download`] aggregate and its durable completed intervals.
    async fn save(&self, download: &Download, trace_id: TraceId) -> AppResult<()>;

    /// Commits a durable checkpoint (`completed` intervals + state + updated timestamp) inside a single ACID transaction.
    async fn checkpoint(
        &self,
        id: DownloadId,
        completed: &RangeSet,
        state: &vortex_domain::DownloadState,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Atomically updates post-completion checksum verification metadata ONLY if row `id` still
    /// exists in `completed` state (`C1-083` — never resurrects deleted rows or clobbers active
    /// segments, and clears stale `verified_checksum` when `verified` is `None`).
    ///
    /// Returns `Ok(true)` if an existing `completed` row was updated, or `Ok(false)` if missing
    /// or no longer `completed`.
    async fn update_verified_checksum(
        &self,
        id: DownloadId,
        verified: Option<&Checksum>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool>;

    /// Atomically updates ONLY `queue_id` and/or `priority` (plus `updated_at_ms`) without
    /// touching `segments`, `state_json`, or `state_slug` so live `DownloadActor` checkpoints can
    /// never be clobbered (`C1-089`).
    async fn update_queue_and_priority(
        &self,
        id: DownloadId,
        queue_id: Option<&QueueId>,
        priority: Option<Priority>,
        updated_at_ms: i64,
        trace_id: TraceId,
    ) -> AppResult<bool>;

    /// Loads a single [`Download`] by ID.
    async fn find(&self, id: DownloadId, trace_id: TraceId) -> AppResult<Option<Download>>;

    /// Indexed existence check returning `true` when any non-quarantined, non-terminal download
    /// (`state_slug NOT IN ('completed', 'cancelled', 'failed')`) matches `normalized_url` while
    /// preserving RFC 3986 path/query case sensitivity (`C1-091`, `C1-092`).
    async fn exists_non_terminal_with_url(
        &self,
        normalized_url: &str,
        trace_id: TraceId,
    ) -> AppResult<bool>;

    /// Indexed duplicate lookup by fragment-stripped URL (matching `url` or `final_url`) or
    /// case-insensitive filename (`C1-085` — avoids full-table `list_all()` scans).
    async fn find_active_or_completed_by_normalized_url(
        &self,
        normalized_url: &str,
        file_name: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<Option<Download>>;

    /// Indexed filtered listing pushed down to storage `WHERE` / `LIMIT` clauses (`C1-085`).
    async fn list_filtered_page(
        &self,
        filter: &DownloadListFilter,
        trace_id: TraceId,
    ) -> AppResult<Vec<Download>>;

    /// Lists all non-quarantined downloads ordered by `created_at DESC` (isolating Poison-Pill rows!).
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<Download>>;

    /// Deletes a download record and its segments.
    async fn delete(&self, id: DownloadId, trace_id: TraceId) -> AppResult<bool>;

    /// Total number of corrupted Poison-Pill rows isolated during reads.
    fn quarantined_count(&self) -> u64;
}

/// Repository port for download categories.
#[async_trait]
pub trait CategoryRepository: Send + Sync {
    /// Lists all configured categories.
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<CategoryRecord>>;
    /// Inserts or updates a category.
    async fn upsert(&self, record: &CategoryRecord, trace_id: TraceId) -> AppResult<()>;
    /// Finds a category by ID.
    async fn find(&self, id: &CategoryId, trace_id: TraceId) -> AppResult<Option<CategoryRecord>>;
}

/// Repository port for scheduling queues.
#[async_trait]
pub trait QueueRepository: Send + Sync {
    /// Lists all configured queues.
    async fn list_all(&self, trace_id: TraceId) -> AppResult<Vec<QueueRecord>>;
    /// Inserts or updates a queue.
    async fn upsert(&self, record: &QueueRecord, trace_id: TraceId) -> AppResult<()>;
    /// Finds a queue by ID.
    async fn find(&self, id: &QueueId, trace_id: TraceId) -> AppResult<Option<QueueRecord>>;
    /// Deletes a custom queue (rejecting deletion of the built-in Main Queue and reassigning its downloads to `"main"`).
    async fn delete(&self, id: &QueueId, trace_id: TraceId) -> AppResult<bool>;
}

/// Audit event trail repository (`download_events` table, 90-day retention — `P1-T08`).
#[async_trait]
pub trait EventLogRepository: Send + Sync {
    /// Appends one or more domain event envelopes.
    async fn append(&self, events: &[DomainEventEnvelope], trace_id: TraceId) -> AppResult<()>;
    /// Lists events for a download in chronological order.
    async fn list_for_download(
        &self,
        id: DownloadId,
        limit: usize,
        trace_id: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>>;
    /// Deletes audit events older than `cutoff_unix_ms`.
    async fn prune_before(&self, cutoff_unix_ms: i64, trace_id: TraceId) -> AppResult<u64>;
}

/// Encrypted credential store port (`Windows DPAPI` / OS Keyring — zero plaintext on disk, `P1-T10`, `C1-071`).
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// Encrypts and persists origin-pinned credentials for `download_id`.
    async fn store(
        &self,
        download_id: DownloadId,
        creds: &OriginPinnedCredentials,
        trace_id: TraceId,
    ) -> AppResult<()>;

    /// Decrypts origin-pinned credentials for `download_id` into zeroized [`vortex_observability::SecretString`]s.
    async fn load(
        &self,
        download_id: DownloadId,
        trace_id: TraceId,
    ) -> AppResult<Option<OriginPinnedCredentials>>;

    /// Securely deletes stored ciphertext when download completes or is removed.
    async fn delete(&self, download_id: DownloadId, trace_id: TraceId) -> AppResult<()>;
}

/// Database health & maintenance port (`PRAGMA quick_check`, `wal_checkpoint(TRUNCATE)`, backups).
#[async_trait]
pub trait DatabaseHealthPort: Send + Sync {
    /// Runs `PRAGMA quick_check` and returns `true` if `"ok"`.
    async fn quick_check(&self, trace_id: TraceId) -> AppResult<bool>;
    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` during Graceful Shutdown (`§24.3`).
    async fn wal_checkpoint_truncate(&self, trace_id: TraceId) -> AppResult<()>;
    /// Creates an online SQLite backup (`keeping last 3`).
    async fn create_backup(&self, trace_id: TraceId) -> AppResult<PathBuf>;
}

/// Atomic configuration port (`config.toml` + live `watch::Receiver<Arc<AppConfig>>` — `P1-T09`).
#[async_trait]
pub trait ConfigPort: Send + Sync {
    /// Current immutable configuration snapshot.
    fn current(&self) -> Arc<AppConfig>;
    /// Subscribes to live Hot-Reload updates.
    fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>>;
    /// Validates and atomically persists `new_config` (`tmp -> fsync -> .bak -> rename`) and broadcasts it.
    async fn update(&self, new_config: AppConfig, trace_id: TraceId) -> AppResult<Arc<AppConfig>>;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn queue_record_roundtrip_and_fail_closed_validation() {
        let tid = TraceId::new();
        let main = Queue::main_default();
        let rec = QueueRecord::from_domain(&main, tid).unwrap();
        assert_eq!(rec.to_domain(tid).unwrap(), main);

        let zero_speed = Queue {
            speed_limit_bps: Some(0),
            ..main.clone()
        };
        assert_eq!(
            QueueRecord::from_domain(&zero_speed, tid)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        let corrupt_sched = QueueRecord {
            schedule_json: Some("{not-json".to_owned()),
            ..rec.clone()
        };
        assert_eq!(
            corrupt_sched.to_domain(tid).unwrap_err().code(),
            ErrorCode::DbCorruptOrIncompatible
        );

        let corrupt_action = QueueRecord {
            post_action: Some("rm -rf /".to_owned()),
            ..rec.clone()
        };
        assert_eq!(
            corrupt_action.to_domain(tid).unwrap_err().code(),
            ErrorCode::DbCorruptOrIncompatible
        );

        let zero_row_speed = QueueRecord {
            speed_limit_bps: Some(SafeJsUint::from(0_u32)),
            ..rec
        };
        assert_eq!(
            zero_row_speed.to_domain(tid).unwrap_err().code(),
            ErrorCode::DbCorruptOrIncompatible
        );
    }
}

//! SQLite audit event trail repository (`download_events`, 90-day retention, `rowid DESC`
//! recent-window causality — `P1-T08`, `C2-056`, `C2-057`).

use async_trait::async_trait;
use rusqlite::{TransactionBehavior, params};
use vortex_application::{AppResult, EventLogRepository};
use vortex_domain::{DomainEvent, DomainEventEnvelope, DownloadId, EventId};
use vortex_error::TraceId;

use crate::db::{SqliteDatabase, map_sql_err};

/// Default retention window for `download_events` audit rows (`90 days` — `P1-T08`).
pub const EVENT_RETENTION_MS: i64 = 90_i64 * 24 * 60 * 60 * 1_000;

/// SQLite audit trail repository (`download_events` table, 90-day auto-retention — `P1-T08`).
#[derive(Debug, Clone)]
pub struct SqliteEventLogRepository {
    db: SqliteDatabase,
}

impl SqliteEventLogRepository {
    /// Creates a new [`SqliteEventLogRepository`].
    #[must_use]
    pub const fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

#[async_trait]
impl EventLogRepository for SqliteEventLogRepository {
    async fn append(&self, events: &[DomainEventEnvelope], trace_id: TraceId) -> AppResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let batch = events.to_vec();
        self.db
            .with_conn(trace_id, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                {
                    let mut stmt = tx
                        .prepare_cached(
                            "INSERT OR IGNORE INTO download_events
                             (event_id, download_id, trace_id, kind, payload_json, at_ms)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        )
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    for env in &batch {
                        let payload =
                            serde_json::to_string(&env.event).unwrap_or_else(|_| "{}".to_owned());
                        let kind = event_kind_slug(&env.event);
                        stmt.execute(params![
                            env.event_id.to_string(),
                            env.download_id.to_string(),
                            env.trace_id.to_string(),
                            kind,
                            payload,
                            env.timestamp_ms
                        ])
                        .map_err(|e| map_sql_err(&e, trace_id))?;
                    }
                }
                if let Some(latest_ts) = batch.last().map(|e| e.timestamp_ms) {
                    let cutoff = latest_ts.saturating_sub(EVENT_RETENTION_MS);
                    let _ = tx.execute(
                        "DELETE FROM download_events WHERE at_ms < ?1",
                        params![cutoff],
                    );
                }
                tx.commit().map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(())
            })
            .await
    }

    async fn list_for_download(
        &self,
        id: DownloadId,
        limit: usize,
        trace_id: TraceId,
    ) -> AppResult<Vec<DomainEventEnvelope>> {
        let cap = i64::try_from(limit.min(10_000)).unwrap_or(500);
        self.db
            .with_reader(trace_id, move |conn| {
                // Query the most recent `limit` rows by monotonic `rowid DESC` so backward NTP
                // wall-clock steps never scramble causal ordering, then reverse into chronological order (`C2-057`).
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT event_id, download_id, trace_id, payload_json, at_ms
                         FROM download_events
                         WHERE download_id = ?1
                         ORDER BY rowid DESC
                         LIMIT ?2",
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let rows = stmt
                    .query_map(params![id.to_string(), cap], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                let mut out = Vec::new();
                for item in rows.flatten() {
                    if let (Ok(eid), Ok(did), Ok(tid), Ok(event)) = (
                        EventId::parse(&item.0),
                        DownloadId::parse(&item.1),
                        item.2.parse::<TraceId>(),
                        serde_json::from_str::<DomainEvent>(&item.3),
                    ) {
                        out.push(DomainEventEnvelope {
                            event_id: eid,
                            download_id: did,
                            trace_id: tid,
                            timestamp_ms: item.4,
                            event,
                        });
                    }
                }
                out.reverse();
                Ok(out)
            })
            .await
    }

    async fn prune_before(&self, cutoff_unix_ms: i64, trace_id: TraceId) -> AppResult<u64> {
        self.db
            .with_conn(trace_id, move |conn| {
                let deleted = conn
                    .execute(
                        "DELETE FROM download_events WHERE at_ms < ?1",
                        params![cutoff_unix_ms],
                    )
                    .map_err(|e| map_sql_err(&e, trace_id))?;
                Ok(u64::try_from(deleted).unwrap_or(0))
            })
            .await
    }
}

const fn event_kind_slug(evt: &DomainEvent) -> &'static str {
    match evt {
        DomainEvent::DownloadAdded { .. } => "download_added",
        DomainEvent::ProbeStarted => "probe_started",
        DomainEvent::ProbeCompleted { .. } => "probe_completed",
        DomainEvent::DownloadQueued { .. } => "download_queued",
        DomainEvent::SegmentStarted { .. } => "segment_started",
        DomainEvent::SegmentSplit { .. } => "segment_split",
        DomainEvent::ProgressTick { .. } => "progress_tick",
        DomainEvent::DownloadPaused { .. } => "download_paused",
        DomainEvent::DownloadResumed => "download_resumed",
        DomainEvent::RetryScheduled { .. } => "retry_scheduled",
        DomainEvent::LinkExpired { .. } => "link_expired",
        DomainEvent::LinkRefreshed { .. } => "link_refreshed",
        DomainEvent::PostProcessingStarted { .. } => "post_processing_started",
        DomainEvent::VerificationStarted => "verification_started",
        DomainEvent::VerificationPassed { .. } => "verification_passed",
        DomainEvent::VerificationFailed { .. } => "verification_failed",
        DomainEvent::DownloadCompleted { .. } => "download_completed",
        DomainEvent::DownloadFailed { .. } => "download_failed",
    }
}

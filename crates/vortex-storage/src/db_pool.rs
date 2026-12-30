//! Bounded WAL read-only SQLite connection pool (`C2-056`).
//!
//! Pairs the single serialized WAL writer connection with [`READ_POOL_SIZE`] concurrent
//! `SQLITE_OPEN_READ_ONLY` connections (`PRAGMA query_only = ON`, `busy_timeout = 5_000ms`),
//! preventing UI queries and background polls from blocking behind write checkpoints while
//! keeping open file descriptors strictly bounded.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use tokio::sync::Semaphore;
use vortex_application::AppResult;
use vortex_error::{ErrorCode, TraceId, VortexError};

use crate::db::map_sql_err;

/// Number of concurrent read-only SQLite WAL connections in [`BoundedReadPool`].
pub const READ_POOL_SIZE: usize = 4;

/// Mandatory SQLite `busy_timeout` applied to every writer, reader, and integrity connection.
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Bounded pool of `SQLITE_OPEN_READ_ONLY` WAL connections.
#[derive(Debug, Clone)]
pub(crate) struct BoundedReadPool {
    semaphore: Arc<Semaphore>,
    idle: Arc<Mutex<Vec<Connection>>>,
    read_query_count: Arc<AtomicU64>,
}

struct ReaderLease {
    idle: Arc<Mutex<Vec<Connection>>>,
    conn: Option<Connection>,
}

impl ReaderLease {
    fn checkout(idle: &Arc<Mutex<Vec<Connection>>>, trace_id: TraceId) -> AppResult<Self> {
        let mut guard = idle.lock().map_err(|_| {
            VortexError::coded(
                ErrorCode::DbCorruptOrIncompatible,
                trace_id,
                "SQLite read-pool mutex poisoned",
            )
        })?;
        let conn = guard.pop().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "SQLite read pool exhausted despite semaphore permit",
            )
        })?;
        Ok(Self {
            idle: Arc::clone(idle),
            conn: Some(conn),
        })
    }

    fn conn_mut(&mut self, trace_id: TraceId) -> AppResult<&mut Connection> {
        self.conn.as_mut().ok_or_else(|| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                "SQLite read lease missing connection",
            )
        })
    }
}

impl Drop for ReaderLease {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take()
            && let Ok(mut guard) = self.idle.lock()
        {
            guard.push(conn);
        }
    }
}

impl BoundedReadPool {
    /// Opens `pool_size` read-only WAL connections configured with `query_only = ON`,
    /// `foreign_keys = ON`, and `busy_timeout = 5_000ms`.
    pub(crate) fn open(db_path: &Path, pool_size: usize, trace_id: TraceId) -> AppResult<Self> {
        let cap = pool_size.max(1);
        let mut conns = Vec::with_capacity(cap);
        for _ in 0..cap {
            let conn = open_read_only_connection(db_path, trace_id)?;
            conns.push(conn);
        }
        Ok(Self {
            semaphore: Arc::new(Semaphore::new(cap)),
            idle: Arc::new(Mutex::new(conns)),
            read_query_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Executes a read-only SQLite operation on a pooled connection via `spawn_blocking`.
    pub(crate) async fn with_reader<F, T>(&self, trace_id: TraceId, op: F) -> AppResult<T>
    where
        F: FnOnce(&mut Connection) -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let permit = Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| {
                VortexError::coded(
                    ErrorCode::BugInternalIsolated,
                    trace_id,
                    "SQLite read-pool semaphore closed",
                )
            })?;
        let idle = Arc::clone(&self.idle);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut lease = ReaderLease::checkout(&idle, trace_id)?;
            let conn = lease.conn_mut(trace_id)?;
            op(conn)
        })
        .await
        .map_err(|join_err| {
            VortexError::coded(
                ErrorCode::BugInternalIsolated,
                trace_id,
                format!("SQLite read blocking task panicked: {join_err}"),
            )
        })?
    }

    pub(crate) fn record_read_query(&self) {
        self.read_query_count.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn read_query_count(&self) -> u64 {
        self.read_query_count.load(Ordering::Relaxed)
    }
}

fn open_read_only_connection(db_path: &Path, trace_id: TraceId) -> AppResult<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn =
        Connection::open_with_flags(db_path, flags).map_err(|e| map_sql_err(&e, trace_id))?;
    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .map_err(|e| map_sql_err(&e, trace_id))?;
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| map_sql_err(&e, trace_id))?;
    Ok(conn)
}

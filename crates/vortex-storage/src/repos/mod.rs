//! SQLite repositories (`SqliteDownloadRepository`, `SqliteCategoryRepository`,
//! `SqliteQueueRepository`, `SqliteEventLogRepository`) decomposed into cohesive `<= 450` LOC
//! submodules (`P1-T08`, `C2-056`, `C2-057`, `C2-059`).

mod catalog;
mod downloads;
mod events;

pub use catalog::{SqliteCategoryRepository, SqliteQueueRepository};
pub use downloads::SqliteDownloadRepository;
pub(crate) use downloads::insert_recovered_download_if_absent;
pub use events::{EVENT_RETENTION_MS, SqliteEventLogRepository};

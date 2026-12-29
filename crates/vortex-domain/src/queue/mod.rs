//! Pure domain scheduling queue, DST-aware time-window schedule, safe post-completion action,
//! and amortized `O(1)` tombstone-compacting `(Priority DESC, FIFO)` binary-heap models
//! (`P2-T13` / `C1-056` / `C1-057` / `SADD §7.2`, `§8.10`, `§9`).
//!
//! 100% pure Rust with zero OS I/O and `#![forbid(unsafe_code)]`.

mod civil_time;
mod priority_heap;
mod schedule;

use serde::{Deserialize, Deserializer, Serialize, de};
use vortex_error::{ErrorCode, VortexError};

use crate::DomainResult;
#[cfg(any(test, feature = "test-utils"))]
use crate::clock::Clock;
use crate::value_objects::QueueId;

#[cfg(any(test, feature = "test-utils"))]
pub use civil_time::WEEKDAY_ALL_MASK;
pub use civil_time::{
    CivilScheduleTime, DstRule, DstTransitionPoint, LocalCivilTime, LocalTimezone, Weekday,
};
pub use priority_heap::QueuePriorityHeap;
pub use schedule::QueueSchedule;

/// Mandatory cancellable countdown duration before any queue post-completion action executes (`SADD §8.10`).
pub const POST_ACTION_COUNTDOWN_SECS: u32 = 30;

/// Maximum permitted per-queue concurrency (`1..=32`).
pub const MAX_QUEUE_PARALLEL: u8 = 32;

/// Strictly enumerated safe post-completion actions executed only after a cancellable `30s`
/// countdown (`SADD §8.10`, zero arbitrary shell strings -> eliminates `TH-19` injection surface).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum PostCompleteAction {
    /// Do nothing when the queue completes.
    #[default]
    None,
    /// Gracefully flush and exit Vortex.
    ExitVortex,
    /// Put the operating system to sleep (`SetSuspendState` on Windows).
    SleepSystem,
    /// Gracefully shut down the operating system (`InitiateSystemShutdownExW` on Windows).
    ShutdownSystem,
}

impl PostCompleteAction {
    /// Canonical lowercase storage/wire slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ExitVortex => "exit_vortex",
            Self::SleepSystem => "sleep_system",
            Self::ShutdownSystem => "shutdown_system",
        }
    }

    /// Parses canonical and legacy `v1` SQLite action slugs safely (unknown values default to `None`).
    #[must_use]
    pub fn parse_compat(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "exit_vortex" | "exit" => Self::ExitVortex,
            "sleep_system" | "sleep" => Self::SleepSystem,
            "shutdown_system" | "shutdown" => Self::ShutdownSystem,
            _ => Self::None,
        }
    }

    /// Returns `true` if completing a queue run should trigger the `30s` cancellable countdown.
    #[must_use]
    pub const fn is_actionable(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Domain entity modeling a multi-queue scheduling policy (`SADD §7.2` & `§8.10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct Queue {
    /// Unique queue slug (`"main"`, `"night"`, ...).
    pub id: QueueId,
    /// Human-readable display name.
    pub name: String,
    /// Maximum simultaneous active downloads in this queue (`1..=32`).
    pub max_parallel: u8,
    /// Optional per-queue bandwidth ceiling in bytes/sec (`None` = unlimited).
    #[cfg_attr(feature = "specta", specta(type = Option<f64>))]
    pub speed_limit_bps: Option<u64>,
    /// Master enable switch for scheduling this queue.
    pub enabled: bool,
    /// Optional daily/weekly time window (supports overnight midnight-spanning & `24:00` windows).
    pub schedule: Option<QueueSchedule>,
    /// Safe post-completion action triggered after a cancellable `30s` countdown.
    pub post_action: PostCompleteAction,
}

#[derive(Deserialize)]
struct RawQueue {
    id: QueueId,
    name: String,
    max_parallel: u8,
    speed_limit_bps: Option<u64>,
    enabled: bool,
    schedule: Option<QueueSchedule>,
    post_action: PostCompleteAction,
}

impl TryFrom<RawQueue> for Queue {
    type Error = VortexError;

    fn try_from(raw: RawQueue) -> Result<Self, Self::Error> {
        let queue = Self {
            id: raw.id,
            name: raw.name,
            max_parallel: raw.max_parallel,
            speed_limit_bps: raw.speed_limit_bps,
            enabled: raw.enabled,
            schedule: raw.schedule,
            post_action: raw.post_action,
        };
        queue.validate()?;
        Ok(queue)
    }
}

impl<'de> Deserialize<'de> for Queue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawQueue::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

impl Queue {
    /// Built-in default Main Queue (`id = "main"`, `max_parallel = 3`, always open, no post-action).
    #[must_use]
    pub fn main_default() -> Self {
        Self {
            id: QueueId::main_queue(),
            name: "Main Queue".to_owned(),
            max_parallel: 3,
            speed_limit_bps: None,
            enabled: true,
            schedule: None,
            post_action: PostCompleteAction::None,
        }
    }

    /// Returns `true` if this is the protected built-in Main Queue (`"main"`).
    #[must_use]
    pub fn is_main(&self) -> bool {
        self.id.as_str() == QueueId::MAIN_ID
    }

    /// Enforces that the built-in Main Queue (`"main"`) can never be deleted.
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` when `id` is the default Main Queue.
    pub fn ensure_deletable(id: &QueueId) -> DomainResult<()> {
        if id.as_str() == QueueId::MAIN_ID {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                "Cannot delete the built-in Main Queue",
            ));
        }
        Ok(())
    }

    /// Validates all domain invariants on [`Queue`].
    ///
    /// # Errors
    /// Returns `VTX-SEC-001` if `name`, `max_parallel`, or `schedule` violate invariants.
    pub fn validate(&self) -> DomainResult<()> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                "Queue name must be 1..=64 non-whitespace characters",
            ));
        }
        if !(1..=MAX_QUEUE_PARALLEL).contains(&self.max_parallel) {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                crate::clock::domain_validation_trace_id(),
                format!(
                    "Queue max_parallel must be in 1..={MAX_QUEUE_PARALLEL} (got {})",
                    self.max_parallel
                ),
            ));
        }
        if let Some(sched) = &self.schedule {
            sched.validate()?;
        }
        Ok(())
    }

    /// Evaluates whether this queue is permitted to run transfers at `unix_ms` (fixed schedule offset).
    #[must_use]
    pub const fn is_window_open_at(&self, unix_ms: i64) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.schedule {
            Some(sched) => sched.is_open_at_inner(unix_ms),
            None => true,
        }
    }

    /// Evaluates whether this queue is permitted to run transfers at a resolved [`CivilScheduleTime`].
    #[must_use]
    pub const fn is_window_open_at_civil(&self, civil: CivilScheduleTime) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.schedule {
            Some(sched) => sched.is_active_at(civil),
            None => true,
        }
    }

    /// Evaluates whether this queue is permitted to run transfers at `clock`'s local civil time (`C1-057`).
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn is_window_open_now(&self, clock: &dyn Clock) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.schedule {
            Some(sched) => sched.is_open_now(clock),
            None => true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn default_main_queue_deletion_is_rejected_and_post_action_compat_parses_safely() {
        let err = Queue::ensure_deletable(&QueueId::main_queue()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
        assert!(Queue::ensure_deletable(&QueueId::new("night").unwrap()).is_ok());

        let main = Queue::main_default();
        assert!(main.is_main());
        assert!(main.validate().is_ok());

        assert_eq!(
            PostCompleteAction::parse_compat("shutdown"),
            PostCompleteAction::ShutdownSystem
        );
        assert_eq!(
            PostCompleteAction::parse_compat("sleep_system"),
            PostCompleteAction::SleepSystem
        );
        assert_eq!(
            PostCompleteAction::parse_compat("exit"),
            PostCompleteAction::ExitVortex
        );
        assert_eq!(
            PostCompleteAction::parse_compat("cmd.exe /c calc"),
            PostCompleteAction::None
        );
    }

    #[test]
    fn queue_deserialization_rejects_invalid_parallel_name_and_schedule() {
        let bad_parallel = serde_json::from_str::<Queue>(
            r#"{"id":"night","name":"Night","max_parallel":0,"speed_limit_bps":null,"enabled":true,"schedule":null,"post_action":"none"}"#,
        );
        assert!(bad_parallel.is_err());

        let bad_name = serde_json::from_str::<Queue>(
            r#"{"id":"night","name":"   ","max_parallel":2,"speed_limit_bps":null,"enabled":true,"schedule":null,"post_action":"none"}"#,
        );
        assert!(bad_name.is_err());

        let bad_sched = serde_json::from_str::<Queue>(
            r#"{"id":"night","name":"Night","max_parallel":2,"speed_limit_bps":null,"enabled":true,"schedule":{"days_mask":0,"start_minute_of_day":1320,"end_minute_of_day":1440},"post_action":"none"}"#,
        );
        assert!(bad_sched.is_err());
    }
}

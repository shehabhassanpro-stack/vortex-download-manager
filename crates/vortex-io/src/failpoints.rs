//! Zero-cost compile-gated deterministic fault-injection registry (`C2-050` / `ADR-018`).
//!
//! - Default/release builds (`not(feature = "failpoints")`): exposes only a zero-state
//!   `const fn eval` / `check_failpoint` no-op with zero static registry state and zero
//!   mutator symbols.
//! - Test/fault-injection builds (`feature = "failpoints"`): uses `Acquire`/`Release` atomic
//!   fast-path synchronization and per-name isolated RAII [`ScopedFailpointGuard`]s so
//!   parallel tests never collide or leak armed failpoints.

#![forbid(unsafe_code)]

#[cfg(not(feature = "failpoints"))]
use vortex_error::{TraceId, VortexError};

#[cfg(feature = "failpoints")]
mod active {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Condvar, LazyLock, Mutex};

    use vortex_error::{ErrorCode, TraceId, VortexError};

    /// Behavior triggered when execution hits an armed failpoint.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FailAction {
        /// Fail every hit with `ErrorCode`.
        AlwaysError(ErrorCode),
        /// Fail the next `remaining` hits with `ErrorCode`, then auto-disarm.
        CountedError {
            /// Error code to return.
            code: ErrorCode,
            /// Remaining failures before disarming.
            remaining: u32,
        },
    }

    #[derive(Debug)]
    struct ArmedEntry {
        id: u64,
        action: FailAction,
    }

    static ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
    static NEXT_GUARD_ID: AtomicU64 = AtomicU64::new(1);
    static REGISTRY: LazyLock<Mutex<HashMap<String, ArmedEntry>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static NAME_RELEASED: LazyLock<Condvar> = LazyLock::new(Condvar::new);

    fn recompute_active_count(map: &HashMap<String, ArmedEntry>) {
        let live = map
            .values()
            .filter(|entry| match entry.action {
                FailAction::AlwaysError(_) => true,
                FailAction::CountedError { remaining, .. } => remaining > 0,
            })
            .count();
        ACTIVE_COUNT.store(live, Ordering::Release);
    }

    /// Builder namespace for RAII scoped failpoints (`C2-050`).
    #[derive(Debug, Clone, Copy)]
    pub struct ScopedFailpoint;

    impl ScopedFailpoint {
        /// Arms `name` with `action` and returns an RAII [`ScopedFailpointGuard`] that
        /// serializes conflicting arms on the same `name` while allowing distinct names to
        /// run in parallel, automatically removing the failpoint on `Drop`.
        #[must_use]
        pub fn arm(name: impl Into<String>, action: FailAction) -> ScopedFailpointGuard {
            let key = name.into();
            let id = NEXT_GUARD_ID.fetch_add(1, Ordering::AcqRel);
            let mut guard = REGISTRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while guard.contains_key(&key) {
                guard = NAME_RELEASED
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            guard.insert(key.clone(), ArmedEntry { id, action });
            recompute_active_count(&guard);
            ScopedFailpointGuard { name: key, id }
        }
    }

    /// RAII guard owning an armed failpoint entry; automatically disarms on `Drop` (`C2-050`).
    #[derive(Debug)]
    pub struct ScopedFailpointGuard {
        name: String,
        id: u64,
    }

    impl Drop for ScopedFailpointGuard {
        fn drop(&mut self) {
            let mut guard = REGISTRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .get(&self.name)
                .is_some_and(|entry| entry.id == self.id)
            {
                guard.remove(&self.name);
                recompute_active_count(&guard);
                NAME_RELEASED.notify_all();
            }
        }
    }

    /// Arms a named failpoint globally (prefer [`ScopedFailpoint::arm`] in parallel tests).
    pub fn configure_failpoint(name: &'static str, action: FailAction) {
        let id = NEXT_GUARD_ID.fetch_add(1, Ordering::AcqRel);
        let mut guard = REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(name.to_owned(), ArmedEntry { id, action });
        recompute_active_count(&guard);
    }

    /// Disarms a specific named failpoint.
    pub fn remove_failpoint(name: &'static str) {
        let mut guard = REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.remove(name).is_some() {
            recompute_active_count(&guard);
            NAME_RELEASED.notify_all();
        }
    }

    /// Clears all armed failpoints.
    pub fn clear_all_failpoints() {
        let mut guard = REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
        ACTIVE_COUNT.store(0, Ordering::Release);
        NAME_RELEASED.notify_all();
    }

    /// Evaluates failpoint `name` (`O(1)` `Acquire` load when no failpoints are armed).
    ///
    /// # Errors
    /// Returns the configured [`VortexError`] when `name` is armed and active.
    pub fn eval(name: &str, trace_id: TraceId) -> Result<(), VortexError> {
        if ACTIVE_COUNT.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let mut guard = REGISTRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let triggered = match guard.get_mut(name) {
            Some(entry) => match &mut entry.action {
                FailAction::AlwaysError(code) => Some(*code),
                FailAction::CountedError { code, remaining } if *remaining > 0 => {
                    let c = *code;
                    *remaining -= 1;
                    Some(c)
                }
                FailAction::CountedError { .. } => None,
            },
            None => None,
        };
        recompute_active_count(&guard);
        drop(guard);

        if let Some(code) = triggered {
            return Err(VortexError::coded(
                code,
                trace_id,
                format!("Failpoint `{name}` triggered"),
            ));
        }
        Ok(())
    }

    /// Backwards-compatible alias for [`eval`].
    ///
    /// # Errors
    /// Returns the configured [`VortexError`] when `name` is armed and active.
    pub fn check_failpoint(name: &'static str, trace_id: TraceId) -> Result<(), VortexError> {
        eval(name, trace_id)
    }
}

#[cfg(feature = "failpoints")]
pub use active::{
    FailAction, ScopedFailpoint, ScopedFailpointGuard, check_failpoint, clear_all_failpoints,
    configure_failpoint, eval, remove_failpoint,
};

/// Zero-state compile-time no-op evaluator in default/release builds (`C2-050`).
///
/// # Errors
/// Never returns an error when the `failpoints` feature is disabled.
#[cfg(not(feature = "failpoints"))]
#[inline(always)]
pub const fn eval(_name: &str, _trace_id: TraceId) -> Result<(), VortexError> {
    Ok(())
}

/// Zero-state compile-time no-op alias in default/release builds (`C2-050`).
///
/// # Errors
/// Never returns an error when the `failpoints` feature is disabled.
#[cfg(not(feature = "failpoints"))]
#[inline(always)]
pub const fn check_failpoint(_name: &'static str, _trace_id: TraceId) -> Result<(), VortexError> {
    Ok(())
}

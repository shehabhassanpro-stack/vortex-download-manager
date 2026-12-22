//! Generation-fenced, single-thread supervised `DEBUG` auto-revert timer (`R1-T03`, `C1-012`, `C1-013`).
//!
//! Guarantees:
//! - `Duration` clamped to `<= 24h` via `Instant::checked_add` (zero overflow panic).
//! - Single supervised `vortex-debug-timer` thread spawned BEFORE mutating filter state and
//!   joined cleanly on [`Drop`].
//! - Monotonic `generation` fence serialized with `filter_op_lock` so stale timers can never
//!   revert a renewed `DEBUG` window or a manual `set_filter(...)` change.
//! - Lock-free `AtomicBool` [`DebugTimer::is_debug_mode_active`] with zero write-lock side effects.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing_subscriber::filter::EnvFilter;

use crate::logging::ObservabilityError;

/// Default automatic revert duration for live `DEBUG` diagnostic mode (`30 minutes`).
pub const DEFAULT_DEBUG_MODE_DURATION: Duration = Duration::from_mins(30);

/// Hard upper clamp (`24 hours`) for live `DEBUG` diagnostic mode preventing `Instant` overflow (`C1-012`).
pub const MAX_DEBUG_MODE_DURATION: Duration = Duration::from_hours(24);

pub(crate) type ReloadFn = Arc<dyn Fn(EnvFilter) -> Result<(), String> + Send + Sync>;

struct DebugTimerState {
    generation: u64,
    deadline: Option<Instant>,
    base_filter: String,
    shutdown: bool,
}

/// Generation-fenced supervisor for live dynamic log filter reload and timed `DEBUG` revert.
pub(crate) struct DebugTimer {
    reload_filter: ReloadFn,
    filter_op_lock: Arc<Mutex<()>>,
    state: Arc<(Mutex<DebugTimerState>, Condvar)>,
    is_debug_active: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
    #[cfg(test)]
    fail_next_spawn: AtomicBool,
}

impl DebugTimer {
    pub(crate) fn new(reload_filter: ReloadFn, default_filter: String) -> Self {
        let initial_debug = directive_implies_debug(&default_filter);
        Self {
            reload_filter,
            filter_op_lock: Arc::new(Mutex::new(())),
            state: Arc::new((
                Mutex::new(DebugTimerState {
                    generation: 0,
                    deadline: None,
                    base_filter: default_filter,
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            is_debug_active: Arc::new(AtomicBool::new(initial_debug)),
            worker: Mutex::new(None),
            #[cfg(test)]
            fail_next_spawn: AtomicBool::new(false),
        }
    }

    pub(crate) fn set_filter(&self, directive: &str) -> Result<(), ObservabilityError> {
        let parsed = parse_env_filter(directive)?;
        let _op_guard =
            self.filter_op_lock
                .lock()
                .map_err(|_| ObservabilityError::InvalidFilter {
                    directive: directive.to_owned(),
                    reason: "filter lock poisoned".to_owned(),
                })?;

        (self.reload_filter)(parsed).map_err(|reason| ObservabilityError::InvalidFilter {
            directive: directive.to_owned(),
            reason,
        })?;

        let (lock, cvar) = &*self.state;
        if let Ok(mut st) = lock.lock() {
            st.generation = st.generation.wrapping_add(1);
            st.deadline = None;
            let implies_debug = directive_implies_debug(directive);
            if !implies_debug {
                directive.clone_into(&mut st.base_filter);
            }
            self.is_debug_active.store(implies_debug, Ordering::Release);
            cvar.notify_all();
        }
        Ok(())
    }

    pub(crate) fn enable_debug_mode(&self, duration: Duration) -> Result<(), ObservabilityError> {
        let clamped = duration.min(MAX_DEBUG_MODE_DURATION);
        let deadline = Instant::now().checked_add(clamped).ok_or_else(|| {
            ObservabilityError::InvalidFilter {
                directive: "debug".to_owned(),
                reason: "monotonic clock overflow computing debug deadline".to_owned(),
            }
        })?;

        let _op_guard =
            self.filter_op_lock
                .lock()
                .map_err(|_| ObservabilityError::InvalidFilter {
                    directive: "debug".to_owned(),
                    reason: "filter lock poisoned".to_owned(),
                })?;

        // Spawn/arm the supervised timer thread STRICTLY BEFORE mutating subscriber filter state (C1-013).
        self.ensure_timer_thread_started()?;

        let parsed = parse_env_filter("debug")?;
        (self.reload_filter)(parsed).map_err(|reason| ObservabilityError::InvalidFilter {
            directive: "debug".to_owned(),
            reason,
        })?;

        let (lock, cvar) = &*self.state;
        if let Ok(mut st) = lock.lock()
            && !st.shutdown
        {
            st.generation = st.generation.wrapping_add(1);
            st.deadline = Some(deadline);
            self.is_debug_active.store(true, Ordering::Release);
            cvar.notify_all();
        }
        Ok(())
    }

    pub(crate) fn revert_debug_if_expired(&self, now: Instant) -> bool {
        let Ok(_op_guard) = self.filter_op_lock.lock() else {
            return false;
        };
        let (lock, cvar) = &*self.state;
        let Ok(st) = lock.lock() else {
            return false;
        };
        if st.deadline.is_none_or(|dl| now < dl) {
            return false;
        }
        let directive = st.base_filter.clone();
        drop(st);

        let Ok(parsed) = EnvFilter::try_new(&directive) else {
            return false;
        };
        if (self.reload_filter)(parsed).is_err() {
            return false;
        }

        if let Ok(mut done) = lock.lock() {
            done.generation = done.generation.wrapping_add(1);
            done.deadline = None;
            self.is_debug_active
                .store(directive_implies_debug(&directive), Ordering::Release);
            cvar.notify_all();
        }
        true
    }

    #[must_use]
    pub(crate) fn is_debug_mode_active(&self) -> bool {
        self.is_debug_active.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn inject_next_spawn_failure(&self) {
        self.fail_next_spawn.store(true, Ordering::Release);
    }

    fn ensure_timer_thread_started(&self) -> Result<(), ObservabilityError> {
        let mut slot = self.worker.lock().map_err(|_| {
            ObservabilityError::Io(std::io::Error::other("debug timer worker lock poisoned"))
        })?;
        if slot.is_some() {
            return Ok(());
        }

        #[cfg(test)]
        if self.fail_next_spawn.swap(false, Ordering::AcqRel) {
            return Err(ObservabilityError::Io(std::io::Error::other(
                "simulated vortex-debug-timer spawn failure",
            )));
        }

        let state_pair = Arc::clone(&self.state);
        let op_lock = Arc::clone(&self.filter_op_lock);
        let reload_fn = Arc::clone(&self.reload_filter);
        let active_flag = Arc::clone(&self.is_debug_active);

        let handle = thread::Builder::new()
            .name("vortex-debug-timer".to_owned())
            .spawn(move || {
                run_debug_timer_loop(&state_pair, &op_lock, &reload_fn, &active_flag);
            })?;
        *slot = Some(handle);
        Ok(())
    }
}

impl Drop for DebugTimer {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut st) = lock.lock() {
            st.shutdown = true;
            st.deadline = None;
            st.generation = st.generation.wrapping_add(1);
            cvar.notify_all();
        }
        if let Ok(mut slot) = self.worker.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

fn parse_env_filter(directive: &str) -> Result<EnvFilter, ObservabilityError> {
    EnvFilter::try_new(directive).map_err(|e| ObservabilityError::InvalidFilter {
        directive: directive.to_owned(),
        reason: e.to_string(),
    })
}

fn directive_implies_debug(directive: &str) -> bool {
    directive.split(',').any(|part| {
        let token = part.trim();
        token.eq_ignore_ascii_case("debug")
            || token.eq_ignore_ascii_case("trace")
            || token.rsplit_once('=').is_some_and(|(_, lvl)| {
                lvl.eq_ignore_ascii_case("debug") || lvl.eq_ignore_ascii_case("trace")
            })
    })
}

fn run_debug_timer_loop(
    state_pair: &Arc<(Mutex<DebugTimerState>, Condvar)>,
    filter_op_lock: &Arc<Mutex<()>>,
    reload_fn: &ReloadFn,
    is_debug_active: &Arc<AtomicBool>,
) {
    let (lock, cvar) = &**state_pair;
    let Ok(mut st) = lock.lock() else {
        return;
    };

    loop {
        if st.shutdown {
            return;
        }
        let Some(deadline) = st.deadline else {
            let Ok(next) = cvar.wait(st) else {
                return;
            };
            st = next;
            continue;
        };

        let armed_gen = st.generation;
        let now = Instant::now();
        if now < deadline {
            let wait_dur = deadline.saturating_duration_since(now);
            let Ok((next, _)) = cvar.wait_timeout(st, wait_dur) else {
                return;
            };
            st = next;
            continue;
        }

        // Release `state` before acquiring `filter_op_lock` (strict lock order: op_lock -> state).
        drop(st);
        try_revert_armed_generation(
            state_pair,
            filter_op_lock,
            reload_fn,
            is_debug_active,
            armed_gen,
        );

        let Ok(next) = lock.lock() else {
            return;
        };
        st = next;
    }
}

fn try_revert_armed_generation(
    state_pair: &Arc<(Mutex<DebugTimerState>, Condvar)>,
    filter_op_lock: &Arc<Mutex<()>>,
    reload_fn: &ReloadFn,
    is_debug_active: &Arc<AtomicBool>,
    armed_gen: u64,
) {
    let Ok(_op_guard) = filter_op_lock.lock() else {
        return;
    };
    let (lock, cvar) = &**state_pair;
    let directive = {
        let Ok(st) = lock.lock() else {
            return;
        };
        if st.shutdown
            || st.generation != armed_gen
            || st.deadline.is_none_or(|dl| Instant::now() < dl)
        {
            return;
        }
        st.base_filter.clone()
    };

    if let Ok(parsed) = EnvFilter::try_new(&directive) {
        let _ = reload_fn(parsed);
    }

    if let Ok(mut done) = lock.lock()
        && done.generation == armed_gen
    {
        done.deadline = None;
        is_debug_active.store(directive_implies_debug(&directive), Ordering::Release);
        cvar.notify_all();
    }
}

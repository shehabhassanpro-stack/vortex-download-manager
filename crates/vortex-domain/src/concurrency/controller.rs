//! Pure `Google BBRv3 PROBE_CRUISE / Gradient2 + AIMD` Adaptive Concurrency Controller
//! (`P1.7-T01`, `P1.8-T02`, `C1-055`, `W1-R3-07`).

use crate::concurrency::min_filter::{
    compute_delay_gradient, compute_delay_inflation, compute_delay_pressure, compute_utility,
};
use crate::concurrency::types::{
    AIMD_COOLDOWN_TICKS, AdaptiveConcurrencyConfig, BbrPhase, ConcurrencyDecision,
    ConcurrencyObservation, PROBE_BW_COMMIT_MAX_DELAY_PSI, PROBE_BW_ENTER_MAX_DELAY_PSI,
    PROBE_BW_INTERVAL_TICKS, SLOW_START_MAX_DELAY_PSI, STEADY_CRUISE_BACKOFF_DELAY_PSI,
    StepDownReason,
};

#[derive(Debug, Clone, Copy)]
struct PendingScaleProbe {
    prev_workers: u16,
    prev_throughput_bps: f64,
    prev_utility: f64,
    settle_ticks_left: u8,
}

#[derive(Debug, Clone, Copy)]
struct EvalMetrics {
    ceiling: u16,
    throughput: f64,
    gradient: f64,
    delay_psi: f64,
    utility: f64,
}

/// Pure `Google BBRv3 PROBE_CRUISE / Gradient2 + AIMD` concurrency controller (`C1-055`).
#[derive(Debug, Clone)]
pub struct AdaptiveConcurrencyController {
    cfg: AdaptiveConcurrencyConfig,
    phase: BbrPhase,
    current_target: u16,
    baseline_throughput_bps: f64,
    baseline_utility: f64,
    has_probed_scale_up: bool,
    pending_probe: Option<PendingScaleProbe>,
    plateau_ticks: u8,
    cruise_ticks_elapsed: u8,
    cruise_baseline_bps: f64,
    cruise_drop_ticks: u8,
    backoff_remaining_ticks: u8,
    high_delay_ticks: u8,
}

impl AdaptiveConcurrencyController {
    /// Initializes a controller starting in [`BbrPhase::SlowStart`] at `initial_workers`.
    #[must_use]
    pub fn new(initial_workers: u16, cfg: AdaptiveConcurrencyConfig) -> Self {
        let normalized = cfg.normalized();
        Self {
            cfg: normalized,
            phase: BbrPhase::SlowStart,
            current_target: initial_workers.clamp(normalized.min_workers, normalized.max_workers),
            baseline_throughput_bps: 0.0,
            baseline_utility: 0.0,
            has_probed_scale_up: false,
            pending_probe: None,
            plateau_ticks: 0,
            cruise_ticks_elapsed: 0,
            cruise_baseline_bps: 0.0,
            cruise_drop_ticks: 0,
            backoff_remaining_ticks: 0,
            high_delay_ticks: 0,
        }
    }

    /// Returns the controller's sanitized configuration.
    #[must_use]
    pub const fn config(&self) -> AdaptiveConcurrencyConfig {
        self.cfg
    }

    /// Returns the controller's current target worker count.
    #[must_use]
    pub const fn current_target(&self) -> u16 {
        self.current_target
    }

    /// Returns the active [`BbrPhase`] of the state machine.
    #[must_use]
    pub const fn phase(&self) -> BbrPhase {
        self.phase
    }

    /// Returns `true` while the controller is in [`BbrPhase::SteadyCruise`].
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn is_cruising(&self) -> bool {
        matches!(self.phase, BbrPhase::SteadyCruise)
    }

    /// Returns the active `SteadyCruise` goodput baseline in bytes/sec.
    #[must_use]
    pub const fn cruise_baseline_bps(&self) -> f64 {
        self.cruise_baseline_bps
    }

    /// Evaluates one periodic telemetry window and returns the next [`ConcurrencyDecision`].
    pub fn evaluate(&mut self, obs: ConcurrencyObservation) -> ConcurrencyDecision {
        let m = self.compute_metrics(obs);

        if let Some(d) = self.check_hard_cap(m) {
            return d;
        }
        // `429` / `503` rate limiting MUST trigger AIMD backoff even under user throttling (`C1-055`).
        if obs.rate_limited {
            return self.trigger_aimd_backoff(m);
        }
        if obs.user_throttled {
            return self.handle_user_throttled(m);
        }
        if let Some(d) = self.check_bufferbloat(m) {
            return d;
        }

        match self.phase {
            BbrPhase::AimdBackoff => self.evaluate_aimd_backoff(m),
            BbrPhase::ProbeBw => self.evaluate_probe_bw(obs, m),
            BbrPhase::SteadyCruise => self.evaluate_steady_cruise(obs, m),
            BbrPhase::SlowStart => self.evaluate_slow_start(obs, m),
        }
    }

    fn compute_metrics(&self, obs: ConcurrencyObservation) -> EvalMetrics {
        let ceiling = obs.hard_cap.map_or(self.cfg.max_workers, |cap| {
            cap.clamp(self.cfg.min_workers, self.cfg.max_workers)
        });
        let inflation = compute_delay_inflation(obs.min_rtt_us, obs.rtt_us);
        let delay_psi = compute_delay_pressure(inflation);
        let gradient = compute_delay_gradient(obs.min_rtt_us, obs.rtt_us);
        let throughput = if obs.throughput_bps.is_finite() && obs.throughput_bps > 0.0 {
            obs.throughput_bps
        } else {
            0.0
        };
        let utility = compute_utility(throughput, gradient);
        EvalMetrics {
            ceiling,
            throughput,
            gradient,
            delay_psi,
            utility,
        }
    }

    fn check_hard_cap(&mut self, m: EvalMetrics) -> Option<ConcurrencyDecision> {
        if self.current_target <= m.ceiling {
            return None;
        }
        self.current_target = m.ceiling;
        self.enter_steady_cruise(m.throughput, m.utility);
        Some(ConcurrencyDecision::StepDown {
            target_workers: m.ceiling,
            reason: StepDownReason::HostHardCap,
        })
    }

    fn trigger_aimd_backoff(&mut self, m: EvalMetrics) -> ConcurrencyDecision {
        let reduced = (self.current_target / 2).max(self.cfg.min_workers);
        self.current_target = reduced;
        self.phase = BbrPhase::AimdBackoff;
        self.pending_probe = None;
        self.backoff_remaining_ticks = AIMD_COOLDOWN_TICKS;
        self.cruise_baseline_bps = m.throughput;
        self.baseline_throughput_bps = m.throughput;
        self.baseline_utility = m.utility;
        self.cruise_ticks_elapsed = 0;
        self.cruise_drop_ticks = 0;
        self.plateau_ticks = 0;
        self.high_delay_ticks = 0;
        ConcurrencyDecision::StepDown {
            target_workers: reduced,
            reason: StepDownReason::AimdRateLimit,
        }
    }

    fn handle_user_throttled(&mut self, m: EvalMetrics) -> ConcurrencyDecision {
        self.pending_probe = None;
        self.cruise_drop_ticks = 0;
        self.high_delay_ticks = 0;
        if self.phase == BbrPhase::ProbeBw {
            self.phase = BbrPhase::SteadyCruise;
            self.cruise_ticks_elapsed = 0;
        }
        self.hold(m)
    }

    fn check_bufferbloat(&mut self, m: EvalMetrics) -> Option<ConcurrencyDecision> {
        let severe = m.delay_psi >= STEADY_CRUISE_BACKOFF_DELAY_PSI
            || m.gradient < self.cfg.bufferbloat_gradient_floor;
        let strong_gain = self.baseline_throughput_bps > 0.0
            && m.throughput > self.baseline_throughput_bps * 1.10;
        if !severe || self.current_target <= self.cfg.min_workers || strong_gain {
            self.high_delay_ticks = 0;
            return None;
        }
        if self.phase == BbrPhase::SteadyCruise {
            self.high_delay_ticks = self.high_delay_ticks.saturating_add(1);
            if self.high_delay_ticks < 2 {
                return Some(self.hold(m));
            }
        }
        self.current_target = self
            .current_target
            .saturating_sub(1)
            .max(self.cfg.min_workers);
        self.phase = BbrPhase::AimdBackoff;
        self.pending_probe = None;
        self.backoff_remaining_ticks = 4;
        self.baseline_throughput_bps = m.throughput;
        self.baseline_utility = m.utility;
        self.cruise_baseline_bps = m.throughput;
        self.cruise_ticks_elapsed = 0;
        self.cruise_drop_ticks = 0;
        self.high_delay_ticks = 0;
        Some(ConcurrencyDecision::StepDown {
            target_workers: self.current_target,
            reason: StepDownReason::Bufferbloat,
        })
    }

    fn evaluate_aimd_backoff(&mut self, m: EvalMetrics) -> ConcurrencyDecision {
        self.backoff_remaining_ticks = self.backoff_remaining_ticks.saturating_sub(1);
        if self.backoff_remaining_ticks == 0 {
            self.enter_steady_cruise(m.throughput, m.utility);
        }
        self.hold(m)
    }

    fn evaluate_probe_bw(
        &mut self,
        obs: ConcurrencyObservation,
        m: EvalMetrics,
    ) -> ConcurrencyDecision {
        let Some(mut probe) = self.pending_probe else {
            self.enter_steady_cruise(m.throughput, m.utility);
            return self.hold(m);
        };
        // Unspawned worker guard (`C1-055` / `W1-R3-07`): never judge gain before workers spawn.
        if obs.active_workers < self.current_target {
            return self.hold(m);
        }
        let gain = relative_gain(m.throughput, probe.prev_throughput_bps);
        if m.throughput > 0.0
            && gain >= self.cfg.min_throughput_gain_ratio
            && m.delay_psi < PROBE_BW_ENTER_MAX_DELAY_PSI
            && m.gradient >= self.cfg.scale_up_gradient_min
        {
            self.pending_probe = None;
            self.phase = BbrPhase::SlowStart;
            self.baseline_throughput_bps = m.throughput;
            self.baseline_utility = m.utility;
            self.cruise_baseline_bps = m.throughput;
            self.has_probed_scale_up = false;
            return self.evaluate_slow_start(obs, m);
        }
        if m.throughput > 0.0
            && gain >= self.cfg.probe_rollback_gain_min
            && m.delay_psi < PROBE_BW_COMMIT_MAX_DELAY_PSI
        {
            self.enter_steady_cruise(m.throughput, m.utility);
            return self.hold(m);
        }
        if probe.settle_ticks_left > 0 && m.delay_psi < PROBE_BW_COMMIT_MAX_DELAY_PSI {
            probe.settle_ticks_left -= 1;
            self.pending_probe = Some(probe);
            return self.hold(m);
        }
        self.rollback_probe(probe, m)
    }

    fn evaluate_steady_cruise(
        &mut self,
        obs: ConcurrencyObservation,
        m: EvalMetrics,
    ) -> ConcurrencyDecision {
        let early_exit_floor =
            self.cruise_baseline_bps * (1.0 - self.cfg.cruise_early_exit_drop_ratio);
        if m.throughput > 0.0 && self.cruise_baseline_bps > 0.0 && m.throughput < early_exit_floor {
            self.cruise_drop_ticks = self.cruise_drop_ticks.saturating_add(1);
            if self.cruise_drop_ticks >= 2 {
                self.phase = BbrPhase::SlowStart;
                self.cruise_drop_ticks = 0;
                self.cruise_ticks_elapsed = 0;
                self.baseline_throughput_bps = m.throughput;
                self.baseline_utility = m.utility;
                self.has_probed_scale_up = false;
                return self.evaluate_slow_start(obs, m);
            }
            self.cruise_ticks_elapsed = self.cruise_ticks_elapsed.saturating_add(1);
            return self.hold(m);
        }

        self.cruise_drop_ticks = 0;
        self.cruise_ticks_elapsed = self.cruise_ticks_elapsed.saturating_add(1);
        self.update_cruise_baseline(m);

        let can_probe = self.cruise_ticks_elapsed >= PROBE_BW_INTERVAL_TICKS
            && obs.auto_scale_enabled
            && self.current_target < m.ceiling
            && obs.active_workers >= self.current_target
            && m.throughput > 0.0
            && m.delay_psi < PROBE_BW_ENTER_MAX_DELAY_PSI
            && m.gradient >= self.cfg.scale_up_gradient_min;

        if can_probe {
            let prev_workers = self.current_target;
            let next_target = self.current_target.saturating_add(1).min(m.ceiling);
            self.current_target = next_target;
            self.phase = BbrPhase::ProbeBw;
            self.cruise_ticks_elapsed = 0;
            self.pending_probe = Some(PendingScaleProbe {
                prev_workers,
                prev_throughput_bps: m.throughput,
                prev_utility: m.utility,
                settle_ticks_left: 1,
            });
            return ConcurrencyDecision::ScaleUp {
                target_workers: next_target,
                utility: m.utility,
                gradient: m.gradient,
            };
        }

        self.hold(m)
    }

    fn evaluate_slow_start(
        &mut self,
        obs: ConcurrencyObservation,
        m: EvalMetrics,
    ) -> ConcurrencyDecision {
        if let Some(decision) = self.judge_slow_start_probe(obs, m) {
            return decision;
        }

        if obs.auto_scale_enabled
            && self.current_target < m.ceiling
            && obs.active_workers >= self.current_target
            && m.throughput > 0.0
            && m.delay_psi < SLOW_START_MAX_DELAY_PSI
            && m.gradient >= self.cfg.scale_up_gradient_min
        {
            let gain = relative_gain(m.throughput, self.baseline_throughput_bps);
            let utility_ok =
                self.baseline_utility <= 0.0 || m.utility >= self.baseline_utility * 1.02;
            if !self.has_probed_scale_up
                || (gain >= self.cfg.min_throughput_gain_ratio && utility_ok)
            {
                return self.launch_slow_start_step(m);
            }
            self.plateau_ticks = self.plateau_ticks.saturating_add(1);
            if self.plateau_ticks >= 2 {
                self.enter_steady_cruise(m.throughput, m.utility);
            }
        } else if m.delay_psi >= SLOW_START_MAX_DELAY_PSI
            && m.throughput > 0.0
            && self.has_probed_scale_up
        {
            self.enter_steady_cruise(m.throughput, m.utility);
        }

        if self.baseline_throughput_bps <= 0.0 && m.throughput > 0.0 {
            self.baseline_throughput_bps = m.throughput;
            self.baseline_utility = m.utility;
        }
        self.hold(m)
    }

    fn judge_slow_start_probe(
        &mut self,
        obs: ConcurrencyObservation,
        m: EvalMetrics,
    ) -> Option<ConcurrencyDecision> {
        let mut probe = self.pending_probe?;
        if obs.active_workers < self.current_target {
            return Some(self.hold(m));
        }

        let gain = relative_gain(m.throughput, probe.prev_throughput_bps);
        let utility_ok = probe.prev_utility <= 0.0 || m.utility >= probe.prev_utility * 1.02;
        if m.throughput > 0.0
            && gain >= self.cfg.min_throughput_gain_ratio
            && utility_ok
            && m.delay_psi < SLOW_START_MAX_DELAY_PSI
            && m.gradient >= self.cfg.scale_up_gradient_min
        {
            self.pending_probe = None;
            return None;
        }

        if probe.settle_ticks_left > 0 && m.delay_psi < PROBE_BW_COMMIT_MAX_DELAY_PSI {
            probe.settle_ticks_left -= 1;
            self.pending_probe = Some(probe);
            return Some(self.hold(m));
        }

        let kept = gain >= self.cfg.probe_rollback_gain_min
            && m.delay_psi < PROBE_BW_COMMIT_MAX_DELAY_PSI
            && (probe.prev_utility <= 0.0 || m.utility >= probe.prev_utility * 1.01);
        if !kept && probe.prev_workers < self.current_target {
            return Some(self.rollback_probe(probe, m));
        }
        self.enter_steady_cruise(m.throughput, m.utility);
        Some(self.hold(m))
    }

    fn launch_slow_start_step(&mut self, m: EvalMetrics) -> ConcurrencyDecision {
        let prev_workers = self.current_target;
        let step: u16 = if self.current_target < 8 {
            2
        } else if self.current_target < 16 {
            4
        } else {
            8
        };
        let next_target = self.current_target.saturating_add(step).min(m.ceiling);
        self.current_target = next_target;
        self.baseline_throughput_bps = m.throughput;
        self.baseline_utility = m.utility;
        self.has_probed_scale_up = true;
        self.plateau_ticks = 0;
        self.pending_probe = Some(PendingScaleProbe {
            prev_workers,
            prev_throughput_bps: m.throughput,
            prev_utility: m.utility,
            settle_ticks_left: 1,
        });
        ConcurrencyDecision::ScaleUp {
            target_workers: next_target,
            utility: m.utility,
            gradient: m.gradient,
        }
    }

    fn rollback_probe(&mut self, probe: PendingScaleProbe, m: EvalMetrics) -> ConcurrencyDecision {
        self.pending_probe = None;
        self.current_target = probe.prev_workers.clamp(self.cfg.min_workers, m.ceiling);
        let best_bps = probe.prev_throughput_bps.max(m.throughput);
        let best_util = probe.prev_utility.max(m.utility);
        self.enter_steady_cruise(best_bps, best_util);
        ConcurrencyDecision::StepDown {
            target_workers: self.current_target,
            reason: StepDownReason::ProbeSaturationRollback,
        }
    }

    fn enter_steady_cruise(&mut self, baseline_bps: f64, baseline_utility: f64) {
        self.phase = BbrPhase::SteadyCruise;
        self.pending_probe = None;
        self.cruise_ticks_elapsed = 0;
        self.cruise_drop_ticks = 0;
        self.plateau_ticks = 0;
        self.high_delay_ticks = 0;
        if baseline_bps.is_finite() && baseline_bps > 0.0 {
            self.baseline_throughput_bps = baseline_bps;
            self.cruise_baseline_bps = baseline_bps;
        }
        if baseline_utility.is_finite() && baseline_utility > 0.0 {
            self.baseline_utility = baseline_utility;
        }
    }

    fn update_cruise_baseline(&mut self, m: EvalMetrics) {
        if m.throughput <= 0.0 {
            return;
        }
        if self.cruise_baseline_bps <= 0.0 {
            self.cruise_baseline_bps = m.throughput;
        } else {
            self.cruise_baseline_bps = 0.9 * self.cruise_baseline_bps + 0.1 * m.throughput;
        }
        self.baseline_throughput_bps = self.baseline_throughput_bps.max(m.throughput);
        self.baseline_utility = self.baseline_utility.max(m.utility);
    }

    const fn hold(&self, m: EvalMetrics) -> ConcurrencyDecision {
        ConcurrencyDecision::Hold {
            target_workers: self.current_target,
            utility: m.utility,
            gradient: m.gradient,
        }
    }
}

fn relative_gain(current_bps: f64, baseline_bps: f64) -> f64 {
    if baseline_bps > 0.0 && current_bps.is_finite() {
        (current_bps - baseline_bps) / baseline_bps
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn mk_obs(
        active_workers: u16,
        throughput_bps: f64,
        rtt_us: u64,
        rate_limited: bool,
        hard_cap: Option<u16>,
    ) -> ConcurrencyObservation {
        ConcurrencyObservation {
            active_workers,
            throughput_bps,
            rtt_us: Some(rtt_us),
            min_rtt_us: Some(25_000),
            rate_limited,
            hard_cap,
            auto_scale_enabled: true,
            user_throttled: false,
        }
    }

    #[test]
    fn scales_up_on_uncapped_improving_host_and_brakes_on_bufferbloat_and_aimd() {
        let mut ctrl = AdaptiveConcurrencyController::new(4, AdaptiveConcurrencyConfig::default());
        assert_eq!(ctrl.current_target(), 4);

        let d1 = ctrl.evaluate(mk_obs(4, 4_000_000.0, 25_000, false, None));
        assert!(matches!(
            d1,
            ConcurrencyDecision::ScaleUp {
                target_workers: 6,
                ..
            }
        ));

        let d2 = ctrl.evaluate(mk_obs(6, 6_000_000.0, 26_000, false, None));
        assert!(matches!(
            d2,
            ConcurrencyDecision::ScaleUp {
                target_workers: 8,
                ..
            }
        ));

        let d3 = ctrl.evaluate(mk_obs(8, 9_000_000.0, 27_000, false, None));
        assert!(matches!(
            d3,
            ConcurrencyDecision::ScaleUp {
                target_workers: 12,
                ..
            }
        ));

        let d4 = ctrl.evaluate(mk_obs(12, 9_100_000.0, 50_000, false, None));
        assert_eq!(
            d4,
            ConcurrencyDecision::StepDown {
                target_workers: 11,
                reason: StepDownReason::Bufferbloat,
            }
        );

        let d5 = ctrl.evaluate(mk_obs(11, 5_000_000.0, 25_000, true, None));
        assert_eq!(
            d5,
            ConcurrencyDecision::StepDown {
                target_workers: 5,
                reason: StepDownReason::AimdRateLimit,
            }
        );

        let d6 = ctrl.evaluate(mk_obs(5, 5_000_000.0, 25_000, false, Some(1)));
        assert_eq!(
            d6,
            ConcurrencyDecision::StepDown {
                target_workers: 1,
                reason: StepDownReason::HostHardCap,
            }
        );
        assert_eq!(d6.target_workers(), 1);
    }

    #[test]
    fn bbrv3_probe_rolls_back_on_saturated_line_and_holds_steady_cruise() {
        let mut ctrl = AdaptiveConcurrencyController::new(8, AdaptiveConcurrencyConfig::default());
        let d1 = ctrl.evaluate(mk_obs(8, 21_000_000.0, 25_000, false, None));
        assert!(matches!(
            d1,
            ConcurrencyDecision::ScaleUp {
                target_workers: 12,
                ..
            }
        ));

        let d2 = ctrl.evaluate(mk_obs(12, 21_100_000.0, 26_000, false, None));
        assert!(matches!(
            d2,
            ConcurrencyDecision::Hold {
                target_workers: 12,
                ..
            }
        ));

        let d3 = ctrl.evaluate(mk_obs(12, 21_200_000.0, 26_000, false, None));
        assert_eq!(
            d3,
            ConcurrencyDecision::StepDown {
                target_workers: 8,
                reason: StepDownReason::ProbeSaturationRollback,
            }
        );
        assert!(ctrl.is_cruising());

        for _ in 0..10 {
            let hold = ctrl.evaluate(mk_obs(8, 20_800_000.0, 25_000, false, None));
            assert!(matches!(
                hold,
                ConcurrencyDecision::Hold {
                    target_workers: 8,
                    ..
                }
            ));
        }

        let drop1 = ctrl.evaluate(mk_obs(8, 14_000_000.0, 25_000, false, None));
        assert!(matches!(drop1, ConcurrencyDecision::Hold { .. }));
        let drop2 = ctrl.evaluate(mk_obs(8, 14_000_000.0, 25_000, false, None));
        assert!(matches!(
            drop2,
            ConcurrencyDecision::ScaleUp {
                target_workers: 12,
                ..
            }
        ));
    }

    #[test]
    fn user_throttled_suppresses_probe_saturation_rollback_and_connection_hunting() {
        let mut ctrl = AdaptiveConcurrencyController::new(8, AdaptiveConcurrencyConfig::default());
        let d1 = ctrl.evaluate(mk_obs(8, 20_000_000.0, 25_000, false, None));
        assert!(matches!(
            d1,
            ConcurrencyDecision::ScaleUp {
                target_workers: 12,
                ..
            }
        ));

        for _ in 0..5 {
            let hold = ctrl.evaluate(ConcurrencyObservation {
                active_workers: 12,
                throughput_bps: 2_000_000.0,
                rtt_us: Some(80_000),
                min_rtt_us: Some(25_000),
                rate_limited: false,
                hard_cap: None,
                auto_scale_enabled: true,
                user_throttled: true,
            });
            assert!(matches!(
                hold,
                ConcurrencyDecision::Hold {
                    target_workers: 12,
                    ..
                }
            ));
        }
        assert_eq!(ctrl.current_target(), 12);
        assert!(ctrl.baseline_throughput_bps >= 19_999_999.0);
    }

    proptest! {
        #[test]
        fn proptest_controller_never_exceeds_hard_cap_or_max_workers(
            init_w in 1_u16..=32,
            max_w in 1_u16..=32,
            hard_cap in prop::option::of(1_u16..=32),
            bps in 0.0_f64..1_000_000_000.0,
            min_rtt in 1_u64..500_000,
            cur_rtt in 1_u64..1_000_000,
            rate_limited in any::<bool>(),
            auto_scale in any::<bool>(),
            user_throttled in any::<bool>(),
        ) {
            let cfg = AdaptiveConcurrencyConfig {
                min_workers: 1,
                max_workers: max_w,
                ..AdaptiveConcurrencyConfig::default()
            };
            let mut ctrl = AdaptiveConcurrencyController::new(init_w, cfg);
            let decision = ctrl.evaluate(ConcurrencyObservation {
                active_workers: ctrl.current_target(),
                throughput_bps: bps,
                rtt_us: Some(cur_rtt),
                min_rtt_us: Some(min_rtt),
                rate_limited,
                hard_cap,
                auto_scale_enabled: auto_scale,
                user_throttled,
            });
            let ceiling = hard_cap.map_or(max_w, |c| c.min(max_w).max(1));
            prop_assert!(decision.target_workers() >= 1);
            prop_assert!(decision.target_workers() <= ceiling);
            let g = compute_delay_gradient(Some(min_rtt), Some(cur_rtt));
            prop_assert!((0.1..=1.0).contains(&g));
            prop_assert!(compute_utility(bps, g) >= 0.0);
        }
    }
}

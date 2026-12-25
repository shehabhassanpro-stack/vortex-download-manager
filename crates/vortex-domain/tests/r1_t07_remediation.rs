//! Deterministic Red -> Green remediation suite for `R1-T07`
//! (`C1-054`, `C1-055`, `C1-056`, `C1-057`, `C1-058`, `C1-060` — `W1-R3-06`..`W1-R3-09`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::too_many_lines
)]

use vortex_domain::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyController, BbrPhase, Clock, ConcurrencyDecision,
    ConcurrencyObservation, DEFAULT_MIN_RTT_WINDOW_NS, DownloadId, DstRule, DstTransitionPoint,
    FakeClock, LocalTimezone, Priority, Queue, QueueId, QueuePriorityHeap, QueueSchedule, RttEwma,
    StepDownReason, Weekday, WindowedMinFilter, compute_delay_gradient, compute_delay_inflation,
    compute_delay_pressure, worth_hedging,
};
use vortex_error::ErrorCode;

const KIB: u64 = 1_024;
const MIB: u64 = 1_024 * 1_024;

/// Helper: builds a UTC Unix ms timestamp for proleptic Gregorian `(year, month, day, hour, min)`.
fn utc_ms_ymd_hm(year: i32, month: u8, day: u8, hour: u16, minute: u16) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60) * 1_000
}

#[test]
fn w1_r3_06_c1_054_windowed_min_filter_rtt_ewma_4x_cap_and_continuous_delay_pressure() {
    // 1. Canonical Kathleen Nichols 60s WindowedMinFilter on FakeClock (`W1-R3-06`)
    let clock = FakeClock::new(1_764_094_000_000);
    let mut filter = WindowedMinFilter::new(DEFAULT_MIN_RTT_WINDOW_NS);
    assert_eq!(filter.current_min(), None);

    // Observe base RTT = 20_000 us at t = 0s
    assert_eq!(filter.observe_with_clock(20_000, &clock), 20_000);
    assert_eq!(filter.current_min(), Some(20_000));

    // Feed queued RTT = 45_000 us every 1s for t = 1s..59s (crossing 15s, 30s, 45s quarter-windows)
    for sec in 1..=59 {
        clock.advance_ms(1_000);
        let min_now = filter.observe_with_clock(45_000, &clock);
        assert_eq!(
            min_now, 20_000,
            "s[0] must remain 20_000 us continuously through t={sec}s (no 15s premature reset)"
        );
        assert_eq!(filter.current_min(), Some(20_000));
    }

    // Non-monotonic timestamp and 0-sample must not corrupt baseline
    assert_eq!(filter.observe(90_000, 10_000_000_000), 20_000);
    assert_eq!(filter.observe(0, clock.monotonic_ns()), 20_000);

    // Advance to t = 61s (> 60s window): promotes cleanly to 45_000 us
    clock.advance_ms(2_000);
    assert_eq!(filter.observe_with_clock(45_000, &clock), 45_000);
    assert_eq!(filter.current_min(), Some(45_000));

    // 2. Single 500_000 us OS spike into RttEwma must be capped at 4x baseline (20ms -> 80ms -> 35ms)
    let mut ewma = RttEwma::default();
    assert_eq!(ewma.observe(20_000), Some(20_000));
    let after_spike = ewma.observe(500_000).unwrap();
    assert_eq!(
        after_spike, 35_000,
        "single 500ms spike must be capped at 4x baseline (35_000 us), got {after_spike}"
    );
    // NaN / Inf / 0 inputs are ignored cleanly
    assert_eq!(ewma.observe(0), Some(35_000));
    assert_eq!(ewma.observe_f64(f64::NAN, Some(20_000)), Some(35_000));
    assert_eq!(ewma.observe_f64(f64::INFINITY, Some(20_000)), Some(35_000));

    // 3. Sweeping delay inflation g across 5ms (4999us -> 5000us -> 5001us): smooth psi(g) & gradient
    let g_before = compute_delay_gradient(Some(20_000), Some(24_999));
    let g_at = compute_delay_gradient(Some(20_000), Some(25_000));
    let g_after = compute_delay_gradient(Some(20_000), Some(25_001));
    assert!(
        (g_before - g_at).abs() < 0.001 && (g_at - g_after).abs() < 0.001,
        "discontinuous 5ms gradient cliff detected: {g_before} -> {g_at} -> {g_after}"
    );

    let psi_before = compute_delay_pressure(compute_delay_inflation(Some(20_000), Some(24_999)));
    let psi_at = compute_delay_pressure(compute_delay_inflation(Some(20_000), Some(25_000)));
    let psi_after = compute_delay_pressure(compute_delay_inflation(Some(20_000), Some(25_001)));
    assert!(
        psi_before <= psi_at && psi_at <= psi_after && (psi_after - psi_before) < 0.001,
        "psi(g) must ramp smoothly across 5ms: {psi_before} -> {psi_at} -> {psi_after}"
    );
}

#[test]
fn w1_r3_07_c1_055_steady_cruise_probe_bw_unspawned_guard_throttled_429_and_config_clamping() {
    // (1) Reach SteadyCruise at N = 4 (hard_cap = 16), then double mock link capacity across 15 ticks
    let mut ctrl = AdaptiveConcurrencyController::new(4, AdaptiveConcurrencyConfig::default());
    let _ = ctrl.evaluate(ConcurrencyObservation {
        active_workers: 4,
        throughput_bps: 10_000_000.0,
        rtt_us: Some(25_000),
        min_rtt_us: Some(25_000),
        rate_limited: false,
        hard_cap: Some(16),
        auto_scale_enabled: true,
        user_throttled: false,
    });
    for _ in 0..3 {
        let cur = ctrl.current_target();
        let _ = ctrl.evaluate(ConcurrencyObservation {
            active_workers: cur,
            throughput_bps: 10_000_000.0,
            rtt_us: Some(25_000),
            min_rtt_us: Some(25_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
    }
    assert_eq!(ctrl.phase(), BbrPhase::SteadyCruise);
    assert!(ctrl.is_cruising());
    assert_eq!(ctrl.current_target(), 4);

    // Double link capacity to 20 MB/s across 15 ticks while delay stays flat
    for _ in 0..15 {
        let cur = ctrl.current_target();
        let bps = (f64::from(cur) * 2_500_000.0).min(20_000_000.0);
        let _ = ctrl.evaluate(ConcurrencyObservation {
            active_workers: cur,
            throughput_bps: bps,
            rtt_us: Some(25_000),
            min_rtt_us: Some(25_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
    }
    assert!(
        ctrl.current_target() >= 8,
        "periodic ProbeBw must unlock SteadyCruise and scale 4 -> 8+, got {}",
        ctrl.current_target()
    );

    // (2) Reach SteadyCruise at N = 4, trigger periodic ProbeBw to N = 5, keep active = 4 (unspawned)
    let mut ctrl2 = AdaptiveConcurrencyController::new(4, AdaptiveConcurrencyConfig::default());
    for _ in 0..4 {
        let cur = ctrl2.current_target();
        let _ = ctrl2.evaluate(ConcurrencyObservation {
            active_workers: cur,
            throughput_bps: 10_000_000.0,
            rtt_us: Some(25_000),
            min_rtt_us: Some(25_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
    }
    assert_eq!(ctrl2.phase(), BbrPhase::SteadyCruise);
    assert_eq!(ctrl2.current_target(), 4);

    // Tick 1..12 enters ProbeBw -> target = 5
    let mut saw_probe_to_5 = false;
    for _ in 0..12 {
        let d = ctrl2.evaluate(ConcurrencyObservation {
            active_workers: 4,
            throughput_bps: 10_000_000.0,
            rtt_us: Some(25_000),
            min_rtt_us: Some(25_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
        if matches!(
            d,
            ConcurrencyDecision::ScaleUp {
                target_workers: 5,
                ..
            }
        ) {
            saw_probe_to_5 = true;
            break;
        }
    }
    assert!(saw_probe_to_5, "SteadyCruise must trigger ProbeBw to N=5");
    assert_eq!(ctrl2.phase(), BbrPhase::ProbeBw);

    // Keep actual_active_workers = 4 (unspawned) across 5 ticks -> zero false gain-failure rollback
    for _ in 0..5 {
        let d = ctrl2.evaluate(ConcurrencyObservation {
            active_workers: 4,
            throughput_bps: 10_000_000.0,
            rtt_us: Some(25_000),
            min_rtt_us: Some(25_000),
            rate_limited: false,
            hard_cap: Some(16),
            auto_scale_enabled: true,
            user_throttled: false,
        });
        assert!(
            !matches!(
                d,
                ConcurrencyDecision::StepDown {
                    reason: StepDownReason::ProbeSaturationRollback,
                    ..
                }
            ),
            "unspawned worker must not trigger false ProbeSaturationRollback: {d:?}"
        );
        assert_eq!(ctrl2.current_target(), 5);
    }

    // (3) HTTP 429 while user rate limit is active triggers AimdBackoff and resets cruise_baseline_bps
    let mut ctrl3 = AdaptiveConcurrencyController::new(8, AdaptiveConcurrencyConfig::default());
    // Establish a 20 MB/s baseline first
    let _ = ctrl3.evaluate(ConcurrencyObservation {
        active_workers: 8,
        throughput_bps: 20_000_000.0,
        rtt_us: Some(25_000),
        min_rtt_us: Some(25_000),
        rate_limited: false,
        hard_cap: None,
        auto_scale_enabled: true,
        user_throttled: false,
    });
    let before_target = ctrl3.current_target();
    let d_429 = ctrl3.evaluate(ConcurrencyObservation {
        active_workers: before_target,
        throughput_bps: 2_000_000.0,
        rtt_us: Some(25_000),
        min_rtt_us: Some(25_000),
        rate_limited: true,
        hard_cap: None,
        auto_scale_enabled: true,
        user_throttled: true,
    });
    assert_eq!(
        d_429,
        ConcurrencyDecision::StepDown {
            target_workers: (before_target / 2).max(1),
            reason: StepDownReason::AimdRateLimit,
        }
    );
    assert_eq!(ctrl3.phase(), BbrPhase::AimdBackoff);
    assert!((ctrl3.cruise_baseline_bps() - 2_000_000.0).abs() < 1.0);

    // (4) Invalid / NaN config values normalize cleanly without corrupting decisions
    let bad_cfg = AdaptiveConcurrencyConfig {
        min_workers: 0,
        max_workers: 999,
        bufferbloat_gradient_floor: f64::NAN,
        scale_up_gradient_min: f64::INFINITY,
        min_throughput_gain_ratio: -5.0,
        probe_rollback_gain_min: f64::NAN,
        cruise_early_exit_drop_ratio: 99.0,
    };
    let ctrl_sanitized = AdaptiveConcurrencyController::new(0, bad_cfg);
    assert_eq!(ctrl_sanitized.config().min_workers, 1);
    assert_eq!(ctrl_sanitized.config().max_workers, 32);
    assert!(
        ctrl_sanitized
            .config()
            .bufferbloat_gradient_floor
            .is_finite()
    );
    assert!(
        ctrl_sanitized.config().scale_up_gradient_min
            >= ctrl_sanitized.config().bufferbloat_gradient_floor
    );
    assert_eq!(ctrl_sanitized.current_target(), 1);
}

#[test]
fn w1_r3_08_c1_056_priority_heap_compaction_idempotent_push_u64_max_rebaseline_and_ordered_drain() {
    let mut heap = QueuePriorityHeap::new();
    let mut stable_ids = Vec::with_capacity(16);
    for _ in 0..16 {
        let id = DownloadId::new();
        heap.push(id, Priority::Normal);
        stable_ids.push(id);
    }

    // Execute 5,000 cycles of push_with_seq + remove on a single churned DownloadId
    let churned = DownloadId::new();
    for cycle in 0..5_000_u64 {
        heap.push_with_seq(churned, Priority::High, 100 + cycle);
        assert!(heap.remove(churned).is_some());
        assert!(
            heap.heap_len() <= 64,
            "tombstone compaction must keep heap_len <= 64 (got {} at cycle {cycle})",
            heap.heap_len()
        );
    }
    assert_eq!(heap.len(), 16);
    assert!(heap.heap_len() <= 64);

    // Duplicate push_with_seq of an already-live ID must be idempotent and preserve original seq
    let mut dup_heap = QueuePriorityHeap::new();
    let d1 = DownloadId::new();
    let d2 = DownloadId::new();
    let d3 = DownloadId::new();
    dup_heap.push_with_seq(d1, Priority::Normal, 10);
    dup_heap.push_with_seq(d2, Priority::Normal, 20);
    dup_heap.push_with_seq(d1, Priority::Normal, 999);
    assert_eq!(dup_heap.len(), 2);
    assert_eq!(dup_heap.heap_len(), 2);
    assert_eq!(dup_heap.peek(), Some((Priority::Normal, 10, d1)));

    // drain_all yields strict (Priority DESC, seq ASC) order
    dup_heap.push_with_seq(d3, Priority::Critical, 30);
    assert_eq!(dup_heap.drain_all(), vec![d3, d1, d2]);
    assert!(dup_heap.is_empty());
    assert_eq!(dup_heap.heap_len(), 0);

    // next_seq == u64::MAX and explicit seq == u64::MAX rebaseline without wrap inversion
    let mut max_heap = QueuePriorityHeap::new();
    let a = DownloadId::new();
    let b = DownloadId::new();
    let c = DownloadId::new();
    let d = DownloadId::new();
    max_heap.push_with_seq(a, Priority::Normal, u64::MAX - 1);
    let seq_b = max_heap.push(b, Priority::Normal);
    let seq_c = max_heap.push(c, Priority::Normal);
    max_heap.push_with_seq(d, Priority::Normal, u64::MAX);
    assert!(seq_b < seq_c);
    assert_eq!(max_heap.drain_all(), vec![a, b, c, d]);
}

#[test]
fn w1_r3_09_c1_057_schedule_dst_local_time_end_1440_and_strict_deserialization() {
    // Configure FakeClock with UTC+02:00 / DST UTC+03:00 rule
    let eet_dst = LocalTimezone::Dst(DstRule {
        standard_offset_minutes: 120,
        dst_offset_minutes: 180,
        dst_start: DstTransitionPoint {
            month: 3,
            week: 5,
            weekday: Weekday::Sun,
            transition_minute: 3 * 60,
        },
        dst_end: DstTransitionPoint {
            month: 10,
            week: 5,
            weekday: Weekday::Sun,
            transition_minute: 4 * 60,
        },
    });
    let sched = QueueSchedule::new(Weekday::Mon.bit(), 22 * 60, 1440)
        .expect("end_minute_of_day == 1440 must be valid");
    assert!(!sched.is_overnight());

    // Monday 2026-07-06 20:30 UTC == 23:30 local DST (UTC+03:00) -> open!
    let clock = FakeClock::with_timezone(utc_ms_ymd_hm(2026, 7, 6, 20, 30), eet_dst);
    let civil_open = clock.local_civil_time();
    assert_eq!(civil_open.weekday(), Weekday::Mon);
    assert_eq!(civil_open.minute_of_day, 23 * 60 + 30);
    assert_eq!(civil_open.utc_offset_minutes, 180);
    assert!(sched.is_open_now(&clock));
    assert!(sched.is_active_at(civil_open));

    // Monday 2026-07-06 21:00 UTC == Tuesday 00:00 local DST -> closed!
    clock.set_unix_ms(utc_ms_ymd_hm(2026, 7, 6, 21, 0));
    assert!(!sched.is_open_now(&clock));

    // Monday 2026-07-06 23:30 UTC == Tuesday 02:30 local DST -> closed!
    clock.set_unix_ms(utc_ms_ymd_hm(2026, 7, 6, 23, 30));
    let civil_tue = clock.local_civil_time();
    assert_eq!(civil_tue.weekday(), Weekday::Tue);
    assert_eq!(civil_tue.minute_of_day, 2 * 60 + 30);
    assert!(!sched.is_open_now(&clock));

    // Fall-back DST fold flags is_dst_ambiguous cleanly (Last Sun of Oct 2026 = Oct 25, 04:00->03:00)
    clock.set_unix_ms(utc_ms_ymd_hm(2026, 10, 25, 0, 30)); // 03:30 DST (UTC+3)
    assert!(clock.local_civil_time().is_dst_ambiguous);
    clock.set_unix_ms(utc_ms_ymd_hm(2026, 10, 25, 1, 30)); // 03:30 Std (UTC+2)
    assert!(clock.local_civil_time().is_dst_ambiguous);
    assert_eq!(clock.local_civil_time().utc_offset_minutes, 120);

    // Deserialization must reject days_mask == 0, end == 1441, end == 0, start == end, bad offset
    for bad_json in [
        r#"{"days_mask":0,"start_minute_of_day":1320,"end_minute_of_day":1440}"#,
        r#"{"days_mask":1,"start_minute_of_day":1320,"end_minute_of_day":1441}"#,
        r#"{"days_mask":1,"start_minute_of_day":1320,"end_minute_of_day":0}"#,
        r#"{"days_mask":1,"start_minute_of_day":600,"end_minute_of_day":600}"#,
        r#"{"days_mask":1,"start_minute_of_day":1440,"end_minute_of_day":600}"#,
        r#"{"days_mask":128,"start_minute_of_day":600,"end_minute_of_day":700}"#,
        r#"{"days_mask":1,"start_minute_of_day":600,"end_minute_of_day":700,"utc_offset_minutes":900}"#,
    ] {
        assert!(
            serde_json::from_str::<QueueSchedule>(bad_json).is_err(),
            "expected invalid schedule JSON to fail deserialization: {bad_json}"
        );
    }

    // Valid JSON without utc_offset_minutes deserializes cleanly with default 0
    let ok_sched: QueueSchedule = serde_json::from_str(
        r#"{"days_mask":1,"start_minute_of_day":1320,"end_minute_of_day":1440}"#,
    )
    .expect("valid schedule without utc_offset_minutes must deserialize");
    assert_eq!(ok_sched.utc_offset_minutes, 0);
    assert_eq!(ok_sched.end_minute_of_day, 1440);

    // Main queue deletion protection remains enforced
    let err = Queue::ensure_deletable(&QueueId::main_queue()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
}

#[test]
fn c1_058_worth_hedging_enforces_2_percent_window_peer_eta_stalled_zero_and_non_finite_guards() {
    // 1. 10 MiB file: 2% window is ~205 KiB, NOT 2 MiB! 1 MiB remaining (10%) must NOT hedge.
    assert!(!worth_hedging(
        10 * MIB,
        MIB,
        MIB,
        100_000.0,
        10_000_000.0,
        0.03,
        None,
    ));

    // 2. Inside 2% window (128 KiB <= 205 KiB) with slow straggler -> hedges!
    assert!(worth_hedging(
        10 * MIB,
        128 * KIB,
        128 * KIB,
        10_000.0,
        10_000_000.0,
        0.03,
        None,
    ));

    // 3. Stalled worker (0 B/s) inside 2% window -> infinitely slow -> hedges!
    assert!(worth_hedging(
        10 * MIB,
        128 * KIB,
        128 * KIB,
        0.0,
        10_000_000.0,
        0.03,
        None,
    ));

    // 4. Peer ETA + connection establishment + 1s margin exceeds victim ETA -> do NOT hedge!
    assert!(!worth_hedging(
        200 * MIB,
        100 * KIB,
        100 * KIB,
        11_000.0,
        40_000.0,
        2.0,
        None,
    ));

    // 5. +Inf worker speed is infinitely fast and NaN fails closed
    assert!(!worth_hedging(
        200 * MIB,
        2 * MIB,
        2 * MIB,
        f64::INFINITY,
        10_000_000.0,
        0.03,
        None,
    ));
    assert!(!worth_hedging(
        200 * MIB,
        2 * MIB,
        2 * MIB,
        f64::NAN,
        10_000_000.0,
        0.03,
        None,
    ));
}

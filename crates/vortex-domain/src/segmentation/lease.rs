//! Adaptive lease sizing, overflow-safe `64 KiB` alignment, 32-worker Weyl golden-ratio stagger,
//! stalled-worker split worthiness, and speed-proportional split offsets (`C1-049`).

use crate::numeric::{f64_to_u64_trunc, u64_to_f64};
use crate::value_objects::WorkerId;

/// Alignment quantum (`64 KiB`) for bounded chunk leases and work-stealing split points.
pub const LEASE_ALIGN_BYTES: u64 = 64 * 1024;

/// Minimum HTTP/1.1 bounded chunk lease (`2 MiB` — `P1.7-T01` / `ADR-021`).
pub(crate) const MIN_CHUNK_LEASE_BYTES: u64 = 2 * 1024 * 1024;

/// Minimum HTTP/2 bounded chunk lease on large files (`4 MiB` — `P1.8-T01` / `ADR-022`).
pub(crate) const HTTP2_MIN_CHUNK_LEASE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum bounded chunk lease (`64 MiB` for high-speed 200 Mbps–10 Gbps links — `P1.7-T01`).
pub(crate) const MAX_CHUNK_LEASE_BYTES: u64 = 64 * 1024 * 1024;

/// Target HTTP/1.1 chunk transfer duration (`12.0s` — `P1.8-T01` / `ADR-022`).
pub(crate) const TARGET_CHUNK_DURATION_SECS: f64 = 12.0;

/// Target HTTP/2 chunk transfer duration (`25.0s` — `P1.8-T01` / `ADR-022`).
pub(crate) const HTTP2_TARGET_CHUNK_DURATION_SECS: f64 = 25.0;

/// Minimum remaining unleased bytes required to split an active worker (`2 MiB` — `§8.3.4`).
pub(crate) const MIN_SPLIT_REMAINING_BYTES: u64 = 2 * 1024 * 1024;

/// Minimum net time saved (`0.5s`) required to justify splitting an active segment (`§8.3.4`).
pub(crate) const MIN_SPLIT_TIME_SAVING_SECS: f64 = 0.5;

/// Aligns `offset` up to the nearest `64 KiB` boundary, saturating cleanly to `u64::MAX & !0xFFFF`
/// without wrap-around or panic (`C1-049`).
#[inline]
#[must_use]
pub const fn align_up_64kib(offset: u64) -> u64 {
    let mask = LEASE_ALIGN_BYTES - 1;
    match offset.checked_add(mask) {
        Some(v) => v & !mask,
        None => !mask,
    }
}

/// Aligns `bytes` down to the nearest `64 KiB` boundary.
#[inline]
#[must_use]
pub(crate) const fn align_down_64kib(bytes: u64) -> u64 {
    bytes & !(LEASE_ALIGN_BYTES - 1)
}

/// Computes the effective `64 KiB`-aligned ceiling for a per-request chunk lease cap, enforcing
/// the [`LEASE_ALIGN_BYTES`] (`64 KiB`) alignment floor (`P2-T08a`).
#[must_use]
pub const fn effective_lease_ceiling(max_chunk_lease_bytes: u64) -> u64 {
    let aligned = align_down_64kib(max_chunk_lease_bytes);
    if aligned < LEASE_ALIGN_BYTES {
        LEASE_ALIGN_BYTES
    } else {
        aligned
    }
}

/// Clamps `computed_lease` to an optional per-request ceiling (`P2-T08a`), enforcing the `64 KiB`
/// alignment floor while leaving `None` **100% unchanged** for normal HTTP/FTP downloads.
#[must_use]
pub const fn clamp_lease_span_to_ceiling(
    computed_lease: u64,
    max_chunk_lease_bytes: Option<u64>,
) -> u64 {
    let Some(raw_cap) = max_chunk_lease_bytes else {
        return computed_lease;
    };
    let cap = effective_lease_ceiling(raw_cap);
    let clamped = if computed_lease < cap {
        computed_lease
    } else {
        cap
    };
    if clamped < LEASE_ALIGN_BYTES {
        LEASE_ALIGN_BYTES
    } else {
        clamped
    }
}

/// Deterministic 32-worker Weyl golden-ratio low-discrepancy launch stagger in `[0, 119] ms`
/// preventing parallel TCP `SYN` burst lockstep (`C1-049`).
#[inline]
#[must_use]
pub const fn initial_worker_stagger_ms(worker_ordinal: u16) -> u64 {
    if worker_ordinal == 0 {
        return 0;
    }
    let [b0, b1] = worker_ordinal.to_le_bytes();
    let ord = u64::from_le_bytes([b0, b1, 0, 0, 0, 0, 0, 0]);
    let hash = ord.wrapping_mul(0x9E37_79B9) & 0xFFFF_FFFF;
    (hash * 120) >> 32
}

/// Deterministic 32-worker Weyl golden-ratio phase desynchronization factor in `[0.72, 1.28)`
/// applied on Lease #1 so all 32 parallel workers get distinct renewal phases (`C1-049`).
#[must_use]
pub fn worker_phase_stagger(worker_id: WorkerId) -> f64 {
    let ordinal = u64::from(worker_id.get().saturating_sub(1));
    let frac = if ordinal == 0 {
        0.0
    } else {
        let hash = ordinal.wrapping_mul(0x9E37_79B9) & 0xFFFF_FFFF;
        u64_to_f64(hash) / 4_294_967_296.0
    };
    0.72 + 0.56 * frac
}

/// Computes the adaptive HTTP/1.1 bounded chunk lease size (`§8.3.3` / `ADR-022`):
///
/// $$C = \operatorname{clamp}\!\big(\operatorname{align}_{64\text{KiB}}(\hat{v}_{\text{worker}} \cdot 12\text{s}),\; 2\text{ MiB},\; 64\text{ MiB}\big)$$
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub(crate) fn compute_chunk_lease_bytes(worker_speed_bps: f64) -> u64 {
    if !worker_speed_bps.is_finite() || worker_speed_bps <= 0.0 {
        return MIN_CHUNK_LEASE_BYTES;
    }
    let target = worker_speed_bps * TARGET_CHUNK_DURATION_SECS;
    if target <= u64_to_f64(MIN_CHUNK_LEASE_BYTES) {
        return MIN_CHUNK_LEASE_BYTES;
    }
    if target >= u64_to_f64(MAX_CHUNK_LEASE_BYTES) {
        return MAX_CHUNK_LEASE_BYTES;
    }
    let raw_bytes = f64_to_u64_trunc(target);
    align_up_64kib(raw_bytes).clamp(MIN_CHUNK_LEASE_BYTES, MAX_CHUNK_LEASE_BYTES)
}

/// Protocol-aware, phase-staggered bounded chunk lease sizing (`P1.8-T01` / `ADR-022`).
#[must_use]
pub fn compute_chunk_lease_bytes_for_protocol(
    worker_speed_bps: f64,
    is_http2: bool,
    worker_id: WorkerId,
    is_first_lease: bool,
    total_size: Option<u64>,
) -> u64 {
    let min_lease = if is_http2 && total_size.is_none_or(|sz| sz >= 32 * 1024 * 1024) {
        HTTP2_MIN_CHUNK_LEASE_BYTES
    } else {
        MIN_CHUNK_LEASE_BYTES
    };
    let duration_secs = if is_http2 {
        HTTP2_TARGET_CHUNK_DURATION_SECS
    } else {
        TARGET_CHUNK_DURATION_SECS
    };

    let mut max_lease = MAX_CHUNK_LEASE_BYTES;
    if is_first_lease && let Some(sz) = total_size {
        let fair_share = align_up_64kib((sz / 8).max(MIN_CHUNK_LEASE_BYTES));
        max_lease = max_lease.min(fair_share.max(MIN_CHUNK_LEASE_BYTES));
    }
    let effective_min = min_lease.min(max_lease);

    if !worker_speed_bps.is_finite() || worker_speed_bps <= 0.0 {
        return effective_min;
    }

    let stagger = if is_first_lease && total_size.is_none_or(|sz| sz >= 16 * 1024 * 1024) {
        worker_phase_stagger(worker_id)
    } else {
        1.0
    };
    let target = worker_speed_bps * duration_secs * stagger;
    if target <= u64_to_f64(effective_min) {
        return effective_min;
    }
    if target >= u64_to_f64(max_lease) {
        return max_lease;
    }
    let raw_bytes = f64_to_u64_trunc(target);
    align_up_64kib(raw_bytes).clamp(effective_min, max_lease)
}

/// Evaluates the Split Worthiness Inequality (`§8.3.4`, `C1-049`):
///
/// - Rejects splits below [`MIN_SPLIT_REMAINING_BYTES`] (`2 MiB`).
/// - For a stalled worker (`slow_speed_bps <= 0.0` or non-finite), `t_alone = +inf` while
///   `t_together < +inf`, so `t_saved = +inf > 0.5s`: **always returns `true`** regardless of how
///   fast `expected_new_speed_bps` is!
/// - For `slow_speed_bps > 0.0`, evaluates `t_alone - (t_overhead + rem / (v_slow + v_new)) > 0.5s`.
#[must_use]
pub fn worth_splitting(
    rem_bytes: u64,
    slow_speed_bps: f64,
    expected_new_speed_bps: f64,
    rtt_secs: f64,
    warm_connection: bool,
) -> bool {
    if rem_bytes < MIN_SPLIT_REMAINING_BYTES {
        return false;
    }
    let clean_rtt = if rtt_secs.is_finite() && rtt_secs >= 0.0 {
        rtt_secs
    } else {
        0.05
    };
    let t_overhead = if warm_connection {
        clean_rtt
    } else {
        2.5 * clean_rtt
    };

    let v_new = if expected_new_speed_bps.is_finite() && expected_new_speed_bps > 0.0 {
        expected_new_speed_bps
    } else {
        // Conservative cold-start estimate: 256 KiB/s
        262_144.0
    };

    if !slow_speed_bps.is_finite() || slow_speed_bps <= 0.0 {
        // Stalled socket (`t_alone = +inf`, `t_together < +inf`): delta_t_saved = +inf -> ALWAYS split!
        return true;
    }

    let rem_f = u64_to_f64(rem_bytes);
    let t_alone = rem_f / slow_speed_bps;
    let t_together = t_overhead + rem_f / (slow_speed_bps + v_new);
    (t_alone - t_together) > MIN_SPLIT_TIME_SAVING_SECS
}

/// Computes the simultaneous-completion speed-proportional split offset inside `(cursor, end)`
/// (`C1-049`):
///
/// $$x_{\text{raw}} = c_{\text{slow}} + \left\lfloor B_{\text{rem}} \cdot \frac{v_{\text{slow}}}{v_{\text{slow}} + v_{\text{new}}} \right\rfloor$$
///
/// aligned up to `64 KiB` and clamped to `[align_up_64kib(cursor + min_partition), end - min_partition]`.
#[must_use]
pub fn compute_proportional_split_offset(
    cursor: u64,
    end: u64,
    slow_speed_bps: f64,
    new_speed_bps: f64,
    min_partition_bytes: u64,
) -> Option<u64> {
    let rem = end.checked_sub(cursor)?;
    if rem < 2 {
        return None;
    }
    let v_slow = if slow_speed_bps.is_finite() && slow_speed_bps > 0.0 {
        slow_speed_bps
    } else {
        0.0
    };
    let v_new = if new_speed_bps.is_finite() && new_speed_bps > 0.0 {
        new_speed_bps
    } else {
        262_144.0
    };

    let ratio = v_slow / (v_slow + v_new);
    let slow_share = f64_to_u64_trunc((u64_to_f64(rem) * ratio).floor());
    let x_raw = cursor.saturating_add(slow_share);
    let aligned = align_up_64kib(x_raw);

    let lo = align_up_64kib(cursor.saturating_add(min_partition_bytes));
    let hi = end.saturating_sub(min_partition_bytes);
    if lo <= hi && lo > cursor && hi < end {
        return Some(aligned.clamp(lo, hi));
    }
    if aligned > cursor && aligned < end {
        Some(aligned)
    } else {
        Some(cursor + rem / 2)
    }
}

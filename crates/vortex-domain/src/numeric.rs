//! Zero-cast numeric conversion helpers for pure domain telemetry and scheduling math (`C1-053`,
//! `C1-059`, `C1-061`).
//!
//! Eliminates all `clippy::cast_precision_loss`, `clippy::cast_possible_truncation`, and
//! `clippy::cast_sign_loss` suppressions across `vortex-domain` using lossless `u32` halves and
//! explicit IEEE-754 bit decoding.

/// Converts a `u64` into an IEEE-754 `f64` bit-identically via exact `u32` halves (`0` casts).
#[inline]
#[must_use]
pub fn u64_to_f64(value: u64) -> f64 {
    let hi = u32::try_from(value >> 32).unwrap_or(0);
    let lo = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

/// Truncates a finite non-negative `f64` toward zero into `u64`, returning `0` for `NaN`/`<= 0.0`
/// and saturating to `u64::MAX` for values `>= 2^64` (`0` casts).
#[inline]
#[must_use]
pub fn f64_to_u64_trunc(value: f64) -> u64 {
    if !value.is_finite() || value < 1.0 {
        return 0;
    }
    let bits = value.to_bits();
    let exp_bits = u32::try_from((bits >> 52) & 0x7FF).unwrap_or(0);
    let unbiased_exp = exp_bits.saturating_sub(1_023);
    if unbiased_exp >= 64 {
        return u64::MAX;
    }
    let mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | (1_u64 << 52);
    if unbiased_exp >= 52 {
        mantissa << (unbiased_exp - 52)
    } else {
        mantissa >> (52 - unbiased_exp)
    }
}

/// Rounds a finite non-negative `f64` to the nearest `u64` (ties away from zero), clamping
/// invalid/negative values to `0` and saturating `>= 2^64` to `u64::MAX` (`0` casts).
#[inline]
#[must_use]
pub fn f64_to_u64_round(value: f64) -> u64 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    f64_to_u64_trunc(value.round())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn numeric_conversions_match_exact_edge_cases() {
        assert_eq!(u64_to_f64(0).to_bits(), 0.0_f64.to_bits());
        assert_eq!(u64_to_f64(1).to_bits(), 1.0_f64.to_bits());
        assert_eq!(
            u64_to_f64((1_u64 << 53) - 1).to_bits(),
            9_007_199_254_740_991.0_f64.to_bits()
        );
        assert_eq!(
            u64_to_f64(u64::MAX).to_bits(),
            18_446_744_073_709_551_616.0_f64.to_bits()
        );

        assert_eq!(f64_to_u64_trunc(f64::NAN), 0);
        assert_eq!(f64_to_u64_trunc(f64::NEG_INFINITY), 0);
        assert_eq!(f64_to_u64_trunc(-5.0), 0);
        assert_eq!(f64_to_u64_trunc(0.999_999), 0);
        assert_eq!(f64_to_u64_trunc(1.0), 1);
        assert_eq!(f64_to_u64_trunc(2.9), 2);
        assert_eq!(f64_to_u64_trunc(4_294_967_296.75), 4_294_967_296);
        assert_eq!(f64_to_u64_trunc(f64::INFINITY), 0);
        assert_eq!(f64_to_u64_trunc(18_446_744_073_709_551_616.0), u64::MAX);
        assert_eq!(f64_to_u64_trunc(1e30), u64::MAX);
        assert_eq!(f64_to_u64_round(31_250.4), 31_250);
        assert_eq!(f64_to_u64_round(31_250.5), 31_251);
    }

    proptest! {
        #[test]
        fn proptest_u64_to_f64_and_trunc_roundtrip_below_2_pow_53(v in 0_u64..(1_u64 << 53)) {
            let f = u64_to_f64(v);
            prop_assert!(f.is_finite());
            prop_assert_eq!(f64_to_u64_trunc(f), v);
            prop_assert_eq!(f64_to_u64_round(f), v);
        }
    }
}

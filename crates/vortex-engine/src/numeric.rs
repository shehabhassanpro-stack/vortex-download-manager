//! Zero-cast numeric conversion helpers for engine telemetry and pacing math (`C2-028`, `C2-039`).

/// Converts a `u64` into an IEEE-754 `f64` bit-identically via exact `u32` halves (`0` casts).
#[inline]
#[must_use]
pub(crate) fn u64_to_f64(value: u64) -> f64 {
    let hi = u32::try_from(value >> 32).unwrap_or(0);
    let lo = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
    f64::from(hi) * 4_294_967_296.0 + f64::from(lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u64_to_f64_preserves_boundary_values_without_casts() {
        assert_eq!(u64_to_f64(0).to_bits(), 0.0_f64.to_bits());
        assert_eq!(u64_to_f64(1).to_bits(), 1.0_f64.to_bits());
        assert_eq!(
            u64_to_f64(1_000_000_000).to_bits(),
            1_000_000_000.0_f64.to_bits()
        );
        assert_eq!(
            u64_to_f64((1_u64 << 53) - 1).to_bits(),
            9_007_199_254_740_991.0_f64.to_bits()
        );
        assert_eq!(
            u64_to_f64(u64::MAX).to_bits(),
            18_446_744_073_709_551_616.0_f64.to_bits()
        );
    }
}

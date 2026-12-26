//! Portable arithmetic for the native wall clock and separate per-vCPU PMU.
#![cfg(any(test, all(target_arch = "aarch64", target_os = "none")))]

/// A 64-bit execution counter must not wrap or regress within one lease.
/// The caller prevents CPU migration and handles a failure by containment,
/// never by interpreting the observation as zero charged execution.
pub(crate) const fn execution_delta(start: u64, end: u64) -> Option<u64> {
    end.checked_sub(start)
}

/// Convert physical timer ticks, rounding down exactly. Most startup samples
/// fit the native multiply and divide. Long uptimes use the full-width ratio.
/// Invalid frequencies and unrepresentable results are left to the caller.
#[inline]
pub fn wall_ns_from_ticks(ticks: u64, frequency: u64) -> Option<u64> {
    const NS_PER_SECOND: u64 = 1_000_000_000;
    if frequency == 0 {
        return None;
    }
    if let Some(numerator) = ticks.checked_mul(NS_PER_SECOND) {
        return Some(numerator / frequency);
    }
    let ns = u128::from(ticks) * u128::from(NS_PER_SECOND) / u128::from(frequency);
    u64::try_from(ns).ok()
}

/// Convert a wall-clock deadline into ticks, rounding upward so a valid
/// timer is never armed before the requested nanosecond deadline.
/// Invalid frequency or an unrepresentable deadline is a caller fault.
#[inline]
pub fn wall_ticks_ceil_from_ns(ns: u64, frequency: u64) -> Option<u64> {
    if frequency == 0 {
        return None;
    }
    u64::try_from((u128::from(ns) * u128::from(frequency)).div_ceil(1_000_000_000)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_time_preserves_floor_and_overflow_across_fast_path_boundary() {
        let threshold = u64::MAX / 1_000_000_000;
        for frequency in [1, 3, 24_000_000, 62_500_000, 1_000_000_000, u64::MAX] {
            for ticks in [
                0,
                1,
                frequency - 1,
                frequency,
                3_124_999,
                3_125_000,
                3_125_001,
                threshold - 1,
                threshold,
                threshold + 1,
                u64::MAX,
            ] {
                let exact = u128::from(ticks) * 1_000_000_000 / u128::from(frequency);
                assert_eq!(
                    wall_ns_from_ticks(ticks, frequency),
                    u64::try_from(exact).ok()
                );
            }
        }
        assert_eq!(wall_ns_from_ticks(0, 0), None);
        assert_eq!(wall_ns_from_ticks(u64::MAX, 0), None);
    }

    #[test]
    fn wall_deadline_ticks_round_up_and_reject_invalid_conversion() {
        assert_eq!(wall_ticks_ceil_from_ns(0, 62_500_000), Some(0));
        assert_eq!(wall_ticks_ceil_from_ns(1, 62_500_000), Some(1));
        assert_eq!(wall_ticks_ceil_from_ns(16, 62_500_000), Some(1));
        assert_eq!(wall_ticks_ceil_from_ns(17, 62_500_000), Some(2));
        let at_limit = wall_ticks_ceil_from_ns(u64::MAX, 1_000_000_000);
        assert_eq!(at_limit, Some(u64::MAX));
        assert_eq!(wall_ticks_ceil_from_ns(u64::MAX, 1_000_000_001), None);
        assert_eq!(wall_ticks_ceil_from_ns(0, 0), None);
        assert_eq!(wall_ticks_ceil_from_ns(u64::MAX, 0), None);
        for frequency in [1, 3, 24_000_000, 62_500_000, 1_000_000_000, u64::MAX] {
            for ns in [0, 1, 16, 17, 999_999_999, 1_000_000_000, u64::MAX] {
                let numerator = u128::from(ns) * u128::from(frequency);
                let rounded = u128::from(numerator % 1_000_000_000 != 0);
                let exact = numerator / 1_000_000_000 + rounded;
                let actual = wall_ticks_ceil_from_ns(ns, frequency);
                assert_eq!(actual, u64::try_from(exact).ok());
            }
        }
    }

    #[test]
    fn native_delta_is_exact_and_never_wraps_or_saturates_to_zero() {
        assert_eq!(execution_delta(100, 101), Some(1));
        assert_eq!(execution_delta(100, 100), Some(0));
        assert_eq!(execution_delta(0, u64::MAX), Some(u64::MAX));
        assert_eq!(execution_delta(101, 100), None);
        assert_eq!(execution_delta(u64::MAX, 0), None);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared crate-private order-statistic helpers for vision modules.

/// Return the median of a non-empty slice of finite `f64` values, mutating the
/// slice in place with [`slice::select_nth_unstable_by`] and [`f64::total_cmp`].
///
/// Returns `None` if `vals` is empty or contains any non-finite value.
pub(crate) fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let len = vals.len();
    let mid = len / 2;
    let (_, upper, _) = vals.select_nth_unstable_by(mid, f64::total_cmp);
    if len % 2 == 1 {
        Some(*upper)
    } else {
        let hi = *upper;
        let lo = vals[..mid].iter().copied().max_by(f64::total_cmp)?;
        Some(0.5 * (lo + hi))
    }
}

/// Linearly interpolate quantile `p` (clamped to `[0.0, 1.0]`) over a
/// non-empty slice already sorted in ascending order.
///
/// Returns `None` if `sorted` is empty or `p` is non-finite.
pub(crate) fn quantile_sorted_f64(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() || !p.is_finite() {
        return None;
    }
    let pos = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = pos - lo as f64;
    Some(sorted[lo] * (1.0 - frac) + sorted[hi] * frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_f64_handles_empty_non_finite_odd_and_even() {
        assert_eq!(median_f64(&mut []), None);
        assert_eq!(median_f64(&mut [1.0, f64::NAN, 3.0]), None);
        assert_eq!(median_f64(&mut [f64::INFINITY, 2.0]), None);
        assert_eq!(median_f64(&mut [42.0]), Some(42.0));
        assert_eq!(median_f64(&mut [9.0, 1.0, 5.0]), Some(5.0));
        assert_eq!(median_f64(&mut [10.0, 2.0, 8.0, 4.0]), Some(6.0));
    }

    #[test]
    fn quantile_sorted_f64_handles_empty_non_finite_and_boundaries() {
        assert_eq!(quantile_sorted_f64(&[], 0.5), None);
        assert_eq!(quantile_sorted_f64(&[1.0, 2.0], f64::NAN), None);
        assert_eq!(quantile_sorted_f64(&[1.0, 2.0], f64::NEG_INFINITY), None);
        assert_eq!(quantile_sorted_f64(&[7.0], 0.5), Some(7.0));
        let xs = [10.0, 20.0, 30.0, 40.0];
        assert_eq!(quantile_sorted_f64(&xs, -0.5), Some(10.0));
        assert_eq!(quantile_sorted_f64(&xs, 0.0), Some(10.0));
        assert_eq!(quantile_sorted_f64(&xs, 0.5), Some(25.0));
        assert_eq!(quantile_sorted_f64(&xs, 1.0), Some(40.0));
        assert_eq!(quantile_sorted_f64(&xs, 1.5), Some(40.0));
    }
}

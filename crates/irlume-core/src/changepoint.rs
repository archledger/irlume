// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Deterministic intra-session physical swap change-point detectors (`Module 4A-6`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! zero RNG, and zero `subtle` coupling (`ADR-0049`).
//!
//! Provides:
//! - [`HuberCusum1D`]: O(1) two-sided Huberized CUSUM with mathematical
//!   single-frame outlier immunity (`threshold_h > clip_c - slack_delta`).
//! - [`PageHinkley1D`]: deterministic Page-Hinkley cumulative deviation
//!   detector for Gate 4.6 ablation benchmarking against [`HuberCusum1D`].
//! - [`DsmBocd1D`]: strictly closed-form known-variance `DSMGaussianUnknownMean`
//!   IMQ score-matching BOCD (Altamirano, Briol & Knoblauch, ICML 2023) with
//!   zero RNG, stack-allocated run-length pruning (`K <= 32`), in-range startup
//!   baseline recentering (`|x - mu0| <= 2.5 * sigma`), smooth input saturation
//!   `10.0 * tanh((x - c_base) / 10.0)`, and startup-gated (`frames_seen >= 3`,
//!   excluding initial `L_t == frames_seen`) lag-1 confirmation.
//! - [`pose_compensated_anchor_id_dev`]: session-anchored pose-compensated
//!   identity deviation (`Channel 0`) turning mid-session identity swaps into
//!   sustained steps while suppressing smooth head-turn false alarms.
//! - [`SwapChangePointGuard`]: calibrated 4-channel intra-session swap guard
//!   enforcing the strict 4-priority [`SwapAlert`] truth table and fail-closed
//!   [`SwapAlert::ChannelAnomaly`] validation.

/// Number of covariate-invariant residual channels monitored by [`SwapChangePointGuard`].
pub const SWAP_CHANNEL_COUNT: usize = 4;

/// Maximum pruned run-length capacity tracked by [`DsmBocd1D`].
pub const DSM_BOCD_MAX_RUN_LENGTH: usize = 32;

/// Minimum allowed Huber clip parameter `c_H` for [`HuberCusum1D::new`].
const HUBER_CLIP_MIN: f64 = 2.0;

/// Maximum allowed Huber clip parameter `c_H` for [`HuberCusum1D::new`].
const HUBER_CLIP_MAX: f64 = 4.0;

/// Minimum run-length pruning capacity preserving slots `L_t in {0, 1, 2}`
/// plus at least one stationary long-run slot `L_t >= 3`.
const DSM_BOCD_MIN_RUN_LENGTH: usize = 4;

/// Maximum allowed deviation (in units of `sigma`) from `mu0` for latching
/// [`DsmBocd1D`]'s startup `baseline_anchor`.
const DSM_BASELINE_IN_RANGE_SIGMA: f64 = 2.5;

/// Smooth `tanh` saturation scale multiplier (in units of `sigma`), bounding
/// recentered residuals into `(-10 * sigma, +10 * sigma)` so extreme
/// `>= 20 sigma` swaps do not collapse IMQ score-matching weights.
const DSM_SATURATION_SCALE: f64 = 10.0;

/// Default calibrated Huber-CUSUM clip `c_H`.
const DEFAULT_CUSUM_CLIP_C: f64 = 3.0;

/// Default calibrated Huber-CUSUM deadband slack `delta`.
const DEFAULT_CUSUM_SLACK_DELTA: f64 = 0.75;

/// Default calibrated Huber-CUSUM alarm threshold `h`.
const DEFAULT_CUSUM_THRESHOLD_H: f64 = 4.0;

/// Default calibrated `DsmBocd1D` observation std `sigma`.
const DEFAULT_BOCD_SIGMA: f64 = 1.0;

/// Default calibrated `DsmBocd1D` prior mean `mu0`.
const DEFAULT_BOCD_MU0: f64 = 0.0;

/// Default calibrated `DsmBocd1D` prior std `tau0`.
const DEFAULT_BOCD_TAU0: f64 = 2.5;

/// Default calibrated `DsmBocd1D` IMQ scale `s = 2.5 * sigma`.
const DEFAULT_BOCD_IMQ_SCALE_S: f64 = 2.5;

/// Default calibrated `DsmBocd1D` generalized Bayes learning rate multiplier `omega_tilde`.
const DEFAULT_BOCD_OMEGA_TILDE: f64 = 2.0;

/// Default calibrated `DsmBocd1D` constant hazard rate `h`.
const DEFAULT_BOCD_HAZARD_H: f64 = 0.02;

/// Default calibrated `DsmBocd1D` changepoint confirmation threshold `tau_cp`.
const DEFAULT_BOCD_TAU_CP: f64 = 0.50;

/// Default Channel 1 NGF baseline (`r_1 = 0.65 - S_NGF`), calibrated on
/// matched `oulu_casia_nir` pairs (median `0.6484`, IQR `0.5797..0.7199`).
const CH1_NGF_BASELINE: f64 = 0.65;

/// Upper bound on pose norm (degrees) compensated in
/// [`pose_compensated_anchor_id_dev`].
const MAX_POSE_COMP_DEG: f64 = 25.0;

/// Default Channel 2 expected 3-DoF chi distance (`E[chi_3] = 1.596`).
const CH2_CHI3_MEAN: f64 = 1.596;

/// Default Channel 3 active-IR lock-in slope baseline (`r_3 = 0.80 - slope`).
const CH3_STROBE_SLOPE_BASELINE: f64 = 0.80;

/// Maximum accepted floating-point overshoot beyond `[-1.0, 1.0]` for unit-norm
/// cosines in [`pose_compensated_anchor_id_dev`].
const COSINE_TOLERANCE: f64 = 1e-6;

/// Numerically stable `ln(sum_i exp(vals[i]))` over a non-empty slice of finite
/// or `-inf` log-weights (requiring at least one finite value and zero `NaN`).
fn log_sum_exp(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut max_v = f64::NEG_INFINITY;
    for &v in vals {
        if v.is_nan() {
            return None;
        }
        if v > max_v {
            max_v = v;
        }
    }
    if !max_v.is_finite() {
        return None;
    }
    let mut sum = 0.0_f64;
    for &v in vals {
        sum += (v - max_v).exp();
    }
    let res = max_v + sum.ln();
    if res.is_finite() {
        Some(res)
    } else {
        None
    }
}

/// Evaluates exact closed-form IMQ score-matching quadratic terms `(a, b, d)`
/// for known-variance `DSMGaussianUnknownMean` at saturated input `x_eff`.
#[inline]
fn imq_score_matching_terms(
    x_eff: f64,
    sigma: f64,
    mu0: f64,
    imq_scale_s: f64,
) -> Option<(f64, f64, f64)> {
    let dx = x_eff - mu0;
    let s_sq = imq_scale_s * imq_scale_s;
    let inv_s_sq = 1.0 / s_sq;
    let m_sq = 1.0 / (1.0 + dx * dx * inv_s_sq);
    let m = m_sq.sqrt();
    let m_prime = -dx * inv_s_sq * (m_sq * m);

    let sigma_sq = sigma * sigma;
    let sigma_4 = sigma_sq * sigma_sq;
    let a = m_sq / sigma_4;
    let b = (m_sq * x_eff - 2.0 * sigma_sq * m * m_prime) / sigma_4;
    let d = (m_sq * x_eff * x_eff) / (2.0 * sigma_4)
        - (m_sq / sigma_sq)
        - (2.0 * m * m_prime * x_eff) / sigma_sq;

    if a.is_finite() && a >= 0.0 && b.is_finite() && d.is_finite() {
        Some((a, b, d))
    } else {
        None
    }
}

/// Evaluates exact closed-form generalized Bayesian posterior update and
/// predictive log-density `(log_pi, lam_new, eta_new)` for one run-length
/// hypothesis `(lam, eta)` given score-matching terms `(a, b, d)`.
#[inline]
fn imq_predictive_update(
    omega: f64,
    a: f64,
    b: f64,
    d: f64,
    lam: f64,
    eta: f64,
) -> Option<(f64, f64, f64)> {
    if !lam.is_finite() || lam <= 0.0 || !eta.is_finite() {
        return None;
    }
    let lam_new = lam + omega * a;
    let eta_new = eta + omega * b;
    if !lam_new.is_finite() || lam_new <= 0.0 || !eta_new.is_finite() {
        return None;
    }
    let log_pi = 0.5 * (lam / lam_new).ln()
        + 0.5 * ((eta_new * eta_new) / lam_new - (eta * eta) / lam)
        - omega * d;
    if log_pi.is_finite() {
        Some((log_pi, lam_new, eta_new))
    } else {
        None
    }
}

/// O(1) two-sided Huberized CUSUM change-point detector.
///
/// Clips each standardized residual via `psi_H(z) = z.clamp(-clip_c, clip_c)`
/// and maintains symmetric upper/lower cumulative sums:
/// `s_pos = max(0.0, s_pos + psi_H(z) - slack_delta)` and
/// `s_neg = max(0.0, s_neg - psi_H(z) - slack_delta)`.
///
/// Construction enforces `threshold_h > clip_c - slack_delta`, guaranteeing
/// mathematically that no single-frame outlier (even `+-1e6 sigma`) can fire
/// an alarm from `s_pos = s_neg = 0.0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HuberCusum1D {
    clip_c: f64,
    slack_delta: f64,
    threshold_h: f64,
    s_pos: f64,
    s_neg: f64,
}

impl HuberCusum1D {
    /// Constructs a validated two-sided Huberized CUSUM detector.
    ///
    /// Requires finite parameters satisfying `clip_c in [2.0, 4.0]`,
    /// `0.0 < slack_delta < clip_c`, and `threshold_h > clip_c - slack_delta`
    /// (guaranteeing mathematical single-frame outlier immunity).
    /// Returns `None` on any invalid or non-finite parameter.
    #[must_use]
    pub fn new(clip_c: f64, slack_delta: f64, threshold_h: f64) -> Option<Self> {
        if !clip_c.is_finite() || !slack_delta.is_finite() || !threshold_h.is_finite() {
            return None;
        }
        if !(HUBER_CLIP_MIN..=HUBER_CLIP_MAX).contains(&clip_c) {
            return None;
        }
        if slack_delta <= 0.0 || slack_delta >= clip_c {
            return None;
        }
        let max_single_step = clip_c - slack_delta;
        if !max_single_step.is_finite() || threshold_h <= max_single_step || threshold_h <= 0.0 {
            return None;
        }
        Some(Self {
            clip_c,
            slack_delta,
            threshold_h,
            s_pos: 0.0,
            s_neg: 0.0,
        })
    }

    /// Constructs the Spec Section 7.3 calibrated default (`c_H = 3.0`,
    /// `delta = 0.75`, `h = 4.0`) without fallible unwrapping.
    #[inline]
    const fn default_calibrated() -> Self {
        Self {
            clip_c: DEFAULT_CUSUM_CLIP_C,
            slack_delta: DEFAULT_CUSUM_SLACK_DELTA,
            threshold_h: DEFAULT_CUSUM_THRESHOLD_H,
            s_pos: 0.0,
            s_neg: 0.0,
        }
    }

    /// Resets both cumulative sums to zero.
    pub fn reset(&mut self) {
        self.s_pos = 0.0;
        self.s_neg = 0.0;
    }

    /// Updates both one-sided Huberized cumulative sums with standardized
    /// residual `z` and returns `Some((max(s_pos, s_neg), alarmed))`.
    ///
    /// Returns `None` without mutating state if `z` is non-finite or on
    /// numeric overflow.
    #[must_use]
    pub fn update(&mut self, z: f64) -> Option<(f64, bool)> {
        if !z.is_finite() {
            return None;
        }
        let psi = z.clamp(-self.clip_c, self.clip_c);
        let next_pos = (self.s_pos + psi - self.slack_delta).max(0.0);
        let next_neg = (self.s_neg - psi - self.slack_delta).max(0.0);
        if !next_pos.is_finite() || !next_neg.is_finite() {
            return None;
        }
        self.s_pos = next_pos;
        self.s_neg = next_neg;
        let stat = next_pos.max(next_neg);
        Some((stat, stat >= self.threshold_h))
    }

    /// Updates the upper-sided positive-shift statistic `s_pos` for
    /// positive-oriented swap residual channels inside [`SwapChangePointGuard`].
    ///
    /// Uses the exact same Huberized increment `s_pos = max(0, s_pos + psi_H(z) - delta)`
    /// while avoiding false alarms from better-than-baseline negative residuals
    /// (e.g. motionless `d_M^2 = 0.0`, high `NGF = 0.90`, or compensated head turns).
    #[must_use]
    fn update_upper(&mut self, z: f64) -> Option<(f64, bool)> {
        if !z.is_finite() {
            return None;
        }
        let psi = z.clamp(-self.clip_c, self.clip_c);
        let next_pos = (self.s_pos + psi - self.slack_delta).max(0.0);
        if !next_pos.is_finite() {
            return None;
        }
        self.s_pos = next_pos;
        self.s_neg = 0.0;
        Some((next_pos, next_pos >= self.threshold_h))
    }
}

/// Deterministic Page-Hinkley 1D detector for Gate 4.6 ablation comparison
/// against [`HuberCusum1D`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageHinkley1D {
    delta: f64,
    lambda_h: f64,
    count: u64,
    mean: f64,
    cum_sum: f64,
    min_cum_sum: f64,
}

impl PageHinkley1D {
    /// Constructs a validated deterministic Page-Hinkley 1D detector.
    ///
    /// Requires finite strictly positive `delta > 0.0` (drift tolerance) and
    /// `lambda_h > 0.0` (detection threshold). Returns `None` otherwise.
    #[must_use]
    pub fn new(delta: f64, lambda_h: f64) -> Option<Self> {
        if !delta.is_finite() || !lambda_h.is_finite() || delta <= 0.0 || lambda_h <= 0.0 {
            return None;
        }
        Some(Self {
            delta,
            lambda_h,
            count: 0,
            mean: 0.0,
            cum_sum: 0.0,
            min_cum_sum: 0.0,
        })
    }

    /// Resets sequential state to zero samples.
    pub fn reset(&mut self) {
        self.count = 0;
        self.mean = 0.0;
        self.cum_sum = 0.0;
        self.min_cum_sum = 0.0;
    }

    /// Updates the Page-Hinkley cumulative deviation statistic with `z`,
    /// returning `Some((cum_sum - min_cum_sum, alarmed))`.
    ///
    /// Returns `None` without mutating state on non-finite input or overflow.
    #[must_use]
    pub fn update(&mut self, z: f64) -> Option<(f64, bool)> {
        if !z.is_finite() {
            return None;
        }
        let next_count = self.count.checked_add(1)?;
        let next_mean = self.mean + (z - self.mean) / (next_count as f64);
        let next_cum_sum = self.cum_sum + (z - next_mean - self.delta);
        let next_min = if next_count == 1 {
            next_cum_sum
        } else {
            self.min_cum_sum.min(next_cum_sum)
        };
        let stat = next_cum_sum - next_min;
        if !next_mean.is_finite()
            || !next_cum_sum.is_finite()
            || !next_min.is_finite()
            || !stat.is_finite()
        {
            return None;
        }
        self.count = next_count;
        self.mean = next_mean;
        self.cum_sum = next_cum_sum;
        self.min_cum_sum = next_min;
        Some((stat, stat >= self.lambda_h))
    }
}

/// Deterministic closed-form known-variance `DSMGaussianUnknownMean` D_m-BOCD
/// (Altamirano, Briol & Knoblauch, ICML 2023) with IMQ bounded-influence weight,
/// in-range startup baseline recentering, `10.0 * tanh((x - c_base) / 10.0)`
/// input saturation, stack-allocated pruned run lengths `K <= 32`, ZERO RNG,
/// and startup-gated (`frames_seen >= 3`, excluding initial `L_t == frames_seen`)
/// lag-1 confirmation.
#[derive(Clone, Debug, PartialEq)]
pub struct DsmBocd1D {
    sigma: f64,
    mu0: f64,
    tau0_sq: f64,
    imq_scale_s: f64,
    omega: f64,
    hazard_h: f64,
    tau_cp: f64,
    max_k: usize,
    log_weights: [f64; DSM_BOCD_MAX_RUN_LENGTH],
    precisions: [f64; DSM_BOCD_MAX_RUN_LENGTH],
    nat_means: [f64; DSM_BOCD_MAX_RUN_LENGTH],
    active_len: usize,
    frames_seen: u32,
    baseline_anchor: Option<f64>,
    prev_short_above: bool,
}

impl DsmBocd1D {
    /// Constructs a validated closed-form known-variance `DSMGaussianUnknownMean`
    /// BOCD detector.
    ///
    /// Requires finite parameters with `sigma > 0.0` (and finite positive `sigma^4`),
    /// `tau0 > 0.0`, `imq_scale_s > 0.0`, `omega_tilde > 0.0`,
    /// `hazard_h in (0.0, 1.0)`, `tau_cp in (0.0, 1.0)`, and
    /// `max_k in 4..=DSM_BOCD_MAX_RUN_LENGTH` (reserving slots `L_t in {0, 1, 2}`
    /// plus at least one stationary long-run slot `L_t >= 3`). Returns `None`
    /// otherwise.
    #[expect(
        clippy::too_many_arguments,
        reason = "exact Phase 4 Spec Section 7.4 DsmBocd1D::new public signature"
    )]
    #[must_use]
    pub fn new(
        sigma: f64,
        mu0: f64,
        tau0: f64,
        imq_scale_s: f64,
        omega_tilde: f64,
        hazard_h: f64,
        tau_cp: f64,
        max_k: usize,
    ) -> Option<Self> {
        if !sigma.is_finite()
            || !mu0.is_finite()
            || !tau0.is_finite()
            || !imq_scale_s.is_finite()
            || !omega_tilde.is_finite()
            || !hazard_h.is_finite()
            || !tau_cp.is_finite()
        {
            return None;
        }
        if sigma <= 0.0 || tau0 <= 0.0 || imq_scale_s <= 0.0 || omega_tilde <= 0.0 {
            return None;
        }
        if hazard_h <= 0.0 || hazard_h >= 1.0 || tau_cp <= 0.0 || tau_cp >= 1.0 {
            return None;
        }
        if !(DSM_BOCD_MIN_RUN_LENGTH..=DSM_BOCD_MAX_RUN_LENGTH).contains(&max_k) {
            return None;
        }
        let sigma_sq = sigma * sigma;
        let sigma_4 = sigma_sq * sigma_sq;
        let tau0_sq = tau0 * tau0;
        let s_sq = imq_scale_s * imq_scale_s;
        let sat_scale = DSM_SATURATION_SCALE * sigma;
        let omega = omega_tilde * sigma_sq;
        let prior_prec = 1.0 / tau0_sq;
        if !sigma_sq.is_finite()
            || sigma_sq <= 0.0
            || !sigma_4.is_finite()
            || sigma_4 <= 0.0
            || !tau0_sq.is_finite()
            || tau0_sq <= 0.0
            || !s_sq.is_finite()
            || s_sq <= 0.0
            || !sat_scale.is_finite()
            || sat_scale <= 0.0
            || !omega.is_finite()
            || omega <= 0.0
            || !prior_prec.is_finite()
            || prior_prec <= 0.0
            || !hazard_h.ln().is_finite()
            || !(1.0 - hazard_h).ln().is_finite()
        {
            return None;
        }

        // Internal natural means `nat_means` are maintained in shifted
        // coordinates `theta_tilde = theta - mu0` (prior mean 0.0), avoiding
        // catastrophic cancellation at large `|mu0|` while remaining bit-exact
        // identical at `mu0 == 0.0`.
        let mut precisions = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        precisions[0] = prior_prec;

        Some(Self {
            sigma,
            mu0,
            tau0_sq,
            imq_scale_s,
            omega,
            hazard_h,
            tau_cp,
            max_k,
            log_weights: [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH],
            precisions,
            nat_means: [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH],
            active_len: 1,
            frames_seen: 0,
            baseline_anchor: None,
            prev_short_above: false,
        })
    }

    /// Constructs the Spec Section 7.3 calibrated default without fallible unwrapping.
    fn default_calibrated() -> Self {
        let tau0_sq = DEFAULT_BOCD_TAU0 * DEFAULT_BOCD_TAU0;
        let mut precisions = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        precisions[0] = 1.0 / tau0_sq;
        Self {
            sigma: DEFAULT_BOCD_SIGMA,
            mu0: DEFAULT_BOCD_MU0,
            tau0_sq,
            imq_scale_s: DEFAULT_BOCD_IMQ_SCALE_S,
            omega: DEFAULT_BOCD_OMEGA_TILDE * DEFAULT_BOCD_SIGMA * DEFAULT_BOCD_SIGMA,
            hazard_h: DEFAULT_BOCD_HAZARD_H,
            tau_cp: DEFAULT_BOCD_TAU_CP,
            max_k: DSM_BOCD_MAX_RUN_LENGTH,
            log_weights: [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH],
            precisions,
            nat_means: [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH],
            active_len: 1,
            frames_seen: 0,
            baseline_anchor: None,
            prev_short_above: false,
        }
    }

    /// Resets posterior run-length weights, startup anchor, and lag-1 gate state.
    pub fn reset(&mut self) {
        self.log_weights = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        self.precisions = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        self.nat_means = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        self.precisions[0] = 1.0 / self.tau0_sq;
        self.active_len = 1;
        self.frames_seen = 0;
        self.baseline_anchor = None;
        self.prev_short_above = false;
    }

    /// Updates the run-length posterior with finite observation `x` and returns
    /// `Some((p_lag1, p_short, confirmed_cp))`.
    ///
    /// Returns `None` without mutating state if `x` is non-finite or on numeric
    /// failure.
    #[must_use]
    pub fn update(&mut self, x: f64) -> Option<(f64, f64, bool)> {
        if !x.is_finite() {
            return None;
        }

        let next_frames_seen = self.frames_seen.saturating_add(1);
        let next_anchor = match self.baseline_anchor {
            Some(anchor) => Some(anchor),
            None => {
                let d0 = x - self.mu0;
                if d0.is_finite() && d0.abs() <= DSM_BASELINE_IN_RANGE_SIGMA * self.sigma {
                    Some(x)
                } else {
                    None
                }
            }
        };
        let c_base = next_anchor.unwrap_or(self.mu0);
        let sat_scale = DSM_SATURATION_SCALE * self.sigma;
        let diff = x - c_base;
        let u = if diff.is_finite() {
            sat_scale * (diff / sat_scale).tanh()
        } else {
            sat_scale * x.signum()
        };
        if !u.is_finite() {
            return None;
        }

        // Evaluate closed-form IMQ score-matching in shifted coordinates
        // `u = x_eff - mu0` (prior mean 0.0) for exact shift invariance.
        let (a, b, d) = imq_score_matching_terms(u, self.sigma, 0.0, self.imq_scale_s)?;

        const MAX_CAND: usize = DSM_BOCD_MAX_RUN_LENGTH + 1;
        let prev_len = self.active_len.min(self.max_k).min(DSM_BOCD_MAX_RUN_LENGTH);
        if prev_len == 0 {
            return None;
        }

        let mut cand_lw = [f64::NEG_INFINITY; MAX_CAND];
        let mut cand_prec = [0.0_f64; MAX_CAND];
        let mut cand_nat = [0.0_f64; MAX_CAND];
        let mut joint_logs = [f64::NEG_INFINITY; DSM_BOCD_MAX_RUN_LENGTH];

        let log_1_minus_h = (1.0 - self.hazard_h).ln();
        let log_h = self.hazard_h.ln();

        // Slot invariant by induction:
        // - prev slot 0 (L = 0) grows to cand slot 1 (L = 1)
        // - prev slot 1 (L = 1) grows to cand slot 2 (L = 2)
        // - prev slots >= 2 (L >= 2) grow to cand slots >= 3 (L >= 3)
        for i in 0..prev_len {
            let (log_pi, lam_new, eta_new) =
                imq_predictive_update(self.omega, a, b, d, self.precisions[i], self.nat_means[i])?;
            let jl = self.log_weights[i] + log_pi;
            if !jl.is_finite() {
                return None;
            }
            joint_logs[i] = jl;
            cand_lw[i + 1] = jl + log_1_minus_h;
            cand_prec[i + 1] = lam_new;
            cand_nat[i + 1] = eta_new;
        }

        // Fresh changepoint hypothesis at slot 0 (L_t = 0) in shifted coordinates (prior mean 0.0).
        let log_evidence = log_sum_exp(&joint_logs[..prev_len])?;
        cand_lw[0] = log_evidence + log_h;
        cand_prec[0] = 1.0 / self.tau0_sq;
        cand_nat[0] = 0.0;
        let cand_len = prev_len + 1;

        let log_z = log_sum_exp(&cand_lw[..cand_len])?;
        for lw in &mut cand_lw[..cand_len] {
            *lw -= log_z;
        }

        let mut next_lw = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        let mut next_prec = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        let mut next_nat = [0.0_f64; DSM_BOCD_MAX_RUN_LENGTH];
        let next_len: usize;

        if cand_len <= self.max_k {
            next_len = cand_len;
            next_lw[..next_len].copy_from_slice(&cand_lw[..next_len]);
            next_prec[..next_len].copy_from_slice(&cand_prec[..next_len]);
            next_nat[..next_len].copy_from_slice(&cand_nat[..next_len]);
        } else {
            // Preserve slots 0, 1, 2 (L_t = 0, 1, 2) unconditionally; retain
            // top `max_k - 3` tail hypotheses by posterior log-weight.
            next_len = self.max_k;
            next_lw[..3].copy_from_slice(&cand_lw[..3]);
            next_prec[..3].copy_from_slice(&cand_prec[..3]);
            next_nat[..3].copy_from_slice(&cand_nat[..3]);

            let tail_len = cand_len - 3;
            let mut tail_idx = [0usize; MAX_CAND];
            for (slot, idx) in tail_idx.iter_mut().take(tail_len).enumerate() {
                *idx = slot + 3;
            }
            tail_idx[..tail_len].sort_by(|&ia, &ib| {
                cand_lw[ib]
                    .total_cmp(&cand_lw[ia])
                    .then_with(|| ia.cmp(&ib))
            });

            let keep_tail = next_len - 3;
            for j in 0..keep_tail {
                let src = tail_idx[j];
                next_lw[3 + j] = cand_lw[src];
                next_prec[3 + j] = cand_prec[src];
                next_nat[3 + j] = cand_nat[src];
            }

            let log_z_pruned = log_sum_exp(&next_lw[..next_len])?;
            for lw in &mut next_lw[..next_len] {
                *lw -= log_z_pruned;
            }
        }

        // Exclude the initial no-changepoint run length L_t == frames_seen.
        let p1 = if next_frames_seen > 1 && next_len > 1 {
            next_lw[1].exp()
        } else {
            0.0
        };
        let p_lag1 = if next_frames_seen > 2 && next_len > 2 {
            next_lw[2].exp()
        } else {
            0.0
        };
        let p_short = (p1 + p_lag1).min(1.0);
        if !p1.is_finite() || !p_lag1.is_finite() || !p_short.is_finite() {
            return None;
        }

        let confirmed = next_frames_seen >= 3
            && (p_lag1 >= self.tau_cp || (self.prev_short_above && p_short >= self.tau_cp));
        let next_prev_short_above = if next_frames_seen >= 2 {
            p_short >= self.tau_cp
        } else {
            self.prev_short_above
        };

        self.log_weights = next_lw;
        self.precisions = next_prec;
        self.nat_means = next_nat;
        self.active_len = next_len;
        self.frames_seen = next_frames_seen;
        self.baseline_anchor = next_anchor;
        self.prev_short_above = next_prev_short_above;

        Some((p_lag1, p_short, confirmed))
    }

    /// Conditional posterior mean shift `E[theta_tilde | L_t in start..end]`
    /// relative to the anchored baseline `c_base`, using log-sum-exp weight
    /// normalization so extreme shifts never underflow.
    fn posterior_mean_shift_range(&self, start: usize, end: usize) -> f64 {
        let hi = end.min(self.active_len);
        if start >= hi {
            return 0.0;
        }
        let mut max_lw = f64::NEG_INFINITY;
        for slot in start..hi {
            if self.precisions[slot] > 0.0 && self.log_weights[slot].is_finite() {
                max_lw = max_lw.max(self.log_weights[slot]);
            }
        }
        if !max_lw.is_finite() {
            return 0.0;
        }
        let mut w_sum = 0.0_f64;
        let mut m_sum = 0.0_f64;
        for slot in start..hi {
            if self.precisions[slot] > 0.0 && self.log_weights[slot].is_finite() {
                let w = (self.log_weights[slot] - max_lw).exp();
                let mean = self.nat_means[slot] / self.precisions[slot];
                if w.is_finite() && mean.is_finite() {
                    w_sum += w;
                    m_sum += w * mean;
                }
            }
        }
        if w_sum > 0.0 {
            m_sum / w_sum
        } else {
            0.0
        }
    }

    /// Posterior-weighted mean shift of the short post-changepoint runs
    /// (`L_t in {1, 2}`) relative to the anchored baseline `c_base`.
    fn short_run_posterior_mean_shift(&self) -> f64 {
        self.posterior_mean_shift_range(1, 3)
    }

    /// Posterior-weighted mean shift of the pre-changepoint long runs
    /// (`L_t >= 3`) relative to the anchored baseline `c_base`.
    fn long_run_posterior_mean_shift(&self) -> f64 {
        self.posterior_mean_shift_range(3, self.active_len)
    }
}

/// Per-frame multi-channel residual observation fed into [`SwapChangePointGuard::observe`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwapObservation {
    /// Session-anchored pose-compensated identity deviation
    /// `max(0.0, (1.0 - <e_t, e_0>) - beta_pose * ||pose_t - pose_0||_2)`.
    pub pose_comp_anchor_id_dev: Option<f64>,
    /// Cross-spectral RGB-NIR squared NGF consistency in `[0.0, 1.0]`.
    pub cross_spectral_ngf: Option<f64>,
    /// Kalman tracker Mahalanobis squared distance `d_M^2 >= 0.0`.
    pub tracker_mahalanobis_sq: Option<f64>,
    /// Whether the Kalman tracker emitted a coherent 2-frame `TrackSwapReset`.
    pub tracker_swap_reset: bool,
    /// Active-IR lock-in `strobe_cov_slope` when strobe burst is present.
    pub strobe_cov_slope: Option<f64>,
}

/// Intra-session physical swap alert level emitted by [`SwapChangePointGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapAlert {
    /// All observed channels remain consistent with the session baseline.
    Stationary,
    /// Single-channel alarm from a single detector without dual or multi-channel confirmation.
    SuspectedSingleChannel,
    /// Confirmed mid-session swap requiring intra-session accumulator reset.
    ConfirmedSwapResetRequired,
    /// Fail-closed anomaly due to non-finite or out-of-range channel observation.
    ChannelAnomaly,
}

impl SwapAlert {
    /// Compact `ADR-0008`-clean telemetry tag for shadow logging.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Stationary => "stat",
            Self::SuspectedSingleChannel => "susp",
            Self::ConfirmedSwapResetRequired => "swap_cfm",
            Self::ChannelAnomaly => "anom",
        }
    }
}

/// Output summary emitted on every [`SwapChangePointGuard::observe`] step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SwapGuardOutput {
    /// Classified swap alert level following the strict 4-priority truth table.
    pub alert: SwapAlert,
    /// Maximum Huber-CUSUM statistic across updated channels on this step.
    pub max_cusum_stat: f64,
    /// 4-bit channel bitmask of Huber-CUSUM alarms (`1 << c` for channel `c`).
    pub cusum_alarm_mask: u8,
    /// Maximum lag-1 `DsmBocd1D` changepoint probability `P(L_t = 2)` across updated channels.
    pub max_bocd_lag1_prob: f64,
    /// 4-bit channel bitmask of `DsmBocd1D` lag-1 confirmations (`1 << c` for channel `c`).
    pub bocd_alarm_mask: u8,
}

/// Pure priority 2..4 classifier implementing the Spec Section 7.3 truth table
/// over all `2 * 16 * 16 = 512` `(tracker_swap_reset, cusum_mask, bocd_mask)`
/// combinations.
#[inline]
const fn classify_swap_alert(tracker_swap_reset: bool, cusum_mask: u8, bocd_mask: u8) -> SwapAlert {
    let cm = cusum_mask & 0x0F;
    let bm = bocd_mask & 0x0F;
    let any_channels = cm | bm | (if tracker_swap_reset { 1u8 << 2 } else { 0 });
    if any_channels.count_ones() >= 2 || (cm & bm) != 0 {
        SwapAlert::ConfirmedSwapResetRequired
    } else if any_channels != 0 {
        SwapAlert::SuspectedSingleChannel
    } else {
        SwapAlert::Stationary
    }
}

/// Four-channel intra-session mid-session physical swap change-point guard.
///
/// Monitors four positive-oriented swap-degradation channels:
/// - Channel 0: session-anchored pose-compensated identity deviation (`mu = 0.05, sigma = 0.04`)
/// - Channel 1: cross-spectral squared NGF drop `0.65 - S_NGF` (`mu = 0.0, sigma = 0.10`)
/// - Channel 2: Kalman Mahalanobis innovation `sqrt(d_M^2) - 1.596` (`mu = 0.0, sigma = 0.673`)
/// - Channel 3: active-IR lock-in slope drop `0.80 - slope` (`mu = 0.0, sigma = 0.12`)
///
/// Each active channel updates an upper-sided swap-degradation [`HuberCusum1D`]
/// (`S_t^+`, preventing false alarms from motionless `d_M^2 = 0.0` or high
/// `NGF = 0.90` live observations while keeping standalone [`HuberCusum1D::update`]
/// strictly two-sided) alongside a baseline-anchored closed-form [`DsmBocd1D`].
#[derive(Clone, Debug, PartialEq)]
pub struct SwapChangePointGuard {
    channel_means: [f64; SWAP_CHANNEL_COUNT],
    channel_stds: [f64; SWAP_CHANNEL_COUNT],
    cusum: [HuberCusum1D; SWAP_CHANNEL_COUNT],
    bocd: [DsmBocd1D; SWAP_CHANNEL_COUNT],
    frames_seen: u32,
}

impl Default for SwapChangePointGuard {
    fn default() -> Self {
        Self::default_calibrated()
    }
}

impl SwapChangePointGuard {
    /// Constructs a calibrated four-channel swap guard using Spec Section 7.3
    /// channel `(mu, sigma)` and detector defaults.
    #[must_use]
    pub fn default_calibrated() -> Self {
        let cusum = HuberCusum1D::default_calibrated();
        let bocd = DsmBocd1D::default_calibrated();
        Self {
            channel_means: [0.05, 0.0, 0.0, 0.0],
            channel_stds: [0.04, 0.10, 0.673, 0.12],
            cusum: [cusum; SWAP_CHANNEL_COUNT],
            bocd: [bocd.clone(), bocd.clone(), bocd.clone(), bocd],
            frames_seen: 0,
        }
    }

    /// Resets all four channel detectors and frame counters to fresh session state.
    pub fn reset(&mut self) {
        for c in 0..SWAP_CHANNEL_COUNT {
            self.cusum[c].reset();
            self.bocd[c].reset();
        }
        self.frames_seen = 0;
    }

    /// Validates all four optional channels and computes standardized residuals
    /// `z_c = (r_c - mu_c) / sigma_c` without mutating internal state.
    ///
    /// Returns `None` if any supplied value is non-finite, out of physical
    /// domain (`pose_comp_anchor_id_dev < 0.0`, `cross_spectral_ngf` outside
    /// `[0.0, 1.0]`, `tracker_mahalanobis_sq < 0.0`), or produces a non-finite
    /// standardized residual.
    fn validate_and_standardize(
        &self,
        obs: SwapObservation,
    ) -> Option<[Option<f64>; SWAP_CHANNEL_COUNT]> {
        let z0 = match obs.pose_comp_anchor_id_dev {
            Some(v) => {
                if !v.is_finite() || v < 0.0 {
                    return None;
                }
                let z = (v - self.channel_means[0]) / self.channel_stds[0];
                if !z.is_finite() {
                    return None;
                }
                Some(z)
            }
            None => None,
        };

        let z1 = match obs.cross_spectral_ngf {
            Some(ngf) => {
                if !ngf.is_finite() || !(0.0..=1.0).contains(&ngf) {
                    return None;
                }
                let r = CH1_NGF_BASELINE - ngf;
                let z = (r - self.channel_means[1]) / self.channel_stds[1];
                if !z.is_finite() {
                    return None;
                }
                Some(z)
            }
            None => None,
        };

        let z2 = match obs.tracker_mahalanobis_sq {
            Some(d2) => {
                if !d2.is_finite() || d2 < 0.0 {
                    return None;
                }
                let r = d2.sqrt() - CH2_CHI3_MEAN;
                let z = (r - self.channel_means[2]) / self.channel_stds[2];
                if !z.is_finite() {
                    return None;
                }
                Some(z)
            }
            None => None,
        };

        let z3 = match obs.strobe_cov_slope {
            Some(slope) => {
                if !slope.is_finite() {
                    return None;
                }
                let r = CH3_STROBE_SLOPE_BASELINE - slope;
                let z = (r - self.channel_means[3]) / self.channel_stds[3];
                if !z.is_finite() {
                    return None;
                }
                Some(z)
            }
            None => None,
        };

        Some([z0, z1, z2, z3])
    }

    /// Observes one frame of optional residual channels and emits a [`SwapGuardOutput`].
    ///
    /// Enforces Priority 1 fail-closed validation (`SwapAlert::ChannelAnomaly`)
    /// strictly before mutating any detector state, treats an all-`None`
    /// observation with `tracker_swap_reset == false` as a bit-exact neutral
    /// no-op returning [`SwapAlert::Stationary`], and classifies valid steps
    /// via the exact 512-state truth table.
    #[must_use]
    pub fn observe(&mut self, obs: SwapObservation) -> SwapGuardOutput {
        let anomaly = SwapGuardOutput {
            alert: SwapAlert::ChannelAnomaly,
            max_cusum_stat: 0.0,
            cusum_alarm_mask: 0,
            max_bocd_lag1_prob: 0.0,
            bocd_alarm_mask: 0,
        };

        let Some(z_channels) = self.validate_and_standardize(obs) else {
            return anomaly;
        };

        let any_channel = z_channels.iter().any(Option::is_some);
        if !any_channel && !obs.tracker_swap_reset {
            return SwapGuardOutput {
                alert: SwapAlert::Stationary,
                max_cusum_stat: 0.0,
                cusum_alarm_mask: 0,
                max_bocd_lag1_prob: 0.0,
                bocd_alarm_mask: 0,
            };
        }

        // Stage updates on local copies so any unexpected numeric failure
        // leaves all channel detectors atomically unmutated.
        let mut next_cusum = self.cusum;
        let mut next_bocd = self.bocd.clone();
        let mut max_cusum_stat = 0.0_f64;
        let mut cusum_alarm_mask = 0u8;
        let mut max_bocd_lag1_prob = 0.0_f64;
        let mut bocd_alarm_mask = 0u8;

        for (c, &maybe_z) in z_channels.iter().enumerate() {
            if let Some(z) = maybe_z {
                let Some((c_stat, c_alarm)) = next_cusum[c].update_upper(z) else {
                    return anomaly;
                };
                let Some((p_lag1, _p_short, b_alarm)) = next_bocd[c].update(z) else {
                    return anomaly;
                };
                if c_stat > max_cusum_stat {
                    max_cusum_stat = c_stat;
                }
                if c_alarm {
                    cusum_alarm_mask |= 1u8 << c;
                }
                if p_lag1 > max_bocd_lag1_prob {
                    max_bocd_lag1_prob = p_lag1;
                }
                // Gate two-sided BOCD confirmations on positive degradation
                // direction: worse than calibrated baseline (`z > 0`), upward
                // relative to the session anchor (`short_shift > 0`), and
                // strictly higher than the pre-changepoint long-run posterior
                // mean (`short_shift > long_shift`) so both direct benign live
                // improvements and multi-step up-then-down recoveries stay quiet.
                let short_shift = next_bocd[c].short_run_posterior_mean_shift();
                let long_shift = next_bocd[c].long_run_posterior_mean_shift();
                if b_alarm && z > 0.0 && short_shift > 0.0 && short_shift > long_shift {
                    bocd_alarm_mask |= 1u8 << c;
                }
            }
        }

        self.cusum = next_cusum;
        self.bocd = next_bocd;
        self.frames_seen = self.frames_seen.saturating_add(1);

        let alert = classify_swap_alert(obs.tracker_swap_reset, cusum_alarm_mask, bocd_alarm_mask);
        SwapGuardOutput {
            alert,
            max_cusum_stat,
            cusum_alarm_mask,
            max_bocd_lag1_prob,
            bocd_alarm_mask,
        }
    }
}

/// Computes session-anchored pose-compensated identity deviation
/// `max(0.0, (1.0 - anchor_cosine) - beta_pose * hypot3(dyaw, dpitch, droll))`.
///
/// Anchoring to the first valid session frame `(e_0, pose_0)` turns mid-session
/// identity swaps into sustained positive steps while compensating natural head
/// turns (`beta_pose_per_deg = 0.0113` per Wu et al. 2022).
///
/// Returns `None` if any input is non-finite, `anchor_cosine` lies outside
/// `[-1.0 - 1e-6, 1.0 + 1e-6]`, `beta_pose_per_deg < 0.0`, or pose-norm
/// scaling overflows.
#[must_use]
pub fn pose_compensated_anchor_id_dev(
    anchor_cosine: f64,
    delta_yaw_from_anchor_deg: f64,
    delta_pitch_from_anchor_deg: f64,
    delta_roll_from_anchor_deg: f64,
    beta_pose_per_deg: f64,
) -> Option<f64> {
    if !anchor_cosine.is_finite()
        || !delta_yaw_from_anchor_deg.is_finite()
        || !delta_pitch_from_anchor_deg.is_finite()
        || !delta_roll_from_anchor_deg.is_finite()
        || !beta_pose_per_deg.is_finite()
    {
        return None;
    }
    if !((-1.0 - COSINE_TOLERANCE)..=(1.0 + COSINE_TOLERANCE)).contains(&anchor_cosine) {
        return None;
    }
    if beta_pose_per_deg < 0.0 {
        return None;
    }
    let cos_clamped = anchor_cosine.clamp(-1.0, 1.0);
    let pose_norm = delta_yaw_from_anchor_deg
        .hypot(delta_pitch_from_anchor_deg)
        .hypot(delta_roll_from_anchor_deg);
    let comp = beta_pose_per_deg * pose_norm.min(MAX_POSE_COMP_DEG);
    if !pose_norm.is_finite() || !comp.is_finite() {
        return None;
    }
    let dev = ((1.0 - cos_clamped) - comp).max(0.0);
    if dev.is_finite() {
        Some(dev)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_bocd() -> DsmBocd1D {
        DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.50, DSM_BOCD_MAX_RUN_LENGTH)
            .expect("default calibrated DsmBocd1D parameters must be valid")
    }

    #[test]
    fn huber_cusum_enforces_single_frame_outlier_immunity_and_2frame_swap_detection() {
        // Constructor validation: clip_c in [2.0, 4.0], 0 < slack_delta < clip_c,
        // threshold_h > clip_c - slack_delta.
        assert!(HuberCusum1D::new(1.99, 0.75, 4.0).is_none());
        assert!(HuberCusum1D::new(4.01, 0.75, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, 0.0, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, -0.5, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, 3.0, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, 0.75, 2.25).is_none());
        assert!(HuberCusum1D::new(3.0, 0.75, 2.0).is_none());
        assert!(HuberCusum1D::new(f64::NAN, 0.75, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, f64::INFINITY, 4.0).is_none());
        assert!(HuberCusum1D::new(3.0, 0.75, f64::NAN).is_none());

        // Boundary clip_c values inside [2.0, 4.0] must succeed.
        assert!(HuberCusum1D::new(2.0, 0.5, 2.0).is_some());
        assert!(HuberCusum1D::new(4.0, 0.5, 4.0).is_some());

        // Single +1e6 and -1e6 glitches from S = 0: mathematically immune (2.25 < 4.0).
        let mut cusum = HuberCusum1D::new(3.0, 0.75, 4.0).expect("valid HuberCusum1D");
        let (stat_pos, alarm_pos) = cusum.update(1.0e6).expect("finite positive glitch");
        assert!(!alarm_pos);
        assert!((stat_pos - 2.25).abs() < 1e-12, "got {stat_pos}");

        cusum.reset();
        let (stat_neg, alarm_neg) = cusum.update(-1.0e6).expect("finite negative glitch");
        assert!(!alarm_neg);
        assert!((stat_neg - 2.25).abs() < 1e-12, "got {stat_neg}");

        // Non-finite input returns None without mutating state.
        let snapshot = cusum;
        assert!(cusum.update(f64::NAN).is_none());
        assert!(cusum.update(f64::INFINITY).is_none());
        assert!(cusum.update(f64::NEG_INFINITY).is_none());
        assert_eq!(cusum, snapshot);

        // Two consecutive +4.0 shifted frames trigger on frame 2 (4.50 >= 4.0).
        cusum.reset();
        let (s1, a1) = cusum.update(4.0).expect("shift frame 1");
        assert!(!a1);
        assert!((s1 - 2.25).abs() < 1e-12);
        let (s2, a2) = cusum.update(4.0).expect("shift frame 2");
        assert!(a2);
        assert!((s2 - 4.50).abs() < 1e-12);

        // Symmetric negative shift also triggers on frame 2.
        cusum.reset();
        let (_, na1) = cusum.update(-4.0).expect("neg shift frame 1");
        let (ns2, na2) = cusum.update(-4.0).expect("neg shift frame 2");
        assert!(!na1);
        assert!(na2);
        assert!((ns2 - 4.50).abs() < 1e-12);

        // PageHinkley1D validation, determinism, non-finite immunity, and sustained shift detection.
        assert!(PageHinkley1D::new(0.0, 4.0).is_none());
        assert!(PageHinkley1D::new(-0.1, 4.0).is_none());
        assert!(PageHinkley1D::new(0.5, 0.0).is_none());
        assert!(PageHinkley1D::new(0.5, -1.0).is_none());
        assert!(PageHinkley1D::new(f64::NAN, 4.0).is_none());
        assert!(PageHinkley1D::new(0.5, f64::INFINITY).is_none());

        let mut ph = PageHinkley1D::new(0.5, 4.0).expect("valid PageHinkley1D");
        for _ in 0..5 {
            let (stat, alarmed) = ph.update(0.0).expect("clean zero");
            assert!(!alarmed);
            assert!(stat.abs() < 1e-12);
        }
        let ph_snap = ph;
        assert!(ph.update(f64::NAN).is_none());
        assert!(ph.update(f64::INFINITY).is_none());
        assert_eq!(ph, ph_snap);

        let mut detected_step = false;
        for _ in 0..4 {
            let (_, alarmed) = ph.update(6.0).expect("sustained shift");
            if alarmed {
                detected_step = true;
            }
        }
        assert!(detected_step, "PageHinkley1D must detect sustained shift");

        let mut ph2 = PageHinkley1D::new(0.5, 4.0).expect("valid PageHinkley1D");
        ph.reset();
        assert_eq!(ph, ph2);
        for &v in &[0.0, 0.0, 0.0, 5.0, 5.0] {
            let r1 = ph.update(v).expect("ph run 1");
            let r2 = ph2.update(v).expect("ph run 2");
            assert_eq!(r1.0.to_bits(), r2.0.to_bits());
            assert_eq!(r1.1, r2.1);
        }
    }

    #[test]
    fn dsm_bocd_14_scenario_stress_matrix_and_zero_rng_determinism() {
        // Parameter validation.
        assert!(DsmBocd1D::new(0.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(-1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 0.0, 2.5, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 0.0, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 0.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.0, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 1.0, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.0, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 1.0, 32).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 2).is_none());
        assert!(DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 3).is_none());
        assert!(DsmBocd1D::new(
            1.0,
            0.0,
            2.5,
            2.5,
            2.0,
            0.02,
            0.5,
            DSM_BOCD_MAX_RUN_LENGTH + 1
        )
        .is_none());
        assert!(DsmBocd1D::new(f64::NAN, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1.0, f64::INFINITY, 2.5, 2.5, 2.0, 0.02, 0.5, 32).is_none());
        assert!(DsmBocd1D::new(1e-200, 0.0, 2.5, 2.5, 2.0, 0.02, 0.5, 32).is_none());

        // Non-finite input returns None without mutating state.
        let mut guard = default_bocd();
        let _ = guard.update(0.0).expect("initial finite");
        let snap = guard.clone();
        assert!(guard.update(f64::NAN).is_none());
        assert!(guard.update(f64::INFINITY).is_none());
        assert!(guard.update(f64::NEG_INFINITY).is_none());
        assert_eq!(guard, snap);

        // Huge finite values saturate safely into (-10, +10) without overflow or NaN.
        let (p_huge, ps_huge, _) = guard.update(1.0e300).expect("huge finite saturates");
        assert!(p_huge.is_finite() && ps_huge.is_finite());

        // 1. Clean 5-vote startup [0, 0, 0, 0, 0].
        let mut b = default_bocd();
        let mut max_p_lag1 = 0.0_f64;
        for step in 1..=5 {
            let (p_lag1, p_short, confirmed) = b.update(0.0).expect("clean startup");
            assert!(!confirmed, "clean startup false alarm at step {step}");
            if step <= 2 {
                assert_eq!(
                    p_lag1, 0.0,
                    "initial run length must be excluded at step {step}"
                );
            }
            if step == 1 {
                assert_eq!(p_short, 0.0, "p_short must be 0.0 at step 1");
            }
            max_p_lag1 = max_p_lag1.max(p_lag1);
        }
        assert!(max_p_lag1 < 0.05, "max_p_lag1={max_p_lag1}");

        // 2. Startup +6 sigma and +100 sigma glitches must NOT confirm or poison baseline_anchor.
        for &glitch in &[6.0, 100.0] {
            let mut b_start = default_bocd();
            for &x in &[glitch, 0.0, 0.0, 0.0, 0.0] {
                let (_, _, confirmed) = b_start.update(x).expect("startup glitch step");
                assert!(!confirmed, "startup glitch {glitch} triggered false alarm");
            }
            assert_eq!(b_start.baseline_anchor, Some(0.0));
        }

        // 3. Mid-session single +6 sigma and +100 sigma outliers after 4 clean frames.
        for &outlier in &[6.0, 100.0] {
            let mut b_mid = default_bocd();
            for &x in &[0.0, 0.0, 0.0, 0.0, outlier, 0.0, 0.0, 0.0] {
                let (_, _, confirmed) = b_mid.update(x).expect("mid outlier step");
                assert!(!confirmed, "mid outlier {outlier} triggered false alarm");
            }
        }

        // 4. Sustained swaps +3, +5, +10, +20, +30, +50 sigma confirm on post-swap frame 2.
        for &amp in &[3.0, 5.0, 10.0, 20.0, 30.0, 50.0] {
            let mut b_swap = default_bocd();
            for _ in 0..4 {
                let (_, _, cfm) = b_swap.update(0.0).expect("pre-swap");
                assert!(!cfm);
            }
            let (_, _, cfm1) = b_swap.update(amp).expect("post-swap frame 1");
            assert!(!cfm1, "swap {amp} should not confirm on single frame");
            let (p_lag1, _, cfm2) = b_swap.update(amp).expect("post-swap frame 2");
            assert!(cfm2, "swap {amp} failed to confirm on post-swap frame 2");
            assert!(
                p_lag1 >= 0.50,
                "swap {amp} expected p_lag1 >= 0.50, got {p_lag1}"
            );
        }

        // 5. Short 5-vote session swap [0, 0, 0, 25, 25] confirms on frame 5.
        let mut b_short = default_bocd();
        let mut last_out = (0.0, 0.0, false);
        for (idx, &x) in [0.0, 0.0, 0.0, 25.0, 25.0].iter().enumerate() {
            last_out = b_short.update(x).expect("short 5-vote step");
            if idx < 4 {
                assert!(!last_out.2, "unexpected early confirm at idx {idx}");
            }
        }
        assert!(last_out.2, "short 5-vote swap must confirm on frame 5");
        assert!(last_out.0 >= 0.85, "got p_lag1={}", last_out.0);

        // 6. Shifted baselines [+2, +2, +2, +6, +6] and [-2, -2, -2, +2, +2].
        for seq in [[2.0, 2.0, 2.0, 6.0, 6.0], [-2.0, -2.0, -2.0, 2.0, 2.0]] {
            let mut b_shift = default_bocd();
            let mut out = (0.0, 0.0, false);
            for (idx, &x) in seq.iter().enumerate() {
                out = b_shift.update(x).expect("shifted baseline step");
                if idx < 4 {
                    assert!(!out.2, "early alarm on shifted seq {seq:?} idx {idx}");
                }
            }
            assert!(out.2, "shifted seq {seq:?} must confirm on frame 5");
            assert!(out.0 >= 0.85, "shifted seq {seq:?} p_lag1={}", out.0);
        }

        // 7. Shift invariance at large |mu0| (mu0 = 5.0 and mu0 = 1e8, zero cancellation)
        //    and scale invariance across non-unit sigma in {0.1, 1.0, 10.0}.
        let mut b_ref = default_bocd();
        let mut out_ref = (0.0, 0.0, false);
        for &x in &[0.0, 0.0, 0.0, 5.0, 5.0] {
            out_ref = b_ref.update(x).expect("ref mu0=0 step");
        }
        for &mu0 in &[5.0_f64, 1.0e8_f64] {
            let mut b_mu =
                DsmBocd1D::new(1.0, mu0, 2.5, 2.5, 2.0, 0.02, 0.50, 32).expect("valid mu0");
            let mut out_mu = (0.0, 0.0, false);
            for (idx, &dx) in [0.0, 0.0, 0.0, 5.0, 5.0].iter().enumerate() {
                out_mu = b_mu.update(mu0 + dx).expect("shifted mu0 step");
                if idx < 4 {
                    assert!(!out_mu.2, "unexpected early alarm for mu0={mu0} idx {idx}");
                }
            }
            assert!(out_mu.2 && out_mu.0 >= 0.85, "mu0={mu0} out={out_mu:?}");
            assert!(
                (out_mu.0 - out_ref.0).abs() < 1e-10,
                "shift invariance mismatch at mu0={mu0}: {} vs {}",
                out_mu.0,
                out_ref.0
            );
        }

        let mut b_sig_ref = default_bocd();
        let mut ref_sig_out = (0.0, 0.0, false);
        for &x in &[0.0, 0.0, 0.0, 0.0, 50.0, 50.0] {
            ref_sig_out = b_sig_ref.update(x).expect("ref sigma=1 step");
        }
        assert!(ref_sig_out.2 && ref_sig_out.0 >= 0.85);
        for &sigma in &[0.1_f64, 10.0_f64] {
            let mut b_sig =
                DsmBocd1D::new(sigma, 0.0, 2.5 * sigma, 2.5 * sigma, 2.0, 0.02, 0.50, 32)
                    .expect("valid scaled sigma");
            let mut out_sig = (0.0, 0.0, false);
            for (idx, &z) in [0.0, 0.0, 0.0, 0.0, 50.0, 50.0].iter().enumerate() {
                out_sig = b_sig.update(z * sigma).expect("scaled sigma step");
                if idx < 5 {
                    assert!(
                        !out_sig.2,
                        "unexpected early confirm at sigma={sigma} idx={idx}"
                    );
                }
            }
            assert!(
                out_sig.2 && (out_sig.0 - ref_sig_out.0).abs() < 1e-10,
                "scale invariance mismatch at sigma={sigma}: {} vs {}",
                out_sig.0,
                ref_sig_out.0
            );
        }

        // 8. Pruning invariance and probability simplex sum at max_k in {4, 32}
        //    (max_k < 4 is rejected at construction time so at least one L_t >= 3
        //    stationary hypothesis always survives).
        for max_k in [4usize, DSM_BOCD_MAX_RUN_LENGTH] {
            let mut bp =
                DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.50, max_k).expect("valid max_k");
            for _ in 0..80 {
                let (_, _, cfm) = bp.update(0.0).expect("long clean stream");
                assert!(!cfm);
                assert!(bp.active_len <= max_k);
                let prob_sum: f64 = bp.log_weights[..bp.active_len]
                    .iter()
                    .map(|lw| lw.exp())
                    .sum();
                assert!(
                    (prob_sum - 1.0).abs() < 1e-11,
                    "simplex drift at max_k={max_k}: sum={prob_sum}"
                );
            }
            let _ = bp.update(10.0).expect("post-pruning swap 1");
            let (p_lag1, _, cfm) = bp.update(10.0).expect("post-pruning swap 2");
            assert!(cfm && p_lag1 >= 0.50, "max_k={max_k} p_lag1={p_lag1}");
        }

        // 9. Bit-exact zero-RNG determinism and reset equivalence.
        let mut r1 = default_bocd();
        let mut r2 = default_bocd();
        let trace = [0.1, -0.2, 0.05, 8.0, 0.0, 0.1, 12.0, 12.0];
        for &x in &trace {
            let o1 = r1.update(x).expect("det run 1");
            let o2 = r2.update(x).expect("det run 2");
            assert_eq!(o1.0.to_bits(), o2.0.to_bits());
            assert_eq!(o1.1.to_bits(), o2.1.to_bits());
            assert_eq!(o1.2, o2.2);
        }
        r1.reset();
        assert_eq!(r1, default_bocd());
    }

    #[test]
    fn dsm_bocd_closed_form_imq_matches_numerical_quadrature() {
        let cases = [
            (
                0.0_f64, 1.0_f64, 0.0_f64, 2.5_f64, 2.0_f64, 0.16_f64, 0.0_f64,
            ),
            (2.5, 1.0, 0.0, 2.5, 2.0, 1.5, 0.3),
            (-7.2, 1.0, 0.0, 2.5, 2.0, 4.0, -2.0),
            (9.9, 1.5, 1.2, 3.0, 4.5, 0.25, 0.5),
        ];

        for (x_eff, sigma, mu0, s, omega, lam, eta) in cases {
            let (a, b, d) =
                imq_score_matching_terms(x_eff, sigma, mu0, s).expect("valid IMQ terms");
            let (log_pi, _, _) =
                imq_predictive_update(omega, a, b, d, lam, eta).expect("valid closed-form update");

            // Deterministic 4000-panel Simpson numerical quadrature of
            // int N(theta; eta/lam, 1/lam) * exp(-omega * l_m(theta, x_eff)) dtheta.
            let n = 4000usize;
            let mean = eta / lam;
            let std = lam.sqrt().recip();
            let lo = mean - 12.0 * std;
            let hi = mean + 12.0 * std;
            let h = (hi - lo) / (n as f64);

            let dx = x_eff - mu0;
            let m_sq = 1.0 / (1.0 + (dx * dx) / (s * s));
            let m = m_sq.sqrt();
            let m_prime = -dx / (s * s) * (m_sq * m);
            let s2 = sigma * sigma;

            let log_integrand = |theta: f64| -> f64 {
                let log_prior = 0.5 * (lam / (2.0 * std::f64::consts::PI)).ln()
                    - 0.5 * lam * (theta - mean) * (theta - mean);
                let score = -(x_eff - theta) / s2;
                let dscore = -1.0 / s2;
                let loss = m_sq * (0.5 * score * score + dscore) + 2.0 * m * m_prime * score;
                log_prior - omega * loss
            };

            let mut vals = Vec::with_capacity(n + 1);
            let mut max_v = f64::NEG_INFINITY;
            for i in 0..=n {
                let v = log_integrand(lo + (i as f64) * h);
                if v > max_v {
                    max_v = v;
                }
                vals.push(v);
            }
            let mut acc = (vals[0] - max_v).exp() + (vals[n] - max_v).exp();
            for (i, &v) in vals.iter().enumerate().take(n).skip(1) {
                let w = if i % 2 == 1 { 4.0 } else { 2.0 };
                acc += w * (v - max_v).exp();
            }
            let quad_log_pi = max_v + (acc * h / 3.0).ln();
            assert!(
                (log_pi - quad_log_pi).abs() < 1e-10,
                "closed-form {log_pi} vs quadrature {quad_log_pi} (err={})",
                (log_pi - quad_log_pi).abs()
            );
        }
    }

    #[test]
    fn pose_compensated_anchor_ch0_ignores_15deg_head_turn_and_detects_sustained_swap() {
        // Validation guards.
        assert!(pose_compensated_anchor_id_dev(f64::NAN, 0.0, 0.0, 0.0, 0.0113).is_none());
        assert!(pose_compensated_anchor_id_dev(0.9, f64::INFINITY, 0.0, 0.0, 0.0113).is_none());
        assert!(pose_compensated_anchor_id_dev(0.9, 0.0, f64::NAN, 0.0, 0.0113).is_none());
        assert!(pose_compensated_anchor_id_dev(0.9, 0.0, 0.0, f64::NEG_INFINITY, 0.0113).is_none());
        assert!(pose_compensated_anchor_id_dev(0.9, 0.0, 0.0, 0.0, -0.001).is_none());
        assert!(pose_compensated_anchor_id_dev(1.0 + 1e-5, 0.0, 0.0, 0.0, 0.0113).is_none());
        assert!(pose_compensated_anchor_id_dev(-1.0 - 1e-5, 0.0, 0.0, 0.0, 0.0113).is_none());

        // Tiny float overshoot within 1e-6 is accepted and clamped cleanly.
        assert_eq!(
            pose_compensated_anchor_id_dev(1.0 + 5e-7, 0.0, 0.0, 0.0, 0.0113),
            Some(0.0)
        );
        assert_eq!(
            pose_compensated_anchor_id_dev(-1.0 - 5e-7, 0.0, 0.0, 0.0, 0.0113),
            Some(2.0)
        );

        // 15 deg head turn stays near 0.0..0.06 and keeps SwapChangePointGuard Stationary
        // even alongside motionless tracker (d2 = 0.0), high NGF (0.90), and strong IR (0.95).
        let dev_15 =
            pose_compensated_anchor_id_dev(0.83, 15.0, 0.0, 0.0, 0.0113).expect("valid 15deg dev");
        assert!(
            (0.0..=0.06).contains(&dev_15),
            "15 deg head turn dev out of range: {dev_15}"
        );

        let mut guard = SwapChangePointGuard::default_calibrated();
        let head_turn_steps = [
            (0.99, 0.0),
            (0.94, 4.0),
            (0.90, 8.0),
            (0.86, 12.0),
            (0.83, 15.0),
            (0.83, 15.0),
            (0.83, 15.0),
            (0.83, 15.0),
            (0.83, 15.0),
            (0.83, 15.0),
        ];
        for (idx, &(cos_v, yaw)) in head_turn_steps.iter().enumerate() {
            let dev = pose_compensated_anchor_id_dev(cos_v, yaw, 0.0, 0.0, 0.0113)
                .expect("valid head turn dev");
            let out = guard.observe(SwapObservation {
                pose_comp_anchor_id_dev: Some(dev),
                cross_spectral_ngf: Some(0.90),
                tracker_mahalanobis_sq: Some(0.0),
                tracker_swap_reset: false,
                strobe_cov_slope: Some(0.95),
            });
            assert_eq!(
                out.alert,
                SwapAlert::Stationary,
                "clean head turn + motionless high-NGF live face false-alarmed at frame {idx}: {out:?}"
            );
        }

        // Mid-session Ch0 swap on frames 4 and 5: anchor_cosine = 0.10 at delta_pose = 0.0 -> r_id = 0.90.
        guard.reset();
        for _ in 0..3 {
            let dev = pose_compensated_anchor_id_dev(0.96, 0.0, 0.0, 0.0, 0.0113)
                .expect("clean anchor frame");
            let out = guard.observe(SwapObservation {
                pose_comp_anchor_id_dev: Some(dev),
                cross_spectral_ngf: None,
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: None,
            });
            assert_eq!(out.alert, SwapAlert::Stationary);
        }
        let swap_dev =
            pose_compensated_anchor_id_dev(0.10, 0.0, 0.0, 0.0, 0.0113).expect("swap anchor dev");
        assert!((swap_dev - 0.90).abs() < 1e-12);

        let f4 = guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: Some(swap_dev),
            cross_spectral_ngf: None,
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        });
        assert_eq!(f4.alert, SwapAlert::Stationary);

        let f5 = guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: Some(swap_dev),
            cross_spectral_ngf: None,
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        });
        assert_eq!(f5.alert, SwapAlert::ConfirmedSwapResetRequired);
        assert_eq!(f5.cusum_alarm_mask & 0b0001, 0b0001);
        assert_eq!(f5.bocd_alarm_mask & 0b0001, 0b0001);
        assert!(f5.max_bocd_lag1_prob >= 0.85);

        // Channels 1, 2, 3 each detect sustained swaps in 2 post-swap frames while rejecting
        // single-frame glitches.
        let channel_swaps = [
            (
                1u8,
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: Some(0.72),
                    tracker_mahalanobis_sq: None,
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                },
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: Some(0.10),
                    tracker_mahalanobis_sq: None,
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                },
            ),
            (
                2u8,
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: None,
                    tracker_mahalanobis_sq: Some(2.0),
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                },
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: None,
                    tracker_mahalanobis_sq: Some(25.0),
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                },
            ),
            (
                3u8,
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: None,
                    tracker_mahalanobis_sq: None,
                    tracker_swap_reset: false,
                    strobe_cov_slope: Some(0.84),
                },
                SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: None,
                    tracker_mahalanobis_sq: None,
                    tracker_swap_reset: false,
                    strobe_cov_slope: Some(0.05),
                },
            ),
        ];

        for (ch, clean_obs, swap_obs) in channel_swaps {
            guard.reset();
            for _ in 0..3 {
                assert_eq!(guard.observe(clean_obs).alert, SwapAlert::Stationary);
            }
            // Single-frame glitch recovers cleanly.
            assert_eq!(guard.observe(swap_obs).alert, SwapAlert::Stationary);
            assert_eq!(guard.observe(clean_obs).alert, SwapAlert::Stationary);
            assert_eq!(guard.observe(clean_obs).alert, SwapAlert::Stationary);
            // Sustained 2-frame swap confirms via both detectors on bit `ch`.
            assert_eq!(guard.observe(swap_obs).alert, SwapAlert::Stationary);
            let cfm = guard.observe(swap_obs);
            assert_eq!(cfm.alert, SwapAlert::ConfirmedSwapResetRequired, "ch={ch}");
            assert_eq!(cfm.cusum_alarm_mask & (1u8 << ch), 1u8 << ch, "ch={ch}");
            assert_eq!(cfm.bocd_alarm_mask & (1u8 << ch), 1u8 << ch, "ch={ch}");
        }

        // Spoof-then-live identity reversal regression: anchored Ch0 shifts strongly positive
        // (confirming via both CUSUM and BOCD), while benign downward quality recoveries on
        // Ch1 (NGF 0.65 -> 0.90) and Ch3 (strobe slope 0.55 -> 0.95) do not trip BOCD bits.
        guard.reset();
        let spoof_anchor_obs = SwapObservation {
            pose_comp_anchor_id_dev: Some(0.04),
            cross_spectral_ngf: Some(0.65),
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: Some(0.55),
        };
        let live_reversal_obs = SwapObservation {
            pose_comp_anchor_id_dev: Some(0.90),
            cross_spectral_ngf: Some(0.90),
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: Some(0.95),
        };
        for _ in 0..3 {
            let _ = guard.observe(spoof_anchor_obs);
        }
        let _ = guard.observe(live_reversal_obs);
        let rev_cfm = guard.observe(live_reversal_obs);
        assert_eq!(rev_cfm.alert, SwapAlert::ConfirmedSwapResetRequired);
        assert_eq!(rev_cfm.cusum_alarm_mask & 0b0001, 0b0001);
        assert_eq!(rev_cfm.bocd_alarm_mask & 0b0001, 0b0001);
        assert_eq!(rev_cfm.bocd_alarm_mask & 0b0010, 0);
        assert_eq!(rev_cfm.bocd_alarm_mask & 0b1000, 0);

        // Single-channel downward quality recovery (Ch1 NGF 0.65 -> 0.90 alone) stays
        // Stationary under the directional BOCD degradation gate.
        guard.reset();
        let ch1_spoof = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.65),
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        let ch1_live = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.90),
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..3 {
            let _ = guard.observe(ch1_spoof);
        }
        let _ = guard.observe(ch1_live);
        let ch1_rev = guard.observe(ch1_live);
        assert_eq!(ch1_rev.alert, SwapAlert::Stationary);
        assert_eq!(ch1_rev.bocd_alarm_mask, 0);
    }

    #[test]
    fn swap_guard_exhaustive_512_state_truth_table_and_channel_anomalies() {
        // Exhaustive 512-state verification of Priority 2..4 classifier.
        let mut count_stat = 0usize;
        let mut count_susp = 0usize;
        let mut count_cfm = 0usize;
        let mut count_anom = 0usize;

        for tracker_reset in [false, true] {
            for cusum_mask in 0u8..16 {
                for bocd_mask in 0u8..16 {
                    let got = classify_swap_alert(tracker_reset, cusum_mask, bocd_mask);
                    let any_channels = cusum_mask | bocd_mask | (u8::from(tracker_reset) << 2);
                    let expected =
                        if any_channels.count_ones() >= 2 || (cusum_mask & bocd_mask) != 0 {
                            SwapAlert::ConfirmedSwapResetRequired
                        } else if any_channels != 0 {
                            SwapAlert::SuspectedSingleChannel
                        } else {
                            SwapAlert::Stationary
                        };
                    assert_eq!(
                        got, expected,
                        "mismatch for reset={tracker_reset} cusum={cusum_mask:#06b} bocd={bocd_mask:#06b}"
                    );
                    match got {
                        SwapAlert::Stationary => count_stat += 1,
                        SwapAlert::SuspectedSingleChannel => count_susp += 1,
                        SwapAlert::ConfirmedSwapResetRequired => count_cfm += 1,
                        SwapAlert::ChannelAnomaly => count_anom += 1,
                    }
                }
            }
        }
        assert_eq!(count_stat, 1);
        assert_eq!(count_susp, 11);
        assert_eq!(count_cfm, 500);
        assert_eq!(count_anom, 0);
        assert_eq!(count_stat + count_susp + count_cfm + count_anom, 512);

        // default_calibrated matches validated constructors and Default::default().
        let calibrated = SwapChangePointGuard::default_calibrated();
        assert_eq!(calibrated, SwapChangePointGuard::default());
        let expected_cusum = HuberCusum1D::new(3.0, 0.75, 4.0).expect("valid default cusum");
        let expected_bocd = default_bocd();
        for c in 0..SWAP_CHANNEL_COUNT {
            assert_eq!(calibrated.cusum[c], expected_cusum);
            assert_eq!(calibrated.bocd[c], expected_bocd);
        }

        // Priority 1: ChannelAnomaly on non-finite or out-of-range inputs without mutating state.
        let mut guard = SwapChangePointGuard::default_calibrated();
        let _ = guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: Some(0.05),
            cross_spectral_ngf: Some(0.80),
            tracker_mahalanobis_sq: Some(2.0),
            tracker_swap_reset: false,
            strobe_cov_slope: Some(0.82),
        });
        let baseline_state = guard.clone();

        let bad_cases = [
            SwapObservation {
                pose_comp_anchor_id_dev: Some(f64::NAN),
                cross_spectral_ngf: Some(0.80),
                tracker_mahalanobis_sq: Some(2.0),
                tracker_swap_reset: true, // Priority 1 beats tracker_swap_reset!
                strobe_cov_slope: Some(0.80),
            },
            SwapObservation {
                pose_comp_anchor_id_dev: Some(-0.01),
                cross_spectral_ngf: None,
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: None,
            },
            SwapObservation {
                pose_comp_anchor_id_dev: None,
                cross_spectral_ngf: Some(-0.01),
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: None,
            },
            SwapObservation {
                pose_comp_anchor_id_dev: None,
                cross_spectral_ngf: Some(1.01),
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: None,
            },
            SwapObservation {
                pose_comp_anchor_id_dev: None,
                cross_spectral_ngf: None,
                tracker_mahalanobis_sq: Some(-0.001),
                tracker_swap_reset: false,
                strobe_cov_slope: None,
            },
            SwapObservation {
                pose_comp_anchor_id_dev: None,
                cross_spectral_ngf: None,
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: Some(f64::INFINITY),
            },
            SwapObservation {
                pose_comp_anchor_id_dev: None,
                cross_spectral_ngf: None,
                tracker_mahalanobis_sq: None,
                tracker_swap_reset: false,
                strobe_cov_slope: Some(f64::MAX),
            },
        ];
        for bad in bad_cases {
            let out = guard.observe(bad);
            assert_eq!(out.alert, SwapAlert::ChannelAnomaly, "bad obs={bad:?}");
            assert_eq!(guard, baseline_state, "ChannelAnomaly mutated state!");
        }

        // All-None neutral no-op returns Stationary without mutating state.
        let noop_out = guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: None,
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        });
        assert_eq!(noop_out.alert, SwapAlert::Stationary);
        assert_eq!(guard, baseline_state);

        // Tracker swap reset alone is single-channel (bit 2), so it yields SuspectedSingleChannel.
        let reset_out = guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: None,
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: true,
            strobe_cov_slope: None,
        });
        assert_eq!(reset_out.alert, SwapAlert::SuspectedSingleChannel);

        // reset() restores exact fresh calibrated state.
        guard.reset();
        assert_eq!(guard, SwapChangePointGuard::default_calibrated());

        // ADR-0008 log_tag verification.
        let expected_tags = [
            (SwapAlert::Stationary, "stat"),
            (SwapAlert::SuspectedSingleChannel, "susp"),
            (SwapAlert::ConfirmedSwapResetRequired, "swap_cfm"),
            (SwapAlert::ChannelAnomaly, "anom"),
        ];
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        for (variant, tag) in expected_tags {
            assert_eq!(variant.log_tag(), tag);
            let lower = tag.to_ascii_lowercase();
            for word in forbidden {
                assert!(
                    !lower.contains(word),
                    "ADR-0008 violation: tag {tag:?} contains {word:?}"
                );
            }
        }
    }

    #[test]
    fn swap_guard_ignores_downward_bocd_improvements_while_catching_upward_degradations() {
        let mut guard = SwapChangePointGuard::default_calibrated();
        let baseline = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.65),
            tracker_mahalanobis_sq: Some(1.596 * 1.596),
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..4 {
            let out = guard.observe(baseline);
            assert_eq!(out.alert, SwapAlert::Stationary);
        }

        // Benign live quality improvement (NGF rises 0.65 -> 0.98, d_M^2 drops to 0.0)
        // must NOT trigger BOCD swap alarms or ConfirmedSwapResetRequired.
        let improved = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.98),
            tracker_mahalanobis_sq: Some(0.0),
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..3 {
            let out = guard.observe(improved);
            assert_eq!(
                out.bocd_alarm_mask, 0,
                "benign quality improvement must not set bocd_alarm_mask: {out:?}"
            );
            assert_eq!(out.cusum_alarm_mask, 0);
            assert_eq!(out.alert, SwapAlert::Stationary);
        }

        // Elevated slightly noisy baseline improving toward nominal must likewise stay quiet.
        let mut guard2 = SwapChangePointGuard::default_calibrated();
        let noisy = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.55),              // z = +1.0
            tracker_mahalanobis_sq: Some(2.269 * 2.269), // z = +1.0
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..4 {
            let _ = guard2.observe(noisy);
        }
        let calmer = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.64), // z = +0.1 (improved toward nominal)
            tracker_mahalanobis_sq: Some(1.663 * 1.663), // z = +0.1
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..3 {
            let out = guard2.observe(calmer);
            assert_eq!(
                out.bocd_alarm_mask, 0,
                "improvement from noisy baseline toward nominal must not fire BOCD alarm: {out:?}"
            );
        }

        // Multi-step up-then-down recovery (z: 0.0 -> +3.5 for several frames -> +0.5):
        // even though z=+0.5 > 0 and short_shift > 0 relative to mu0=0, short_shift < long_shift
        // so the improving step back down to +0.5 must NOT fire a BOCD alarm.
        let mut guard_rec = SwapChangePointGuard::default_calibrated();
        let z0_obs = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.65), // z = 0.0
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        let z35_obs = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.65 - 3.5 * 0.10), // z = +3.5
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        let z05_obs = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.65 - 0.5 * 0.10), // z = +0.5 (recovery!)
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        for _ in 0..3 {
            let _ = guard_rec.observe(z0_obs);
        }
        let mut degraded_bocd = false;
        for _ in 0..5 {
            if (guard_rec.observe(z35_obs).bocd_alarm_mask & 0b0010) != 0 {
                degraded_bocd = true;
            }
        }
        assert!(degraded_bocd, "upward 0 -> +3.5 step must fire BOCD");
        for _ in 0..3 {
            let out = guard_rec.observe(z05_obs);
            assert_eq!(
                out.bocd_alarm_mask & 0b0010,
                0,
                "multi-step recovery +3.5 -> +0.5 must NOT fire BOCD alarm: {out:?}"
            );
        }

        // Genuine upward degradation (NGF collapses, Mahalanobis jumps) must confirm swap.
        let mut guard3 = SwapChangePointGuard::default_calibrated();
        for _ in 0..4 {
            let _ = guard3.observe(baseline);
        }
        let swap = SwapObservation {
            pose_comp_anchor_id_dev: None,
            cross_spectral_ngf: Some(0.20),
            tracker_mahalanobis_sq: Some(25.0),
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        };
        let mut confirmed = false;
        for _ in 0..3 {
            let out = guard3.observe(swap);
            if out.alert == SwapAlert::ConfirmedSwapResetRequired && out.bocd_alarm_mask != 0 {
                confirmed = true;
            }
        }
        assert!(
            confirmed,
            "genuine upward swap degradation must still confirm via BOCD + CUSUM"
        );
    }

    #[test]
    fn pose_compensated_anchor_id_dev_caps_pose_compensation_at_25_deg() {
        let dev_25 =
            pose_compensated_anchor_id_dev(0.5, 25.0, 0.0, 0.0, 0.01).expect("25 deg valid");
        let dev_80 =
            pose_compensated_anchor_id_dev(0.5, 80.0, 0.0, 0.0, 0.01).expect("80 deg valid");
        assert!((dev_25 - 0.25).abs() < 1e-12);
        assert!(
            (dev_80 - dev_25).abs() < 1e-12,
            "expected pose comp capped at 25 deg (0.25), got {dev_80}"
        );
    }
}

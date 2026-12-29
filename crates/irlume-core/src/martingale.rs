// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Temporally correlated sequential e-processes for multi-frame biometric
//! verification (`Track 3.3`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! and zero `subtle` coupling (`ADR-0049`).
//!
//! Provides:
//! - [`RiAr1IdentityMartingale`]: exact division-free O(1)-per-frame Kalman /
//!   Conjugate-Bayes `RI+AR(1)` test martingale for Identity enforcing a
//!   conservative subject-persistence floor (`rho_subj >= 0.75`).
//! - [`ProfileNullAr1PadEProcess`]: shifted-statistic Composite-Null
//!   `RI+AR(1)` Profile-Null Universal Inference (UI) PAD e-process profiling
//!   symmetric `rho_0 in [-0.999, +0.999]` and closed-form Sherman-Morrison
//!   `gamma_b in [0, gamma_b_max]` from 6 shifted O(1) scalars.
//! - [`BoundedBettingEProcess`]: Waudby-Smith-Ramdas predictable aGRAPA
//!   bounded betting supermartingale (strictly for conditional `m0_t` or
//!   independent trial sequences).
//! - [`FrameAveragedBoundedEProcess`]: fixed-horizon-budget Vovk-Wang bounded
//!   PAD e-process (`E_t = (1 / t_max) * sum_{i=1}^{min(t, t_max)} e_i`),
//!   monotone and anytime-valid under arbitrary unknown temporal correlation.
//! - [`fan_jiao_wang_mv_e`], [`vovk_wang_arithmetic_merge_log_e`], and
//!   [`evaluate_non_closing_ville`].

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::OnceLock;

/// Default conservative subject-persistence floor (`rho_subj >= 0.75`, capping
/// asymptotic effective sample size at `N_eff <= 1 / 0.75 = 1.333...`).
const DEFAULT_MIN_RHO_SUBJ: f64 = 0.75;

/// Symmetric profiling domain boundary `[-0.999, +0.999]` for `ProfileNullAr1PadEProcess`.
const PROFILE_RHO_MAX: f64 = 0.999;

/// Number of initial log-spaced `s = (1 - rho) / (1 + rho)` grid points across
/// `[-0.999, +0.999]` (`12` per side + `s = 1.0` at `rho = 0.0` = `25`).
const PROFILE_S_GRID_LEN: usize = 25;

/// Maximum best-first branch-and-bound bisections per frame for certifying a
/// conservative global upper bound on the profiled composite-null log-density.
const PROFILE_BNB_MAX_SPLITS: usize = 64;

/// Target duality gap (`global_ub - best_feasible <= 1e-8`) for branch-and-bound termination.
const PROFILE_BNB_TOL: f64 = 1e-8;

/// Returns the cached 25-point log-spaced grid in `s = (1 - rho) / (1 + rho)`
/// spanning `[(1 - 0.999) / (1 + 0.999), (1 + 0.999) / (1 - 0.999)]`
/// symmetrically around `s = 1.0` (`rho = 0.0`).
fn profile_s_grid() -> &'static [f64; PROFILE_S_GRID_LEN] {
    static GRID: OnceLock<[f64; PROFILE_S_GRID_LEN]> = OnceLock::new();
    GRID.get_or_init(|| {
        let s_min = (1.0 - PROFILE_RHO_MAX) / (1.0 + PROFILE_RHO_MAX);
        let s_max = (1.0 + PROFILE_RHO_MAX) / (1.0 - PROFILE_RHO_MAX);
        let ln_min = s_min.ln();
        let ln_max = s_max.ln();
        let mut g = [1.0_f64; PROFILE_S_GRID_LEN];
        let denom = (PROFILE_S_GRID_LEN - 1) as f64;
        for (i, slot) in g.iter_mut().enumerate() {
            *slot = (ln_min + (ln_max - ln_min) * (i as f64 / denom)).exp();
        }
        g[0] = s_min;
        g[PROFILE_S_GRID_LEN / 2] = 1.0;
        g[PROFILE_S_GRID_LEN - 1] = s_max;
        g
    })
}

/// Priority-queue bracket for best-first branch-and-bound over `s = (1 - rho) / (1 + rho)`.
#[derive(Clone, Copy)]
struct ProfileBracket {
    ub: f64,
    s_lo: f64,
    s_hi: f64,
}

impl PartialEq for ProfileBracket {
    fn eq(&self, other: &Self) -> bool {
        self.ub.to_bits() == other.ub.to_bits()
            && self.s_lo.to_bits() == other.s_lo.to_bits()
            && self.s_hi.to_bits() == other.s_hi.to_bits()
    }
}

impl Eq for ProfileBracket {}

impl PartialOrd for ProfileBracket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProfileBracket {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ub.total_cmp(&other.ub)
    }
}

/// Exact Difference-of-Convex (DC) representation of the profiled composite-null
/// AR(1)+RI log-density core under the bijection `s = (1 - rho) / (1 + rho) > 0`.
struct DcProfileCoeffs {
    k: f64,
    c0: f64,
    c1_tilde: f64,
    c2_tilde: f64,
    p2: f64,
    alpha: f64,
    beta: f64,
    delta0: f64,
    sigma_w_sq: f64,
    gamma_b_max: f64,
}

impl DcProfileCoeffs {
    fn from_stats(stats: &ShiftedStats, sigma_w_sq: f64, mu0_max: f64, gamma_b_max: f64) -> Self {
        let k = f64::from(stats.t - 1);
        let d_t_sq = stats.d_t * stats.d_t;
        let c0 = (0.25 * (2.0 * stats.sq_int + d_t_sq - 2.0 * stats.cross_lag)).max(0.0);
        let c1 = 0.5 * d_t_sq;
        let c2 = (0.25 * (2.0 * stats.sq_int + d_t_sq + 2.0 * stats.cross_lag)).max(0.0);
        let alpha = 0.5 * stats.d_t;
        let beta = 0.5 * stats.d_t + stats.sum_int;
        let p1 = (beta * beta) / k;
        let p0 = (2.0 * alpha * beta - p1) / k;
        let r_rem = alpha - beta / k;
        let p2 = r_rem * r_rem;
        Self {
            k,
            c0,
            c1_tilde: c1 - p0,
            c2_tilde: c2 - p1,
            p2,
            alpha,
            beta,
            delta0: mu0_max - stats.x_first,
            sigma_w_sq,
            gamma_b_max,
        }
    }

    /// Provably conservative upper bound on `shifted_core_profile_null(rho(s))`
    /// for every `s in [s_lo, s_hi]` via exact tangent/secant DC bounding.
    fn interval_upper_bound(&self, s_lo: f64, s_hi: f64) -> Option<f64> {
        let s_mid = 0.5 * (s_lo + s_hi);
        let inv_2sw2 = 0.5 / self.sigma_w_sq;
        let c0_w = self.c0 * inv_2sw2;
        let p2_w = self.p2 * inv_2sw2;

        // Part 1: exact DC linear upper bound on `-0.5 * (k * ln(1 - rho^2) + resid / sigma_w^2)`:
        //   conc(s) = k * ln(1 + s) - c0_w / s          (concave on s > 0 -> <= tangent at s_mid)
        //   conv(s) = -0.5 * k * ln(s) + p2_w / (1+k*s) (convex on s > 0  -> <= secant on [s_lo, s_hi])
        //   lin(s)  = -0.5 * k * ln(4) - (c1_tilde + c2_tilde * s) * inv_2sw2
        let conc_val = self.k * s_mid.ln_1p() - c0_w / s_mid;
        let conc_slope = self.k / (1.0 + s_mid) + c0_w / (s_mid * s_mid);
        let conv_lo = -0.5 * self.k * s_lo.ln() + p2_w / (1.0 + self.k * s_lo);
        let conv_hi = -0.5 * self.k * s_hi.ln() + p2_w / (1.0 + self.k * s_hi);
        let lin_const = -0.5 * self.k * 4.0_f64.ln() - self.c1_tilde * inv_2sw2;
        let lin_slope = -self.c2_tilde * inv_2sw2;

        // Conservative IEEE-754 rounding slack so near-cancellation in large DC
        // terms can never cause an interval upper bound to under-round.
        let part1_scale = conc_val.abs()
            + (conc_slope * (s_hi - s_mid)).abs()
            + conv_lo.abs().max(conv_hi.abs())
            + lin_const.abs()
            + lin_slope.abs() * s_hi;
        let slack1 = 64.0 * f64::EPSILON * part1_scale;

        let mut ub_lo = conc_val
            + conc_slope * (s_lo - s_mid)
            + conv_lo
            + lin_const
            + lin_slope * s_lo
            + slack1;
        let mut ub_hi = conc_val
            + conc_slope * (s_hi - s_mid)
            + conv_hi
            + lin_const
            + lin_slope * s_hi
            + slack1;

        // Part 2: exact piecewise DC linear upper bound on `-0.5 * G(s)` where
        // `G(s) = min_{gb in [0, gamma_b_max]} (ln(1 + gb * n(s)) + c(s) / (1 + gb * n(s)))`.
        let q0 = self.alpha - self.delta0;
        let q1 = self.beta - self.k * self.delta0;
        let q_lo = q0 + q1 * s_lo;
        let q_hi = q0 + q1 * s_hi;
        let n_lo = 1.0 + self.k * s_lo;
        let n_hi = 1.0 + self.k * s_hi;

        let ub = if q_lo <= 0.0 && q_hi <= 0.0 {
            ub_lo.max(ub_hi)
        } else if q_lo >= 0.0 && q_hi >= 0.0 {
            let bn_lo = (self.alpha + self.beta * s_lo) / n_lo;
            let bn_hi = (self.alpha + self.beta * s_hi) / n_hi;
            let md_min = (bn_lo.min(bn_hi) - self.delta0).max(0.0);
            let md_max = (bn_lo.max(bn_hi) - self.delta0).max(0.0);
            let c_min = (n_lo * md_min * md_min) / self.sigma_w_sq;
            let c_max = (n_hi * md_max * md_max) / self.sigma_w_sq;

            if c_max <= 1.0 {
                // Regime 1: gb_hat == 0 everywhere; `-q(s)^2 / (2 * sw2 * n(s))` is concave.
                let q_mid = q0 + q1 * s_mid;
                let n_mid = 1.0 + self.k * s_mid;
                let v_m = -inv_2sw2 * (q_mid * q_mid) / n_mid;
                let sl_m = -inv_2sw2 * (2.0 * q_mid * q1 * n_mid - q_mid * q_mid * self.k)
                    / (n_mid * n_mid);
                let slack = 64.0 * f64::EPSILON * (v_m.abs() + (sl_m * (s_hi - s_mid)).abs());
                ub_lo += v_m + sl_m * (s_lo - s_mid) + slack;
                ub_hi += v_m + sl_m * (s_hi - s_mid) + slack;
                ub_lo.max(ub_hi)
            } else if self.gamma_b_max == 0.0 || c_min >= 1.0 + self.gamma_b_max * n_hi {
                // Regime 3: gb_hat == gamma_b_max everywhere.
                let u_lo = 1.0 + self.gamma_b_max * n_lo;
                let u_hi = 1.0 + self.gamma_b_max * n_hi;
                if self.gamma_b_max * n_hi > 1024.0 {
                    // When gamma_b_max * n_hi is large, the partial-fraction DC split
                    // `1/(n*(1 + g*n)) = 1/n - g/(1 + g*n)` suffers catastrophic
                    // cancellation of O(g * n). Bound `-0.5 * ln(1 + g * n(s))` via
                    // its exact convex secant and `-0.5 * c(s) / (1 + g * n(s))`
                    // directly without subtraction:
                    //   `md(s)^2 / (sw2 / n(s) + g * sw2) >= md_min^2 / (sw2 / n_lo + g * sw2)`.
                    let denom_max = self.sigma_w_sq / n_lo + self.gamma_b_max * self.sigma_w_sq;
                    let quad_ub = -0.5 * (md_min * md_min) / denom_max;
                    ub_lo += -0.5 * u_lo.ln() + quad_ub;
                    ub_hi += -0.5 * u_hi.ln() + quad_ub;
                    ub_lo.max(ub_hi)
                } else {
                    // Well-conditioned partial-fraction DC split:
                    //   concave: `-q(s)^2 / (2 * sw2 * n(s))`
                    //   convex:  `-0.5 * ln(1 + g * n(s)) + g * q(s)^2 / (2 * sw2 * (1 + g * n(s)))`
                    let q_mid = q0 + q1 * s_mid;
                    let n_mid = 1.0 + self.k * s_mid;
                    let v_m = -inv_2sw2 * (q_mid * q_mid) / n_mid;
                    let sl_m = -inv_2sw2 * (2.0 * q_mid * q1 * n_mid - q_mid * q_mid * self.k)
                        / (n_mid * n_mid);
                    let cv_lo =
                        -0.5 * u_lo.ln() + (inv_2sw2 * self.gamma_b_max * q_lo * q_lo) / u_lo;
                    let cv_hi =
                        -0.5 * u_hi.ln() + (inv_2sw2 * self.gamma_b_max * q_hi * q_hi) / u_hi;
                    let slack = 64.0
                        * f64::EPSILON
                        * (v_m.abs()
                            + (sl_m * (s_hi - s_mid)).abs()
                            + cv_lo.abs().max(cv_hi.abs()));
                    ub_lo += v_m + sl_m * (s_lo - s_mid) + cv_lo + slack;
                    ub_hi += v_m + sl_m * (s_hi - s_mid) + cv_hi + slack;
                    ub_lo.max(ub_hi)
                }
            } else if c_min > 1.0
                && c_max < 1.0 + self.gamma_b_max * n_lo
                && q_lo > 0.0
                && q_hi > 0.0
            {
                // Regime 2: strictly interior gb_hat; `-0.5 * (1 + ln(c(s)))` splits into
                // concave `+0.5 * ln(n(s))` and convex `-ln(q(s))`.
                let n_mid = 1.0 + self.k * s_mid;
                let const_g = -0.5 + 0.5 * self.sigma_w_sq.ln();
                let v_m = 0.5 * n_mid.ln();
                let sl_m = 0.5 * self.k / n_mid;
                ub_lo += const_g + v_m + sl_m * (s_lo - s_mid) - q_lo.ln();
                ub_hi += const_g + v_m + sl_m * (s_hi - s_mid) - q_hi.ln();
                ub_lo.max(ub_hi)
            } else {
                // Transition interval crossing regime boundary: monotone box lower bound on G.
                // On [s_lo, s_hi], n(s) <= n_hi expands the feasible u = 1 + gb * n(s) range to
                // [1, 1 + gamma_b_max * n_hi], and c(s) >= c_min; h(u) = ln(u) + c_min / u is
                // minimized over [1, U_max] at u_opt = c_min.clamp(1.0, U_max).
                let u_opt = c_min.clamp(1.0, 1.0 + self.gamma_b_max * n_hi);
                let g_min = u_opt.ln() + c_min / u_opt;
                ub_lo.max(ub_hi) - 0.5 * g_min
            }
        } else {
            // Transition interval where q(s) crosses 0: G(s) >= 0.
            ub_lo.max(ub_hi)
        };

        ub.is_finite().then_some(ub)
    }
}

/// Numerically stable `ln(exp(a) + exp(b) + exp(c))` for finite inputs.
fn logsumexp_3(a: f64, b: f64, c: f64) -> f64 {
    let m = a.max(b).max(c);
    if !m.is_finite() {
        return m;
    }
    m + ((a - m).exp() + (b - m).exp() + (c - m).exp()).ln()
}

/// Standard normal error function `erf(x)` for moderate `|x|` (`|x| <= 2.5 / sqrt(2)`)
/// using the convergent Kummer/Taylor series
/// `erf(x) = (2 / sqrt(pi)) * exp(-x^2) * sum_{n>=0} (2^n * x^(2n+1)) / (2n+1)!!`.
fn erf_series(x: f64) -> f64 {
    let x2 = x * x;
    let mut term = x;
    let mut total = x;
    for n in 1..60usize {
        term *= (2.0 * x2) / ((2 * n + 1) as f64);
        total += term;
        if term.abs() <= 1e-17 * total.abs() {
            break;
        }
    }
    (2.0 / std::f64::consts::PI.sqrt()) * (-x2).exp() * total
}

/// Standard normal Mills ratio `(1 - Phi(u)) / phi(u)` for `u >= 2.5` via the
/// 80-term Laplace continued fraction `1 / (u + 1 / (u + 2 / (u + ...)))`.
fn mills_ratio(u: f64) -> f64 {
    let mut cf = 0.0_f64;
    for k in (1..=80usize).rev() {
        cf = (k as f64) / (u + cf);
    }
    1.0 / (u + cf)
}

/// Accurate `ln(Phi(z))` across the real line without tail underflow.
fn log_norm_cdf(z: f64) -> f64 {
    const TAIL_CUTOFF: f64 = 2.5;
    let half_ln_2pi = 0.5 * (2.0 * std::f64::consts::PI).ln();
    if z <= -TAIL_CUTOFF {
        let u = -z;
        -0.5 * u * u - half_ln_2pi + mills_ratio(u).ln()
    } else if z >= TAIL_CUTOFF {
        let tail = (-0.5 * z * z - half_ln_2pi).exp() * mills_ratio(z);
        (-tail).ln_1p()
    } else {
        let p = 0.5 * (1.0 + erf_series(z / std::f64::consts::SQRT_2));
        p.ln()
    }
}

/// Exact right-tail censored Gaussian log-likelihood ratio
/// `ln(P_1(X >= m_mid + clip_bound) / P_0(X >= m_mid + clip_bound))` for
/// `m_1 - m_0 = delta > 0`, conditional variance `v_tilde > 0`, and
/// `clip_bound > 0`.
///
/// Uses the cancellation-free Mills-ratio factorization when both tails lie in
/// the far upper regime (`(clip_bound - 0.5 * delta) / sqrt(v_tilde) >= 2.5`).
fn censored_gaussian_right_log_lr(delta: f64, v_tilde: f64, clip_bound: f64) -> Option<f64> {
    let sigma = v_tilde.sqrt();
    if !sigma.is_finite() || sigma <= 0.0 {
        return None;
    }
    let u_a = (clip_bound - 0.5 * delta) / sigma;
    let u_b = (clip_bound + 0.5 * delta) / sigma;
    let ell = if u_a >= 2.5 {
        let m_a = mills_ratio(u_a);
        let m_b = mills_ratio(u_b);
        if !m_a.is_finite() || !m_b.is_finite() || m_a <= 0.0 || m_b <= 0.0 {
            return None;
        }
        (delta * clip_bound) / v_tilde + (m_a / m_b).ln()
    } else {
        log_norm_cdf(-u_a) - log_norm_cdf(-u_b)
    };
    ell.is_finite().then_some(ell)
}

/// Division-free O(1)-per-frame Kalman / Conjugate-Bayes `RI+AR(1)` test
/// martingale for Identity.
///
/// Enforces shared predictive variance (zero quadratic negative-tail exploit),
/// conservative upper variance bounds (`sigma_w`, `tau_b`),
/// `0.0 <= rho_ar < 1.0`, `rho_subj >= 0.75` (via [`Self::new`]), and
/// `tau_b == 0.0` safety without dividing by `(1 - rho_ar)` or `tau_b^2`.
#[derive(Clone, Debug, PartialEq)]
pub struct RiAr1IdentityMartingale {
    mu0: f64,
    mu1: f64,
    sigma_w_sq: f64,
    tau_b_sq: f64,
    rho_ar: f64,
    clip_bound: f64,
    t: u32,
    prev_x: f64,
    omega_sum: f64,
    weighted_y_sum: f64,
    log_e: f64,
}

impl RiAr1IdentityMartingale {
    /// Constructs a validated `RI+AR(1)` identity martingale with the default
    /// conservative subject-persistence floor `rho_subj >= 0.75`.
    ///
    /// Returns `None` if any parameter is non-finite, `mu1 <= mu0`,
    /// `sigma_w <= 0.0`, `tau_b < 0.0`, `rho_ar` is outside `[0.0, 1.0)`,
    /// `clip_bound <= 0.0`, or implied `rho_subj = tau_b^2 / (tau_b^2 + sigma_w^2) < 0.75`.
    #[must_use]
    pub fn new(
        mu0: f64,
        mu1: f64,
        sigma_w: f64,
        tau_b: f64,
        rho_ar: f64,
        clip_bound: f64,
    ) -> Option<Self> {
        Self::new_with_min_rho_subj(
            mu0,
            mu1,
            sigma_w,
            tau_b,
            rho_ar,
            clip_bound,
            DEFAULT_MIN_RHO_SUBJ,
        )
    }

    /// Constructs a validated `RI+AR(1)` identity martingale with an explicit
    /// minimum subject-persistence floor `min_rho_subj in [0.0, 1.0)`.
    ///
    /// Setting `min_rho_subj = 0.0` allows `tau_b = 0.0` (pure AR(1)) without
    /// division by zero. Returns `None` on any invalid or non-finite parameter.
    #[must_use]
    pub fn new_with_min_rho_subj(
        mu0: f64,
        mu1: f64,
        sigma_w: f64,
        tau_b: f64,
        rho_ar: f64,
        clip_bound: f64,
        min_rho_subj: f64,
    ) -> Option<Self> {
        if !mu0.is_finite()
            || !mu1.is_finite()
            || !sigma_w.is_finite()
            || !tau_b.is_finite()
            || !rho_ar.is_finite()
            || !clip_bound.is_finite()
            || !min_rho_subj.is_finite()
        {
            return None;
        }
        if mu1 <= mu0 || !(mu1 - mu0).is_finite() {
            return None;
        }
        if sigma_w <= 0.0 || tau_b < 0.0 || clip_bound <= 0.0 {
            return None;
        }
        if !(0.0..1.0).contains(&rho_ar) || !(0.0..1.0).contains(&min_rho_subj) {
            return None;
        }
        let one_minus_rho_sq = (1.0 - rho_ar) * (1.0 + rho_ar);
        if !one_minus_rho_sq.is_finite() || one_minus_rho_sq <= 0.0 {
            return None;
        }
        let sigma_w_sq = sigma_w * sigma_w;
        let tau_b_sq = tau_b * tau_b;
        let total_var = tau_b_sq + sigma_w_sq;
        if !sigma_w_sq.is_finite()
            || sigma_w_sq <= 0.0
            || !tau_b_sq.is_finite()
            || !total_var.is_finite()
            || total_var <= 0.0
        {
            return None;
        }
        let rho_subj = tau_b_sq / total_var;
        if !rho_subj.is_finite() || rho_subj < min_rho_subj {
            return None;
        }
        Some(Self {
            mu0,
            mu1,
            sigma_w_sq,
            tau_b_sq,
            rho_ar,
            clip_bound,
            t: 0,
            prev_x: 0.0,
            omega_sum: 0.0,
            weighted_y_sum: 0.0,
            log_e: 0.0,
        })
    }

    /// Resets sequential state to `t = 0`, `log_e = 0.0`.
    pub fn reset(&mut self) {
        self.t = 0;
        self.prev_x = 0.0;
        self.omega_sum = 0.0;
        self.weighted_y_sum = 0.0;
        self.log_e = 0.0;
    }

    /// Updates state in O(1) without dividing by `(1 - rho_ar)` or `tau_b^2`.
    ///
    /// Applies predictable symmetric censoring around the conditional midpoint
    /// `m_mid = 0.5 * (m_0 + m_1)` on `[m_mid - clip_bound, m_mid + clip_bound]`,
    /// scoring boundary-censored observations with their exact Gaussian tail
    /// probability mass ratio so `E_{H0}[e_t | F_{t-1}] = 1` holds for all
    /// valid parameterizations (including null means outside
    /// `[-clip_bound, +clip_bound]`). Conditioning state tracks the uncensored
    /// observation history so subsequent conditional laws `X_t | X_{1:t-1}`
    /// remain exact. Returns `None` if `!x_t.is_finite()` or on arithmetic
    /// overflow, leaving state unchanged.
    #[must_use]
    pub fn update(&mut self, x_t: f64) -> Option<f64> {
        if !x_t.is_finite() {
            return None;
        }
        let next_t = self.t.checked_add(1)?;

        let (m_mid, delta, v_tilde, omega_new, weighted_y_new) = if self.t == 0 {
            let v1 = self.tau_b_sq + self.sigma_w_sq;
            let mu_mid = 0.5 * (self.mu0 + self.mu1);
            let delta = self.mu1 - self.mu0;
            (
                mu_mid,
                delta,
                v1,
                1.0 / self.sigma_w_sq,
                x_t / self.sigma_w_sq,
            )
        } else {
            let one_minus_rho = 1.0 - self.rho_ar;
            let one_plus_rho = 1.0 + self.rho_ar;
            let inv_denom_b = 1.0 / (1.0 + self.tau_b_sq * self.omega_sum);
            let v_b = self.tau_b_sq * inv_denom_b;
            let mu_mid = 0.5 * (self.mu0 + self.mu1);
            let b_hat_mid = v_b * (self.weighted_y_sum - mu_mid * self.omega_sum);
            let m_mid = self.rho_ar * self.prev_x + one_minus_rho * (mu_mid + b_hat_mid);
            // Exact cancellation-free mean separation `m_1 - m_0`:
            // `(1 - rho_ar) * (mu1 - mu0) / (1 + tau_b^2 * omega_sum)`.
            let delta = one_minus_rho * (self.mu1 - self.mu0) * inv_denom_b;
            let v_tilde = one_minus_rho * one_minus_rho * v_b
                + one_minus_rho * one_plus_rho * self.sigma_w_sq;
            let denom = one_plus_rho * self.sigma_w_sq;
            let omega_new = self.omega_sum + one_minus_rho / denom;
            let weighted_y_new = self.weighted_y_sum + (x_t - self.rho_ar * self.prev_x) / denom;
            (m_mid, delta, v_tilde, omega_new, weighted_y_new)
        };

        if !m_mid.is_finite()
            || !delta.is_finite()
            || delta <= 0.0
            || !v_tilde.is_finite()
            || v_tilde <= 0.0
        {
            return None;
        }
        let u = x_t - m_mid;
        if !u.is_finite() {
            return None;
        }
        let ell_t = if u >= self.clip_bound {
            censored_gaussian_right_log_lr(delta, v_tilde, self.clip_bound)?
        } else if u <= -self.clip_bound {
            -censored_gaussian_right_log_lr(delta, v_tilde, self.clip_bound)?
        } else {
            // Algebraically identical to ((x_t - m0)^2 - (x_t - m1)^2) / (2 * v_tilde)
            // while avoiding squaring cancellation.
            (delta * u) / v_tilde
        };
        let next_log_e = self.log_e + ell_t;
        if !next_log_e.is_finite() || !omega_new.is_finite() || !weighted_y_new.is_finite() {
            return None;
        }

        self.t = next_t;
        self.prev_x = x_t;
        self.omega_sum = omega_new;
        self.weighted_y_sum = weighted_y_new;
        self.log_e = next_log_e;
        Some(self.log_e)
    }

    /// Current cumulative log e-value (`0.0` before any valid frame).
    #[must_use]
    pub fn log_e(&self) -> f64 {
        self.log_e
    }

    /// Number of valid frames processed since initialization or [`Self::reset`].
    #[must_use]
    pub fn frames(&self) -> u32 {
        self.t
    }

    /// Asymptotic Sherman-Morrison effective sample size ceiling
    /// `1 / rho_subj = (tau_b^2 + sigma_w^2) / tau_b^2` (`f64::INFINITY` when `tau_b == 0`).
    #[must_use]
    pub fn n_eff_ceiling(&self) -> f64 {
        if self.tau_b_sq <= 0.0 {
            f64::INFINITY
        } else {
            (self.tau_b_sq + self.sigma_w_sq) / self.tau_b_sq
        }
    }
}

/// Shifted-statistic Composite-Null `RI+AR(1)` Profile-Null Universal
/// Inference (UI) PAD e-process.
///
/// Certifies a conservative global upper bound over symmetric
/// `rho_0 in [-0.999, +0.999]` (25-point log-spaced `s = (1 - rho) / (1 + rho)`
/// grid plus piecewise Difference-of-Convex best-first branch-and-bound) and
/// closed-form Sherman-Morrison `gamma_b = tau_b^2 / sigma_w^2 in [0, gamma_b_max]`
/// from 6 shifted O(1) running scalars (`d_k = X_k - X_1`, avoiding mean-`1e6`
/// catastrophic cancellation). Evaluates exact uncensored Gaussian densities so
/// the Universal Inference inequality `E_{P0}[E_t] <= 1` holds conservatively
/// for every null parameterization `P0 in H_0`, including multimodal surfaces.
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileNullAr1PadEProcess {
    mu0_max: f64,
    mu1: f64,
    sigma_w_model: f64,
    tau_b_max: f64,
    tau_b_num: f64,
    rho1_grid: [f64; 3],
    t: u32,
    x_first: f64,
    x_last: f64,
    sum_int: f64,
    sq_int: f64,
    cross_lag: f64,
    last_log_e: f64,
    last_rho0_hat: f64,
    last_gamma_b_hat: f64,
}

/// Sufficient shifted statistics (`d_k = X_k - X_1`) for `t >= 2` in
/// [`ProfileNullAr1PadEProcess`].
#[derive(Clone, Copy)]
struct ShiftedStats {
    t: u32,
    x_first: f64,
    d_t: f64,
    sum_int: f64,
    sq_int: f64,
    cross_lag: f64,
}

impl ProfileNullAr1PadEProcess {
    /// Constructs a validated Composite-Null `RI+AR(1)` Profile-Null UI PAD e-process.
    ///
    /// Returns `None` if any parameter is non-finite, `mu1 <= mu0_max`,
    /// `sigma_w_model <= 0.0`, `tau_b_max < 0.0`, `tau_b_num < 0.0`,
    /// or any `rho1_grid` entry is outside `(-1.0, 1.0)`.
    #[must_use]
    pub fn new(
        mu0_max: f64,
        mu1: f64,
        sigma_w_model: f64,
        tau_b_max: f64,
        tau_b_num: f64,
        rho1_grid: [f64; 3],
    ) -> Option<Self> {
        if !mu0_max.is_finite()
            || !mu1.is_finite()
            || !sigma_w_model.is_finite()
            || !tau_b_max.is_finite()
            || !tau_b_num.is_finite()
        {
            return None;
        }
        if mu1 <= mu0_max || !(mu1 - mu0_max).is_finite() {
            return None;
        }
        if sigma_w_model <= 0.0 || tau_b_max < 0.0 || tau_b_num < 0.0 {
            return None;
        }
        let sigma_w_sq = sigma_w_model * sigma_w_model;
        if !sigma_w_sq.is_finite() || sigma_w_sq <= 0.0 {
            return None;
        }
        let gamma_b_max = (tau_b_max * tau_b_max) / sigma_w_sq;
        let gamma_b_num = (tau_b_num * tau_b_num) / sigma_w_sq;
        if !gamma_b_max.is_finite() || !gamma_b_num.is_finite() {
            return None;
        }
        for &r1 in &rho1_grid {
            if !r1.is_finite() || r1 <= -1.0 || r1 >= 1.0 {
                return None;
            }
            let one_m_r2 = (1.0 - r1) * (1.0 + r1);
            if !one_m_r2.is_finite() || one_m_r2 <= 0.0 {
                return None;
            }
        }
        Some(Self {
            mu0_max,
            mu1,
            sigma_w_model,
            tau_b_max,
            tau_b_num,
            rho1_grid,
            t: 0,
            x_first: 0.0,
            x_last: 0.0,
            sum_int: 0.0,
            sq_int: 0.0,
            cross_lag: 0.0,
            last_log_e: 0.0,
            last_rho0_hat: 0.0,
            last_gamma_b_hat: 0.0,
        })
    }

    /// Resets sequential state to `t = 0`, `log_e = 0.0`.
    pub fn reset(&mut self) {
        self.t = 0;
        self.x_first = 0.0;
        self.x_last = 0.0;
        self.sum_int = 0.0;
        self.sq_int = 0.0;
        self.cross_lag = 0.0;
        self.last_log_e = 0.0;
        self.last_rho0_hat = 0.0;
        self.last_gamma_b_hat = 0.0;
    }

    /// Evaluates the shifted-statistic Gaussian log-density core (omitting the
    /// shared `-0.5 * t * ln(2 * pi * sigma_w^2)` term that cancels identically
    /// in the log-likelihood ratio) at fixed `(mu, rho, gamma_b)` for `t >= 2`.
    #[inline]
    fn shifted_core_fixed(
        stats: &ShiftedStats,
        sigma_w_sq: f64,
        mu: f64,
        rho: f64,
        gamma_b: f64,
    ) -> f64 {
        let tm1 = f64::from(stats.t - 1);
        let one_m_r = 1.0 - rho;
        let one_p_r = 1.0 + rho;
        let one_m_r2 = one_m_r * one_p_r;
        let n_eff = 1.0 + tm1 * (one_m_r / one_p_r);
        let b_d = (stats.d_t + one_m_r * stats.sum_int) / one_p_r;
        let a_d = ((1.0 + rho * rho) * stats.sq_int + stats.d_t * stats.d_t
            - 2.0 * rho * stats.cross_lag)
            / one_m_r2;
        let resid = (a_d - (b_d * b_d) / n_eff).max(0.0);
        let delta = mu - stats.x_first;
        let mean_diff = delta - b_d / n_eff;
        let c_quad = (n_eff * mean_diff * mean_diff) / sigma_w_sq;
        let u = 1.0 + gamma_b * n_eff;
        -0.5 * (tm1 * one_m_r2.ln() + u.ln() + resid / sigma_w_sq + c_quad / u)
    }

    /// Evaluates the profiled composite-null log-density core at a candidate
    /// `rho0 in [-0.999, +0.999]` with closed-form constrained `mu <= mu0_max`
    /// and Sherman-Morrison `gamma_b in [0, gamma_b_max]` for `t >= 2`.
    #[inline]
    fn shifted_core_profile_null(
        stats: &ShiftedStats,
        sigma_w_sq: f64,
        mu0_max: f64,
        gamma_b_max: f64,
        rho0: f64,
    ) -> (f64, f64) {
        let tm1 = f64::from(stats.t - 1);
        let one_m_r = 1.0 - rho0;
        let one_p_r = 1.0 + rho0;
        let one_m_r2 = one_m_r * one_p_r;
        let n_eff = 1.0 + tm1 * (one_m_r / one_p_r);
        let b_d = (stats.d_t + one_m_r * stats.sum_int) / one_p_r;
        let a_d = ((1.0 + rho0 * rho0) * stats.sq_int + stats.d_t * stats.d_t
            - 2.0 * rho0 * stats.cross_lag)
            / one_m_r2;
        let resid = (a_d - (b_d * b_d) / n_eff).max(0.0);
        let b_over_n = b_d / n_eff;
        let delta_hat = (mu0_max - stats.x_first).min(b_over_n);
        let mean_diff = delta_hat - b_over_n;
        let c_quad = (n_eff * mean_diff * mean_diff) / sigma_w_sq;
        let gamma_b_hat = ((c_quad - 1.0) / n_eff).clamp(0.0, gamma_b_max);
        let u_hat = 1.0 + gamma_b_hat * n_eff;
        let core = -0.5 * (tm1 * one_m_r2.ln() + u_hat.ln() + resid / sigma_w_sq + c_quad / u_hat);
        (core, gamma_b_hat)
    }

    /// Updates the 6 shifted scalars from uncensored `x_t`, profiles the
    /// composite null over `rho_0 in [-0.999, +0.999]` and
    /// `gamma_b in [0, gamma_b_max]`, and returns `Some(log_e)`.
    ///
    /// Returns `None` on non-finite input or overflow without mutating state.
    #[must_use]
    pub fn update(&mut self, x_t: f64) -> Option<f64> {
        if !x_t.is_finite() {
            return None;
        }
        let next_t = self.t.checked_add(1)?;
        let x = x_t;

        let (next_x_first, next_x_last, next_sum_int, next_sq_int, next_cross_lag) = match self.t {
            0 => (x, x, 0.0, 0.0, 0.0),
            1 => (self.x_first, x, 0.0, 0.0, 0.0),
            _ => {
                let d_prev = self.x_last - self.x_first;
                let d_new = x - self.x_first;
                (
                    self.x_first,
                    x,
                    self.sum_int + d_prev,
                    self.sq_int + d_prev * d_prev,
                    self.cross_lag + d_new * d_prev,
                )
            }
        };

        if !next_sum_int.is_finite() || !next_sq_int.is_finite() || !next_cross_lag.is_finite() {
            return None;
        }

        let sigma_w_sq = self.sigma_w_model * self.sigma_w_model;
        let gamma_b_max = (self.tau_b_max * self.tau_b_max) / sigma_w_sq;
        let gamma_b_num = (self.tau_b_num * self.tau_b_num) / sigma_w_sq;

        let (log_p1_core, log_p0_core, rho0_hat, gamma_b_hat) = if next_t == 1 {
            let diff_1 = next_x_first - self.mu1;
            let c1 = (diff_1 * diff_1) / sigma_w_sq;
            let u1 = 1.0 + gamma_b_num;
            let num_core = -0.5 * (u1.ln() + c1 / u1);

            let mu_hat = self.mu0_max.min(next_x_first);
            let diff_0 = next_x_first - mu_hat;
            let c0 = (diff_0 * diff_0) / sigma_w_sq;
            let gb_hat = (c0 - 1.0).clamp(0.0, gamma_b_max);
            let u0 = 1.0 + gb_hat;
            let den_core = -0.5 * (u0.ln() + c0 / u0);
            (num_core, den_core, 0.0, gb_hat)
        } else {
            let stats = ShiftedStats {
                t: next_t,
                x_first: next_x_first,
                d_t: next_x_last - next_x_first,
                sum_int: next_sum_int,
                sq_int: next_sq_int,
                cross_lag: next_cross_lag,
            };
            let c0 = Self::shifted_core_fixed(
                &stats,
                sigma_w_sq,
                self.mu1,
                self.rho1_grid[0],
                gamma_b_num,
            );
            let c1 = Self::shifted_core_fixed(
                &stats,
                sigma_w_sq,
                self.mu1,
                self.rho1_grid[1],
                gamma_b_num,
            );
            let c2 = Self::shifted_core_fixed(
                &stats,
                sigma_w_sq,
                self.mu1,
                self.rho1_grid[2],
                gamma_b_num,
            );
            if !c0.is_finite() || !c1.is_finite() || !c2.is_finite() {
                return None;
            }
            let num_core = logsumexp_3(c0, c1, c2) - 3.0_f64.ln();

            let s_grid = profile_s_grid();
            let eval_null_s = |s: f64| -> Option<(f64, f64, f64)> {
                let rho0 = ((1.0 - s) / (1.0 + s)).clamp(-PROFILE_RHO_MAX, PROFILE_RHO_MAX);
                let (val, gb) = Self::shifted_core_profile_null(
                    &stats,
                    sigma_w_sq,
                    self.mu0_max,
                    gamma_b_max,
                    rho0,
                );
                if val.is_finite() && gb.is_finite() {
                    Some((val, gb, rho0))
                } else {
                    None
                }
            };

            let (mut best_val, mut best_gb, mut best_rho) = eval_null_s(s_grid[0])?;
            for &s_cand in s_grid.iter().skip(1) {
                let (val, gb, rho0) = eval_null_s(s_cand)?;
                if val > best_val {
                    best_val = val;
                    best_gb = gb;
                    best_rho = rho0;
                }
            }

            let dc = DcProfileCoeffs::from_stats(&stats, sigma_w_sq, self.mu0_max, gamma_b_max);
            let mut heap: BinaryHeap<ProfileBracket> =
                BinaryHeap::with_capacity(PROFILE_S_GRID_LEN + PROFILE_BNB_MAX_SPLITS);
            for w in s_grid.windows(2) {
                let ub = dc.interval_upper_bound(w[0], w[1])?;
                if ub > best_val {
                    heap.push(ProfileBracket {
                        ub,
                        s_lo: w[0],
                        s_hi: w[1],
                    });
                }
            }

            let mut splits = 0usize;
            while splits < PROFILE_BNB_MAX_SPLITS {
                let Some(top) = heap.pop() else {
                    break;
                };
                if top.ub <= best_val + PROFILE_BNB_TOL || top.s_hi <= top.s_lo * (1.0 + 1e-14) {
                    heap.push(top);
                    break;
                }
                let s_mid = (top.s_lo * top.s_hi).sqrt();
                let (val, gb, rho0) = eval_null_s(s_mid)?;
                if val > best_val {
                    best_val = val;
                    best_gb = gb;
                    best_rho = rho0;
                }
                splits += 1;
                for (a, b) in [(top.s_lo, s_mid), (s_mid, top.s_hi)] {
                    let ub_sub = dc.interval_upper_bound(a, b)?;
                    if ub_sub > best_val {
                        heap.push(ProfileBracket {
                            ub: ub_sub,
                            s_lo: a,
                            s_hi: b,
                        });
                    }
                }
            }

            // Use the certified global upper bound as the denominator so the
            // Universal Inference inequality E_{P0}[E_t] <= 1 holds conservatively
            // even across multimodal null surfaces.
            let global_ub = heap.peek().map_or(best_val, |top| best_val.max(top.ub));
            (num_core, global_ub, best_rho, best_gb)
        };

        let next_log_e = log_p1_core - log_p0_core;
        if !next_log_e.is_finite() || !rho0_hat.is_finite() || !gamma_b_hat.is_finite() {
            return None;
        }

        self.t = next_t;
        self.x_first = next_x_first;
        self.x_last = next_x_last;
        self.sum_int = next_sum_int;
        self.sq_int = next_sq_int;
        self.cross_lag = next_cross_lag;
        self.last_log_e = next_log_e;
        self.last_rho0_hat = rho0_hat;
        self.last_gamma_b_hat = gamma_b_hat;
        Some(self.last_log_e)
    }

    /// Most recent log e-value (`0.0` before any valid frame).
    #[must_use]
    pub fn log_e(&self) -> f64 {
        self.last_log_e
    }

    /// Most recent profiled null autocorrelation `rho0_hat in [-0.999, +0.999]`.
    #[must_use]
    pub fn last_rho0_hat(&self) -> f64 {
        self.last_rho0_hat
    }

    /// Most recent closed-form Sherman-Morrison `gamma_b_hat in [0, gamma_b_max]`.
    #[must_use]
    pub fn last_gamma_b_hat(&self) -> f64 {
        self.last_gamma_b_hat
    }

    /// Number of valid frames processed since initialization or [`Self::reset`].
    #[must_use]
    pub fn frames(&self) -> u32 {
        self.t
    }
}

/// Waudby-Smith-Ramdas predictable bounded betting supermartingale on `U_t in [0, 1]`.
///
/// Requires an explicit `F_{t-1}`-predictable conditional null mean bound `m0_t`
/// per step; a static marginal `m0` is valid ONLY for independent trial/session
/// sequences (never raw intra-session correlated frames).
#[derive(Clone, Debug, PartialEq)]
pub struct BoundedBettingEProcess {
    lambda_max: f64,
    c_cap: f64,
    wealth_log: f64,
    sum_u: f64,
    sum_u_sq: f64,
    t: u32,
}

impl BoundedBettingEProcess {
    /// Constructs a validated predictable bounded betting e-process.
    ///
    /// Returns `None` unless `lambda_max > 0.0`, `0.0 < c_cap < 1.0`, and both
    /// parameters are finite.
    #[must_use]
    pub fn new(lambda_max: f64, c_cap: f64) -> Option<Self> {
        if !lambda_max.is_finite() || !c_cap.is_finite() {
            return None;
        }
        if lambda_max <= 0.0 || c_cap <= 0.0 || c_cap >= 1.0 {
            return None;
        }
        Some(Self {
            lambda_max,
            c_cap,
            wealth_log: 0.0,
            sum_u: 0.0,
            sum_u_sq: 0.0,
            t: 0,
        })
    }

    /// Resets sequential state to `t = 0`, `wealth_log = 0.0`.
    pub fn reset(&mut self) {
        self.wealth_log = 0.0;
        self.sum_u = 0.0;
        self.sum_u_sq = 0.0;
        self.t = 0;
    }

    /// Updates wealth using a predictable aGRAPA bet clamped to
    /// `[0.0, min(lambda_max, c_cap / m0_t)]`.
    ///
    /// Validates `0.0 <= u_t <= 1.0`, `0.0 < m0_t < 1.0`, and finiteness of
    /// both arguments; returns `None` without mutating state on any violation.
    #[must_use]
    pub fn update(&mut self, u_t: f64, m0_t: f64) -> Option<f64> {
        if !u_t.is_finite() || !m0_t.is_finite() {
            return None;
        }
        if !(0.0..=1.0).contains(&u_t) || m0_t <= 0.0 || m0_t >= 1.0 {
            return None;
        }
        let next_t = self.t.checked_add(1)?;

        // Predictable regularized mean and variance strictly from F_{t-1}.
        let n = f64::from(self.t);
        let denom_n = n + 1.0;
        let mu_hat = (0.5 + self.sum_u) / denom_n;
        let sse = (self.sum_u_sq - 2.0 * mu_hat * self.sum_u + n * mu_hat * mu_hat).max(0.0);
        let var_hat = (0.25 + sse) / denom_n;
        let diff = mu_hat - m0_t;
        let raw_lambda = diff / (var_hat + diff * diff);
        let upper = self.lambda_max.min(self.c_cap / m0_t);
        let lambda = raw_lambda.clamp(0.0, upper);

        let factor = 1.0 + lambda * (u_t - m0_t);
        if !factor.is_finite() || factor <= 0.0 {
            return None;
        }
        let next_wealth_log = self.wealth_log + factor.ln();
        if !next_wealth_log.is_finite() {
            return None;
        }

        self.wealth_log = next_wealth_log;
        self.sum_u += u_t;
        self.sum_u_sq += u_t * u_t;
        self.t = next_t;
        Some(self.wealth_log)
    }

    /// Current log wealth (`0.0` before any valid step).
    #[must_use]
    pub fn log_e(&self) -> f64 {
        self.wealth_log
    }
}

/// Fixed-horizon-budget dependence-free Vovk-Wang bounded PAD e-process:
/// `E_t = (1 / t_max) * sum_{i=1}^{min(t, t_max)} (1 + lambda_fixed * (U_i - m0))`.
///
/// Monotone non-decreasing and pathwise dominated by `E_{t_max}`, guaranteeing
/// exact anytime validity `P(exists t <= t_max : E_t >= 1/alpha) <= alpha`
/// under arbitrary unknown `(rho_ar, rho_subj)`.
#[derive(Clone, Debug, PartialEq)]
pub struct FrameAveragedBoundedEProcess {
    m0: f64,
    lambda_fixed: f64,
    t_max: u32,
    e_sum: f64,
    t: u32,
}

impl FrameAveragedBoundedEProcess {
    /// Constructs a validated fixed-horizon-budget bounded PAD e-process.
    ///
    /// Returns `None` unless `t_max >= 1`, `0.0 < m0 < 1.0`,
    /// `0.0 < lambda_fixed <= 1.0 / m0`, and all floating-point parameters are finite.
    #[must_use]
    pub fn new(m0: f64, lambda_fixed: f64, t_max: u32) -> Option<Self> {
        if t_max == 0 || !m0.is_finite() || !lambda_fixed.is_finite() {
            return None;
        }
        if m0 <= 0.0 || m0 >= 1.0 {
            return None;
        }
        let max_lambda = 1.0 / m0;
        if !max_lambda.is_finite() || lambda_fixed <= 0.0 || lambda_fixed > max_lambda {
            return None;
        }
        Some(Self {
            m0,
            lambda_fixed,
            t_max,
            e_sum: 0.0,
            t: 0,
        })
    }

    /// Resets accumulated sum and frame counter to `0`.
    pub fn reset(&mut self) {
        self.e_sum = 0.0;
        self.t = 0;
    }

    /// Accumulates up to `t_max` bounded observations in `[0, 1]` and returns
    /// `Some(ln(E_t))`.
    ///
    /// Calls past `t_max` saturate without incrementing `e_sum` or `t`.
    /// Returns `None` on non-finite or out-of-`[0, 1]` `u_t` without mutating state.
    #[must_use]
    pub fn update(&mut self, u_t: f64) -> Option<f64> {
        if !u_t.is_finite() || !(0.0..=1.0).contains(&u_t) {
            return None;
        }
        if self.t < self.t_max {
            let e_i = (1.0 + self.lambda_fixed * (u_t - self.m0)).max(0.0);
            let next_sum = self.e_sum + e_i;
            if !next_sum.is_finite() {
                return None;
            }
            self.e_sum = next_sum;
            self.t += 1;
        }
        Some(self.log_e())
    }

    /// Current log e-value `ln(e_sum / t_max)` (`f64::NEG_INFINITY` when `e_sum == 0.0`).
    #[must_use]
    pub fn log_e(&self) -> f64 {
        if self.e_sum <= 0.0 {
            f64::NEG_INFINITY
        } else {
            (self.e_sum / f64::from(self.t_max)).ln()
        }
    }

    /// Number of accumulated frames (saturates at `t_max`).
    #[must_use]
    pub fn frames(&self) -> u32 {
        self.t
    }
}

/// Distribution-free damped and capped Fan-Jiao-Wang (2024) conditional
/// mean-variance e-variable:
/// `(1 - damp_weight) + damp_weight * min((x_t - mu_t)_+^2 / sigma_t^2, e_cap)`.
///
/// Returns `None` if any input is non-finite, `sigma_t <= 0.0`,
/// `damp_weight` is outside `(0.0, 1.0]`, or `e_cap <= 0.0`.
#[must_use]
pub fn fan_jiao_wang_mv_e(
    x_t: f64,
    mu_t: f64,
    sigma_t: f64,
    damp_weight: f64,
    e_cap: f64,
) -> Option<f64> {
    if !x_t.is_finite()
        || !mu_t.is_finite()
        || !sigma_t.is_finite()
        || !damp_weight.is_finite()
        || !e_cap.is_finite()
    {
        return None;
    }
    if sigma_t <= 0.0 || damp_weight <= 0.0 || damp_weight > 1.0 || e_cap <= 0.0 {
        return None;
    }
    let e_capped = if x_t <= mu_t {
        0.0
    } else {
        let z = (x_t - mu_t) / sigma_t;
        (z * z).min(e_cap)
    };
    let out = (1.0 - damp_weight) + damp_weight * e_capped;
    if out.is_finite() {
        Some(out)
    } else {
        None
    }
}

/// Vovk-Wang arithmetic e-merging across arbitrarily dependent log-e-values in
/// log space: `ln(sum_j (w_j / sum_i w_i) * exp(log_e_j))`.
///
/// Rejects empty slices, mismatched lengths, negative or non-finite weights,
/// all-zero weights, and `NaN` or `+inf` entries in `log_e_values`. Channels
/// with `log_e == f64::NEG_INFINITY` represent exact zero wealth (`E_j = 0`)
/// and are handled cleanly without `NaN`.
#[must_use]
pub fn vovk_wang_arithmetic_merge_log_e(log_e_values: &[f64], weights: &[f64]) -> Option<f64> {
    if log_e_values.is_empty() || log_e_values.len() != weights.len() {
        return None;
    }
    let mut w_sum = 0.0_f64;
    for (&le, &w) in log_e_values.iter().zip(weights.iter()) {
        if !w.is_finite() || w < 0.0 {
            return None;
        }
        if le.is_nan() || le == f64::INFINITY {
            return None;
        }
        w_sum += w;
    }
    if !w_sum.is_finite() || w_sum <= 0.0 {
        return None;
    }

    let ln_w_sum = w_sum.ln();
    let mut max_term = f64::NEG_INFINITY;
    for (&le, &w) in log_e_values.iter().zip(weights.iter()) {
        if w > 0.0 && le > f64::NEG_INFINITY {
            let term = le + w.ln() - ln_w_sum;
            if !term.is_finite() {
                return None;
            }
            if term > max_term {
                max_term = term;
            }
        }
    }
    if max_term == f64::NEG_INFINITY {
        return Some(f64::NEG_INFINITY);
    }

    let mut acc = 0.0_f64;
    for (&le, &w) in log_e_values.iter().zip(weights.iter()) {
        if w > 0.0 && le > f64::NEG_INFINITY {
            let term = le + w.ln() - ln_w_sum;
            acc += (term - max_term).exp();
        }
    }
    let out = max_term + acc.ln();
    if out.is_finite() {
        Some(out)
    } else {
        None
    }
}

/// Non-closing Ville stopping decision (`E_t >= 1/alpha`, strict fail-closed at `t == t_max`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequentialStopDecision {
    /// Evidence crossed the non-closing Ville accept boundary at `1 <= t <= t_max`.
    Accept,
    /// Reverse spoof e-process crossed the early-deny boundary (`ADR-0013`).
    EarlyDenySpoof,
    /// Neither boundary crossed and `t < t_max`.
    Continue,
    /// Horizon reached without acceptance or invalid numerical/budget input.
    FailClosedTimeout,
}

/// Evaluates the non-closing Ville stopping rule (`E_t >= 1 / alpha`) with
/// early-deny spoof veto precedence and strict fail-closed timeout at `t == t_max`.
///
/// Never relaxes the accept threshold as `t -> t_max` (FIRMBOUND prohibited).
#[must_use]
pub fn evaluate_non_closing_ville(
    log_e_accept: f64,
    alpha_accept: f64,
    log_e_early_deny: Option<f64>,
    alpha_deny: Option<f64>,
    t: u32,
    t_max: u32,
) -> SequentialStopDecision {
    match (log_e_early_deny, alpha_deny) {
        (Some(log_e_d), Some(a_d)) => {
            if !a_d.is_finite() || a_d <= 0.0 || a_d >= 1.0 || log_e_d.is_nan() {
                return SequentialStopDecision::FailClosedTimeout;
            }
            if log_e_d >= -a_d.ln() {
                return SequentialStopDecision::EarlyDenySpoof;
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return SequentialStopDecision::FailClosedTimeout;
        }
        (None, None) => {}
    }

    if t_max == 0
        || !alpha_accept.is_finite()
        || alpha_accept <= 0.0
        || alpha_accept >= 1.0
        || log_e_accept.is_nan()
        || log_e_accept == f64::INFINITY
    {
        return SequentialStopDecision::FailClosedTimeout;
    }

    if t == 0 {
        return SequentialStopDecision::Continue;
    }
    if t > t_max {
        return SequentialStopDecision::FailClosedTimeout;
    }

    if log_e_accept >= -alpha_accept.ln() {
        SequentialStopDecision::Accept
    } else if t == t_max {
        SequentialStopDecision::FailClosedTimeout
    } else {
        SequentialStopDecision::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_unit_open(&mut self) -> f64 {
            let bits = (self.next_u64() >> 11) | 1;
            (bits as f64) * (1.0 / ((1u64 << 53) as f64))
        }

        fn next_standard_normal(&mut self) -> f64 {
            let u1 = self.next_unit_open();
            let u2 = self.next_unit_open();
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        }
    }

    fn dense_cholesky(a: &[Vec<f64>]) -> Vec<Vec<f64>> {
        let n = a.len();
        let mut l = vec![vec![0.0; n]; n];
        for i in 0..n {
            for j in 0..=i {
                let mut sum = a[i][j];
                for k in 0..j {
                    sum -= l[i][k] * l[j][k];
                }
                if i == j {
                    assert!(sum > 0.0, "matrix not SPD at pivot {i}: {sum}");
                    l[i][j] = sum.sqrt();
                } else {
                    l[i][j] = sum / l[j][j];
                }
            }
        }
        l
    }

    fn solve_lower_triangular(l: &[Vec<f64>], rhs: &[f64]) -> Vec<f64> {
        let n = rhs.len();
        let mut z = vec![0.0; n];
        for (i, row) in l.iter().enumerate() {
            let mut sum = rhs[i];
            for (&lij, &zj) in row.iter().zip(z.iter()).take(i) {
                sum -= lij * zj;
            }
            z[i] = sum / row[i];
        }
        z
    }

    fn ar1_corr_matrix(n: usize, rho: f64) -> Vec<Vec<f64>> {
        (0..n)
            .map(|i| (0..n).map(|j| rho.powi(i.abs_diff(j) as i32)).collect())
            .collect()
    }

    fn dense_ri_ar1_log_pdf(xs: &[f64], mu: f64, sigma_w: f64, tau_b: f64, rho: f64) -> f64 {
        let n = xs.len();
        let sw2 = sigma_w * sigma_w;
        let tb2 = tau_b * tau_b;
        let cov: Vec<Vec<f64>> = (0..n)
            .map(|i| {
                (0..n)
                    .map(|j| tb2 + sw2 * rho.powi(i.abs_diff(j) as i32))
                    .collect()
            })
            .collect();
        let l = dense_cholesky(&cov);
        let centered: Vec<f64> = xs.iter().map(|&x| x - mu).collect();
        let z = solve_lower_triangular(&l, &centered);
        let quad: f64 = z.iter().map(|v| v * v).sum();
        let log_det: f64 = 2.0
            * l.iter()
                .enumerate()
                .map(|(i, row)| row[i].ln())
                .sum::<f64>();
        -0.5 * ((n as f64) * (2.0 * std::f64::consts::PI).ln() + log_det + quad)
    }

    fn sample_ri_ar1_sequence(
        rng: &mut SplitMix64,
        len: usize,
        mu: f64,
        sigma_w: f64,
        tau_b: f64,
        rho: f64,
    ) -> Vec<f64> {
        let b_s = tau_b * rng.next_standard_normal();
        let innov_sd = sigma_w * ((1.0 - rho) * (1.0 + rho)).sqrt();
        let mut u = sigma_w * rng.next_standard_normal();
        let mut out = Vec::with_capacity(len);
        for t in 0..len {
            if t > 0 {
                u = rho * u + innov_sd * rng.next_standard_normal();
            }
            out.push(mu + b_s + u);
        }
        out
    }

    #[test]
    fn ri_ar1_division_free_matches_matrix_inverse_and_rejects_low_rho_subj() {
        // Constructor validation rejects rho_subj < 0.75 and invalid parameters.
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 1.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 1.5, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 1.0, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, -0.1, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(2.0, 2.0, 1.0, 2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(3.0, 2.0, 1.0, 2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 0.0, 2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, -1.0, 2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, -2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 0.0).is_none());
        assert!(RiAr1IdentityMartingale::new(f64::NAN, 2.0, 1.0, 2.0, 0.8, 10.0).is_none());
        assert!(RiAr1IdentityMartingale::new(0.0, f64::INFINITY, 1.0, 2.0, 0.8, 10.0).is_none());
        assert!(
            RiAr1IdentityMartingale::new_with_min_rho_subj(0.0, 2.0, 1.0, 2.0, 0.8, 10.0, 1.0)
                .is_none()
        );
        assert!(RiAr1IdentityMartingale::new_with_min_rho_subj(
            0.0, 2.0, 1.0, 2.0, 0.8, 10.0, -0.1
        )
        .is_none());

        let mut rng = SplitMix64::new(0x1234_5678_9ABC_DEF0);
        let xs = sample_ri_ar1_sequence(&mut rng, 12, 0.7, 1.0, 2.0, 0.85);

        // Case 1: rho_ar = 0.85, rho_subj = 0.80 (tau_b = 2.0, sigma_w = 1.0).
        let mut m = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.85, 50.0)
            .expect("valid RI+AR(1) parameters");
        assert!(m.n_eff_ceiling() <= 1.0 / 0.75 + 1e-12);
        assert!((m.n_eff_ceiling() - 1.25).abs() < 1e-12);
        assert_eq!(m.frames(), 0);
        assert_eq!(m.log_e(), 0.0);

        for (i, &x) in xs.iter().enumerate() {
            let log_e = m.update(x).expect("finite observation");
            assert_eq!(m.frames(), (i + 1) as u32);
            let dense_llr = dense_ri_ar1_log_pdf(&xs[..=i], 2.0, 1.0, 2.0, 0.85)
                - dense_ri_ar1_log_pdf(&xs[..=i], 0.0, 1.0, 2.0, 0.85);
            assert!(
                (log_e - dense_llr).abs() <= 1e-8,
                "t={}: sequential={log_e} vs dense={dense_llr}",
                i + 1
            );
        }

        // Non-finite input leaves state untouched.
        let prev_log_e = m.log_e();
        let prev_frames = m.frames();
        assert!(m.update(f64::NAN).is_none());
        assert!(m.update(f64::INFINITY).is_none());
        assert!(m.update(f64::NEG_INFINITY).is_none());
        assert_eq!(m.log_e().to_bits(), prev_log_e.to_bits());
        assert_eq!(m.frames(), prev_frames);

        // Reset restores exact initial state and replay is bit-exact.
        m.reset();
        assert_eq!(m.frames(), 0);
        assert_eq!(m.log_e(), 0.0);
        for &x in &xs {
            let _ = m.update(x).expect("replay finite observation");
        }
        assert_eq!(m.log_e().to_bits(), prev_log_e.to_bits());

        // Case 2: extreme rho_ar = 0.9999 matches dense Cholesky within <= 1e-8.
        let xs_ext = sample_ri_ar1_sequence(&mut rng, 12, 0.5, 1.0, 2.0, 0.9999);
        let mut m_ext = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.9999, 50.0)
            .expect("valid extreme rho_ar");
        for (i, &x) in xs_ext.iter().enumerate() {
            let log_e = m_ext.update(x).expect("finite observation");
            let dense_llr = dense_ri_ar1_log_pdf(&xs_ext[..=i], 2.0, 1.0, 2.0, 0.9999)
                - dense_ri_ar1_log_pdf(&xs_ext[..=i], 0.0, 1.0, 2.0, 0.9999);
            assert!(
                (log_e - dense_llr).abs() <= 1e-8,
                "extreme rho t={}: sequential={log_e} vs dense={dense_llr}",
                i + 1
            );
        }

        // Case 3: tau_b = 0.0 via new_with_min_rho_subj(..., 0.0) has zero NaN/div-by-zero.
        let mut m_zero_tb =
            RiAr1IdentityMartingale::new_with_min_rho_subj(0.0, 2.0, 1.0, 0.0, 0.85, 50.0, 0.0)
                .expect("valid zero tau_b");
        assert!(m_zero_tb.n_eff_ceiling().is_infinite());
        for (i, &x) in xs.iter().enumerate() {
            let log_e = m_zero_tb.update(x).expect("finite observation");
            assert!(log_e.is_finite());
            let dense_llr = dense_ri_ar1_log_pdf(&xs[..=i], 2.0, 1.0, 0.0, 0.85)
                - dense_ri_ar1_log_pdf(&xs[..=i], 0.0, 1.0, 0.0, 0.85);
            assert!(
                (log_e - dense_llr).abs() <= 1e-8,
                "tau_b=0 t={}: sequential={log_e} vs dense={dense_llr}",
                i + 1
            );
        }

        // Predictable symmetric censoring guard around m_mid = 0.5 * (m0 + m1):
        // at step 1 (mu0 = 0, mu1 = 2, clip_bound = 5), m_mid = 1.0 so upper
        // censoring activates at >= 6.0 and lower censoring activates at <= -4.0.
        let mut m_clip_a = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 5.0).unwrap();
        let mut m_clip_b = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 5.0).unwrap();
        assert_eq!(
            m_clip_a.update(1e9).unwrap().to_bits(),
            m_clip_b.update(6.0).unwrap().to_bits()
        );
        assert_eq!(
            m_clip_a.update(-1e9).unwrap().to_bits(),
            m_clip_b.update(-5.0).unwrap().to_bits()
        );
        let mut m_lo_a = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 5.0).unwrap();
        let mut m_lo_b = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 5.0).unwrap();
        assert_eq!(
            m_lo_a.update(-1e9).unwrap().to_bits(),
            m_lo_b.update(-4.0).unwrap().to_bits()
        );
    }

    #[test]
    fn ri_ar1_censored_martingale_preserves_exact_null_expectation_for_shifted_means() {
        // Verify exact first-step E_{H0}[e_1] == 1.0 across shifted-mean and
        // heavy-censoring parameterizations (including null means outside
        // [-clip_bound, +clip_bound]).
        let cases = [
            (-20.0_f64, -19.0_f64, 1.0_f64, 2.0_f64, 0.8_f64, 12.0_f64),
            (-5.0, -4.0, 1.0, 2.0, 0.8, 0.5),
            (15.0, 17.0, 1.0, 2.0, 0.9, 3.0),
            (0.0, 2.0, 1.0, 2.0, 0.8, 5.0),
            (-20.0, -19.0, 1.0, 2.0, 0.8, 1e9),
        ];
        for (mu0, mu1, sigma_w, tau_b, rho_ar, clip_bound) in cases {
            let v1 = sigma_w * sigma_w + tau_b * tau_b;
            let sigma = v1.sqrt();
            let delta = mu1 - mu0;
            let m_mid = 0.5 * (mu0 + mu1);
            let mut m_hi =
                RiAr1IdentityMartingale::new(mu0, mu1, sigma_w, tau_b, rho_ar, clip_bound)
                    .expect("valid params");
            let ell_right = m_hi.update(m_mid + clip_bound + 1e3).expect("right clip");
            let mut m_lo =
                RiAr1IdentityMartingale::new(mu0, mu1, sigma_w, tau_b, rho_ar, clip_bound)
                    .expect("valid params");
            let ell_left = m_lo.update(m_mid - clip_bound - 1e3).expect("left clip");
            assert!(
                ell_right.is_finite() && ell_right > 0.0,
                "right-tail log_e must be finite and positive, got {ell_right}"
            );
            assert!(
                (ell_left + ell_right).abs() <= 1e-12,
                "symmetric censoring must satisfy ell_left == -ell_right: {ell_left} vs {ell_right}"
            );

            // Under H0, X_1 ~ N(m_mid - delta/2, sigma^2):
            //   P_0(X_1 <= m_mid - B) = Phi((-B + delta/2) / sigma)
            //   P_0(X_1 >= m_mid + B) = Phi((-B - delta/2) / sigma)
            //   int_{m_mid-B}^{m_mid+B} p_1(x) dx = Phi((B - delta/2)/sigma) - Phi((-B - delta/2)/sigma)
            if clip_bound < 1e3 {
                let u_a = (clip_bound - 0.5 * delta) / sigma;
                let u_b = (clip_bound + 0.5 * delta) / sigma;
                let p0_left = log_norm_cdf(-u_a).exp();
                let p0_right = log_norm_cdf(-u_b).exp();
                let p1_interior = log_norm_cdf(u_a).exp() - log_norm_cdf(-u_b).exp();
                let e_h0 = p0_left * ell_left.exp() + p1_interior + p0_right * ell_right.exp();
                assert!(
                    (e_h0 - 1.0).abs() <= 1e-11,
                    "E_H0[e_1] must equal 1.0 for ({mu0}, {mu1}, B={clip_bound}), got {e_h0}"
                );
            }
        }

        // Regression on shifted null mean mu0 = -20, mu1 = -19, clip_bound = 12:
        // null observations around -20 (and far left outliers) must yield
        // negative log_e, never positive +1.5.
        let mut m_shifted = RiAr1IdentityMartingale::new(-20.0, -19.0, 1.0, 2.0, 0.8, 12.0)
            .expect("valid shifted params");
        let log_e_null = m_shifted.update(-20.0).expect("null observation");
        assert!(
            log_e_null < 0.0,
            "typical null draw x=-20 must give negative log_e, got {log_e_null}"
        );
        m_shifted.reset();
        let log_e_outlier = m_shifted.update(-100.0).expect("left censored observation");
        assert!(
            log_e_outlier < -2.0,
            "left-censored draw x=-100 must give strongly negative log_e, got {log_e_outlier}"
        );

        // Multi-step null Ville FAR <= alpha on both shifted-mean and heavy-censoring configs.
        let alpha = 0.05_f64;
        let threshold = (1.0 / alpha).ln();
        for &(seed, mu0, mu1, clip_bound) in &[
            (0xA11C_E001_u64, -20.0_f64, -19.0_f64, 12.0_f64),
            (0xA11C_E002_u64, -5.0_f64, -4.0_f64, 0.5_f64),
        ] {
            let mut rng = SplitMix64::new(seed);
            let n_trials = 2_000usize;
            let mut false_accepts = 0usize;
            for _ in 0..n_trials {
                let xs = sample_ri_ar1_sequence(&mut rng, 8, mu0, 1.0, 2.0, 0.8);
                let mut m =
                    RiAr1IdentityMartingale::new(mu0, mu1, 1.0, 2.0, 0.8, clip_bound).unwrap();
                for &x in &xs {
                    let le = m.update(x).expect("finite update");
                    if le >= threshold {
                        false_accepts += 1;
                        break;
                    }
                }
            }
            let far = (false_accepts as f64) / (n_trials as f64);
            assert!(
                far <= alpha,
                "null Ville FAR must stay <= {alpha} for ({mu0}, {mu1}, B={clip_bound}), got {far:.4}"
            );
        }
    }

    #[test]
    fn profile_null_ui_shifted_stats_and_composite_null_hold_far_across_traps() {
        // Constructor validation.
        assert!(
            ProfileNullAr1PadEProcess::new(2.0, 2.0, 1.0, 1.0, 0.0, [0.0, 0.7, 0.95]).is_none()
        );
        assert!(
            ProfileNullAr1PadEProcess::new(0.0, 2.0, 0.0, 1.0, 0.0, [0.0, 0.7, 0.95]).is_none()
        );
        assert!(
            ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, -0.1, 0.0, [0.0, 0.7, 0.95]).is_none()
        );
        assert!(
            ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 1.0, -0.1, [0.0, 0.7, 0.95]).is_none()
        );
        assert!(ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 1.0, 0.0, [0.0, 0.7, 1.0]).is_none());
        assert!(
            ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 1.0, 0.0, [0.0, f64::NAN, 0.9]).is_none()
        );

        // 1. Shifted-statistic precision check at mean = 1e6, rho = 0.999, T = 10.
        let mut rng = SplitMix64::new(0xCAFE_BABE_1111_2222);
        let base_mean = 1.0e6;
        let xs_shifted = sample_ri_ar1_sequence(&mut rng, 10, base_mean + 2.5, 1.0, 0.5, 0.999);
        let rho1_grid = [0.0, 0.7, 0.999];
        let mut ui_shift =
            ProfileNullAr1PadEProcess::new(base_mean, base_mean + 3.0, 1.0, 1.5, 0.5, rho1_grid)
                .expect("valid shifted UI");
        for &x in &xs_shifted {
            let _ = ui_shift.update(x).expect("finite update");
        }
        let log_e_fast = ui_shift.log_e();
        let rho0_hat = ui_shift.last_rho0_hat();
        let gamma_b_hat = ui_shift.last_gamma_b_hat();
        assert!((-0.999..=0.999).contains(&rho0_hat));
        assert!((0.0..=2.25).contains(&gamma_b_hat));

        // Exact dense T x T numerator mixture and denominator at profiled (rho0_hat, gamma_b_hat).
        let num_logs: Vec<f64> = rho1_grid
            .iter()
            .map(|&r1| dense_ri_ar1_log_pdf(&xs_shifted, base_mean + 3.0, 1.0, 0.5, r1))
            .collect();
        let max_num = num_logs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let dense_log_p1 = max_num
            + num_logs
                .iter()
                .map(|&v| (v - max_num).exp())
                .sum::<f64>()
                .ln()
            - (3.0_f64).ln();

        let sw = 1.0;
        let tb_hat = (gamma_b_hat * sw * sw).sqrt();
        let n = xs_shifted.len();
        let cov_r = ar1_corr_matrix(n, rho0_hat);
        let l_r = dense_cholesky(&cov_r);
        let ones = vec![1.0; n];
        let z1 = solve_lower_triangular(&l_r, &ones);
        let zx = solve_lower_triangular(&l_r, &xs_shifted);
        let n_eff: f64 = z1.iter().map(|v| v * v).sum();
        let b_x: f64 = z1.iter().zip(zx.iter()).map(|(a, b)| a * b).sum();
        let mu_hat = (b_x / n_eff).min(base_mean);
        let dense_log_p0 = dense_ri_ar1_log_pdf(&xs_shifted, mu_hat, sw, tb_hat, rho0_hat);
        let dense_log_e = dense_log_p1 - dense_log_p0;
        assert!(
            (log_e_fast - dense_log_e).abs() <= 1e-7,
            "mean=1e6 shifted UI mismatch: fast={log_e_fast} vs dense={dense_log_e}"
        );

        // Also confirm the DC branch-and-bound global profiler dominates
        // a fine brute-force search over rho_0 in [-0.999, +0.999].
        let mut brute_max_p0 = f64::NEG_INFINITY;
        for step in 0..=400 {
            let r_cand = -0.999 + 1.998 * (step as f64 / 400.0);
            let cov_c = ar1_corr_matrix(n, r_cand);
            let lc = dense_cholesky(&cov_c);
            let z1c = solve_lower_triangular(&lc, &ones);
            let zxc = solve_lower_triangular(&lc, &xs_shifted);
            let nc: f64 = z1c.iter().map(|v| v * v).sum();
            let bxc: f64 = z1c.iter().zip(zxc.iter()).map(|(a, b)| a * b).sum();
            let muc = (bxc / nc).min(base_mean);
            let cc = nc * (muc - bxc / nc).powi(2);
            let gbc = ((cc - 1.0) / nc).clamp(0.0, 2.25);
            let lp0 = dense_ri_ar1_log_pdf(&xs_shifted, muc, sw, gbc.sqrt(), r_cand);
            if lp0 > brute_max_p0 {
                brute_max_p0 = lp0;
            }
        }
        assert!(
            dense_log_p0 + 1e-6 >= brute_max_p0,
            "profiler missed global peak: profiled={dense_log_p0} vs brute={brute_max_p0}"
        );

        // 2. Monte Carlo across pure i.i.d., Trap #1, oscillating spoof, Trap #2, and genuine alt.
        let trials = 2_000usize;
        let alpha = 0.01_f64;
        let thresh = -alpha.ln();
        let mut mc_rng = SplitMix64::new(0x0BAD_F00D_DEAD_BEEF);

        let null_regimes: &[(&str, f64, f64, f64, usize)] = &[
            ("iid", 0.0, 1.0, 0.0, 30),
            ("trap1_rho_098", 0.98, 1.0, 0.0, 30),
            ("oscillating_rho_neg080", -0.80, 1.0, 0.0, 30),
            ("trap2_ri_ar1_t60", 0.70, 1.0, 1.224_744_871_391_589, 60),
        ];

        for &(name, rho_true, sigma_w, tau_b, horizon) in null_regimes {
            let mut ui = ProfileNullAr1PadEProcess::new(0.0, 6.0, 1.0, 1.5, 0.3, [0.0, 0.7, 0.95])
                .expect("valid composite null UI");
            let mut false_accepts = 0usize;
            for _ in 0..trials {
                ui.reset();
                let seq =
                    sample_ri_ar1_sequence(&mut mc_rng, horizon, 0.0, sigma_w, tau_b, rho_true);
                let mut crossed = false;
                for &x in &seq {
                    let le = ui.update(x).expect("finite score");
                    if le >= thresh {
                        crossed = true;
                        break;
                    }
                }
                if crossed {
                    false_accepts += 1;
                }
            }
            let far = (false_accepts as f64) / (trials as f64);
            assert!(
                far <= alpha,
                "regime {name} violated anytime FAR: {far} > {alpha} ({false_accepts}/{trials})"
            );
        }

        // Shifted-mean null regression (`mu0_max = -20, mu1 = -10`): exact
        // uncensored UI evaluates `x = -20` to `-50.0` (never inflated by an
        // arbitrary clipping window) and maintains E_{H0}[E_t] <= 1 and Ville
        // FAR <= alpha across multi-step null trajectories.
        let mut ui_neg =
            ProfileNullAr1PadEProcess::new(-20.0, -10.0, 1.0, 1.0, 0.0, [0.0, 0.7, 0.95])
                .expect("valid shifted-mean UI");
        let le_neg = ui_neg.update(-20.0).expect("finite shifted update");
        assert!(
            (le_neg - (-50.0)).abs() <= 1e-12,
            "expected exact uncensored log_e = -50.0 at x=-20, got {le_neg}"
        );
        let mut shifted_e_sum = 0.0_f64;
        let mut shifted_fa = 0usize;
        let shifted_trials = 1_000usize;
        for _ in 0..shifted_trials {
            ui_neg.reset();
            let seq = sample_ri_ar1_sequence(&mut mc_rng, 10, -20.0, 1.0, 1.0, 0.7);
            let mut crossed = false;
            let mut last_le = f64::NEG_INFINITY;
            for &x in &seq {
                last_le = ui_neg.update(x).expect("finite shifted null score");
                if last_le >= thresh {
                    crossed = true;
                }
            }
            shifted_e_sum += last_le.exp();
            if crossed {
                shifted_fa += 1;
            }
        }
        let mean_e = shifted_e_sum / (shifted_trials as f64);
        assert!(
            mean_e <= 1.0,
            "shifted-mean null E_H0[E_T] must stay <= 1.0, got {mean_e}"
        );
        assert!(
            (shifted_fa as f64) / (shifted_trials as f64) <= alpha,
            "shifted-mean null Ville FAR must stay <= {alpha}, got {shifted_fa}/{shifted_trials}"
        );

        // Genuine alternative achieves high power (> 0.90) under the exact same
        // conservative variance envelope (tau_b_max = 1.5) when separated above
        // the persistent-intercept ceiling (mu_alt = 6.5 vs mu0_max = 0.0).
        let mut ui_alt = ProfileNullAr1PadEProcess::new(0.0, 6.0, 1.0, 1.5, 0.3, [0.0, 0.7, 0.95])
            .expect("valid alt UI");
        let mut detections = 0usize;
        for _ in 0..500 {
            ui_alt.reset();
            let seq = sample_ri_ar1_sequence(&mut mc_rng, 30, 6.5, 1.0, 0.3, 0.70);
            for &x in &seq {
                if ui_alt.update(x).expect("finite score") >= thresh {
                    detections += 1;
                    break;
                }
            }
        }
        let power = (detections as f64) / 500.0;
        assert!(power > 0.90, "genuine alternative power too low: {power}");

        // 3. Zero negative-tail shake exploit: oscillating [-B, +0.2, -B, ...] never drives log_e > 0.
        let mut ui_shake =
            ProfileNullAr1PadEProcess::new(0.0, 2.5, 1.0, 1.0, 0.0, [0.0, 0.7, 0.95])
                .expect("valid shake UI");
        for step in 0..40 {
            let x = if step % 2 == 0 { -8.0 } else { 0.2 };
            let le = ui_shake.update(x).expect("finite shake score");
            assert!(
                le <= 0.0,
                "negative-tail shake exploit at step {step}: log_e={le} > 0"
            );
        }

        // Non-finite input preserves state.
        let saved_le = ui_shake.log_e();
        let saved_frames = ui_shake.frames();
        assert!(ui_shake.update(f64::NAN).is_none());
        assert_eq!(ui_shake.log_e().to_bits(), saved_le.to_bits());
        assert_eq!(ui_shake.frames(), saved_frames);
    }

    #[test]
    fn profile_null_ui_global_upper_bound_dominates_bimodal_null_surface() {
        // Bimodal profiled null likelihood where the global peak lies near
        // rho = +0.6176 (core = -2.325616) while a secondary peak sits near
        // rho = -0.9223 (core = -2.351836). Branch-and-bound must locate the
        // positive global peak and conservatively bound the global supremum.
        let mu0_max = 0.119_601_548_205_559_46;
        let mu1 = mu0_max + 0.5;
        let sigma_w = 0.126_004_649_017_346_3;
        let tau_b_max = 0.168_736_493_917_308_08;
        let rho1_grid = [0.0, 0.5, 0.9];
        let xs = [
            0.423_638_971_672_804_23,
            0.354_263_291_129_727_65,
            0.490_718_982_654_908_2,
        ];
        let mut ui =
            ProfileNullAr1PadEProcess::new(mu0_max, mu1, sigma_w, tau_b_max, 0.0, rho1_grid)
                .expect("valid bimodal UI");
        for &x in &xs {
            let _ = ui.update(x).expect("finite update");
        }
        assert!(
            (ui.last_rho0_hat() - 0.617_6).abs() < 0.01,
            "must locate the positive global peak near 0.6176, got {}",
            ui.last_rho0_hat()
        );

        let num_logs: Vec<f64> = rho1_grid
            .iter()
            .map(|&r1| dense_ri_ar1_log_pdf(&xs, mu1, sigma_w, 0.0, r1))
            .collect();
        let max_num = num_logs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let dense_log_p1 = max_num
            + num_logs
                .iter()
                .map(|&v| (v - max_num).exp())
                .sum::<f64>()
                .ln()
            - (3.0_f64).ln();

        // Fine 2000-point brute-force global supremum over [-0.999, +0.999].
        let n = xs.len();
        let ones = vec![1.0; n];
        let sw2 = sigma_w * sigma_w;
        let gb_max = (tau_b_max * tau_b_max) / sw2;
        let mut brute_max_p0 = f64::NEG_INFINITY;
        for step in 0..=2_000 {
            let r = -0.999 + 1.998 * (step as f64 / 2_000.0);
            let cov = ar1_corr_matrix(n, r);
            let l = dense_cholesky(&cov);
            let z1 = solve_lower_triangular(&l, &ones);
            let zx = solve_lower_triangular(&l, &xs);
            let ne: f64 = z1.iter().map(|v| v * v).sum();
            let bx: f64 = z1.iter().zip(zx.iter()).map(|(a, b)| a * b).sum();
            let mu_hat = (bx / ne).min(mu0_max);
            let c_q = ne * (mu_hat - bx / ne).powi(2) / sw2;
            let gb = ((c_q - 1.0) / ne).clamp(0.0, gb_max);
            let lp0 = dense_ri_ar1_log_pdf(&xs, mu_hat, sigma_w, (gb * sw2).sqrt(), r);
            if lp0 > brute_max_p0 {
                brute_max_p0 = lp0;
            }
        }
        let exact_ui_log_e = dense_log_p1 - brute_max_p0;
        assert!(
            ui.log_e() <= exact_ui_log_e + 1e-9,
            "profiled log_e must conservatively bound global null supremum: got {} > exact {}",
            ui.log_e(),
            exact_ui_log_e
        );
        assert!(
            (ui.log_e() - exact_ui_log_e).abs() <= 1e-5,
            "global bound must also be tight: got {} vs exact {}",
            ui.log_e(),
            exact_ui_log_e
        );

        // Verify interval_upper_bound soundness across every grid subinterval
        // and across wide transition intervals crossing Regime 1/2/3 boundaries.
        let stats = ShiftedStats {
            t: xs.len() as u32,
            x_first: xs[0],
            d_t: xs[2] - xs[0],
            sum_int: xs[1] - xs[0],
            sq_int: (xs[1] - xs[0]).powi(2),
            cross_lag: (xs[2] - xs[0]) * (xs[1] - xs[0]),
        };
        let dc = DcProfileCoeffs::from_stats(&stats, sw2, mu0_max, gb_max);
        let s_grid = profile_s_grid();
        for w in s_grid.windows(2) {
            let ub = dc
                .interval_upper_bound(w[0], w[1])
                .expect("finite subinterval ub");
            for j in 0..=20 {
                let s = w[0] + (w[1] - w[0]) * (j as f64 / 20.0);
                let r = ((1.0 - s) / (1.0 + s)).clamp(-PROFILE_RHO_MAX, PROFILE_RHO_MAX);
                let (val, _) = ProfileNullAr1PadEProcess::shifted_core_profile_null(
                    &stats, sw2, mu0_max, gb_max, r,
                );
                assert!(
                    ub + 1e-11 >= val,
                    "DC ub violated on [{}, {}] at s={}: ub={} < val={}",
                    w[0],
                    w[1],
                    s,
                    ub,
                    val
                );
            }
        }
        // Wide transition interval where n_lo << n_hi and c_min lies between
        // 1 + gamma_b_max * n_lo and 1 + gamma_b_max * n_hi.
        let trans_stats = ShiftedStats {
            t: 5,
            x_first: 0.0,
            d_t: 4.0,
            sum_int: 12.0,
            sq_int: 48.0,
            cross_lag: 44.0,
        };
        let dc_trans = DcProfileCoeffs::from_stats(&trans_stats, 1.0, 1.0, 0.5);
        let ub_trans = dc_trans
            .interval_upper_bound(0.1, 4.0)
            .expect("finite transition ub");
        for j in 0..=200 {
            let s = 0.1 + 3.9 * (j as f64 / 200.0);
            let r = ((1.0 - s) / (1.0 + s)).clamp(-PROFILE_RHO_MAX, PROFILE_RHO_MAX);
            let (val, _) = ProfileNullAr1PadEProcess::shifted_core_profile_null(
                &trans_stats,
                1.0,
                1.0,
                0.5,
                r,
            );
            assert!(
                ub_trans + 1e-11 >= val,
                "transition DC ub violated at s={s}: ub={ub_trans} < val={val}"
            );
        }

        // Extreme Regime 3 conditioning regression (`sigma_w = 1e-8`, `tau_b_max = 1.0`,
        // `gamma_b_max = 1e16`): naive partial-fraction splitting cancels O(1e16) terms
        // and underestimates the null denominator; the cancellation-free Regime 3 bound
        // must dominate feasible `rho = 0.8991` without wrongly pruning its bracket.
        let mut ui_ill =
            ProfileNullAr1PadEProcess::new(0.0, 3.000_000_105, 1e-8, 1.0, 0.0, [0.0, 0.5, 0.9])
                .expect("valid ill-conditioned Regime 3 UI");
        let xs_ill: Vec<f64> = (0..30).map(|j| 3.0 + (j as f64) * 1e-8).collect();
        for &x in &xs_ill {
            let _ = ui_ill.update(x).expect("finite update");
        }
        let ill_x0 = xs_ill[0];
        let ill_stats = ShiftedStats {
            t: xs_ill.len() as u32,
            x_first: ill_x0,
            d_t: xs_ill[xs_ill.len() - 1] - ill_x0,
            sum_int: xs_ill[1..xs_ill.len() - 1]
                .iter()
                .map(|&x| x - ill_x0)
                .sum(),
            sq_int: xs_ill[1..xs_ill.len() - 1]
                .iter()
                .map(|&x| (x - ill_x0).powi(2))
                .sum(),
            cross_lag: xs_ill
                .windows(2)
                .map(|w| (w[1] - ill_x0) * (w[0] - ill_x0))
                .sum(),
        };
        let ill_sw2 = 1e-16_f64;
        let ill_gb_max = 1.0_f64 / ill_sw2;
        let c0 = ProfileNullAr1PadEProcess::shifted_core_fixed(
            &ill_stats,
            ill_sw2,
            3.000_000_105,
            0.0,
            0.0,
        );
        let c1 = ProfileNullAr1PadEProcess::shifted_core_fixed(
            &ill_stats,
            ill_sw2,
            3.000_000_105,
            0.5,
            0.0,
        );
        let c2 = ProfileNullAr1PadEProcess::shifted_core_fixed(
            &ill_stats,
            ill_sw2,
            3.000_000_105,
            0.9,
            0.0,
        );
        let num_core_ill = logsumexp_3(c0, c1, c2) - 3.0_f64.ln();
        let (feasible_p0_core, _) = ProfileNullAr1PadEProcess::shifted_core_profile_null(
            &ill_stats, ill_sw2, 0.0, ill_gb_max, 0.8991,
        );
        let upper_allowed_log_e = num_core_ill - feasible_p0_core;
        assert!(
            ui_ill.log_e() <= upper_allowed_log_e + 1e-9,
            "ill-conditioned Regime 3 log_e must not exceed feasible null ceiling: got {} > {}",
            ui_ill.log_e(),
            upper_allowed_log_e
        );
        assert!(
            (ui_ill.last_rho0_hat() - 0.898_3).abs() < 0.01,
            "must retain peak near rho=0.8983 instead of pruning it, got {}",
            ui_ill.last_rho0_hat()
        );
    }

    #[test]
    fn frame_averaged_bounded_e_process_is_monotone_and_saturates_at_t_max() {
        // Constructor validation.
        assert!(FrameAveragedBoundedEProcess::new(0.2, 1.0, 0).is_none());
        assert!(FrameAveragedBoundedEProcess::new(0.0, 1.0, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(1.0, 1.0, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(-0.1, 1.0, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(0.2, 0.0, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(0.2, -1.0, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(0.2, 5.001, 5).is_none());
        assert!(FrameAveragedBoundedEProcess::new(f64::NAN, 1.0, 5).is_none());

        // Exact boundary lambda == 1/m0 with u_t == 0.0 stays non-NaN (-inf).
        let mut edge = FrameAveragedBoundedEProcess::new(0.2, 5.0, 4).expect("boundary lambda");
        assert_eq!(edge.log_e(), f64::NEG_INFINITY);
        assert_eq!(edge.update(0.0).unwrap(), f64::NEG_INFINITY);
        assert!(edge.update(-0.01).is_none());
        assert!(edge.update(1.01).is_none());
        assert!(edge.update(f64::NAN).is_none());
        assert_eq!(edge.frames(), 1);

        // Monotone non-decreasing for t = 1..=t_max and bit-identical past t_max.
        let m0 = 0.2;
        let lam = 3.5;
        let t_max = 6u32;
        let mut proc = FrameAveragedBoundedEProcess::new(m0, lam, t_max).expect("valid avg proc");
        let scores = [0.05, 0.4, 0.9, 0.1, 0.85, 0.6, 1.0, 1.0, 1.0, 1.0, 1.0];
        let mut expected_sum = 0.0;
        let mut prev_log_e = f64::NEG_INFINITY;
        let mut saturated_bits = 0u64;

        for (idx, &u) in scores.iter().enumerate() {
            let log_e = proc.update(u).expect("valid bounded score");
            if idx < t_max as usize {
                expected_sum += 1.0 + lam * (u - m0);
                let expected_log_e = (expected_sum / f64::from(t_max)).ln();
                assert!(
                    (log_e - expected_log_e).abs() <= 1e-12,
                    "t={}: got={log_e} expected={expected_log_e}",
                    idx + 1
                );
                assert!(log_e >= prev_log_e, "non-monotone at t={}", idx + 1);
                prev_log_e = log_e;
                assert_eq!(proc.frames(), (idx + 1) as u32);
                if idx + 1 == t_max as usize {
                    saturated_bits = log_e.to_bits();
                }
            } else {
                assert_eq!(proc.frames(), t_max);
                assert_eq!(
                    log_e.to_bits(),
                    saturated_bits,
                    "must saturate bit-identically past t_max"
                );
            }
        }

        // Correlated null streams (rho = 0.98, T = 30, alpha = 0.05) satisfy anytime FAR <= alpha.
        let mut rng = SplitMix64::new(0x5555_AAAA_1234_9876);
        let alpha = 0.05_f64;
        let thresh = -alpha.ln();
        let trials = 2_000usize;
        let mut false_accepts = 0usize;
        let mut corr_proc =
            FrameAveragedBoundedEProcess::new(0.5, 1.8, 30).expect("valid correlated null proc");
        for _ in 0..trials {
            corr_proc.reset();
            let seq = sample_ri_ar1_sequence(&mut rng, 30, 0.0, 1.0, 0.0, 0.98);
            for &z in &seq {
                let u = 1.0 / (1.0 + (-z).exp());
                if corr_proc.update(u).expect("finite u") >= thresh {
                    false_accepts += 1;
                    break;
                }
            }
        }
        let far = (false_accepts as f64) / (trials as f64);
        assert!(
            far <= alpha,
            "correlated null FAR violated: {far} > {alpha}"
        );
    }

    #[test]
    fn bounded_betting_fan_jiao_wang_and_vovk_wang_merge_invariants() {
        // BoundedBettingEProcess validation and i.i.d. null FAR control.
        assert!(BoundedBettingEProcess::new(0.0, 0.75).is_none());
        assert!(BoundedBettingEProcess::new(5.0, 0.0).is_none());
        assert!(BoundedBettingEProcess::new(5.0, 1.0).is_none());
        assert!(BoundedBettingEProcess::new(f64::NAN, 0.5).is_none());

        let mut bet = BoundedBettingEProcess::new(10.0, 0.75).expect("valid betting proc");
        assert_eq!(bet.log_e(), 0.0);
        assert!(bet.update(-0.01, 0.5).is_none());
        assert!(bet.update(1.01, 0.5).is_none());
        assert!(bet.update(0.5, 0.0).is_none());
        assert!(bet.update(0.5, 1.0).is_none());
        assert!(bet.update(f64::NAN, 0.5).is_none());
        assert!(bet.update(0.5, f64::NAN).is_none());
        assert_eq!(bet.log_e(), 0.0);

        let mut rng = SplitMix64::new(0x7777_8888_9999_AAAA);
        let alpha = 0.05_f64;
        let thresh = -alpha.ln();
        let trials = 2_000usize;
        let mut false_accepts = 0usize;
        for _ in 0..trials {
            bet.reset();
            for _ in 0..30 {
                let u = rng.next_unit_open();
                if bet.update(u, 0.5).expect("valid u, m0") >= thresh {
                    false_accepts += 1;
                    break;
                }
            }
        }
        let far = (false_accepts as f64) / (trials as f64);
        assert!(far <= alpha, "i.i.d. betting FAR violated: {far} > {alpha}");

        // Under strong alternative (U = 0.95 vs m0 = 0.2), wealth grows rapidly.
        bet.reset();
        for _ in 0..10 {
            let _ = bet.update(0.95, 0.2).expect("alt step");
        }
        assert!(
            bet.log_e() > thresh,
            "betting failed to gain wealth under H1"
        );

        // fan_jiao_wang_mv_e invariants.
        assert!(fan_jiao_wang_mv_e(1.0, 0.0, 0.0, 0.5, 10.0).is_none());
        assert!(fan_jiao_wang_mv_e(1.0, 0.0, -1.0, 0.5, 10.0).is_none());
        assert!(fan_jiao_wang_mv_e(1.0, 0.0, 1.0, 0.0, 10.0).is_none());
        assert!(fan_jiao_wang_mv_e(1.0, 0.0, 1.0, 1.01, 10.0).is_none());
        assert!(fan_jiao_wang_mv_e(1.0, 0.0, 1.0, 0.5, 0.0).is_none());
        assert!(fan_jiao_wang_mv_e(f64::NAN, 0.0, 1.0, 0.5, 10.0).is_none());

        let w = 0.4;
        let e_cap = 25.0;
        assert!((fan_jiao_wang_mv_e(-1.0, 0.0, 1.0, w, e_cap).unwrap() - (1.0 - w)).abs() <= 1e-15);
        assert!((fan_jiao_wang_mv_e(0.0, 0.0, 1.0, w, e_cap).unwrap() - (1.0 - w)).abs() <= 1e-15);
        let glitch = fan_jiao_wang_mv_e(1e200, 0.0, 1.0, w, e_cap).unwrap();
        assert!(glitch.is_finite());
        assert!((glitch - ((1.0 - w) + w * e_cap)).abs() <= 1e-12);
        let mid = fan_jiao_wang_mv_e(2.0, 0.0, 1.0, w, e_cap).unwrap();
        assert!((mid - ((1.0 - w) + w * 4.0)).abs() <= 1e-15);

        // vovk_wang_arithmetic_merge_log_e invariants.
        assert!(vovk_wang_arithmetic_merge_log_e(&[], &[]).is_none());
        assert!(vovk_wang_arithmetic_merge_log_e(&[1.0, 2.0], &[0.5]).is_none());
        assert!(vovk_wang_arithmetic_merge_log_e(&[1.0, 2.0], &[-0.1, 1.1]).is_none());
        assert!(vovk_wang_arithmetic_merge_log_e(&[1.0, 2.0], &[0.0, 0.0]).is_none());
        assert!(vovk_wang_arithmetic_merge_log_e(&[f64::NAN, 1.0], &[0.5, 0.5]).is_none());
        assert!(vovk_wang_arithmetic_merge_log_e(&[f64::INFINITY, 1.0], &[0.5, 0.5]).is_none());

        let merged_ident =
            vovk_wang_arithmetic_merge_log_e(&[2.75, 2.75, 2.75, 2.75], &[0.25; 4]).unwrap();
        assert!((merged_ident - 2.75).abs() <= 1e-15);

        let merged_mixed =
            vovk_wang_arithmetic_merge_log_e(&[f64::NEG_INFINITY, 3.0], &[0.5, 0.5]).unwrap();
        assert!((merged_mixed - (3.0 - (2.0_f64).ln())).abs() <= 1e-14);
        let merged_all_neg_inf =
            vovk_wang_arithmetic_merge_log_e(&[f64::NEG_INFINITY, f64::NEG_INFINITY], &[0.5, 0.5])
                .unwrap();
        assert_eq!(merged_all_neg_inf, f64::NEG_INFINITY);

        let merged_zero_w =
            vovk_wang_arithmetic_merge_log_e(&[f64::NEG_INFINITY, 1.25], &[0.0, 1.0]).unwrap();
        assert!((merged_zero_w - 1.25).abs() <= 1e-15);

        // evaluate_non_closing_ville invariants.
        let a_acc = 0.01_f64;
        let t_acc = -a_acc.ln();
        assert_eq!(
            evaluate_non_closing_ville(t_acc - 1e-9, a_acc, None, None, 3, 5),
            SequentialStopDecision::Continue
        );
        assert_eq!(
            evaluate_non_closing_ville(t_acc - 1e-9, a_acc, None, None, 5, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(t_acc, a_acc, None, None, 5, 5),
            SequentialStopDecision::Accept
        );
        assert_eq!(
            evaluate_non_closing_ville(100.0, a_acc, None, None, 6, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(100.0, a_acc, Some(10.0), Some(0.01), 2, 5),
            SequentialStopDecision::EarlyDenySpoof
        );
        assert_eq!(
            evaluate_non_closing_ville(10.0, 0.0, None, None, 1, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(10.0, a_acc, None, None, 1, 0),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(f64::NAN, a_acc, None, None, 2, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(f64::NEG_INFINITY, a_acc, None, None, 2, 5),
            SequentialStopDecision::Continue
        );
        assert_eq!(
            evaluate_non_closing_ville(f64::NEG_INFINITY, a_acc, None, None, 5, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        // Corrupt or half-configured spoof channel fails closed even when accept is huge.
        assert_eq!(
            evaluate_non_closing_ville(100.0, a_acc, Some(f64::NAN), Some(0.01), 2, 5),
            SequentialStopDecision::FailClosedTimeout
        );
        assert_eq!(
            evaluate_non_closing_ville(100.0, a_acc, Some(0.0), None, 2, 5),
            SequentialStopDecision::FailClosedTimeout
        );
    }
}

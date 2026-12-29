// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Conjugate von Mises-Fisher Probabilistic Spherical Discriminant Analysis
//! (PSDA) on the unit hypersphere `S^511` (`d = 512`, Bessel order `nu = 255`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party math
//! crates, and zero `subtle` coupling (`ADR-0049`). Constant-time Q15 inner
//! products live in `irlume-vision::align` and feed cosines into this module.

use zeroize::{Zeroize, ZeroizeOnDrop};

/// AuraFace embedding dimension `d = 512` (`S^511`).
pub const PSDA_EMBED_DIM: usize = 512;

/// Modified Bessel function order `nu = d / 2 - 1 = 255.0` for `S^511`.
pub const PSDA_NU_512: f64 = 255.0;

/// Maximum fixed-slot DEND K-medoids mixture modes per enrolled profile.
pub const PSDA_MAX_MODES: usize = 4;

/// Minimum supported effective Bessel order `nu_eff` for general Olver tables.
pub const PSDA_MIN_NU_EFF: f64 = 16.0;

/// Exact `log C_255(0) = 255 * ln(2) + ln(255!)`.
#[expect(
    clippy::excessive_precision,
    reason = "verbatim Spec Section 3.2 DLMF constant"
)]
pub const LOG_C0_255: f64 = 1338.4646321611867047;

/// Verbatim K = 5 Olver Horner coefficients for `T_{255, 5}(p)` (DLMF 10.41).
#[expect(
    clippy::excessive_precision,
    reason = "verbatim Spec Section 3.2 DLMF constant table"
)]
pub const T5_255: [f64; 15] = [
    -3.26850622125829805e-04,
    -8.17206921450401341e-04,
    -8.18288589757734967e-04,
    -1.03250946313593628e-06,
    5.13697953444388655e-06,
    5.19074460136878589e-06,
    5.00409588776925797e-08,
    -6.13462349806991542e-08,
    -6.34255810378292628e-08,
    -1.57947134392833563e-09,
    1.07190073078170402e-09,
    1.15708707781123047e-09,
    5.23487133487140194e-11,
    -2.61743566743570097e-11,
    -2.61743566743570097e-11,
];

/// Precomputed `S(p) = sum_{k=1}^5 U_k(p) / 255^k` polynomial coefficients.
const S5_255: [f64; 16] = [
    0.0,
    0.0004901960784313725,
    1.0813148788927337e-6,
    -0.0008169890469163444,
    -6.16747315514212e-6,
    -5.37474995212436e-8,
    5.1390239493161404e-6,
    1.1135079878053611e-7,
    2.078666643644439e-9,
    -6.182590185941469e-8,
    -2.6505057552549867e-9,
    -8.515851291660043e-11,
    1.104377398022911e-9,
    7.849741309476574e-11,
    0.0,
    -2.6165804364921913e-11,
];

/// Minimum accepted L2 norm for unit embeddings and valid `pre_norm` quality.
const MIN_EMBED_NORM: f64 = 1e-6;

/// Maximum PAM refinement iterations in deterministic DEND K-medoids.
const DEND_PAM_MAX_ITERS: usize = 20;

/// 9-term Lanczos approximation (`g = 7`) for `ln(Gamma(z))` on `z > 0.5`.
fn ln_gamma_positive(z: f64) -> f64 {
    const LANCZOS_G: f64 = 7.0;
    const LANCZOS_COEFFS: [f64; 9] = [
        0.9999999999998099,
        676.5203681218851,
        -1259.1392167224028,
        771.3234287776531,
        -176.6150291621406,
        12.507343278686905,
        -0.13857109526572012,
        9.984369578019572e-6,
        1.5056327351493116e-7,
    ];
    if !z.is_finite() || z <= 0.5 {
        return f64::NAN;
    }
    let zm1 = z - 1.0;
    let mut x = LANCZOS_COEFFS[0];
    for (idx, &coeff) in LANCZOS_COEFFS.iter().enumerate().skip(1) {
        x += coeff / (zm1 + idx as f64);
    }
    let t = zm1 + LANCZOS_G + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Numerically stable `log(sum_i exp(x_i))` over finite entries, skipping
/// `f64::NEG_INFINITY` masked entries and rejecting `NaN` or `+inf`.
fn logsumexp(values: &[f64]) -> Option<f64> {
    let mut max_val = f64::NEG_INFINITY;
    for &v in values {
        if v.is_nan() || v == f64::INFINITY {
            return None;
        }
        if v > max_val {
            max_val = v;
        }
    }
    if !max_val.is_finite() {
        return None;
    }
    let mut sum_exp = 0.0f64;
    for &v in values {
        if v.is_finite() {
            sum_exp += (v - max_val).exp();
        }
    }
    let out = max_val + sum_exp.ln();
    out.is_finite().then_some(out)
}

/// Widened `f64` dot product of two 512-D `f64` slices.
fn dot_f64_512(a: &[f64; PSDA_EMBED_DIM], b: &[f64; PSDA_EMBED_DIM]) -> f64 {
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

/// Euclidean norm of a 512-D `f64` vector.
fn norm_f64_512(v: &[f64; PSDA_EMBED_DIM]) -> f64 {
    dot_f64_512(v, v).sqrt()
}

/// Validates finiteness and normalizes a 512-D `f32` vector to unit length in `f64`.
fn normalize_f32_to_f64(v: &[f32; PSDA_EMBED_DIM]) -> Option<[f64; PSDA_EMBED_DIM]> {
    let mut out = [0.0f64; PSDA_EMBED_DIM];
    let mut norm_sq = 0.0f64;
    for (dst, &src) in out.iter_mut().zip(v.iter()) {
        if !src.is_finite() {
            return None;
        }
        let val = f64::from(src);
        *dst = val;
        norm_sq += val * val;
    }
    let norm = norm_sq.sqrt();
    if !norm.is_finite() || norm <= MIN_EMBED_NORM {
        return None;
    }
    let inv = 1.0 / norm;
    for slot in &mut out {
        *slot *= inv;
    }
    Some(out)
}

/// Precomputed branchless Olver uniform expansion table (DLMF 10.41, K = 5)
/// valid for any effective order `nu_eff >= 16.0` (single 15-tap Horner pass
/// for [`Self::delta_log_bar_c`] and simultaneous Horner for analytic
/// [`Self::bessel_ratio_a`]).
#[derive(Clone, Debug, PartialEq)]
pub struct OlverTable {
    nu: f64,
    log_c0: f64,
    t5_coeffs: [f64; 15],
    /// Precomputed coefficients of `S(p) = sum_{k=1}^5 U_k(p) / nu^k` (degree 15)
    /// for exact O(1) analytic derivative `bessel_ratio_a`.
    s5_coeffs: [f64; 16],
}

impl OlverTable {
    /// Exact precomputed table for `S^511` (`nu = 255.0`, max rel err `<= 4.01e-16`).
    #[must_use]
    pub const fn s511() -> Self {
        Self {
            nu: PSDA_NU_512,
            log_c0: LOG_C0_255,
            t5_coeffs: T5_255,
            s5_coeffs: S5_255,
        }
    }

    /// Constructs a branchless `K = 5` Olver table for general `nu_eff >= 16.0`
    /// from the exact DLMF 10.41.10 polynomial recurrence `U_0..U_5` and
    /// synthetic division of `(S(1) - S(p)) / (1 - p)`.
    ///
    /// Returns `None` if `nu_eff` is non-finite, `< 16.0`, or causes non-finite
    /// table coefficients or `log_c0`.
    #[must_use]
    pub fn for_nu(nu_eff: f64) -> Option<Self> {
        if !nu_eff.is_finite() || nu_eff < PSDA_MIN_NU_EFF {
            return None;
        }

        // Exact DLMF 10.41.10 recurrence:
        // U_0(p) = 1
        // U_{k+1}(p) = 0.5 * p^2 * (1 - p^2) * U_k'(p)
        //              + 0.125 * integral_0^p (1 - 5 * t^2) * U_k(t) dt
        let mut u_curr = [0.0f64; 16];
        u_curr[0] = 1.0;
        let mut deg = 0usize;
        let mut s5_coeffs = [0.0f64; 16];
        let inv_nu = 1.0 / nu_eff;
        let mut inv_nu_pow = inv_nu;

        for _k in 1..=5 {
            let mut u_next = [0.0f64; 16];
            for (i, &c) in u_curr.iter().enumerate().take(deg + 1) {
                if i >= 1 {
                    let dc = 0.5 * (i as f64) * c;
                    u_next[i + 1] += dc;
                    u_next[i + 3] -= dc;
                }
                u_next[i + 1] += 0.125 * c / ((i + 1) as f64);
                u_next[i + 3] -= 0.625 * c / ((i + 3) as f64);
            }
            deg += 3;
            for (dst, &val) in s5_coeffs.iter_mut().zip(u_next.iter()).take(deg + 1) {
                *dst += val * inv_nu_pow;
            }
            u_curr = u_next;
            inv_nu_pow *= inv_nu;
        }

        let s_at_one: f64 = s5_coeffs.iter().sum();
        let denom = 1.0 + s_at_one;
        if !denom.is_finite() || denom <= 0.0 {
            return None;
        }

        // Exact synthetic division of (S(1) - S(p)) / (1 - p) divided by (1 + S(1)):
        // coeff[j] = (sum_{m=j+1}^{15} s5_coeffs[m]) / (1 + S(1)).
        let mut t5_coeffs = [0.0f64; 15];
        let mut suffix = 0.0f64;
        for (j, slot) in t5_coeffs.iter_mut().enumerate().rev() {
            suffix += s5_coeffs[j + 1];
            *slot = suffix / denom;
        }

        let log_c0 = nu_eff * std::f64::consts::LN_2 + ln_gamma_positive(nu_eff + 1.0);
        if !log_c0.is_finite()
            || !s5_coeffs.iter().all(|v| v.is_finite())
            || !t5_coeffs.iter().all(|v| v.is_finite())
        {
            return None;
        }

        Some(Self {
            nu: nu_eff,
            log_c0,
            t5_coeffs,
            s5_coeffs,
        })
    }

    /// Returns the Bessel order `nu` of this table.
    #[must_use]
    pub const fn nu(&self) -> f64 {
        self.nu
    }

    /// Returns `log C_nu(0) = nu * ln(2) + ln_gamma(nu + 1)`.
    #[must_use]
    pub const fn log_c0(&self) -> f64 {
        self.log_c0
    }

    /// Branchless, overflow-free `log(e^kappa * C_nu(kappa) / C_nu(0))` using
    /// `z.hypot(1.0)` and a single 15-tap Horner pass.
    ///
    /// Returns `0.0` for `kappa <= 0.0` and `f64::NAN` if `!kappa.is_finite()`.
    #[must_use]
    pub fn delta_log_bar_c(&self, kappa: f64) -> f64 {
        if !kappa.is_finite() {
            return f64::NAN;
        }
        let k = kappa.max(0.0);
        let z = k / self.nu;
        let r = z.hypot(1.0);
        let p = 1.0 / r;
        let r_m1 = z * (z / (1.0 + r));
        let q = r_m1 * p;

        let mut tp = self.t5_coeffs[14];
        for &c in self.t5_coeffs[..14].iter().rev() {
            tp = tp * p + c;
        }

        let term1 = (k / (1.0 + r)) * (1.0 + 1.0 / (r + z));
        let term2 = self.nu * (0.5 * r_m1).ln_1p();
        let term3 = 0.5 * r_m1.ln_1p();
        let term4 = -(-q * tp).ln_1p();
        term1 + term2 + term3 + term4
    }

    /// Exact O(1) branchless Bessel ratio `A_d(kappa) = I_{nu+1}(kappa) / I_nu(kappa)`
    /// via analytic derivative of the K = 5 Olver expansion (`<= 1e-15` at
    /// `nu = 255`, `<= 1e-9` at `nu = 16`).
    ///
    /// Returns `0.0` for `kappa <= 0.0` and `f64::NAN` if `!kappa.is_finite()`.
    #[must_use]
    pub fn bessel_ratio_a(&self, kappa: f64) -> f64 {
        if !kappa.is_finite() {
            return f64::NAN;
        }
        let k = kappa.max(0.0);
        if k == 0.0 {
            return 0.0;
        }
        let z = k / self.nu;
        let r = z.hypot(1.0);
        let p = 1.0 / r;

        let mut s = self.s5_coeffs[15];
        let mut s_prime = 0.0f64;
        for &c in self.s5_coeffs[..15].iter().rev() {
            s_prime = s_prime * p + s;
            s = s * p + c;
        }

        let zp = z * p;
        let a = z / (1.0 + r)
            - (zp * p) / (2.0 * self.nu)
            - ((zp * p * p) / self.nu) * (s_prime / (1.0 + s));
        a.clamp(0.0, 1.0)
    }

    /// Newton-Raphson inversion `A_d^{-1}(r_bar)` initialized by Sra (2012)
    /// with 3 damped Newton iterations using the exact Riccati derivative
    /// `A_d'(k) = 1 - A^2 - (d - 1) * A / k`.
    ///
    /// Returns `Some(0.0)` for `r_bar == 0.0` and `None` if `r_bar` is
    /// non-finite or outside `[0.0, 1.0)`.
    #[must_use]
    pub fn invert_bessel_ratio(&self, r_bar: f64) -> Option<f64> {
        if !r_bar.is_finite() || !(0.0..1.0).contains(&r_bar) {
            return None;
        }
        if r_bar == 0.0 {
            return Some(0.0);
        }
        let d = 2.0 * self.nu + 2.0;
        let denom = (1.0 - r_bar) * (1.0 + r_bar);
        let mut k = r_bar * (d - r_bar * r_bar) / denom;
        if !k.is_finite() || k <= 0.0 {
            return None;
        }

        for _ in 0..3 {
            let a = self.bessel_ratio_a(k);
            let deriv = 1.0 - a * a - (d - 1.0) * a / k;
            if !a.is_finite() || !deriv.is_finite() || deriv <= 0.0 {
                break;
            }
            let step = (a - r_bar) / deriv;
            let k_next = k - step;
            k = if k_next.is_finite() && k_next > 0.0 {
                k_next
            } else {
                0.5 * k
            };
        }
        (k.is_finite() && k >= 0.0).then_some(k)
    }
}

/// Optional probe quality covariates feeding [`QualityConcentrationMap`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ProbeQualityCovariates {
    /// Raw pre-normalization AuraFace embedding L2 norm.
    pub pre_norm: Option<f32>,
    /// Optional BSI OFIQ sharpness covariate.
    pub ofiq_sharpness: Option<f32>,
    /// Optional ArcFace 3D head-pose utility covariate in `[0, 1]`.
    pub arcface_pose_utility: Option<f32>,
    /// Optional BSI OFIQ illumination uniformity covariate.
    pub ofiq_illumination: Option<f32>,
}

/// Bounded sigmoid mapping from centered quality covariates to within-class
/// concentration `w(q)`.
///
/// Missing (`None`) or non-finite OFIQ covariates contribute exact `0.0` delta
/// relative to nominal baselines; missing, non-finite, or `<= 1e-6` `pre_norm`
/// fails closed to `w = 0.0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QualityConcentrationMap {
    /// Lower concentration asymptote (`0.0 <= w_min < w_max`).
    pub w_min: f64,
    /// Upper concentration asymptote.
    pub w_max: f64,
    /// Positive sigmoid slope (`a_q > 0.0`).
    pub a_q: f64,
    /// Sigmoid intercept.
    pub b_q: f64,
    /// Lower clamp bound for valid `pre_norm`.
    pub norm_clip_lo: f64,
    /// Upper clamp bound for valid `pre_norm`.
    pub norm_clip_hi: f64,
    /// Linear weight on clamped `pre_norm`.
    pub w_norm: f64,
    /// Linear weight on centered `ofiq_sharpness`.
    pub w_sharpness: f64,
    /// Linear weight on centered `arcface_pose_utility`.
    pub w_pose: f64,
    /// Linear weight on centered `ofiq_illumination`.
    pub w_illum: f64,
    /// Nominal neutral baseline for `ofiq_sharpness`.
    pub ref_sharpness: f64,
    /// Nominal neutral baseline for `arcface_pose_utility`.
    pub ref_pose: f64,
    /// Nominal neutral baseline for `ofiq_illumination`.
    pub ref_illum: f64,
}

impl QualityConcentrationMap {
    /// Default shadow-mode quality-to-concentration parameters for AuraFace.
    ///
    /// Reference baselines are exact dyadic floats so `f64::from(ref as f32)`
    /// matches the `f64` reference bit-for-bit.
    #[must_use]
    pub const fn default_shadow() -> Self {
        Self {
            w_min: 50.0,
            w_max: 600.0,
            a_q: 0.25,
            b_q: -4.5,
            norm_clip_lo: 8.0,
            norm_clip_hi: 32.0,
            w_norm: 1.0,
            w_sharpness: 1.0,
            w_pose: 2.0,
            w_illum: 1.0,
            ref_sharpness: 0.5,
            ref_pose: 0.875,
            ref_illum: 0.75,
        }
    }

    /// Returns bounded concentration `w in [w_min, w_max]` for valid
    /// `pre_norm > 1e-6`, or `0.0` (strict fail-closed neutral evidence) if
    /// `pre_norm` is `None`, non-finite, or `<= 1e-6`, or if map parameters are
    /// invalid. Non-finite or `None` OFIQ covariates contribute exact `0.0`
    /// delta.
    #[must_use]
    pub fn concentration(&self, cov: &ProbeQualityCovariates) -> f64 {
        if !self.w_min.is_finite()
            || !self.w_max.is_finite()
            || !self.a_q.is_finite()
            || !self.b_q.is_finite()
            || !self.norm_clip_lo.is_finite()
            || !self.norm_clip_hi.is_finite()
            || !self.w_norm.is_finite()
            || !self.w_sharpness.is_finite()
            || !self.w_pose.is_finite()
            || !self.w_illum.is_finite()
            || !self.ref_sharpness.is_finite()
            || !self.ref_pose.is_finite()
            || !self.ref_illum.is_finite()
            || self.w_min < 0.0
            || self.w_min >= self.w_max
            || self.a_q <= 0.0
            || self.norm_clip_lo > self.norm_clip_hi
        {
            return 0.0;
        }

        let Some(raw_norm) = cov.pre_norm else {
            return 0.0;
        };
        let pre_norm = f64::from(raw_norm);
        if !pre_norm.is_finite() || pre_norm <= MIN_EMBED_NORM {
            return 0.0;
        }

        let delta_sharp = cov
            .ofiq_sharpness
            .filter(|v| v.is_finite())
            .map_or(0.0, |v| f64::from(v) - self.ref_sharpness);
        let delta_pose = cov
            .arcface_pose_utility
            .filter(|v| v.is_finite())
            .map_or(0.0, |v| f64::from(v) - self.ref_pose);
        let delta_illum = cov
            .ofiq_illumination
            .filter(|v| v.is_finite())
            .map_or(0.0, |v| f64::from(v) - self.ref_illum);

        let clamped_norm = pre_norm.clamp(self.norm_clip_lo, self.norm_clip_hi);
        let q_comp = self.w_norm * clamped_norm
            + self.w_sharpness * delta_sharp
            + self.w_pose * delta_pose
            + self.w_illum * delta_illum;
        if !q_comp.is_finite() {
            return 0.0;
        }

        let z = self.a_q * q_comp + self.b_q;
        let sig = if z >= 0.0 {
            1.0 / (1.0 + (-z).exp())
        } else {
            let ez = z.exp();
            ez / (1.0 + ez)
        };
        let w = self.w_min + (self.w_max - self.w_min) * sig;
        if w.is_finite() {
            w.clamp(self.w_min, self.w_max)
        } else {
            0.0
        }
    }
}

/// Single vMF gallery mode sufficient statistic (wiped on drop via `ZeroizeOnDrop`).
#[derive(Clone, Debug, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct PsdaModeStat {
    /// Unit direction of `b * mu0 + sum_i w_i * e_i`.
    pub unit_dir: [f32; PSDA_EMBED_DIM],
    /// Unnormalized posterior concentration norm `R_e = ||b * mu0 + sum_i w_i * e_i||_2`.
    pub r_e: f64,
    /// Precomputed `delta_log_bar_c(r_e)`.
    pub delta_log_bar_c_re: f64,
    /// Mixture log weight `ln(pi_k)`.
    pub log_weight: f64,
    /// Number of enrollment scans assigned to this mode.
    pub scan_count: u16,
    /// Whether this fixed gallery slot holds an active mode.
    pub active: bool,
}

impl PsdaModeStat {
    /// Returns a zeroed inactive gallery slot.
    #[must_use]
    pub const fn inactive() -> Self {
        Self {
            unit_dir: [0.0; PSDA_EMBED_DIM],
            r_e: 0.0,
            delta_log_bar_c_re: 0.0,
            log_weight: f64::NEG_INFINITY,
            scan_count: 0,
            active: false,
        }
    }
}

/// Fixed-slot DEND K-medoids gallery for one profile (`M <= PSDA_MAX_MODES = 4`).
#[derive(Clone, Debug, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct PsdaProfileGallery {
    /// Fixed-capacity gallery slots; inactive slots are zeroed.
    pub modes: [PsdaModeStat; PSDA_MAX_MODES],
    /// Count of active modes in `1..=PSDA_MAX_MODES`.
    pub active_modes: u8,
}

/// Model parameters for conjugate vMF PSDA scoring and gallery construction.
#[derive(Clone, Debug, PartialEq)]
pub struct PsdaModelParams {
    /// Precomputed Olver expansion table for `nu`.
    pub olver: OlverTable,
    /// Between-subject cohort prior concentration `b >= 0.0`.
    pub prior_b: f64,
    /// Optional between-subject cohort prior unit direction `mu0`.
    pub prior_mu0: Option<[f32; PSDA_EMBED_DIM]>,
    /// Precomputed `delta_log_bar_c(prior_b)`.
    pub delta_log_bar_c_b: f64,
    /// Probe quality-to-concentration mapping.
    pub quality_map: QualityConcentrationMap,
    /// Mandatory post-hoc logistic calibration slope (`calib_alpha > 0.0`).
    pub calib_alpha: f64,
    /// Post-hoc logistic calibration intercept.
    pub calib_beta: f64,
}

impl PsdaModelParams {
    /// Default isotropic `S^511` shadow-mode PSDA parameters (`prior_b = 0.0`,
    /// `calib_alpha = 1.0`, `calib_beta = 0.0`).
    #[must_use]
    pub const fn default_s511_shadow() -> Self {
        Self {
            olver: OlverTable::s511(),
            prior_b: 0.0,
            prior_mu0: None,
            delta_log_bar_c_b: 0.0,
            quality_map: QualityConcentrationMap::default_shadow(),
            calib_alpha: 1.0,
            calib_beta: 0.0,
        }
    }
}

/// Cancellation-free PSDA LLR given precomputed dot product `cosine_c` (from
/// constant-time Q15/Q30 scoring).
///
/// Returns `None` on non-finite or negative norms; short-circuits
/// `probe_r_p == 0.0` to `Some(0.0)` before any denominator (safe even when
/// `mode.r_e == 0.0` on an empty padded slot); clamps `cosine_c` to
/// `[-1.0, 1.0]` and `probe_mu0_dot_sp` to `[-probe_r_p, probe_r_p]`.
#[must_use]
pub fn psda_mode_llr_from_cosine(
    params: &PsdaModelParams,
    mode: &PsdaModeStat,
    probe_r_p: f64,
    probe_r_p_with_prior: f64,
    probe_delta_log_bar_c: f64,
    probe_mu0_dot_sp: f64,
    cosine_c: f64,
) -> Option<f64> {
    let r_e = mode.r_e;
    let r_p = probe_r_p;
    let b = params.prior_b;
    if !r_e.is_finite()
        || !mode.delta_log_bar_c_re.is_finite()
        || !b.is_finite()
        || !params.delta_log_bar_c_b.is_finite()
        || !r_p.is_finite()
        || !probe_r_p_with_prior.is_finite()
        || !probe_delta_log_bar_c.is_finite()
        || !probe_mu0_dot_sp.is_finite()
        || !cosine_c.is_finite()
        || r_e < 0.0
        || r_p < 0.0
        || b < 0.0
        || probe_r_p_with_prior < 0.0
    {
        return None;
    }

    if r_p == 0.0 {
        return Some(0.0);
    }

    let c = cosine_c.clamp(-1.0, 1.0);
    let mu0_dot_sp = probe_mu0_dot_sp.clamp(-r_p, r_p);

    let diff = r_e - r_p;
    let rad = (diff * diff + 2.0 * r_e * r_p * (1.0 + c)).max(0.0);
    let r_ep = rad.sqrt();
    if !r_ep.is_finite() {
        return None;
    }

    let linear_term = if b == 0.0 {
        let denom = r_ep + r_e + r_p;
        if !denom.is_finite() || denom <= 0.0 {
            return None;
        }
        -(2.0 * r_e * r_p * (1.0 - c)) / denom
    } else {
        let denom_ep = r_ep + r_e;
        let denom_p = probe_r_p_with_prior + b;
        if !denom_ep.is_finite() || denom_ep <= 0.0 || !denom_p.is_finite() || denom_p <= 0.0 {
            return None;
        }
        let rp_sq = r_p * r_p;
        (2.0 * r_e * r_p * c + rp_sq) / denom_ep - (2.0 * b * mu0_dot_sp + rp_sq) / denom_p
    };

    let delta_rep = params.olver.delta_log_bar_c(r_ep);
    let norm_term =
        (mode.delta_log_bar_c_re - delta_rep) + (probe_delta_log_bar_c - params.delta_log_bar_c_b);
    let llr = linear_term + norm_term;
    llr.is_finite().then_some(llr)
}

/// Combines active fixed-slot mode LLRs via `-inf`-masked logsumexp and
/// mandatory post-hoc logistic calibration (`calib_alpha * raw + calib_beta`).
///
/// Returns `None` if parameters or active slots are invalid, no slot is active,
/// or any active evaluation produces a non-finite value.
#[must_use]
pub fn psda_profile_calibrated_llr_from_cosines(
    params: &PsdaModelParams,
    gallery: &PsdaProfileGallery,
    mode_cosines: &[f64; PSDA_MAX_MODES],
    probe_w: f64,
    probe_mu0_dot_t: f64,
) -> Option<f64> {
    if !probe_w.is_finite()
        || probe_w < 0.0
        || !probe_mu0_dot_t.is_finite()
        || !params.prior_b.is_finite()
        || params.prior_b < 0.0
        || !params.delta_log_bar_c_b.is_finite()
        || !params.calib_alpha.is_finite()
        || params.calib_alpha <= 0.0
        || !params.calib_beta.is_finite()
        || gallery.active_modes == 0
    {
        return None;
    }

    if probe_w == 0.0 {
        let mut any_active = false;
        for (mode, &cos) in gallery.modes.iter().zip(mode_cosines.iter()) {
            if mode.active {
                any_active = true;
                if !mode.r_e.is_finite()
                    || mode.r_e < 0.0
                    || !mode.delta_log_bar_c_re.is_finite()
                    || !mode.log_weight.is_finite()
                    || !cos.is_finite()
                {
                    return None;
                }
            }
        }
        return any_active.then_some(params.calib_beta);
    }

    let mu0_dot_t = probe_mu0_dot_t.clamp(-1.0, 1.0);
    let probe_mu0_dot_sp = probe_w * mu0_dot_t;
    let probe_r_p_with_prior = if params.prior_b == 0.0 {
        probe_w
    } else {
        let diff = params.prior_b - probe_w;
        (diff * diff + 2.0 * params.prior_b * probe_w * (1.0 + mu0_dot_t))
            .max(0.0)
            .sqrt()
    };
    if !probe_r_p_with_prior.is_finite() {
        return None;
    }
    let probe_delta_log_bar_c = params.olver.delta_log_bar_c(probe_r_p_with_prior);
    if !probe_delta_log_bar_c.is_finite() {
        return None;
    }

    let mut terms = [f64::NEG_INFINITY; PSDA_MAX_MODES];
    let mut any_active = false;
    for ((mode, &cos), term_slot) in gallery
        .modes
        .iter()
        .zip(mode_cosines.iter())
        .zip(terms.iter_mut())
    {
        let llr_opt = psda_mode_llr_from_cosine(
            params,
            mode,
            probe_w,
            probe_r_p_with_prior,
            probe_delta_log_bar_c,
            probe_mu0_dot_sp,
            cos,
        );
        if mode.active {
            any_active = true;
            let llr_k = llr_opt?;
            if !mode.log_weight.is_finite() {
                return None;
            }
            *term_slot = mode.log_weight + llr_k;
        } else {
            *term_slot = f64::NEG_INFINITY;
        }
    }

    if !any_active {
        return None;
    }

    let raw_llr = logsumexp(&terms)?;
    let calibrated = params.calib_alpha * raw_llr + params.calib_beta;
    calibrated.is_finite().then_some(calibrated)
}

/// Multi-profile account LLR aggregation via either uniform profile mixture
/// `logsumexp(profile_llrs) - ln(P)` (`use_max_with_multiplicity == false`) or
/// `max(profile_llrs) - ln(P)` (`use_max_with_multiplicity == true`).
///
/// Returns `None` if `profile_llrs` is empty or contains any non-finite entry.
#[must_use]
pub fn psda_account_llr(profile_llrs: &[f64], use_max_with_multiplicity: bool) -> Option<f64> {
    if profile_llrs.is_empty() || !profile_llrs.iter().all(|v| v.is_finite()) {
        return None;
    }
    let ln_p = (profile_llrs.len() as f64).ln();
    let agg = if use_max_with_multiplicity {
        let max_llr = profile_llrs
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        max_llr - ln_p
    } else {
        logsumexp(profile_llrs)? - ln_p
    };
    agg.is_finite().then_some(agg)
}

/// Finds the medoid index in `indices` maximizing total cosine similarity with
/// lowest-index deterministic tie-breaking.
fn pick_cluster_medoid(indices: &[usize], cos_mat: &[Vec<f64>]) -> usize {
    let mut best_idx = indices[0];
    let mut best_sum = f64::NEG_INFINITY;
    for &i in indices {
        let sim_sum: f64 = indices.iter().map(|&j| cos_mat[i][j]).sum();
        if sim_sum > best_sum || (sim_sum == best_sum && i < best_idx) {
            best_sum = sim_sum;
            best_idx = i;
        }
    }
    best_idx
}

/// Deterministic DEND spherical K-medoids gallery builder (`M <= 4`, zero RNG).
///
/// Selects medoids by deterministic max-min cosine spread with lowest-index
/// tie-breaking, refines assignments via PAM medoid updates, splits only when
/// worst cluster cosine dispersion `max_i (1 - cos(e_i, medoid))` exceeds
/// `split_cosine_threshold` and every resulting cluster has `>= 2` scans, and
/// stores the unnormalized posterior concentration `R_e = ||b * mu0 + sum w_i e_i||_2`.
///
/// Returns `None` on empty `scans`, invalid weights/vectors/threshold, or
/// `prior_b > 0.0` without a valid unit `prior_mu0`.
#[must_use]
pub fn build_dend_profile_gallery(
    params: &PsdaModelParams,
    scans: &[([f32; PSDA_EMBED_DIM], f64)],
    split_cosine_threshold: f64,
) -> Option<PsdaProfileGallery> {
    if scans.is_empty()
        || !split_cosine_threshold.is_finite()
        || split_cosine_threshold < 0.0
        || !params.prior_b.is_finite()
        || params.prior_b < 0.0
    {
        return None;
    }

    let prior_mu0_unit = if params.prior_b > 0.0 {
        let mu0 = params.prior_mu0.as_ref()?;
        Some(normalize_f32_to_f64(mu0)?)
    } else {
        None
    };

    let n = scans.len();
    let mut unit_scans: Vec<[f64; PSDA_EMBED_DIM]> = Vec::with_capacity(n);
    let mut weights: Vec<f64> = Vec::with_capacity(n);
    for (vec, weight) in scans {
        if !weight.is_finite() || *weight < 0.0 {
            return None;
        }
        unit_scans.push(normalize_f32_to_f64(vec)?);
        weights.push(*weight);
    }

    let mut cos_mat = vec![vec![1.0f64; n]; n];
    for i in 0..n {
        for j in (i + 1)..n {
            let c = dot_f64_512(&unit_scans[i], &unit_scans[j]).clamp(-1.0, 1.0);
            cos_mat[i][j] = c;
            cos_mat[j][i] = c;
        }
    }

    let all_indices: Vec<usize> = (0..n).collect();
    let global_medoid = pick_cluster_medoid(&all_indices, &cos_mat);
    let mut medoids: Vec<usize> = vec![global_medoid];
    let mut clusters: Vec<Vec<usize>> = vec![all_indices];
    let max_k = (n / 2).clamp(1, PSDA_MAX_MODES);

    while medoids.len() < max_k {
        let mut max_disp = 0.0f64;
        for (&m, cluster) in medoids.iter().zip(clusters.iter()) {
            for &idx in cluster {
                let disp = (1.0 - cos_mat[idx][m]).max(0.0);
                if disp > max_disp {
                    max_disp = disp;
                }
            }
        }
        if max_disp <= split_cosine_threshold {
            break;
        }

        let cand_k = medoids.len() + 1;
        let mut cand_medoids: Vec<usize> = Vec::with_capacity(cand_k);
        cand_medoids.push(global_medoid);
        while cand_medoids.len() < cand_k {
            let mut farthest_idx = None;
            let mut smallest_nearest_cos = f64::INFINITY;
            for (idx, row) in cos_mat.iter().enumerate() {
                if cand_medoids.contains(&idx) {
                    continue;
                }
                let nearest_cos = cand_medoids
                    .iter()
                    .map(|&m| row[m])
                    .fold(f64::NEG_INFINITY, f64::max);
                if nearest_cos < smallest_nearest_cos {
                    smallest_nearest_cos = nearest_cos;
                    farthest_idx = Some(idx);
                }
            }
            let Some(next_m) = farthest_idx else {
                break;
            };
            cand_medoids.push(next_m);
        }
        if cand_medoids.len() < cand_k {
            break;
        }

        let mut cand_clusters: Vec<Vec<usize>> = vec![Vec::new(); cand_k];
        for _iter in 0..DEND_PAM_MAX_ITERS {
            for cl in &mut cand_clusters {
                cl.clear();
            }
            for (idx, row) in cos_mat.iter().enumerate() {
                let mut best_c = 0usize;
                let mut best_cos = f64::NEG_INFINITY;
                for (c, &m) in cand_medoids.iter().enumerate() {
                    let sim = row[m];
                    if sim > best_cos {
                        best_cos = sim;
                        best_c = c;
                    }
                }
                cand_clusters[best_c].push(idx);
            }
            let mut changed = false;
            for (c, cl) in cand_clusters.iter().enumerate() {
                if cl.is_empty() {
                    continue;
                }
                let new_m = pick_cluster_medoid(cl, &cos_mat);
                if new_m != cand_medoids[c] {
                    cand_medoids[c] = new_m;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        if cand_clusters.iter().any(|cl| cl.len() < 2) {
            break;
        }

        medoids = cand_medoids;
        clusters = cand_clusters;
    }

    // Canonical deterministic ordering: largest cluster first, then lowest min scan index.
    clusters.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.first().copied().cmp(&b.first().copied()))
    });

    let mut modes = [
        PsdaModeStat::inactive(),
        PsdaModeStat::inactive(),
        PsdaModeStat::inactive(),
        PsdaModeStat::inactive(),
    ];
    let active_count = clusters.len();
    let n_f64 = n as f64;

    for (slot, cluster) in modes.iter_mut().zip(clusters.iter()) {
        let mut p_e = [0.0f64; PSDA_EMBED_DIM];
        if let Some(mu0) = prior_mu0_unit.as_ref() {
            for (dst, &m) in p_e.iter_mut().zip(mu0.iter()) {
                *dst = params.prior_b * m;
            }
        }
        for &idx in cluster {
            let w_i = weights[idx];
            for (dst, &e) in p_e.iter_mut().zip(unit_scans[idx].iter()) {
                *dst += w_i * e;
            }
        }
        let r_e_raw = norm_f64_512(&p_e);
        if !r_e_raw.is_finite() {
            return None;
        }
        let (unit_dir, r_e) = if r_e_raw > 1e-12 {
            let inv = 1.0 / r_e_raw;
            let mut dir = [0.0f32; PSDA_EMBED_DIM];
            for (dst, &val) in dir.iter_mut().zip(p_e.iter()) {
                *dst = (val * inv) as f32;
            }
            (dir, r_e_raw)
        } else {
            ([0.0f32; PSDA_EMBED_DIM], 0.0)
        };
        let delta_log_bar_c_re = params.olver.delta_log_bar_c(r_e);
        if !delta_log_bar_c_re.is_finite() {
            return None;
        }
        *slot = PsdaModeStat {
            unit_dir,
            r_e,
            delta_log_bar_c_re,
            log_weight: ((cluster.len() as f64) / n_f64).ln(),
            scan_count: cluster.len().min(usize::from(u16::MAX)) as u16,
            active: true,
        };
    }

    Some(PsdaProfileGallery {
        modes,
        active_modes: active_count as u8,
    })
}

/// Offline closed-form Brummer EM fitter on multi-scan identity sets (zero RNG).
///
/// Estimates `(b, mu0, w)` over training identities having `n_s >= 2` unit
/// scans. Returns `None` if fewer than 2 multi-scan identities are present, if
/// `max_iters == 0`, if `tol` is invalid, or if any vector is non-finite or
/// degenerate.
#[must_use]
pub fn fit_psda_em(
    identities: &[&[[f32; PSDA_EMBED_DIM]]],
    olver: OlverTable,
    max_iters: usize,
    tol: f64,
) -> Option<(f64, [f32; PSDA_EMBED_DIM], f64)> {
    if identities.is_empty() || max_iters == 0 || !tol.is_finite() || tol < 0.0 {
        return None;
    }

    let mut id_sums: Vec<[f64; PSDA_EMBED_DIM]> = Vec::new();
    let mut id_counts: Vec<usize> = Vec::new();
    let mut total_scans: usize = 0;

    for scans in identities {
        // Validate every scan in the input even for single-scan identities.
        let mut normalized_scans: Vec<[f64; PSDA_EMBED_DIM]> = Vec::with_capacity(scans.len());
        for scan in *scans {
            normalized_scans.push(normalize_f32_to_f64(scan)?);
        }
        if normalized_scans.len() < 2 {
            continue;
        }
        let mut sum_s = [0.0f64; PSDA_EMBED_DIM];
        for vec in &normalized_scans {
            for (dst, &v) in sum_s.iter_mut().zip(vec.iter()) {
                *dst += v;
            }
        }
        total_scans = total_scans.checked_add(normalized_scans.len())?;
        id_counts.push(normalized_scans.len());
        id_sums.push(sum_s);
    }

    let s_count = id_sums.len();
    if s_count < 2 || total_scans == 0 {
        return None;
    }

    // Moment-based deterministic initialization.
    let mut num_rho = 0.0f64;
    let mut den_rho = 0.0f64;
    let mut mean_dir = [0.0f64; PSDA_EMBED_DIM];
    let mut first_valid_dir: Option<[f64; PSDA_EMBED_DIM]> = None;
    let mut valid_dirs = 0usize;

    for (sum_s, &n_s) in id_sums.iter().zip(id_counts.iter()) {
        let norm_sq = dot_f64_512(sum_s, sum_s);
        let n_f = n_s as f64;
        num_rho += norm_sq - n_f;
        den_rho += n_f * (n_f - 1.0);
        let norm_s = norm_sq.sqrt();
        if norm_s > 1e-12 {
            let inv = 1.0 / norm_s;
            let mut unit_s = [0.0f64; PSDA_EMBED_DIM];
            for ((dst, m_dst), &val) in unit_s.iter_mut().zip(mean_dir.iter_mut()).zip(sum_s.iter())
            {
                let u = val * inv;
                *dst = u;
                *m_dst += u;
            }
            if first_valid_dir.is_none() {
                first_valid_dir = Some(unit_s);
            }
            valid_dirs += 1;
        }
    }

    let rho_w = if den_rho > 0.0 {
        (num_rho / den_rho).max(1e-4)
    } else {
        1e-4
    };
    let r_w0 = rho_w.sqrt().clamp(1e-2, 1.0 - 1e-6);
    let mut w = olver.invert_bessel_ratio(r_w0)?;

    let (mut mu0, mut b) = if valid_dirs > 0 {
        let inv_v = 1.0 / (valid_dirs as f64);
        for slot in &mut mean_dir {
            *slot *= inv_v;
        }
        let r_b0 = norm_f64_512(&mean_dir);
        if r_b0 > 1e-12 {
            let inv_r = 1.0 / r_b0;
            for slot in &mut mean_dir {
                *slot *= inv_r;
            }
            let b0 = olver.invert_bessel_ratio(r_b0.min(1.0 - 1e-6))?;
            (mean_dir, b0)
        } else {
            let fallback = first_valid_dir.unwrap_or_else(|| {
                let mut e0 = [0.0f64; PSDA_EMBED_DIM];
                e0[0] = 1.0;
                e0
            });
            (fallback, 0.0)
        }
    } else {
        let mut e0 = [0.0f64; PSDA_EMBED_DIM];
        e0[0] = 1.0;
        (e0, 0.0)
    };

    let s_f64 = s_count as f64;
    let n_total_f64 = total_scans as f64;

    for _iter in 0..max_iters {
        let mut sum_bar_z = [0.0f64; PSDA_EMBED_DIM];
        let mut sum_dot = 0.0f64;

        // E-step: z_tilde_s = b * mu0 + w * S_s; bar_z_s = A_d(||z_tilde_s||) * z_tilde_s / ||z_tilde_s||.
        for sum_s in &id_sums {
            let mut z_tilde = [0.0f64; PSDA_EMBED_DIM];
            let mut norm_sq = 0.0f64;
            for ((dst, &m), &sv) in z_tilde.iter_mut().zip(mu0.iter()).zip(sum_s.iter()) {
                let val = b * m + w * sv;
                *dst = val;
                norm_sq += val * val;
            }
            let kappa_s = norm_sq.sqrt();
            if kappa_s.is_finite() && kappa_s > 1e-15 {
                let a_s = olver.bessel_ratio_a(kappa_s);
                let scale = a_s / kappa_s;
                for ((bz_acc, &zt), &sv) in
                    sum_bar_z.iter_mut().zip(z_tilde.iter()).zip(sum_s.iter())
                {
                    let bz = scale * zt;
                    *bz_acc += bz;
                    sum_dot += bz * sv;
                }
            }
        }

        // M-step.
        let mut z_bar = [0.0f64; PSDA_EMBED_DIM];
        for (dst, &acc) in z_bar.iter_mut().zip(sum_bar_z.iter()) {
            *dst = acc / s_f64;
        }
        let r_b = norm_f64_512(&z_bar);
        if !r_b.is_finite() {
            return None;
        }
        let (mu0_new, b_new) = if r_b > 1e-15 {
            let inv_rb = 1.0 / r_b;
            let mut dir = [0.0f64; PSDA_EMBED_DIM];
            for (dst, &val) in dir.iter_mut().zip(z_bar.iter()) {
                *dst = val * inv_rb;
            }
            let b_val = olver.invert_bessel_ratio(r_b.min(1.0 - 1e-12))?;
            (dir, b_val)
        } else {
            (mu0, 0.0)
        };

        let r_w = sum_dot / n_total_f64;
        if !r_w.is_finite() {
            return None;
        }
        let w_new = if r_w <= 0.0 {
            0.0
        } else {
            olver.invert_bessel_ratio(r_w.min(1.0 - 1e-12))?
        };

        let db = (b_new - b).abs() / (1.0 + b.abs());
        let dw = (w_new - w).abs() / (1.0 + w.abs());
        let mu_diff = (1.0 - dot_f64_512(&mu0_new, &mu0).clamp(-1.0, 1.0)).max(0.0);

        b = b_new;
        w = w_new;
        mu0 = mu0_new;

        if db <= tol && dw <= tol && mu_diff <= tol {
            break;
        }
    }

    if !b.is_finite() || !w.is_finite() {
        return None;
    }

    let mut mu0_out = [0.0f32; PSDA_EMBED_DIM];
    for (dst, &val) in mu0_out.iter_mut().zip(mu0.iter()) {
        *dst = val as f32;
    }
    Some((b, mu0_out, w))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calib::IsometricCalibration;

    /// High-precision reference table for `nu = 255.0` computed in 150-digit
    /// arithmetic via exact positive-term Bessel power series (`kappa <= 1000`)
    /// and cross-checked Hankel + K=12 Olver expansion (`kappa = 1e6`).
    const REF_NU_255: &[(f64, f64, f64)] = &[
        (0.0, 0.0, 0.0),
        (1e-10, 9.999999999999023e-11, 1.953125e-13),
        (1e-6, 9.999999990234375e-7, 1.953125e-9),
        (0.001, 0.0009999990234375, 1.9531249999925783e-6),
        (1.0, 0.9990234393553882, 0.0019531175784661718),
        (25.0, 24.39037092610114, 0.04871270810740073),
        (50.0, 47.57004620835218, 0.09674570507035211),
        (255.0, 197.54617783106565, 0.413234192042781),
        (1000.0, 459.74108417955347, 0.7765309329025388),
        (1_000_000.0, 2192.34976632297, 0.999744532512407),
    ];

    /// High-precision reference table for `nu = 16.0` computed in 150-digit
    /// arithmetic.
    const REF_NU_16: &[(f64, f64, f64)] = &[
        (0.0, 0.0, 0.0),
        (1e-6, 9.999999852941176e-7, 2.9411764705882328e-8),
        (1.0, 0.9853001187610807, 0.029387772614288304),
        (50.0, 26.266248753939834, 0.7208581277024236),
        (255.0, 51.08986365834975, 0.9372664661618958),
        (1000.0, 73.26262190957931, 0.9836279948594241),
        (1_000_000.0, 187.11277561963934, 0.9999835001278752),
    ];

    fn unit_vec_from_seed(seed: u64) -> [f32; PSDA_EMBED_DIM] {
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut raw = [0.0f64; PSDA_EMBED_DIM];
        let mut norm_sq = 0.0f64;
        for slot in &mut raw {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let u = ((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
            let centered = 2.0 * u - 1.0;
            *slot = centered;
            norm_sq += centered * centered;
        }
        let inv = 1.0 / norm_sq.sqrt();
        let mut out = [0.0f32; PSDA_EMBED_DIM];
        for (o, r) in out.iter_mut().zip(raw.iter()) {
            *o = (*r * inv) as f32;
        }
        out
    }

    fn mix_unit(
        a: &[f32; PSDA_EMBED_DIM],
        b: &[f32; PSDA_EMBED_DIM],
        alpha: f64,
    ) -> [f32; PSDA_EMBED_DIM] {
        let mut raw = [0.0f64; PSDA_EMBED_DIM];
        let mut norm_sq = 0.0f64;
        for ((dst, &va), &vb) in raw.iter_mut().zip(a.iter()).zip(b.iter()) {
            let v = alpha * f64::from(va) + (1.0 - alpha) * f64::from(vb);
            *dst = v;
            norm_sq += v * v;
        }
        let inv = 1.0 / norm_sq.sqrt();
        let mut out = [0.0f32; PSDA_EMBED_DIM];
        for (dst, &val) in out.iter_mut().zip(raw.iter()) {
            *dst = (val * inv) as f32;
        }
        out
    }

    fn dot_unit(a: &[f32; PSDA_EMBED_DIM], b: &[f32; PSDA_EMBED_DIM]) -> f64 {
        a.iter()
            .zip(b.iter())
            .map(|(&x, &y)| f64::from(x) * f64::from(y))
            .sum()
    }

    #[test]
    fn olver_s511_and_general_nu_match_reference_precision_and_reject_invalid_nu() {
        let s511 = OlverTable::s511();
        let built_255 = OlverTable::for_nu(255.0).expect("nu = 255.0 must succeed");
        assert_eq!(s511.nu(), 255.0);
        assert_eq!(built_255.nu(), 255.0);
        assert!(
            (s511.log_c0() - built_255.log_c0()).abs() / s511.log_c0() <= 1e-15,
            "log_c0 mismatch: {} vs {}",
            s511.log_c0(),
            built_255.log_c0()
        );

        for &k in &[0.0, 1e-10, 1e-3, 1.0, 25.0, 255.0, 1000.0, 1e6] {
            let v_const = s511.delta_log_bar_c(k);
            let v_built = built_255.delta_log_bar_c(k);
            let rel = if v_const == 0.0 {
                (v_const - v_built).abs()
            } else {
                (v_const - v_built).abs() / v_const.abs()
            };
            assert!(
                rel <= 1e-15,
                "k={k}: s511={v_const} built={v_built} rel={rel}"
            );
        }

        for &(k, ref_delta, _) in REF_NU_255 {
            let got = s511.delta_log_bar_c(k);
            let rel = if ref_delta == 0.0 {
                got.abs()
            } else {
                (got - ref_delta).abs() / ref_delta.abs()
            };
            assert!(
                rel <= 1e-15,
                "nu=255 k={k}: got={got:.17e} ref={ref_delta:.17e} rel={rel:.3e}"
            );
        }

        let built_16 = OlverTable::for_nu(16.0).expect("nu = 16.0 must succeed");
        for &(k, ref_delta, _) in REF_NU_16 {
            let got = built_16.delta_log_bar_c(k);
            let rel = if ref_delta == 0.0 {
                got.abs()
            } else {
                (got - ref_delta).abs() / ref_delta.abs()
            };
            assert!(
                rel <= 1e-9,
                "nu=16 k={k}: got={got:.17e} ref={ref_delta:.17e} rel={rel:.3e}"
            );
        }

        assert!(OlverTable::for_nu(15.99).is_none());
        assert!(OlverTable::for_nu(f64::NAN).is_none());
        assert!(OlverTable::for_nu(f64::INFINITY).is_none());
        assert!(OlverTable::for_nu(f64::NEG_INFINITY).is_none());
    }

    #[test]
    fn bessel_ratio_a_and_sra_newton_inversion_round_trip() {
        let s511 = OlverTable::s511();
        assert_eq!(s511.bessel_ratio_a(0.0), 0.0);
        assert_eq!(s511.bessel_ratio_a(-5.0), 0.0);
        assert!(s511.bessel_ratio_a(f64::NAN).is_nan());
        assert!(s511.bessel_ratio_a(f64::INFINITY).is_nan());

        for &(k, _, ref_a) in REF_NU_255 {
            let got = s511.bessel_ratio_a(k);
            let abs_err = (got - ref_a).abs();
            assert!(
                abs_err <= 1e-15,
                "nu=255 A({k}): got={got:.17e} ref={ref_a:.17e} err={abs_err:.3e}"
            );
        }

        // Verify analytic derivative identity: A_d(k) = -d/dk (delta_log_bar_c(k) - k).
        for &k in &[1.0, 25.0, 255.0, 1000.0] {
            let h = k * 1e-6;
            let f_plus = s511.delta_log_bar_c(k + h) - (k + h);
            let f_minus = s511.delta_log_bar_c(k - h) - (k - h);
            let fd = -(f_plus - f_minus) / (2.0 * h);
            let analytic = s511.bessel_ratio_a(k);
            assert!(
                (analytic - fd).abs() <= 1e-8,
                "fd mismatch at k={k}: analytic={analytic} fd={fd}"
            );
        }

        let built_16 = OlverTable::for_nu(16.0).expect("nu = 16.0");
        for &(k, _, ref_a) in REF_NU_16 {
            let got = built_16.bessel_ratio_a(k);
            let abs_err = (got - ref_a).abs();
            assert!(
                abs_err <= 1e-9,
                "nu=16 A({k}): got={got:.17e} ref={ref_a:.17e} err={abs_err:.3e}"
            );
        }

        assert_eq!(s511.invert_bessel_ratio(0.0), Some(0.0));
        assert!(s511.invert_bessel_ratio(-1e-6).is_none());
        assert!(s511.invert_bessel_ratio(1.0).is_none());
        assert!(s511.invert_bessel_ratio(1.5).is_none());
        assert!(s511.invert_bessel_ratio(f64::NAN).is_none());

        for table in [&s511, &built_16] {
            for &r_bar in &[1e-4, 0.05, 0.25, 0.5, 0.9, 0.9999] {
                let k = table
                    .invert_bessel_ratio(r_bar)
                    .expect("valid r_bar must invert");
                let err = (table.bessel_ratio_a(k) - r_bar).abs();
                assert!(
                    err <= 1e-14,
                    "nu={} r_bar={r_bar} k={k} err={err:.3e}",
                    table.nu()
                );
            }
        }
    }

    #[test]
    fn psda_edge_guards_zero_quality_clamped_cosine_and_hypot_overflow() {
        let s511 = OlverTable::s511();
        let huge = s511.delta_log_bar_c(1e200);
        assert!(huge.is_finite() && huge > 0.0, "huge delta={huge}");
        assert!(s511.delta_log_bar_c(f64::NAN).is_nan());
        assert!(s511.delta_log_bar_c(f64::INFINITY).is_nan());
        assert_eq!(s511.delta_log_bar_c(-10.0), 0.0);

        let params_iso = PsdaModelParams::default_s511_shadow();
        let mut params_prior = PsdaModelParams::default_s511_shadow();
        params_prior.prior_b = 40.0;
        params_prior.prior_mu0 = Some(unit_vec_from_seed(1));
        params_prior.delta_log_bar_c_b = s511.delta_log_bar_c(40.0);

        let empty_mode = PsdaModeStat::inactive();
        assert_eq!(
            psda_mode_llr_from_cosine(&params_iso, &empty_mode, 0.0, 0.0, 0.0, 0.0, 0.5),
            Some(0.0)
        );
        assert_eq!(
            psda_mode_llr_from_cosine(
                &params_prior,
                &empty_mode,
                0.0,
                params_prior.prior_b,
                params_prior.delta_log_bar_c_b,
                0.0,
                0.5,
            ),
            Some(0.0)
        );

        let active_mode = PsdaModeStat {
            unit_dir: unit_vec_from_seed(2),
            r_e: 350.0,
            delta_log_bar_c_re: s511.delta_log_bar_c(350.0),
            log_weight: 0.0,
            scan_count: 3,
            active: true,
        };
        let r_p = 200.0;
        let d_rp = s511.delta_log_bar_c(r_p);
        let llr_over =
            psda_mode_llr_from_cosine(&params_iso, &active_mode, r_p, r_p, d_rp, 0.0, 1.0 + 1e-4)
                .expect("overshoot +1 must clamp");
        let llr_exact_one =
            psda_mode_llr_from_cosine(&params_iso, &active_mode, r_p, r_p, d_rp, 0.0, 1.0)
                .expect("exact +1");
        assert!(llr_over.is_finite());
        assert_eq!(llr_over, llr_exact_one);

        let llr_under =
            psda_mode_llr_from_cosine(&params_iso, &active_mode, r_p, r_p, d_rp, 0.0, -1.0 - 1e-4)
                .expect("overshoot -1 must clamp");
        let llr_exact_neg_one =
            psda_mode_llr_from_cosine(&params_iso, &active_mode, r_p, r_p, d_rp, 0.0, -1.0)
                .expect("exact -1");
        assert!(llr_under.is_finite());
        assert_eq!(llr_under, llr_exact_neg_one);

        // Overshoot probe_mu0_dot_sp clamps cleanly to [-r_p, r_p].
        let rp_prior = (params_prior.prior_b + r_p).abs();
        let d_rp_prior = s511.delta_log_bar_c(rp_prior);
        let llr_dot_clamp = psda_mode_llr_from_cosine(
            &params_prior,
            &active_mode,
            r_p,
            rp_prior,
            d_rp_prior,
            10.0 * r_p,
            0.7,
        )
        .expect("overshoot mu0_dot_sp must clamp");
        let llr_dot_exact = psda_mode_llr_from_cosine(
            &params_prior,
            &active_mode,
            r_p,
            rp_prior,
            d_rp_prior,
            r_p,
            0.7,
        )
        .expect("exact mu0_dot_sp");
        assert!(llr_dot_clamp.is_finite());
        assert_eq!(llr_dot_clamp, llr_dot_exact);

        // Non-finite or negative norms fail closed to None.
        let mut neg_mode = active_mode.clone();
        neg_mode.r_e = -1.0;
        assert!(
            psda_mode_llr_from_cosine(&params_iso, &neg_mode, r_p, r_p, d_rp, 0.0, 0.5).is_none()
        );
        assert!(
            psda_mode_llr_from_cosine(&params_iso, &active_mode, -1.0, r_p, d_rp, 0.0, 0.5)
                .is_none()
        );
        assert!(psda_mode_llr_from_cosine(
            &params_iso,
            &active_mode,
            f64::NAN,
            r_p,
            d_rp,
            0.0,
            0.5
        )
        .is_none());
        let mut bad_prior = params_iso.clone();
        bad_prior.prior_b = -0.1;
        assert!(
            psda_mode_llr_from_cosine(&bad_prior, &active_mode, r_p, r_p, d_rp, 0.0, 0.5).is_none()
        );

        // Cross-check non-zero prior_b branch against direct closed-form equation.
        let mu0 = params_prior.prior_mu0.expect("prior mu0");
        let e_vec = unit_vec_from_seed(33);
        let t_vec = unit_vec_from_seed(34);
        let w_e = 180.0;
        let w_p = 140.0;
        let gal_prior = build_dend_profile_gallery(&params_prior, &[(e_vec, w_e)], 0.25)
            .expect("prior gallery");
        let c_mode = dot_unit(&gal_prior.modes[0].unit_dir, &t_vec);
        let mu0_dot_t = dot_unit(&mu0, &t_vec);
        let llr_api = psda_profile_calibrated_llr_from_cosines(
            &params_prior,
            &gal_prior,
            &[c_mode, 0.0, 0.0, 0.0],
            w_p,
            mu0_dot_t,
        )
        .expect("prior profile llr");
        // Direct computation from raw 512-D vectors: p_e = b*mu0 + w_e*e, p_p = b*mu0 + w_p*t, p_ep = p_e + w_p*t.
        let mut p_e_vec = [0.0f64; PSDA_EMBED_DIM];
        let mut p_p_vec = [0.0f64; PSDA_EMBED_DIM];
        let mut p_ep_vec = [0.0f64; PSDA_EMBED_DIM];
        for i in 0..PSDA_EMBED_DIM {
            let bm = params_prior.prior_b * f64::from(mu0[i]);
            let se = w_e * f64::from(e_vec[i]);
            let sp = w_p * f64::from(t_vec[i]);
            p_e_vec[i] = bm + se;
            p_p_vec[i] = bm + sp;
            p_ep_vec[i] = bm + se + sp;
        }
        let re = norm_f64_512(&p_e_vec);
        let rp = norm_f64_512(&p_p_vec);
        let rep = norm_f64_512(&p_ep_vec);
        let direct = ((rep - re) - (rp - params_prior.prior_b))
            + (s511.delta_log_bar_c(re) + s511.delta_log_bar_c(rp)
                - s511.delta_log_bar_c(rep)
                - s511.delta_log_bar_c(params_prior.prior_b));
        assert!(
            (llr_api - direct).abs() < 1e-5,
            "prior_b mismatch: api={llr_api} direct={direct}"
        );
    }

    #[test]
    fn quality_concentration_map_centers_none_ofiq_and_fails_closed_on_bad_pre_norm() {
        let map = QualityConcentrationMap::default_shadow();
        for bad_norm in [
            None,
            Some(0.0),
            Some(1e-7),
            Some(-1.0),
            Some(f32::NAN),
            Some(f32::INFINITY),
            Some(f32::NEG_INFINITY),
        ] {
            let cov = ProbeQualityCovariates {
                pre_norm: bad_norm,
                ofiq_sharpness: Some(0.9),
                arcface_pose_utility: Some(0.99),
                ofiq_illumination: Some(0.9),
            };
            assert_eq!(map.concentration(&cov), 0.0, "bad_norm={bad_norm:?}");
        }

        // Invalid map configs fail closed to 0.0.
        let mut bad_map = map;
        bad_map.a_q = 0.0;
        assert_eq!(
            bad_map.concentration(&ProbeQualityCovariates {
                pre_norm: Some(18.0),
                ..ProbeQualityCovariates::default()
            }),
            0.0
        );

        // Verify probe_w = 0.0 drives profile calibrated LLR to exact calib_beta (0.0 when beta == 0).
        let mut params = PsdaModelParams::default_s511_shadow();
        let gallery = build_dend_profile_gallery(
            &params,
            &[
                (unit_vec_from_seed(11), 250.0),
                (unit_vec_from_seed(11), 250.0),
            ],
            0.25,
        )
        .expect("single-mode gallery");
        assert_eq!(
            psda_profile_calibrated_llr_from_cosines(
                &params,
                &gallery,
                &[0.9, 0.0, 0.0, 0.0],
                0.0,
                0.0
            ),
            Some(0.0)
        );
        params.calib_beta = -1.25;
        assert_eq!(
            psda_profile_calibrated_llr_from_cosines(
                &params,
                &gallery,
                &[0.9, 0.0, 0.0, 0.0],
                0.0,
                0.0
            ),
            Some(-1.25)
        );

        // None OFIQ covariates equal nominal reference baselines bit-identically.
        let cov_none = ProbeQualityCovariates {
            pre_norm: Some(18.0),
            ofiq_sharpness: None,
            arcface_pose_utility: None,
            ofiq_illumination: None,
        };
        let cov_ref = ProbeQualityCovariates {
            pre_norm: Some(18.0),
            ofiq_sharpness: Some(map.ref_sharpness as f32),
            arcface_pose_utility: Some(map.ref_pose as f32),
            ofiq_illumination: Some(map.ref_illum as f32),
        };
        let w_none = map.concentration(&cov_none);
        let w_ref = map.concentration(&cov_ref);
        assert_eq!(w_none.to_bits(), w_ref.to_bits());
        assert!(w_none > map.w_min && w_none < map.w_max);

        // Non-finite OFIQ covariates contribute exact 0.0 delta.
        let cov_nan_ofiq = ProbeQualityCovariates {
            pre_norm: Some(18.0),
            ofiq_sharpness: Some(f32::NAN),
            arcface_pose_utility: Some(f32::INFINITY),
            ofiq_illumination: Some(f32::NEG_INFINITY),
        };
        assert_eq!(map.concentration(&cov_nan_ofiq).to_bits(), w_none.to_bits());

        // Monotonicity in pre_norm and above-reference OFIQ.
        let w_low_norm = map.concentration(&ProbeQualityCovariates {
            pre_norm: Some(12.0),
            ..cov_none
        });
        let w_high_norm = map.concentration(&ProbeQualityCovariates {
            pre_norm: Some(24.0),
            ..cov_none
        });
        assert!(
            map.w_min < w_low_norm
                && w_low_norm < w_none
                && w_none < w_high_norm
                && w_high_norm < map.w_max
        );

        let w_high_ofiq = map.concentration(&ProbeQualityCovariates {
            pre_norm: Some(18.0),
            ofiq_sharpness: Some(0.9),
            arcface_pose_utility: Some(1.0),
            ofiq_illumination: Some(0.95),
        });
        assert!(w_high_ofiq > w_none && w_high_ofiq < map.w_max);
    }

    #[test]
    fn dend_gallery_preserves_unnormalized_re_and_so512_invariance() {
        let params = PsdaModelParams::default_s511_shadow();
        let base_a = unit_vec_from_seed(101);
        let base_b = unit_vec_from_seed(202);
        let jitter1 = unit_vec_from_seed(303);
        let jitter2 = unit_vec_from_seed(404);

        let a1 = mix_unit(&base_a, &jitter1, 0.96);
        let a2 = mix_unit(&base_a, &jitter2, 0.96);
        let a3 = mix_unit(&base_a, &jitter1, 0.94);
        let b1 = mix_unit(&base_b, &jitter1, 0.96);
        let b2 = mix_unit(&base_b, &jitter2, 0.96);
        let b3 = mix_unit(&base_b, &jitter1, 0.94);

        let scans = [
            (a1, 200.0),
            (a2, 200.0),
            (a3, 200.0),
            (b1, 200.0),
            (b2, 200.0),
            (b3, 200.0),
        ];
        let gallery =
            build_dend_profile_gallery(&params, &scans, 0.25).expect("2-mode gallery must succeed");
        assert_eq!(gallery.active_modes, 2);
        assert!(gallery.modes[0].active && gallery.modes[1].active);
        assert!(!gallery.modes[2].active && !gallery.modes[3].active);
        assert_eq!(gallery.modes[0].scan_count, 3);
        assert_eq!(gallery.modes[1].scan_count, 3);

        // Coherent scans yield strictly larger unnormalized R_e than dispersed scans of equal count.
        let coherent_gal =
            build_dend_profile_gallery(&params, &[(a1, 200.0), (a2, 200.0), (a3, 200.0)], 0.9)
                .expect("coherent gallery");
        let dispersed_gal =
            build_dend_profile_gallery(&params, &[(a1, 200.0), (b1, 200.0), (jitter1, 200.0)], 1.9)
                .expect("dispersed gallery");
        assert!(
            coherent_gal.modes[0].r_e > dispersed_gal.modes[0].r_e + 50.0,
            "coherent r_e={} vs dispersed r_e={}",
            coherent_gal.modes[0].r_e,
            dispersed_gal.modes[0].r_e
        );

        // Reject malformed DEND inputs.
        assert!(build_dend_profile_gallery(&params, &[], 0.25).is_none());
        assert!(build_dend_profile_gallery(&params, &[(a1, -1.0)], 0.25).is_none());
        assert!(build_dend_profile_gallery(&params, &[(a1, 200.0)], -0.1).is_none());
        assert!(
            build_dend_profile_gallery(&params, &[([0.0; PSDA_EMBED_DIM], 200.0)], 0.25).is_none()
        );

        // Matching probe scores strictly higher than orthogonal and antipodal probes.
        let probe_match = mix_unit(&base_b, &jitter2, 0.95);
        let probe_orth = unit_vec_from_seed(999);
        let mut probe_anti = [0.0f32; PSDA_EMBED_DIM];
        for (dst, &src) in probe_anti.iter_mut().zip(gallery.modes[0].unit_dir.iter()) {
            *dst = -src;
        }
        let score_for = |gal: &PsdaProfileGallery, probe: &[f32; PSDA_EMBED_DIM]| {
            let mut cosines = [0.0f64; PSDA_MAX_MODES];
            for (dst, mode) in cosines.iter_mut().zip(gal.modes.iter()) {
                *dst = dot_unit(&mode.unit_dir, probe);
            }
            psda_profile_calibrated_llr_from_cosines(&params, gal, &cosines, 250.0, 0.0)
                .expect("profile llr")
        };
        let llr_match = score_for(&gallery, &probe_match);
        let llr_orth = score_for(&gallery, &probe_orth);
        let llr_anti = score_for(&gallery, &probe_anti);
        assert!(llr_match > llr_orth && llr_orth > llr_anti);

        // Account aggregation checks.
        let acc_mix = psda_account_llr(&[llr_match, llr_orth], false).expect("mix");
        let acc_max = psda_account_llr(&[llr_match, llr_orth], true).expect("max");
        assert!(acc_mix >= acc_max - 1e-12 && acc_mix <= llr_match + 1e-12);
        assert_eq!(psda_account_llr(&[llr_match], false), Some(llr_match));
        assert_eq!(psda_account_llr(&[llr_match], true), Some(llr_match));
        assert!(psda_account_llr(&[], false).is_none());
        assert!(psda_account_llr(&[f64::NAN], false).is_none());

        // SO(512) orthogonal invariance via IsometricCalibration::GeodesicTransportV1.
        let u1 = unit_vec_from_seed(500);
        let raw_u2 = unit_vec_from_seed(501);
        let proj = dot_unit(&u1, &raw_u2);
        let mut u2_f64 = [0.0f64; PSDA_EMBED_DIM];
        let mut u2_norm_sq = 0.0f64;
        for ((dst, &r2), &v1) in u2_f64.iter_mut().zip(raw_u2.iter()).zip(u1.iter()) {
            let v = f64::from(r2) - proj * f64::from(v1);
            *dst = v;
            u2_norm_sq += v * v;
        }
        let u2_inv = 1.0 / u2_norm_sq.sqrt();
        let u2: Vec<f32> = u2_f64.iter().map(|&v| (v * u2_inv) as f32).collect();
        let theta = 0.7_f64;
        let cal = IsometricCalibration::GeodesicTransportV1 {
            u1: u1.to_vec(),
            u2,
            cos_theta: theta.cos() as f32,
            sin_theta: theta.sin() as f32,
            theta_rad: theta as f32,
            fitted_pairs: 5,
        };
        assert!(cal.is_valid(PSDA_EMBED_DIM));
        let rot = |v: &[f32; PSDA_EMBED_DIM]| -> [f32; PSDA_EMBED_DIM] {
            let out = cal.apply(v).expect("apply valid SO(512)");
            let mut arr = [0.0f32; PSDA_EMBED_DIM];
            arr.copy_from_slice(&out);
            arr
        };
        let rot_scans: Vec<([f32; PSDA_EMBED_DIM], f64)> =
            scans.iter().map(|(v, w)| (rot(v), *w)).collect();
        let rot_gallery =
            build_dend_profile_gallery(&params, &rot_scans, 0.25).expect("rotated gallery");
        let rot_probe = rot(&probe_match);
        let llr_rot = score_for(&rot_gallery, &rot_probe);
        assert!(
            (llr_rot - llr_match).abs() < 1e-5,
            "SO(512) invariance violated: orig={llr_match} rot={llr_rot}"
        );

        // Zeroize wipes PsdaModeStat and PsdaProfileGallery cleanly.
        let mut mode_copy = gallery.modes[0].clone();
        mode_copy.zeroize();
        assert!(mode_copy.unit_dir.iter().all(|&v| v == 0.0));
        assert_eq!(mode_copy.r_e, 0.0);
        assert_eq!(mode_copy.delta_log_bar_c_re, 0.0);
        assert_eq!(mode_copy.log_weight, 0.0);
        assert_eq!(mode_copy.scan_count, 0);
        assert!(!mode_copy.active);

        let mut gal_copy = gallery.clone();
        gal_copy.zeroize();
        assert_eq!(gal_copy.active_modes, 0);
        assert!(gal_copy.modes.iter().all(|m| !m.active && m.r_e == 0.0));
    }

    #[test]
    fn fit_psda_em_recovers_synthetic_vmf_parameters_deterministically() {
        let olver = OlverTable::s511();
        let mu0_true = unit_vec_from_seed(777);
        let mut owned: Vec<Vec<[f32; PSDA_EMBED_DIM]>> = Vec::with_capacity(20);
        for s in 0..20u64 {
            let subj_noise = unit_vec_from_seed(1000 + s * 17);
            let z_s = mix_unit(&mu0_true, &subj_noise, 0.55);
            let mut scans = Vec::with_capacity(6);
            for k in 0..6u64 {
                let scan_noise = unit_vec_from_seed(5000 + s * 100 + k);
                scans.push(mix_unit(&z_s, &scan_noise, 0.80));
            }
            owned.push(scans);
        }
        let slices: Vec<&[[f32; PSDA_EMBED_DIM]]> = owned.iter().map(Vec::as_slice).collect();

        let (b1, mu1, w1) = fit_psda_em(&slices, olver.clone(), 50, 1e-7).expect("EM 1");
        let (b2, mu2, w2) = fit_psda_em(&slices, olver.clone(), 50, 1e-7).expect("EM 2");
        assert_eq!(b1.to_bits(), b2.to_bits());
        assert_eq!(w1.to_bits(), w2.to_bits());
        assert_eq!(mu1, mu2);
        assert!(b1.is_finite() && b1 > 0.0);
        assert!(w1.is_finite() && w1 > b1);
        let mu_norm = dot_unit(&mu1, &mu1).sqrt();
        assert!((mu_norm - 1.0).abs() < 1e-5, "mu_norm={mu_norm}");
        assert!(dot_unit(&mu1, &mu0_true) > 0.6);

        // Reject empty and single-scan-only inputs.
        assert!(fit_psda_em(&[], olver.clone(), 20, 1e-6).is_none());
        let single_a = [unit_vec_from_seed(1)];
        let single_b = [unit_vec_from_seed(2)];
        let singles: [&[[f32; PSDA_EMBED_DIM]]; 2] = [&single_a, &single_b];
        assert!(fit_psda_em(&singles, olver, 20, 1e-6).is_none());
    }
}

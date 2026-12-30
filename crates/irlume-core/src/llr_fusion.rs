// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Calibrated correlated LLR fusion, missingness-as-policy PAD quorum, and
//! 3-class Bayes Soft-Min Veto (`Track 3.2`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! and zero `subtle` coupling (`ADR-0049`).

/// Number of multi-physics and neural PAD cues in the Track 3.2 fusion vector.
pub const PAD_CUE_COUNT: usize = 5;

/// Bitmask covering all `PAD_CUE_COUNT` valid cue bits (`0b11111 = 31`).
const ALL_CUES_MASK: u8 = (1u8 << PAD_CUE_COUNT) - 1;

/// Endpoint probability clamp for [`BetaCalibrator`] (`[1e-6, 1 - 1e-6]`).
const BETA_PROB_EPS: f64 = 1e-6;

/// Tolerance for symmetry and unit-diagonal checks on empirical correlation matrices.
const CORR_TOL: f64 = 1e-6;

/// Strict tolerance for symmetry and unit-diagonal checks on validated shrunk matrices.
const SHRUNK_CORR_TOL: f64 = 1e-9;

/// Maximum permitted off-diagonal entry in a validated shrunk correlation matrix.
const SHRUNK_OFF_DIAG_MAX: f64 = 1.0 - 1e-6;

/// Minimum diagonal Cholesky pivot required for strict positive definiteness.
const SPD_PIVOT_FLOOR: f64 = 1e-12;

/// Small non-negativity slack tolerated on Cholesky face solves before clamping to `0.0`.
const NNLS_PRIMAL_TOL: f64 = -1e-12;

/// Physical and neural PAD cue slot index in `[0, PAD_CUE_COUNT)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadCueKind {
    /// Active NIR lock-in radiometry residual (Phase 2).
    Radiometry = 0,
    /// Near-field 3D-mesh photometric stereo relief (Phase 2).
    Photometry = 1,
    /// RGB+IR projective stereo depth residual (Phase 2).
    Stereo = 2,
    /// Infrared passive PAD classifier (`flir.onnx`).
    FlirIrPad = 3,
    /// RGB passive PAD classifier (`liveness_vit.onnx`) or moire cue.
    RgbVitOrMoire = 4,
}

impl PadCueKind {
    /// Zero-based array index in `[0, PAD_CUE_COUNT)`.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Single-bit mask `(1u8 << self.index())` for cue bitsets.
    #[must_use]
    pub const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }
}

/// Reason a PAD cue observation is absent, distinguishing MCAR from MNAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CueAbsenceReason {
    /// Static device capability (e.g. RGB-only laptop): MCAR.
    StaticHardwareAbsent,
    /// Benign geometric/baseline abstention without tamper indicators.
    BenignAbstain,
    /// Runtime saturation, washout, emitter block, non-finite cue, or capture fault: MNAR.
    RuntimeCaptureAnomaly,
}

/// Single PAD cue observation: either a finite calibrated LLR/score or an absence reason.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CueObservation {
    /// Observed finite cue value (calibrated marginal LLR or `p_live` prior to calibration).
    Observed(f64),
    /// Absent cue with explicit MCAR/MNAR provenance.
    Absent(CueAbsenceReason),
}

/// Converts a production spoof probability `p_fake in [0.0, 1.0]` into a
/// bona fide probability `p_live = 1.0 - p_fake`.
///
/// Rejects non-finite or out-of-range inputs as
/// [`CueObservation::Absent`]`(`[`CueAbsenceReason::RuntimeCaptureAnomaly`]`)`.
#[must_use]
pub fn p_live_from_p_fake(p_fake: f64) -> CueObservation {
    if !p_fake.is_finite() || !(0.0..=1.0).contains(&p_fake) {
        return CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly);
    }
    CueObservation::Observed(1.0 - p_fake)
}

/// Validated Beta calibrator `g(u; a, b, c) = c + a*ln(u) - b*ln(1-u)` for `p_live in [0, 1]`.
///
/// Callers mapping `Assessment.{rgb_pad, ir_pad}` MUST first invert
/// `p_live = 1.0 - p_fake` via [`p_live_from_p_fake`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BetaCalibrator {
    a: f64,
    b: f64,
    c: f64,
}

impl BetaCalibrator {
    /// Constructs a validated Beta calibrator.
    ///
    /// Returns `None` unless `a`, `b`, `c` are finite, `a >= 0.0`, `b >= 0.0`,
    /// and `a + b` is finite and strictly positive.
    #[must_use]
    pub fn new(a: f64, b: f64, c: f64) -> Option<Self> {
        if !a.is_finite() || !b.is_finite() || !c.is_finite() || a < 0.0 || b < 0.0 {
            return None;
        }
        let ab = a + b;
        if !ab.is_finite() || ab <= 0.0 {
            return None;
        }
        Some(Self { a, b, c })
    }

    /// Returns the `a` coefficient on `ln(u)`.
    #[must_use]
    pub const fn a(&self) -> f64 {
        self.a
    }

    /// Returns the `b` coefficient on `-ln(1 - u)`.
    #[must_use]
    pub const fn b(&self) -> f64 {
        self.b
    }

    /// Returns the intercept `c`.
    #[must_use]
    pub const fn c(&self) -> f64 {
        self.c
    }

    /// Evaluates the calibrated marginal LLR for `p_live`.
    ///
    /// Returns `None` if `!p_live.is_finite()` or if the evaluated LLR overflows;
    /// clamps finite `p_live` to `[1e-6, 1.0 - 1e-6]`.
    #[must_use]
    pub fn evaluate(&self, p_live: f64) -> Option<f64> {
        if !p_live.is_finite() {
            return None;
        }
        let u = p_live.clamp(BETA_PROB_EPS, 1.0 - BETA_PROB_EPS);
        let out = self.c + self.a * u.ln() - self.b * (-u).ln_1p();
        out.is_finite().then_some(out)
    }
}

/// Validated affine logistic calibrator `slope * raw + intercept` (`slope > 0.0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AffineCalibrator {
    slope: f64,
    intercept: f64,
}

impl AffineCalibrator {
    /// Constructs a validated affine calibrator.
    ///
    /// Returns `None` unless `slope` and `intercept` are finite and `slope > 0.0`.
    #[must_use]
    pub fn new(slope: f64, intercept: f64) -> Option<Self> {
        if !slope.is_finite() || !intercept.is_finite() || slope <= 0.0 {
            return None;
        }
        Some(Self { slope, intercept })
    }

    /// Returns the positive slope parameter.
    #[must_use]
    pub const fn slope(&self) -> f64 {
        self.slope
    }

    /// Returns the intercept parameter.
    #[must_use]
    pub const fn intercept(&self) -> f64 {
        self.intercept
    }

    /// Evaluates `slope * raw + intercept`, returning `None` if `raw` or the
    /// result is non-finite.
    #[must_use]
    pub fn evaluate(&self, raw: f64) -> Option<f64> {
        if !raw.is_finite() {
            return None;
        }
        let out = self.slope * raw + self.intercept;
        out.is_finite().then_some(out)
    }
}

/// Proper scoring rule audit report (`C_llr = C_llr_min + C_llr_cal`, Brier, DCF).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibrationAuditMetrics {
    /// Total log-likelihood-ratio cost in bits (`>= c_llr_min >= 0.0`).
    pub c_llr: f64,
    /// Minimum achievable `C_llr` under exact PAV isotonic recalibration.
    pub c_llr_min: f64,
    /// Calibration loss `c_llr - c_llr_min >= 0.0`.
    pub c_llr_cal: f64,
    /// Class-balanced Brier score under equal prior in `[0.0, 1.0]`.
    pub brier: f64,
    /// Minimum normalized Detection Cost Function at `dcf_prior`.
    pub min_dcf: f64,
    /// Actual normalized Detection Cost Function at Bayes threshold `ln((1 - pi) / pi)`.
    pub act_dcf: f64,
    /// Number of target trials evaluated.
    pub n_target: usize,
    /// Number of nontarget trials evaluated.
    pub n_nontarget: usize,
}

/// Normalizes `-0.0` to `+0.0` so tie comparisons treat signed zeros identically.
#[inline]
fn normalize_zero(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x
    }
}

/// Overflow-safe logistic sigmoid `1 / (1 + exp(-x))`.
#[inline]
fn sigmoid(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let ex = x.exp();
        ex / (1.0 + ex)
    }
}

/// Overflow-safe `log2(1 + exp(x))` in bits.
#[inline]
fn softplus_log2(x: f64) -> f64 {
    let nat = if x > 0.0 {
        x + (-x).exp().ln_1p()
    } else {
        x.exp().ln_1p()
    };
    nat / std::f64::consts::LN_2
}

/// Computes exact PAV-decomposed `C_llr`, `C_llr_min`, `C_llr_cal`, balanced
/// Brier score, and normalized `min_dcf`/`act_dcf` at effective prior `dcf_prior`.
///
/// Returns `None` if either slice is empty, any score is non-finite, or
/// `dcf_prior` is not finite in `(0.0, 1.0)`.
#[must_use]
pub fn evaluate_proper_scoring_rules(
    target_llrs: &[f64],
    nontarget_llrs: &[f64],
    dcf_prior: f64,
) -> Option<CalibrationAuditMetrics> {
    if target_llrs.is_empty()
        || nontarget_llrs.is_empty()
        || !dcf_prior.is_finite()
        || dcf_prior <= 0.0
        || dcf_prior >= 1.0
    {
        return None;
    }

    let n_target = target_llrs.len();
    let n_nontarget = nontarget_llrs.len();
    let n1 = n_target as f64;
    let n0 = n_nontarget as f64;

    let mut samples: Vec<(f64, bool)> = Vec::with_capacity(n_target + n_nontarget);
    let mut tar_cllr_sum = 0.0f64;
    let mut tar_brier_sum = 0.0f64;
    for &ell in target_llrs {
        if !ell.is_finite() {
            return None;
        }
        tar_cllr_sum += softplus_log2(-ell);
        let err = sigmoid(-ell);
        tar_brier_sum += err * err;
        samples.push((normalize_zero(ell), true));
    }

    let mut non_cllr_sum = 0.0f64;
    let mut non_brier_sum = 0.0f64;
    for &ell in nontarget_llrs {
        if !ell.is_finite() {
            return None;
        }
        non_cllr_sum += softplus_log2(ell);
        let err = sigmoid(ell);
        non_brier_sum += err * err;
        samples.push((normalize_zero(ell), false));
    }

    let c_llr = 0.5 * (tar_cllr_sum / n1 + non_cllr_sum / n0);
    let brier = 0.5 * (tar_brier_sum / n1 + non_brier_sum / n0);

    // Sort ascending and collapse identical scores into single tie blocks so
    // any monotonic mapping assigns identical calibrated LLRs to tied scores.
    samples.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut groups: Vec<(usize, usize)> = Vec::with_capacity(samples.len());
    let mut idx = 0usize;
    while idx < samples.len() {
        let score = samples[idx].0;
        let mut g_n1 = 0usize;
        let mut g_n0 = 0usize;
        while idx < samples.len() && samples[idx].0 == score {
            if samples[idx].1 {
                g_n1 += 1;
            } else {
                g_n0 += 1;
            }
            idx += 1;
        }
        groups.push((g_n1, g_n0));
    }

    // Normalized DCF at effective prior `dcf_prior` (strict `llr > theta` accept).
    let norm_denom = dcf_prior.min(1.0 - dcf_prior);
    let theta_bayes = ((1.0 - dcf_prior) / dcf_prior).ln();
    let act_misses = target_llrs.iter().filter(|&&s| s <= theta_bayes).count();
    let act_fas = nontarget_llrs.iter().filter(|&&s| s > theta_bayes).count();
    let act_dcf = (dcf_prior * (act_misses as f64 / n1)
        + (1.0 - dcf_prior) * (act_fas as f64 / n0))
        / norm_denom;

    let mut min_dcf = (1.0 - dcf_prior) / norm_denom;
    let mut rejected_n1 = 0usize;
    let mut rejected_n0 = 0usize;
    for &(g_n1, g_n0) in &groups {
        rejected_n1 += g_n1;
        rejected_n0 += g_n0;
        let p_miss = rejected_n1 as f64 / n1;
        let p_fa = (n_nontarget - rejected_n0) as f64 / n0;
        let dcf = (dcf_prior * p_miss + (1.0 - dcf_prior) * p_fa) / norm_denom;
        if dcf < min_dcf {
            min_dcf = dcf;
        }
    }

    // Exact integer-count Pool Adjacent Violators (PAV) isotonic regression.
    // Adjacent blocks violate monotonicity iff a1/(a1+a0) > b1/(b1+b0),
    // which is exact cross-multiplication a1 * b0 > b1 * a0 in u128.
    let mut pav_blocks: Vec<(usize, usize)> = Vec::with_capacity(groups.len());
    for &(g_n1, g_n0) in &groups {
        pav_blocks.push((g_n1, g_n0));
        while pav_blocks.len() >= 2 {
            let len = pav_blocks.len();
            let (a1, a0) = pav_blocks[len - 2];
            let (b1, b0) = pav_blocks[len - 1];
            if (a1 as u128) * (b0 as u128) > (b1 as u128) * (a0 as u128) {
                pav_blocks.pop();
                pav_blocks[len - 2] = (a1 + b1, a0 + b0);
            } else {
                break;
            }
        }
    }

    let mut raw_c_llr_min = 0.0f64;
    for (b1, b0) in pav_blocks {
        if b1 > 0 && b0 > 0 {
            let a = b1 as f64 / n1;
            let b = b0 as f64 / n0;
            let opt_ell = (a / b).ln();
            raw_c_llr_min += 0.5 * (a * softplus_log2(-opt_ell) + b * softplus_log2(opt_ell));
        }
    }

    let c_llr_min = raw_c_llr_min.min(c_llr);
    let c_llr_cal = c_llr - c_llr_min;

    if !c_llr.is_finite()
        || !c_llr_min.is_finite()
        || !c_llr_cal.is_finite()
        || !brier.is_finite()
        || !min_dcf.is_finite()
        || !act_dcf.is_finite()
    {
        return None;
    }

    Some(CalibrationAuditMetrics {
        c_llr,
        c_llr_min,
        c_llr_cal,
        brier,
        min_dcf,
        act_dcf,
        n_target,
        n_nontarget,
    })
}

/// Evaluates tandem `(P_miss, P_fa_non, P_fa_spf)` from accepted trial counts.
#[inline]
fn tandem_rates(acc: [usize; 3], totals: [usize; 3]) -> (f64, f64, f64) {
    let p_miss = 1.0 - (acc[0] as f64 / totals[0] as f64);
    let p_fa_non = acc[1] as f64 / totals[1] as f64;
    let p_fa_spf = acc[2] as f64 / totals[2] as f64;
    (p_miss, p_fa_non, p_fa_spf)
}

/// Computes `min_{t in [0, 1]} max(m(t), fa_non(t), fa_spf(t))` along the
/// randomized linear tie-block segment between `(m_lo, fa_non_lo, fa_spf_lo)`
/// and `(m_hi, fa_non_hi, fa_spf_hi)`, interpolating both false-accept rates
/// separately before taking their maximum.
#[inline]
fn interp_tandem_crossing(
    m_lo: f64,
    fa_non_lo: f64,
    fa_spf_lo: f64,
    m_hi: f64,
    fa_non_hi: f64,
    fa_spf_hi: f64,
) -> f64 {
    let eval_at = |t: f64| -> f64 {
        let tc = t.clamp(0.0, 1.0);
        let m = m_lo + tc * (m_hi - m_lo);
        let fn_t = fa_non_lo + tc * (fa_non_hi - fa_non_lo);
        let fs_t = fa_spf_lo + tc * (fa_spf_hi - fa_spf_lo);
        m.max(fn_t).max(fs_t).clamp(0.0, 1.0)
    };
    let mut best = eval_at(0.0).min(eval_at(1.0));
    let denom_non = (m_hi - m_lo) + (fa_non_lo - fa_non_hi);
    if denom_non > 0.0 && denom_non.is_finite() {
        best = best.min(eval_at((fa_non_lo - m_lo) / denom_non));
    }
    let denom_spf = (m_hi - m_lo) + (fa_spf_lo - fa_spf_hi);
    if denom_spf > 0.0 && denom_spf.is_finite() {
        best = best.min(eval_at((fa_spf_lo - m_lo) / denom_spf));
    }
    best
}

/// Exact `O(N log N)` two-pointer sweep finding
/// `min_{tau_outer, tau_inner} max(P_miss, P_fa_non, P_fa_spf)` with linear
/// crossing interpolation along the inner threshold axis.
fn t_eer_directional_sweep(points: &[(f64, f64, usize)], totals: [usize; 3]) -> f64 {
    let mut unique_outer: Vec<f64> = points.iter().map(|&(o, _, _)| o).collect();
    unique_outer.sort_by(f64::total_cmp);
    unique_outer.dedup();

    let mut unique_inner: Vec<f64> = points.iter().map(|&(_, inner, _)| inner).collect();
    unique_inner.sort_by(f64::total_cmp);
    unique_inner.dedup();

    let k_outer = unique_outer.len();
    let m_inner = unique_inner.len();

    let mut outer_buckets: Vec<Vec<(usize, usize)>> = vec![Vec::new(); k_outer];
    let mut inner_buckets: Vec<Vec<(usize, usize)>> = vec![Vec::new(); m_inner];

    for &(outer, inner, cls) in points {
        let o_rank = unique_outer.partition_point(|&v| v < outer);
        let i_rank = unique_inner.partition_point(|&v| v < inner);
        outer_buckets[o_rank].push((i_rank, cls));
        inner_buckets[i_rank].push((o_rank, cls));
    }

    // Invariant: `j_hi in 0..=m_inner` satisfies `m(j_hi) >= f(j_hi)`.
    // `acc_hi` tracks active points with `o_rank >= i` and `i_rank >= j_hi`.
    // When `j_hi > 0`, `bucket_active` tracks active points with `o_rank >= i`
    // and `i_rank == j_hi - 1`.
    let mut j_hi = m_inner;
    let mut acc_hi = [0usize; 3];
    let mut bucket_active = [0usize; 3];
    if j_hi > 0 {
        for &(_o_rank, cls) in &inner_buckets[j_hi - 1] {
            bucket_active[cls] += 1;
        }
    }

    let mut best_eer = 1.0f64;

    for i in 0..=k_outer {
        if i > 0 {
            for &(i_rank, cls) in &outer_buckets[i - 1] {
                if i_rank >= j_hi {
                    acc_hi[cls] = acc_hi[cls].saturating_sub(1);
                } else if j_hi > 0 && i_rank == j_hi - 1 {
                    bucket_active[cls] = bucket_active[cls].saturating_sub(1);
                }
            }
        }

        while j_hi > 0 {
            let acc_lo = [
                acc_hi[0] + bucket_active[0],
                acc_hi[1] + bucket_active[1],
                acc_hi[2] + bucket_active[2],
            ];
            let (m_lo, fa_non_lo, fa_spf_lo) = tandem_rates(acc_lo, totals);
            if m_lo >= fa_non_lo.max(fa_spf_lo) {
                j_hi -= 1;
                acc_hi = acc_lo;
                bucket_active = [0usize; 3];
                if j_hi > 0 {
                    for &(o_rank, cls) in &inner_buckets[j_hi - 1] {
                        if o_rank >= i {
                            bucket_active[cls] += 1;
                        }
                    }
                }
            } else {
                let (m_hi, fa_non_hi, fa_spf_hi) = tandem_rates(acc_hi, totals);
                let cand =
                    interp_tandem_crossing(m_lo, fa_non_lo, fa_spf_lo, m_hi, fa_non_hi, fa_spf_hi);
                if cand < best_eer {
                    best_eer = cand;
                }
                break;
            }
        }

        if j_hi == 0 {
            let (m_hi, fa_non_hi, fa_spf_hi) = tandem_rates(acc_hi, totals);
            let cand = m_hi.max(fa_non_hi).max(fa_spf_hi).clamp(0.0, 1.0);
            if cand < best_eer {
                best_eer = cand;
            }
        }
    }

    best_eer
}

/// Computes parameter-free concurrent tandem Equal Error Rate (`t-EER`,
/// Kinnunen et al., IEEE TPAMI 2024) over paired `(id_score, pad_score)`
/// observations for target bona fide, nontarget bona fide, and spoof trials.
///
/// Evaluates the exact `O(N log N)` two-pointer minimax sweep symmetrically
/// along both axes and returns `None` if any slice is empty or contains a
/// non-finite score.
#[must_use]
pub fn evaluate_t_eer(
    target_bf: &[(f64, f64)],
    nontarget_bf: &[(f64, f64)],
    spoof: &[(f64, f64)],
) -> Option<f64> {
    if target_bf.is_empty() || nontarget_bf.is_empty() || spoof.is_empty() {
        return None;
    }

    let total_len = target_bf.len() + nontarget_bf.len() + spoof.len();
    let mut points_pad_id: Vec<(f64, f64, usize)> = Vec::with_capacity(total_len);
    let mut points_id_pad: Vec<(f64, f64, usize)> = Vec::with_capacity(total_len);

    for (cls, slice) in [(0usize, target_bf), (1usize, nontarget_bf), (2usize, spoof)] {
        for &(id_s, pad_s) in slice {
            if !id_s.is_finite() || !pad_s.is_finite() {
                return None;
            }
            let id_n = normalize_zero(id_s);
            let pad_n = normalize_zero(pad_s);
            points_pad_id.push((pad_n, id_n, cls));
            points_id_pad.push((id_n, pad_n, cls));
        }
    }

    let totals = [target_bf.len(), nontarget_bf.len(), spoof.len()];
    let eer_pad_id = t_eer_directional_sweep(&points_pad_id, totals);
    let eer_id_pad = t_eer_directional_sweep(&points_id_pad, totals);
    let eer = eer_pad_id.min(eer_id_pad).clamp(0.0, 1.0);
    eer.is_finite().then_some(eer)
}

/// Parameters for Stage-2A quality-gated correlated RGB+IR identity LLR fusion.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IdentityFusionParams {
    /// Joint calibration intercept `beta_0`.
    pub beta0: f64,
    /// Baseline correlation-adjusted RGB weight in `[0.0, 1.0]`.
    pub base_alpha_rgb: f64,
    /// Baseline correlation-adjusted IR weight in `[0.0, 1.0]`.
    pub base_alpha_ir: f64,
    /// Non-negative gain controlling smooth quality-driven weight shift.
    pub quality_shift_gain: f64,
}

impl IdentityFusionParams {
    /// Constructs validated Stage-2A identity fusion parameters.
    ///
    /// Returns `None` unless all fields are finite, `base_alpha_rgb` and
    /// `base_alpha_ir` lie in `[0.0, 1.0]` with positive sum, and
    /// `quality_shift_gain >= 0.0`.
    #[must_use]
    pub fn new(
        beta0: f64,
        base_alpha_rgb: f64,
        base_alpha_ir: f64,
        quality_shift_gain: f64,
    ) -> Option<Self> {
        let candidate = Self {
            beta0,
            base_alpha_rgb,
            base_alpha_ir,
            quality_shift_gain,
        };
        candidate.is_valid().then_some(candidate)
    }

    /// Default conservative shadow parameters centered on `rho = 0.60`
    /// (`base_alpha = 1 / 1.6 = 0.625`).
    #[must_use]
    pub const fn default_shadow() -> Self {
        Self {
            beta0: 0.0,
            base_alpha_rgb: 0.625,
            base_alpha_ir: 0.625,
            quality_shift_gain: 0.25,
        }
    }

    /// Returns `true` iff all parameter invariants hold.
    #[must_use]
    fn is_valid(&self) -> bool {
        self.beta0.is_finite()
            && self.base_alpha_rgb.is_finite()
            && self.base_alpha_ir.is_finite()
            && self.quality_shift_gain.is_finite()
            && (0.0..=1.0).contains(&self.base_alpha_rgb)
            && (0.0..=1.0).contains(&self.base_alpha_ir)
            && (self.base_alpha_rgb + self.base_alpha_ir) > 0.0
            && self.quality_shift_gain >= 0.0
    }

    /// Computes bounded effective `(alpha_rgb, alpha_ir)` weights in `[0.0, 1.0]`
    /// preserving `alpha_rgb + alpha_ir == base_alpha_rgb + base_alpha_ir` so
    /// correlated modalities never double-count evidence.
    #[must_use]
    pub fn effective_weights(&self, rgb_quality: f64, ir_quality: f64) -> Option<(f64, f64)> {
        if !self.is_valid() || !rgb_quality.is_finite() || !ir_quality.is_finite() {
            return None;
        }
        let max_pos = (1.0 - self.base_alpha_rgb).min(self.base_alpha_ir);
        let max_neg = self.base_alpha_rgb.min(1.0 - self.base_alpha_ir);
        let raw_shift = self.quality_shift_gain * (rgb_quality - ir_quality).tanh();
        if !raw_shift.is_finite() {
            return None;
        }
        let shift = raw_shift.clamp(-max_neg, max_pos);
        let alpha_rgb = (self.base_alpha_rgb + shift).clamp(0.0, 1.0);
        let alpha_ir = (self.base_alpha_ir - shift).clamp(0.0, 1.0);
        Some((alpha_rgb, alpha_ir))
    }
}

/// Inner RGB+IR identity fusion with hard `sequential_posture` non-compensation
/// guard (`ADR-0014`, `ADR-0032` section 5).
///
/// - When `sequential_posture == true`, RGB evidence is ignored completely and
///   only finite `ir_llr` is returned (`None` if `ir_llr` is absent or non-finite).
/// - When `sequential_posture == false` and only one modality is present, its
///   unattenuated marginal LLR (`1.0x`) is returned.
/// - When both modalities are present and finite, bounded quality-gated weights
///   in `[0.0, 1.0]` combine them without `(1 + rho)` double-counting.
#[must_use]
pub fn fuse_identity_llr(
    rgb_llr: Option<f64>,
    ir_llr: Option<f64>,
    rgb_quality: f64,
    ir_quality: f64,
    sequential_posture: bool,
    params: &IdentityFusionParams,
) -> Option<f64> {
    if !params.is_valid() {
        return None;
    }

    if sequential_posture {
        return ir_llr.filter(|v| v.is_finite());
    }

    match (rgb_llr, ir_llr) {
        (None, None) => None,
        (Some(rgb), None) => rgb.is_finite().then_some(rgb),
        (None, Some(ir)) => ir.is_finite().then_some(ir),
        (Some(rgb), Some(ir)) => {
            if !rgb.is_finite() || !ir.is_finite() {
                return None;
            }
            let (alpha_rgb, alpha_ir) = params.effective_weights(rgb_quality, ir_quality)?;
            let fused = params.beta0 + alpha_rgb * rgb + alpha_ir * ir;
            fused.is_finite().then_some(fused)
        }
    }
}

/// Solves `A * x = b` for a `k x k` (`1 <= k <= PAD_CUE_COUNT`) symmetric
/// positive-definite matrix stored in the leading `k x k` block of `a` via
/// stack-allocated Cholesky factorization `A = L * L^T` (zero heap allocation).
///
/// Returns `None` if `k == 0`, `k > PAD_CUE_COUNT`, any entry is non-finite,
/// or a diagonal pivot falls at or below [`SPD_PIVOT_FLOOR`].
fn solve_spd_small(
    a: &[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
    b: &[f64; PAD_CUE_COUNT],
    k: usize,
) -> Option<[f64; PAD_CUE_COUNT]> {
    if k == 0 || k > PAD_CUE_COUNT {
        return None;
    }

    let mut l = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for i in 0..k {
        for j in 0..=i {
            let a_ij = a[i][j];
            if !a_ij.is_finite() {
                return None;
            }
            let mut sum = a_ij;
            for p in 0..j {
                sum -= l[i][p] * l[j][p];
            }
            if i == j {
                if !sum.is_finite() || sum <= SPD_PIVOT_FLOOR {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                let val = sum / l[j][j];
                if !val.is_finite() {
                    return None;
                }
                l[i][j] = val;
            }
        }
    }

    let mut y = [0.0f64; PAD_CUE_COUNT];
    for i in 0..k {
        if !b[i].is_finite() {
            return None;
        }
        let mut sum = b[i];
        for (p, &yp) in y.iter().enumerate().take(i) {
            sum -= l[i][p] * yp;
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        y[i] = val;
    }

    let mut x = [0.0f64; PAD_CUE_COUNT];
    for i in (0..k).rev() {
        let mut sum = y[i];
        for p in (i + 1)..k {
            sum -= l[p][i] * x[p];
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        x[i] = val;
    }

    Some(x)
}

/// Checks whether a `PAD_CUE_COUNT x PAD_CUE_COUNT` matrix is a valid finite,
/// symmetric (within `1e-9`), unit-diagonal (within `1e-9`), nonnegative
/// off-diagonal (`[0.0, 1.0 - 1e-6]`), strictly SPD correlation matrix.
///
/// Validates Cholesky SPD directly on the exact un-rewritten symmetrized matrix
/// solved by [`solve_nnls_pad_weights`].
fn is_valid_shrunk_correlation(r: &[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT]) -> bool {
    let mut r_sym = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for i in 0..PAD_CUE_COUNT {
        for j in 0..PAD_CUE_COUNT {
            let v = r[i][j];
            if !v.is_finite() || (v - r[j][i]).abs() > SHRUNK_CORR_TOL {
                return false;
            }
            if i == j {
                if (v - 1.0).abs() > SHRUNK_CORR_TOL {
                    return false;
                }
            } else if !(0.0..=SHRUNK_OFF_DIAG_MAX).contains(&v) {
                return false;
            }
            r_sym[i][j] = 0.5 * (v + r[j][i]);
        }
    }
    let ones = [1.0f64; PAD_CUE_COUNT];
    solve_spd_small(&r_sym, &ones, PAD_CUE_COUNT).is_some()
}

/// Applies Ledoit-Wolf shrinkage `R_hat = (1 - lambda) * R_emp + lambda * I`
/// with exact unit diagonal, nonnegative clamped off-diagonals, and strict SPD
/// validation via stack-allocated Cholesky.
///
/// Returns `None` if `lambda` is outside `[0.0, 1.0]` or non-finite, `r_emp` is
/// non-finite, asymmetric, lacks a unit diagonal, has off-diagonals outside
/// `[-1, 1]`, or if the shrunk matrix is not strictly SPD.
#[must_use]
pub fn ledoit_wolf_shrink_correlation(
    r_emp: &[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
    lambda: f64,
) -> Option<[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT]> {
    if !lambda.is_finite() || !(0.0..=1.0).contains(&lambda) {
        return None;
    }

    let mut r_hat = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for i in 0..PAD_CUE_COUNT {
        for j in 0..PAD_CUE_COUNT {
            let v = r_emp[i][j];
            if !v.is_finite() {
                return None;
            }
            if (v - r_emp[j][i]).abs() > CORR_TOL {
                return None;
            }
            let avg = 0.5 * (v + r_emp[j][i]);
            if i == j {
                if (avg - 1.0).abs() > CORR_TOL {
                    return None;
                }
                r_hat[i][j] = 1.0;
            } else {
                if avg.abs() > 1.0 + CORR_TOL {
                    return None;
                }
                let clamped = avg.clamp(0.0, 1.0);
                r_hat[i][j] = (1.0 - lambda) * clamped;
            }
        }
    }

    let ones = [1.0f64; PAD_CUE_COUNT];
    solve_spd_small(&r_hat, &ones, PAD_CUE_COUNT)?;
    Some(r_hat)
}

/// Exact active-set non-negative QP solver (`|O| <= 5`, `< 1 us`, zero heap alloc):
/// `w* = argmin_{w >= 0} (0.5 * w^T R_hat_OO w - 1^T w)`, preserving exact
/// `cal_ratio == (w^T R_hat w) / (1^T w) == 1.0`.
///
/// Enumerates all `2^|O| - 1 <= 31` non-empty active faces over `observed_mask`
/// using stack-allocated `<= 5x5` Cholesky solves and returns the unique global
/// minimizer. Returns `None` if `observed_mask` is zero or has out-of-range bits,
/// `r_hat` contains non-finite or asymmetric entries, or `R_hat_OO` is not
/// strictly SPD.
#[must_use]
pub fn solve_nnls_pad_weights(
    r_hat: &[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
    observed_mask: u8,
) -> Option<[f64; PAD_CUE_COUNT]> {
    if observed_mask == 0 || (observed_mask & !ALL_CUES_MASK) != 0 {
        return None;
    }

    // Validate finiteness and symmetry across the full matrix and symmetrize.
    let mut r_sym = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for i in 0..PAD_CUE_COUNT {
        for j in 0..PAD_CUE_COUNT {
            let v = r_hat[i][j];
            if !v.is_finite() || (v - r_hat[j][i]).abs() > CORR_TOL {
                return None;
            }
            r_sym[i][j] = 0.5 * (v + r_hat[j][i]);
        }
    }

    // Require the full observed principal submatrix R_OO to be strictly SPD.
    let mut obs_idx = [0usize; PAD_CUE_COUNT];
    let mut n_obs = 0usize;
    for i in 0..PAD_CUE_COUNT {
        if (observed_mask & (1u8 << i)) != 0 {
            obs_idx[n_obs] = i;
            n_obs += 1;
        }
    }
    let mut r_oo = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    let ones_all = [1.0f64; PAD_CUE_COUNT];
    for row in 0..n_obs {
        for col in 0..n_obs {
            r_oo[row][col] = r_sym[obs_idx[row]][obs_idx[col]];
        }
    }
    solve_spd_small(&r_oo, &ones_all, n_obs)?;

    let mut best_obj = f64::INFINITY;
    let mut best_w = [0.0f64; PAD_CUE_COUNT];
    let mut found = false;

    let mut sub = observed_mask;
    while sub > 0 {
        let mut idx = [0usize; PAD_CUE_COUNT];
        let mut k = 0usize;
        for i in 0..PAD_CUE_COUNT {
            if (sub & (1u8 << i)) != 0 {
                idx[k] = i;
                k += 1;
            }
        }

        let mut r_aa = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
        for row in 0..k {
            for col in 0..k {
                r_aa[row][col] = r_sym[idx[row]][idx[col]];
            }
        }

        if let Some(sol) = solve_spd_small(&r_aa, &ones_all, k) {
            let mut feasible = true;
            for &val in sol.iter().take(k) {
                if !val.is_finite() || val < NNLS_PRIMAL_TOL {
                    feasible = false;
                    break;
                }
            }
            if feasible {
                let mut w_full = [0.0f64; PAD_CUE_COUNT];
                let mut quad = 0.0f64;
                let mut lin = 0.0f64;
                for row in 0..k {
                    w_full[idx[row]] = sol[row].max(0.0);
                }
                for row in 0..k {
                    let wi = w_full[idx[row]];
                    lin += wi;
                    for col in 0..k {
                        quad += wi * r_aa[row][col] * w_full[idx[col]];
                    }
                }
                let obj = 0.5 * quad - lin;
                if obj.is_finite() && (!found || obj < best_obj) {
                    best_obj = obj;
                    best_w = w_full;
                    found = true;
                }
            }
        }

        sub = (sub - 1) & observed_mask;
    }

    found.then_some(best_w)
}

/// Static hardware capability and orthogonal PAD coverage quorum manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PadHardwareManifest {
    /// Whether at least one cue from both physical families is required.
    pub require_two_families: bool,
    /// Minimum number of valid observed cues required (`>= 1`).
    pub min_observed_cues: u8,
    /// Bitmask of active-illumination and 3D-geometric PAD cues.
    pub active_geom_mask: u8,
    /// Bitmask of spectral, neural, and texture PAD cues.
    pub spectral_neural_mask: u8,
    /// Bitmask of PAD cues statically available on the host hardware.
    pub available_mask: u8,
}

impl PadHardwareManifest {
    /// Manifest for `Secure` RGB+IR dual-camera tiers requiring at least two
    /// observed cues spanning both active/3D-geometric and spectral/neural families.
    #[must_use]
    pub const fn secure_rgb_ir() -> Self {
        let active_geom =
            PadCueKind::Radiometry.bit() | PadCueKind::Photometry.bit() | PadCueKind::Stereo.bit();
        let spectral_neural = PadCueKind::FlirIrPad.bit() | PadCueKind::RgbVitOrMoire.bit();
        Self {
            require_two_families: true,
            min_observed_cues: 2,
            active_geom_mask: active_geom,
            spectral_neural_mask: spectral_neural,
            available_mask: active_geom | spectral_neural,
        }
    }

    /// Manifest for `Convenience` RGB-only hardware without an IR sensor.
    #[must_use]
    pub const fn convenience_rgb_only() -> Self {
        let rgb = PadCueKind::RgbVitOrMoire.bit();
        Self {
            require_two_families: false,
            min_observed_cues: 1,
            active_geom_mask: 0,
            spectral_neural_mask: rgb,
            available_mask: rgb,
        }
    }

    /// Manifest for `SecureDark` IR-only authentication (ADR-0016, ADR-0051),
    /// where RGB is absent by design and active-IR cues (`Radiometry`,
    /// `Photometry`) plus `FlirIrPad` remain attested while a single valid IR
    /// cue satisfies coverage without falsely requiring RGB.
    #[must_use]
    pub const fn secure_dark_ir_only() -> Self {
        let active_geom = PadCueKind::Radiometry.bit() | PadCueKind::Photometry.bit();
        let spectral_neural = PadCueKind::FlirIrPad.bit();
        Self {
            require_two_families: false,
            min_observed_cues: 1,
            active_geom_mask: active_geom,
            spectral_neural_mask: spectral_neural,
            available_mask: active_geom | spectral_neural,
        }
    }
}

/// Validated parameters for Stage-2B correlated multi-physics PAD LLR fusion.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PadFusionParams {
    /// Strictly SPD Ledoit-Wolf shrunk correlation matrix (`unit diagonal`, `R_ij >= 0`).
    pub r_hat: [[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
    /// Symmetric per-cue outlier clip bounds `B_k > 0.0` (in nats).
    pub clip_bounds: [f64; PAD_CUE_COUNT],
    /// Strictly positive operating PAD LLR threshold `tau_pad > 0.0`.
    pub tau_pad: f64,
    /// Non-negative achievable capacity margin above `tau_pad` (in nats).
    pub capacity_margin: f64,
}

impl PadFusionParams {
    /// Constructs validated Stage-2B PAD fusion parameters.
    ///
    /// Returns `None` unless `r_hat` is a valid strictly SPD shrunk correlation
    /// matrix, all `clip_bounds` are finite and `> 0.0`, `tau_pad` is finite and
    /// `> 0.0`, and `capacity_margin` is finite and `>= 0.0`.
    #[must_use]
    pub fn new(
        r_hat: [[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
        clip_bounds: [f64; PAD_CUE_COUNT],
        tau_pad: f64,
        capacity_margin: f64,
    ) -> Option<Self> {
        let candidate = Self {
            r_hat,
            clip_bounds,
            tau_pad,
            capacity_margin,
        };
        candidate.is_valid().then_some(candidate)
    }

    /// Default conservative shadow PAD fusion parameters with block correlation
    /// `0.28` within physical families and `0.12` across families (`B_k = 8.0`,
    /// `tau_pad = 4.0`, `capacity_margin = 1.0`).
    #[must_use]
    pub const fn default_shadow() -> Self {
        Self {
            r_hat: [
                [1.00, 0.28, 0.28, 0.12, 0.12],
                [0.28, 1.00, 0.28, 0.12, 0.12],
                [0.28, 0.28, 1.00, 0.12, 0.12],
                [0.12, 0.12, 0.12, 1.00, 0.28],
                [0.12, 0.12, 0.12, 0.28, 1.00],
            ],
            clip_bounds: [8.0; PAD_CUE_COUNT],
            tau_pad: 4.0,
            capacity_margin: 1.0,
        }
    }

    /// Returns `true` iff all parameter invariants hold.
    #[must_use]
    fn is_valid(&self) -> bool {
        if !self.tau_pad.is_finite()
            || self.tau_pad <= 0.0
            || !self.capacity_margin.is_finite()
            || self.capacity_margin < 0.0
        {
            return false;
        }
        for &b in &self.clip_bounds {
            if !b.is_finite() || b <= 0.0 {
                return false;
            }
        }
        is_valid_shrunk_correlation(&self.r_hat)
    }
}

/// Output of Stage-2B multi-physics PAD fusion and Missingness-as-Policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PadFusionOutput {
    /// Fused calibrated PAD LLR (`beta_O == 0.0`, `gamma == 1.0`).
    pub llr_pad: f64,
    /// Non-negative active-set NNLS QP weights (zero for unobserved cues).
    pub weights: [f64; PAD_CUE_COUNT],
    /// Bitmask of valid finite observed PAD cues.
    pub observed_mask: u8,
    /// Achievable positive evidence capacity `sum_{k in O} w_k * B_k` in nats.
    pub capacity_nats: f64,
    /// True iff hardware manifest count, family orthogonality, and capacity quorum pass.
    pub coverage_ok: bool,
    /// True iff any cue reported `RuntimeCaptureAnomaly` or a non-finite observation.
    pub runtime_anomaly: bool,
}

/// Inner multi-physics PAD fusion using exact active-set NNLS QP weights on
/// Ledoit-Wolf `R_hat_OO` (`beta_O == 0.0`, `gamma == 1.0`), outlier clipping
/// `[-B_k, +B_k]`, exact `0.0` abstention neutrality, hardware-attested
/// `manifest.available_mask` gating, and orthogonal coverage quorum.
#[must_use]
pub fn fuse_pad_llr(
    cues: &[CueObservation; PAD_CUE_COUNT],
    manifest: &PadHardwareManifest,
    params: &PadFusionParams,
) -> PadFusionOutput {
    let available_mask = manifest.available_mask & ALL_CUES_MASK;
    let mut observed_mask = 0u8;
    let mut runtime_anomaly = false;
    let mut clipped = [0.0f64; PAD_CUE_COUNT];

    for (i, &obs) in cues.iter().enumerate() {
        let bit = 1u8 << i;
        let attested = (available_mask & bit) != 0;
        match obs {
            CueObservation::Observed(val) => {
                if !val.is_finite() {
                    runtime_anomaly = true;
                } else if attested {
                    observed_mask |= bit;
                    let bound = params.clip_bounds[i];
                    if bound.is_finite() && bound > 0.0 {
                        clipped[i] = val.clamp(-bound, bound);
                    }
                }
            }
            CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly) => {
                if attested {
                    runtime_anomaly = true;
                }
            }
            CueObservation::Absent(
                CueAbsenceReason::StaticHardwareAbsent | CueAbsenceReason::BenignAbstain,
            ) => {}
        }
    }

    if !params.is_valid() || observed_mask == 0 {
        return PadFusionOutput {
            llr_pad: 0.0,
            weights: [0.0; PAD_CUE_COUNT],
            observed_mask,
            capacity_nats: 0.0,
            coverage_ok: false,
            runtime_anomaly,
        };
    }

    let Some(weights) = solve_nnls_pad_weights(&params.r_hat, observed_mask) else {
        return PadFusionOutput {
            llr_pad: 0.0,
            weights: [0.0; PAD_CUE_COUNT],
            observed_mask,
            capacity_nats: 0.0,
            coverage_ok: false,
            runtime_anomaly,
        };
    };

    let mut llr_pad = 0.0f64;
    let mut capacity_nats = 0.0f64;
    for i in 0..PAD_CUE_COUNT {
        if (observed_mask & (1u8 << i)) != 0 {
            llr_pad += weights[i] * clipped[i];
            capacity_nats += weights[i] * params.clip_bounds[i];
        }
    }

    if !llr_pad.is_finite() || !capacity_nats.is_finite() {
        return PadFusionOutput {
            llr_pad: 0.0,
            weights: [0.0; PAD_CUE_COUNT],
            observed_mask,
            capacity_nats: 0.0,
            coverage_ok: false,
            runtime_anomaly: true,
        };
    }

    let eligible_count = observed_mask.count_ones() as u8;
    let count_ok = manifest.min_observed_cues >= 1 && eligible_count >= manifest.min_observed_cues;
    let family_ok = if manifest.require_two_families {
        let f1 = manifest.active_geom_mask & available_mask;
        let f2 = manifest.spectral_neural_mask & available_mask;
        eligible_count >= 2
            && (manifest.active_geom_mask & manifest.spectral_neural_mask & ALL_CUES_MASK) == 0
            && (observed_mask & f1) != 0
            && (observed_mask & f2) != 0
    } else {
        true
    };
    let required_capacity = params.tau_pad + params.capacity_margin;
    let capacity_ok = required_capacity.is_finite() && capacity_nats >= required_capacity;

    PadFusionOutput {
        llr_pad,
        weights,
        observed_mask,
        capacity_nats,
        coverage_ok: count_ok && family_ok && capacity_ok,
        runtime_anomaly,
    }
}

/// Deterministic outer 3-class Bayes security gate decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreeClassDecision {
    /// Accepted: both hard vetoes and Soft-Min joint margin cleared cleanly.
    Accept,
    /// Rejected due to insufficient or invalid identity LLR.
    IdentityRejected,
    /// Rejected due to insufficient or invalid PAD LLR.
    SpoofRejected,
    /// Rejected due to double-borderline Soft-Min joint margin `<= 0.0`.
    JointMarginRejected,
    /// Rejected because observed PAD cues failed the orthogonal coverage quorum.
    InsufficientPadCoverage,
    /// Rejected because a PAD cue signaled a runtime capture or tamper anomaly.
    RuntimeCaptureAnomaly,
}

impl ThreeClassDecision {
    /// Clean `ADR-0008`-compliant log tag (guaranteed free of forbidden substrings).
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::IdentityRejected => "id_rej",
            Self::SpoofRejected => "pad_rej",
            Self::JointMarginRejected => "margin_rej",
            Self::InsufficientPadCoverage => "pad_cov_low",
            Self::RuntimeCaptureAnomaly => "capture_anom",
        }
    }
}

/// Complete output of the outer 3-class Bayes Soft-Min security gate.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OuterGateEvaluation {
    /// Evaluated identity LLR.
    pub llr_id: f64,
    /// Evaluated fused PAD LLR.
    pub llr_pad: f64,
    /// Exact 3-class Bayes Soft-Min Veto margin (`> 0.0` required for accept).
    pub llr_margin: f64,
    /// Bitmask of valid observed PAD cues.
    pub observed_pad_mask: u8,
    /// Whether the PAD coverage quorum passed.
    pub coverage_ok: bool,
    /// Whether a PAD runtime capture anomaly was flagged.
    pub runtime_anomaly: bool,
    /// Final deterministic 8-step precedence decision.
    pub decision: ThreeClassDecision,
}

/// Exact 3-class Bayes Soft-Min Veto margin:
/// `-logsumexp(tau_id - llr_id, tau_pad - llr_pad) > 0.0`.
///
/// Returns `f64::NEG_INFINITY` if any input is non-finite or
/// `tau_id <= 0.0 || tau_pad <= 0.0`.
#[must_use]
pub fn bayes_three_class_margin(llr_id: f64, tau_id: f64, llr_pad: f64, tau_pad: f64) -> f64 {
    if !llr_id.is_finite()
        || !tau_id.is_finite()
        || !llr_pad.is_finite()
        || !tau_pad.is_finite()
        || tau_id <= 0.0
        || tau_pad <= 0.0
    {
        return f64::NEG_INFINITY;
    }

    let a = tau_id - llr_id;
    let b = tau_pad - llr_pad;
    if !a.is_finite() || !b.is_finite() {
        return f64::NEG_INFINITY;
    }

    let m = a.max(b);
    let diff = (a - b).abs();
    let margin = -(m + (-diff).exp().ln_1p());
    if margin.is_finite() {
        margin
    } else {
        f64::NEG_INFINITY
    }
}

/// Evaluates the outer gate using the pinned 8-step deterministic rejection precedence:
///
/// 1. `pad.runtime_anomaly` -> [`ThreeClassDecision::RuntimeCaptureAnomaly`]
/// 2. `!pad.coverage_ok` -> [`ThreeClassDecision::InsufficientPadCoverage`]
/// 3. `!pad.llr_pad.is_finite() || !tau_pad.is_finite() || tau_pad <= 0.0` -> [`ThreeClassDecision::SpoofRejected`]
/// 4. `!llr_id.is_finite() || !tau_id.is_finite() || tau_id <= 0.0` -> [`ThreeClassDecision::IdentityRejected`]
/// 5. `pad.llr_pad <= tau_pad` -> [`ThreeClassDecision::SpoofRejected`]
/// 6. `llr_id <= tau_id` -> [`ThreeClassDecision::IdentityRejected`]
/// 7. `margin <= 0.0` (or non-finite) -> [`ThreeClassDecision::JointMarginRejected`]
/// 8. Otherwise -> [`ThreeClassDecision::Accept`]
#[must_use]
pub fn evaluate_three_class_gate(
    llr_id: f64,
    tau_id: f64,
    pad: &PadFusionOutput,
    tau_pad: f64,
) -> OuterGateEvaluation {
    let llr_margin = bayes_three_class_margin(llr_id, tau_id, pad.llr_pad, tau_pad);
    let decision = if pad.runtime_anomaly {
        ThreeClassDecision::RuntimeCaptureAnomaly
    } else if !pad.coverage_ok {
        ThreeClassDecision::InsufficientPadCoverage
    } else if !pad.llr_pad.is_finite() || !tau_pad.is_finite() || tau_pad <= 0.0 {
        ThreeClassDecision::SpoofRejected
    } else if !llr_id.is_finite() || !tau_id.is_finite() || tau_id <= 0.0 {
        ThreeClassDecision::IdentityRejected
    } else if pad.llr_pad <= tau_pad {
        ThreeClassDecision::SpoofRejected
    } else if llr_id <= tau_id {
        ThreeClassDecision::IdentityRejected
    } else if !llr_margin.is_finite() || llr_margin <= 0.0 {
        ThreeClassDecision::JointMarginRejected
    } else {
        ThreeClassDecision::Accept
    };

    OuterGateEvaluation {
        llr_id,
        llr_pad: pad.llr_pad,
        llr_margin,
        observed_pad_mask: pad.observed_mask,
        coverage_ok: pad.coverage_ok,
        runtime_anomaly: pad.runtime_anomaly,
        decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic SplitMix64 PRNG for repeatable unit tests (zero external deps).
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_uniform_open(&mut self) -> f64 {
            // Maps into (0, 1) strictly open for Box-Muller log safety.
            let bits = (self.next_u64() >> 11) as f64;
            (bits + 0.5) / ((1u64 << 53) as f64)
        }

        fn next_normal(&mut self, mean: f64, std_dev: f64) -> f64 {
            let u1 = self.next_uniform_open();
            let u2 = self.next_uniform_open();
            let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
            mean + std_dev * z
        }
    }

    #[test]
    fn beta_calibrator_and_p_fake_orientation_reject_invalid_inputs() {
        // BetaCalibrator::new rejects negative, zero-sum, or non-finite parameters.
        assert!(BetaCalibrator::new(-0.1, 1.0, 0.0).is_none());
        assert!(BetaCalibrator::new(1.0, -0.1, 0.0).is_none());
        assert!(BetaCalibrator::new(0.0, 0.0, 0.5).is_none());
        assert!(BetaCalibrator::new(f64::NAN, 1.0, 0.0).is_none());
        assert!(BetaCalibrator::new(1.0, f64::INFINITY, 0.0).is_none());
        assert!(BetaCalibrator::new(1.0, 1.0, f64::NEG_INFINITY).is_none());
        assert!(BetaCalibrator::new(f64::MAX, f64::MAX, 0.0).is_none());

        // Valid boundaries: a >= 0, b >= 0, a + b > 0.
        let logit = BetaCalibrator::new(1.0, 1.0, 0.0).expect("valid logit beta calibrator");
        assert_eq!(logit.a(), 1.0);
        assert_eq!(logit.b(), 1.0);
        assert_eq!(logit.c(), 0.0);
        let a_only = BetaCalibrator::new(1.5, 0.0, 0.25).expect("valid a-only beta calibrator");
        let b_only = BetaCalibrator::new(0.0, 1.5, -0.25).expect("valid b-only beta calibrator");

        // Non-finite inputs fail closed with None.
        assert!(logit.evaluate(f64::NAN).is_none());
        assert!(logit.evaluate(f64::INFINITY).is_none());
        assert!(logit.evaluate(f64::NEG_INFINITY).is_none());

        // Finite endpoints clamp to [1e-6, 1 - 1e-6] and remain strictly increasing.
        let at_zero = logit.evaluate(0.0).expect("0.0 clamped");
        let at_eps = logit.evaluate(1e-6).expect("1e-6");
        let at_one = logit.evaluate(1.0).expect("1.0 clamped");
        let at_one_minus_eps = logit.evaluate(1.0 - 1e-6).expect("1 - 1e-6");
        assert!((at_zero - at_eps).abs() < 1e-12);
        assert!((at_one - at_one_minus_eps).abs() < 1e-12);
        assert!(logit.evaluate(0.5).expect("0.5").abs() < 1e-12);
        assert!((logit.evaluate(0.9).expect("0.9") - 9.0f64.ln()).abs() < 1e-12);

        let grid = [0.0, 1e-5, 0.05, 0.25, 0.5, 0.75, 0.95, 1.0 - 1e-5, 1.0];
        for cal in [logit, a_only, b_only] {
            let mut prev = f64::NEG_INFINITY;
            for &p in &grid {
                let val = cal.evaluate(p).expect("finite evaluation");
                assert!(val.is_finite());
                assert!(
                    val > prev,
                    "expected strict increase at p={p}: {val} <= {prev}"
                );
                prev = val;
            }
        }

        // p_live_from_p_fake orientation contract and invalid-range rejection.
        match p_live_from_p_fake(0.05) {
            CueObservation::Observed(p_live) => assert!((p_live - 0.95).abs() < 1e-12),
            other => panic!("expected Observed(0.95), got {other:?}"),
        }
        match p_live_from_p_fake(0.95) {
            CueObservation::Observed(p_live) => assert!((p_live - 0.05).abs() < 1e-12),
            other => panic!("expected Observed(0.05), got {other:?}"),
        }
        assert_eq!(p_live_from_p_fake(0.0), CueObservation::Observed(1.0));
        assert_eq!(p_live_from_p_fake(1.0), CueObservation::Observed(0.0));
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(
                p_live_from_p_fake(bad),
                CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
                "bad p_fake={bad} must map to RuntimeCaptureAnomaly"
            );
        }

        // AffineCalibrator validation and evaluation.
        assert!(AffineCalibrator::new(0.0, 0.0).is_none());
        assert!(AffineCalibrator::new(-2.0, 0.0).is_none());
        assert!(AffineCalibrator::new(f64::NAN, 0.0).is_none());
        assert!(AffineCalibrator::new(1.0, f64::INFINITY).is_none());

        let aff = AffineCalibrator::new(2.5, -1.25).expect("valid affine calibrator");
        assert_eq!(aff.slope(), 2.5);
        assert_eq!(aff.intercept(), -1.25);
        assert!(aff.evaluate(f64::NAN).is_none());
        assert!(aff.evaluate(f64::INFINITY).is_none());
        assert!((aff.evaluate(2.0).expect("finite raw") - 3.75).abs() < 1e-12);
    }

    #[test]
    fn proper_scoring_rules_pav_decomposition_and_t_eer_identities() {
        let mut rng = SplitMix64::new(0x5eed_cafe_1234_5678);
        let n = 2000usize;
        let mut targets = Vec::with_capacity(n);
        let mut nontargets = Vec::with_capacity(n);
        // Exact calibrated Gaussian LLRs: target ~ N(+2, 4), nontarget ~ N(-2, 4) (sigma^2 = 2*mu).
        for _ in 0..n {
            targets.push(rng.next_normal(2.0, 2.0));
            nontargets.push(rng.next_normal(-2.0, 2.0));
        }
        let inflated_targets: Vec<f64> = targets.iter().map(|&x| 3.0 * x).collect();
        let inflated_nontargets: Vec<f64> = nontargets.iter().map(|&x| 3.0 * x).collect();

        let cal = evaluate_proper_scoring_rules(&targets, &nontargets, 0.05)
            .expect("calibrated PSR metrics");
        let inf = evaluate_proper_scoring_rules(&inflated_targets, &inflated_nontargets, 0.05)
            .expect("inflated PSR metrics");

        assert_eq!(cal.n_target, n);
        assert_eq!(cal.n_nontarget, n);
        assert!(cal.c_llr >= cal.c_llr_min && cal.c_llr_min >= 0.0);
        assert!((cal.c_llr_cal - (cal.c_llr - cal.c_llr_min)).abs() <= 1e-12);
        assert!(cal.c_llr_cal >= -1e-12);
        assert!(
            cal.c_llr_cal < 0.05,
            "calibrated c_llr_cal too large: {}",
            cal.c_llr_cal
        );

        // 3x inflation strictly worsens C_llr and C_llr_cal while preserving C_llr_min via PAV invariance.
        assert!(inf.c_llr > cal.c_llr + 0.1);
        assert!(inf.c_llr_cal > cal.c_llr_cal + 0.1);
        assert!(
            (inf.c_llr_min - cal.c_llr_min).abs() <= 1e-12,
            "PAV C_llr_min must be invariant under 3x scaling: {} vs {}",
            inf.c_llr_min,
            cal.c_llr_min
        );
        assert!((0.0..=1.0).contains(&cal.brier));
        assert!((0.0..=1.0).contains(&inf.brier));
        assert!(cal.act_dcf >= cal.min_dcf - 1e-12);
        assert!(inf.act_dcf >= inf.min_dcf - 1e-12);
        assert!(
            inf.act_dcf > cal.act_dcf,
            "3x miscalibration must worsen act_dcf at pi=0.05"
        );
        assert!(
            (inf.min_dcf - cal.min_dcf).abs() <= 1e-12,
            "min_dcf must be invariant under 3x scaling"
        );

        // Constant tied scores must collapse to C_llr = C_llr_min = 1.0, C_llr_cal = 0.0, Brier = 0.25.
        let tied = evaluate_proper_scoring_rules(&[0.0, -0.0, 0.0], &[0.0, 0.0], 0.5)
            .expect("tied constant scores");
        assert!((tied.c_llr - 1.0).abs() < 1e-12);
        assert!((tied.c_llr_min - 1.0).abs() < 1e-12);
        assert!(tied.c_llr_cal.abs() < 1e-12);
        assert!((tied.brier - 0.25).abs() < 1e-12);

        // Unbalanced classes with exact PAV-optimal LLRs must yield C_llr_cal == 0.0
        // and C_llr_min equal to binary entropy H(0.1).
        let ell_hi = 9.0f64.ln();
        let ell_lo = -ell_hi;
        let mut unbal_tar = vec![ell_hi; 9];
        unbal_tar.push(ell_lo);
        let mut unbal_non = vec![ell_lo; 90];
        unbal_non.extend(std::iter::repeat_n(ell_hi, 10));
        let unbal = evaluate_proper_scoring_rules(&unbal_tar, &unbal_non, 0.5)
            .expect("unbalanced exact PAV scores");
        let h_01 = -(0.1f64 * 0.1f64.log2() + 0.9f64 * 0.9f64.log2());
        assert!((unbal.c_llr - h_01).abs() < 1e-12);
        assert!((unbal.c_llr_min - h_01).abs() < 1e-12);
        assert!(unbal.c_llr_cal.abs() < 1e-12);

        // Invalid inputs return None.
        assert!(evaluate_proper_scoring_rules(&[], &[0.0], 0.5).is_none());
        assert!(evaluate_proper_scoring_rules(&[0.0], &[], 0.5).is_none());
        assert!(evaluate_proper_scoring_rules(&[f64::NAN], &[0.0], 0.5).is_none());
        assert!(evaluate_proper_scoring_rules(&[0.0], &[0.0], 0.0).is_none());
        assert!(evaluate_proper_scoring_rules(&[0.0], &[0.0], 1.0).is_none());
        assert!(evaluate_proper_scoring_rules(&[0.0], &[0.0], f64::NAN).is_none());

        // Concurrent t-EER: symmetric Gaussian tandem model has analytical t-EER ~= 0.2015.
        let m = 1500usize;
        let mut target_bf = Vec::with_capacity(m);
        let mut nontarget_bf = Vec::with_capacity(m);
        let mut spoof = Vec::with_capacity(m);
        for _ in 0..m {
            target_bf.push((rng.next_normal(2.0, 2.0), rng.next_normal(2.0, 2.0)));
            nontarget_bf.push((rng.next_normal(-2.0, 2.0), rng.next_normal(2.0, 2.0)));
            spoof.push((rng.next_normal(2.0, 2.0), rng.next_normal(-2.0, 2.0)));
        }
        let teer = evaluate_t_eer(&target_bf, &nontarget_bf, &spoof).expect("gaussian t-EER");
        assert!((0.0..=1.0).contains(&teer));
        assert!(
            (teer - 0.2015).abs() < 0.03,
            "expected Gaussian concurrent t-EER near 0.2015, got {teer}"
        );

        // Symmetry under swapping (id, pad) axes together with (nontarget_bf, spoof).
        let swap_pair =
            |s: &[(f64, f64)]| -> Vec<(f64, f64)> { s.iter().map(|&(a, b)| (b, a)).collect() };
        let teer_swapped = evaluate_t_eer(
            &swap_pair(&target_bf),
            &swap_pair(&spoof),
            &swap_pair(&nontarget_bf),
        )
        .expect("swapped t-EER");
        assert!(
            (teer - teer_swapped).abs() < 1e-12,
            "t-EER must be symmetric across axes: {teer} vs {teer_swapped}"
        );

        // Perfect separation -> 0.0; completely uninformative ties -> 0.5; invalid -> None.
        let perfect = evaluate_t_eer(&[(5.0, 5.0)], &[(-5.0, 5.0)], &[(5.0, -5.0)])
            .expect("perfect separation t-EER");
        assert!(perfect.abs() < 1e-12);
        let uninformative =
            evaluate_t_eer(&[(0.0, 0.0)], &[(0.0, 0.0)], &[(0.0, 0.0)]).expect("tied t-EER");
        assert!((uninformative - 0.5).abs() < 1e-12);
        assert!(evaluate_t_eer(&[], &[(0.0, 0.0)], &[(0.0, 0.0)]).is_none());
        assert!(evaluate_t_eer(&[(f64::NAN, 0.0)], &[(0.0, 0.0)], &[(0.0, 0.0)]).is_none());
    }

    #[test]
    fn identity_fusion_enforces_hard_sequential_posture_separation() {
        // Validation rejects invalid weights or non-finite fields.
        assert!(IdentityFusionParams::new(f64::NAN, 0.6, 0.6, 0.2).is_none());
        assert!(IdentityFusionParams::new(0.0, -0.1, 0.6, 0.2).is_none());
        assert!(IdentityFusionParams::new(0.0, 1.1, 0.6, 0.2).is_none());
        assert!(IdentityFusionParams::new(0.0, 0.0, 0.0, 0.2).is_none());
        assert!(IdentityFusionParams::new(0.0, 0.6, 0.6, -0.1).is_none());

        let params = IdentityFusionParams::default_shadow();

        // Hard ADR-0014 / ADR-0032 s5 sequential_posture separation: zero RGB compensation.
        assert_eq!(
            fuse_identity_llr(Some(50.0), Some(-2.0), 1.0, 1.0, true, &params),
            Some(-2.0)
        );
        assert_eq!(
            fuse_identity_llr(Some(50.0), None, 1.0, 1.0, true, &params),
            None
        );
        assert_eq!(
            fuse_identity_llr(Some(50.0), Some(f64::NAN), 1.0, 1.0, true, &params),
            None
        );

        // Concurrent single-modality passthrough uses exact 1.0x unattenuated marginal LLR.
        assert_eq!(
            fuse_identity_llr(Some(4.25), None, 0.8, 0.0, false, &params),
            Some(4.25)
        );
        assert_eq!(
            fuse_identity_llr(None, Some(-1.75), 0.0, 0.8, false, &params),
            Some(-1.75)
        );
        assert_eq!(
            fuse_identity_llr(None, None, 0.5, 0.5, false, &params),
            None
        );
        assert_eq!(
            fuse_identity_llr(Some(f64::NAN), Some(3.0), 0.5, 0.5, false, &params),
            None
        );

        // Concurrent paired fusion keeps weights in [0, 1], avoids (1 + rho) double-counting,
        // and shifts smoothly toward the higher-quality modality.
        let (w_rgb_eq, w_ir_eq) = params
            .effective_weights(0.7, 0.7)
            .expect("equal quality weights");
        assert!((0.0..=1.0).contains(&w_rgb_eq));
        assert!((0.0..=1.0).contains(&w_ir_eq));
        assert!((w_rgb_eq - params.base_alpha_rgb).abs() < 1e-12);
        assert!((w_ir_eq - params.base_alpha_ir).abs() < 1e-12);

        let fused_eq = fuse_identity_llr(Some(5.0), Some(5.0), 0.7, 0.7, false, &params)
            .expect("equal quality fused");
        assert!(
            fused_eq < 10.0,
            "must not double-count (1 + rho): {fused_eq}"
        );
        assert!((fused_eq - (w_rgb_eq * 5.0 + w_ir_eq * 5.0)).abs() < 1e-12);

        let (w_rgb_hi, w_ir_lo) = params
            .effective_weights(0.95, 0.15)
            .expect("rgb higher quality");
        let (w_rgb_lo, w_ir_hi) = params
            .effective_weights(0.15, 0.95)
            .expect("ir higher quality");
        for w in [w_rgb_hi, w_ir_lo, w_rgb_lo, w_ir_hi] {
            assert!((0.0..=1.0).contains(&w), "weight out of [0, 1]: {w}");
        }
        assert!(w_rgb_hi > w_ir_lo);
        assert!(w_ir_hi > w_rgb_lo);
        assert!(
            ((w_rgb_hi + w_ir_lo) - (params.base_alpha_rgb + params.base_alpha_ir)).abs() < 1e-12
        );

        let fused_rgb_dom = fuse_identity_llr(Some(8.0), Some(1.0), 0.95, 0.15, false, &params)
            .expect("rgb-dominant fused");
        let fused_ir_dom = fuse_identity_llr(Some(8.0), Some(1.0), 0.15, 0.95, false, &params)
            .expect("ir-dominant fused");
        assert!(fused_rgb_dom > fused_ir_dom);
    }

    #[test]
    fn nnls_pad_qp_eliminates_suppressor_inflation_across_all_31_subsets() {
        // Heterogeneous negative-suppressor matrix R_pad2: high 0.85 pair correlation
        // coupled with 0.15 cross-block correlation so unconstrained R^{-1} 1 has a negative entry.
        let r_pad2_emp: [[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT] = [
            [1.00, 0.85, 0.72, 0.15, 0.15],
            [0.85, 1.00, 0.72, 0.15, 0.15],
            [0.72, 0.72, 1.00, 0.55, 0.55],
            [0.15, 0.15, 0.55, 1.00, 0.15],
            [0.15, 0.15, 0.55, 0.15, 1.00],
        ];
        let r_hat =
            ledoit_wolf_shrink_correlation(&r_pad2_emp, 0.15).expect("valid Ledoit-Wolf shrinkage");

        // Verify diagonal is exact 1.0 and off-diagonals match (1 - 0.15) * R_emp.
        for i in 0..PAD_CUE_COUNT {
            assert!((r_hat[i][i] - 1.0).abs() < 1e-12);
            for j in 0..PAD_CUE_COUNT {
                if i != j {
                    assert!((r_hat[i][j] - 0.85 * r_pad2_emp[i][j]).abs() < 1e-12);
                }
            }
        }

        // Confirm unconstrained R_hat^{-1} 1 actually triggers the negative-suppressor hazard
        // (and naive max(v, 0) inflates cal_ratio by > +50%).
        let v_unconstrained =
            solve_spd_small(&r_hat, &[1.0; PAD_CUE_COUNT], PAD_CUE_COUNT).expect("SPD solve");
        assert!(
            v_unconstrained[2] < -0.5,
            "expected negative suppressor entry on cue 2, got {}",
            v_unconstrained[2]
        );
        let mut naive_w = [0.0f64; PAD_CUE_COUNT];
        for i in 0..PAD_CUE_COUNT {
            naive_w[i] = v_unconstrained[i].max(0.0);
        }
        let naive_sum: f64 = naive_w.iter().sum();
        let mut naive_quad = 0.0f64;
        for i in 0..PAD_CUE_COUNT {
            for j in 0..PAD_CUE_COUNT {
                naive_quad += naive_w[i] * r_hat[i][j] * naive_w[j];
            }
        }
        assert!(
            naive_quad / naive_sum > 1.5,
            "expected naive clamp inflation > 1.5x, got {}",
            naive_quad / naive_sum
        );

        // Across all 2^5 - 1 = 31 non-empty subsets: exact NNLS KKT calibration ratio == 1.0.
        for mask in 1u8..=31u8 {
            let w = solve_nnls_pad_weights(&r_hat, mask)
                .expect("every non-empty subset of SPD matrix has unique NNLS solution");
            let mut sum_w = 0.0f64;
            let mut quad = 0.0f64;
            for i in 0..PAD_CUE_COUNT {
                let observed = (mask & (1u8 << i)) != 0;
                if !observed {
                    assert_eq!(
                        w[i], 0.0,
                        "unobserved cue {i} must have weight 0.0 for mask={mask}"
                    );
                } else {
                    assert!(
                        w[i] >= 0.0 && w[i] <= 1.0 + 1e-12,
                        "weight out of [0, 1] for cue {i}, mask={mask}: {}",
                        w[i]
                    );
                }
                sum_w += w[i];
                for j in 0..PAD_CUE_COUNT {
                    quad += w[i] * r_hat[i][j] * w[j];
                }
            }
            assert!(sum_w > 0.0);
            let cal_ratio = quad / sum_w;
            assert!(
                (cal_ratio - 1.0).abs() <= 1e-9,
                "mask={mask}: cal_ratio={cal_ratio} deviated from 1.0"
            );

            // Verify KKT stationarity / dual feasibility on every observed coordinate.
            for i in 0..PAD_CUE_COUNT {
                if (mask & (1u8 << i)) != 0 {
                    let grad_i: f64 =
                        (0..PAD_CUE_COUNT).map(|j| r_hat[i][j] * w[j]).sum::<f64>() - 1.0;
                    assert!(
                        grad_i >= -1e-9,
                        "mask={mask}, cue={i}: dual KKT violation grad_i={grad_i}"
                    );
                    if w[i] > 1e-9 {
                        assert!(
                            grad_i.abs() <= 1e-9,
                            "mask={mask}, cue={i}: complementary slackness violation grad_i={grad_i}"
                        );
                    }
                }
            }

            // Singleton masks must preserve exact weight 1.0.
            if mask.count_ones() == 1 {
                let k = mask.trailing_zeros() as usize;
                assert!(
                    (w[k] - 1.0).abs() <= 1e-12,
                    "singleton mask={mask} must yield w[{k}] == 1.0, got {}",
                    w[k]
                );
            }
        }

        // On the full mask (31), cue 2 is the negative suppressor and must drop to 0.0.
        let w_full = solve_nnls_pad_weights(&r_hat, 31).expect("full mask");
        assert!(
            w_full[2] <= 1e-12,
            "negative-suppressor cue 2 must be zeroed by NNLS QP, got {}",
            w_full[2]
        );

        // Negative empirical off-diagonals are clamped to 0.0 under Ledoit-Wolf shrinkage.
        let mut r_neg = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
        for (i, row) in r_neg.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        r_neg[0][1] = -0.10;
        r_neg[1][0] = -0.10;
        let r_neg_shrunk = ledoit_wolf_shrink_correlation(&r_neg, 0.20)
            .expect("negative empirical off-diagonal clamped to 0");
        assert_eq!(r_neg_shrunk[0][1], 0.0);
        assert_eq!(r_neg_shrunk[1][0], 0.0);

        // Invalid masks, symmetric non-SPD matrices, asymmetric matrices, and invalid shrinkage fail closed.
        assert!(solve_nnls_pad_weights(&r_hat, 0).is_none());
        assert!(solve_nnls_pad_weights(&r_hat, 0x20).is_none());
        let mut bad_sym_non_spd = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
        for (i, row) in bad_sym_non_spd.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        bad_sym_non_spd[0][1] = 1.5;
        bad_sym_non_spd[1][0] = 1.5;
        assert!(solve_nnls_pad_weights(&bad_sym_non_spd, 0b00011).is_none());
        let mut bad_asym = r_hat;
        bad_asym[0][1] = 0.0;
        assert!(solve_nnls_pad_weights(&bad_asym, 0b00011).is_none());
        assert!(ledoit_wolf_shrink_correlation(&r_pad2_emp, -0.1).is_none());
        assert!(ledoit_wolf_shrink_correlation(&r_pad2_emp, 1.1).is_none());
        assert!(ledoit_wolf_shrink_correlation(&r_pad2_emp, f64::NAN).is_none());
    }

    #[test]
    fn pad_fusion_missingness_policy_separates_mcar_from_mnar_and_enforces_quorum() {
        let params = PadFusionParams::default_shadow();
        assert!(PadFusionParams::new(
            params.r_hat,
            params.clip_bounds,
            params.tau_pad,
            params.capacity_margin
        )
        .is_some());
        let secure = PadHardwareManifest::secure_rgb_ir();
        let rgb_only = PadHardwareManifest::convenience_rgb_only();

        // BenignAbstain contributes exact 0.0; extreme +50 / -50 clip to +-B_k.
        let extreme_cues = [
            CueObservation::Observed(50.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(-50.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        let out_ext = fuse_pad_llr(&extreme_cues, &secure, &params);
        assert_eq!(
            out_ext.observed_mask,
            PadCueKind::Radiometry.bit() | PadCueKind::FlirIrPad.bit()
        );
        assert!(!out_ext.runtime_anomaly);
        assert!(out_ext.coverage_ok);
        // Symmetric clip bounds + equal weights cancel +B_0 and -B_3 to exact 0.0.
        assert!(
            out_ext.llr_pad.abs() < 1e-12,
            "expected exact cancellation, got {}",
            out_ext.llr_pad
        );
        assert_eq!(out_ext.weights[PadCueKind::Photometry.index()], 0.0);
        assert_eq!(out_ext.weights[PadCueKind::Stereo.index()], 0.0);
        assert_eq!(out_ext.weights[PadCueKind::RgbVitOrMoire.index()], 0.0);

        // Single-cue clipping check: +50 clips to +B_0, -50 clips to -B_0.
        let pos_single = [
            CueObservation::Observed(50.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        let out_pos = fuse_pad_llr(&pos_single, &secure, &params);
        assert!((out_pos.llr_pad - params.clip_bounds[0]).abs() < 1e-12);
        assert!(!out_pos.coverage_ok);

        let neg_single = [
            CueObservation::Observed(-50.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        let out_neg = fuse_pad_llr(&neg_single, &secure, &params);
        assert!((out_neg.llr_pad + params.clip_bounds[0]).abs() < 1e-12);
        assert!(!out_neg.coverage_ok);

        // All cues absent -> exact 0.0 LLR and fail-closed coverage_ok == false.
        let all_absent = [CueObservation::Absent(CueAbsenceReason::BenignAbstain); PAD_CUE_COUNT];
        let out_empty = fuse_pad_llr(&all_absent, &secure, &params);
        assert_eq!(out_empty.llr_pad, 0.0);
        assert_eq!(out_empty.capacity_nats, 0.0);
        assert_eq!(out_empty.observed_mask, 0);
        assert!(!out_empty.coverage_ok);
        assert!(!out_empty.runtime_anomaly);

        // RuntimeCaptureAnomaly and Observed(NaN) both set runtime_anomaly = true.
        let mnar_cues = [
            CueObservation::Observed(5.0),
            CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(5.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        let out_mnar = fuse_pad_llr(&mnar_cues, &secure, &params);
        assert!(out_mnar.runtime_anomaly);

        let nan_cues = [
            CueObservation::Observed(f64::NAN),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(5.0),
            CueObservation::Observed(5.0),
        ];
        let out_nan = fuse_pad_llr(&nan_cues, &secure, &params);
        assert!(out_nan.runtime_anomaly);
        assert_eq!(out_nan.observed_mask & PadCueKind::Radiometry.bit(), 0);

        // Same-family only (FlirIrPad + RgbVitOrMoire) fails coverage_ok on secure_rgb_ir.
        let single_family = [
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(6.0),
            CueObservation::Observed(6.0),
        ];
        let out_one_fam = fuse_pad_llr(&single_family, &secure, &params);
        assert!(!out_one_fam.runtime_anomaly);
        assert!(!out_one_fam.coverage_ok);

        // Two orthogonal families (one active/3D + one spectral/neural) with enough capacity passes.
        let two_families = [
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(6.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(6.0),
        ];
        let out_two_fam = fuse_pad_llr(&two_families, &secure, &params);
        assert!(!out_two_fam.runtime_anomaly);
        assert!(out_two_fam.coverage_ok);
        assert!(out_two_fam.capacity_nats >= params.tau_pad + params.capacity_margin);

        // Insufficient capacity fails coverage_ok even with two orthogonal families.
        let tight_params = PadFusionParams::new(params.r_hat, [2.0; PAD_CUE_COUNT], 4.0, 1.0)
            .expect("tight capacity params");
        let out_low_cap = fuse_pad_llr(&two_families, &secure, &tight_params);
        assert!(!out_low_cap.coverage_ok);

        // Convenience RGB-only manifest accepts StaticHardwareAbsent on IR cues without runtime_anomaly.
        let rgb_only_cues = [
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Observed(6.0),
        ];
        let out_rgb = fuse_pad_llr(&rgb_only_cues, &rgb_only, &params);
        assert!(!out_rgb.runtime_anomaly);
        assert!(out_rgb.coverage_ok);
        assert!((out_rgb.llr_pad - 6.0).abs() < 1e-12);
    }

    #[test]
    fn pad_fusion_ignores_unattested_cues_outside_available_mask() {
        let params = PadFusionParams::default_shadow();
        let rgb_only = PadHardwareManifest::convenience_rgb_only();

        // Unattested Radiometry (+8.0) must never enter observed_mask, attenuate
        // attested RgbVitOrMoire weight, inject LLR, or break capacity == sum w_k * B_k.
        let spoof_with_unattested = [
            CueObservation::Observed(8.0),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Observed(-2.0),
        ];
        let out = fuse_pad_llr(&spoof_with_unattested, &rgb_only, &params);
        assert_eq!(out.observed_mask, PadCueKind::RgbVitOrMoire.bit());
        assert_eq!(out.weights[PadCueKind::Radiometry.index()], 0.0);
        assert!((out.weights[PadCueKind::RgbVitOrMoire.index()] - 1.0).abs() < 1e-12);
        assert!((out.llr_pad - (-2.0)).abs() < 1e-12);
        assert!(
            (out.capacity_nats - params.clip_bounds[PadCueKind::RgbVitOrMoire.index()]).abs()
                < 1e-12
        );
        assert!(out.coverage_ok);
        assert!(!out.runtime_anomaly);

        // Outer gate must reject as SpoofRejected rather than letting unattested +8.0 override.
        let gate = evaluate_three_class_gate(20.0, 5.0, &out, params.tau_pad);
        assert_eq!(gate.decision, ThreeClassDecision::SpoofRejected);

        // Non-finite Observed still triggers runtime_anomaly; attested RuntimeCaptureAnomaly triggers it too.
        let unattested_nan = [
            CueObservation::Observed(f64::NAN),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Observed(6.0),
        ];
        assert!(fuse_pad_llr(&unattested_nan, &rgb_only, &params).runtime_anomaly);

        let attested_anom = [
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
            CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
        ];
        assert!(fuse_pad_llr(&attested_anom, &rgb_only, &params).runtime_anomaly);
    }

    #[test]
    fn pad_fusion_params_and_custom_manifest_validation_fail_closed() {
        let base = PadFusionParams::default_shadow();
        let secure = PadHardwareManifest::secure_rgb_ir();

        // Scalar parameter bounds.
        assert!(PadFusionParams::new(base.r_hat, base.clip_bounds, 0.0, 1.0).is_none());
        assert!(PadFusionParams::new(base.r_hat, base.clip_bounds, -1.0, 1.0).is_none());
        assert!(PadFusionParams::new(base.r_hat, base.clip_bounds, f64::NAN, 1.0).is_none());
        assert!(PadFusionParams::new(base.r_hat, base.clip_bounds, 4.0, -0.1).is_none());
        assert!(PadFusionParams::new(base.r_hat, base.clip_bounds, 4.0, f64::NAN).is_none());

        let mut bad_clip = base.clip_bounds;
        bad_clip[2] = 0.0;
        assert!(PadFusionParams::new(base.r_hat, bad_clip, 4.0, 1.0).is_none());
        bad_clip[2] = -2.0;
        assert!(PadFusionParams::new(base.r_hat, bad_clip, 4.0, 1.0).is_none());
        bad_clip[2] = f64::INFINITY;
        assert!(PadFusionParams::new(base.r_hat, bad_clip, 4.0, 1.0).is_none());

        // Matrix invariants: exact symmetry, exact unit diagonal, off-diagonals in [0, 1 - 1e-6], SPD.
        let mut r_asym = base.r_hat;
        r_asym[0][1] = 0.28 + 1e-6;
        assert!(PadFusionParams::new(r_asym, base.clip_bounds, 4.0, 1.0).is_none());

        let mut r_non_unit_diag = base.r_hat;
        r_non_unit_diag[0][0] = 1.0 - 5e-7;
        assert!(PadFusionParams::new(r_non_unit_diag, base.clip_bounds, 4.0, 1.0).is_none());

        let mut r_neg_off = base.r_hat;
        r_neg_off[0][1] = -5e-7;
        r_neg_off[1][0] = -5e-7;
        assert!(PadFusionParams::new(r_neg_off, base.clip_bounds, 4.0, 1.0).is_none());

        let mut r_near_one_off = base.r_hat;
        r_near_one_off[0][1] = 1.0 - 1e-7;
        r_near_one_off[1][0] = 1.0 - 1e-7;
        assert!(PadFusionParams::new(r_near_one_off, base.clip_bounds, 4.0, 1.0).is_none());

        let mut r_sym_non_spd = [[0.0f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
        for (i, row) in r_sym_non_spd.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        r_sym_non_spd[0][1] = 0.9;
        r_sym_non_spd[1][0] = 0.9;
        r_sym_non_spd[0][2] = 0.9;
        r_sym_non_spd[2][0] = 0.9;
        assert!(PadFusionParams::new(r_sym_non_spd, base.clip_bounds, 4.0, 1.0).is_none());

        // Manually mutated invalid PadFusionParams must fail closed inside fuse_pad_llr.
        let two_families = [
            CueObservation::Observed(6.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Observed(6.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        let mut mutated_tau = base;
        mutated_tau.tau_pad = 0.0;
        let out_bad_tau = fuse_pad_llr(&two_families, &secure, &mutated_tau);
        assert!(!out_bad_tau.coverage_ok);
        assert_eq!(out_bad_tau.llr_pad, 0.0);
        assert_eq!(out_bad_tau.weights, [0.0; PAD_CUE_COUNT]);
        assert_eq!(out_bad_tau.capacity_nats, 0.0);

        let mut mutated_r = base;
        mutated_r.r_hat = r_neg_off;
        let out_bad_r = fuse_pad_llr(&two_families, &secure, &mutated_r);
        assert!(!out_bad_r.coverage_ok);
        assert_eq!(out_bad_r.llr_pad, 0.0);

        // Custom manifest with require_two_families == true and overlapping family masks
        // must fail closed on a single cue (and cannot bypass two-family orthogonality).
        let overlap_manifest = PadHardwareManifest {
            require_two_families: true,
            min_observed_cues: 1,
            active_geom_mask: PadCueKind::Radiometry.bit(),
            spectral_neural_mask: PadCueKind::Radiometry.bit(),
            available_mask: ALL_CUES_MASK,
        };
        let single_cue = [
            CueObservation::Observed(6.0),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
            CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        ];
        assert!(!fuse_pad_llr(&single_cue, &overlap_manifest, &base).coverage_ok);
        assert!(!fuse_pad_llr(&two_families, &overlap_manifest, &base).coverage_ok);
    }

    #[test]
    fn three_class_gate_fails_closed_and_obeys_pinned_precedence() {
        let tau_id = 5.0;
        let tau_pad = 4.0;

        // bayes_three_class_margin fails closed to NEG_INFINITY on non-finite args or tau <= 0.
        assert_eq!(
            bayes_three_class_margin(f64::NAN, tau_id, 6.0, tau_pad),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(6.0, f64::NAN, 6.0, tau_pad),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(6.0, tau_id, f64::INFINITY, tau_pad),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(6.0, tau_id, 6.0, f64::NEG_INFINITY),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(10.0, 0.0, 10.0, tau_pad),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(10.0, -1.0, 10.0, tau_pad),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(10.0, tau_id, 10.0, 0.0),
            f64::NEG_INFINITY
        );
        assert_eq!(
            bayes_three_class_margin(10.0, tau_id, 10.0, -0.5),
            f64::NEG_INFINITY
        );

        let make_pad = |llr_pad: f64, coverage_ok: bool, runtime_anomaly: bool| PadFusionOutput {
            llr_pad,
            weights: [0.0; PAD_CUE_COUNT],
            observed_mask: 0b01001,
            capacity_nats: 12.0,
            coverage_ok,
            runtime_anomaly,
        };

        // Hard vetoes and double-borderline tightening.
        let spoof_veto = evaluate_three_class_gate(
            1000.0,
            tau_id,
            &make_pad(tau_pad - 0.1, true, false),
            tau_pad,
        );
        assert!(spoof_veto.llr_margin < 0.0);
        assert_eq!(spoof_veto.decision, ThreeClassDecision::SpoofRejected);

        let id_veto = evaluate_three_class_gate(
            tau_id - 0.1,
            tau_id,
            &make_pad(1000.0, true, false),
            tau_pad,
        );
        assert!(id_veto.llr_margin < 0.0);
        assert_eq!(id_veto.decision, ThreeClassDecision::IdentityRejected);

        let double_borderline = evaluate_three_class_gate(
            tau_id + 0.5,
            tau_id,
            &make_pad(tau_pad + 0.5, true, false),
            tau_pad,
        );
        assert!(double_borderline.llr_margin < 0.0);
        assert_eq!(
            double_borderline.decision,
            ThreeClassDecision::JointMarginRejected
        );

        let clear_accept = evaluate_three_class_gate(
            tau_id + 5.0,
            tau_id,
            &make_pad(tau_pad + 0.2, true, false),
            tau_pad,
        );
        assert!(clear_accept.llr_margin > 0.0);
        assert_eq!(clear_accept.decision, ThreeClassDecision::Accept);

        // Pinned 8-step rejection precedence (each step beats all lower-precedence failures):
        // Step 1: RuntimeCaptureAnomaly beats InsufficientPadCoverage + NaN + threshold failures.
        let step1 =
            evaluate_three_class_gate(f64::NAN, -1.0, &make_pad(f64::NAN, false, true), -1.0);
        assert_eq!(step1.decision, ThreeClassDecision::RuntimeCaptureAnomaly);

        // Step 2: InsufficientPadCoverage beats invalid/non-finite pad + id.
        let step2 =
            evaluate_three_class_gate(f64::NAN, -1.0, &make_pad(f64::NAN, false, false), -1.0);
        assert_eq!(step2.decision, ThreeClassDecision::InsufficientPadCoverage);

        // Step 3: invalid/non-finite pad or tau_pad <= 0 beats invalid id.
        let step3a =
            evaluate_three_class_gate(f64::NAN, -1.0, &make_pad(f64::NAN, true, false), tau_pad);
        assert_eq!(step3a.decision, ThreeClassDecision::SpoofRejected);
        let step3b = evaluate_three_class_gate(f64::NAN, -1.0, &make_pad(10.0, true, false), 0.0);
        assert_eq!(step3b.decision, ThreeClassDecision::SpoofRejected);

        // Step 4: invalid/non-finite id or tau_id <= 0 beats pad.llr_pad <= tau_pad.
        let step4a = evaluate_three_class_gate(
            f64::NAN,
            tau_id,
            &make_pad(tau_pad - 2.0, true, false),
            tau_pad,
        );
        assert_eq!(step4a.decision, ThreeClassDecision::IdentityRejected);
        let step4b =
            evaluate_three_class_gate(10.0, 0.0, &make_pad(tau_pad - 2.0, true, false), tau_pad);
        assert_eq!(step4b.decision, ThreeClassDecision::IdentityRejected);

        // Step 5: pad.llr_pad <= tau_pad beats llr_id <= tau_id.
        let step5 = evaluate_three_class_gate(
            tau_id - 2.0,
            tau_id,
            &make_pad(tau_pad, true, false),
            tau_pad,
        );
        assert_eq!(step5.decision, ThreeClassDecision::SpoofRejected);

        // Step 6: llr_id <= tau_id (with pad.llr_pad > tau_pad).
        let step6 = evaluate_three_class_gate(
            tau_id,
            tau_id,
            &make_pad(tau_pad + 3.0, true, false),
            tau_pad,
        );
        assert_eq!(step6.decision, ThreeClassDecision::IdentityRejected);

        // Step 7: margin <= 0.0 (both strictly > tau, including exact margin == 0.0 boundary).
        let step7 = evaluate_three_class_gate(
            tau_id + 0.6,
            tau_id,
            &make_pad(tau_pad + 0.6, true, false),
            tau_pad,
        );
        assert!(step7.llr_margin < 0.0);
        assert_eq!(step7.decision, ThreeClassDecision::JointMarginRejected);

        let ln2 = std::f64::consts::LN_2;
        let step7_exact_zero =
            evaluate_three_class_gate(2.0 * ln2, ln2, &make_pad(2.0 * ln2, true, false), ln2);
        assert_eq!(step7_exact_zero.llr_margin, 0.0);
        assert_eq!(
            step7_exact_zero.decision,
            ThreeClassDecision::JointMarginRejected
        );

        // Step 8: Accept.
        let step8 = evaluate_three_class_gate(
            tau_id + 2.0,
            tau_id,
            &make_pad(tau_pad + 2.0, true, false),
            tau_pad,
        );
        assert_eq!(step8.decision, ThreeClassDecision::Accept);

        // ADR-0008 log_tag verification across all 6 variants.
        let expected_tags = [
            (ThreeClassDecision::Accept, "accept"),
            (ThreeClassDecision::IdentityRejected, "id_rej"),
            (ThreeClassDecision::SpoofRejected, "pad_rej"),
            (ThreeClassDecision::JointMarginRejected, "margin_rej"),
            (ThreeClassDecision::InsufficientPadCoverage, "pad_cov_low"),
            (ThreeClassDecision::RuntimeCaptureAnomaly, "capture_anom"),
        ];
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        for (variant, expected) in expected_tags {
            let tag = variant.log_tag();
            assert_eq!(tag, expected);
            let lower = tag.to_ascii_lowercase();
            for word in forbidden {
                assert!(
                    !lower.contains(word),
                    "log_tag {tag:?} contains ADR-0008 forbidden substring {word:?}"
                );
            }
        }
    }

    #[test]
    fn evaluate_t_eer_interpolates_false_accept_classes_before_max_on_ties() {
        // When the dominant false-accept class switches across a tie block,
        // interpolating P_fa_non and P_fa_spf separately yields exact t-EER = 0.5
        // (not 2/3 from linearly interpolating the kinked max).
        let target = [(2.0, 1.0), (1.0, 1.0)];
        let nontarget = [(2.0, 1.0), (2.0, 1.0)];
        let spoof = [(0.0, 1.0), (1.0, 2.0)];
        let t_eer = evaluate_t_eer(&target, &nontarget, &spoof).expect("valid t-EER");
        assert!(
            (t_eer - 0.5).abs() <= 1e-12,
            "expected exact tied-score t-EER 0.5, got {t_eer}"
        );
    }

    #[test]
    fn pad_hardware_manifest_secure_dark_ir_only_reaches_three_class_verdicts() {
        let dark = PadHardwareManifest::secure_dark_ir_only();
        assert!(!dark.require_two_families);
        assert_eq!(dark.min_observed_cues, 1);
        assert_eq!(
            dark.active_geom_mask,
            PadCueKind::Radiometry.bit() | PadCueKind::Photometry.bit()
        );
        assert_eq!(dark.spectral_neural_mask, PadCueKind::FlirIrPad.bit());
        assert_eq!(
            dark.available_mask,
            PadCueKind::Radiometry.bit()
                | PadCueKind::Photometry.bit()
                | PadCueKind::FlirIrPad.bit()
        );

        let lit = PadHardwareManifest::secure_rgb_ir();
        assert!(lit.require_two_families);
        assert_eq!(lit.min_observed_cues, 2);

        let params = PadFusionParams::default_shadow();
        let mut live_cues =
            [CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent); PAD_CUE_COUNT];
        live_cues[PadCueKind::Radiometry.index()] =
            CueObservation::Absent(CueAbsenceReason::BenignAbstain);
        live_cues[PadCueKind::Photometry.index()] =
            CueObservation::Absent(CueAbsenceReason::BenignAbstain);
        live_cues[PadCueKind::FlirIrPad.index()] = CueObservation::Observed(6.0);
        let pad_live = fuse_pad_llr(&live_cues, &dark, &params);
        assert!(pad_live.coverage_ok);
        assert!(!pad_live.runtime_anomaly);
        let gate_live = evaluate_three_class_gate(8.0, 4.0, &pad_live, params.tau_pad);
        assert_eq!(gate_live.decision, ThreeClassDecision::Accept);

        let mut spoof_cues = live_cues;
        spoof_cues[PadCueKind::FlirIrPad.index()] = CueObservation::Observed(-6.0);
        let pad_spoof = fuse_pad_llr(&spoof_cues, &dark, &params);
        assert!(pad_spoof.coverage_ok);
        let gate_spoof = evaluate_three_class_gate(8.0, 4.0, &pad_spoof, params.tau_pad);
        assert_eq!(gate_spoof.decision, ThreeClassDecision::SpoofRejected);

        let mut anom_cues = live_cues;
        anom_cues[PadCueKind::Radiometry.index()] =
            CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly);
        let pad_anom = fuse_pad_llr(&anom_cues, &dark, &params);
        assert!(pad_anom.runtime_anomaly);
        let gate_anom = evaluate_three_class_gate(8.0, 4.0, &pad_anom, params.tau_pad);
        assert_eq!(
            gate_anom.decision,
            ThreeClassDecision::RuntimeCaptureAnomaly
        );
    }
}

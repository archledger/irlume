// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline pooled Clopper-Pearson PAC/RCPS calibration, identity-level FMR
//! audits, asymmetric Mondrian/clustered/overlapping BPCER calibration, and
//! deterministic 4-channel Simple Jumper Conditional CTM drift guardrails
//! (`Track 3.4`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! and zero `subtle` coupling (`ADR-0049`).

/// Number of betting grid points in each Simple Jumper Conditional CTM channel.
pub const CTM_JUMPER_GRID_LEN: usize = 4;

/// Number of orthogonal telemetry channels in [`ParallelDriftGuardrail`].
pub const CTM_CHANNEL_COUNT: usize = 4;

/// Minimum fixed reference pool length `|D_0|` for [`ConditionalCtmChannel`].
pub const CTM_MIN_REF_POOL_LEN: usize = 500;

/// Default Simple Jumper change-point renewal probability `J = 0.01`.
pub const CTM_DEFAULT_JUMP_RATE: f64 = 0.01;

/// Lanczos `g = 7` parameter for the 9-term Paul Godfrey approximation.
const LANCZOS_G: f64 = 7.0;

/// Exact 9-term Paul Godfrey Lanczos coefficients (`g = 7`).
const LANCZOS_COEFFS: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.520_368_121_885_1,
    -1_259.139_216_722_402_8,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507_343_278_686_905,
    -0.138_571_095_265_720_12,
    9.984_369_578_019_572e-6,
    1.505_632_735_149_311_6e-7,
];

/// Minimum stratum size to enter k-means clustering when larger strata exist
/// (ultra-rare strata below this size route to a pooled `null` cluster).
const CLUSTERED_RARE_MIN_LEN: usize = 10;

/// Maximum deterministic Lloyd iterations for Clustered Conformal k-means.
const KMEANS_MAX_ITERS: usize = 50;

/// Maximum deterministic IRLS iterations for smooth pinball quantile regression.
const QR_IRLS_MAX_ITERS: usize = 60;

/// Ridge stabilization added to the IRLS normal matrix for collinear features.
const QR_RIDGE_LAMBDA: f64 = 1e-6;

/// Minimum Cholesky pivot floor for dense IRLS normal equations.
const QR_SPD_PIVOT_FLOOR: f64 = 1e-12;

/// Pure-Rust 9-term Lanczos approximation (`g = 7`) for `ln(Gamma(z))`.
///
/// Uses Euler's reflection formula on `0.0 < z < 0.5` and direct 9-term
/// Lanczos evaluation on `z >= 0.5`. Returns `f64::NAN` for non-finite inputs
/// or `z <= 0.0`.
#[must_use]
pub fn ln_gamma(z: f64) -> f64 {
    if !z.is_finite() || z <= 0.0 {
        return f64::NAN;
    }
    if z < 0.5 {
        let sin_pi_z = (std::f64::consts::PI * z).sin();
        if !sin_pi_z.is_finite() || sin_pi_z <= 0.0 {
            return f64::NAN;
        }
        return std::f64::consts::PI.ln() - sin_pi_z.ln() - ln_gamma_ge_half(1.0 - z);
    }
    ln_gamma_ge_half(z)
}

/// Core 9-term Lanczos evaluation on `z >= 0.5`.
fn ln_gamma_ge_half(z: f64) -> f64 {
    let zm1 = z - 1.0;
    let mut x = LANCZOS_COEFFS[0];
    for (idx, &coeff) in LANCZOS_COEFFS.iter().enumerate().skip(1) {
        x += coeff / (zm1 + idx as f64);
    }
    let t = zm1 + LANCZOS_G + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (zm1 + 0.5) * t.ln() - t + x.ln()
}

/// Numerically stable `ln(exp(a) + exp(b))` handling `-inf`, `+inf`, and `NaN`.
#[must_use]
pub fn log_add_exp(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        return f64::NAN;
    }
    if a == f64::NEG_INFINITY {
        return b;
    }
    if b == f64::NEG_INFINITY {
        return a;
    }
    if a == f64::INFINITY || b == f64::INFINITY {
        return f64::INFINITY;
    }
    let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
    hi + (lo - hi).exp().ln_1p()
}

/// Returns `true` iff every element is finite and non-decreasing.
fn is_sorted_finite(values: &[f64]) -> bool {
    if !values.iter().all(|v| v.is_finite()) {
        return false;
    }
    values.windows(2).all(|w| w[0] <= w[1])
}

/// Marginal split conformal upper quantile `S_(ceil((n + 1) * (1 - alpha)))`.
///
/// Returns `None` on empty, unsorted, non-finite slices or invalid `alpha`
/// outside `(0, 1)`. Returns `Some(f64::INFINITY)` when `n < 1/alpha - 1`.
#[must_use]
pub fn split_conformal_quantile(sorted_scores: &[f64], alpha: f64) -> Option<f64> {
    if sorted_scores.is_empty() || !is_sorted_finite(sorted_scores) {
        return None;
    }
    if !alpha.is_finite() || alpha <= 0.0 || alpha >= 1.0 {
        return None;
    }
    let n = sorted_scores.len();
    let k_raw = ((n as f64 + 1.0) * (1.0 - alpha)).ceil();
    if !k_raw.is_finite() || k_raw > (n as f64) {
        return Some(f64::INFINITY);
    }
    let k_one_based = (k_raw as usize).max(1);
    Some(sorted_scores[k_one_based - 1])
}

/// Exact Clopper-Pearson `(alpha, delta)`-PAC / RCPS calibration result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PacConformalBound {
    /// Certified threshold `S_(n - k_err)`.
    pub threshold: f64,
    /// Number of independent calibration scores `n`.
    pub n_cal: usize,
    /// Maximum certified tail errors `k_err` satisfying `P(Bin(n, alpha) <= k_err) <= delta`.
    pub k_err: usize,
    /// Target risk level `alpha in (0, 1)`.
    pub alpha: f64,
    /// Failure probability `delta in (0, 1)` (confidence `1 - delta`).
    pub delta: f64,
    /// Exact achieved confidence `1 - P(Bin(n, alpha) <= k_err) >= 1 - delta`.
    pub achieved_confidence: f64,
}

/// Pure-Rust 9-term Lanczos `ln_gamma` + log-space `log_add_exp`
/// Clopper-Pearson `(alpha, delta)`-PAC / RCPS threshold.
///
/// Validates non-empty finite sorted input and `alpha, delta in (0, 1)`.
/// Returns `None` if input validation fails or if `n` cannot certify
/// `(alpha, delta)` even at `k_err = 0` (rejecting per-user `n = 5..10` claims).
#[must_use]
pub fn pac_clopper_pearson_threshold(
    sorted_scores: &[f64],
    alpha: f64,
    delta: f64,
) -> Option<PacConformalBound> {
    if sorted_scores.is_empty() || !is_sorted_finite(sorted_scores) {
        return None;
    }
    if !alpha.is_finite()
        || !delta.is_finite()
        || alpha <= 0.0
        || alpha >= 1.0
        || delta <= 0.0
        || delta >= 1.0
    {
        return None;
    }

    let n = sorted_scores.len();
    let n_f = n as f64;
    let ln_delta = delta.ln();
    let ln_alpha = alpha.ln();
    let ln_1m_alpha = (-alpha).ln_1p();

    let mut log_cdf = n_f * ln_1m_alpha;
    if !log_cdf.is_finite() || log_cdf > ln_delta {
        return None;
    }

    let ln_n_fact = ln_gamma(n_f + 1.0);
    if !ln_n_fact.is_finite() {
        return None;
    }

    let mut best_k = 0usize;
    let mut best_log_cdf = log_cdf;

    for j in 1..n {
        let j_f = j as f64;
        let rem_f = (n - j) as f64;
        let log_pmf = ln_n_fact - ln_gamma(j_f + 1.0) - ln_gamma(rem_f + 1.0)
            + j_f * ln_alpha
            + rem_f * ln_1m_alpha;
        let next_log_cdf = log_add_exp(log_cdf, log_pmf);
        if !next_log_cdf.is_finite() {
            return None;
        }
        if next_log_cdf <= ln_delta {
            log_cdf = next_log_cdf;
            best_k = j;
            best_log_cdf = next_log_cdf;
        } else {
            break;
        }
    }

    let achieved_confidence = (1.0 - best_log_cdf.exp()).clamp(0.0, 1.0);
    let threshold = sorted_scores[n - 1 - best_k];
    Some(PacConformalBound {
        threshold,
        n_cal: n,
        k_err: best_k,
        alpha,
        delta,
        achieved_confidence,
    })
}

/// Exact `(1 - delta)` Clopper-Pearson upper risk floor `1 - delta^(1/n)` at `k = 0`.
///
/// Returns `None` if `n == 0` or `delta` is not finite in `(0, 1)`.
#[must_use]
pub fn zero_error_pac_risk_floor(n: usize, delta: f64) -> Option<f64> {
    if n == 0 || !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
        return None;
    }
    let floor = -((delta.ln() / (n as f64)).exp_m1());
    if floor.is_finite() {
        Some(floor.clamp(0.0, 1.0))
    } else {
        None
    }
}

/// Exact log binomial CDF `ln P(Bin(n, p) <= k)` summed strictly in log space.
fn log_binom_cdf(n: usize, k: usize, p: f64) -> f64 {
    if k >= n {
        return 0.0;
    }
    let n_f = n as f64;
    let ln_p = p.ln();
    let ln_1mp = (-p).ln_1p();
    let ln_n_fact = ln_gamma(n_f + 1.0);
    let mut log_cdf = n_f * ln_1mp;
    for j in 1..=k {
        let j_f = j as f64;
        let rem_f = (n - j) as f64;
        let log_pmf =
            ln_n_fact - ln_gamma(j_f + 1.0) - ln_gamma(rem_f + 1.0) + j_f * ln_p + rem_f * ln_1mp;
        log_cdf = log_add_exp(log_cdf, log_pmf);
    }
    log_cdf
}

/// Exact one-sided Clopper-Pearson `(1 - delta)` upper confidence bound on a
/// binomial proportion given `k` failures out of `n` independent trials.
fn clopper_pearson_upper_proportion(k: usize, n: usize, delta: f64) -> Option<f64> {
    if n == 0 || k > n || !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
        return None;
    }
    if k == n {
        return Some(1.0);
    }
    if k == 0 {
        return zero_error_pac_risk_floor(n, delta);
    }
    let target = delta.ln();
    let mut lo = (k as f64) / (n as f64);
    let mut hi = 1.0_f64;
    for _ in 0..64 {
        let mid = 0.5 * (lo + hi);
        if mid <= lo || mid >= hi {
            break;
        }
        let log_c = log_binom_cdf(n, k, mid);
        if log_c > target {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(hi.clamp(0.0, 1.0))
}

/// Identity-level U-conformal FMR audit (Khazem 2026): rejects naive all-pairs
/// binomial certification claims.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IdentityFmrAudit {
    /// Number of distinct identities `m`.
    pub n_identities: usize,
    /// Total impostor pair score count provided.
    pub total_impostor_pairs: usize,
    /// Exact identity-level U-conformal minimum alpha `(2m + 1) / C(m + 2, 2)`.
    pub u_conformal_min_alpha: f64,
    /// Whether `target_alpha` is certifiable at identity level with a finite threshold.
    pub target_alpha_certifiable: bool,
    /// Certified identity-level threshold when `target_alpha_certifiable == true`.
    pub threshold: Option<f64>,
}

/// Audits identity-level FMR certifiability using the Khazem (2026) U-conformal
/// identity resolution floor `(2m + 1) / C(m + 2, 2) ~= 4 / (m + 2)`.
///
/// Returns `None` if `n_identities < 2`, `sorted_impostor_scores` is empty,
/// unsorted, or non-finite, or `target_alpha` is outside `(0, 1)`.
#[must_use]
pub fn audit_identity_level_fmr(
    n_identities: usize,
    sorted_impostor_scores: &[f64],
    target_alpha: f64,
) -> Option<IdentityFmrAudit> {
    if n_identities < 2
        || sorted_impostor_scores.is_empty()
        || !is_sorted_finite(sorted_impostor_scores)
        || !target_alpha.is_finite()
        || target_alpha <= 0.0
        || target_alpha >= 1.0
    {
        return None;
    }

    let m = n_identities as f64;
    let u_conformal_min_alpha = (2.0 * (2.0 * m + 1.0)) / ((m + 1.0) * (m + 2.0));
    let effective_alpha = target_alpha - u_conformal_min_alpha;
    let (target_alpha_certifiable, threshold) = if effective_alpha > 0.0 {
        match split_conformal_quantile(sorted_impostor_scores, effective_alpha) {
            Some(q) if q.is_finite() => (true, Some(q)),
            _ => (false, None),
        }
    } else {
        (false, None)
    };

    Some(IdentityFmrAudit {
        n_identities,
        total_impostor_pairs: sorted_impostor_scores.len(),
        u_conformal_min_alpha,
        target_alpha_certifiable,
        threshold,
    })
}

/// Per-stratum bona fide BPCER audit evaluated at the fixed worst-case PAI bar.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StratumBpcerReport {
    /// Demographic, lighting, or sensor stratum label.
    pub name: &'static str,
    /// Number of bona fide samples in the stratum.
    pub n_samples: usize,
    /// Empirical BPCER (`score <= worst_case_pai_threshold`) at the fixed security bar.
    pub empirical_bpcer: f64,
    /// Exact one-sided Clopper-Pearson upper confidence bound on stratum BPCER.
    pub pac_upper_bpcer: Option<f64>,
}

/// Deterministic split-fold Clustered Conformal group summary (Ding et al. 2023).
#[derive(Clone, Debug, PartialEq)]
pub struct ClusteredConformalGroup {
    /// Deterministic sequential cluster identifier.
    pub cluster_id: usize,
    /// Bona fide strata grouped into this cluster.
    pub member_strata: Vec<&'static str>,
    /// Number of calibration-fold (`D_2`) samples pooled in this cluster.
    pub n_cal: usize,
    /// Cluster-conditional lower-tail conformal quantile at level `alpha_bpcer`.
    pub quantile: f64,
}

/// Per-PAI-species worst-case security anchor + Asymmetric Mondrian BPCER audit report.
#[derive(Clone, Debug, PartialEq)]
pub struct AsymmetricConformalAudit {
    /// Strict maximum `(alpha_apcer, delta_apcer)`-PAC threshold across all PAI species.
    pub worst_case_pai_threshold: f64,
    /// Name of the PAI species attaining `worst_case_pai_threshold`.
    pub worst_case_pai_name: &'static str,
    /// Per-stratum BPCER measurements at the fixed `worst_case_pai_threshold`.
    pub stratum_bpcers: Vec<StratumBpcerReport>,
    /// Deterministic split-fold Clustered Conformal bona fide groups.
    pub clustered_quantiles: Vec<ClusteredConformalGroup>,
    /// Pinball-loss overlapping-group conditional quantile regression weights.
    pub overlapping_qr_weights: Vec<f64>,
}

/// Deterministic empirical quantile on a non-empty sorted finite slice.
fn empirical_quantile_sorted(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let pos = (p.clamp(0.0, 1.0)) * ((n - 1) as f64);
    let lo = (pos.floor() as usize).min(n - 1);
    let hi = (lo + 1).min(n - 1);
    let frac = pos - (lo as f64);
    sorted[lo] + frac * (sorted[hi] - sorted[lo])
}

/// Lower-tail bona fide split conformal quantile guaranteeing
/// `P(S_bf < q) <= alpha_bpcer` via negation duality (`q = -Q_{1-alpha}(-S_bf)`).
fn lower_tail_conformal_quantile(raw_scores: &[f64], alpha_bpcer: f64) -> Option<f64> {
    if raw_scores.is_empty() {
        return None;
    }
    let mut neg: Vec<f64> = raw_scores.iter().map(|&s| -s).collect();
    neg.sort_by(f64::total_cmp);
    let q_neg = split_conformal_quantile(&neg, alpha_bpcer)?;
    Some(-q_neg)
}

/// Squared Euclidean distance between two 4-quantile stratum embeddings.
fn sq_dist_4(a: &[f64; 4], b: &[f64; 4]) -> f64 {
    let mut acc = 0.0;
    for i in 0..4 {
        let d = a[i] - b[i];
        acc += d * d;
    }
    acc
}

/// Dense symmetric positive-definite Cholesky solver for overlapping-group QR
/// normal equations (`d x d` row-major matrix).
fn solve_spd_dense(mat: &[f64], rhs: &[f64], d: usize) -> Option<Vec<f64>> {
    let mut l = vec![0.0_f64; d * d];
    for i in 0..d {
        for j in 0..=i {
            let mut sum = mat[i * d + j];
            for k in 0..j {
                sum -= l[i * d + k] * l[j * d + k];
            }
            if i == j {
                if !sum.is_finite() || sum <= QR_SPD_PIVOT_FLOOR {
                    return None;
                }
                l[i * d + j] = sum.sqrt();
            } else {
                l[i * d + j] = sum / l[j * d + j];
            }
        }
    }
    let mut y = vec![0.0_f64; d];
    for i in 0..d {
        let mut sum = rhs[i];
        for j in 0..i {
            sum -= l[i * d + j] * y[j];
        }
        y[i] = sum / l[i * d + i];
    }
    let mut x = vec![0.0_f64; d];
    for i in (0..d).rev() {
        let mut sum = y[i];
        for j in (i + 1)..d {
            sum -= l[j * d + i] * x[j];
        }
        let val = sum / l[i * d + i];
        if !val.is_finite() {
            return None;
        }
        x[i] = val;
    }
    Some(x)
}

/// Deterministic smooth pinball-loss quantile regression (MM/IRLS) with Duchi
/// sample-conditional level scaling `q_duchi = clamp(alpha - d / (n + 1), 1/(n+1), 1 - 1/(n+1))`.
fn fit_overlapping_quantile_regression(
    overlapping_features: &[(&[f64], f64)],
    alpha_bpcer: f64,
) -> Option<Vec<f64>> {
    if overlapping_features.is_empty() {
        return Some(Vec::new());
    }
    let d = overlapping_features[0].0.len();
    if d == 0 {
        return None;
    }
    let n = overlapping_features.len();
    let mut y_mean = 0.0_f64;
    for &(phi, y) in overlapping_features {
        if phi.len() != d || !y.is_finite() || !phi.iter().all(|v| v.is_finite()) {
            return None;
        }
        y_mean += y;
    }
    y_mean /= n as f64;
    let mut y_var = 0.0_f64;
    for &(_, y) in overlapping_features {
        let diff = y - y_mean;
        y_var += diff * diff;
    }
    let y_scale = (y_var / (n as f64)).sqrt().max(1.0);
    let eps = 1e-4 * y_scale;
    let eps_sq = eps * eps;

    let inv_np1 = 1.0 / ((n + 1) as f64);
    let q_duchi = (alpha_bpcer - (d as f64) * inv_np1).clamp(inv_np1, 1.0 - inv_np1);
    let q_shift = q_duchi - 0.5;
    let inv_n = 1.0 / (n as f64);

    let mut theta = vec![0.0_f64; d];
    let mut h_mat = vec![0.0_f64; d * d];
    let mut rhs = vec![0.0_f64; d];

    for _ in 0..QR_IRLS_MAX_ITERS {
        h_mat.fill(0.0);
        rhs.fill(0.0);
        for diag in 0..d {
            h_mat[diag * d + diag] = QR_RIDGE_LAMBDA;
        }
        for &(phi, y) in overlapping_features {
            let mut pred = 0.0;
            for j in 0..d {
                pred += phi[j] * theta[j];
            }
            let r = y - pred;
            let w = 0.5 / (r * r + eps_sq).sqrt();
            let scaled_w = inv_n * w;
            let rhs_scale = inv_n * (w * y + q_shift);
            for j in 0..d {
                let pj = phi[j];
                rhs[j] += rhs_scale * pj;
                let row_off = j * d;
                for k in 0..=j {
                    h_mat[row_off + k] += scaled_w * pj * phi[k];
                }
            }
        }
        for j in 0..d {
            for k in (j + 1)..d {
                h_mat[j * d + k] = h_mat[k * d + j];
            }
        }

        let next_theta = solve_spd_dense(&h_mat, &rhs, d)?;
        let mut max_step = 0.0_f64;
        for j in 0..d {
            let step = (next_theta[j] - theta[j]).abs();
            if step > max_step {
                max_step = step;
            }
        }
        theta = next_theta;
        if max_step <= 1e-10 {
            break;
        }
    }

    if theta.iter().all(|v| v.is_finite()) {
        Some(theta)
    } else {
        None
    }
}

/// Evaluates ISO/IEC 30107-3 worst-case PAI security anchoring, per-stratum
/// BPCER auditing at that fixed bar, deterministic split-fold Clustered
/// Conformal grouping (Ding et al. 2023), and overlapping-group conditional
/// quantile regression (Gibbs-Cherian-Candes 2025; Duchi 2025).
///
/// Score orientation: higher score = more bona fide (accept iff
/// `score > worst_case_pai_threshold`, so PAI false accept is `score > tau`
/// and bona fide false reject / BPCER is `score <= tau`). Never loosens
/// `worst_case_pai_threshold` for any bona fide stratum.
///
/// Returns `None` if any input slice is empty or non-finite, any PAI species
/// fails `(alpha_apcer, delta_apcer)`-PAC certification, `n_clusters == 0`,
/// any level parameter is outside `(0, 1)`, or `overlapping_features` has
/// ragged/empty/non-finite rows.
#[must_use]
pub fn evaluate_asymmetric_conformal_audit(
    pai_species_scores: &[(&'static str, &[f64])],
    bonafide_strata: &[(&'static str, &[f64])],
    overlapping_features: &[(&[f64], f64)],
    alpha_apcer: f64,
    delta_apcer: f64,
    alpha_bpcer: f64,
    n_clusters: usize,
) -> Option<AsymmetricConformalAudit> {
    if pai_species_scores.is_empty() || bonafide_strata.is_empty() || n_clusters == 0 {
        return None;
    }
    if !alpha_apcer.is_finite()
        || !delta_apcer.is_finite()
        || !alpha_bpcer.is_finite()
        || alpha_apcer <= 0.0
        || alpha_apcer >= 1.0
        || delta_apcer <= 0.0
        || delta_apcer >= 1.0
        || alpha_bpcer <= 0.0
        || alpha_bpcer >= 1.0
    {
        return None;
    }

    // 1. Worst-case PAI anchor: strict max_c across all PAI species.
    let mut worst_case_pai_threshold = f64::NEG_INFINITY;
    let mut worst_case_pai_name = "";
    for &(species_name, scores) in pai_species_scores {
        if scores.is_empty() || !scores.iter().all(|v| v.is_finite()) {
            return None;
        }
        let mut sorted = scores.to_vec();
        sorted.sort_by(f64::total_cmp);
        let bound = pac_clopper_pearson_threshold(&sorted, alpha_apcer, delta_apcer)?;
        if bound.threshold > worst_case_pai_threshold {
            worst_case_pai_threshold = bound.threshold;
            worst_case_pai_name = species_name;
        }
    }

    // 2. Per-stratum BPCER audit at the fixed worst-case PAI bar.
    let mut stratum_bpcers = Vec::with_capacity(bonafide_strata.len());
    for &(stratum_name, scores) in bonafide_strata {
        if scores.is_empty() || !scores.iter().all(|v| v.is_finite()) {
            return None;
        }
        let n_samples = scores.len();
        let n_rejected = scores
            .iter()
            .filter(|&&s| s <= worst_case_pai_threshold)
            .count();
        let empirical_bpcer = (n_rejected as f64) / (n_samples as f64);
        let pac_upper_bpcer = clopper_pearson_upper_proportion(n_rejected, n_samples, delta_apcer);
        stratum_bpcers.push(StratumBpcerReport {
            name: stratum_name,
            n_samples,
            empirical_bpcer,
            pac_upper_bpcer,
        });
    }

    // 3. Deterministic split-fold Clustered Conformal Prediction (D_1 / D_2).
    let has_non_rare = bonafide_strata
        .iter()
        .any(|(_, s)| s.len() >= CLUSTERED_RARE_MIN_LEN);

    let mut clusterable_indices: Vec<usize> = Vec::new();
    let mut clusterable_embeds: Vec<[f64; 4]> = Vec::new();
    let mut clusterable_d2: Vec<Vec<f64>> = Vec::new();
    let mut rare_indices: Vec<usize> = Vec::new();
    let mut rare_d2: Vec<f64> = Vec::new();

    for (idx, &(_, scores)) in bonafide_strata.iter().enumerate() {
        let mut d1 = Vec::with_capacity(scores.len().div_ceil(2));
        let mut d2 = Vec::with_capacity(scores.len() / 2 + 1);
        for (i, &s) in scores.iter().enumerate() {
            if scores.len() == 1 || i % 2 == 1 {
                d2.push(s);
            } else {
                d1.push(s);
            }
        }
        // Singleton strata (`d1.is_empty()`) cannot form an independent D_1 / D_2
        // split; route them directly to the pooled rare/unclustered fallback
        // without copying D_2 calibration scores into D_1 for clustering.
        if d1.is_empty() || (has_non_rare && scores.len() < CLUSTERED_RARE_MIN_LEN) {
            rare_indices.push(idx);
            rare_d2.extend_from_slice(&d2);
        } else {
            d1.sort_by(f64::total_cmp);
            let embed = [
                empirical_quantile_sorted(&d1, 0.10),
                empirical_quantile_sorted(&d1, 0.25),
                empirical_quantile_sorted(&d1, 0.50),
                empirical_quantile_sorted(&d1, 0.75),
            ];
            clusterable_indices.push(idx);
            clusterable_embeds.push(embed);
            clusterable_d2.push(d2);
        }
    }

    let mut clustered_quantiles: Vec<ClusteredConformalGroup> = Vec::new();
    let mut next_cluster_id = 0usize;
    if !clusterable_indices.is_empty() {
        let m = clusterable_indices.len();
        let k_eff = n_clusters.min(m);

        // Deterministic farthest-point initialization starting from smallest q50.
        let mut chosen = Vec::with_capacity(k_eff);
        let mut first = 0usize;
        for i in 1..m {
            if clusterable_embeds[i][2] < clusterable_embeds[first][2] {
                first = i;
            }
        }
        chosen.push(first);
        while chosen.len() < k_eff {
            let mut best_cand = 0usize;
            let mut best_min_dist = -1.0_f64;
            for i in 0..m {
                if chosen.contains(&i) {
                    continue;
                }
                let mut min_d = f64::INFINITY;
                for &c in &chosen {
                    let d = sq_dist_4(&clusterable_embeds[i], &clusterable_embeds[c]);
                    if d < min_d {
                        min_d = d;
                    }
                }
                if min_d > best_min_dist {
                    best_min_dist = min_d;
                    best_cand = i;
                }
            }
            chosen.push(best_cand);
        }

        let mut centroids: Vec<[f64; 4]> = chosen.iter().map(|&c| clusterable_embeds[c]).collect();
        let mut assignments = vec![0usize; m];

        for _ in 0..KMEANS_MAX_ITERS {
            let mut changed = false;
            for i in 0..m {
                let mut best_c = 0usize;
                let mut best_d = sq_dist_4(&clusterable_embeds[i], &centroids[0]);
                for (c, cent) in centroids.iter().enumerate().skip(1) {
                    let d = sq_dist_4(&clusterable_embeds[i], cent);
                    if d < best_d {
                        best_d = d;
                        best_c = c;
                    }
                }
                if assignments[i] != best_c {
                    assignments[i] = best_c;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
            let mut sums = vec![[0.0_f64; 4]; k_eff];
            let mut counts = vec![0usize; k_eff];
            for i in 0..m {
                let c = assignments[i];
                counts[c] += 1;
                for dim in 0..4 {
                    sums[c][dim] += clusterable_embeds[i][dim];
                }
            }
            for c in 0..k_eff {
                if counts[c] > 0 {
                    let inv = 1.0 / (counts[c] as f64);
                    for dim in 0..4 {
                        centroids[c][dim] = sums[c][dim] * inv;
                    }
                }
            }
        }

        for c in 0..k_eff {
            let mut members = Vec::new();
            let mut pooled_d2 = Vec::new();
            for i in 0..m {
                if assignments[i] == c {
                    members.push(bonafide_strata[clusterable_indices[i]].0);
                    pooled_d2.extend_from_slice(&clusterable_d2[i]);
                }
            }
            if !members.is_empty() {
                let quantile = lower_tail_conformal_quantile(&pooled_d2, alpha_bpcer)?;
                clustered_quantiles.push(ClusteredConformalGroup {
                    cluster_id: next_cluster_id,
                    member_strata: members,
                    n_cal: pooled_d2.len(),
                    quantile,
                });
                next_cluster_id += 1;
            }
        }
    }

    if !rare_indices.is_empty() {
        let members: Vec<&'static str> = rare_indices
            .iter()
            .map(|&idx| bonafide_strata[idx].0)
            .collect();
        let quantile = lower_tail_conformal_quantile(&rare_d2, alpha_bpcer)?;
        clustered_quantiles.push(ClusteredConformalGroup {
            cluster_id: next_cluster_id,
            member_strata: members,
            n_cal: rare_d2.len(),
            quantile,
        });
    }

    // 4. Overlapping-Group Conditional Conformal Quantile Regression.
    let overlapping_qr_weights =
        fit_overlapping_quantile_regression(overlapping_features, alpha_bpcer)?;

    Some(AsymmetricConformalAudit {
        worst_case_pai_threshold,
        worst_case_pai_name,
        stratum_bpcers,
        clustered_quantiles,
        overlapping_qr_weights,
    })
}

/// Numerically stable max-shifted log-sum-exp across a fixed 4-element array.
fn logsumexp_4(vals: &[f64; CTM_JUMPER_GRID_LEN]) -> f64 {
    let mut max_v = f64::NEG_INFINITY;
    for &v in vals {
        if v.is_nan() {
            return f64::NAN;
        }
        if v == f64::INFINITY {
            return f64::INFINITY;
        }
        if v > max_v {
            max_v = v;
        }
    }
    if max_v == f64::NEG_INFINITY {
        return f64::NEG_INFINITY;
    }
    let mut sum = 0.0_f64;
    for &v in vals {
        if v > f64::NEG_INFINITY {
            sum += (v - max_v).exp();
        }
    }
    max_v + sum.ln()
}

/// Deterministic tie-safe two-sided Simple Jumper Conditional CTM channel
/// (Shaer et al., ICML 2026; Vovk et al., 2021).
///
/// Uses a strictly fixed sorted reference pool `D_0` (`n >= 500`), DKW band
/// radius `eps_{n, delta_channel} = sqrt(ln(2 / delta_channel) / (2 * n))`,
/// conservative center `mu_dkw = 0.5 + eps`, and Simple Jumper (`J = 0.01`)
/// over 4 linear bets in log space.
#[derive(Clone, Debug)]
pub struct ConditionalCtmChannel {
    sorted_ref_d0: Vec<f64>,
    dkw_eps: f64,
    mu_dkw: f64,
    jump_rate: f64,
    lambdas: [f64; CTM_JUMPER_GRID_LEN],
    log_weights_pos: [f64; CTM_JUMPER_GRID_LEN],
    log_weights_neg: [f64; CTM_JUMPER_GRID_LEN],
    sessions_seen: u64,
}

impl ConditionalCtmChannel {
    /// Constructs a validated Conditional CTM channel on a fixed sorted
    /// reference pool `sorted_ref_d0` (`len >= 500`).
    ///
    /// Returns `None` if `sorted_ref_d0.len() < 500`, any element is
    /// non-finite or unsorted, `delta_channel` is outside `(0, 1)`,
    /// `jump_rate` is outside `(0, 1)`, or the resulting DKW band reaches
    /// `mu_dkw >= 1.0`.
    #[must_use]
    pub fn new(sorted_ref_d0: Vec<f64>, delta_channel: f64, jump_rate: f64) -> Option<Self> {
        if sorted_ref_d0.len() < CTM_MIN_REF_POOL_LEN || !is_sorted_finite(&sorted_ref_d0) {
            return None;
        }
        if !delta_channel.is_finite()
            || delta_channel <= 0.0
            || delta_channel >= 1.0
            || !jump_rate.is_finite()
            || jump_rate <= 0.0
            || jump_rate >= 1.0
        {
            return None;
        }
        let n_f = sorted_ref_d0.len() as f64;
        let dkw_eps = ((2.0 / delta_channel).ln() / (2.0 * n_f)).sqrt();
        let mu_dkw = 0.5 + dkw_eps;
        if !dkw_eps.is_finite() || !mu_dkw.is_finite() || mu_dkw >= 1.0 {
            return None;
        }
        let lambdas = [0.0, 0.25 / mu_dkw, 0.50 / mu_dkw, 0.75 / mu_dkw];
        let init_log_w = -(CTM_JUMPER_GRID_LEN as f64).ln();
        Some(Self {
            sorted_ref_d0,
            dkw_eps,
            mu_dkw,
            jump_rate,
            lambdas,
            log_weights_pos: [init_log_w; CTM_JUMPER_GRID_LEN],
            log_weights_neg: [init_log_w; CTM_JUMPER_GRID_LEN],
            sessions_seen: 0,
        })
    }

    /// Updates one Simple Jumper log-weight vector with deterministic score `u in [0, 1]`.
    fn update_side(
        log_weights: &mut [f64; CTM_JUMPER_GRID_LEN],
        lambdas: &[f64; CTM_JUMPER_GRID_LEN],
        mu_dkw: f64,
        jump_rate: f64,
        u: f64,
    ) {
        let log_m_prev = logsumexp_4(log_weights);
        let ln_keep = (-jump_rate).ln_1p();
        let ln_jump = (jump_rate / (CTM_JUMPER_GRID_LEN as f64)).ln() + log_m_prev;
        let mut next = [0.0_f64; CTM_JUMPER_GRID_LEN];
        for k in 0..CTM_JUMPER_GRID_LEN {
            let pre_bet = log_add_exp(ln_keep + log_weights[k], ln_jump);
            let factor = (1.0 + lambdas[k] * (u - mu_dkw)).max(1e-12);
            next[k] = pre_bet + factor.ln();
        }
        *log_weights = next;
    }

    /// Updates both `+` (`F_hat^-(z)`) and `-` (`1 - F_hat^+(z)`) Simple
    /// Jumpers deterministically for one completed session.
    ///
    /// `None` or non-finite `obs` is an exact neutral no-op leaving wealth and
    /// `sessions_seen` unchanged and returning the current `log_wealth()`.
    #[must_use]
    pub fn observe_session(&mut self, obs: Option<f64>) -> f64 {
        let z = match obs {
            Some(v) if v.is_finite() => v,
            _ => return self.log_wealth(),
        };

        let n_f = self.sorted_ref_d0.len() as f64;
        let count_lt = self.sorted_ref_d0.partition_point(|&d| d < z);
        let count_le = self.sorted_ref_d0.partition_point(|&d| d <= z);
        let u_pos = (count_lt as f64) / n_f;
        let u_neg = 1.0 - (count_le as f64) / n_f;

        Self::update_side(
            &mut self.log_weights_pos,
            &self.lambdas,
            self.mu_dkw,
            self.jump_rate,
            u_pos,
        );
        Self::update_side(
            &mut self.log_weights_neg,
            &self.lambdas,
            self.mu_dkw,
            self.jump_rate,
            u_neg,
        );
        self.sessions_seen = self.sessions_seen.saturating_add(1);
        self.log_wealth()
    }

    /// Current combined two-sided log wealth `ln(0.5 * (M_t^+ + M_t^-))`.
    #[must_use]
    pub fn log_wealth(&self) -> f64 {
        let log_m_pos = logsumexp_4(&self.log_weights_pos);
        let log_m_neg = logsumexp_4(&self.log_weights_neg);
        log_add_exp(log_m_pos, log_m_neg) - 2.0_f64.ln()
    }

    /// Count of finite session observations processed.
    #[must_use]
    pub fn sessions_seen(&self) -> u64 {
        self.sessions_seen
    }

    /// DKW band radius `eps_{n, delta_channel} = sqrt(ln(2 / delta_channel) / (2 * n))`.
    #[must_use]
    pub fn dkw_eps(&self) -> f64 {
        self.dkw_eps
    }

    /// Resets the Simple Jumper wealth and session counter to their initial
    /// uniform prior while keeping the frozen reference pool `D_0`, DKW band,
    /// jump rate, and linear bet grid intact (ADR-0051).
    pub fn reset(&mut self) {
        let init_log_w = -(CTM_JUMPER_GRID_LEN as f64).ln();
        self.log_weights_pos = [init_log_w; CTM_JUMPER_GRID_LEN];
        self.log_weights_neg = [init_log_w; CTM_JUMPER_GRID_LEN];
        self.sessions_seen = 0;
    }
}

/// Parallel 4-channel orthogonal Conditional CTM drift monitor defeating
/// Szabadvary (2026) A-cryptic blind spots.
///
/// Allocates `delta_channel = total_delta / 4.0` to every channel for a
/// simultaneous `1 - total_delta` DKW union bound and evaluates strictly once
/// per completed authentication session.
#[derive(Clone, Debug)]
pub struct ParallelDriftGuardrail {
    /// Four orthogonal Conditional CTM channels.
    pub channels: [ConditionalCtmChannel; CTM_CHANNEL_COUNT],
    /// Drift false-alarm level `alpha_drift in (0, 1)` (alerts when `merged_log_e >= -ln(alpha_drift)`).
    pub alpha_drift: f64,
    /// Total simultaneous DKW failure budget `total_delta in (0, 1)` (`delta / 4` per channel).
    pub total_delta: f64,
}

impl ParallelDriftGuardrail {
    /// Constructs a 4-channel drift guardrail allocating `total_delta / 4.0`
    /// to every channel (`eps_{n, delta/4}`).
    ///
    /// Returns `None` if `alpha_drift` or `total_delta` is outside `(0, 1)` or
    /// any reference pool fails [`ConditionalCtmChannel::new`] validation.
    #[must_use]
    pub fn new(
        ref_pools: [Vec<f64>; CTM_CHANNEL_COUNT],
        alpha_drift: f64,
        total_delta: f64,
    ) -> Option<Self> {
        if !alpha_drift.is_finite()
            || alpha_drift <= 0.0
            || alpha_drift >= 1.0
            || !total_delta.is_finite()
            || total_delta <= 0.0
            || total_delta >= 1.0
        {
            return None;
        }
        let delta_channel = total_delta / (CTM_CHANNEL_COUNT as f64);
        let [p0, p1, p2, p3] = ref_pools;
        let channels = [
            ConditionalCtmChannel::new(p0, delta_channel, CTM_DEFAULT_JUMP_RATE)?,
            ConditionalCtmChannel::new(p1, delta_channel, CTM_DEFAULT_JUMP_RATE)?,
            ConditionalCtmChannel::new(p2, delta_channel, CTM_DEFAULT_JUMP_RATE)?,
            ConditionalCtmChannel::new(p3, delta_channel, CTM_DEFAULT_JUMP_RATE)?,
        ];
        Some(Self {
            channels,
            alpha_drift,
            total_delta,
        })
    }

    /// Updates all 4 orthogonal channels once per completed authentication
    /// session and returns `(merged_log_e, drift_alert_triggered)`.
    ///
    /// Fails closed (`drift_alert_triggered = true`) if `alpha_drift` is
    /// invalid or `merged_log_e` becomes `NaN`.
    #[must_use]
    pub fn observe_session(&mut self, obs: [Option<f64>; CTM_CHANNEL_COUNT]) -> (f64, bool) {
        for (channel, value) in self.channels.iter_mut().zip(obs.into_iter()) {
            let _ = channel.observe_session(value);
        }
        let merged = self.merged_log_e();
        let alert = if !self.alpha_drift.is_finite()
            || self.alpha_drift <= 0.0
            || self.alpha_drift >= 1.0
            || merged.is_nan()
        {
            true
        } else {
            merged >= -self.alpha_drift.ln()
        };
        (merged, alert)
    }

    /// Current Vovk-Wang arithmetic e-average `ln((1/4) * sum_j M_t^{(j)})`.
    #[must_use]
    pub fn merged_log_e(&self) -> f64 {
        let log_wealths = [
            self.channels[0].log_wealth(),
            self.channels[1].log_wealth(),
            self.channels[2].log_wealth(),
            self.channels[3].log_wealth(),
        ];
        logsumexp_4(&log_wealths) - (CTM_CHANNEL_COUNT as f64).ln()
    }

    /// Resets all 4 orthogonal Conditional CTM channels to their initial
    /// uniform wealth and zero session count while preserving the frozen
    /// reference pools and calibration parameters (ADR-0051).
    pub fn reset(&mut self) {
        for channel in &mut self.channels {
            channel.reset();
        }
    }

    /// Read-only view of the 4 orthogonal Conditional CTM channels.
    #[must_use]
    pub fn channels(&self) -> &[ConditionalCtmChannel; CTM_CHANNEL_COUNT] {
        &self.channels
    }

    /// Configured drift false-alarm level `alpha_drift`.
    #[must_use]
    pub const fn alpha_drift(&self) -> f64 {
        self.alpha_drift
    }

    /// Configured total simultaneous DKW failure budget `total_delta`.
    #[must_use]
    pub const fn total_delta(&self) -> f64 {
        self.total_delta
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

    #[test]
    fn lanczos_ln_gamma_and_pac_table3_exact_values() {
        // Invalid inputs return NaN.
        assert!(ln_gamma(0.0).is_nan());
        assert!(ln_gamma(-1.0).is_nan());
        assert!(ln_gamma(-0.5).is_nan());
        assert!(ln_gamma(f64::NAN).is_nan());
        assert!(ln_gamma(f64::INFINITY).is_nan());
        assert!(ln_gamma(f64::NEG_INFINITY).is_nan());

        // Exact ln((k-1)!) for k = 1..=20.
        let mut exact_ln_fact = 0.0_f64;
        for k in 1usize..=20 {
            if k >= 2 {
                exact_ln_fact += ((k - 1) as f64).ln();
            }
            let got = ln_gamma(k as f64);
            if exact_ln_fact == 0.0 {
                assert!(got.abs() <= 1e-13, "k={k}: got={got}");
            } else {
                let rel = (got - exact_ln_fact).abs() / exact_ln_fact.abs();
                assert!(
                    rel <= 1e-13,
                    "k={k}: got={got} exact={exact_ln_fact} rel={rel}"
                );
            }
        }

        // Reflection formula check at z = 0.5 -> ln(sqrt(pi)) and z = 0.25.
        let half_exact = 0.5 * std::f64::consts::PI.ln();
        assert!((ln_gamma(0.5) - half_exact).abs() <= 1e-14);
        let refl_sum = ln_gamma(0.25) + ln_gamma(0.75);
        let refl_exact = (std::f64::consts::PI * 2.0_f64.sqrt()).ln();
        assert!((refl_sum - refl_exact).abs() <= 1e-13);

        // Stirling asymptotic comparison up to 1e5.
        for &z in &[100.0_f64, 1_000.0, 10_000.0, 100_000.0] {
            let inv_z = 1.0 / z;
            let inv_z2 = inv_z * inv_z;
            let stirling = (z - 0.5) * z.ln() - z
                + 0.5 * (2.0 * std::f64::consts::PI).ln()
                + inv_z * (1.0 / 12.0 - inv_z2 * (1.0 / 360.0 - inv_z2 / 1260.0));
            let got = ln_gamma(z);
            let rel = (got - stirling).abs() / stirling.abs();
            assert!(
                rel <= 1e-13,
                "z={z}: got={got} stirling={stirling} rel={rel}"
            );
        }

        // log_add_exp edge cases.
        assert_eq!(log_add_exp(f64::NEG_INFINITY, 2.5), 2.5);
        assert_eq!(log_add_exp(2.5, f64::NEG_INFINITY), 2.5);
        assert_eq!(
            log_add_exp(f64::NEG_INFINITY, f64::NEG_INFINITY),
            f64::NEG_INFINITY
        );
        assert_eq!(log_add_exp(f64::INFINITY, 1.0), f64::INFINITY);
        assert!(log_add_exp(f64::NAN, 1.0).is_nan());
        assert!((log_add_exp(0.0, 0.0) - (2.0_f64).ln()).abs() <= 1e-15);

        // split_conformal_quantile checks.
        let small: Vec<f64> = (1..=19).map(|i| i as f64).collect();
        assert_eq!(split_conformal_quantile(&small, 0.05), Some(19.0));
        let too_small: Vec<f64> = (1..=18).map(|i| i as f64).collect();
        assert_eq!(
            split_conformal_quantile(&too_small, 0.05),
            Some(f64::INFINITY)
        );
        assert!(split_conformal_quantile(&[], 0.05).is_none());
        assert!(split_conformal_quantile(&[2.0, 1.0], 0.5).is_none());
        assert!(split_conformal_quantile(&[1.0, f64::NAN], 0.5).is_none());
        assert!(split_conformal_quantile(&small, 0.0).is_none());
        assert!(split_conformal_quantile(&small, 1.0).is_none());

        // Spec Table 3 exact minimum independent sample sizes.
        let table3: &[(f64, usize, usize)] =
            &[(0.05, 59, 90), (0.01, 299, 459), (0.001, 2_995, 4_603)];
        for &(alpha, n_d05, n_d01) in table3 {
            for &(delta, n_min) in &[(0.05, n_d05), (0.01, n_d01)] {
                let scores_fail: Vec<f64> = (0..(n_min - 1)).map(|i| i as f64).collect();
                assert!(
                    pac_clopper_pearson_threshold(&scores_fail, alpha, delta).is_none(),
                    "alpha={alpha}, delta={delta}, n={} should fail",
                    n_min - 1
                );

                let scores_pass: Vec<f64> = (0..n_min).map(|i| i as f64).collect();
                let bound = pac_clopper_pearson_threshold(&scores_pass, alpha, delta)
                    .expect("Table 3 minimum n must certify");
                assert_eq!(bound.k_err, 0, "alpha={alpha}, delta={delta}, n={n_min}");
                assert_eq!(bound.n_cal, n_min);
                assert_eq!(bound.threshold, (n_min - 1) as f64);
                assert!(bound.achieved_confidence >= 1.0 - delta);
            }
        }
    }

    #[test]
    fn pac_clopper_pearson_log_space_exact_at_n_100000_and_rejects_small_n() {
        // n = 100_000, alpha = 0.05, delta = 0.05 -> exact k_err = 4886 (zero underflow).
        let scores: Vec<f64> = (0..100_000).map(|i| i as f64).collect();
        let bound = pac_clopper_pearson_threshold(&scores, 0.05, 0.05)
            .expect("n=100_000 must certify in log space");
        assert_eq!(bound.k_err, 4_886);
        assert_eq!(bound.n_cal, 100_000);
        assert_eq!(bound.threshold, (100_000 - 1 - 4_886) as f64);
        assert!(bound.achieved_confidence >= 0.95);

        // Per-user enrollment sizes n = 5 and n = 10 fail for alpha <= 0.25, delta = 0.05.
        let enroll5: Vec<f64> = (0..5).map(|i| i as f64).collect();
        let enroll10: Vec<f64> = (0..10).map(|i| i as f64).collect();
        assert!(pac_clopper_pearson_threshold(&enroll5, 0.25, 0.05).is_none());
        assert!(pac_clopper_pearson_threshold(&enroll10, 0.25, 0.05).is_none());

        let floor5 = zero_error_pac_risk_floor(5, 0.05).expect("valid n=5 floor");
        let floor10 = zero_error_pac_risk_floor(10, 0.05).expect("valid n=10 floor");
        assert!((floor5 - 0.4507).abs() <= 1e-3, "n=5 floor={floor5}");
        assert!((floor10 - 0.2589).abs() <= 1e-3, "n=10 floor={floor10}");
        assert!(zero_error_pac_risk_floor(0, 0.05).is_none());
        assert!(zero_error_pac_risk_floor(10, 0.0).is_none());
        assert!(zero_error_pac_risk_floor(10, 1.0).is_none());
        assert!(zero_error_pac_risk_floor(10, f64::NAN).is_none());

        // Unsorted, non-finite, empty, and invalid alpha/delta return None.
        let mut unsorted = scores[..100].to_vec();
        unsorted.swap(10, 20);
        assert!(pac_clopper_pearson_threshold(&unsorted, 0.05, 0.05).is_none());

        let mut with_nan = scores[..100].to_vec();
        with_nan[50] = f64::NAN;
        assert!(pac_clopper_pearson_threshold(&with_nan, 0.05, 0.05).is_none());
        assert!(pac_clopper_pearson_threshold(&[], 0.05, 0.05).is_none());
        assert!(pac_clopper_pearson_threshold(&scores[..100], 0.0, 0.05).is_none());
        assert!(pac_clopper_pearson_threshold(&scores[..100], 1.0, 0.05).is_none());
        assert!(pac_clopper_pearson_threshold(&scores[..100], 0.05, 0.0).is_none());
        assert!(pac_clopper_pearson_threshold(&scores[..100], 0.05, 1.0).is_none());
    }

    #[test]
    fn identity_fmr_audit_and_asymmetric_mondrian_bpcer_policies() {
        // Khazem (2026) identity-level FMR floor checks.
        let scores_2k: Vec<f64> = (0..2_000).map(|i| (i as f64) / 2_000.0).collect();
        let audit_cbsr =
            audit_identity_level_fmr(197, &scores_2k, 1e-4).expect("valid CBSR-sized audit");
        assert_eq!(audit_cbsr.n_identities, 197);
        assert_eq!(audit_cbsr.total_impostor_pairs, 2_000);
        assert!(!audit_cbsr.target_alpha_certifiable);
        assert!(audit_cbsr.threshold.is_none());
        let expected_floor = (2.0 * (2.0 * 197.0 + 1.0)) / (198.0 * 199.0);
        assert!((audit_cbsr.u_conformal_min_alpha - expected_floor).abs() <= 1e-12);
        assert!((audit_cbsr.u_conformal_min_alpha - 4.0 / 199.0).abs() <= 1e-4);

        let scores_5k: Vec<f64> = (0..5_000).map(|i| (i as f64) / 5_000.0).collect();
        let audit_large =
            audit_identity_level_fmr(50_000, &scores_5k, 1e-3).expect("valid large-m audit");
        assert!(audit_large.target_alpha_certifiable);
        assert!(audit_large.threshold.is_some());

        // Insufficient score count for target_alpha remains uncertifiable.
        let scores_short: Vec<f64> = (0..500).map(|i| (i as f64) / 500.0).collect();
        let audit_short =
            audit_identity_level_fmr(50_000, &scores_short, 1e-3).expect("valid short-score audit");
        assert!(!audit_short.target_alpha_certifiable);
        assert!(audit_short.threshold.is_none());

        // Invalid inputs return None.
        assert!(audit_identity_level_fmr(1, &scores_2k, 0.05).is_none());
        assert!(audit_identity_level_fmr(100, &[], 0.05).is_none());
        assert!(audit_identity_level_fmr(100, &[0.5, 0.1], 0.05).is_none());
        assert!(audit_identity_level_fmr(100, &scores_2k, 0.0).is_none());

        // Asymmetric Mondrian, Clustered Conformal, and Overlapping QR audit.
        let mut rng = SplitMix64::new(0xABCD_EF01_2345_6789);
        let pai_matte: Vec<f64> = (0..120)
            .map(|_| -2.0 + 0.5 * rng.next_standard_normal())
            .collect();
        let pai_replay: Vec<f64> = (0..120)
            .map(|_| -1.0 + 0.6 * rng.next_standard_normal())
            .collect();
        let pai_glossy: Vec<f64> = (0..120)
            .map(|_| 0.4 + 0.5 * rng.next_standard_normal())
            .collect();

        let mut s_matte = pai_matte.clone();
        s_matte.sort_by(f64::total_cmp);
        let mut s_replay = pai_replay.clone();
        s_replay.sort_by(f64::total_cmp);
        let mut s_glossy = pai_glossy.clone();
        s_glossy.sort_by(f64::total_cmp);
        let t_matte = pac_clopper_pearson_threshold(&s_matte, 0.05, 0.05)
            .unwrap()
            .threshold;
        let t_replay = pac_clopper_pearson_threshold(&s_replay, 0.05, 0.05)
            .unwrap()
            .threshold;
        let t_glossy = pac_clopper_pearson_threshold(&s_glossy, 0.05, 0.05)
            .unwrap()
            .threshold;
        let expected_max = t_matte.max(t_replay).max(t_glossy);

        let bf_majority_a: Vec<f64> = (0..160)
            .map(|_| 4.5 + 0.7 * rng.next_standard_normal())
            .collect();
        let bf_majority_b: Vec<f64> = (0..160)
            .map(|_| 4.2 + 0.7 * rng.next_standard_normal())
            .collect();
        let bf_minority_shifted: Vec<f64> = (0..80)
            .map(|_| 0.8 + 0.8 * rng.next_standard_normal())
            .collect();

        let mut feat_storage: Vec<([f64; 3], f64)> = Vec::new();
        for (i, &s) in bf_majority_a.iter().enumerate() {
            let glasses = if i % 4 == 0 { 1.0 } else { 0.0 };
            feat_storage.push(([1.0, 0.0, glasses], s - 0.3 * glasses));
        }
        for (i, &s) in bf_minority_shifted.iter().enumerate() {
            let glasses = if i % 4 == 0 { 1.0 } else { 0.0 };
            feat_storage.push(([1.0, 1.0, glasses], s - 0.3 * glasses));
        }
        let feat_refs: Vec<(&[f64], f64)> = feat_storage
            .iter()
            .map(|(f, y)| (f.as_slice(), *y))
            .collect();

        let pai_input: [(&'static str, &[f64]); 3] = [
            ("matte_print", &pai_matte),
            ("oled_replay", &pai_replay),
            ("glossy_print", &pai_glossy),
        ];
        let bf_input: [(&'static str, &[f64]); 3] = [
            ("fitz_i_iii", &bf_majority_a),
            ("fitz_iv", &bf_majority_b),
            ("fitz_v_vi_low_lux", &bf_minority_shifted),
        ];

        let audit_a = evaluate_asymmetric_conformal_audit(
            &pai_input, &bf_input, &feat_refs, 0.05, 0.05, 0.05, 2,
        )
        .expect("valid asymmetric conformal audit");
        let audit_b = evaluate_asymmetric_conformal_audit(
            &pai_input, &bf_input, &feat_refs, 0.05, 0.05, 0.05, 2,
        )
        .expect("deterministic replay");

        assert_eq!(audit_a, audit_b);
        assert_eq!(
            audit_a.worst_case_pai_threshold.to_bits(),
            expected_max.to_bits()
        );
        assert_eq!(audit_a.worst_case_pai_name, "glossy_print");

        assert_eq!(audit_a.stratum_bpcers.len(), 3);
        let maj_rep = &audit_a.stratum_bpcers[0];
        let min_rep = &audit_a.stratum_bpcers[2];
        assert!(
            min_rep.empirical_bpcer > maj_rep.empirical_bpcer + 0.20,
            "expected shifted minority higher BPCER: min={} vs maj={}",
            min_rep.empirical_bpcer,
            maj_rep.empirical_bpcer
        );
        for rep in &audit_a.stratum_bpcers {
            let ucb = rep.pac_upper_bpcer.expect("finite stratum PAC UCB");
            assert!(ucb >= rep.empirical_bpcer && ucb <= 1.0);
        }

        assert_eq!(audit_a.clustered_quantiles.len(), 2);
        let total_members: usize = audit_a
            .clustered_quantiles
            .iter()
            .map(|g| g.member_strata.len())
            .sum();
        assert_eq!(total_members, 3);
        for g in &audit_a.clustered_quantiles {
            assert!(g.n_cal > 0);
            assert!(g.quantile.is_finite());
        }

        assert_eq!(audit_a.overlapping_qr_weights.len(), 3);
        assert!(audit_a.overlapping_qr_weights.iter().all(|w| w.is_finite()));
        assert!(
            audit_a.overlapping_qr_weights[1] < -1.5,
            "minority QR weight should reflect downward shift: {:?}",
            audit_a.overlapping_qr_weights
        );

        // Negative-path validation: uncertifiable PAI sample count or bad inputs fail closed.
        let tiny_pai: [(&'static str, &[f64]); 1] = [("tiny", &pai_matte[..10])];
        assert!(evaluate_asymmetric_conformal_audit(
            &tiny_pai, &bf_input, &feat_refs, 0.05, 0.05, 0.05, 2
        )
        .is_none());
        assert!(evaluate_asymmetric_conformal_audit(
            &pai_input, &bf_input, &feat_refs, 0.05, 0.05, 0.05, 0
        )
        .is_none());
        let ragged: [(&[f64], f64); 2] = [(&[1.0, 0.0], 1.0), (&[1.0], 2.0)];
        assert!(evaluate_asymmetric_conformal_audit(
            &pai_input, &bf_input, &ragged, 0.05, 0.05, 0.05, 2
        )
        .is_none());
    }

    #[test]
    fn parallel_drift_guardrail_survives_heavy_ties_1000_in_control_and_a_cryptic_shift() {
        let mut rng = SplitMix64::new(0x1357_2468_ABCD_EF99);
        let make_sorted_normal_pool = |n: usize, r: &mut SplitMix64| -> Vec<f64> {
            let mut v: Vec<f64> = (0..n).map(|_| r.next_standard_normal()).collect();
            v.sort_by(f64::total_cmp);
            v
        };

        // ConditionalCtmChannel constructor rejections.
        let short_pool = make_sorted_normal_pool(499, &mut rng);
        assert!(ConditionalCtmChannel::new(short_pool, 0.0125, CTM_DEFAULT_JUMP_RATE).is_none());
        let valid_pool = make_sorted_normal_pool(500, &mut rng);
        let mut unsorted_pool = valid_pool.clone();
        unsorted_pool.swap(10, 20);
        assert!(ConditionalCtmChannel::new(unsorted_pool, 0.0125, CTM_DEFAULT_JUMP_RATE).is_none());
        let mut nan_pool = valid_pool.clone();
        nan_pool[100] = f64::NAN;
        assert!(ConditionalCtmChannel::new(nan_pool, 0.0125, CTM_DEFAULT_JUMP_RATE).is_none());
        assert!(
            ConditionalCtmChannel::new(valid_pool.clone(), 0.0, CTM_DEFAULT_JUMP_RATE).is_none()
        );
        assert!(
            ConditionalCtmChannel::new(valid_pool.clone(), 1.0, CTM_DEFAULT_JUMP_RATE).is_none()
        );
        assert!(ConditionalCtmChannel::new(valid_pool.clone(), 0.0125, 0.0).is_none());
        assert!(ConditionalCtmChannel::new(valid_pool.clone(), 0.0125, 1.0).is_none());

        // ParallelDriftGuardrail allocates total_delta / 4.0 per channel.
        let total_delta = 0.05_f64;
        let alpha_drift = 0.05_f64;
        let pools_4 = [
            make_sorted_normal_pool(500, &mut rng),
            make_sorted_normal_pool(500, &mut rng),
            make_sorted_normal_pool(500, &mut rng),
            make_sorted_normal_pool(500, &mut rng),
        ];
        let mut guard = ParallelDriftGuardrail::new(pools_4, alpha_drift, total_delta)
            .expect("valid 4-channel guardrail");
        let expected_eps = ((8.0 / total_delta).ln() / (2.0 * 500.0)).sqrt();
        for ch in &guard.channels {
            assert!(
                (ch.dkw_eps() - expected_eps).abs() <= 1e-12,
                "dkw_eps={} vs expected={expected_eps}",
                ch.dkw_eps()
            );
        }

        // None and non-finite observations are exact no-ops.
        let w0 = guard.merged_log_e();
        let (w1, alert1) = guard.observe_session([None, Some(f64::NAN), Some(f64::INFINITY), None]);
        assert!(!alert1);
        assert_eq!(w1.to_bits(), w0.to_bits());
        for ch in &guard.channels {
            assert_eq!(ch.sessions_seen(), 0);
            assert_eq!(ch.log_wealth().to_bits(), 0.0_f64.to_bits());
        }

        // Mutating alpha_drift to an invalid value fails closed (alert = true).
        let mut bad_guard = guard.clone();
        bad_guard.alpha_drift = f64::NAN;
        let (_, bad_alert) = bad_guard.observe_session([None, None, None, None]);
        assert!(bad_alert);

        // 1. Continuous null & heavy-tie discrete null ({0.0, 0.5, 1.0}): 50 reps x 400 sessions.
        let reps = 50usize;
        let sessions_per_rep = 400usize;
        let mut cont_false_alarms = 0usize;
        let mut tie_false_alarms = 0usize;

        for _ in 0..reps {
            let cont_pools = [
                make_sorted_normal_pool(500, &mut rng),
                make_sorted_normal_pool(500, &mut rng),
                make_sorted_normal_pool(500, &mut rng),
                make_sorted_normal_pool(500, &mut rng),
            ];
            let mut g_cont = ParallelDriftGuardrail::new(cont_pools, alpha_drift, total_delta)
                .expect("valid continuous guardrail");
            let mut alarmed = false;
            for _ in 0..sessions_per_rep {
                let obs = [
                    Some(rng.next_standard_normal()),
                    Some(rng.next_standard_normal()),
                    Some(rng.next_standard_normal()),
                    Some(rng.next_standard_normal()),
                ];
                let (_, alert) = g_cont.observe_session(obs);
                if alert {
                    alarmed = true;
                    break;
                }
            }
            if alarmed {
                cont_false_alarms += 1;
            }

            let discrete_val = |r: &mut SplitMix64| -> f64 {
                match r.next_u64() % 3 {
                    0 => 0.0,
                    1 => 0.5,
                    _ => 1.0,
                }
            };
            let make_tie_pool = |r: &mut SplitMix64| -> Vec<f64> {
                let mut v: Vec<f64> = (0..500).map(|_| discrete_val(r)).collect();
                v.sort_by(f64::total_cmp);
                v
            };
            let tie_pools = [
                make_tie_pool(&mut rng),
                make_tie_pool(&mut rng),
                make_tie_pool(&mut rng),
                make_tie_pool(&mut rng),
            ];
            let mut g_tie = ParallelDriftGuardrail::new(tie_pools, alpha_drift, total_delta)
                .expect("valid discrete-tie guardrail");
            let mut tie_alarmed = false;
            for _ in 0..sessions_per_rep {
                let obs = [
                    Some(discrete_val(&mut rng)),
                    Some(discrete_val(&mut rng)),
                    Some(discrete_val(&mut rng)),
                    Some(discrete_val(&mut rng)),
                ];
                let (_, alert) = g_tie.observe_session(obs);
                if alert {
                    tie_alarmed = true;
                    break;
                }
            }
            if tie_alarmed {
                tie_false_alarms += 1;
            }
        }
        let cont_far = (cont_false_alarms as f64) / (reps as f64);
        let tie_far = (tie_false_alarms as f64) / (reps as f64);
        assert!(
            cont_far <= alpha_drift,
            "continuous null FAR exceeded: {cont_far} > {alpha_drift}"
        );
        assert!(
            tie_far <= alpha_drift,
            "heavy-tie discrete null FAR exceeded: {tie_far} > {alpha_drift}"
        );

        // 2. 1,000 in-control sessions followed by +1.0 sigma shift on Channel 3 -> detect < 200.
        let late_pools = [
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
        ];
        let mut g_late = ParallelDriftGuardrail::new(late_pools, alpha_drift, total_delta)
            .expect("valid late-shift guardrail");
        for _ in 0..1_000 {
            let obs = [
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
            ];
            let _ = g_late.observe_session(obs);
        }
        let mut detected_at: Option<usize> = None;
        for step in 1..=200 {
            let obs = [
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal() + 1.0),
            ];
            let (_, alert) = g_late.observe_session(obs);
            if alert {
                detected_at = Some(step);
                break;
            }
        }
        assert!(
            detected_at.is_some(),
            "Simple Jumper starved after 1,000 in-control sessions; failed to detect +1.0 sigma within 200 sessions"
        );

        // 3. A-cryptic counter-balanced shift: Ch 0 shifts +1.2 sigma, Ch 1 shifts -1.2 sigma.
        let cryptic_pools = [
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
            make_sorted_normal_pool(600, &mut rng),
        ];
        let mut g_cryptic = ParallelDriftGuardrail::new(cryptic_pools, alpha_drift, total_delta)
            .expect("valid A-cryptic guardrail");
        let mut avg_sum = 0.0;
        let mut cryptic_detected = false;
        let mut cryptic_steps = 0usize;
        for step in 1..=150 {
            let z0 = rng.next_standard_normal() + 1.2;
            let z1 = rng.next_standard_normal() - 1.2;
            avg_sum += 0.5 * (z0 + z1);
            cryptic_steps = step;
            let obs = [
                Some(z0),
                Some(z1),
                Some(rng.next_standard_normal()),
                Some(rng.next_standard_normal()),
            ];
            let (_, alert) = g_cryptic.observe_session(obs);
            if alert {
                cryptic_detected = true;
                break;
            }
        }
        assert!(
            cryptic_detected,
            "ParallelDriftGuardrail missed A-cryptic counter-balanced shift"
        );
        let mean_avg = avg_sum / (cryptic_steps as f64);
        assert!(
            mean_avg.abs() < 0.35,
            "counter-balanced mean should remain near 0: {mean_avg}"
        );
    }

    #[test]
    fn asymmetric_audit_keeps_singleton_d2_scores_out_of_cluster_selection() {
        // 100 singleton strata with scores (i + 0.5) / 100 and n_clusters = 2:
        // because singleton strata have no independent D_1 split, they must
        // pool into a single unclustered conformal group without inspecting
        // D_2 scores to form a high-score cluster.
        let pai_scores: Vec<f64> = (0..80).map(|i| -2.0 + 0.01 * (i as f64)).collect();
        let singleton_storage: Vec<[f64; 1]> =
            (0..100).map(|i| [((i as f64) + 0.5) / 100.0]).collect();
        let strata: Vec<(&'static str, &[f64])> = singleton_storage
            .iter()
            .map(|s| ("singleton", s.as_slice()))
            .collect();
        let qr_feats: Vec<(&[f64], f64)> = singleton_storage
            .iter()
            .map(|s| (&[1.0_f64][..], s[0]))
            .collect();

        let audit = evaluate_asymmetric_conformal_audit(
            &[("print", &pai_scores)],
            &strata,
            &qr_feats,
            0.05,
            0.05,
            0.05,
            2,
        )
        .expect("singleton strata audit");

        assert_eq!(
            audit.clustered_quantiles.len(),
            1,
            "all-singleton strata must pool without leaking D_2 into D_1 clustering"
        );
        let group = &audit.clustered_quantiles[0];
        assert_eq!(group.n_cal, 100);
        assert!(
            group.quantile <= 0.06,
            "pooled lower conformal quantile must reflect full calibration pool, got {}",
            group.quantile
        );
    }

    #[test]
    fn parallel_drift_guardrail_reset_matches_fresh_instance_over_subsequent_observations() {
        let make_pool = |offset: f64| -> Vec<f64> {
            (0..CTM_MIN_REF_POOL_LEN)
                .map(|i| offset + (i as f64) / (CTM_MIN_REF_POOL_LEN as f64))
                .collect()
        };
        let pools_a = [
            make_pool(0.0),
            make_pool(1.0),
            make_pool(2.0),
            make_pool(3.0),
        ];
        let pools_b = pools_a.clone();
        let mut guard = ParallelDriftGuardrail::new(pools_a, 0.01, 0.05).expect("guard");
        let mut fresh = ParallelDriftGuardrail::new(pools_b, 0.01, 0.05).expect("fresh");

        let dkw_before: [f64; CTM_CHANNEL_COUNT] =
            std::array::from_fn(|i| guard.channels()[i].dkw_eps());
        for _ in 0..30 {
            let _ = guard.observe_session([Some(5.0), Some(6.0), Some(7.0), Some(8.0)]);
        }
        assert!(guard.merged_log_e() > 0.0);
        for ch in guard.channels() {
            assert_eq!(ch.sessions_seen(), 30);
        }

        guard.reset();
        assert_eq!(guard.alpha_drift(), fresh.alpha_drift());
        assert_eq!(guard.total_delta(), fresh.total_delta());
        for (i, ch) in guard.channels().iter().enumerate() {
            assert_eq!(ch.sessions_seen(), 0);
            assert!(ch.log_wealth().abs() < 1e-12);
            assert_eq!(ch.dkw_eps().to_bits(), dkw_before[i].to_bits());
        }
        assert!(guard.merged_log_e().abs() < 1e-12);

        let sequence = [
            [Some(0.25), Some(1.75), None, Some(3.95)],
            [Some(0.95), None, Some(2.10), Some(3.05)],
            [Some(0.10), Some(1.20), Some(2.85), Some(3.50)],
            [None, Some(1.99), Some(2.01), None],
            [Some(0.50), Some(1.50), Some(2.50), Some(3.50)],
            [Some(1.50), Some(0.50), Some(2.90), Some(4.20)],
            [Some(0.01), Some(1.01), Some(2.01), Some(3.01)],
            [Some(0.77), Some(1.33), Some(2.66), Some(3.12)],
            [None, None, None, Some(3.99)],
            [Some(0.42), Some(1.88), Some(2.15), Some(3.73)],
        ];
        for obs in sequence {
            let out_g = guard.observe_session(obs);
            let out_f = fresh.observe_session(obs);
            assert_eq!(out_g.0.to_bits(), out_f.0.to_bits());
            assert_eq!(out_g.1, out_f.1);
            assert_eq!(
                guard.merged_log_e().to_bits(),
                fresh.merged_log_e().to_bits()
            );
            for (cg, cf) in guard.channels().iter().zip(fresh.channels().iter()) {
                assert_eq!(cg.sessions_seen(), cf.sessions_seen());
                assert_eq!(cg.log_wealth().to_bits(), cf.log_wealth().to_bits());
            }
        }
    }
}

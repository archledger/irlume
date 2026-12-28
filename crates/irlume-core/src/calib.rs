// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-enrollment IR calibration (ADR-0004): a ridge-regularized linear map
//! fitted on-device from one profile's own enrollment scans, pulling that
//! person's IR embeddings toward their RGB embeddings. Replaces the shipped
//! global IR adapter: a 2026-07-15 prototype measured the per-person fit
//! halving hard-condition false rejects at the production threshold (FRR
//! 33%→15% at 0.55) with zero measured false-accept inflation against 1,600+
//! strangers, while a globally trained adapter of the same size regressed
//! every unseen-identity benchmark. Fitted state is derived from consented
//! local data and never ships: no license surface exists.
//!
//! Math: rows A (n x d) = the profile's raw IR embeddings, B = its RGB
//! embeddings, both L2-normalized. The ridge solution
//!     W = (AᵀA + λI)⁻¹ (AᵀB + λI)
//! rewrites as W = I + M·N with M = (AᵀA + λI)⁻¹Aᵀ (d x n) and N = B − A
//! (n x d), so the correction has rank ≤ n and is stored as the two factors
//! (2·n·d floats) instead of a d x d matrix. Applying is two thin matrix
//! products: y = normalize(x + (x·M)·N). λ is fixed at [`RIDGE_LAMBDA`]; the
//! prototype's FAR guard showed λ in [0.1, 1] safe and an unregularized
//! shift catastrophic (31% FAR at threshold 0.40), so λ is not a tunable.

use serde::{Deserialize, Serialize};

/// Fixed ridge strength. Prototype (2 identities x 5 enrollment draws,
/// k=10): λ=0.1 and λ=1 both kept FAR at the production thresholds at or
/// below the uncalibrated baseline; 0.5 sits between the two measured-safe
/// endpoints rather than on one.
pub const RIDGE_LAMBDA: f64 = 0.5;
/// Minimum IR/RGB scan pairs before a fit is attempted. Below this the
/// correction is too rank-starved to help and the profile simply has no
/// calibration (raw matching, exactly as before).
pub const MIN_FIT_PAIRS: usize = 3;

/// Minimum paired 2D landmark correspondences required for a valid
/// [`IrToRgbRegistration`] (at least 2 paired 5-landmark scans).
pub const MIN_REGISTRATION_POINT_PAIRS: u32 = 10;
/// Maximum normalized RMS reprojection residual accepted for a stored
/// [`IrToRgbRegistration`].
pub const MAX_REGISTRATION_RMS_ERROR: f32 = 0.08;
/// Lower bound on the positive linear determinant of an [`IrToRgbRegistration`].
pub const MIN_REGISTRATION_DET: f64 = 0.10;
/// Upper bound on the positive linear determinant of an [`IrToRgbRegistration`].
pub const MAX_REGISTRATION_DET: f64 = 10.0;
/// Maximum normalized translation magnitude in either axis for an
/// [`IrToRgbRegistration`].
pub const MAX_REGISTRATION_TRANSLATION: f32 = 0.75;

/// Camera-scoped 2D affine mapping normalized IR sensor coordinates (0..=1) into
/// normalized RGB sensor coordinates before mount correction. Fitted from paired scans
/// (ADR-0024: strictly scoped to one physical camera pair).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IrToRgbRegistration {
    /// Row-major 2x3 affine matrix `[m0, m1, m2, m3, m4, m5]`:
    /// `rgb_x = m0 * ir_x + m1 * ir_y + m2`
    /// `rgb_y = m3 * ir_x + m4 * ir_y + m5`
    pub matrix: [f32; 6],
    /// Number of paired 2D landmark correspondences used to fit `matrix`.
    pub point_pairs: u32,
    /// Normalized RMS reprojection residual on the inlier correspondences.
    pub rms_error: f32,
}

impl IrToRgbRegistration {
    /// Whether this registration satisfies finiteness, correspondence count,
    /// residual, determinant, and translation bounds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if !self.matrix.iter().all(|v| v.is_finite()) || !self.rms_error.is_finite() {
            return false;
        }
        if self.point_pairs < MIN_REGISTRATION_POINT_PAIRS {
            return false;
        }
        if !(0.0..=MAX_REGISTRATION_RMS_ERROR).contains(&self.rms_error) {
            return false;
        }
        let [m0, m1, m2, m3, m4, m5] = self.matrix;
        let det = f64::from(m0) * f64::from(m4) - f64::from(m1) * f64::from(m3);
        if !det.is_finite() || !(MIN_REGISTRATION_DET..=MAX_REGISTRATION_DET).contains(&det) {
            return false;
        }
        m2.abs() <= MAX_REGISTRATION_TRANSLATION && m5.abs() <= MAX_REGISTRATION_TRANSLATION
    }
}

/// Fitted per-profile correction, stored beside the templates it was fitted
/// from. `m` is d x n column-major-as-rows (d rows of n), `n_rows` is n x d.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IrCalibration {
    pub m: Vec<Vec<f32>>,
    pub n_rows: Vec<Vec<f32>>,
    pub lambda: f32,
    pub fitted_pairs: usize,
}

fn normalize(v: &mut [f32]) {
    let n = v.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt() + 1e-9;
    for x in v.iter_mut() {
        *x = (*x as f64 / n) as f32;
    }
}

/// Cholesky factorization of a symmetric positive-definite matrix (lower
/// triangular, in place). `a` is row-major d x d. Returns false if the
/// matrix is not positive-definite (cannot happen for AᵀA + λI with λ > 0,
/// but checked rather than trusted).
// In-place factorization reads two rows at once; index loops are the clear
// form here and iterator rewrites would need split borrows or row copies.
#[allow(clippy::needless_range_loop)]
fn cholesky(a: &mut [Vec<f64>]) -> bool {
    let d = a.len();
    for j in 0..d {
        let mut diag = a[j][j];
        for k in 0..j {
            diag -= a[j][k] * a[j][k];
        }
        if diag <= 0.0 {
            return false;
        }
        let diag = diag.sqrt();
        a[j][j] = diag;
        for i in (j + 1)..d {
            let mut v = a[i][j];
            for k in 0..j {
                v -= a[i][k] * a[j][k];
            }
            a[i][j] = v / diag;
        }
    }
    true
}

/// Solve L·Lᵀ·x = b in place given the Cholesky factor L (lower).
// Same as `cholesky`: triangular substitution reads b[k] while writing b[i];
// index loops are the clear form (newer clippy flags what older allowed).
#[allow(clippy::needless_range_loop)]
fn chol_solve(l: &[Vec<f64>], b: &mut [f64]) {
    let d = l.len();
    for i in 0..d {
        let mut v = b[i];
        for k in 0..i {
            v -= l[i][k] * b[k];
        }
        b[i] = v / l[i][i];
    }
    for i in (0..d).rev() {
        let mut v = b[i];
        for k in (i + 1)..d {
            v -= l[k][i] * b[k];
        }
        b[i] = v / l[i][i];
    }
}

/// Fit the ridge map from paired rows (`ir[i]` ↔ `rgb[i]`). Inputs need not be
/// pre-normalized; rows are normalized here to match apply-time inputs.
/// Returns `None` below [`MIN_FIT_PAIRS`] or on dimension mismatch.
// Gram-matrix accumulation indexes two positions of the same row; index
// loops are the clear form here (see `cholesky`).
#[allow(clippy::needless_range_loop)]
pub fn fit(ir: &[Vec<f32>], rgb: &[Vec<f32>]) -> Option<IrCalibration> {
    let n = ir.len();
    if n < MIN_FIT_PAIRS || n != rgb.len() {
        return None;
    }
    let d = ir[0].len();
    if d == 0 || ir.iter().chain(rgb.iter()).any(|r| r.len() != d) {
        return None;
    }
    let norm_rows = |rows: &[Vec<f32>]| -> Vec<Vec<f64>> {
        rows.iter()
            .map(|r| {
                let mut v: Vec<f32> = r.clone();
                normalize(&mut v);
                v.into_iter().map(|x| x as f64).collect()
            })
            .collect()
    };
    let a = norm_rows(ir);
    let b = norm_rows(rgb);

    // G = AᵀA + λI (d x d), then its Cholesky factor.
    let mut g = vec![vec![0.0f64; d]; d];
    for row in &a {
        for i in 0..d {
            let ri = row[i];
            if ri == 0.0 {
                continue;
            }
            for j in 0..d {
                g[i][j] += ri * row[j];
            }
        }
    }
    for (i, row) in g.iter_mut().enumerate() {
        row[i] += RIDGE_LAMBDA;
    }
    if !cholesky(&mut g) {
        return None;
    }

    // M = G⁻¹Aᵀ, one solve per scan column; stored as d rows of n.
    let mut m = vec![vec![0.0f32; n]; d];
    for (col, row_a) in a.iter().enumerate() {
        let mut x: Vec<f64> = row_a.clone();
        chol_solve(&g, &mut x);
        for i in 0..d {
            m[i][col] = x[i] as f32;
        }
    }
    // N = B − A (n rows of d).
    let n_rows: Vec<Vec<f32>> = a
        .iter()
        .zip(&b)
        .map(|(ra, rb)| ra.iter().zip(rb).map(|(x, y)| (y - x) as f32).collect())
        .collect();
    Some(IrCalibration {
        m,
        n_rows,
        lambda: RIDGE_LAMBDA as f32,
        fitted_pairs: n,
    })
}

impl IrCalibration {
    /// y = normalize(x + (x·M)·N). Returns `None` on dimension mismatch
    /// (e.g. a calibration fitted under a different embedding width).
    pub fn apply(&self, x: &[f32]) -> Option<Vec<f32>> {
        let d = self.m.len();
        if x.len() != d || self.n_rows.iter().any(|r| r.len() != d) {
            return None;
        }
        let r = self.n_rows.len();
        if self.m.iter().any(|row| row.len() != r) {
            return None;
        }
        // t = x·M (length r)
        let mut t = vec![0.0f64; r];
        for (i, &xi) in x.iter().enumerate() {
            if xi == 0.0 {
                continue;
            }
            let mi = &self.m[i];
            for (k, tk) in t.iter_mut().enumerate() {
                *tk += xi as f64 * mi[k] as f64;
            }
        }
        // y = x + t·N
        let mut y: Vec<f32> = x.to_vec();
        for (k, row) in self.n_rows.iter().enumerate() {
            let tk = t[k];
            if tk == 0.0 {
                continue;
            }
            for (yi, &nv) in y.iter_mut().zip(row) {
                *yi = (*yi as f64 + tk * nv as f64) as f32;
            }
        }
        normalize(&mut y);
        Some(y)
    }
}

/// Minimum paired scan count for switching from geodesic transport to
/// Tikhonov-regularized low-rank `SO(d)` Procrustes calibration.
pub const PROCRUSTES_MIN_PAIRS: usize = 8;
/// Maximum paired scan count accepted by [`fit_isometric`] (matches
/// `storage::MAX_SCANS_PER_PROFILE`).
pub const MAX_FIT_PAIRS: usize = 30;
/// Small-sample angular shrinkage denominator offset for geodesic transport:
/// `theta_tilde = (n / (n + GEODESIC_SHRINK_LAMBDA)) * theta`.
pub const GEODESIC_SHRINK_LAMBDA: f64 = 0.5;
/// Default Tikhonov regularization strength for low-rank `SO(d)` Procrustes.
pub const PROCRUSTES_LAMBDA: f64 = 0.5;
/// Default upper cap on the primary principal rotation angle (90 degrees).
pub const MAX_PRIMARY_ANGLE_RAD: f64 = std::f64::consts::FRAC_PI_2;
/// Default upper cap on secondary principal rotation angles (45 degrees).
pub const MAX_SECONDARY_ANGLE_RAD: f64 = std::f64::consts::FRAC_PI_4;

const MAX_ISOMETRIC_RANK: usize = 2 * MAX_FIT_PAIRS;
const MIN_VECTOR_NORM: f64 = 1e-6;
const MGS_TOL: f64 = 1e-10;
const JACOBI_MAX_SWEEPS: usize = 30;
const JACOBI_TOL: f64 = 1e-14;
const SVD_ZERO_TOL: f64 = 1e-12;
const LU_PIVOT_FLOOR: f64 = 1e-12;
const CAYLEY_PIVOT_FLOOR: f64 = 1e-4;
const GEODESIC_IDENTITY_RAD: f64 = 1e-7;
const GEODESIC_ANTIPODAL_MARGIN_RAD: f64 = 1e-4;
const PROCRUSTES_ORTH_TOL: f64 = 1e-10;
const PROCRUSTES_MIN_DET: f64 = 0.999_999;
const VALID_GEO_TOL: f64 = 1e-5;
const VALID_PROC_ORTH_TOL: f64 = 1e-6;
const VALID_PROC_MIN_DET: f64 = 0.999_99;

/// Isometric `SO(d)` per-profile IR-to-RGB calibration (ADR-0004 amendment).
/// Stored in `FaceProfile.ir_calibs_v2` so `<= v0.21.0` downgrades ignore it
/// without deserialization errors and retain legacy calibration matching (or
/// fall back to raw IR matching when no usable legacy calibration exists).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IsometricCalibration {
    /// Rank-2 geodesic parallel transport rotation for small scan counts (`3..=7`).
    GeodesicTransportV1 {
        /// Unit basis vector along the normalized IR spherical mean.
        u1: Vec<f32>,
        /// Unit vector orthogonal to `u1` spanning the rotation plane (zero for identity).
        u2: Vec<f32>,
        /// Cosine of the shrunk rotation angle.
        cos_theta: f32,
        /// Sine of the shrunk rotation angle.
        sin_theta: f32,
        /// Shrunk rotation angle in radians within `[0, MAX_PRIMARY_ANGLE_RAD]`.
        theta_rad: f32,
        /// Number of paired IR/RGB enrollment scans used to fit this rotation.
        fitted_pairs: usize,
    },
    /// Tikhonov-regularized low-rank `SO(d)` Procrustes rotation (`>= 8` pairs).
    ProcrustesSubspaceV1 {
        /// Ambient embedding dimension `d`.
        dim: usize,
        /// Orthonormal subspace rank `r <= min(2 * n, d)`.
        rank: usize,
        /// Flattened `rank x dim` row-major orthonormal basis `Q^T`.
        q_t: Vec<f32>,
        /// Flattened `rank x rank` row-major `Delta = R_sub - I_rank`.
        delta: Vec<f32>,
        /// Effective Tikhonov regularization strength used by the fit.
        lambda: f32,
        /// Primary principal-angle cap applied during the fit, in radians.
        max_angle_rad: f32,
        /// Number of paired IR/RGB enrollment scans used to fit this rotation.
        fitted_pairs: usize,
    },
}

fn dot_f64(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(&x, &y)| x * y).sum()
}

fn norm_f64(a: &[f64]) -> f64 {
    dot_f64(a, a).sqrt()
}

fn dot_f32_widened(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| f64::from(x) * f64::from(y))
        .sum()
}

fn norm_f32_widened(a: &[f32]) -> f64 {
    dot_f32_widened(a, a).sqrt()
}

fn normalize_unit_f64(v: &[f64], min_norm: f64) -> Option<Vec<f64>> {
    let norm = norm_f64(v);
    if !norm.is_finite() || norm < min_norm {
        return None;
    }
    Some(v.iter().map(|&x| x / norm).collect())
}

fn normalize_rows_f64(rows: &[Vec<f32>], dim: usize) -> Option<Vec<Vec<f64>>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if row.len() != dim || !row.iter().all(|v| v.is_finite()) {
            return None;
        }
        let widened: Vec<f64> = row.iter().map(|&v| f64::from(v)).collect();
        out.push(normalize_unit_f64(&widened, MIN_VECTOR_NORM)?);
    }
    Some(out)
}

fn spherical_mean_f64(rows: &[Vec<f64>], dim: usize) -> Option<Vec<f64>> {
    let mut sum = vec![0.0f64; dim];
    for row in rows {
        for (acc, &v) in sum.iter_mut().zip(row) {
            *acc += v;
        }
    }
    normalize_unit_f64(&sum, MIN_VECTOR_NORM)
}

/// Modified Gram-Schmidt with column pivoting and two-pass re-orthogonalization.
/// Returns orthonormal basis rows of `Q^T` (`r x dim`).
fn mgs_cp_basis(cols: &[Vec<f64>], dim: usize, tol: f64) -> Vec<Vec<f64>> {
    let mut work: Vec<Vec<f64>> = cols.to_vec();
    let mut basis: Vec<Vec<f64>> = Vec::with_capacity(dim.min(work.len()));
    let m = work.len();

    for step in 0..m {
        if basis.len() >= dim {
            break;
        }
        let mut best_idx = step;
        let mut best_norm = 0.0f64;
        for (idx, col) in work.iter().enumerate().skip(step) {
            let n = norm_f64(col);
            if n.is_finite() && n > best_norm {
                best_norm = n;
                best_idx = idx;
            }
        }
        if best_norm < tol {
            break;
        }
        work.swap(step, best_idx);
        let mut v = work[step].clone();
        // Two passes keep ||Q^T Q - I||_F near machine epsilon even after strong cancellation.
        for _pass in 0..2 {
            for q in &basis {
                let proj = dot_f64(&v, q);
                for (vi, &qi) in v.iter_mut().zip(q) {
                    *vi -= proj * qi;
                }
            }
        }
        let Some(q_new) = normalize_unit_f64(&v, tol) else {
            continue;
        };
        for col in &mut work[(step + 1)..] {
            let proj = dot_f64(col, &q_new);
            for (ci, &qi) in col.iter_mut().zip(&q_new) {
                *ci -= proj * qi;
            }
        }
        basis.push(q_new);
    }

    basis
}

/// One-Sided Jacobi SVD of a row-major `r x r` matrix `a = U * diag(s) * V^T`.
/// Singular values `s` are sorted descending and zero columns of `U` are
/// orthogonally completed via two-pass Gram-Schmidt.
fn jacobi_svd_square(a: &[f64], r: usize) -> Option<(Vec<f64>, Vec<f64>, Vec<f64>)> {
    if r == 0 || a.len() != r.checked_mul(r)? || !a.iter().all(|v| v.is_finite()) {
        return None;
    }
    let mut w = a.to_vec();
    let mut v = vec![0.0f64; r * r];
    for i in 0..r {
        v[i * r + i] = 1.0;
    }

    for _sweep in 0..JACOBI_MAX_SWEEPS {
        let mut converged = true;
        for p in 0..r {
            for q in (p + 1)..r {
                let mut alpha = 0.0f64;
                let mut beta = 0.0f64;
                let mut gamma = 0.0f64;
                for i in 0..r {
                    let wp = w[i * r + p];
                    let wq = w[i * r + q];
                    alpha += wp * wp;
                    beta += wq * wq;
                    gamma += wp * wq;
                }
                if !alpha.is_finite() || !beta.is_finite() || !gamma.is_finite() {
                    return None;
                }
                if gamma.abs() > JACOBI_TOL * alpha.sqrt() * beta.sqrt() {
                    converged = false;
                    let tau = (beta - alpha) / (2.0 * gamma);
                    let sign = if tau >= 0.0 { 1.0 } else { -1.0 };
                    let t = sign / (tau.abs() + tau.abs().hypot(1.0));
                    let c = 1.0 / t.hypot(1.0);
                    let s = c * t;
                    for i in 0..r {
                        let wp = w[i * r + p];
                        let wq = w[i * r + q];
                        w[i * r + p] = c * wp - s * wq;
                        w[i * r + q] = s * wp + c * wq;

                        let vp = v[i * r + p];
                        let vq = v[i * r + q];
                        v[i * r + p] = c * vp - s * vq;
                        v[i * r + q] = s * vp + c * vq;
                    }
                }
            }
        }
        if converged {
            break;
        }
    }

    let mut sigma = vec![0.0f64; r];
    for (col, sv) in sigma.iter_mut().enumerate() {
        let mut acc = 0.0f64;
        for i in 0..r {
            let val = w[i * r + col];
            acc += val * val;
        }
        *sv = acc.sqrt();
        if !sv.is_finite() {
            return None;
        }
    }

    let mut order: Vec<usize> = (0..r).collect();
    order.sort_by(|&a_idx, &b_idx| sigma[b_idx].total_cmp(&sigma[a_idx]));

    let mut s_sorted = Vec::with_capacity(r);
    let mut v_sorted = vec![0.0f64; r * r];
    let mut u_cols: Vec<Option<Vec<f64>>> = Vec::with_capacity(r);
    for (dst_col, &src_col) in order.iter().enumerate() {
        let sv = sigma[src_col];
        s_sorted.push(sv);
        for i in 0..r {
            v_sorted[i * r + dst_col] = v[i * r + src_col];
        }
        if sv > SVD_ZERO_TOL {
            let mut col = Vec::with_capacity(r);
            for i in 0..r {
                col.push(w[i * r + src_col] / sv);
            }
            u_cols.push(Some(col));
        } else {
            u_cols.push(None);
        }
    }

    for slot in 0..r {
        if u_cols[slot].is_some() {
            continue;
        }
        let mut completed = None;
        for axis in 0..r {
            let mut cand = vec![0.0f64; r];
            cand[axis] = 1.0;
            for _pass in 0..2 {
                for existing in u_cols.iter().flatten() {
                    let proj = dot_f64(&cand, existing);
                    for (ci, &ei) in cand.iter_mut().zip(existing) {
                        *ci -= proj * ei;
                    }
                }
            }
            if let Some(normed) = normalize_unit_f64(&cand, MIN_VECTOR_NORM) {
                completed = Some(normed);
                break;
            }
        }
        u_cols[slot] = Some(completed?);
    }

    let mut u = vec![0.0f64; r * r];
    for (col_idx, col_opt) in u_cols.into_iter().enumerate() {
        let col = col_opt?;
        for (i, &val) in col.iter().enumerate() {
            u[i * r + col_idx] = val;
        }
    }
    if !u.iter().all(|x| x.is_finite()) || !v_sorted.iter().all(|x| x.is_finite()) {
        return None;
    }
    Some((u, s_sorted, v_sorted))
}

/// Partial-pivoting LU factorization of a row-major `r x r` matrix returning
/// `(det, solution_matrix)`. Returns `None` if any pivot falls below `pivot_floor`
/// or if any intermediate or output value is non-finite.
fn lu_solve_and_det(
    a: &[f64],
    rhs: Option<&[f64]>,
    r: usize,
    pivot_floor: f64,
) -> Option<(f64, Vec<f64>)> {
    let rr = r.checked_mul(r)?;
    if r == 0 || a.len() != rr || !a.iter().all(|v| v.is_finite()) {
        return None;
    }
    let mut lu = a.to_vec();
    let mut perm: Vec<usize> = (0..r).collect();
    let mut det_sign = 1.0f64;

    for k in 0..r {
        let mut pivot_row = k;
        let mut max_abs = lu[k * r + k].abs();
        for row in (k + 1)..r {
            let cand = lu[row * r + k].abs();
            if cand > max_abs {
                max_abs = cand;
                pivot_row = row;
            }
        }
        let pivot = lu[pivot_row * r + k];
        if !pivot.is_finite() || pivot.abs() < pivot_floor {
            return None;
        }
        if pivot_row != k {
            for j in 0..r {
                lu.swap(k * r + j, pivot_row * r + j);
            }
            perm.swap(k, pivot_row);
            det_sign = -det_sign;
        }
        for i in (k + 1)..r {
            let factor = lu[i * r + k] / pivot;
            lu[i * r + k] = factor;
            for j in (k + 1)..r {
                lu[i * r + j] -= factor * lu[k * r + j];
            }
        }
    }

    let mut det = det_sign;
    for i in 0..r {
        det *= lu[i * r + i];
    }
    if !det.is_finite() {
        return None;
    }

    let Some(b) = rhs else {
        return Some((det, Vec::new()));
    };
    if b.len() != rr || !b.iter().all(|v| v.is_finite()) {
        return None;
    }

    let mut sol = vec![0.0f64; rr];
    let mut y = vec![0.0f64; r];
    for col in 0..r {
        for i in 0..r {
            y[i] = b[perm[i] * r + col];
        }
        for i in 0..r {
            let mut sum = y[i];
            for j in 0..i {
                sum -= lu[i * r + j] * y[j];
            }
            y[i] = sum;
        }
        for i in (0..r).rev() {
            let mut sum = y[i];
            for j in (i + 1)..r {
                sum -= lu[i * r + j] * y[j];
            }
            let val = sum / lu[i * r + i];
            if !val.is_finite() {
                return None;
            }
            y[i] = val;
        }
        for i in 0..r {
            sol[i * r + col] = y[i];
        }
    }

    Some((det, sol))
}

fn matmul_u_diag_vt(u: &[f64], diag: Option<&[f64]>, v: &[f64], r: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; r * r];
    for i in 0..r {
        for j in 0..r {
            let mut acc = 0.0f64;
            for k in 0..r {
                let scale = match diag {
                    Some(s) => s[k],
                    None => 1.0,
                };
                acc += u[i * r + k] * scale * v[j * r + k];
            }
            out[i * r + j] = acc;
        }
    }
    out
}

fn orth_err_frobenius(mat: &[f64], r: usize) -> f64 {
    let mut sum_sq = 0.0f64;
    for i in 0..r {
        for j in 0..r {
            let mut dot = 0.0f64;
            for k in 0..r {
                dot += mat[k * r + i] * mat[k * r + j];
            }
            let target = if i == j { 1.0 } else { 0.0 };
            let diff = dot - target;
            sum_sq += diff * diff;
        }
    }
    sum_sq.sqrt()
}

fn qt_orth_err_frobenius(q_t: &[f32], r: usize, d: usize) -> f64 {
    let mut sum_sq = 0.0f64;
    for i in 0..r {
        let row_i = &q_t[(i * d)..((i + 1) * d)];
        for j in 0..r {
            let row_j = &q_t[(j * d)..((j + 1) * d)];
            let target = if i == j { 1.0 } else { 0.0 };
            let diff = dot_f32_widened(row_i, row_j) - target;
            sum_sq += diff * diff;
        }
    }
    sum_sq.sqrt()
}

enum ProcrustesAttempt {
    Ok(Vec<f32>),
    CayleySingular,
    Failed,
}

fn fit_geodesic(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    max_primary_rad: f64,
) -> Option<IsometricCalibration> {
    let n = a.len();
    let d = a[0].len();
    let p = spherical_mean_f64(a, d)?;
    let q = spherical_mean_f64(b, d)?;
    let c = dot_f64(&p, &q).clamp(-1.0, 1.0);
    let theta = c.acos();

    if theta > std::f64::consts::PI - GEODESIC_ANTIPODAL_MARGIN_RAD {
        return None;
    }
    if theta < GEODESIC_IDENTITY_RAD {
        return Some(IsometricCalibration::GeodesicTransportV1 {
            u1: p.into_iter().map(|v| v as f32).collect(),
            u2: vec![0.0; d],
            cos_theta: 1.0,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: n,
        });
    }

    let shrink = (n as f64) / (n as f64 + GEODESIC_SHRINK_LAMBDA);
    let theta_tilde = (shrink * theta).min(max_primary_rad);
    if theta_tilde < GEODESIC_IDENTITY_RAD {
        return Some(IsometricCalibration::GeodesicTransportV1 {
            u1: p.into_iter().map(|v| v as f32).collect(),
            u2: vec![0.0; d],
            cos_theta: 1.0,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: n,
        });
    }

    let mut u2_raw: Vec<f64> = q.iter().zip(&p).map(|(&qi, &pi)| qi - c * pi).collect();
    u2_raw = normalize_unit_f64(&u2_raw, SVD_ZERO_TOL)?;
    // One re-orthogonalization pass keeps |dot(u1, u2)| well under 1e-14 in f64.
    let proj = dot_f64(&p, &u2_raw);
    for (ui, &pi) in u2_raw.iter_mut().zip(&p) {
        *ui -= proj * pi;
    }
    let u2 = normalize_unit_f64(&u2_raw, SVD_ZERO_TOL)?;

    let cal = IsometricCalibration::GeodesicTransportV1 {
        u1: p.into_iter().map(|v| v as f32).collect(),
        u2: u2.into_iter().map(|v| v as f32).collect(),
        cos_theta: theta_tilde.cos() as f32,
        sin_theta: theta_tilde.sin() as f32,
        theta_rad: theta_tilde as f32,
        fitted_pairs: n,
    };
    cal.is_valid(d).then_some(cal)
}

fn try_procrustes_once(
    a_sub: &[Vec<f64>],
    b_sub: &[Vec<f64>],
    r: usize,
    lambda: f64,
    max_primary_rad: f64,
    max_secondary_rad: f64,
) -> ProcrustesAttempt {
    let mut m_sub = vec![0.0f64; r * r];
    for (ar, br) in a_sub.iter().zip(b_sub) {
        for p in 0..r {
            let bp = br[p];
            for q in 0..r {
                m_sub[p * r + q] += bp * ar[q];
            }
        }
    }
    for i in 0..r {
        m_sub[i * r + i] += lambda;
    }

    let Some((mut u, s, v)) = jacobi_svd_square(&m_sub, r) else {
        return ProcrustesAttempt::Failed;
    };
    if s[0] <= SVD_ZERO_TOL {
        return ProcrustesAttempt::Failed;
    }

    let mut r_sub = matmul_u_diag_vt(&u, None, &v, r);
    let Some((det, _)) = lu_solve_and_det(&r_sub, None, r, LU_PIVOT_FLOOR) else {
        return ProcrustesAttempt::Failed;
    };
    if det < 0.0 {
        for i in 0..r {
            u[i * r + (r - 1)] = -u[i * r + (r - 1)];
        }
        r_sub = matmul_u_diag_vt(&u, None, &v, r);
    }

    let mut i_plus_r = vec![0.0f64; r * r];
    let mut i_minus_r = vec![0.0f64; r * r];
    for i in 0..r {
        for j in 0..r {
            let eye = if i == j { 1.0 } else { 0.0 };
            let rij = r_sub[i * r + j];
            i_plus_r[i * r + j] = eye + rij;
            i_minus_r[i * r + j] = eye - rij;
        }
    }
    let Some((_, k_raw)) = lu_solve_and_det(&i_plus_r, Some(&i_minus_r), r, CAYLEY_PIVOT_FLOOR)
    else {
        return ProcrustesAttempt::CayleySingular;
    };

    let mut k_skew = vec![0.0f64; r * r];
    for i in 0..r {
        for j in 0..r {
            k_skew[i * r + j] = 0.5 * (k_raw[i * r + j] - k_raw[j * r + i]);
        }
    }

    let Some((_u_k, s_k, v_k)) = jacobi_svd_square(&k_skew, r) else {
        return ProcrustesAttempt::Failed;
    };
    let cap_primary = (max_primary_rad * 0.5).tan();
    let cap_secondary = (max_secondary_rad * 0.5).tan();

    let k_tilde = if s_k[0] <= SVD_ZERO_TOL {
        vec![0.0f64; r * r]
    } else {
        // Deflate an exact K-invariant 2D primary plane span(v0, u0) so equal or
        // near-equal singular values never cross-bleed primary and secondary caps.
        let v0_raw: Vec<f64> = (0..r).map(|i| v_k[i * r]).collect();
        let Some(v0) = normalize_unit_f64(&v0_raw, SVD_ZERO_TOL) else {
            return ProcrustesAttempt::Failed;
        };
        let mut kv = vec![0.0f64; r];
        for i in 0..r {
            let mut acc = 0.0f64;
            for j in 0..r {
                acc += k_skew[i * r + j] * v0[j];
            }
            kv[i] = acc;
        }
        let proj = dot_f64(&v0, &kv);
        for (kvi, &v0i) in kv.iter_mut().zip(&v0) {
            *kvi -= proj * v0i;
        }
        let s0_eff = norm_f64(&kv);
        let Some(u0) = normalize_unit_f64(&kv, SVD_ZERO_TOL) else {
            return ProcrustesAttempt::Failed;
        };
        let p_scale = s0_eff.min(cap_primary);

        let mut p_tilde = vec![0.0f64; r * r];
        let mut rem = vec![0.0f64; r * r];
        for i in 0..r {
            for j in 0..r {
                let plane_ij = u0[i] * v0[j] - v0[i] * u0[j];
                p_tilde[i * r + j] = p_scale * plane_ij;
                rem[i * r + j] = k_skew[i * r + j] - s0_eff * plane_ij;
            }
        }
        let mut rem_skew = vec![0.0f64; r * r];
        for i in 0..r {
            for j in 0..r {
                rem_skew[i * r + j] = 0.5 * (rem[i * r + j] - rem[j * r + i]);
            }
        }

        // Clamping all residual singular values uniformly is basis-independent.
        let Some((u_rem, mut s_rem, v_rem)) = jacobi_svd_square(&rem_skew, r) else {
            return ProcrustesAttempt::Failed;
        };
        for sv in &mut s_rem {
            *sv = sv.min(cap_secondary);
        }
        let rem_tmp = matmul_u_diag_vt(&u_rem, Some(&s_rem), &v_rem, r);
        let mut out = vec![0.0f64; r * r];
        for i in 0..r {
            for j in 0..r {
                let rem_tilde = 0.5 * (rem_tmp[i * r + j] - rem_tmp[j * r + i]);
                out[i * r + j] = p_tilde[i * r + j] + rem_tilde;
            }
        }
        out
    };

    // Because K_tilde is skew-symmetric, (I + K_tilde) and (I - K_tilde) commute, so
    // solving (I + K_tilde) R = (I - K_tilde) yields R = (I - K_tilde)(I + K_tilde)^{-1}.
    let mut i_plus_k = vec![0.0f64; r * r];
    let mut i_minus_k = vec![0.0f64; r * r];
    for i in 0..r {
        for j in 0..r {
            let eye = if i == j { 1.0 } else { 0.0 };
            let kij = k_tilde[i * r + j];
            i_plus_k[i * r + j] = eye + kij;
            i_minus_k[i * r + j] = eye - kij;
        }
    }
    let Some((_, r_clamped)) = lu_solve_and_det(&i_plus_k, Some(&i_minus_k), r, LU_PIVOT_FLOOR)
    else {
        return ProcrustesAttempt::Failed;
    };

    let err = orth_err_frobenius(&r_clamped, r);
    if !err.is_finite() || err >= PROCRUSTES_ORTH_TOL {
        return ProcrustesAttempt::Failed;
    }
    let Some((det_clamped, _)) = lu_solve_and_det(&r_clamped, None, r, LU_PIVOT_FLOOR) else {
        return ProcrustesAttempt::Failed;
    };
    if det_clamped <= PROCRUSTES_MIN_DET {
        return ProcrustesAttempt::Failed;
    }

    let mut delta = Vec::with_capacity(r * r);
    for i in 0..r {
        for j in 0..r {
            let eye = if i == j { 1.0 } else { 0.0 };
            delta.push((r_clamped[i * r + j] - eye) as f32);
        }
    }
    ProcrustesAttempt::Ok(delta)
}

fn fit_procrustes(
    a: &[Vec<f64>],
    b: &[Vec<f64>],
    max_primary_rad: f64,
    max_secondary_rad: f64,
) -> Option<IsometricCalibration> {
    let n = a.len();
    let d = a[0].len();
    let mut cols = Vec::with_capacity(2 * n);
    cols.extend(a.iter().cloned());
    cols.extend(b.iter().cloned());
    let q_rows = mgs_cp_basis(&cols, d, MGS_TOL);
    let r = q_rows.len();
    if r < 2 {
        return fit_geodesic(a, b, max_primary_rad);
    }

    let project = |rows: &[Vec<f64>]| -> Vec<Vec<f64>> {
        rows.iter()
            .map(|row| q_rows.iter().map(|q| dot_f64(row, q)).collect())
            .collect()
    };
    let a_sub = project(a);
    let b_sub = project(b);

    let (used_lambda, delta) = match try_procrustes_once(
        &a_sub,
        &b_sub,
        r,
        PROCRUSTES_LAMBDA,
        max_primary_rad,
        max_secondary_rad,
    ) {
        ProcrustesAttempt::Ok(delta) => (PROCRUSTES_LAMBDA, delta),
        ProcrustesAttempt::CayleySingular => {
            let retry_lambda = PROCRUSTES_LAMBDA * 2.0;
            match try_procrustes_once(
                &a_sub,
                &b_sub,
                r,
                retry_lambda,
                max_primary_rad,
                max_secondary_rad,
            ) {
                ProcrustesAttempt::Ok(delta) => (retry_lambda, delta),
                ProcrustesAttempt::CayleySingular | ProcrustesAttempt::Failed => {
                    return fit_geodesic(a, b, max_primary_rad);
                }
            }
        }
        ProcrustesAttempt::Failed => return fit_geodesic(a, b, max_primary_rad),
    };

    let mut q_t = Vec::with_capacity(r * d);
    for row in q_rows {
        q_t.extend(row.into_iter().map(|v| v as f32));
    }

    let cal = IsometricCalibration::ProcrustesSubspaceV1 {
        dim: d,
        rank: r,
        q_t,
        delta,
        lambda: used_lambda as f32,
        max_angle_rad: max_primary_rad as f32,
        fitted_pairs: n,
    };
    if cal.is_valid(d) {
        Some(cal)
    } else {
        fit_geodesic(a, b, max_primary_rad)
    }
}

/// Fit an exact `SO(d)` isometric IR-to-RGB calibration using default angle caps
/// ([`MAX_PRIMARY_ANGLE_RAD`], [`MAX_SECONDARY_ANGLE_RAD`]).
///
/// Selects [`IsometricCalibration::GeodesicTransportV1`] for `3..=7` pairs and
/// [`IsometricCalibration::ProcrustesSubspaceV1`] for `8..=30` pairs, falling
/// back to geodesic transport on rank deficiency or persistent Cayley
/// singularity. Returns `None` on invalid inputs or antipodal spherical means.
#[must_use]
pub fn fit_isometric(ir: &[Vec<f32>], rgb: &[Vec<f32>]) -> Option<IsometricCalibration> {
    fit_isometric_with_caps(ir, rgb, MAX_PRIMARY_ANGLE_RAD, MAX_SECONDARY_ANGLE_RAD)
}

/// Fit an exact `SO(d)` isometric IR-to-RGB calibration with explicit primary
/// and secondary principal-angle caps (in radians).
///
/// Both caps must be finite and within `[0.0, MAX_PRIMARY_ANGLE_RAD]`, with
/// `max_secondary_rad <= max_primary_rad`.
/// Returns `None` if pair count is outside `[MIN_FIT_PAIRS, MAX_FIT_PAIRS]`,
/// dimensions mismatch, any entry is non-finite, any input vector has norm
/// below `1e-6`, or the IR and RGB spherical means are nearly antipodal
/// (`theta > pi - 1e-4`).
#[must_use]
pub fn fit_isometric_with_caps(
    ir: &[Vec<f32>],
    rgb: &[Vec<f32>],
    max_primary_rad: f64,
    max_secondary_rad: f64,
) -> Option<IsometricCalibration> {
    if !max_primary_rad.is_finite()
        || !max_secondary_rad.is_finite()
        || !(0.0..=MAX_PRIMARY_ANGLE_RAD).contains(&max_primary_rad)
        || !(0.0..=MAX_PRIMARY_ANGLE_RAD).contains(&max_secondary_rad)
        || max_secondary_rad > max_primary_rad
    {
        return None;
    }
    let n = ir.len();
    if !(MIN_FIT_PAIRS..=MAX_FIT_PAIRS).contains(&n) || n != rgb.len() {
        return None;
    }
    let d = ir[0].len();
    if d == 0 {
        return None;
    }
    let a = normalize_rows_f64(ir, d)?;
    let b = normalize_rows_f64(rgb, d)?;

    // Reject antipodal spherical means across both regimes before fitting.
    if let (Some(p), Some(q)) = (spherical_mean_f64(&a, d), spherical_mean_f64(&b, d)) {
        let theta = dot_f64(&p, &q).clamp(-1.0, 1.0).acos();
        if theta > std::f64::consts::PI - GEODESIC_ANTIPODAL_MARGIN_RAD {
            return None;
        }
    }

    if n < PROCRUSTES_MIN_PAIRS {
        fit_geodesic(&a, &b, max_primary_rad)
    } else {
        fit_procrustes(&a, &b, max_primary_rad, max_secondary_rad)
    }
}

impl IsometricCalibration {
    /// Number of paired IR/RGB enrollment scans recorded by this calibration.
    #[must_use]
    pub fn fitted_pairs(&self) -> usize {
        match self {
            Self::GeodesicTransportV1 { fitted_pairs, .. }
            | Self::ProcrustesSubspaceV1 { fitted_pairs, .. } => *fitted_pairs,
        }
    }

    /// Whether this calibration satisfies finiteness, dimension, rank,
    /// orthonormality, and positive-determinant `SO(dim)` invariants.
    #[must_use]
    pub fn is_valid(&self, dim: usize) -> bool {
        if dim == 0 {
            return false;
        }
        match self {
            Self::GeodesicTransportV1 {
                u1,
                u2,
                cos_theta,
                sin_theta,
                theta_rad,
                ..
            } => {
                if u1.len() != dim
                    || u2.len() != dim
                    || !u1.iter().all(|v| v.is_finite())
                    || !u2.iter().all(|v| v.is_finite())
                    || !cos_theta.is_finite()
                    || !sin_theta.is_finite()
                    || !theta_rad.is_finite()
                {
                    return false;
                }
                let c = f64::from(*cos_theta);
                let s = f64::from(*sin_theta);
                let theta = f64::from(*theta_rad);
                if (norm_f32_widened(u1) - 1.0).abs() > VALID_GEO_TOL {
                    return false;
                }
                let u2_norm = norm_f32_widened(u2);
                if *sin_theta != 0.0 {
                    if (u2_norm - 1.0).abs() > VALID_GEO_TOL {
                        return false;
                    }
                } else if u2_norm > VALID_GEO_TOL && (u2_norm - 1.0).abs() > VALID_GEO_TOL {
                    return false;
                }
                if dot_f32_widened(u1, u2).abs() > VALID_GEO_TOL {
                    return false;
                }
                if (c * c + s * s - 1.0).abs() > VALID_GEO_TOL {
                    return false;
                }
                if !(0.0..=MAX_PRIMARY_ANGLE_RAD + VALID_GEO_TOL).contains(&theta) {
                    return false;
                }
                (c - theta.cos()).abs() <= VALID_GEO_TOL && (s - theta.sin()).abs() <= VALID_GEO_TOL
            }
            Self::ProcrustesSubspaceV1 {
                dim: stored_dim,
                rank,
                q_t,
                delta,
                lambda,
                max_angle_rad,
                ..
            } => {
                let r = *rank;
                if *stored_dim != dim || r == 0 || r > dim || r > MAX_ISOMETRIC_RANK {
                    return false;
                }
                let (Some(expected_q_len), Some(expected_d_len)) =
                    (r.checked_mul(dim), r.checked_mul(r))
                else {
                    return false;
                };
                if q_t.len() != expected_q_len
                    || delta.len() != expected_d_len
                    || !q_t.iter().all(|v| v.is_finite())
                    || !delta.iter().all(|v| v.is_finite())
                    || !lambda.is_finite()
                    || !max_angle_rad.is_finite()
                {
                    return false;
                }
                if f64::from(*lambda) < 0.0
                    || !(0.0..=MAX_PRIMARY_ANGLE_RAD + VALID_GEO_TOL)
                        .contains(&f64::from(*max_angle_rad))
                {
                    return false;
                }
                let qt_err = qt_orth_err_frobenius(q_t, r, dim);
                if !qt_err.is_finite() || qt_err > VALID_PROC_ORTH_TOL {
                    return false;
                }
                let mut r_mat = Vec::with_capacity(expected_d_len);
                for i in 0..r {
                    for j in 0..r {
                        let eye = if i == j { 1.0 } else { 0.0 };
                        r_mat.push(f64::from(delta[i * r + j]) + eye);
                    }
                }
                let r_err = orth_err_frobenius(&r_mat, r);
                if !r_err.is_finite() || r_err > VALID_PROC_ORTH_TOL {
                    return false;
                }
                matches!(
                    lu_solve_and_det(&r_mat, None, r, LU_PIVOT_FLOOR),
                    Some((det, _)) if det > VALID_PROC_MIN_DET
                )
            }
        }
    }

    /// Apply this exact `SO(d)` rotation to `x` using constant-flow `f64`
    /// inner products without renormalization. Returns `None` if `self` fails
    /// [`Self::is_valid`] for `x.len()` or if any input or output entry is
    /// non-finite.
    #[must_use]
    pub fn apply(&self, x: &[f32]) -> Option<Vec<f32>> {
        if !self.is_valid(x.len()) || !x.iter().all(|v| v.is_finite()) {
            return None;
        }
        let out: Vec<f32> = match self {
            Self::GeodesicTransportV1 {
                u1,
                u2,
                cos_theta,
                sin_theta,
                ..
            } => {
                let c = f64::from(*cos_theta);
                let s = f64::from(*sin_theta);
                let alpha1 = dot_f32_widened(x, u1);
                let alpha2 = dot_f32_widened(x, u2);
                let k1 = (c - 1.0) * alpha1 - s * alpha2;
                let k2 = s * alpha1 + (c - 1.0) * alpha2;
                x.iter()
                    .zip(u1)
                    .zip(u2)
                    .map(|((&xi, &u1i), &u2i)| {
                        (f64::from(xi) + k1 * f64::from(u1i) + k2 * f64::from(u2i)) as f32
                    })
                    .collect()
            }
            Self::ProcrustesSubspaceV1 {
                dim,
                rank,
                q_t,
                delta,
                ..
            } => {
                let d = *dim;
                let r = *rank;
                let mut z = vec![0.0f64; r];
                for (row, zk) in q_t.chunks_exact(d).zip(&mut z) {
                    *zk = x
                        .iter()
                        .zip(row)
                        .map(|(&xi, &qi)| f64::from(xi) * f64::from(qi))
                        .sum();
                }
                let mut w = vec![0.0f64; r];
                for (row, wk) in delta.chunks_exact(r).zip(&mut w) {
                    *wk = row
                        .iter()
                        .zip(&z)
                        .map(|(&dij, &zj)| f64::from(dij) * zj)
                        .sum();
                }
                let mut y: Vec<f64> = x.iter().map(|&xi| f64::from(xi)).collect();
                for (row, &wk) in q_t.chunks_exact(d).zip(&w) {
                    for (yi, &qi) in y.iter_mut().zip(row) {
                        *yi += f64::from(qi) * wk;
                    }
                }
                y.into_iter().map(|v| v as f32).collect()
            }
        };
        out.iter().all(|v| v.is_finite()).then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(mut v: Vec<f32>) -> Vec<f32> {
        normalize(&mut v);
        v
    }

    #[test]
    fn too_few_pairs_yields_none() {
        let a = vec![vec![1.0f32, 0.0]; 2];
        assert!(fit(&a, &a).is_none());
    }

    #[test]
    fn identical_domains_fit_near_identity() {
        // rgb == ir -> N = 0 -> W = I: apply must be a no-op (post-normalize).
        let rows: Vec<Vec<f32>> = (0..4)
            .map(|i| unit((0..8).map(|j| ((i * 8 + j) as f32).sin()).collect()))
            .collect();
        let c = fit(&rows, &rows).unwrap();
        let x = unit((0..8).map(|j| (j as f32).cos()).collect());
        let y = c.apply(&x).unwrap();
        for (a, b) in x.iter().zip(&y) {
            assert!((a - b).abs() < 1e-5, "{a} vs {b}");
        }
    }

    #[test]
    fn fit_pulls_fitted_ir_toward_rgb() {
        // Distinct IR/RGB clusters: calibrated IR rows must land closer to
        // their RGB counterparts than the raw rows do.
        let ir: Vec<Vec<f32>> = (0..5)
            .map(|i| unit((0..16).map(|j| ((i + j) as f32).sin() + 0.2).collect()))
            .collect();
        let rgb: Vec<Vec<f32>> = (0..5)
            .map(|i| unit((0..16).map(|j| ((i + j) as f32).sin() - 0.3).collect()))
            .collect();
        let c = fit(&ir, &rgb).unwrap();
        for (xi, xr) in ir.iter().zip(&rgb) {
            let raw: f32 = xi.iter().zip(xr).map(|(a, b)| a * b).sum();
            let cal = c.apply(xi).unwrap();
            let adj: f32 = cal.iter().zip(xr).map(|(a, b)| a * b).sum();
            assert!(
                adj > raw,
                "calibration should raise genuine cosine ({adj} vs {raw})"
            );
        }
    }

    #[test]
    fn apply_rejects_wrong_dimension() {
        let rows: Vec<Vec<f32>> = (0..3).map(|_| unit(vec![1.0; 8])).collect();
        let c = fit(&rows, &rows).unwrap();
        assert!(c.apply(&[0.5; 4]).is_none());
    }

    /// Deterministic rows from a 32-bit LCG, bit-identical to the numpy
    /// reference generator used to produce `NUMPY_EXPECTED`.
    fn lcg_rows(seed: u64, n: usize, d: usize) -> Vec<Vec<f32>> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                (0..d)
                    .map(|_| {
                        x = (1664525u64.wrapping_mul(x).wrapping_add(1013904223)) % (1 << 32);
                        (x as f64 / (1u64 << 32) as f64 - 0.5) as f32
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn matches_numpy_reference_solution() {
        // Expected output computed with numpy on 2026-07-15 for the same LCG
        // inputs (n=6, d=16, lambda=0.5): W = solve(AᵀA+λI, AᵀB+λI), rows
        // and probe L2-normalized, y = normalize(probe·W). Guards the
        // Cholesky/rank-form math against drift from the Python prototype.
        const NUMPY_EXPECTED: [f32; 16] = [
            -0.315405, -0.470458, -0.0634562, -0.0160823, 0.0429624, -0.4469, -0.107506, -0.149925,
            0.435608, 0.334933, 0.0974941, -0.0203366, 0.204951, 0.179577, 0.0196648, -0.229804,
        ];
        let a = lcg_rows(1, 6, 16);
        let b = lcg_rows(7, 6, 16);
        let c = fit(&a, &b).unwrap();
        let probe = unit(lcg_rows(42, 1, 16).remove(0));
        let y = c.apply(&probe).unwrap();
        for (got, want) in y.iter().zip(NUMPY_EXPECTED) {
            assert!((got - want).abs() < 1e-4, "{got} vs {want}");
        }
    }

    #[test]
    fn serde_round_trip() {
        let rows: Vec<Vec<f32>> = (0..3)
            .map(|i| unit((0..8).map(|j| ((i * 3 + j) as f32).cos()).collect()))
            .collect();
        let c = fit(&rows, &rows).unwrap();
        let j = serde_json::to_string(&c).unwrap();
        let back: IrCalibration = serde_json::from_str(&j).unwrap();
        assert_eq!(back.fitted_pairs, 3);
        let x = unit(vec![0.3; 8]);
        assert_eq!(c.apply(&x), back.apply(&x));
    }

    #[test]
    fn ir_to_rgb_registration_validation_rules() {
        let valid = IrToRgbRegistration {
            matrix: [1.02, -0.03, 0.04, 0.03, 1.02, -0.02],
            point_pairs: 10,
            rms_error: 0.015,
        };
        assert!(valid.is_valid());

        // Boundary values: exact inclusive endpoints pass.
        assert!(IrToRgbRegistration {
            matrix: [0.5, 0.0, 0.75, 0.0, 0.2, -0.75], // det = 0.10
            point_pairs: 10,
            rms_error: 0.0,
        }
        .is_valid());
        assert!(IrToRgbRegistration {
            matrix: [2.0, 0.0, -0.75, 0.0, 5.0, 0.75], // det = 10.0
            point_pairs: 50,
            rms_error: 0.08,
        }
        .is_valid());

        // Non-finite matrix entry or rms_error fails.
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            for idx in 0..6 {
                let mut reg = valid.clone();
                reg.matrix[idx] = bad;
                assert!(
                    !reg.is_valid(),
                    "expected non-finite matrix[{idx}]={bad} to fail"
                );
            }
            let mut reg = valid.clone();
            reg.rms_error = bad;
            assert!(
                !reg.is_valid(),
                "expected non-finite rms_error={bad} to fail"
            );
        }

        // Too few paired points (< 10).
        assert!(!IrToRgbRegistration {
            point_pairs: 9,
            ..valid.clone()
        }
        .is_valid());
        assert!(!IrToRgbRegistration {
            point_pairs: 0,
            ..valid.clone()
        }
        .is_valid());

        // Out-of-range RMS error.
        assert!(!IrToRgbRegistration {
            rms_error: -0.001,
            ..valid.clone()
        }
        .is_valid());
        assert!(!IrToRgbRegistration {
            rms_error: 0.081,
            ..valid.clone()
        }
        .is_valid());

        // Singular, negative (reflection), too small, or too large determinant.
        for bad_matrix in [
            [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  // det = 0.0
            [-1.0, 0.0, 0.0, 0.0, 1.0, 0.0], // det = -1.0
            [0.3, 0.0, 0.0, 0.0, 0.3, 0.0],  // det = 0.09 < 0.10
            [4.0, 0.0, 0.0, 0.0, 2.6, 0.0],  // det = 10.4 > 10.0
        ] {
            assert!(
                !IrToRgbRegistration {
                    matrix: bad_matrix,
                    ..valid.clone()
                }
                .is_valid(),
                "expected bad determinant matrix {bad_matrix:?} to fail"
            );
        }

        // Translation out of bounds (|tx| > 0.75 or |ty| > 0.75).
        for bad_matrix in [
            [1.0, 0.0, 0.76, 0.0, 1.0, 0.0],
            [1.0, 0.0, -0.76, 0.0, 1.0, 0.0],
            [1.0, 0.0, 0.0, 0.0, 1.0, 0.76],
            [1.0, 0.0, 0.0, 0.0, 1.0, -0.76],
        ] {
            assert!(
                !IrToRgbRegistration {
                    matrix: bad_matrix,
                    ..valid.clone()
                }
                .is_valid(),
                "expected out-of-range translation {bad_matrix:?} to fail"
            );
        }
    }

    #[test]
    fn ir_to_rgb_registration_serde_rejects_unknown_fields() {
        let json = r#"{"matrix":[1,0,0,0,1,0],"point_pairs":10,"rms_error":0.01,"extra":1}"#;
        assert!(serde_json::from_str::<IrToRgbRegistration>(json).is_err());
    }

    fn unit_f64(mut v: Vec<f64>) -> Vec<f64> {
        let n = v.iter().map(|x| x * x).sum::<f64>().sqrt();
        for x in &mut v {
            *x /= n;
        }
        v
    }

    fn dot_f32_as_f64(a: &[f32], b: &[f32]) -> f64 {
        a.iter()
            .zip(b)
            .map(|(&x, &y)| f64::from(x) * f64::from(y))
            .sum()
    }

    fn rotate_plane(v: &mut [f64], i: usize, j: usize, angle_rad: f64) {
        let (s, c) = angle_rad.sin_cos();
        let vi = v[i];
        let vj = v[j];
        v[i] = c * vi - s * vj;
        v[j] = s * vi + c * vj;
    }

    fn mean_unit(rows: &[Vec<f32>]) -> Vec<f32> {
        let d = rows[0].len();
        let mut sum = vec![0.0f64; d];
        for r in rows {
            let n = r
                .iter()
                .map(|&x| f64::from(x) * f64::from(x))
                .sum::<f64>()
                .sqrt();
            for (s, &x) in sum.iter_mut().zip(r) {
                *s += f64::from(x) / n;
            }
        }
        let u = unit_f64(sum);
        u.into_iter().map(|x| x as f32).collect()
    }

    fn principal_angles_deg(delta: &[f32], r: usize) -> Vec<f64> {
        // Reconstruct R = I + Delta and extract eigen-angles via K = (I + R)^{-1}(I - R)
        // using the production helper so we verify the clamped angles directly.
        let mut i_plus = vec![0.0f64; r * r];
        let mut i_minus = vec![0.0f64; r * r];
        for i in 0..r {
            for j in 0..r {
                let rij = f64::from(delta[i * r + j]) + if i == j { 1.0 } else { 0.0 };
                let eye = if i == j { 1.0 } else { 0.0 };
                i_plus[i * r + j] = eye + rij;
                i_minus[i * r + j] = eye - rij;
            }
        }
        let (_, k) = lu_solve_and_det(&i_plus, Some(&i_minus), r, 1e-12).unwrap();
        let mut k_skew = vec![0.0f64; r * r];
        for i in 0..r {
            for j in 0..r {
                k_skew[i * r + j] = 0.5 * (k[i * r + j] - k[j * r + i]);
            }
        }
        let (_, s, _) = jacobi_svd_square(&k_skew, r).unwrap();
        s.into_iter()
            .map(|sv| (2.0 * sv.atan()).to_degrees())
            .collect()
    }

    #[test]
    fn geodesic_transport_aligns_small_n_and_preserves_exact_isometry() {
        let d = 64;
        let n = 5;
        let angle = 35.0_f64.to_radians();
        let noise = lcg_rows(11, n, d);
        let mut ir = Vec::with_capacity(n);
        let mut rgb = Vec::with_capacity(n);
        for (i, nr) in noise.iter().enumerate() {
            let mut v = vec![0.0f64; d];
            v[0] = 1.0;
            v[4 + i] = 0.08;
            let v = unit_f64(v);
            let mut w = v.clone();
            rotate_plane(&mut w, 0, 1, angle);
            for (wj, &nj) in w.iter_mut().zip(nr) {
                *wj += 0.005 * f64::from(nj);
            }
            let w = unit_f64(w);
            ir.push(v.into_iter().map(|x| x as f32).collect());
            rgb.push(w.into_iter().map(|x| x as f32).collect());
        }

        let cal = fit_isometric(&ir, &rgb).expect("geodesic fit should succeed");
        assert!(matches!(
            cal,
            IsometricCalibration::GeodesicTransportV1 {
                fitted_pairs: 5,
                ..
            }
        ));
        assert!(cal.is_valid(d));
        assert_eq!(cal.fitted_pairs(), 5);

        let ir_mean = mean_unit(&ir);
        let rgb_mean = mean_unit(&rgb);
        let raw_cos = dot_f32_as_f64(&ir_mean, &rgb_mean);
        let rotated_mean = cal.apply(&ir_mean).expect("apply on mean");
        let adj_cos = dot_f32_as_f64(&rotated_mean, &rgb_mean);
        assert!(
            adj_cos > raw_cos + 0.15,
            "rotated mean should move toward rgb mean ({adj_cos} vs {raw_cos})"
        );

        let raw_theta = raw_cos.clamp(-1.0, 1.0).acos();
        let expected_theta = (n as f64 / (n as f64 + GEODESIC_SHRINK_LAMBDA)) * raw_theta;
        if let IsometricCalibration::GeodesicTransportV1 { theta_rad, .. } = &cal {
            assert!(
                (f64::from(*theta_rad) - expected_theta).abs() < 1e-5,
                "theta_rad {theta_rad} vs expected {expected_theta}"
            );
        }

        let probes = lcg_rows(99, 100, d);
        for pair in probes.chunks_exact(2) {
            let x = unit(pair[0].clone());
            let y = unit(pair[1].clone());
            let rx = cal.apply(&x).expect("apply x");
            let ry = cal.apply(&y).expect("apply y");
            let diff = (dot_f32_as_f64(&rx, &ry) - dot_f32_as_f64(&x, &y)).abs();
            assert!(diff < 1e-5, "isometry violated by {diff}");
        }

        let json = serde_json::to_string(&cal).unwrap();
        assert!(json.contains("\"kind\":\"geodesic_transport_v1\""));
        let back: IsometricCalibration = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cal);
    }

    #[test]
    fn procrustes_subspace_recovers_known_so_rotation_and_clamps_secondary_angles() {
        let d = 64;
        let n = 10;
        let angle_a = 40.0_f64.to_radians();
        let angle_b = 70.0_f64.to_radians();
        let raw = lcg_rows(23, n, d);
        let mut ir = Vec::with_capacity(n);
        let mut rgb = Vec::with_capacity(n);
        for (i, row) in raw.iter().enumerate() {
            let mut v = vec![0.0f64; d];
            // Concentrate energy across the two rotated planes so B^T A dominates lambda = 0.5,
            // while adding slight spread across extra dimensions to produce rank > 4.
            match i % 4 {
                0 => {
                    v[0] = 1.0;
                    v[1] = 0.3;
                }
                1 => {
                    v[1] = 1.0;
                    v[0] = -0.2;
                }
                2 => {
                    v[2] = 1.0;
                    v[3] = 0.25;
                }
                _ => {
                    v[3] = 1.0;
                    v[2] = -0.35;
                }
            }
            v[4 + i] = 0.2;
            for (vj, &rj) in v.iter_mut().zip(row) {
                *vj += 0.01 * f64::from(rj);
            }
            let v = unit_f64(v);
            let mut w = v.clone();
            rotate_plane(&mut w, 0, 1, angle_a);
            rotate_plane(&mut w, 2, 3, angle_b);
            let w = unit_f64(w);
            ir.push(v.into_iter().map(|x| x as f32).collect());
            rgb.push(w.into_iter().map(|x| x as f32).collect());
        }

        let cal = fit_isometric(&ir, &rgb).expect("procrustes fit should succeed");
        assert!(matches!(
            cal,
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 64,
                fitted_pairs: 10,
                ..
            }
        ));
        assert!(cal.is_valid(d));
        assert_eq!(cal.fitted_pairs(), 10);

        for (xi, xr) in ir.iter().zip(&rgb) {
            let raw_cos = dot_f32_as_f64(xi, xr);
            let y = cal.apply(xi).expect("apply on training ir");
            let adj_cos = dot_f32_as_f64(&y, xr);
            assert!(
                adj_cos > 0.95 && adj_cos > raw_cos + 0.2,
                "procrustes should recover rotation ({adj_cos} vs {raw_cos})"
            );
        }

        let probes = lcg_rows(77, 100, d);
        for pair in probes.chunks_exact(2) {
            let x = unit(pair[0].clone());
            let y = unit(pair[1].clone());
            let rx = cal.apply(&x).expect("apply x");
            let ry = cal.apply(&y).expect("apply y");
            let diff = (dot_f32_as_f64(&rx, &ry) - dot_f32_as_f64(&x, &y)).abs();
            assert!(diff < 1e-5, "isometry violated by {diff}");
        }

        let sec_cap = 30.0_f64.to_radians();
        let clamped = fit_isometric_with_caps(&ir, &rgb, MAX_PRIMARY_ANGLE_RAD, sec_cap)
            .expect("clamped procrustes fit should succeed");
        assert!(clamped.is_valid(d));
        if let IsometricCalibration::ProcrustesSubspaceV1 { rank, delta, .. } = &clamped {
            let angles = principal_angles_deg(delta, *rank);
            assert!(angles.len() >= 4);
            assert!(
                angles[0] > 40.0,
                "primary plane angle should remain above secondary cap: {angles:?}"
            );
            assert!(
                angles[2] <= 30.5 && angles[2] >= 29.0,
                "secondary plane angle should be clamped near 30 deg: {angles:?}"
            );
            for (idx, &ang) in angles.iter().enumerate().skip(2) {
                assert!(
                    ang <= 30.5,
                    "secondary angle[{idx}]={ang} exceeded 30.5 deg: {angles:?}"
                );
            }
        } else {
            panic!("expected ProcrustesSubspaceV1");
        }

        let json = serde_json::to_string(&clamped).unwrap();
        assert!(json.contains("\"kind\":\"procrustes_subspace_v1\""));
        let back: IsometricCalibration = serde_json::from_str(&json).unwrap();
        assert_eq!(back, clamped);
    }

    #[test]
    fn isometric_fit_handles_rank_deficient_antipodal_and_non_finite_inputs() {
        let d = 64;

        // 1a. n = 10 identical IR == RGB pairs (rank 1): falls back cleanly to identity geodesic.
        let v = unit(lcg_rows(5, 1, d).remove(0));
        let same = vec![v.clone(); 10];
        let cal_r1 = fit_isometric(&same, &same).expect("rank-1 identical fit");
        assert!(matches!(
            cal_r1,
            IsometricCalibration::GeodesicTransportV1 {
                fitted_pairs: 10,
                sin_theta: 0.0,
                cos_theta: 1.0,
                theta_rad: 0.0,
                ..
            }
        ));
        assert!(cal_r1.is_valid(d));

        // 1b. n = 10 identical IR != RGB pairs (rank 2): valid, finite, moves toward rgb.
        let mut w_f64: Vec<f64> = v.iter().map(|&x| f64::from(x)).collect();
        rotate_plane(&mut w_f64, 0, 1, 25.0_f64.to_radians());
        let w: Vec<f32> = unit_f64(w_f64).into_iter().map(|x| x as f32).collect();
        let cal_r2 = fit_isometric(&same, &vec![w.clone(); 10]).expect("rank-2 identical fit");
        assert!(cal_r2.is_valid(d));
        let mapped = cal_r2.apply(&v).expect("apply rank-2");
        assert!(dot_f32_as_f64(&mapped, &w) > dot_f32_as_f64(&v, &w));

        // 1c. n = 5 near-identical pairs (theta < 1e-7): identity geodesic.
        let cal_id = fit_isometric(&same[..5], &same[..5]).expect("identity geodesic");
        assert!(matches!(
            cal_id,
            IsometricCalibration::GeodesicTransportV1 {
                fitted_pairs: 5,
                sin_theta: 0.0,
                cos_theta: 1.0,
                theta_rad: 0.0,
                ..
            }
        ));
        assert!(cal_id.is_valid(d));

        // 1d. Near-singular Cayley retry: construct n = 10 pairs where B^T A is exactly
        // diag(-0.75, -0.75, 1.25, 1.25, 1, 1, 1, 1, 1, 1): singular (I + R_sub has 0 pivots)
        // at lambda = 0.5, nonsingular on single retry at lambda = 1.0.
        let mut ir_retry = vec![vec![0.0f32; d]; 10];
        let mut rgb_retry = vec![vec![0.0f32; d]; 10];
        let c = (0.75_f64 / 2.0_f64).sqrt() as f32;
        let s = (1.0_f64 - 0.75_f64 / 2.0_f64).sqrt() as f32;
        for (idx, sign) in [(0usize, 1.0f32), (1, -1.0)] {
            ir_retry[idx][0] = c;
            ir_retry[idx][2] = sign * s;
            rgb_retry[idx][0] = -c;
            rgb_retry[idx][2] = sign * s;
        }
        for (idx, sign) in [(2usize, 1.0f32), (3, -1.0)] {
            ir_retry[idx][1] = c;
            ir_retry[idx][3] = sign * s;
            rgb_retry[idx][1] = -c;
            rgb_retry[idx][3] = sign * s;
        }
        for i in 4..10 {
            ir_retry[i][i] = 1.0;
            rgb_retry[i][i] = 1.0;
        }
        let cal_retry = fit_isometric(&ir_retry, &rgb_retry).expect("cayley retry should succeed");
        assert!(cal_retry.is_valid(d));
        assert!(matches!(
            cal_retry,
            IsometricCalibration::ProcrustesSubspaceV1 { lambda, .. }
                if (f64::from(lambda) - 2.0 * PROCRUSTES_LAMBDA).abs() < 1e-6
        ));

        // 1e. Still singular even after doubling lambda (eigenvalue -2.0 in plane (0, 1)):
        // falls back cleanly to valid GeodesicTransportV1.
        let mut ir_sing = vec![vec![0.0f32; d]; 10];
        let mut rgb_sing = vec![vec![0.0f32; d]; 10];
        for i in 0..2 {
            ir_sing[i][0] = 1.0;
            rgb_sing[i][0] = -1.0;
        }
        for i in 2..4 {
            ir_sing[i][1] = 1.0;
            rgb_sing[i][1] = -1.0;
        }
        for i in 4..10 {
            ir_sing[i][i] = 1.0;
            rgb_sing[i][i] = 1.0;
        }
        let cal_fb = fit_isometric(&ir_sing, &rgb_sing).expect("double-singular fallback");
        assert!(matches!(
            cal_fb,
            IsometricCalibration::GeodesicTransportV1 {
                fitted_pairs: 10,
                ..
            }
        ));
        assert!(cal_fb.is_valid(d));

        // 2. Antipodal means (rgb[i] = -ir[i], theta = pi): returns None for both regimes.
        let ir5: Vec<Vec<f32>> = (0..5)
            .map(|i| {
                let mut r = vec![0.0f32; d];
                r[0] = 1.0;
                r[1 + i] = 0.05;
                unit(r)
            })
            .collect();
        let rgb5: Vec<Vec<f32>> = ir5
            .iter()
            .map(|r| r.iter().map(|&x| -x).collect())
            .collect();
        assert!(fit_isometric(&ir5, &rgb5).is_none());

        let ir10: Vec<Vec<f32>> = (0..10)
            .map(|i| {
                let mut r = vec![0.0f32; d];
                r[0] = 1.0;
                r[1 + i] = 0.05;
                unit(r)
            })
            .collect();
        let rgb10: Vec<Vec<f32>> = ir10
            .iter()
            .map(|r| r.iter().map(|&x| -x).collect())
            .collect();
        assert!(fit_isometric(&ir10, &rgb10).is_none());

        // Zero-mean exact antipodal pairs (n = 10) also fail closed.
        let mut ir_zm = vec![vec![0.0f32; d]; 10];
        for i in 0..5 {
            ir_zm[2 * i][i] = 1.0;
            ir_zm[2 * i + 1][i] = -1.0;
        }
        let rgb_zm: Vec<Vec<f32>> = ir_zm
            .iter()
            .map(|r| r.iter().map(|&x| -x).collect())
            .collect();
        assert!(fit_isometric(&ir_zm, &rgb_zm).is_none());

        // 3. Non-finite elements or zero / near-zero vectors return None.
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut bad_ir = same[..5].to_vec();
            bad_ir[2][0] = bad;
            assert!(fit_isometric(&bad_ir, &same[..5]).is_none());
            assert!(fit_isometric(&same[..5], &bad_ir).is_none());
        }
        let mut zero_ir = same[..5].to_vec();
        zero_ir[0] = vec![0.0; d];
        assert!(fit_isometric(&zero_ir, &same[..5]).is_none());
        let mut tiny_rgb = same[..5].to_vec();
        tiny_rgb[1] = vec![1e-8; d];
        assert!(fit_isometric(&same[..5], &tiny_rgb).is_none());

        // Invalid angle caps fail closed.
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], f64::NAN, 0.5).is_none());
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], -0.1, 0.5).is_none());
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], 2.0, 0.5).is_none());
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], 1.0, -0.1).is_none());
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], 1.0, 2.0).is_none());
        assert!(fit_isometric_with_caps(&same[..5], &same[..5], 0.3, 0.5).is_none());

        // 4. Out-of-range pair counts and mismatched dimensions return None.
        assert!(fit_isometric(&same[..2], &same[..2]).is_none());
        assert!(fit_isometric(&vec![v.clone(); 31], &vec![v.clone(); 31]).is_none());
        assert!(fit_isometric(&same[..4], &same[..5]).is_none());
        assert!(fit_isometric(&vec![vec![]; 3], &vec![vec![]; 3]).is_none());
        let mut bad_dim = same[..4].to_vec();
        bad_dim[3].pop();
        assert!(fit_isometric(&bad_dim, &same[..4]).is_none());
    }

    #[test]
    fn isometric_is_valid_rejects_non_orthogonal_or_reflection_payloads() {
        let theta = 0.5_f64;
        let valid_geo = IsometricCalibration::GeodesicTransportV1 {
            u1: vec![1.0, 0.0, 0.0, 0.0],
            u2: vec![0.0, 1.0, 0.0, 0.0],
            cos_theta: theta.cos() as f32,
            sin_theta: theta.sin() as f32,
            theta_rad: theta as f32,
            fitted_pairs: 5,
        };
        let probe = [0.5_f32, -0.5, 0.5, 0.5];
        assert!(valid_geo.is_valid(4));
        assert!(valid_geo.apply(&probe).is_some());
        assert!(valid_geo.apply(&[f32::NAN, 0.0, 0.0, 0.0]).is_none());
        assert!(!valid_geo.is_valid(3));
        assert!(valid_geo.apply(&[1.0, 0.0, 0.0]).is_none());

        // Tamper GeodesicTransportV1: cos^2 + sin^2 != 1, non-unit, non-orthogonal, theta > pi/2.
        let bad_geo = [
            IsometricCalibration::GeodesicTransportV1 {
                cos_theta: 0.9,
                sin_theta: 0.9,
                theta_rad: theta as f32,
                u1: vec![1.0, 0.0, 0.0, 0.0],
                u2: vec![0.0, 1.0, 0.0, 0.0],
                fitted_pairs: 5,
            },
            IsometricCalibration::GeodesicTransportV1 {
                u1: vec![1.0, 0.0, 0.0, 0.0],
                u2: vec![0.5, 0.5, 0.0, 0.0], // non-orthogonal and non-unit
                cos_theta: theta.cos() as f32,
                sin_theta: theta.sin() as f32,
                theta_rad: theta as f32,
                fitted_pairs: 5,
            },
            IsometricCalibration::GeodesicTransportV1 {
                u1: vec![1.0, 0.0, 0.0, 0.0],
                u2: vec![0.70710677, 0.70710677, 0.0, 0.0], // unit but non-orthogonal
                cos_theta: theta.cos() as f32,
                sin_theta: theta.sin() as f32,
                theta_rad: theta as f32,
                fitted_pairs: 5,
            },
            IsometricCalibration::GeodesicTransportV1 {
                u1: vec![2.0, 0.0, 0.0, 0.0], // non-unit u1
                u2: vec![0.0, 1.0, 0.0, 0.0],
                cos_theta: theta.cos() as f32,
                sin_theta: theta.sin() as f32,
                theta_rad: theta as f32,
                fitted_pairs: 5,
            },
            IsometricCalibration::GeodesicTransportV1 {
                u1: vec![1.0, 0.0, 0.0, 0.0],
                u2: vec![0.0, 1.0, 0.0, 0.0],
                cos_theta: (2.0_f64).cos() as f32,
                sin_theta: (2.0_f64).sin() as f32,
                theta_rad: 2.0, // > pi/2
                fitted_pairs: 5,
            },
            IsometricCalibration::GeodesicTransportV1 {
                u1: vec![1.0, 0.0, 0.0, 0.0],
                u2: vec![0.0, 1.0, 0.0, 0.0],
                cos_theta: -1.0, // contradicts theta_rad = 0.0
                sin_theta: 0.0,
                theta_rad: 0.0,
                fitted_pairs: 5,
            },
        ];
        for (idx, g) in bad_geo.iter().enumerate() {
            assert!(!g.is_valid(4), "bad_geo[{idx}] should be invalid");
            assert!(g.apply(&probe).is_none(), "bad_geo[{idx}] should not apply");
        }

        let tampered_huge_u2 = IsometricCalibration::GeodesicTransportV1 {
            u1: vec![1.0, 0.0, 0.0, 0.0],
            u2: vec![0.0, 1e19, 0.0, 0.0],
            cos_theta: 0.99996,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: 5,
        };
        assert!(!tampered_huge_u2.is_valid(4));
        assert!(tampered_huge_u2.apply(&[0.0, 1.0, 0.0, 0.0]).is_none());

        // Valid ProcrustesSubspaceV1 (90 deg rotation in plane (0, 1)).
        let valid_proc = IsometricCalibration::ProcrustesSubspaceV1 {
            dim: 4,
            rank: 2,
            q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            delta: vec![-1.0, -1.0, 1.0, -1.0],
            lambda: 0.5,
            max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
            fitted_pairs: 10,
        };
        assert!(valid_proc.is_valid(4));
        assert!(valid_proc.apply(&probe).is_some());

        let bad_proc = [
            // Scaled delta breaking orthogonality.
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 4,
                rank: 2,
                q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                delta: vec![-0.5, -0.5, 0.5, -0.5],
                lambda: 0.5,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 10,
            },
            // Reflection (det = -1): R = diag(-1, 1) -> Delta = diag(-2, 0).
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 4,
                rank: 2,
                q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                delta: vec![-2.0, 0.0, 0.0, 0.0],
                lambda: 0.5,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 10,
            },
            // Non-orthonormal Q^T.
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 4,
                rank: 2,
                q_t: vec![1.0, 0.0, 0.0, 0.0, 0.5, 0.866, 0.0, 0.0],
                delta: vec![-1.0, -1.0, 1.0, -1.0],
                lambda: 0.5,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 10,
            },
            // rank > 60 (2 * MAX_FIT_PAIRS).
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 64,
                rank: 61,
                q_t: vec![0.0; 61 * 64],
                delta: vec![0.0; 61 * 61],
                lambda: 0.5,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 30,
            },
            // rank == 0.
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 4,
                rank: 0,
                q_t: vec![],
                delta: vec![],
                lambda: 0.5,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 10,
            },
            // Non-finite lambda.
            IsometricCalibration::ProcrustesSubspaceV1 {
                dim: 4,
                rank: 2,
                q_t: vec![1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0],
                delta: vec![-1.0, -1.0, 1.0, -1.0],
                lambda: f32::NAN,
                max_angle_rad: MAX_PRIMARY_ANGLE_RAD as f32,
                fitted_pairs: 10,
            },
        ];
        for (idx, p) in bad_proc.iter().enumerate() {
            let dim = if let IsometricCalibration::ProcrustesSubspaceV1 { dim, .. } = p {
                *dim
            } else {
                4
            };
            assert!(!p.is_valid(dim), "bad_proc[{idx}] should be invalid");
            let x = vec![0.5_f32; dim];
            assert!(p.apply(&x).is_none(), "bad_proc[{idx}] should not apply");
        }
    }

    #[test]
    fn procrustes_clamps_isoclinic_degenerate_planes_without_cross_bleed() {
        let d = 64;
        for (planes, rot_deg) in [(2usize, 120.0_f64), (3usize, 120.0_f64), (2usize, 80.0_f64)] {
            let k = 2 * planes;
            let raw_axes: Vec<Vec<f64>> = lcg_rows(31 + (planes as u64) * 7 + rot_deg as u64, k, d)
                .into_iter()
                .map(|row| row.into_iter().map(f64::from).collect())
                .collect();
            let q_basis = mgs_cp_basis(&raw_axes, d, MGS_TOL);
            assert_eq!(q_basis.len(), k);

            let angle = rot_deg.to_radians();
            let (s, c) = angle.sin_cos();
            let apply_isoclinic = |vec_d: &[f64]| -> Vec<f64> {
                let mut out = vec_d.to_vec();
                for p in 0..planes {
                    let a = &q_basis[2 * p];
                    let b = &q_basis[2 * p + 1];
                    let ca = dot_f64(vec_d, a);
                    let cb = dot_f64(vec_d, b);
                    let da = (c - 1.0) * ca - s * cb;
                    let db = s * ca + (c - 1.0) * cb;
                    for i in 0..d {
                        out[i] += da * a[i] + db * b[i];
                    }
                }
                unit_f64(out)
            };

            // Repeating each vector of a mixed orthonormal basis of the subspace twice yields
            // A^T A = 2 * I_k with dense cross-terms in M_sub, so M_sub = 2 * R + lambda * I_k
            // has strictly equal principal angles across all planes in a non-aligned basis.
            let mix_raw: Vec<Vec<f64>> = lcg_rows(97 + (planes as u64) * 13 + rot_deg as u64, k, k)
                .into_iter()
                .map(|row| row.into_iter().map(f64::from).collect())
                .collect();
            let mix_orth = mgs_cp_basis(&mix_raw, k, MGS_TOL);
            assert_eq!(mix_orth.len(), k);
            let ir_basis: Vec<Vec<f64>> = mix_orth
                .iter()
                .map(|coeffs| {
                    let mut v = vec![0.0f64; d];
                    for (&ck, qk) in coeffs.iter().zip(&q_basis) {
                        for (vi, &qki) in v.iter_mut().zip(qk) {
                            *vi += ck * qki;
                        }
                    }
                    unit_f64(v)
                })
                .collect();

            let mut ir = Vec::with_capacity(2 * k);
            let mut rgb = Vec::with_capacity(2 * k);
            for _rep in 0..2 {
                for v in &ir_basis {
                    ir.push(v.iter().map(|&x| x as f32).collect());
                    rgb.push(apply_isoclinic(v).into_iter().map(|x| x as f32).collect());
                }
            }

            let max_primary_rad = 90.0_f64.to_radians();
            let max_secondary_rad = 45.0_f64.to_radians();
            let cal = fit_isometric_with_caps(&ir, &rgb, max_primary_rad, max_secondary_rad)
                .expect("isoclinic procrustes fit should succeed");
            assert!(cal.is_valid(d));

            let IsometricCalibration::ProcrustesSubspaceV1 { rank, delta, .. } = &cal else {
                panic!("expected ProcrustesSubspaceV1 for {planes} planes at {rot_deg} deg");
            };
            let angles = principal_angles_deg(delta, *rank);
            assert!(angles.len() >= k);
            assert!(
                angles[0] <= 90.5 && angles[1] <= 90.5,
                "primary pair exceeded cap for {planes} planes at {rot_deg} deg: {angles:?}"
            );
            if rot_deg >= 110.0 {
                assert!(
                    angles[0] >= 89.0 && angles[1] >= 89.0,
                    "primary pair was averaged below cap for {planes} planes at {rot_deg} deg: {angles:?}"
                );
            }
            for (idx, &ang) in angles.iter().enumerate().skip(2) {
                assert!(
                    ang <= 45.5,
                    "secondary angle[{idx}]={ang} exceeded 45.5 deg for {planes} planes at {rot_deg} deg: {angles:?}"
                );
            }

            // Verify exact SO(d) isometry on 50 random unit pairs.
            let probes = lcg_rows(131, 100, d);
            for pair in probes.chunks_exact(2) {
                let x = unit(pair[0].clone());
                let y = unit(pair[1].clone());
                let rx = cal.apply(&x).expect("apply x");
                let ry = cal.apply(&y).expect("apply y");
                let diff = (dot_f32_as_f64(&rx, &ry) - dot_f32_as_f64(&x, &y)).abs();
                assert!(diff < 1e-5, "isometry violated by {diff}");
            }
        }

        // Explicitly interleave the two isoclinic plane pairs as [q0, q2, q1, q3] in a
        // non-axis-aligned basis so K's columns are already orthogonal with equal singular values,
        // placing (v0, u0) at indices (0, 2) and (v1, u1) at indices (1, 3).
        let raw_axes: Vec<Vec<f64>> = lcg_rows(211, 4, d)
            .into_iter()
            .map(|row| row.into_iter().map(f64::from).collect())
            .collect();
        let q = mgs_cp_basis(&raw_axes, d, MGS_TOL);
        assert_eq!(q.len(), 4);
        let (s, c) = 120.0_f64.to_radians().sin_cos();
        let rot2 = |v: &[f64]| -> Vec<f64> {
            let mut out = v.to_vec();
            for p in 0..2 {
                let a = &q[2 * p];
                let b = &q[2 * p + 1];
                let ca = dot_f64(v, a);
                let cb = dot_f64(v, b);
                let da = (c - 1.0) * ca - s * cb;
                let db = s * ca + (c - 1.0) * cb;
                for i in 0..d {
                    out[i] += da * a[i] + db * b[i];
                }
            }
            unit_f64(out)
        };
        let ordered = [&q[0], &q[2], &q[1], &q[3]];
        let mut ir = Vec::with_capacity(8);
        let mut rgb = Vec::with_capacity(8);
        for _rep in 0..2 {
            for v in ordered {
                ir.push(v.iter().map(|&x| x as f32).collect());
                rgb.push(rot2(v).into_iter().map(|x| x as f32).collect());
            }
        }
        let cal = fit_isometric_with_caps(&ir, &rgb, 90.0_f64.to_radians(), 45.0_f64.to_radians())
            .expect("interleaved isoclinic fit should succeed");
        assert!(cal.is_valid(d));
        let IsometricCalibration::ProcrustesSubspaceV1 { rank, delta, .. } = &cal else {
            panic!("expected ProcrustesSubspaceV1 for interleaved isoclinic rotation");
        };
        let angles = principal_angles_deg(delta, *rank);
        assert!(
            angles[0] <= 90.5 && angles[1] <= 90.5 && angles[0] >= 89.0 && angles[1] >= 89.0,
            "interleaved primary pair wrong: {angles:?}"
        );
        for (idx, &ang) in angles.iter().enumerate().skip(2) {
            assert!(
                ang <= 45.5,
                "interleaved secondary angle[{idx}]={ang} exceeded 45.5 deg: {angles:?}"
            );
        }

        // Exact axis-interleaved [e0, e2, e1, e3] gives bit-identical column norms in K,
        // forcing Jacobi's stable sort to return [0, 1, 2, 3] instead of paired columns.
        let mut ir_tie = vec![vec![0.0f32; d]; 8];
        let mut rgb_tie = vec![vec![0.0f32; d]; 8];
        for rep in 0..2 {
            let base = rep * 4;
            ir_tie[base][0] = 1.0;
            rgb_tie[base][0] = c as f32;
            rgb_tie[base][2] = s as f32;

            ir_tie[base + 1][1] = 1.0;
            rgb_tie[base + 1][1] = c as f32;
            rgb_tie[base + 1][3] = s as f32;

            ir_tie[base + 2][2] = 1.0;
            rgb_tie[base + 2][0] = -s as f32;
            rgb_tie[base + 2][2] = c as f32;

            ir_tie[base + 3][3] = 1.0;
            rgb_tie[base + 3][1] = -s as f32;
            rgb_tie[base + 3][3] = c as f32;
        }
        let cal_tie = fit_isometric_with_caps(
            &ir_tie,
            &rgb_tie,
            90.0_f64.to_radians(),
            45.0_f64.to_radians(),
        )
        .expect("axis-interleaved isoclinic fit should succeed");
        assert!(cal_tie.is_valid(d));
        let IsometricCalibration::ProcrustesSubspaceV1 { rank, delta, .. } = &cal_tie else {
            panic!("expected ProcrustesSubspaceV1 for axis-interleaved isoclinic rotation");
        };
        let angles_tie = principal_angles_deg(delta, *rank);
        assert!(
            angles_tie[0] <= 90.5
                && angles_tie[1] <= 90.5
                && angles_tie[0] >= 89.0
                && angles_tie[1] >= 89.0,
            "axis-interleaved primary pair wrong: {angles_tie:?}"
        );
        for (idx, &ang) in angles_tie.iter().enumerate().skip(2) {
            assert!(
                ang <= 45.5,
                "axis-interleaved secondary angle[{idx}]={ang} exceeded 45.5 deg: {angles_tie:?}"
            );
        }
    }

    #[test]
    fn procrustes_validation_rejects_scaling_perturbation_and_accepts_max_rank_f32_fits() {
        // Tampered payload scaling vectors by 1.0001 exceeds the 1e-6 Gram bound
        // and must be rejected by both is_valid and apply.
        let tampered = IsometricCalibration::ProcrustesSubspaceV1 {
            dim: 2,
            rank: 2,
            q_t: vec![1.0, 0.0, 0.0, 1.0],
            delta: vec![0.0001, 0.0, 0.0, 0.0001],
            lambda: 0.5,
            max_angle_rad: 0.5,
            fitted_pairs: 8,
        };
        assert!(!tampered.is_valid(2));
        assert!(tampered.apply(&[1.0, 0.0]).is_none());

        // Legitimate f32-stored fits up to MAX_FIT_PAIRS (rank 60 in d=512) must
        // pass the tightened is_valid bound.
        let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next_f32 = || -> f32 {
            rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            ((z >> 40) as f32 / ((1u32 << 24) as f32)) * 2.0 - 1.0
        };
        let d = 512usize;
        for n in [8usize, 15, 24, MAX_FIT_PAIRS] {
            let mut ir = Vec::with_capacity(n);
            let mut rgb = Vec::with_capacity(n);
            for _ in 0..n {
                ir.push(unit((0..d).map(|_| next_f32()).collect()));
                rgb.push(unit((0..d).map(|_| next_f32()).collect()));
            }
            let cal = fit_isometric(&ir, &rgb).expect("fit_isometric should succeed");
            assert!(
                matches!(cal, IsometricCalibration::ProcrustesSubspaceV1 { .. }),
                "expected ProcrustesSubspaceV1 at n={n}"
            );
            assert!(
                cal.is_valid(d),
                "legitimate f32 fit must pass is_valid at n={n}"
            );
        }
    }
}

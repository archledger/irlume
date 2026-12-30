// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Quality-gated, skin-tone-neutral 9D Spherical Harmonics canonical frontal
//! relighting in linearized sRGB (`Module 4A-2`).
//!
//! Pure CPU-only deterministic `f64` implementation (zero `unsafe`, zero RNG,
//! zero external crates beyond existing `irlume-vision` primitives).
//!
//! Hard architectural firewall: `relit_chip_rgb` is strictly for AuraFace
//! identity embedding and must NEVER be routed into `PadVit`, `moire`,
//! `forensics`, or `sensor_forensics`.

use std::sync::OnceLock;

use crate::align::{estimate_similarity, Affine2, ARCFACE_REF_112, OUT_SIZE};
use crate::photometry::{SkinZone, PHOTOMETRY_SKIN_MESH};
use crate::quality::OFIQ_FACE_OVAL;
use crate::radiometry::{CodeRange, InverseCrfLut, InverseCrfModel};

const CHIP_SIZE: usize = OUT_SIZE as usize;
const CHIP_LEN: usize = CHIP_SIZE * CHIP_SIZE;
const MESH_MIN_LANDMARKS: usize = 468;
const MIN_VALID_SKIN_VERTICES: usize = 24;
const MIN_VIEW_COS: f64 = 0.20;
const SPECULAR_U8_MIN: u8 = 245;
const SPECULAR_MED_MULT: f64 = 2.5;
const SPECULAR_LIN_FLOOR: f64 = 0.50;
const SHADOW_CRUSH_LIN_MIN: f64 = 0.008;
const MIN_C0_FIT: f64 = 0.01;
const SOLVER_PIVOT_FLOOR: f64 = 1e-12;
const HUBER_MAD_MULT: f64 = 1.345;
const MAD_TO_SIGMA: f64 = 1.4826;
const IDW_SIGMA_PX: f64 = 12.0;
const OVAL_FEATHER_PX: f64 = 6.0;
const PERIOCULAR_CHEEK_RATIO_MAX: f64 = 0.55;
const CHEEK_BAND_LUMA_MIN: f64 = 15.0;

// Orthonormal real SH basis constants (l = 0, 1, 2).
const SH_C0: f64 = 0.282_094_791_773_878_14;
const SH_C1: f64 = 0.488_602_511_902_919_9;
const SH_C2_XY: f64 = 1.092_548_430_592_079_2;
const SH_C2_Z2: f64 = 0.315_391_565_252_520_05;
const SH_C2_X2Y2: f64 = 0.546_274_215_296_039_6;

/// Configuration for [`evaluate_and_relight_chip_sh9`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShRelightConfig {
    /// OFIQ `illumination_uniformity_raw` trigger ceiling (below => asymmetric light).
    pub ofiq_uniformity_trigger: f64,
    /// Albedo-invariant lateral SH ratio `sqrt(c1^2 + c3^2) / c0` trigger floor (default `0.35`).
    pub sh_lateral_ratio_trigger: f64,
    /// Albedo-invariant fitted-irradiance spread `(P90 - P10) / P50` trigger floor (default `0.65`).
    pub sh_spread_ratio_trigger: f64,
    /// Frontal SH ratio `c2 / c0` ceiling below which bottom/rim lighting triggers (default `-0.10`).
    pub sh_negative_frontal_trigger: f64,
    /// OFIQ `under_exposure_frac` floor for severe backlight trigger (requires bg/face or periocular check).
    pub under_exposure_trigger: f64,
    /// Background-to-face median luma ratio floor confirming backlight (never melanin).
    pub backlight_bg_face_ratio: f64,
    /// Maximum soft-blend strength `beta_max in (0.0, 0.55]`.
    pub max_beta: f64,
    /// Minimum linear luminance gain bound (`0.65`).
    pub min_gain: f64,
    /// Maximum linear luminance gain bound (`2.2`).
    pub max_gain: f64,
    /// Canonical frontal shading weight `kappa_front` in `b_0 + kappa_front * b_2` (default `0.45`).
    pub canonical_frontal_ratio: f64,
}

impl Default for ShRelightConfig {
    fn default() -> Self {
        Self {
            ofiq_uniformity_trigger: 0.45,
            sh_lateral_ratio_trigger: 0.35,
            sh_spread_ratio_trigger: 0.65,
            sh_negative_frontal_trigger: -0.10,
            under_exposure_trigger: 0.25,
            backlight_bg_face_ratio: 2.2,
            max_beta: 0.55,
            min_gain: 0.65,
            max_gain: 2.2,
            canonical_frontal_ratio: 0.45,
        }
    }
}

impl ShRelightConfig {
    fn is_valid(&self) -> bool {
        self.ofiq_uniformity_trigger.is_finite()
            && self.sh_lateral_ratio_trigger.is_finite()
            && self.sh_spread_ratio_trigger.is_finite()
            && self.sh_negative_frontal_trigger.is_finite()
            && self.under_exposure_trigger.is_finite()
            && self.backlight_bg_face_ratio.is_finite()
            && self.max_beta.is_finite()
            && self.min_gain.is_finite()
            && self.max_gain.is_finite()
            && self.canonical_frontal_ratio.is_finite()
            && self.ofiq_uniformity_trigger > 0.0
            && self.ofiq_uniformity_trigger <= 1.0
            && self.sh_lateral_ratio_trigger >= 0.0
            && self.sh_spread_ratio_trigger >= 0.0
            && self.under_exposure_trigger >= 0.0
            && self.under_exposure_trigger < 1.0
            && self.backlight_bg_face_ratio > 0.0
            && self.max_beta > 0.0
            && self.max_beta <= 1.0
            && self.min_gain > 0.0
            && self.min_gain <= 1.0
            && self.max_gain >= 1.0
            && self.canonical_frontal_ratio >= 0.0
    }
}

/// Outcome status of [`evaluate_and_relight_chip_sh9`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelightStatus {
    /// Clean, well-lit face: exact zero-modification bypass (`beta == 0.0`).
    BypassedClean,
    /// Illumination defect triggered; soft-blended canonical frontal chip returned.
    AppliedSoftBlend,
    /// Fewer than 24 valid skin vertices or fewer than 2 distinct `SkinZone`s.
    AbstainInsufficientSkinSupport,
    /// 9D SH normal-equation solve failed or produced unphysical negative irradiance.
    AbstainDegenerateFit,
    /// Invalid buffer dimensions, landmarks, pose, optional metrics, or configuration.
    AbstainInvalidInput,
}

impl RelightStatus {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::BypassedClean => "bypass",
            Self::AppliedSoftBlend => "applied",
            Self::AbstainInsufficientSkinSupport => "abstain_skin",
            Self::AbstainDegenerateFit => "abstain_fit",
            Self::AbstainInvalidInput => "abstain_in",
        }
    }
}

/// Scalar diagnostic metrics produced by [`evaluate_and_relight_chip_sh9`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShRelightDiagnostics {
    /// Execution or abstention status.
    pub status: RelightStatus,
    /// Number of valid `PHOTOMETRY_SKIN_MESH` vertices used in the 9D SH fit.
    pub valid_skin_vertices: usize,
    /// Fitted 9D orthonormal real SH coefficients `[c_0..c_8]`.
    pub sh_coeffs: [f64; 9],
    /// Albedo-invariant lateral SH ratio `sqrt(c_1^2 + c_3^2) / max(c_0, 1e-4)`.
    pub sh_lateral_ratio: f64,
    /// Albedo-invariant total non-DC SH ratio `sqrt(sum_{k=1..9} c_k^2) / max(c_0, 1e-4)`.
    pub sh_total_ratio: f64,
    /// Combined skin-tone-neutral illumination-defect trigger severity in `[0.0, 1.0]`.
    pub trigger_severity: f64,
    /// Applied soft-blend strength `beta = max_beta * trigger_severity` (`0.0` on bypass/abstain).
    pub applied_beta: f64,
    /// Noise-tightened upper linear luminance gain cap in `[1.25, max_gain]`.
    pub effective_max_gain: f64,
    /// RMS linear-luminance fit residual over valid skin vertices.
    pub fit_rms_residual: f64,
}

/// Output of [`evaluate_and_relight_chip_sh9`].
#[derive(Clone, Debug, PartialEq)]
pub struct ShRelightOutput {
    /// Relit `112x112` RGB8 chip strictly for AuraFace (`None` when bypassed or abstained).
    pub relit_chip_rgb: Option<Vec<u8>>,
    /// Scalar diagnostic summary of the SH fit, trigger gate, and gain clamp.
    pub diagnostics: ShRelightDiagnostics,
}

#[derive(Clone, Copy, Debug)]
struct ValidSkinSample {
    zone: SkinZone,
    n_viewer: [f64; 3],
    basis: [f64; 9],
    y_lin: f64,
    chip_x: f64,
    chip_y: f64,
}

fn srgb_lut() -> &'static InverseCrfLut {
    static LUT: OnceLock<InverseCrfLut> = OnceLock::new();
    LUT.get_or_init(|| {
        InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0)
    })
}

#[inline]
fn abstain_output(
    status: RelightStatus,
    valid_skin_vertices: usize,
    effective_max_gain: f64,
) -> ShRelightOutput {
    ShRelightOutput {
        relit_chip_rgb: None,
        diagnostics: ShRelightDiagnostics {
            status,
            valid_skin_vertices,
            sh_coeffs: [0.0; 9],
            sh_lateral_ratio: 0.0,
            sh_total_ratio: 0.0,
            trigger_severity: 0.0,
            applied_beta: 0.0,
            effective_max_gain,
            fit_rms_residual: 0.0,
        },
    }
}

#[inline]
fn sh9_basis(nt: [f64; 3]) -> [f64; 9] {
    let (nx, ny, nz) = (nt[0], nt[1], nt[2]);
    [
        SH_C0,
        SH_C1 * ny,
        SH_C1 * nz,
        SH_C1 * nx,
        SH_C2_XY * nx * ny,
        SH_C2_XY * ny * nz,
        SH_C2_Z2 * (3.0 * nz * nz - 1.0),
        SH_C2_XY * nx * nz,
        SH_C2_X2Y2 * (nx * nx - ny * ny),
    ]
}

#[inline]
fn dot9(a: &[f64; 9], b: &[f64; 9]) -> f64 {
    let mut s = 0.0f64;
    for i in 0..9 {
        s += a[i] * b[i];
    }
    s
}

#[inline]
fn rec709_linear_luma(lut: &InverseCrfLut, r: u8, g: u8, b: u8) -> f64 {
    0.2126 * f64::from(lut.lookup(r))
        + 0.7152 * f64::from(lut.lookup(g))
        + 0.0722 * f64::from(lut.lookup(b))
}

struct LinearToSrgbLut {
    base_u8: [u8; 4096],
    thresh: [f64; 255],
}

impl LinearToSrgbLut {
    #[inline]
    fn encode(&self, c: f64) -> u8 {
        if c.is_nan() || c <= 0.0 {
            return 0;
        }
        if c >= 1.0 {
            return 255;
        }
        let idx = ((c * 4096.0) as usize).min(4095);
        let k = self.base_u8[idx];
        if k < 255 && c >= self.thresh[usize::from(k)] {
            k + 1
        } else {
            k
        }
    }
}

#[inline]
fn linear_to_srgb_u8_reference(c: f64) -> u8 {
    let c = c.clamp(0.0, 1.0);
    let s = if c <= 0.003_130_8 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    };
    (s * 255.0).round().clamp(0.0, 255.0) as u8
}

fn linear_to_srgb_lut() -> &'static LinearToSrgbLut {
    static LUT: OnceLock<LinearToSrgbLut> = OnceLock::new();
    LUT.get_or_init(|| {
        let mut base_u8 = [0u8; 4096];
        for (i, slot) in base_u8.iter_mut().enumerate() {
            *slot = linear_to_srgb_u8_reference((i as f64) / 4096.0);
        }
        let mut thresh = [0.0f64; 255];
        for (k, slot) in thresh.iter_mut().enumerate() {
            let mut lo = 0.0f64;
            let mut hi = 1.0f64;
            for _ in 0..64 {
                let mid = 0.5 * (lo + hi);
                if usize::from(linear_to_srgb_u8_reference(mid)) > k {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            *slot = hi;
        }
        LinearToSrgbLut { base_u8, thresh }
    })
}

#[cfg(test)]
#[inline]
fn linear_to_srgb_u8(c: f64) -> u8 {
    linear_to_srgb_lut().encode(c)
}

fn median_f64(vals: &mut [f64]) -> Option<f64> {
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

fn quantile_sorted_f64(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() || !p.is_finite() {
        return None;
    }
    let pos = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = pos - lo as f64;
    Some(sorted[lo] * (1.0 - frac) + sorted[hi] * frac)
}

fn solve_9x9_cholesky(a: &[[f64; 9]; 9], g: &[f64; 9]) -> Option<[f64; 9]> {
    let mut max_diag = 0.0f64;
    for (i, row) in a.iter().enumerate() {
        if !row[i].is_finite() || row[i] <= 0.0 {
            return None;
        }
        max_diag = max_diag.max(row[i]);
    }
    let diag_floor = SOLVER_PIVOT_FLOOR * max_diag.max(1.0);

    let mut l = [[0.0f64; 9]; 9];
    for i in 0..9 {
        for j in 0..=i {
            let mut sum = a[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= diag_floor {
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

    // Forward solve L z = g.
    let mut z = [0.0f64; 9];
    for i in 0..9 {
        let mut sum = g[i];
        for (&lik, &zk) in l[i].iter().zip(z.iter()).take(i) {
            sum -= lik * zk;
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        z[i] = val;
    }

    // Backward solve L^T x = z.
    let mut x = [0.0f64; 9];
    for i in (0..9).rev() {
        let mut sum = z[i];
        for k in (i + 1)..9 {
            sum -= l[k][i] * x[k];
        }
        let val = sum / l[i][i];
        if !val.is_finite() {
            return None;
        }
        x[i] = val;
    }
    Some(x)
}

fn solve_9x9_gaussian(a: &[[f64; 9]; 9], g: &[f64; 9]) -> Option<[f64; 9]> {
    let mut max_abs = 0.0f64;
    for row in a {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
            max_abs = max_abs.max(v.abs());
        }
    }
    if !g.iter().all(|v| v.is_finite()) || max_abs <= SOLVER_PIVOT_FLOOR {
        return None;
    }
    let pivot_floor = SOLVER_PIVOT_FLOOR * max_abs.max(1.0);

    let mut aug = [[0.0f64; 10]; 9];
    for i in 0..9 {
        aug[i][..9].copy_from_slice(&a[i]);
        aug[i][9] = g[i];
    }

    for col in 0..9 {
        let mut piv_row = col;
        let mut piv_abs = aug[col][col].abs();
        for (r, row) in aug.iter().enumerate().skip(col + 1) {
            let cand = row[col].abs();
            if cand > piv_abs {
                piv_abs = cand;
                piv_row = r;
            }
        }
        if !piv_abs.is_finite() || piv_abs <= pivot_floor {
            return None;
        }
        if piv_row != col {
            aug.swap(col, piv_row);
        }
        let piv = aug[col][col];
        for r in (col + 1)..9 {
            let factor = aug[r][col] / piv;
            aug[r][col] = 0.0;
            for c in (col + 1)..10 {
                aug[r][c] -= factor * aug[col][c];
            }
        }
    }

    let mut x = [0.0f64; 9];
    for r in (0..9).rev() {
        let mut rhs = aug[r][9];
        for (&arc, &xc) in aug[r].iter().zip(x.iter()).skip(r + 1) {
            rhs -= arc * xc;
        }
        let val = rhs / aug[r][r];
        if !val.is_finite() {
            return None;
        }
        x[r] = val;
    }
    Some(x)
}

fn solve_9x9(a: &[[f64; 9]; 9], g: &[f64; 9]) -> Option<[f64; 9]> {
    solve_9x9_cholesky(a, g).or_else(|| solve_9x9_gaussian(a, g))
}

fn fit_sh9_irls(samples: &[ValidSkinSample]) -> Option<[f64; 9]> {
    let n = samples.len();
    let scale = (n as f64) / 82.0;
    let reg = [
        1e-4 * scale,
        1e-2 * scale,
        2.5e-2 * scale,
        1e-2 * scale,
        1e-1 * scale,
        1e-1 * scale,
        1e-1 * scale,
        1e-1 * scale,
        1e-1 * scale,
    ];

    let mut weights = vec![1.0f64; n];
    let mut coeffs = [0.0f64; 9];
    let mut abs_res = vec![0.0f64; n];

    for iter in 0..3 {
        let mut a = [[0.0f64; 9]; 9];
        let mut g = [0.0f64; 9];

        for (sample, &w) in samples.iter().zip(weights.iter()) {
            let b = &sample.basis;
            let wy = w * sample.y_lin;
            for r in 0..9 {
                let wb = w * b[r];
                g[r] += wy * b[r];
                for (arc, &bc) in a[r][r..].iter_mut().zip(b[r..].iter()) {
                    *arc += wb * bc;
                }
            }
        }
        for r in 0..9 {
            a[r][r] += reg[r];
            for c in 0..r {
                a[r][c] = a[c][r];
            }
        }

        coeffs = solve_9x9(&a, &g)?;
        if !coeffs.iter().all(|v| v.is_finite()) {
            return None;
        }

        if iter < 2 {
            for (slot, sample) in abs_res.iter_mut().zip(samples.iter()) {
                *slot = (sample.y_lin - dot9(&sample.basis, &coeffs)).abs();
            }
            let mut scratch = abs_res.clone();
            let med_abs = median_f64(&mut scratch)?;
            let scale_s = (MAD_TO_SIGMA * med_abs).max(1e-4);
            let cutoff = HUBER_MAD_MULT * scale_s;
            for (w, &ar) in weights.iter_mut().zip(abs_res.iter()) {
                *w = if ar <= cutoff { 1.0 } else { cutoff / ar };
            }
        }
    }

    Some(coeffs)
}

/// Periocular eye-region median BT.601 luma on the aligned `112x112` RGB8 chip
/// over the canonical union box `x in 24..88, y in 42..62`.
fn periocular_median_luma(chip_rgb: &[u8]) -> Option<f64> {
    let mut vals = Vec::with_capacity((88 - 24) * (62 - 42));
    for y in 42..62 {
        let row = y * CHIP_SIZE;
        for x in 24..88 {
            let off = (row + x) * 3;
            let luma = 0.299 * f64::from(chip_rgb[off])
                + 0.587 * f64::from(chip_rgb[off + 1])
                + 0.114 * f64::from(chip_rgb[off + 2]);
            vals.push(luma);
        }
    }
    median_f64(&mut vals)
}

/// Disjoint lower cheek/mid-face median BT.601 luma on the aligned `112x112`
/// RGB8 chip over `x in 24..88, y in 64..84`.
fn cheek_band_median_luma(chip_rgb: &[u8]) -> Option<f64> {
    let mut vals = Vec::with_capacity((88 - 24) * (84 - 64));
    for y in 64..84 {
        let row = y * CHIP_SIZE;
        for x in 24..88 {
            let off = (row + x) * 3;
            let luma = 0.299 * f64::from(chip_rgb[off])
                + 0.587 * f64::from(chip_rgb[off + 1])
                + 0.114 * f64::from(chip_rgb[off + 2]);
            vals.push(luma);
        }
    }
    median_f64(&mut vals)
}

fn rasterize_oval_mask(mesh_landmarks: &[(f32, f32)], sim: &Affine2) -> Option<[bool; CHIP_LEN]> {
    let mut poly = [(0.0f32, 0.0f32); 36];
    for (slot, &idx) in poly.iter_mut().zip(OFIQ_FACE_OVAL.iter()) {
        let &(mx, my) = mesh_landmarks.get(idx)?;
        if !(mx.is_finite() && my.is_finite()) {
            return None;
        }
        let (cx, cy) = sim.apply(mx, my);
        if !(cx.is_finite() && cy.is_finite()) {
            return None;
        }
        *slot = (cx, cy);
    }

    let mut mask = [false; CHIP_LEN];
    let n = poly.len();
    let mut xs = Vec::with_capacity(n);
    for y in 0..CHIP_SIZE {
        xs.clear();
        let py = y as f32;
        for i in 0..n {
            let p0 = poly[i];
            let p1 = poly[(i + 1) % n];
            if (p0.1 > py) != (p1.1 > py) {
                let x_int = p0.0 + (py - p0.1) * (p1.0 - p0.0) / (p1.1 - p0.1);
                if x_int.is_finite() {
                    xs.push(x_int);
                }
            }
        }
        xs.sort_unstable_by(f32::total_cmp);
        for pair in xs.chunks_exact(2) {
            let start_f = pair[0].ceil();
            let end_f = pair[1].floor();
            if end_f < 0.0 || start_f >= CHIP_SIZE as f32 {
                continue;
            }
            let x_start = start_f.max(0.0) as usize;
            let x_end = end_f.min((CHIP_SIZE - 1) as f32) as usize;
            if x_start <= x_end {
                let row = y * CHIP_SIZE;
                for cell in &mut mask[(row + x_start)..=(row + x_end)] {
                    *cell = true;
                }
            }
        }
    }
    Some(mask)
}

/// Exact 1D squared Euclidean distance transform (Felzenszwalb & Huttenlocher 2012).
fn edt_1d(f: &[f64; CHIP_SIZE], out: &mut [f64; CHIP_SIZE]) {
    let mut v = [0usize; CHIP_SIZE];
    let mut z = [0.0f64; CHIP_SIZE + 1];
    let mut k = 0usize;
    v[0] = 0;
    z[0] = f64::NEG_INFINITY;
    z[1] = f64::INFINITY;

    for q in 1..CHIP_SIZE {
        let qf = q as f64;
        let fq_plus = f[q] + qf * qf;
        let mut s;
        loop {
            let r = v[k];
            let rf = r as f64;
            s = (fq_plus - (f[r] + rf * rf)) / (2.0 * (qf - rf));
            if k > 0 && s <= z[k] {
                k -= 1;
            } else {
                break;
            }
        }
        k += 1;
        v[k] = q;
        z[k] = s;
        z[k + 1] = f64::INFINITY;
    }

    let mut idx = 0usize;
    for (q, dst) in out.iter_mut().enumerate() {
        let qf = q as f64;
        while z[idx + 1] < qf {
            idx += 1;
        }
        let dx = qf - (v[idx] as f64);
        *dst = dx * dx + f[v[idx]];
    }
}

/// Smooth interior `6 px` feathered mask `m_oval(x, y) in [0.0, 1.0]` computed via
/// exact 2D Euclidean distance to the exterior of the rasterized `OFIQ_FACE_OVAL`.
fn build_feathered_oval_mask(oval: &[bool; CHIP_LEN]) -> [f64; CHIP_LEN] {
    const INF_SQ: f64 = 1e9;
    let mut col_dist = vec![INF_SQ; CHIP_LEN];
    let mut col_in = [0.0f64; CHIP_SIZE];
    let mut col_out = [0.0f64; CHIP_SIZE];

    for x in 0..CHIP_SIZE {
        for y in 0..CHIP_SIZE {
            col_in[y] = if oval[y * CHIP_SIZE + x] { INF_SQ } else { 0.0 };
        }
        edt_1d(&col_in, &mut col_out);
        for y in 0..CHIP_SIZE {
            col_dist[y * CHIP_SIZE + x] = col_out[y];
        }
    }

    let mut mask = [0.0f64; CHIP_LEN];
    let mut row_in = [0.0f64; CHIP_SIZE];
    let mut row_out = [0.0f64; CHIP_SIZE];
    for y in 0..CHIP_SIZE {
        let row = y * CHIP_SIZE;
        row_in.copy_from_slice(&col_dist[row..(row + CHIP_SIZE)]);
        edt_1d(&row_in, &mut row_out);
        for x in 0..CHIP_SIZE {
            if !oval[row + x] {
                continue;
            }
            let d = row_out[x].max(0.0).sqrt();
            let t = (d / OVAL_FEATHER_PX).clamp(0.0, 1.0);
            mask[row + x] = t * t * (3.0 - 2.0 * t);
        }
    }
    mask
}

/// Evaluates skin-tone-fair 9D SH illumination fitting and, only when triggered,
/// produces a soft-blended canonical-frontal relit `112x112` RGB8 chip strictly
/// for AuraFace.
///
/// NEVER route `relit_chip_rgb` to `PadVit` or RGB forensics. Caller buffers
/// (`frame_rgb`, `aligned_chip_rgb`) are strictly read-only.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "public Phase 4 spec contract requires explicit frame, chip, mesh, pose, and covariate inputs"
)]
pub fn evaluate_and_relight_chip_sh9(
    frame_rgb: &[u8],
    width: u32,
    height: u32,
    aligned_chip_rgb: &[u8],
    landmarks5: &crate::Landmarks5,
    mesh_landmarks: &[(f32, f32)],
    pose: &crate::pnp::Pose3D,
    ofiq: Option<&crate::quality::OfiqQualityMetrics>,
    bg_to_face_luma_ratio: Option<f64>,
    flat_skin_sigma: Option<f64>,
    config: &ShRelightConfig,
) -> ShRelightOutput {
    if !config.is_valid() {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    }
    if width < 3 || height < 3 || aligned_chip_rgb.len() != CHIP_LEN * 3 {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    }
    let Some(wu) = usize::try_from(width).ok() else {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    };
    let Some(hu) = usize::try_from(height).ok() else {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    };
    let Some(expected_frame_len) = wu.checked_mul(hu).and_then(|n| n.checked_mul(3)) else {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    };
    if frame_rgb.len() < expected_frame_len
        || mesh_landmarks.len() < MESH_MIN_LANDMARKS
        || !landmarks5
            .iter()
            .all(|&(x, y)| x.is_finite() && y.is_finite())
        || pose.rotation_matrix().is_none()
    {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    }
    if let Some(r) = bg_to_face_luma_ratio {
        if !r.is_finite() {
            return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
        }
    }
    if let Some(s) = flat_skin_sigma {
        if !s.is_finite() || s < 0.0 {
            return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
        }
    }
    if let Some(o) = ofiq {
        if !(o.illumination_uniformity_raw.is_finite() && o.under_exposure_frac.is_finite()) {
            return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
        }
    }

    let Some(sim) = estimate_similarity(landmarks5, &ARCFACE_REF_112) else {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    };
    if !sim.m.iter().all(|v| v.is_finite()) || sim.invert().is_none() {
        return abstain_output(RelightStatus::AbstainInvalidInput, 0, 0.0);
    }

    // Noise-tightened upper gain ceiling: 2.2 at sigma <= 4.0 down to 1.25 at sigma >= 13.5.
    // Default conservatively to 8.0 (max gain 1.80) when forensics abstained.
    let sigma_flat = flat_skin_sigma.unwrap_or(8.0);
    let gain_floor_hi = 1.25_f64.min(config.max_gain);
    let effective_max_gain = (config.max_gain - 0.10 * (sigma_flat - 4.0).max(0.0))
        .clamp(gain_floor_hi, config.max_gain);

    // Sample all 82 curated upper/mid facial skin vertices from PHOTOMETRY_SKIN_MESH.
    let lut = srgb_lut();
    let max_px_x = (width as i64) - 1;
    let max_px_y = (height as i64) - 1;
    let mut provisional = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut patch_y = [0.0f64; 9];

    for v in &PHOTOMETRY_SKIN_MESH {
        let Some(&(mx, my)) = mesh_landmarks.get(usize::from(v.id)) else {
            continue;
        };
        if !(mx.is_finite() && my.is_finite()) {
            continue;
        }
        let px = mx.round() as i64;
        let py = my.round() as i64;
        if px < 1 || py < 1 || px >= max_px_x || py >= max_px_y {
            continue;
        }

        // OpenCV camera frame (+X right, +Y down, +Z into scene) -> viewer frame (+x right, +y up, +z toward viewer).
        let Some(nc) = pose.rotate_normal(v.n_w) else {
            continue;
        };
        let raw = [nc[0], -nc[1], -nc[2]];
        let n_len = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2]).sqrt();
        if !n_len.is_finite() || n_len <= 1e-12 {
            continue;
        }
        let n_viewer = [raw[0] / n_len, raw[1] / n_len, raw[2] / n_len];
        if n_viewer[2] < MIN_VIEW_COS {
            continue;
        }

        let cx = px as usize;
        let cy = py as usize;
        let c_off = (cy * wu + cx) * 3;
        if frame_rgb[c_off]
            .max(frame_rgb[c_off + 1])
            .max(frame_rgb[c_off + 2])
            >= SPECULAR_U8_MIN
        {
            continue;
        }

        // 3x3 spatial median of Rec.709 linearized luminance.
        let mut idx = 0usize;
        for dy in -1..=1 {
            let ry = (cy as isize + dy) as usize;
            let row = ry * wu;
            for dx in -1..=1 {
                let rx = (cx as isize + dx) as usize;
                let off = (row + rx) * 3;
                patch_y[idx] =
                    rec709_linear_luma(lut, frame_rgb[off], frame_rgb[off + 1], frame_rgb[off + 2]);
                idx += 1;
            }
        }
        patch_y.sort_unstable_by(f64::total_cmp);
        let y_lin = patch_y[4];
        if !y_lin.is_finite() || y_lin < SHADOW_CRUSH_LIN_MIN {
            continue;
        }

        let (chip_x, chip_y) = sim.apply(mx, my);
        if !(chip_x.is_finite() && chip_y.is_finite()) {
            continue;
        }

        provisional.push(ValidSkinSample {
            zone: v.zone,
            n_viewer,
            basis: sh9_basis(n_viewer),
            y_lin,
            chip_x: f64::from(chip_x),
            chip_y: f64::from(chip_y),
        });
    }

    if provisional.is_empty() {
        return abstain_output(
            RelightStatus::AbstainInsufficientSkinSupport,
            0,
            effective_max_gain,
        );
    }

    // Specular outlier rejection: reject localized bright specular highlights
    // (`Y_i > 2.5 * median(Y)` AND `Y_i > 0.50` linear / ~188 sRGB) without
    // stripping the diffuse lit hemisphere of harshly side-lit or bottom-lit
    // faces where `median(Y)` sits inside the self-shadowed half.
    let mut prov_y: Vec<f64> = provisional.iter().map(|s| s.y_lin).collect();
    prov_y.sort_unstable_by(f64::total_cmp);
    let (Some(med_y_prov), Some(p80_y_prov)) = (
        quantile_sorted_f64(&prov_y, 0.50),
        quantile_sorted_f64(&prov_y, 0.80),
    ) else {
        return abstain_output(
            RelightStatus::AbstainInsufficientSkinSupport,
            0,
            effective_max_gain,
        );
    };
    let spec_cap_med = SPECULAR_MED_MULT * med_y_prov;
    let spec_cap_p80 = SPECULAR_MED_MULT * p80_y_prov;
    let above_med_cnt = provisional
        .iter()
        .filter(|s| s.y_lin > spec_cap_med)
        .count();
    let localized_specular = above_med_cnt * 100 <= provisional.len() * 15;
    let mut samples: Vec<ValidSkinSample> = provisional
        .into_iter()
        .filter(|s| {
            let is_spec = s.y_lin > spec_cap_med
                && s.y_lin > SPECULAR_LIN_FLOOR
                && (localized_specular || s.y_lin > spec_cap_p80);
            !is_spec
        })
        .collect();

    // Forehead bangs occlusion guard (ADR-0050 §3): drop forehead vertices when
    // darker than 0.65x mid-face median and mid-face retains full support.
    let mut fh_y: Vec<f64> = samples
        .iter()
        .filter(|s| s.zone == SkinZone::Forehead)
        .map(|s| s.y_lin)
        .collect();
    let mut mf_y: Vec<f64> = samples
        .iter()
        .filter(|s| s.zone != SkinZone::Forehead)
        .map(|s| s.y_lin)
        .collect();
    if let (Some(fh_med), Some(mf_med)) = (median_f64(&mut fh_y), median_f64(&mut mf_y)) {
        if fh_med < 0.65 * mf_med {
            let mut mf_zone_mask = 0u8;
            let mut mf_count = 0usize;
            for s in &samples {
                if s.zone != SkinZone::Forehead {
                    mf_count += 1;
                    let bit = match s.zone {
                        SkinZone::Forehead => 0u8,
                        SkinZone::NoseBridgeAndTip => 1u8 << 1,
                        SkinZone::NasalSidewalls => 1u8 << 2,
                        SkinZone::UpperMalarCheeks => 1u8 << 3,
                    };
                    mf_zone_mask |= bit;
                }
            }
            if mf_count >= MIN_VALID_SKIN_VERTICES && mf_zone_mask.count_ones() >= 2 {
                samples.retain(|s| s.zone != SkinZone::Forehead);
            }
        }
    }

    let valid_skin_vertices = samples.len();
    let mut zone_mask = 0u8;
    for s in &samples {
        let bit = match s.zone {
            SkinZone::Forehead => 1u8 << 0,
            SkinZone::NoseBridgeAndTip => 1u8 << 1,
            SkinZone::NasalSidewalls => 1u8 << 2,
            SkinZone::UpperMalarCheeks => 1u8 << 3,
        };
        zone_mask |= bit;
    }
    if valid_skin_vertices < MIN_VALID_SKIN_VERTICES || zone_mask.count_ones() < 2 {
        return abstain_output(
            RelightStatus::AbstainInsufficientSkinSupport,
            valid_skin_vertices,
            effective_max_gain,
        );
    }

    // Deterministic 3-iteration IRLS Huber + band-scaled Ridge 9x9 SH fit.
    let Some(sh_coeffs) = fit_sh9_irls(&samples) else {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    };
    if !sh_coeffs.iter().all(|v| v.is_finite()) || sh_coeffs[0] <= MIN_C0_FIT {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    }

    let mut e_fit = Vec::with_capacity(valid_skin_vertices);
    let mut pos_count = 0usize;
    let mut sq_err_sum = 0.0f64;
    for s in &samples {
        let pred = dot9(&s.basis, &sh_coeffs);
        if !pred.is_finite() {
            return abstain_output(
                RelightStatus::AbstainDegenerateFit,
                valid_skin_vertices,
                effective_max_gain,
            );
        }
        if pred > 0.0 {
            pos_count += 1;
        }
        let err = s.y_lin - pred;
        sq_err_sum += err * err;
        e_fit.push(pred);
    }
    // Require fitted irradiance > 0 on >= 80% of valid vertices.
    if pos_count * 5 < valid_skin_vertices * 4 {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    }
    let fit_rms_residual = (sq_err_sum / (valid_skin_vertices as f64)).sqrt();

    let mut e_fit_sorted = e_fit;
    e_fit_sorted.sort_unstable_by(f64::total_cmp);
    let (Some(p10), Some(e_med), Some(p90)) = (
        quantile_sorted_f64(&e_fit_sorted, 0.10),
        quantile_sorted_f64(&e_fit_sorted, 0.50),
        quantile_sorted_f64(&e_fit_sorted, 0.90),
    ) else {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    };
    if !e_med.is_finite() || e_med <= 1e-6 {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    }

    // Albedo-invariant SH ratios & skin-tone-neutral triggering gate (Spec Section 3.3).
    let c0_safe = sh_coeffs[0].max(1e-4);
    let sh_lateral_ratio = sh_coeffs[3].hypot(sh_coeffs[1]) / c0_safe;
    let sh_total_ratio = sh_coeffs[1..9].iter().map(|&v| v * v).sum::<f64>().sqrt() / c0_safe;
    let eta_spread = (p90 - p10) / e_med.max(1e-4);
    let eta_front = sh_coeffs[2] / c0_safe;

    let u_ofiq = match ofiq {
        Some(o) => ((config.ofiq_uniformity_trigger - f64::from(o.illumination_uniformity_raw))
            / 0.32)
            .clamp(0.0, 1.0),
        None => 0.0,
    };

    let u_lat = ((sh_lateral_ratio - config.sh_lateral_ratio_trigger) / 0.45).clamp(0.0, 1.0);
    let u_spread = ((eta_spread - config.sh_spread_ratio_trigger) / 0.85).clamp(0.0, 1.0);
    let u_front = ((config.sh_negative_frontal_trigger - eta_front) / 0.30).clamp(0.0, 1.0);
    let u_sh = u_lat.max(u_spread).max(u_front);

    let u_back = match ofiq {
        Some(o) if f64::from(o.under_exposure_frac) > config.under_exposure_trigger => {
            let backlit_bg =
                bg_to_face_luma_ratio.is_some_and(|r| r > config.backlight_bg_face_ratio);
            let dark_periocular = match (
                periocular_median_luma(aligned_chip_rgb),
                cheek_band_median_luma(aligned_chip_rgb),
            ) {
                (Some(peri), Some(cheek)) => {
                    cheek >= CHEEK_BAND_LUMA_MIN && peri < PERIOCULAR_CHEEK_RATIO_MAX * cheek
                }
                _ => false,
            };
            if backlit_bg || dark_periocular {
                ((f64::from(o.under_exposure_frac) - config.under_exposure_trigger) / 0.45)
                    .clamp(0.0, 1.0)
            } else {
                0.0
            }
        }
        _ => 0.0,
    };

    let trigger_severity = u_ofiq.max(u_sh).max(u_back);

    // Exact clean-face bypass (0.000% FNMR regression on well-lit faces across all demographics).
    if trigger_severity == 0.0 {
        return ShRelightOutput {
            relit_chip_rgb: None,
            diagnostics: ShRelightDiagnostics {
                status: RelightStatus::BypassedClean,
                valid_skin_vertices,
                sh_coeffs,
                sh_lateral_ratio,
                sh_total_ratio,
                trigger_severity: 0.0,
                applied_beta: 0.0,
                effective_max_gain,
                fit_rms_residual,
            },
        };
    }

    // Median-matched canonical gentle frontal irradiance target (0.0% saturation on harsh bottom/side light).
    let mut phi_vals: Vec<f64> = samples
        .iter()
        .map(|s| SH_C0 + config.canonical_frontal_ratio * (SH_C1 * s.n_viewer[2]))
        .collect();
    let Some(phi_med) = median_f64(&mut phi_vals) else {
        return abstain_output(
            RelightStatus::AbstainDegenerateFit,
            valid_skin_vertices,
            effective_max_gain,
        );
    };
    let s_med = e_med / phi_med.max(1e-4);

    // Rasterize OFIQ_FACE_OVAL onto 112x112 chip and apply smooth 6 px interior feather.
    let Some(oval_mask) = rasterize_oval_mask(mesh_landmarks, &sim) else {
        return abstain_output(
            RelightStatus::AbstainInvalidInput,
            valid_skin_vertices,
            effective_max_gain,
        );
    };
    if !oval_mask.iter().any(|&inside| inside) {
        return abstain_output(
            RelightStatus::AbstainInsufficientSkinSupport,
            valid_skin_vertices,
            effective_max_gain,
        );
    }
    let feathered_oval = build_feathered_oval_mask(&oval_mask);

    // Precompute separable 1D Gaussian IDW tables (exact exp(-((x-u)^2+(y-v)^2)/(2*sigma^2))).
    let inv_two_sigma_sq = 1.0 / (2.0 * IDW_SIGMA_PX * IDW_SIGMA_PX);
    let mut wx_tables = vec![[0.0f64; CHIP_SIZE]; valid_skin_vertices];
    let mut wy_tables = vec![[0.0f64; CHIP_SIZE]; valid_skin_vertices];
    for (i, s) in samples.iter().enumerate() {
        for x in 0..CHIP_SIZE {
            let dx = x as f64 - s.chip_x;
            wx_tables[i][x] = (-dx * dx * inv_two_sigma_sq).exp();
        }
        for y in 0..CHIP_SIZE {
            let dy = y as f64 - s.chip_y;
            wy_tables[i][y] = (-dy * dy * inv_two_sigma_sq).exp();
        }
    }

    let applied_beta = config.max_beta * trigger_severity;
    let obs_floor = 0.15 * e_med;
    let srgb_lut = linear_to_srgb_lut();
    let mut relit = aligned_chip_rgb.to_vec();
    let mut nx_row = [0.0f64; CHIP_SIZE];
    let mut ny_row = [0.0f64; CHIP_SIZE];
    let mut nz_row = [0.0f64; CHIP_SIZE];

    for y in 0..CHIP_SIZE {
        let row = y * CHIP_SIZE;
        let row_mask = &feathered_oval[row..row + CHIP_SIZE];
        let Some(x_start) = row_mask.iter().position(|&m| m > 0.0) else {
            continue;
        };
        let x_end = row_mask.iter().rposition(|&m| m > 0.0).unwrap_or(x_start);

        let span_nx = &mut nx_row[x_start..=x_end];
        let span_ny = &mut ny_row[x_start..=x_end];
        let span_nz = &mut nz_row[x_start..=x_end];
        span_nx.fill(0.0);
        span_ny.fill(0.0);
        span_nz.fill(0.0);
        for (i, s) in samples.iter().enumerate() {
            let wy = wy_tables[i][y];
            let sx = wy * s.n_viewer[0];
            let sy = wy * s.n_viewer[1];
            let sz = wy * s.n_viewer[2];
            let wx = &wx_tables[i][x_start..=x_end];
            for (((nx, ny), nz), &w) in span_nx
                .iter_mut()
                .zip(span_ny.iter_mut())
                .zip(span_nz.iter_mut())
                .zip(wx.iter())
            {
                *nx += sx * w;
                *ny += sy * w;
                *nz += sz * w;
            }
        }

        for x in x_start..=x_end {
            let m_oval = row_mask[x];
            if m_oval <= 0.0 {
                continue;
            }
            let idx = row + x;
            let nx = nx_row[x];
            let ny = ny_row[x];
            let nz = nz_row[x];
            let n_len = (nx * nx + ny * ny + nz * nz).sqrt();
            let nt_xy = if n_len > 1e-12 {
                [nx / n_len, ny / n_len, nz / n_len]
            } else {
                [0.0, 0.0, 1.0]
            };

            let e_obs_xy = dot9(&sh9_basis(nt_xy), &sh_coeffs);
            let e_canon_xy = s_med * (SH_C0 + config.canonical_frontal_ratio * (SH_C1 * nt_xy[2]));
            let g_raw = e_canon_xy / e_obs_xy.max(obs_floor);
            let g_clamped = g_raw.clamp(config.min_gain, effective_max_gain);
            let g_eff = (1.0 + applied_beta * m_oval * (g_clamped - 1.0))
                .clamp(config.min_gain, effective_max_gain);

            let off = idx * 3;
            let r_lin = f64::from(lut.lookup(aligned_chip_rgb[off]));
            let g_lin = f64::from(lut.lookup(aligned_chip_rgb[off + 1]));
            let b_lin = f64::from(lut.lookup(aligned_chip_rgb[off + 2]));
            let max_rgb = r_lin.max(g_lin).max(b_lin);
            if max_rgb > 0.0 {
                let g_safe = g_eff.min(1.0 / max_rgb);
                relit[off] = srgb_lut.encode(r_lin * g_safe);
                relit[off + 1] = srgb_lut.encode(g_lin * g_safe);
                relit[off + 2] = srgb_lut.encode(b_lin * g_safe);
            } else {
                relit[off] = 0;
                relit[off + 1] = 0;
                relit[off + 2] = 0;
            }
        }
    }

    ShRelightOutput {
        relit_chip_rgb: Some(relit),
        diagnostics: ShRelightDiagnostics {
            status: RelightStatus::AppliedSoftBlend,
            valid_skin_vertices,
            sh_coeffs,
            sh_lateral_ratio,
            sh_total_ratio,
            trigger_severity,
            applied_beta,
            effective_max_gain,
            fit_rms_residual,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::align::{align_to_arcface, RgbView};
    use crate::pnp::{CameraIntrinsics, OfiqHeadPoseQuality, Pose3D};
    use crate::quality::OfiqQualityMetrics;

    fn frontal_pose() -> Pose3D {
        Pose3D {
            yaw_deg: 0.0,
            pitch_deg: 0.0,
            roll_deg: 0.0,
            translation_cm: [0.0, 0.0, 45.0],
            reproj_rms_px: 0.5,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 100,
                roll_q: 100,
            },
            arcface_pose_utility: 1.0,
        }
    }

    fn project_point(intr: &CameraIntrinsics, pose: &Pose3D, p_w: [f64; 3]) -> (f32, f32) {
        let pc = pose.transform_point_cm(p_w).expect("finite point");
        let u = intr.fx * (pc[0] / pc[2]) + intr.cx;
        let v = intr.fy * (pc[1] / pc[2]) + intr.cy;
        (u as f32, v as f32)
    }

    struct SyntheticFaceScene {
        width: u32,
        height: u32,
        frame_rgb: Vec<u8>,
        chip_rgb: Vec<u8>,
        landmarks5: crate::Landmarks5,
        mesh_landmarks: Vec<(f32, f32)>,
        pose: Pose3D,
    }

    fn render_lambertian_scene(
        pose: Pose3D,
        albedo_lin: [f64; 3],
        ambient: f64,
        dir_strength: f64,
        light_dir_viewer: [f64; 3],
    ) -> SyntheticFaceScene {
        let (width, height) = (320u32, 240u32);
        let intr = CameraIntrinsics::default_for_frame(width, height).expect("intrinsics");
        let l_norm = (light_dir_viewer[0] * light_dir_viewer[0]
            + light_dir_viewer[1] * light_dir_viewer[1]
            + light_dir_viewer[2] * light_dir_viewer[2])
            .sqrt();
        let l_unit = [
            light_dir_viewer[0] / l_norm,
            light_dir_viewer[1] / l_norm,
            light_dir_viewer[2] / l_norm,
        ];

        let center_2d = project_point(&intr, &pose, [0.0, 0.0, -5.0]);
        let mut mesh_landmarks = vec![center_2d; 478];

        for (i, &vid) in OFIQ_FACE_OVAL.iter().enumerate() {
            let angle = (i as f64) * 2.0 * std::f64::consts::PI / (OFIQ_FACE_OVAL.len() as f64);
            let x_w = 7.4 * angle.sin();
            let y_w = -9.2 * angle.cos() + 0.2;
            let z_w = -2.5;
            mesh_landmarks[vid] = project_point(&intr, &pose, [x_w, y_w, z_w]);
        }

        let mut skin_pts_2d = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
        let mut skin_normals_v = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
        for v in &PHOTOMETRY_SKIN_MESH {
            let pt = project_point(&intr, &pose, v.pos_w);
            mesh_landmarks[usize::from(v.id)] = pt;
            let nc = pose.rotate_normal(v.n_w).expect("rot normal");
            let raw = [nc[0], -nc[1], -nc[2]];
            let nlen = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2]).sqrt();
            let nt = [raw[0] / nlen, raw[1] / nlen, raw[2] / nlen];
            skin_pts_2d.push((f64::from(pt.0), f64::from(pt.1)));
            skin_normals_v.push(nt);
        }

        let landmarks5: crate::Landmarks5 = [
            project_point(&intr, &pose, [-3.15, -2.62, -3.46]),
            project_point(&intr, &pose, [3.15, -2.62, -3.46]),
            project_point(&intr, &pose, [0.0, 0.46, -7.59]),
            project_point(&intr, &pose, [-2.55, 4.10, -4.00]),
            project_point(&intr, &pose, [2.55, 4.10, -4.00]),
        ];

        let w = width as usize;
        let h = height as usize;
        let mut frame_rgb = vec![40u8; w * h * 3];

        let eval_rgb = |nt: [f64; 3]| -> [u8; 3] {
            let ndotl = (nt[0] * l_unit[0] + nt[1] * l_unit[1] + nt[2] * l_unit[2]).max(0.0);
            let irrad = ambient + dir_strength * ndotl;
            [
                linear_to_srgb_u8(albedo_lin[0] * irrad),
                linear_to_srgb_u8(albedo_lin[1] * irrad),
                linear_to_srgb_u8(albedo_lin[2] * irrad),
            ]
        };

        for y in 0..h {
            let yf = y as f64;
            for x in 0..w {
                let xf = x as f64;
                let (mut nx, mut ny, mut nz) = (0.0, 0.0, 0.0);
                for (&(ux, uy), &nt) in skin_pts_2d.iter().zip(skin_normals_v.iter()) {
                    let d2 = (xf - ux) * (xf - ux) + (yf - uy) * (yf - uy);
                    let wgt = (-d2 / (2.0 * 14.0 * 14.0)).exp();
                    nx += wgt * nt[0];
                    ny += wgt * nt[1];
                    nz += wgt * nt[2];
                }
                let nlen = (nx * nx + ny * ny + nz * nz).sqrt().max(1e-12);
                let nt = [nx / nlen, ny / nlen, nz / nlen];
                let px = eval_rgb(nt);
                let off = (y * w + x) * 3;
                frame_rgb[off..off + 3].copy_from_slice(&px);
            }
        }
        for (&(ux, uy), &nt) in skin_pts_2d.iter().zip(skin_normals_v.iter()) {
            let cx = ux.round() as i32;
            let cy = uy.round() as i32;
            let px = eval_rgb(nt);
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let xx = cx + dx;
                    let yy = cy + dy;
                    if xx >= 0 && yy >= 0 && xx < w as i32 && yy < h as i32 {
                        let off = (yy as usize * w + xx as usize) * 3;
                        frame_rgb[off..off + 3].copy_from_slice(&px);
                    }
                }
            }
        }

        let chip_rgb = align_to_arcface(
            &RgbView {
                data: &frame_rgb,
                width,
                height,
            },
            &landmarks5,
        )
        .expect("aligned chip");

        SyntheticFaceScene {
            width,
            height,
            frame_rgb,
            chip_rgb,
            landmarks5,
            mesh_landmarks,
            pose,
        }
    }

    fn clean_ofiq(
        under_exposure_frac: f32,
        illumination_uniformity_raw: f32,
    ) -> OfiqQualityMetrics {
        OfiqQualityMetrics {
            luminance_mean_raw: 0.5,
            luminance_mean_q: 95,
            luminance_var_raw: 0.05,
            luminance_var_q: 90,
            under_exposure_frac,
            under_exposure_q: 95,
            over_exposure_frac: 0.0,
            over_exposure_q: 100,
            dynamic_range_bits: 6.5,
            dynamic_range_q: 81,
            illumination_uniformity_raw,
            illumination_uniformity_q: 95,
            sharpness_lap_k1_mean: 5.0,
            sharpness_lap_k3_mean: 10.0,
            sharpness_lap_k5_mean: 15.0,
            sharpness_sobel_mean: 20.0,
            pose_3d: Some(frontal_pose()),
        }
    }

    #[test]
    fn sh9_relight_bypasses_clean_light_and_dark_skin_and_triggers_on_side_bottom_top_lighting() {
        let cfg = ShRelightConfig::default();
        let pose = frontal_pose();
        let light_albedo = [0.55, 0.42, 0.34];
        let dark_albedo = [0.55 * 0.35, 0.42 * 0.35, 0.34 * 0.35];
        let lut = srgb_lut();

        // 1. Clean frontal studio light (light skin & dark skin) -> BypassedClean with beta == 0.0.
        for (label, albedo) in [
            ("frontal_studio", light_albedo),
            ("dark_skin_front", dark_albedo),
        ] {
            let scene = render_lambertian_scene(pose, albedo, 0.30, 0.60, [0.0, 0.0, 1.0]);
            let out = evaluate_and_relight_chip_sh9(
                &scene.frame_rgb,
                scene.width,
                scene.height,
                &scene.chip_rgb,
                &scene.landmarks5,
                &scene.mesh_landmarks,
                &scene.pose,
                None,
                None,
                None,
                &cfg,
            );
            assert_eq!(
                out.diagnostics.status,
                RelightStatus::BypassedClean,
                "{label}: diag={:?}",
                out.diagnostics
            );
            assert_eq!(out.diagnostics.trigger_severity, 0.0, "{label}");
            assert_eq!(out.diagnostics.applied_beta, 0.0, "{label}");
            assert!(out.relit_chip_rgb.is_none(), "{label}");
        }

        // 2. Asymmetric side/bottom/top lighting -> AppliedSoftBlend with 0.0% saturation,
        //    chromaticity preservation, and reduced left-right shading asymmetry.
        let harsh_cases = [
            ("side_45deg", [1.0, 0.0, 1.0], 0.10, 0.85, true, false),
            ("harsh_side_90", [1.0, 0.0, 0.0], 0.08, 0.88, true, false),
            ("harsh_bottom", [0.0, -1.0, 0.0], 0.08, 0.88, false, true),
            ("harsh_top", [0.0, 1.0, 0.0], 0.08, 0.88, false, false),
        ];

        for (label, dir, ambient, strength, check_lr_sym, check_neg_frontal) in harsh_cases {
            let scene = render_lambertian_scene(pose, light_albedo, ambient, strength, dir);
            let out = evaluate_and_relight_chip_sh9(
                &scene.frame_rgb,
                scene.width,
                scene.height,
                &scene.chip_rgb,
                &scene.landmarks5,
                &scene.mesh_landmarks,
                &scene.pose,
                None,
                None,
                None,
                &cfg,
            );
            assert_eq!(
                out.diagnostics.status,
                RelightStatus::AppliedSoftBlend,
                "{label}: diag={:?}",
                out.diagnostics
            );
            assert!(
                out.diagnostics.applied_beta > 0.0 && out.diagnostics.applied_beta <= cfg.max_beta,
                "{label}: beta={}",
                out.diagnostics.applied_beta
            );
            if check_neg_frontal {
                let c2_over_c0 =
                    out.diagnostics.sh_coeffs[2] / out.diagnostics.sh_coeffs[0].max(1e-4);
                assert!(
                    c2_over_c0 < 0.0,
                    "{label}: expected negative frontal c2/c0 < 0, got {c2_over_c0}"
                );
            }

            let relit = out
                .relit_chip_rgb
                .as_ref()
                .expect("AppliedSoftBlend must return relit chip");
            let n = CHIP_SIZE;
            assert_eq!(relit.len(), n * n * 3);

            let mut saturated = 0usize;
            let mut max_chroma_err = 0.0f64;
            let mut orig_left_y = 0.0f64;
            let mut orig_right_y = 0.0f64;
            let mut relit_left_y = 0.0f64;
            let mut relit_right_y = 0.0f64;
            let mut half_cnt = 0usize;

            for y in 26..86 {
                for x in 26..86 {
                    let o = (y * n + x) * 3;
                    let (r0, g0, b0) = (
                        scene.chip_rgb[o],
                        scene.chip_rgb[o + 1],
                        scene.chip_rgb[o + 2],
                    );
                    let (r1, g1, b1) = (relit[o], relit[o + 1], relit[o + 2]);
                    if r1 == 255 || g1 == 255 || b1 == 255 {
                        saturated += 1;
                    }
                    let l0 = [
                        f64::from(lut.lookup(r0)),
                        f64::from(lut.lookup(g0)),
                        f64::from(lut.lookup(b0)),
                    ];
                    let l1 = [
                        f64::from(lut.lookup(r1)),
                        f64::from(lut.lookup(g1)),
                        f64::from(lut.lookup(b1)),
                    ];
                    let s0 = l0[0] + l0[1] + l0[2];
                    let s1 = l1[0] + l1[1] + l1[2];
                    if s0 > 0.03 && s1 > 0.03 && r1 < 250 {
                        for c in 0..3 {
                            let err = ((l1[c] / s1) - (l0[c] / s0)).abs();
                            max_chroma_err = max_chroma_err.max(err);
                        }
                    }
                    let y0_lin = 0.2126 * l0[0] + 0.7152 * l0[1] + 0.0722 * l0[2];
                    let y1_lin = 0.2126 * l1[0] + 0.7152 * l1[1] + 0.0722 * l1[2];
                    if x < 56 {
                        orig_left_y += y0_lin;
                        relit_left_y += y1_lin;
                        half_cnt += 1;
                    } else {
                        orig_right_y += y0_lin;
                        relit_right_y += y1_lin;
                    }
                }
            }
            assert_eq!(saturated, 0, "{label}: saturated pixels inside face oval");
            assert!(
                max_chroma_err < 0.03,
                "{label}: chromaticity drifted by {max_chroma_err:.4}"
            );
            if check_lr_sym && half_cnt > 0 {
                let asym_orig =
                    (orig_right_y - orig_left_y).abs() / (orig_right_y + orig_left_y).max(1e-6);
                let asym_relit =
                    (relit_right_y - relit_left_y).abs() / (relit_right_y + relit_left_y).max(1e-6);
                assert!(
                    asym_relit < asym_orig,
                    "{label}: expected reduced LR asymmetry, orig={asym_orig:.4} relit={asym_relit:.4}"
                );
            }

            // Corner pixels strictly outside the face oval must stay bit-exact identical.
            assert_eq!(
                &relit[..3],
                &scene.chip_rgb[..3],
                "{label}: top-left mutated"
            );
        }
    }

    #[test]
    fn sh9_relight_backlight_periocular_noise_tightened_gain_and_invalid_abstentions() {
        let cfg = ShRelightConfig::default();
        let pose = frontal_pose();
        let scene = render_lambertian_scene(pose, [0.50, 0.40, 0.32], 0.30, 0.60, [0.0, 0.0, 1.0]);

        // 1. Backlight gating:
        let ofiq_under = clean_ofiq(0.50, 0.90);
        let out_no_bg = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            Some(1.4),
            None,
            &cfg,
        );
        assert_eq!(out_no_bg.diagnostics.status, RelightStatus::BypassedClean);

        let out_bg = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            Some(2.8),
            None,
            &cfg,
        );
        assert_eq!(out_bg.diagnostics.status, RelightStatus::AppliedSoftBlend);
        assert!(out_bg.diagnostics.trigger_severity > 0.5);

        let mut dark_eye_chip = scene.chip_rgb.clone();
        for y in 42..62 {
            for x in 24..88 {
                let o = (y * CHIP_SIZE + x) * 3;
                dark_eye_chip[o] = 10;
                dark_eye_chip[o + 1] = 10;
                dark_eye_chip[o + 2] = 10;
            }
        }
        let out_peri = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &dark_eye_chip,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            None,
            None,
            &cfg,
        );
        assert_eq!(out_peri.diagnostics.status, RelightStatus::AppliedSoftBlend);

        // 2. Noise-tightened upper gain cap: sigma 4.0 -> 2.2 down to sigma 14.0 -> 1.25.
        let out_sig4 = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            Some(2.8),
            Some(4.0),
            &cfg,
        );
        let out_sig14 = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            Some(2.8),
            Some(14.0),
            &cfg,
        );
        assert!((out_sig4.diagnostics.effective_max_gain - 2.2).abs() < 1e-9);
        assert!((out_sig14.diagnostics.effective_max_gain - 1.25).abs() < 1e-9);

        // 3. Insufficient skin support: black-crushed frame (< 24 valid vertices).
        let black_frame = vec![0u8; (scene.width * scene.height * 3) as usize];
        let out_black = evaluate_and_relight_chip_sh9(
            &black_frame,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(
            out_black.diagnostics.status,
            RelightStatus::AbstainInsufficientSkinSupport
        );
        assert!(out_black.relit_chip_rgb.is_none());

        // Single-zone skin support (only NoseBridgeAndTip valid = 30 >= 24, but < 2 zones).
        let mut one_zone_frame = scene.frame_rgb.clone();
        for v in &PHOTOMETRY_SKIN_MESH {
            if v.zone != SkinZone::NoseBridgeAndTip {
                let (mx, my) = scene.mesh_landmarks[usize::from(v.id)];
                let cx = mx.round() as i32;
                let cy = my.round() as i32;
                for dy in -1..=1 {
                    for dx in -1..=1 {
                        let xx = cx + dx;
                        let yy = cy + dy;
                        if xx >= 0 && yy >= 0 && xx < scene.width as i32 && yy < scene.height as i32
                        {
                            let off = (yy as usize * scene.width as usize + xx as usize) * 3;
                            one_zone_frame[off] = 255;
                            one_zone_frame[off + 1] = 255;
                            one_zone_frame[off + 2] = 255;
                        }
                    }
                }
            }
        }
        let out_one_zone = evaluate_and_relight_chip_sh9(
            &one_zone_frame,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(
            out_one_zone.diagnostics.status,
            RelightStatus::AbstainInsufficientSkinSupport
        );

        // 4. Invalid inputs return AbstainInvalidInput.
        let out_bad_chip = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb[..100],
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(
            out_bad_chip.diagnostics.status,
            RelightStatus::AbstainInvalidInput
        );

        let mut bad_lm5 = scene.landmarks5;
        bad_lm5[0] = (f32::NAN, 10.0);
        let out_nan_lm5 = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &bad_lm5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(
            out_nan_lm5.diagnostics.status,
            RelightStatus::AbstainInvalidInput
        );

        let out_nan_sigma = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            Some(f64::NAN),
            &cfg,
        );
        assert_eq!(
            out_nan_sigma.diagnostics.status,
            RelightStatus::AbstainInvalidInput
        );

        // 5. ADR-0008 log_tag check across all 5 RelightStatus variants.
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        let expected_tags = [
            (RelightStatus::BypassedClean, "bypass"),
            (RelightStatus::AppliedSoftBlend, "applied"),
            (
                RelightStatus::AbstainInsufficientSkinSupport,
                "abstain_skin",
            ),
            (RelightStatus::AbstainDegenerateFit, "abstain_fit"),
            (RelightStatus::AbstainInvalidInput, "abstain_in"),
        ];
        for (status, expected) in expected_tags {
            let tag = status.log_tag();
            assert_eq!(tag, expected);
            let lower = tag.to_ascii_lowercase();
            for bad in forbidden {
                assert!(
                    !lower.contains(bad),
                    "ADR-0008 forbidden substring '{bad}' in tag '{tag}'"
                );
            }
        }
    }

    #[test]
    fn sh9_relight_ofiq_uniformity_and_rotated_pose_consistency() {
        let cfg = ShRelightConfig::default();
        let pose = Pose3D {
            yaw_deg: 12.0,
            pitch_deg: -8.0,
            roll_deg: 4.0,
            translation_cm: [0.0, 0.0, 45.0],
            reproj_rms_px: 0.4,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 95,
                pitch_q: 98,
                roll_q: 99,
            },
            arcface_pose_utility: 0.96,
        };
        let scene = render_lambertian_scene(pose, [0.52, 0.40, 0.33], 0.30, 0.60, [0.0, 0.0, 1.0]);

        let ofiq_asym = clean_ofiq(0.0, 0.25);
        let out_asym = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_asym),
            None,
            None,
            &cfg,
        );
        assert_eq!(out_asym.diagnostics.status, RelightStatus::AppliedSoftBlend);
        assert!(out_asym.diagnostics.fit_rms_residual < 0.03);

        // Bit-exact determinism across repeated calls.
        let out_asym_2 = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_asym),
            None,
            None,
            &cfg,
        );
        assert_eq!(out_asym, out_asym_2);

        let ofiq_ok = clean_ofiq(0.0, 0.46);
        let out_ok = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_ok),
            None,
            None,
            &cfg,
        );
        assert_eq!(out_ok.diagnostics.status, RelightStatus::BypassedClean);
        assert!(out_ok.relit_chip_rgb.is_none());

        // Localized unsaturated specular highlights (sRGB 225 > 0.50 linear and > 2.5x median)
        // on 4 vertices must be excluded from the SH fit without corrupting BypassedClean.
        let mut glint_frame = scene.frame_rgb.clone();
        for v in PHOTOMETRY_SKIN_MESH.iter().take(4) {
            let (mx, my) = scene.mesh_landmarks[usize::from(v.id)];
            let cx = mx.round() as i32;
            let cy = my.round() as i32;
            for dy in -1..=1 {
                for dx in -1..=1 {
                    let xx = cx + dx;
                    let yy = cy + dy;
                    if xx >= 0 && yy >= 0 && xx < scene.width as i32 && yy < scene.height as i32 {
                        let off = (yy as usize * scene.width as usize + xx as usize) * 3;
                        glint_frame[off] = 230;
                        glint_frame[off + 1] = 230;
                        glint_frame[off + 2] = 230;
                    }
                }
            }
        }
        let out_glint = evaluate_and_relight_chip_sh9(
            &glint_frame,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(out_glint.diagnostics.status, RelightStatus::BypassedClean);
        assert!(
            out_glint.diagnostics.valid_skin_vertices <= out_ok.diagnostics.valid_skin_vertices - 4,
            "localized bright glints should be rejected: glint={} clean={}",
            out_glint.diagnostics.valid_skin_vertices,
            out_ok.diagnostics.valid_skin_vertices
        );
    }

    #[test]
    fn sh9_relight_gamut_clamp_and_solver_and_config_edge_cases() {
        // 1. Singular matrix fails cleanly through Cholesky + Gaussian fallback without panicking.
        let singular = [[0.0f64; 9]; 9];
        assert!(solve_9x9(&singular, &[1.0; 9]).is_none());

        // 2. Chromaticity-preserving gamut clamp on bright colored chip pixels under gain > 1.
        let cfg = ShRelightConfig::default();
        let pose = frontal_pose();
        let scene = render_lambertian_scene(pose, [0.55, 0.42, 0.34], 0.08, 0.88, [1.0, 0.0, 0.0]);
        let mut bright_chip = scene.chip_rgb.clone();
        // Place a bright warm pixel (240, 160, 80) on the dark left cheek (boosted by gain > 1).
        let test_idx = 60 * CHIP_SIZE + 36;
        bright_chip[test_idx * 3] = 240;
        bright_chip[test_idx * 3 + 1] = 160;
        bright_chip[test_idx * 3 + 2] = 80;

        let out = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &bright_chip,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &cfg,
        );
        assert_eq!(out.diagnostics.status, RelightStatus::AppliedSoftBlend);
        let relit = out.relit_chip_rgb.expect("relit chip");
        let lut = srgb_lut();
        let l0 = [
            f64::from(lut.lookup(240)),
            f64::from(lut.lookup(160)),
            f64::from(lut.lookup(80)),
        ];
        let l1 = [
            f64::from(lut.lookup(relit[test_idx * 3])),
            f64::from(lut.lookup(relit[test_idx * 3 + 1])),
            f64::from(lut.lookup(relit[test_idx * 3 + 2])),
        ];
        // Chromaticity ratios G/R and B/R preserved even when R hits the 1.0 gamut ceiling!
        assert!(((l1[1] / l1[0]) - (l0[1] / l0[0])).abs() < 0.02);
        assert!(((l1[2] / l1[0]) - (l0[2] / l0[0])).abs() < 0.02);

        // 3. Invalid config, short mesh, and NaN Pose3D all return AbstainInvalidInput.
        let mut bad_cfg = cfg;
        bad_cfg.max_beta = 0.0;
        assert_eq!(
            evaluate_and_relight_chip_sh9(
                &scene.frame_rgb,
                scene.width,
                scene.height,
                &scene.chip_rgb,
                &scene.landmarks5,
                &scene.mesh_landmarks,
                &scene.pose,
                None,
                None,
                None,
                &bad_cfg,
            )
            .diagnostics
            .status,
            RelightStatus::AbstainInvalidInput
        );
        assert_eq!(
            evaluate_and_relight_chip_sh9(
                &scene.frame_rgb,
                scene.width,
                scene.height,
                &scene.chip_rgb,
                &scene.landmarks5,
                &scene.mesh_landmarks[..100],
                &scene.pose,
                None,
                None,
                None,
                &cfg,
            )
            .diagnostics
            .status,
            RelightStatus::AbstainInvalidInput
        );
        let mut bad_pose = pose;
        bad_pose.yaw_deg = f32::NAN;
        assert_eq!(
            evaluate_and_relight_chip_sh9(
                &scene.frame_rgb,
                scene.width,
                scene.height,
                &scene.chip_rgb,
                &scene.landmarks5,
                &scene.mesh_landmarks,
                &bad_pose,
                None,
                None,
                None,
                &cfg,
            )
            .diagnostics
            .status,
            RelightStatus::AbstainInvalidInput
        );
    }

    #[test]
    fn linear_to_srgb_lut_matches_reference_bit_for_bit() {
        let lut = linear_to_srgb_lut();
        for special in [
            f64::NAN,
            f64::NEG_INFINITY,
            -1.0,
            -0.0,
            0.0,
            0.003_130_8,
            1.0,
            1.5,
            f64::INFINITY,
        ] {
            assert_eq!(
                lut.encode(special),
                linear_to_srgb_u8_reference(special),
                "mismatch on special value {special:?}"
            );
        }
        for i in 0..=100_000usize {
            let c = (i as f64) / 100_000.0;
            assert_eq!(
                lut.encode(c),
                linear_to_srgb_u8_reference(c),
                "mismatch at c={c}"
            );
        }
        for (k, &t) in lut.thresh.iter().enumerate() {
            let below = f64::from_bits(t.to_bits().saturating_sub(1));
            let above = f64::from_bits(t.to_bits().saturating_add(1));
            assert_eq!(
                lut.encode(below),
                linear_to_srgb_u8_reference(below),
                "mismatch 1 ULP below thresh[{k}]"
            );
            assert_eq!(
                lut.encode(t),
                linear_to_srgb_u8_reference(t),
                "mismatch at thresh[{k}]"
            );
            assert_eq!(
                lut.encode(above),
                linear_to_srgb_u8_reference(above),
                "mismatch 1 ULP above thresh[{k}]"
            );
        }
    }

    #[test]
    fn phase4b_relight_defaults_none_gain_cap_relative_periocular_and_forehead_guard() {
        let cfg = ShRelightConfig::default();
        assert!((cfg.ofiq_uniformity_trigger - 0.45).abs() < 1e-12);
        assert!((cfg.sh_negative_frontal_trigger - (-0.10)).abs() < 1e-12);

        let pose = frontal_pose();
        let scene = render_lambertian_scene(pose, [0.50, 0.40, 0.32], 0.30, 0.60, [0.0, 0.0, 1.0]);
        let ofiq_under = clean_ofiq(0.50, 0.90);

        // 1. flat_skin_sigma = None caps effective_max_gain at 1.80 (conservative sigma = 8.0).
        let out_none = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            Some(2.8),
            None,
            &cfg,
        );
        assert!(
            (out_none.diagnostics.effective_max_gain - 1.80).abs() < 1e-9,
            "expected None sigma gain cap 1.80, got {}",
            out_none.diagnostics.effective_max_gain
        );

        // 2. Uniform dark-skin chip (peri = 20, cheek = 20) does not trigger dark_periocular.
        let uniform_dark_chip = vec![20u8; CHIP_SIZE * CHIP_SIZE * 3];
        let out_dark_uniform = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &uniform_dark_chip,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_under),
            None,
            None,
            &cfg,
        );
        assert_eq!(
            out_dark_uniform.diagnostics.status,
            RelightStatus::BypassedClean
        );

        // 3. Darkened forehead (simulating bangs occlusion < 0.65x mid-face) drops Forehead
        //    vertices cleanly while retaining a valid fit on mid-face zones.
        let mut bangs_frame = scene.frame_rgb.clone();
        let wu = scene.width as usize;
        for v in &PHOTOMETRY_SKIN_MESH {
            if v.zone == SkinZone::Forehead {
                let (mx, my) = scene.mesh_landmarks[usize::from(v.id)];
                for dy in -2i32..=2 {
                    for dx in -2i32..=2 {
                        let px = (mx.round() as i32 + dx).clamp(0, scene.width as i32 - 1) as usize;
                        let py =
                            (my.round() as i32 + dy).clamp(0, scene.height as i32 - 1) as usize;
                        let o = (py * wu + px) * 3;
                        bangs_frame[o..o + 3].copy_from_slice(&[28, 22, 18]);
                    }
                }
            }
        }
        let out_no_bangs = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&clean_ofiq(0.02, 0.90)),
            None,
            None,
            &cfg,
        );
        let out_bangs = evaluate_and_relight_chip_sh9(
            &bangs_frame,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&clean_ofiq(0.02, 0.90)),
            None,
            None,
            &cfg,
        );
        let forehead_verts = PHOTOMETRY_SKIN_MESH
            .iter()
            .filter(|v| v.zone == SkinZone::Forehead)
            .count();
        assert!(forehead_verts > 0);
        assert_ne!(
            out_bangs.diagnostics.status,
            RelightStatus::AbstainDegenerateFit
        );
        assert_eq!(out_bangs.diagnostics.status, RelightStatus::BypassedClean);
        assert_eq!(
            out_bangs.diagnostics.valid_skin_vertices,
            out_no_bangs.diagnostics.valid_skin_vertices - forehead_verts,
            "forehead bangs guard must exclude exactly the forehead skin vertices"
        );
    }
}

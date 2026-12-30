// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Tightened emitter-OFF IR hotspot / sunbeam / glass-reflection swap guard
//! and cross-spectral polarity-inversion-invariant squared NGF consistency
//! (`Module 4A-6`, Spec Sections 7.1-7.2).
//!
//! Pure CPU-only deterministic `f64`/`f32` implementation (zero `unsafe`, zero
//! RNG, zero edits to `radiometry.rs`, reuses `pub(crate)` `stereo.rs` Sobel
//! and NGF helpers).

use std::sync::OnceLock;

use crate::align::{estimate_similarity, Affine2, ARCFACE_REF_112, OUT_SIZE};
use crate::radiometry::{
    CodeRange, InverseCrfLut, InverseCrfModel, LinearLockInResult, PhotometryAbstainReason,
};
use crate::stereo::{compute_sobel_roi_f32, normalize_ngf_f32, p90_value_from_sq_f32};

const MIN_VALID_FACE_PIXELS: usize = 16;
const MIN_ACTIVE_NGF_EDGES: usize = 48;
const NGF_GRID_SIZE: usize = 64;
const NGF_GRAD_FLOOR: f64 = 1e-4;
const NGF_ETA_FLOOR: f64 = 1e-3;
const RGB_SAT_U8_MIN: u8 = 245;

// Step 2 sunlight washout thresholds (Spec Section 7.1).
const WASHOUT_AMBIENT_MIN: f64 = 0.25;
const WASHOUT_ETA_MAX: f64 = 0.15;
const WASHOUT_SNR_MAX: f64 = 3.0;

// Display geometry evidence thresholds (Spec Section 7.1).
const GEOM_P99_TO_P50_MIN: f64 = 2.4;
const GEOM_BEZEL_STEP_MIN: f64 = 2.2;
const GEOM_KURTOSIS_MIN: f64 = 3.5;

// Step 3 glass-reflection thresholds (Spec Section 7.1).
const GLASS_GLARE_SNR_MIN: f64 = 3.0;
const GLASS_GLARE_P99_MIN: f64 = 0.10;
const GLASS_ACTIVE_NGF_MAX: f64 = 0.62;
const GLASS_NGF_DELTA_MIN: f64 = 0.22;

// Step 4 emissive-display thresholds (Spec Section 7.1).
const EMISSIVE_SLOPE_MAX: f64 = 0.10;
const EMISSIVE_ETA_MAX: f64 = 0.10;
const EMISSIVE_AMBIENT_MIN: f64 = 0.08;

// Outer display-search halo half-scales (1.05x..1.45x around ir_bbox).
const HALO_INNER_HALF_SCALE: f64 = 0.525;
const HALO_OUTER_HALF_SCALE: f64 = 0.725;

/// Strict-priority verdict of the 5-step emitter-OFF IR guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitterOffVerdict {
    /// Active lock-in radiometry is consistent with a live non-emissive face.
    LiveConsistent,
    /// Dead active lock-in with significant emitter-OFF irradiance indicates an emissive display.
    DetectedEmissiveDisplay,
    /// Structured dark image paired with unstructured active LED specular glare indicates glass spoof.
    DetectedGlassReflectionSpoof,
    /// High ambient irradiance with low active SNR and no display geometry (outdoor or sunbeam vs dark wall).
    AbstainSunlightWashoutLowSnr,
    /// Invalid buffers/bbox, insufficient valid face pixels, or non-sunlight Phase 2 abstention.
    AbstainInsufficientSupport,
}

impl EmitterOffVerdict {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveConsistent => "live",
            Self::DetectedEmissiveDisplay => "emissive",
            Self::DetectedGlassReflectionSpoof => "glass_ref",
            Self::AbstainSunlightWashoutLowSnr => "sun_wash",
            Self::AbstainInsufficientSupport => "abstain",
        }
    }
}

/// Output of [`evaluate_tightened_emitter_off_guard`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TightenedEmitterOffReport {
    /// Strict-priority 5-step emitter-OFF verdict.
    pub verdict: EmitterOffVerdict,
    /// Emitter-OFF hotspot ratio `P99 / max(P50, 1e-3)` over valid face pixels.
    pub p99_to_p50_ratio: f64,
    /// Emitter-OFF excess kurtosis over valid face pixels.
    pub emitter_off_kurtosis: f64,
    /// Outer `1.05x..1.45x` display-search halo `P90` Sobel gradient divided by interior median gradient.
    pub bezel_step_ratio: f64,
    /// Hybrid glass-reflection NGF delta `S_NGF(dark, rgb) - S_NGF(active, rgb)` when co-registered RGB is supplied.
    pub glass_ngf_delta: Option<f64>,
    /// Supporting Bayer purple NIR-bleed diagnostic `((R + B) - 2G) / max(Y, 0.05)` when RGB frame is supplied.
    pub bayer_purple_excess: Option<f64>,
}

/// Outcome status of [`evaluate_cross_spectral_ngf_consistency`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NgfConsistencyStatus {
    /// Polarity-invariant weighted squared NGF computed over `>= 48` active edges.
    Computed,
    /// Fewer than 48 joint active edge pixels remained on the `64x64` canonical grid.
    AbstainInsufficientEdges,
    /// Invalid dimensions, buffer lengths, non-finite landmarks, or degenerate similarity warp.
    AbstainInvalidInput,
}

impl NgfConsistencyStatus {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Computed => "ngf_ok",
            Self::AbstainInsufficientEdges => "ngf_edges",
            Self::AbstainInvalidInput => "ngf_invalid",
        }
    }
}

/// Output of [`evaluate_cross_spectral_ngf_consistency`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CrossSpectralNgfReport {
    /// Computation or abstention status.
    pub status: NgfConsistencyStatus,
    /// Polarity-inversion-invariant weighted squared NGF in `[0.0, 1.0]` when `Computed`.
    pub squared_ngf: Option<f64>,
    /// Number of valid active edge pixels participating in the weighted average.
    pub active_edge_count: usize,
}

fn srgb_lut() -> &'static InverseCrfLut {
    static LUT: OnceLock<InverseCrfLut> = OnceLock::new();
    LUT.get_or_init(|| {
        InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0)
    })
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
    let pos = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = pos - (lo as f64);
    Some(sorted[lo] * (1.0 - frac) + sorted[hi] * frac)
}

fn excess_kurtosis(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    let mut m2 = 0.0_f64;
    let mut m4 = 0.0_f64;
    for &x in vals {
        let d = x - mean;
        let d2 = d * d;
        m2 += d2;
        m4 += d2 * d2;
    }
    m2 /= n;
    m4 /= n;
    if m2 <= 1e-12 {
        0.0
    } else {
        let k = (m4 / (m2 * m2)) - 3.0;
        if k.is_finite() {
            k
        } else {
            0.0
        }
    }
}

fn compute_squared_ngf_on_grid(
    img_a: &[f32],
    img_b: &[f32],
    joint_valid: &[bool],
    w: usize,
    h: usize,
    allow_b_edge_fallback: bool,
) -> (Option<f64>, usize) {
    if w < 3 || h < 3 {
        return (None, 0);
    }
    let len = w * h;
    if img_a.len() != len || img_b.len() != len || joint_valid.len() != len {
        return (None, 0);
    }

    let (grad_a, valid_a, mut mags_sq_a) = compute_sobel_roi_f32(img_a, joint_valid, w, h);
    let (grad_b, valid_b, mut mags_sq_b) = compute_sobel_roi_f32(img_b, joint_valid, w, h);
    let p90_a = p90_value_from_sq_f32(&mut mags_sq_a);
    let p90_b = p90_value_from_sq_f32(&mut mags_sq_b);

    let eta_a = (0.10 * p90_a).max(NGF_ETA_FLOOR);
    let eta_b = (0.10 * p90_b).max(NGF_ETA_FLOOR);
    let ngf_a = normalize_ngf_f32(&grad_a, &valid_a, eta_a);
    let ngf_b = normalize_ngf_f32(&grad_b, &valid_b, eta_b);

    let thresh_a = (0.25 * p90_a).max(NGF_GRAD_FLOOR);
    let thresh_b = (0.25 * p90_b).max(NGF_GRAD_FLOOR);

    let mut num = 0.0_f64;
    let mut den = 0.0_f64;
    let mut count = 0usize;
    for i in 0..len {
        if !(valid_a[i] && valid_b[i]) {
            continue;
        }
        let ga = grad_a[i];
        let gb = grad_b[i];
        let mag_a =
            (f64::from(ga[0]) * f64::from(ga[0]) + f64::from(ga[1]) * f64::from(ga[1])).sqrt();
        let mag_b =
            (f64::from(gb[0]) * f64::from(gb[0]) + f64::from(gb[1]) * f64::from(gb[1])).sqrt();
        if mag_a >= thresh_a && mag_b >= thresh_b {
            let na = ngf_a[i];
            let nb = ngf_b[i];
            let na_norm =
                (f64::from(na[0]) * f64::from(na[0]) + f64::from(na[1]) * f64::from(na[1])).sqrt();
            let nb_norm =
                (f64::from(nb[0]) * f64::from(nb[0]) + f64::from(nb[1]) * f64::from(nb[1])).sqrt();
            let wp = na_norm.min(nb_norm);
            if wp > 0.0 && wp.is_finite() {
                let dot = f64::from(na[0]) * f64::from(nb[0]) + f64::from(na[1]) * f64::from(nb[1]);
                num += wp * (dot * dot);
                den += wp;
                count += 1;
            }
        }
    }

    if count >= MIN_ACTIVE_NGF_EDGES && den > 1e-12 {
        return (Some((num / den).clamp(0.0, 1.0)), count);
    }

    // Optional fallback strictly for unstructured active glare inside glass-reflection evaluation:
    // when RGB has >= 48 strong face edges but active IR lacks co-located edges, measure squared
    // NGF alignment across RGB's active edges weighted by |n_rgb|.
    if allow_b_edge_fallback && p90_b >= NGF_GRAD_FLOOR {
        let mut fb_num = 0.0_f64;
        let mut fb_den = 0.0_f64;
        let mut fb_cnt = 0usize;
        for i in 0..len {
            if !(valid_a[i] && valid_b[i]) {
                continue;
            }
            let gb = grad_b[i];
            let mag_b =
                (f64::from(gb[0]) * f64::from(gb[0]) + f64::from(gb[1]) * f64::from(gb[1])).sqrt();
            if mag_b >= thresh_b {
                let na = ngf_a[i];
                let nb = ngf_b[i];
                let nb_norm = (f64::from(nb[0]) * f64::from(nb[0])
                    + f64::from(nb[1]) * f64::from(nb[1]))
                .sqrt();
                if nb_norm > 0.0 && nb_norm.is_finite() {
                    let dot =
                        f64::from(na[0]) * f64::from(nb[0]) + f64::from(na[1]) * f64::from(nb[1]);
                    fb_num += nb_norm * (dot * dot);
                    fb_den += nb_norm;
                    fb_cnt += 1;
                }
            }
        }
        if fb_cnt >= MIN_ACTIVE_NGF_EDGES && fb_den > 1e-12 {
            return (Some((fb_num / fb_den).clamp(0.0, 1.0)), fb_cnt);
        }
    }

    (None, count)
}

fn compute_bezel_step_ratio(
    ambient_l: &[f32],
    valid_mask: &[u8],
    w: usize,
    h: usize,
    bbox: [f64; 4],
) -> (f64, Option<f64>) {
    const CANONICAL_BEZEL_FACE_SPAN_PX: f64 = 80.0;

    if w < 3 || h < 3 {
        return (0.0, None);
    }
    let [bx0, by0, bx1, by1] = bbox;
    let cx = 0.5 * (bx0 + bx1);
    let cy = 0.5 * (by0 + by1);
    let bw = bx1 - bx0;
    let bh = by1 - by0;

    let inner_hx0 = cx - HALO_INNER_HALF_SCALE * bw;
    let inner_hx1 = cx + HALO_INNER_HALF_SCALE * bw;
    let inner_hy0 = cy - HALO_INNER_HALF_SCALE * bh;
    let inner_hy1 = cy + HALO_INNER_HALF_SCALE * bh;

    let wf_m1 = (w - 1) as f64;
    let hf_m1 = (h - 1) as f64;
    let outer_hx0_f = (cx - HALO_OUTER_HALF_SCALE * bw).clamp(1.0, wf_m1);
    let outer_hx1_f = (cx + HALO_OUTER_HALF_SCALE * bw).clamp(1.0, wf_m1);
    let outer_hy0_f = (cy - HALO_OUTER_HALF_SCALE * bh).clamp(1.0, hf_m1);
    let outer_hy1_f = (cy + HALO_OUTER_HALF_SCALE * bh).clamp(1.0, hf_m1);
    let outer_hx0 = outer_hx0_f.floor() as usize;
    let outer_hx1 = outer_hx1_f.ceil() as usize;
    let outer_hy0 = outer_hy0_f.floor() as usize;
    let outer_hy1 = outer_hy1_f.ceil() as usize;

    // Face interior core (12.5% H / 10% V inset, fallback to 1 px inset inside ir_bbox).
    let mut int_x0_f = (bx0 + 0.125 * bw).clamp(1.0, wf_m1);
    let mut int_x1_f = (bx1 - 0.125 * bw).clamp(1.0, wf_m1);
    let mut int_y0_f = (by0 + 0.10 * bh).clamp(1.0, hf_m1);
    let mut int_y1_f = (by1 - 0.10 * bh).clamp(1.0, hf_m1);
    let mut int_x0 = int_x0_f.floor() as usize;
    let mut int_x1 = int_x1_f.ceil() as usize;
    let mut int_y0 = int_y0_f.floor() as usize;
    let mut int_y1 = int_y1_f.ceil() as usize;
    if int_x1 <= int_x0 || int_y1 <= int_y0 {
        int_x0_f = bx0.clamp(1.0, wf_m1);
        int_x1_f = bx1.clamp(1.0, wf_m1);
        int_y0_f = by0.clamp(1.0, hf_m1);
        int_y1_f = by1.clamp(1.0, hf_m1);
        int_x0 = int_x0_f.floor() as usize;
        int_x1 = int_x1_f.ceil() as usize;
        int_y0 = int_y0_f.floor() as usize;
        int_y1 = int_y1_f.ceil() as usize;
    }

    let win_x0 = outer_hx0.min(int_x0).saturating_sub(1);
    let win_y0 = outer_hy0.min(int_y0).saturating_sub(1);
    let win_x1 = (outer_hx1.max(int_x1) + 1).min(w);
    let win_y1 = (outer_hy1.max(int_y1) + 1).min(h);
    let win_w = win_x1.saturating_sub(win_x0);
    let win_h = win_y1.saturating_sub(win_y0);
    if win_w < 3 || win_h < 3 {
        return (0.0, None);
    }

    // Normalize larger face ROIs to a fixed canonical face span (80 px) so a
    // ~2 px Sobel bezel step keeps a scale-invariant area fraction inside the
    // halo rather than shrinking below the P90 quantile at high resolutions.
    let face_span = bw.max(bh);
    let (roi_img, roi_valid, roi_w, roi_h, scale_x, scale_y) =
        if face_span > CANONICAL_BEZEL_FACE_SPAN_PX {
            let s = CANONICAL_BEZEL_FACE_SPAN_PX / face_span;
            let out_w = ((win_w as f64) * s).round().max(3.0) as usize;
            let out_h = ((win_h as f64) * s).round().max(3.0) as usize;
            let mut img = Vec::with_capacity(out_w * out_h);
            let mut vld = Vec::with_capacity(out_w * out_h);
            let inv_sx = (win_w as f64) / (out_w as f64);
            let inv_sy = (win_h as f64) / (out_h as f64);
            let max_lx = (win_w - 1) as f64;
            let max_ly = (win_h - 1) as f64;
            for oy in 0..out_h {
                let sy = (((oy as f64) + 0.5) * inv_sy - 0.5).clamp(0.0, max_ly);
                let y0 = sy.floor() as usize;
                let y1 = (y0 + 1).min(win_h - 1);
                let fy = sy - (y0 as f64);
                let wy0 = 1.0 - fy;
                let wy1 = fy;
                let row0 = (win_y0 + y0) * w;
                let row1 = (win_y0 + y1) * w;
                for ox in 0..out_w {
                    let sx = (((ox as f64) + 0.5) * inv_sx - 0.5).clamp(0.0, max_lx);
                    let x0 = sx.floor() as usize;
                    let x1 = (x0 + 1).min(win_w - 1);
                    let fx = sx - (x0 as f64);
                    let wx0 = 1.0 - fx;
                    let wx1 = fx;
                    let coords = [
                        (row0 + win_x0 + x0, wx0 * wy0),
                        (row0 + win_x0 + x1, wx1 * wy0),
                        (row1 + win_x0 + x0, wx0 * wy1),
                        (row1 + win_x0 + x1, wx1 * wy1),
                    ];
                    let mut sum = 0.0_f64;
                    let mut ok = true;
                    for &(idx, wt) in &coords {
                        if wt > 0.0 {
                            let val = ambient_l[idx];
                            if valid_mask[idx] == 0 || !val.is_finite() {
                                ok = false;
                                break;
                            }
                            sum += wt * f64::from(val);
                        }
                    }
                    if ok && sum.is_finite() {
                        img.push(sum as f32);
                        vld.push(true);
                    } else {
                        img.push(0.0);
                        vld.push(false);
                    }
                }
            }
            (
                img,
                vld,
                out_w,
                out_h,
                (out_w as f64) / (win_w as f64),
                (out_h as f64) / (win_h as f64),
            )
        } else {
            let mut img = Vec::with_capacity(win_w * win_h);
            let mut vld = Vec::with_capacity(win_w * win_h);
            for y in win_y0..win_y1 {
                let row = y * w;
                for x in win_x0..win_x1 {
                    let idx = row + x;
                    let val = ambient_l[idx];
                    img.push(val);
                    vld.push(valid_mask[idx] != 0 && val.is_finite());
                }
            }
            (img, vld, win_w, win_h, 1.0, 1.0)
        };

    let (grad, g_valid, _) = compute_sobel_roi_f32(&roi_img, &roi_valid, roi_w, roi_h);

    let map_x = |x: f64| -> f64 { (x - (win_x0 as f64)) * scale_x };
    let map_y = |y: f64| -> f64 { (y - (win_y0 as f64)) * scale_y };
    let roi_wf_m1 = (roi_w - 1) as f64;
    let roi_hf_m1 = (roi_h - 1) as f64;

    let s_inner_hx0 = map_x(inner_hx0);
    let s_inner_hx1 = map_x(inner_hx1);
    let s_inner_hy0 = map_y(inner_hy0);
    let s_inner_hy1 = map_y(inner_hy1);
    let s_outer_hx0 = map_x(outer_hx0_f).floor().clamp(1.0, roi_wf_m1) as usize;
    let s_outer_hx1 = map_x(outer_hx1_f).ceil().clamp(1.0, roi_wf_m1) as usize;
    let s_outer_hy0 = map_y(outer_hy0_f).floor().clamp(1.0, roi_hf_m1) as usize;
    let s_outer_hy1 = map_y(outer_hy1_f).ceil().clamp(1.0, roi_hf_m1) as usize;

    let mut halo_mags_sq = Vec::new();
    let mut halo_amb = Vec::new();
    for ly in s_outer_hy0..s_outer_hy1 {
        let py = (ly as f64) + 0.5;
        let row = ly * roi_w;
        for lx in s_outer_hx0..s_outer_hx1 {
            let px = (lx as f64) + 0.5;
            let in_halo =
                px < s_inner_hx0 || px > s_inner_hx1 || py < s_inner_hy0 || py > s_inner_hy1;
            if !in_halo {
                continue;
            }
            let idx = row + lx;
            if roi_valid[idx] && roi_img[idx].is_finite() {
                halo_amb.push(f64::from(roi_img[idx]));
            }
            if g_valid[idx] {
                let g = grad[idx];
                halo_mags_sq.push(g[0] * g[0] + g[1] * g[1]);
            }
        }
    }
    halo_amb.sort_unstable_by(f64::total_cmp);
    let outer_halo_p10 = quantile_sorted_f64(&halo_amb, 0.10);
    if halo_mags_sq.is_empty() {
        return (0.0, outer_halo_p10);
    }

    let s_int_x0 = map_x(int_x0_f).floor().clamp(1.0, roi_wf_m1) as usize;
    let s_int_x1 = map_x(int_x1_f).ceil().clamp(1.0, roi_wf_m1) as usize;
    let s_int_y0 = map_y(int_y0_f).floor().clamp(1.0, roi_hf_m1) as usize;
    let s_int_y1 = map_y(int_y1_f).ceil().clamp(1.0, roi_hf_m1) as usize;
    let mut int_mags = Vec::new();
    for ly in s_int_y0..s_int_y1 {
        let row = ly * roi_w;
        for lx in s_int_x0..s_int_x1 {
            let idx = row + lx;
            if g_valid[idx] {
                let g = grad[idx];
                int_mags.push(
                    (f64::from(g[0]) * f64::from(g[0]) + f64::from(g[1]) * f64::from(g[1])).sqrt(),
                );
            }
        }
    }

    if int_mags.len() < MIN_VALID_FACE_PIXELS {
        return (0.0, outer_halo_p10);
    }
    let halo_p90 = p90_value_from_sq_f32(&mut halo_mags_sq);
    let int_p50 = median_f64(&mut int_mags).unwrap_or(0.0);
    let ratio = halo_p90 / int_p50.max(1e-4);
    if ratio.is_finite() {
        (ratio, outer_halo_p10)
    } else {
        (0.0, outer_halo_p10)
    }
}

/// Computes normalized Bayer purple NIR-bleed excess `((R + B) - 2G) / max(Y, 0.05)`
/// in linearized sRGB over the face interior.
#[must_use]
pub fn compute_bayer_purple_excess(
    rgb: &[u8],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
) -> Option<f64> {
    if width == 0 || height == 0 || !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let expected_len = w.checked_mul(h)?.checked_mul(3)?;
    if rgb.len() < expected_len {
        return None;
    }

    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    if bx1 <= bx0 || by1 <= by0 {
        return None;
    }
    let bw = bx1 - bx0;
    let bh = by1 - by0;

    let (x0, x1, y0, y1) = if bw >= 16.0 && bh >= 16.0 {
        (
            (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize,
            (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize,
            (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize,
            (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize,
        )
    } else {
        (
            bx0.floor().clamp(0.0, wf) as usize,
            bx1.ceil().clamp(0.0, wf) as usize,
            by0.floor().clamp(0.0, hf) as usize,
            by1.ceil().clamp(0.0, hf) as usize,
        )
    };
    if x1 <= x0 || y1 <= y0 || (x1 - x0) * (y1 - y0) < MIN_VALID_FACE_PIXELS {
        return None;
    }

    let lut = srgb_lut();
    let rw = x1 - x0;
    let rh = y1 - y0;
    let mut stride = 1usize;
    while rw.div_ceil(stride).saturating_mul(rh.div_ceil(stride)) > 16_384 {
        stride += 1;
    }
    let cap = rw.div_ceil(stride).saturating_mul(rh.div_ceil(stride));
    let mut purple = Vec::with_capacity(cap);
    let mut luma = Vec::with_capacity(cap);
    for y in (y0..y1).step_by(stride) {
        let row = y * w;
        for x in (x0..x1).step_by(stride) {
            let off = (row + x) * 3;
            let rl = f64::from(lut.lookup(rgb[off]));
            let gl = f64::from(lut.lookup(rgb[off + 1]));
            let bl = f64::from(lut.lookup(rgb[off + 2]));
            purple.push((rl + bl) - 2.0 * gl);
            luma.push(0.2126 * rl + 0.7152 * gl + 0.0722 * bl);
        }
    }

    let med_purple = median_f64(&mut purple)?;
    let med_y = median_f64(&mut luma)?;
    let excess = med_purple / med_y.max(0.05);
    excess.is_finite().then_some(excess)
}

/// Evaluates tightened emitter-OFF IR hotspot, sunbeam-vs-dark-wall abstention,
/// hybrid glass-reflection NGF delta, and Bayer purple excess without altering
/// `radiometry.rs`.
#[must_use]
pub fn evaluate_tightened_emitter_off_guard(
    rad: &LinearLockInResult,
    ir_bbox: &[f32; 4],
    rgb_frame: Option<(&[u8], u32, u32, &[f32; 4])>,
    co_registered_rgb_linear_on_ir: Option<&[f32]>,
) -> TightenedEmitterOffReport {
    let bayer_purple_excess =
        rgb_frame.and_then(|(rgb, w, h, bbox)| compute_bayer_purple_excess(rgb, w, h, bbox));

    let abstain_support = TightenedEmitterOffReport {
        verdict: EmitterOffVerdict::AbstainInsufficientSupport,
        p99_to_p50_ratio: 0.0,
        emitter_off_kurtosis: 0.0,
        bezel_step_ratio: 0.0,
        glass_ngf_delta: None,
        bayer_purple_excess,
    };

    // Step 1: Validate buffers, bbox, non-sunlight Phase 2 abstentions, and scalar metrics.
    if let Some(reason) = rad.quality.abstain_reason {
        if reason != PhotometryAbstainReason::SunlightWashoutLowSnr {
            return abstain_support;
        }
    }
    if rad.width == 0 || rad.height == 0 || !ir_bbox.iter().all(|v| v.is_finite()) {
        return abstain_support;
    }
    let Some(w) = usize::try_from(rad.width).ok() else {
        return abstain_support;
    };
    let Some(h) = usize::try_from(rad.height).ok() else {
        return abstain_support;
    };
    let Some(len) = w.checked_mul(h) else {
        return abstain_support;
    };
    if rad.ambient_l.len() != len || rad.active_delta_l.len() != len || rad.valid_mask.len() != len
    {
        return abstain_support;
    }

    let amb_med = f64::from(rad.quality.ambient_median);
    let eta = f64::from(rad.quality.active_to_ambient_eta);
    let snr = f64::from(rad.quality.emva_snr_est);
    let slope = f64::from(rad.quality.strobe_cov_slope);
    if !(amb_med.is_finite() && eta.is_finite() && snr.is_finite() && slope.is_finite()) {
        return abstain_support;
    }

    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(ir_bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(ir_bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(ir_bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(ir_bbox[3]).clamp(0.0, hf);
    if bx1 <= bx0 || by1 <= by0 {
        return abstain_support;
    }
    let x0 = bx0.floor().clamp(0.0, wf) as usize;
    let y0 = by0.floor().clamp(0.0, hf) as usize;
    let x1 = bx1.ceil().clamp(0.0, wf) as usize;
    let y1 = by1.ceil().clamp(0.0, hf) as usize;
    if x1 <= x0 || y1 <= y0 {
        return abstain_support;
    }

    let roi_w = x1 - x0;
    let roi_h = y1 - y0;
    const EMITTER_OFF_MAX_FACE_SAMPLES: usize = 16_384;
    let roi_area = roi_w.saturating_mul(roi_h);
    let stride = if roi_area > EMITTER_OFF_MAX_FACE_SAMPLES {
        ((roi_area as f64 / EMITTER_OFF_MAX_FACE_SAMPLES as f64)
            .sqrt()
            .ceil() as usize)
            .max(1)
    } else {
        1
    };
    let cap = roi_w
        .div_ceil(stride)
        .saturating_mul(roi_h.div_ceil(stride));
    let mut amb_face = Vec::with_capacity(cap);
    let mut act_face = Vec::with_capacity(cap);
    for y in (y0..y1).step_by(stride) {
        let row = y * w;
        for x in (x0..x1).step_by(stride) {
            let idx = row + x;
            if rad.valid_mask[idx] != 0 {
                let a = f64::from(rad.ambient_l[idx]);
                let d = f64::from(rad.active_delta_l[idx]);
                if a.is_finite() && d.is_finite() {
                    amb_face.push(a);
                    act_face.push(d);
                }
            }
        }
    }
    if amb_face.len() < MIN_VALID_FACE_PIXELS {
        return abstain_support;
    }

    let emitter_off_kurtosis = excess_kurtosis(&amb_face);
    amb_face.sort_unstable_by(f64::total_cmp);
    act_face.sort_unstable_by(f64::total_cmp);
    let Some(amb_p50) = quantile_sorted_f64(&amb_face, 0.50) else {
        return abstain_support;
    };
    let Some(amb_p99) = quantile_sorted_f64(&amb_face, 0.99) else {
        return abstain_support;
    };
    let Some(active_p99) = quantile_sorted_f64(&act_face, 0.99) else {
        return abstain_support;
    };
    let p99_to_p50_ratio = amb_p99 / amb_p50.max(1e-3);

    // Outer 1.05x..1.45x display-search halo bezel metric with dark-outer-drop check
    // so sunlit glasses/window-frame edges do not override Step 2 washout abstention.
    let (bezel_step_ratio, outer_halo_p10) =
        compute_bezel_step_ratio(&rad.ambient_l, &rad.valid_mask, w, h, [bx0, by0, bx1, by1]);
    let has_display_geom = (bezel_step_ratio >= GEOM_BEZEL_STEP_MIN
        && outer_halo_p10.is_some_and(|p10| p10 <= 0.50 * amb_p50))
        || p99_to_p50_ratio >= GEOM_P99_TO_P50_MIN
        || emitter_off_kurtosis >= GEOM_KURTOSIS_MIN;

    // Optional hybrid glass-reflection NGF delta on ir_bbox ROI.
    let mut s_ngf_act_opt: Option<f64> = None;
    let mut glass_ngf_delta: Option<f64> = None;
    if let Some(rgb_on_ir) = co_registered_rgb_linear_on_ir {
        if rgb_on_ir.len() == len && roi_w >= 3 && roi_h >= 3 {
            let roi_len = roi_w * roi_h;
            let mut dark_roi = Vec::with_capacity(roi_len);
            let mut act_roi = Vec::with_capacity(roi_len);
            let mut rgb_roi = Vec::with_capacity(roi_len);
            let mut valid_roi = Vec::with_capacity(roi_len);
            for y in y0..y1 {
                let row = y * w;
                for x in x0..x1 {
                    let idx = row + x;
                    let dv = rad.ambient_l[idx];
                    let av = rad.active_delta_l[idx];
                    let rv = rgb_on_ir[idx];
                    dark_roi.push(dv);
                    act_roi.push(av);
                    rgb_roi.push(rv);
                    valid_roi.push(
                        rad.valid_mask[idx] != 0
                            && dv.is_finite()
                            && av.is_finite()
                            && rv.is_finite(),
                    );
                }
            }
            let (s_dark, _) =
                compute_squared_ngf_on_grid(&dark_roi, &rgb_roi, &valid_roi, roi_w, roi_h, false);
            if let Some(sd) = s_dark {
                let (s_act, _) = compute_squared_ngf_on_grid(
                    &act_roi, &rgb_roi, &valid_roi, roi_w, roi_h, false,
                );
                if let Some(sa) = s_act {
                    s_ngf_act_opt = Some(sa);
                    glass_ngf_delta = Some(sd - sa);
                }
            }
        }
    }

    // Step 2: Sunlight washout abstention STRICTLY BEFORE glass-reflection and emissive checks!
    if amb_med >= WASHOUT_AMBIENT_MIN
        && eta < WASHOUT_ETA_MAX
        && snr < WASHOUT_SNR_MAX
        && !has_display_geom
    {
        return TightenedEmitterOffReport {
            verdict: EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            p99_to_p50_ratio,
            emitter_off_kurtosis,
            bezel_step_ratio,
            glass_ngf_delta,
            bayer_purple_excess,
        };
    }

    // Step 3: Glass-reflection spoof ONLY when active LED glare carries real unstructured energy.
    let has_real_active_glare = snr >= GLASS_GLARE_SNR_MIN || active_p99 >= GLASS_GLARE_P99_MIN;
    if has_real_active_glare {
        if let (Some(s_act), Some(delta_s)) = (s_ngf_act_opt, glass_ngf_delta) {
            if s_act < GLASS_ACTIVE_NGF_MAX && delta_s > GLASS_NGF_DELTA_MIN {
                return TightenedEmitterOffReport {
                    verdict: EmitterOffVerdict::DetectedGlassReflectionSpoof,
                    p99_to_p50_ratio,
                    emitter_off_kurtosis,
                    bezel_step_ratio,
                    glass_ngf_delta,
                    bayer_purple_excess,
                };
            }
        }
    }

    // Step 4: Emissive display (zero fall-through on dark-room uniform displays without bezel).
    if slope < EMISSIVE_SLOPE_MAX && eta < EMISSIVE_ETA_MAX && amb_med > EMISSIVE_AMBIENT_MIN {
        return TightenedEmitterOffReport {
            verdict: EmitterOffVerdict::DetectedEmissiveDisplay,
            p99_to_p50_ratio,
            emitter_off_kurtosis,
            bezel_step_ratio,
            glass_ngf_delta,
            bayer_purple_excess,
        };
    }

    // Step 5: Live-consistent active lock-in radiometry.
    TightenedEmitterOffReport {
        verdict: EmitterOffVerdict::LiveConsistent,
        p99_to_p50_ratio,
        emitter_off_kurtosis,
        bezel_step_ratio,
        glass_ngf_delta,
        bayer_purple_excess,
    }
}

fn warp_luma_to_64(
    src: &[f32],
    src_valid: Option<&[u8]>,
    w: usize,
    h: usize,
    dst_to_src: &Affine2,
    sat_ceiling: Option<f32>,
) -> (Vec<f32>, Vec<bool>) {
    let out_len = NGF_GRID_SIZE * NGF_GRID_SIZE;
    let mut out = vec![0.0_f32; out_len];
    let mut valid = vec![false; out_len];
    let max_x = (w - 1) as f32;
    let max_y = (h - 1) as f32;

    for y in 0..NGF_GRID_SIZE {
        let row = y * NGF_GRID_SIZE;
        for x in 0..NGF_GRID_SIZE {
            let (sx, sy) = dst_to_src.apply(x as f32, y as f32);
            if !sx.is_finite()
                || !sy.is_finite()
                || sx < 0.0
                || sy < 0.0
                || sx > max_x
                || sy > max_y
            {
                continue;
            }
            let x0 = sx.floor() as usize;
            let y0 = sy.floor() as usize;
            let x1 = (x0 + 1).min(w - 1);
            let y1 = (y0 + 1).min(h - 1);
            let i00 = y0 * w + x0;
            let i10 = y0 * w + x1;
            let i01 = y1 * w + x0;
            let i11 = y1 * w + x1;

            if let Some(vm) = src_valid {
                if vm[i00] == 0 || vm[i10] == 0 || vm[i01] == 0 || vm[i11] == 0 {
                    continue;
                }
            }
            let p00 = src[i00];
            let p10 = src[i10];
            let p01 = src[i01];
            let p11 = src[i11];
            if !(p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite()) {
                continue;
            }
            if let Some(ceil) = sat_ceiling {
                if p00 >= ceil || p10 >= ceil || p01 >= ceil || p11 >= ceil {
                    continue;
                }
            }

            let fx = f64::from(sx) - (x0 as f64);
            let fy = f64::from(sy) - (y0 as f64);
            let top = f64::from(p00) * (1.0 - fx) + f64::from(p10) * fx;
            let bot = f64::from(p01) * (1.0 - fx) + f64::from(p11) * fx;
            let val = (top * (1.0 - fy) + bot * fy) as f32;
            if val.is_finite() {
                out[row + x] = val;
                valid[row + x] = true;
            }
        }
    }

    (out, valid)
}

/// Evaluates polarity-inversion-invariant weighted squared NGF consistency on a
/// shared co-registered `64x64` face grid (reusing `stereo::{compute_sobel_roi_f32,
/// p90_value_from_sq_f32, normalize_ngf_f32}`).
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "public Phase 4 spec Section 7.4 contract requires explicit RGB/IR frames, masks, dimensions, and landmarks"
)]
pub fn evaluate_cross_spectral_ngf_consistency(
    rgb_linear_luma: &[f32],
    rgb_w: u32,
    rgb_h: u32,
    rgb_landmarks5: &crate::Landmarks5,
    ir_linear_luma: &[f32],
    ir_valid: &[u8],
    ir_w: u32,
    ir_h: u32,
    ir_landmarks5: &crate::Landmarks5,
) -> CrossSpectralNgfReport {
    let invalid = CrossSpectralNgfReport {
        status: NgfConsistencyStatus::AbstainInvalidInput,
        squared_ngf: None,
        active_edge_count: 0,
    };

    if rgb_w == 0 || rgb_h == 0 || ir_w == 0 || ir_h == 0 {
        return invalid;
    }
    let Some(rw) = usize::try_from(rgb_w).ok() else {
        return invalid;
    };
    let Some(rh) = usize::try_from(rgb_h).ok() else {
        return invalid;
    };
    let Some(iw) = usize::try_from(ir_w).ok() else {
        return invalid;
    };
    let Some(ih) = usize::try_from(ir_h).ok() else {
        return invalid;
    };
    let Some(rgb_len) = rw.checked_mul(rh) else {
        return invalid;
    };
    let Some(ir_len) = iw.checked_mul(ih) else {
        return invalid;
    };
    if rgb_linear_luma.len() != rgb_len
        || ir_linear_luma.len() != ir_len
        || ir_valid.len() != ir_len
    {
        return invalid;
    }
    if !rgb_landmarks5
        .iter()
        .all(|&(x, y)| x.is_finite() && y.is_finite())
        || !ir_landmarks5
            .iter()
            .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return invalid;
    }

    let ref_scale = (NGF_GRID_SIZE as f32) / (OUT_SIZE as f32);
    let mut ref_64 = [(0.0_f32, 0.0_f32); 5];
    for (slot, &(rx, ry)) in ref_64.iter_mut().zip(ARCFACE_REF_112.iter()) {
        *slot = (rx * ref_scale, ry * ref_scale);
    }

    let Some(rgb_dst_to_src) =
        estimate_similarity(rgb_landmarks5, &ref_64).and_then(|aff| aff.invert())
    else {
        return invalid;
    };
    let Some(ir_dst_to_src) =
        estimate_similarity(ir_landmarks5, &ref_64).and_then(|aff| aff.invert())
    else {
        return invalid;
    };
    if !rgb_dst_to_src.m.iter().all(|v| v.is_finite())
        || !ir_dst_to_src.m.iter().all(|v| v.is_finite())
    {
        return invalid;
    }

    // Exclude bright specular RGB pixels (>= sRGB code 245) automatically (e.g., eyeglass lenses).
    let rgb_sat_lin = srgb_lut().lookup(RGB_SAT_U8_MIN);
    let (rgb_64, rgb_64_valid) = warp_luma_to_64(
        rgb_linear_luma,
        None,
        rw,
        rh,
        &rgb_dst_to_src,
        Some(rgb_sat_lin),
    );
    let (ir_64, ir_64_valid) =
        warp_luma_to_64(ir_linear_luma, Some(ir_valid), iw, ih, &ir_dst_to_src, None);

    let joint_valid: Vec<bool> = rgb_64_valid
        .into_iter()
        .zip(ir_64_valid)
        .map(|(a, b)| a && b)
        .collect();

    let (squared_ngf, active_edge_count) = compute_squared_ngf_on_grid(
        &rgb_64,
        &ir_64,
        &joint_valid,
        NGF_GRID_SIZE,
        NGF_GRID_SIZE,
        false,
    );

    match squared_ngf {
        Some(score) => CrossSpectralNgfReport {
            status: NgfConsistencyStatus::Computed,
            squared_ngf: Some(score),
            active_edge_count,
        },
        None => CrossSpectralNgfReport {
            status: NgfConsistencyStatus::AbstainInsufficientEdges,
            squared_ngf: None,
            active_edge_count,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radiometry::{ExposureNormSource, LockInKernel, RadiometricQuality};

    fn assert_adr0008_clean(tag: &str) {
        let lower = tag.to_ascii_lowercase();
        for forbidden in ["embedding", "similarity", "cosine", "match", "score"] {
            assert!(
                !lower.contains(forbidden),
                "ADR-0008 violation: tag {tag:?} contains forbidden substring {forbidden:?}"
            );
        }
    }

    fn face_pattern(x: usize, y: usize, bbox: &[f32; 4]) -> f32 {
        let bx0 = bbox[0];
        let by0 = bbox[1];
        let bw = bbox[2] - bbox[0];
        let bh = bbox[3] - bbox[1];
        let u = (x as f32 - bx0) / bw;
        let v = (y as f32 - by0) / bh;
        let base = 0.55 - 0.14 * ((u - 0.5).powi(2) + (v - 0.5).powi(2));
        let eyes = 0.25
            * ((-((v - 0.36) / 0.05).powi(2)).exp()
                * ((-((u - 0.33) / 0.08).powi(2)).exp() + (-((u - 0.67) / 0.08).powi(2)).exp()));
        let brow =
            0.18 * (-((v - 0.27) / 0.035).powi(2)).exp() * (-((u - 0.50) / 0.28).powi(2)).exp();
        let nose =
            0.16 * (-((u - 0.50) / 0.05).powi(2)).exp() * (-((v - 0.54) / 0.14).powi(2)).exp();
        let mouth =
            0.22 * (-((v - 0.74) / 0.04).powi(2)).exp() * (-((u - 0.50) / 0.17).powi(2)).exp();
        (base - eyes - brow + nose - mouth).clamp(0.08, 0.85)
    }

    struct RadFixtureSpec {
        w: u32,
        h: u32,
        ambient_l: Vec<f32>,
        active_delta_l: Vec<f32>,
        ambient_median: f32,
        active_median: f32,
        eta: f32,
        emva_snr_est: f32,
        strobe_cov_slope: f32,
        emissive_display_anomaly: bool,
        abstain_reason: Option<PhotometryAbstainReason>,
    }

    fn make_rad_fixture(spec: RadFixtureSpec) -> LinearLockInResult {
        let len = (spec.w as usize) * (spec.h as usize);
        let lit_ref_linear: Vec<f32> = spec
            .ambient_l
            .iter()
            .zip(spec.active_delta_l.iter())
            .map(|(&a, &d)| a + d)
            .collect();
        LinearLockInResult {
            width: spec.w,
            height: spec.h,
            lit_ref_linear,
            active_delta_l: spec.active_delta_l,
            ambient_l: spec.ambient_l,
            valid_mask: vec![1u8; len],
            anchor_idx: Some(0),
            quality: RadiometricQuality {
                kernel: Some(LockInKernel::DetrendedTriplet),
                exposure_norm_source: ExposureNormSource::CaptureStatsExposureAndIso,
                n_lit: 2,
                n_dark: 2,
                valid_face_frac: 1.0,
                skin_saturated_frac: 0.0,
                grey16_zero_shift_clamp: false,
                active_median: spec.active_median,
                ambient_median: spec.ambient_median,
                active_to_ambient_eta: spec.eta,
                noise_sigma_delta_l: 0.01,
                noise_sigma_frame: 0.01,
                emva_snr_est: spec.emva_snr_est,
                strobe_cov_slope: spec.strobe_cov_slope,
                negative_active_frac: 0.0,
                emissive_display_anomaly: spec.emissive_display_anomaly,
                abstain_reason: spec.abstain_reason,
            },
        }
    }

    #[test]
    fn emitter_off_5step_priority_classifies_all_6_scenarios_without_fallthrough() {
        let w = 200u32;
        let h = 200u32;
        let wu = w as usize;
        let hu = h as usize;
        let bbox = [60.0_f32, 60.0_f32, 140.0_f32, 140.0_f32];

        // Scenario 1: Live front sunbeam against dark indoor wall (b < 0.15 -> Phase 2A falsely set
        // emissive_display_anomaly = true and suppressed washout). Step 2 MUST run before Steps 3 & 4!
        let mut amb_sunbeam = vec![0.04_f32; wu * hu];
        let act_sunbeam = vec![0.02_f32; wu * hu];
        for y in 60..140 {
            for x in 60..140 {
                let u = (x - 60) as f32 / 80.0;
                let v = (y - 60) as f32 / 80.0;
                amb_sunbeam[y * wu + x] = 0.45 + 0.06 * (u - 0.5) - 0.05 * (v - 0.5);
            }
        }
        let rad_sunbeam = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_sunbeam,
            active_delta_l: act_sunbeam,
            ambient_median: 0.45,
            active_median: 0.02,
            eta: 0.044,
            emva_snr_est: 1.6,
            strobe_cov_slope: 0.03,
            emissive_display_anomaly: true,
            abstain_reason: None,
        });
        let rep_sunbeam = evaluate_tightened_emitter_off_guard(&rad_sunbeam, &bbox, None, None);
        assert_eq!(
            rep_sunbeam.verdict,
            EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            "front sunbeam vs dark wall must abstain as sunlight washout: {rep_sunbeam:?}"
        );

        // Scenario 2: Live outdoor sunlight washout -> AbstainSunlightWashoutLowSnr.
        let amb_outdoor = vec![0.62_f32; wu * hu];
        let act_outdoor = vec![0.02_f32; wu * hu];
        let rad_outdoor = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_outdoor,
            active_delta_l: act_outdoor,
            ambient_median: 0.62,
            active_median: 0.02,
            eta: 0.032,
            emva_snr_est: 1.1,
            strobe_cov_slope: 0.02,
            emissive_display_anomaly: false,
            abstain_reason: Some(PhotometryAbstainReason::SunlightWashoutLowSnr),
        });
        let rep_outdoor = evaluate_tightened_emitter_off_guard(&rad_outdoor, &bbox, None, None);
        assert_eq!(
            rep_outdoor.verdict,
            EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            "outdoor sunlight washout must abstain: {rep_outdoor:?}"
        );

        // Scenario 3: Dark-room uniform 850 nm emissive display WITHOUT visible bezel -> DetectedEmissiveDisplay.
        let amb_dark_uniform = vec![0.20_f32; wu * hu];
        let act_dark_uniform = vec![0.005_f32; wu * hu];
        let rad_dark_uniform = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_dark_uniform,
            active_delta_l: act_dark_uniform,
            ambient_median: 0.20,
            active_median: 0.005,
            eta: 0.025,
            emva_snr_est: 0.5,
            strobe_cov_slope: 0.01,
            emissive_display_anomaly: false,
            abstain_reason: None,
        });
        let rep_dark_uniform =
            evaluate_tightened_emitter_off_guard(&rad_dark_uniform, &bbox, None, None);
        assert_eq!(
            rep_dark_uniform.verdict,
            EmitterOffVerdict::DetectedEmissiveDisplay,
            "dark-room uniform 850 nm display without bezel must NOT fall through to LiveConsistent: {rep_dark_uniform:?}"
        );

        // Scenario 4: Dark-room 850 nm display WITH outer 1.05x..1.45x halo bezel step -> DetectedEmissiveDisplay.
        // Screen spans [48..152) x [48..152) (1.30x of 80px bbox), dropping sharply to dark bezel outside.
        let mut amb_bezel = vec![0.02_f32; wu * hu];
        let act_bezel = vec![0.01_f32; wu * hu];
        for y in 48..152 {
            for x in 48..152 {
                let u = (x - 48) as f32 / 104.0;
                amb_bezel[y * wu + x] = 0.36 + 0.02 * (u - 0.5);
            }
        }
        let rad_bezel = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_bezel,
            active_delta_l: act_bezel,
            ambient_median: 0.36, // even above 0.25, bezel geometry defeats Step 2 washout
            active_median: 0.01,
            eta: 0.028,
            emva_snr_est: 1.2,
            strobe_cov_slope: 0.02,
            emissive_display_anomaly: true,
            abstain_reason: None,
        });
        let rep_bezel = evaluate_tightened_emitter_off_guard(&rad_bezel, &bbox, None, None);
        assert_eq!(
            rep_bezel.verdict,
            EmitterOffVerdict::DetectedEmissiveDisplay,
            "display with bezel inside 1.05x..1.45x halo must detect emissive display: {rep_bezel:?}"
        );
        assert!(
            rep_bezel.bezel_step_ratio >= 2.2,
            "expected bezel_step_ratio >= 2.2, got {}",
            rep_bezel.bezel_step_ratio
        );

        // Scenario 4b: Doubled spatial scale (160 px face box on 400x400 frame) must
        // preserve bezel detection via canonical halo scale normalization.
        let (w2, h2) = (400u32, 400u32);
        let (w2u, h2u) = (w2 as usize, h2 as usize);
        let bbox2 = [120.0_f32, 120.0_f32, 280.0_f32, 280.0_f32];
        let mut amb_bezel2 = vec![0.02_f32; w2u * h2u];
        let act_bezel2 = vec![0.01_f32; w2u * h2u];
        for y in 96..304 {
            for x in 96..304 {
                let u = (x - 96) as f32 / 208.0;
                amb_bezel2[y * w2u + x] = 0.36 + 0.02 * (u - 0.5);
            }
        }
        let rad_bezel2 = make_rad_fixture(RadFixtureSpec {
            w: w2,
            h: h2,
            ambient_l: amb_bezel2,
            active_delta_l: act_bezel2,
            ambient_median: 0.36,
            active_median: 0.01,
            eta: 0.028,
            emva_snr_est: 1.2,
            strobe_cov_slope: 0.02,
            emissive_display_anomaly: true,
            abstain_reason: None,
        });
        let rep_bezel2 = evaluate_tightened_emitter_off_guard(&rad_bezel2, &bbox2, None, None);
        assert_eq!(
            rep_bezel2.verdict,
            EmitterOffVerdict::DetectedEmissiveDisplay,
            "doubled 160px bezel fixture must remain DetectedEmissiveDisplay: {rep_bezel2:?}"
        );
        assert!(
            rep_bezel2.bezel_step_ratio >= 2.2,
            "expected scale-normalized bezel_step_ratio >= 2.2, got {}",
            rep_bezel2.bezel_step_ratio
        );

        // Scenario 5: Glass-glare 850 nm OLED spoof -> DetectedGlassReflectionSpoof.
        let mut rgb_on_ir = vec![0.10_f32; wu * hu];
        let mut amb_glare = vec![0.04_f32; wu * hu];
        let mut act_glare = vec![0.02_f32; wu * hu];
        for y in 60..140 {
            for x in 60..140 {
                let fp = face_pattern(x, y, &bbox);
                rgb_on_ir[y * wu + x] = fp;
                // Dark frame shows the emissive screen face (aligned with RGB).
                amb_glare[y * wu + x] = 0.45 * fp;
                // Active channel shows diagonal LED cover-glass reflection glare uncorrelated with face contours.
                let diag = ((x as f32 - 80.0) * 0.65 + (y as f32 - 90.0) * 0.76) / 14.0;
                act_glare[y * wu + x] = 0.04 + 0.22 * (-(diag * diag)).exp();
            }
        }
        let rad_glare = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_glare,
            active_delta_l: act_glare,
            ambient_median: 0.22,
            active_median: 0.09,
            eta: 0.40,
            emva_snr_est: 6.5,
            strobe_cov_slope: 0.25,
            emissive_display_anomaly: false,
            abstain_reason: None,
        });
        let rep_glare =
            evaluate_tightened_emitter_off_guard(&rad_glare, &bbox, None, Some(&rgb_on_ir));
        assert_eq!(
            rep_glare.verdict,
            EmitterOffVerdict::DetectedGlassReflectionSpoof,
            "glass-glare 850 nm OLED spoof must trigger DetectedGlassReflectionSpoof: {rep_glare:?}"
        );
        assert!(
            rep_glare.glass_ngf_delta.is_some_and(|d| d > 0.22),
            "expected glass_ngf_delta > 0.22, got {rep_glare:?}"
        );

        // Scenario 6: Normal live indoor face -> LiveConsistent.
        let mut amb_live = vec![0.05_f32; wu * hu];
        let mut act_live = vec![0.02_f32; wu * hu];
        for y in 60..140 {
            for x in 60..140 {
                let fp = face_pattern(x, y, &bbox);
                amb_live[y * wu + x] = 0.14 * fp;
                act_live[y * wu + x] = 0.42 * fp;
            }
        }
        let rad_live = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_live,
            active_delta_l: act_live,
            ambient_median: 0.08,
            active_median: 0.22,
            eta: 2.75,
            emva_snr_est: 22.0,
            strobe_cov_slope: 0.88,
            emissive_display_anomaly: false,
            abstain_reason: None,
        });
        let rep_live =
            evaluate_tightened_emitter_off_guard(&rad_live, &bbox, None, Some(&rgb_on_ir));
        assert_eq!(
            rep_live.verdict,
            EmitterOffVerdict::LiveConsistent,
            "normal indoor live face must classify LiveConsistent: {rep_live:?}"
        );

        // Verify Step 2 sunlight washout STILL takes strict precedence even when co-registered RGB
        // is supplied alongside noisy unstructured active washout!
        let rep_sunbeam_with_rgb =
            evaluate_tightened_emitter_off_guard(&rad_sunbeam, &bbox, None, Some(&rgb_on_ir));
        assert_eq!(
            rep_sunbeam_with_rgb.verdict,
            EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            "Step 2 washout must preempt Step 3 glass-reflection check: {rep_sunbeam_with_rgb:?}"
        );

        // Verify localized intense active glare (snr < 3.0 but active_p99 >= 0.10) triggers Step 3,
        // whereas weak active noise (snr < 3.0 && active_p99 < 0.10) does NOT trigger Step 3.
        let mut rad_glare_p99 = rad_glare.clone();
        rad_glare_p99.quality.emva_snr_est = 2.0; // below 3.0, but active_p99 >= 0.10
        assert_eq!(
            evaluate_tightened_emitter_off_guard(&rad_glare_p99, &bbox, None, Some(&rgb_on_ir))
                .verdict,
            EmitterOffVerdict::DetectedGlassReflectionSpoof
        );
        let mut rad_weak_act = rad_glare.clone();
        rad_weak_act.quality.emva_snr_est = 1.5;
        rad_weak_act.quality.active_to_ambient_eta = 0.05;
        rad_weak_act.quality.strobe_cov_slope = 0.04;
        for v in &mut rad_weak_act.active_delta_l {
            *v *= 0.15; // active_p99 << 0.10
        }
        assert_eq!(
            evaluate_tightened_emitter_off_guard(&rad_weak_act, &bbox, None, Some(&rgb_on_ir))
                .verdict,
            EmitterOffVerdict::DetectedEmissiveDisplay
        );

        // Verify Step 1: Non-sunlight Phase 2 abstention and invalid buffers/bbox -> AbstainInsufficientSupport.
        let mut rad_sat = rad_live.clone();
        rad_sat.quality.abstain_reason = Some(PhotometryAbstainReason::ExcessSaturation);
        assert_eq!(
            evaluate_tightened_emitter_off_guard(&rad_sat, &bbox, None, None).verdict,
            EmitterOffVerdict::AbstainInsufficientSupport
        );
        assert_eq!(
            evaluate_tightened_emitter_off_guard(
                &rad_live,
                &[f32::NAN, 0.0, 50.0, 50.0],
                None,
                None
            )
            .verdict,
            EmitterOffVerdict::AbstainInsufficientSupport
        );

        // Bayer purple NIR-bleed diagnostic: positive on 850 nm bleed, near-zero on neutral gray.
        let mut rgb_nir = vec![0u8; wu * hu * 3];
        let mut rgb_gray = vec![0u8; wu * hu * 3];
        for px in rgb_nir.chunks_exact_mut(3) {
            px[0] = 200;
            px[1] = 115;
            px[2] = 195;
        }
        for px in rgb_gray.chunks_exact_mut(3) {
            px[0] = 140;
            px[1] = 140;
            px[2] = 140;
        }
        let purple_nir = compute_bayer_purple_excess(&rgb_nir, w, h, &bbox)
            .expect("valid RGB buffer yields Bayer purple excess");
        let purple_gray = compute_bayer_purple_excess(&rgb_gray, w, h, &bbox)
            .expect("neutral gray RGB yields Bayer purple excess");
        assert!(
            purple_nir > 0.5,
            "expected positive NIR purple bleed, got {purple_nir}"
        );
        assert!(
            purple_gray.abs() < 1e-6,
            "expected ~0 on neutral gray, got {purple_gray}"
        );
        // Also verify optional rgb_frame attachment populates bayer_purple_excess on report.
        let rep_with_rgb = evaluate_tightened_emitter_off_guard(
            &rad_live,
            &bbox,
            Some((&rgb_nir, w, h, &bbox)),
            Some(&rgb_on_ir),
        );
        assert_eq!(rep_with_rgb.verdict, EmitterOffVerdict::LiveConsistent);
        assert!(rep_with_rgb.bayer_purple_excess.is_some_and(|p| p > 0.5));

        // ADR-0008 log tags clean across all EmitterOffVerdict & NgfConsistencyStatus variants.
        for v in [
            EmitterOffVerdict::LiveConsistent,
            EmitterOffVerdict::DetectedEmissiveDisplay,
            EmitterOffVerdict::DetectedGlassReflectionSpoof,
            EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            EmitterOffVerdict::AbstainInsufficientSupport,
        ] {
            assert_adr0008_clean(v.log_tag());
        }
        for s in [
            NgfConsistencyStatus::Computed,
            NgfConsistencyStatus::AbstainInsufficientEdges,
            NgfConsistencyStatus::AbstainInvalidInput,
        ] {
            assert_adr0008_clean(s.log_tag());
        }
    }

    #[test]
    fn cross_spectral_squared_ngf_is_polarity_invariant_and_rejects_mismatched_faces() {
        let w = 160u32;
        let h = 160u32;
        let wu = w as usize;
        let hu = h as usize;

        let mut lm_rgb: crate::Landmarks5 = [(0.0, 0.0); 5];
        let mut lm_ir: crate::Landmarks5 = [(0.0, 0.0); 5];
        for i in 0..5 {
            lm_rgb[i] = (ARCFACE_REF_112[i].0 + 24.0, ARCFACE_REF_112[i].1 + 24.0);
            lm_ir[i] = (
                ARCFACE_REF_112[i].0 * 0.90 + 30.0,
                ARCFACE_REF_112[i].1 * 0.90 + 28.0,
            );
        }

        let eval_canonical_face = |cx: f32, cy: f32| -> f32 {
            let u = cx / 112.0;
            let v = cy / 112.0;
            let mut val = 0.52 - 0.10 * ((u - 0.5).powi(2) + (v - 0.5).powi(2));
            let le = (-((u - 0.34) / 0.06).powi(2) - ((v - 0.46) / 0.035).powi(2)).exp();
            let re = (-((u - 0.66) / 0.06).powi(2) - ((v - 0.46) / 0.035).powi(2)).exp();
            let brows =
                (-((v - 0.37) / 0.025).powi(2)).exp() * (-((u - 0.50) / 0.25).powi(2)).exp();
            let nose = (-((u - 0.50) / 0.045).powi(2) - ((v - 0.62) / 0.12).powi(2)).exp();
            let mouth = (-((u - 0.50) / 0.14).powi(2) - ((v - 0.82) / 0.032).powi(2)).exp();
            val = val - 0.28 * (le + re) - 0.20 * brows + 0.18 * nose - 0.24 * mouth;
            val.clamp(0.12, 0.82)
        };

        let mut rgb_lin = vec![0.20_f32; wu * hu];
        let mut ir_inverted = vec![0.20_f32; wu * hu];
        let mut ir_mismatched = vec![0.20_f32; wu * hu];
        let ir_blank = vec![0.35_f32; wu * hu];
        let ir_valid = vec![1u8; wu * hu];

        for y in 0..hu {
            for x in 0..wu {
                let cx_rgb = x as f32 - 24.0;
                let cy_rgb = y as f32 - 24.0;
                rgb_lin[y * wu + x] = eval_canonical_face(cx_rgb, cy_rgb);

                let cx_ir = (x as f32 - 30.0) / 0.90;
                let cy_ir = (y as f32 - 28.0) / 0.90;
                ir_inverted[y * wu + x] = 1.0 - eval_canonical_face(cx_ir, cy_ir);

                let diag = ((cx_ir * 0.19 + cy_ir * 0.23).sin() * 0.25
                    + (cx_ir * 0.31 - cy_ir * 0.13).cos() * 0.20)
                    + 0.45;
                ir_mismatched[y * wu + x] = diag.clamp(0.08, 0.85);
            }
        }

        // 1. Polarity-inverted live co-registered RGB+IR -> Computed, >= 48 edges, squared_ngf >= 0.90.
        let rep_inv = evaluate_cross_spectral_ngf_consistency(
            &rgb_lin,
            w,
            h,
            &lm_rgb,
            &ir_inverted,
            &ir_valid,
            w,
            h,
            &lm_ir,
        );
        assert_eq!(
            rep_inv.status,
            NgfConsistencyStatus::Computed,
            "{rep_inv:?}"
        );
        assert!(
            rep_inv.active_edge_count >= 48,
            "expected >= 48 active edges, got {}",
            rep_inv.active_edge_count
        );
        assert!(
            rep_inv.squared_ngf.is_some_and(|s| s >= 0.90),
            "polarity-inverted co-registered IR must preserve squared_ngf >= 0.90, got {rep_inv:?}"
        );

        // 2. Mismatched screen IR -> squared_ngf < 0.55.
        let rep_mis = evaluate_cross_spectral_ngf_consistency(
            &rgb_lin,
            w,
            h,
            &lm_rgb,
            &ir_mismatched,
            &ir_valid,
            w,
            h,
            &lm_ir,
        );
        assert_eq!(
            rep_mis.status,
            NgfConsistencyStatus::Computed,
            "{rep_mis:?}"
        );
        assert!(
            rep_mis.squared_ngf.is_some_and(|s| s < 0.55),
            "mismatched screen IR must collapse squared_ngf < 0.55, got {rep_mis:?}"
        );

        // 3. Featureless blank screen IR -> AbstainInsufficientEdges.
        let rep_blank = evaluate_cross_spectral_ngf_consistency(
            &rgb_lin, w, h, &lm_rgb, &ir_blank, &ir_valid, w, h, &lm_ir,
        );
        assert_eq!(
            rep_blank.status,
            NgfConsistencyStatus::AbstainInsufficientEdges,
            "blank IR must abstain with AbstainInsufficientEdges: {rep_blank:?}"
        );
        assert!(rep_blank.squared_ngf.is_none());

        // 4. Bright eyeglass lens specularities (>= sRGB 245) are automatically excluded by joint mask.
        let mut rgb_glasses_glare = rgb_lin.clone();
        for y in 66..76 {
            for x in 56..68 {
                rgb_glasses_glare[y * wu + x] = 0.99_f32;
            }
        }
        let rep_spec = evaluate_cross_spectral_ngf_consistency(
            &rgb_glasses_glare,
            w,
            h,
            &lm_rgb,
            &ir_inverted,
            &ir_valid,
            w,
            h,
            &lm_ir,
        );
        assert_eq!(rep_spec.status, NgfConsistencyStatus::Computed);
        assert!(
            rep_spec.squared_ngf.is_some_and(|s| s >= 0.90),
            "eyeglass specular exclusion must preserve high squared_ngf, got {rep_spec:?}"
        );

        // 5. Truncated buffers or non-finite landmarks -> AbstainInvalidInput.
        let mut bad_lm = lm_rgb;
        bad_lm[0].0 = f32::NAN;
        let rep_nan = evaluate_cross_spectral_ngf_consistency(
            &rgb_lin,
            w,
            h,
            &bad_lm,
            &ir_inverted,
            &ir_valid,
            w,
            h,
            &lm_ir,
        );
        assert_eq!(rep_nan.status, NgfConsistencyStatus::AbstainInvalidInput);
        let rep_trunc = evaluate_cross_spectral_ngf_consistency(
            &rgb_lin[..100],
            w,
            h,
            &lm_rgb,
            &ir_inverted,
            &ir_valid,
            w,
            h,
            &lm_ir,
        );
        assert_eq!(rep_trunc.status, NgfConsistencyStatus::AbstainInvalidInput);
    }

    #[test]
    fn phase4b_sunlit_halo_keeps_washout_abstention_and_small_bezel_returns_zero() {
        let (w, h) = (200u32, 200u32);
        let (wu, hu) = (w as usize, h as usize);
        let bbox = [60.0_f32, 60.0, 140.0, 140.0];

        // Sunlit glasses/window edge inside halo: high outer ambient (outer_halo_p10 > 0.50 * amb_p50)
        // plus strong edge gradient must NOT override Step 2 sunlight washout abstention.
        let mut amb_sunlit_edge = vec![0.35_f32; wu * hu];
        let act_sunlit = vec![0.02_f32; wu * hu];
        for y in 48..152 {
            for x in 48..152 {
                amb_sunlit_edge[y * wu + x] = 0.36;
            }
        }
        for y in 46..154 {
            amb_sunlit_edge[y * wu + 47] = 0.90;
            amb_sunlit_edge[y * wu + 153] = 0.90;
        }
        let rad_sun = make_rad_fixture(RadFixtureSpec {
            w,
            h,
            ambient_l: amb_sunlit_edge,
            active_delta_l: act_sunlit,
            ambient_median: 0.36,
            active_median: 0.02,
            eta: 0.055,
            emva_snr_est: 1.4,
            strobe_cov_slope: 0.05,
            emissive_display_anomaly: false,
            abstain_reason: None,
        });
        let rep_sun = evaluate_tightened_emitter_off_guard(&rad_sun, &bbox, None, None);
        assert_eq!(
            rep_sun.verdict,
            EmitterOffVerdict::AbstainSunlightWashoutLowSnr,
            "bright outer halo edge must preserve washout abstention: {rep_sun:?}"
        );

        // Insufficient valid interior pixels returns bezel_step_ratio == 0.0.
        let mut valid_tiny = vec![1u8; wu * hu];
        for y in 60..140 {
            for x in 60..140 {
                valid_tiny[y * wu + x] = 0;
            }
        }
        let (ratio_tiny, _) = compute_bezel_step_ratio(
            &rad_sun.ambient_l,
            &valid_tiny,
            wu,
            hu,
            [60.0, 60.0, 140.0, 140.0],
        );
        assert_eq!(ratio_tiny, 0.0);

        // Large 1920x1080 Bayer purple excess stays deterministic via stride bound.
        let (lw, lh) = (1920u32, 1080u32);
        let big_rgb = vec![140u8; (lw as usize) * (lh as usize) * 3];
        let big_bbox = [200.0_f32, 100.0, 1600.0, 980.0];
        let p = compute_bayer_purple_excess(&big_rgb, lw, lh, &big_bbox).expect("1080p purple");
        assert!(p.abs() < 1e-6);
    }
}

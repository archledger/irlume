// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Face image-quality metrics computed inside a detected face bounding box.
//!
//! Shared by `irlume-auth` (enrollment blur gating and authentication quality
//! telemetry) and `irlume-cli` calibration capture tooling.

/// Summary image-quality cues computed inside a detected face bounding box.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FaceQualityMetrics {
    /// Variance of the 3x3 discrete Laplacian on luma inside the face bbox.
    /// Low values indicate defocus or motion blur.
    pub laplacian_var: f32,
    /// p90 - p10 luma spread (0..=255) inside the face bbox.
    pub contrast_p90_p10: f32,
    /// Inter-ocular distance in pixels between left and right eye landmarks.
    pub inter_ocular_px: f32,
}

/// Verify frame dimensions, channel count (`1` or `3`), and buffer length
/// using overflow-checked arithmetic. Returns `width` as `usize` when valid.
#[inline]
fn valid_frame_width(data: &[u8], w: u32, h: u32, ch: usize) -> Option<usize> {
    if (ch != 1 && ch != 3) || w == 0 || h == 0 {
        return None;
    }
    let wu = usize::try_from(w).ok()?;
    let hu = usize::try_from(h).ok()?;
    let expected = wu.checked_mul(hu)?.checked_mul(ch)?;
    (data.len() >= expected).then_some(wu)
}

/// BT.601 luma for `ch == 3` (RGB) or raw intensity for `ch == 1` (8-bit grey).
/// Callers must have validated `data.len() >= w * h * ch`, `x < w`, `y < h`,
/// and `ch == 1 || ch == 3`.
#[inline]
fn luma_at(data: &[u8], w: usize, ch: usize, x: usize, y: usize) -> f32 {
    let i = (y * w + x) * ch;
    if ch == 3 {
        0.299 * f32::from(data[i]) + 0.587 * f32::from(data[i + 1]) + 0.114 * f32::from(data[i + 2])
    } else {
        f32::from(data[i])
    }
}

/// Variance of the 3x3 discrete Laplacian (`4*c - left - right - up - down`)
/// over luma inside `bbox` (`[x1, y1, x2, y2]`).
///
/// Supports `ch == 1` (8-bit grey) and `ch == 3` (RGB using BT.601 luma).
/// Returns `0.0` on unsupported channel counts, truncated buffers, dimension
/// overflow, non-finite coordinates, or an empty/out-of-bounds interior region.
#[must_use]
pub fn laplacian_var_bbox(data: &[u8], w: u32, h: u32, ch: usize, bbox: &[f32; 4]) -> f32 {
    let Some(wu) = valid_frame_width(data, w, h, ch) else {
        return 0.0;
    };
    if w < 3 || h < 3 || !bbox.iter().all(|v| v.is_finite()) {
        return 0.0;
    }
    let x1 = (bbox[0].max(1.0) as u32).min(w - 1) as usize;
    let y1 = (bbox[1].max(1.0) as u32).min(h - 1) as usize;
    let x2 = (bbox[2].max(0.0) as u32).min(w - 1) as usize;
    let y2 = (bbox[3].max(0.0) as u32).min(h - 1) as usize;
    if x2 <= x1 || y2 <= y1 {
        return 0.0;
    }

    let (mut sum, mut sum2, mut cnt) = (0.0f64, 0.0f64, 0u64);
    for y in y1..y2 {
        for x in x1..x2 {
            // Promote 24-bit f32 luma values to 53-bit f64 before the 5-tap
            // sum so constant patches cancel to exact 0.0 regardless of RGB values.
            let center = f64::from(luma_at(data, wu, ch, x, y));
            let left = f64::from(luma_at(data, wu, ch, x - 1, y));
            let right = f64::from(luma_at(data, wu, ch, x + 1, y));
            let up = f64::from(luma_at(data, wu, ch, x, y - 1));
            let down = f64::from(luma_at(data, wu, ch, x, y + 1));
            let lap = 4.0 * center - left - right - up - down;
            sum += lap;
            sum2 += lap * lap;
            cnt += 1;
        }
    }
    if cnt == 0 {
        return 0.0;
    }
    let n = cnt as f64;
    let mean = sum / n;
    let var = (sum2 / n - mean * mean).max(0.0);
    if var == 0.0 {
        0.0
    } else {
        var as f32
    }
}

/// Contrast measured as the `p90 - p10` luma spread (`0.0..=255.0`) inside
/// `bbox` (`[x1, y1, x2, y2]`).
///
/// Supports `ch == 1` (8-bit grey) and `ch == 3` (RGB using BT.601 luma).
/// Returns `0.0` on unsupported channel counts, truncated buffers, dimension
/// overflow, non-finite coordinates, or an empty/out-of-bounds region.
#[must_use]
pub fn contrast_bbox(data: &[u8], w: u32, h: u32, ch: usize, bbox: &[f32; 4]) -> f32 {
    let Some(wu) = valid_frame_width(data, w, h, ch) else {
        return 0.0;
    };
    if !bbox.iter().all(|v| v.is_finite()) {
        return 0.0;
    }
    let x1 = (bbox[0].max(0.0) as u32).min(w) as usize;
    let y1 = (bbox[1].max(0.0) as u32).min(h) as usize;
    let x2 = (bbox[2].max(0.0) as u32).min(w) as usize;
    let y2 = (bbox[3].max(0.0) as u32).min(h) as usize;
    if x2 <= x1 || y2 <= y1 {
        return 0.0;
    }

    let mut vals = Vec::with_capacity((x2 - x1) * (y2 - y1));
    for y in y1..y2 {
        for x in x1..x2 {
            vals.push(luma_at(data, wu, ch, x, y));
        }
    }
    let last = vals.len() - 1;
    let p10_idx = last / 10;
    let p90_idx = (last / 10) * 9 + ((last % 10) * 9) / 10;
    let (_, p90, _) = vals.select_nth_unstable_by(p90_idx, f32::total_cmp);
    let p90 = *p90;
    let (_, p10, _) = vals[..=p90_idx].select_nth_unstable_by(p10_idx, f32::total_cmp);
    let p10 = *p10;
    let spread = (p90 - p10).max(0.0);
    if spread == 0.0 {
        0.0
    } else {
        spread
    }
}

/// Euclidean distance in pixels between the left and right eye landmarks
/// (`landmarks[0]` and `landmarks[1]`).
///
/// Returns `0.0` if any eye coordinate is non-finite or the distance overflows.
#[must_use]
pub fn inter_ocular_px(landmarks: &crate::Landmarks5) -> f32 {
    let (lx, ly) = landmarks[0];
    let (rx, ry) = landmarks[1];
    if !(lx.is_finite() && ly.is_finite() && rx.is_finite() && ry.is_finite()) {
        return 0.0;
    }
    let dist = (rx - lx).hypot(ry - ly);
    if dist.is_finite() {
        dist
    } else {
        0.0
    }
}

/// Compute all [`FaceQualityMetrics`] for a detected face in `data`.
#[must_use]
pub fn measure_face_quality(
    data: &[u8],
    w: u32,
    h: u32,
    ch: usize,
    bbox: &[f32; 4],
    landmarks: &crate::Landmarks5,
) -> FaceQualityMetrics {
    FaceQualityMetrics {
        laplacian_var: laplacian_var_bbox(data, w, h, ch, bbox),
        contrast_p90_p10: contrast_bbox(data, w, h, ch, bbox),
        inter_ocular_px: inter_ocular_px(landmarks),
    }
}

// ---------------------------------------------------------------------------
// BSI OFIQ deterministic ISO/IEC 29794-5 quality covariates (zero ML weights)
//
// MIT License attribution:
//   BSI-OFIQ/OFIQ-Project
//   Copyright (c) 2024 Federal Office for Information Security, Germany
//   Permission is hereby granted, free of charge, to any person obtaining a copy
//   of this software and associated documentation files (the "Software"), to
//   deal in the Software without restriction, including without limitation the
//   rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
//   sell copies of the Software, and to permit persons to whom the Software is
//   furnished to do so, subject to the following conditions:
//   The above copyright notice and this permission notice shall be included in
//   all copies or substantial portions of the Software.
// ---------------------------------------------------------------------------

const OFIQ_CHIP_SIZE: usize = crate::align::OUT_SIZE as usize;
const OFIQ_CHIP_LEN: usize = OFIQ_CHIP_SIZE * OFIQ_CHIP_SIZE;
const MESH_MIN_LANDMARKS: usize = 468;
const MIN_MASK_AREA_PX: usize = 64;

/// 36-vertex MediaPipe face oval polygon (canonical 468/478-point topology).
pub(crate) const OFIQ_FACE_OVAL: [usize; 36] = [
    10, 338, 297, 332, 284, 251, 389, 356, 454, 323, 361, 288, 397, 365, 379, 378, 400, 377, 152,
    148, 176, 149, 150, 136, 172, 58, 132, 93, 234, 127, 162, 21, 54, 103, 67, 109,
];
/// 16-vertex MediaPipe image-left eye contour loop.
pub(crate) const OFIQ_LEFT_EYE: [usize; 16] = [
    33, 7, 163, 144, 145, 153, 154, 155, 133, 173, 157, 158, 159, 160, 161, 246,
];
/// 16-vertex MediaPipe image-right eye contour loop.
pub(crate) const OFIQ_RIGHT_EYE: [usize; 16] = [
    362, 382, 381, 380, 374, 373, 390, 249, 263, 466, 388, 387, 386, 385, 384, 398,
];
/// 20-vertex MediaPipe inner-lip contour loop.
const OFIQ_INNER_LIP: [usize; 20] = [
    78, 95, 88, 178, 87, 14, 317, 402, 318, 324, 308, 415, 310, 311, 312, 13, 82, 81, 80, 191,
];

const OFIQ_MIDLINE_TOP: usize = 6;
const OFIQ_MIDLINE_NOSE: usize = 4;
const OFIQ_MIDLINE_CHIN: usize = 152;
const OFIQ_LEFT_ORBITAL: usize = 119;
const OFIQ_RIGHT_ORBITAL: usize = 348;
const OFIQ_LEFT_MOUTH: usize = 61;
const OFIQ_RIGHT_MOUTH: usize = 291;

/// Standardized ISO/IEC 29794-5 deterministic quality covariates ported from
/// MIT-licensed BSI OFIQ (`BSI-OFIQ/OFIQ-Project`), zero ML weights.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OfiqQualityMetrics {
    pub luminance_mean_raw: f32,
    pub luminance_mean_q: u8,
    pub luminance_var_raw: f32,
    pub luminance_var_q: u8,
    pub under_exposure_frac: f32,
    pub under_exposure_q: u8,
    pub over_exposure_frac: f32,
    pub over_exposure_q: u8,
    pub dynamic_range_bits: f32,
    pub dynamic_range_q: u8,
    pub illumination_uniformity_raw: f32,
    pub illumination_uniformity_q: u8,
    pub sharpness_lap_k1_mean: f32,
    pub sharpness_lap_k3_mean: f32,
    pub sharpness_lap_k5_mean: f32,
    pub sharpness_sobel_mean: f32,
    pub pose_3d: Option<crate::pnp::Pose3D>,
}

#[inline]
fn ofiq_sigmoid(x: f64, x0: f64, w: f64) -> f64 {
    1.0 / (1.0 + ((x0 - x) / w).exp())
}

#[inline]
fn ofiq_sigmoid_q(h: f64, a: f64, s: f64, x: f64, x0: f64, w: f64) -> u8 {
    let score = h * (a + s * ofiq_sigmoid(x, x0, w));
    score.round().clamp(0.0, 100.0) as u8
}

/// BSI OFIQ `LuminanceMean` transfer function over normalized mean luma `mu` in `[0, 1]`.
///
/// Returns `0` for non-finite inputs.
#[must_use]
pub fn ofiq_luminance_mean_q(mu: f32) -> u8 {
    if !mu.is_finite() {
        return 0;
    }
    let m = f64::from(mu);
    let q = 100.0 * ofiq_sigmoid(m, 0.2, 0.05) * (1.0 - ofiq_sigmoid(m, 0.8, 0.05));
    q.round().clamp(0.0, 100.0) as u8
}

/// BSI OFIQ `LuminanceVariance` transfer function over normalized luma variance `var`.
///
/// Returns `0` for non-finite or non-positive inputs.
#[must_use]
pub fn ofiq_luminance_var_q(var: f32) -> u8 {
    if !var.is_finite() || var <= 0.0 {
        return 0;
    }
    let v = f64::from(var);
    let arg = (60.0 * v / (60.0 * v + 1.0)) * std::f64::consts::PI;
    (100.0 * arg.sin()).round().clamp(0.0, 100.0) as u8
}

/// BSI OFIQ `UnderExposurePrevention` transfer function over dark-pixel fraction `r_under` (`[0, 25]`).
///
/// Returns `0` for non-finite inputs.
#[must_use]
pub fn ofiq_under_exposure_q(r_under: f32) -> u8 {
    if !r_under.is_finite() {
        return 0;
    }
    ofiq_sigmoid_q(
        120.0,
        0.832,
        -1.0,
        f64::from(r_under.clamp(0.0, 1.0)),
        0.92,
        0.05,
    )
}

/// BSI OFIQ `OverExposurePrevention` transfer function over clipped-pixel fraction `r_over` (`[247, 255]`).
///
/// Returns `0` for non-finite or negative inputs.
#[must_use]
pub fn ofiq_over_exposure_q(r_over: f32) -> u8 {
    if !r_over.is_finite() || r_over < 0.0 {
        return 0;
    }
    let score = 1.0 / (f64::from(r_over) + 0.01);
    score.round().clamp(0.0, 100.0) as u8
}

/// BSI OFIQ `DynamicRange` transfer function over Shannon entropy `entropy_bits` in `[0, 8]`.
///
/// Returns `0` for non-finite or non-positive inputs.
#[must_use]
pub fn ofiq_dynamic_range_q(entropy_bits: f32) -> u8 {
    if !entropy_bits.is_finite() || entropy_bits <= 0.0 {
        return 0;
    }
    (12.5 * f64::from(entropy_bits)).round().clamp(0.0, 100.0) as u8
}

/// BSI OFIQ `IlluminationUniformity` transfer function over LMZ/RMZ histogram intersection `hist_overlap`.
///
/// Returns `0` for non-finite or non-positive inputs.
#[must_use]
pub fn ofiq_illumination_uniformity_q(hist_overlap: f32) -> u8 {
    if !hist_overlap.is_finite() || hist_overlap <= 0.0 {
        return 0;
    }
    let r = f64::from(hist_overlap).clamp(0.0, 1.0);
    (100.0 * r.powf(0.3)).round().clamp(0.0, 100.0) as u8
}

struct OfiqMasks {
    inner: [bool; OFIQ_CHIP_LEN],
    lmz: [bool; OFIQ_CHIP_LEN],
    rmz: [bool; OFIQ_CHIP_LEN],
}

fn map_polygon<const N: usize>(
    indices: &[usize; N],
    mesh: &[(f32, f32)],
    sim: &crate::align::Affine2,
) -> Option<[(f32, f32); N]> {
    let mut out = [(0.0f32, 0.0f32); N];
    for (slot, &idx) in out.iter_mut().zip(indices.iter()) {
        let &(mx, my) = mesh.get(idx)?;
        let (cx, cy) = sim.apply(mx, my);
        if !(cx.is_finite() && cy.is_finite()) {
            return None;
        }
        *slot = (cx, cy);
    }
    Some(out)
}

fn rasterize_polygon(poly: &[(f32, f32)], fill_value: bool, mask: &mut [bool; OFIQ_CHIP_LEN]) {
    let n = poly.len();
    if n < 3 {
        return;
    }
    let mut xs = Vec::with_capacity(n);
    for y in 0..OFIQ_CHIP_SIZE {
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
            if end_f < 0.0 || start_f >= OFIQ_CHIP_SIZE as f32 {
                continue;
            }
            let x_start = start_f.max(0.0) as usize;
            let x_end = end_f.min((OFIQ_CHIP_SIZE - 1) as f32) as usize;
            if x_start <= x_end {
                let row = y * OFIQ_CHIP_SIZE;
                for cell in &mut mask[(row + x_start)..=(row + x_end)] {
                    *cell = fill_value;
                }
            }
        }
    }
}

fn interp_midline_x(py: f32, p_top: (f32, f32), p_mid: (f32, f32), p_bot: (f32, f32)) -> f32 {
    if py <= p_mid.1 {
        let dy = p_mid.1 - p_top.1;
        if dy.abs() < 1e-3 {
            p_mid.0
        } else {
            p_top.0 + (py - p_top.1) * (p_mid.0 - p_top.0) / dy
        }
    } else {
        let dy = p_bot.1 - p_mid.1;
        if dy.abs() < 1e-3 {
            p_mid.0
        } else {
            p_mid.0 + (py - p_mid.1) * (p_bot.0 - p_mid.0) / dy
        }
    }
}

fn build_mesh_masks(mesh: &[(f32, f32)], sim: &crate::align::Affine2) -> Option<OfiqMasks> {
    if mesh.len() < MESH_MIN_LANDMARKS
        || !mesh[..MESH_MIN_LANDMARKS]
            .iter()
            .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return None;
    }

    let oval = map_polygon(&OFIQ_FACE_OVAL, mesh, sim)?;
    let left_eye = map_polygon(&OFIQ_LEFT_EYE, mesh, sim)?;
    let right_eye = map_polygon(&OFIQ_RIGHT_EYE, mesh, sim)?;
    let inner_lip = map_polygon(&OFIQ_INNER_LIP, mesh, sim)?;

    let mut inner = [false; OFIQ_CHIP_LEN];
    rasterize_polygon(&oval, true, &mut inner);
    rasterize_polygon(&left_eye, false, &mut inner);
    rasterize_polygon(&right_eye, false, &mut inner);
    rasterize_polygon(&inner_lip, false, &mut inner);

    let area = inner.iter().filter(|&&b| b).count();
    if area < MIN_MASK_AREA_PX {
        return None;
    }

    let map_pt = |idx: usize| -> Option<(f32, f32)> {
        let &(mx, my) = mesh.get(idx)?;
        let (cx, cy) = sim.apply(mx, my);
        (cx.is_finite() && cy.is_finite()).then_some((cx, cy))
    };

    let p6 = map_pt(OFIQ_MIDLINE_TOP)?;
    let p4 = map_pt(OFIQ_MIDLINE_NOSE)?;
    let p152 = map_pt(OFIQ_MIDLINE_CHIN)?;
    let p119 = map_pt(OFIQ_LEFT_ORBITAL)?;
    let p348 = map_pt(OFIQ_RIGHT_ORBITAL)?;
    let p61 = map_pt(OFIQ_LEFT_MOUTH)?;
    let p291 = map_pt(OFIQ_RIGHT_MOUTH)?;

    let y_top = 0.5 * (p119.1 + p348.1);
    let y_bot = 0.5 * (p61.1 + p291.1);
    if !(y_top < y_bot && p6.1 < p4.1 && p4.1 < p152.1) {
        return None;
    }

    let mut lmz = [false; OFIQ_CHIP_LEN];
    let mut rmz = [false; OFIQ_CHIP_LEN];
    let mut lmz_cnt = 0usize;
    let mut rmz_cnt = 0usize;

    for y in 0..OFIQ_CHIP_SIZE {
        let py = y as f32;
        if py < y_top || py > y_bot {
            continue;
        }
        let x_mid = interp_midline_x(py, p6, p4, p152);
        let row = y * OFIQ_CHIP_SIZE;
        for x in 0..OFIQ_CHIP_SIZE {
            let idx = row + x;
            if !inner[idx] {
                continue;
            }
            let px = x as f32;
            if px < x_mid {
                lmz[idx] = true;
                lmz_cnt += 1;
            } else if px > x_mid {
                rmz[idx] = true;
                rmz_cnt += 1;
            }
        }
    }

    if lmz_cnt == 0 || rmz_cnt == 0 {
        return None;
    }

    Some(OfiqMasks { inner, lmz, rmz })
}

fn build_fallback_masks() -> OfiqMasks {
    let mut inner = [false; OFIQ_CHIP_LEN];
    let mut lmz = [false; OFIQ_CHIP_LEN];
    let mut rmz = [false; OFIQ_CHIP_LEN];

    let (le_x, le_y) = crate::align::ARCFACE_REF_112[0];
    let (re_x, re_y) = crate::align::ARCFACE_REF_112[1];
    let lm_x = crate::align::ARCFACE_REF_112[3].0;
    let rm_x = crate::align::ARCFACE_REF_112[4].0;

    for y in 0..OFIQ_CHIP_SIZE {
        let py = y as f32;
        let dy_norm = (py - 58.0) / 46.0;
        let row = y * OFIQ_CHIP_SIZE;
        for x in 0..OFIQ_CHIP_SIZE {
            let px = x as f32;
            let dx_norm = (px - 56.0) / 36.0;
            if dx_norm * dx_norm + dy_norm * dy_norm > 1.0 {
                continue;
            }
            let in_left_eye = (px - le_x).abs() <= 9.0 && (py - le_y).abs() <= 5.0;
            let in_right_eye = (px - re_x).abs() <= 9.0 && (py - re_y).abs() <= 5.0;
            let in_mouth = px >= lm_x - 4.0 && px <= rm_x + 4.0 && (86.5..=98.5).contains(&py);
            if in_left_eye || in_right_eye || in_mouth {
                continue;
            }
            let idx = row + x;
            inner[idx] = true;
            if (54..=86).contains(&y) {
                if (20..=48).contains(&x) {
                    lmz[idx] = true;
                } else if (64..=92).contains(&x) {
                    rmz[idx] = true;
                }
            }
        }
    }

    OfiqMasks { inner, lmz, rmz }
}

fn extract_aligned_luma_chip(
    data: &[u8],
    w: u32,
    h: u32,
    ch: usize,
    landmarks5: &crate::Landmarks5,
    inv: &crate::align::Affine2,
) -> Option<[f32; OFIQ_CHIP_LEN]> {
    let mut luma = [0.0f32; OFIQ_CHIP_LEN];
    match ch {
        3 => {
            let chip_rgb = crate::align::align_to_arcface(
                &crate::align::RgbView {
                    data,
                    width: w,
                    height: h,
                },
                landmarks5,
            )
            .ok()?;
            if chip_rgb.len() != OFIQ_CHIP_LEN * 3 {
                return None;
            }
            for (dst, rgb) in luma.iter_mut().zip(chip_rgb.chunks_exact(3)) {
                *dst = 0.299 * f32::from(rgb[0])
                    + 0.587 * f32::from(rgb[1])
                    + 0.114 * f32::from(rgb[2]);
            }
        }
        1 => {
            let view = crate::align::Grey8View {
                data,
                width: w,
                height: h,
            };
            for y in 0..OFIQ_CHIP_SIZE {
                for x in 0..OFIQ_CHIP_SIZE {
                    let (sx, sy) = inv.apply(x as f32, y as f32);
                    if !(sx.is_finite() && sy.is_finite()) {
                        return None;
                    }
                    luma[y * OFIQ_CHIP_SIZE + x] =
                        view.sample_bilinear_grey(sx, sy).round().clamp(0.0, 255.0);
                }
            }
        }
        _ => return None,
    }
    Some(luma)
}

fn normalized_histogram(
    luma: &[f32; OFIQ_CHIP_LEN],
    mask: &[bool; OFIQ_CHIP_LEN],
) -> Option<[f64; 256]> {
    let mut counts = [0u32; 256];
    let mut total = 0u32;
    for (&val, &active) in luma.iter().zip(mask.iter()) {
        if active {
            let bin = (val.round().clamp(0.0, 255.0) as usize).min(255);
            counts[bin] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return None;
    }
    let denom = f64::from(total);
    let mut hist = [0.0f64; 256];
    for (dst, &cnt) in hist.iter_mut().zip(counts.iter()) {
        *dst = f64::from(cnt) / denom;
    }
    Some(hist)
}

fn gaussian_smooth_3x3(src: &[f32; OFIQ_CHIP_LEN]) -> [f32; OFIQ_CHIP_LEN] {
    let mut tmp = [0.0f32; OFIQ_CHIP_LEN];
    let mut dst = [0.0f32; OFIQ_CHIP_LEN];
    let max_idx = OFIQ_CHIP_SIZE - 1;

    for y in 0..OFIQ_CHIP_SIZE {
        let row = y * OFIQ_CHIP_SIZE;
        for x in 0..OFIQ_CHIP_SIZE {
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(max_idx);
            tmp[row + x] = 0.25 * (src[row + xm] + 2.0 * src[row + x] + src[row + xp]);
        }
    }
    for y in 0..OFIQ_CHIP_SIZE {
        let ym = y.saturating_sub(1) * OFIQ_CHIP_SIZE;
        let yc = y * OFIQ_CHIP_SIZE;
        let yp = (y + 1).min(max_idx) * OFIQ_CHIP_SIZE;
        for x in 0..OFIQ_CHIP_SIZE {
            dst[yc + x] = 0.25 * (tmp[ym + x] + 2.0 * tmp[yc + x] + tmp[yp + x]);
        }
    }
    dst
}

#[inline]
fn laplacian_5tap_abs(img: &[f32; OFIQ_CHIP_LEN], x: usize, y: usize, stride: usize) -> f64 {
    let max_idx = OFIQ_CHIP_SIZE - 1;
    let c = f64::from(img[y * OFIQ_CHIP_SIZE + x]);
    let l = f64::from(img[y * OFIQ_CHIP_SIZE + x.saturating_sub(stride)]);
    let r = f64::from(img[y * OFIQ_CHIP_SIZE + (x + stride).min(max_idx)]);
    let u = f64::from(img[y.saturating_sub(stride) * OFIQ_CHIP_SIZE + x]);
    let d = f64::from(img[(y + stride).min(max_idx) * OFIQ_CHIP_SIZE + x]);
    (4.0 * c - l - r - u - d).abs()
}

#[inline]
fn sobel_3x3_mag(img: &[f32; OFIQ_CHIP_LEN], x: usize, y: usize) -> f64 {
    let max_idx = OFIQ_CHIP_SIZE - 1;
    let xm = x.saturating_sub(1);
    let xp = (x + 1).min(max_idx);
    let ym = y.saturating_sub(1) * OFIQ_CHIP_SIZE;
    let yc = y * OFIQ_CHIP_SIZE;
    let yp = (y + 1).min(max_idx) * OFIQ_CHIP_SIZE;

    let tl = f64::from(img[ym + xm]);
    let tc = f64::from(img[ym + x]);
    let tr = f64::from(img[ym + xp]);
    let ml = f64::from(img[yc + xm]);
    let mr = f64::from(img[yc + xp]);
    let bl = f64::from(img[yp + xm]);
    let bc = f64::from(img[yp + x]);
    let br = f64::from(img[yp + xp]);

    let gx = -tl + tr - 2.0 * ml + 2.0 * mr - bl + br;
    let gy = -tl - 2.0 * tc - tr + bl + 2.0 * bc + br;
    gx.hypot(gy)
}

/// Compute MIT BSI OFIQ deterministic quality covariates over an ArcFace-aligned
/// `112x112` luma chip extracted from `data`.
///
/// Supports `ch == 1` (8-bit grey) and `ch == 3` (RGB using BT.601 luma).
/// Uses the 468/478-point `mesh_landmarks` face-oval and cheek polygon masks when
/// valid, falling back cleanly to the canonical 5-point inner-face ellipse and
/// cheek rectangles otherwise. Returns `None` on invalid frame dimensions,
/// truncated buffers, non-finite `landmarks5`, or degenerate alignment geometry.
#[must_use]
pub fn measure_ofiq_quality(
    data: &[u8],
    w: u32,
    h: u32,
    ch: usize,
    landmarks5: &crate::Landmarks5,
    mesh_landmarks: Option<&[(f32, f32)]>,
    pose_3d: Option<crate::pnp::Pose3D>,
) -> Option<OfiqQualityMetrics> {
    let _wu = valid_frame_width(data, w, h, ch)?;
    if !landmarks5
        .iter()
        .all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return None;
    }
    let sim = crate::align::estimate_similarity(landmarks5, &crate::align::ARCFACE_REF_112)?;
    if !sim.m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let inv = sim.invert()?;
    if !inv.m.iter().all(|v| v.is_finite()) {
        return None;
    }

    let luma = extract_aligned_luma_chip(data, w, h, ch, landmarks5, &inv)?;
    let masks = mesh_landmarks
        .and_then(|m| build_mesh_masks(m, &sim))
        .unwrap_or_else(build_fallback_masks);

    let hist = normalized_histogram(&luma, &masks.inner)?;
    let hist_l = normalized_histogram(&luma, &masks.lmz)?;
    let hist_r = normalized_histogram(&luma, &masks.rmz)?;

    let mut mu = 0.0f64;
    for (i, &hi) in hist.iter().enumerate() {
        mu += hi * (i as f64 / 255.0);
    }
    let mut var = 0.0f64;
    for (i, &hi) in hist.iter().enumerate() {
        let diff = (i as f64 / 255.0) - mu;
        var += hi * diff * diff;
    }
    let r_under: f64 = hist[..=25].iter().sum();
    let r_over: f64 = hist[247..=255].iter().sum();
    let mut entropy = 0.0f64;
    for &hi in &hist {
        if hi > 0.0 {
            entropy -= hi * hi.log2();
        }
    }
    entropy = entropy.max(0.0);

    let r_illum: f64 = hist_l
        .iter()
        .zip(hist_r.iter())
        .map(|(&l, &r)| l.min(r))
        .sum::<f64>()
        .clamp(0.0, 1.0);

    let smooth = gaussian_smooth_3x3(&luma);
    let (mut lap1_sum, mut lap3_sum, mut lap5_sum, mut sobel_sum) =
        (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let mut mask_cnt = 0u64;
    for y in 0..OFIQ_CHIP_SIZE {
        let row = y * OFIQ_CHIP_SIZE;
        for x in 0..OFIQ_CHIP_SIZE {
            if !masks.inner[row + x] {
                continue;
            }
            lap1_sum += laplacian_5tap_abs(&smooth, x, y, 1);
            lap3_sum += laplacian_5tap_abs(&smooth, x, y, 2);
            lap5_sum += laplacian_5tap_abs(&smooth, x, y, 3);
            sobel_sum += sobel_3x3_mag(&smooth, x, y);
            mask_cnt += 1;
        }
    }
    if mask_cnt == 0 {
        return None;
    }
    let denom = mask_cnt as f64;

    let luminance_mean_raw = mu as f32;
    let luminance_var_raw = var as f32;
    let under_exposure_frac = r_under as f32;
    let over_exposure_frac = r_over as f32;
    let dynamic_range_bits = entropy as f32;
    let illumination_uniformity_raw = r_illum as f32;

    Some(OfiqQualityMetrics {
        luminance_mean_raw,
        luminance_mean_q: ofiq_luminance_mean_q(luminance_mean_raw),
        luminance_var_raw,
        luminance_var_q: ofiq_luminance_var_q(luminance_var_raw),
        under_exposure_frac,
        under_exposure_q: ofiq_under_exposure_q(under_exposure_frac),
        over_exposure_frac,
        over_exposure_q: ofiq_over_exposure_q(over_exposure_frac),
        dynamic_range_bits,
        dynamic_range_q: ofiq_dynamic_range_q(dynamic_range_bits),
        illumination_uniformity_raw,
        illumination_uniformity_q: ofiq_illumination_uniformity_q(illumination_uniformity_raw),
        sharpness_lap_k1_mean: (lap1_sum / denom) as f32,
        sharpness_lap_k3_mean: (lap3_sum / denom) as f32,
        sharpness_lap_k5_mean: (lap5_sum / denom) as f32,
        sharpness_sobel_mean: (sobel_sum / denom) as f32,
        pose_3d,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkerboard(w: u32, h: u32, ch: usize) -> Vec<u8> {
        let mut buf = vec![0u8; (w as usize) * (h as usize) * ch];
        for y in 0..h {
            for x in 0..w {
                let v = if (x + y) % 2 == 0 { 240u8 } else { 20u8 };
                let off = ((y * w + x) as usize) * ch;
                for c in 0..ch {
                    buf[off + c] = v;
                }
            }
        }
        buf
    }

    fn box_blur_3x3(src: &[u8], w: u32, h: u32, ch: usize) -> Vec<u8> {
        let mut dst = vec![0u8; src.len()];
        let wi = w as i32;
        let hi = h as i32;
        for y in 0..hi {
            for x in 0..wi {
                for c in 0..ch {
                    let mut sum = 0u32;
                    let mut cnt = 0u32;
                    for dy in -1..=1 {
                        for dx in -1..=1 {
                            let ny = (y + dy).clamp(0, hi - 1) as u32;
                            let nx = (x + dx).clamp(0, wi - 1) as u32;
                            let off = ((ny * w + nx) as usize) * ch + c;
                            sum += u32::from(src[off]);
                            cnt += 1;
                        }
                    }
                    let dst_off = ((y as u32 * w + x as u32) as usize) * ch + c;
                    dst[dst_off] = (sum / cnt) as u8;
                }
            }
        }
        dst
    }

    #[test]
    fn sharp_checkerboard_has_high_laplacian_and_blur_drops_it_sharply() {
        let (w, h) = (32u32, 32u32);
        let bbox = [2.0, 2.0, 30.0, 30.0];
        for ch in [1usize, 3usize] {
            let sharp = checkerboard(w, h, ch);
            let sharp_var = laplacian_var_bbox(&sharp, w, h, ch, &bbox);
            assert!(
                sharp_var > 1000.0,
                "ch={ch}: expected high Laplacian variance on checkerboard, got {sharp_var}"
            );

            let blurred = box_blur_3x3(&sharp, w, h, ch);
            let blurred_var = laplacian_var_bbox(&blurred, w, h, ch, &bbox);
            assert!(
                blurred_var < sharp_var * 0.1,
                "ch={ch}: expected 3x3 box blur to drop variance sharply (sharp={sharp_var}, blurred={blurred_var})"
            );
        }
    }

    #[test]
    fn constant_flat_patches_return_exact_positive_zero() {
        let (w, h) = (24u32, 24u32);
        let bbox = [0.0, 0.0, 24.0, 24.0];

        for val in [0u8, 128u8, 255u8] {
            let grey = vec![val; (w * h) as usize];
            let v = laplacian_var_bbox(&grey, w, h, 1, &bbox);
            assert_eq!(v, 0.0);
            assert!(!v.is_sign_negative(), "grey val={val}: got -0.0");
            assert_eq!(contrast_bbox(&grey, w, h, 1, &bbox), 0.0);
        }

        // Non-grey RGB triple where naive f32 arithmetic could drift from 0.0.
        let mut rgb = Vec::with_capacity((w * h) as usize * 3);
        for _ in 0..(w * h) {
            rgb.extend_from_slice(&[123u8, 45u8, 67u8]);
        }
        let v = laplacian_var_bbox(&rgb, w, h, 3, &bbox);
        assert_eq!(v, 0.0);
        assert!(!v.is_sign_negative(), "rgb constant patch returned -0.0");
        let c = contrast_bbox(&rgb, w, h, 3, &bbox);
        assert_eq!(c, 0.0);
        assert!(!c.is_sign_negative(), "rgb constant contrast returned -0.0");
    }

    #[test]
    fn contrast_bbox_computes_exact_p90_minus_p10() {
        // 10x10 grey ramp where row y has luma y * 20: 100 pixels with 10 of
        // each level 0, 20, 40, ..., 180.
        // Sorted indices 0..=99: p10 at index 99/10 = 9 (value 0.0),
        // p90 at index (99*9)/10 = 89 (value 160.0) -> spread 160.0.
        let (w, h) = (10u32, 10u32);
        let mut grey = vec![0u8; 100];
        let mut rgb = vec![0u8; 300];
        for y in 0..h {
            let v = (y * 20) as u8;
            for x in 0..w {
                let idx = (y * w + x) as usize;
                grey[idx] = v;
                rgb[idx * 3] = v;
                rgb[idx * 3 + 1] = v;
                rgb[idx * 3 + 2] = v;
            }
        }
        let bbox = [0.0, 0.0, 10.0, 10.0];
        assert!((contrast_bbox(&grey, w, h, 1, &bbox) - 160.0).abs() < 1e-4);
        assert!((contrast_bbox(&rgb, w, h, 3, &bbox) - 160.0).abs() < 1e-3);

        // Two-level step (half 30, half 210): p10=30, p90=210 -> spread 180.
        let mut step = vec![30u8; 100];
        for px in &mut step[50..] {
            *px = 210;
        }
        assert!((contrast_bbox(&step, w, h, 1, &bbox) - 180.0).abs() < 1e-4);
    }

    #[test]
    fn inter_ocular_px_computes_euclidean_distance_and_rejects_non_finite() {
        let lm: crate::Landmarks5 = [
            (10.0, 20.0),
            (13.0, 24.0),
            (11.5, 28.0),
            (10.5, 32.0),
            (12.5, 32.0),
        ];
        assert!((inter_ocular_px(&lm) - 5.0).abs() < 1e-5);

        let same: crate::Landmarks5 = [(15.0, 15.0); 5];
        assert_eq!(inter_ocular_px(&same), 0.0);

        for bad in [
            [
                (f32::NAN, 10.0),
                (20.0, 10.0),
                (0.0, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
            ],
            [
                (10.0, f32::INFINITY),
                (20.0, 10.0),
                (0.0, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
            ],
            [
                (10.0, 10.0),
                (f32::NEG_INFINITY, 10.0),
                (0.0, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
            ],
            [
                (10.0, 10.0),
                (20.0, f32::NAN),
                (0.0, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
            ],
            [
                (-f32::MAX, 0.0),
                (f32::MAX, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
                (0.0, 0.0),
            ],
        ] {
            assert_eq!(inter_ocular_px(&bad), 0.0);
        }
    }

    #[test]
    fn invalid_inputs_and_malformed_bboxes_return_zero_without_panicking() {
        let buf = checkerboard(16, 16, 3);
        let full = [0.0, 0.0, 16.0, 16.0];

        // Unsupported channel counts.
        for ch in [0usize, 2usize, 4usize] {
            assert_eq!(laplacian_var_bbox(&buf, 16, 16, ch, &full), 0.0);
            assert_eq!(contrast_bbox(&buf, 16, 16, ch, &full), 0.0);
        }

        // Truncated buffers and zero/tiny dimensions.
        assert_eq!(laplacian_var_bbox(&[], 16, 16, 1, &full), 0.0);
        assert_eq!(contrast_bbox(&[], 16, 16, 1, &full), 0.0);
        assert_eq!(laplacian_var_bbox(&buf[..100], 16, 16, 3, &full), 0.0);
        assert_eq!(contrast_bbox(&buf[..100], 16, 16, 3, &full), 0.0);
        assert_eq!(laplacian_var_bbox(&buf, 0, 16, 3, &full), 0.0);
        assert_eq!(contrast_bbox(&buf, 16, 0, 3, &full), 0.0);
        // 2x2 has no interior pixels for a 3x3 Laplacian.
        let tiny = vec![100u8; 4];
        assert_eq!(
            laplacian_var_bbox(&tiny, 2, 2, 1, &[0.0, 0.0, 2.0, 2.0]),
            0.0
        );

        // Multiplication overflow in w * h * ch.
        assert_eq!(laplacian_var_bbox(&buf, u32::MAX, u32::MAX, 3, &full), 0.0);
        assert_eq!(contrast_bbox(&buf, u32::MAX, u32::MAX, 3, &full), 0.0);

        // Inverted, empty, out-of-bounds, negative, and non-finite bboxes.
        for bad_bbox in [
            [12.0, 12.0, 4.0, 4.0],
            [8.0, 8.0, 8.0, 8.0],
            [20.0, 20.0, 40.0, 40.0],
            [-20.0, -20.0, -5.0, -5.0],
            [f32::NAN, 0.0, 16.0, 16.0],
            [0.0, f32::INFINITY, 16.0, 16.0],
            [0.0, 0.0, f32::NEG_INFINITY, 16.0],
            [0.0, 0.0, 16.0, f32::NAN],
        ] {
            assert_eq!(laplacian_var_bbox(&buf, 16, 16, 3, &bad_bbox), 0.0);
            assert_eq!(contrast_bbox(&buf, 16, 16, 3, &bad_bbox), 0.0);
        }

        // Oversized bbox clamps cleanly to the frame and matches full-frame metrics.
        let oversized = [-50.0, -50.0, 500.0, 500.0];
        assert_eq!(
            laplacian_var_bbox(&buf, 16, 16, 3, &oversized),
            laplacian_var_bbox(&buf, 16, 16, 3, &full)
        );
        assert_eq!(
            contrast_bbox(&buf, 16, 16, 3, &oversized),
            contrast_bbox(&buf, 16, 16, 3, &full)
        );
    }

    #[test]
    fn measure_face_quality_bundles_all_three_metrics() {
        let (w, h) = (32u32, 32u32);
        let img = checkerboard(w, h, 3);
        let bbox = [2.0, 2.0, 30.0, 30.0];
        let lm: crate::Landmarks5 = [
            (10.0, 12.0),
            (22.0, 12.0),
            (16.0, 18.0),
            (12.0, 24.0),
            (20.0, 24.0),
        ];
        let m = measure_face_quality(&img, w, h, 3, &bbox, &lm);
        assert_eq!(m.laplacian_var, laplacian_var_bbox(&img, w, h, 3, &bbox));
        assert_eq!(m.contrast_p90_p10, contrast_bbox(&img, w, h, 3, &bbox));
        assert_eq!(m.inter_ocular_px, inter_ocular_px(&lm));
        assert!(m.laplacian_var > 1000.0);
        assert!(m.contrast_p90_p10 > 200.0);
        assert!((m.inter_ocular_px - 12.0).abs() < 1e-5);
    }

    fn synthetic_landmarks5_224() -> crate::Landmarks5 {
        crate::align::ARCFACE_REF_112.map(|(x, y)| (x * 2.0, y * 2.0))
    }

    /// Build a synthetic 478-point mesh in `224x224` frame coordinates whose
    /// face oval, eyes, inner lip, midline, lower orbitals, and mouth corners
    /// align cleanly onto the canonical `112x112` ArcFace chip.
    fn synthetic_mesh_224() -> Vec<(f32, f32)> {
        let mut pts = vec![(112.0f32, 116.0f32); 478];
        // Map a chip-space ellipse (center (56, 58), radii (36, 46)) onto the 36 oval vertices.
        let oval_ids: [usize; 36] = [
            10, 338, 297, 332, 284, 251, 389, 356, 454, 323, 361, 288, 397, 365, 379, 378, 400,
            377, 152, 148, 176, 149, 150, 136, 172, 58, 132, 93, 234, 127, 162, 21, 54, 103, 67,
            109,
        ];
        for (i, &id) in oval_ids.iter().enumerate() {
            let theta = -std::f32::consts::FRAC_PI_2
                + (i as f32) * (2.0 * std::f32::consts::PI / oval_ids.len() as f32);
            let cx = 56.0 + 36.0 * theta.cos();
            let cy = 58.0 + 46.0 * theta.sin();
            pts[id] = (cx * 2.0, cy * 2.0);
        }
        let left_eye_ids: [usize; 16] = [
            33, 7, 163, 144, 145, 153, 154, 155, 133, 173, 157, 158, 159, 160, 161, 246,
        ];
        for (i, &id) in left_eye_ids.iter().enumerate() {
            let theta = (i as f32) * (2.0 * std::f32::consts::PI / left_eye_ids.len() as f32);
            let cx = crate::align::ARCFACE_REF_112[0].0 + 7.0 * theta.cos();
            let cy = crate::align::ARCFACE_REF_112[0].1 + 4.0 * theta.sin();
            pts[id] = (cx * 2.0, cy * 2.0);
        }
        let right_eye_ids: [usize; 16] = [
            362, 382, 381, 380, 374, 373, 390, 249, 263, 466, 388, 387, 386, 385, 384, 398,
        ];
        for (i, &id) in right_eye_ids.iter().enumerate() {
            let theta = (i as f32) * (2.0 * std::f32::consts::PI / right_eye_ids.len() as f32);
            let cx = crate::align::ARCFACE_REF_112[1].0 + 7.0 * theta.cos();
            let cy = crate::align::ARCFACE_REF_112[1].1 + 4.0 * theta.sin();
            pts[id] = (cx * 2.0, cy * 2.0);
        }
        let inner_lip_ids: [usize; 20] = [
            78, 95, 88, 178, 87, 14, 317, 402, 318, 324, 308, 415, 310, 311, 312, 13, 82, 81, 80,
            191,
        ];
        for (i, &id) in inner_lip_ids.iter().enumerate() {
            let theta = (i as f32) * (2.0 * std::f32::consts::PI / inner_lip_ids.len() as f32);
            let cx = 56.0 + 12.0 * theta.cos();
            let cy = 92.3 + 4.0 * theta.sin();
            pts[id] = (cx * 2.0, cy * 2.0);
        }
        // Midline (6 -> 4 -> 152), lower orbital (119, 348), mouth corners (61, 291).
        pts[6] = (56.0 * 2.0, 52.0 * 2.0);
        pts[4] = (56.0 * 2.0, 71.7 * 2.0);
        pts[152] = (56.0 * 2.0, 104.0 * 2.0);
        pts[119] = (38.0 * 2.0, 56.0 * 2.0);
        pts[348] = (74.0 * 2.0, 56.0 * 2.0);
        pts[61] = (41.5 * 2.0, 92.3 * 2.0);
        pts[291] = (70.7 * 2.0, 92.3 * 2.0);
        pts
    }

    fn assert_all_metrics_valid(m: &OfiqQualityMetrics) {
        assert!(m.luminance_mean_raw.is_finite());
        assert!(m.luminance_var_raw.is_finite());
        assert!(m.under_exposure_frac.is_finite());
        assert!(m.over_exposure_frac.is_finite());
        assert!(m.dynamic_range_bits.is_finite());
        assert!(m.illumination_uniformity_raw.is_finite());
        assert!(m.sharpness_lap_k1_mean.is_finite());
        assert!(m.sharpness_lap_k3_mean.is_finite());
        assert!(m.sharpness_lap_k5_mean.is_finite());
        assert!(m.sharpness_sobel_mean.is_finite());
        assert!(m.luminance_mean_q <= 100);
        assert!(m.luminance_var_q <= 100);
        assert!(m.under_exposure_q <= 100);
        assert!(m.over_exposure_q <= 100);
        assert!(m.dynamic_range_q <= 100);
        assert!(m.illumination_uniformity_q <= 100);
    }

    #[test]
    fn ofiq_transfer_functions_match_bsi_reference_points() {
        // LuminanceMean: mu=0.5 -> 99..=100; mu=0.05 -> <= 5; mu=0.95 -> <= 5.
        assert!((99..=100).contains(&ofiq_luminance_mean_q(0.5)));
        assert!(ofiq_luminance_mean_q(0.05) <= 5);
        assert!(ofiq_luminance_mean_q(0.95) <= 5);
        assert_eq!(ofiq_luminance_mean_q(f32::NAN), 0);
        assert_eq!(ofiq_luminance_mean_q(f32::INFINITY), 0);

        // LuminanceVariance: flat (0.0) -> 0; optimal peak (1/60) -> 100.
        assert_eq!(ofiq_luminance_var_q(0.0), 0);
        assert_eq!(ofiq_luminance_var_q(1.0 / 60.0), 100);
        assert_eq!(ofiq_luminance_var_q(f32::NAN), 0);
        assert_eq!(ofiq_luminance_var_q(-0.1), 0);

        // OverExposurePrevention: r=0.0 -> 100; r=0.01 -> 50; r=0.05 -> 17; r=0.10 -> 9.
        assert_eq!(ofiq_over_exposure_q(0.0), 100);
        assert_eq!(ofiq_over_exposure_q(0.01), 50);
        assert_eq!(ofiq_over_exposure_q(0.05), 17);
        assert_eq!(ofiq_over_exposure_q(0.10), 9);
        assert!(ofiq_over_exposure_q(0.6) <= 2);
        assert_eq!(ofiq_over_exposure_q(f32::NAN), 0);
        assert_eq!(ofiq_over_exposure_q(-0.01), 0);

        // DynamicRange: flat image (H=0) -> 0; uniform 256-level (H=8.0) -> 100.
        assert_eq!(ofiq_dynamic_range_q(0.0), 0);
        assert_eq!(ofiq_dynamic_range_q(8.0), 100);
        assert_eq!(ofiq_dynamic_range_q(f32::NAN), 0);

        // IlluminationUniformity: identical L/R histograms (r=1.0) -> 100; disjoint (r=0.0) -> 0.
        assert_eq!(ofiq_illumination_uniformity_q(1.0), 100);
        assert_eq!(ofiq_illumination_uniformity_q(0.0), 0);
        assert_eq!(ofiq_illumination_uniformity_q(f32::NAN), 0);

        // UnderExposurePrevention: r=0.0 -> high (~100); r=1.0 -> low (0).
        assert!(ofiq_under_exposure_q(0.0) >= 99);
        assert_eq!(ofiq_under_exposure_q(1.0), 0);
        assert_eq!(ofiq_under_exposure_q(f32::NAN), 0);
    }

    #[test]
    fn measure_ofiq_quality_detects_asymmetric_lighting_and_clipping_with_and_without_mesh() {
        let (w, h) = (224u32, 224u32);
        let lm5 = synthetic_landmarks5_224();
        let mesh = synthetic_mesh_224();

        for ch in [1usize, 3usize] {
            // 1. Uniform well-lit synthetic face (both 5-pt fallback and 478-pt polygon mask).
            let uniform = vec![128u8; (w as usize) * (h as usize) * ch];
            for mesh_opt in [None, Some(mesh.as_slice())] {
                let m = measure_ofiq_quality(&uniform, w, h, ch, &lm5, mesh_opt, None)
                    .expect("valid uniform frame");
                assert_all_metrics_valid(&m);
                assert!(m.illumination_uniformity_q >= 90);
                assert_eq!(m.over_exposure_q, 100);
                assert!(m.under_exposure_q >= 99);
                assert!(m.luminance_mean_q >= 90);
            }

            // 2. Left half bright (200), right half dark (40).
            let mut asym = vec![0u8; (w as usize) * (h as usize) * ch];
            for y in 0..h {
                for x in 0..w {
                    let v = if x < w / 2 { 200u8 } else { 40u8 };
                    let off = ((y * w + x) as usize) * ch;
                    for c in 0..ch {
                        asym[off + c] = v;
                    }
                }
            }
            for mesh_opt in [None, Some(mesh.as_slice())] {
                let m = measure_ofiq_quality(&asym, w, h, ch, &lm5, mesh_opt, None)
                    .expect("valid asymmetric frame");
                assert_all_metrics_valid(&m);
                assert!(
                    m.illumination_uniformity_q < 50,
                    "ch={ch}, has_mesh={}: expected uniformity < 50, got {}",
                    mesh_opt.is_some(),
                    m.illumination_uniformity_q
                );
            }

            // 3. Washed-out pixels (>= 247).
            let blown = vec![252u8; (w as usize) * (h as usize) * ch];
            for mesh_opt in [None, Some(mesh.as_slice())] {
                let m = measure_ofiq_quality(&blown, w, h, ch, &lm5, mesh_opt, None)
                    .expect("valid overexposed frame");
                assert_all_metrics_valid(&m);
                assert!(m.over_exposure_frac > 0.5);
                assert!(m.over_exposure_q <= 2);
            }

            // 4. Blurry vs high-frequency checkerboard chip (4x4 source blocks -> 2x2 chip blocks,
            //    above the Nyquist null of the [1, 2, 1]/4 pre-smoothing kernel).
            let mut sharp = vec![0u8; (w as usize) * (h as usize) * ch];
            for y in 0..h {
                for x in 0..w {
                    let v = if ((x / 4) + (y / 4)) % 2 == 0 {
                        240u8
                    } else {
                        20u8
                    };
                    let off = ((y * w + x) as usize) * ch;
                    for c in 0..ch {
                        sharp[off + c] = v;
                    }
                }
            }
            let blurred = box_blur_3x3(&box_blur_3x3(&sharp, w, h, ch), w, h, ch);
            for mesh_opt in [None, Some(mesh.as_slice())] {
                let ms = measure_ofiq_quality(&sharp, w, h, ch, &lm5, mesh_opt, None)
                    .expect("valid sharp frame");
                let mb = measure_ofiq_quality(&blurred, w, h, ch, &lm5, mesh_opt, None)
                    .expect("valid blurred frame");
                assert_all_metrics_valid(&ms);
                assert_all_metrics_valid(&mb);
                assert!(ms.sharpness_lap_k1_mean > mb.sharpness_lap_k1_mean);
                assert!(ms.sharpness_lap_k3_mean > mb.sharpness_lap_k3_mean);
                assert!(ms.sharpness_lap_k5_mean > mb.sharpness_lap_k5_mean);
                assert!(ms.sharpness_sobel_mean > mb.sharpness_sobel_mean);
            }
        }
    }

    #[test]
    fn measure_ofiq_quality_handles_degenerate_crops_and_oob_landmarks_safely() {
        let (w, h) = (224u32, 224u32);
        let buf = vec![120u8; (w as usize) * (h as usize) * 3];
        let lm5 = synthetic_landmarks5_224();
        let mesh = synthetic_mesh_224();

        // Truncated buffer, invalid channels (0, 2, 4), zero dims, overflow.
        assert!(measure_ofiq_quality(&buf[..100], w, h, 3, &lm5, None, None).is_none());
        let buf4 = vec![120u8; (w as usize) * (h as usize) * 4];
        for bad_ch in [0usize, 2usize, 4usize] {
            assert!(measure_ofiq_quality(&buf4, w, h, bad_ch, &lm5, None, None).is_none());
        }
        assert!(measure_ofiq_quality(&buf, 0, h, 3, &lm5, None, None).is_none());
        assert!(measure_ofiq_quality(&buf, w, 0, 3, &lm5, None, None).is_none());
        assert!(measure_ofiq_quality(&buf, u32::MAX, u32::MAX, 3, &lm5, None, None).is_none());

        // Non-finite or collapsed landmarks5 -> None.
        let mut bad_lm5 = lm5;
        bad_lm5[2] = (f32::NAN, 100.0);
        assert!(measure_ofiq_quality(&buf, w, h, 3, &bad_lm5, None, None).is_none());
        let collapsed_lm5 = [(50.0, 50.0); 5];
        assert!(measure_ofiq_quality(&buf, w, h, 3, &collapsed_lm5, None, None).is_none());

        // Off-frame landmarks5 with valid geometry -> edge-clamped finite metrics.
        let oob_lm5 = lm5.map(|(x, y)| (x + 5000.0, y + 5000.0));
        let m_oob5 = measure_ofiq_quality(&buf, w, h, 3, &oob_lm5, None, None)
            .expect("edge-clamped oob landmarks5 returns clamped finite metrics");
        assert_all_metrics_valid(&m_oob5);

        // Off-frame mesh polygon vertices (area < 64 px inside 112x112) -> safe 5-pt fallback.
        let oob_mesh: Vec<(f32, f32)> = mesh
            .iter()
            .map(|&(x, y)| (x - 5000.0, y - 5000.0))
            .collect();
        let m_oob_mesh = measure_ofiq_quality(&buf, w, h, 3, &lm5, Some(&oob_mesh), None)
            .expect("oob mesh falls back to 5-pt mask");
        assert_all_metrics_valid(&m_oob_mesh);

        // Non-finite mesh vertex -> safe 5-pt fallback.
        let mut nan_mesh = mesh.clone();
        nan_mesh[10] = (f32::NAN, 10.0);
        let m_nan_mesh = measure_ofiq_quality(&buf, w, h, 3, &lm5, Some(&nan_mesh), None)
            .expect("nan mesh falls back to 5-pt mask");
        assert_all_metrics_valid(&m_nan_mesh);

        // Short mesh (< 468) -> safe 5-pt fallback.
        let m_short_mesh = measure_ofiq_quality(&buf, w, h, 3, &lm5, Some(&mesh[..100]), None)
            .expect("short mesh falls back to 5-pt mask");
        assert_all_metrics_valid(&m_short_mesh);

        // Collapsed tiny mesh inside chip (area < 64 px) -> safe 5-pt fallback.
        let tiny_mesh: Vec<(f32, f32)> = vec![(112.0, 116.0); 478];
        let m_tiny_mesh = measure_ofiq_quality(&buf, w, h, 3, &lm5, Some(&tiny_mesh), None)
            .expect("collapsed mesh falls back to 5-pt mask");
        assert_all_metrics_valid(&m_tiny_mesh);
    }

    #[test]
    fn measure_ofiq_quality_excludes_eyes_mouth_tracks_dynamic_range_and_preserves_pose() {
        let (w, h) = (224u32, 224u32);
        let lm5 = synthetic_landmarks5_224();
        let mesh = synthetic_mesh_224();

        // Paint neutral 128 face, but paint eye and inner-lip regions washed-out 252.
        // Because both 5-pt fallback and 478-pt polygon masks exclude eyes and mouth,
        // over_exposure_frac must remain 0.0 and over_exposure_q == 100.
        let mut frame = vec![128u8; (w as usize) * (h as usize)];
        for y in 0..h {
            for x in 0..w {
                let cx = x as f32 * 0.5;
                let cy = y as f32 * 0.5;
                let in_le = (cx - crate::align::ARCFACE_REF_112[0].0).abs() <= 5.0
                    && (cy - crate::align::ARCFACE_REF_112[0].1).abs() <= 2.5;
                let in_re = (cx - crate::align::ARCFACE_REF_112[1].0).abs() <= 5.0
                    && (cy - crate::align::ARCFACE_REF_112[1].1).abs() <= 2.5;
                let in_lip = (cx - 56.0).abs() <= 8.0 && (cy - 92.3).abs() <= 2.5;
                if in_le || in_re || in_lip {
                    frame[(y * w + x) as usize] = 252;
                }
            }
        }

        let dummy_pose = crate::pnp::Pose3D {
            yaw_deg: 2.0,
            pitch_deg: -1.5,
            roll_deg: 0.5,
            translation_cm: [0.0, 0.0, 50.0],
            reproj_rms_px: 0.2,
            ofiq_pose_q: crate::pnp::OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 100,
                roll_q: 100,
            },
            arcface_pose_utility: 0.99,
        };

        for mesh_opt in [None, Some(mesh.as_slice())] {
            let m = measure_ofiq_quality(&frame, w, h, 1, &lm5, mesh_opt, Some(dummy_pose))
                .expect("valid frame with excluded eye/mouth hotspots");
            assert_all_metrics_valid(&m);
            assert_eq!(m.over_exposure_frac, 0.0);
            assert_eq!(m.over_exposure_q, 100);
            assert_eq!(m.pose_3d, Some(dummy_pose));
        }

        // Dynamic range: full horizontal/vertical ramp yields higher entropy than flat frame.
        let flat = vec![128u8; (w as usize) * (h as usize)];
        let mut ramp = vec![0u8; (w as usize) * (h as usize)];
        for y in 0..h {
            for x in 0..w {
                ramp[(y * w + x) as usize] = ((x + y) * 255 / (w + h - 2)) as u8;
            }
        }
        let m_flat =
            measure_ofiq_quality(&flat, w, h, 1, &lm5, Some(&mesh), None).expect("flat frame");
        let m_ramp =
            measure_ofiq_quality(&ramp, w, h, 1, &lm5, Some(&mesh), None).expect("ramp frame");
        assert!(m_flat.dynamic_range_bits < 1e-3);
        assert_eq!(m_flat.dynamic_range_q, 0);
        assert!(m_ramp.dynamic_range_bits > 5.0);
        assert!(m_ramp.dynamic_range_q > 60);
    }
}

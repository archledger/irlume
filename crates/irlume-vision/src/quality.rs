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
}

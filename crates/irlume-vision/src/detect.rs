// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! YuNet face-detection decode: anchor-free, strides 8/16/32.
//!
//! The pure decode (priors, score, bbox/landmark recovery, NMS) lives here and
//! is unit-tested without the model. `Detector::detect` (in the `onnx` module)
//! runs the session and feeds these. YuNet input is letterboxed BGR, raw 0–255,
//! NCHW; outputs per stride are cls(1) · obj(1) → score, bbox(4), kps(10).
//!
//! The exact output layout is never asserted from tensor NAMES: because
//! score = √(cls·obj) is symmetric and `Detector::detect` groups outputs by
//! tensor shape, cls/obj order is irrelevant and a model that names its outputs
//! differently still decodes.

use crate::{Detection, Landmarks5};

pub const STRIDES: [usize; 3] = [8, 16, 32];
pub const INPUT_SIZE: usize = 640; // square letterbox; the 2023mar model's fixed input
/// Upper bound on either side of a tracked-ROI YuNet input tensor.
pub const ROI_MAX_SIDE: usize = 320;
/// Lower bound on either side of a tracked-ROI YuNet input tensor (at least two stride-32 cells).
pub const ROI_MIN_SIDE: usize = 64;
pub const SCORE_THRESHOLD: f32 = 0.6;
pub const NMS_IOU: f32 = 0.3;

/// Axis-aligned sub-frame crop rectangle in full-frame pixel coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoiRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl RoiRect {
    /// Whether this rectangle has positive area and fits completely within
    /// a `frame_w` by `frame_h` frame.
    #[inline]
    pub const fn fits_in(self, frame_w: u32, frame_h: u32) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        match (
            self.x.checked_add(self.width),
            self.y.checked_add(self.height),
        ) {
            (Some(right), Some(bottom)) => right <= frame_w && bottom <= frame_h,
            _ => false,
        }
    }
}

#[inline]
fn iou(a: &[f32; 4], b: &[f32; 4]) -> f32 {
    let x1 = a[0].max(b[0]);
    let y1 = a[1].max(b[1]);
    let x2 = a[2].min(b[2]);
    let y2 = a[3].min(b[3]);
    let inter = (x2 - x1).max(0.0) * (y2 - y1).max(0.0);
    let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
    let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
    let union = area_a + area_b - inter;
    if union <= 0.0 {
        0.0
    } else {
        inter / union
    }
}

/// Greedy non-maximum suppression; keeps highest-score boxes, drops overlaps.
pub fn nms(mut dets: Vec<Detection>, iou_thresh: f32) -> Vec<Detection> {
    dets.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut keep: Vec<Detection> = Vec::new();
    'outer: for d in dets {
        for k in &keep {
            if iou(&d.bbox, &k.bbox) > iou_thresh {
                continue 'outer;
            }
        }
        keep.push(d);
    }
    keep
}

/// Decode one stride's raw outputs into detections (in letterboxed-input coords).
///
/// `cls`/`obj` are length N (= feat_w·feat_h), `bbox` is N·4, `kps` is N·10.
/// Position idx maps to grid (row = idx/feat_w, col = idx%feat_w).
pub fn decode_stride(
    cls: &[f32],
    obj: &[f32],
    bbox: &[f32],
    kps: &[f32],
    stride: usize,
    feat_w: usize,
    score_thresh: f32,
) -> Vec<Detection> {
    let s = stride as f32;
    let mut out = Vec::new();
    for idx in 0..cls.len() {
        let score = (cls[idx].clamp(0.0, 1.0) * obj[idx].clamp(0.0, 1.0)).sqrt();
        // A NaN score (from a NaN model logit) would pass `< thresh` (false for
        // NaN) and then rank highest under `total_cmp`, hiding the real face and
        // forcing a false-reject. Drop non-finite scores outright.
        if !score.is_finite() || score < score_thresh {
            continue;
        }
        let (r, c) = ((idx / feat_w) as f32, (idx % feat_w) as f32);
        let cx = (c + bbox[idx * 4]) * s;
        let cy = (r + bbox[idx * 4 + 1]) * s;
        let w = bbox[idx * 4 + 2].exp() * s;
        let h = bbox[idx * 4 + 3].exp() * s;
        let (x1, y1) = (cx - w / 2.0, cy - h / 2.0);
        let mut lm: Landmarks5 = [(0.0, 0.0); 5];
        for (k, slot) in lm.iter_mut().enumerate() {
            *slot = (
                (c + kps[idx * 10 + 2 * k]) * s,
                (r + kps[idx * 10 + 2 * k + 1]) * s,
            );
        }
        out.push(Detection {
            bbox: [x1, y1, x1 + w, y1 + h],
            score,
            landmarks: lm,
        });
    }
    out
}

/// Letterbox scale to map a `w`×`h` frame into the square `INPUT_SIZE` input.
/// Pads at the bottom/right (offset 0,0), so back-mapping is a plain divide.
#[inline]
pub fn letterbox_scale(w: u32, h: u32) -> f32 {
    (INPUT_SIZE as f32 / w as f32).min(INPUT_SIZE as f32 / h as f32)
}

/// Map a detection from letterboxed-input coords back to original-frame coords.
pub fn unletterbox(det: &mut Detection, scale: f32) {
    let inv = 1.0 / scale;
    for v in det.bbox.iter_mut() {
        *v *= inv;
    }
    for p in det.landmarks.iter_mut() {
        p.0 *= inv;
        p.1 *= inv;
    }
}

/// Map a detection from ROI letterboxed-input coordinates back to full-frame
/// pixel coordinates by unscaling and adding `(offset_x, offset_y)`.
pub fn unletterbox_with_offset(det: &mut Detection, scale: f32, offset_x: f32, offset_y: f32) {
    let inv = 1.0 / scale;
    det.bbox[0] = det.bbox[0] * inv + offset_x;
    det.bbox[1] = det.bbox[1] * inv + offset_y;
    det.bbox[2] = det.bbox[2] * inv + offset_x;
    det.bbox[3] = det.bbox[3] * inv + offset_y;
    for p in &mut det.landmarks {
        p.0 = p.0 * inv + offset_x;
        p.1 = p.1 * inv + offset_y;
    }
}

/// Round `v` up to the nearest multiple of 32 (YuNet's largest stride).
///
/// Saturates at the largest `usize` multiple of 32 if `v` is near `usize::MAX`.
#[inline]
pub const fn round_up_32(v: usize) -> usize {
    (v.saturating_add(31) / 32) * 32
}

/// Expand `prior_bbox` (`[x1, y1, x2, y2]`) by 2.0x around its center and clamp
/// inside a `frame_w` by `frame_h` frame.
///
/// Returns `None` if the frame is empty or `prior_bbox` has non-finite
/// coordinates, non-positive area, or no overlap with the frame.
pub fn compute_tracked_roi(prior_bbox: [f32; 4], frame_w: u32, frame_h: u32) -> Option<RoiRect> {
    if frame_w == 0 || frame_h == 0 {
        return None;
    }
    let fw = f64::from(frame_w);
    let fh = f64::from(frame_h);
    let (x1, y1, x2, y2) = (
        f64::from(prior_bbox[0]),
        f64::from(prior_bbox[1]),
        f64::from(prior_bbox[2]),
        f64::from(prior_bbox[3]),
    );
    if !x1.is_finite() || !y1.is_finite() || !x2.is_finite() || !y2.is_finite() {
        return None;
    }
    let bw = x2 - x1;
    let bh = y2 - y1;
    if bw <= 0.0 || bh <= 0.0 || x2 <= 0.0 || y2 <= 0.0 || x1 >= fw || y1 >= fh {
        return None;
    }
    let rx0 = (x1 - bw * 0.5).floor().clamp(0.0, f64::from(frame_w - 1)) as u32;
    let ry0 = (y1 - bh * 0.5).floor().clamp(0.0, f64::from(frame_h - 1)) as u32;
    let rx1 = (x2 + bw * 0.5).ceil().clamp(f64::from(rx0 + 1), fw) as u32;
    let ry1 = (y2 + bh * 0.5).ceil().clamp(f64::from(ry0 + 1), fh) as u32;
    let width = rx1.saturating_sub(rx0);
    let height = ry1.saturating_sub(ry0);
    if width == 0 || height == 0 {
        return None;
    }
    Some(RoiRect {
        x: rx0,
        y: ry0,
        width,
        height,
    })
}

/// Compute `(scale, tensor_w, tensor_h)` for running dynamic-shape YuNet on `roi`.
///
/// Returns `None` if `roi` has zero width or height or would truncate to zero
/// sampled pixels along either axis after scaling. Otherwise `scale` lies in
/// `(0.0, 1.0]` and `tensor_w` / `tensor_h` are multiples of 32 in
/// `[ROI_MIN_SIDE, ROI_MAX_SIDE]`.
pub fn roi_letterbox_dims(roi: RoiRect) -> Option<(f32, usize, usize)> {
    if roi.width == 0 || roi.height == 0 {
        return None;
    }
    let max_side = roi.width.max(roi.height) as f32;
    let scale = (ROI_MAX_SIDE as f32 / max_side).min(1.0);
    if !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    let raw_sw = (roi.width as f32 * scale) as usize;
    let raw_sh = (roi.height as f32 * scale) as usize;
    if raw_sw == 0 || raw_sh == 0 {
        return None;
    }
    let sw = raw_sw.min(ROI_MAX_SIDE);
    let sh = raw_sh.min(ROI_MAX_SIDE);
    let tw = round_up_32(sw).max(ROI_MIN_SIDE);
    let th = round_up_32(sh).max(ROI_MIN_SIDE);
    debug_assert!(sw <= tw && sh <= th);
    Some((scale, tw, th))
}

/// Whether `bbox` (in full-frame coordinates) comes within `margin` pixels of
/// an interior edge of `roi`.
///
/// Edges of `roi` that coincide with the outer frame boundary (`roi.x == 0`,
/// `roi.y == 0`, `roi.x + roi.width >= frame_w`, `roi.y + roi.height >= frame_h`)
/// are not interior edges and do not trigger. Non-finite inputs, negative
/// `margin`, inverted `bbox`, or an invalid/out-of-bounds `roi` fail safe by
/// returning `true`.
pub fn touches_interior_crop_edge(
    bbox: [f32; 4],
    roi: RoiRect,
    frame_w: u32,
    frame_h: u32,
    margin: f32,
) -> bool {
    if !margin.is_finite()
        || margin < 0.0
        || bbox.iter().any(|v| !v.is_finite())
        || bbox[2] <= bbox[0]
        || bbox[3] <= bbox[1]
        || !roi.fits_in(frame_w, frame_h)
    {
        return true;
    }
    let roi_right = roi.x.saturating_add(roi.width);
    let roi_bottom = roi.y.saturating_add(roi.height);
    let touches_left = roi.x > 0 && bbox[0] <= roi.x as f32 + margin;
    let touches_top = roi.y > 0 && bbox[1] <= roi.y as f32 + margin;
    let touches_right = roi_right < frame_w && bbox[2] >= roi_right as f32 - margin;
    let touches_bottom = roi_bottom < frame_h && bbox[3] >= roi_bottom as f32 - margin;
    touches_left || touches_top || touches_right || touches_bottom
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(b: [f32; 4], s: f32) -> Detection {
        Detection {
            bbox: b,
            score: s,
            landmarks: [(0.0, 0.0); 5],
        }
    }

    #[test]
    fn iou_basic() {
        let a = [0.0, 0.0, 2.0, 2.0];
        let b = [1.0, 1.0, 3.0, 3.0];
        assert!((iou(&a, &b) - (1.0 / 7.0)).abs() < 1e-5); // inter 1, union 7
        assert_eq!(iou(&a, &[10.0, 10.0, 11.0, 11.0]), 0.0);
    }

    #[test]
    fn nms_suppresses_overlap_keeps_distinct() {
        let dets = vec![
            det([0.0, 0.0, 2.0, 2.0], 0.9),
            det([0.1, 0.1, 2.1, 2.1], 0.8), // overlaps the first -> dropped
            det([10.0, 10.0, 12.0, 12.0], 0.7), // distinct -> kept
        ];
        let keep = nms(dets, 0.3);
        assert_eq!(keep.len(), 2);
        assert!((keep[0].score - 0.9).abs() < 1e-6);
    }

    #[test]
    fn decode_one_cell() {
        // Single 1x1 feature map at stride 8; all deltas 0.
        // center = (col+0)*8 = 0 ; w = exp(0)*8 = 8 ; x1 = 0 - 4 = -4.
        let cls = [1.0f32];
        let obj = [1.0f32];
        let bbox = [0.0f32, 0.0, 0.0, 0.0];
        let kps = [0.0f32; 10];
        let d = decode_stride(&cls, &obj, &bbox, &kps, 8, 1, 0.5);
        assert_eq!(d.len(), 1);
        assert!((d[0].bbox[0] - (-4.0)).abs() < 1e-4);
        assert!((d[0].bbox[2] - 4.0).abs() < 1e-4);
        assert!((d[0].score - 1.0).abs() < 1e-6);
    }

    #[test]
    fn decode_respects_threshold() {
        let cls = [0.5f32, 0.9];
        let obj = [0.5f32, 0.9];
        let bbox = [0.0; 8];
        let kps = [0.0; 20];
        // scores: sqrt(.25)=.5 and sqrt(.81)=.9 ; threshold .6 keeps only the 2nd
        let d = decode_stride(&cls, &obj, &bbox, &kps, 8, 2, 0.6);
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn unletterbox_roundtrip() {
        let scale = letterbox_scale(1280, 960); // 640/1280 = 0.5
        assert!((scale - 0.5).abs() < 1e-6);
        let mut d = det([10.0, 20.0, 30.0, 40.0], 0.9);
        d.landmarks[0] = (15.0, 25.0);
        unletterbox(&mut d, scale);
        assert!((d.bbox[0] - 20.0).abs() < 1e-4); // 10 / 0.5
        assert!((d.landmarks[0].0 - 30.0).abs() < 1e-4);
    }

    #[test]
    fn round_up_32_handles_zero_multiples_odd_and_large_values() {
        assert_eq!(round_up_32(0), 0);
        assert_eq!(round_up_32(1), 32);
        assert_eq!(round_up_32(31), 32);
        assert_eq!(round_up_32(32), 32);
        assert_eq!(round_up_32(33), 64);
        assert_eq!(round_up_32(64), 64);
        assert_eq!(round_up_32(65), 96);
        assert_eq!(round_up_32(200), 224);
        assert_eq!(round_up_32(240), 256);
        assert_eq!(round_up_32(319), 320);
        assert_eq!(round_up_32(320), 320);
        assert_eq!(round_up_32(usize::MAX) % 32, 0);
    }

    #[test]
    fn compute_tracked_roi_expands_2x_and_clamps_to_frame() {
        // Centered 200x200 box -> 2x expansion is 400x400 centered at (320, 240).
        assert_eq!(
            compute_tracked_roi([220.0, 140.0, 420.0, 340.0], 640, 480),
            Some(RoiRect {
                x: 120,
                y: 40,
                width: 400,
                height: 400,
            })
        );
        // Near top-left corner clamps to 0 while keeping ceil on far edge.
        assert_eq!(
            compute_tracked_roi([10.2, 5.8, 90.4, 85.2], 640, 480),
            Some(RoiRect {
                x: 0,
                y: 0,
                width: 131,
                height: 125,
            })
        );
        // Near bottom-right corner clamps cleanly inside frame bounds.
        let br = compute_tracked_roi([550.0, 400.0, 635.0, 475.0], 640, 480).expect("clamped roi");
        assert!(br.x + br.width <= 640);
        assert!(br.y + br.height <= 480);
        assert_eq!(br.x + br.width, 640);
        assert_eq!(br.y + br.height, 480);

        // Tiny sub-pixel box produces a valid positive ROI inside the frame.
        let tiny = compute_tracked_roi([100.3, 100.7, 100.6, 100.9], 640, 480).expect("tiny roi");
        assert!(tiny.width >= 1 && tiny.height >= 1);
        assert!(tiny.x + tiny.width <= 640 && tiny.y + tiny.height <= 480);

        // Huge box wider than frame clamps to full frame.
        assert_eq!(
            compute_tracked_roi([-100.0, -50.0, 800.0, 600.0], 640, 480),
            Some(RoiRect {
                x: 0,
                y: 0,
                width: 640,
                height: 480,
            })
        );

        // Partially overlapping bottom-right sliver stays inside bounds without panic.
        let sliver =
            compute_tracked_roi([639.2, 479.2, 660.0, 500.0], 640, 480).expect("sliver roi");
        assert!(sliver.width >= 1 && sliver.height >= 1);
        assert!(sliver.x + sliver.width <= 640 && sliver.y + sliver.height <= 480);

        // Large u32 dimensions beyond f32 exact integer range must not panic in clamp.
        let huge_frame =
            compute_tracked_roi([19_999_990.0, 10.0, 20_000_000.0, 20.0], 20_000_000, 100)
                .expect("large frame roi");
        assert!(huge_frame.x + huge_frame.width <= 20_000_000);
        assert!(huge_frame.width >= 1 && huge_frame.height >= 1);
    }

    #[test]
    fn compute_tracked_roi_rejects_degenerate_nan_inverted_and_out_of_frame_boxes() {
        assert_eq!(
            compute_tracked_roi([100.0, 100.0, 200.0, 200.0], 0, 480),
            None
        );
        assert_eq!(
            compute_tracked_roi([100.0, 100.0, 200.0, 200.0], 640, 0),
            None
        );
        for bad in [
            [f32::NAN, 100.0, 200.0, 200.0],
            [100.0, f32::NAN, 200.0, 200.0],
            [100.0, 100.0, f32::INFINITY, 200.0],
            [100.0, 100.0, 200.0, f32::NEG_INFINITY],
            // Inverted / zero area
            [200.0, 100.0, 200.0, 200.0],
            [210.0, 100.0, 200.0, 200.0],
            [100.0, 200.0, 200.0, 200.0],
            [100.0, 210.0, 200.0, 200.0],
            // Completely outside frame
            [640.0, 100.0, 700.0, 200.0],
            [700.0, 100.0, 800.0, 200.0],
            [-100.0, 100.0, 0.0, 200.0],
            [100.0, 480.0, 200.0, 520.0],
            [100.0, -50.0, 200.0, 0.0],
        ] {
            assert_eq!(
                compute_tracked_roi(bad, 640, 480),
                None,
                "box {bad:?} must return None"
            );
        }
    }

    #[test]
    fn roi_letterbox_dims_enforces_multiples_of_32_min_64_and_max_320() {
        assert_eq!(
            roi_letterbox_dims(RoiRect {
                x: 0,
                y: 0,
                width: 0,
                height: 100,
            }),
            None
        );
        assert_eq!(
            roi_letterbox_dims(RoiRect {
                x: 0,
                y: 0,
                width: 100,
                height: 0,
            }),
            None
        );
        // Tiny ROI floors at ROI_MIN_SIDE (64x64) with scale 1.0.
        let (scale, tw, th) = roi_letterbox_dims(RoiRect {
            x: 10,
            y: 10,
            width: 13,
            height: 7,
        })
        .expect("tiny roi dims");
        assert!((scale - 1.0).abs() < 1e-6);
        assert_eq!((tw, th), (ROI_MIN_SIDE, ROI_MIN_SIDE));

        // Mid non-multiple-of-32 ROI preserves scale 1.0 and rounds up to 32.
        let (scale, tw, th) = roi_letterbox_dims(RoiRect {
            x: 10,
            y: 10,
            width: 201,
            height: 155,
        })
        .expect("mid roi dims");
        assert!((scale - 1.0).abs() < 1e-6);
        assert_eq!((tw, th), (224, 160));

        // Regression: 480x384 has scale = 320/480 = 0.6666667f32, where
        // 384 * scale = 256.00003f32; truncating sw/sh first avoids a 1-ULP
        // ceil() overshoot into an extra 32-row band (256 instead of 288).
        let (scale_480x384, tw_480x384, th_480x384) = roi_letterbox_dims(RoiRect {
            x: 80,
            y: 48,
            width: 480,
            height: 384,
        })
        .expect("480x384 roi dims");
        assert!((scale_480x384 - (320.0 / 480.0)).abs() < 1e-6);
        assert_eq!((tw_480x384, th_480x384), (320, 256));

        // Extreme-aspect 1px sliver whose scaled width truncates to 0 returns None.
        assert_eq!(
            roi_letterbox_dims(RoiRect {
                x: 639,
                y: 0,
                width: 1,
                height: 480,
            }),
            None
        );

        // Oversized ROIs scale down to <= ROI_MAX_SIDE (320) without float overshoot.
        for w in [
            1u32, 31, 33, 63, 65, 199, 319, 320, 321, 331, 337, 480, 491, 513, 640, 641, 1280,
        ] {
            for h in [1u32, 37, 64, 199, 320, 360, 377, 480, 720] {
                let roi = RoiRect {
                    x: 0,
                    y: 0,
                    width: w,
                    height: h,
                };
                let max_s = w.max(h) as f32;
                let s_expected = (ROI_MAX_SIDE as f32 / max_s).min(1.0);
                if (w as f32 * s_expected) as usize == 0 || (h as f32 * s_expected) as usize == 0 {
                    assert_eq!(roi_letterbox_dims(roi), None, "{w}x{h} sliver -> None");
                    continue;
                }
                let (s, tw, th) = roi_letterbox_dims(roi).expect("valid dims");
                assert!(s.is_finite() && s > 0.0 && s <= 1.0, "{w}x{h} -> s={s}");
                assert_eq!(tw % 32, 0, "{w}x{h} -> tw={tw}");
                assert_eq!(th % 32, 0, "{w}x{h} -> th={th}");
                assert!(
                    (ROI_MIN_SIDE..=ROI_MAX_SIDE).contains(&tw),
                    "{w}x{h} -> tw={tw}"
                );
                assert!(
                    (ROI_MIN_SIDE..=ROI_MAX_SIDE).contains(&th),
                    "{w}x{h} -> th={th}"
                );
            }
        }
    }

    #[test]
    fn touches_interior_crop_edge_distinguishes_interior_edges_from_outer_frame_borders() {
        let interior = RoiRect {
            x: 100,
            y: 80,
            width: 200,
            height: 200,
        };
        // Centered well inside ROI -> false.
        assert!(!touches_interior_crop_edge(
            [140.0, 120.0, 260.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        // Each of the 4 interior edges triggers at <= margin and clears beyond margin.
        assert!(touches_interior_crop_edge(
            [108.0, 120.0, 220.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(!touches_interior_crop_edge(
            [108.1, 120.0, 220.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(touches_interior_crop_edge(
            [180.0, 120.0, 292.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(!touches_interior_crop_edge(
            [180.0, 120.0, 291.9, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(touches_interior_crop_edge(
            [140.0, 88.0, 260.0, 200.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(!touches_interior_crop_edge(
            [140.0, 88.1, 260.0, 200.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(touches_interior_crop_edge(
            [140.0, 160.0, 260.0, 272.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(!touches_interior_crop_edge(
            [140.0, 160.0, 260.0, 271.9],
            interior,
            640,
            480,
            8.0
        ));

        // Top-left ROI anchored on true outer frame border: outer edges must NOT trigger.
        let top_left = RoiRect {
            x: 0,
            y: 0,
            width: 200,
            height: 200,
        };
        assert!(!touches_interior_crop_edge(
            [0.0, 0.0, 120.0, 120.0],
            top_left,
            640,
            480,
            8.0
        ));
        // But touching its interior right edge DOES trigger.
        assert!(touches_interior_crop_edge(
            [10.0, 10.0, 193.0, 120.0],
            top_left,
            640,
            480,
            8.0
        ));

        // Bottom-right ROI anchored on true outer frame border: outer edges must NOT trigger.
        let bottom_right = RoiRect {
            x: 440,
            y: 280,
            width: 200,
            height: 200,
        };
        assert!(!touches_interior_crop_edge(
            [500.0, 340.0, 640.0, 480.0],
            bottom_right,
            640,
            480,
            8.0
        ));
        // But touching its interior left edge DOES trigger.
        assert!(touches_interior_crop_edge(
            [445.0, 340.0, 560.0, 460.0],
            bottom_right,
            640,
            480,
            8.0
        ));

        // Non-finite coordinates, inverted bbox, invalid ROI, or negative margin fail safe (return true).
        assert!(touches_interior_crop_edge(
            [f32::NAN, 120.0, 260.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(touches_interior_crop_edge(
            [140.0, 120.0, 260.0, 240.0],
            interior,
            640,
            480,
            -1.0
        ));
        assert!(touches_interior_crop_edge(
            [260.0, 120.0, 140.0, 240.0],
            interior,
            640,
            480,
            8.0
        ));
        assert!(touches_interior_crop_edge(
            [140.0, 120.0, 260.0, 240.0],
            RoiRect {
                x: 500,
                y: 80,
                width: 200,
                height: 200,
            },
            640,
            480,
            8.0
        ));
    }

    #[test]
    fn unletterbox_with_offset_maps_roi_coords_back_to_full_frame() {
        let mut d = det([16.0, 24.0, 96.0, 104.0], 0.92);
        d.landmarks = [
            (40.0, 56.0),
            (72.0, 56.0),
            (56.0, 72.0),
            (44.0, 88.0),
            (68.0, 88.0),
        ];
        unletterbox_with_offset(&mut d, 0.8, 120.0, 40.0);
        assert!((d.bbox[0] - 140.0).abs() < 1e-4);
        assert!((d.bbox[1] - 70.0).abs() < 1e-4);
        assert!((d.bbox[2] - 240.0).abs() < 1e-4);
        assert!((d.bbox[3] - 170.0).abs() < 1e-4);
        assert!((d.landmarks[0].0 - 170.0).abs() < 1e-4);
        assert!((d.landmarks[0].1 - 110.0).abs() < 1e-4);
        assert!((d.landmarks[4].0 - 205.0).abs() < 1e-4);
        assert!((d.landmarks[4].1 - 150.0).abs() < 1e-4);
    }

    #[test]
    fn decode_stride_plus_unletterbox_with_offset_maps_nonsquare_grid_to_full_frame() {
        // Non-square ROI: 480x384 at offset (112, 64) -> scale = 2/3, tw = 320, th = 256.
        // At stride 16: feat_w = 20, feat_h = 16 (feat_w != feat_h), 320 cells total.
        let roi = RoiRect {
            x: 112,
            y: 64,
            width: 480,
            height: 384,
        };
        let (scale, tw, th) = roi_letterbox_dims(roi).expect("roi dims");
        assert_eq!((tw, th), (320, 256));

        let stride = 16usize;
        let feat_w = tw / stride; // 20
        let feat_h = th / stride; // 16
        assert_ne!(feat_w, feat_h);
        let n_cells = feat_w * feat_h;

        let mut cls = vec![0.0f32; n_cells];
        let mut obj = vec![0.0f32; n_cells];
        let mut bbox = vec![0.0f32; n_cells * 4];
        let mut kps = vec![0.0f32; n_cells * 10];

        // Activate cell (row = 7, col = 11) so row > 0 and row != col.
        let row = 7usize;
        let col = 11usize;
        let idx = row * feat_w + col;
        cls[idx] = 0.81;
        obj[idx] = 1.0;
        // Letterbox-space: cx = (11 + 0.25)*16 = 180, cy = (7 - 0.5)*16 = 104,
        // w = exp(0)*16 = 16 -> [172, 188], h = exp(0)*16 = 16 -> [96, 112].
        bbox[idx * 4..idx * 4 + 4].copy_from_slice(&[0.25, -0.5, 0.0, 0.0]);
        let kp_deltas: [(f32, f32); 5] = [
            (-0.25, -0.75),  // left eye  -> (172, 100)
            (0.75, -0.75),   // right eye -> (188, 100)
            (0.25, -0.5),    // nose      -> (180, 104)
            (-0.125, -0.25), // left mouth  -> (174, 108)
            (0.625, -0.25),  // right mouth -> (186, 108)
        ];
        for (k, &(dx, dy)) in kp_deltas.iter().enumerate() {
            kps[idx * 10 + 2 * k] = dx;
            kps[idx * 10 + 2 * k + 1] = dy;
        }

        let mut dets = decode_stride(&cls, &obj, &bbox, &kps, stride, feat_w, SCORE_THRESHOLD);
        assert_eq!(dets.len(), 1);
        assert!((dets[0].score - 0.9).abs() < 1e-6);

        unletterbox_with_offset(&mut dets[0], scale, roi.x as f32, roi.y as f32);

        // Full-frame = letterbox / (2/3) + (112, 64) = letterbox * 1.5 + (112, 64).
        let expected_bbox = [
            172.0 * 1.5 + 112.0, // 370.0
            96.0 * 1.5 + 64.0,   // 208.0
            188.0 * 1.5 + 112.0, // 394.0
            112.0 * 1.5 + 64.0,  // 232.0
        ];
        for (got, want) in dets[0].bbox.iter().zip(expected_bbox) {
            assert!((got - want).abs() < 1e-3, "bbox got={got} want={want}");
        }
        let expected_lm: [(f32, f32); 5] = [
            (172.0 * 1.5 + 112.0, 100.0 * 1.5 + 64.0),
            (188.0 * 1.5 + 112.0, 100.0 * 1.5 + 64.0),
            (180.0 * 1.5 + 112.0, 104.0 * 1.5 + 64.0),
            (174.0 * 1.5 + 112.0, 108.0 * 1.5 + 64.0),
            (186.0 * 1.5 + 112.0, 108.0 * 1.5 + 64.0),
        ];
        for (k, (&got, &want)) in dets[0].landmarks.iter().zip(expected_lm.iter()).enumerate() {
            assert!(
                (got.0 - want.0).abs() < 1e-3 && (got.1 - want.1).abs() < 1e-3,
                "landmark {k}: got={got:?} want={want:?}"
            );
        }
    }
}

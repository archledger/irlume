// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Rail-independent, eye-masked 5-pixel radius-2 flat-cross saturation shadow
//! telemetry for raw pre-decode IR frames.
//!
//! Unlike fixed-rail threshold clipping (`pixel >= white_level`), the radius-2
//! flat-cross test (`p == left2 == right2 == up2 == down2`) detects plateau
//! clipping regardless of where a sensor or ISP sets its white rail (`235`,
//! `252`, `255`, 10-bit `1023`, 12-bit `4095`, or 16-bit `65535`), while
//! excluding an expanded eye union box (`eyeUnionBox`) so eyeglass and corneal
//! specular reflections do not trip false washout alerts.
//!
//! Strictly shadow telemetry: never alters `clipping_white_level`,
//! `ir_ceiling_known`, or PAD/exposure grant gates (`#358` / ADR-0031).

use crate::sensor_mount::SensorRotation;
use std::sync::atomic::{AtomicU64, Ordering};

/// Empirically measured `GREY8` ISP hard-clip rail for Logitech BRIO
/// (`046d:085e`), whose unsubtracted wire bytes cap at `250..=251` despite
/// advertising `V4L2_QUANTIZATION_DEFAULT` ("maps to Full Range").
pub const LOGITECH_BRIO_GREY8_ISP_RAIL: u8 = 250;

fn is_logitech_brio_vid_pid(vid_pid: &str) -> bool {
    let Some((vid_hex, pid_hex)) = vid_pid.trim().split_once(':') else {
        return false;
    };
    u16::from_str_radix(vid_hex, 16).ok() == Some(0x046d)
        && u16::from_str_radix(pid_hex, 16).ok() == Some(0x085e)
}

/// Resolve the effective `GREY8` hardware ISP clipping rail for a known USB
/// `vid:pid` device without altering `clipping_white_level` or
/// production `#358` / ADR-0031 exposure gates.
///
/// - Returns `None` whenever `declared_white_level` is `None` (never fabricates
///   a ceiling for unknown-rail formats such as `Grey16`, `Nv12Luma`,
///   `YuyvLuma`, or `MjpgLuma`).
/// - For Logitech BRIO (`046d:085e`) in [`RawIrPixelFormat::Grey8`], caps a
///   declared ceiling above [`LOGITECH_BRIO_GREY8_ISP_RAIL`] (`250`) to `250`
///   while preserving lower explicit ceilings such as limited-range `235`.
/// - For all other devices or wire formats, returns `declared_white_level`
///   unchanged.
#[must_use]
pub fn effective_isp_white_level_for_device(
    vid_pid: &str,
    pixel: RawIrPixelFormat,
    declared_white_level: Option<u8>,
) -> Option<u8> {
    let declared = declared_white_level?;
    if pixel == RawIrPixelFormat::Grey8 && is_logitech_brio_vid_pid(vid_pid) {
        return Some(declared.min(LOGITECH_BRIO_GREY8_ISP_RAIL));
    }
    Some(declared)
}

/// Wire pixel layout of a raw pre-decode IR frame snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawIrPixelFormat {
    /// 8-bit single-plane grey (`GREY` / `Y8` / `Y800`).
    Grey8,
    /// 16-bit little-endian grey (`Y16` / `Y10` / `Y12`), preserving full
    /// pre-shift ADC precision.
    Grey16,
    /// Leading 8-bit luma plane of an `NV12` buffer.
    Nv12Luma,
    /// Even-byte 8-bit luma channel of a packed `YUYV` buffer.
    YuyvLuma,
    /// Compressed `MJPG` buffer (flat-cross plateau analysis returns `None`
    /// because 8x8 DCT quantization breaks exact pixel equality).
    MjpgLuma,
}

impl From<crate::IrPixel> for RawIrPixelFormat {
    fn from(pixel: crate::IrPixel) -> Self {
        match pixel {
            crate::IrPixel::Grey8 => Self::Grey8,
            crate::IrPixel::Grey16 => Self::Grey16,
            crate::IrPixel::Nv12Luma => Self::Nv12Luma,
            crate::IrPixel::YuyvLuma => Self::YuyvLuma,
            crate::IrPixel::MjpgLuma => Self::MjpgLuma,
        }
    }
}

/// Raw pre-decode bytes of the selected IR gate frame (`best_i`), kept strictly
/// unsubtracted (`#238`) for rail-independent flat-cross saturation telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawIrFrameSnapshot {
    /// Raw buffer bytes covering at least the active luma plane.
    pub payload: Vec<u8>,
    /// Wire pixel layout of `payload`.
    pub pixel: RawIrPixelFormat,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Row stride in bytes (`bytesperline`).
    pub stride_bytes: usize,
}

/// Shadow telemetry produced by [`evaluate_flat_cross_saturation`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlatCrossSaturation {
    /// Fraction of evaluated eye-masked tight-face pixels forming a bright
    /// radius-2 flat-cross plateau (`0.0..=1.0`).
    pub tight_bright_frac: f32,
    /// Fraction of evaluated eye-masked tight-face pixels forming a dark
    /// radius-2 flat-cross plateau (`p <= 0.25 * avg_face_luma`, `0.0..=1.0`).
    /// Exposed as an independent diagnostic metric; does not gate
    /// `tight_washout_flagged`.
    pub tight_dark_frac: f32,
    /// Fraction of evaluated eye-masked extended-ring pixels (inside
    /// `extended_rect` outside `tight_face`) forming a bright radius-2
    /// flat-cross plateau (`0.0..=1.0`).
    pub extended_bright_frac: f32,
    /// Whether the dynamic area-ratio bright face washout threshold tripped
    /// (`tight_bright_flat > extended_area * tight_ratio / 100.0`).
    pub tight_washout_flagged: bool,
    /// Whether the dynamic area-ratio extended-area backlight threshold tripped.
    pub extended_backlight_flagged: bool,
    /// Evaluated pixel count inside the eye-masked tight face region.
    pub tight_samples: u32,
    /// Evaluated pixel count inside the eye-masked extended ring outside the
    /// tight face region.
    pub extended_ring_samples: u32,
}

/// Coarse, share-safe process-wide shadow telemetry counters (no coordinates or
/// biometric data).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlatCrossShadowCounts {
    /// Total IR detections evaluated by the shadow detector.
    pub evaluated: u64,
    /// Count of evaluated frames where `tight_washout_flagged` was `true`.
    pub tight_washout_flagged: u64,
    /// Count of evaluated frames where `extended_backlight_flagged` was `true`.
    pub extended_backlight_flagged: u64,
}

static SHADOW_EVALUATED: AtomicU64 = AtomicU64::new(0);
static SHADOW_TIGHT_WASHOUT: AtomicU64 = AtomicU64::new(0);
static SHADOW_EXTENDED_BACKLIGHT: AtomicU64 = AtomicU64::new(0);

/// Record one evaluated [`FlatCrossSaturation`] reading into the share-safe
/// process-wide shadow counters.
pub fn record_shadow_telemetry(reading: &FlatCrossSaturation) {
    SHADOW_EVALUATED.fetch_add(1, Ordering::Relaxed);
    if reading.tight_washout_flagged {
        SHADOW_TIGHT_WASHOUT.fetch_add(1, Ordering::Relaxed);
    }
    if reading.extended_backlight_flagged {
        SHADOW_EXTENDED_BACKLIGHT.fetch_add(1, Ordering::Relaxed);
    }
}

/// Snapshot the process-wide share-safe shadow telemetry counters.
#[must_use]
pub fn shadow_telemetry_counts() -> FlatCrossShadowCounts {
    FlatCrossShadowCounts {
        evaluated: SHADOW_EVALUATED.load(Ordering::Relaxed),
        tight_washout_flagged: SHADOW_TIGHT_WASHOUT.load(Ordering::Relaxed),
        extended_backlight_flagged: SHADOW_EXTENDED_BACKLIGHT.load(Ordering::Relaxed),
    }
}

/// Minimum bytes required per row for `pixel` at `width`, or `None` for
/// compressed formats (`MjpgLuma`) or arithmetic overflow.
#[must_use]
pub(crate) fn min_row_bytes(pixel: RawIrPixelFormat, width: u32) -> Option<usize> {
    let w = usize::try_from(width).ok()?;
    match pixel {
        RawIrPixelFormat::Grey8 | RawIrPixelFormat::Nv12Luma => Some(w),
        RawIrPixelFormat::Grey16 | RawIrPixelFormat::YuyvLuma => w.checked_mul(2),
        RawIrPixelFormat::MjpgLuma => None,
    }
}

/// Minimum total payload bytes needed to cover every `(x, y)` sample in a
/// `width x height` frame with row stride `stride_bytes`.
#[must_use]
pub(crate) fn min_plane_bytes(
    pixel: RawIrPixelFormat,
    width: u32,
    height: u32,
    stride_bytes: usize,
) -> Option<usize> {
    let min_row = min_row_bytes(pixel, width)?;
    let h = usize::try_from(height).ok()?;
    if h == 0 || stride_bytes < min_row {
        return None;
    }
    (h - 1).checked_mul(stride_bytes)?.checked_add(min_row)
}

#[inline]
fn sample_at(
    payload: &[u8],
    pixel: RawIrPixelFormat,
    stride_bytes: usize,
    x: usize,
    y: usize,
) -> u16 {
    let row = y * stride_bytes;
    match pixel {
        RawIrPixelFormat::Grey8 | RawIrPixelFormat::Nv12Luma => u16::from(payload[row + x]),
        RawIrPixelFormat::YuyvLuma => u16::from(payload[row + 2 * x]),
        RawIrPixelFormat::Grey16 => {
            let off = row + 2 * x;
            u16::from_le_bytes([payload[off], payload[off + 1]])
        }
        RawIrPixelFormat::MjpgLuma => 0,
    }
}

/// Evaluate rail-independent, eye-masked 5-pixel radius-2 flat-cross
/// saturation over a raw pre-decode IR frame snapshot.
///
/// `face_bbox` is `[x0, y0, x1, y1]` and `landmarks` is
/// `[left_eye, right_eye, nose, mouth_left, mouth_right]`, both in pixel
/// coordinates matching `snapshot.width x snapshot.height`.
///
/// Returns `None` when `snapshot.pixel == RawIrPixelFormat::MjpgLuma`, the
/// buffer/stride is invalid or smaller than `5x5`, coordinates are non-finite,
/// inter-ocular distance is `< 8.0 px`, or zero valid tight-face pixels remain
/// after eye-box exclusion and `[2..w-2, 2..h-2]` radius-2 clamping.
#[must_use]
pub fn evaluate_flat_cross_saturation(
    snapshot: &RawIrFrameSnapshot,
    face_bbox: &[f32; 4],
    landmarks: &[[f32; 2]; 5],
) -> Option<FlatCrossSaturation> {
    evaluate_oriented_flat_cross_saturation(snapshot, face_bbox, landmarks, SensorRotation::Deg0)
}

/// Evaluate upright face and eye masks against the original sensor payload and stride.
#[must_use]
pub fn evaluate_oriented_flat_cross_saturation(
    snapshot: &RawIrFrameSnapshot,
    face_bbox: &[f32; 4],
    landmarks: &[[f32; 2]; 5],
    rotation: SensorRotation,
) -> Option<FlatCrossSaturation> {
    if snapshot.pixel == RawIrPixelFormat::MjpgLuma || snapshot.width < 5 || snapshot.height < 5 {
        return None;
    }
    let min_bytes = min_plane_bytes(
        snapshot.pixel,
        snapshot.width,
        snapshot.height,
        snapshot.stride_bytes,
    )?;
    if snapshot.payload.len() < min_bytes {
        return None;
    }
    if !face_bbox.iter().all(|v| v.is_finite())
        || !landmarks
            .iter()
            .all(|pt| pt[0].is_finite() && pt[1].is_finite())
    {
        return None;
    }

    let [lx, ly] = landmarks[0];
    let [rx, ry] = landmarks[1];
    let iod = (rx - lx).hypot(ry - ly);
    if !iod.is_finite() || iod < 8.0 {
        return None;
    }

    let (w, h) = rotation.oriented_dims(snapshot.width, snapshot.height);
    let w_usize = usize::try_from(w).ok()?;
    let h_usize = usize::try_from(h).ok()?;
    let w_f = w as f32;
    let h_f = h as f32;

    let [raw_x0, raw_y0, raw_x1, raw_y1] = *face_bbox;
    if raw_x0 >= raw_x1 || raw_y0 >= raw_y1 {
        return None;
    }
    let fb_x0 = raw_x0.clamp(0.0, w_f);
    let fb_y0 = raw_y0.clamp(0.0, h_f);
    let fb_x1 = raw_x1.clamp(0.0, w_f);
    let fb_y1 = raw_y1.clamp(0.0, h_f);
    let bw = fb_x1 - fb_x0;
    let bh = fb_y1 - fb_y0;
    if bw <= 0.0 || bh <= 0.0 {
        return None;
    }

    // Expanded eye union box excluded from saturation counts so corneal and
    // eyeglass specular glints never trigger false washout.
    let eye_w = 0.35 * iod;
    let ex0 = lx.min(rx) - 1.5 * eye_w;
    let ey0 = ly.min(ry) - 0.75 * eye_w;
    let ex1 = lx.max(rx) + 1.5 * eye_w;
    let ey1 = ly.max(ry) + 0.75 * eye_w;
    let in_eye_box = |x: f32, y: f32| x >= ex0 && x <= ex1 && y >= ey0 && y <= ey1;

    // Tight face mask: clamped to `face_bbox` with lower-half (`y > cy`)
    // ellipse `(dx/a)^2 + (dy/b)^2 <= 1.0`.
    let cx = 0.5 * (fb_x0 + fb_x1);
    let cy = 0.5 * (fb_y0 + fb_y1);
    let inv_a = 2.0 / bw;
    let inv_b = 2.0 / bh;
    let in_tight_face = |x: f32, y: f32| {
        if x < fb_x0 || x >= fb_x1 || y < fb_y0 || y >= fb_y1 {
            return false;
        }
        if y <= cy {
            return true;
        }
        let dx = (x - cx) * inv_a;
        let dy = (y - cy) * inv_b;
        dx * dx + dy * dy <= 1.0
    };

    // Extended rect: `face_bbox` expanded by `bh / 4` on all four sides,
    // clamped to `[2..w-2, 2..h-2]` so radius-2 cardinal taps stay in bounds.
    let pad = bh * 0.25;
    let max_x = w_usize - 2;
    let max_y = h_usize - 2;
    let ext_x0 = ((fb_x0 - pad).floor() as isize).clamp(2, max_x as isize) as usize;
    let ext_y0 = ((fb_y0 - pad).floor() as isize).clamp(2, max_y as isize) as usize;
    let ext_x1 = ((fb_x1 + pad).ceil() as isize).clamp(2, max_x as isize) as usize;
    let ext_y1 = ((fb_y1 + pad).ceil() as isize).clamp(2, max_y as isize) as usize;
    if ext_x0 >= ext_x1 || ext_y0 >= ext_y1 {
        return None;
    }

    let tight_x0 = (fb_x0.floor() as isize).clamp(2, max_x as isize) as usize;
    let tight_y0 = (fb_y0.floor() as isize).clamp(2, max_y as isize) as usize;
    let tight_x1 = (fb_x1.ceil() as isize).clamp(2, max_x as isize) as usize;
    let tight_y1 = (fb_y1.ceil() as isize).clamp(2, max_y as isize) as usize;
    if tight_x0 >= tight_x1 || tight_y0 >= tight_y1 {
        return None;
    }

    // The lower-face ellipse and eye mask stay upright. Only the pixel reads use sensor axes.
    let sample = |x: usize, y: usize| {
        let (sx, sy) = match rotation {
            SensorRotation::Deg0 => (x, y),
            SensorRotation::Deg90 => (h_usize - 1 - y, x),
            SensorRotation::Deg180 => (w_usize - 1 - x, h_usize - 1 - y),
            SensorRotation::Deg270 => (y, w_usize - 1 - x),
        };
        sample_at(
            &snapshot.payload,
            snapshot.pixel,
            snapshot.stride_bytes,
            sx,
            sy,
        )
    };

    // Pass 1: native-scale face brightness statistics inside eye-masked tight face.
    let mut sum_luma: u64 = 0;
    let mut tight_samples: u64 = 0;
    for y in tight_y0..tight_y1 {
        let yf = y as f32 + 0.5;
        for x in tight_x0..tight_x1 {
            let xf = x as f32 + 0.5;
            if in_eye_box(xf, yf) || !in_tight_face(xf, yf) {
                continue;
            }
            let p = sample(x, y);
            sum_luma += u64::from(p);
            tight_samples += 1;
        }
    }
    if tight_samples == 0 {
        return None;
    }

    let avg_face_luma = sum_luma as f64 / tight_samples as f64;
    let dark_ceiling = 0.25 * avg_face_luma;

    // Pass 2: 5-pixel radius-2 flat-cross evaluation over eye-masked extended_rect.
    let mut tight_bright_flat: u64 = 0;
    let mut tight_dark_flat: u64 = 0;
    let mut extended_ring_samples: u64 = 0;
    let mut extended_bright_flat: u64 = 0;
    let mut face_rect_area: u64 = 0;
    let mut tight_face_area: u64 = 0;

    for y in ext_y0..ext_y1 {
        let yf = y as f32 + 0.5;
        for x in ext_x0..ext_x1 {
            let xf = x as f32 + 0.5;
            let in_tight = in_tight_face(xf, yf);
            if xf >= fb_x0 && xf < fb_x1 && yf >= fb_y0 && yf < fb_y1 {
                face_rect_area += 1;
            }
            if in_tight {
                tight_face_area += 1;
            }
            if in_eye_box(xf, yf) {
                continue;
            }
            let p = sample(x, y);
            let is_flat = p == sample(x - 2, y)
                && p == sample(x + 2, y)
                && p == sample(x, y - 2)
                && p == sample(x, y + 2);
            let pf = f64::from(p);
            if in_tight {
                if is_flat {
                    if pf > avg_face_luma {
                        tight_bright_flat += 1;
                    } else if pf <= dark_ceiling {
                        tight_dark_flat += 1;
                    }
                }
            } else {
                extended_ring_samples += 1;
                if is_flat && pf > avg_face_luma {
                    extended_bright_flat += 1;
                }
            }
        }
    }

    let extended_area = ((ext_x1 - ext_x0) * (ext_y1 - ext_y0)) as f64;
    // Unmasked tight-face / face-bbox area ratio so large eye boxes cannot shrink
    // the denominator/numerator asymmetrically and lower the washout threshold.
    let tight_ratio = if face_rect_area > 0 {
        (tight_face_area as f64 / face_rect_area as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    // Count bright rail plateaus only: 850 nm hair, beards, and upper-bbox
    // shadows naturally form 3%-22% dark flat-crosses on indoor NIR portraits
    // and must never be unlocked into washout by trace smooth-skin bright
    // flat-crosses (`tight_dark_frac` remains an independent diagnostic field).
    let tight_washout_flagged = (tight_bright_flat as f64) > (extended_area * tight_ratio / 100.0);
    let extended_backlight_flagged =
        (extended_bright_flat as f64) > (extended_area * (2.0 - tight_ratio) / 100.0);

    let tight_bright_frac = (tight_bright_flat as f64 / tight_samples as f64) as f32;
    let tight_dark_frac = (tight_dark_flat as f64 / tight_samples as f64) as f32;
    let extended_bright_frac = if extended_ring_samples > 0 {
        (extended_bright_flat as f64 / extended_ring_samples as f64) as f32
    } else {
        0.0
    };

    Some(FlatCrossSaturation {
        tight_bright_frac,
        tight_dark_frac,
        extended_bright_frac,
        tight_washout_flagged,
        extended_backlight_flagged,
        tight_samples: u32::try_from(tight_samples).unwrap_or(u32::MAX),
        extended_ring_samples: u32::try_from(extended_ring_samples).unwrap_or(u32::MAX),
    })
}

/// Compute an upright binary mask (`1` = bright radius-2 flat-cross plateau,
/// `0` = non-plateau or 2-pixel border) over a raw pre-decode IR snapshot.
///
/// Maps upright `(x, y)` coordinates back into raw sensor axes via `rotation`
/// using the snapshot's native wire format and padded `stride_bytes`, averages
/// luma over the unmasked `face_bbox` clamped to `[2..oriented_w-2, 2..oriented_h-2]`,
/// and marks every interior pixel whose raw sample strictly exceeds
/// `avg_face_luma` and matches all four radius-2 cardinal neighbors.
///
/// Returns `None` when `snapshot.pixel == RawIrPixelFormat::MjpgLuma`,
/// `(oriented_w, oriented_h)` is smaller than `5x5` or disagrees with
/// `rotation.oriented_dims(snapshot.width, snapshot.height)`, `snapshot.payload`
/// or `snapshot.stride_bytes` is invalid, or `face_bbox` is non-finite,
/// inverted, or contains zero interior pixels.
#[must_use]
pub fn compute_oriented_bright_plateau_mask(
    snapshot: &RawIrFrameSnapshot,
    rotation: SensorRotation,
    oriented_w: u32,
    oriented_h: u32,
    face_bbox: &[f32; 4],
) -> Option<Vec<u8>> {
    if snapshot.pixel == RawIrPixelFormat::MjpgLuma || oriented_w < 5 || oriented_h < 5 {
        return None;
    }
    if rotation.oriented_dims(snapshot.width, snapshot.height) != (oriented_w, oriented_h) {
        return None;
    }
    if !face_bbox.iter().all(|v| v.is_finite())
        || face_bbox[0] >= face_bbox[2]
        || face_bbox[1] >= face_bbox[3]
    {
        return None;
    }
    let min_bytes = min_plane_bytes(
        snapshot.pixel,
        snapshot.width,
        snapshot.height,
        snapshot.stride_bytes,
    )?;
    if snapshot.payload.len() < min_bytes {
        return None;
    }
    let w = usize::try_from(oriented_w).ok()?;
    let h = usize::try_from(oriented_h).ok()?;
    let len = w.checked_mul(h)?;
    let max_x = isize::try_from(w - 2).ok()?;
    let max_y = isize::try_from(h - 2).ok()?;
    let fx0 = (face_bbox[0].floor() as isize).clamp(2, max_x) as usize;
    let fy0 = (face_bbox[1].floor() as isize).clamp(2, max_y) as usize;
    let fx1 = (face_bbox[2].ceil() as isize).clamp(2, max_x) as usize;
    let fy1 = (face_bbox[3].ceil() as isize).clamp(2, max_y) as usize;
    if fx1 <= fx0 || fy1 <= fy0 {
        return None;
    }
    let sample = |x: usize, y: usize| -> u16 {
        let (sx, sy) = match rotation {
            SensorRotation::Deg0 => (x, y),
            SensorRotation::Deg90 => (h - 1 - y, x),
            SensorRotation::Deg180 => (w - 1 - x, h - 1 - y),
            SensorRotation::Deg270 => (y, w - 1 - x),
        };
        sample_at(
            &snapshot.payload,
            snapshot.pixel,
            snapshot.stride_bytes,
            sx,
            sy,
        )
    };
    let mut sum = 0u64;
    let mut count = 0u64;
    for y in fy0..fy1 {
        for x in fx0..fx1 {
            sum += u64::from(sample(x, y));
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    let avg_face_luma = sum as f64 / count as f64;
    let mut mask = vec![0u8; len];
    for y in 2..(h - 2) {
        let row = y * w;
        for x in 2..(w - 2) {
            let p = sample(x, y);
            if f64::from(p) > avg_face_luma
                && p == sample(x - 2, y)
                && p == sample(x + 2, y)
                && p == sample(x, y - 2)
                && p == sample(x, y + 2)
            {
                mask[row + x] = 1;
            }
        }
    }
    Some(mask)
}

/// Extract a validated [`RawIrFrameSnapshot`] for the single winning `best_i`
/// burst frame, discarding all other buffered frames. Returns `None` when
/// shadow capture is disabled, the format is compressed (`MjpgLuma`), or the
/// stride/payload fails bounds validation.
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper bundles capture enablement, pixel layout, dimensions, stride, and raw/decoded burst slices"
)]
#[must_use]
pub(crate) fn select_raw_burst_snapshot(
    enabled: bool,
    pixel: RawIrPixelFormat,
    width: u32,
    height: u32,
    stride_bytes: usize,
    needs_raw_burst: bool,
    mut raw_burst: Vec<Vec<u8>>,
    decoded_frames: &[Vec<u8>],
    best_i: usize,
) -> Option<RawIrFrameSnapshot> {
    if !enabled || pixel == RawIrPixelFormat::MjpgLuma {
        return None;
    }
    let min_bytes = min_plane_bytes(pixel, width, height, stride_bytes)?;
    let payload = if needs_raw_burst {
        (best_i < raw_burst.len()).then(|| raw_burst.swap_remove(best_i))?
    } else {
        decoded_frames.get(best_i).cloned()?
    };
    drop(raw_burst);
    (payload.len() >= min_bytes).then_some(RawIrFrameSnapshot {
        payload,
        pixel,
        width,
        height,
        stride_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn textured_luma_u8(w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0u8; (w as usize) * (h as usize)];
        for y in 0..h as usize {
            for x in 0..w as usize {
                // Non-repeating local pattern so radius-2 cardinal taps never match.
                let v = 80u32 + ((x * 7 + y * 13 + (x ^ y) * 3) as u32 % 40);
                out[y * (w as usize) + x] = v as u8;
            }
        }
        out
    }

    fn pack_snapshot(
        luma: &[u8],
        w: u32,
        h: u32,
        pixel: RawIrPixelFormat,
        extra_stride_pad: usize,
        scale16: u16,
    ) -> RawIrFrameSnapshot {
        let wu = w as usize;
        let hu = h as usize;
        match pixel {
            RawIrPixelFormat::Grey8 => {
                let stride = wu + extra_stride_pad;
                let mut payload = vec![0xAAu8; stride * hu];
                for y in 0..hu {
                    payload[y * stride..y * stride + wu]
                        .copy_from_slice(&luma[y * wu..(y + 1) * wu]);
                }
                RawIrFrameSnapshot {
                    payload,
                    pixel,
                    width: w,
                    height: h,
                    stride_bytes: stride,
                }
            }
            RawIrPixelFormat::Nv12Luma => {
                let stride = wu + extra_stride_pad;
                let uv_bytes = stride * (hu / 2);
                let mut payload = vec![0x55u8; stride * hu + uv_bytes];
                for y in 0..hu {
                    payload[y * stride..y * stride + wu]
                        .copy_from_slice(&luma[y * wu..(y + 1) * wu]);
                }
                RawIrFrameSnapshot {
                    payload,
                    pixel,
                    width: w,
                    height: h,
                    stride_bytes: stride,
                }
            }
            RawIrPixelFormat::YuyvLuma => {
                let stride = wu * 2 + extra_stride_pad;
                let mut payload = vec![0xCCu8; stride * hu];
                for y in 0..hu {
                    for x in 0..wu {
                        payload[y * stride + 2 * x] = luma[y * wu + x];
                        payload[y * stride + 2 * x + 1] = ((x + y) % 251) as u8;
                    }
                }
                RawIrFrameSnapshot {
                    payload,
                    pixel,
                    width: w,
                    height: h,
                    stride_bytes: stride,
                }
            }
            RawIrPixelFormat::Grey16 => {
                let stride = wu * 2 + extra_stride_pad;
                let mut payload = vec![0xEEu8; stride * hu];
                for y in 0..hu {
                    for x in 0..wu {
                        let sample = u16::from(luma[y * wu + x]).saturating_mul(scale16);
                        let bytes = sample.to_le_bytes();
                        payload[y * stride + 2 * x] = bytes[0];
                        payload[y * stride + 2 * x + 1] = bytes[1];
                    }
                }
                RawIrFrameSnapshot {
                    payload,
                    pixel,
                    width: w,
                    height: h,
                    stride_bytes: stride,
                }
            }
            RawIrPixelFormat::MjpgLuma => RawIrFrameSnapshot {
                payload: vec![0xFF, 0xD8, 0xFF, 0xD9],
                pixel,
                width: w,
                height: h,
                stride_bytes: 0,
            },
        }
    }

    fn standard_face() -> ([f32; 4], [[f32; 2]; 5]) {
        // 200x200 frame, centered 80x100 face with IOD = 36 px.
        let bbox = [60.0, 40.0, 140.0, 140.0];
        let landmarks = [
            [82.0, 74.0],  // left eye
            [118.0, 74.0], // right eye
            [100.0, 96.0], // nose
            [86.0, 116.0], // mouth left
            [114.0, 116.0],
        ];
        (bbox, landmarks)
    }

    #[test]
    fn flat_cross_uses_upright_masks_on_rotated_padded_sensors() {
        use crate::sensor_mount::SensorRotation::{Deg0, Deg180, Deg270, Deg90};
        let (w, h) = (220, 160);
        let (bbox, landmarks) = standard_face();
        let mut upright = textured_luma_u8(w, h);
        for row in upright.chunks_exact_mut(w as usize).take(60).skip(44) {
            row[72..128].fill(235);
        }
        let expected = evaluate_flat_cross_saturation(
            &pack_snapshot(&upright, w, h, RawIrPixelFormat::Grey16, 12, 4),
            &bbox,
            &landmarks,
        )
        .unwrap();
        assert!(expected.tight_washout_flagged);
        for (rotation, inverse) in [
            (Deg0, Deg0),
            (Deg90, Deg270),
            (Deg180, Deg180),
            (Deg270, Deg90),
        ] {
            let (rw, rh, pixels) = inverse.rotate_pixels(upright.clone(), w, h, 1).unwrap();
            let raw = pack_snapshot(&pixels, rw, rh, RawIrPixelFormat::Grey16, 12, 4);
            assert_eq!(
                evaluate_oriented_flat_cross_saturation(&raw, &bbox, &landmarks, rotation),
                Some(expected),
                "{rotation:?}"
            );
        }
    }

    #[test]
    fn flat_cross_detects_rail_independent_plateaus_across_all_pixel_formats_and_padded_strides() {
        let (w, h) = (200u32, 200u32);
        let (bbox, landmarks) = standard_face();
        let mut luma = textured_luma_u8(w, h);
        // Clip the forehead (above eye box, inside tight face) to limited-range rail 235.
        for y in 44..60 {
            for x in 72..128 {
                luma[y * w as usize + x] = 235;
            }
        }

        let baseline = evaluate_flat_cross_saturation(
            &pack_snapshot(&luma, w, h, RawIrPixelFormat::Grey8, 0, 1),
            &bbox,
            &landmarks,
        )
        .expect("Grey8 snapshot should evaluate");
        assert!(baseline.tight_bright_frac > 0.05);
        assert!(baseline.tight_washout_flagged);
        assert_eq!(baseline.extended_bright_frac, 0.0);
        assert!(!baseline.extended_backlight_flagged);

        // NV12, YUYV, Grey16 (10-bit scale *4 -> 940), and padded strides match identically.
        for (pixel, pad, scale) in [
            (RawIrPixelFormat::Grey8, 16, 1),
            (RawIrPixelFormat::Nv12Luma, 0, 1),
            (RawIrPixelFormat::Nv12Luma, 24, 1),
            (RawIrPixelFormat::YuyvLuma, 0, 1),
            (RawIrPixelFormat::YuyvLuma, 32, 1),
            (RawIrPixelFormat::Grey16, 0, 4),
            (RawIrPixelFormat::Grey16, 12, 16),
        ] {
            let snap = pack_snapshot(&luma, w, h, pixel, pad, scale);
            let got = evaluate_flat_cross_saturation(&snap, &bbox, &landmarks)
                .unwrap_or_else(|| panic!("{pixel:?} pad={pad} should evaluate"));
            assert_eq!(got, baseline, "mismatch for {pixel:?} pad={pad}");
        }

        // MJPG returns None (8x8 DCT blocks invalidate exact pixel-equality plateaus).
        let mjpg = pack_snapshot(&luma, w, h, RawIrPixelFormat::MjpgLuma, 0, 1);
        assert!(evaluate_flat_cross_saturation(&mjpg, &bbox, &landmarks).is_none());
    }

    #[test]
    fn flat_cross_grey16_preserves_pre_shift_lsb_precision() {
        let (w, h) = (200u32, 200u32);
        let (bbox, landmarks) = standard_face();
        let stride = (w as usize) * 2;
        let mut payload = vec![0u8; stride * (h as usize)];

        // Smooth 10-bit values in 1020..=1023 that ALL collapse to 255 after >> 2,
        // yet differ in their raw 16-bit LSBs across radius-2 neighbors.
        for y in 0..h as usize {
            for x in 0..w as usize {
                let sample: u16 = if (44..60).contains(&y) && (72..128).contains(&x) {
                    1020 + (((x / 2) + (y / 2)) % 4) as u16
                } else {
                    320 + ((x * 5 + y * 11) % 60) as u16
                };
                let bytes = sample.to_le_bytes();
                payload[y * stride + 2 * x] = bytes[0];
                payload[y * stride + 2 * x + 1] = bytes[1];
            }
        }
        let unclipped = RawIrFrameSnapshot {
            payload: payload.clone(),
            pixel: RawIrPixelFormat::Grey16,
            width: w,
            height: h,
            stride_bytes: stride,
        };
        let got_unclipped = evaluate_flat_cross_saturation(&unclipped, &bbox, &landmarks)
            .expect("Grey16 smooth ramp should evaluate");
        assert_eq!(
            got_unclipped.tight_bright_frac, 0.0,
            "raw 16-bit LSB variation must prevent false flat-cross washout"
        );
        assert!(!got_unclipped.tight_washout_flagged);

        // Now clip that same forehead patch flat at 10-bit ADC rail 1023.
        for y in 44..60 {
            for x in 72..128 {
                let bytes = 1023u16.to_le_bytes();
                payload[y * stride + 2 * x] = bytes[0];
                payload[y * stride + 2 * x + 1] = bytes[1];
            }
        }
        let clipped = RawIrFrameSnapshot {
            payload,
            pixel: RawIrPixelFormat::Grey16,
            width: w,
            height: h,
            stride_bytes: stride,
        };
        let got_clipped = evaluate_flat_cross_saturation(&clipped, &bbox, &landmarks)
            .expect("Grey16 clipped forehead should evaluate");
        assert!(got_clipped.tight_bright_frac > 0.05);
        assert!(got_clipped.tight_washout_flagged);
    }

    #[test]
    fn flat_cross_masks_eyeglass_and_corneal_specular_glints_inside_eye_union_box() {
        let (w, h) = (200u32, 200u32);
        let (bbox, landmarks) = standard_face();
        let mut luma = textured_luma_u8(w, h);
        // Eyes at (82, 74) and (118, 74), IOD = 36, eye_w = 12.6.
        // eye_union_box spans x in [63.1, 136.9], y in [64.55, 83.45].
        // Paint intense 255 flat spectacle glare strictly inside eye_union_box.
        for y in 66..82 {
            for x in 68..132 {
                luma[y * w as usize + x] = 255;
            }
        }
        let snap = pack_snapshot(&luma, w, h, RawIrPixelFormat::Grey8, 0, 1);
        let got = evaluate_flat_cross_saturation(&snap, &bbox, &landmarks)
            .expect("eye-masked frame should evaluate");
        assert_eq!(got.tight_bright_frac, 0.0);
        assert_eq!(got.extended_bright_frac, 0.0);
        assert!(!got.tight_washout_flagged);
        assert!(!got.extended_backlight_flagged);
    }

    #[test]
    fn flat_cross_respects_lower_half_ellipse_extended_backlight_and_edge_clamping() {
        let (w, h) = (200u32, 200u32);
        let (bbox, landmarks) = standard_face();
        let mut luma = textured_luma_u8(w, h);
        // Bright glare strictly outside tight_face: lower-left corner of face_bbox
        // outside the lower-half ellipse + upper extended band above the forehead.
        for y in 126..140 {
            for x in 60..72 {
                luma[y * w as usize + x] = 250;
            }
        }
        for y in 18..38 {
            for x in 42..158 {
                luma[y * w as usize + x] = 250;
            }
        }
        let snap = pack_snapshot(&luma, w, h, RawIrPixelFormat::Grey8, 0, 1);
        let got = evaluate_flat_cross_saturation(&snap, &bbox, &landmarks)
            .expect("extended backlight should evaluate");
        assert_eq!(
            got.tight_bright_frac, 0.0,
            "lower-corner and upper-band glare must not contaminate tight face washout"
        );
        assert!(!got.tight_washout_flagged);
        assert!(got.extended_bright_frac > 0.05);
        assert!(got.extended_backlight_flagged);

        // Edge clamping: face right against (0, 0) border must not panic.
        let edge_bbox = [-10.0, -5.0, 60.0, 80.0];
        let edge_lm = [
            [18.0, 28.0],
            [42.0, 28.0],
            [30.0, 44.0],
            [20.0, 60.0],
            [40.0, 60.0],
        ];
        let edge_snap = pack_snapshot(
            &textured_luma_u8(80, 90),
            80,
            90,
            RawIrPixelFormat::Grey8,
            0,
            1,
        );
        let edge_got = evaluate_flat_cross_saturation(&edge_snap, &edge_bbox, &edge_lm)
            .expect("edge-clamped face should evaluate cleanly");
        assert!(edge_got.tight_samples > 0);
    }

    #[test]
    fn flat_cross_does_not_false_flag_uniform_dark_or_mid_grey_and_rejects_invalid_inputs() {
        let (w, h) = (120u32, 120u32);
        let bbox = [20.0, 15.0, 100.0, 105.0];
        let lm = [
            [44.0, 46.0],
            [76.0, 46.0],
            [60.0, 64.0],
            [48.0, 82.0],
            [72.0, 82.0],
        ];

        // Uniform dark pedestals (Y=0, limited-range Y=16, dark floor 10, mid-grey 128)
        // must NEVER false-flag as bright washout or extended backlight under strict p > avg.
        for constant in [0u8, 10, 16, 128, 235] {
            let snap = pack_snapshot(
                &vec![constant; (w * h) as usize],
                w,
                h,
                RawIrPixelFormat::Grey8,
                0,
                1,
            );
            let got = evaluate_flat_cross_saturation(&snap, &bbox, &lm).unwrap();
            assert_eq!(got.tight_bright_frac, 0.0, "constant {constant} bright");
            assert!(!got.tight_washout_flagged, "constant {constant} washout");
            assert_eq!(got.extended_bright_frac, 0.0, "constant {constant} ext");
            assert!(
                !got.extended_backlight_flagged,
                "constant {constant} backlight"
            );
            if constant == 0 {
                assert_eq!(got.tight_dark_frac, 1.0);
            }
        }

        // Near-uniform clipped forehead (95% at 235, small non-clipped region at 200)
        // satisfies strict p > avg_face_luma cleanly without false-flagging constant dark frames.
        let mut near_clipped = vec![235u8; (w * h) as usize];
        for y in 90..102 {
            for x in 45..75 {
                near_clipped[y * w as usize + x] = 200;
            }
        }
        let near_snap = pack_snapshot(&near_clipped, w, h, RawIrPixelFormat::Grey8, 0, 1);
        let got_near = evaluate_flat_cross_saturation(&near_snap, &bbox, &lm).unwrap();
        assert!(got_near.tight_bright_frac > 0.70);
        assert!(got_near.tight_washout_flagged);

        // Dark flat patches (hair, beards, upper-bbox shadows) must NEVER trip
        // washout either alone or when paired with trace smooth-skin bright
        // flat-crosses; `tight_dark_frac` stays visible as a diagnostic metric.
        let mut dark_only = textured_luma_u8(w, h);
        for y in 70..92 {
            for x in 36..84 {
                dark_only[y * w as usize + x] = 5;
            }
        }
        let got_dark_only = evaluate_flat_cross_saturation(
            &pack_snapshot(&dark_only, w, h, RawIrPixelFormat::Grey8, 0, 1),
            &bbox,
            &lm,
        )
        .unwrap();
        assert_eq!(got_dark_only.tight_bright_frac, 0.0);
        assert!(got_dark_only.tight_dark_frac > 0.10);
        assert!(!got_dark_only.tight_washout_flagged);

        let mut dark_plus_trace_bright = dark_only.clone();
        for y in 20..26 {
            for x in 54..66 {
                dark_plus_trace_bright[y * w as usize + x] = 240;
            }
        }
        let got_trace = evaluate_flat_cross_saturation(
            &pack_snapshot(&dark_plus_trace_bright, w, h, RawIrPixelFormat::Grey8, 0, 1),
            &bbox,
            &lm,
        )
        .unwrap();
        assert!(got_trace.tight_bright_frac > 0.0);
        assert!(got_trace.tight_bright_frac < 0.01);
        assert!(got_trace.tight_dark_frac > 0.10);
        assert!(
            !got_trace.tight_washout_flagged,
            "trace bright flat-cross must not unlock dark hair/shadow plateaus into washout"
        );

        // Genuine bright rail washout (>= 5% bright plateau) paired with dark
        // shadow still flags across 8-bit 255, limited-range YUYV 235, and 10-bit Grey16.
        for &(fmt, rail_u8, scale) in &[
            (RawIrPixelFormat::Grey8, 255u8, 1u16),
            (RawIrPixelFormat::YuyvLuma, 235u8, 1u16),
            (RawIrPixelFormat::Grey16, 255u8, 4u16),
        ] {
            let mut sun_washout: Vec<u8> = dark_only
                .iter()
                .map(|&p| p.min(rail_u8.saturating_sub(15)))
                .collect();
            for y in 16..34 {
                for x in 34..86 {
                    sun_washout[y * w as usize + x] = rail_u8;
                }
            }
            let got_sun = evaluate_flat_cross_saturation(
                &pack_snapshot(&sun_washout, w, h, fmt, 0, scale),
                &bbox,
                &lm,
            )
            .unwrap();
            assert!(
                got_sun.tight_bright_frac > 0.05,
                "expected bright plateau > 5% for {fmt:?}, got {}",
                got_sun.tight_bright_frac
            );
            assert!(got_sun.tight_dark_frac > 0.10);
            assert!(
                got_sun.tight_washout_flagged,
                "genuine bright washout must flag for {fmt:?} (rail_u8={rail_u8}, scale={scale})"
            );
        }

        // Tiny frame (< 5x5), short buffer, bad stride, IOD < 8, Inf, huge coords,
        // inverted bbox, out-of-frame bbox, and border-only bbox all return None cleanly.
        let tiny = RawIrFrameSnapshot {
            payload: vec![200u8; 16],
            pixel: RawIrPixelFormat::Grey8,
            width: 4,
            height: 4,
            stride_bytes: 4,
        };
        assert!(evaluate_flat_cross_saturation(&tiny, &[0.0, 0.0, 4.0, 4.0], &lm).is_none());

        let mut short = near_snap.clone();
        short.payload.pop();
        assert!(evaluate_flat_cross_saturation(&short, &bbox, &lm).is_none());

        let mut bad_stride = near_snap.clone();
        bad_stride.stride_bytes = (w as usize) - 1;
        assert!(evaluate_flat_cross_saturation(&bad_stride, &bbox, &lm).is_none());

        let small_iod_lm = [
            [58.0, 46.0],
            [62.0, 46.0],
            [60.0, 64.0],
            [56.0, 82.0],
            [64.0, 82.0],
        ];
        assert!(evaluate_flat_cross_saturation(&near_snap, &bbox, &small_iod_lm).is_none());

        for bad_bbox in [
            [f32::NAN, 15.0, 100.0, 105.0],
            [f32::INFINITY, 15.0, 100.0, 105.0],
            [100.0, 15.0, 20.0, 105.0],
            [200.0, 200.0, 240.0, 240.0],
            [0.0, 0.0, 2.0, 2.0],
        ] {
            assert!(
                evaluate_flat_cross_saturation(&near_snap, &bad_bbox, &lm).is_none(),
                "expected None for bad_bbox={bad_bbox:?}"
            );
        }
        let inf_iod_lm = [
            [-f32::MAX, 46.0],
            [f32::MAX, 46.0],
            [60.0, 64.0],
            [48.0, 82.0],
            [72.0, 82.0],
        ];
        assert!(evaluate_flat_cross_saturation(&near_snap, &bbox, &inf_iod_lm).is_none());

        // NV12 UV-plane mutation must not change luma evaluation, and odd padded stride works.
        let mut nv12_a = pack_snapshot(&near_clipped, w, h, RawIrPixelFormat::Nv12Luma, 7, 1);
        let mut nv12_b = nv12_a.clone();
        let y_end = nv12_b.stride_bytes * h as usize;
        for b in &mut nv12_b.payload[y_end..] {
            *b = 0xFF;
        }
        assert_eq!(
            evaluate_flat_cross_saturation(&nv12_a, &bbox, &lm),
            evaluate_flat_cross_saturation(&nv12_b, &bbox, &lm)
        );
        // Exact 5x5 minimum frame evaluates center pixel (2, 2) panic-free.
        nv12_a.width = 5;
        nv12_a.height = 5;
        nv12_a.stride_bytes = 5;
        nv12_a.payload.truncate(25);
        let got_5x5 = evaluate_flat_cross_saturation(&nv12_a, &[0.0, 0.0, 5.0, 5.0], &lm)
            .expect("exact 5x5 minimum frame must evaluate center pixel (2, 2) panic-free");
        assert_eq!(got_5x5.tight_samples, 1);
    }

    #[test]
    fn select_raw_burst_snapshot_picks_only_best_i_and_respects_flags_and_bounds() {
        let f0 = vec![10u8; 64];
        let f1 = vec![200u8; 64];
        let f2 = vec![50u8; 64];

        // Disabled -> None even for valid frames.
        assert!(select_raw_burst_snapshot(
            false,
            RawIrPixelFormat::Grey8,
            8,
            8,
            8,
            false,
            Vec::new(),
            &[f0.clone(), f1.clone(), f2.clone()],
            1,
        )
        .is_none());

        // MjpgLuma -> always None.
        assert!(select_raw_burst_snapshot(
            true,
            RawIrPixelFormat::MjpgLuma,
            8,
            8,
            0,
            false,
            Vec::new(),
            &[f0.clone()],
            0,
        )
        .is_none());

        // Tight Grey8 selects only decoded_frames[best_i].
        let snap8 = select_raw_burst_snapshot(
            true,
            RawIrPixelFormat::Grey8,
            8,
            8,
            8,
            false,
            Vec::new(),
            &[f0, f1.clone(), f2],
            1,
        )
        .expect("Grey8 best_i snapshot");
        assert_eq!(snap8.payload, f1);
        assert_eq!(snap8.pixel, RawIrPixelFormat::Grey8);

        // Grey16 moves only raw_burst[best_i] preserving full 16-bit LE bytes.
        let r0 = vec![0x01u8; 128];
        let r1 = [0xFFu8, 0x03u8].repeat(64);
        let snap16 = select_raw_burst_snapshot(
            true,
            RawIrPixelFormat::Grey16,
            8,
            8,
            16,
            true,
            vec![r0, r1.clone()],
            &[],
            1,
        )
        .expect("Grey16 best_i snapshot");
        assert_eq!(snap16.payload, r1);
        assert_eq!(snap16.stride_bytes, 16);

        // Invalid stride (< min_row_bytes) -> None.
        assert!(select_raw_burst_snapshot(
            true,
            RawIrPixelFormat::Grey16,
            8,
            8,
            8,
            true,
            vec![r1],
            &[],
            0,
        )
        .is_none());
    }

    #[test]
    fn flat_cross_shadow_counters_record_coarse_events() {
        let before = shadow_telemetry_counts();
        let sample = FlatCrossSaturation {
            tight_bright_frac: 0.25,
            tight_dark_frac: 0.0,
            extended_bright_frac: 0.15,
            tight_washout_flagged: true,
            extended_backlight_flagged: true,
            tight_samples: 1000,
            extended_ring_samples: 500,
        };
        record_shadow_telemetry(&sample);
        let after = shadow_telemetry_counts();
        assert!(after.evaluated > before.evaluated);
        assert!(after.tight_washout_flagged > before.tight_washout_flagged);
        assert!(after.extended_backlight_flagged > before.extended_backlight_flagged);
    }

    #[test]
    fn oriented_bright_plateau_mask_matches_all_rotations_formats_and_padded_strides() {
        use crate::sensor_mount::SensorRotation::{Deg0, Deg180, Deg270, Deg90};

        let (w, h) = (220u32, 160u32);
        let (bbox, _landmarks) = standard_face();
        let mut upright = textured_luma_u8(w, h);
        // Clipped limited-range forehead plateau inside face_bbox.
        for y in 44..60 {
            for x in 72..128 {
                upright[y * w as usize + x] = 235;
            }
        }
        // Isolated bright single-pixel spike inside face_bbox must not trip radius-2 plateau.
        upright[100 * w as usize + 100] = 255;
        // Flat bright strips along all four 2-pixel borders must stay 0 in the output mask.
        for x in 0..w as usize {
            for y in [0usize, 1, (h as usize) - 2, (h as usize) - 1] {
                upright[y * w as usize + x] = 250;
            }
        }
        for y in 0..h as usize {
            for x in [0usize, 1, (w as usize) - 2, (w as usize) - 1] {
                upright[y * w as usize + x] = 250;
            }
        }

        let ref_snap = pack_snapshot(&upright, w, h, RawIrPixelFormat::Grey8, 0, 1);
        let ref_mask = compute_oriented_bright_plateau_mask(&ref_snap, Deg0, w, h, &bbox)
            .expect("Deg0 Grey8 reference plateau mask");
        assert_eq!(ref_mask.len(), (w * h) as usize);

        // Interior of forehead plateau (inset by radius-2 from [72..128, 44..60]) must be 1.
        for y in 46..58 {
            for x in 74..126 {
                assert_eq!(
                    ref_mask[y * w as usize + x],
                    1,
                    "expected plateau mask=1 at ({x}, {y})"
                );
            }
        }
        // Isolated bright spike must be 0.
        assert_eq!(
            ref_mask[100 * w as usize + 100],
            0,
            "isolated 8-bit spike at (100, 100) must not be flagged"
        );
        // Entire 2-pixel border band must be 0 even with flat bright border strips.
        for y in 0..h as usize {
            for x in 0..w as usize {
                if x < 2 || x >= (w as usize) - 2 || y < 2 || y >= (h as usize) - 2 {
                    assert_eq!(
                        ref_mask[y * w as usize + x],
                        0,
                        "border pixel ({x}, {y}) must be 0"
                    );
                }
            }
        }

        // Bit-identical masks across all uncompressed formats, padded strides, and 4 rotations.
        for (rotation, inverse) in [
            (Deg0, Deg0),
            (Deg90, Deg270),
            (Deg180, Deg180),
            (Deg270, Deg90),
        ] {
            let (rw, rh, rotated_pixels) = inverse
                .rotate_pixels(upright.clone(), w, h, 1)
                .expect("inverse rotation");
            for (pixel, pad, scale) in [
                (RawIrPixelFormat::Grey8, 16usize, 1u16),
                (RawIrPixelFormat::Nv12Luma, 24, 1),
                (RawIrPixelFormat::YuyvLuma, 32, 1),
                (RawIrPixelFormat::Grey16, 12, 4),
            ] {
                let snap = pack_snapshot(&rotated_pixels, rw, rh, pixel, pad, scale);
                let got = compute_oriented_bright_plateau_mask(&snap, rotation, w, h, &bbox)
                    .unwrap_or_else(|| {
                        panic!("expected mask for {pixel:?} pad={pad} {rotation:?}")
                    });
                assert_eq!(
                    got, ref_mask,
                    "mask mismatch for {pixel:?} pad={pad} {rotation:?}"
                );
            }
        }

        // Explicit 16-bit 65000 isolated spike at upright (100, 100) stays 0 across rotations.
        let mut spike16 = pack_snapshot(&upright, w, h, RawIrPixelFormat::Grey16, 12, 4);
        let spike_off = 100 * spike16.stride_bytes + 2 * 100;
        spike16.payload[spike_off..spike_off + 2].copy_from_slice(&65000u16.to_le_bytes());
        let mask16 = compute_oriented_bright_plateau_mask(&spike16, Deg0, w, h, &bbox)
            .expect("Grey16 65000 spike mask");
        assert_eq!(mask16[100 * w as usize + 100], 0);
        assert_eq!(mask16[52 * w as usize + 100], 1);

        // Uniform constant frames (including all-255) return all-zero masks under strict pf > avg.
        for constant in [0u8, 128, 255] {
            let uniform = pack_snapshot(
                &vec![constant; (w * h) as usize],
                w,
                h,
                RawIrPixelFormat::Grey8,
                0,
                1,
            );
            assert_eq!(
                compute_oriented_bright_plateau_mask(&uniform, Deg0, w, h, &bbox),
                Some(vec![0u8; (w * h) as usize]),
                "uniform frame {constant} must yield all-zero mask"
            );
        }

        // Invalid inputs return None cleanly without panic.
        let mjpg = pack_snapshot(&upright, w, h, RawIrPixelFormat::MjpgLuma, 0, 1);
        assert!(compute_oriented_bright_plateau_mask(&mjpg, Deg0, w, h, &bbox).is_none());

        // Mismatched oriented dimensions (wrong size or non-square rotation mismatch).
        assert!(compute_oriented_bright_plateau_mask(&ref_snap, Deg0, w + 1, h, &bbox).is_none());
        assert!(compute_oriented_bright_plateau_mask(&ref_snap, Deg0, w, h - 1, &bbox).is_none());
        assert!(compute_oriented_bright_plateau_mask(&ref_snap, Deg90, w, h, &bbox).is_none());

        // Smaller than 5x5.
        let tiny = RawIrFrameSnapshot {
            payload: vec![200u8; 16],
            pixel: RawIrPixelFormat::Grey8,
            width: 4,
            height: 4,
            stride_bytes: 4,
        };
        assert!(
            compute_oriented_bright_plateau_mask(&tiny, Deg0, 4, 4, &[0.0, 0.0, 4.0, 4.0])
                .is_none()
        );

        // Truncated payload and bad stride.
        let mut short = ref_snap.clone();
        short.payload.pop();
        assert!(compute_oriented_bright_plateau_mask(&short, Deg0, w, h, &bbox).is_none());

        let mut bad_stride = ref_snap.clone();
        bad_stride.stride_bytes = (w as usize) - 1;
        assert!(compute_oriented_bright_plateau_mask(&bad_stride, Deg0, w, h, &bbox).is_none());

        // Non-finite, inverted, out-of-frame, and border-only face_bbox values.
        for bad_bbox in [
            [f32::NAN, 40.0, 140.0, 140.0],
            [60.0, f32::INFINITY, 140.0, 140.0],
            [60.0, 40.0, f32::NEG_INFINITY, 140.0],
            [140.0, 40.0, 60.0, 140.0],
            [60.0, 140.0, 140.0, 40.0],
            [60.0, 40.0, 60.0, 140.0],
            [0.0, 0.0, 2.0, 2.0],
            [(w - 2) as f32, 0.0, w as f32, h as f32],
            [300.0, 300.0, 360.0, 360.0],
        ] {
            assert!(
                compute_oriented_bright_plateau_mask(&ref_snap, Deg0, w, h, &bad_bbox).is_none(),
                "expected None for bad_bbox={bad_bbox:?}"
            );
        }
    }

    #[test]
    fn effective_isp_white_level_handles_brio_250_rail_and_preserves_358_invariants() {
        // Logitech BRIO (046d:085e) GREY8 hard-clips at 250-251 despite Full/Default V4L2 255.
        assert_eq!(
            effective_isp_white_level_for_device("046d:085e", RawIrPixelFormat::Grey8, Some(255)),
            Some(LOGITECH_BRIO_GREY8_ISP_RAIL)
        );
        assert_eq!(
            effective_isp_white_level_for_device(" 046D:085E ", RawIrPixelFormat::Grey8, Some(255)),
            Some(250)
        );
        // Never raises a lower explicit ceiling such as limited-range 235.
        assert_eq!(
            effective_isp_white_level_for_device("046d:085e", RawIrPixelFormat::Grey8, Some(235)),
            Some(235)
        );
        // Never fabricates a rail when the negotiated format has unknown ceiling (#358).
        assert_eq!(
            effective_isp_white_level_for_device("046d:085e", RawIrPixelFormat::Grey8, None),
            None
        );
        for other_fmt in [
            RawIrPixelFormat::Grey16,
            RawIrPixelFormat::Nv12Luma,
            RawIrPixelFormat::YuyvLuma,
            RawIrPixelFormat::MjpgLuma,
        ] {
            assert_eq!(
                effective_isp_white_level_for_device("046d:085e", other_fmt, None),
                None
            );
            assert_eq!(
                effective_isp_white_level_for_device("046d:085e", other_fmt, Some(255)),
                Some(255)
            );
        }
        // ASUS UX5406S (3277:0059) and other sensors keep their declared 255 ceiling.
        assert_eq!(
            effective_isp_white_level_for_device("3277:0059", RawIrPixelFormat::Grey8, Some(255)),
            Some(255)
        );
        assert_eq!(
            effective_isp_white_level_for_device("invalid", RawIrPixelFormat::Grey8, Some(255)),
            Some(255)
        );

        // Verify flat_cross detects a sub-255 250-rail plateau cleanly while staying quiet on unclipped.
        let (w, h) = (120u32, 120u32);
        let bbox = [16.0_f32, 14.0, 104.0, 106.0];
        let lm = [
            [42.0_f32, 46.0],
            [78.0_f32, 46.0],
            [60.0_f32, 64.0],
            [46.0_f32, 84.0],
            [74.0_f32, 84.0],
        ];
        let mut img = vec![0u8; (w * h) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let tex = ((x * 13 + y * 29) % 37) as u8;
                img[y * (w as usize) + x] = 90u8.saturating_add(tex);
            }
        }
        let unclipped = RawIrFrameSnapshot {
            payload: img.clone(),
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_clean = evaluate_flat_cross_saturation(&unclipped, &bbox, &lm)
            .expect("unclipped 8-bit reading");
        assert!(!fc_clean.tight_washout_flagged);

        for y in 18..38usize {
            for x in 34..86usize {
                img[y * (w as usize) + x] = LOGITECH_BRIO_GREY8_ISP_RAIL;
            }
        }
        let clipped_250 = RawIrFrameSnapshot {
            payload: img,
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_250 = evaluate_flat_cross_saturation(&clipped_250, &bbox, &lm)
            .expect("250-rail clipped reading");
        assert!(fc_250.tight_washout_flagged);
        assert!(fc_250.tight_bright_frac > 0.10);
    }
}

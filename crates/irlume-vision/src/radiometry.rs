// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Linearized NIR radiometry and synchronous lock-in demodulation.
//!
//! Pure CPU-only implementation (zero `unsafe`, zero ONNX calls, zero RNG)
//! shared by shadow telemetry and offline ablation harnesses. Converts 8-bit
//! alternating strobe burst frames to linear normalized radiance, respects
//! attested saturation ceilings and `Grey16` session-shift clamping without
//! imposing a hard-coded `253` ceiling when `white_level` is absent, compensates
//! exposure/ISO ratios (or same-phase-only multiplicative border drift),
//! aligns same-phase `Lit -> Lit` frames via a bounded 2-level pyramid LK
//! tracker, interpolates motion onto bracketed `Dark` frames, and demodulates
//! active radiance with `SinglePair`, `DetrendedTriplet`, or
//! `DetrendedMultiCycle` kernels.

use crate::align::{Affine2, FaceCentroids3};

/// Default maximum allowed bracket span in microseconds (matches
/// `irlume_camera::MAX_AMBIENT_BRACKET_SPAN_US`).
pub const DEFAULT_MAX_BRACKET_SPAN_US: u64 = 300_000;

const MIN_EXPOSURE_RATIO: f64 = 0.25;
const MAX_EXPOSURE_RATIO: f64 = 4.0;
const MIN_TRIPLET_ALPHA: f64 = 0.05;
const MAX_TRIPLET_ALPHA: f64 = 0.95;
const MAX_PEDESTAL: f32 = 0.08;
const MIN_GAMMA: f32 = 0.4;
const MAX_GAMMA: f32 = 3.0;
const MAX_LK_SHIFT_PX: f64 = 8.0;
const MAX_SHIFT_FRAC: f64 = 0.12;
const MIN_LK_EIGEN: f64 = 1e-4;
const LK_MAX_COND: f64 = 1e4;
const LK_COARSE_IMPROVE_RATIO: f64 = 0.95;
const LK_MAX_ITERS_COARSE: usize = 8;
const LK_MAX_ITERS_FINE: usize = 10;
const LK_MIN_STEP: f64 = 1e-3;
const MAX_SAT_FRAC_ABSTAIN: f32 = 0.15;
const MAX_SAT_FRAC_EMISSIVE: f32 = 0.05;
const MIN_VALID_FACE_FRAC: f32 = 0.25;
const MIN_VALID_FACE_PIXELS: usize = 16;
const MIN_BORDER_PIXELS: usize = 8;
const HIGH_AMBIENT_THRESH: f32 = 0.25;
const ETA_MIN_WASHOUT: f32 = 0.15;
const EMISSIVE_SLOPE_MAX: f32 = 0.10;
const EMISSIVE_ETA_MAX: f32 = 0.10;
const SPECULAR_MED_MULT: f64 = 2.5;
const DARK_NGF_MIN_MEAN: f64 = 0.08;
const DARK_NGF_MIN_GRAD_RMS: f64 = 0.015;
const DARK_NGF_MIN_SCORE: f64 = 0.45;
const DARK_NGF_PROMINENCE: f64 = 0.05;
const MAD_TO_SIGMA: f64 = 1.4826;
const IMMERKAER_NORM: f64 = 6.0;
const VAR_REG: f64 = 1e-8;
const SNR_DENOM_FLOOR: f32 = 1e-4;
const ETA_DENOM_FLOOR: f32 = 1e-4;
const MIN_BORDER_REF: f64 = 1e-4;
const MIN_CONTRAST_FOR_AE_CHECK: f64 = 0.02;
const AE_CONTRAST_REL_TOL: f64 = 0.15;
const BORDER_RATIO_DEADBAND: f64 = 0.02;

/// Parametric inverse Camera Response Function (CRF) model mapping normalized
/// 8-bit code values to relative linear radiance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum InverseCrfModel {
    /// Identity linear response (`u`), default for linear `Grey16` and linear probes.
    Linear,
    /// Exact IEC 61966-2-1 inverse sRGB piecewise transfer function.
    SrgbPiecewise,
    /// Power-law inverse CRF `u^gamma`, with finite `gamma` clamped to `[0.4, 3.0]`.
    PowerGamma { gamma: f32 },
}

/// Code range of 8-bit input pixels before CRF inversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRange {
    /// Full range `[0, 255]`.
    Full0To255,
    /// Attested limited studio range `[16, 235]` (`white_level == Some(235)`).
    Limited16To235,
}

/// Precomputed 256-entry inverse-CRF lookup table and hardware black pedestal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InverseCrfLut {
    lut: [f32; 256],
    black_pedestal: f32,
}

impl InverseCrfLut {
    /// Build a 256-entry inverse-CRF LUT for `model`, `range`, and caller-attested
    /// `hardware_black_pedestal` (non-finite maps to `0.0`, finite values clamped
    /// to `[0.0, 0.08]`). Non-finite `PowerGamma` exponent defaults safely to `1.0`.
    #[must_use]
    pub fn new(model: InverseCrfModel, range: CodeRange, hardware_black_pedestal: f32) -> Self {
        let black_pedestal = if hardware_black_pedestal.is_finite() {
            hardware_black_pedestal.clamp(0.0, MAX_PEDESTAL)
        } else {
            0.0
        };
        let (black, white) = match range {
            CodeRange::Full0To255 => (0.0_f64, 255.0_f64),
            CodeRange::Limited16To235 => (16.0_f64, 235.0_f64),
        };
        let span = white - black;
        let mut lut = [0.0_f32; 256];
        for (i, entry) in lut.iter_mut().enumerate() {
            let u = ((i as f64 - black) / span).clamp(0.0, 1.0);
            let linear = match model {
                InverseCrfModel::Linear => u,
                InverseCrfModel::SrgbPiecewise => {
                    if u <= 0.04045 {
                        u / 12.92
                    } else {
                        ((u + 0.055) / 1.055).powf(2.4)
                    }
                }
                InverseCrfModel::PowerGamma { gamma } => {
                    let g = if gamma.is_finite() {
                        f64::from(gamma.clamp(MIN_GAMMA, MAX_GAMMA))
                    } else {
                        1.0
                    };
                    u.powf(g)
                }
            };
            *entry = linear as f32;
        }
        Self {
            lut,
            black_pedestal,
        }
    }

    /// Look up normalized raw linear radiance `L_raw(sample)` in `[0.0, 1.0]`.
    #[inline]
    #[must_use]
    pub fn lookup(&self, sample: u8) -> f32 {
        self.lut[usize::from(sample)]
    }

    /// Return the clamped hardware black pedestal `b_0` in `[0.0, 0.08]`.
    #[inline]
    #[must_use]
    pub fn black_pedestal(&self) -> f32 {
        self.black_pedestal
    }
}

/// Source used to normalize per-frame exposure and gain across a strobe burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExposureNormSource {
    /// Exact `(exposure_time_100ns * iso_speed)` ratio from UVC `MetadataId_CaptureStats`.
    CaptureStatsExposureAndIso,
    /// Exact `exposure_time_100ns` ratio from UVC `MetadataId_CaptureStats` (ISO absent).
    CaptureStatsExposureOnly,
    /// Same-phase border median ratio (`Lit_j / Lit_ref`, `Dark_j / Dark_ref`);
    /// inter-phase `Dark / Lit` ratio stays strictly `1.0`.
    SamePhaseBorderOnly,
    /// Uncompensated (`ratio = 1.0`).
    Uncompensated,
}

/// Synchronous lock-in demodulation kernel selected for a strobe burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockInKernel {
    /// Adjacent `Lit` and `Dark` pair (`N = 2`).
    SinglePair,
    /// Monotonic alternating triplet `(L, D, L)` or `(D, L, D)` (`N = 3`).
    DetrendedTriplet,
    /// Average of overlapping monotonic alternating triplets (`N >= 4`).
    DetrendedMultiCycle,
}

/// Reason why Track 2.1 radiometry abstained from downstream photometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhotometryAbstainReason {
    /// Empty, truncated, zero-dimension, or non-finite inputs.
    InvalidInput,
    /// Strobe metadata missing, inverted, or lacking both `Lit` and `Dark` frames.
    MissingOrInvertedStrobe,
    /// Timestamps non-monotonic, discontinuous, mismatched epoch/source, or span exceeded.
    InvalidTimestamps,
    /// Exposure/ISO ratio outside `[0.25, 4.0]` leaving no clean pair or triplet.
    ExposureTransient,
    /// `Grey16` session shift latched at `0` while `Lit` pixels clamped to `255`.
    Grey16ZeroShiftClamp,
    /// Saturated face skin fraction exceeded `0.15` or caller flagged tight washout.
    ExcessSaturation,
    /// High ambient irradiance with active-to-ambient ratio below threshold.
    SunlightWashoutLowSnr,
    /// Insufficient valid (unsaturated, in-bounds) face pixels after alignment.
    InsufficientValidSupport,
}

/// Per-frame active illumination phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BurstIllumination {
    /// Active illuminator fired for this frame.
    Lit,
    /// Active illuminator did not fire (ambient exposure).
    Dark,
}

/// Optional per-frame capture statistics mirroring UVC `MetadataId_CaptureStats`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BurstCaptureStats {
    /// Sensor exposure time in 100 ns units, when flagged and nonzero.
    pub exposure_time_100ns: Option<u64>,
    /// Unitless sensor ISO speed, when flagged and nonzero.
    pub iso_speed: Option<u32>,
}

/// One oriented 8-bit frame in a strobe burst passed to [`demodulate_strobe_burst`].
#[derive(Clone, Copy, Debug)]
pub struct BurstFrameInput<'a> {
    /// Oriented 8-bit greyscale pixels (`width * height`).
    pub pixels: &'a [u8],
    /// Strobe illumination phase (`Lit` or `Dark`).
    pub illumination: BurstIllumination,
    /// Optional per-frame UVC capture stats.
    pub capture_stats: Option<BurstCaptureStats>,
    /// Monotonic capture timestamp in microseconds.
    pub timestamp_us: u64,
    /// Stream epoch identifier (must match across all burst frames).
    pub stream_epoch: u64,
    /// Clock discontinuity flag (`true` fails timestamp validation).
    pub discontinuity: bool,
    /// Timestamp source tag (must match across all burst frames).
    pub timestamp_source_id: u8,
    /// Optional caller-supplied plateau mask (`1` = saturated plateau, `0` = valid).
    pub plateau_mask: Option<&'a [u8]>,
    /// Whether this frame is the preferred anchor `Lit` gate frame.
    pub is_gate_frame: bool,
    /// Optional pre-supplied facial centroids (currently unused; reserved for
    /// future caller-guided alignment).
    pub centroids: Option<FaceCentroids3>,
}

/// Caller context passed to [`demodulate_strobe_burst`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StrobeDemodContext {
    pub width: u32,
    pub height: u32,
    pub face_bbox: [f32; 4],
    pub lut: InverseCrfLut,
    pub white_level: Option<u8>,
    pub grey16_shift: Option<u32>,
    pub flat_cross_tight_washout: bool,
    pub metadata_inverted: bool,
    pub max_bracket_span_us: u64,
}

/// Summary radiometric quality metrics and abstention status from lock-in demodulation.
#[derive(Clone, Debug, PartialEq)]
pub struct RadiometricQuality {
    pub kernel: Option<LockInKernel>,
    pub exposure_norm_source: ExposureNormSource,
    pub n_lit: usize,
    pub n_dark: usize,
    pub valid_face_frac: f32,
    pub skin_saturated_frac: f32,
    pub grey16_zero_shift_clamp: bool,
    pub active_median: f32,
    pub ambient_median: f32,
    pub active_to_ambient_eta: f32,
    pub noise_sigma_delta_l: f32,
    pub noise_sigma_frame: f32,
    pub emva_snr_est: f32,
    pub strobe_cov_slope: f32,
    pub negative_active_frac: f32,
    pub emissive_display_anomaly: bool,
    pub abstain_reason: Option<PhotometryAbstainReason>,
}

impl RadiometricQuality {
    fn abstained(
        reason: PhotometryAbstainReason,
        n_lit: usize,
        n_dark: usize,
        exposure_norm_source: ExposureNormSource,
    ) -> Self {
        Self {
            kernel: None,
            exposure_norm_source,
            n_lit,
            n_dark,
            valid_face_frac: 0.0,
            skin_saturated_frac: 0.0,
            grey16_zero_shift_clamp: false,
            active_median: 0.0,
            ambient_median: 0.0,
            active_to_ambient_eta: 0.0,
            noise_sigma_delta_l: 0.0,
            noise_sigma_frame: 0.0,
            emva_snr_est: 0.0,
            strobe_cov_slope: 0.0,
            negative_active_frac: 0.0,
            emissive_display_anomaly: false,
            abstain_reason: Some(reason),
        }
    }
}

/// Output of [`demodulate_strobe_burst`].
///
/// Downstream photometry must check `quality.abstain_reason.is_none()` before
/// consuming `active_delta_l` or `ambient_l`.
#[derive(Clone, Debug, PartialEq)]
pub struct LinearLockInResult {
    pub width: u32,
    pub height: u32,
    /// Anchor `Lit` frame linearized normalized radiance (`width * height`).
    pub lit_ref_linear: Vec<f32>,
    /// Demodulated active radiance `Delta L_act` (`width * height`).
    pub active_delta_l: Vec<f32>,
    /// Estimated ambient radiance `L_amb` (`width * height`).
    pub ambient_l: Vec<f32>,
    /// Per-pixel validity mask (`1` = valid, `0` = invalid/saturated/out-of-bounds).
    pub valid_mask: Vec<u8>,
    /// Index of the anchor `Lit` frame in the input slice, when selected.
    pub anchor_idx: Option<usize>,
    /// Summary quality metrics and abstention status.
    pub quality: RadiometricQuality,
}

impl LinearLockInResult {
    fn empty_abstain(
        width: u32,
        height: u32,
        reason: PhotometryAbstainReason,
        n_lit: usize,
        n_dark: usize,
        exposure_norm_source: ExposureNormSource,
    ) -> Self {
        Self {
            width,
            height,
            lit_ref_linear: Vec::new(),
            active_delta_l: Vec::new(),
            ambient_l: Vec::new(),
            valid_mask: Vec::new(),
            anchor_idx: None,
            quality: RadiometricQuality::abstained(reason, n_lit, n_dark, exposure_norm_source),
        }
    }
}

/// Bilinearly warp a linearized `f32` frame with strict 4-tap validity propagation.
///
/// Maps each destination pixel `(x, y)` to source coordinates `(sx, sy)` via
/// `dst_to_src`. An output pixel is marked valid (`1`) only when `(sx, sy)` is
/// in-bounds (`[0, w - 1] x [0, h - 1]`) and every tap of its `2 x 2` bilinear
/// footprint is finite and valid in `src_valid` (at the exact rightmost or bottom
/// edge `sx == w - 1` or `sy == h - 1`, where the second tap has zero weight,
/// the edge index is reused so an exact identity warp preserves border pixels).
///
/// Returns `None` on zero dimensions, dimension overflow, mismatched buffer
/// lengths, or non-finite transform entries.
#[must_use]
pub fn warp_linear_affine_with_support(
    src: &[f32],
    src_valid: &[u8],
    w: u32,
    h: u32,
    dst_to_src: &Affine2,
) -> Option<(Vec<f32>, Vec<u8>)> {
    if w == 0 || h == 0 || !dst_to_src.m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let wu = usize::try_from(w).ok()?;
    let hu = usize::try_from(h).ok()?;
    let len = wu.checked_mul(hu)?;
    if src.len() != len || src_valid.len() != len {
        return None;
    }

    let max_x = f64::from(w - 1);
    let max_y = f64::from(h - 1);
    let wi = i64::from(w);
    let hi = i64::from(h);
    let m = dst_to_src.m;
    let (m0, m1, m2) = (f64::from(m[0]), f64::from(m[1]), f64::from(m[2]));
    let (m3, m4, m5) = (f64::from(m[3]), f64::from(m[4]), f64::from(m[5]));

    let mut out = vec![0.0_f32; len];
    let mut out_valid = vec![0u8; len];
    for y in 0..hu {
        let yf = y as f64;
        let row = y * wu;
        for x in 0..wu {
            let xf = x as f64;
            let sx = m0 * xf + m1 * yf + m2;
            let sy = m3 * xf + m4 * yf + m5;
            if !sx.is_finite()
                || !sy.is_finite()
                || sx < 0.0
                || sy < 0.0
                || sx > max_x
                || sy > max_y
            {
                continue;
            }
            let x0 = sx.floor() as i64;
            let y0 = sy.floor() as i64;
            if x0 < 0 || y0 < 0 || x0 >= wi || y0 >= hi {
                continue;
            }
            let x1 = if x0 == wi - 1 { x0 } else { x0 + 1 };
            let y1 = if y0 == hi - 1 { y0 } else { y0 + 1 };
            let i00 = y0 as usize * wu + x0 as usize;
            let i10 = y0 as usize * wu + x1 as usize;
            let i01 = y1 as usize * wu + x0 as usize;
            let i11 = y1 as usize * wu + x1 as usize;
            if src_valid[i00] == 0
                || src_valid[i10] == 0
                || src_valid[i01] == 0
                || src_valid[i11] == 0
            {
                continue;
            }
            let p00 = f64::from(src[i00]);
            let p10 = f64::from(src[i10]);
            let p01 = f64::from(src[i01]);
            let p11 = f64::from(src[i11]);
            if !(p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite()) {
                continue;
            }
            let fx = sx - x0 as f64;
            let fy = sy - y0 as f64;
            let top = p00 * (1.0 - fx) + p10 * fx;
            let bot = p01 * (1.0 - fx) + p11 * fx;
            let val = (top * (1.0 - fy) + bot * fy) as f32;
            if val.is_finite() {
                out[row + x] = val;
                out_valid[row + x] = 1;
            }
        }
    }
    Some((out, out_valid))
}

fn clamp_bbox_bounds(bbox: [f32; 4], w: u32, h: u32) -> Option<(usize, usize, usize, usize)> {
    if !bbox.iter().all(|v| v.is_finite()) || bbox[0] >= bbox[2] || bbox[1] >= bbox[3] {
        return None;
    }
    let wf = w as f32;
    let hf = h as f32;
    let x1 = bbox[0].floor().clamp(0.0, wf) as usize;
    let y1 = bbox[1].floor().clamp(0.0, hf) as usize;
    let x2 = bbox[2].ceil().clamp(0.0, wf) as usize;
    let y2 = bbox[3].ceil().clamp(0.0, hf) as usize;
    (x2 > x1 && y2 > y1).then_some((x1, y1, x2, y2))
}

fn sample_linear_if_valid(
    img: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
    sx: f64,
    sy: f64,
) -> Option<f64> {
    if !sx.is_finite() || !sy.is_finite() || sx < 0.0 || sy < 0.0 {
        return None;
    }
    let max_x = (w - 1) as f64;
    let max_y = (h - 1) as f64;
    if sx > max_x || sy > max_y {
        return None;
    }
    let x0 = sx.floor() as usize;
    let y0 = sy.floor() as usize;
    let x1 = if x0 == w - 1 { x0 } else { x0 + 1 };
    let y1 = if y0 == h - 1 { y0 } else { y0 + 1 };
    let i00 = y0 * w + x0;
    let i10 = y0 * w + x1;
    let i01 = y1 * w + x0;
    let i11 = y1 * w + x1;
    if valid[i00] == 0 || valid[i10] == 0 || valid[i01] == 0 || valid[i11] == 0 {
        return None;
    }
    let p00 = f64::from(img[i00]);
    let p10 = f64::from(img[i10]);
    let p01 = f64::from(img[i01]);
    let p11 = f64::from(img[i11]);
    if !(p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite()) {
        return None;
    }
    let fx = sx - x0 as f64;
    let fy = sy - y0 as f64;
    let top = p00 * (1.0 - fx) + p10 * fx;
    let bot = p01 * (1.0 - fx) + p11 * fx;
    let val = top * (1.0 - fy) + bot * fy;
    val.is_finite().then_some(val)
}

fn downsample_2x(
    img: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
) -> (Vec<f32>, Vec<u8>, usize, usize) {
    let dw = w / 2;
    let dh = h / 2;
    let mut out = vec![0.0_f32; dw * dh];
    let mut out_v = vec![0u8; dw * dh];
    for y in 0..dh {
        let sy = y * 2;
        for x in 0..dw {
            let sx = x * 2;
            let i00 = sy * w + sx;
            let i10 = i00 + 1;
            let i01 = i00 + w;
            let i11 = i01 + 1;
            if valid[i00] != 0 && valid[i10] != 0 && valid[i01] != 0 && valid[i11] != 0 {
                let p00 = f64::from(img[i00]);
                let p10 = f64::from(img[i10]);
                let p01 = f64::from(img[i01]);
                let p11 = f64::from(img[i11]);
                if p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite() {
                    out[y * dw + x] = (0.25 * (p00 + p10 + p01 + p11)) as f32;
                    out_v[y * dw + x] = 1;
                }
            }
        }
    }
    (out, out_v, dw, dh)
}

fn lk_mse(
    level: &LkLevel<'_>,
    roi: (usize, usize, usize, usize),
    dx: f64,
    dy: f64,
) -> Option<(f64, usize)> {
    let (x1, y1, x2, y2) = roi;
    let mut sum_diff = 0.0_f64;
    let mut sum_sq = 0.0_f64;
    let mut count = 0usize;
    for y in y1..y2 {
        for x in x1..x2 {
            let i = y * level.w + x;
            if level.anchor_valid[i] == 0 {
                continue;
            }
            let a = f64::from(level.anchor[i]);
            if !a.is_finite() {
                continue;
            }
            let Some(m) = sample_linear_if_valid(
                level.moving,
                level.moving_valid,
                level.w,
                level.h,
                x as f64 + dx,
                y as f64 + dy,
            ) else {
                continue;
            };
            let diff = a - m;
            sum_diff += diff;
            sum_sq += diff * diff;
            count += 1;
        }
    }
    if count < MIN_VALID_FACE_PIXELS {
        return None;
    }
    // Center residual so uniform additive ambient ramps between same-phase Lit
    // frames do not induce spurious motion estimates.
    let n = count as f64;
    let mean_diff = sum_diff / n;
    Some(((sum_sq / n - mean_diff * mean_diff).max(0.0), count))
}

#[derive(Clone, Copy)]
struct LkLevel<'a> {
    anchor: &'a [f32],
    anchor_valid: &'a [u8],
    moving: &'a [f32],
    moving_valid: &'a [u8],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    init: (f64, f64),
    max_shift: f64,
    max_iters: usize,
}

fn run_lk_level(level: LkLevel<'_>) -> Option<(f64, f64)> {
    let (x1, y1, x2, y2) = level.roi;
    if x2 <= x1 + 2 || y2 <= y1 + 2 {
        return None;
    }
    let rx1 = x1.max(1);
    let ry1 = y1.max(1);
    let rx2 = x2.min(level.w.saturating_sub(1));
    let ry2 = y2.min(level.h.saturating_sub(1));
    if rx2 <= rx1 || ry2 <= ry1 {
        return None;
    }

    // Build constant anchor structure tensor once (inverse-compositional LK).
    let mut hxx = 0.0_f64;
    let mut hxy = 0.0_f64;
    let mut hyy = 0.0_f64;
    let mut grad_count = 0usize;
    for y in ry1..ry2 {
        for x in rx1..rx2 {
            let i = y * level.w + x;
            let il = i - 1;
            let ir = i + 1;
            let iu = i - level.w;
            let id = i + level.w;
            if level.anchor_valid[i] == 0
                || level.anchor_valid[il] == 0
                || level.anchor_valid[ir] == 0
                || level.anchor_valid[iu] == 0
                || level.anchor_valid[id] == 0
            {
                continue;
            }
            let gx = 0.5 * (f64::from(level.anchor[ir]) - f64::from(level.anchor[il]));
            let gy = 0.5 * (f64::from(level.anchor[id]) - f64::from(level.anchor[iu]));
            if !(gx.is_finite() && gy.is_finite()) {
                continue;
            }
            hxx += gx * gx;
            hxy += gx * gy;
            hyy += gy * gy;
            grad_count += 1;
        }
    }
    if grad_count < MIN_VALID_FACE_PIXELS {
        return None;
    }
    let trace = hxx + hyy;
    let disc = ((hxx - hyy) * (hxx - hyy) + 4.0 * hxy * hxy).sqrt();
    let lambda_min = 0.5 * (trace - disc);
    let lambda_max = 0.5 * (trace + disc);
    if !lambda_min.is_finite()
        || !lambda_max.is_finite()
        || lambda_min <= MIN_LK_EIGEN * grad_count as f64
        || lambda_max > LK_MAX_COND * lambda_min
    {
        return None;
    }

    let (mut dx, mut dy) = level.init;
    let (mut best_mse, _) = lk_mse(&level, (rx1, ry1, rx2, ry2), dx, dy)?;

    for _ in 0..level.max_iters {
        let mut bx_raw = 0.0_f64;
        let mut by_raw = 0.0_f64;
        let mut sum_gx = 0.0_f64;
        let mut sum_gy = 0.0_f64;
        let mut sum_r = 0.0_f64;
        let mut valid_n = 0usize;
        for y in ry1..ry2 {
            for x in rx1..rx2 {
                let i = y * level.w + x;
                let il = i - 1;
                let ir = i + 1;
                let iu = i - level.w;
                let id = i + level.w;
                if level.anchor_valid[i] == 0
                    || level.anchor_valid[il] == 0
                    || level.anchor_valid[ir] == 0
                    || level.anchor_valid[iu] == 0
                    || level.anchor_valid[id] == 0
                {
                    continue;
                }
                let Some(m) = sample_linear_if_valid(
                    level.moving,
                    level.moving_valid,
                    level.w,
                    level.h,
                    x as f64 + dx,
                    y as f64 + dy,
                ) else {
                    continue;
                };
                let gx = 0.5 * (f64::from(level.anchor[ir]) - f64::from(level.anchor[il]));
                let gy = 0.5 * (f64::from(level.anchor[id]) - f64::from(level.anchor[iu]));
                let r = f64::from(level.anchor[i]) - m;
                if !(gx.is_finite() && gy.is_finite() && r.is_finite()) {
                    continue;
                }
                bx_raw += gx * r;
                by_raw += gy * r;
                sum_gx += gx;
                sum_gy += gy;
                sum_r += r;
                valid_n += 1;
            }
        }
        if valid_n < MIN_VALID_FACE_PIXELS {
            break;
        }
        let mean_r = sum_r / valid_n as f64;
        let bx = bx_raw - mean_r * sum_gx;
        let by = by_raw - mean_r * sum_gy;
        let scale = valid_n as f64 / grad_count as f64;
        let sxx = hxx * scale;
        let sxy = hxy * scale;
        let syy = hyy * scale;
        let det = sxx * syy - sxy * sxy;
        if !det.is_finite() || det <= 1e-12 {
            break;
        }
        let step_x = (syy * bx - sxy * by) / det;
        let step_y = (-sxy * bx + sxx * by) / det;
        if !step_x.is_finite() || !step_y.is_finite() {
            break;
        }
        let cand_dx = (dx + step_x).clamp(-level.max_shift, level.max_shift);
        let cand_dy = (dy + step_y).clamp(-level.max_shift, level.max_shift);
        let Some((cand_mse, _)) = lk_mse(&level, (rx1, ry1, rx2, ry2), cand_dx, cand_dy) else {
            break;
        };
        if cand_mse <= best_mse {
            let moved = (cand_dx - dx).hypot(cand_dy - dy);
            dx = cand_dx;
            dy = cand_dy;
            best_mse = cand_mse;
            if moved < LK_MIN_STEP {
                break;
            }
        } else {
            break;
        }
    }

    (dx.is_finite() && dy.is_finite()).then_some((dx, dy))
}

/// Align a same-phase linearized frame (`moving`) onto `anchor` inside
/// `face_bbox` using a bounded 2-level pyramid translational Gauss-Newton
/// Lucas-Kanade tracker (zero ONNX calls).
///
/// Returns `dst_to_src` mapping anchor pixel coordinates `(x, y)` to moving
/// pixel coordinates `(x + dx, y + dy)`, bounded to `+-8 px` per axis and
/// `12%` of `max(width, height)`. Fails closed to `None` on invalid inputs,
/// insufficient gradient energy (such as flat/noisy patches), or singular
/// structure tensors.
#[must_use]
pub fn align_burst_frame_same_phase(
    anchor: &[f32],
    anchor_valid: &[u8],
    moving: &[f32],
    moving_valid: &[u8],
    width: u32,
    height: u32,
    face_bbox: [f32; 4],
) -> Option<Affine2> {
    if width == 0 || height == 0 {
        return None;
    }
    let wu = usize::try_from(width).ok()?;
    let hu = usize::try_from(height).ok()?;
    let len = wu.checked_mul(hu)?;
    if anchor.len() != len
        || anchor_valid.len() != len
        || moving.len() != len
        || moving_valid.len() != len
    {
        return None;
    }
    let roi = clamp_bbox_bounds(face_bbox, width, height)?;
    let max_shift = MAX_LK_SHIFT_PX.min(MAX_SHIFT_FRAC * f64::from(width.max(height)));
    if !max_shift.is_finite() || max_shift <= 0.0 {
        return None;
    }

    let mut init_dx = 0.0_f64;
    let mut init_dy = 0.0_f64;
    if wu >= 16 && hu >= 16 {
        let (a1, av1, w1, h1) = downsample_2x(anchor, anchor_valid, wu, hu);
        let (m1, mv1, _, _) = downsample_2x(moving, moving_valid, wu, hu);
        let roi1 = (roi.0 / 2, roi.1 / 2, roi.2 / 2, roi.3 / 2);
        let max_c = (max_shift * 0.5).floor() as i32;
        if roi1.2 > roi1.0 + 2 && roi1.3 > roi1.1 + 2 && max_c >= 1 {
            let coarse = LkLevel {
                anchor: &a1,
                anchor_valid: &av1,
                moving: &m1,
                moving_valid: &mv1,
                w: w1,
                h: h1,
                roi: roi1,
                init: (0.0, 0.0),
                max_shift: max_shift * 0.5,
                max_iters: LK_MAX_ITERS_COARSE,
            };
            let zero_mse = lk_mse(&coarse, roi1, 0.0, 0.0).map(|(e, _)| e);
            let mut best = zero_mse.map(|e| (0.0_f64, 0.0_f64, e));
            for cy in -max_c..=max_c {
                for cx in -max_c..=max_c {
                    if cx == 0 && cy == 0 {
                        continue;
                    }
                    let (fx, fy) = (f64::from(cx), f64::from(cy));
                    if let Some((mse, _)) = lk_mse(&coarse, roi1, fx, fy) {
                        match best {
                            None => best = Some((fx, fy, mse)),
                            Some((_, _, be)) if mse < be => best = Some((fx, fy, mse)),
                            Some(_) => {}
                        }
                    }
                }
            }
            if let Some((cx, cy, best_mse)) = best {
                let accept_coarse = match zero_mse {
                    Some(ze) => (cx == 0.0 && cy == 0.0) || best_mse < LK_COARSE_IMPROVE_RATIO * ze,
                    None => true,
                };
                let seed = if accept_coarse { (cx, cy) } else { (0.0, 0.0) };
                if let Some((dx1, dy1)) = run_lk_level(LkLevel {
                    init: seed,
                    ..coarse
                }) {
                    init_dx = (dx1 * 2.0).clamp(-max_shift, max_shift);
                    init_dy = (dy1 * 2.0).clamp(-max_shift, max_shift);
                } else if accept_coarse {
                    init_dx = (cx * 2.0).clamp(-max_shift, max_shift);
                    init_dy = (cy * 2.0).clamp(-max_shift, max_shift);
                }
            }
        }
    }

    let (dx, dy) = run_lk_level(LkLevel {
        anchor,
        anchor_valid,
        moving,
        moving_valid,
        w: wu,
        h: hu,
        roi,
        init: (init_dx, init_dy),
        max_shift,
        max_iters: LK_MAX_ITERS_FINE,
    })?;
    if !dx.is_finite() || !dy.is_finite() || dx.abs() > max_shift || dy.abs() > max_shift {
        return None;
    }
    Some(Affine2 {
        m: [1.0, 0.0, dx as f32, 0.0, 1.0, dy as f32],
    })
}

fn normalized_gradients(
    img: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
    eval_roi: (usize, usize, usize, usize),
    stat_roi: (usize, usize, usize, usize),
) -> Option<(Vec<[f64; 2]>, Vec<u8>, f64)> {
    let rx1 = eval_roi.0.max(1);
    let ry1 = eval_roi.1.max(1);
    let rx2 = eval_roi.2.min(w.saturating_sub(1));
    let ry2 = eval_roi.3.min(h.saturating_sub(1));
    if rx2 <= rx1 || ry2 <= ry1 {
        return None;
    }

    let mut raw = vec![[0.0_f64; 2]; w * h];
    let mut grad_valid = vec![0u8; w * h];
    let mut mags = Vec::with_capacity((stat_roi.2 - stat_roi.0) * (stat_roi.3 - stat_roi.1));
    let mut sum_sq = 0.0_f64;
    for y in ry1..ry2 {
        let in_stat_y = y >= stat_roi.1 && y < stat_roi.3;
        for x in rx1..rx2 {
            let mut ok = true;
            for dy in 0..3usize {
                for dx in 0..3usize {
                    let idx = (y + dy - 1) * w + (x + dx - 1);
                    if valid[idx] == 0 || !img[idx].is_finite() {
                        ok = false;
                    }
                }
            }
            if !ok {
                continue;
            }
            let at = |xx: usize, yy: usize| f64::from(img[yy * w + xx]);
            let gx = (at(x + 1, y - 1) + 2.0 * at(x + 1, y) + at(x + 1, y + 1))
                - (at(x - 1, y - 1) + 2.0 * at(x - 1, y) + at(x - 1, y + 1));
            let gy = (at(x - 1, y + 1) + 2.0 * at(x, y + 1) + at(x + 1, y + 1))
                - (at(x - 1, y - 1) + 2.0 * at(x, y - 1) + at(x + 1, y - 1));
            let gx = gx * 0.125;
            let gy = gy * 0.125;
            let mag = gx.hypot(gy);
            raw[y * w + x] = [gx, gy];
            grad_valid[y * w + x] = 1;
            if in_stat_y && x >= stat_roi.0 && x < stat_roi.2 {
                mags.push(mag);
                sum_sq += mag * mag;
            }
        }
    }
    if mags.len() < MIN_VALID_FACE_PIXELS {
        return None;
    }
    let grad_rms = (sum_sq / mags.len() as f64).sqrt();
    mags.sort_by(f64::total_cmp);
    let p90 = mags[(mags.len() - 1) * 9 / 10];
    let eta = (0.05 * p90).max(1e-3);
    let eta2 = eta * eta;
    for (g, &gv) in raw.iter_mut().zip(grad_valid.iter()) {
        if gv != 0 {
            let denom = (g[0] * g[0] + g[1] * g[1] + eta2).sqrt();
            g[0] /= denom;
            g[1] /= denom;
        }
    }
    Some((raw, grad_valid, grad_rms))
}

/// Contrast-invariant squared NGF translation fallback for unbracketed `Dark`
/// frames that have sufficient ambient brightness and gradient energy. Never
/// runs brightness-constancy LK across `Lit` vs `Dark`.
fn align_dark_frame_ngf(
    anchor_lit: &[f32],
    anchor_valid: &[u8],
    dark: &[f32],
    dark_valid: &[u8],
    width: u32,
    height: u32,
    face_bbox: [f32; 4],
) -> Option<Affine2> {
    let wu = usize::try_from(width).ok()?;
    let hu = usize::try_from(height).ok()?;
    let roi = clamp_bbox_bounds(face_bbox, width, height)?;

    // Check dark ROI mean brightness so dim indoor frames always keep identity.
    let mut sum = 0.0_f64;
    let mut cnt = 0usize;
    for y in roi.1..roi.3 {
        for x in roi.0..roi.2 {
            let i = y * wu + x;
            if dark_valid[i] != 0 && dark[i].is_finite() {
                sum += f64::from(dark[i]);
                cnt += 1;
            }
        }
    }
    if cnt < MIN_VALID_FACE_PIXELS || (sum / cnt as f64) < DARK_NGF_MIN_MEAN {
        return None;
    }

    let max_shift = MAX_LK_SHIFT_PX.min(MAX_SHIFT_FRAC * f64::from(width.max(height)));
    let max_i = max_shift.floor() as i32;
    let pad = max_i.max(0) as usize;
    // Evaluate dark gradients over the padded search region so candidate shifts
    // do not shrink the overlap window and bias peaks toward ROI edges.
    let padded_roi = (
        roi.0.saturating_sub(pad),
        roi.1.saturating_sub(pad),
        (roi.2 + pad).min(wu),
        (roi.3 + pad).min(hu),
    );
    let (g_lit, gv_lit, _) = normalized_gradients(anchor_lit, anchor_valid, wu, hu, roi, roi)?;
    let (g_dark, gv_dark, dark_grad_rms) =
        normalized_gradients(dark, dark_valid, wu, hu, padded_roi, roi)?;
    if dark_grad_rms < DARK_NGF_MIN_GRAD_RMS {
        return None;
    }
    let score_at = |dx: i32, dy: i32| -> Option<f64> {
        let mut s = 0.0_f64;
        let mut n = 0usize;
        for y in roi.1..roi.3 {
            let sy = y as i64 + i64::from(dy);
            if sy < 0 || sy >= hu as i64 {
                continue;
            }
            for x in roi.0..roi.2 {
                let sx = x as i64 + i64::from(dx);
                if sx < 0 || sx >= wu as i64 {
                    continue;
                }
                let il = y * wu + x;
                let id = sy as usize * wu + sx as usize;
                if gv_lit[il] == 0 || gv_dark[id] == 0 {
                    continue;
                }
                let dot = g_lit[il][0] * g_dark[id][0] + g_lit[il][1] * g_dark[id][1];
                s += dot * dot;
                n += 1;
            }
        }
        (n >= MIN_VALID_FACE_PIXELS).then_some(s / n as f64)
    };

    let id_score = score_at(0, 0)?;
    let mut best = (0i32, 0i32, id_score);
    for dy in -max_i..=max_i {
        for dx in -max_i..=max_i {
            if dx == 0 && dy == 0 {
                continue;
            }
            if let Some(sc) = score_at(dx, dy) {
                if sc > best.2 {
                    best = (dx, dy, sc);
                }
            }
        }
    }
    if best.2 < DARK_NGF_MIN_SCORE
        || (best.0 != 0 || best.1 != 0) && best.2 < id_score + DARK_NGF_PROMINENCE
    {
        return None;
    }
    Some(Affine2 {
        m: [1.0, 0.0, best.0 as f32, 0.0, 1.0, best.1 as f32],
    })
}

fn identity_affine() -> Affine2 {
    Affine2 {
        m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
    }
}

fn interpolate_affine(a: &Affine2, b: &Affine2, alpha: f64) -> Affine2 {
    let oma = 1.0 - alpha;
    let mut m = [0.0_f32; 6];
    for (dst, (&ma, &mb)) in m.iter_mut().zip(a.m.iter().zip(b.m.iter())) {
        *dst = (oma * f64::from(ma) + alpha * f64::from(mb)) as f32;
    }
    Affine2 { m }
}

fn median_f64(vals: &mut [f64]) -> Option<f64> {
    if vals.is_empty() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let len = vals.len();
    let mid = len / 2;
    let (_, upper_mid, _) = vals.select_nth_unstable_by(mid, f64::total_cmp);
    if len % 2 == 1 {
        Some(*upper_mid)
    } else {
        let hi = *upper_mid;
        let lo = vals[..mid].iter().copied().max_by(f64::total_cmp)?;
        Some(0.5 * (lo + hi))
    }
}

fn roi_border_and_face_medians(
    img: &[f32],
    valid: &[u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    h: usize,
) -> (Option<f64>, Option<f64>) {
    let (x1, y1, x2, y2) = roi;
    let mut border = Vec::new();
    let mut face = Vec::new();
    for y in 0..h {
        let in_y = y >= y1 && y < y2;
        let row = y * w;
        for x in 0..w {
            let idx = row + x;
            if valid[idx] == 0 {
                continue;
            }
            let v = f64::from(img[idx]);
            if !v.is_finite() {
                continue;
            }
            if in_y && x >= x1 && x < x2 {
                face.push(v);
            } else {
                border.push(v);
            }
        }
    }
    let b_med = (border.len() >= MIN_BORDER_PIXELS)
        .then(|| median_f64(&mut border))
        .flatten();
    let f_med = (face.len() >= MIN_VALID_FACE_PIXELS)
        .then(|| median_f64(&mut face))
        .flatten();
    (b_med, f_med)
}

fn build_sat_mask(
    frame: &BurstFrameInput<'_>,
    len: usize,
    white_level: Option<u8>,
    grey16_shift: Option<u32>,
) -> (Vec<u8>, bool) {
    let sat_thresh = white_level.map(|wl| wl.saturating_sub(2));
    let check_g16 = grey16_shift == Some(0) && frame.illumination == BurstIllumination::Lit;
    let mut valid = vec![1u8; len];
    let mut g16_clamped = false;
    for (p, &px) in frame.pixels.iter().enumerate() {
        let by_wl = sat_thresh.is_some_and(|t| px >= t);
        let by_plateau = frame.plateau_mask.is_some_and(|m| m[p] != 0);
        let by_g16 = check_g16 && px == 255;
        if by_g16 {
            g16_clamped = true;
        }
        if by_wl || by_plateau || by_g16 {
            valid[p] = 0;
        }
    }
    (valid, g16_clamped)
}

fn validate_burst_timestamps(frames: &[BurstFrameInput<'_>], max_span_us: u64) -> bool {
    if max_span_us == 0 || frames.is_empty() {
        return false;
    }
    let epoch0 = frames[0].stream_epoch;
    let src0 = frames[0].timestamp_source_id;
    let mut prev_ts = frames[0].timestamp_us;
    if frames[0].discontinuity {
        return false;
    }
    for f in &frames[1..] {
        if f.discontinuity
            || f.stream_epoch != epoch0
            || f.timestamp_source_id != src0
            || f.timestamp_us <= prev_ts
        {
            return false;
        }
        prev_ts = f.timestamp_us;
    }
    prev_ts.saturating_sub(frames[0].timestamp_us) < max_span_us
}

fn choose_anchor_lit(frames: &[BurstFrameInput<'_>]) -> Option<usize> {
    let mid = frames.len() / 2;
    let gate_lit = frames
        .iter()
        .enumerate()
        .filter(|(_, f)| f.illumination == BurstIllumination::Lit && f.is_gate_frame)
        .min_by_key(|(idx, _)| idx.abs_diff(mid))
        .map(|(idx, _)| idx);
    if gate_lit.is_some() {
        return gate_lit;
    }
    let lits: Vec<usize> = frames
        .iter()
        .enumerate()
        .filter_map(|(i, f)| (f.illumination == BurstIllumination::Lit).then_some(i))
        .collect();
    lits.get(lits.len() / 2).copied()
}

fn compute_exposure_scales(
    frames: &[BurstFrameInput<'_>],
    raw_linear: &[Vec<f32>],
    raw_valid: &[Vec<u8>],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    anchor_idx: usize,
) -> (Vec<f64>, Vec<bool>, ExposureNormSource) {
    let n = frames.len();
    let mut scales = vec![1.0_f64; n];
    let mut transient = vec![false; n];

    let anchor_stats = frames[anchor_idx].capture_stats;
    let anchor_exp = anchor_stats.and_then(|s| s.exposure_time_100ns.filter(|&v| v > 0));
    let anchor_iso = anchor_stats.and_then(|s| s.iso_speed.filter(|&v| v > 0));

    let has_other_exp_and_iso = anchor_exp.is_some()
        && anchor_iso.is_some()
        && frames.iter().enumerate().any(|(i, f)| {
            i != anchor_idx
                && f.capture_stats.is_some_and(|s| {
                    s.exposure_time_100ns.is_some_and(|v| v > 0)
                        && s.iso_speed.is_some_and(|v| v > 0)
                })
        });
    if has_other_exp_and_iso {
        if let (Some(t_ref), Some(g_ref)) = (anchor_exp, anchor_iso) {
            let denom = t_ref as f64 * g_ref as f64;
            for (i, f) in frames.iter().enumerate() {
                if i == anchor_idx {
                    continue;
                }
                match f.capture_stats.and_then(|s| {
                    let t = s.exposure_time_100ns.filter(|&v| v > 0)?;
                    let g = s.iso_speed.filter(|&v| v > 0)?;
                    Some((t as f64 * g as f64) / denom)
                }) {
                    Some(ratio)
                        if ratio.is_finite()
                            && (MIN_EXPOSURE_RATIO..=MAX_EXPOSURE_RATIO).contains(&ratio) =>
                    {
                        scales[i] = ratio;
                    }
                    _ => transient[i] = true,
                }
            }
            return (
                scales,
                transient,
                ExposureNormSource::CaptureStatsExposureAndIso,
            );
        }
    }

    let has_other_exp = anchor_exp.is_some()
        && frames.iter().enumerate().any(|(i, f)| {
            i != anchor_idx
                && f.capture_stats
                    .is_some_and(|s| s.exposure_time_100ns.is_some_and(|v| v > 0))
        });
    if has_other_exp {
        if let Some(t_ref) = anchor_exp {
            let denom = t_ref as f64;
            for (i, f) in frames.iter().enumerate() {
                if i == anchor_idx {
                    continue;
                }
                match f
                    .capture_stats
                    .and_then(|s| s.exposure_time_100ns.filter(|&v| v > 0))
                    .map(|t| t as f64 / denom)
                {
                    Some(ratio)
                        if ratio.is_finite()
                            && (MIN_EXPOSURE_RATIO..=MAX_EXPOSURE_RATIO).contains(&ratio) =>
                    {
                        scales[i] = ratio;
                    }
                    _ => transient[i] = true,
                }
            }
            return (
                scales,
                transient,
                ExposureNormSource::CaptureStatsExposureOnly,
            );
        }
    }

    // SamePhaseBorderOnly: never divide Dark by Lit border median!
    // Also check that a non-unit same-phase border ratio reflects multiplicative
    // exposure/gain scaling rather than additive ambient flicker drift.
    let dark_ref_idx = frames
        .iter()
        .position(|f| f.illumination == BurstIllumination::Dark);
    let n_lit = frames
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Lit)
        .count();
    let n_dark = n - n_lit;
    let mut used_border = false;

    for (phase, phase_ref) in [
        (BurstIllumination::Lit, Some(anchor_idx)),
        (BurstIllumination::Dark, dark_ref_idx),
    ] {
        let Some(ref_idx) = phase_ref else {
            continue;
        };
        let (Some(b_ref), f_ref_opt) =
            roi_border_and_face_medians(&raw_linear[ref_idx], &raw_valid[ref_idx], w, roi, h)
        else {
            continue;
        };
        if b_ref <= MIN_BORDER_REF {
            continue;
        }
        if (phase == BurstIllumination::Lit && n_lit >= 2)
            || (phase == BurstIllumination::Dark && n_dark >= 2)
        {
            used_border = true;
        }
        let c_ref = f_ref_opt.map(|f_med| f_med - b_ref);
        for (i, f) in frames.iter().enumerate() {
            if i == ref_idx || f.illumination != phase {
                continue;
            }
            let (Some(b_k), f_k_opt) =
                roi_border_and_face_medians(&raw_linear[i], &raw_valid[i], w, roi, h)
            else {
                continue;
            };
            let ratio = b_k / b_ref;
            if !ratio.is_finite()
                || !(MIN_EXPOSURE_RATIO..=MAX_EXPOSURE_RATIO).contains(&ratio)
                || (ratio - 1.0).abs() <= BORDER_RATIO_DEADBAND
            {
                continue;
            }
            // Confirm multiplicative AE scaling against face-over-border contrast so
            // additive ambient linear ramps (50/60 Hz flicker) keep ratio 1.0.
            let multiplicative = match (c_ref, f_k_opt) {
                (Some(cr), Some(fk)) if cr.abs() >= MIN_CONTRAST_FOR_AE_CHECK => {
                    let c_ratio = (fk - b_k) / cr;
                    c_ratio.is_finite() && (c_ratio - ratio).abs() <= AE_CONTRAST_REL_TOL * ratio
                }
                _ => false,
            };
            if multiplicative {
                scales[i] = ratio;
            }
        }
    }

    let source = if used_border {
        ExposureNormSource::SamePhaseBorderOnly
    } else {
        ExposureNormSource::Uncompensated
    };
    (scales, transient, source)
}

#[derive(Clone, Copy)]
struct TripletSpec {
    i0: usize,
    i1: usize,
    i2: usize,
    alpha: f64,
    first_is_lit: bool,
}

enum SelectedKernel {
    Triplets {
        kind: LockInKernel,
        triplets: Vec<TripletSpec>,
    },
    SinglePair {
        lit_idx: usize,
        dark_idx: usize,
    },
}

fn select_lock_in_kernel(
    frames: &[BurstFrameInput<'_>],
    transient: &[bool],
    anchor_idx: usize,
) -> Option<SelectedKernel> {
    let mut triplets = Vec::new();
    for j in 0..frames.len().saturating_sub(2) {
        if transient[j] || transient[j + 1] || transient[j + 2] {
            continue;
        }
        let f0 = frames[j].illumination;
        let f1 = frames[j + 1].illumination;
        let f2 = frames[j + 2].illumination;
        let alternating = (f0 == f2) && (f0 != f1);
        if !alternating {
            continue;
        }
        let span = frames[j + 2]
            .timestamp_us
            .saturating_sub(frames[j].timestamp_us);
        if span == 0 {
            continue;
        }
        let alpha = frames[j + 1]
            .timestamp_us
            .saturating_sub(frames[j].timestamp_us) as f64
            / span as f64;
        if !(MIN_TRIPLET_ALPHA..=MAX_TRIPLET_ALPHA).contains(&alpha) {
            continue;
        }
        triplets.push(TripletSpec {
            i0: j,
            i1: j + 1,
            i2: j + 2,
            alpha,
            first_is_lit: f0 == BurstIllumination::Lit,
        });
    }

    if triplets.len() >= 2 {
        return Some(SelectedKernel::Triplets {
            kind: LockInKernel::DetrendedMultiCycle,
            triplets,
        });
    }
    if triplets.len() == 1 {
        return Some(SelectedKernel::Triplets {
            kind: LockInKernel::DetrendedTriplet,
            triplets,
        });
    }

    let mut best_pair: Option<(usize, usize, usize)> = None;
    for j in 0..frames.len().saturating_sub(1) {
        if transient[j] || transient[j + 1] {
            continue;
        }
        let a = frames[j].illumination;
        let b = frames[j + 1].illumination;
        if a == b {
            continue;
        }
        let (lit_idx, dark_idx) = if a == BurstIllumination::Lit {
            (j, j + 1)
        } else {
            (j + 1, j)
        };
        let dist = lit_idx.abs_diff(anchor_idx);
        match best_pair {
            None => best_pair = Some((lit_idx, dark_idx, dist)),
            Some((_, _, best_dist)) if dist < best_dist => {
                best_pair = Some((lit_idx, dark_idx, dist));
            }
            Some(_) => {}
        }
    }
    best_pair.map(|(lit_idx, dark_idx, _)| SelectedKernel::SinglePair { lit_idx, dark_idx })
}

struct TemporalNoiseInput<'a> {
    frames: &'a [BurstFrameInput<'a>],
    aligned: &'a [Vec<f32>],
    aligned_valid: &'a [Vec<u8>],
    valid: &'a [u8],
    transient: &'a [bool],
    w: usize,
    roi: (usize, usize, usize, usize),
    anchor_idx: usize,
}

/// Estimate single-frame noise from centered same-phase differences
/// `d = aligned[b] - aligned[a]`, subtracting `median(d)` so spatially uniform
/// temporal ambient ramps cancel cleanly.
///
/// Note: under sub-pixel motion, bilinear resampling attenuates variance on the
/// warped frame and can slightly underestimate `noise_sigma_frame`.
fn estimate_temporal_sigma_frame(input: &TemporalNoiseInput<'_>) -> Option<f64> {
    let pick_pair = |phase: BurstIllumination, pref: Option<usize>| -> Option<(usize, usize)> {
        let idxs: Vec<usize> = input
            .frames
            .iter()
            .enumerate()
            .filter_map(|(i, f)| (!input.transient[i] && f.illumination == phase).then_some(i))
            .collect();
        if idxs.len() < 2 {
            return None;
        }
        let a = pref.filter(|p| idxs.contains(p)).unwrap_or(idxs[0]);
        let b = idxs
            .into_iter()
            .filter(|&i| i != a)
            .min_by_key(|&i| i.abs_diff(a))?;
        Some((a, b))
    };

    let (a, b) = pick_pair(BurstIllumination::Lit, Some(input.anchor_idx))
        .or_else(|| pick_pair(BurstIllumination::Dark, None))?;
    let mut diffs = Vec::new();
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        for x in input.roi.0..input.roi.2 {
            let idx = row + x;
            if input.valid[idx] == 0
                || input.aligned_valid[a][idx] == 0
                || input.aligned_valid[b][idx] == 0
            {
                continue;
            }
            let d = f64::from(input.aligned[b][idx]) - f64::from(input.aligned[a][idx]);
            if d.is_finite() {
                diffs.push(d);
            }
        }
    }
    if diffs.len() < MIN_VALID_FACE_PIXELS {
        return None;
    }
    let med_d = median_f64(&mut diffs)?;
    for v in &mut diffs {
        *v = (*v - med_d).abs();
    }
    let mad = median_f64(&mut diffs)?;
    Some((MAD_TO_SIGMA / std::f64::consts::SQRT_2) * mad)
}

fn estimate_immerkaer_sigma_delta_l(
    delta_l: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
) -> Option<f64> {
    let rx1 = roi.0.max(1);
    let ry1 = roi.1.max(1);
    let rx2 = roi.2.min(w.saturating_sub(1));
    let ry2 = roi.3.min(h.saturating_sub(1));
    if rx2 <= rx1 || ry2 <= ry1 {
        return None;
    }
    let mut res = Vec::new();
    for y in ry1..ry2 {
        for x in rx1..rx2 {
            let mut ok = true;
            for dy in 0..3usize {
                for dx in 0..3usize {
                    let idx = (y + dy - 1) * w + (x + dx - 1);
                    if valid[idx] == 0 || !delta_l[idx].is_finite() {
                        ok = false;
                    }
                }
            }
            if !ok {
                continue;
            }
            let at = |xx: usize, yy: usize| f64::from(delta_l[yy * w + xx]);
            let conv = at(x - 1, y - 1) - 2.0 * at(x, y - 1) + at(x + 1, y - 1)
                - 2.0 * at(x - 1, y)
                + 4.0 * at(x, y)
                - 2.0 * at(x + 1, y)
                + at(x - 1, y + 1)
                - 2.0 * at(x, y + 1)
                + at(x + 1, y + 1);
            res.push(conv.abs());
        }
    }
    if res.len() < MIN_VALID_FACE_PIXELS {
        return None;
    }
    let med = median_f64(&mut res)?;
    Some((MAD_TO_SIGMA / IMMERKAER_NORM) * med)
}

struct CovSlopeInput<'a> {
    active_delta_l: &'a [f32],
    lit_ref: &'a [f32],
    lit_ref_valid: &'a [u8],
    valid: &'a [u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    w_ref: f64,
    sigma_frame: f64,
}

fn compute_strobe_cov_slope(input: &CovSlopeInput<'_>) -> (f64, f64) {
    let mut lit_vals = Vec::new();
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        for x in input.roi.0..input.roi.2 {
            let idx = row + x;
            if input.valid[idx] != 0
                && input.lit_ref_valid[idx] != 0
                && input.lit_ref[idx].is_finite()
                && input.active_delta_l[idx].is_finite()
            {
                lit_vals.push(f64::from(input.lit_ref[idx]));
            }
        }
    }
    let Some(lit_med) = median_f64(&mut lit_vals) else {
        return (0.0, 0.0);
    };
    let spec_thresh = if lit_med > 1e-4 {
        SPECULAR_MED_MULT * lit_med
    } else {
        f64::INFINITY
    };

    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut count = 0usize;
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        for x in input.roi.0..input.roi.2 {
            let idx = row + x;
            if input.valid[idx] == 0 || input.lit_ref_valid[idx] == 0 {
                continue;
            }
            let x_val = f64::from(input.lit_ref[idx]);
            let y_val = f64::from(input.active_delta_l[idx]);
            if !x_val.is_finite() || !y_val.is_finite() || x_val > spec_thresh {
                continue;
            }
            sum_x += x_val;
            sum_y += y_val;
            count += 1;
        }
    }
    if count < MIN_VALID_FACE_PIXELS {
        return (0.0, 0.0);
    }
    let mean_x = sum_x / count as f64;
    let mean_y = sum_y / count as f64;
    let mut var_x = 0.0_f64;
    let mut cov_xy = 0.0_f64;
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        for x in input.roi.0..input.roi.2 {
            let idx = row + x;
            if input.valid[idx] == 0 || input.lit_ref_valid[idx] == 0 {
                continue;
            }
            let x_val = f64::from(input.lit_ref[idx]);
            let y_val = f64::from(input.active_delta_l[idx]);
            if !x_val.is_finite() || !y_val.is_finite() || x_val > spec_thresh {
                continue;
            }
            let dx = x_val - mean_x;
            let dy = y_val - mean_y;
            var_x += dx * dx;
            cov_xy += dx * dy;
        }
    }
    var_x /= count as f64;
    cov_xy /= count as f64;
    let slope = (cov_xy - input.w_ref * input.sigma_frame * input.sigma_frame) / (var_x + VAR_REG);
    (slope, var_x.max(0.0).sqrt())
}

/// Demodulate an alternating NIR strobe burst in linear radiance space.
///
/// Validates frame dimensions, strobe metadata, and `TimestampObservation`
/// invariants, linearizes pixels via `ctx.lut`, masks saturation strictly
/// according to `ctx.white_level` / per-frame `plateau_mask` / `ctx.grey16_shift`
/// (never imposing a hard-coded `253` ceiling when `white_level` is `None`),
/// normalizes exposure/ISO ratios (holding inter-phase ratio at `1.0` when
/// `CaptureStats` is absent), aligns same-phase `Lit -> Lit` frames via
/// [`align_burst_frame_same_phase`], interpolates transforms onto bracketed
/// `Dark` frames (falling back to contrast-invariant NGF or identity for
/// unbracketed `Dark` frames), and selects `DetrendedMultiCycle`,
/// `DetrendedTriplet`, or `SinglePair`.
#[must_use]
pub fn demodulate_strobe_burst(
    frames: &[BurstFrameInput<'_>],
    ctx: &StrobeDemodContext,
) -> LinearLockInResult {
    let (w, h) = (ctx.width, ctx.height);
    if w == 0 || h == 0 || frames.is_empty() {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidInput,
            0,
            0,
            ExposureNormSource::Uncompensated,
        );
    }
    let (Ok(wu), Ok(hu)) = (usize::try_from(w), usize::try_from(h)) else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidInput,
            0,
            0,
            ExposureNormSource::Uncompensated,
        );
    };
    let Some(len) = wu.checked_mul(hu) else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidInput,
            0,
            0,
            ExposureNormSource::Uncompensated,
        );
    };
    let Some(roi) = clamp_bbox_bounds(ctx.face_bbox, w, h) else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidInput,
            0,
            0,
            ExposureNormSource::Uncompensated,
        );
    };
    for f in frames {
        if f.pixels.len() != len || f.plateau_mask.is_some_and(|m| m.len() != len) {
            return LinearLockInResult::empty_abstain(
                w,
                h,
                PhotometryAbstainReason::InvalidInput,
                0,
                0,
                ExposureNormSource::Uncompensated,
            );
        }
    }

    let n_lit = frames
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Lit)
        .count();
    let n_dark = frames.len() - n_lit;

    if ctx.metadata_inverted || n_lit == 0 || n_dark == 0 {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::MissingOrInvertedStrobe,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    }
    if !validate_burst_timestamps(frames, ctx.max_bracket_span_us) {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidTimestamps,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    }

    let Some(anchor_idx) = choose_anchor_lit(frames) else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::MissingOrInvertedStrobe,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    };

    // Build saturation masks and raw linearized radiance buffers.
    let pedestal = ctx.lut.black_pedestal();
    let mut raw_linear = Vec::with_capacity(frames.len());
    let mut raw_valid = Vec::with_capacity(frames.len());
    let mut grey16_zero_shift_clamp = false;
    for f in frames {
        let (mask, g16) = build_sat_mask(f, len, ctx.white_level, ctx.grey16_shift);
        if g16 {
            grey16_zero_shift_clamp = true;
        }
        let lin: Vec<f32> = f
            .pixels
            .iter()
            .map(|&px| (ctx.lut.lookup(px) - pedestal).max(0.0))
            .collect();
        raw_linear.push(lin);
        raw_valid.push(mask);
    }

    // Exposure/ISO normalization (or safe SamePhaseBorderOnly fallback).
    let (scales, transient, exposure_norm_source) =
        compute_exposure_scales(frames, &raw_linear, &raw_valid, wu, hu, roi, anchor_idx);
    let mut norm_linear = Vec::with_capacity(frames.len());
    for (lin, &scale) in raw_linear.iter().zip(scales.iter()) {
        let inv_s = (1.0 / scale) as f32;
        norm_linear.push(lin.iter().map(|&v| v * inv_s).collect::<Vec<f32>>());
    }

    let Some(selection) = select_lock_in_kernel(frames, &transient, anchor_idx) else {
        let reason = if transient.iter().any(|&t| t) {
            PhotometryAbstainReason::ExposureTransient
        } else {
            PhotometryAbstainReason::MissingOrInvertedStrobe
        };
        return LinearLockInResult::empty_abstain(
            w,
            h,
            reason,
            n_lit,
            n_dark,
            exposure_norm_source,
        );
    };

    // Same-phase Lit -> Lit alignment, then bracketed interpolation or NGF/identity for Dark.
    let mut transforms: Vec<Affine2> = vec![identity_affine(); frames.len()];
    for (i, f) in frames.iter().enumerate() {
        if i == anchor_idx || transient[i] || f.illumination != BurstIllumination::Lit {
            continue;
        }
        if let Some(t) = align_burst_frame_same_phase(
            &norm_linear[anchor_idx],
            &raw_valid[anchor_idx],
            &norm_linear[i],
            &raw_valid[i],
            w,
            h,
            ctx.face_bbox,
        ) {
            transforms[i] = t;
        }
    }
    for (i, f) in frames.iter().enumerate() {
        if transient[i] || f.illumination != BurstIllumination::Dark {
            continue;
        }
        let prev_lit = (0..i)
            .rev()
            .find(|&j| !transient[j] && frames[j].illumination == BurstIllumination::Lit);
        let next_lit = ((i + 1)..frames.len())
            .find(|&j| !transient[j] && frames[j].illumination == BurstIllumination::Lit);
        if let (Some(lp), Some(ln)) = (prev_lit, next_lit) {
            let span = frames[ln]
                .timestamp_us
                .saturating_sub(frames[lp].timestamp_us);
            if span > 0 {
                let alpha = frames[i]
                    .timestamp_us
                    .saturating_sub(frames[lp].timestamp_us) as f64
                    / span as f64;
                if (0.0..=1.0).contains(&alpha) {
                    transforms[i] = interpolate_affine(&transforms[lp], &transforms[ln], alpha);
                    continue;
                }
            }
        }
        if let Some(t) = align_dark_frame_ngf(
            &norm_linear[anchor_idx],
            &raw_valid[anchor_idx],
            &norm_linear[i],
            &raw_valid[i],
            w,
            h,
            ctx.face_bbox,
        ) {
            transforms[i] = t;
        }
    }

    // Warp participating frames in linear space with strict 4-tap validity propagation.
    let mut aligned = Vec::with_capacity(frames.len());
    let mut aligned_valid = Vec::with_capacity(frames.len());
    for i in 0..frames.len() {
        if i == anchor_idx || transient[i] {
            aligned.push(norm_linear[i].clone());
            aligned_valid.push(raw_valid[i].clone());
        } else if let Some((wf, wv)) =
            warp_linear_affine_with_support(&norm_linear[i], &raw_valid[i], w, h, &transforms[i])
        {
            aligned.push(wf);
            aligned_valid.push(wv);
        } else {
            aligned.push(norm_linear[i].clone());
            aligned_valid.push(raw_valid[i].clone());
        }
    }

    // Compute exact per-frame kernel weights, active_delta_l, ambient_l, and combined valid_mask.
    let mut weights = vec![0.0_f64; frames.len()];
    let mut active_delta_l = vec![0.0_f32; len];
    let mut ambient_l = vec![0.0_f32; len];
    let mut valid_mask = vec![1u8; len];
    let mut participating = vec![false; frames.len()];

    let kernel = match selection {
        SelectedKernel::Triplets { kind, triplets } => {
            let inv_m = 1.0 / triplets.len() as f64;
            for tr in &triplets {
                participating[tr.i0] = true;
                participating[tr.i1] = true;
                participating[tr.i2] = true;
                let oma = 1.0 - tr.alpha;
                if tr.first_is_lit {
                    weights[tr.i0] += oma * inv_m;
                    weights[tr.i1] -= inv_m;
                    weights[tr.i2] += tr.alpha * inv_m;
                } else {
                    weights[tr.i0] -= oma * inv_m;
                    weights[tr.i1] += inv_m;
                    weights[tr.i2] -= tr.alpha * inv_m;
                }
            }
            for (i, &is_p) in participating.iter().enumerate() {
                if !is_p {
                    continue;
                }
                for (dst, &sv) in valid_mask.iter_mut().zip(aligned_valid[i].iter()) {
                    *dst &= sv;
                }
            }
            for p in 0..len {
                if valid_mask[p] == 0 {
                    continue;
                }
                let mut act = 0.0_f64;
                let mut amb = 0.0_f64;
                for tr in &triplets {
                    let v0 = f64::from(aligned[tr.i0][p]);
                    let v1 = f64::from(aligned[tr.i1][p]);
                    let v2 = f64::from(aligned[tr.i2][p]);
                    let oma = 1.0 - tr.alpha;
                    if tr.first_is_lit {
                        act += oma * v0 - v1 + tr.alpha * v2;
                        amb += v1;
                    } else {
                        let interp_dark = oma * v0 + tr.alpha * v2;
                        act += v1 - interp_dark;
                        amb += interp_dark;
                    }
                }
                active_delta_l[p] = (act * inv_m) as f32;
                ambient_l[p] = (amb * inv_m) as f32;
            }
            kind
        }
        SelectedKernel::SinglePair { lit_idx, dark_idx } => {
            participating[lit_idx] = true;
            participating[dark_idx] = true;
            weights[lit_idx] = 1.0;
            weights[dark_idx] = -1.0;
            for p in 0..len {
                let ok = aligned_valid[lit_idx][p] & aligned_valid[dark_idx][p];
                valid_mask[p] = ok;
                if ok != 0 {
                    let l_val = f64::from(aligned[lit_idx][p]);
                    let d_val = f64::from(aligned[dark_idx][p]);
                    active_delta_l[p] = (l_val - d_val) as f32;
                    ambient_l[p] = d_val as f32;
                }
            }
            LockInKernel::SinglePair
        }
    };

    // Measure face coverage, saturation fraction, active/ambient medians, and negative fraction.
    let face_total = (roi.2 - roi.0) * (roi.3 - roi.1);
    let mut face_sat_count = 0usize;
    let mut face_valid_count = 0usize;
    let mut neg_count = 0usize;
    let mut active_vals = Vec::with_capacity(face_total);
    let mut ambient_vals = Vec::with_capacity(face_total);
    for y in roi.1..roi.3 {
        let row = y * wu;
        for x in roi.0..roi.2 {
            let p = row + x;
            let any_sat = participating
                .iter()
                .enumerate()
                .any(|(i, &is_p)| is_p && raw_valid[i][p] == 0);
            if any_sat {
                face_sat_count += 1;
            }
            if valid_mask[p] != 0 {
                face_valid_count += 1;
                let a = f64::from(active_delta_l[p]);
                let m = f64::from(ambient_l[p]);
                if a < 0.0 {
                    neg_count += 1;
                }
                active_vals.push(a);
                ambient_vals.push(m);
            }
        }
    }

    let valid_face_frac = if face_total > 0 {
        face_valid_count as f32 / face_total as f32
    } else {
        0.0
    };
    let skin_saturated_frac = if face_total > 0 {
        face_sat_count as f32 / face_total as f32
    } else {
        0.0
    };
    let negative_active_frac = if face_valid_count > 0 {
        neg_count as f32 / face_valid_count as f32
    } else {
        0.0
    };
    let active_median = median_f64(&mut active_vals).unwrap_or(0.0) as f32;
    let ambient_median = median_f64(&mut ambient_vals).unwrap_or(0.0) as f32;
    let active_to_ambient_eta = active_median.max(0.0) / ambient_median.max(ETA_DENOM_FLOOR);

    // Consistent difference-frame noise floor (temporal for >=2 same-phase frames, else Immerkaer).
    let g_w = weights.iter().map(|&wk| wk * wk).sum::<f64>().sqrt();
    let (noise_sigma_delta_l, noise_sigma_frame) = if let Some(sf) =
        estimate_temporal_sigma_frame(&TemporalNoiseInput {
            frames,
            aligned: &aligned,
            aligned_valid: &aligned_valid,
            valid: &valid_mask,
            transient: &transient,
            w: wu,
            roi,
            anchor_idx,
        }) {
        ((g_w * sf) as f32, sf as f32)
    } else if let Some(sd) =
        estimate_immerkaer_sigma_delta_l(&active_delta_l, &valid_mask, wu, hu, roi)
    {
        let sf = if g_w > 0.0 { sd / g_w } else { 0.0 };
        (sd as f32, sf as f32)
    } else {
        (0.0, 0.0)
    };
    let emva_snr_est = active_median / (noise_sigma_delta_l + SNR_DENOM_FLOOR);

    // Correlate against a disjoint aligned Lit frame when available (w_ref = 0.0),
    // otherwise anchor_idx with exact shared-frame noise debiasing.
    let cov_ref_idx = frames
        .iter()
        .enumerate()
        .find_map(|(i, f)| {
            (!transient[i] && f.illumination == BurstIllumination::Lit && weights[i] == 0.0)
                .then_some(i)
        })
        .unwrap_or(anchor_idx);
    let cov_w_ref = weights[cov_ref_idx];
    let (strobe_cov_slope_f64, lit_std) = compute_strobe_cov_slope(&CovSlopeInput {
        active_delta_l: &active_delta_l,
        lit_ref: &aligned[cov_ref_idx],
        lit_ref_valid: &aligned_valid[cov_ref_idx],
        valid: &valid_mask,
        w: wu,
        roi,
        w_ref: cov_w_ref,
        sigma_frame: f64::from(noise_sigma_frame),
    });
    let strobe_cov_slope = strobe_cov_slope_f64 as f32;

    let (ambient_border_med, _) = roi_border_and_face_medians(&ambient_l, &valid_mask, wu, roi, hu);
    let border_is_dark_or_contrasty = ambient_border_med
        .is_some_and(|b| f64::from(ambient_median) / b.max(0.01) > 1.5 || b < 0.15);
    let well_textured = lit_std > 1.5 * f64::from(noise_sigma_frame).max(1e-4);

    let abstain_reason = if grey16_zero_shift_clamp {
        Some(PhotometryAbstainReason::Grey16ZeroShiftClamp)
    } else if skin_saturated_frac > MAX_SAT_FRAC_ABSTAIN || ctx.flat_cross_tight_washout {
        Some(PhotometryAbstainReason::ExcessSaturation)
    } else if face_valid_count < MIN_VALID_FACE_PIXELS || valid_face_frac < MIN_VALID_FACE_FRAC {
        Some(PhotometryAbstainReason::InsufficientValidSupport)
    } else if ambient_median >= HIGH_AMBIENT_THRESH
        && active_to_ambient_eta < ETA_MIN_WASHOUT
        && !border_is_dark_or_contrasty
    {
        Some(PhotometryAbstainReason::SunlightWashoutLowSnr)
    } else {
        None
    };

    let emissive_display_anomaly = abstain_reason.is_none()
        && skin_saturated_frac < MAX_SAT_FRAC_EMISSIVE
        && well_textured
        && border_is_dark_or_contrasty
        && strobe_cov_slope < EMISSIVE_SLOPE_MAX
        && active_to_ambient_eta < EMISSIVE_ETA_MAX;

    LinearLockInResult {
        width: w,
        height: h,
        lit_ref_linear: aligned[anchor_idx].clone(),
        active_delta_l,
        ambient_l,
        valid_mask,
        anchor_idx: Some(anchor_idx),
        quality: RadiometricQuality {
            kernel: Some(kernel),
            exposure_norm_source,
            n_lit,
            n_dark,
            valid_face_frac,
            skin_saturated_frac,
            grey16_zero_shift_clamp,
            active_median,
            ambient_median,
            active_to_ambient_eta,
            noise_sigma_delta_l,
            noise_sigma_frame,
            emva_snr_est,
            strobe_cov_slope,
            negative_active_frac,
            emissive_display_anomaly,
            abstain_reason,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DetRng(u64);

    impl DetRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_uniform_open01(&mut self) -> f64 {
            let v = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
            v.clamp(1e-12, 1.0 - 1e-12)
        }

        fn next_normal(&mut self) -> f64 {
            let u1 = self.next_uniform_open01();
            let u2 = self.next_uniform_open01();
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        }
    }

    fn quantize_u8(v: f64) -> u8 {
        (v * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn encode_gamma_u8(linear: f64, gamma: f64) -> u8 {
        let l = linear.clamp(0.0, 1.0);
        (l.powf(1.0 / gamma) * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn make_face_frame(w: u32, h: u32, mut f: impl FnMut(usize, usize) -> u8) -> Vec<u8> {
        let mut out = vec![0u8; (w * h) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                out[y * w as usize + x] = f(x, y);
            }
        }
        out
    }

    fn frame_input(
        pixels: &[u8],
        illumination: BurstIllumination,
        timestamp_us: u64,
        capture_stats: Option<BurstCaptureStats>,
        is_gate_frame: bool,
    ) -> BurstFrameInput<'_> {
        BurstFrameInput {
            pixels,
            illumination,
            capture_stats,
            timestamp_us,
            stream_epoch: 1,
            discontinuity: false,
            timestamp_source_id: 0,
            plateau_mask: None,
            is_gate_frame,
            centroids: None,
        }
    }

    #[test]
    fn inverse_crf_lut_linearizes_gamma_and_studio_range() {
        let gamma = 2.2_f64;
        let l_act = 0.05_f64;
        let l_amb_low = 0.16_f64;
        let l_amb_high = 0.64_f64; // 4x ambient jump

        // Raw gamma-encoded subtraction suffers > 50% attenuation error (analytic
        // 50.4%, u8-quantized 50.0% at these exact levels).
        let cont_raw_low = (l_amb_low + l_act).powf(1.0 / gamma) - l_amb_low.powf(1.0 / gamma);
        let cont_raw_high = (l_amb_high + l_act).powf(1.0 / gamma) - l_amb_high.powf(1.0 / gamma);
        let cont_raw_err = (cont_raw_high - cont_raw_low).abs() / cont_raw_low;
        assert!(
            cont_raw_err > 0.50,
            "expected analytic raw gamma error > 50%, got {cont_raw_err}"
        );
        let raw_low = f64::from(encode_gamma_u8(l_amb_low + l_act, gamma))
            - f64::from(encode_gamma_u8(l_amb_low, gamma));
        let raw_high = f64::from(encode_gamma_u8(l_amb_high + l_act, gamma))
            - f64::from(encode_gamma_u8(l_amb_high, gamma));
        let raw_err = (raw_high - raw_low).abs() / raw_low;
        assert!(
            raw_err >= 0.50,
            "expected quantized raw gamma error >= 50%, got {raw_err}"
        );

        // Inverse-CRF linearized subtraction drops error below 3%.
        let lut = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            0.0,
        );
        let lin_low = lut.lookup(encode_gamma_u8(l_amb_low + l_act, gamma))
            - lut.lookup(encode_gamma_u8(l_amb_low, gamma));
        let lin_high = lut.lookup(encode_gamma_u8(l_amb_high + l_act, gamma))
            - lut.lookup(encode_gamma_u8(l_amb_high, gamma));
        let lin_err = (lin_high - lin_low).abs() / lin_low;
        assert!(
            lin_err < 0.03,
            "expected linearized error < 3%, got {lin_err}"
        );

        // IEC 61966-2-1 inverse sRGB piecewise knots.
        let srgb = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
        assert_eq!(srgb.lookup(0), 0.0);
        let u10 = 10.0_f64 / 255.0; // <= 0.04045 linear toe
        assert!((f64::from(srgb.lookup(10)) - u10 / 12.92).abs() < 1e-6);
        let u11 = 11.0_f64 / 255.0; // > 0.04045 power branch
        assert!((f64::from(srgb.lookup(11)) - ((u11 + 0.055) / 1.055).powf(2.4)).abs() < 1e-6);
        let u128 = 128.0_f64 / 255.0;
        assert!((f64::from(srgb.lookup(128)) - ((u128 + 0.055) / 1.055).powf(2.4)).abs() < 1e-6);
        assert!((srgb.lookup(255) - 1.0).abs() < 1e-6);

        // Studio limited range [16, 235].
        let studio = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Limited16To235, 0.0);
        assert_eq!(studio.lookup(0), 0.0);
        assert_eq!(studio.lookup(16), 0.0);
        assert!((studio.lookup(235) - 1.0).abs() < 1e-6);
        assert_eq!(studio.lookup(255), 1.0);

        // Pedestal clamp and NaN gamma guard.
        let ped = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: f32::NAN },
            CodeRange::Full0To255,
            0.5,
        );
        assert!((ped.black_pedestal() - 0.08).abs() < 1e-6);
        assert!((ped.lookup(128) - 128.0 / 255.0).abs() < 1e-6);
        let nan_ped = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, f32::NAN);
        assert_eq!(nan_ped.black_pedestal(), 0.0);
    }

    #[test]
    fn saturation_mask_respects_358_and_grey16_zero_shift_guard() {
        let (w, h) = (32u32, 32u32);
        let bbox = [4.0, 4.0, 28.0, 28.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);

        // white_level == Some(235) masks >= 233 and keeps 232 valid.
        let mut lit_235 = vec![120u8; (w * h) as usize];
        let dark_235 = vec![20u8; (w * h) as usize];
        let idx_keep = 10 * w as usize + 10;
        let idx_mask = 10 * w as usize + 11;
        lit_235[idx_keep] = 232;
        lit_235[idx_mask] = 233;
        let frames = [
            frame_input(&lit_235, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&dark_235, BurstIllumination::Dark, 17_000, None, false),
        ];
        let ctx_235 = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(235),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res_235 = demodulate_strobe_burst(&frames, &ctx_235);
        assert_eq!(res_235.valid_mask[idx_keep], 1);
        assert_eq!(res_235.valid_mask[idx_mask], 0);
        assert!(!res_235.quality.grey16_zero_shift_clamp);

        // white_level == None MUST NOT hard-code 253 ceiling.
        let mut lit_unattested = vec![100u8; (w * h) as usize];
        lit_unattested[idx_keep] = 254;
        let frames_u = [
            frame_input(&lit_unattested, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&dark_235, BurstIllumination::Dark, 17_000, None, false),
        ];
        let ctx_none = StrobeDemodContext {
            white_level: None,
            ..ctx_235
        };
        let res_none = demodulate_strobe_burst(&frames_u, &ctx_none);
        assert_eq!(
            res_none.valid_mask[idx_keep], 1,
            "white_level == None must not apply a hard-coded 253 ceiling"
        );
        assert_eq!(res_none.quality.abstain_reason, None);

        // Caller plateau mask still masks flagged pixels when white_level == None.
        let mut pmask = vec![0u8; (w * h) as usize];
        pmask[idx_mask] = 1;
        let mut f0 = frame_input(&lit_unattested, BurstIllumination::Lit, 1_000, None, true);
        f0.plateau_mask = Some(&pmask);
        let res_pm = demodulate_strobe_burst(
            &[
                f0,
                frame_input(&dark_235, BurstIllumination::Dark, 17_000, None, false),
            ],
            &ctx_none,
        );
        assert_eq!(res_pm.valid_mask[idx_keep], 1);
        assert_eq!(res_pm.valid_mask[idx_mask], 0);

        // grey16_shift == Some(0) with Lit pixel clamped to 255 triggers guard and abstains.
        let mut lit_clamp = vec![90u8; (w * h) as usize];
        lit_clamp[idx_mask] = 255;
        let frames_clamp = [
            frame_input(&dark_235, BurstIllumination::Dark, 1_000, None, false),
            frame_input(&lit_clamp, BurstIllumination::Lit, 17_000, None, true),
        ];
        let ctx_g16 = StrobeDemodContext {
            white_level: None,
            grey16_shift: Some(0),
            ..ctx_235
        };
        let res_g16 = demodulate_strobe_burst(&frames_clamp, &ctx_g16);
        assert!(res_g16.quality.grey16_zero_shift_clamp);
        assert_eq!(res_g16.valid_mask[idx_mask], 0);
        assert_eq!(
            res_g16.quality.abstain_reason,
            Some(PhotometryAbstainReason::Grey16ZeroShiftClamp)
        );

        // grey16_shift == Some(0) without any 255 in Lit does not trigger.
        let lit_noclamp = vec![200u8; (w * h) as usize];
        let res_g16_ok = demodulate_strobe_burst(
            &[
                frame_input(&lit_noclamp, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&dark_235, BurstIllumination::Dark, 17_000, None, false),
            ],
            &ctx_g16,
        );
        assert!(!res_g16_ok.quality.grey16_zero_shift_clamp);
        assert_eq!(res_g16_ok.quality.abstain_reason, None);
    }

    #[test]
    fn exposure_ratio_uses_capture_stats_and_never_divides_dark_by_lit_border() {
        let (w, h) = (32u32, 32u32);
        let bbox = [8.0, 8.0, 24.0, 24.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let l_amb = 0.20_f64;
        let l_act = 0.25_f64;
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };

        // CaptureStats (t_on * g_on) / (t_off * g_off) across [0.5x..1.5x].
        for ratio in [0.5_f64, 0.75, 1.0, 1.5] {
            let t_ref = 100_000u64;
            let g_ref = 200u32;
            let t_dark = (t_ref as f64 * ratio).round() as u64;
            let lit = vec![quantize_u8(l_amb + l_act); (w * h) as usize];
            let dark = vec![quantize_u8(l_amb * ratio); (w * h) as usize];
            let frames = [
                frame_input(
                    &lit,
                    BurstIllumination::Lit,
                    1_000,
                    Some(BurstCaptureStats {
                        exposure_time_100ns: Some(t_ref),
                        iso_speed: Some(g_ref),
                    }),
                    true,
                ),
                frame_input(
                    &dark,
                    BurstIllumination::Dark,
                    17_000,
                    Some(BurstCaptureStats {
                        exposure_time_100ns: Some(t_dark),
                        iso_speed: Some(g_ref),
                    }),
                    false,
                ),
            ];
            let res = demodulate_strobe_burst(&frames, &ctx);
            assert_eq!(res.quality.abstain_reason, None);
            assert_eq!(
                res.quality.exposure_norm_source,
                ExposureNormSource::CaptureStatsExposureAndIso
            );
            let err = (f64::from(res.quality.active_median) - l_act).abs() / l_act;
            assert!(err < 0.02, "ratio {ratio}: active error {err} >= 2%");
        }

        // > 4x jump is rejected as ExposureTransient.
        let lit = vec![quantize_u8(l_amb + l_act); (w * h) as usize];
        let dark = vec![quantize_u8(l_amb); (w * h) as usize];
        let bad_frames = [
            frame_input(
                &lit,
                BurstIllumination::Lit,
                1_000,
                Some(BurstCaptureStats {
                    exposure_time_100ns: Some(100_000),
                    iso_speed: Some(100),
                }),
                true,
            ),
            frame_input(
                &dark,
                BurstIllumination::Dark,
                17_000,
                Some(BurstCaptureStats {
                    exposure_time_100ns: Some(500_000),
                    iso_speed: Some(100),
                }),
                false,
            ),
        ];
        let res_bad = demodulate_strobe_burst(&bad_frames, &ctx);
        assert_eq!(
            res_bad.quality.abstain_reason,
            Some(PhotometryAbstainReason::ExposureTransient)
        );

        // Indoor scene with active-lit background and NO CaptureStats:
        // L_amb_bg = 0.05, L_act_bg = 0.05 -> Lit_bg = 0.10, Dark_bg = 0.05.
        // SamePhaseBorderOnly MUST keep inter-phase ratio = 1.0 (never doubling Dark).
        let l_amb_face = 0.12_f64;
        let l_act_face = 0.30_f64;
        let in_face = |x: usize, y: usize| (8..24).contains(&x) && (8..24).contains(&y);
        let lit_bg = make_face_frame(w, h, |x, y| {
            quantize_u8(if in_face(x, y) {
                l_amb_face + l_act_face
            } else {
                0.05 + 0.05
            })
        });
        let dark_bg = make_face_frame(w, h, |x, y| {
            quantize_u8(if in_face(x, y) { l_amb_face } else { 0.05 })
        });
        let lit_bg_2 = lit_bg.clone();
        let bg_frames = [
            frame_input(&lit_bg, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&dark_bg, BurstIllumination::Dark, 17_000, None, false),
            frame_input(&lit_bg_2, BurstIllumination::Lit, 33_000, None, false),
        ];
        let res_bg = demodulate_strobe_burst(&bg_frames, &ctx);
        assert_eq!(
            res_bg.quality.exposure_norm_source,
            ExposureNormSource::SamePhaseBorderOnly
        );
        assert!(
            (f64::from(res_bg.quality.ambient_median) - l_amb_face).abs() < 0.015,
            "ambient_median {} was corrupted by cross-phase border normalization",
            res_bg.quality.ambient_median
        );
        assert!(
            (f64::from(res_bg.quality.active_median) - l_act_face).abs() < 0.015,
            "active_median {} wrong under lit background",
            res_bg.quality.active_median
        );
    }

    #[test]
    fn detrended_triplet_and_multicycle_annihilate_linear_ramp_and_boost_snr() {
        let (w, h) = (48u32, 48u32);
        let bbox = [6.0, 6.0, 42.0, 42.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };

        // Asymmetric DetrendedTriplet (alpha = 0.35) with pure linear drift a + b*t.
        let t0 = 0.0_f64;
        let t1 = 35_000.0_f64;
        let t2 = 100_000.0_f64;
        let a_base = 51.0_f64 / 255.0; // 0.20 exact
        let b_step = 100.0_f64 / 255.0; // b * t1 = 35/255 exact, b * t2 = 100/255 exact
        let act_exact = 60.0_f64 / 255.0;
        let l0 = vec![quantize_u8(a_base + act_exact); (w * h) as usize];
        let d1 = vec![quantize_u8(a_base + 0.35 * b_step); (w * h) as usize];
        let l2 = vec![quantize_u8(a_base + b_step + act_exact); (w * h) as usize];

        let ldl = [
            frame_input(&l0, BurstIllumination::Lit, t0 as u64, None, true),
            frame_input(&d1, BurstIllumination::Dark, t1 as u64, None, false),
            frame_input(&l2, BurstIllumination::Lit, t2 as u64, None, false),
        ];
        let res_ldl = demodulate_strobe_burst(&ldl, &ctx);
        assert_eq!(res_ldl.quality.kernel, Some(LockInKernel::DetrendedTriplet));
        let err_ldl = (f64::from(res_ldl.quality.active_median) - act_exact).abs();
        assert!(err_ldl < 1e-5, "LDL drift residual {err_ldl} >= 1e-5");
        assert!(
            (f64::from(res_ldl.quality.ambient_median) - (a_base + 0.35 * b_step)).abs() < 1e-5
        );
        // I1 regression: spatially uniform linear ramp must not inflate temporal noise or slope.
        assert!(
            res_ldl.quality.noise_sigma_frame < 1e-5,
            "LDL ramp inflated noise_sigma_frame to {}",
            res_ldl.quality.noise_sigma_frame
        );
        assert!(
            res_ldl.quality.noise_sigma_delta_l < 1e-5,
            "LDL ramp inflated noise_sigma_delta_l to {}",
            res_ldl.quality.noise_sigma_delta_l
        );
        assert!(
            res_ldl.quality.emva_snr_est > 100.0,
            "LDL ramp collapsed emva_snr_est to {}",
            res_ldl.quality.emva_snr_est
        );
        assert!(
            res_ldl.quality.strobe_cov_slope.is_finite()
                && res_ldl.quality.strobe_cov_slope.abs() < 1e-5,
            "LDL ramp corrupted flat strobe_cov_slope to {}",
            res_ldl.quality.strobe_cov_slope
        );

        // Also test (D, L, D) with asymmetric alpha = 0.35.
        let d0 = vec![quantize_u8(a_base); (w * h) as usize];
        let l1 = vec![quantize_u8(a_base + 0.35 * b_step + act_exact); (w * h) as usize];
        let d2 = vec![quantize_u8(a_base + b_step); (w * h) as usize];
        let dld = [
            frame_input(&d0, BurstIllumination::Dark, t0 as u64, None, false),
            frame_input(&l1, BurstIllumination::Lit, t1 as u64, None, true),
            frame_input(&d2, BurstIllumination::Dark, t2 as u64, None, false),
        ];
        let res_dld = demodulate_strobe_burst(&dld, &ctx);
        assert_eq!(res_dld.quality.kernel, Some(LockInKernel::DetrendedTriplet));
        let err_dld = (f64::from(res_dld.quality.active_median) - act_exact).abs();
        assert!(err_dld < 1e-5, "DLD drift residual {err_dld} >= 1e-5");
        assert!(
            (f64::from(res_dld.quality.ambient_median) - (a_base + 0.35 * b_step)).abs() < 1e-5
        );
        assert!(res_dld.quality.noise_sigma_frame < 1e-5);
        assert!(res_dld.quality.noise_sigma_delta_l < 1e-5);
        assert!(res_dld.quality.emva_snr_est > 100.0);
        assert!(res_dld.quality.strobe_cov_slope.abs() < 1e-5);

        // I1 regression: textured active-lit face under linear ambient ramp + noise.
        let mut ramp_rng = DetRng(0x2468_ace0_1357_9bdf);
        let ramp_sigma = 0.012_f64;
        let ramp_tex = |x: usize, y: usize| -> f64 {
            0.12 * ((x as f64 * 0.35).sin() * 0.5 + (y as f64 * 0.25).cos() * 0.5)
        };
        let l0_tn = make_face_frame(w, h, |x, y| {
            quantize_u8(0.10 + 0.35 + ramp_tex(x, y) + ramp_sigma * ramp_rng.next_normal())
        });
        let d1_tn = make_face_frame(w, h, |_x, _y| {
            quantize_u8(0.10 + 0.35 * 0.25 + ramp_sigma * ramp_rng.next_normal())
        });
        let l2_tn = make_face_frame(w, h, |x, y| {
            quantize_u8(0.10 + 0.25 + 0.35 + ramp_tex(x, y) + ramp_sigma * ramp_rng.next_normal())
        });
        let res_tn = demodulate_strobe_burst(
            &[
                frame_input(&l0_tn, BurstIllumination::Lit, t0 as u64, None, true),
                frame_input(&d1_tn, BurstIllumination::Dark, t1 as u64, None, false),
                frame_input(&l2_tn, BurstIllumination::Lit, t2 as u64, None, false),
            ],
            &ctx,
        );
        let tn_rel = (f64::from(res_tn.quality.noise_sigma_frame) - ramp_sigma).abs() / ramp_sigma;
        assert!(
            tn_rel < 0.25,
            "textured ramp noise_sigma_frame {} vs true {ramp_sigma}",
            res_tn.quality.noise_sigma_frame
        );
        assert!(
            res_tn.quality.strobe_cov_slope > 0.65,
            "textured ramp live strobe_cov_slope {}",
            res_tn.quality.strobe_cov_slope
        );

        // DetrendedMultiCycle (N = 8) SNR boost >= +4.5 dB over SinglePair + noise estimator match.
        let mut rng = DetRng(0x1234_5678_9abc_def0);
        let sigma_true = 0.03_f64;
        let base_amb = 0.25_f64;
        let base_act = 0.40_f64;
        let mut bufs = Vec::with_capacity(8);
        for k in 0..8usize {
            let is_lit = k % 2 == 0;
            let mean = if is_lit {
                base_amb + base_act
            } else {
                base_amb
            };
            let px: Vec<u8> = (0..(w * h) as usize)
                .map(|_| quantize_u8(mean + sigma_true * rng.next_normal()))
                .collect();
            bufs.push(px);
        }
        let frames_8: Vec<BurstFrameInput<'_>> = bufs
            .iter()
            .enumerate()
            .map(|(k, buf)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(buf, illum, (k as u64 + 1) * 16_000, None, k == 0)
            })
            .collect();

        let res_8 = demodulate_strobe_burst(&frames_8, &ctx);
        let res_2 = demodulate_strobe_burst(&frames_8[..2], &ctx);
        assert_eq!(
            res_8.quality.kernel,
            Some(LockInKernel::DetrendedMultiCycle)
        );
        assert_eq!(res_2.quality.kernel, Some(LockInKernel::SinglePair));

        let var_of = |res: &LinearLockInResult| -> f64 {
            let mut vals = Vec::new();
            for y in 6..42usize {
                for x in 6..42usize {
                    let i = y * w as usize + x;
                    if res.valid_mask[i] != 0 {
                        vals.push(f64::from(res.active_delta_l[i]));
                    }
                }
            }
            let mean = vals.iter().sum::<f64>() / vals.len() as f64;
            vals.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / vals.len() as f64
        };
        let var_2 = var_of(&res_2);
        let var_8 = var_of(&res_8);
        let gain_db = 10.0 * (var_2 / var_8).log10();
        assert!(
            gain_db >= 4.5,
            "expected N=8 SNR gain >= +4.5 dB over SinglePair, got {gain_db:.2} dB"
        );

        let expected_pair = std::f64::consts::SQRT_2 * sigma_true;
        let expected_8 = (21.0_f64 / 36.0).sqrt() * sigma_true;
        let rel_pair =
            (f64::from(res_2.quality.noise_sigma_delta_l) - expected_pair).abs() / expected_pair;
        let rel_8 = (f64::from(res_8.quality.noise_sigma_delta_l) - expected_8).abs() / expected_8;
        assert!(
            rel_pair < 0.25,
            "Immerkaer sigma {} vs expected {expected_pair}",
            res_2.quality.noise_sigma_delta_l
        );
        assert!(
            rel_8 < 0.25,
            "temporal sigma {} vs expected {expected_8}",
            res_8.quality.noise_sigma_delta_l
        );
        let frame_rel = (f64::from(res_2.quality.noise_sigma_frame)
            - f64::from(res_8.quality.noise_sigma_frame))
        .abs()
            / f64::from(res_8.quality.noise_sigma_frame);
        assert!(
            frame_rel < 0.25,
            "single-frame sigma mismatch: {} vs {}",
            res_2.quality.noise_sigma_frame,
            res_8.quality.noise_sigma_frame
        );
    }

    #[test]
    fn unbracketed_dark_frame_never_runs_brightness_constancy_lk() {
        let (w, h) = (64u32, 64u32);
        let bbox = [18.0, 18.0, 46.0, 46.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };

        let blob = |x: f64, y: f64, cx: f64, cy: f64| -> f64 {
            let r2 = (x - cx).powi(2) + (y - cy).powi(2);
            let nose = 0.5 * (-((x - (cx + 2.0)).powi(2) + (y - (cy - 1.0)).powi(2)) / 24.0).exp();
            (-r2 / 180.0).exp() * 0.5 + nose * 0.5
        };

        // Case 1: unbracketed bright Lit anchor + dim indoor Dark (mean ~ 12/255) with 3 px motion.
        let lit_0 = make_face_frame(w, h, |x, y| {
            quantize_u8(0.15 + 0.65 * blob(x as f64, y as f64, 32.0, 32.0))
        });
        let dark_shifted = make_face_frame(w, h, |x, y| {
            quantize_u8(0.03 + 0.04 * blob(x as f64, y as f64, 35.0, 32.0))
        });
        let res_unbracketed = demodulate_strobe_burst(
            &[
                frame_input(&lit_0, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&dark_shifted, BurstIllumination::Dark, 17_000, None, false),
            ],
            &ctx,
        );
        // Unbracketed dim Dark must stay exact identity (zero brightness-constancy LK warp).
        for y in 12..52usize {
            for x in 12..52usize {
                let i = y * w as usize + x;
                let expected = lut.lookup(dark_shifted[i]);
                assert!(
                    (res_unbracketed.ambient_l[i] - expected).abs() < 1e-6,
                    "unbracketed dim Dark pixel ({x},{y}) was warped: got {}, expected {expected}",
                    res_unbracketed.ambient_l[i]
                );
            }
        }

        // Case 2: bracketed Lit_0 / Dark_1 / Lit_2 with 3.0 px shift (alpha = 0.4 -> 1.2 px at Dark_1).
        let t0 = 0u64;
        let t1 = 20_000u64;
        let t2 = 50_000u64;
        let lit_2 = make_face_frame(w, h, |x, y| {
            quantize_u8(0.15 + 0.65 * blob(x as f64, y as f64, 35.0, 32.0))
        });
        let dark_1 = make_face_frame(w, h, |x, y| {
            let b = blob(x as f64, y as f64, 33.2, 32.0);
            quantize_u8(0.05 + 0.25 * b)
        });
        let res_bracket = demodulate_strobe_burst(
            &[
                frame_input(&lit_0, BurstIllumination::Lit, t0, None, true),
                frame_input(&dark_1, BurstIllumination::Dark, t1, None, false),
                frame_input(&lit_2, BurstIllumination::Lit, t2, None, false),
            ],
            &ctx,
        );
        assert_eq!(
            res_bracket.quality.kernel,
            Some(LockInKernel::DetrendedTriplet)
        );
        let mut num_x = 0.0_f64;
        let mut den = 0.0_f64;
        for x in 20..44usize {
            let v = (f64::from(res_bracket.ambient_l[32 * w as usize + x]) - 0.05).max(0.0);
            num_x += (x as f64) * v;
            den += v;
        }
        let cx_aligned = num_x / den;
        let expected_cx = {
            let mut nx = 0.0_f64;
            let mut d = 0.0_f64;
            for x in 20..44usize {
                let v = (0.25 * blob(x as f64, 32.0, 32.0, 32.0)).max(0.0);
                nx += (x as f64) * v;
                d += v;
            }
            nx / d
        };
        assert!(
            (cx_aligned - expected_cx).abs() < 0.5,
            "bracketed Dark_1 centroid {cx_aligned:.3} vs expected {expected_cx:.3}"
        );
    }

    #[test]
    fn debiased_strobe_cov_slope_separates_red_bleed_from_live_and_sunlight() {
        let (w, h) = (64u32, 64u32);
        let bbox = [12.0, 12.0, 52.0, 52.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let in_face = |x: usize, y: usize| (12..52).contains(&x) && (12..52).contains(&y);
        let texture = |x: usize, y: usize| -> f64 {
            ((x as f64 * 0.35).sin() * 0.5 + (y as f64 * 0.25).cos() * 0.5).clamp(-1.0, 1.0)
        };

        // 1. Dim Red-Bleed LCD (std ~ 10/255, zero active signal, sensor noise).
        let mut rng = DetRng(0xdead_beef_cafe_babe);
        let sigma = 0.012_f64;
        let rb_frames_buf: Vec<Vec<u8>> = (0..4)
            .map(|_| {
                make_face_frame(w, h, |x, y| {
                    let base = if in_face(x, y) {
                        0.16 + 0.05 * texture(x, y)
                    } else {
                        0.02
                    };
                    quantize_u8(base + sigma * rng.next_normal())
                })
            })
            .collect();
        let rb_frames: Vec<BurstFrameInput<'_>> = rb_frames_buf
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, (k as u64 + 1) * 16_000, None, k == 0)
            })
            .collect();
        let res_rb = demodulate_strobe_burst(&rb_frames, &ctx);
        assert!(
            res_rb.quality.strobe_cov_slope < 0.08,
            "dim Red-Bleed slope {}",
            res_rb.quality.strobe_cov_slope
        );
        assert!(res_rb.quality.emissive_display_anomaly);
        assert_eq!(res_rb.quality.abstain_reason, None);

        // SinglePair Red-Bleed debiasing (w_ref = 1.0 using Immerkaer noise estimate).
        let res_rb_pair = demodulate_strobe_burst(&rb_frames[..2], &ctx);
        assert_eq!(res_rb_pair.quality.kernel, Some(LockInKernel::SinglePair));
        assert!(
            res_rb_pair.quality.strobe_cov_slope < 0.08,
            "SinglePair Red-Bleed slope {}",
            res_rb_pair.quality.strobe_cov_slope
        );
        assert!(res_rb_pair.quality.emissive_display_anomaly);

        // 2. Glossy-glass specular Red-Bleed (localized bright LED glint on glass in Lit only).
        let glint_bufs: Vec<Vec<u8>> = (0..4)
            .map(|k| {
                let is_lit = k % 2 == 0;
                make_face_frame(w, h, |x, y| {
                    let is_glint = is_lit && (28..33).contains(&x) && (22..27).contains(&y);
                    let base = if is_glint {
                        0.88
                    } else if in_face(x, y) {
                        0.16 + 0.05 * texture(x, y)
                    } else {
                        0.02
                    };
                    quantize_u8(base + sigma * rng.next_normal())
                })
            })
            .collect();
        let glint_frames: Vec<BurstFrameInput<'_>> = glint_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, (k as u64 + 1) * 16_000, None, k == 0)
            })
            .collect();
        let res_glint = demodulate_strobe_burst(&glint_frames, &ctx);
        assert!(
            res_glint.quality.strobe_cov_slope < 0.08,
            "glossy Red-Bleed slope {}",
            res_glint.quality.strobe_cov_slope
        );
        assert!(res_glint.quality.emissive_display_anomaly);

        // 3. Bona-fide active-lit face.
        let live_bufs: Vec<Vec<u8>> = (0..4)
            .map(|k| {
                let is_lit = k % 2 == 0;
                make_face_frame(w, h, |x, y| {
                    let amb = if in_face(x, y) { 0.05 } else { 0.02 };
                    let act = if is_lit && in_face(x, y) {
                        0.40 + 0.15 * texture(x, y)
                    } else {
                        0.0
                    };
                    quantize_u8(amb + act + sigma * rng.next_normal())
                })
            })
            .collect();
        let live_frames: Vec<BurstFrameInput<'_>> = live_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, (k as u64 + 1) * 16_000, None, k == 0)
            })
            .collect();
        let res_live = demodulate_strobe_burst(&live_frames, &ctx);
        assert!(
            res_live.quality.strobe_cov_slope > 0.65,
            "live slope {}",
            res_live.quality.strobe_cov_slope
        );
        assert!(!res_live.quality.emissive_display_anomaly);
        assert_eq!(res_live.quality.abstain_reason, None);

        // 4. Sunlit washed-out face: >15% saturated -> ExcessSaturation.
        let sat_lit = make_face_frame(w, h, |x, y| if in_face(x, y) && y < 24 { 255 } else { 150 });
        let sat_dark = vec![130u8; (w * h) as usize];
        let res_sat = demodulate_strobe_burst(
            &[
                frame_input(&sat_lit, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&sat_dark, BurstIllumination::Dark, 17_000, None, false),
            ],
            &ctx,
        );
        assert!(res_sat.quality.skin_saturated_frac > 0.15);
        assert_eq!(
            res_sat.quality.abstain_reason,
            Some(PhotometryAbstainReason::ExcessSaturation)
        );
        assert!(!res_sat.quality.emissive_display_anomaly);

        // 5. High ambient + bright background + low eta -> SunlightWashoutLowSnr.
        let sun_lit = make_face_frame(w, h, |x, y| {
            quantize_u8(0.55 + 0.05 * texture(x, y) + if in_face(x, y) { 0.02 } else { 0.0 })
        });
        let sun_dark = make_face_frame(w, h, |x, y| quantize_u8(0.55 + 0.05 * texture(x, y)));
        let res_sun = demodulate_strobe_burst(
            &[
                frame_input(&sun_lit, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&sun_dark, BurstIllumination::Dark, 17_000, None, false),
            ],
            &ctx,
        );
        assert_eq!(
            res_sun.quality.abstain_reason,
            Some(PhotometryAbstainReason::SunlightWashoutLowSnr)
        );
        assert!(!res_sun.quality.emissive_display_anomaly);
    }

    #[test]
    fn radiometry_fails_closed_on_degenerate_and_non_finite_inputs() {
        let (w, h) = (16u32, 16u32);
        let bbox = [2.0, 2.0, 14.0, 14.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let buf = vec![80u8; (w * h) as usize];
        let valid_pair = [
            frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&buf, BurstIllumination::Dark, 17_000, None, false),
        ];

        assert_eq!(
            demodulate_strobe_burst(&[], &ctx).quality.abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &[frame_input(
                    &buf[..10],
                    BurstIllumination::Lit,
                    1_000,
                    None,
                    true
                )],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        assert_eq!(
            demodulate_strobe_burst(&valid_pair, &StrobeDemodContext { width: 0, ..ctx })
                .quality
                .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        assert_eq!(
            demodulate_strobe_burst(&valid_pair, &StrobeDemodContext { height: 0, ..ctx })
                .quality
                .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        let mut short_pmask = frame_input(&buf, BurstIllumination::Lit, 1_000, None, true);
        short_pmask.plateau_mask = Some(&[0u8; 4]);
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    short_pmask,
                    frame_input(&buf, BurstIllumination::Dark, 17_000, None, false)
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &valid_pair,
                &StrobeDemodContext {
                    max_bracket_span_us: 0,
                    ..ctx
                }
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &valid_pair,
                &StrobeDemodContext {
                    face_bbox: [f32::NAN, 2.0, 14.0, 14.0],
                    ..ctx
                }
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &valid_pair,
                &StrobeDemodContext {
                    face_bbox: [14.0, 2.0, 2.0, 14.0],
                    ..ctx
                }
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidInput)
        );

        assert_eq!(
            demodulate_strobe_burst(
                &valid_pair,
                &StrobeDemodContext {
                    metadata_inverted: true,
                    ..ctx
                }
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::MissingOrInvertedStrobe)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
                    frame_input(&buf, BurstIllumination::Lit, 17_000, None, false),
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::MissingOrInvertedStrobe)
        );

        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 20_000, None, true),
                    frame_input(&buf, BurstIllumination::Dark, 10_000, None, false),
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
        let mut disc = frame_input(&buf, BurstIllumination::Dark, 17_000, None, false);
        disc.discontinuity = true;
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
                    disc
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
        let mut bad_epoch = frame_input(&buf, BurstIllumination::Dark, 17_000, None, false);
        bad_epoch.stream_epoch = 2;
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
                    bad_epoch
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
        let mut bad_src = frame_input(&buf, BurstIllumination::Dark, 17_000, None, false);
        bad_src.timestamp_source_id = 3;
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
                    bad_src
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
        assert_eq!(
            demodulate_strobe_burst(
                &[
                    frame_input(&buf, BurstIllumination::Lit, 1_000, None, true),
                    frame_input(&buf, BurstIllumination::Dark, 400_000, None, false),
                ],
                &ctx
            )
            .quality
            .abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );

        let src = vec![1.0_f32; 16];
        let mut src_v = vec![1u8; 16];
        src_v[5] = 0; // (1, 1) invalid
        let half_shift = Affine2 {
            m: [1.0, 0.0, 0.5, 0.0, 1.0, 0.5],
        };
        let (_, warped_v) =
            warp_linear_affine_with_support(&src, &src_v, 4, 4, &half_shift).expect("valid warp");
        assert_eq!(warped_v[0], 0);
        assert_eq!(warped_v[15], 0);
        assert_eq!(warped_v[2], 1);
        assert_eq!(
            warp_linear_affine_with_support(
                &src,
                &src_v,
                4,
                4,
                &Affine2 {
                    m: [f32::NAN, 0.0, 0.0, 0.0, 1.0, 0.0]
                }
            ),
            None
        );
        assert_eq!(
            warp_linear_affine_with_support(&src[..8], &src_v, 4, 4, &half_shift),
            None
        );
        let id = Affine2 {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
        };
        let (_, id_v) =
            warp_linear_affine_with_support(&src, &[1u8; 16], 4, 4, &id).expect("identity");
        assert!(id_v.iter().all(|&v| v == 1));
    }

    #[test]
    fn disjoint_lit_frame_masks_invalid_and_oob_pixels_in_noise_and_cov() {
        // I2 regression: [L0, D1, L2, L3] selects DetrendedTriplet (L0, D1, L2),
        // leaving L3 non-participating (weights[3] == 0.0). With anchor_idx = 2,
        // both estimate_temporal_sigma_frame (pair 2,3) and compute_strobe_cov_slope
        // (cov_ref_idx = 3) read L3. Saturated/plateau pixels in L3 must be excluded.
        let (w, h) = (48u32, 48u32);
        let bbox = [8.0, 8.0, 40.0, 40.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let mut rng = DetRng(0x3141_5926_5358_9793);
        let sigma = 0.01_f64;
        let tex = |x: usize, y: usize| -> f64 {
            0.14 * ((x as f64 * 0.3).sin() * 0.5 + (y as f64 * 0.25).cos() * 0.5)
        };
        let l0 = make_face_frame(w, h, |x, y| {
            quantize_u8(0.45 + tex(x, y) + sigma * rng.next_normal())
        });
        let d1 = make_face_frame(w, h, |_x, _y| quantize_u8(0.08 + sigma * rng.next_normal()));
        let l2 = make_face_frame(w, h, |x, y| {
            quantize_u8(0.45 + tex(x, y) + sigma * rng.next_normal())
        });
        let mut l3 = make_face_frame(w, h, |x, y| {
            quantize_u8(0.45 + tex(x, y) + sigma * rng.next_normal())
        });
        let mut l3_plateau = vec![0u8; (w * h) as usize];
        for y in 8..22usize {
            for x in 8..40usize {
                let i = y * w as usize + x;
                // Mix saturated (255) and plateau-masked low/high spikes in L3.
                l3[i] = if x % 2 == 0 { 255 } else { 0 };
                l3_plateau[i] = 1;
            }
        }
        let mut f3 = frame_input(&l3, BurstIllumination::Lit, 49_000, None, false);
        f3.plateau_mask = Some(&l3_plateau);

        let res = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, false),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, true),
                f3,
            ],
            &ctx,
        );
        assert_eq!(res.quality.kernel, Some(LockInKernel::DetrendedTriplet));
        let rel_sigma = (f64::from(res.quality.noise_sigma_frame) - sigma).abs() / sigma;
        assert!(
            rel_sigma < 0.25,
            "masked spikes in disjoint L3 leaked into noise_sigma_frame: {} vs {sigma}",
            res.quality.noise_sigma_frame
        );
        assert!(
            res.quality.strobe_cov_slope > 0.75,
            "masked spikes in disjoint L3 corrupted strobe_cov_slope: {}",
            res.quality.strobe_cov_slope
        );

        // Also check warped-OOB zero-filled strip in disjoint L3 (shifted by +6 px in x).
        let mut l3_oob = make_face_frame(w, h, |x, y| {
            let sx = x.saturating_add(6).min(w as usize - 1);
            quantize_u8(0.45 + tex(sx, y) + sigma * rng.next_normal())
        });
        // Mark the far-right region invalid in plateau mask too to ensure both raw_valid
        // and warp OOB paths stay excluded.
        let mut l3_oob_mask = vec![0u8; (w * h) as usize];
        for y in 0..h as usize {
            for x in (w as usize - 6)..w as usize {
                l3_oob[y * w as usize + x] = 250;
                l3_oob_mask[y * w as usize + x] = 1;
            }
        }
        let mut f3_oob = frame_input(&l3_oob, BurstIllumination::Lit, 49_000, None, false);
        f3_oob.plateau_mask = Some(&l3_oob_mask);
        let res_oob = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, false),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, true),
                f3_oob,
            ],
            &ctx,
        );
        assert!(
            res_oob.quality.strobe_cov_slope > 0.75,
            "OOB strip in disjoint L3 corrupted strobe_cov_slope: {}",
            res_oob.quality.strobe_cov_slope
        );
        let rel_oob = (f64::from(res_oob.quality.noise_sigma_frame) - sigma).abs() / sigma;
        assert!(
            rel_oob < 0.30,
            "OOB strip in disjoint L3 leaked into noise_sigma_frame: {} vs {sigma}",
            res_oob.quality.noise_sigma_frame
        );
    }

    #[test]
    fn abstain_reason_suppresses_emissive_display_anomaly() {
        // I3 regression: flat_cross_tight_washout and InsufficientValidSupport must
        // both abstain cleanly with emissive_display_anomaly == false.
        let (w, h) = (64u32, 64u32);
        let bbox = [12.0, 12.0, 52.0, 52.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let in_face = |x: usize, y: usize| (12..52).contains(&x) && (12..52).contains(&y);
        let tex = |x: usize, y: usize| -> f64 {
            ((x as f64 * 0.35).sin() * 0.5 + (y as f64 * 0.25).cos() * 0.5).clamp(-1.0, 1.0)
        };
        let mut rng = DetRng(0x55aa_55aa_1122_3344);
        let rb_bufs: Vec<Vec<u8>> = (0..4)
            .map(|_| {
                make_face_frame(w, h, |x, y| {
                    let base = if in_face(x, y) {
                        0.16 + 0.05 * tex(x, y)
                    } else {
                        0.02
                    };
                    quantize_u8(base + 0.01 * rng.next_normal())
                })
            })
            .collect();
        let rb_frames: Vec<BurstFrameInput<'_>> = rb_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, (k as u64 + 1) * 16_000, None, k == 0)
            })
            .collect();
        let ctx_washout = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: None,
            grey16_shift: None,
            flat_cross_tight_washout: true,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res_washout = demodulate_strobe_burst(&rb_frames, &ctx_washout);
        assert_eq!(
            res_washout.quality.abstain_reason,
            Some(PhotometryAbstainReason::ExcessSaturation)
        );
        assert!(!res_washout.quality.emissive_display_anomaly);

        // InsufficientValidSupport (valid_face_frac < 0.25 while face_valid_count >= 16
        // and skin_saturated_frac == 0.0) via an 8 px edge shift on a small edge ROI.
        let (sw, sh) = (80u32, 80u32);
        let edge_bbox = [65.0, 65.0, 80.0, 80.0]; // 15x15 = 225 px; +8 shift leaves 7x7 = 49 px (21.8%)
        let pat = |x: f64, y: f64| -> f64 {
            let g1 = (-((x - 67.0).powi(2) + (y - 67.0).powi(2)) / 10.0).exp();
            let g2 = 0.7 * (-((x - 70.0).powi(2) + (y - 69.0).powi(2)) / 6.0).exp();
            0.16 + 0.22 * (g1 + g2).min(1.0)
        };
        let l0 = make_face_frame(sw, sh, |x, y| quantize_u8(pat(x as f64, y as f64)));
        let d1 = make_face_frame(sw, sh, |x, y| {
            quantize_u8(pat(x as f64 - 4.0, y as f64 - 4.0))
        });
        let l2 = make_face_frame(sw, sh, |x, y| {
            quantize_u8(pat(x as f64 - 8.0, y as f64 - 8.0))
        });
        let ctx_low_sup = StrobeDemodContext {
            width: sw,
            height: sh,
            face_bbox: edge_bbox,
            lut,
            white_level: None,
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res_low_sup = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
            ],
            &ctx_low_sup,
        );
        assert_eq!(res_low_sup.quality.skin_saturated_frac, 0.0);
        assert!(res_low_sup.quality.valid_face_frac < 0.25);
        assert_eq!(
            res_low_sup.quality.abstain_reason,
            Some(PhotometryAbstainReason::InsufficientValidSupport)
        );
        assert!(!res_low_sup.quality.emissive_display_anomaly);
    }

    #[test]
    fn align_dark_frame_ngf_recovers_bright_ambient_contrast_inverted_shift() {
        let (w, h) = (64u32, 64u32);
        let bbox = [18.0, 18.0, 46.0, 46.0];
        let pat = |x: f64, y: f64| -> f64 {
            let body = (-((x - 32.0).powi(2) + (y - 32.0).powi(2)) / 36.0).exp();
            let ridge = 0.5 * (-((x - 28.0).powi(2) / 9.0 + (y - 30.0).powi(2) / 9.0)).exp();
            0.6 * body + 0.4 * ridge
        };
        let anchor_lit: Vec<f32> = (0..(w * h) as usize)
            .map(|i| (0.20 + 0.60 * pat((i % w as usize) as f64, (i / w as usize) as f64)) as f32)
            .collect();
        // Contrast-inverted bright ambient Dark frame shifted +3 px in x, -1 px in y.
        let dark_inv: Vec<f32> = (0..(w * h) as usize)
            .map(|i| {
                let x = (i % w as usize) as f64 - 3.0;
                let y = (i / w as usize) as f64 + 1.0;
                (0.65 - 0.45 * pat(x, y)) as f32
            })
            .collect();
        let valid = vec![1u8; (w * h) as usize];
        let t = align_dark_frame_ngf(&anchor_lit, &valid, &dark_inv, &valid, w, h, bbox)
            .expect("bright contrast-inverted NGF alignment");
        assert!(
            (t.m[2] - 3.0).abs() <= 0.5 && (t.m[5] - (-1.0)).abs() <= 0.5,
            "unexpected NGF shift: ({}, {})",
            t.m[2],
            t.m[5]
        );
    }
}

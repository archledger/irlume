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
//! aligns same-phase `Lit -> Lit` frames via a bounded 3-level ROI pyramid LK
//! tracker (with 2-level fallback on tiny ROIs), interpolates motion onto bracketed `Dark` frames, and demodulates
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
    monotone_non_decreasing: bool,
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
        let monotone_non_decreasing = lut.windows(2).all(|w| w[0] <= w[1]);
        Self {
            lut,
            black_pedestal,
            monotone_non_decreasing,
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

    let m = dst_to_src.m;
    if m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
        let mut out = vec![0.0_f32; len];
        let mut out_valid = vec![0u8; len];
        for (((o, ov), &s), &sv) in out
            .iter_mut()
            .zip(out_valid.iter_mut())
            .zip(src.iter())
            .zip(src_valid.iter())
        {
            if sv != 0 && s.is_finite() {
                *o = s;
                *ov = 1;
            }
        }
        return Some((out, out_valid));
    }

    let mut out = vec![0.0_f32; len];
    let mut out_valid = vec![0u8; len];
    if m[0] == 1.0 && m[1] == 0.0 && m[3] == 0.0 && m[4] == 1.0 {
        let dx = f64::from(m[2]);
        let dy = f64::from(m[5]);
        let Some(plan) = translation_plan(wu, hu, (0, 0, wu, hu), dx, dy) else {
            return Some((out, out_valid));
        };
        let span = plan.xe - plan.xs;
        let m_xs = (plan.xs as i64 + plan.ix) as usize;
        let (w00, w10, w01, w11) = (plan.w00, plan.w10, plan.w01, plan.w11);
        for y in plan.ys..plan.ye {
            let my = (y as i64 + plan.iy) as usize;
            let dst_row = y * wu + plan.xs;
            let out_s = &mut out[dst_row..dst_row + span];
            let ov_s = &mut out_valid[dst_row..dst_row + span];
            let r0 = my * wu + m_xs;
            if plan.fx == 0.0 && plan.fy == 0.0 {
                let s0 = &src[r0..r0 + span];
                let v0 = &src_valid[r0..r0 + span];
                for col in 0..span {
                    if v0[col] != 0 {
                        let val = s0[col];
                        if val.is_finite() {
                            out_s[col] = val;
                            ov_s[col] = 1;
                        }
                    }
                }
            } else if plan.fy == 0.0 {
                let s0 = &src[r0..r0 + span + 1];
                let v0 = &src_valid[r0..r0 + span + 1];
                let omx = 1.0 - plan.fx;
                let fx = plan.fx;
                for col in 0..span {
                    if v0[col] != 0 && v0[col + 1] != 0 {
                        let p00 = f64::from(s0[col]);
                        let p10 = f64::from(s0[col + 1]);
                        if p00.is_finite() && p10.is_finite() {
                            let val = (p00 * omx + p10 * fx) as f32;
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            } else if plan.fx == 0.0 {
                let r1 = (my + 1) * wu + m_xs;
                let s0 = &src[r0..r0 + span];
                let s1 = &src[r1..r1 + span];
                let v0 = &src_valid[r0..r0 + span];
                let v1 = &src_valid[r1..r1 + span];
                let omy = 1.0 - plan.fy;
                let fy = plan.fy;
                for col in 0..span {
                    if v0[col] != 0 && v1[col] != 0 {
                        let p00 = f64::from(s0[col]);
                        let p01 = f64::from(s1[col]);
                        if p00.is_finite() && p01.is_finite() {
                            let val = (p00 * omy + p01 * fy) as f32;
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            } else {
                let r1 = (my + 1) * wu + m_xs;
                let s0 = &src[r0..r0 + span + 1];
                let s1 = &src[r1..r1 + span + 1];
                let v0 = &src_valid[r0..r0 + span + 1];
                let v1 = &src_valid[r1..r1 + span + 1];
                for col in 0..span {
                    if v0[col] != 0 && v0[col + 1] != 0 && v1[col] != 0 && v1[col + 1] != 0 {
                        let p00 = f64::from(s0[col]);
                        let p10 = f64::from(s0[col + 1]);
                        let p01 = f64::from(s1[col]);
                        let p11 = f64::from(s1[col + 1]);
                        if p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite()
                        {
                            let val = (w00 * p00 + w10 * p10 + w01 * p01 + w11 * p11) as f32;
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            }
        }
        return Some((out, out_valid));
    }

    let max_x = f64::from(w - 1);
    let max_y = f64::from(h - 1);
    let wi = i64::from(w);
    let hi = i64::from(h);
    let (m0, m1, m2) = (f64::from(m[0]), f64::from(m[1]), f64::from(m[2]));
    let (m3, m4, m5) = (f64::from(m[3]), f64::from(m[4]), f64::from(m[5]));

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

#[derive(Clone, Copy)]
struct TranslationPlan {
    ix: i64,
    iy: i64,
    fx: f64,
    fy: f64,
    w00: f64,
    w10: f64,
    w01: f64,
    w11: f64,
    xs: usize,
    xe: usize,
    ys: usize,
    ye: usize,
}

fn translation_plan(
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    dx: f64,
    dy: f64,
) -> Option<TranslationPlan> {
    if !dx.is_finite() || !dy.is_finite() || w == 0 || h == 0 {
        return None;
    }
    if dx.abs() >= w as f64 || dy.abs() >= h as f64 {
        return None;
    }
    let wi = w as i64;
    let hi = h as i64;
    let ix = dx.floor() as i64;
    let iy = dy.floor() as i64;
    let fx = dx - ix as f64;
    let fy = dy - iy as f64;
    let x_max_src = if fx == 0.0 { wi - 1 } else { wi - 2 };
    let y_max_src = if fy == 0.0 { hi - 1 } else { hi - 2 };
    let xs = (roi.0 as i64).max(-ix);
    let xe = (roi.2 as i64).min(x_max_src + 1 - ix);
    let ys = (roi.1 as i64).max(-iy);
    let ye = (roi.3 as i64).min(y_max_src + 1 - iy);
    if xe <= xs || ye <= ys || xs < 0 || ys < 0 {
        return None;
    }
    let omx = 1.0 - fx;
    let omy = 1.0 - fy;
    Some(TranslationPlan {
        ix,
        iy,
        fx,
        fy,
        w00: omx * omy,
        w10: fx * omy,
        w01: omx * fy,
        w11: fx * fy,
        xs: xs as usize,
        xe: xe as usize,
        ys: ys as usize,
        ye: ye as usize,
    })
}

fn downsample_2x_rect(
    img: &[f32],
    valid: &[u8],
    src_w: usize,
    x0: usize,
    y0: usize,
    cw: usize,
    ch: usize,
) -> (Vec<f32>, Vec<u8>, usize, usize) {
    let dw = cw / 2;
    let dh = ch / 2;
    let mut out = vec![0.0_f32; dw * dh];
    let mut out_v = vec![0u8; dw * dh];
    for y in 0..dh {
        let sy = y0 + y * 2;
        let r0 = &img[sy * src_w + x0..sy * src_w + x0 + dw * 2];
        let r1 = &img[(sy + 1) * src_w + x0..(sy + 1) * src_w + x0 + dw * 2];
        let v0 = &valid[sy * src_w + x0..sy * src_w + x0 + dw * 2];
        let v1 = &valid[(sy + 1) * src_w + x0..(sy + 1) * src_w + x0 + dw * 2];
        let dst = &mut out[y * dw..y * dw + dw];
        let dst_v = &mut out_v[y * dw..y * dw + dw];
        for x in 0..dw {
            let sx = x * 2;
            if (v0[sx] & v0[sx + 1] & v1[sx] & v1[sx + 1]) != 0 {
                let sum = r0[sx] + r0[sx + 1] + r1[sx] + r1[sx + 1];
                if sum.is_finite() {
                    dst[x] = 0.25 * sum;
                    dst_v[x] = 1;
                }
            }
        }
    }
    (out, out_v, dw, dh)
}

fn downsample_2x(
    img: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
) -> (Vec<f32>, Vec<u8>, usize, usize) {
    downsample_2x_rect(img, valid, w, 0, 0, w, h)
}

fn lk_mse_integer(
    level: &LkLevel<'_>,
    roi: (usize, usize, usize, usize),
    ix: i32,
    iy: i32,
) -> Option<(f64, usize)> {
    let ixi = i64::from(ix);
    let iyi = i64::from(iy);
    let xs = (roi.0 as i64).max(-ixi);
    let xe = (roi.2 as i64).min(level.w as i64 - ixi);
    let ys = (roi.1 as i64).max(-iyi);
    let ye = (roi.3 as i64).min(level.h as i64 - iyi);
    if xe <= xs || ye <= ys || xs < 0 || ys < 0 {
        return None;
    }
    let span = (xe - xs) as usize;
    let a_xs = xs as usize;
    let m_xs = (xs + ixi) as usize;
    let mut sum_diff = 0.0_f64;
    let mut sum_sq = 0.0_f64;
    let mut count = 0usize;
    for y in (ys as usize)..(ye as usize) {
        let my = (y as i64 + iyi) as usize;
        let a_row = &level.anchor[y * level.w + a_xs..y * level.w + a_xs + span];
        let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
        let m_row = &level.moving[my * level.w + m_xs..my * level.w + m_xs + span];
        let mv_row = &level.moving_valid[my * level.w + m_xs..my * level.w + m_xs + span];
        for col in 0..span {
            if av_row[col] == 0 || mv_row[col] == 0 {
                continue;
            }
            let a = f64::from(a_row[col]);
            let m = f64::from(m_row[col]);
            if !(a.is_finite() && m.is_finite()) {
                continue;
            }
            let diff = a - m;
            sum_diff += diff;
            sum_sq += diff * diff;
            count += 1;
        }
    }
    if count < MIN_VALID_FACE_PIXELS {
        return None;
    }
    let n = count as f64;
    let mean_diff = sum_diff / n;
    Some(((sum_sq / n - mean_diff * mean_diff).max(0.0), count))
}

fn lk_mse(
    level: &LkLevel<'_>,
    roi: (usize, usize, usize, usize),
    dx: f64,
    dy: f64,
) -> Option<(f64, usize)> {
    let plan = translation_plan(level.w, level.h, roi, dx, dy)?;
    let span = plan.xe - plan.xs;
    let a_xs = plan.xs;
    let m_xs = (plan.xs as i64 + plan.ix) as usize;
    let (w00, w10, w01, w11) = (
        plan.w00 as f32,
        plan.w10 as f32,
        plan.w01 as f32,
        plan.w11 as f32,
    );
    let mut sum_diff = 0.0_f64;
    let mut sum_sq = 0.0_f64;
    let mut count = 0usize;
    for y in plan.ys..plan.ye {
        let my = (y as i64 + plan.iy) as usize;
        let a_row = &level.anchor[y * level.w + a_xs..y * level.w + a_xs + span];
        let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
        let r0 = my * level.w + m_xs;
        let mut row_diff = 0.0_f32;
        let mut row_sq = 0.0_f32;
        let mut row_cnt = 0usize;
        if plan.fx == 0.0 && plan.fy == 0.0 {
            let m0 = &level.moving[r0..r0 + span];
            let mv0 = &level.moving_valid[r0..r0 + span];
            for col in 0..span {
                if (av_row[col] & mv0[col]) == 0 {
                    continue;
                }
                let diff = a_row[col] - m0[col];
                if diff.is_finite() {
                    row_diff += diff;
                    row_sq += diff * diff;
                    row_cnt += 1;
                }
            }
        } else if plan.fy == 0.0 {
            let m0 = &level.moving[r0..r0 + span + 1];
            let mv0 = &level.moving_valid[r0..r0 + span + 1];
            let omx = (1.0 - plan.fx) as f32;
            let fx = plan.fx as f32;
            for col in 0..span {
                if (av_row[col] & mv0[col] & mv0[col + 1]) == 0 {
                    continue;
                }
                let m = m0[col] * omx + m0[col + 1] * fx;
                let diff = a_row[col] - m;
                if diff.is_finite() {
                    row_diff += diff;
                    row_sq += diff * diff;
                    row_cnt += 1;
                }
            }
        } else if plan.fx == 0.0 {
            let r1 = (my + 1) * level.w + m_xs;
            let m0 = &level.moving[r0..r0 + span];
            let m1 = &level.moving[r1..r1 + span];
            let mv0 = &level.moving_valid[r0..r0 + span];
            let mv1 = &level.moving_valid[r1..r1 + span];
            let omy = (1.0 - plan.fy) as f32;
            let fy = plan.fy as f32;
            for col in 0..span {
                if (av_row[col] & mv0[col] & mv1[col]) == 0 {
                    continue;
                }
                let m = m0[col] * omy + m1[col] * fy;
                let diff = a_row[col] - m;
                if diff.is_finite() {
                    row_diff += diff;
                    row_sq += diff * diff;
                    row_cnt += 1;
                }
            }
        } else {
            let r1 = (my + 1) * level.w + m_xs;
            let m0 = &level.moving[r0..r0 + span + 1];
            let m1 = &level.moving[r1..r1 + span + 1];
            let mv0 = &level.moving_valid[r0..r0 + span + 1];
            let mv1 = &level.moving_valid[r1..r1 + span + 1];
            for col in 0..span {
                if (av_row[col] & mv0[col] & mv0[col + 1] & mv1[col] & mv1[col + 1]) == 0 {
                    continue;
                }
                let m = w00 * m0[col] + w10 * m0[col + 1] + w01 * m1[col] + w11 * m1[col + 1];
                let diff = a_row[col] - m;
                if diff.is_finite() {
                    row_diff += diff;
                    row_sq += diff * diff;
                    row_cnt += 1;
                }
            }
        }
        sum_diff += f64::from(row_diff);
        sum_sq += f64::from(row_sq);
        count += row_cnt;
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

    // Build constant anchor structure tensor (inverse-compositional LK) cleanly
    // with zero inner-loop branches so LLVM can auto-vectorize.
    let (mut dx, mut dy) = level.init;
    let mut hxx = 0.0_f64;
    let mut hxy = 0.0_f64;
    let mut hyy = 0.0_f64;
    let mut grad_count = 0usize;
    for y in ry1..ry2 {
        let a_row = &level.anchor[y * level.w..y * level.w + level.w];
        let a_up = &level.anchor[(y - 1) * level.w..(y - 1) * level.w + level.w];
        let a_dn = &level.anchor[(y + 1) * level.w..(y + 1) * level.w + level.w];
        let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
        let av_up = &level.anchor_valid[(y - 1) * level.w..(y - 1) * level.w + level.w];
        let av_dn = &level.anchor_valid[(y + 1) * level.w..(y + 1) * level.w + level.w];
        let mut rhxx = 0.0_f32;
        let mut rhxy = 0.0_f32;
        let mut rhyy = 0.0_f32;
        let mut rc = 0usize;
        for x in rx1..rx2 {
            if (av_row[x] & av_row[x - 1] & av_row[x + 1] & av_up[x] & av_dn[x]) == 0 {
                continue;
            }
            let gx = 0.5 * (a_row[x + 1] - a_row[x - 1]);
            let gy = 0.5 * (a_dn[x] - a_up[x]);
            if !(gx.is_finite() && gy.is_finite()) {
                continue;
            }
            rhxx += gx * gx;
            rhxy += gx * gy;
            rhyy += gy * gy;
            rc += 1;
        }
        hxx += f64::from(rhxx);
        hxy += f64::from(rhxy);
        hyy += f64::from(rhyy);
        grad_count += rc;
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

    let (mut best_mse, _) = lk_mse(&level, (rx1, ry1, rx2, ry2), dx, dy)?;

    for _iter in 0..level.max_iters {
        let (bx_raw, by_raw, sum_gx, sum_gy, sum_r, valid_n) = {
            let Some(plan) = translation_plan(level.w, level.h, (rx1, ry1, rx2, ry2), dx, dy)
            else {
                break;
            };
            let span = plan.xe - plan.xs;
            let a_xs = plan.xs;
            let m_xs = (plan.xs as i64 + plan.ix) as usize;
            let (w00, w10, w01, w11) = (
                plan.w00 as f32,
                plan.w10 as f32,
                plan.w01 as f32,
                plan.w11 as f32,
            );
            let mut bx_raw = 0.0_f64;
            let mut by_raw = 0.0_f64;
            let mut sum_gx = 0.0_f64;
            let mut sum_gy = 0.0_f64;
            let mut sum_r = 0.0_f64;
            let mut valid_n = 0usize;
            for y in plan.ys..plan.ye {
                let a_row = &level.anchor[y * level.w..y * level.w + level.w];
                let a_up = &level.anchor[(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                let a_dn = &level.anchor[(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
                let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
                let av_up =
                    &level.anchor_valid[(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                let av_dn =
                    &level.anchor_valid[(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
                let my = (y as i64 + plan.iy) as usize;
                let r0 = my * level.w + m_xs;
                let mut rbx = 0.0_f32;
                let mut rby = 0.0_f32;
                let mut rgx = 0.0_f32;
                let mut rgy = 0.0_f32;
                let mut rr = 0.0_f32;
                let mut rn = 0usize;
                if plan.fx == 0.0 && plan.fy == 0.0 {
                    let m0 = &level.moving[r0..r0 + span];
                    let mv0 = &level.moving_valid[r0..r0 + span];
                    for col in 0..span {
                        let x = a_xs + col;
                        if (av_row[x]
                            & av_row[x - 1]
                            & av_row[x + 1]
                            & av_up[col]
                            & av_dn[col]
                            & mv0[col])
                            == 0
                        {
                            continue;
                        }
                        let gx = 0.5 * (a_row[x + 1] - a_row[x - 1]);
                        let gy = 0.5 * (a_dn[col] - a_up[col]);
                        let r = a_row[x] - m0[col];
                        if !(gx.is_finite() && gy.is_finite() && r.is_finite()) {
                            continue;
                        }
                        rbx += gx * r;
                        rby += gy * r;
                        rgx += gx;
                        rgy += gy;
                        rr += r;
                        rn += 1;
                    }
                } else if plan.fy == 0.0 {
                    let m0 = &level.moving[r0..r0 + span + 1];
                    let mv0 = &level.moving_valid[r0..r0 + span + 1];
                    let omx = (1.0 - plan.fx) as f32;
                    let fx = plan.fx as f32;
                    for col in 0..span {
                        let x = a_xs + col;
                        if (av_row[x]
                            & av_row[x - 1]
                            & av_row[x + 1]
                            & av_up[col]
                            & av_dn[col]
                            & mv0[col]
                            & mv0[col + 1])
                            == 0
                        {
                            continue;
                        }
                        let m = m0[col] * omx + m0[col + 1] * fx;
                        let gx = 0.5 * (a_row[x + 1] - a_row[x - 1]);
                        let gy = 0.5 * (a_dn[col] - a_up[col]);
                        let r = a_row[x] - m;
                        if !(gx.is_finite() && gy.is_finite() && r.is_finite()) {
                            continue;
                        }
                        rbx += gx * r;
                        rby += gy * r;
                        rgx += gx;
                        rgy += gy;
                        rr += r;
                        rn += 1;
                    }
                } else if plan.fx == 0.0 {
                    let r1 = (my + 1) * level.w + m_xs;
                    let m0 = &level.moving[r0..r0 + span];
                    let m1 = &level.moving[r1..r1 + span];
                    let mv0 = &level.moving_valid[r0..r0 + span];
                    let mv1 = &level.moving_valid[r1..r1 + span];
                    let omy = (1.0 - plan.fy) as f32;
                    let fy = plan.fy as f32;
                    for col in 0..span {
                        let x = a_xs + col;
                        if (av_row[x]
                            & av_row[x - 1]
                            & av_row[x + 1]
                            & av_up[col]
                            & av_dn[col]
                            & mv0[col]
                            & mv1[col])
                            == 0
                        {
                            continue;
                        }
                        let m = m0[col] * omy + m1[col] * fy;
                        let gx = 0.5 * (a_row[x + 1] - a_row[x - 1]);
                        let gy = 0.5 * (a_dn[col] - a_up[col]);
                        let r = a_row[x] - m;
                        if !(gx.is_finite() && gy.is_finite() && r.is_finite()) {
                            continue;
                        }
                        rbx += gx * r;
                        rby += gy * r;
                        rgx += gx;
                        rgy += gy;
                        rr += r;
                        rn += 1;
                    }
                } else {
                    let r1 = (my + 1) * level.w + m_xs;
                    let m0 = &level.moving[r0..r0 + span + 1];
                    let m1 = &level.moving[r1..r1 + span + 1];
                    let mv0 = &level.moving_valid[r0..r0 + span + 1];
                    let mv1 = &level.moving_valid[r1..r1 + span + 1];
                    for col in 0..span {
                        let x = a_xs + col;
                        if (av_row[x]
                            & av_row[x - 1]
                            & av_row[x + 1]
                            & av_up[col]
                            & av_dn[col]
                            & mv0[col]
                            & mv0[col + 1]
                            & mv1[col]
                            & mv1[col + 1])
                            == 0
                        {
                            continue;
                        }
                        let m =
                            w00 * m0[col] + w10 * m0[col + 1] + w01 * m1[col] + w11 * m1[col + 1];
                        let gx = 0.5 * (a_row[x + 1] - a_row[x - 1]);
                        let gy = 0.5 * (a_dn[col] - a_up[col]);
                        let r = a_row[x] - m;
                        if !(gx.is_finite() && gy.is_finite() && r.is_finite()) {
                            continue;
                        }
                        rbx += gx * r;
                        rby += gy * r;
                        rgx += gx;
                        rgy += gy;
                        rr += r;
                        rn += 1;
                    }
                }
                bx_raw += f64::from(rbx);
                by_raw += f64::from(rby);
                sum_gx += f64::from(rgx);
                sum_gy += f64::from(rgy);
                sum_r += f64::from(rr);
                valid_n += rn;
            }
            (bx_raw, by_raw, sum_gx, sum_gy, sum_r, valid_n)
        };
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
        let moved = (cand_dx - dx).hypot(cand_dy - dy);
        if moved == 0.0 {
            break;
        }
        let Some((cand_mse, _)) = lk_mse(&level, (rx1, ry1, rx2, ry2), cand_dx, cand_dy) else {
            break;
        };
        if cand_mse <= best_mse {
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
/// `face_bbox` using a bounded 3-level cropped-ROI pyramid translational
/// Gauss-Newton Lucas-Kanade tracker (coarse integer search at `4x`, then
/// Gauss-Newton refinement at `2x` and `1x`; falls back to `2x` coarse search
/// on tiny ROIs; zero ONNX calls).
///
/// `anchor_valid` and `moving_valid` treat `0` as invalid and any non-zero byte
/// as valid.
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
    let av_norm: std::borrow::Cow<'_, [u8]> = if anchor_valid.iter().any(|&v| v > 1) {
        std::borrow::Cow::Owned(anchor_valid.iter().map(|&v| u8::from(v != 0)).collect())
    } else {
        std::borrow::Cow::Borrowed(anchor_valid)
    };
    let mv_norm: std::borrow::Cow<'_, [u8]> = if moving_valid.iter().any(|&v| v > 1) {
        std::borrow::Cow::Owned(moving_valid.iter().map(|&v| u8::from(v != 0)).collect())
    } else {
        std::borrow::Cow::Borrowed(moving_valid)
    };
    align_burst_frame_same_phase_01(anchor, &av_norm, moving, &mv_norm, width, height, face_bbox)
}

fn align_burst_frame_same_phase_01(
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

    // Build 2x and 4x pyramid levels directly from the padded ROI (aligned to
    // 4 px boundaries so phase grids match full-frame downsampling) without
    // allocating or copying a full-resolution ROI clone.
    let pad = (max_shift.ceil() as usize).saturating_add(4);
    let cx0 = roi.0.saturating_sub(pad) & !3;
    let cy0 = roi.1.saturating_sub(pad) & !3;
    let cx1 = (roi.2 + pad).min(wu);
    let cy1 = (roi.3 + pad).min(hu);
    let cw = cx1 - cx0;
    let ch = cy1 - cy0;
    let roi0 = (roi.0 - cx0, roi.1 - cy0, roi.2 - cx0, roi.3 - cy0);

    let search_coarse_int = |lvl: &LkLevel<'_>, max_c: i32| -> (f64, f64, bool) {
        let zero_mse = lk_mse_integer(lvl, lvl.roi, 0, 0).map(|(e, _)| e);
        let mut best = zero_mse.map(|e| (0i32, 0i32, e));
        for cy in -max_c..=max_c {
            for cx in -max_c..=max_c {
                if cx == 0 && cy == 0 {
                    continue;
                }
                if let Some((mse, _)) = lk_mse_integer(lvl, lvl.roi, cx, cy) {
                    match best {
                        None => best = Some((cx, cy, mse)),
                        Some((_, _, be)) if mse < be => best = Some((cx, cy, mse)),
                        Some(_) => {}
                    }
                }
            }
        }
        match best {
            Some((cx, cy, best_mse)) => {
                let accept = match zero_mse {
                    Some(ze) => (cx == 0 && cy == 0) || best_mse < LK_COARSE_IMPROVE_RATIO * ze,
                    None => true,
                };
                if accept {
                    (f64::from(cx), f64::from(cy), true)
                } else {
                    (0.0, 0.0, false)
                }
            }
            None => (0.0, 0.0, false),
        }
    };

    let mut init_dx = 0.0_f64;
    let mut init_dy = 0.0_f64;
    if cw >= 16 && ch >= 16 {
        let (a1, av1, w1, h1) = downsample_2x_rect(anchor, anchor_valid, wu, cx0, cy0, cw, ch);
        let (m1, mv1, _, _) = downsample_2x_rect(moving, moving_valid, wu, cx0, cy0, cw, ch);
        let roi1 = (roi0.0 / 2, roi0.1 / 2, roi0.2 / 2, roi0.3 / 2);
        let max_c2 = (max_shift * 0.5).floor() as i32;
        if roi1.2 > roi1.0 + 2 && roi1.3 > roi1.1 + 2 && max_c2 >= 1 {
            let mut seed1 = (0.0_f64, 0.0_f64);
            let mut have_coarse_seed = false;
            let mut ran_coarse_4x = false;

            if w1 >= 8 && h1 >= 8 {
                let (a2, av2, w2, h2) = downsample_2x(&a1, &av1, w1, h1);
                let (m2, mv2, _, _) = downsample_2x(&m1, &mv1, w1, h1);
                let roi2 = (roi1.0 / 2, roi1.1 / 2, roi1.2 / 2, roi1.3 / 2);
                let max_c4 = (max_shift * 0.25).floor() as i32;
                let rw2 = roi2.2.saturating_sub(roi2.0);
                let rh2 = roi2.3.saturating_sub(roi2.1);
                let max_c4_u = max_c4.max(0) as usize;
                let min_overlap2 = rw2.saturating_sub(max_c4_u) * rh2.saturating_sub(max_c4_u);
                if roi2.2 > roi2.0 + 2
                    && roi2.3 > roi2.1 + 2
                    && min_overlap2 >= MIN_VALID_FACE_PIXELS
                    && max_c4 >= 1
                {
                    let lvl4 = LkLevel {
                        anchor: &a2,
                        anchor_valid: &av2,
                        moving: &m2,
                        moving_valid: &mv2,
                        w: w2,
                        h: h2,
                        roi: roi2,
                        init: (0.0, 0.0),
                        max_shift: max_shift * 0.25,
                        max_iters: LK_MAX_ITERS_COARSE,
                    };
                    let (cx4, cy4, accepted4) = search_coarse_int(&lvl4, max_c4);
                    seed1 = (
                        (cx4 * 2.0).clamp(-max_shift * 0.5, max_shift * 0.5),
                        (cy4 * 2.0).clamp(-max_shift * 0.5, max_shift * 0.5),
                    );
                    have_coarse_seed = accepted4;
                    ran_coarse_4x = true;
                }
            }

            let lvl2 = LkLevel {
                anchor: &a1,
                anchor_valid: &av1,
                moving: &m1,
                moving_valid: &mv1,
                w: w1,
                h: h1,
                roi: roi1,
                init: seed1,
                max_shift: max_shift * 0.5,
                max_iters: LK_MAX_ITERS_COARSE,
            };
            if !ran_coarse_4x {
                let (cx2, cy2, accepted2) = search_coarse_int(&lvl2, max_c2);
                seed1 = (cx2, cy2);
                have_coarse_seed = accepted2;
            }
            if let Some((dx1, dy1)) = run_lk_level(LkLevel {
                init: seed1,
                ..lvl2
            }) {
                init_dx = (dx1 * 2.0).clamp(-max_shift, max_shift);
                init_dy = (dy1 * 2.0).clamp(-max_shift, max_shift);
            } else if have_coarse_seed {
                init_dx = (seed1.0 * 2.0).clamp(-max_shift, max_shift);
                init_dy = (seed1.1 * 2.0).clamp(-max_shift, max_shift);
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

#[inline]
fn f32_ord_key(v: f32) -> u32 {
    let bits = v.to_bits();
    let mask = ((bits as i32) >> 31) as u32 | 0x8000_0000;
    bits ^ mask
}

#[inline]
fn f32_from_ord_key(k: u32) -> f32 {
    let mask = ((k >> 31).wrapping_sub(1)) | 0x8000_0000;
    f32::from_bits(k ^ mask)
}

fn median_ord_keys_fast(keys: &mut [u32]) -> Option<f64> {
    let len = keys.len();
    if len == 0 {
        return None;
    }
    if len <= 256 {
        let mid = len / 2;
        let (_, upper_mid, _) = keys.select_nth_unstable(mid);
        return if len % 2 == 1 {
            Some(f64::from(f32_from_ord_key(*upper_mid)))
        } else {
            let hi = f64::from(f32_from_ord_key(*upper_mid));
            let lo = f64::from(f32_from_ord_key(*keys[..mid].iter().max()?));
            Some(0.5 * (lo + hi))
        };
    }
    // 10-bit L1-resident bucket histogram over [k_min, k_max] in order-preserving
    // u32 space, then select_nth_unstable only on the winning bucket(s).
    let mut k_min = u32::MAX;
    let mut k_max = 0u32;
    for &k in keys.iter() {
        if k < k_min {
            k_min = k;
        }
        if k > k_max {
            k_max = k;
        }
    }
    if k_min == k_max {
        return Some(f64::from(f32_from_ord_key(k_min)));
    }
    let span = k_max - k_min;
    let shift = (32 - span.leading_zeros()).saturating_sub(10);
    let mut hist = [0u32; 1024];
    for &k in keys.iter() {
        hist[((k - k_min) >> shift) as usize] += 1;
    }
    let mid = len / 2;
    let need_lo = len % 2 == 0;
    let target_lo = if need_lo { mid - 1 } else { mid };
    let mut cum = 0usize;
    let mut bin_lo = 1023usize;
    let mut bin_hi = 1023usize;
    let mut before_hi = 0usize;
    let mut found_lo = false;
    for (b, &c) in hist.iter().enumerate() {
        let cu = c as usize;
        if !found_lo && cum + cu > target_lo {
            bin_lo = b;
            found_lo = true;
        }
        if cum + cu > mid {
            bin_hi = b;
            before_hi = cum;
            break;
        }
        cum += cu;
    }
    if bin_lo == bin_hi {
        let mut bucket = Vec::with_capacity(hist[bin_hi] as usize);
        for &k in keys.iter() {
            if ((k - k_min) >> shift) as usize == bin_hi {
                bucket.push(k);
            }
        }
        let local_mid = mid - before_hi;
        let (_, upper_mid, _) = bucket.select_nth_unstable(local_mid);
        let hi = f64::from(f32_from_ord_key(*upper_mid));
        if need_lo {
            let lo = f64::from(f32_from_ord_key(*bucket[..local_mid].iter().max()?));
            Some(0.5 * (lo + hi))
        } else {
            Some(hi)
        }
    } else {
        let mut lo_max = 0u32;
        let mut hi_min = u32::MAX;
        for &k in keys.iter() {
            let b = ((k - k_min) >> shift) as usize;
            if b == bin_lo && k > lo_max {
                lo_max = k;
            }
            if b == bin_hi && k < hi_min {
                hi_min = k;
            }
        }
        Some(0.5 * (f64::from(f32_from_ord_key(lo_max)) + f64::from(f32_from_ord_key(hi_min))))
    }
}

fn median_f32_slice_fast(vals: &mut [f32]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut keys: Vec<u32> = Vec::with_capacity(vals.len());
    for &v in vals.iter() {
        if !v.is_finite() {
            return None;
        }
        keys.push(f32_ord_key(v));
    }
    median_ord_keys_fast(&mut keys)
}

fn hist_add_4way(
    h0: &mut [u32; 256],
    h1: &mut [u32; 256],
    h2: &mut [u32; 256],
    h3: &mut [u32; 256],
    px_r: &[u8],
    val_r: &[u8],
) -> usize {
    let mut cnt = 0usize;
    let len = px_r.len();
    let mut x = 0usize;
    while x + 4 <= len {
        let v0 = val_r[x];
        let v1 = val_r[x + 1];
        let v2 = val_r[x + 2];
        let v3 = val_r[x + 3];
        if (v0 & v1 & v2 & v3) != 0 {
            h0[usize::from(px_r[x])] += 1;
            h1[usize::from(px_r[x + 1])] += 1;
            h2[usize::from(px_r[x + 2])] += 1;
            h3[usize::from(px_r[x + 3])] += 1;
            cnt += 4;
        } else {
            if v0 != 0 {
                h0[usize::from(px_r[x])] += 1;
                cnt += 1;
            }
            if v1 != 0 {
                h1[usize::from(px_r[x + 1])] += 1;
                cnt += 1;
            }
            if v2 != 0 {
                h2[usize::from(px_r[x + 2])] += 1;
                cnt += 1;
            }
            if v3 != 0 {
                h3[usize::from(px_r[x + 3])] += 1;
                cnt += 1;
            }
        }
        x += 4;
    }
    while x < len {
        if val_r[x] != 0 {
            h0[usize::from(px_r[x])] += 1;
            cnt += 1;
        }
        x += 1;
    }
    cnt
}

fn roi_u8_median_masked(
    pixels: &[u8],
    valid: &[u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    lut: &InverseCrfLut,
) -> Option<f64> {
    let mut h0 = [0u32; 256];
    let mut h1 = [0u32; 256];
    let mut h2 = [0u32; 256];
    let mut h3 = [0u32; 256];
    let mut cnt = 0usize;
    for y in roi.1..roi.3 {
        let row = y * w;
        cnt += hist_add_4way(
            &mut h0,
            &mut h1,
            &mut h2,
            &mut h3,
            &pixels[row + roi.0..row + roi.2],
            &valid[row + roi.0..row + roi.2],
        );
    }
    for i in 0..256 {
        h0[i] += h1[i] + h2[i] + h3[i];
    }
    hist_u8_median_linear(&h0, cnt, lut)
}

fn hist_u8_median_linear(hist: &[u32; 256], count: usize, lut: &InverseCrfLut) -> Option<f64> {
    if count == 0 {
        return None;
    }
    let mid = count / 2;
    let target_lo = if count % 2 == 0 { mid - 1 } else { mid };
    let mut cum = 0usize;
    let mut lo_u8 = 255u8;
    let mut hi_u8 = 255u8;
    let mut found_lo = false;
    for (val, &c) in hist.iter().enumerate() {
        let cu = c as usize;
        if !found_lo && cum + cu > target_lo {
            lo_u8 = val as u8;
            found_lo = true;
        }
        if cum + cu > mid {
            hi_u8 = val as u8;
            break;
        }
        cum += cu;
    }
    let ped = lut.black_pedestal();
    let map = |px: u8| -> f64 {
        let lv = lut.lookup(px);
        f64::from(if ped == 0.0 { lv } else { (lv - ped).max(0.0) })
    };
    if lo_u8 == hi_u8 {
        Some(map(hi_u8))
    } else {
        Some(0.5 * (map(lo_u8) + map(hi_u8)))
    }
}

fn roi_border_and_face_medians_u8(
    pixels: &[u8],
    valid: &[u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    h: usize,
    lut: &InverseCrfLut,
    need_face: bool,
) -> (Option<f64>, Option<f64>) {
    let (x1, y1, x2, y2) = roi;
    let mut b0 = [0u32; 256];
    let mut b1 = [0u32; 256];
    let mut b2 = [0u32; 256];
    let mut b3 = [0u32; 256];
    let mut f0 = [0u32; 256];
    let mut f1 = [0u32; 256];
    let mut f2 = [0u32; 256];
    let mut f3 = [0u32; 256];
    let mut b_cnt = 0usize;
    let mut f_cnt = 0usize;
    for y in 0..h {
        let row = y * w;
        let px_r = &pixels[row..row + w];
        let val_r = &valid[row..row + w];
        if y >= y1 && y < y2 {
            b_cnt += hist_add_4way(
                &mut b0,
                &mut b1,
                &mut b2,
                &mut b3,
                &px_r[..x1],
                &val_r[..x1],
            );
            if need_face {
                f_cnt += hist_add_4way(
                    &mut f0,
                    &mut f1,
                    &mut f2,
                    &mut f3,
                    &px_r[x1..x2],
                    &val_r[x1..x2],
                );
            }
            b_cnt += hist_add_4way(
                &mut b0,
                &mut b1,
                &mut b2,
                &mut b3,
                &px_r[x2..],
                &val_r[x2..],
            );
        } else {
            b_cnt += hist_add_4way(&mut b0, &mut b1, &mut b2, &mut b3, px_r, val_r);
        }
    }
    for i in 0..256 {
        b0[i] += b1[i] + b2[i] + b3[i];
    }
    let b_med = (b_cnt >= MIN_BORDER_PIXELS)
        .then(|| hist_u8_median_linear(&b0, b_cnt, lut))
        .flatten();
    let f_med = if need_face && f_cnt >= MIN_VALID_FACE_PIXELS {
        for i in 0..256 {
            f0[i] += f1[i] + f2[i] + f3[i];
        }
        hist_u8_median_linear(&f0, f_cnt, lut)
    } else {
        None
    };
    (b_med, f_med)
}

fn roi_border_and_face_medians(
    img: &[f32],
    valid: &[u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    h: usize,
    need_face: bool,
) -> (Option<f64>, Option<f64>) {
    let (x1, y1, x2, y2) = roi;
    let face_cap = if need_face { (x2 - x1) * (y2 - y1) } else { 0 };
    let border_cap = (w * h).saturating_sub((x2 - x1) * (y2 - y1));
    let mut border = Vec::with_capacity(border_cap);
    let mut face = Vec::with_capacity(face_cap);
    for y in 0..h {
        let row = y * w;
        let img_r = &img[row..row + w];
        let val_r = &valid[row..row + w];
        if y >= y1 && y < y2 {
            for x in 0..x1 {
                let v = img_r[x];
                if val_r[x] != 0 && v.is_finite() {
                    border.push(v);
                }
            }
            if need_face {
                for x in x1..x2 {
                    let v = img_r[x];
                    if val_r[x] != 0 && v.is_finite() {
                        face.push(v);
                    }
                }
            }
            for x in x2..w {
                let v = img_r[x];
                if val_r[x] != 0 && v.is_finite() {
                    border.push(v);
                }
            }
        } else {
            for x in 0..w {
                let v = img_r[x];
                if val_r[x] != 0 && v.is_finite() {
                    border.push(v);
                }
            }
        }
    }
    let b_med = (border.len() >= MIN_BORDER_PIXELS)
        .then(|| median_f32_slice_fast(&mut border))
        .flatten();
    let f_med = if need_face && face.len() >= MIN_VALID_FACE_PIXELS {
        median_f32_slice_fast(&mut face)
    } else {
        None
    };
    (b_med, f_med)
}

fn build_sat_mask_and_linearize(
    frame: &BurstFrameInput<'_>,
    len: usize,
    lut: &InverseCrfLut,
    white_level: Option<u8>,
    grey16_shift: Option<u32>,
) -> (Vec<f32>, Vec<u8>, bool, bool) {
    let sat_thresh = white_level.map(|wl| wl.saturating_sub(2));
    let check_g16 = grey16_shift == Some(0) && frame.illumination == BurstIllumination::Lit;
    let pedestal = lut.black_pedestal();
    let mut g16_clamped = false;
    match (frame.plateau_mask, sat_thresh, check_g16) {
        (None, Some(t), false) => {
            let lin: Vec<f32> = if pedestal == 0.0 {
                frame.pixels.iter().map(|&px| lut.lookup(px)).collect()
            } else {
                frame
                    .pixels
                    .iter()
                    .map(|&px| (lut.lookup(px) - pedestal).max(0.0))
                    .collect()
            };
            let any_sat = frame.pixels.iter().any(|&px| px >= t);
            let valid = if any_sat {
                frame.pixels.iter().map(|&px| u8::from(px < t)).collect()
            } else {
                vec![1u8; len]
            };
            (lin, valid, false, any_sat)
        }
        (None, None, false) => {
            let lin: Vec<f32> = if pedestal == 0.0 {
                frame.pixels.iter().map(|&px| lut.lookup(px)).collect()
            } else {
                frame
                    .pixels
                    .iter()
                    .map(|&px| (lut.lookup(px) - pedestal).max(0.0))
                    .collect()
            };
            (lin, vec![1u8; len], false, false)
        }
        _ => {
            let mut lin = Vec::with_capacity(len);
            let mut valid = vec![1u8; len];
            let mut any_sat = false;
            for (p, &px) in frame.pixels.iter().enumerate() {
                let by_wl = sat_thresh.is_some_and(|t| px >= t);
                let by_plateau = frame.plateau_mask.is_some_and(|m| m[p] != 0);
                let by_g16 = check_g16 && px == 255;
                if by_g16 {
                    g16_clamped = true;
                }
                if by_wl || by_plateau || by_g16 {
                    valid[p] = 0;
                    any_sat = true;
                }
                let lv = lut.lookup(px);
                lin.push(if pedestal == 0.0 {
                    lv
                } else {
                    (lv - pedestal).max(0.0)
                });
            }
            (lin, valid, g16_clamped, any_sat)
        }
    }
}

fn validate_burst_timestamps_monotonic(frames: &[BurstFrameInput<'_>], max_span_us: u64) -> bool {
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
    true
}

/// Select the best maximal contiguous window `[start..=end]` whose timestamp
/// span is strictly below `max_span_us` and contains at least one `Lit` and one
/// `Dark` frame, prioritizing windows that contain `preferred_anchor`, then
/// larger frame count, then closest centering around `preferred_anchor`.
fn select_bounded_burst_window(
    frames: &[BurstFrameInput<'_>],
    preferred_anchor: usize,
    max_span_us: u64,
) -> Option<(usize, usize)> {
    let n = frames.len();
    if n < 2 || max_span_us == 0 {
        return None;
    }
    if frames[n - 1]
        .timestamp_us
        .saturating_sub(frames[0].timestamp_us)
        < max_span_us
    {
        return Some((0, n - 1));
    }

    let mut best: Option<(usize, usize, bool, usize, usize)> = None;
    let mut r = 0usize;
    for l in 0..n {
        if r < l {
            r = l;
        }
        while r + 1 < n
            && frames[r + 1]
                .timestamp_us
                .saturating_sub(frames[l].timestamp_us)
                < max_span_us
        {
            r += 1;
        }
        if r <= l {
            continue;
        }
        let mut has_lit = false;
        let mut has_dark = false;
        for f in &frames[l..=r] {
            match f.illumination {
                BurstIllumination::Lit => has_lit = true,
                BurstIllumination::Dark => has_dark = true,
            }
        }
        if !has_lit || !has_dark {
            continue;
        }
        let has_anchor = l <= preferred_anchor && preferred_anchor <= r;
        let count = r - l + 1;
        let center_dist = (l + r).abs_diff(2 * preferred_anchor);
        let better = match best {
            None => true,
            Some((_, _, b_anchor, b_count, b_dist)) => {
                (has_anchor, count, usize::MAX - center_dist)
                    > (b_anchor, b_count, usize::MAX - b_dist)
            }
        };
        if better {
            best = Some((l, r, has_anchor, count, center_dist));
        }
    }
    best.map(|(l, r, _, _, _)| (l, r))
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
    lut: &InverseCrfLut,
    dims: (usize, usize),
    roi: (usize, usize, usize, usize),
    anchor_idx: usize,
) -> (Vec<f64>, Vec<bool>, ExposureNormSource) {
    let (w, h) = dims;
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

    for (phase, phase_ref, phase_count) in [
        (BurstIllumination::Lit, Some(anchor_idx), n_lit),
        (BurstIllumination::Dark, dark_ref_idx, n_dark),
    ] {
        let Some(ref_idx) = phase_ref else {
            continue;
        };
        if phase_count < 2 {
            continue;
        }
        let (Some(b_ref), f_ref_opt) = (if lut.monotone_non_decreasing {
            roi_border_and_face_medians_u8(
                frames[ref_idx].pixels,
                &raw_valid[ref_idx],
                w,
                roi,
                h,
                lut,
                true,
            )
        } else {
            roi_border_and_face_medians(&raw_linear[ref_idx], &raw_valid[ref_idx], w, roi, h, true)
        }) else {
            continue;
        };
        if b_ref <= MIN_BORDER_REF {
            continue;
        }
        used_border = true;
        let c_ref = f_ref_opt.map(|f_med| f_med - b_ref);
        for (i, f) in frames.iter().enumerate() {
            if i == ref_idx || f.illumination != phase {
                continue;
            }
            let (Some(b_k), f_k_opt) = (if lut.monotone_non_decreasing {
                roi_border_and_face_medians_u8(f.pixels, &raw_valid[i], w, roi, h, lut, true)
            } else {
                roi_border_and_face_medians(&raw_linear[i], &raw_valid[i], w, roi, h, true)
            }) else {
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
    let a_img = &input.aligned[a];
    let b_img = &input.aligned[b];
    let av = &input.aligned_valid[a];
    let bv = &input.aligned_valid[b];
    let min_len = input.roi.3.saturating_mul(input.w);
    debug_assert!(
        a_img.len() >= min_len && b_img.len() >= min_len,
        "temporal noise frames must remain populated (not moved into ambient_l)"
    );
    if a_img.len() < min_len
        || b_img.len() < min_len
        || av.len() < min_len
        || bv.len() < min_len
        || input.valid.len() < min_len
    {
        return None;
    }
    let mut diffs = Vec::with_capacity((input.roi.3 - input.roi.1) * (input.roi.2 - input.roi.0));
    let mut first_d: Option<f32> = None;
    let mut all_equal = true;
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        let ar = &a_img[row + input.roi.0..row + input.roi.2];
        let br = &b_img[row + input.roi.0..row + input.roi.2];
        let vr = &input.valid[row + input.roi.0..row + input.roi.2];
        let avr = &av[row + input.roi.0..row + input.roi.2];
        let bvr = &bv[row + input.roi.0..row + input.roi.2];
        for col in 0..ar.len() {
            if (vr[col] & avr[col] & bvr[col]) == 0 {
                continue;
            }
            let d = br[col] - ar[col];
            if d.is_finite() {
                match first_d {
                    None => first_d = Some(d),
                    Some(fd) if d != fd => all_equal = false,
                    Some(_) => {}
                }
                diffs.push(d);
            }
        }
    }
    if diffs.len() < MIN_VALID_FACE_PIXELS {
        return None;
    }
    if all_equal {
        return Some(0.0);
    }
    let med_d = median_f32_slice_fast(&mut diffs)? as f32;
    for v in &mut diffs {
        *v = (*v - med_d).abs();
    }
    let mad = median_f32_slice_fast(&mut diffs)?;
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

fn compute_strobe_cov_slope(
    input: &CovSlopeInput<'_>,
    lit_med_override: Option<f64>,
) -> (f64, f64) {
    let min_len = input.roi.3.saturating_mul(input.w);
    debug_assert!(
        input.lit_ref.len() >= min_len,
        "covariance reference Lit frame must remain populated"
    );
    if input.lit_ref.len() < min_len
        || input.lit_ref_valid.len() < min_len
        || input.active_delta_l.len() < min_len
        || input.valid.len() < min_len
    {
        return (0.0, 0.0);
    }
    let lit_med = match lit_med_override {
        Some(m) => m,
        None => {
            let mut lit_vals =
                Vec::with_capacity((input.roi.3 - input.roi.1) * (input.roi.2 - input.roi.0));
            for y in input.roi.1..input.roi.3 {
                let row = y * input.w;
                for x in input.roi.0..input.roi.2 {
                    let idx = row + x;
                    if (input.valid[idx] & input.lit_ref_valid[idx]) != 0 {
                        let lv = input.lit_ref[idx];
                        let av = input.active_delta_l[idx];
                        if lv.is_finite() && av.is_finite() {
                            lit_vals.push(lv);
                        }
                    }
                }
            }
            let Some(m) = median_f32_slice_fast(&mut lit_vals) else {
                return (0.0, 0.0);
            };
            m
        }
    };
    let spec_thresh = if lit_med > 1e-4 {
        SPECULAR_MED_MULT * lit_med
    } else {
        f64::INFINITY
    };

    // Single-pass shifted covariance/variance around lit_med (numerically
    // centered while halving memory traffic over the face ROI).
    let mut sum_dx = 0.0_f64;
    let mut sum_dy = 0.0_f64;
    let mut sum_xx = 0.0_f64;
    let mut sum_xy = 0.0_f64;
    let mut count = 0usize;
    for y in input.roi.1..input.roi.3 {
        let row = y * input.w;
        let vr = &input.valid[row + input.roi.0..row + input.roi.2];
        let lvr = &input.lit_ref_valid[row + input.roi.0..row + input.roi.2];
        let lr = &input.lit_ref[row + input.roi.0..row + input.roi.2];
        let ar = &input.active_delta_l[row + input.roi.0..row + input.roi.2];
        for col in 0..vr.len() {
            if (vr[col] & lvr[col]) == 0 {
                continue;
            }
            let x_val = f64::from(lr[col]);
            let y_val = f64::from(ar[col]);
            if !x_val.is_finite() || !y_val.is_finite() || x_val > spec_thresh {
                continue;
            }
            let dx = x_val - lit_med;
            sum_dx += dx;
            sum_dy += y_val;
            sum_xx += dx * dx;
            sum_xy += dx * y_val;
            count += 1;
        }
    }
    if count < MIN_VALID_FACE_PIXELS {
        return (0.0, 0.0);
    }
    let inv_n = 1.0 / count as f64;
    let mean_dx = sum_dx * inv_n;
    let mean_dy = sum_dy * inv_n;
    let var_x = (sum_xx * inv_n - mean_dx * mean_dx).max(0.0);
    let cov_xy = sum_xy * inv_n - mean_dx * mean_dy;
    let slope = (cov_xy - input.w_ref * input.sigma_frame * input.sigma_frame) / (var_x + VAR_REG);
    (slope, var_x.sqrt())
}

fn pixel_saturated_in_aligned_frame(
    raw_valid: &[u8],
    wu: usize,
    hu: usize,
    x: usize,
    y: usize,
    dst_to_src: &Affine2,
) -> bool {
    let m = dst_to_src.m;
    if m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
        return raw_valid[y * wu + x] == 0;
    }
    let sx = f64::from(m[0]) * x as f64 + f64::from(m[1]) * y as f64 + f64::from(m[2]);
    let sy = f64::from(m[3]) * x as f64 + f64::from(m[4]) * y as f64 + f64::from(m[5]);
    if !sx.is_finite() || !sy.is_finite() {
        return false;
    }
    let x0 = sx.floor() as i64;
    let y0 = sy.floor() as i64;
    let fx = sx - x0 as f64;
    let fy = sy - y0 as f64;
    let max_x = wu as i64;
    let max_y = hu as i64;
    let need_x1 = fx != 0.0;
    let need_y1 = fy != 0.0;
    let x_hi = if need_x1 { x0 + 1 } else { x0 };
    let y_hi = if need_y1 { y0 + 1 } else { y0 };
    if x0 < 0 || y0 < 0 || x_hi >= max_x || y_hi >= max_y {
        // Out-of-bounds pixels are excluded as OOB support, never counted as saturation.
        return false;
    }
    let ux0 = x0 as usize;
    let uy0 = y0 as usize;
    let r0 = uy0 * wu;
    if !need_x1 && !need_y1 {
        raw_valid[r0 + ux0] == 0
    } else if !need_y1 {
        (raw_valid[r0 + ux0] & raw_valid[r0 + ux0 + 1]) == 0
    } else if !need_x1 {
        let r1 = (uy0 + 1) * wu;
        (raw_valid[r0 + ux0] & raw_valid[r1 + ux0]) == 0
    } else {
        let r1 = (uy0 + 1) * wu;
        (raw_valid[r0 + ux0]
            & raw_valid[r0 + ux0 + 1]
            & raw_valid[r1 + ux0]
            & raw_valid[r1 + ux0 + 1])
            == 0
    }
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
    if !validate_burst_timestamps_monotonic(frames, ctx.max_bracket_span_us) {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidTimestamps,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    }

    let Some(preferred_anchor) = choose_anchor_lit(frames) else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::MissingOrInvertedStrobe,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    };

    let Some((win_start, win_end)) =
        select_bounded_burst_window(frames, preferred_anchor, ctx.max_bracket_span_us)
    else {
        return LinearLockInResult::empty_abstain(
            w,
            h,
            PhotometryAbstainReason::InvalidTimestamps,
            n_lit,
            n_dark,
            ExposureNormSource::Uncompensated,
        );
    };
    let frames = &frames[win_start..=win_end];
    let n_lit = frames
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Lit)
        .count();
    let n_dark = frames.len() - n_lit;
    let anchor_idx = if (win_start..=win_end).contains(&preferred_anchor) {
        preferred_anchor - win_start
    } else {
        let Some(idx) = choose_anchor_lit(frames) else {
            return LinearLockInResult::empty_abstain(
                w,
                h,
                PhotometryAbstainReason::MissingOrInvertedStrobe,
                n_lit,
                n_dark,
                ExposureNormSource::Uncompensated,
            );
        };
        idx
    };

    // Build saturation masks and raw linearized radiance buffers in one pass.
    let mut raw_linear = Vec::with_capacity(frames.len());
    let mut raw_valid = Vec::with_capacity(frames.len());
    let mut frame_has_sat = Vec::with_capacity(frames.len());
    let mut grey16_zero_shift_clamp = false;
    for f in frames {
        let (lin, mask, g16, any_sat) =
            build_sat_mask_and_linearize(f, len, &ctx.lut, ctx.white_level, ctx.grey16_shift);
        if g16 {
            grey16_zero_shift_clamp = true;
        }
        raw_linear.push(lin);
        raw_valid.push(mask);
        frame_has_sat.push(any_sat);
    }

    // Exposure/ISO normalization (or safe SamePhaseBorderOnly fallback), in place.
    let (scales, transient, exposure_norm_source) = compute_exposure_scales(
        frames,
        &raw_linear,
        &raw_valid,
        &ctx.lut,
        (wu, hu),
        roi,
        anchor_idx,
    );
    let mut norm_linear = raw_linear;
    for (lin, &scale) in norm_linear.iter_mut().zip(scales.iter()) {
        let inv_s = (1.0 / scale) as f32;
        if inv_s != 1.0 {
            for v in lin.iter_mut() {
                *v *= inv_s;
            }
        }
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
        if let Some(t) = align_burst_frame_same_phase_01(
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

    // Count saturated face pixels on raw_valid before moving masks into aligned_valid.
    let mut participating = vec![false; frames.len()];
    match &selection {
        SelectedKernel::Triplets { triplets, .. } => {
            for tr in triplets {
                participating[tr.i0] = true;
                participating[tr.i1] = true;
                participating[tr.i2] = true;
            }
        }
        SelectedKernel::SinglePair { lit_idx, dark_idx } => {
            participating[*lit_idx] = true;
            participating[*dark_idx] = true;
        }
    }
    let mut support_indices: Vec<usize> = participating
        .iter()
        .enumerate()
        .filter_map(|(i, &p)| p.then_some(i))
        .collect();
    if !participating[anchor_idx] {
        support_indices.push(anchor_idx);
    }
    let face_total = (roi.2 - roi.0) * (roi.3 - roi.1);
    let any_part_sat = support_indices.iter().any(|&pi| frame_has_sat[pi]);
    let id_m = [1.0_f32, 0.0, 0.0, 0.0, 1.0, 0.0];
    let mut face_sat_count = 0usize;
    if any_part_sat {
        let sat_unwarped = support_indices
            .iter()
            .all(|&pi| !frame_has_sat[pi] || pi == anchor_idx || transforms[pi].m == id_m);
        if sat_unwarped {
            match support_indices.as_slice() {
                [i0, i1] => {
                    let rv0 = &raw_valid[*i0];
                    let rv1 = &raw_valid[*i1];
                    for y in roi.1..roi.3 {
                        let row = y * wu;
                        for x in roi.0..roi.2 {
                            let p = row + x;
                            if (rv0[p] & rv1[p]) == 0 {
                                face_sat_count += 1;
                            }
                        }
                    }
                }
                [i0, i1, i2] => {
                    let rv0 = &raw_valid[*i0];
                    let rv1 = &raw_valid[*i1];
                    let rv2 = &raw_valid[*i2];
                    for y in roi.1..roi.3 {
                        let row = y * wu;
                        for x in roi.0..roi.2 {
                            let p = row + x;
                            if (rv0[p] & rv1[p] & rv2[p]) == 0 {
                                face_sat_count += 1;
                            }
                        }
                    }
                }
                _ => {
                    for y in roi.1..roi.3 {
                        let row = y * wu;
                        for x in roi.0..roi.2 {
                            let p = row + x;
                            let mut any_sat = false;
                            for &pi in &support_indices {
                                if raw_valid[pi][p] == 0 {
                                    any_sat = true;
                                    break;
                                }
                            }
                            if any_sat {
                                face_sat_count += 1;
                            }
                        }
                    }
                }
            }
        } else {
            let sat_frames: Vec<usize> = support_indices
                .iter()
                .copied()
                .filter(|&pi| frame_has_sat[pi])
                .collect();
            for y in roi.1..roi.3 {
                for x in roi.0..roi.2 {
                    let mut any_sat = false;
                    for &pi in &sat_frames {
                        let t = if pi == anchor_idx {
                            &Affine2 { m: id_m }
                        } else {
                            &transforms[pi]
                        };
                        if pixel_saturated_in_aligned_frame(&raw_valid[pi], wu, hu, x, y, t) {
                            any_sat = true;
                            break;
                        }
                    }
                    if any_sat {
                        face_sat_count += 1;
                    }
                }
            }
        }
    }

    let all_part_unwarped_unsat = !any_part_sat
        && support_indices
            .iter()
            .all(|&pi| pi == anchor_idx || transforms[pi].m == id_m);

    // Warp participating frames in linear space with strict 4-tap validity propagation.
    let mut aligned = Vec::with_capacity(frames.len());
    let mut aligned_valid = Vec::with_capacity(frames.len());
    for (i, (lin, rv)) in norm_linear
        .into_iter()
        .zip(raw_valid.into_iter())
        .enumerate()
    {
        let is_identity = transforms[i].m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0];
        if i == anchor_idx || transient[i] || is_identity {
            aligned.push(lin);
            aligned_valid.push(rv);
        } else if let Some((wf, wv)) =
            warp_linear_affine_with_support(&lin, &rv, w, h, &transforms[i])
        {
            aligned.push(wf);
            aligned_valid.push(wv);
        } else {
            aligned.push(lin);
            aligned_valid.push(rv);
        }
    }

    // Compute exact per-frame kernel weights, active_delta_l, ambient_l, and combined valid_mask.
    let mut weights = vec![0.0_f64; frames.len()];
    let mut active_delta_l: Vec<f32>;
    let mut ambient_l: Vec<f32>;
    let mut valid_mask: Vec<u8>;
    let mut unwarped_ambient_u8_idx: Option<usize> = None;

    let non_transient_lit = frames
        .iter()
        .enumerate()
        .filter(|(i, f)| !transient[*i] && f.illumination == BurstIllumination::Lit)
        .count();

    let kernel = match selection {
        SelectedKernel::Triplets { kind, triplets } => {
            let inv_m = 1.0 / triplets.len() as f64;
            for tr in &triplets {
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
            if triplets.len() == 1 {
                let tr = triplets[0];
                let mut any_invalid = 0u8;
                if all_part_unwarped_unsat {
                    valid_mask = vec![1u8; len];
                } else {
                    let v0 = &aligned_valid[tr.i0];
                    let v1 = &aligned_valid[tr.i1];
                    let v2 = &aligned_valid[tr.i2];
                    valid_mask = v0
                        .iter()
                        .zip(v1.iter())
                        .zip(v2.iter())
                        .map(|((&a, &b), &c)| {
                            let ok = a & b & c;
                            any_invalid |= ok ^ 1;
                            ok
                        })
                        .collect();
                }
                let oma = (1.0 - tr.alpha) as f32;
                let alpha = tr.alpha as f32;
                if tr.first_is_lit {
                    if transforms[tr.i1].m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]
                        && scales[tr.i1] == 1.0
                        && ctx.lut.monotone_non_decreasing
                    {
                        unwarped_ambient_u8_idx = Some(tr.i1);
                    }
                    // Branchless vectorized active combination; tr.i1 is Dark and
                    // non_transient_lit >= 2 so aligned[tr.i1] is never read again.
                    {
                        let a0 = &aligned[tr.i0];
                        let a1 = &aligned[tr.i1];
                        let a2 = &aligned[tr.i2];
                        active_delta_l = a0
                            .iter()
                            .zip(a1.iter())
                            .zip(a2.iter())
                            .map(|((&x0, &x1), &x2)| oma * x0 - x1 + alpha * x2)
                            .collect();
                    }
                    ambient_l = std::mem::take(&mut aligned[tr.i1]);
                    if any_invalid != 0 {
                        for p in 0..len {
                            if valid_mask[p] == 0 {
                                active_delta_l[p] = 0.0;
                                ambient_l[p] = 0.0;
                            }
                        }
                    }
                } else {
                    active_delta_l = vec![0.0_f32; len];
                    ambient_l = vec![0.0_f32; len];
                    let a0 = &aligned[tr.i0];
                    let a1 = &aligned[tr.i1];
                    let a2 = &aligned[tr.i2];
                    for p in 0..len {
                        let interp_dark = oma * a0[p] + alpha * a2[p];
                        active_delta_l[p] = a1[p] - interp_dark;
                        ambient_l[p] = interp_dark;
                    }
                    if any_invalid != 0 {
                        for p in 0..len {
                            if valid_mask[p] == 0 {
                                active_delta_l[p] = 0.0;
                                ambient_l[p] = 0.0;
                            }
                        }
                    }
                }
            } else {
                active_delta_l = vec![0.0_f32; len];
                ambient_l = vec![0.0_f32; len];
                valid_mask = vec![1u8; len];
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
            }
            kind
        }
        SelectedKernel::SinglePair { lit_idx, dark_idx } => {
            weights[lit_idx] = 1.0;
            weights[dark_idx] = -1.0;
            if transforms[dark_idx].m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]
                && scales[dark_idx] == 1.0
                && ctx.lut.monotone_non_decreasing
            {
                unwarped_ambient_u8_idx = Some(dark_idx);
            }
            let mut any_invalid = 0u8;
            valid_mask = aligned_valid[lit_idx]
                .iter()
                .zip(aligned_valid[dark_idx].iter())
                .map(|(&a, &b)| {
                    let ok = a & b;
                    any_invalid |= ok ^ 1;
                    ok
                })
                .collect();
            active_delta_l = aligned[lit_idx]
                .iter()
                .zip(aligned[dark_idx].iter())
                .map(|(&l, &d)| l - d)
                .collect();
            if non_transient_lit >= 2 {
                ambient_l = std::mem::take(&mut aligned[dark_idx]);
            } else {
                ambient_l = aligned[dark_idx].clone();
            }
            if any_invalid != 0 {
                for p in 0..len {
                    if valid_mask[p] == 0 {
                        active_delta_l[p] = 0.0;
                        ambient_l[p] = 0.0;
                    }
                }
            }
            LockInKernel::SinglePair
        }
    };

    // Exported lit_ref_linear always comes from anchor_idx; intersect its
    // saturation/plateau mask into valid_mask whenever anchor_idx is outside
    // the demodulation kernel so downstream photometry never samples clipped
    // anchor pixels through the shared valid_mask.
    if !participating[anchor_idx] && frame_has_sat[anchor_idx] {
        let av = &aligned_valid[anchor_idx];
        for p in 0..len {
            if av[p] == 0 {
                valid_mask[p] = 0;
                active_delta_l[p] = 0.0;
                ambient_l[p] = 0.0;
            }
        }
    }

    // Measure face coverage, active/ambient medians, and negative fraction.
    let mut face_valid_count = 0usize;
    let mut neg_count = 0usize;
    let mut active_keys = Vec::with_capacity(face_total);
    let mut ambient_keys = if unwarped_ambient_u8_idx.is_some() {
        Vec::new()
    } else {
        Vec::with_capacity(face_total)
    };
    let use_amb_hist = unwarped_ambient_u8_idx.is_some();
    for y in roi.1..roi.3 {
        let row = y * wu;
        let vr = &valid_mask[row + roi.0..row + roi.2];
        let ar = &active_delta_l[row + roi.0..row + roi.2];
        if use_amb_hist {
            for col in 0..vr.len() {
                if vr[col] != 0 {
                    face_valid_count += 1;
                    let a = ar[col];
                    if a < 0.0 {
                        neg_count += 1;
                    }
                    if a.is_finite() {
                        active_keys.push(f32_ord_key(a));
                    }
                }
            }
        } else {
            let mr = &ambient_l[row + roi.0..row + roi.2];
            for col in 0..vr.len() {
                if vr[col] != 0 {
                    face_valid_count += 1;
                    let a = ar[col];
                    if a < 0.0 {
                        neg_count += 1;
                    }
                    if a.is_finite() {
                        active_keys.push(f32_ord_key(a));
                    }
                    let m = mr[col];
                    if m.is_finite() {
                        ambient_keys.push(f32_ord_key(m));
                    }
                }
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
    let active_median = median_ord_keys_fast(&mut active_keys).unwrap_or(0.0) as f32;
    let ambient_median = (if let Some(amb_idx) = unwarped_ambient_u8_idx {
        roi_u8_median_masked(frames[amb_idx].pixels, &valid_mask, wu, roi, &ctx.lut)
    } else {
        median_ord_keys_fast(&mut ambient_keys)
    })
    .unwrap_or(0.0) as f32;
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
    let cov_ref_mask_covered =
        participating[cov_ref_idx] || cov_ref_idx == anchor_idx || !frame_has_sat[cov_ref_idx];
    let lit_med_override = if (cov_ref_idx == anchor_idx
        || transforms[cov_ref_idx].m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0])
        && scales[cov_ref_idx] == 1.0
        && ctx.lut.monotone_non_decreasing
        && cov_ref_mask_covered
    {
        roi_u8_median_masked(frames[cov_ref_idx].pixels, &valid_mask, wu, roi, &ctx.lut)
    } else {
        None
    };
    let (strobe_cov_slope_f64, lit_std) = compute_strobe_cov_slope(
        &CovSlopeInput {
            active_delta_l: &active_delta_l,
            lit_ref: &aligned[cov_ref_idx],
            lit_ref_valid: &aligned_valid[cov_ref_idx],
            valid: &valid_mask,
            w: wu,
            roi,
            w_ref: cov_w_ref,
            sigma_frame: f64::from(noise_sigma_frame),
        },
        lit_med_override,
    );
    let strobe_cov_slope = strobe_cov_slope_f64 as f32;

    let (ambient_border_med, _) = if let Some(amb_idx) = unwarped_ambient_u8_idx {
        roi_border_and_face_medians_u8(
            frames[amb_idx].pixels,
            &valid_mask,
            wu,
            roi,
            hu,
            &ctx.lut,
            false,
        )
    } else {
        roi_border_and_face_medians(&ambient_l, &valid_mask, wu, roi, hu, false)
    };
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

    let lit_ref_linear = std::mem::take(&mut aligned[anchor_idx]);
    LinearLockInResult {
        width: w,
        height: h,
        lit_ref_linear,
        active_delta_l,
        ambient_l,
        valid_mask,
        anchor_idx: Some(win_start + anchor_idx),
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

    #[test]
    fn disjoint_non_participating_lit_saturation_does_not_leak_into_spec_thresh() {
        let (w, h) = (64u32, 64u32);
        let bbox = [16.0, 16.0, 48.0, 48.0];
        let pat = |x: usize, y: usize| -> f64 {
            let sx = ((x as f64 - 32.0) * 0.35).sin();
            let cy = ((y as f64 - 32.0) * 0.35).cos();
            0.5 + 0.5 * sx * cy
        };
        let l0 = make_face_frame(w, h, |x, y| quantize_u8(0.14 + 0.12 * pat(x, y)));
        let d1 = make_face_frame(w, h, |x, y| {
            if (16..48).contains(&x) && (43..48).contains(&y) {
                quantize_u8(0.14 + 0.12 * pat(x, y))
            } else {
                quantize_u8(0.04 + 0.02 * pat(x, y))
            }
        });
        let l2 = l0.clone();
        // Trailing non-participating Lit frame (weights[3] == 0.0) in a
        // [Lit, Dark, Lit, Lit] burst: upper 59% of the face ROI is saturated
        // (255 >= white_level 254), middle 25% is diffuse (~0.20), and bottom
        // 16% has an unsaturated specular highlight (0.78 > 2.5 * 0.20) with
        // zero active_delta_l. Masking saturated pixels in Lit_3 must keep
        // lit_med near 0.20 so the 0.78 highlight is rejected instead of
        // dragging strobe_cov_slope negative.
        let l3 = make_face_frame(w, h, |x, y| {
            if (16..48).contains(&x) && (16..35).contains(&y) {
                255
            } else if (16..48).contains(&x) && (43..48).contains(&y) {
                quantize_u8(0.78)
            } else {
                quantize_u8(0.14 + 0.12 * pat(x, y))
            }
        });
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut: InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0),
            white_level: Some(254),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
                frame_input(&l3, BurstIllumination::Lit, 49_000, None, false),
            ],
            &ctx,
        );
        assert_eq!(res.quality.abstain_reason, None);
        assert_eq!(res.quality.skin_saturated_frac, 0.0);
        assert!(
            res.quality.strobe_cov_slope > 0.70,
            "saturated pixels from non-participating Lit_3 leaked into lit_med/spec_thresh: slope={}",
            res.quality.strobe_cov_slope
        );
    }

    #[test]
    fn align_burst_frame_same_phase_accepts_non_binary_truthy_valid_masks() {
        let (w, h) = (64u32, 64u32);
        let bbox = [16.0, 16.0, 48.0, 48.0];
        let pat = |x: f64, y: f64| -> f32 {
            let g1 = (-((x - 30.0).powi(2) + (y - 31.0).powi(2)) / 24.0).exp();
            let g2 = 0.6 * (-((x - 36.0).powi(2) + (y - 27.0).powi(2)) / 14.0).exp();
            let wave = 0.08 * (x * 0.25).sin() * (y * 0.25).cos();
            (0.20 + 0.50 * (g1 + g2) + wave) as f32
        };
        let anchor: Vec<f32> = (0..(w * h) as usize)
            .map(|i| pat((i % w as usize) as f64, (i / w as usize) as f64))
            .collect();
        // moving(x + 2.5, y - 1.5) == anchor(x, y)
        let moving: Vec<f32> = (0..(w * h) as usize)
            .map(|i| pat((i % w as usize) as f64 - 2.5, (i / w as usize) as f64 + 1.5))
            .collect();
        // Disjoint truthy bitmasks (2 & 4 == 0) must still be treated as valid.
        let anchor_valid = vec![2u8; (w * h) as usize];
        let moving_valid = vec![4u8; (w * h) as usize];
        let t = align_burst_frame_same_phase(
            &anchor,
            &anchor_valid,
            &moving,
            &moving_valid,
            w,
            h,
            bbox,
        )
        .expect("non-binary truthy masks must align cleanly");
        assert!(
            (t.m[2] - 2.5).abs() <= 0.15 && (t.m[5] - (-1.5)).abs() <= 0.15,
            "unexpected shift with non-binary truthy masks: ({}, {})",
            t.m[2],
            t.m[5]
        );
    }

    #[test]
    fn fifteen_fps_ten_frame_burst_selects_bounded_window_around_gate() {
        let (w, h) = (48u32, 48u32);
        let bbox = [8.0, 8.0, 40.0, 40.0];
        let pat = |x: usize, y: usize| -> f64 {
            0.5 + 0.5 * ((x as f64 - 24.0) * 0.3).sin() * ((y as f64 - 24.0) * 0.3).cos()
        };
        let lit = make_face_frame(w, h, |x, y| quantize_u8(0.35 + 0.20 * pat(x, y)));
        let dark = make_face_frame(w, h, |_x, _y| quantize_u8(0.06));
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut: InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0),
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };

        // 10 alternating frames at 15 fps (~66,667 us spacing, ~600 ms total span > 300 ms).
        for gate_idx in [0usize, 4, 8] {
            let frames: Vec<BurstFrameInput<'_>> = (0..10usize)
                .map(|i| {
                    let is_lit = i % 2 == 0;
                    frame_input(
                        if is_lit { &lit } else { &dark },
                        if is_lit {
                            BurstIllumination::Lit
                        } else {
                            BurstIllumination::Dark
                        },
                        10_000 + (i as u64) * 66_667,
                        None,
                        i == gate_idx,
                    )
                })
                .collect();
            let res = demodulate_strobe_burst(&frames, &ctx);
            assert_eq!(
                res.quality.abstain_reason, None,
                "15 fps 10-frame burst with gate={gate_idx} should succeed within 300 ms bracket"
            );
            assert_eq!(res.quality.kernel, Some(LockInKernel::DetrendedMultiCycle));
            assert_eq!(res.anchor_idx, Some(gate_idx));
            assert!(res.quality.active_median > 0.30);
        }

        // If every adjacent interval exceeds max_bracket_span_us, must still fail closed.
        let wide_frames: Vec<BurstFrameInput<'_>> = (0..6usize)
            .map(|i| {
                let is_lit = i % 2 == 0;
                frame_input(
                    if is_lit { &lit } else { &dark },
                    if is_lit {
                        BurstIllumination::Lit
                    } else {
                        BurstIllumination::Dark
                    },
                    10_000 + (i as u64) * 350_000,
                    None,
                    i == 2,
                )
            })
            .collect();
        let wide_res = demodulate_strobe_burst(&wide_frames, &ctx);
        assert_eq!(
            wide_res.quality.abstain_reason,
            Some(PhotometryAbstainReason::InvalidTimestamps)
        );
    }

    #[test]
    fn disjoint_gate_anchor_saturation_propagates_to_valid_mask() {
        let (w, h) = (48u32, 48u32);
        let bbox = [8.0, 8.0, 40.0, 40.0];
        let pat = |x: usize, y: usize| -> f64 {
            0.5 + 0.5 * ((x as f64 - 24.0) * 0.3).sin() * ((y as f64 - 24.0) * 0.3).cos()
        };
        let l0 = make_face_frame(w, h, |x, y| quantize_u8(0.35 + 0.15 * pat(x, y)));
        let d1 = make_face_frame(w, h, |_x, _y| quantize_u8(0.06));
        let l2 = l0.clone();
        // Frame 3 is marked as the gate frame (anchor_idx = 3), outside the
        // selected [0, 1, 2] triplet, and carries a saturated patch inside the face ROI.
        let l3 = make_face_frame(w, h, |x, y| {
            if (16..24).contains(&x) && (16..24).contains(&y) {
                255
            } else {
                quantize_u8(0.35 + 0.15 * pat(x, y))
            }
        });
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut: InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0),
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, false),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
                frame_input(&l3, BurstIllumination::Lit, 49_000, None, true),
            ],
            &ctx,
        );
        assert_eq!(res.quality.abstain_reason, None);
        assert_eq!(res.anchor_idx, Some(3));
        assert!(res.quality.skin_saturated_frac > 0.0);
        for y in 16..24usize {
            for x in 16..24usize {
                let p = y * w as usize + x;
                assert_eq!(
                    res.valid_mask[p], 0,
                    "saturated anchor pixel ({x},{y}) must be masked in exported valid_mask"
                );
                assert_eq!(res.active_delta_l[p], 0.0);
                assert_eq!(res.ambient_l[p], 0.0);
            }
        }
        // Unsaturated face pixels outside the patch remain valid.
        assert_eq!(res.valid_mask[30 * w as usize + 30], 1);
    }

    #[test]
    fn aligned_motion_counts_saturation_in_anchor_roi_separately_from_oob() {
        let (w, h) = (128u32, 128u32);
        let bbox = [24.0, 24.0, 88.0, 88.0];
        let pat = |x: f64, y: f64| -> f64 {
            let g1 = (-((x - 52.0).powi(2) + (y - 54.0).powi(2)) / 90.0).exp();
            let g2 = 0.7 * (-((x - 66.0).powi(2) + (y - 44.0).powi(2)) / 60.0).exp();
            let wave = 0.10 * (x * 0.22).sin() * (y * 0.22).cos();
            (0.22 + 0.32 * (g1 + g2) + wave).clamp(0.05, 0.85)
        };
        // Anchor L0 at rest; D1 and L2 shifted by (+8, +8) in source coordinates
        // with saturated right/bottom strips inside the shifted face [88..96] that
        // land inside anchor ROI [24..88, 24..88] after alignment (~23.4% of ROI).
        let l0 = make_face_frame(w, h, |x, y| quantize_u8(pat(x as f64, y as f64)));
        let d1 = make_face_frame(w, h, |_x, _y| quantize_u8(0.05));
        let l2 = make_face_frame(w, h, |x, y| {
            let sx = x as f64 - 8.0;
            let sy = y as f64 - 8.0;
            if ((88..96).contains(&x) && (32..96).contains(&y))
                || ((88..96).contains(&y) && (32..96).contains(&x))
            {
                255
            } else {
                quantize_u8(pat(sx, sy))
            }
        });
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut: InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0),
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res = demodulate_strobe_burst(
            &[
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
            ],
            &ctx,
        );
        assert!(
            res.quality.skin_saturated_frac > 0.20,
            "aligned saturated strip under (+8,+8) motion must be counted in skin_saturated_frac: {}",
            res.quality.skin_saturated_frac
        );
        assert_eq!(
            res.quality.abstain_reason,
            Some(PhotometryAbstainReason::ExcessSaturation)
        );

        // Verify pure OOB support (no saturation anywhere) keeps skin_saturated_frac == 0.0.
        let mut rv_clean = vec![1u8; (w * h) as usize];
        rv_clean[0] = 0; // unsaturated elsewhere; shifted OOB must not count as saturation
        let shift_oob = Affine2 {
            m: [1.0, 0.0, -30.0, 0.0, 1.0, -30.0],
        };
        assert!(!pixel_saturated_in_aligned_frame(
            &rv_clean, w as usize, h as usize, 24, 24, &shift_oob
        ));
    }
}

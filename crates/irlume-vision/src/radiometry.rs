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

/// Maximum flat-cross tight bright-plateau fraction before unknown-rail
/// (`white_level == None`) radiometry abstains (matches `MAX_SAT_FRAC_ABSTAIN = 0.15`,
/// ADR-0050).
pub const FLAT_CROSS_UNKNOWN_RAIL_ABSTAIN_FRAC: f32 = 0.15;

/// Compiled per-camera-class IR inverse-CRF model selector (ADR-0050).
///
/// Auth-safety radiometric curves stay compiled in Rust rather than in
/// `cameras.d/` (preserving ADR-0023). Linear 16-bit (`Grey16`) streams use
/// [`InverseCrfModel::Linear`]; 8-bit UVC IR cameras (`Grey8` and 8-bit luma)
/// use `PowerGamma { gamma: 2.2 }`.
#[must_use]
pub fn default_ir_inverse_crf_model(
    is_linear_16bit: bool,
    _vid_pid: Option<(u16, u16)>,
) -> InverseCrfModel {
    if is_linear_16bit {
        InverseCrfModel::Linear
    } else {
        InverseCrfModel::PowerGamma { gamma: 2.2 }
    }
}

/// Builds the compiled IR inverse-CRF LUT for an IR stream, preserving
/// [`CodeRange::Limited16To235`] whenever the negotiated format reports
/// limited-range white level `Some(235)` (ADR-0050).
#[must_use]
pub fn default_ir_inverse_crf_lut(
    is_linear_16bit: bool,
    white_level: Option<u8>,
    vid_pid: Option<(u16, u16)>,
) -> InverseCrfLut {
    let code_range = if white_level == Some(235) {
        CodeRange::Limited16To235
    } else {
        CodeRange::Full0To255
    };
    InverseCrfLut::new(
        default_ir_inverse_crf_model(is_linear_16bit, vid_pid),
        code_range,
        0.0,
    )
}

/// Returns `true` only when `flat_cross` tight bright-plateau saturation should
/// trigger radiometric `ExcessSaturation` abstention (ADR-0050).
///
/// Restricted strictly to unknown-rail (`white_level.is_none()`) sensors above
/// [`FLAT_CROSS_UNKNOWN_RAIL_ABSTAIN_FRAC`] (`0.15`): when `white_level` is
/// known, `demodulate_strobe_burst` measures sensor clipping directly against
/// `white_level`, preventing both indoor early-AE false abstains and unclipped
/// matte-paper plateau bypasses.
#[must_use]
pub fn should_apply_flat_cross_washout_abstain(
    white_level: Option<u8>,
    tight_bright_frac: f32,
) -> bool {
    white_level.is_none()
        && tight_bright_frac.is_finite()
        && tight_bright_frac > FLAT_CROSS_UNKNOWN_RAIL_ABSTAIN_FRAC
}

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
const DARK_NGF_MIN_RAW_U8_MEAN: f64 = 3.0;
const DARK_NGF_MIN_MEAN: f64 = 0.08;
const DARK_NGF_MIN_GRAD_RMS: f64 = 0.015;
const DARK_NGF_MIN_SCORE: f64 = 0.45;
const DARK_NGF_PROMINENCE: f64 = 0.05;
const ROI_OUT_PAD_MONOTONE_PX: usize = 8;
const ROI_OUT_PAD_FALLBACK_PX: usize = 16;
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
    /// `demodulate_strobe_burst` populates pixels inside the padded `face_bbox`
    /// ROI and zeroes pixels outside (`valid_mask == 0`).
    pub active_delta_l: Vec<f32>,
    /// Estimated ambient radiance `L_amb` (`width * height`).
    /// `demodulate_strobe_burst` populates pixels inside the padded `face_bbox`
    /// ROI and zeroes pixels outside (`valid_mask == 0`).
    pub ambient_l: Vec<f32>,
    /// Per-pixel validity mask (`1` = valid, `0` = invalid/saturated/out-of-bounds).
    /// `demodulate_strobe_burst` populates pixels inside the padded `face_bbox`
    /// ROI and leaves pixels outside set to `0`.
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
    rect: (usize, usize, usize, usize),
    all_valid_finite: bool,
) -> (Vec<f32>, Vec<u8>, Vec<u8>, usize, usize) {
    let (x0, y0, cw, ch) = rect;
    let dw = cw / 2;
    let dh = ch / 2;
    let mut out = vec![0.0_f32; dw * dh];
    if all_valid_finite {
        for y in 0..dh {
            let sy = y0 + y * 2;
            let r0 = &img[sy * src_w + x0..sy * src_w + x0 + dw * 2];
            let r1 = &img[(sy + 1) * src_w + x0..(sy + 1) * src_w + x0 + dw * 2];
            let dst = &mut out[y * dw..y * dw + dw];
            for (x, d) in dst.iter_mut().enumerate() {
                let sx = x * 2;
                *d = 0.25 * (r0[sx] + r0[sx + 1] + r1[sx] + r1[sx + 1]);
            }
        }
        return (out, vec![1u8; dw * dh], vec![1u8; dh], dw, dh);
    }
    let mut out_v = vec![0u8; dw * dh];
    let mut row_clean = vec![1u8; dh];
    for y in 0..dh {
        let sy = y0 + y * 2;
        let r0 = &img[sy * src_w + x0..sy * src_w + x0 + dw * 2];
        let r1 = &img[(sy + 1) * src_w + x0..(sy + 1) * src_w + x0 + dw * 2];
        let v0 = &valid[sy * src_w + x0..sy * src_w + x0 + dw * 2];
        let v1 = &valid[(sy + 1) * src_w + x0..(sy + 1) * src_w + x0 + dw * 2];
        let dst = &mut out[y * dw..y * dw + dw];
        let dst_v = &mut out_v[y * dw..y * dw + dw];
        let mut clean = 1u8;
        for x in 0..dw {
            let sx = x * 2;
            if (v0[sx] & v0[sx + 1] & v1[sx] & v1[sx + 1]) != 0 {
                let sum = r0[sx] + r0[sx + 1] + r1[sx] + r1[sx + 1];
                if sum.is_finite() {
                    dst[x] = 0.25 * sum;
                    dst_v[x] = 1;
                } else {
                    clean = 0;
                }
            } else {
                clean = 0;
            }
        }
        row_clean[y] = clean;
    }
    (out, out_v, row_clean, dw, dh)
}

fn downsample_2x(
    img: &[f32],
    valid: &[u8],
    w: usize,
    h: usize,
    all_valid_finite: bool,
) -> (Vec<f32>, Vec<u8>, Vec<u8>, usize, usize) {
    downsample_2x_rect(img, valid, w, (0, 0, w, h), all_valid_finite)
}

#[inline]
fn sum8_f32(a: [f32; 8]) -> f64 {
    f64::from((a[0] + a[1]) + (a[2] + a[3])) + f64::from((a[4] + a[5]) + (a[6] + a[7]))
}

#[inline]
fn row_is_clean(flags: &[u8], y: usize) -> bool {
    flags.get(y).copied().unwrap_or(0) != 0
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
        let m_row = &level.moving[my * level.w + m_xs..my * level.w + m_xs + span];
        let row_fast = level.all_valid_finite
            || (level.all_finite
                && row_is_clean(level.anchor_row_clean, y)
                && row_is_clean(level.moving_row_clean, my));
        if row_fast {
            let mut rd = [0.0_f32; 8];
            let mut rs = [0.0_f32; 8];
            let chunks = span / 8;
            let main = chunks * 8;
            for c in 0..chunks {
                let off = c * 8;
                for k in 0..8 {
                    let diff = a_row[off + k] - m_row[off + k];
                    rd[k] += diff;
                    rs[k] += diff * diff;
                }
            }
            let mut tail_d = 0.0_f32;
            let mut tail_s = 0.0_f32;
            for col in main..span {
                let diff = a_row[col] - m_row[col];
                tail_d += diff;
                tail_s += diff * diff;
            }
            sum_diff += sum8_f32(rd) + f64::from(tail_d);
            sum_sq += sum8_f32(rs) + f64::from(tail_s);
            count += span;
        } else {
            let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
            let mv_row = &level.moving_valid[my * level.w + m_xs..my * level.w + m_xs + span];
            for col in 0..span {
                if (av_row[col] & mv_row[col]) == 0 {
                    continue;
                }
                let diff = a_row[col] - m_row[col];
                if level.all_finite || diff.is_finite() {
                    let df = f64::from(diff);
                    sum_diff += df;
                    sum_sq += df * df;
                    count += 1;
                }
            }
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
    let need_m1 = plan.fy != 0.0;
    let chunks = span / 8;
    let main = chunks * 8;
    for y in plan.ys..plan.ye {
        let my = (y as i64 + plan.iy) as usize;
        let a_row = &level.anchor[y * level.w + a_xs..y * level.w + a_xs + span];
        let r0 = my * level.w + m_xs;
        let row_fast = level.all_valid_finite
            || (level.all_finite
                && row_is_clean(level.anchor_row_clean, y)
                && row_is_clean(level.moving_row_clean, my)
                && (!need_m1 || row_is_clean(level.moving_row_clean, my + 1)));
        let mut rd = [0.0_f32; 8];
        let mut rs = [0.0_f32; 8];
        let mut tail_d = 0.0_f32;
        let mut tail_s = 0.0_f32;
        let mut row_cnt = 0usize;
        if plan.fx == 0.0 && plan.fy == 0.0 {
            let m0 = &level.moving[r0..r0 + span];
            if row_fast {
                for c in 0..chunks {
                    let off = c * 8;
                    for k in 0..8 {
                        let diff = a_row[off + k] - m0[off + k];
                        rd[k] += diff;
                        rs[k] += diff * diff;
                    }
                }
                for col in main..span {
                    let diff = a_row[col] - m0[col];
                    tail_d += diff;
                    tail_s += diff * diff;
                }
                row_cnt = span;
            } else {
                let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
                let mv0 = &level.moving_valid[r0..r0 + span];
                for col in 0..span {
                    if (av_row[col] & mv0[col]) == 0 {
                        continue;
                    }
                    let diff = a_row[col] - m0[col];
                    if level.all_finite || diff.is_finite() {
                        tail_d += diff;
                        tail_s += diff * diff;
                        row_cnt += 1;
                    }
                }
            }
        } else if plan.fy == 0.0 {
            let m0 = &level.moving[r0..r0 + span + 1];
            let omx = (1.0 - plan.fx) as f32;
            let fx = plan.fx as f32;
            if row_fast {
                for c in 0..chunks {
                    let off = c * 8;
                    for k in 0..8 {
                        let m = m0[off + k] * omx + m0[off + k + 1] * fx;
                        let diff = a_row[off + k] - m;
                        rd[k] += diff;
                        rs[k] += diff * diff;
                    }
                }
                for col in main..span {
                    let m = m0[col] * omx + m0[col + 1] * fx;
                    let diff = a_row[col] - m;
                    tail_d += diff;
                    tail_s += diff * diff;
                }
                row_cnt = span;
            } else {
                let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
                let mv0 = &level.moving_valid[r0..r0 + span + 1];
                for col in 0..span {
                    if (av_row[col] & mv0[col] & mv0[col + 1]) == 0 {
                        continue;
                    }
                    let m = m0[col] * omx + m0[col + 1] * fx;
                    let diff = a_row[col] - m;
                    if level.all_finite || diff.is_finite() {
                        tail_d += diff;
                        tail_s += diff * diff;
                        row_cnt += 1;
                    }
                }
            }
        } else if plan.fx == 0.0 {
            let r1 = (my + 1) * level.w + m_xs;
            let m0 = &level.moving[r0..r0 + span];
            let m1 = &level.moving[r1..r1 + span];
            let omy = (1.0 - plan.fy) as f32;
            let fy = plan.fy as f32;
            if row_fast {
                for c in 0..chunks {
                    let off = c * 8;
                    for k in 0..8 {
                        let m = m0[off + k] * omy + m1[off + k] * fy;
                        let diff = a_row[off + k] - m;
                        rd[k] += diff;
                        rs[k] += diff * diff;
                    }
                }
                for col in main..span {
                    let m = m0[col] * omy + m1[col] * fy;
                    let diff = a_row[col] - m;
                    tail_d += diff;
                    tail_s += diff * diff;
                }
                row_cnt = span;
            } else {
                let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
                let mv0 = &level.moving_valid[r0..r0 + span];
                let mv1 = &level.moving_valid[r1..r1 + span];
                for col in 0..span {
                    if (av_row[col] & mv0[col] & mv1[col]) == 0 {
                        continue;
                    }
                    let m = m0[col] * omy + m1[col] * fy;
                    let diff = a_row[col] - m;
                    if level.all_finite || diff.is_finite() {
                        tail_d += diff;
                        tail_s += diff * diff;
                        row_cnt += 1;
                    }
                }
            }
        } else {
            let r1 = (my + 1) * level.w + m_xs;
            let m0 = &level.moving[r0..r0 + span + 1];
            let m1 = &level.moving[r1..r1 + span + 1];
            if row_fast {
                for c in 0..chunks {
                    let off = c * 8;
                    for k in 0..8 {
                        let m = w00 * m0[off + k]
                            + w10 * m0[off + k + 1]
                            + w01 * m1[off + k]
                            + w11 * m1[off + k + 1];
                        let diff = a_row[off + k] - m;
                        rd[k] += diff;
                        rs[k] += diff * diff;
                    }
                }
                for col in main..span {
                    let m = w00 * m0[col] + w10 * m0[col + 1] + w01 * m1[col] + w11 * m1[col + 1];
                    let diff = a_row[col] - m;
                    tail_d += diff;
                    tail_s += diff * diff;
                }
                row_cnt = span;
            } else {
                let av_row = &level.anchor_valid[y * level.w + a_xs..y * level.w + a_xs + span];
                let mv0 = &level.moving_valid[r0..r0 + span + 1];
                let mv1 = &level.moving_valid[r1..r1 + span + 1];
                for col in 0..span {
                    if (av_row[col] & mv0[col] & mv0[col + 1] & mv1[col] & mv1[col + 1]) == 0 {
                        continue;
                    }
                    let m = w00 * m0[col] + w10 * m0[col + 1] + w01 * m1[col] + w11 * m1[col + 1];
                    let diff = a_row[col] - m;
                    if level.all_finite || diff.is_finite() {
                        tail_d += diff;
                        tail_s += diff * diff;
                        row_cnt += 1;
                    }
                }
            }
        }
        sum_diff += sum8_f32(rd) + f64::from(tail_d);
        sum_sq += sum8_f32(rs) + f64::from(tail_s);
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
struct LkHessian {
    hxx: f64,
    hxy: f64,
    hyy: f64,
    grad_count: usize,
}

#[derive(Clone, Copy)]
struct LkLevel<'a> {
    anchor: &'a [f32],
    anchor_valid: &'a [u8],
    anchor_row_clean: &'a [u8],
    moving: &'a [f32],
    moving_valid: &'a [u8],
    moving_row_clean: &'a [u8],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    init: (f64, f64),
    max_shift: f64,
    max_iters: usize,
    all_valid_finite: bool,
    all_finite: bool,
    precomputed_hessian: Option<LkHessian>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal LK structure-tensor helper bundles anchor slices, dimensions, ROI, and fast-path flags"
)]
fn compute_lk_hessian(
    anchor: &[f32],
    anchor_valid: &[u8],
    anchor_row_clean: &[u8],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    all_valid_finite: bool,
    all_finite: bool,
) -> Option<LkHessian> {
    let (x1, y1, x2, y2) = roi;
    if x2 <= x1 + 2 || y2 <= y1 + 2 {
        return None;
    }
    let rx1 = x1.max(1);
    let ry1 = y1.max(1);
    let rx2 = x2.min(w.saturating_sub(1));
    let ry2 = y2.min(h.saturating_sub(1));
    if rx2 <= rx1 || ry2 <= ry1 {
        return None;
    }
    let span = rx2 - rx1;
    let chunks = span / 8;
    let main = chunks * 8;
    let mut hxx = 0.0_f64;
    let mut hxy = 0.0_f64;
    let mut hyy = 0.0_f64;
    let mut grad_count = 0usize;
    for y in ry1..ry2 {
        let a_l = &anchor[y * w + rx1 - 1..y * w + rx1 - 1 + span];
        let a_r = &anchor[y * w + rx1 + 1..y * w + rx1 + 1 + span];
        let a_up = &anchor[(y - 1) * w + rx1..(y - 1) * w + rx1 + span];
        let a_dn = &anchor[(y + 1) * w + rx1..(y + 1) * w + rx1 + span];
        let row_fast = all_valid_finite
            || (all_finite
                && row_is_clean(anchor_row_clean, y - 1)
                && row_is_clean(anchor_row_clean, y)
                && row_is_clean(anchor_row_clean, y + 1));
        if row_fast {
            let mut rxx = [0.0_f32; 8];
            let mut rxy = [0.0_f32; 8];
            let mut ryy = [0.0_f32; 8];
            for c in 0..chunks {
                let off = c * 8;
                for k in 0..8 {
                    let gx = 0.5 * (a_r[off + k] - a_l[off + k]);
                    let gy = 0.5 * (a_dn[off + k] - a_up[off + k]);
                    rxx[k] += gx * gx;
                    rxy[k] += gx * gy;
                    ryy[k] += gy * gy;
                }
            }
            let mut txx = 0.0_f32;
            let mut txy = 0.0_f32;
            let mut tyy = 0.0_f32;
            for col in main..span {
                let gx = 0.5 * (a_r[col] - a_l[col]);
                let gy = 0.5 * (a_dn[col] - a_up[col]);
                txx += gx * gx;
                txy += gx * gy;
                tyy += gy * gy;
            }
            hxx += sum8_f32(rxx) + f64::from(txx);
            hxy += sum8_f32(rxy) + f64::from(txy);
            hyy += sum8_f32(ryy) + f64::from(tyy);
            grad_count += span;
        } else {
            let av_row = &anchor_valid[y * w..y * w + w];
            let av_up = &anchor_valid[(y - 1) * w + rx1..(y - 1) * w + rx1 + span];
            let av_dn = &anchor_valid[(y + 1) * w + rx1..(y + 1) * w + rx1 + span];
            let mut txx = 0.0_f32;
            let mut txy = 0.0_f32;
            let mut tyy = 0.0_f32;
            let mut rc = 0usize;
            for col in 0..span {
                let x = rx1 + col;
                if (av_row[x] & av_row[x - 1] & av_row[x + 1] & av_up[col] & av_dn[col]) == 0 {
                    continue;
                }
                let gx = 0.5 * (a_r[col] - a_l[col]);
                let gy = 0.5 * (a_dn[col] - a_up[col]);
                if !(all_finite || (gx.is_finite() && gy.is_finite())) {
                    continue;
                }
                txx += gx * gx;
                txy += gx * gy;
                tyy += gy * gy;
                rc += 1;
            }
            hxx += f64::from(txx);
            hxy += f64::from(txy);
            hyy += f64::from(tyy);
            grad_count += rc;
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
    Some(LkHessian {
        hxx,
        hxy,
        hyy,
        grad_count,
    })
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

    let hess = match level.precomputed_hessian {
        Some(h) => h,
        None => compute_lk_hessian(
            level.anchor,
            level.anchor_valid,
            level.anchor_row_clean,
            level.w,
            level.h,
            level.roi,
            level.all_valid_finite,
            level.all_finite,
        )?,
    };
    let (hxx, hxy, hyy, grad_count) = (hess.hxx, hess.hxy, hess.hyy, hess.grad_count);
    let (mut dx, mut dy) = level.init;

    // When all pixels are valid and finite, fuse the initial MSE into iter 0
    // so we avoid an entire redundant pass over the ROI.
    let mut best_mse = if level.all_valid_finite {
        0.0_f64
    } else {
        lk_mse(&level, (rx1, ry1, rx2, ry2), dx, dy)?.0
    };

    for iter in 0..level.max_iters {
        let track_r2 = level.all_valid_finite && iter == 0;
        let (bx_raw, by_raw, sum_gx, sum_gy, sum_r, sum_r2, valid_n) = {
            let Some(plan) = translation_plan(level.w, level.h, (rx1, ry1, rx2, ry2), dx, dy)
            else {
                if track_r2 {
                    return None;
                }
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
            let need_m1 = plan.fy != 0.0;
            let chunks = span / 8;
            let main = chunks * 8;
            let mut bx_raw = 0.0_f64;
            let mut by_raw = 0.0_f64;
            let mut sum_gx = 0.0_f64;
            let mut sum_gy = 0.0_f64;
            let mut sum_r = 0.0_f64;
            let mut sum_r2 = 0.0_f64;
            let mut valid_n = 0usize;
            for y in plan.ys..plan.ye {
                let a_row = &level.anchor[y * level.w..y * level.w + level.w];
                let a_mid = &a_row[a_xs..a_xs + span];
                let a_l = &a_row[a_xs - 1..a_xs - 1 + span];
                let a_r = &a_row[a_xs + 1..a_xs + 1 + span];
                let a_up = &level.anchor[(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                let a_dn = &level.anchor[(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
                let my = (y as i64 + plan.iy) as usize;
                let r0 = my * level.w + m_xs;
                let row_fast = level.all_valid_finite
                    || (level.all_finite
                        && row_is_clean(level.anchor_row_clean, y - 1)
                        && row_is_clean(level.anchor_row_clean, y)
                        && row_is_clean(level.anchor_row_clean, y + 1)
                        && row_is_clean(level.moving_row_clean, my)
                        && (!need_m1 || row_is_clean(level.moving_row_clean, my + 1)));
                let mut vbx = [0.0_f32; 8];
                let mut vby = [0.0_f32; 8];
                let mut vgx = [0.0_f32; 8];
                let mut vgy = [0.0_f32; 8];
                let mut vr = [0.0_f32; 8];
                let mut vr2 = [0.0_f32; 8];
                let mut rbx = 0.0_f32;
                let mut rby = 0.0_f32;
                let mut rgx = 0.0_f32;
                let mut rgy = 0.0_f32;
                let mut rr = 0.0_f32;
                let mut rr2 = 0.0_f32;
                let mut rn = 0usize;
                if plan.fx == 0.0 && plan.fy == 0.0 {
                    let m0 = &level.moving[r0..r0 + span];
                    if row_fast {
                        for c in 0..chunks {
                            let off = c * 8;
                            for k in 0..8 {
                                let gx = 0.5 * (a_r[off + k] - a_l[off + k]);
                                let gy = 0.5 * (a_dn[off + k] - a_up[off + k]);
                                let r = a_mid[off + k] - m0[off + k];
                                vbx[k] += gx * r;
                                vby[k] += gy * r;
                                vgx[k] += gx;
                                vgy[k] += gy;
                                vr[k] += r;
                                if track_r2 {
                                    vr2[k] += r * r;
                                }
                            }
                        }
                        for col in main..span {
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m0[col];
                            rbx += gx * r;
                            rby += gy * r;
                            rgx += gx;
                            rgy += gy;
                            rr += r;
                            if track_r2 {
                                rr2 += r * r;
                            }
                        }
                        rn = span;
                    } else {
                        let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
                        let av_up = &level.anchor_valid
                            [(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                        let av_dn = &level.anchor_valid
                            [(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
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
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m0[col];
                            if !(level.all_finite
                                || (gx.is_finite() && gy.is_finite() && r.is_finite()))
                            {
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
                } else if plan.fy == 0.0 {
                    let m0 = &level.moving[r0..r0 + span + 1];
                    let omx = (1.0 - plan.fx) as f32;
                    let fx = plan.fx as f32;
                    if row_fast {
                        for c in 0..chunks {
                            let off = c * 8;
                            for k in 0..8 {
                                let m = m0[off + k] * omx + m0[off + k + 1] * fx;
                                let gx = 0.5 * (a_r[off + k] - a_l[off + k]);
                                let gy = 0.5 * (a_dn[off + k] - a_up[off + k]);
                                let r = a_mid[off + k] - m;
                                vbx[k] += gx * r;
                                vby[k] += gy * r;
                                vgx[k] += gx;
                                vgy[k] += gy;
                                vr[k] += r;
                                if track_r2 {
                                    vr2[k] += r * r;
                                }
                            }
                        }
                        for col in main..span {
                            let m = m0[col] * omx + m0[col + 1] * fx;
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            rbx += gx * r;
                            rby += gy * r;
                            rgx += gx;
                            rgy += gy;
                            rr += r;
                            if track_r2 {
                                rr2 += r * r;
                            }
                        }
                        rn = span;
                    } else {
                        let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
                        let av_up = &level.anchor_valid
                            [(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                        let av_dn = &level.anchor_valid
                            [(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
                        let mv0 = &level.moving_valid[r0..r0 + span + 1];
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
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            if !(level.all_finite
                                || (gx.is_finite() && gy.is_finite() && r.is_finite()))
                            {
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
                } else if plan.fx == 0.0 {
                    let r1 = (my + 1) * level.w + m_xs;
                    let m0 = &level.moving[r0..r0 + span];
                    let m1 = &level.moving[r1..r1 + span];
                    let omy = (1.0 - plan.fy) as f32;
                    let fy = plan.fy as f32;
                    if row_fast {
                        for c in 0..chunks {
                            let off = c * 8;
                            for k in 0..8 {
                                let m = m0[off + k] * omy + m1[off + k] * fy;
                                let gx = 0.5 * (a_r[off + k] - a_l[off + k]);
                                let gy = 0.5 * (a_dn[off + k] - a_up[off + k]);
                                let r = a_mid[off + k] - m;
                                vbx[k] += gx * r;
                                vby[k] += gy * r;
                                vgx[k] += gx;
                                vgy[k] += gy;
                                vr[k] += r;
                                if track_r2 {
                                    vr2[k] += r * r;
                                }
                            }
                        }
                        for col in main..span {
                            let m = m0[col] * omy + m1[col] * fy;
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            rbx += gx * r;
                            rby += gy * r;
                            rgx += gx;
                            rgy += gy;
                            rr += r;
                            if track_r2 {
                                rr2 += r * r;
                            }
                        }
                        rn = span;
                    } else {
                        let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
                        let av_up = &level.anchor_valid
                            [(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                        let av_dn = &level.anchor_valid
                            [(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
                        let mv0 = &level.moving_valid[r0..r0 + span];
                        let mv1 = &level.moving_valid[r1..r1 + span];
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
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            if !(level.all_finite
                                || (gx.is_finite() && gy.is_finite() && r.is_finite()))
                            {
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
                } else {
                    let r1 = (my + 1) * level.w + m_xs;
                    let m0 = &level.moving[r0..r0 + span + 1];
                    let m1 = &level.moving[r1..r1 + span + 1];
                    if row_fast {
                        for c in 0..chunks {
                            let off = c * 8;
                            for k in 0..8 {
                                let m = w00 * m0[off + k]
                                    + w10 * m0[off + k + 1]
                                    + w01 * m1[off + k]
                                    + w11 * m1[off + k + 1];
                                let gx = 0.5 * (a_r[off + k] - a_l[off + k]);
                                let gy = 0.5 * (a_dn[off + k] - a_up[off + k]);
                                let r = a_mid[off + k] - m;
                                vbx[k] += gx * r;
                                vby[k] += gy * r;
                                vgx[k] += gx;
                                vgy[k] += gy;
                                vr[k] += r;
                                if track_r2 {
                                    vr2[k] += r * r;
                                }
                            }
                        }
                        for col in main..span {
                            let m = w00 * m0[col]
                                + w10 * m0[col + 1]
                                + w01 * m1[col]
                                + w11 * m1[col + 1];
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            rbx += gx * r;
                            rby += gy * r;
                            rgx += gx;
                            rgy += gy;
                            rr += r;
                            if track_r2 {
                                rr2 += r * r;
                            }
                        }
                        rn = span;
                    } else {
                        let av_row = &level.anchor_valid[y * level.w..y * level.w + level.w];
                        let av_up = &level.anchor_valid
                            [(y - 1) * level.w + a_xs..(y - 1) * level.w + a_xs + span];
                        let av_dn = &level.anchor_valid
                            [(y + 1) * level.w + a_xs..(y + 1) * level.w + a_xs + span];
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
                            let m = w00 * m0[col]
                                + w10 * m0[col + 1]
                                + w01 * m1[col]
                                + w11 * m1[col + 1];
                            let gx = 0.5 * (a_r[col] - a_l[col]);
                            let gy = 0.5 * (a_dn[col] - a_up[col]);
                            let r = a_mid[col] - m;
                            if !(level.all_finite
                                || (gx.is_finite() && gy.is_finite() && r.is_finite()))
                            {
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
                }
                bx_raw += sum8_f32(vbx) + f64::from(rbx);
                by_raw += sum8_f32(vby) + f64::from(rby);
                sum_gx += sum8_f32(vgx) + f64::from(rgx);
                sum_gy += sum8_f32(vgy) + f64::from(rgy);
                sum_r += sum8_f32(vr) + f64::from(rr);
                if track_r2 {
                    sum_r2 += sum8_f32(vr2) + f64::from(rr2);
                }
                valid_n += rn;
            }
            (bx_raw, by_raw, sum_gx, sum_gy, sum_r, sum_r2, valid_n)
        };
        if valid_n < MIN_VALID_FACE_PIXELS {
            if track_r2 {
                return None;
            }
            break;
        }
        let n_f = valid_n as f64;
        let mean_r = sum_r / n_f;
        if track_r2 {
            best_mse = (sum_r2 / n_f - mean_r * mean_r).max(0.0);
        }
        let bx = bx_raw - mean_r * sum_gx;
        let by = by_raw - mean_r * sum_gy;
        let scale = n_f / grad_count as f64;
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
        if moved < 1e-5 {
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

struct AnchorLkCache {
    cx0: usize,
    cy0: usize,
    cw: usize,
    ch: usize,
    a1: Vec<f32>,
    av1: Vec<u8>,
    a1_rc: Vec<u8>,
    w1: usize,
    h1: usize,
    roi1: (usize, usize, usize, usize),
    a2: Vec<f32>,
    av2: Vec<u8>,
    a2_rc: Vec<u8>,
    w2: usize,
    h2: usize,
    roi2: (usize, usize, usize, usize),
    hess2: Option<LkHessian>,
    hess0: Option<LkHessian>,
}

impl AnchorLkCache {
    #[expect(
        clippy::too_many_arguments,
        reason = "internal anchor pyramid cache builder takes anchor planes, dimensions, ROI, and fast-path flags"
    )]
    fn build(
        anchor: &[f32],
        anchor_valid: &[u8],
        anchor_row_clean: &[u8],
        wu: usize,
        hu: usize,
        roi: (usize, usize, usize, usize),
        max_shift: f64,
        anchor_all_valid_finite: bool,
        all_finite: bool,
    ) -> Self {
        let pad = (max_shift.ceil() as usize).saturating_add(4);
        let cx0 = roi.0.saturating_sub(pad) & !3;
        let cy0 = roi.1.saturating_sub(pad) & !3;
        let cx1 = (roi.2 + pad).min(wu);
        let cy1 = (roi.3 + pad).min(hu);
        let cw = cx1 - cx0;
        let ch = cy1 - cy0;
        let roi0 = (roi.0 - cx0, roi.1 - cy0, roi.2 - cx0, roi.3 - cy0);
        let hess0 = compute_lk_hessian(
            anchor,
            anchor_valid,
            anchor_row_clean,
            wu,
            hu,
            roi,
            anchor_all_valid_finite,
            all_finite,
        );
        if cw >= 16 && ch >= 16 {
            let (a1, av1, a1_rc, w1, h1) = downsample_2x_rect(
                anchor,
                anchor_valid,
                wu,
                (cx0, cy0, cw, ch),
                anchor_all_valid_finite,
            );
            let roi1 = (roi0.0 / 2, roi0.1 / 2, roi0.2 / 2, roi0.3 / 2);
            let hess2 = compute_lk_hessian(
                &a1,
                &av1,
                &a1_rc,
                w1,
                h1,
                roi1,
                anchor_all_valid_finite,
                all_finite,
            );
            let (a2, av2, a2_rc, w2, h2, roi2) = if w1 >= 8 && h1 >= 8 {
                let (a2, av2, a2_rc, w2, h2) =
                    downsample_2x(&a1, &av1, w1, h1, anchor_all_valid_finite);
                let roi2 = (roi1.0 / 2, roi1.1 / 2, roi1.2 / 2, roi1.3 / 2);
                (a2, av2, a2_rc, w2, h2, roi2)
            } else {
                (Vec::new(), Vec::new(), Vec::new(), 0, 0, (0, 0, 0, 0))
            };
            Self {
                cx0,
                cy0,
                cw,
                ch,
                a1,
                av1,
                a1_rc,
                w1,
                h1,
                roi1,
                a2,
                av2,
                a2_rc,
                w2,
                h2,
                roi2,
                hess2,
                hess0,
            }
        } else {
            Self {
                cx0,
                cy0,
                cw,
                ch,
                a1: Vec::new(),
                av1: Vec::new(),
                a1_rc: Vec::new(),
                w1: 0,
                h1: 0,
                roi1: (0, 0, 0, 0),
                a2: Vec::new(),
                av2: Vec::new(),
                a2_rc: Vec::new(),
                w2: 0,
                h2: 0,
                roi2: (0, 0, 0, 0),
                hess2: None,
                hess0,
            }
        }
    }
}

struct SamePhaseAlignInput<'a> {
    anchor: &'a [f32],
    anchor_valid: &'a [u8],
    anchor_row_clean: &'a [u8],
    moving: &'a [f32],
    moving_valid: &'a [u8],
    moving_row_clean: &'a [u8],
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    max_shift: f64,
    all_valid_finite: bool,
    all_finite: bool,
    moving_all_valid_finite: bool,
    anchor_cache: Option<&'a AnchorLkCache>,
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
    align_burst_frame_same_phase_roi(&SamePhaseAlignInput {
        anchor,
        anchor_valid,
        anchor_row_clean: &[],
        moving,
        moving_valid,
        moving_row_clean: &[],
        w: wu,
        h: hu,
        roi,
        max_shift,
        all_valid_finite: false,
        all_finite: false,
        moving_all_valid_finite: false,
        anchor_cache: None,
    })
}

fn align_burst_frame_same_phase_roi(input: &SamePhaseAlignInput<'_>) -> Option<Affine2> {
    let (wu, hu, roi, max_shift) = (input.w, input.h, input.roi, input.max_shift);
    let (anchor, anchor_valid) = (input.anchor, input.anchor_valid);
    let (moving, moving_valid) = (input.moving, input.moving_valid);
    if !max_shift.is_finite() || max_shift <= 0.0 || wu == 0 || hu == 0 {
        return None;
    }

    let owned_cache;
    let cache = match input.anchor_cache {
        Some(c) => c,
        None => {
            owned_cache = AnchorLkCache::build(
                anchor,
                anchor_valid,
                input.anchor_row_clean,
                wu,
                hu,
                roi,
                max_shift,
                input.all_valid_finite,
                input.all_finite,
            );
            &owned_cache
        }
    };
    let (cx0, cy0, cw, ch) = (cache.cx0, cache.cy0, cache.cw, cache.ch);
    let hess0 = cache.hess0?;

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
    if cw >= 16 && ch >= 16 && cache.w1 > 0 {
        let (m1, mv1, m1_rc, _, _) = downsample_2x_rect(
            moving,
            moving_valid,
            wu,
            (cx0, cy0, cw, ch),
            input.moving_all_valid_finite,
        );
        let roi1 = cache.roi1;
        let max_c2 = (max_shift * 0.5).floor() as i32;
        if roi1.2 > roi1.0 + 2 && roi1.3 > roi1.1 + 2 && max_c2 >= 1 {
            let mut seed1 = (0.0_f64, 0.0_f64);
            let mut have_coarse_seed = false;
            let mut ran_coarse_4x = false;

            if cache.w2 > 0 {
                let (m2, mv2, m2_rc, _, _) =
                    downsample_2x(&m1, &mv1, cache.w1, cache.h1, input.moving_all_valid_finite);
                let roi2 = cache.roi2;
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
                        anchor: &cache.a2,
                        anchor_valid: &cache.av2,
                        anchor_row_clean: &cache.a2_rc,
                        moving: &m2,
                        moving_valid: &mv2,
                        moving_row_clean: &m2_rc,
                        w: cache.w2,
                        h: cache.h2,
                        roi: roi2,
                        init: (0.0, 0.0),
                        max_shift: max_shift * 0.25,
                        max_iters: LK_MAX_ITERS_COARSE,
                        all_valid_finite: input.all_valid_finite,
                        all_finite: input.all_finite,
                        precomputed_hessian: None,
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
                anchor: &cache.a1,
                anchor_valid: &cache.av1,
                anchor_row_clean: &cache.a1_rc,
                moving: &m1,
                moving_valid: &mv1,
                moving_row_clean: &m1_rc,
                w: cache.w1,
                h: cache.h1,
                roi: roi1,
                init: seed1,
                max_shift: max_shift * 0.5,
                max_iters: LK_MAX_ITERS_COARSE,
                all_valid_finite: input.all_valid_finite,
                all_finite: input.all_finite,
                precomputed_hessian: cache.hess2,
            };
            if !ran_coarse_4x {
                let (cx2, cy2, accepted2) = search_coarse_int(&lvl2, max_c2);
                seed1 = (cx2, cy2);
                have_coarse_seed = accepted2;
            }
            if let Some((dx1, dy1)) = cache.hess2.and_then(|_| {
                run_lk_level(LkLevel {
                    init: seed1,
                    ..lvl2
                })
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
        anchor_row_clean: input.anchor_row_clean,
        moving,
        moving_valid,
        moving_row_clean: input.moving_row_clean,
        w: wu,
        h: hu,
        roi,
        init: (init_dx, init_dy),
        max_shift,
        max_iters: LK_MAX_ITERS_FINE,
        all_valid_finite: input.all_valid_finite,
        all_finite: input.all_finite,
        precomputed_hessian: Some(hess0),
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
    for y in ry1..ry2 {
        let row = y * w;
        for x in rx1..rx2 {
            let idx = row + x;
            if grad_valid[idx] != 0 {
                let g = &mut raw[idx];
                let denom = (g[0] * g[0] + g[1] * g[1] + eta2).sqrt();
                g[0] /= denom;
                g[1] /= denom;
            }
        }
    }
    Some((raw, grad_valid, grad_rms))
}

#[cfg(test)]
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
    let max_shift = MAX_LK_SHIFT_PX.min(MAX_SHIFT_FRAC * f64::from(width.max(height)));
    align_dark_frame_ngf_roi(
        anchor_lit,
        anchor_valid,
        dark,
        dark_valid,
        wu,
        hu,
        roi,
        max_shift,
    )
}

/// Contrast-invariant squared NGF translation fallback for unbracketed `Dark`
/// frames that have sufficient ambient brightness and gradient energy. Never
/// runs brightness-constancy LK across `Lit` vs `Dark`.
#[expect(
    clippy::too_many_arguments,
    reason = "internal ROI NGF alignment helper bundles anchor/dark slices, dimensions, ROI, and max shift"
)]
fn align_dark_frame_ngf_roi(
    anchor_lit: &[f32],
    anchor_valid: &[u8],
    dark: &[f32],
    dark_valid: &[u8],
    wu: usize,
    hu: usize,
    roi: (usize, usize, usize, usize),
    max_shift: f64,
) -> Option<Affine2> {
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

fn roi_u8_median_unmasked(
    pixels: &[u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    lut: &InverseCrfLut,
) -> Option<f64> {
    let mut h0 = [0u32; 256];
    let mut h1 = [0u32; 256];
    let mut h2 = [0u32; 256];
    let mut h3 = [0u32; 256];
    for y in roi.1..roi.3 {
        let row = y * w;
        hist_add_4way_unmasked(
            &mut h0,
            &mut h1,
            &mut h2,
            &mut h3,
            &pixels[row + roi.0..row + roi.2],
        );
    }
    for i in 0..256 {
        h0[i] += h1[i] + h2[i] + h3[i];
    }
    let cnt = (roi.2 - roi.0) * (roi.3 - roi.1);
    hist_u8_median_linear(&h0, cnt, lut)
}

fn roi_face_median_u8_raw(input: &RawBorderMedianInput<'_>) -> Option<f64> {
    let (x1, y1, x2, y2) = input.roi;
    let w = input.w;
    let mut f0 = [0u32; 256];
    let mut f1 = [0u32; 256];
    let mut f2 = [0u32; 256];
    let mut f3 = [0u32; 256];
    if let Some(pm) = input.plateau_mask {
        for y in y1..y2 {
            let row = y * w;
            hist_add_4way_plateau_excluded(
                &mut f0,
                &mut f1,
                &mut f2,
                &mut f3,
                &input.pixels[row + x1..row + x2],
                &pm[row + x1..row + x2],
            );
        }
    } else {
        for y in y1..y2 {
            let row = y * w;
            hist_add_4way_unmasked(
                &mut f0,
                &mut f1,
                &mut f2,
                &mut f3,
                &input.pixels[row + x1..row + x2],
            );
        }
    }
    for i in 0..256 {
        f0[i] += f1[i] + f2[i] + f3[i];
    }
    hist_u8_median_linear_capped(&f0, input.valid_limit, MIN_VALID_FACE_PIXELS, input.lut)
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

fn hist_add_4way_unmasked(
    h0: &mut [u32; 256],
    h1: &mut [u32; 256],
    h2: &mut [u32; 256],
    h3: &mut [u32; 256],
    px_r: &[u8],
) {
    let len = px_r.len();
    let mut x = 0usize;
    while x + 4 <= len {
        h0[usize::from(px_r[x])] += 1;
        h1[usize::from(px_r[x + 1])] += 1;
        h2[usize::from(px_r[x + 2])] += 1;
        h3[usize::from(px_r[x + 3])] += 1;
        x += 4;
    }
    while x < len {
        h0[usize::from(px_r[x])] += 1;
        x += 1;
    }
}

fn hist_add_4way_plateau_excluded(
    h0: &mut [u32; 256],
    h1: &mut [u32; 256],
    h2: &mut [u32; 256],
    h3: &mut [u32; 256],
    px_r: &[u8],
    pm_r: &[u8],
) {
    let len = px_r.len();
    let mut x = 0usize;
    while x + 4 <= len {
        let m0 = pm_r[x];
        let m1 = pm_r[x + 1];
        let m2 = pm_r[x + 2];
        let m3 = pm_r[x + 3];
        if (m0 | m1 | m2 | m3) == 0 {
            h0[usize::from(px_r[x])] += 1;
            h1[usize::from(px_r[x + 1])] += 1;
            h2[usize::from(px_r[x + 2])] += 1;
            h3[usize::from(px_r[x + 3])] += 1;
        } else {
            if m0 == 0 {
                h0[usize::from(px_r[x])] += 1;
            }
            if m1 == 0 {
                h1[usize::from(px_r[x + 1])] += 1;
            }
            if m2 == 0 {
                h2[usize::from(px_r[x + 2])] += 1;
            }
            if m3 == 0 {
                h3[usize::from(px_r[x + 3])] += 1;
            }
        }
        x += 4;
    }
    while x < len {
        if pm_r[x] == 0 {
            h0[usize::from(px_r[x])] += 1;
        }
        x += 1;
    }
}

fn hist_u8_median_linear_capped(
    hist: &[u32; 256],
    valid_limit: usize,
    min_count: usize,
    lut: &InverseCrfLut,
) -> Option<f64> {
    let cap = valid_limit.min(256);
    let mut count = 0usize;
    for &c in &hist[..cap] {
        count += c as usize;
    }
    if count < min_count || count == 0 {
        return None;
    }
    let mid = count / 2;
    let target_lo = if count % 2 == 0 { mid - 1 } else { mid };
    let mut cum = 0usize;
    let mut lo_u8 = (cap - 1) as u8;
    let mut hi_u8 = (cap - 1) as u8;
    let mut found_lo = false;
    for (val, &c) in hist[..cap].iter().enumerate() {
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

fn frame_valid_u8_limit(
    illumination: BurstIllumination,
    white_level: Option<u8>,
    grey16_shift: Option<u32>,
) -> usize {
    let sat_thresh = white_level.map(|wl| wl.saturating_sub(2));
    let check_g16 = grey16_shift == Some(0) && illumination == BurstIllumination::Lit;
    match (sat_thresh, check_g16) {
        (Some(t), _) => usize::from(t),
        (None, true) => 255,
        (None, false) => 256,
    }
}

struct RawBorderMedianInput<'a> {
    pixels: &'a [u8],
    plateau_mask: Option<&'a [u8]>,
    valid_limit: usize,
    w: usize,
    h: usize,
    roi: (usize, usize, usize, usize),
    lut: &'a InverseCrfLut,
    need_face: bool,
}

fn roi_border_and_face_medians_u8_raw(
    input: &RawBorderMedianInput<'_>,
) -> (Option<f64>, Option<f64>) {
    let (x1, y1, x2, y2) = input.roi;
    let w = input.w;
    let mut b0 = [0u32; 256];
    let mut b1 = [0u32; 256];
    let mut b2 = [0u32; 256];
    let mut b3 = [0u32; 256];
    let mut f0 = [0u32; 256];
    let mut f1 = [0u32; 256];
    let mut f2 = [0u32; 256];
    let mut f3 = [0u32; 256];
    if let Some(pm) = input.plateau_mask {
        for y in 0..input.h {
            let row = y * w;
            let px_r = &input.pixels[row..row + w];
            let pm_r = &pm[row..row + w];
            if y >= y1 && y < y2 {
                hist_add_4way_plateau_excluded(
                    &mut b0,
                    &mut b1,
                    &mut b2,
                    &mut b3,
                    &px_r[..x1],
                    &pm_r[..x1],
                );
                if input.need_face {
                    hist_add_4way_plateau_excluded(
                        &mut f0,
                        &mut f1,
                        &mut f2,
                        &mut f3,
                        &px_r[x1..x2],
                        &pm_r[x1..x2],
                    );
                }
                hist_add_4way_plateau_excluded(
                    &mut b0,
                    &mut b1,
                    &mut b2,
                    &mut b3,
                    &px_r[x2..],
                    &pm_r[x2..],
                );
            } else {
                hist_add_4way_plateau_excluded(&mut b0, &mut b1, &mut b2, &mut b3, px_r, pm_r);
            }
        }
    } else {
        for y in 0..input.h {
            let row = y * w;
            let px_r = &input.pixels[row..row + w];
            if y >= y1 && y < y2 {
                hist_add_4way_unmasked(&mut b0, &mut b1, &mut b2, &mut b3, &px_r[..x1]);
                if input.need_face {
                    hist_add_4way_unmasked(&mut f0, &mut f1, &mut f2, &mut f3, &px_r[x1..x2]);
                }
                hist_add_4way_unmasked(&mut b0, &mut b1, &mut b2, &mut b3, &px_r[x2..]);
            } else {
                hist_add_4way_unmasked(&mut b0, &mut b1, &mut b2, &mut b3, px_r);
            }
        }
    }
    for i in 0..256 {
        b0[i] += b1[i] + b2[i] + b3[i];
    }
    let b_med = hist_u8_median_linear_capped(&b0, input.valid_limit, MIN_BORDER_PIXELS, input.lut);
    let f_med = if input.need_face {
        for i in 0..256 {
            f0[i] += f1[i] + f2[i] + f3[i];
        }
        hist_u8_median_linear_capped(&f0, input.valid_limit, MIN_VALID_FACE_PIXELS, input.lut)
    } else {
        None
    };
    (b_med, f_med)
}

fn roi_mean_u8(pixels: &[u8], w: usize, roi: (usize, usize, usize, usize)) -> f64 {
    let mut sum = 0u64;
    let mut cnt = 0usize;
    for y in roi.1..roi.3 {
        let row = &pixels[y * w + roi.0..y * w + roi.2];
        for &px in row {
            sum += u64::from(px);
        }
        cnt += row.len();
    }
    if cnt == 0 {
        0.0
    } else {
        sum as f64 / cnt as f64
    }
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

fn build_scaled_lut(lut: &InverseCrfLut, scale: f64) -> [f32; 256] {
    let pedestal = lut.black_pedestal();
    let inv_s = (1.0 / scale) as f32;
    let mut out = [0.0_f32; 256];
    for (px, slot) in out.iter_mut().enumerate() {
        let lv = lut.lookup(px as u8);
        let base = if pedestal == 0.0 {
            lv
        } else {
            (lv - pedestal).max(0.0)
        };
        *slot = if inv_s == 1.0 { base } else { base * inv_s };
    }
    out
}

fn build_sat_mask_and_linearize_rect(
    frame: &BurstFrameInput<'_>,
    frame_w: usize,
    rect: (usize, usize, usize, usize),
    scaled_lut: &[f32; 256],
    white_level: Option<u8>,
    grey16_shift: Option<u32>,
) -> (Vec<f32>, Vec<u8>, Vec<u8>, bool) {
    let (rx0, ry0, rx1, ry1) = rect;
    let rw = rx1 - rx0;
    let rh = ry1 - ry0;
    let rect_len = rw * rh;
    let sat_thresh = white_level.map(|wl| wl.saturating_sub(2));
    let check_g16 = grey16_shift == Some(0) && frame.illumination == BurstIllumination::Lit;
    match (frame.plateau_mask, sat_thresh, check_g16) {
        (None, Some(t), false) => {
            let mut lin = vec![0.0_f32; rect_len];
            let mut valid = vec![1u8; rect_len];
            let mut row_clean = vec![1u8; rh];
            let mut any_sat = false;
            let chunks = rw / 4;
            let main = chunks * 4;
            for ly in 0..rh {
                let y = ry0 + ly;
                let src = &frame.pixels[y * frame_w + rx0..y * frame_w + rx1];
                let dst = &mut lin[ly * rw..ly * rw + rw];
                let mut m0 = 0u8;
                let mut m1 = 0u8;
                let mut m2 = 0u8;
                let mut m3 = 0u8;
                for c in 0..chunks {
                    let off = c * 4;
                    let p0 = src[off];
                    let p1 = src[off + 1];
                    let p2 = src[off + 2];
                    let p3 = src[off + 3];
                    m0 = m0.max(p0);
                    m1 = m1.max(p1);
                    m2 = m2.max(p2);
                    m3 = m3.max(p3);
                    dst[off] = scaled_lut[usize::from(p0)];
                    dst[off + 1] = scaled_lut[usize::from(p1)];
                    dst[off + 2] = scaled_lut[usize::from(p2)];
                    dst[off + 3] = scaled_lut[usize::from(p3)];
                }
                let mut row_max = m0.max(m1).max(m2.max(m3));
                for col in main..rw {
                    let px = src[col];
                    row_max = row_max.max(px);
                    dst[col] = scaled_lut[usize::from(px)];
                }
                if row_max >= t {
                    any_sat = true;
                    row_clean[ly] = 0;
                    let vdst = &mut valid[ly * rw..ly * rw + rw];
                    for col in 0..rw {
                        vdst[col] = u8::from(src[col] < t);
                    }
                }
            }
            (lin, valid, row_clean, any_sat)
        }
        (None, None, false) => {
            let mut lin = vec![0.0_f32; rect_len];
            let chunks = rw / 4;
            let main = chunks * 4;
            for ly in 0..rh {
                let y = ry0 + ly;
                let src = &frame.pixels[y * frame_w + rx0..y * frame_w + rx1];
                let dst = &mut lin[ly * rw..ly * rw + rw];
                for c in 0..chunks {
                    let off = c * 4;
                    dst[off] = scaled_lut[usize::from(src[off])];
                    dst[off + 1] = scaled_lut[usize::from(src[off + 1])];
                    dst[off + 2] = scaled_lut[usize::from(src[off + 2])];
                    dst[off + 3] = scaled_lut[usize::from(src[off + 3])];
                }
                for col in main..rw {
                    dst[col] = scaled_lut[usize::from(src[col])];
                }
            }
            (lin, vec![1u8; rect_len], vec![1u8; rh], false)
        }
        _ => {
            let mut lin = vec![0.0_f32; rect_len];
            let mut valid = vec![1u8; rect_len];
            let mut row_clean = vec![1u8; rh];
            let mut any_sat = false;
            for ly in 0..rh {
                let y = ry0 + ly;
                let row_off = y * frame_w + rx0;
                let src = &frame.pixels[row_off..row_off + rw];
                let pm = frame.plateau_mask.map(|m| &m[row_off..row_off + rw]);
                let dst = &mut lin[ly * rw..ly * rw + rw];
                let vdst = &mut valid[ly * rw..ly * rw + rw];
                let mut clean = 1u8;
                for col in 0..rw {
                    let px = src[col];
                    let by_wl = sat_thresh.is_some_and(|t| px >= t);
                    let by_plateau = pm.is_some_and(|m| m[col] != 0);
                    let by_g16 = check_g16 && px == 255;
                    let is_sat = by_wl || by_plateau || by_g16;
                    if is_sat {
                        any_sat = true;
                        clean = 0;
                        vdst[col] = 0;
                    }
                    dst[col] = scaled_lut[usize::from(px)];
                }
                row_clean[ly] = clean;
            }
            (lin, valid, row_clean, any_sat)
        }
    }
}

struct RoiWarpInput<'a> {
    src: &'a [f32],
    src_valid: &'a [u8],
    src_has_sat: bool,
    full_w: usize,
    full_h: usize,
    work_roi: (usize, usize, usize, usize),
    out_roi: (usize, usize, usize, usize),
    dst_to_src: &'a Affine2,
}

fn warp_affine_work_to_out(input: &RoiWarpInput<'_>) -> Option<(Vec<f32>, Vec<u8>)> {
    let m = input.dst_to_src.m;
    if !m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let (wx0, wy0, wx1, wy1) = input.work_roi;
    let (ox0, oy0, ox1, oy1) = input.out_roi;
    let work_w = wx1.checked_sub(wx0)?;
    let work_h = wy1.checked_sub(wy0)?;
    let out_w = ox1.checked_sub(ox0)?;
    let out_h = oy1.checked_sub(oy0)?;
    let out_len = out_w.checked_mul(out_h)?;
    let mut out = vec![0.0_f32; out_len];
    let mut out_valid = vec![0u8; out_len];

    if m[0] == 1.0 && m[1] == 0.0 && m[3] == 0.0 && m[4] == 1.0 {
        let dx = f64::from(m[2]);
        let dy = f64::from(m[5]);
        let Some(plan) = translation_plan(input.full_w, input.full_h, input.out_roi, dx, dy) else {
            return Some((out, out_valid));
        };
        let span = plan.xe - plan.xs;
        let gx_start = plan.xs as i64 + plan.ix;
        let gy_start = plan.ys as i64 + plan.iy;
        let gx_end_tap = (plan.xe - 1) as i64 + plan.ix + i64::from(plan.fx != 0.0);
        let gy_end_tap = (plan.ye - 1) as i64 + plan.iy + i64::from(plan.fy != 0.0);
        if gx_start < wx0 as i64
            || gy_start < wy0 as i64
            || gx_end_tap >= wx1 as i64
            || gy_end_tap >= wy1 as i64
        {
            return None;
        }
        let m_xs_local = (gx_start - wx0 as i64) as usize;
        let dst_x_off = plan.xs - ox0;
        let fast = !input.src_has_sat;
        let (w00, w10, w01, w11) = (
            plan.w00 as f32,
            plan.w10 as f32,
            plan.w01 as f32,
            plan.w11 as f32,
        );
        for gy in plan.ys..plan.ye {
            let my_local = (gy as i64 + plan.iy - wy0 as i64) as usize;
            let dst_row = (gy - oy0) * out_w + dst_x_off;
            let out_s = &mut out[dst_row..dst_row + span];
            let ov_s = &mut out_valid[dst_row..dst_row + span];
            let r0 = my_local * work_w + m_xs_local;
            if plan.fx == 0.0 && plan.fy == 0.0 {
                let s0 = &input.src[r0..r0 + span];
                if fast {
                    out_s.copy_from_slice(s0);
                    ov_s.fill(1);
                } else {
                    let v0 = &input.src_valid[r0..r0 + span];
                    for col in 0..span {
                        if v0[col] != 0 {
                            let val = s0[col];
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            } else if plan.fy == 0.0 {
                let s0 = &input.src[r0..r0 + span + 1];
                let omx = (1.0 - plan.fx) as f32;
                let fx = plan.fx as f32;
                if fast {
                    for col in 0..span {
                        out_s[col] = s0[col] * omx + s0[col + 1] * fx;
                    }
                    ov_s.fill(1);
                } else {
                    let v0 = &input.src_valid[r0..r0 + span + 1];
                    for col in 0..span {
                        if (v0[col] & v0[col + 1]) != 0 {
                            let val = s0[col] * omx + s0[col + 1] * fx;
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            } else if plan.fx == 0.0 {
                let r1 = (my_local + 1) * work_w + m_xs_local;
                let s0 = &input.src[r0..r0 + span];
                let s1 = &input.src[r1..r1 + span];
                let omy = (1.0 - plan.fy) as f32;
                let fy = plan.fy as f32;
                if fast {
                    for col in 0..span {
                        out_s[col] = s0[col] * omy + s1[col] * fy;
                    }
                    ov_s.fill(1);
                } else {
                    let v0 = &input.src_valid[r0..r0 + span];
                    let v1 = &input.src_valid[r1..r1 + span];
                    for col in 0..span {
                        if (v0[col] & v1[col]) != 0 {
                            let val = s0[col] * omy + s1[col] * fy;
                            if val.is_finite() {
                                out_s[col] = val;
                                ov_s[col] = 1;
                            }
                        }
                    }
                }
            } else {
                let r1 = (my_local + 1) * work_w + m_xs_local;
                let s0 = &input.src[r0..r0 + span + 1];
                let s1 = &input.src[r1..r1 + span + 1];
                if fast {
                    for col in 0..span {
                        out_s[col] =
                            w00 * s0[col] + w10 * s0[col + 1] + w01 * s1[col] + w11 * s1[col + 1];
                    }
                    ov_s.fill(1);
                } else {
                    let v0 = &input.src_valid[r0..r0 + span + 1];
                    let v1 = &input.src_valid[r1..r1 + span + 1];
                    for col in 0..span {
                        if (v0[col] & v0[col + 1] & v1[col] & v1[col + 1]) != 0 {
                            let val = w00 * s0[col]
                                + w10 * s0[col + 1]
                                + w01 * s1[col]
                                + w11 * s1[col + 1];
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

    let max_x = (input.full_w.saturating_sub(1)) as f64;
    let max_y = (input.full_h.saturating_sub(1)) as f64;
    let wi = input.full_w as i64;
    let hi = input.full_h as i64;
    let (m0, m1, m2) = (f64::from(m[0]), f64::from(m[1]), f64::from(m[2]));
    let (m3, m4, m5) = (f64::from(m[3]), f64::from(m[4]), f64::from(m[5]));
    for gy in oy0..oy1 {
        let yf = gy as f64;
        let row = (gy - oy0) * out_w;
        for gx in ox0..ox1 {
            let xf = gx as f64;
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
            if x0 < wx0 as i64 || y0 < wy0 as i64 || x1 >= wx1 as i64 || y1 >= wy1 as i64 {
                continue;
            }
            let lx0 = (x0 - wx0 as i64) as usize;
            let ly0 = (y0 - wy0 as i64) as usize;
            let lx1 = (x1 - wx0 as i64) as usize;
            let ly1 = (y1 - wy0 as i64) as usize;
            if lx1 >= work_w || ly1 >= work_h {
                continue;
            }
            let i00 = ly0 * work_w + lx0;
            let i10 = ly0 * work_w + lx1;
            let i01 = ly1 * work_w + lx0;
            let i11 = ly1 * work_w + lx1;
            if (input.src_valid[i00]
                & input.src_valid[i10]
                & input.src_valid[i01]
                & input.src_valid[i11])
                == 0
            {
                continue;
            }
            let p00 = f64::from(input.src[i00]);
            let p10 = f64::from(input.src[i10]);
            let p01 = f64::from(input.src[i01]);
            let p11 = f64::from(input.src[i11]);
            if !(p00.is_finite() && p10.is_finite() && p01.is_finite() && p11.is_finite()) {
                continue;
            }
            let fx = sx - x0 as f64;
            let fy = sy - y0 as f64;
            let top = p00 * (1.0 - fx) + p10 * fx;
            let bot = p01 * (1.0 - fx) + p11 * fx;
            let val = (top * (1.0 - fy) + bot * fy) as f32;
            if val.is_finite() {
                out[row + (gx - ox0)] = val;
                out_valid[row + (gx - ox0)] = 1;
            }
        }
    }
    Some((out, out_valid))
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
    ctx: &StrobeDemodContext,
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
    let unit_lut = if ctx.lut.monotone_non_decreasing {
        None
    } else {
        Some(build_scaled_lut(&ctx.lut, 1.0))
    };

    let measure_border = |f: &BurstFrameInput<'_>| -> (Option<f64>, Option<f64>) {
        if let Some(ref sl) = unit_lut {
            let (lin, valid, _, _) = build_sat_mask_and_linearize_rect(
                f,
                w,
                (0, 0, w, h),
                sl,
                ctx.white_level,
                ctx.grey16_shift,
            );
            roi_border_and_face_medians(&lin, &valid, w, roi, h, true)
        } else {
            let valid_limit =
                frame_valid_u8_limit(f.illumination, ctx.white_level, ctx.grey16_shift);
            roi_border_and_face_medians_u8_raw(&RawBorderMedianInput {
                pixels: f.pixels,
                plateau_mask: f.plateau_mask,
                valid_limit,
                w,
                h,
                roi,
                lut: &ctx.lut,
                need_face: false,
            })
        }
    };

    let measure_face_lazy = |f: &BurstFrameInput<'_>| -> Option<f64> {
        let valid_limit = frame_valid_u8_limit(f.illumination, ctx.white_level, ctx.grey16_shift);
        roi_face_median_u8_raw(&RawBorderMedianInput {
            pixels: f.pixels,
            plateau_mask: f.plateau_mask,
            valid_limit,
            w,
            h,
            roi,
            lut: &ctx.lut,
            need_face: true,
        })
    };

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
        let (Some(b_ref), mut f_ref_opt) = measure_border(&frames[ref_idx]) else {
            continue;
        };
        if b_ref <= MIN_BORDER_REF {
            continue;
        }
        used_border = true;
        let mut f_ref_computed = unit_lut.is_some();
        for (i, f) in frames.iter().enumerate() {
            if i == ref_idx || f.illumination != phase {
                continue;
            }
            let (Some(b_k), f_k_eager) = measure_border(f) else {
                continue;
            };
            let ratio = b_k / b_ref;
            if !ratio.is_finite()
                || !(MIN_EXPOSURE_RATIO..=MAX_EXPOSURE_RATIO).contains(&ratio)
                || (ratio - 1.0).abs() <= BORDER_RATIO_DEADBAND
            {
                continue;
            }
            if !f_ref_computed {
                f_ref_opt = measure_face_lazy(&frames[ref_idx]);
                f_ref_computed = true;
            }
            let f_k_opt = if unit_lut.is_some() {
                f_k_eager
            } else {
                measure_face_lazy(f)
            };
            // Confirm multiplicative AE scaling against face-over-border contrast so
            // additive ambient linear ramps (50/60 Hz flicker) keep ratio 1.0.
            let c_ref = f_ref_opt.map(|f_med| f_med - b_ref);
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

enum AlignedPlane {
    Unused,
    Work { idx: usize },
    WarpedOut { data: Vec<f32>, valid: Vec<u8> },
}

struct PlaneSet<'a> {
    planes: &'a [AlignedPlane],
    work_lin: &'a [Vec<f32>],
    work_valid: &'a [Vec<u8>],
    work_roi: (usize, usize, usize, usize),
    work_w: usize,
    out_roi: (usize, usize, usize, usize),
    out_w: usize,
}

impl<'a> PlaneSet<'a> {
    fn row_in_out(&self, idx: usize, gy: usize) -> Option<&'a [f32]> {
        match &self.planes[idx] {
            AlignedPlane::Unused => None,
            AlignedPlane::Work { idx: wi } => {
                let ly = gy.checked_sub(self.work_roi.1)?;
                let lx0 = self.out_roi.0.checked_sub(self.work_roi.0)?;
                let start = ly * self.work_w + lx0;
                self.work_lin[*wi].get(start..start + self.out_w)
            }
            AlignedPlane::WarpedOut { data, .. } => {
                let ly = gy.checked_sub(self.out_roi.1)?;
                let start = ly * self.out_w;
                data.get(start..start + self.out_w)
            }
        }
    }

    fn valid_row_in_out(&self, idx: usize, gy: usize) -> Option<&'a [u8]> {
        match &self.planes[idx] {
            AlignedPlane::Unused => None,
            AlignedPlane::Work { idx: wi } => {
                let ly = gy.checked_sub(self.work_roi.1)?;
                let lx0 = self.out_roi.0.checked_sub(self.work_roi.0)?;
                let start = ly * self.work_w + lx0;
                self.work_valid[*wi].get(start..start + self.out_w)
            }
            AlignedPlane::WarpedOut { valid, .. } => {
                let ly = gy.checked_sub(self.out_roi.1)?;
                let start = ly * self.out_w;
                valid.get(start..start + self.out_w)
            }
        }
    }

    fn row_in_roi(
        &self,
        idx: usize,
        gy: usize,
        roi: (usize, usize, usize, usize),
    ) -> Option<&'a [f32]> {
        let row = self.row_in_out(idx, gy)?;
        let off = roi.0.checked_sub(self.out_roi.0)?;
        let span = roi.2.checked_sub(roi.0)?;
        row.get(off..off + span)
    }

    fn valid_row_in_roi(
        &self,
        idx: usize,
        gy: usize,
        roi: (usize, usize, usize, usize),
    ) -> Option<&'a [u8]> {
        let row = self.valid_row_in_out(idx, gy)?;
        let off = roi.0.checked_sub(self.out_roi.0)?;
        let span = roi.2.checked_sub(roi.0)?;
        row.get(off..off + span)
    }
}

fn pick_temporal_noise_pair(
    frames: &[BurstFrameInput<'_>],
    transient: &[bool],
    anchor_idx: usize,
) -> Option<(usize, usize)> {
    let pick_pair = |phase: BurstIllumination, pref: Option<usize>| -> Option<(usize, usize)> {
        let idxs: Vec<usize> = frames
            .iter()
            .enumerate()
            .filter_map(|(i, f)| (!transient[i] && f.illumination == phase).then_some(i))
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

    pick_pair(BurstIllumination::Lit, Some(anchor_idx))
        .or_else(|| pick_pair(BurstIllumination::Dark, None))
}

struct TemporalNoiseInput<'a> {
    pair: (usize, usize),
    planes: &'a PlaneSet<'a>,
    valid: &'a [u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    all_valid_finite: bool,
}

/// Estimate single-frame noise from centered same-phase differences
/// `d = aligned[b] - aligned[a]`, subtracting `median(d)` so spatially uniform
/// temporal ambient ramps cancel cleanly.
///
/// Note: under sub-pixel motion, bilinear resampling attenuates variance on the
/// warped frame and can slightly underestimate `noise_sigma_frame`.
fn estimate_temporal_sigma_frame(
    input: &TemporalNoiseInput<'_>,
    scratch_keys: &mut Vec<u32>,
) -> Option<f64> {
    let (a, b) = input.pair;
    let min_len = input.roi.3.saturating_mul(input.w);
    if input.valid.len() < min_len {
        return None;
    }
    let roi_w = input.roi.2 - input.roi.0;
    let roi_h = input.roi.3 - input.roi.1;
    let cap = roi_w * roi_h;
    scratch_keys.clear();
    if scratch_keys.capacity() < cap {
        scratch_keys.reserve(cap - scratch_keys.len());
    }
    let mut first_d: Option<f32> = None;
    let mut all_equal = true;
    if input.all_valid_finite {
        for y in input.roi.1..input.roi.3 {
            let ar = input.planes.row_in_roi(a, y, input.roi)?;
            let br = input.planes.row_in_roi(b, y, input.roi)?;
            let fd = match first_d {
                Some(v) => v,
                None => {
                    let v = br[0] - ar[0];
                    first_d = Some(v);
                    v
                }
            };
            for col in 0..ar.len() {
                let d = br[col] - ar[col];
                if d != fd {
                    all_equal = false;
                }
                scratch_keys.push(f32_ord_key(d));
            }
        }
    } else {
        for y in input.roi.1..input.roi.3 {
            let ar = input.planes.row_in_roi(a, y, input.roi)?;
            let br = input.planes.row_in_roi(b, y, input.roi)?;
            let avr = input.planes.valid_row_in_roi(a, y, input.roi)?;
            let bvr = input.planes.valid_row_in_roi(b, y, input.roi)?;
            let row = y * input.w;
            let vr = &input.valid[row + input.roi.0..row + input.roi.2];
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
                    scratch_keys.push(f32_ord_key(d));
                }
            }
        }
    }
    if scratch_keys.len() < MIN_VALID_FACE_PIXELS {
        return None;
    }
    if all_equal {
        return Some(0.0);
    }
    let med_d = median_ord_keys_fast(scratch_keys)? as f32;
    for k in scratch_keys.iter_mut() {
        let d = f32_from_ord_key(*k);
        *k = f32_ord_key((d - med_d).abs());
    }
    let mad = median_ord_keys_fast(scratch_keys)?;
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
    planes: &'a PlaneSet<'a>,
    cov_ref_idx: usize,
    valid: &'a [u8],
    w: usize,
    roi: (usize, usize, usize, usize),
    w_ref: f64,
    sigma_frame: f64,
    all_valid_finite: bool,
}

fn compute_strobe_cov_slope(
    input: &CovSlopeInput<'_>,
    lit_med_override: Option<f64>,
) -> (f64, f64) {
    let min_len = input.roi.3.saturating_mul(input.w);
    if input.active_delta_l.len() < min_len || input.valid.len() < min_len {
        return (0.0, 0.0);
    }
    let lit_med = match lit_med_override {
        Some(m) => m,
        None => {
            let mut lit_vals =
                Vec::with_capacity((input.roi.3 - input.roi.1) * (input.roi.2 - input.roi.0));
            for y in input.roi.1..input.roi.3 {
                let Some(lr) = input.planes.row_in_roi(input.cov_ref_idx, y, input.roi) else {
                    return (0.0, 0.0);
                };
                let Some(lvr) = input
                    .planes
                    .valid_row_in_roi(input.cov_ref_idx, y, input.roi)
                else {
                    return (0.0, 0.0);
                };
                let row = y * input.w;
                let vr = &input.valid[row + input.roi.0..row + input.roi.2];
                let ar = &input.active_delta_l[row + input.roi.0..row + input.roi.2];
                for col in 0..vr.len() {
                    if (vr[col] & lvr[col]) != 0 {
                        let lv = lr[col];
                        let av = ar[col];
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
    let lit_med_f32 = lit_med as f32;
    for y in input.roi.1..input.roi.3 {
        let Some(lr) = input.planes.row_in_roi(input.cov_ref_idx, y, input.roi) else {
            return (0.0, 0.0);
        };
        let row = y * input.w;
        let ar = &input.active_delta_l[row + input.roi.0..row + input.roi.2];
        if input.all_valid_finite {
            let span = lr.len();
            let mut row_max = f32::NEG_INFINITY;
            for &xv in lr {
                if xv > row_max {
                    row_max = xv;
                }
            }
            if f64::from(row_max) <= spec_thresh {
                let chunks = span / 8;
                let main = chunks * 8;
                let mut vdx = [0.0_f32; 8];
                let mut vdy = [0.0_f32; 8];
                let mut vxx = [0.0_f32; 8];
                let mut vxy = [0.0_f32; 8];
                for c in 0..chunks {
                    let off = c * 8;
                    for k in 0..8 {
                        let dx = lr[off + k] - lit_med_f32;
                        let yv = ar[off + k];
                        vdx[k] += dx;
                        vdy[k] += yv;
                        vxx[k] += dx * dx;
                        vxy[k] += dx * yv;
                    }
                }
                let mut tdx = 0.0_f32;
                let mut tdy = 0.0_f32;
                let mut txx = 0.0_f32;
                let mut txy = 0.0_f32;
                for col in main..span {
                    let dx = lr[col] - lit_med_f32;
                    let yv = ar[col];
                    tdx += dx;
                    tdy += yv;
                    txx += dx * dx;
                    txy += dx * yv;
                }
                sum_dx += sum8_f32(vdx) + f64::from(tdx);
                sum_dy += sum8_f32(vdy) + f64::from(tdy);
                sum_xx += sum8_f32(vxx) + f64::from(txx);
                sum_xy += sum8_f32(vxy) + f64::from(txy);
                count += span;
            } else {
                for col in 0..span {
                    let x_val = f64::from(lr[col]);
                    if x_val > spec_thresh {
                        continue;
                    }
                    let y_val = f64::from(ar[col]);
                    let dx = x_val - lit_med;
                    sum_dx += dx;
                    sum_dy += y_val;
                    sum_xx += dx * dx;
                    sum_xy += dx * y_val;
                    count += 1;
                }
            }
            continue;
        }
        let Some(lvr) = input
            .planes
            .valid_row_in_roi(input.cov_ref_idx, y, input.roi)
        else {
            return (0.0, 0.0);
        };
        let vr = &input.valid[row + input.roi.0..row + input.roi.2];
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

fn pixel_saturated_in_aligned_work_roi(
    work_valid: &[u8],
    full_w: usize,
    full_h: usize,
    work_roi: (usize, usize, usize, usize),
    x: usize,
    y: usize,
    dst_to_src: &Affine2,
) -> bool {
    let (wx0, wy0, wx1, wy1) = work_roi;
    let work_w = wx1.saturating_sub(wx0);
    let m = dst_to_src.m;
    if m == [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
        if x < wx0 || y < wy0 || x >= wx1 || y >= wy1 {
            return false;
        }
        return work_valid[(y - wy0) * work_w + (x - wx0)] == 0;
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
    let max_x = full_w as i64;
    let max_y = full_h as i64;
    let need_x1 = fx != 0.0;
    let need_y1 = fy != 0.0;
    let x_hi = if need_x1 { x0 + 1 } else { x0 };
    let y_hi = if need_y1 { y0 + 1 } else { y0 };
    if x0 < 0 || y0 < 0 || x_hi >= max_x || y_hi >= max_y {
        // Out-of-bounds pixels are excluded as OOB support, never counted as saturation.
        return false;
    }
    if x0 < wx0 as i64 || y0 < wy0 as i64 || x_hi >= wx1 as i64 || y_hi >= wy1 as i64 {
        return false;
    }
    let lx0 = (x0 - wx0 as i64) as usize;
    let ly0 = (y0 - wy0 as i64) as usize;
    let r0 = ly0 * work_w;
    if !need_x1 && !need_y1 {
        work_valid[r0 + lx0] == 0
    } else if !need_y1 {
        (work_valid[r0 + lx0] & work_valid[r0 + lx0 + 1]) == 0
    } else if !need_x1 {
        let r1 = (ly0 + 1) * work_w;
        (work_valid[r0 + lx0] & work_valid[r1 + lx0]) == 0
    } else {
        let r1 = (ly0 + 1) * work_w;
        (work_valid[r0 + lx0]
            & work_valid[r0 + lx0 + 1]
            & work_valid[r1 + lx0]
            & work_valid[r1 + lx0 + 1])
            == 0
    }
}

#[cfg(test)]
fn pixel_saturated_in_aligned_frame(
    raw_valid: &[u8],
    wu: usize,
    hu: usize,
    x: usize,
    y: usize,
    dst_to_src: &Affine2,
) -> bool {
    pixel_saturated_in_aligned_work_roi(raw_valid, wu, hu, (0, 0, wu, hu), x, y, dst_to_src)
}

#[inline]
fn sample_raw_tap(
    pixels: &[u8],
    plateau_mask: Option<&[u8]>,
    scaled_lut: &[f32; 256],
    valid_limit: usize,
    idx: usize,
) -> Option<f32> {
    let px = pixels[idx];
    if usize::from(px) >= valid_limit || plateau_mask.is_some_and(|m| m[idx] != 0) {
        return None;
    }
    let v = scaled_lut[usize::from(px)];
    v.is_finite().then_some(v)
}

struct RawSampleSource<'a> {
    frame: &'a BurstFrameInput<'a>,
    full_w: usize,
    full_h: usize,
    scaled_lut: &'a [f32; 256],
    valid_limit: usize,
    dst_to_src: Option<&'a Affine2>,
}

fn sample_frame_raw_at(src: &RawSampleSource<'_>, x: usize, y: usize) -> Option<f32> {
    let (frame, full_w, full_h, scaled_lut, valid_limit) = (
        src.frame,
        src.full_w,
        src.full_h,
        src.scaled_lut,
        src.valid_limit,
    );
    let Some(aff) = src.dst_to_src else {
        return sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            y * full_w + x,
        );
    };
    let m = aff.m;
    if !m.iter().all(|v| v.is_finite()) {
        return sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            y * full_w + x,
        );
    }
    let wi = full_w as i64;
    let hi = full_h as i64;
    if m[0] == 1.0 && m[1] == 0.0 && m[3] == 0.0 && m[4] == 1.0 {
        let sx = x as f64 + f64::from(m[2]);
        let sy = y as f64 + f64::from(m[5]);
        let ix = sx.floor() as i64;
        let iy = sy.floor() as i64;
        let fx = sx - ix as f64;
        let fy = sy - iy as f64;
        let need_x1 = fx != 0.0;
        let need_y1 = fy != 0.0;
        if ix < 0 || iy < 0 || ix + i64::from(need_x1) >= wi || iy + i64::from(need_y1) >= hi {
            return None;
        }
        let ux = ix as usize;
        let uy = iy as usize;
        let r0 = uy * full_w;
        if !need_x1 && !need_y1 {
            return sample_raw_tap(
                frame.pixels,
                frame.plateau_mask,
                scaled_lut,
                valid_limit,
                r0 + ux,
            );
        }
        if !need_y1 {
            let p0 = sample_raw_tap(
                frame.pixels,
                frame.plateau_mask,
                scaled_lut,
                valid_limit,
                r0 + ux,
            )?;
            let p1 = sample_raw_tap(
                frame.pixels,
                frame.plateau_mask,
                scaled_lut,
                valid_limit,
                r0 + ux + 1,
            )?;
            let v = p0 * (1.0 - fx) as f32 + p1 * fx as f32;
            return v.is_finite().then_some(v);
        }
        let r1 = (uy + 1) * full_w;
        if !need_x1 {
            let p0 = sample_raw_tap(
                frame.pixels,
                frame.plateau_mask,
                scaled_lut,
                valid_limit,
                r0 + ux,
            )?;
            let p1 = sample_raw_tap(
                frame.pixels,
                frame.plateau_mask,
                scaled_lut,
                valid_limit,
                r1 + ux,
            )?;
            let v = p0 * (1.0 - fy) as f32 + p1 * fy as f32;
            return v.is_finite().then_some(v);
        }
        let p00 = sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            r0 + ux,
        )?;
        let p10 = sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            r0 + ux + 1,
        )?;
        let p01 = sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            r1 + ux,
        )?;
        let p11 = sample_raw_tap(
            frame.pixels,
            frame.plateau_mask,
            scaled_lut,
            valid_limit,
            r1 + ux + 1,
        )?;
        let omx = 1.0 - fx;
        let omy = 1.0 - fy;
        let w00 = (omx * omy) as f32;
        let w10 = (fx * omy) as f32;
        let w01 = (omx * fy) as f32;
        let w11 = (fx * fy) as f32;
        let v = w00 * p00 + w10 * p10 + w01 * p01 + w11 * p11;
        return v.is_finite().then_some(v);
    }

    let max_x = full_w.saturating_sub(1) as f64;
    let max_y = full_h.saturating_sub(1) as f64;
    let sx = f64::from(m[0]) * x as f64 + f64::from(m[1]) * y as f64 + f64::from(m[2]);
    let sy = f64::from(m[3]) * x as f64 + f64::from(m[4]) * y as f64 + f64::from(m[5]);
    if !sx.is_finite() || !sy.is_finite() || sx < 0.0 || sy < 0.0 || sx > max_x || sy > max_y {
        return None;
    }
    let x0 = sx.floor() as i64;
    let y0 = sy.floor() as i64;
    if x0 < 0 || y0 < 0 || x0 >= wi || y0 >= hi {
        return None;
    }
    let x1 = if x0 == wi - 1 { x0 } else { x0 + 1 };
    let y1 = if y0 == hi - 1 { y0 } else { y0 + 1 };
    let (ux0, uy0, ux1, uy1) = (x0 as usize, y0 as usize, x1 as usize, y1 as usize);
    let p00 = f64::from(sample_raw_tap(
        frame.pixels,
        frame.plateau_mask,
        scaled_lut,
        valid_limit,
        uy0 * full_w + ux0,
    )?);
    let p10 = f64::from(sample_raw_tap(
        frame.pixels,
        frame.plateau_mask,
        scaled_lut,
        valid_limit,
        uy0 * full_w + ux1,
    )?);
    let p01 = f64::from(sample_raw_tap(
        frame.pixels,
        frame.plateau_mask,
        scaled_lut,
        valid_limit,
        uy1 * full_w + ux0,
    )?);
    let p11 = f64::from(sample_raw_tap(
        frame.pixels,
        frame.plateau_mask,
        scaled_lut,
        valid_limit,
        uy1 * full_w + ux1,
    )?);
    let fx = sx - x0 as f64;
    let fy = sy - y0 as f64;
    let top = p00 * (1.0 - fx) + p10 * fx;
    let bot = p01 * (1.0 - fx) + p11 * fx;
    let v = (top * (1.0 - fy) + bot * fy) as f32;
    v.is_finite().then_some(v)
}

struct LazyBorderMedianInput<'a> {
    frames: &'a [BurstFrameInput<'a>],
    ctx: &'a StrobeDemodContext,
    scales: &'a [f64],
    transforms: &'a [Affine2],
    transient: &'a [bool],
    anchor_idx: usize,
    support_indices: &'a [usize],
    amb_weights: &'a [f64],
    ambient_l: &'a [f32],
    valid_mask: &'a [u8],
    full_w: usize,
    full_h: usize,
    roi: (usize, usize, usize, usize),
    out_roi: (usize, usize, usize, usize),
}

/// Compute the exact border median of the pixelwise-combined ambient radiance
/// image over the shared validity support of all participating frames (plus a
/// disjoint anchor), evaluating pixels outside `out_roi` lazily so normal live
/// frames incur zero full-frame overhead.
fn compute_lazy_ambient_border_median(input: &LazyBorderMedianInput<'_>) -> Option<f64> {
    if input.out_roi == (0, 0, input.full_w, input.full_h) {
        return roi_border_and_face_medians(
            input.ambient_l,
            input.valid_mask,
            input.full_w,
            input.roi,
            input.full_h,
            false,
        )
        .0;
    }
    let amb_terms: Vec<(usize, f32)> = input
        .amb_weights
        .iter()
        .enumerate()
        .filter_map(|(i, &aw)| (aw != 0.0).then_some((i, aw as f32)))
        .collect();
    if amb_terms.is_empty() {
        return None;
    }
    let non_amb_support: Vec<usize> = input
        .support_indices
        .iter()
        .copied()
        .filter(|&pi| !amb_terms.iter().any(|&(ai, _)| ai == pi))
        .collect();
    let id_m = [1.0_f32, 0.0, 0.0, 0.0, 1.0, 0.0];
    let mut scaled_luts = vec![[0.0_f32; 256]; input.frames.len()];
    let mut valid_limits = vec![0usize; input.frames.len()];
    let mut opt_affines: Vec<Option<&Affine2>> = vec![None; input.frames.len()];
    for &i in input.support_indices {
        scaled_luts[i] = build_scaled_lut(&input.ctx.lut, input.scales[i]);
        valid_limits[i] = frame_valid_u8_limit(
            input.frames[i].illumination,
            input.ctx.white_level,
            input.ctx.grey16_shift,
        );
        let is_identity = i == input.anchor_idx
            || input.transient[i]
            || input.transforms[i].m == id_m
            || !input.transforms[i].m.iter().all(|v| v.is_finite());
        if !is_identity {
            opt_affines[i] = Some(&input.transforms[i]);
        }
    }

    let (rx0, ry0, rx1, ry1) = input.roi;
    let (ox0, oy0, ox1, oy1) = input.out_roi;
    let (wu, hu) = (input.full_w, input.full_h);
    let border_cap = (wu * hu).saturating_sub((rx1 - rx0) * (ry1 - ry0));
    let mut border = Vec::with_capacity(border_cap);

    let eval_outer_pixel = |x: usize, y: usize| -> Option<f32> {
        for &pi in &non_amb_support {
            sample_frame_raw_at(
                &RawSampleSource {
                    frame: &input.frames[pi],
                    full_w: wu,
                    full_h: hu,
                    scaled_lut: &scaled_luts[pi],
                    valid_limit: valid_limits[pi],
                    dst_to_src: opt_affines[pi],
                },
                x,
                y,
            )?;
        }
        let mut amb = 0.0_f32;
        for &(fi, aw) in &amb_terms {
            let val = sample_frame_raw_at(
                &RawSampleSource {
                    frame: &input.frames[fi],
                    full_w: wu,
                    full_h: hu,
                    scaled_lut: &scaled_luts[fi],
                    valid_limit: valid_limits[fi],
                    dst_to_src: opt_affines[fi],
                },
                x,
                y,
            )?;
            amb += aw * val;
        }
        amb.is_finite().then_some(amb)
    };

    for y in 0..hu {
        let in_roi_y = y >= ry0 && y < ry1;
        let in_out_y = y >= oy0 && y < oy1;
        let row = y * wu;
        for x in 0..wu {
            if in_roi_y && x >= rx0 && x < rx1 {
                continue;
            }
            if in_out_y && x >= ox0 && x < ox1 {
                let p = row + x;
                if input.valid_mask[p] != 0 {
                    let v = input.ambient_l[p];
                    if v.is_finite() {
                        border.push(v);
                    }
                }
            } else if let Some(v) = eval_outer_pixel(x, y) {
                border.push(v);
            }
        }
    }

    (border.len() >= MIN_BORDER_PIXELS)
        .then(|| median_f32_slice_fast(&mut border))
        .flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DemodScope {
    PaddedRoi,
    #[cfg(test)]
    FullFrame,
}

/// Demodulate an alternating NIR strobe burst in linear radiance space.
///
/// Validates frame dimensions, strobe metadata, and `TimestampObservation`
/// invariants, linearizes pixels via `ctx.lut`, masks saturation strictly
/// according to `ctx.white_level` / per-frame `plateau_mask` / `ctx.grey16_shift`
/// (never imposing a hard-coded `253` ceiling when `white_level` is `None`),
/// normalizes exposure/ISO ratios (holding inter-phase ratio at `1.0` when
/// `CaptureStats` is absent), aligns participating same-phase `Lit -> Lit`
/// frames via [`align_burst_frame_same_phase`], interpolates transforms onto
/// bracketed `Dark` frames (falling back to contrast-invariant NGF or identity
/// for unbracketed non-black `Dark` frames), and selects `DetrendedMultiCycle`,
/// `DetrendedTriplet`, or `SinglePair`.
///
/// To keep CPU latency bounded on high-resolution sensors (`640x400`),
/// linearization, warping, and lock-in accumulation operate inside a padded
/// `face_bbox` ROI (`valid_mask` is `0` outside the padded ROI), while
/// `lit_ref_linear` preserves the full anchor frame for downstream stereo
/// matching.
#[must_use]
pub fn demodulate_strobe_burst(
    frames: &[BurstFrameInput<'_>],
    ctx: &StrobeDemodContext,
) -> LinearLockInResult {
    demodulate_strobe_burst_scoped(frames, ctx, DemodScope::PaddedRoi)
}

fn demodulate_strobe_burst_scoped(
    frames: &[BurstFrameInput<'_>],
    ctx: &StrobeDemodContext,
    scope: DemodScope,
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

    // Exposure/ISO normalization (or safe SamePhaseBorderOnly fallback) before allocating linear buffers.
    let (scales, transient, exposure_norm_source) =
        compute_exposure_scales(frames, ctx, (wu, hu), roi, anchor_idx);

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

    // Determine exact participating frames, kernel weights, noise pair, and covariance reference
    // BEFORE linearizing, aligning, or warping so unused frames cost zero CPU and memory.
    let mut participating = vec![false; frames.len()];
    let mut weights = vec![0.0_f64; frames.len()];
    let mut amb_weights = vec![0.0_f64; frames.len()];
    match &selection {
        SelectedKernel::Triplets { triplets, .. } => {
            let inv_m = 1.0 / triplets.len() as f64;
            for tr in triplets {
                participating[tr.i0] = true;
                participating[tr.i1] = true;
                participating[tr.i2] = true;
                let oma = 1.0 - tr.alpha;
                if tr.first_is_lit {
                    weights[tr.i0] += oma * inv_m;
                    weights[tr.i1] -= inv_m;
                    weights[tr.i2] += tr.alpha * inv_m;
                    amb_weights[tr.i1] += inv_m;
                } else {
                    weights[tr.i0] -= oma * inv_m;
                    weights[tr.i1] += inv_m;
                    weights[tr.i2] -= tr.alpha * inv_m;
                    amb_weights[tr.i0] += oma * inv_m;
                    amb_weights[tr.i2] += tr.alpha * inv_m;
                }
            }
        }
        SelectedKernel::SinglePair { lit_idx, dark_idx } => {
            participating[*lit_idx] = true;
            participating[*dark_idx] = true;
            weights[*lit_idx] = 1.0;
            weights[*dark_idx] = -1.0;
            amb_weights[*dark_idx] = 1.0;
        }
    }

    let noise_pair = pick_temporal_noise_pair(frames, &transient, anchor_idx);
    let cov_ref_idx = frames
        .iter()
        .enumerate()
        .find_map(|(i, f)| {
            (!transient[i] && f.illumination == BurstIllumination::Lit && weights[i] == 0.0)
                .then_some(i)
        })
        .unwrap_or(anchor_idx);

    let mut needed = participating.clone();
    needed[anchor_idx] = true;
    needed[cov_ref_idx] = true;
    if let Some((na, nb)) = noise_pair {
        needed[na] = true;
        needed[nb] = true;
    }

    let mut align_lit_needed = vec![false; frames.len()];
    let mut dark_brackets: Vec<Option<(usize, usize, f64)>> = vec![None; frames.len()];
    for (i, f) in frames.iter().enumerate() {
        if !needed[i] || transient[i] {
            continue;
        }
        if f.illumination == BurstIllumination::Lit {
            if i != anchor_idx {
                align_lit_needed[i] = true;
            }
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
                    dark_brackets[i] = Some((lp, ln, alpha));
                    if lp != anchor_idx {
                        align_lit_needed[lp] = true;
                    }
                    if ln != anchor_idx {
                        align_lit_needed[ln] = true;
                    }
                }
            }
        }
    }

    // Preserve Grey16 zero-shift clamp detection across all Lit frames without full-frame linear buffers.
    let grey16_zero_shift_clamp = ctx.grey16_shift == Some(0)
        && frames
            .iter()
            .any(|f| f.illumination == BurstIllumination::Lit && f.pixels.contains(&255));

    // Compute compact padded output ROI covering the exact FaceMesh::landmarks
    // centered square crop (margin = 0.25 -> 1.5x max side) plus 2 px for
    // photometry's 3x3 sampling patch, while keeping LK bounded to roi_local.
    let max_shift = MAX_LK_SHIFT_PX.min(MAX_SHIFT_FRAC * f64::from(w.max(h)));
    let (out_roi, work_roi) = match scope {
        DemodScope::PaddedRoi => {
            let base_pad = if ctx.lut.monotone_non_decreasing {
                ROI_OUT_PAD_MONOTONE_PX
            } else {
                ROI_OUT_PAD_FALLBACK_PX
            };
            let cx = 0.5 * (f64::from(ctx.face_bbox[0]) + f64::from(ctx.face_bbox[2]));
            let cy = 0.5 * (f64::from(ctx.face_bbox[1]) + f64::from(ctx.face_bbox[3]));
            let box_w = (f64::from(ctx.face_bbox[2]) - f64::from(ctx.face_bbox[0])).max(0.0);
            let box_h = (f64::from(ctx.face_bbox[3]) - f64::from(ctx.face_bbox[1])).max(0.0);
            let half = 0.5 * box_w.max(box_h) * 1.5;
            let mesh_x0 = ((cx - half).floor().clamp(0.0, wu as f64) as usize).saturating_sub(2);
            let mesh_y0 = ((cy - half).floor().clamp(0.0, hu as f64) as usize).saturating_sub(2);
            let mesh_x1 = ((cx + half).ceil().clamp(0.0, wu as f64) as usize)
                .saturating_add(2)
                .min(wu);
            let mesh_y1 = ((cy + half).ceil().clamp(0.0, hu as f64) as usize)
                .saturating_add(2)
                .min(hu);
            let or = (
                roi.0.saturating_sub(base_pad).min(mesh_x0),
                roi.1.saturating_sub(base_pad).min(mesh_y0),
                (roi.2 + base_pad).max(mesh_x1).min(wu),
                (roi.3 + base_pad).max(mesh_y1).min(hu),
            );
            let warp_pad = (max_shift.ceil() as usize).saturating_add(2);
            let lk_pad = (max_shift.ceil() as usize).saturating_add(4);
            let wr = (
                or.0.saturating_sub(warp_pad)
                    .min(roi.0.saturating_sub(lk_pad))
                    & !3,
                or.1.saturating_sub(warp_pad)
                    .min(roi.1.saturating_sub(lk_pad))
                    & !3,
                (or.2 + warp_pad).max(roi.2 + lk_pad).min(wu),
                (or.3 + warp_pad).max(roi.3 + lk_pad).min(hu),
            );
            (or, wr)
        }
        #[cfg(test)]
        DemodScope::FullFrame => ((0, 0, wu, hu), (0, 0, wu, hu)),
    };
    let work_w = work_roi.2 - work_roi.0;
    let work_h = work_roi.3 - work_roi.1;
    let out_w = out_roi.2 - out_roi.0;
    let roi_local = (
        roi.0 - work_roi.0,
        roi.1 - work_roi.1,
        roi.2 - work_roi.0,
        roi.3 - work_roi.1,
    );

    // Linearize and mask ONLY needed or alignment-bracketing frames inside work_roi,
    // fusing pedestal subtraction and exposure scaling into a 256-entry LUT per frame.
    let mut work_lin: Vec<Vec<f32>> = vec![Vec::new(); frames.len()];
    let mut work_valid: Vec<Vec<u8>> = vec![Vec::new(); frames.len()];
    let mut work_row_clean: Vec<Vec<u8>> = vec![Vec::new(); frames.len()];
    let mut frame_has_sat = vec![false; frames.len()];
    let mut frame_all_finite = vec![false; frames.len()];
    let mut anchor_lut = [0.0_f32; 256];
    for (i, f) in frames.iter().enumerate() {
        if !needed[i] && !align_lit_needed[i] {
            continue;
        }
        let scaled_lut = build_scaled_lut(&ctx.lut, scales[i]);
        let lut_finite = scaled_lut.iter().all(|v| v.is_finite());
        if i == anchor_idx {
            anchor_lut = scaled_lut;
        }
        let (lin, mask, row_clean, any_sat) = build_sat_mask_and_linearize_rect(
            f,
            wu,
            work_roi,
            &scaled_lut,
            ctx.white_level,
            ctx.grey16_shift,
        );
        work_lin[i] = lin;
        work_valid[i] = mask;
        work_row_clean[i] = row_clean;
        frame_has_sat[i] = any_sat;
        frame_all_finite[i] = lut_finite;
    }

    // Same-phase Lit -> Lit alignment on compact work_roi (caching anchor pyramid
    // and Hessians once per burst), then bracketed interpolation or guarded NGF/identity.
    let mut transforms: Vec<Affine2> = vec![identity_affine(); frames.len()];
    let any_lit_align = align_lit_needed.iter().any(|&v| v);
    let anchor_lk_cache = any_lit_align.then(|| {
        AnchorLkCache::build(
            &work_lin[anchor_idx],
            &work_valid[anchor_idx],
            &work_row_clean[anchor_idx],
            work_w,
            work_h,
            roi_local,
            max_shift,
            !frame_has_sat[anchor_idx] && frame_all_finite[anchor_idx],
            frame_all_finite[anchor_idx],
        )
    });
    for i in 0..frames.len() {
        if !align_lit_needed[i] {
            continue;
        }
        let both_finite = frame_all_finite[anchor_idx] && frame_all_finite[i];
        let moving_all_valid_finite = !frame_has_sat[i] && frame_all_finite[i];
        if let Some(t) = align_burst_frame_same_phase_roi(&SamePhaseAlignInput {
            anchor: &work_lin[anchor_idx],
            anchor_valid: &work_valid[anchor_idx],
            anchor_row_clean: &work_row_clean[anchor_idx],
            moving: &work_lin[i],
            moving_valid: &work_valid[i],
            moving_row_clean: &work_row_clean[i],
            w: work_w,
            h: work_h,
            roi: roi_local,
            max_shift,
            all_valid_finite: !frame_has_sat[anchor_idx] && moving_all_valid_finite && both_finite,
            all_finite: both_finite,
            moving_all_valid_finite,
            anchor_cache: anchor_lk_cache.as_ref(),
        }) {
            transforms[i] = t;
        }
    }
    for (i, f) in frames.iter().enumerate() {
        if !needed[i] || transient[i] || f.illumination != BurstIllumination::Dark {
            continue;
        }
        if let Some((lp, ln, alpha)) = dark_brackets[i] {
            transforms[i] = interpolate_affine(&transforms[lp], &transforms[ln], alpha);
            continue;
        }
        // Skip contrast-invariant NGF on near-black dark frames where gradients are pure noise.
        if roi_mean_u8(f.pixels, wu, roi) < DARK_NGF_MIN_RAW_U8_MEAN {
            continue;
        }
        if let Some(t) = align_dark_frame_ngf_roi(
            &work_lin[anchor_idx],
            &work_valid[anchor_idx],
            &work_lin[i],
            &work_valid[i],
            work_w,
            work_h,
            roi_local,
            max_shift,
        ) {
            transforms[i] = t;
        }
    }

    // Count saturated face pixels on raw compact masks for participating frames
    // plus a disjoint anchor_idx (since lit_ref_linear always exports anchor_idx).
    let part_indices: Vec<usize> = participating
        .iter()
        .enumerate()
        .filter_map(|(i, &p)| p.then_some(i))
        .collect();
    let mut support_indices = part_indices.clone();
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
                    let rv0 = &work_valid[*i0];
                    let rv1 = &work_valid[*i1];
                    for y in roi_local.1..roi_local.3 {
                        let row = y * work_w;
                        for x in roi_local.0..roi_local.2 {
                            let p = row + x;
                            if (rv0[p] & rv1[p]) == 0 {
                                face_sat_count += 1;
                            }
                        }
                    }
                }
                [i0, i1, i2] => {
                    let rv0 = &work_valid[*i0];
                    let rv1 = &work_valid[*i1];
                    let rv2 = &work_valid[*i2];
                    for y in roi_local.1..roi_local.3 {
                        let row = y * work_w;
                        for x in roi_local.0..roi_local.2 {
                            let p = row + x;
                            if (rv0[p] & rv1[p] & rv2[p]) == 0 {
                                face_sat_count += 1;
                            }
                        }
                    }
                }
                _ => {
                    for y in roi_local.1..roi_local.3 {
                        let row = y * work_w;
                        for x in roi_local.0..roi_local.2 {
                            let p = row + x;
                            let mut any_sat = false;
                            for &pi in &support_indices {
                                if work_valid[pi][p] == 0 {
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
                        if pixel_saturated_in_aligned_work_roi(
                            &work_valid[pi],
                            wu,
                            hu,
                            work_roi,
                            x,
                            y,
                            t,
                        ) {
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

    // Warp ONLY needed non-identity frames strictly into out_roi; zero-copy view for identity frames.
    let mut aligned_planes: Vec<AlignedPlane> = Vec::with_capacity(frames.len());
    for i in 0..frames.len() {
        if !needed[i] {
            aligned_planes.push(AlignedPlane::Unused);
            continue;
        }
        let is_identity = i == anchor_idx || transient[i] || transforms[i].m == id_m;
        if is_identity {
            aligned_planes.push(AlignedPlane::Work { idx: i });
        } else if let Some((wf, wv)) = warp_affine_work_to_out(&RoiWarpInput {
            src: &work_lin[i],
            src_valid: &work_valid[i],
            src_has_sat: frame_has_sat[i],
            full_w: wu,
            full_h: hu,
            work_roi,
            out_roi,
            dst_to_src: &transforms[i],
        }) {
            aligned_planes.push(AlignedPlane::WarpedOut {
                data: wf,
                valid: wv,
            });
        } else {
            aligned_planes.push(AlignedPlane::Work { idx: i });
        }
    }
    let plane_set = PlaneSet {
        planes: &aligned_planes,
        work_lin: &work_lin,
        work_valid: &work_valid,
        work_roi,
        work_w,
        out_roi,
        out_w,
    };

    // Combine lock-in radiance strictly inside out_roi (zero-initialized outside out_roi).
    let mut active_delta_l = vec![0.0_f32; len];
    let mut ambient_l = vec![0.0_f32; len];
    let mut valid_mask = vec![0u8; len];
    let mut unwarped_ambient_u8_idx: Option<usize> = None;

    let kernel = match selection {
        SelectedKernel::Triplets { kind, triplets } => {
            if triplets.len() == 1 {
                let tr = triplets[0];
                let oma = (1.0 - tr.alpha) as f32;
                let alpha = tr.alpha as f32;
                if tr.first_is_lit
                    && transforms[tr.i1].m == id_m
                    && scales[tr.i1] == 1.0
                    && ctx.lut.monotone_non_decreasing
                {
                    unwarped_ambient_u8_idx = Some(tr.i1);
                }
                for gy in out_roi.1..out_roi.3 {
                    let Some(a0) = plane_set.row_in_out(tr.i0, gy) else {
                        continue;
                    };
                    let Some(a1) = plane_set.row_in_out(tr.i1, gy) else {
                        continue;
                    };
                    let Some(a2) = plane_set.row_in_out(tr.i2, gy) else {
                        continue;
                    };
                    let dst_off = gy * wu + out_roi.0;
                    let act_dst = &mut active_delta_l[dst_off..dst_off + out_w];
                    let amb_dst = &mut ambient_l[dst_off..dst_off + out_w];
                    let val_dst = &mut valid_mask[dst_off..dst_off + out_w];
                    let mut row_any_invalid = 0u8;
                    if all_part_unwarped_unsat {
                        val_dst.fill(1);
                    } else if let (Some(v0), Some(v1), Some(v2)) = (
                        plane_set.valid_row_in_out(tr.i0, gy),
                        plane_set.valid_row_in_out(tr.i1, gy),
                        plane_set.valid_row_in_out(tr.i2, gy),
                    ) {
                        for col in 0..out_w {
                            let ok = v0[col] & v1[col] & v2[col];
                            row_any_invalid |= ok ^ 1;
                            val_dst[col] = ok;
                        }
                    } else {
                        row_any_invalid = 1;
                    }
                    if tr.first_is_lit {
                        for col in 0..out_w {
                            act_dst[col] = oma * a0[col] - a1[col] + alpha * a2[col];
                            amb_dst[col] = a1[col];
                        }
                    } else {
                        for col in 0..out_w {
                            let interp_dark = oma * a0[col] + alpha * a2[col];
                            act_dst[col] = a1[col] - interp_dark;
                            amb_dst[col] = interp_dark;
                        }
                    }
                    if row_any_invalid != 0 {
                        for col in 0..out_w {
                            if val_dst[col] == 0 {
                                act_dst[col] = 0.0;
                                amb_dst[col] = 0.0;
                            }
                        }
                    }
                }
            } else {
                let act_terms: Vec<(usize, f32)> = weights
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &wk)| (wk != 0.0).then_some((i, wk as f32)))
                    .collect();
                let amb_terms: Vec<(usize, f32)> = amb_weights
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &aw)| (aw != 0.0).then_some((i, aw as f32)))
                    .collect();
                for gy in out_roi.1..out_roi.3 {
                    let dst_off = gy * wu + out_roi.0;
                    let act_dst = &mut active_delta_l[dst_off..dst_off + out_w];
                    let amb_dst = &mut ambient_l[dst_off..dst_off + out_w];
                    let val_dst = &mut valid_mask[dst_off..dst_off + out_w];
                    val_dst.fill(1);
                    let mut row_any_invalid = 0u8;
                    if !all_part_unwarped_unsat {
                        for &pi in &part_indices {
                            if let Some(vr) = plane_set.valid_row_in_out(pi, gy) {
                                for col in 0..out_w {
                                    val_dst[col] &= vr[col];
                                }
                            } else {
                                val_dst.fill(0);
                                row_any_invalid = 1;
                                break;
                            }
                        }
                        if row_any_invalid == 0 {
                            for &v in val_dst.iter() {
                                row_any_invalid |= v ^ 1;
                            }
                        }
                    }
                    for &(fi, wk) in &act_terms {
                        if let Some(sr) = plane_set.row_in_out(fi, gy) {
                            for col in 0..out_w {
                                act_dst[col] += wk * sr[col];
                            }
                        }
                    }
                    for &(fi, aw) in &amb_terms {
                        if let Some(sr) = plane_set.row_in_out(fi, gy) {
                            for col in 0..out_w {
                                amb_dst[col] += aw * sr[col];
                            }
                        }
                    }
                    if row_any_invalid != 0 {
                        for col in 0..out_w {
                            if val_dst[col] == 0 {
                                act_dst[col] = 0.0;
                                amb_dst[col] = 0.0;
                            }
                        }
                    }
                }
            }
            kind
        }
        SelectedKernel::SinglePair { lit_idx, dark_idx } => {
            if transforms[dark_idx].m == id_m
                && scales[dark_idx] == 1.0
                && ctx.lut.monotone_non_decreasing
            {
                unwarped_ambient_u8_idx = Some(dark_idx);
            }
            for gy in out_roi.1..out_roi.3 {
                let Some(al) = plane_set.row_in_out(lit_idx, gy) else {
                    continue;
                };
                let Some(ad) = plane_set.row_in_out(dark_idx, gy) else {
                    continue;
                };
                let dst_off = gy * wu + out_roi.0;
                let act_dst = &mut active_delta_l[dst_off..dst_off + out_w];
                let amb_dst = &mut ambient_l[dst_off..dst_off + out_w];
                let val_dst = &mut valid_mask[dst_off..dst_off + out_w];
                let mut row_any_invalid = 0u8;
                if all_part_unwarped_unsat {
                    val_dst.fill(1);
                } else if let (Some(vl), Some(vd)) = (
                    plane_set.valid_row_in_out(lit_idx, gy),
                    plane_set.valid_row_in_out(dark_idx, gy),
                ) {
                    for col in 0..out_w {
                        let ok = vl[col] & vd[col];
                        row_any_invalid |= ok ^ 1;
                        val_dst[col] = ok;
                    }
                } else {
                    row_any_invalid = 1;
                }
                for col in 0..out_w {
                    act_dst[col] = al[col] - ad[col];
                    amb_dst[col] = ad[col];
                }
                if row_any_invalid != 0 {
                    for col in 0..out_w {
                        if val_dst[col] == 0 {
                            act_dst[col] = 0.0;
                            amb_dst[col] = 0.0;
                        }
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
        for gy in out_roi.1..out_roi.3 {
            let dst_off = gy * wu + out_roi.0;
            let val_dst = &mut valid_mask[dst_off..dst_off + out_w];
            let act_dst = &mut active_delta_l[dst_off..dst_off + out_w];
            let amb_dst = &mut ambient_l[dst_off..dst_off + out_w];
            if let Some(av) = plane_set.valid_row_in_out(anchor_idx, gy) {
                for col in 0..out_w {
                    if av[col] == 0 {
                        val_dst[col] = 0;
                        act_dst[col] = 0.0;
                        amb_dst[col] = 0.0;
                    }
                }
            }
        }
    }

    // Measure face coverage, active/ambient medians, and negative fraction inside face_bbox.
    let mut face_valid_count = 0usize;
    let mut neg_count = 0usize;
    let mut active_keys = Vec::with_capacity(face_total);
    let mut ambient_keys = if unwarped_ambient_u8_idx.is_some() {
        Vec::new()
    } else {
        Vec::with_capacity(face_total)
    };
    let use_amb_hist = unwarped_ambient_u8_idx.is_some();
    let all_part_finite = support_indices.iter().all(|&pi| frame_all_finite[pi]);
    if all_part_unwarped_unsat && all_part_finite {
        face_valid_count = face_total;
        if use_amb_hist {
            for y in roi.1..roi.3 {
                let row = y * wu;
                let ar = &active_delta_l[row + roi.0..row + roi.2];
                for &a in ar {
                    neg_count += usize::from(a < 0.0);
                    active_keys.push(f32_ord_key(a));
                }
            }
        } else {
            for y in roi.1..roi.3 {
                let row = y * wu;
                let ar = &active_delta_l[row + roi.0..row + roi.2];
                let mr = &ambient_l[row + roi.0..row + roi.2];
                for col in 0..ar.len() {
                    let a = ar[col];
                    neg_count += usize::from(a < 0.0);
                    active_keys.push(f32_ord_key(a));
                    ambient_keys.push(f32_ord_key(mr[col]));
                }
            }
        }
    } else {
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
        if all_part_unwarped_unsat {
            roi_u8_median_unmasked(frames[amb_idx].pixels, wu, roi, &ctx.lut)
        } else {
            roi_u8_median_masked(frames[amb_idx].pixels, &valid_mask, wu, roi, &ctx.lut)
        }
    } else {
        median_ord_keys_fast(&mut ambient_keys)
    })
    .unwrap_or(0.0) as f32;
    let active_to_ambient_eta = active_median.max(0.0) / ambient_median.max(ETA_DENOM_FLOOR);

    // Consistent difference-frame noise floor (temporal for >=2 same-phase frames, else Immerkaer).
    let g_w = weights.iter().map(|&wk| wk * wk).sum::<f64>().sqrt();
    let (noise_sigma_delta_l, noise_sigma_frame) = if let Some(sf) = noise_pair.and_then(|pair| {
        let pair_fast = all_part_unwarped_unsat
            && all_part_finite
            && !frame_has_sat[pair.0]
            && !frame_has_sat[pair.1]
            && frame_all_finite[pair.0]
            && frame_all_finite[pair.1]
            && matches!(aligned_planes[pair.0], AlignedPlane::Work { .. })
            && matches!(aligned_planes[pair.1], AlignedPlane::Work { .. });
        estimate_temporal_sigma_frame(
            &TemporalNoiseInput {
                pair,
                planes: &plane_set,
                valid: &valid_mask,
                w: wu,
                roi,
                all_valid_finite: pair_fast,
            },
            &mut active_keys,
        )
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
    let cov_w_ref = weights[cov_ref_idx];
    let cov_ref_mask_covered =
        participating[cov_ref_idx] || cov_ref_idx == anchor_idx || !frame_has_sat[cov_ref_idx];
    let lit_med_override = if (cov_ref_idx == anchor_idx || transforms[cov_ref_idx].m == id_m)
        && scales[cov_ref_idx] == 1.0
        && ctx.lut.monotone_non_decreasing
        && cov_ref_mask_covered
    {
        if all_part_unwarped_unsat {
            roi_u8_median_unmasked(frames[cov_ref_idx].pixels, wu, roi, &ctx.lut)
        } else {
            roi_u8_median_masked(frames[cov_ref_idx].pixels, &valid_mask, wu, roi, &ctx.lut)
        }
    } else {
        None
    };
    let cov_all_valid_finite = all_part_unwarped_unsat
        && all_part_finite
        && !frame_has_sat[cov_ref_idx]
        && frame_all_finite[cov_ref_idx]
        && matches!(aligned_planes[cov_ref_idx], AlignedPlane::Work { .. });
    let (strobe_cov_slope_f64, lit_std) = compute_strobe_cov_slope(
        &CovSlopeInput {
            active_delta_l: &active_delta_l,
            planes: &plane_set,
            cov_ref_idx,
            valid: &valid_mask,
            w: wu,
            roi,
            w_ref: cov_w_ref,
            sigma_frame: f64::from(noise_sigma_frame),
            all_valid_finite: cov_all_valid_finite,
        },
        lit_med_override,
    );
    let strobe_cov_slope = strobe_cov_slope_f64 as f32;

    // Evaluate ambient border median lazily from the pixelwise-combined ambient
    // image over shared validity support only when sunlight washout or emissive
    // display classification can actually depend on it.
    let need_border_check = (ambient_median >= HIGH_AMBIENT_THRESH
        && active_to_ambient_eta < ETA_MIN_WASHOUT)
        || (strobe_cov_slope < EMISSIVE_SLOPE_MAX && active_to_ambient_eta < EMISSIVE_ETA_MAX);
    let ambient_border_med = if !need_border_check {
        None
    } else {
        compute_lazy_ambient_border_median(&LazyBorderMedianInput {
            frames,
            ctx,
            scales: &scales,
            transforms: &transforms,
            transient: &transient,
            anchor_idx,
            support_indices: &support_indices,
            amb_weights: &amb_weights,
            ambient_l: &ambient_l,
            valid_mask: &valid_mask,
            full_w: wu,
            full_h: hu,
            roi,
            out_roi,
        })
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

    // Preserve full-frame anchor linear radiance for downstream NGF stereo and photometry.
    let anchor_px = frames[anchor_idx].pixels;
    let mut lit_ref_linear = vec![0.0_f32; len];
    let chunks4 = len / 4;
    let main4 = chunks4 * 4;
    for c in 0..chunks4 {
        let off = c * 4;
        lit_ref_linear[off] = anchor_lut[usize::from(anchor_px[off])];
        lit_ref_linear[off + 1] = anchor_lut[usize::from(anchor_px[off + 1])];
        lit_ref_linear[off + 2] = anchor_lut[usize::from(anchor_px[off + 2])];
        lit_ref_linear[off + 3] = anchor_lut[usize::from(anchor_px[off + 3])];
    }
    for idx in main4..len {
        lit_ref_linear[idx] = anchor_lut[usize::from(anchor_px[idx])];
    }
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

    #[test]
    fn padded_roi_demodulation_matches_full_frame_inside_face_bbox() {
        let (w, h) = (160u32, 120u32);
        let wu = w as usize;
        let bbox = [48.0_f32, 28.0, 112.0, 92.0];
        let lut = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            0.0,
        );
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(250),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let scene = |x: f64, y: f64, is_lit: bool| -> f64 {
            let g1 = (-((x - 78.0).powi(2) + (y - 58.0).powi(2)) / 220.0).exp();
            let g2 = 0.5 * (-((x - 84.0).powi(2) + (y - 52.0).powi(2)) / 70.0).exp();
            let wave = 0.08 * (x * 0.22).sin() * (y * 0.19).cos();
            let amb = 0.05 + 0.02 * g1;
            let act = if is_lit {
                0.28 + 0.32 * (g1 + g2).min(1.0) + wave
            } else {
                0.0
            };
            (amb + act).clamp(0.0, 0.99)
        };
        let assert_roi_equiv =
            |label: &str, full: &LinearLockInResult, roi_res: &LinearLockInResult| {
                assert_eq!(full.width, roi_res.width, "{label}: width");
                assert_eq!(full.height, roi_res.height, "{label}: height");
                assert_eq!(full.anchor_idx, roi_res.anchor_idx, "{label}: anchor_idx");
                assert_eq!(
                    full.quality.kernel, roi_res.quality.kernel,
                    "{label}: kernel"
                );
                assert_eq!(
                    full.quality.exposure_norm_source, roi_res.quality.exposure_norm_source,
                    "{label}: exposure_norm_source"
                );
                assert_eq!(
                    full.quality.abstain_reason, roi_res.quality.abstain_reason,
                    "{label}: abstain_reason"
                );
                assert_eq!(
                    full.quality.emissive_display_anomaly, roi_res.quality.emissive_display_anomaly,
                    "{label}: emissive_display_anomaly"
                );
                for (name, a, b) in [
                    (
                        "valid_face_frac",
                        full.quality.valid_face_frac,
                        roi_res.quality.valid_face_frac,
                    ),
                    (
                        "skin_saturated_frac",
                        full.quality.skin_saturated_frac,
                        roi_res.quality.skin_saturated_frac,
                    ),
                    (
                        "active_median",
                        full.quality.active_median,
                        roi_res.quality.active_median,
                    ),
                    (
                        "ambient_median",
                        full.quality.ambient_median,
                        roi_res.quality.ambient_median,
                    ),
                    (
                        "noise_sigma_frame",
                        full.quality.noise_sigma_frame,
                        roi_res.quality.noise_sigma_frame,
                    ),
                    (
                        "noise_sigma_delta_l",
                        full.quality.noise_sigma_delta_l,
                        roi_res.quality.noise_sigma_delta_l,
                    ),
                    (
                        "strobe_cov_slope",
                        full.quality.strobe_cov_slope,
                        roi_res.quality.strobe_cov_slope,
                    ),
                    (
                        "negative_active_frac",
                        full.quality.negative_active_frac,
                        roi_res.quality.negative_active_frac,
                    ),
                ] {
                    assert!(
                        (a - b).abs() <= 1e-6,
                        "{label}: quality.{name} mismatch full={a} roi={b}"
                    );
                }
                // Full-frame lit_ref_linear must stay exact everywhere for downstream NGF stereo.
                assert_eq!(full.lit_ref_linear.len(), roi_res.lit_ref_linear.len());
                for (idx, (&fl, &rl)) in full
                    .lit_ref_linear
                    .iter()
                    .zip(roi_res.lit_ref_linear.iter())
                    .enumerate()
                {
                    assert!(
                        (fl - rl).abs() <= 1e-6,
                        "{label}: lit_ref_linear[{idx}] mismatch full={fl} roi={rl}"
                    );
                }
                // Active, ambient, and validity must match <= 1e-6 across the entire face_bbox.
                for y in 28..92usize {
                    for x in 48..112usize {
                        let i = y * wu + x;
                        assert_eq!(
                            full.valid_mask[i], roi_res.valid_mask[i],
                            "{label}: valid_mask({x},{y})"
                        );
                        assert!(
                            (full.active_delta_l[i] - roi_res.active_delta_l[i]).abs() <= 1e-6,
                            "{label}: active_delta_l({x},{y}) full={} roi={}",
                            full.active_delta_l[i],
                            roi_res.active_delta_l[i]
                        );
                        assert!(
                            (full.ambient_l[i] - roi_res.ambient_l[i]).abs() <= 1e-6,
                            "{label}: ambient_l({x},{y}) full={} roi={}",
                            full.ambient_l[i],
                            roi_res.ambient_l[i]
                        );
                    }
                }
                // Outside the padded ROI, valid_mask is cleanly zeroed in PaddedRoi mode.
                assert_eq!(
                    roi_res.valid_mask[0], 0,
                    "{label}: corner pixel should be outside padded ROI"
                );
            };

        // 1. Stationary N=3 DetrendedTriplet and N=8 DetrendedMultiCycle.
        let mut rng = DetRng(0x8877_6655_4433_2211);
        let stat_bufs: Vec<Vec<u8>> = (0..8usize)
            .map(|k| {
                let is_lit = k % 2 == 0;
                make_face_frame(w, h, |x, y| {
                    encode_gamma_u8(
                        scene(x as f64, y as f64, is_lit) + 0.008 * rng.next_normal(),
                        2.2,
                    )
                })
            })
            .collect();
        let stat_frames: Vec<BurstFrameInput<'_>> = stat_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, 1_000_000 + (k as u64) * 33_000, None, k == 0)
            })
            .collect();
        assert_roi_equiv(
            "stationary_n3",
            &demodulate_strobe_burst_scoped(&stat_frames[..3], &ctx, DemodScope::FullFrame),
            &demodulate_strobe_burst(&stat_frames[..3], &ctx),
        );
        assert_roi_equiv(
            "stationary_n8",
            &demodulate_strobe_burst_scoped(&stat_frames, &ctx, DemodScope::FullFrame),
            &demodulate_strobe_burst(&stat_frames, &ctx),
        );

        // 2. Moving (warped) N=3 and N=8 bursts with sub-pixel + multi-pixel shift.
        let mov_bufs: Vec<Vec<u8>> = (0..8usize)
            .map(|k| {
                let is_lit = k % 2 == 0;
                let dx = (k as f64) * 0.65;
                let dy = -(k as f64) * 0.35;
                make_face_frame(w, h, |x, y| {
                    encode_gamma_u8(scene(x as f64 - dx, y as f64 - dy, is_lit), 2.2)
                })
            })
            .collect();
        let mov_frames: Vec<BurstFrameInput<'_>> = mov_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, 2_000_000 + (k as u64) * 33_000, None, k == 0)
            })
            .collect();
        assert_roi_equiv(
            "moving_n3",
            &demodulate_strobe_burst_scoped(&mov_frames[..3], &ctx, DemodScope::FullFrame),
            &demodulate_strobe_burst(&mov_frames[..3], &ctx),
        );
        assert_roi_equiv(
            "moving_n8",
            &demodulate_strobe_burst_scoped(&mov_frames, &ctx, DemodScope::FullFrame),
            &demodulate_strobe_burst(&mov_frames, &ctx),
        );

        // 3. Partially saturated moving burst (both 250-rail clipping and plateau_mask).
        let mut sat_bufs = mov_bufs[..4].to_vec();
        let mut pmask = vec![0u8; (w * h) as usize];
        for y in 30..40usize {
            for x in 68..88usize {
                sat_bufs[0][y * wu + x] = 250;
                sat_bufs[2][y * wu + x] = 250;
                pmask[y * wu + x] = 1;
            }
        }
        let mut sat_frames: Vec<BurstFrameInput<'_>> = sat_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                frame_input(b, illum, 3_000_000 + (k as u64) * 33_000, None, k == 0)
            })
            .collect();
        sat_frames[0].plateau_mask = Some(&pmask);
        let full_sat = demodulate_strobe_burst_scoped(&sat_frames, &ctx, DemodScope::FullFrame);
        let roi_sat = demodulate_strobe_burst(&sat_frames, &ctx);
        assert!(roi_sat.quality.skin_saturated_frac > 0.01);
        assert_roi_equiv("moving_partial_sat", &full_sat, &roi_sat);
    }

    #[test]
    fn near_black_unbracketed_dark_skips_ngf_even_under_low_gamma() {
        let (w, h) = (64u32, 64u32);
        let bbox = [16.0_f32, 16.0, 48.0, 48.0];
        // Under gamma=0.4, DN=2 maps to (2/255)^0.4 = 0.144 > DARK_NGF_MIN_MEAN (0.08),
        // yet DN < 3.0 is pure quantization noise and must skip NGF to stay identity.
        let lut = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 0.4 },
            CodeRange::Full0To255,
            0.0,
        );
        let pat =
            |x: f64, y: f64| -> f64 { (-((x - 32.0).powi(2) + (y - 32.0).powi(2)) / 36.0).exp() };
        let lit = make_face_frame(w, h, |x, y| {
            quantize_u8(0.25 + 0.55 * pat(x as f64, y as f64))
        });
        let dark_near_black = make_face_frame(w, h, |x, y| {
            if pat(x as f64 - 3.0, y as f64) > 0.45 {
                2
            } else {
                1
            }
        });
        assert!(
            roi_mean_u8(&dark_near_black, w as usize, (16, 16, 48, 48)) < DARK_NGF_MIN_RAW_U8_MEAN
        );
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
        let res = demodulate_strobe_burst(
            &[
                frame_input(&lit, BurstIllumination::Lit, 1_000, None, true),
                frame_input(
                    &dark_near_black,
                    BurstIllumination::Dark,
                    17_000,
                    None,
                    false,
                ),
            ],
            &ctx,
        );
        for y in 16..48usize {
            for x in 16..48usize {
                let i = y * w as usize + x;
                let expected = lut.lookup(dark_near_black[i]);
                assert!(
                    (res.ambient_l[i] - expected).abs() < 1e-6,
                    "near-black dark pixel ({x},{y}) must stay unwarped: got {} expected {expected}",
                    res.ambient_l[i]
                );
            }
        }
    }

    #[test]
    fn padded_roi_preserves_mesh_margin_forehead_vertex_above_face_bbox() {
        // 640x400 frame with 200x200 face_bbox: 0.25 MESH_MARGIN extends 50 px
        // outside face_bbox. Verify an upper-forehead vertex 25 px above face_bbox
        // (> 8 px) remains valid and matches full-frame demodulation cleanly.
        let (w, h) = (640u32, 400u32);
        let bbox = [220.0_f32, 120.0, 420.0, 320.0];
        let lut = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            0.0,
        );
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
        let scene = |x: f64, y: f64, is_lit: bool| -> u8 {
            let tex = 0.14 * (x * 0.08).sin() * (y * 0.07).cos();
            let amb = 0.08 + 0.02 * (y / 400.0);
            let act = if is_lit { 0.35 + tex } else { 0.0 };
            quantize_u8((amb + act).clamp(0.0, 0.90).powf(1.0 / 2.2))
        };
        let l0 = make_face_frame(w, h, |x, y| scene(x as f64, y as f64, true));
        let d1 = make_face_frame(w, h, |x, y| scene(x as f64 - 1.0, y as f64 + 0.5, false));
        let l2 = make_face_frame(w, h, |x, y| scene(x as f64 - 2.0, y as f64 + 1.0, true));
        let frames = [
            frame_input(&l0, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
            frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
        ];
        let res_roi = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::PaddedRoi);
        let res_full = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::FullFrame);
        assert!(res_roi.quality.abstain_reason.is_none());

        // Vertex 25 px above top of face_bbox (y = 95, x = 320), well inside 0.25*200=50 px margin.
        let vx = 320usize;
        let vy = 95usize;
        let v_idx = vy * w as usize + vx;
        assert_eq!(
            res_roi.valid_mask[v_idx], 1,
            "upper-forehead vertex 25 px above face_bbox must remain valid"
        );
        assert!(
            (res_roi.active_delta_l[v_idx] - res_full.active_delta_l[v_idx]).abs() < 1e-6,
            "upper-forehead active_delta_l mismatch: roi={} full={}",
            res_roi.active_delta_l[v_idx],
            res_full.active_delta_l[v_idx]
        );
        assert!(
            (res_roi.ambient_l[v_idx] - res_full.ambient_l[v_idx]).abs() < 1e-6,
            "upper-forehead ambient_l mismatch: roi={} full={}",
            res_roi.ambient_l[v_idx],
            res_full.ambient_l[v_idx]
        );
        // Far corner outside padded ROI remains zeroed with valid_mask == 0.
        assert_eq!(res_roi.valid_mask[0], 0);
        assert_eq!(res_roi.active_delta_l[0], 0.0);
        assert_eq!(res_roi.ambient_l[0], 0.0);
    }

    #[test]
    fn run_lk_level_fast_path_fails_closed_when_iter0_has_no_overlap() {
        let (w, h) = (32usize, 32usize);
        let mut img = vec![0.0_f32; w * h];
        for y in 0..h {
            for x in 0..w {
                img[y * w + x] = 0.5 + 0.25 * ((x as f32 * 0.45).sin() * (y as f32 * 0.35).cos());
            }
        }
        let valid = vec![1u8; w * h];
        let row_clean = vec![1u8; h];
        let level = LkLevel {
            anchor: &img,
            anchor_valid: &valid,
            anchor_row_clean: &row_clean,
            moving: &img,
            moving_valid: &valid,
            moving_row_clean: &row_clean,
            w,
            h,
            roi: (4, 4, 28, 28),
            // Shift completely outside the 32x32 frame so translation_plan returns None on iter 0.
            init: (40.0, 40.0),
            max_shift: 8.0,
            max_iters: LK_MAX_ITERS_FINE,
            all_valid_finite: true,
            all_finite: true,
            precomputed_hessian: None,
        };
        assert!(
            run_lk_level(level).is_none(),
            "iter-0 out-of-overlap fast path must fail closed to None"
        );
    }

    #[test]
    fn padded_roi_handles_tiny_frames_and_edge_touching_bboxes_under_max_motion() {
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        // 1x1, 3x3, and 4x4 tiny frames must never panic and must match FullFrame
        // (< MIN_VALID_FACE_PIXELS abstains; 4x4 == 16 pixels demodulates cleanly).
        for (tw, th) in [(1u32, 1u32), (3u32, 3u32), (4u32, 4u32)] {
            let lit = vec![140u8; (tw * th) as usize];
            let dark = vec![40u8; (tw * th) as usize];
            let ctx = StrobeDemodContext {
                width: tw,
                height: th,
                face_bbox: [0.0, 0.0, tw as f32, th as f32],
                lut,
                white_level: Some(255),
                grey16_shift: None,
                flat_cross_tight_washout: false,
                metadata_inverted: false,
                max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
            };
            let frames = [
                frame_input(&lit, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&dark, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&lit, BurstIllumination::Lit, 33_000, None, false),
            ];
            let res_roi = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::PaddedRoi);
            let res_full = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::FullFrame);
            assert_eq!(
                res_roi.quality.abstain_reason,
                res_full.quality.abstain_reason
            );
            assert_eq!(res_roi.valid_mask, res_full.valid_mask);
            assert_eq!(res_roi.active_delta_l, res_full.active_delta_l);
            assert_eq!(res_roi.ambient_l, res_full.ambient_l);
            if (tw * th) as usize >= MIN_VALID_FACE_PIXELS {
                assert!(res_roi.quality.abstain_reason.is_none());
            } else {
                assert_eq!(
                    res_roi.quality.abstain_reason,
                    Some(PhotometryAbstainReason::InsufficientValidSupport)
                );
            }
        }

        // Edge-touching bboxes at opposite corners under max +-8 px motion must
        // clamp cleanly with zero panic and match full-frame inside face_bbox.
        let (w, h) = (128u32, 128u32);
        let scene = |x: f64, y: f64, is_lit: bool| -> u8 {
            let g = 0.25 * (x * 0.14).sin() * (y * 0.11).cos() + 0.15 * ((x + y) * 0.09).cos();
            let base = if is_lit {
                0.45 + g * 0.4
            } else {
                0.10 + g * 0.08
            };
            quantize_u8(base.clamp(0.02, 0.90))
        };
        for (bbox, shift_x, shift_y) in [
            ([0.0_f32, 0.0, 48.0, 48.0], 8.0_f64, 8.0_f64),
            ([80.0_f32, 80.0, 128.0, 128.0], -8.0_f64, -8.0_f64),
        ] {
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
            let l0 = make_face_frame(w, h, |x, y| scene(x as f64, y as f64, true));
            let d1 = make_face_frame(w, h, |x, y| {
                scene(x as f64 - 0.5 * shift_x, y as f64 - 0.5 * shift_y, false)
            });
            let l2 = make_face_frame(w, h, |x, y| {
                scene(x as f64 - shift_x, y as f64 - shift_y, true)
            });
            let frames = [
                frame_input(&l0, BurstIllumination::Lit, 1_000, None, true),
                frame_input(&d1, BurstIllumination::Dark, 17_000, None, false),
                frame_input(&l2, BurstIllumination::Lit, 33_000, None, false),
            ];
            let res_roi = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::PaddedRoi);
            let res_full = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::FullFrame);
            assert_eq!(
                res_roi.quality.abstain_reason,
                res_full.quality.abstain_reason
            );
            let (x0, y0, x1, y1) = clamp_bbox_bounds(bbox, w, h).expect("edge bbox");
            for y in y0..y1 {
                for x in x0..x1 {
                    let i = y * w as usize + x;
                    assert_eq!(res_roi.valid_mask[i], res_full.valid_mask[i]);
                    if res_roi.valid_mask[i] != 0 {
                        assert!(
                            (res_roi.active_delta_l[i] - res_full.active_delta_l[i]).abs() <= 1e-6,
                            "edge bbox {bbox:?} active mismatch at ({x},{y})"
                        );
                        assert!(
                            (res_roi.ambient_l[i] - res_full.ambient_l[i]).abs() <= 1e-6,
                            "edge bbox {bbox:?} ambient mismatch at ({x},{y})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn non_square_bbox_padded_roi_covers_facemesh_square_crop_and_3x3_margin() {
        let (w, h) = (640u32, 400u32);
        let wu = w as usize;
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let lit = make_face_frame(w, h, |x, y| {
            quantize_u8(0.45 + 0.10 * ((x as f64) * 0.03).sin() * ((y as f64) * 0.03).cos())
        });
        let dark = make_face_frame(w, h, |_x, _y| quantize_u8(0.08));
        let frames = [
            frame_input(&lit, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&dark, BurstIllumination::Dark, 17_000, None, false),
            frame_input(&lit, BurstIllumination::Lit, 33_000, None, false),
        ];

        // Wide non-square detector box [220, 120, 420, 220]:
        // FaceMesh::landmarks (margin=0.25) builds square crop x=170..470, y=20..320.
        // Pixel (320, 50) lies outside naive rectangle padding [y=70..270] but inside FaceMesh crop.
        let wide_bbox = [220.0_f32, 120.0, 420.0, 220.0];
        let ctx_wide = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: wide_bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let res_roi = demodulate_strobe_burst_scoped(&frames, &ctx_wide, DemodScope::PaddedRoi);
        let res_full = demodulate_strobe_burst_scoped(&frames, &ctx_wide, DemodScope::FullFrame);
        assert_eq!(res_roi.quality.abstain_reason, None);
        for &(px, py) in &[
            (320usize, 50usize),
            (320, 20),
            (320, 320),
            (170, 170),
            (470, 170),
        ] {
            // Check both the point and its full 3x3 photometry neighborhood.
            for dy in -1isize..=1 {
                for dx in -1isize..=1 {
                    let x = (px as isize + dx) as usize;
                    let y = (py as isize + dy) as usize;
                    let idx = y * wu + x;
                    assert_eq!(
                        res_roi.valid_mask[idx], 1,
                        "wide bbox FaceMesh crop pixel ({x},{y}) around ({px},{py}) must be valid"
                    );
                    assert!(
                        (res_roi.active_delta_l[idx] - res_full.active_delta_l[idx]).abs() <= 1e-6
                    );
                    assert!((res_roi.ambient_l[idx] - res_full.ambient_l[idx]).abs() <= 1e-6);
                }
            }
        }
        // Far corner outside the FaceMesh square crop remains cleanly zeroed.
        assert_eq!(res_roi.valid_mask[0], 0);

        // Tall portrait non-square detector box [270, 100, 370, 300]:
        // FaceMesh square crop spans x=170..470, y=50..350.
        let tall_bbox = [270.0_f32, 100.0, 370.0, 300.0];
        let ctx_tall = StrobeDemodContext {
            face_bbox: tall_bbox,
            ..ctx_wide
        };
        let res_tall = demodulate_strobe_burst_scoped(&frames, &ctx_tall, DemodScope::PaddedRoi);
        for &(px, py) in &[(180usize, 200usize), (460, 200), (320, 50), (320, 350)] {
            let idx = py * wu + px;
            assert_eq!(
                res_tall.valid_mask[idx], 1,
                "tall bbox FaceMesh crop pixel ({px},{py}) must be valid"
            );
        }

        // Partially off-frame box [-100, 50, 100, 150]: unclamped span is 200
        // (cx=0, cy=100, half=150 -> x in [0..150], y in [0..250]). Clamping
        // before padding would stop at x=125 and drop samples in [125..150).
        let off_edge_bbox = [-100.0_f32, 50.0, 100.0, 150.0];
        let ctx_off = StrobeDemodContext {
            face_bbox: off_edge_bbox,
            ..ctx_wide
        };
        let res_off = demodulate_strobe_burst_scoped(&frames, &ctx_off, DemodScope::PaddedRoi);
        let res_off_full = demodulate_strobe_burst_scoped(&frames, &ctx_off, DemodScope::FullFrame);
        for &(px, py) in &[(140usize, 100usize), (150, 100), (50, 249)] {
            let idx = py * wu + px;
            assert_eq!(
                res_off.valid_mask[idx], 1,
                "partially off-frame FaceMesh crop pixel ({px},{py}) must stay valid"
            );
            assert!((res_off.active_delta_l[idx] - res_off_full.active_delta_l[idx]).abs() <= 1e-6);
        }
    }

    #[test]
    fn dld_disjoint_bright_border_ambient_triggers_sunlight_washout_matching_full_frame() {
        let (w, h) = (160u32, 120u32);
        let bbox = [56.0_f32, 36.0, 104.0, 84.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);

        // High ambient inside face (0.60) and weak active step (0.04 -> eta ~ 0.067 < 0.25)
        // puts the frame into the sunlight washout border-check branch.
        // In D0 and D2, disjoint 40% halves of the outer border are bright (0.80) while the
        // rest is dark (0.10): each single frame has border median 0.10 (< 0.15), yet the
        // combined D-L-D ambient border (0.5 * D0 + 0.5 * D2) has 80% pixels at 0.45 -> median
        // 0.45 (not dark/contrasty), so both FullFrame and PaddedRoi must abstain with
        // SunlightWashoutLowSnr.
        let in_face = |x: usize, y: usize| (56..104).contains(&x) && (36..84).contains(&y);
        let border_total = (w as usize) * (h as usize) - 48 * 48;
        let forty_pct = (border_total * 40) / 100;
        let mut border_rank = vec![usize::MAX; (w * h) as usize];
        let mut r = 0usize;
        for y in 0..h as usize {
            for x in 0..w as usize {
                if !in_face(x, y) {
                    border_rank[y * w as usize + x] = r;
                    r += 1;
                }
            }
        }
        let d0 = make_face_frame(w, h, |x, y| {
            if in_face(x, y) {
                quantize_u8(0.60)
            } else if border_rank[y * w as usize + x] < forty_pct {
                quantize_u8(0.80)
            } else {
                quantize_u8(0.10)
            }
        });
        let d2 = make_face_frame(w, h, |x, y| {
            if in_face(x, y) {
                quantize_u8(0.60)
            } else {
                let rk = border_rank[y * w as usize + x];
                if rk >= forty_pct && rk < 2 * forty_pct {
                    quantize_u8(0.80)
                } else {
                    quantize_u8(0.10)
                }
            }
        });
        let l1 = make_face_frame(w, h, |x, y| {
            if in_face(x, y) {
                quantize_u8(0.64)
            } else {
                quantize_u8(0.45)
            }
        });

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
        let frames = [
            frame_input(&d0, BurstIllumination::Dark, 1_000, None, false),
            frame_input(&l1, BurstIllumination::Lit, 17_000, None, true),
            frame_input(&d2, BurstIllumination::Dark, 33_000, None, false),
        ];
        let res_full = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::FullFrame);
        let res_roi = demodulate_strobe_burst_scoped(&frames, &ctx, DemodScope::PaddedRoi);
        assert_eq!(
            res_full.quality.abstain_reason,
            Some(PhotometryAbstainReason::SunlightWashoutLowSnr)
        );
        assert_eq!(
            res_roi.quality.abstain_reason,
            Some(PhotometryAbstainReason::SunlightWashoutLowSnr),
            "PaddedRoi must compute border median on combined pixelwise ambient matching FullFrame"
        );
        assert_eq!(
            res_roi.quality.emissive_display_anomaly,
            res_full.quality.emissive_display_anomaly
        );

        // Single pair with saturated Lit background: most border pixels have
        // Dark=13, Lit=255 (clipped), while remaining border has Dark=77, Lit=80.
        // Shared validity must exclude clipped Lit border pixels so the border
        // median is 77/255 (not 13/255), triggering SunlightWashoutLowSnr on
        // both FullFrame and PaddedRoi.
        let seventy_pct = (border_total * 70) / 100;
        let sp_dark = make_face_frame(w, h, |x, y| {
            if in_face(x, y) {
                80
            } else if border_rank[y * w as usize + x] < seventy_pct {
                13
            } else {
                77
            }
        });
        let sp_lit = make_face_frame(w, h, |x, y| {
            if in_face(x, y) {
                83
            } else if border_rank[y * w as usize + x] < seventy_pct {
                255
            } else {
                80
            }
        });
        let sp_frames = [
            frame_input(&sp_lit, BurstIllumination::Lit, 1_000, None, true),
            frame_input(&sp_dark, BurstIllumination::Dark, 17_000, None, false),
        ];
        let sp_full = demodulate_strobe_burst_scoped(&sp_frames, &ctx, DemodScope::FullFrame);
        let sp_roi = demodulate_strobe_burst_scoped(&sp_frames, &ctx, DemodScope::PaddedRoi);
        assert_eq!(
            sp_full.quality.abstain_reason,
            Some(PhotometryAbstainReason::SunlightWashoutLowSnr)
        );
        assert_eq!(
            sp_roi.quality.abstain_reason,
            Some(PhotometryAbstainReason::SunlightWashoutLowSnr),
            "PaddedRoi border median must preserve shared Lit validity support"
        );
    }

    #[test]
    fn default_ir_crf_lut_and_flat_cross_unknown_rail_guard() {
        assert_eq!(
            default_ir_inverse_crf_model(false, None),
            InverseCrfModel::PowerGamma { gamma: 2.2 }
        );
        assert_eq!(
            default_ir_inverse_crf_model(false, Some((0x046d, 0x085e))),
            InverseCrfModel::PowerGamma { gamma: 2.2 }
        );
        assert_eq!(
            default_ir_inverse_crf_model(true, None),
            InverseCrfModel::Linear
        );

        let lut_full = default_ir_inverse_crf_lut(false, Some(255), None);
        let lut_brio = default_ir_inverse_crf_lut(false, Some(250), Some((0x046d, 0x085e)));
        let lut_lim = default_ir_inverse_crf_lut(false, Some(235), None);
        let lut_lin = default_ir_inverse_crf_lut(true, None, None);
        assert!((lut_full.lookup(128) - lut_brio.lookup(128)).abs() < 1e-6);
        assert!(
            (lut_lim.lookup(235) - 1.0).abs() < 1e-6 && lut_lim.lookup(16) == 0.0,
            "Some(235) must preserve CodeRange::Limited16To235"
        );
        assert!(
            lut_full.lookup(128) < 0.30 && lut_lin.lookup(128) > 0.49,
            "8-bit default uses gamma 2.2 while 16-bit uses Linear"
        );

        // Known-rail cameras never delegate washout abstention to flat_cross
        // (closes unclipped matte-paper plateau bypass & 2% indoor false abstains).
        assert!(!should_apply_flat_cross_washout_abstain(Some(255), 0.30));
        assert!(!should_apply_flat_cross_washout_abstain(Some(250), 0.50));
        assert!(!should_apply_flat_cross_washout_abstain(Some(235), 0.99));
        // Unknown-rail cameras abstain only above 0.15 finite plateau fraction.
        assert!(!should_apply_flat_cross_washout_abstain(None, 0.025));
        assert!(!should_apply_flat_cross_washout_abstain(None, 0.15));
        assert!(should_apply_flat_cross_washout_abstain(None, 0.151));
        assert!(should_apply_flat_cross_washout_abstain(None, 0.40));
        assert!(!should_apply_flat_cross_washout_abstain(None, f32::NAN));
        assert!(!should_apply_flat_cross_washout_abstain(
            None,
            f32::INFINITY
        ));
    }
}

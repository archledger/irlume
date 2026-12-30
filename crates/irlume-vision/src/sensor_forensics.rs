// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Coprime short-exposure rolling-shutter OLED PWM banding analysis and
//! enrollment-verified `8x8`-whitened PRNU / multi-scale NLF sensor forensics
//! (`Module 4A-3`, Spec Section 4).
//!
//! Pure CPU-only deterministic `f64`/`f32` implementation (zero `unsafe`, zero
//! RNG in runtime code, zero V4L2 I/O, zero new crates; reuses workspace
//! `rustfft`).

use std::f64::consts::PI;
use std::sync::{Arc, OnceLock};

use rustfft::{num_complex::Complex, Fft, FftPlanner};

/// Minimum consecutive burst frame count required for PWM analysis (`M = N - 1 >= 4`).
pub const PWM_MIN_BURST_FRAMES: usize = 5;

/// Minimum exposure in V4L2 `100 us` ticks (`0.4 ms`) to prevent indoor SNR collapse.
pub const PWM_MIN_EXPOSURE_TICKS_100US: u32 = 4;

/// Minimum opt-in enrollment frame count required for PRNU calibration.
pub const PRNU_MIN_ENROLL_FRAMES: usize = 20;

/// Minimum split-half enrollment self-PCE required to activate PRNU matching.
pub const PRNU_SELF_CAL_PCE_MIN: f64 = 80.0;

/// Maximum tolerated fraction of flat/zero-AC `8x8` blocks before abstaining on heavy MJPEG.
pub const PRNU_MAX_ZERO_AC_BLOCK_FRAC: f64 = 0.65;

const PWM_MAX_EXPOSURE_TICKS_100US: u64 = 20;
const PWM_GRID_FREQ_MIN_HZ: u32 = 120;
const PWM_GRID_FREQ_MAX_HZ: u32 = 4500;
const PWM_GRID_FREQ_STEP_HZ: u32 = 20;
const PWM_MIN_SCANLINES: usize = 64;
const PWM_MIN_FACE_COLS: usize = 8;
const PWM_MIN_MEAN_FACE_LUMA: f64 = 12.0;
const PWM_SAT_U8_MIN: u8 = 245;
const PWM_FACE_SNR_SPOOF_MIN: f64 = 12.0;
const PWM_DIFF_SPOOF_MIN: f64 = 4.5;
const PWM_AC_BG_SNR_MIN: f64 = 6.0;
const PWM_AC_COH_SQ_MIN: f64 = 0.65;
const PWM_AC_PHASE_ABS_MAX_RAD: f64 = 0.45;
const PWM_LOG_EPS: f64 = 1e-12;
const PWM_LOG_RATIO_CAP: f64 = 40.0;

const PRNU_MIN_CROP_SIDE: usize = 128;
const PRNU_MAX_CROP_SIDE: usize = 256;
const PRNU_WIENER_SIGMA0_SQ: f64 = 9.0;
const PRNU_PCE_EXCL_HALF: usize = 5;
const PRNU_MIN_MEAN_LUMA: f64 = 25.0;
const PRNU_MAX_SAT_FRAC: f64 = 0.25;
const PRNU_ZERO_AC_VAR_MAX: f64 = 1.0;

const NLF_MIN_FRAME_SIDE: u32 = 64;
const NLF_MIN_BBOX_SIDE: f64 = 32.0;
const NLF_MIN_INNER_FACE_SIDE: usize = 24;
const NLF_MIN_BG_SIDE: usize = 32;
const NLF_MIN_VALID_BLOCKS: usize = 4;
const NLF_SAT_LUMA_MAX: f64 = 245.0;
const NLF_DARK_LUMA_MAX: f64 = 5.0;
const NLF_SIGMA_FLOOR: f64 = 0.25;
/// Exact Immerkaer 3x3 AWGN unbiased std constant: `sqrt(pi / 2) / 6.0`.
const IMMERKAER_STD_SCALE: f64 = 0.208_885_689_552_583_38;

/// Strictly one-sided spoof-only verdict from rolling-shutter OLED PWM analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwmVerdict {
    /// Face-localized narrowband PWM banding detected with background rejection passed.
    DetectedSpoof,
    /// No face-localized PWM banding detected (carries exact `0.0` LLR; never bona-fide credit).
    AbstainNoSignal,
    /// Coherent face-and-background periodic illumination (100/120 Hz AC room lamp) rejected.
    AbstainAcLampRejected,
    /// Insufficient frames, scanline span, disjoint background columns, or dark face SNR.
    AbstainInsufficientBackgroundOrSnr,
}

impl PwmVerdict {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::DetectedSpoof => "pwm_spoof",
            Self::AbstainNoSignal => "pwm_none",
            Self::AbstainAcLampRejected => "pwm_ac_rej",
            Self::AbstainInsufficientBackgroundOrSnr => "pwm_abstain",
        }
    }
}

/// Result of analyzing one fixed-exposure rolling-shutter luma burst.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PwmExposureResult {
    /// Exposure duration in V4L2 `100 us` ticks.
    pub exposure_ticks_100us: u32,
    /// Winning FFT peak bin index `k*`.
    pub peak_bin: usize,
    /// Normalized vertical spatial frequency `k* / N_fft` in cycles per row.
    pub peak_cycles_per_row: f64,
    /// Face log-shoulder narrowband SNR `Z_face(k*)`.
    pub face_peak_snr: f64,
    /// Background log-shoulder narrowband SNR `Z_bg(k*)` on the exact same scanlines.
    pub bg_peak_snr: f64,
    /// Differential excess ratio `Z_face(k*) / max(Z_bg(k*), 1.0)`.
    pub diff_face_over_bg: f64,
    /// Multi-frame squared cross-spectral coherence in `[0.0, 1.0]`.
    pub cross_coherence_sq: f64,
    /// Absolute cross-spectral phase difference `|arg(S_fb(k*))|` in `[0.0, pi]`.
    pub cross_phase_abs_rad: f64,
    /// Mean fraction of frame width providing valid disjoint background columns.
    pub bg_col_frac: f64,
    /// True when single-frame cubic-detrended Branch B produced the reported result.
    pub used_single_frame_branch: bool,
    /// Strictly one-sided spoof-only verdict.
    pub verdict: PwmVerdict,
}

/// Combined coprime dual-exposure OLED PWM report.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CoprimePwmReport {
    /// First short-exposure burst analysis.
    pub exp_a: PwmExposureResult,
    /// Optional second coprime short-exposure burst analysis.
    pub exp_b: Option<PwmExposureResult>,
    /// Combined one-sided verdict (`DetectedSpoof` iff either exposure detected spoof).
    pub combined_verdict: PwmVerdict,
}

/// Enrollment calibration outcome for [`fit_prnu_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrnuCalibrationStatus {
    /// Split-half self-PCE passed `>= PRNU_SELF_CAL_PCE_MIN` and fingerprint is active.
    Calibrated,
    /// Fewer than `PRNU_MIN_ENROLL_FRAMES` frames supplied.
    AbstainInsufficientFrames,
    /// Sensor PRNU signal fell below `PRNU_SELF_CAL_PCE_MIN` (e.g., heavy ISP denoising).
    AbstainInsufficientSensorSignal,
    /// Enrollment burst exceeded `PRNU_MAX_ZERO_AC_BLOCK_FRAC` heavy MJPEG compression limit.
    AbstainHeavyCompression,
}

impl PrnuCalibrationStatus {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Calibrated => "prnu_cal",
            Self::AbstainInsufficientFrames => "prnu_frames",
            Self::AbstainInsufficientSensorSignal => "prnu_nosig",
            Self::AbstainHeavyCompression => "prnu_jpeg",
        }
    }
}

/// Enrollment-verified `8x8`-whitened camera PRNU fingerprint on a centered
/// power-of-two crop (`128x128` or `256x256`).
#[derive(Clone, Debug, PartialEq)]
pub struct PrnuFingerprint {
    /// Square crop side length (`128` or `256`).
    pub crop_side: usize,
    /// Whitened MLE PRNU estimate `K_hat` (`crop_side * crop_side` when calibrated).
    pub k_hat: Vec<f32>,
    /// Split-half even/odd enrollment self-PCE.
    pub self_pce: f64,
    /// Calibration status from the mandatory split-half self-PCE gate.
    pub status: PrnuCalibrationStatus,
}

/// Per-frame PRNU sensor verification verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrnuVerdict {
    /// Probe PCE met or exceeded the configured sensor threshold.
    MatchedSensor,
    /// Probe PCE fell below threshold, consistent with virtual or foreign camera injection.
    MismatchVirtualOrForeign,
    /// Supplied fingerprint is uncalibrated or incompatible with probe frame geometry.
    AbstainUncalibrated,
    /// Probe frame is too dark, saturated, or heavily MJPEG-quantized (`> 65%` zero-AC blocks).
    AbstainLowTextureOrHeavyJpeg,
}

impl PrnuVerdict {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::MatchedSensor => "prnu_ok",
            Self::MismatchVirtualOrForeign => "prnu_foreign",
            Self::AbstainUncalibrated => "prnu_uncal",
            Self::AbstainLowTextureOrHeavyJpeg => "prnu_abstain",
        }
    }
}

/// Output of [`probe_prnu_pce`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrnuProbeResult {
    /// Zero-shift 2D FFT PCE (`None` when abstained).
    pub pce: Option<f64>,
    /// Fraction of `8x8` blocks with sample variance `< 1.0`.
    pub flat_block_zero_ac_frac: f64,
    /// Sensor verification verdict.
    pub verdict: PrnuVerdict,
}

/// Multi-scale (`S0 / S1 / S2`) face-vs-background flat-block noise log-ratio discrepancy.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MultiScaleNlfDiscrepancy {
    /// Per-scale absolute log-ratio `|ln(sigma_face / sigma_bg)|` at `1x`, `1/2x`, `1/4x`.
    pub scale_log_ratios: [Option<f64>; 3],
    /// Maximum log-ratio discrepancy across all valid scales.
    pub max_log_ratio: f64,
    /// Frame fraction of `8x8` blocks with sample variance `< 1.0`.
    pub flat_block_zero_ac_frac: f64,
}

#[derive(Clone, Copy, Debug)]
struct Rect {
    x0: usize,
    y0: usize,
    w: usize,
    h: usize,
}

#[derive(Clone, Copy, Debug)]
struct PwmBranchEval {
    peak_bin: usize,
    peak_cycles_per_row: f64,
    face_peak_snr: f64,
    bg_peak_snr: f64,
    diff_face_over_bg: f64,
    cross_coherence_sq: f64,
    cross_phase_abs_rad: f64,
    used_single_frame_branch: bool,
    verdict: PwmVerdict,
}

#[inline]
fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[inline]
fn abs_sinc(x: f64) -> f64 {
    if x.abs() < 1e-12 {
        1.0
    } else {
        let px = PI * x;
        px.sin().abs() / px.abs()
    }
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

fn fft_plan_f64_forward(n: usize) -> Arc<dyn Fft<f64>> {
    static PLAN_128: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    static PLAN_256: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    static PLAN_512: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    static PLAN_1024: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    match n {
        128 => Arc::clone(PLAN_128.get_or_init(|| FftPlanner::<f64>::new().plan_fft_forward(128))),
        256 => Arc::clone(PLAN_256.get_or_init(|| FftPlanner::<f64>::new().plan_fft_forward(256))),
        512 => Arc::clone(PLAN_512.get_or_init(|| FftPlanner::<f64>::new().plan_fft_forward(512))),
        1024 => {
            Arc::clone(PLAN_1024.get_or_init(|| FftPlanner::<f64>::new().plan_fft_forward(1024)))
        }
        _ => FftPlanner::<f64>::new().plan_fft_forward(n),
    }
}

fn fft_plan_f64_inverse(n: usize) -> Arc<dyn Fft<f64>> {
    static IPLAN_128: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    static IPLAN_256: OnceLock<Arc<dyn Fft<f64>>> = OnceLock::new();
    match n {
        128 => Arc::clone(IPLAN_128.get_or_init(|| FftPlanner::<f64>::new().plan_fft_inverse(128))),
        256 => Arc::clone(IPLAN_256.get_or_init(|| FftPlanner::<f64>::new().plan_fft_inverse(256))),
        _ => FftPlanner::<f64>::new().plan_fft_inverse(n),
    }
}

#[inline]
fn pwm_abstain(exposure_ticks_100us: u32, bg_col_frac: f64) -> PwmExposureResult {
    PwmExposureResult {
        exposure_ticks_100us,
        peak_bin: 0,
        peak_cycles_per_row: 0.0,
        face_peak_snr: 0.0,
        bg_peak_snr: 0.0,
        diff_face_over_bg: 0.0,
        cross_coherence_sq: 0.0,
        cross_phase_abs_rad: 0.0,
        bg_col_frac,
        used_single_frame_branch: false,
        verdict: PwmVerdict::AbstainInsufficientBackgroundOrSnr,
    }
}

/// Selects the optimal coprime V4L2 `100 us` exposure pair on
/// `[min_ticks.max(4), max_ticks.min(20)]` with grid `step_ticks` maximizing
/// worst-case `|sinc|` across `120..=4500 Hz` (step `20 Hz`).
#[must_use]
pub fn select_coprime_exposure_pair(
    min_ticks: u32,
    max_ticks: u32,
    step_ticks: u32,
) -> Option<(u32, u32)> {
    if step_ticks == 0 || min_ticks > max_ticks {
        return None;
    }
    let min_u = u64::from(min_ticks);
    let max_u = u64::from(max_ticks).min(PWM_MAX_EXPOSURE_TICKS_100US);
    let step_u = u64::from(step_ticks);
    let floor_u = min_u.max(u64::from(PWM_MIN_EXPOSURE_TICKS_100US));
    if floor_u > max_u {
        return None;
    }

    let offset = floor_u - min_u;
    let steps = offset.div_ceil(step_u);
    let t_lo = min_u.checked_add(steps.checked_mul(step_u)?)?;
    if t_lo >= max_u {
        return None;
    }

    let mut ticks = Vec::new();
    let mut t = t_lo;
    while t <= max_u {
        ticks.push(t);
        match t.checked_add(step_u) {
            Some(next) => t = next,
            None => break,
        }
    }
    if ticks.len() < 2 {
        return None;
    }

    let mut best: Option<(f64, u64, u64)> = None;
    for i in 0..ticks.len() {
        let t1 = ticks[i];
        let t1_sec = (t1 as f64) * 1e-4;
        for &t2 in &ticks[(i + 1)..] {
            if 2 * t2 > 5 * t1 || gcd_u64(t1, t2) != 1 {
                continue;
            }
            let t2_sec = (t2 as f64) * 1e-4;
            let mut wc = f64::INFINITY;
            let mut f_hz = PWM_GRID_FREQ_MIN_HZ;
            while f_hz <= PWM_GRID_FREQ_MAX_HZ {
                let ff = f64::from(f_hz);
                let resp = abs_sinc(ff * t1_sec).max(abs_sinc(ff * t2_sec));
                if resp < wc {
                    wc = resp;
                }
                f_hz += PWM_GRID_FREQ_STEP_HZ;
            }
            let better = match best {
                None => true,
                Some((best_wc, best_t1, best_t2)) => {
                    wc > best_wc + 1e-12
                        || ((wc - best_wc).abs() <= 1e-12 && (t2, t1) < (best_t2, best_t1))
                }
            };
            if better {
                best = Some((wc, t1, t2));
            }
        }
    }

    best.and_then(|(_, t1, t2)| Some((u32::try_from(t1).ok()?, u32::try_from(t2).ok()?)))
}

fn linear_detrend(vals: &[f64], u_coords: &[f64], s2: f64) -> Vec<f64> {
    let n = vals.len();
    if n == 0 {
        return Vec::new();
    }
    let mean = vals.iter().sum::<f64>() / (n as f64);
    let slope = if s2 > 1e-12 {
        vals.iter()
            .zip(u_coords.iter())
            .map(|(&v, &u)| v * u)
            .sum::<f64>()
            / s2
    } else {
        0.0
    };
    vals.iter()
        .zip(u_coords.iter())
        .map(|(&v, &u)| v - (mean + slope * u))
        .collect()
}

fn cubic_detrend(vals: &[f64], u_coords: &[f64], s0: f64, s2: f64, s4: f64, s6: f64) -> Vec<f64> {
    let n = vals.len();
    if n < 4 {
        return linear_detrend(vals, u_coords, s2);
    }
    let mut b0 = 0.0_f64;
    let mut b1 = 0.0_f64;
    let mut b2 = 0.0_f64;
    let mut b3 = 0.0_f64;
    for (&v, &u) in vals.iter().zip(u_coords.iter()) {
        let u2 = u * u;
        b0 += v;
        b1 += v * u;
        b2 += v * u2;
        b3 += v * u2 * u;
    }

    // Symmetric grid u in [-1, 1] decouples even (c0, c2) and odd (c1, c3) normal equations.
    let det_e = s0 * s4 - s2 * s2;
    let (c0, c2) = if det_e.abs() > 1e-12 {
        ((s4 * b0 - s2 * b2) / det_e, (s0 * b2 - s2 * b0) / det_e)
    } else {
        (b0 / s0.max(1.0), 0.0)
    };

    let det_o = s2 * s6 - s4 * s4;
    let (c1, c3) = if det_o.abs() > 1e-12 {
        ((s6 * b1 - s4 * b3) / det_o, (s2 * b3 - s4 * b1) / det_o)
    } else if s2 > 1e-12 {
        (b1 / s2, 0.0)
    } else {
        (0.0, 0.0)
    };

    vals.iter()
        .zip(u_coords.iter())
        .map(|(&v, &u)| {
            let u2 = u * u;
            v - (c0 + c1 * u + c2 * u2 + c3 * u2 * u)
        })
        .collect()
}

fn compute_log_shoulder_snr(log_s: &[f64], k: usize, half_n: usize, scratch: &mut Vec<f64>) -> f64 {
    let left_med = if k >= 4 {
        let lo = k.saturating_sub(9).max(1);
        let hi = k - 3;
        if lo <= hi {
            scratch.clear();
            scratch.extend_from_slice(&log_s[lo..=hi]);
            median_f64(scratch)
        } else {
            None
        }
    } else {
        None
    };

    let right_med = if k + 3 <= half_n {
        let lo = k + 3;
        let hi = (k + 9).min(half_n);
        scratch.clear();
        scratch.extend_from_slice(&log_s[lo..=hi]);
        median_f64(scratch)
    } else {
        None
    };

    let floor_log = match (left_med, right_med) {
        (Some(l), Some(r)) => 0.5 * (l + r),
        (None, Some(r)) => r,
        (Some(l), None) => l,
        (None, None) => log_s[k],
    };

    (log_s[k] - floor_log).min(PWM_LOG_RATIO_CAP).exp()
}

fn eval_pwm_branch(
    face_series: &[Vec<f64>],
    bg_series: &[Vec<f64>],
    hann: &[f64],
    n_fft: usize,
    k_min: usize,
    used_single_frame_branch: bool,
) -> PwmBranchEval {
    let half_n = n_fft / 2;
    let k_max = half_n.saturating_sub(2);
    let count = face_series.len().min(bg_series.len());
    if count == 0 || k_min > k_max {
        return PwmBranchEval {
            peak_bin: 0,
            peak_cycles_per_row: 0.0,
            face_peak_snr: 0.0,
            bg_peak_snr: 0.0,
            diff_face_over_bg: 0.0,
            cross_coherence_sq: 0.0,
            cross_phase_abs_rad: 0.0,
            used_single_frame_branch,
            verdict: PwmVerdict::AbstainNoSignal,
        };
    }

    let fft = fft_plan_f64_forward(n_fft);
    let mut fft_scratch = vec![Complex::new(0.0_f64, 0.0_f64); fft.get_inplace_scratch_len()];
    let mut f_buf = vec![Complex::new(0.0_f64, 0.0_f64); n_fft];
    let mut b_buf = vec![Complex::new(0.0_f64, 0.0_f64); n_fft];

    let spec_len = half_n + 1;
    let mut s_ff = vec![0.0_f64; spec_len];
    let mut s_bb = vec![0.0_f64; spec_len];
    let mut s_fb = vec![Complex::new(0.0_f64, 0.0_f64); spec_len];

    let l_rows = hann.len();
    for idx in 0..count {
        let f_in = &face_series[idx];
        let b_in = &bg_series[idx];
        for r in 0..l_rows {
            let w = hann[r];
            f_buf[r] = Complex::new(f_in[r] * w, 0.0);
            b_buf[r] = Complex::new(b_in[r] * w, 0.0);
        }
        for r in l_rows..n_fft {
            f_buf[r] = Complex::new(0.0, 0.0);
            b_buf[r] = Complex::new(0.0, 0.0);
        }
        fft.process_with_scratch(&mut f_buf, &mut fft_scratch);
        fft.process_with_scratch(&mut b_buf, &mut fft_scratch);

        for k in 0..spec_len {
            let fk = f_buf[k];
            let bk = b_buf[k];
            s_ff[k] += fk.norm_sqr();
            s_bb[k] += bk.norm_sqr();
            s_fb[k] += fk * bk.conj();
        }
    }

    let inv_cnt = 1.0 / (count as f64);
    let mut log_ff = vec![0.0_f64; spec_len];
    let mut log_bb = vec![0.0_f64; spec_len];
    for k in 0..spec_len {
        s_ff[k] *= inv_cnt;
        s_bb[k] *= inv_cnt;
        s_fb[k] *= inv_cnt;
        log_ff[k] = s_ff[k].max(PWM_LOG_EPS).ln();
        log_bb[k] = s_bb[k].max(PWM_LOG_EPS).ln();
    }

    let mut shoulder_scratch = Vec::with_capacity(8);
    let mut best_k = k_min;
    let mut best_z_face = f64::NEG_INFINITY;
    for k in k_min..=k_max {
        let z_f = compute_log_shoulder_snr(&log_ff, k, half_n, &mut shoulder_scratch);
        if z_f.is_finite() && z_f > best_z_face {
            best_z_face = z_f;
            best_k = k;
        }
    }
    if !best_z_face.is_finite() {
        best_z_face = 0.0;
    }

    let z_bg = compute_log_shoulder_snr(&log_bb, best_k, half_n, &mut shoulder_scratch);
    let z_bg = if z_bg.is_finite() { z_bg } else { 0.0 };
    let diff = best_z_face / z_bg.max(1.0);
    let coh_sq =
        (s_fb[best_k].norm_sqr() / (s_ff[best_k] * s_bb[best_k] + PWM_LOG_EPS)).clamp(0.0, 1.0);
    let phase_abs = s_fb[best_k].arg().abs();

    let ac_lamp_rejected = (z_bg >= PWM_AC_BG_SNR_MIN
        && coh_sq > PWM_AC_COH_SQ_MIN
        && phase_abs < PWM_AC_PHASE_ABS_MAX_RAD)
        || (best_z_face >= PWM_FACE_SNR_SPOOF_MIN && diff < PWM_DIFF_SPOOF_MIN);

    let verdict = if ac_lamp_rejected {
        PwmVerdict::AbstainAcLampRejected
    } else if best_z_face >= PWM_FACE_SNR_SPOOF_MIN && diff >= PWM_DIFF_SPOOF_MIN {
        PwmVerdict::DetectedSpoof
    } else {
        PwmVerdict::AbstainNoSignal
    };

    PwmBranchEval {
        peak_bin: best_k,
        peak_cycles_per_row: (best_k as f64) / (n_fft as f64),
        face_peak_snr: best_z_face,
        bg_peak_snr: z_bg,
        diff_face_over_bg: diff,
        cross_coherence_sq: coh_sq,
        cross_phase_abs_rad: phase_abs,
        used_single_frame_branch,
        verdict,
    }
}

#[inline]
fn pwm_verdict_rank(v: PwmVerdict) -> u8 {
    match v {
        PwmVerdict::DetectedSpoof => 2,
        PwmVerdict::AbstainAcLampRejected => 1,
        PwmVerdict::AbstainNoSignal | PwmVerdict::AbstainInsufficientBackgroundOrSnr => 0,
    }
}

/// Analyzes `N >= 5` consecutive full-resolution luma frames at one short
/// exposure using hybrid temporal-diff (Branch A) and single-frame
/// cubic-detrended (Branch B) log-shoulder 1D FFT PSD plus AC-lamp coherence
/// rejection.
#[must_use]
pub fn analyze_pwm_burst_luma(
    frames_luma: &[&[u8]],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
    exposure_ticks_100us: u32,
) -> PwmExposureResult {
    let n_frames = frames_luma.len();
    if n_frames < PWM_MIN_BURST_FRAMES || width < 32 || height < (PWM_MIN_SCANLINES as u32) {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    }
    let Some(w) = usize::try_from(width).ok() else {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    };
    let Some(h) = usize::try_from(height).ok() else {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    };
    let Some(frame_len) = w.checked_mul(h) else {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    };
    if frames_luma.iter().any(|f| f.len() < frame_len) || !bbox.iter().all(|v| v.is_finite()) {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    }

    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    if bx1 <= bx0 || by1 <= by0 {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    }
    let bw = bx1 - bx0;
    let y0 = by0.floor().clamp(0.0, hf) as usize;
    let y1 = by1.ceil().clamp(0.0, hf) as usize;
    let l_rows = y1.saturating_sub(y0);
    if l_rows < PWM_MIN_SCANLINES {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    }

    let xf0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let xf1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    if xf1.saturating_sub(xf0) < PWM_MIN_FACE_COLS {
        return pwm_abstain(exposure_ticks_100us, 0.0);
    }

    let bx0_i = bx0.floor().clamp(0.0, wf) as usize;
    let bx1_i = bx1.ceil().clamp(0.0, wf) as usize;
    let mx = (0.08 * bw).ceil() as usize;
    let bg_left_end = bx0_i.saturating_sub(mx);
    let bg_right_start = bx1_i.saturating_add(mx).min(w);
    let min_bg_cols = 16usize.max((0.15 * wf).ceil() as usize);

    let mut face_rows = vec![vec![0.0_f64; l_rows]; n_frames];
    let mut bg_rows = vec![vec![0.0_f64; l_rows]; n_frames];
    let mut total_face_sum = 0.0_f64;
    let mut total_face_px = 0usize;
    let mut total_valid_bg_cols = 0usize;
    let mut bg_support_ok = true;
    let mut face_support_ok = true;

    for (t, frame) in frames_luma.iter().enumerate() {
        let mut valid_bg_rows = 0usize;
        let mut valid_face_rows = 0usize;
        for r in 0..l_rows {
            let row_off = (y0 + r) * w;

            let mut f_sum = 0.0_f64;
            let mut f_cnt = 0usize;
            let mut f_raw_sum = 0.0_f64;
            for x in xf0..xf1 {
                let px = frame[row_off + x];
                let pf = f64::from(px);
                f_raw_sum += pf;
                if px < PWM_SAT_U8_MIN {
                    f_sum += pf;
                    f_cnt += 1;
                }
            }
            if f_cnt > 0 {
                valid_face_rows += 1;
                total_face_sum += f_sum;
                total_face_px += f_cnt;
                face_rows[t][r] = f_sum / (f_cnt as f64);
            } else {
                face_rows[t][r] = f_raw_sum / ((xf1 - xf0) as f64);
            }

            let mut b_sum = 0.0_f64;
            let mut b_cnt = 0usize;
            let mut b_raw_sum = 0.0_f64;
            let mut b_raw_cnt = 0usize;
            for x in 0..bg_left_end {
                let px = frame[row_off + x];
                let pf = f64::from(px);
                b_raw_sum += pf;
                b_raw_cnt += 1;
                if px < PWM_SAT_U8_MIN {
                    b_sum += pf;
                    b_cnt += 1;
                }
            }
            for x in bg_right_start..w {
                let px = frame[row_off + x];
                let pf = f64::from(px);
                b_raw_sum += pf;
                b_raw_cnt += 1;
                if px < PWM_SAT_U8_MIN {
                    b_sum += pf;
                    b_cnt += 1;
                }
            }
            total_valid_bg_cols += b_cnt;
            if b_cnt >= min_bg_cols {
                valid_bg_rows += 1;
            }
            if b_cnt > 0 {
                bg_rows[t][r] = b_sum / (b_cnt as f64);
            } else if b_raw_cnt > 0 {
                bg_rows[t][r] = b_raw_sum / (b_raw_cnt as f64);
            }
        }
        if valid_bg_rows * 10 < l_rows * 9 {
            bg_support_ok = false;
        }
        if valid_face_rows * 10 < l_rows * 9 {
            face_support_ok = false;
        }
    }

    let bg_col_frac = (total_valid_bg_cols as f64) / ((n_frames * l_rows * w) as f64);
    if !bg_support_ok || !face_support_ok || total_face_px == 0 {
        return pwm_abstain(exposure_ticks_100us, bg_col_frac);
    }
    let mean_face_luma = total_face_sum / (total_face_px as f64);
    if !mean_face_luma.is_finite() || mean_face_luma < PWM_MIN_MEAN_FACE_LUMA {
        return pwm_abstain(exposure_ticks_100us, bg_col_frac);
    }

    // Precompute normalized vertical coordinates u in [-1, 1], polynomial moments, and 1D Hann window.
    let denom_l = (l_rows - 1) as f64;
    let mut u_coords = Vec::with_capacity(l_rows);
    let mut hann = Vec::with_capacity(l_rows);
    let mut s2 = 0.0_f64;
    let mut s4 = 0.0_f64;
    let mut s6 = 0.0_f64;
    for r in 0..l_rows {
        let frac = (r as f64) / denom_l;
        let u = 2.0 * frac - 1.0;
        let u2 = u * u;
        u_coords.push(u);
        s2 += u2;
        s4 += u2 * u2;
        s6 += u2 * u2 * u2;
        hann.push(0.5 - 0.5 * (2.0 * PI * frac).cos());
    }
    let s0 = l_rows as f64;

    let n_fft = l_rows.next_power_of_two().max(256);
    let k_min_a = 2usize.max(((1.25 * (n_fft as f64)) / s0).ceil() as usize);
    let k_min_b = 6usize.max(((4.0 * (n_fft as f64)) / s0).ceil() as usize);

    // Branch A: adjacent temporal differences (linearly detrended).
    let m_pairs = n_frames - 1;
    let mut diff_face = Vec::with_capacity(m_pairs);
    let mut diff_bg = Vec::with_capacity(m_pairs);
    let mut tmp_f = vec![0.0_f64; l_rows];
    let mut tmp_b = vec![0.0_f64; l_rows];
    for j in 0..m_pairs {
        for r in 0..l_rows {
            tmp_f[r] = face_rows[j + 1][r] - face_rows[j][r];
            tmp_b[r] = bg_rows[j + 1][r] - bg_rows[j][r];
        }
        diff_face.push(linear_detrend(&tmp_f, &u_coords, s2));
        diff_bg.push(linear_detrend(&tmp_b, &u_coords, s2));
    }
    let branch_a = eval_pwm_branch(&diff_face, &diff_bg, &hann, n_fft, k_min_a, false);

    // Branch B: single-frame cubic-detrended envelopes (defeats 0 ppm 30 fps phase lock).
    let mut cubic_face = Vec::with_capacity(n_frames);
    let mut cubic_bg = Vec::with_capacity(n_frames);
    for t in 0..n_frames {
        cubic_face.push(cubic_detrend(&face_rows[t], &u_coords, s0, s2, s4, s6));
        cubic_bg.push(cubic_detrend(&bg_rows[t], &u_coords, s0, s2, s4, s6));
    }
    let branch_b = eval_pwm_branch(&cubic_face, &cubic_bg, &hann, n_fft, k_min_b, true);

    let rank_a = pwm_verdict_rank(branch_a.verdict);
    let rank_b = pwm_verdict_rank(branch_b.verdict);
    let winner = if rank_a > rank_b {
        branch_a
    } else if rank_b > rank_a {
        branch_b
    } else if branch_a.verdict == PwmVerdict::AbstainAcLampRejected {
        if branch_b.bg_peak_snr > branch_a.bg_peak_snr
            || ((branch_b.bg_peak_snr - branch_a.bg_peak_snr).abs() <= 1e-12
                && branch_b.face_peak_snr > branch_a.face_peak_snr)
        {
            branch_b
        } else {
            branch_a
        }
    } else if branch_b.diff_face_over_bg > branch_a.diff_face_over_bg
        || ((branch_b.diff_face_over_bg - branch_a.diff_face_over_bg).abs() <= 1e-12
            && branch_b.face_peak_snr > branch_a.face_peak_snr)
    {
        branch_b
    } else {
        branch_a
    };

    PwmExposureResult {
        exposure_ticks_100us,
        peak_bin: winner.peak_bin,
        peak_cycles_per_row: winner.peak_cycles_per_row,
        face_peak_snr: winner.face_peak_snr,
        bg_peak_snr: winner.bg_peak_snr,
        diff_face_over_bg: winner.diff_face_over_bg,
        cross_coherence_sq: winner.cross_coherence_sq,
        cross_phase_abs_rad: winner.cross_phase_abs_rad,
        bg_col_frac,
        used_single_frame_branch: winner.used_single_frame_branch,
        verdict: winner.verdict,
    }
}

/// Combines one or two coprime short-exposure PWM burst results into a strictly
/// one-sided [`CoprimePwmReport`] (`DetectedSpoof` iff either exposure detected
/// spoof; `AbstainNoSignal` carries zero bona-fide credit).
#[must_use]
pub fn combine_coprime_pwm(
    exp_a: PwmExposureResult,
    exp_b: Option<PwmExposureResult>,
) -> CoprimePwmReport {
    let combined_verdict = match exp_b {
        None => exp_a.verdict,
        Some(b) => {
            if exp_a.verdict == PwmVerdict::DetectedSpoof || b.verdict == PwmVerdict::DetectedSpoof
            {
                PwmVerdict::DetectedSpoof
            } else if exp_a.verdict == PwmVerdict::AbstainAcLampRejected
                || b.verdict == PwmVerdict::AbstainAcLampRejected
            {
                PwmVerdict::AbstainAcLampRejected
            } else if exp_a.verdict == PwmVerdict::AbstainNoSignal
                || b.verdict == PwmVerdict::AbstainNoSignal
            {
                PwmVerdict::AbstainNoSignal
            } else {
                PwmVerdict::AbstainInsufficientBackgroundOrSnr
            }
        }
    };

    CoprimePwmReport {
        exp_a,
        exp_b,
        combined_verdict,
    }
}

fn select_prnu_crop_side(width: usize, height: usize) -> Option<usize> {
    let m = width.min(height);
    if m >= PRNU_MAX_CROP_SIDE {
        Some(PRNU_MAX_CROP_SIDE)
    } else if m >= PRNU_MIN_CROP_SIDE {
        Some(PRNU_MIN_CROP_SIDE)
    } else {
        None
    }
}

fn extract_centered_crop_f64(
    frame: &[u8],
    w: usize,
    h: usize,
    side: usize,
    whiten_16x16: bool,
) -> Vec<f64> {
    let align_mask = if whiten_16x16 && w.saturating_sub(side) >= 16 && h.saturating_sub(side) >= 16
    {
        !15usize
    } else {
        !7usize
    };
    let x0 = ((w - side) / 2) & align_mask;
    let y0 = ((h - side) / 2) & align_mask;
    let mut out = Vec::with_capacity(side * side);
    for y in 0..side {
        let row = (y0 + y) * w + x0;
        for x in 0..side {
            out.push(f64::from(frame[row + x]));
        }
    }
    out
}

fn flat_block_zero_ac_fraction_u8(frame: &[u8], w: usize, h: usize) -> f64 {
    let bx_cnt = w / 8;
    let by_cnt = h / 8;
    let total = bx_cnt * by_cnt;
    if total == 0 {
        return 1.0;
    }
    let mut zero_ac = 0usize;
    for by in 0..by_cnt {
        let y0 = by * 8;
        for bx in 0..bx_cnt {
            let x0 = bx * 8;
            let mut sum = 0.0_f64;
            for ly in 0..8 {
                let row = (y0 + ly) * w + x0;
                for lx in 0..8 {
                    sum += f64::from(frame[row + lx]);
                }
            }
            let mean = sum / 64.0;
            let mut sq = 0.0_f64;
            for ly in 0..8 {
                let row = (y0 + ly) * w + x0;
                for lx in 0..8 {
                    let d = f64::from(frame[row + lx]) - mean;
                    sq += d * d;
                }
            }
            let sample_var = sq / 63.0;
            if sample_var < PRNU_ZERO_AC_VAR_MAX {
                zero_ac += 1;
            }
        }
    }
    (zero_ac as f64) / (total as f64)
}

fn flat_block_zero_ac_fraction_crop(crop: &[f64], side: usize) -> f64 {
    let b_cnt = side / 8;
    let total = b_cnt * b_cnt;
    if total == 0 {
        return 1.0;
    }
    let mut zero_ac = 0usize;
    for by in 0..b_cnt {
        let y0 = by * 8;
        for bx in 0..b_cnt {
            let x0 = bx * 8;
            let mut sum = 0.0_f64;
            for ly in 0..8 {
                let row = (y0 + ly) * side + x0;
                for lx in 0..8 {
                    sum += crop[row + lx];
                }
            }
            let mean = sum / 64.0;
            let mut sq = 0.0_f64;
            for ly in 0..8 {
                let row = (y0 + ly) * side + x0;
                for lx in 0..8 {
                    let d = crop[row + lx] - mean;
                    sq += d * d;
                }
            }
            let sample_var = sq / 63.0;
            if sample_var < PRNU_ZERO_AC_VAR_MAX {
                zero_ac += 1;
            }
        }
    }
    (zero_ac as f64) / (total as f64)
}

fn box3x3_separable(img: &[f64], side: usize) -> Vec<f64> {
    let n = side * side;
    let mut horiz = vec![0.0_f64; n];
    for y in 0..side {
        let row = y * side;
        for x in 0..side {
            let xl = x.saturating_sub(1);
            let xr = (x + 1).min(side - 1);
            horiz[row + x] = (img[row + xl] + img[row + x] + img[row + xr]) / 3.0;
        }
    }
    let mut out = vec![0.0_f64; n];
    for y in 0..side {
        let yu = y.saturating_sub(1) * side;
        let ym = y * side;
        let yd = (y + 1).min(side - 1) * side;
        for x in 0..side {
            out[ym + x] = (horiz[yu + x] + horiz[ym + x] + horiz[yd + x]) / 3.0;
        }
    }
    out
}

fn wiener_residual_3x3(img: &[f64], side: usize) -> Vec<f64> {
    let mu = box3x3_separable(img, side);
    let sq: Vec<f64> = img.iter().map(|&v| v * v).collect();
    let mu2 = box3x3_separable(&sq, side);

    let mut w = Vec::with_capacity(img.len());
    for i in 0..img.len() {
        let var = (mu2[i] - mu[i] * mu[i] - PRNU_WIENER_SIGMA0_SQ).max(0.0);
        let gain = PRNU_WIENER_SIGMA0_SQ / (var + PRNU_WIENER_SIGMA0_SQ);
        w.push(gain * (img[i] - mu[i]));
    }
    w
}

fn whiten_periodic_grid(buf: &mut [f64], side: usize, period: usize) {
    let bins = period * period;
    let mut sums = vec![0.0_f64; bins];
    let mut cnts = vec![0usize; bins];
    for y in 0..side {
        let ry = (y % period) * period;
        let row = y * side;
        for x in 0..side {
            let b = ry + (x % period);
            sums[b] += buf[row + x];
            cnts[b] += 1;
        }
    }
    for b in 0..bins {
        if cnts[b] > 0 {
            sums[b] /= cnts[b] as f64;
        }
    }
    for y in 0..side {
        let ry = (y % period) * period;
        let row = y * side;
        for x in 0..side {
            buf[row + x] -= sums[ry + (x % period)];
        }
    }
}

fn whiten_prnu_residual(buf: &mut [f64], side: usize, whiten_16x16: bool) {
    let sf = side as f64;
    // 1. Subtract column means.
    for x in 0..side {
        let mut sum = 0.0_f64;
        for y in 0..side {
            sum += buf[y * side + x];
        }
        let mean = sum / sf;
        for y in 0..side {
            buf[y * side + x] -= mean;
        }
    }
    // 2. Subtract row means.
    for y in 0..side {
        let row = y * side;
        let mean = buf[row..(row + side)].iter().sum::<f64>() / sf;
        for cell in &mut buf[row..(row + side)] {
            *cell -= mean;
        }
    }
    // 3. Subtract exact 8x8 JPEG block-phase means.
    whiten_periodic_grid(buf, side, 8);
    // 4. Optionally subtract 16x16 4:2:0 MCU block-phase means.
    if whiten_16x16 {
        whiten_periodic_grid(buf, side, 16);
    }
}

fn fft2d_inplace(
    buf: &mut [Complex<f64>],
    side: usize,
    plan: &Arc<dyn Fft<f64>>,
    scratch: &mut [Complex<f64>],
    col: &mut [Complex<f64>],
) {
    for y in 0..side {
        let row = y * side;
        plan.process_with_scratch(&mut buf[row..(row + side)], scratch);
    }
    for x in 0..side {
        for y in 0..side {
            col[y] = buf[y * side + x];
        }
        plan.process_with_scratch(col, scratch);
        for y in 0..side {
            buf[y * side + x] = col[y];
        }
    }
}

fn compute_pce_2d(w: &[f64], p: &[f64], side: usize) -> f64 {
    let n = side * side;
    if w.len() != n || p.len() != n || side <= 2 * PRNU_PCE_EXCL_HALF + 1 {
        return 0.0;
    }

    // Explicitly zero-mean BOTH W and P = I * K_hat to prevent DC leakage into C(0, 0).
    let mean_w = w.iter().sum::<f64>() / (n as f64);
    let mean_p = p.iter().sum::<f64>() / (n as f64);
    let mut fw = Vec::with_capacity(n);
    let mut fp = Vec::with_capacity(n);
    let mut energy_w = 0.0_f64;
    let mut energy_p = 0.0_f64;
    for i in 0..n {
        let dw = w[i] - mean_w;
        let dp = p[i] - mean_p;
        energy_w += dw * dw;
        energy_p += dp * dp;
        fw.push(Complex::new(dw, 0.0));
        fp.push(Complex::new(dp, 0.0));
    }
    if energy_w <= 1e-18 || energy_p <= 1e-18 || !energy_w.is_finite() || !energy_p.is_finite() {
        return 0.0;
    }

    let fwd = fft_plan_f64_forward(side);
    let inv = fft_plan_f64_inverse(side);
    let scratch_len = fwd
        .get_inplace_scratch_len()
        .max(inv.get_inplace_scratch_len());
    let mut scratch = vec![Complex::new(0.0_f64, 0.0_f64); scratch_len];
    let mut col = vec![Complex::new(0.0_f64, 0.0_f64); side];

    fft2d_inplace(&mut fw, side, &fwd, &mut scratch, &mut col);
    fft2d_inplace(&mut fp, side, &fwd, &mut scratch, &mut col);

    for i in 0..n {
        fw[i] *= fp[i].conj();
    }
    fft2d_inplace(&mut fw, side, &inv, &mut scratch, &mut col);

    let inv_n = 1.0 / (n as f64);
    let c0 = fw[0].re * inv_n;
    if !c0.is_finite() || c0 == 0.0 {
        return 0.0;
    }

    let mut sum_sq_out = 0.0_f64;
    let mut out_cnt = 0usize;
    for dy in 0..side {
        let cy = dy.min(side - dy);
        let row = dy * side;
        for dx in 0..side {
            let cx = dx.min(side - dx);
            if cy <= PRNU_PCE_EXCL_HALF && cx <= PRNU_PCE_EXCL_HALF {
                continue;
            }
            let val = fw[row + dx].re * inv_n;
            sum_sq_out += val * val;
            out_cnt += 1;
        }
    }
    if out_cnt == 0 {
        return 0.0;
    }
    let noise_energy = sum_sq_out / (out_cnt as f64);
    let pce = c0.signum() * (c0 * c0) / (noise_energy + 1e-18);
    if pce.is_finite() {
        pce
    } else {
        0.0
    }
}

/// Fits an `8x8`-whitened PRNU fingerprint from `>= 20` enrollment luma frames
/// and enforces the mandatory split-half `self_pce >= 80.0` self-calibration gate.
///
/// **Scene-diversity precondition:** Enrollment frames must either be smooth
/// flat-field captures or span diverse scenes across the burst so static scene
/// texture cancels out between even and odd split halves. Static textured bursts
/// with high even/odd `4x4`-block spatial correlation abstain as
/// [`PrnuCalibrationStatus::AbstainInsufficientSensorSignal`] rather than
/// memorizing scene content as a sensor fingerprint.
#[must_use]
pub fn fit_prnu_fingerprint(
    frames_luma: &[&[u8]],
    width: u32,
    height: u32,
    whiten_16x16: bool,
) -> Option<PrnuFingerprint> {
    const PRNU_STATIC_SCENE_BLOCK: usize = 4;
    const PRNU_STATIC_SCENE_MIN_STD: f64 = 4.0;
    const PRNU_STATIC_SCENE_MAX_CORR: f64 = 0.85;

    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let crop_side = select_prnu_crop_side(w, h)?;
    let frame_len = w.checked_mul(h)?;
    if frames_luma.iter().any(|f| f.len() < frame_len) {
        return None;
    }

    if frames_luma.len() < PRNU_MIN_ENROLL_FRAMES {
        return Some(PrnuFingerprint {
            crop_side,
            k_hat: Vec::new(),
            self_pce: 0.0,
            status: PrnuCalibrationStatus::AbstainInsufficientFrames,
        });
    }

    let n_px = crop_side * crop_side;
    let mut num_all = vec![0.0_f64; n_px];
    let mut den_all = vec![0.0_f64; n_px];
    let mut num_even = vec![0.0_f64; n_px];
    let mut den_even = vec![0.0_f64; n_px];
    let mut i_even_sum = vec![0.0_f64; n_px];
    let mut even_count = 0usize;
    let mut w_odd_sum = vec![0.0_f64; n_px];
    let mut i_odd_sum = vec![0.0_f64; n_px];
    let mut odd_count = 0usize;
    let mut zero_ac_fracs = Vec::with_capacity(frames_luma.len());

    for (idx, frame) in frames_luma.iter().enumerate() {
        let crop = extract_centered_crop_f64(frame, w, h, crop_side, whiten_16x16);
        zero_ac_fracs.push(flat_block_zero_ac_fraction_crop(&crop, crop_side));

        let mut resid = wiener_residual_3x3(&crop, crop_side);
        whiten_prnu_residual(&mut resid, crop_side, whiten_16x16);

        let is_even = (idx & 1) == 0;
        if is_even {
            even_count += 1;
            for p in 0..n_px {
                let ip = crop[p];
                let wp = resid[p];
                let wi = wp * ip;
                let ii = ip * ip;
                num_all[p] += wi;
                den_all[p] += ii;
                num_even[p] += wi;
                den_even[p] += ii;
                i_even_sum[p] += ip;
            }
        } else {
            odd_count += 1;
            for p in 0..n_px {
                let ip = crop[p];
                let wp = resid[p];
                num_all[p] += wp * ip;
                den_all[p] += ip * ip;
                w_odd_sum[p] += wp;
                i_odd_sum[p] += ip;
            }
        }
    }

    let med_zero_ac = median_f64(&mut zero_ac_fracs).unwrap_or(1.0);
    if med_zero_ac > PRNU_MAX_ZERO_AC_BLOCK_FRAC {
        return Some(PrnuFingerprint {
            crop_side,
            k_hat: Vec::new(),
            self_pce: 0.0,
            status: PrnuCalibrationStatus::AbstainHeavyCompression,
        });
    }

    // Static-scene guard: compare 4x4 block means of even vs odd halves so
    // zero-mean pixel PRNU on flat-field captures averages down while a fixed
    // textured scene shared across even and odd halves fails closed.
    let inv_even = 1.0 / (even_count.max(1) as f64);
    let inv_odd = 1.0 / (odd_count.max(1) as f64);
    let b_dim = crop_side / PRNU_STATIC_SCENE_BLOCK;
    let n_blocks = b_dim * b_dim;
    let mut b_even = Vec::with_capacity(n_blocks);
    let mut b_odd = Vec::with_capacity(n_blocks);
    let inv_blk = 1.0 / ((PRNU_STATIC_SCENE_BLOCK * PRNU_STATIC_SCENE_BLOCK) as f64);
    for by in 0..b_dim {
        for bx in 0..b_dim {
            let mut se = 0.0_f64;
            let mut so = 0.0_f64;
            for dy in 0..PRNU_STATIC_SCENE_BLOCK {
                let row = (by * PRNU_STATIC_SCENE_BLOCK + dy) * crop_side;
                for dx in 0..PRNU_STATIC_SCENE_BLOCK {
                    let p = row + bx * PRNU_STATIC_SCENE_BLOCK + dx;
                    se += i_even_sum[p] * inv_even;
                    so += i_odd_sum[p] * inv_odd;
                }
            }
            b_even.push(se * inv_blk);
            b_odd.push(so * inv_blk);
        }
    }
    let mu_e = b_even.iter().sum::<f64>() / (n_blocks.max(1) as f64);
    let mu_o = b_odd.iter().sum::<f64>() / (n_blocks.max(1) as f64);
    let mut ve = 0.0_f64;
    let mut vo = 0.0_f64;
    let mut cov = 0.0_f64;
    for (&e, &o) in b_even.iter().zip(b_odd.iter()) {
        let de = e - mu_e;
        let do_ = o - mu_o;
        ve += de * de;
        vo += do_ * do_;
        cov += de * do_;
    }
    let std_e = (ve / (n_blocks.max(1) as f64)).sqrt();
    let std_o = (vo / (n_blocks.max(1) as f64)).sqrt();
    if std_e > PRNU_STATIC_SCENE_MIN_STD && std_o > PRNU_STATIC_SCENE_MIN_STD {
        let corr = cov / (ve * vo).sqrt();
        if corr.is_finite() && corr > PRNU_STATIC_SCENE_MAX_CORR {
            return Some(PrnuFingerprint {
                crop_side,
                k_hat: Vec::new(),
                self_pce: 0.0,
                status: PrnuCalibrationStatus::AbstainInsufficientSensorSignal,
            });
        }
    }

    // Split-half even/odd self-calibration gate.
    let mut k_even = Vec::with_capacity(n_px);
    for p in 0..n_px {
        k_even.push(num_even[p] / (den_even[p] + 1e-3));
    }
    whiten_prnu_residual(&mut k_even, crop_side, whiten_16x16);

    let mut w_odd_avg = Vec::with_capacity(n_px);
    let mut p_odd = Vec::with_capacity(n_px);
    for p in 0..n_px {
        w_odd_avg.push(w_odd_sum[p] * inv_odd);
        p_odd.push((i_odd_sum[p] * inv_odd) * k_even[p]);
    }
    let self_pce = compute_pce_2d(&w_odd_avg, &p_odd, crop_side);
    if !self_pce.is_finite() || self_pce < PRNU_SELF_CAL_PCE_MIN {
        return Some(PrnuFingerprint {
            crop_side,
            k_hat: Vec::new(),
            self_pce: if self_pce.is_finite() { self_pce } else { 0.0 },
            status: PrnuCalibrationStatus::AbstainInsufficientSensorSignal,
        });
    }

    let mut k_full = Vec::with_capacity(n_px);
    for p in 0..n_px {
        k_full.push(num_all[p] / (den_all[p] + 1e-3));
    }
    whiten_prnu_residual(&mut k_full, crop_side, whiten_16x16);
    let k_hat: Vec<f32> = k_full.into_iter().map(|v| v as f32).collect();

    Some(PrnuFingerprint {
        crop_side,
        k_hat,
        self_pce,
        status: PrnuCalibrationStatus::Calibrated,
    })
}

/// Evaluates zero-shift 2D FFT PCE of a probe luma frame against a calibrated
/// [`PrnuFingerprint`], zero-meaning both probe residual `W` and predicted
/// sensor pattern `P = I * K_hat`.
#[must_use]
pub fn probe_prnu_pce(
    frame_luma: &[u8],
    width: u32,
    height: u32,
    fingerprint: &PrnuFingerprint,
    whiten_16x16: bool,
    pce_match_threshold: f64,
) -> PrnuProbeResult {
    let uncal = PrnuProbeResult {
        pce: None,
        flat_block_zero_ac_frac: 1.0,
        verdict: PrnuVerdict::AbstainUncalibrated,
    };

    if fingerprint.status != PrnuCalibrationStatus::Calibrated
        || fingerprint.crop_side < PRNU_MIN_CROP_SIDE
        || !fingerprint.crop_side.is_power_of_two()
        || !pce_match_threshold.is_finite()
        || pce_match_threshold <= 0.0
    {
        return uncal;
    }
    let Some(n_px) = fingerprint.crop_side.checked_mul(fingerprint.crop_side) else {
        return uncal;
    };
    if fingerprint.k_hat.len() != n_px || fingerprint.k_hat.iter().any(|v| !v.is_finite()) {
        return uncal;
    }

    let Some(w) = usize::try_from(width).ok() else {
        return uncal;
    };
    let Some(h) = usize::try_from(height).ok() else {
        return uncal;
    };
    let Some(frame_len) = w.checked_mul(h) else {
        return uncal;
    };
    if w < fingerprint.crop_side || h < fingerprint.crop_side || frame_luma.len() < frame_len {
        return uncal;
    }

    let side = fingerprint.crop_side;
    let crop = extract_centered_crop_f64(frame_luma, w, h, side, whiten_16x16);
    let flat_frac = flat_block_zero_ac_fraction_crop(&crop, side);

    let mut sum_luma = 0.0_f64;
    let mut sat_cnt = 0usize;
    for &v in &crop {
        sum_luma += v;
        if v >= f64::from(PWM_SAT_U8_MIN) {
            sat_cnt += 1;
        }
    }
    let mean_luma = sum_luma / (n_px as f64);
    let sat_frac = (sat_cnt as f64) / (n_px as f64);

    if flat_frac > PRNU_MAX_ZERO_AC_BLOCK_FRAC
        || mean_luma < PRNU_MIN_MEAN_LUMA
        || sat_frac > PRNU_MAX_SAT_FRAC
    {
        return PrnuProbeResult {
            pce: None,
            flat_block_zero_ac_frac: flat_frac,
            verdict: PrnuVerdict::AbstainLowTextureOrHeavyJpeg,
        };
    }

    let mut resid = wiener_residual_3x3(&crop, side);
    whiten_prnu_residual(&mut resid, side, whiten_16x16);

    let mut predicted = Vec::with_capacity(n_px);
    for (&c, &k) in crop.iter().zip(fingerprint.k_hat.iter()) {
        predicted.push(c * f64::from(k));
    }

    let pce = compute_pce_2d(&resid, &predicted, side);
    let verdict = if pce >= pce_match_threshold {
        PrnuVerdict::MatchedSensor
    } else {
        PrnuVerdict::MismatchVirtualOrForeign
    };

    PrnuProbeResult {
        pce: Some(pce),
        flat_block_zero_ac_frac: flat_frac,
        verdict,
    }
}

fn extract_nlf_regions(width: usize, height: usize, bbox: &[f32; 4]) -> Option<(Rect, Rect)> {
    if !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }
    let wf = width as f64;
    let hf = height as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    if bx1 <= bx0 || by1 <= by0 {
        return None;
    }
    let bw = bx1 - bx0;
    let bh = by1 - by0;
    if bw < NLF_MIN_BBOX_SIDE || bh < NLF_MIN_BBOX_SIDE {
        return None;
    }

    let xf0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let xf1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    let yf0 = (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize;
    let yf1 = (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize;
    if xf1 <= xf0 || yf1 <= yf0 {
        return None;
    }
    let fw = xf1 - xf0;
    let fh = yf1 - yf0;
    if fw < NLF_MIN_INNER_FACE_SIDE || fh < NLF_MIN_INNER_FACE_SIDE {
        return None;
    }
    let face = Rect {
        x0: xf0,
        y0: yf0,
        w: fw,
        h: fh,
    };

    let bx0_i = bx0.floor().clamp(0.0, wf) as usize;
    let by0_i = by0.floor().clamp(0.0, hf) as usize;
    let bx1_i = bx1.ceil().clamp(0.0, wf) as usize;
    let by1_i = by1.ceil().clamp(0.0, hf) as usize;
    let mx = (0.08 * bw).ceil() as usize;
    let my = (0.08 * bh).ceil() as usize;

    let left_w = bx0_i.saturating_sub(mx);
    let flank_h = by1_i.saturating_sub(by0_i);
    let right_x0 = bx1_i.saturating_add(mx).min(width);
    let right_w = width.saturating_sub(right_x0);
    let top_h = by0_i.saturating_sub(my);

    let candidates = [
        Rect {
            x0: 0,
            y0: by0_i,
            w: left_w,
            h: flank_h,
        },
        Rect {
            x0: right_x0,
            y0: by0_i,
            w: right_w,
            h: flank_h,
        },
        Rect {
            x0: 0,
            y0: 0,
            w: width,
            h: top_h,
        },
    ];

    let face_area = (fw as u128) * (fh as u128);
    let mut best_bg: Option<Rect> = None;
    let mut best_min_side = 0usize;
    for cand in candidates {
        let area = (cand.w as u128) * (cand.h as u128);
        if cand.w >= NLF_MIN_BG_SIDE && cand.h >= NLF_MIN_BG_SIDE && area * 4 >= face_area {
            let min_side = cand.w.min(cand.h);
            if best_bg.is_none() || min_side > best_min_side {
                best_bg = Some(cand);
                best_min_side = min_side;
            }
        }
    }

    Some((face, best_bg?))
}

fn downsample_2x2_box(img: &[f64], w: usize, h: usize) -> (Vec<f64>, usize, usize) {
    let w2 = w / 2;
    let h2 = h / 2;
    let mut out = Vec::with_capacity(w2 * h2);
    for y in 0..h2 {
        let r0 = (y * 2) * w;
        let r1 = (y * 2 + 1) * w;
        for x in 0..w2 {
            let x0 = x * 2;
            let avg = 0.25 * (img[r0 + x0] + img[r0 + x0 + 1] + img[r1 + x0] + img[r1 + x0 + 1]);
            out.push(avg);
        }
    }
    (out, w2, h2)
}

fn halve_rect(r: Rect, max_w: usize, max_h: usize) -> Rect {
    let x0 = (r.x0 / 2).min(max_w);
    let y0 = (r.y0 / 2).min(max_h);
    let x1 = ((r.x0 + r.w) / 2).min(max_w);
    let y1 = ((r.y0 + r.h) / 2).min(max_h);
    Rect {
        x0,
        y0,
        w: x1.saturating_sub(x0),
        h: y1.saturating_sub(y0),
    }
}

fn estimate_flat_immerkaer_f64(img: &[f64], w: usize, rect: Rect) -> Option<f64> {
    let bx_cnt = rect.w / 8;
    let by_cnt = rect.h / 8;
    if bx_cnt == 0 || by_cnt == 0 {
        return None;
    }

    let mut blocks: Vec<(f64, usize, f64)> = Vec::with_capacity(bx_cnt * by_cnt);
    let mut block = [[0.0_f64; 8]; 8];
    let mut idx = 0usize;

    for by in 0..by_cnt {
        let y0 = rect.y0 + by * 8;
        for bx in 0..bx_cnt {
            let x0 = rect.x0 + bx * 8;
            let cur_idx = idx;
            idx += 1;

            let mut bad_px = 0usize;
            for (ly, row_dst) in block.iter_mut().enumerate() {
                let row = (y0 + ly) * w + x0;
                for (lx, cell) in row_dst.iter_mut().enumerate() {
                    let v = img[row + lx];
                    if v >= NLF_SAT_LUMA_MAX || v <= NLF_DARK_LUMA_MAX {
                        bad_px += 1;
                    }
                    *cell = v;
                }
            }
            if bad_px * 10 > 64 {
                continue;
            }

            let mut grad_sum = 0.0_f64;
            let mut imm_sum = 0.0_f64;
            for ly in 1..7 {
                for lx in 1..7 {
                    let tl = block[ly - 1][lx - 1];
                    let tc = block[ly - 1][lx];
                    let tr = block[ly - 1][lx + 1];
                    let ml = block[ly][lx - 1];
                    let mc = block[ly][lx];
                    let mr = block[ly][lx + 1];
                    let bl = block[ly + 1][lx - 1];
                    let bc = block[ly + 1][lx];
                    let br = block[ly + 1][lx + 1];

                    let gx = -tl + tr - 2.0 * ml + 2.0 * mr - bl + br;
                    let gy = -tl - 2.0 * tc - tr + bl + 2.0 * bc + br;
                    grad_sum += gx.abs() + gy.abs();

                    let lap =
                        tl - 2.0 * tc + tr - 2.0 * ml + 4.0 * mc - 2.0 * mr + bl - 2.0 * bc + br;
                    imm_sum += lap.abs();
                }
            }
            let g_k = grad_sum / 36.0;
            let sigma_k = IMMERKAER_STD_SCALE * (imm_sum / 36.0);
            if g_k.is_finite() && sigma_k.is_finite() {
                blocks.push((g_k, cur_idx, sigma_k));
            }
        }
    }

    if blocks.len() < NLF_MIN_VALID_BLOCKS {
        return None;
    }

    blocks.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let n = blocks.len();
    let subset_len = ((n * 3) / 10).max(2).min(n);
    let mut flat_sigmas: Vec<f64> = blocks[..subset_len].iter().map(|b| b.2).collect();
    median_f64(&mut flat_sigmas)
}

/// Computes 3-scale (`S0/S1/S2`) face-vs-background flat-block noise log-ratio
/// discrepancy for virtual-camera face-swap detection; returns `None` when
/// background is unavailable or MJPEG zero-AC fraction exceeds
/// [`PRNU_MAX_ZERO_AC_BLOCK_FRAC`].
#[must_use]
pub fn evaluate_multiscale_nlf_discrepancy(
    frame_luma: &[u8],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
) -> Option<MultiScaleNlfDiscrepancy> {
    if width < NLF_MIN_FRAME_SIDE || height < NLF_MIN_FRAME_SIDE {
        return None;
    }
    let w0 = usize::try_from(width).ok()?;
    let h0 = usize::try_from(height).ok()?;
    let len0 = w0.checked_mul(h0)?;
    if frame_luma.len() < len0 {
        return None;
    }

    let (face0, bg0) = extract_nlf_regions(w0, h0, bbox)?;
    let flat_block_zero_ac_frac = flat_block_zero_ac_fraction_u8(frame_luma, w0, h0);
    if flat_block_zero_ac_frac > PRNU_MAX_ZERO_AC_BLOCK_FRAC {
        return None;
    }

    let s0: Vec<f64> = frame_luma[..len0].iter().map(|&v| f64::from(v)).collect();
    let (s1, w1, h1) = downsample_2x2_box(&s0, w0, h0);
    let (s2, w2, h2) = downsample_2x2_box(&s1, w1, h1);

    let face1 = halve_rect(face0, w1, h1);
    let bg1 = halve_rect(bg0, w1, h1);
    let face2 = halve_rect(face1, w2, h2);
    let bg2 = halve_rect(bg1, w2, h2);

    let scales = [
        (&s0, w0, face0, bg0),
        (&s1, w1, face1, bg1),
        (&s2, w2, face2, bg2),
    ];

    let mut scale_log_ratios = [None; 3];
    let mut max_log_ratio = 0.0_f64;
    let mut any_valid = false;
    for (idx, &(img, w_s, f_rect, b_rect)) in scales.iter().enumerate() {
        if let (Some(sf), Some(sb)) = (
            estimate_flat_immerkaer_f64(img, w_s, f_rect),
            estimate_flat_immerkaer_f64(img, w_s, b_rect),
        ) {
            let ratio = (sf.max(NLF_SIGMA_FLOOR) / sb.max(NLF_SIGMA_FLOOR))
                .ln()
                .abs();
            if ratio.is_finite() {
                scale_log_ratios[idx] = Some(ratio);
                any_valid = true;
                if ratio > max_log_ratio {
                    max_log_ratio = ratio;
                }
            }
        }
    }

    if !any_valid {
        return None;
    }

    Some(MultiScaleNlfDiscrepancy {
        scale_log_ratios,
        max_log_ratio,
        flat_block_zero_ac_frac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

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
            (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
        }
    }

    struct PwmSynthSpec {
        n_frames: usize,
        width: u32,
        height: u32,
        bbox: [f32; 4],
        t_face_sec: f64,
        exposure_ticks: u32,
        face_pwm_hz: Option<f64>,
        bg_ac_hz: Option<f64>,
        frame_period_sec: f64,
        mod_depth: f64,
        seed: u64,
    }

    fn pair_dense_worst_case(t1: u32, t2: u32) -> f64 {
        let t1_s = f64::from(t1) * 1e-4;
        let t2_s = f64::from(t2) * 1e-4;
        let mut wc = f64::INFINITY;
        let mut f = 120u32;
        while f <= 4500 {
            let ff = f64::from(f);
            let m = abs_sinc(ff * t1_s).max(abs_sinc(ff * t2_s));
            if m < wc {
                wc = m;
            }
            f += 20;
        }
        wc
    }

    fn sharp_static_face_luma(x: usize, y: usize, bbox: &[f32; 4]) -> f64 {
        let bx0 = f64::from(bbox[0]);
        let by0 = f64::from(bbox[1]);
        let bw = f64::from(bbox[2] - bbox[0]);
        let bh = f64::from(bbox[3] - bbox[1]);
        let u = (x as f64 - bx0) / bw;
        let v = (y as f64 - by0) / bh;
        let mut val = 132.0 - 18.0 * (u - 0.5).powi(2) - 22.0 * (v - 0.48).powi(2);
        // Realistic arched eyebrows, eyes, dark eyeglass rims, and lips (zero PWM).
        let brow_l = (-((v - (0.31 - 0.02 * (PI * (u - 0.34) / 0.16).cos())) / 0.022).powi(2))
            .exp()
            * (-((u - 0.34) / 0.10).powi(2)).exp();
        let brow_r = (-((v - (0.31 - 0.02 * (PI * (u - 0.66) / 0.16).cos())) / 0.022).powi(2))
            .exp()
            * (-((u - 0.66) / 0.10).powi(2)).exp();
        let eyes = (-((v - 0.38) / 0.022).powi(2)).exp()
            * ((-((u - 0.34) / 0.08).powi(2)).exp() + (-((u - 0.66) / 0.08).powi(2)).exp());
        let glasses_top = (-((v - 0.34) / 0.010).powi(2)).exp()
            * ((-((u - 0.34) / 0.12).powi(2)).exp() + (-((u - 0.66) / 0.12).powi(2)).exp());
        let glasses_bot = (-((v - 0.46) / 0.010).powi(2)).exp()
            * ((-((u - 0.34) / 0.12).powi(2)).exp() + (-((u - 0.66) / 0.12).powi(2)).exp());
        let lips = (-((v - 0.72) / 0.026).powi(2)).exp() * (-((u - 0.50) / 0.16).powi(2)).exp();
        val -= 30.0 * (brow_l + brow_r)
            + 42.0 * eyes
            + 35.0 * (glasses_top + glasses_bot)
            + 24.0 * lips;
        val.clamp(24.0, 225.0)
    }

    fn synth_pwm_burst(spec: &PwmSynthSpec) -> Vec<Vec<u8>> {
        let w = spec.width as usize;
        let h = spec.height as usize;
        let by0 = f64::from(spec.bbox[1]);
        let bh = f64::from(spec.bbox[3] - spec.bbox[1]);
        let t_row = spec.t_face_sec / bh;
        let t_exp = f64::from(spec.exposure_ticks) * 1e-4;
        let mut rng = SplitMix64::new(spec.seed);
        let mut frames = Vec::with_capacity(spec.n_frames);

        for t in 0..spec.n_frames {
            let t_frame = (t as f64) * spec.frame_period_sec;
            let mut buf = vec![0u8; w * h];
            for y in 0..h {
                let row_time = t_frame + (y as f64 - by0) * t_row;
                let face_mod = match spec.face_pwm_hz {
                    Some(f_hz) => {
                        let gain = abs_sinc(f_hz * t_exp);
                        1.0 + spec.mod_depth * gain * (2.0 * PI * f_hz * row_time + 0.35).cos()
                    }
                    None => 1.0,
                };
                let ac_mod = match spec.bg_ac_hz {
                    Some(f_hz) => {
                        let gain = abs_sinc(f_hz * t_exp);
                        1.0 + spec.mod_depth * gain * (2.0 * PI * f_hz * row_time + 0.70).cos()
                    }
                    None => 1.0,
                };
                let in_face_y =
                    (y as f64) >= f64::from(spec.bbox[1]) && (y as f64) < f64::from(spec.bbox[3]);
                for x in 0..w {
                    let in_face_x = (x as f64) >= f64::from(spec.bbox[0])
                        && (x as f64) < f64::from(spec.bbox[2]);
                    let base = if in_face_x && in_face_y {
                        sharp_static_face_luma(x, y, &spec.bbox) * face_mod * ac_mod
                    } else {
                        let wall = 96.0 + 6.0 * ((x as f64) / (w as f64) - 0.5);
                        wall * ac_mod
                    };
                    let noisy = base + 1.4 * rng.next_normal();
                    buf[y * w + x] = noisy.round().clamp(0.0, 255.0) as u8;
                }
            }
            frames.push(buf);
        }
        frames
    }

    fn synth_prnu_frames(
        n_frames: usize,
        side: usize,
        k_pattern: &[f64],
        jpeg_bias_8x8: &[[f64; 8]; 8],
        noise_sigma: f64,
        seed: u64,
    ) -> Vec<Vec<u8>> {
        let mut rng = SplitMix64::new(seed);
        let mut frames = Vec::with_capacity(n_frames);
        for _ in 0..n_frames {
            // Independent diverse scene content per enrollment/probe frame so static scene
            // residuals do not mimic fixed-pattern PRNU across split halves.
            let phase_x = 2.0 * PI * rng.next_uniform_open01();
            let phase_y = 2.0 * PI * rng.next_uniform_open01();
            let phase_d = 2.0 * PI * rng.next_uniform_open01();
            let fx = 0.025 + 0.055 * rng.next_uniform_open01();
            let fy = 0.025 + 0.055 * rng.next_uniform_open01();
            let fd = 0.020 + 0.040 * rng.next_uniform_open01();
            let mut img = vec![0u8; side * side];
            for y in 0..side {
                for x in 0..side {
                    let scene = 128.0
                        + 32.0 * ((x as f64) * fx + phase_x).sin()
                        + 28.0 * ((y as f64) * fy + phase_y).cos()
                        + 14.0 * (((x + y) as f64) * fd + phase_d).sin();
                    let prnu = scene * k_pattern[y * side + x];
                    let bias = jpeg_bias_8x8[y & 7][x & 7];
                    let val = scene + prnu + bias + noise_sigma * rng.next_normal();
                    img[y * side + x] = val.round().clamp(1.0, 240.0) as u8;
                }
            }
            frames.push(img);
        }
        frames
    }

    fn assert_adr0008_clean(tag: &str) {
        let lower = tag.to_ascii_lowercase();
        for forbidden in ["embedding", "similarity", "cosine", "match", "score"] {
            assert!(
                !lower.contains(forbidden),
                "ADR-0008 violation: tag {tag:?} contains forbidden substring {forbidden:?}"
            );
        }
    }

    #[test]
    fn select_coprime_exposure_pair_picks_optimal_pairs_with_t_lo_floor() {
        assert_eq!(select_coprime_exposure_pair(1, 20, 1), Some((4, 5)));
        assert_eq!(select_coprime_exposure_pair(4, 20, 1), Some((4, 5)));
        assert_eq!(select_coprime_exposure_pair(6, 20, 1), Some((6, 7)));

        // Invalid ranges return None.
        assert_eq!(select_coprime_exposure_pair(1, 20, 0), None);
        assert_eq!(select_coprime_exposure_pair(10, 5, 1), None);
        assert_eq!(select_coprime_exposure_pair(1, 4, 1), None);
        assert_eq!(select_coprime_exposure_pair(4, 4, 1), None);
        assert_eq!(select_coprime_exposure_pair(21, 30, 1), None);

        // Step-grid alignment respects V4L2 grid starting at min_ticks.
        let odd_pair = select_coprime_exposure_pair(1, 20, 2)
            .expect("odd V4L2 grid on [1, 20] has valid coprime pairs");
        assert!(odd_pair.0 >= 5 && odd_pair.0 % 2 == 1 && odd_pair.1 % 2 == 1);
        assert_eq!(gcd_u64(u64::from(odd_pair.0), u64::from(odd_pair.1)), 1);
        assert!(2 * odd_pair.1 <= 5 * odd_pair.0);

        // Pure even step grid has no coprime pairs.
        assert_eq!(select_coprime_exposure_pair(2, 20, 2), None);

        // Verified dense 120..=4500 Hz step 20 Hz worst-case |sinc| floors
        // (0.103943 for (4,5) and 0.074670 -> 0.0747 rounded for (6,7)).
        let wc_4_5 = pair_dense_worst_case(4, 5);
        let wc_6_7 = pair_dense_worst_case(6, 7);
        assert!(
            wc_4_5 >= 0.1039,
            "expected (4,5) dense worst-case |sinc| >= 0.1039, got {wc_4_5}"
        );
        assert!(
            (wc_6_7 - 0.07467).abs() < 1e-4 && wc_6_7 >= 0.07465,
            "expected (6,7) dense worst-case |sinc| ~= 0.0747 (0.07467), got {wc_6_7}"
        );
    }

    #[test]
    fn hybrid_pwm_detects_phase_locked_and_drifting_oleds_while_rejecting_ac_lamps_and_live_faces()
    {
        let w = 320u32;
        let h = 240u32;
        let bbox = [80.0_f32, 0.0_f32, 240.0_f32, 240.0_f32];
        let t_face = 0.010; // 10 ms across 240 face rows.

        // 1. N < 5 frames -> AbstainInsufficientBackgroundOrSnr.
        let short_burst = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 4,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 4,
            face_pwm_hz: Some(480.0),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 30.0,
            mod_depth: 0.20,
            seed: 1,
        });
        let short_refs: Vec<&[u8]> = short_burst.iter().map(Vec::as_slice).collect();
        let res_short = analyze_pwm_burst_luma(&short_refs, w, h, &bbox, 4);
        assert_eq!(
            res_short.verdict,
            PwmVerdict::AbstainInsufficientBackgroundOrSnr
        );

        // 2. Full-FOV tablet (missing disjoint background strips) -> AbstainInsufficientBackgroundOrSnr.
        let tablet_bbox = [2.0_f32, 0.0_f32, 318.0_f32, 240.0_f32];
        let tablet_burst = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox: tablet_bbox,
            t_face_sec: t_face,
            exposure_ticks: 4,
            face_pwm_hz: Some(480.0),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 30.0,
            mod_depth: 0.20,
            seed: 2,
        });
        let tablet_refs: Vec<&[u8]> = tablet_burst.iter().map(Vec::as_slice).collect();
        let res_tablet = analyze_pwm_burst_luma(&tablet_refs, w, h, &tablet_bbox, 4);
        assert_eq!(
            res_tablet.verdict,
            PwmVerdict::AbstainInsufficientBackgroundOrSnr
        );

        // 3. Sharp-featured static live face (brows + eyes + lips, zero PWM) -> AbstainNoSignal.
        let live_burst = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 4,
            face_pwm_hz: None,
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 30.0,
            mod_depth: 0.0,
            seed: 3,
        });
        let live_refs: Vec<&[u8]> = live_burst.iter().map(Vec::as_slice).collect();
        let res_live = analyze_pwm_burst_luma(&live_refs, w, h, &bbox, 4);
        assert_eq!(res_live.verdict, PwmVerdict::AbstainNoSignal);
        assert!(
            res_live.face_peak_snr < 12.0,
            "live static face SNR must stay << 12.0, got {}",
            res_live.face_peak_snr
        );

        // 4. 100 Hz and 120 Hz AC room lamps illuminating both face and background -> AbstainAcLampRejected.
        for &ac_hz in &[100.0_f64, 120.0_f64] {
            let ac_burst = synth_pwm_burst(&PwmSynthSpec {
                n_frames: 6,
                width: w,
                height: h,
                bbox,
                t_face_sec: t_face,
                exposure_ticks: 4,
                face_pwm_hz: None,
                bg_ac_hz: Some(ac_hz),
                frame_period_sec: 1.0 / 29.97,
                mod_depth: 0.15,
                seed: 10 + ac_hz as u64,
            });
            let ac_refs: Vec<&[u8]> = ac_burst.iter().map(Vec::as_slice).collect();
            let res_ac = analyze_pwm_burst_luma(&ac_refs, w, h, &bbox, 4);
            assert_eq!(
                res_ac.verdict,
                PwmVerdict::AbstainAcLampRejected,
                "AC lamp {ac_hz} Hz must be rejected, got {res_ac:?}"
            );
            assert!(
                res_ac.cross_coherence_sq > 0.65 && res_ac.cross_phase_abs_rad < 0.45,
                "AC lamp {ac_hz} Hz coherence/phase mismatch: {res_ac:?}"
            );
        }

        // 5. 0 ppm 30 fps phase-locked OLED bands with f_PWM * T_face >= 4.0 cycles -> DetectedSpoof via Branch B.
        for &oled_hz in &[480.0_f64, 960.0, 1920.0, 2160.0, 3840.0, 4320.0] {
            let oled_burst = synth_pwm_burst(&PwmSynthSpec {
                n_frames: 6,
                width: w,
                height: h,
                bbox,
                t_face_sec: t_face,
                exposure_ticks: 4,
                face_pwm_hz: Some(oled_hz),
                bg_ac_hz: None,
                frame_period_sec: 1.0 / 30.0, // exact 0 ppm phase lock to 30 fps
                mod_depth: 0.28,
                seed: 100 + oled_hz as u64,
            });
            let oled_refs: Vec<&[u8]> = oled_burst.iter().map(Vec::as_slice).collect();
            let res_oled = analyze_pwm_burst_luma(&oled_refs, w, h, &bbox, 4);
            assert_eq!(
                res_oled.verdict,
                PwmVerdict::DetectedSpoof,
                "0 ppm phase-locked {oled_hz} Hz OLED must trigger DetectedSpoof, got {res_oled:?}"
            );
            assert!(
                res_oled.used_single_frame_branch,
                "0 ppm phase-locked {oled_hz} Hz OLED must trigger via Branch B, got {res_oled:?}"
            );
        }

        // 6. Non-zero-drift 120, 240, 360 Hz OLED bands -> DetectedSpoof via Branch A (k_min_A >= 1.25 cyc).
        let h_tall = 280u32;
        let bbox_tall = [80.0_f32, 0.0_f32, 240.0_f32, 280.0_f32];
        let t_face_tall = 0.012; // 12 ms -> 120 Hz has 1.44 cycles >= 1.25 cyc
        for &low_hz in &[120.0_f64, 240.0, 360.0] {
            let drift_burst = synth_pwm_burst(&PwmSynthSpec {
                n_frames: 6,
                width: w,
                height: h_tall,
                bbox: bbox_tall,
                t_face_sec: t_face_tall,
                exposure_ticks: 4,
                face_pwm_hz: Some(low_hz),
                bg_ac_hz: None,
                frame_period_sec: 1.0 / 29.3, // non-zero inter-frame drift
                mod_depth: 0.22,
                seed: 500 + low_hz as u64,
            });
            let drift_refs: Vec<&[u8]> = drift_burst.iter().map(Vec::as_slice).collect();
            let res_drift = analyze_pwm_burst_luma(&drift_refs, w, h_tall, &bbox_tall, 4);
            assert_eq!(
                res_drift.verdict,
                PwmVerdict::DetectedSpoof,
                "drifting {low_hz} Hz OLED must trigger DetectedSpoof via Branch A, got {res_drift:?}"
            );
            assert!(
                !res_drift.used_single_frame_branch,
                "drifting {low_hz} Hz OLED must use Branch A, got {res_drift:?}"
            );
        }

        // 7. Coprime combination recovers 1920 Hz even when exposure 5 (0.5 ms) sits near a sinc null.
        let null_burst_b = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 5,
            face_pwm_hz: Some(1920.0),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 30.0,
            mod_depth: 0.28,
            seed: 701,
        });
        let strong_burst_a = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 4,
            face_pwm_hz: Some(1920.0),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 30.0,
            mod_depth: 0.28,
            seed: 702,
        });
        let refs_b: Vec<&[u8]> = null_burst_b.iter().map(Vec::as_slice).collect();
        let refs_a: Vec<&[u8]> = strong_burst_a.iter().map(Vec::as_slice).collect();
        let res_b = analyze_pwm_burst_luma(&refs_b, w, h, &bbox, 5);
        let res_a = analyze_pwm_burst_luma(&refs_a, w, h, &bbox, 4);
        assert_eq!(res_a.verdict, PwmVerdict::DetectedSpoof);
        let combined = combine_coprime_pwm(res_b, Some(res_a));
        assert_eq!(combined.combined_verdict, PwmVerdict::DetectedSpoof);

        // Live combination never awards bona-fide credit: stays AbstainNoSignal.
        let combined_live = combine_coprime_pwm(res_live, Some(res_live));
        assert_eq!(combined_live.combined_verdict, PwmVerdict::AbstainNoSignal);

        // Dark face below 12.0 luma abstains cleanly.
        let dark_frames = vec![vec![6u8; (w * h) as usize]; 6];
        let dark_refs: Vec<&[u8]> = dark_frames.iter().map(Vec::as_slice).collect();
        assert_eq!(
            analyze_pwm_burst_luma(&dark_refs, w, h, &bbox, 4).verdict,
            PwmVerdict::AbstainInsufficientBackgroundOrSnr
        );

        // ADR-0008 log tags clean across all PwmVerdict variants.
        for v in [
            PwmVerdict::DetectedSpoof,
            PwmVerdict::AbstainNoSignal,
            PwmVerdict::AbstainAcLampRejected,
            PwmVerdict::AbstainInsufficientBackgroundOrSnr,
        ] {
            assert_adr0008_clean(v.log_tag());
        }
    }

    #[test]
    fn whitened_prnu_separates_cameras_rejects_mjpeg_cross_match_and_nlf_detects_swapped_overlay() {
        let side = 128usize;
        let mut rng_a = SplitMix64::new(0xA11CE);
        let mut rng_b = SplitMix64::new(0xB0B0);
        let k_a: Vec<f64> = (0..(side * side))
            .map(|_| 0.025 * rng_a.next_normal())
            .collect();
        let k_b: Vec<f64> = (0..(side * side))
            .map(|_| 0.025 * rng_b.next_normal())
            .collect();
        let k_zero = vec![0.0_f64; side * side];

        // Strong shared 8x8 JPEG periodic block-grid bias identical across Camera A and Camera B.
        let mut jpeg_bias = [[0.0_f64; 8]; 8];
        for (r, row) in jpeg_bias.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().enumerate() {
                let border = if r == 0 || c == 0 { 6.5 } else { -1.8 };
                *cell = border + 2.5 * ((r as f64) * 0.7 - (c as f64) * 0.5).cos();
            }
        }

        // 1. < 20 frames -> AbstainInsufficientFrames.
        let enroll_short = synth_prnu_frames(12, side, &k_a, &jpeg_bias, 2.0, 1001);
        let short_refs: Vec<&[u8]> = enroll_short.iter().map(Vec::as_slice).collect();
        let fp_short = fit_prnu_fingerprint(&short_refs, side as u32, side as u32, false)
            .expect("valid geometry returns Some fingerprint with status");
        assert_eq!(
            fp_short.status,
            PrnuCalibrationStatus::AbstainInsufficientFrames
        );

        // 2. Heavily denoised zero-PRNU sensor -> AbstainInsufficientSensorSignal (self_pce < 80.0).
        let enroll_zero = synth_prnu_frames(24, side, &k_zero, &jpeg_bias, 2.0, 1002);
        let zero_refs: Vec<&[u8]> = enroll_zero.iter().map(Vec::as_slice).collect();
        let fp_zero = fit_prnu_fingerprint(&zero_refs, side as u32, side as u32, false)
            .expect("valid geometry returns Some fingerprint with status");
        assert_eq!(
            fp_zero.status,
            PrnuCalibrationStatus::AbstainInsufficientSensorSignal
        );
        assert!(fp_zero.self_pce < PRNU_SELF_CAL_PCE_MIN);

        // 3. Camera A enrollment passes self_pce >= 80.0 (Calibrated).
        let enroll_a = synth_prnu_frames(24, side, &k_a, &jpeg_bias, 2.0, 1003);
        let enroll_a_refs: Vec<&[u8]> = enroll_a.iter().map(Vec::as_slice).collect();
        let fp_a = fit_prnu_fingerprint(&enroll_a_refs, side as u32, side as u32, false)
            .expect("Camera A enrollment must succeed");
        assert_eq!(fp_a.status, PrnuCalibrationStatus::Calibrated);
        assert_eq!(fp_a.crop_side, side);
        assert_eq!(fp_a.k_hat.len(), side * side);
        assert!(
            fp_a.self_pce >= PRNU_SELF_CAL_PCE_MIN,
            "expected self_pce >= 80.0, got {}",
            fp_a.self_pce
        );

        // 4. Camera A probe -> MatchedSensor (pce >= 60.0), while Camera B with IDENTICAL 8x8 JPEG bias -> MismatchVirtualOrForeign (pce < 20.0).
        let probe_a = &synth_prnu_frames(1, side, &k_a, &jpeg_bias, 2.0, 2001)[0];
        let probe_b = &synth_prnu_frames(1, side, &k_b, &jpeg_bias, 2.0, 2002)[0];
        let res_a = probe_prnu_pce(probe_a, side as u32, side as u32, &fp_a, false, 60.0);
        let res_b = probe_prnu_pce(probe_b, side as u32, side as u32, &fp_a, false, 60.0);
        assert_eq!(res_a.verdict, PrnuVerdict::MatchedSensor);
        assert!(
            res_a.pce.is_some_and(|p| p >= 60.0),
            "expected Camera A PCE >= 60.0, got {res_a:?}"
        );
        assert_eq!(res_b.verdict, PrnuVerdict::MismatchVirtualOrForeign);
        assert!(
            res_b.pce.is_some_and(|p| p < 20.0),
            "expected Camera B with shared 8x8 JPEG bias to have PCE < 20.0, got {res_b:?}"
        );

        // Also check 16x16 MCU whitening mode separates cameras cleanly.
        let fp_a16 = fit_prnu_fingerprint(&enroll_a_refs, side as u32, side as u32, true)
            .expect("Camera A 16x16 whitened enrollment must succeed");
        assert_eq!(fp_a16.status, PrnuCalibrationStatus::Calibrated);
        assert_eq!(
            probe_prnu_pce(probe_a, side as u32, side as u32, &fp_a16, true, 60.0).verdict,
            PrnuVerdict::MatchedSensor
        );
        assert_eq!(
            probe_prnu_pce(probe_b, side as u32, side as u32, &fp_a16, true, 60.0).verdict,
            PrnuVerdict::MismatchVirtualOrForeign
        );

        // 5. Heavy MJPEG zero-AC probe (> 65% flat blocks) -> AbstainLowTextureOrHeavyJpeg.
        let mut flat_frame = vec![120u8; side * side];
        for y in 0..16 {
            for x in 0..16 {
                flat_frame[y * side + x] = if (x + y) % 2 == 0 { 100 } else { 140 };
            }
        }
        let res_flat = probe_prnu_pce(&flat_frame, side as u32, side as u32, &fp_a, false, 60.0);
        assert_eq!(res_flat.verdict, PrnuVerdict::AbstainLowTextureOrHeavyJpeg);
        assert!(res_flat.flat_block_zero_ac_frac > PRNU_MAX_ZERO_AC_BLOCK_FRAC);
        assert!(res_flat.pce.is_none());

        // 6. Heavy MJPEG enrollment -> AbstainHeavyCompression.
        let flat_enroll = vec![flat_frame.clone(); 20];
        let flat_enroll_refs: Vec<&[u8]> = flat_enroll.iter().map(Vec::as_slice).collect();
        let fp_flat = fit_prnu_fingerprint(&flat_enroll_refs, side as u32, side as u32, false)
            .expect("valid geometry returns heavy compression status");
        assert_eq!(
            fp_flat.status,
            PrnuCalibrationStatus::AbstainHeavyCompression
        );

        // 7. Uncalibrated fingerprint -> AbstainUncalibrated.
        let res_uncal = probe_prnu_pce(probe_a, side as u32, side as u32, &fp_zero, false, 60.0);
        assert_eq!(res_uncal.verdict, PrnuVerdict::AbstainUncalibrated);

        // 8. Multi-scale NLF discrepancy: live uniform-noise frame vs virtual-camera swapped face overlay.
        let fw = 320u32;
        let fh = 240u32;
        let nlf_bbox = [96.0_f32, 32.0_f32, 224.0_f32, 208.0_f32];
        let mut rng_live = SplitMix64::new(3001);
        let mut rng_swap = SplitMix64::new(3002);
        let mut live_frame = vec![0u8; (fw * fh) as usize];
        let mut swap_frame = vec![0u8; (fw * fh) as usize];
        for y in 0..(fh as usize) {
            for x in 0..(fw as usize) {
                let base =
                    124.0 + 14.0 * ((x as f64) * 0.02).sin() + 10.0 * ((y as f64) * 0.02).cos();
                let in_face = (x as f32) >= nlf_bbox[0]
                    && (x as f32) < nlf_bbox[2]
                    && (y as f32) >= nlf_bbox[1]
                    && (y as f32) < nlf_bbox[3];
                let live_val = base + 6.0 * rng_live.next_normal();
                let swap_sigma = if in_face { 0.8 } else { 7.5 };
                let swap_val = base + swap_sigma * rng_swap.next_normal();
                live_frame[y * (fw as usize) + x] = live_val.round().clamp(10.0, 240.0) as u8;
                swap_frame[y * (fw as usize) + x] = swap_val.round().clamp(10.0, 240.0) as u8;
            }
        }
        let nlf_live = evaluate_multiscale_nlf_discrepancy(&live_frame, fw, fh, &nlf_bbox)
            .expect("live frame with background must compute NLF discrepancy");
        let nlf_swap = evaluate_multiscale_nlf_discrepancy(&swap_frame, fw, fh, &nlf_bbox)
            .expect("swapped overlay frame must compute NLF discrepancy");
        assert!(
            nlf_live.max_log_ratio < 0.35,
            "live uniform-noise frame should have low NLF discrepancy, got {nlf_live:?}"
        );
        assert!(
            nlf_swap.max_log_ratio > 1.2,
            "swapped face overlay should have high NLF discrepancy, got {nlf_swap:?}"
        );

        // Close-up missing background -> None.
        let closeup_bbox = [4.0_f32, 4.0_f32, 316.0_f32, 236.0_f32];
        assert!(evaluate_multiscale_nlf_discrepancy(&live_frame, fw, fh, &closeup_bbox).is_none());

        // Heavy MJPEG zero-AC frame -> None.
        let flat_nlf = vec![120u8; (fw * fh) as usize];
        assert!(evaluate_multiscale_nlf_discrepancy(&flat_nlf, fw, fh, &nlf_bbox).is_none());

        // Verify multi-scale pyramid populates at least S0 and S1 on 320x240 frames.
        assert!(nlf_live.scale_log_ratios[0].is_some());
        assert!(nlf_live.scale_log_ratios[1].is_some());
        assert!(nlf_swap.scale_log_ratios[0].is_some());
        assert!(nlf_swap.scale_log_ratios[1].is_some());

        // Verify PRNU crop_side == 256 on frames >= 256x256 and None below 128x128.
        let tiny_frame = vec![120u8; 96 * 96];
        assert!(fit_prnu_fingerprint(&[tiny_frame.as_slice(); 20], 96, 96, false).is_none());
        let big_w = 272u32;
        let big_h = 264u32;
        let big_len = (big_w as usize) * (big_h as usize);
        let mut rng_big = SplitMix64::new(4001);
        let k_big: Vec<f64> = (0..big_len)
            .map(|_| 0.025 * rng_big.next_normal())
            .collect();
        let mut big_frames = Vec::with_capacity(20);
        for _ in 0..20 {
            let px = 2.0 * PI * rng_big.next_uniform_open01();
            let py = 2.0 * PI * rng_big.next_uniform_open01();
            let mut img = vec![0u8; big_len];
            for y in 0..(big_h as usize) {
                for x in 0..(big_w as usize) {
                    let s = 128.0
                        + 30.0 * ((x as f64) * 0.04 + px).sin()
                        + 25.0 * ((y as f64) * 0.05 + py).cos();
                    let val = s + s * k_big[y * (big_w as usize) + x] + 2.0 * rng_big.next_normal();
                    img[y * (big_w as usize) + x] = val.round().clamp(1.0, 240.0) as u8;
                }
            }
            big_frames.push(img);
        }
        let big_refs: Vec<&[u8]> = big_frames.iter().map(Vec::as_slice).collect();
        let fp_big = fit_prnu_fingerprint(&big_refs, big_w, big_h, false)
            .expect("272x264 enrollment must succeed");
        assert_eq!(fp_big.crop_side, 256);
        assert_eq!(fp_big.status, PrnuCalibrationStatus::Calibrated);

        // Dark (< 25 mean luma) and saturated (> 25% >= 245) probes abstain.
        let dark_probe = vec![10u8; side * side];
        assert_eq!(
            probe_prnu_pce(&dark_probe, side as u32, side as u32, &fp_a, false, 60.0).verdict,
            PrnuVerdict::AbstainLowTextureOrHeavyJpeg
        );
        let mut sat_probe = probe_a.clone();
        for px in sat_probe.iter_mut().take((side * side) / 2) {
            *px = 250;
        }
        assert_eq!(
            probe_prnu_pce(&sat_probe, side as u32, side as u32, &fp_a, false, 60.0).verdict,
            PrnuVerdict::AbstainLowTextureOrHeavyJpeg
        );

        // Static textured scene with zero PRNU must abstain instead of memorizing
        // static scene texture across split halves.
        let mut rng_static = SplitMix64::new(5001);
        let mut base_scene = vec![0.0_f64; side * side];
        for y in 0..side {
            for x in 0..side {
                let yf = y as f64;
                let xf = x as f64;
                let edge = if ((x / 16) + (y / 16)) % 2 == 0 {
                    28.0
                } else {
                    -28.0
                };
                base_scene[y * side + x] = 128.0
                    + edge
                    + 22.0 * (xf * 0.17).sin() * (yf * 0.13).cos()
                    + 15.0 * ((xf + 2.0 * yf) * 0.29).sin();
            }
        }
        let mut static_frames = Vec::with_capacity(24);
        for _ in 0..24 {
            let mut img = vec![0u8; side * side];
            for p in 0..(side * side) {
                let val = base_scene[p] + 1.5 * rng_static.next_normal();
                img[p] = val.round().clamp(1.0, 240.0) as u8;
            }
            static_frames.push(img);
        }
        let static_refs: Vec<&[u8]> = static_frames.iter().map(Vec::as_slice).collect();
        let fp_static = fit_prnu_fingerprint(&static_refs, side as u32, side as u32, false)
            .expect("static scene returns Some fingerprint with abstain status");
        assert_eq!(
            fp_static.status,
            PrnuCalibrationStatus::AbstainInsufficientSensorSignal,
            "static textured scene with zero PRNU must abstain rather than calibrate"
        );

        // ADR-0008 log tags clean across all PrnuVerdict and PrnuCalibrationStatus variants.
        for v in [
            PrnuVerdict::MatchedSensor,
            PrnuVerdict::MismatchVirtualOrForeign,
            PrnuVerdict::AbstainUncalibrated,
            PrnuVerdict::AbstainLowTextureOrHeavyJpeg,
        ] {
            assert_adr0008_clean(v.log_tag());
        }
        for s in [
            PrnuCalibrationStatus::Calibrated,
            PrnuCalibrationStatus::AbstainInsufficientFrames,
            PrnuCalibrationStatus::AbstainInsufficientSensorSignal,
            PrnuCalibrationStatus::AbstainHeavyCompression,
        ] {
            assert_adr0008_clean(s.log_tag());
        }
    }

    #[test]
    fn extract_centered_crop_aligns_to_mcu_boundaries() {
        let mark_origin = |w: usize, h: usize| -> Vec<u8> {
            let mut img = vec![0u8; w * h];
            for y in 0..h {
                for x in 0..w {
                    img[y * w + x] = ((x & 0x0F) | ((y & 0x0F) << 4)) as u8;
                }
            }
            img
        };

        // 290x290 -> 256 with whiten_16x16=true aligns (x0=16, y0=16).
        let img290 = mark_origin(290, 290);
        let c16 = extract_centered_crop_f64(&img290, 290, 290, 256, true);
        assert_eq!(c16[0] as u8, 0, "expected 16x16-aligned origin on 290x290");

        // 272x264 -> 256 with whiten_16x16=true falls back cleanly to 8x8 alignment (x0=8, y0=0).
        let img272 = mark_origin(272, 264);
        let c_asym = extract_centered_crop_f64(&img272, 272, 264, 256, true);
        assert_eq!(
            c_asym[0] as u8, 8,
            "expected 8x8-aligned origin (8,0) on 272x264"
        );

        // 274x274 -> 256 with whiten_16x16=false aligns to 8x8 (x0=8, y0=8).
        let img274 = mark_origin(274, 274);
        let c8 = extract_centered_crop_f64(&img274, 274, 274, 256, false);
        assert_eq!(
            c8[0] as u8, 0x88,
            "expected 8x8-aligned origin (8,8) on 274x274"
        );
    }
}

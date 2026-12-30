// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! MJPEG-safe passive RGB forensics, native-scale bounded zero-pad 2D polar FFT,
//! stride-2 skin-tone-invariant chrominance descriptors, and `#1155` flat-skin
//! masked Immerkaer dim-room noise routing (`Module 4A-1` & Section 3.5).
//!
//! Pure CPU-only deterministic `f64`/`f32` implementation (zero `unsafe`, zero
//! RNG, zero new crates; reuses workspace `rustfft` and [`InverseCrfLut`]).

use std::f64::consts::PI;
use std::sync::{Arc, OnceLock};

use rustfft::{num_complex::Complex, Fft, FftPlanner};

use crate::radiometry::{CodeRange, InverseCrfLut, InverseCrfModel};

/// Maximum square FFT grid side (`128x128`) for native-scale passive RGB forensics.
pub const FORENSICS_FFT_N: usize = 128;

/// Small square FFT grid side (`64x64`) used for native patches `48..96`.
pub const FORENSICS_FFT_N_SMALL: usize = 64;

/// Minimum native 1:1 square patch side (`48 px`) required for spectral moire analysis.
pub const FORENSICS_FFT_MIN_PATCH: usize = 48;

const MIN_FRAME_SIDE: u32 = 64;
const MIN_BBOX_SIDE: f64 = 32.0;
const MIN_INNER_FACE_SIDE: usize = 24;
const MIN_BG_SIDE: usize = 32;
const MIN_ANNULUS_BINS: usize = 12;
const MIN_SLOPE_ANNULI: usize = 5;
const MIN_NON_CARDINAL_WEDGES: usize = 5;
const MIN_VALID_NOISE_BLOCKS: usize = 8;
const MIN_INTERIOR_CHROMA_CELLS: usize = 4;
const SPECULAR_U8_MIN: u8 = 245;
const SPECULAR_LUMA_MAX: f64 = 245.0;
const DARK_CRUSH_LUMA_MAX: f64 = 5.0;
const MAD_TO_SIGMA: f64 = 1.4826;
/// Exact Immerkaer 3x3 AWGN unbiased std constant: `sqrt(pi / 2) / 6.0`.
const IMMERKAER_STD_SCALE: f64 = 0.208_885_689_552_583_38;

/// Configuration for [`analyze_rgb_forensics`] and [`estimate_dim_room_noise`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RgbForensicsConfig {
    /// Notch 16x16 4:2:0 MCU lattice harmonics in addition to 8x8 JPEG block lines.
    pub mjpeg_mcu16_notch: bool,
    /// Minimum valid 2x2 non-specular skin cells required for chroma covariance.
    pub min_valid_chroma_cells: usize,
    /// Noise threshold (code units) separating `Clean` from `ElevatedAttenuate`.
    pub noise_clean_max: f64,
    /// Noise threshold (code units) separating `ElevatedAttenuate` from `NoiseDominatedAbstain`.
    pub noise_abstain_min: f64,
    /// Face SNR floor below which `PadVit` enters `ElevatedAttenuate`.
    pub snr_clean_min: f64,
    /// Face SNR floor below which `PadVit` enters `NoiseDominatedAbstain`.
    pub snr_abstain_max: f64,
}

impl Default for RgbForensicsConfig {
    fn default() -> Self {
        Self {
            mjpeg_mcu16_notch: true,
            min_valid_chroma_cells: 64,
            noise_clean_max: 4.5,
            noise_abstain_min: 12.0,
            snr_clean_min: 12.0,
            snr_abstain_max: 5.0,
        }
    }
}

impl RgbForensicsConfig {
    fn is_valid(&self) -> bool {
        self.noise_clean_max.is_finite()
            && self.noise_abstain_min.is_finite()
            && self.snr_clean_min.is_finite()
            && self.snr_abstain_max.is_finite()
            && self.noise_clean_max >= 0.0
            && self.noise_abstain_min > self.noise_clean_max
            && self.snr_abstain_max >= 0.0
            && self.snr_clean_min > self.snr_abstain_max
    }
}

/// Three-tier `#1155` dim-room reliability routing classification for `PadVit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadVitNoiseTier {
    /// Clean capture (`effective_sensor_sigma < 4.5` and `face_snr >= 12.0`); full weight `1.0`.
    Clean,
    /// Elevated high-gain dim-room noise; attenuated reliability weight in `[0.15, 1.0)`.
    ElevatedAttenuate,
    /// Noise-dominated capture (`effective_sensor_sigma >= 12.0` or `face_snr < 5.0`); weight `0.0`.
    NoiseDominatedAbstain,
}

impl PadVitNoiseTier {
    /// Compact `ADR-0008`-clean log tag for shadow telemetry formatting.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::ElevatedAttenuate => "atten",
            Self::NoiseDominatedAbstain => "abstain",
        }
    }
}

/// Output of the `#1155` flat-skin masked Immerkaer noise estimator and 3-tier `PadVit` router.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DimRoomNoiseEstimate {
    /// Median Immerkaer sigma (0..255 luma units) on lowest-gradient 30% face 8x8 blocks.
    pub face_sigma_flat: f64,
    /// Median Immerkaer sigma on highest-gradient 30% face 8x8 blocks.
    pub face_sigma_high: f64,
    /// Texture ratio `face_sigma_high / max(face_sigma_flat, 0.25)`.
    pub texture_ratio: f64,
    /// Background lowest-gradient 30% Immerkaer sigma (sRGB units) when `bg_available`.
    pub bg_sigma_flat: Option<f64>,
    /// Linearized-radiance flat-block Immerkaer sigma on face.
    pub face_sigma_lin: f64,
    /// Linearized-radiance flat-block Immerkaer sigma on background when `bg_available`.
    pub bg_sigma_lin: Option<f64>,
    /// True only when linearized cross-check unambiguously flags a bright-room noise-sprayed print.
    pub noise_spray_detected: bool,
    /// Effective sensor noise driver (sRGB code units) after backlit-safe anti-noise-spray check.
    pub effective_sensor_sigma: f64,
    /// Face interior median luma (0..255).
    pub face_luma_p50: f64,
    /// Face SNR `face_luma_p50 / max(effective_sensor_sigma, 0.5)`.
    pub face_snr: f64,
    /// Three-tier `PadVit` routing classification.
    pub pad_vit_tier: PadVitNoiseTier,
    /// Smooth `PadVit` reliability weight in `[0.0, 1.0]`.
    pub pad_vit_reliability_w: f64,
}

/// Passive RGB forensics and `#1155` noise routing report for one RGB8 frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RgbForensicsReport {
    /// Effective native 1:1 patch side used for FFT (`0` if abstained with `M_eff < 48`, else `48..=128`).
    pub fft_patch_side: usize,
    /// True when a valid disjoint background rectangle existed outside the face bbox.
    pub bg_available: bool,
    /// Azimuthal robust narrowband moire peak excess on face (`None` if `M_eff < 48`).
    pub moire_peak_excess_face: Option<f64>,
    /// Face-minus-background differential moire peak excess when `bg_available`.
    pub delta_moire_peak_excess: Option<f64>,
    /// Mid-band radial spectral slope on face (`None` if `M_eff < 48` or `< 5` annuli).
    pub spectral_slope_face: Option<f64>,
    /// Face-minus-background differential radial spectral slope when `bg_available`.
    pub delta_spectral_slope: Option<f64>,
    /// Non-cardinal angular anisotropy on face (`None` if `M_eff < 48`).
    pub angular_anisotropy_face: Option<f64>,
    /// Specular near-white fraction (`max(R, G, B) >= 245`) inside face interior.
    pub specular_frac_face: f64,
    /// Coarse stride-2 chroma-to-luma gradient variance ratio.
    pub chroma_to_luma_ratio: Option<f64>,
    /// Luminance-weighted skin chroma covariance effective rank in `[1.0, 2.0]`.
    pub skin_chroma_eff_rank: Option<f64>,
    /// Minor-to-major chroma eigenvalue ratio `lambda2 / (lambda1 + eps)` in `[0.0, 1.0]`.
    pub skin_chroma_eig_ratio: Option<f64>,
    /// Specular-masked short-wave blue shadow-to-lit chromaticity ratio.
    pub blue_shadow_ratio: Option<f64>,
    /// Background-to-face median luma ratio (`bg_luma_p50 / max(face_luma_p50, 1.0)`).
    pub bg_to_face_luma_ratio: Option<f64>,
    /// Flat-skin masked Immerkaer dim-room noise estimate and `PadVit` routing tier.
    pub noise: Option<DimRoomNoiseEstimate>,
}

#[derive(Clone, Copy, Debug)]
struct Rect {
    x0: usize,
    y0: usize,
    w: usize,
    h: usize,
}

#[derive(Clone, Copy, Debug)]
struct Regions {
    width: usize,
    face: Rect,
    bg: Option<Rect>,
}

#[derive(Clone, Copy, Debug)]
struct FftRegime {
    n: usize,
    m_eff: usize,
    j8: i32,
    j16: i32,
    h_notch: i32,
    r_pt: i32,
}

#[derive(Clone, Copy, Debug)]
struct PatchSpectrumStats {
    moire_peak_excess: Option<f64>,
    spectral_slope: Option<f64>,
    angular_anisotropy: Option<f64>,
}

#[derive(Clone, Copy, Debug)]
struct ChromaStats {
    specular_frac: f64,
    chroma_to_luma_ratio: Option<f64>,
    skin_chroma_eff_rank: Option<f64>,
    skin_chroma_eig_ratio: Option<f64>,
    blue_shadow_ratio: Option<f64>,
}

#[derive(Clone, Copy, Debug)]
struct BlockNoiseStats {
    sigma_flat: f64,
    sigma_high: f64,
    sigma_lin_flat: f64,
}

fn srgb_lut() -> &'static InverseCrfLut {
    static LUT: OnceLock<InverseCrfLut> = OnceLock::new();
    LUT.get_or_init(|| {
        InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0)
    })
}

fn fft_plan(n: usize) -> Option<Arc<dyn Fft<f32>>> {
    static PLAN_64: OnceLock<Arc<dyn Fft<f32>>> = OnceLock::new();
    static PLAN_128: OnceLock<Arc<dyn Fft<f32>>> = OnceLock::new();
    match n {
        FORENSICS_FFT_N_SMALL => {
            Some(Arc::clone(PLAN_64.get_or_init(|| {
                FftPlanner::<f32>::new().plan_fft_forward(FORENSICS_FFT_N_SMALL)
            })))
        }
        FORENSICS_FFT_N => {
            Some(Arc::clone(PLAN_128.get_or_init(|| {
                FftPlanner::<f32>::new().plan_fft_forward(FORENSICS_FFT_N)
            })))
        }
        _ => None,
    }
}

#[inline]
fn bt601_luma(r: u8, g: u8, b: u8) -> f64 {
    0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)
}

#[inline]
fn rec709_linear_luma(lut: &InverseCrfLut, r: u8, g: u8, b: u8) -> f64 {
    0.2126 * f64::from(lut.lookup(r))
        + 0.7152 * f64::from(lut.lookup(g))
        + 0.0722 * f64::from(lut.lookup(b))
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

fn validate_and_extract_regions(
    rgb: &[u8],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
) -> Option<Regions> {
    if width < MIN_FRAME_SIDE || height < MIN_FRAME_SIDE {
        return None;
    }
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    let expected_len = w.checked_mul(h)?.checked_mul(3)?;
    if rgb.len() < expected_len || !bbox.iter().all(|v| v.is_finite()) {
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
    if bw < MIN_BBOX_SIDE || bh < MIN_BBOX_SIDE {
        return None;
    }

    // Face-interior skin core: 12.5% horizontal / 10.0% vertical inset.
    let xf0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let xf1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    let yf0 = (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize;
    let yf1 = (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize;
    if xf1 <= xf0 || yf1 <= yf0 {
        return None;
    }
    let fw = xf1 - xf0;
    let fh = yf1 - yf0;
    if fw < MIN_INNER_FACE_SIDE || fh < MIN_INNER_FACE_SIDE {
        return None;
    }
    let face = Rect {
        x0: xf0,
        y0: yf0,
        w: fw,
        h: fh,
    };

    // Candidate disjoint background rectangles strictly outside bbox + 8% guard margin.
    let bx0_i = bx0.floor().clamp(0.0, wf) as usize;
    let by0_i = by0.floor().clamp(0.0, hf) as usize;
    let bx1_i = bx1.ceil().clamp(0.0, wf) as usize;
    let by1_i = by1.ceil().clamp(0.0, hf) as usize;
    let mx = (0.08 * bw).ceil() as usize;
    let my = (0.08 * bh).ceil() as usize;

    let left_w = bx0_i.saturating_sub(mx);
    let flank_h = by1_i.saturating_sub(by0_i);
    let right_x0 = bx1_i.saturating_add(mx).min(w);
    let right_w = w.saturating_sub(right_x0);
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
            w,
            h: top_h,
        },
    ];

    let face_area = (fw as u128) * (fh as u128);
    let mut best_bg: Option<Rect> = None;
    let mut best_min_side: usize = 0;
    for cand in candidates {
        let area = (cand.w as u128) * (cand.h as u128);
        if cand.w >= MIN_BG_SIDE && cand.h >= MIN_BG_SIDE && area * 4 >= face_area {
            let min_side = cand.w.min(cand.h);
            // Strict `>` preserves deterministic tie-breaking order: left, right, top.
            if best_bg.is_none() || min_side > best_min_side {
                best_bg = Some(cand);
                best_min_side = min_side;
            }
        }
    }

    Some(Regions {
        width: w,
        face,
        bg: best_bg,
    })
}

fn select_fft_regime(m_raw: usize) -> Option<FftRegime> {
    if m_raw < FORENSICS_FFT_MIN_PATCH {
        None
    } else if m_raw < FORENSICS_FFT_N_SMALL {
        Some(FftRegime {
            n: FORENSICS_FFT_N_SMALL,
            m_eff: m_raw,
            j8: 8,
            j16: 4,
            h_notch: 1,
            r_pt: 1,
        })
    } else if m_raw < 96 {
        // Exact native 64x64 center-crop (1.00x zero-pad ratio -> zero Hann broadening).
        Some(FftRegime {
            n: FORENSICS_FFT_N_SMALL,
            m_eff: FORENSICS_FFT_N_SMALL,
            j8: 8,
            j16: 4,
            h_notch: 1,
            r_pt: 1,
        })
    } else if m_raw < FORENSICS_FFT_N {
        Some(FftRegime {
            n: FORENSICS_FFT_N,
            m_eff: m_raw,
            j8: 16,
            j16: 8,
            h_notch: 1,
            r_pt: 2,
        })
    } else {
        Some(FftRegime {
            n: FORENSICS_FFT_N,
            m_eff: FORENSICS_FFT_N,
            j8: 16,
            j16: 8,
            h_notch: 1,
            r_pt: 1,
        })
    }
}

#[inline]
fn is_valid_fft_bin(su: i32, sv: i32, regime: FftRegime, mcu16: bool) -> bool {
    let n_f = regime.n as f64;
    let m_f = regime.m_eff as f64;
    let rho_min = (2.5 * n_f / m_f).max(5.0);
    let rho_max = 0.47 * n_f;
    let rho = (f64::from(su) * f64::from(su) + f64::from(sv) * f64::from(sv)).sqrt();
    if rho < rho_min || rho > rho_max {
        return false;
    }

    let au = su.abs();
    let av = sv.abs();
    let card_half = 2.max(regime.h_notch);
    if au <= card_half || av <= card_half {
        return false;
    }

    // JPEG 8x8 block-grid harmonic lines.
    for k in 1..=4 {
        let freq = k * regime.j8;
        if (au - freq).abs() <= regime.h_notch || (av - freq).abs() <= regime.h_notch {
            return false;
        }
    }

    // Broadened 2D 8x8 crossings when zero-padded with r_pt > h_notch.
    if regime.m_eff < regime.n && regime.r_pt > regime.h_notch {
        for k1 in 1..=4 {
            if (au - k1 * regime.j8).abs() <= regime.r_pt {
                for k2 in 1..=4 {
                    if (av - k2 * regime.j8).abs() <= regime.r_pt {
                        return false;
                    }
                }
            }
        }
    }

    // JPEG 16x16 4:2:0 MCU lattice points + compact cardinal-adjacent guard when zero-padded.
    if mcu16 {
        for k1 in 0..=8 {
            if (au - k1 * regime.j16).abs() <= regime.r_pt {
                let k1_odd = (k1 & 1) == 1;
                for k2 in 0..=8 {
                    if (k1_odd || (k2 & 1) == 1) && (av - k2 * regime.j16).abs() <= regime.r_pt {
                        return false;
                    }
                }
            }
        }

        if regime.m_eff < regime.n {
            let g_h = regime.h_notch.max(regime.r_pt);
            let card_guard = g_h + 2;
            for k in [1, 3, 5, 7] {
                let freq = k * regime.j16;
                if ((au - freq).abs() <= g_h && av <= card_guard)
                    || ((av - freq).abs() <= g_h && au <= card_guard)
                {
                    return false;
                }
            }
        }
    }

    true
}

fn analyze_patch_fft(
    rgb: &[u8],
    frame_w: usize,
    rect: Rect,
    regime: FftRegime,
    mcu16: bool,
) -> Option<PatchSpectrumStats> {
    let n = regime.n;
    let m = regime.m_eff;
    if rect.w < m || rect.h < m || m < 2 {
        return None;
    }
    let fft = fft_plan(n)?;
    let px0 = rect.x0 + (rect.w - m) / 2;
    let py0 = rect.y0 + (rect.h - m) / 2;

    // Extract native 1:1 BT.601 luma patch and subtract DC mean.
    let mut patch = vec![0.0f64; m * m];
    let mut sum = 0.0f64;
    for y in 0..m {
        let row_base = (py0 + y) * frame_w + px0;
        for x in 0..m {
            let off = (row_base + x) * 3;
            let luma = bt601_luma(rgb[off], rgb[off + 1], rgb[off + 2]);
            patch[y * m + x] = luma;
            sum += luma;
        }
    }
    let mean = sum / ((m * m) as f64);

    // Exact separable 2D Hann window placed into [0..m, 0..m] of zero-padded N x N grid.
    let denom_m = (m - 1) as f64;
    let hann: Vec<f64> = (0..m)
        .map(|i| 0.5 - 0.5 * (2.0 * PI * (i as f64) / denom_m).cos())
        .collect();

    let mut buf = vec![Complex::new(0.0f32, 0.0f32); n * n];
    for y in 0..m {
        let wy = hann[y];
        let src_row = y * m;
        let dst_row = y * n;
        for x in 0..m {
            let v = (patch[src_row + x] - mean) * wy * hann[x];
            buf[dst_row + x] = Complex::new(v as f32, 0.0f32);
        }
    }

    // 2D forward FFT (rows then columns) with single reusable scratch buffer.
    let mut scratch = vec![Complex::new(0.0f32, 0.0f32); fft.get_inplace_scratch_len()];
    for y in 0..n {
        fft.process_with_scratch(&mut buf[y * n..(y + 1) * n], &mut scratch);
    }
    let mut col = vec![Complex::new(0.0f32, 0.0f32); n];
    for x in 0..n {
        for y in 0..n {
            col[y] = buf[y * n + x];
        }
        fft.process_with_scratch(&mut col, &mut scratch);
        for y in 0..n {
            buf[y * n + x] = col[y];
        }
    }

    let n_f = n as f64;
    let rho_min = (2.5 * n_f / (m as f64)).max(5.0);
    let rho_max = 0.47 * n_f;
    let n_annuli = (((rho_max - rho_min) / 2.0).ceil() as usize).max(1);
    let mut annuli_mags: Vec<Vec<f64>> = vec![Vec::new(); n_annuli];
    let mut wedge_log_mags: [Vec<f64>; 12] = std::array::from_fn(|_| Vec::new());

    let half_n = n / 2;
    for v in 0..n {
        let sv = if v <= half_n {
            v as i32
        } else {
            v as i32 - n as i32
        };
        let row_off = v * n;
        for u in 0..n {
            let su = if u <= half_n {
                u as i32
            } else {
                u as i32 - n as i32
            };
            if !is_valid_fft_bin(su, sv, regime, mcu16) {
                continue;
            }
            let mag = f64::from(buf[row_off + u].norm());
            if !mag.is_finite() {
                continue;
            }
            let rho = (f64::from(su) * f64::from(su) + f64::from(sv) * f64::from(sv)).sqrt();
            let ann = (((rho - rho_min) / 2.0).floor().max(0.0) as usize).min(n_annuli - 1);
            annuli_mags[ann].push(mag);

            let mut theta = f64::from(sv).atan2(f64::from(su));
            if theta < 0.0 {
                theta += PI;
            }
            if theta >= PI {
                theta -= PI;
            }
            let shifted_deg = (theta.to_degrees() + 7.5).rem_euclid(180.0);
            let w_idx = ((shifted_deg / 15.0).floor() as usize).min(11);
            if w_idx != 0 && w_idx != 6 {
                wedge_log_mags[w_idx].push((mag + 1e-6).ln());
            }
        }
    }

    // 1. Azimuthal robust narrowband moire peak excess (R_p) and
    // 2. Mid-band radial spectral slope (alpha).
    let slope_lo = (8.0 * n_f / 128.0).max(rho_min);
    let slope_hi = 44.0 * n_f / 128.0;
    let mut max_z = f64::NEG_INFINITY;
    let mut has_annulus = false;
    let mut slope_pts: Vec<(f64, f64)> = Vec::new();
    let mut dev_buf: Vec<f64> = Vec::new();
    let mut pow_buf: Vec<f64> = Vec::new();

    for (a, mags) in annuli_mags.iter_mut().enumerate() {
        if mags.len() < MIN_ANNULUS_BINS {
            continue;
        }
        let max_mag = mags.iter().copied().fold(0.0f64, f64::max);
        let Some(med_mag) = median_f64(mags) else {
            continue;
        };
        dev_buf.clear();
        dev_buf.extend(mags.iter().map(|&x| (x - med_mag).abs()));
        let Some(mad) = median_f64(&mut dev_buf) else {
            continue;
        };
        let s_a = MAD_TO_SIGMA * mad;
        let denom = s_a.max(1e-3 * med_mag + 1e-6);
        let z_a = (max_mag - med_mag) / denom;
        if z_a.is_finite() {
            has_annulus = true;
            if z_a > max_z {
                max_z = z_a;
            }
        }

        let rho_a = rho_min + (a as f64 + 0.5) * 2.0;
        if rho_a >= slope_lo && rho_a <= slope_hi {
            pow_buf.clear();
            pow_buf.extend(mags.iter().map(|&x| x * x));
            if let Some(med_pow) = median_f64(&mut pow_buf) {
                let lx = rho_a.ln();
                let ly = (med_pow + 1e-12).ln();
                if lx.is_finite() && ly.is_finite() {
                    slope_pts.push((lx, ly));
                }
            }
        }
    }

    let moire_peak_excess = if has_annulus && max_z.is_finite() {
        Some(max_z)
    } else {
        None
    };

    let spectral_slope = if slope_pts.len() >= MIN_SLOPE_ANNULI {
        let count = slope_pts.len() as f64;
        let mean_x = slope_pts.iter().map(|&(x, _)| x).sum::<f64>() / count;
        let mean_y = slope_pts.iter().map(|&(_, y)| y).sum::<f64>() / count;
        let mut sxx = 0.0f64;
        let mut sxy = 0.0f64;
        for &(x, y) in &slope_pts {
            let dx = x - mean_x;
            let dy = y - mean_y;
            sxx += dx * dx;
            sxy += dx * dy;
        }
        if sxx > 1e-12 {
            let alpha = -sxy / sxx;
            alpha.is_finite().then_some(alpha)
        } else {
            None
        }
    } else {
        None
    };

    // 3. Non-cardinal angular anisotropy (A_theta) over the 10 non-cardinal wedges.
    let mut wedge_meds: Vec<f64> = Vec::with_capacity(10);
    for (w_idx, logs) in wedge_log_mags.iter_mut().enumerate() {
        if w_idx == 0 || w_idx == 6 || logs.is_empty() {
            continue;
        }
        if let Some(med) = median_f64(logs) {
            wedge_meds.push(med);
        }
    }
    let angular_anisotropy = if wedge_meds.len() >= MIN_NON_CARDINAL_WEDGES {
        let max_e = wedge_meds.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        if let Some(med_e) = median_f64(&mut wedge_meds) {
            let mut wedge_devs: Vec<f64> = wedge_meds.iter().map(|&e| (e - med_e).abs()).collect();
            median_f64(&mut wedge_devs).and_then(|mad_e| {
                let a_theta = (max_e - med_e) / (MAD_TO_SIGMA * mad_e).max(1e-3);
                a_theta.is_finite().then_some(a_theta)
            })
        } else {
            None
        }
    } else {
        None
    };

    Some(PatchSpectrumStats {
        moire_peak_excess,
        spectral_slope,
        angular_anisotropy,
    })
}

fn analyze_chroma_face(
    rgb: &[u8],
    frame_w: usize,
    face: Rect,
    min_valid_cells: usize,
) -> ChromaStats {
    let lut = srgb_lut();
    let mut spec_stride = 1usize;
    while face
        .w
        .div_ceil(spec_stride)
        .saturating_mul(face.h.div_ceil(spec_stride))
        > 16_384
    {
        spec_stride += 1;
    }
    let mut total_px = 0usize;
    let mut spec_px = 0usize;
    for y in (face.y0..(face.y0 + face.h)).step_by(spec_stride) {
        let row = y * frame_w;
        for x in (face.x0..(face.x0 + face.w)).step_by(spec_stride) {
            let off = (row + x) * 3;
            total_px += 1;
            if rgb[off].max(rgb[off + 1]).max(rgb[off + 2]) >= SPECULAR_U8_MIN {
                spec_px += 1;
            }
        }
    }
    let specular_frac = if total_px > 0 {
        spec_px as f64 / total_px as f64
    } else {
        0.0
    };

    // Even-aligned stride-2 (2x2 box-averaged) chroma grid matching native 4:2:0 MCU parity,
    // with integer cell stride bounding allocations on large 1080p+ face ROIs.
    let xc0 = face.x0 + (face.x0 & 1);
    let yc0 = face.y0 + (face.y0 & 1);
    let raw_w2 = (face.x0 + face.w).saturating_sub(xc0) / 2;
    let raw_h2 = (face.y0 + face.h).saturating_sub(yc0) / 2;
    let mut cell_stride = 1usize;
    while raw_w2
        .div_ceil(cell_stride)
        .saturating_mul(raw_h2.div_ceil(cell_stride))
        > 6_400
    {
        cell_stride += 1;
    }
    let w2 = raw_w2.div_ceil(cell_stride);
    let h2 = raw_h2.div_ceil(cell_stride);
    let grid_len = w2 * h2;
    if grid_len == 0 {
        return ChromaStats {
            specular_frac,
            chroma_to_luma_ratio: None,
            skin_chroma_eff_rank: None,
            skin_chroma_eig_ratio: None,
            blue_shadow_ratio: None,
        };
    }

    let mut y2 = vec![0.0f64; grid_len];
    let mut cb2 = vec![0.0f64; grid_len];
    let mut cr2 = vec![0.0f64; grid_len];
    let mut b_chrom = vec![0.0f64; grid_len];
    let mut valid = vec![false; grid_len];
    let mut valid_count = 0usize;

    for cy in 0..h2 {
        let sy0 = yc0 + cy * cell_stride * 2;
        let sy1 = sy0 + 1;
        let row0 = sy0 * frame_w;
        let row1 = sy1 * frame_w;
        let dst_row = cy * w2;
        for cx in 0..w2 {
            let sx0 = xc0 + cx * cell_stride * 2;
            let sx1 = sx0 + 1;
            let offs = [
                (row0 + sx0) * 3,
                (row0 + sx1) * 3,
                (row1 + sx0) * 3,
                (row1 + sx1) * 3,
            ];
            let mut any_spec = false;
            let mut r_sum = 0.0f64;
            let mut g_sum = 0.0f64;
            let mut b_sum = 0.0f64;
            let mut r_lin_sum = 0.0f64;
            let mut g_lin_sum = 0.0f64;
            let mut b_lin_sum = 0.0f64;
            for o in offs {
                let (r, g, b) = (rgb[o], rgb[o + 1], rgb[o + 2]);
                if r.max(g).max(b) >= SPECULAR_U8_MIN {
                    any_spec = true;
                }
                r_sum += f64::from(r);
                g_sum += f64::from(g);
                b_sum += f64::from(b);
                r_lin_sum += f64::from(lut.lookup(r));
                g_lin_sum += f64::from(lut.lookup(g));
                b_lin_sum += f64::from(lut.lookup(b));
            }
            let r_avg = 0.25 * r_sum;
            let g_avg = 0.25 * g_sum;
            let b_avg = 0.25 * b_sum;
            let y_val = 0.299 * r_avg + 0.587 * g_avg + 0.114 * b_avg;
            let idx = dst_row + cx;
            y2[idx] = y_val;
            cb2[idx] = 128.0 - 0.168_736 * r_avg - 0.331_264 * g_avg + 0.5 * b_avg;
            cr2[idx] = 128.0 + 0.5 * r_avg - 0.418_688 * g_avg - 0.081_312 * b_avg;
            let r_l = 0.25 * r_lin_sum;
            let g_l = 0.25 * g_lin_sum;
            let b_l = 0.25 * b_lin_sum;
            b_chrom[idx] = b_l / (r_l + g_l + b_l + 1e-4);
            if !any_spec && y_val >= 16.0 {
                valid[idx] = true;
                valid_count += 1;
            }
        }
    }

    if valid_count < min_valid_cells.max(1) {
        return ChromaStats {
            specular_frac,
            chroma_to_luma_ratio: None,
            skin_chroma_eff_rank: None,
            skin_chroma_eig_ratio: None,
            blue_shadow_ratio: None,
        };
    }

    // 1. Coarse stride-2 chroma-to-luma gradient variance ratio.
    // When cell_stride > 1 (1080p+ face ROIs), evaluate the four native adjacent
    // 2x2 cells (+/-2 px) around each sampled center so central differences keep
    // an exact 4-px spatial span instead of scaling to 4 * cell_stride pixels.
    let eval_2x2_ycbcr_valid = |sx0: usize, sy0: usize| -> Option<(f64, f64, f64)> {
        let row0 = sy0 * frame_w;
        let row1 = (sy0 + 1) * frame_w;
        let offs = [
            (row0 + sx0) * 3,
            (row0 + sx0 + 1) * 3,
            (row1 + sx0) * 3,
            (row1 + sx0 + 1) * 3,
        ];
        let mut r_sum = 0.0f64;
        let mut g_sum = 0.0f64;
        let mut b_sum = 0.0f64;
        for o in offs {
            let (r, g, b) = (rgb[o], rgb[o + 1], rgb[o + 2]);
            if r.max(g).max(b) >= SPECULAR_U8_MIN {
                return None;
            }
            r_sum += f64::from(r);
            g_sum += f64::from(g);
            b_sum += f64::from(b);
        }
        let r_avg = 0.25 * r_sum;
        let g_avg = 0.25 * g_sum;
        let b_avg = 0.25 * b_sum;
        let y_val = 0.299 * r_avg + 0.587 * g_avg + 0.114 * b_avg;
        if y_val < 16.0 {
            return None;
        }
        let cb_val = 128.0 - 0.168_736 * r_avg - 0.331_264 * g_avg + 0.5 * b_avg;
        let cr_val = 128.0 + 0.5 * r_avg - 0.418_688 * g_avg - 0.081_312 * b_avg;
        Some((y_val, cb_val, cr_val))
    };

    let mut gy_x_sum = 0.0f64;
    let mut gy_y_sum = 0.0f64;
    let mut gcb_x_sum = 0.0f64;
    let mut gcb_y_sum = 0.0f64;
    let mut gcr_x_sum = 0.0f64;
    let mut gcr_y_sum = 0.0f64;
    let mut gy_x_sq = 0.0f64;
    let mut gy_y_sq = 0.0f64;
    let mut gcb_x_sq = 0.0f64;
    let mut gcb_y_sq = 0.0f64;
    let mut gcr_x_sq = 0.0f64;
    let mut gcr_y_sq = 0.0f64;
    let mut interior_cnt = 0usize;

    if cell_stride == 1 {
        if w2 >= 3 && h2 >= 3 {
            for cy in 1..(h2 - 1) {
                let row = cy * w2;
                let row_u = (cy - 1) * w2;
                let row_d = (cy + 1) * w2;
                for cx in 1..(w2 - 1) {
                    let c = row + cx;
                    let l = c - 1;
                    let r = c + 1;
                    let u = row_u + cx;
                    let d = row_d + cx;
                    if !(valid[c] && valid[l] && valid[r] && valid[u] && valid[d]) {
                        continue;
                    }
                    let dyx = y2[r] - y2[l];
                    let dyy = y2[d] - y2[u];
                    let dcbx = cb2[r] - cb2[l];
                    let dcby = cb2[d] - cb2[u];
                    let dcrx = cr2[r] - cr2[l];
                    let dcry = cr2[d] - cr2[u];

                    gy_x_sum += dyx;
                    gy_y_sum += dyy;
                    gy_x_sq += dyx * dyx;
                    gy_y_sq += dyy * dyy;

                    gcb_x_sum += dcbx;
                    gcb_y_sum += dcby;
                    gcb_x_sq += dcbx * dcbx;
                    gcb_y_sq += dcby * dcby;

                    gcr_x_sum += dcrx;
                    gcr_y_sum += dcry;
                    gcr_x_sq += dcrx * dcrx;
                    gcr_y_sq += dcry * dcry;
                    interior_cnt += 1;
                }
            }
        }
    } else if raw_w2 >= 3 && raw_h2 >= 3 {
        // Stagger sampled centers across all (cell_stride x cell_stride) residue pairs:
        // for any cell_stride s >= 2, writing cx = q * s + r yields ox = (r + cy) mod s
        // and oy = (cy + q) mod s, visiting every 2D phase (a, b) in [0..s)^2 uniformly
        // so periodic patterns (including exact period-s stripes) never phase-lock.
        for cy in 0..h2 {
            for cx in 0..w2 {
                let ox = (cx + cy) % cell_stride;
                let oy = (cy + (cx / cell_stride)) % cell_stride;
                let cx_raw = cx * cell_stride + ox;
                let cy_raw = cy * cell_stride + oy;
                if cx_raw == 0 || cx_raw + 1 >= raw_w2 || cy_raw == 0 || cy_raw + 1 >= raw_h2 {
                    continue;
                }
                let sx0 = xc0 + cx_raw * 2;
                let sy0 = yc0 + cy_raw * 2;
                if eval_2x2_ycbcr_valid(sx0, sy0).is_none() {
                    continue;
                }
                let (
                    Some((yl, cbl, crl)),
                    Some((yr, cbr, crr)),
                    Some((yu, cbu, cru)),
                    Some((yd, cbd, crd)),
                ) = (
                    eval_2x2_ycbcr_valid(sx0 - 2, sy0),
                    eval_2x2_ycbcr_valid(sx0 + 2, sy0),
                    eval_2x2_ycbcr_valid(sx0, sy0 - 2),
                    eval_2x2_ycbcr_valid(sx0, sy0 + 2),
                )
                else {
                    continue;
                };
                let dyx = yr - yl;
                let dyy = yd - yu;
                let dcbx = cbr - cbl;
                let dcby = cbd - cbu;
                let dcrx = crr - crl;
                let dcry = crd - cru;

                gy_x_sum += dyx;
                gy_y_sum += dyy;
                gy_x_sq += dyx * dyx;
                gy_y_sq += dyy * dyy;

                gcb_x_sum += dcbx;
                gcb_y_sum += dcby;
                gcb_x_sq += dcbx * dcbx;
                gcb_y_sq += dcby * dcby;

                gcr_x_sum += dcrx;
                gcr_y_sum += dcry;
                gcr_x_sq += dcrx * dcrx;
                gcr_y_sq += dcry * dcry;
                interior_cnt += 1;
            }
        }
    }

    let chroma_to_luma_ratio = if interior_cnt >= MIN_INTERIOR_CHROMA_CELLS {
        let inv_n = 1.0 / (interior_cnt as f64);
        let var_y = (gy_x_sq * inv_n - (gy_x_sum * inv_n).powi(2)).max(0.0)
            + (gy_y_sq * inv_n - (gy_y_sum * inv_n).powi(2)).max(0.0);
        let var_cb = (gcb_x_sq * inv_n - (gcb_x_sum * inv_n).powi(2)).max(0.0)
            + (gcb_y_sq * inv_n - (gcb_y_sum * inv_n).powi(2)).max(0.0);
        let var_cr = (gcr_x_sq * inv_n - (gcr_x_sum * inv_n).powi(2)).max(0.0)
            + (gcr_y_sq * inv_n - (gcr_y_sum * inv_n).powi(2)).max(0.0);
        let ratio = (var_cb + var_cr) / (var_y + 1.0);
        ratio.is_finite().then_some(ratio)
    } else {
        None
    };

    // 2. Luminance-weighted centered 2x2 skin chroma covariance effective rank.
    let mut w_sum = 0.0f64;
    let mut cb_wsum = 0.0f64;
    let mut cr_wsum = 0.0f64;
    for i in 0..grid_len {
        if !valid[i] {
            continue;
        }
        let w = (y2[i] / 255.0).clamp(0.05, 1.0).powi(2);
        w_sum += w;
        cb_wsum += w * cb2[i];
        cr_wsum += w * cr2[i];
    }

    let (skin_chroma_eff_rank, skin_chroma_eig_ratio) = if w_sum > 0.0 {
        let cb_bar = cb_wsum / w_sum;
        let cr_bar = cr_wsum / w_sum;
        let mut c_bb = 0.0f64;
        let mut c_br = 0.0f64;
        let mut c_rr = 0.0f64;
        for i in 0..grid_len {
            if !valid[i] {
                continue;
            }
            let w = (y2[i] / 255.0).clamp(0.05, 1.0).powi(2);
            let dcb = cb2[i] - cb_bar;
            let dcr = cr2[i] - cr_bar;
            c_bb += w * dcb * dcb;
            c_br += w * dcb * dcr;
            c_rr += w * dcr * dcr;
        }
        c_bb /= w_sum;
        c_br /= w_sum;
        c_rr /= w_sum;

        let tr = c_bb + c_rr;
        let disc = ((c_bb - c_rr).powi(2) + 4.0 * c_br * c_br).sqrt();
        let lam1 = (0.5 * (tr + disc)).max(0.0);
        let lam2 = (0.5 * (tr - disc)).max(0.0);
        let denom = lam1 + lam2 + 1e-9;
        let p1 = lam1 / denom;
        let p2 = lam2 / denom;
        let h1 = if p1 > 0.0 { -p1 * p1.ln() } else { 0.0 };
        let h2 = if p2 > 0.0 { -p2 * p2.ln() } else { 0.0 };
        let r_eff = (h1 + h2).exp().clamp(1.0, 2.0);
        let eig_ratio = (lam2 / (lam1 + 1e-9)).clamp(0.0, 1.0);
        (
            r_eff.is_finite().then_some(r_eff),
            eig_ratio.is_finite().then_some(eig_ratio),
        )
    } else {
        (None, None)
    };

    // 3. Specular-masked short-wave blue shadow chromaticity ratio (Lai & Tai 2016).
    let mut valid_y: Vec<f64> = Vec::with_capacity(valid_count);
    for i in 0..grid_len {
        if valid[i] {
            valid_y.push(y2[i]);
        }
    }
    valid_y.sort_unstable_by(f64::total_cmp);
    let blue_shadow_ratio = match (
        quantile_sorted_f64(&valid_y, 0.25),
        quantile_sorted_f64(&valid_y, 0.50),
        quantile_sorted_f64(&valid_y, 0.85),
    ) {
        (Some(q25), Some(q50), Some(q85)) => {
            let mut shadow_b = Vec::new();
            let mut lit_b = Vec::new();
            for i in 0..grid_len {
                if !valid[i] {
                    continue;
                }
                if y2[i] <= q25 {
                    shadow_b.push(b_chrom[i]);
                }
                if y2[i] >= q50 && y2[i] <= q85 {
                    lit_b.push(b_chrom[i]);
                }
            }
            match (median_f64(&mut shadow_b), median_f64(&mut lit_b)) {
                (Some(ms), Some(ml)) => {
                    let ratio = ((ms + 0.10) / (ml + 0.10)).clamp(0.25, 2.5);
                    ratio.is_finite().then_some(ratio)
                }
                _ => None,
            }
        }
        _ => None,
    };

    ChromaStats {
        specular_frac,
        chroma_to_luma_ratio,
        skin_chroma_eff_rank,
        skin_chroma_eig_ratio,
        blue_shadow_ratio,
    }
}

fn rect_median_luma(rgb: &[u8], frame_w: usize, rect: Rect) -> Option<f64> {
    let mut stride = 1usize;
    while rect
        .w
        .div_ceil(stride)
        .saturating_mul(rect.h.div_ceil(stride))
        > 16_384
    {
        stride += 1;
    }
    let cap = rect
        .w
        .div_ceil(stride)
        .saturating_mul(rect.h.div_ceil(stride));
    let mut vals = Vec::with_capacity(cap);
    for y in (rect.y0..(rect.y0 + rect.h)).step_by(stride) {
        let row = y * frame_w;
        for x in (rect.x0..(rect.x0 + rect.w)).step_by(stride) {
            let off = (row + x) * 3;
            vals.push(bt601_luma(rgb[off], rgb[off + 1], rgb[off + 2]));
        }
    }
    median_f64(&mut vals)
}

fn estimate_rect_block_noise(rgb: &[u8], frame_w: usize, rect: Rect) -> Option<BlockNoiseStats> {
    let lut = srgb_lut();
    let raw_bx_cnt = rect.w / 8;
    let raw_by_cnt = rect.h / 8;
    if raw_bx_cnt == 0 || raw_by_cnt == 0 {
        return None;
    }
    let mut block_stride = 1usize;
    while raw_bx_cnt
        .div_ceil(block_stride)
        .saturating_mul(raw_by_cnt.div_ceil(block_stride))
        > 512
    {
        block_stride += 1;
    }
    let bx_cnt = raw_bx_cnt.div_ceil(block_stride);
    let by_cnt = raw_by_cnt.div_ceil(block_stride);

    // (grad_k, block_idx, sigma_srgb, sigma_lin)
    let mut blocks: Vec<(f64, usize, f64, f64)> = Vec::with_capacity(bx_cnt * by_cnt);
    let mut block_y = [[0.0f64; 8]; 8];
    let mut block_lin = [[0.0f64; 8]; 8];
    let mut block_idx = 0usize;

    for by in 0..by_cnt {
        let y0 = rect.y0 + by * block_stride * 8;
        for bx in 0..bx_cnt {
            let x0 = rect.x0 + bx * block_stride * 8;
            let cur_idx = block_idx;
            block_idx += 1;

            let mut bad_px = 0usize;
            for ly in 0..8 {
                let row = (y0 + ly) * frame_w + x0;
                for lx in 0..8 {
                    let off = (row + lx) * 3;
                    let (r, g, b) = (rgb[off], rgb[off + 1], rgb[off + 2]);
                    let y_val = bt601_luma(r, g, b);
                    if y_val >= SPECULAR_LUMA_MAX || y_val <= DARK_CRUSH_LUMA_MAX {
                        bad_px += 1;
                    }
                    block_y[ly][lx] = y_val;
                    block_lin[ly][lx] = rec709_linear_luma(lut, r, g, b);
                }
            }
            // Discard blocks with > 10% saturated or black-crushed pixels (> 6 of 64).
            if bad_px * 10 > 64 {
                continue;
            }

            let mut grad_sum = 0.0f64;
            let mut imm_srgb_sum = 0.0f64;
            let mut imm_lin_sum = 0.0f64;
            for ly in 1..7 {
                for lx in 1..7 {
                    let tl = block_y[ly - 1][lx - 1];
                    let tc = block_y[ly - 1][lx];
                    let tr = block_y[ly - 1][lx + 1];
                    let ml = block_y[ly][lx - 1];
                    let mc = block_y[ly][lx];
                    let mr = block_y[ly][lx + 1];
                    let bl = block_y[ly + 1][lx - 1];
                    let bc = block_y[ly + 1][lx];
                    let br = block_y[ly + 1][lx + 1];

                    let gx = -tl + tr - 2.0 * ml + 2.0 * mr - bl + br;
                    let gy = -tl - 2.0 * tc - tr + bl + 2.0 * bc + br;
                    grad_sum += gx.abs() + gy.abs();

                    let f_srgb =
                        tl - 2.0 * tc + tr - 2.0 * ml + 4.0 * mc - 2.0 * mr + bl - 2.0 * bc + br;
                    imm_srgb_sum += f_srgb.abs();

                    let f_lin = block_lin[ly - 1][lx - 1] - 2.0 * block_lin[ly - 1][lx]
                        + block_lin[ly - 1][lx + 1]
                        - 2.0 * block_lin[ly][lx - 1]
                        + 4.0 * block_lin[ly][lx]
                        - 2.0 * block_lin[ly][lx + 1]
                        + block_lin[ly + 1][lx - 1]
                        - 2.0 * block_lin[ly + 1][lx]
                        + block_lin[ly + 1][lx + 1];
                    imm_lin_sum += f_lin.abs();
                }
            }

            let g_k = grad_sum / 36.0;
            let sigma_k = IMMERKAER_STD_SCALE * (imm_srgb_sum / 36.0);
            let sigma_k_lin = IMMERKAER_STD_SCALE * (imm_lin_sum / 36.0);
            if g_k.is_finite() && sigma_k.is_finite() && sigma_k_lin.is_finite() {
                blocks.push((g_k, cur_idx, sigma_k, sigma_k_lin));
            }
        }
    }

    if blocks.len() < MIN_VALID_NOISE_BLOCKS {
        return None;
    }

    blocks.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let n = blocks.len();
    let subset_len = ((n * 3) / 10).max(3).min(n);

    let mut flat_srgb: Vec<f64> = blocks[..subset_len].iter().map(|b| b.2).collect();
    let mut flat_lin: Vec<f64> = blocks[..subset_len].iter().map(|b| b.3).collect();
    let mut high_srgb: Vec<f64> = blocks[(n - subset_len)..].iter().map(|b| b.2).collect();

    Some(BlockNoiseStats {
        sigma_flat: median_f64(&mut flat_srgb)?,
        sigma_high: median_f64(&mut high_srgb)?,
        sigma_lin_flat: median_f64(&mut flat_lin)?,
    })
}

fn compute_dim_room_noise_with_regions(
    rgb: &[u8],
    regions: &Regions,
    face_luma_p50: f64,
    bg_luma_p50: Option<f64>,
    config: &RgbForensicsConfig,
) -> Option<DimRoomNoiseEstimate> {
    let face_stats = estimate_rect_block_noise(rgb, regions.width, regions.face)?;
    let bg_stats = regions
        .bg
        .and_then(|bg_rect| estimate_rect_block_noise(rgb, regions.width, bg_rect));

    let bg_sigma_flat = bg_stats.map(|s| s.sigma_flat);
    let bg_sigma_lin = bg_stats.map(|s| s.sigma_lin_flat);

    // Linearized, backlit-safe anti-noise-spray cross-check (Spec Section 3.5).
    // Also excludes dark faces (< 65.0) and smooth/bokeh mid-luma walls (bg_srgb < 0.40).
    let noise_spray_detected = match (bg_luma_p50, bg_sigma_lin, bg_sigma_flat) {
        (Some(bg_p50), Some(bg_lin), Some(bg_srgb)) => {
            face_luma_p50 >= 65.0
                && bg_p50 >= 20.0
                && bg_p50 <= 1.8 * face_luma_p50
                && bg_srgb >= 0.40
                && face_stats.sigma_lin_flat > 2.5 * bg_lin.max(1e-5)
        }
        _ => false,
    };

    let effective_sensor_sigma = match (noise_spray_detected, bg_sigma_flat) {
        (true, Some(bg_srgb)) => face_stats.sigma_flat.min(1.5 * bg_srgb),
        _ => face_stats.sigma_flat,
    };

    let face_snr = face_luma_p50 / effective_sensor_sigma.max(0.5);
    let (pad_vit_tier, pad_vit_reliability_w) = if effective_sensor_sigma
        >= config.noise_abstain_min
        || face_snr < config.snr_abstain_max
    {
        (PadVitNoiseTier::NoiseDominatedAbstain, 0.0)
    } else if effective_sensor_sigma < config.noise_clean_max && face_snr >= config.snr_clean_min {
        (PadVitNoiseTier::Clean, 1.0)
    } else {
        let w_sigma = (config.noise_abstain_min - effective_sensor_sigma)
            / (config.noise_abstain_min - config.noise_clean_max);
        let w_snr =
            (face_snr - config.snr_abstain_max) / (config.snr_clean_min - config.snr_abstain_max);
        (
            PadVitNoiseTier::ElevatedAttenuate,
            w_sigma.min(w_snr).clamp(0.15, 1.0),
        )
    };

    Some(DimRoomNoiseEstimate {
        face_sigma_flat: face_stats.sigma_flat,
        face_sigma_high: face_stats.sigma_high,
        texture_ratio: face_stats.sigma_high / face_stats.sigma_flat.max(0.25),
        bg_sigma_flat,
        face_sigma_lin: face_stats.sigma_lin_flat,
        bg_sigma_lin,
        noise_spray_detected,
        effective_sensor_sigma,
        face_luma_p50,
        face_snr,
        pad_vit_tier,
        pad_vit_reliability_w,
    })
}

/// Computes MJPEG-safe passive RGB forensics and `#1155` dim-room noise routing.
///
/// Returns `None` on invalid dimensions, truncated buffers, non-finite or degenerate
/// `bbox`, invalid `config`, or insufficient face-interior pixels. Zero `unsafe`,
/// zero RNG, deterministic `f64`.
#[must_use]
pub fn analyze_rgb_forensics(
    rgb: &[u8],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
    config: &RgbForensicsConfig,
) -> Option<RgbForensicsReport> {
    if !config.is_valid() {
        return None;
    }
    let regions = validate_and_extract_regions(rgb, width, height, bbox)?;
    let bg_available = regions.bg.is_some();

    let face_luma_p50 = rect_median_luma(rgb, regions.width, regions.face)?;
    let bg_luma_p50 = regions
        .bg
        .and_then(|bg_rect| rect_median_luma(rgb, regions.width, bg_rect));
    let bg_to_face_luma_ratio = bg_luma_p50.map(|bg_p50| bg_p50 / face_luma_p50.max(1.0));

    // Native-scale 1:1 FFT patch regime: pair apples-to-apples when background
    // has >= FORENSICS_FFT_MIN_PATCH side; otherwise keep face FFT and omit bg FFT.
    let face_m_raw = regions.face.w.min(regions.face.h).min(FORENSICS_FFT_N);
    let paired_bg = regions
        .bg
        .filter(|bg| bg.w.min(bg.h) >= FORENSICS_FFT_MIN_PATCH);
    let m_raw = match paired_bg {
        Some(bg) => face_m_raw.min(bg.w).min(bg.h),
        None => face_m_raw,
    };

    let (
        fft_patch_side,
        moire_peak_excess_face,
        delta_moire_peak_excess,
        spectral_slope_face,
        delta_spectral_slope,
        angular_anisotropy_face,
    ) = if let Some(regime) = select_fft_regime(m_raw) {
        let face_fft = analyze_patch_fft(
            rgb,
            regions.width,
            regions.face,
            regime,
            config.mjpeg_mcu16_notch,
        );
        let bg_fft = paired_bg.and_then(|bg_rect| {
            analyze_patch_fft(
                rgb,
                regions.width,
                bg_rect,
                regime,
                config.mjpeg_mcu16_notch,
            )
        });
        let rp_face = face_fft.and_then(|s| s.moire_peak_excess);
        let rp_bg = bg_fft.and_then(|s| s.moire_peak_excess);
        let alpha_face = face_fft.and_then(|s| s.spectral_slope);
        let alpha_bg = bg_fft.and_then(|s| s.spectral_slope);
        let aniso_face = face_fft.and_then(|s| s.angular_anisotropy);
        (
            regime.m_eff,
            rp_face,
            match (rp_face, rp_bg) {
                (Some(f), Some(b)) => Some(f - b),
                _ => None,
            },
            alpha_face,
            match (alpha_face, alpha_bg) {
                (Some(f), Some(b)) => Some(f - b),
                _ => None,
            },
            aniso_face,
        )
    } else {
        (0, None, None, None, None, None)
    };

    let chroma = analyze_chroma_face(
        rgb,
        regions.width,
        regions.face,
        config.min_valid_chroma_cells,
    );
    let noise =
        compute_dim_room_noise_with_regions(rgb, &regions, face_luma_p50, bg_luma_p50, config);

    Some(RgbForensicsReport {
        fft_patch_side,
        bg_available,
        moire_peak_excess_face,
        delta_moire_peak_excess,
        spectral_slope_face,
        delta_spectral_slope,
        angular_anisotropy_face,
        specular_frac_face: chroma.specular_frac,
        chroma_to_luma_ratio: chroma.chroma_to_luma_ratio,
        skin_chroma_eff_rank: chroma.skin_chroma_eff_rank,
        skin_chroma_eig_ratio: chroma.skin_chroma_eig_ratio,
        blue_shadow_ratio: chroma.blue_shadow_ratio,
        bg_to_face_luma_ratio,
        noise,
    })
}

/// Standalone `#1155` flat-skin masked Immerkaer estimator and 3-tier `PadVit` router.
///
/// Returns `None` on invalid dimensions, truncated buffers, non-finite or degenerate
/// `bbox`, invalid `config`, or fewer than 8 valid face-interior `8x8` blocks.
#[must_use]
pub fn estimate_dim_room_noise(
    rgb: &[u8],
    width: u32,
    height: u32,
    bbox: &[f32; 4],
    config: &RgbForensicsConfig,
) -> Option<DimRoomNoiseEstimate> {
    if !config.is_valid() {
        return None;
    }
    let regions = validate_and_extract_regions(rgb, width, height, bbox)?;
    let face_luma_p50 = rect_median_luma(rgb, regions.width, regions.face)?;
    let bg_luma_p50 = regions
        .bg
        .and_then(|bg_rect| rect_median_luma(rgb, regions.width, bg_rect));
    compute_dim_room_noise_with_regions(rgb, &regions, face_luma_p50, bg_luma_p50, config)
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
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_f64(&mut self) -> f64 {
            ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
        }

        fn next_gaussian(&mut self) -> f64 {
            let u1 = self.next_f64().max(1e-12);
            let u2 = self.next_f64();
            (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
        }
    }

    fn linear_to_srgb_u8(c: f64) -> u8 {
        let c = c.clamp(0.0, 1.0);
        let s = if c <= 0.003_130_8 {
            12.92 * c
        } else {
            1.055 * c.powf(1.0 / 2.4) - 0.055
        };
        (s * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn ycbcr_to_rgb_u8(y: f64, cb: f64, cr: f64) -> [u8; 3] {
        let cb_c = cb - 128.0;
        let cr_c = cr - 128.0;
        let r = (y + 1.402 * cr_c).round().clamp(0.0, 255.0) as u8;
        let g = (y - 0.344_136 * cb_c - 0.714_136 * cr_c)
            .round()
            .clamp(0.0, 255.0) as u8;
        let b = (y + 1.772 * cb_c).round().clamp(0.0, 255.0) as u8;
        [r, g, b]
    }

    fn bbox_for_target_m_raw(m_raw: usize) -> (u32, u32, [f32; 4]) {
        let mut bw = ((m_raw * 4) / 3).saturating_sub(4).max(32);
        while {
            let xf0 = (0.125 * bw as f64).floor() as usize;
            let xf1 = (bw as f64 - 0.125 * bw as f64).ceil() as usize;
            xf1 - xf0 < m_raw
        } {
            bw += 1;
        }
        let xf0 = (0.125 * bw as f64).floor() as usize;
        let xf1 = (bw as f64 - 0.125 * bw as f64).ceil() as usize;
        assert_eq!(xf1 - xf0, m_raw, "bw={bw} did not hit exact m_raw={m_raw}");
        let bh = bw + 24;
        let width = 480u32;
        let height = 320u32;
        let cx = 120usize;
        let cy = 160usize;
        let x0 = cx - bw / 2;
        let y0 = cy - bh / 2;
        let bbox = [x0 as f32, y0 as f32, (x0 + bw) as f32, (y0 + bh) as f32];
        (width, height, bbox)
    }

    fn make_mode_frame(
        width: u32,
        height: u32,
        bbox: &[f32; 4],
        mode: &str,
        sigma: f64,
        seed: u64,
    ) -> Vec<u8> {
        let mut rng = SplitMix64::new(seed);
        let w = width as usize;
        let h = height as usize;
        let mut rgb = vec![0u8; w * h * 3];
        let x0 = bbox[0] as usize;
        let y0 = bbox[1] as usize;
        let x1 = bbox[2] as usize;
        let y1 = bbox[3] as usize;

        let cx_f = 0.5 * (x0 + x1) as f64;
        let cy_f = 0.5 * (y0 + y1) as f64;
        let span_f = ((x1 - x0).max(y1 - y0) as f64).max(1.0);
        let smooth_face = |px: f64, py: f64| -> f64 {
            let dx = (px - cx_f) / span_f;
            let dy = (py - cy_f) / span_f;
            145.0 - 40.0 * (dx * dx + dy * dy)
        };

        for y in 0..h {
            for x in 0..w {
                let in_face = x >= x0 && x < x1 && y >= y0 && y < y1;
                let base = if !in_face && mode == "moire_diag" {
                    120.0
                } else {
                    match mode {
                        "clean_smooth" => 128.0,
                        "clean_grad" => smooth_face(x as f64, y as f64),
                        "jpeg_8x8_1d" => {
                            128.0
                                + 5.0 * (2.0 * PI * (x as f64) / 8.0).cos()
                                + 2.5 * (2.0 * PI * (x as f64) / 4.0).cos()
                        }
                        "jpeg_8x8_2d" => {
                            128.0
                                + 5.0
                                    * (2.0 * PI * (x as f64) / 8.0).cos()
                                    * (2.0 * PI * (y as f64) / 8.0).cos()
                        }
                        "jpeg_8x8_block" => {
                            let bx = ((x / 8) * 8 + 4) as f64;
                            let by = ((y / 8) * 8 + 4) as f64;
                            smooth_face(bx, by)
                        }
                        "mcu_16x16_1d" => {
                            128.0
                                + 4.0 * (2.0 * PI * (x as f64) / 16.0).cos()
                                + 2.0 * (2.0 * PI * 3.0 * (x as f64) / 16.0).cos()
                        }
                        "mcu_16x16_2d" => {
                            128.0
                                + 4.0
                                    * (2.0 * PI * (x as f64) / 16.0).cos()
                                    * (2.0 * PI * (y as f64) / 16.0).cos()
                        }
                        "mcu_16x16_block" => {
                            let bx = ((x / 16) * 16 + 8) as f64;
                            let by = ((y / 16) * 16 + 8) as f64;
                            smooth_face(bx, by)
                        }
                        "moire_diag" => {
                            128.0 + 28.0 * (2.0 * PI * (0.17 * x as f64 + 0.21 * y as f64)).cos()
                        }
                        _ => 128.0,
                    }
                };
                let n = sigma * rng.next_gaussian();
                let v = (base + n).round().clamp(0.0, 255.0) as u8;
                let off = (y * w + x) * 3;
                rgb[off] = v;
                rgb[off + 1] = v;
                rgb[off + 2] = v;
            }
        }
        rgb
    }

    #[test]
    fn fft_notches_yield_zero_fp_across_all_8_clean_jpeg_mcu_modes_and_patch_sizes() {
        let cfg = RgbForensicsConfig::default();

        // 1. M_raw < 48 abstains cleanly from FFT while still computing chroma and noise.
        let (w_small, h_small, bbox_small) = bbox_for_target_m_raw(36);
        let rgb_small = make_mode_frame(
            w_small,
            h_small,
            &bbox_small,
            "clean_smooth",
            1.5,
            0x0102_0304,
        );
        let rep_small = analyze_rgb_forensics(&rgb_small, w_small, h_small, &bbox_small, &cfg)
            .expect("valid small face should return report with FFT abstention");
        assert_eq!(rep_small.fft_patch_side, 0);
        assert!(rep_small.moire_peak_excess_face.is_none());
        assert!(rep_small.delta_moire_peak_excess.is_none());
        assert!(rep_small.spectral_slope_face.is_none());
        assert!(rep_small.delta_spectral_slope.is_none());
        assert!(rep_small.angular_anisotropy_face.is_none());
        assert!(rep_small.chroma_to_luma_ratio.is_some());
        assert!(rep_small.skin_chroma_eff_rank.is_some());
        assert!(rep_small.noise.is_some());

        // 2. Verify in-band open spectral fractions match Spec Section 2.3.
        for &(m_raw, expected_open_min, expected_open_max) in &[
            (48usize, 0.18f64, 0.24f64),
            (64usize, 0.18f64, 0.24f64),
            (96usize, 0.40f64, 0.46f64),
            (128usize, 0.57f64, 0.63f64),
        ] {
            let regime = select_fft_regime(m_raw).expect("regime");
            let n = regime.n;
            let half_n = n / 2;
            let rho_min = (2.5 * n as f64 / regime.m_eff as f64).max(5.0);
            let rho_max = 0.47 * n as f64;
            let mut in_band = 0usize;
            let mut open = 0usize;
            for v in 0..n {
                let sv = if v <= half_n {
                    v as i32
                } else {
                    v as i32 - n as i32
                };
                for u in 0..n {
                    let su = if u <= half_n {
                        u as i32
                    } else {
                        u as i32 - n as i32
                    };
                    let rho =
                        (f64::from(su) * f64::from(su) + f64::from(sv) * f64::from(sv)).sqrt();
                    if rho >= rho_min && rho <= rho_max {
                        in_band += 1;
                        if is_valid_fft_bin(su, sv, regime, true) {
                            open += 1;
                        }
                    }
                }
            }
            let frac = open as f64 / in_band as f64;
            assert!(
                (expected_open_min..=expected_open_max).contains(&frac),
                "m_raw={m_raw} open_frac={frac:.4}"
            );
        }

        // 3. Sweep all 8 non-moire artifact modes across M_raw in {48, 56, 64, 72, 80, 96, 112, 128}
        //    at both sigma = 1.5 and sigma = 0.8 -> 0.0% FP (Rp < 7.5).
        let modes = [
            "clean_smooth",
            "clean_grad",
            "jpeg_8x8_1d",
            "jpeg_8x8_2d",
            "jpeg_8x8_block",
            "mcu_16x16_1d",
            "mcu_16x16_2d",
            "mcu_16x16_block",
        ];
        let patch_sizes = [48usize, 56, 64, 72, 80, 96, 112, 128];
        let sigmas = [1.5f64, 0.8f64];

        for (pi, &m_raw) in patch_sizes.iter().enumerate() {
            let (w, h, bbox) = bbox_for_target_m_raw(m_raw);
            let expected_side = if (64..96).contains(&m_raw) { 64 } else { m_raw };

            let base_seed = 42u64;
            for &sigma in &sigmas {
                // Share the same unit Gaussian noise field across all 8 artifact modes for a
                // given patch size so each mode isolates harmonic leakage vs pure AWGN.
                for &mode in &modes {
                    let rgb = make_mode_frame(w, h, &bbox, mode, sigma, base_seed);
                    let rep = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg)
                        .expect("valid frame should return report");
                    assert_eq!(
                        rep.fft_patch_side, expected_side,
                        "m_raw={m_raw} mode={mode} sigma={sigma}"
                    );
                    assert!(rep.bg_available, "m_raw={m_raw} mode={mode}");
                    let rp = rep
                        .moire_peak_excess_face
                        .expect("moire_peak_excess_face should be Some");
                    assert!(
                        rp < 7.5,
                        "false moire trigger: m_raw={m_raw} mode={mode} sigma={sigma} rp={rp:.3}"
                    );
                }
            }

            // Negative control: disabling mjpeg_mcu16_notch at N = 128 lets mcu_16x16_2d spike
            // far above 30, proving the synthetic MCU signal is strong and actively suppressed.
            if m_raw >= 96 {
                let mut no_mcu_cfg = cfg;
                no_mcu_cfg.mjpeg_mcu16_notch = false;
                let rgb_mcu = make_mode_frame(w, h, &bbox, "mcu_16x16_2d", 1.5, base_seed);
                let rep_no_mcu = analyze_rgb_forensics(&rgb_mcu, w, h, &bbox, &no_mcu_cfg)
                    .expect("no-mcu report");
                let rp_unnotched = rep_no_mcu.moire_peak_excess_face.expect("unnotched mcu Rp");
                assert!(
                    rp_unnotched > 15.0,
                    "expected unnotched mcu_16x16_2d to breach 15.0: m_raw={m_raw} rp={rp_unnotched:.2}"
                );
            }

            // 4. Diagonal moire replay strongly triggers across every patch size.
            let rgb_moire =
                make_mode_frame(w, h, &bbox, "moire_diag", 1.5, 0xCAFE_0000u64 ^ (pi as u64));
            let rep_moire = analyze_rgb_forensics(&rgb_moire, w, h, &bbox, &cfg)
                .expect("moire frame should return report");
            assert_eq!(rep_moire.fft_patch_side, expected_side);
            let rp_moire = rep_moire
                .moire_peak_excess_face
                .expect("moire face Rp should be Some");
            let delta_rp = rep_moire
                .delta_moire_peak_excess
                .expect("moire delta Rp should be Some");
            assert!(
                rp_moire >= 40.0,
                "diagonal moire weak: m_raw={m_raw} rp={rp_moire:.2}"
            );
            assert!(
                delta_rp >= 30.0,
                "diagonal moire delta weak: m_raw={m_raw} delta_rp={delta_rp:.2}"
            );
        }
    }

    #[test]
    fn closeup_face_abstains_honestly_and_chroma_rank_is_skin_tone_invariant() {
        let cfg = RgbForensicsConfig::default();

        // 1. Close-up face filling entire frame -> bg_available == false, differential fields None.
        let (w_cu, h_cu) = (200u32, 200u32);
        let bbox_cu = [0.0f32, 0.0, 200.0, 200.0];
        let rgb_cu = make_mode_frame(w_cu, h_cu, &bbox_cu, "clean_grad", 1.5, 0x1111_2222);
        let rep_cu = analyze_rgb_forensics(&rgb_cu, w_cu, h_cu, &bbox_cu, &cfg)
            .expect("close-up face should still return valid face report");
        assert!(!rep_cu.bg_available);
        assert!(rep_cu.delta_moire_peak_excess.is_none());
        assert!(rep_cu.delta_spectral_slope.is_none());
        assert!(rep_cu.bg_to_face_luma_ratio.is_none());
        let noise_cu = rep_cu
            .noise
            .expect("close-up face noise should still compute");
        assert!(noise_cu.bg_sigma_flat.is_none());
        assert!(noise_cu.bg_sigma_lin.is_none());
        assert!(!noise_cu.noise_spray_detected);

        // 2. Skin-tone invariance of skin_chroma_eff_rank and skin_chroma_eig_ratio across
        //    light / medium / dark melanin (Cb, Cr) offsets with identical micro-chroma covariance.
        let (w, h) = (256u32, 256u32);
        let bbox = [40.0f32, 40.0, 200.0, 200.0];
        let skin_tones = [
            (175.0f64, 118.0f64, 142.0f64),
            (130.0f64, 114.0f64, 148.0f64),
            (85.0f64, 122.0f64, 138.0f64),
        ];
        let mut ranks = Vec::new();
        let mut eig_ratios = Vec::new();
        for &(y_base, cb_base, cr_base) in &skin_tones {
            let mut rgb = vec![0u8; (w * h * 3) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let gx = (x / 2) as f64;
                    let gy = (y / 2) as f64;
                    let d_y = 6.0 * (0.15 * gx).sin();
                    let d_cb = 6.0 * (0.23 * gx + 0.11 * gy).cos();
                    let d_cr = 3.0 * (0.13 * gx - 0.29 * gy).sin();
                    let px = ycbcr_to_rgb_u8(y_base + d_y, cb_base + d_cb, cr_base + d_cr);
                    let off = (y * w as usize + x) * 3;
                    rgb[off..off + 3].copy_from_slice(&px);
                }
            }
            let rep = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg).expect("skin tone report");
            let rank = rep.skin_chroma_eff_rank.expect("eff rank");
            let eig = rep.skin_chroma_eig_ratio.expect("eig ratio");
            assert!((1.0..=2.0).contains(&rank));
            assert!((0.0..=1.0).contains(&eig));
            ranks.push(rank);
            eig_ratios.push(eig);
        }
        for i in 1..ranks.len() {
            assert!(
                (ranks[i] - ranks[0]).abs() < 0.05,
                "skin_chroma_eff_rank shifted across melanin levels: {ranks:?}"
            );
            assert!(
                (eig_ratios[i] - eig_ratios[0]).abs() < 0.05,
                "skin_chroma_eig_ratio shifted across melanin levels: {eig_ratios:?}"
            );
        }

        // 3. Stride-2 chroma_to_luma_ratio invariance to 4:2:0 2x2 chroma cell duplication
        //    (tested with odd bbox origin so parity alignment is verified too).
        let bbox_odd = [41.0f32, 41.0, 201.0, 201.0];
        let mut rgb_dup = vec![0u8; (w * h * 3) as usize];
        let mut rgb_subpixel = vec![0u8; (w * h * 3) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let cx = (x / 2) as f64;
                let cy = (y / 2) as f64;
                let y_val = 128.0 + 18.0 * (0.20 * cx + 0.15 * cy).sin();
                let cb_cell = 122.0 + 10.0 * (0.31 * cx).cos();
                let cr_cell = 140.0 + 8.0 * (0.27 * cy).sin();
                let off = (y * w as usize + x) * 3;
                rgb_dup[off..off + 3].copy_from_slice(&ycbcr_to_rgb_u8(y_val, cb_cell, cr_cell));
                let sign = if ((x & 1) ^ (y & 1)) == 0 { 1.0 } else { -1.0 };
                rgb_subpixel[off..off + 3].copy_from_slice(&ycbcr_to_rgb_u8(
                    y_val,
                    cb_cell + 4.0 * sign,
                    cr_cell - 4.0 * sign,
                ));
            }
        }
        let rep_dup = analyze_rgb_forensics(&rgb_dup, w, h, &bbox_odd, &cfg).expect("420 dup");
        let rep_sub =
            analyze_rgb_forensics(&rgb_subpixel, w, h, &bbox_odd, &cfg).expect("subpixel osc");
        let r_dup = rep_dup.chroma_to_luma_ratio.expect("ratio dup");
        let r_sub = rep_sub.chroma_to_luma_ratio.expect("ratio sub");
        assert!(
            (r_dup - r_sub).abs() < 0.02,
            "stride-2 chroma_to_luma_ratio not invariant to 2x2 sub-cell variation: {r_dup} vs {r_sub}"
        );
    }

    #[test]
    fn immerkaer_dim_room_router_preserves_backlit_dim_room_and_defeats_noise_spray() {
        let cfg = RgbForensicsConfig::default();
        let (w, h) = (320u32, 240u32);
        let bbox = [20.0f32, 20.0, 180.0, 220.0];

        // 1. Flat-skin Immerkaer tracks injected AWGN within +-15% across sigma in {3, 6, 10, 16, 20}
        //    and routes Clean / ElevatedAttenuate / NoiseDominatedAbstain cleanly.
        for &(sigma, expected_tier) in &[
            (3.0, PadVitNoiseTier::Clean),
            (6.0, PadVitNoiseTier::ElevatedAttenuate),
            (10.0, PadVitNoiseTier::ElevatedAttenuate),
            (16.0, PadVitNoiseTier::NoiseDominatedAbstain),
            (20.0, PadVitNoiseTier::NoiseDominatedAbstain),
        ] {
            let mut rng = SplitMix64::new(0x5555_0000 + sigma as u64);
            let mut rgb = vec![0u8; (w * h * 3) as usize];
            for px in rgb.chunks_exact_mut(3) {
                let v = (128.0 + sigma * rng.next_gaussian())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                px[0] = v;
                px[1] = v;
                px[2] = v;
            }
            let est = estimate_dim_room_noise(&rgb, w, h, &bbox, &cfg).expect("noise estimate");
            let rel_err = (est.face_sigma_flat - sigma).abs() / sigma;
            assert!(
                rel_err <= 0.15,
                "sigma={sigma} estimated={:.3} rel_err={:.3}",
                est.face_sigma_flat,
                rel_err
            );
            assert_eq!(est.pad_vit_tier, expected_tier, "sigma={sigma}");
            match expected_tier {
                PadVitNoiseTier::Clean => assert_eq!(est.pad_vit_reliability_w, 1.0),
                PadVitNoiseTier::ElevatedAttenuate => {
                    assert!(est.pad_vit_reliability_w >= 0.15 && est.pad_vit_reliability_w < 1.0);
                }
                PadVitNoiseTier::NoiseDominatedAbstain => {
                    assert_eq!(est.pad_vit_reliability_w, 0.0);
                }
            }
        }

        let build_linear_scene = |l_face: f64,
                                  sigma_lin_face: f64,
                                  l_bg: f64,
                                  sigma_lin_bg: f64,
                                  seed: u64|
         -> Vec<u8> {
            let mut rng = SplitMix64::new(seed);
            let mut rgb = vec![0u8; (w * h * 3) as usize];
            let x0 = bbox[0] as usize;
            let y0 = bbox[1] as usize;
            let x1 = bbox[2] as usize;
            let y1 = bbox[3] as usize;
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let in_face = x >= x0 && x < x1 && y >= y0 && y < y1;
                    let lin = if in_face {
                        l_face + sigma_lin_face * rng.next_gaussian()
                    } else {
                        l_bg + sigma_lin_bg * rng.next_gaussian()
                    };
                    let v = linear_to_srgb_u8(lin);
                    let off = (y * w as usize + x) * 3;
                    rgb[off] = v;
                    rgb[off + 1] = v;
                    rgb[off + 2] = v;
                }
            }
            rgb
        };

        // 2. Genuine backlit dim-room (L_face=0.03, L_bg=0.70, shared sigma_lin=0.004):
        //    must NOT flag noise spray and effective_sensor_sigma must stay uncapped.
        let rgb_backlit = build_linear_scene(0.03, 0.004, 0.70, 0.004, 0xBAC0_0001);
        let est_backlit =
            estimate_dim_room_noise(&rgb_backlit, w, h, &bbox, &cfg).expect("backlit estimate");
        assert!(!est_backlit.noise_spray_detected);
        assert_eq!(
            est_backlit.effective_sensor_sigma,
            est_backlit.face_sigma_flat
        );

        // 3. Dark bokeh wall (L_bg = 0.002): must NOT flag noise spray and stays uncapped.
        let rgb_bokeh = build_linear_scene(0.05, 0.008, 0.002, 0.0005, 0xB0FE_0002);
        let est_bokeh =
            estimate_dim_room_noise(&rgb_bokeh, w, h, &bbox, &cfg).expect("bokeh estimate");
        assert!(!est_bokeh.noise_spray_detected);
        assert_eq!(est_bokeh.effective_sensor_sigma, est_bokeh.face_sigma_flat);

        // 4. Bright-room noise-sprayed spoof print (L_face=L_bg=0.25, sigma_lin_face=0.025 vs bg=0.003):
        //    MUST detect noise spray and cap back to Clean (w == 1.0).
        let rgb_spray = build_linear_scene(0.25, 0.025, 0.25, 0.003, 0x59AA_0003);
        let est_spray =
            estimate_dim_room_noise(&rgb_spray, w, h, &bbox, &cfg).expect("spray estimate");
        assert!(est_spray.noise_spray_detected);
        assert!(est_spray.effective_sensor_sigma < est_spray.face_sigma_flat);
        assert_eq!(est_spray.pad_vit_tier, PadVitNoiseTier::Clean);
        assert_eq!(est_spray.pad_vit_reliability_w, 1.0);

        // 5. ADR-0008 log_tag check across all 3 PadVitNoiseTier variants.
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        let expected_tags = [
            (PadVitNoiseTier::Clean, "clean"),
            (PadVitNoiseTier::ElevatedAttenuate, "atten"),
            (PadVitNoiseTier::NoiseDominatedAbstain, "abstain"),
        ];
        for (tier, expected) in expected_tags {
            let tag = tier.log_tag();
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
    fn invalid_inputs_and_flat_skin_print_halftone_separation() {
        let cfg = RgbForensicsConfig::default();
        assert!(analyze_rgb_forensics(&[], 0, 0, &[0.0, 0.0, 64.0, 64.0], &cfg).is_none());
        assert!(analyze_rgb_forensics(
            &vec![128; 64 * 64 * 3],
            32,
            32,
            &[0.0, 0.0, 32.0, 32.0],
            &cfg
        )
        .is_none());
        assert!(
            analyze_rgb_forensics(&[128; 100], 64, 64, &[0.0, 0.0, 64.0, 64.0], &cfg).is_none()
        );
        assert!(analyze_rgb_forensics(
            &vec![128; 100 * 100 * 3],
            100,
            100,
            &[f32::NAN, 0.0, 80.0, 80.0],
            &cfg
        )
        .is_none());
        assert!(analyze_rgb_forensics(
            &vec![128; 100 * 100 * 3],
            100,
            100,
            &[10.0, 10.0, 30.0, 30.0],
            &cfg
        )
        .is_none());

        let mut bad_cfg = cfg;
        bad_cfg.noise_abstain_min = bad_cfg.noise_clean_max;
        assert!(estimate_dim_room_noise(
            &vec![128; 160 * 160 * 3],
            160,
            160,
            &[10.0, 10.0, 150.0, 150.0],
            &bad_cfg
        )
        .is_none());

        // Crisp high-frequency print halftone in half the face blocks while flat skin stays clean:
        // lowest-gradient 30% selection must keep face_sigma_flat low (< 4.5, Clean).
        let (w, h) = (320u32, 240u32);
        let bbox = [20.0f32, 20.0, 180.0, 220.0];
        let mut rng = SplitMix64::new(0x9999_1111);
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let halftone = if y >= 120 && x < 180 {
                    if ((x + y) & 1) == 0 {
                        22.0
                    } else {
                        -22.0
                    }
                } else {
                    0.0
                };
                let v = (128.0 + halftone + 1.5 * rng.next_gaussian())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let off = (y * w as usize + x) * 3;
                rgb[off] = v;
                rgb[off + 1] = v;
                rgb[off + 2] = v;
            }
        }
        let est = estimate_dim_room_noise(&rgb, w, h, &bbox, &cfg).expect("halftone est");
        assert!(
            est.face_sigma_flat < 4.5,
            "halftone leaked into flat blocks: sigma_flat={:.2}",
            est.face_sigma_flat
        );
        assert!(
            est.texture_ratio > 2.0,
            "texture_ratio={:.2}",
            est.texture_ratio
        );
        assert_eq!(est.pad_vit_tier, PadVitNoiseTier::Clean);

        // Bit-exact determinism across repeated calls.
        let r1 = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg).expect("r1");
        let r2 = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg).expect("r2");
        assert_eq!(r1, r2);
    }

    #[test]
    fn blue_shadow_spectral_slope_anisotropy_specular_and_top_strip_bg_behave_physically() {
        let cfg = RgbForensicsConfig::default();

        // 1. Blue shadow ratio: shadow pixels (lower half) enriched in blue vs lit pixels (upper half).
        let (w, h) = (256u32, 256u32);
        let bbox = [40.0f32, 40.0, 200.0, 200.0];
        let mut rgb_blue_shadow = vec![0u8; (w * h * 3) as usize];
        let mut rgb_flat_chroma = vec![0u8; (w * h * 3) as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let off = (y * w as usize + x) * 3;
                let shadow = y >= 130;
                if shadow {
                    rgb_blue_shadow[off..off + 3].copy_from_slice(&[55, 65, 95]);
                    rgb_flat_chroma[off..off + 3].copy_from_slice(&[75, 65, 55]);
                } else {
                    rgb_blue_shadow[off..off + 3].copy_from_slice(&[170, 145, 120]);
                    rgb_flat_chroma[off..off + 3].copy_from_slice(&[170, 145, 120]);
                }
            }
        }
        let rep_blue = analyze_rgb_forensics(&rgb_blue_shadow, w, h, &bbox, &cfg).expect("blue");
        let rep_flat = analyze_rgb_forensics(&rgb_flat_chroma, w, h, &bbox, &cfg).expect("flat");
        let b_blue = rep_blue.blue_shadow_ratio.expect("blue_shadow_ratio");
        let b_flat = rep_flat.blue_shadow_ratio.expect("flat blue_shadow_ratio");
        assert!(
            b_blue > 1.3,
            "expected blue shadow ratio > 1.3, got {b_blue}"
        );
        assert!(
            (0.90..=1.10).contains(&b_flat),
            "expected neutral shadow ratio near 1.0, got {b_flat}"
        );

        // 2. Spectral slope is steeper on smoothed/blurred texture than on white noise, and
        //    angular anisotropy rises on diagonal stripes vs isotropic noise.
        let (wf, hf, bf) = bbox_for_target_m_raw(128);
        let rgb_noise = make_mode_frame(wf, hf, &bf, "clean_smooth", 12.0, 0x7777_0001);
        let mut rgb_blur = rgb_noise.clone();
        // 3x3 box blur on face interior -> steep broadband high-frequency roll-off.
        for y in 1..(hf as usize - 1) {
            for x in 1..(wf as usize - 1) {
                let mut sum = 0u32;
                for dy in -1i32..=1 {
                    for dx in -1i32..=1 {
                        let o = (((y as i32 + dy) as usize) * (wf as usize)
                            + ((x as i32 + dx) as usize))
                            * 3;
                        sum += u32::from(rgb_noise[o]);
                    }
                }
                let v = (sum / 9) as u8;
                let o = (y * (wf as usize) + x) * 3;
                rgb_blur[o] = v;
                rgb_blur[o + 1] = v;
                rgb_blur[o + 2] = v;
            }
        }
        let rep_noise = analyze_rgb_forensics(&rgb_noise, wf, hf, &bf, &cfg).expect("noise");
        let rep_blur = analyze_rgb_forensics(&rgb_blur, wf, hf, &bf, &cfg).expect("blur");
        let alpha_noise = rep_noise.spectral_slope_face.expect("alpha noise");
        let alpha_blur = rep_blur.spectral_slope_face.expect("alpha blur");
        assert!(
            alpha_blur > alpha_noise + 0.5,
            "expected blurred slope > white-noise slope: blur={alpha_blur:.3} noise={alpha_noise:.3}"
        );

        let rgb_diag = make_mode_frame(wf, hf, &bf, "moire_diag", 1.5, 0x7777_0002);
        let rep_diag = analyze_rgb_forensics(&rgb_diag, wf, hf, &bf, &cfg).expect("diag");
        assert!(rep_diag.angular_anisotropy_face.is_some());

        // 3. Top-strip background fallback when left/right flanks are narrow (< 32 px).
        let (wt, ht) = (200u32, 260u32);
        let bbox_top_bg = [20.0f32, 90.0, 180.0, 250.0];
        let mut rgb_top = vec![0u8; (wt * ht * 3) as usize];
        for y in 0..ht as usize {
            for x in 0..wt as usize {
                let v = if y < 80 { 200u8 } else { 100u8 };
                let o = (y * wt as usize + x) * 3;
                rgb_top[o] = v;
                rgb_top[o + 1] = v;
                rgb_top[o + 2] = v;
            }
        }
        // Add specular patch on 10x10 pixels inside face interior.
        for y in 120..130 {
            for x in 80..90 {
                let o = (y * wt as usize + x) * 3;
                rgb_top[o] = 250;
                rgb_top[o + 1] = 250;
                rgb_top[o + 2] = 250;
            }
        }
        let rep_top = analyze_rgb_forensics(&rgb_top, wt, ht, &bbox_top_bg, &cfg).expect("top bg");
        assert!(
            rep_top.bg_available,
            "top strip should serve as fallback bg"
        );
        let ratio = rep_top.bg_to_face_luma_ratio.expect("bg/face luma ratio");
        assert!(
            (ratio - 2.0).abs() < 0.05,
            "expected bg/face luma ratio ~2.0, got {ratio:.3}"
        );
        assert!(rep_top.specular_frac_face > 0.0 && rep_top.specular_frac_face < 0.02);

        // 4. Narrow 36 px background flank (48 - 12 px guard margin) keeps face FFT
        //    while leaving delta_* as None.
        let (wn, hn) = (224u32, 200u32);
        let bbox_narrow_bg = [48.0f32, 20.0, 188.0, 180.0];
        let rgb_narrow = make_mode_frame(wn, hn, &bbox_narrow_bg, "clean_smooth", 6.0, 0x7777_0003);
        let rep_narrow = analyze_rgb_forensics(&rgb_narrow, wn, hn, &bbox_narrow_bg, &cfg)
            .expect("narrow bg forensics");
        assert!(rep_narrow.bg_available);
        assert!(rep_narrow.fft_patch_side >= FORENSICS_FFT_MIN_PATCH);
        assert!(rep_narrow.moire_peak_excess_face.is_some());
        assert!(rep_narrow.delta_moire_peak_excess.is_none());
        assert!(rep_narrow.delta_spectral_slope.is_none());

        // 5. Smooth mid-luma wall (bg_srgb < 0.40) and dark face (< 65.0) do not trigger
        //    noise_spray_detected, while an identical noisy dim background paired with a
        //    bright face (>= 65.0) DOES trigger noise_spray_detected (proving face_luma_p50
        //    is the gating condition for dark faces).
        let (ws, hs) = (320u32, 240u32);
        let bbox_s = [20.0f32, 20.0, 180.0, 220.0];
        let mut rng_s = SplitMix64::new(0x7777_0004);
        let mut rgb_smooth_wall = vec![0u8; (ws * hs * 3) as usize];
        let mut rgb_dark_face = vec![0u8; (ws * hs * 3) as usize];
        let mut rgb_bright_ctrl = vec![0u8; (ws * hs * 3) as usize];
        for y in 0..hs as usize {
            for x in 0..ws as usize {
                let o = (y * ws as usize + x) * 3;
                let in_face = (20..180).contains(&x) && (20..220).contains(&y);
                let fv_bright = (120.0 + 6.0 * rng_s.next_gaussian())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let fv_dark = (50.0 + 6.0 * rng_s.next_gaussian())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let bg_smooth = 110u8;
                let bg_noisy_dim = (70.0 + 0.7 * rng_s.next_gaussian())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let wv = if in_face { fv_bright } else { bg_smooth };
                let dv = if in_face { fv_dark } else { bg_noisy_dim };
                let bv = if in_face { fv_bright } else { bg_noisy_dim };
                rgb_smooth_wall[o..o + 3].copy_from_slice(&[wv, wv, wv]);
                rgb_dark_face[o..o + 3].copy_from_slice(&[dv, dv, dv]);
                rgb_bright_ctrl[o..o + 3].copy_from_slice(&[bv, bv, bv]);
            }
        }
        let est_smooth = estimate_dim_room_noise(&rgb_smooth_wall, ws, hs, &bbox_s, &cfg)
            .expect("smooth wall est");
        assert!(!est_smooth.noise_spray_detected);
        let est_dark =
            estimate_dim_room_noise(&rgb_dark_face, ws, hs, &bbox_s, &cfg).expect("dark face est");
        assert!(
            est_dark.bg_sigma_flat.is_some_and(|s| s >= 0.40),
            "dark-face test must pass bg_srgb >= 0.40 so face_luma_p50 < 65 is what gates it: {est_dark:?}"
        );
        assert!(!est_dark.noise_spray_detected);
        let est_bright_ctrl = estimate_dim_room_noise(&rgb_bright_ctrl, ws, hs, &bbox_s, &cfg)
            .expect("bright control est");
        assert!(
            est_bright_ctrl.noise_spray_detected,
            "same noisy dim background with bright face (>= 65) must trigger noise_spray_detected: {est_bright_ctrl:?}"
        );

        // 6. Large 1080p ROI (cell_stride = 5 > 1) keeps native 4-px central-difference span
        //    matching cell_stride == 1 when luma (64-px / 32-cell period) and chroma (32-px /
        //    16-cell period) have distinct spatial frequencies (gcd(5, 32) = 1, whereas strided
        //    4 * cell_stride = 20-px grid diffs distort chroma_to_luma_ratio by > 3x).
        let make_multifreq_frame = |w: u32, h: u32| -> Vec<u8> {
            let mut buf = vec![0u8; (w as usize) * (h as usize) * 3];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let xf = x as f64;
                    let yf = y as f64;
                    let y_wave = 24.0 * (2.0 * std::f64::consts::PI * xf / 64.0).sin()
                        + 24.0 * (2.0 * std::f64::consts::PI * yf / 64.0).sin();
                    let c_wave = 18.0 * (2.0 * std::f64::consts::PI * xf / 32.0).sin()
                        + 18.0 * (2.0 * std::f64::consts::PI * yf / 32.0).sin();
                    let r = (128.0 + y_wave + c_wave).round().clamp(20.0, 235.0) as u8;
                    let g = (128.0 + y_wave).round().clamp(20.0, 235.0) as u8;
                    let b = (128.0 + y_wave - c_wave).round().clamp(20.0, 235.0) as u8;
                    let o = (y * (w as usize) + x) * 3;
                    buf[o] = r;
                    buf[o + 1] = g;
                    buf[o + 2] = b;
                }
            }
            buf
        };
        // 128x128 ROI => raw_w2 = raw_h2 = 64 (exact 2 periods) => 4,096 cells => cell_stride == 1.
        let small_rgb = make_multifreq_frame(208, 208);
        let small_rep =
            analyze_rgb_forensics(&small_rgb, 208, 208, &[40.0, 40.0, 168.0, 168.0], &cfg)
                .expect("small multifreq forensics");
        // 768x768 ROI => raw_w2 = raw_h2 = 384 (exact 12 periods) => cell_stride == 5 (gcd(5, 32) == 1).
        let large_rgb = make_multifreq_frame(928, 928);
        let large_rep =
            analyze_rgb_forensics(&large_rgb, 928, 928, &[80.0, 80.0, 848.0, 848.0], &cfg)
                .expect("large multifreq forensics");
        let small_ratio = small_rep
            .chroma_to_luma_ratio
            .expect("small chroma_to_luma_ratio");
        let large_ratio = large_rep
            .chroma_to_luma_ratio
            .expect("large chroma_to_luma_ratio");
        assert!(small_ratio > 0.5, "small_ratio={small_ratio}");
        assert!(
            (large_ratio - small_ratio).abs() / small_ratio < 0.05,
            "1080p-class strided ROI must match native 4-px chroma_to_luma_ratio: small={small_ratio}, large={large_ratio}"
        );

        // 7. Exact period-4-cell horizontal chroma stripe on an 800x800 ROI (raw_w2 = 400 ->
        //    cell_stride = 5, and 640x640 -> raw_w2 = 320 -> cell_stride = 4): deterministic
        //    2D phase staggering must visit every residue mod cell_stride uniformly so gradient
        //    variance never phase-locks to 0.0 even when pattern period == cell_stride.
        let make_period4_b_stripe = |w: u32, h: u32| -> Vec<u8> {
            let mut buf = vec![0u8; (w as usize) * (h as usize) * 3];
            let b_lut = [120u8, 140, 120, 100];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let b = b_lut[(x / 2) % 4];
                    let o = (y * (w as usize) + x) * 3;
                    buf[o] = 120;
                    buf[o + 1] = 120;
                    buf[o + 2] = b;
                }
            }
            buf
        };
        let p4_small = make_period4_b_stripe(208, 208);
        let p4_small_ratio =
            analyze_rgb_forensics(&p4_small, 208, 208, &[40.0, 40.0, 168.0, 168.0], &cfg)
                .and_then(|r| r.chroma_to_luma_ratio)
                .expect("period-4 small ratio");
        let p4_s4 = make_period4_b_stripe(800, 800);
        // 640x640 ROI -> raw_w2 = raw_h2 = 320 -> cell_stride == 4 (exact match to 4-cell period).
        let p4_s4_ratio =
            analyze_rgb_forensics(&p4_s4, 800, 800, &[80.0, 80.0, 720.0, 720.0], &cfg)
                .and_then(|r| r.chroma_to_luma_ratio)
                .expect("period-4 cell_stride=4 ratio");
        assert!(p4_small_ratio > 10.0, "p4_small_ratio={p4_small_ratio}");
        assert!(
            (p4_s4_ratio - p4_small_ratio).abs() / p4_small_ratio < 0.05,
            "period-4 stripe must not alias at cell_stride=4: small={p4_small_ratio}, s4={p4_s4_ratio}"
        );
    }
}

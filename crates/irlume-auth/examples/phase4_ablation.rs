// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline empirical ablation harness for Phase 4A (Gates 4.1 through 4.6).
//!
//! Evaluates:
//! - Gate 4.1 (`forensics`): native-scale bounded zero-pad 2D polar FFT
//!   (`64x64` / `128x128`, `8x8` JPEG + `16x16` MCU notches), stride-2 chroma
//!   forensics, close-up `bg_available = false` abstention, `oulu_npu` and
//!   `casia_fasd` cross-dataset screen/print AUC vs legacy `moire::moire_score`,
//!   and `fairface` 7-group demographic variance ratio.
//! - Gate 4.2 (`relight`): 9D SH canonical frontal relighting (`PHOTOMETRY_SKIN_MESH`),
//!   clean-face passthrough (`BypassedClean`), `#1155` flat-skin Immerkaer +
//!   linearized backlit-safe anti-noise-spray + 3-tier `PadVit` router,
//!   `benchmarks/pad-candidates/dim-room/{grain,photon}.csv` alignment,
//!   `wflw` illumination trigger/relight audit (no identity pairs), uncropped
//!   `lfw` + `cfpw` genuine/impostor cosine recovery, `agedb_30_112x112`
//!   chip-only clean passthrough, and `fairface` 7-group trigger parity.
//! - Gate 4.3 (`sensor`): coprime dual-exposure rolling-shutter OLED PWM
//!   (`120..=4500 Hz`), hybrid Branch A + Branch B 1D PSD + AC-lamp coherence
//!   rejection, `8x8`-whitened PRNU + split-half `self_pce >= 80.0` gate, and
//!   3-scale `S0/S1/S2` NLF virtual-camera overlay separation.
//! - Gate 4.4 (`ae`): log-exposure damped Smith-predictor AE Schur stability
//!   (`0/432` fails across `+-1`-frame lag mismatch), censored `+6/-6 EV`
//!   recovery, coarse-tick `ConvergedQuantized` latch + unlock, Hasinoff `(t, g)`
//!   split + motion-blur cap + bright-scene-safe 50/60 Hz anti-banding, and
//!   2-step `ManualExposureIgnored`.
//! - Gate 4.5 (`tracking`): scale-normalized 1-Euro landmark filter (`0.04 * IOD`
//!   clamp with write-back) and 6-state `ln(s)` Joseph-form Kalman strobe
//!   predictor (10,000-step SPD, glitch gating, `400 px/s` 2-frame
//!   `TrackSwapReset`, `16-33 ms` strobe-ahead RMSE & `3 sigma` containment).
//! - Gate 4.6 (`swap`): 5-step emitter-OFF guard + Bayer purple, `oulu_casia_nir`
//!   RGB-NIR squared NGF (isolating twins `P001`/`P043`), all 14 change-point
//!   scenarios + Page-Hinkley ablation + exhaustive 512-state `SwapAlert` truth
//!   table, 7-module pathology suite, `ADR-0008` `format_phase4_telemetry_log`
//!   audit, incremental CPU shadow microbenchmark (`< 4.0 ms`), and fail-closed
//!   repo invariants.

use irlume_auth::{format_phase4_telemetry_log, Phase4ShadowTelemetry};
use irlume_core::ae_control::{
    AeControllerConfig, AeMeasurement, AeStatus, AntiBanding, LogExposureSmithAe,
    SensorExposureLimits,
};
use irlume_core::changepoint::{
    pose_compensated_anchor_id_dev, DsmBocd1D, HuberCusum1D, PageHinkley1D, SwapAlert,
    SwapChangePointGuard, SwapObservation, DSM_BOCD_MAX_RUN_LENGTH,
};
use irlume_core::tracking::{
    KalmanGateStatus, KalmanStrobeTracker, KalmanTrackerConfig, OneEuroConfig, OneEuroLandmarkSet,
};
use irlume_vision::align::{align_to_arcface, cosine, RgbView, ARCFACE_REF_112, OUT_SIZE};
use irlume_vision::forensics::{
    analyze_rgb_forensics, estimate_dim_room_noise, PadVitNoiseTier, RgbForensicsConfig,
    RgbForensicsReport, FORENSICS_FFT_N, FORENSICS_FFT_N_SMALL,
};
use irlume_vision::moire::{face_gray_n, moire_score};
use irlume_vision::photometry::PHOTOMETRY_SKIN_MESH;
use irlume_vision::pnp::{solve_odlt_lost, CameraIntrinsics, OfiqHeadPoseQuality, Pose3D};
use irlume_vision::quality::{measure_ofiq_quality, OfiqQualityMetrics};
use irlume_vision::radiometry::{
    CodeRange, ExposureNormSource, InverseCrfLut, InverseCrfModel, LinearLockInResult,
    LockInKernel, PhotometryAbstainReason, RadiometricQuality,
};
use irlume_vision::relight::{evaluate_and_relight_chip_sh9, RelightStatus, ShRelightConfig};
use irlume_vision::sensor_forensics::{
    analyze_pwm_burst_luma, combine_coprime_pwm, evaluate_multiscale_nlf_discrepancy,
    fit_prnu_fingerprint, probe_prnu_pce, select_coprime_exposure_pair, PrnuCalibrationStatus,
    PrnuVerdict, PwmVerdict, PRNU_MAX_ZERO_AC_BLOCK_FRAC, PRNU_MIN_ENROLL_FRAMES,
    PRNU_SELF_CAL_PCE_MIN,
};
use irlume_vision::swap_guards::{
    compute_bayer_purple_excess, evaluate_cross_spectral_ngf_consistency,
    evaluate_tightened_emitter_off_guard, EmitterOffVerdict, NgfConsistencyStatus,
};
use irlume_vision::{detection_is_finite, Detector, Embedder, FaceMesh, Landmarks5, PadVit};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::PI;
use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

const DEFAULT_SEED: u64 = 0x94A0_2026_1228_0001;
const DEFAULT_MAX_PER_GROUP: usize = 200;
const DEFAULT_MAX_SAMPLES: usize = 400;
const DEFAULT_MAX_SEQUENCES: usize = 40;
const DEFAULT_MAX_FRAMES_PER_SEQ: usize = 30;
const MESH_MARGIN: f32 = 0.25;
const MESH_MIN_LM: usize = 468;

const FAIRFACE_GROUPS: [&str; 7] = [
    "Black",
    "East_Asian",
    "Indian",
    "Latino_Hispanic",
    "Middle_Eastern",
    "Southeast_Asian",
    "White",
];

// ---------------------------------------------------------------------------
// Deterministic RNG & statistics helpers (zero external PRNG crates)
// ---------------------------------------------------------------------------

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_unit_open(&mut self) -> f64 {
        let bits = (self.next_u64() >> 11) | 1;
        (bits as f64) / ((1u64 << 53) as f64)
    }

    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_unit_open();
        let u2 = self.next_unit_open();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }

    /// Deterministic Poisson draw (Knuth exact for lambda < 30, Gaussian approx
    /// for larger lambda, clamped non-negative) for `#1155` photon shot noise.
    fn next_poisson(&mut self, lambda: f64) -> f64 {
        if !lambda.is_finite() || lambda <= 0.0 {
            return 0.0;
        }
        if lambda < 30.0 {
            let l = (-lambda).exp();
            let mut k = 0u32;
            let mut p = 1.0_f64;
            loop {
                k = k.saturating_add(1);
                p *= self.next_unit_open();
                if p <= l || k >= 1000 {
                    return f64::from(k.saturating_sub(1));
                }
            }
        } else {
            (lambda + lambda.sqrt() * self.next_normal())
                .round()
                .max(0.0)
        }
    }
}

fn quantile_f64(vals: &[f64], p: f64) -> Option<f64> {
    if vals.is_empty() || !p.is_finite() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut s = vals.to_vec();
    s.sort_by(f64::total_cmp);
    let pos = p.clamp(0.0, 1.0) * (s.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(s.len() - 1);
    let frac = pos - lo as f64;
    Some(s[lo] * (1.0 - frac) + s[hi] * frac)
}

fn median_f64(vals: &[f64]) -> Option<f64> {
    quantile_f64(vals, 0.5)
}

fn mean_f64(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(vals.iter().sum::<f64>() / vals.len() as f64)
}

fn variance_f64(vals: &[f64]) -> Option<f64> {
    if vals.len() < 2 {
        return None;
    }
    let mu = mean_f64(vals)?;
    let var = vals.iter().map(|&v| (v - mu) * (v - mu)).sum::<f64>() / (vals.len() - 1) as f64;
    var.is_finite().then_some(var)
}

fn std_f64(vals: &[f64]) -> Option<f64> {
    variance_f64(vals).map(f64::sqrt)
}

/// Exact Mann-Whitney U ROC-AUC where higher scores represent `pos`.
fn roc_auc(pos: &[f64], neg: &[f64]) -> Option<f64> {
    if pos.is_empty() || neg.is_empty() {
        return None;
    }
    if pos.iter().any(|v| !v.is_finite()) || neg.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut wins = 0.0_f64;
    for &p in pos {
        for &n in neg {
            if p > n {
                wins += 1.0;
            } else if p == n {
                wins += 0.5;
            }
        }
    }
    Some(wins / (pos.len() as f64 * neg.len() as f64))
}

fn sigmoid_f64(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let ex = x.exp();
        ex / (1.0 + ex)
    }
}

fn json_opt(v: Option<f64>) -> Value {
    match v {
        Some(x) if x.is_finite() => json!(x),
        _ => Value::Null,
    }
}

fn evenly_spaced_indices(len: usize, cap: usize) -> Vec<usize> {
    if len == 0 || cap == 0 {
        return Vec::new();
    }
    if len <= cap {
        return (0..len).collect();
    }
    if cap == 1 {
        return vec![len / 2];
    }
    (0..cap).map(|i| i * (len - 1) / (cap - 1)).collect()
}

/// Distribute `total_cap` across buckets using balanced water-filling so the
/// allocated sum never exceeds `total_cap` (and each bucket stays `<= len`).
fn allocate_bucket_caps(total_cap: usize, bucket_lens: &[usize]) -> Vec<usize> {
    if bucket_lens.is_empty() || total_cap == 0 {
        return vec![0; bucket_lens.len()];
    }
    if total_cap == usize::MAX {
        return bucket_lens.to_vec();
    }
    let mut alloc = vec![0usize; bucket_lens.len()];
    let mut remaining = total_cap;
    while remaining > 0 {
        let active = alloc
            .iter()
            .zip(bucket_lens.iter())
            .filter(|(&a, &cap)| a < cap)
            .count();
        if active == 0 {
            break;
        }
        let base = remaining / active;
        let mut extra = remaining % active;
        let mut granted = 0usize;
        for (a, &cap) in alloc.iter_mut().zip(bucket_lens.iter()) {
            if *a >= cap {
                continue;
            }
            let want = base + usize::from(extra > 0);
            extra = extra.saturating_sub(1);
            let add = want.min(cap - *a);
            *a += add;
            granted += add;
        }
        if granted == 0 {
            break;
        }
        remaining = remaining.saturating_sub(granted);
    }
    alloc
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

fn srgb_u8_to_linear(v: u8) -> f64 {
    let s = f64::from(v) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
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

fn abs_sinc(x: f64) -> f64 {
    if x.abs() < 1e-12 {
        1.0
    } else {
        let px = PI * x;
        px.sin().abs() / px.abs()
    }
}

fn solve_spd_k(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let k = b.len();
    if k == 0 || a.len() != k {
        return None;
    }
    let mut l = vec![vec![0.0_f64; k]; k];
    for i in 0..k {
        for j in 0..=i {
            let mut sum = a[i][j];
            for p in 0..j {
                sum -= l[i][p] * l[j][p];
            }
            if i == j {
                if !sum.is_finite() || sum <= 1e-12 {
                    return None;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    let mut y = vec![0.0_f64; k];
    for i in 0..k {
        let mut sum = b[i];
        for (p, &yp) in y.iter().enumerate().take(i) {
            sum -= l[i][p] * yp;
        }
        y[i] = sum / l[i][i];
    }
    let mut x = vec![0.0_f64; k];
    for i in (0..k).rev() {
        let mut sum = y[i];
        for p in (i + 1)..k {
            sum -= l[p][i] * x[p];
        }
        x[i] = sum / l[i][i];
    }
    x.iter().all(|v| v.is_finite()).then_some(x)
}

/// Leak-free standardized L2-regularized logistic probe fitted strictly on
/// training data (pos = spoof, neg = live), returning test-scoring weights.
struct StandardizedLogisticModel {
    means: Vec<f64>,
    stds: Vec<f64>,
    weights: Vec<f64>,
    bias: f64,
}

impl StandardizedLogisticModel {
    fn fit(
        pos_rows: &[Vec<Option<f64>>],
        neg_rows: &[Vec<Option<f64>>],
        ridge: f64,
    ) -> Option<Self> {
        let d = pos_rows
            .first()
            .or_else(|| neg_rows.first())
            .map(Vec::len)?;
        if d == 0 || pos_rows.is_empty() || neg_rows.is_empty() {
            return None;
        }
        let mut means = vec![0.0_f64; d];
        let mut stds = vec![1.0_f64; d];
        for j in 0..d {
            let vals: Vec<f64> = pos_rows
                .iter()
                .chain(neg_rows.iter())
                .filter_map(|r| r.get(j).copied().flatten())
                .filter(|v| v.is_finite())
                .collect();
            if let Some(m) = mean_f64(&vals) {
                means[j] = m;
                let s = std_f64(&vals).unwrap_or(1.0);
                stds[j] = if s > 1e-6 { s } else { 1.0 };
            }
        }

        let encode = |row: &[Option<f64>]| -> Vec<f64> {
            let mut z = Vec::with_capacity(d + 1);
            z.push(1.0);
            for j in 0..d {
                let raw = row.get(j).copied().flatten().filter(|v| v.is_finite());
                let v = match raw {
                    Some(x) => ((x - means[j]) / stds[j]).clamp(-6.0, 6.0),
                    None => 0.0,
                };
                z.push(v);
            }
            z
        };

        let xs_pos: Vec<Vec<f64>> = pos_rows.iter().map(|r| encode(r)).collect();
        let xs_neg: Vec<Vec<f64>> = neg_rows.iter().map(|r| encode(r)).collect();
        let p_dim = d + 1;
        let inv_pos = 0.5 / (xs_pos.len() as f64);
        let inv_neg = 0.5 / (xs_neg.len() as f64);
        let mut theta = vec![0.0_f64; p_dim];

        for _ in 0..35 {
            let mut g = vec![0.0_f64; p_dim];
            let mut h = vec![vec![0.0_f64; p_dim]; p_dim];
            for j in 1..p_dim {
                g[j] = ridge * theta[j];
                h[j][j] = ridge;
            }
            h[0][0] = 1e-4;

            for (xs, y, wt) in [(&xs_pos, 1.0, inv_pos), (&xs_neg, 0.0, inv_neg)] {
                for x in xs {
                    let eta: f64 = theta.iter().zip(x.iter()).map(|(t, xi)| t * xi).sum();
                    let prob = sigmoid_f64(eta);
                    let w = (prob * (1.0 - prob)).max(1e-8);
                    let diff = wt * (prob - y);
                    let ww = wt * w;
                    for i in 0..p_dim {
                        g[i] += diff * x[i];
                        for j in i..p_dim {
                            h[i][j] += ww * x[i] * x[j];
                        }
                    }
                }
            }
            for i in 0..p_dim {
                for j in 0..i {
                    h[i][j] = h[j][i];
                }
            }
            let Some(delta) = solve_spd_k(&h, &g) else {
                break;
            };
            let max_step = delta.iter().map(|v| v.abs()).fold(0.0_f64, f64::max);
            let damp = if max_step > 3.0 { 3.0 / max_step } else { 1.0 };
            for i in 0..p_dim {
                theta[i] -= damp * delta[i];
            }
            if max_step < 1e-8 {
                break;
            }
        }

        Some(Self {
            means,
            stds,
            bias: theta[0],
            weights: theta[1..].to_vec(),
        })
    }

    fn score(&self, row: &[Option<f64>]) -> f64 {
        let mut s = self.bias;
        for j in 0..self.weights.len() {
            let v = match row.get(j).copied().flatten().filter(|x| x.is_finite()) {
                Some(x) => ((x - self.means[j]) / self.stds[j]).clamp(-6.0, 6.0),
                None => 0.0,
            };
            s += self.weights[j] * v;
        }
        s
    }
}

fn fnmr_at_target_fmr(genuine: &[f64], impostor: &[f64], target_fmr: f64) -> Option<(f64, f64)> {
    if genuine.is_empty() || impostor.is_empty() {
        return None;
    }
    let mut imp = impostor.to_vec();
    imp.sort_by(f64::total_cmp);
    let n_imp = imp.len();
    let max_fa = ((n_imp as f64) * target_fmr).floor() as usize;
    let idx = n_imp.saturating_sub(max_fa + 1);
    let thr = imp[idx];
    let misses = genuine.iter().filter(|&&s| s <= thr).count();
    Some((misses as f64 / genuine.len() as f64, thr))
}

// ---------------------------------------------------------------------------
// Image loading (pure-Rust BMP + batched ImageMagick P6 pipe for JPEG/PNG)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct LoadedImage {
    rgb: Vec<u8>,
    width: u32,
    height: u32,
}

fn read_le_u16(buf: &[u8], off: usize) -> Result<u16, String> {
    let s = buf.get(off..off + 2).ok_or("truncated u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(buf: &[u8], off: usize) -> Result<u32, String> {
    let s = buf.get(off..off + 4).ok_or("truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_i32(buf: &[u8], off: usize) -> Result<i32, String> {
    let s = buf.get(off..off + 4).ok_or("truncated i32")?;
    Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_bmp(bytes: &[u8]) -> Result<LoadedImage, String> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err("invalid BMP signature".to_string());
    }
    let data_off = read_le_u32(bytes, 10)? as usize;
    let dib_size = read_le_u32(bytes, 14)? as usize;
    if dib_size < 40 || 14usize.saturating_add(dib_size) > bytes.len() {
        return Err(format!("unsupported BMP DIB header size {dib_size}"));
    }
    let raw_w = read_le_i32(bytes, 18)?;
    let raw_h = read_le_i32(bytes, 22)?;
    let planes = read_le_u16(bytes, 26)?;
    let bpp = read_le_u16(bytes, 28)?;
    let comp = read_le_u32(bytes, 30)?;
    if planes != 1 || comp != 0 || raw_w <= 0 || raw_h == 0 {
        return Err("unsupported BMP geometry/compression".to_string());
    }
    let top_down = raw_h < 0;
    let w = usize::try_from(raw_w).map_err(|_| "BMP width overflow".to_string())?;
    let h = usize::try_from(raw_h.unsigned_abs()).map_err(|_| "BMP height overflow".to_string())?;
    let width = u32::try_from(w).map_err(|_| "BMP width u32 overflow".to_string())?;
    let height = u32::try_from(h).map_err(|_| "BMP height u32 overflow".to_string())?;
    let npix = w.checked_mul(h).ok_or("BMP pixel count overflow")?;
    let rgb_len = npix.checked_mul(3).ok_or("BMP RGB size overflow")?;
    if rgb_len > isize::MAX as usize {
        return Err("BMP RGB allocation exceeds addressable range".to_string());
    }

    match bpp {
        8 => {
            let pal_start = 14usize
                .checked_add(dib_size)
                .ok_or("BMP palette start overflow")?;
            let pal_raw = read_le_u32(bytes, 46)? as usize;
            let pal_entries = if pal_raw == 0 { 256 } else { pal_raw.min(256) };
            let pal_end = pal_start
                .checked_add(pal_entries * 4)
                .ok_or("BMP palette overflow")?;
            if pal_end > bytes.len() || pal_end > data_off {
                return Err("BMP palette truncated".to_string());
            }
            let row_stride = w.checked_add(3).ok_or("BMP stride overflow")? & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 8-bit payload truncated".to_string());
            }
            let mut rgb = vec![0u8; rgb_len];
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src = &bytes[data_off + row * row_stride..data_off + row * row_stride + w];
                for (x, &idx_u8) in src.iter().enumerate() {
                    let idx = usize::from(idx_u8);
                    if idx >= pal_entries {
                        return Err(format!("BMP palette index {idx} out of range"));
                    }
                    let po = pal_start + idx * 4;
                    let pi = (dst_y * w + x) * 3;
                    rgb[pi] = bytes[po + 2];
                    rgb[pi + 1] = bytes[po + 1];
                    rgb[pi + 2] = bytes[po];
                }
            }
            Ok(LoadedImage { rgb, width, height })
        }
        24 => {
            let row_bytes = w.checked_mul(3).ok_or("BMP row byte overflow")?;
            let row_stride = row_bytes.checked_add(3).ok_or("BMP stride overflow")? & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 24-bit payload truncated".to_string());
            }
            let mut rgb = vec![0u8; rgb_len];
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src =
                    &bytes[data_off + row * row_stride..data_off + row * row_stride + row_bytes];
                for x in 0..w {
                    let pi = (dst_y * w + x) * 3;
                    rgb[pi] = src[x * 3 + 2];
                    rgb[pi + 1] = src[x * 3 + 1];
                    rgb[pi + 2] = src[x * 3];
                }
            }
            Ok(LoadedImage { rgb, width, height })
        }
        other => Err(format!("unsupported BMP bit depth {other}")),
    }
}

fn parse_p6_at(data: &[u8], start_pos: usize) -> Result<(LoadedImage, usize), String> {
    let mut pos = start_pos;
    let mut tokens: [Option<String>; 4] = [None, None, None, None];
    for slot in &mut tokens {
        loop {
            while pos < data.len() && data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < data.len() && data[pos] == b'#' {
                while pos < data.len() && data[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            let start = pos;
            while pos < data.len() && !data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos == start {
                return Err("truncated P6 header".to_string());
            }
            *slot = Some(String::from_utf8_lossy(&data[start..pos]).into_owned());
            break;
        }
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return Err("missing whitespace after P6 maxval".to_string());
    }
    pos += 1;
    if tokens[0].as_deref() != Some("P6") {
        return Err("expected P6 magic".to_string());
    }
    let w: u32 = tokens[1]
        .as_deref()
        .ok_or("missing width")?
        .parse()
        .map_err(|e| format!("bad P6 width: {e}"))?;
    let h: u32 = tokens[2]
        .as_deref()
        .ok_or("missing height")?
        .parse()
        .map_err(|e| format!("bad P6 height: {e}"))?;
    let maxval: u32 = tokens[3]
        .as_deref()
        .ok_or("missing maxval")?
        .parse()
        .map_err(|e| format!("bad P6 maxval: {e}"))?;
    if w == 0 || h == 0 || maxval == 0 || maxval > 255 {
        return Err("invalid P6 dimensions or maxval".to_string());
    }
    let need = usize::try_from(w)
        .ok()
        .and_then(|wu| usize::try_from(h).ok().and_then(|hu| wu.checked_mul(hu)))
        .and_then(|px| px.checked_mul(3))
        .ok_or("P6 RGB overflow")?;
    let end = pos.checked_add(need).ok_or("P6 end overflow")?;
    if end > data.len() {
        return Err("truncated P6 payload".to_string());
    }
    Ok((
        LoadedImage {
            rgb: data[pos..end].to_vec(),
            width: w,
            height: h,
        },
        end,
    ))
}

fn load_image_single(path: &Path) -> Result<LoadedImage, String> {
    let is_bmp = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("bmp"));
    if is_bmp {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return decode_bmp(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    let out = Command::new("magick")
        .arg(path)
        .args(["-depth", "8", "-colorspace", "sRGB", "ppm:-"])
        .output()
        .map_err(|e| format!("failed to run magick on {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "magick failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    parse_p6_at(&out.stdout, 0)
        .map(|(img, _)| img)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn load_images_chunked(paths: &[PathBuf], chunk_size: usize) -> Vec<Result<LoadedImage, String>> {
    let mut results: Vec<Option<Result<LoadedImage, String>>> =
        (0..paths.len()).map(|_| None).collect();
    let mut non_bmp: Vec<(usize, &PathBuf)> = Vec::new();

    for (idx, p) in paths.iter().enumerate() {
        let is_bmp = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("bmp"));
        if is_bmp {
            results[idx] = Some(load_image_single(p));
        } else {
            non_bmp.push((idx, p));
        }
    }

    let step = chunk_size.max(1);
    for chunk in non_bmp.chunks(step) {
        let mut cmd = Command::new("magick");
        for &(_, p) in chunk {
            cmd.arg(p);
        }
        cmd.args(["-depth", "8", "-colorspace", "sRGB", "ppm:-"]);
        let batch_ok = match cmd.output() {
            Ok(out) if out.status.success() => {
                let mut parsed = Vec::with_capacity(chunk.len());
                let mut pos = 0usize;
                let mut ok = true;
                for _ in 0..chunk.len() {
                    match parse_p6_at(&out.stdout, pos) {
                        Ok((img, next_pos)) => {
                            parsed.push(img);
                            pos = next_pos;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && parsed.len() == chunk.len() {
                    for ((idx, _), img) in chunk.iter().zip(parsed.into_iter()) {
                        results[*idx] = Some(Ok(img));
                    }
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if !batch_ok {
            for &(idx, p) in chunk {
                results[idx] = Some(load_image_single(p));
            }
        }
    }

    results
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err("missing image decode slot".to_string())))
        .collect()
}

fn has_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|s| exts.iter().any(|e| s.eq_ignore_ascii_case(e)))
}

fn list_sorted_dirs(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if p.is_dir() {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

fn list_sorted_images(dir: &Path, exts: &[&str]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if p.is_file() && has_ext(&p, exts) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Vision models bundle & shared FairFace cache (Gates 4.1, 4.2, 4.6)
// ---------------------------------------------------------------------------

struct VisionModels {
    det: Detector,
    embed: Embedder,
    mesh: FaceMesh,
    pad_vit: PadVit,
}

impl VisionModels {
    fn load(models_dir: &Path) -> Result<Self, String> {
        let load_str = |name: &str| -> Result<String, String> {
            models_dir
                .join(name)
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("non-UTF8 model path for {name}"))
        };
        let det_p = load_str("face_detection_yunet_2023mar.onnx")?;
        let emb_p = load_str("glintr100.onnx")?;
        let mesh_p = load_str("face_landmarks_detector.tflite")?;
        let vit_p = load_str("liveness_vit.onnx")?;
        let det =
            Detector::load_from_file(&det_p).map_err(|e| format!("load YuNet {det_p}: {e}"))?;
        let embed =
            Embedder::load_from_file(&emb_p).map_err(|e| format!("load AuraFace {emb_p}: {e}"))?;
        let mesh = FaceMesh::load_from_file(&mesh_p)
            .map_err(|e| format!("load FaceMesh {mesh_p}: {e}"))?;
        let pad_vit =
            PadVit::load_from_file(&vit_p).map_err(|e| format!("load PadVit {vit_p}: {e}"))?;
        Ok(Self {
            det,
            embed,
            mesh,
            pad_vit,
        })
    }

    fn detect_top(&mut self, img: &LoadedImage) -> Option<([f32; 4], Landmarks5)> {
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        let top = self.det.detect(&view).ok().and_then(|dets| {
            dets.into_iter()
                .filter(detection_is_finite)
                .max_by(|a, b| a.score.total_cmp(&b.score))
        })?;
        Some((top.bbox, top.landmarks))
    }

    fn extract_mesh_and_pose(
        &mut self,
        img: &LoadedImage,
        bbox: &[f32; 4],
    ) -> Option<(Vec<(f32, f32)>, Pose3D)> {
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        let lm = self.mesh.landmarks(&view, bbox, MESH_MARGIN).ok()?;
        if lm.len() < MESH_MIN_LM {
            return None;
        }
        let pose = solve_odlt_lost(&lm, img.width, img.height, None)?;
        Some((lm, pose))
    }

    fn embed_chip(&mut self, chip_rgb: &[u8]) -> Option<[f32; 512]> {
        self.embed.embed_with_norm(chip_rgb).ok().map(|(e, _)| e)
    }

    fn pad_vit_p_spoof(&mut self, img: &LoadedImage, bbox: &[f32; 4]) -> Option<f64> {
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        self.pad_vit
            .p_spoof(&view, bbox)
            .ok()
            .map(f64::from)
            .filter(|v| v.is_finite())
    }
}

#[derive(Clone)]
struct FairFaceEntry {
    group: &'static str,
    face_luma_p50: Option<f64>,
    skin_chroma_eff_rank: Option<f64>,
    blue_shadow_ratio: Option<f64>,
    ofiq_uniformity_raw: Option<f64>,
    pose_abs_max_deg: Option<f64>,
    relight_status: Option<RelightStatus>,
    relight_beta: Option<f64>,
    sh_lateral_ratio: Option<f64>,
    trig_ofiq: bool,
    trig_lat: bool,
    trig_neg_front: bool,
    trig_under_exp: bool,
}

struct RealDatasetCache {
    fairface: Option<Vec<FairFaceEntry>>,
}

impl RealDatasetCache {
    fn empty() -> Self {
        Self { fairface: None }
    }

    fn ensure_fairface(
        &mut self,
        recog_root: &Path,
        models: &mut VisionModels,
        max_per_group: usize,
    ) -> Result<&[FairFaceEntry], String> {
        if self.fairface.is_none() {
            let ff_root = recog_root.join("fairface");
            let fg_cfg = RgbForensicsConfig::default();
            let rl_cfg = ShRelightConfig::default();
            let mut entries = Vec::new();
            for group in FAIRFACE_GROUPS {
                let dir = ff_root.join(group);
                let all_imgs = list_sorted_images(&dir, &["jpg", "jpeg", "png"])?;
                let idxs = evenly_spaced_indices(all_imgs.len(), max_per_group);
                let paths: Vec<PathBuf> = idxs.into_iter().map(|i| all_imgs[i].clone()).collect();
                for chunk in paths.chunks(64) {
                    let decoded = load_images_chunked(chunk, 64);
                    for img in decoded.into_iter().flatten() {
                        let Some((bbox, lm5)) = models.detect_top(&img) else {
                            continue;
                        };
                        let fg =
                            analyze_rgb_forensics(&img.rgb, img.width, img.height, &bbox, &fg_cfg);
                        let face_luma_p50 = fg
                            .as_ref()
                            .and_then(|r| r.noise.map(|n| n.face_luma_p50))
                            .or_else(|| {
                                face_interior_median_luma(&img.rgb, img.width, img.height, &bbox)
                            });
                        let skin_chroma_eff_rank = fg.as_ref().and_then(|r| r.skin_chroma_eff_rank);
                        let blue_shadow_ratio = fg.as_ref().and_then(|r| r.blue_shadow_ratio);
                        let bg_ratio = fg.as_ref().and_then(|r| r.bg_to_face_luma_ratio);
                        let flat_sig = fg.as_ref().and_then(|r| r.noise.map(|n| n.face_sigma_flat));

                        let mut ofiq_uniformity_raw = None;
                        let mut pose_abs_max_deg = None;
                        let mut relight_status = None;
                        let mut relight_beta = None;
                        let mut sh_lateral_ratio = None;
                        let mut trig_ofiq = false;
                        let mut trig_lat = false;
                        let mut trig_neg_front = false;
                        let mut trig_under_exp = false;

                        if let Some((mesh_lm, pose)) = models.extract_mesh_and_pose(&img, &bbox) {
                            pose_abs_max_deg = Some(
                                f64::from(pose.yaw_deg.abs())
                                    .max(f64::from(pose.pitch_deg.abs()))
                                    .max(f64::from(pose.roll_deg.abs())),
                            );
                            let ofiq = measure_ofiq_quality(
                                &img.rgb,
                                img.width,
                                img.height,
                                3,
                                &lm5,
                                Some(&mesh_lm),
                                Some(pose),
                            );
                            ofiq_uniformity_raw = ofiq
                                .as_ref()
                                .map(|o| f64::from(o.illumination_uniformity_raw));
                            let view = RgbView {
                                data: &img.rgb,
                                width: img.width,
                                height: img.height,
                            };
                            if let Ok(chip) = align_to_arcface(&view, &lm5) {
                                let out = evaluate_and_relight_chip_sh9(
                                    &img.rgb,
                                    img.width,
                                    img.height,
                                    &chip,
                                    &lm5,
                                    &mesh_lm,
                                    &pose,
                                    ofiq.as_ref(),
                                    bg_ratio,
                                    flat_sig,
                                    &rl_cfg,
                                );
                                relight_status = Some(out.diagnostics.status);
                                relight_beta = Some(out.diagnostics.applied_beta);
                                sh_lateral_ratio = Some(out.diagnostics.sh_lateral_ratio);
                                trig_ofiq = ofiq.as_ref().is_some_and(|o| {
                                    f64::from(o.illumination_uniformity_raw)
                                        < rl_cfg.ofiq_uniformity_trigger
                                });
                                trig_lat = out.diagnostics.sh_lateral_ratio
                                    > rl_cfg.sh_lateral_ratio_trigger;
                                let c0_safe = out.diagnostics.sh_coeffs[0].max(1e-4);
                                trig_neg_front = (out.diagnostics.sh_coeffs[2] / c0_safe)
                                    < rl_cfg.sh_negative_frontal_trigger;
                                trig_under_exp = ofiq.as_ref().is_some_and(|o| {
                                    f64::from(o.under_exposure_frac) > rl_cfg.under_exposure_trigger
                                });
                            }
                        }

                        entries.push(FairFaceEntry {
                            group,
                            face_luma_p50,
                            skin_chroma_eff_rank,
                            blue_shadow_ratio,
                            ofiq_uniformity_raw,
                            pose_abs_max_deg,
                            relight_status,
                            relight_beta,
                            sh_lateral_ratio,
                            trig_ofiq,
                            trig_lat,
                            trig_neg_front,
                            trig_under_exp,
                        });
                    }
                }
            }
            self.fairface = Some(entries);
        }
        self.fairface
            .as_deref()
            .ok_or_else(|| "fairface cache unavailable".to_string())
    }
}

fn face_interior_median_luma(rgb: &[u8], width: u32, height: u32, bbox: &[f32; 4]) -> Option<f64> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    if rgb.len() < w.checked_mul(h)?.checked_mul(3)? {
        return None;
    }
    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    let bw = bx1 - bx0;
    let bh = by1 - by0;
    if bw < 8.0 || bh < 8.0 {
        return None;
    }
    let x0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let x1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    let y0 = (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize;
    let y1 = (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize;
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    let mut vals = Vec::with_capacity((x1 - x0) * (y1 - y0));
    for y in y0..y1 {
        let row = y * w;
        for x in x0..x1 {
            let off = (row + x) * 3;
            let y_val = 0.299 * f64::from(rgb[off])
                + 0.587 * f64::from(rgb[off + 1])
                + 0.114 * f64::from(rgb[off + 2]);
            vals.push(y_val);
        }
    }
    median_f64(&vals)
}

// ---------------------------------------------------------------------------
// Gate 4.1: Passive RGB Forensics & MJPEG/Demographic Safety
// ---------------------------------------------------------------------------

fn bbox_for_target_m_raw(m_raw: usize) -> (u32, u32, [f32; 4]) {
    let mut bw = ((m_raw * 4) / 3).saturating_sub(4).max(32);
    while {
        let xf0 = (0.125 * bw as f64).floor() as usize;
        let xf1 = (bw as f64 - 0.125 * bw as f64).ceil() as usize;
        xf1 - xf0 < m_raw
    } {
        bw += 1;
    }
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

fn make_forensics_mode_frame(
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
            let n = sigma * rng.next_normal();
            let v = (base + n).round().clamp(0.0, 255.0) as u8;
            let off = (y * w + x) * 3;
            rgb[off] = v;
            rgb[off + 1] = v;
            rgb[off + 2] = v;
        }
    }
    rgb
}

fn spec_fft_open_fraction(m_raw: usize) -> Option<(usize, usize, f64)> {
    let (n, m_eff, j8, j16, h_notch, r_pt) = if m_raw < 48 {
        return None;
    } else if m_raw < 64 {
        (FORENSICS_FFT_N_SMALL, m_raw, 8i32, 4i32, 1i32, 1i32)
    } else if m_raw < 96 {
        (FORENSICS_FFT_N_SMALL, FORENSICS_FFT_N_SMALL, 8, 4, 1, 1)
    } else if m_raw < 128 {
        (FORENSICS_FFT_N, m_raw, 16, 8, 1, 2)
    } else {
        (FORENSICS_FFT_N, FORENSICS_FFT_N, 16, 8, 1, 1)
    };
    let half_n = n / 2;
    let n_f = n as f64;
    let m_f = m_eff as f64;
    let rho_min = (2.5 * n_f / m_f).max(5.0);
    let rho_max = 0.47 * n_f;
    let card_half = 2.max(h_notch);
    let g_h = h_notch.max(r_pt);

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
            let rho = (f64::from(su) * f64::from(su) + f64::from(sv) * f64::from(sv)).sqrt();
            if rho < rho_min || rho > rho_max {
                continue;
            }
            in_band += 1;
            let au = su.abs();
            let av = sv.abs();
            if au <= card_half || av <= card_half {
                continue;
            }
            let mut blocked = false;
            for k in 1..=4 {
                if (au - k * j8).abs() <= h_notch || (av - k * j8).abs() <= h_notch {
                    blocked = true;
                    break;
                }
            }
            if !blocked && m_eff < n && r_pt > h_notch {
                'cross: for k1 in 1..=4 {
                    if (au - k1 * j8).abs() <= r_pt {
                        for k2 in 1..=4 {
                            if (av - k2 * j8).abs() <= r_pt {
                                blocked = true;
                                break 'cross;
                            }
                        }
                    }
                }
            }
            if !blocked {
                'mcu: for k1 in 0..=8 {
                    if (au - k1 * j16).abs() <= r_pt {
                        for k2 in 0..=8 {
                            if (k1 % 2 != 0 || k2 % 2 != 0) && (av - k2 * j16).abs() <= r_pt {
                                blocked = true;
                                break 'mcu;
                            }
                        }
                    }
                }
            }
            if !blocked && m_eff < n {
                for k in [1i32, 3, 5, 7] {
                    if ((au - k * j16).abs() <= g_h && av <= g_h + 2)
                        || ((av - k * j16).abs() <= g_h && au <= g_h + 2)
                    {
                        blocked = true;
                        break;
                    }
                }
            }
            if !blocked {
                open += 1;
            }
        }
    }
    Some((n, m_eff, (open as f64) / (in_band.max(1) as f64)))
}

struct ForensicsSample {
    is_spoof: bool,
    is_train: bool,
    is_hr1: bool,
    attack_kind: &'static str, // "live", "print", "screen", "hr1"
    legacy_moire: f64,
    report: RgbForensicsReport,
}

fn forensics_full_features(r: &RgbForensicsReport) -> Vec<Option<f64>> {
    vec![
        r.moire_peak_excess_face,
        r.delta_moire_peak_excess,
        r.spectral_slope_face,
        r.delta_spectral_slope,
        r.angular_anisotropy_face,
        Some(r.specular_frac_face),
        r.chroma_to_luma_ratio,
        r.skin_chroma_eff_rank,
        r.skin_chroma_eig_ratio,
        r.blue_shadow_ratio,
    ]
}

fn forensics_face_only_features(r: &RgbForensicsReport) -> Vec<Option<f64>> {
    vec![
        r.moire_peak_excess_face,
        r.spectral_slope_face,
        r.angular_anisotropy_face,
        Some(r.specular_frac_face),
        r.chroma_to_luma_ratio,
        r.skin_chroma_eff_rank,
        r.skin_chroma_eig_ratio,
        r.blue_shadow_ratio,
    ]
}

fn eval_oulu_npu_forensics(
    datasets_root: &Path,
    models: &mut VisionModels,
    max_samples: usize,
) -> Result<Vec<ForensicsSample>, String> {
    let root = datasets_root.join("oulu_npu");
    let fg_cfg = RgbForensicsConfig::default();

    let mut live_items: Vec<(u32, &'static str, PathBuf)> = Vec::new();
    let mut spoof_by_pai: BTreeMap<u32, Vec<(u32, &'static str, PathBuf)>> = BTreeMap::new();

    for (sub, is_live) in [("true", true), ("false", false)] {
        let files = list_sorted_images(&root.join(sub), &["jpg", "jpeg", "png"])?;
        for p in files {
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let parts: Vec<&str> = stem.split('_').collect();
            if parts.len() >= 4 {
                if let (Ok(user), Ok(pai)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                    if is_live {
                        live_items.push((user, "live", p));
                    } else {
                        let kind = if pai == 2 || pai == 3 {
                            "print"
                        } else {
                            "screen"
                        };
                        spoof_by_pai.entry(pai).or_default().push((user, kind, p));
                    }
                }
            }
        }
    }

    let total_spoof: usize = spoof_by_pai.values().map(Vec::len).sum();
    let class_caps = allocate_bucket_caps(max_samples, &[live_items.len(), total_spoof]);
    let live_cap = class_caps[0];
    let spoof_cap = class_caps[1];

    let mut chosen: Vec<(bool, u32, &'static str, PathBuf)> = Vec::new();
    for idx in evenly_spaced_indices(live_items.len(), live_cap) {
        let (user, kind, ref p) = live_items[idx];
        chosen.push((false, user, kind, p.clone()));
    }
    let spoof_buckets: Vec<_> = spoof_by_pai.into_values().collect();
    let spoof_lens: Vec<usize> = spoof_buckets.iter().map(Vec::len).collect();
    let pai_caps = allocate_bucket_caps(spoof_cap, &spoof_lens);
    for (bucket, per_pai) in spoof_buckets.into_iter().zip(pai_caps.into_iter()) {
        for idx in evenly_spaced_indices(bucket.len(), per_pai) {
            let (user, kind, ref p) = bucket[idx];
            chosen.push((true, user, kind, p.clone()));
        }
    }

    let mut users_set = BTreeSet::new();
    for &(_, user, _, _) in &chosen {
        users_set.insert(user);
    }
    let users_sorted: Vec<u32> = users_set.into_iter().collect();
    let train_users: BTreeSet<u32> = users_sorted
        .iter()
        .enumerate()
        .filter_map(|(i, &u)| (i % 2 == 0).then_some(u))
        .collect();

    let mut out = Vec::with_capacity(chosen.len());
    for chunk in chosen.chunks(16) {
        let paths: Vec<PathBuf> = chunk.iter().map(|x| x.3.clone()).collect();
        let imgs = load_images_chunked(&paths, 16);
        for (&(is_spoof, user, kind, _), img_res) in chunk.iter().zip(imgs.into_iter()) {
            let Ok(img) = img_res else { continue };
            let Some((bbox, _)) = models.detect_top(&img) else {
                continue;
            };
            let gray = face_gray_n(&img.rgb, img.width, img.height, &bbox);
            let leg = f64::from(moire_score(&gray));
            let Some(rep) = analyze_rgb_forensics(&img.rgb, img.width, img.height, &bbox, &fg_cfg)
            else {
                continue;
            };
            if leg.is_finite() {
                out.push(ForensicsSample {
                    is_spoof,
                    is_train: train_users.contains(&user),
                    is_hr1: false,
                    attack_kind: kind,
                    legacy_moire: leg,
                    report: rep,
                });
            }
        }
    }
    Ok(out)
}

fn eval_casia_fasd_forensics(
    datasets_root: &Path,
    models: &mut VisionModels,
    max_samples: usize,
) -> Result<Vec<ForensicsSample>, String> {
    let root = datasets_root.join("casia_fasd");
    let fg_cfg = RgbForensicsConfig::default();

    let collect_mid_frames =
        |split: &str, cls: &str, skip_aug: bool| -> Result<Vec<(String, PathBuf)>, String> {
            let dir = root.join(split).join(cls);
            let mut grouped: BTreeMap<String, Vec<(u32, PathBuf)>> = BTreeMap::new();
            for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
                let p = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
                if !p.is_file() || !has_ext(&p, &["png", "jpg", "jpeg"]) {
                    continue;
                }
                let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some((vid, fstr)) = stem.rsplit_once('f') else {
                    continue;
                };
                let Ok(fnum) = fstr.parse::<u32>() else {
                    continue;
                };
                if skip_aug && (vid.starts_with('b') || vid.starts_with('f')) {
                    continue;
                }
                grouped.entry(vid.to_string()).or_default().push((fnum, p));
            }
            let mut out = Vec::with_capacity(grouped.len());
            for (vid, mut frames) in grouped {
                frames.sort_by_key(|&(n, _)| n);
                let vtype = vid
                    .split_once('v')
                    .map_or_else(|| "unknown".to_string(), |(_, vt)| vt.to_string());
                let mid = frames.len() / 2;
                out.push((vtype, frames[mid].1.clone()));
            }
            Ok(out)
        };

    let stratify = |items: Vec<(String, PathBuf)>, cap: usize| -> Vec<(String, PathBuf)> {
        if cap == 0 {
            return Vec::new();
        }
        if items.len() <= cap {
            return items;
        }
        let mut by_type: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for (vt, p) in items {
            by_type.entry(vt).or_default().push(p);
        }
        let type_entries: Vec<(String, Vec<PathBuf>)> = by_type.into_iter().collect();
        let type_lens: Vec<usize> = type_entries.iter().map(|(_, b)| b.len()).collect();
        let type_caps = allocate_bucket_caps(cap, &type_lens);
        let mut chosen = Vec::with_capacity(cap);
        for ((vt, bucket), per_type) in type_entries.into_iter().zip(type_caps.into_iter()) {
            for idx in evenly_spaced_indices(bucket.len(), per_type) {
                chosen.push((vt.clone(), bucket[idx].clone()));
            }
        }
        chosen
    };

    let train_live_all = collect_mid_frames("train", "live", true)?;
    let train_spoof_all = collect_mid_frames("train", "spoof", false)?;
    let test_live_all = collect_mid_frames("test", "live", false)?;
    let test_spoof_all = collect_mid_frames("test", "spoof", false)?;
    let quad_caps = allocate_bucket_caps(
        max_samples,
        &[
            train_live_all.len(),
            train_spoof_all.len(),
            test_live_all.len(),
            test_spoof_all.len(),
        ],
    );
    let train_live = stratify(train_live_all, quad_caps[0]);
    let train_spoof = stratify(train_spoof_all, quad_caps[1]);
    let test_live = stratify(test_live_all, quad_caps[2]);
    let test_spoof = stratify(test_spoof_all, quad_caps[3]);

    let mut chosen: Vec<(bool, bool, String, PathBuf)> = Vec::new();
    for (vt, p) in train_live {
        chosen.push((false, true, vt, p));
    }
    for (vt, p) in train_spoof {
        chosen.push((true, true, vt, p));
    }
    for (vt, p) in test_live {
        chosen.push((false, false, vt, p));
    }
    for (vt, p) in test_spoof {
        chosen.push((true, false, vt, p));
    }

    let mut out = Vec::with_capacity(chosen.len());
    for chunk in chosen.chunks(64) {
        let paths: Vec<PathBuf> = chunk.iter().map(|x| x.3.clone()).collect();
        let imgs = load_images_chunked(&paths, 64);
        for ((is_spoof, is_train, vtype, _), img_res) in chunk.iter().zip(imgs.into_iter()) {
            let Ok(img) = img_res else { continue };
            let Some((bbox, _)) = models.detect_top(&img) else {
                continue;
            };
            let gray = face_gray_n(&img.rgb, img.width, img.height, &bbox);
            let leg = f64::from(moire_score(&gray));
            let Some(rep) = analyze_rgb_forensics(&img.rgb, img.width, img.height, &bbox, &fg_cfg)
            else {
                continue;
            };
            let is_hr1 = *is_spoof && vtype == "HR_1";
            let attack_kind = if !*is_spoof {
                "live"
            } else if is_hr1 {
                "hr1"
            } else if matches!(vtype.as_str(), "7" | "8" | "HR_4") {
                "screen"
            } else {
                "print"
            };
            if leg.is_finite() {
                out.push(ForensicsSample {
                    is_spoof: *is_spoof,
                    is_train: *is_train,
                    is_hr1,
                    attack_kind,
                    legacy_moire: leg,
                    report: rep,
                });
            }
        }
    }
    Ok(out)
}

fn run_gate_4_1_forensics(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let cfg = RgbForensicsConfig::default();

    // 1. M_raw < 48 abstains cleanly from FFT while keeping chroma and noise.
    let (w_small, h_small, bbox_small) = bbox_for_target_m_raw(36);
    let rgb_small = make_forensics_mode_frame(
        w_small,
        h_small,
        &bbox_small,
        "clean_smooth",
        1.5,
        cli.seed ^ 0x101,
    );
    let small_abstain_ok =
        match analyze_rgb_forensics(&rgb_small, w_small, h_small, &bbox_small, &cfg) {
            Some(r) => {
                r.fft_patch_side == 0
                    && r.moire_peak_excess_face.is_none()
                    && r.delta_moire_peak_excess.is_none()
                    && r.spectral_slope_face.is_none()
                    && r.delta_spectral_slope.is_none()
                    && r.angular_anisotropy_face.is_none()
                    && r.chroma_to_luma_ratio.is_some()
                    && r.skin_chroma_eff_rank.is_some()
                    && r.noise.is_some()
            }
            None => false,
        };

    // 2. Open spectral fraction verification across regimes.
    let mut open_frac_rows = Vec::new();
    let mut open_fracs_ok = true;
    for &(m_raw, lo, hi) in &[
        (48usize, 0.18_f64, 0.24_f64),
        (64usize, 0.18_f64, 0.24_f64),
        (96usize, 0.40_f64, 0.46_f64),
        (128usize, 0.57_f64, 0.63_f64),
    ] {
        let Some((n, m_eff, frac)) = spec_fft_open_fraction(m_raw) else {
            open_fracs_ok = false;
            continue;
        };
        let ok = (lo..=hi).contains(&frac);
        open_fracs_ok &= ok;
        open_frac_rows.push(json!({
            "m_raw": m_raw,
            "fft_n": n,
            "m_eff": m_eff,
            "open_frac": frac,
            "pass": ok,
        }));
    }

    // 3. Paired 8 modes x 8 patch sizes x 2 sigmas (128 checks, fixed reference noise-field seed
    //    42 matching forensics.rs:1560) plus a cli.seed-derived paired-excess check across the
    //    exact same 128-point grid.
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
    let sigmas = [1.5_f64, 0.8_f64];
    let paired_reference_seed = 42u64;
    let mut total_mode_checks = 0usize;
    let mut false_moire_triggers = 0usize;
    let mut max_non_moire_rp = 0.0_f64;
    let mut patch_side_ok = true;
    let mut mcu_neg_control_ok = true;
    let mut min_moire_rp = f64::INFINITY;
    let mut min_moire_delta_rp = f64::INFINITY;
    let mut moire_scores = Vec::new();
    let mut clean_scores = Vec::new();

    let mut cli_seed_checks = 0usize;
    let mut cli_seed_clean_ge = 0usize;
    let mut cli_seed_artifact_ge = 0usize;
    let mut cli_seed_paired_excesses = Vec::new();
    let mut cli_seed_max_excess = f64::NEG_INFINITY;

    for (pi, &m_raw) in patch_sizes.iter().enumerate() {
        let (w, h, bbox) = bbox_for_target_m_raw(m_raw);
        let expected_side = if (64..96).contains(&m_raw) { 64 } else { m_raw };
        for &sigma in &sigmas {
            for &mode in &modes {
                total_mode_checks += 1;
                let rgb =
                    make_forensics_mode_frame(w, h, &bbox, mode, sigma, paired_reference_seed);
                let Some(rep) = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg) else {
                    false_moire_triggers += 1;
                    continue;
                };
                if rep.fft_patch_side != expected_side || !rep.bg_available {
                    patch_side_ok = false;
                }
                match rep.moire_peak_excess_face {
                    Some(rp) if rp.is_finite() => {
                        max_non_moire_rp = max_non_moire_rp.max(rp);
                        if sigma == 1.5 {
                            clean_scores.push(rp);
                        }
                        if rp >= 7.5 {
                            false_moire_triggers += 1;
                        }
                    }
                    _ => {
                        false_moire_triggers += 1;
                    }
                }
            }

            let cli_pair_seed = cli.seed ^ 0x4100_0000 ^ (pi as u64);
            let mut cli_clean_rp = None;
            for &mode in &modes {
                cli_seed_checks += 1;
                let rgb = make_forensics_mode_frame(w, h, &bbox, mode, sigma, cli_pair_seed);
                if let Some(rp) = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg)
                    .and_then(|r| r.moire_peak_excess_face)
                {
                    if mode == "clean_smooth" {
                        cli_clean_rp = Some(rp);
                        if rp >= 7.5 {
                            cli_seed_clean_ge += 1;
                        }
                    } else {
                        if rp >= 7.5 {
                            cli_seed_artifact_ge += 1;
                        }
                        if let Some(base_rp) = cli_clean_rp {
                            let excess = rp - base_rp;
                            cli_seed_paired_excesses.push(excess);
                            cli_seed_max_excess = cli_seed_max_excess.max(excess);
                        }
                    }
                }
            }
        }
        if m_raw >= 96 {
            let mut no_mcu_cfg = cfg;
            no_mcu_cfg.mjpeg_mcu16_notch = false;
            let rgb_mcu =
                make_forensics_mode_frame(w, h, &bbox, "mcu_16x16_2d", 1.5, paired_reference_seed);
            let unnotched_rp = analyze_rgb_forensics(&rgb_mcu, w, h, &bbox, &no_mcu_cfg)
                .and_then(|r| r.moire_peak_excess_face)
                .unwrap_or(0.0);
            if unnotched_rp <= 15.0 {
                mcu_neg_control_ok = false;
            }
        }
        let rgb_m = make_forensics_mode_frame(
            w,
            h,
            &bbox,
            "moire_diag",
            1.5,
            cli.seed ^ 0xCAFE_0000 ^ (pi as u64),
        );
        if let Some(rep_m) = analyze_rgb_forensics(&rgb_m, w, h, &bbox, &cfg) {
            if let Some(rp) = rep_m.moire_peak_excess_face {
                min_moire_rp = min_moire_rp.min(rp);
                moire_scores.push(rp);
            }
            if let Some(drp) = rep_m.delta_moire_peak_excess {
                min_moire_delta_rp = min_moire_delta_rp.min(drp);
            }
        } else {
            min_moire_rp = 0.0;
            min_moire_delta_rp = 0.0;
        }
    }
    let synth_moire_auc = roc_auc(&moire_scores, &clean_scores).unwrap_or(0.0);
    let cli_seed_median_excess = median_f64(&cli_seed_paired_excesses);
    let cli_seed_paired_excess_ok = cli_seed_median_excess.is_some_and(|v| v.abs() < 0.5);

    // 4. Honest independent-seed AWGN quantized Rayleigh tail audit at N=64 vs N=128.
    let mut awgn_tail_rows = Vec::new();
    for &m_raw in &[64usize, 128usize] {
        let (w, h, bbox) = bbox_for_target_m_raw(m_raw);
        let n_trials = 50usize;
        let mut clean_ge = 0usize;
        let mut jpeg_ge = 0usize;
        let mut mcu_ge = 0usize;
        let mut clean_rps = Vec::with_capacity(n_trials);
        let mut jpeg_rps = Vec::with_capacity(n_trials);
        let mut mcu_rps = Vec::with_capacity(n_trials);
        for t in 0..n_trials {
            let s = cli.seed ^ 0x4100_0000 ^ ((m_raw as u64) << 16) ^ (t as u64);
            for (mode, cnt, vec_out) in [
                ("clean_smooth", &mut clean_ge, &mut clean_rps),
                ("jpeg_8x8_block", &mut jpeg_ge, &mut jpeg_rps),
                ("mcu_16x16_block", &mut mcu_ge, &mut mcu_rps),
            ] {
                let rgb = make_forensics_mode_frame(w, h, &bbox, mode, 1.5, s);
                if let Some(rp) = analyze_rgb_forensics(&rgb, w, h, &bbox, &cfg)
                    .and_then(|r| r.moire_peak_excess_face)
                {
                    if rp >= 7.5 {
                        *cnt += 1;
                    }
                    vec_out.push(rp);
                }
            }
        }
        awgn_tail_rows.push(json!({
            "m_raw": m_raw,
            "n_trials": n_trials,
            "clean_smooth_ge_7_5_rate": (clean_ge as f64) / (n_trials as f64),
            "jpeg_8x8_block_ge_7_5_rate": (jpeg_ge as f64) / (n_trials as f64),
            "mcu_16x16_block_ge_7_5_rate": (mcu_ge as f64) / (n_trials as f64),
            "clean_smooth_median_rp": json_opt(median_f64(&clean_rps)),
            "jpeg_8x8_block_median_rp": json_opt(median_f64(&jpeg_rps)),
            "mcu_16x16_block_median_rp": json_opt(median_f64(&mcu_rps)),
        }));
    }

    // 5. Close-up full-FOV crop abstention (10/10 frames).
    let mut closeup_passed = 0usize;
    let closeup_total = 10usize;
    for idx in 0..closeup_total {
        let side = 180u32 + (idx as u32) * 8;
        let bbox_cu = [0.0_f32, 0.0, side as f32, side as f32];
        let rgb_cu = make_forensics_mode_frame(
            side,
            side,
            &bbox_cu,
            "clean_grad",
            1.5,
            cli.seed ^ 0x5555 ^ (idx as u64),
        );
        if let Some(r) = analyze_rgb_forensics(&rgb_cu, side, side, &bbox_cu, &cfg) {
            let noise_ok = r.noise.is_some_and(|n| {
                n.bg_sigma_flat.is_none() && n.bg_sigma_lin.is_none() && !n.noise_spray_detected
            });
            if !r.bg_available
                && r.delta_moire_peak_excess.is_none()
                && r.delta_spectral_slope.is_none()
                && r.bg_to_face_luma_ratio.is_none()
                && noise_ok
            {
                closeup_passed += 1;
            }
        }
    }
    let closeup_ok = closeup_passed == closeup_total;

    // 6. Synthetic skin-tone invariance & 4:2:0 stride-2 sub-cell invariance.
    let (sw, sh) = (256u32, 256u32);
    let sbbox = [40.0_f32, 40.0, 200.0, 200.0];
    let mut synth_ranks = Vec::new();
    for &(y_base, cb_base, cr_base) in &[
        (175.0_f64, 118.0_f64, 142.0_f64),
        (130.0_f64, 114.0_f64, 148.0_f64),
        (85.0_f64, 122.0_f64, 138.0_f64),
    ] {
        let mut rgb = vec![0u8; (sw * sh * 3) as usize];
        for y in 0..sh as usize {
            for x in 0..sw as usize {
                let gx = (x / 2) as f64;
                let gy = (y / 2) as f64;
                let px = ycbcr_to_rgb_u8(
                    y_base + 6.0 * (0.15 * gx).sin(),
                    cb_base + 6.0 * (0.23 * gx + 0.11 * gy).cos(),
                    cr_base + 3.0 * (0.13 * gx - 0.29 * gy).sin(),
                );
                let off = (y * sw as usize + x) * 3;
                rgb[off..off + 3].copy_from_slice(&px);
            }
        }
        if let Some(rk) =
            analyze_rgb_forensics(&rgb, sw, sh, &sbbox, &cfg).and_then(|r| r.skin_chroma_eff_rank)
        {
            synth_ranks.push(rk);
        }
    }
    let synth_melanin_drift = if synth_ranks.len() == 3 {
        let min_r = synth_ranks.iter().copied().fold(f64::INFINITY, f64::min);
        let max_r = synth_ranks
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        max_r - min_r
    } else {
        f64::INFINITY
    };
    let synth_melanin_ok = synth_melanin_drift.is_finite() && synth_melanin_drift < 0.05;

    let synth_pass = small_abstain_ok
        && open_fracs_ok
        && false_moire_triggers == 0
        && cli_seed_paired_excess_ok
        && patch_side_ok
        && mcu_neg_control_ok
        && min_moire_rp >= 40.0
        && min_moire_delta_rp >= 30.0
        && (synth_moire_auc - 1.0).abs() < 1e-12
        && closeup_ok
        && synth_melanin_ok;

    // 7. Real datasets (OULU-NPU, CASIA-FASD, FairFace) when `!cli.synthetic`.
    let mut real_section = Value::Null;
    let mut real_pass = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 4.1".to_string())?;
        let oulu = eval_oulu_npu_forensics(&cli.datasets, m, cli.max_samples)?;
        let casia = eval_casia_fasd_forensics(&cli.datasets, m, cli.max_samples)?;

        // Subject-disjoint OULU-NPU train/test evaluation.
        let oulu_tr_pos: Vec<Vec<Option<f64>>> = oulu
            .iter()
            .filter(|s| s.is_train && s.is_spoof)
            .map(|s| forensics_full_features(&s.report))
            .collect();
        let oulu_tr_neg: Vec<Vec<Option<f64>>> = oulu
            .iter()
            .filter(|s| s.is_train && !s.is_spoof)
            .map(|s| forensics_full_features(&s.report))
            .collect();
        let oulu_tr_face_pos: Vec<Vec<Option<f64>>> = oulu
            .iter()
            .filter(|s| s.is_train && s.is_spoof)
            .map(|s| forensics_face_only_features(&s.report))
            .collect();
        let oulu_tr_face_neg: Vec<Vec<Option<f64>>> = oulu
            .iter()
            .filter(|s| s.is_train && !s.is_spoof)
            .map(|s| forensics_face_only_features(&s.report))
            .collect();

        let oulu_model = StandardizedLogisticModel::fit(&oulu_tr_pos, &oulu_tr_neg, 1.0);
        let oulu_face_model =
            StandardizedLogisticModel::fit(&oulu_tr_face_pos, &oulu_tr_face_neg, 1.0);

        let oulu_te_live: Vec<&ForensicsSample> =
            oulu.iter().filter(|s| !s.is_train && !s.is_spoof).collect();
        let oulu_te_spoof: Vec<&ForensicsSample> =
            oulu.iter().filter(|s| !s.is_train && s.is_spoof).collect();
        let oulu_te_screen: Vec<&ForensicsSample> = oulu_te_spoof
            .iter()
            .copied()
            .filter(|s| s.attack_kind == "screen")
            .collect();
        let oulu_te_print: Vec<&ForensicsSample> = oulu_te_spoof
            .iter()
            .copied()
            .filter(|s| s.attack_kind == "print")
            .collect();

        let eval_group_auc = |pos: &[&ForensicsSample],
                              neg: &[&ForensicsSample],
                              f: &dyn Fn(&ForensicsSample) -> Option<f64>|
         -> Option<f64> {
            let ps: Vec<f64> = pos.iter().filter_map(|s| f(s)).collect();
            let ns: Vec<f64> = neg.iter().filter_map(|s| f(s)).collect();
            roc_auc(&ps, &ns)
        };

        let oulu_legacy_all =
            eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| Some(s.legacy_moire));
        let oulu_legacy_screen =
            eval_group_auc(&oulu_te_screen, &oulu_te_live, &|s| Some(s.legacy_moire));
        let oulu_legacy_print =
            eval_group_auc(&oulu_te_print, &oulu_te_live, &|s| Some(s.legacy_moire));
        let oulu_p4_all = oulu_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_full_features(&s.report)))
            })
        });
        let oulu_p4_screen = oulu_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_screen, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_full_features(&s.report)))
            })
        });
        let oulu_p4_print = oulu_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_print, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_full_features(&s.report)))
            })
        });

        // CASIA-FASD train (excluding HR_1 from spoof train) -> test (both all-dir and excl-HR_1).
        let casia_tr_pos: Vec<Vec<Option<f64>>> = casia
            .iter()
            .filter(|s| s.is_train && s.is_spoof && !s.is_hr1)
            .map(|s| forensics_face_only_features(&s.report))
            .collect();
        let casia_tr_neg: Vec<Vec<Option<f64>>> = casia
            .iter()
            .filter(|s| s.is_train && !s.is_spoof)
            .map(|s| forensics_face_only_features(&s.report))
            .collect();
        let casia_face_model = StandardizedLogisticModel::fit(&casia_tr_pos, &casia_tr_neg, 1.0);

        let casia_te_live: Vec<&ForensicsSample> = casia
            .iter()
            .filter(|s| !s.is_train && !s.is_spoof)
            .collect();
        let casia_te_spoof_all: Vec<&ForensicsSample> =
            casia.iter().filter(|s| !s.is_train && s.is_spoof).collect();
        let casia_te_spoof_clean: Vec<&ForensicsSample> = casia_te_spoof_all
            .iter()
            .copied()
            .filter(|s| !s.is_hr1)
            .collect();
        let casia_te_screen: Vec<&ForensicsSample> = casia_te_spoof_clean
            .iter()
            .copied()
            .filter(|s| s.attack_kind == "screen")
            .collect();
        let casia_te_print: Vec<&ForensicsSample> = casia_te_spoof_clean
            .iter()
            .copied()
            .filter(|s| s.attack_kind == "print")
            .collect();
        let casia_te_hr1_count = casia_te_spoof_all.iter().filter(|s| s.is_hr1).count();

        let casia_legacy_all_dir = eval_group_auc(&casia_te_spoof_all, &casia_te_live, &|s| {
            Some(s.legacy_moire)
        });
        let casia_legacy_excl_hr1 = eval_group_auc(&casia_te_spoof_clean, &casia_te_live, &|s| {
            Some(s.legacy_moire)
        });
        let casia_p4_all_dir = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_spoof_all, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let casia_p4_excl_hr1 = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_spoof_clean, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let casia_p4_screen = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_screen, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let casia_p4_print = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_print, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });

        // Strict cross-dataset transfer (OULU train -> CASIA test, CASIA train -> OULU test).
        let xfer_oulu_to_casia_excl_hr1 = oulu_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_spoof_clean, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let xfer_oulu_to_casia_all_dir = oulu_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&casia_te_spoof_all, &casia_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let xfer_casia_to_oulu_all = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let xfer_casia_to_oulu_screen = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_screen, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });
        let xfer_casia_to_oulu_print = casia_face_model.as_ref().and_then(|mdl| {
            eval_group_auc(&oulu_te_print, &oulu_te_live, &|s| {
                Some(mdl.score(&forensics_face_only_features(&s.report)))
            })
        });

        let oulu_bg_rate =
            oulu.iter().filter(|s| s.report.bg_available).count() as f64 / oulu.len().max(1) as f64;
        let casia_bg_rate = casia.iter().filter(|s| s.report.bg_available).count() as f64
            / casia.len().max(1) as f64;
        let casia_fft_active_rate = casia.iter().filter(|s| s.report.fft_patch_side > 0).count()
            as f64
            / casia.len().max(1) as f64;

        // Cross-dataset AUC improvement criterion (fail closed if None).
        let oulu_beats_legacy = match (oulu_p4_all, oulu_legacy_all) {
            (Some(p4), Some(leg)) => p4 > leg,
            _ => false,
        };
        let casia_beats_legacy = match (casia_p4_excl_hr1, casia_legacy_excl_hr1) {
            (Some(p4), Some(leg)) => p4 > leg,
            _ => false,
        };
        let xfer_oulu_to_casia_beats_legacy =
            match (xfer_oulu_to_casia_excl_hr1, casia_legacy_excl_hr1) {
                (Some(p4), Some(leg)) => p4 > leg,
                _ => false,
            };
        let xfer_casia_to_oulu_beats_legacy = match (xfer_casia_to_oulu_all, oulu_legacy_all) {
            (Some(p4), Some(leg)) => p4 > leg,
            _ => false,
        };
        let cross_dataset_auc_ok = oulu_beats_legacy
            && casia_beats_legacy
            && xfer_oulu_to_casia_beats_legacy
            && xfer_casia_to_oulu_beats_legacy;

        // FairFace 7-group demographic variance ratio on adequate-luma skin (Y_skin >= 45.0).
        let ff_entries = cache.ensure_fairface(&cli.recog_datasets, m, cli.max_per_group)?;
        let mut ff_groups_json = Map::new();
        let mut rank_vars = Vec::new();
        let mut blue_vars = Vec::new();
        let mut rank_stds = Vec::new();
        let mut blue_stds = Vec::new();
        let mut rank_means = Vec::new();
        let mut blue_means = Vec::new();

        for group in FAIRFACE_GROUPS {
            let group_all: Vec<&FairFaceEntry> =
                ff_entries.iter().filter(|e| e.group == group).collect();
            let adequate: Vec<&FairFaceEntry> = group_all
                .iter()
                .copied()
                .filter(|e| e.face_luma_p50.is_some_and(|y| y >= 45.0))
                .collect();
            let rks: Vec<f64> = adequate
                .iter()
                .filter_map(|e| e.skin_chroma_eff_rank)
                .collect();
            let bls: Vec<f64> = adequate
                .iter()
                .filter_map(|e| e.blue_shadow_ratio)
                .collect();
            let rk_var = variance_f64(&rks);
            let bl_var = variance_f64(&bls);
            let rk_std = std_f64(&rks);
            let bl_std = std_f64(&bls);
            let rk_mean = mean_f64(&rks);
            let bl_mean = mean_f64(&bls);
            if let Some(v) = rk_var {
                rank_vars.push(v);
            }
            if let Some(v) = bl_var {
                blue_vars.push(v);
            }
            if let Some(s) = rk_std {
                rank_stds.push(s);
            }
            if let Some(s) = bl_std {
                blue_stds.push(s);
            }
            if let Some(mu) = rk_mean {
                rank_means.push(mu);
            }
            if let Some(mu) = bl_mean {
                blue_means.push(mu);
            }
            let bl_q25 = quantile_f64(&bls, 0.25);
            let bl_q75 = quantile_f64(&bls, 0.75);
            let bl_iqr = match (bl_q25, bl_q75) {
                (Some(a), Some(b)) => Some(b - a),
                _ => None,
            };
            let bl_p95 = quantile_f64(&bls, 0.95);
            let bl_max = bls.iter().copied().fold(None, |acc: Option<f64>, v| {
                Some(acc.map_or(v, |m| m.max(v)))
            });
            ff_groups_json.insert(
                group.to_string(),
                json!({
                    "detected_n": group_all.len(),
                    "adequate_luma_n": adequate.len(),
                    "rank_n": rks.len(),
                    "rank_mean": json_opt(rk_mean),
                    "rank_median": json_opt(median_f64(&rks)),
                    "rank_std": json_opt(rk_std),
                    "rank_var": json_opt(rk_var),
                    "blue_shadow_n": bls.len(),
                    "blue_shadow_mean": json_opt(bl_mean),
                    "blue_shadow_median": json_opt(median_f64(&bls)),
                    "blue_shadow_std": json_opt(bl_std),
                    "blue_shadow_var": json_opt(bl_var),
                    "blue_shadow_iqr": json_opt(bl_iqr),
                    "blue_shadow_p95": json_opt(bl_p95),
                    "blue_shadow_max": json_opt(bl_max),
                }),
            );
        }

        let ratio_opt = |vals: &[f64]| -> Option<f64> {
            if vals.len() != FAIRFACE_GROUPS.len() {
                return None;
            }
            let min_v = vals.iter().copied().fold(f64::INFINITY, f64::min);
            let max_v = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            if min_v > 1e-12 && max_v.is_finite() {
                Some(max_v / min_v)
            } else {
                None
            }
        };

        let rank_var_ratio = ratio_opt(&rank_vars);
        let blue_var_ratio = ratio_opt(&blue_vars);
        let rank_std_ratio = ratio_opt(&rank_stds);
        let blue_std_ratio = ratio_opt(&blue_stds);
        let rank_mean_ratio = ratio_opt(&rank_means);
        let blue_mean_ratio = ratio_opt(&blue_means);

        // Strict Spec Section 10.1 variance ratio <= 1.5x (fail closed on None).
        let fairface_var_ratio_ok =
            rank_var_ratio.is_some_and(|r| r <= 1.5) && blue_var_ratio.is_some_and(|r| r <= 1.5);

        real_pass = cross_dataset_auc_ok && fairface_var_ratio_ok;
        real_section = json!({
            "oulu_npu": {
                "n_total": oulu.len(),
                "n_train": oulu.iter().filter(|s| s.is_train).count(),
                "n_test_live": oulu_te_live.len(),
                "n_test_spoof": oulu_te_spoof.len(),
                "n_test_screen": oulu_te_screen.len(),
                "n_test_print": oulu_te_print.len(),
                "bg_available_rate": oulu_bg_rate,
                "legacy_moire_auc_all": json_opt(oulu_legacy_all),
                "legacy_moire_auc_screen": json_opt(oulu_legacy_screen),
                "legacy_moire_auc_print": json_opt(oulu_legacy_print),
                "phase4_within_auc_all": json_opt(oulu_p4_all),
                "phase4_within_auc_screen": json_opt(oulu_p4_screen),
                "phase4_within_auc_print": json_opt(oulu_p4_print),
                "phase4_single_feature_test_aucs": {
                    "moire_peak_excess_face": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.moire_peak_excess_face)),
                    "delta_moire_peak_excess": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.delta_moire_peak_excess)),
                    "spectral_slope_face": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.spectral_slope_face)),
                    "angular_anisotropy_face": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.angular_anisotropy_face)),
                    "chroma_to_luma_ratio": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.chroma_to_luma_ratio)),
                    "skin_chroma_eff_rank": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.skin_chroma_eff_rank)),
                    "blue_shadow_ratio": json_opt(eval_group_auc(&oulu_te_spoof, &oulu_te_live, &|s| s.report.blue_shadow_ratio)),
                },
                "beats_legacy": oulu_beats_legacy,
            },
            "casia_fasd": {
                "n_total": casia.len(),
                "n_train_all_dir": casia.iter().filter(|s| s.is_train).count(),
                "n_train_clean": casia.iter().filter(|s| s.is_train && !s.is_hr1).count(),
                "n_train_hr1_excluded": casia.iter().filter(|s| s.is_train && s.is_hr1).count(),
                "n_test_live": casia_te_live.len(),
                "n_test_spoof_all_dir": casia_te_spoof_all.len(),
                "n_test_spoof_excl_hr1": casia_te_spoof_clean.len(),
                "n_test_hr1_in_spoof_dir": casia_te_hr1_count,
                "n_test_screen": casia_te_screen.len(),
                "n_test_print": casia_te_print.len(),
                "bg_available_rate": casia_bg_rate,
                "fft_active_rate": casia_fft_active_rate,
                "legacy_moire_auc_all_dir": json_opt(casia_legacy_all_dir),
                "legacy_moire_auc_excl_hr1": json_opt(casia_legacy_excl_hr1),
                "phase4_within_auc_all_dir": json_opt(casia_p4_all_dir),
                "phase4_within_auc_excl_hr1": json_opt(casia_p4_excl_hr1),
                "phase4_within_auc_screen": json_opt(casia_p4_screen),
                "phase4_within_auc_print": json_opt(casia_p4_print),
                "beats_legacy_excl_hr1": casia_beats_legacy,
                "crop_geometry_note": "immada/casia-fasd frames are pre-cropped 112x112 PNGs (no background margin; HR_1 bona-fide videos sit in spoof/ directory; both all_dir and excl_hr1 are reported)",
            },
            "cross_dataset_transfer": {
                "oulu_train_to_casia_test_excl_hr1_auc": json_opt(xfer_oulu_to_casia_excl_hr1),
                "oulu_train_to_casia_test_all_dir_auc": json_opt(xfer_oulu_to_casia_all_dir),
                "casia_train_to_oulu_test_all_auc": json_opt(xfer_casia_to_oulu_all),
                "casia_train_to_oulu_test_screen_auc": json_opt(xfer_casia_to_oulu_screen),
                "casia_train_to_oulu_test_print_auc": json_opt(xfer_casia_to_oulu_print),
                "oulu_to_casia_beats_legacy": xfer_oulu_to_casia_beats_legacy,
                "casia_to_oulu_beats_legacy": xfer_casia_to_oulu_beats_legacy,
                "cross_dataset_auc_pass": cross_dataset_auc_ok,
            },
            "fairface_demographic_safety": {
                "luma_gate_min": 45.0,
                "groups": Value::Object(ff_groups_json),
                "skin_chroma_eff_rank_var_ratio": json_opt(rank_var_ratio),
                "skin_chroma_eff_rank_std_ratio": json_opt(rank_std_ratio),
                "skin_chroma_eff_rank_mean_ratio": json_opt(rank_mean_ratio),
                "blue_shadow_ratio_var_ratio": json_opt(blue_var_ratio),
                "blue_shadow_ratio_std_ratio": json_opt(blue_std_ratio),
                "blue_shadow_ratio_mean_ratio": json_opt(blue_mean_ratio),
                "max_var_ratio_bound": 1.5,
                "pass": fairface_var_ratio_ok,
            },
            "pass": real_pass,
        });
    }

    let passed = synth_pass && real_pass;
    Ok(json!({
        "gate": "4.1_forensics",
        "passed": passed,
        "synthetic": {
            "m_raw_lt_48_abstain_ok": small_abstain_ok,
            "open_spectral_fractions": open_frac_rows,
            "open_spectral_fractions_ok": open_fracs_ok,
            "total_paired_mode_checks": total_mode_checks,
            "paired_reference_seed": paired_reference_seed,
            "false_moire_triggers": false_moire_triggers,
            "false_moire_rate": (false_moire_triggers as f64) / (total_mode_checks.max(1) as f64),
            "max_non_moire_rp": max_non_moire_rp,
            "cli_seed_paired_sweep": {
                "seed": format!("0x{:016x}", cli.seed),
                "total_checks": cli_seed_checks,
                "clean_smooth_ge_7_5_count": cli_seed_clean_ge,
                "artifact_modes_ge_7_5_count": cli_seed_artifact_ge,
                "median_paired_excess_rp": json_opt(cli_seed_median_excess),
                "max_paired_excess_rp": cli_seed_max_excess,
                "pass": cli_seed_paired_excess_ok,
            },
            "patch_side_contract_ok": patch_side_ok,
            "mcu16_negative_control_ok": mcu_neg_control_ok,
            "min_diagonal_moire_rp": min_moire_rp,
            "min_diagonal_moire_delta_rp": min_moire_delta_rp,
            "diagonal_moire_vs_clean_auc": synth_moire_auc,
            "independent_seed_awgn_rayleigh_tail": awgn_tail_rows,
            "closeup_abstention_passed": closeup_passed,
            "closeup_abstention_total": closeup_total,
            "closeup_abstention_ok": closeup_ok,
            "melanin_rank_drift": synth_melanin_drift,
            "melanin_invariance_ok": synth_melanin_ok,
            "pass": synth_pass,
        },
        "real_datasets": real_section,
    }))
}

// ---------------------------------------------------------------------------
// Gate 4.2: Quality-Gated 9D SH Relighting & #1155 Dim-Room Noise Routing
// ---------------------------------------------------------------------------

struct SyntheticShScene {
    width: u32,
    height: u32,
    frame_rgb: Vec<u8>,
    chip_rgb: Vec<u8>,
    landmarks5: Landmarks5,
    mesh_landmarks: Vec<(f32, f32)>,
    pose: Pose3D,
}

fn make_frontal_pose() -> Pose3D {
    Pose3D {
        yaw_deg: 0.0,
        pitch_deg: 0.0,
        roll_deg: 0.0,
        translation_cm: [0.0, 0.0, 50.0],
        reproj_rms_px: 0.4,
        ofiq_pose_q: OfiqHeadPoseQuality {
            yaw_q: 100,
            pitch_q: 100,
            roll_q: 100,
        },
        arcface_pose_utility: 1.0,
    }
}

fn project_mesh_pt(intr: &CameraIntrinsics, pose: &Pose3D, p_w: [f64; 3]) -> (f32, f32) {
    let Some(r) = pose.rotation_matrix() else {
        return (intr.cx as f32, intr.cy as f32);
    };
    let x =
        r[0][0] * p_w[0] + r[0][1] * p_w[1] + r[0][2] * p_w[2] + f64::from(pose.translation_cm[0]);
    let y =
        r[1][0] * p_w[0] + r[1][1] * p_w[1] + r[1][2] * p_w[2] + f64::from(pose.translation_cm[1]);
    let z =
        r[2][0] * p_w[0] + r[2][1] * p_w[1] + r[2][2] * p_w[2] + f64::from(pose.translation_cm[2]);
    let u = intr.fx * (x / z) + intr.cx;
    let v = intr.fy * (y / z) + intr.cy;
    (u as f32, v as f32)
}

fn render_synthetic_sh_scene(
    pose: Pose3D,
    albedo_lin: [f64; 3],
    ambient: f64,
    dir_strength: f64,
    light_dir_viewer: [f64; 3],
) -> Option<SyntheticShScene> {
    let width = 320u32;
    let height = 240u32;
    let intr = CameraIntrinsics {
        fx: 420.0,
        fy: 420.0,
        cx: 160.0,
        cy: 120.0,
    };
    let llen = (light_dir_viewer[0] * light_dir_viewer[0]
        + light_dir_viewer[1] * light_dir_viewer[1]
        + light_dir_viewer[2] * light_dir_viewer[2])
        .sqrt()
        .max(1e-12);
    let l_unit = [
        light_dir_viewer[0] / llen,
        light_dir_viewer[1] / llen,
        light_dir_viewer[2] / llen,
    ];

    const SYNTH_OFIQ_FACE_OVAL: [usize; 36] = [
        10, 338, 297, 332, 284, 251, 389, 356, 454, 323, 361, 288, 397, 365, 379, 378, 400, 377,
        152, 148, 176, 149, 150, 136, 172, 58, 132, 93, 234, 127, 162, 21, 54, 103, 67, 109,
    ];

    let center_2d = project_mesh_pt(&intr, &pose, [0.0, 0.0, -5.0]);
    let mut mesh_landmarks = vec![center_2d; MESH_MIN_LM];
    let mut skin_pts_2d = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut skin_normals_v = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());

    // Populate the 36 canonical MediaPipe face-oval vertices in polygon order
    // so OFIQ_FACE_OVAL rasterizes a convex face ellipse instead of a star polygon.
    for (i, &vid) in SYNTH_OFIQ_FACE_OVAL.iter().enumerate() {
        let ang = (i as f64) * std::f64::consts::TAU / (SYNTH_OFIQ_FACE_OVAL.len() as f64);
        let x_w = 7.4 * ang.sin();
        let y_w = -9.2 * ang.cos() + 0.2;
        let z_w = -2.5;
        mesh_landmarks[vid] = project_mesh_pt(&intr, &pose, [x_w, y_w, z_w]);
    }

    for v in &PHOTOMETRY_SKIN_MESH {
        let pt = project_mesh_pt(&intr, &pose, v.pos_w);
        mesh_landmarks[usize::from(v.id)] = pt;
        let Some(nc) = pose.rotate_normal(v.n_w) else {
            continue;
        };
        let raw = [nc[0], -nc[1], -nc[2]];
        let nlen = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2])
            .sqrt()
            .max(1e-12);
        let nt = [raw[0] / nlen, raw[1] / nlen, raw[2] / nlen];
        skin_pts_2d.push((f64::from(pt.0), f64::from(pt.1)));
        skin_normals_v.push(nt);
    }

    let landmarks5: Landmarks5 = [
        project_mesh_pt(&intr, &pose, [-3.15, -2.62, -3.46]),
        project_mesh_pt(&intr, &pose, [3.15, -2.62, -3.46]),
        project_mesh_pt(&intr, &pose, [0.0, 0.46, -7.59]),
        project_mesh_pt(&intr, &pose, [-2.55, 4.10, -4.00]),
        project_mesh_pt(&intr, &pose, [2.55, 4.10, -4.00]),
    ];

    let w = width as usize;
    let h = height as usize;
    let mut frame_rgb = vec![40u8; w * h * 3];
    let eval_rgb = |nt: [f64; 3]| -> [u8; 3] {
        let ndotl = (nt[0] * l_unit[0] + nt[1] * l_unit[1] + nt[2] * l_unit[2]).max(0.0);
        let irrad = ambient + dir_strength * ndotl;
        [
            linear_to_srgb_u8(albedo_lin[0] * irrad),
            linear_to_srgb_u8(albedo_lin[1] * irrad),
            linear_to_srgb_u8(albedo_lin[2] * irrad),
        ]
    };

    for y in 0..h {
        let yf = y as f64;
        for x in 0..w {
            let xf = x as f64;
            let (mut nx, mut ny, mut nz) = (0.0_f64, 0.0_f64, 0.0_f64);
            for (&(ux, uy), &nt) in skin_pts_2d.iter().zip(skin_normals_v.iter()) {
                let d2 = (xf - ux) * (xf - ux) + (yf - uy) * (yf - uy);
                let wgt = (-d2 / (2.0 * 14.0 * 14.0)).exp();
                nx += wgt * nt[0];
                ny += wgt * nt[1];
                nz += wgt * nt[2];
            }
            let nlen = (nx * nx + ny * ny + nz * nz).sqrt().max(1e-12);
            let nt = [nx / nlen, ny / nlen, nz / nlen];
            let px = eval_rgb(nt);
            let off = (y * w + x) * 3;
            frame_rgb[off..off + 3].copy_from_slice(&px);
        }
    }
    for (&(ux, uy), &nt) in skin_pts_2d.iter().zip(skin_normals_v.iter()) {
        let cx = ux.round() as i32;
        let cy = uy.round() as i32;
        let px = eval_rgb(nt);
        for dy in -1..=1 {
            for dx in -1..=1 {
                let xx = cx + dx;
                let yy = cy + dy;
                if xx >= 0 && yy >= 0 && xx < w as i32 && yy < h as i32 {
                    let off = (yy as usize * w + xx as usize) * 3;
                    frame_rgb[off..off + 3].copy_from_slice(&px);
                }
            }
        }
    }

    let chip_rgb = align_to_arcface(
        &RgbView {
            data: &frame_rgb,
            width,
            height,
        },
        &landmarks5,
    )
    .ok()?;

    Some(SyntheticShScene {
        width,
        height,
        frame_rgb,
        chip_rgb,
        landmarks5,
        mesh_landmarks,
        pose,
    })
}

fn synthetic_clean_ofiq(
    under_exposure_frac: f32,
    illumination_uniformity_raw: f32,
) -> OfiqQualityMetrics {
    OfiqQualityMetrics {
        luminance_mean_raw: 0.5,
        luminance_mean_q: 95,
        luminance_var_raw: 0.05,
        luminance_var_q: 90,
        under_exposure_frac,
        under_exposure_q: 95,
        over_exposure_frac: 0.0,
        over_exposure_q: 100,
        dynamic_range_bits: 6.5,
        dynamic_range_q: 81,
        illumination_uniformity_raw,
        illumination_uniformity_q: 95,
        sharpness_lap_k1_mean: 5.0,
        sharpness_lap_k3_mean: 10.0,
        sharpness_lap_k5_mean: 15.0,
        sharpness_sobel_mean: 20.0,
        pose_3d: Some(make_frontal_pose()),
    }
}

/// Renders physical 3D-normal Lambertian directional lighting onto a real RGB frame
/// in linearized sRGB using the subject's real `FaceMesh` + `Pose3D` skin normals.
fn apply_directional_shading_3d(
    img: &LoadedImage,
    mesh_lm: &[(f32, f32)],
    pose: &Pose3D,
    light_dir_viewer: [f64; 3],
    ambient: f64,
    strength: f64,
) -> LoadedImage {
    let w = img.width as usize;
    let h = img.height as usize;
    let llen = (light_dir_viewer[0] * light_dir_viewer[0]
        + light_dir_viewer[1] * light_dir_viewer[1]
        + light_dir_viewer[2] * light_dir_viewer[2])
        .sqrt()
        .max(1e-12);
    let l_unit = [
        light_dir_viewer[0] / llen,
        light_dir_viewer[1] / llen,
        light_dir_viewer[2] / llen,
    ];

    let mut pts = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut normals = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    let mut ratios = Vec::with_capacity(PHOTOMETRY_SKIN_MESH.len());
    for v in &PHOTOMETRY_SKIN_MESH {
        let idx = usize::from(v.id);
        if idx >= mesh_lm.len() {
            continue;
        }
        let (mx, my) = mesh_lm[idx];
        if !mx.is_finite() || !my.is_finite() {
            continue;
        }
        let Some(nc) = pose.rotate_normal(v.n_w) else {
            continue;
        };
        let raw = [nc[0], -nc[1], -nc[2]];
        let nlen = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2])
            .sqrt()
            .max(1e-12);
        let nt = [raw[0] / nlen, raw[1] / nlen, raw[2] / nlen];
        let ndotl = (nt[0] * l_unit[0] + nt[1] * l_unit[1] + nt[2] * l_unit[2]).max(0.0);
        let irrad_dir = ambient + strength * ndotl;
        let irrad_front = (0.35 + 0.65 * nt[2].max(0.0)).max(0.15);
        pts.push((f64::from(mx), f64::from(my)));
        normals.push(nt);
        ratios.push(irrad_dir / irrad_front);
    }

    let max_ratio = ratios.iter().copied().fold(0.0_f64, f64::max).max(0.15);
    let sigma_d = ((w.min(h) as f64) * 0.08).clamp(8.0, 28.0);
    let inv_2s2 = 1.0 / (2.0 * sigma_d * sigma_d);

    let mut out_rgb = vec![0u8; img.rgb.len()];
    for y in 0..h {
        let yf = y as f64;
        for x in 0..w {
            let xf = x as f64;
            let (mut nx, mut ny, mut nz, mut wsum) = (0.0_f64, 0.0_f64, 0.0_f64, 0.0_f64);
            for (&(ux, uy), &nt) in pts.iter().zip(normals.iter()) {
                let d2 = (xf - ux) * (xf - ux) + (yf - uy) * (yf - uy);
                let wt = (-d2 * inv_2s2).exp();
                nx += wt * nt[0];
                ny += wt * nt[1];
                nz += wt * nt[2];
                wsum += wt;
            }
            let mult = if wsum > 1e-12 {
                let nlen = (nx * nx + ny * ny + nz * nz).sqrt().max(1e-12);
                let nt = [nx / nlen, ny / nlen, nz / nlen];
                let ndotl = (nt[0] * l_unit[0] + nt[1] * l_unit[1] + nt[2] * l_unit[2]).max(0.0);
                let irrad_dir = ambient + strength * ndotl;
                let irrad_front = (0.35 + 0.65 * nt[2].max(0.0)).max(0.15);
                // Normalize by max_ratio <= 1.0 so physical directional shadowing attenuates
                // the shadowed hemisphere without artificially pre-clipping bright highlights.
                ((irrad_dir / irrad_front) / max_ratio).clamp(0.06, 1.0)
            } else {
                1.0
            };
            let off = (y * w + x) * 3;
            let r = srgb_u8_to_linear(img.rgb[off]) * mult;
            let g = srgb_u8_to_linear(img.rgb[off + 1]) * mult;
            let b = srgb_u8_to_linear(img.rgb[off + 2]) * mult;
            out_rgb[off] = linear_to_srgb_u8(r);
            out_rgb[off + 1] = linear_to_srgb_u8(g);
            out_rgb[off + 2] = linear_to_srgb_u8(b);
        }
    }

    LoadedImage {
        rgb: out_rgb,
        width: img.width,
        height: img.height,
    }
}

fn chip_saturation_fraction(chip_rgb: &[u8]) -> f64 {
    let n = OUT_SIZE as usize;
    let mut sat = 0usize;
    let mut total = 0usize;
    for y in 26..86 {
        for x in 26..86 {
            let o = (y * n + x) * 3;
            if o + 2 < chip_rgb.len() {
                if chip_rgb[o] == 255 || chip_rgb[o + 1] == 255 || chip_rgb[o + 2] == 255 {
                    sat += 1;
                }
                total += 1;
            }
        }
    }
    if total == 0 {
        0.0
    } else {
        (sat as f64) / (total as f64)
    }
}

fn parse_dim_room_csv_summary(path: &Path) -> Option<Value> {
    #[derive(Default)]
    struct DimRoomArmData {
        lumas: Vec<f64>,
        p_spoofs: Vec<f64>,
        noise_stds: Vec<f64>,
    }
    let content = fs::read_to_string(path).ok()?;
    let mut by_arm: BTreeMap<String, DimRoomArmData> = BTreeMap::new();
    for (idx, line) in content.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 6 {
            continue;
        }
        let key = format!("{}_{}", parts[1].trim(), parts[2].trim());
        let Ok(luma) = parts[3].trim().parse::<f64>() else {
            continue;
        };
        let Ok(p_spoof) = parts[4].trim().parse::<f64>() else {
            continue;
        };
        let Ok(noise_std) = parts[5].trim().parse::<f64>() else {
            continue;
        };
        let entry = by_arm.entry(key).or_default();
        entry.lumas.push(luma);
        entry.p_spoofs.push(p_spoof);
        entry.noise_stds.push(noise_std);
    }
    if by_arm.is_empty() {
        return None;
    }
    let mut out = Map::new();
    for (arm_key, data) in by_arm {
        let ge_55 = data.p_spoofs.iter().filter(|&&p| p >= 0.55).count();
        out.insert(
            arm_key,
            json!({
                "n_frames": data.p_spoofs.len(),
                "mean_luma": json_opt(mean_f64(&data.lumas)),
                "median_p_spoof": json_opt(median_f64(&data.p_spoofs)),
                "mean_noise_std": json_opt(mean_f64(&data.noise_stds)),
                "single_frame_refusal_ge_0_55": (ge_55 as f64) / (data.p_spoofs.len().max(1) as f64),
            }),
        );
    }
    Some(Value::Object(out))
}

fn perturb_grain(img: &LoadedImage, sigma: f64, seed: u64) -> LoadedImage {
    let mut rng = SplitMix64::new(seed);
    let mut rgb = Vec::with_capacity(img.rgb.len());
    for &b in &img.rgb {
        let v = (f64::from(b) + sigma * rng.next_normal())
            .round()
            .clamp(0.0, 255.0) as u8;
        rgb.push(v);
    }
    LoadedImage {
        rgb,
        width: img.width,
        height: img.height,
    }
}

fn perturb_photon(img: &LoadedImage, exp: f64, seed: u64) -> LoadedImage {
    const REF_PHOTONS: f64 = 200.0;
    const READ_SIGMA: f64 = 2.0;
    let mut rng = SplitMix64::new(seed);
    let scale = (exp * REF_PHOTONS).max(1e-6);
    let mut rgb = Vec::with_capacity(img.rgb.len());
    for &b in &img.rgb {
        let lin = srgb_u8_to_linear(b);
        let sampled = rng.next_poisson((lin * scale).max(0.0)) / scale
            + (READ_SIGMA / 255.0) * rng.next_normal();
        rgb.push(linear_to_srgb_u8(sampled));
    }
    LoadedImage {
        rgb,
        width: img.width,
        height: img.height,
    }
}

fn eval_uncropped_pair_dataset(
    name: &str,
    identity_paths: &[(String, Vec<PathBuf>)],
    models: &mut VisionModels,
    max_pairs: usize,
) -> Value {
    let fg_cfg = RgbForensicsConfig::default();
    let rl_cfg = ShRelightConfig::default();

    struct PrepFace {
        id_idx: usize,
        img: LoadedImage,
        bbox: [f32; 4],
        lm5: Landmarks5,
        mesh_lm: Vec<(f32, f32)>,
        pose: Pose3D,
        ofiq: Option<OfiqQualityMetrics>,
        clean_emb: [f32; 512],
        clean_status: RelightStatus,
        clean_relit_emb: [f32; 512],
    }

    let mut prepared_by_id: Vec<Vec<PrepFace>> = Vec::new();
    let mut total_clean_bypassed = 0usize;
    let mut total_clean_applied = 0usize;
    let mut total_clean_abstained = 0usize;
    let mut clean_bypass_exact_match = 0usize;
    let mut bg_available_count = 0usize;
    let mut total_faces = 0usize;

    for (id_idx, (_id, paths)) in identity_paths.iter().enumerate() {
        let take_paths: Vec<PathBuf> = paths.iter().take(2).cloned().collect();
        let imgs = load_images_chunked(&take_paths, 2);
        let mut id_faces = Vec::new();
        for img in imgs.into_iter().flatten() {
            let Some((bbox, lm5)) = models.detect_top(&img) else {
                continue;
            };
            let Some((mesh_lm, pose)) = models.extract_mesh_and_pose(&img, &bbox) else {
                continue;
            };
            let fg = analyze_rgb_forensics(&img.rgb, img.width, img.height, &bbox, &fg_cfg);
            let bg_ratio = fg.as_ref().and_then(|r| r.bg_to_face_luma_ratio);
            if fg.as_ref().is_some_and(|r| r.bg_available) {
                bg_available_count += 1;
            }
            let flat_sig = fg.as_ref().and_then(|r| r.noise.map(|n| n.face_sigma_flat));
            let ofiq = measure_ofiq_quality(
                &img.rgb,
                img.width,
                img.height,
                3,
                &lm5,
                Some(&mesh_lm),
                Some(pose),
            );
            let view = RgbView {
                data: &img.rgb,
                width: img.width,
                height: img.height,
            };
            let Ok(clean_chip) = align_to_arcface(&view, &lm5) else {
                continue;
            };
            let Some(clean_emb) = models.embed_chip(&clean_chip) else {
                continue;
            };
            let rl = evaluate_and_relight_chip_sh9(
                &img.rgb,
                img.width,
                img.height,
                &clean_chip,
                &lm5,
                &mesh_lm,
                &pose,
                ofiq.as_ref(),
                bg_ratio,
                flat_sig,
                &rl_cfg,
            );
            total_faces += 1;
            let clean_relit_emb = match rl.diagnostics.status {
                RelightStatus::BypassedClean => {
                    total_clean_bypassed += 1;
                    if rl.relit_chip_rgb.is_none() && rl.diagnostics.applied_beta == 0.0 {
                        clean_bypass_exact_match += 1;
                    }
                    // Non-tautological check: if BypassedClean ever returned Some(chip),
                    // embed it so clean_bypass_max_cos_diff detects any embedding drift.
                    rl.relit_chip_rgb
                        .as_deref()
                        .and_then(|c| models.embed_chip(c))
                        .unwrap_or(clean_emb)
                }
                RelightStatus::AppliedSoftBlend => {
                    total_clean_applied += 1;
                    rl.relit_chip_rgb
                        .as_deref()
                        .and_then(|c| models.embed_chip(c))
                        .unwrap_or(clean_emb)
                }
                _ => {
                    total_clean_abstained += 1;
                    clean_emb
                }
            };
            id_faces.push(PrepFace {
                id_idx,
                img,
                bbox,
                lm5,
                mesh_lm,
                pose,
                ofiq,
                clean_emb,
                clean_status: rl.diagnostics.status,
                clean_relit_emb,
            });
        }
        if id_faces.len() >= 2 {
            prepared_by_id.push(id_faces);
            if prepared_by_id.len() >= max_pairs {
                break;
            }
        }
    }

    // 1. Clean genuine/impostor pairs (bypassed-clean exact parity + all-clean metrics).
    let mut clean_gen_base = Vec::new();
    let mut clean_gen_rl = Vec::new();
    let mut clean_bypass_gen_base = Vec::new();
    let mut clean_bypass_gen_rl = Vec::new();
    let mut clean_bypass_max_cos_diff = 0.0_f64;
    let mut clean_bypass_pairs = 0usize;
    let mut clean_imp_base = Vec::new();
    let mut clean_imp_rl = Vec::new();

    for (i, faces) in prepared_by_id.iter().enumerate() {
        let g = &faces[0];
        let p = &faces[1];
        let c_base = f64::from(cosine(&g.clean_emb, &p.clean_emb));
        let c_rl = f64::from(cosine(&g.clean_emb, &p.clean_relit_emb));
        clean_gen_base.push(c_base);
        clean_gen_rl.push(c_rl);
        if p.clean_status == RelightStatus::BypassedClean {
            clean_bypass_pairs += 1;
            clean_bypass_gen_base.push(c_base);
            clean_bypass_gen_rl.push(c_rl);
            clean_bypass_max_cos_diff = clean_bypass_max_cos_diff.max((c_base - c_rl).abs());
        }
        for (offset, step) in [(1usize, 1usize), (7, 1), (13, 1)] {
            if prepared_by_id.len() > 1 {
                let j = (i + offset * step) % prepared_by_id.len();
                if j != i && prepared_by_id[j][1].id_idx != g.id_idx {
                    let imp = &prepared_by_id[j][1];
                    clean_imp_base.push(f64::from(cosine(&g.clean_emb, &imp.clean_emb)));
                    clean_imp_rl.push(f64::from(cosine(&g.clean_emb, &imp.clean_relit_emb)));
                }
            }
        }
    }

    // 2. Synthetic 45 deg side & harsh bottom lighting on real probes -> measure cosine recovery
    //    and impostor tail stability.
    let eval_lighting = |label: &str,
                         dir: [f64; 3],
                         ambient: f64,
                         strength: f64,
                         models: &mut VisionModels|
     -> Value {
        let mut gen_before = Vec::new();
        let mut gen_after = Vec::new();
        let mut imp_before = Vec::new();
        let mut imp_after = Vec::new();
        let mut sat_fracs = Vec::new();
        let mut triggered = 0usize;
        struct ShadedPairEmb {
            id_idx: usize,
            gallery_emb: [f32; 512],
            probe_before: [f32; 512],
            probe_after: [f32; 512],
        }
        let mut evaluated_pairs: Vec<ShadedPairEmb> = Vec::new();

        for faces in &prepared_by_id {
            let g = &faces[0];
            let p = &faces[1];
            let shaded =
                apply_directional_shading_3d(&p.img, &p.mesh_lm, &p.pose, dir, ambient, strength);
            let sview = RgbView {
                data: &shaded.rgb,
                width: shaded.width,
                height: shaded.height,
            };
            let Ok(shaded_chip) = align_to_arcface(&sview, &p.lm5) else {
                continue;
            };
            let Some(emb_before) = models.embed_chip(&shaded_chip) else {
                continue;
            };
            let fg_shaded =
                analyze_rgb_forensics(&shaded.rgb, shaded.width, shaded.height, &p.bbox, &fg_cfg);
            let bg_ratio_shaded = fg_shaded.as_ref().and_then(|r| r.bg_to_face_luma_ratio);
            let flat_sig_shaded = fg_shaded
                .as_ref()
                .and_then(|r| r.noise.map(|n| n.face_sigma_flat));
            let ofiq_shaded = measure_ofiq_quality(
                &shaded.rgb,
                shaded.width,
                shaded.height,
                3,
                &p.lm5,
                Some(&p.mesh_lm),
                Some(p.pose),
            );
            let rl = evaluate_and_relight_chip_sh9(
                &shaded.rgb,
                shaded.width,
                shaded.height,
                &shaded_chip,
                &p.lm5,
                &p.mesh_lm,
                &p.pose,
                ofiq_shaded.as_ref().or(p.ofiq.as_ref()),
                bg_ratio_shaded,
                flat_sig_shaded,
                &rl_cfg,
            );
            let emb_after = if rl.diagnostics.status == RelightStatus::AppliedSoftBlend {
                triggered += 1;
                if let Some(ref relit_chip) = rl.relit_chip_rgb {
                    sat_fracs.push(chip_saturation_fraction(relit_chip));
                    models.embed_chip(relit_chip).unwrap_or(emb_before)
                } else {
                    emb_before
                }
            } else {
                emb_before
            };
            gen_before.push(f64::from(cosine(&g.clean_emb, &emb_before)));
            gen_after.push(f64::from(cosine(&g.clean_emb, &emb_after)));
            evaluated_pairs.push(ShadedPairEmb {
                id_idx: g.id_idx,
                gallery_emb: g.clean_emb,
                probe_before: emb_before,
                probe_after: emb_after,
            });
        }

        let n_p = evaluated_pairs.len();
        for (i, entry) in evaluated_pairs.iter().enumerate() {
            for offset in [1usize, 5, 11] {
                if n_p > 1 {
                    let j = (i + offset) % n_p;
                    let other = &evaluated_pairs[j];
                    if other.id_idx != entry.id_idx {
                        imp_before.push(f64::from(cosine(&entry.gallery_emb, &other.probe_before)));
                        imp_after.push(f64::from(cosine(&entry.gallery_emb, &other.probe_after)));
                    }
                }
            }
        }

        let deltas: Vec<f64> = gen_after
            .iter()
            .zip(gen_before.iter())
            .map(|(a, b)| a - b)
            .collect();
        let improved_cnt = deltas.iter().filter(|&&d| d > 0.0).count();
        let mean_delta = mean_f64(&deltas);
        let imp_p99_before = quantile_f64(&imp_before, 0.99);
        let imp_p99_after = quantile_f64(&imp_after, 0.99);
        let mean_sat = mean_f64(&sat_fracs);
        let max_sat = sat_fracs.iter().copied().fold(0.0_f64, f64::max);
        let positive_recovery = mean_delta.is_some_and(|d| d > 0.0);
        let no_imp_tail_inflation = match (imp_p99_before, imp_p99_after) {
            (Some(b), Some(a)) => a <= b + 0.015,
            _ => false,
        };
        let low_sat = mean_sat.is_some_and(|s| s <= 0.02);

        json!({
            "lighting": label,
            "n_pairs": gen_before.len(),
            "triggered_count": triggered,
            "trigger_rate": (triggered as f64) / (gen_before.len().max(1) as f64),
            "genuine_cos_mean_before": json_opt(mean_f64(&gen_before)),
            "genuine_cos_mean_after": json_opt(mean_f64(&gen_after)),
            "genuine_cos_mean_delta": json_opt(mean_delta),
            "genuine_cos_median_delta": json_opt(median_f64(&deltas)),
            "genuine_improved_frac": (improved_cnt as f64) / (deltas.len().max(1) as f64),
            "impostor_cos_p99_before": json_opt(imp_p99_before),
            "impostor_cos_p99_after": json_opt(imp_p99_after),
            "relit_mean_saturation_frac": json_opt(mean_sat),
            "relit_max_saturation_frac": max_sat,
            "positive_recovery": positive_recovery,
            "no_impostor_tail_inflation": no_imp_tail_inflation,
            "low_saturation": low_sat,
        })
    };

    let side45 = eval_lighting("side_45deg", [1.0, 0.0, 1.0], 0.08, 0.92, models);
    let bottom = eval_lighting("harsh_bottom", [0.0, -1.0, 0.0], 0.08, 0.92, models);

    let clean_fnmr_base = fnmr_at_target_fmr(&clean_gen_base, &clean_imp_base, 0.01).map(|x| x.0);
    let clean_fnmr_rl = fnmr_at_target_fmr(&clean_gen_rl, &clean_imp_rl, 0.01).map(|x| x.0);
    let bypass_fnmr_base =
        fnmr_at_target_fmr(&clean_bypass_gen_base, &clean_imp_base, 0.01).map(|x| x.0);
    let bypass_fnmr_rl =
        fnmr_at_target_fmr(&clean_bypass_gen_rl, &clean_imp_base, 0.01).map(|x| x.0);
    let bypass_fnmr_regression = match (bypass_fnmr_base, bypass_fnmr_rl) {
        (Some(b), Some(a)) => Some(a - b),
        _ => None,
    };
    let bypass_exact_ok = total_clean_bypassed > 0
        && clean_bypass_pairs > 0
        && clean_bypass_exact_match == total_clean_bypassed
        && clean_bypass_max_cos_diff == 0.0
        && bypass_fnmr_regression.is_some_and(|d| d <= 0.0);

    json!({
        "dataset": name,
        "n_identities": prepared_by_id.len(),
        "total_faces": total_faces,
        "bg_available_rate": (bg_available_count as f64) / (total_faces.max(1) as f64),
        "clean_bypassed_count": total_clean_bypassed,
        "clean_applied_count": total_clean_applied,
        "clean_abstained_count": total_clean_abstained,
        "clean_bypass_pairs": clean_bypass_pairs,
        "clean_bypass_max_cos_diff": clean_bypass_max_cos_diff,
        "clean_bypass_fnmr_regression": json_opt(bypass_fnmr_regression),
        "clean_bypass_exact_ok": bypass_exact_ok,
        "clean_all_fnmr_at_1e2_before": json_opt(clean_fnmr_base),
        "clean_all_fnmr_at_1e2_after": json_opt(clean_fnmr_rl),
        "clean_all_gen_cos_mean_before": json_opt(mean_f64(&clean_gen_base)),
        "clean_all_gen_cos_mean_after": json_opt(mean_f64(&clean_gen_rl)),
        "side_45deg": side45,
        "harsh_bottom": bottom,
    })
}

fn evaluate_lfw_1155_routing_pass(arms: &Map<String, Value>) -> bool {
    let base_ok = arms.get("base_0").is_some_and(|arm| {
        arm["n_frames"].as_u64().unwrap_or(0) >= 10
            && arm["tier_clean_frac"].as_f64().is_some_and(|v| v >= 0.95)
    });
    let photon_ok = arms.get("photon_0.02").is_some_and(|arm| {
        let n_ok = arm["n_frames"].as_u64().unwrap_or(0) >= 10;
        let abs_ok = arm["tier_abstain_frac"].as_f64().is_some_and(|v| v >= 0.95);
        let unrouted = arm["unrouted_vit_refusal_rate"].as_f64();
        let routed = arm["routed_clean_tier_refusal_rate"].as_f64();
        let collapse_ok = match (unrouted, routed) {
            (Some(u), Some(r)) => r <= 0.05 && r < u,
            _ => false,
        };
        n_ok && abs_ok && collapse_ok
    });
    base_ok && photon_ok
}

fn run_gate_4_2_relight(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let rl_cfg = ShRelightConfig::default();
    let fg_cfg = RgbForensicsConfig::default();
    let pose = make_frontal_pose();
    let light_albedo = [0.55, 0.42, 0.34];
    let dark_albedo = [0.55 * 0.35, 0.42 * 0.35, 0.34 * 0.35];

    // 1. Synthetic 82-vertex PHOTOMETRY_SKIN_MESH clean & asymmetric lighting tests.
    let mut clean_bypass_ok = true;
    for albedo in [light_albedo, dark_albedo] {
        let Some(scene) = render_synthetic_sh_scene(pose, albedo, 0.30, 0.60, [0.0, 0.0, 1.0])
        else {
            clean_bypass_ok = false;
            continue;
        };
        let out = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &rl_cfg,
        );
        if out.diagnostics.status != RelightStatus::BypassedClean
            || out.diagnostics.applied_beta != 0.0
            || out.relit_chip_rgb.is_some()
        {
            clean_bypass_ok = false;
        }
    }

    let mut harsh_rows = Vec::new();
    let mut harsh_ok = true;
    for &(label, dir, ambient, strength, expect_neg_front) in &[
        ("side_45deg", [1.0, 0.0, 1.0], 0.10, 0.85, false),
        ("harsh_side_90", [1.0, 0.0, 0.0], 0.08, 0.88, false),
        ("harsh_bottom", [0.0, -1.0, 0.0], 0.08, 0.88, true),
        ("harsh_top", [0.0, 1.0, 0.0], 0.08, 0.88, false),
    ] {
        let Some(scene) = render_synthetic_sh_scene(pose, light_albedo, ambient, strength, dir)
        else {
            harsh_ok = false;
            continue;
        };
        let out = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            None,
            None,
            None,
            &rl_cfg,
        );
        let c2_over_c0 = out.diagnostics.sh_coeffs[2] / out.diagnostics.sh_coeffs[0].max(1e-4);
        let sat_frac = out
            .relit_chip_rgb
            .as_deref()
            .map(chip_saturation_fraction)
            .unwrap_or(1.0);
        let exterior_unchanged = out
            .relit_chip_rgb
            .as_deref()
            .is_some_and(|r| r.len() == scene.chip_rgb.len() && r[..3] == scene.chip_rgb[..3]);
        let ok = out.diagnostics.status == RelightStatus::AppliedSoftBlend
            && out.diagnostics.applied_beta > 0.0
            && out.diagnostics.applied_beta <= rl_cfg.max_beta
            && sat_frac == 0.0
            && exterior_unchanged
            && (!expect_neg_front || c2_over_c0 < 0.0);
        harsh_ok &= ok;
        harsh_rows.push(json!({
            "case": label,
            "status": out.diagnostics.status.log_tag(),
            "applied_beta": out.diagnostics.applied_beta,
            "c2_over_c0": c2_over_c0,
            "saturation_frac": sat_frac,
            "exterior_unchanged": exterior_unchanged,
            "pass": ok,
        }));
    }

    // Backlight & periocular gating + noise-tightened gain cap.
    let backlight_and_gain_ok = if let Some(scene) =
        render_synthetic_sh_scene(pose, [0.50, 0.40, 0.32], 0.30, 0.60, [0.0, 0.0, 1.0])
    {
        let ofiq_u = synthetic_clean_ofiq(0.50, 0.90);
        let o_no_bg = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_u),
            Some(1.4),
            None,
            &rl_cfg,
        );
        let o_none_sig = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_u),
            Some(2.8),
            None,
            &rl_cfg,
        );
        let o_bg = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_u),
            Some(2.8),
            Some(4.0),
            &rl_cfg,
        );
        let o_noisy = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &scene.chip_rgb,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_u),
            Some(2.8),
            Some(14.0),
            &rl_cfg,
        );
        let mut dark_eye = scene.chip_rgb.clone();
        let cs = OUT_SIZE as usize;
        for y in 42..62 {
            for x in 24..88 {
                let o = (y * cs + x) * 3;
                dark_eye[o] = 10;
                dark_eye[o + 1] = 10;
                dark_eye[o + 2] = 10;
            }
        }
        let o_peri = evaluate_and_relight_chip_sh9(
            &scene.frame_rgb,
            scene.width,
            scene.height,
            &dark_eye,
            &scene.landmarks5,
            &scene.mesh_landmarks,
            &scene.pose,
            Some(&ofiq_u),
            None,
            None,
            &rl_cfg,
        );
        o_no_bg.diagnostics.status == RelightStatus::BypassedClean
            && (o_none_sig.diagnostics.effective_max_gain - 1.80).abs() < 1e-9
            && o_bg.diagnostics.status == RelightStatus::AppliedSoftBlend
            && (o_bg.diagnostics.effective_max_gain - 2.2).abs() < 1e-9
            && (o_noisy.diagnostics.effective_max_gain - 1.25).abs() < 1e-9
            && o_peri.diagnostics.status == RelightStatus::AppliedSoftBlend
    } else {
        false
    };

    // 2. #1155 Synthetic flat-skin Immerkaer accuracy (+-15%), backlit dim-room, dark bokeh,
    //    crisp print halftone, and bright-room noise-sprayed spoof print.
    let (nw, nh) = (320u32, 240u32);
    let nbbox = [20.0_f32, 20.0, 180.0, 220.0];
    let mut awgn_rows = Vec::new();
    let mut awgn_ok = true;
    for &(sigma, expected_tier) in &[
        (3.0_f64, PadVitNoiseTier::Clean),
        (6.0, PadVitNoiseTier::ElevatedAttenuate),
        (10.0, PadVitNoiseTier::ElevatedAttenuate),
        (15.0, PadVitNoiseTier::NoiseDominatedAbstain),
        (20.0, PadVitNoiseTier::NoiseDominatedAbstain),
    ] {
        let mut rng = SplitMix64::new(cli.seed ^ 0x5555_0000 ^ (sigma as u64));
        let mut rgb = vec![0u8; (nw * nh * 3) as usize];
        for px in rgb.chunks_exact_mut(3) {
            let v = (128.0 + sigma * rng.next_normal())
                .round()
                .clamp(0.0, 255.0) as u8;
            px[0] = v;
            px[1] = v;
            px[2] = v;
        }
        let est = estimate_dim_room_noise(&rgb, nw, nh, &nbbox, &fg_cfg);
        let (est_sig, rel_err, tier_ok, w_pad) = match est {
            Some(e) => {
                let re = (e.face_sigma_flat - sigma).abs() / sigma;
                (
                    Some(e.face_sigma_flat),
                    Some(re),
                    re <= 0.15 && e.pad_vit_tier == expected_tier,
                    Some(e.pad_vit_reliability_w),
                )
            }
            None => (None, None, false, None),
        };
        awgn_ok &= tier_ok;
        awgn_rows.push(json!({
            "true_sigma": sigma,
            "estimated_sigma": json_opt(est_sig),
            "rel_err": json_opt(rel_err),
            "expected_tier": expected_tier.log_tag(),
            "pad_vit_w": json_opt(w_pad),
            "pass": tier_ok,
        }));
    }

    let make_split_lin_frame =
        |l_face: f64, sig_lin_face: f64, l_bg: f64, sig_lin_bg: f64, seed: u64| -> Vec<u8> {
            let mut rng = SplitMix64::new(seed);
            let mut rgb = vec![0u8; (nw * nh * 3) as usize];
            for y in 0..(nh as usize) {
                for x in 0..(nw as usize) {
                    let in_f = (x as f32) >= nbbox[0]
                        && (x as f32) < nbbox[2]
                        && (y as f32) >= nbbox[1]
                        && (y as f32) < nbbox[3];
                    let l = if in_f {
                        l_face + sig_lin_face * rng.next_normal()
                    } else {
                        l_bg + sig_lin_bg * rng.next_normal()
                    };
                    let v = linear_to_srgb_u8(l);
                    let o = (y * (nw as usize) + x) * 3;
                    rgb[o] = v;
                    rgb[o + 1] = v;
                    rgb[o + 2] = v;
                }
            }
            rgb
        };

    // Backlit dim-room: L_face = 0.03 vs L_bg = 0.70, identical linear sensor noise 0.004.
    let rgb_backlit = make_split_lin_frame(0.03, 0.004, 0.70, 0.004, cli.seed ^ 0xBACC);
    let est_backlit = estimate_dim_room_noise(&rgb_backlit, nw, nh, &nbbox, &fg_cfg);
    let backlit_ok = est_backlit.is_some_and(|e| {
        !e.noise_spray_detected && (e.effective_sensor_sigma - e.face_sigma_flat).abs() < 1e-9
    });

    // Dark bokeh background: L_face = 0.04 vs L_bg = 0.002.
    let rgb_bokeh = make_split_lin_frame(0.04, 0.006, 0.002, 0.0005, cli.seed ^ 0xB0CE);
    let est_bokeh = estimate_dim_room_noise(&rgb_bokeh, nw, nh, &nbbox, &fg_cfg);
    let bokeh_ok = est_bokeh.is_some_and(|e| !e.noise_spray_detected);

    // Bright-room noise-sprayed spoof print: L_face = L_bg = 0.25, sigma_lin_face = 0.025 vs bg 0.003.
    let rgb_spray = make_split_lin_frame(0.25, 0.025, 0.25, 0.003, cli.seed ^ 0x59AA);
    let est_spray = estimate_dim_room_noise(&rgb_spray, nw, nh, &nbbox, &fg_cfg);
    let spray_ok = est_spray.is_some_and(|e| {
        e.noise_spray_detected
            && e.pad_vit_tier == PadVitNoiseTier::Clean
            && (e.pad_vit_reliability_w - 1.0).abs() < 1e-9
    });

    // Crisp print halftone: clean flat cheek blocks + textured halftone blocks -> Clean.
    let mut rng_ht = SplitMix64::new(cli.seed ^ 0x4A1F);
    let mut rgb_halftone = vec![0u8; (nw * nh * 3) as usize];
    for y in 0..(nh as usize) {
        for x in 0..(nw as usize) {
            let block_x = x / 8;
            let block_y = y / 8;
            let is_textured_band = (block_x + block_y) % 2 == 0;
            let base = if is_textured_band {
                128.0 + 36.0 * ((x as f64) * 1.1).sin() * ((y as f64) * 1.1).cos()
            } else {
                132.0
            };
            let v = (base + 1.2 * rng_ht.next_normal())
                .round()
                .clamp(0.0, 255.0) as u8;
            let o = (y * (nw as usize) + x) * 3;
            rgb_halftone[o] = v;
            rgb_halftone[o + 1] = v;
            rgb_halftone[o + 2] = v;
        }
    }
    let est_halftone = estimate_dim_room_noise(&rgb_halftone, nw, nh, &nbbox, &fg_cfg);
    let halftone_ok = est_halftone.is_some_and(|e| {
        e.pad_vit_tier == PadVitNoiseTier::Clean
            && e.texture_ratio > 2.0
            && e.effective_sensor_sigma < 4.5
    });

    // Committed #1155 CSVs check (`benchmarks/pad-candidates/dim-room/{grain,photon}.csv`).
    let dim_dir = cli.repo_root.join("benchmarks/pad-candidates/dim-room");
    let grain_csv_summary = parse_dim_room_csv_summary(&dim_dir.join("grain.csv"));
    let photon_csv_summary = parse_dim_room_csv_summary(&dim_dir.join("photon.csv"));
    let csvs_loaded = grain_csv_summary.is_some() && photon_csv_summary.is_some();

    let synth_pass = clean_bypass_ok
        && harsh_ok
        && backlight_and_gain_ok
        && awgn_ok
        && backlit_ok
        && bokeh_ok
        && spray_ok
        && halftone_ok
        && csvs_loaded;

    // 3. Real datasets when `!cli.synthetic`.
    let mut real_section = Value::Null;
    let mut real_pass = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 4.2".to_string())?;

        // 3a. WFLW illumination-attribute subset (STRICTLY trigger/relight quality, ZERO identity pairs).
        let wflw_ann = cli.datasets.join(
            "wflw/WFLW_annotations/list_98pt_rect_attr_train_test/list_98pt_rect_attr_test.txt",
        );
        let wflw_img_root = cli.datasets.join("wflw/WFLW_images");
        let ann_text = fs::read_to_string(&wflw_ann)
            .map_err(|e| format!("read {}: {e}", wflw_ann.display()))?;
        let mut wflw_norm = Vec::new();
        let mut wflw_extr = Vec::new();
        for line in ann_text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 207 {
                continue;
            }
            // WFLW format: 196 coords + 4 rect + [pose, expr, illum, makeup, occ, blur] + image_name.
            let illum = parts[202];
            let rel = parts[206];
            let p = wflw_img_root.join(rel);
            if illum == "1" {
                wflw_extr.push(p);
            } else {
                wflw_norm.push(p);
            }
        }
        let eff_caps = resolve_effective_caps(cli);
        let wflw_cap = eff_caps.wflw_per_bucket;
        let pick_norm: Vec<PathBuf> = evenly_spaced_indices(wflw_norm.len(), wflw_cap)
            .into_iter()
            .map(|i| wflw_norm[i].clone())
            .collect();
        let pick_extr: Vec<PathBuf> = evenly_spaced_indices(wflw_extr.len(), wflw_cap)
            .into_iter()
            .map(|i| wflw_extr[i].clone())
            .collect();

        let eval_wflw_bucket = |paths: &[PathBuf],
                                models: &mut VisionModels|
         -> (usize, usize, usize, Vec<f64>, Vec<f64>) {
            let mut bypassed = 0usize;
            let mut applied = 0usize;
            let mut abstained = 0usize;
            let mut sat_fracs = Vec::new();
            let mut rms_list = Vec::new();
            for chunk in paths.chunks(32) {
                let imgs = load_images_chunked(chunk, 32);
                for img in imgs.into_iter().flatten() {
                    let Some((bbox, lm5)) = models.detect_top(&img) else {
                        continue;
                    };
                    let Some((mesh_lm, pose)) = models.extract_mesh_and_pose(&img, &bbox) else {
                        continue;
                    };
                    let fg = analyze_rgb_forensics(&img.rgb, img.width, img.height, &bbox, &fg_cfg);
                    let bg_ratio = fg.as_ref().and_then(|r| r.bg_to_face_luma_ratio);
                    let flat_sig = fg.as_ref().and_then(|r| r.noise.map(|n| n.face_sigma_flat));
                    let ofiq = measure_ofiq_quality(
                        &img.rgb,
                        img.width,
                        img.height,
                        3,
                        &lm5,
                        Some(&mesh_lm),
                        Some(pose),
                    );
                    let view = RgbView {
                        data: &img.rgb,
                        width: img.width,
                        height: img.height,
                    };
                    let Ok(chip) = align_to_arcface(&view, &lm5) else {
                        continue;
                    };
                    let out = evaluate_and_relight_chip_sh9(
                        &img.rgb,
                        img.width,
                        img.height,
                        &chip,
                        &lm5,
                        &mesh_lm,
                        &pose,
                        ofiq.as_ref(),
                        bg_ratio,
                        flat_sig,
                        &rl_cfg,
                    );
                    match out.diagnostics.status {
                        RelightStatus::BypassedClean => {
                            bypassed += 1;
                            rms_list.push(out.diagnostics.fit_rms_residual);
                        }
                        RelightStatus::AppliedSoftBlend => {
                            applied += 1;
                            rms_list.push(out.diagnostics.fit_rms_residual);
                            if let Some(ref rc) = out.relit_chip_rgb {
                                sat_fracs.push(chip_saturation_fraction(rc));
                            }
                        }
                        _ => abstained += 1,
                    }
                }
            }
            (bypassed, applied, abstained, sat_fracs, rms_list)
        };

        let (wn_byp, wn_app, wn_abs, wn_sat, wn_rms) = eval_wflw_bucket(&pick_norm, m);
        let (we_byp, we_app, we_abs, we_sat, we_rms) = eval_wflw_bucket(&pick_extr, m);
        let wn_trig = (wn_app as f64) / ((wn_app + wn_byp).max(1) as f64);
        let we_trig = (we_app as f64) / ((we_app + we_byp).max(1) as f64);
        let wflw_ok = (we_app + we_byp) >= 10
            && (wn_app + wn_byp) >= 10
            && we_trig > wn_trig
            && mean_f64(&we_sat).is_some_and(|s| s <= 0.05);

        // 3b. Uncropped LFW genuine/impostor pairs.
        let lfw_root = cli.datasets.join("lfw/lfw-deepfunneled/lfw-deepfunneled");
        let mut lfw_ids: Vec<(String, Vec<PathBuf>)> = Vec::new();
        for dir in list_sorted_dirs(&lfw_root)? {
            let imgs = list_sorted_images(&dir, &["jpg", "jpeg"])?;
            if imgs.len() >= 2 {
                let name = dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                lfw_ids.push((name, imgs));
            }
        }
        let pair_cap = eff_caps.pair_dataset_ids;
        let lfw_picked: Vec<(String, Vec<PathBuf>)> =
            evenly_spaced_indices(lfw_ids.len(), pair_cap)
                .into_iter()
                .map(|i| lfw_ids[i].clone())
                .collect();
        let lfw_rep = eval_uncropped_pair_dataset("lfw", &lfw_picked, m, pair_cap);

        // 3c. Uncropped CFP-W frontal genuine/impostor pairs.
        let cfpw_root = cli.datasets.join("cfpw/Data/Images");
        let mut cfpw_ids: Vec<(String, Vec<PathBuf>)> = Vec::new();
        for dir in list_sorted_dirs(&cfpw_root)? {
            let fdir = dir.join("frontal");
            if !fdir.is_dir() {
                continue;
            }
            let imgs = list_sorted_images(&fdir, &["jpg", "jpeg"])?;
            if imgs.len() >= 2 {
                let name = dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                cfpw_ids.push((name, imgs));
            }
        }
        let cfpw_picked: Vec<(String, Vec<PathBuf>)> =
            evenly_spaced_indices(cfpw_ids.len(), pair_cap)
                .into_iter()
                .map(|i| cfpw_ids[i].clone())
                .collect();
        let cfpw_rep = eval_uncropped_pair_dataset("cfpw", &cfpw_picked, m, pair_cap);

        // 3d. Chip-only AgeDB-30 112x112 clean passthrough parity.
        let agedb_ann = cli.datasets.join("aligned_fr_bundle/agedb_30_ann.txt");
        let agedb_base = cli.datasets.join("aligned_fr_bundle");
        let ann_lines = fs::read_to_string(&agedb_ann)
            .map_err(|e| format!("read {}: {e}", agedb_ann.display()))?;
        let mut agedb_pairs: Vec<(bool, PathBuf, PathBuf)> = Vec::new();
        for line in ann_lines.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() >= 3 {
                agedb_pairs.push((p[0] == "1", agedb_base.join(p[1]), agedb_base.join(p[2])));
            }
        }
        let agedb_pos: Vec<(PathBuf, PathBuf)> = agedb_pairs
            .iter()
            .filter(|x| x.0)
            .map(|x| (x.1.clone(), x.2.clone()))
            .collect();
        let agedb_cap = eff_caps.agedb_pairs;
        let agedb_idxs = evenly_spaced_indices(agedb_pos.len(), agedb_cap);
        let mut agedb_eval_n = 0usize;
        let mut agedb_bypassed = 0usize;
        let mut agedb_applied = 0usize;
        let mut agedb_abstained = 0usize;
        let mut agedb_bypass_max_diff = 0.0_f64;
        let mut agedb_bypass_exact = 0usize;
        let chip_bbox = [0.0_f32, 0.0, 112.0, 112.0];
        for idx in agedb_idxs {
            let (ref p1, ref p2) = agedb_pos[idx];
            let (Ok(img1), Ok(img2)) = (load_image_single(p1), load_image_single(p2)) else {
                continue;
            };
            if img1.width != OUT_SIZE
                || img1.height != OUT_SIZE
                || img2.width != OUT_SIZE
                || img2.height != OUT_SIZE
            {
                continue;
            }
            let (Some(e1), Some(e2)) = (m.embed_chip(&img1.rgb), m.embed_chip(&img2.rgb)) else {
                continue;
            };
            let Some((mesh_lm, pose2)) = m.extract_mesh_and_pose(&img2, &chip_bbox) else {
                continue;
            };
            let ofiq2 = measure_ofiq_quality(
                &img2.rgb,
                img2.width,
                img2.height,
                3,
                &ARCFACE_REF_112,
                Some(&mesh_lm),
                Some(pose2),
            );
            let rl = evaluate_and_relight_chip_sh9(
                &img2.rgb,
                img2.width,
                img2.height,
                &img2.rgb,
                &ARCFACE_REF_112,
                &mesh_lm,
                &pose2,
                ofiq2.as_ref(),
                None,
                None,
                &rl_cfg,
            );
            agedb_eval_n += 1;
            let c_base = f64::from(cosine(&e1, &e2));
            match rl.diagnostics.status {
                RelightStatus::BypassedClean => {
                    agedb_bypassed += 1;
                    if rl.relit_chip_rgb.is_none() && rl.diagnostics.applied_beta == 0.0 {
                        agedb_bypass_exact += 1;
                    }
                    // Non-tautological check: embed relit_chip_rgb if unexpectedly returned.
                    let e2_rl = rl
                        .relit_chip_rgb
                        .as_deref()
                        .and_then(|c| m.embed_chip(c))
                        .unwrap_or(e2);
                    let c_rl = f64::from(cosine(&e1, &e2_rl));
                    agedb_bypass_max_diff = agedb_bypass_max_diff.max((c_base - c_rl).abs());
                }
                RelightStatus::AppliedSoftBlend => agedb_applied += 1,
                _ => agedb_abstained += 1,
            }
        }
        let agedb_ok = agedb_eval_n >= 10
            && agedb_bypassed > 0
            && agedb_bypass_exact == agedb_bypassed
            && agedb_bypass_max_diff == 0.0;

        // 3e. Real LFW #1155 grain & photon perturbation routing check.
        let mut lfw_1155_imgs = Vec::new();
        for (_id, paths) in lfw_picked.iter().take(eff_caps.lfw_1155_frames) {
            if let Ok(img) = load_image_single(&paths[0]) {
                if let Some((bbox, _)) = m.detect_top(&img) {
                    lfw_1155_imgs.push((img, bbox));
                }
            }
        }
        let mut lfw_1155_arms = Map::new();
        for &(arm_label, is_grain, param) in &[
            ("base_0", true, 0.0_f64),
            ("grain_3", true, 3.0),
            ("grain_6", true, 6.0),
            ("grain_10", true, 10.0),
            ("grain_15", true, 15.0),
            ("grain_20", true, 20.0),
            ("photon_0.10", false, 0.10),
            ("photon_0.04", false, 0.04),
            ("photon_0.02", false, 0.02),
        ] {
            let mut n_clean = 0usize;
            let mut n_atten = 0usize;
            let mut n_abstain = 0usize;
            let mut est_sigs = Vec::new();
            let mut vit_ps = Vec::new();
            let mut vit_refused_unrouted = 0usize;
            let mut vit_refused_routed_clean_only = 0usize;
            for (i, (img, bbox)) in lfw_1155_imgs.iter().enumerate() {
                let p_img = if is_grain && param == 0.0 {
                    img.clone()
                } else if is_grain {
                    perturb_grain(
                        img,
                        param,
                        1155u64.wrapping_add(i as u64 * 31 + param as u64),
                    )
                } else {
                    perturb_photon(
                        img,
                        param,
                        1155u64.wrapping_add(i as u64 * 97 + (param * 1000.0) as u64),
                    )
                };
                let est =
                    estimate_dim_room_noise(&p_img.rgb, p_img.width, p_img.height, bbox, &fg_cfg);
                let p_spoof = m.pad_vit_p_spoof(&p_img, bbox);
                if let Some(ps) = p_spoof {
                    vit_ps.push(ps);
                    if ps >= 0.55 {
                        vit_refused_unrouted += 1;
                    }
                }
                if let Some(e) = est {
                    est_sigs.push(e.effective_sensor_sigma);
                    match e.pad_vit_tier {
                        PadVitNoiseTier::Clean => {
                            n_clean += 1;
                            if p_spoof.is_some_and(|ps| ps >= 0.55) {
                                vit_refused_routed_clean_only += 1;
                            }
                        }
                        PadVitNoiseTier::ElevatedAttenuate => n_atten += 1,
                        PadVitNoiseTier::NoiseDominatedAbstain => n_abstain += 1,
                    }
                }
            }
            let tot = (n_clean + n_atten + n_abstain).max(1) as f64;
            lfw_1155_arms.insert(
                arm_label.to_string(),
                json!({
                    "n_frames": n_clean + n_atten + n_abstain,
                    "median_est_sigma": json_opt(median_f64(&est_sigs)),
                    "median_pad_vit_p_spoof": json_opt(median_f64(&vit_ps)),
                    "unrouted_vit_refusal_rate": (vit_refused_unrouted as f64) / (vit_ps.len().max(1) as f64),
                    "routed_clean_tier_refusal_rate": (vit_refused_routed_clean_only as f64) / (vit_ps.len().max(1) as f64),
                    "tier_clean_frac": (n_clean as f64) / tot,
                    "tier_atten_frac": (n_atten as f64) / tot,
                    "tier_abstain_frac": (n_abstain as f64) / tot,
                }),
            );
        }

        // 3f. FairFace 7-group trigger parity (both all-valid and balanced-light subset).
        let ff_entries = cache.ensure_fairface(&cli.recog_datasets, m, cli.max_per_group)?;
        let eval_ff_parity = |balanced_only: bool| -> (Value, bool) {
            let mut rates = Vec::new();
            let mut per_group = Map::new();
            for group in FAIRFACE_GROUPS {
                let mut app = 0usize;
                let mut byp = 0usize;
                let mut abs = 0usize;
                let mut trig_ofiq_n = 0usize;
                let mut trig_lat_n = 0usize;
                let mut trig_neg_front_n = 0usize;
                let mut trig_under_exp_n = 0usize;
                let mut betas = Vec::new();
                let mut lats = Vec::new();
                for e in ff_entries.iter().filter(|x| x.group == group) {
                    if balanced_only {
                        let unif_ok = e.ofiq_uniformity_raw.is_some_and(|u| u >= 0.72);
                        let pose_ok = e.pose_abs_max_deg.is_some_and(|p| p <= 20.0);
                        if !unif_ok || !pose_ok {
                            continue;
                        }
                    }
                    if let Some(b) = e.relight_beta {
                        betas.push(b);
                    }
                    if let Some(l) = e.sh_lateral_ratio {
                        lats.push(l);
                    }
                    match e.relight_status {
                        Some(RelightStatus::AppliedSoftBlend) => {
                            app += 1;
                            if e.trig_ofiq {
                                trig_ofiq_n += 1;
                            }
                            if e.trig_lat {
                                trig_lat_n += 1;
                            }
                            if e.trig_neg_front {
                                trig_neg_front_n += 1;
                            }
                            if e.trig_under_exp {
                                trig_under_exp_n += 1;
                            }
                        }
                        Some(RelightStatus::BypassedClean) => byp += 1,
                        Some(_) => abs += 1,
                        None => {}
                    }
                }
                let denom = app + byp;
                let rate = if denom > 0 {
                    Some((app as f64) / (denom as f64))
                } else {
                    None
                };
                if let Some(r) = rate {
                    rates.push(r);
                }
                per_group.insert(
                    group.to_string(),
                    json!({
                        "applied": app,
                        "bypassed": byp,
                        "abstained": abs,
                        "trigger_rate": json_opt(rate),
                        "median_applied_beta": json_opt(median_f64(&betas)),
                        "median_sh_lateral_ratio": json_opt(median_f64(&lats)),
                        "trig_ofiq_count": trig_ofiq_n,
                        "trig_lat_count": trig_lat_n,
                        "trig_neg_front_count": trig_neg_front_n,
                        "trig_under_exp_count": trig_under_exp_n,
                    }),
                );
            }
            let (min_r, max_r, diff, ratio, hybrid_ok) = if rates.len() == FAIRFACE_GROUPS.len() {
                let mn = rates.iter().copied().fold(f64::INFINITY, f64::min);
                let mx = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let df = mx - mn;
                let rt = if mn > 1e-12 { Some(mx / mn) } else { None };
                let ok = (df <= 0.03) || (mn >= 0.05 && rt.is_some_and(|r| r <= 1.4));
                (Some(mn), Some(mx), Some(df), rt, ok)
            } else {
                (None, None, None, None, false)
            };
            (
                json!({
                    "groups": Value::Object(per_group),
                    "min_trigger_rate": json_opt(min_r),
                    "max_trigger_rate": json_opt(max_r),
                    "max_minus_min": json_opt(diff),
                    "max_over_min": json_opt(ratio),
                    "hybrid_bound_pass": hybrid_ok,
                }),
                hybrid_ok,
            )
        };
        let (ff_all_parity, ff_all_ok) = eval_ff_parity(false);
        let (ff_bal_parity, ff_bal_ok) = eval_ff_parity(true);

        let check_pair_rep = |rep: &Value| -> bool {
            let bypass_ok = rep["clean_bypass_exact_ok"].as_bool().unwrap_or(false);
            let s45_ok = rep["side_45deg"]["positive_recovery"]
                .as_bool()
                .unwrap_or(false)
                && rep["side_45deg"]["no_impostor_tail_inflation"]
                    .as_bool()
                    .unwrap_or(false)
                && rep["side_45deg"]["low_saturation"]
                    .as_bool()
                    .unwrap_or(false);
            let bot_ok = rep["harsh_bottom"]["positive_recovery"]
                .as_bool()
                .unwrap_or(false)
                && rep["harsh_bottom"]["no_impostor_tail_inflation"]
                    .as_bool()
                    .unwrap_or(false)
                && rep["harsh_bottom"]["low_saturation"]
                    .as_bool()
                    .unwrap_or(false);
            bypass_ok && s45_ok && bot_ok
        };

        let lfw_ok = check_pair_rep(&lfw_rep);
        let cfpw_ok = check_pair_rep(&cfpw_rep);

        let lfw_1155_ok = evaluate_lfw_1155_routing_pass(&lfw_1155_arms);

        // Spec Section 10.1 specifies `fairface` balanced-light subgroup trigger parity;
        // both balanced-light and unfiltered all-valid parity are reported transparently.
        real_pass = wflw_ok && lfw_ok && cfpw_ok && agedb_ok && lfw_1155_ok && ff_bal_ok;
        real_section = json!({
            "wflw_illumination_audit": {
                "note": "WFLW has illumination attribute labels only (ZERO identity pairs evaluated)",
                "normal_illum_bypassed": wn_byp,
                "normal_illum_applied": wn_app,
                "normal_illum_abstained": wn_abs,
                "normal_illum_trigger_rate": wn_trig,
                "normal_illum_mean_sat_frac": json_opt(mean_f64(&wn_sat)),
                "normal_illum_median_fit_rms": json_opt(median_f64(&wn_rms)),
                "extreme_illum_bypassed": we_byp,
                "extreme_illum_applied": we_app,
                "extreme_illum_abstained": we_abs,
                "extreme_illum_trigger_rate": we_trig,
                "extreme_illum_mean_sat_frac": json_opt(mean_f64(&we_sat)),
                "extreme_illum_median_fit_rms": json_opt(median_f64(&we_rms)),
                "pass": wflw_ok,
            },
            "lfw_pairs": lfw_rep,
            "cfpw_pairs": cfpw_rep,
            "agedb_30_chip_only_passthrough": {
                "n_evaluated": agedb_eval_n,
                "bypassed": agedb_bypassed,
                "applied": agedb_applied,
                "abstained": agedb_abstained,
                "bypass_exact_count": agedb_bypass_exact,
                "bypass_max_cos_diff": agedb_bypass_max_diff,
                "pass": agedb_ok,
            },
            "lfw_1155_perturbation_routing": Value::Object(lfw_1155_arms),
            "lfw_1155_routing_pass": lfw_1155_ok,
            "fairface_trigger_parity_balanced_light": ff_bal_parity,
            "fairface_trigger_parity_all_valid": ff_all_parity,
            "fairface_all_valid_hybrid_pass": ff_all_ok,
            "pass": real_pass,
        });
    }

    let passed = synth_pass && real_pass;
    Ok(json!({
        "gate": "4.2_relight",
        "passed": passed,
        "synthetic": {
            "clean_light_and_dark_bypass_ok": clean_bypass_ok,
            "asymmetric_lighting_cases": harsh_rows,
            "asymmetric_lighting_ok": harsh_ok,
            "backlight_periocular_and_gain_cap_ok": backlight_and_gain_ok,
            "immerkaer_awgn_sweep": awgn_rows,
            "immerkaer_awgn_ok": awgn_ok,
            "backlit_dim_room_preserved": backlit_ok,
            "dark_bokeh_preserved": bokeh_ok,
            "bright_room_noise_spray_defeated": spray_ok,
            "crisp_print_halftone_clean": halftone_ok,
            "committed_1155_csvs_loaded": csvs_loaded,
            "committed_grain_csv": grain_csv_summary,
            "committed_photon_csv": photon_csv_summary,
            "pass": synth_pass,
        },
        "real_datasets": real_section,
    }))
}

// ---------------------------------------------------------------------------
// Gate 4.3: Coprime OLED PWM & Whitened PRNU / Multi-Scale NLF
// ---------------------------------------------------------------------------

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

fn sharp_static_face_luma(x: usize, y: usize, bbox: &[f32; 4]) -> f64 {
    let bx0 = f64::from(bbox[0]);
    let by0 = f64::from(bbox[1]);
    let bw = (f64::from(bbox[2]) - bx0).max(1.0);
    let bh = (f64::from(bbox[3]) - by0).max(1.0);
    let u = ((x as f64) - bx0) / bw;
    let v = ((y as f64) - by0) / bh;
    let base = 138.0 - 24.0 * ((u - 0.5).powi(2) + (v - 0.5).powi(2));
    let brows = 48.0 * (-((v - 0.28) / 0.025).powi(2)).exp();
    let eyes = 52.0
        * (-((v - 0.36) / 0.030).powi(2)).exp()
        * ((-((u - 0.34) / 0.08).powi(2)).exp() + (-((u - 0.66) / 0.08).powi(2)).exp());
    let lips = 44.0 * (-((v - 0.74) / 0.025).powi(2)).exp() * (-((u - 0.50) / 0.16).powi(2)).exp();
    (base - brows - eyes - lips).clamp(28.0, 225.0)
}

fn synth_pwm_burst(spec: &PwmSynthSpec) -> Vec<Vec<u8>> {
    let w = spec.width as usize;
    let h = spec.height as usize;
    let by0 = f64::from(spec.bbox[1]);
    let bh = (f64::from(spec.bbox[3]) - by0).max(1.0);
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
            let in_y = (y as f32) >= spec.bbox[1] && (y as f32) < spec.bbox[3];
            for x in 0..w {
                let in_x = (x as f32) >= spec.bbox[0] && (x as f32) < spec.bbox[2];
                let base = if in_x && in_y {
                    sharp_static_face_luma(x, y, &spec.bbox) * face_mod * ac_mod
                } else {
                    (96.0 + 6.0 * ((x as f64) / (w as f64) - 0.5)) * ac_mod
                };
                buf[y * w + x] = (base + 1.4 * rng.next_normal()).round().clamp(0.0, 255.0) as u8;
            }
        }
        frames.push(buf);
    }
    frames
}

fn dense_pair_worst_sinc(t1_ticks: u32, t2_ticks: u32) -> f64 {
    let t1 = f64::from(t1_ticks) * 1e-4;
    let t2 = f64::from(t2_ticks) * 1e-4;
    let mut wc = f64::INFINITY;
    let mut f_hz = 120u32;
    while f_hz <= 4500 {
        let ff = f64::from(f_hz);
        wc = wc.min(abs_sinc(ff * t1).max(abs_sinc(ff * t2)));
        f_hz += 20;
    }
    wc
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
        let px = 2.0 * PI * rng.next_unit_open();
        let py = 2.0 * PI * rng.next_unit_open();
        let pd = 2.0 * PI * rng.next_unit_open();
        let fx = 0.025 + 0.055 * rng.next_unit_open();
        let fy = 0.025 + 0.055 * rng.next_unit_open();
        let fd = 0.020 + 0.040 * rng.next_unit_open();
        let mut img = vec![0u8; side * side];
        for y in 0..side {
            for x in 0..side {
                let scene = 128.0
                    + 32.0 * ((x as f64) * fx + px).sin()
                    + 28.0 * ((y as f64) * fy + py).cos()
                    + 14.0 * (((x + y) as f64) * fd + pd).sin();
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

fn fft_1d_inplace(buf: &mut [(f64, f64)], inverse: bool) {
    let n = buf.len();
    if n <= 1 || !n.is_power_of_two() {
        return;
    }
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let ang = sign * 2.0 * PI / (len as f64);
        let wlen = (ang.cos(), ang.sin());
        let half = len >> 1;
        let mut i = 0usize;
        while i < n {
            let (mut wr, mut wi) = (1.0_f64, 0.0_f64);
            for k in 0..half {
                let (ur, ui) = buf[i + k];
                let (vr, vi) = buf[i + k + half];
                let tr = vr * wr - vi * wi;
                let ti = vr * wi + vi * wr;
                buf[i + k] = (ur + tr, ui + ti);
                buf[i + k + half] = (ur - tr, ui - ti);
                let nwr = wr * wlen.0 - wi * wlen.1;
                let nwi = wr * wlen.1 + wi * wlen.0;
                wr = nwr;
                wi = nwi;
            }
            i += len;
        }
        len <<= 1;
    }
    if inverse {
        let inv = 1.0 / (n as f64);
        for c in buf.iter_mut() {
            c.0 *= inv;
            c.1 *= inv;
        }
    }
}

fn fft_2d_inplace(grid: &mut [(f64, f64)], side: usize, inverse: bool) {
    let mut tmp = vec![(0.0_f64, 0.0_f64); side];
    for y in 0..side {
        let row = &mut grid[y * side..(y + 1) * side];
        fft_1d_inplace(row, inverse);
    }
    for x in 0..side {
        for y in 0..side {
            tmp[y] = grid[y * side + x];
        }
        fft_1d_inplace(&mut tmp, inverse);
        for y in 0..side {
            grid[y * side + x] = tmp[y];
        }
    }
}

/// Unwhitened 3x3 Wiener residual full-plane 2D FFT PCE and zero-lag Pearson correlation
/// diagnostic (negative control). Any strictly 8x8-periodic bias on an N x N grid has an
/// exact mathematical full-plane PCE ceiling `<= (N^2 - 121) / ((N/8)^2 - 1) ~ 63.8` because
/// all `(N/8)^2` multiples of 8 repeat `c0`; reporting both full-plane PCE and zero-lag
/// Pearson `r0` (`r0 >> 0.30` unwhitened vs `PCE < 2.0` after 8x8 whitening) directly
/// demonstrates the shared-JPEG cross-camera correlation removed by whitening.
fn unwhitened_cross_camera_pce_proxy(
    a_frames: &[Vec<u8>],
    b_probe: &[u8],
    side: usize,
) -> (f64, f64) {
    let wiener_res = |img: &[u8]| -> Vec<f64> {
        let mut out = vec![0.0_f64; side * side];
        for y in 1..(side - 1) {
            for x in 1..(side - 1) {
                let mut sum = 0.0;
                let mut sum2 = 0.0;
                for dy in -1i32..=1 {
                    for dx in -1i32..=1 {
                        let v = f64::from(
                            img[(y as i32 + dy) as usize * side + (x as i32 + dx) as usize],
                        );
                        sum += v;
                        sum2 += v * v;
                    }
                }
                let mu = sum / 9.0;
                let var = (sum2 / 9.0 - mu * mu - 9.0).max(0.0);
                let center = f64::from(img[y * side + x]);
                out[y * side + x] = (9.0 / (var + 9.0)) * (center - mu);
            }
        }
        out
    };
    let n_px = side * side;
    let mut k_unwhite = vec![0.0_f64; n_px];
    let mut denom = vec![1e-3_f64; n_px];
    for f in a_frames {
        let w = wiener_res(f);
        for i in 0..n_px {
            let iv = f64::from(f[i]);
            k_unwhite[i] += w[i] * iv;
            denom[i] += iv * iv;
        }
    }
    for i in 0..n_px {
        k_unwhite[i] /= denom[i];
    }
    let wb = wiener_res(b_probe);
    let pb: Vec<f64> = (0..n_px)
        .map(|i| f64::from(b_probe[i]) * k_unwhite[i])
        .collect();
    let mean_w = wb.iter().sum::<f64>() / (n_px as f64);
    let mean_p = pb.iter().sum::<f64>() / (n_px as f64);
    let mut ew = 0.0_f64;
    let mut ep = 0.0_f64;
    let mut fw = Vec::with_capacity(n_px);
    let mut fp = Vec::with_capacity(n_px);
    for i in 0..n_px {
        let dw = wb[i] - mean_w;
        let dp = pb[i] - mean_p;
        ew += dw * dw;
        ep += dp * dp;
        fw.push((dw, 0.0));
        fp.push((dp, 0.0));
    }
    fft_2d_inplace(&mut fw, side, false);
    fft_2d_inplace(&mut fp, side, false);
    let mut corr: Vec<(f64, f64)> = fw
        .iter()
        .zip(fp.iter())
        .map(|(&(ar, ai), &(br, bi))| (ar * br + ai * bi, ai * br - ar * bi))
        .collect();
    fft_2d_inplace(&mut corr, side, true);
    let c0 = corr[0].0;
    let mut bg_sq_sum = 0.0_f64;
    let mut bg_cnt = 0usize;
    for y in 0..side {
        let dy = y.min(side - y);
        for x in 0..side {
            let dx = x.min(side - x);
            if dy <= 5 && dx <= 5 {
                continue;
            }
            let c = corr[y * side + x].0;
            bg_sq_sum += c * c;
            bg_cnt += 1;
        }
    }
    let bg_mse = (bg_sq_sum / (bg_cnt.max(1) as f64)).max(1e-18);
    let full_pce = c0.signum() * (c0 * c0) / bg_mse;
    let r0 = c0 / (ew * ep).sqrt().max(1e-18);
    (full_pce, r0)
}

fn run_gate_4_3_sensor(cli: &Cli) -> Result<Value, String> {
    let oled_bands: [f64; 11] = [
        120.0, 240.0, 360.0, 480.0, 960.0, 1440.0, 1920.0, 2160.0, 2500.0, 3840.0, 4320.0,
    ];

    // 1. Fixed-exposure -28 dB blind-null reproduction vs coprime exposure selection.
    let fixed_min_05 = oled_bands
        .iter()
        .map(|&f| abs_sinc(f * 0.0005))
        .fold(f64::INFINITY, f64::min);
    let fixed_min_10 = oled_bands
        .iter()
        .map(|&f| abs_sinc(f * 0.0010))
        .fold(f64::INFINITY, f64::min);
    let fixed_min_20 = oled_bands
        .iter()
        .map(|&f| abs_sinc(f * 0.0020))
        .fold(f64::INFINITY, f64::min);
    let fixed_nulls_reproduced =
        fixed_min_05 <= 0.045 && fixed_min_10 <= 0.045 && fixed_min_20 <= 0.001;

    let pair_1_20 = select_coprime_exposure_pair(1, 20, 1);
    let pair_4_20 = select_coprime_exposure_pair(4, 20, 1);
    let pair_6_20 = select_coprime_exposure_pair(6, 20, 1);
    let wc_4_5 = dense_pair_worst_sinc(4, 5);
    let wc_6_7 = dense_pair_worst_sinc(6, 7);
    let coprime_selection_ok = pair_1_20 == Some((4, 5))
        && pair_4_20 == Some((4, 5))
        && pair_6_20 == Some((6, 7))
        && select_coprime_exposure_pair(1, 20, 0).is_none()
        && select_coprime_exposure_pair(2, 20, 2).is_none()
        && wc_4_5 >= 0.1039
        && wc_6_7 >= 0.07465;

    // 2. Phase-lock collapse demonstration + Branch B 0 ppm phase-locked OLED detection.
    let w = 320u32;
    let h = 240u32;
    let bbox = [80.0_f32, 0.0, 240.0, 240.0];
    let t_face = 0.010;

    // Measure pure temporal-diff power collapse at 0 ppm 30 fps phase-lock on 480 Hz.
    let pl_frames_480 = synth_pwm_burst(&PwmSynthSpec {
        n_frames: 6,
        width: w,
        height: h,
        bbox,
        t_face_sec: t_face,
        exposure_ticks: 4,
        face_pwm_hz: Some(480.0),
        bg_ac_hz: None,
        frame_period_sec: 1.0 / 30.0,
        mod_depth: 0.28,
        seed: cli.seed ^ 0x4301,
    });
    let mut single_var = 0.0_f64;
    let mut diff_var = 0.0_f64;
    for y in 0..(h as usize) {
        let row_mean = |f: &[u8]| -> f64 {
            let mut s = 0.0;
            for x in 100..220 {
                s += f64::from(f[y * (w as usize) + x]);
            }
            s / 120.0
        };
        let r0 = row_mean(&pl_frames_480[0]);
        let r1 = row_mean(&pl_frames_480[1]);
        single_var += (r0 - 128.0).powi(2);
        diff_var += (r1 - r0).powi(2);
    }
    let phase_lock_collapse_db = 10.0 * (diff_var.max(1e-12) / single_var.max(1e-12)).log10();
    let phase_lock_collapse_reproduced = phase_lock_collapse_db < -25.0;

    // All 8 bands with f_PWM * T_face >= 4.0 cycles evaluated at exact 0 ppm phase lock
    // (30 fps for multiples of 30 Hz; 25 fps for 2500 Hz where 2500/25 = 100 exact cycles/frame).
    let phase_locked_bands: [(f64, f64); 8] = [
        (480.0, 1.0 / 30.0),
        (960.0, 1.0 / 30.0),
        (1440.0, 1.0 / 30.0),
        (1920.0, 1.0 / 30.0),
        (2160.0, 1.0 / 30.0),
        (2500.0, 1.0 / 25.0),
        (3840.0, 1.0 / 30.0),
        (4320.0, 1.0 / 30.0),
    ];
    let mut pl_detected = 0usize;
    let mut pl_branch_b_used = 0usize;
    for &(f_hz, frame_period_sec) in &phase_locked_bands {
        let ba = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 4,
            face_pwm_hz: Some(f_hz),
            bg_ac_hz: None,
            frame_period_sec,
            mod_depth: 0.28,
            seed: cli.seed ^ 0x4310 ^ (f_hz as u64),
        });
        let bb = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h,
            bbox,
            t_face_sec: t_face,
            exposure_ticks: 5,
            face_pwm_hz: Some(f_hz),
            bg_ac_hz: None,
            frame_period_sec,
            mod_depth: 0.28,
            seed: cli.seed ^ 0x4320 ^ (f_hz as u64),
        });
        let ra: Vec<&[u8]> = ba.iter().map(Vec::as_slice).collect();
        let rb: Vec<&[u8]> = bb.iter().map(Vec::as_slice).collect();
        let res_a = analyze_pwm_burst_luma(&ra, w, h, &bbox, 4);
        let res_b = analyze_pwm_burst_luma(&rb, w, h, &bbox, 5);
        let comb = combine_coprime_pwm(res_a, Some(res_b));
        if comb.combined_verdict == PwmVerdict::DetectedSpoof {
            pl_detected += 1;
        }
        if (res_a.verdict == PwmVerdict::DetectedSpoof && res_a.used_single_frame_branch)
            || (res_b.verdict == PwmVerdict::DetectedSpoof && res_b.used_single_frame_branch)
        {
            pl_branch_b_used += 1;
        }
    }

    // 3. Drifting 120..4320 Hz detection (all 11 bands; 120/240/360 Hz via Branch A).
    let h_tall = 280u32;
    let bbox_tall = [80.0_f32, 0.0, 240.0, 280.0];
    let t_face_tall = 0.012;
    let mut drift_detected = 0usize;
    let mut low_band_branch_a = 0usize;
    for &f_hz in &oled_bands {
        let ba = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h_tall,
            bbox: bbox_tall,
            t_face_sec: t_face_tall,
            exposure_ticks: 4,
            face_pwm_hz: Some(f_hz),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 29.3,
            mod_depth: 0.28,
            seed: cli.seed ^ 0x4330 ^ (f_hz as u64),
        });
        let bb = synth_pwm_burst(&PwmSynthSpec {
            n_frames: 6,
            width: w,
            height: h_tall,
            bbox: bbox_tall,
            t_face_sec: t_face_tall,
            exposure_ticks: 5,
            face_pwm_hz: Some(f_hz),
            bg_ac_hz: None,
            frame_period_sec: 1.0 / 29.3,
            mod_depth: 0.28,
            seed: cli.seed ^ 0x4340 ^ (f_hz as u64),
        });
        let ra: Vec<&[u8]> = ba.iter().map(Vec::as_slice).collect();
        let rb: Vec<&[u8]> = bb.iter().map(Vec::as_slice).collect();
        let res_a = analyze_pwm_burst_luma(&ra, w, h_tall, &bbox_tall, 4);
        let res_b = analyze_pwm_burst_luma(&rb, w, h_tall, &bbox_tall, 5);
        let comb = combine_coprime_pwm(res_a, Some(res_b));
        if comb.combined_verdict == PwmVerdict::DetectedSpoof {
            drift_detected += 1;
        }
        if f_hz <= 360.0
            && ((res_a.verdict == PwmVerdict::DetectedSpoof && !res_a.used_single_frame_branch)
                || (res_b.verdict == PwmVerdict::DetectedSpoof && !res_b.used_single_frame_branch))
        {
            low_band_branch_a += 1;
        }
    }

    // 4. Negative controls: live sharp faces (5 seeds), 100/120 Hz AC lamps, DC-dimmed OLED,
    //    full-FOV tablet, short burst N=4.
    let mut live_fp = 0usize;
    let mut live_max_z = 0.0_f64;
    for s in 0..5u64 {
        let bf = synth_pwm_burst(&PwmSynthSpec {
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
            seed: cli.seed ^ 0x4350 ^ s,
        });
        let rf: Vec<&[u8]> = bf.iter().map(Vec::as_slice).collect();
        let r = analyze_pwm_burst_luma(&rf, w, h, &bbox, 4);
        live_max_z = live_max_z.max(r.face_peak_snr);
        let comb = combine_coprime_pwm(r, Some(r));
        if comb.combined_verdict != PwmVerdict::AbstainNoSignal {
            live_fp += 1;
        }
    }

    let mut ac_rejected = 0usize;
    for &ac_hz in &[100.0_f64, 120.0_f64] {
        let bf = synth_pwm_burst(&PwmSynthSpec {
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
            seed: cli.seed ^ 0x4360 ^ (ac_hz as u64),
        });
        let rf: Vec<&[u8]> = bf.iter().map(Vec::as_slice).collect();
        let r = analyze_pwm_burst_luma(&rf, w, h, &bbox, 4);
        if r.verdict == PwmVerdict::AbstainAcLampRejected {
            ac_rejected += 1;
        }
    }

    let dc_burst = synth_pwm_burst(&PwmSynthSpec {
        n_frames: 6,
        width: w,
        height: h,
        bbox,
        t_face_sec: t_face,
        exposure_ticks: 4,
        face_pwm_hz: Some(480.0),
        bg_ac_hz: None,
        frame_period_sec: 1.0 / 29.3,
        mod_depth: 0.0,
        seed: cli.seed ^ 0x4370,
    });
    let dc_refs: Vec<&[u8]> = dc_burst.iter().map(Vec::as_slice).collect();
    let dc_ok =
        analyze_pwm_burst_luma(&dc_refs, w, h, &bbox, 4).verdict == PwmVerdict::AbstainNoSignal;

    let tab_bbox = [2.0_f32, 0.0, 318.0, 240.0];
    let tab_burst = synth_pwm_burst(&PwmSynthSpec {
        n_frames: 6,
        width: w,
        height: h,
        bbox: tab_bbox,
        t_face_sec: t_face,
        exposure_ticks: 4,
        face_pwm_hz: Some(480.0),
        bg_ac_hz: None,
        frame_period_sec: 1.0 / 30.0,
        mod_depth: 0.25,
        seed: cli.seed ^ 0x4380,
    });
    let tab_refs: Vec<&[u8]> = tab_burst.iter().map(Vec::as_slice).collect();
    let tablet_ok = analyze_pwm_burst_luma(&tab_refs, w, h, &tab_bbox, 4).verdict
        == PwmVerdict::AbstainInsufficientBackgroundOrSnr;

    let short_ok = analyze_pwm_burst_luma(&tab_refs[..4], w, h, &bbox, 4).verdict
        == PwmVerdict::AbstainInsufficientBackgroundOrSnr;

    // 5. Multi-camera 8x8-whitened PRNU + unwhitened negative control + split-half gate + heavy JPEG.
    let side = 128usize;
    let mut rng_a = SplitMix64::new(cli.seed ^ 0xA11CE);
    let mut rng_b = SplitMix64::new(cli.seed ^ 0xB0B0);
    let mut rng_c = SplitMix64::new(cli.seed ^ 0xC0C0);
    let k_a: Vec<f64> = (0..(side * side))
        .map(|_| 0.025 * rng_a.next_normal())
        .collect();
    let k_b: Vec<f64> = (0..(side * side))
        .map(|_| 0.025 * rng_b.next_normal())
        .collect();
    let k_c: Vec<f64> = (0..(side * side))
        .map(|_| 0.025 * rng_c.next_normal())
        .collect();
    let k_zero = vec![0.0_f64; side * side];

    let mut jpeg_bias = [[0.0_f64; 8]; 8];
    for (r, row) in jpeg_bias.iter_mut().enumerate() {
        for (c, cell) in row.iter_mut().enumerate() {
            let border = if r == 0 || c == 0 { 6.5 } else { -1.8 };
            *cell = border + 2.5 * ((r as f64) * 0.7 - (c as f64) * 0.5).cos();
        }
    }

    let enroll_a = synth_prnu_frames(24, side, &k_a, &jpeg_bias, 2.0, cli.seed ^ 0x1003);
    let enroll_a_refs: Vec<&[u8]> = enroll_a.iter().map(Vec::as_slice).collect();
    let fp_a = fit_prnu_fingerprint(&enroll_a_refs, side as u32, side as u32, false);
    let enroll_a_ok = fp_a.as_ref().is_some_and(|f| {
        f.status == PrnuCalibrationStatus::Calibrated && f.self_pce >= PRNU_SELF_CAL_PCE_MIN
    });

    // Split-half denoised rejection across 5 zero-PRNU sensor seeds.
    let mut denoised_rejected = 0usize;
    for s in 0..5u64 {
        let ez = synth_prnu_frames(24, side, &k_zero, &jpeg_bias, 2.0, cli.seed ^ 0x1100 ^ s);
        let ez_refs: Vec<&[u8]> = ez.iter().map(Vec::as_slice).collect();
        if fit_prnu_fingerprint(&ez_refs, side as u32, side as u32, false)
            .is_some_and(|f| f.status == PrnuCalibrationStatus::AbstainInsufficientSensorSignal)
        {
            denoised_rejected += 1;
        }
    }

    let mut same_matched = 0usize;
    let mut cross_false_gt_60 = 0usize;
    let mut same_pces = Vec::new();
    let mut cross_pces = Vec::new();
    let mut unwhitened_cross_pce = 0.0_f64;
    let mut unwhitened_cross_r0 = 0.0_f64;

    if let Some(ref fp) = fp_a {
        let probes_a = synth_prnu_frames(10, side, &k_a, &jpeg_bias, 2.0, cli.seed ^ 0x2001);
        for p in &probes_a {
            let res = probe_prnu_pce(p, side as u32, side as u32, fp, false, 60.0);
            if res.verdict == PrnuVerdict::MatchedSensor {
                same_matched += 1;
            }
            if let Some(v) = res.pce {
                same_pces.push(v);
            }
        }
        let probes_b = synth_prnu_frames(10, side, &k_b, &jpeg_bias, 2.0, cli.seed ^ 0x2002);
        let probes_c = synth_prnu_frames(10, side, &k_c, &jpeg_bias, 2.0, cli.seed ^ 0x2003);
        let (u_full, u_r0) = unwhitened_cross_camera_pce_proxy(&enroll_a, &probes_b[0], side);
        unwhitened_cross_pce = u_full;
        unwhitened_cross_r0 = u_r0;
        for p in probes_b.iter().chain(probes_c.iter()) {
            let res = probe_prnu_pce(p, side as u32, side as u32, fp, false, 60.0);
            if let Some(v) = res.pce {
                cross_pces.push(v);
                if v > 60.0 {
                    cross_false_gt_60 += 1;
                }
            }
        }
    }

    // Heavy MJPEG zero-AC (> 65%) probe & enrollment abstention.
    let mut flat_frame = vec![120u8; side * side];
    for y in 0..16 {
        for x in 0..16 {
            flat_frame[y * side + x] = if (x + y) % 2 == 0 { 100 } else { 140 };
        }
    }
    let heavy_probe_ok = fp_a.as_ref().is_some_and(|fp| {
        let r = probe_prnu_pce(&flat_frame, side as u32, side as u32, fp, false, 60.0);
        r.verdict == PrnuVerdict::AbstainLowTextureOrHeavyJpeg
            && r.flat_block_zero_ac_frac > PRNU_MAX_ZERO_AC_BLOCK_FRAC
            && r.pce.is_none()
    });
    let flat_enroll = vec![flat_frame; 20];
    let flat_enroll_refs: Vec<&[u8]> = flat_enroll.iter().map(Vec::as_slice).collect();
    let heavy_enroll_ok = fit_prnu_fingerprint(&flat_enroll_refs, side as u32, side as u32, false)
        .is_some_and(|f| f.status == PrnuCalibrationStatus::AbstainHeavyCompression);

    // 6. 3-scale S0/S1/S2 NLF virtual-camera overlay separation.
    let nlf_w = 480u32;
    let nlf_h = 360u32;
    let nlf_bbox = [144.0_f32, 48.0, 336.0, 312.0];
    let mut nlf_live_scores = Vec::new();
    let mut nlf_swap_scores = Vec::new();
    let mut all_3_scales_populated = true;
    for idx in 0..10u64 {
        let mut rl = SplitMix64::new(cli.seed ^ 0x3000 ^ idx);
        let mut rs = SplitMix64::new(cli.seed ^ 0x3100 ^ idx);
        let mut live_f = vec![0u8; (nlf_w * nlf_h) as usize];
        let mut swap_f = vec![0u8; (nlf_w * nlf_h) as usize];
        for y in 0..(nlf_h as usize) {
            for x in 0..(nlf_w as usize) {
                let base =
                    124.0 + 14.0 * ((x as f64) * 0.02).sin() + 10.0 * ((y as f64) * 0.02).cos();
                let in_f = (x as f32) >= nlf_bbox[0]
                    && (x as f32) < nlf_bbox[2]
                    && (y as f32) >= nlf_bbox[1]
                    && (y as f32) < nlf_bbox[3];
                live_f[y * (nlf_w as usize) + x] =
                    (base + 6.0 * rl.next_normal()).round().clamp(10.0, 240.0) as u8;
                let s_sig = if in_f { 0.8 } else { 7.5 };
                swap_f[y * (nlf_w as usize) + x] =
                    (base + s_sig * rs.next_normal()).round().clamp(10.0, 240.0) as u8;
            }
        }
        if let Some(d_l) = evaluate_multiscale_nlf_discrepancy(&live_f, nlf_w, nlf_h, &nlf_bbox) {
            nlf_live_scores.push(d_l.max_log_ratio);
            if d_l.scale_log_ratios.iter().any(Option::is_none) {
                all_3_scales_populated = false;
            }
        }
        if let Some(d_s) = evaluate_multiscale_nlf_discrepancy(&swap_f, nlf_w, nlf_h, &nlf_bbox) {
            nlf_swap_scores.push(d_s.max_log_ratio);
            if d_s.scale_log_ratios.iter().any(Option::is_none) {
                all_3_scales_populated = false;
            }
        }
    }
    let nlf_auc = roc_auc(&nlf_swap_scores, &nlf_live_scores).unwrap_or(0.0);
    let nlf_ok = nlf_live_scores.len() == 10
        && nlf_swap_scores.len() == 10
        && all_3_scales_populated
        && (nlf_auc - 1.0).abs() < 1e-12
        && nlf_live_scores.iter().all(|&v| v < 0.45)
        && nlf_swap_scores.iter().all(|&v| v > 1.0);

    let cross_max_pce = cross_pces.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let passed = fixed_nulls_reproduced
        && coprime_selection_ok
        && phase_lock_collapse_reproduced
        && pl_detected == phase_locked_bands.len()
        && pl_branch_b_used == phase_locked_bands.len()
        && drift_detected == oled_bands.len()
        && low_band_branch_a == 3
        && live_fp == 0
        && ac_rejected == 2
        && dc_ok
        && tablet_ok
        && short_ok
        && enroll_a_ok
        && denoised_rejected == 5
        && same_matched == 10
        && cross_false_gt_60 == 0
        && cross_max_pce < 20.0
        && unwhitened_cross_pce > 3.0 * cross_max_pce.max(1.0)
        && unwhitened_cross_r0 > 0.20
        && heavy_probe_ok
        && heavy_enroll_ok
        && nlf_ok;

    Ok(json!({
        "gate": "4.3_sensor",
        "passed": passed,
        "pwm": {
            "fixed_exposure_min_abs_sinc_0_5ms": fixed_min_05,
            "fixed_exposure_min_abs_sinc_1_0ms": fixed_min_10,
            "fixed_exposure_min_abs_sinc_2_0ms": fixed_min_20,
            "fixed_nulls_reproduced": fixed_nulls_reproduced,
            "coprime_4_5_dense_min_sinc": wc_4_5,
            "coprime_6_7_dense_min_sinc": wc_6_7,
            "coprime_selection_ok": coprime_selection_ok,
            "phase_lock_temporal_diff_collapse_db": phase_lock_collapse_db,
            "phase_locked_detected": pl_detected,
            "phase_locked_total": phase_locked_bands.len(),
            "phase_locked_branch_b_count": pl_branch_b_used,
            "drifting_detected": drift_detected,
            "drifting_total": oled_bands.len(),
            "low_band_branch_a_count": low_band_branch_a,
            "live_static_face_fp": live_fp,
            "live_static_face_max_z": live_max_z,
            "ac_lamp_rejected": ac_rejected,
            "dc_dimmed_abstain_ok": dc_ok,
            "full_fov_tablet_abstain_ok": tablet_ok,
            "short_burst_abstain_ok": short_ok,
        },
        "prnu_and_nlf": {
            "camera_a_self_pce": fp_a.as_ref().map(|f| f.self_pce),
            "camera_a_calibrated": enroll_a_ok,
            "denoised_sensors_rejected": denoised_rejected,
            "same_camera_matched": same_matched,
            "same_camera_median_pce": json_opt(median_f64(&same_pces)),
            "cross_camera_trials": cross_pces.len(),
            "cross_camera_false_gt_60": cross_false_gt_60,
            "cross_camera_max_pce": cross_max_pce,
            "unwhitened_cross_camera_pce_control": unwhitened_cross_pce,
            "unwhitened_cross_camera_zero_lag_corr": unwhitened_cross_r0,
            "unwhitened_cross_camera_z_sigma": unwhitened_cross_r0 * (side as f64),
            "heavy_zero_ac_probe_abstain_ok": heavy_probe_ok,
            "heavy_zero_ac_enroll_abstain_ok": heavy_enroll_ok,
            "nlf_3scale_live_median": json_opt(median_f64(&nlf_live_scores)),
            "nlf_3scale_swap_median": json_opt(median_f64(&nlf_swap_scores)),
            "nlf_3scale_auc": nlf_auc,
            "nlf_all_3_scales_populated": all_3_scales_populated,
            "nlf_ok": nlf_ok,
        },
    }))
}

// ---------------------------------------------------------------------------
// Gate 4.4: Log-Exposure Smith-Predictor AE & Noise-Optimal (t, g) Split
// ---------------------------------------------------------------------------

fn default_ae_cfg() -> AeControllerConfig {
    AeControllerConfig {
        target_linear_luma: 0.25,
        lambda: 0.55,
        modeled_lag_frames: 2,
        deadband_np: 0.08,
        max_step_np: 1.4,
        surprise_boost: 1.3,
        max_blur_px: 1.5,
        limits: SensorExposureLimits {
            t_min_sec: 0.0001,
            t_max_sec: 0.0333,
            t_step_sec: 0.0001,
            t_frame_sec: 1.0 / 30.0,
            g_min_linear: 1.0,
            g_max_linear: 16.0,
            g_step_linear: 0.05,
            anti_banding: AntiBanding::Off,
        },
    }
}

/// Simulates the homogeneous linear recursion `v_k = (1-lam)*v_{k-1} + lam*v_{k-d_hat} - lam*v_{k-d}`
/// from a unit impulse to verify Schur instability of `lambda = 1.0` & `0.70` under lag mismatch.
fn linear_smith_recursion_max_abs(lambda: f64, d_hat: usize, d_true: usize, steps: usize) -> f64 {
    let m = d_hat.max(d_true).max(1);
    let mut hist = vec![0.0_f64; m + steps + 1];
    hist[m] = 1.0;
    let mut max_tail = 0.0_f64;
    for k in (m + 1)..=(m + steps) {
        let v = (1.0 - lambda) * hist[k - 1] + lambda * hist[k - d_hat] - lambda * hist[k - d_true];
        hist[k] = v;
        if k > m + steps - 10 {
            max_tail = max_tail.max(v.abs());
        }
    }
    max_tail
}

fn run_gate_4_4_ae(_cli: &Cli) -> Result<Value, String> {
    let base = default_ae_cfg();

    // 1. Reproduce Schur instability of lambda = 1.0 and 0.70 vs stability of 0.65 consistently
    //    on BOTH +-1-frame lag-mismatch plants: (d_hat = 2, d_true = 1) and (d_hat = 2, d_true = 3)
    //    across the identical 120-step horizon.
    let schur_horizon = 120usize;
    let d21_lam_1_0 = linear_smith_recursion_max_abs(1.0, 2, 1, schur_horizon);
    let d21_lam_0_70 = linear_smith_recursion_max_abs(0.70, 2, 1, schur_horizon);
    let d21_lam_0_65 = linear_smith_recursion_max_abs(0.65, 2, 1, schur_horizon);
    let d23_lam_1_0 = linear_smith_recursion_max_abs(1.0, 2, 3, schur_horizon);
    let d23_lam_0_70 = linear_smith_recursion_max_abs(0.70, 2, 3, schur_horizon);
    let d23_lam_0_65 = linear_smith_recursion_max_abs(0.65, 2, 3, schur_horizon);
    let schur_d21_ok = d21_lam_1_0 > 1e5 && d21_lam_0_70 > 10.0 && d21_lam_0_65 < 0.25;
    let schur_d23_ok = d23_lam_1_0 > 1e5 && d23_lam_0_70 > 10.0 && d23_lam_0_65 < 0.25;
    let schur_boundary_reproduced = schur_d21_ok && schur_d23_ok;

    // 2. Full 432-scenario (>= 378) lag-mismatch + coarse-tick + g_max matrix -> 0 fails.
    let lag_pairs = [
        (1, 1),
        (1, 2),
        (2, 1),
        (2, 2),
        (2, 3),
        (3, 2),
        (3, 3),
        (3, 4),
    ];
    let lambdas = [0.45_f64, 0.55, 0.65];
    let scenes = [2.0_f64, 8.0, 15.0, 50.0, 100.0, 400.0, 555.0, 900.0, 1000.0];
    let g_maxes = [16.0_f64, 1.0];
    let mut total_scenarios = 0usize;
    let mut failed_scenarios = 0usize;
    let mut max_settle_frame = 0usize;

    for &(d_hat, d_true) in &lag_pairs {
        for &lambda in &lambdas {
            for &scene in &scenes {
                for &g_max in &g_maxes {
                    total_scenarios += 1;
                    let mut cfg = base;
                    cfg.lambda = lambda;
                    cfg.modeled_lag_frames = d_hat;
                    cfg.limits.g_max_linear = g_max;
                    let Some(mut ae) = LogExposureSmithAe::new(cfg, 0.005, 1.0) else {
                        failed_scenarios += 1;
                        continue;
                    };
                    let mut pipe = vec![(0.005_f64, 1.0_f64); d_true];
                    let mut settled_at: Option<usize> = None;
                    let mut tail = Vec::new();
                    for frame in 0..55 {
                        let (te, ge) = pipe[0];
                        let luma = (scene * te * ge).clamp(0.0, 1.0);
                        let cmd = ae.step(AeMeasurement {
                            roi_linear_median: luma,
                            saturated_frac: if luma >= 0.999 { 0.80 } else { 0.0 },
                            dark_crushed_frac: if luma <= 0.001 { 0.80 } else { 0.0 },
                            face_speed_px_per_sec: None,
                        });
                        pipe.remove(0);
                        pipe.push((cmd.exposure_sec, cmd.gain_linear));
                        if matches!(
                            cmd.status,
                            AeStatus::SettledDeadband | AeStatus::ConvergedQuantized
                        ) && settled_at.is_none()
                        {
                            settled_at = Some(frame);
                        }
                        if frame >= 35 {
                            tail.push((cmd.exposure_sec, cmd.gain_linear, cmd.status));
                        }
                    }
                    let ok_settle = settled_at.is_some_and(|k| {
                        max_settle_frame = max_settle_frame.max(k);
                        k <= 35
                    });
                    let ok_tail = tail.first().is_some_and(|first| {
                        tail.iter().all(|&(t, g, st)| {
                            (t - first.0).abs() <= 1e-12
                                && (g - first.1).abs() <= 1e-12
                                && matches!(
                                    st,
                                    AeStatus::SettledDeadband | AeStatus::ConvergedQuantized
                                )
                        })
                    });
                    if !ok_settle || !ok_tail {
                        failed_scenarios += 1;
                    }
                }
            }
        }
    }

    // 3. sRGB piecewise CRF plant vs linear IR plant across 1x -> 150x brightness step.
    let srgb_lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
    let mut srgb_and_ir_step_ok = true;
    for use_srgb in [true, false] {
        let mut cfg = base;
        cfg.limits.anti_banding = if use_srgb {
            AntiBanding::Hz60
        } else {
            AntiBanding::Off
        };
        let Some(mut ae) = LogExposureSmithAe::new(cfg, 0.015, 2.0) else {
            srgb_and_ir_step_ok = false;
            continue;
        };
        let mut pipe = vec![(0.015_f64, 2.0_f64); 2];
        let mut settled_after_step = false;
        for frame in 0..50 {
            let scene = if frame < 10 { 2.0 } else { 300.0 };
            let (te, ge) = pipe[0];
            let raw_l = scene * te * ge;
            let meas_l = if use_srgb {
                f64::from(srgb_lut.lookup(linear_to_srgb_u8(raw_l)))
            } else {
                raw_l.clamp(0.0, 1.0)
            };
            let cmd = ae.step(AeMeasurement {
                roi_linear_median: meas_l,
                saturated_frac: if raw_l >= 1.0 { 0.85 } else { 0.0 },
                dark_crushed_frac: if raw_l <= 0.002 { 0.85 } else { 0.0 },
                face_speed_px_per_sec: None,
            });
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            if frame >= 35
                && matches!(
                    cmd.status,
                    AeStatus::SettledDeadband | AeStatus::ConvergedQuantized
                )
            {
                settled_after_step = true;
            }
        }
        srgb_and_ir_step_ok &= settled_after_step;
    }

    // 4. +6 EV washout & -6 EV dark-crush in-flight subtraction + convergence.
    let censored_ok = if let (Some(mut ae_s), Some(mut ae_d)) = (
        LogExposureSmithAe::new(base, 0.020, 4.0),
        LogExposureSmithAe::new(base, 0.0005, 1.0),
    ) {
        let c0 = ae_s.step(AeMeasurement {
            roi_linear_median: 1.0,
            saturated_frac: 0.95,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        let c1 = ae_s.step(AeMeasurement {
            roi_linear_median: 1.0,
            saturated_frac: 0.95,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        let no_sat_double_fire = c0.status == AeStatus::CensoredSaturationBackoff
            && c1.status == AeStatus::CensoredSaturationBackoff
            && (c1.log_exposure_actual - c0.log_exposure_actual).abs() <= 1e-9;

        let mut pipe_s = vec![
            (c0.exposure_sec, c0.gain_linear),
            (c1.exposure_sec, c1.gain_linear),
        ];
        let mut sat_settled = false;
        for _ in 0..35 {
            let (te, ge) = pipe_s[0];
            let raw = 200.0 * te * ge;
            let cmd = ae_s.step(AeMeasurement {
                roi_linear_median: raw.clamp(0.0, 1.0),
                saturated_frac: if raw > 1.0 { 0.95 } else { 0.0 },
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            pipe_s.remove(0);
            pipe_s.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::SettledDeadband {
                sat_settled = true;
            }
        }

        let d0 = ae_d.step(AeMeasurement {
            roi_linear_median: 0.0,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.90,
            face_speed_px_per_sec: None,
        });
        let d1 = ae_d.step(AeMeasurement {
            roi_linear_median: 0.0,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.90,
            face_speed_px_per_sec: None,
        });
        let no_dark_double_fire = d0.status == AeStatus::CensoredDarkBoost
            && d1.status == AeStatus::CensoredDarkBoost
            && (d1.log_exposure_actual - d0.log_exposure_actual).abs() <= 1e-9;

        let mut pipe_d = vec![
            (d0.exposure_sec, d0.gain_linear),
            (d1.exposure_sec, d1.gain_linear),
        ];
        let mut dark_settled = false;
        for _ in 0..35 {
            let (te, ge) = pipe_d[0];
            let raw = 8.0 * te * ge;
            let cmd = ae_d.step(AeMeasurement {
                roi_linear_median: raw.clamp(0.0, 1.0),
                saturated_frac: 0.0,
                dark_crushed_frac: if raw < 0.006 { 0.90 } else { 0.0 },
                face_speed_px_per_sec: None,
            });
            pipe_d.remove(0);
            pipe_d.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::SettledDeadband {
                dark_settled = true;
            }
        }
        no_sat_double_fire && sat_settled && no_dark_double_fire && dark_settled
    } else {
        false
    };

    // 5. Coarse-tick scene=400.0 ConvergedQuantized latch & post-latch 400 -> 15 unlock.
    let mut cfg_q = base;
    cfg_q.deadband_np = 0.02;
    cfg_q.limits.g_max_linear = 1.0;
    let coarse_unlock_ok = if let Some(mut ae_q) = LogExposureSmithAe::new(cfg_q, 0.005, 1.0) {
        let mut pipe = vec![(0.005_f64, 1.0_f64); 2];
        let mut saw_quant = false;
        for _ in 0..30 {
            let (te, ge) = pipe[0];
            let luma = (400.0 * te * ge).clamp(0.0, 1.0);
            let cmd = ae_q.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: if luma >= 0.999 { 0.80 } else { 0.0 },
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::ConvergedQuantized {
                saw_quant = true;
            }
        }
        let mut unlocked_first = false;
        let mut settled_after_unlock = false;
        for step_idx in 0..35 {
            let (te, ge) = pipe[0];
            let luma = (15.0 * te * ge).clamp(0.0, 1.0);
            let cmd = ae_q.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            if step_idx == 0 {
                unlocked_first = cmd.status != AeStatus::ConvergedQuantized;
            }
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::SettledDeadband {
                settled_after_unlock = true;
            }
        }
        saw_quant && unlocked_first && settled_after_unlock
    } else {
        false
    };

    // 6. Hasinoff SNR advantage vs gain-first, blur cap, and bright-scene-safe 50/60 Hz anti-banding.
    let hasinoff_var = |t: f64, g: f64| -> f64 {
        let flux = 500.0;
        let sigma_r_sq = 9.0;
        let sigma_adc_sq = 1.0;
        flux / t + sigma_r_sq / (t * t) + sigma_adc_sq / ((t * g) * (t * g))
    };
    let mut hasinoff_snr_gain_db = 0.0_f64;
    let hasinoff_and_antibanding_ok =
        if let Some(mut ae_h) = LogExposureSmithAe::new(base, 0.004, 1.0) {
            let cmd_in = ae_h.step(AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            let e_tot = cmd_in.exposure_sec * cmd_in.gain_linear;
            let var_exp_first = hasinoff_var(cmd_in.exposure_sec, cmd_in.gain_linear);
            let t_gain_first = 0.004_f64;
            let g_gain_first = (e_tot / t_gain_first).clamp(1.0, 16.0);
            let var_gain_first = hasinoff_var(t_gain_first, g_gain_first);
            hasinoff_snr_gain_db = 10.0 * (var_gain_first / var_exp_first).log10();

            let Some(mut ae_blur) = LogExposureSmithAe::new(base, 0.004, 1.0) else {
                return Err("ae_blur init failed".to_string());
            };
            let cmd_blur = ae_blur.step(AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: Some(300.0),
            });
            let blur_ok = cmd_blur.exposure_sec <= 0.005 + 1e-12 && cmd_blur.gain_linear > 1.0;

            let y_star = (base.target_linear_luma + 1e-4_f64).ln();
            let mut ab_ok = true;
            for (mode, snap_sec) in [(AntiBanding::Hz50, 0.010), (AntiBanding::Hz60, 0.0083)] {
                let mut c = base;
                c.limits.anti_banding = mode;
                c.surprise_boost = 1.0;
                c.lambda = 0.50;
                if let Some(mut ae_ab) = LogExposureSmithAe::new(c, 0.010, 1.0) {
                    let l_ind = (y_star - (0.015_f64 / 0.010).ln() / 0.50).exp() - 1e-4;
                    let ci = ae_ab.step(AeMeasurement {
                        roi_linear_median: l_ind,
                        saturated_frac: 0.0,
                        dark_crushed_frac: 0.0,
                        face_speed_px_per_sec: None,
                    });
                    ab_ok &= (ci.exposure_sec - snap_sec).abs() <= 0.00011 && ci.gain_linear > 1.0;
                } else {
                    ab_ok = false;
                }
                if let Some(mut ae_sun) = LogExposureSmithAe::new(c, 0.0025, 1.0) {
                    let l_sun = (y_star - (0.0020_f64 / 0.0025).ln() / 0.50).exp() - 1e-4;
                    let cs = ae_sun.step(AeMeasurement {
                        roi_linear_median: l_sun,
                        saturated_frac: 0.0,
                        dark_crushed_frac: 0.0,
                        face_speed_px_per_sec: None,
                    });
                    ab_ok &= cs.exposure_sec < 0.005;
                } else {
                    ab_ok = false;
                }
            }
            // IR AntiBanding::Off never snaps at 15 ms.
            let mut c_ir = base;
            c_ir.limits.anti_banding = AntiBanding::Off;
            c_ir.surprise_boost = 1.0;
            c_ir.lambda = 0.50;
            if let Some(mut ae_ir) = LogExposureSmithAe::new(c_ir, 0.010, 1.0) {
                let l_ind = (y_star - (0.015_f64 / 0.010).ln() / 0.50).exp() - 1e-4;
                let cir = ae_ir.step(AeMeasurement {
                    roi_linear_median: l_ind,
                    saturated_frac: 0.0,
                    dark_crushed_frac: 0.0,
                    face_speed_px_per_sec: None,
                });
                ab_ok &= (cir.exposure_sec - 0.015).abs() <= 0.00015;
            } else {
                ab_ok = false;
            }
            hasinoff_snr_gain_db > 3.0 && blur_ok && ab_ok
        } else {
            false
        };

    // 7. ManualExposureIgnored: latches within <= 8 frames on frozen firmware, 0 false trips on responsive hardware.
    let mut ignored_latch_frame: Option<usize> = None;
    let mut ignored_stays_latched = false;
    let mut ignored_recovers_on_reset = false;
    if let Some(mut ae_frz) = LogExposureSmithAe::new(base, 0.002, 1.0) {
        for f in 0..=10 {
            let cmd = ae_frz.step(AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            if cmd.status == AeStatus::ManualExposureIgnored && ignored_latch_frame.is_none() {
                ignored_latch_frame = Some(f);
            }
        }
        let after = ae_frz.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        ignored_stays_latched = after.status == AeStatus::ManualExposureIgnored;
        if ae_frz.reset(0.005, 1.0) {
            let post_reset = ae_frz.step(AeMeasurement {
                roi_linear_median: 0.25,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            ignored_recovers_on_reset = post_reset.status == AeStatus::SettledDeadband;
        }
    }
    let mut responsive_false_trips = 0usize;
    if let Some(mut ae_ok) = LogExposureSmithAe::new(base, 0.005, 1.0) {
        let mut pipe = vec![(0.005_f64, 1.0_f64); 2];
        for f in 0..100 {
            let scene = match f / 25 {
                0 => 12.0,
                1 => 80.0,
                2 => 10.0,
                _ => 220.0,
            };
            let (te, ge) = pipe[0];
            let raw = scene * te * ge;
            let cmd = ae_ok.step(AeMeasurement {
                roi_linear_median: raw.clamp(0.0, 1.0),
                saturated_frac: if raw > 1.0 { 0.8 } else { 0.0 },
                dark_crushed_frac: if raw < 0.002 { 0.8 } else { 0.0 },
                face_speed_px_per_sec: None,
            });
            if cmd.status == AeStatus::ManualExposureIgnored {
                responsive_false_trips += 1;
            }
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
        }
    }
    let manual_ignored_ok = ignored_latch_frame.is_some_and(|f| f <= 8)
        && ignored_stays_latched
        && ignored_recovers_on_reset
        && responsive_false_trips == 0;

    // 8. Invalid-config rejections.
    let mut invalid_reject_ok = true;
    for bad_cfg in [
        AeControllerConfig {
            lambda: 0.70,
            ..base
        },
        AeControllerConfig {
            lambda: 1.0,
            ..base
        },
        AeControllerConfig {
            surprise_boost: 0.9,
            ..base
        },
        AeControllerConfig {
            max_blur_px: 0.0,
            ..base
        },
        AeControllerConfig {
            limits: SensorExposureLimits {
                g_min_linear: 0.9,
                ..base.limits
            },
            ..base
        },
    ] {
        if LogExposureSmithAe::new(bad_cfg, 0.005, 1.0).is_some() {
            invalid_reject_ok = false;
        }
    }

    let passed = schur_boundary_reproduced
        && total_scenarios >= 378
        && failed_scenarios == 0
        && srgb_and_ir_step_ok
        && censored_ok
        && coarse_unlock_ok
        && hasinoff_and_antibanding_ok
        && manual_ignored_ok
        && invalid_reject_ok;

    Ok(json!({
        "gate": "4.4_ae",
        "passed": passed,
        "schur_instability_reproduced": schur_boundary_reproduced,
        "schur_boundary": {
            "horizon_steps": schur_horizon,
            "d_hat_2_d_true_1": {
                "lambda_1_0_tail": d21_lam_1_0,
                "lambda_0_70_tail": d21_lam_0_70,
                "lambda_0_65_tail": d21_lam_0_65,
                "pass": schur_d21_ok,
            },
            "d_hat_2_d_true_3": {
                "lambda_1_0_tail": d23_lam_1_0,
                "lambda_0_70_tail": d23_lam_0_70,
                "lambda_0_65_tail": d23_lam_0_65,
                "pass": schur_d23_ok,
            },
        },
        "lag_mismatch_matrix_total": total_scenarios,
        "lag_mismatch_matrix_failed": failed_scenarios,
        "lag_mismatch_max_settle_frame": max_settle_frame,
        "srgb_and_ir_step_ok": srgb_and_ir_step_ok,
        "censored_recovery_ok": censored_ok,
        "coarse_tick_latch_and_unlock_ok": coarse_unlock_ok,
        "hasinoff_snr_advantage_db": hasinoff_snr_gain_db,
        "hasinoff_blur_and_antibanding_ok": hasinoff_and_antibanding_ok,
        "manual_exposure_ignored_latch_frame": ignored_latch_frame,
        "responsive_hardware_false_trips": responsive_false_trips,
        "manual_ignored_ok": manual_ignored_ok,
        "invalid_config_reject_ok": invalid_reject_ok,
    }))
}

// ---------------------------------------------------------------------------
// Gate 4.5: 1-Euro Landmark Filter & 6-State ln(s) Joseph-Form Kalman Tracker
// ---------------------------------------------------------------------------

fn make_5pt_landmarks(cx: f32, cy: f32, iod: f32) -> Landmarks5 {
    let half = 0.5 * iod;
    [
        (cx - half, cy - 0.15 * iod),
        (cx + half, cy - 0.15 * iod),
        (cx, cy + 0.20 * iod),
        (cx - 0.35 * iod, cy + 0.55 * iod),
        (cx + 0.35 * iod, cy + 0.55 * iod),
    ]
}

fn is_strictly_spd_6x6(p: &[[f64; 6]; 6]) -> bool {
    let mut l = [[0.0_f64; 6]; 6];
    for i in 0..6 {
        for j in 0..=i {
            let mut sum = p[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= 0.0 {
                    return false;
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
                if !l[i][j].is_finite() {
                    return false;
                }
            }
        }
    }
    true
}

fn run_gate_4_5_tracking(cli: &Cli) -> Result<Value, String> {
    let oe_cfg = OneEuroConfig::default();
    let kf_cfg = KalmanTrackerConfig::default();

    // 1. Stationary jitter RMS reduction >= 50% under variable 15-60 fps dt.
    let mut filter = OneEuroLandmarkSet::new(oe_cfg)
        .ok_or_else(|| "default OneEuroConfig invalid".to_string())?;
    let true_lm = make_5pt_landmarks(240.0, 200.0, 80.0);
    let mut rng = SplitMix64::new(cli.seed ^ 0x4501);
    let mut t_sec = 0.0_f64;
    let mut raw_sq = 0.0_f64;
    let mut filt_sq = 0.0_f64;
    let mut jit_cnt = 0usize;
    for k in 0..140 {
        if k > 0 {
            t_sec += (1.0 / 60.0) + rng.next_unit_open() * ((1.0 / 15.0) - (1.0 / 60.0));
        }
        let mut noisy = true_lm;
        for pt in &mut noisy {
            pt.0 += (0.8 * rng.next_normal()) as f32;
            pt.1 += (0.8 * rng.next_normal()) as f32;
        }
        if let Some(out) = filter.update(noisy, t_sec, 1, false) {
            if k >= 20 {
                for i in 0..5 {
                    let rx = f64::from(noisy[i].0 - true_lm[i].0);
                    let ry = f64::from(noisy[i].1 - true_lm[i].1);
                    let fx = f64::from(out[i].0 - true_lm[i].0);
                    let fy = f64::from(out[i].1 - true_lm[i].1);
                    raw_sq += rx * rx + ry * ry;
                    filt_sq += fx * fx + fy * fy;
                    jit_cnt += 1;
                }
            }
        }
    }
    let raw_rms = (raw_sq / (jit_cnt.max(1) as f64)).sqrt();
    let filt_rms = (filt_sq / (jit_cnt.max(1) as f64)).sqrt();
    let jitter_reduction_frac = 1.0 - filt_rms / raw_rms.max(1e-12);
    let jitter_ok = jitter_reduction_frac >= 0.50;

    // 2. Fast head turn (1200 px/s) <= 0.04 * IOD clamp + mandatory state write-back + dropout/dt=0.
    filter.reset();
    let dt30 = 1.0 / 30.0;
    let lm0 = make_5pt_landmarks(200.0, 200.0, 80.0);
    for k in 0..10 {
        let _ = filter.update(lm0, k as f64 * dt30, 1, false);
    }
    let lm_jump = make_5pt_landmarks(240.0, 200.0, 80.0);
    let out_jump = filter.update(lm_jump, 10.0 * dt30, 1, false);
    let out_next = filter.update(lm_jump, 11.0 * dt30, 1, false);
    let r_max = 0.04 * 80.0;
    let mut max_turn_lag = f64::INFINITY;
    let mut writeback_monotonic = false;
    if let (Some(oj), Some(on)) = (out_jump, out_next) {
        max_turn_lag = 0.0;
        writeback_monotonic = true;
        for i in 0..5 {
            let d = f64::from(oj[i].0 - lm_jump[i].0).hypot(f64::from(oj[i].1 - lm_jump[i].1));
            max_turn_lag = max_turn_lag.max(d);
            if on[i].0 < oj[i].0 - 1e-5 || on[i].0 > lm_jump[i].0 + 1e-5 {
                writeback_monotonic = false;
            }
        }
    }
    let dt0_hold_ok = filter.update(
        make_5pt_landmarks(260.0, 210.0, 80.0),
        11.0 * dt30,
        1,
        false,
    ) == out_next;
    let lm_drop = make_5pt_landmarks(310.0, 180.0, 80.0);
    let dropout_reset_ok = filter.update(lm_drop, 11.0 * dt30 + 0.50, 1, false) == Some(lm_drop);
    let fast_turn_and_edge_ok =
        max_turn_lag <= r_max + 1e-5 && writeback_monotonic && dt0_hold_ok && dropout_reset_ok;

    // 3. Rapid receding positive scale + 10,000-step Joseph symmetry & strict SPD Cholesky.
    let mut rec = KalmanStrobeTracker::new(kf_cfg)
        .ok_or_else(|| "default KalmanConfig invalid".to_string())?;
    let mut min_receding_scale = f64::INFINITY;
    for k in 0..30 {
        let s = (240.0 * (-0.12 * k as f64).exp()).max(8.5);
        if let Some(p) = rec.update_and_predict(320.0, 240.0, s, k as f64 * dt30, 1, false, 0.050) {
            min_receding_scale = min_receding_scale.min(p.scale_px);
        } else {
            min_receding_scale = 0.0;
        }
    }
    let receding_scale_ok = min_receding_scale.is_finite() && min_receding_scale > 0.0;

    let mut trk_long = KalmanStrobeTracker::new(kf_cfg)
        .ok_or_else(|| "default KalmanConfig invalid".to_string())?;
    let mut rng_l = SplitMix64::new(cli.seed ^ 0x4502);
    let mut t_l = 0.0_f64;
    let mut max_sym_err = 0.0_f64;
    let mut spd_pass_steps = 0usize;
    let long_steps = 10_000usize;
    for step in 0..long_steps {
        if step > 0 {
            t_l += (1.0 / 60.0) + rng_l.next_unit_open() * ((1.0 / 15.0) - (1.0 / 60.0));
        }
        let cx = 320.0 + 45.0 * (0.8 * t_l).sin() + 1.2 * rng_l.next_normal();
        let cy = 240.0 + 25.0 * (0.6 * t_l).cos() + 1.2 * rng_l.next_normal();
        let s = (160.0 * (1.0 + 0.15 * (0.4 * t_l).sin()) * (0.01 * rng_l.next_normal()).exp())
            .max(20.0);
        if trk_long
            .update_and_predict(cx, cy, s, t_l, 1, false, 0.025)
            .is_some()
        {
            let p = trk_long.covariance();
            for i in 0..6 {
                for j in 0..6 {
                    max_sym_err = max_sym_err.max((p[i][j] - p[j][i]).abs());
                }
            }
            if is_strictly_spd_6x6(p) {
                spd_pass_steps += 1;
            }
        }
    }
    let long_horizon_ok = max_sym_err == 0.0 && spd_pass_steps == long_steps;

    // 4. Single 100 px glitch, 2 non-coherent glitches, and fast 400 px/s 2-frame TrackSwapReset.
    let mut trk_g = KalmanStrobeTracker::new(kf_cfg)
        .ok_or_else(|| "default KalmanConfig invalid".to_string())?;
    for k in 0..20 {
        let _ = trk_g.update_and_predict(320.0, 240.0, 160.0, k as f64 * dt30, 1, false, 0.0);
    }
    let single_g = trk_g.update_and_predict(420.0, 240.0, 160.0, 20.0 * dt30, 1, false, 0.0);
    let after_g = trk_g.update_and_predict(320.5, 240.0, 160.0, 21.0 * dt30, 1, false, 0.0);
    let single_glitch_ok = single_g.is_some_and(|p| {
        p.gate_status == KalmanGateStatus::TrackerInnovationSpike && (p.cx - 320.0).abs() < 2.0
    }) && after_g
        .is_some_and(|p| p.gate_status == KalmanGateStatus::Nominal);

    let noncoh_1 = trk_g.update_and_predict(430.0, 240.0, 160.0, 22.0 * dt30, 1, false, 0.0);
    let noncoh_2 = trk_g.update_and_predict(180.0, 360.0, 160.0, 23.0 * dt30, 1, false, 0.0);
    let noncoherent_ok = noncoh_1
        .is_some_and(|p| p.gate_status == KalmanGateStatus::TrackerInnovationSpike)
        && noncoh_2.is_some_and(|p| p.gate_status == KalmanGateStatus::TrackerInnovationSpike);

    let mut trk_sw = KalmanStrobeTracker::new(kf_cfg)
        .ok_or_else(|| "default KalmanConfig invalid".to_string())?;
    for k in 0..20 {
        let _ = trk_sw.update_and_predict(320.0, 240.0, 160.0, k as f64 * dt30, 1, false, 0.0);
    }
    // Fast 400 px/s physical swap: teleport to 420, next frame moves +13.33 px (400 px/s * 1/30 s).
    let sw1 = trk_sw.update_and_predict(420.0, 240.0, 160.0, 20.0 * dt30, 1, false, 0.0);
    let sw2 = trk_sw.update_and_predict(433.33, 240.0, 160.0, 21.0 * dt30, 1, false, 0.0);
    let fast_swap_ok = sw1
        .is_some_and(|p| p.gate_status == KalmanGateStatus::TrackerInnovationSpike)
        && sw2.is_some_and(|p| p.gate_status == KalmanGateStatus::TrackSwapReset);

    let mut trk_drop = trk_sw.clone();
    let drop_res =
        trk_drop.update_and_predict(200.0, 200.0, 140.0, 21.0 * dt30 + 0.50, 1, false, 0.0);
    let kalman_dropout_ok =
        drop_res.is_some_and(|p| p.gate_status == KalmanGateStatus::DropoutReset);

    // 5. Strobe-ahead RMSE (>= 45% drop) & 3-sigma containment (>= 99%) at 16.7 ms (60 fps) and 33.3 ms (30 fps).
    let mut ahead_rows = Vec::new();
    let mut ahead_ok = true;
    for &(label, frame_dt, ahead_sec) in &[
        ("16.7ms_60fps", 1.0 / 60.0_f64, 1.0 / 60.0_f64),
        ("33.3ms_30fps", 1.0 / 30.0_f64, 1.0 / 30.0_f64),
    ] {
        let mut trk_a = KalmanStrobeTracker::new(kf_cfg)
            .ok_or_else(|| "default KalmanConfig invalid".to_string())?;
        let mut rng_a = SplitMix64::new(cli.seed ^ 0x4503 ^ ((ahead_sec * 10000.0) as u64));
        let mut zoh_sq = 0.0_f64;
        let mut pred_sq = 0.0_f64;
        let mut contained = 0usize;
        let mut eval_n = 0usize;
        for k in 0..360 {
            let ts = k as f64 * frame_dt;
            let pos = |time: f64| -> (f64, f64, f64) {
                (
                    320.0 + 160.0 * (1.5 * time).sin(),
                    240.0 + 90.0 * (1.2 * time).cos(),
                    160.0 + 15.0 * (0.7 * time).sin(),
                )
            };
            let (cx_n, cy_n, s_n) = pos(ts);
            let (cx_f, cy_f, _) = pos(ts + ahead_sec);
            let meas_cx = cx_n + 1.5 * rng_a.next_normal();
            let meas_cy = cy_n + 1.5 * rng_a.next_normal();
            let meas_s = s_n * (0.015 * rng_a.next_normal()).exp();
            if let Some(pred) =
                trk_a.update_and_predict(meas_cx, meas_cy, meas_s, ts, 1, false, ahead_sec)
            {
                if k >= 20 {
                    let zx = meas_cx - cx_f;
                    let zy = meas_cy - cy_f;
                    let px = pred.cx - cx_f;
                    let py = pred.cy - cy_f;
                    zoh_sq += zx * zx + zy * zy;
                    pred_sq += px * px + py * py;
                    if px.abs() <= pred.pad_3sigma_x_px && py.abs() <= pred.pad_3sigma_y_px {
                        contained += 1;
                    }
                    eval_n += 1;
                }
            }
        }
        let zoh_rmse = (zoh_sq / (eval_n.max(1) as f64)).sqrt();
        let pred_rmse = (pred_sq / (eval_n.max(1) as f64)).sqrt();
        let drop_frac = 1.0 - pred_rmse / zoh_rmse.max(1e-12);
        let contain_frac = (contained as f64) / (eval_n.max(1) as f64);
        let ok = drop_frac >= 0.45 && contain_frac >= 0.99;
        ahead_ok &= ok;
        ahead_rows.push(json!({
            "horizon": label,
            "zoh_rmse_px": zoh_rmse,
            "kalman_rmse_px": pred_rmse,
            "rmse_reduction_frac": drop_frac,
            "containment_3sigma_frac": contain_frac,
            "pass": ok,
        }));
    }

    let passed = jitter_ok
        && fast_turn_and_edge_ok
        && receding_scale_ok
        && long_horizon_ok
        && single_glitch_ok
        && noncoherent_ok
        && fast_swap_ok
        && kalman_dropout_ok
        && ahead_ok;

    Ok(json!({
        "gate": "4.5_tracking",
        "passed": passed,
        "one_euro": {
            "raw_jitter_rms_px": raw_rms,
            "filtered_jitter_rms_px": filt_rms,
            "jitter_reduction_frac": jitter_reduction_frac,
            "jitter_ok": jitter_ok,
            "fast_turn_max_lag_px": max_turn_lag,
            "iod_clamp_limit_px": r_max,
            "writeback_monotonic_ok": writeback_monotonic,
            "dt0_hold_ok": dt0_hold_ok,
            "dropout_reset_ok": dropout_reset_ok,
        },
        "kalman_strobe": {
            "receding_min_scale_px": min_receding_scale,
            "receding_scale_positive_ok": receding_scale_ok,
            "long_horizon_steps": long_steps,
            "long_horizon_max_symmetry_err": max_sym_err,
            "long_horizon_spd_pass_steps": spd_pass_steps,
            "single_glitch_ok": single_glitch_ok,
            "noncoherent_glitches_ok": noncoherent_ok,
            "fast_400px_2frame_swap_reset_ok": fast_swap_ok,
            "dropout_reset_ok": kalman_dropout_ok,
            "strobe_ahead_horizons": ahead_rows,
            "strobe_ahead_ok": ahead_ok,
        },
    }))
}

// ---------------------------------------------------------------------------
// Gate 4.6: Swap Guards, Change-Point Detection, Hygiene & Latency
// ---------------------------------------------------------------------------

fn synth_ngf_face_pattern(x: usize, y: usize, bbox: &[f32; 4]) -> f32 {
    let bx0 = bbox[0];
    let by0 = bbox[1];
    let bw = (bbox[2] - bx0).max(1.0);
    let bh = (bbox[3] - by0).max(1.0);
    let u = (x as f32 - bx0) / bw;
    let v = (y as f32 - by0) / bh;
    let base = 0.55 - 0.14 * ((u - 0.5).powi(2) + (v - 0.5).powi(2));
    let eyes = 0.25
        * ((-((v - 0.36) / 0.05).powi(2)).exp()
            * ((-((u - 0.33) / 0.08).powi(2)).exp() + (-((u - 0.67) / 0.08).powi(2)).exp()));
    let brow = 0.18 * (-((v - 0.27) / 0.035).powi(2)).exp() * (-((u - 0.50) / 0.28).powi(2)).exp();
    let nose = 0.16 * (-((u - 0.50) / 0.05).powi(2)).exp() * (-((v - 0.54) / 0.14).powi(2)).exp();
    let mouth = 0.22 * (-((v - 0.74) / 0.04).powi(2)).exp() * (-((u - 0.50) / 0.17).powi(2)).exp();
    (base - eyes - brow + nose - mouth).clamp(0.08, 0.85)
}

struct LockInFixtureSpec {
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

fn make_lock_in_fixture(spec: LockInFixtureSpec) -> LinearLockInResult {
    let LockInFixtureSpec {
        w,
        h,
        ambient_l,
        active_delta_l,
        ambient_median,
        active_median,
        eta,
        emva_snr_est,
        strobe_cov_slope,
        emissive_display_anomaly,
        abstain_reason,
    } = spec;
    let len = (w as usize) * (h as usize);
    let lit_ref_linear: Vec<f32> = ambient_l
        .iter()
        .zip(active_delta_l.iter())
        .map(|(&a, &d)| a + d)
        .collect();
    LinearLockInResult {
        width: w,
        height: h,
        lit_ref_linear,
        active_delta_l,
        ambient_l,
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
            active_median,
            ambient_median,
            active_to_ambient_eta: eta,
            noise_sigma_delta_l: 0.01,
            noise_sigma_frame: 0.01,
            emva_snr_est,
            strobe_cov_slope,
            negative_active_frac: 0.0,
            emissive_display_anomaly,
            abstain_reason,
        },
    }
}

fn default_dsm_bocd() -> Option<DsmBocd1D> {
    DsmBocd1D::new(1.0, 0.0, 2.5, 2.5, 2.0, 0.02, 0.50, DSM_BOCD_MAX_RUN_LENGTH)
}

/// Maps a standardized target `z` into the exact raw channel observation value
/// accepted by `SwapChangePointGuard::observe`.
fn channel_obs_from_z(ch: usize, z: f64) -> f64 {
    match ch {
        // Ch0: z = (dev - 0.05) / 0.04, valid dev >= 0.0
        0 => (0.05 + 0.04 * z).max(0.0),
        // Ch1: z = (0.65 - ngf) / 0.10, valid ngf in [0.0, 1.0]
        1 => (0.65 - 0.10 * z).clamp(0.0, 1.0),
        // Ch2: z = (sqrt(d2) - 1.596) / 0.673, valid d2 >= 0.0
        2 => {
            let chi = (1.596 + 0.673 * z).max(0.0);
            chi * chi
        }
        // Ch3: z = (0.80 - slope) / 0.12
        _ => 0.80 - 0.12 * z,
    }
}

/// Returns the 4-frame standardized z sequence driving `(cusum_bit, bocd_bit)`
/// on the final (4th) frame through `SwapChangePointGuard::observe`.
fn channel_z_sequence_4(cusum_on: bool, bocd_on: bool) -> [f64; 4] {
    match (cusum_on, bocd_on) {
        (false, false) => [0.0, 0.0, 0.0, 0.0],
        // z = +2.3 latches baseline_anchor (+2.3 <= 2.5 sigma -> BOCD sees 0),
        // while Huber-CUSUM accumulates 4 * (2.3 - 0.75) = 6.20 >= 4.0.
        (true, false) => [2.3, 2.3, 2.3, 2.3],
        // z = -1.25 strictly inside |z| <= 2.5 and within every channel's physical domain
        // latches baseline_anchor, then steps upward to +2.45 (+3.70 sigma degradation for
        // BOCD on frames 3-4 -> confirmed), while upper CUSUM accumulates only
        // 2 * (2.45 - 0.75) = 3.40 < 4.0 (no CUSUM alarm).
        (false, true) => [-1.25, -1.25, 2.45, 2.45],
        // Baseline 0 on frames 1-2, sustained +8 sigma swap on frames 3-4 -> both alarm.
        (true, true) => [0.0, 0.0, 8.0, 8.0],
    }
}

fn is_twin_pair(a: &str, b: &str) -> bool {
    (a == "P001" && b == "P043") || (a == "P043" && b == "P001")
}

fn eval_oulu_casia_ngf_real(
    datasets_root: &Path,
    models: &mut VisionModels,
    max_sequences: usize,
    max_frames_per_seq: usize,
) -> Result<Value, String> {
    let base = datasets_root.join("oulu_casia_nir");
    let lightings = ["Strong", "Weak", "Dark"];
    let srgb_lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
    let ir_lut = InverseCrfLut::new(
        InverseCrfModel::PowerGamma { gamma: 2.2 },
        CodeRange::Full0To255,
        0.0,
    );

    // Collect matched (lighting, subject, expr, vl_dir, ni_dir) sequences.
    let mut seqs: Vec<(String, String, String, PathBuf, PathBuf)> = Vec::new();
    for lighting in lightings {
        let vl_ldir = base.join("VL").join(lighting);
        let ni_ldir = base.join("NI").join(lighting);
        if !vl_ldir.is_dir() || !ni_ldir.is_dir() {
            continue;
        }
        for subj_dir in list_sorted_dirs(&vl_ldir)? {
            let subj = subj_dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ni_subj = ni_ldir.join(&subj);
            if !ni_subj.is_dir() {
                continue;
            }
            let exprs = list_sorted_dirs(&subj_dir)?;
            if let Some(expr_dir) = exprs.first() {
                let expr = expr_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let ni_expr = ni_subj.join(&expr);
                if ni_expr.is_dir() {
                    seqs.push((lighting.to_string(), subj, expr, expr_dir.clone(), ni_expr));
                }
            }
        }
    }

    // Ensure twins P001 and P043 are included if present so we can isolate & report them explicitly.
    let mut picked: Vec<(String, String, String, PathBuf, PathBuf)> = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for item in &seqs {
        if (item.1 == "P001" || item.1 == "P043") && item.0 == "Strong" {
            let key = format!("{}_{}_{}", item.0, item.1, item.2);
            if seen_keys.insert(key) {
                picked.push(item.clone());
            }
        }
    }
    let rem_cap = max_sequences.saturating_sub(picked.len());
    for idx in evenly_spaced_indices(seqs.len(), rem_cap) {
        let item = &seqs[idx];
        let key = format!("{}_{}_{}", item.0, item.1, item.2);
        if seen_keys.insert(key) {
            picked.push(item.clone());
        }
    }

    struct ReadyFrame {
        subj: String,
        lighting: String,
        rgb_lin: Vec<f32>,
        rgb_w: u32,
        rgb_h: u32,
        rgb_lm: Landmarks5,
        ir_lin: Vec<f32>,
        ir_valid: Vec<u8>,
        ir_w: u32,
        ir_h: u32,
        ir_lm: Landmarks5,
    }

    let mut ready_frames: Vec<ReadyFrame> = Vec::new();
    let mut matched_ngfs = Vec::new();
    let mut matched_edges = Vec::new();
    let mut blank_screen_abstained = 0usize;
    let mut blank_screen_total = 0usize;

    let frames_cap = max_frames_per_seq.max(1);
    for (lighting, subj, _expr, vl_dir, ni_dir) in &picked {
        let vl_files = list_sorted_images(vl_dir, &["jpeg", "jpg"])?;
        let ni_files = list_sorted_images(ni_dir, &["jpeg", "jpg"])?;
        let n_common = vl_files.len().min(ni_files.len());
        if n_common == 0 {
            continue;
        }
        let idxs = evenly_spaced_indices(n_common, frames_cap);
        let vl_paths: Vec<PathBuf> = idxs.iter().map(|&i| vl_files[i].clone()).collect();
        let ni_paths: Vec<PathBuf> = idxs.iter().map(|&i| ni_files[i].clone()).collect();
        let vl_imgs = load_images_chunked(&vl_paths, 32);
        let ni_imgs = load_images_chunked(&ni_paths, 32);

        for (vl_res, ni_res) in vl_imgs.into_iter().zip(ni_imgs.into_iter()) {
            let (Ok(vl), Ok(ni)) = (vl_res, ni_res) else {
                continue;
            };
            let (Some((_, rgb_lm)), Some((_, ir_lm))) =
                (models.detect_top(&vl), models.detect_top(&ni))
            else {
                continue;
            };
            let mut rgb_lin = Vec::with_capacity((vl.width as usize) * (vl.height as usize));
            for px in vl.rgb.chunks_exact(3) {
                let y = 0.2126 * f64::from(srgb_lut.lookup(px[0]))
                    + 0.7152 * f64::from(srgb_lut.lookup(px[1]))
                    + 0.0722 * f64::from(srgb_lut.lookup(px[2]));
                rgb_lin.push(y as f32);
            }
            let mut ir_lin = Vec::with_capacity((ni.width as usize) * (ni.height as usize));
            let mut ir_valid = Vec::with_capacity((ni.width as usize) * (ni.height as usize));
            for px in ni.rgb.chunks_exact(3) {
                let g = px[0];
                ir_lin.push(ir_lut.lookup(g));
                ir_valid.push(u8::from(g < 252));
            }
            let rep = evaluate_cross_spectral_ngf_consistency(
                &rgb_lin, vl.width, vl.height, &rgb_lm, &ir_lin, &ir_valid, ni.width, ni.height,
                &ir_lm,
            );
            if rep.status == NgfConsistencyStatus::Computed {
                if let Some(s) = rep.squared_ngf {
                    matched_ngfs.push(s);
                    matched_edges.push(rep.active_edge_count as f64);
                }
            }
            // Keep the first detected frame per sequence for cross-subject swap & blank-screen tests.
            if ready_frames
                .last()
                .is_none_or(|last| last.subj != *subj || last.lighting != *lighting)
            {
                let blank_ir = vec![0.35_f32; ir_lin.len()];
                let b_rep = evaluate_cross_spectral_ngf_consistency(
                    &rgb_lin, vl.width, vl.height, &rgb_lm, &blank_ir, &ir_valid, ni.width,
                    ni.height, &ir_lm,
                );
                blank_screen_total += 1;
                if b_rep.status == NgfConsistencyStatus::AbstainInsufficientEdges {
                    blank_screen_abstained += 1;
                }
                ready_frames.push(ReadyFrame {
                    subj: subj.clone(),
                    lighting: lighting.clone(),
                    rgb_lin,
                    rgb_w: vl.width,
                    rgb_h: vl.height,
                    rgb_lm,
                    ir_lin,
                    ir_valid,
                    ir_w: ni.width,
                    ir_h: ni.height,
                    ir_lm,
                });
            }
        }
    }

    // Mismatched different-subject swaps (strictly isolating identical twins P001/P043),
    // plus cross-subject texture mismatch & screen-pattern replay.
    let mut mismatched_subj_ngfs = Vec::new();
    let mut twin_ngfs = Vec::new();
    let mut screen_replay_ngfs = Vec::new();

    for (i, a) in ready_frames.iter().enumerate() {
        // Synthetic uncorrelated screen IR pattern evaluated against real RGB frame.
        let mut scr_ir = vec![0.0_f32; a.ir_lin.len()];
        let iw = a.ir_w as usize;
        let ih = a.ir_h as usize;
        for y in 0..ih {
            for x in 0..iw {
                let v = 0.45
                    + 0.25 * ((x as f32) * 0.19 + (y as f32) * 0.23).sin()
                    + 0.20 * ((x as f32) * 0.31 - (y as f32) * 0.13).cos();
                scr_ir[y * iw + x] = v.clamp(0.05, 0.90);
            }
        }
        let s_rep = evaluate_cross_spectral_ngf_consistency(
            &a.rgb_lin,
            a.rgb_w,
            a.rgb_h,
            &a.rgb_lm,
            &scr_ir,
            &a.ir_valid,
            a.ir_w,
            a.ir_h,
            &a.ir_lm,
        );
        if let Some(s) = s_rep.squared_ngf {
            screen_replay_ngfs.push(s);
        }

        let mut paired_diff = 0usize;
        for (j, b) in ready_frames.iter().enumerate() {
            if i == j {
                continue;
            }
            if a.subj == b.subj {
                continue;
            }
            if is_twin_pair(&a.subj, &b.subj) {
                let t_rep = evaluate_cross_spectral_ngf_consistency(
                    &a.rgb_lin,
                    a.rgb_w,
                    a.rgb_h,
                    &a.rgb_lm,
                    &b.ir_lin,
                    &b.ir_valid,
                    b.ir_w,
                    b.ir_h,
                    &b.ir_lm,
                );
                if let Some(s) = t_rep.squared_ngf {
                    twin_ngfs.push(s);
                }
                continue;
            }
            if paired_diff < 3 {
                let m_rep = evaluate_cross_spectral_ngf_consistency(
                    &a.rgb_lin,
                    a.rgb_w,
                    a.rgb_h,
                    &a.rgb_lm,
                    &b.ir_lin,
                    &b.ir_valid,
                    b.ir_w,
                    b.ir_h,
                    &b.ir_lm,
                );
                if let Some(s) = m_rep.squared_ngf {
                    mismatched_subj_ngfs.push(s);
                }
                paired_diff += 1;
            }
        }
    }

    let matched_med = median_f64(&matched_ngfs);
    let mismatched_med = median_f64(&mismatched_subj_ngfs);
    let screen_med = median_f64(&screen_replay_ngfs);
    let auc_matched_vs_subj = roc_auc(&matched_ngfs, &mismatched_subj_ngfs);
    let auc_matched_vs_screen = roc_auc(&matched_ngfs, &screen_replay_ngfs);

    let real_ngf_ok = matched_ngfs.len() >= 20
        && mismatched_subj_ngfs.len() >= 20
        && match (matched_med, mismatched_med) {
            (Some(m), Some(mm)) => m > mm,
            _ => false,
        }
        && auc_matched_vs_subj.is_some_and(|a| a > 0.65)
        && auc_matched_vs_screen.is_some_and(|a| a > 0.90)
        && blank_screen_abstained == blank_screen_total
        && blank_screen_total > 0;

    Ok(json!({
        "sequences_evaluated": picked.len(),
        "matched_frame_pairs_computed": matched_ngfs.len(),
        "matched_median_ngf": json_opt(matched_med),
        "matched_q25_ngf": json_opt(quantile_f64(&matched_ngfs, 0.25)),
        "matched_q75_ngf": json_opt(quantile_f64(&matched_ngfs, 0.75)),
        "matched_median_active_edges": json_opt(median_f64(&matched_edges)),
        "mismatched_different_subject_pairs": mismatched_subj_ngfs.len(),
        "mismatched_subject_median_ngf": json_opt(mismatched_med),
        "auc_matched_vs_mismatched_subject": json_opt(auc_matched_vs_subj),
        "isolated_twins_p001_p043_pairs": twin_ngfs.len(),
        "isolated_twins_p001_p043_median_ngf": json_opt(median_f64(&twin_ngfs)),
        "mismatched_screen_pattern_pairs": screen_replay_ngfs.len(),
        "mismatched_screen_median_ngf": json_opt(screen_med),
        "auc_matched_vs_screen_pattern": json_opt(auc_matched_vs_screen),
        "blank_screen_abstained": blank_screen_abstained,
        "blank_screen_total": blank_screen_total,
        "pairing_caveat": "OULU-CASIA NI and VL sequences are separate camera/session captures (not hardware-simultaneous stereo); identical twins P001/P043 are isolated from different-subject mismatched pairs",
        "pass": real_ngf_ok,
    }))
}

fn run_gate_4_6_swap(cli: &Cli, models: Option<&mut VisionModels>) -> Result<Value, String> {
    // 1. All 6 synthetic emitter-OFF scenarios + Step 1 abstention + Bayer purple.
    let w = 200u32;
    let h = 200u32;
    let wu = w as usize;
    let hu = h as usize;
    let bbox = [60.0_f32, 60.0, 140.0, 140.0];

    let mut rgb_on_ir = vec![0.10_f32; wu * hu];
    for y in 60..140 {
        for x in 60..140 {
            rgb_on_ir[y * wu + x] = synth_ngf_face_pattern(x, y, &bbox);
        }
    }

    // Scenario 1: Front sunbeam vs dark wall (b < 0.15).
    let mut amb_sun = vec![0.04_f32; wu * hu];
    let act_sun = vec![0.02_f32; wu * hu];
    for y in 60..140 {
        for x in 60..140 {
            let u = (x - 60) as f32 / 80.0;
            let v = (y - 60) as f32 / 80.0;
            amb_sun[y * wu + x] = 0.45 + 0.06 * (u - 0.5) - 0.05 * (v - 0.5);
        }
    }
    let rad_sun = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: amb_sun,
        active_delta_l: act_sun,
        ambient_median: 0.45,
        active_median: 0.02,
        eta: 0.044,
        emva_snr_est: 1.6,
        strobe_cov_slope: 0.03,
        emissive_display_anomaly: true,
        abstain_reason: None,
    });
    let s1_ok = evaluate_tightened_emitter_off_guard(&rad_sun, &bbox, None, None).verdict
        == EmitterOffVerdict::AbstainSunlightWashoutLowSnr
        && evaluate_tightened_emitter_off_guard(&rad_sun, &bbox, None, Some(&rgb_on_ir)).verdict
            == EmitterOffVerdict::AbstainSunlightWashoutLowSnr;

    // Scenario 2: Outdoor sunlight washout.
    let rad_out = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: vec![0.62_f32; wu * hu],
        active_delta_l: vec![0.02_f32; wu * hu],
        ambient_median: 0.62,
        active_median: 0.02,
        eta: 0.032,
        emva_snr_est: 1.1,
        strobe_cov_slope: 0.02,
        emissive_display_anomaly: false,
        abstain_reason: Some(PhotometryAbstainReason::SunlightWashoutLowSnr),
    });
    let s2_ok = evaluate_tightened_emitter_off_guard(&rad_out, &bbox, None, None).verdict
        == EmitterOffVerdict::AbstainSunlightWashoutLowSnr;

    // Scenario 3: Dark-room uniform 850 nm display WITHOUT bezel.
    let rad_dark_u = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: vec![0.20_f32; wu * hu],
        active_delta_l: vec![0.005_f32; wu * hu],
        ambient_median: 0.20,
        active_median: 0.005,
        eta: 0.025,
        emva_snr_est: 0.5,
        strobe_cov_slope: 0.01,
        emissive_display_anomaly: false,
        abstain_reason: None,
    });
    let s3_ok = evaluate_tightened_emitter_off_guard(&rad_dark_u, &bbox, None, None).verdict
        == EmitterOffVerdict::DetectedEmissiveDisplay;

    // Scenario 4: Dark-room 850 nm display WITH 1.05x..1.45x outer halo bezel.
    let mut amb_bez = vec![0.02_f32; wu * hu];
    for y in 48..152 {
        for x in 48..152 {
            amb_bez[y * wu + x] = 0.36 + 0.02 * ((x - 48) as f32 / 104.0 - 0.5);
        }
    }
    let rad_bez = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: amb_bez,
        active_delta_l: vec![0.01_f32; wu * hu],
        ambient_median: 0.36,
        active_median: 0.01,
        eta: 0.028,
        emva_snr_est: 1.2,
        strobe_cov_slope: 0.02,
        emissive_display_anomaly: true,
        abstain_reason: None,
    });
    let rep_bez = evaluate_tightened_emitter_off_guard(&rad_bez, &bbox, None, None);
    let s4_ok = rep_bez.verdict == EmitterOffVerdict::DetectedEmissiveDisplay
        && rep_bez.bezel_step_ratio >= 2.2;

    // Scenario 5: Glass-glare 850 nm OLED spoof.
    let mut amb_gl = vec![0.04_f32; wu * hu];
    let mut act_gl = vec![0.02_f32; wu * hu];
    for y in 60..140 {
        for x in 60..140 {
            amb_gl[y * wu + x] = 0.45 * rgb_on_ir[y * wu + x];
            let diag = ((x as f32 - 80.0) * 0.65 + (y as f32 - 90.0) * 0.76) / 14.0;
            act_gl[y * wu + x] = 0.04 + 0.22 * (-(diag * diag)).exp();
        }
    }
    let rad_gl = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: amb_gl,
        active_delta_l: act_gl,
        ambient_median: 0.22,
        active_median: 0.09,
        eta: 0.40,
        emva_snr_est: 6.5,
        strobe_cov_slope: 0.25,
        emissive_display_anomaly: false,
        abstain_reason: None,
    });
    let rep_gl = evaluate_tightened_emitter_off_guard(&rad_gl, &bbox, None, Some(&rgb_on_ir));
    let s5_ok = rep_gl.verdict == EmitterOffVerdict::DetectedGlassReflectionSpoof
        && rep_gl.glass_ngf_delta.is_some_and(|d| d > 0.22);

    // Scenario 6: Normal indoor live face.
    let mut amb_lv = vec![0.05_f32; wu * hu];
    let mut act_lv = vec![0.02_f32; wu * hu];
    for y in 60..140 {
        for x in 60..140 {
            let fp = rgb_on_ir[y * wu + x];
            amb_lv[y * wu + x] = 0.14 * fp;
            act_lv[y * wu + x] = 0.42 * fp;
        }
    }
    let rad_lv = make_lock_in_fixture(LockInFixtureSpec {
        w,
        h,
        ambient_l: amb_lv,
        active_delta_l: act_lv,
        ambient_median: 0.08,
        active_median: 0.22,
        eta: 2.75,
        emva_snr_est: 22.0,
        strobe_cov_slope: 0.88,
        emissive_display_anomaly: false,
        abstain_reason: None,
    });
    let s6_ok = evaluate_tightened_emitter_off_guard(&rad_lv, &bbox, None, Some(&rgb_on_ir))
        .verdict
        == EmitterOffVerdict::LiveConsistent;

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
    let bayer_nir = compute_bayer_purple_excess(&rgb_nir, w, h, &bbox);
    let bayer_gray = compute_bayer_purple_excess(&rgb_gray, w, h, &bbox);
    let bayer_ok = bayer_nir.is_some_and(|v| v > 0.5) && bayer_gray.is_some_and(|v| v.abs() < 1e-6);

    let emitter_off_passed = [s1_ok, s2_ok, s3_ok, s4_ok, s5_ok, s6_ok]
        .iter()
        .filter(|&&b| b)
        .count();
    let emitter_off_ok = emitter_off_passed == 6 && bayer_ok;

    // 2. Synthetic cross-spectral squared NGF polarity-invariance + mismatch + blank checks.
    let ngf_w = 160u32;
    let ngf_h = 160u32;
    let mut lm_rgb: Landmarks5 = [(0.0, 0.0); 5];
    let mut lm_ir: Landmarks5 = [(0.0, 0.0); 5];
    for i in 0..5 {
        lm_rgb[i] = (ARCFACE_REF_112[i].0 + 24.0, ARCFACE_REF_112[i].1 + 24.0);
        lm_ir[i] = (
            ARCFACE_REF_112[i].0 * 0.90 + 30.0,
            ARCFACE_REF_112[i].1 * 0.90 + 28.0,
        );
    }
    let mut rgb_lin_s = vec![0.20_f32; (ngf_w * ngf_h) as usize];
    let mut ir_inv_s = vec![0.20_f32; (ngf_w * ngf_h) as usize];
    let mut ir_mis_s = vec![0.20_f32; (ngf_w * ngf_h) as usize];
    let ir_blank_s = vec![0.35_f32; (ngf_w * ngf_h) as usize];
    let ir_valid_s = vec![1u8; (ngf_w * ngf_h) as usize];
    let can_bbox = [0.0_f32, 0.0, 112.0, 112.0];
    for y in 0..(ngf_h as usize) {
        for x in 0..(ngf_w as usize) {
            let cx_r = (x as f32 - 24.0).clamp(0.0, 111.0) as usize;
            let cy_r = (y as f32 - 24.0).clamp(0.0, 111.0) as usize;
            rgb_lin_s[y * (ngf_w as usize) + x] = synth_ngf_face_pattern(cx_r, cy_r, &can_bbox);
            let cx_i = ((x as f32 - 30.0) / 0.90).clamp(0.0, 111.0);
            let cy_i = ((y as f32 - 28.0) / 0.90).clamp(0.0, 111.0);
            ir_inv_s[y * (ngf_w as usize) + x] =
                1.0 - synth_ngf_face_pattern(cx_i as usize, cy_i as usize, &can_bbox);
            ir_mis_s[y * (ngf_w as usize) + x] = (0.45
                + 0.25 * (cx_i * 0.19 + cy_i * 0.23).sin()
                + 0.20 * (cx_i * 0.31 - cy_i * 0.13).cos())
            .clamp(0.08, 0.85);
        }
    }
    let ngf_inv = evaluate_cross_spectral_ngf_consistency(
        &rgb_lin_s,
        ngf_w,
        ngf_h,
        &lm_rgb,
        &ir_inv_s,
        &ir_valid_s,
        ngf_w,
        ngf_h,
        &lm_ir,
    );
    let ngf_mis = evaluate_cross_spectral_ngf_consistency(
        &rgb_lin_s,
        ngf_w,
        ngf_h,
        &lm_rgb,
        &ir_mis_s,
        &ir_valid_s,
        ngf_w,
        ngf_h,
        &lm_ir,
    );
    let ngf_blk = evaluate_cross_spectral_ngf_consistency(
        &rgb_lin_s,
        ngf_w,
        ngf_h,
        &lm_rgb,
        &ir_blank_s,
        &ir_valid_s,
        ngf_w,
        ngf_h,
        &lm_ir,
    );
    let synth_ngf_ok = ngf_inv.status == NgfConsistencyStatus::Computed
        && ngf_inv.squared_ngf.is_some_and(|s| s >= 0.88)
        && ngf_mis.status == NgfConsistencyStatus::Computed
        && ngf_mis.squared_ngf.is_some_and(|s| s < 0.58)
        && ngf_blk.status == NgfConsistencyStatus::AbstainInsufficientEdges;

    // 3. All 14 change-point scenarios + Page-Hinkley ablation + Ch0 head-turn/swap.
    let run_1d_scenario = |seq: &[f64]| -> (bool, Option<usize>, bool, Option<usize>, bool) {
        let mut bocd = match default_dsm_bocd() {
            Some(b) => b,
            None => return (false, None, false, None, false),
        };
        let mut cusum = match HuberCusum1D::new(3.0, 0.75, 4.0) {
            Some(c) => c,
            None => return (false, None, false, None, false),
        };
        let mut ph = match PageHinkley1D::new(0.5, 4.0) {
            Some(p) => p,
            None => return (false, None, false, None, false),
        };
        let mut bocd_first = None;
        let mut cusum_first = None;
        let mut ph_alarmed = false;
        for (idx, &x) in seq.iter().enumerate() {
            if let Some((_, _, cfm)) = bocd.update(x) {
                if cfm && bocd_first.is_none() {
                    bocd_first = Some(idx);
                }
            }
            if let Some((_, al)) = cusum.update(x) {
                if al && cusum_first.is_none() {
                    cusum_first = Some(idx);
                }
            }
            if let Some((_, al)) = ph.update(x) {
                if al {
                    ph_alarmed = true;
                }
            }
        }
        (
            bocd_first.is_some(),
            bocd_first,
            cusum_first.is_some(),
            cusum_first,
            ph_alarmed,
        )
    };

    let mut cp_scenarios: Vec<(&str, bool, Value)> = Vec::new();
    // No-alarm scenarios (1-5): clean startup, startup +6/+100, mid +6/+100.
    let no_alarm_cases: &[(&str, &[f64], bool)] = &[
        ("clean_5vote_startup", &[0.0, 0.0, 0.0, 0.0, 0.0], false),
        ("startup_plus6_glitch", &[6.0, 0.0, 0.0, 0.0, 0.0], false),
        (
            "startup_plus100_glitch",
            &[100.0, 0.0, 0.0, 0.0, 0.0],
            false,
        ),
        ("mid_plus6_outlier", &[0.0, 0.0, 0.0, 6.0, 0.0, 0.0], true),
        (
            "mid_plus100_outlier",
            &[0.0, 0.0, 0.0, 100.0, 0.0, 0.0],
            true,
        ),
    ];
    for &(name, seq, expect_ph_fp) in no_alarm_cases {
        let (b_al, _, c_al, _, ph_al) = run_1d_scenario(seq);
        let ok = !b_al && !c_al && (!expect_ph_fp || ph_al);
        cp_scenarios.push((
            name,
            ok,
            json!({
                "scenario": name,
                "bocd_alarm": b_al,
                "cusum_alarm": c_al,
                "page_hinkley_alarm": ph_al,
                "pass": ok,
            }),
        ));
    }

    // Scenario 6: Normal 15 deg head turn via session-anchored Ch0.
    let mut head_guard = SwapChangePointGuard::default_calibrated();
    let mut head_turn_fp = false;
    for &(cos_v, yaw) in &[
        (0.99, 0.0),
        (0.94, 4.0),
        (0.90, 8.0),
        (0.86, 12.0),
        (0.83, 15.0),
        (0.83, 15.0),
    ] {
        let dev = pose_compensated_anchor_id_dev(cos_v, yaw, 0.0, 0.0, 0.0113).unwrap_or(1.0);
        let out = head_guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: Some(dev),
            cross_spectral_ngf: Some(0.88),
            tracker_mahalanobis_sq: Some(0.5),
            tracker_swap_reset: false,
            strobe_cov_slope: Some(0.90),
        });
        if out.alert != SwapAlert::Stationary {
            head_turn_fp = true;
        }
    }
    cp_scenarios.push((
        "normal_15deg_head_turn",
        !head_turn_fp,
        json!({ "scenario": "normal_15deg_head_turn", "false_alarm": head_turn_fp, "pass": !head_turn_fp }),
    ));

    // Scenarios 7-12: Sustained +3, +5, +10, +20, +30, +50 sigma swaps (swap starts at index 3 -> confirm <= index 4).
    for &(name, shift) in &[
        ("swap_plus3_sigma", 3.0_f64),
        ("swap_plus5_sigma", 5.0),
        ("swap_plus10_sigma", 10.0),
        ("swap_plus20_sigma", 20.0),
        ("swap_plus30_sigma", 30.0),
        ("swap_plus50_sigma", 50.0),
    ] {
        let seq = [0.0, 0.0, 0.0, shift, shift, shift];
        let (b_al, b_idx, c_al, c_idx, _) = run_1d_scenario(&seq);
        let ok = b_al && b_idx.is_some_and(|i| i <= 4) && c_al && c_idx.is_some_and(|i| i <= 4);
        cp_scenarios.push((
            name,
            ok,
            json!({
                "scenario": name,
                "bocd_first_idx": b_idx,
                "cusum_first_idx": c_idx,
                "pass": ok,
            }),
        ));
    }

    // Scenario 13: Short 5-vote [0, 0, 0, 25, 25] & Ch0 anchored 0.04 -> 0.90 swap.
    let (b13, bi13, c13, ci13, _) = run_1d_scenario(&[0.0, 0.0, 0.0, 25.0, 25.0]);
    let mut ch0_guard = SwapChangePointGuard::default_calibrated();
    for _ in 0..3 {
        let _ = ch0_guard.observe(SwapObservation {
            pose_comp_anchor_id_dev: pose_compensated_anchor_id_dev(0.96, 0.0, 0.0, 0.0, 0.0113),
            cross_spectral_ngf: None,
            tracker_mahalanobis_sq: None,
            tracker_swap_reset: false,
            strobe_cov_slope: None,
        });
    }
    let ch0_dev_swap = pose_compensated_anchor_id_dev(0.10, 0.0, 0.0, 0.0, 0.0113);
    let _ = ch0_guard.observe(SwapObservation {
        pose_comp_anchor_id_dev: ch0_dev_swap,
        cross_spectral_ngf: None,
        tracker_mahalanobis_sq: None,
        tracker_swap_reset: false,
        strobe_cov_slope: None,
    });
    let ch0_f5 = ch0_guard.observe(SwapObservation {
        pose_comp_anchor_id_dev: ch0_dev_swap,
        cross_spectral_ngf: None,
        tracker_mahalanobis_sq: None,
        tracker_swap_reset: false,
        strobe_cov_slope: None,
    });
    let s13_ok = b13
        && bi13 == Some(4)
        && c13
        && ci13 == Some(4)
        && ch0_f5.alert == SwapAlert::ConfirmedSwapResetRequired;
    cp_scenarios.push((
        "short_5vote_and_ch0_anchored_swap",
        s13_ok,
        json!({
            "scenario": "short_5vote_and_ch0_anchored_swap",
            "bocd_5vote_idx": bi13,
            "cusum_5vote_idx": ci13,
            "ch0_f5_alert": ch0_f5.alert.log_tag(),
            "pass": s13_ok,
        }),
    ));

    // Scenario 14: Shifted baselines [+2,+2,+2,+6,+6] and [-2,-2,-2,+2,+2].
    let (bp, bip, _, _, _) = run_1d_scenario(&[2.0, 2.0, 2.0, 6.0, 6.0]);
    let (bn, bin, _, _, _) = run_1d_scenario(&[-2.0, -2.0, -2.0, 2.0, 2.0]);
    let s14_ok = bp && bip == Some(4) && bn && bin == Some(4);
    cp_scenarios.push((
        "shifted_baselines_plus2_and_minus2",
        s14_ok,
        json!({
            "scenario": "shifted_baselines_plus2_and_minus2",
            "plus2_to_plus6_bocd_idx": bip,
            "minus2_to_plus2_bocd_idx": bin,
            "pass": s14_ok,
        }),
    ));

    let cp_passed = cp_scenarios.iter().filter(|x| x.1).count();
    let cp_all_ok = cp_passed == 14;

    // 4. Exhaustive 512-state SwapAlert truth-table audit driven directly through SwapChangePointGuard::observe.
    let mut tt_matches = 0usize;
    let mut tt_stat = 0usize;
    let mut tt_susp = 0usize;
    let mut tt_cfm = 0usize;
    for tracker_reset in [false, true] {
        for cusum_mask in 0u8..16 {
            for bocd_mask in 0u8..16 {
                let mut g = SwapChangePointGuard::default_calibrated();
                let seqs: [[f64; 4]; 4] = [
                    channel_z_sequence_4((cusum_mask & 1) != 0, (bocd_mask & 1) != 0),
                    channel_z_sequence_4((cusum_mask & 2) != 0, (bocd_mask & 2) != 0),
                    channel_z_sequence_4((cusum_mask & 4) != 0, (bocd_mask & 4) != 0),
                    channel_z_sequence_4((cusum_mask & 8) != 0, (bocd_mask & 8) != 0),
                ];
                let mut last_out = None;
                for frame in 0..4 {
                    let out = g.observe(SwapObservation {
                        pose_comp_anchor_id_dev: Some(channel_obs_from_z(0, seqs[0][frame])),
                        cross_spectral_ngf: Some(channel_obs_from_z(1, seqs[1][frame])),
                        tracker_mahalanobis_sq: Some(channel_obs_from_z(2, seqs[2][frame])),
                        tracker_swap_reset: frame == 3 && tracker_reset,
                        strobe_cov_slope: Some(channel_obs_from_z(3, seqs[3][frame])),
                    });
                    last_out = Some(out);
                }
                if let Some(out) = last_out {
                    let any_channels = cusum_mask | bocd_mask | (u8::from(tracker_reset) << 2);
                    let expected =
                        if any_channels.count_ones() >= 2 || (cusum_mask & bocd_mask) != 0 {
                            SwapAlert::ConfirmedSwapResetRequired
                        } else if any_channels != 0 {
                            SwapAlert::SuspectedSingleChannel
                        } else {
                            SwapAlert::Stationary
                        };
                    if out.cusum_alarm_mask == cusum_mask
                        && out.bocd_alarm_mask == bocd_mask
                        && out.alert == expected
                    {
                        tt_matches += 1;
                    }
                    match out.alert {
                        SwapAlert::Stationary => tt_stat += 1,
                        SwapAlert::SuspectedSingleChannel => tt_susp += 1,
                        SwapAlert::ConfirmedSwapResetRequired => tt_cfm += 1,
                        SwapAlert::ChannelAnomaly => {}
                    }
                }
            }
        }
    }
    let truth_table_ok = tt_matches == 512 && tt_stat == 1 && tt_susp == 11 && tt_cfm == 500;

    // 5. NaN/Inf/empty/out-of-range pathology suite across all 7 Phase 4A runtime modules.
    let fg_cfg = RgbForensicsConfig::default();
    let rl_cfg = ShRelightConfig::default();
    let ae_cfg = default_ae_cfg();
    let oe_cfg = OneEuroConfig::default();
    let kf_cfg = KalmanTrackerConfig::default();
    let mut guard_p = SwapChangePointGuard::default_calibrated();
    let mut ae_p =
        LogExposureSmithAe::new(ae_cfg, 0.01, 1.0).ok_or_else(|| "ae_p init failed".to_string())?;
    let mut oe_p = OneEuroLandmarkSet::new(oe_cfg).ok_or_else(|| "oe_p init failed".to_string())?;
    let mut kf_p =
        KalmanStrobeTracker::new(kf_cfg).ok_or_else(|| "kf_p init failed".to_string())?;

    let pathology_checks: [(&str, bool); 16] = [
        (
            "forensics_empty_rgb",
            analyze_rgb_forensics(&[], 128, 128, &[0.0, 0.0, 100.0, 100.0], &fg_cfg).is_none(),
        ),
        (
            "forensics_nan_bbox",
            analyze_rgb_forensics(
                &vec![120u8; 128 * 128 * 3],
                128,
                128,
                &[f32::NAN, 0.0, 100.0, 100.0],
                &fg_cfg,
            )
            .is_none(),
        ),
        (
            "relight_truncated_chip",
            evaluate_and_relight_chip_sh9(
                &vec![120u8; 128 * 128 * 3],
                128,
                128,
                &[0u8; 16],
                &ARCFACE_REF_112,
                &[(64.0, 64.0); MESH_MIN_LM],
                &make_frontal_pose(),
                None,
                None,
                None,
                &rl_cfg,
            )
            .diagnostics
            .status
                == RelightStatus::AbstainInvalidInput,
        ),
        (
            "relight_nan_sigma",
            evaluate_and_relight_chip_sh9(
                &vec![120u8; 128 * 128 * 3],
                128,
                128,
                &vec![120u8; 112 * 112 * 3],
                &ARCFACE_REF_112,
                &[(64.0, 64.0); MESH_MIN_LM],
                &make_frontal_pose(),
                None,
                None,
                Some(f64::NAN),
                &rl_cfg,
            )
            .diagnostics
            .status
                == RelightStatus::AbstainInvalidInput,
        ),
        ("sensor_pwm_nan_bbox", {
            let f = [120u8; 64 * 64];
            let s: [&[u8]; 5] = [&f[..]; 5];
            analyze_pwm_burst_luma(&s, 64, 64, &[f32::NAN, 0.0, 64.0, 64.0], 4).verdict
                == PwmVerdict::AbstainInsufficientBackgroundOrSnr
        }),
        ("sensor_prnu_too_small", {
            let f = [120u8; 64 * 64];
            let s: [&[u8]; 20] = [&f[..]; 20];
            fit_prnu_fingerprint(&s, 64, 64, false).is_none()
        }),
        (
            "sensor_nlf_nan_bbox",
            evaluate_multiscale_nlf_discrepancy(
                &[120u8; 128 * 128],
                128,
                128,
                &[f32::NAN, 0.0, 100.0, 100.0],
            )
            .is_none(),
        ),
        (
            "ae_nan_luma",
            ae_p.step(AeMeasurement {
                roi_linear_median: f64::NAN,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            })
            .status
                == AeStatus::InvalidMeasurement,
        ),
        (
            "ae_out_of_range_sat",
            ae_p.step(AeMeasurement {
                roi_linear_median: 0.25,
                saturated_frac: 1.5,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            })
            .status
                == AeStatus::InvalidMeasurement,
        ),
        (
            "tracking_1euro_nan_coord",
            oe_p.update(
                [
                    (f32::NAN, 10.0),
                    (50.0, 10.0),
                    (30.0, 30.0),
                    (20.0, 50.0),
                    (40.0, 50.0),
                ],
                0.1,
                1,
                false,
            )
            .is_none(),
        ),
        (
            "tracking_kalman_nonpositive_scale",
            kf_p.update_and_predict(100.0, 100.0, 0.0, 0.1, 1, false, 0.02)
                .is_none(),
        ),
        (
            "swap_guards_emitter_nan_bbox",
            evaluate_tightened_emitter_off_guard(&rad_lv, &[f32::NAN, 0.0, 50.0, 50.0], None, None)
                .verdict
                == EmitterOffVerdict::AbstainInsufficientSupport,
        ),
        (
            "swap_guards_ngf_truncated",
            evaluate_cross_spectral_ngf_consistency(
                &[0.5_f32; 16],
                160,
                160,
                &lm_rgb,
                &ir_inv_s,
                &ir_valid_s,
                160,
                160,
                &lm_ir,
            )
            .status
                == NgfConsistencyStatus::AbstainInvalidInput,
        ),
        (
            "changepoint_nan_ch0_beats_swap_reset",
            guard_p
                .observe(SwapObservation {
                    pose_comp_anchor_id_dev: Some(f64::NAN),
                    cross_spectral_ngf: Some(0.80),
                    tracker_mahalanobis_sq: Some(1.0),
                    tracker_swap_reset: true,
                    strobe_cov_slope: Some(0.80),
                })
                .alert
                == SwapAlert::ChannelAnomaly,
        ),
        (
            "changepoint_ngf_gt_1",
            guard_p
                .observe(SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: Some(1.05),
                    tracker_mahalanobis_sq: None,
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                })
                .alert
                == SwapAlert::ChannelAnomaly,
        ),
        (
            "changepoint_neg_mahalanobis",
            guard_p
                .observe(SwapObservation {
                    pose_comp_anchor_id_dev: None,
                    cross_spectral_ngf: None,
                    tracker_mahalanobis_sq: Some(-0.01),
                    tracker_swap_reset: false,
                    strobe_cov_slope: None,
                })
                .alert
                == SwapAlert::ChannelAnomaly,
        ),
    ];
    let pathology_failures = pathology_checks.iter().filter(|&&(_, ok)| !ok).count();

    // 6. ADR-0008 log hygiene audit across EVERY Phase 4 enum variant & extreme values.
    let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
    let mut adr0008_violations = 0usize;
    let mut max_line_bytes = 0usize;
    let mut lines_checked = 0usize;

    let check_text = |text: &str, violations: &mut usize| {
        let lower = text.to_ascii_lowercase();
        if !text.is_ascii() || forbidden.iter().any(|w| lower.contains(w)) {
            *violations += 1;
        }
    };

    for tag in [
        PwmVerdict::DetectedSpoof.log_tag(),
        PwmVerdict::AbstainNoSignal.log_tag(),
        PwmVerdict::AbstainAcLampRejected.log_tag(),
        PwmVerdict::AbstainInsufficientBackgroundOrSnr.log_tag(),
        PrnuCalibrationStatus::Calibrated.log_tag(),
        PrnuCalibrationStatus::AbstainInsufficientFrames.log_tag(),
        PrnuCalibrationStatus::AbstainInsufficientSensorSignal.log_tag(),
        PrnuCalibrationStatus::AbstainHeavyCompression.log_tag(),
        PrnuVerdict::MatchedSensor.log_tag(),
        PrnuVerdict::MismatchVirtualOrForeign.log_tag(),
        PrnuVerdict::AbstainUncalibrated.log_tag(),
        PrnuVerdict::AbstainLowTextureOrHeavyJpeg.log_tag(),
        NgfConsistencyStatus::Computed.log_tag(),
        NgfConsistencyStatus::AbstainInsufficientEdges.log_tag(),
        NgfConsistencyStatus::AbstainInvalidInput.log_tag(),
    ] {
        check_text(tag, &mut adr0008_violations);
    }

    let tiers = [
        None,
        Some(PadVitNoiseTier::Clean),
        Some(PadVitNoiseTier::ElevatedAttenuate),
        Some(PadVitNoiseTier::NoiseDominatedAbstain),
    ];
    let relights = [
        None,
        Some(RelightStatus::BypassedClean),
        Some(RelightStatus::AppliedSoftBlend),
        Some(RelightStatus::AbstainInsufficientSkinSupport),
        Some(RelightStatus::AbstainDegenerateFit),
        Some(RelightStatus::AbstainInvalidInput),
    ];
    let eoffs = [
        None,
        Some(EmitterOffVerdict::LiveConsistent),
        Some(EmitterOffVerdict::DetectedEmissiveDisplay),
        Some(EmitterOffVerdict::DetectedGlassReflectionSpoof),
        Some(EmitterOffVerdict::AbstainSunlightWashoutLowSnr),
        Some(EmitterOffVerdict::AbstainInsufficientSupport),
    ];
    let trks = [
        None,
        Some(KalmanGateStatus::Initialized),
        Some(KalmanGateStatus::DropoutReset),
        Some(KalmanGateStatus::Nominal),
        Some(KalmanGateStatus::SoftInflated),
        Some(KalmanGateStatus::TrackerInnovationSpike),
        Some(KalmanGateStatus::TrackSwapReset),
    ];
    let aes = [
        None,
        Some(AeStatus::SettledDeadband),
        Some(AeStatus::ConvergedQuantized),
        Some(AeStatus::Tracking),
        Some(AeStatus::CensoredSaturationBackoff),
        Some(AeStatus::CensoredDarkBoost),
        Some(AeStatus::ManualExposureIgnored),
        Some(AeStatus::InvalidMeasurement),
    ];
    let swaps = [
        SwapAlert::Stationary,
        SwapAlert::SuspectedSingleChannel,
        SwapAlert::ConfirmedSwapResetRequired,
        SwapAlert::ChannelAnomaly,
    ];

    // Cover every variant in both populated-max and None-sparse configurations.
    let max_n = tiers
        .len()
        .max(relights.len())
        .max(eoffs.len())
        .max(trks.len())
        .max(aes.len())
        .max(swaps.len());
    for i in 0..(max_n * 2) {
        let dense = i < max_n;
        let tel = Phase4ShadowTelemetry {
            bg_available: dense,
            moire_peak_excess_face: dense.then_some(123.45),
            delta_moire_peak_excess: dense.then_some(-45.67),
            delta_spectral_slope: dense.then_some(-1.23),
            chroma_to_luma_ratio: dense.then_some(0.42),
            skin_chroma_eff_rank: dense.then_some(1.78),
            blue_shadow_ratio: dense.then_some(1.12),
            specular_frac_face: dense.then_some(0.05),
            face_sigma_flat: dense.then_some(6.50),
            effective_sensor_sigma: dense.then_some(6.50),
            pad_vit_tier: tiers[i % tiers.len()],
            pad_vit_reliability_w: dense.then_some(0.73),
            relight_status: relights[i % relights.len()],
            sh_lateral_ratio: dense.then_some(0.68),
            relight_beta: dense.then_some(0.55),
            emitter_off_verdict: eoffs[i % eoffs.len()],
            cross_spectral_ngf: dense.then_some(0.86),
            bayer_purple_excess: dense.then_some(0.14),
            tracker_gate: trks[i % trks.len()],
            tracker_mahalanobis_sq: dense.then_some(14.25),
            tracker_speed_px_s: dense.then_some(385.5),
            ae_shadow_status: aes[i % aes.len()],
            swap_alert: swaps[i % swaps.len()],
            swap_max_cusum: if dense { 9.85 } else { 0.0 },
            swap_max_bocd_lag1: if dense { 0.94 } else { 0.0 },
        };
        let line = format_phase4_telemetry_log(&tel);
        lines_checked += 1;
        max_line_bytes = max_line_bytes.max(line.len());
        if !line.starts_with("phase4(shadow): ") || line.len() >= 384 {
            adr0008_violations += 1;
        }
        check_text(&line, &mut adr0008_violations);
    }
    let adr0008_ok = adr0008_violations == 0 && max_line_bytes < 384;

    // 7. End-to-end incremental per-frame CPU shadow microbenchmark (< 4.0 ms budget).
    // Pads bench_scene on the right to 360x240 so bench_bbox = [20, 20, 192, 220] yields
    // exact M_raw == 128 (full N = 128 2D FFT on both face and disjoint background strip) +
    // 82-vertex SH9 relight + emitter-OFF + 64x64 squared NGF + AE + 1-Euro + Kalman +
    // 4-ch SwapChangePointGuard + format_phase4_telemetry_log.
    // Note: private helper `warp_rgb_linear_to_ir_bbox` in `irlume-auth/src/lib.rs` is not
    // part of the public API surface timed here.
    let bench_scene = render_synthetic_sh_scene(
        make_frontal_pose(),
        [0.55, 0.42, 0.34],
        0.30,
        0.60,
        [0.0, 0.0, 1.0],
    )
    .ok_or_else(|| "bench_scene render failed".to_string())?;
    let bench_fg_w = 360u32;
    let bench_fg_h = bench_scene.height;
    let mut bench_fg_rgb = vec![96u8; (bench_fg_w as usize) * (bench_fg_h as usize) * 3];
    let src_row_bytes = (bench_scene.width as usize) * 3;
    let dst_row_bytes = (bench_fg_w as usize) * 3;
    for y in 0..(bench_fg_h as usize) {
        bench_fg_rgb[y * dst_row_bytes..y * dst_row_bytes + src_row_bytes]
            .copy_from_slice(&bench_scene.frame_rgb[y * src_row_bytes..(y + 1) * src_row_bytes]);
    }
    let bench_scene_side = render_synthetic_sh_scene(
        make_frontal_pose(),
        [0.55, 0.42, 0.34],
        0.10,
        0.85,
        [1.0, 0.0, 1.0],
    )
    .ok_or_else(|| "bench_scene_side render failed".to_string())?;
    let bench_bbox = [20.0_f32, 20.0, 192.0, 220.0];
    let bench_ofiq = synthetic_clean_ofiq(0.02, 0.90);
    let mut ae_b = LogExposureSmithAe::new(ae_cfg, 0.010, 1.0)
        .ok_or_else(|| "ae_b init failed".to_string())?;
    let mut oe_b = OneEuroLandmarkSet::new(oe_cfg).ok_or_else(|| "oe_b init failed".to_string())?;
    let mut kf_b =
        KalmanStrobeTracker::new(kf_cfg).ok_or_else(|| "kf_b init failed".to_string())?;
    let mut sw_b = SwapChangePointGuard::default_calibrated();

    let (n_warmup, n_meas) = if cfg!(debug_assertions) {
        (5usize, 25usize)
    } else {
        (50usize, 100usize)
    };
    let mut fg_us = Vec::with_capacity(n_meas);
    let mut rl_bypass_us = Vec::with_capacity(n_meas);
    let mut rl_applied_us = Vec::with_capacity(n_meas);
    let mut sg_us = Vec::with_capacity(n_meas);
    let mut core_log_us = Vec::with_capacity(n_meas);
    let mut total_clean_ms = Vec::with_capacity(n_meas);
    let mut total_relit_ms = Vec::with_capacity(n_meas);
    let mut bench_fft_patch_side = 0usize;

    for iter in 0..(n_warmup + n_meas) {
        let t_all = Instant::now();
        let t0 = Instant::now();
        let fg_rep = black_box(analyze_rgb_forensics(
            black_box(&bench_fg_rgb),
            bench_fg_w,
            bench_fg_h,
            &bench_bbox,
            &fg_cfg,
        ));
        let d_fg = t0.elapsed().as_secs_f64() * 1e6;
        if let Some(ref r) = fg_rep {
            bench_fft_patch_side = r.fft_patch_side;
        }

        let t1 = Instant::now();
        let rl_clean = black_box(evaluate_and_relight_chip_sh9(
            &bench_scene.frame_rgb,
            bench_scene.width,
            bench_scene.height,
            &bench_scene.chip_rgb,
            &bench_scene.landmarks5,
            &bench_scene.mesh_landmarks,
            &bench_scene.pose,
            Some(&bench_ofiq),
            fg_rep.and_then(|r| r.bg_to_face_luma_ratio),
            fg_rep.and_then(|r| r.noise.map(|n| n.face_sigma_flat)),
            &rl_cfg,
        ));
        let d_rl_byp = t1.elapsed().as_secs_f64() * 1e6;

        let t2 = Instant::now();
        let eoff_r = black_box(evaluate_tightened_emitter_off_guard(
            &rad_lv,
            &bbox,
            Some((
                &bench_scene.frame_rgb,
                bench_scene.width,
                bench_scene.height,
                &bench_bbox,
            )),
            Some(&rgb_on_ir),
        ));
        let ngf_r = black_box(evaluate_cross_spectral_ngf_consistency(
            &rgb_lin_s,
            ngf_w,
            ngf_h,
            &lm_rgb,
            &ir_inv_s,
            &ir_valid_s,
            ngf_w,
            ngf_h,
            &lm_ir,
        ));
        let d_sg = t2.elapsed().as_secs_f64() * 1e6;

        let t3 = Instant::now();
        let ts = (iter as f64) * (1.0 / 30.0);
        let _ = black_box(oe_b.update(bench_scene.landmarks5, ts, 1, false));
        let kf_r = black_box(kf_b.update_and_predict(106.0, 120.0, 180.0, ts, 1, false, 0.025));
        let ae_r = black_box(ae_b.step(AeMeasurement {
            roi_linear_median: 0.24,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: kf_r.map(|k| k.speed_px_per_sec),
        }));
        let sw_r = black_box(sw_b.observe(SwapObservation {
            pose_comp_anchor_id_dev: Some(0.03),
            cross_spectral_ngf: ngf_r.squared_ngf,
            tracker_mahalanobis_sq: kf_r.map(|k| k.mahalanobis_sq),
            tracker_swap_reset:
                kf_r.is_some_and(|k| k.gate_status == KalmanGateStatus::TrackSwapReset),
            strobe_cov_slope: Some(0.88),
        }));
        let tel = Phase4ShadowTelemetry {
            bg_available: fg_rep.is_some_and(|r| r.bg_available),
            moire_peak_excess_face: fg_rep.and_then(|r| r.moire_peak_excess_face),
            delta_moire_peak_excess: fg_rep.and_then(|r| r.delta_moire_peak_excess),
            delta_spectral_slope: fg_rep.and_then(|r| r.delta_spectral_slope),
            chroma_to_luma_ratio: fg_rep.and_then(|r| r.chroma_to_luma_ratio),
            skin_chroma_eff_rank: fg_rep.and_then(|r| r.skin_chroma_eff_rank),
            blue_shadow_ratio: fg_rep.and_then(|r| r.blue_shadow_ratio),
            specular_frac_face: fg_rep.map(|r| r.specular_frac_face),
            face_sigma_flat: fg_rep.and_then(|r| r.noise.map(|n| n.face_sigma_flat)),
            effective_sensor_sigma: fg_rep.and_then(|r| r.noise.map(|n| n.effective_sensor_sigma)),
            pad_vit_tier: fg_rep.and_then(|r| r.noise.map(|n| n.pad_vit_tier)),
            pad_vit_reliability_w: fg_rep.and_then(|r| r.noise.map(|n| n.pad_vit_reliability_w)),
            relight_status: Some(rl_clean.diagnostics.status),
            sh_lateral_ratio: Some(rl_clean.diagnostics.sh_lateral_ratio),
            relight_beta: Some(rl_clean.diagnostics.applied_beta),
            emitter_off_verdict: Some(eoff_r.verdict),
            cross_spectral_ngf: ngf_r.squared_ngf,
            bayer_purple_excess: eoff_r.bayer_purple_excess,
            tracker_gate: kf_r.map(|k| k.gate_status),
            tracker_mahalanobis_sq: kf_r.map(|k| k.mahalanobis_sq),
            tracker_speed_px_s: kf_r.map(|k| k.speed_px_per_sec),
            ae_shadow_status: Some(ae_r.status),
            swap_alert: sw_r.alert,
            swap_max_cusum: sw_r.max_cusum_stat,
            swap_max_bocd_lag1: sw_r.max_bocd_lag1_prob,
        };
        let _ = black_box(format_phase4_telemetry_log(&tel));
        let d_core = t3.elapsed().as_secs_f64() * 1e6;
        let d_tot_clean = t_all.elapsed().as_secs_f64() * 1000.0;

        let t4 = Instant::now();
        let _ = black_box(evaluate_and_relight_chip_sh9(
            &bench_scene_side.frame_rgb,
            bench_scene_side.width,
            bench_scene_side.height,
            &bench_scene_side.chip_rgb,
            &bench_scene_side.landmarks5,
            &bench_scene_side.mesh_landmarks,
            &bench_scene_side.pose,
            None,
            None,
            None,
            &rl_cfg,
        ));
        let d_rl_app = t4.elapsed().as_secs_f64() * 1e6;
        let d_tot_relit = d_tot_clean + (d_rl_app - d_rl_byp).max(0.0) / 1000.0;

        if iter >= n_warmup {
            fg_us.push(d_fg);
            rl_bypass_us.push(d_rl_byp);
            rl_applied_us.push(d_rl_app);
            sg_us.push(d_sg);
            core_log_us.push(d_core);
            total_clean_ms.push(d_tot_clean);
            total_relit_ms.push(d_tot_relit);
        }
    }

    let med_total_ms = median_f64(&total_clean_ms).unwrap_or(f64::NAN);
    let p95_total_ms = quantile_f64(&total_clean_ms, 0.95).unwrap_or(f64::NAN);
    let med_relit_ms = median_f64(&total_relit_ms).unwrap_or(f64::NAN);
    let p95_relit_ms = quantile_f64(&total_relit_ms, 0.95).unwrap_or(f64::NAN);
    // Strict < 4.0 ms budget on release builds; in unoptimized debug builds, check finite
    // timing while enforcing the 4.0 ms budget strictly in `--release`.
    let latency_budget_ms = 4.0_f64;
    let latency_release_ok = med_total_ms.is_finite()
        && p95_total_ms.is_finite()
        && med_relit_ms.is_finite()
        && p95_relit_ms.is_finite()
        && med_total_ms < latency_budget_ms
        && p95_total_ms < latency_budget_ms
        && med_relit_ms < latency_budget_ms
        && p95_relit_ms < latency_budget_ms;
    let latency_ok = bench_fft_patch_side == FORENSICS_FFT_N
        && if cfg!(debug_assertions) {
            med_total_ms.is_finite() && p95_total_ms.is_finite() && med_total_ms >= 0.0
        } else {
            latency_release_ok
        };

    // 7b. 1920x1080 textured RGB Stage-B CPU shadow microbenchmark (verifies stride bounds in release).
    let (hd_w, hd_h) = (1920u32, 1080u32);
    let mut hd_rgb = vec![0u8; (hd_w as usize) * (hd_h as usize) * 3];
    for y in 0..(hd_h as usize) {
        let row = y * (hd_w as usize);
        for x in 0..(hd_w as usize) {
            let off = (row + x) * 3;
            let base = 64u8.wrapping_add(((x * 3 + y * 5) & 0x7f) as u8);
            hd_rgb[off] = base;
            hd_rgb[off + 1] = base.wrapping_add(((x ^ y) & 0x1f) as u8);
            hd_rgb[off + 2] = base.saturating_sub(((x + y * 2) & 0x1f) as u8);
        }
    }
    let hd_bbox = [560.0_f32, 140.0, 1360.0, 940.0];
    let (hd_warm, hd_meas) = if cfg!(debug_assertions) {
        (2usize, 5usize)
    } else {
        (10usize, 30usize)
    };
    let mut hd_ms = Vec::with_capacity(hd_meas);
    for iter in 0..(hd_warm + hd_meas) {
        let t_hd = Instant::now();
        let fg_hd = black_box(analyze_rgb_forensics(
            black_box(&hd_rgb),
            hd_w,
            hd_h,
            &hd_bbox,
            &fg_cfg,
        ));
        let _ = black_box(compute_bayer_purple_excess(
            black_box(&hd_rgb),
            hd_w,
            hd_h,
            &hd_bbox,
        ));
        let _ = black_box(evaluate_and_relight_chip_sh9(
            &bench_scene.frame_rgb,
            bench_scene.width,
            bench_scene.height,
            &bench_scene.chip_rgb,
            &bench_scene.landmarks5,
            &bench_scene.mesh_landmarks,
            &bench_scene.pose,
            Some(&bench_ofiq),
            fg_hd.and_then(|r| r.bg_to_face_luma_ratio),
            fg_hd.and_then(|r| r.noise.map(|n| n.face_sigma_flat)),
            &rl_cfg,
        ));
        let _ = black_box(evaluate_tightened_emitter_off_guard(
            &rad_lv,
            &bbox,
            None,
            Some(&rgb_on_ir),
        ));
        let dt_hd = t_hd.elapsed().as_secs_f64() * 1000.0;
        if iter >= hd_warm {
            hd_ms.push(dt_hd);
        }
    }
    let hd_med_ms = median_f64(&hd_ms).unwrap_or(f64::NAN);
    let hd_p95_ms = quantile_f64(&hd_ms, 0.95).unwrap_or(f64::NAN);
    let hd_ok = if cfg!(debug_assertions) {
        hd_med_ms.is_finite() && hd_med_ms >= 0.0
    } else {
        hd_med_ms.is_finite() && hd_med_ms < latency_budget_ms
    };

    // 7c. PR 4B synthetic remediation regression checks.
    let phase4b_narrow_bg_ok = {
        let (wn, hn) = (224u32, 200u32);
        let bn = [48.0_f32, 20.0, 188.0, 180.0];
        let mut rn = vec![120u8; (wn as usize) * (hn as usize) * 3];
        let mut rng_n = SplitMix64::new(0x4B01);
        for px in rn.chunks_exact_mut(3) {
            let v = (120.0 + 4.0 * rng_n.next_normal())
                .round()
                .clamp(0.0, 255.0) as u8;
            px.copy_from_slice(&[v, v, v]);
        }
        analyze_rgb_forensics(&rn, wn, hn, &bn, &fg_cfg).is_some_and(|r| {
            r.bg_available
                && r.fft_patch_side >= irlume_vision::forensics::FORENSICS_FFT_MIN_PATCH
                && r.moire_peak_excess_face.is_some()
                && r.delta_moire_peak_excess.is_none()
                && r.delta_spectral_slope.is_none()
        })
    };
    let phase4b_smooth_wall_ok = {
        let (ws, hs) = (320u32, 240u32);
        let bs = [20.0_f32, 20.0, 180.0, 220.0];
        let mut rs = vec![110u8; (ws as usize) * (hs as usize) * 3];
        let mut rng_s = SplitMix64::new(0x4B02);
        for y in 20..220usize {
            for x in 20..180usize {
                let v = (120.0 + 6.0 * rng_s.next_normal())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                let o = (y * (ws as usize) + x) * 3;
                rs[o..o + 3].copy_from_slice(&[v, v, v]);
            }
        }
        estimate_dim_room_noise(&rs, ws, hs, &bs, &fg_cfg).is_some_and(|e| !e.noise_spray_detected)
    };
    let phase4b_sunlit_halo_ok = {
        let mut rad_sun = rad_lv.clone();
        let rw_s = rad_sun.width as usize;
        let rh_s = rad_sun.height as usize;
        rad_sun.ambient_l = vec![0.35_f32; rw_s * rh_s];
        rad_sun.active_delta_l = vec![0.02_f32; rw_s * rh_s];
        for y in 50..150.min(rh_s) {
            for x in 50..150.min(rw_s) {
                rad_sun.ambient_l[y * rw_s + x] = 0.36;
            }
        }
        for y in 46..154.min(rh_s) {
            if 47 < rw_s {
                rad_sun.ambient_l[y * rw_s + 47] = 0.90;
            }
            if 153 < rw_s {
                rad_sun.ambient_l[y * rw_s + 153] = 0.90;
            }
        }
        rad_sun.quality.ambient_median = 0.36;
        rad_sun.quality.active_median = 0.02;
        rad_sun.quality.active_to_ambient_eta = 0.055;
        rad_sun.quality.emva_snr_est = 1.4;
        rad_sun.quality.strobe_cov_slope = 0.05;
        rad_sun.quality.emissive_display_anomaly = false;
        rad_sun.quality.abstain_reason = None;
        let rep = evaluate_tightened_emitter_off_guard(&rad_sun, &bbox, None, None);
        rep.bezel_step_ratio >= 2.2
            && rep.verdict == EmitterOffVerdict::AbstainSunlightWashoutLowSnr
    };
    let phase4b_pose_cap_ok = match (
        pose_compensated_anchor_id_dev(0.5, 25.0, 0.0, 0.0, 0.01),
        pose_compensated_anchor_id_dev(0.5, 80.0, 0.0, 0.0, 0.01),
    ) {
        (Some(d25), Some(d80)) => (d25 - 0.25).abs() < 1e-12 && (d80 - d25).abs() < 1e-12,
        _ => false,
    };
    let phase4b_neg_dt_ok = {
        let mut oe_t =
            OneEuroLandmarkSet::new(oe_cfg).ok_or_else(|| "oe_t init failed".to_string())?;
        let mut kf_t =
            KalmanStrobeTracker::new(kf_cfg).ok_or_else(|| "kf_t init failed".to_string())?;
        let oe_ok = oe_t
            .update(bench_scene.landmarks5, 0.10, 1, false)
            .is_some()
            && oe_t
                .update(bench_scene.landmarks5, 0.05, 1, false)
                .is_none();
        let mut warm_ok = true;
        for k in 0..20 {
            warm_ok &= kf_t
                .update_and_predict(320.0, 240.0, 160.0, (k as f64) / 30.0, 1, false, 0.0)
                .is_some();
        }
        let neg_ok = kf_t
            .update_and_predict(320.0, 240.0, 160.0, 0.10, 1, false, 0.0)
            .is_none();
        oe_ok && warm_ok && neg_ok
    };
    let phase4b_pred_scale_ok = {
        let mut kf_a =
            KalmanStrobeTracker::new(kf_cfg).ok_or_else(|| "kf_a init failed".to_string())?;
        for k in 0..20 {
            let _ = kf_a.update_and_predict(320.0, 240.0, 160.0, (k as f64) / 30.0, 1, false, 0.0);
        }
        let mut kf_b = kf_a.clone();
        let scale_only = kf_a.update_and_predict(320.0, 240.0, 480.0, 20.0 / 30.0, 1, false, 0.0);
        let with_dx = kf_b.update_and_predict(342.0, 240.0, 480.0, 20.0 / 30.0, 1, false, 0.0);
        let d2_pos_ok = match (scale_only, with_dx) {
            (Some(s), Some(w)) => {
                w.gate_status == KalmanGateStatus::TrackerInnovationSpike
                    && (w.mahalanobis_sq - s.mahalanobis_sq) > 20.0
            }
            _ => false,
        };
        let incoh_ok = kf_b
            .update_and_predict(422.0, 240.0, 480.0, 21.0 / 30.0, 1, false, 0.0)
            .is_some_and(|p| p.gate_status == KalmanGateStatus::TrackerInnovationSpike);
        d2_pos_ok && incoh_ok
    };
    let phase4b_neg_dt_and_pred_scale_ok = phase4b_neg_dt_ok && phase4b_pred_scale_ok;
    let phase4b_prnu_align_ok = {
        let build_frames = |w: usize, h: usize, seed: u64| -> Vec<Vec<u8>> {
            let mut rng_k = SplitMix64::new(seed);
            let prnu: Vec<f64> = (0..(w * h)).map(|_| 0.03 * rng_k.next_normal()).collect();
            let mut rng_s = SplitMix64::new(seed ^ 0x55aa_1234);
            (0..PRNU_MIN_ENROLL_FRAMES)
                .map(|f| {
                    let phase = (f as f64) * 0.37;
                    let mut img = vec![0u8; w * h];
                    for y in 0..h {
                        for x in 0..w {
                            let idx = y * w + x;
                            let base = 115.0
                                + 25.0 * ((x as f64 * 0.04 + phase).sin())
                                + 20.0 * ((y as f64 * 0.05 - phase).cos())
                                + 1.5 * rng_s.next_normal();
                            img[idx] = (base * (1.0 + prnu[idx])).round().clamp(16.0, 240.0) as u8;
                        }
                    }
                    img
                })
                .collect()
        };
        let extract_sub = |frames: &[Vec<u8>], w: usize, x0: usize, y0: usize| -> Vec<Vec<u8>> {
            frames
                .iter()
                .map(|src| {
                    let mut out = vec![0u8; 256 * 256];
                    for y in 0..256 {
                        let s0 = (y0 + y) * w + x0;
                        out[y * 256..(y + 1) * 256].copy_from_slice(&src[s0..s0 + 256]);
                    }
                    out
                })
                .collect()
        };
        let f290 = build_frames(290, 290, 0x4b01_0290);
        let sub290 = extract_sub(&f290, 290, 16, 16);
        let s290: Vec<&[u8]> = f290.iter().map(Vec::as_slice).collect();
        let ss290: Vec<&[u8]> = sub290.iter().map(Vec::as_slice).collect();
        let fp290 = fit_prnu_fingerprint(&s290, 290, 290, true);
        let fp290_sub = fit_prnu_fingerprint(&ss290, 256, 256, true);
        let ok290 = match (fp290, fp290_sub) {
            (Some(a), Some(b)) => {
                a.status == PrnuCalibrationStatus::Calibrated
                    && a.crop_side == 256
                    && a.k_hat == b.k_hat
            }
            _ => false,
        };
        let f272 = build_frames(272, 264, 0x4b01_0272);
        let sub272 = extract_sub(&f272, 272, 8, 0);
        let s272: Vec<&[u8]> = f272.iter().map(Vec::as_slice).collect();
        let ss272: Vec<&[u8]> = sub272.iter().map(Vec::as_slice).collect();
        let fp272 = fit_prnu_fingerprint(&s272, 272, 264, true);
        let fp272_sub = fit_prnu_fingerprint(&ss272, 256, 256, true);
        let ok272 = match (fp272, fp272_sub) {
            (Some(a), Some(b)) => {
                a.status == PrnuCalibrationStatus::Calibrated
                    && a.crop_side == 256
                    && a.k_hat == b.k_hat
            }
            _ => false,
        };
        ok290 && ok272
    };
    let phase4b_regressions_ok = phase4b_narrow_bg_ok
        && phase4b_smooth_wall_ok
        && phase4b_sunlit_halo_ok
        && phase4b_pose_cap_ok
        && phase4b_neg_dt_and_pred_scale_ok
        && phase4b_prnu_align_ok;

    // 8. Fail-closed repo invariants check (NEVER fail open if any file is unreadable!).
    let auth_lib_path = cli.repo_root.join("crates/irlume-auth/src/lib.rs");
    let core_toml_path = cli.repo_root.join("crates/irlume-core/Cargo.toml");
    let ofiq_count = fs::read_to_string(&auth_lib_path).ok().map(|src| {
        let prod = src.split("\nmod tests {").next().unwrap_or(&src);
        prod.matches("self.rgb_ofiq_eligible(&assessment)").count()
    });
    let core_has_subtle = fs::read_to_string(&core_toml_path)
        .ok()
        .map(|s| s.contains("subtle"));

    let mut vit_clear_count: Option<usize> = Some(0);
    for (rel, test_split) in [
        ("crates/irlume-auth/src/lib.rs", Some("\nmod tests {")),
        (
            "crates/irlume-auth/src/managed_pad.rs",
            Some("\n#[cfg(test)]\nmod "),
        ),
        ("crates/irlume-auth/src/grouped_auth.rs", None),
        (
            "crates/irlume-auth/src/split_runtime.rs",
            Some("\nmod tests {"),
        ),
        ("crates/irlume-auth/src/request_preparation.rs", None),
    ] {
        match fs::read_to_string(cli.repo_root.join(rel)) {
            Ok(src) => {
                let prod = match test_split {
                    Some(pat) => src.split(pat).next().unwrap_or(&src),
                    None => src.as_str(),
                };
                if let Some(ref mut c) = vit_clear_count {
                    *c += prod.matches("vit_scores.clear()").count();
                }
            }
            Err(_) => {
                vit_clear_count = None;
                break;
            }
        }
    }

    let telemetry_non_serde = fs::read_to_string(&auth_lib_path).ok().map(|src| {
        if let Some(pos) = src.find("pub struct Phase4ShadowTelemetry") {
            let prefix = &src[pos.saturating_sub(240)..pos];
            !prefix.contains("Serialize") && !prefix.contains("Deserialize")
        } else {
            false
        }
    });

    let mut phase4_unsafe_count: Option<usize> = Some(0);
    for rel in [
        "crates/irlume-core/src/ae_control.rs",
        "crates/irlume-core/src/tracking.rs",
        "crates/irlume-core/src/changepoint.rs",
        "crates/irlume-vision/src/forensics.rs",
        "crates/irlume-vision/src/relight.rs",
        "crates/irlume-vision/src/sensor_forensics.rs",
        "crates/irlume-vision/src/swap_guards.rs",
    ] {
        match fs::read_to_string(cli.repo_root.join(rel)) {
            Ok(src) => {
                if let Some(ref mut c) = phase4_unsafe_count {
                    *c += count_unsafe_code_keywords(&src);
                }
            }
            Err(_) => {
                phase4_unsafe_count = None;
                break;
            }
        }
    }

    let repo_invariants_ok = ofiq_count == Some(3)
        && vit_clear_count == Some(1)
        && core_has_subtle == Some(false)
        && telemetry_non_serde == Some(true)
        && phase4_unsafe_count == Some(0);

    // 9. Real OULU-CASIA NIR RGB-NIR squared NGF when `!cli.synthetic`.
    let mut real_section = Value::Null;
    let mut real_ok = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 4.6".to_string())?;
        let oulu_ngf = eval_oulu_casia_ngf_real(
            &cli.datasets,
            m,
            cli.max_sequences,
            resolve_effective_caps(cli).oulu_casia_frames_per_seq,
        )?;
        real_ok = oulu_ngf["pass"].as_bool().unwrap_or(false);
        real_section = json!({
            "oulu_casia_nir_ngf": oulu_ngf,
            "pass": real_ok,
        });
    }

    let passed = emitter_off_ok
        && synth_ngf_ok
        && cp_all_ok
        && truth_table_ok
        && pathology_failures == 0
        && adr0008_ok
        && latency_ok
        && hd_ok
        && phase4b_regressions_ok
        && repo_invariants_ok
        && real_ok;

    Ok(json!({
        "gate": "4.6_swap",
        "passed": passed,
        "emitter_off_guard": {
            "scenarios_passed": emitter_off_passed,
            "scenarios_total": 6,
            "bezel_step_ratio": rep_bez.bezel_step_ratio,
            "glass_ngf_delta": json_opt(rep_gl.glass_ngf_delta),
            "bayer_purple_nir": json_opt(bayer_nir),
            "bayer_purple_gray": json_opt(bayer_gray),
            "bayer_ok": bayer_ok,
            "pass": emitter_off_ok,
        },
        "synthetic_cross_spectral_ngf": {
            "polarity_inverted_ngf": json_opt(ngf_inv.squared_ngf),
            "polarity_inverted_edges": ngf_inv.active_edge_count,
            "mismatched_screen_ngf": json_opt(ngf_mis.squared_ngf),
            "blank_screen_status": ngf_blk.status.log_tag(),
            "pass": synth_ngf_ok,
        },
        "changepoint_14_scenarios": {
            "passed_count": cp_passed,
            "total_count": 14,
            "cases": cp_scenarios.into_iter().map(|x| x.2).collect::<Vec<_>>(),
            "pass": cp_all_ok,
        },
        "swap_alert_512_truth_table": {
            "exact_matches": tt_matches,
            "total_states": 512,
            "stationary_count": tt_stat,
            "suspected_count": tt_susp,
            "confirmed_count": tt_cfm,
            "pass": truth_table_ok,
        },
        "pathology_suite": {
            "total": pathology_checks.len(),
            "failures": pathology_failures,
            "cases": pathology_checks
                .iter()
                .map(|&(name, ok)| json!({ "case": name, "failed_closed": ok }))
                .collect::<Vec<_>>(),
            "pass": pathology_failures == 0,
        },
        "adr_0008_log_hygiene": {
            "lines_checked": lines_checked,
            "max_line_bytes": max_line_bytes,
            "byte_limit": 384,
            "violations": adr0008_violations,
            "passed": adr0008_ok,
        },
        "incremental_cpu_latency_ms": {
            "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "measured_iters": total_clean_ms.len(),
            "forensics_fft_patch_side": bench_fft_patch_side,
            "swap_guards_includes_private_warp": false,
            "forensics_128_median_us": json_opt(median_f64(&fg_us)),
            "relight_bypass_median_us": json_opt(median_f64(&rl_bypass_us)),
            "relight_applied_median_us": json_opt(median_f64(&rl_applied_us)),
            "swap_guards_median_us": json_opt(median_f64(&sg_us)),
            "core_ae_track_cp_log_median_us": json_opt(median_f64(&core_log_us)),
            "total_median_ms": med_total_ms,
            "total_p95_ms": p95_total_ms,
            "total_with_relight_median_ms": med_relit_ms,
            "total_with_relight_p95_ms": p95_relit_ms,
            "budget_ms": latency_budget_ms,
            "strict_4ms_pass": latency_release_ok,
            "pass": latency_ok,
        },
        "hd_1080p_stage_b_latency_ms": {
            "total_median_ms": hd_med_ms,
            "total_p95_ms": hd_p95_ms,
            "budget_ms": latency_budget_ms,
            "pass": hd_ok,
        },
        "phase4b_regressions": {
            "narrow_bg_face_fft_ok": phase4b_narrow_bg_ok,
            "smooth_wall_no_spray_ok": phase4b_smooth_wall_ok,
            "sunlit_halo_washout_ok": phase4b_sunlit_halo_ok,
            "pose_cap_25deg_ok": phase4b_pose_cap_ok,
            "neg_dt_ok": phase4b_neg_dt_ok,
            "pred_scale_ok": phase4b_pred_scale_ok,
            "neg_dt_and_pred_scale_ok": phase4b_neg_dt_and_pred_scale_ok,
            "prnu_mcu_align_ok": phase4b_prnu_align_ok,
            "pass": phase4b_regressions_ok,
        },
        "repo_invariants": {
            "rgb_ofiq_eligible_prod_calls": ofiq_count,
            "vit_scores_clear_prod_calls": vit_clear_count,
            "irlume_core_cargo_has_subtle": core_has_subtle,
            "phase4_telemetry_non_serde": telemetry_non_serde,
            "phase4_modules_unsafe_count": phase4_unsafe_count,
            "pass": repo_invariants_ok,
        },
        "real_datasets": real_section,
    }))
}

// ---------------------------------------------------------------------------
// CLI & Main
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EffectiveCaps {
    wflw_per_bucket: usize,
    pair_dataset_ids: usize,
    agedb_pairs: usize,
    lfw_1155_frames: usize,
    oulu_casia_frames_per_seq: usize,
}

fn resolve_effective_caps(cli: &Cli) -> EffectiveCaps {
    if cli.full {
        EffectiveCaps {
            wflw_per_bucket: usize::MAX,
            pair_dataset_ids: usize::MAX,
            agedb_pairs: usize::MAX,
            lfw_1155_frames: usize::MAX,
            oulu_casia_frames_per_seq: usize::MAX,
        }
    } else {
        EffectiveCaps {
            wflw_per_bucket: (cli.max_samples / 2).max(1),
            pair_dataset_ids: (cli.max_samples / 4).max(1),
            agedb_pairs: (cli.max_samples / 4).max(1),
            lfw_1155_frames: (cli.max_samples / 10).max(1),
            oulu_casia_frames_per_seq: cli.max_frames_per_seq.max(1),
        }
    }
}

/// Counts standalone Rust `unsafe` keyword tokens outside comments (`//`, `/* */`)
/// and double-quoted string literals so `unsafe {`, `unsafe fn`, `unsafe impl`,
/// `unsafe trait`, `unsafe extern`, and multiline `unsafe\n{` are all caught.
fn count_unsafe_code_keywords(src: &str) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;
    let mut count = 0usize;

    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < n && b == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < n {
                i += 2;
            } else {
                if b == b'"' {
                    in_string = false;
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if i + 6 <= n && &bytes[i..i + 6] == b"unsafe" {
            let prev_ok = i == 0 || !is_ident(bytes[i - 1]);
            let next_ok = i + 6 == n || !is_ident(bytes[i + 6]);
            if prev_ok && next_ok {
                count += 1;
                i += 6;
                continue;
            }
        }
        i += 1;
    }
    count
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateSelection {
    All,
    Forensics,
    Relight,
    Sensor,
    Ae,
    Tracking,
    Swap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cli {
    gate: GateSelection,
    synthetic: bool,
    datasets: PathBuf,
    recog_datasets: PathBuf,
    models: PathBuf,
    repo_root: PathBuf,
    max_per_group: usize,
    max_samples: usize,
    max_sequences: usize,
    max_frames_per_seq: usize,
    full: bool,
    json_out: Option<PathBuf>,
    seed: u64,
}

fn print_usage() {
    println!(
        "Usage: phase4_ablation [--synthetic] [--gate all|forensics|relight|sensor|ae|tracking|swap]\n\
         \t[--datasets DIR] [--recog-datasets DIR] [--models DIR] [--repo-root DIR]\n\
         \t[--max-per-group N] [--max-samples N] [--max-sequences N] [--max-frames-per-seq N] [--full]\n\
         \t[--json PATH] [--seed U64]"
    );
}

fn parse_args_from<I, S>(iter: I) -> Result<Option<Cli>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = iter.into_iter();
    let mut gate = GateSelection::All;
    let mut synthetic = false;
    let mut datasets = std::env::var_os("IRLUME_DATASETS_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("datasets"), PathBuf::from);
    let mut recog_datasets = PathBuf::from("datasets-recog");
    let mut models = PathBuf::from("/usr/share/irlume/models");
    let mut repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let mut max_per_group = DEFAULT_MAX_PER_GROUP;
    let mut max_samples = DEFAULT_MAX_SAMPLES;
    let mut max_sequences = DEFAULT_MAX_SEQUENCES;
    let mut max_frames_per_seq = DEFAULT_MAX_FRAMES_PER_SEQ;
    let mut full = false;
    let mut json_out = None;
    let mut seed = DEFAULT_SEED;

    while let Some(arg) = args.next() {
        match arg.as_ref() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--synthetic" => {
                synthetic = true;
            }
            "--full" => {
                full = true;
            }
            "--gate" => {
                let v = args.next().ok_or("--gate requires a value")?;
                gate = match v.as_ref() {
                    "all" => GateSelection::All,
                    "forensics" => GateSelection::Forensics,
                    "relight" => GateSelection::Relight,
                    "sensor" => GateSelection::Sensor,
                    "ae" => GateSelection::Ae,
                    "tracking" => GateSelection::Tracking,
                    "swap" => GateSelection::Swap,
                    other => return Err(format!("unknown --gate '{other}'")),
                };
            }
            "--datasets" => {
                let v = args.next().ok_or("--datasets requires a path")?;
                datasets = PathBuf::from(v.as_ref());
            }
            "--recog-datasets" => {
                let v = args.next().ok_or("--recog-datasets requires a path")?;
                recog_datasets = PathBuf::from(v.as_ref());
            }
            "--models" => {
                let v = args.next().ok_or("--models requires a path")?;
                models = PathBuf::from(v.as_ref());
            }
            "--repo-root" => {
                let v = args.next().ok_or("--repo-root requires a path")?;
                repo_root = PathBuf::from(v.as_ref());
            }
            "--max-per-group" => {
                let raw = args.next().ok_or("--max-per-group requires an integer")?;
                max_per_group = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-per-group '{}': {e}", raw.as_ref()))?;
            }
            "--max-samples" => {
                let raw = args.next().ok_or("--max-samples requires an integer")?;
                max_samples = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-samples '{}': {e}", raw.as_ref()))?;
            }
            "--max-sequences" => {
                let raw = args.next().ok_or("--max-sequences requires an integer")?;
                max_sequences = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-sequences '{}': {e}", raw.as_ref()))?;
            }
            "--max-frames-per-seq" => {
                let raw = args
                    .next()
                    .ok_or("--max-frames-per-seq requires an integer")?;
                max_frames_per_seq = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-frames-per-seq '{}': {e}", raw.as_ref()))?;
            }
            "--json" => {
                let v = args.next().ok_or("--json requires a path")?;
                json_out = Some(PathBuf::from(v.as_ref()));
            }
            "--seed" => {
                let raw = args.next().ok_or("--seed requires an integer")?;
                seed = raw
                    .as_ref()
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --seed '{}': {e}", raw.as_ref()))?;
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    if full {
        max_per_group = usize::MAX;
        max_samples = usize::MAX;
        max_sequences = usize::MAX;
        max_frames_per_seq = usize::MAX;
    }

    Ok(Some(Cli {
        gate,
        synthetic,
        datasets,
        recog_datasets,
        models,
        repo_root,
        max_per_group,
        max_samples,
        max_sequences,
        max_frames_per_seq,
        full,
        json_out,
        seed,
    }))
}

fn run_pipeline(cli: &Cli) -> Result<Value, String> {
    let need_models = !cli.synthetic
        && matches!(
            cli.gate,
            GateSelection::All
                | GateSelection::Forensics
                | GateSelection::Relight
                | GateSelection::Swap
        );
    let mut models = if need_models {
        Some(VisionModels::load(&cli.models)?)
    } else {
        None
    };
    let mut cache = RealDatasetCache::empty();
    let mut gates = Map::new();
    let mut all_pass = true;

    if matches!(cli.gate, GateSelection::All | GateSelection::Forensics) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.1 (forensics)...");
        }
        let g = run_gate_4_1_forensics(cli, models.as_mut(), &mut cache)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.1 (forensics): {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_1_forensics".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Relight) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.2 (relight)...");
        }
        let g = run_gate_4_2_relight(cli, models.as_mut(), &mut cache)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.2 (relight):   {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_2_relight".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Sensor) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.3 (sensor)...");
        }
        let g = run_gate_4_3_sensor(cli)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.3 (sensor):    {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_3_sensor".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Ae) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.4 (ae)...");
        }
        let g = run_gate_4_4_ae(cli)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.4 (ae):        {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_4_ae".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Tracking) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.5 (tracking)...");
        }
        let g = run_gate_4_5_tracking(cli)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.5 (tracking):  {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_5_tracking".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Swap) {
        if !cli.synthetic {
            eprintln!("[phase4_ablation] starting Gate 4.6 (swap)...");
        }
        let g = run_gate_4_6_swap(cli, models.as_mut())?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 4.6 (swap):      {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_4_6_swap".to_string(), g);
    }

    Ok(json!({
        "seed": format!("0x{:016x}", cli.seed),
        "synthetic": cli.synthetic,
        "datasets_root": cli.datasets.to_string_lossy(),
        "recog_datasets_root": cli.recog_datasets.to_string_lossy(),
        "models_root": cli.models.to_string_lossy(),
        "sampling_caps": {
            "max_per_group": if cli.full { json!("full") } else { json!(cli.max_per_group) },
            "max_samples": if cli.full { json!("full") } else { json!(cli.max_samples) },
            "max_sequences": if cli.full { json!("full") } else { json!(cli.max_sequences) },
            "max_frames_per_seq": if cli.full { json!("full") } else { json!(cli.max_frames_per_seq) },
            "full": cli.full,
        },
        "all_pass": all_pass,
        "gates": Value::Object(gates),
    }))
}

fn main() -> ExitCode {
    let cli = match parse_args_from(std::env::args().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let report = match run_pipeline(&cli) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(ref out_path) = cli.json_out {
        let serialized = match serde_json::to_string_pretty(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: JSON serialize failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut f = match fs::File::create(out_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: create {}: {e}", out_path.display());
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = f.write_all(serialized.as_bytes()) {
            eprintln!("error: write {}: {e}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!("wrote JSON report to {}", out_path.display());
    } else if let Ok(s) = serde_json::to_string_pretty(&report) {
        println!("{s}");
    }

    if report
        .get("all_pass")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_all_numbers_finite(val: &Value, path: &str) {
        match val {
            Value::Number(n) => {
                let f = n.as_f64();
                assert!(
                    f.is_some_and(f64::is_finite),
                    "non-finite number at {path}: {n}"
                );
            }
            Value::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    assert_all_numbers_finite(item, &format!("{path}[{i}]"));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    assert_all_numbers_finite(v, &format!("{path}.{k}"));
                }
            }
            _ => {}
        }
    }

    #[test]
    fn cli_arg_parser_respects_deterministic_caps_and_full_override() {
        let def = parse_args_from(Vec::<&str>::new())
            .expect("default args")
            .expect("not help");
        assert_eq!(def.gate, GateSelection::All);
        assert!(!def.synthetic);
        assert!(!def.full);
        let expected_datasets = std::env::var_os("IRLUME_DATASETS_DIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("datasets"), PathBuf::from);
        assert_eq!(def.datasets, expected_datasets);
        assert_eq!(def.recog_datasets, PathBuf::from("datasets-recog"));
        assert_eq!(def.models, PathBuf::from("/usr/share/irlume/models"));
        assert_eq!(def.max_per_group, 200);
        assert_eq!(def.max_samples, 400);
        assert_eq!(def.max_sequences, 40);
        assert_eq!(def.max_frames_per_seq, 30);
        assert!(def.json_out.is_none());

        let custom = parse_args_from([
            "--synthetic",
            "--gate",
            "relight",
            "--datasets",
            "/tmp/ds",
            "--recog-datasets",
            "/tmp/recog",
            "--models",
            "/tmp/models",
            "--max-per-group",
            "50",
            "--max-samples",
            "120",
            "--max-sequences",
            "12",
            "--max-frames-per-seq",
            "15",
            "--json",
            "/tmp/out.json",
            "--seed",
            "42",
        ])
        .expect("custom args")
        .expect("not help");
        assert!(custom.synthetic);
        assert_eq!(custom.gate, GateSelection::Relight);
        assert_eq!(custom.datasets, PathBuf::from("/tmp/ds"));
        assert_eq!(custom.recog_datasets, PathBuf::from("/tmp/recog"));
        assert_eq!(custom.models, PathBuf::from("/tmp/models"));
        assert_eq!(custom.max_per_group, 50);
        assert_eq!(custom.max_samples, 120);
        assert_eq!(custom.max_sequences, 12);
        assert_eq!(custom.max_frames_per_seq, 15);
        assert_eq!(custom.json_out, Some(PathBuf::from("/tmp/out.json")));
        assert_eq!(custom.seed, 42);

        let full = parse_args_from(["--max-samples", "10", "--full"])
            .expect("full args")
            .expect("not help");
        assert!(full.full);
        assert_eq!(full.max_per_group, usize::MAX);
        assert_eq!(full.max_samples, usize::MAX);
        assert_eq!(full.max_sequences, usize::MAX);
        assert_eq!(full.max_frames_per_seq, usize::MAX);

        assert!(parse_args_from(["--gate", "bogus"]).is_err());
        assert!(parse_args_from(["--unknown-flag"]).is_err());
    }

    #[test]
    fn synthetic_gates_4_1_through_4_6_all_pass() {
        let cli = parse_args_from(["--synthetic"])
            .expect("synthetic args")
            .expect("not help");
        let report = run_pipeline(&cli).expect("synthetic pipeline must succeed");
        assert_all_numbers_finite(&report, "report");
        assert_eq!(
            report.get("all_pass").and_then(Value::as_bool),
            Some(true),
            "synthetic all_pass must be true: {report}"
        );
        for key in [
            "gate_4_1_forensics",
            "gate_4_2_relight",
            "gate_4_3_sensor",
            "gate_4_4_ae",
            "gate_4_5_tracking",
            "gate_4_6_swap",
        ] {
            let gate = &report["gates"][key];
            assert_eq!(
                gate.get("passed").and_then(Value::as_bool),
                Some(true),
                "{key} must pass in synthetic mode: {gate}"
            );
        }
        let log_audit = &report["gates"]["gate_4_6_swap"]["adr_0008_log_hygiene"];
        assert_eq!(
            log_audit.get("passed").and_then(Value::as_bool),
            Some(true),
            "ADR-0008 log audit must pass: {log_audit}"
        );
        let lat = &report["gates"]["gate_4_6_swap"]["incremental_cpu_latency_ms"];
        let med_ms = lat["total_median_ms"].as_f64();
        let p95_ms = lat["total_p95_ms"].as_f64();
        if cfg!(debug_assertions) {
            assert!(
                med_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0),
                "expected finite median latency in debug, got {med_ms:?}"
            );
            assert!(
                p95_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0),
                "expected finite p95 latency in debug, got {p95_ms:?}"
            );
        } else {
            assert!(
                med_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0 && ms < 4.0),
                "expected finite median incremental shadow latency < 4.0 ms, got {med_ms:?}"
            );
            assert!(
                p95_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0 && ms < 4.0),
                "expected finite p95 incremental shadow latency < 4.0 ms, got {p95_ms:?}"
            );
        }
    }

    #[test]
    fn gate_4_6_fails_closed_when_repo_root_is_unreadable() {
        let mut cli = parse_args_from(["--synthetic", "--gate", "swap"])
            .expect("swap args")
            .expect("not help");
        cli.repo_root = PathBuf::from("/nonexistent/irlume/repo");
        let rep = run_gate_4_6_swap(&cli, None).expect("gate 4.6 returns report");
        assert_eq!(
            rep["repo_invariants"]["pass"].as_bool(),
            Some(false),
            "unreadable repo_root must fail closed: {rep}"
        );
        assert_eq!(
            rep["passed"].as_bool(),
            Some(false),
            "gate 4.6 must fail closed when repo invariants cannot be verified: {rep}"
        );
    }

    #[test]
    fn effective_caps_honor_defaults_explicit_overrides_and_full_without_silent_clamps() {
        let def = parse_args_from(Vec::<&str>::new())
            .expect("default args")
            .expect("not help");
        let dc = resolve_effective_caps(&def);
        assert_eq!(dc.wflw_per_bucket, 200);
        assert_eq!(dc.pair_dataset_ids, 100);
        assert_eq!(dc.agedb_pairs, 100);
        assert_eq!(dc.lfw_1155_frames, 40);
        assert_eq!(dc.oulu_casia_frames_per_seq, 30);

        let large = parse_args_from(["--max-samples", "1200", "--max-frames-per-seq", "60"])
            .expect("large args")
            .expect("not help");
        let lc = resolve_effective_caps(&large);
        assert_eq!(lc.wflw_per_bucket, 600);
        assert_eq!(lc.pair_dataset_ids, 300);
        assert_eq!(lc.agedb_pairs, 300);
        assert_eq!(lc.lfw_1155_frames, 120);
        assert_eq!(lc.oulu_casia_frames_per_seq, 60);

        let full = parse_args_from(["--full"])
            .expect("full args")
            .expect("not help");
        let fc = resolve_effective_caps(&full);
        assert_eq!(fc.wflw_per_bucket, usize::MAX);
        assert_eq!(fc.pair_dataset_ids, usize::MAX);
        assert_eq!(fc.agedb_pairs, usize::MAX);
        assert_eq!(fc.lfw_1155_frames, usize::MAX);
        assert_eq!(fc.oulu_casia_frames_per_seq, usize::MAX);
    }

    #[test]
    fn gate_4_4_schur_boundary_verifies_both_plus_minus_one_plants_at_120_steps() {
        let cli = parse_args_from(["--synthetic", "--gate", "ae"])
            .expect("ae args")
            .expect("not help");
        let rep = run_gate_4_4_ae(&cli).expect("gate 4.4 report");
        let sb = &rep["schur_boundary"];
        assert_eq!(sb["horizon_steps"].as_u64(), Some(120));
        for plant in ["d_hat_2_d_true_1", "d_hat_2_d_true_3"] {
            let p = &sb[plant];
            assert_eq!(p["pass"].as_bool(), Some(true), "{plant}: {p}");
            assert!(p["lambda_1_0_tail"].as_f64().unwrap() > 1e5);
            assert!(p["lambda_0_70_tail"].as_f64().unwrap() > 10.0);
            assert!(p["lambda_0_65_tail"].as_f64().unwrap() < 0.25);
        }
    }

    #[test]
    fn gate_4_2_lfw_1155_routing_predicate_fails_closed_on_regressed_arms() {
        let mut good = Map::new();
        good.insert(
            "base_0".to_string(),
            json!({ "n_frames": 40, "tier_clean_frac": 1.0 }),
        );
        good.insert(
            "photon_0.02".to_string(),
            json!({
                "n_frames": 40,
                "tier_abstain_frac": 1.0,
                "unrouted_vit_refusal_rate": 0.725,
                "routed_clean_tier_refusal_rate": 0.0,
            }),
        );
        assert!(evaluate_lfw_1155_routing_pass(&good));

        let mut bad_base = good.clone();
        bad_base.insert(
            "base_0".to_string(),
            json!({ "n_frames": 40, "tier_clean_frac": 0.80 }),
        );
        assert!(!evaluate_lfw_1155_routing_pass(&bad_base));

        let mut bad_photon = good.clone();
        bad_photon.insert(
            "photon_0.02".to_string(),
            json!({
                "n_frames": 40,
                "tier_abstain_frac": 0.50,
                "unrouted_vit_refusal_rate": 0.725,
                "routed_clean_tier_refusal_rate": 0.40,
            }),
        );
        assert!(!evaluate_lfw_1155_routing_pass(&bad_photon));

        assert!(!evaluate_lfw_1155_routing_pass(&Map::new()));
    }

    #[test]
    fn unsafe_keyword_scanner_detects_all_forms_and_ignores_comments_and_strings() {
        let clean = r#"
            // zero unsafe code here
            /* unsafe { block comment } */
            let msg = "unsafe fn in string";
            fn safe_unsafe_helper() {}
        "#;
        assert_eq!(count_unsafe_code_keywords(clean), 0);

        let dirty = r#"
            unsafe fn a() {}
            unsafe impl Send for Foo {}
            unsafe trait Bar {}
            unsafe extern "C" {}
            fn b() { unsafe
                { } }
        "#;
        assert_eq!(count_unsafe_code_keywords(dirty), 5);
    }

    #[test]
    fn decode_bmp_rejects_oversized_truncated_header_without_panicking() {
        let mut hdr = vec![0u8; 54];
        hdr[0] = b'B';
        hdr[1] = b'M';
        hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
        hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
        hdr[18..22].copy_from_slice(&1_000_000i32.to_le_bytes());
        hdr[22..26].copy_from_slice(&1_000_000i32.to_le_bytes());
        hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
        hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
        let err = match decode_bmp(&hdr) {
            Err(e) => e,
            Ok(_) => panic!("oversized truncated BMP must return Err before allocating"),
        };
        assert!(
            err.contains("truncated") || err.contains("overflow"),
            "unexpected BMP rejection error: {err}"
        );
    }

    #[test]
    fn allocate_bucket_caps_strictly_honors_small_zero_and_uneven_budgets() {
        // Small cap across 2 top-level buckets (OULU live/spoof) and 4 PAI buckets
        assert_eq!(allocate_bucket_caps(8, &[100, 100]), vec![4, 4]);
        let pai = allocate_bucket_caps(4, &[25, 25, 25, 25]);
        assert_eq!(pai, vec![1, 1, 1, 1]);
        assert_eq!(pai.iter().sum::<usize>(), 4);

        // Small cap across 4 CASIA quadrants
        assert_eq!(allocate_bucket_caps(8, &[50, 50, 50, 50]), vec![2, 2, 2, 2]);
        assert_eq!(allocate_bucket_caps(3, &[10, 10, 10, 10]), vec![1, 1, 1, 0]);
        assert_eq!(allocate_bucket_caps(0, &[10, 10, 10, 10]), vec![0, 0, 0, 0]);

        // Uneven bucket sizes redistribute unused quota without exceeding total_cap
        let uneven = allocate_bucket_caps(10, &[2, 100, 100]);
        assert_eq!(uneven, vec![2, 4, 4]);
        assert!(uneven.iter().sum::<usize>() <= 10);

        // Total smaller than cap takes all items; usize::MAX takes all items
        assert_eq!(allocate_bucket_caps(10, &[2, 3]), vec![2, 3]);
        assert_eq!(allocate_bucket_caps(usize::MAX, &[5, 7]), vec![5, 7]);
    }

    #[test]
    fn synthetic_sh_face_oval_is_simple_polygon_in_canonical_order() {
        const OVAL: [usize; 36] = [
            10, 338, 297, 332, 284, 251, 389, 356, 454, 323, 361, 288, 397, 365, 379, 378, 400,
            377, 152, 148, 176, 149, 150, 136, 172, 58, 132, 93, 234, 127, 162, 21, 54, 103, 67,
            109,
        ];
        let scene = render_synthetic_sh_scene(
            make_frontal_pose(),
            [0.55, 0.42, 0.34],
            0.30,
            0.60,
            [0.0, 0.0, 1.0],
        )
        .expect("synthetic SH scene");
        let pts: Vec<(f64, f64)> = OVAL
            .iter()
            .map(|&idx| {
                let (x, y) = scene.mesh_landmarks[idx];
                (f64::from(x), f64::from(y))
            })
            .collect();
        let n = pts.len();
        let orient = |a: (f64, f64), b: (f64, f64), c: (f64, f64)| -> f64 {
            (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
        };
        // Verify zero non-adjacent edge self-intersections (simple polygon, not a star)
        // and full face interior area (> 5000 px^2 in 320x240 image space).
        for i in 0..n {
            let a = pts[i];
            let b = pts[(i + 1) % n];
            for j in (i + 2)..n {
                if i == 0 && j == n - 1 {
                    continue;
                }
                let c = pts[j];
                let d = pts[(j + 1) % n];
                let o1 = orient(a, b, c);
                let o2 = orient(a, b, d);
                let o3 = orient(c, d, a);
                let o4 = orient(c, d, b);
                let crosses = (o1 * o2 < 0.0) && (o3 * o4 < 0.0);
                assert!(
                    !crosses,
                    "face oval edges {i} and {j} must not self-intersect"
                );
            }
        }
        let mut signed_area2 = 0.0f64;
        for i in 0..n {
            let a = pts[i];
            let b = pts[(i + 1) % n];
            signed_area2 += a.0 * b.1 - b.0 * a.1;
        }
        assert!(
            0.5 * signed_area2 > 5000.0,
            "face oval positive shoelace area too small: {}",
            0.5 * signed_area2
        );
    }
}

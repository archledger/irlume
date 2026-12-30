// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline empirical ablation harness for Phase 3A (Gates 3.1 through 3.5).
//!
//! Evaluates:
//! - Gate 3.1 (`psda`): Olver vMF Bessel accuracy (`nu = 255`, `nu = 16`),
//!   `hypot` overflow guard, analytic `bessel_ratio_a` + Sra Newton inversion,
//!   constant-time Q15 PSDA fidelity (`ct_psda_dots_q30`), centered-OFIQ quality
//!   shrinkage, `SO(512)` invariance, DEND K-medoids, and multi-template
//!   `N in {1, 5, 10, 30}` calibrated PSDA vs heuristic `scaled_threshold` + flat
//!   `max` on synthetic and real datasets (`lfw`, `cfpw`, `cbsr_nir`,
//!   `oulu_casia_nir` isolating twins `P001`/`P043`, `aligned_fr_bundle`).
//! - Gate 3.2 (`fusion`): exact active-set NNLS QP across all 31 subsets
//!   (including negative-suppressor `R_pad2`), `sequential_posture` separation,
//!   MNAR blinding & coverage quorum, 3-class Bayes Soft-Min Veto & precedence
//!   1..8, paired-subject RGB+NIR identity correlation on `oulu_casia_nir`
//!   (identity correlation only, never simultaneous stereo), committed
//!   `docs/pad-results/*.jsonl` IR physics calibration, and `casia_fasd`/
//!   `oulu_npu` `PadVit` Beta calibration.
//! - Gate 3.3 (`martingale`): naive i.i.d. (`>40x`), static-`m0` betting
//!   (`>150x`), running `(1/t)` harmonic inflation (`>2x`) vs fixed `(1/t_max)`,
//!   Trap #1, Trap #2, oscillating/shaken spoofs, negative-tail immunity,
//!   mean-`1e6` shift stability, Vovk-Wang merging, and real `casia_fasd` /
//!   `oulu_casia_nir` video sequences.
//! - Gate 3.4 (`conformal`): Table 3 PAC sample sizes, `n = 100_000 -> k_err = 4886`,
//!   per-user `n = 5..10` floor rejection, Khazem (2026) identity-level FMR audit
//!   on `docs/recognition-results/data/ff-*-aura.txt`, continuous/discrete-tie
//!   CTM nulls, post-1,000-session permanent shift, A-cryptic counter-balanced
//!   shift, and real `oulu_npu` (with explicit 20-subject clustering caveat),
//!   `casia_fasd`, and `oulu_casia_nir` 3-lighting BPCER audits.
//! - Gate 3.5 (`hygiene`): fail-closed pathology suite across all 4 `irlume-core`
//!   modules, `ADR-0008` forbidden-word scan on `format_phase3_telemetry_log`
//!   across all 6 `ThreeClassDecision` variants, end-to-end Phase 3A shadow CPU
//!   microbenchmark (`< 0.5 ms`), and repo invariant diagnostics.
//!
//! Usage:
//!   cargo run --release --locked -p irlume-auth --example phase3_ablation -- \
//!     --synthetic --json /tmp/phase3a-ablation-synthetic.json
//!   cargo run --release --locked -p irlume-auth --example phase3_ablation -- \
//!     --gate all --datasets /path/to/datasets \
//!     --models /usr/share/irlume/models --json /tmp/phase3a-ablation.json

use irlume_auth::{
    format_phase3_telemetry_log, vit_vote_denies, vit_vote_early_spoof_guaranteed,
    Phase3ShadowTelemetry,
};
use irlume_core::calib::{fit_isometric, IsometricCalibration};
use irlume_core::conformal::{
    audit_identity_level_fmr, evaluate_asymmetric_conformal_audit, ln_gamma, log_add_exp,
    pac_clopper_pearson_threshold, split_conformal_quantile, zero_error_pac_risk_floor,
    ConditionalCtmChannel, ParallelDriftGuardrail, CTM_CHANNEL_COUNT, CTM_DEFAULT_JUMP_RATE,
};
use irlume_core::fusion as legacy_fusion;
use irlume_core::llr_fusion::{
    bayes_three_class_margin, evaluate_proper_scoring_rules, evaluate_t_eer,
    evaluate_three_class_gate, fuse_identity_llr, fuse_pad_llr, ledoit_wolf_shrink_correlation,
    p_live_from_p_fake, solve_nnls_pad_weights, AffineCalibrator, BetaCalibrator, CueAbsenceReason,
    CueObservation, IdentityFusionParams, PadCueKind, PadFusionOutput, PadFusionParams,
    PadHardwareManifest, ThreeClassDecision, PAD_CUE_COUNT,
};
use irlume_core::martingale::{
    evaluate_non_closing_ville, fan_jiao_wang_mv_e, vovk_wang_arithmetic_merge_log_e,
    BoundedBettingEProcess, FrameAveragedBoundedEProcess, ProfileNullAr1PadEProcess,
    RiAr1IdentityMartingale, SequentialStopDecision,
};
use irlume_core::psda::{
    build_dend_profile_gallery, fit_psda_em, psda_account_llr, psda_mode_llr_from_cosine,
    psda_profile_calibrated_llr_from_cosines, OlverTable, ProbeQualityCovariates, PsdaModeStat,
    PsdaModelParams, PsdaProfileGallery, QualityConcentrationMap, PSDA_EMBED_DIM, PSDA_MAX_MODES,
};
use irlume_core::scaled_threshold;
use irlume_vision::align::{
    align_to_arcface, cosine, ct_psda_dots_q30, quantize_q15, Q15PsdaSlotBank, RgbView, Q30_SCALE,
};
use irlume_vision::{detection_is_finite, Detector, Embedder, PadIr, PadVit};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

const DEFAULT_SEED: u64 = 0x93A0_2026_1228_0001;
const DEFAULT_MAX_VIDEOS: usize = 120;
const DEFAULT_MAX_FRAMES_PER_VIDEO: usize = 30;
const DEFAULT_MAX_PER_ID: usize = 10;
const ACCOUNT_SLOTS: usize = 12;

/// High-precision 150-digit reference table for `nu = 255.0`:
/// `(kappa, delta_log_bar_c_255(kappa), A_512(kappa))`.
const REF_NU_255: &[(f64, f64, f64)] = &[
    (0.0, 0.0, 0.0),
    (1e-10, 9.999_999_999_999_023e-11, 1.953_125e-13),
    (1e-6, 9.999_999_990_234_375e-7, 1.953_125e-9),
    (0.001, 0.000_999_999_023_437_5, 1.953_124_999_992_578_3e-6),
    (1.0, 0.999_023_439_355_388_2, 0.001_953_117_578_466_171_8),
    (25.0, 24.390_370_926_101_14, 0.048_712_708_107_400_73),
    (50.0, 47.570_046_208_352_18, 0.096_745_705_070_352_11),
    (255.0, 197.546_177_831_065_65, 0.413_234_192_042_781),
    (1000.0, 459.741_084_179_553_47, 0.776_530_932_902_538_8),
    (1_000_000.0, 2_192.349_766_322_97, 0.999_744_532_512_407),
];

/// High-precision 150-digit reference table for `nu = 16.0`:
/// `(kappa, delta_log_bar_c_16(kappa), A_34(kappa))`.
const REF_NU_16: &[(f64, f64, f64)] = &[
    (0.0, 0.0, 0.0),
    (1e-6, 9.999_999_852_941_176e-7, 2.941_176_470_588_232_8e-8),
    (1.0, 0.985_300_118_761_080_7, 0.029_387_772_614_288_304),
    (50.0, 26.266_248_753_939_834, 0.720_858_127_702_423_6),
    (255.0, 51.089_863_658_349_75, 0.937_266_466_161_895_8),
    (1000.0, 73.262_621_909_579_31, 0.983_627_994_859_424_1),
    (1_000_000.0, 187.112_775_619_639_34, 0.999_983_500_127_875_2),
];

/// Heterogeneous positive-correlation suppressor matrix (`R_pad2`):
/// strictly SPD, unit diagonal, `R_ij >= 0`, whose unconstrained solve
/// `R^{-1} 1` yields negative `v_0 = -2.1357` and naive-clamp inflation `+102.5%`.
const R_PAD2_RAW: [[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT] = [
    [1.00, 0.48, 0.48, 0.48, 0.48],
    [0.48, 1.00, 0.08, 0.08, 0.08],
    [0.48, 0.08, 1.00, 0.08, 0.08],
    [0.48, 0.08, 0.08, 1.00, 0.08],
    [0.48, 0.08, 0.08, 0.08, 1.00],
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

    fn random_unit_512(&mut self) -> [f32; PSDA_EMBED_DIM] {
        let mut raw = [0.0f64; PSDA_EMBED_DIM];
        let mut norm_sq = 0.0f64;
        for slot in &mut raw {
            let v = self.next_normal();
            *slot = v;
            norm_sq += v * v;
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-12);
        let mut out = [0.0f32; PSDA_EMBED_DIM];
        for (dst, &v) in out.iter_mut().zip(raw.iter()) {
            *dst = (v * inv) as f32;
        }
        out
    }
}

fn dot_f32_512(a: &[f32; PSDA_EMBED_DIM], b: &[f32; PSDA_EMBED_DIM]) -> f64 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| f64::from(x) * f64::from(y))
        .sum()
}

fn mix_unit_512(
    a: &[f32; PSDA_EMBED_DIM],
    b: &[f32; PSDA_EMBED_DIM],
    w_a: f64,
    w_b: f64,
) -> [f32; PSDA_EMBED_DIM] {
    let mut raw = [0.0f64; PSDA_EMBED_DIM];
    let mut norm_sq = 0.0f64;
    for ((dst, &va), &vb) in raw.iter_mut().zip(a.iter()).zip(b.iter()) {
        let v = w_a * f64::from(va) + w_b * f64::from(vb);
        *dst = v;
        norm_sq += v * v;
    }
    let inv = 1.0 / norm_sq.sqrt().max(1e-12);
    let mut out = [0.0f32; PSDA_EMBED_DIM];
    for (dst, &v) in out.iter_mut().zip(raw.iter()) {
        *dst = (v * inv) as f32;
    }
    out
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

fn std_f64(vals: &[f64]) -> Option<f64> {
    if vals.len() < 2 {
        return None;
    }
    let mu = mean_f64(vals)?;
    let var = vals.iter().map(|&v| (v - mu) * (v - mu)).sum::<f64>() / (vals.len() - 1) as f64;
    var.is_finite().then_some(var.sqrt())
}

fn pearson_r(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 2 {
        return None;
    }
    let mx = mean_f64(xs)?;
    let my = mean_f64(ys)?;
    let mut num = 0.0;
    let mut dx2 = 0.0;
    let mut dy2 = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = x - mx;
        let dy = y - my;
        num += dx * dy;
        dx2 += dx * dx;
        dy2 += dy * dy;
    }
    let den = (dx2 * dy2).sqrt();
    if !den.is_finite() || den <= 1e-15 {
        return None;
    }
    Some((num / den).clamp(-1.0, 1.0))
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

fn softplus_f64(x: f64) -> f64 {
    if x > 0.0 {
        x + (-x).exp().ln_1p()
    } else {
        x.exp().ln_1p()
    }
}

fn sigmoid_f64(x: f64) -> f64 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let ex = x.exp();
        ex / (1.0 + ex)
    }
}

/// Class-balanced L2-regularized 1D logistic calibration (`slope * x + intercept`,
/// `slope > 0.0`) directly minimizing proper-scoring-rule `C_llr` on train data.
fn fit_affine_logistic(targets: &[f64], nontargets: &[f64]) -> Option<AffineCalibrator> {
    if targets.is_empty() || nontargets.is_empty() {
        return None;
    }
    let mut all_x = Vec::with_capacity(targets.len() + nontargets.len());
    for &x in targets.iter().chain(nontargets.iter()) {
        if !x.is_finite() {
            return None;
        }
        all_x.push(x);
    }
    let mean_x = mean_f64(&all_x)?;
    let scale_x = std_f64(&all_x).unwrap_or(1.0).max(1e-3);
    let inv_n1 = 0.5 / targets.len() as f64;
    let inv_n0 = 0.5 / nontargets.len() as f64;
    let ridge = 1e-4;

    let mut a = 1.0_f64;
    let mut b = 0.0_f64;

    for _ in 0..30 {
        let mut g0 = ridge * a;
        let mut g1 = ridge * b;
        let mut h00 = ridge;
        let mut h01 = 0.0_f64;
        let mut h11 = ridge;

        for &raw in targets {
            let z = (raw - mean_x) / scale_x;
            let p = sigmoid_f64(a * z + b);
            let w = (p * (1.0 - p)).max(1e-9);
            g0 += inv_n1 * (p - 1.0) * z;
            g1 += inv_n1 * (p - 1.0);
            h00 += inv_n1 * w * z * z;
            h01 += inv_n1 * w * z;
            h11 += inv_n1 * w;
        }
        for &raw in nontargets {
            let z = (raw - mean_x) / scale_x;
            let p = sigmoid_f64(a * z + b);
            let w = (p * (1.0 - p)).max(1e-9);
            g0 += inv_n0 * p * z;
            g1 += inv_n0 * p;
            h00 += inv_n0 * w * z * z;
            h01 += inv_n0 * w * z;
            h11 += inv_n0 * w;
        }

        let det = h00 * h11 - h01 * h01;
        if !det.is_finite() || det <= 1e-18 {
            break;
        }
        let da = (h11 * g0 - h01 * g1) / det;
        let db = (-h01 * g0 + h00 * g1) / det;
        let step = da.abs().max(db.abs());
        let damp = if step > 5.0 { 5.0 / step } else { 1.0 };
        a -= damp * da;
        b -= damp * db;
        if step <= 1e-10 {
            break;
        }
    }

    let slope = (a / scale_x).max(1e-4);
    let intercept = b - slope * mean_x;
    AffineCalibrator::new(slope, intercept)
}

/// Class-balanced L2-regularized Beta calibrator fit (`c + a*ln(u) - b*ln(1-u)`)
/// on train `p_live` observations (`a >= 0, b >= 0, a + b > 0`), following
/// Kull, Silva Filho, & Flach (AISTATS 2017) Algorithm 1 active-set refitting
/// whenever an unconstrained parameter falls below zero.
fn fit_beta_calibrator(live_p: &[f64], spoof_p: &[f64]) -> Option<BetaCalibrator> {
    if live_p.is_empty() || spoof_p.is_empty() {
        return None;
    }
    let eps = 1e-6;
    let feat = |p: f64| -> [f64; 3] {
        let u = p.clamp(eps, 1.0 - eps);
        [1.0, u.ln(), -(-u).ln_1p()]
    };
    let inv_n1 = 0.5 / live_p.len() as f64;
    let inv_n0 = 0.5 / spoof_p.len() as f64;
    let ridge = 1e-3;
    let mut theta = [0.0_f64, 1.0, 1.0];

    for _ in 0..30 {
        let mut g = [ridge * theta[0], ridge * theta[1], ridge * theta[2]];
        let mut h = [[0.0_f64; 3]; 3];
        for (i, row) in h.iter_mut().enumerate() {
            row[i] = ridge;
        }
        let accum = |p_val: f64, y: f64, wt: f64, g: &mut [f64; 3], h: &mut [[f64; 3]; 3]| {
            let x = feat(p_val);
            let eta = theta[0] * x[0] + theta[1] * x[1] + theta[2] * x[2];
            let prob = sigmoid_f64(eta);
            let w = (prob * (1.0 - prob)).max(1e-9);
            for i in 0..3 {
                g[i] += wt * (prob - y) * x[i];
                for j in 0..3 {
                    h[i][j] += wt * w * x[i] * x[j];
                }
            }
        };
        for &p in live_p {
            if !p.is_finite() {
                return None;
            }
            accum(p, 1.0, inv_n1, &mut g, &mut h);
        }
        for &p in spoof_p {
            if !p.is_finite() {
                return None;
            }
            accum(p, 0.0, inv_n0, &mut g, &mut h);
        }
        let Some(delta) = solve_3x3(&h, &g) else {
            break;
        };
        let max_s = delta[0].abs().max(delta[1].abs()).max(delta[2].abs());
        let damp = if max_s > 4.0 { 4.0 / max_s } else { 1.0 };
        for i in 0..3 {
            theta[i] -= damp * delta[i];
        }
        if max_s <= 1e-10 {
            break;
        }
    }

    if theta[1] >= 0.0 && theta[2] >= 0.0 && (theta[1] + theta[2]) > 1e-4 {
        return BetaCalibrator::new(theta[1], theta[2], theta[0]);
    }

    // Active-set constrained refits (Kull et al. 2017 Alg. 1): never clamp `a` or `b`
    // to 0 without re-optimizing the remaining slope and intercept.
    let eval_train_loss = |cal: &BetaCalibrator| -> f64 {
        let mut loss = 0.0;
        for &p in live_p {
            let eta = cal.evaluate(p).unwrap_or(0.0);
            loss += inv_n1 * softplus_f64(-eta);
        }
        for &p in spoof_p {
            let eta = cal.evaluate(p).unwrap_or(0.0);
            loss += inv_n0 * softplus_f64(eta);
        }
        loss
    };

    let mut candidates: Vec<BetaCalibrator> = Vec::new();
    // Face 1: b = 0, fit (c, a) on x = ln(u).
    let live_ln_u: Vec<f64> = live_p
        .iter()
        .map(|&p| p.clamp(eps, 1.0 - eps).ln())
        .collect();
    let spoof_ln_u: Vec<f64> = spoof_p
        .iter()
        .map(|&p| p.clamp(eps, 1.0 - eps).ln())
        .collect();
    if let Some(aff) = fit_affine_logistic(&live_ln_u, &spoof_ln_u) {
        if let Some(cal) = BetaCalibrator::new(aff.slope(), 0.0, aff.intercept()) {
            candidates.push(cal);
        }
    }
    // Face 2: a = 0, fit (c, b) on x = -ln(1 - u).
    let live_neg_ln1m: Vec<f64> = live_p
        .iter()
        .map(|&p| -(-p.clamp(eps, 1.0 - eps)).ln_1p())
        .collect();
    let spoof_neg_ln1m: Vec<f64> = spoof_p
        .iter()
        .map(|&p| -(-p.clamp(eps, 1.0 - eps)).ln_1p())
        .collect();
    if let Some(aff) = fit_affine_logistic(&live_neg_ln1m, &spoof_neg_ln1m) {
        if let Some(cal) = BetaCalibrator::new(0.0, aff.slope(), aff.intercept()) {
            candidates.push(cal);
        }
    }
    // Face 3: symmetric logit (a = b = slope).
    let live_logits: Vec<f64> = live_p
        .iter()
        .map(|&p| {
            let u = p.clamp(eps, 1.0 - eps);
            u.ln() - (-u).ln_1p()
        })
        .collect();
    let spoof_logits: Vec<f64> = spoof_p
        .iter()
        .map(|&p| {
            let u = p.clamp(eps, 1.0 - eps);
            u.ln() - (-u).ln_1p()
        })
        .collect();
    if let Some(aff) = fit_affine_logistic(&live_logits, &spoof_logits) {
        if let Some(cal) = BetaCalibrator::new(aff.slope(), aff.slope(), aff.intercept()) {
            candidates.push(cal);
        }
    }

    candidates
        .into_iter()
        .min_by(|x, y| eval_train_loss(x).total_cmp(&eval_train_loss(y)))
}

fn solve_3x3(a: &[[f64; 3]; 3], b: &[f64; 3]) -> Option<[f64; 3]> {
    let mut m = [[0.0_f64; 4]; 3];
    for i in 0..3 {
        for j in 0..3 {
            m[i][j] = a[i][j];
        }
        m[i][3] = b[i];
    }
    for col in 0..3 {
        let mut piv = col;
        for row in (col + 1)..3 {
            if m[row][col].abs() > m[piv][col].abs() {
                piv = row;
            }
        }
        if m[piv][col].abs() <= 1e-15 || !m[piv][col].is_finite() {
            return None;
        }
        m.swap(col, piv);
        let div = m[col][col];
        for cell in m[col].iter_mut().skip(col) {
            *cell /= div;
        }
        for row in 0..3 {
            if row == col {
                continue;
            }
            let f = m[row][col];
            for k in col..4 {
                m[row][k] -= f * m[col][k];
            }
        }
    }
    let out = [m[0][3], m[1][3], m[2][3]];
    out.iter().all(|v| v.is_finite()).then_some(out)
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

/// Computes `(fnmr_at_fmr, threshold)` where `threshold` is the lowest score achieving
/// `empirical_fmr <= target_fmr` (accept iff `score > threshold`).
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

fn eer_from_scores(genuine: &[f64], impostor: &[f64]) -> Option<f64> {
    if genuine.is_empty()
        || impostor.is_empty()
        || !genuine.iter().all(|v| v.is_finite())
        || !impostor.iter().all(|v| v.is_finite())
    {
        return None;
    }
    let mut pts: Vec<(f64, bool)> = Vec::with_capacity(genuine.len() + impostor.len());
    for &g in genuine {
        pts.push((g, true));
    }
    for &i in impostor {
        pts.push((i, false));
    }
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    let n1 = genuine.len() as f64;
    let n0 = impostor.len() as f64;
    let mut fn_cnt = 0usize;
    let mut fp_cnt = impostor.len();
    // Initial accept-all operating point before sweeping any threshold.
    let mut prev_fnr = 0.0_f64;
    let mut prev_fpr = 1.0_f64;
    let mut idx = 0usize;
    while idx < pts.len() {
        let s = pts[idx].0;
        while idx < pts.len() && pts[idx].0 == s {
            if pts[idx].1 {
                fn_cnt += 1;
            } else {
                fp_cnt = fp_cnt.saturating_sub(1);
            }
            idx += 1;
        }
        let fnr = fn_cnt as f64 / n1;
        let fpr = fp_cnt as f64 / n0;
        if fnr >= fpr {
            let denom = (fnr - prev_fnr) + (prev_fpr - fpr);
            let eer = if denom > 0.0 && denom.is_finite() {
                let t = ((prev_fpr - prev_fnr) / denom).clamp(0.0, 1.0);
                (prev_fnr + t * (fnr - prev_fnr)).clamp(0.0, 1.0)
            } else {
                fnr.min(prev_fpr).clamp(0.0, 1.0)
            };
            return Some(eer);
        }
        prev_fnr = fnr;
        prev_fpr = fpr;
    }
    Some(prev_fnr.max(prev_fpr).clamp(0.0, 1.0))
}

fn psr_json(m: &irlume_core::llr_fusion::CalibrationAuditMetrics) -> Value {
    json!({
        "c_llr": m.c_llr,
        "c_llr_min": m.c_llr_min,
        "c_llr_cal": m.c_llr_cal,
        "brier": m.brier,
        "min_dcf": m.min_dcf,
        "act_dcf": m.act_dcf,
        "n_target": m.n_target,
        "n_nontarget": m.n_nontarget,
    })
}

// ---------------------------------------------------------------------------
// Image loading (pure-Rust BMP + batched ImageMagick P6 pipe for JPEG/PNG)
// ---------------------------------------------------------------------------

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
    const MAX_BMP_DIM: usize = 32_768;
    const MAX_BMP_PIXELS: usize = 64_000_000;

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
    if w > MAX_BMP_DIM || h > MAX_BMP_DIM {
        return Err(format!("BMP dimensions {w}x{h} exceed limit {MAX_BMP_DIM}"));
    }
    let npix = w.checked_mul(h).ok_or("BMP pixel count overflow")?;
    if npix > MAX_BMP_PIXELS {
        return Err(format!(
            "BMP pixel count {npix} exceeds limit {MAX_BMP_PIXELS}"
        ));
    }
    let rgb_len = npix.checked_mul(3).ok_or("BMP RGB size overflow")?;
    if rgb_len > isize::MAX as usize {
        return Err("BMP RGB buffer exceeds allocation limit".to_string());
    }

    // Validate bit depth, palette, stride, offset, and payload length BEFORE allocating `rgb`.
    let (pal_start, pal_entries, row_stride) = match bpp {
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
            let row_stride = w
                .checked_add(3)
                .map(|v| v & !3)
                .ok_or("BMP 8-bit stride overflow")?;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 8-bit payload truncated".to_string());
            }
            (pal_start, pal_entries, row_stride)
        }
        24 => {
            let row_bytes = w.checked_mul(3).ok_or("BMP 24-bit row overflow")?;
            let row_stride = row_bytes
                .checked_add(3)
                .map(|v| v & !3)
                .ok_or("BMP 24-bit stride overflow")?;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 24-bit payload truncated".to_string());
            }
            (0, 0, row_stride)
        }
        other => return Err(format!("unsupported BMP bit depth {other}")),
    };

    let mut rgb = vec![0u8; rgb_len];

    match bpp {
        8 => {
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
        }
        24 => {
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src = &bytes[data_off + row * row_stride..data_off + row * row_stride + w * 3];
                for x in 0..w {
                    let pi = (dst_y * w + x) * 3;
                    rgb[pi] = src[x * 3 + 2];
                    rgb[pi + 1] = src[x * 3 + 1];
                    rgb[pi + 2] = src[x * 3];
                }
            }
        }
        _ => unreachable!("bpp already validated"),
    }

    Ok(LoadedImage {
        rgb,
        width: u32::try_from(w).map_err(|_| "BMP width u32 overflow".to_string())?,
        height: u32::try_from(h).map_err(|_| "BMP height u32 overflow".to_string())?,
    })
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

/// Decodes a batch of images efficiently: pure-Rust for `.bmp`, chunked single
/// `magick ... ppm:-` calls for JPEG/PNG with single-file fallback.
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
// Real ONNX model bundle & dataset caches (shared across Gates 3.1-3.4)
// ---------------------------------------------------------------------------

struct VisionModels {
    det: Detector,
    embed: Embedder,
    pad_vit: PadVit,
    pad_ir: PadIr,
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
        let vit_p = load_str("liveness_vit.onnx")?;
        let ir_p = load_str("flir.onnx")?;
        let det =
            Detector::load_from_file(&det_p).map_err(|e| format!("load YuNet {det_p}: {e}"))?;
        let embed =
            Embedder::load_from_file(&emb_p).map_err(|e| format!("load AuraFace {emb_p}: {e}"))?;
        let pad_vit =
            PadVit::load_from_file(&vit_p).map_err(|e| format!("load PadVit {vit_p}: {e}"))?;
        let pad_ir = PadIr::load_from_file(&ir_p).map_err(|e| format!("load PadIr {ir_p}: {e}"))?;
        Ok(Self {
            det,
            embed,
            pad_vit,
            pad_ir,
        })
    }

    fn embed_frame(&mut self, img: &LoadedImage, use_tta: bool) -> Option<([f32; 512], f32)> {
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
        let chip = align_to_arcface(&view, &top.landmarks).ok()?;
        let res = if use_tta {
            self.embed.embed_tta_with_norm(&chip)
        } else {
            self.embed.embed_with_norm(&chip)
        };
        res.ok()
    }

    fn score_pad_vit(&mut self, img: &LoadedImage) -> Option<f64> {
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
        self.pad_vit
            .p_spoof(&view, &top.bbox)
            .ok()
            .map(f64::from)
            .filter(|v| v.is_finite())
    }

    fn score_pad_ir(&mut self, img: &LoadedImage) -> Option<f64> {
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
        self.pad_ir
            .p_fake(&view, &top.bbox)
            .ok()
            .map(f64::from)
            .filter(|v| v.is_finite())
    }
}

#[derive(Clone)]
struct EmbedSample {
    emb: [f32; PSDA_EMBED_DIM],
    pre_norm: f32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OuluSampleKey {
    lighting: String,
    expression: String,
}

#[derive(Clone)]
struct OuluIdentitySample {
    key: OuluSampleKey,
    sample: EmbedSample,
}

#[derive(Clone)]
struct OuluNpuScored {
    user: u32,
    phone: u32,
    session: u32,
    pai: u32,
    is_live: bool,
    p_fake: f64,
}

#[derive(Clone)]
struct CasiaVideoScored {
    is_train: bool,
    is_live_dir: bool,
    subject: String,
    vtype: String,
    p_fakes: Vec<f64>,
}

#[derive(Clone)]
struct OuluSeqScored {
    modality: &'static str,
    lighting: &'static str,
    p_fakes: Vec<f64>,
    cos_to_first: Vec<f64>,
}

struct RealDatasetCache {
    oulu_ni_by_id: BTreeMap<String, Vec<OuluIdentitySample>>,
    oulu_vl_by_id: BTreeMap<String, Vec<OuluIdentitySample>>,
    oulu_npu_scored: Option<Vec<OuluNpuScored>>,
    casia_videos: Option<Vec<CasiaVideoScored>>,
    oulu_seqs: Option<Vec<OuluSeqScored>>,
}

impl RealDatasetCache {
    fn empty() -> Self {
        Self {
            oulu_ni_by_id: BTreeMap::new(),
            oulu_vl_by_id: BTreeMap::new(),
            oulu_npu_scored: None,
            casia_videos: None,
            oulu_seqs: None,
        }
    }

    fn ensure_oulu_identity(
        &mut self,
        datasets_root: &Path,
        models: &mut VisionModels,
        max_per_id: usize,
    ) -> Result<(), String> {
        if !self.oulu_ni_by_id.is_empty() && !self.oulu_vl_by_id.is_empty() {
            return Ok(());
        }
        let base = datasets_root.join("oulu_casia_nir");
        let per_light = (max_per_id / 3).clamp(4, 6);
        let lightings = ["Strong", "Weak", "Dark"];
        for (modality, use_tta, store) in [
            ("NI", false, &mut self.oulu_ni_by_id),
            ("VL", true, &mut self.oulu_vl_by_id),
        ] {
            // Collect per-(id, lighting) paths with (lighting, expression) sample keys,
            // then interleave across [Strong, Weak, Dark] by expression round so
            // enrollment prefixes and fixed probe tails are lighting-balanced across N
            // while cross-modality pairing can inner-join on exact capture keys.
            let mut per_id_light: BTreeMap<String, [Vec<(OuluSampleKey, PathBuf)>; 3]> =
                BTreeMap::new();
            for (li, lighting) in lightings.iter().enumerate() {
                let ldir = base.join(modality).join(lighting);
                for subj_dir in list_sorted_dirs(&ldir)? {
                    let id = subj_dir
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let exprs = list_sorted_dirs(&subj_dir)?;
                    let e_idxs = evenly_spaced_indices(exprs.len(), per_light);
                    let entry = per_id_light.entry(id).or_default();
                    for ei in e_idxs {
                        let frames = list_sorted_images(&exprs[ei], &["jpeg", "jpg"])?;
                        if frames.is_empty() {
                            continue;
                        }
                        let expression = exprs[ei]
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let mid = frames.len() / 2;
                        entry[li].push((
                            OuluSampleKey {
                                lighting: (*lighting).to_string(),
                                expression,
                            },
                            frames[mid].clone(),
                        ));
                    }
                }
            }
            let mut batch_meta: Vec<(String, OuluSampleKey, PathBuf)> = Vec::new();
            for (id, by_light) in per_id_light {
                for r in 0..per_light {
                    for light_paths in &by_light {
                        if let Some((key, p)) = light_paths.get(r) {
                            batch_meta.push((id.clone(), key.clone(), p.clone()));
                        }
                    }
                }
            }
            let paths: Vec<PathBuf> = batch_meta.iter().map(|m| m.2.clone()).collect();
            let imgs = load_images_chunked(&paths, 64);
            for ((id, key, _), img_res) in batch_meta.into_iter().zip(imgs.into_iter()) {
                if let Ok(img) = img_res {
                    if let Some((emb, pre_norm)) = models.embed_frame(&img, use_tta) {
                        store.entry(id).or_default().push(OuluIdentitySample {
                            key,
                            sample: EmbedSample { emb, pre_norm },
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn ensure_oulu_npu(
        &mut self,
        datasets_root: &Path,
        models: &mut VisionModels,
    ) -> Result<&[OuluNpuScored], String> {
        if self.oulu_npu_scored.is_none() {
            let root = datasets_root.join("oulu_npu");
            let mut items: Vec<(bool, u32, u32, u32, u32, PathBuf)> = Vec::new();
            for (sub, is_live) in [("true", true), ("false", false)] {
                let files = list_sorted_images(&root.join(sub), &["jpg", "jpeg", "png"])?;
                for p in files {
                    let stem = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let parts: Vec<&str> = stem.split('_').collect();
                    if parts.len() >= 4 {
                        if let (Ok(phone), Ok(session), Ok(user), Ok(pai)) = (
                            parts[0].parse::<u32>(),
                            parts[1].parse::<u32>(),
                            parts[2].parse::<u32>(),
                            parts[3].parse::<u32>(),
                        ) {
                            items.push((is_live, user, phone, session, pai, p));
                        }
                    }
                }
            }
            let mut scored = Vec::with_capacity(items.len());
            // Decode in 16-image chunks to keep 1080x1920 RGB buffer memory bounded (~96 MB).
            for chunk in items.chunks(16) {
                let paths: Vec<PathBuf> = chunk.iter().map(|x| x.5.clone()).collect();
                let imgs = load_images_chunked(&paths, 16);
                for (&(is_live, user, phone, session, pai, _), img_res) in
                    chunk.iter().zip(imgs.into_iter())
                {
                    if let Ok(img) = img_res {
                        if let Some(p_fake) = models.score_pad_vit(&img) {
                            scored.push(OuluNpuScored {
                                user,
                                phone,
                                session,
                                pai,
                                is_live,
                                p_fake,
                            });
                        }
                    }
                }
            }
            self.oulu_npu_scored = Some(scored);
        }
        self.oulu_npu_scored
            .as_deref()
            .ok_or_else(|| "oulu_npu cache unavailable".to_string())
    }

    fn ensure_casia_fasd(
        &mut self,
        datasets_root: &Path,
        models: &mut VisionModels,
        max_videos: usize,
        max_frames_per_video: usize,
    ) -> Result<&[CasiaVideoScored], String> {
        if self.casia_videos.is_none() {
            let root = datasets_root.join("casia_fasd");
            let collect_split =
                |split: &str,
                 cls: &str,
                 skip_aug: bool|
                 -> Result<Vec<(String, String, Vec<PathBuf>)>, String> {
                    let dir = root.join(split).join(cls);
                    let mut grouped: BTreeMap<String, Vec<(u32, PathBuf)>> = BTreeMap::new();
                    for entry in
                        fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?
                    {
                        let p = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
                        if !p.is_file() || !has_ext(&p, &["png"]) {
                            continue;
                        }
                        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        let Some((vid, frame_str)) = stem.rsplit_once('f') else {
                            continue;
                        };
                        let Ok(fnum) = frame_str.parse::<u32>() else {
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
                        let paths = frames.into_iter().map(|(_, p)| p).collect();
                        out.push((vid, vtype, paths));
                    }
                    Ok(out)
                };

            let train_live = collect_split("train", "live", true)?;
            let train_spoof = collect_split("train", "spoof", false)?;
            let test_live = collect_split("test", "live", false)?;
            let test_spoof = collect_split("test", "spoof", false)?;

            let stratify = |list: Vec<(String, String, Vec<PathBuf>)>,
                            cap: usize|
             -> Vec<(String, String, Vec<PathBuf>)> {
                if list.len() <= cap {
                    return list;
                }
                let mut by_type: BTreeMap<String, Vec<(String, String, Vec<PathBuf>)>> =
                    BTreeMap::new();
                for item in list {
                    by_type.entry(item.1.clone()).or_default().push(item);
                }
                let n_types = by_type.len().max(1);
                let per_type = (cap / n_types).max(1);
                let mut chosen = Vec::new();
                for (_, bucket) in by_type {
                    let idxs = evenly_spaced_indices(bucket.len(), per_type);
                    for i in idxs {
                        if chosen.len() < cap {
                            chosen.push(bucket[i].clone());
                        }
                    }
                }
                chosen
            };

            let (tr_l_cap, tr_s_cap, te_l_cap, te_s_cap) = if max_videos == usize::MAX {
                (usize::MAX, usize::MAX, usize::MAX, usize::MAX)
            } else {
                let tr_total = (max_videos / 3).max(4);
                let te_total = max_videos.saturating_sub(tr_total).max(4);
                let tr_l = (tr_total / 2).max(2);
                let tr_s = tr_total.saturating_sub(tr_l).max(2);
                let te_l = (te_total * 3 / 8).max(2);
                let te_s = te_total.saturating_sub(te_l).max(2);
                (tr_l, tr_s, te_l, te_s)
            };

            let parse_subject = |vid: &str| -> String {
                vid.split_once('v')
                    .map_or_else(|| vid.to_string(), |(s, _)| s.to_string())
            };
            let selected: Vec<(bool, bool, String, String, Vec<PathBuf>)> =
                stratify(train_live, tr_l_cap)
                    .into_iter()
                    .map(|(vid, vt, ps)| (true, true, parse_subject(&vid), vt, ps))
                    .chain(
                        stratify(train_spoof, tr_s_cap)
                            .into_iter()
                            .map(|(vid, vt, ps)| (true, false, parse_subject(&vid), vt, ps)),
                    )
                    .chain(
                        stratify(test_live, te_l_cap)
                            .into_iter()
                            .map(|(vid, vt, ps)| (false, true, parse_subject(&vid), vt, ps)),
                    )
                    .chain(
                        stratify(test_spoof, te_s_cap)
                            .into_iter()
                            .map(|(vid, vt, ps)| (false, false, parse_subject(&vid), vt, ps)),
                    )
                    .collect();

            let mut videos = Vec::with_capacity(selected.len());
            for (is_train, is_live_dir, subject, vtype, mut paths) in selected {
                if paths.len() > max_frames_per_video {
                    paths.truncate(max_frames_per_video);
                }
                let imgs = load_images_chunked(&paths, 64);
                let mut p_fakes = Vec::with_capacity(imgs.len());
                for img in imgs.into_iter().flatten() {
                    if let Some(pf) = models.score_pad_vit(&img) {
                        p_fakes.push(pf);
                    }
                }
                if !p_fakes.is_empty() {
                    videos.push(CasiaVideoScored {
                        is_train,
                        is_live_dir,
                        subject,
                        vtype,
                        p_fakes,
                    });
                }
            }
            self.casia_videos = Some(videos);
        }
        self.casia_videos
            .as_deref()
            .ok_or_else(|| "casia_fasd cache unavailable".to_string())
    }

    fn ensure_oulu_sequences(
        &mut self,
        datasets_root: &Path,
        models: &mut VisionModels,
        max_frames_per_video: usize,
    ) -> Result<&[OuluSeqScored], String> {
        if self.oulu_seqs.is_none() {
            let base = datasets_root.join("oulu_casia_nir");
            let mut seqs = Vec::new();
            for modality in ["NI", "VL"] {
                let use_tta = modality == "VL";
                for lighting in ["Strong", "Weak", "Dark"] {
                    let ldir = base.join(modality).join(lighting);
                    let subjs = list_sorted_dirs(&ldir)?;
                    let picked = evenly_spaced_indices(subjs.len(), 6);
                    for si in picked {
                        let exprs = list_sorted_dirs(&subjs[si])?;
                        if exprs.is_empty() {
                            continue;
                        }
                        let mut frames = list_sorted_images(&exprs[0], &["jpeg", "jpg"])?;
                        if frames.len() > max_frames_per_video {
                            frames.truncate(max_frames_per_video);
                        }
                        let imgs = load_images_chunked(&frames, 32);
                        let mut p_fakes = Vec::new();
                        let mut cos_to_first = Vec::new();
                        let mut first_emb: Option<[f32; 512]> = None;
                        for img_res in imgs {
                            let Ok(img) = img_res else { continue };
                            let pf_opt = if modality == "NI" {
                                models.score_pad_ir(&img)
                            } else {
                                models.score_pad_vit(&img)
                            };
                            if let Some(pf) = pf_opt {
                                p_fakes.push(pf);
                            }
                            if let Some((emb, _)) = models.embed_frame(&img, use_tta) {
                                if let Some(ref f0) = first_emb {
                                    cos_to_first.push(f64::from(cosine(f0, &emb)));
                                } else {
                                    first_emb = Some(emb);
                                }
                            }
                        }
                        if p_fakes.len() >= 3 {
                            seqs.push(OuluSeqScored {
                                modality,
                                lighting,
                                p_fakes,
                                cos_to_first,
                            });
                        }
                    }
                }
            }
            self.oulu_seqs = Some(seqs);
        }
        self.oulu_seqs
            .as_deref()
            .ok_or_else(|| "oulu_casia_nir sequence cache unavailable".to_string())
    }
}

type PairedScoreVec = Vec<(f64, f64)>;

fn has_shared_oulu_key(nis: &[OuluIdentitySample], vls: &[OuluIdentitySample]) -> bool {
    let vl_keys: BTreeSet<&OuluSampleKey> = vls.iter().map(|s| &s.key).collect();
    nis.iter().any(|s| vl_keys.contains(&s.key))
}

fn collect_keyed_oulu_pairs(
    ids: &[String],
    ni_by_id: &BTreeMap<String, Vec<OuluIdentitySample>>,
    vl_by_id: &BTreeMap<String, Vec<OuluIdentitySample>>,
) -> (PairedScoreVec, PairedScoreVec) {
    let mut matched_by_id: BTreeMap<&str, Vec<(&EmbedSample, &EmbedSample)>> = BTreeMap::new();
    for id in ids {
        let (Some(nis), Some(vls)) = (ni_by_id.get(id), vl_by_id.get(id)) else {
            continue;
        };
        let mut vl_map: BTreeMap<&OuluSampleKey, &EmbedSample> = BTreeMap::new();
        for s in vls {
            vl_map.entry(&s.key).or_insert(&s.sample);
        }
        let mut seen = BTreeSet::new();
        let mut pairs = Vec::new();
        for s in nis {
            if seen.insert(&s.key) {
                if let Some(&vl_sample) = vl_map.get(&s.key) {
                    pairs.push((vl_sample, &s.sample));
                }
            }
        }
        if !pairs.is_empty() {
            matched_by_id.insert(id.as_str(), pairs);
        }
    }

    let mut gen = Vec::new();
    let mut imp = Vec::new();
    for (i, id_i) in ids.iter().enumerate() {
        let Some(pairs_i) = matched_by_id.get(id_i.as_str()) else {
            continue;
        };
        if pairs_i.len() < 2 {
            continue;
        }
        let (e_vl, e_ni) = pairs_i[0];
        for &(p_vl, p_ni) in &pairs_i[1..] {
            gen.push((
                f64::from(cosine(&e_vl.emb, &p_vl.emb)),
                f64::from(cosine(&e_ni.emb, &p_ni.emb)),
            ));
        }
        for (j, id_j) in ids.iter().enumerate() {
            if i == j {
                continue;
            }
            if let Some(&(pv, pn)) = matched_by_id
                .get(id_j.as_str())
                .and_then(|pairs_j| pairs_j.first())
            {
                imp.push((
                    f64::from(cosine(&e_vl.emb, &pv.emb)),
                    f64::from(cosine(&e_ni.emb, &pn.emb)),
                ));
            }
        }
    }
    (gen, imp)
}

// ---------------------------------------------------------------------------
// Multi-template PSDA vs heuristic scaled_threshold + flat max evaluator
// ---------------------------------------------------------------------------

fn score_psda_q15_profile(
    params: &PsdaModelParams,
    gallery: &PsdaProfileGallery,
    probe: &[f32; PSDA_EMBED_DIM],
    probe_w: f64,
) -> Option<f64> {
    let mut slots = [[0.0f32; PSDA_EMBED_DIM]; PSDA_MAX_MODES];
    let mut active = [false; PSDA_MAX_MODES];
    for i in 0..PSDA_MAX_MODES {
        slots[i] = gallery.modes[i].unit_dir;
        active[i] = gallery.modes[i].active;
    }
    let bank = Q15PsdaSlotBank::<PSDA_MAX_MODES>::from_unit_slots(&slots, &active)?;
    let q_probe_vec = quantize_q15(probe)?;
    let q_probe: [i16; PSDA_EMBED_DIM] = q_probe_vec.0.as_slice().try_into().ok()?;
    let dots = ct_psda_dots_q30(&bank, &q_probe);
    let mut cosines = [0.0f64; PSDA_MAX_MODES];
    for i in 0..PSDA_MAX_MODES {
        cosines[i] = (dots[i] as f64) / (Q30_SCALE as f64);
    }
    let mu0_dot = params
        .prior_mu0
        .as_ref()
        .map_or(0.0, |m| dot_f32_512(m, probe));
    psda_profile_calibrated_llr_from_cosines(params, gallery, &cosines, probe_w, mu0_dot)
}

fn eval_multi_template_benchmark(
    identities: &[Vec<EmbedSample>],
    n_grid: &[usize],
    base_split_cos: f64,
    dataset_name: &str,
    overlap_warning: bool,
) -> Result<Value, String> {
    let multi_ids: Vec<&Vec<EmbedSample>> = identities.iter().filter(|v| v.len() >= 2).collect();
    if multi_ids.len() < 4 {
        return Err(format!(
            "{dataset_name}: fewer than 4 multi-scan identities"
        ));
    }
    // Deterministic even/odd interleaving preserves scan-count stratification (e.g. LFW
    // identities sorted by scan count split evenly across train and test for N = 1, 5, 10, 30).
    let mut train_ids: Vec<&Vec<EmbedSample>> = Vec::with_capacity(multi_ids.len().div_ceil(2));
    let mut test_ids: Vec<&Vec<EmbedSample>> = Vec::with_capacity(multi_ids.len() / 2);
    for (idx, id_scans) in multi_ids.into_iter().enumerate() {
        if idx % 2 == 0 {
            train_ids.push(id_scans);
        } else {
            test_ids.push(id_scans);
        }
    }

    let olver = OlverTable::s511();
    let fit_split_params = |split: &[&Vec<EmbedSample>]| -> Option<(PsdaModelParams, f64, f64)> {
        let vecs: Vec<Vec<[f32; PSDA_EMBED_DIM]>> = split
            .iter()
            .map(|s| s.iter().map(|e| e.emb).collect())
            .collect();
        let slices: Vec<&[[f32; PSDA_EMBED_DIM]]> = vecs.iter().map(Vec::as_slice).collect();
        let (prior_b, prior_mu0, w_em) = fit_psda_em(&slices, olver.clone(), 40, 1e-6)?;
        let norms: Vec<f64> = split
            .iter()
            .flat_map(|s| s.iter().map(|e| f64::from(e.pre_norm)))
            .filter(|v| v.is_finite() && *v > 1e-6)
            .collect();
        let med_norm = median_f64(&norms).unwrap_or(18.0);
        let q_map = QualityConcentrationMap {
            w_min: (0.45 * w_em).max(10.0),
            w_max: (1.45 * w_em).max(50.0),
            a_q: 0.25,
            b_q: -0.25 * med_norm,
            norm_clip_lo: (0.4 * med_norm).max(1.0),
            norm_clip_hi: (1.8 * med_norm).max(2.0),
            ..QualityConcentrationMap::default_shadow()
        };
        let params = PsdaModelParams {
            olver: olver.clone(),
            prior_b,
            prior_mu0: Some(prior_mu0),
            delta_log_bar_c_b: olver.delta_log_bar_c(prior_b),
            quality_map: q_map,
            calib_alpha: 1.0,
            calib_beta: 0.0,
        };
        Some((params, w_em, med_norm))
    };

    let w_for = |qmap: &QualityConcentrationMap, w_fallback: f64, sample: &EmbedSample| -> f64 {
        let cov = ProbeQualityCovariates {
            pre_norm: Some(sample.pre_norm),
            ..ProbeQualityCovariates::default()
        };
        let w = qmap.concentration(&cov);
        if w > 0.0 {
            w
        } else {
            w_fallback
        }
    };

    // 1. Out-of-fold 2-fold cross-fitting strictly inside `train_ids` eliminates in-sample
    //    `prior_mu0` self-projection bias when calibrating `calib_alpha`, `calib_beta`, and
    //    the fixed N=1 threshold, while remaining 100% subject-disjoint from `test_ids`.
    let mut tr_gen_cos = Vec::new();
    let mut tr_imp_cos = Vec::new();
    let mut tr_gen_raw = Vec::new();
    let mut tr_imp_raw = Vec::new();

    let mut score_oof_fold = |fit_fold: &[&Vec<EmbedSample>],
                              eval_fold: &[&Vec<EmbedSample>]|
     -> Result<(), String> {
        let (fold_params, fold_w_em, _) = fit_split_params(fit_fold)
            .ok_or_else(|| format!("{dataset_name}: OOF fit_psda_em failed"))?;
        for (i, id_i) in eval_fold.iter().enumerate() {
            let e0 = &id_i[0];
            let gal = build_dend_profile_gallery(
                &fold_params,
                &[(e0.emb, w_for(&fold_params.quality_map, fold_w_em, e0))],
                2.0,
            )
            .ok_or_else(|| format!("{dataset_name}: OOF gallery build failed"))?;
            for probe in id_i.iter().skip(1).take(4) {
                tr_gen_cos.push(f64::from(cosine(&e0.emb, &probe.emb)));
                let pw = w_for(&fold_params.quality_map, fold_w_em, probe);
                if let Some(raw_l) = score_psda_q15_profile(&fold_params, &gal, &probe.emb, pw) {
                    tr_gen_raw.push(raw_l);
                }
            }
            for (j, id_j) in eval_fold.iter().enumerate() {
                if i == j {
                    continue;
                }
                for probe in id_j.iter().take(4) {
                    tr_imp_cos.push(f64::from(cosine(&e0.emb, &probe.emb)));
                    let pw = w_for(&fold_params.quality_map, fold_w_em, probe);
                    if let Some(raw_l) = score_psda_q15_profile(&fold_params, &gal, &probe.emb, pw)
                    {
                        tr_imp_raw.push(raw_l);
                    }
                }
            }
        }
        Ok(())
    };

    if train_ids.len() < 4 {
        return Err(format!(
            "{dataset_name}: fewer than 4 training identities ({}) required for disjoint 2-fold OOF calibration",
            train_ids.len()
        ));
    }
    let mut fold_a = Vec::new();
    let mut fold_b = Vec::new();
    for (k, &s) in train_ids.iter().enumerate() {
        if k % 2 == 0 {
            fold_a.push(s);
        } else {
            fold_b.push(s);
        }
    }
    score_oof_fold(&fold_a, &fold_b)?;
    score_oof_fold(&fold_b, &fold_a)?;

    // 2. Fit final EM on full `train_ids` and attach OOF-calibrated logistic parameters.
    let (mut raw_params, w_em, med_norm) = fit_split_params(&train_ids)
        .ok_or_else(|| format!("{dataset_name}: fit_psda_em failed"))?;
    let prior_b = raw_params.prior_b;
    let q_map = raw_params.quality_map;

    let cal = fit_affine_logistic(&tr_gen_raw, &tr_imp_raw)
        .ok_or_else(|| format!("{dataset_name}: logistic calibration failed"))?;
    raw_params.calib_alpha = cal.slope();
    raw_params.calib_beta = cal.intercept();

    let tr_imp_cal: Vec<f64> = tr_imp_raw.iter().filter_map(|&v| cal.evaluate(v)).collect();
    let target_fmr = 1e-3;
    let base_cos_thr = fnmr_at_target_fmr(&tr_gen_cos, &tr_imp_cos, target_fmr)
        .map(|(_, t)| t as f32)
        .unwrap_or(0.45);
    let fixed_psda_thr = fnmr_at_target_fmr(
        &tr_gen_raw
            .iter()
            .filter_map(|&v| cal.evaluate(v))
            .collect::<Vec<_>>(),
        &tr_imp_cal,
        target_fmr,
    )
    .map(|(_, t)| t)
    .unwrap_or(4.0);

    // 3. Evaluate across N in n_grid on a CONSTANT held-out test gallery cohort and FIXED
    //    disjoint probe tail (`scans[max_n..]`) so identical subjects and identical probe sets
    //    are compared across every N with zero cohort shift or probe-pose confounding.
    let max_n = n_grid.iter().copied().max().unwrap_or(1);
    let constant_galleries: Vec<usize> = test_ids
        .iter()
        .enumerate()
        .filter(|(_, s)| s.len() > max_n)
        .map(|(i, _)| i)
        .collect();
    if constant_galleries.len() < 2 {
        return Err(format!(
            "{dataset_name}: fewer than 2 held-out test identities with > {max_n} scans"
        ));
    }

    let mut rows = Vec::new();
    let mut heur_fars = Vec::new();
    let mut psda_fars = Vec::new();
    let mut dend_fars = Vec::new();
    let mut psda_fnmr_1e3_le_heur_all_n = true;
    let mut dend_fnmr_1e3_le_heur_all_n = true;
    let mut total_test_imp_n1 = 0usize;

    for &n_tpl in n_grid {
        let mut g_max = Vec::new();
        let mut i_max = Vec::new();
        let mut g_psda = Vec::new();
        let mut i_psda = Vec::new();
        let mut g_dend = Vec::new();
        let mut i_dend = Vec::new();
        let mut dend_modes_sum = 0usize;

        for &gi in &constant_galleries {
            let scans = &test_ids[gi];
            let enroll = &scans[..n_tpl];
            let enroll_weighted: Vec<([f32; PSDA_EMBED_DIM], f64)> = enroll
                .iter()
                .map(|s| (s.emb, w_for(&q_map, w_em, s)))
                .collect();
            let gal_single = build_dend_profile_gallery(&raw_params, &enroll_weighted, 2.0)
                .ok_or_else(|| format!("{dataset_name}: test single gallery failed"))?;
            let gal_dend =
                build_dend_profile_gallery(&raw_params, &enroll_weighted, base_split_cos)
                    .ok_or_else(|| format!("{dataset_name}: test DEND gallery failed"))?;
            dend_modes_sum += usize::from(gal_dend.active_modes);

            let gen_probes = &scans[max_n..];
            for probe in gen_probes.iter().take(5) {
                let best_c = enroll
                    .iter()
                    .map(|e| f64::from(cosine(&e.emb, &probe.emb)))
                    .fold(f64::NEG_INFINITY, f64::max);
                g_max.push(best_c);
                let pw = w_for(&q_map, w_em, probe);
                if let Some(l) = score_psda_q15_profile(&raw_params, &gal_single, &probe.emb, pw) {
                    g_psda.push(l);
                }
                if let Some(l) = score_psda_q15_profile(&raw_params, &gal_dend, &probe.emb, pw) {
                    g_dend.push(l);
                }
            }

            for (tj, other) in test_ids.iter().enumerate() {
                if tj == gi {
                    continue;
                }
                for probe in other.iter().rev().take(2) {
                    let best_c = enroll
                        .iter()
                        .map(|e| f64::from(cosine(&e.emb, &probe.emb)))
                        .fold(f64::NEG_INFINITY, f64::max);
                    i_max.push(best_c);
                    let pw = w_for(&q_map, w_em, probe);
                    if let Some(l) =
                        score_psda_q15_profile(&raw_params, &gal_single, &probe.emb, pw)
                    {
                        i_psda.push(l);
                    }
                    if let Some(l) = score_psda_q15_profile(&raw_params, &gal_dend, &probe.emb, pw)
                    {
                        i_dend.push(l);
                    }
                }
            }
        }

        if n_tpl == 1 {
            total_test_imp_n1 = i_max.len();
        }
        let heur_thr = f64::from(scaled_threshold(base_cos_thr, n_tpl));
        let heur_far = i_max.iter().filter(|&&s| s > heur_thr).count() as f64 / i_max.len() as f64;
        let heur_fnmr_fixed =
            g_max.iter().filter(|&&s| s <= heur_thr).count() as f64 / g_max.len() as f64;
        let psda_far =
            i_psda.iter().filter(|&&s| s > fixed_psda_thr).count() as f64 / i_psda.len() as f64;
        let psda_fnmr_fixed =
            g_psda.iter().filter(|&&s| s <= fixed_psda_thr).count() as f64 / g_psda.len() as f64;
        let dend_far =
            i_dend.iter().filter(|&&s| s > fixed_psda_thr).count() as f64 / i_dend.len() as f64;
        let dend_fnmr_fixed =
            g_dend.iter().filter(|&&s| s <= fixed_psda_thr).count() as f64 / g_dend.len() as f64;

        let (heur_fnmr_1e3, _) = fnmr_at_target_fmr(&g_max, &i_max, 1e-3).unwrap_or((1.0, 0.0));
        let (psda_fnmr_1e3, _) = fnmr_at_target_fmr(&g_psda, &i_psda, 1e-3).unwrap_or((1.0, 0.0));
        let (dend_fnmr_1e3, _) = fnmr_at_target_fmr(&g_dend, &i_dend, 1e-3).unwrap_or((1.0, 0.0));

        heur_fars.push(heur_far);
        psda_fars.push(psda_far);
        dend_fars.push(dend_far);
        let row_psda_fnmr_ok = psda_fnmr_1e3 <= heur_fnmr_1e3 + 1e-12;
        let row_dend_fnmr_ok = dend_fnmr_1e3 <= heur_fnmr_1e3 + 1e-12;
        psda_fnmr_1e3_le_heur_all_n &= row_psda_fnmr_ok;
        dend_fnmr_1e3_le_heur_all_n &= row_dend_fnmr_ok;

        let psda_psr = evaluate_proper_scoring_rules(&g_psda, &i_psda, 0.01);
        let dend_psr = evaluate_proper_scoring_rules(&g_dend, &i_dend, 0.01);

        rows.push(json!({
            "n_templates": n_tpl,
            "eligible_test_identities": constant_galleries.len(),
            "n_genuine_trials": g_max.len(),
            "n_impostor_trials": i_max.len(),
            "mean_dend_modes": dend_modes_sum as f64 / constant_galleries.len() as f64,
            "heuristic_scaled_threshold": heur_thr,
            "heuristic_far_at_scaled_thr": heur_far,
            "heuristic_fnmr_at_scaled_thr": heur_fnmr_fixed,
            "heuristic_fnmr_at_fmr_1e3": heur_fnmr_1e3,
            "heuristic_eer": json_opt(eer_from_scores(&g_max, &i_max)),
            "psda_fixed_thr": fixed_psda_thr,
            "psda_far_at_fixed_thr": psda_far,
            "psda_fnmr_at_fixed_thr": psda_fnmr_fixed,
            "psda_fnmr_at_fmr_1e3": psda_fnmr_1e3,
            "psda_fnmr_1e3_le_heuristic": row_psda_fnmr_ok,
            "psda_eer": json_opt(eer_from_scores(&g_psda, &i_psda)),
            "psda_psr": psda_psr.as_ref().map(psr_json),
            "dend_far_at_fixed_thr": dend_far,
            "dend_fnmr_at_fixed_thr": dend_fnmr_fixed,
            "dend_fnmr_at_fmr_1e3": dend_fnmr_1e3,
            "dend_fnmr_1e3_le_heuristic": row_dend_fnmr_ok,
            "dend_eer": json_opt(eer_from_scores(&g_dend, &i_dend)),
            "dend_psr": dend_psr.as_ref().map(psr_json),
        }));
    }

    let span = |xs: &[f64]| -> f64 {
        if xs.is_empty() {
            return f64::NAN;
        }
        let lo = xs.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        hi - lo
    };
    let upward_leak = |xs: &[f64]| -> f64 {
        if xs.len() < 2 {
            return 0.0;
        }
        let base = xs[0];
        xs[1..]
            .iter()
            .copied()
            .map(|v| (v - base).max(0.0))
            .fold(0.0, f64::max)
    };
    let heur_far_span = span(&heur_fars);
    let psda_far_span = span(&psda_fars);
    let dend_far_span = span(&dend_fars);
    let heur_upward_leak = upward_leak(&heur_fars);
    let psda_upward_leak = upward_leak(&psda_fars);
    let dend_upward_leak = upward_leak(&dend_fars);

    let khazem_floor = if test_ids.len() >= 2 {
        let m = test_ids.len() as f64;
        (2.0 * (2.0 * m + 1.0)) / ((m + 1.0) * (m + 2.0))
    } else {
        1.0
    };

    Ok(json!({
        "dataset": dataset_name,
        "train_identities": train_ids.len(),
        "test_identities": test_ids.len(),
        "constant_gallery_cohort_size": constant_galleries.len(),
        "fixed_probe_tail_start_index": max_n,
        "em_prior_b": prior_b,
        "em_within_w": w_em,
        "calib_alpha": raw_params.calib_alpha,
        "calib_beta": raw_params.calib_beta,
        "train_median_pre_norm": med_norm,
        "heuristic_base_cos_thr": base_cos_thr,
        "psda_fixed_llr_thr": fixed_psda_thr,
        "heuristic_far_span_across_n": heur_far_span,
        "psda_far_span_across_n": psda_far_span,
        "dend_far_span_across_n": dend_far_span,
        "heuristic_upward_far_leak": heur_upward_leak,
        "psda_upward_far_leak": psda_upward_leak,
        "dend_upward_far_leak": dend_upward_leak,
        "psda_flatter_or_equal_far": psda_far_span <= heur_far_span + 1e-12,
        "dend_flatter_or_equal_far": dend_far_span <= heur_far_span + 1e-12,
        "psda_zero_upward_far_leak": psda_upward_leak <= heur_upward_leak + 1e-12,
        "psda_fnmr_1e3_le_heuristic": psda_fnmr_1e3_le_heur_all_n,
        "dend_fnmr_1e3_le_heuristic": dend_fnmr_1e3_le_heur_all_n,
        "iso_rule_of_30_min_pairs_fmr_1e3": 30_000,
        "iso_rule_of_30_min_pairs_fmr_1e4": 300_000,
        "n1_impostor_pairs": total_test_imp_n1,
        "khazem_identity_min_alpha_test": khazem_floor,
        "dai_2026_overlap_warning": if overlap_warning {
            "celebrity_web_dataset_unaudited_overlap_with_glintr100_see_dai_2026_arxiv_2611_29629"
        } else {
            "controlled_lab_or_synthetic_dataset_low_expected_web_overlap"
        },
        "by_n": rows,
    }))
}

// ---------------------------------------------------------------------------
// Gate 3.1: PSDA vMF & Q15 Fidelity
// ---------------------------------------------------------------------------

fn run_gate_3_1_psda(
    seed: u64,
    synthetic: bool,
    datasets_root: &Path,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
    max_per_id: usize,
) -> Result<Value, String> {
    let mut rng = SplitMix64::new(seed ^ 0x3100_0001);

    // 1. Olver accuracy table (nu = 255 & nu = 16), hypot overflow guard, Sra Newton round-trip.
    let s511 = OlverTable::s511();
    let built_255 = OlverTable::for_nu(255.0).ok_or("OlverTable::for_nu(255.0) failed")?;
    let built_16 = OlverTable::for_nu(16.0).ok_or("OlverTable::for_nu(16.0) failed")?;

    let mut max_rel_255 = 0.0_f64;
    let mut max_a_err_255 = 0.0_f64;
    for &(k, ref_d, ref_a) in REF_NU_255 {
        let got_d = s511.delta_log_bar_c(k);
        let got_d_built = built_255.delta_log_bar_c(k);
        let rel = if ref_d == 0.0 {
            got_d.abs().max(got_d_built.abs())
        } else {
            ((got_d - ref_d).abs() / ref_d.abs()).max((got_d_built - ref_d).abs() / ref_d.abs())
        };
        max_rel_255 = max_rel_255.max(rel);
        max_a_err_255 = max_a_err_255.max((s511.bessel_ratio_a(k) - ref_a).abs());
    }

    let mut max_rel_16 = 0.0_f64;
    let mut max_a_err_16 = 0.0_f64;
    for &(k, ref_d, ref_a) in REF_NU_16 {
        let got_d = built_16.delta_log_bar_c(k);
        let rel = if ref_d == 0.0 {
            got_d.abs()
        } else {
            (got_d - ref_d).abs() / ref_d.abs()
        };
        max_rel_16 = max_rel_16.max(rel);
        max_a_err_16 = max_a_err_16.max((built_16.bessel_ratio_a(k) - ref_a).abs());
    }

    let huge_delta = s511.delta_log_bar_c(1e200);
    let huge_a = s511.bessel_ratio_a(1e200);
    let hypot_ok =
        huge_delta.is_finite() && huge_delta > 0.0 && huge_a.is_finite() && huge_a <= 1.0;

    let mut max_inv_err = 0.0_f64;
    for tbl in [&s511, &built_16] {
        for &r_bar in &[1e-4, 0.05, 0.25, 0.5, 0.9, 0.9999] {
            let k = tbl
                .invert_bessel_ratio(r_bar)
                .ok_or("invert_bessel_ratio returned None")?;
            max_inv_err = max_inv_err.max((tbl.bessel_ratio_a(k) - r_bar).abs());
        }
    }

    // 2. Edge guards (R_e = R_p = 0, |c| > 1.0).
    let params_iso = PsdaModelParams::default_s511_shadow();
    let empty_mode = PsdaModeStat::inactive();
    let rp0_ok =
        psda_mode_llr_from_cosine(&params_iso, &empty_mode, 0.0, 0.0, 0.0, 0.0, 0.5) == Some(0.0);
    let active_mode = PsdaModeStat {
        unit_dir: rng.random_unit_512(),
        r_e: 400.0,
        delta_log_bar_c_re: s511.delta_log_bar_c(400.0),
        log_weight: 0.0,
        scan_count: 4,
        active: true,
    };
    let d_rp = s511.delta_log_bar_c(250.0);
    let c_pos_clamped =
        psda_mode_llr_from_cosine(&params_iso, &active_mode, 250.0, 250.0, d_rp, 0.0, 1.005)
            == psda_mode_llr_from_cosine(&params_iso, &active_mode, 250.0, 250.0, d_rp, 0.0, 1.0);
    let c_neg_clamped =
        psda_mode_llr_from_cosine(&params_iso, &active_mode, 250.0, 250.0, d_rp, 0.0, -1.005)
            == psda_mode_llr_from_cosine(&params_iso, &active_mode, 250.0, 250.0, d_rp, 0.0, -1.0);
    let edge_guards_ok = rp0_ok && c_pos_clamped && c_neg_clamped;

    // 3. Q15 fidelity across 12-slot bank (`ct_psda_dots_q30::<12>` emitted for objdump audit).
    let w_q15 = 1000.0_f64;
    let d_w = s511.delta_log_bar_c(w_q15);
    let mut cos_sq_sum = 0.0_f64;
    let mut llr_sq_sum = 0.0_f64;
    let mut n_q15_pairs = 0usize;
    let mut slots_12 = [[0.0f32; PSDA_EMBED_DIM]; ACCOUNT_SLOTS];
    let active_12 = [true; ACCOUNT_SLOTS];
    for _batch in 0..167 {
        for slot in &mut slots_12 {
            *slot = rng.random_unit_512();
        }
        let bank = Q15PsdaSlotBank::<ACCOUNT_SLOTS>::from_unit_slots(&slots_12, &active_12)
            .ok_or("Q15PsdaSlotBank::<12>::from_unit_slots failed")?;
        let probe = rng.random_unit_512();
        let q_probe_vec = quantize_q15(&probe).ok_or("quantize_q15 failed")?;
        let q_probe: [i16; PSDA_EMBED_DIM] = q_probe_vec
            .0
            .as_slice()
            .try_into()
            .map_err(|_| "q_probe len mismatch")?;
        let dots = black_box(ct_psda_dots_q30::<ACCOUNT_SLOTS>(
            black_box(&bank),
            black_box(&q_probe),
        ));
        for s in 0..ACCOUNT_SLOTS {
            let c_exact = dot_f32_512(&slots_12[s], &probe);
            let c_q15 = (dots[s] as f64) / (Q30_SCALE as f64);
            let dc = c_q15 - c_exact;
            cos_sq_sum += dc * dc;

            let m_stat = PsdaModeStat {
                unit_dir: slots_12[s],
                r_e: w_q15,
                delta_log_bar_c_re: d_w,
                log_weight: 0.0,
                scan_count: 1,
                active: true,
            };
            let llr_exact =
                psda_mode_llr_from_cosine(&params_iso, &m_stat, w_q15, w_q15, d_w, 0.0, c_exact)
                    .ok_or("exact LLR failed")?;
            let llr_q15 =
                psda_mode_llr_from_cosine(&params_iso, &m_stat, w_q15, w_q15, d_w, 0.0, c_q15)
                    .ok_or("q15 LLR failed")?;
            let dl = llr_q15 - llr_exact;
            llr_sq_sum += dl * dl;
            n_q15_pairs += 1;
        }
    }
    let q15_cos_rms = (cos_sq_sum / n_q15_pairs as f64).sqrt();
    let q15_llr_rms = (llr_sq_sum / n_q15_pairs as f64).sqrt();

    // 4. Centered-OFIQ quality shrinkage, SO(512) invariance, account aggregation.
    let qmap = QualityConcentrationMap::default_shadow();
    let w_none = qmap.concentration(&ProbeQualityCovariates {
        pre_norm: Some(18.0),
        ofiq_sharpness: None,
        arcface_pose_utility: None,
        ofiq_illumination: None,
    });
    let w_ref = qmap.concentration(&ProbeQualityCovariates {
        pre_norm: Some(18.0),
        ofiq_sharpness: Some(qmap.ref_sharpness as f32),
        arcface_pose_utility: Some(qmap.ref_pose as f32),
        ofiq_illumination: Some(qmap.ref_illum as f32),
    });
    let none_ofiq_zero_penalty = w_none.to_bits() == w_ref.to_bits() && w_none > qmap.w_min;
    let bad_norms_zero = [None, Some(0.0), Some(1e-7), Some(-1.0), Some(f32::NAN)]
        .iter()
        .all(|&pn| {
            qmap.concentration(&ProbeQualityCovariates {
                pre_norm: pn,
                ofiq_sharpness: Some(0.9),
                arcface_pose_utility: Some(0.95),
                ofiq_illumination: Some(0.9),
            }) == 0.0
        });
    let sample_gal = build_dend_profile_gallery(
        &params_iso,
        &[
            (rng.random_unit_512(), 250.0),
            (rng.random_unit_512(), 250.0),
        ],
        0.9,
    )
    .ok_or("sample gallery failed")?;
    let zero_w_llr_zero = psda_profile_calibrated_llr_from_cosines(
        &params_iso,
        &sample_gal,
        &[0.95, 0.0, 0.0, 0.0],
        0.0,
        0.0,
    ) == Some(0.0);

    // SO(512) orthogonal rotation invariance check.
    let u1 = rng.random_unit_512();
    let raw_u2 = rng.random_unit_512();
    let proj = dot_f32_512(&u1, &raw_u2);
    let u2_arr = mix_unit_512(&raw_u2, &u1, 1.0, -proj);
    let theta = 0.65_f64;
    let cal_so = IsometricCalibration::GeodesicTransportV1 {
        u1: u1.to_vec(),
        u2: u2_arr.to_vec(),
        cos_theta: theta.cos() as f32,
        sin_theta: theta.sin() as f32,
        theta_rad: theta as f32,
        fitted_pairs: 6,
    };
    let rot_512 = |v: &[f32; PSDA_EMBED_DIM]| -> Result<[f32; PSDA_EMBED_DIM], String> {
        let out = cal_so
            .apply(v)
            .ok_or_else(|| "SO(512) apply failed".to_string())?;
        out.as_slice()
            .try_into()
            .map_err(|_| "SO(512) len mismatch".to_string())
    };
    let base_e = rng.random_unit_512();
    let probe_e = mix_unit_512(&base_e, &rng.random_unit_512(), 0.9, 0.1);
    let gal_orig =
        build_dend_profile_gallery(&params_iso, &[(base_e, 240.0)], 0.5).ok_or("so512 orig gal")?;
    let gal_rot = build_dend_profile_gallery(&params_iso, &[(rot_512(&base_e)?, 240.0)], 0.5)
        .ok_or("so512 rot gal")?;
    let rot_probe = rot_512(&probe_e)?;
    let exact_cos_orig = [
        dot_f32_512(&gal_orig.modes[0].unit_dir, &probe_e),
        0.0,
        0.0,
        0.0,
    ];
    let exact_cos_rot = [
        dot_f32_512(&gal_rot.modes[0].unit_dir, &rot_probe),
        0.0,
        0.0,
        0.0,
    ];
    let llr_orig_exact = psda_profile_calibrated_llr_from_cosines(
        &params_iso,
        &gal_orig,
        &exact_cos_orig,
        240.0,
        0.0,
    )
    .ok_or("so512 exact orig score")?;
    let llr_rot_exact =
        psda_profile_calibrated_llr_from_cosines(&params_iso, &gal_rot, &exact_cos_rot, 240.0, 0.0)
            .ok_or("so512 exact rot score")?;
    let so512_delta = (llr_rot_exact - llr_orig_exact).abs();
    let llr_orig_q15 = score_psda_q15_profile(&params_iso, &gal_orig, &probe_e, 240.0)
        .ok_or("so512 orig q15 score")?;
    let llr_rot_q15 = score_psda_q15_profile(&params_iso, &gal_rot, &rot_probe, 240.0)
        .ok_or("so512 rot q15 score")?;
    let so512_q15_delta = (llr_rot_q15 - llr_orig_q15).abs();
    let acc_mix = psda_account_llr(&[8.0, 2.0, -1.0], false).ok_or("acc_mix")?;
    let acc_max = psda_account_llr(&[8.0, 2.0, -1.0], true).ok_or("acc_max")?;
    let account_agg_ok = acc_mix >= acc_max - 1e-12 && acc_mix <= 8.0 + 1e-12;

    // 5. Synthetic multi-template N in {1, 5, 10, 30} evaluation in a realistic collapsed
    //    effective subspace (d_eff = 64 inside S^511) with quality variation and bimodal modes.
    let rand_subspace_512 = |rng: &mut SplitMix64, d_eff: usize| -> [f32; PSDA_EMBED_DIM] {
        let mut raw = [0.0f64; PSDA_EMBED_DIM];
        let mut norm_sq = 0.0f64;
        for slot in raw.iter_mut().take(d_eff) {
            let v = rng.next_normal();
            *slot = v;
            norm_sq += v * v;
        }
        let inv = 1.0 / norm_sq.sqrt().max(1e-12);
        let mut out = [0.0f32; PSDA_EMBED_DIM];
        for (dst, &v) in out.iter_mut().zip(raw.iter()).take(d_eff) {
            *dst = (v * inv) as f32;
        }
        out
    };
    let d_eff = 64usize;
    let mu0_syn = rand_subspace_512(&mut rng, d_eff);
    let mut syn_ids: Vec<Vec<EmbedSample>> = Vec::with_capacity(80);
    for _s in 0..80usize {
        let z_base = mix_unit_512(&mu0_syn, &rand_subspace_512(&mut rng, d_eff), 0.25, 0.97);
        let z_mode2 = mix_unit_512(&z_base, &rand_subspace_512(&mut rng, d_eff), 0.85, 0.52);
        let mut scans = Vec::with_capacity(35);
        for k in 0..35usize {
            let center = if k % 3 == 0 { &z_mode2 } else { &z_base };
            let low_q = k % 4 == 3;
            let noise_w = if low_q { 1.35 } else { 0.82 };
            let pre_norm = if low_q { 10.5 } else { 24.0 };
            let emb = mix_unit_512(center, &rand_subspace_512(&mut rng, d_eff), 1.0, noise_w);
            scans.push(EmbedSample {
                emb,
                pre_norm: pre_norm as f32,
            });
        }
        syn_ids.push(scans);
    }
    let syn_multi = eval_multi_template_benchmark(
        &syn_ids,
        &[1, 5, 10, 30],
        0.35,
        "synthetic_vmf_s511",
        false,
    )?;
    let syn_multi_ok = syn_multi["psda_flatter_or_equal_far"]
        .as_bool()
        .unwrap_or(false)
        && syn_multi["psda_fnmr_1e3_le_heuristic"]
            .as_bool()
            .unwrap_or(false);

    // 6. Real datasets (when !synthetic).
    let mut real_map = Map::new();
    let mut real_multi_ok = true;
    if !synthetic {
        let Some(m) = models else {
            return Err("VisionModels required for real Gate 3.1 evaluation".to_string());
        };

        // 6a. LFW (32 IDs >= 31 images for N in {1,5,10,30} + up to 68 extra IDs >= 2).
        let lfw_dir = datasets_root
            .join("lfw")
            .join("lfw-deepfunneled")
            .join("lfw-deepfunneled");
        let mut lfw_dirs_with_counts: Vec<(usize, PathBuf)> = Vec::new();
        for d in list_sorted_dirs(&lfw_dir)? {
            let imgs = list_sorted_images(&d, &["jpg", "jpeg"])?;
            if imgs.len() >= 2 {
                lfw_dirs_with_counts.push((imgs.len(), d));
            }
        }
        lfw_dirs_with_counts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let lfw_id_cap = if max_per_id == usize::MAX {
            lfw_dirs_with_counts.len()
        } else {
            100.min(lfw_dirs_with_counts.len())
        };
        let mut lfw_ids: Vec<Vec<EmbedSample>> = Vec::new();
        for (count, d) in lfw_dirs_with_counts.into_iter().take(lfw_id_cap) {
            let imgs = list_sorted_images(&d, &["jpg", "jpeg"])?;
            let per_id_cap = if count >= 31 {
                max_per_id.max(33).min(imgs.len())
            } else {
                max_per_id.min(imgs.len())
            };
            let idxs = evenly_spaced_indices(imgs.len(), per_id_cap);
            let picked: Vec<PathBuf> = idxs.into_iter().map(|i| imgs[i].clone()).collect();
            let decoded = load_images_chunked(&picked, 64);
            let mut samples = Vec::new();
            for img in decoded.into_iter().flatten() {
                if let Some((emb, pre_norm)) = m.embed_frame(&img, true) {
                    samples.push(EmbedSample { emb, pre_norm });
                }
            }
            if samples.len() >= 2 {
                lfw_ids.push(samples);
            }
        }
        let lfw_res =
            eval_multi_template_benchmark(&lfw_ids, &[1, 5, 10, 30], 0.30, "lfw_rgb", true)?;
        real_map.insert("lfw".to_string(), lfw_res);

        // 6b. CFP-W (frontal + profile pose diversity): load all 10 frontal + 4 profile images,
        //     interleave the enrollment prefix (`8` frontal + `2` profile) and place a fixed
        //     pose-balanced probe tail (`2` frontal + `2` profile) at indices `10..14` so every
        //     N in {1, 5, 10} evaluates the exact same 50% frontal / 50% profile probe set.
        let cfp_dir = datasets_root.join("cfpw").join("Data").join("Images");
        let cfp_dirs = list_sorted_dirs(&cfp_dir)?;
        let cfp_cap = if max_per_id == usize::MAX {
            cfp_dirs.len()
        } else {
            60.min(cfp_dirs.len())
        };
        let cfp_idxs = evenly_spaced_indices(cfp_dirs.len(), cfp_cap);
        let mut cfp_ids: Vec<Vec<EmbedSample>> = Vec::new();
        for si in cfp_idxs {
            let front = list_sorted_images(&cfp_dirs[si].join("frontal"), &["jpg", "jpeg"])?;
            let prof = list_sorted_images(&cfp_dirs[si].join("profile"), &["jpg", "jpeg"])?;
            let f_paths: Vec<PathBuf> = evenly_spaced_indices(front.len(), front.len().min(10))
                .into_iter()
                .map(|i| front[i].clone())
                .collect();
            let p_paths: Vec<PathBuf> = evenly_spaced_indices(prof.len(), prof.len().min(4))
                .into_iter()
                .map(|i| prof[i].clone())
                .collect();
            let mut f_samples = Vec::new();
            for img in load_images_chunked(&f_paths, 64).into_iter().flatten() {
                if let Some((emb, pre_norm)) = m.embed_frame(&img, true) {
                    f_samples.push(EmbedSample { emb, pre_norm });
                }
            }
            let mut p_samples = Vec::new();
            for img in load_images_chunked(&p_paths, 64).into_iter().flatten() {
                if let Some((emb, pre_norm)) = m.embed_frame(&img, true) {
                    p_samples.push(EmbedSample { emb, pre_norm });
                }
            }
            if f_samples.len() >= 4 && p_samples.len() >= 3 {
                // Reserve last 2 frontal + last 2 profile as the invariant pose-balanced probe tail.
                let mut probe_tail = Vec::with_capacity(4);
                let f_split = f_samples.len() - 2;
                let p_split = p_samples.len() - 2;
                let f_probes: Vec<EmbedSample> = f_samples.drain(f_split..).collect();
                let p_probes: Vec<EmbedSample> = p_samples.drain(p_split..).collect();
                for (fp, pp) in f_probes.into_iter().zip(p_probes.into_iter()) {
                    probe_tail.push(fp);
                    probe_tail.push(pp);
                }
                // Interleave remaining frontal + profile scans for enrollment prefix.
                let mut ordered = Vec::with_capacity(f_samples.len() + p_samples.len() + 4);
                let mut f_it = f_samples.into_iter();
                let mut p_it = p_samples.into_iter();
                loop {
                    let mut pushed = false;
                    for _ in 0..3 {
                        if let Some(fs) = f_it.next() {
                            ordered.push(fs);
                            pushed = true;
                        }
                    }
                    if let Some(ps) = p_it.next() {
                        ordered.push(ps);
                        pushed = true;
                    }
                    if !pushed {
                        break;
                    }
                }
                // Require a complete 10-sample enrollment prefix before appending the
                // reserved 4-image (2 frontal + 2 profile) probe tail so `scans[10..]`
                // matches the exact 2:2 frontal/profile probe set at `max_n = 10`.
                if ordered.len() >= 10 {
                    ordered.truncate(10);
                    ordered.extend(probe_tail);
                    cfp_ids.push(ordered);
                }
            }
        }
        let cfp_res = eval_multi_template_benchmark(
            &cfp_ids,
            &[1, 5, 10],
            0.25,
            "cfpw_rgb_frontal_profile",
            true,
        )?;
        real_map.insert("cfpw".to_string(), cfp_res);

        // 6c. CBSR NIR (all 197 IDs, pure-Rust BMP, plain embed_with_norm; >= 12 scans for fixed probes).
        let cbsr_dir = datasets_root
            .join("cbsr_nir")
            .join("NIR_face_dataset")
            .join("NIR_face_dataset");
        let cbsr_files = list_sorted_images(&cbsr_dir, &["bmp"])?;
        let mut cbsr_by_id: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for p in cbsr_files {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let subj = name.split('-').next().unwrap_or(&name).to_string();
            cbsr_by_id.entry(subj).or_default().push(p);
        }
        let mut cbsr_ids: Vec<Vec<EmbedSample>> = Vec::with_capacity(cbsr_by_id.len());
        let cbsr_per_id = max_per_id.clamp(12, 20);
        for (_, paths) in cbsr_by_id {
            let idxs = evenly_spaced_indices(paths.len(), cbsr_per_id);
            let mut samples = Vec::new();
            for i in idxs {
                if let Ok(img) = load_image_single(&paths[i]) {
                    if let Some((emb, pre_norm)) = m.embed_frame(&img, false) {
                        samples.push(EmbedSample { emb, pre_norm });
                    }
                }
            }
            if samples.len() >= 2 {
                cbsr_ids.push(samples);
            }
        }
        let cbsr_res =
            eval_multi_template_benchmark(&cbsr_ids, &[1, 5, 10], 0.25, "cbsr_nir", false)?;
        real_map.insert("cbsr_nir".to_string(), cbsr_res);

        // 6d. OULU-CASIA NIR (79 non-twin IDs isolating identical twins P001/P043).
        cache.ensure_oulu_identity(datasets_root, m, max_per_id)?;
        let twin_cos_ni = match (
            cache.oulu_ni_by_id.get("P001"),
            cache.oulu_ni_by_id.get("P043"),
        ) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                let mut cs = Vec::new();
                for sa in a {
                    for sb in b {
                        cs.push(f64::from(cosine(&sa.sample.emb, &sb.sample.emb)));
                    }
                }
                mean_f64(&cs)
            }
            _ => None,
        };
        let twin_cos_vl = match (
            cache.oulu_vl_by_id.get("P001"),
            cache.oulu_vl_by_id.get("P043"),
        ) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                let mut cs = Vec::new();
                for sa in a {
                    for sb in b {
                        cs.push(f64::from(cosine(&sa.sample.emb, &sb.sample.emb)));
                    }
                }
                mean_f64(&cs)
            }
            _ => None,
        };
        let oulu_ni_nontwin: Vec<Vec<EmbedSample>> = cache
            .oulu_ni_by_id
            .iter()
            .filter(|(k, _)| k.as_str() != "P043")
            .map(|(_, v)| v.iter().map(|s| s.sample.clone()).collect())
            .collect();
        let oulu_res = eval_multi_template_benchmark(
            &oulu_ni_nontwin,
            &[1, 5, 8],
            0.25,
            "oulu_casia_nir_ni_79_nontwin",
            false,
        )?;
        real_map.insert(
            "oulu_casia_nir".to_string(),
            json!({
                "total_identities_on_disk": cache.oulu_ni_by_id.len(),
                "non_twin_identities_evaluated": oulu_ni_nontwin.len(),
                "isolated_twin_pair": {
                    "ids": ["P001", "P043"],
                    "excluded_from_nontwin_impostors": "P043",
                    "ni_mean_cosine": json_opt(twin_cos_ni),
                    "vl_mean_cosine": json_opt(twin_cos_vl),
                },
                "ni_multi_template": oulu_res,
            }),
        );

        // 6e. aligned_fr_bundle (calfw, cplfw, agedb_30; already 112x112 24-bit BMPs).
        let bundle_root = datasets_root.join("aligned_fr_bundle");
        let mut bundle_map = Map::new();
        let pair_cap_per_class = if max_per_id == usize::MAX { 3000 } else { 300 };
        for (name, ann_file) in [
            ("calfw", "calfw_ann.txt"),
            ("cplfw", "cplfw_ann.txt"),
            ("agedb_30", "agedb_30_ann.txt"),
        ] {
            let ann_path = bundle_root.join(ann_file);
            let file = fs::File::open(&ann_path)
                .map_err(|e| format!("open {}: {e}", ann_path.display()))?;
            let mut pos_pairs = Vec::new();
            let mut neg_pairs = Vec::new();
            for line_res in BufReader::new(file).lines() {
                let line = line_res.map_err(|e| format!("read {ann_file}: {e}"))?;
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() == 3 {
                    if parts[0] == "1" {
                        pos_pairs.push((parts[1].to_string(), parts[2].to_string()));
                    } else if parts[0] == "0" {
                        neg_pairs.push((parts[1].to_string(), parts[2].to_string()));
                    }
                }
            }
            let pos_idxs = evenly_spaced_indices(pos_pairs.len(), pair_cap_per_class);
            let neg_idxs = evenly_spaced_indices(neg_pairs.len(), pair_cap_per_class);
            let mut embed_cache: BTreeMap<String, ([f32; 512], f32)> = BTreeMap::new();
            let mut get_chip = |rel: &str| -> Option<([f32; 512], f32)> {
                if let Some(&cached) = embed_cache.get(rel) {
                    return Some(cached);
                }
                let img = load_image_single(&bundle_root.join(rel)).ok()?;
                if img.width != 112 || img.height != 112 {
                    return None;
                }
                let res = m.embed.embed_tta_with_norm(&img.rgb).ok()?;
                embed_cache.insert(rel.to_string(), res);
                Some(res)
            };
            let mut gen_cos = Vec::new();
            let mut imp_cos = Vec::new();
            let mut gen_norms = Vec::new();
            let mut imp_norms = Vec::new();
            let mut gen_psda_raw = Vec::new();
            let mut imp_psda_raw = Vec::new();

            let mut collect_pairs = |pairs: &[(String, String)],
                                     idxs: &[usize],
                                     cos_out: &mut Vec<f64>,
                                     norm_out: &mut Vec<f64>,
                                     psda_out: &mut Vec<f64>| {
                for &idx in idxs {
                    let (ref a_rel, ref b_rel) = pairs[idx];
                    if let (Some((ea, na)), Some((eb, nb))) = (get_chip(a_rel), get_chip(b_rel)) {
                        let c = f64::from(cosine(&ea, &eb));
                        let wa = qmap.concentration(&ProbeQualityCovariates {
                            pre_norm: Some(na),
                            ..ProbeQualityCovariates::default()
                        });
                        let wb = qmap.concentration(&ProbeQualityCovariates {
                            pre_norm: Some(nb),
                            ..ProbeQualityCovariates::default()
                        });
                        let mode_a = PsdaModeStat {
                            unit_dir: ea,
                            r_e: wa,
                            delta_log_bar_c_re: s511.delta_log_bar_c(wa),
                            log_weight: 0.0,
                            scan_count: 1,
                            active: true,
                        };
                        let d_wb = s511.delta_log_bar_c(wb);
                        if let Some(raw_l) =
                            psda_mode_llr_from_cosine(&params_iso, &mode_a, wb, wb, d_wb, 0.0, c)
                        {
                            cos_out.push(c);
                            norm_out.push(f64::from(na.min(nb)));
                            psda_out.push(raw_l);
                        }
                    }
                }
            };
            collect_pairs(
                &pos_pairs,
                &pos_idxs,
                &mut gen_cos,
                &mut gen_norms,
                &mut gen_psda_raw,
            );
            collect_pairs(
                &neg_pairs,
                &neg_idxs,
                &mut imp_cos,
                &mut imp_norms,
                &mut imp_psda_raw,
            );

            // Half-split calibration -> test for proper scoring rules.
            let mid_g = gen_cos.len() / 2;
            let mid_i = imp_cos.len() / 2;
            let cal_cos = fit_affine_logistic(&gen_cos[..mid_g], &imp_cos[..mid_i]);
            let cal_psda = fit_affine_logistic(&gen_psda_raw[..mid_g], &imp_psda_raw[..mid_i]);
            let psr_cos = cal_cos.and_then(|c| {
                let tg: Vec<f64> = gen_cos[mid_g..]
                    .iter()
                    .filter_map(|&v| c.evaluate(v))
                    .collect();
                let ti: Vec<f64> = imp_cos[mid_i..]
                    .iter()
                    .filter_map(|&v| c.evaluate(v))
                    .collect();
                evaluate_proper_scoring_rules(&tg, &ti, 0.01)
            });
            let psr_psda = cal_psda.and_then(|c| {
                let tg: Vec<f64> = gen_psda_raw[mid_g..]
                    .iter()
                    .filter_map(|&v| c.evaluate(v))
                    .collect();
                let ti: Vec<f64> = imp_psda_raw[mid_i..]
                    .iter()
                    .filter_map(|&v| c.evaluate(v))
                    .collect();
                evaluate_proper_scoring_rules(&tg, &ti, 0.01)
            });
            bundle_map.insert(
                name.to_string(),
                json!({
                    "pairs_evaluated_pos": gen_cos.len(),
                    "pairs_evaluated_neg": imp_cos.len(),
                    "pre_norm_genuine_r": json_opt(pearson_r(&gen_norms, &gen_cos)),
                    "pre_norm_impostor_r": json_opt(pearson_r(&imp_norms, &imp_cos)),
                    "cosine_eer": json_opt(eer_from_scores(&gen_cos, &imp_cos)),
                    "psda_eer": json_opt(eer_from_scores(&gen_psda_raw, &imp_psda_raw)),
                    "cosine_fnmr_at_fmr_1e2": json_opt(fnmr_at_target_fmr(&gen_cos, &imp_cos, 1e-2).map(|x| x.0)),
                    "psda_fnmr_at_fmr_1e2": json_opt(fnmr_at_target_fmr(&gen_psda_raw, &imp_psda_raw, 1e-2).map(|x| x.0)),
                    "cosine_psr_test_half": psr_cos.as_ref().map(psr_json),
                    "psda_psr_test_half": psr_psda.as_ref().map(psr_json),
                    "dai_2026_overlap_warning": "celebrity_web_dataset_unaudited_overlap_with_glintr100",
                }),
            );
        }
        real_map.insert("aligned_fr_bundle".to_string(), Value::Object(bundle_map));

        // Gate ALL four real multi-template benchmarks (fail closed if any dataset is absent
        // or fails strict FAR-span / per-N FNMR criteria; both criteria must hold for the
        // same scoring method rather than mixing FAR from one method with FNMR from another).
        let eval_ds_ok = |ds: Option<&Value>| -> bool {
            let Some(v) = ds else {
                return false;
            };
            let psda_ok = v["psda_flatter_or_equal_far"].as_bool().unwrap_or(false)
                && v["psda_fnmr_1e3_le_heuristic"].as_bool().unwrap_or(false);
            let dend_ok = v["dend_flatter_or_equal_far"].as_bool().unwrap_or(false)
                && v["dend_fnmr_1e3_le_heuristic"].as_bool().unwrap_or(false);
            psda_ok || dend_ok
        };
        let lfw_ok = eval_ds_ok(real_map.get("lfw"));
        let cfpw_ok = eval_ds_ok(real_map.get("cfpw"));
        let cbsr_ok = eval_ds_ok(real_map.get("cbsr_nir"));
        let oulu_ok = eval_ds_ok(
            real_map
                .get("oulu_casia_nir")
                .and_then(|v| v.get("ni_multi_template")),
        );
        real_multi_ok = lfw_ok && cfpw_ok && cbsr_ok && oulu_ok;
        real_map.insert(
            "multi_template_gate_summary".to_string(),
            json!({
                "lfw_pass": lfw_ok,
                "cfpw_pass": cfpw_ok,
                "cbsr_nir_pass": cbsr_ok,
                "oulu_casia_nir_pass": oulu_ok,
                "all_real_multi_template_pass": real_multi_ok,
            }),
        );
    }

    let math_ok = max_rel_255 <= 1e-15
        && max_a_err_255 <= 1e-15
        && max_rel_16 <= 1e-8
        && max_a_err_16 <= 1e-9
        && hypot_ok
        && max_inv_err <= 1e-14
        && edge_guards_ok
        && q15_cos_rms <= 2e-5
        && q15_llr_rms <= 0.01
        && none_ofiq_zero_penalty
        && bad_norms_zero
        && zero_w_llr_zero
        && so512_delta < 1e-5
        && so512_q15_delta < 0.01
        && account_agg_ok;

    let pass = math_ok && syn_multi_ok && real_multi_ok;

    Ok(json!({
        "gate": "3.1_psda",
        "pass": pass,
        "math_checks_pass": math_ok,
        "olver_nu_255_max_rel_err": max_rel_255,
        "olver_nu_255_bessel_a_max_err": max_a_err_255,
        "olver_nu_16_max_rel_err": max_rel_16,
        "olver_nu_16_bessel_a_max_err": max_a_err_16,
        "hypot_1e200_finite_positive": hypot_ok,
        "sra_newton_max_roundtrip_err": max_inv_err,
        "edge_guards_ok": edge_guards_ok,
        "q15_fidelity": {
            "n_pairs": n_q15_pairs,
            "cosine_rms_err": q15_cos_rms,
            "cosine_rms_limit": 2e-5,
            "llr_rms_err_at_w1000": q15_llr_rms,
            "llr_rms_limit": 0.01,
        },
        "quality_shrinkage": {
            "none_ofiq_zero_penalty": none_ofiq_zero_penalty,
            "bad_pre_norm_returns_zero": bad_norms_zero,
            "zero_w_llr_exact_zero": zero_w_llr_zero,
        },
        "so512_invariance_delta": so512_delta,
        "so512_q15_invariance_delta": so512_q15_delta,
        "account_aggregation_ok": account_agg_ok,
        "synthetic_multi_template": syn_multi,
        "real_datasets": if synthetic { Value::Null } else { Value::Object(real_map) },
    }))
}

// ---------------------------------------------------------------------------
// Gate 3.2: Correlated LLR Fusion, Missingness & 3-Class Soft-Min Veto
// ---------------------------------------------------------------------------

fn audit_nnls_matrix(
    name: &str,
    r_mat: &[[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT],
) -> Result<(Value, bool), String> {
    let mut max_cal_err = 0.0_f64;
    let mut all_weights_in_unit = true;
    let mut singletons_exact = true;
    let mut min_unconstrained_v = f64::INFINITY;
    let mut max_naive_cal_ratio = 1.0_f64;

    for mask in 1u8..=31u8 {
        let w = solve_nnls_pad_weights(r_mat, mask)
            .ok_or_else(|| format!("{name}: solve_nnls_pad_weights failed for mask {mask}"))?;
        let mut quad = 0.0_f64;
        let mut lin = 0.0_f64;
        for i in 0..PAD_CUE_COUNT {
            if (mask & (1u8 << i)) != 0 {
                if w[i] < -1e-12 || w[i] > 1.0 + 1e-12 {
                    all_weights_in_unit = false;
                }
                lin += w[i];
                for j in 0..PAD_CUE_COUNT {
                    if (mask & (1u8 << j)) != 0 {
                        quad += w[i] * r_mat[i][j] * w[j];
                    }
                }
            } else if w[i] != 0.0 {
                all_weights_in_unit = false;
            }
        }
        let cal_ratio = quad / lin;
        max_cal_err = max_cal_err.max((cal_ratio - 1.0).abs());
        if mask.count_ones() == 1 {
            let bit_idx = mask.trailing_zeros() as usize;
            if (w[bit_idx] - 1.0).abs() > 1e-12 {
                singletons_exact = false;
            }
        }

        // Compare against naive elementwise clamp `max(v_k, 0)` of unconstrained R_OO^{-1} 1.
        let idxs: Vec<usize> = (0..PAD_CUE_COUNT)
            .filter(|&i| (mask & (1u8 << i)) != 0)
            .collect();
        let sub_r: Vec<Vec<f64>> = idxs
            .iter()
            .map(|&r| idxs.iter().map(|&c| r_mat[r][c]).collect())
            .collect();
        let ones = vec![1.0_f64; idxs.len()];
        if let Some(v) = solve_spd_k(&sub_r, &ones) {
            for &vk in &v {
                min_unconstrained_v = min_unconstrained_v.min(vk);
            }
            let vc: Vec<f64> = v.iter().map(|&vk| vk.max(0.0)).collect();
            let v_lin: f64 = vc.iter().sum();
            if v_lin > 0.0 {
                let mut v_quad = 0.0_f64;
                for (a, &va) in vc.iter().enumerate() {
                    for (b, &vb) in vc.iter().enumerate() {
                        v_quad += va * sub_r[a][b] * vb;
                    }
                }
                max_naive_cal_ratio = max_naive_cal_ratio.max(v_quad / v_lin);
            }
        }
    }

    let ok = max_cal_err <= 1e-9 && all_weights_in_unit && singletons_exact;
    Ok((
        json!({
            "matrix": name,
            "subsets_checked": 31,
            "max_abs_cal_ratio_err": max_cal_err,
            "all_weights_in_0_1": all_weights_in_unit,
            "singletons_exact_1": singletons_exact,
            "min_unconstrained_v": min_unconstrained_v,
            "max_naive_clamp_cal_ratio": max_naive_cal_ratio,
            "naive_clamp_inflation_pct": (max_naive_cal_ratio - 1.0) * 100.0,
            "pass": ok,
        }),
        ok,
    ))
}

fn run_gate_3_2_fusion(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let seed = cli.seed;
    let synthetic = cli.synthetic;
    let datasets_root = cli.datasets.as_path();
    let repo_root = cli.repo_root.as_path();
    let max_videos = cli.max_videos;
    let max_frames_per_video = cli.max_frames_per_video;
    let max_per_id = cli.max_per_id;
    let mut rng = SplitMix64::new(seed ^ 0x3200_0002);

    // 1. Exact active-set NNLS QP across all 31 subsets for uniform rho in {0.3, 0.5, 0.7}
    //    plus negative-suppressor R_pad2 (raw and Ledoit-Wolf shrunk lambda = 0.10).
    let mut nnls_reports = Vec::new();
    let mut nnls_all_ok = true;
    for rho in [0.3_f64, 0.5, 0.7] {
        let mut r = [[rho; PAD_CUE_COUNT]; PAD_CUE_COUNT];
        for (i, row) in r.iter_mut().enumerate() {
            row[i] = 1.0;
        }
        let (rep, ok) = audit_nnls_matrix(&format!("equicorr_rho_{rho:.1}"), &r)?;
        nnls_all_ok &= ok;
        nnls_reports.push(rep);
    }
    let (rep_pad2_raw, ok_raw) = audit_nnls_matrix("R_pad2_raw", &R_PAD2_RAW)?;
    nnls_all_ok &= ok_raw;
    let r_pad2_shrunk = ledoit_wolf_shrink_correlation(&R_PAD2_RAW, 0.10)
        .ok_or("ledoit_wolf_shrink_correlation failed on R_pad2")?;
    let (rep_pad2_lw, ok_lw) = audit_nnls_matrix("R_pad2_lw_0.10", &r_pad2_shrunk)?;
    nnls_all_ok &= ok_lw;
    let suppressor_reproduced = rep_pad2_raw["min_unconstrained_v"]
        .as_f64()
        .is_some_and(|v| v < -0.5)
        && rep_pad2_raw["naive_clamp_inflation_pct"]
            .as_f64()
            .is_some_and(|pct| pct > 40.0);
    nnls_reports.push(rep_pad2_raw);
    nnls_reports.push(rep_pad2_lw);

    // 2. Correlated 5-cue PAD Monte Carlo (rho_bar = 0.5): naive sum vs NNLS QP calibration.
    let rho_mc = 0.5_f64;
    let mut r_mc = [[rho_mc; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for (i, row) in r_mc.iter_mut().enumerate() {
        row[i] = 1.0;
    }
    let pad_params_mc = PadFusionParams::new(r_mc, [10.0; PAD_CUE_COUNT], 3.0, 1.0)
        .ok_or("pad_params_mc failed")?;
    let manifest_sec = PadHardwareManifest::secure_rgb_ir();
    let d_cue = 1.5_f64;
    let mut naive_tar = Vec::with_capacity(2000);
    let mut naive_non = Vec::with_capacity(2000);
    let mut nnls_tar = Vec::with_capacity(2000);
    let mut nnls_non = Vec::with_capacity(2000);
    for is_tar in [true, false] {
        let mu = if is_tar { 0.5 * d_cue } else { -0.5 * d_cue };
        for _ in 0..2000 {
            let shared = rng.next_normal();
            let mut cues = [CueObservation::Absent(CueAbsenceReason::BenignAbstain); PAD_CUE_COUNT];
            let mut sum_naive = 0.0;
            for cue_slot in &mut cues {
                let z = rho_mc.sqrt() * shared + (1.0 - rho_mc).sqrt() * rng.next_normal();
                // Exact marginal Gaussian LLR = d_cue * (mu + z).
                let llr_k = d_cue * (mu + z);
                sum_naive += llr_k;
                *cue_slot = CueObservation::Observed(llr_k);
            }
            let out = fuse_pad_llr(&cues, &manifest_sec, &pad_params_mc);
            if is_tar {
                naive_tar.push(sum_naive);
                nnls_tar.push(out.llr_pad);
            } else {
                naive_non.push(sum_naive);
                nnls_non.push(out.llr_pad);
            }
        }
    }
    let psr_pad_naive =
        evaluate_proper_scoring_rules(&naive_tar, &naive_non, 0.05).ok_or("pad naive psr")?;
    let psr_pad_nnls =
        evaluate_proper_scoring_rules(&nnls_tar, &nnls_non, 0.05).ok_or("pad nnls psr")?;
    let pad_corr_improved = psr_pad_nnls.c_llr < psr_pad_naive.c_llr
        && psr_pad_nnls.c_llr_cal < psr_pad_naive.c_llr_cal;

    // 3. Synthetic correlated RGB+IR identity fusion vs legacy Platt mean.
    let rho_id = 0.65_f64;
    let id_params = IdentityFusionParams::new(0.0, 1.0 / (1.0 + rho_id), 1.0 / (1.0 + rho_id), 0.2)
        .ok_or("id_params")?;
    let mut syn_id_corr_t = Vec::with_capacity(2000);
    let mut syn_id_corr_n = Vec::with_capacity(2000);
    let mut syn_id_leg_t = Vec::with_capacity(2000);
    let mut syn_id_leg_n = Vec::with_capacity(2000);
    for is_tar in [true, false] {
        let mu_c = if is_tar { 0.65_f64 } else { 0.12_f64 };
        let sd_c = 0.11_f64;
        for _ in 0..2000 {
            let sh = rng.next_normal();
            let c_rgb =
                mu_c + sd_c * (rho_id.sqrt() * sh + (1.0 - rho_id).sqrt() * rng.next_normal());
            let c_ir =
                mu_c + sd_c * (rho_id.sqrt() * sh + (1.0 - rho_id).sqrt() * rng.next_normal());
            // Exact marginal Gaussian LLR for cosine score.
            let slope = (0.65 - 0.12) / (sd_c * sd_c);
            let mid = 0.5 * (0.65 + 0.12);
            let l_rgb = slope * (c_rgb - mid);
            let l_ir = slope * (c_ir - mid);
            let fused = fuse_identity_llr(Some(l_rgb), Some(l_ir), 0.8, 0.8, false, &id_params)
                .ok_or("fuse_identity_llr")?;
            let p_rgb = legacy_fusion::rgb_genuine_prob(c_rgb as f32);
            let p_ir = legacy_fusion::ir_genuine_prob(c_ir as f32);
            let leg = legacy_fusion::fuse(p_rgb, 1.0, p_ir, 1.0);
            let p_leg = f64::from(leg.prob).clamp(1e-6, 1.0 - 1e-6);
            let l_leg = p_leg.ln() - (-p_leg).ln_1p();
            if is_tar {
                syn_id_corr_t.push(fused);
                syn_id_leg_t.push(l_leg);
            } else {
                syn_id_corr_n.push(fused);
                syn_id_leg_n.push(l_leg);
            }
        }
    }
    let psr_id_corr =
        evaluate_proper_scoring_rules(&syn_id_corr_t, &syn_id_corr_n, 0.01).ok_or("id corr psr")?;
    let psr_id_leg =
        evaluate_proper_scoring_rules(&syn_id_leg_t, &syn_id_leg_n, 0.01).ok_or("id leg psr")?;
    let id_beats_legacy_syn =
        psr_id_corr.c_llr < psr_id_leg.c_llr && psr_id_corr.c_llr_cal < psr_id_leg.c_llr_cal;

    // 4. sequential_posture() == true 100% rejection of (LLR_rgb = +50, LLR_ir = -2).
    let pad_ok_dummy = PadFusionOutput {
        llr_pad: 12.0,
        weights: [0.5, 0.0, 0.0, 0.5, 0.0],
        observed_mask: PadCueKind::Radiometry.bit() | PadCueKind::FlirIrPad.bit(),
        capacity_nats: 8.0,
        coverage_ok: true,
        runtime_anomaly: false,
    };
    let mut seq_rejected = 0usize;
    for k in 0..100usize {
        let rgb_l = 50.0 + k as f64 * 0.5;
        let ir_l = -2.0 - (k % 5) as f64 * 0.1;
        let fused = fuse_identity_llr(Some(rgb_l), Some(ir_l), 1.0, 1.0, true, &id_params)
            .ok_or("seq fuse")?;
        let gate = evaluate_three_class_gate(fused, 4.0, &pad_ok_dummy, 4.0);
        if (fused - ir_l).abs() < 1e-12 && gate.decision == ThreeClassDecision::IdentityRejected {
            seq_rejected += 1;
        }
    }
    let seq_guard_ok = seq_rejected == 100;

    // 5. MNAR blinding & coverage quorum (100% rejection).
    let pad_params_def = PadFusionParams::default_shadow();
    let floodlight_cues = [
        CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
    ];
    let flood_out = fuse_pad_llr(&floodlight_cues, &manifest_sec, &pad_params_def);
    let flood_gate = evaluate_three_class_gate(10.0, 4.0, &flood_out, 4.0);

    let active_blinded_cues = [
        CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        CueObservation::Observed(7.5),
        CueObservation::Observed(7.5),
    ];
    let blind_out = fuse_pad_llr(&active_blinded_cues, &manifest_sec, &pad_params_def);
    let blind_gate = evaluate_three_class_gate(10.0, 4.0, &blind_out, 4.0);

    let nan_cues = [
        CueObservation::Observed(f64::NAN),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
        CueObservation::Observed(7.0),
    ];
    let nan_out = fuse_pad_llr(&nan_cues, &manifest_sec, &pad_params_def);
    let nan_gate = evaluate_three_class_gate(10.0, 4.0, &nan_out, 4.0);

    let rgb_only_manifest = PadHardwareManifest::convenience_rgb_only();
    let rgb_only_cues = [
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
        CueObservation::Observed(6.0),
    ];
    let rgb_only_out = fuse_pad_llr(&rgb_only_cues, &rgb_only_manifest, &pad_params_def);

    let dark_manifest = PadHardwareManifest::secure_dark_ir_only();
    let dark_live_cues = [
        CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        CueObservation::Absent(CueAbsenceReason::BenignAbstain),
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
        CueObservation::Observed(6.0),
        CueObservation::Absent(CueAbsenceReason::StaticHardwareAbsent),
    ];
    let dark_live_out = fuse_pad_llr(&dark_live_cues, &dark_manifest, &pad_params_def);
    let mut dark_anom_cues = dark_live_cues;
    dark_anom_cues[PadCueKind::Radiometry.index()] =
        CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly);
    let dark_anom_gate = evaluate_three_class_gate(
        10.0,
        4.0,
        &fuse_pad_llr(&dark_anom_cues, &dark_manifest, &pad_params_def),
        4.0,
    );

    let mnar_quorum_ok = flood_gate.decision == ThreeClassDecision::RuntimeCaptureAnomaly
        && blind_gate.decision == ThreeClassDecision::InsufficientPadCoverage
        && nan_gate.decision == ThreeClassDecision::RuntimeCaptureAnomaly
        && rgb_only_out.coverage_ok
        && !rgb_only_out.runtime_anomaly
        && dark_live_out.coverage_ok
        && !dark_live_out.runtime_anomaly
        && dark_anom_gate.decision == ThreeClassDecision::RuntimeCaptureAnomaly;

    // 6. 3-Class Soft-Min Veto + pinned precedence 1..8 + p_live_from_p_fake + t-EER.
    let tau_id = 4.0_f64;
    let tau_pad = 4.0_f64;
    let nonfinite_neg_inf = bayes_three_class_margin(f64::NAN, tau_id, 6.0, tau_pad)
        == f64::NEG_INFINITY
        && bayes_three_class_margin(6.0, 0.0, 6.0, tau_pad) == f64::NEG_INFINITY
        && bayes_three_class_margin(6.0, tau_id, 6.0, -1.0) == f64::NEG_INFINITY;
    let spoof_veto = evaluate_three_class_gate(
        1000.0,
        tau_id,
        &PadFusionOutput {
            llr_pad: tau_pad - 0.1,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::SpoofRejected;
    let id_veto = evaluate_three_class_gate(
        tau_id - 0.1,
        tau_id,
        &PadFusionOutput {
            llr_pad: 1000.0,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::IdentityRejected;
    let double_borderline_rej = evaluate_three_class_gate(
        tau_id + 0.5,
        tau_id,
        &PadFusionOutput {
            llr_pad: tau_pad + 0.5,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::JointMarginRejected;
    let clean_accept = evaluate_three_class_gate(
        tau_id + 5.0,
        tau_id,
        &PadFusionOutput {
            llr_pad: tau_pad + 0.2,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::Accept;
    let prec_anom_over_cov = evaluate_three_class_gate(
        -10.0,
        tau_id,
        &PadFusionOutput {
            llr_pad: -10.0,
            coverage_ok: false,
            runtime_anomaly: true,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::RuntimeCaptureAnomaly;
    let prec_cov_over_spoof = evaluate_three_class_gate(
        -10.0,
        tau_id,
        &PadFusionOutput {
            llr_pad: -10.0,
            coverage_ok: false,
            runtime_anomaly: false,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::InsufficientPadCoverage;
    let prec_spoof_over_id = evaluate_three_class_gate(
        -10.0,
        tau_id,
        &PadFusionOutput {
            llr_pad: -10.0,
            coverage_ok: true,
            runtime_anomaly: false,
            ..pad_ok_dummy
        },
        tau_pad,
    )
    .decision
        == ThreeClassDecision::SpoofRejected;
    let orientation_ok = p_live_from_p_fake(0.05) == CueObservation::Observed(0.95)
        && p_live_from_p_fake(1.01)
            == CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly)
        && p_live_from_p_fake(f64::NAN)
            == CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly);
    let t_eer_syn = evaluate_t_eer(
        &[(6.0, 6.0), (5.0, 5.5), (7.0, 4.5)],
        &[(-4.0, 6.0), (-3.0, 5.0), (1.0, 5.5)],
        &[(6.0, -4.0), (5.0, -3.0), (5.5, 1.0)],
    );
    let softmin_ok = nonfinite_neg_inf
        && spoof_veto
        && id_veto
        && double_borderline_rej
        && clean_accept
        && prec_anom_over_cov
        && prec_cov_over_spoof
        && prec_spoof_over_id
        && orientation_ok
        && t_eer_syn.is_some_and(|v| v.is_finite() && (0.0..=1.0).contains(&v));

    // 7. Real datasets (when !synthetic).
    let mut real_map = Map::new();
    let mut real_fusion_ok = true;
    if !synthetic {
        let Some(m) = models else {
            return Err("VisionModels required for real Gate 3.2 evaluation".to_string());
        };

        // 7a. Paired-subject RGB+NIR identity correlation on oulu_casia_nir (identity only, NEVER stereo).
        cache.ensure_oulu_identity(datasets_root, m, max_per_id)?;
        let common_ids: Vec<String> = cache
            .oulu_ni_by_id
            .iter()
            .filter(|(k, nis)| {
                k.as_str() != "P043"
                    && cache
                        .oulu_vl_by_id
                        .get(*k)
                        .is_some_and(|vls| has_shared_oulu_key(nis, vls))
            })
            .map(|(k, _)| k.clone())
            .collect();
        let split_id = common_ids.len() / 2;
        let tr_ids = &common_ids[..split_id];
        let te_ids = &common_ids[split_id..];

        let (tr_gen_p, tr_imp_p) =
            collect_keyed_oulu_pairs(tr_ids, &cache.oulu_ni_by_id, &cache.oulu_vl_by_id);
        let (te_gen_p, te_imp_p) =
            collect_keyed_oulu_pairs(te_ids, &cache.oulu_ni_by_id, &cache.oulu_vl_by_id);

        let tr_rgb_g: Vec<f64> = tr_gen_p.iter().map(|x| x.0).collect();
        let tr_rgb_i: Vec<f64> = tr_imp_p.iter().map(|x| x.0).collect();
        let tr_ir_g: Vec<f64> = tr_gen_p.iter().map(|x| x.1).collect();
        let tr_ir_i: Vec<f64> = tr_imp_p.iter().map(|x| x.1).collect();
        let cal_rgb = fit_affine_logistic(&tr_rgb_g, &tr_rgb_i).ok_or("oulu cal_rgb")?;
        let cal_ir = fit_affine_logistic(&tr_ir_g, &tr_ir_i).ok_or("oulu cal_ir")?;

        let rho_gen = pearson_r(&tr_rgb_g, &tr_ir_g).unwrap_or(0.0);
        let rho_imp = pearson_r(&tr_rgb_i, &tr_ir_i).unwrap_or(0.0);
        let rho_hat = (0.5 * (rho_gen + rho_imp)).clamp(0.0, 0.9);
        let alpha_corr = 1.0 / (1.0 + rho_hat);
        let id_params_real = IdentityFusionParams::new(0.0, alpha_corr, alpha_corr, 0.0)
            .ok_or("oulu id_params_real")?;

        let eval_pairs = |pairs: &[(f64, f64)]| -> (Vec<f64>, Vec<f64>, Vec<f64>) {
            let mut corr_v = Vec::with_capacity(pairs.len());
            let mut naive_v = Vec::with_capacity(pairs.len());
            let mut leg_v = Vec::with_capacity(pairs.len());
            for &(cr, ci) in pairs {
                let lr = cal_rgb.evaluate(cr).unwrap_or(0.0);
                let li = cal_ir.evaluate(ci).unwrap_or(0.0);
                let fc = fuse_identity_llr(Some(lr), Some(li), 0.8, 0.8, false, &id_params_real)
                    .unwrap_or(0.0);
                corr_v.push(fc);
                naive_v.push(lr + li);
                let pr = legacy_fusion::rgb_genuine_prob(cr as f32);
                let pi = legacy_fusion::ir_genuine_prob(ci as f32);
                let lf = legacy_fusion::fuse(pr, 1.0, pi, 1.0);
                let p = f64::from(lf.prob).clamp(1e-6, 1.0 - 1e-6);
                leg_v.push(p.ln() - (-p).ln_1p());
            }
            (corr_v, naive_v, leg_v)
        };
        let (te_corr_g, te_naive_g, te_leg_g) = eval_pairs(&te_gen_p);
        let (te_corr_i, te_naive_i, te_leg_i) = eval_pairs(&te_imp_p);
        let psr_oulu_corr = evaluate_proper_scoring_rules(&te_corr_g, &te_corr_i, 0.01);
        let psr_oulu_naive = evaluate_proper_scoring_rules(&te_naive_g, &te_naive_i, 0.01);
        let psr_oulu_leg = evaluate_proper_scoring_rules(&te_leg_g, &te_leg_i, 0.01);
        // Fail closed when any real-dataset PSR is None; require correlated LLR to beat
        // legacy fusion.rs Platt mean AND not regress vs naive LLR sum.
        real_fusion_ok &= match (&psr_oulu_corr, &psr_oulu_naive, &psr_oulu_leg) {
            (Some(pc), Some(pn), Some(pl)) => {
                pc.c_llr < pl.c_llr
                    && pc.c_llr_cal < pl.c_llr_cal
                    && pc.c_llr <= pn.c_llr + 1e-12
                    && pc.c_llr_cal <= pn.c_llr_cal + 1e-12
            }
            _ => false,
        };

        // 7b. Committed docs/pad-results/*.jsonl IR physics cue calibration & correlation.
        let ce_path = repo_root
            .join("docs")
            .join("pad-results")
            .join("2026-08-02-center-edge-corpus.jsonl");
        let pad_results_ce = eval_pad_results_center_edge(&ce_path)?;
        let lr_path = repo_root
            .join("docs")
            .join("pad-results")
            .join("2026-08-04-landmark-relief.jsonl");
        let pad_results_relief = eval_pad_results_landmark_relief(&lr_path)?;
        real_fusion_ok &= pad_results_ce["nnls_qp_psr"].is_object()
            && pad_results_relief["nnls_qp_psr"].is_object();

        // 7c. Real PadVit Beta calibration on oulu_npu & casia_fasd + tandem t-EER.
        let npu_scored = cache.ensure_oulu_npu(datasets_root, m)?.to_vec();
        let npu_beta = eval_oulu_npu_beta(&npu_scored)?;
        let npu_beta_ok = match (
            npu_beta["raw_logit_psr"]["c_llr"].as_f64(),
            npu_beta["beta_calibrated_psr"]["c_llr"].as_f64(),
            npu_beta["raw_logit_psr"]["c_llr_cal"].as_f64(),
            npu_beta["beta_calibrated_psr"]["c_llr_cal"].as_f64(),
        ) {
            (Some(rc), Some(bc), Some(rcal), Some(bcal)) => bc < rc && bcal < rcal,
            _ => false,
        };
        real_fusion_ok &= npu_beta_ok;

        let casia_vids = cache
            .ensure_casia_fasd(datasets_root, m, max_videos, max_frames_per_video)?
            .to_vec();
        let casia_beta = eval_casia_beta(&casia_vids)?;
        let casia_beta_ok = match (
            casia_beta["test_excl_hr1_raw_logit_psr"]["c_llr"].as_f64(),
            casia_beta["test_excl_hr1_beta_psr"]["c_llr"].as_f64(),
            casia_beta["test_excl_hr1_raw_logit_psr"]["c_llr_cal"].as_f64(),
            casia_beta["test_excl_hr1_beta_psr"]["c_llr_cal"].as_f64(),
        ) {
            (Some(rc), Some(bc), Some(rcal), Some(bcal)) => bc < rc && bcal < rcal,
            _ => false,
        };
        real_fusion_ok &= casia_beta_ok;

        // Compute concurrent t-EER pairing held-out OULU-CASIA identity LLRs with OULU-NPU PAD LLRs.
        // Synthetic cross-dataset tandem pairing experiment (OULU-CASIA identity
        // scores paired by deterministic seeded sampling with unrelated OULU-NPU
        // PAD scores; NOT matched presentations).
        let synthetic_cross_dataset_tandem = {
            let npu_live_llrs: Vec<f64> = npu_beta["test_live_llrs"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            let npu_spoof_llrs: Vec<f64> = npu_beta["test_spoof_llrs"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            if !te_corr_g.is_empty()
                && !te_corr_i.is_empty()
                && !npu_live_llrs.is_empty()
                && !npu_spoof_llrs.is_empty()
            {
                let mut pair_rng = SplitMix64::new(seed ^ 0x3210_CAFE_BABE_0007);
                let tar_bf: Vec<(f64, f64)> = te_corr_g
                    .iter()
                    .map(|&id| {
                        let idx = (pair_rng.next_u64() as usize) % npu_live_llrs.len();
                        (id, npu_live_llrs[idx])
                    })
                    .collect();
                let non_bf: Vec<(f64, f64)> = te_corr_i
                    .iter()
                    .take(500)
                    .map(|&id| {
                        let idx = (pair_rng.next_u64() as usize) % npu_live_llrs.len();
                        (id, npu_live_llrs[idx])
                    })
                    .collect();
                let spf: Vec<(f64, f64)> = npu_spoof_llrs
                    .iter()
                    .map(|&pad| {
                        let idx = (pair_rng.next_u64() as usize) % te_corr_g.len();
                        (te_corr_g[idx], pad)
                    })
                    .collect();
                let t_eer = evaluate_t_eer(&tar_bf, &non_bf, &spf);
                json!({
                    "matched_presentations": false,
                    "methodology": "synthetic_cross_dataset_independence_pairing",
                    "disclaimer": "Deterministic seeded pairing of OULU-CASIA identity LLRs with unrelated OULU-NPU PAD LLRs (assigning genuine identity LLRs to attacks under assumed independence); does not measure real-data matched-presentation tandem t-EER.",
                    "n_target_bonafide": tar_bf.len(),
                    "n_nontarget_bonafide": non_bf.len(),
                    "n_spoof_paired": spf.len(),
                    "t_eer": json_opt(t_eer),
                })
            } else {
                json!({
                    "matched_presentations": false,
                    "methodology": "synthetic_cross_dataset_independence_pairing",
                    "status": "skipped_missing_scores",
                    "t_eer": Value::Null,
                })
            }
        };

        real_map.insert(
            "oulu_casia_nir_paired_identity".to_string(),
            json!({
                "pairing_note": "unsynchronized_expression_sequences_identity_correlation_only_never_simultaneous_stereo",
                "train_identities": tr_ids.len(),
                "test_identities": te_ids.len(),
                "train_genuine_pairs": tr_gen_p.len(),
                "train_impostor_pairs": tr_imp_p.len(),
                "test_genuine_pairs": te_gen_p.len(),
                "test_impostor_pairs": te_imp_p.len(),
                "rho_genuine_train": rho_gen,
                "rho_impostor_train": rho_imp,
                "alpha_corr_used": alpha_corr,
                "correlated_llr_psr": psr_oulu_corr.as_ref().map(psr_json),
                "naive_sum_llr_psr": psr_oulu_naive.as_ref().map(psr_json),
                "legacy_platt_fusion_psr": psr_oulu_leg.as_ref().map(psr_json),
            }),
        );
        real_map.insert(
            "synthetic_cross_dataset_tandem_pairing_experiment".to_string(),
            synthetic_cross_dataset_tandem,
        );
        real_map.insert(
            "pad_results_2026_08_02_center_edge".to_string(),
            pad_results_ce,
        );
        real_map.insert(
            "pad_results_2026_08_04_landmark_relief".to_string(),
            pad_results_relief,
        );
        real_map.insert(
            "oulu_npu_pad_vit_beta".to_string(),
            json!({
                "n_train_live": npu_beta["n_train_live"],
                "n_train_spoof": npu_beta["n_train_spoof"],
                "n_test_live": npu_beta["n_test_live"],
                "n_test_spoof": npu_beta["n_test_spoof"],
                "beta_params": npu_beta["beta_params"],
                "raw_logit_psr": npu_beta["raw_logit_psr"],
                "beta_calibrated_psr": npu_beta["beta_calibrated_psr"],
            }),
        );
        real_map.insert("casia_fasd_pad_vit_beta".to_string(), casia_beta);
    }

    let pass = nnls_all_ok
        && suppressor_reproduced
        && pad_corr_improved
        && id_beats_legacy_syn
        && seq_guard_ok
        && mnar_quorum_ok
        && softmin_ok
        && real_fusion_ok;

    Ok(json!({
        "gate": "3.2_fusion",
        "pass": pass,
        "nnls_qp_31_subsets": nnls_reports,
        "suppressor_reproduced": suppressor_reproduced,
        "synthetic_5cue_pad_rho_0.5": {
            "naive_sum_psr": psr_json(&psr_pad_naive),
            "nnls_qp_psr": psr_json(&psr_pad_nnls),
            "improved": pad_corr_improved,
        },
        "synthetic_rgb_ir_identity_rho_0.65": {
            "correlated_llr_psr": psr_json(&psr_id_corr),
            "legacy_platt_psr": psr_json(&psr_id_leg),
            "improved": id_beats_legacy_syn,
        },
        "sequential_posture_rejected_of_100": seq_rejected,
        "mnar_quorum_ok": mnar_quorum_ok,
        "softmin_and_precedence_ok": softmin_ok,
        "synthetic_t_eer": json_opt(t_eer_syn),
        "real_datasets": if synthetic { Value::Null } else { Value::Object(real_map) },
    }))
}

fn split_blocks_contiguous(
    blocks: &BTreeMap<String, Vec<[f64; 3]>>,
) -> (Vec<[f64; 3]>, Vec<[f64; 3]>) {
    let mut train = Vec::new();
    let mut test = Vec::new();
    for rows in blocks.values() {
        let mid = rows.len() / 2;
        train.extend_from_slice(&rows[..mid]);
        test.extend_from_slice(&rows[mid..]);
    }
    (train, test)
}

fn class_conditional_corr_3x3(
    bf_tr: &[[f64; 3]],
    sp_tr: &[[f64; 3]],
) -> ([f64; 3], [f64; 3], [[f64; PAD_CUE_COUNT]; PAD_CUE_COUNT]) {
    let pairs = [(0usize, 1usize), (0, 2), (1, 2)];
    let mut r_bf = [0.0_f64; 3];
    let mut r_sp = [0.0_f64; 3];
    let mut r_emp = [[0.0_f64; PAD_CUE_COUNT]; PAD_CUE_COUNT];
    for (i, row) in r_emp.iter_mut().enumerate() {
        row[i] = 1.0;
    }
    for (idx, &(i, j)) in pairs.iter().enumerate() {
        let bf_i: Vec<f64> = bf_tr.iter().map(|r| r[i]).collect();
        let bf_j: Vec<f64> = bf_tr.iter().map(|r| r[j]).collect();
        let sp_i: Vec<f64> = sp_tr.iter().map(|r| r[i]).collect();
        let sp_j: Vec<f64> = sp_tr.iter().map(|r| r[j]).collect();
        let rb = pearson_r(&bf_i, &bf_j).unwrap_or(0.0);
        let rs = pearson_r(&sp_i, &sp_j).unwrap_or(0.0);
        r_bf[idx] = rb;
        r_sp[idx] = rs;
        let avg = 0.5 * (rb + rs);
        r_emp[i][j] = avg;
        r_emp[j][i] = avg;
    }
    (r_bf, r_sp, r_emp)
}

fn eval_pad_results_center_edge(path: &Path) -> Result<Value, String> {
    let f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut bf_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
    let mut sp_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
    let mut n_bf = 0usize;
    let mut n_sp = 0usize;
    for line_res in BufReader::new(f).lines() {
        let line = line_res.map_err(|e| format!("read {}: {e}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value =
            serde_json::from_str(&line).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let kind = v["kind"].as_str().unwrap_or("");
        let species = v["species"].as_str().unwrap_or("unknown").to_string();
        let ce = v["ir_center_edge_ratio"].as_f64();
        let br = v["ir_brightness"].as_f64();
        let irs = v["ir_score"].as_f64();
        if let (Some(c), Some(b), Some(s)) = (ce, br, irs) {
            if c.is_finite() && b.is_finite() && s.is_finite() {
                if kind == "bonafide" {
                    bf_blocks.entry(species).or_default().push([c, b, s]);
                    n_bf += 1;
                } else if kind == "attack" {
                    sp_blocks.entry(species).or_default().push([c, b, s]);
                    n_sp += 1;
                }
            }
        }
    }
    if n_bf < 4 || n_sp < 4 {
        return Err("insufficient rows in 2026-08-02-center-edge-corpus.jsonl".to_string());
    }
    // Contiguous temporal first-half -> second-half split per species block
    // (eliminates adjacent-frame even/odd leakage).
    let (bf_tr, bf_te) = split_blocks_contiguous(&bf_blocks);
    let (sp_tr, sp_te) = split_blocks_contiguous(&sp_blocks);

    let fit_col = |col: usize| -> Option<AffineCalibrator> {
        let t: Vec<f64> = bf_tr.iter().map(|r| r[col]).collect();
        let n: Vec<f64> = sp_tr.iter().map(|r| r[col]).collect();
        fit_affine_logistic(&t, &n)
    };
    let c0 = fit_col(0).ok_or("fit center_edge")?;
    let c1 = fit_col(1).ok_or("fit ir_brightness")?;
    let c2 = fit_col(2).ok_or("fit ir_score")?;

    let (r_bf, r_atk, r_emp) = class_conditional_corr_3x3(&bf_tr, &sp_tr);
    let r_hat = ledoit_wolf_shrink_correlation(&r_emp, 0.20).ok_or("lw shrink center_edge")?;
    let mask = 0b00111u8;
    let weights = solve_nnls_pad_weights(&r_hat, mask).ok_or("nnls center_edge")?;

    let eval_split = |rows: &[[f64; 3]]| -> (Vec<f64>, Vec<f64>, Vec<f64>) {
        let mut m0 = Vec::new();
        let mut naive = Vec::new();
        let mut nnls = Vec::new();
        for r in rows {
            let l0 = c0.evaluate(r[0]).unwrap_or(0.0).clamp(-8.0, 8.0);
            let l1 = c1.evaluate(r[1]).unwrap_or(0.0).clamp(-8.0, 8.0);
            let l2 = c2.evaluate(r[2]).unwrap_or(0.0).clamp(-8.0, 8.0);
            m0.push(l0);
            naive.push(l0 + l1 + l2);
            nnls.push(weights[0] * l0 + weights[1] * l1 + weights[2] * l2);
        }
        (m0, naive, nnls)
    };
    let (bf_m0, bf_naive, bf_nnls) = eval_split(&bf_te);
    let (sp_m0, sp_naive, sp_nnls) = eval_split(&sp_te);

    Ok(json!({
        "rows_bonafide": n_bf,
        "rows_attack": n_sp,
        "split_method": "contiguous_first_half_train_second_half_test_per_species_block",
        "cues": ["ir_center_edge_ratio", "ir_brightness", "ir_score"],
        "bonafide_corr_01": r_bf[0],
        "bonafide_corr_02": r_bf[1],
        "bonafide_corr_12": r_bf[2],
        "attack_corr_01": r_atk[0],
        "attack_corr_02": r_atk[1],
        "attack_corr_12": r_atk[2],
        "class_conditional_avg_corr_01": r_emp[0][1],
        "class_conditional_avg_corr_02": r_emp[0][2],
        "class_conditional_avg_corr_12": r_emp[1][2],
        "nnls_weights": [weights[0], weights[1], weights[2]],
        "center_edge_only_psr": evaluate_proper_scoring_rules(&bf_m0, &sp_m0, 0.05).as_ref().map(psr_json),
        "naive_sum_psr": evaluate_proper_scoring_rules(&bf_naive, &sp_naive, 0.05).as_ref().map(psr_json),
        "nnls_qp_psr": evaluate_proper_scoring_rules(&bf_nnls, &sp_nnls, 0.05).as_ref().map(psr_json),
        "varied_angle_overlap_note": "includes_20_print_banner_varied_angle_rows_overlapping_bonafide_ratio_up_to_1.51",
    }))
}

fn eval_pad_results_landmark_relief(path: &Path) -> Result<Value, String> {
    let f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut bf_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
    let mut sp_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
    let mut n_bf = 0usize;
    let mut n_sp = 0usize;
    for line_res in BufReader::new(f).lines() {
        let line = line_res.map_err(|e| format!("read {}: {e}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value =
            serde_json::from_str(&line).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let cond = v["condition"].as_str().unwrap_or("");
        let sess = v["session"].as_str().unwrap_or("unknown");
        let block_key = format!("{sess}::{cond}");
        let (Some(cheek), Some(chin), Some(fh), Some(nose), Some(sock)) = (
            v["cheek"].as_f64(),
            v["chin"].as_f64(),
            v["forehead"].as_f64(),
            v["nose"].as_f64(),
            v["socket"].as_f64(),
        ) else {
            continue;
        };
        if chin > 1.0 && sock > 1.0 {
            let feats = [cheek / chin, fh / chin, nose / sock];
            if cond.starts_with("face") {
                bf_blocks.entry(block_key).or_default().push(feats);
                n_bf += 1;
            } else if cond.starts_with("banner") {
                sp_blocks.entry(block_key).or_default().push(feats);
                n_sp += 1;
            }
        }
    }
    if n_bf < 4 || n_sp < 4 {
        return Err("insufficient rows in 2026-08-04-landmark-relief.jsonl".to_string());
    }
    // Contiguous temporal first-half -> second-half split per (session, condition) block.
    let (bf_tr, bf_te) = split_blocks_contiguous(&bf_blocks);
    let (sp_tr, sp_te) = split_blocks_contiguous(&sp_blocks);

    let c0 = fit_affine_logistic(
        &bf_tr.iter().map(|r| r[0]).collect::<Vec<_>>(),
        &sp_tr.iter().map(|r| r[0]).collect::<Vec<_>>(),
    )
    .ok_or("fit relief cheek/chin")?;
    let c1 = fit_affine_logistic(
        &bf_tr.iter().map(|r| r[1]).collect::<Vec<_>>(),
        &sp_tr.iter().map(|r| r[1]).collect::<Vec<_>>(),
    )
    .ok_or("fit relief forehead/chin")?;
    let c2 = fit_affine_logistic(
        &bf_tr.iter().map(|r| r[2]).collect::<Vec<_>>(),
        &sp_tr.iter().map(|r| r[2]).collect::<Vec<_>>(),
    )
    .ok_or("fit relief nose/socket")?;

    let (r_bf, r_atk, r_emp) = class_conditional_corr_3x3(&bf_tr, &sp_tr);
    let r_hat = ledoit_wolf_shrink_correlation(&r_emp, 0.20).ok_or("lw shrink relief")?;
    let w = solve_nnls_pad_weights(&r_hat, 0b00111u8).ok_or("nnls relief")?;
    let eval = |rows: &[[f64; 3]]| -> (Vec<f64>, Vec<f64>) {
        let mut naive = Vec::new();
        let mut nnls = Vec::new();
        for r in rows {
            let l0 = c0.evaluate(r[0]).unwrap_or(0.0).clamp(-8.0, 8.0);
            let l1 = c1.evaluate(r[1]).unwrap_or(0.0).clamp(-8.0, 8.0);
            let l2 = c2.evaluate(r[2]).unwrap_or(0.0).clamp(-8.0, 8.0);
            naive.push(l0 + l1 + l2);
            nnls.push(w[0] * l0 + w[1] * l1 + w[2] * l2);
        }
        (naive, nnls)
    };
    let (bf_naive, bf_nnls) = eval(&bf_te);
    let (sp_naive, sp_nnls) = eval(&sp_te);
    Ok(json!({
        "rows_bonafide": n_bf,
        "rows_attack": n_sp,
        "split_method": "contiguous_first_half_train_second_half_test_per_session_condition_block",
        "cues": ["cheek_over_chin", "forehead_over_chin", "nose_over_socket"],
        "bonafide_corr_01": r_bf[0],
        "bonafide_corr_02": r_bf[1],
        "bonafide_corr_12": r_bf[2],
        "attack_corr_01": r_atk[0],
        "attack_corr_02": r_atk[1],
        "attack_corr_12": r_atk[2],
        "class_conditional_avg_corr_01": r_emp[0][1],
        "class_conditional_avg_corr_02": r_emp[0][2],
        "class_conditional_avg_corr_12": r_emp[1][2],
        "nnls_weights": [w[0], w[1], w[2]],
        "naive_sum_psr": evaluate_proper_scoring_rules(&bf_naive, &sp_naive, 0.05).as_ref().map(psr_json),
        "nnls_qp_psr": evaluate_proper_scoring_rules(&bf_nnls, &sp_nnls, 0.05).as_ref().map(psr_json),
        "within_capture_autocorrelation_caveat": "corpus spans only 2 capture dates (2026-08-02 and 2026-08-04); contiguous block halving removes adjacent-frame leakage within conditions",
    }))
}

fn eval_oulu_npu_beta(scored: &[OuluNpuScored]) -> Result<Value, String> {
    let mut users: Vec<u32> = scored.iter().map(|s| s.user).collect();
    users.sort_unstable();
    users.dedup();
    let mid = users.len() / 2;
    let train_users = &users[..mid];

    let mut tr_live = Vec::new();
    let mut tr_spoof = Vec::new();
    let mut te_live = Vec::new();
    let mut te_spoof = Vec::new();
    for s in scored {
        let CueObservation::Observed(p_live) = p_live_from_p_fake(s.p_fake) else {
            continue;
        };
        let is_tr = train_users.binary_search(&s.user).is_ok();
        match (is_tr, s.is_live) {
            (true, true) => tr_live.push(p_live),
            (true, false) => tr_spoof.push(p_live),
            (false, true) => te_live.push(p_live),
            (false, false) => te_spoof.push(p_live),
        }
    }
    let beta = fit_beta_calibrator(&tr_live, &tr_spoof).ok_or("oulu_npu beta fit")?;
    let raw_logit = |p: f64| -> f64 {
        let u = p.clamp(1e-6, 1.0 - 1e-6);
        u.ln() - (-u).ln_1p()
    };
    let te_raw_l: Vec<f64> = te_live.iter().map(|&p| raw_logit(p)).collect();
    let te_raw_s: Vec<f64> = te_spoof.iter().map(|&p| raw_logit(p)).collect();
    let te_cal_l: Vec<f64> = te_live.iter().filter_map(|&p| beta.evaluate(p)).collect();
    let te_cal_s: Vec<f64> = te_spoof.iter().filter_map(|&p| beta.evaluate(p)).collect();

    Ok(json!({
        "n_train_live": tr_live.len(),
        "n_train_spoof": tr_spoof.len(),
        "n_test_live": te_live.len(),
        "n_test_spoof": te_spoof.len(),
        "beta_params": { "a": beta.a(), "b": beta.b(), "c": beta.c() },
        "raw_logit_psr": evaluate_proper_scoring_rules(&te_raw_l, &te_raw_s, 0.05).as_ref().map(psr_json),
        "beta_calibrated_psr": evaluate_proper_scoring_rules(&te_cal_l, &te_cal_s, 0.05).as_ref().map(psr_json),
        "test_live_llrs": te_cal_l,
        "test_spoof_llrs": te_cal_s,
    }))
}

fn eval_casia_beta(videos: &[CasiaVideoScored]) -> Result<Value, String> {
    let mut tr_live = Vec::new();
    let mut tr_spoof = Vec::new();
    let mut te_live = Vec::new();
    let mut te_spoof_all = Vec::new();
    let mut te_spoof_no_hr1 = Vec::new();
    let mut te_hr1 = Vec::new();

    for v in videos {
        for &pf in &v.p_fakes {
            let CueObservation::Observed(p_live) = p_live_from_p_fake(pf) else {
                continue;
            };
            if v.is_train {
                if v.is_live_dir {
                    tr_live.push(p_live);
                } else if v.vtype != "HR_1" {
                    tr_spoof.push(p_live);
                }
            } else if v.is_live_dir {
                te_live.push(p_live);
            } else {
                te_spoof_all.push(p_live);
                if v.vtype == "HR_1" {
                    te_hr1.push(p_live);
                } else {
                    te_spoof_no_hr1.push(p_live);
                }
            }
        }
    }
    let beta = fit_beta_calibrator(&tr_live, &tr_spoof).ok_or("casia beta fit")?;
    let raw_logit = |p: f64| -> f64 {
        let u = p.clamp(1e-6, 1.0 - 1e-6);
        u.ln() - (-u).ln_1p()
    };
    let te_raw_l: Vec<f64> = te_live.iter().map(|&p| raw_logit(p)).collect();
    let te_raw_s_all: Vec<f64> = te_spoof_all.iter().map(|&p| raw_logit(p)).collect();
    let te_cal_l: Vec<f64> = te_live.iter().filter_map(|&p| beta.evaluate(p)).collect();
    let te_cal_s_all: Vec<f64> = te_spoof_all
        .iter()
        .filter_map(|&p| beta.evaluate(p))
        .collect();
    let te_cal_s_clean: Vec<f64> = te_spoof_no_hr1
        .iter()
        .filter_map(|&p| beta.evaluate(p))
        .collect();
    let te_raw_s_clean: Vec<f64> = te_spoof_no_hr1.iter().map(|&p| raw_logit(p)).collect();

    Ok(json!({
        "n_train_live_frames": tr_live.len(),
        "n_train_spoof_clean_frames": tr_spoof.len(),
        "n_test_live_frames": te_live.len(),
        "n_test_spoof_all_dir_frames": te_spoof_all.len(),
        "n_test_spoof_excl_hr1_frames": te_spoof_no_hr1.len(),
        "n_test_hr1_frames": te_hr1.len(),
        "hr1_mean_p_live": json_opt(mean_f64(&te_hr1)),
        "live_mean_p_live": json_opt(mean_f64(&te_live)),
        "spoof_excl_hr1_mean_p_live": json_opt(mean_f64(&te_spoof_no_hr1)),
        "beta_params": { "a": beta.a(), "b": beta.b(), "c": beta.c() },
        "test_all_dir_raw_logit_psr": evaluate_proper_scoring_rules(&te_raw_l, &te_raw_s_all, 0.05).as_ref().map(psr_json),
        "test_all_dir_beta_psr": evaluate_proper_scoring_rules(&te_cal_l, &te_cal_s_all, 0.05).as_ref().map(psr_json),
        "test_excl_hr1_raw_logit_psr": evaluate_proper_scoring_rules(&te_raw_l, &te_raw_s_clean, 0.05).as_ref().map(psr_json),
        "test_excl_hr1_beta_psr": evaluate_proper_scoring_rules(&te_cal_l, &te_cal_s_clean, 0.05).as_ref().map(psr_json),
        "kaggle_mirror_hr1_note": "immada/casia-fasd places HR_1 videos inside spoof/ even though original CASIA-FASD defines HR_1 as high-resolution bona fide; both raw directory and HR_1-excluded metrics are reported",
    }))
}

// ---------------------------------------------------------------------------
// Gate 3.3: Temporally Correlated Sequential E-Processes
// ---------------------------------------------------------------------------

fn sample_ri_ar1(
    rng: &mut SplitMix64,
    len: usize,
    mu: f64,
    sigma_w: f64,
    tau_b: f64,
    rho_ar: f64,
) -> Vec<f64> {
    let b_s = tau_b * rng.next_normal();
    let innov_sd = sigma_w * ((1.0 - rho_ar) * (1.0 + rho_ar)).max(0.0).sqrt();
    let mut u = sigma_w * rng.next_normal();
    let mut out = Vec::with_capacity(len);
    for t in 0..len {
        if t > 0 {
            u = rho_ar * u + innov_sd * rng.next_normal();
        }
        out.push(mu + b_s + u);
    }
    out
}

fn run_gate_3_3_martingale(
    seed: u64,
    synthetic: bool,
    datasets_root: &Path,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
    max_videos: usize,
    max_frames_per_video: usize,
) -> Result<Value, String> {
    let mut rng = SplitMix64::new(seed ^ 0x3300_0003);
    let n_trials: usize = if synthetic { 2000 } else { 4000 };
    let alpha = 1e-3_f64;
    let thr = -alpha.ln();

    // 1. Naive i.i.d. SPRT on AR(1) rho = 0.95 (reproduces > 40x FAR explosion).
    let d_sep = 2.0_f64;
    let mut naive_iid_fas = 0usize;
    for _ in 0..n_trials {
        let seq = sample_ri_ar1(&mut rng, 30, 0.0, 1.0, 0.0, 0.95);
        let mut log_e = 0.0;
        for &x in &seq {
            log_e += d_sep * (x - 0.5 * d_sep);
            if log_e >= thr {
                naive_iid_fas += 1;
                break;
            }
        }
    }
    let naive_iid_far = naive_iid_fas as f64 / n_trials as f64;
    let naive_iid_mult = naive_iid_far / alpha;

    // 2. Static-m0 multiplicative betting misused on correlated frames (reproduces > 150x FAR)
    //    vs valid i.i.d. / conditional-m0_t BoundedBettingEProcess.
    let mut static_bet_fas = 0usize;
    let mut iid_bet_fas = 0usize;
    let m0_bet = 0.25_f64;
    for _ in 0..n_trials {
        let seq = sample_ri_ar1(&mut rng, 30, 0.0, 1.0, 0.0, 0.95);
        let mut bet_corr = BoundedBettingEProcess::new(3.0, 0.75).ok_or("bet_corr")?;
        for &z in &seq {
            // Threshold indicator U_t = 1{Z_t > 0.6745} has exact marginal mean m0 = 0.25.
            let u = if z > 0.674_489_75 { 1.0 } else { 0.0 };
            if let Some(le) = bet_corr.update(u, m0_bet) {
                if le >= thr {
                    static_bet_fas += 1;
                    break;
                }
            }
        }
        let mut bet_iid = BoundedBettingEProcess::new(3.0, 0.75).ok_or("bet_iid")?;
        for _ in 0..30 {
            let u = if rng.next_unit_open() < m0_bet {
                1.0
            } else {
                0.0
            };
            if let Some(le) = bet_iid.update(u, m0_bet) {
                if le >= thr {
                    iid_bet_fas += 1;
                    break;
                }
            }
        }
    }
    let static_bet_far = static_bet_fas as f64 / n_trials as f64;
    let static_bet_mult = static_bet_far / alpha;
    let iid_bet_far = iid_bet_fas as f64 / n_trials as f64;

    // 3. Running (1/t) harmonic optional-stopping violation (> 2x alpha) vs fixed (1/t_max)
    //    FrameAveragedBoundedEProcess (monotone, saturating, exact anytime <= alpha).
    let alpha_harm = 0.05_f64;
    let t_harm = 30usize;
    let mut running_harm_fas = 0usize;
    let mut fixed_harm_fas = 0usize;
    for _ in 0..n_trials {
        let u = rng.next_unit_open();
        let mut cum = 0.0;
        let mut hit_t: Option<usize> = None;
        for t in 1..=t_harm {
            let p_t = alpha_harm / (t as f64);
            if u >= cum && u < cum + p_t {
                hit_t = Some(t);
                break;
            }
            cum += p_t;
        }
        let mut e_sum = 0.0;
        let mut run_hit = false;
        let mut fix_hit = false;
        for t in 1..=t_harm {
            let e_t = if hit_t == Some(t) {
                (t as f64) / alpha_harm
            } else {
                0.0
            };
            e_sum += e_t;
            if e_sum / (t as f64) >= 1.0 / alpha_harm {
                run_hit = true;
            }
            if e_sum / (t_harm as f64) >= 1.0 / alpha_harm {
                fix_hit = true;
            }
        }
        if run_hit {
            running_harm_fas += 1;
        }
        if fix_hit {
            fixed_harm_fas += 1;
        }
    }
    let running_harm_far = running_harm_fas as f64 / n_trials as f64;
    let running_harm_mult = running_harm_far / alpha_harm;
    let fixed_harm_far = fixed_harm_fas as f64 / n_trials as f64;

    // Verify FrameAveragedBoundedEProcess monotonicity, saturation past t_max, and anytime FAR across correlations.
    let mut avg_monotone_and_saturates = true;
    {
        let mut fap = FrameAveragedBoundedEProcess::new(0.25, 0.75 / 0.25, 5).ok_or("fap")?;
        let mut prev = f64::NEG_INFINITY;
        for _ in 0..5 {
            let cur = fap.update(0.8).ok_or("fap update")?;
            if cur < prev {
                avg_monotone_and_saturates = false;
            }
            prev = cur;
        }
        let at_5 = prev;
        let at_6 = fap.update(1.0).ok_or("fap sat")?;
        if (at_6 - at_5).abs() > 1e-15 || fap.frames() != 5 {
            avg_monotone_and_saturates = false;
        }
    }

    // 4. Trap #1 (fixed rho_eff = 0.80 vs rho_true = 0.98) & Profile-Null UI immunity.
    let mut trap1_fixed_fas = 0usize;
    let mut trap1_ui_fas = 0usize;
    let rho_eff = 0.80_f64;
    let inv_var_eff = 1.0 / (1.0 - rho_eff * rho_eff);
    for _ in 0..n_trials {
        let seq = sample_ri_ar1(&mut rng, 30, 0.0, 1.0, 0.0, 0.98);
        let mut log_e_fix = d_sep * (seq[0] - 0.5 * d_sep);
        let mut fix_hit = log_e_fix >= thr;
        for t in 1..seq.len() {
            let m0 = rho_eff * seq[t - 1];
            let m1 = rho_eff * seq[t - 1] + (1.0 - rho_eff) * d_sep;
            log_e_fix += ((m1 - m0) * ((seq[t] - m0) + (seq[t] - m1))) * 0.5 * inv_var_eff;
            if log_e_fix >= thr {
                fix_hit = true;
                break;
            }
        }
        if fix_hit {
            trap1_fixed_fas += 1;
        }

        let mut ui = ProfileNullAr1PadEProcess::new(0.0, d_sep, 1.0, 0.5, 0.0, [0.2, 0.6, 0.9])
            .ok_or("trap1 ui")?;
        for &x in &seq {
            if let Some(le) = ui.update(x) {
                if le >= thr {
                    trap1_ui_fas += 1;
                    break;
                }
            }
        }
    }
    let trap1_fixed_far = trap1_fixed_fas as f64 / n_trials as f64;
    let trap1_ui_far = trap1_ui_fas as f64 / n_trials as f64;

    // 5. Trap #2 (T = 90, rho_ar = 0.70, rho_subj in {0.60, 0.85}): pure AR(1) fails while
    //    RiAr1IdentityMartingale & ProfileNullAr1PadEProcess & Vovk-Wang merged hold FAR <= alpha.
    let mut trap2_rows = Vec::new();
    let mut trap2_all_safe = true;
    for &rho_subj in &[0.60_f64, 0.85] {
        let sigma_w = (1.0 - rho_subj).sqrt();
        let tau_b = rho_subj.sqrt();
        let mut pure_ar1_fas = 0usize;
        let mut ri_id_fas = 0usize;
        let mut ui_pad_fas = 0usize;
        let mut avg_pad_fas = 0usize;
        let mut merged_fas = 0usize;

        for _ in 0..n_trials {
            let seq = sample_ri_ar1(&mut rng, 90, 0.0, sigma_w, tau_b, 0.70);
            // Pure AR(1) ignoring random intercept (tau_b = 0).
            let mut pure_ar1 = RiAr1IdentityMartingale::new_with_min_rho_subj(
                0.0, d_sep, 1.0, 0.0, 0.70, 12.0, 0.0,
            )
            .ok_or("pure_ar1")?;
            let mut ri_id = RiAr1IdentityMartingale::new(
                0.0,
                d_sep,
                sigma_w,
                tau_b.max((3.0_f64 * sigma_w * sigma_w).sqrt()),
                0.70,
                12.0,
            )
            .ok_or("ri_id")?;
            let mut ui_pad = ProfileNullAr1PadEProcess::new(
                0.0,
                d_sep,
                sigma_w.max(0.5),
                tau_b.max(1.0),
                0.5,
                [0.2, 0.6, 0.9],
            )
            .ok_or("ui_pad")?;
            let mut avg_pad =
                FrameAveragedBoundedEProcess::new(0.25, 0.75 / 0.25, 90).ok_or("avg_pad")?;

            let (mut h_pure, mut h_ri, mut h_ui, mut h_avg, mut h_mrg) =
                (false, false, false, false, false);
            for &x in &seq {
                if let Some(le) = pure_ar1.update(x) {
                    if le >= thr {
                        h_pure = true;
                    }
                }
                if let Some(le) = ri_id.update(x) {
                    if le >= thr {
                        h_ri = true;
                    }
                }
                let le_ui = ui_pad.update(x).unwrap_or(f64::NEG_INFINITY);
                if le_ui >= thr {
                    h_ui = true;
                }
                let u_t = if x > 0.674_489_75 { 1.0 } else { 0.0 };
                let le_avg = avg_pad.update(u_t).unwrap_or(f64::NEG_INFINITY);
                if le_avg >= thr {
                    h_avg = true;
                }
                if let Some(le_m) = vovk_wang_arithmetic_merge_log_e(&[le_ui, le_avg], &[0.5, 0.5])
                {
                    if le_m >= thr {
                        h_mrg = true;
                    }
                }
            }
            if h_pure {
                pure_ar1_fas += 1;
            }
            if h_ri {
                ri_id_fas += 1;
            }
            if h_ui {
                ui_pad_fas += 1;
            }
            if h_avg {
                avg_pad_fas += 1;
            }
            if h_mrg {
                merged_fas += 1;
            }
        }
        let f_pure = pure_ar1_fas as f64 / n_trials as f64;
        let f_ri = ri_id_fas as f64 / n_trials as f64;
        let f_ui = ui_pad_fas as f64 / n_trials as f64;
        let f_avg = avg_pad_fas as f64 / n_trials as f64;
        let f_mrg = merged_fas as f64 / n_trials as f64;
        // Allow finite-sample 3-sigma MC slack above alpha (exact Ville holds in expectation).
        let mc_cap = alpha + 3.0 * (alpha * (1.0 - alpha) / n_trials as f64).sqrt();
        trap2_all_safe &= f_pure > 10.0 * alpha
            && f_ri <= mc_cap
            && f_ui <= mc_cap
            && f_avg <= mc_cap
            && f_mrg <= mc_cap;
        trap2_rows.push(json!({
            "rho_subj": rho_subj,
            "pure_ar1_far": f_pure,
            "pure_ar1_mult": f_pure / alpha,
            "ri_ar1_id_far": f_ri,
            "profile_null_ui_far": f_ui,
            "frame_avg_bounded_far": f_avg,
            "vovk_wang_merged_far": f_mrg,
        }));
    }

    // 6. Shaken/oscillating spoofs (rho in {-0.80, +0.50}), negative-tail immunity, mean-1e6 shift,
    //    Fan-Jiao-Wang, Ville non-closing, and reset() determinism.
    let mut osc_all_safe = true;
    let mut osc_rows = Vec::new();
    for &rho_osc in &[-0.80_f64, 0.50] {
        let mut ui_fas = 0usize;
        for _ in 0..n_trials {
            let seq = sample_ri_ar1(&mut rng, 30, 0.0, 1.0, 0.0, rho_osc);
            let mut ui = ProfileNullAr1PadEProcess::new(0.0, d_sep, 1.0, 0.5, 0.0, [0.2, 0.6, 0.9])
                .ok_or("osc ui")?;
            for &x in &seq {
                if let Some(le) = ui.update(x) {
                    if le >= thr {
                        ui_fas += 1;
                        break;
                    }
                }
            }
        }
        let far = ui_fas as f64 / n_trials as f64;
        let mc_cap = alpha + 3.0 * (alpha * (1.0 - alpha) / n_trials as f64).sqrt();
        osc_all_safe &= far <= mc_cap;
        osc_rows.push(json!({ "rho_true": rho_osc, "ui_far": far }));
    }

    // Negative-tail shake immunity: alternating -8.0 / -6.0 must never yield positive log_e.
    let mut neg_tail_immune = true;
    {
        let mut ri = RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.7, 10.0).ok_or("neg ri")?;
        let mut ui = ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.5, 1.0, 0.5, [0.2, 0.6, 0.9])
            .ok_or("neg ui")?;
        for t in 0..20 {
            let x = if t % 2 == 0 { -8.0 } else { -5.0 };
            if ri.update(x).is_none_or(|le| le > 0.0) || ui.update(x).is_none_or(|le| le > 0.0) {
                neg_tail_immune = false;
            }
        }
    }

    // Mean-1e6 shift invariance at rho = 0.999.
    let shift = 1_000_000.0_f64;
    let seq_base = sample_ri_ar1(&mut rng, 20, 0.0, 1.0, 0.0, 0.999);
    let mut ui_base = ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 0.5, 0.0, [0.2, 0.6, 0.9])
        .ok_or("ui_base")?;
    let mut ui_shifted =
        ProfileNullAr1PadEProcess::new(shift, shift + 2.0, 1.0, 0.5, 0.0, [0.2, 0.6, 0.9])
            .ok_or("ui_shifted")?;
    let mut max_shift_diff = 0.0_f64;
    for &x in &seq_base {
        let a = ui_base.update(x).ok_or("base upd")?;
        let b = ui_shifted.update(x + shift).ok_or("shift upd")?;
        max_shift_diff = max_shift_diff.max((a - b).abs());
    }
    let mean_1e6_ok = max_shift_diff < 1e-6;

    // Fan-Jiao-Wang + Ville non-closing + reset() determinism.
    let fjw_ok = fan_jiao_wang_mv_e(3.0, 0.0, 1.0, 0.5, 20.0).is_some_and(|v| v > 1.0)
        && fan_jiao_wang_mv_e(-3.0, 0.0, 1.0, 0.5, 20.0) == Some(0.5);
    let ville_ok = evaluate_non_closing_ville(2.0, 0.01, None, None, 5, 5)
        == SequentialStopDecision::FailClosedTimeout
        && evaluate_non_closing_ville(10.0, 0.01, Some(5.0), Some(0.1), 2, 5)
            == SequentialStopDecision::EarlyDenySpoof;
    let reset_ok = {
        let mut ui = ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 0.5, 0.0, [0.2, 0.6, 0.9])
            .ok_or("reset ui")?;
        let first = ui.update(1.5).ok_or("first")?;
        let _ = ui.update(2.2);
        ui.reset();
        let second = ui.update(1.5).ok_or("second")?;
        let algebraic_3_of_5_ok =
            (0u8..32).all(|mask| {
                let win: Vec<f32> = (0..5)
                    .map(|b| if (mask & (1 << b)) != 0 { 0.70 } else { 0.30 })
                    .collect();
                let early_or_med = (1..=5).any(|k| {
                    vit_vote_early_spoof_guaranteed(&win[..k]) || vit_vote_denies(&win[..k])
                });
                early_or_med == vit_vote_denies(&win)
            }) && !vit_vote_early_spoof_guaranteed(&[0.9, 0.9, 0.9, f32::NAN])
                && !vit_vote_early_spoof_guaranteed(&[0.9, 0.9, 0.9, 0.1, 0.1]);
        first.to_bits() == second.to_bits() && algebraic_3_of_5_ok
    };

    // 7. Real video streams: casia_fasd (train -> test) & oulu_casia_nir (NI + VL).
    let mut real_map = Map::new();
    let mut real_martingale_ok = true;
    if !synthetic {
        let Some(m) = models else {
            return Err("VisionModels required for real Gate 3.3 evaluation".to_string());
        };
        let casia_vids = cache
            .ensure_casia_fasd(datasets_root, m, max_videos, max_frames_per_video)?
            .to_vec();
        let casia_seq_rep = eval_casia_sequential(&casia_vids)?;
        real_martingale_ok &= casia_seq_rep["clean_spoof_anytime_apcer_ok"]
            .as_bool()
            .unwrap_or(false)
            && casia_seq_rep["early_deny_faster_than_vote5"]
                .as_bool()
                .unwrap_or(false);
        real_map.insert("casia_fasd_videos".to_string(), casia_seq_rep);

        let oulu_seqs = cache
            .ensure_oulu_sequences(datasets_root, m, max_frames_per_video)?
            .to_vec();
        real_map.insert(
            "oulu_casia_nir_sequences".to_string(),
            eval_oulu_sequences(&oulu_seqs),
        );
    }

    let mc_cap_001 = alpha + 3.0 * (alpha * (1.0 - alpha) / n_trials as f64).sqrt();
    let mc_cap_005 = alpha_harm + 3.0 * (alpha_harm * (1.0 - alpha_harm) / n_trials as f64).sqrt();
    let syn_ok = naive_iid_mult > 40.0
        && static_bet_mult > 150.0
        && iid_bet_far <= mc_cap_001
        && running_harm_mult > 2.0
        && fixed_harm_far <= mc_cap_005
        && avg_monotone_and_saturates
        && trap1_fixed_far > 10.0 * alpha
        && trap1_ui_far <= mc_cap_001
        && trap2_all_safe
        && osc_all_safe
        && neg_tail_immune
        && mean_1e6_ok
        && fjw_ok
        && ville_ok
        && reset_ok;

    let pass = syn_ok && real_martingale_ok;

    Ok(json!({
        "gate": "3.3_martingale",
        "pass": pass,
        "mc_trials_per_scenario": n_trials,
        "alpha": alpha,
        "naive_iid_ar1_0.95": { "far": naive_iid_far, "alpha_multiple": naive_iid_mult },
        "static_m0_betting_correlated": { "far": static_bet_far, "alpha_multiple": static_bet_mult },
        "predictable_iid_betting": { "far": iid_bet_far },
        "harmonic_optional_stopping_alpha_0.05": {
            "running_1_over_t_far": running_harm_far,
            "running_alpha_multiple": running_harm_mult,
            "fixed_1_over_tmax_far": fixed_harm_far,
            "frame_avg_monotone_and_saturates": avg_monotone_and_saturates,
        },
        "trap1_fixed_0.80_vs_true_0.98": {
            "fixed_rho_far": trap1_fixed_far,
            "fixed_rho_mult": trap1_fixed_far / alpha,
            "profile_null_ui_far": trap1_ui_far,
        },
        "trap2_t90_rho_ar_0.70": trap2_rows,
        "oscillating_shaken_spoofs": osc_rows,
        "negative_tail_shake_immune": neg_tail_immune,
        "mean_1e6_shift_max_diff": max_shift_diff,
        "fan_jiao_wang_ok": fjw_ok,
        "ville_non_closing_ok": ville_ok,
        "reset_determinism_ok": reset_ok,
        "real_datasets": if synthetic { Value::Null } else { Value::Object(real_map) },
    }))
}

fn estimate_lag1_rho(series_list: &[Vec<f64>]) -> Option<f64> {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    for s in series_list {
        for w in s.windows(2) {
            xs.push(w[0]);
            ys.push(w[1]);
        }
    }
    pearson_r(&xs, &ys)
}

#[derive(Clone, Copy, Debug)]
struct CompositeNullMeanEnvelopes {
    raw_spoof_mu_tr: f64,
    raw_live_mu_tr: f64,
    mu0_max: f64,
    mu1: f64,
    rev_mu0_max: f64,
    rev_mu1: f64,
}

/// Computes forward (`H_0 = spoof` on `+pad_llr`) and reverse (`H_0 = live` on `-pad_llr`)
/// composite-null mean ceilings without ever pulling a null ceiling down below the empirical
/// train null mean or `q75`. Only the design alternative (`mu1`, `rev_mu1`) is shifted away
/// by at least `0.5` nats so `Theta_true subseteq Theta_0` always holds.
fn compute_composite_null_mean_envelopes(
    tr_spoof_means: &[f64],
    tr_live_means: &[f64],
) -> CompositeNullMeanEnvelopes {
    let raw_spoof_mu_tr = mean_f64(tr_spoof_means).unwrap_or(-2.0);
    let raw_live_mu_tr = mean_f64(tr_live_means).unwrap_or(2.0);
    let mu0_max = quantile_f64(tr_spoof_means, 0.75)
        .unwrap_or(raw_spoof_mu_tr)
        .max(raw_spoof_mu_tr);
    let mu1 = raw_live_mu_tr.max(mu0_max + 0.5);
    let tr_neg_live_means: Vec<f64> = tr_live_means.iter().map(|&m| -m).collect();
    let rev_mu0_max = quantile_f64(&tr_neg_live_means, 0.75)
        .unwrap_or(-raw_live_mu_tr)
        .max(-raw_live_mu_tr);
    let rev_mu1 = (-raw_spoof_mu_tr).max(rev_mu0_max + 0.5);
    CompositeNullMeanEnvelopes {
        raw_spoof_mu_tr,
        raw_live_mu_tr,
        mu0_max,
        mu1,
        rev_mu0_max,
        rev_mu1,
    }
}

fn eval_casia_sequential(videos: &[CasiaVideoScored]) -> Result<Value, String> {
    // 1. Fit BetaCalibrator & conservative spoof/live envelopes strictly on train split.
    let mut tr_live_p = Vec::new();
    let mut tr_spoof_p = Vec::new();
    for v in videos {
        if !v.is_train {
            continue;
        }
        for &pf in &v.p_fakes {
            if let CueObservation::Observed(pl) = p_live_from_p_fake(pf) {
                if v.is_live_dir {
                    tr_live_p.push(pl);
                } else if v.vtype != "HR_1" {
                    tr_spoof_p.push(pl);
                }
            }
        }
    }
    let beta = fit_beta_calibrator(&tr_live_p, &tr_spoof_p).ok_or("casia seq beta fit")?;

    let paired_frames = |v: &CasiaVideoScored| -> Vec<(f64, f64)> {
        v.p_fakes
            .iter()
            .filter_map(|&pf| match p_live_from_p_fake(pf) {
                CueObservation::Observed(pl) => beta.evaluate(pl).map(|llr| (pf, llr)),
                CueObservation::Absent(_) => None,
            })
            .collect()
    };

    let mut tr_spoof_series = Vec::new();
    let mut tr_live_series = Vec::new();
    let mut tr_spoof_means = Vec::new();
    let mut tr_spoof_within_vars = Vec::new();
    let mut tr_live_means = Vec::new();
    let mut tr_live_within_vars = Vec::new();
    for v in videos {
        if !v.is_train {
            continue;
        }
        let ls: Vec<f64> = paired_frames(v).into_iter().map(|(_, llr)| llr).collect();
        if ls.len() < 2 {
            continue;
        }
        if v.is_live_dir {
            if let Some(mu) = mean_f64(&ls) {
                tr_live_means.push(mu);
                let wv =
                    ls.iter().map(|&x| (x - mu) * (x - mu)).sum::<f64>() / (ls.len() - 1) as f64;
                tr_live_within_vars.push(wv);
            }
            tr_live_series.push(ls);
        } else if v.vtype != "HR_1" {
            if let Some(mu) = mean_f64(&ls) {
                tr_spoof_means.push(mu);
                let wv =
                    ls.iter().map(|&x| (x - mu) * (x - mu)).sum::<f64>() / (ls.len() - 1) as f64;
                tr_spoof_within_vars.push(wv);
            }
            tr_spoof_series.push(ls);
        }
    }

    let rho1_spoof = estimate_lag1_rho(&tr_spoof_series);
    let rho1_live = estimate_lag1_rho(&tr_live_series);
    let mean_env = compute_composite_null_mean_envelopes(&tr_spoof_means, &tr_live_means);
    let tau_b_spoof = std_f64(&tr_spoof_means).unwrap_or(1.5).max(0.25);
    let sigma_w_spoof = mean_f64(&tr_spoof_within_vars)
        .unwrap_or(1.0)
        .sqrt()
        .max(0.25);
    let tau_b_live = std_f64(&tr_live_means).unwrap_or(1.5).max(0.25);
    let sigma_w_live = mean_f64(&tr_live_within_vars)
        .unwrap_or(1.0)
        .sqrt()
        .max(0.25);
    // Conservative upper envelopes (1.5x spoof SD, 1.25x live SD) so true test nulls lie inside H_0.
    let sigma_w_env = (1.5 * sigma_w_spoof).max(0.5);
    let tau_b_env = (1.5 * tau_b_spoof).max(0.5);
    let rev_sigma_w_env = (1.25 * sigma_w_live).max(0.25);
    let rev_tau_b_env = (1.25 * tau_b_live).max(0.25);

    // True train null means `m0` for FrameAveragedBoundedEProcess (per Spec Sec. 5.4 R2-M1).
    let m0_spoof_p_live = mean_f64(&tr_spoof_p).unwrap_or(0.45).clamp(0.05, 0.85);
    let m0_live_p_fake = mean_f64(&tr_live_p.iter().map(|&p| 1.0 - p).collect::<Vec<_>>())
        .unwrap_or(0.45)
        .clamp(0.02, 0.90);

    // 2. Evaluate on held-out casia_fasd/test videos.
    let alpha_apcer = 0.05_f64;
    let thr_accept = -alpha_apcer.ln();
    let alpha_deny = 0.20_f64;
    let thr_deny = -alpha_deny.ln();
    let frame_avg_early_deny_feasible = m0_live_p_fake < 0.75 * alpha_deny;

    let eval_group = |group: &[&CasiaVideoScored]| -> Value {
        let mut n_vids = 0usize;
        let mut ui_acc = 0usize;
        let mut avg_acc = 0usize;
        let mut merged_acc = 0usize;
        let mut naive_iid_acc = 0usize;
        let mut avg_deny_hits = 0usize;
        let mut avg_deny_frames = Vec::new();
        let mut rev_ui_deny_hits = 0usize;
        let mut rev_ui_deny_frames = Vec::new();
        let mut med5_deny_hits = 0usize;

        for v in group {
            let frames = paired_frames(v);
            if frames.is_empty() {
                continue;
            }
            n_vids += 1;
            let horizon = frames.len().min(30);
            let t_max = u32::try_from(horizon).unwrap_or(30);
            let mut ui = ProfileNullAr1PadEProcess::new(
                mean_env.mu0_max,
                mean_env.mu1,
                sigma_w_env,
                tau_b_env,
                tau_b_env.min(0.5),
                [0.2, 0.7, 0.97],
            );
            let mut avg = FrameAveragedBoundedEProcess::new(
                m0_spoof_p_live,
                (0.75 / m0_spoof_p_live).min(1.0 / m0_spoof_p_live),
                t_max,
            );
            let mut rev_avg_deny = FrameAveragedBoundedEProcess::new(
                m0_live_p_fake,
                (0.75 / m0_live_p_fake).min(1.0 / m0_live_p_fake),
                5,
            );
            let mut rev_ui_deny = ProfileNullAr1PadEProcess::new(
                mean_env.rev_mu0_max,
                mean_env.rev_mu1,
                rev_sigma_w_env,
                rev_tau_b_env,
                rev_tau_b_env,
                [0.2, 0.7, 0.97],
            );
            let (mut hit_ui, mut hit_avg, mut hit_mrg, mut hit_iid) = (false, false, false, false);
            let mut avg_deny_frame: Option<usize> = None;
            let mut rev_ui_deny_frame: Option<usize> = None;
            let mut iid_sum = 0.0_f64;
            for (idx, &(pf, llr)) in frames.iter().take(horizon).enumerate() {
                let pl = (1.0 - pf).clamp(0.0, 1.0);
                iid_sum += llr;
                if iid_sum >= thr_accept {
                    hit_iid = true;
                }
                let le_ui = ui
                    .as_mut()
                    .and_then(|p| p.update(llr))
                    .unwrap_or(f64::NEG_INFINITY);
                let le_avg = avg
                    .as_mut()
                    .and_then(|p| p.update(pl))
                    .unwrap_or(f64::NEG_INFINITY);
                if le_ui >= thr_accept {
                    hit_ui = true;
                }
                if le_avg >= thr_accept {
                    hit_avg = true;
                }
                if let Some(lm) = vovk_wang_arithmetic_merge_log_e(&[le_ui, le_avg], &[0.5, 0.5]) {
                    if lm >= thr_accept {
                        hit_mrg = true;
                    }
                }
                if idx < 5 {
                    if avg_deny_frame.is_none() {
                        if let Some(ld) = rev_avg_deny
                            .as_mut()
                            .and_then(|p| p.update(pf.clamp(0.0, 1.0)))
                        {
                            if ld >= thr_deny {
                                avg_deny_frame = Some(idx + 1);
                            }
                        }
                    }
                    if rev_ui_deny_frame.is_none() {
                        if let Some(ld) = rev_ui_deny.as_mut().and_then(|p| p.update(-llr)) {
                            if ld >= thr_deny {
                                rev_ui_deny_frame = Some(idx + 1);
                            }
                        }
                    }
                }
            }
            if hit_ui {
                ui_acc += 1;
            }
            if hit_avg {
                avg_acc += 1;
            }
            if hit_mrg {
                merged_acc += 1;
            }
            if hit_iid {
                naive_iid_acc += 1;
            }
            if let Some(df) = avg_deny_frame {
                avg_deny_hits += 1;
                avg_deny_frames.push(df as f64);
            } else {
                avg_deny_frames.push(5.0);
            }
            if let Some(df) = rev_ui_deny_frame {
                rev_ui_deny_hits += 1;
                rev_ui_deny_frames.push(df as f64);
            } else {
                rev_ui_deny_frames.push(5.0);
            }
            if frames.len() >= 5 {
                let first5_pf: Vec<f64> = frames.iter().take(5).map(|&(pf, _)| pf).collect();
                let med5 = median_f64(&first5_pf).unwrap_or(0.0);
                if med5 >= 0.55 {
                    med5_deny_hits += 1;
                }
            }
        }
        let rate = |c: usize| -> Option<f64> { (n_vids > 0).then(|| c as f64 / n_vids as f64) };
        json!({
            "n_videos": n_vids,
            "ui_accept_rate": json_opt(rate(ui_acc)),
            "frame_avg_accept_rate": json_opt(rate(avg_acc)),
            "vovk_wang_merged_accept_rate": json_opt(rate(merged_acc)),
            "naive_iid_accept_rate": json_opt(rate(naive_iid_acc)),
            "frame_avg_early_deny_rate_within_5": json_opt(rate(avg_deny_hits)),
            "frame_avg_early_deny_mean_stop_frame": json_opt(mean_f64(&avg_deny_frames)),
            "rev_ui_early_deny_rate_within_5": json_opt(rate(rev_ui_deny_hits)),
            "rev_ui_early_deny_mean_stop_frame": json_opt(mean_f64(&rev_ui_deny_frames)),
            "fixed_5frame_median_deny_rate": json_opt(rate(med5_deny_hits)),
        })
    };

    let te_live: Vec<&CasiaVideoScored> = videos
        .iter()
        .filter(|v| !v.is_train && v.is_live_dir)
        .collect();
    let te_spoof_all: Vec<&CasiaVideoScored> = videos
        .iter()
        .filter(|v| !v.is_train && !v.is_live_dir)
        .collect();
    let te_spoof_clean: Vec<&CasiaVideoScored> = videos
        .iter()
        .filter(|v| !v.is_train && !v.is_live_dir && v.vtype != "HR_1")
        .collect();
    let te_hr1: Vec<&CasiaVideoScored> = videos
        .iter()
        .filter(|v| !v.is_train && !v.is_live_dir && v.vtype == "HR_1")
        .collect();

    let live_rep = eval_group(&te_live);
    let spoof_all_rep = eval_group(&te_spoof_all);
    let spoof_clean_rep = eval_group(&te_spoof_clean);
    let hr1_rep = eval_group(&te_hr1);

    let live_n = live_rep["n_videos"].as_u64().unwrap_or(0);
    let spoof_clean_n = spoof_clean_rep["n_videos"].as_u64().unwrap_or(0);
    let clean_ui_apcer = spoof_clean_rep["ui_accept_rate"].as_f64().unwrap_or(1.0);
    let clean_mrg_apcer = spoof_clean_rep["vovk_wang_merged_accept_rate"]
        .as_f64()
        .unwrap_or(1.0);
    let rev_mean_stop = spoof_clean_rep["rev_ui_early_deny_mean_stop_frame"]
        .as_f64()
        .unwrap_or(5.0);
    let live_rev_deny_rate = live_rep["rev_ui_early_deny_rate_within_5"]
        .as_f64()
        .unwrap_or(1.0);

    Ok(json!({
        "train_spoof_lag1_rho": json_opt(rho1_spoof),
        "train_live_lag1_rho": json_opt(rho1_live),
        "train_envelopes": {
            "raw_spoof_mu_tr": mean_env.raw_spoof_mu_tr,
            "raw_live_mu_tr": mean_env.raw_live_mu_tr,
            "train_mean_llr_gap": mean_env.raw_live_mu_tr - mean_env.raw_spoof_mu_tr,
            "mu0_max": mean_env.mu0_max,
            "mu1": mean_env.mu1,
            "sigma_w_env": sigma_w_env,
            "tau_b_env": tau_b_env,
            "rev_mu0_max": mean_env.rev_mu0_max,
            "rev_mu1": mean_env.rev_mu1,
            "rev_sigma_w_env": rev_sigma_w_env,
            "rev_tau_b_env": rev_tau_b_env,
            "m0_spoof_p_live": m0_spoof_p_live,
            "m0_live_p_fake": m0_live_p_fake,
            "frame_avg_early_deny_standalone_feasible": frame_avg_early_deny_feasible,
        },
        "alpha_apcer": alpha_apcer,
        "alpha_early_deny": alpha_deny,
        "test_live": live_rep,
        "test_spoof_all_dir": spoof_all_rep,
        "test_spoof_excl_hr1": spoof_clean_rep,
        "test_hr1_isolated": hr1_rep,
        "clean_spoof_anytime_apcer_ok": spoof_clean_n > 0
            && clean_ui_apcer <= alpha_apcer + 1e-12
            && clean_mrg_apcer <= alpha_apcer + 1e-12,
        "early_deny_faster_than_vote5": live_n > 0
            && spoof_clean_n > 0
            && rev_mean_stop < 5.0
            && live_rev_deny_rate <= alpha_deny + 1e-12,
    }))
}

fn eval_oulu_sequences(seqs: &[OuluSeqScored]) -> Value {
    let mut ni_pf = Vec::new();
    let mut vl_pf = Vec::new();
    let mut ni_cos = Vec::new();
    let mut vl_cos = Vec::new();
    for s in seqs {
        if s.modality == "NI" {
            ni_pf.push(s.p_fakes.clone());
            if s.cos_to_first.len() >= 2 {
                ni_cos.push(s.cos_to_first.clone());
            }
        } else {
            vl_pf.push(s.p_fakes.clone());
            if s.cos_to_first.len() >= 2 {
                vl_cos.push(s.cos_to_first.clone());
            }
        }
    }
    json!({
        "ni_sequences": ni_pf.len(),
        "vl_sequences": vl_pf.len(),
        "ni_pad_ir_lag1_rho": json_opt(estimate_lag1_rho(&ni_pf)),
        "vl_pad_vit_lag1_rho": json_opt(estimate_lag1_rho(&vl_pf)),
        "ni_identity_cos_lag1_rho": json_opt(estimate_lag1_rho(&ni_cos)),
        "vl_identity_cos_lag1_rho": json_opt(estimate_lag1_rho(&vl_cos)),
    })
}

// ---------------------------------------------------------------------------
// Gate 3.4: Conformal PAC/RCPS, Mondrian BPCER & Conditional CTM Drift
// ---------------------------------------------------------------------------

fn run_gate_3_4_conformal(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let seed = cli.seed;
    let synthetic = cli.synthetic;
    let datasets_root = cli.datasets.as_path();
    let repo_root = cli.repo_root.as_path();
    let max_videos = cli.max_videos;
    let max_frames_per_video = cli.max_frames_per_video;
    let max_per_id = cli.max_per_id;
    let mut rng = SplitMix64::new(seed ^ 0x3400_0004);

    // 1. Exact Table 3 PAC sample counts + n = 100_000 large-n underflow guard + n = 5..10 rejection.
    let table3: &[(f64, f64, usize, usize)] = &[
        (0.05, 0.05, 0, 59),
        (0.05, 0.01, 0, 90),
        (0.05, 0.05, 1, 93),
        (0.05, 0.05, 5, 208),
        (0.01, 0.05, 0, 299),
        (0.01, 0.01, 0, 459),
        (0.01, 0.05, 1, 473),
        (0.01, 0.05, 5, 1_049),
        (0.001, 0.05, 0, 2_995),
        (0.001, 0.01, 0, 4_603),
        (0.001, 0.05, 1, 4_742),
        (0.001, 0.05, 5, 10_511),
        (1e-4, 0.05, 0, 29_956),
        (1e-4, 0.01, 0, 46_050),
    ];
    let mut table3_all_exact = true;
    for &(alpha, delta, exp_k, n_min) in table3 {
        let scores: Vec<f64> = (0..n_min).map(|i| i as f64).collect();
        let exact_ok =
            pac_clopper_pearson_threshold(&scores, alpha, delta).is_some_and(|b| b.k_err == exp_k);
        let below_ok = if exp_k == 0 {
            pac_clopper_pearson_threshold(&scores[..n_min - 1], alpha, delta).is_none()
        } else {
            pac_clopper_pearson_threshold(&scores[..n_min - 1], alpha, delta)
                .is_none_or(|b| b.k_err < exp_k)
        };
        table3_all_exact &= exact_ok && below_ok;
    }

    let scores_100k: Vec<f64> = (0..100_000).map(|i| i as f64 * 1e-5).collect();
    let k_100k = pac_clopper_pearson_threshold(&scores_100k, 0.05, 0.05).map(|b| b.k_err);
    let large_n_exact = k_100k == Some(4_886);

    let mut small_n_rejected = true;
    let floor_n5 = zero_error_pac_risk_floor(5, 0.05).unwrap_or(0.0);
    let floor_n10 = zero_error_pac_risk_floor(10, 0.05).unwrap_or(0.0);
    for n in 5..=10usize {
        let s: Vec<f64> = (0..n).map(|i| i as f64).collect();
        if pac_clopper_pearson_threshold(&s, 0.25, 0.05).is_some() {
            small_n_rejected = false;
        }
    }
    let floors_ok = (floor_n5 - 0.450_72).abs() < 1e-4 && (floor_n10 - 0.258_866).abs() < 1e-4;

    // 2. Khazem (2026) identity-level FMR audit (synthetic + committed ff-*-aura.txt & lfw-aura.txt).
    let dummy_sorted: Vec<f64> = (0..10_000).map(|i| i as f64 / 10_000.0).collect();
    let khazem_m100 = audit_identity_level_fmr(100, &dummy_sorted, 1e-3).ok_or("khazem m100")?;
    let khazem_m5000 =
        audit_identity_level_fmr(5_000, &dummy_sorted, 1e-3).ok_or("khazem m5000")?;
    let khazem_syn_ok =
        !khazem_m100.target_alpha_certifiable && khazem_m5000.target_alpha_certifiable;
    let ff_audit = audit_fairface_and_lfw_txt(repo_root);

    // 3. Synthetic Asymmetric Mondrian / Clustered / Overlapping QR audit.
    let pai_a: Vec<f64> = (0..120).map(|_| -2.0 + 0.6 * rng.next_normal()).collect();
    let pai_b: Vec<f64> = (0..120).map(|_| -0.5 + 0.7 * rng.next_normal()).collect();
    let bf_s1: Vec<f64> = (0..80).map(|_| 3.0 + 0.8 * rng.next_normal()).collect();
    let bf_s2: Vec<f64> = (0..80).map(|_| 1.8 + 0.9 * rng.next_normal()).collect();
    let bf_rare: Vec<f64> = (0..6).map(|_| 2.2 + 0.8 * rng.next_normal()).collect();
    let feat_rows: Vec<(Vec<f64>, f64)> = bf_s1
        .iter()
        .map(|&s| (vec![1.0, 0.0], s))
        .chain(bf_s2.iter().map(|&s| (vec![1.0, 1.0], s)))
        .collect();
    let feat_refs: Vec<(&[f64], f64)> = feat_rows.iter().map(|(f, y)| (f.as_slice(), *y)).collect();
    let asym_syn = evaluate_asymmetric_conformal_audit(
        &[("print_matte", &pai_a), ("replay_oled", &pai_b)],
        &[
            ("light_skin", &bf_s1),
            ("dark_skin", &bf_s2),
            ("rare_glare", &bf_rare),
        ],
        &feat_refs,
        0.05,
        0.05,
        0.10,
        2,
    )
    .ok_or("asym_syn failed")?;
    let asym_syn_ok = asym_syn.worst_case_pai_name == "replay_oled"
        && asym_syn.stratum_bpcers.len() == 3
        && !asym_syn.clustered_quantiles.is_empty()
        && asym_syn.overlapping_qr_weights.len() == 2
        && asym_syn
            .overlapping_qr_weights
            .iter()
            .all(|v| v.is_finite());

    // 4. Deterministic 4-channel Simple Jumper Conditional CTM drift guardrail:
    //    delta/4 DKW check, continuous null, heavy-tie discrete null, post-1000 permanent shift,
    //    None neutrality, and Szabadvary (2026) A-cryptic counter-balanced shift.
    let n_ref = 500usize;
    let alpha_drift = 0.01_f64;
    let total_delta = 0.05_f64;
    let exp_eps = ((8.0 / total_delta).ln() / (2.0 * n_ref as f64)).sqrt();

    let make_norm_pool = |rng: &mut SplitMix64| -> Vec<f64> {
        let mut p: Vec<f64> = (0..n_ref).map(|_| rng.next_normal()).collect();
        p.sort_by(f64::total_cmp);
        p
    };
    let sample_discrete_tie = |rng: &mut SplitMix64| -> f64 {
        let u = rng.next_unit_open();
        if u < 0.50 {
            0.0
        } else if u < 0.80 {
            0.5
        } else {
            1.0
        }
    };
    let make_tie_pool = |rng: &mut SplitMix64| -> Vec<f64> {
        let mut p: Vec<f64> = (0..n_ref).map(|_| sample_discrete_tie(rng)).collect();
        p.sort_by(f64::total_cmp);
        p
    };

    let ctm_runs = 150usize;
    let mut cont_null_alerts = 0usize;
    let mut tie_null_alerts = 0usize;
    let mut dkw_eps_ok = true;

    for run_idx in 0..ctm_runs {
        let pools_c = [
            make_norm_pool(&mut rng),
            make_norm_pool(&mut rng),
            make_norm_pool(&mut rng),
            make_norm_pool(&mut rng),
        ];
        let mut g_c =
            ParallelDriftGuardrail::new(pools_c, alpha_drift, total_delta).ok_or("g_c")?;
        if run_idx == 0 {
            dkw_eps_ok = g_c
                .channels
                .iter()
                .all(|ch| (ch.dkw_eps() - exp_eps).abs() < 1e-12);
        }
        let mut alert_c = false;
        for _ in 0..250 {
            let obs = [
                Some(rng.next_normal()),
                Some(rng.next_normal()),
                Some(rng.next_normal()),
                Some(rng.next_normal()),
            ];
            let (_, al) = g_c.observe_session(obs);
            if al {
                alert_c = true;
                break;
            }
        }
        if alert_c {
            cont_null_alerts += 1;
        }

        let pools_t = [
            make_tie_pool(&mut rng),
            make_tie_pool(&mut rng),
            make_tie_pool(&mut rng),
            make_tie_pool(&mut rng),
        ];
        let mut g_t =
            ParallelDriftGuardrail::new(pools_t, alpha_drift, total_delta).ok_or("g_t")?;
        let mut alert_t = false;
        for _ in 0..250 {
            let obs = [
                Some(sample_discrete_tie(&mut rng)),
                Some(sample_discrete_tie(&mut rng)),
                Some(sample_discrete_tie(&mut rng)),
                Some(sample_discrete_tie(&mut rng)),
            ];
            let (_, al) = g_t.observe_session(obs);
            if al {
                alert_t = true;
                break;
            }
        }
        if alert_t {
            tie_null_alerts += 1;
        }
    }
    let cont_null_far = cont_null_alerts as f64 / ctm_runs as f64;
    let tie_null_far = tie_null_alerts as f64 / ctm_runs as f64;

    // Post-1,000-session permanent +1.0 sigma shift (zero jumper starvation, fixed D_0).
    let pools_late = [
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
    ];
    let mut g_fresh = ParallelDriftGuardrail::new(pools_late.clone(), alpha_drift, total_delta)
        .ok_or("g_fresh")?;
    let mut g_late =
        ParallelDriftGuardrail::new(pools_late, alpha_drift, total_delta).ok_or("g_late")?;
    let mut false_alarm_during_1000 = false;
    for _ in 0..1000 {
        let (_, al) = g_late.observe_session([
            Some(rng.next_normal()),
            Some(rng.next_normal()),
            Some(rng.next_normal()),
            Some(rng.next_normal()),
        ]);
        if al {
            false_alarm_during_1000 = true;
        }
    }
    // Check None neutrality right after 1,000 sessions, plus reset() bit-exact parity.
    let before_none = g_late.merged_log_e();
    let seen_before = g_late.channels[0].sessions_seen();
    let (after_none, _) = g_late.observe_session([None; CTM_CHANNEL_COUNT]);
    let ctm_reset_ok = {
        let mut g_reset = g_late.clone();
        g_reset.reset();
        let mut ok = g_reset
            .channels()
            .iter()
            .all(|c| c.sessions_seen() == 0 && c.log_wealth().abs() < 1e-12)
            && (g_reset.alpha_drift() - alpha_drift).abs() <= 1e-15
            && (g_reset.total_delta() - total_delta).abs() <= 1e-15;
        let parity_seq = [
            [Some(0.25), Some(-0.75), None, Some(1.10)],
            [Some(-0.40), None, Some(0.85), Some(0.05)],
            [None, Some(1.50), Some(-1.20), None],
            [Some(2.10), Some(0.10), Some(0.30), Some(-0.90)],
            [Some(0.00), Some(0.00), Some(0.00), Some(0.00)],
        ];
        for obs in parity_seq {
            let r_out = g_reset.observe_session(obs);
            let f_out = g_fresh.observe_session(obs);
            ok &= r_out.0.to_bits() == f_out.0.to_bits()
                && r_out.1 == f_out.1
                && g_reset.merged_log_e().to_bits() == g_fresh.merged_log_e().to_bits()
                && g_reset
                    .channels()
                    .iter()
                    .zip(g_fresh.channels().iter())
                    .all(|(rc, fc)| {
                        rc.sessions_seen() == fc.sessions_seen()
                            && rc.log_wealth().to_bits() == fc.log_wealth().to_bits()
                    });
        }
        ok
    };
    let none_neutral_ok = before_none.to_bits() == after_none.to_bits()
        && g_late.channels[0].sessions_seen() == seen_before
        && ctm_reset_ok;

    let mut late_shift_delay: Option<usize> = None;
    for s in 1..=300usize {
        let (_, al) = g_late.observe_session([
            Some(rng.next_normal()),
            Some(rng.next_normal()),
            Some(rng.next_normal()),
            Some(1.0 + rng.next_normal()),
        ]);
        if al {
            late_shift_delay = Some(s);
            break;
        }
    }
    let late_shift_ok = !false_alarm_during_1000 && late_shift_delay.is_some();

    // Szabadvary (2026) A-cryptic counter-balanced shift (+2 sigma on ch0, -2 sigma on ch1 -> sum unchanged).
    let pools_ac = [
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
        make_norm_pool(&mut rng),
    ];
    let mut fused_ref: Vec<f64> = (0..n_ref)
        .map(|_| rng.next_normal() + rng.next_normal())
        .collect();
    fused_ref.sort_by(f64::total_cmp);
    let mut single_ctm = ConditionalCtmChannel::new(fused_ref, total_delta, CTM_DEFAULT_JUMP_RATE)
        .ok_or("single_ctm")?;
    let mut g_ac = ParallelDriftGuardrail::new(pools_ac, alpha_drift, total_delta).ok_or("g_ac")?;
    let mut single_detected = false;
    let mut parallel_delay: Option<usize> = None;
    let single_thr = -alpha_drift.ln();
    for s in 1..=200usize {
        let x0 = 2.0 + rng.next_normal();
        let x1 = -2.0 + rng.next_normal();
        let fused_score = x0 + x1;
        if single_ctm.observe_session(Some(fused_score)) >= single_thr {
            single_detected = true;
        }
        let (_, al) = g_ac.observe_session([
            Some(x0),
            Some(x1),
            Some(rng.next_normal()),
            Some(rng.next_normal()),
        ]);
        if al && parallel_delay.is_none() {
            parallel_delay = Some(s);
        }
    }
    let a_cryptic_ok = !single_detected && parallel_delay.is_some();

    // 5. Real dataset evaluations: oulu_npu, casia_fasd, oulu_casia_nir.
    // Real PAD corpora with fewer than 59 independent calibration subjects per PAI cannot
    // certify (alpha=0.05, delta=0.05) subject-level PAC; verify those runs fail closed on
    // PAC certification and report them descriptively rather than using pooled frames/images
    // or vacuous quantiles to pass Gate 3.4.
    let mut real_map = Map::new();
    let mut real_conformal_ok = true;
    if !synthetic {
        let Some(m) = models else {
            return Err("VisionModels required for real Gate 3.4 evaluation".to_string());
        };
        let npu_scored = cache.ensure_oulu_npu(datasets_root, m)?.to_vec();
        let npu_rep = eval_oulu_npu_conformal(&npu_scored)?;
        let npu_cal_users = npu_rep["cal_users"].as_u64().unwrap_or(0);
        if npu_cal_users >= 59 {
            real_conformal_ok &= npu_rep["asymmetric_audit_succeeded"]
                .as_bool()
                .unwrap_or(false)
                && npu_rep["all_test_pai_apcer_le_alpha"]
                    .as_bool()
                    .unwrap_or(false)
                && npu_rep["qr_coverage_in_expected_range"]
                    .as_bool()
                    .unwrap_or(false);
        } else {
            real_conformal_ok &= npu_cal_users > 0
                && !npu_rep["all_cal_pais_certified"].as_bool().unwrap_or(true)
                && !npu_rep["asymmetric_audit_succeeded"]
                    .as_bool()
                    .unwrap_or(true);
        }
        real_map.insert("oulu_npu".to_string(), npu_rep);

        let casia_vids = cache
            .ensure_casia_fasd(datasets_root, m, max_videos, max_frames_per_video)?
            .to_vec();
        let casia_rep = eval_casia_conformal(&casia_vids)?;
        let casia_min_cal_subjects = casia_rep["min_clean_cal_subjects"].as_u64().unwrap_or(0);
        if casia_min_cal_subjects >= 59 {
            real_conformal_ok &= casia_rep["audit_succeeded"].as_bool().unwrap_or(false);
        } else {
            real_conformal_ok &= casia_rep["cal_live_subjects"].as_u64().unwrap_or(0) > 0
                && !casia_rep["all_clean_species_certified"]
                    .as_bool()
                    .unwrap_or(true)
                && !casia_rep["audit_succeeded"].as_bool().unwrap_or(true);
        }
        real_map.insert("casia_fasd".to_string(), casia_rep);

        cache.ensure_oulu_identity(datasets_root, m, max_per_id)?;
        let oulu_seqs = cache
            .ensure_oulu_sequences(datasets_root, m, max_frames_per_video)?
            .to_vec();
        let oulu_light_rep = eval_oulu_lighting_conformal(&oulu_seqs)?;
        if oulu_light_rep["all_quantiles_finite"]
            .as_bool()
            .unwrap_or(false)
        {
            real_conformal_ok &= oulu_light_rep["validation_succeeded"]
                .as_bool()
                .unwrap_or(false);
        } else {
            real_conformal_ok &= !oulu_light_rep["validation_succeeded"]
                .as_bool()
                .unwrap_or(true);
        }
        real_map.insert("oulu_casia_nir_3_lightings".to_string(), oulu_light_rep);
    }

    let ctm_mc_cap =
        alpha_drift + 3.0 * (alpha_drift * (1.0 - alpha_drift) / ctm_runs as f64).sqrt();
    let syn_ok = table3_all_exact
        && large_n_exact
        && small_n_rejected
        && floors_ok
        && khazem_syn_ok
        && asym_syn_ok
        && dkw_eps_ok
        && cont_null_far <= ctm_mc_cap
        && tie_null_far <= ctm_mc_cap
        && none_neutral_ok
        && late_shift_ok
        && a_cryptic_ok;

    let pass = syn_ok && real_conformal_ok;

    Ok(json!({
        "gate": "3.4_conformal",
        "pass": pass,
        "table3_all_exact": table3_all_exact,
        "large_n_100k_k_err": k_100k,
        "large_n_100k_exact_4886": large_n_exact,
        "small_n_5_to_10_rejected": small_n_rejected,
        "zero_error_pac_floor_n5_95pct": floor_n5,
        "zero_error_pac_floor_n10_95pct": floor_n10,
        "khazem_synthetic": {
            "m100_min_alpha": khazem_m100.u_conformal_min_alpha,
            "m100_certifiable_1e3": khazem_m100.target_alpha_certifiable,
            "m5000_min_alpha": khazem_m5000.u_conformal_min_alpha,
            "m5000_certifiable_1e3": khazem_m5000.target_alpha_certifiable,
        },
        "khazem_committed_fairface_and_lfw": ff_audit,
        "asymmetric_mondrian_synthetic": {
            "worst_case_pai": asym_syn.worst_case_pai_name,
            "worst_case_pai_threshold": asym_syn.worst_case_pai_threshold,
            "n_clusters_produced": asym_syn.clustered_quantiles.len(),
            "overlapping_qr_weights": asym_syn.overlapping_qr_weights,
        },
        "conditional_ctm_4ch": {
            "dkw_eps_delta_div_4_ok": dkw_eps_ok,
            "expected_eps_n500_delta0.05": exp_eps,
            "continuous_null_far": cont_null_far,
            "discrete_tie_null_far": tie_null_far,
            "none_neutral_ok": none_neutral_ok,
            "late_shift_after_1000_delay": late_shift_delay,
            "late_shift_false_alarm_before_1000": false_alarm_during_1000,
            "a_cryptic_single_ctm_detected": single_detected,
            "a_cryptic_parallel_4ch_delay": parallel_delay,
            "a_cryptic_ok": a_cryptic_ok,
        },
        "real_datasets": if synthetic { Value::Null } else { Value::Object(real_map) },
    }))
}

fn audit_fairface_and_lfw_txt(repo_root: &Path) -> Value {
    let dir = repo_root
        .join("docs")
        .join("recognition-results")
        .join("data");
    let files = [
        ("Black", "ff-Black-aura.txt"),
        ("East_Asian", "ff-East_Asian-aura.txt"),
        ("Indian", "ff-Indian-aura.txt"),
        ("Latino_Hispanic", "ff-Latino_Hispanic-aura.txt"),
        ("Middle_Eastern", "ff-Middle_Eastern-aura.txt"),
        ("Southeast_Asian", "ff-Southeast_Asian-aura.txt"),
        ("White", "ff-White-aura.txt"),
        ("LFW", "lfw-aura.txt"),
    ];
    let mut rows = Vec::new();
    for (label, fname) in files {
        let p = dir.join(fname);
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let mut n_identities: Option<usize> = None;
        let mut n_pairs: Option<usize> = None;
        for line in text.lines() {
            if label == "LFW" && line.contains("persons,") {
                // "[irbench] 5749 persons, 13233 images; ..."
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    n_identities = parts[1].parse::<usize>().ok();
                }
            } else if n_identities.is_none()
                && line.contains("embedded ")
                && line.contains(" faces")
            {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = parts.iter().position(|&s| s == "embedded") {
                    if let Some(num) = parts.get(pos + 1) {
                        n_identities = num.parse::<usize>().ok();
                    }
                }
            }
            if line.contains("[impostor]") {
                for tok in line.split_whitespace() {
                    if let Some(rest) = tok.strip_prefix("pairs=") {
                        n_pairs = rest.parse::<usize>().ok();
                    } else if let Some(rest) = tok.strip_prefix("n=") {
                        n_pairs = rest.parse::<usize>().ok();
                    }
                }
            }
        }
        if let Some(m) = n_identities {
            let mf = m as f64;
            let u_min = (2.0 * (2.0 * mf + 1.0)) / ((mf + 1.0) * (mf + 2.0));
            let naive_pairs = n_pairs.unwrap_or(m.saturating_mul(m.saturating_sub(1)) / 2);
            rows.push(json!({
                "group": label,
                "n_identities_m": m,
                "reported_all_pairs": naive_pairs,
                "khazem_u_conformal_min_alpha": u_min,
                "certifiable_fmr_1e4_at_identity_level": u_min < 1e-4,
                "certifiable_fmr_1e3_at_identity_level": u_min < 1e-3,
                "naive_all_pairs_would_falsely_claim_1e4": naive_pairs >= 29_956,
            }));
        }
    }
    json!(rows)
}

fn eval_oulu_npu_conformal(scored: &[OuluNpuScored]) -> Result<Value, String> {
    let mut users: Vec<u32> = scored.iter().map(|s| s.user).collect();
    users.sort_unstable();
    users.dedup();
    let mid = users.len() / 2;
    let cal_users = &users[..mid];
    let test_users = &users[mid..];

    // Aggregate to independent subject units for PAC calibration and asymmetric audit:
    // - Spoof PAIs: conservative max live-logit per (pai, user) so bounding the subject
    //   score bounds every recording of that subject.
    // - Bona-fide strata: median live-logit per (phone, user) and (session, user).
    // - Overlapping QR: deduplicated median per (user, phone, session) so repeated rows
    //   never inflate sample counts.
    let mut cal_pai_by_user: BTreeMap<u32, BTreeMap<u32, f64>> = BTreeMap::new();
    let mut test_pai_by_user: BTreeMap<u32, BTreeMap<u32, f64>> = BTreeMap::new();
    let mut cal_pai_img_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut test_pai_img_counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut cal_bf_phone_by_user: BTreeMap<u32, BTreeMap<u32, Vec<f64>>> = BTreeMap::new();
    let mut test_bf_phone_by_user: BTreeMap<u32, BTreeMap<u32, Vec<f64>>> = BTreeMap::new();
    let mut test_bf_sess_by_user: BTreeMap<u32, BTreeMap<u32, Vec<f64>>> = BTreeMap::new();
    let mut cal_qr_by_key: BTreeMap<(u32, u32, u32), Vec<f64>> = BTreeMap::new();
    let mut test_qr_by_key: BTreeMap<(u32, u32, u32), Vec<f64>> = BTreeMap::new();

    for s in scored {
        let CueObservation::Observed(p_live) = p_live_from_p_fake(s.p_fake) else {
            continue;
        };
        let u = p_live.clamp(1e-6, 1.0 - 1e-6);
        let logit_live = u.ln() - (-u).ln_1p();
        let is_cal = cal_users.binary_search(&s.user).is_ok();
        if s.is_live {
            if is_cal {
                cal_bf_phone_by_user
                    .entry(s.phone)
                    .or_default()
                    .entry(s.user)
                    .or_default()
                    .push(logit_live);
                cal_qr_by_key
                    .entry((s.user, s.phone, s.session))
                    .or_default()
                    .push(logit_live);
            } else {
                test_bf_phone_by_user
                    .entry(s.phone)
                    .or_default()
                    .entry(s.user)
                    .or_default()
                    .push(logit_live);
                test_bf_sess_by_user
                    .entry(s.session)
                    .or_default()
                    .entry(s.user)
                    .or_default()
                    .push(logit_live);
                test_qr_by_key
                    .entry((s.user, s.phone, s.session))
                    .or_default()
                    .push(logit_live);
            }
        } else if is_cal {
            *cal_pai_img_counts.entry(s.pai).or_default() += 1;
            cal_pai_by_user
                .entry(s.pai)
                .or_default()
                .entry(s.user)
                .and_modify(|v| *v = v.max(logit_live))
                .or_insert(logit_live);
        } else {
            *test_pai_img_counts.entry(s.pai).or_default() += 1;
            test_pai_by_user
                .entry(s.pai)
                .or_default()
                .entry(s.user)
                .and_modify(|v| *v = v.max(logit_live))
                .or_insert(logit_live);
        }
    }

    let cal_pai: BTreeMap<u32, Vec<f64>> = cal_pai_by_user
        .into_iter()
        .map(|(pai, by_u)| (pai, by_u.into_values().collect()))
        .collect();
    let test_pai: BTreeMap<u32, Vec<f64>> = test_pai_by_user
        .into_iter()
        .map(|(pai, by_u)| (pai, by_u.into_values().collect()))
        .collect();
    let cal_bf_phone: BTreeMap<u32, Vec<f64>> = cal_bf_phone_by_user
        .into_iter()
        .map(|(p, by_u)| {
            let meds = by_u.into_values().filter_map(|v| median_f64(&v)).collect();
            (p, meds)
        })
        .collect();
    let test_bf_phone: BTreeMap<u32, Vec<f64>> = test_bf_phone_by_user
        .into_iter()
        .map(|(p, by_u)| {
            let meds = by_u.into_values().filter_map(|v| median_f64(&v)).collect();
            (p, meds)
        })
        .collect();
    let test_bf_sess: BTreeMap<u32, Vec<f64>> = test_bf_sess_by_user
        .into_iter()
        .map(|(s, by_u)| {
            let meds = by_u.into_values().filter_map(|v| median_f64(&v)).collect();
            (s, meds)
        })
        .collect();
    let make_phi = |phone: u32, session: u32| -> Vec<f64> {
        let mut phi = vec![0.0_f64; 8];
        phi[0] = 1.0;
        if (2..=6).contains(&phone) {
            phi[(phone - 1) as usize] = 1.0;
        }
        if (2..=3).contains(&session) {
            phi[5 + (session - 1) as usize] = 1.0;
        }
        phi
    };
    let cal_qr_owned: Vec<(Vec<f64>, f64)> = cal_qr_by_key
        .into_iter()
        .filter_map(|((_, phone, session), v)| {
            median_f64(&v).map(|y| (make_phi(phone, session), y))
        })
        .collect();
    let test_bf_all: Vec<(Vec<f64>, f64)> = test_qr_by_key
        .into_iter()
        .filter_map(|((_, phone, session), v)| {
            median_f64(&v).map(|y| (make_phi(phone, session), y))
        })
        .collect();

    let pai_labels: [(u32, &'static str); 4] = [
        (2, "print_1"),
        (3, "print_2"),
        (4, "replay_1"),
        (5, "replay_2"),
    ];
    let mut pai_slices: Vec<(&'static str, &[f64])> = Vec::new();
    let mut pai_pac_rows = Vec::new();
    let mut all_cal_pais_certified = true;
    for (pai_id, name) in pai_labels {
        let n_cal_imgs = cal_pai_img_counts.get(&pai_id).copied().unwrap_or(0);
        let n_test_imgs = test_pai_img_counts.get(&pai_id).copied().unwrap_or(0);
        if let Some(scores) = cal_pai.get(&pai_id).filter(|s| !s.is_empty()) {
            pai_slices.push((name, scores.as_slice()));
            let mut sorted = scores.clone();
            sorted.sort_by(f64::total_cmp);
            let b05 = pac_clopper_pearson_threshold(&sorted, 0.05, 0.05);
            let floor_subj = zero_error_pac_risk_floor(scores.len(), 0.05);
            all_cal_pais_certified &= b05.is_some();
            pai_pac_rows.push(json!({
                "pai": name,
                "n_cal_subjects": scores.len(),
                "n_test_subjects": test_pai.get(&pai_id).map_or(0, Vec::len),
                "n_cal_images_descriptive": n_cal_imgs,
                "n_test_images_descriptive": n_test_imgs,
                "subject_level_zero_err_pac_floor_95pct": json_opt(floor_subj),
                "pac_alpha_0.05_delta_0.05_threshold": json_opt(b05.map(|b| b.threshold)),
                "pac_alpha_0.05_k_err": b05.map(|b| b.k_err),
            }));
        } else {
            all_cal_pais_certified = false;
            pai_pac_rows.push(json!({
                "pai": name,
                "n_cal_subjects": 0,
                "n_test_subjects": test_pai.get(&pai_id).map_or(0, Vec::len),
                "n_cal_images_descriptive": n_cal_imgs,
                "n_test_images_descriptive": n_test_imgs,
                "subject_level_zero_err_pac_floor_95pct": Value::Null,
                "pac_alpha_0.05_delta_0.05_threshold": Value::Null,
                "pac_alpha_0.05_k_err": Value::Null,
            }));
        }
    }

    let phone_labels: [(u32, &'static str); 6] = [
        (1, "phone_1"),
        (2, "phone_2"),
        (3, "phone_3"),
        (4, "phone_4"),
        (5, "phone_5"),
        (6, "phone_6"),
    ];
    let mut bf_strata: Vec<(&'static str, &[f64])> = Vec::new();
    for (pid, name) in phone_labels {
        if let Some(sc) = cal_bf_phone.get(&pid).filter(|s| !s.is_empty()) {
            bf_strata.push((name, sc.as_slice()));
        }
    }
    let qr_refs: Vec<(&[f64], f64)> = cal_qr_owned
        .iter()
        .map(|(f, y)| (f.as_slice(), *y))
        .collect();

    let audit = if pai_slices.len() == pai_labels.len() && all_cal_pais_certified {
        evaluate_asymmetric_conformal_audit(&pai_slices, &bf_strata, &qr_refs, 0.05, 0.05, 0.10, 2)
    } else {
        None
    };

    let mut test_pai_apcers = Vec::new();
    let mut test_phone_bpcers = Vec::new();
    let mut test_sess_bpcers = Vec::new();
    let mut test_qr_coverage = None;

    if let Some(ref a) = audit {
        let tau = a.worst_case_pai_threshold;
        for (pai_id, name) in pai_labels {
            if let Some(sc) = test_pai.get(&pai_id).filter(|s| !s.is_empty()) {
                let fa = sc.iter().filter(|&&x| x > tau).count();
                test_pai_apcers.push(json!({
                    "pai": name,
                    "n_test_subjects": sc.len(),
                    "test_apcer": fa as f64 / sc.len() as f64,
                }));
            }
        }
        for (pid, name) in phone_labels {
            if let Some(sc) = test_bf_phone.get(&pid).filter(|s| !s.is_empty()) {
                let fr = sc.iter().filter(|&&x| x <= tau).count();
                test_phone_bpcers.push(json!({
                    "phone": name,
                    "n_test_subjects": sc.len(),
                    "test_bpcer": fr as f64 / sc.len() as f64,
                }));
            }
        }
        for sid in 1..=3u32 {
            if let Some(sc) = test_bf_sess.get(&sid).filter(|s| !s.is_empty()) {
                let fr = sc.iter().filter(|&&x| x <= tau).count();
                test_sess_bpcers.push(json!({
                    "session": format!("session_{sid}"),
                    "n_test_subjects": sc.len(),
                    "test_bpcer": fr as f64 / sc.len() as f64,
                }));
            }
        }
        if !a.overlapping_qr_weights.is_empty() && !test_bf_all.is_empty() {
            let below = test_bf_all
                .iter()
                .filter(|(phi, y)| {
                    let pred: f64 = phi
                        .iter()
                        .zip(a.overlapping_qr_weights.iter())
                        .map(|(&p, &w)| p * w)
                        .sum();
                    *y < pred
                })
                .count();
            test_qr_coverage = Some(1.0 - (below as f64 / test_bf_all.len() as f64));
        }
    }

    let all_test_pais_present = test_pai_apcers.len() == pai_labels.len();
    let all_test_pai_apcer_le_alpha = all_test_pais_present
        && test_pai_apcers
            .iter()
            .all(|v| v["test_apcer"].as_f64().is_some_and(|a| a <= 0.05 + 1e-12));
    let qr_coverage_in_expected_range =
        test_qr_coverage.is_some_and(|c| c.is_finite() && c >= 0.80);

    Ok(json!({
        "total_users": users.len(),
        "cal_users": cal_users.len(),
        "test_users": test_users.len(),
        "certification_status": if audit.is_some() {
            "subject_level_pac_certified"
        } else {
            "descriptive_only_insufficient_independent_subjects"
        },
        "subject_level_20_user_clustering_caveat": {
            "cal_independent_subjects": cal_users.len(),
            "subject_level_95pct_pac_floor": json_opt(zero_error_pac_risk_floor(cal_users.len(), 0.05)),
            "note": "PAC certification uses one conservative max spoof score per independent calibration subject (requiring >= 59 calibration subjects per PAI for alpha=0.05, delta=0.05); subject-correlated image counts are descriptive only and never certify PAC",
        },
        "per_pai_cal_pac": pai_pac_rows,
        "all_cal_pais_certified": all_cal_pais_certified,
        "all_test_pais_present": all_test_pais_present,
        "asymmetric_audit_succeeded": audit.is_some(),
        "all_test_pai_apcer_le_alpha": all_test_pai_apcer_le_alpha,
        "qr_coverage_in_expected_range": qr_coverage_in_expected_range,
        "worst_case_pai_name": audit.as_ref().map(|a| a.worst_case_pai_name),
        "worst_case_pai_threshold": json_opt(audit.as_ref().map(|a| a.worst_case_pai_threshold)),
        "clustered_groups": audit.as_ref().map(|a| {
            a.clustered_quantiles
                .iter()
                .map(|g| json!({
                    "cluster_id": g.cluster_id,
                    "members": g.member_strata,
                    "n_cal": g.n_cal,
                    "quantile": g.quantile,
                }))
                .collect::<Vec<_>>()
        }),
        "overlapping_qr_weights": audit.as_ref().map(|a| &a.overlapping_qr_weights),
        "test_qr_empirical_coverage_target_0.90": json_opt(test_qr_coverage),
        "test_pai_apcers": test_pai_apcers,
        "test_phone_bpcers": test_phone_bpcers,
        "test_session_bpcers": test_sess_bpcers,
    }))
}

fn eval_casia_conformal(videos: &[CasiaVideoScored]) -> Result<Value, String> {
    let pai_bucket = |vtype: &str| -> &'static str {
        match vtype {
            "3" | "4" | "HR_2" => "warped_print",
            "5" | "6" | "HR_3" => "cut_print",
            "7" | "8" | "HR_4" => "video_replay",
            "HR_1" => "hr1_kaggle_mirror",
            _ => "other_spoof",
        }
    };
    // Aggregate to independent subject units for PAC calibration and gating:
    // - Spoof PAIs: conservative max video-median live-logit per (species, subject).
    // - Live: median of video-median live-logits per subject.
    // Video-level and frame-level metrics remain descriptive only.
    let mut cal_pai_by_subj: BTreeMap<&'static str, BTreeMap<&str, f64>> = BTreeMap::new();
    let mut test_pai_by_subj: BTreeMap<&'static str, BTreeMap<&str, f64>> = BTreeMap::new();
    let mut cal_live_by_subj: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut test_live_by_subj: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut cal_video_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut test_pai_videos: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut test_live_videos = Vec::new();
    let mut cal_frame_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut test_frame_pai: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut test_frame_live = Vec::new();

    for v in videos {
        let logits: Vec<f64> = v
            .p_fakes
            .iter()
            .filter_map(|&pf| match p_live_from_p_fake(pf) {
                CueObservation::Observed(pl) => {
                    let u = pl.clamp(1e-6, 1.0 - 1e-6);
                    Some(u.ln() - (-u).ln_1p())
                }
                CueObservation::Absent(_) => None,
            })
            .collect();
        let Some(med) = median_f64(&logits) else {
            continue;
        };
        let subj = v.subject.as_str();
        if v.is_train {
            if v.is_live_dir {
                cal_live_by_subj.entry(subj).or_default().push(med);
            } else {
                let sp = pai_bucket(&v.vtype);
                cal_pai_by_subj
                    .entry(sp)
                    .or_default()
                    .entry(subj)
                    .and_modify(|x| *x = x.max(med))
                    .or_insert(med);
                *cal_video_counts.entry(sp).or_default() += 1;
                *cal_frame_counts.entry(sp).or_default() += logits.len();
            }
        } else if v.is_live_dir {
            test_live_by_subj.entry(subj).or_default().push(med);
            test_live_videos.push(med);
            test_frame_live.extend(logits);
        } else {
            let sp = pai_bucket(&v.vtype);
            test_pai_by_subj
                .entry(sp)
                .or_default()
                .entry(subj)
                .and_modify(|x| *x = x.max(med))
                .or_insert(med);
            test_pai_videos.entry(sp).or_default().push(med);
            test_frame_pai.entry(sp).or_default().extend(logits);
        }
    }

    let cal_live: Vec<f64> = cal_live_by_subj
        .into_values()
        .filter_map(|v| median_f64(&v))
        .collect();
    let test_live: Vec<f64> = test_live_by_subj
        .into_values()
        .filter_map(|v| median_f64(&v))
        .collect();

    const REQUIRED_CLEAN_SPECIES: [&str; 3] = ["warped_print", "cut_print", "video_replay"];
    let mut clean_worst_tau = f64::NEG_INFINITY;
    let mut clean_worst_name = "";
    let mut all_clean_species_certified = true;
    let mut min_clean_cal_subjects = usize::MAX;
    let mut species_rows = Vec::new();
    for sp in [
        "warped_print",
        "cut_print",
        "video_replay",
        "hr1_kaggle_mirror",
    ] {
        let cal_subj_scores: Vec<f64> = cal_pai_by_subj
            .get(sp)
            .map(|m| m.values().copied().collect())
            .unwrap_or_default();
        let cal_subj_n = cal_subj_scores.len();
        let test_subj_n = test_pai_by_subj.get(sp).map_or(0, BTreeMap::len);
        let cal_v = cal_video_counts.get(sp).copied().unwrap_or(0);
        let test_v = test_pai_videos.get(sp).map_or(0, Vec::len);
        let cal_f_count = cal_frame_counts.get(sp).copied().unwrap_or(0);
        let mut cal_subj_sorted = cal_subj_scores;
        cal_subj_sorted.sort_by(f64::total_cmp);
        let pac_subj = pac_clopper_pearson_threshold(&cal_subj_sorted, 0.05, 0.05);
        if sp != "hr1_kaggle_mirror" {
            min_clean_cal_subjects = min_clean_cal_subjects.min(cal_subj_n);
            match pac_subj {
                Some(b) if b.threshold.is_finite() => {
                    if b.threshold > clean_worst_tau {
                        clean_worst_tau = b.threshold;
                        clean_worst_name = sp;
                    }
                }
                _ => {
                    all_clean_species_certified = false;
                }
            }
        }
        species_rows.push(json!({
            "species": sp,
            "cal_subjects": cal_subj_n,
            "test_subjects": test_subj_n,
            "subject_level_95pct_pac_floor": json_opt(zero_error_pac_risk_floor(cal_subj_n, 0.05)),
            "subject_level_pac_0.05_threshold": json_opt(pac_subj.map(|b| b.threshold)),
            "subject_level_pac_0.05_k_err": pac_subj.map(|b| b.k_err),
            "cal_videos_descriptive": cal_v,
            "test_videos_descriptive": test_v,
            "cal_frames_descriptive": cal_f_count,
        }));
    }
    if min_clean_cal_subjects == usize::MAX {
        min_clean_cal_subjects = 0;
    }

    let clean_anchor_tau =
        (all_clean_species_certified && clean_worst_tau.is_finite()).then_some(clean_worst_tau);
    let mut test_subject_apcer_at_clean_anchor = Map::new();
    let mut test_video_apcer_descriptive = Map::new();
    let mut test_frame_apcer_descriptive = Map::new();
    if let Some(tau) = clean_anchor_tau {
        for sp in [
            "warped_print",
            "cut_print",
            "video_replay",
            "hr1_kaggle_mirror",
        ] {
            if let Some(by_s) = test_pai_by_subj.get(sp).filter(|m| !m.is_empty()) {
                let fa = by_s.values().filter(|&&x| x > tau).count();
                test_subject_apcer_at_clean_anchor
                    .insert(sp.to_string(), json!(fa as f64 / by_s.len() as f64));
            }
            if let Some(sc) = test_pai_videos.get(sp).filter(|s| !s.is_empty()) {
                let fa = sc.iter().filter(|&&x| x > tau).count();
                test_video_apcer_descriptive
                    .insert(sp.to_string(), json!(fa as f64 / sc.len() as f64));
            }
            if let Some(sc) = test_frame_pai.get(sp).filter(|s| !s.is_empty()) {
                let fa = sc.iter().filter(|&&x| x > tau).count();
                test_frame_apcer_descriptive
                    .insert(sp.to_string(), json!(fa as f64 / sc.len() as f64));
            }
        }
    }
    let test_live_subject_bpcer = match (clean_anchor_tau, test_live.is_empty()) {
        (Some(tau), false) => {
            Some(test_live.iter().filter(|&&x| x <= tau).count() as f64 / test_live.len() as f64)
        }
        _ => None,
    };
    let test_live_video_bpcer_descriptive = match (clean_anchor_tau, test_live_videos.is_empty()) {
        (Some(tau), false) => Some(
            test_live_videos.iter().filter(|&&x| x <= tau).count() as f64
                / test_live_videos.len() as f64,
        ),
        _ => None,
    };
    let test_live_frame_bpcer_descriptive = match (clean_anchor_tau, test_frame_live.is_empty()) {
        (Some(tau), false) => Some(
            test_frame_live.iter().filter(|&&x| x <= tau).count() as f64
                / test_frame_live.len() as f64,
        ),
        _ => None,
    };

    let all_clean_test_present = REQUIRED_CLEAN_SPECIES
        .iter()
        .all(|sp| test_subject_apcer_at_clean_anchor.contains_key(*sp));
    let all_clean_test_apcer_le_alpha = all_clean_test_present
        && REQUIRED_CLEAN_SPECIES.iter().all(|sp| {
            test_subject_apcer_at_clean_anchor
                .get(*sp)
                .and_then(Value::as_f64)
                .is_some_and(|a| a <= 0.05 + 1e-12)
        });
    let casia_audit_succeeded = !cal_live.is_empty()
        && !test_live.is_empty()
        && all_clean_species_certified
        && clean_anchor_tau.is_some()
        && all_clean_test_apcer_le_alpha
        && test_live_subject_bpcer.is_some();

    Ok(json!({
        "audit_succeeded": casia_audit_succeeded,
        "certification_status": if casia_audit_succeeded {
            "subject_level_pac_certified"
        } else {
            "descriptive_only_insufficient_independent_subjects"
        },
        "all_clean_species_certified": all_clean_species_certified,
        "all_clean_test_apcer_le_alpha": all_clean_test_apcer_le_alpha,
        "min_clean_cal_subjects": min_clean_cal_subjects,
        "cal_live_subjects": cal_live.len(),
        "test_live_subjects": test_live.len(),
        "species_summary": species_rows,
        "clean_worst_case_pai_subject_anchor": {
            "species": if clean_anchor_tau.is_some() { clean_worst_name } else { "" },
            "threshold": json_opt(clean_anchor_tau),
            "test_subject_apcer_by_species": Value::Object(test_subject_apcer_at_clean_anchor),
            "test_live_subject_bpcer": json_opt(test_live_subject_bpcer),
            "clustering_note": "PAC certification uses one conservative max video-median logit per independent calibration subject (requiring >= 59 calibration subjects per clean attack species for alpha=0.05, delta=0.05)",
        },
        "descriptive_video_and_frame_metrics_at_subject_anchor": {
            "test_video_apcer_by_species": Value::Object(test_video_apcer_descriptive),
            "test_live_video_bpcer": json_opt(test_live_video_bpcer_descriptive),
            "test_frame_apcer_by_species": Value::Object(test_frame_apcer_descriptive),
            "test_live_frame_bpcer": json_opt(test_live_frame_bpcer_descriptive),
            "note": "video-level and frame-level metrics share subjects/frames and are descriptive only; they never certify PAC or pass audit_succeeded",
        }
    }))
}

fn eval_oulu_lighting_conformal(seqs: &[OuluSeqScored]) -> Result<Value, String> {
    // Aggregate each VL sequence to one sequence-level median logit (never pooling
    // correlated video frames), split deterministically into calibration vs held-out test
    // sequences per lighting, fit on calibration only, and require finite quantiles plus
    // held-out empirical coverage validation.
    let lightings: [&'static str; 3] = ["Strong", "Weak", "Dark"];
    let mut seq_meds_by_light: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    for s in seqs {
        if s.modality != "VL" {
            continue;
        }
        let logits: Vec<f64> = s
            .p_fakes
            .iter()
            .filter_map(|&pf| match p_live_from_p_fake(pf) {
                CueObservation::Observed(pl) => {
                    let u = pl.clamp(1e-6, 1.0 - 1e-6);
                    Some(u.ln() - (-u).ln_1p())
                }
                CueObservation::Absent(_) => None,
            })
            .collect();
        if let Some(med) = median_f64(&logits) {
            seq_meds_by_light.entry(s.lighting).or_default().push(med);
        }
    }

    let make_light_phi = |lighting: &str| -> Vec<f64> {
        vec![
            1.0,
            if lighting == "Weak" { 1.0 } else { 0.0 },
            if lighting == "Dark" { 1.0 } else { 0.0 },
        ]
    };

    let mut cal_by_light: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut test_by_light: BTreeMap<&'static str, Vec<f64>> = BTreeMap::new();
    let mut cal_qr_owned: Vec<(Vec<f64>, f64)> = Vec::new();
    let mut test_qr_owned: Vec<(Vec<f64>, f64)> = Vec::new();
    for l in lightings {
        let all = seq_meds_by_light.get(l).cloned().unwrap_or_default();
        let mid = all.len() / 2;
        let cal = all[..mid].to_vec();
        let test = all[mid..].to_vec();
        for &y in &cal {
            cal_qr_owned.push((make_light_phi(l), y));
        }
        for &y in &test {
            test_qr_owned.push((make_light_phi(l), y));
        }
        cal_by_light.insert(l, cal);
        test_by_light.insert(l, test);
    }

    let all_lightings_present_cal_and_test = lightings.iter().all(|l| {
        cal_by_light.get(l).is_some_and(|v| !v.is_empty())
            && test_by_light.get(l).is_some_and(|v| !v.is_empty())
    });

    let dummy_pai: Vec<f64> = (0..80).map(|i| -3.0 + (i as f64) * 0.01).collect();
    let mut cal_strata: Vec<(&'static str, &[f64])> = Vec::new();
    for l in lightings {
        if let Some(v) = cal_by_light.get(l).filter(|v| !v.is_empty()) {
            cal_strata.push((l, v.as_slice()));
        }
    }
    let cal_qr_refs: Vec<(&[f64], f64)> = cal_qr_owned
        .iter()
        .map(|(f, y)| (f.as_slice(), *y))
        .collect();
    let audit = if all_lightings_present_cal_and_test {
        evaluate_asymmetric_conformal_audit(
            &[("synthetic_anchor", &dummy_pai)],
            &cal_strata,
            &cal_qr_refs,
            0.05,
            0.05,
            0.10,
            2,
        )
    } else {
        None
    };

    // Map each lighting stratum name to its finite clustered quantile; reject vacuous -inf.
    let mut quantile_by_light: BTreeMap<&'static str, f64> = BTreeMap::new();
    if let Some(ref a) = audit {
        for g in &a.clustered_quantiles {
            if g.quantile.is_finite() {
                for &m in &g.member_strata {
                    quantile_by_light.insert(m, g.quantile);
                }
            }
        }
    }
    let all_quantiles_finite = all_lightings_present_cal_and_test
        && lightings.iter().all(|l| quantile_by_light.contains_key(l));
    let qr_weights_finite = audit.as_ref().is_some_and(|a| {
        a.overlapping_qr_weights.len() == 3
            && a.overlapping_qr_weights.iter().all(|w| w.is_finite())
    });

    // Evaluate held-out empirical coverage on test sequences (target 1 - alpha = 0.90).
    let mut test_cov_by_light = Map::new();
    let mut test_clustered_total = 0usize;
    let mut test_clustered_covered = 0usize;
    if all_quantiles_finite {
        for l in lightings {
            if let (Some(&q), Some(ts)) = (quantile_by_light.get(l), test_by_light.get(l)) {
                let cov = ts.iter().filter(|&&y| y >= q).count();
                test_clustered_total += ts.len();
                test_clustered_covered += cov;
                test_cov_by_light.insert(l.to_string(), json!(cov as f64 / ts.len() as f64));
            }
        }
    }
    let test_clustered_coverage = (all_quantiles_finite && test_clustered_total > 0)
        .then_some(test_clustered_covered as f64 / test_clustered_total as f64);

    let test_qr_coverage = if qr_weights_finite && !test_qr_owned.is_empty() {
        let w = &audit.as_ref().expect("checked").overlapping_qr_weights;
        let covered = test_qr_owned
            .iter()
            .filter(|(phi, y)| {
                let pred: f64 = phi.iter().zip(w.iter()).map(|(&p, &wi)| p * wi).sum();
                *y >= pred
            })
            .count();
        Some(covered as f64 / test_qr_owned.len() as f64)
    } else {
        None
    };

    let clustered_coverage_ok = test_clustered_coverage.is_some_and(|c| c.is_finite() && c >= 0.70);
    let qr_coverage_ok = test_qr_coverage.is_some_and(|c| c.is_finite() && c >= 0.70);
    let validation_succeeded = all_lightings_present_cal_and_test
        && all_quantiles_finite
        && qr_weights_finite
        && clustered_coverage_ok
        && qr_coverage_ok;

    Ok(json!({
        "validation_succeeded": validation_succeeded,
        "status": if validation_succeeded {
            "held_out_validated"
        } else if !all_quantiles_finite {
            "descriptive_only_insufficient_calibration_sequences"
        } else {
            "held_out_validation_failed"
        },
        "all_quantiles_finite": all_quantiles_finite,
        "modality": "VL_pad_vit_bonafide_across_3_lightings_sequence_medians",
        "cal_sequence_counts": {
            "Strong": cal_by_light.get("Strong").map_or(0, Vec::len),
            "Weak": cal_by_light.get("Weak").map_or(0, Vec::len),
            "Dark": cal_by_light.get("Dark").map_or(0, Vec::len),
        },
        "test_sequence_counts": {
            "Strong": test_by_light.get("Strong").map_or(0, Vec::len),
            "Weak": test_by_light.get("Weak").map_or(0, Vec::len),
            "Dark": test_by_light.get("Dark").map_or(0, Vec::len),
        },
        "clustered_groups": audit.as_ref().map(|a| {
            a.clustered_quantiles
                .iter()
                .map(|g| json!({
                    "cluster_id": g.cluster_id,
                    "members": g.member_strata,
                    "n_cal": g.n_cal,
                    "quantile": json_opt(g.quantile.is_finite().then_some(g.quantile)),
                }))
                .collect::<Vec<_>>()
        }),
        "test_clustered_coverage_by_lighting": Value::Object(test_cov_by_light),
        "test_clustered_coverage_overall_target_0.90": json_opt(test_clustered_coverage),
        "overlapping_qr_weights_strong_weak_dark": audit.as_ref().map(|a| &a.overlapping_qr_weights),
        "test_qr_empirical_coverage_target_0.90": json_opt(test_qr_coverage),
    }))
}

// ---------------------------------------------------------------------------
// Gate 3.5: Failure-Mode Hygiene, ADR-0008 Privacy & Incremental CPU Latency
// ---------------------------------------------------------------------------

fn run_gate_3_5_hygiene(seed: u64, repo_root: &Path) -> Result<Value, String> {
    let mut rng = SplitMix64::new(seed ^ 0x3500_0005);

    // 1. Fail-closed pathology suite across all 4 irlume-core modules + Q15PsdaSlotBank.
    let mut checks: Vec<(&'static str, bool)> = Vec::new();
    let mut rec = |name: &'static str, failed_closed: bool| {
        checks.push((name, failed_closed));
    };

    // PSDA pathologies.
    let s511 = OlverTable::s511();
    let qmap = QualityConcentrationMap::default_shadow();
    let p_iso = PsdaModelParams::default_s511_shadow();
    rec("psda_nu_below_16", OlverTable::for_nu(15.9).is_none());
    rec("psda_nu_nan", OlverTable::for_nu(f64::NAN).is_none());
    rec("psda_delta_nan", s511.delta_log_bar_c(f64::NAN).is_nan());
    rec(
        "psda_delta_inf",
        s511.delta_log_bar_c(f64::INFINITY).is_nan(),
    );
    rec("psda_invert_one", s511.invert_bessel_ratio(1.0).is_none());
    rec(
        "psda_quality_none_norm",
        qmap.concentration(&ProbeQualityCovariates::default()) == 0.0,
    );
    rec(
        "psda_quality_zero_norm",
        qmap.concentration(&ProbeQualityCovariates {
            pre_norm: Some(0.0),
            ..ProbeQualityCovariates::default()
        }) == 0.0,
    );
    rec(
        "psda_dend_empty",
        build_dend_profile_gallery(&p_iso, &[], 0.25).is_none(),
    );
    rec(
        "psda_dend_zero_vec",
        build_dend_profile_gallery(&p_iso, &[([0.0; PSDA_EMBED_DIM], 200.0)], 0.25).is_none(),
    );
    rec(
        "psda_account_nan",
        psda_account_llr(&[1.0, f64::NAN], false).is_none(),
    );
    let mut nan_slots = [[0.0f32; PSDA_EMBED_DIM]; 4];
    nan_slots[0][0] = f32::NAN;
    rec(
        "q15_bank_nan_slot",
        Q15PsdaSlotBank::<4>::from_unit_slots(&nan_slots, &[true, false, false, false]).is_none(),
    );

    // LLR Fusion pathologies.
    rec(
        "fusion_pfake_nan",
        p_live_from_p_fake(f64::NAN)
            == CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
    );
    rec(
        "fusion_pfake_out_of_range",
        p_live_from_p_fake(1.2) == CueObservation::Absent(CueAbsenceReason::RuntimeCaptureAnomaly),
    );
    rec(
        "fusion_beta_zero_sum",
        BetaCalibrator::new(0.0, 0.0, 0.0).is_none(),
    );
    rec(
        "fusion_beta_eval_nan",
        BetaCalibrator::new(1.0, 1.0, 0.0).is_some_and(|b| b.evaluate(f64::NAN).is_none()),
    );
    rec(
        "fusion_affine_nonpos_slope",
        AffineCalibrator::new(0.0, 0.0).is_none(),
    );
    rec(
        "fusion_nnls_zero_mask",
        solve_nnls_pad_weights(&R_PAD2_RAW, 0).is_none(),
    );
    rec(
        "fusion_softmin_nan",
        bayes_three_class_margin(f64::NAN, 4.0, 6.0, 4.0) == f64::NEG_INFINITY,
    );
    rec(
        "fusion_softmin_nonpos_tau",
        bayes_three_class_margin(6.0, 0.0, 6.0, 4.0) == f64::NEG_INFINITY,
    );

    // Martingale pathologies.
    rec(
        "mart_ri_low_rho_subj",
        RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 1.0, 0.7, 10.0).is_none(),
    );
    rec(
        "mart_ri_rho_eq_1",
        RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 1.0, 10.0).is_none(),
    );
    rec(
        "mart_ri_update_nan",
        RiAr1IdentityMartingale::new(0.0, 2.0, 1.0, 2.0, 0.8, 10.0)
            .is_some_and(|mut m| m.update(f64::NAN).is_none()),
    );
    rec(
        "mart_ui_update_inf",
        ProfileNullAr1PadEProcess::new(0.0, 2.0, 1.0, 1.0, 0.5, [0.2, 0.6, 0.9])
            .is_some_and(|mut m| m.update(f64::INFINITY).is_none()),
    );
    rec(
        "mart_avg_zero_tmax",
        FrameAveragedBoundedEProcess::new(0.25, 1.0, 0).is_none(),
    );
    rec(
        "mart_merge_empty",
        vovk_wang_arithmetic_merge_log_e(&[], &[]).is_none(),
    );
    rec(
        "mart_ville_nan",
        evaluate_non_closing_ville(f64::NAN, 0.01, None, None, 1, 5)
            == SequentialStopDecision::FailClosedTimeout,
    );

    // Conformal pathologies.
    rec("conf_ln_gamma_zero", ln_gamma(0.0).is_nan());
    rec("conf_log_add_exp_nan", log_add_exp(f64::NAN, 1.0).is_nan());
    rec(
        "conf_split_unsorted",
        split_conformal_quantile(&[2.0, 1.0], 0.1).is_none(),
    );
    rec(
        "conf_pac_empty",
        pac_clopper_pearson_threshold(&[], 0.05, 0.05).is_none(),
    );
    rec(
        "conf_pac_unsorted",
        pac_clopper_pearson_threshold(&[1.0, 0.5, 2.0], 0.05, 0.05).is_none(),
    );
    rec(
        "conf_fmr_m1",
        audit_identity_level_fmr(1, &[0.1, 0.2], 0.05).is_none(),
    );
    rec(
        "conf_ctm_short_pool",
        ConditionalCtmChannel::new(vec![0.0; 499], 0.05, 0.01).is_none(),
    );
    let mut unsorted_500: Vec<f64> = (0..500).map(|i| i as f64).collect();
    unsorted_500.swap(10, 20);
    rec(
        "conf_ctm_unsorted_pool",
        ConditionalCtmChannel::new(unsorted_500, 0.05, 0.01).is_none(),
    );

    let permissive_failures = checks.iter().filter(|(_, ok)| !ok).count();

    // 2. ADR-0008 forbidden-word scan on format_phase3_telemetry_log across all 6 ThreeClassDecision variants.
    let forbidden_words = [
        "embedding",
        "similarity",
        "cosine",
        "match",
        "score",
        "landmark",
        "username",
        "profile",
    ];
    let all_decisions = [
        ThreeClassDecision::Accept,
        ThreeClassDecision::IdentityRejected,
        ThreeClassDecision::SpoofRejected,
        ThreeClassDecision::JointMarginRejected,
        ThreeClassDecision::InsufficientPadCoverage,
        ThreeClassDecision::RuntimeCaptureAnomaly,
    ];
    let mut log_violations = Vec::new();
    let mut lines_checked = 0usize;
    for &dec in &all_decisions {
        let variants = [
            Phase3ShadowTelemetry {
                psda_rgb_llr: Some(6.125),
                psda_ir_llr: Some(4.875),
                psda_cross_llr: Some(3.25),
                fused_id_llr: 5.75,
                fused_pad_llr: 6.5,
                three_class_margin: 1.82,
                gate_decision: dec,
                pad_coverage_ok: true,
                pad_runtime_anomaly: false,
                ri_id_log_e: 4.1,
                ui_pad_log_e: 3.9,
                avg_bounded_pad_log_e: 0.42,
                spoof_early_deny_vote: Some(2),
                ctm_merged_log_e: Some(-0.15),
                ctm_alert: false,
            },
            Phase3ShadowTelemetry {
                psda_rgb_llr: None,
                psda_ir_llr: None,
                psda_cross_llr: None,
                fused_id_llr: f64::NAN,
                fused_pad_llr: f64::NEG_INFINITY,
                three_class_margin: f64::INFINITY,
                gate_decision: dec,
                pad_coverage_ok: false,
                pad_runtime_anomaly: true,
                ri_id_log_e: 1e9,
                ui_pad_log_e: -1e9,
                avg_bounded_pad_log_e: f64::NEG_INFINITY,
                spoof_early_deny_vote: None,
                ctm_merged_log_e: None,
                ctm_alert: true,
            },
        ];
        for tel in &variants {
            let line = format_phase3_telemetry_log(tel);
            lines_checked += 1;
            let low = line.to_ascii_lowercase();
            let prefix_ok = line.starts_with("phase3(shadow): ");
            let len_ok = line.len() < 384;
            let ascii_ok = line.bytes().all(|b| (0x20..=0x7E).contains(&b));
            let tag_ok = line.contains(&format!("gate={}", dec.log_tag()));
            let mut found_bad = Vec::new();
            for &w in &forbidden_words {
                if low.contains(w) {
                    found_bad.push(w);
                }
            }
            if !prefix_ok || !len_ok || !ascii_ok || !tag_ok || !found_bad.is_empty() {
                log_violations.push(json!({
                    "decision_tag": dec.log_tag(),
                    "prefix_ok": prefix_ok,
                    "len": line.len(),
                    "ascii_ok": ascii_ok,
                    "tag_ok": tag_ok,
                    "forbidden_hits": found_bad,
                }));
            }
        }
    }
    let adr0008_ok = log_violations.is_empty();

    // 3. End-to-end Phase 3A shadow path incremental CPU latency microbenchmark (< 0.50 ms budget).
    // Mirrors the per-evaluation preparation performed by Engine::evaluate_phase3_shadow:
    // rebuilding 3 RGB + 3 IR DEND profile galleries from enrollment scans, constructing
    // Q15 slot banks during RGB/IR/cross-spectral scoring, applying stored ir_calibs_v2
    // cross-spectral SO(512) calibration, Stage-2 fusion, 5-frame sequential e-processes,
    // 4-channel CTM update, and ADR-0008 log formatting. Also benchmarks the unmigrated
    // legacy in-memory fit_isometric fallback path separately.
    const BENCH_PROFILES: usize = 3;
    const BENCH_SCANS_PER_PROFILE: usize = 5;
    let mut enrolled_rgb_scans: Vec<Vec<([f32; PSDA_EMBED_DIM], f64)>> =
        Vec::with_capacity(BENCH_PROFILES);
    let mut enrolled_ir_scans: Vec<Vec<([f32; PSDA_EMBED_DIM], f64)>> =
        Vec::with_capacity(BENCH_PROFILES);
    let mut enrolled_rgb_rows: Vec<Vec<Vec<f32>>> = Vec::with_capacity(BENCH_PROFILES);
    let mut enrolled_ir_rows: Vec<Vec<Vec<f32>>> = Vec::with_capacity(BENCH_PROFILES);
    let mut stored_calibs: Vec<IsometricCalibration> = Vec::with_capacity(BENCH_PROFILES);

    for _ in 0..BENCH_PROFILES {
        let rgb_anchor = rng.random_unit_512();
        let ir_anchor = rng.random_unit_512();
        let mut r_scans = Vec::with_capacity(BENCH_SCANS_PER_PROFILE);
        let mut i_scans = Vec::with_capacity(BENCH_SCANS_PER_PROFILE);
        let mut r_rows = Vec::with_capacity(BENCH_SCANS_PER_PROFILE);
        let mut i_rows = Vec::with_capacity(BENCH_SCANS_PER_PROFILE);
        for _ in 0..BENCH_SCANS_PER_PROFILE {
            let rv = mix_unit_512(&rgb_anchor, &rng.random_unit_512(), 1.0, 0.25);
            let iv = mix_unit_512(&ir_anchor, &rng.random_unit_512(), 1.0, 0.25);
            r_scans.push((rv, 18.0));
            i_scans.push((iv, 18.0));
            r_rows.push(rv.to_vec());
            i_rows.push(iv.to_vec());
        }
        let cal = fit_isometric(&i_rows, &r_rows).ok_or("bench stored calib")?;
        stored_calibs.push(cal);
        enrolled_rgb_scans.push(r_scans);
        enrolled_ir_scans.push(i_scans);
        enrolled_rgb_rows.push(r_rows);
        enrolled_ir_rows.push(i_rows);
    }
    let rgb_probe_vec = mix_unit_512(
        &enrolled_rgb_scans[0][0].0,
        &rng.random_unit_512(),
        1.0,
        0.2,
    );
    let ir_probe_vec = mix_unit_512(&enrolled_ir_scans[0][0].0, &rng.random_unit_512(), 1.0, 0.2);

    let cov_bench = ProbeQualityCovariates {
        pre_norm: Some(21.5),
        ofiq_sharpness: Some(0.65),
        arcface_pose_utility: Some(0.92),
        ofiq_illumination: Some(0.80),
    };
    let ir_cov_bench = ProbeQualityCovariates {
        pre_norm: Some(19.0),
        ofiq_sharpness: None,
        arcface_pose_utility: None,
        ofiq_illumination: None,
    };
    let beta_bench = BetaCalibrator::new(1.5, 1.5, 0.0).ok_or("bench beta")?;
    let aff_bench = AffineCalibrator::new(1.2, -0.5).ok_or("bench aff")?;
    let id_params_bench = IdentityFusionParams::default_shadow();
    let pad_params_bench = PadFusionParams::default_shadow();
    let manifest_bench = PadHardwareManifest::secure_rgb_ir();

    let mut ctm_pools: [Vec<f64>; CTM_CHANNEL_COUNT] = [
        (0..500).map(|_| rng.next_normal()).collect(),
        (0..500).map(|_| rng.next_normal()).collect(),
        (0..500).map(|_| rng.next_normal()).collect(),
        (0..500).map(|_| rng.next_normal()).collect(),
    ];
    for p in &mut ctm_pools {
        p.sort_by(f64::total_cmp);
    }
    let mut ctm_bench = ParallelDriftGuardrail::new(ctm_pools, 0.01, 0.05).ok_or("bench ctm")?;

    let mut ri_bench =
        RiAr1IdentityMartingale::new(-2.0, 4.0, 1.0, 2.0, 0.80, 12.0).ok_or("bench ri")?;
    let mut ui_bench = ProfileNullAr1PadEProcess::new(0.0, 3.0, 1.5, 2.0, 1.0, [0.2, 0.6, 0.9])
        .ok_or("bench ui")?;
    let mut avg_bench =
        FrameAveragedBoundedEProcess::new(0.40, 0.75 / 0.40, 5).ok_or("bench avg")?;

    let mut dend_us = Vec::with_capacity(100);
    let mut q15_us = Vec::with_capacity(100);
    let mut psda_us = Vec::with_capacity(100);
    let mut cross_stored_us = Vec::with_capacity(100);
    let mut fusion_us = Vec::with_capacity(100);
    let mut mart_us = Vec::with_capacity(100);
    let mut ctm_us = Vec::with_capacity(100);
    let mut total_ms = Vec::with_capacity(100);

    let inv_q30 = 1.0 / (Q30_SCALE as f64);

    for iter in 0..120usize {
        let t_all = Instant::now();

        // Stage 1: per-evaluation DEND gallery rebuild (3 RGB + 3 IR profiles).
        let t_dend = Instant::now();
        let mut rgb_galleries = Vec::with_capacity(BENCH_PROFILES);
        let mut ir_galleries = Vec::with_capacity(BENCH_PROFILES);
        for p_idx in 0..BENCH_PROFILES {
            let g_rgb =
                build_dend_profile_gallery(&p_iso, black_box(&enrolled_rgb_scans[p_idx]), 0.25)
                    .ok_or("bench rgb dend")?;
            let g_ir =
                build_dend_profile_gallery(&p_iso, black_box(&enrolled_ir_scans[p_idx]), 0.25)
                    .ok_or("bench ir dend")?;
            rgb_galleries.push(g_rgb);
            ir_galleries.push(g_ir);
        }
        let d_dend = t_dend.elapsed().as_secs_f64() * 1e6;

        // Stage 2: per-evaluation Q15 slot bank construction + probe quantization + dots (RGB + IR).
        let t0 = Instant::now();
        let mut rgb_slots = [[0.0f32; PSDA_EMBED_DIM]; ACCOUNT_SLOTS];
        let mut rgb_active = [false; ACCOUNT_SLOTS];
        let mut ir_slots = [[0.0f32; PSDA_EMBED_DIM]; ACCOUNT_SLOTS];
        let mut ir_active = [false; ACCOUNT_SLOTS];
        for p_idx in 0..BENCH_PROFILES {
            let base = p_idx * PSDA_MAX_MODES;
            for m_idx in 0..PSDA_MAX_MODES {
                if rgb_galleries[p_idx].modes[m_idx].active {
                    rgb_slots[base + m_idx] = rgb_galleries[p_idx].modes[m_idx].unit_dir;
                    rgb_active[base + m_idx] = true;
                }
                if ir_galleries[p_idx].modes[m_idx].active {
                    ir_slots[base + m_idx] = ir_galleries[p_idx].modes[m_idx].unit_dir;
                    ir_active[base + m_idx] = true;
                }
            }
        }
        let rgb_bank = Q15PsdaSlotBank::<ACCOUNT_SLOTS>::from_unit_slots(&rgb_slots, &rgb_active)
            .ok_or("bench rgb bank")?;
        let ir_bank = Q15PsdaSlotBank::<ACCOUNT_SLOTS>::from_unit_slots(&ir_slots, &ir_active)
            .ok_or("bench ir bank")?;
        let q_rgb_vec = quantize_q15(black_box(&rgb_probe_vec)).ok_or("bench q15 rgb")?;
        let q_rgb: [i16; PSDA_EMBED_DIM] = q_rgb_vec
            .0
            .as_slice()
            .try_into()
            .map_err(|_| "bench q_rgb")?;
        let q_ir_vec = quantize_q15(black_box(&ir_probe_vec)).ok_or("bench q15 ir")?;
        let q_ir: [i16; PSDA_EMBED_DIM] =
            q_ir_vec.0.as_slice().try_into().map_err(|_| "bench q_ir")?;
        let rgb_dots = black_box(ct_psda_dots_q30::<ACCOUNT_SLOTS>(
            black_box(&rgb_bank),
            black_box(&q_rgb),
        ));
        let ir_dots = black_box(ct_psda_dots_q30::<ACCOUNT_SLOTS>(
            black_box(&ir_bank),
            black_box(&q_ir),
        ));
        drop(rgb_bank);
        drop(ir_bank);
        let d_q15 = t0.elapsed().as_secs_f64() * 1e6;

        // Stage 3: RGB + IR PSDA LLR scoring.
        let t1 = Instant::now();
        let w_rgb = p_iso.quality_map.concentration(black_box(&cov_bench));
        let w_ir = p_iso.quality_map.concentration(black_box(&ir_cov_bench));
        let mut rgb_prof_llrs = [0.0_f64; BENCH_PROFILES];
        let mut ir_prof_llrs = [0.0_f64; BENCH_PROFILES];
        for p_idx in 0..BENCH_PROFILES {
            let mut cs_rgb = [0.0_f64; PSDA_MAX_MODES];
            let mut cs_ir = [0.0_f64; PSDA_MAX_MODES];
            for m_idx in 0..PSDA_MAX_MODES {
                cs_rgb[m_idx] = (rgb_dots[p_idx * PSDA_MAX_MODES + m_idx] as f64) * inv_q30;
                cs_ir[m_idx] = (ir_dots[p_idx * PSDA_MAX_MODES + m_idx] as f64) * inv_q30;
            }
            rgb_prof_llrs[p_idx] = psda_profile_calibrated_llr_from_cosines(
                &p_iso,
                &rgb_galleries[p_idx],
                &cs_rgb,
                w_rgb,
                0.0,
            )
            .unwrap_or(0.0);
            ir_prof_llrs[p_idx] = psda_profile_calibrated_llr_from_cosines(
                &p_iso,
                &ir_galleries[p_idx],
                &cs_ir,
                w_ir,
                0.0,
            )
            .unwrap_or(0.0);
        }
        let acc_rgb_llr = black_box(psda_account_llr(&rgb_prof_llrs, false).unwrap_or(0.0));
        let acc_ir_llr = black_box(psda_account_llr(&ir_prof_llrs, false).unwrap_or(0.0));
        let d_psda = t1.elapsed().as_secs_f64() * 1e6;

        // Stage 4: cross-spectral SO(512) IR-to-RGB PSDA with stored ir_calibs_v2.
        let t_cross = Instant::now();
        let mut cross_llrs = [0.0_f64; BENCH_PROFILES];
        for p_idx in 0..BENCH_PROFILES {
            let cal = &stored_calibs[p_idx];
            if !cal.is_valid(PSDA_EMBED_DIM) {
                return Err("bench stored calib invalid".to_string());
            }
            let rot_vec = cal
                .apply(black_box(&ir_probe_vec))
                .ok_or("bench cross apply")?;
            let rot_arr: [f32; PSDA_EMBED_DIM] =
                rot_vec.as_slice().try_into().map_err(|_| "bench rot_arr")?;
            let q_rot_vec = quantize_q15(&rot_arr).ok_or("bench q15 rot")?;
            let q_rot: [i16; PSDA_EMBED_DIM] = q_rot_vec
                .0
                .as_slice()
                .try_into()
                .map_err(|_| "bench q_rot")?;
            let mut slot_dirs = [[0.0f32; PSDA_EMBED_DIM]; PSDA_MAX_MODES];
            let mut slot_active = [false; PSDA_MAX_MODES];
            for (m_idx, mode) in rgb_galleries[p_idx].modes.iter().enumerate() {
                if mode.active {
                    slot_dirs[m_idx] = mode.unit_dir;
                    slot_active[m_idx] = true;
                }
            }
            let bank4 =
                Q15PsdaSlotBank::<PSDA_MAX_MODES>::from_unit_slots(&slot_dirs, &slot_active)
                    .ok_or("bench cross bank4")?;
            let dots4 = ct_psda_dots_q30::<PSDA_MAX_MODES>(&bank4, &q_rot);
            drop(bank4);
            let mut cs4 = [0.0_f64; PSDA_MAX_MODES];
            for m_idx in 0..PSDA_MAX_MODES {
                cs4[m_idx] = (dots4[m_idx] as f64) * inv_q30;
            }
            cross_llrs[p_idx] = psda_profile_calibrated_llr_from_cosines(
                &p_iso,
                &rgb_galleries[p_idx],
                &cs4,
                w_ir,
                0.0,
            )
            .unwrap_or(0.0);
        }
        let acc_cross_llr = black_box(psda_account_llr(&cross_llrs, false).unwrap_or(0.0));
        let d_cross_stored = t_cross.elapsed().as_secs_f64() * 1e6;

        let t2 = Instant::now();
        let fused_id = fuse_identity_llr(
            Some(acc_rgb_llr),
            Some(acc_ir_llr),
            0.85,
            0.80,
            false,
            &id_params_bench,
        )
        .unwrap_or(0.0);
        let p_vit = match p_live_from_p_fake(0.04) {
            CueObservation::Observed(pl) => {
                CueObservation::Observed(beta_bench.evaluate(pl).unwrap_or(0.0))
            }
            other => other,
        };
        let p_ir = match p_live_from_p_fake(0.06) {
            CueObservation::Observed(pl) => {
                CueObservation::Observed(beta_bench.evaluate(pl).unwrap_or(0.0))
            }
            other => other,
        };
        let cues_b = [
            CueObservation::Observed(aff_bench.evaluate(2.8).unwrap_or(0.0)),
            CueObservation::Observed(aff_bench.evaluate(3.1).unwrap_or(0.0)),
            CueObservation::Observed(aff_bench.evaluate(2.5).unwrap_or(0.0)),
            p_ir,
            p_vit,
        ];
        let pad_out = fuse_pad_llr(&cues_b, &manifest_bench, &pad_params_bench);
        let outer = black_box(evaluate_three_class_gate(fused_id, 4.0, &pad_out, 4.0));
        let d_fus = t2.elapsed().as_secs_f64() * 1e6;

        let t3 = Instant::now();
        ri_bench.reset();
        ui_bench.reset();
        avg_bench.reset();
        let mut last_ri = 0.0;
        let mut last_ui = 0.0;
        let mut last_avg = 0.0;
        for f in 1..=5u32 {
            last_ri = ri_bench.update(fused_id).unwrap_or(0.0);
            last_ui = ui_bench.update(pad_out.llr_pad).unwrap_or(0.0);
            last_avg = avg_bench.update(0.95).unwrap_or(0.0);
            let merged =
                vovk_wang_arithmetic_merge_log_e(&[last_ui, last_avg], &[0.5, 0.5]).unwrap_or(0.0);
            let _ = black_box(evaluate_non_closing_ville(merged, 0.01, None, None, f, 5));
        }
        let d_mart = t3.elapsed().as_secs_f64() * 1e6;

        let t4 = Instant::now();
        let (ctm_le, ctm_al) =
            black_box(ctm_bench.observe_session([Some(0.1), Some(-0.2), Some(0.05), Some(0.15)]));
        let tel = Phase3ShadowTelemetry {
            psda_rgb_llr: Some(acc_rgb_llr),
            psda_ir_llr: Some(acc_ir_llr),
            psda_cross_llr: Some(acc_cross_llr),
            fused_id_llr: outer.llr_id,
            fused_pad_llr: outer.llr_pad,
            three_class_margin: outer.llr_margin,
            gate_decision: outer.decision,
            pad_coverage_ok: outer.coverage_ok,
            pad_runtime_anomaly: outer.runtime_anomaly,
            ri_id_log_e: last_ri,
            ui_pad_log_e: last_ui,
            avg_bounded_pad_log_e: last_avg,
            spoof_early_deny_vote: None,
            ctm_merged_log_e: Some(ctm_le),
            ctm_alert: ctm_al,
        };
        let _ = black_box(format_phase3_telemetry_log(&tel));
        let d_ctm = t4.elapsed().as_secs_f64() * 1e6;

        let d_tot = t_all.elapsed().as_secs_f64() * 1000.0;
        if iter >= 20 {
            dend_us.push(d_dend);
            q15_us.push(d_q15);
            psda_us.push(d_psda);
            cross_stored_us.push(d_cross_stored);
            fusion_us.push(d_fus);
            mart_us.push(d_mart);
            ctm_us.push(d_ctm);
            total_ms.push(d_tot);
        }
    }

    // Legacy unmigrated raw-IR fallback: complete cross-spectral path (in-memory
    // fit_isometric + apply + probe quantization + 4-slot Q15 bank construction +
    // dot products + profile/account LLR scoring across all 3 profiles) so it is a
    // 1:1 replacement for `cross_stored_us` when stored `ir_calibs_v2` is absent.
    let legacy_rgb_galleries: Vec<PsdaProfileGallery> = (0..BENCH_PROFILES)
        .map(|p_idx| {
            build_dend_profile_gallery(&p_iso, &enrolled_rgb_scans[p_idx], 0.25)
                .ok_or_else(|| "bench legacy rgb dend".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let w_ir_legacy = p_iso.quality_map.concentration(&ir_cov_bench);
    let mut legacy_fit_us = Vec::with_capacity(50);
    for iter in 0..60usize {
        let t_leg = Instant::now();
        let mut leg_cross_llrs = [0.0_f64; BENCH_PROFILES];
        for p_idx in 0..BENCH_PROFILES {
            let cal = fit_isometric(
                black_box(&enrolled_ir_rows[p_idx]),
                black_box(&enrolled_rgb_rows[p_idx]),
            )
            .ok_or("bench legacy fit_isometric")?;
            let rot_vec = cal
                .apply(black_box(&ir_probe_vec))
                .ok_or("bench legacy apply")?;
            let rot_arr: [f32; PSDA_EMBED_DIM] = rot_vec
                .as_slice()
                .try_into()
                .map_err(|_| "bench legacy rot_arr")?;
            let q_rot_vec = quantize_q15(&rot_arr).ok_or("bench legacy q15 rot")?;
            let q_rot: [i16; PSDA_EMBED_DIM] = q_rot_vec
                .0
                .as_slice()
                .try_into()
                .map_err(|_| "bench legacy q_rot")?;
            let mut slot_dirs = [[0.0f32; PSDA_EMBED_DIM]; PSDA_MAX_MODES];
            let mut slot_active = [false; PSDA_MAX_MODES];
            for (m_idx, mode) in legacy_rgb_galleries[p_idx].modes.iter().enumerate() {
                if mode.active {
                    slot_dirs[m_idx] = mode.unit_dir;
                    slot_active[m_idx] = true;
                }
            }
            let bank4 =
                Q15PsdaSlotBank::<PSDA_MAX_MODES>::from_unit_slots(&slot_dirs, &slot_active)
                    .ok_or("bench legacy bank4")?;
            let dots4 = ct_psda_dots_q30::<PSDA_MAX_MODES>(&bank4, &q_rot);
            drop(bank4);
            let mut cs4 = [0.0_f64; PSDA_MAX_MODES];
            for m_idx in 0..PSDA_MAX_MODES {
                cs4[m_idx] = (dots4[m_idx] as f64) * inv_q30;
            }
            leg_cross_llrs[p_idx] = psda_profile_calibrated_llr_from_cosines(
                &p_iso,
                &legacy_rgb_galleries[p_idx],
                &cs4,
                w_ir_legacy,
                0.0,
            )
            .unwrap_or(0.0);
        }
        let _ = black_box(psda_account_llr(&leg_cross_llrs, false).unwrap_or(0.0));
        let d_leg = t_leg.elapsed().as_secs_f64() * 1e6;
        if iter >= 10 {
            legacy_fit_us.push(d_leg);
        }
    }

    let med_total_ms = median_f64(&total_ms).unwrap_or(f64::NAN);
    let p95_total_ms = quantile_f64(&total_ms, 0.95).unwrap_or(f64::NAN);
    let med_legacy_fit_us = median_f64(&legacy_fit_us).unwrap_or(f64::NAN);
    let med_cross_stored_us = median_f64(&cross_stored_us).unwrap_or(f64::NAN);
    let med_total_with_legacy_fit_ms =
        med_total_ms + ((med_legacy_fit_us - med_cross_stored_us).max(0.0) / 1000.0);
    let optimized_build = !cfg!(debug_assertions);
    let latency_ok = if optimized_build {
        med_total_ms.is_finite()
            && med_total_ms < 0.50
            && med_total_with_legacy_fit_ms.is_finite()
            && med_total_with_legacy_fit_ms < 0.50
    } else {
        med_total_ms.is_finite()
            && med_total_ms >= 0.0
            && med_total_with_legacy_fit_ms.is_finite()
            && med_total_with_legacy_fit_ms >= 0.0
    };

    // 4. Required repo invariant diagnostics (fail closed if unreadable).
    let auth_lib_path = repo_root.join("crates/irlume-auth/src/lib.rs");
    let core_toml_path = repo_root.join("crates/irlume-core/Cargo.toml");
    let ofiq_count = fs::read_to_string(&auth_lib_path).ok().map(|src| {
        let prod = src.split("\nmod tests {").next().unwrap_or(&src);
        prod.matches("self.rgb_ofiq_eligible(&assessment)").count()
    });
    let core_has_subtle = fs::read_to_string(&core_toml_path)
        .ok()
        .map(|s| s.contains("subtle"));
    // Three production call sites: direct Engine::assess, materialize_pair_identity,
    // and Vote-4 speculative consumption (added in PR #1728).
    let repo_invariants_ok = ofiq_count == Some(3) && core_has_subtle == Some(false);

    let pass = permissive_failures == 0 && adr0008_ok && latency_ok && repo_invariants_ok;

    Ok(json!({
        "gate": "3.5_hygiene",
        "pass": pass,
        "pathology_suite": {
            "total": checks.len(),
            "permissive_failures": permissive_failures,
            "cases": checks.iter().map(|&(n, ok)| json!({ "case": n, "failed_closed": ok })).collect::<Vec<_>>(),
        },
        "adr_0008_log_hygiene": {
            "lines_checked": lines_checked,
            "decision_variants_checked": all_decisions.len(),
            "violations": log_violations,
            "pass": adr0008_ok,
        },
        "incremental_cpu_latency_ms": {
            "measured_iters": total_ms.len(),
            "profiles": BENCH_PROFILES,
            "scans_per_profile": BENCH_SCANS_PER_PROFILE,
            "includes_per_eval_dend_and_q15_bank_prep": true,
            "optimized_build": optimized_build,
            "budget_enforced": optimized_build,
            "dend_6galleries_median_us": json_opt(median_f64(&dend_us)),
            "q15_rgb_ir_build_and_dot_median_us": json_opt(median_f64(&q15_us)),
            "psda_rgb_ir_3prof_median_us": json_opt(median_f64(&psda_us)),
            "cross_spectral_stored_calib_median_us": json_opt(Some(med_cross_stored_us)),
            "cross_spectral_legacy_fit_isometric_median_us": json_opt(Some(med_legacy_fit_us)),
            "fusion_nnls_softmin_median_us": json_opt(median_f64(&fusion_us)),
            "martingale_5frames_median_us": json_opt(median_f64(&mart_us)),
            "ctm_4ch_and_log_median_us": json_opt(median_f64(&ctm_us)),
            "total_median_ms": med_total_ms,
            "total_p95_ms": p95_total_ms,
            "total_with_legacy_fit_isometric_median_ms": med_total_with_legacy_fit_ms,
            "budget_ms": 0.50,
            "pass": latency_ok,
        },
        "repo_invariants": {
            "rgb_ofiq_eligible_prod_calls": ofiq_count,
            "irlume_core_cargo_has_subtle": core_has_subtle,
            "pass": repo_invariants_ok,
        }
    }))
}

// ---------------------------------------------------------------------------
// CLI & Main
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateSelection {
    All,
    Psda,
    Fusion,
    Martingale,
    Conformal,
    Hygiene,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cli {
    gate: GateSelection,
    synthetic: bool,
    datasets: PathBuf,
    models: PathBuf,
    repo_root: PathBuf,
    max_videos: usize,
    max_frames_per_video: usize,
    max_per_id: usize,
    full: bool,
    json_out: Option<PathBuf>,
    seed: u64,
}

fn print_usage() {
    println!(
        "Usage: phase3_ablation [--synthetic] [--gate all|psda|fusion|martingale|conformal|hygiene]\n\
         \t[--datasets DIR] [--models DIR] [--repo-root DIR]\n\
         \t[--max-videos N] [--max-frames-per-video N] [--max-per-id N] [--full]\n\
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
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("datasets"));
    let mut models = PathBuf::from("/usr/share/irlume/models");
    let mut repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let mut max_videos = DEFAULT_MAX_VIDEOS;
    let mut max_frames_per_video = DEFAULT_MAX_FRAMES_PER_VIDEO;
    let mut max_per_id = DEFAULT_MAX_PER_ID;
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
                    "psda" => GateSelection::Psda,
                    "fusion" => GateSelection::Fusion,
                    "martingale" => GateSelection::Martingale,
                    "conformal" => GateSelection::Conformal,
                    "hygiene" => GateSelection::Hygiene,
                    other => return Err(format!("unknown --gate '{other}'")),
                };
            }
            "--datasets" => {
                let v = args.next().ok_or("--datasets requires a path")?;
                datasets = PathBuf::from(v.as_ref());
            }
            "--models" => {
                let v = args.next().ok_or("--models requires a path")?;
                models = PathBuf::from(v.as_ref());
            }
            "--repo-root" => {
                let v = args.next().ok_or("--repo-root requires a path")?;
                repo_root = PathBuf::from(v.as_ref());
            }
            "--max-videos" => {
                let raw = args.next().ok_or("--max-videos requires an integer")?;
                max_videos = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-videos '{}': {e}", raw.as_ref()))?;
            }
            "--max-frames-per-video" => {
                let raw = args
                    .next()
                    .ok_or("--max-frames-per-video requires an integer")?;
                max_frames_per_video = raw.as_ref().parse::<usize>().map_err(|e| {
                    format!("invalid --max-frames-per-video '{}': {e}", raw.as_ref())
                })?;
            }
            "--max-per-id" => {
                let raw = args.next().ok_or("--max-per-id requires an integer")?;
                max_per_id = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-per-id '{}': {e}", raw.as_ref()))?;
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
        max_videos = usize::MAX;
        max_frames_per_video = usize::MAX;
        max_per_id = usize::MAX;
    }

    Ok(Some(Cli {
        gate,
        synthetic,
        datasets,
        models,
        repo_root,
        max_videos,
        max_frames_per_video,
        max_per_id,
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
                | GateSelection::Psda
                | GateSelection::Fusion
                | GateSelection::Martingale
                | GateSelection::Conformal
        );

    let mut models = if need_models {
        Some(VisionModels::load(&cli.models)?)
    } else {
        None
    };
    let mut cache = RealDatasetCache::empty();
    let mut gates = Map::new();
    let mut all_pass = true;

    if matches!(cli.gate, GateSelection::All | GateSelection::Psda) {
        if !cli.synthetic {
            eprintln!("[phase3_ablation] starting Gate 3.1 (psda)...");
        }
        let g = run_gate_3_1_psda(
            cli.seed,
            cli.synthetic,
            &cli.datasets,
            models.as_mut(),
            &mut cache,
            cli.max_per_id,
        )?;
        let p = g.get("pass").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 3.1 (psda):       {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_3_1_psda".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Fusion) {
        if !cli.synthetic {
            eprintln!("[phase3_ablation] starting Gate 3.2 (fusion)...");
        }
        let g = run_gate_3_2_fusion(cli, models.as_mut(), &mut cache)?;
        let p = g.get("pass").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 3.2 (fusion):     {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_3_2_fusion".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Martingale) {
        if !cli.synthetic {
            eprintln!("[phase3_ablation] starting Gate 3.3 (martingale)...");
        }
        let g = run_gate_3_3_martingale(
            cli.seed,
            cli.synthetic,
            &cli.datasets,
            models.as_mut(),
            &mut cache,
            cli.max_videos,
            cli.max_frames_per_video,
        )?;
        let p = g.get("pass").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 3.3 (martingale): {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_3_3_martingale".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Conformal) {
        if !cli.synthetic {
            eprintln!("[phase3_ablation] starting Gate 3.4 (conformal)...");
        }
        let g = run_gate_3_4_conformal(cli, models.as_mut(), &mut cache)?;
        let p = g.get("pass").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 3.4 (conformal):  {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_3_4_conformal".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Hygiene) {
        if !cli.synthetic {
            eprintln!("[phase3_ablation] starting Gate 3.5 (hygiene)...");
        }
        let g = run_gate_3_5_hygiene(cli.seed, &cli.repo_root)?;
        let p = g.get("pass").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!("Gate 3.5 (hygiene):    {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_3_5_hygiene".to_string(), g);
    }

    let celeba_shards = fs::read_dir(cli.datasets.join("celeba_spoof_hf").join("data"))
        .ok()
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| has_ext(&e.path(), &["parquet"]))
                .count()
        });

    Ok(json!({
        "seed": format!("0x{:016x}", cli.seed),
        "synthetic": cli.synthetic,
        "datasets_root": cli.datasets.to_string_lossy(),
        "models_root": cli.models.to_string_lossy(),
        "sampling_caps": {
            "max_videos": if cli.full { json!("full") } else { json!(cli.max_videos) },
            "max_frames_per_video": if cli.full { json!("full") } else { json!(cli.max_frames_per_video) },
            "max_per_id": if cli.full { json!("full") } else { json!(cli.max_per_id) },
            "full": cli.full,
        },
        "celeba_spoof_hf": {
            "parquet_shards_present": celeba_shards,
            "status": "skipped_no_parquet_reader_in_workspace_or_host_python",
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

    #[test]
    fn cli_arg_parser_respects_deterministic_caps_and_full_override() {
        let def = parse_args_from(Vec::<&str>::new())
            .expect("default args")
            .expect("not help");
        assert_eq!(def.gate, GateSelection::All);
        assert!(!def.synthetic);
        assert!(!def.full);
        assert_eq!(def.max_videos, 120);
        assert_eq!(def.max_frames_per_video, 30);
        assert_eq!(def.max_per_id, 10);

        let custom = parse_args_from([
            "--synthetic",
            "--gate",
            "martingale",
            "--max-videos",
            "40",
            "--max-frames-per-video",
            "15",
            "--max-per-id",
            "6",
            "--seed",
            "42",
        ])
        .expect("custom args")
        .expect("not help");
        assert!(custom.synthetic);
        assert_eq!(custom.gate, GateSelection::Martingale);
        assert_eq!(custom.max_videos, 40);
        assert_eq!(custom.max_frames_per_video, 15);
        assert_eq!(custom.max_per_id, 6);
        assert_eq!(custom.seed, 42);

        let full = parse_args_from(["--max-videos", "10", "--full"])
            .expect("full args")
            .expect("not help");
        assert!(full.full);
        assert_eq!(full.max_videos, usize::MAX);
        assert_eq!(full.max_frames_per_video, usize::MAX);
        assert_eq!(full.max_per_id, usize::MAX);

        assert!(parse_args_from(["--gate", "bogus"]).is_err());
    }

    #[test]
    fn synthetic_gate_3_1_through_3_5_all_pass() {
        let cli = parse_args_from(["--synthetic"])
            .expect("synthetic args")
            .expect("not help");
        let report = run_pipeline(&cli).expect("synthetic pipeline must succeed");
        assert_eq!(
            report.get("all_pass").and_then(Value::as_bool),
            Some(true),
            "synthetic all_pass must be true: {report}"
        );
        for key in [
            "gate_3_1_psda",
            "gate_3_2_fusion",
            "gate_3_3_martingale",
            "gate_3_4_conformal",
            "gate_3_5_hygiene",
        ] {
            let gate = &report["gates"][key];
            assert_eq!(
                gate.get("pass").and_then(Value::as_bool),
                Some(true),
                "{key} must pass in synthetic mode: {gate}"
            );
        }
        let latency_ms = report["gates"]["gate_3_5_hygiene"]["incremental_cpu_latency_ms"]
            ["total_median_ms"]
            .as_f64();
        let latency_legacy_ms = report["gates"]["gate_3_5_hygiene"]["incremental_cpu_latency_ms"]
            ["total_with_legacy_fit_isometric_median_ms"]
            .as_f64();
        if cfg!(debug_assertions) {
            assert!(
                latency_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0),
                "expected finite non-negative debug shadow latency, got {latency_ms:?}"
            );
            assert!(
                latency_legacy_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0),
                "expected finite non-negative debug legacy-fit shadow latency, got {latency_legacy_ms:?}"
            );
        } else {
            assert!(
                latency_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0 && ms < 0.5),
                "expected finite release incremental shadow latency < 0.5 ms, got {latency_ms:?}"
            );
            assert!(
                latency_legacy_ms.is_some_and(|ms| ms.is_finite() && ms >= 0.0 && ms < 0.5),
                "expected finite release legacy-fit shadow latency < 0.5 ms, got {latency_legacy_ms:?}"
            );
        }
    }

    #[test]
    fn fit_beta_calibrator_active_set_refits_boundary_without_bias_shift() {
        // Skewed distributions where unconstrained Beta fit drives `b < 0`:
        // active-set refitting must keep C_llr_cal small instead of leaving a stale intercept.
        let mut rng = SplitMix64::new(0xBEEF_1234);
        let mut live = Vec::with_capacity(400);
        let mut spoof = Vec::with_capacity(400);
        for _ in 0..400 {
            live.push((0.52 + 0.14 * rng.next_normal()).clamp(0.05, 0.95));
            spoof.push((0.44 + 0.14 * rng.next_normal()).clamp(0.05, 0.95));
        }
        let cal = fit_beta_calibrator(&live, &spoof).expect("active-set beta fit");
        let llr_live: Vec<f64> = live.iter().filter_map(|&p| cal.evaluate(p)).collect();
        let llr_spoof: Vec<f64> = spoof.iter().filter_map(|&p| cal.evaluate(p)).collect();
        let psr = evaluate_proper_scoring_rules(&llr_live, &llr_spoof, 0.05).expect("psr");
        assert!(
            psr.c_llr_cal < 0.05,
            "active-set Beta fit must not leave stale bias shift, got c_llr_cal={}",
            psr.c_llr_cal
        );
    }

    #[test]
    fn multi_template_interleaved_split_preserves_high_count_identities_in_test() {
        let mut rng = SplitMix64::new(0xCAFE_5678);
        let mut ids: Vec<Vec<EmbedSample>> = Vec::new();
        // Simulate descending count ordering (6 IDs with 32 scans, 10 IDs with 4 scans).
        for idx in 0..16usize {
            let center = rng.random_unit_512();
            let count = if idx < 6 { 32 } else { 4 };
            let mut scans = Vec::with_capacity(count);
            for _ in 0..count {
                let emb = mix_unit_512(&center, &rng.random_unit_512(), 1.0, 0.5);
                scans.push(EmbedSample {
                    emb,
                    pre_norm: 20.0,
                });
            }
            ids.push(scans);
        }
        let rep = eval_multi_template_benchmark(&ids, &[1, 30], 0.3, "desc_test", false)
            .expect("eval_multi_template_benchmark");
        let n30_row = rep["by_n"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["n_templates"] == 30))
            .expect("n=30 row");
        assert_eq!(
            n30_row["eligible_test_identities"].as_u64(),
            Some(3),
            "interleaved split must place 3 of 6 high-count IDs in test: {n30_row}"
        );
        // Constant-cohort invariant (I3): N=1 and N=30 must evaluate the exact same
        // gallery cohort, genuine trial count, and impostor trial count.
        let n1_row = rep["by_n"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["n_templates"] == 1))
            .expect("n=1 row");
        assert_eq!(
            n1_row["eligible_test_identities"], n30_row["eligible_test_identities"],
            "cohort must remain constant across N"
        );
        assert_eq!(
            n1_row["n_genuine_trials"], n30_row["n_genuine_trials"],
            "fixed probe set count must remain constant across N"
        );
        assert_eq!(
            n1_row["n_impostor_trials"], n30_row["n_impostor_trials"],
            "impostor trial count must remain constant across N"
        );
    }

    #[test]
    fn pad_results_class_conditional_corr_and_contiguous_block_split() {
        // Build two blocks with strong positive pooled correlation (+0.9+) but negative
        // within-class correlation (-0.9+) between cue 0 and cue 2 (Simpson's paradox).
        let mut bf_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
        let mut sp_blocks: BTreeMap<String, Vec<[f64; 3]>> = BTreeMap::new();
        let mut bf_seq = Vec::new();
        let mut sp_seq = Vec::new();
        for i in 0..10usize {
            let t = i as f64;
            bf_seq.push([10.0 + t, 10.0 + 0.5 * t, 10.0 - t]);
            sp_seq.push([0.0 + t, 0.0 + 0.5 * t, 0.0 - t]);
        }
        bf_blocks.insert("s1".to_string(), bf_seq);
        sp_blocks.insert("s1".to_string(), sp_seq);

        let (bf_tr, bf_te) = split_blocks_contiguous(&bf_blocks);
        let (sp_tr, sp_te) = split_blocks_contiguous(&sp_blocks);
        assert_eq!(bf_tr.len(), 5);
        assert_eq!(bf_te.len(), 5);
        // Contiguous split: all train elements precede all test elements.
        assert!(bf_tr.last().expect("tr").first().expect("c0") < bf_te[0].first().expect("c0"));
        assert!(sp_tr.last().expect("tr").first().expect("c0") < sp_te[0].first().expect("c0"));

        let (r_bf, r_atk, r_emp) = class_conditional_corr_3x3(&bf_tr, &sp_tr);
        assert!(
            r_bf[0] > 0.99,
            "within-bf r01 should be +1, got {}",
            r_bf[0]
        );
        assert!(
            r_bf[1] < -0.99 && r_atk[1] < -0.99 && r_emp[0][2] < -0.99,
            "class-conditional r02 must preserve negative within-class correlation: bf={}, atk={}, avg={}",
            r_bf[1],
            r_atk[1],
            r_emp[0][2]
        );
    }

    #[test]
    fn gate_3_5_fails_closed_when_repo_root_is_unreadable() {
        let rep = run_gate_3_5_hygiene(DEFAULT_SEED, Path::new("/nonexistent/irlume/repo"))
            .expect("gate 3.5 returns report");
        assert_eq!(
            rep["repo_invariants"]["pass"].as_bool(),
            Some(false),
            "unreadable repo_root must fail closed: {rep}"
        );
        assert_eq!(
            rep["pass"].as_bool(),
            Some(false),
            "gate 3.5 must fail closed when repo invariants cannot be verified: {rep}"
        );
    }

    #[test]
    fn softplus_f64_handles_extreme_magnitudes_without_overflow() {
        let hi = softplus_f64(1000.0);
        let lo = softplus_f64(-1000.0);
        assert!(hi.is_finite() && (hi - 1000.0).abs() < 1e-12, "hi={hi}");
        assert!(lo.is_finite() && lo.abs() < 1e-12, "lo={lo}");
        let zero = softplus_f64(0.0);
        assert!((zero - std::f64::consts::LN_2).abs() < 1e-12, "zero={zero}");
    }

    #[test]
    fn composite_null_mean_envelopes_preserve_null_containment_on_low_separation() {
        // Empirical live-vs-spoof mean separation is only ~0.22 nats (< 0.50 design floor).
        // Null ceilings (mu0_max, rev_mu0_max) must NEVER be pulled down below empirical null
        // means or q75; only design alternatives (mu1, rev_mu1) shift upward by >= 0.5 nats.
        let tr_spoof = [-0.55, -0.30, -0.15, 0.05, 0.25];
        let tr_live = [-0.15, 0.00, 0.10, 0.20, 0.25];
        let raw_sp = mean_f64(&tr_spoof).expect("spoof mean");
        let raw_lv = mean_f64(&tr_live).expect("live mean");
        assert!(raw_lv - raw_sp < 0.5, "fixture must be low-separation");

        let env = compute_composite_null_mean_envelopes(&tr_spoof, &tr_live);
        let q75_sp = quantile_f64(&tr_spoof, 0.75).expect("q75 spoof");
        let neg_live: Vec<f64> = tr_live.iter().map(|&m| -m).collect();
        let q75_neg_lv = quantile_f64(&neg_live, 0.75).expect("q75 -live");

        assert!((env.raw_spoof_mu_tr - raw_sp).abs() < 1e-12);
        assert!((env.raw_live_mu_tr - raw_lv).abs() < 1e-12);
        assert!(
            env.mu0_max >= q75_sp.max(raw_sp) - 1e-12,
            "forward mu0_max must preserve q75/mean null containment: got {}, want >= {}",
            env.mu0_max,
            q75_sp.max(raw_sp)
        );
        assert!(
            env.rev_mu0_max >= q75_neg_lv.max(-raw_lv) - 1e-12,
            "reverse rev_mu0_max must preserve q75(-live)/-mean null containment: got {}, want >= {}",
            env.rev_mu0_max,
            q75_neg_lv.max(-raw_lv)
        );
        assert!(
            env.mu1 >= env.mu0_max + 0.5 - 1e-12,
            "forward alternative must maintain >= 0.5 separation: mu0_max={}, mu1={}",
            env.mu0_max,
            env.mu1
        );
        assert!(
            env.rev_mu1 >= env.rev_mu0_max + 0.5 - 1e-12,
            "reverse alternative must maintain >= 0.5 separation: rev_mu0_max={}, rev_mu1={}",
            env.rev_mu0_max,
            env.rev_mu1
        );
    }

    #[test]
    fn decode_bmp_rejects_oversized_truncated_header_without_panicking() {
        // 54-byte BMP declaring 2147483647 x 2147483647, 1 plane, 24 bpp, no compression.
        let mut hdr = [0u8; 54];
        hdr[0..2].copy_from_slice(b"BM");
        hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
        hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
        hdr[18..22].copy_from_slice(&i32::MAX.to_le_bytes());
        hdr[22..26].copy_from_slice(&i32::MAX.to_le_bytes());
        hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
        hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
        hdr[30..34].copy_from_slice(&0u32.to_le_bytes());
        let err = match decode_bmp(&hdr) {
            Err(e) => e,
            Ok(_) => panic!("oversized truncated BMP must return Err"),
        };
        assert!(
            err.contains("exceed") || err.contains("truncated") || err.contains("overflow"),
            "unexpected BMP rejection error: {err}"
        );
    }

    #[test]
    fn eval_multi_template_rejects_cohort_too_small_for_disjoint_oof() {
        let mut rng = SplitMix64::new(0x0F0F_1234);
        let mut ids: Vec<Vec<EmbedSample>> = Vec::new();
        for _ in 0..6 {
            let center = rng.random_unit_512();
            let mut scans = Vec::new();
            for _ in 0..4 {
                scans.push(EmbedSample {
                    emb: mix_unit_512(&center, &rng.random_unit_512(), 1.0, 0.3),
                    pre_norm: 19.0,
                });
            }
            ids.push(scans);
        }
        let err = eval_multi_template_benchmark(&ids, &[1], 0.3, "tiny_cohort", false)
            .expect_err("6 identities (3 train) must be rejected instead of in-sample fallback");
        assert!(
            err.contains("disjoint 2-fold OOF"),
            "unexpected small-cohort OOF error: {err}"
        );
    }

    #[test]
    fn eval_casia_sequential_fails_closed_when_test_live_cohort_empty() {
        let videos = vec![
            CasiaVideoScored {
                is_train: true,
                is_live_dir: true,
                subject: "1".to_string(),
                vtype: "1".to_string(),
                p_fakes: vec![0.05, 0.06, 0.04, 0.05, 0.06],
            },
            CasiaVideoScored {
                is_train: true,
                is_live_dir: true,
                subject: "2".to_string(),
                vtype: "2".to_string(),
                p_fakes: vec![0.08, 0.07, 0.09, 0.06, 0.08],
            },
            CasiaVideoScored {
                is_train: true,
                is_live_dir: false,
                subject: "1".to_string(),
                vtype: "3".to_string(),
                p_fakes: vec![0.92, 0.94, 0.91, 0.93, 0.95],
            },
            CasiaVideoScored {
                is_train: true,
                is_live_dir: false,
                subject: "2".to_string(),
                vtype: "5".to_string(),
                p_fakes: vec![0.89, 0.91, 0.93, 0.90, 0.92],
            },
            CasiaVideoScored {
                is_train: false,
                is_live_dir: false,
                subject: "3".to_string(),
                vtype: "3".to_string(),
                p_fakes: vec![0.95, 0.94, 0.96, 0.95, 0.94],
            },
        ];
        let rep = eval_casia_sequential(&videos).expect("sequential report");
        assert_eq!(rep["test_live"]["n_videos"].as_u64(), Some(0));
        assert!(rep["test_live"]["rev_ui_early_deny_rate_within_5"].is_null());
        assert_eq!(
            rep["early_deny_faster_than_vote5"].as_bool(),
            Some(false),
            "empty test live cohort must fail closed"
        );
    }

    #[test]
    fn eer_from_scores_interpolates_crossing_on_discrete_ties() {
        // Genuine [1.0], impostor [0.0, 1.0]: exact interpolated crossing is 1/3, not 0.25.
        let eer = eer_from_scores(&[1.0], &[0.0, 1.0]).expect("valid EER");
        assert!(
            (eer - (1.0 / 3.0)).abs() <= 1e-12,
            "expected interpolated EER 1/3, got {eer}"
        );
        // Accept-all single-tie case: exact EER = 0.5.
        let eer_tie = eer_from_scores(&[0.0], &[0.0]).expect("tie EER");
        assert!(
            (eer_tie - 0.5).abs() <= 1e-12,
            "expected 0.5, got {eer_tie}"
        );
        // Perfect separation and complete inversion.
        assert_eq!(eer_from_scores(&[1.0], &[0.0]), Some(0.0));
        assert_eq!(eer_from_scores(&[0.0], &[1.0]), Some(1.0));
        // Non-finite inputs fail closed.
        assert!(eer_from_scores(&[f64::NAN], &[0.0]).is_none());
    }

    #[test]
    fn eval_casia_conformal_fails_when_any_clean_attack_species_lacks_pac_coverage() {
        let make_video =
            |is_train: bool, is_live_dir: bool, subject: usize, vtype: &str, p_fakes: Vec<f64>| {
                CasiaVideoScored {
                    is_train,
                    is_live_dir,
                    subject: subject.to_string(),
                    vtype: vtype.to_string(),
                    p_fakes,
                }
            };

        // 1. A single calibration video per clean species with 60 repeated frames must NOT
        // pass subject-level PAC calibration (cal_subjects = 1 < 59).
        let single_video_60_frames = vec![
            make_video(true, true, 1, "1", vec![0.05; 10]),
            make_video(false, true, 2, "1", vec![0.05; 10]),
            make_video(true, false, 1, "3", vec![0.90; 60]),
            make_video(true, false, 1, "5", vec![0.90; 60]),
            make_video(true, false, 1, "7", vec![0.90; 60]),
            make_video(false, false, 2, "3", vec![0.95; 10]),
            make_video(false, false, 2, "5", vec![0.95; 10]),
            make_video(false, false, 2, "7", vec![0.95; 10]),
        ];
        let rep_single =
            eval_casia_conformal(&single_video_60_frames).expect("single-video report");
        assert_eq!(
            rep_single["all_clean_species_certified"].as_bool(),
            Some(false),
            "repeating 60 frames inside 1 video must never satisfy subject-level PAC"
        );
        assert!(rep_single["clean_worst_case_pai_subject_anchor"]["threshold"].is_null());
        assert_eq!(rep_single["audit_succeeded"].as_bool(), Some(false));

        // 2. 20 subjects x 3 videos = 60 videos per species (real CASIA-FASD scale) must
        // NOT pass subject-level PAC calibration because only 20 independent subjects exist.
        let mut twenty_subj_60_vids = vec![
            make_video(true, true, 1, "1", vec![0.05; 5]),
            make_video(false, true, 101, "1", vec![0.05; 5]),
        ];
        for vtypes in [["3", "4", "HR_2"], ["5", "6", "HR_3"], ["7", "8", "HR_4"]] {
            for subj in 1..=20usize {
                for vt in vtypes {
                    twenty_subj_60_vids.push(make_video(true, false, subj, vt, vec![0.90; 5]));
                }
            }
            for subj in 101..=110usize {
                twenty_subj_60_vids.push(make_video(false, false, subj, vtypes[0], vec![0.95; 5]));
            }
        }
        let rep_20_subj = eval_casia_conformal(&twenty_subj_60_vids).expect("20-subject report");
        assert_eq!(rep_20_subj["min_clean_cal_subjects"].as_u64(), Some(20));
        assert_eq!(
            rep_20_subj["all_clean_species_certified"].as_bool(),
            Some(false),
            "60 videos across only 20 subjects must not satisfy subject-level PAC"
        );
        assert_eq!(rep_20_subj["audit_succeeded"].as_bool(), Some(false));

        // 3. 60 independent subjects for warped_print & video_replay (>= 59), but only 58
        // subjects for cut_print (< 59): must fail all_clean_species_certified.
        let make_subject_cohort = |cut_print_n: usize, test_spoof_pfake: f64| {
            let mut videos = vec![
                make_video(true, true, 1, "1", vec![0.05; 5]),
                make_video(false, true, 101, "1", vec![0.05; 5]),
            ];
            for (vtype, count) in [("3", 60usize), ("5", cut_print_n), ("7", 60usize)] {
                for i in 0..count {
                    videos.push(make_video(true, false, i + 1, vtype, vec![0.90; 3]));
                }
                for i in 0..10usize {
                    videos.push(make_video(
                        false,
                        false,
                        100 + i,
                        vtype,
                        vec![test_spoof_pfake; 3],
                    ));
                }
            }
            videos
        };

        let rep_short =
            eval_casia_conformal(&make_subject_cohort(58, 0.95)).expect("58-subject rep");
        assert_eq!(
            rep_short["all_clean_species_certified"].as_bool(),
            Some(false)
        );
        assert!(rep_short["clean_worst_case_pai_subject_anchor"]["threshold"].is_null());
        assert_eq!(
            rep_short["audit_succeeded"].as_bool(),
            Some(false),
            "58 calibration subjects (< 59) for any clean species must fail Gate 3.4 audit"
        );

        // 4. Certified subject-level calibration across all 3 clean species (60 subjects each,
        // p_fake = 0.90), but held-out attacks with p_fake = 0.10 (100% test subject APCER)
        // must fail audit_succeeded.
        let rep_high_apcer =
            eval_casia_conformal(&make_subject_cohort(60, 0.10)).expect("high-apcer report");
        assert_eq!(
            rep_high_apcer["all_clean_species_certified"].as_bool(),
            Some(true)
        );
        assert_eq!(
            rep_high_apcer["all_clean_test_apcer_le_alpha"].as_bool(),
            Some(false)
        );
        assert_eq!(
            rep_high_apcer["audit_succeeded"].as_bool(),
            Some(false),
            "100% held-out CASIA subject APCER must fail Gate 3.4 audit_succeeded"
        );

        // 5. Certified subject-level calibration (60 subjects each) with 0% held-out APCER
        // succeeds cleanly.
        let rep_ok = eval_casia_conformal(&make_subject_cohort(60, 0.95)).expect("ok report");
        assert_eq!(rep_ok["all_clean_species_certified"].as_bool(), Some(true));
        assert_eq!(
            rep_ok["all_clean_test_apcer_le_alpha"].as_bool(),
            Some(true)
        );
        assert_eq!(rep_ok["audit_succeeded"].as_bool(), Some(true));
    }

    #[test]
    fn eval_oulu_npu_conformal_fails_when_any_declared_pai_is_missing() {
        let make_fixture = |total_users: u32,
                            imgs_per_user_pai: usize,
                            include_cal_pai5: bool,
                            include_test_pai5: bool| {
            let mut samples = Vec::new();
            let cal_cutoff = total_users / 2;
            for user in 1..=total_users {
                let is_cal = user <= cal_cutoff;
                for phone in 1..=6u32 {
                    for session in 1..=3u32 {
                        samples.push(OuluNpuScored {
                            phone,
                            session,
                            user,
                            pai: 1,
                            is_live: true,
                            p_fake: 0.05,
                        });
                    }
                }
                for pai in [2u32, 3, 4, 5] {
                    if pai == 5
                        && ((is_cal && !include_cal_pai5) || (!is_cal && !include_test_pai5))
                    {
                        continue;
                    }
                    for _ in 0..imgs_per_user_pai {
                        samples.push(OuluNpuScored {
                            phone: 1,
                            session: 1,
                            user,
                            pai,
                            is_live: false,
                            p_fake: 0.92,
                        });
                    }
                }
            }
            samples
        };

        // 1. Small subject count (20 total users -> 10 cal users, 8 images each = 80 images)
        // must NOT claim subject-level PAC certification even with 80 pooled images per PAI.
        let rep_small_m =
            eval_oulu_npu_conformal(&make_fixture(20, 8, true, true)).expect("small-m report");
        assert_eq!(rep_small_m["cal_users"].as_u64(), Some(10));
        assert_eq!(
            rep_small_m["all_cal_pais_certified"].as_bool(),
            Some(false),
            "10 calibration subjects x 8 images must not certify subject-level PAC"
        );
        assert_eq!(
            rep_small_m["asymmetric_audit_succeeded"].as_bool(),
            Some(false)
        );

        // 2. Repeating 1 calibration subject's observation 60 times must NOT certify PAC.
        let rep_repeat1 =
            eval_oulu_npu_conformal(&make_fixture(2, 60, true, true)).expect("repeat1 report");
        assert_eq!(rep_repeat1["cal_users"].as_u64(), Some(1));
        assert_eq!(
            rep_repeat1["all_cal_pais_certified"].as_bool(),
            Some(false),
            "repeating 1 subject 60 times must never satisfy PAC certification"
        );
        assert_eq!(
            rep_repeat1["asymmetric_audit_succeeded"].as_bool(),
            Some(false)
        );

        // 3. With >= 59 independent calibration subjects (120 users -> 60 cal, 60 test),
        // missing calibration PAI 5 must fail asymmetric_audit_succeeded.
        let rep_no_cal =
            eval_oulu_npu_conformal(&make_fixture(120, 2, false, true)).expect("no-cal-pai5 rep");
        assert_eq!(rep_no_cal["all_cal_pais_certified"].as_bool(), Some(false));
        assert_eq!(
            rep_no_cal["asymmetric_audit_succeeded"].as_bool(),
            Some(false),
            "missing calibration PAI must fail OULU-NPU conformal audit"
        );

        // 4. With 60 cal subjects and missing held-out test PAI 5, calibration certifies
        // but held-out APCER check must fail closed.
        let rep_no_test =
            eval_oulu_npu_conformal(&make_fixture(120, 2, true, false)).expect("no-test-pai5 rep");
        assert_eq!(rep_no_test["all_cal_pais_certified"].as_bool(), Some(true));
        assert_eq!(
            rep_no_test["asymmetric_audit_succeeded"].as_bool(),
            Some(true)
        );
        assert_eq!(rep_no_test["all_test_pais_present"].as_bool(), Some(false));
        assert_eq!(
            rep_no_test["all_test_pai_apcer_le_alpha"].as_bool(),
            Some(false),
            "missing test PAI must fail OULU-NPU test APCER check"
        );

        // 5. With 60 cal subjects and all 4 PAIs present in cal and test, full audit passes.
        let rep_ok = eval_oulu_npu_conformal(&make_fixture(120, 2, true, true)).expect("ok rep");
        assert_eq!(rep_ok["all_cal_pais_certified"].as_bool(), Some(true));
        assert_eq!(rep_ok["asymmetric_audit_succeeded"].as_bool(), Some(true));
        assert_eq!(rep_ok["all_test_pai_apcer_le_alpha"].as_bool(), Some(true));
        assert_eq!(
            rep_ok["qr_coverage_in_expected_range"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn eval_oulu_lighting_conformal_rejects_vacuous_neg_inf_and_validates_held_out_coverage() {
        let make_seq = |lighting: &'static str, p_fake: f64| OuluSeqScored {
            modality: "VL",
            lighting,
            p_fakes: vec![p_fake; 5],
            cos_to_first: vec![0.95; 4],
        };

        // 1. One sequence per lighting (no held-out split) must fail validation.
        let single_seqs = vec![
            make_seq("Strong", 0.05),
            make_seq("Weak", 0.08),
            make_seq("Dark", 0.12),
        ];
        let rep_single = eval_oulu_lighting_conformal(&single_seqs).expect("single seq report");
        assert_eq!(rep_single["all_quantiles_finite"].as_bool(), Some(false));
        assert_eq!(rep_single["validation_succeeded"].as_bool(), Some(false));

        // 2. Two sequences per lighting (1 cal / 1 test -> clustered quantile is -inf)
        // must fail all_quantiles_finite and validation_succeeded.
        let pair_seqs = vec![
            make_seq("Strong", 0.05),
            make_seq("Strong", 0.06),
            make_seq("Weak", 0.08),
            make_seq("Weak", 0.09),
            make_seq("Dark", 0.12),
            make_seq("Dark", 0.13),
        ];
        let rep_pair = eval_oulu_lighting_conformal(&pair_seqs).expect("pair seq report");
        assert_eq!(rep_pair["all_quantiles_finite"].as_bool(), Some(false));
        assert_eq!(rep_pair["validation_succeeded"].as_bool(), Some(false));

        // 3. Sufficient calibration + held-out sequences (40 per lighting -> 20 cal / 20 test)
        // with matching distribution produce finite quantiles and valid held-out coverage.
        let mut good_seqs = Vec::new();
        for (lighting, base_pf) in [("Strong", 0.05), ("Weak", 0.08), ("Dark", 0.12)] {
            for i in 0..40usize {
                let jitter = ((i % 7) as f64 - 3.0) * 0.005;
                good_seqs.push(make_seq(lighting, (base_pf + jitter).clamp(0.01, 0.45)));
            }
        }
        let rep_ok = eval_oulu_lighting_conformal(&good_seqs).expect("good lighting report");
        assert_eq!(rep_ok["all_quantiles_finite"].as_bool(), Some(true));
        assert_eq!(rep_ok["validation_succeeded"].as_bool(), Some(true));
        assert!(
            rep_ok["test_clustered_coverage_overall_target_0.90"]
                .as_f64()
                .is_some_and(|c| c >= 0.70),
            "expected valid held-out clustered coverage, got {rep_ok}"
        );

        // 4. Severely shifted held-out test split (p_fake = 0.99 -> very negative live logits)
        // must fail held-out coverage validation despite finite calibration quantiles.
        let mut shifted_seqs = Vec::new();
        for (lighting, base_pf) in [("Strong", 0.05), ("Weak", 0.08), ("Dark", 0.12)] {
            for i in 0..20usize {
                let jitter = ((i % 5) as f64 - 2.0) * 0.004;
                shifted_seqs.push(make_seq(lighting, (base_pf + jitter).clamp(0.01, 0.45)));
            }
            for _ in 0..20usize {
                shifted_seqs.push(make_seq(lighting, 0.99));
            }
        }
        let rep_shift =
            eval_oulu_lighting_conformal(&shifted_seqs).expect("shifted lighting report");
        assert_eq!(rep_shift["all_quantiles_finite"].as_bool(), Some(true));
        assert_eq!(rep_shift["validation_succeeded"].as_bool(), Some(false));
    }

    #[test]
    fn eval_casia_sequential_caps_all_comparators_to_shared_horizon() {
        let mut videos = Vec::new();
        for subj in 1..=6usize {
            videos.push(CasiaVideoScored {
                is_train: true,
                is_live_dir: true,
                subject: subj.to_string(),
                vtype: "1".to_string(),
                p_fakes: vec![0.05; 10],
            });
            videos.push(CasiaVideoScored {
                is_train: true,
                is_live_dir: false,
                subject: subj.to_string(),
                vtype: "3".to_string(),
                p_fakes: vec![0.92; 10],
            });
        }
        // Held-out live video (required for complete sequential report).
        videos.push(CasiaVideoScored {
            is_train: false,
            is_live_dir: true,
            subject: "101".to_string(),
            vtype: "1".to_string(),
            p_fakes: vec![0.04; 30],
        });
        // Held-out 45-frame spoof video: first 30 frames are strongly spoof (p_fake = 0.95),
        // while frames 31..45 flip to extreme live-like scores (p_fake = 0.001). Because all
        // comparators share the 30-frame horizon, none may accept based on frames past 30.
        let mut spoof_frames = vec![0.95; 30];
        spoof_frames.extend(vec![0.001; 15]);
        videos.push(CasiaVideoScored {
            is_train: false,
            is_live_dir: false,
            subject: "102".to_string(),
            vtype: "3".to_string(),
            p_fakes: spoof_frames,
        });

        let rep = eval_casia_sequential(&videos).expect("shared-horizon report");
        let clean = &rep["test_spoof_excl_hr1"];
        assert_eq!(clean["n_videos"].as_u64(), Some(1));
        assert_eq!(clean["ui_accept_rate"].as_f64(), Some(0.0));
        assert_eq!(clean["frame_avg_accept_rate"].as_f64(), Some(0.0));
        assert_eq!(clean["vovk_wang_merged_accept_rate"].as_f64(), Some(0.0));
        assert_eq!(clean["naive_iid_accept_rate"].as_f64(), Some(0.0));
    }

    #[test]
    fn collect_keyed_oulu_pairs_aligns_modalities_after_single_modality_drop() {
        let make_sample = |lighting: &str, expression: &str, angle: f32| {
            let mut emb = [0.0f32; PSDA_EMBED_DIM];
            emb[0] = angle.cos();
            emb[1] = angle.sin();
            OuluIdentitySample {
                key: OuluSampleKey {
                    lighting: lighting.to_string(),
                    expression: expression.to_string(),
                },
                sample: EmbedSample { emb, pre_norm: 1.0 },
            }
        };

        let mut ni_by_id = BTreeMap::new();
        let mut vl_by_id = BTreeMap::new();

        // P001 drops Dark/Anger in VL only; Strong/Anger and Weak/Happiness survive in both.
        ni_by_id.insert(
            "P001".to_string(),
            vec![
                make_sample("Dark", "Anger", 0.0),
                make_sample("Strong", "Anger", 0.25),
                make_sample("Weak", "Happiness", 0.65),
            ],
        );
        vl_by_id.insert(
            "P001".to_string(),
            vec![
                make_sample("Strong", "Anger", 0.20),
                make_sample("Weak", "Happiness", 0.50),
            ],
        );

        // P002 drops Dark/Anger in NI only; Strong/Anger and Weak/Happiness survive in both.
        ni_by_id.insert(
            "P002".to_string(),
            vec![
                make_sample("Strong", "Anger", 1.10),
                make_sample("Weak", "Happiness", 1.35),
            ],
        );
        vl_by_id.insert(
            "P002".to_string(),
            vec![
                make_sample("Dark", "Anger", 1.50),
                make_sample("Strong", "Anger", 1.00),
                make_sample("Weak", "Happiness", 1.20),
            ],
        );

        // P003 has disjoint keys across NI and VL and must not contribute any pair.
        ni_by_id.insert("P003".to_string(), vec![make_sample("Dark", "Anger", 2.0)]);
        vl_by_id.insert(
            "P003".to_string(),
            vec![make_sample("Strong", "Anger", 2.1)],
        );

        assert!(has_shared_oulu_key(&ni_by_id["P001"], &vl_by_id["P001"]));
        assert!(has_shared_oulu_key(&ni_by_id["P002"], &vl_by_id["P002"]));
        assert!(!has_shared_oulu_key(&ni_by_id["P003"], &vl_by_id["P003"]));

        let ids = vec!["P001".to_string(), "P002".to_string(), "P003".to_string()];
        let (gen, imp) = collect_keyed_oulu_pairs(&ids, &ni_by_id, &vl_by_id);

        assert_eq!(
            gen.len(),
            2,
            "expected 1 keyed genuine pair per matched subject"
        );
        assert!(
            (gen[0].0 - f64::from(0.30f32.cos())).abs() < 1e-6
                && (gen[0].1 - f64::from(0.40f32.cos())).abs() < 1e-6,
            "P001 genuine pair must match Strong/Anger vs Weak/Happiness in both modalities, got {:?}",
            gen[0]
        );
        assert!(
            (gen[1].0 - f64::from(0.20f32.cos())).abs() < 1e-6
                && (gen[1].1 - f64::from(0.25f32.cos())).abs() < 1e-6,
            "P002 genuine pair must match Strong/Anger vs Weak/Happiness in both modalities, got {:?}",
            gen[1]
        );

        assert_eq!(
            imp.len(),
            2,
            "expected matched Strong/Anger impostor pairs between P001 and P002"
        );
        for pair in &imp {
            assert!(
                (pair.0 - f64::from(0.80f32.cos())).abs() < 1e-6
                    && (pair.1 - f64::from(0.85f32.cos())).abs() < 1e-6,
                "impostor pair must align Strong/Anger across both modalities, got {:?}",
                pair
            );
        }
    }
}

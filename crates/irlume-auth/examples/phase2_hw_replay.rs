// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! 100% offline qualification analyzer for `phase2_hw_bundle/v1` campaigns
//! (Gates `HW-1` through `HW-7`) and `ADR-0008` share-safe exporter.
//!
//! Never opens `/dev/video*`, enrollment stores, templates, TPM keys, or
//! daemon sockets. Reads local mode-`0700` bundles validated by
//! `phase2_hw_common::validate_local_private_dir` and emits audited scalar-only
//! JSONL and Markdown qualification reports.

mod phase2_hw_common;

#[path = "phase2_hw_common/reader.rs"]
mod bundle_reader;

#[cfg(test)]
#[path = "phase2_hw_common/writer.rs"]
mod bundle_writer;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Instant;

use irlume_camera::compute_oriented_bright_plateau_mask;
use irlume_camera::flat_cross::{
    effective_isp_white_level_for_device, evaluate_oriented_flat_cross_saturation,
    FlatCrossSaturation, RawIrFrameSnapshot, RawIrPixelFormat,
};
use irlume_camera::sensor_mount::SensorRotation;
use irlume_vision::align::{estimate_similarity, Affine2, RgbView};
use irlume_vision::photometry::{
    evaluate_cross_spectral_material, evaluate_mesh_photometry, is_photometry_flat_spoof,
    CrossSpectralMaterialMetrics, IrSamplingSource, MeshPhotometryAbstainReason,
    MeshPhotometryConfig, MeshPhotometryMetrics, TRACK22_DENY_MAX_DELTA_R2_QUAD,
    TRACK22_DENY_MAX_HUBER_RATIO,
};
use irlume_vision::pnp::{solve_odlt_lost, CameraIntrinsics, Pose3D};
use irlume_vision::radiometry::{
    align_burst_frame_same_phase, demodulate_strobe_burst, should_apply_flat_cross_washout_abstain,
    BurstCaptureStats, BurstFrameInput, BurstIllumination, CodeRange, ExposureNormSource,
    InverseCrfLut, InverseCrfModel, LinearLockInResult, LockInKernel, PhotometryAbstainReason,
    StrobeDemodContext, DEFAULT_MAX_BRACKET_SPAN_US,
};
use irlume_vision::stereo::{
    compute_bulk_disparity_px, evaluate_bulk_scale, evaluate_plane_plus_parallax,
    extract_dual_mesh_matches, extract_ngf_epipolar_matches, fit_bulk_scale_model,
    fit_coplanar_extrinsics_tz0, fit_fundamental_sampson_lm, fit_homography_irls,
    pooled_enrollment_torr_gric, BulkScaleCalibration, BulkScaleEvaluation, BulkScaleObservation,
    CoplanarExtrinsicsFit, EpipoleDirection, FundamentalFit, NgfMatchConfig, StereoAbstainReason,
    StereoMatch, StereoReliefMetrics, TorrGricResult,
};
use irlume_vision::{detection_is_finite, Detection, Detector, FaceMesh, PadIr, PadVit, MESH_N};
use serde_json::{json, Value};

use bundle_reader::{load_campaign_trials, LoadedTrialBundle};
use phase2_hw_common::{
    min_raw_plane_bytes, validate_local_private_dir, BurstFrameManifest, CampaignManifest,
    CaptureMode, CaptureStatsManifest, CrfMethod, RoiPhase, Stratum, BUNDLE_SCHEMA_V1,
};

const MESH_MARGIN: f32 = 0.25;
const IR_SATURATED_FRAC_MAX: f32 = 0.10;
const TOTAL_PLATEAU_FRAC_FLOOR: f32 = 0.90;
const TOTAL_PLATEAU_MIN_LUMA: f64 = 20.0;
const HW2_LAG_DELTAS: [isize; 5] = [-2, -1, 0, 1, 2];
const LATENCY_WARMUP_ITERS: usize = 2;
const LATENCY_MEASURE_ITERS: usize = 10;

// ---------------------------------------------------------------------------
// CLI & Configuration Types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum CrfOverride {
    Auto,
    Linear,
    Srgb,
    Gamma(f32),
}

impl CrfOverride {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "linear" => Ok(Self::Linear),
            "srgb" => Ok(Self::Srgb),
            other => {
                if let Some(val_str) = other.strip_prefix("gamma:") {
                    let g: f32 = val_str
                        .parse()
                        .map_err(|_| format!("invalid gamma override '{other}'"))?;
                    if !g.is_finite() || !(0.4..=3.0).contains(&g) {
                        return Err(format!(
                            "gamma override {g} out of supported range [0.4, 3.0]"
                        ));
                    }
                    Ok(Self::Gamma(g))
                } else {
                    Err(format!(
                        "invalid --crf-override '{other}': expected auto, linear, srgb, or gamma:VAL"
                    ))
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct CliArgs {
    campaign: PathBuf,
    models: PathBuf,
    pad_ir: Option<PathBuf>,
    pad_vit: Option<PathBuf>,
    crf_override: CrfOverride,
    profile_latency: bool,
    alt_9tap: bool,
    n_subjects: u32,
    out_jsonl: PathBuf,
    out_md: PathBuf,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut it = args.into_iter().skip(1);
    let mut campaign: Option<PathBuf> = None;
    let mut models: Option<PathBuf> = None;
    let mut pad_ir: Option<PathBuf> = None;
    let mut pad_vit: Option<PathBuf> = None;
    let mut crf_override = CrfOverride::Auto;
    let mut profile_latency = false;
    let mut alt_9tap = false;
    let mut n_subjects: u32 = 1;
    let mut out_jsonl: Option<PathBuf> = None;
    let mut out_md: Option<PathBuf> = None;

    while let Some(arg) = it.next() {
        let flag = arg.as_ref();
        let next_val =
            |iter: &mut std::iter::Skip<I::IntoIter>, name: &str| -> Result<String, String> {
                iter.next()
                    .map(|s| s.as_ref().to_string())
                    .ok_or_else(|| format!("missing value for {name}"))
            };
        match flag {
            "--campaign" => campaign = Some(PathBuf::from(next_val(&mut it, "--campaign")?)),
            "--models" => models = Some(PathBuf::from(next_val(&mut it, "--models")?)),
            "--pad-ir" => pad_ir = Some(PathBuf::from(next_val(&mut it, "--pad-ir")?)),
            "--pad-vit" => pad_vit = Some(PathBuf::from(next_val(&mut it, "--pad-vit")?)),
            "--crf-override" => {
                crf_override = CrfOverride::parse(&next_val(&mut it, "--crf-override")?)?;
            }
            "--profile-latency" => profile_latency = true,
            "--alt-9tap" => alt_9tap = true,
            "--n-subjects" => {
                let raw = next_val(&mut it, "--n-subjects")?;
                let n: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid --n-subjects '{raw}'"))?;
                if n == 0 {
                    return Err("--n-subjects must be >= 1".to_string());
                }
                n_subjects = n;
            }
            "--out-jsonl" => out_jsonl = Some(PathBuf::from(next_val(&mut it, "--out-jsonl")?)),
            "--out-md" => out_md = Some(PathBuf::from(next_val(&mut it, "--out-md")?)),
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let campaign = campaign.ok_or_else(|| "missing required --campaign <dir>".to_string())?;
    let models = models.ok_or_else(|| "missing required --models <dir>".to_string())?;
    let out_jsonl = out_jsonl.ok_or_else(|| "missing required --out-jsonl <path>".to_string())?;
    let out_md = out_md.ok_or_else(|| "missing required --out-md <path>".to_string())?;

    Ok(CliArgs {
        campaign,
        models,
        pad_ir,
        pad_vit,
        crf_override,
        profile_latency,
        alt_9tap,
        n_subjects,
        out_jsonl,
        out_md,
    })
}

fn print_usage() {
    println!(
        "Usage: phase2_hw_replay \\\n\
         \x20 --campaign <mode-0700-local-dir> --models <models-dir> \\\n\
         \x20 [--pad-ir <flir.onnx>] [--pad-vit <liveness_vit.onnx>] \\\n\
         \x20 [--crf-override <auto|linear|srgb|gamma:VAL>] \\\n\
         \x20 [--profile-latency] [--alt-9tap] [--n-subjects <u32>] \\\n\
         \x20 --out-jsonl <summary.jsonl> --out-md <qualification_report.md>"
    );
}

// ---------------------------------------------------------------------------
// Deterministic Statistics, Binomial Confidence Intervals & Helpers
// ---------------------------------------------------------------------------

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

fn mean_and_std_f64(vals: &[f64]) -> Option<(f64, f64)> {
    if vals.is_empty() || vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = vals.len() as f64;
    let mean = vals.iter().sum::<f64>() / n;
    let var = vals.iter().map(|&v| (v - mean) * (v - mean)).sum::<f64>() / n;
    let std = var.max(0.0).sqrt();
    (mean.is_finite() && std.is_finite()).then_some((mean, std))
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
            } else if (p - n).abs() == 0.0 {
                wins += 0.5;
            }
        }
    }
    Some(wins / (pos.len() as f64 * neg.len() as f64))
}

fn build_ln_factorials(n: usize) -> Vec<f64> {
    let mut table = Vec::with_capacity(n + 1);
    table.push(0.0_f64);
    let mut acc = 0.0_f64;
    for i in 1..=n {
        acc += (i as f64).ln();
        table.push(acc);
    }
    table
}

fn binom_tail_prob(ln_fact: &[f64], n: usize, p: f64, range: Range<usize>) -> f64 {
    if range.is_empty() {
        return 0.0;
    }
    if p <= 0.0 {
        return if range.contains(&0) { 1.0 } else { 0.0 };
    }
    if p >= 1.0 {
        return if range.contains(&n) { 1.0 } else { 0.0 };
    }
    let ln_p = p.ln();
    let ln_q = (1.0 - p).ln();
    let ln_n = ln_fact[n];
    let mut max_lp = f64::NEG_INFINITY;
    let mut terms = Vec::with_capacity(range.len());
    for i in range {
        let lp = ln_n - ln_fact[i] - ln_fact[n - i] + (i as f64) * ln_p + ((n - i) as f64) * ln_q;
        if lp > max_lp {
            max_lp = lp;
        }
        terms.push(lp);
    }
    if !max_lp.is_finite() {
        return 0.0;
    }
    let sum_scaled: f64 = terms.iter().map(|&lp| (lp - max_lp).exp()).sum();
    (max_lp + sum_scaled.ln()).exp().clamp(0.0, 1.0)
}

/// Exact two-sided Clopper-Pearson 95% binomial confidence interval (`alpha = 0.05`)
/// computed in log-space via bisection.
fn clopper_pearson_95(k: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let k_clamped = k.min(n);
    let alpha_half = 0.025_f64;
    let ln_fact = build_ln_factorials(n);

    let lower = if k_clamped == 0 {
        0.0
    } else {
        let mut lo = 0.0_f64;
        let mut hi = (k_clamped as f64) / (n as f64);
        for _ in 0..80 {
            let mid = 0.5 * (lo + hi);
            let prob_ge_k = binom_tail_prob(&ln_fact, n, mid, k_clamped..(n + 1));
            if prob_ge_k < alpha_half {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        0.5 * (lo + hi)
    };

    let upper = if k_clamped == n {
        1.0
    } else {
        let mut lo = (k_clamped as f64) / (n as f64);
        let mut hi = 1.0_f64;
        for _ in 0..80 {
            let mid = 0.5 * (lo + hi);
            let prob_le_k = binom_tail_prob(&ln_fact, n, mid, 0..(k_clamped + 1));
            if prob_le_k > alpha_half {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        0.5 * (lo + hi)
    };

    (lower.clamp(0.0, 1.0), upper.clamp(0.0, 1.0))
}

fn compute_enroll_led_anchor(enroll_leds: &[[f32; 2]]) -> Option<[f32; 2]> {
    let mut xs = Vec::with_capacity(enroll_leds.len());
    let mut ys = Vec::with_capacity(enroll_leds.len());
    for &[lx, ly] in enroll_leds {
        if lx.is_finite() && ly.is_finite() {
            xs.push(f64::from(lx));
            ys.push(f64::from(ly));
        }
    }
    let mx = median_f64(&xs)?;
    let my = median_f64(&ys)?;
    Some([mx as f32, my as f32])
}

fn led_offset_err_cm(led: [f32; 2], anchor: [f32; 2]) -> Option<f64> {
    if !led[0].is_finite()
        || !led[1].is_finite()
        || !anchor[0].is_finite()
        || !anchor[1].is_finite()
    {
        return None;
    }
    let dx = f64::from(led[0]) - f64::from(anchor[0]);
    let dy = f64::from(led[1]) - f64::from(anchor[1]);
    let err = dx.hypot(dy);
    err.is_finite().then_some(err)
}

// ---------------------------------------------------------------------------
// HW-1: AE-Resilient CRF Curve Fitter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct CrfFitSummary {
    best_model: InverseCrfModel,
    range: CodeRange,
    gamma_hat: f64,
    black_pedestal: f32,
    cv_active: Option<f64>,
    eps_amb_raw_u8: Option<f64>,
    eps_amb_linear: Option<f64>,
    eps_amb_gamma_2_2: Option<f64>,
    eps_amb_fitted: Option<f64>,
    r2: Option<f64>,
    residual_rms: Option<f64>,
    ambient_ratio: Option<f64>,
    sample_count: usize,
    pass: bool,
}

fn eval_crf_raw(code_u8: f64, model: InverseCrfModel, range: CodeRange) -> f64 {
    let (black, white) = match range {
        CodeRange::Full0To255 => (0.0_f64, 255.0_f64),
        CodeRange::Limited16To235 => (16.0_f64, 235.0_f64),
    };
    let u = ((code_u8 - black) / (white - black)).clamp(0.0, 1.0);
    match model {
        InverseCrfModel::Linear => u,
        InverseCrfModel::SrgbPiecewise => {
            if u <= 0.04045 {
                u / 12.92
            } else {
                ((u + 0.055) / 1.055).powf(2.4)
            }
        }
        InverseCrfModel::PowerGamma { gamma } => u.powf(f64::from(gamma.clamp(0.4, 3.0))),
    }
}

fn eval_crf_gamma_f64(code_u8: f64, gamma: f64, range: CodeRange) -> f64 {
    let (black, white) = match range {
        CodeRange::Full0To255 => (0.0_f64, 255.0_f64),
        CodeRange::Limited16To235 => (16.0_f64, 235.0_f64),
    };
    let u = ((code_u8 - black) / (white - black)).clamp(0.0, 1.0);
    u.powf(gamma.clamp(0.4, 3.0))
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
struct StrobeCrfPair {
    i_dark: f64,
    i_lit: f64,
    e_dark: f64,
    e_lit: f64,
}

#[derive(Clone, Debug, PartialEq)]
enum StrobeCrfSample {
    #[cfg(test)]
    Scalar(StrobeCrfPair),
    WeightedHist {
        w_dark: [f64; 256],
        w_lit: [f64; 256],
    },
}

fn strobe_cv_and_eps_for_samples<F>(
    samples: &[StrobeCrfSample],
    map_fn: F,
) -> Option<(f64, f64, f64)>
where
    F: Fn(f64) -> f64,
{
    let mut lut = [0.0_f64; 256];
    for (c, slot) in lut.iter_mut().enumerate() {
        *slot = map_fn(c as f64);
    }

    let mut act = Vec::with_capacity(samples.len());
    let mut amb_phys = Vec::with_capacity(samples.len());
    for s in samples {
        let (l_d, l_l) = match s {
            #[cfg(test)]
            StrobeCrfSample::Scalar(p) => (map_fn(p.i_dark) / p.e_dark, map_fn(p.i_lit) / p.e_lit),
            StrobeCrfSample::WeightedHist { w_dark, w_lit } => {
                let mut sum_d = 0.0_f64;
                let mut sum_l = 0.0_f64;
                for c in 0..256 {
                    let v = lut[c];
                    sum_d += w_dark[c] * v;
                    sum_l += w_lit[c] * v;
                }
                (sum_d, sum_l)
            }
        };
        let a_m = l_l - l_d;
        if !a_m.is_finite() || !l_d.is_finite() || a_m <= 1e-9 {
            return None;
        }
        act.push(a_m);
        amb_phys.push(l_d);
    }
    let (mean_a, std_a) = mean_and_std_f64(&act)?;
    if mean_a <= 1e-9 {
        return None;
    }
    let cv = std_a / mean_a;

    // Identify lowest-ambient and highest-ambient operating points.
    let mut order: Vec<usize> = (0..samples.len()).collect();
    order.sort_by(|&a, &b| amb_phys[a].total_cmp(&amb_phys[b]));
    let dim_idx = order[0];
    let bright_idx = order[order.len() - 1];
    let a_dim = act[dim_idx];
    let a_bright = act[bright_idx];
    let eps_amb = (a_bright - a_dim).abs() / a_dim.abs().max(1e-12);
    let amb_ratio = amb_phys[bright_idx] / amb_phys[dim_idx].max(1e-9);
    (cv.is_finite() && eps_amb.is_finite()).then_some((cv, eps_amb, amb_ratio))
}

fn golden_section_min<F>(mut a: f64, mut b: f64, tol: f64, f: F) -> (f64, f64)
where
    F: Fn(f64) -> f64,
{
    let inv_phi = 0.618_033_988_749_894_9_f64;
    let inv_phi2 = 1.0 - inv_phi;
    let mut x1 = a + inv_phi2 * (b - a);
    let mut x2 = a + inv_phi * (b - a);
    let mut f1 = f(x1);
    let mut f2 = f(x2);

    for _ in 0..48 {
        if (b - a).abs() <= tol {
            break;
        }
        if f1 < f2 {
            b = x2;
            x2 = x1;
            f2 = f1;
            x1 = a + inv_phi2 * (b - a);
            f1 = f(x1);
        } else {
            a = x1;
            x1 = x2;
            f1 = f2;
            x2 = a + inv_phi * (b - a);
            f2 = f(x2);
        }
    }
    if f1 <= f2 {
        (x1, f1)
    } else {
        (x2, f2)
    }
}

/// Fit an inverse CRF via active strobe superposition (`HW-1` Method 1A) over
/// exact exposure-normalized pixel histograms (or continuous scalar test pairs).
fn fit_crf_strobe_samples(samples: &[StrobeCrfSample], range: CodeRange) -> Option<CrfFitSummary> {
    if samples.len() < 2 {
        return None;
    }

    let eps_raw_u8 = strobe_cv_and_eps_for_samples(samples, |c| c / 255.0).map(|(_, e, _)| e);
    let lin_eval =
        strobe_cv_and_eps_for_samples(samples, |c| eval_crf_raw(c, InverseCrfModel::Linear, range));
    let eps_g22 = strobe_cv_and_eps_for_samples(samples, |c| {
        eval_crf_raw(c, InverseCrfModel::PowerGamma { gamma: 2.2 }, range)
    })
    .map(|(_, e, _)| e);
    let srgb_eval = strobe_cv_and_eps_for_samples(samples, |c| {
        eval_crf_raw(c, InverseCrfModel::SrgbPiecewise, range)
    });

    // Coarse grid over gamma in [0.40, 3.00] step 0.05.
    let mut best_grid_g = 1.0_f64;
    let mut best_grid_cv = f64::INFINITY;
    for step in 0..=52usize {
        let g = 0.40 + (step as f64) * 0.05;
        if let Some((cv, _, _)) =
            strobe_cv_and_eps_for_samples(samples, |c| eval_crf_gamma_f64(c, g, range))
        {
            if cv < best_grid_cv {
                best_grid_cv = cv;
                best_grid_g = g;
            }
        }
    }
    if !best_grid_cv.is_finite() {
        return None;
    }

    let lo = (best_grid_g - 0.05).max(0.40);
    let hi = (best_grid_g + 0.05).min(3.00);
    let (gamma_hat, _refined_cv) = golden_section_min(lo, hi, 1e-3, |g| {
        strobe_cv_and_eps_for_samples(samples, |c| eval_crf_gamma_f64(c, g, range))
            .map_or(f64::INFINITY, |(cv, _, _)| cv)
    });

    let (cv_gamma, eps_gamma, amb_ratio) =
        strobe_cv_and_eps_for_samples(samples, |c| eval_crf_gamma_f64(c, gamma_hat, range))?;

    let mut best_model = InverseCrfModel::PowerGamma {
        gamma: gamma_hat as f32,
    };
    let mut best_cv = cv_gamma;
    let mut best_eps = eps_gamma;
    let mut reported_gamma = gamma_hat;

    if let Some((cv_lin, eps_lin, _)) = lin_eval {
        if (gamma_hat - 1.0).abs() < 0.05 && cv_lin <= best_cv + 1e-3 {
            best_model = InverseCrfModel::Linear;
            best_cv = cv_lin;
            best_eps = eps_lin;
            reported_gamma = gamma_hat;
        }
    }
    if !matches!(best_model, InverseCrfModel::Linear) {
        if let Some((cv_srgb, eps_srgb, _)) = srgb_eval {
            if cv_srgb + 1e-4 < best_cv {
                best_model = InverseCrfModel::SrgbPiecewise;
                best_cv = cv_srgb;
                best_eps = eps_srgb;
            }
        }
    }

    Some(CrfFitSummary {
        best_model,
        range,
        gamma_hat: reported_gamma,
        black_pedestal: 0.0,
        cv_active: Some(best_cv),
        eps_amb_raw_u8: eps_raw_u8,
        eps_amb_linear: lin_eval.map(|(_, e, _)| e),
        eps_amb_gamma_2_2: eps_g22,
        eps_amb_fitted: Some(best_eps),
        r2: None,
        residual_rms: None,
        ambient_ratio: Some(amb_ratio),
        sample_count: samples.len(),
        pass: best_eps < 0.08 && amb_ratio >= 3.0 && samples.len() >= 4,
    })
}

#[cfg(test)]
fn fit_crf_strobe_superposition(
    pairs: &[StrobeCrfPair],
    range: CodeRange,
) -> Option<CrfFitSummary> {
    let valid: Vec<StrobeCrfPair> = pairs
        .iter()
        .copied()
        .filter(|p| {
            p.i_dark.is_finite()
                && p.i_lit.is_finite()
                && p.e_dark.is_finite()
                && p.e_lit.is_finite()
                && (0.0..=255.0).contains(&p.i_dark)
                && (0.0..=255.0).contains(&p.i_lit)
                && p.e_dark > 0.0
                && p.e_lit > 0.0
                && ((p.e_dark - p.e_lit).abs() > 1e-12 || p.i_lit > p.i_dark)
        })
        .collect();
    if valid.len() < 2 {
        return None;
    }

    let mut all_exps: Vec<f64> = Vec::with_capacity(valid.len() * 2);
    for p in &valid {
        all_exps.push(p.e_dark);
        all_exps.push(p.e_lit);
    }
    let e_ref = median_f64(&all_exps).filter(|&v| v.is_finite() && v > 0.0)?;
    let samples: Vec<StrobeCrfSample> = valid
        .into_iter()
        .map(|p| {
            StrobeCrfSample::Scalar(StrobeCrfPair {
                i_dark: p.i_dark,
                i_lit: p.i_lit,
                e_dark: p.e_dark / e_ref,
                e_lit: p.e_lit / e_ref,
            })
        })
        .collect();
    fit_crf_strobe_samples(&samples, range)
}

fn eval_origin_ols(ys: &[f64], xs: &[f64], b0: f64) -> Option<(f64, f64)> {
    let mut s_xx = 0.0_f64;
    let mut s_xy = 0.0_f64;
    let mut adj = Vec::with_capacity(ys.len());
    for (&y_raw, &x) in ys.iter().zip(xs) {
        let y = (y_raw - b0).max(0.0);
        adj.push(y);
        s_xx += x * x;
        s_xy += x * y;
    }
    if s_xx <= 1e-18 || s_xy <= 0.0 {
        return None;
    }
    let c = s_xy / s_xx;
    let y_mean = adj.iter().sum::<f64>() / (adj.len() as f64);
    let mut sse = 0.0_f64;
    let mut sst = 0.0_f64;
    for (&y, &x) in adj.iter().zip(xs) {
        let err = y - c * x;
        sse += err * err;
        sst += (y - y_mean) * (y - y_mean);
    }
    if sst <= 1e-18 {
        return None;
    }
    let r2 = 1.0 - sse / sst;
    let rms = (sse / (adj.len() as f64)).sqrt();
    (r2.is_finite() && rms.is_finite()).then_some((r2, rms))
}

fn best_pedestal_ols_for_ys(ys: &[f64], xs: &[f64]) -> Option<(f64, f64, f32)> {
    let (r2_zero, rms_zero) = eval_origin_ols(ys, xs, 0.0)?;
    let mut best_r2 = r2_zero;
    let mut best_rms = rms_zero;
    let mut best_b0 = 0.0_f32;

    // Only adopt a nonzero black pedestal in (0.0, 0.08] when it meaningfully
    // reduces unexplained variance relative to b0 = 0.0.
    let err_zero = (1.0 - r2_zero).max(0.0);
    if err_zero > 1e-4 {
        let n = ys.len() as f64;
        let mx = xs.iter().sum::<f64>() / n;
        let my = ys.iter().sum::<f64>() / n;
        let cov: f64 = xs.iter().zip(ys).map(|(&x, &y)| (x - mx) * (y - my)).sum();
        let var_x: f64 = xs.iter().map(|&x| (x - mx) * (x - mx)).sum();
        if var_x > 1e-18 {
            let slope = cov / var_x;
            let cand_b0 = (my - slope * mx).clamp(0.0, 0.08);
            if cand_b0 > 1e-4 {
                if let Some((r2_b, rms_b)) = eval_origin_ols(ys, xs, cand_b0) {
                    let err_b = (1.0 - r2_b).max(0.0);
                    if err_b < 0.80 * err_zero {
                        best_r2 = r2_b;
                        best_rms = rms_b;
                        best_b0 = cand_b0 as f32;
                    }
                }
            }
        }
    }

    Some((best_r2, best_rms, best_b0))
}

/// Fit an inverse CRF via same-frame greyscale chart reflectances (`HW-1` Method 1B)
/// or manual exposure times (`HW-1` Method 1C).
fn fit_crf_chart_or_manual(samples: &[(f64, f64)], range: CodeRange) -> Option<CrfFitSummary> {
    let valid: Vec<(f64, f64)> = samples
        .iter()
        .copied()
        .filter(|&(code, x)| {
            code.is_finite() && x.is_finite() && (0.0..=255.0).contains(&code) && x > 0.0
        })
        .collect();
    if valid.len() < 3 {
        return None;
    }
    let xs: Vec<f64> = valid.iter().map(|&(_, x)| x).collect();
    let eval_gamma = |g: f64| -> Option<(f64, f64, f32)> {
        let ys: Vec<f64> = valid
            .iter()
            .map(|&(code, _)| eval_crf_gamma_f64(code, g, range))
            .collect();
        best_pedestal_ols_for_ys(&ys, &xs)
    };

    let mut best_grid_g = 1.0_f64;
    let mut best_grid_loss = f64::INFINITY;
    for step in 0..=52usize {
        let g = 0.40 + (step as f64) * 0.05;
        if let Some((r2, _, _)) = eval_gamma(g) {
            let loss = 1.0 - r2;
            if loss < best_grid_loss {
                best_grid_loss = loss;
                best_grid_g = g;
            }
        }
    }
    if !best_grid_loss.is_finite() {
        return None;
    }

    let lo = (best_grid_g - 0.05).max(0.40);
    let hi = (best_grid_g + 0.05).min(3.00);
    let (gamma_hat, _) = golden_section_min(lo, hi, 1e-3, |g| {
        eval_gamma(g).map_or(f64::INFINITY, |(r2, _, _)| 1.0 - r2)
    });

    let (r2_gamma, rms_gamma, b0_gamma) = eval_gamma(gamma_hat)?;

    let ys_lin: Vec<f64> = valid
        .iter()
        .map(|&(code, _)| eval_crf_raw(code, InverseCrfModel::Linear, range))
        .collect();
    let lin_eval = best_pedestal_ols_for_ys(&ys_lin, &xs);

    let ys_srgb: Vec<f64> = valid
        .iter()
        .map(|&(code, _)| eval_crf_raw(code, InverseCrfModel::SrgbPiecewise, range))
        .collect();
    let srgb_eval = best_pedestal_ols_for_ys(&ys_srgb, &xs);

    let mut best_model = InverseCrfModel::PowerGamma {
        gamma: gamma_hat as f32,
    };
    let mut best_r2 = r2_gamma;
    let mut best_rms = rms_gamma;
    let mut best_b0 = b0_gamma;

    if (gamma_hat - 1.0).abs() < 0.05 {
        if let Some((r2_lin, rms_lin, b0_lin)) = lin_eval {
            if r2_lin + 1e-4 >= best_r2 {
                best_model = InverseCrfModel::Linear;
                best_r2 = r2_lin;
                best_rms = rms_lin;
                best_b0 = b0_lin;
            }
        }
    } else if let Some((r2_srgb, rms_srgb, b0_srgb)) = srgb_eval {
        if r2_srgb > best_r2 + 1e-4 {
            best_model = InverseCrfModel::SrgbPiecewise;
            best_r2 = r2_srgb;
            best_rms = rms_srgb;
            best_b0 = b0_srgb;
        }
    }

    Some(CrfFitSummary {
        best_model,
        range,
        gamma_hat,
        black_pedestal: best_b0,
        cv_active: None,
        eps_amb_raw_u8: None,
        eps_amb_linear: None,
        eps_amb_gamma_2_2: None,
        eps_amb_fitted: None,
        r2: Some(best_r2),
        residual_rms: Some(best_rms),
        ambient_ratio: None,
        sample_count: valid.len(),
        pass: best_r2 >= 0.995,
    })
}

fn sample_norm_box_mean_u8(grey: &[u8], w: u32, h: u32, box_norm: &[f32; 4]) -> Option<f64> {
    let wu = usize::try_from(w).ok()?;
    let hu = usize::try_from(h).ok()?;
    if wu == 0 || hu == 0 || grey.len() != wu.checked_mul(hu)? {
        return None;
    }
    if !box_norm.iter().all(|v| v.is_finite()) {
        return None;
    }
    let x0 = ((f64::from(box_norm[0]).clamp(0.0, 1.0)) * (wu as f64)).floor() as usize;
    let y0 = ((f64::from(box_norm[1]).clamp(0.0, 1.0)) * (hu as f64)).floor() as usize;
    let x1 = ((f64::from(box_norm[2]).clamp(0.0, 1.0)) * (wu as f64))
        .ceil()
        .min(wu as f64) as usize;
    let y1 = ((f64::from(box_norm[3]).clamp(0.0, 1.0)) * (hu as f64))
        .ceil()
        .min(hu as f64) as usize;
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    let mut sum = 0u64;
    let mut count = 0u64;
    for y in y0..y1 {
        let row = y * wu;
        for x in x0..x1 {
            sum += u64::from(grey[row + x]);
            count += 1;
        }
    }
    (count > 0).then_some((sum as f64) / (count as f64))
}

fn sample_norm_box_hist_u8(grey: &[u8], w: u32, h: u32, box_norm: &[f32; 4]) -> Option<[f64; 256]> {
    let wu = usize::try_from(w).ok()?;
    let hu = usize::try_from(h).ok()?;
    if wu == 0 || hu == 0 || grey.len() != wu.checked_mul(hu)? {
        return None;
    }
    if !box_norm.iter().all(|v| v.is_finite()) {
        return None;
    }
    let x0 = ((f64::from(box_norm[0]).clamp(0.0, 1.0)) * (wu as f64)).floor() as usize;
    let y0 = ((f64::from(box_norm[1]).clamp(0.0, 1.0)) * (hu as f64)).floor() as usize;
    let x1 = ((f64::from(box_norm[2]).clamp(0.0, 1.0)) * (wu as f64))
        .ceil()
        .min(wu as f64) as usize;
    let y1 = ((f64::from(box_norm[3]).clamp(0.0, 1.0)) * (hu as f64))
        .ceil()
        .min(hu as f64) as usize;
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    for y in y0..y1 {
        let row = y * wu;
        for x in x0..x1 {
            counts[usize::from(grey[row + x])] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return None;
    }
    let inv = 1.0 / (total as f64);
    let mut hist = [0.0_f64; 256];
    for c in 0..256 {
        hist[c] = (counts[c] as f64) * inv;
    }
    Some(hist)
}

// ---------------------------------------------------------------------------
// HW-2: Raw-Index CaptureStats Lag Cross-Correlator
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LagDiagnostic {
    Valid,
    ExposureStepAbsent,
    ConstantExposure,
    DarkFloorBelowThreshold,
    InsufficientContiguousFrames,
}

impl LagDiagnostic {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::ExposureStepAbsent => "exposure_step_absent",
            Self::ConstantExposure => "constant_exposure",
            Self::DarkFloorBelowThreshold => "dark_floor_below_threshold",
            Self::InsufficientContiguousFrames => "insufficient_contiguous_frames",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct CaptureStatsLagSummary {
    diagnostic: LagDiagnostic,
    r_lit: [Option<f64>; 5],
    r_dark: [Option<f64>; 5],
    n_pairs_lit: [usize; 5],
    n_pairs_dark: [usize; 5],
    segment_count: usize,
    longest_segment_len: usize,
    phase_alternating_ae: bool,
    lag0_dominates: bool,
    active_residual_capture_stats: Option<f64>,
    active_residual_uncompensated: Option<f64>,
    active_residual_border_only: Option<f64>,
    hw2_lag_passed: bool,
}

fn capture_stats_exposure(cs: Option<CaptureStatsManifest>) -> Option<f64> {
    let stats = cs?;
    let t = stats.exposure_time_100ns.filter(|&v| v > 0)?;
    let e = match stats.iso_speed.filter(|&v| v > 0) {
        Some(iso) => (t as f64) * (iso as f64),
        None => t as f64,
    };
    (e.is_finite() && e > 0.0).then_some(e)
}

fn infer_nominal_period_us(frames: &[BurstFrameManifest]) -> f64 {
    for f in frames {
        if let Some(cs) = f.capture_stats {
            if let (Some(num), Some(den)) = (cs.sensor_framerate_num, cs.sensor_framerate_den) {
                if num > 0 && den > 0 {
                    let period = (f64::from(den) * 1_000_000.0) / f64::from(num);
                    if period.is_finite() && period > 100.0 {
                        return period;
                    }
                }
            }
        }
    }
    let mut dts = Vec::new();
    for pair in frames.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        if a.stream_epoch == b.stream_epoch
            && !a.discontinuity
            && !b.discontinuity
            && b.timestamp_us > a.timestamp_us
        {
            dts.push((b.timestamp_us - a.timestamp_us) as f64);
        }
    }
    median_f64(&dts)
        .filter(|&d| d.is_finite() && d > 100.0)
        .unwrap_or(33_333.3)
}

fn split_contiguous_segments(frames: &[BurstFrameManifest]) -> Vec<Range<usize>> {
    if frames.is_empty() {
        return Vec::new();
    }
    let nominal_us = infer_nominal_period_us(frames);
    let max_dt = 1.5 * nominal_us;
    let mut segments = Vec::new();
    let mut seg_start: Option<usize> = None;
    for (i, cur) in frames.iter().enumerate() {
        let valid_ts = !cur.discontinuity && cur.clock == "Monotonic" && cur.timestamp_us > 0;
        if !valid_ts {
            if let Some(start) = seg_start.take() {
                segments.push(start..i);
            }
            continue;
        }
        match seg_start {
            None => {
                seg_start = Some(i);
            }
            Some(start) => {
                let prev = &frames[i - 1];
                let broken = cur.stream_epoch != prev.stream_epoch
                    || cur.clock != prev.clock
                    || cur.source != prev.source
                    || cur.timestamp_us <= prev.timestamp_us
                    || ((cur.timestamp_us - prev.timestamp_us) as f64) > max_dt;
                if broken {
                    segments.push(start..i);
                    seg_start = Some(i);
                }
            }
        }
    }
    if let Some(start) = seg_start {
        segments.push(start..frames.len());
    }
    segments
}

fn pearson_corr_guarded(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() < 6 || xs.len() != ys.len() {
        return None;
    }
    let (mx, sx) = mean_and_std_f64(xs)?;
    let (my, sy) = mean_and_std_f64(ys)?;
    if sx <= 1e-4 || sy <= 1e-4 {
        return None;
    }
    let cov = xs
        .iter()
        .zip(ys)
        .map(|(&x, &y)| (x - mx) * (y - my))
        .sum::<f64>()
        / (xs.len() as f64);
    let r = cov / (sx * sy);
    r.is_finite().then_some(r.clamp(-1.0, 1.0))
}

fn compute_phase_lag_correlations(
    seg: &[BurstFrameManifest],
    phase: BurstIllumination,
) -> ([Option<f64>; 5], [usize; 5]) {
    let mut rs = [None; 5];
    let mut counts = [0usize; 5];
    let seg_len = seg.len() as isize;
    for (slot, &dk) in HW2_LAG_DELTAS.iter().enumerate() {
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for (k, frame) in seg.iter().enumerate() {
            if frame.illumination != phase || !frame.mean_luma.is_finite() || frame.mean_luma < 5.0
            {
                continue;
            }
            let j = (k as isize) + dk;
            if j < 0 || j >= seg_len {
                continue;
            }
            let Some(e_j) = capture_stats_exposure(seg[j as usize].capture_stats) else {
                continue;
            };
            let lx = frame.mean_luma.ln();
            let ly = e_j.ln();
            if lx.is_finite() && ly.is_finite() {
                xs.push(lx);
                ys.push(ly);
            }
        }
        counts[slot] = xs.len();
        rs[slot] = pearson_corr_guarded(&xs, &ys);
    }
    (rs, counts)
}

fn linearize_luma_code(code: f64, lut: Option<&InverseCrfLut>) -> f64 {
    match lut {
        Some(l) => {
            let clamped = code.clamp(0.0, 255.0);
            let lo = clamped.floor() as u8;
            let hi = clamped.ceil() as u8;
            let frac = clamped - f64::from(lo);
            let raw = if lo == hi {
                f64::from(l.lookup(lo))
            } else {
                f64::from(l.lookup(lo)) * (1.0 - frac) + f64::from(l.lookup(hi)) * frac
            };
            (raw - f64::from(l.black_pedestal())).max(0.0)
        }
        None => code,
    }
}

fn frame_mean_linear(pixels: &[u8], lut: Option<&InverseCrfLut>) -> Option<f64> {
    if pixels.is_empty() {
        return None;
    }
    let sum: f64 = match lut {
        Some(l) => {
            let ped = f64::from(l.black_pedestal());
            pixels
                .iter()
                .map(|&p| (f64::from(l.lookup(p)) - ped).max(0.0))
                .sum()
        }
        None => pixels.iter().map(|&p| f64::from(p)).sum(),
    };
    Some(sum / (pixels.len() as f64))
}

fn compute_scalar_active_residuals(
    seg: &[BurstFrameManifest],
    seg_pixels: Option<&[Vec<u8>]>,
    lut: Option<&InverseCrfLut>,
) -> (Option<f64>, Option<f64>) {
    let mut deltas_cs = Vec::new();
    let mut deltas_unc = Vec::new();
    let mut e_ref: Option<f64> = None;

    for i in 0..seg.len().saturating_sub(1) {
        let a = &seg[i];
        let b = &seg[i + 1];
        if a.illumination == b.illumination {
            continue;
        }
        let ((li, lit), (di, dark)) = if a.illumination == BurstIllumination::Lit {
            ((i, a), (i + 1, b))
        } else {
            ((i + 1, b), (i, a))
        };
        let lit_lin = seg_pixels
            .and_then(|ps| ps.get(li))
            .and_then(|px| frame_mean_linear(px, lut))
            .or_else(|| {
                lit.mean_luma
                    .is_finite()
                    .then(|| linearize_luma_code(lit.mean_luma, lut))
            });
        let dark_lin = seg_pixels
            .and_then(|ps| ps.get(di))
            .and_then(|px| frame_mean_linear(px, lut))
            .or_else(|| {
                dark.mean_luma
                    .is_finite()
                    .then(|| linearize_luma_code(dark.mean_luma, lut))
            });
        let (Some(lit_lin), Some(dark_lin)) = (lit_lin, dark_lin) else {
            continue;
        };
        deltas_unc.push(lit_lin - dark_lin);
        if let (Some(el), Some(ed)) = (
            capture_stats_exposure(lit.capture_stats),
            capture_stats_exposure(dark.capture_stats),
        ) {
            let er = *e_ref.get_or_insert(el);
            let norm_l = el / er;
            let norm_d = ed / er;
            deltas_cs.push(lit_lin / norm_l - dark_lin / norm_d);
        }
    }

    let cv_of = |vals: &[f64]| -> Option<f64> {
        if vals.len() < 2 {
            return None;
        }
        let (mean, std) = mean_and_std_f64(vals)?;
        if mean.abs() <= 1e-6 {
            return None;
        }
        Some(std / mean.abs())
    };
    (cv_of(&deltas_cs), cv_of(&deltas_unc))
}

fn outer_border_mean_linear(
    pixels: &[u8],
    w: u32,
    h: u32,
    face_bbox: Option<[f32; 4]>,
    lut: Option<&InverseCrfLut>,
) -> Option<f64> {
    let wu = usize::try_from(w).ok()?;
    let hu = usize::try_from(h).ok()?;
    if wu == 0 || hu == 0 || pixels.len() != wu.checked_mul(hu)? {
        return None;
    }
    let mut sum = 0.0_f64;
    let mut count = 0u64;
    let ped = lut.map_or(0.0_f64, |l| f64::from(l.black_pedestal()));
    let (fx0, fy0, fx1, fy1) = match face_bbox {
        Some(b) if b.iter().all(|v| v.is_finite()) => (b[0], b[1], b[2], b[3]),
        _ => (
            (wu as f32) * 0.25,
            (hu as f32) * 0.25,
            (wu as f32) * 0.75,
            (hu as f32) * 0.75,
        ),
    };
    for y in 0..hu {
        let yf = y as f32 + 0.5;
        let row = y * wu;
        for x in 0..wu {
            let xf = x as f32 + 0.5;
            if xf >= fx0 && xf <= fx1 && yf >= fy0 && yf <= fy1 {
                continue;
            }
            let val = match lut {
                Some(l) => (f64::from(l.lookup(pixels[row + x])) - ped).max(0.0),
                None => f64::from(pixels[row + x]),
            };
            sum += val;
            count += 1;
        }
    }
    (count > 0).then_some(sum / (count as f64))
}

fn compute_border_only_active_residual(
    frames: &[BurstFrameManifest],
    pixels: &[Vec<u8>],
    w: u32,
    h: u32,
    face_bbox: Option<[f32; 4]>,
    lut: Option<&InverseCrfLut>,
) -> Option<f64> {
    if frames.len() != pixels.len() || frames.len() < 4 {
        return None;
    }
    let segments = split_contiguous_segments(frames);
    let best_seg = segments.into_iter().max_by_key(Range::len)?;
    let seg_f = &frames[best_seg.clone()];
    let seg_p = &pixels[best_seg];

    let min_border = if lut.is_some() { 1e-4 } else { 1.0 };
    let mut ref_lit_border: Option<f64> = None;
    let mut ref_dark_border: Option<f64> = None;
    let mut deltas = Vec::new();
    for i in 1..seg_f.len() {
        if seg_f[i - 1].illumination == seg_f[i].illumination {
            continue;
        }
        let (li, di) = if seg_f[i - 1].illumination == BurstIllumination::Lit {
            (i - 1, i)
        } else {
            (i, i - 1)
        };
        let bl = outer_border_mean_linear(&seg_p[li], w, h, face_bbox, lut)?;
        let bd = outer_border_mean_linear(&seg_p[di], w, h, face_bbox, lut)?;
        if bl <= min_border || bd <= min_border {
            continue;
        }
        let rl = *ref_lit_border.get_or_insert(bl);
        let rd = *ref_dark_border.get_or_insert(bd);
        let lit_lin = frame_mean_linear(&seg_p[li], lut)
            .unwrap_or_else(|| linearize_luma_code(seg_f[li].mean_luma, lut));
        let dark_lin = frame_mean_linear(&seg_p[di], lut)
            .unwrap_or_else(|| linearize_luma_code(seg_f[di].mean_luma, lut));
        let lit_norm = lit_lin / (bl / rl);
        let dark_norm = dark_lin / (bd / rd);
        deltas.push(lit_norm - dark_norm);
    }
    if deltas.len() < 2 {
        return None;
    }
    let (mean, std) = mean_and_std_f64(&deltas)?;
    (mean.abs() > 1e-6).then_some(std / mean.abs())
}

/// Verify lag-0 dominance against all evaluated nonzero lag offsets (`-2, -1, +1, +2`).
///
/// Checking `-2` and `+2` in addition to `+-1` catches 2-frame metadata
/// displacements under phase-alternating AE, where `+-1` compares opposite
/// phases (weak correlation) while `+-2` compares the same phase.
fn lag0_dominates_offsets(r_lit: [Option<f64>; 5]) -> bool {
    let (Some(rm1), Some(r0), Some(rp1)) = (r_lit[1], r_lit[2], r_lit[3]) else {
        return false;
    };
    r0 > 0.90
        && r0 > rm1 + 0.15
        && r0 > rp1 + 0.15
        && r_lit[0].is_none_or(|rm2| r0 > rm2 + 0.15)
        && r_lit[4].is_none_or(|rp2| r0 > rp2 + 0.15)
}

/// Evaluate raw-index `CaptureStats` lag cross-correlation (`HW-2`) with optional
/// per-frame pixel buffers and inverse-CRF linearization for active-signal residuals.
fn evaluate_capture_stats_lag_with_pixels(
    frames: &[BurstFrameManifest],
    burst_pixels: Option<&[Vec<u8>]>,
    lut: Option<&InverseCrfLut>,
) -> CaptureStatsLagSummary {
    let segments = split_contiguous_segments(frames);
    let segment_count = segments.len();
    let longest_segment_len = segments.iter().map(Range::len).max().unwrap_or(0);

    let empty = CaptureStatsLagSummary {
        diagnostic: LagDiagnostic::InsufficientContiguousFrames,
        r_lit: [None; 5],
        r_dark: [None; 5],
        n_pairs_lit: [0; 5],
        n_pairs_dark: [0; 5],
        segment_count,
        longest_segment_len,
        phase_alternating_ae: false,
        lag0_dominates: false,
        active_residual_capture_stats: None,
        active_residual_uncompensated: None,
        active_residual_border_only: None,
        hw2_lag_passed: false,
    };

    let Some(best_range) = segments.iter().cloned().max_by_key(|r| {
        let seg = &frames[r.clone()];
        let lit_with_stats = seg
            .iter()
            .filter(|f| {
                f.illumination == BurstIllumination::Lit
                    && capture_stats_exposure(f.capture_stats).is_some()
            })
            .count();
        (lit_with_stats, seg.len())
    }) else {
        return empty;
    };

    let seg_pixels = burst_pixels.and_then(|ps| ps.get(best_range.clone()));
    let seg = &frames[best_range];
    let lit_frames: Vec<&BurstFrameManifest> = seg
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Lit)
        .collect();
    let dark_frames: Vec<&BurstFrameManifest> = seg
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Dark)
        .collect();

    let lit_e: Vec<f64> = lit_frames
        .iter()
        .filter_map(|f| capture_stats_exposure(f.capture_stats))
        .collect();
    let dark_e: Vec<f64> = dark_frames
        .iter()
        .filter_map(|f| capture_stats_exposure(f.capture_stats))
        .collect();
    let phase_alternating_ae = match (median_f64(&lit_e), median_f64(&dark_e)) {
        (Some(ml), Some(md)) => (ml - md).abs() / ml.max(md).max(1e-9) > 0.05,
        _ => false,
    };

    let (active_residual_capture_stats, active_residual_uncompensated) =
        compute_scalar_active_residuals(seg, seg_pixels, lut);

    if lit_frames.len() < 6 {
        return CaptureStatsLagSummary {
            phase_alternating_ae,
            active_residual_capture_stats,
            active_residual_uncompensated,
            ..empty
        };
    }

    let lit_bright: Vec<&BurstFrameManifest> = lit_frames
        .iter()
        .copied()
        .filter(|f| f.mean_luma.is_finite() && f.mean_luma >= 5.0)
        .collect();
    if lit_bright.len() < 6 {
        return CaptureStatsLagSummary {
            diagnostic: LagDiagnostic::DarkFloorBelowThreshold,
            phase_alternating_ae,
            active_residual_capture_stats,
            active_residual_uncompensated,
            ..empty
        };
    }

    let lit_bright_pairs: Vec<(f64, f64)> = lit_bright
        .iter()
        .filter_map(|f| Some((f.mean_luma, capture_stats_exposure(f.capture_stats)?)))
        .collect();
    if lit_bright_pairs.len() < 6 {
        return CaptureStatsLagSummary {
            diagnostic: LagDiagnostic::InsufficientContiguousFrames,
            phase_alternating_ae,
            active_residual_capture_stats,
            active_residual_uncompensated,
            ..empty
        };
    }

    let mut min_e = f64::INFINITY;
    let mut max_e = 0.0_f64;
    let mut ln_e = Vec::with_capacity(lit_bright_pairs.len());
    let mut ln_luma = Vec::with_capacity(lit_bright_pairs.len());
    for &(luma, ev) in &lit_bright_pairs {
        min_e = min_e.min(ev);
        max_e = max_e.max(ev);
        ln_e.push(ev.ln());
        ln_luma.push(luma.ln());
    }
    let ratio_e = max_e / min_e.max(1e-12);
    let std_ln_e = mean_and_std_f64(&ln_e).map_or(0.0, |(_, s)| s);
    let std_ln_luma = mean_and_std_f64(&ln_luma).map_or(0.0, |(_, s)| s);

    if ratio_e <= 1.0001 || std_ln_e <= 1e-4 {
        return CaptureStatsLagSummary {
            diagnostic: LagDiagnostic::ConstantExposure,
            phase_alternating_ae,
            active_residual_capture_stats,
            active_residual_uncompensated,
            ..empty
        };
    }
    if ratio_e < 1.5 || std_ln_luma <= 1e-4 {
        return CaptureStatsLagSummary {
            diagnostic: LagDiagnostic::ExposureStepAbsent,
            phase_alternating_ae,
            active_residual_capture_stats,
            active_residual_uncompensated,
            ..empty
        };
    }

    let (r_lit, n_pairs_lit) = compute_phase_lag_correlations(seg, BurstIllumination::Lit);
    let (r_dark, n_pairs_dark) = compute_phase_lag_correlations(seg, BurstIllumination::Dark);

    let lag0_dominates = lag0_dominates_offsets(r_lit);
    let residual_ok = match (active_residual_capture_stats, active_residual_uncompensated) {
        (Some(cs), Some(unc)) => cs < 0.05 && cs < unc,
        (Some(cs), None) => cs < 0.05,
        (None, _) => false,
    };

    CaptureStatsLagSummary {
        diagnostic: LagDiagnostic::Valid,
        r_lit,
        r_dark,
        n_pairs_lit,
        n_pairs_dark,
        segment_count,
        longest_segment_len,
        phase_alternating_ae,
        lag0_dominates,
        active_residual_capture_stats,
        active_residual_uncompensated,
        active_residual_border_only: None,
        hw2_lag_passed: lag0_dominates && residual_ok,
    }
}

#[cfg(test)]
fn evaluate_capture_stats_lag_with_lut(
    frames: &[BurstFrameManifest],
    lut: Option<&InverseCrfLut>,
) -> CaptureStatsLagSummary {
    evaluate_capture_stats_lag_with_pixels(frames, None, lut)
}

#[cfg(test)]
fn evaluate_capture_stats_lag(frames: &[BurstFrameManifest]) -> CaptureStatsLagSummary {
    evaluate_capture_stats_lag_with_pixels(frames, None, None)
}

// ---------------------------------------------------------------------------
// HW-5: Stereo Front-End Selection & Mode-Aware Photometry Policy
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
struct FrontendStats {
    valid_match_rate: f64,
    median_match_count: f64,
    flat_vinyl_abs_s_relief_median: f64,
    genuine_vs_vinyl_auc: f64,
    bias_gap_sigma: f64,
    p95_total_cpu_ms: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StereoFrontendChoice {
    RgbMasterNgfEpipolar,
    DualFaceMesh,
    SubThresholdBaseline,
}

impl StereoFrontendChoice {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RgbMasterNgfEpipolar => "RgbMasterNgfEpipolar",
            Self::DualFaceMesh => "DualFaceMesh",
            Self::SubThresholdBaseline => "SubThresholdBaseline",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrimaryPhotometrySampling {
    IrNativeMesh,
    ConcurrentMultiSource,
}

fn select_stereo_frontend(ngf: &FrontendStats, dual: &FrontendStats) -> StereoFrontendChoice {
    let ngf_finite = ngf.valid_match_rate.is_finite()
        && ngf.median_match_count.is_finite()
        && ngf.flat_vinyl_abs_s_relief_median.is_finite()
        && ngf.genuine_vs_vinyl_auc.is_finite()
        && ngf.p95_total_cpu_ms.is_finite();
    if ngf_finite
        && ngf.valid_match_rate >= 0.95
        && ngf.median_match_count >= 60.0
        && ngf.flat_vinyl_abs_s_relief_median < 2.5
        && ngf.genuine_vs_vinyl_auc >= 0.98
        && ngf.p95_total_cpu_ms <= 5.0
    {
        return StereoFrontendChoice::RgbMasterNgfEpipolar;
    }

    let dual_finite = dual.genuine_vs_vinyl_auc.is_finite()
        && dual.bias_gap_sigma.is_finite()
        && dual.p95_total_cpu_ms.is_finite();
    if dual_finite
        && dual.genuine_vs_vinyl_auc >= 0.98
        && dual.bias_gap_sigma >= 3.0
        && dual.p95_total_cpu_ms <= 10.0
    {
        return StereoFrontendChoice::DualFaceMesh;
    }

    StereoFrontendChoice::SubThresholdBaseline
}

const fn primary_photometry_sampling_for_mode(mode: CaptureMode) -> PrimaryPhotometrySampling {
    match mode {
        CaptureMode::Sequential => PrimaryPhotometrySampling::IrNativeMesh,
        CaptureMode::Concurrent => PrimaryPhotometrySampling::ConcurrentMultiSource,
    }
}

fn select_primary_stereo<'a>(
    choice: StereoFrontendChoice,
    ngf: Option<&'a StereoReliefMetrics>,
    dual: Option<&'a StereoReliefMetrics>,
) -> Option<&'a StereoReliefMetrics> {
    match choice {
        StereoFrontendChoice::RgbMasterNgfEpipolar => ngf,
        StereoFrontendChoice::DualFaceMesh => dual,
        StereoFrontendChoice::SubThresholdBaseline => None,
    }
}

fn select_primary_photometry<'a>(
    mode: CaptureMode,
    choice: StereoFrontendChoice,
    phot_ngf: Option<&'a MeshPhotometryMetrics>,
    phot_ir_native: Option<&'a MeshPhotometryMetrics>,
) -> Option<&'a MeshPhotometryMetrics> {
    if mode == CaptureMode::Concurrent && choice == StereoFrontendChoice::RgbMasterNgfEpipolar {
        phot_ngf
    } else {
        phot_ir_native
    }
}

fn select_primary_bulk(
    choice: StereoFrontendChoice,
    bulk: Option<&BulkScaleEvaluation>,
) -> Option<&BulkScaleEvaluation> {
    match choice {
        StereoFrontendChoice::RgbMasterNgfEpipolar | StereoFrontendChoice::DualFaceMesh => bulk,
        StereoFrontendChoice::SubThresholdBaseline => None,
    }
}

fn select_stereo_auc(
    choice: StereoFrontendChoice,
    ngf_auc: Option<f64>,
    dual_auc: Option<f64>,
) -> Option<f64> {
    match choice {
        StereoFrontendChoice::RgbMasterNgfEpipolar => ngf_auc,
        StereoFrontendChoice::DualFaceMesh => dual_auc,
        StereoFrontendChoice::SubThresholdBaseline => None,
    }
}

// ---------------------------------------------------------------------------
// HW-6: Contiguous Alternating Window Slicer
// ---------------------------------------------------------------------------

fn slice_contiguous_alternating_window(
    frames: &[BurstFrameManifest],
    target_len: usize,
) -> Option<Range<usize>> {
    if target_len < 2 || frames.len() < target_len {
        return None;
    }
    let nominal_us = infer_nominal_period_us(frames);
    let max_dt = 1.5 * nominal_us;
    let mut first_valid: Option<Range<usize>> = None;

    for start in 0..=(frames.len() - target_len) {
        let win = &frames[start..(start + target_len)];
        if win[0].discontinuity || win[0].clock != "Monotonic" || win[0].timestamp_us == 0 {
            continue;
        }
        let epoch0 = win[0].stream_epoch;
        let src0 = win[0].source.as_str();
        let mut ok = true;
        for i in 1..win.len() {
            let prev = &win[i - 1];
            let cur = &win[i];
            if cur.discontinuity
                || cur.clock != "Monotonic"
                || cur.timestamp_us == 0
                || cur.stream_epoch != epoch0
                || cur.source.as_str() != src0
                || cur.illumination == prev.illumination
                || cur.timestamp_us <= prev.timestamp_us
                || ((cur.timestamp_us - prev.timestamp_us) as f64) > max_dt
            {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let range = start..(start + target_len);
        if win.iter().any(|f| f.is_gate_frame) {
            return Some(range);
        }
        if first_valid.is_none() {
            first_valid = Some(range);
        }
    }

    first_valid
}

// ---------------------------------------------------------------------------
// HW-7: Option C3 9-Tap Diagnostic & 100%-Clipped Zero-Variance Guard
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
struct TotalPlateauDiagnostic {
    tight_total_flat_frac: f32,
    avg_face_luma: f64,
    tight_samples: u32,
    total_plateau_fail_closed: bool,
}

#[inline]
fn raw_sample_at(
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

struct TightFaceRawGeometry {
    w_usize: usize,
    h_usize: usize,
    fb_x0: f32,
    fb_y0: f32,
    fb_x1: f32,
    fb_y1: f32,
    ex0: f32,
    ey0: f32,
    ex1: f32,
    ey1: f32,
    cx: f32,
    cy: f32,
    inv_a: f32,
    inv_b: f32,
    tight_x0: usize,
    tight_y0: usize,
    tight_x1: usize,
    tight_y1: usize,
}

impl TightFaceRawGeometry {
    fn prepare(
        snapshot: &RawIrFrameSnapshot,
        face_bbox: &[f32; 4],
        landmarks: &[[f32; 2]; 5],
        rotation: SensorRotation,
    ) -> Option<Self> {
        if snapshot.pixel == RawIrPixelFormat::MjpgLuma || snapshot.width < 5 || snapshot.height < 5
        {
            return None;
        }
        let min_bytes = min_raw_plane_bytes(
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
        let [raw_x0, raw_y0, raw_x1, raw_y1] = *face_bbox;
        if raw_x0 >= raw_x1 || raw_y0 >= raw_y1 {
            return None;
        }
        let fb_x0 = raw_x0.clamp(0.0, w as f32);
        let fb_y0 = raw_y0.clamp(0.0, h as f32);
        let fb_x1 = raw_x1.clamp(0.0, w as f32);
        let fb_y1 = raw_y1.clamp(0.0, h as f32);
        let bw = fb_x1 - fb_x0;
        let bh = fb_y1 - fb_y0;
        if bw <= 0.0 || bh <= 0.0 {
            return None;
        }

        let eye_w = 0.35 * iod;
        let ex0 = lx.min(rx) - 1.5 * eye_w;
        let ey0 = ly.min(ry) - 0.75 * eye_w;
        let ex1 = lx.max(rx) + 1.5 * eye_w;
        let ey1 = ly.max(ry) + 0.75 * eye_w;

        let cx = 0.5 * (fb_x0 + fb_x1);
        let cy = 0.5 * (fb_y0 + fb_y1);
        let inv_a = 2.0 / bw;
        let inv_b = 2.0 / bh;

        let max_x = isize::try_from(w_usize - 2).ok()?;
        let max_y = isize::try_from(h_usize - 2).ok()?;
        let tight_x0 = (fb_x0.floor() as isize).clamp(2, max_x) as usize;
        let tight_y0 = (fb_y0.floor() as isize).clamp(2, max_y) as usize;
        let tight_x1 = (fb_x1.ceil() as isize).clamp(2, max_x) as usize;
        let tight_y1 = (fb_y1.ceil() as isize).clamp(2, max_y) as usize;
        if tight_x0 >= tight_x1 || tight_y0 >= tight_y1 {
            return None;
        }

        Some(Self {
            w_usize,
            h_usize,
            fb_x0,
            fb_y0,
            fb_x1,
            fb_y1,
            ex0,
            ey0,
            ex1,
            ey1,
            cx,
            cy,
            inv_a,
            inv_b,
            tight_x0,
            tight_y0,
            tight_x1,
            tight_y1,
        })
    }

    #[inline]
    fn in_eye_box(&self, x: f32, y: f32) -> bool {
        x >= self.ex0 && x <= self.ex1 && y >= self.ey0 && y <= self.ey1
    }

    #[inline]
    fn in_tight_face(&self, x: f32, y: f32) -> bool {
        if x < self.fb_x0 || x >= self.fb_x1 || y < self.fb_y0 || y >= self.fb_y1 {
            return false;
        }
        if y <= self.cy {
            return true;
        }
        let dx = (x - self.cx) * self.inv_a;
        let dy = (y - self.cy) * self.inv_b;
        dx * dx + dy * dy <= 1.0
    }

    #[inline]
    fn sample(
        &self,
        snapshot: &RawIrFrameSnapshot,
        rotation: SensorRotation,
        x: usize,
        y: usize,
    ) -> u16 {
        let (sx, sy) = match rotation {
            SensorRotation::Deg0 => (x, y),
            SensorRotation::Deg90 => (self.h_usize - 1 - y, x),
            SensorRotation::Deg180 => (self.w_usize - 1 - x, self.h_usize - 1 - y),
            SensorRotation::Deg270 => (y, self.w_usize - 1 - x),
        };
        raw_sample_at(
            &snapshot.payload,
            snapshot.pixel,
            snapshot.stride_bytes,
            sx,
            sy,
        )
    }
}

/// Evaluate Option C3 9-tap (`r = 1` + `r = 2`) bright-only cardinal cross
/// fraction inside the eye-masked tight face (`--alt-9tap`).
fn evaluate_alt_9tap_bright_frac(
    snapshot: &RawIrFrameSnapshot,
    face_bbox: &[f32; 4],
    landmarks: &[[f32; 2]; 5],
    rotation: SensorRotation,
) -> Option<f32> {
    let geom = TightFaceRawGeometry::prepare(snapshot, face_bbox, landmarks, rotation)?;
    let mut sum_luma = 0u64;
    let mut tight_samples = 0u64;
    for y in geom.tight_y0..geom.tight_y1 {
        let yf = y as f32 + 0.5;
        for x in geom.tight_x0..geom.tight_x1 {
            let xf = x as f32 + 0.5;
            if geom.in_eye_box(xf, yf) || !geom.in_tight_face(xf, yf) {
                continue;
            }
            sum_luma += u64::from(geom.sample(snapshot, rotation, x, y));
            tight_samples += 1;
        }
    }
    if tight_samples == 0 {
        return None;
    }
    let avg_face_luma = (sum_luma as f64) / (tight_samples as f64);

    let mut tight_9tap_bright = 0u64;
    for y in geom.tight_y0..geom.tight_y1 {
        let yf = y as f32 + 0.5;
        for x in geom.tight_x0..geom.tight_x1 {
            let xf = x as f32 + 0.5;
            if geom.in_eye_box(xf, yf) || !geom.in_tight_face(xf, yf) {
                continue;
            }
            let p = geom.sample(snapshot, rotation, x, y);
            if f64::from(p) > avg_face_luma
                && p == geom.sample(snapshot, rotation, x - 1, y)
                && p == geom.sample(snapshot, rotation, x + 1, y)
                && p == geom.sample(snapshot, rotation, x, y - 1)
                && p == geom.sample(snapshot, rotation, x, y + 1)
                && p == geom.sample(snapshot, rotation, x - 2, y)
                && p == geom.sample(snapshot, rotation, x + 2, y)
                && p == geom.sample(snapshot, rotation, x, y - 2)
                && p == geom.sample(snapshot, rotation, x, y + 2)
            {
                tight_9tap_bright += 1;
            }
        }
    }
    Some((tight_9tap_bright as f64 / tight_samples as f64) as f32)
}

/// Evaluate the zero-variance / total-plateau fail-closed diagnostic catching
/// 100%-rail eye-masked tight faces where strict `pf > avg_face_luma` gives `0.0`.
fn evaluate_total_plateau_guard(
    snapshot: &RawIrFrameSnapshot,
    face_bbox: &[f32; 4],
    landmarks: &[[f32; 2]; 5],
    rotation: SensorRotation,
) -> Option<TotalPlateauDiagnostic> {
    let geom = TightFaceRawGeometry::prepare(snapshot, face_bbox, landmarks, rotation)?;
    let mut sum_luma = 0u64;
    let mut tight_samples = 0u64;
    let mut tight_total_flat = 0u64;

    for y in geom.tight_y0..geom.tight_y1 {
        let yf = y as f32 + 0.5;
        for x in geom.tight_x0..geom.tight_x1 {
            let xf = x as f32 + 0.5;
            if geom.in_eye_box(xf, yf) || !geom.in_tight_face(xf, yf) {
                continue;
            }
            let p = geom.sample(snapshot, rotation, x, y);
            sum_luma += u64::from(p);
            tight_samples += 1;
            if p == geom.sample(snapshot, rotation, x - 2, y)
                && p == geom.sample(snapshot, rotation, x + 2, y)
                && p == geom.sample(snapshot, rotation, x, y - 2)
                && p == geom.sample(snapshot, rotation, x, y + 2)
            {
                tight_total_flat += 1;
            }
        }
    }
    if tight_samples == 0 {
        return None;
    }
    let avg_face_luma = (sum_luma as f64) / (tight_samples as f64);
    let tight_total_flat_frac = (tight_total_flat as f64 / tight_samples as f64) as f32;
    let total_plateau_fail_closed =
        tight_total_flat_frac >= TOTAL_PLATEAU_FRAC_FLOOR && avg_face_luma > TOTAL_PLATEAU_MIN_LUMA;

    Some(TotalPlateauDiagnostic {
        tight_total_flat_frac,
        avg_face_luma,
        tight_samples: u32::try_from(tight_samples).unwrap_or(u32::MAX),
        total_plateau_fail_closed,
    })
}

// ---------------------------------------------------------------------------
// Offline Vision Pipeline & Campaign Evaluator
// ---------------------------------------------------------------------------

struct ReplayModels {
    detector: Detector,
    mesh: FaceMesh,
    pad_ir: Option<PadIr>,
    pad_vit: Option<PadVit>,
}

impl ReplayModels {
    fn load(
        models_dir: &Path,
        pad_ir_path: Option<&Path>,
        pad_vit_path: Option<&Path>,
    ) -> Result<Self, String> {
        let det_path = models_dir.join("face_detection_yunet_2023mar.onnx");
        let det_str = det_path
            .to_str()
            .ok_or_else(|| "YuNet model path is not valid UTF-8".to_string())?;
        let detector = Detector::load_from_file(det_str)
            .map_err(|e| format!("failed to load YuNet detector: {e}"))?;

        let tflite_mesh = models_dir.join("face_landmarks_detector.tflite");
        let onnx_mesh = models_dir.join("face_landmark.onnx");
        let mesh_path = if tflite_mesh.is_file() {
            tflite_mesh
        } else {
            onnx_mesh
        };
        let mesh_str = mesh_path
            .to_str()
            .ok_or_else(|| "FaceMesh model path is not valid UTF-8".to_string())?;
        let mesh = FaceMesh::load_from_file(mesh_str)
            .map_err(|e| format!("failed to load FaceMesh: {e}"))?;

        let pad_ir = match pad_ir_path {
            Some(p) => {
                let s = p
                    .to_str()
                    .ok_or_else(|| "--pad-ir path is not valid UTF-8".to_string())?;
                Some(PadIr::load_from_file(s).map_err(|e| format!("failed to load PadIr: {e}"))?)
            }
            None => None,
        };
        let pad_vit = match pad_vit_path {
            Some(p) => {
                let s = p
                    .to_str()
                    .ok_or_else(|| "--pad-vit path is not valid UTF-8".to_string())?;
                Some(PadVit::load_from_file(s).map_err(|e| format!("failed to load PadVit: {e}"))?)
            }
            None => None,
        };

        Ok(Self {
            detector,
            mesh,
            pad_ir,
            pad_vit,
        })
    }
}

fn grey_to_rgb3(grey: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(grey.len().saturating_mul(3));
    for &p in grey {
        out.push(p);
        out.push(p);
        out.push(p);
    }
    out
}

fn linearize_rgb_luma(rgb: &RgbView<'_>, lut: &InverseCrfLut) -> Option<Vec<f32>> {
    let w = usize::try_from(rgb.width).ok()?;
    let h = usize::try_from(rgb.height).ok()?;
    let n = w.checked_mul(h)?;
    if rgb.data.len() != n.checked_mul(3)? {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for px in rgb.data.chunks_exact(3) {
        let r = lut.lookup(px[0]);
        let g = lut.lookup(px[1]);
        let b = lut.lookup(px[2]);
        out.push(0.2126 * r + 0.7152 * g + 0.0722 * b);
    }
    Some(out)
}

fn eye_union_box_from_5pt(lm: &[(f32, f32); 5]) -> Option<[f32; 4]> {
    let (lx, ly) = lm[0];
    let (rx, ry) = lm[1];
    if !(lx.is_finite() && ly.is_finite() && rx.is_finite() && ry.is_finite()) {
        return None;
    }
    let iod = (rx - lx).hypot(ry - ly);
    if !iod.is_finite() || iod < 8.0 {
        return None;
    }
    let eye_w = 0.35 * iod;
    let b = [
        lx.min(rx) - 1.5 * eye_w,
        ly.min(ry) - 0.75 * eye_w,
        lx.max(rx) + 1.5 * eye_w,
        ly.max(ry) + 0.75 * eye_w,
    ];
    b.iter().all(|v| v.is_finite()).then_some(b)
}

fn top_finite_detection(dets: Vec<Detection>) -> Option<Detection> {
    dets.into_iter()
        .filter(detection_is_finite)
        .max_by(|a, b| a.score.total_cmp(&b.score))
}

fn raw_pixel_format_str(pixel: RawIrPixelFormat) -> &'static str {
    match pixel {
        RawIrPixelFormat::Grey8 => "Grey8",
        RawIrPixelFormat::Grey16 => "Grey16",
        RawIrPixelFormat::Nv12Luma => "Nv12Luma",
        RawIrPixelFormat::YuyvLuma => "YuyvLuma",
        RawIrPixelFormat::MjpgLuma => "MjpgLuma",
    }
}

fn sensor_rotation_str(rot: SensorRotation) -> &'static str {
    match rot {
        SensorRotation::Deg0 => "Deg0",
        SensorRotation::Deg90 => "Deg90",
        SensorRotation::Deg180 => "Deg180",
        SensorRotation::Deg270 => "Deg270",
    }
}

fn lockin_kernel_str(k: LockInKernel) -> &'static str {
    match k {
        LockInKernel::SinglePair => "SinglePair",
        LockInKernel::DetrendedTriplet => "DetrendedTriplet",
        LockInKernel::DetrendedMultiCycle => "DetrendedMultiCycle",
    }
}

fn exposure_norm_str(s: ExposureNormSource) -> &'static str {
    match s {
        ExposureNormSource::CaptureStatsExposureAndIso => "CaptureStatsExposureAndIso",
        ExposureNormSource::CaptureStatsExposureOnly => "CaptureStatsExposureOnly",
        ExposureNormSource::SamePhaseBorderOnly => "SamePhaseBorderOnly",
        ExposureNormSource::Uncompensated => "Uncompensated",
    }
}

fn photometry_abstain_str(r: PhotometryAbstainReason) -> &'static str {
    match r {
        PhotometryAbstainReason::InvalidInput => "InvalidInput",
        PhotometryAbstainReason::MissingOrInvertedStrobe => "MissingOrInvertedStrobe",
        PhotometryAbstainReason::InvalidTimestamps => "InvalidTimestamps",
        PhotometryAbstainReason::ExposureTransient => "ExposureTransient",
        PhotometryAbstainReason::Grey16ZeroShiftClamp => "Grey16ZeroShiftClamp",
        PhotometryAbstainReason::ExcessSaturation => "ExcessSaturation",
        PhotometryAbstainReason::SunlightWashoutLowSnr => "SunlightWashoutLowSnr",
        PhotometryAbstainReason::InsufficientValidSupport => "InsufficientValidSupport",
    }
}

fn mesh_abstain_str(r: MeshPhotometryAbstainReason) -> &'static str {
    match r {
        MeshPhotometryAbstainReason::RadiometryAbstained(inner) => photometry_abstain_str(inner),
        MeshPhotometryAbstainReason::InvalidInput => "InvalidInput",
        MeshPhotometryAbstainReason::InvalidPose => "InvalidPose",
        MeshPhotometryAbstainReason::InsufficientValidSupport => "InsufficientValidSupport",
        MeshPhotometryAbstainReason::UnphysicalFlux => "UnphysicalFlux",
        MeshPhotometryAbstainReason::SolverFailed => "SolverFailed",
        MeshPhotometryAbstainReason::FlatActiveField => "FlatActiveField",
    }
}

fn stereo_abstain_str(r: StereoAbstainReason) -> &'static str {
    match r {
        StereoAbstainReason::InvalidInput => "InvalidInput",
        StereoAbstainReason::InsufficientMatches => "InsufficientMatches",
        StereoAbstainReason::HomographyFailed => "HomographyFailed",
        StereoAbstainReason::InvalidEpipole => "InvalidEpipole",
        StereoAbstainReason::DegenerateRelief => "DegenerateRelief",
        StereoAbstainReason::SubThresholdBaseline => "SubThresholdBaseline",
        StereoAbstainReason::HighEpipolarNoise => "HighEpipolarNoise",
        StereoAbstainReason::CalibrationFailed => "CalibrationFailed",
        StereoAbstainReason::PlanarDegeneracy => "PlanarDegeneracy",
    }
}

fn timestamp_source_tag(source: &str) -> u8 {
    match source {
        "EndOfFrame" => 1,
        "StartOfExposure" => 2,
        _ => 0,
    }
}

fn is_attack_stratum(s: Stratum) -> bool {
    matches!(
        s,
        Stratum::VinylFlat
            | Stratum::VinylTilt
            | Stratum::VinylCurved
            | Stratum::VinylCotton
            | Stratum::PrintMatte
            | Stratum::PhoneOled
            | Stratum::PhoneLcd
            | Stratum::Cutout
    )
}

fn is_vinyl_stratum(s: Stratum) -> bool {
    matches!(
        s,
        Stratum::VinylFlat | Stratum::VinylTilt | Stratum::VinylCurved
    )
}

fn is_bonafide_eval_stratum(s: Stratum) -> bool {
    matches!(
        s,
        Stratum::BonafideFrontal
            | Stratum::BonafidePose
            | Stratum::BonafideDist
            | Stratum::BonafideGlasses
            | Stratum::BonafideDark
            | Stratum::BonafideWindow
    )
}

fn is_indoor_bonafide_stratum(s: Stratum) -> bool {
    matches!(
        s,
        Stratum::BonafideFrontal
            | Stratum::BonafidePose
            | Stratum::BonafideDist
            | Stratum::BonafideGlasses
            | Stratum::BonafideDark
    )
}

fn build_demod_inputs<'a>(
    frames: &'a [BurstFrameManifest],
    pixels: &'a [Vec<u8>],
    range: Range<usize>,
    gate_index: Option<usize>,
    gate_plateau_mask: Option<&'a [u8]>,
) -> Vec<BurstFrameInput<'a>> {
    range
        .map(|idx| {
            let bf = &frames[idx];
            let ts_ok = bf.clock == "Monotonic" && !bf.discontinuity && bf.timestamp_us > 0;
            let is_gate = bf.is_gate_frame || gate_index == Some(idx);
            BurstFrameInput {
                pixels: pixels[idx].as_slice(),
                illumination: bf.illumination,
                capture_stats: bf.capture_stats.map(|cs| BurstCaptureStats {
                    exposure_time_100ns: cs.exposure_time_100ns,
                    iso_speed: cs.iso_speed,
                }),
                timestamp_us: if ts_ok { bf.timestamp_us } else { 0 },
                stream_epoch: bf.stream_epoch,
                discontinuity: !ts_ok,
                timestamp_source_id: timestamp_source_tag(&bf.source),
                plateau_mask: if is_gate { gate_plateau_mask } else { None },
                is_gate_frame: is_gate,
                centroids: None,
            }
        })
        .collect()
}

fn run_demod_for_bundle(
    bundle: &LoadedTrialBundle,
    ir_bbox: [f32; 4],
    ir_lut: InverseCrfLut,
    effective_white_level: Option<u8>,
    flat_cross_tight_washout: bool,
    window_override: Option<Range<usize>>,
) -> Option<LinearLockInResult> {
    if bundle.manifest.burst_frames.is_empty()
        || bundle.manifest.burst_frames.len() != bundle.burst_pixels.len()
    {
        return None;
    }
    let ir = &bundle.manifest.ir;
    let gate_plateau_mask = if effective_white_level.is_none() {
        bundle.raw_gate.as_ref().and_then(|snap| {
            compute_oriented_bright_plateau_mask(
                snap,
                ir.sensor_rotation,
                ir.width,
                ir.height,
                &ir_bbox,
            )
        })
    } else {
        None
    };

    let range = match window_override {
        Some(r) => r,
        None => {
            let full = 0..bundle.manifest.burst_frames.len();
            let first_ts = bundle.manifest.burst_frames[0].timestamp_us;
            let last_ts =
                bundle.manifest.burst_frames[bundle.manifest.burst_frames.len() - 1].timestamp_us;
            if last_ts.saturating_sub(first_ts) < DEFAULT_MAX_BRACKET_SPAN_US {
                full
            } else {
                slice_contiguous_alternating_window(&bundle.manifest.burst_frames, 8)
                    .or_else(|| {
                        slice_contiguous_alternating_window(&bundle.manifest.burst_frames, 3)
                    })
                    .unwrap_or(full)
            }
        }
    };

    let span_us = bundle.manifest.burst_frames[range.end.saturating_sub(1)]
        .timestamp_us
        .saturating_sub(bundle.manifest.burst_frames[range.start].timestamp_us);
    let max_bracket_span_us = if range.len() > 3 && span_us >= DEFAULT_MAX_BRACKET_SPAN_US {
        span_us.saturating_add(1)
    } else {
        DEFAULT_MAX_BRACKET_SPAN_US
    };

    let inputs = build_demod_inputs(
        &bundle.manifest.burst_frames,
        &bundle.burst_pixels,
        range,
        ir.gate_index,
        gate_plateau_mask.as_deref(),
    );
    let ctx = StrobeDemodContext {
        width: ir.width,
        height: ir.height,
        face_bbox: ir_bbox,
        lut: ir_lut,
        white_level: effective_white_level,
        grey16_shift: ir.grey16_shift,
        flat_cross_tight_washout,
        metadata_inverted: ir.metadata_inverted,
        max_bracket_span_us,
    };
    Some(demodulate_strobe_burst(&inputs, &ctx))
}

struct TrialIntermediate {
    effective_white_level: Option<u8>,
    rgb_det: Option<Detection>,
    ir_det: Option<Detection>,
    rgb_mesh: Option<Vec<(f32, f32)>>,
    ir_mesh: Option<Vec<(f32, f32)>>,
    rgb_pose: Option<Pose3D>,
    ir_pose: Option<Pose3D>,
    ir_lin_gate: Vec<f32>,
    rgb_lin_luma: Vec<f32>,
    seed_rgb_to_ir: Option<Affine2>,
    rad: Option<LinearLockInResult>,
    flat_cross: Option<FlatCrossSaturation>,
    alt_9tap_bright_frac: Option<f32>,
    total_plateau: Option<TotalPlateauDiagnostic>,
    center_edge: Option<f32>,
    sat_frac_true: Option<f32>,
    sat_frac_sim_none: Option<f32>,
    pad_ir_p_fake: Option<f32>,
    pad_vit_p_spoof: Option<f32>,
    phot_ir_native: Option<MeshPhotometryMetrics>,
    cross_spec: Option<CrossSpectralMaterialMetrics>,
    dual_matches: Vec<StereoMatch>,
    ngf_matches: Vec<StereoMatch>,
    stereo_ngf: Option<StereoReliefMetrics>,
    stereo_dual: Option<StereoReliefMetrics>,
    phot_ngf: Option<MeshPhotometryMetrics>,
    phot_homog: Option<MeshPhotometryMetrics>,
    bulk_eval: Option<BulkScaleEvaluation>,
    latency_rad_eval_ms: Option<f64>,
    latency_rad_n3_ms: Option<f64>,
    latency_rad_n8_ms: Option<f64>,
    latency_phot_ms: Option<f64>,
    latency_phot_ngf_ms: Option<f64>,
    single_ir_mesh_ms: Option<f64>,
    single_dual_extract_ms: Option<f64>,
    single_ngf_extract_ms: Option<f64>,
    latency_stereo_ngf_ms: Option<f64>,
    latency_stereo_dual_ms: Option<f64>,
    latency_flat_cross_ms: Option<f64>,
    lk_converged: Option<bool>,
    lk_disp_px: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateStatus {
    Pass,
    Fail,
    NotRun,
}

impl GateStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotRun => "NOT_RUN",
        }
    }

    const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

#[derive(Clone, Debug)]
struct Hw1CampaignSummary {
    strobe_fit: Option<CrfFitSummary>,
    chart_fit: Option<CrfFitSummary>,
    manual_fit: Option<CrfFitSummary>,
    selected_model: InverseCrfModel,
    selected_range: CodeRange,
    selected_pedestal: f32,
    pass: bool,
}

#[derive(Clone, Debug)]
struct Hw2CampaignSummary {
    ae_sync_trials: usize,
    valid_lag_trials: usize,
    lag_aligned_trials: usize,
    lag_mismatched_trials: usize,
    passed_lag_trials: usize,
    lag_sync_verified: bool,
    median_r_lit_0: Option<f64>,
    median_r_lit_m1: Option<f64>,
    median_r_lit_p1: Option<f64>,
    median_res_capture_stats: Option<f64>,
    median_res_border_only: Option<f64>,
    median_res_uncompensated: Option<f64>,
    phase_alternating_count: usize,
    inverted_detected_count: usize,
    last_diagnostic: LagDiagnostic,
    pass: bool,
}

#[derive(Clone, Debug)]
struct StereoCalibSummary {
    coplanar: Option<CoplanarExtrinsicsFit>,
    fundamental: Option<FundamentalFit>,
    torr_gric: Option<TorrGricResult>,
    bulk_calib: Option<BulkScaleCalibration>,
    epipole: EpipoleDirection,
    gamma_init: f64,
    enroll_baseline_ngf: Option<f64>,
    enroll_baseline_dual: Option<f64>,
}

#[derive(Clone, Debug, Default)]
struct Hw6LatencySummary {
    rad_n3_p50: Option<f64>,
    rad_n3_p95: Option<f64>,
    rad_n8_p50: Option<f64>,
    rad_n8_p95: Option<f64>,
    phot_p50: Option<f64>,
    phot_p95: Option<f64>,
    stereo_ngf_p50: Option<f64>,
    stereo_ngf_p95: Option<f64>,
    stereo_dual_p50: Option<f64>,
    stereo_dual_p95: Option<f64>,
    flat_cross_p50: Option<f64>,
    flat_cross_p95: Option<f64>,
    total_ngf_p50: Option<f64>,
    total_ngf_p95: Option<f64>,
    total_dual_p50: Option<f64>,
    total_dual_p95: Option<f64>,
    lk_tested: usize,
    lk_converged: usize,
    lk_median_disp_px: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Hw7Confusion {
    flagged_and_gt10: usize,
    flagged_and_le10: usize,
    unflagged_and_gt10: usize,
    unflagged_and_le10: usize,
}

#[derive(Clone, Debug, Default)]
struct Hw7Summary {
    indoor_unclipped_total: usize,
    indoor_unclipped_fp: usize,
    glasses_total: usize,
    glasses_fp: usize,
    window_total: usize,
    window_face_fp: usize,
    window_ext_detected: usize,
    true_washout_total: usize,
    true_washout_recalled: usize,
    unknown_rail_total: usize,
    unknown_rail_washout_flagged: usize,
    unknown_rail_gt10_count: usize,
    unknown_rail_total_plateau_flagged: usize,
    unknown_rail_indoor_total: usize,
    unknown_rail_indoor_fp: usize,
    unknown_rail_glasses_total: usize,
    unknown_rail_glasses_fp: usize,
    unknown_rail_window_total: usize,
    unknown_rail_window_face_fp: usize,
    unknown_rail_window_ext_detected: usize,
    unknown_rail_washout_stratum_total: usize,
    unknown_rail_washout_stratum_recalled: usize,
    roi_settle_pairs: usize,
    roi_settle_incomplete_pairs: usize,
    roi_settle_monotonic_drops: usize,
    mild_specular_confusion: Hw7Confusion,
    overall_confusion: Hw7Confusion,
    total_plateau_flagged_count: usize,
    alt_9tap_max_unclipped: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Hw3AttackCounts {
    attacks_total: usize,
    attacks_accepted: usize,
    attacks_abstained: usize,
    vinyl_total: usize,
    vinyl_accepted: usize,
    vinyl_abstained: usize,
}

fn record_hw3_attack_verdict(counts: &mut Hw3AttackCounts, stratum: Stratum, phase2_verdict: &str) {
    if !is_attack_stratum(stratum) {
        return;
    }
    counts.attacks_total += 1;
    // Under Irlume's deny-only PAD model (ADR-0013), only an explicit "spoof"
    // blocks an attack; both "live" and "abstain" pass through uncaught.
    if phase2_verdict != "spoof" {
        counts.attacks_accepted += 1;
        if phase2_verdict == "abstain" {
            counts.attacks_abstained += 1;
        }
    }
    if is_vinyl_stratum(stratum) {
        counts.vinyl_total += 1;
        if phase2_verdict != "spoof" {
            counts.vinyl_accepted += 1;
            if phase2_verdict == "abstain" {
                counts.vinyl_abstained += 1;
            }
        }
    }
}

fn evaluate_hw3_pass(
    mode: CaptureMode,
    counts: Hw3AttackCounts,
    phot_auc: Option<f64>,
    stereo_auc: Option<f64>,
    tripod_stereo_auc: Option<f64>,
    cotton_shift: Option<f64>,
) -> bool {
    counts.attacks_total > 0
        && counts.attacks_accepted == 0
        && phot_auc.is_some_and(|a| a >= 0.98)
        && cotton_shift.is_none_or(|d| d < 0.05)
        && match mode {
            CaptureMode::Concurrent => stereo_auc.is_some_and(|a| a >= 0.98),
            CaptureMode::Sequential => tripod_stereo_auc.is_none_or(|a| a >= 0.98),
        }
}

fn combine_stage_latencies(
    rad_ms: Option<f64>,
    phot_ms: Option<f64>,
    stereo_ms: Option<f64>,
    flat_cross_ms: Option<f64>,
) -> Option<f64> {
    match (rad_ms, phot_ms, stereo_ms) {
        (Some(r), Some(p), Some(s)) if r.is_finite() && p.is_finite() && s.is_finite() => {
            let fc = flat_cross_ms.filter(|v| v.is_finite()).unwrap_or(0.0);
            Some(r + p + s + fc)
        }
        _ => None,
    }
}

fn evaluate_hw6_status(
    profile_latency: bool,
    mode: CaptureMode,
    hw5_selection: StereoFrontendChoice,
    latency: &Hw6LatencySummary,
) -> GateStatus {
    if !profile_latency {
        return GateStatus::NotRun;
    }
    let ngf_ok = latency.total_ngf_p50.is_some_and(|v| v <= 4.0)
        && latency.total_ngf_p95.is_some_and(|v| v <= 6.0);
    let dual_ok = latency.total_dual_p50.is_some_and(|v| v <= 10.0)
        && latency.total_dual_p95.is_some_and(|v| v <= 14.0);
    let cpu_ok = match (mode, hw5_selection) {
        (CaptureMode::Concurrent, StereoFrontendChoice::RgbMasterNgfEpipolar) => ngf_ok,
        (CaptureMode::Concurrent, StereoFrontendChoice::DualFaceMesh) => dual_ok,
        (CaptureMode::Concurrent, StereoFrontendChoice::SubThresholdBaseline) => false,
        // Sequential rigs do not run concurrent stereo selection; their primary
        // photometry uses IrNativeMesh (Dual-equivalent IR FaceMesh CPU budget).
        (CaptureMode::Sequential, _) => dual_ok,
    };
    let lk_ok = latency.lk_tested == 0 || latency.lk_converged == latency.lk_tested;
    if cpu_ok && lk_ok {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    }
}

fn evaluate_hw4_pass(
    bpcer_total: usize,
    bpcer_spoofs: usize,
    indoor_total: usize,
    indoor_abstains: usize,
    glasses_bpcer_delta: Option<f64>,
) -> bool {
    if bpcer_total == 0 {
        return false;
    }
    let bpcer = (bpcer_spoofs as f64) / (bpcer_total as f64);
    let indoor_abstain_rate = if indoor_total > 0 {
        (indoor_abstains as f64) / (indoor_total as f64)
    } else {
        1.0
    };
    bpcer <= 0.02 && indoor_abstain_rate <= 0.05 && glasses_bpcer_delta.is_none_or(|d| d <= 0.02)
}

fn evaluate_hw7_pass(hw7: &Hw7Summary) -> bool {
    let indoor_fp_ok = hw7.indoor_unclipped_total == 0
        || (hw7.indoor_unclipped_fp as f64) / (hw7.indoor_unclipped_total as f64) < 0.01;
    let glasses_fp_ok =
        hw7.glasses_total == 0 || (hw7.glasses_fp as f64) / (hw7.glasses_total as f64) < 0.01;
    let window_fp_ok =
        hw7.window_total == 0 || (hw7.window_face_fp as f64) / (hw7.window_total as f64) < 0.02;
    let washout_recall_ok = hw7.true_washout_total > 0
        && (hw7.true_washout_recalled as f64) / (hw7.true_washout_total as f64) >= 0.95;
    let roi_attempted = hw7.roi_settle_pairs + hw7.roi_settle_incomplete_pairs;
    let roi_monotonic_ok = roi_attempted == 0
        || (hw7.roi_settle_monotonic_drops as f64) / (roi_attempted as f64) >= 0.90;
    indoor_fp_ok && glasses_fp_ok && window_fp_ok && washout_recall_ok && roi_monotonic_ok
}

fn is_stereo_spoof(metrics: &StereoReliefMetrics) -> bool {
    metrics.abstain_reason.is_none()
        && metrics.s_relief.is_some_and(|sr| sr < 2.5)
        && metrics.delta_bic_pp.is_some_and(|bic| bic <= 0.0)
}

fn build_lk_valid_mask(
    trial: &LoadedTrialBundle,
    frame_idx: usize,
    det_bbox: [f32; 4],
    effective_white_level: Option<u8>,
) -> Vec<u8> {
    let pixels = &trial.burst_pixels[frame_idx];
    let ir = &trial.manifest.ir;
    if let Some(wl) = effective_white_level {
        let cap = wl.saturating_sub(2);
        return pixels.iter().map(|&p| u8::from(p < cap)).collect();
    }
    let is_gate =
        trial.manifest.burst_frames[frame_idx].is_gate_frame || ir.gate_index == Some(frame_idx);
    if is_gate {
        if let Some(snap) = trial.raw_gate.as_ref() {
            if let Some(mask) = compute_oriented_bright_plateau_mask(
                snap,
                ir.sensor_rotation,
                ir.width,
                ir.height,
                &det_bbox,
            ) {
                if mask.len() == pixels.len() {
                    return mask
                        .iter()
                        .zip(pixels.iter())
                        .map(|(&m, &p)| u8::from(m == 0 && p < 253))
                        .collect();
                }
            }
        }
    }
    pixels.iter().map(|&p| u8::from(p < 253)).collect()
}

#[cfg(test)]
fn probe_moving_lk_convergence(
    trial: &LoadedTrialBundle,
    det_bbox: [f32; 4],
    ir_lut: InverseCrfLut,
) -> Option<(bool, Option<f64>)> {
    probe_moving_lk_convergence_with_rail(trial, det_bbox, ir_lut, trial.manifest.ir.white_level)
}

fn probe_moving_lk_convergence_with_rail(
    trial: &LoadedTrialBundle,
    det_bbox: [f32; 4],
    ir_lut: InverseCrfLut,
    effective_white_level: Option<u8>,
) -> Option<(bool, Option<f64>)> {
    if trial.manifest.stratum != Stratum::Moving {
        return None;
    }
    if trial.manifest.burst_frames.len() != trial.burst_pixels.len() {
        return None;
    }
    let segments = split_contiguous_segments(&trial.manifest.burst_frames);
    let best_seg = segments
        .into_iter()
        .filter(|seg| {
            trial.manifest.burst_frames[seg.clone()]
                .iter()
                .filter(|f| f.illumination == BurstIllumination::Lit)
                .count()
                >= 2
        })
        .max_by_key(|seg| {
            let has_gate = trial.manifest.burst_frames[seg.clone()]
                .iter()
                .enumerate()
                .any(|(off, f)| {
                    f.is_gate_frame || trial.manifest.ir.gate_index == Some(seg.start + off)
                });
            (has_gate, seg.len())
        })?;

    let lit_indices: Vec<usize> = best_seg
        .filter(|&idx| trial.manifest.burst_frames[idx].illumination == BurstIllumination::Lit)
        .collect();
    if lit_indices.len() < 2 {
        return None;
    }
    let gate_pos = lit_indices.iter().position(|&idx| {
        trial.manifest.burst_frames[idx].is_gate_frame || trial.manifest.ir.gate_index == Some(idx)
    });
    let (i0, i1) = match gate_pos {
        Some(pos) if pos + 1 < lit_indices.len() => (lit_indices[pos], lit_indices[pos + 1]),
        Some(pos) if pos > 0 => (lit_indices[pos - 1], lit_indices[pos]),
        _ => (lit_indices[0], lit_indices[1]),
    };

    let ped = ir_lut.black_pedestal();
    let a_lin: Vec<f32> = trial.burst_pixels[i0]
        .iter()
        .map(|&p| (ir_lut.lookup(p) - ped).max(0.0))
        .collect();
    let exp_scale = match (
        capture_stats_exposure(trial.manifest.burst_frames[i0].capture_stats),
        capture_stats_exposure(trial.manifest.burst_frames[i1].capture_stats),
    ) {
        (Some(e0), Some(e1)) if e1 > 0.0 => (e0 / e1) as f32,
        _ => 1.0_f32,
    };
    let b_lin: Vec<f32> = trial.burst_pixels[i1]
        .iter()
        .map(|&p| ((ir_lut.lookup(p) - ped).max(0.0)) * exp_scale)
        .collect();
    let a_valid = build_lk_valid_mask(trial, i0, det_bbox, effective_white_level);
    let b_valid = build_lk_valid_mask(trial, i1, det_bbox, effective_white_level);

    let aff = align_burst_frame_same_phase(
        &a_lin,
        &a_valid,
        &b_lin,
        &b_valid,
        trial.manifest.ir.width,
        trial.manifest.ir.height,
        det_bbox,
    );
    let cx = 0.5 * (det_bbox[0] + det_bbox[2]);
    let cy = 0.5 * (det_bbox[1] + det_bbox[3]);
    match aff {
        Some(a) => {
            let (mx, my) = a.apply(cx, cy);
            Some((true, Some(f64::from((mx - cx).hypot(my - cy)))))
        }
        None => Some((false, None)),
    }
}

#[derive(Clone, Debug, PartialEq)]
struct TrialScalarRecord {
    stratum: Stratum,
    trial_index: u32,
    mode: CaptureMode,
    roi_phase: RoiPhase,
    chained_bursts: u32,
    ir_wire_pixel_format: RawIrPixelFormat,
    rgb_rotation: SensorRotation,
    ir_rotation: SensorRotation,
    ir_metadata_crop: String,
    white_level: Option<u8>,
    effective_white_level: Option<u8>,
    grey16_shift: Option<u32>,
    metadata_inverted: bool,
    ambient_observed: bool,
    camera_classified_frames: usize,
    camera_lit_frames: usize,
    burst_frame_count: usize,
    max_sub_burst_index: u32,
    crf_method: Option<CrfMethod>,
    crf_step_label: Option<String>,
    rgb_capture_duration_us: u64,
    rgb_ir_skew_ms: f64,
    lit_mean: f32,
    ambient_mean: f32,
    raw_snap_present: bool,
    raw_snap_byte_len: Option<usize>,
    face_detected_rgb: bool,
    face_detected_ir: bool,
    center_edge_ratio: Option<f32>,
    sat_frac_true: Option<f32>,
    sat_frac_sim_none: Option<f32>,
    tight_bright_frac: Option<f32>,
    tight_dark_frac: Option<f32>,
    extended_bright_frac: Option<f32>,
    tight_washout_flagged: Option<bool>,
    extended_backlight_flagged: Option<bool>,
    alt_9tap_bright_frac: Option<f32>,
    tight_total_flat_frac: Option<f32>,
    total_plateau_fail_closed: Option<bool>,
    rad_abstain: Option<String>,
    rad_kernel: Option<String>,
    rad_norm_source: Option<String>,
    rad_skin_sat_frac: Option<f32>,
    rad_strobe_cov_slope: Option<f32>,
    rad_emissive_anomaly: Option<bool>,
    phot_ir_native_delta_r2_quad: Option<f32>,
    phot_ir_native_huber: Option<f32>,
    phot_ir_native_nasal: Option<f32>,
    phot_ir_native_abstain: Option<String>,
    phot_ngf_delta_r2_quad: Option<f32>,
    phot_homog_delta_r2_quad: Option<f32>,
    led_offset_err_cm: Option<f64>,
    cross_spec_rho_iqr: Option<f32>,
    cross_spec_brow_contrast: Option<f32>,
    stereo_ngf_matches: usize,
    stereo_ngf_s_relief: Option<f64>,
    stereo_ngf_delta_bic_pp: Option<f64>,
    stereo_ngf_sigma_perp_px: Option<f64>,
    stereo_ngf_abstain: Option<String>,
    stereo_dual_matches: usize,
    stereo_dual_s_relief: Option<f64>,
    stereo_dual_delta_bic_pp: Option<f64>,
    stereo_dual_sigma_perp_px: Option<f64>,
    stereo_dual_abstain: Option<String>,
    bulk_kappa_ratio: Option<f64>,
    pad_ir_p_fake: Option<f32>,
    pad_vit_p_spoof: Option<f32>,
    phase2_verdict: &'static str,
    latency_total_ngf_ms: Option<f64>,
    latency_total_dual_ms: Option<f64>,
}

#[derive(Clone, Debug)]
struct CampaignReportData {
    campaign: CampaignManifest,
    n_subjects: u32,
    records: Vec<TrialScalarRecord>,
    hw1: Hw1CampaignSummary,
    hw2: Hw2CampaignSummary,
    hw3_pass: bool,
    hw4_pass: bool,
    hw5_pass: bool,
    hw6_status: GateStatus,
    hw7_pass: bool,
    hw3_attacks_accepted: usize,
    hw3_attacks_abstained: usize,
    hw3_attacks_total: usize,
    hw3_vinyl_accepted: usize,
    hw3_vinyl_abstained: usize,
    hw3_vinyl_total: usize,
    hw3_phot_auc: Option<f64>,
    hw3_stereo_auc: Option<f64>,
    hw3_tripod_stereo_auc: Option<f64>,
    hw3_cotton_shift: Option<f64>,
    hw3_phone_kappa_sep: Option<f64>,
    hw4_bpcer_spoofs: usize,
    hw4_bpcer_total: usize,
    hw4_indoor_abstains: usize,
    hw4_indoor_total: usize,
    hw4_led_err_p95_cm: Option<f64>,
    hw4_glasses_bpcer_delta: Option<f64>,
    hw5_ngf_stats: FrontendStats,
    hw5_dual_stats: FrontendStats,
    hw5_selection: StereoFrontendChoice,
    hw5_seq_high_noise_abstains: usize,
    hw5_seq_false_stereo_spoofs: usize,
    hw5_seq_evaluated: usize,
    hw5_seq_skew_p50_ms: Option<f64>,
    hw5_torr_gric_margin: Option<f64>,
    hw5_fundamental_sampson_rms_px: Option<f64>,
    hw5_fundamental_dlt_s7_s8: Option<f64>,
    hw6_latency: Hw6LatencySummary,
    hw7: Hw7Summary,
    hw7_effective_white_levels: Vec<Option<u8>>,
}

fn collect_distinct_effective_white_levels(
    rails: impl IntoIterator<Item = Option<u8>>,
) -> Vec<Option<u8>> {
    let distinct: BTreeSet<Option<u8>> = rails.into_iter().collect();
    distinct.into_iter().collect()
}

fn format_effective_white_levels(rails: &[Option<u8>]) -> String {
    match rails {
        [] => "none".to_string(),
        [Some(wl)] => wl.to_string(),
        [None] => "none".to_string(),
        many => {
            let parts: Vec<String> = many
                .iter()
                .map(|r| match r {
                    Some(wl) => wl.to_string(),
                    None => "none".to_string(),
                })
                .collect();
            format!("mixed ({})", parts.join(", "))
        }
    }
}

fn evaluate_campaign_hw2(
    trials: &[LoadedTrialBundle],
    lut: Option<&InverseCrfLut>,
) -> Hw2CampaignSummary {
    let mut ae_sync_trials = 0usize;
    let mut valid_lag_trials = 0usize;
    let mut lag_aligned_trials = 0usize;
    let mut lag_mismatched_trials = 0usize;
    let mut passed_lag_trials = 0usize;
    let mut r0s = Vec::new();
    let mut rm1s = Vec::new();
    let mut rp1s = Vec::new();
    let mut rm2s = Vec::new();
    let mut rp2s = Vec::new();
    let mut res_cs = Vec::new();
    let mut res_border = Vec::new();
    let mut res_unc = Vec::new();
    let mut phase_alternating_count = 0usize;
    let mut last_diagnostic = LagDiagnostic::InsufficientContiguousFrames;

    let inverted_detected_count = trials
        .iter()
        .filter(|t| t.manifest.ir.metadata_inverted)
        .count();

    for trial in trials {
        if trial.manifest.stratum != Stratum::AeSync {
            continue;
        }
        ae_sync_trials += 1;
        let mut summary = evaluate_capture_stats_lag_with_pixels(
            &trial.manifest.burst_frames,
            Some(&trial.burst_pixels),
            lut,
        );
        summary.active_residual_border_only = compute_border_only_active_residual(
            &trial.manifest.burst_frames,
            &trial.burst_pixels,
            trial.manifest.ir.width,
            trial.manifest.ir.height,
            None,
            lut,
        );
        last_diagnostic = summary.diagnostic;
        if summary.phase_alternating_ae {
            phase_alternating_count += 1;
        }
        if summary.diagnostic == LagDiagnostic::Valid {
            valid_lag_trials += 1;
            if summary.lag0_dominates {
                lag_aligned_trials += 1;
            } else {
                lag_mismatched_trials += 1;
            }
        }
        if summary.hw2_lag_passed {
            passed_lag_trials += 1;
        }
        if let Some(rm2) = summary.r_lit[0] {
            rm2s.push(rm2);
        }
        if let Some(r0) = summary.r_lit[2] {
            r0s.push(r0);
        }
        if let Some(rm1) = summary.r_lit[1] {
            rm1s.push(rm1);
        }
        if let Some(rp1) = summary.r_lit[3] {
            rp1s.push(rp1);
        }
        if let Some(rp2) = summary.r_lit[4] {
            rp2s.push(rp2);
        }
        if let Some(v) = summary.active_residual_capture_stats {
            res_cs.push(v);
        }
        if let Some(v) = summary.active_residual_border_only {
            res_border.push(v);
        }
        if let Some(v) = summary.active_residual_uncompensated {
            res_unc.push(v);
        }
    }

    let median_r_lit_m2 = median_f64(&rm2s);
    let median_r_lit_0 = median_f64(&r0s);
    let median_r_lit_m1 = median_f64(&rm1s);
    let median_r_lit_p1 = median_f64(&rp1s);
    let median_r_lit_p2 = median_f64(&rp2s);
    let median_res_capture_stats = median_f64(&res_cs);
    let median_res_border_only = median_f64(&res_border);
    let median_res_uncompensated = median_f64(&res_unc);

    let lag_ok = lag0_dominates_offsets([
        median_r_lit_m2,
        median_r_lit_m1,
        median_r_lit_0,
        median_r_lit_p1,
        median_r_lit_p2,
    ]);
    let res_ok = match (median_res_capture_stats, median_res_uncompensated) {
        (Some(cs), Some(unc)) => cs < 0.05 && cs < unc,
        _ => false,
    };
    let lag_sync_verified = valid_lag_trials > 0 && lag_mismatched_trials == 0 && lag_ok;
    let pass = lag_sync_verified && res_ok && passed_lag_trials > 0;

    Hw2CampaignSummary {
        ae_sync_trials,
        valid_lag_trials,
        lag_aligned_trials,
        lag_mismatched_trials,
        passed_lag_trials,
        lag_sync_verified,
        median_r_lit_0,
        median_r_lit_m1,
        median_r_lit_p1,
        median_res_capture_stats,
        median_res_border_only,
        median_res_uncompensated,
        phase_alternating_count,
        inverted_detected_count,
        last_diagnostic,
        pass,
    }
}

fn fit_hw1_for_range(
    trials: &[LoadedTrialBundle],
    hw2_lag_verified: bool,
    range: CodeRange,
) -> (
    Option<CrfFitSummary>,
    Option<CrfFitSummary>,
    Option<CrfFitSummary>,
) {
    struct StrobeFrameHist {
        hist: [f64; 256],
        exp: Option<f64>,
    }

    struct RawStrobeTrial {
        label: String,
        lit_frames: Vec<StrobeFrameHist>,
        dark_frames: Vec<StrobeFrameHist>,
    }

    // Collect per-frame 256-bin pixel histograms first so candidate inverse CRFs
    // are always applied to individual pixels BEFORE spatial/frame averaging and
    // per-frame exposure normalization. Use CaptureStats uniformly across every
    // frame (when lag-0 verified and universally present) or fall back uniformly
    // to e = 1.0 without mixing units.
    let mut strobe_raw: Vec<RawStrobeTrial> = Vec::new();
    let mut chart_fits: Vec<CrfFitSummary> = Vec::new();
    let mut manual_samples: Vec<(f64, f64)> = Vec::new();
    let center_box = [0.25_f32, 0.25, 0.75, 0.75];

    for trial in trials {
        let Some(ref meta) = trial.manifest.crf_meta else {
            continue;
        };
        let ir_w = trial.manifest.ir.width;
        let ir_h = trial.manifest.ir.height;
        match meta.method {
            CrfMethod::StrobeSuperposition => {
                let mut lit_frames = Vec::new();
                let mut dark_frames = Vec::new();
                for (bf, px) in trial
                    .manifest
                    .burst_frames
                    .iter()
                    .zip(trial.burst_pixels.iter())
                {
                    let Some(hist) =
                        sample_norm_box_hist_u8(px, ir_w, ir_h, &center_box).or_else(|| {
                            bf.mean_luma.is_finite().then(|| {
                                let mut h = [0.0_f64; 256];
                                let bin = bf.mean_luma.round().clamp(0.0, 255.0) as usize;
                                h[bin] = 1.0;
                                h
                            })
                        })
                    else {
                        continue;
                    };
                    let exp = if hw2_lag_verified {
                        capture_stats_exposure(bf.capture_stats)
                    } else {
                        None
                    };
                    let entry = StrobeFrameHist { hist, exp };
                    match bf.illumination {
                        BurstIllumination::Lit => lit_frames.push(entry),
                        BurstIllumination::Dark => dark_frames.push(entry),
                    }
                }
                if !lit_frames.is_empty() && !dark_frames.is_empty() {
                    strobe_raw.push(RawStrobeTrial {
                        label: meta.step_label.clone(),
                        lit_frames,
                        dark_frames,
                    });
                }
            }
            CrfMethod::GreyscaleChart => {
                if let (Some(refs), Some(boxes)) =
                    (&meta.patch_reflectances, &meta.patch_boxes_norm)
                {
                    if refs.len() == boxes.len() && refs.len() >= 3 {
                        let mut frame_samples = Vec::with_capacity(refs.len());
                        for (&r, b) in refs.iter().zip(boxes.iter()) {
                            if let Some(m) = sample_norm_box_mean_u8(&trial.ir_gate, ir_w, ir_h, b)
                            {
                                frame_samples.push((m, r));
                            }
                        }
                        if let Some(fit) = fit_crf_chart_or_manual(&frame_samples, range) {
                            chart_fits.push(fit);
                        }
                    }
                }
            }
            CrfMethod::ManualExposure => {
                if let Some(t_100ns) = meta.manual_exposure_100ns.filter(|&v| v > 0) {
                    if let Some(m) =
                        sample_norm_box_mean_u8(&trial.ir_gate, ir_w, ir_h, &center_box)
                    {
                        manual_samples.push((m, t_100ns as f64));
                    }
                }
            }
        }
    }

    let use_capture_stats = hw2_lag_verified
        && !strobe_raw.is_empty()
        && strobe_raw.iter().all(|s| {
            s.lit_frames.iter().all(|f| f.exp.is_some())
                && s.dark_frames.iter().all(|f| f.exp.is_some())
        });
    let e_ref = if use_capture_stats {
        let mut all_exps = Vec::new();
        for s in &strobe_raw {
            for f in &s.lit_frames {
                if let Some(ev) = f.exp {
                    all_exps.push(ev);
                }
            }
            for f in &s.dark_frames {
                if let Some(ev) = f.exp {
                    all_exps.push(ev);
                }
            }
        }
        median_f64(&all_exps)
            .filter(|&v| v.is_finite() && v > 0.0)
            .unwrap_or(1.0)
    } else {
        1.0
    };

    // Collapse each step_label into exact exposure-normalized pixel-weight
    // histograms so E[f(I)/e] = sum_c w[c] * f(c) for any candidate inverse CRF f.
    let mut strobe_groups: BTreeMap<String, ([f64; 256], usize, [f64; 256], usize)> =
        BTreeMap::new();
    for s in strobe_raw {
        let entry = strobe_groups
            .entry(s.label)
            .or_insert_with(|| ([0.0_f64; 256], 0, [0.0_f64; 256], 0));
        for f in &s.dark_frames {
            let norm_e = if use_capture_stats {
                f.exp.unwrap_or(e_ref) / e_ref
            } else {
                1.0
            };
            if norm_e.is_finite() && norm_e > 0.0 {
                let inv_e = 1.0 / norm_e;
                for c in 0..256 {
                    entry.0[c] += f.hist[c] * inv_e;
                }
                entry.1 += 1;
            }
        }
        for f in &s.lit_frames {
            let norm_e = if use_capture_stats {
                f.exp.unwrap_or(e_ref) / e_ref
            } else {
                1.0
            };
            if norm_e.is_finite() && norm_e > 0.0 {
                let inv_e = 1.0 / norm_e;
                for c in 0..256 {
                    entry.2[c] += f.hist[c] * inv_e;
                }
                entry.3 += 1;
            }
        }
    }

    let strobe_step_samples: Vec<StrobeCrfSample> = strobe_groups
        .into_values()
        .filter_map(|(mut w_dark, n_dark, mut w_lit, n_lit)| {
            if n_dark == 0 || n_lit == 0 {
                return None;
            }
            let inv_d = 1.0 / (n_dark as f64);
            let inv_l = 1.0 / (n_lit as f64);
            for c in 0..256 {
                w_dark[c] *= inv_d;
                w_lit[c] *= inv_l;
            }
            Some(StrobeCrfSample::WeightedHist { w_dark, w_lit })
        })
        .collect();
    let strobe_fit = fit_crf_strobe_samples(&strobe_step_samples, range);

    let chart_fit = if chart_fits.is_empty() {
        None
    } else {
        let gammas: Vec<f64> = chart_fits.iter().map(|f| f.gamma_hat).collect();
        let r2s: Vec<f64> = chart_fits.iter().filter_map(|f| f.r2).collect();
        let rmss: Vec<f64> = chart_fits.iter().filter_map(|f| f.residual_rms).collect();
        let b0s: Vec<f64> = chart_fits
            .iter()
            .map(|f| f64::from(f.black_pedestal))
            .collect();
        let g_med = median_f64(&gammas).unwrap_or(1.0);
        let r2_med = median_f64(&r2s).unwrap_or(0.0);
        let rms_med = median_f64(&rmss).unwrap_or(0.0);
        let b0_med = median_f64(&b0s).unwrap_or(0.0) as f32;
        let srgb_votes = chart_fits
            .iter()
            .filter(|f| matches!(f.best_model, InverseCrfModel::SrgbPiecewise))
            .count();
        let model = if srgb_votes * 2 > chart_fits.len() {
            InverseCrfModel::SrgbPiecewise
        } else if (g_med - 1.0).abs() < 0.05 {
            InverseCrfModel::Linear
        } else {
            InverseCrfModel::PowerGamma {
                gamma: g_med as f32,
            }
        };
        Some(CrfFitSummary {
            best_model: model,
            range,
            gamma_hat: g_med,
            black_pedestal: b0_med,
            cv_active: None,
            eps_amb_raw_u8: None,
            eps_amb_linear: None,
            eps_amb_gamma_2_2: None,
            eps_amb_fitted: None,
            r2: Some(r2_med),
            residual_rms: Some(rms_med),
            ambient_ratio: None,
            sample_count: chart_fits.len(),
            pass: r2_med >= 0.995,
        })
    };

    let manual_fit = fit_crf_chart_or_manual(&manual_samples, range);
    (strobe_fit, chart_fit, manual_fit)
}

fn evaluate_campaign_hw1(
    trials: &[LoadedTrialBundle],
    hw2_lag_verified: bool,
    crf_override: CrfOverride,
) -> Hw1CampaignSummary {
    let has_explicit_235 = trials
        .iter()
        .any(|t| t.manifest.ir.white_level == Some(235));
    let has_explicit_255 = trials
        .iter()
        .any(|t| t.manifest.ir.white_level == Some(255));
    let has_unattested_yuv = trials.iter().any(|t| {
        t.manifest.ir.white_level.is_none()
            && matches!(
                t.manifest.ir.ir_wire_pixel_format,
                RawIrPixelFormat::YuyvLuma | RawIrPixelFormat::Nv12Luma
            )
    });
    let candidate_ranges: &[CodeRange] = if has_explicit_235 {
        &[CodeRange::Limited16To235]
    } else if !has_explicit_255 && has_unattested_yuv {
        &[CodeRange::Full0To255, CodeRange::Limited16To235]
    } else {
        &[CodeRange::Full0To255]
    };

    let default_model = if trials
        .iter()
        .any(|t| t.manifest.ir.ir_wire_pixel_format == RawIrPixelFormat::Grey16)
    {
        InverseCrfModel::Linear
    } else {
        InverseCrfModel::PowerGamma { gamma: 2.2 }
    };

    let score_fits = |s: &Option<CrfFitSummary>,
                      c: &Option<CrfFitSummary>,
                      m: &Option<CrfFitSummary>|
     -> (bool, f64) {
        let pass = match (s.as_ref(), c.as_ref(), m.as_ref()) {
            (Some(sf), Some(cf), _) => sf.pass && cf.pass,
            (Some(sf), None, Some(mf)) => sf.pass && mf.pass,
            (Some(sf), None, None) => sf.pass,
            (None, Some(cf), _) => cf.pass,
            (None, None, Some(mf)) => mf.pass,
            (None, None, None) => false,
        };
        let quality = c
            .as_ref()
            .and_then(|f| f.r2)
            .or_else(|| s.as_ref().and_then(|f| f.cv_active.map(|cv| 1.0 - cv)))
            .or_else(|| m.as_ref().and_then(|f| f.r2))
            .unwrap_or(f64::NEG_INFINITY);
        (pass, quality)
    };

    let mut chosen_range = candidate_ranges[0];
    let (mut strobe_fit, mut chart_fit, mut manual_fit) =
        fit_hw1_for_range(trials, hw2_lag_verified, chosen_range);
    let mut best_score = score_fits(&strobe_fit, &chart_fit, &manual_fit);

    for &cand_range in &candidate_ranges[1..] {
        let (sf, cf, mf) = fit_hw1_for_range(trials, hw2_lag_verified, cand_range);
        let cand_score = score_fits(&sf, &cf, &mf);
        let better = (cand_score.0 && !best_score.0)
            || (cand_score.0 == best_score.0
                && cand_score.1.is_finite()
                && cand_score.1 > best_score.1 + 1e-4);
        if better {
            chosen_range = cand_range;
            strobe_fit = sf;
            chart_fit = cf;
            manual_fit = mf;
            best_score = cand_score;
        }
    }

    let fitted_choice = chart_fit
        .as_ref()
        .or(strobe_fit.as_ref())
        .or(manual_fit.as_ref());
    let (selected_model, selected_pedestal) = match crf_override {
        CrfOverride::Auto => match fitted_choice {
            Some(f) => (f.best_model, f.black_pedestal),
            None => (default_model, 0.0),
        },
        CrfOverride::Linear => (InverseCrfModel::Linear, 0.0),
        CrfOverride::Srgb => (InverseCrfModel::SrgbPiecewise, 0.0),
        CrfOverride::Gamma(g) => (InverseCrfModel::PowerGamma { gamma: g }, 0.0),
    };

    Hw1CampaignSummary {
        strobe_fit,
        chart_fit,
        manual_fit,
        selected_model,
        selected_range: chosen_range,
        selected_pedestal,
        pass: best_score.0,
    }
}

fn fit_campaign_stereo_calibration(
    trials: &[LoadedTrialBundle],
    inter: &[TrialIntermediate],
) -> StereoCalibSummary {
    let mut pool_rgb = Vec::new();
    let mut pool_ir = Vec::new();
    let mut pool_hints = Vec::new();
    let mut k_rgb_opt: Option<CameraIntrinsics> = None;
    let mut ir_dims_opt: Option<(u32, u32)> = None;
    let mut gamma_ratios = Vec::new();

    for (trial, it) in trials.iter().zip(inter.iter()) {
        if trial.manifest.stratum != Stratum::EnrollPool {
            continue;
        }
        if k_rgb_opt.is_none() {
            k_rgb_opt = CameraIntrinsics::default_for_frame(
                trial.manifest.rgb.width,
                trial.manifest.rgb.height,
            );
            ir_dims_opt = Some((trial.manifest.ir.width, trial.manifest.ir.height));
        }
        if let (Some(rd), Some(id)) = (&it.rgb_det, &it.ir_det) {
            let iod_r = f64::from(
                (rd.landmarks[1].0 - rd.landmarks[0].0)
                    .hypot(rd.landmarks[1].1 - rd.landmarks[0].1),
            );
            let iod_i = f64::from(
                (id.landmarks[1].0 - id.landmarks[0].0)
                    .hypot(id.landmarks[1].1 - id.landmarks[0].1),
            );
            if iod_r > 1.0 && iod_i > 1.0 {
                gamma_ratios.push(iod_i / iod_r);
            }
        }
        let source_matches = if !it.dual_matches.is_empty() {
            &it.dual_matches
        } else {
            &it.ngf_matches
        };
        for m in source_matches {
            pool_rgb.push(m.rgb_xy);
            pool_ir.push(m.ir_xy);
            pool_hints.push(m.canon_relief_cm);
        }
    }

    let gamma_init = median_f64(&gamma_ratios).unwrap_or(1.0);
    let fundamental = fit_fundamental_sampson_lm(&pool_rgb, &pool_ir, Some(&pool_hints));
    let coplanar = match (k_rgb_opt, ir_dims_opt) {
        (Some(k_rgb), Some((iw, ih))) => fit_coplanar_extrinsics_tz0(
            &pool_rgb,
            &pool_ir,
            k_rgb,
            f64::from(iw) * 0.5,
            f64::from(ih) * 0.5,
            gamma_init,
            None,
        ),
        _ => None,
    };

    let torr_gric = match (k_rgb_opt, ir_dims_opt) {
        (Some(k_rgb), Some((iw, ih))) if pool_rgb.len() >= 9 => {
            let gamma_use = coplanar.map_or(gamma_init, |c| c.gamma_f);
            let ir_cx = f64::from(iw) * 0.5;
            let ir_cy = f64::from(ih) * 0.5;
            let eq_rgb: Vec<[f64; 2]> = pool_rgb
                .iter()
                .map(|&[u, v]| {
                    [
                        gamma_use * (u - k_rgb.cx) + ir_cx,
                        gamma_use * (v - k_rgb.cy) + ir_cy,
                    ]
                })
                .collect();
            let f_eq = fit_fundamental_sampson_lm(&eq_rgb, &pool_ir, Some(&pool_hints));
            let weights = vec![1.0_f64; eq_rgb.len()];
            let h_eq = fit_homography_irls(&eq_rgb, &pool_ir, &weights);
            match (f_eq, h_eq) {
                (Some(ff), Some(hh)) => {
                    let sigma = ff.sampson_rms_px.max(0.25);
                    pooled_enrollment_torr_gric(&eq_rgb, &pool_ir, &ff.f, &hh, sigma)
                }
                _ => None,
            }
        }
        _ => None,
    };

    let epipole = coplanar
        .map(|c| EpipoleDirection::Homogeneous(c.epipole_ir))
        .or_else(|| fundamental.map(|f| EpipoleDirection::Homogeneous(f.epipole_ir)))
        .unwrap_or(EpipoleDirection::UnitDir([1.0, 0.0]));

    let bulk_calib = match (k_rgb_opt, ir_dims_opt) {
        (Some(k_rgb), Some((iw, ih))) => {
            let gamma_use = coplanar.map_or(gamma_init, |c| c.gamma_f);
            let k_ir = CameraIntrinsics {
                fx: gamma_use * k_rgb.fx,
                fy: gamma_use * k_rgb.fy,
                cx: f64::from(iw) * 0.5,
                cy: f64::from(ih) * 0.5,
            };
            let r_mat = coplanar.map_or([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]], |c| {
                c.r_rgb_to_ir
            });
            let t_unit = coplanar.map_or([1.0, 0.0, 0.0], |c| c.t_unit);

            let mut obs_list = Vec::new();
            for (trial, it) in trials.iter().zip(inter.iter()) {
                if trial.manifest.stratum != Stratum::EnrollPool {
                    continue;
                }
                let (Some(rd), Some(id)) = (&it.rgb_det, &it.ir_det) else {
                    continue;
                };
                let rgb_pts = rd.landmarks.map(|(x, y)| [f64::from(x), f64::from(y)]);
                let ir_pts = id.landmarks.map(|(x, y)| [f64::from(x), f64::from(y)]);
                if let Some((d_px, _)) =
                    compute_bulk_disparity_px(&rgb_pts, &ir_pts, k_rgb, k_ir, &r_mat, t_unit)
                {
                    let iod_r =
                        (rgb_pts[1][0] - rgb_pts[0][0]).hypot(rgb_pts[1][1] - rgb_pts[0][1]);
                    obs_list.push(BulkScaleObservation {
                        face_center_rgb_x: 0.5 * (rgb_pts[0][0] + rgb_pts[1][0]),
                        iod_rgb_px: iod_r,
                        yaw_deg: it.rgb_pose.as_ref().map(|p| f64::from(p.yaw_deg)),
                        d_meas_px: d_px,
                    });
                }
            }
            fit_bulk_scale_model(&obs_list, k_rgb.cx, false)
        }
        _ => None,
    };

    StereoCalibSummary {
        coplanar,
        fundamental,
        torr_gric,
        bulk_calib,
        epipole,
        gamma_init,
        enroll_baseline_ngf: None,
        enroll_baseline_dual: None,
    }
}

fn measure_median_ms<F>(mut f: F) -> f64
where
    F: FnMut(),
{
    for _ in 0..LATENCY_WARMUP_ITERS {
        f();
    }
    let mut samples = Vec::with_capacity(LATENCY_MEASURE_ITERS);
    for _ in 0..LATENCY_MEASURE_ITERS {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_secs_f64() * 1e3);
    }
    median_f64(&samples).unwrap_or(0.0)
}

fn evaluate_phase2_verdict(
    mode: CaptureMode,
    stereo_choice: StereoFrontendChoice,
    ir_detected: bool,
    rad: Option<&LinearLockInResult>,
    phot: Option<&MeshPhotometryMetrics>,
    stereo: Option<&StereoReliefMetrics>,
    bulk: Option<&BulkScaleEvaluation>,
) -> &'static str {
    if !ir_detected {
        return "spoof";
    }
    if let Some(r) = rad {
        if r.quality.abstain_reason.is_none()
            && (r.quality.emissive_display_anomaly || r.quality.strobe_cov_slope < 0.15)
        {
            return "spoof";
        }
    }
    if let Some(p) = phot {
        if is_photometry_flat_spoof(p) {
            return "spoof";
        }
    }
    // Enforce HW-5 auto-abstention: when baseline stereo falls back to
    // SubThresholdBaseline, neither dense Plane+Parallax nor 5-point bulk
    // disparity may emit stereo-driven spoof verdicts.
    if mode == CaptureMode::Concurrent
        && stereo_choice != StereoFrontendChoice::SubThresholdBaseline
    {
        if let Some(st) = stereo {
            if st.abstain_reason.is_none() {
                if let (Some(sr), Some(bic)) = (st.s_relief, st.delta_bic_pp) {
                    if sr < 2.5 && bic <= 0.0 {
                        return "spoof";
                    }
                }
            }
        }
        if let Some(bk) = bulk {
            if bk.kappa_ratio.is_some_and(|kr| kr > 1.35) {
                return "spoof";
            }
        }
    }

    let phot_abstained = phot.is_none_or(|p| p.abstain_reason.is_some());
    let rad_abstained = rad.is_none_or(|r| r.quality.abstain_reason.is_some());
    if phot_abstained || rad_abstained {
        return "abstain";
    }
    "live"
}

fn analyze_campaign(
    campaign: CampaignManifest,
    trials: &[LoadedTrialBundle],
    models: &mut ReplayModels,
    args: &CliArgs,
) -> Result<CampaignReportData, String> {
    // Pass 0A: log-space CaptureStats lag probe (gamma-invariant) before HW-1.
    let hw2_lag_probe = evaluate_campaign_hw2(trials, None);
    // Pass 0B: HW-1 CRF calibration (uses CaptureStats iff lag-0 sync verified).
    let hw1 = evaluate_campaign_hw1(trials, hw2_lag_probe.lag_sync_verified, args.crf_override);

    let ir_lut = InverseCrfLut::new(
        hw1.selected_model,
        hw1.selected_range,
        hw1.selected_pedestal,
    );
    // Pass 0C: HW-2 full evaluation with CRF-linearized active-signal residuals.
    let hw2 = evaluate_campaign_hw2(trials, Some(&ir_lut));
    let rgb_lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);

    // Pass 1: per-trial detection, mesh, pose, radiometry, flat_cross, initial matches.
    let mut intermediates = Vec::with_capacity(trials.len());
    for trial in trials {
        let rgb_view = RgbView {
            data: &trial.rgb,
            width: trial.manifest.rgb.width,
            height: trial.manifest.rgb.height,
        };
        let ir_rgb3 = grey_to_rgb3(&trial.ir_gate);
        let ir_view = RgbView {
            data: &ir_rgb3,
            width: trial.manifest.ir.width,
            height: trial.manifest.ir.height,
        };

        // Keep detector runtime errors distinct from successful no-face results
        // so inference failures never masquerade as spoof rejections in HW-3.
        let rgb_det = top_finite_detection(models.detector.detect(&rgb_view).map_err(|e| {
            format!(
                "RGB detector inference failed on trial '{}': {e}",
                trial.trial_dir_name
            )
        })?);
        let ir_det = top_finite_detection(models.detector.detect(&ir_view).map_err(|e| {
            format!(
                "IR detector inference failed on trial '{}': {e}",
                trial.trial_dir_name
            )
        })?);

        let rgb_mesh = rgb_det.as_ref().and_then(|d| {
            models
                .mesh
                .landmarks(&rgb_view, &d.bbox, MESH_MARGIN)
                .ok()
                .filter(|m| m.len() >= MESH_N)
        });
        let t_ir_mesh = Instant::now();
        let ir_mesh = ir_det.as_ref().and_then(|d| {
            models
                .mesh
                .landmarks(&ir_view, &d.bbox, MESH_MARGIN)
                .ok()
                .filter(|m| m.len() >= MESH_N)
        });
        let single_ir_mesh_ms = ir_mesh
            .as_ref()
            .map(|_| t_ir_mesh.elapsed().as_secs_f64() * 1e3);

        let rgb_pose = rgb_mesh.as_deref().and_then(|m| {
            solve_odlt_lost(m, trial.manifest.rgb.width, trial.manifest.rgb.height, None)
        });
        let ir_pose = ir_mesh.as_deref().and_then(|m| {
            solve_odlt_lost(m, trial.manifest.ir.width, trial.manifest.ir.height, None)
        });

        let pad_ir_p_fake = match (models.pad_ir.as_mut(), ir_det.as_ref()) {
            (Some(pad), Some(det)) => pad.p_fake(&ir_view, &det.bbox).ok(),
            _ => None,
        };
        let pad_vit_p_spoof = match (models.pad_vit.as_mut(), rgb_det.as_ref()) {
            (Some(pad), Some(det)) => pad.p_spoof(&rgb_view, &det.bbox).ok(),
            _ => None,
        };

        let effective_white_level = effective_isp_white_level_for_device(
            &campaign.vid_pid,
            trial.manifest.ir.ir_wire_pixel_format,
            trial.manifest.ir.white_level,
        );
        let center_edge = ir_det.as_ref().map(|d| {
            irlume_auth::center_edge_ratio(
                &trial.ir_gate,
                trial.manifest.ir.width,
                trial.manifest.ir.height,
                &d.bbox,
            )
        });
        let sat_frac_true = irlume_auth::saturated_frac_of(
            &trial.ir_gate,
            trial.manifest.ir.width,
            trial.manifest.ir.height,
            ir_det.as_ref().map(|d| &d.bbox),
            effective_white_level,
        );
        let sat_frac_sim_none = irlume_auth::saturated_frac_of(
            &trial.ir_gate,
            trial.manifest.ir.width,
            trial.manifest.ir.height,
            ir_det.as_ref().map(|d| &d.bbox),
            None,
        );

        let t_fc = Instant::now();
        let (flat_cross, alt_9tap_bright_frac, total_plateau) =
            match (trial.raw_gate.as_ref(), ir_det.as_ref()) {
                (Some(snap), Some(det)) => {
                    let lm5 = det.landmarks.map(|(x, y)| [x, y]);
                    let rot = trial.manifest.ir.sensor_rotation;
                    let fc = evaluate_oriented_flat_cross_saturation(snap, &det.bbox, &lm5, rot);
                    let a9 = if args.alt_9tap
                        || trial.manifest.stratum == Stratum::CloseWashout
                        || trial.manifest.stratum == Stratum::Sunlight
                    {
                        evaluate_alt_9tap_bright_frac(snap, &det.bbox, &lm5, rot)
                    } else {
                        None
                    };
                    let tp = evaluate_total_plateau_guard(snap, &det.bbox, &lm5, rot);
                    (fc, a9, tp)
                }
                _ => (None, None, None),
            };
        let single_fc_ms = flat_cross.map(|_| t_fc.elapsed().as_secs_f64() * 1e3);

        let t_rad = Instant::now();
        let rad = ir_det.as_ref().and_then(|det| {
            run_demod_for_bundle(
                trial,
                det.bbox,
                ir_lut,
                effective_white_level,
                should_apply_flat_cross_washout_abstain(
                    effective_white_level,
                    flat_cross.map_or(0.0, |fc| fc.tight_bright_frac),
                ),
                None,
            )
        });
        let single_rad_ms = rad.as_ref().map(|_| t_rad.elapsed().as_secs_f64() * 1e3);

        let ir_lin_gate = match rad.as_ref().filter(|r| {
            r.lit_ref_linear.len()
                == (trial.manifest.ir.width as usize) * (trial.manifest.ir.height as usize)
        }) {
            Some(r) => r.lit_ref_linear.clone(),
            None => trial.ir_gate.iter().map(|&p| ir_lut.lookup(p)).collect(),
        };
        let rgb_lin_luma = linearize_rgb_luma(&rgb_view, &rgb_lut).unwrap_or_default();
        let seed_rgb_to_ir = match (rgb_det.as_ref(), ir_det.as_ref()) {
            (Some(rd), Some(id)) => estimate_similarity(&rd.landmarks, &id.landmarks),
            _ => None,
        };

        let (dual_matches, single_dual_extract_ms) = match (rgb_mesh.as_deref(), ir_mesh.as_deref())
        {
            (Some(rm), Some(im)) => {
                let t_dual_ext = Instant::now();
                let dm = extract_dual_mesh_matches(rm, im, rgb_pose.as_ref());
                (dm, Some(t_dual_ext.elapsed().as_secs_f64() * 1e3))
            }
            _ => (Vec::new(), None),
        };
        let initial_ngf_matches = match (rgb_mesh.as_deref(), seed_rgb_to_ir.as_ref()) {
            (Some(rm), Some(seed)) if !rgb_lin_luma.is_empty() && !ir_lin_gate.is_empty() => {
                extract_ngf_epipolar_matches(
                    &rgb_lin_luma,
                    trial.manifest.rgb.width,
                    trial.manifest.rgb.height,
                    &ir_lin_gate,
                    trial.manifest.ir.width,
                    trial.manifest.ir.height,
                    rm,
                    seed,
                    EpipoleDirection::UnitDir([1.0, 0.0]),
                    rgb_pose.as_ref(),
                    NgfMatchConfig::default(),
                )
            }
            _ => Vec::new(),
        };

        // Track 2.2 primary on all rigs: IrNativeMesh (mandatory on sequential rigs).
        let _primary_policy = primary_photometry_sampling_for_mode(trial.manifest.mode);
        let phot_pose = ir_pose.as_ref().or(rgb_pose.as_ref());
        let eye_box = ir_det
            .as_ref()
            .and_then(|d| eye_union_box_from_5pt(&d.landmarks));
        let phot_cfg = MeshPhotometryConfig {
            eye_union_box_ir: eye_box,
            ..MeshPhotometryConfig::default()
        };
        let t_phot = Instant::now();
        let phot_ir_native = match (rad.as_ref(), phot_pose, ir_mesh.as_deref()) {
            (Some(r), Some(p), Some(im)) => Some(evaluate_mesh_photometry(
                r,
                p,
                IrSamplingSource::IrNativeMesh(im),
                &phot_cfg,
            )),
            _ => None,
        };
        let single_phot_ms = phot_ir_native.map(|_| t_phot.elapsed().as_secs_f64() * 1e3);
        let cross_spec = match (
            rad.as_ref(),
            phot_pose,
            rgb_mesh.as_deref(),
            ir_mesh.as_deref(),
        ) {
            (Some(r), Some(p), Some(rm), Some(im)) => evaluate_cross_spectral_material(
                r,
                p,
                &rgb_view,
                &rgb_lut,
                rm,
                IrSamplingSource::IrNativeMesh(im),
                eye_box,
            ),
            _ => None,
        };

        intermediates.push(TrialIntermediate {
            effective_white_level,
            rgb_det,
            ir_det,
            rgb_mesh,
            ir_mesh,
            rgb_pose,
            ir_pose,
            ir_lin_gate,
            rgb_lin_luma,
            seed_rgb_to_ir,
            rad,
            flat_cross,
            alt_9tap_bright_frac,
            total_plateau,
            center_edge,
            sat_frac_true,
            sat_frac_sim_none,
            pad_ir_p_fake,
            pad_vit_p_spoof,
            phot_ir_native,
            cross_spec,
            dual_matches,
            ngf_matches: initial_ngf_matches,
            stereo_ngf: None,
            stereo_dual: None,
            phot_ngf: None,
            phot_homog: None,
            bulk_eval: None,
            latency_rad_eval_ms: if args.profile_latency {
                None
            } else {
                single_rad_ms
            },
            latency_rad_n3_ms: None,
            latency_rad_n8_ms: None,
            latency_phot_ms: if args.profile_latency {
                None
            } else {
                single_phot_ms
            },
            latency_phot_ngf_ms: None,
            single_ir_mesh_ms,
            single_dual_extract_ms,
            single_ngf_extract_ms: None,
            latency_stereo_ngf_ms: None,
            latency_stereo_dual_ms: None,
            latency_flat_cross_ms: if args.profile_latency {
                None
            } else {
                single_fc_ms
            },
            lk_converged: None,
            lk_disp_px: None,
        });
    }

    // Pass 2: Enrollment-only calibration (LED anchor, stereo extrinsics, bulk scale).
    let enroll_leds: Vec<[f32; 2]> = trials
        .iter()
        .zip(intermediates.iter())
        .filter(|(t, _)| t.manifest.stratum == Stratum::EnrollPool)
        .filter_map(|(_, it)| it.phot_ir_native.as_ref().and_then(|p| p.led_pos_cm))
        .collect();
    let enroll_led_anchor = compute_enroll_led_anchor(&enroll_leds);

    let mut stereo_calib = fit_campaign_stereo_calibration(trials, &intermediates);

    // Re-extract NGF matches using calibrated epipole and compute enrollment baseline S_relief.
    let mut enroll_ngf_sr = Vec::new();
    let mut enroll_dual_sr = Vec::new();
    for (trial, it) in trials.iter().zip(intermediates.iter_mut()) {
        if let (Some(rm), Some(seed)) = (it.rgb_mesh.as_deref(), it.seed_rgb_to_ir.as_ref()) {
            if !it.rgb_lin_luma.is_empty() && !it.ir_lin_gate.is_empty() {
                let t_ngf_ext = Instant::now();
                it.ngf_matches = extract_ngf_epipolar_matches(
                    &it.rgb_lin_luma,
                    trial.manifest.rgb.width,
                    trial.manifest.rgb.height,
                    &it.ir_lin_gate,
                    trial.manifest.ir.width,
                    trial.manifest.ir.height,
                    rm,
                    seed,
                    stereo_calib.epipole,
                    it.rgb_pose.as_ref(),
                    NgfMatchConfig::default(),
                );
                it.single_ngf_extract_ms = Some(t_ngf_ext.elapsed().as_secs_f64() * 1e3);
            }
        }
        if trial.manifest.stratum == Stratum::EnrollPool {
            if let Some(id) = it.ir_det.as_ref() {
                let iod_ir = f64::from(
                    (id.landmarks[1].0 - id.landmarks[0].0)
                        .hypot(id.landmarks[1].1 - id.landmarks[0].1),
                );
                if iod_ir > 1.0 {
                    let m_ngf = evaluate_plane_plus_parallax(
                        &it.ngf_matches,
                        stereo_calib.epipole,
                        iod_ir,
                        it.rgb_pose.as_ref(),
                        None,
                    );
                    if let Some(sr) = m_ngf.s_relief {
                        enroll_ngf_sr.push(sr);
                    }
                    let m_dual = evaluate_plane_plus_parallax(
                        &it.dual_matches,
                        stereo_calib.epipole,
                        iod_ir,
                        it.rgb_pose.as_ref(),
                        None,
                    );
                    if let Some(sr) = m_dual.s_relief {
                        enroll_dual_sr.push(sr);
                    }
                }
            }
        }
    }
    stereo_calib.enroll_baseline_ngf = median_f64(&enroll_ngf_sr);
    stereo_calib.enroll_baseline_dual = median_f64(&enroll_dual_sr);

    // Pass 3: Out-of-sample evaluation (stereo duel, concurrent Track 2.2 sampling variants,
    // bulk scale, scoped moving-burst LK probe, and optional HW-6 latency).
    for (trial, it) in trials.iter().zip(intermediates.iter_mut()) {
        let iod_ir = it.ir_det.as_ref().map(|id| {
            f64::from(
                (id.landmarks[1].0 - id.landmarks[0].0)
                    .hypot(id.landmarks[1].1 - id.landmarks[0].1),
            )
        });
        if let Some(iod) = iod_ir.filter(|&v| v.is_finite() && v > 1.0) {
            let t_sngf = Instant::now();
            let s_ngf = evaluate_plane_plus_parallax(
                &it.ngf_matches,
                stereo_calib.epipole,
                iod,
                it.rgb_pose.as_ref(),
                stereo_calib.enroll_baseline_ngf,
            );
            let single_sngf_ms = t_sngf.elapsed().as_secs_f64() * 1e3;
            let t_sdual = Instant::now();
            let s_dual = evaluate_plane_plus_parallax(
                &it.dual_matches,
                stereo_calib.epipole,
                iod,
                it.rgb_pose.as_ref(),
                stereo_calib.enroll_baseline_dual,
            );
            let single_sdual_ms = t_sdual.elapsed().as_secs_f64() * 1e3;
            if !args.profile_latency {
                it.latency_stereo_ngf_ms = it.single_ngf_extract_ms.map(|ext| ext + single_sngf_ms);
                it.latency_stereo_dual_ms = it.single_ir_mesh_ms.map(|im_ms| {
                    im_ms + it.single_dual_extract_ms.unwrap_or(0.0) + single_sdual_ms
                });
            }

            // On concurrent rigs, also evaluate Track 2.2 under NgfRefinedVertices
            // (using RGB pose only so the NGF pipeline has zero IR FaceMesh
            // dependency) and HomographyPlusParallax side-by-side with IrNativeMesh.
            if trial.manifest.mode == CaptureMode::Concurrent {
                let eye_box = it
                    .ir_det
                    .as_ref()
                    .and_then(|d| eye_union_box_from_5pt(&d.landmarks));
                let phot_cfg = MeshPhotometryConfig {
                    eye_union_box_ir: eye_box,
                    ..MeshPhotometryConfig::default()
                };
                if let (Some(r), Some(p_rgb)) = (it.rad.as_ref(), it.rgb_pose.as_ref()) {
                    let ngf_pairs: Vec<(u16, (f32, f32))> = it
                        .ngf_matches
                        .iter()
                        .filter_map(|m| {
                            let vid = m.vertex_id?;
                            (m.ir_xy[0].is_finite() && m.ir_xy[1].is_finite())
                                .then_some((vid, (m.ir_xy[0] as f32, m.ir_xy[1] as f32)))
                        })
                        .collect();
                    if !ngf_pairs.is_empty() {
                        let t_phot_ngf = Instant::now();
                        it.phot_ngf = Some(evaluate_mesh_photometry(
                            r,
                            p_rgb,
                            IrSamplingSource::NgfRefinedVertices(&ngf_pairs),
                            &phot_cfg,
                        ));
                        if !args.profile_latency {
                            it.latency_phot_ngf_ms = Some(t_phot_ngf.elapsed().as_secs_f64() * 1e3);
                        }
                    }
                }
                let phot_pose = it.ir_pose.as_ref().or(it.rgb_pose.as_ref());
                if let (Some(r), Some(p)) = (it.rad.as_ref(), phot_pose) {
                    if let (Some(rm), Some(h_mat), Some(beta)) = (
                        it.rgb_mesh.as_deref(),
                        s_ngf.homography_rgb_to_ir.or(s_dual.homography_rgb_to_ir),
                        s_ngf.beta_relief.or(s_dual.beta_relief),
                    ) {
                        let cx = f64::from(trial.manifest.ir.width) * 0.5;
                        let cy = f64::from(trial.manifest.ir.height) * 0.5;
                        if let Some(u_epi) = stereo_calib.epipole.unit_dir_at([cx, cy]) {
                            it.phot_homog = Some(evaluate_mesh_photometry(
                                r,
                                p,
                                IrSamplingSource::HomographyPlusParallax {
                                    rgb_mesh: rm,
                                    homography_rgb_to_ir: h_mat,
                                    beta_relief: beta,
                                    iod_ir_px: iod,
                                    epipole_unit_ir: u_epi,
                                },
                                &phot_cfg,
                            ));
                        }
                    }
                }
            }

            // On sequential rigs, primary photometry uses IrNativeMesh (requiring IR
            // FaceMesh inference once), whereas concurrent NGF uses NgfRefinedVertices
            // (zero IR FaceMesh inference).
            if trial.manifest.mode == CaptureMode::Sequential && !args.profile_latency {
                it.latency_phot_ngf_ms = match (it.single_ir_mesh_ms, it.latency_phot_ms) {
                    (Some(im_ms), Some(p_ms)) => Some(im_ms + p_ms),
                    _ => None,
                };
            }

            it.stereo_ngf = Some(s_ngf);
            it.stereo_dual = Some(s_dual);
        }

        if let (Some(ref cal), Some(rd), Some(id)) =
            (&stereo_calib.bulk_calib, &it.rgb_det, &it.ir_det)
        {
            if let Some(k_rgb) = CameraIntrinsics::default_for_frame(
                trial.manifest.rgb.width,
                trial.manifest.rgb.height,
            ) {
                let iod_r = f64::from(
                    (rd.landmarks[1].0 - rd.landmarks[0].0)
                        .hypot(rd.landmarks[1].1 - rd.landmarks[0].1),
                );
                let gamma_use = stereo_calib
                    .coplanar
                    .map_or(stereo_calib.gamma_init, |c| c.gamma_f);
                let k_ir = CameraIntrinsics {
                    fx: gamma_use * k_rgb.fx,
                    fy: gamma_use * k_rgb.fy,
                    cx: f64::from(trial.manifest.ir.width) * 0.5,
                    cy: f64::from(trial.manifest.ir.height) * 0.5,
                };
                let r_mat = stereo_calib
                    .coplanar
                    .map_or([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]], |c| {
                        c.r_rgb_to_ir
                    });
                let t_unit = stereo_calib.coplanar.map_or([1.0, 0.0, 0.0], |c| c.t_unit);
                let rgb_pts = rd.landmarks.map(|(x, y)| [f64::from(x), f64::from(y)]);
                let ir_pts = id.landmarks.map(|(x, y)| [f64::from(x), f64::from(y)]);
                if let Some((d_px, _)) =
                    compute_bulk_disparity_px(&rgb_pts, &ir_pts, k_rgb, k_ir, &r_mat, t_unit)
                {
                    let obs = BulkScaleObservation {
                        face_center_rgb_x: 0.5 * (rgb_pts[0][0] + rgb_pts[1][0]),
                        iod_rgb_px: iod_r,
                        yaw_deg: it.rgb_pose.as_ref().map(|p| f64::from(p.yaw_deg)),
                        d_meas_px: d_px,
                    };
                    it.bulk_eval = evaluate_bulk_scale(cal, &obs);
                }
            }
        }

        // Scoped HW-6 LK convergence probe on Moving bursts only, using contiguous
        // same-epoch Lit pairs and real saturation-masked validity arrays.
        if let Some(det) = it.ir_det.as_ref() {
            if let Some((converged, disp_px)) = probe_moving_lk_convergence_with_rail(
                trial,
                det.bbox,
                ir_lut,
                it.effective_white_level,
            ) {
                it.lk_converged = Some(converged);
                it.lk_disp_px = disp_px;
            }
        }

        // Optional HW-6 release-mode CPU latency profiler (2 warmup + 10 measured iters).
        if args.profile_latency {
            if let Some(det) = it.ir_det.as_ref() {
                let eff_wl = it.effective_white_level;
                let fc_washout = should_apply_flat_cross_washout_abstain(
                    eff_wl,
                    it.flat_cross.map_or(0.0, |fc| fc.tight_bright_frac),
                );
                // Measure the exact full-burst window evaluated in Pass 1 (`None`)
                // for pipeline totals so HW-5/HW-6 latency matches the evaluated
                // radiometry path, while keeping N=3 and N=8 stage timings separate.
                if it.rad.is_some() {
                    it.latency_rad_eval_ms = Some(measure_median_ms(|| {
                        let _ = std::hint::black_box(run_demod_for_bundle(
                            trial, det.bbox, ir_lut, eff_wl, fc_washout, None,
                        ));
                    }));
                }
                if let Some(r3) =
                    slice_contiguous_alternating_window(&trial.manifest.burst_frames, 3)
                {
                    it.latency_rad_n3_ms = Some(measure_median_ms(|| {
                        let _ = std::hint::black_box(run_demod_for_bundle(
                            trial,
                            det.bbox,
                            ir_lut,
                            eff_wl,
                            fc_washout,
                            Some(r3.clone()),
                        ));
                    }));
                }
                if let Some(r8) =
                    slice_contiguous_alternating_window(&trial.manifest.burst_frames, 8)
                {
                    it.latency_rad_n8_ms = Some(measure_median_ms(|| {
                        let _ = std::hint::black_box(run_demod_for_bundle(
                            trial,
                            det.bbox,
                            ir_lut,
                            eff_wl,
                            fc_washout,
                            Some(r8.clone()),
                        ));
                    }));
                }
                if let Some(rad) = it.rad.as_ref() {
                    let cfg = MeshPhotometryConfig {
                        eye_union_box_ir: eye_union_box_from_5pt(&det.landmarks),
                        ..MeshPhotometryConfig::default()
                    };
                    if let (Some(pose), Some(im)) = (
                        it.ir_pose.as_ref().or(it.rgb_pose.as_ref()),
                        it.ir_mesh.as_deref(),
                    ) {
                        it.latency_phot_ms = Some(measure_median_ms(|| {
                            let _ = std::hint::black_box(evaluate_mesh_photometry(
                                rad,
                                pose,
                                IrSamplingSource::IrNativeMesh(im),
                                &cfg,
                            ));
                        }));
                    }
                    // For Concurrent NGF total latency, time NgfRefinedVertices
                    // photometry using RGB pose only (RGB mesh + NGF matches,
                    // zero IR FaceMesh inference). For Sequential mode, primary
                    // photometry requires IrNativeMesh, so include IR FaceMesh
                    // inference once in latency_phot_ngf_ms while Dual counts
                    // IR FaceMesh once inside latency_stereo_dual_ms.
                    if trial.manifest.mode == CaptureMode::Concurrent {
                        if let Some(rgb_pose) = it.rgb_pose.as_ref() {
                            let ngf_pairs: Vec<(u16, (f32, f32))> = it
                                .ngf_matches
                                .iter()
                                .filter_map(|m| {
                                    let vid = m.vertex_id?;
                                    (m.ir_xy[0].is_finite() && m.ir_xy[1].is_finite())
                                        .then_some((vid, (m.ir_xy[0] as f32, m.ir_xy[1] as f32)))
                                })
                                .collect();
                            if !ngf_pairs.is_empty() {
                                it.latency_phot_ngf_ms = Some(measure_median_ms(|| {
                                    let _ = std::hint::black_box(evaluate_mesh_photometry(
                                        rad,
                                        rgb_pose,
                                        IrSamplingSource::NgfRefinedVertices(&ngf_pairs),
                                        &cfg,
                                    ));
                                }));
                            }
                        }
                    } else if let (Some(pose), Some(im)) = (
                        it.ir_pose.as_ref().or(it.rgb_pose.as_ref()),
                        it.ir_mesh.as_deref(),
                    ) {
                        let ir_rgb3 = grey_to_rgb3(&trial.ir_gate);
                        let ir_view = RgbView {
                            data: &ir_rgb3,
                            width: trial.manifest.ir.width,
                            height: trial.manifest.ir.height,
                        };
                        it.latency_phot_ngf_ms = Some(measure_median_ms(|| {
                            let live_im =
                                models.mesh.landmarks(&ir_view, &det.bbox, MESH_MARGIN).ok();
                            let im_use = live_im
                                .as_deref()
                                .filter(|m| m.len() >= MESH_N)
                                .unwrap_or(im);
                            let _ = std::hint::black_box(evaluate_mesh_photometry(
                                rad,
                                pose,
                                IrSamplingSource::IrNativeMesh(im_use),
                                &cfg,
                            ));
                        }));
                    }
                }
                if let (Some(iod), Some(rm), Some(seed)) =
                    (iod_ir, it.rgb_mesh.as_deref(), it.seed_rgb_to_ir.as_ref())
                {
                    if !it.rgb_lin_luma.is_empty() && !it.ir_lin_gate.is_empty() && iod > 1.0 {
                        it.latency_stereo_ngf_ms = Some(measure_median_ms(|| {
                            let ms = extract_ngf_epipolar_matches(
                                &it.rgb_lin_luma,
                                trial.manifest.rgb.width,
                                trial.manifest.rgb.height,
                                &it.ir_lin_gate,
                                trial.manifest.ir.width,
                                trial.manifest.ir.height,
                                rm,
                                seed,
                                stereo_calib.epipole,
                                it.rgb_pose.as_ref(),
                                NgfMatchConfig::default(),
                            );
                            let _ = std::hint::black_box(evaluate_plane_plus_parallax(
                                &ms,
                                stereo_calib.epipole,
                                iod,
                                it.rgb_pose.as_ref(),
                                stereo_calib.enroll_baseline_ngf,
                            ));
                        }));
                    }
                    if let Some(im) = it.ir_mesh.as_deref() {
                        if iod > 1.0 {
                            let ir_rgb3 = grey_to_rgb3(&trial.ir_gate);
                            let ir_view = RgbView {
                                data: &ir_rgb3,
                                width: trial.manifest.ir.width,
                                height: trial.manifest.ir.height,
                            };
                            it.latency_stereo_dual_ms = Some(measure_median_ms(|| {
                                let live_im =
                                    models.mesh.landmarks(&ir_view, &det.bbox, MESH_MARGIN).ok();
                                let im_use = live_im
                                    .as_deref()
                                    .filter(|m| m.len() >= MESH_N)
                                    .unwrap_or(im);
                                let ms =
                                    extract_dual_mesh_matches(rm, im_use, it.rgb_pose.as_ref());
                                let _ = std::hint::black_box(evaluate_plane_plus_parallax(
                                    &ms,
                                    stereo_calib.epipole,
                                    iod,
                                    it.rgb_pose.as_ref(),
                                    stereo_calib.enroll_baseline_dual,
                                ));
                            }));
                        }
                    }
                }
                if let Some(snap) = trial.raw_gate.as_ref() {
                    let lm5 = det.landmarks.map(|(x, y)| [x, y]);
                    let rot = trial.manifest.ir.sensor_rotation;
                    it.latency_flat_cross_ms = Some(measure_median_ms(|| {
                        let _ = std::hint::black_box(evaluate_oriented_flat_cross_saturation(
                            snap, &det.bbox, &lm5, rot,
                        ));
                    }));
                }
            }
        }
    }

    // Pass 4A: Aggregate latency + stereo front-end duel stats and select HW-5
    // front-end BEFORE computing per-trial verdicts, HW-3 AUCs, and tripod stats.
    let mut bonafide_sr_ngf = Vec::new();
    let mut vinyl_sr_ngf = Vec::new();
    let mut vinyl_flat_abs_sr_ngf = Vec::new();
    let mut bonafide_sr_dual = Vec::new();
    let mut vinyl_sr_dual = Vec::new();
    let mut vinyl_flat_sr_dual = Vec::new();
    let mut vinyl_flat_abs_sr_dual = Vec::new();
    let mut ngf_bonafide_ge40 = 0usize;
    let mut ngf_bonafide_total = 0usize;
    let mut ngf_match_counts = Vec::new();
    let mut dual_bonafide_ge40 = 0usize;
    let mut dual_bonafide_total = 0usize;
    let mut dual_match_counts = Vec::new();

    let mut lat_n3 = Vec::new();
    let mut lat_n8 = Vec::new();
    let mut lat_phot = Vec::new();
    let mut lat_s_ngf = Vec::new();
    let mut lat_s_dual = Vec::new();
    let mut lat_fc = Vec::new();
    let mut lat_tot_ngf = Vec::new();
    let mut lat_tot_dual = Vec::new();
    let mut lk_tested = 0usize;
    let mut lk_converged = 0usize;
    let mut lk_disps = Vec::new();

    for (trial, it) in trials.iter().zip(intermediates.iter()) {
        let m = &trial.manifest;
        let tot_ngf_ms = combine_stage_latencies(
            it.latency_rad_eval_ms,
            it.latency_phot_ngf_ms,
            it.latency_stereo_ngf_ms,
            it.latency_flat_cross_ms,
        );
        let tot_dual_ms = combine_stage_latencies(
            it.latency_rad_eval_ms,
            it.latency_phot_ms,
            it.latency_stereo_dual_ms,
            it.latency_flat_cross_ms,
        );
        if let Some(v) = it.latency_rad_n3_ms {
            lat_n3.push(v);
        }
        if let Some(v) = it.latency_rad_n8_ms {
            lat_n8.push(v);
        }
        if let Some(v) = it.latency_phot_ms {
            lat_phot.push(v);
        }
        if let Some(v) = it.latency_stereo_ngf_ms {
            lat_s_ngf.push(v);
        }
        if let Some(v) = it.latency_stereo_dual_ms {
            lat_s_dual.push(v);
        }
        if let Some(v) = it.latency_flat_cross_ms {
            lat_fc.push(v);
        }
        if let Some(v) = tot_ngf_ms {
            lat_tot_ngf.push(v);
        }
        if let Some(v) = tot_dual_ms {
            lat_tot_dual.push(v);
        }
        if let Some(conv) = it.lk_converged {
            lk_tested += 1;
            if conv {
                lk_converged += 1;
            }
        }
        if let Some(d) = it.lk_disp_px {
            lk_disps.push(d);
        }

        if is_vinyl_stratum(m.stratum) {
            if let Some(sr) = it.stereo_ngf.as_ref().and_then(|s| s.s_relief) {
                vinyl_sr_ngf.push(sr);
                if m.stratum == Stratum::VinylFlat {
                    vinyl_flat_abs_sr_ngf.push(sr.abs());
                }
            }
            if let Some(sr) = it.stereo_dual.as_ref().and_then(|s| s.s_relief) {
                vinyl_sr_dual.push(sr);
                if m.stratum == Stratum::VinylFlat {
                    vinyl_flat_sr_dual.push(sr);
                    vinyl_flat_abs_sr_dual.push(sr.abs());
                }
            }
        } else if is_bonafide_eval_stratum(m.stratum) {
            if let Some(sr) = it.stereo_ngf.as_ref().and_then(|s| s.s_relief) {
                bonafide_sr_ngf.push(sr);
            }
            if let Some(sr) = it.stereo_dual.as_ref().and_then(|s| s.s_relief) {
                bonafide_sr_dual.push(sr);
            }
            ngf_bonafide_total += 1;
            if it.ngf_matches.len() >= 40 {
                ngf_bonafide_ge40 += 1;
            }
            ngf_match_counts.push(it.ngf_matches.len() as f64);
            dual_bonafide_total += 1;
            if it.dual_matches.len() >= 40 {
                dual_bonafide_ge40 += 1;
            }
            dual_match_counts.push(it.dual_matches.len() as f64);
        }
    }

    let hw6_latency = Hw6LatencySummary {
        rad_n3_p50: median_f64(&lat_n3),
        rad_n3_p95: quantile_f64(&lat_n3, 0.95),
        rad_n8_p50: median_f64(&lat_n8),
        rad_n8_p95: quantile_f64(&lat_n8, 0.95),
        phot_p50: median_f64(&lat_phot),
        phot_p95: quantile_f64(&lat_phot, 0.95),
        stereo_ngf_p50: median_f64(&lat_s_ngf),
        stereo_ngf_p95: quantile_f64(&lat_s_ngf, 0.95),
        stereo_dual_p50: median_f64(&lat_s_dual),
        stereo_dual_p95: quantile_f64(&lat_s_dual, 0.95),
        flat_cross_p50: median_f64(&lat_fc),
        flat_cross_p95: quantile_f64(&lat_fc, 0.95),
        total_ngf_p50: median_f64(&lat_tot_ngf),
        total_ngf_p95: quantile_f64(&lat_tot_ngf, 0.95),
        total_dual_p50: median_f64(&lat_tot_dual),
        total_dual_p95: quantile_f64(&lat_tot_dual, 0.95),
        lk_tested,
        lk_converged,
        lk_median_disp_px: median_f64(&lk_disps),
    };

    let ngf_auc = roc_auc(&bonafide_sr_ngf, &vinyl_sr_ngf);
    let dual_auc = roc_auc(&bonafide_sr_dual, &vinyl_sr_dual);
    let dual_bias_gap_sigma = match (
        quantile_f64(&bonafide_sr_dual, 0.05),
        median_f64(&vinyl_flat_sr_dual),
        mean_and_std_f64(&vinyl_flat_sr_dual),
    ) {
        (Some(bf_p05), Some(v_med), Some((_, v_std))) => Some((bf_p05 - v_med) / v_std.max(1.0)),
        _ => None,
    };

    let hw5_ngf_stats = FrontendStats {
        valid_match_rate: if ngf_bonafide_total > 0 {
            (ngf_bonafide_ge40 as f64) / (ngf_bonafide_total as f64)
        } else {
            0.0
        },
        median_match_count: median_f64(&ngf_match_counts).unwrap_or(0.0),
        flat_vinyl_abs_s_relief_median: median_f64(&vinyl_flat_abs_sr_ngf).unwrap_or(f64::INFINITY),
        genuine_vs_vinyl_auc: ngf_auc.unwrap_or(0.0),
        bias_gap_sigma: 0.0,
        p95_total_cpu_ms: hw6_latency.total_ngf_p95.unwrap_or(f64::INFINITY),
    };
    let hw5_dual_stats = FrontendStats {
        valid_match_rate: if dual_bonafide_total > 0 {
            (dual_bonafide_ge40 as f64) / (dual_bonafide_total as f64)
        } else {
            0.0
        },
        median_match_count: median_f64(&dual_match_counts).unwrap_or(0.0),
        flat_vinyl_abs_s_relief_median: median_f64(&vinyl_flat_abs_sr_dual)
            .unwrap_or(f64::INFINITY),
        genuine_vs_vinyl_auc: dual_auc.unwrap_or(0.0),
        bias_gap_sigma: dual_bias_gap_sigma.unwrap_or(0.0),
        p95_total_cpu_ms: hw6_latency.total_dual_p95.unwrap_or(f64::INFINITY),
    };
    let hw5_selection = select_stereo_frontend(&hw5_ngf_stats, &hw5_dual_stats);

    // Pass 4B: Per-trial verdicts routed through the HW-5 selected front-end,
    // HW-3 deny-only attack accounting, HW-4 BPCER, HW-7 rail-stratified telemetry,
    // and scalar JSONL record assembly.
    let mut records = Vec::with_capacity(trials.len());
    let mut hw3_counts = Hw3AttackCounts::default();
    let mut bonafide_dr2 = Vec::new();
    let mut attack_dr2 = Vec::new();
    let mut vinyl_flat_dr2 = Vec::new();
    let mut vinyl_cotton_dr2 = Vec::new();
    let mut tripod_bonafide_sr = Vec::new();
    let mut tripod_vinyl_sr = Vec::new();
    let mut phone_kappa = Vec::new();
    let mut bonafide_kappa = Vec::new();

    let mut hw4_bpcer_spoofs = 0usize;
    let mut hw4_bpcer_total = 0usize;
    let mut hw4_indoor_abstains = 0usize;
    let mut hw4_indoor_total = 0usize;
    let mut hw4_glasses_spoofs = 0usize;
    let mut hw4_glasses_total = 0usize;
    let mut hw4_noglasses_spoofs = 0usize;
    let mut hw4_noglasses_total = 0usize;
    let mut hw4_led_errs = Vec::new();

    let mut hw5_seq_high_noise_abstains = 0usize;
    let mut hw5_seq_false_stereo_spoofs = 0usize;
    let mut hw5_seq_evaluated = 0usize;
    let mut hw5_seq_skews = Vec::new();

    let mut hw7 = Hw7Summary::default();
    let mut alt_9tap_unclipped = Vec::new();
    let mut roi_pre_bright: BTreeMap<u32, f32> = BTreeMap::new();
    let mut roi_post_bright: BTreeMap<u32, f32> = BTreeMap::new();

    let enroll_leds_ngf: Vec<[f32; 2]> = trials
        .iter()
        .zip(intermediates.iter())
        .filter(|(t, _)| t.manifest.stratum == Stratum::EnrollPool)
        .filter_map(|(_, it)| it.phot_ngf.as_ref().and_then(|p| p.led_pos_cm))
        .collect();
    let enroll_led_anchor_ngf = compute_enroll_led_anchor(&enroll_leds_ngf);
    let enroll_led_anchor_primary = if campaign.mode == CaptureMode::Concurrent
        && hw5_selection == StereoFrontendChoice::RgbMasterNgfEpipolar
    {
        enroll_led_anchor_ngf
    } else {
        enroll_led_anchor
    };

    for (trial, it) in trials.iter().zip(intermediates.iter()) {
        let m = &trial.manifest;
        let _dir_label = trial.trial_dir_name.as_str();
        let _schema_label = m.schema.as_str();
        let max_sub_burst_index = m
            .burst_frames
            .iter()
            .map(|bf| bf.sub_burst_index)
            .max()
            .unwrap_or(0);
        let _raw_hash_prefix = m
            .raw_gate_snapshot
            .as_ref()
            .map(|r| r.sha256_prefix_hex.as_str());
        let _burst_indices_checked = m
            .burst_frames
            .iter()
            .all(|bf| bf.index < m.burst_frames.len());

        let stereo_primary = select_primary_stereo(
            hw5_selection,
            it.stereo_ngf.as_ref(),
            it.stereo_dual.as_ref(),
        );
        let phot_primary = select_primary_photometry(
            m.mode,
            hw5_selection,
            it.phot_ngf.as_ref(),
            it.phot_ir_native.as_ref(),
        );
        let trial_led_offset_err_cm = match (
            enroll_led_anchor_primary,
            phot_primary.and_then(|p| p.led_pos_cm),
        ) {
            (Some(anchor), Some(led)) => led_offset_err_cm(led, anchor),
            _ => None,
        };
        let bulk_primary = select_primary_bulk(hw5_selection, it.bulk_eval.as_ref());
        let phase2_verdict = evaluate_phase2_verdict(
            m.mode,
            hw5_selection,
            it.ir_det.is_some(),
            it.rad.as_ref(),
            phot_primary,
            stereo_primary,
            bulk_primary,
        );
        let tripod_stereo = stereo_primary.or_else(|| {
            if m.mode == CaptureMode::Sequential {
                it.stereo_ngf
                    .as_ref()
                    .filter(|s| s.abstain_reason.is_none())
                    .or_else(|| {
                        it.stereo_dual
                            .as_ref()
                            .filter(|s| s.abstain_reason.is_none())
                    })
            } else {
                None
            }
        });

        let tot_ngf_ms = combine_stage_latencies(
            it.latency_rad_eval_ms,
            it.latency_phot_ngf_ms,
            it.latency_stereo_ngf_ms,
            it.latency_flat_cross_ms,
        );
        let tot_dual_ms = combine_stage_latencies(
            it.latency_rad_eval_ms,
            it.latency_phot_ms,
            it.latency_stereo_dual_ms,
            it.latency_flat_cross_ms,
        );

        if is_attack_stratum(m.stratum) {
            record_hw3_attack_verdict(&mut hw3_counts, m.stratum, phase2_verdict);
            if let Some(dr2) = phot_primary.and_then(|p| p.delta_r2_quad) {
                attack_dr2.push(f64::from(dr2));
                if m.stratum == Stratum::VinylFlat {
                    vinyl_flat_dr2.push(f64::from(dr2));
                } else if m.stratum == Stratum::VinylCotton {
                    vinyl_cotton_dr2.push(f64::from(dr2));
                }
            }
            if matches!(m.stratum, Stratum::PhoneOled | Stratum::PhoneLcd) {
                if let Some(kr) = it.bulk_eval.as_ref().and_then(|b| b.kappa_ratio) {
                    phone_kappa.push(kr);
                }
            }
        } else if m.stratum == Stratum::VinylTripod {
            if let Some(sr) = tripod_stereo.and_then(|s| s.s_relief) {
                tripod_vinyl_sr.push(sr);
            }
        } else if is_bonafide_eval_stratum(m.stratum) {
            hw4_bpcer_total += 1;
            if phase2_verdict == "spoof" {
                hw4_bpcer_spoofs += 1;
            }
            if is_indoor_bonafide_stratum(m.stratum) {
                hw4_indoor_total += 1;
                if phase2_verdict == "abstain" {
                    hw4_indoor_abstains += 1;
                }
            }
            if m.stratum == Stratum::BonafideGlasses {
                hw4_glasses_total += 1;
                if phase2_verdict == "spoof" {
                    hw4_glasses_spoofs += 1;
                }
            } else {
                hw4_noglasses_total += 1;
                if phase2_verdict == "spoof" {
                    hw4_noglasses_spoofs += 1;
                }
            }
            if let Some(err) = trial_led_offset_err_cm {
                hw4_led_errs.push(err);
            }
            if let Some(dr2) = phot_primary.and_then(|p| p.delta_r2_quad) {
                bonafide_dr2.push(f64::from(dr2));
            }
            if m.stratum == Stratum::BonafideFrontal {
                if let Some(sr) = tripod_stereo.and_then(|s| s.s_relief) {
                    tripod_bonafide_sr.push(sr);
                }
            }
            if let Some(kr) = it.bulk_eval.as_ref().and_then(|b| b.kappa_ratio) {
                bonafide_kappa.push(kr);
            }
        }

        if m.mode == CaptureMode::Sequential && is_bonafide_eval_stratum(m.stratum) {
            hw5_seq_evaluated += 1;
            hw5_seq_skews.push(m.ir.rgb_ir_skew_ms);
            let seq_high_noise = match stereo_primary {
                Some(s) => s.abstain_reason == Some(StereoAbstainReason::HighEpipolarNoise),
                None => {
                    it.stereo_ngf.as_ref().is_some_and(|s| {
                        s.abstain_reason == Some(StereoAbstainReason::HighEpipolarNoise)
                    }) || it.stereo_dual.as_ref().is_some_and(|s| {
                        s.abstain_reason == Some(StereoAbstainReason::HighEpipolarNoise)
                    })
                }
            };
            if seq_high_noise {
                hw5_seq_high_noise_abstains += 1;
            }
            if it.stereo_ngf.as_ref().is_some_and(is_stereo_spoof)
                || it.stereo_dual.as_ref().is_some_and(is_stereo_spoof)
            {
                hw5_seq_false_stereo_spoofs += 1;
            }
        }

        // HW-7 flat_cross accounting: separate ground-truth white_level == Some(_)
        // frames from white_level == None (#358 unknown-rail) telemetry.
        let total_plateau_flagged = it
            .total_plateau
            .is_some_and(|tp| tp.total_plateau_fail_closed);
        if let Some(fc) = it.flat_cross {
            let gt10 = fc.tight_bright_frac > IR_SATURATED_FRAC_MAX;
            let update_conf = |c: &mut Hw7Confusion| match (fc.tight_washout_flagged, gt10) {
                (true, true) => c.flagged_and_gt10 += 1,
                (true, false) => c.flagged_and_le10 += 1,
                (false, true) => c.unflagged_and_gt10 += 1,
                (false, false) => c.unflagged_and_le10 += 1,
            };
            update_conf(&mut hw7.overall_confusion);
            // Count HW-7 washout recall from the production flat_cross flag only;
            // the replay-only total-plateau diagnostic is reported separately.
            let recalled = fc.tight_washout_flagged;
            if let Some(sat) = it.sat_frac_true {
                if (0.03..=0.10).contains(&sat) {
                    update_conf(&mut hw7.mild_specular_confusion);
                }
                if is_indoor_bonafide_stratum(m.stratum)
                    && m.stratum != Stratum::BonafideGlasses
                    && sat <= 0.005
                {
                    hw7.indoor_unclipped_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.indoor_unclipped_fp += 1;
                    }
                    if let Some(a9) = it.alt_9tap_bright_frac {
                        alt_9tap_unclipped.push(f64::from(a9));
                    }
                }
                if m.stratum == Stratum::BonafideGlasses && sat < 0.02 {
                    hw7.glasses_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.glasses_fp += 1;
                    }
                }
                if matches!(
                    m.stratum,
                    Stratum::WindowBacklight | Stratum::BonafideWindow
                ) && sat <= 0.02
                {
                    hw7.window_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.window_face_fp += 1;
                    }
                    if fc.extended_backlight_flagged {
                        hw7.window_ext_detected += 1;
                    }
                }
                if sat > IR_SATURATED_FRAC_MAX {
                    hw7.true_washout_total += 1;
                    if recalled {
                        hw7.true_washout_recalled += 1;
                    }
                }
            } else {
                hw7.unknown_rail_total += 1;
                if fc.tight_washout_flagged {
                    hw7.unknown_rail_washout_flagged += 1;
                }
                if gt10 {
                    hw7.unknown_rail_gt10_count += 1;
                }
                if total_plateau_flagged {
                    hw7.unknown_rail_total_plateau_flagged += 1;
                }
                if is_indoor_bonafide_stratum(m.stratum) && m.stratum != Stratum::BonafideGlasses {
                    hw7.unknown_rail_indoor_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.unknown_rail_indoor_fp += 1;
                    }
                }
                if m.stratum == Stratum::BonafideGlasses {
                    hw7.unknown_rail_glasses_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.unknown_rail_glasses_fp += 1;
                    }
                }
                if matches!(
                    m.stratum,
                    Stratum::WindowBacklight | Stratum::BonafideWindow
                ) {
                    hw7.unknown_rail_window_total += 1;
                    if fc.tight_washout_flagged {
                        hw7.unknown_rail_window_face_fp += 1;
                    }
                    if fc.extended_backlight_flagged {
                        hw7.unknown_rail_window_ext_detected += 1;
                    }
                }
                if matches!(m.stratum, Stratum::CloseWashout | Stratum::Sunlight) {
                    hw7.unknown_rail_washout_stratum_total += 1;
                    if recalled {
                        hw7.unknown_rail_washout_stratum_recalled += 1;
                    }
                }
            }
            if m.stratum == Stratum::CloseWashout {
                match m.roi_phase {
                    RoiPhase::PreSettle => {
                        roi_pre_bright.insert(m.trial_index, fc.tight_bright_frac);
                    }
                    RoiPhase::PostSettle => {
                        roi_post_bright.insert(m.trial_index, fc.tight_bright_frac);
                    }
                    RoiPhase::None => {}
                }
            }
        }
        if total_plateau_flagged {
            hw7.total_plateau_flagged_count += 1;
        }

        records.push(TrialScalarRecord {
            stratum: m.stratum,
            trial_index: m.trial_index,
            mode: m.mode,
            roi_phase: m.roi_phase,
            chained_bursts: m.chained_bursts,
            ir_wire_pixel_format: m.ir.ir_wire_pixel_format,
            rgb_rotation: m.rgb.sensor_rotation,
            ir_rotation: m.ir.sensor_rotation,
            ir_metadata_crop: m.ir.ir_metadata_crop.clone(),
            white_level: m.ir.white_level,
            effective_white_level: it.effective_white_level,
            grey16_shift: m.ir.grey16_shift,
            metadata_inverted: m.ir.metadata_inverted,
            ambient_observed: m.ir.ambient_observed,
            camera_classified_frames: m.ir.camera_classified_frames,
            camera_lit_frames: m.ir.camera_lit_frames,
            burst_frame_count: m.burst_frames.len(),
            max_sub_burst_index,
            crf_method: m.crf_meta.as_ref().map(|c| c.method),
            crf_step_label: m.crf_meta.as_ref().map(|c| c.step_label.clone()),
            rgb_capture_duration_us: m
                .rgb
                .capture_end_offset_us
                .saturating_sub(m.rgb.capture_start_offset_us),
            rgb_ir_skew_ms: m.ir.rgb_ir_skew_ms,
            lit_mean: m.ir.lit_mean,
            ambient_mean: m.ir.ambient_mean,
            raw_snap_present: m.raw_gate_snapshot.is_some(),
            raw_snap_byte_len: m.raw_gate_snapshot.as_ref().map(|r| r.byte_len),
            face_detected_rgb: it.rgb_det.is_some(),
            face_detected_ir: it.ir_det.is_some(),
            center_edge_ratio: it.center_edge,
            sat_frac_true: it.sat_frac_true,
            sat_frac_sim_none: it.sat_frac_sim_none,
            tight_bright_frac: it.flat_cross.map(|f| f.tight_bright_frac),
            tight_dark_frac: it.flat_cross.map(|f| f.tight_dark_frac),
            extended_bright_frac: it.flat_cross.map(|f| f.extended_bright_frac),
            tight_washout_flagged: it.flat_cross.map(|f| f.tight_washout_flagged),
            extended_backlight_flagged: it.flat_cross.map(|f| f.extended_backlight_flagged),
            alt_9tap_bright_frac: it.alt_9tap_bright_frac,
            tight_total_flat_frac: it.total_plateau.map(|t| t.tight_total_flat_frac),
            total_plateau_fail_closed: it.total_plateau.map(|t| t.total_plateau_fail_closed),
            rad_abstain: it.rad.as_ref().and_then(|r| {
                r.quality
                    .abstain_reason
                    .map(|a| photometry_abstain_str(a).to_string())
            }),
            rad_kernel: it
                .rad
                .as_ref()
                .and_then(|r| r.quality.kernel.map(|k| lockin_kernel_str(k).to_string())),
            rad_norm_source: it
                .rad
                .as_ref()
                .map(|r| exposure_norm_str(r.quality.exposure_norm_source).to_string()),
            rad_skin_sat_frac: it.rad.as_ref().map(|r| r.quality.skin_saturated_frac),
            rad_strobe_cov_slope: it.rad.as_ref().map(|r| r.quality.strobe_cov_slope),
            rad_emissive_anomaly: it.rad.as_ref().map(|r| r.quality.emissive_display_anomaly),
            phot_ir_native_delta_r2_quad: it.phot_ir_native.as_ref().and_then(|p| p.delta_r2_quad),
            phot_ir_native_huber: it
                .phot_ir_native
                .as_ref()
                .and_then(|p| p.huber_loss_ratio_quad_over_3d),
            phot_ir_native_nasal: it
                .phot_ir_native
                .as_ref()
                .and_then(|p| p.nasal_err_ratio_2d_over_3d),
            phot_ir_native_abstain: it
                .phot_ir_native
                .as_ref()
                .and_then(|p| p.abstain_reason.map(|a| mesh_abstain_str(a).to_string())),
            phot_ngf_delta_r2_quad: it.phot_ngf.as_ref().and_then(|p| p.delta_r2_quad),
            phot_homog_delta_r2_quad: it.phot_homog.as_ref().and_then(|p| p.delta_r2_quad),
            led_offset_err_cm: trial_led_offset_err_cm,
            cross_spec_rho_iqr: it.cross_spec.and_then(|c| c.rho_rel_skin_iqr),
            cross_spec_brow_contrast: it.cross_spec.and_then(|c| c.rho_rel_brow_contrast),
            stereo_ngf_matches: it.ngf_matches.len(),
            stereo_ngf_s_relief: it.stereo_ngf.and_then(|s| s.s_relief),
            stereo_ngf_delta_bic_pp: it.stereo_ngf.and_then(|s| s.delta_bic_pp),
            stereo_ngf_sigma_perp_px: it.stereo_ngf.and_then(|s| s.sigma_perp_px),
            stereo_ngf_abstain: it
                .stereo_ngf
                .and_then(|s| s.abstain_reason.map(|a| stereo_abstain_str(a).to_string())),
            stereo_dual_matches: it.dual_matches.len(),
            stereo_dual_s_relief: it.stereo_dual.and_then(|s| s.s_relief),
            stereo_dual_delta_bic_pp: it.stereo_dual.and_then(|s| s.delta_bic_pp),
            stereo_dual_sigma_perp_px: it.stereo_dual.and_then(|s| s.sigma_perp_px),
            stereo_dual_abstain: it
                .stereo_dual
                .and_then(|s| s.abstain_reason.map(|a| stereo_abstain_str(a).to_string())),
            bulk_kappa_ratio: it.bulk_eval.and_then(|b| b.kappa_ratio),
            pad_ir_p_fake: it.pad_ir_p_fake,
            pad_vit_p_spoof: it.pad_vit_p_spoof,
            phase2_verdict,
            latency_total_ngf_ms: tot_ngf_ms,
            latency_total_dual_ms: tot_dual_ms,
        });
    }

    for (idx, pre) in &roi_pre_bright {
        if let Some(post) = roi_post_bright.get(idx) {
            hw7.roi_settle_pairs += 1;
            if post < pre {
                hw7.roi_settle_monotonic_drops += 1;
            }
        } else {
            hw7.roi_settle_incomplete_pairs += 1;
        }
    }
    for idx in roi_post_bright.keys() {
        if !roi_pre_bright.contains_key(idx) {
            hw7.roi_settle_incomplete_pairs += 1;
        }
    }
    hw7.alt_9tap_max_unclipped = alt_9tap_unclipped.iter().copied().reduce(f64::max);

    let hw3_phot_auc = roc_auc(&bonafide_dr2, &attack_dr2);
    let hw3_stereo_auc = select_stereo_auc(hw5_selection, ngf_auc, dual_auc);
    let hw3_tripod_stereo_auc = roc_auc(&tripod_bonafide_sr, &tripod_vinyl_sr);
    let hw3_cotton_shift = match (median_f64(&vinyl_cotton_dr2), median_f64(&vinyl_flat_dr2)) {
        (Some(c), Some(f)) => Some((c - f).abs()),
        _ => None,
    };
    let hw3_phone_kappa_sep = roc_auc(&phone_kappa, &bonafide_kappa);

    let hw4_led_err_p95_cm = quantile_f64(&hw4_led_errs, 0.95);
    let hw4_glasses_bpcer_delta = if hw4_glasses_total > 0 && hw4_noglasses_total > 0 {
        let g = (hw4_glasses_spoofs as f64) / (hw4_glasses_total as f64);
        let ng = (hw4_noglasses_spoofs as f64) / (hw4_noglasses_total as f64);
        Some((g - ng).abs())
    } else {
        None
    };

    let hw3_pass = evaluate_hw3_pass(
        campaign.mode,
        hw3_counts,
        hw3_phot_auc,
        hw3_stereo_auc,
        hw3_tripod_stereo_auc,
        hw3_cotton_shift,
    );

    let hw4_pass = evaluate_hw4_pass(
        hw4_bpcer_total,
        hw4_bpcer_spoofs,
        hw4_indoor_total,
        hw4_indoor_abstains,
        hw4_glasses_bpcer_delta,
    );

    let hw5_pass = match campaign.mode {
        CaptureMode::Concurrent => hw5_selection != StereoFrontendChoice::SubThresholdBaseline,
        CaptureMode::Sequential => hw5_seq_evaluated > 0 && hw5_seq_false_stereo_spoofs == 0,
    };

    let hw6_status = evaluate_hw6_status(
        args.profile_latency,
        campaign.mode,
        hw5_selection,
        &hw6_latency,
    );
    let hw7_pass = evaluate_hw7_pass(&hw7);
    let hw7_effective_white_levels = collect_distinct_effective_white_levels(
        intermediates.iter().map(|it| it.effective_white_level),
    );

    Ok(CampaignReportData {
        campaign,
        n_subjects: args.n_subjects,
        records,
        hw1,
        hw2,
        hw3_pass,
        hw4_pass,
        hw5_pass,
        hw6_status,
        hw7_pass,
        hw3_attacks_accepted: hw3_counts.attacks_accepted,
        hw3_attacks_abstained: hw3_counts.attacks_abstained,
        hw3_attacks_total: hw3_counts.attacks_total,
        hw3_vinyl_accepted: hw3_counts.vinyl_accepted,
        hw3_vinyl_abstained: hw3_counts.vinyl_abstained,
        hw3_vinyl_total: hw3_counts.vinyl_total,
        hw3_phot_auc,
        hw3_stereo_auc,
        hw3_tripod_stereo_auc,
        hw3_cotton_shift,
        hw3_phone_kappa_sep,
        hw4_bpcer_spoofs,
        hw4_bpcer_total,
        hw4_indoor_abstains,
        hw4_indoor_total,
        hw4_led_err_p95_cm,
        hw4_glasses_bpcer_delta,
        hw5_ngf_stats,
        hw5_dual_stats,
        hw5_selection,
        hw5_seq_high_noise_abstains,
        hw5_seq_false_stereo_spoofs,
        hw5_seq_evaluated,
        hw5_seq_skew_p50_ms: median_f64(&hw5_seq_skews),
        hw5_torr_gric_margin: stereo_calib.torr_gric.map(|g| g.margin_h_minus_f),
        hw5_fundamental_sampson_rms_px: stereo_calib.fundamental.map(|f| f.sampson_rms_px),
        hw5_fundamental_dlt_s7_s8: stereo_calib.fundamental.map(|f| f.dlt_s7_over_s8),
        hw6_latency,
        hw7,
        hw7_effective_white_levels,
    })
}

// ---------------------------------------------------------------------------
// ADR-0008 Share-Safe Scalar Export & Output Sanitizer
// ---------------------------------------------------------------------------

const FORBIDDEN_BIOMETRIC_TOKENS: [&str; 5] =
    ["pixels", "landmarks", "embedding", "payload", "serial"];
const FORBIDDEN_PATH_TOKENS: [&str; 5] = [
    "/home/",
    "/dev/video",
    "/mnt/",
    "/media/",
    "/var/lib/irlume",
];

fn sanitize_share_safe_tag(raw: &str, extra_canaries: &[&str]) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return "redacted".to_string();
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains('/')
        || low.contains('\\')
        || low.contains("sn-")
        || low.contains("sn_")
        || FORBIDDEN_BIOMETRIC_TOKENS.iter().any(|t| low.contains(t))
        || FORBIDDEN_PATH_TOKENS.iter().any(|t| low.contains(t))
        || extra_canaries
            .iter()
            .filter(|c| !c.is_empty())
            .any(|c| trimmed.contains(c) || (c.len() >= 5 && low.contains(&c.to_ascii_lowercase())))
    {
        return "redacted".to_string();
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        trimmed.to_string()
    } else {
        "redacted".to_string()
    }
}

fn sanitize_schema_tag(raw: &str, extra_canaries: &[&str]) -> String {
    let trimmed = raw.trim();
    if trimmed == BUNDLE_SCHEMA_V1 {
        let low = trimmed.to_ascii_lowercase();
        let blocked = FORBIDDEN_BIOMETRIC_TOKENS.iter().any(|t| low.contains(t))
            || FORBIDDEN_PATH_TOKENS.iter().any(|t| low.contains(t))
            || extra_canaries.iter().filter(|c| !c.is_empty()).any(|c| {
                trimmed.contains(c) || (c.len() >= 5 && low.contains(&c.to_ascii_lowercase()))
            });
        if !blocked {
            return BUNDLE_SCHEMA_V1.to_string();
        }
    }
    "redacted".to_string()
}

fn is_distinctive_runtime_token(tok: &str) -> bool {
    let t = tok.trim();
    if t.len() < 5 || t.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let low = t.to_ascii_lowercase();
    if BUNDLE_SCHEMA_V1.to_ascii_lowercase().contains(&low) {
        return false;
    }
    const BENIGN_REPORT_VOCAB: &[&str] = &[
        "audit",
        "bpcer",
        "burst",
        "chart",
        "count",
        "cross",
        "delta",
        "drops",
        "false",
        "frame",
        "front",
        "gamma",
        "guard",
        "homog",
        "index",
        "jsonl",
        "kappa",
        "label",
        "level",
        "linux",
        "local",
        "match",
        "media",
        "model",
        "multi",
        "pairs",
        "phase",
        "phone",
        "range",
        "ratio",
        "scope",
        "share",
        "shift",
        "sigma",
        "slope",
        "spoof",
        "stage",
        "stats",
        "suite",
        "sweep",
        "tight",
        "total",
        "trial",
        "valid",
        "value",
        "vinyl",
        "white",
        "models",
        "irlume",
        "campaign",
        "campaigns",
        "capture",
        "captures",
        "replay",
        "phase2",
        "phase2b",
        "report",
        "reports",
        "output",
        "outputs",
        "summary",
        "export",
        "exports",
        "target",
        "release",
        "debug",
        "examples",
        "crates",
        "private",
        "bundles",
        "trials",
        "qualification",
        "hardware",
        "camera",
        "cameras",
        "linear",
        "window",
        "moving",
        "glasses",
        "sunlight",
        "indoor",
        "sequential",
        "concurrent",
        "stratum",
        "schema",
        "driver",
        "kernel",
        "baseline",
        "default",
        "system",
        "shared",
        "storage",
        "backup",
        "backups",
        "workdir",
        "workspace",
        "ubuntu",
        "fedora",
        "debian",
        "localhost",
    ];
    !BENIGN_REPORT_VOCAB.iter().any(|&w| low == w)
}

fn push_unique_canary(out: &mut Vec<String>, cand: &str) {
    let trimmed = cand.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

fn collect_runtime_canaries(
    raw_paths: &[&Path],
    canonical_paths: &[&Path],
    home_env: Option<&str>,
    user_env: Option<&str>,
    hostname: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    for p in canonical_paths {
        let s = p.to_string_lossy();
        let trimmed = s.trim();
        if trimmed.len() >= 6 && trimmed.contains('/') && trimmed != BUNDLE_SCHEMA_V1 {
            push_unique_canary(&mut out, trimmed);
        }
    }
    for p in raw_paths {
        let s = p.to_string_lossy();
        let trimmed = s.trim();
        // Only add raw CLI strings when >= 6 chars and path-like ('/'), avoiding
        // relative tokens such as "." or "models" that collide with fixed report prose.
        if trimmed.len() >= 6 && trimmed.contains('/') && trimmed != BUNDLE_SCHEMA_V1 {
            push_unique_canary(&mut out, trimmed);
        }
        if let Ok(canon) = fs::canonicalize(p) {
            let cs = canon.to_string_lossy();
            let ctrim = cs.trim();
            if ctrim.len() >= 6 && ctrim.contains('/') && ctrim != BUNDLE_SCHEMA_V1 {
                push_unique_canary(&mut out, ctrim);
            }
        }
    }
    if let Some(home) = home_env {
        let h = home.trim();
        if h.len() >= 6 && h.contains('/') {
            push_unique_canary(&mut out, h);
        }
    }
    if let Some(user) = user_env {
        if is_distinctive_runtime_token(user) {
            push_unique_canary(&mut out, user);
        }
    }
    if let Some(host) = hostname {
        if is_distinctive_runtime_token(host) {
            push_unique_canary(&mut out, host);
        }
    }
    out
}

fn sanitize_vid_pid(raw: &str, extra_canaries: &[&str]) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() == 9
        && bytes[4] == b':'
        && bytes[..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..].iter().all(u8::is_ascii_hexdigit)
    {
        sanitize_share_safe_tag(&raw.to_ascii_lowercase(), extra_canaries)
    } else {
        "0000:0000".to_string()
    }
}

/// Fail closed if share-safe output contains any forbidden biometric key,
/// absolute host/device path, or runtime canary token.
fn audit_share_safe_text(text: &str, extra_canaries: &[&str]) -> Result<(), String> {
    let low = text.to_ascii_lowercase();
    for tok in FORBIDDEN_BIOMETRIC_TOKENS {
        if low.contains(tok) {
            return Err(format!(
                "ADR-0008 audit refused output containing forbidden token '{tok}'"
            ));
        }
    }
    for tok in FORBIDDEN_PATH_TOKENS {
        if low.contains(tok) {
            return Err(format!(
                "ADR-0008 audit refused output containing forbidden path prefix '{tok}'"
            ));
        }
    }
    for &canary in extra_canaries {
        if canary.is_empty() {
            continue;
        }
        if text.contains(canary)
            || (canary.len() >= 5 && low.contains(&canary.to_ascii_lowercase()))
        {
            return Err(
                "ADR-0008 audit refused output containing runtime canary token".to_string(),
            );
        }
    }
    Ok(())
}

fn validate_share_safe_jsonl(jsonl: &str) -> Result<(), String> {
    for (line_idx, line) in jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("invalid JSONL on line {}: {e}", line_idx + 1))?;
        let Some(obj) = val.as_object() else {
            return Err(format!("JSONL line {} is not a JSON object", line_idx + 1));
        };
        for (k, v) in obj {
            let k_low = k.to_ascii_lowercase();
            for fk in FORBIDDEN_BIOMETRIC_TOKENS {
                if k_low.contains(fk) {
                    return Err(format!("forbidden JSONL key '{k}'"));
                }
            }
            if !(v.is_null() || v.is_boolean() || v.is_number() || v.is_string()) {
                return Err(format!(
                    "JSONL key '{k}' on line {} must be scalar, got non-scalar value",
                    line_idx + 1
                ));
            }
        }
    }
    Ok(())
}

fn json_opt_f32(v: Option<f32>) -> Value {
    match v {
        Some(x) if x.is_finite() => json!(f64::from(x)),
        _ => Value::Null,
    }
}

fn json_opt_f64(v: Option<f64>) -> Value {
    match v {
        Some(x) if x.is_finite() => json!(x),
        _ => Value::Null,
    }
}

fn fmt_opt_f64(v: Option<f64>, decimals: usize) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.decimals$}"),
        _ => "n/a".to_string(),
    }
}

fn fmt_pass(pass: bool) -> &'static str {
    if pass {
        "PASS"
    } else {
        "FAIL"
    }
}

fn crf_model_str(m: InverseCrfModel) -> String {
    match m {
        InverseCrfModel::Linear => "Linear".to_string(),
        InverseCrfModel::SrgbPiecewise => "SrgbPiecewise".to_string(),
        InverseCrfModel::PowerGamma { gamma } => format!("PowerGamma({gamma:.3})"),
    }
}

fn build_share_safe_exports(
    report: &CampaignReportData,
    extra_canaries: &[&str],
) -> Result<(String, String), String> {
    let camera_tag = sanitize_share_safe_tag(&report.campaign.camera_tag, extra_canaries);
    let vid_pid = sanitize_vid_pid(&report.campaign.vid_pid, extra_canaries);
    let driver = sanitize_share_safe_tag(&report.campaign.driver, extra_canaries);
    let kernel = sanitize_share_safe_tag(&report.campaign.kernel, extra_canaries);
    let git_sha = sanitize_share_safe_tag(&report.campaign.git_sha, extra_canaries);
    let created_utc = sanitize_share_safe_tag(&report.campaign.created_utc, extra_canaries);
    let schema = sanitize_schema_tag(&report.campaign.schema, extra_canaries);

    let mut jsonl = String::new();
    for r in &report.records {
        let crop_tag = sanitize_share_safe_tag(&r.ir_metadata_crop, extra_canaries);
        let step_tag = r
            .crf_step_label
            .as_deref()
            .map(|s| sanitize_share_safe_tag(s, extra_canaries));
        let mut obj = serde_json::Map::new();
        let mut put = |k: &str, v: Value| {
            obj.insert(k.to_string(), v);
        };
        put("schema", json!(schema));
        put("camera_tag", json!(camera_tag));
        put("vid_pid", json!(vid_pid));
        put("stratum", json!(r.stratum.as_str()));
        put("trial_index", json!(r.trial_index));
        put("mode", json!(r.mode.as_str()));
        put("roi_phase", json!(r.roi_phase.as_str()));
        put("chained_bursts", json!(r.chained_bursts));
        put(
            "ir_wire_format",
            json!(raw_pixel_format_str(r.ir_wire_pixel_format)),
        );
        put("rgb_rotation", json!(sensor_rotation_str(r.rgb_rotation)));
        put("ir_rotation", json!(sensor_rotation_str(r.ir_rotation)));
        put("ir_metadata_crop", json!(crop_tag));
        put("white_level", json!(r.white_level));
        put("effective_white_level", json!(r.effective_white_level));
        put("grey16_shift", json!(r.grey16_shift));
        put("metadata_inverted", json!(r.metadata_inverted));
        put("ambient_observed", json!(r.ambient_observed));
        put(
            "camera_classified_frames",
            json!(r.camera_classified_frames),
        );
        put("camera_lit_frames", json!(r.camera_lit_frames));
        put("burst_frame_count", json!(r.burst_frame_count));
        put("max_sub_burst_index", json!(r.max_sub_burst_index));
        put("crf_method", json!(r.crf_method.map(CrfMethod::as_str)));
        put("crf_step_label", json!(step_tag));
        put("rgb_capture_duration_us", json!(r.rgb_capture_duration_us));
        put("rgb_ir_skew_ms", json_opt_f64(Some(r.rgb_ir_skew_ms)));
        put("lit_mean", json_opt_f32(Some(r.lit_mean)));
        put("ambient_mean", json_opt_f32(Some(r.ambient_mean)));
        put("raw_snap_present", json!(r.raw_snap_present));
        put("raw_snap_byte_len", json!(r.raw_snap_byte_len));
        put("face_detected_rgb", json!(r.face_detected_rgb));
        put("face_detected_ir", json!(r.face_detected_ir));
        put("center_edge_ratio", json_opt_f32(r.center_edge_ratio));
        put("sat_frac_true", json_opt_f32(r.sat_frac_true));
        put("sat_frac_sim_none", json_opt_f32(r.sat_frac_sim_none));
        put("tight_bright_frac", json_opt_f32(r.tight_bright_frac));
        put("tight_dark_frac", json_opt_f32(r.tight_dark_frac));
        put("extended_bright_frac", json_opt_f32(r.extended_bright_frac));
        put("tight_washout_flagged", json!(r.tight_washout_flagged));
        put(
            "extended_backlight_flagged",
            json!(r.extended_backlight_flagged),
        );
        put("alt_9tap_bright_frac", json_opt_f32(r.alt_9tap_bright_frac));
        put(
            "tight_total_flat_frac",
            json_opt_f32(r.tight_total_flat_frac),
        );
        put(
            "total_plateau_fail_closed",
            json!(r.total_plateau_fail_closed),
        );
        put("rad_abstain", json!(r.rad_abstain));
        put("rad_kernel", json!(r.rad_kernel));
        put("rad_norm_source", json!(r.rad_norm_source));
        put("rad_skin_sat_frac", json_opt_f32(r.rad_skin_sat_frac));
        put("rad_strobe_cov_slope", json_opt_f32(r.rad_strobe_cov_slope));
        put("rad_emissive_anomaly", json!(r.rad_emissive_anomaly));
        put(
            "phot_ir_native_delta_r2_quad",
            json_opt_f32(r.phot_ir_native_delta_r2_quad),
        );
        put("phot_ir_native_huber", json_opt_f32(r.phot_ir_native_huber));
        put("phot_ir_native_nasal", json_opt_f32(r.phot_ir_native_nasal));
        put("phot_ir_native_abstain", json!(r.phot_ir_native_abstain));
        put(
            "phot_ngf_delta_r2_quad",
            json_opt_f32(r.phot_ngf_delta_r2_quad),
        );
        put(
            "phot_homog_delta_r2_quad",
            json_opt_f32(r.phot_homog_delta_r2_quad),
        );
        put("led_offset_err_cm", json_opt_f64(r.led_offset_err_cm));
        put("cross_spec_rho_iqr", json_opt_f32(r.cross_spec_rho_iqr));
        put(
            "cross_spec_brow_contrast",
            json_opt_f32(r.cross_spec_brow_contrast),
        );
        put("stereo_ngf_matches", json!(r.stereo_ngf_matches));
        put("stereo_ngf_s_relief", json_opt_f64(r.stereo_ngf_s_relief));
        put(
            "stereo_ngf_delta_bic_pp",
            json_opt_f64(r.stereo_ngf_delta_bic_pp),
        );
        put(
            "stereo_ngf_sigma_perp_px",
            json_opt_f64(r.stereo_ngf_sigma_perp_px),
        );
        put("stereo_ngf_abstain", json!(r.stereo_ngf_abstain));
        put("stereo_dual_matches", json!(r.stereo_dual_matches));
        put("stereo_dual_s_relief", json_opt_f64(r.stereo_dual_s_relief));
        put(
            "stereo_dual_delta_bic_pp",
            json_opt_f64(r.stereo_dual_delta_bic_pp),
        );
        put(
            "stereo_dual_sigma_perp_px",
            json_opt_f64(r.stereo_dual_sigma_perp_px),
        );
        put("stereo_dual_abstain", json!(r.stereo_dual_abstain));
        put("bulk_kappa_ratio", json_opt_f64(r.bulk_kappa_ratio));
        put("pad_ir_p_fake", json_opt_f32(r.pad_ir_p_fake));
        put("pad_vit_p_spoof", json_opt_f32(r.pad_vit_p_spoof));
        put("phase2_verdict", json!(r.phase2_verdict));
        put("latency_total_ngf_ms", json_opt_f64(r.latency_total_ngf_ms));
        put(
            "latency_total_dual_ms",
            json_opt_f64(r.latency_total_dual_ms),
        );
        let line = serde_json::to_string(&Value::Object(obj))
            .map_err(|e| format!("failed to format JSONL record: {e}"))?;
        jsonl.push_str(&line);
        jsonl.push('\n');
    }

    let (atk_lo, atk_hi) =
        clopper_pearson_95(report.hw3_attacks_accepted, report.hw3_attacks_total);
    let (vin_lo, vin_hi) = clopper_pearson_95(report.hw3_vinyl_accepted, report.hw3_vinyl_total);
    let (bpc_lo, bpc_hi) = clopper_pearson_95(report.hw4_bpcer_spoofs, report.hw4_bpcer_total);
    let (abs_lo, abs_hi) = clopper_pearson_95(report.hw4_indoor_abstains, report.hw4_indoor_total);

    let mut md = String::new();
    let _ = writeln!(md, "# Phase 2B Attended Hardware Qualification Report");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Schema:** `{schema}` (expected `{BUNDLE_SCHEMA_V1}`)"
    );
    let _ = writeln!(md, "- **Camera Tag:** `{camera_tag}` (`{vid_pid}`)");
    let _ = writeln!(
        md,
        "- **Capture Schedule:** `{}`",
        report.campaign.mode.as_str()
    );
    let _ = writeln!(md, "- **Driver / Kernel:** `{driver}` / `{kernel}`");
    let _ = writeln!(
        md,
        "- **Git SHA / Created UTC:** `{git_sha}` / `{created_utc}`"
    );
    let _ = writeln!(md, "- **Trials Evaluated:** `{}`", report.records.len());
    let _ = writeln!(
        md,
        "- **Subject Count (`n_subjects`):** `{}`",
        report.n_subjects
    );
    if report.n_subjects == 1 {
        let _ = writeln!(
            md,
            "- **Scope Disclosure:** Single-subject campaign (`n_subjects = 1`); report discloses single-subject scope alongside Gate 2.2 synthetic reflectance sweep rather than claiming multi-subject population fairness."
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## Gate Summary (`HW-1` through `HW-7`)");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Gate | Domain | Status | Key Metric |");
    let _ = writeln!(md, "| :--- | :--- | :---: | :--- |");
    let _ = writeln!(
        md,
        "| **HW-1** | UVC CRF Calibration | **{}** | model `{}`, range `{:?}`, pedestal `{:.3}` |",
        fmt_pass(report.hw1.pass),
        crf_model_str(report.hw1.selected_model),
        report.hw1.selected_range,
        report.hw1.selected_pedestal,
    );
    let _ = writeln!(
        md,
        "| **HW-2** | CaptureStats & Strobe Sync | **{}** | aligned `{}/{}` (mismatched `{}`), passed `{}/{}`, r(0) `{}`, res_cs `{}`, inverted `{}` |",
        fmt_pass(report.hw2.pass),
        report.hw2.lag_aligned_trials,
        report.hw2.valid_lag_trials,
        report.hw2.lag_mismatched_trials,
        report.hw2.passed_lag_trials,
        report.hw2.ae_sync_trials,
        fmt_opt_f64(report.hw2.median_r_lit_0, 4),
        fmt_opt_f64(report.hw2.median_res_capture_stats, 4),
        report.hw2.inverted_detected_count,
    );
    let _ = writeln!(
        md,
        "| **HW-3** | 2D Presentation Attack Suite | **{}** | attacks `{}/{}` (abstained `{}`, 95% CI `[{:.2}%, {:.2}%]`), vinyl `{}/{}` (abstained `{}`, 95% CI `[{:.2}%, {:.2}%]`), phot AUC `{}` |",
        fmt_pass(report.hw3_pass),
        report.hw3_attacks_accepted,
        report.hw3_attacks_total,
        report.hw3_attacks_abstained,
        atk_lo * 100.0,
        atk_hi * 100.0,
        report.hw3_vinyl_accepted,
        report.hw3_vinyl_total,
        report.hw3_vinyl_abstained,
        vin_lo * 100.0,
        vin_hi * 100.0,
        fmt_opt_f64(report.hw3_phot_auc, 4),
    );
    let _ = writeln!(
        md,
        "| **HW-4** | Bona-Fide BPCER & Abstention | **{}** | BPCER `{}/{}` (95% CI `[{:.2}%, {:.2}%]`), indoor abstain `{}/{}` (95% CI `[{:.2}%, {:.2}%]`), LED p95 `{}` cm (diagnostic) |",
        fmt_pass(report.hw4_pass),
        report.hw4_bpcer_spoofs,
        report.hw4_bpcer_total,
        bpc_lo * 100.0,
        bpc_hi * 100.0,
        report.hw4_indoor_abstains,
        report.hw4_indoor_total,
        abs_lo * 100.0,
        abs_hi * 100.0,
        fmt_opt_f64(report.hw4_led_err_p95_cm, 3),
    );
    let _ = writeln!(
        md,
        "| **HW-5** | Stereo Front-End Selection | **{}** | selected `{}`, Torr GRIC margin `{}` |",
        fmt_pass(report.hw5_pass),
        report.hw5_selection.as_str(),
        fmt_opt_f64(report.hw5_torr_gric_margin, 2),
    );
    let _ = writeln!(
        md,
        "| **HW-6** | CPU Latency & LK Convergence | **{}** | status `{}` (`pass={}`), NGF total p50/p95 `{}/{}` ms, Dual total p50/p95 `{}/{}` ms, LK `{}/{}` |",
        report.hw6_status.as_str(),
        report.hw6_status.as_str(),
        report.hw6_status.is_pass(),
        fmt_opt_f64(report.hw6_latency.total_ngf_p50, 2),
        fmt_opt_f64(report.hw6_latency.total_ngf_p95, 2),
        fmt_opt_f64(report.hw6_latency.total_dual_p50, 2),
        fmt_opt_f64(report.hw6_latency.total_dual_p95, 2),
        report.hw6_latency.lk_converged,
        report.hw6_latency.lk_tested,
    );
    let _ = writeln!(
        md,
        "| **HW-7** | Option A flat_cross & #358 | **{}** | indoor FP `{}/{}`, glasses FP `{}/{}`, washout recall `{}/{}`, unknown-rail `{}`, 100%-clip guard `{}` |",
        fmt_pass(report.hw7_pass),
        report.hw7.indoor_unclipped_fp,
        report.hw7.indoor_unclipped_total,
        report.hw7.glasses_fp,
        report.hw7.glasses_total,
        report.hw7.true_washout_recalled,
        report.hw7.true_washout_total,
        report.hw7.unknown_rail_total,
        report.hw7.total_plateau_flagged_count,
    );
    let _ = writeln!(md);

    let _ = writeln!(md, "## HW-1 & HW-2 Radiometry Details");
    let _ = writeln!(md);
    if let Some(ref s) = report.hw1.strobe_fit {
        let _ = writeln!(
            md,
            "- **Strobe Superposition (`n={}`):** gamma_hat=`{:.3}`, CV=`{}`, eps_amb(raw/lin/g2.2/fit)=`{}/{}/{}/{}`, ambient_ratio=`{}`",
            s.sample_count,
            s.gamma_hat,
            fmt_opt_f64(s.cv_active, 4),
            fmt_opt_f64(s.eps_amb_raw_u8, 4),
            fmt_opt_f64(s.eps_amb_linear, 4),
            fmt_opt_f64(s.eps_amb_gamma_2_2, 4),
            fmt_opt_f64(s.eps_amb_fitted, 4),
            fmt_opt_f64(s.ambient_ratio, 2),
        );
    }
    if let Some(ref c) = report.hw1.chart_fit {
        let _ = writeln!(
            md,
            "- **Greyscale Chart (`n={}`):** gamma_hat=`{:.3}`, R^2=`{}`, residual_rms=`{}`, pedestal=`{:.3}`",
            c.sample_count,
            c.gamma_hat,
            fmt_opt_f64(c.r2, 5),
            fmt_opt_f64(c.residual_rms, 5),
            c.black_pedestal,
        );
    }
    if let Some(ref m) = report.hw1.manual_fit {
        let _ = writeln!(
            md,
            "- **Manual Exposure (`n={}`):** gamma_hat=`{:.3}`, R^2=`{}`, residual_rms=`{}`",
            m.sample_count,
            m.gamma_hat,
            fmt_opt_f64(m.r2, 5),
            fmt_opt_f64(m.residual_rms, 5),
        );
    }
    let _ = writeln!(
        md,
        "- **HW-2 Lag Cross-Correlation:** diagnostic=`{}`, valid=`{}/{}`, aligned=`{}/{}`, mismatched=`{}`, lag_sync_verified=`{}`, passed=`{}/{}`, r(-1)=`{}`, r(0)=`{}`, r(+1)=`{}`, residual(CaptureStats/Border/Uncomp)=`{}/{}/{}`, phase_alt_ae=`{}`, metadata_inverted=`{}`",
        report.hw2.last_diagnostic.as_str(),
        report.hw2.valid_lag_trials,
        report.hw2.ae_sync_trials,
        report.hw2.lag_aligned_trials,
        report.hw2.valid_lag_trials,
        report.hw2.lag_mismatched_trials,
        report.hw2.lag_sync_verified,
        report.hw2.passed_lag_trials,
        report.hw2.ae_sync_trials,
        fmt_opt_f64(report.hw2.median_r_lit_m1, 4),
        fmt_opt_f64(report.hw2.median_r_lit_0, 4),
        fmt_opt_f64(report.hw2.median_r_lit_p1, 4),
        fmt_opt_f64(report.hw2.median_res_capture_stats, 4),
        fmt_opt_f64(report.hw2.median_res_border_only, 4),
        fmt_opt_f64(report.hw2.median_res_uncompensated, 4),
        report.hw2.phase_alternating_count,
        report.hw2.inverted_detected_count,
    );
    let _ = writeln!(
        md,
        "- **HW-3 / HW-4 Aux:** stereo_auc=`{}`, tripod_stereo_auc=`{}`, cotton_shift=`{}`, phone_kappa_auc=`{}`, glasses_bpcer_delta=`{}`",
        fmt_opt_f64(report.hw3_stereo_auc, 4),
        fmt_opt_f64(report.hw3_tripod_stereo_auc, 4),
        fmt_opt_f64(report.hw3_cotton_shift, 4),
        fmt_opt_f64(report.hw3_phone_kappa_sep, 4),
        fmt_opt_f64(report.hw4_glasses_bpcer_delta, 4),
    );
    let _ = writeln!(
        md,
        "- **Track 2.2 Active Joint Deny Rule (ADR-0050):** `delta_r2_quad < {TRACK22_DENY_MAX_DELTA_R2_QUAD:.2} && huber_loss_ratio_quad_over_3d < {TRACK22_DENY_MAX_HUBER_RATIO:.2}` (qualified across 5 active-IR cameras / 568 live frames / 72 flat+curved spoofs; fail-neutral on abstention).",
    );
    let _ = writeln!(
        md,
        "- **HW-4 LED Offset Diagnostic Note:** Single-frame `led_offset_err_cm` (`p95 = {}` cm) is reported as diagnostic telemetry rather than a hard HW-4 gate because eyeglasses and working-distance changes introduce wide single-frame LED position scatter even when `delta_r2_quad` separates live vs vinyl cleanly (campaign phot `ROC-AUC = {}`; 2026-12-28 two-camera dev-set `ROC-AUC = 1.0000`).",
        fmt_opt_f64(report.hw4_led_err_p95_cm, 3),
        fmt_opt_f64(report.hw3_phot_auc, 4),
    );
    let _ = writeln!(md);

    let _ = writeln!(
        md,
        "## HW-5 Stereo Front-End Duel (`DualFaceMesh` vs `RgbMasterNgfEpipolar`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Front-End | Match Rate (>=40) | Median Matches | Flat-Vinyl |S_relief| | Genuine-vs-Vinyl AUC | Bias Gap (sigma) | Total CPU p95 (ms) |"
    );
    let _ = writeln!(
        md,
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |"
    );
    let _ = writeln!(
        md,
        "| `RgbMasterNgfEpipolar` | {:.2}% | {:.1} | {} | {:.4} | {:.2} | {} |",
        report.hw5_ngf_stats.valid_match_rate * 100.0,
        report.hw5_ngf_stats.median_match_count,
        fmt_opt_f64(
            report
                .hw5_ngf_stats
                .flat_vinyl_abs_s_relief_median
                .is_finite()
                .then_some(report.hw5_ngf_stats.flat_vinyl_abs_s_relief_median),
            3
        ),
        report.hw5_ngf_stats.genuine_vs_vinyl_auc,
        report.hw5_ngf_stats.bias_gap_sigma,
        fmt_opt_f64(Some(report.hw5_ngf_stats.p95_total_cpu_ms), 2),
    );
    let _ = writeln!(
        md,
        "| `DualFaceMesh` | {:.2}% | {:.1} | {} | {:.4} | {:.2} | {} |",
        report.hw5_dual_stats.valid_match_rate * 100.0,
        report.hw5_dual_stats.median_match_count,
        fmt_opt_f64(
            report
                .hw5_dual_stats
                .flat_vinyl_abs_s_relief_median
                .is_finite()
                .then_some(report.hw5_dual_stats.flat_vinyl_abs_s_relief_median),
            3
        ),
        report.hw5_dual_stats.genuine_vs_vinyl_auc,
        report.hw5_dual_stats.bias_gap_sigma,
        fmt_opt_f64(Some(report.hw5_dual_stats.p95_total_cpu_ms), 2),
    );
    let _ = writeln!(
        md,
        "- **Selected Front-End:** `{}` (sequential `HighEpipolarNoise` abstains: `{}/{}`, false stereo spoofs: `{}`, median skew: `{}` ms, F Sampson RMS: `{}` px, DLT s7/s8: `{}`)",
        report.hw5_selection.as_str(),
        report.hw5_seq_high_noise_abstains,
        report.hw5_seq_evaluated,
        report.hw5_seq_false_stereo_spoofs,
        fmt_opt_f64(report.hw5_seq_skew_p50_ms, 2),
        fmt_opt_f64(report.hw5_fundamental_sampson_rms_px, 3),
        fmt_opt_f64(report.hw5_fundamental_dlt_s7_s8, 3),
    );
    let _ = writeln!(md);

    let _ = writeln!(md, "## HW-6 Release-Mode CPU Latency & LK Convergence");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Stage | p50 (ms) | p95 (ms) |\n| :--- | :---: | :---: |\n\
         | Track 2.1 Radiometry (N=3) | {} | {} |\n\
         | Track 2.1 Radiometry (N=8) | {} | {} |\n\
         | Track 2.2 Mesh Photometry | {} | {} |\n\
         | Track 2.3 Stereo (NGF) | {} | {} |\n\
         | Track 2.3 Stereo (DualMesh) | {} | {} |\n\
         | Track 2.4 flat_cross | {} | {} |\n\
         | Total NGF Path (evaluated burst) | {} | {} |\n\
         | Total DualMesh Path (evaluated burst) | {} | {} |",
        fmt_opt_f64(report.hw6_latency.rad_n3_p50, 2),
        fmt_opt_f64(report.hw6_latency.rad_n3_p95, 2),
        fmt_opt_f64(report.hw6_latency.rad_n8_p50, 2),
        fmt_opt_f64(report.hw6_latency.rad_n8_p95, 2),
        fmt_opt_f64(report.hw6_latency.phot_p50, 2),
        fmt_opt_f64(report.hw6_latency.phot_p95, 2),
        fmt_opt_f64(report.hw6_latency.stereo_ngf_p50, 2),
        fmt_opt_f64(report.hw6_latency.stereo_ngf_p95, 2),
        fmt_opt_f64(report.hw6_latency.stereo_dual_p50, 2),
        fmt_opt_f64(report.hw6_latency.stereo_dual_p95, 2),
        fmt_opt_f64(report.hw6_latency.flat_cross_p50, 2),
        fmt_opt_f64(report.hw6_latency.flat_cross_p95, 2),
        fmt_opt_f64(report.hw6_latency.total_ngf_p50, 2),
        fmt_opt_f64(report.hw6_latency.total_ngf_p95, 2),
        fmt_opt_f64(report.hw6_latency.total_dual_p50, 2),
        fmt_opt_f64(report.hw6_latency.total_dual_p95, 2),
    );
    let _ = writeln!(
        md,
        "- **HW-6 Status:** `{}` (`pass={}`)",
        report.hw6_status.as_str(),
        report.hw6_status.is_pass(),
    );
    let _ = writeln!(
        md,
        "- **LK Alignment Convergence (Moving Stratum):** `{}/{}` bursts converged (median displacement `{}` px)",
        report.hw6_latency.lk_converged,
        report.hw6_latency.lk_tested,
        fmt_opt_f64(report.hw6_latency.lk_median_disp_px, 2),
    );
    let _ = writeln!(md);

    let _ = writeln!(
        md,
        "## HW-7 `#358` Graduation Confusion Matrix & 100%-Clipped Diagnostic"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Regime | `flagged & >10%` | `flagged & <=10%` | `unflagged & >10%` | `unflagged & <=10%` |"
    );
    let _ = writeln!(md, "| :--- | :---: | :---: | :---: | :---: |");
    let _ = writeln!(
        md,
        "| Mild Specular (`3%-10%`) | {} | {} | {} | {} |",
        report.hw7.mild_specular_confusion.flagged_and_gt10,
        report.hw7.mild_specular_confusion.flagged_and_le10,
        report.hw7.mild_specular_confusion.unflagged_and_gt10,
        report.hw7.mild_specular_confusion.unflagged_and_le10,
    );
    let _ = writeln!(
        md,
        "| All Evaluated Frames | {} | {} | {} | {} |",
        report.hw7.overall_confusion.flagged_and_gt10,
        report.hw7.overall_confusion.flagged_and_le10,
        report.hw7.overall_confusion.unflagged_and_gt10,
        report.hw7.overall_confusion.unflagged_and_le10,
    );
    let _ = writeln!(
        md,
        "- **Window Backlight:** face washout `{}/{}` (extended backlight detected `{}/{}`)",
        report.hw7.window_face_fp,
        report.hw7.window_total,
        report.hw7.window_ext_detected,
        report.hw7.window_total,
    );
    let _ = writeln!(
        md,
        "- **ADR-0048 ROI Settle Monotonicity:** `{}/{}` completed pre/post pairs dropped `tight_bright_frac` (`{}` incomplete pairs)",
        report.hw7.roi_settle_monotonic_drops,
        report.hw7.roi_settle_pairs,
        report.hw7.roi_settle_incomplete_pairs,
    );
    let _ = writeln!(
        md,
        "- **Option C3 `--alt-9tap` Max Unclipped:** `{}` | **100%-Clipped Total-Plateau Guard Flagged:** `{}`",
        fmt_opt_f64(report.hw7.alt_9tap_max_unclipped, 5),
        report.hw7.total_plateau_flagged_count,
    );
    let eff_rail_str = format_effective_white_levels(&report.hw7_effective_white_levels);
    let _ = writeln!(
        md,
        "- **Effective Ground-Truth ISP Rail (`saturated_frac_of`):** `{eff_rail_str}`"
    );
    let _ = writeln!(
        md,
        "- **#358 Unknown-Rail (`white_level == None`) Telemetry:** total `{}`, washout_flagged `{}`, bright_gt10 `{}`, 100%-clip guard `{}`, indoor FP `{}/{}`, glasses FP `{}/{}`, window face FP `{}/{}` (ext `{}/{}`), washout-stratum recall `{}/{}`",
        report.hw7.unknown_rail_total,
        report.hw7.unknown_rail_washout_flagged,
        report.hw7.unknown_rail_gt10_count,
        report.hw7.unknown_rail_total_plateau_flagged,
        report.hw7.unknown_rail_indoor_fp,
        report.hw7.unknown_rail_indoor_total,
        report.hw7.unknown_rail_glasses_fp,
        report.hw7.unknown_rail_glasses_total,
        report.hw7.unknown_rail_window_face_fp,
        report.hw7.unknown_rail_window_total,
        report.hw7.unknown_rail_window_ext_detected,
        report.hw7.unknown_rail_window_total,
        report.hw7.unknown_rail_washout_stratum_recalled,
        report.hw7.unknown_rail_washout_stratum_total,
    );

    validate_share_safe_jsonl(&jsonl)?;
    audit_share_safe_text(&jsonl, extra_canaries)?;
    audit_share_safe_text(&md, extra_canaries)?;
    Ok((jsonl, md))
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }
    let args = parse_cli_args(&raw_args)?;
    let canon_campaign = validate_local_private_dir(&args.campaign, false)?;
    let (campaign, trials) = load_campaign_trials(&canon_campaign)?;
    let mut models = ReplayModels::load(
        &args.models,
        args.pad_ir.as_deref(),
        args.pad_vit.as_deref(),
    )?;

    let report = analyze_campaign(campaign, &trials, &mut models, &args)?;

    let mut raw_paths: Vec<&Path> = vec![args.campaign.as_path(), args.models.as_path()];
    if let Some(ref p) = args.pad_ir {
        raw_paths.push(p.as_path());
    }
    if let Some(ref p) = args.pad_vit {
        raw_paths.push(p.as_path());
    }
    let canonical_paths = [canon_campaign.as_path()];
    let home_env = std::env::var("HOME").ok();
    let user_env = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("LOGNAME").ok());
    let hostname = fs::read_to_string("/etc/hostname").ok();
    let owned_canaries = collect_runtime_canaries(
        &raw_paths,
        &canonical_paths,
        home_env.as_deref(),
        user_env.as_deref(),
        hostname.as_deref(),
    );
    let canary_refs: Vec<&str> = owned_canaries.iter().map(String::as_str).collect();

    let (jsonl, md) = build_share_safe_exports(&report, &canary_refs)?;
    fs::write(&args.out_jsonl, jsonl.as_bytes())
        .map_err(|e| format!("failed to write --out-jsonl: {e}"))?;
    fs::write(&args.out_md, md.as_bytes()).map_err(|e| format!("failed to write --out-md: {e}"))?;

    println!(
        "phase2_hw_replay complete: trials={} hw1={} hw2={} hw3={} hw4={} hw5={} hw6={} hw7={}",
        report.records.len(),
        fmt_pass(report.hw1.pass),
        fmt_pass(report.hw2.pass),
        fmt_pass(report.hw3_pass),
        fmt_pass(report.hw4_pass),
        fmt_pass(report.hw5_pass),
        report.hw6_status.as_str(),
        fmt_pass(report.hw7_pass),
    );
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("phase2_hw_replay error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use irlume_camera::compute_oriented_bright_plateau_mask;
    use irlume_camera::flat_cross::evaluate_oriented_flat_cross_saturation;
    use irlume_vision::radiometry::{
        align_burst_frame_same_phase, demodulate_strobe_burst, BurstCaptureStats, BurstFrameInput,
        BurstIllumination, InverseCrfLut, RadiometricQuality, StrobeDemodContext,
        DEFAULT_MAX_BRACKET_SPAN_US,
    };
    use irlume_vision::stereo::{
        evaluate_plane_plus_parallax, EpipoleDirection, StereoAbstainReason, StereoMatch,
    };
    use serde_json::Value;

    use crate::bundle_reader::load_campaign_trials;
    use crate::bundle_writer::{write_campaign_manifest, write_trial_bundle};
    use crate::phase2_hw_common::{
        sha256_prefix_hex, validate_local_private_dir, CaptureStatsManifest, IrFrameManifest,
        RawSnapshotMeta, RgbFrameManifest, RoiPhase, TrialManifest, BUNDLE_SCHEMA_V1, IR_BURST_DIR,
    };

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct PrivateTempDir {
        path: PathBuf,
    }

    impl PrivateTempDir {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir()
                .join(format!("irlume-phase2-hw-replay-test-{label}-{pid}-{seq}"));
            let _ = fs::remove_dir_all(&path);
            DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create mode-0700 test tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for PrivateTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn encode_synthetic_u8(linear: f64, model: InverseCrfModel, range: CodeRange) -> f64 {
        let l = linear.clamp(0.0, 1.0);
        let u = match model {
            InverseCrfModel::Linear => l,
            InverseCrfModel::SrgbPiecewise => {
                if l <= 0.003_130_8 {
                    l * 12.92
                } else {
                    1.055 * l.powf(1.0 / 2.4) - 0.055
                }
            }
            InverseCrfModel::PowerGamma { gamma } => l.powf(1.0 / f64::from(gamma)),
        };
        let (black, white) = match range {
            CodeRange::Full0To255 => (0.0_f64, 255.0_f64),
            CodeRange::Limited16To235 => (16.0_f64, 235.0_f64),
        };
        (black + u.clamp(0.0, 1.0) * (white - black))
            .round()
            .clamp(0.0, 255.0)
    }

    fn make_burst_frame(
        index: usize,
        illumination: BurstIllumination,
        exposure_100ns: Option<u64>,
        iso: Option<u32>,
        timestamp_us: u64,
        stream_epoch: u64,
        mean_luma: f64,
    ) -> BurstFrameManifest {
        BurstFrameManifest {
            index,
            sub_burst_index: (index / 4) as u32,
            file: format!("{IR_BURST_DIR}/frame_{index:02}.pgm"),
            illumination,
            capture_stats: Some(CaptureStatsManifest {
                exposure_time_100ns: exposure_100ns,
                iso_speed: iso,
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
            timestamp_us,
            clock: "Monotonic".to_string(),
            source: "EndOfFrame".to_string(),
            stream_epoch,
            discontinuity: false,
            mean_luma,
            is_gate_frame: index == 0,
        }
    }

    fn textured_face_u8(w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0u8; (w as usize) * (h as usize)];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let v = 80u32 + ((x * 7 + y * 13 + (x ^ y) * 3) as u32 % 40);
                out[y * (w as usize) + x] = v as u8;
            }
        }
        out
    }

    fn synth_moving_face_sample(x: f64, y: f64, active: bool) -> u8 {
        let cx = 80.0_f64;
        let cy = 62.0_f64;
        let dx = (x - cx) / 34.0;
        let dy = (y - cy) / 40.0;
        let r2 = dx * dx + dy * dy;
        let envelope = (-1.1 * r2).exp();
        let texture = 0.55
            + 0.16 * ((x - cx) * 0.28).sin() * ((y - cy) * 0.24).cos()
            + 0.12 * ((x - cx) * 0.53 + (y - cy) * 0.41).cos()
            + 0.08 * ((x - cx) * 0.17 - (y - cy) * 0.37).sin();
        let ambient = 0.12 + 0.18 * envelope * texture;
        let strobe = if active {
            0.42 * envelope * texture
        } else {
            0.0
        };
        ((ambient + strobe).clamp(0.0, 0.92) * 255.0).round() as u8
    }

    #[test]
    fn hw1_crf_fitter_recovers_strobe_superposition_greyscale_chart_and_manual() {
        let cases = [
            (InverseCrfModel::Linear, 1.0_f64, CodeRange::Full0To255),
            (
                InverseCrfModel::PowerGamma { gamma: 2.2 },
                2.2_f64,
                CodeRange::Full0To255,
            ),
            (
                InverseCrfModel::PowerGamma { gamma: 1.8 },
                1.8_f64,
                CodeRange::Full0To255,
            ),
            (
                InverseCrfModel::PowerGamma { gamma: 2.2 },
                2.2_f64,
                CodeRange::Limited16To235,
            ),
        ];

        // 1. Strobe superposition across 3.67x ambient shift (codes strictly in 30..=215)
        // at both locked exposure (e_m = 1.0) and varying CaptureStats (e_m in [0.5..1.5]).
        let ambient_levels = [0.12_f64, 0.19, 0.27, 0.36, 0.44];
        let active_step = 0.20_f64;
        let varied_exposures = [0.60_f64, 0.85, 1.00, 1.25, 1.45];

        for &(model, gamma_true, range) in &cases {
            let locked_pairs: Vec<StrobeCrfPair> = ambient_levels
                .iter()
                .map(|&amb| {
                    let i_dark = encode_synthetic_u8(amb, model, range);
                    let i_lit = encode_synthetic_u8(amb + active_step, model, range);
                    assert!(
                        (30.0..=215.0).contains(&i_dark) && (30.0..=215.0).contains(&i_lit),
                        "expected codes in 30..=215, got dark={i_dark} lit={i_lit}"
                    );
                    StrobeCrfPair {
                        i_dark,
                        i_lit,
                        e_dark: 1.0,
                        e_lit: 1.0,
                    }
                })
                .collect();

            let fit = fit_crf_strobe_superposition(&locked_pairs, range)
                .expect("locked strobe superposition fit");
            assert!(
                (fit.gamma_hat - gamma_true).abs() <= 0.05,
                "locked strobe gamma mismatch for {model:?}/{range:?}: got {}, expected {gamma_true}",
                fit.gamma_hat
            );
            assert!(
                fit.eps_amb_fitted.is_some_and(|e| e < 0.08),
                "fitted eps_amb should be < 0.08: {fit:?}"
            );
            assert!(fit.pass, "HW-1 locked strobe fit should pass: {fit:?}");
            if (gamma_true - 2.2).abs() < 1e-6 {
                assert!(
                    fit.eps_amb_raw_u8.is_some_and(|e| e > 0.25),
                    "raw u8 eps_amb must exceed 0.25 at gamma=2.2: {fit:?}"
                );
            }

            let varied_pairs: Vec<StrobeCrfPair> = ambient_levels
                .iter()
                .zip(varied_exposures.iter())
                .map(|(&amb, &e_m)| {
                    let i_dark = encode_synthetic_u8(e_m * amb * 0.65, model, range);
                    let i_lit = encode_synthetic_u8(e_m * (amb + active_step) * 0.65, model, range);
                    StrobeCrfPair {
                        i_dark,
                        i_lit,
                        e_dark: e_m,
                        e_lit: e_m,
                    }
                })
                .collect();
            let fit_var = fit_crf_strobe_superposition(&varied_pairs, range)
                .expect("varying CaptureStats strobe fit");
            assert!(
                (fit_var.gamma_hat - gamma_true).abs() <= 0.05,
                "varied exposure strobe gamma mismatch for {model:?}/{range:?}: got {}, expected {gamma_true}",
                fit_var.gamma_hat
            );
            assert!(
                fit_var.eps_amb_fitted.is_some_and(|e| e < 0.08),
                "varied fitted eps_amb should be < 0.08: {fit_var:?}"
            );

            // Phase-alternating AE: distinct Lit and Dark exposures (e_lit=1.0, e_dark=0.8)
            // must recover gamma_true accurately rather than biasing a linear camera to ~0.73.
            let alternating_pairs: Vec<StrobeCrfPair> = ambient_levels
                .iter()
                .map(|&amb| {
                    let e_dark = 0.80;
                    let e_lit = 1.00;
                    let i_dark = encode_synthetic_u8(e_dark * amb, model, range);
                    let i_lit = encode_synthetic_u8(e_lit * (amb + active_step), model, range);
                    StrobeCrfPair {
                        i_dark,
                        i_lit,
                        e_dark,
                        e_lit,
                    }
                })
                .collect();
            let fit_alt = fit_crf_strobe_superposition(&alternating_pairs, range)
                .expect("phase-alternating AE strobe fit");
            assert!(
                (fit_alt.gamma_hat - gamma_true).abs() <= 0.05,
                "phase-alternating AE strobe gamma mismatch for {model:?}/{range:?}: got {}, expected {gamma_true}",
                fit_alt.gamma_hat
            );
            assert!(
                fit_alt.eps_amb_fitted.is_some_and(|e| e < 0.08),
                "phase-alternating AE fitted eps_amb should be < 0.08: {fit_alt:?}"
            );
        }

        // 2. Greyscale 6-patch chart with per-frame random AE multiplier k_t in [0.6, 1.4].
        let reflectances = [0.10_f64, 0.22, 0.36, 0.52, 0.72, 0.92];
        let frame_multipliers = [0.62_f64, 0.95, 1.00, 1.32];
        for &(model, gamma_true, range) in &cases {
            for &k_t in &frame_multipliers {
                let scale = k_t * 0.68;
                let samples: Vec<(f64, f64)> = reflectances
                    .iter()
                    .map(|&r| (encode_synthetic_u8(scale * r, model, range), r))
                    .collect();
                let fit = fit_crf_chart_or_manual(&samples, range).expect("greyscale chart fit");
                assert!(
                    (fit.gamma_hat - gamma_true).abs() <= 0.05,
                    "chart gamma mismatch for {model:?}/{range:?} k={k_t}: got {}, expected {gamma_true}",
                    fit.gamma_hat
                );
                assert!(
                    fit.r2.is_some_and(|r2| r2 >= 0.999),
                    "chart R^2 must be >= 0.999: {fit:?}"
                );
                assert!(fit.pass);
            }
        }

        // 3. Manual exposure sweep across [5_000..30_000] 100ns units.
        let exposures_100ns = [5_000_f64, 10_000.0, 15_000.0, 20_000.0, 25_000.0, 30_000.0];
        for &(model, gamma_true, range) in &cases {
            let samples: Vec<(f64, f64)> = exposures_100ns
                .iter()
                .map(|&t| (encode_synthetic_u8(t / 35_000.0, model, range), t))
                .collect();
            let fit = fit_crf_chart_or_manual(&samples, range).expect("manual exposure fit");
            assert!(
                (fit.gamma_hat - gamma_true).abs() <= 0.05,
                "manual exposure gamma mismatch for {model:?}/{range:?}: got {}, expected {gamma_true}",
                fit.gamma_hat
            );
            assert!(
                fit.r2.is_some_and(|r2| r2 >= 0.999),
                "manual exposure R^2 must be >= 0.999: {fit:?}"
            );
            assert!(fit.pass);
        }
    }

    #[test]
    fn hw2_capture_stats_lag_correlator_passes_lag0_catches_lag1_and_guards_degenerates() {
        let exp_pattern: [u64; 16] = [
            10_000, 10_000, 10_000, 20_000, 20_000, 10_000, 10_000, 10_000, 20_000, 20_000, 20_000,
            10_000, 10_000, 20_000, 10_000, 20_000,
        ];
        let base_amb = 25.0_f64;
        let base_act = 55.0_f64;

        let lag0_frames: Vec<BurstFrameManifest> = (0..16)
            .map(|k| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                let scale = (exp_pattern[k] as f64) / 10_000.0;
                let luma = if illum == BurstIllumination::Lit {
                    scale * (base_amb + base_act)
                } else {
                    scale * base_amb
                };
                make_burst_frame(
                    k,
                    illum,
                    Some(exp_pattern[k]),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    luma,
                )
            })
            .collect();
        let res0 = evaluate_capture_stats_lag(&lag0_frames);
        assert_eq!(res0.diagnostic, LagDiagnostic::Valid);
        let r0 = res0.r_lit[2].expect("r_lit(0)");
        let rm1 = res0.r_lit[1].expect("r_lit(-1)");
        let rp1 = res0.r_lit[3].expect("r_lit(+1)");
        assert!(r0 > 0.99, "expected r(0) > 0.99, got {r0}");
        assert!(
            r0 > rp1 + 0.15,
            "expected r(0) > r(+1) + 0.15: {r0} vs {rp1}"
        );
        assert!(
            r0 > rm1 + 0.15,
            "expected r(0) > r(-1) + 0.15: {r0} vs {rm1}"
        );
        assert!(res0.hw2_lag_passed);
        let res_cs = res0
            .active_residual_capture_stats
            .expect("CaptureStats active residual");
        let res_unc = res0
            .active_residual_uncompensated
            .expect("Uncompensated active residual");
        assert!(
            res_cs < 0.05,
            "expected CaptureStats residual < 0.05, got {res_cs}"
        );
        assert!(
            res_cs < res_unc,
            "expected CaptureStats residual ({res_cs}) < Uncompensated ({res_unc})"
        );

        // Injected +1-frame raw sensor lag: luma[k] tracks e[k + 1].
        let lag1_frames: Vec<BurstFrameManifest> = (0..16)
            .map(|k| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                let e_eff = (exp_pattern[(k + 1).min(15)] as f64) / 10_000.0;
                let luma = if illum == BurstIllumination::Lit {
                    e_eff * (base_amb + base_act)
                } else {
                    e_eff * base_amb
                };
                make_burst_frame(
                    k,
                    illum,
                    Some(exp_pattern[k]),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    luma,
                )
            })
            .collect();
        let res1 = evaluate_capture_stats_lag(&lag1_frames);
        let r1_zero = res1.r_lit[2].expect("r_lit(0) on +1 lag");
        let r1_plus1 = res1.r_lit[3].expect("r_lit(+1) on +1 lag");
        assert!(
            r1_plus1 > 0.99,
            "expected r(+1) > 0.99 on injected +1 lag, got {r1_plus1}"
        );
        assert!(
            r1_zero < 0.50,
            "expected r(0) < 0.50 on injected +1 lag, got {r1_zero}"
        );
        assert!(
            !res1.hw2_lag_passed,
            "injected +1-frame raw sensor lag must fail HW-2"
        );

        // Constant exposure guard (zero NaN/inf).
        let const_frames: Vec<BurstFrameManifest> = (0..16)
            .map(|k| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                make_burst_frame(
                    k,
                    illum,
                    Some(10_000),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    if illum == BurstIllumination::Lit {
                        80.0
                    } else {
                        25.0
                    },
                )
            })
            .collect();
        let res_const = evaluate_capture_stats_lag(&const_frames);
        assert_eq!(res_const.diagnostic, LagDiagnostic::ConstantExposure);
        assert!(!res_const.hw2_lag_passed);
        for v in res_const.r_lit.iter().chain(res_const.r_dark.iter()) {
            assert!(v.is_none_or(f64::is_finite));
        }

        // Pitch-dark frames (luma == 0.0 < 5.0).
        let dark_frames: Vec<BurstFrameManifest> = (0..16)
            .map(|k| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                make_burst_frame(
                    k,
                    illum,
                    Some(exp_pattern[k]),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    0.0,
                )
            })
            .collect();
        let res_dark = evaluate_capture_stats_lag(&dark_frames);
        assert_eq!(res_dark.diagnostic, LagDiagnostic::DarkFloorBelowThreshold);
        assert!(!res_dark.hw2_lag_passed);
        for v in res_dark.r_lit.iter().chain(res_dark.r_dark.iter()) {
            assert!(v.is_none_or(f64::is_finite));
        }

        // Timestamp gap (dt_us = 100_000 > 1.5 * 33_333) splits contiguous segments.
        let mut gap_frames = lag0_frames.clone();
        for f in &mut gap_frames[8..] {
            f.timestamp_us += 100_000;
        }
        let res_gap = evaluate_capture_stats_lag(&gap_frames);
        assert_eq!(res_gap.segment_count, 2);
        assert_eq!(res_gap.longest_segment_len, 8);
        assert_eq!(
            res_gap.diagnostic,
            LagDiagnostic::InsufficientContiguousFrames
        );
        assert!(!res_gap.hw2_lag_passed);

        // Stream epoch bump also splits contiguous segments.
        let mut epoch_frames = lag0_frames;
        for f in &mut epoch_frames[8..] {
            f.stream_epoch = 2;
        }
        let res_epoch = evaluate_capture_stats_lag(&epoch_frames);
        assert_eq!(res_epoch.segment_count, 2);
        assert_eq!(res_epoch.longest_segment_len, 8);
        assert!(!res_epoch.hw2_lag_passed);

        // metadata_inverted == true with burst_frames: [] counted cleanly by evaluate_campaign_hw2.
        let inv_bundle = LoadedTrialBundle {
            trial_dir_name: "trial_001".to_string(),
            manifest: TrialManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                stratum: Stratum::AeSync,
                trial_index: 1,
                roi_phase: RoiPhase::None,
                roi_apply_outcome: None,
                chained_bursts: 1,
                crf_meta: None,
                mode: CaptureMode::Concurrent,
                rgb: RgbFrameManifest {
                    width: 8,
                    height: 8,
                    sensor_rotation: SensorRotation::Deg0,
                    capture_start_offset_us: 0,
                    capture_end_offset_us: 100,
                },
                ir: IrFrameManifest {
                    width: 8,
                    height: 8,
                    sensor_rotation: SensorRotation::Deg0,
                    ir_metadata_crop: "none".to_string(),
                    ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                    white_level: Some(255),
                    grey16_shift: None,
                    metadata_inverted: true,
                    ambient_observed: true,
                    camera_classified_frames: 4,
                    camera_lit_frames: 2,
                    gate_index: None,
                    lit_mean: 40.0,
                    ambient_mean: 90.0,
                    rgb_ir_skew_ms: 1.0,
                },
                raw_gate_snapshot: None,
                burst_frames: Vec::new(),
            },
            rgb: vec![0u8; 8 * 8 * 3],
            ir_gate: vec![0u8; 8 * 8],
            burst_pixels: Vec::new(),
            raw_gate: None,
        };
        let camp_hw2 = evaluate_campaign_hw2(&[inv_bundle], None);
        assert_eq!(camp_hw2.inverted_detected_count, 1);
    }

    #[test]
    fn hw3_hw4_hw5_clopper_pearson_led_anchor_and_sequential_skew_abstention() {
        let (lo_0_95, hi_0_95) = clopper_pearson_95(0, 95);
        assert_eq!(lo_0_95, 0.0);
        assert!(
            (0.037..=0.0382).contains(&hi_0_95),
            "unexpected CP(0, 95) upper: {hi_0_95}"
        );

        let (lo_0_30, hi_0_30) = clopper_pearson_95(0, 30);
        assert_eq!(lo_0_30, 0.0);
        assert!(
            (0.115..=0.116).contains(&hi_0_30),
            "unexpected CP(0, 30) upper: {hi_0_30}"
        );

        let (lo_0_60, hi_0_60) = clopper_pearson_95(0, 60);
        assert_eq!(lo_0_60, 0.0);
        assert!(
            (0.059..=0.060).contains(&hi_0_60),
            "unexpected CP(0, 60) upper: {hi_0_60}"
        );

        let (lo_1_60, hi_1_60) = clopper_pearson_95(1, 60);
        assert!(
            lo_1_60 > 0.0 && lo_1_60 < 0.0167,
            "unexpected CP(1, 60) lower: {lo_1_60}"
        );
        assert!(
            hi_1_60 > 0.0167 && hi_1_60 < 0.090,
            "unexpected CP(1, 60) upper: {hi_1_60}"
        );

        let enroll_leds = [
            [1.0_f32, -2.0],
            [1.2, -1.8],
            [1.4, -2.2],
            [8.0, 5.0],
            [1.1, -2.1],
        ];
        let anchor = compute_enroll_led_anchor(&enroll_leds).expect("enroll LED anchor");
        assert!((anchor[0] - 1.2).abs() < 1e-5);
        assert!((anchor[1] - (-2.0)).abs() < 1e-5);
        let err_cm = led_offset_err_cm([1.5, -1.6], anchor).expect("led offset err");
        let expected_err = (0.3_f64).hypot(0.4);
        assert!((err_cm - expected_err).abs() < 1e-5);

        let strong_ngf = FrontendStats {
            valid_match_rate: 0.97,
            median_match_count: 84.0,
            flat_vinyl_abs_s_relief_median: 0.9,
            genuine_vs_vinyl_auc: 0.995,
            bias_gap_sigma: 5.0,
            p95_total_cpu_ms: 4.2,
        };
        let strong_dual = FrontendStats {
            valid_match_rate: 0.98,
            median_match_count: 180.0,
            flat_vinyl_abs_s_relief_median: 1.8,
            genuine_vs_vinyl_auc: 0.99,
            bias_gap_sigma: 4.2,
            p95_total_cpu_ms: 8.5,
        };
        assert_eq!(
            select_stereo_frontend(&strong_ngf, &strong_dual),
            StereoFrontendChoice::RgbMasterNgfEpipolar
        );

        let weak_ngf = FrontendStats {
            valid_match_rate: 0.88,
            ..strong_ngf
        };
        assert_eq!(
            select_stereo_frontend(&weak_ngf, &strong_dual),
            StereoFrontendChoice::DualFaceMesh
        );

        let slow_ngf = FrontendStats {
            p95_total_cpu_ms: 5.5,
            ..strong_ngf
        };
        assert_eq!(
            select_stereo_frontend(&slow_ngf, &strong_dual),
            StereoFrontendChoice::DualFaceMesh
        );

        let weak_dual = FrontendStats {
            bias_gap_sigma: 2.2,
            ..strong_dual
        };
        assert_eq!(
            select_stereo_frontend(&weak_ngf, &weak_dual),
            StereoFrontendChoice::SubThresholdBaseline
        );

        let iod_ir = 100.0_f64;
        let epipole = EpipoleDirection::UnitDir([1.0, 0.0]);
        let mut skewed_matches = Vec::new();
        for i in 0..60usize {
            let row = (i / 10) as f64;
            let col = (i % 10) as f64;
            let u = 120.0 + col * 14.0;
            let v = 90.0 + row * 14.0;
            let is_nose = (3..=6).contains(&(i % 10)) && (2..=3).contains(&(i / 10));
            let relief = if is_nose { 2.5 } else { 0.0 };
            let perp_skew = if i % 2 == 0 { 12.0 } else { -12.0 };
            skewed_matches.push(StereoMatch {
                vertex_id: Some(i as u16),
                rgb_xy: [u, v],
                ir_xy: [u + 8.0 + relief * 1.5, v + perp_skew],
                canon_relief_cm: relief,
                weight: 1.0,
            });
        }
        let skew_eval = evaluate_plane_plus_parallax(&skewed_matches, epipole, iod_ir, None, None);
        assert_eq!(
            skew_eval.abstain_reason,
            Some(StereoAbstainReason::HighEpipolarNoise),
            "handheld sequential skew must abstain with HighEpipolarNoise: {skew_eval:?}"
        );
        assert_eq!(
            primary_photometry_sampling_for_mode(CaptureMode::Sequential),
            PrimaryPhotometrySampling::IrNativeMesh
        );
    }

    #[test]
    fn hw6_moving_and_saturated_burst_lk_alignment_and_n3_n8_window_slicing() {
        let root = PrivateTempDir::new("hw6-moving");
        let camp_dir = validate_local_private_dir(&root.path().join("camp"), true)
            .expect("create private campaign dir");

        let campaign = CampaignManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            camera_tag: "nexigo_n930w".to_string(),
            vid_pid: "3443:c803".to_string(),
            driver: "uvcvideo".to_string(),
            kernel: "6.15.0-arch1-1".to_string(),
            mode: CaptureMode::Concurrent,
            git_sha: "aa2df42d".to_string(),
            created_utc: "2026-12-28T06:00:00Z".to_string(),
        };
        write_campaign_manifest(&camp_dir, &campaign).expect("write campaign.json");

        let (w, h) = (160u32, 120u32);
        let face_bbox = [36.0_f32, 20.0, 124.0, 104.0];

        let mut burst_frames = Vec::with_capacity(16);
        let mut burst_pixels = Vec::with_capacity(16);
        for k in 0..16usize {
            let illum = if k % 2 == 0 {
                BurstIllumination::Lit
            } else {
                BurstIllumination::Dark
            };
            let shift_x = if k >= 2 { 3.0_f64 } else { 0.0_f64 };
            let mut img = vec![0u8; (w * h) as usize];
            let mut sum = 0u64;
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let is_forehead_clip = (22..36).contains(&y)
                        && ((52.0 + shift_x)..(108.0 + shift_x)).contains(&(x as f64));
                    let v = if is_forehead_clip && illum == BurstIllumination::Lit {
                        255
                    } else {
                        synth_moving_face_sample(
                            x as f64 - shift_x,
                            y as f64,
                            illum == BurstIllumination::Lit,
                        )
                    };
                    img[y * (w as usize) + x] = v;
                    sum += u64::from(v);
                }
            }
            let mean_luma = (sum as f64) / ((w * h) as f64);
            burst_frames.push(make_burst_frame(
                k,
                illum,
                Some(10_000),
                Some(100),
                2_000_000 + (k as u64) * 33_333,
                1,
                mean_luma,
            ));
            burst_pixels.push(img);
        }

        let stride_bytes = (w as usize) * 2 + 16;
        let mut raw_payload = vec![0u8; stride_bytes * (h as usize)];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let is_forehead_clip = (22..36).contains(&y) && (52..108).contains(&x);
                let val10: u16 = if is_forehead_clip {
                    1023
                } else {
                    u16::from(burst_pixels[0][y * (w as usize) + x]) * 4
                };
                let off = y * stride_bytes + x * 2;
                let le = val10.to_le_bytes();
                raw_payload[off] = le[0];
                raw_payload[off + 1] = le[1];
            }
        }
        let raw_meta = RawSnapshotMeta {
            pixel: RawIrPixelFormat::Grey16,
            width: w,
            height: h,
            stride_bytes,
            byte_len: raw_payload.len(),
            sha256_prefix_hex: sha256_prefix_hex(&raw_payload),
        };

        let rgb = vec![110u8; (w * h * 3) as usize];
        let manifest = TrialManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            stratum: Stratum::Moving,
            trial_index: 1,
            roi_phase: RoiPhase::None,
            roi_apply_outcome: None,
            chained_bursts: 3,
            crf_meta: None,
            mode: CaptureMode::Concurrent,
            rgb: RgbFrameManifest {
                width: w,
                height: h,
                sensor_rotation: SensorRotation::Deg0,
                capture_start_offset_us: 1000,
                capture_end_offset_us: 2000,
            },
            ir: IrFrameManifest {
                width: w,
                height: h,
                sensor_rotation: SensorRotation::Deg0,
                ir_metadata_crop: "none".to_string(),
                ir_wire_pixel_format: RawIrPixelFormat::Grey16,
                white_level: None,
                grey16_shift: Some(2),
                metadata_inverted: false,
                ambient_observed: true,
                camera_classified_frames: 16,
                camera_lit_frames: 8,
                gate_index: Some(0),
                lit_mean: 90.0,
                ambient_mean: 35.0,
                rgb_ir_skew_ms: 2.0,
            },
            raw_gate_snapshot: Some(raw_meta),
            burst_frames,
        };
        let burst_refs: Vec<&[u8]> = burst_pixels.iter().map(Vec::as_slice).collect();
        write_trial_bundle(
            &camp_dir.join("moving").join("trial_001"),
            &manifest,
            &rgb,
            &burst_pixels[0],
            &burst_refs,
            Some(&raw_payload),
        )
        .expect("write moving bundle");

        let (_loaded_camp, trials) = load_campaign_trials(&camp_dir).expect("load campaign");
        assert_eq!(trials.len(), 1);
        let trial = &trials[0];

        let r3 = slice_contiguous_alternating_window(&trial.manifest.burst_frames, 3)
            .expect("N=3 contiguous alternating window");
        assert_eq!(r3.len(), 3);
        for i in (r3.start + 1)..r3.end {
            assert_ne!(
                trial.manifest.burst_frames[i].illumination,
                trial.manifest.burst_frames[i - 1].illumination
            );
        }
        let r8 = slice_contiguous_alternating_window(&trial.manifest.burst_frames, 8)
            .expect("N=8 contiguous alternating window");
        assert_eq!(r8.len(), 8);
        for i in (r8.start + 1)..r8.end {
            assert_ne!(
                trial.manifest.burst_frames[i].illumination,
                trial.manifest.burst_frames[i - 1].illumination
            );
        }

        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let raw_snap = trial.raw_gate.as_ref().expect("raw Grey16 gate snapshot");
        let plateau_mask = compute_oriented_bright_plateau_mask(
            raw_snap,
            trial.manifest.ir.sensor_rotation,
            w,
            h,
            &face_bbox,
        )
        .expect("non-empty plateau mask");
        assert!(
            plateau_mask.iter().any(|&v| v == 1),
            "expected plateau mask to flag clipped forehead"
        );

        let f0_lin: Vec<f32> = trial.burst_pixels[0]
            .iter()
            .map(|&p| lut.lookup(p))
            .collect();
        let f2_lin: Vec<f32> = trial.burst_pixels[2]
            .iter()
            .map(|&p| lut.lookup(p))
            .collect();
        let f0_valid: Vec<u8> = plateau_mask.iter().map(|&m| u8::from(m == 0)).collect();
        let f2_valid: Vec<u8> = trial.burst_pixels[2]
            .iter()
            .map(|&p| u8::from(p < 253))
            .collect();
        let aff =
            align_burst_frame_same_phase(&f0_lin, &f0_valid, &f2_lin, &f2_valid, w, h, face_bbox)
                .expect("LK alignment must converge on textured moving face");
        let (mx, my) = aff.apply(80.0, 62.0);
        let dx = mx - 80.0;
        let dy = my - 62.0;
        assert!(
            (dx - 3.0).abs() <= 0.5 && dy.abs() <= 0.5,
            "expected LK shift (+3.0, 0.0) within 0.5 px, got ({dx}, {dy})"
        );

        let inputs: Vec<BurstFrameInput<'_>> = r3
            .clone()
            .map(|idx| {
                let bf = &trial.manifest.burst_frames[idx];
                BurstFrameInput {
                    pixels: &trial.burst_pixels[idx],
                    illumination: bf.illumination,
                    capture_stats: bf.capture_stats.map(|cs| BurstCaptureStats {
                        exposure_time_100ns: cs.exposure_time_100ns,
                        iso_speed: cs.iso_speed,
                    }),
                    timestamp_us: bf.timestamp_us,
                    stream_epoch: bf.stream_epoch,
                    discontinuity: bf.discontinuity,
                    timestamp_source_id: 1,
                    plateau_mask: (idx == 0).then_some(plateau_mask.as_slice()),
                    is_gate_frame: bf.is_gate_frame,
                    centroids: None,
                }
            })
            .collect();
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox,
            lut,
            white_level: None,
            grey16_shift: Some(2),
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let rad = demodulate_strobe_burst(&inputs, &ctx);
        assert!(
            rad.quality.skin_saturated_frac > 0.05,
            "expected plateau_mask to yield skin_saturated_frac > 0.05, got {}",
            rad.quality.skin_saturated_frac
        );
    }

    #[test]
    fn hw7_option_a_flat_cross_alt_9tap_and_100pct_clipped_fail_closed_diagnostic() {
        let (w, h) = (120u32, 120u32);
        let bbox = [16.0_f32, 14.0, 104.0, 106.0];
        let lm = [
            [42.0_f32, 46.0],
            [78.0_f32, 46.0],
            [60.0_f32, 64.0],
            [46.0_f32, 84.0],
            [74.0_f32, 84.0],
        ];

        let mut dark_micro = textured_face_u8(w, h);
        for y in 70..92 {
            for x in 36..84 {
                dark_micro[y * (w as usize) + x] = 8;
            }
        }
        for y in 20..26 {
            for x in 54..66 {
                dark_micro[y * (w as usize) + x] = 240;
            }
        }
        let snap_micro = RawIrFrameSnapshot {
            payload: dark_micro.clone(),
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_micro =
            evaluate_oriented_flat_cross_saturation(&snap_micro, &bbox, &lm, SensorRotation::Deg0)
                .expect("flat_cross micro");
        assert!(!fc_micro.tight_washout_flagged);
        assert!(fc_micro.tight_dark_frac > 0.10);
        let frac_9tap_micro =
            evaluate_alt_9tap_bright_frac(&snap_micro, &bbox, &lm, SensorRotation::Deg0)
                .expect("9-tap micro");
        assert!(frac_9tap_micro <= fc_micro.tight_bright_frac + 1e-6);

        for rail in [235u8, 255u8] {
            let mut washed = dark_micro.clone();
            for y in 16..34 {
                for x in 38..82 {
                    washed[y * (w as usize) + x] = rail;
                }
            }
            let snap = RawIrFrameSnapshot {
                payload: washed,
                pixel: RawIrPixelFormat::Grey8,
                width: w,
                height: h,
                stride_bytes: w as usize,
            };
            let fc =
                evaluate_oriented_flat_cross_saturation(&snap, &bbox, &lm, SensorRotation::Deg0)
                    .expect("washed 8-bit");
            assert!(fc.tight_washout_flagged, "rail {rail} must flag washout");
            let f9 = evaluate_alt_9tap_bright_frac(&snap, &bbox, &lm, SensorRotation::Deg0)
                .expect("9-tap washed");
            assert!(f9 > 0.05 && f9 <= fc.tight_bright_frac + 1e-6);
        }
        let mut payload_10bit = Vec::with_capacity((w * h * 2) as usize);
        for y in 0..h as usize {
            for x in 0..w as usize {
                let v: u16 = if (16..34).contains(&y) && (38..82).contains(&x) {
                    1023
                } else {
                    u16::from(dark_micro[y * (w as usize) + x]) * 4
                };
                payload_10bit.extend_from_slice(&v.to_le_bytes());
            }
        }
        let snap_10bit = RawIrFrameSnapshot {
            payload: payload_10bit,
            pixel: RawIrPixelFormat::Grey16,
            width: w,
            height: h,
            stride_bytes: (w as usize) * 2,
        };
        let fc_10bit =
            evaluate_oriented_flat_cross_saturation(&snap_10bit, &bbox, &lm, SensorRotation::Deg0)
                .expect("washed 10-bit");
        assert!(fc_10bit.tight_washout_flagged);

        // 100%-clipped eye-masked tight face (every tight-face pixel == 255 while eyes stay 40).
        let mut full_clip = vec![255u8; (w * h) as usize];
        for y in 39..54 {
            for x in 28..92 {
                full_clip[y * (w as usize) + x] = 40;
            }
        }
        let snap_full_clip = RawIrFrameSnapshot {
            payload: full_clip,
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_full = evaluate_oriented_flat_cross_saturation(
            &snap_full_clip,
            &bbox,
            &lm,
            SensorRotation::Deg0,
        )
        .expect("100%-clipped flat_cross");
        assert_eq!(fc_full.tight_bright_frac, 0.0);
        assert!(!fc_full.tight_washout_flagged);

        let diag_full =
            evaluate_total_plateau_guard(&snap_full_clip, &bbox, &lm, SensorRotation::Deg0)
                .expect("100%-clipped total plateau diagnostic");
        assert!(
            diag_full.tight_total_flat_frac >= 0.90,
            "expected tight_total_flat_frac >= 0.90, got {}",
            diag_full.tight_total_flat_frac
        );
        assert!(diag_full.avg_face_luma > 20.0);
        assert!(diag_full.total_plateau_fail_closed);

        let snap_zero = RawIrFrameSnapshot {
            payload: vec![0u8; (w * h) as usize],
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let diag_zero = evaluate_total_plateau_guard(&snap_zero, &bbox, &lm, SensorRotation::Deg0)
            .expect("zero frame diag");
        assert!(!diag_zero.total_plateau_fail_closed);

        let snap_tex = RawIrFrameSnapshot {
            payload: textured_face_u8(w, h),
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let diag_tex = evaluate_total_plateau_guard(&snap_tex, &bbox, &lm, SensorRotation::Deg0)
            .expect("textured frame diag");
        assert!(!diag_tex.total_plateau_fail_closed);

        // Verify rotated Deg90 + padded stride_bytes Grey16 preserves both 9-tap and
        // 100%-clipped total-plateau detection without panic.
        let rot = SensorRotation::Deg90;
        let (raw_w, raw_h) = (h, w);
        let pad_stride = (raw_w as usize) * 2 + 14;
        let mut rot_payload = vec![0xAAu8; pad_stride * (raw_h as usize)];
        for uy in 0..h as usize {
            for ux in 0..w as usize {
                let is_eye = (39..54).contains(&uy) && (28..92).contains(&ux);
                let val10: u16 = if is_eye { 160 } else { 1023 };
                let sx = (h as usize) - 1 - uy;
                let sy = ux;
                let off = sy * pad_stride + sx * 2;
                let le = val10.to_le_bytes();
                rot_payload[off] = le[0];
                rot_payload[off + 1] = le[1];
            }
        }
        let snap_rot = RawIrFrameSnapshot {
            payload: rot_payload,
            pixel: RawIrPixelFormat::Grey16,
            width: raw_w,
            height: raw_h,
            stride_bytes: pad_stride,
        };
        let diag_rot =
            evaluate_total_plateau_guard(&snap_rot, &bbox, &lm, rot).expect("Deg90 total plateau");
        assert!(diag_rot.tight_total_flat_frac >= 0.90);
        assert!(diag_rot.avg_face_luma > 20.0);
        assert!(diag_rot.total_plateau_fail_closed);
        let a9_rot = evaluate_alt_9tap_bright_frac(&snap_rot, &bbox, &lm, rot)
            .expect("Deg90 9-tap on uniform clip");
        assert_eq!(a9_rot, 0.0);
    }

    #[test]
    fn adr0008_share_safe_export_blocks_canaries_paths_serials_and_biometric_arrays() {
        let canaries = ["SN-CANARY-9999", "/home/testuser/private", "/dev/video99"];
        let report = CampaignReportData {
            campaign: CampaignManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                camera_tag: "asus_SN-CANARY-9999".to_string(),
                vid_pid: "3277:0059".to_string(),
                driver: "/dev/video99".to_string(),
                kernel: "/home/testuser/private".to_string(),
                mode: CaptureMode::Sequential,
                git_sha: "aa2df42d".to_string(),
                created_utc: "2026-12-28T06:00:00Z".to_string(),
            },
            n_subjects: 1,
            records: vec![TrialScalarRecord {
                stratum: Stratum::BonafideFrontal,
                trial_index: 1,
                mode: CaptureMode::Sequential,
                roi_phase: RoiPhase::None,
                chained_bursts: 1,
                ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                rgb_rotation: SensorRotation::Deg0,
                ir_rotation: SensorRotation::Deg0,
                ir_metadata_crop: "none".to_string(),
                white_level: Some(255),
                effective_white_level: Some(255),
                grey16_shift: None,
                metadata_inverted: false,
                ambient_observed: true,
                camera_classified_frames: 4,
                camera_lit_frames: 2,
                burst_frame_count: 4,
                max_sub_burst_index: 0,
                crf_method: None,
                crf_step_label: Some("SN-CANARY-9999".to_string()),
                rgb_capture_duration_us: 12_000,
                rgb_ir_skew_ms: 420.5,
                lit_mean: 112.0,
                ambient_mean: 24.0,
                raw_snap_present: true,
                raw_snap_byte_len: Some(256_000),
                face_detected_rgb: true,
                face_detected_ir: true,
                center_edge_ratio: Some(1.38),
                sat_frac_true: Some(0.0),
                sat_frac_sim_none: None,
                tight_bright_frac: Some(0.001),
                tight_dark_frac: Some(0.045),
                extended_bright_frac: Some(0.0),
                tight_washout_flagged: Some(false),
                extended_backlight_flagged: Some(false),
                alt_9tap_bright_frac: Some(0.0),
                tight_total_flat_frac: Some(0.01),
                total_plateau_fail_closed: Some(false),
                rad_abstain: None,
                rad_kernel: Some("DetrendedTriplet".to_string()),
                rad_norm_source: Some("CaptureStatsExposureAndIso".to_string()),
                rad_skin_sat_frac: Some(0.0),
                rad_strobe_cov_slope: Some(0.92),
                rad_emissive_anomaly: Some(false),
                phot_ir_native_delta_r2_quad: Some(0.18),
                phot_ir_native_huber: Some(2.4),
                phot_ir_native_nasal: Some(2.1),
                phot_ir_native_abstain: None,
                phot_ngf_delta_r2_quad: None,
                phot_homog_delta_r2_quad: None,
                led_offset_err_cm: Some(0.35),
                cross_spec_rho_iqr: Some(0.08),
                cross_spec_brow_contrast: Some(-0.22),
                stereo_ngf_matches: 0,
                stereo_ngf_s_relief: None,
                stereo_ngf_delta_bic_pp: None,
                stereo_ngf_sigma_perp_px: None,
                stereo_ngf_abstain: Some("HighEpipolarNoise".to_string()),
                stereo_dual_matches: 0,
                stereo_dual_s_relief: None,
                stereo_dual_delta_bic_pp: None,
                stereo_dual_sigma_perp_px: None,
                stereo_dual_abstain: Some("HighEpipolarNoise".to_string()),
                bulk_kappa_ratio: None,
                pad_ir_p_fake: None,
                pad_vit_p_spoof: None,
                phase2_verdict: "live",
                latency_total_ngf_ms: Some(3.1),
                latency_total_dual_ms: Some(7.4),
            }],
            hw1: Hw1CampaignSummary {
                strobe_fit: None,
                chart_fit: None,
                manual_fit: None,
                selected_model: InverseCrfModel::Linear,
                selected_range: CodeRange::Full0To255,
                selected_pedestal: 0.0,
                pass: true,
            },
            hw2: Hw2CampaignSummary {
                ae_sync_trials: 20,
                valid_lag_trials: 20,
                lag_aligned_trials: 20,
                lag_mismatched_trials: 0,
                passed_lag_trials: 20,
                lag_sync_verified: true,
                median_r_lit_0: Some(0.98),
                median_r_lit_m1: Some(0.12),
                median_r_lit_p1: Some(0.14),
                median_res_capture_stats: Some(0.01),
                median_res_border_only: Some(0.04),
                median_res_uncompensated: Some(0.42),
                phase_alternating_count: 0,
                inverted_detected_count: 0,
                last_diagnostic: LagDiagnostic::Valid,
                pass: true,
            },
            hw3_pass: true,
            hw4_pass: true,
            hw5_pass: true,
            hw6_status: GateStatus::Pass,
            hw7_pass: true,
            hw3_attacks_accepted: 0,
            hw3_attacks_abstained: 0,
            hw3_attacks_total: 95,
            hw3_vinyl_accepted: 0,
            hw3_vinyl_abstained: 0,
            hw3_vinyl_total: 30,
            hw3_phot_auc: Some(0.995),
            hw3_stereo_auc: Some(0.992),
            hw3_tripod_stereo_auc: Some(0.991),
            hw3_cotton_shift: Some(0.01),
            hw3_phone_kappa_sep: Some(0.99),
            hw4_bpcer_spoofs: 0,
            hw4_bpcer_total: 60,
            hw4_indoor_abstains: 1,
            hw4_indoor_total: 50,
            hw4_led_err_p95_cm: Some(0.42),
            hw4_glasses_bpcer_delta: Some(0.0),
            hw5_ngf_stats: FrontendStats {
                valid_match_rate: 0.97,
                median_match_count: 82.0,
                flat_vinyl_abs_s_relief_median: 0.8,
                genuine_vs_vinyl_auc: 0.995,
                bias_gap_sigma: 5.0,
                p95_total_cpu_ms: 4.1,
            },
            hw5_dual_stats: FrontendStats {
                valid_match_rate: 0.98,
                median_match_count: 185.0,
                flat_vinyl_abs_s_relief_median: 1.9,
                genuine_vs_vinyl_auc: 0.991,
                bias_gap_sigma: 4.0,
                p95_total_cpu_ms: 8.6,
            },
            hw5_selection: StereoFrontendChoice::RgbMasterNgfEpipolar,
            hw5_seq_high_noise_abstains: 12,
            hw5_seq_false_stereo_spoofs: 0,
            hw5_seq_evaluated: 12,
            hw5_seq_skew_p50_ms: Some(420.5),
            hw5_torr_gric_margin: Some(120.4),
            hw5_fundamental_sampson_rms_px: Some(0.32),
            hw5_fundamental_dlt_s7_s8: Some(14.5),
            hw6_latency: Hw6LatencySummary::default(),
            hw7: Hw7Summary {
                total_plateau_flagged_count: 1,
                ..Hw7Summary::default()
            },
            hw7_effective_white_levels: vec![Some(255)],
        };

        let (jsonl, md) = build_share_safe_exports(&report, &canaries)
            .expect("share-safe export should sanitize canaries and succeed");

        let forbidden_keys = ["pixels", "landmarks", "embedding", "payload", "serial"];
        let mut line_count = 0usize;
        for line in jsonl.lines() {
            if line.trim().is_empty() {
                continue;
            }
            line_count += 1;
            let v: Value = serde_json::from_str(line).expect("valid JSONL object");
            let obj = v.as_object().expect("JSONL line must be a JSON object");
            assert_eq!(
                obj.get("schema").and_then(Value::as_str),
                Some(BUNDLE_SCHEMA_V1),
                "JSONL schema must preserve exact BUNDLE_SCHEMA_V1 unredacted"
            );
            for (k, val) in obj {
                let k_low = k.to_ascii_lowercase();
                for fk in &forbidden_keys {
                    assert!(
                        !k_low.contains(fk),
                        "forbidden biometric key '{fk}' found in JSONL key '{k}'"
                    );
                }
                assert!(
                    val.is_null() || val.is_boolean() || val.is_number() || val.is_string(),
                    "JSONL field '{k}' must be scalar, got {val}"
                );
            }
        }
        assert_eq!(line_count, 1);
        assert!(
            md.contains(&format!("- **Schema:** `{BUNDLE_SCHEMA_V1}`")),
            "Markdown header must preserve exact BUNDLE_SCHEMA_V1"
        );

        // Tampered schema containing a path must be redacted to "redacted".
        let mut tampered = report.clone();
        tampered.campaign.schema = "/home/testuser/tampered_schema".to_string();
        let (tampered_jsonl, tampered_md) = build_share_safe_exports(&tampered, &canaries)
            .expect("tampered schema should be redacted cleanly");
        let tv: Value =
            serde_json::from_str(tampered_jsonl.trim()).expect("valid tampered JSONL line");
        assert_eq!(
            tv.get("schema").and_then(Value::as_str),
            Some("redacted"),
            "non-allowlisted schema must be redacted"
        );
        assert!(tampered_md.contains("- **Schema:** `redacted`"));

        // Relative CLI paths such as "." or "models" must NOT self-trigger ADR-0008
        // refusal, while canonical absolute paths, usernames, and hostnames are guarded.
        let rel_canaries = collect_runtime_canaries(
            &[Path::new("."), Path::new("models")],
            &[Path::new("/tmp/private_campaign_abc123")],
            Some("/home/alice_dev"),
            Some("alice_dev"),
            Some("workstation01"),
        );
        let rel_refs: Vec<&str> = rel_canaries.iter().map(String::as_str).collect();
        assert!(!rel_refs.contains(&"."));
        assert!(!rel_refs.contains(&"models"));
        assert!(rel_refs.contains(&"/tmp/private_campaign_abc123"));
        assert!(rel_refs.contains(&"/home/alice_dev"));
        assert!(rel_refs.contains(&"alice_dev"));
        assert!(rel_refs.contains(&"workstation01"));
        let (rel_jsonl, rel_md) = build_share_safe_exports(&report, &rel_refs)
            .expect("relative CLI path canaries must not falsely reject valid report");
        assert!(audit_share_safe_text(&rel_jsonl, &rel_refs).is_ok());
        assert!(audit_share_safe_text(&rel_md, &rel_refs).is_ok());
        assert!(audit_share_safe_text("leaked alice_dev token", &rel_refs).is_err());
        assert!(audit_share_safe_text("leaked workstation01 token", &rel_refs).is_err());

        for token in [
            "SN-CANARY-9999",
            "/home/testuser/private",
            "/dev/video99",
            "/home/",
            "/dev/video",
            "/mnt/",
        ] {
            assert!(
                !jsonl.contains(token),
                "JSONL leaked forbidden token '{token}'"
            );
            assert!(
                !md.contains(token),
                "Markdown leaked forbidden token '{token}'"
            );
        }

        assert!(audit_share_safe_text(&jsonl, &canaries).is_ok());
        assert!(audit_share_safe_text(&md, &canaries).is_ok());

        for bad in [
            "report leaked SN-CANARY-9999 here",
            "path=/home/alice/secret",
            "node=/dev/video0",
            "mount=/mnt/usb/x",
            "{\"pixels\": [1, 2, 3]}",
            "{\"landmarks\": [[1, 2]]}",
            "{\"embedding\": [0.1]}",
            "{\"payload\": \"abc\"}",
            "{\"serial\": \"1234\"}",
        ] {
            assert!(
                audit_share_safe_text(bad, &canaries).is_err(),
                "audit_share_safe_text must reject '{bad}'"
            );
        }
    }

    #[test]
    fn hw3_deny_only_abstaining_attack_is_accepted_and_fails_gate() {
        // Real ExcessSaturation abstention on a glossy vinyl burst produces "abstain".
        let (w, h) = (32u32, 32u32);
        let bbox = [4.0_f32, 4.0, 28.0, 28.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let lit_px = vec![255u8; (w * h) as usize];
        let dark_px = vec![40u8; (w * h) as usize];
        let inputs = [
            BurstFrameInput {
                pixels: &lit_px,
                illumination: BurstIllumination::Lit,
                capture_stats: None,
                timestamp_us: 1_000_000,
                stream_epoch: 1,
                discontinuity: false,
                timestamp_source_id: 1,
                plateau_mask: None,
                is_gate_frame: true,
                centroids: None,
            },
            BurstFrameInput {
                pixels: &dark_px,
                illumination: BurstIllumination::Dark,
                capture_stats: None,
                timestamp_us: 1_033_333,
                stream_epoch: 1,
                discontinuity: false,
                timestamp_source_id: 1,
                plateau_mask: None,
                is_gate_frame: false,
                centroids: None,
            },
            BurstFrameInput {
                pixels: &lit_px,
                illumination: BurstIllumination::Lit,
                capture_stats: None,
                timestamp_us: 1_066_666,
                stream_epoch: 1,
                discontinuity: false,
                timestamp_source_id: 1,
                plateau_mask: None,
                is_gate_frame: false,
                centroids: None,
            },
        ];
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: Some(255),
            grey16_shift: None,
            flat_cross_tight_washout: true,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let rad_abstain = demodulate_strobe_burst(&inputs, &ctx);
        assert!(rad_abstain.quality.abstain_reason.is_some());

        let abstain_verdict = evaluate_phase2_verdict(
            CaptureMode::Concurrent,
            StereoFrontendChoice::RgbMasterNgfEpipolar,
            true,
            Some(&rad_abstain),
            None,
            None,
            None,
        );
        assert_eq!(abstain_verdict, "abstain");

        let mut counts = Hw3AttackCounts::default();
        for _ in 0..94 {
            record_hw3_attack_verdict(&mut counts, Stratum::PrintMatte, "spoof");
        }
        record_hw3_attack_verdict(&mut counts, Stratum::VinylFlat, abstain_verdict);

        assert_eq!(counts.attacks_total, 95);
        assert_eq!(counts.attacks_accepted, 1);
        assert_eq!(counts.attacks_abstained, 1);
        assert_eq!(counts.vinyl_total, 1);
        assert_eq!(counts.vinyl_accepted, 1);
        assert_eq!(counts.vinyl_abstained, 1);
        assert!(
            !evaluate_hw3_pass(
                CaptureMode::Concurrent,
                counts,
                Some(0.999),
                Some(0.999),
                None,
                Some(0.01),
            ),
            "abstaining attack must fail HW-3 under deny-only semantics"
        );

        let mut blocked = Hw3AttackCounts::default();
        for _ in 0..95 {
            record_hw3_attack_verdict(&mut blocked, Stratum::VinylFlat, "spoof");
        }
        assert_eq!(blocked.attacks_accepted, 0);
        assert_eq!(blocked.attacks_abstained, 0);
        assert!(evaluate_hw3_pass(
            CaptureMode::Concurrent,
            blocked,
            Some(0.995),
            Some(0.992),
            None,
            Some(0.02),
        ));
    }

    #[test]
    fn hw5_selection_routes_primary_stereo_and_auc_and_latency_handles_absent_raw_gate() {
        let ngf_abstained = StereoReliefMetrics {
            match_count: 12,
            ref_plane_count: 6,
            protruding_count: 2,
            homography_rgb_to_ir: None,
            sigma_perp_px: None,
            s_relief: None,
            beta_relief: None,
            beta_raw_px_per_cm: None,
            sse_planar: None,
            sse_pp: None,
            delta_bic_pp: None,
            relief_r2: None,
            pp_residual_rms_px: None,
            nasal_mean_parallax_px: None,
            nasal_rms_residual_px: None,
            ref_plane_parallax_rms_px: None,
            nasal_minus_forehead_px: None,
            abstain_reason: Some(StereoAbstainReason::InsufficientMatches),
        };
        let dual_spoof = StereoReliefMetrics {
            match_count: 180,
            ref_plane_count: 120,
            protruding_count: 45,
            homography_rgb_to_ir: None,
            sigma_perp_px: Some(0.45),
            s_relief: Some(0.8),
            beta_relief: Some(0.01),
            beta_raw_px_per_cm: Some(0.2),
            sse_planar: Some(10.0),
            sse_pp: Some(10.5),
            delta_bic_pp: Some(-4.0),
            relief_r2: Some(0.02),
            pp_residual_rms_px: Some(0.5),
            nasal_mean_parallax_px: Some(0.1),
            nasal_rms_residual_px: Some(0.4),
            ref_plane_parallax_rms_px: Some(0.4),
            nasal_minus_forehead_px: Some(0.1),
            abstain_reason: None,
        };

        // When DualFaceMesh is selected, routing MUST pick dual_spoof (never stuck on Some(ngf_abstained)).
        let selected_dual = select_primary_stereo(
            StereoFrontendChoice::DualFaceMesh,
            Some(&ngf_abstained),
            Some(&dual_spoof),
        );
        assert_eq!(selected_dual.and_then(|s| s.s_relief), Some(0.8));
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::DualFaceMesh,
                true,
                None,
                None,
                selected_dual,
                None,
            ),
            "spoof"
        );
        assert_eq!(
            select_stereo_auc(StereoFrontendChoice::DualFaceMesh, Some(0.81), Some(0.995)),
            Some(0.995)
        );
        assert_eq!(
            select_stereo_auc(
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                Some(0.994),
                Some(0.985)
            ),
            Some(0.994)
        );
        assert!(select_primary_stereo(
            StereoFrontendChoice::SubThresholdBaseline,
            Some(&ngf_abstained),
            Some(&dual_spoof)
        )
        .is_none());
        assert!(select_stereo_auc(
            StereoFrontendChoice::SubThresholdBaseline,
            Some(0.99),
            Some(0.99)
        )
        .is_none());

        // Absent raw_gate (flat_cross_ms == None) must NOT collapse total CPU latency to None.
        let tot_no_fc = combine_stage_latencies(Some(1.8), Some(0.6), Some(1.4), None)
            .expect("missing flat_cross_ms must default to 0.0");
        assert!((tot_no_fc - 3.8).abs() < 1e-9);
        let tot_with_fc = combine_stage_latencies(Some(1.8), Some(0.6), Some(1.4), Some(0.15))
            .expect("present flat_cross_ms included");
        assert!((tot_with_fc - 3.95).abs() < 1e-9);
        assert!(combine_stage_latencies(Some(1.8), None, Some(1.4), None).is_none());
    }

    #[test]
    fn hw2_gamma22_linearized_residuals_per_trial_lag_strictness_and_fail_closed_none_residual() {
        let exp_pattern: [u64; 16] = [
            10_000, 10_000, 10_000, 20_000, 20_000, 10_000, 10_000, 10_000, 20_000, 20_000, 20_000,
            10_000, 10_000, 20_000, 10_000, 20_000,
        ];
        let model = InverseCrfModel::PowerGamma { gamma: 2.2 };
        let lut_2_2 = InverseCrfLut::new(model, CodeRange::Full0To255, 0.0);
        let base_amb = 0.08_f64;
        let base_act = 0.18_f64;

        let make_gamma_frames = |lag: usize| -> Vec<BurstFrameManifest> {
            (0..16)
                .map(|k| {
                    let illum = if k % 2 == 0 {
                        BurstIllumination::Lit
                    } else {
                        BurstIllumination::Dark
                    };
                    let e_eff = (exp_pattern[(k + lag).min(15)] as f64) / 10_000.0;
                    let lin = if illum == BurstIllumination::Lit {
                        e_eff * (base_amb + base_act)
                    } else {
                        e_eff * base_amb
                    };
                    let code = encode_synthetic_u8(lin, model, CodeRange::Full0To255);
                    make_burst_frame(
                        k,
                        illum,
                        Some(exp_pattern[k]),
                        Some(100),
                        1_000_000 + (k as u64) * 33_333,
                        1,
                        code,
                    )
                })
                .collect()
        };

        let gamma_lag0 = make_gamma_frames(0);
        let raw_eval = evaluate_capture_stats_lag_with_lut(&gamma_lag0, None);
        assert!(
            raw_eval.lag0_dominates,
            "log-space lag correlation must remain gamma-invariant"
        );
        assert!(
            raw_eval
                .active_residual_capture_stats
                .is_some_and(|r| r > 0.10),
            "raw non-linearized gamma=2.2 residual must exceed 0.10, got {:?}",
            raw_eval.active_residual_capture_stats
        );
        assert!(
            !raw_eval.hw2_lag_passed,
            "raw non-linearized gamma=2.2 residual fails before CRF linearization"
        );

        let lin_eval = evaluate_capture_stats_lag_with_lut(&gamma_lag0, Some(&lut_2_2));
        assert!(lin_eval.lag0_dominates);
        let lin_cs = lin_eval
            .active_residual_capture_stats
            .expect("linearized CaptureStats residual");
        let lin_unc = lin_eval
            .active_residual_uncompensated
            .expect("linearized Uncompensated residual");
        assert!(
            lin_cs < 0.05 && lin_cs < lin_unc,
            "lin_cs={lin_cs}, lin_unc={lin_unc}"
        );
        assert!(
            lin_eval.hw2_lag_passed,
            "CRF-linearized gamma=2.2 lag-0 sequence must pass HW-2"
        );

        // Campaign with 2 lag-0 trials + 1 lag-+1 trial has strong median r(0) but MUST FAIL
        // per-trial lag strictness (lag_mismatched_trials == 1).
        let make_ae_bundle =
            |trial_index: u32, frames: Vec<BurstFrameManifest>| LoadedTrialBundle {
                trial_dir_name: format!("trial_{trial_index:03}"),
                manifest: TrialManifest {
                    schema: BUNDLE_SCHEMA_V1.to_string(),
                    stratum: Stratum::AeSync,
                    trial_index,
                    roi_phase: RoiPhase::None,
                    roi_apply_outcome: None,
                    chained_bursts: 4,
                    crf_meta: None,
                    mode: CaptureMode::Concurrent,
                    rgb: RgbFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        capture_start_offset_us: 0,
                        capture_end_offset_us: 100,
                    },
                    ir: IrFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        ir_metadata_crop: "none".to_string(),
                        ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                        white_level: Some(255),
                        grey16_shift: None,
                        metadata_inverted: false,
                        ambient_observed: true,
                        camera_classified_frames: frames.len(),
                        camera_lit_frames: frames.len() / 2,
                        gate_index: Some(0),
                        lit_mean: 120.0,
                        ambient_mean: 60.0,
                        rgb_ir_skew_ms: 1.0,
                    },
                    raw_gate_snapshot: None,
                    burst_frames: frames,
                },
                rgb: vec![0u8; 8 * 8 * 3],
                ir_gate: vec![0u8; 8 * 8],
                burst_pixels: Vec::new(),
                raw_gate: None,
            };

        let all_good = [
            make_ae_bundle(1, gamma_lag0.clone()),
            make_ae_bundle(2, gamma_lag0.clone()),
        ];
        let good_hw2 = evaluate_campaign_hw2(&all_good, Some(&lut_2_2));
        assert!(good_hw2.lag_sync_verified);
        assert_eq!(good_hw2.lag_aligned_trials, 2);
        assert_eq!(good_hw2.lag_mismatched_trials, 0);
        assert!(good_hw2.pass);

        let mixed = [
            make_ae_bundle(1, gamma_lag0.clone()),
            make_ae_bundle(2, gamma_lag0.clone()),
            make_ae_bundle(3, make_gamma_frames(1)),
        ];
        let mixed_hw2 = evaluate_campaign_hw2(&mixed, Some(&lut_2_2));
        assert_eq!(mixed_hw2.valid_lag_trials, 3);
        assert_eq!(mixed_hw2.lag_aligned_trials, 2);
        assert_eq!(mixed_hw2.lag_mismatched_trials, 1);
        assert!(!mixed_hw2.lag_sync_verified);
        assert!(
            !mixed_hw2.pass,
            "any lag-mismatched trial must fail HW-2 rather than being masked by campaign median"
        );

        // Fail closed when active_residual_capture_stats is None (e.g., Lit-only sequence
        // with zero alternating Lit/Dark pairs).
        let lit_only: Vec<BurstFrameManifest> = (0..16)
            .map(|k| {
                let e_eff = (exp_pattern[k] as f64) / 10_000.0;
                make_burst_frame(
                    k,
                    BurstIllumination::Lit,
                    Some(exp_pattern[k]),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    e_eff * 80.0,
                )
            })
            .collect();
        let lit_only_eval = evaluate_capture_stats_lag_with_lut(&lit_only, None);
        assert_eq!(lit_only_eval.diagnostic, LagDiagnostic::Valid);
        assert!(lit_only_eval.lag0_dominates);
        assert!(lit_only_eval.active_residual_capture_stats.is_none());
        assert!(
            !lit_only_eval.hw2_lag_passed,
            "missing CaptureStats active residual must fail closed"
        );

        // M3 checks: frames[0].discontinuity excluded from split_contiguous_segments,
        // and slice_contiguous_alternating_window rejects non-Monotonic clock / ts == 0.
        let mut disc0 = gamma_lag0.clone();
        disc0[0].discontinuity = true;
        let segs_disc0 = split_contiguous_segments(&disc0);
        assert_eq!(segs_disc0, vec![1..16]);

        let mut bad_clock = gamma_lag0;
        for f in &mut bad_clock {
            f.clock = "Realtime".to_string();
        }
        assert!(slice_contiguous_alternating_window(&bad_clock, 3).is_none());
    }

    #[test]
    fn hw7_unknown_rail_never_coerced_to_zero_and_non_vacuous_washout_recall() {
        // Pure white_level == None (#358) campaign has zero known-rail ground-truth washout
        // frames and must NOT vacuously pass HW-7.
        let unknown_only = Hw7Summary {
            unknown_rail_total: 40,
            unknown_rail_indoor_total: 30,
            unknown_rail_indoor_fp: 0,
            unknown_rail_washout_stratum_total: 10,
            unknown_rail_washout_stratum_recalled: 10,
            ..Hw7Summary::default()
        };
        assert_eq!(unknown_only.indoor_unclipped_total, 0);
        assert_eq!(unknown_only.true_washout_total, 0);
        assert!(
            !evaluate_hw7_pass(&unknown_only),
            "unknown-rail-only campaign with true_washout_total == 0 must not vacuously pass HW-7"
        );

        // Known-rail campaign with zero true_washout_total also must NOT vacuously pass.
        let no_washout_gt = Hw7Summary {
            indoor_unclipped_total: 40,
            indoor_unclipped_fp: 0,
            glasses_total: 20,
            glasses_fp: 0,
            true_washout_total: 0,
            true_washout_recalled: 0,
            ..Hw7Summary::default()
        };
        assert!(!evaluate_hw7_pass(&no_washout_gt));

        // Non-empty true_washout_total >= 95% recall + clean indoor/glasses/window/ROI passes.
        let full_pass = Hw7Summary {
            true_washout_total: 20,
            true_washout_recalled: 19,
            roi_settle_pairs: 10,
            roi_settle_monotonic_drops: 10,
            ..no_washout_gt
        };
        assert!(evaluate_hw7_pass(&full_pass));

        // Failing ADR-0048 ROI settle monotonicity fails HW-7.
        let bad_roi = Hw7Summary {
            roi_settle_monotonic_drops: 5,
            ..full_pass.clone()
        };
        assert!(!evaluate_hw7_pass(&bad_roi));

        // Attempted ROI settle comparisons where post-settle expired (0 completed
        // pairs, >= 1 incomplete pair) must fail HW-7 rather than vacuously pass.
        let incomplete_roi = Hw7Summary {
            roi_settle_pairs: 0,
            roi_settle_incomplete_pairs: 3,
            roi_settle_monotonic_drops: 0,
            ..full_pass
        };
        assert!(!evaluate_hw7_pass(&incomplete_roi));
    }

    #[test]
    fn hw6_not_run_without_profile_latency_and_lk_probe_scoped_to_moving_stratum() {
        let not_run = evaluate_hw6_status(
            false,
            CaptureMode::Concurrent,
            StereoFrontendChoice::RgbMasterNgfEpipolar,
            &Hw6LatencySummary::default(),
        );
        assert_eq!(not_run, GateStatus::NotRun);
        assert!(!not_run.is_pass());
        assert_eq!(not_run.as_str(), "NOT_RUN");

        let fast_lat = Hw6LatencySummary {
            total_ngf_p50: Some(3.2),
            total_ngf_p95: Some(4.8),
            lk_tested: 10,
            lk_converged: 10,
            ..Hw6LatencySummary::default()
        };
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                &fast_lat,
            ),
            GateStatus::Pass
        );
        // When NGF is selected but exceeds its 4 ms p50 budget, a fast unselected
        // DualFaceMesh path must NOT cause HW-6 to pass.
        let ngf_slow_dual_fast = Hw6LatencySummary {
            total_ngf_p50: Some(4.5),
            total_ngf_p95: Some(4.8),
            total_dual_p50: Some(8.0),
            total_dual_p95: Some(9.0),
            lk_tested: 10,
            lk_converged: 10,
            ..Hw6LatencySummary::default()
        };
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                &ngf_slow_dual_fast,
            ),
            GateStatus::Fail
        );
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Concurrent,
                StereoFrontendChoice::DualFaceMesh,
                &ngf_slow_dual_fast,
            ),
            GateStatus::Pass
        );
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Concurrent,
                StereoFrontendChoice::SubThresholdBaseline,
                &ngf_slow_dual_fast,
            ),
            GateStatus::Fail
        );
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Sequential,
                StereoFrontendChoice::SubThresholdBaseline,
                &ngf_slow_dual_fast,
            ),
            GateStatus::Pass
        );
        let lk_failed = Hw6LatencySummary {
            lk_converged: 9,
            ..fast_lat
        };
        assert_eq!(
            evaluate_hw6_status(
                true,
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                &lk_failed,
            ),
            GateStatus::Fail
        );

        // Verify Markdown export displays NOT_RUN and pass=false when hw6_status == NotRun.
        let dummy_report = CampaignReportData {
            campaign: CampaignManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                camera_tag: "nexigo_n930w".to_string(),
                vid_pid: "3443:c803".to_string(),
                driver: "uvcvideo".to_string(),
                kernel: "6.15.0".to_string(),
                mode: CaptureMode::Concurrent,
                git_sha: "aa2df42d".to_string(),
                created_utc: "2026-12-28T06:00:00Z".to_string(),
            },
            n_subjects: 1,
            records: Vec::new(),
            hw1: Hw1CampaignSummary {
                strobe_fit: None,
                chart_fit: None,
                manual_fit: None,
                selected_model: InverseCrfModel::Linear,
                selected_range: CodeRange::Full0To255,
                selected_pedestal: 0.0,
                pass: true,
            },
            hw2: Hw2CampaignSummary {
                ae_sync_trials: 0,
                valid_lag_trials: 0,
                lag_aligned_trials: 0,
                lag_mismatched_trials: 0,
                passed_lag_trials: 0,
                lag_sync_verified: false,
                median_r_lit_0: None,
                median_r_lit_m1: None,
                median_r_lit_p1: None,
                median_res_capture_stats: None,
                median_res_border_only: None,
                median_res_uncompensated: None,
                phase_alternating_count: 0,
                inverted_detected_count: 0,
                last_diagnostic: LagDiagnostic::InsufficientContiguousFrames,
                pass: false,
            },
            hw3_pass: false,
            hw4_pass: false,
            hw5_pass: false,
            hw6_status: GateStatus::NotRun,
            hw7_pass: false,
            hw3_attacks_accepted: 0,
            hw3_attacks_abstained: 0,
            hw3_attacks_total: 0,
            hw3_vinyl_accepted: 0,
            hw3_vinyl_abstained: 0,
            hw3_vinyl_total: 0,
            hw3_phot_auc: None,
            hw3_stereo_auc: None,
            hw3_tripod_stereo_auc: None,
            hw3_cotton_shift: None,
            hw3_phone_kappa_sep: None,
            hw4_bpcer_spoofs: 0,
            hw4_bpcer_total: 0,
            hw4_indoor_abstains: 0,
            hw4_indoor_total: 0,
            hw4_led_err_p95_cm: None,
            hw4_glasses_bpcer_delta: None,
            hw5_ngf_stats: FrontendStats {
                valid_match_rate: 0.0,
                median_match_count: 0.0,
                flat_vinyl_abs_s_relief_median: f64::INFINITY,
                genuine_vs_vinyl_auc: 0.0,
                bias_gap_sigma: 0.0,
                p95_total_cpu_ms: f64::INFINITY,
            },
            hw5_dual_stats: FrontendStats {
                valid_match_rate: 0.0,
                median_match_count: 0.0,
                flat_vinyl_abs_s_relief_median: f64::INFINITY,
                genuine_vs_vinyl_auc: 0.0,
                bias_gap_sigma: 0.0,
                p95_total_cpu_ms: f64::INFINITY,
            },
            hw5_selection: StereoFrontendChoice::SubThresholdBaseline,
            hw5_seq_high_noise_abstains: 0,
            hw5_seq_false_stereo_spoofs: 0,
            hw5_seq_evaluated: 0,
            hw5_seq_skew_p50_ms: None,
            hw5_torr_gric_margin: None,
            hw5_fundamental_sampson_rms_px: None,
            hw5_fundamental_dlt_s7_s8: None,
            hw6_latency: Hw6LatencySummary::default(),
            hw7: Hw7Summary::default(),
            hw7_effective_white_levels: vec![Some(255)],
        };
        let (_j, md) = build_share_safe_exports(&dummy_report, &[]).expect("not_run export");
        assert!(md.contains("| **HW-6** | CPU Latency & LK Convergence | **NOT_RUN** |"));
        assert!(md.contains("- **HW-6 Status:** `NOT_RUN` (`pass=false`)"));

        // Verify probe_moving_lk_convergence skips Sunlight/CloseWashout/VinylFlat/AeSync
        // and converges cleanly on Moving with saturation-masked forehead.
        let (w, h) = (160u32, 120u32);
        let bbox = [36.0_f32, 20.0, 124.0, 104.0];
        let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
        let mut burst_frames = Vec::new();
        let mut burst_pixels = Vec::new();
        for k in 0..4usize {
            let illum = if k % 2 == 0 {
                BurstIllumination::Lit
            } else {
                BurstIllumination::Dark
            };
            let shift_x = if k >= 2 { 3.0_f64 } else { 0.0_f64 };
            let mut img = vec![0u8; (w * h) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let clip = (22..36).contains(&y)
                        && ((52.0 + shift_x)..(108.0 + shift_x)).contains(&(x as f64));
                    img[y * (w as usize) + x] = if clip && illum == BurstIllumination::Lit {
                        255
                    } else {
                        synth_moving_face_sample(
                            x as f64 - shift_x,
                            y as f64,
                            illum == BurstIllumination::Lit,
                        )
                    };
                }
            }
            burst_frames.push(make_burst_frame(
                k,
                illum,
                Some(10_000),
                Some(100),
                2_000_000 + (k as u64) * 33_333,
                1,
                90.0,
            ));
            burst_pixels.push(img);
        }

        let make_trial = |stratum: Stratum, clipped: bool| LoadedTrialBundle {
            trial_dir_name: "trial_001".to_string(),
            manifest: TrialManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                stratum,
                trial_index: 1,
                roi_phase: RoiPhase::None,
                roi_apply_outcome: None,
                chained_bursts: 1,
                crf_meta: None,
                mode: CaptureMode::Concurrent,
                rgb: RgbFrameManifest {
                    width: w,
                    height: h,
                    sensor_rotation: SensorRotation::Deg0,
                    capture_start_offset_us: 0,
                    capture_end_offset_us: 100,
                },
                ir: IrFrameManifest {
                    width: w,
                    height: h,
                    sensor_rotation: SensorRotation::Deg0,
                    ir_metadata_crop: "none".to_string(),
                    ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                    white_level: Some(255),
                    grey16_shift: None,
                    metadata_inverted: false,
                    ambient_observed: true,
                    camera_classified_frames: 4,
                    camera_lit_frames: 2,
                    gate_index: Some(0),
                    lit_mean: 90.0,
                    ambient_mean: 30.0,
                    rgb_ir_skew_ms: 1.0,
                },
                raw_gate_snapshot: None,
                burst_frames: burst_frames.clone(),
            },
            rgb: vec![0u8; (w * h * 3) as usize],
            ir_gate: burst_pixels[0].clone(),
            burst_pixels: if clipped {
                vec![vec![255u8; (w * h) as usize]; 4]
            } else {
                burst_pixels.clone()
            },
            raw_gate: None,
        };

        for excluded in [
            Stratum::Sunlight,
            Stratum::CloseWashout,
            Stratum::VinylFlat,
            Stratum::AeSync,
        ] {
            assert!(
                probe_moving_lk_convergence(&make_trial(excluded, true), bbox, lut).is_none(),
                "LK probe must skip {excluded:?}"
            );
        }

        let (conv, disp_opt) =
            probe_moving_lk_convergence(&make_trial(Stratum::Moving, false), bbox, lut)
                .expect("Moving stratum must be probed");
        assert!(conv, "Moving burst with saturation mask must converge");
        let disp = disp_opt.expect("LK displacement");
        assert!(
            (disp - 3.0).abs() <= 0.5,
            "expected ~3.0 px shift, got {disp}"
        );
    }

    #[test]
    fn cli_parser_handles_all_options_and_rejects_invalid_values() {
        let parsed = parse_cli_args([
            "phase2_hw_replay",
            "--campaign",
            "/tmp/c1",
            "--models",
            "/usr/share/irlume/models",
            "--pad-ir",
            "/usr/share/irlume/models/flir.onnx",
            "--pad-vit",
            "/usr/share/irlume/models/liveness_vit.onnx",
            "--crf-override",
            "gamma:1.8",
            "--profile-latency",
            "--alt-9tap",
            "--n-subjects",
            "3",
            "--out-jsonl",
            "/tmp/out.jsonl",
            "--out-md",
            "/tmp/out.md",
        ])
        .expect("parse full replay args");
        assert_eq!(parsed.crf_override, CrfOverride::Gamma(1.8));
        assert!(parsed.profile_latency);
        assert!(parsed.alt_9tap);
        assert_eq!(parsed.n_subjects, 3);

        assert!(parse_cli_args([
            "phase2_hw_replay",
            "--campaign",
            "/tmp/c1",
            "--models",
            "/m",
            "--crf-override",
            "gamma:9.9",
            "--out-jsonl",
            "/tmp/a.jsonl",
            "--out-md",
            "/tmp/a.md",
        ])
        .is_err());

        assert!(parse_cli_args([
            "phase2_hw_replay",
            "--campaign",
            "/tmp/c1",
            "--models",
            "/m",
            "--n-subjects",
            "0",
            "--out-jsonl",
            "/tmp/a.jsonl",
            "--out-md",
            "/tmp/a.md",
        ])
        .is_err());
    }

    #[test]
    fn hw1_strobe_normalizes_large_capture_stats_units_and_phase_alternating_ae() {
        // Exposure of 25 ms (250_000 * 100ns) at ISO 400 yields e = 100_000_000.
        // Without reference normalization, a_m = 0.08 / 1e8 = 8e-10 < 1e-9 would
        // reject valid hardware measurements; with phase-alternating AE (Lit 25ms,
        // Dark 20ms at ISO 400), both phase exposures must normalize independently.
        let ambient_levels = [0.12_f64, 0.19, 0.27, 0.36, 0.44];
        let active_step = 0.20_f64;
        let lit_t_100ns = 250_000u64;
        let dark_t_100ns = 200_000u64;
        let iso = 400u32;

        let mut trials = Vec::new();
        for (idx, &amb) in ambient_levels.iter().enumerate() {
            let dark_code = (0.80 * amb * 255.0).round().clamp(1.0, 254.0) as u8;
            let lit_code = (1.00 * (amb + active_step) * 255.0)
                .round()
                .clamp(1.0, 254.0) as u8;
            let dark_px = vec![dark_code; 8 * 8];
            let lit_px = vec![lit_code; 8 * 8];
            let mk_bf =
                |fi: usize, illum: BurstIllumination, exp: u64, luma: u8| BurstFrameManifest {
                    index: fi,
                    sub_burst_index: 0,
                    file: format!("ir_burst/frame_{fi:02}.pgm"),
                    illumination: illum,
                    capture_stats: Some(CaptureStatsManifest {
                        exposure_time_100ns: Some(exp),
                        iso_speed: Some(iso),
                        sensor_framerate_num: Some(30),
                        sensor_framerate_den: Some(1),
                    }),
                    timestamp_us: 10_000 + (fi as u64) * 33_333,
                    clock: "Monotonic".to_string(),
                    source: "EndOfFrame".to_string(),
                    stream_epoch: 0,
                    discontinuity: false,
                    mean_luma: f64::from(luma),
                    is_gate_frame: fi == 0,
                };
            trials.push(LoadedTrialBundle {
                trial_dir_name: format!("trial_{idx:03}"),
                manifest: TrialManifest {
                    schema: BUNDLE_SCHEMA_V1.to_string(),
                    stratum: Stratum::CrfStrobe,
                    trial_index: idx as u32,
                    roi_phase: RoiPhase::None,
                    roi_apply_outcome: None,
                    chained_bursts: 1,
                    crf_meta: Some(crate::phase2_hw_common::CrfSweepMeta {
                        method: CrfMethod::StrobeSuperposition,
                        step_label: format!("amb_{idx}"),
                        patch_reflectances: None,
                        patch_boxes_norm: None,
                        manual_exposure_100ns: None,
                    }),
                    mode: CaptureMode::Concurrent,
                    rgb: RgbFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        capture_start_offset_us: 0,
                        capture_end_offset_us: 10,
                    },
                    ir: IrFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        ir_metadata_crop: "none".to_string(),
                        ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                        white_level: Some(255),
                        grey16_shift: None,
                        metadata_inverted: false,
                        ambient_observed: true,
                        camera_classified_frames: 2,
                        camera_lit_frames: 1,
                        gate_index: Some(0),
                        lit_mean: f32::from(lit_code),
                        ambient_mean: f32::from(dark_code),
                        rgb_ir_skew_ms: 0.0,
                    },
                    raw_gate_snapshot: None,
                    burst_frames: vec![
                        mk_bf(0, BurstIllumination::Lit, lit_t_100ns, lit_code),
                        mk_bf(1, BurstIllumination::Dark, dark_t_100ns, dark_code),
                    ],
                },
                rgb: vec![128u8; 8 * 8 * 3],
                ir_gate: lit_px.clone(),
                burst_pixels: vec![lit_px, dark_px],
                raw_gate: None,
            });
        }

        let (strobe_fit, _, _) = fit_hw1_for_range(&trials, true, CodeRange::Full0To255);
        let fit = strobe_fit.expect("HW-1 fit must succeed with 1e8 CaptureStats units");
        assert!(
            (fit.gamma_hat - 1.0).abs() <= 0.05,
            "expected linear gamma ~1.0 under phase-alternating AE, got {}",
            fit.gamma_hat
        );
        assert!(
            fit.pass,
            "expected HW-1 strobe pass under phase-alternating 1e8 CaptureStats: {fit:?}"
        );
    }

    #[test]
    fn five_byte_username_canary_redacts_camera_tag_without_breaking_prose() {
        assert!(
            is_distinctive_runtime_token("alice"),
            "5-byte username 'alice' must be registered as a distinctive canary"
        );
        for benign in ["frame", "phase", "trial", "spoof", "model", "total"] {
            assert!(
                !is_distinctive_runtime_token(benign),
                "fixed report word '{benign}' must stay in BENIGN_REPORT_VOCAB"
            );
        }

        let canaries = collect_runtime_canaries(&[], &[], None, Some("alice"), None);
        assert!(
            canaries.iter().any(|c| c == "alice"),
            "collect_runtime_canaries must include USER=alice: {canaries:?}"
        );
        let canary_refs: Vec<&str> = canaries.iter().map(String::as_str).collect();
        assert_eq!(
            sanitize_share_safe_tag("alice-laptop", &canary_refs),
            "redacted",
            "camera_tag containing 5-byte USER=alice must be redacted"
        );

        let report = CampaignReportData {
            campaign: CampaignManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                camera_tag: "alice-laptop".to_string(),
                vid_pid: "3277:0059".to_string(),
                driver: "uvcvideo".to_string(),
                kernel: "6.15.0".to_string(),
                mode: CaptureMode::Sequential,
                git_sha: "416823eb".to_string(),
                created_utc: "2026-12-29T00:00:00Z".to_string(),
            },
            n_subjects: 1,
            records: Vec::new(),
            hw1: Hw1CampaignSummary {
                strobe_fit: None,
                chart_fit: None,
                manual_fit: None,
                selected_model: InverseCrfModel::Linear,
                selected_range: CodeRange::Full0To255,
                selected_pedestal: 0.0,
                pass: false,
            },
            hw2: Hw2CampaignSummary {
                ae_sync_trials: 0,
                valid_lag_trials: 0,
                lag_aligned_trials: 0,
                lag_mismatched_trials: 0,
                passed_lag_trials: 0,
                lag_sync_verified: false,
                median_r_lit_0: None,
                median_r_lit_m1: None,
                median_r_lit_p1: None,
                median_res_capture_stats: None,
                median_res_border_only: None,
                median_res_uncompensated: None,
                phase_alternating_count: 0,
                inverted_detected_count: 0,
                last_diagnostic: LagDiagnostic::ConstantExposure,
                pass: false,
            },
            hw3_pass: false,
            hw4_pass: false,
            hw5_pass: false,
            hw6_status: GateStatus::NotRun,
            hw7_pass: false,
            hw3_attacks_accepted: 0,
            hw3_attacks_abstained: 0,
            hw3_attacks_total: 0,
            hw3_vinyl_accepted: 0,
            hw3_vinyl_abstained: 0,
            hw3_vinyl_total: 0,
            hw3_phot_auc: None,
            hw3_stereo_auc: None,
            hw3_tripod_stereo_auc: None,
            hw3_cotton_shift: None,
            hw3_phone_kappa_sep: None,
            hw4_bpcer_spoofs: 0,
            hw4_bpcer_total: 0,
            hw4_indoor_abstains: 0,
            hw4_indoor_total: 0,
            hw4_led_err_p95_cm: None,
            hw4_glasses_bpcer_delta: None,
            hw5_ngf_stats: FrontendStats {
                valid_match_rate: 0.0,
                median_match_count: 0.0,
                flat_vinyl_abs_s_relief_median: f64::INFINITY,
                genuine_vs_vinyl_auc: 0.0,
                bias_gap_sigma: 0.0,
                p95_total_cpu_ms: f64::INFINITY,
            },
            hw5_dual_stats: FrontendStats {
                valid_match_rate: 0.0,
                median_match_count: 0.0,
                flat_vinyl_abs_s_relief_median: f64::INFINITY,
                genuine_vs_vinyl_auc: 0.0,
                bias_gap_sigma: 0.0,
                p95_total_cpu_ms: f64::INFINITY,
            },
            hw5_selection: StereoFrontendChoice::SubThresholdBaseline,
            hw5_seq_high_noise_abstains: 0,
            hw5_seq_false_stereo_spoofs: 0,
            hw5_seq_evaluated: 0,
            hw5_seq_skew_p50_ms: None,
            hw5_torr_gric_margin: None,
            hw5_fundamental_sampson_rms_px: None,
            hw5_fundamental_dlt_s7_s8: None,
            hw6_latency: Hw6LatencySummary::default(),
            hw7: Hw7Summary::default(),
            hw7_effective_white_levels: vec![Some(255)],
        };
        let (jsonl, md) = build_share_safe_exports(&report, &canary_refs)
            .expect("share-safe export with USER=alice must redact tag and pass audit");
        assert!(!jsonl.to_ascii_lowercase().contains("alice"));
        assert!(!md.to_ascii_lowercase().contains("alice"));
    }

    #[test]
    fn hw2_linearizes_nonuniform_srgb_pixels_before_averaging_and_routes_ngf_photometry() {
        // Spatially nonuniform equal-area sRGB frames: dark [0.0, 0.01], lit [0.0, 0.05]
        // across exposures [0.25, 0.50, 1.00, 1.50, 2.00]. Linearizing pixels before
        // averaging keeps the CaptureStats active residual well below 5%, whereas
        // linearizing mean_luma inflates CV above 10%.
        let srgb_lut =
            InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
        let exposures = [0.25_f64, 0.50, 1.00, 1.50, 2.00];
        let mut frames = Vec::new();
        let mut pixels = Vec::new();
        let mut idx = 0usize;
        for &e in &exposures {
            for (illum, bright_lin) in [
                (BurstIllumination::Lit, 0.05_f64),
                (BurstIllumination::Dark, 0.01_f64),
            ] {
                let dark_code =
                    encode_synthetic_u8(0.0, InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255)
                        .round() as u8;
                let bright_code = encode_synthetic_u8(
                    e * bright_lin,
                    InverseCrfModel::SrgbPiecewise,
                    CodeRange::Full0To255,
                )
                .round() as u8;
                let mut buf = vec![dark_code; 128];
                buf.extend(std::iter::repeat_n(bright_code, 128));
                let mean_luma = buf.iter().map(|&p| f64::from(p)).sum::<f64>() / (buf.len() as f64);
                frames.push(BurstFrameManifest {
                    index: idx,
                    sub_burst_index: 0,
                    file: format!("ir_burst/frame_{idx:02}.pgm"),
                    illumination: illum,
                    capture_stats: Some(CaptureStatsManifest {
                        exposure_time_100ns: Some((e * 100_000.0).round() as u64),
                        iso_speed: Some(100),
                        sensor_framerate_num: Some(30),
                        sensor_framerate_den: Some(1),
                    }),
                    timestamp_us: 10_000 + (idx as u64) * 33_333,
                    clock: "Monotonic".to_string(),
                    source: "EndOfFrame".to_string(),
                    stream_epoch: 0,
                    discontinuity: false,
                    mean_luma,
                    is_gate_frame: idx == 0,
                });
                pixels.push(buf);
                idx += 1;
            }
        }

        let (cv_px, _) = compute_scalar_active_residuals(&frames, Some(&pixels), Some(&srgb_lut));
        let (cv_mean, _) = compute_scalar_active_residuals(&frames, None, Some(&srgb_lut));
        let cv_px = cv_px.expect("pixel-linearized CaptureStats CV");
        let cv_mean = cv_mean.expect("mean-first CaptureStats CV");
        assert!(
            cv_px < 0.02,
            "pixel-first inverse-CRF linearization must stay < 2% CV, got {cv_px}"
        );
        assert!(
            cv_mean > 0.08,
            "mean-first linearization on nonuniform sRGB should exceed 8% CV, got {cv_mean}"
        );

        // Verify select_primary_photometry aligns verdict/AUC photometry with the
        // selected stereo front-end and capture mode.
        let mk_phot = |dr2: f32| MeshPhotometryMetrics {
            valid_vertices: 100,
            forehead_count: 20,
            nose_bridge_count: 15,
            nasal_left_count: 15,
            nasal_right_count: 15,
            cheek_left_count: 18,
            cheek_right_count: 17,
            nasal_parallax_uncompensated: false,
            flat_active_field: false,
            forehead_occluded_dropped: false,
            led_pos_cm: Some([1.0, 2.0]),
            flux_phi: Some(1.0),
            pedestal_frac: Some(0.01),
            r2_3d: Some(0.85),
            r2_2d_lin: Some(0.20),
            r2_2d_quad: Some(0.85 - dr2),
            delta_r2_lin: Some(0.65),
            delta_r2_quad: Some(dr2),
            huber_loss_ratio_quad_over_3d: Some(1.5),
            shared_huber_delta: Some(0.01),
            nasal_err_ratio_2d_over_3d: Some(1.4),
            i3d_corr: Some(0.7),
            abstain_reason: None,
        };
        let p_ngf = mk_phot(0.31);
        let p_nat = mk_phot(0.77);
        assert_eq!(
            select_primary_photometry(
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                Some(&p_ngf),
                Some(&p_nat),
            )
            .and_then(|p| p.delta_r2_quad),
            Some(0.31)
        );
        for (mode, choice) in [
            (CaptureMode::Concurrent, StereoFrontendChoice::DualFaceMesh),
            (
                CaptureMode::Concurrent,
                StereoFrontendChoice::SubThresholdBaseline,
            ),
            (
                CaptureMode::Sequential,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
            ),
        ] {
            assert_eq!(
                select_primary_photometry(mode, choice, Some(&p_ngf), Some(&p_nat))
                    .and_then(|p| p.delta_r2_quad),
                Some(0.77)
            );
        }
    }

    #[test]
    fn hw2_rejects_two_frame_lag_displacement_and_hw1_applies_crf_before_pixel_averaging() {
        // 1. HW-2: 240-frame phase-alternating sequence with a 2-frame CaptureStats
        // displacement (r(0) ~ 0.998, r(+-1) ~ 0.09, r(-2) ~ 0.9999) MUST fail
        // lag0_dominates and hw2_lag_passed both per-trial and campaign-wide.
        let n_frames = 240usize;
        let true_exps: Vec<f64> = (0..n_frames)
            .map(|k| {
                let phase = (k as f64) / (n_frames as f64);
                if k % 2 == 0 {
                    // Slowly varying Lit exposure (10_000..30_000).
                    10_000.0 + 20_000.0 * (0.5 - 0.5 * (std::f64::consts::TAU * phase).cos())
                } else {
                    // Opposite-phase Dark exposure (constant/low correlation with Lit).
                    8_000.0 + 4_000.0 * (std::f64::consts::TAU * 3.0 * phase).sin().abs()
                }
            })
            .collect();
        let lag2_frames: Vec<BurstFrameManifest> = (0..n_frames)
            .map(|k| {
                let illum = if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                };
                let scale = true_exps[k] / 10_000.0;
                let luma = if illum == BurstIllumination::Lit {
                    scale * 60.0
                } else {
                    scale * 20.0
                };
                // Report metadata displaced by +2 frames (so true exposure sits at k-2).
                let meta_exp = true_exps[k.saturating_sub(2)].round() as u64;
                make_burst_frame(
                    k,
                    illum,
                    Some(meta_exp),
                    Some(100),
                    1_000_000 + (k as u64) * 33_333,
                    1,
                    luma,
                )
            })
            .collect();
        let lag2_eval = evaluate_capture_stats_lag(&lag2_frames);
        assert_eq!(lag2_eval.diagnostic, LagDiagnostic::Valid);
        assert!(
            lag2_eval.r_lit[0].is_some_and(|rm2| rm2 > 0.99),
            "expected strong r(-2) on 2-frame displacement: {:?}",
            lag2_eval.r_lit
        );
        assert!(
            !lag2_eval.lag0_dominates,
            "2-frame displaced phase-alternating metadata must fail lag0_dominates: {:?}",
            lag2_eval.r_lit
        );
        assert!(!lag2_eval.hw2_lag_passed);

        // 2. HW-1: gamma=2.2 camera with spatially nonuniform equal-area dark radiances
        // k * [0.02, 0.10] and fixed additive active radiances [0.10, 0.01] across
        // k = 1..=4. Applying candidate inverse CRFs to individual pixels before
        // averaging recovers gamma ~ 2.20 instead of biasing to ~1.79.
        let model = InverseCrfModel::PowerGamma { gamma: 2.2 };
        let range = CodeRange::Full0To255;
        let mut trials = Vec::new();
        for k in 1..=4usize {
            let kf = k as f64;
            let d0 = encode_synthetic_u8(kf * 0.02, model, range).round() as u8;
            let d1 = encode_synthetic_u8(kf * 0.10, model, range).round() as u8;
            let l0 = encode_synthetic_u8(kf * 0.02 + 0.10, model, range).round() as u8;
            let l1 = encode_synthetic_u8(kf * 0.10 + 0.01, model, range).round() as u8;
            // Build 8x8 frames where center_box [0.25..0.75] (rows 2..6, cols 2..6)
            // has exact equal-area split (left half vs right half).
            let mk_frame = |a: u8, b: u8| -> Vec<u8> {
                let mut px = vec![0u8; 8 * 8];
                for y in 0..8 {
                    for x in 0..8 {
                        px[y * 8 + x] = if x < 4 { a } else { b };
                    }
                }
                px
            };
            let lit_px = mk_frame(l0, l1);
            let dark_px = mk_frame(d0, d1);
            let lit_mean = lit_px.iter().map(|&p| f64::from(p)).sum::<f64>() / 64.0;
            let dark_mean = dark_px.iter().map(|&p| f64::from(p)).sum::<f64>() / 64.0;
            trials.push(LoadedTrialBundle {
                trial_dir_name: format!("trial_{k:03}"),
                manifest: TrialManifest {
                    schema: BUNDLE_SCHEMA_V1.to_string(),
                    stratum: Stratum::CrfStrobe,
                    trial_index: k as u32,
                    roi_phase: RoiPhase::None,
                    roi_apply_outcome: None,
                    chained_bursts: 1,
                    crf_meta: Some(crate::phase2_hw_common::CrfSweepMeta {
                        method: CrfMethod::StrobeSuperposition,
                        step_label: format!("step_{k}"),
                        patch_reflectances: None,
                        patch_boxes_norm: None,
                        manual_exposure_100ns: None,
                    }),
                    mode: CaptureMode::Concurrent,
                    rgb: RgbFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        capture_start_offset_us: 0,
                        capture_end_offset_us: 10,
                    },
                    ir: IrFrameManifest {
                        width: 8,
                        height: 8,
                        sensor_rotation: SensorRotation::Deg0,
                        ir_metadata_crop: "none".to_string(),
                        ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                        white_level: Some(255),
                        grey16_shift: None,
                        metadata_inverted: false,
                        ambient_observed: true,
                        camera_classified_frames: 2,
                        camera_lit_frames: 1,
                        gate_index: Some(0),
                        lit_mean: lit_mean as f32,
                        ambient_mean: dark_mean as f32,
                        rgb_ir_skew_ms: 0.0,
                    },
                    raw_gate_snapshot: None,
                    burst_frames: vec![
                        make_burst_frame(
                            0,
                            BurstIllumination::Lit,
                            None,
                            None,
                            10_000,
                            1,
                            lit_mean,
                        ),
                        make_burst_frame(
                            1,
                            BurstIllumination::Dark,
                            None,
                            None,
                            43_333,
                            1,
                            dark_mean,
                        ),
                    ],
                },
                rgb: vec![128u8; 8 * 8 * 3],
                ir_gate: lit_px.clone(),
                burst_pixels: vec![lit_px, dark_px],
                raw_gate: None,
            });
        }
        let (strobe_fit, _, _) = fit_hw1_for_range(&trials, false, range);
        let fit = strobe_fit.expect("nonuniform gamma-2.2 HW-1 strobe fit");
        // Under 8-bit quantization of the 2-code active step on the bright half
        // (168->170 at k=4), the exact pixel-first optimum is ~2.097 (versus
        // ~1.790 when averaging encoded codes before applying the inverse CRF).
        assert!(
            (fit.gamma_hat - 2.2).abs() <= 0.12,
            "pixel-first inverse CRF must stay near 2.20 on 8-bit nonuniform scene (got {})",
            fit.gamma_hat
        );
        assert!(
            fit.pass,
            "nonuniform gamma-2.2 HW-1 fit should pass: {fit:?}"
        );
        // Contrast against the biased mean-first scalar fit on the same frames.
        let mean_pairs: Vec<StrobeCrfPair> = trials
            .iter()
            .map(|t| StrobeCrfPair {
                i_dark: f64::from(t.manifest.ir.ambient_mean),
                i_lit: f64::from(t.manifest.ir.lit_mean),
                e_dark: 1.0,
                e_lit: 1.0,
            })
            .collect();
        let mean_fit =
            fit_crf_strobe_superposition(&mean_pairs, range).expect("mean-first comparison fit");
        assert!(
            mean_fit.gamma_hat < 1.85 && fit.gamma_hat > mean_fit.gamma_hat + 0.25,
            "pixel-first fit ({}) must remove mean-first Jensen bias ({})",
            fit.gamma_hat,
            mean_fit.gamma_hat
        );
    }

    #[test]
    fn hw3_hw4_calibrated_phot_threshold_subthreshold_stereo_guard_and_diagnostic_led_err() {
        let valid_rad = LinearLockInResult {
            width: 16,
            height: 16,
            lit_ref_linear: vec![0.4; 256],
            active_delta_l: vec![0.3; 256],
            ambient_l: vec![0.1; 256],
            valid_mask: vec![1; 256],
            anchor_idx: Some(0),
            quality: RadiometricQuality {
                kernel: Some(LockInKernel::DetrendedTriplet),
                exposure_norm_source: ExposureNormSource::Uncompensated,
                n_lit: 2,
                n_dark: 1,
                valid_face_frac: 0.98,
                skin_saturated_frac: 0.0,
                grey16_zero_shift_clamp: false,
                active_median: 0.30,
                ambient_median: 0.10,
                active_to_ambient_eta: 3.0,
                noise_sigma_delta_l: 0.01,
                noise_sigma_frame: 0.008,
                emva_snr_est: 30.0,
                strobe_cov_slope: 0.92,
                negative_active_frac: 0.0,
                emissive_display_anomaly: false,
                abstain_reason: None,
            },
        };
        let make_phot = |dr2: f32, huber: f32| MeshPhotometryMetrics {
            valid_vertices: 180,
            forehead_count: 40,
            nose_bridge_count: 20,
            nasal_left_count: 20,
            nasal_right_count: 20,
            cheek_left_count: 40,
            cheek_right_count: 40,
            nasal_parallax_uncompensated: false,
            flat_active_field: false,
            forehead_occluded_dropped: false,
            led_pos_cm: Some([1.0, -0.5]),
            flux_phi: Some(100.0),
            pedestal_frac: Some(0.02),
            r2_3d: Some(0.50),
            r2_2d_lin: Some(0.30),
            r2_2d_quad: Some(0.50 - dr2),
            delta_r2_lin: Some(0.20),
            delta_r2_quad: Some(dr2),
            huber_loss_ratio_quad_over_3d: Some(huber),
            shared_huber_delta: Some(0.01),
            nasal_err_ratio_2d_over_3d: Some(1.0),
            i3d_corr: None,
            abstain_reason: None,
        };
        let glasses_live = make_phot(-0.10, 1.0);
        let glare_outlier_live = make_phot(-0.50, 0.80);
        let vinyl_spoof = make_phot(-0.50, 0.25);
        let noisy_stereo = StereoReliefMetrics {
            match_count: 180,
            ref_plane_count: 120,
            protruding_count: 45,
            homography_rgb_to_ir: None,
            sigma_perp_px: Some(0.45),
            s_relief: Some(0.8),
            beta_relief: Some(0.01),
            beta_raw_px_per_cm: Some(0.2),
            sse_planar: Some(10.0),
            sse_pp: Some(10.5),
            delta_bic_pp: Some(-4.0),
            relief_r2: Some(0.02),
            pp_residual_rms_px: Some(0.5),
            nasal_mean_parallax_px: Some(0.1),
            nasal_rms_residual_px: Some(0.4),
            ref_plane_parallax_rms_px: Some(0.4),
            nasal_minus_forehead_px: Some(0.1),
            abstain_reason: None,
        };
        let noisy_bulk = BulkScaleEvaluation {
            iod_px_3d: 48.0,
            kappa_ratio: Some(2.4),
            scale_decoupled: true,
            depth_extrapolated: false,
        };

        // Glasses-on live and single-metric glare outlier stay live under the joint rule.
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                true,
                Some(&valid_rad),
                Some(&glasses_live),
                None,
                None,
            ),
            "live"
        );
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                true,
                Some(&valid_rad),
                Some(&glare_outlier_live),
                None,
                None,
            ),
            "live"
        );
        // Glossy vinyl meeting joint L2+Huber thresholds (dr2 < -0.45 && huber < 0.42) is denied.
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                true,
                Some(&valid_rad),
                Some(&vinyl_spoof),
                None,
                None,
            ),
            "spoof"
        );
        // When HW-5 selects SubThresholdBaseline, neither dense stereo nor 5-point bulk
        // disparity may emit stereo-driven spoof verdicts on bona-fide frames.
        assert!(select_primary_bulk(
            StereoFrontendChoice::SubThresholdBaseline,
            Some(&noisy_bulk)
        )
        .is_none());
        assert!(select_primary_bulk(
            StereoFrontendChoice::RgbMasterNgfEpipolar,
            Some(&noisy_bulk)
        )
        .is_some());
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::SubThresholdBaseline,
                true,
                Some(&valid_rad),
                Some(&glasses_live),
                Some(&noisy_stereo),
                Some(&noisy_bulk),
            ),
            "live"
        );
        // When stereo baseline IS active, bulk kappa_ratio > 1.35 still denies spoofs.
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::RgbMasterNgfEpipolar,
                true,
                Some(&valid_rad),
                Some(&glasses_live),
                None,
                Some(&noisy_bulk),
            ),
            "spoof"
        );
        // Track 2.2 photometry still denies vinyl even under SubThresholdBaseline.
        assert_eq!(
            evaluate_phase2_verdict(
                CaptureMode::Concurrent,
                StereoFrontendChoice::SubThresholdBaseline,
                true,
                Some(&valid_rad),
                Some(&vinyl_spoof),
                Some(&noisy_stereo),
                Some(&noisy_bulk),
            ),
            "spoof"
        );

        // HW-4 hard gate checks BPCER, indoor abstain, and glasses delta (LED error is diagnostic).
        assert!(evaluate_hw4_pass(60, 0, 60, 2, Some(0.0)));
        assert!(!evaluate_hw4_pass(0, 0, 0, 0, None));
        assert!(!evaluate_hw4_pass(60, 2, 60, 0, Some(0.0)));
        assert!(!evaluate_hw4_pass(60, 0, 60, 4, Some(0.0)));
        assert!(!evaluate_hw4_pass(60, 0, 60, 0, Some(0.03)));
    }

    #[test]
    fn hw7_brio_250_rail_effective_white_level_recognizes_washout_and_keeps_unclipped_clean() {
        let brio_rail =
            effective_isp_white_level_for_device("046d:085e", RawIrPixelFormat::Grey8, Some(255));
        assert_eq!(brio_rail, Some(250));
        let asus_rail =
            effective_isp_white_level_for_device("3277:0059", RawIrPixelFormat::Grey8, Some(255));
        assert_eq!(asus_rail, Some(255));

        let (w, h) = (120u32, 120u32);
        let bbox = [16.0_f32, 14.0, 104.0, 106.0];
        let lm = [
            [42.0_f32, 46.0],
            [78.0_f32, 46.0],
            [60.0_f32, 64.0],
            [46.0_f32, 84.0],
            [74.0_f32, 84.0],
        ];
        // Textured face clipped hard at BRIO's 250 ISP rail (zero pixels reach 255).
        let mut brio_clipped = textured_face_u8(w, h);
        for y in 16..42 {
            for x in 32..88 {
                brio_clipped[y * (w as usize) + x] = 250;
            }
        }
        assert_eq!(
            irlume_auth::saturated_frac_of(&brio_clipped, w, h, Some(&bbox), Some(255)),
            Some(0.0),
            "255 ceiling is blind to BRIO 250-rail washout"
        );
        let sat_250 = irlume_auth::saturated_frac_of(&brio_clipped, w, h, Some(&bbox), brio_rail)
            .expect("250-rail sat frac");
        assert!(
            sat_250 > IR_SATURATED_FRAC_MAX,
            "expected > {IR_SATURATED_FRAC_MAX} clipped at 250 rail, got {sat_250}"
        );
        let snap_clipped = RawIrFrameSnapshot {
            payload: brio_clipped,
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_clipped = evaluate_oriented_flat_cross_saturation(
            &snap_clipped,
            &bbox,
            &lm,
            SensorRotation::Deg0,
        )
        .expect("flat_cross 250-rail");
        assert!(fc_clipped.tight_washout_flagged);

        // Truly unclipped frame (max < 248) has 0.0 saturation at 250 rail and 0 flat_cross FP.
        let unclipped = textured_face_u8(w, h);
        assert!(unclipped.iter().copied().max().unwrap_or(0) < 248);
        assert_eq!(
            irlume_auth::saturated_frac_of(&unclipped, w, h, Some(&bbox), brio_rail),
            Some(0.0)
        );
        let snap_clean = RawIrFrameSnapshot {
            payload: unclipped,
            pixel: RawIrPixelFormat::Grey8,
            width: w,
            height: h,
            stride_bytes: w as usize,
        };
        let fc_clean =
            evaluate_oriented_flat_cross_saturation(&snap_clean, &bbox, &lm, SensorRotation::Deg0)
                .expect("flat_cross unclipped");
        assert!(!fc_clean.tight_washout_flagged);

        // Campaign effective-rail aggregation reports every distinct effective rail
        // (and explicit mixed summary) instead of dropping rails after the first Some.
        assert_eq!(
            format_effective_white_levels(&collect_distinct_effective_white_levels([
                Some(250),
                Some(250),
            ])),
            "250"
        );
        assert_eq!(
            format_effective_white_levels(&collect_distinct_effective_white_levels([None, None])),
            "none"
        );
        assert_eq!(
            format_effective_white_levels(&collect_distinct_effective_white_levels([
                Some(250),
                Some(235),
                Some(250),
            ])),
            "mixed (235, 250)"
        );
        assert_eq!(
            format_effective_white_levels(&collect_distinct_effective_white_levels([
                None,
                Some(250),
            ])),
            "mixed (none, 250)"
        );
    }
}

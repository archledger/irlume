// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline Gate 1 ablation: per-enrollment `SO(512)` IR-to-RGB calibration.
//!
//! Reads paired `(identity, condition, rgb_emb[512], ir_emb[512])` JSONL records
//! (or runs deterministic synthetic data with `--synthetic`) and evaluates:
//! - (a) raw IR-vs-IR (best-of-N and raw IR centroid)
//! - (b) `LegacyRidge` (`irlume_core::calib::fit`) IR-vs-IR (best-of-N and centroid)
//! - (c) `GeodesicTransportV1` (`n = 3..=7`) and `ProcrustesSubspaceV1`
//!   (`n = 8..=15`, sweeping `theta_sec` in `{15, 30, 45, 90}` deg) on
//!   cross-spectral IR-to-RGB (best-of-N and RGB centroid)
//! - (d) combined raw IR-vs-IR + isometric IR-to-RGB rescue (best-of-N and centroid)
//!
//! Reports exact Gram orthogonality error, FRR/FAR tables over `0.50..=0.70`,
//! and the Tufts FAR check (`<= 4.86e-5`). Fails with non-zero exit if any
//! fitted isometric calibration exhibits Gram orthogonality error `>= 1e-6`.
//!
//! Usage:
//!   cargo run --release --locked -p irlume-auth --example calib_ablation -- --synthetic
//!   cargo run --release --locked -p irlume-auth --example calib_ablation -- --input pairs.jsonl

use irlume_core::calib::{
    fit as fit_legacy_ridge, fit_isometric_with_caps, IsometricCalibration, MAX_PRIMARY_ANGLE_RAD,
    PROCRUSTES_MIN_PAIRS,
};
use irlume_vision::align::cosine;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::ExitCode;

const DIM: usize = 512;
const MAX_GRAM_ORTH_ERR: f64 = 1e-6;
const TUFTS_FAR_LIMIT: f64 = 4.86e-5;
const THRESHOLDS: [f32; 6] = [0.50, 0.55, 0.60, 0.635, 0.65, 0.70];
const SEC_CAPS_DEG: [Option<f64>; 4] = [Some(15.0), Some(30.0), Some(45.0), Some(90.0)];
const DEFAULT_ENROLL_NS: [usize; 13] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const SYNTH_ENROLL_NS: [usize; 6] = [3, 5, 7, 8, 12, 15];
const SYNTH_SEED: u64 = 0xCA1B_5051_2026_1227;

#[derive(Clone, Debug)]
struct PairedRecord {
    identity: String,
    condition: String,
    rgb_emb: Vec<f32>,
    ir_emb: Vec<f32>,
}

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
        let bits = (self.next_u64() >> 11).max(1);
        (bits as f64) / ((1u64 << 53) as f64)
    }

    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_unit_open();
        let u2 = self.next_unit_open();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

fn normalize_unit_f64(raw: &[f64]) -> Option<Vec<f32>> {
    if raw.is_empty() || raw.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let norm_sq: f64 = raw.iter().map(|v| v * v).sum();
    if norm_sq <= 1e-18 || !norm_sq.is_finite() {
        return None;
    }
    let inv = 1.0 / norm_sq.sqrt();
    Some(raw.iter().map(|v| (*v * inv) as f32).collect())
}

fn normalize_unit_f32(raw: &[f32]) -> Option<Vec<f32>> {
    let widened: Vec<f64> = raw.iter().map(|&v| f64::from(v)).collect();
    normalize_unit_f64(&widened)
}

fn random_unit_f64(rng: &mut SplitMix64, dim: usize) -> Vec<f64> {
    let mut v: Vec<f64> = (0..dim).map(|_| rng.next_normal()).collect();
    let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-12);
    for x in &mut v {
        *x /= norm;
    }
    v
}

fn generate_synthetic_dataset(num_ids: usize, scans_per_id: usize, seed: u64) -> Vec<PairedRecord> {
    let mut rng = SplitMix64::new(seed);
    let global_ir_shift = random_unit_f64(&mut rng, DIM);
    let mut out = Vec::with_capacity(num_ids * scans_per_id);

    for id_idx in 0..num_ids {
        let identity = format!("synth_{id_idx:03}");
        let base_rgb = random_unit_f64(&mut rng, DIM);
        let id_ir_shift = random_unit_f64(&mut rng, DIM);

        for scan_idx in 0..scans_per_id {
            let condition = match scan_idx % 4 {
                0 | 1 => "normal",
                2 => "lowlight",
                _ => "glasses",
            };
            let rgb_noise_sigma = if condition == "normal" { 0.015 } else { 0.020 };
            let ir_noise_sigma = if condition == "normal" { 0.016 } else { 0.024 };

            let rgb_raw: Vec<f64> = base_rgb
                .iter()
                .map(|&x| x + rgb_noise_sigma * rng.next_normal())
                .collect();
            let ir_raw: Vec<f64> = base_rgb
                .iter()
                .zip(global_ir_shift.iter())
                .zip(id_ir_shift.iter())
                .map(|((&r, &g), &s)| r + 0.55 * g + 0.25 * s + ir_noise_sigma * rng.next_normal())
                .collect();

            if let (Some(rgb_emb), Some(ir_emb)) =
                (normalize_unit_f64(&rgb_raw), normalize_unit_f64(&ir_raw))
            {
                out.push(PairedRecord {
                    identity: identity.clone(),
                    condition: condition.to_string(),
                    rgb_emb,
                    ir_emb,
                });
            }
        }
    }
    out
}

fn parse_emb_field(val: &Value) -> Option<Vec<f32>> {
    let arr = val.as_array()?;
    let mut raw = Vec::with_capacity(arr.len());
    for item in arr {
        let f = item.as_f64()?;
        if !f.is_finite() {
            return None;
        }
        raw.push(f);
    }
    normalize_unit_f64(&raw)
}

fn load_jsonl_dataset(path: &str) -> Result<Vec<PairedRecord>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {path}: {e}"))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    let mut expected_dim: Option<usize> = None;

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| format!("{path}:{}: read error: {e}", line_idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("{path}:{}: invalid JSON: {e}", line_idx + 1))?;
        let identity = v
            .get("identity")
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("{path}:{}: missing string 'identity'", line_idx + 1))?
            .to_string();
        let condition = v
            .get("condition")
            .and_then(|x| x.as_str())
            .unwrap_or("default")
            .to_string();
        let rgb_emb = v
            .get("rgb_emb")
            .and_then(parse_emb_field)
            .ok_or_else(|| format!("{path}:{}: invalid 'rgb_emb'", line_idx + 1))?;
        let ir_emb = v
            .get("ir_emb")
            .and_then(parse_emb_field)
            .ok_or_else(|| format!("{path}:{}: invalid 'ir_emb'", line_idx + 1))?;

        if rgb_emb.len() != ir_emb.len() || rgb_emb.is_empty() {
            return Err(format!(
                "{path}:{}: rgb/ir embedding dimension mismatch ({} vs {})",
                line_idx + 1,
                rgb_emb.len(),
                ir_emb.len()
            ));
        }
        match expected_dim {
            Some(d) if d != rgb_emb.len() => {
                return Err(format!(
                    "{path}:{}: inconsistent embedding dim {} != {d}",
                    line_idx + 1,
                    rgb_emb.len()
                ));
            }
            None => expected_dim = Some(rgb_emb.len()),
            _ => {}
        }

        records.push(PairedRecord {
            identity,
            condition,
            rgb_emb,
            ir_emb,
        });
    }

    if records.is_empty() {
        return Err(format!("{path}: no valid paired records found"));
    }
    Ok(records)
}

fn dot_f32_widened(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| f64::from(x) * f64::from(y))
        .sum()
}

/// Exact Gram orthogonality error `||R^T R - I||_F` for an [`IsometricCalibration`].
fn gram_orthogonality_error(cal: &IsometricCalibration) -> f64 {
    match cal {
        IsometricCalibration::GeodesicTransportV1 {
            u1,
            u2,
            cos_theta,
            sin_theta,
            ..
        } => {
            // R = I + U A U^T with U = [u1, u2], A = [[c - 1, -s], [s, c - 1]],
            // B = U^T U, M = A^T + A + A^T B A, and ||U M U^T||_F = sqrt(tr(B M^T B M)).
            let b00 = dot_f32_widened(u1, u1);
            let b01 = dot_f32_widened(u1, u2);
            let b11 = dot_f32_widened(u2, u2);
            let a00 = f64::from(*cos_theta) - 1.0;
            let a01 = -f64::from(*sin_theta);
            let a10 = f64::from(*sin_theta);
            let a11 = a00;

            let mul2 = |x: [[f64; 2]; 2], y: [[f64; 2]; 2]| -> [[f64; 2]; 2] {
                [
                    [
                        x[0][0] * y[0][0] + x[0][1] * y[1][0],
                        x[0][0] * y[0][1] + x[0][1] * y[1][1],
                    ],
                    [
                        x[1][0] * y[0][0] + x[1][1] * y[1][0],
                        x[1][0] * y[0][1] + x[1][1] * y[1][1],
                    ],
                ]
            };
            let b = [[b00, b01], [b01, b11]];
            let a = [[a00, a01], [a10, a11]];
            let a_t = [[a00, a10], [a01, a11]];
            let at_b_a = mul2(mul2(a_t, b), a);
            let m = [
                [
                    a_t[0][0] + a[0][0] + at_b_a[0][0],
                    a_t[0][1] + a[0][1] + at_b_a[0][1],
                ],
                [
                    a_t[1][0] + a[1][0] + at_b_a[1][0],
                    a_t[1][1] + a[1][1] + at_b_a[1][1],
                ],
            ];
            let m_t = [[m[0][0], m[1][0]], [m[0][1], m[1][1]]];
            let bm_t = mul2(b, m_t);
            let bm = mul2(b, m);
            let prod = mul2(bm_t, bm);
            (prod[0][0] + prod[1][1]).max(0.0).sqrt()
        }
        IsometricCalibration::ProcrustesSubspaceV1 {
            dim,
            rank,
            q_t,
            delta,
            ..
        } => {
            let d = *dim;
            let r = *rank;
            let mut qt_err_sq = 0.0f64;
            for i in 0..r {
                let row_i = &q_t[(i * d)..((i + 1) * d)];
                for j in 0..r {
                    let row_j = &q_t[(j * d)..((j + 1) * d)];
                    let target = if i == j { 1.0 } else { 0.0 };
                    let diff = dot_f32_widened(row_i, row_j) - target;
                    qt_err_sq += diff * diff;
                }
            }
            let mut r_mat = Vec::with_capacity(r * r);
            for i in 0..r {
                for j in 0..r {
                    let eye = if i == j { 1.0 } else { 0.0 };
                    r_mat.push(f64::from(delta[i * r + j]) + eye);
                }
            }
            let mut r_err_sq = 0.0f64;
            for i in 0..r {
                for j in 0..r {
                    let mut dot = 0.0f64;
                    for k in 0..r {
                        dot += r_mat[k * r + i] * r_mat[k * r + j];
                    }
                    let target = if i == j { 1.0 } else { 0.0 };
                    let diff = dot - target;
                    r_err_sq += diff * diff;
                }
            }
            qt_err_sq.sqrt().max(r_err_sq.sqrt())
        }
    }
}

fn centroid(vecs: &[Vec<f32>]) -> Option<Vec<f32>> {
    let dim = vecs.first()?.len();
    let mut sum = vec![0.0f64; dim];
    for v in vecs {
        if v.len() != dim {
            return None;
        }
        for (acc, &x) in sum.iter_mut().zip(v.iter()) {
            *acc += f64::from(x);
        }
    }
    normalize_unit_f64(&sum)
}

fn best_of_n_score(probe: &[f32], gallery: &[Vec<f32>]) -> f32 {
    let mut best = f32::NEG_INFINITY;
    for g in gallery {
        let s = cosine(probe, g);
        if s > best {
            best = s;
        }
    }
    best
}

#[derive(Default)]
struct ScoreBucket {
    genuine: Vec<f32>,
    impostor: Vec<f32>,
}

impl ScoreBucket {
    fn frr_at(&self, tau: f32) -> f64 {
        if self.genuine.is_empty() {
            return f64::NAN;
        }
        let rejects = self.genuine.iter().filter(|&&s| s < tau).count();
        (rejects as f64) / (self.genuine.len() as f64)
    }

    fn far_at(&self, tau: f32) -> f64 {
        if self.impostor.is_empty() {
            return f64::NAN;
        }
        let accepts = self.impostor.iter().filter(|&&s| s >= tau).count();
        (accepts as f64) / (self.impostor.len() as f64)
    }

    fn mean_genuine(&self) -> f64 {
        if self.genuine.is_empty() {
            return f64::NAN;
        }
        self.genuine.iter().map(|&x| f64::from(x)).sum::<f64>() / (self.genuine.len() as f64)
    }

    fn mean_impostor(&self) -> f64 {
        if self.impostor.is_empty() {
            return f64::NAN;
        }
        self.impostor.iter().map(|&x| f64::from(x)).sum::<f64>() / (self.impostor.len() as f64)
    }
}

struct IdentitySplit<'a> {
    id: &'a str,
    enroll_ir: Vec<Vec<f32>>,
    enroll_rgb: Vec<Vec<f32>>,
    enroll_ir_cent: Vec<f32>,
    enroll_rgb_cent: Vec<f32>,
    probe_ir: Vec<&'a [f32]>,
}

fn build_splits<'a>(
    grouped: &'a BTreeMap<String, Vec<&'a PairedRecord>>,
    n_enroll: usize,
) -> Vec<IdentitySplit<'a>> {
    let mut splits = Vec::new();
    for (id, recs) in grouped {
        if recs.len() <= n_enroll {
            continue;
        }
        let enroll_ir: Vec<Vec<f32>> = recs[..n_enroll].iter().map(|r| r.ir_emb.clone()).collect();
        let enroll_rgb: Vec<Vec<f32>> =
            recs[..n_enroll].iter().map(|r| r.rgb_emb.clone()).collect();
        let (Some(enroll_ir_cent), Some(enroll_rgb_cent)) =
            (centroid(&enroll_ir), centroid(&enroll_rgb))
        else {
            continue;
        };
        let probe_ir: Vec<&[f32]> = recs[n_enroll..]
            .iter()
            .map(|r| r.ir_emb.as_slice())
            .collect();
        splits.push(IdentitySplit {
            id: id.as_str(),
            enroll_ir,
            enroll_rgb,
            enroll_ir_cent,
            enroll_rgb_cent,
            probe_ir,
        });
    }
    splits
}

struct BaselineSplitCache {
    raw_best: ScoreBucket,
    raw_cent: ScoreBucket,
    ridge_best: ScoreBucket,
    ridge_cent: ScoreBucket,
    raw_best_per_pair: Vec<Vec<Vec<f32>>>,
    raw_cent_per_pair: Vec<Vec<Vec<f32>>>,
}

fn evaluate_baselines(splits: &[IdentitySplit<'_>]) -> BaselineSplitCache {
    let mut raw_best = ScoreBucket::default();
    let mut raw_cent = ScoreBucket::default();
    let mut ridge_best = ScoreBucket::default();
    let mut ridge_cent = ScoreBucket::default();
    let mut raw_best_per_pair = vec![vec![Vec::new(); splits.len()]; splits.len()];
    let mut raw_cent_per_pair = vec![vec![Vec::new(); splits.len()]; splits.len()];

    for (gal_idx, gal) in splits.iter().enumerate() {
        let ridge = fit_legacy_ridge(&gal.enroll_ir, &gal.enroll_rgb);
        let ridge_gallery: Option<(Vec<Vec<f32>>, Vec<f32>)> = ridge.as_ref().and_then(|c| {
            let cal_ir: Option<Vec<Vec<f32>>> = gal
                .enroll_ir
                .iter()
                .map(|v| c.apply(v).and_then(|u| normalize_unit_f32(&u)))
                .collect();
            let cal_ir = cal_ir?;
            let cent = centroid(&cal_ir)?;
            Some((cal_ir, cent))
        });

        for (probe_owner_idx, probe_owner) in splits.iter().enumerate() {
            let is_genuine = gal_idx == probe_owner_idx;
            for &probe in &probe_owner.probe_ir {
                let s_raw_best = best_of_n_score(probe, &gal.enroll_ir);
                let s_raw_cent = cosine(probe, &gal.enroll_ir_cent);
                raw_best_per_pair[gal_idx][probe_owner_idx].push(s_raw_best);
                raw_cent_per_pair[gal_idx][probe_owner_idx].push(s_raw_cent);

                if is_genuine {
                    raw_best.genuine.push(s_raw_best);
                    raw_cent.genuine.push(s_raw_cent);
                } else {
                    raw_best.impostor.push(s_raw_best);
                    raw_cent.impostor.push(s_raw_cent);
                }

                if let (Some(c), Some((cal_gal, cal_cent))) = (&ridge, &ridge_gallery) {
                    if let Some(p_cal) = c.apply(probe) {
                        let s_rb = best_of_n_score(&p_cal, cal_gal);
                        let s_rc = cosine(&p_cal, cal_cent);
                        if is_genuine {
                            ridge_best.genuine.push(s_rb);
                            ridge_cent.genuine.push(s_rc);
                        } else {
                            ridge_best.impostor.push(s_rb);
                            ridge_cent.impostor.push(s_rc);
                        }
                    }
                }
            }
        }
    }

    BaselineSplitCache {
        raw_best,
        raw_cent,
        ridge_best,
        ridge_cent,
        raw_best_per_pair,
        raw_cent_per_pair,
    }
}

struct SweepPointResult {
    arms: Vec<(&'static str, ScoreBucket)>,
    geodesic_fits: usize,
    procrustes_fits: usize,
    procrustes_fallbacks: usize,
}

impl SweepPointResult {
    fn regime_label(&self) -> String {
        match (self.procrustes_fits, self.geodesic_fits) {
            (p, 0) if p > 0 => "ProcrustesSubspaceV1".to_string(),
            (0, g) if g > 0 && self.procrustes_fallbacks > 0 => {
                "GeodesicTransportV1(fallback)".to_string()
            }
            (0, g) if g > 0 => "GeodesicTransportV1".to_string(),
            (p, g) if p > 0 && g > 0 => {
                format!("Mixed(Procrustes={p}+GeodesicFallback={g})")
            }
            _ => "None".to_string(),
        }
    }
}

fn evaluate_iso_sweep_point(
    splits: &[IdentitySplit<'_>],
    baselines: &BaselineSplitCache,
    n_enroll: usize,
    theta_sec_deg: Option<f64>,
    max_gram_orth_err: &mut f64,
    max_norm_err: &mut f64,
) -> Result<SweepPointResult, String> {
    let mut iso_best = ScoreBucket::default();
    let mut iso_cent = ScoreBucket::default();
    let mut comb_best = ScoreBucket::default();
    let mut comb_cent = ScoreBucket::default();
    let mut geodesic_fits = 0usize;
    let mut procrustes_fits = 0usize;
    let mut procrustes_fallbacks = 0usize;

    let theta_sec_rad = theta_sec_deg
        .unwrap_or(45.0)
        .to_radians()
        .min(MAX_PRIMARY_ANGLE_RAD);

    for (gal_idx, gal) in splits.iter().enumerate() {
        let iso = fit_isometric_with_caps(
            &gal.enroll_ir,
            &gal.enroll_rgb,
            MAX_PRIMARY_ANGLE_RAD,
            theta_sec_rad,
        )
        .ok_or_else(|| {
            format!(
                "fit_isometric_with_caps returned None for id={} (n={n_enroll})",
                gal.id
            )
        })?;
        match &iso {
            IsometricCalibration::GeodesicTransportV1 { .. } => {
                geodesic_fits += 1;
                if n_enroll >= PROCRUSTES_MIN_PAIRS {
                    procrustes_fallbacks += 1;
                }
            }
            IsometricCalibration::ProcrustesSubspaceV1 { .. } => {
                procrustes_fits += 1;
            }
        }

        let gram_err = gram_orthogonality_error(&iso);
        if !gram_err.is_finite() {
            return Err(format!("non-finite Gram error for id={}", gal.id));
        }
        if gram_err > *max_gram_orth_err {
            *max_gram_orth_err = gram_err;
        }

        for (probe_owner_idx, probe_owner) in splits.iter().enumerate() {
            let is_genuine = gal_idx == probe_owner_idx;
            for (p_idx, &probe) in probe_owner.probe_ir.iter().enumerate() {
                let s_raw_best = baselines.raw_best_per_pair[gal_idx][probe_owner_idx][p_idx];
                let s_raw_cent = baselines.raw_cent_per_pair[gal_idx][probe_owner_idx][p_idx];

                let Some(probe_iso) = iso.apply(probe) else {
                    return Err(format!(
                        "IsometricCalibration::apply failed for id={}",
                        gal.id
                    ));
                };
                let probe_norm = dot_f32_widened(&probe_iso, &probe_iso).sqrt();
                let norm_err = (probe_norm - 1.0).abs();
                if norm_err > *max_norm_err {
                    *max_norm_err = norm_err;
                }

                let s_iso_best = best_of_n_score(&probe_iso, &gal.enroll_rgb);
                let s_iso_cent = cosine(&probe_iso, &gal.enroll_rgb_cent);

                let s_comb_best = s_raw_best.max(s_iso_best);
                let s_comb_cent = s_raw_cent.max(s_iso_cent);

                if is_genuine {
                    iso_best.genuine.push(s_iso_best);
                    iso_cent.genuine.push(s_iso_cent);
                    comb_best.genuine.push(s_comb_best);
                    comb_cent.genuine.push(s_comb_cent);
                } else {
                    iso_best.impostor.push(s_iso_best);
                    iso_cent.impostor.push(s_iso_cent);
                    comb_best.impostor.push(s_comb_best);
                    comb_cent.impostor.push(s_comb_cent);
                }
            }
        }
    }

    Ok(SweepPointResult {
        arms: vec![
            ("iso_ir_to_rgb_best_of_n", iso_best),
            ("iso_ir_to_rgb_centroid", iso_cent),
            ("combined_rescue_best_of_n", comb_best),
            ("combined_rescue_centroid", comb_cent),
        ],
        geodesic_fits,
        procrustes_fits,
        procrustes_fallbacks,
    })
}

fn print_usage() {
    println!(
        "Usage: calib_ablation (--synthetic | --input PATH.jsonl) [--ns 3,4,...,15]\n\
         \n\
         Options:\n\
           --synthetic      Run deterministic synthetic S^511 smoke/ablation dataset\n\
           --input PATH     Load JSONL records with (identity, condition, rgb_emb, ir_emb)\n\
           --ns CSV         Comma-separated enrollment pair counts (default: 3..=15)\n\
           -h, --help       Show this help text"
    );
}

enum Mode {
    Help,
    Synthetic,
    Input(String),
}

fn parse_args() -> Result<(Mode, Vec<usize>), String> {
    let mut args = std::env::args().skip(1);
    let mut mode: Option<Mode> = None;
    let mut explicit_ns: Option<Vec<usize>> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok((Mode::Help, Vec::new()));
            }
            "--synthetic" => {
                mode = Some(Mode::Synthetic);
            }
            "--input" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--input requires a JSONL file path".to_string())?;
                mode = Some(Mode::Input(path));
            }
            "--ns" => {
                let csv = args
                    .next()
                    .ok_or_else(|| "--ns requires a comma-separated list".to_string())?;
                let mut parsed = Vec::new();
                for part in csv.split(',') {
                    let n = part
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --ns entry '{part}': {e}"))?;
                    if !(3..=30).contains(&n) {
                        return Err(format!("--ns value {n} must be within 3..=30"));
                    }
                    parsed.push(n);
                }
                if parsed.is_empty() {
                    return Err("--ns list cannot be empty".to_string());
                }
                explicit_ns = Some(parsed);
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }

    match mode {
        Some(m) => {
            let ns = match explicit_ns {
                Some(v) => v,
                None => match m {
                    Mode::Synthetic => SYNTH_ENROLL_NS.to_vec(),
                    Mode::Input(_) => DEFAULT_ENROLL_NS.to_vec(),
                    Mode::Help => Vec::new(),
                },
            };
            Ok((m, ns))
        }
        None => Err("specify either --synthetic or --input PATH.jsonl (try --help)".to_string()),
    }
}

fn gate1_passed(
    max_gram_orth_err: f64,
    tufts_far_0635_pass: bool,
    frr_le_raw_0635_pass: bool,
) -> bool {
    max_gram_orth_err.is_finite()
        && max_gram_orth_err < MAX_GRAM_ORTH_ERR
        && tufts_far_0635_pass
        && frr_le_raw_0635_pass
}

fn update_tufts_far_0635_gate(
    arm_name: &str,
    tau: f32,
    tufts_ok: bool,
    tufts_far_0635_pass: &mut bool,
) {
    if (tau - 0.635).abs() < 1e-4
        && (arm_name.starts_with("iso_") || arm_name.starts_with("combined_rescue_"))
        && !tufts_ok
    {
        *tufts_far_0635_pass = false;
    }
}

fn update_frr_0635_gate(
    arm_name: &str,
    tau: f32,
    frr: f64,
    baseline_frr: Option<f64>,
    frr_le_raw_0635_pass: &mut bool,
) {
    if (tau - 0.635).abs() < 1e-4
        && (arm_name.starts_with("iso_") || arm_name.starts_with("combined_rescue_"))
    {
        let frr_ok = match baseline_frr {
            Some(base) => frr.is_finite() && base.is_finite() && frr <= base + 1e-12,
            None => false,
        };
        if !frr_ok {
            *frr_le_raw_0635_pass = false;
        }
    }
}

struct Gate1Checks {
    tufts_far_0635_pass: bool,
    frr_le_raw_0635_pass: bool,
}

impl Default for Gate1Checks {
    fn default() -> Self {
        Self {
            tufts_far_0635_pass: true,
            frr_le_raw_0635_pass: true,
        }
    }
}

fn print_arm_rows(
    n_enroll: usize,
    regime: &str,
    theta_label: &str,
    arm_name: &str,
    bucket: &ScoreBucket,
    baseline_frr_0635: Option<f64>,
    gates: &mut Gate1Checks,
) {
    let mg = bucket.mean_genuine();
    let mi = bucket.mean_impostor();
    for &tau in &THRESHOLDS {
        let frr = bucket.frr_at(tau);
        let far = bucket.far_at(tau);
        let tufts_ok = far.is_finite() && far <= TUFTS_FAR_LIMIT;
        update_tufts_far_0635_gate(arm_name, tau, tufts_ok, &mut gates.tufts_far_0635_pass);
        update_frr_0635_gate(
            arm_name,
            tau,
            frr,
            baseline_frr_0635,
            &mut gates.frr_le_raw_0635_pass,
        );
        println!(
            "{n_enroll},{regime},{theta_label},{arm_name},{},{},{mg:.6},{mi:.6},{tau:.3},{frr:.6},{far:.8},{tufts_ok}",
            bucket.genuine.len(),
            bucket.impostor.len()
        );
    }
}

fn main() -> ExitCode {
    let (mode, enroll_ns) = match parse_args() {
        Ok((Mode::Help, _)) => return ExitCode::SUCCESS,
        Ok((m, ns)) => (m, ns),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (source_label, records) = match mode {
        Mode::Help => return ExitCode::SUCCESS,
        Mode::Synthetic => (
            format!("synthetic_s511(ids=8,scans=18,seed=0x{SYNTH_SEED:016x})"),
            generate_synthetic_dataset(8, 18, SYNTH_SEED),
        ),
        Mode::Input(ref path) => match load_jsonl_dataset(path) {
            Ok(r) => (format!("jsonl:{path}"), r),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let mut grouped: BTreeMap<String, Vec<&PairedRecord>> = BTreeMap::new();
    let mut cond_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rec in &records {
        grouped.entry(rec.identity.clone()).or_default().push(rec);
        *cond_counts.entry(rec.condition.clone()).or_insert(0) += 1;
    }

    let mut max_gram_orth_err = 0.0f64;
    let mut max_norm_err = 0.0f64;
    let mut gates = Gate1Checks::default();
    let mut evaluated_configs = 0usize;
    let mut variant_reports = Vec::new();

    println!("n_enroll,regime,theta_sec_deg,arm,n_gen,n_imp,mean_gen,mean_imp,threshold,frr,far,tufts_far_le_4p86e5");

    for &n_enroll in &enroll_ns {
        let splits = build_splits(&grouped, n_enroll);
        if splits.len() < 2 {
            continue;
        }
        let baselines = evaluate_baselines(&splits);
        let raw_best_frr_0635 = baselines.raw_best.frr_at(0.635);
        let raw_cent_frr_0635 = baselines.raw_cent.frr_at(0.635);
        let baseline_arms = [
            ("raw_ir_best_of_n", &baselines.raw_best),
            ("raw_ir_centroid", &baselines.raw_cent),
            ("legacy_ridge_ir_best_of_n", &baselines.ridge_best),
            ("legacy_ridge_ir_centroid", &baselines.ridge_cent),
        ];
        for (arm_name, bucket) in baseline_arms {
            print_arm_rows(
                n_enroll, "Baseline", "na", arm_name, bucket, None, &mut gates,
            );
        }

        let sec_sweep: &[Option<f64>] = if n_enroll < PROCRUSTES_MIN_PAIRS {
            &[None]
        } else {
            &SEC_CAPS_DEG
        };

        for &theta_sec in sec_sweep {
            let sweep = match evaluate_iso_sweep_point(
                &splits,
                &baselines,
                n_enroll,
                theta_sec,
                &mut max_gram_orth_err,
                &mut max_norm_err,
            ) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            evaluated_configs += 1;
            let theta_label = match theta_sec {
                Some(deg) => format!("{deg:.0}"),
                None => "na".to_string(),
            };
            let regime = sweep.regime_label();
            variant_reports.push(serde_json::json!({
                "n_enroll": n_enroll,
                "theta_sec_deg": theta_label,
                "regime": regime,
                "geodesic_fits": sweep.geodesic_fits,
                "procrustes_fits": sweep.procrustes_fits,
                "procrustes_fallbacks": sweep.procrustes_fallbacks,
            }));
            for (arm_name, bucket) in &sweep.arms {
                let baseline_frr = if arm_name.ends_with("_centroid") {
                    Some(raw_cent_frr_0635)
                } else {
                    Some(raw_best_frr_0635)
                };
                print_arm_rows(
                    n_enroll,
                    &regime,
                    &theta_label,
                    arm_name,
                    bucket,
                    baseline_frr,
                    &mut gates,
                );
            }
        }
    }

    if evaluated_configs == 0 {
        eprintln!("error: no enrollment counts had >= 2 identities with > n_enroll scans");
        return ExitCode::FAILURE;
    }

    let gram_ok = max_gram_orth_err.is_finite() && max_gram_orth_err < MAX_GRAM_ORTH_ERR;
    let passed = gate1_passed(
        max_gram_orth_err,
        gates.tufts_far_0635_pass,
        gates.frr_le_raw_0635_pass,
    );
    let summary = serde_json::json!({
        "gate": "calib_ablation",
        "source": source_label,
        "records": records.len(),
        "identities": grouped.len(),
        "conditions": cond_counts,
        "evaluated_configs": evaluated_configs,
        "variant_counts": variant_reports,
        "max_gram_orth_err": max_gram_orth_err,
        "max_gram_orth_err_limit": MAX_GRAM_ORTH_ERR,
        "max_unit_norm_err": max_norm_err,
        "tufts_far_limit": TUFTS_FAR_LIMIT,
        "tufts_far_0635_pass": gates.tufts_far_0635_pass,
        "frr_le_raw_0635_pass": gates.frr_le_raw_0635_pass,
        "status": if passed { "PASS" } else { "FAIL" },
    });
    match serde_json::to_string_pretty(&summary) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("error: failed to serialize summary: {e}");
            return ExitCode::FAILURE;
        }
    }

    if passed {
        ExitCode::SUCCESS
    } else {
        if !gram_ok {
            eprintln!(
                "FAIL: max_gram_orth_err={max_gram_orth_err:.6e} >= limit {MAX_GRAM_ORTH_ERR:.6e}"
            );
        }
        if !gates.tufts_far_0635_pass {
            eprintln!(
                "FAIL: tufts_far_0635_pass=false (isometric/rescue FAR at 0.635 exceeded limit {TUFTS_FAR_LIMIT:.6e})"
            );
        }
        if !gates.frr_le_raw_0635_pass {
            eprintln!(
                "FAIL: frr_le_raw_0635_pass=false (isometric/rescue FRR at 0.635 exceeded uncalibrated raw IR baseline)"
            );
        }
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_geodesic_and_procrustes_gram_errors_under_1e6() {
        let records = generate_synthetic_dataset(6, 12, SYNTH_SEED);
        let mut grouped: BTreeMap<String, Vec<&PairedRecord>> = BTreeMap::new();
        for rec in &records {
            grouped.entry(rec.identity.clone()).or_default().push(rec);
        }

        let mut max_gram = 0.0f64;
        let mut max_norm = 0.0f64;
        for (n, theta) in [(3usize, None), (7, None), (8, Some(45.0)), (10, Some(15.0))] {
            let splits = build_splits(&grouped, n);
            let baselines = evaluate_baselines(&splits);
            assert!(!baselines.raw_best.genuine.is_empty());
            assert!(!baselines.ridge_best.genuine.is_empty());
            let sweep = evaluate_iso_sweep_point(
                &splits,
                &baselines,
                n,
                theta,
                &mut max_gram,
                &mut max_norm,
            )
            .expect("evaluate");
            assert_eq!(sweep.arms.len(), 4);
            for (_, b) in &sweep.arms {
                assert!(!b.genuine.is_empty());
                assert!(!b.impostor.is_empty());
            }
        }
        assert!(max_gram < MAX_GRAM_ORTH_ERR, "gram err {max_gram}");
        assert!(max_norm < 1e-4, "norm err {max_norm}");
    }

    #[test]
    fn geodesic_gram_error_matches_exact_rt_r_minus_i_frobenius_norm() {
        let delta = 1.0e-3_f64;
        let scale = (1.0 + delta).sqrt() as f32;
        let cal = IsometricCalibration::GeodesicTransportV1 {
            u1: vec![1.0, 0.0, 0.0, 0.0],
            u2: vec![0.0, 1.0, 0.0, 0.0],
            cos_theta: scale,
            sin_theta: 0.0,
            theta_rad: 0.0,
            fitted_pairs: 4,
        };
        let actual_delta = f64::from(scale) * f64::from(scale) - 1.0;
        let expected = 2.0_f64.sqrt() * actual_delta.abs();
        let got = gram_orthogonality_error(&cal);
        assert!(
            (got - expected).abs() < 1e-12,
            "expected sqrt(2)*|delta|={expected:.12e}, got {got:.12e}"
        );

        // Also cross-check against dense ||R^T R - I||_F for a general non-orthogonal basis.
        let u1 = vec![1.02_f32, 0.05, -0.01, 0.0];
        let u2 = vec![0.03_f32, 0.98, 0.04, 0.0];
        let c = 0.8_f32;
        let s = 0.62_f32;
        let gen = IsometricCalibration::GeodesicTransportV1 {
            u1: u1.clone(),
            u2: u2.clone(),
            cos_theta: c,
            sin_theta: s,
            theta_rad: 0.64,
            fitted_pairs: 4,
        };
        let mut r = [[0.0_f64; 4]; 4];
        for j in 0..4 {
            let mut e = [0.0_f64; 4];
            e[j] = 1.0;
            let a1: f64 = (0..4).map(|k| e[k] * f64::from(u1[k])).sum();
            let a2: f64 = (0..4).map(|k| e[k] * f64::from(u2[k])).sum();
            let k1 = (f64::from(c) - 1.0) * a1 - f64::from(s) * a2;
            let k2 = f64::from(s) * a1 + (f64::from(c) - 1.0) * a2;
            for i in 0..4 {
                r[i][j] = e[i] + k1 * f64::from(u1[i]) + k2 * f64::from(u2[i]);
            }
        }
        let mut dense_sq = 0.0_f64;
        for i in 0..4 {
            for j in 0..4 {
                let mut dot = 0.0_f64;
                for k in 0..4 {
                    dot += r[k][i] * r[k][j];
                }
                let diff = dot - if i == j { 1.0 } else { 0.0 };
                dense_sq += diff * diff;
            }
        }
        assert!((gram_orthogonality_error(&gen) - dense_sq.sqrt()).abs() < 1e-12);
    }

    #[test]
    fn rank_deficient_n8_reports_geodesic_fallback_and_failed_far_fails_gate1() {
        let v = vec![1.0_f32, 0.0, 0.0, 0.0];
        let mut recs = Vec::new();
        for id in ["alice", "bob"] {
            for _ in 0..9 {
                recs.push(PairedRecord {
                    identity: id.to_string(),
                    condition: "same".to_string(),
                    rgb_emb: v.clone(),
                    ir_emb: v.clone(),
                });
            }
        }
        let mut grouped: BTreeMap<String, Vec<&PairedRecord>> = BTreeMap::new();
        for rec in &recs {
            grouped.entry(rec.identity.clone()).or_default().push(rec);
        }
        let splits = build_splits(&grouped, 8);
        let baselines = evaluate_baselines(&splits);
        let mut max_gram = 0.0_f64;
        let mut max_norm = 0.0_f64;
        let sweep = evaluate_iso_sweep_point(
            &splits,
            &baselines,
            8,
            Some(45.0),
            &mut max_gram,
            &mut max_norm,
        )
        .expect("rank-1 n=8 should fall back cleanly");
        assert_eq!(sweep.procrustes_fits, 0);
        assert_eq!(sweep.geodesic_fits, 2);
        assert_eq!(sweep.procrustes_fallbacks, 2);
        assert_eq!(sweep.regime_label(), "GeodesicTransportV1(fallback)");

        // Identical embeddings across both identities produce impostor FAR = 1.0,
        // which must fail the shared Gate 1 status/exit predicate even at Gram err 0.
        let mut far_pass = true;
        for (arm_name, bucket) in &sweep.arms {
            let far = bucket.far_at(0.635);
            update_tufts_far_0635_gate(arm_name, 0.635, far <= TUFTS_FAR_LIMIT, &mut far_pass);
        }
        assert!(!far_pass);
        assert!(!gate1_passed(max_gram, far_pass, true));
        assert!(gate1_passed(0.0, true, true));

        // Low FAR (0.0) with worse FRR than raw IR baseline must fail Gate 1.
        let mut frr_pass = true;
        update_frr_0635_gate(
            "iso_ir_to_rgb_best_of_n",
            0.635,
            0.25,
            Some(0.10),
            &mut frr_pass,
        );
        assert!(!frr_pass);
        assert!(!gate1_passed(0.0, true, frr_pass));

        // Mixed regime CSV label must never contain a comma.
        let mixed = SweepPointResult {
            arms: Vec::new(),
            geodesic_fits: 1,
            procrustes_fits: 2,
            procrustes_fallbacks: 1,
        };
        let label = mixed.regime_label();
        assert!(
            !label.contains(','),
            "CSV regime label must not contain comma: {label}"
        );
        assert_eq!(label, "Mixed(Procrustes=2+GeodesicFallback=1)");
    }

    #[test]
    fn jsonl_loader_parses_and_normalizes_records() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("irlume_calib_test_{}.jsonl", std::process::id()));
        let mut rgb = vec![0.0f32; 8];
        let mut ir = vec![0.0f32; 8];
        rgb[0] = 3.0;
        rgb[1] = 4.0;
        ir[0] = 1.0;
        ir[2] = 1.0;
        let line = serde_json::json!({
            "identity": "alice",
            "condition": "lowlight",
            "rgb_emb": rgb,
            "ir_emb": ir,
        });
        std::fs::write(&path, format!("{line}\n")).expect("write temp jsonl");
        let loaded = load_jsonl_dataset(&path.to_string_lossy()).expect("load jsonl");
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].identity, "alice");
        assert_eq!(loaded[0].condition, "lowlight");
        assert!((loaded[0].rgb_emb[0] - 0.6).abs() < 1e-6);
    }

    #[test]
    fn tufts_far_0635_gate_catches_failing_combined_rescue_arm() {
        let mut gate_ok = true;
        update_tufts_far_0635_gate("ridge_best_of_n", 0.635, false, &mut gate_ok);
        assert!(
            gate_ok,
            "non-isometric baseline should not trip iso/rescue gate"
        );

        update_tufts_far_0635_gate("combined_rescue_best_of_n", 0.600, false, &mut gate_ok);
        assert!(gate_ok, "threshold 0.600 should not trip 0.635 gate");

        update_tufts_far_0635_gate("combined_rescue_centroid", 0.635, true, &mut gate_ok);
        assert!(gate_ok, "passing combined_rescue arm should keep gate true");

        update_tufts_far_0635_gate("combined_rescue_best_of_n", 0.635, false, &mut gate_ok);
        assert!(
            !gate_ok,
            "failing combined_rescue arm at 0.635 must fail gate"
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline Gate 2 audit: fixed-point Q15/Q30 cosine parity vs `f32` cosine.
//!
//! Evaluates `f32` [`irlume_vision::align::cosine`] against
//! [`irlume_vision::align::quantize_q15`] + [`irlume_vision::align::dot_q30`] /
//! [`irlume_vision::align::cosine_q15`] across `--pairs <N>` pairs (default
//! `100_000`) or paired vectors loaded from `--embeddings <jsonl>`.
//!
//! Emits deterministic CSV/JSON summary tables to stdout, including a SHA-256
//! digest over all little-endian `i64` Q30 dot products for cross-ISA
//! bit-exactness verification (x86-64 AVX2 vs baseline vs ARM64), and threshold
//! crossing differences at `0.55`, `0.60`, and `0.635`.
//!
//! Fails with a non-zero exit code if max abs delta `>= 1.38e-3` or RMS delta
//! `>= 3.5e-4`.
//!
//! Usage:
//!   cargo run --release --locked -p irlume-auth --example q15_parity_audit -- [--pairs 100000] [--embeddings path.jsonl]

use irlume_vision::align::{
    cosine, cosine_q15, ct_ge_i64, ct_select_best_q30, dot_q30, quantize_q15, threshold_q30,
    Q15_MAX_DIM,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::ExitCode;

const DIM: usize = 512;
const DEFAULT_PAIRS: usize = 100_000;
const MAX_ABS_DELTA_LIMIT: f64 = 1.38e-3;
const RMS_DELTA_LIMIT: f64 = 3.5e-4;
const THRESHOLDS: [f32; 3] = [0.55, 0.60, 0.635];
const SPLITMIX_SEED: u64 = 0x51A7_E215_90B4_C3D1;

#[derive(Clone, Debug)]
struct AuditPair {
    a: Vec<f32>,
    b: Vec<f32>,
    /// Optional corpus pair label (`Some(true)` = impostor, `Some(false)` = genuine,
    /// `None` = unlabeled synthetic/raw pair).
    is_impostor: Option<bool>,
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

fn normalize_unit_f32(raw: &[f64]) -> Option<Vec<f32>> {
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

fn random_unit_vec(rng: &mut SplitMix64, dim: usize) -> Vec<f32> {
    let raw: Vec<f64> = (0..dim).map(|_| rng.next_normal()).collect();
    normalize_unit_f32(&raw).unwrap_or_else(|| {
        let mut v = vec![0.0f32; dim];
        if !v.is_empty() {
            v[0] = 1.0;
        }
        v
    })
}

fn generate_synthetic_pairs(count: usize, seed: u64) -> Vec<AuditPair> {
    let mut rng = SplitMix64::new(seed);
    let mut pairs = Vec::with_capacity(count);
    for idx in 0..count {
        let a = random_unit_vec(&mut rng, DIM);
        let b = if idx % 2 == 0 {
            // Genuine-like cluster spanning cosines across 0.45..0.85,
            // intentionally straddling 0.55, 0.60, and 0.635.
            let sigma = match idx % 6 {
                0 => 0.045,
                2 => 0.055,
                _ => 0.032,
            };
            let raw: Vec<f64> = a
                .iter()
                .map(|&ai| f64::from(ai) + sigma * rng.next_normal())
                .collect();
            normalize_unit_f32(&raw).unwrap_or_else(|| random_unit_vec(&mut rng, DIM))
        } else {
            // Impostor-like cluster: mostly orthogonal plus occasional weak correlation.
            if idx % 5 == 1 {
                let raw: Vec<f64> = a
                    .iter()
                    .map(|&ai| 0.25 * f64::from(ai) + 0.06 * rng.next_normal())
                    .collect();
                normalize_unit_f32(&raw).unwrap_or_else(|| random_unit_vec(&mut rng, DIM))
            } else {
                random_unit_vec(&mut rng, DIM)
            }
        };
        pairs.push(AuditPair {
            a,
            b,
            is_impostor: None,
        });
    }
    pairs
}

fn parse_f32_vec(val: &Value) -> Option<Vec<f32>> {
    let arr = val.as_array()?;
    if arr.is_empty() || arr.len() > Q15_MAX_DIM {
        return None;
    }
    let mut raw = Vec::with_capacity(arr.len());
    for item in arr {
        let v = item.as_f64()?;
        if !v.is_finite() {
            return None;
        }
        raw.push(v);
    }
    normalize_unit_f32(&raw)
}

fn parse_impostor_label(v: &Value) -> Option<bool> {
    if let Some(flag) = v.get("impostor").and_then(Value::as_bool) {
        return Some(flag);
    }
    if let Some(same) = v.get("same_identity").and_then(Value::as_bool) {
        return Some(!same);
    }
    None
}

fn load_jsonl_pairs(path: &str, max_pairs: usize) -> Result<Vec<AuditPair>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {path}: {e}"))?;
    let reader = BufReader::new(file);
    let mut pairs = Vec::new();
    let mut singles: Vec<(Option<String>, Vec<f32>)> = Vec::new();

    for (line_idx, line_res) in reader.lines().enumerate() {
        if pairs.len() >= max_pairs {
            break;
        }
        let line = line_res.map_err(|e| format!("{path}:{}: read error: {e}", line_idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("{path}:{}: invalid JSON: {e}", line_idx + 1))?;
        let is_impostor = parse_impostor_label(&v);
        if let (Some(a_val), Some(b_val)) = (v.get("a"), v.get("b")) {
            let a = parse_f32_vec(a_val)
                .ok_or_else(|| format!("{path}:{}: invalid vector 'a'", line_idx + 1))?;
            let b = parse_f32_vec(b_val)
                .ok_or_else(|| format!("{path}:{}: invalid vector 'b'", line_idx + 1))?;
            if a.len() != b.len() {
                return Err(format!(
                    "{path}:{}: dimension mismatch ({} vs {})",
                    line_idx + 1,
                    a.len(),
                    b.len()
                ));
            }
            pairs.push(AuditPair { a, b, is_impostor });
        } else if let (Some(rgb_val), Some(ir_val)) = (v.get("rgb_emb"), v.get("ir_emb")) {
            let a = parse_f32_vec(rgb_val)
                .ok_or_else(|| format!("{path}:{}: invalid 'rgb_emb'", line_idx + 1))?;
            let b = parse_f32_vec(ir_val)
                .ok_or_else(|| format!("{path}:{}: invalid 'ir_emb'", line_idx + 1))?;
            if a.len() != b.len() {
                return Err(format!(
                    "{path}:{}: dimension mismatch ({} vs {})",
                    line_idx + 1,
                    a.len(),
                    b.len()
                ));
            }
            pairs.push(AuditPair { a, b, is_impostor });
        } else if let Some(emb_val) = v.get("emb").or_else(|| v.get("embedding")) {
            let emb = parse_f32_vec(emb_val)
                .ok_or_else(|| format!("{path}:{}: invalid embedding vector", line_idx + 1))?;
            let identity = v
                .get("identity")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            singles.push((identity, emb));
        } else {
            return Err(format!(
                "{path}:{}: expected keys ('a','b'), ('rgb_emb','ir_emb'), or 'emb'",
                line_idx + 1
            ));
        }
    }

    if pairs.is_empty() && singles.len() >= 2 {
        'outer: for i in 0..singles.len() {
            for j in (i + 1)..singles.len() {
                if singles[i].1.len() == singles[j].1.len() {
                    let is_impostor = match (&singles[i].0, &singles[j].0) {
                        (Some(id_a), Some(id_b)) => Some(id_a != id_b),
                        _ => None,
                    };
                    pairs.push(AuditPair {
                        a: singles[i].1.clone(),
                        b: singles[j].1.clone(),
                        is_impostor,
                    });
                    if pairs.len() >= max_pairs {
                        break 'outer;
                    }
                }
            }
        }
    }

    if pairs.is_empty() {
        return Err(format!("{path}: no valid embedding pairs found"));
    }
    Ok(pairs)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ThresholdDiff {
    total_flips: usize,
    q15_accept_f32_reject: usize,
    q15_reject_f32_accept: usize,
    q15_added_impostor_false_accepts: usize,
}

#[derive(Debug)]
struct AuditSummary {
    pairs: usize,
    labeled_impostor_pairs: usize,
    max_abs_delta: f64,
    rms_delta: f64,
    mean_signed_delta: f64,
    q30_sha256: String,
    ct_select_matches: usize,
    thresholds: [(f32, i64, ThresholdDiff); 3],
    numerical_parity_passed: bool,
    impostor_false_accept_passed: Option<bool>,
    passed: bool,
}

fn run_audit(pairs: &[AuditPair]) -> Result<AuditSummary, String> {
    if pairs.is_empty() {
        return Err("cannot audit zero pairs".into());
    }
    let mut hasher = Sha256::new();
    let mut max_abs_delta = 0.0f64;
    let mut sum_sq_delta = 0.0f64;
    let mut sum_signed_delta = 0.0f64;
    let mut ct_select_matches = 0usize;
    let mut labeled_impostor_pairs = 0usize;

    let q_thresholds = [
        threshold_q30(THRESHOLDS[0]),
        threshold_q30(THRESHOLDS[1]),
        threshold_q30(THRESHOLDS[2]),
    ];
    let mut diffs = [ThresholdDiff::default(); 3];

    for (idx, pair) in pairs.iter().enumerate() {
        let a = &pair.a;
        let b = &pair.b;
        if a.is_empty() || a.len() > Q15_MAX_DIM {
            return Err(format!(
                "pair {idx}: dimension {} out of supported Q15 range 1..={Q15_MAX_DIM}",
                a.len()
            ));
        }
        if a.len() != b.len() {
            return Err(format!(
                "pair {idx}: dimension mismatch {} vs {}",
                a.len(),
                b.len()
            ));
        }
        if pair.is_impostor == Some(true) {
            labeled_impostor_pairs += 1;
        }
        let qa = quantize_q15(a).ok_or_else(|| format!("pair {idx}: failed to quantize a"))?;
        let qb = quantize_q15(b).ok_or_else(|| format!("pair {idx}: failed to quantize b"))?;

        let cos_f32 = cosine(a, b);
        let q30 = dot_q30(&qa.0, &qb.0);
        let cos_q15 = cosine_q15(&qa.0, &qb.0);

        hasher.update(q30.to_le_bytes());

        let (best_q30, best_owner, has_winner) =
            ct_select_best_q30(&qa.0, &[(idx, qb.0.as_slice()), (idx + 1, qb.0.as_slice())]);
        if bool::from(has_winner) && best_q30 == q30 && best_owner == idx {
            ct_select_matches += 1;
        }

        let signed = f64::from(cos_q15) - f64::from(cos_f32);
        let abs_d = signed.abs();
        if abs_d > max_abs_delta {
            max_abs_delta = abs_d;
        }
        sum_sq_delta += signed * signed;
        sum_signed_delta += signed;

        for (t_idx, (&tau, &tau_q30)) in THRESHOLDS.iter().zip(q_thresholds.iter()).enumerate() {
            let accept_f32 = cos_f32 >= tau;
            let accept_q30 = bool::from(ct_ge_i64(q30, tau_q30));
            if accept_f32 != accept_q30 {
                diffs[t_idx].total_flips += 1;
                if accept_q30 && !accept_f32 {
                    diffs[t_idx].q15_accept_f32_reject += 1;
                    if pair.is_impostor == Some(true) {
                        diffs[t_idx].q15_added_impostor_false_accepts += 1;
                    }
                } else {
                    diffs[t_idx].q15_reject_f32_accept += 1;
                }
            }
        }
    }

    let n = pairs.len() as f64;
    let rms_delta = (sum_sq_delta / n).sqrt();
    let mean_signed_delta = sum_signed_delta / n;
    let digest = hasher.finalize();
    let q30_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let numerical_parity_passed = max_abs_delta.is_finite()
        && rms_delta.is_finite()
        && max_abs_delta < MAX_ABS_DELTA_LIMIT
        && rms_delta < RMS_DELTA_LIMIT
        && ct_select_matches == pairs.len();
    let impostor_false_accept_passed = (labeled_impostor_pairs > 0).then(|| {
        diffs
            .iter()
            .all(|d| d.q15_added_impostor_false_accepts == 0)
    });
    let passed = numerical_parity_passed && impostor_false_accept_passed.unwrap_or(true);

    Ok(AuditSummary {
        pairs: pairs.len(),
        labeled_impostor_pairs,
        max_abs_delta,
        rms_delta,
        mean_signed_delta,
        q30_sha256,
        ct_select_matches,
        thresholds: [
            (THRESHOLDS[0], q_thresholds[0], diffs[0]),
            (THRESHOLDS[1], q_thresholds[1], diffs[1]),
            (THRESHOLDS[2], q_thresholds[2], diffs[2]),
        ],
        numerical_parity_passed,
        impostor_false_accept_passed,
        passed,
    })
}

const DISASSEMBLY_AUDIT_CMDS: [&str; 2] = [
    "CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --locked -p irlume-auth --example q15_parity_audit && objdump -d -C target/release/examples/q15_parity_audit | rg -n -A 45 'dot_q30|ct_select_best_q30|ct_gt_i64'",
    "CARGO_PROFILE_RELEASE_STRIP=none cargo objdump --release --locked -p irlume-auth --example q15_parity_audit -- -d -C | rg -n -A 45 'dot_q30|ct_select_best_q30|ct_gt_i64'",
];

fn print_usage() {
    println!(
        "Usage: q15_parity_audit [--pairs N] [--embeddings PATH.jsonl]\n\
         \n\
         Options:\n\
           --pairs N            Number of pairs to evaluate (default: {DEFAULT_PAIRS})\n\
           --embeddings PATH    Optional JSONL file with ('a','b'), ('rgb_emb','ir_emb'), or 'emb' vectors\n\
           -h, --help           Show this help text\n\
         \n\
         Release constant-time disassembly audit:\n\
           {}\n\
           {}",
        DISASSEMBLY_AUDIT_CMDS[0], DISASSEMBLY_AUDIT_CMDS[1]
    );
}

fn parse_args() -> Result<Option<(usize, Option<String>)>, String> {
    let mut args = std::env::args().skip(1);
    let mut pairs = DEFAULT_PAIRS;
    let mut embeddings: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--pairs" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--pairs requires an integer argument".to_string())?;
                pairs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --pairs value '{raw}': {e}"))?;
                if pairs == 0 {
                    return Err("--pairs must be > 0".to_string());
                }
            }
            "--embeddings" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--embeddings requires a file path".to_string())?;
                embeddings = Some(path);
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }
    Ok(Some((pairs, embeddings)))
}

fn main() -> ExitCode {
    let (pair_count, embeddings_path) = match parse_args() {
        Ok(Some(v)) => v,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (source_label, pairs) = match embeddings_path {
        Some(ref path) => match load_jsonl_pairs(path, pair_count) {
            Ok(p) => (format!("jsonl:{path}"), p),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => (
            format!("synthetic_splitmix64_s511(seed=0x{SPLITMIX_SEED:016x})"),
            generate_synthetic_pairs(pair_count, SPLITMIX_SEED),
        ),
    };

    let summary = match run_audit(&pairs) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("threshold,threshold_q30,total_flips,q15_accept_f32_reject,q15_reject_f32_accept,q15_added_impostor_false_accepts");
    for (tau, tau_q30, diff) in &summary.thresholds {
        println!(
            "{tau:.3},{tau_q30},{},{},{},{}",
            diff.total_flips,
            diff.q15_accept_f32_reject,
            diff.q15_reject_f32_accept,
            diff.q15_added_impostor_false_accepts
        );
    }

    let threshold_json: Vec<Value> = summary
        .thresholds
        .iter()
        .map(|(tau, tau_q30, diff)| {
            serde_json::json!({
                "threshold": tau,
                "threshold_q30": tau_q30,
                "total_flips": diff.total_flips,
                "q15_accept_f32_reject": diff.q15_accept_f32_reject,
                "q15_reject_f32_accept": diff.q15_reject_f32_accept,
                "q15_added_impostor_false_accepts": diff.q15_added_impostor_false_accepts,
            })
        })
        .collect();

    let impostor_gate_label = match summary.impostor_false_accept_passed {
        Some(true) => "PASS",
        Some(false) => "FAIL",
        None => "NOT_EVALUATED_UNLABELED",
    };
    let status_label = match (
        summary.numerical_parity_passed,
        summary.impostor_false_accept_passed,
    ) {
        (true, Some(true)) => "PASS",
        (true, None) => "NUMERICAL_PARITY_PASS",
        _ => "FAIL",
    };

    let report = serde_json::json!({
        "gate": "q15_parity_audit",
        "source": source_label,
        "pairs": summary.pairs,
        "labeled_impostor_pairs": summary.labeled_impostor_pairs,
        "max_abs_delta": summary.max_abs_delta,
        "max_abs_delta_limit": MAX_ABS_DELTA_LIMIT,
        "rms_delta": summary.rms_delta,
        "rms_delta_limit": RMS_DELTA_LIMIT,
        "mean_signed_delta": summary.mean_signed_delta,
        "q30_sha256": summary.q30_sha256,
        "ct_select_matches": summary.ct_select_matches,
        "ct_select_tie_check": "2 equal-score candidates [(idx, qb), (idx+1, qb)] -> strict first-winner idx",
        "disassembly_audit_commands": DISASSEMBLY_AUDIT_CMDS,
        "thresholds": threshold_json,
        "numerical_parity_status": if summary.numerical_parity_passed { "PASS" } else { "FAIL" },
        "impostor_false_accept_gate": impostor_gate_label,
        "gate2_requires_additional_checks": [
            "corpus-labeled impostor FMR=1e-4..1e-5 zero-added-false-accept verification",
            "cross-ISA bit-exact q30_sha256 match (x86_64 AVX2, x86_64 baseline, aarch64)",
            "release disassembly audit of dot_q30 and ct_select_best_q30"
        ],
        "status": status_label,
    });
    match serde_json::to_string_pretty(&report) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("error: failed to serialize summary: {e}");
            return ExitCode::FAILURE;
        }
    }
    println!("# Release constant-time disassembly audit (verify branchless Q15/Q30 machine code):");
    for cmd in DISASSEMBLY_AUDIT_CMDS {
        println!("#   {cmd}");
    }

    if summary.passed {
        ExitCode::SUCCESS
    } else {
        if !summary.numerical_parity_passed {
            eprintln!(
                "FAIL: max_abs_delta={:.6e} (limit {MAX_ABS_DELTA_LIMIT:.6e}), rms_delta={:.6e} (limit {RMS_DELTA_LIMIT:.6e})",
                summary.max_abs_delta, summary.rms_delta
            );
        }
        if summary.impostor_false_accept_passed == Some(false) {
            eprintln!(
                "FAIL: labeled impostor pairs recorded added Q15 false accepts (ADR-0049 Gate 2 requires 0)"
            );
        }
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_audit_is_deterministic_and_within_limits() {
        let pairs_a = generate_synthetic_pairs(512, SPLITMIX_SEED);
        let pairs_b = generate_synthetic_pairs(512, SPLITMIX_SEED);
        let s_a = run_audit(&pairs_a).expect("audit a");
        let s_b = run_audit(&pairs_b).expect("audit b");
        assert!(s_a.passed);
        assert!(s_a.numerical_parity_passed);
        assert_eq!(s_a.impostor_false_accept_passed, None);
        assert_eq!(s_a.q30_sha256, s_b.q30_sha256);
        assert!((s_a.max_abs_delta - s_b.max_abs_delta).abs() < 1e-12);
        assert!(s_a.max_abs_delta < MAX_ABS_DELTA_LIMIT);
        assert!(s_a.rms_delta < RMS_DELTA_LIMIT);
        assert_eq!(s_a.ct_select_matches, 512);
    }

    #[test]
    fn dimension_upper_bound_accepts_4096_and_rejects_4097() {
        let mut a_ok = vec![0.0f32; Q15_MAX_DIM];
        let mut b_ok = vec![0.0f32; Q15_MAX_DIM];
        a_ok[0] = 1.0;
        b_ok[0] = -1.0;
        let ok = run_audit(&[AuditPair {
            a: a_ok,
            b: b_ok,
            is_impostor: None,
        }])
        .expect("4096 coordinates must remain valid");
        assert!(ok.numerical_parity_passed);

        let mut a_bad = vec![0.0f32; Q15_MAX_DIM + 1];
        let mut b_bad = vec![0.0f32; Q15_MAX_DIM + 1];
        a_bad[0] = 1.0;
        b_bad[0] = -1.0;
        let err = run_audit(&[AuditPair {
            a: a_bad.clone(),
            b: b_bad,
            is_impostor: None,
        }])
        .expect_err("4097 coordinates must be rejected before auditing");
        assert!(err.contains("4097"), "{err}");
        assert!(parse_f32_vec(&serde_json::json!(a_bad)).is_none());
    }

    #[test]
    fn labeled_impostor_added_false_accept_fails_audit() {
        // Construct a unit pair whose f32 cosine sits strictly below 0.60 while
        // Q15 quantization rounds upward across threshold_q30(0.60).
        // Using a = [1/sqrt(2), 1/sqrt(2)] makes qa round slightly above unit
        // norm (23170/32767), exposing boundary-crossing rounding on b.
        let tau = 0.60_f32;
        let tau_q30 = threshold_q30(tau);
        let inv_s2 = std::f64::consts::FRAC_1_SQRT_2;
        let a = vec![inv_s2 as f32, inv_s2 as f32];
        let qa = quantize_q15(&a).expect("qa");
        let mut found = None;
        for step in 0..400_u32 {
            let cos_target = 0.599_90_f64 + f64::from(step) * 2.5e-7_f64;
            let angle = std::f64::consts::FRAC_PI_4 + cos_target.acos();
            let b = vec![angle.cos() as f32, angle.sin() as f32];
            let qb = quantize_q15(&b).expect("qb");
            if cosine(&a, &b) < tau && bool::from(ct_ge_i64(dot_q30(&qa.0, &qb.0), tau_q30)) {
                found = Some((a.clone(), b));
                break;
            }
        }
        let (a, b) = found.expect("must find boundary-crossing pair");
        let summary = run_audit(&[AuditPair {
            a,
            b,
            is_impostor: Some(true),
        }])
        .expect("labeled audit");
        assert!(summary.numerical_parity_passed);
        assert_eq!(summary.impostor_false_accept_passed, Some(false));
        assert!(!summary.passed);
    }

    #[test]
    fn parse_f32_vec_rejects_non_finite_and_normalizes() {
        let valid = serde_json::json!([3.0, 4.0]);
        let unit = parse_f32_vec(&valid).expect("unit vec");
        assert!((unit[0] - 0.6).abs() < 1e-6);
        assert!((unit[1] - 0.8).abs() < 1e-6);

        let zero = serde_json::json!([0.0, 0.0]);
        assert!(parse_f32_vec(&zero).is_none());

        let bad = serde_json::json!(["nan"]);
        assert!(parse_f32_vec(&bad).is_none());
    }

    #[test]
    fn ct_select_tie_break_preserves_first_candidate() {
        let mut a = vec![0.0f32; 8];
        let mut b = vec![0.0f32; 8];
        a[0] = 0.6;
        a[1] = 0.8;
        b[0] = 0.6;
        b[1] = 0.8;
        let qa = quantize_q15(&a).expect("qa");
        let qb = quantize_q15(&b).expect("qb");
        let expected_q30 = dot_q30(&qa.0, &qb.0);
        let (best_q30, best_owner, has_winner) =
            ct_select_best_q30(&qa.0, &[(7, qb.0.as_slice()), (19, qb.0.as_slice())]);
        assert!(bool::from(has_winner));
        assert_eq!(best_q30, expected_q30);
        assert_eq!(best_owner, 7);
    }
}

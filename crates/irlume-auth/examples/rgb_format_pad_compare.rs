// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Fleet `YUYV`-vs-`MJPG` RGB PAD and ArcFace cosine qualification helper
//! (ADR-0045 §4).
//!
//! Captures paired alternating `YUYV` and `MJPG` bursts on one RGB camera
//! through `irlume_camera::RgbCamera::open_with_format`, measures per-format
//! startup latency, AE-warmup latency, delivered frame rate, YuNet detection
//! yield, `PadVit` (`liveness_vit.onnx`) `p_spoof` drift, and ArcFace
//! (`glintr100.onnx`) cross-format cosine similarity, then prints a share-safe
//! aggregate summary (no raw images, no raw embeddings, no user names, and no
//! `/dev/video*` paths in the report).
//!
//! Diagnostic evidence tool only: never grants authentication, never accesses
//! enrollments or TPM state, and never writes `cameras.d/*.toml` or
//! `cameras.conf`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use irlume_auth::VIT_PAD_THRESHOLD;
use irlume_camera::capture_qualification::CameraEndpoint;
use irlume_camera::RgbCamera;
use irlume_vision::{align, Detector, Embedder, PadVit};

const DEFAULT_RGB_DEVICE: &str = "/dev/video0";
const DEFAULT_ROUNDS: usize = 5;
const MAX_ROUNDS: usize = 50;
const DEFAULT_FRAMES_PER_ROUND: usize = 5;
const MAX_FRAMES_PER_ROUND: usize = 30;
const DEFAULT_MODELS_DIR: &str = "models";

const HELP: &str = "\
Usage: rgb_format_pad_compare [--rgb <device>] [--rounds <1..=50>] [--frames-per-round <1..=30>]
                              [--models-dir <dir>] [--det <path>] [--model <path>] [--vit-pad <path>]
                              [--json]

Defaults: --rgb /dev/video0 --rounds 5 --frames-per-round 5 --models-dir models
Model overrides: --det / IRLUME_DET_MODEL (face_detection_yunet_2023mar.onnx),
                 --model / IRLUME_MODEL (glintr100.onnx),
                 --vit-pad / IRLUME_VIT_PAD_MODEL (liveness_vit.onnx).

Captures paired alternating YUYV and MJPG bursts via irlume-camera and reports
share-safe ADR-0045 section 4 latency, PadVit p_spoof, and cross-format ArcFace
cosine summaries (no raw images, no raw embeddings, no user names).
Set IRLUME_RATE_AMORTIZATION=0 to force uniform 30-delta rate measurement across
all rounds instead of in-process ADR-0021 continuity probes after round 1.";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Options {
    rgb: String,
    rounds: usize,
    frames_per_round: usize,
    models_dir: PathBuf,
    det: Option<PathBuf>,
    model: Option<PathBuf>,
    vit_pad: Option<PathBuf>,
    json: bool,
    help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            rgb: DEFAULT_RGB_DEVICE.to_owned(),
            rounds: DEFAULT_ROUNDS,
            frames_per_round: DEFAULT_FRAMES_PER_ROUND,
            models_dir: PathBuf::from(DEFAULT_MODELS_DIR),
            det: None,
            model: None,
            vit_pad: None,
            json: false,
            help: false,
        }
    }
}

fn parse_bounded_usize(flag: &str, raw: &str, min: usize, max: usize) -> Result<usize, String> {
    let value: usize = raw
        .parse()
        .map_err(|_| format!("{flag}: invalid integer '{raw}'"))?;
    if !(min..=max).contains(&value) {
        return Err(format!(
            "{flag}: expected value in {min}..={max}, got {value}"
        ));
    }
    Ok(value)
}

fn next_flag_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, String> {
    let val = match inline {
        Some(v) => v,
        None => iter
            .next()
            .map(String::as_str)
            .ok_or_else(|| format!("{flag}: requires a value"))?,
    };
    if val.is_empty() {
        return Err(format!("{flag}: value must not be empty"));
    }
    Ok(val)
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut seen_rgb = false;
    let mut seen_rounds = false;
    let mut seen_frames = false;
    let mut seen_models_dir = false;
    let mut seen_det = false;
    let mut seen_model = false;
    let mut seen_vit_pad = false;
    let mut seen_json = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let token = arg.as_str();
        if token == "-h" || token == "--help" {
            opts.help = true;
            return Ok(opts);
        }
        if token == "--json" {
            if seen_json {
                return Err("duplicate flag: --json".into());
            }
            seen_json = true;
            opts.json = true;
            continue;
        }
        let (flag, inline) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        match flag {
            "--rgb" => {
                if seen_rgb {
                    return Err("duplicate flag: --rgb".into());
                }
                opts.rgb = next_flag_value("--rgb", inline, &mut iter)?.to_owned();
                seen_rgb = true;
            }
            "--rounds" => {
                if seen_rounds {
                    return Err("duplicate flag: --rounds".into());
                }
                let raw = next_flag_value("--rounds", inline, &mut iter)?;
                opts.rounds = parse_bounded_usize("--rounds", raw, 1, MAX_ROUNDS)?;
                seen_rounds = true;
            }
            "--frames-per-round" => {
                if seen_frames {
                    return Err("duplicate flag: --frames-per-round".into());
                }
                let raw = next_flag_value("--frames-per-round", inline, &mut iter)?;
                opts.frames_per_round =
                    parse_bounded_usize("--frames-per-round", raw, 1, MAX_FRAMES_PER_ROUND)?;
                seen_frames = true;
            }
            "--models-dir" => {
                if seen_models_dir {
                    return Err("duplicate flag: --models-dir".into());
                }
                opts.models_dir =
                    PathBuf::from(next_flag_value("--models-dir", inline, &mut iter)?);
                seen_models_dir = true;
            }
            "--det" => {
                if seen_det {
                    return Err("duplicate flag: --det".into());
                }
                opts.det = Some(PathBuf::from(next_flag_value("--det", inline, &mut iter)?));
                seen_det = true;
            }
            "--model" => {
                if seen_model {
                    return Err("duplicate flag: --model".into());
                }
                opts.model = Some(PathBuf::from(next_flag_value(
                    "--model", inline, &mut iter,
                )?));
                seen_model = true;
            }
            "--vit-pad" => {
                if seen_vit_pad {
                    return Err("duplicate flag: --vit-pad".into());
                }
                opts.vit_pad = Some(PathBuf::from(next_flag_value(
                    "--vit-pad",
                    inline,
                    &mut iter,
                )?));
                seen_vit_pad = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(opts)
}

#[derive(Debug, Clone, PartialEq)]
struct FormatBurstObservation {
    geometry: Option<(u32, u32)>,
    startup_ms: Option<u64>,
    ae_warmup_frames: Option<u32>,
    ae_warmup_ms: Option<u64>,
    delivered_fps: Option<f64>,
    captured_frames: usize,
    detected_frames: usize,
    p_spoof_scores: Vec<f32>,
    embeddings: Vec<Vec<f32>>,
}

#[derive(Debug, Clone, PartialEq)]
struct PairedRoundObservation {
    yuyv: FormatBurstObservation,
    mjpg: FormatBurstObservation,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct U64Stats {
    min: u64,
    median: f64,
    max: u64,
    count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct F64Stats {
    min: f64,
    median: f64,
    max: f64,
    count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct F32Stats {
    min: f32,
    median: f32,
    max: f32,
    count: usize,
}

#[derive(Debug, Clone, PartialEq)]
struct FormatSummary {
    fourcc: &'static str,
    rounds: usize,
    geometries: Vec<String>,
    captured_frames: usize,
    detected_frames: usize,
    startup_ms: Option<U64Stats>,
    ae_warmup_frames: Option<U64Stats>,
    ae_warmup_ms: Option<U64Stats>,
    delivered_fps: Option<F64Stats>,
    p_spoof: Option<F32Stats>,
    rounds_at_or_above_vit_threshold: usize,
}

#[derive(Debug, Clone, PartialEq)]
struct ComparisonReport {
    rounds_completed: usize,
    paired_pad_rounds: usize,
    vit_pad_threshold: f32,
    yuyv: FormatSummary,
    mjpg: FormatSummary,
    median_abs_delta_p_spoof: Option<f32>,
    max_abs_delta_p_spoof: Option<f32>,
    median_signed_delta_p_spoof: Option<f32>,
    cosine_pairs: usize,
    mean_cosine_yuyv_vs_mjpg: Option<f32>,
    min_cosine_yuyv_vs_mjpg: Option<f32>,
    yuyv_within_mean_cosine: Option<f32>,
    mjpg_within_mean_cosine: Option<f32>,
}

fn summarize_u64(values: &[u64]) -> Option<U64Stats> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2] as f64
    } else {
        (sorted[n / 2 - 1] as f64 + sorted[n / 2] as f64) * 0.5
    };
    Some(U64Stats {
        min: sorted[0],
        median,
        max: sorted[n - 1],
        count: n,
    })
}

fn summarize_f64(values: &[f64]) -> Option<F64Stats> {
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) * 0.5
    };
    Some(F64Stats {
        min: sorted[0],
        median,
        max: sorted[n - 1],
        count: n,
    })
}

fn summarize_f32(values: &[f32]) -> Option<F32Stats> {
    let mut sorted: Vec<f32> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f32::total_cmp);
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) * 0.5
    };
    Some(F32Stats {
        min: sorted[0],
        median,
        max: sorted[n - 1],
        count: n,
    })
}

fn checked_cosine(a: &[f32], b: &[f32]) -> Option<f32> {
    if a.is_empty() || a.len() != b.len() {
        return None;
    }
    if !a.iter().all(|v| v.is_finite()) || !b.iter().all(|v| v.is_finite()) {
        return None;
    }
    let sim = align::cosine(a, b);
    sim.is_finite().then_some(sim)
}

fn within_format_mean_cosine(rounds: &[&FormatBurstObservation]) -> Option<f32> {
    let mut sum = 0.0_f64;
    let mut count = 0usize;
    for burst in rounds {
        for i in 0..burst.embeddings.len() {
            for j in (i + 1)..burst.embeddings.len() {
                if let Some(sim) = checked_cosine(&burst.embeddings[i], &burst.embeddings[j]) {
                    sum += f64::from(sim);
                    count += 1;
                }
            }
        }
    }
    (count > 0).then_some((sum / count as f64) as f32)
}

fn summarize_format(fourcc: &'static str, bursts: &[&FormatBurstObservation]) -> FormatSummary {
    let mut geometries = BTreeSet::new();
    let mut captured_frames = 0usize;
    let mut detected_frames = 0usize;
    let mut startups = Vec::with_capacity(bursts.len());
    let mut warmup_frames = Vec::with_capacity(bursts.len());
    let mut warmup_ms = Vec::with_capacity(bursts.len());
    let mut delivered = Vec::with_capacity(bursts.len());
    let mut all_p_spoof = Vec::new();
    let mut rounds_at_or_above_vit_threshold = 0usize;

    for burst in bursts {
        if let Some((w, h)) = burst.geometry {
            geometries.insert(format!("{w}x{h}"));
        }
        captured_frames = captured_frames.saturating_add(burst.captured_frames);
        detected_frames = detected_frames.saturating_add(burst.detected_frames);
        if let Some(ms) = burst.startup_ms {
            startups.push(ms);
        }
        if let Some(frames) = burst.ae_warmup_frames {
            warmup_frames.push(u64::from(frames));
        }
        if let Some(ms) = burst.ae_warmup_ms {
            warmup_ms.push(ms);
        }
        if let Some(fps) = burst.delivered_fps.filter(|v| v.is_finite() && *v > 0.0) {
            delivered.push(fps);
        }
        let valid_scores: Vec<f32> = burst
            .p_spoof_scores
            .iter()
            .copied()
            .filter(|p| p.is_finite() && (0.0..=1.0).contains(p))
            .collect();
        if let Some(round_stats) = summarize_f32(&valid_scores) {
            if round_stats.median >= VIT_PAD_THRESHOLD {
                rounds_at_or_above_vit_threshold += 1;
            }
        }
        all_p_spoof.extend_from_slice(&valid_scores);
    }

    FormatSummary {
        fourcc,
        rounds: bursts.len(),
        geometries: geometries.into_iter().collect(),
        captured_frames,
        detected_frames,
        startup_ms: summarize_u64(&startups),
        ae_warmup_frames: summarize_u64(&warmup_frames),
        ae_warmup_ms: summarize_u64(&warmup_ms),
        delivered_fps: summarize_f64(&delivered),
        p_spoof: summarize_f32(&all_p_spoof),
        rounds_at_or_above_vit_threshold,
    }
}

fn summarize_rounds(rounds: &[PairedRoundObservation]) -> ComparisonReport {
    let yuyv_bursts: Vec<&FormatBurstObservation> = rounds.iter().map(|r| &r.yuyv).collect();
    let mjpg_bursts: Vec<&FormatBurstObservation> = rounds.iter().map(|r| &r.mjpg).collect();

    let yuyv = summarize_format("YUYV", &yuyv_bursts);
    let mjpg = summarize_format("MJPG", &mjpg_bursts);

    let mut abs_deltas = Vec::with_capacity(rounds.len());
    let mut signed_deltas = Vec::with_capacity(rounds.len());
    let mut cross_sum = 0.0_f64;
    let mut cross_count = 0usize;
    let mut cross_min: Option<f32> = None;

    for round in rounds {
        let yuyv_scores: Vec<f32> = round
            .yuyv
            .p_spoof_scores
            .iter()
            .copied()
            .filter(|p| p.is_finite() && (0.0..=1.0).contains(p))
            .collect();
        let mjpg_scores: Vec<f32> = round
            .mjpg
            .p_spoof_scores
            .iter()
            .copied()
            .filter(|p| p.is_finite() && (0.0..=1.0).contains(p))
            .collect();
        if let (Some(ys), Some(ms)) = (summarize_f32(&yuyv_scores), summarize_f32(&mjpg_scores)) {
            let signed = ms.median - ys.median;
            signed_deltas.push(signed);
            abs_deltas.push(signed.abs());
        }
        for ye in &round.yuyv.embeddings {
            for me in &round.mjpg.embeddings {
                if let Some(sim) = checked_cosine(ye, me) {
                    cross_sum += f64::from(sim);
                    cross_count += 1;
                    cross_min = Some(match cross_min {
                        Some(cur) => cur.min(sim),
                        None => sim,
                    });
                }
            }
        }
    }

    let abs_stats = summarize_f32(&abs_deltas);
    let signed_stats = summarize_f32(&signed_deltas);

    ComparisonReport {
        rounds_completed: rounds.len(),
        paired_pad_rounds: abs_deltas.len(),
        vit_pad_threshold: VIT_PAD_THRESHOLD,
        yuyv,
        mjpg,
        median_abs_delta_p_spoof: abs_stats.map(|s| s.median),
        max_abs_delta_p_spoof: abs_stats.map(|s| s.max),
        median_signed_delta_p_spoof: signed_stats.map(|s| s.median),
        cosine_pairs: cross_count,
        mean_cosine_yuyv_vs_mjpg: (cross_count > 0)
            .then_some((cross_sum / cross_count as f64) as f32),
        min_cosine_yuyv_vs_mjpg: cross_min,
        yuyv_within_mean_cosine: within_format_mean_cosine(&yuyv_bursts),
        mjpg_within_mean_cosine: within_format_mean_cosine(&mjpg_bursts),
    }
}

fn fmt_u64_stats(stats: Option<U64Stats>, unit: &str) -> String {
    match stats {
        Some(s) => format!(
            "min {} / median {:.1} / max {} {unit} (n={})",
            s.min, s.median, s.max, s.count
        ),
        None => "n/a".into(),
    }
}

fn fmt_f64_stats(stats: Option<F64Stats>, unit: &str) -> String {
    match stats {
        Some(s) => format!(
            "min {:.2} / median {:.2} / max {:.2} {unit} (n={})",
            s.min, s.median, s.max, s.count
        ),
        None => "n/a".into(),
    }
}

fn fmt_f32_stats(stats: Option<F32Stats>) -> String {
    match stats {
        Some(s) => format!(
            "min {:.4} / median {:.4} / max {:.4} (n={})",
            s.min, s.median, s.max, s.count
        ),
        None => "n/a".into(),
    }
}

fn fmt_opt_f32(val: Option<f32>, signed: bool) -> String {
    match val {
        Some(v) if signed => format!("{v:+.4}"),
        Some(v) => format!("{v:.4}"),
        None => "n/a".into(),
    }
}

fn render_human(report: &ComparisonReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "RGB format PAD & cosine comparison (ADR-0045 section 4; share-safe summary; diagnostic only)"
    );
    let _ = writeln!(
        out,
        "Rounds: {} completed ({} paired PAD rounds, ViT threshold {:.2})",
        report.rounds_completed, report.paired_pad_rounds, report.vit_pad_threshold
    );
    for fmt in [&report.yuyv, &report.mjpg] {
        let geom = if fmt.geometries.is_empty() {
            "unknown".to_owned()
        } else {
            fmt.geometries.join(", ")
        };
        let _ = writeln!(out, "{}:", fmt.fourcc);
        let _ = writeln!(out, "  geometry:         {geom}");
        let _ = writeln!(
            out,
            "  detected_frames:  {}/{}",
            fmt.detected_frames, fmt.captured_frames
        );
        let _ = writeln!(
            out,
            "  startup_ms:       {}",
            fmt_u64_stats(fmt.startup_ms, "ms")
        );
        let _ = writeln!(
            out,
            "  ae_warmup_frames: {}",
            fmt_u64_stats(fmt.ae_warmup_frames, "frames")
        );
        let _ = writeln!(
            out,
            "  ae_warmup_ms:     {}",
            fmt_u64_stats(fmt.ae_warmup_ms, "ms")
        );
        let _ = writeln!(
            out,
            "  delivered_fps:    {}",
            fmt_f64_stats(fmt.delivered_fps, "fps")
        );
        let _ = writeln!(
            out,
            "  {}_p_spoof:     {} (rounds >= {:.2}: {})",
            fmt.fourcc.to_ascii_lowercase(),
            fmt_f32_stats(fmt.p_spoof),
            report.vit_pad_threshold,
            fmt.rounds_at_or_above_vit_threshold
        );
    }
    let _ = writeln!(out, "Cross-format comparison (MJPG vs YUYV):");
    let _ = writeln!(
        out,
        "  median_abs_delta_p_spoof:    {}",
        fmt_opt_f32(report.median_abs_delta_p_spoof, false)
    );
    let _ = writeln!(
        out,
        "  max_abs_delta_p_spoof:       {}",
        fmt_opt_f32(report.max_abs_delta_p_spoof, false)
    );
    let _ = writeln!(
        out,
        "  median_signed_delta_p_spoof: {}",
        fmt_opt_f32(report.median_signed_delta_p_spoof, true)
    );
    let _ = writeln!(
        out,
        "  mean_cosine_yuyv_vs_mjpg:    {} (pairs={})",
        fmt_opt_f32(report.mean_cosine_yuyv_vs_mjpg, false),
        report.cosine_pairs
    );
    let _ = writeln!(
        out,
        "  min_cosine_yuyv_vs_mjpg:     {}",
        fmt_opt_f32(report.min_cosine_yuyv_vs_mjpg, false)
    );
    if report.yuyv_within_mean_cosine.is_some() || report.mjpg_within_mean_cosine.is_some() {
        let _ = writeln!(
            out,
            "  within_format_mean_cosine:   YUYV {} | MJPG {}",
            fmt_opt_f32(report.yuyv_within_mean_cosine, false),
            fmt_opt_f32(report.mjpg_within_mean_cosine, false)
        );
    }
    let _ = writeln!(
        out,
        "Share-safe notice: aggregate statistics only; no raw images, raw embeddings, user names, or device paths."
    );
    out
}

fn u64_stats_json(stats: Option<U64Stats>) -> serde_json::Value {
    match stats {
        Some(s) => serde_json::json!({
            "min": s.min,
            "median": s.median,
            "max": s.max,
            "count": s.count,
        }),
        None => serde_json::Value::Null,
    }
}

fn f64_stats_json(stats: Option<F64Stats>) -> serde_json::Value {
    match stats {
        Some(s) => serde_json::json!({
            "min": s.min,
            "median": s.median,
            "max": s.max,
            "count": s.count,
        }),
        None => serde_json::Value::Null,
    }
}

fn f32_stats_json(stats: Option<F32Stats>) -> serde_json::Value {
    match stats {
        Some(s) => serde_json::json!({
            "min": s.min,
            "median": s.median,
            "max": s.max,
            "count": s.count,
        }),
        None => serde_json::Value::Null,
    }
}

fn format_summary_json(fmt: &FormatSummary) -> serde_json::Value {
    serde_json::json!({
        "fourcc": fmt.fourcc,
        "rounds": fmt.rounds,
        "geometries": fmt.geometries,
        "captured_frames": fmt.captured_frames,
        "detected_frames": fmt.detected_frames,
        "startup_ms": u64_stats_json(fmt.startup_ms),
        "ae_warmup_frames": u64_stats_json(fmt.ae_warmup_frames),
        "ae_warmup_ms": u64_stats_json(fmt.ae_warmup_ms),
        "delivered_fps": f64_stats_json(fmt.delivered_fps),
        "p_spoof": f32_stats_json(fmt.p_spoof),
        "rounds_at_or_above_vit_threshold": fmt.rounds_at_or_above_vit_threshold,
    })
}

fn render_json(report: &ComparisonReport) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "diagnostic_only": true,
        "authentication_granted": false,
        "rounds_completed": report.rounds_completed,
        "paired_pad_rounds": report.paired_pad_rounds,
        "vit_pad_threshold": report.vit_pad_threshold,
        "yuyv": format_summary_json(&report.yuyv),
        "mjpg": format_summary_json(&report.mjpg),
        "yuyv_p_spoof": f32_stats_json(report.yuyv.p_spoof),
        "mjpg_p_spoof": f32_stats_json(report.mjpg.p_spoof),
        "median_abs_delta_p_spoof": report.median_abs_delta_p_spoof,
        "max_abs_delta_p_spoof": report.max_abs_delta_p_spoof,
        "median_signed_delta_p_spoof": report.median_signed_delta_p_spoof,
        "cosine_pairs": report.cosine_pairs,
        "mean_cosine_yuyv_vs_mjpg": report.mean_cosine_yuyv_vs_mjpg,
        "min_cosine_yuyv_vs_mjpg": report.min_cosine_yuyv_vs_mjpg,
        "yuyv_within_mean_cosine": report.yuyv_within_mean_cosine,
        "mjpg_within_mean_cosine": report.mjpg_within_mean_cosine,
    })
}

fn duration_ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn resolve_model_path(
    explicit: Option<&Path>,
    env_key: &str,
    models_dir: &Path,
    default_file: &str,
) -> Result<String, String> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::var_os(env_key)
            .map(PathBuf::from)
            .unwrap_or_else(|| models_dir.join(default_file)),
    };
    if !path.is_file() {
        return Err(format!(
            "model file not found: {} (pass --models-dir or set {env_key})",
            path.display()
        ));
    }
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("model path must be UTF-8: {}", path.display()))
}

fn select_best_valid_detection(
    faces: &[irlume_vision::Detection],
) -> Option<&irlume_vision::Detection> {
    faces
        .iter()
        .filter(|face| {
            irlume_vision::detection_is_finite(face)
                && (0.0..=1.0).contains(&face.score)
                && face.bbox[2] > face.bbox[0]
                && face.bbox[3] > face.bbox[1]
        })
        .max_by(|a, b| a.score.total_cmp(&b.score))
}

fn verify_camera_continuity<T: PartialEq>(
    bound: &mut Option<T>,
    observed: T,
) -> Result<(), String> {
    match bound {
        None => {
            *bound = Some(observed);
            Ok(())
        }
        Some(expected) if *expected == observed => Ok(()),
        Some(_) => Err(
            "RGB camera identity changed between captures; aborting paired format comparison"
                .to_owned(),
        ),
    }
}

fn capture_format_burst(
    device: &str,
    fourcc: [u8; 4],
    frames_per_round: usize,
    bound_endpoint: &mut Option<CameraEndpoint>,
    det: &mut Detector,
    vit: &mut PadVit,
    embed: &mut Embedder,
) -> Result<FormatBurstObservation, String> {
    let open_started = Instant::now();
    let cam = RgbCamera::open_with_format(device, Some(fourcc)).map_err(|e| {
        format!(
            "open RGB {} failed: {e}",
            std::str::from_utf8(&fourcc).unwrap_or("????")
        )
    })?;
    let open_dur = open_started.elapsed();
    let spec = cam.spec();
    let (endpoint, _) = cam
        .qualification_facts()
        .map_err(|e| format!("verify RGB {} camera identity failed: {e}", spec.fourcc))?;
    verify_camera_continuity(bound_endpoint, endpoint)?;

    let session_started = Instant::now();
    let mut session = cam
        .session()
        .map_err(|e| format!("start RGB {} session failed: {e}", spec.fourcc))?;
    let session_dur = session_started.elapsed();

    let frames = session
        .burst(frames_per_round)
        .map_err(|e| format!("capture RGB {} burst failed: {e}", spec.fourcc))?;

    let startup_ms = session.first_sound_frame_elapsed().map(|first_frame| {
        duration_ms_u64(
            open_dur
                .saturating_add(session_dur)
                .saturating_add(first_frame),
        )
    });
    let (ae_warmup_frames, ae_warmup_ms) = match session.ae_warmup_elapsed() {
        Some((count, dur)) => (Some(count), Some(duration_ms_u64(dur))),
        None => (None, None),
    };
    drop(session);
    drop(cam);

    let delivered_fps = frames.last().and_then(|frame| {
        let (num, den) = frame.provenance().rate_evidence().delivered();
        (den > 0).then_some(num as f64 / den as f64)
    });

    let mut detected_frames = 0usize;
    let mut p_spoof_scores = Vec::with_capacity(frames.len());
    let mut embeddings = Vec::with_capacity(frames.len());

    for frame in &frames {
        let view = align::RgbView {
            data: &frame.data,
            width: frame.width,
            height: frame.height,
        };
        let faces = det
            .detect(&view)
            .map_err(|e| format!("face detection failed: {e}"))?;
        let Some(face) = select_best_valid_detection(&faces) else {
            continue;
        };
        detected_frames += 1;

        let p = vit
            .p_spoof(&view, &face.bbox)
            .map_err(|e| format!("PadVit inference failed: {e}"))?;
        if p.is_finite() && (0.0..=1.0).contains(&p) {
            p_spoof_scores.push(p);
        }

        if let Ok(chip) = align::align_to_arcface(&view, &face.landmarks) {
            let emb = embed
                .embed_tta(&chip)
                .map_err(|e| format!("ArcFace embedding failed: {e}"))?;
            embeddings.push(emb.to_vec());
        }
    }

    Ok(FormatBurstObservation {
        geometry: Some((spec.width, spec.height)),
        startup_ms,
        ae_warmup_frames,
        ae_warmup_ms,
        delivered_fps,
        captured_frames: frames.len(),
        detected_frames,
        p_spoof_scores,
        embeddings,
    })
}

fn run(opts: &Options) -> Result<ComparisonReport, String> {
    let det_path = resolve_model_path(
        opts.det.as_deref(),
        "IRLUME_DET_MODEL",
        &opts.models_dir,
        "face_detection_yunet_2023mar.onnx",
    )?;
    let embed_path = resolve_model_path(
        opts.model.as_deref(),
        "IRLUME_MODEL",
        &opts.models_dir,
        "glintr100.onnx",
    )?;
    let vit_path = resolve_model_path(
        opts.vit_pad.as_deref(),
        "IRLUME_VIT_PAD_MODEL",
        &opts.models_dir,
        "liveness_vit.onnx",
    )?;

    let mut det =
        Detector::load_from_file(&det_path).map_err(|e| format!("load detector failed: {e}"))?;
    let mut embed =
        Embedder::load_from_file(&embed_path).map_err(|e| format!("load embedder failed: {e}"))?;
    let mut vit =
        PadVit::load_from_file(&vit_path).map_err(|e| format!("load PadVit failed: {e}"))?;

    let mut bound_endpoint: Option<CameraEndpoint> = None;
    let mut rounds = Vec::with_capacity(opts.rounds);
    for round_idx in 0..opts.rounds {
        // Alternate capture order across rounds to cancel pose or lighting drift.
        let (yuyv, mjpg) = if round_idx % 2 == 0 {
            let yuyv = capture_format_burst(
                &opts.rgb,
                *b"YUYV",
                opts.frames_per_round,
                &mut bound_endpoint,
                &mut det,
                &mut vit,
                &mut embed,
            )?;
            let mjpg = capture_format_burst(
                &opts.rgb,
                *b"MJPG",
                opts.frames_per_round,
                &mut bound_endpoint,
                &mut det,
                &mut vit,
                &mut embed,
            )?;
            (yuyv, mjpg)
        } else {
            let mjpg = capture_format_burst(
                &opts.rgb,
                *b"MJPG",
                opts.frames_per_round,
                &mut bound_endpoint,
                &mut det,
                &mut vit,
                &mut embed,
            )?;
            let yuyv = capture_format_burst(
                &opts.rgb,
                *b"YUYV",
                opts.frames_per_round,
                &mut bound_endpoint,
                &mut det,
                &mut vit,
                &mut embed,
            )?;
            (yuyv, mjpg)
        };
        rounds.push(PairedRoundObservation { yuyv, mjpg });
    }

    Ok(summarize_rounds(&rounds))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(opts) => opts,
        Err(msg) => {
            eprintln!("rgb_format_pad_compare: {msg}");
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    if opts.help {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }

    match run(&opts) {
        Ok(report) => {
            if opts.json {
                println!("{}", render_json(&report));
            } else {
                print!("{}", render_human(&report));
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("rgb_format_pad_compare: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn unit_vec(angle_rad: f32) -> Vec<f32> {
        vec![angle_rad.cos(), angle_rad.sin(), 0.0, 0.0]
    }

    #[test]
    fn parse_args_accepts_defaults_and_flags_and_rejects_invalid_inputs() {
        assert_eq!(parse_args(&[]).unwrap(), Options::default());

        let parsed = parse_args(&argv(&[
            "--rgb",
            "/dev/video4",
            "--rounds=8",
            "--frames-per-round",
            "6",
            "--models-dir",
            "/opt/models",
            "--json",
        ]))
        .unwrap();
        assert_eq!(parsed.rgb, "/dev/video4");
        assert_eq!(parsed.rounds, 8);
        assert_eq!(parsed.frames_per_round, 6);
        assert_eq!(parsed.models_dir, PathBuf::from("/opt/models"));
        assert!(parsed.json);
        assert!(!parsed.help);

        let help = parse_args(&argv(&["--help"])).unwrap();
        assert!(help.help);

        for bad in [
            vec!["--unknown"],
            vec!["--rgb"],
            vec!["--rgb="],
            vec!["--rounds", "0"],
            vec!["--rounds", "51"],
            vec!["--frames-per-round", "0"],
            vec!["--frames-per-round", "31"],
            vec!["--rounds", "3", "--rounds", "4"],
            vec!["--json", "--json"],
            vec!["positional"],
        ] {
            assert!(
                parse_args(&argv(&bad)).is_err(),
                "expected Err for args {bad:?}"
            );
        }
    }

    #[test]
    fn summarize_stats_handles_odd_even_empty_and_non_finite() {
        assert_eq!(summarize_u64(&[]), None);
        assert_eq!(
            summarize_u64(&[200, 100, 150]),
            Some(U64Stats {
                min: 100,
                median: 150.0,
                max: 200,
                count: 3,
            })
        );
        assert_eq!(
            summarize_u64(&[100, 200, 120, 180]),
            Some(U64Stats {
                min: 100,
                median: 150.0,
                max: 200,
                count: 4,
            })
        );

        assert_eq!(summarize_f32(&[f32::NAN, f32::INFINITY]), None);
        let s32 = summarize_f32(&[0.30, f32::NAN, 0.10, 0.20, 0.40]).unwrap();
        assert_eq!(s32.count, 4);
        assert!((s32.min - 0.10).abs() < 1e-6);
        assert!((s32.median - 0.25).abs() < 1e-6);
        assert!((s32.max - 0.40).abs() < 1e-6);

        let s64 = summarize_f64(&[30.0, f64::NAN, 29.0, 29.5]).unwrap();
        assert_eq!(s64.count, 3);
        assert!((s64.min - 29.0).abs() < 1e-9);
        assert!((s64.median - 29.5).abs() < 1e-9);
        assert!((s64.max - 30.0).abs() < 1e-9);
    }

    #[test]
    fn summarize_rounds_computes_exact_pad_deltas_cosines_and_timings() {
        // Round 0: YUYV median 0.10, MJPG median 0.12 -> signed +0.02, abs 0.02
        // Round 1: YUYV median 0.20, MJPG median 0.19 -> signed -0.01, abs 0.01
        // Round 2: YUYV median 0.15, MJPG median 0.20 -> signed +0.05, abs 0.05
        // Sorted abs deltas: [0.01, 0.02, 0.05] -> median 0.02, max 0.05
        // Sorted signed deltas: [-0.01, +0.02, +0.05] -> median +0.02
        let rounds = vec![
            PairedRoundObservation {
                yuyv: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(180),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(400),
                    delivered_fps: Some(15.0),
                    captured_frames: 5,
                    detected_frames: 5,
                    p_spoof_scores: vec![0.08, 0.10, 0.12],
                    embeddings: vec![unit_vec(0.0)],
                },
                mjpg: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(130),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(200),
                    delivered_fps: Some(30.0),
                    captured_frames: 5,
                    detected_frames: 5,
                    p_spoof_scores: vec![0.11, 0.12, 0.13],
                    embeddings: vec![unit_vec(0.0)],
                },
            },
            PairedRoundObservation {
                yuyv: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(190),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(420),
                    delivered_fps: Some(14.8),
                    captured_frames: 5,
                    detected_frames: 4,
                    p_spoof_scores: vec![0.18, 0.20, 0.22],
                    embeddings: vec![unit_vec(0.0)],
                },
                mjpg: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(140),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(210),
                    delivered_fps: Some(29.9),
                    captured_frames: 5,
                    detected_frames: 5,
                    p_spoof_scores: vec![0.17, 0.19, 0.21],
                    embeddings: vec![unit_vec(std::f32::consts::FRAC_PI_3)], // cos = 0.5
                },
            },
            PairedRoundObservation {
                yuyv: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(170),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(390),
                    delivered_fps: Some(15.2),
                    captured_frames: 5,
                    detected_frames: 5,
                    p_spoof_scores: vec![0.14, 0.15, 0.16],
                    embeddings: vec![unit_vec(0.0), unit_vec(0.0)],
                },
                mjpg: FormatBurstObservation {
                    geometry: Some((640, 480)),
                    startup_ms: Some(120),
                    ae_warmup_frames: Some(6),
                    ae_warmup_ms: Some(190),
                    delivered_fps: Some(30.1),
                    captured_frames: 5,
                    detected_frames: 5,
                    p_spoof_scores: vec![0.19, 0.20, 0.21],
                    embeddings: vec![unit_vec(0.0)],
                },
            },
        ];

        let report = summarize_rounds(&rounds);
        assert_eq!(report.rounds_completed, 3);
        assert_eq!(report.paired_pad_rounds, 3);
        assert_eq!(report.yuyv.captured_frames, 15);
        assert_eq!(report.yuyv.detected_frames, 14);
        assert_eq!(report.mjpg.captured_frames, 15);
        assert_eq!(report.mjpg.detected_frames, 15);
        assert_eq!(report.yuyv.startup_ms.unwrap().median, 180.0);
        assert_eq!(report.mjpg.startup_ms.unwrap().median, 130.0);
        assert_eq!(report.yuyv.ae_warmup_ms.unwrap().median, 400.0);
        assert_eq!(report.mjpg.ae_warmup_ms.unwrap().median, 200.0);
        assert!((report.yuyv.delivered_fps.unwrap().median - 15.0).abs() < 1e-6);
        assert!((report.mjpg.delivered_fps.unwrap().median - 30.0).abs() < 1e-6);

        let yuyv_pad = report.yuyv.p_spoof.unwrap();
        assert!((yuyv_pad.min - 0.08).abs() < 1e-5);
        assert!((yuyv_pad.median - 0.15).abs() < 1e-5);
        assert!((yuyv_pad.max - 0.22).abs() < 1e-5);

        let mjpg_pad = report.mjpg.p_spoof.unwrap();
        assert!((mjpg_pad.min - 0.11).abs() < 1e-5);
        assert!((mjpg_pad.median - 0.19).abs() < 1e-5);
        assert!((mjpg_pad.max - 0.21).abs() < 1e-5);

        assert!((report.median_abs_delta_p_spoof.unwrap() - 0.02).abs() < 1e-5);
        assert!((report.max_abs_delta_p_spoof.unwrap() - 0.05).abs() < 1e-5);
        assert!((report.median_signed_delta_p_spoof.unwrap() - 0.02).abs() < 1e-5);

        // Cross-format cosines: round 0 (1.0), round 1 (0.5), round 2 (1.0, 1.0) -> 4 pairs, mean 3.5/4 = 0.875, min 0.5
        assert_eq!(report.cosine_pairs, 4);
        assert!((report.mean_cosine_yuyv_vs_mjpg.unwrap() - 0.875).abs() < 1e-5);
        assert!((report.min_cosine_yuyv_vs_mjpg.unwrap() - 0.5).abs() < 1e-5);
        assert!((report.yuyv_within_mean_cosine.unwrap() - 1.0).abs() < 1e-5);
        assert_eq!(report.mjpg_within_mean_cosine, None);
    }

    #[test]
    fn summarize_rounds_handles_missing_faces_and_unmeasured_timings_without_fabrication() {
        let rounds = vec![PairedRoundObservation {
            yuyv: FormatBurstObservation {
                geometry: None,
                startup_ms: None,
                ae_warmup_frames: None,
                ae_warmup_ms: None,
                delivered_fps: None,
                captured_frames: 5,
                detected_frames: 0,
                p_spoof_scores: Vec::new(),
                embeddings: Vec::new(),
            },
            mjpg: FormatBurstObservation {
                geometry: Some((640, 480)),
                startup_ms: Some(110),
                ae_warmup_frames: None,
                ae_warmup_ms: None,
                delivered_fps: Some(f64::NAN),
                captured_frames: 5,
                detected_frames: 1,
                p_spoof_scores: vec![0.60, f32::NAN, -0.5, 1.2],
                embeddings: vec![vec![f32::NAN; 4]],
            },
        }];

        let report = summarize_rounds(&rounds);
        assert_eq!(report.paired_pad_rounds, 0);
        assert_eq!(report.yuyv.startup_ms, None);
        assert_eq!(report.yuyv.ae_warmup_ms, None);
        assert_eq!(report.yuyv.delivered_fps, None);
        assert_eq!(report.yuyv.p_spoof, None);
        assert_eq!(report.mjpg.delivered_fps, None);
        assert_eq!(report.mjpg.p_spoof.unwrap().count, 1);
        assert_eq!(report.mjpg.rounds_at_or_above_vit_threshold, 1);
        assert_eq!(report.median_abs_delta_p_spoof, None);
        assert_eq!(report.max_abs_delta_p_spoof, None);
        assert_eq!(report.cosine_pairs, 0);
        assert_eq!(report.mean_cosine_yuyv_vs_mjpg, None);
        assert_eq!(report.min_cosine_yuyv_vs_mjpg, None);
    }

    #[test]
    fn render_human_and_json_are_share_safe_and_contain_required_metrics() {
        let rounds = vec![PairedRoundObservation {
            yuyv: FormatBurstObservation {
                geometry: Some((640, 480)),
                startup_ms: Some(165),
                ae_warmup_frames: Some(6),
                ae_warmup_ms: Some(210),
                delivered_fps: Some(29.97),
                captured_frames: 5,
                detected_frames: 5,
                p_spoof_scores: vec![0.12, 0.14, 0.13],
                embeddings: vec![unit_vec(0.0)],
            },
            mjpg: FormatBurstObservation {
                geometry: Some((640, 480)),
                startup_ms: Some(128),
                ae_warmup_frames: Some(6),
                ae_warmup_ms: Some(198),
                delivered_fps: Some(30.00),
                captured_frames: 5,
                detected_frames: 5,
                p_spoof_scores: vec![0.13, 0.15, 0.14],
                embeddings: vec![unit_vec(0.1)],
            },
        }];

        let report = summarize_rounds(&rounds);
        let human = render_human(&report);
        for needle in [
            "startup_ms:",
            "ae_warmup_ms:",
            "delivered_fps:",
            "detected_frames:",
            "yuyv_p_spoof:",
            "mjpg_p_spoof:",
            "median_abs_delta_p_spoof:",
            "max_abs_delta_p_spoof:",
            "mean_cosine_yuyv_vs_mjpg:",
            "min_cosine_yuyv_vs_mjpg:",
            "Share-safe notice:",
        ] {
            assert!(human.contains(needle), "missing '{needle}' in:\n{human}");
        }
        assert!(!human.contains("/dev/video"), "{human}");
        assert!(!human.contains('\u{2014}'), "{human}");

        let json = render_json(&report);
        assert_eq!(json["diagnostic_only"], true);
        assert_eq!(json["authentication_granted"], false);
        assert_eq!(json["yuyv"]["detected_frames"], 5);
        assert_eq!(json["mjpg"]["detected_frames"], 5);
        assert!(json["yuyv_p_spoof"]["median"].is_f64());
        assert!(json["mjpg_p_spoof"]["median"].is_f64());
        assert!(json["median_abs_delta_p_spoof"].is_f64());
        assert!(json["max_abs_delta_p_spoof"].is_f64());
        assert!(json["mean_cosine_yuyv_vs_mjpg"].is_f64());
        assert!(json["min_cosine_yuyv_vs_mjpg"].is_f64());
        let json_str = json.to_string();
        assert!(!json_str.contains("/dev/video"), "{json_str}");
        assert!(!json_str.contains("embeddings"), "{json_str}");
        assert!(!json_str.contains('\u{2014}'), "{json_str}");
    }

    #[test]
    fn select_best_valid_detection_filters_invalid_before_choosing_highest_score() {
        let valid_low = irlume_vision::Detection {
            bbox: [10.0, 20.0, 110.0, 120.0],
            score: 0.72,
            landmarks: [(30.0, 50.0); 5],
        };
        let valid_high = irlume_vision::Detection {
            bbox: [15.0, 25.0, 115.0, 125.0],
            score: 0.88,
            landmarks: [(40.0, 60.0); 5],
        };
        let degenerate_higher = irlume_vision::Detection {
            bbox: [50.0, 50.0, 50.0, 100.0], // x1 <= x0
            score: 0.99,
            landmarks: [(50.0, 60.0); 5],
        };
        let nan_score = irlume_vision::Detection {
            bbox: [10.0, 20.0, 110.0, 120.0],
            score: f32::NAN,
            landmarks: [(30.0, 50.0); 5],
        };
        let out_of_range_score = irlume_vision::Detection {
            bbox: [10.0, 20.0, 110.0, 120.0],
            score: 1.5,
            landmarks: [(30.0, 50.0); 5],
        };

        let candidates = [
            valid_low,
            degenerate_higher.clone(),
            nan_score.clone(),
            out_of_range_score.clone(),
            valid_high,
        ];
        let chosen = select_best_valid_detection(&candidates)
            .expect("must select highest valid face even when invalid faces have higher scores");
        assert!((chosen.score - 0.88).abs() < 1e-6);

        assert!(
            select_best_valid_detection(&[degenerate_higher, nan_score, out_of_range_score])
                .is_none()
        );
    }

    #[test]
    fn verify_camera_continuity_binds_first_and_rejects_identity_change() {
        use irlume_camera::capture_qualification::{ConnectionContext, QualifiedStreamRole};

        let make_endpoint = |serial: Option<&str>, usb_devpath: &str| {
            CameraEndpoint::new(
                "ab".repeat(32),
                0x04f2,
                0xb6bf,
                serial.map(str::to_owned),
                0,
                usb_devpath.to_owned(),
                QualifiedStreamRole::Rgb,
                ConnectionContext::new(
                    "/devices/pci0000:00/0000:00:14.0".to_owned(),
                    480_000,
                    "uvcvideo".to_owned(),
                    "uvc-v4l2".to_owned(),
                )
                .unwrap(),
            )
            .unwrap()
        };

        let first = make_endpoint(Some("cam-a"), "/devices/pci0000:00/0000:00:14.0/usb1/1-2");
        let same = make_endpoint(Some("cam-a"), "/devices/pci0000:00/0000:00:14.0/usb1/1-2");
        let swapped = make_endpoint(Some("cam-b"), "/devices/pci0000:00/0000:00:14.0/usb1/1-3");

        let mut bound: Option<CameraEndpoint> = None;
        verify_camera_continuity(&mut bound, first.clone()).expect("first capture binds identity");
        assert_eq!(bound.as_ref(), Some(&first));

        verify_camera_continuity(&mut bound, same).expect("identical endpoint continues cleanly");

        let err = verify_camera_continuity(&mut bound, swapped)
            .expect_err("reassigned camera path must fail closed");
        assert!(err.contains("identity changed"), "{err}");
        assert!(!err.contains("/dev/video"), "{err}");
        assert!(!err.contains("cam-b"), "{err}");
    }
}

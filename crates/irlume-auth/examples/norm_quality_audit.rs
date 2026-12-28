// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline Gate 3 audit: AuraFace pre-normalization L2 norm vs BSI OFIQ quality
//! covariates and 3D head pose.
//!
//! Loads YuNet + AuraFace (`Embedder::embed_with_norm`) + optional `FaceMesh`,
//! processes a directory of labeled RGB/NIR PNM (`.ppm` / `.pgm`) frames,
//! emits per-frame CSV:
//! `(id, spectrum, pre_norm, ofiq_lum_mean_q, ofiq_under_q, ofiq_over_q,
//!   ofiq_dyn_q, ofiq_unif_q, lap_k1, sobel_mean, yaw_deg, pitch_deg, roll_deg)`
//! and prints Pearson `r` and Spearman `rho` correlations against genuine and
//! impostor cosine similarity.
//!
//! Expected directory layouts under `--frames <dir>`:
//! - `<dir>/<id>/rgb/*.ppm` and `<dir>/<id>/(ir|nir)/*.pgm`
//! - or `<dir>/<id>/*.ppm|*.pgm` (`.pgm` treated as `nir`, `.ppm` as `rgb`)
//!
//! Usage:
//!   cargo run --release --locked -p irlume-auth --example norm_quality_audit -- \
//!     --det yunet.onnx --embed glintr100.onnx --frames /path/to/corpus [--mesh mesh.tflite]

use irlume_vision::align::{cosine, RgbView};
use irlume_vision::pnp::solve_odlt_lost;
use irlume_vision::quality::measure_ofiq_quality;
use irlume_vision::{align, detection_is_finite, Detector, Embedder, Embedding, FaceMesh};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MESH_MARGIN: f32 = 0.25;
const DEFAULT_MAX_PAIRS_PER_CLASS: usize = 500_000;
const RESERVOIR_SEED: u64 = 0x4E4F_524D_5155_414C;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Spectrum {
    Rgb,
    Nir,
}

impl Spectrum {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rgb => "rgb",
            Self::Nir => "nir",
        }
    }
}

#[derive(Clone, Debug)]
struct FrameEntry {
    id: String,
    spectrum: Spectrum,
    path: PathBuf,
}

#[derive(Clone, Debug)]
struct FrameRecord {
    id: String,
    spectrum: Spectrum,
    pre_norm: f32,
    ofiq_lum_mean_q: u8,
    ofiq_under_q: u8,
    ofiq_over_q: u8,
    ofiq_dyn_q: u8,
    ofiq_unif_q: u8,
    lap_k1: f32,
    sobel_mean: f32,
    yaw_deg: Option<f32>,
    pitch_deg: Option<f32>,
    roll_deg: Option<f32>,
    embedding: Embedding,
}

fn read_pnm_header(data: &[u8], expected_magic: &str) -> Option<(u32, u32, u32, usize)> {
    let mut pos = 0usize;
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
                return None;
            }
            *slot = Some(String::from_utf8_lossy(&data[start..pos]).into_owned());
            break;
        }
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return None;
    }
    pos += 1;

    if tokens[0].as_deref()? != expected_magic {
        return None;
    }
    let w: u32 = tokens[1].as_deref()?.parse().ok()?;
    let h: u32 = tokens[2].as_deref()?.parse().ok()?;
    let maxval: u32 = tokens[3].as_deref()?.parse().ok()?;
    if w == 0 || h == 0 || maxval == 0 || maxval > 255 {
        return None;
    }
    Some((w, h, maxval, pos))
}

fn normalize_pnm_samples(samples: &[u8], maxval: u32) -> Result<Vec<u8>, String> {
    if maxval == 255 {
        return Ok(samples.to_vec());
    }
    if maxval == 0 || maxval > 255 {
        return Err(format!("unsupported PNM maxval {maxval}"));
    }
    let mut out = Vec::with_capacity(samples.len());
    for &b in samples {
        let v = u32::from(b);
        if v > maxval {
            return Err(format!("PNM sample {v} exceeds declared maxval {maxval}"));
        }
        let scaled = (v * 255 + maxval / 2) / maxval;
        out.push(scaled as u8);
    }
    Ok(out)
}

fn load_pnm_frame(path: &Path) -> Result<(Vec<u8>, u32, u32, usize), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: read error: {e}", path.display()))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    let (magic, ch) = match ext.as_deref() {
        Some("pgm") => ("P5", 1usize),
        Some("ppm") => ("P6", 3usize),
        _ => {
            return Err(format!(
                "{}: unsupported extension (expected .pgm or .ppm)",
                path.display()
            ))
        }
    };
    let (w, h, maxval, off) = read_pnm_header(&bytes, magic)
        .ok_or_else(|| format!("{}: invalid {magic} header", path.display()))?;
    let need = (w as usize)
        .checked_mul(h as usize)
        .and_then(|px| px.checked_mul(ch))
        .ok_or_else(|| format!("{}: image dimensions overflow", path.display()))?;
    if bytes.len().saturating_sub(off) < need {
        return Err(format!("{}: truncated PNM pixel payload", path.display()));
    }
    let normalized = normalize_pnm_samples(&bytes[off..off + need], maxval)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((normalized, w, h, ch))
}

fn grey_to_rgb(grey: &[u8]) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(grey.len() * 3);
    for &g in grey {
        rgb.extend_from_slice(&[g, g, g]);
    }
    rgb
}

fn infer_spectrum(path: &Path) -> Option<Spectrum> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if ext != "pgm" && ext != "ppm" {
        return None;
    }
    if let Some(parent_name) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        let lower = parent_name.to_ascii_lowercase();
        if lower == "ir" || lower == "nir" {
            return Some(Spectrum::Nir);
        }
        if lower == "rgb" {
            return Some(Spectrum::Rgb);
        }
    }
    if ext == "pgm" {
        Some(Spectrum::Nir)
    } else {
        Some(Spectrum::Rgb)
    }
}

fn collect_frames_in_dir(dir: &Path, id: &str, out: &mut Vec<FrameEntry>) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_frames_in_dir(&path, id, out)?;
        } else if let Some(spectrum) = infer_spectrum(&path) {
            out.push(FrameEntry {
                id: id.to_string(),
                spectrum,
                path,
            });
        }
    }
    Ok(())
}

fn discover_corpus(root: &Path, max_per_id: Option<usize>) -> Result<Vec<FrameEntry>, String> {
    let mut id_dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .map_err(|e| format!("{}: read_dir failed: {e}", root.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    id_dirs.sort();

    let mut entries = Vec::new();
    for id_dir in id_dirs {
        let Some(id_os) = id_dir.file_name() else {
            continue;
        };
        let id = id_os.to_string_lossy().into_owned();
        let mut per_id = Vec::new();
        collect_frames_in_dir(&id_dir, &id, &mut per_id)?;
        per_id.sort_by(|a, b| {
            a.spectrum
                .cmp(&b.spectrum)
                .then_with(|| a.path.cmp(&b.path))
        });
        if let Some(cap) = max_per_id {
            per_id.truncate(cap);
        }
        entries.extend(per_id);
    }
    if entries.is_empty() {
        return Err(format!(
            "{}: no .ppm or .pgm frames found under <root>/<id>/",
            root.display()
        ));
    }
    Ok(entries)
}

fn pearson_r(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 2 {
        return None;
    }
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let mut num = 0.0f64;
    let mut dx2 = 0.0f64;
    let mut dy2 = 0.0f64;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let dx = x - mx;
        let dy = y - my;
        num += dx * dy;
        dx2 += dx * dx;
        dy2 += dy * dy;
    }
    let denom = (dx2 * dy2).sqrt();
    if denom <= 1e-18 || !denom.is_finite() {
        return None;
    }
    Some((num / denom).clamp(-1.0, 1.0))
}

fn average_ranks(vals: &[f64]) -> Option<Vec<f64>> {
    if vals.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = vals.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| vals[a].total_cmp(&vals[b]));
    let mut ranks = vec![0.0f64; n];
    let mut i = 0usize;
    while i < n {
        let mut j = i + 1;
        while j < n && (vals[order[j]] - vals[order[i]]).abs() == 0.0 {
            j += 1;
        }
        let avg_rank = 0.5 * ((i + 1 + j) as f64);
        for &idx in &order[i..j] {
            ranks[idx] = avg_rank;
        }
        i = j;
    }
    Some(ranks)
}

fn spearman_rho(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 2 {
        return None;
    }
    let rx = average_ranks(xs)?;
    let ry = average_ranks(ys)?;
    pearson_r(&rx, &ry)
}

fn fmt_opt_f32(v: Option<f32>) -> String {
    v.map(|x| format!("{x:.4}")).unwrap_or_default()
}

fn fmt_opt_f64(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.6}")).unwrap_or_default()
}

fn csv_escape_field(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let mut escaped = String::with_capacity(field.len() + 2);
        escaped.push('"');
        for ch in field.chars() {
            if ch == '"' {
                escaped.push('"');
            }
            escaped.push(ch);
        }
        escaped.push('"');
        escaped
    } else {
        field.to_string()
    }
}

fn print_usage() {
    println!(
        "Usage: norm_quality_audit --det YUNET.onnx --embed AURAFACE.onnx --frames DIR [--mesh MESH] [--max-per-id N] [--max-pairs-per-class N]\n\
         \n\
         Options:\n\
           --det PATH                 YuNet detector ONNX path (required)\n\
           --embed PATH               AuraFace embedder ONNX path (required)\n\
           --frames DIR               Corpus root (<dir>/<id>/[rgb|ir|nir/]*.ppm|*.pgm) (required)\n\
           --mesh PATH                Optional FaceMesh (.onnx or .tflite) for OFIQ polygon masks & PnP pose\n\
           --max-per-id N             Optional cap on frames processed per identity\n\
           --max-pairs-per-class N    Reservoir cap per pair class (default: {DEFAULT_MAX_PAIRS_PER_CLASS})\n\
           -h, --help                 Show this help text"
    );
}

struct CliArgs {
    det_path: String,
    embed_path: String,
    frames_dir: PathBuf,
    mesh_path: Option<String>,
    max_per_id: Option<usize>,
    max_pairs_per_class: usize,
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut args = std::env::args().skip(1);
    let mut det_path: Option<String> = None;
    let mut embed_path: Option<String> = None;
    let mut frames_dir: Option<PathBuf> = None;
    let mut mesh_path: Option<String> = None;
    let mut max_per_id: Option<usize> = None;
    let mut max_pairs_per_class = DEFAULT_MAX_PAIRS_PER_CLASS;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--det" => {
                det_path = Some(args.next().ok_or("--det requires a path")?);
            }
            "--embed" => {
                embed_path = Some(args.next().ok_or("--embed requires a path")?);
            }
            "--frames" => {
                frames_dir = Some(PathBuf::from(
                    args.next().ok_or("--frames requires a directory")?,
                ));
            }
            "--mesh" => {
                mesh_path = Some(args.next().ok_or("--mesh requires a path")?);
            }
            "--max-per-id" => {
                let raw = args.next().ok_or("--max-per-id requires an integer")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-per-id '{raw}': {e}"))?;
                if parsed == 0 {
                    return Err("--max-per-id must be > 0".to_string());
                }
                max_per_id = Some(parsed);
            }
            "--max-pairs-per-class" => {
                let raw = args
                    .next()
                    .ok_or("--max-pairs-per-class requires an integer")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-pairs-per-class '{raw}': {e}"))?;
                if parsed == 0 {
                    return Err("--max-pairs-per-class must be > 0".to_string());
                }
                max_pairs_per_class = parsed;
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    let det_path = det_path.ok_or("missing required --det PATH (try --help)")?;
    let embed_path = embed_path.ok_or("missing required --embed PATH (try --help)")?;
    let frames_dir = frames_dir.ok_or("missing required --frames DIR (try --help)")?;

    Ok(Some(CliArgs {
        det_path,
        embed_path,
        frames_dir,
        mesh_path,
        max_per_id,
        max_pairs_per_class,
    }))
}

const COVARIATE_NAMES: [&str; 11] = [
    "pre_norm",
    "ofiq_lum_mean_q",
    "ofiq_under_q",
    "ofiq_over_q",
    "ofiq_dyn_q",
    "ofiq_unif_q",
    "lap_k1",
    "sobel_mean",
    "abs_yaw_deg_max",
    "abs_pitch_deg_max",
    "abs_roll_deg_max",
];

#[derive(Debug, Clone, PartialEq)]
struct CorrelationRow {
    covariate: &'static str,
    pair_class: &'static str,
    n: usize,
    pearson_r: Option<f64>,
    spearman_rho: Option<f64>,
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Bounded-memory per-class pair reservoir storing one shared cosine vector
/// and one compact column per covariate (`f64::NAN` marks missing pose data).
struct BoundedPairReservoir {
    cap: usize,
    seen: usize,
    cos: Vec<f64>,
    feats: [Vec<f64>; 11],
    rng: SplitMix64,
}

impl BoundedPairReservoir {
    fn new(cap: usize, seed: u64) -> Self {
        Self {
            cap: cap.max(1),
            seen: 0,
            cos: Vec::new(),
            feats: std::array::from_fn(|_| Vec::new()),
            rng: SplitMix64(seed),
        }
    }

    fn push(&mut self, cos: f64, vals: [f64; 11]) {
        self.seen += 1;
        if self.cos.len() < self.cap {
            self.cos.push(cos);
            for (col, val) in self.feats.iter_mut().zip(vals) {
                col.push(val);
            }
        } else {
            let slot = (self.rng.next_u64() as usize) % self.seen;
            if slot < self.cap {
                self.cos[slot] = cos;
                for (col, val) in self.feats.iter_mut().zip(vals) {
                    col[slot] = val;
                }
            }
        }
    }

    fn correlation_for(&self, feat_idx: usize) -> Option<(usize, Option<f64>, Option<f64>)> {
        let mut xs = Vec::new();
        let mut ys = Vec::new();
        for (&x, &y) in self.feats[feat_idx].iter().zip(self.cos.iter()) {
            if x.is_finite() && y.is_finite() {
                xs.push(x);
                ys.push(y);
            }
        }
        if xs.is_empty() {
            None
        } else {
            Some((xs.len(), pearson_r(&xs, &ys), spearman_rho(&xs, &ys)))
        }
    }
}

struct CorrelationSummary {
    gen_total: usize,
    imp_total: usize,
    gen_sampled: usize,
    imp_sampled: usize,
    rows: Vec<CorrelationRow>,
}

fn compute_correlation_rows_bounded(
    records: &[FrameRecord],
    max_pairs_per_class: usize,
) -> CorrelationSummary {
    let mut gen = BoundedPairReservoir::new(max_pairs_per_class, RESERVOIR_SEED);
    let mut imp = BoundedPairReservoir::new(max_pairs_per_class, RESERVOIR_SEED ^ 0xA5A5_5A5A);

    let extract_min_pair_feats = |a: &FrameRecord, b: &FrameRecord| -> [f64; 11] {
        let abs_max = |va: Option<f32>, vb: Option<f32>| -> f64 {
            match (va, vb) {
                (Some(x), Some(y)) => f64::from(x.abs()).max(f64::from(y.abs())),
                _ => f64::NAN,
            }
        };
        [
            f64::from(a.pre_norm.min(b.pre_norm)),
            f64::from(a.ofiq_lum_mean_q.min(b.ofiq_lum_mean_q)),
            f64::from(a.ofiq_under_q.min(b.ofiq_under_q)),
            f64::from(a.ofiq_over_q.min(b.ofiq_over_q)),
            f64::from(a.ofiq_dyn_q.min(b.ofiq_dyn_q)),
            f64::from(a.ofiq_unif_q.min(b.ofiq_unif_q)),
            f64::from(a.lap_k1.min(b.lap_k1)),
            f64::from(a.sobel_mean.min(b.sobel_mean)),
            abs_max(a.yaw_deg, b.yaw_deg),
            abs_max(a.pitch_deg, b.pitch_deg),
            abs_max(a.roll_deg, b.roll_deg),
        ]
    };

    for i in 0..records.len() {
        for j in (i + 1)..records.len() {
            let a = &records[i];
            let b = &records[j];
            if a.spectrum != b.spectrum {
                continue;
            }
            let cos = f64::from(cosine(&a.embedding, &b.embedding));
            let feats = extract_min_pair_feats(a, b);
            if a.id == b.id {
                gen.push(cos, feats);
            } else {
                imp.push(cos, feats);
            }
        }
    }

    let mut rows = Vec::new();
    for (idx, &name) in COVARIATE_NAMES.iter().enumerate() {
        if let Some((n, pr, sr)) = gen.correlation_for(idx) {
            rows.push(CorrelationRow {
                covariate: name,
                pair_class: "genuine",
                n,
                pearson_r: pr,
                spearman_rho: sr,
            });
        }
        if let Some((n, pr, sr)) = imp.correlation_for(idx) {
            rows.push(CorrelationRow {
                covariate: name,
                pair_class: "impostor",
                n,
                pearson_r: pr,
                spearman_rho: sr,
            });
        }
    }
    CorrelationSummary {
        gen_total: gen.seen,
        imp_total: imp.seen,
        gen_sampled: gen.cos.len(),
        imp_sampled: imp.cos.len(),
        rows,
    }
}

fn summarize_correlations(records: &[FrameRecord], max_pairs_per_class: usize) {
    let summary = compute_correlation_rows_bounded(records, max_pairs_per_class);
    println!(
        "# summary_pairs: genuine={} (sampled={}) impostor={} (sampled={}) cap={max_pairs_per_class}",
        summary.gen_total, summary.gen_sampled, summary.imp_total, summary.imp_sampled
    );
    println!("# covariate,pair_class,n,pearson_r,spearman_rho");
    for row in &summary.rows {
        println!(
            "# {},{},{},{},{}",
            row.covariate,
            row.pair_class,
            row.n,
            fmt_opt_f64(row.pearson_r),
            fmt_opt_f64(row.spearman_rho)
        );
    }
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let entries = match discover_corpus(&cli.frames_dir, cli.max_per_id) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut det = match Detector::load_from_file(&cli.det_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: failed to load detector {}: {e}", cli.det_path);
            return ExitCode::FAILURE;
        }
    };
    let mut emb = match Embedder::load_from_file(&cli.embed_path) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: failed to load embedder {}: {e}", cli.embed_path);
            return ExitCode::FAILURE;
        }
    };
    let mut mesh = match cli.mesh_path {
        Some(ref p) => match FaceMesh::load_from_file(p) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("error: failed to load mesh {p}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    println!(
        "id,spectrum,pre_norm,ofiq_lum_mean_q,ofiq_under_q,ofiq_over_q,ofiq_dyn_q,ofiq_unif_q,lap_k1,sobel_mean,yaw_deg,pitch_deg,roll_deg"
    );

    let mut records = Vec::new();
    for entry in &entries {
        let (raw, w, h, ch) = match load_pnm_frame(&entry.path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("warn: {e}");
                continue;
            }
        };
        let rgb_owned;
        let rgb_slice: &[u8] = if ch == 1 {
            rgb_owned = grey_to_rgb(&raw);
            &rgb_owned
        } else {
            &raw
        };
        let rgb_view = RgbView {
            data: rgb_slice,
            width: w,
            height: h,
        };

        let dets = match det.detect(&rgb_view) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let Some(top) = dets
            .into_iter()
            .filter(detection_is_finite)
            .max_by(|a, b| a.score.total_cmp(&b.score))
        else {
            continue;
        };

        let Ok(chip) = align::align_to_arcface(&rgb_view, &top.landmarks) else {
            continue;
        };
        let Ok((embedding, pre_norm)) = emb.embed_with_norm(&chip) else {
            continue;
        };

        let mesh_lm = mesh
            .as_mut()
            .and_then(|m| m.landmarks(&rgb_view, &top.bbox, MESH_MARGIN).ok());
        let pose = mesh_lm
            .as_deref()
            .and_then(|lm| solve_odlt_lost(lm, w, h, None));

        let Some(ofiq) =
            measure_ofiq_quality(&raw, w, h, ch, &top.landmarks, mesh_lm.as_deref(), pose)
        else {
            continue;
        };

        let yaw_deg = pose.map(|p| p.yaw_deg);
        let pitch_deg = pose.map(|p| p.pitch_deg);
        let roll_deg = pose.map(|p| p.roll_deg);

        println!(
            "{},{},{:.4},{},{},{},{},{},{:.4},{:.4},{},{},{}",
            csv_escape_field(&entry.id),
            entry.spectrum.as_str(),
            pre_norm,
            ofiq.luminance_mean_q,
            ofiq.under_exposure_q,
            ofiq.over_exposure_q,
            ofiq.dynamic_range_q,
            ofiq.illumination_uniformity_q,
            ofiq.sharpness_lap_k1_mean,
            ofiq.sharpness_sobel_mean,
            fmt_opt_f32(yaw_deg),
            fmt_opt_f32(pitch_deg),
            fmt_opt_f32(roll_deg),
        );

        records.push(FrameRecord {
            id: entry.id.clone(),
            spectrum: entry.spectrum,
            pre_norm,
            ofiq_lum_mean_q: ofiq.luminance_mean_q,
            ofiq_under_q: ofiq.under_exposure_q,
            ofiq_over_q: ofiq.over_exposure_q,
            ofiq_dyn_q: ofiq.dynamic_range_q,
            ofiq_unif_q: ofiq.illumination_uniformity_q,
            lap_k1: ofiq.sharpness_lap_k1_mean,
            sobel_mean: ofiq.sharpness_sobel_mean,
            yaw_deg,
            pitch_deg,
            roll_deg,
            embedding,
        });
    }

    if records.is_empty() {
        eprintln!("error: no valid frames produced embeddings and OFIQ metrics");
        return ExitCode::FAILURE;
    }

    summarize_correlations(&records, cli.max_pairs_per_class);
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pearson_and_spearman_handle_monotone_and_ties() {
        let xs = [1.0, 2.0, 2.0, 4.0, 5.0];
        let ys = [2.0, 4.0, 4.0, 8.0, 10.0];
        let r = pearson_r(&xs, &ys).expect("pearson");
        let rho = spearman_rho(&xs, &ys).expect("spearman");
        assert!((r - 1.0).abs() < 1e-12);
        assert!((rho - 1.0).abs() < 1e-12);

        let rev = [10.0, 8.0, 8.0, 4.0, 2.0];
        let rho_neg = spearman_rho(&xs, &rev).expect("spearman neg");
        assert!((rho_neg + 1.0).abs() < 1e-12);
    }

    #[test]
    fn pnm_header_and_maxval_scaling_normalize_sub255_images() {
        let mut raw = b"P5\n# test comment\n4 2 255\n".to_vec();
        raw.extend_from_slice(&[10, 20, 30, 40, 50, 60, 70, 80]);
        let (w, h, maxval, off) = read_pnm_header(&raw, "P5").expect("header");
        assert_eq!((w, h, maxval), (4, 2, 255));
        assert_eq!(&raw[off..], &[10, 20, 30, 40, 50, 60, 70, 80]);

        let dir = std::env::temp_dir().join(format!("irlume_norm_pnm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let p255 = dir.join("full.pgm");
        let p31 = dir.join("fivebit.pgm");
        let p100 = dir.join("pct.ppm");
        let pbad = dir.join("bad.pgm");

        std::fs::write(&p255, b"P5\n2 1 255\n\x00\xff").expect("write p255");
        std::fs::write(&p31, b"P5\n2 1 31\n\x00\x1f").expect("write p31");
        std::fs::write(&p100, b"P6\n1 1 100\n\x00\x32\x64").expect("write p100");
        std::fs::write(&pbad, b"P5\n1 1 31\n\x20").expect("write pbad");

        let (b255, _, _, _) = load_pnm_frame(&p255).expect("load p255");
        let (b31, _, _, _) = load_pnm_frame(&p31).expect("load p31");
        assert_eq!(b255, vec![0, 255]);
        assert_eq!(b31, b255, "maxval=31 white pixel must rescale to 255");

        let (b100, _, _, ch) = load_pnm_frame(&p100).expect("load p100");
        assert_eq!(ch, 3);
        assert_eq!(b100, vec![0, 128, 255]);
        assert!(
            load_pnm_frame(&pbad).is_err(),
            "sample exceeding declared maxval must be rejected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_escape_field_handles_commas_quotes_and_newlines() {
        assert_eq!(csv_escape_field("alice_01"), "alice_01");
        assert_eq!(csv_escape_field("Smith, John"), "\"Smith, John\"");
        assert_eq!(csv_escape_field("O\"Brien"), "\"O\"\"Brien\"");
        assert_eq!(csv_escape_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_escape_field("a,\r\n\"b\""), "\"a,\r\n\"\"b\"\"\"");
    }

    #[test]
    fn partial_pose_failures_keep_posed_pair_correlations_and_respect_pair_cap() {
        let make_emb = |angle_deg: f32| -> Embedding {
            let mut e = [0.0f32; 512];
            let rad = angle_deg.to_radians();
            e[0] = rad.cos();
            e[1] = rad.sin();
            e
        };
        let make_rec = |id: &str, emb_deg: f32, pre_norm: f32, pose: Option<f32>| FrameRecord {
            id: id.to_string(),
            spectrum: Spectrum::Rgb,
            pre_norm,
            ofiq_lum_mean_q: 90,
            ofiq_under_q: 95,
            ofiq_over_q: 98,
            ofiq_dyn_q: 85,
            ofiq_unif_q: 88,
            lap_k1: 12.0,
            sobel_mean: 24.0,
            yaw_deg: pose,
            pitch_deg: pose,
            roll_deg: pose,
            embedding: make_emb(emb_deg),
        };

        let records = vec![
            make_rec("alice", 0.0, 20.0, Some(2.0)),
            make_rec("alice", 5.0, 18.0, Some(5.0)),
            make_rec("alice", 20.0, 14.0, Some(20.0)),
            make_rec("alice", 30.0, 10.0, None),
            make_rec("bob", 75.0, 19.0, Some(4.0)),
            make_rec("bob", 85.0, 12.0, None),
        ];

        let full = compute_correlation_rows_bounded(&records, DEFAULT_MAX_PAIRS_PER_CLASS);
        assert_eq!(full.gen_total, 7);
        assert_eq!(full.imp_total, 8);
        assert_eq!(full.gen_sampled, 7);
        assert_eq!(full.imp_sampled, 8);

        let pre_norm_gen = full
            .rows
            .iter()
            .find(|r| r.covariate == "pre_norm" && r.pair_class == "genuine")
            .expect("pre_norm genuine");
        assert_eq!(pre_norm_gen.n, 7);

        for pose_cov in ["abs_yaw_deg_max", "abs_pitch_deg_max", "abs_roll_deg_max"] {
            let gen_row = full
                .rows
                .iter()
                .find(|r| r.covariate == pose_cov && r.pair_class == "genuine")
                .expect("posed genuine row must not be suppressed");
            assert_eq!(gen_row.n, 3);
            let r = gen_row.pearson_r.expect("finite genuine pearson_r");
            let rho = gen_row.spearman_rho.expect("finite genuine spearman_rho");
            assert!(r < -0.5, "{pose_cov} genuine r={r}");
            assert!(rho < -0.5, "{pose_cov} genuine rho={rho}");

            let imp_row = full
                .rows
                .iter()
                .find(|r| r.covariate == pose_cov && r.pair_class == "impostor")
                .expect("posed impostor row must not be suppressed");
            assert_eq!(imp_row.n, 3);
            assert!(imp_row.pearson_r.is_some());
            assert!(imp_row.spearman_rho.is_some());
        }

        // Bounded pair budget caps retained rows per class deterministically.
        let capped_a = compute_correlation_rows_bounded(&records, 4);
        let capped_b = compute_correlation_rows_bounded(&records, 4);
        assert_eq!(capped_a.gen_total, 7);
        assert_eq!(capped_a.imp_total, 8);
        assert_eq!(capped_a.gen_sampled, 4);
        assert_eq!(capped_a.imp_sampled, 4);
        assert_eq!(capped_a.rows, capped_b.rows);
    }
}

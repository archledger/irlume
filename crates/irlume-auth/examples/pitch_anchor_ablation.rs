// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline Gate 4 ablation: ArcFace pitch-anchor geometry across head-pose bins.
//!
//! Loads YuNet + `FaceMesh` + AuraFace, processes labeled PNM (`.ppm` / `.pgm`)
//! frames, and compares three alignment templates without modifying production
//! [`irlume_vision::align::align_to_arcface`]:
//! - `stock5`: canonical 5-point [`irlume_vision::align::ARCFACE_REF_112`]
//! - `coplanar4`: 4-point eyes + mouth corners (dropping nose tip)
//! - `pnp5`: PnP-reprojected 5-point template compensating out-of-plane yaw/pitch
//!   parallax from [`irlume_vision::pnp::solve_odlt_lost`]
//!
//! Outputs genuine and impostor cosine means and deltas per pose bin
//! (`|pitch| < 10`, `10..20`, `20..30`, `> 30` deg).
//!
//! Usage:
//!   cargo run --release --locked -p irlume-auth --example pitch_anchor_ablation -- \
//!     --det yunet.onnx --mesh mesh.tflite --embed glintr100.onnx --frames /path/to/corpus

use irlume_vision::align::{
    align_to_arcface, cosine, estimate_similarity, RgbView, ARCFACE_REF_112, OUT_SIZE,
};
use irlume_vision::pnp::{solve_odlt_lost, CameraIntrinsics, Pose3D, RIGID_SKULL_BASIS};
use irlume_vision::{detection_is_finite, Detector, Embedder, Embedding, FaceMesh, Landmarks5};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MESH_MARGIN: f32 = 0.25;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Spectrum {
    Rgb,
    Nir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PoseBin {
    Lt10,
    From10To20,
    From20To30,
    Gt30,
}

impl PoseBin {
    const ALL: [Self; 4] = [Self::Lt10, Self::From10To20, Self::From20To30, Self::Gt30];

    fn from_deg(angle_deg: f32) -> Self {
        let a = angle_deg.abs();
        if a < 10.0 {
            Self::Lt10
        } else if a < 20.0 {
            Self::From10To20
        } else if a < 30.0 {
            Self::From20To30
        } else {
            Self::Gt30
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Lt10 => "lt_10",
            Self::From10To20 => "10_20",
            Self::From20To30 => "20_30",
            Self::Gt30 => "gt_30",
        }
    }
}

struct FrameEntry {
    id: String,
    spectrum: Spectrum,
    path: PathBuf,
}

struct EmbeddedVariants {
    id: String,
    spectrum: Spectrum,
    yaw_deg: f32,
    pitch_deg: f32,
    stock5: Embedding,
    coplanar4: Embedding,
    pnp5: Embedding,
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
        out.push(((v * 255 + maxval / 2) / maxval) as u8);
    }
    Ok(out)
}

fn load_pnm_as_rgb(path: &Path) -> Result<(Vec<u8>, u32, u32, Spectrum), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: read error: {e}", path.display()))?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("pgm") => {
            let (w, h, maxval, off) = read_pnm_header(&bytes, "P5")
                .ok_or_else(|| format!("{}: invalid P5 header", path.display()))?;
            let need = (w as usize)
                .checked_mul(h as usize)
                .ok_or_else(|| format!("{}: dimension overflow", path.display()))?;
            if bytes.len().saturating_sub(off) < need {
                return Err(format!("{}: truncated P5 payload", path.display()));
            }
            let grey = normalize_pnm_samples(&bytes[off..off + need], maxval)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let mut rgb = Vec::with_capacity(need * 3);
            for g in grey {
                rgb.extend_from_slice(&[g, g, g]);
            }
            let spectrum = infer_spectrum(path).unwrap_or(Spectrum::Nir);
            Ok((rgb, w, h, spectrum))
        }
        Some("ppm") => {
            let (w, h, maxval, off) = read_pnm_header(&bytes, "P6")
                .ok_or_else(|| format!("{}: invalid P6 header", path.display()))?;
            let need = (w as usize)
                .checked_mul(h as usize)
                .and_then(|px| px.checked_mul(3))
                .ok_or_else(|| format!("{}: dimension overflow", path.display()))?;
            if bytes.len().saturating_sub(off) < need {
                return Err(format!("{}: truncated P6 payload", path.display()));
            }
            let rgb = normalize_pnm_samples(&bytes[off..off + need], maxval)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let spectrum = infer_spectrum(path).unwrap_or(Spectrum::Rgb);
            Ok((rgb, w, h, spectrum))
        }
        _ => Err(format!(
            "{}: unsupported extension (expected .pgm or .ppm)",
            path.display()
        )),
    }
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

fn align_with_correspondences(
    frame: &RgbView<'_>,
    src: &[(f32, f32)],
    dst: &[(f32, f32)],
) -> Option<Vec<u8>> {
    if src.len() != dst.len()
        || src.len() < 2
        || !src.iter().all(|&(x, y)| x.is_finite() && y.is_finite())
        || !dst.iter().all(|&(x, y)| x.is_finite() && y.is_finite())
    {
        return None;
    }
    let inv = estimate_similarity(src, dst)?.invert()?;
    if !inv.m.iter().all(|v| v.is_finite()) {
        return None;
    }
    let n = OUT_SIZE as usize;
    let mut chip = vec![0u8; n * n * 3];
    for v in 0..n {
        for u in 0..n {
            let (sx, sy) = inv.apply(u as f32, v as f32);
            let p = frame.sample_bilinear(sx, sy);
            let o = (v * n + u) * 3;
            for c in 0..3 {
                chip[o + c] = p[c].round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    Some(chip)
}

fn basis_point(id: u16) -> Option<[f64; 3]> {
    RIGID_SKULL_BASIS
        .iter()
        .find(|&&(bid, _, _)| bid == id)
        .map(|&(_, pt, _)| pt)
}

fn canonical_3d_five_points() -> Option<[[f64; 3]; 5]> {
    let le_outer = basis_point(33)?;
    let le_inner = basis_point(133)?;
    let re_inner = basis_point(362)?;
    let re_outer = basis_point(263)?;
    let nose = basis_point(4)?;
    let le = [
        0.5 * (le_outer[0] + le_inner[0]),
        0.5 * (le_outer[1] + le_inner[1]),
        0.5 * (le_outer[2] + le_inner[2]),
    ];
    let re = [
        0.5 * (re_inner[0] + re_outer[0]),
        0.5 * (re_inner[1] + re_outer[1]),
        0.5 * (re_inner[2] + re_outer[2]),
    ];
    // Mouth corners in the rigid skull frame derived from ARCFACE_REF_112 scale
    // relative to the 3D inter-ocular eye centers (z sits between eyes and cheek).
    let iod_3d = re[0] - le[0];
    let iod_px = f64::from(ARCFACE_REF_112[1].0 - ARCFACE_REF_112[0].0);
    let cm_per_px = iod_3d / iod_px;
    let eye_mid_y_3d = 0.5 * (le[1] + re[1]);
    let eye_mid_y_px = 0.5 * f64::from(ARCFACE_REF_112[0].1 + ARCFACE_REF_112[1].1);
    let eye_mid_x_px = 0.5 * f64::from(ARCFACE_REF_112[0].0 + ARCFACE_REF_112[1].0);
    let mouth_z_cm = -4.10;
    let lm = [
        (f64::from(ARCFACE_REF_112[3].0) - eye_mid_x_px) * cm_per_px,
        eye_mid_y_3d + (f64::from(ARCFACE_REF_112[3].1) - eye_mid_y_px) * cm_per_px,
        mouth_z_cm,
    ];
    let rm = [
        (f64::from(ARCFACE_REF_112[4].0) - eye_mid_x_px) * cm_per_px,
        eye_mid_y_3d + (f64::from(ARCFACE_REF_112[4].1) - eye_mid_y_px) * cm_per_px,
        mouth_z_cm,
    ];
    Some([le, re, nose, lm, rm])
}

fn project_yaw_pitch(
    pts: &[[f64; 3]; 5],
    yaw_deg: f64,
    pitch_deg: f64,
    tz_cm: f64,
    k: CameraIntrinsics,
) -> Option<Landmarks5> {
    let (sy, cy) = yaw_deg.to_radians().sin_cos();
    let (sp, cp) = pitch_deg.to_radians().sin_cos();
    // R = R_y(yaw) * R_x(pitch) (roll = 0 so in-plane roll remains normalized into ARCFACE_REF_112).
    let r = [
        [cy, sy * sp, sy * cp],
        [0.0, cp, -sp],
        [-sy, cy * sp, cy * cp],
    ];
    let mut out = [(0.0f32, 0.0f32); 5];
    for (slot, p) in out.iter_mut().zip(pts.iter()) {
        let xc = r[0][0] * p[0] + r[0][1] * p[1] + r[0][2] * p[2];
        let yc = r[1][0] * p[0] + r[1][1] * p[1] + r[1][2] * p[2];
        let zc = r[2][0] * p[0] + r[2][1] * p[1] + r[2][2] * p[2] + tz_cm;
        if !zc.is_finite() || zc <= 1.0 {
            return None;
        }
        *slot = (
            (k.fx * (xc / zc) + k.cx) as f32,
            (k.fy * (yc / zc) + k.cy) as f32,
        );
    }
    Some(out)
}

fn pnp_reprojected_ref(pose: &Pose3D, w: u32, h: u32) -> Option<Landmarks5> {
    let k = CameraIntrinsics::default_for_frame(w, h)?;
    let pts3 = canonical_3d_five_points()?;
    let tz = f64::from(pose.translation_cm[2]).clamp(15.0, 250.0);
    let frontal_2d = project_yaw_pitch(&pts3, 0.0, 0.0, tz, k)?;
    let posed_2d = project_yaw_pitch(
        &pts3,
        f64::from(pose.yaw_deg),
        f64::from(pose.pitch_deg),
        tz,
        k,
    )?;
    let s_ref = estimate_similarity(&frontal_2d, &ARCFACE_REF_112)?;
    let mut dst = ARCFACE_REF_112;
    for i in 0..5 {
        let (fx, fy) = s_ref.apply(frontal_2d[i].0, frontal_2d[i].1);
        let (px, py) = s_ref.apply(posed_2d[i].0, posed_2d[i].1);
        dst[i] = (
            ARCFACE_REF_112[i].0 + (px - fx),
            ARCFACE_REF_112[i].1 + (py - fy),
        );
    }
    Some(dst)
}

#[derive(Default, Clone, Copy)]
struct BinAccum {
    gen_count: usize,
    gen_stock5_sum: f64,
    gen_coplanar4_sum: f64,
    gen_pnp5_sum: f64,
    imp_count: usize,
    imp_stock5_sum: f64,
    imp_coplanar4_sum: f64,
    imp_pnp5_sum: f64,
}

impl BinAccum {
    fn record_pair(&mut self, is_genuine: bool, s_stock: f32, s_cop4: f32, s_pnp5: f32) {
        if is_genuine {
            self.gen_count += 1;
            self.gen_stock5_sum += f64::from(s_stock);
            self.gen_coplanar4_sum += f64::from(s_cop4);
            self.gen_pnp5_sum += f64::from(s_pnp5);
        } else {
            self.imp_count += 1;
            self.imp_stock5_sum += f64::from(s_stock);
            self.imp_coplanar4_sum += f64::from(s_cop4);
            self.imp_pnp5_sum += f64::from(s_pnp5);
        }
    }

    fn mean(sum: f64, count: usize) -> f64 {
        if count == 0 {
            f64::NAN
        } else {
            sum / (count as f64)
        }
    }

    fn gen_means(&self) -> (f64, f64, f64) {
        (
            Self::mean(self.gen_stock5_sum, self.gen_count),
            Self::mean(self.gen_coplanar4_sum, self.gen_count),
            Self::mean(self.gen_pnp5_sum, self.gen_count),
        )
    }

    fn imp_means(&self) -> (f64, f64, f64) {
        (
            Self::mean(self.imp_stock5_sum, self.imp_count),
            Self::mean(self.imp_coplanar4_sum, self.imp_count),
            Self::mean(self.imp_pnp5_sum, self.imp_count),
        )
    }
}

#[derive(Default)]
struct PoseBinReport {
    pitch_frames: [usize; 4],
    yaw_frames: [usize; 4],
    grid_frames: [[usize; 4]; 4],
    pitch_bins: [BinAccum; 4],
    yaw_bins: [BinAccum; 4],
    grid_bins: [[BinAccum; 4]; 4],
}

fn accumulate_pose_bins(frames: &[EmbeddedVariants]) -> PoseBinReport {
    let mut report = PoseBinReport::default();
    for f in frames {
        let pb = PoseBin::from_deg(f.pitch_deg) as usize;
        let yb = PoseBin::from_deg(f.yaw_deg) as usize;
        report.pitch_frames[pb] += 1;
        report.yaw_frames[yb] += 1;
        report.grid_frames[pb][yb] += 1;
    }
    for i in 0..frames.len() {
        for j in (i + 1)..frames.len() {
            let a = &frames[i];
            let b = &frames[j];
            if a.spectrum != b.spectrum {
                continue;
            }
            let pb = PoseBin::from_deg(a.pitch_deg.abs().max(b.pitch_deg.abs())) as usize;
            let yb = PoseBin::from_deg(a.yaw_deg.abs().max(b.yaw_deg.abs())) as usize;

            let s_stock = cosine(&a.stock5, &b.stock5);
            let s_cop4 = cosine(&a.coplanar4, &b.coplanar4);
            let s_pnp5 = cosine(&a.pnp5, &b.pnp5);
            let is_genuine = a.id == b.id;

            report.pitch_bins[pb].record_pair(is_genuine, s_stock, s_cop4, s_pnp5);
            report.yaw_bins[yb].record_pair(is_genuine, s_stock, s_cop4, s_pnp5);
            report.grid_bins[pb][yb].record_pair(is_genuine, s_stock, s_cop4, s_pnp5);
        }
    }
    report
}

fn emit_bin_row(axis: &str, label: &str, n_frames: usize, acc: &BinAccum) -> serde_json::Value {
    let (sg, cg, pg) = acc.gen_means();
    let dcg = cg - sg;
    let dpg = pg - sg;
    let (si, ci, pi) = acc.imp_means();
    let dci = ci - si;
    let dpi = pi - si;

    println!(
        "{axis},{label},{n_frames},{},{},{sg:.6},{cg:.6},{pg:.6},{dcg:+.6},{dpg:+.6},{si:.6},{ci:.6},{pi:.6},{dci:+.6},{dpi:+.6}",
        acc.gen_count, acc.imp_count
    );

    serde_json::json!({
        "axis": axis,
        "bin": label,
        "frames": n_frames,
        "gen_pairs": acc.gen_count,
        "imp_pairs": acc.imp_count,
        "stock5_gen_mean": sg,
        "coplanar4_gen_mean": cg,
        "pnp5_gen_mean": pg,
        "delta_coplanar4_gen": dcg,
        "delta_pnp5_gen": dpg,
        "stock5_imp_mean": si,
        "coplanar4_imp_mean": ci,
        "pnp5_imp_mean": pi,
        "delta_coplanar4_imp": dci,
        "delta_pnp5_imp": dpi,
    })
}

fn print_usage() {
    println!(
        "Usage: pitch_anchor_ablation --det YUNET.onnx --mesh MESH --embed AURAFACE.onnx --frames DIR [--max-per-id N]\n\
         \n\
         Options:\n\
           --det PATH           YuNet detector ONNX path (required)\n\
           --mesh PATH          FaceMesh (.onnx or .tflite) path (required)\n\
           --embed PATH         AuraFace embedder ONNX path (required)\n\
           --frames DIR         Corpus root (<dir>/<id>/[rgb|ir|nir/]*.ppm|*.pgm) (required)\n\
           --max-per-id N       Optional cap on frames processed per identity\n\
           -h, --help           Show this help text"
    );
}

struct CliArgs {
    det_path: String,
    mesh_path: String,
    embed_path: String,
    frames_dir: PathBuf,
    max_per_id: Option<usize>,
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut args = std::env::args().skip(1);
    let mut det_path: Option<String> = None;
    let mut mesh_path: Option<String> = None;
    let mut embed_path: Option<String> = None;
    let mut frames_dir: Option<PathBuf> = None;
    let mut max_per_id: Option<usize> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--det" => det_path = Some(args.next().ok_or("--det requires a path")?),
            "--mesh" => mesh_path = Some(args.next().ok_or("--mesh requires a path")?),
            "--embed" => embed_path = Some(args.next().ok_or("--embed requires a path")?),
            "--frames" => {
                frames_dir = Some(PathBuf::from(
                    args.next().ok_or("--frames requires a directory")?,
                ));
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
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    Ok(Some(CliArgs {
        det_path: det_path.ok_or("missing required --det PATH (try --help)")?,
        mesh_path: mesh_path.ok_or("missing required --mesh PATH (try --help)")?,
        embed_path: embed_path.ok_or("missing required --embed PATH (try --help)")?,
        frames_dir: frames_dir.ok_or("missing required --frames DIR (try --help)")?,
        max_per_id,
    }))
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
    let mut mesh = match FaceMesh::load_from_file(&cli.mesh_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: failed to load mesh {}: {e}", cli.mesh_path);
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

    let mut frames = Vec::new();

    for entry in &entries {
        let (rgb, w, h, _loaded_spectrum) = match load_pnm_as_rgb(&entry.path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("warn: {e}");
                continue;
            }
        };
        let view = RgbView {
            data: &rgb,
            width: w,
            height: h,
        };
        let Ok(dets) = det.detect(&view) else {
            continue;
        };
        let Some(top) = dets
            .into_iter()
            .filter(detection_is_finite)
            .max_by(|a, b| a.score.total_cmp(&b.score))
        else {
            continue;
        };
        let Ok(mesh_lm) = mesh.landmarks(&view, &top.bbox, MESH_MARGIN) else {
            continue;
        };
        let Some(pose) = solve_odlt_lost(&mesh_lm, w, h, None) else {
            continue;
        };

        let Ok(chip_stock5) = align_to_arcface(&view, &top.landmarks) else {
            continue;
        };
        let src4 = [
            top.landmarks[0],
            top.landmarks[1],
            top.landmarks[3],
            top.landmarks[4],
        ];
        let dst4 = [
            ARCFACE_REF_112[0],
            ARCFACE_REF_112[1],
            ARCFACE_REF_112[3],
            ARCFACE_REF_112[4],
        ];
        let Some(chip_coplanar4) = align_with_correspondences(&view, &src4, &dst4) else {
            continue;
        };
        let Some(dst_pnp) = pnp_reprojected_ref(&pose, w, h) else {
            continue;
        };
        let Some(chip_pnp5) = align_with_correspondences(&view, &top.landmarks, &dst_pnp) else {
            continue;
        };

        let Ok(e_stock5) = emb.embed(&chip_stock5) else {
            continue;
        };
        let Ok(e_coplanar4) = emb.embed(&chip_coplanar4) else {
            continue;
        };
        let Ok(e_pnp5) = emb.embed(&chip_pnp5) else {
            continue;
        };

        frames.push(EmbeddedVariants {
            id: entry.id.clone(),
            spectrum: entry.spectrum,
            yaw_deg: pose.yaw_deg,
            pitch_deg: pose.pitch_deg,
            stock5: e_stock5,
            coplanar4: e_coplanar4,
            pnp5: e_pnp5,
        });
    }

    if frames.is_empty() {
        eprintln!("error: no frames yielded valid detection + mesh + PnP + embeddings");
        return ExitCode::FAILURE;
    }

    let report = accumulate_pose_bins(&frames);

    println!(
        "axis,bin,n_frames,n_gen_pairs,n_imp_pairs,stock5_gen_mean,coplanar4_gen_mean,pnp5_gen_mean,delta_coplanar4_gen,delta_pnp5_gen,stock5_imp_mean,coplanar4_imp_mean,pnp5_imp_mean,delta_coplanar4_imp,delta_pnp5_imp"
    );

    let mut pitch_json = Vec::new();
    for bin in PoseBin::ALL {
        let idx = bin as usize;
        pitch_json.push(emit_bin_row(
            "pitch",
            bin.label(),
            report.pitch_frames[idx],
            &report.pitch_bins[idx],
        ));
    }

    let mut yaw_json = Vec::new();
    for bin in PoseBin::ALL {
        let idx = bin as usize;
        yaw_json.push(emit_bin_row(
            "yaw",
            bin.label(),
            report.yaw_frames[idx],
            &report.yaw_bins[idx],
        ));
    }

    let mut grid_json = Vec::new();
    for pbin in PoseBin::ALL {
        for ybin in PoseBin::ALL {
            let pidx = pbin as usize;
            let yidx = ybin as usize;
            let acc = &report.grid_bins[pidx][yidx];
            if report.grid_frames[pidx][yidx] == 0 && acc.gen_count == 0 && acc.imp_count == 0 {
                continue;
            }
            let label = format!("pitch_{}__yaw_{}", pbin.label(), ybin.label());
            grid_json.push(emit_bin_row(
                "pitch_x_yaw",
                &label,
                report.grid_frames[pidx][yidx],
                acc,
            ));
        }
    }

    let summary = serde_json::json!({
        "gate": "pitch_anchor_ablation",
        "total_frames": frames.len(),
        "pitch_bins": pitch_json,
        "yaw_bins": yaw_json,
        "yaw_pitch_grid": grid_json,
    });
    if let Ok(s) = serde_json::to_string_pretty(&summary) {
        println!("{s}");
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_vision::pnp::OfiqHeadPoseQuality;

    const DEFAULT_TZ_CM: f64 = 55.0;

    #[test]
    fn frontal_pnp_reprojected_ref_matches_stock_arcface() {
        let frontal = Pose3D {
            yaw_deg: 0.0,
            pitch_deg: 0.0,
            roll_deg: 0.0,
            translation_cm: [0.0, 0.0, DEFAULT_TZ_CM as f32],
            reproj_rms_px: 0.0,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 100,
                roll_q: 100,
            },
            arcface_pose_utility: 1.0,
        };
        let dst = pnp_reprojected_ref(&frontal, 640, 480).expect("frontal ref");
        for (a, b) in dst.iter().zip(ARCFACE_REF_112.iter()) {
            assert!((a.0 - b.0).abs() < 1e-4);
            assert!((a.1 - b.1).abs() < 1e-4);
        }
    }

    #[test]
    fn positive_pitch_shifts_nose_tip_downward_in_reprojected_ref() {
        let pitched_down = Pose3D {
            yaw_deg: 0.0,
            pitch_deg: 25.0,
            roll_deg: 0.0,
            translation_cm: [0.0, 0.0, DEFAULT_TZ_CM as f32],
            reproj_rms_px: 0.0,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 82,
                roll_q: 100,
            },
            arcface_pose_utility: 0.5,
        };
        let dst = pnp_reprojected_ref(&pitched_down, 640, 480).expect("pitched ref");
        assert!(
            dst[2].1 > ARCFACE_REF_112[2].1 + 1.0,
            "expected nose y > stock {}, got {}",
            ARCFACE_REF_112[2].1,
            dst[2].1
        );
    }

    #[test]
    fn pose_bin_boundaries_and_yaw_pitch_accumulation() {
        assert_eq!(PoseBin::from_deg(-9.9), PoseBin::Lt10);
        assert_eq!(PoseBin::from_deg(10.0), PoseBin::From10To20);
        assert_eq!(PoseBin::from_deg(-25.0), PoseBin::From20To30);
        assert_eq!(PoseBin::from_deg(30.0), PoseBin::Gt30);

        let mut e0 = [0.0f32; 512];
        e0[0] = 1.0;
        let mut e1 = [0.0f32; 512];
        e1[0] = 0.8;
        e1[1] = 0.6;
        let frames = vec![
            EmbeddedVariants {
                id: "alice".into(),
                spectrum: Spectrum::Rgb,
                yaw_deg: 2.0,
                pitch_deg: 3.0,
                stock5: e0,
                coplanar4: e0,
                pnp5: e0,
            },
            EmbeddedVariants {
                id: "alice".into(),
                spectrum: Spectrum::Rgb,
                yaw_deg: 24.0,
                pitch_deg: 4.0,
                stock5: e1,
                coplanar4: e0,
                pnp5: e0,
            },
        ];
        let report = accumulate_pose_bins(&frames);
        // Same pitch bin (<10 deg), distinct yaw bin (20..30 deg).
        assert_eq!(report.pitch_bins[PoseBin::Lt10 as usize].gen_count, 1);
        assert_eq!(report.yaw_bins[PoseBin::Lt10 as usize].gen_count, 0);
        assert_eq!(report.yaw_bins[PoseBin::From20To30 as usize].gen_count, 1);
        assert_eq!(
            report.grid_bins[PoseBin::Lt10 as usize][PoseBin::From20To30 as usize].gen_count,
            1
        );
        let (sg, cg, pg) = report.yaw_bins[PoseBin::From20To30 as usize].gen_means();
        assert!((sg - 0.8).abs() < 1e-6);
        assert!((cg - 1.0).abs() < 1e-6);
        assert!((pg - 1.0).abs() < 1e-6);
    }

    #[test]
    fn pgm_in_rgb_dir_preserves_rgb_spectrum_and_rescales_sub255_maxval() {
        let dir = std::env::temp_dir().join(format!("irlume_pitch_pnm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rgb_dir = dir.join("alice").join("rgb");
        let nir_dir = dir.join("alice").join("nir");
        std::fs::create_dir_all(&rgb_dir).expect("mkdir rgb");
        std::fs::create_dir_all(&nir_dir).expect("mkdir nir");

        let rgb_pgm = rgb_dir.join("frame.pgm");
        let nir_pgm = nir_dir.join("frame.pgm");
        let bad_pgm = nir_dir.join("bad.pgm");
        std::fs::write(&rgb_pgm, b"P5\n2 1 31\n\x00\x1f").expect("write rgb pgm");
        std::fs::write(&nir_pgm, b"P5\n2 1 255\n\x00\xff").expect("write nir pgm");
        std::fs::write(&bad_pgm, b"P5\n1 1 31\n\x20").expect("write bad pgm");

        let (rgb_px, w, h, rgb_spec) = load_pnm_as_rgb(&rgb_pgm).expect("load rgb pgm");
        let (nir_px, _, _, nir_spec) = load_pnm_as_rgb(&nir_pgm).expect("load nir pgm");
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgb_spec, Spectrum::Rgb);
        assert_eq!(nir_spec, Spectrum::Nir);
        assert_eq!(rgb_px, vec![0, 0, 0, 255, 255, 255]);
        assert_eq!(rgb_px, nir_px);
        assert!(load_pnm_as_rgb(&bad_pgm).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

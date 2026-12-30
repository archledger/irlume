// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline empirical ablation harness for Phase 2A (Gates 2.1 through 2.5).
//!
//! Evaluates the camera-free mathematical modules in `irlume-vision` and
//! `irlume-camera::flat_cross` against deterministic optical/projective
//! simulators, real single-modality NIR datasets (`oulu_casia_nir/NI`,
//! `cbsr_nir`), real RGB PAD datasets (`oulu_npu`, `casia_fasd`), and the
//! committed `docs/pad-results/2026-08-04-*.jsonl` baselines.
//!
//! Note on dataset pairing honesty:
//! - `oulu_casia_nir/NI` is used strictly as single-modality 850 nm data
//!   (including consecutive `t` vs `t+1` frame repeatability); unsynchronized
//!   `NI` and `VL` sequences are never paired as simultaneous stereo.
//! - `celeba_spoof_hf` is stored as `.parquet` shards on disk; because neither
//!   the workspace Cargo dependencies nor the host Python environment include a
//!   Parquet reader, this harness reports its shard count and skips decoding it
//!   rather than pulling new dependencies.
//!
//! Usage:
//!   cargo run --release -p irlume-auth --example phase2_ablation -- \
//!     --gate all --datasets /path/to/datasets \
//!     --models /usr/share/irlume/models --json /tmp/phase2a-ablation.json

use irlume_camera::flat_cross::{
    evaluate_oriented_flat_cross_saturation, RawIrFrameSnapshot, RawIrPixelFormat,
};
use irlume_camera::sensor_mount::SensorRotation;
use irlume_vision::align::{estimate_similarity, Affine2, RgbView};
use irlume_vision::photometry::{
    evaluate_mesh_photometry, IrSamplingSource, MeshPhotometryConfig, MeshPhotometryMetrics,
    MIN_MIDFACE_TOTAL_VERTICES, PHOTOMETRY_SKIN_MESH, PHOTOMETRY_SKIN_VERTEX_COUNT,
};
use irlume_vision::pnp::{solve_odlt_lost, CameraIntrinsics, OfiqHeadPoseQuality, Pose3D};
use irlume_vision::radiometry::{
    align_burst_frame_same_phase, demodulate_strobe_burst, BurstCaptureStats, BurstFrameInput,
    BurstIllumination, CodeRange, ExposureNormSource, InverseCrfLut, InverseCrfModel,
    LinearLockInResult, LockInKernel, PhotometryAbstainReason, StrobeDemodContext,
    DEFAULT_MAX_BRACKET_SPAN_US,
};
use irlume_vision::stereo::{
    compute_bulk_disparity_px, evaluate_bulk_scale, evaluate_plane_plus_parallax,
    extract_dual_mesh_matches, extract_ngf_epipolar_matches, fit_bulk_scale_model,
    fit_coplanar_extrinsics_tz0, fit_fundamental_sampson_lm, fit_homography_irls,
    oriented_epipole_unit_dir, pooled_enrollment_torr_gric, BulkScaleCalibration,
    BulkScaleObservation, CalibrationTier, EpipoleDirection, NgfMatchConfig, StereoAbstainReason,
    StereoMatch, RIGID_STEREO_VERTEX_COUNT, RIGID_STEREO_VERTICES,
};
use irlume_vision::{detection_is_finite, Detector, FaceMesh};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

const DEFAULT_SEED: u64 = 0x92A0_2026_1227_0001;
const MESH_MARGIN: f32 = 0.25;
const OULU_NI_SUBJECTS_PER_LIGHT: usize = 20;
const OULU_NI_EXPRS_PER_SUBJECT: usize = 3;
const OULU_NI_CONSEC_PAIRS_PER_LIGHT: usize = 20;
const CBSR_SAMPLE_LIMIT: usize = 120;
const OULU_NPU_PER_CLASS: usize = 40;
const CASIA_FASD_PER_CLASS: usize = 30;
const MESH_MIN_LM: usize = 468;

// ---------------------------------------------------------------------------
// Deterministic RNG & statistics helpers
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
        let bits = (self.next_u64() >> 11).max(1);
        (bits as f64) / ((1u64 << 53) as f64)
    }

    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_unit_open();
        let u2 = self.next_unit_open();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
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

fn quantize_u8(val: f64) -> u8 {
    (val.clamp(0.0, 1.0) * 255.0).round() as u8
}

fn encode_crf_u8(linear: f64, model: InverseCrfModel, range: CodeRange) -> u8 {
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
        .clamp(0.0, 255.0) as u8
}

fn vec3_dot(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn vec3_norm(a: [f64; 3]) -> f64 {
    (a[0] * a[0] + a[1] * a[1] + a[2] * a[2]).sqrt()
}

fn vec3_normalize(a: [f64; 3]) -> [f64; 3] {
    let n = vec3_norm(a).max(1e-18);
    [a[0] / n, a[1] / n, a[2] / n]
}

fn mat3_mul_vec3(m: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
    [
        m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
        m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
        m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
    ]
}

fn rodrigues(omega: [f64; 3]) -> [[f64; 3]; 3] {
    let theta = vec3_norm(omega);
    if theta < 1e-12 {
        return [
            [1.0, -omega[2], omega[1]],
            [omega[2], 1.0, -omega[0]],
            [-omega[1], omega[0], 1.0],
        ];
    }
    let k = [omega[0] / theta, omega[1] / theta, omega[2] / theta];
    let (s, c) = theta.sin_cos();
    let t = 1.0 - c;
    [
        [
            c + k[0] * k[0] * t,
            k[0] * k[1] * t - k[2] * s,
            k[0] * k[2] * t + k[1] * s,
        ],
        [
            k[1] * k[0] * t + k[2] * s,
            c + k[1] * k[1] * t,
            k[1] * k[2] * t - k[0] * s,
        ],
        [
            k[2] * k[0] * t - k[1] * s,
            k[2] * k[1] * t + k[0] * s,
            c + k[2] * k[2] * t,
        ],
    ]
}

fn rot_zyx(yaw_deg: f64, pitch_deg: f64, roll_deg: f64) -> [[f64; 3]; 3] {
    let (sy, cy) = yaw_deg.to_radians().sin_cos();
    let (sp, cp) = pitch_deg.to_radians().sin_cos();
    let (sr, cr) = roll_deg.to_radians().sin_cos();
    [
        [cy * cr, sp * sy * cr - cp * sr, cp * sy * cr + sp * sr],
        [cy * sr, sp * sy * sr + cp * cr, cp * sy * sr - sp * cr],
        [-sy, sp * cy, cp * cy],
    ]
}

fn project_pt(k: CameraIntrinsics, xc: [f64; 3]) -> Option<[f64; 2]> {
    if xc[2] <= 1e-6 || !xc.iter().all(|v| v.is_finite()) {
        return None;
    }
    Some([k.fx * (xc[0] / xc[2]) + k.cx, k.fy * (xc[1] / xc[2]) + k.cy])
}

fn intrinsics_from_hfov(width: u32, height: u32, hfov_deg: f64) -> CameraIntrinsics {
    let f = (f64::from(width) * 0.5) / (0.5 * hfov_deg.to_radians()).tan();
    CameraIntrinsics {
        fx: f,
        fy: f,
        cx: f64::from(width) * 0.5,
        cy: f64::from(height) * 0.5,
    }
}

fn make_pose(yaw_deg: f32, pitch_deg: f32, roll_deg: f32, t_cm: [f32; 3]) -> Pose3D {
    Pose3D {
        yaw_deg,
        pitch_deg,
        roll_deg,
        translation_cm: t_cm,
        reproj_rms_px: 0.5,
        ofiq_pose_q: OfiqHeadPoseQuality {
            yaw_q: 95,
            pitch_q: 95,
            roll_q: 95,
        },
        arcface_pose_utility: 0.95,
    }
}

fn json_opt_f64(v: Option<f64>) -> Value {
    match v {
        Some(x) if x.is_finite() => json!(x),
        _ => Value::Null,
    }
}

// ---------------------------------------------------------------------------
// Image loading (pure-Rust BMP + ImageMagick P6 pipe for JPEG/PNG)
// ---------------------------------------------------------------------------

struct LoadedImage {
    rgb: Vec<u8>,
    grey: Vec<u8>,
    width: u32,
    height: u32,
    max_byte: u8,
}

fn read_le_u16(buf: &[u8], off: usize) -> Result<u16, String> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| "truncated u16".to_string())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(buf: &[u8], off: usize) -> Result<u32, String> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| "truncated u32".to_string())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_i32(buf: &[u8], off: usize) -> Result<i32, String> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| "truncated i32".to_string())?;
    Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decode uncompressed 8-bit paletted or 24-bit BGR Windows BMP files.
fn decode_bmp(bytes: &[u8]) -> Result<LoadedImage, String> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err("invalid BMP signature or header".to_string());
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
        return Err("unsupported BMP planes/compression/dimensions".to_string());
    }
    let top_down = raw_h < 0;
    let w = usize::try_from(raw_w).map_err(|_| "BMP width overflow".to_string())?;
    let h = usize::try_from(raw_h.unsigned_abs()).map_err(|_| "BMP height overflow".to_string())?;
    let npix = w
        .checked_mul(h)
        .ok_or_else(|| "BMP pixel count overflow".to_string())?;
    let rgb_len = npix.checked_mul(3).ok_or("BMP RGB overflow")?;

    let (row_stride, pal_info) = match bpp {
        8 => {
            let pal_start = 14usize
                .checked_add(dib_size)
                .ok_or("BMP palette offset overflow")?;
            let pal_entries_raw = read_le_u32(bytes, 46)? as usize;
            let pal_entries = if pal_entries_raw == 0 {
                256
            } else {
                pal_entries_raw.min(256)
            };
            let pal_end = pal_start
                .checked_add(pal_entries * 4)
                .ok_or("BMP palette overflow")?;
            if pal_end > bytes.len() || pal_end > data_off {
                return Err("BMP palette truncated or overlaps pixel offset".to_string());
            }
            let row_stride = w.checked_add(3).ok_or("BMP 8-bit row stride overflow")? & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP pixel data overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 8-bit pixel data truncated".to_string());
            }
            (row_stride, Some((pal_start, pal_entries)))
        }
        24 => {
            let row_bytes = w.checked_mul(3).ok_or("BMP 24-bit row width overflow")?;
            let row_stride = row_bytes
                .checked_add(3)
                .ok_or("BMP 24-bit row stride overflow")?
                & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP pixel data overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 24-bit pixel data truncated".to_string());
            }
            (row_stride, None)
        }
        other => return Err(format!("unsupported BMP bit depth {other}")),
    };

    let mut grey = vec![0u8; npix];
    let mut rgb = vec![0u8; rgb_len];
    let mut max_byte = 0u8;

    match (bpp, pal_info) {
        (8, Some((pal_start, pal_entries))) => {
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src_row = &bytes[data_off + row * row_stride..data_off + row * row_stride + w];
                for (x, &idx_u8) in src_row.iter().enumerate().take(w) {
                    let idx = usize::from(idx_u8);
                    if idx >= pal_entries {
                        return Err(format!(
                            "BMP palette index {idx} out of range {pal_entries}"
                        ));
                    }
                    let po = pal_start + idx * 4;
                    let b = bytes[po];
                    let g = bytes[po + 1];
                    let r = bytes[po + 2];
                    let lum = ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29 + 128)
                        >> 8) as u8;
                    let pi = dst_y * w + x;
                    grey[pi] = lum;
                    rgb[pi * 3] = r;
                    rgb[pi * 3 + 1] = g;
                    rgb[pi * 3 + 2] = b;
                    max_byte = max_byte.max(lum);
                }
            }
        }
        (24, None) => {
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src_row =
                    &bytes[data_off + row * row_stride..data_off + row * row_stride + w * 3];
                for x in 0..w {
                    let b = src_row[x * 3];
                    let g = src_row[x * 3 + 1];
                    let r = src_row[x * 3 + 2];
                    let lum = ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29 + 128)
                        >> 8) as u8;
                    let pi = dst_y * w + x;
                    grey[pi] = lum;
                    rgb[pi * 3] = r;
                    rgb[pi * 3 + 1] = g;
                    rgb[pi * 3 + 2] = b;
                    max_byte = max_byte.max(r.max(g).max(b));
                }
            }
        }
        _ => unreachable!("validated bit depth above"),
    }

    Ok(LoadedImage {
        rgb,
        grey,
        width: u32::try_from(w).map_err(|_| "BMP width u32 overflow".to_string())?,
        height: u32::try_from(h).map_err(|_| "BMP height u32 overflow".to_string())?,
        max_byte,
    })
}

fn parse_p6_header(data: &[u8]) -> Result<(u32, u32, usize), String> {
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
    Ok((w, h, pos))
}

fn load_image(path: &Path) -> Result<LoadedImage, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "bmp" {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        return decode_bmp(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    let out = Command::new("magick")
        .arg(path)
        .args(["-depth", "8", "-colorspace", "sRGB", "ppm:-"])
        .output()
        .map_err(|e| format!("failed to run magick on {}: {e}", path.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "magick failed on {}: {}",
            path.display(),
            stderr.trim()
        ));
    }
    let (w, h, off) =
        parse_p6_header(&out.stdout).map_err(|e| format!("{}: {e}", path.display()))?;
    let npix = usize::try_from(w)
        .ok()
        .and_then(|wu| usize::try_from(h).ok().and_then(|hu| wu.checked_mul(hu)))
        .ok_or_else(|| format!("{}: image dimensions overflow", path.display()))?;
    let need = npix
        .checked_mul(3)
        .ok_or_else(|| format!("{}: RGB size overflow", path.display()))?;
    if out.stdout.len().saturating_sub(off) < need {
        return Err(format!("{}: truncated P6 payload", path.display()));
    }
    let rgb = out.stdout[off..off + need].to_vec();
    let mut grey = Vec::with_capacity(npix);
    let mut max_byte = 0u8;
    for px in rgb.chunks_exact(3) {
        let lum = ((u32::from(px[0]) * 77 + u32::from(px[1]) * 150 + u32::from(px[2]) * 29 + 128)
            >> 8) as u8;
        grey.push(lum);
        max_byte = max_byte.max(px[0].max(px[1]).max(px[2]));
    }
    Ok(LoadedImage {
        rgb,
        grey,
        width: w,
        height: h,
        max_byte,
    })
}

fn has_image_ext(path: &Path, allowed: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| {
            let low = s.to_ascii_lowercase();
            allowed.contains(&low.as_str())
        })
        .unwrap_or(false)
}

fn list_sorted_dirs(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let p = entry.path();
        if p.is_dir() {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

fn list_sorted_images(dir: &Path, allowed_exts: &[&str]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let p = entry.path();
        if p.is_file() && has_image_ext(&p, allowed_exts) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

struct OuluNiSample {
    lighting: &'static str,
    path: PathBuf,
    next_path: Option<PathBuf>,
}

fn sample_oulu_ni(datasets_root: &Path) -> Result<(Vec<OuluNiSample>, Vec<OuluNiSample>), String> {
    let ni_root = datasets_root.join("oulu_casia_nir").join("NI");
    let mut main_samples = Vec::new();
    let mut consec_samples = Vec::new();
    for lighting in ["Strong", "Weak", "Dark"] {
        let ldir = ni_root.join(lighting);
        let subjects = list_sorted_dirs(&ldir)?;
        let subj_idxs = evenly_spaced_indices(subjects.len(), OULU_NI_SUBJECTS_PER_LIGHT);
        let mut consec_for_light = 0usize;
        for si in subj_idxs {
            let subj_dir = &subjects[si];
            let expr_dirs = list_sorted_dirs(subj_dir)?;
            let expr_idxs = evenly_spaced_indices(expr_dirs.len(), OULU_NI_EXPRS_PER_SUBJECT);
            for (ei_pos, ei) in expr_idxs.into_iter().enumerate() {
                let expr_dir = &expr_dirs[ei];
                let frames = list_sorted_images(expr_dir, &["jpeg", "jpg"])?;
                if frames.is_empty() {
                    continue;
                }
                let mid = frames.len() / 2;
                let next_path = if mid + 1 < frames.len() {
                    Some(frames[mid + 1].clone())
                } else {
                    None
                };
                main_samples.push(OuluNiSample {
                    lighting,
                    path: frames[mid].clone(),
                    next_path: next_path.clone(),
                });
                if ei_pos == 0 && consec_for_light < OULU_NI_CONSEC_PAIRS_PER_LIGHT {
                    if let Some(np) = next_path {
                        consec_samples.push(OuluNiSample {
                            lighting,
                            path: frames[mid].clone(),
                            next_path: Some(np),
                        });
                        consec_for_light += 1;
                    }
                }
            }
        }
    }
    Ok((main_samples, consec_samples))
}

struct CbsrSample {
    has_glasses: bool,
    path: PathBuf,
}

fn sample_cbsr_nir(datasets_root: &Path) -> Result<Vec<CbsrSample>, String> {
    let dir = datasets_root
        .join("cbsr_nir")
        .join("NIR_face_dataset")
        .join("NIR_face_dataset");
    let files = list_sorted_images(&dir, &["bmp"])?;
    let mut by_subj: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for p in files {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let subj = name.split('-').next().unwrap_or(&name).to_string();
        by_subj.entry(subj).or_default().push(p);
    }
    let subj_keys: Vec<String> = by_subj.keys().cloned().collect();
    let idxs = evenly_spaced_indices(subj_keys.len(), CBSR_SAMPLE_LIMIT);
    let mut out = Vec::with_capacity(idxs.len());
    for (pos, si) in idxs.into_iter().enumerate() {
        let subj = &subj_keys[si];
        let Some(list) = by_subj.get(subj) else {
            continue;
        };
        if list.is_empty() {
            continue;
        }
        // Alternate preferring glasses or plain frames deterministically.
        let glasses_path = list.iter().find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().contains("-g."))
                .unwrap_or(false)
        });
        let plain_path = list.iter().find(|p| {
            p.file_name()
                .map(|n| !n.to_string_lossy().contains("-g."))
                .unwrap_or(false)
        });
        let chosen = if pos % 3 == 0 {
            glasses_path.or(plain_path).unwrap_or(&list[0])
        } else {
            plain_path.or(glasses_path).unwrap_or(&list[0])
        };
        let has_glasses = chosen
            .file_name()
            .map(|n| n.to_string_lossy().contains("-g."))
            .unwrap_or(false);
        out.push(CbsrSample {
            has_glasses,
            path: chosen.clone(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Real model cache & inference helper
// ---------------------------------------------------------------------------

struct Models {
    det: Detector,
    mesh: FaceMesh,
}

impl Models {
    fn load(models_dir: &Path) -> Result<Self, String> {
        let det_path = models_dir.join("face_detection_yunet_2023mar.onnx");
        let mesh_path = models_dir.join("face_landmarks_detector.tflite");
        let det_str = det_path
            .to_str()
            .ok_or_else(|| "non-UTF8 detector path".to_string())?;
        let mesh_str = mesh_path
            .to_str()
            .ok_or_else(|| "non-UTF8 mesh path".to_string())?;
        let det = Detector::load_from_file(det_str)
            .map_err(|e| format!("failed to load YuNet {det_str}: {e}"))?;
        let mesh = FaceMesh::load_from_file(mesh_str)
            .map_err(|e| format!("failed to load FaceMesh {mesh_str}: {e}"))?;
        Ok(Self { det, mesh })
    }
}

struct RealNirFrameObs {
    lighting_or_group: String,
    path_name: String,
    max_byte: u8,
    face_max_byte: u8,
    det_ok: bool,
    mesh_ok: bool,
    pose_ok: bool,
    pose_reproj_rms_px: Option<f64>,
    phot_valid_verts: usize,
    phot_zones_ok: bool,
    phot_abstain: Option<String>,
    flat_cross_washout: Option<bool>,
    flat_cross_backlight: Option<bool>,
    flat_cross_bright_frac: Option<f64>,
    flat_cross_dark_frac: Option<f64>,
    mesh_landmarks: Option<Vec<(f32, f32)>>,
    pose: Option<Pose3D>,
    iod_px: Option<f64>,
}

fn eval_single_nir_frame(
    models: &mut Models,
    img: &LoadedImage,
    group: &str,
    path_name: &str,
) -> RealNirFrameObs {
    let view = RgbView {
        data: &img.rgb,
        width: img.width,
        height: img.height,
    };
    let top_det = models.det.detect(&view).ok().and_then(|dets| {
        dets.into_iter()
            .filter(detection_is_finite)
            .max_by(|a, b| a.score.total_cmp(&b.score))
    });
    let Some(det) = top_det else {
        return RealNirFrameObs {
            lighting_or_group: group.to_string(),
            path_name: path_name.to_string(),
            max_byte: img.max_byte,
            face_max_byte: 0,
            det_ok: false,
            mesh_ok: false,
            pose_ok: false,
            pose_reproj_rms_px: None,
            phot_valid_verts: 0,
            phot_zones_ok: false,
            phot_abstain: None,
            flat_cross_washout: None,
            flat_cross_backlight: None,
            flat_cross_bright_frac: None,
            flat_cross_dark_frac: None,
            mesh_landmarks: None,
            pose: None,
            iod_px: None,
        };
    };

    let x0 = det.bbox[0].floor().clamp(0.0, img.width as f32) as usize;
    let y0 = det.bbox[1].floor().clamp(0.0, img.height as f32) as usize;
    let x1 = det.bbox[2].ceil().clamp(0.0, img.width as f32) as usize;
    let y1 = det.bbox[3].ceil().clamp(0.0, img.height as f32) as usize;
    let mut face_max_byte = 0u8;
    for y in y0..y1 {
        let row = y * img.width as usize;
        for x in x0..x1 {
            face_max_byte = face_max_byte.max(img.grey[row + x]);
        }
    }

    let snap = RawIrFrameSnapshot {
        payload: img.grey.clone(),
        pixel: RawIrPixelFormat::Grey8,
        width: img.width,
        height: img.height,
        stride_bytes: img.width as usize,
    };
    let lm5 = det.landmarks.map(|(x, y)| [x, y]);
    let fc = evaluate_oriented_flat_cross_saturation(&snap, &det.bbox, &lm5, SensorRotation::Deg0);

    let mesh_lm = models.mesh.landmarks(&view, &det.bbox, MESH_MARGIN).ok();
    let pose = mesh_lm
        .as_deref()
        .and_then(|lm| solve_odlt_lost(lm, img.width, img.height, None));
    let iod_px = mesh_lm.as_deref().and_then(|lm| {
        if lm.len() < MESH_MIN_LM {
            return None;
        }
        let lx = 0.5 * (f64::from(lm[33].0) + f64::from(lm[133].0));
        let ly = 0.5 * (f64::from(lm[33].1) + f64::from(lm[133].1));
        let rx = 0.5 * (f64::from(lm[362].0) + f64::from(lm[263].0));
        let ry = 0.5 * (f64::from(lm[362].1) + f64::from(lm[263].1));
        let d = (rx - lx).hypot(ry - ly);
        (d.is_finite() && d > 1.0).then_some(d)
    });

    // Single-frame raw-IR coverage diagnostic only (not real strobe lock-in).
    let mut phot_valid_verts = 0usize;
    let mut phot_zones_ok = false;
    let mut phot_abstain = None;
    if let (Some(lm), Some(p)) = (mesh_lm.as_deref(), pose.as_ref()) {
        let lut = InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            0.0,
        );
        let lin: Vec<f32> = img.grey.iter().map(|&v| lut.lookup(v)).collect();
        let valid: Vec<u8> = img.grey.iter().map(|&v| u8::from(v < 253)).collect();
        let npix = lin.len();
        let rad = LinearLockInResult {
            width: img.width,
            height: img.height,
            lit_ref_linear: lin.clone(),
            active_delta_l: lin,
            ambient_l: vec![0.0; npix],
            valid_mask: valid,
            anchor_idx: Some(0),
            quality: irlume_vision::radiometry::RadiometricQuality {
                kernel: Some(LockInKernel::SinglePair),
                exposure_norm_source: ExposureNormSource::Uncompensated,
                n_lit: 1,
                n_dark: 0,
                valid_face_frac: 1.0,
                skin_saturated_frac: 0.0,
                grey16_zero_shift_clamp: false,
                active_median: 0.2,
                ambient_median: 0.0,
                active_to_ambient_eta: 1.0,
                noise_sigma_delta_l: 0.005,
                noise_sigma_frame: 0.005,
                emva_snr_est: 40.0,
                strobe_cov_slope: 1.0,
                negative_active_frac: 0.0,
                emissive_display_anomaly: false,
                abstain_reason: None,
            },
        };
        let cfg = MeshPhotometryConfig::default();
        let pm = evaluate_mesh_photometry(&rad, p, IrSamplingSource::IrNativeMesh(lm), &cfg);
        phot_valid_verts = pm.valid_vertices;
        let min_z = cfg.min_zone_vertices;
        let min_total = if pm.forehead_occluded_dropped {
            MIN_MIDFACE_TOTAL_VERTICES.min(cfg.min_total_vertices)
        } else {
            cfg.min_total_vertices
        };
        phot_zones_ok = pm.forehead_count >= min_z
            && pm.nose_bridge_count >= min_z
            && (pm.nasal_left_count >= min_z || pm.nasal_right_count >= min_z)
            && (pm.cheek_left_count >= min_z || pm.cheek_right_count >= min_z)
            && pm.valid_vertices >= min_total;
        phot_abstain = pm.abstain_reason.map(|r| format!("{r:?}"));
    }

    RealNirFrameObs {
        lighting_or_group: group.to_string(),
        path_name: path_name.to_string(),
        max_byte: img.max_byte,
        face_max_byte,
        det_ok: true,
        mesh_ok: mesh_lm.is_some(),
        pose_ok: pose.is_some(),
        pose_reproj_rms_px: pose.map(|p| f64::from(p.reproj_rms_px)),
        phot_valid_verts,
        phot_zones_ok,
        phot_abstain,
        flat_cross_washout: fc.map(|x| x.tight_washout_flagged),
        flat_cross_backlight: fc.map(|x| x.extended_backlight_flagged),
        flat_cross_bright_frac: fc.map(|x| f64::from(x.tight_bright_frac)),
        flat_cross_dark_frac: fc.map(|x| f64::from(x.tight_dark_frac)),
        mesh_landmarks: mesh_lm,
        pose,
        iod_px,
    }
}

struct NirDatasetCache {
    oulu_obs: Vec<RealNirFrameObs>,
    cbsr_obs: Vec<RealNirFrameObs>,
    oulu_consec_pairs: Vec<(OuluNiSample, RealNirFrameObs, RealNirFrameObs)>,
    oulu_grey_equal_rgb: usize,
    oulu_checked_rgb: usize,
}

fn load_and_eval_nir_datasets(
    datasets_root: &Path,
    models: &mut Models,
    include_consec: bool,
) -> Result<NirDatasetCache, String> {
    let (oulu_main, oulu_consec) = sample_oulu_ni(datasets_root)?;
    let cbsr = sample_cbsr_nir(datasets_root)?;

    let mut oulu_obs = Vec::with_capacity(oulu_main.len());
    let mut oulu_grey_equal_rgb = 0usize;
    let mut oulu_checked_rgb = 0usize;
    for s in &oulu_main {
        let img = load_image(&s.path)?;
        oulu_checked_rgb += 1;
        if img
            .rgb
            .chunks_exact(3)
            .all(|p| p[0] == p[1] && p[1] == p[2])
        {
            oulu_grey_equal_rgb += 1;
        }
        let pname = s.path.to_string_lossy().into_owned();
        oulu_obs.push(eval_single_nir_frame(models, &img, s.lighting, &pname));
    }

    let mut cbsr_obs = Vec::with_capacity(cbsr.len());
    for s in &cbsr {
        let img = load_image(&s.path)?;
        let grp = if s.has_glasses { "glasses" } else { "plain" };
        let pname = s.path.to_string_lossy().into_owned();
        cbsr_obs.push(eval_single_nir_frame(models, &img, grp, &pname));
    }

    let mut oulu_consec_pairs = Vec::new();
    if include_consec {
        for s in oulu_consec {
            let Some(ref np) = s.next_path else {
                continue;
            };
            let img0 = load_image(&s.path)?;
            let img1 = load_image(np)?;
            let o0 = eval_single_nir_frame(models, &img0, s.lighting, &s.path.to_string_lossy());
            let o1 = eval_single_nir_frame(models, &img1, s.lighting, &np.to_string_lossy());
            oulu_consec_pairs.push((s, o0, o1));
        }
    }

    Ok(NirDatasetCache {
        oulu_obs,
        cbsr_obs,
        oulu_consec_pairs,
        oulu_grey_equal_rgb,
        oulu_checked_rgb,
    })
}

// ---------------------------------------------------------------------------
// Gate 2.1: Radiometry & Lock-In
// ---------------------------------------------------------------------------

fn run_gate_radiometry(seed: u64) -> Value {
    let mut rng = SplitMix64::new(seed ^ 0x2100);
    let (w, h) = (96u32, 96u32);
    let wu = w as usize;
    let hu = h as usize;
    let bbox = [16.0_f32, 12.0, 80.0, 84.0];
    let in_face = |x: usize, y: usize| (16..80).contains(&x) && (12..84).contains(&y);

    let act_map = |x: usize, y: usize| -> f64 {
        if !in_face(x, y) {
            return 0.0;
        }
        let dx = (x as f64 - 48.0) / 32.0;
        let dy = (y as f64 - 48.0) / 36.0;
        let dome = (1.0 - 0.35 * (dx * dx + dy * dy)).clamp(0.4, 1.0);
        let tex = 0.04 * (x as f64 * 0.25).sin() * (y as f64 * 0.22).cos();
        (0.28 * dome + tex).clamp(0.05, 0.45)
    };

    let make_frame = |f: &mut dyn FnMut(usize, usize) -> u8| -> Vec<u8> {
        let mut buf = vec![0u8; wu * hu];
        for y in 0..hu {
            for x in 0..wu {
                buf[y * wu + x] = f(x, y);
            }
        }
        buf
    };

    fn mk_input<'a>(
        pixels: &'a [u8],
        illumination: BurstIllumination,
        ts: u64,
        capture_stats: Option<BurstCaptureStats>,
        is_gate_frame: bool,
    ) -> BurstFrameInput<'a> {
        BurstFrameInput {
            pixels,
            illumination,
            capture_stats,
            timestamp_us: ts,
            stream_epoch: 1,
            discontinuity: false,
            timestamp_source_id: 1,
            plateau_mask: None,
            is_gate_frame,
            centroids: None,
        }
    }

    // 1. DoRF gamma {1.0, 1.8, 2.2}, sRGB, studio [16, 235] under 1x vs 4x ambient.
    let crf_cases = [
        (
            "linear_1.0",
            InverseCrfModel::Linear,
            CodeRange::Full0To255,
            Some(255u8),
        ),
        (
            "gamma_1.8",
            InverseCrfModel::PowerGamma { gamma: 1.8 },
            CodeRange::Full0To255,
            Some(255u8),
        ),
        (
            "gamma_2.2",
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            Some(255u8),
        ),
        (
            "srgb_piecewise",
            InverseCrfModel::SrgbPiecewise,
            CodeRange::Full0To255,
            Some(255u8),
        ),
        (
            "gamma_2.2_studio_16_235",
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Limited16To235,
            Some(235u8),
        ),
    ];
    let mut crf_results = Vec::new();
    let mut crf_pass = true;
    for (name, model, range, wl) in crf_cases {
        let lut = InverseCrfLut::new(model, range, 0.0);
        let ctx = StrobeDemodContext {
            width: w,
            height: h,
            face_bbox: bbox,
            lut,
            white_level: wl,
            grey16_shift: None,
            flat_cross_tight_washout: false,
            metadata_inverted: false,
            max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
        };
        let mut active_meds = [0.0_f64; 2];
        let mut raw_u8_diffs = [0.0_f64; 2];
        for (idx, amb) in [0.06_f64, 0.24_f64].into_iter().enumerate() {
            let l0 = make_frame(&mut |x, y| encode_crf_u8(amb + act_map(x, y), model, range));
            let d1 = make_frame(&mut |_x, _y| encode_crf_u8(amb, model, range));
            let l2 = l0.clone();
            let frames = [
                mk_input(&l0, BurstIllumination::Lit, 10_000, None, true),
                mk_input(&d1, BurstIllumination::Dark, 43_000, None, false),
                mk_input(&l2, BurstIllumination::Lit, 76_000, None, false),
            ];
            let res = demodulate_strobe_burst(&frames, &ctx);
            active_meds[idx] = f64::from(res.quality.active_median);
            let mut raw_diffs = Vec::new();
            for y in 12..84 {
                for x in 16..80 {
                    raw_diffs.push(f64::from(l0[y * wu + x].saturating_sub(d1[y * wu + x])));
                }
            }
            raw_u8_diffs[idx] = median_f64(&raw_diffs).unwrap_or(0.0);
        }
        let lin_err = if active_meds[0] > 1e-6 {
            ((active_meds[1] - active_meds[0]) / active_meds[0]).abs()
        } else {
            1.0
        };
        let raw_err = if raw_u8_diffs[0] > 1e-6 {
            ((raw_u8_diffs[1] - raw_u8_diffs[0]) / raw_u8_diffs[0]).abs()
        } else {
            1.0
        };
        if lin_err >= 0.03 {
            crf_pass = false;
        }
        crf_results.push(json!({
            "model": name,
            "lin_active_1x": active_meds[0],
            "lin_active_4x": active_meds[1],
            "lin_4x_rel_err": lin_err,
            "raw_u8_diff_1x": raw_u8_diffs[0],
            "raw_u8_diff_4x": raw_u8_diffs[1],
            "raw_u8_4x_rel_err": raw_err,
            "pass": lin_err < 0.03,
        }));
    }

    // 2. AE exposure/ISO ratio shifts [0.5x..1.5x].
    let lin_lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
    let lin_ctx = StrobeDemodContext {
        width: w,
        height: h,
        face_bbox: bbox,
        lut: lin_lut,
        white_level: Some(255),
        grey16_shift: None,
        flat_cross_tight_washout: false,
        metadata_inverted: false,
        max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
    };
    let mut gt_face_vals = Vec::new();
    for y in 12..84 {
        for x in 16..80 {
            gt_face_vals.push(act_map(x, y));
        }
    }
    let gt_act_med = median_f64(&gt_face_vals).unwrap_or(0.25);
    let mut ae_results = Vec::new();
    let mut ae_pass = true;
    for ratio in [0.5_f64, 0.75, 1.0, 1.25, 1.5] {
        let amb = 0.14_f64;
        let l0 = make_frame(&mut |x, y| quantize_u8(amb + act_map(x, y)));
        let d1 = make_frame(&mut |_x, _y| quantize_u8(amb * ratio));
        let l2 = l0.clone();
        let ref_exp = 100_000u64;
        let ref_iso = 200u32;
        let dark_exp = (ref_exp as f64 * ratio).round() as u64;
        let frames = [
            mk_input(
                &l0,
                BurstIllumination::Lit,
                10_000,
                Some(BurstCaptureStats {
                    exposure_time_100ns: Some(ref_exp),
                    iso_speed: Some(ref_iso),
                }),
                true,
            ),
            mk_input(
                &d1,
                BurstIllumination::Dark,
                43_000,
                Some(BurstCaptureStats {
                    exposure_time_100ns: Some(dark_exp),
                    iso_speed: Some(ref_iso),
                }),
                false,
            ),
            mk_input(
                &l2,
                BurstIllumination::Lit,
                76_000,
                Some(BurstCaptureStats {
                    exposure_time_100ns: Some(ref_exp),
                    iso_speed: Some(ref_iso),
                }),
                false,
            ),
        ];
        let res = demodulate_strobe_burst(&frames, &lin_ctx);
        let rel_err = ((f64::from(res.quality.active_median) - gt_act_med) / gt_act_med).abs();
        let src_ok =
            res.quality.exposure_norm_source == ExposureNormSource::CaptureStatsExposureAndIso;
        if !src_ok || rel_err >= 0.02 || res.quality.abstain_reason.is_some() {
            ae_pass = false;
        }
        ae_results.push(json!({
            "dark_exposure_ratio": ratio,
            "source": format!("{:?}", res.quality.exposure_norm_source),
            "active_median": res.quality.active_median,
            "gt_active_median": gt_act_med,
            "rel_err": rel_err,
            "pass": src_ok && rel_err < 0.02 && res.quality.abstain_reason.is_none(),
        }));
    }

    // 3. Indoor active-lit background test (no Dark/Lit border confounding).
    let amb_indoor = 0.05_f64;
    let border_act = 0.36_f64;
    let l0_bg = make_frame(&mut |x, y| {
        if in_face(x, y) {
            quantize_u8(amb_indoor + act_map(x, y))
        } else {
            quantize_u8(amb_indoor + border_act)
        }
    });
    let d1_bg = make_frame(&mut |_x, _y| quantize_u8(amb_indoor));
    let l2_bg = l0_bg.clone();
    let bg_frames = [
        mk_input(&l0_bg, BurstIllumination::Lit, 10_000, None, true),
        mk_input(&d1_bg, BurstIllumination::Dark, 43_000, None, false),
        mk_input(&l2_bg, BurstIllumination::Lit, 76_000, None, false),
    ];
    let bg_res = demodulate_strobe_burst(&bg_frames, &lin_ctx);
    let bg_rel_err = ((f64::from(bg_res.quality.active_median) - gt_act_med) / gt_act_med).abs();
    let bg_naive_dark_scale = (amb_indoor + border_act) / amb_indoor;
    let bg_pass = bg_res.quality.exposure_norm_source == ExposureNormSource::SamePhaseBorderOnly
        && bg_res.quality.abstain_reason.is_none()
        && bg_rel_err < 0.03;

    // 4. 50/60 Hz linear ambient ramp (N=3 DetrendedTriplet).
    // Exact integer-code ramp tests exact algebraic annihilation (< 1e-5).
    let code_amb0 = 30.0_f64;
    let code_drift_step = 12.0_f64;
    let code_act = 90.0_f64;
    let d0_r = make_frame(&mut |_x, _y| code_amb0 as u8);
    let l1_r = make_frame(&mut |_x, _y| (code_amb0 + code_drift_step + code_act) as u8);
    let d2_r = make_frame(&mut |_x, _y| (code_amb0 + 2.0 * code_drift_step) as u8);
    let ramp_exact_frames = [
        mk_input(&d0_r, BurstIllumination::Dark, 10_000, None, false),
        mk_input(&l1_r, BurstIllumination::Lit, 40_000, None, true),
        mk_input(&d2_r, BurstIllumination::Dark, 70_000, None, false),
    ];
    let ramp_exact = demodulate_strobe_burst(&ramp_exact_frames, &lin_ctx);
    let ramp_pair = demodulate_strobe_burst(&ramp_exact_frames[..2], &lin_ctx);
    let gt_ramp = code_act / 255.0;
    let ramp_exact_residual = (f64::from(ramp_exact.quality.active_median) - gt_ramp).abs();
    let ramp_pair_residual = (f64::from(ramp_pair.quality.active_median) - gt_ramp).abs();
    let ramp_pass = ramp_exact.quality.kernel == Some(LockInKernel::DetrendedTriplet)
        && ramp_exact_residual < 1e-5;

    // 5. Same-phase LK alignment + timestamp-interpolated bracketed indoor Dark.
    let shift_pat = |xf: f64, yf: f64| -> f64 {
        let g1 = (-((xf - 46.0).powi(2) + (yf - 44.0).powi(2)) / 64.0).exp();
        let g2 = 0.7 * (-((xf - 54.0).powi(2) + (yf - 52.0).powi(2)) / 40.0).exp();
        let g3 = 0.5 * (-((xf - 40.0).powi(2) + (yf - 56.0).powi(2)) / 36.0).exp();
        (0.08 + 0.35 * (g1 + g2 + g3).min(1.0)).clamp(0.0, 0.9)
    };
    let lk_a: Vec<f32> = (0..wu * hu)
        .map(|i| shift_pat((i % wu) as f64, (i / wu) as f64) as f32)
        .collect();
    let lk_m: Vec<f32> = (0..wu * hu)
        .map(|i| shift_pat((i % wu) as f64 - 2.5, (i / wu) as f64 + 1.5) as f32)
        .collect();
    let lk_valid = vec![1u8; wu * hu];
    let lk_aff = align_burst_frame_same_phase(&lk_a, &lk_valid, &lk_m, &lk_valid, w, h, bbox);
    let lk_err_px = lk_aff.map(|aff| {
        let (sx, sy) = aff.apply(48.0, 48.0);
        // anchor(x,y) = f(x,y), moving(x',y') = f(x'-2.5, y'+1.5) => moving(x+2.5, y-1.5) = anchor(x,y).
        let ex = f64::from(sx) - (48.0 + 2.5);
        let ey = f64::from(sy) - (48.0 - 1.5);
        ex.hypot(ey)
    });

    // 6. N=8 DetrendedMultiCycle SNR gain vs SinglePair (sigma = 0.015 linear ~ 3.83 u8 codes).
    let sigma_n = 0.015_f64;
    let amb_n = 0.12_f64;
    let act_n = 0.32_f64;
    let mut bufs_n8: Vec<Vec<u8>> = Vec::with_capacity(8);
    for k in 0..8 {
        let is_lit = k % 2 == 0;
        bufs_n8.push(make_frame(&mut |x, y| {
            let base = if in_face(x, y) {
                amb_n + if is_lit { act_n } else { 0.0 }
            } else {
                amb_n
            };
            quantize_u8(base + sigma_n * rng.next_normal())
        }));
    }
    let frames_n8: Vec<BurstFrameInput<'_>> = bufs_n8
        .iter()
        .enumerate()
        .map(|(k, b)| {
            mk_input(
                b,
                if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                },
                10_000 + k as u64 * 33_000,
                None,
                k == 0,
            )
        })
        .collect();
    let res_n8 = demodulate_strobe_burst(&frames_n8, &lin_ctx);
    let res_n2 = demodulate_strobe_burst(&frames_n8[..2], &lin_ctx);
    let rms_err = |res: &LinearLockInResult| -> f64 {
        let mut sq = 0.0_f64;
        let mut cnt = 0usize;
        for y in 16..80 {
            for x in 20..76 {
                let i = y * wu + x;
                if res.valid_mask.get(i).copied().unwrap_or(0) != 0 {
                    let e = f64::from(res.active_delta_l[i]) - act_n;
                    sq += e * e;
                    cnt += 1;
                }
            }
        }
        if cnt == 0 {
            f64::NAN
        } else {
            (sq / cnt as f64).sqrt()
        }
    };
    let rms_n2 = rms_err(&res_n2);
    let rms_n8 = rms_err(&res_n8);
    let snr_gain_db = 20.0 * (rms_n2 / rms_n8).log10();
    let snr_pass = res_n8.quality.kernel == Some(LockInKernel::DetrendedMultiCycle)
        && snr_gain_db.is_finite()
        && snr_gain_db >= 4.5;

    // 7. Sunlight washout sweep 0..35% saturation.
    let mut sat_results = Vec::new();
    let mut sat_pass = true;
    let face_area = (64 * 72) as f64;
    for target_pct in [0.0_f64, 5.0, 10.0, 16.0, 20.0, 28.0, 35.0] {
        let target_px = (face_area * target_pct / 100.0).round() as usize;
        let mut lit_s = vec![120u8; wu * hu];
        let dark_s = vec![90u8; wu * hu];
        let mut written = 0usize;
        'fill: for y in 12..84 {
            for x in 16..80 {
                if written >= target_px {
                    break 'fill;
                }
                lit_s[y * wu + x] = 254;
                written += 1;
            }
        }
        let frames_s = [
            mk_input(&lit_s, BurstIllumination::Lit, 10_000, None, true),
            mk_input(&dark_s, BurstIllumination::Dark, 43_000, None, false),
        ];
        let rs = demodulate_strobe_burst(&frames_s, &lin_ctx);
        let expected_frac = written as f64 / face_area;
        let expect_abstain = expected_frac > 0.15;
        let frac_matches = (f64::from(rs.quality.skin_saturated_frac) - expected_frac).abs() < 1e-4;
        let abstain_matches = if expect_abstain {
            rs.quality.abstain_reason == Some(PhotometryAbstainReason::ExcessSaturation)
        } else {
            rs.quality.abstain_reason.is_none()
        };
        let ok = frac_matches && abstain_matches;
        if !ok {
            sat_pass = false;
        }
        sat_results.push(json!({
            "target_sat_pct": target_pct,
            "expected_sat_frac": expected_frac,
            "skin_saturated_frac": rs.quality.skin_saturated_frac,
            "expected_abstain": expect_abstain,
            "abstain_reason": rs.quality.abstain_reason.map(|r| format!("{r:?}")),
            "pass": ok,
        }));
    }
    // Also check flat_cross_tight_washout flag forces abstention.
    let fc_ctx = StrobeDemodContext {
        flat_cross_tight_washout: true,
        ..lin_ctx
    };
    let clean_l = vec![140u8; wu * hu];
    let clean_d = vec![60u8; wu * hu];
    let fc_res = demodulate_strobe_burst(
        &[
            mk_input(&clean_l, BurstIllumination::Lit, 10_000, None, true),
            mk_input(&clean_d, BurstIllumination::Dark, 43_000, None, false),
        ],
        &fc_ctx,
    );
    let fc_abstain_ok = fc_res.quality.abstain_reason
        == Some(PhotometryAbstainReason::ExcessSaturation)
        && !fc_res.quality.emissive_display_anomaly;
    if !fc_abstain_ok {
        sat_pass = false;
    }

    // 8. Dim (std = 5, 15 u8 codes) & glossy-glass specular Red-Bleed LCDs vs live face.
    let tex = |x: usize, y: usize| -> f64 {
        ((x as f64 * 0.31).sin() * 0.6 + (y as f64 * 0.27).cos() * 0.6).clamp(-1.0, 1.0)
    };
    let mut rb_results = Vec::new();
    let mut rb_pass = true;
    for std_u8 in [5.0_f64, 15.0_f64] {
        let amp = (std_u8 * std::f64::consts::SQRT_2) / 255.0;
        let rb_bufs: Vec<Vec<u8>> = (0..4)
            .map(|_| {
                make_frame(&mut |x, y| {
                    let base = if in_face(x, y) {
                        (0.24 + amp * tex(x, y)).clamp(0.05, 0.90)
                    } else {
                        0.02
                    };
                    quantize_u8(base + 0.008 * rng.next_normal())
                })
            })
            .collect();
        let rb_in: Vec<BurstFrameInput<'_>> = rb_bufs
            .iter()
            .enumerate()
            .map(|(k, b)| {
                mk_input(
                    b,
                    if k % 2 == 0 {
                        BurstIllumination::Lit
                    } else {
                        BurstIllumination::Dark
                    },
                    10_000 + k as u64 * 33_000,
                    None,
                    k == 0,
                )
            })
            .collect();
        let r_trip = demodulate_strobe_burst(&rb_in, &lin_ctx);
        let r_pair = demodulate_strobe_burst(&rb_in[..2], &lin_ctx);
        let ok = r_trip.quality.strobe_cov_slope < 0.08
            && r_pair.quality.strobe_cov_slope < 0.08
            && r_trip.quality.emissive_display_anomaly;
        if !ok {
            rb_pass = false;
        }
        rb_results.push(json!({
            "case": format!("red_bleed_std_{std_u8:.0}"),
            "beta_strobe_multicycle": r_trip.quality.strobe_cov_slope,
            "beta_strobe_singlepair": r_pair.quality.strobe_cov_slope,
            "emissive_anomaly_multicycle": r_trip.quality.emissive_display_anomaly,
            "emissive_anomaly_singlepair": r_pair.quality.emissive_display_anomaly,
            "pass": ok,
        }));
    }
    // Glossy-glass specular Red-Bleed (bright LED glint on glass in Lit frames).
    let glint_bufs: Vec<Vec<u8>> = (0..4)
        .map(|k| {
            let is_lit = k % 2 == 0;
            make_frame(&mut |x, y| {
                let is_glint = is_lit && (42..52).contains(&x) && (34..44).contains(&y);
                let base = if is_glint {
                    0.92
                } else if in_face(x, y) {
                    0.20 + 0.08 * tex(x, y)
                } else {
                    0.02
                };
                quantize_u8(base + 0.008 * rng.next_normal())
            })
        })
        .collect();
    let glint_in: Vec<BurstFrameInput<'_>> = glint_bufs
        .iter()
        .enumerate()
        .map(|(k, b)| {
            mk_input(
                b,
                if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                },
                10_000 + k as u64 * 33_000,
                None,
                k == 0,
            )
        })
        .collect();
    let r_glint = demodulate_strobe_burst(&glint_in, &lin_ctx);
    let glint_ok =
        r_glint.quality.strobe_cov_slope < 0.08 && r_glint.quality.emissive_display_anomaly;
    if !glint_ok {
        rb_pass = false;
    }
    rb_results.push(json!({
        "case": "red_bleed_glossy_specular",
        "beta_strobe_multicycle": r_glint.quality.strobe_cov_slope,
        "emissive_anomaly_multicycle": r_glint.quality.emissive_display_anomaly,
        "pass": glint_ok,
    }));
    // Live active-lit face control.
    let live_bufs: Vec<Vec<u8>> = (0..4)
        .map(|k| {
            let is_lit = k % 2 == 0;
            make_frame(&mut |x, y| {
                let amb = if in_face(x, y) { 0.05 } else { 0.02 };
                let act = if is_lit && in_face(x, y) {
                    0.35 + 0.14 * tex(x, y)
                } else {
                    0.0
                };
                quantize_u8(amb + act + 0.008 * rng.next_normal())
            })
        })
        .collect();
    let live_in: Vec<BurstFrameInput<'_>> = live_bufs
        .iter()
        .enumerate()
        .map(|(k, b)| {
            mk_input(
                b,
                if k % 2 == 0 {
                    BurstIllumination::Lit
                } else {
                    BurstIllumination::Dark
                },
                10_000 + k as u64 * 33_000,
                None,
                k == 0,
            )
        })
        .collect();
    let r_live = demodulate_strobe_burst(&live_in, &lin_ctx);
    let live_ok =
        r_live.quality.strobe_cov_slope > 0.65 && !r_live.quality.emissive_display_anomaly;
    if !live_ok {
        rb_pass = false;
    }
    rb_results.push(json!({
        "case": "live_active_lit_face",
        "beta_strobe_multicycle": r_live.quality.strobe_cov_slope,
        "emissive_anomaly_multicycle": r_live.quality.emissive_display_anomaly,
        "pass": live_ok,
    }));

    // 9. Grey16 shift == 0 clamp abstention test.
    let g16_ctx = StrobeDemodContext {
        white_level: None,
        grey16_shift: Some(0),
        ..lin_ctx
    };
    let g16_dark = vec![30u8; wu * hu];
    let g16_lit = make_frame(&mut |x, y| if in_face(x, y) { 255 } else { 40 });
    let g16_res = demodulate_strobe_burst(
        &[
            mk_input(&g16_dark, BurstIllumination::Dark, 10_000, None, false),
            mk_input(&g16_lit, BurstIllumination::Lit, 43_000, None, true),
        ],
        &g16_ctx,
    );
    let g16_pass = g16_res.quality.grey16_zero_shift_clamp
        && g16_res.quality.abstain_reason == Some(PhotometryAbstainReason::Grey16ZeroShiftClamp);

    let overall_pass =
        crf_pass && ae_pass && bg_pass && ramp_pass && snr_pass && sat_pass && rb_pass && g16_pass;

    json!({
        "gate": "2.1_radiometry",
        "pass": overall_pass,
        "crf_4x_ambient": crf_results,
        "ae_exposure_iso_shifts": ae_results,
        "indoor_lit_background": {
            "source": format!("{:?}", bg_res.quality.exposure_norm_source),
            "active_median": bg_res.quality.active_median,
            "gt_active_median": gt_act_med,
            "rel_err": bg_rel_err,
            "naive_cross_phase_border_ratio": bg_naive_dark_scale,
            "pass": bg_pass,
        },
        "linear_drift_triplet_n3": {
            "kernel": ramp_exact.quality.kernel.map(|k| format!("{k:?}")),
            "gt_active": gt_ramp,
            "triplet_residual": ramp_exact_residual,
            "singlepair_residual": ramp_pair_residual,
            "pass": ramp_pass,
        },
        "same_phase_lk_alignment": {
            "recovered": lk_err_px.is_some(),
            "err_px": json_opt_f64(lk_err_px),
        },
        "multicycle_n8_snr_gain": {
            "kernel": res_n8.quality.kernel.map(|k| format!("{k:?}")),
            "rms_err_n2": rms_n2,
            "rms_err_n8": rms_n8,
            "snr_gain_db": snr_gain_db,
            "pass": snr_pass,
        },
        "sunlight_washout_sweep": sat_results,
        "flat_cross_tight_washout_abstains": fc_abstain_ok,
        "red_bleed_and_live": rb_results,
        "grey16_zero_shift_clamp": {
            "flagged": g16_res.quality.grey16_zero_shift_clamp,
            "abstain_reason": g16_res.quality.abstain_reason.map(|r| format!("{r:?}")),
            "pass": g16_pass,
        }
    })
}

// ---------------------------------------------------------------------------
// Gate 2.2: Near-Field 3D-Mesh Photometry & Demographic Fairness
// ---------------------------------------------------------------------------

struct RenderedPhotometryScene {
    rad: LinearLockInResult,
    ir_landmarks: Vec<(f32, f32)>,
    pose: Pose3D,
    min_vertex_spacing_px: f64,
    patches_disjoint_3x3: bool,
}

fn near_field_radiance(xc: [f64; 3], nc: [f64; 3], led_cm: [f64; 3], phi: f64) -> f64 {
    let l = [led_cm[0] - xc[0], led_cm[1] - xc[1], led_cm[2] - xc[2]];
    let d2 = l[0] * l[0] + l[1] * l[1] + l[2] * l[2];
    let d = d2.sqrt().max(1e-6);
    let cos_t = vec3_dot(nc, l) / d;
    if cos_t <= 0.0 {
        0.0
    } else {
        phi * cos_t / d2
    }
}

fn paint_patch_3x3(buf: &mut [f32], w: usize, h: usize, u: f64, v: f64, val: f32) {
    let cx = u.round() as isize;
    let cy = v.round() as isize;
    for dy in -1..=1 {
        for dx in -1..=1 {
            let px = cx + dx;
            let py = cy + dy;
            if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h {
                buf[py as usize * w + px as usize] = val;
            }
        }
    }
}

fn shot_read_noise(clean: f64, rng: &mut SplitMix64) -> f64 {
    // Full-well 10000 e-, read noise 6 e- (normalized radiance 1.0 = full-well).
    let full_well = 10_000.0_f64;
    let read_e = 6.0_f64;
    let e = (clean.max(0.0) * full_well).max(0.0);
    let sigma_e = (e + read_e * read_e).sqrt();
    (clean + (sigma_e / full_well) * rng.next_normal()).max(1e-6)
}

#[allow(clippy::too_many_arguments)]
fn render_photometry_scene(
    pose: Pose3D,
    leds: &[[f64; 3]],
    phi_per_led: f64,
    albedo: f64,
    ambient_level: f64,
    custom_active_fn: &dyn Fn(usize, [f64; 3], [f64; 3], f64) -> f64,
    occlude_chin: bool,
    noise_rng: Option<&mut SplitMix64>,
) -> Option<RenderedPhotometryScene> {
    let (w, h) = (1280u32, 960u32);
    let wu = w as usize;
    let hu = h as usize;
    let k = CameraIntrinsics {
        fx: 950.0,
        fy: 950.0,
        cx: 640.0,
        cy: 480.0,
    };
    let is_noisy = noise_rng.is_some();
    let mut active = vec![0.05_f32; wu * hu];
    let mut ambient = vec![ambient_level as f32; wu * hu];
    let mut lit = vec![(ambient_level + 0.05) as f32; wu * hu];
    let valid = vec![1u8; wu * hu];
    let mut lm = vec![(f32::NAN, f32::NAN); 478];
    let mut pts_uv = Vec::with_capacity(PHOTOMETRY_SKIN_VERTEX_COUNT);

    let mut rng_local = noise_rng;
    for (idx, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
        let xc = pose.transform_point_cm(v.pos_w)?;
        let nc = pose.rotate_normal(v.n_w)?;
        let uv = project_pt(k, xc)?;
        lm[usize::from(v.id)] = (uv[0] as f32, uv[1] as f32);
        pts_uv.push(uv);
        let mut rad_sum = 0.0_f64;
        for &led in leds {
            rad_sum += near_field_radiance(xc, nc, led, phi_per_led);
        }
        let mut act = albedo * custom_active_fn(idx, xc, nc, rad_sum);
        if let Some(ref mut r) = rng_local {
            act = shot_read_noise(act, r);
        }
        let amb = ambient_level;
        paint_patch_3x3(&mut active, wu, hu, uv[0], uv[1], act as f32);
        paint_patch_3x3(&mut ambient, wu, hu, uv[0], uv[1], amb as f32);
        paint_patch_3x3(&mut lit, wu, hu, uv[0], uv[1], (amb + act) as f32);
    }

    // Populate eye landmarks so eye_union_box_ir derives cleanly.
    let eye_specs: [(usize, [f64; 3]); 4] = [
        (33, [-4.445859, -2.663991, -3.173422]),
        (133, [-1.856432, -2.585245, -3.757904]),
        (362, [1.856432, -2.585245, -3.757904]),
        (263, [4.445859, -2.663991, -3.173422]),
    ];
    for (id, p) in eye_specs {
        let xc = pose.transform_point_cm(p)?;
        let uv = project_pt(k, xc)?;
        lm[id] = (uv[0] as f32, uv[1] as f32);
    }

    // Chin/jaw region pixels strictly below Y_w = 5.0 cm (outside PHOTOMETRY_SKIN_MESH).
    if let (Some(p_chin), Some(p_left), Some(p_right)) = (
        pose.transform_point_cm([0.0, 8.0, -4.5])
            .and_then(|c| project_pt(k, c)),
        pose.transform_point_cm([-5.0, 5.0, -4.5])
            .and_then(|c| project_pt(k, c)),
        pose.transform_point_cm([5.0, 5.0, -4.5])
            .and_then(|c| project_pt(k, c)),
    ) {
        let cy0 = p_left[1]
            .max(p_right[1])
            .round()
            .clamp(0.0, (hu - 1) as f64) as usize;
        let cy1 = (p_chin[1] + 25.0).round().clamp(0.0, hu as f64) as usize;
        let cx0 = p_left[0].round().clamp(0.0, (wu - 1) as f64) as usize;
        let cx1 = p_right[0].round().clamp(0.0, wu as f64) as usize;
        let fill = if occlude_chin { 0.0_f32 } else { 0.14_f32 };
        for y in cy0..cy1 {
            for x in cx0..cx1 {
                active[y * wu + x] = fill;
                lit[y * wu + x] = fill + ambient_level as f32;
            }
        }
    }

    let mut min_d = f64::INFINITY;
    let mut patches_disjoint_3x3 = true;
    for i in 0..pts_uv.len() {
        let cxi = pts_uv[i][0].round() as isize;
        let cyi = pts_uv[i][1].round() as isize;
        for j in (i + 1)..pts_uv.len() {
            let d = (pts_uv[i][0] - pts_uv[j][0]).hypot(pts_uv[i][1] - pts_uv[j][1]);
            if d < min_d {
                min_d = d;
            }
            let cxj = pts_uv[j][0].round() as isize;
            let cyj = pts_uv[j][1].round() as isize;
            if (cxi - cxj).abs().max((cyi - cyj).abs()) < 3 {
                patches_disjoint_3x3 = false;
            }
        }
    }

    let sigma_dl = if is_noisy {
        // Approximate shot+read sigma at typical albedo radiance.
        let typ = 0.40 * albedo;
        let full_well = 10_000.0_f64;
        ((typ * full_well + 36.0).sqrt() / full_well) as f32
    } else {
        0.0
    };
    let rad = LinearLockInResult {
        width: w,
        height: h,
        lit_ref_linear: lit,
        active_delta_l: active,
        ambient_l: ambient,
        valid_mask: valid,
        anchor_idx: Some(0),
        quality: irlume_vision::radiometry::RadiometricQuality {
            kernel: Some(LockInKernel::DetrendedTriplet),
            exposure_norm_source: ExposureNormSource::CaptureStatsExposureAndIso,
            n_lit: 2,
            n_dark: 1,
            valid_face_frac: 1.0,
            skin_saturated_frac: 0.0,
            grey16_zero_shift_clamp: false,
            active_median: (0.35 * albedo) as f32,
            ambient_median: ambient_level as f32,
            active_to_ambient_eta: if ambient_level > 1e-6 {
                ((0.35 * albedo) / ambient_level) as f32
            } else {
                10.0
            },
            noise_sigma_delta_l: sigma_dl,
            noise_sigma_frame: sigma_dl * 0.8,
            emva_snr_est: if sigma_dl > 0.0 {
                (0.35 * albedo) as f32 / sigma_dl
            } else {
                1000.0
            },
            strobe_cov_slope: 0.95,
            negative_active_frac: 0.0,
            emissive_display_anomaly: false,
            abstain_reason: None,
        },
    };
    Some(RenderedPhotometryScene {
        rad,
        ir_landmarks: lm,
        pose,
        min_vertex_spacing_px: min_d,
        patches_disjoint_3x3,
    })
}

fn summarize_nir_photometry_coverage(obs: &[RealNirFrameObs], groups: &[&str]) -> Value {
    let mut by_group = serde_json::Map::new();
    for &g in groups {
        let sub: Vec<&RealNirFrameObs> = obs.iter().filter(|o| o.lighting_or_group == g).collect();
        let n = sub.len();
        let det_ok = sub.iter().filter(|o| o.det_ok).count();
        let mesh_ok = sub.iter().filter(|o| o.mesh_ok).count();
        let pose_ok = sub.iter().filter(|o| o.pose_ok).count();
        let zones_ok = sub.iter().filter(|o| o.phot_zones_ok).count();
        let reprojs: Vec<f64> = sub.iter().filter_map(|o| o.pose_reproj_rms_px).collect();
        let vcounts: Vec<f64> = sub
            .iter()
            .filter(|o| o.pose_ok)
            .map(|o| o.phot_valid_verts as f64)
            .collect();
        let mut abstains: BTreeMap<String, usize> = BTreeMap::new();
        for o in &sub {
            if let Some(ref r) = o.phot_abstain {
                *abstains.entry(r.clone()).or_insert(0) += 1;
            }
        }
        by_group.insert(
            g.to_string(),
            json!({
                "n": n,
                "det_ok": det_ok,
                "mesh_ok": mesh_ok,
                "pose_ok": pose_ok,
                "zones_ok": zones_ok,
                "pose_reproj_median_px": json_opt_f64(median_f64(&reprojs)),
                "phot_valid_verts_median": json_opt_f64(median_f64(&vcounts)),
                "phot_abstain_counts": abstains,
            }),
        );
    }
    Value::Object(by_group)
}

fn run_gate_photometry(seed: u64, nir_cache: Option<&NirDatasetCache>) -> Value {
    let mut rng = SplitMix64::new(seed ^ 0x2200);
    let led_single = [[4.0_f64, -3.0, 0.0]];
    let led_dual = [[-4.0_f64, -3.0, 0.0], [4.0_f64, -3.0, 0.0]];
    let phi = 1_100.0_f64;
    let cfg = MeshPhotometryConfig::default();

    let eval_scene = |s: &RenderedPhotometryScene| -> MeshPhotometryMetrics {
        evaluate_mesh_photometry(
            &s.rad,
            &s.pose,
            IrSamplingSource::IrNativeMesh(&s.ir_landmarks),
            &cfg,
        )
    };

    // 1. Live 3D head envelope: t_x in [-12, 12], t_y in [-6, 6], t_z in [35, 65], +-15 deg pose.
    let mut live_led_errs = Vec::new();
    let mut live_delta_r2 = Vec::new();
    let mut live_huber_ratios = Vec::new();
    let mut live_nasal_ratios = Vec::new();
    let mut live_r2_3d = Vec::new();
    let mut min_spacing_global = f64::INFINITY;
    let mut live_ok_count = 0usize;
    let mut live_total = 0usize;
    let mut live_abstain_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut worst_led_err_pose = String::new();
    let mut max_led_err_cm = 0.0_f64;
    let mut disjoint_max_led_err_cm = 0.0_f64;
    let mut disjoint_count = 0usize;
    let mut live_frontal_led_err_cm = 0.0_f64;
    let mut live_frontal_count = 0usize;
    let poses_deg = [
        (0.0_f32, 0.0_f32, 0.0_f32),
        (15.0, 0.0, 0.0),
        (-15.0, 0.0, 0.0),
        (0.0, 15.0, 0.0),
        (0.0, -15.0, 0.0),
        (10.0, -10.0, 15.0),
    ];
    for tx in [-12.0_f32, 0.0, 12.0] {
        for ty in [-6.0_f32, 0.0, 6.0] {
            for tz in [35.0_f32, 50.0, 65.0] {
                for &(yaw, pitch, roll) in &poses_deg {
                    live_total += 1;
                    let pose = make_pose(yaw, pitch, roll, [tx, ty, tz]);
                    let Some(s) = render_photometry_scene(
                        pose,
                        &led_single,
                        phi,
                        1.0,
                        0.0,
                        &|_, _, _, r| r,
                        false,
                        None,
                    ) else {
                        continue;
                    };
                    min_spacing_global = min_spacing_global.min(s.min_vertex_spacing_px);
                    let m = eval_scene(&s);
                    if let Some(reason) = m.abstain_reason {
                        *live_abstain_reasons
                            .entry(format!("{reason:?}"))
                            .or_insert(0) += 1;
                        continue;
                    }
                    live_ok_count += 1;
                    if let Some([lx, ly]) = m.led_pos_cm {
                        let e = (f64::from(lx) - 4.0).hypot(f64::from(ly) + 3.0);
                        live_led_errs.push(e);
                        if e > max_led_err_cm {
                            max_led_err_cm = e;
                            worst_led_err_pose = format!(
                                "t=({tx},{ty},{tz}) ypr=({yaw},{pitch},{roll}) got=({lx:.2},{ly:.2}) r2={:?} min_sp={:.2}",
                                m.r2_3d, s.min_vertex_spacing_px
                            );
                        }
                        if s.patches_disjoint_3x3 {
                            disjoint_max_led_err_cm = disjoint_max_led_err_cm.max(e);
                            disjoint_count += 1;
                        }
                        if yaw == 0.0 && pitch == 0.0 && roll == 0.0 {
                            live_frontal_led_err_cm = live_frontal_led_err_cm.max(e);
                            live_frontal_count += 1;
                        }
                    }
                    if let Some(dr2) = m.delta_r2_quad {
                        live_delta_r2.push(f64::from(dr2));
                    }
                    if let Some(hr) = m.huber_loss_ratio_quad_over_3d {
                        live_huber_ratios.push(f64::from(hr));
                    }
                    if let Some(nr) = m.nasal_err_ratio_2d_over_3d {
                        live_nasal_ratios.push(f64::from(nr));
                    }
                    if let Some(r2) = m.r2_3d {
                        live_r2_3d.push(f64::from(r2));
                    }
                }
            }
        }
    }

    // 2. Tilted glossy vinyl prints (70 trials, historical 69/70 bypass class).
    let mut tilted_delta_r2 = Vec::new();
    let mut tilted_huber = Vec::new();
    let mut tilted_r2_3d = Vec::new();
    for i in 0..70 {
        let yaw = -35.0 + 70.0 * (i as f64 / 69.0);
        let pitch = -22.0 + 44.0 * ((i * 7 % 19) as f64 / 18.0);
        let tz = 38.0 + 25.0 * ((i * 11 % 17) as f64 / 16.0);
        let r_sheet = rot_zyx(yaw, pitch, 0.0);
        let n_sheet = mat3_mul_vec3(&r_sheet, [0.0, 0.0, -1.0]);
        let gloss_k = 0.08 + 0.12 * ((i % 5) as f64 / 4.0);
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, tz as f32]);
        let Some(s) = render_photometry_scene(
            pose,
            &led_single,
            phi,
            1.0,
            0.0,
            &|_, xc, _, _| {
                // Physical planar glossy vinyl sheet placed at vertex (u, v) plane depth.
                let xp = [xc[0], xc[1], tz];
                let d_diff = near_field_radiance(xp, n_sheet, led_single[0], phi);
                let l_dir =
                    vec3_normalize([led_single[0][0] - xp[0], led_single[0][1] - xp[1], -xp[2]]);
                let v_dir = vec3_normalize([-xp[0], -xp[1], -xp[2]]);
                let h_dir = vec3_normalize([
                    l_dir[0] + v_dir[0],
                    l_dir[1] + v_dir[1],
                    l_dir[2] + v_dir[2],
                ]);
                let spec = gloss_k * vec3_dot(n_sheet, h_dir).max(0.0).powi(12);
                d_diff + spec * 0.6
            },
            false,
            None,
        ) else {
            continue;
        };
        let m = eval_scene(&s);
        if let Some(dr2) = m.delta_r2_quad {
            tilted_delta_r2.push(f64::from(dr2));
        }
        if let Some(hr) = m.huber_loss_ratio_quad_over_3d {
            tilted_huber.push(f64::from(hr));
        }
        if let Some(r2) = m.r2_3d {
            tilted_r2_3d.push(f64::from(r2));
        }
    }

    // 3. Hand-curved cylindrical glossy vinyl prints (30 trials, radius 8..25 cm).
    let mut curved_delta_r2 = Vec::new();
    let mut curved_huber = Vec::new();
    for i in 0..30 {
        let radius = 8.0 + 17.0 * (i as f64 / 29.0);
        let tz = 42.0 + 18.0 * ((i * 5 % 13) as f64 / 12.0);
        let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, tz as f32]);
        let Some(s) = render_photometry_scene(
            pose,
            &led_single,
            phi,
            1.0,
            0.0,
            &|_, xc, _, _| {
                let sin_a = (xc[0] / radius).clamp(-0.85, 0.85);
                let cos_a = (1.0 - sin_a * sin_a).sqrt();
                let z_cyl = tz - radius * (1.0 - cos_a);
                let n_cyl = [sin_a, 0.0, -cos_a];
                near_field_radiance([xc[0], xc[1], z_cyl], n_cyl, led_single[0], phi)
            },
            false,
            None,
        ) else {
            continue;
        };
        let m = eval_scene(&s);
        if let Some(dr2) = m.delta_r2_quad {
            curved_delta_r2.push(f64::from(dr2));
        }
        if let Some(hr) = m.huber_loss_ratio_quad_over_3d {
            curved_huber.push(f64::from(hr));
        }
    }

    // Noise-free print APCER & live BPCER at delta_r2_quad >= 0.05.
    let live_min_dr2 = live_delta_r2.iter().copied().fold(f64::INFINITY, f64::min);
    let tilted_max_dr2 = tilted_delta_r2
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let curved_max_dr2 = curved_delta_r2
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let dr2_thresh = 0.05_f64;
    let tilted_attempted = 70usize;
    let tilted_scored = tilted_delta_r2.len();
    let tilted_abstained = tilted_attempted.saturating_sub(tilted_scored);
    let curved_attempted = 30usize;
    let curved_scored = curved_delta_r2.len();
    let curved_abstained = curved_attempted.saturating_sub(curved_scored);
    let live_scored = live_delta_r2.len();
    let live_abstained = live_total.saturating_sub(live_scored);
    let nf_apcer_tilted = (tilted_scored > 0).then(|| {
        tilted_delta_r2.iter().filter(|&&v| v >= dr2_thresh).count() as f64 / tilted_scored as f64
    });
    let nf_apcer_curved = (curved_scored > 0).then(|| {
        curved_delta_r2.iter().filter(|&&v| v >= dr2_thresh).count() as f64 / curved_scored as f64
    });
    let nf_bpcer_live = (live_scored > 0).then(|| {
        live_delta_r2.iter().filter(|&&v| v < dr2_thresh).count() as f64 / live_scored as f64
    });

    // 4. Black-cotton chin occluder exact 0.0000 delta test.
    let occ_pose = make_pose(5.0, -4.0, 3.0, [2.0, -1.0, 48.0]);
    let s_clean = render_photometry_scene(
        occ_pose,
        &led_single,
        phi,
        1.0,
        0.04,
        &|_, _, _, r| r,
        false,
        None,
    );
    let s_occ = render_photometry_scene(
        occ_pose,
        &led_single,
        phi,
        1.0,
        0.04,
        &|_, _, _, r| r,
        true,
        None,
    );
    let chin_delta = match (s_clean.as_ref(), s_occ.as_ref()) {
        (Some(sc), Some(so)) => {
            let mc = eval_scene(sc);
            let mo = eval_scene(so);
            let d_r2 = (mc.r2_3d.unwrap_or(0.0) - mo.r2_3d.unwrap_or(1.0)).abs();
            let d_dr2 = (mc.delta_r2_quad.unwrap_or(0.0) - mo.delta_r2_quad.unwrap_or(1.0)).abs();
            let d_hub = (mc.huber_loss_ratio_quad_over_3d.unwrap_or(0.0)
                - mo.huber_loss_ratio_quad_over_3d.unwrap_or(1.0))
            .abs();
            let d_led = match (mc.led_pos_cm, mo.led_pos_cm) {
                (Some(a), Some(b)) => (a[0] - b[0]).hypot(a[1] - b[1]),
                _ => f32::NAN,
            };
            d_r2.max(d_dr2).max(d_hub).max(d_led) as f64
        }
        _ => f64::NAN,
    };

    // 5. Baked-flash print (I3D test): albedo carries face shading; surface is flat sheet.
    let bf_pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
    let s_live_amb = render_photometry_scene(
        bf_pose,
        &led_single,
        phi,
        1.0,
        0.10,
        &|_, _, _, r| r,
        false,
        None,
    );
    let s_baked_flash = render_photometry_scene(
        bf_pose,
        &led_single,
        phi,
        1.0,
        0.10,
        &|_, xc, nc, _| {
            // Flat sheet active irradiance * baked-in face albedo; wait - also scale ambient by baked albedo.
            let _ = (xc, nc);
            0.0
        },
        false,
        None,
    );
    let baked_i3d = s_baked_flash.and_then(|mut s| {
        let wu = s.rad.width as usize;
        let hu = s.rad.height as usize;
        let k = CameraIntrinsics {
            fx: 950.0,
            fy: 950.0,
            cx: 640.0,
            cy: 480.0,
        };
        for v in &PHOTOMETRY_SKIN_MESH {
            let xc = s.pose.transform_point_cm(v.pos_w)?;
            let nc = s.pose.rotate_normal(v.n_w)?;
            let uv = project_pt(k, xc)?;
            let baked_albedo =
                (near_field_radiance(xc, nc, led_single[0], phi) / 0.45).clamp(0.1, 1.0);
            let sheet_act =
                near_field_radiance([xc[0], xc[1], 50.0], [0.0, 0.0, -1.0], led_single[0], phi);
            let act = baked_albedo * sheet_act;
            let amb = baked_albedo * 0.12;
            paint_patch_3x3(&mut s.rad.active_delta_l, wu, hu, uv[0], uv[1], act as f32);
            paint_patch_3x3(&mut s.rad.ambient_l, wu, hu, uv[0], uv[1], amb as f32);
            paint_patch_3x3(
                &mut s.rad.lit_ref_linear,
                wu,
                hu,
                uv[0],
                uv[1],
                (amb + act) as f32,
            );
        }
        eval_scene(&s).i3d_corr.map(f64::from)
    });
    let live_i3d = s_live_amb
        .as_ref()
        .and_then(|s| eval_scene(s).i3d_corr.map(f64::from));

    // 6. Dual-LED symmetric bezel centroid recovery ([-4,-3,0] and [+4,-3,0] -> [0,-3]).
    let dual_res = render_photometry_scene(
        make_pose(3.0, -2.0, 1.0, [-3.0, 2.0, 50.0]),
        &led_dual,
        phi * 0.5,
        1.0,
        0.0,
        &|_, _, _, r| r,
        false,
        None,
    )
    .map(|s| eval_scene(&s));
    let dual_led_err_cm = dual_res
        .as_ref()
        .and_then(|m| m.led_pos_cm)
        .map(|[lx, ly]| f64::from(lx).hypot(f64::from(ly) + 3.0));

    // 7. Red-Bleed LCD (uniform flat residual).
    let rb_phot = render_photometry_scene(
        bf_pose,
        &led_single,
        phi,
        1.0,
        0.0,
        &|_, _, _, _| 0.10,
        false,
        None,
    )
    .map(|s| eval_scene(&s));

    // 8. Fitzpatrick I-VI albedo sweep [0.25x..1.0x]: noise-free invariance AND shot+read noise!
    let base_albedo_scene = render_photometry_scene(
        make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
        &led_single,
        phi,
        1.0,
        0.0,
        &|_, _, _, r| r,
        false,
        None,
    );
    let base_metrics = base_albedo_scene.as_ref().map(eval_scene);
    let mut fitz_nf_max_delta = 0.0_f64;
    let mut fitz_nf_max_core_delta = 0.0_f64;
    let mut fitz_noisy_rows = Vec::new();
    let mut fitz_025_bpcer: Option<f64> = None;
    let mut fitz_025_apcer: Option<f64> = None;

    // Noisy tilted/curved print comparator at 0.25x..1.0x (40 trials for dark-skin threshold check).
    let noisy_print_attempted = 40usize;
    let mut noisy_print_dr2 = Vec::new();
    for i in 0..noisy_print_attempted {
        let yaw = -30.0 + 60.0 * (i as f64 / 39.0);
        let pitch = -18.0 + 36.0 * ((i * 3 % 11) as f64 / 10.0);
        let r_sheet = rot_zyx(yaw, pitch, 0.0);
        let n_sheet = mat3_mul_vec3(&r_sheet, [0.0, 0.0, -1.0]);
        let s = render_photometry_scene(
            make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
            &led_single,
            phi,
            1.0,
            0.0,
            &|_, xc, _, _| near_field_radiance([xc[0], xc[1], 50.0], n_sheet, led_single[0], phi),
            false,
            Some(&mut rng),
        );
        if let Some(m) = s.as_ref().map(eval_scene) {
            if let Some(dr2) = m.delta_r2_quad {
                noisy_print_dr2.push(f64::from(dr2));
            }
        }
    }
    let max_noisy_print_dr2 = noisy_print_dr2
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);

    for albedo in [0.25_f64, 0.40, 0.55, 0.70, 0.85, 1.00] {
        let nf = render_photometry_scene(
            make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
            &led_single,
            phi,
            albedo,
            0.0,
            &|_, _, _, r| r,
            false,
            None,
        )
        .map(|s| eval_scene(&s));
        let (nf_delta, nf_core_delta, nf_detail) = match (base_metrics.as_ref(), nf.as_ref()) {
            (Some(b), Some(x)) => {
                let d_r2 = (b.r2_3d.unwrap_or(0.0) - x.r2_3d.unwrap_or(1.0)).abs();
                let d_dr2 = (b.delta_r2_quad.unwrap_or(0.0) - x.delta_r2_quad.unwrap_or(1.0)).abs();
                let d_hub = (b.huber_loss_ratio_quad_over_3d.unwrap_or(0.0)
                    - x.huber_loss_ratio_quad_over_3d.unwrap_or(1.0))
                .abs();
                let d_hub_rel = d_hub
                    / b.huber_loss_ratio_quad_over_3d
                        .unwrap_or(1.0)
                        .abs()
                        .max(1.0);
                let d_led = match (b.led_pos_cm, x.led_pos_cm) {
                    (Some(a), Some(c)) => (a[0] - c[0]).hypot(a[1] - c[1]),
                    _ => f32::NAN,
                };
                let core = d_r2.max(d_dr2).max(d_led) as f64;
                (
                    core.max(d_hub_rel as f64),
                    core,
                    json!({"d_r2": d_r2, "d_dr2": d_dr2, "d_hub_abs": d_hub, "d_hub_rel": d_hub_rel, "d_led": d_led}),
                )
            }
            _ => (f64::NAN, f64::NAN, Value::Null),
        };
        if nf_delta.is_finite() {
            fitz_nf_max_delta = fitz_nf_max_delta.max(nf_delta);
        } else {
            fitz_nf_max_delta = f64::NAN;
        }
        if nf_core_delta.is_finite() {
            fitz_nf_max_core_delta = fitz_nf_max_core_delta.max(nf_core_delta);
        } else {
            fitz_nf_max_core_delta = f64::NAN;
        }

        let noisy_live_attempted = 40usize;
        let mut noisy_dr2 = Vec::new();
        let mut noisy_hub = Vec::new();
        for _ in 0..noisy_live_attempted {
            let s = render_photometry_scene(
                make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
                &led_single,
                phi,
                albedo,
                0.0,
                &|_, _, _, r| r,
                false,
                Some(&mut rng),
            );
            if let Some(m) = s.as_ref().map(eval_scene) {
                if let Some(dr2) = m.delta_r2_quad {
                    noisy_dr2.push(f64::from(dr2));
                }
                if let Some(hr) = m.huber_loss_ratio_quad_over_3d {
                    noisy_hub.push(f64::from(hr));
                }
            }
        }
        let noisy_live_scored = noisy_dr2.len();
        let noisy_live_abstained = noisy_live_attempted.saturating_sub(noisy_live_scored);
        let noisy_print_scored = noisy_print_dr2.len();
        let thr = max_noisy_print_dr2.max(0.05);
        let bpcer = (noisy_live_scored > 0).then(|| {
            noisy_dr2.iter().filter(|&&v| v < thr).count() as f64 / noisy_live_scored as f64
        });
        let apcer = (noisy_print_scored > 0).then(|| {
            noisy_print_dr2.iter().filter(|&&v| v >= thr).count() as f64 / noisy_print_scored as f64
        });
        if (albedo - 0.25).abs() < 1e-6 {
            fitz_025_bpcer = bpcer;
            fitz_025_apcer = apcer;
        }
        fitz_noisy_rows.push(json!({
            "albedo": albedo,
            "attempted": noisy_live_attempted,
            "scored": noisy_live_scored,
            "abstained": noisy_live_abstained,
            "noise_free_max_delta": nf_delta,
            "noise_free_detail": nf_detail,
            "noisy_dr2_median": json_opt_f64(median_f64(&noisy_dr2)),
            "noisy_dr2_min": json_opt_f64(noisy_dr2.iter().copied().reduce(f64::min)),
            "noisy_huber_median": json_opt_f64(median_f64(&noisy_hub)),
            "bpcer_at_0pct_apcer_thr": json_opt_f64(bpcer),
        }));
    }

    // 9. Real single-modality NIR coverage summary.
    let real_nir = nir_cache.map(|c| {
        json!({
            "oulu_casia_nir_ni": summarize_nir_photometry_coverage(&c.oulu_obs, &["Strong", "Weak", "Dark"]),
            "cbsr_nir": summarize_nir_photometry_coverage(&c.cbsr_obs, &["plain", "glasses"]),
            "oulu_rgb_channels_equal": c.oulu_grey_equal_rgb,
            "oulu_rgb_channels_checked": c.oulu_checked_rgb,
        })
    });

    let overall_pass = live_ok_count > 0
        && disjoint_count > 0
        && live_abstain_reasons
            .keys()
            .all(|k| k == "InsufficientValidSupport")
        && disjoint_max_led_err_cm < 0.5
        && median_f64(&live_led_errs).is_some_and(|m| m < 0.5)
        && nf_apcer_tilted.is_some_and(|r| r == 0.0)
        && nf_apcer_curved.is_some_and(|r| r == 0.0)
        && nf_bpcer_live.is_some_and(|r| r < 0.01)
        && chin_delta == 0.0
        && dual_led_err_cm.is_some_and(|e| e < 0.5)
        && fitz_nf_max_core_delta.is_finite()
        && fitz_nf_max_core_delta < 1e-5
        && fitz_nf_max_delta.is_finite()
        && fitz_nf_max_delta < 1e-4
        && fitz_025_bpcer.is_some_and(|r| r < 0.01)
        && fitz_025_apcer.is_some_and(|r| r == 0.0);

    json!({
        "gate": "2.2_photometry",
        "pass": overall_pass,
        "min_vertex_spacing_px_at_65cm": min_spacing_global,
        "live_3d_envelope": {
            "total": live_total,
            "valid": live_ok_count,
            "scored": live_scored,
            "abstained": live_abstained,
            "abstain_reasons": live_abstain_reasons,
            "disjoint_3x3_count": disjoint_count,
            "disjoint_3x3_max_led_err_cm": disjoint_max_led_err_cm,
            "frontal_count": live_frontal_count,
            "frontal_max_led_err_cm": live_frontal_led_err_cm,
            "max_led_err_cm": max_led_err_cm,
            "p95_led_err_cm": json_opt_f64(quantile_f64(&live_led_errs, 0.95)),
            "worst_led_err_pose": worst_led_err_pose,
            "led_err_median_cm": json_opt_f64(median_f64(&live_led_errs)),
            "r2_3d_min": json_opt_f64(live_r2_3d.iter().copied().reduce(f64::min)),
            "delta_r2_quad_min": live_min_dr2,
            "delta_r2_quad_median": json_opt_f64(median_f64(&live_delta_r2)),
            "huber_ratio_median": json_opt_f64(median_f64(&live_huber_ratios)),
            "nasal_err_ratio_median": json_opt_f64(median_f64(&live_nasal_ratios)),
        },
        "glossy_vinyl_tilted_70": {
            "attempted": tilted_attempted,
            "n": tilted_scored,
            "abstained": tilted_abstained,
            "delta_r2_quad_max": tilted_max_dr2,
            "delta_r2_quad_median": json_opt_f64(median_f64(&tilted_delta_r2)),
            "huber_ratio_median": json_opt_f64(median_f64(&tilted_huber)),
            "r2_3d_median": json_opt_f64(median_f64(&tilted_r2_3d)),
            "apcer_at_0_05": json_opt_f64(nf_apcer_tilted),
        },
        "curved_cylindrical_30": {
            "attempted": curved_attempted,
            "n": curved_scored,
            "abstained": curved_abstained,
            "delta_r2_quad_max": curved_max_dr2,
            "delta_r2_quad_median": json_opt_f64(median_f64(&curved_delta_r2)),
            "huber_ratio_median": json_opt_f64(median_f64(&curved_huber)),
            "apcer_at_0_05": json_opt_f64(nf_apcer_curved),
        },
        "noise_free_bpcer_live_at_0_05": json_opt_f64(nf_bpcer_live),
        "chin_occluder_exact_delta": chin_delta,
        "baked_flash_i3d": {
            "live_i3d_corr": json_opt_f64(live_i3d),
            "baked_flash_i3d_corr": json_opt_f64(baked_i3d),
        },
        "dual_led_symmetric_bezel": {
            "expected_cm": [0.0, -3.0],
            "recovered_cm": dual_res.and_then(|m| m.led_pos_cm),
            "err_cm": json_opt_f64(dual_led_err_cm),
        },
        "red_bleed_lcd": {
            "abstain_reason": rb_phot.and_then(|m| m.abstain_reason.map(|r| format!("{r:?}"))),
            "flat_active_field": rb_phot.map(|m| m.flat_active_field),
        },
        "fitzpatrick_sweep": {
            "noise_free_max_delta": fitz_nf_max_delta,
            "noisy_print_attempted": noisy_print_attempted,
            "noisy_print_scored": noisy_print_dr2.len(),
            "noisy_print_abstained": noisy_print_attempted.saturating_sub(noisy_print_dr2.len()),
            "dark_025_bpcer": json_opt_f64(fitz_025_bpcer),
            "dark_025_apcer": json_opt_f64(fitz_025_apcer),
            "noisy_print_max_dr2": max_noisy_print_dr2,
            "rows": fitz_noisy_rows,
        },
        "real_single_modality_nir": real_nir,
    })
}

// ---------------------------------------------------------------------------
// Gate 2.3: RGB+IR Stereo Correspondence & Projective PAD
// ---------------------------------------------------------------------------

enum StereoSurface {
    Genuine3D,
    Phone05x,
    FlatTilted { yaw_deg: f64, pitch_deg: f64 },
    ConcaveBent { depth_cm: f64 },
    Cylindrical { radius_cm: f64 },
    StaticScreen,
}

fn stereo_vertex_pos_rgb(
    v_w: [f64; 3],
    head_pose: &[[f64; 3]; 3],
    t_head_cm: [f64; 3],
    surface: &StereoSurface,
) -> [f64; 3] {
    match *surface {
        StereoSurface::Genuine3D => {
            let rp = mat3_mul_vec3(head_pose, v_w);
            [
                rp[0] + t_head_cm[0],
                rp[1] + t_head_cm[1],
                rp[2] + t_head_cm[2],
            ]
        }
        StereoSurface::Phone05x => {
            let rp = mat3_mul_vec3(head_pose, [v_w[0] * 0.5, v_w[1] * 0.5, -4.5]);
            let tz = t_head_cm[2] * 0.5;
            [rp[0] + t_head_cm[0] * 0.5, rp[1] + t_head_cm[1] * 0.5, tz]
        }
        StereoSurface::FlatTilted { yaw_deg, pitch_deg } => {
            let r_s = rot_zyx(yaw_deg, pitch_deg, 0.0);
            let p_flat = [v_w[0], v_w[1], 0.0];
            let rp = mat3_mul_vec3(&r_s, p_flat);
            [
                rp[0] + t_head_cm[0],
                rp[1] + t_head_cm[1],
                rp[2] + t_head_cm[2] - 4.5,
            ]
        }
        StereoSurface::ConcaveBent { depth_cm } => {
            let rn = (v_w[0] * v_w[0] + v_w[1] * v_w[1]).sqrt() / 7.5;
            let z_off = depth_cm * (1.0 - (rn * rn).min(1.0));
            [
                v_w[0] + t_head_cm[0],
                v_w[1] + t_head_cm[1],
                t_head_cm[2] - 4.5 + z_off,
            ]
        }
        StereoSurface::Cylindrical { radius_cm } => {
            let sin_a = (v_w[0] / radius_cm).clamp(-0.85, 0.85);
            let cos_a = (1.0 - sin_a * sin_a).sqrt();
            let z_off = radius_cm * (1.0 - cos_a);
            [
                v_w[0] + t_head_cm[0],
                v_w[1] + t_head_cm[1],
                t_head_cm[2] - 4.5 + z_off,
            ]
        }
        StereoSurface::StaticScreen => [
            v_w[0] + t_head_cm[0],
            v_w[1] + t_head_cm[1],
            t_head_cm[2] - 4.5,
        ],
    }
}

type ProjectedRigTuple = (
    Vec<(f32, f32)>,
    Vec<(f32, f32)>,
    Vec<[f64; 2]>,
    Vec<[f64; 2]>,
    f64,
);

type RenderedStereoPair = (Vec<f32>, Vec<f32>, Vec<(f32, f32)>, Vec<(f32, f32)>, f64);

fn project_rig_vertices(
    k_rgb: CameraIntrinsics,
    k_ir: CameraIntrinsics,
    r_rgb_to_ir: &[[f64; 3]; 3],
    t_rgb_to_ir: [f64; 3],
    head_yaw_deg: f64,
    t_head_cm: [f64; 3],
    surface: &StereoSurface,
) -> Option<ProjectedRigTuple> {
    let head_r = rot_zyx(head_yaw_deg, 0.0, 0.0);
    let mut rgb_lm = vec![(f32::NAN, f32::NAN); 478];
    let mut ir_lm = vec![(f32::NAN, f32::NAN); 478];
    let mut rgb_pts = Vec::with_capacity(RIGID_STEREO_VERTEX_COUNT);
    let mut ir_pts = Vec::with_capacity(RIGID_STEREO_VERTEX_COUNT);
    for v in &RIGID_STEREO_VERTICES {
        let p_rgb = stereo_vertex_pos_rgb(v.pos_w_cm, &head_r, t_head_cm, surface);
        let rp = mat3_mul_vec3(r_rgb_to_ir, p_rgb);
        let p_ir = [
            rp[0] + t_rgb_to_ir[0],
            rp[1] + t_rgb_to_ir[1],
            rp[2] + t_rgb_to_ir[2],
        ];
        let xr = project_pt(k_rgb, p_rgb)?;
        let xi = project_pt(k_ir, p_ir)?;
        rgb_lm[usize::from(v.id)] = (xr[0] as f32, xr[1] as f32);
        ir_lm[usize::from(v.id)] = (xi[0] as f32, xi[1] as f32);
        rgb_pts.push(xr);
        ir_pts.push(xi);
    }
    let lx = 0.5 * (f64::from(ir_lm[33].0) + f64::from(ir_lm[133].0));
    let ly = 0.5 * (f64::from(ir_lm[33].1) + f64::from(ir_lm[133].1));
    let rx = 0.5 * (f64::from(ir_lm[362].0) + f64::from(ir_lm[263].0));
    let ry = 0.5 * (f64::from(ir_lm[362].1) + f64::from(ir_lm[263].1));
    let iod_ir = (rx - lx).hypot(ry - ly);
    Some((rgb_lm, ir_lm, rgb_pts, ir_pts, iod_ir))
}

/// Render a physically projected contrast-inverted RGB+IR stereo pair with
/// high-gradient facial landmarks (brows, vertical nose bridge/wing edges, eyes,
/// cheek texture) so `extract_ngf_epipolar_matches` runs on real pixel buffers.
#[allow(clippy::too_many_arguments)]
fn render_textured_stereo_pair(
    rgb_w: u32,
    rgb_h: u32,
    ir_w: u32,
    ir_h: u32,
    k_rgb: CameraIntrinsics,
    k_ir: CameraIntrinsics,
    r_rgb_to_ir: &[[f64; 3]; 3],
    t_rgb_to_ir: [f64; 3],
    t_head_cm: [f64; 3],
    surface: &StereoSurface,
    rng: &mut SplitMix64,
) -> Option<RenderedStereoPair> {
    let head_r = rot_zyx(0.0, 0.0, 0.0);
    let (rgb_lm, ir_lm, _, _, iod_ir) = project_rig_vertices(
        k_rgb,
        k_ir,
        r_rgb_to_ir,
        t_rgb_to_ir,
        0.0,
        t_head_cm,
        surface,
    )?;

    // Build texture in canonical head coordinates (X_w, Y_w) so RGB and IR share exact 3D points.
    let head_texture = |xw: f64, yw: f64| -> f64 {
        let mut s = 0.55;
        // Sharp vertical nose bridge & lateral nasal walls (strong horizontal gradient for NGF!).
        let bridge_w = 0.45;
        s += 0.25
            * (-(xw * xw) / (bridge_w * bridge_w)).exp()
            * ((-((yw + 0.5) * (yw + 0.5)) / 9.0).exp());
        for sx in [-1.0_f64, 1.0_f64] {
            // Lateral nose sidewall vertical edges (high dI/dx along horizontal epipolar line).
            s -= 0.30 * (-((xw - sx * 1.15).powi(2) / 0.14 + (yw - 0.1).powi(2) / 4.5)).exp();
            // Eyes (dark ovals with bright iris edge).
            s -= 0.32 * (-((xw - sx * 3.1).powi(2) / 0.8 + (yw + 2.6).powi(2) / 0.32)).exp();
            // Vertical temple/brow edges for strong epipolar aperture energy.
            s -= 0.22 * (-((xw - sx * 4.5).powi(2) / 0.25 + (yw + 4.5).powi(2) / 1.5)).exp();
            // Fine cheek vertical ripple texture so reference-plane vertices localize cleanly.
            s += 0.16
                * (xw * 2.1).sin()
                * (yw * 0.9).cos()
                * (-((xw - sx * 3.3).powi(2) / 3.5 + (yw - 0.0).powi(2) / 4.0)).exp();
        }
        // Subtle forehead vertical texture.
        s += 0.18
            * (xw * 1.7).cos()
            * (yw * 0.7).sin()
            * (-(xw * xw) / 18.0 - (yw + 6.5).powi(2) / 3.5).exp();
        s.clamp(0.05, 0.95)
    };

    // Analytic 3D surface elevation z_w(x_w, y_w) for exact ray-surface intersection.
    let face_zw = |xw: f64, yw: f64| -> f64 {
        let base = -4.2;
        let nose = -3.3 * (-(xw * xw) / 1.15 - ((yw - 0.2) * (yw - 0.2)) / 6.2).exp();
        let cheek_drop = 0.04 * (xw * xw) + 0.015 * ((yw + 2.0) * (yw + 2.0));
        base + nose + cheek_drop.min(3.0)
    };
    let canon_to_cam_rgb = |xw: f64, yw: f64| -> [f64; 3] {
        let v_w = [xw, yw, face_zw(xw, yw)];
        stereo_vertex_pos_rgb(v_w, &head_r, t_head_cm, surface)
    };
    let render_view = |w: u32,
                       h: u32,
                       k: CameraIntrinsics,
                       is_ir: bool,
                       r_w: &[[f64; 3]; 3],
                       t_w: [f64; 3],
                       rng: &mut SplitMix64|
     -> Vec<f32> {
        let wu = w as usize;
        let hu = h as usize;
        let mut img = vec![0.12_f32; wu * hu];
        // Dense splatting of canonical head grid onto image plane using exact camera transform.
        let steps_x = 560usize;
        let steps_y = 680usize;
        for sy in 0..steps_y {
            let yw = -9.0 + 13.0 * (sy as f64 / (steps_y - 1) as f64);
            for sx in 0..steps_x {
                let xw = -7.0 + 14.0 * (sx as f64 / (steps_x - 1) as f64);
                let p_rgb = canon_to_cam_rgb(xw, yw);
                let rp = mat3_mul_vec3(r_w, p_rgb);
                let p_cam = [rp[0] + t_w[0], rp[1] + t_w[1], rp[2] + t_w[2]];
                let Some(uv) = project_pt(k, p_cam) else {
                    continue;
                };
                let ix = uv[0].round() as isize;
                let iy = uv[1].round() as isize;
                if ix < 0 || iy < 0 || (ix as usize) >= wu || (iy as usize) >= hu {
                    continue;
                }
                let tval = head_texture(xw, yw);
                // Contrast inversion between RGB and IR tests squared NGF invariance.
                let val = if is_ir { 1.0 - tval } else { tval };
                img[iy as usize * wu + ix as usize] = val as f32;
            }
        }
        // Fill tiny gaps from 3x3 neighbor averaging inside face box + gentle noise.
        let mut out = img.clone();
        for y in 1..(hu - 1) {
            for x in 1..(wu - 1) {
                let idx = y * wu + x;
                if img[idx] == 0.12_f32 {
                    let mut sum = 0.0_f32;
                    let mut cnt = 0usize;
                    for dy in -1isize..=1 {
                        for dx in -1isize..=1 {
                            let ni = (y as isize + dy) as usize * wu + (x as isize + dx) as usize;
                            if img[ni] != 0.12_f32 {
                                sum += img[ni];
                                cnt += 1;
                            }
                        }
                    }
                    if cnt >= 2 {
                        out[idx] = sum / cnt as f32;
                    }
                }
                out[idx] = (f64::from(out[idx]) + 0.004 * rng.next_normal()).clamp(0.0, 1.0) as f32;
            }
        }
        out
    };

    let r_id = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let rgb_luma = render_view(rgb_w, rgb_h, k_rgb, false, &r_id, [0.0, 0.0, 0.0], rng);
    let ir_luma = render_view(ir_w, ir_h, k_ir, true, r_rgb_to_ir, t_rgb_to_ir, rng);
    // Notice `face_zw` differs slightly from canonical mesh vertices; update vertex coords via ray surface.
    let mut rgb_lm_surf = rgb_lm;
    let mut ir_lm_surf = ir_lm;
    for v in &RIGID_STEREO_VERTICES {
        let p_rgb = canon_to_cam_rgb(v.pos_w_cm[0], v.pos_w_cm[1]);
        let rp = mat3_mul_vec3(r_rgb_to_ir, p_rgb);
        let p_ir = [
            rp[0] + t_rgb_to_ir[0],
            rp[1] + t_rgb_to_ir[1],
            rp[2] + t_rgb_to_ir[2],
        ];
        if let (Some(xr), Some(xi)) = (project_pt(k_rgb, p_rgb), project_pt(k_ir, p_ir)) {
            rgb_lm_surf[usize::from(v.id)] = (xr[0] as f32, xr[1] as f32);
            ir_lm_surf[usize::from(v.id)] = (xi[0] as f32, xi[1] as f32);
        }
    }
    let lx = 0.5 * (f64::from(ir_lm_surf[33].0) + f64::from(ir_lm_surf[133].0));
    let ly = 0.5 * (f64::from(ir_lm_surf[33].1) + f64::from(ir_lm_surf[133].1));
    let rx = 0.5 * (f64::from(ir_lm_surf[362].0) + f64::from(ir_lm_surf[263].0));
    let ry = 0.5 * (f64::from(ir_lm_surf[362].1) + f64::from(ir_lm_surf[263].1));
    let iod_ir_surf = (rx - lx).hypot(ry - ly);
    Some((
        rgb_luma,
        ir_luma,
        rgb_lm_surf,
        ir_lm_surf,
        if iod_ir_surf.is_finite() && iod_ir_surf > 1.0 {
            iod_ir_surf
        } else {
            iod_ir
        },
    ))
}

fn run_gate_stereo(seed: u64, nir_cache: Option<&NirDatasetCache>) -> Value {
    let mut rng = SplitMix64::new(seed ^ 0x2300);

    // 1. Branchless oriented_epipole_unit_dir continuity across e'_z in {-1e-3, 0, +1e-3}.
    let ep_axis_neg = oriented_epipole_unit_dir([1.0, 0.0, -1e-3], [170.0, 0.0]);
    let ep_axis_zero = oriented_epipole_unit_dir([1.0, 0.0, 0.0], [170.0, 0.0]);
    let ep_axis_pos = oriented_epipole_unit_dir([1.0, 0.0, 1e-3], [170.0, 0.0]);
    let ep_off_neg = oriented_epipole_unit_dir([1.0, 0.15, -1e-3], [170.0, 170.0]);
    let ep_off_zero = oriented_epipole_unit_dir([1.0, 0.15, 0.0], [170.0, 170.0]);
    let ep_off_pos = oriented_epipole_unit_dir([1.0, 0.15, 1e-3], [170.0, 170.0]);
    let ep_dot = |a: Option<[f64; 2]>, b: Option<[f64; 2]>| -> Option<f64> {
        let (a, b) = (a?, b?);
        Some(a[0] * b[0] + a[1] * b[1])
    };
    let dot_axis_neg_zero = ep_dot(ep_axis_neg, ep_axis_zero);
    let dot_axis_zero_pos = ep_dot(ep_axis_zero, ep_axis_pos);
    let dot_off_neg_zero = ep_dot(ep_off_neg, ep_off_zero);
    let dot_off_zero_pos = ep_dot(ep_off_zero, ep_off_pos);
    let epipole_cont_pass = dot_axis_neg_zero.is_some_and(|d| (d - 1.0).abs() < 1e-12)
        && dot_axis_zero_pos.is_some_and(|d| (d - 1.0).abs() < 1e-12)
        && dot_off_neg_zero.is_some_and(|d| d > 0.98)
        && dot_off_zero_pos.is_some_and(|d| d > 0.98);

    // 2. Heterogeneous rig calibration: 5-DoF Tz=0 & 7-DoF Sampson/Kanatani F.
    let mut calib_rows = Vec::new();
    let mut calib_pass = true;
    for (rig_name, ir_w, ir_h, ir_hfov) in [
        ("rgb1280x720_ir640x400", 640u32, 400u32, 55.0_f64),
        ("rgb1280x720_ir340x340", 340u32, 340u32, 55.0_f64),
    ] {
        let k_rgb = intrinsics_from_hfov(1280, 720, 70.0);
        let k_ir = intrinsics_from_hfov(ir_w, ir_h, ir_hfov);
        let gamma_true = k_ir.fx / k_rgb.fx;
        let omega_true = [0.025_f64, -0.020, 0.087]; // ~5 deg roll
        let r_true = rodrigues(omega_true);
        let theta_true_deg = 8.0_f64;
        let theta_true = theta_true_deg.to_radians();
        let baseline_cm = 2.0_f64; // 20 mm
        let t_true = [
            baseline_cm * theta_true.cos(),
            baseline_cm * theta_true.sin(),
            0.0,
        ];

        let mut pool_rgb = Vec::new();
        let mut pool_ir = Vec::new();
        let mut pool_hints = Vec::new();
        for &(tx, tz) in &[(-6.0_f64, 35.0_f64), (0.0, 50.0), (6.0, 70.0)] {
            if let Some((_, _, rp, ip, _)) = project_rig_vertices(
                k_rgb,
                k_ir,
                &r_true,
                t_true,
                0.0,
                [tx, 0.0, tz],
                &StereoSurface::Genuine3D,
            ) {
                for ((xr, xi), v) in rp.iter().zip(&ip).zip(&RIGID_STEREO_VERTICES) {
                    pool_rgb.push([
                        xr[0] + 0.12 * rng.next_normal(),
                        xr[1] + 0.12 * rng.next_normal(),
                    ]);
                    pool_ir.push([
                        xi[0] + 0.12 * rng.next_normal(),
                        xi[1] + 0.12 * rng.next_normal(),
                    ]);
                    pool_hints.push(-v.pos_w_cm[2]);
                }
            }
        }
        let fit_f = fit_fundamental_sampson_lm(&pool_rgb, &pool_ir, Some(&pool_hints));
        let fit_5 = fit_coplanar_extrinsics_tz0(
            &pool_rgb,
            &pool_ir,
            k_rgb,
            k_ir.cx,
            k_ir.cy,
            gamma_true * 0.97,
            None,
        );
        let axis_err_deg = fit_5.map(|c| {
            let dot =
                (c.t_unit[0] * theta_true.cos() + c.t_unit[1] * theta_true.sin()).clamp(-1.0, 1.0);
            dot.acos().to_degrees()
        });
        let gamma_rel_err = fit_5.map(|c| ((c.gamma_f - gamma_true) / gamma_true).abs());
        let eq_rgb: Vec<[f64; 2]> = pool_rgb
            .iter()
            .map(|&[u, v]| {
                [
                    gamma_true * (u - k_rgb.cx) + k_ir.cx,
                    gamma_true * (v - k_rgb.cy) + k_ir.cy,
                ]
            })
            .collect();
        let fit_f_eq = fit_fundamental_sampson_lm(&eq_rgb, &pool_ir, Some(&pool_hints));
        let gric_3d = fit_f_eq.and_then(|ff_eq| {
            let w_u = vec![1.0_f64; eq_rgb.len()];
            let h = fit_homography_irls(&eq_rgb, &pool_ir, &w_u)?;
            pooled_enrollment_torr_gric(&eq_rgb, &pool_ir, &ff_eq.f, &h, 0.25)
        });

        // Degenerate single-depth flat enrollment check.
        let (mut deg_rgb, mut deg_ir) = (Vec::new(), Vec::new());
        if let Some((_, _, rp, ip, _)) = project_rig_vertices(
            k_rgb,
            k_ir,
            &r_true,
            t_true,
            0.0,
            [0.0, 0.0, 50.0],
            &StereoSurface::StaticScreen,
        ) {
            for (xr, xi) in rp.iter().zip(&ip) {
                deg_rgb.push([
                    xr[0] + 0.12 * rng.next_normal(),
                    xr[1] + 0.12 * rng.next_normal(),
                ]);
                deg_ir.push([
                    xi[0] + 0.12 * rng.next_normal(),
                    xi[1] + 0.12 * rng.next_normal(),
                ]);
            }
        }
        let fit_f_deg = fit_fundamental_sampson_lm(&deg_rgb, &deg_ir, None);
        let deg_ok = fit_f_deg.is_some_and(|ff| ff.tier == CalibrationTier::TierABaselineAxis);
        let rig_ok = axis_err_deg.is_some_and(|e| e < 1.5)
            && gamma_rel_err.is_some_and(|e| e < 0.01)
            && fit_f.is_some_and(|ff| ff.tier == CalibrationTier::TierBProjective3D)
            && deg_ok;
        if !rig_ok {
            calib_pass = false;
        }
        calib_rows.push(json!({
            "rig": rig_name,
            "gamma_true": gamma_true,
            "gamma_est": json_opt_f64(fit_5.map(|c| c.gamma_f)),
            "gamma_rel_err": json_opt_f64(gamma_rel_err),
            "baseline_axis_err_deg": json_opt_f64(axis_err_deg),
            "f7_dlt_sampson_rms_px": json_opt_f64(fit_f.map(|x| x.dlt_sampson_rms_px)),
            "f7_lm_sampson_rms_px": json_opt_f64(fit_f.map(|x| x.sampson_rms_px)),
            "f7_lm_kanatani_rek_px": json_opt_f64(fit_f.map(|x| x.kanatani_rek_px)),
            "f7_dlt_s7_over_s8": json_opt_f64(fit_f.map(|x| x.dlt_s7_over_s8)),
            "f7_tier": fit_f.map(|x| format!("{:?}", x.tier)),
            "gric_3d_prefers_f": gric_3d.map(|g| g.prefers_fundamental),
            "gric_3d_margin": json_opt_f64(gric_3d.map(|g| g.margin_h_minus_f)),
            "degenerate_flat_s7_over_s8": json_opt_f64(fit_f_deg.map(|x| x.dlt_s7_over_s8)),
            "degenerate_flat_tier": fit_f_deg.map(|x| format!("{:?}", x.tier)),
            "pass": rig_ok,
        }));
    }

    // 3. Bulk scale (delta_0, kappa) separation on 0.5x phone spoof at b=5mm, Z=70cm, +-200px, +-20deg yaw.
    let k_rgb = intrinsics_from_hfov(1280, 720, 70.0);
    let k_ir = intrinsics_from_hfov(640, 400, 55.0);
    let r_id = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let b5_cm = 0.5_f64;
    let mut bulk_sep_rows = Vec::new();
    let mut bulk_pass = true;
    for toe_in_px in [-15.0_f64, 0.0, 15.0] {
        let mut enroll_obs = Vec::new();
        for &(tx, tz) in &[
            (-10.0_f64, 38.0_f64),
            (0.0, 45.0),
            (10.0, 55.0),
            (-5.0, 68.0),
            (5.0, 42.0),
        ] {
            if let Some((_, _, rp, ip, _)) = project_rig_vertices(
                k_rgb,
                k_ir,
                &r_id,
                [b5_cm, 0.0, 0.0],
                0.0,
                [tx, 0.0, tz],
                &StereoSurface::Genuine3D,
            ) {
                let (d_raw, _) =
                    compute_bulk_disparity_px(&rp, &ip, k_rgb, k_ir, &r_id, [1.0, 0.0, 0.0])
                        .unwrap_or((0.0, [1.0, 0.0]));
                let lx = 0.5 * (rp[0][0] + rp[1][0]);
                let iod = (rp[1][0] - rp[0][0]).hypot(rp[1][1] - rp[0][1]);
                // Use proper eye landmarks from canonical IDs via projection.
                let el = project_pt(k_rgb, [-3.15 + tx, -2.62, tz - 3.46]).unwrap_or([0.0, 0.0]);
                let er = project_pt(k_rgb, [3.15 + tx, -2.62, tz - 3.46]).unwrap_or([1.0, 0.0]);
                let _ = (lx, iod);
                enroll_obs.push(BulkScaleObservation {
                    face_center_rgb_x: 0.5 * (el[0] + er[0]),
                    iod_rgb_px: (er[0] - el[0]).hypot(er[1] - el[1]),
                    yaw_deg: Some(0.0),
                    d_meas_px: d_raw + toe_in_px,
                });
            }
        }
        let cal = fit_bulk_scale_model(&enroll_obs, k_rgb.cx, false);
        let (mut gen_ratios, mut spoof_ratios) = (Vec::new(), Vec::new());
        for off_x_px in [-200.0_f64, 0.0, 200.0] {
            for yaw_deg in [-20.0_f64, 0.0, 20.0] {
                for tz in [35.0_f64, 50.0, 70.0] {
                    let tx = off_x_px * tz / k_rgb.fx;
                    let r_h = rot_zyx(yaw_deg, 0.0, 0.0);
                    for (is_spoof, surf) in [
                        (false, StereoSurface::Genuine3D),
                        (true, StereoSurface::Phone05x),
                    ] {
                        let Some((_, _, rp, ip, _)) = project_rig_vertices(
                            k_rgb,
                            k_ir,
                            &r_id,
                            [b5_cm, 0.0, 0.0],
                            yaw_deg,
                            [tx, 0.0, tz],
                            &surf,
                        ) else {
                            continue;
                        };
                        let (d_raw, _) = compute_bulk_disparity_px(
                            &rp,
                            &ip,
                            k_rgb,
                            k_ir,
                            &r_id,
                            [1.0, 0.0, 0.0],
                        )
                        .unwrap_or((0.0, [1.0, 0.0]));
                        let scale_s = if is_spoof { 0.5 } else { 1.0 };
                        let p_el = stereo_vertex_pos_rgb(
                            [-3.15, -2.62, -3.46],
                            &r_h,
                            [tx, 0.0, tz],
                            &surf,
                        );
                        let p_er =
                            stereo_vertex_pos_rgb([3.15, -2.62, -3.46], &r_h, [tx, 0.0, tz], &surf);
                        let _ = scale_s;
                        let (Some(el), Some(er)) =
                            (project_pt(k_rgb, p_el), project_pt(k_rgb, p_er))
                        else {
                            continue;
                        };
                        let obs = BulkScaleObservation {
                            face_center_rgb_x: 0.5 * (el[0] + er[0]),
                            iod_rgb_px: (er[0] - el[0]).hypot(er[1] - el[1]),
                            yaw_deg: Some(yaw_deg),
                            d_meas_px: d_raw + toe_in_px + 0.15 * rng.next_normal(),
                        };
                        if let Some(ref c) = cal {
                            if let Some(ev) = evaluate_bulk_scale(c, &obs) {
                                if let Some(kr) = ev.kappa_ratio {
                                    if is_spoof {
                                        spoof_ratios.push(kr);
                                    } else {
                                        gen_ratios.push(kr);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let auc = roc_auc(&spoof_ratios, &gen_ratios);
        if auc.is_none_or(|a| a < 0.99) {
            bulk_pass = false;
        }
        bulk_sep_rows.push(json!({
            "toe_in_px": toe_in_px,
            "genuine_median": json_opt_f64(median_f64(&gen_ratios)),
            "phone_05x_median": json_opt_f64(median_f64(&spoof_ratios)),
            "auc": json_opt_f64(auc),
            "pass": auc.is_some_and(|a| a >= 0.99),
        }));
    }
    // Verify SingleDepthAnchor triggers when IOD span < 12%.
    let anchor_cal = fit_bulk_scale_model(
        &[
            BulkScaleObservation {
                face_center_rgb_x: 640.0,
                iod_rgb_px: 120.0,
                yaw_deg: Some(0.0),
                d_meas_px: 20.0,
            },
            BulkScaleObservation {
                face_center_rgb_x: 642.0,
                iod_rgb_px: 124.0,
                yaw_deg: Some(0.0),
                d_meas_px: 20.5,
            },
        ],
        640.0,
        false,
    );
    let anchor_ok = matches!(
        anchor_cal,
        Some(BulkScaleCalibration::SingleDepthAnchor { .. })
    );

    // 4. DualFaceMesh (with synthetic neural bias + noise) vs RgbMasterNgfEpipolar on rendered pairs.
    let mut dual_auc_rows = Vec::new();
    let mut ngf_auc_rows = Vec::new();
    let mut relief_pass = true;
    for &(b_mm, tz_cm) in &[
        (10.0_f64, 35.0_f64),
        (10.0, 50.0),
        (15.0, 50.0),
        (25.0, 50.0),
    ] {
        let b_cm = b_mm * 0.1;
        let r_roll = rot_zyx(0.0, 0.0, 5.0);
        let mut gen_s = Vec::new();
        let mut gen_bic = Vec::new();
        let mut spoof_s = Vec::new();
        let mut spoof_bic = Vec::new();
        let mut ngf_gen_s = Vec::new();
        let mut ngf_spoof_s = Vec::new();
        let mut ngf_match_counts = Vec::new();

        for trial in 0..16 {
            let yaw = -15.0 + 30.0 * ((trial % 5) as f64 / 4.0);
            let tx = -4.0 + 8.0 * ((trial / 5) as f64 / 3.0);
            let pose = make_pose(yaw as f32, 0.0, 0.0, [tx as f32, 0.0, tz_cm as f32]);
            let surfs = [
                (true, StereoSurface::Genuine3D),
                (
                    false,
                    StereoSurface::FlatTilted {
                        yaw_deg: 20.0,
                        pitch_deg: -15.0,
                    },
                ),
                (false, StereoSurface::ConcaveBent { depth_cm: 1.5 }),
                (false, StereoSurface::Cylindrical { radius_cm: 14.0 }),
                (false, StereoSurface::StaticScreen),
            ];
            for (is_gen, surf) in surfs {
                if let Some((rlm, mut ilm, _, _, iod_ir)) = project_rig_vertices(
                    k_rgb,
                    k_ir,
                    &r_roll,
                    [b_cm, 0.0, 0.0],
                    yaw,
                    [tx, 0.0, tz_cm],
                    &surf,
                ) {
                    // Add realistic noise + controlled 0.35 px synthetic cross-spectral neural nose bias.
                    for v in &RIGID_STEREO_VERTICES {
                        let idx = usize::from(v.id);
                        let bias = if !v.is_reference_plane { 0.35 } else { 0.0 };
                        ilm[idx].0 += (bias + 0.35 * rng.next_normal()) as f32;
                        ilm[idx].1 += (0.35 * rng.next_normal()) as f32;
                    }
                    let matches = extract_dual_mesh_matches(&rlm, &ilm, Some(&pose));
                    let ep = EpipoleDirection::UnitDir([1.0, 0.0]);
                    let m = evaluate_plane_plus_parallax(&matches, ep, iod_ir, Some(&pose), None);
                    if let (Some(sr), Some(bic)) = (m.s_relief, m.delta_bic_pp) {
                        if is_gen {
                            gen_s.push(sr);
                            gen_bic.push(bic);
                        } else {
                            spoof_s.push(sr);
                            spoof_bic.push(bic);
                        }
                    }
                }
            }
        }

        // Run actual RgbMasterNgfEpipolar on contrast-inverted rendered 1280x720 RGB vs 640x400 IR.
        let r_ngf = rot_zyx(0.0, 0.0, 4.0);
        for (is_gen, surf) in [
            (true, StereoSurface::Genuine3D),
            (true, StereoSurface::Genuine3D),
            (
                false,
                StereoSurface::FlatTilted {
                    yaw_deg: 20.0,
                    pitch_deg: -12.0,
                },
            ),
            (false, StereoSurface::ConcaveBent { depth_cm: 1.5 }),
            (false, StereoSurface::Cylindrical { radius_cm: 14.0 }),
            (false, StereoSurface::StaticScreen),
        ] {
            if let Some((rgb_luma, ir_luma, rlm, ilm, iod_ir)) = render_textured_stereo_pair(
                1280,
                720,
                640,
                400,
                k_rgb,
                k_ir,
                &r_ngf,
                [b_cm, 0.0, 0.0],
                [0.0, 0.0, tz_cm],
                &surf,
                &mut rng,
            ) {
                let ids5 = [33usize, 263, 4, 205, 425];
                let src5: Vec<(f32, f32)> = ids5.iter().map(|&i| rlm[i]).collect();
                let dst5: Vec<(f32, f32)> = ids5.iter().map(|&i| ilm[i]).collect();
                if let Some(seed_aff) = estimate_similarity(&src5, &dst5) {
                    let ep = EpipoleDirection::UnitDir([1.0, 0.0]);
                    let pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, tz_cm as f32]);
                    let ngf_m = extract_ngf_epipolar_matches(
                        &rgb_luma,
                        1280,
                        720,
                        &ir_luma,
                        640,
                        400,
                        &rlm,
                        &seed_aff,
                        ep,
                        Some(&pose),
                        NgfMatchConfig::default(),
                    );
                    ngf_match_counts.push(ngf_m.len() as f64);
                    let rm = evaluate_plane_plus_parallax(&ngf_m, ep, iod_ir, Some(&pose), None);
                    if let Some(sr) = rm.s_relief {
                        if is_gen {
                            ngf_gen_s.push(sr);
                        } else {
                            ngf_spoof_s.push(sr);
                        }
                    }
                }
            }
        }

        let auc_s = roc_auc(&gen_s, &spoof_s);
        let auc_bic = roc_auc(&gen_bic, &spoof_bic);
        let auc_ngf = roc_auc(&ngf_gen_s, &ngf_spoof_s);
        if b_mm >= 10.0
            && tz_cm <= 50.0
            && (auc_s.is_none_or(|a| a < 0.99)
                || auc_bic.is_none_or(|a| a < 0.99)
                || auc_ngf.is_none_or(|a| a < 0.99))
        {
            relief_pass = false;
        }
        dual_auc_rows.push(json!({
            "b_mm": b_mm,
            "z_cm": tz_cm,
            "gen_s_median": json_opt_f64(median_f64(&gen_s)),
            "spoof_s_median": json_opt_f64(median_f64(&spoof_s)),
            "auc_s_relief": json_opt_f64(auc_s),
            "auc_delta_bic_pp": json_opt_f64(auc_bic),
        }));
        ngf_auc_rows.push(json!({
            "b_mm": b_mm,
            "z_cm": tz_cm,
            "matches_median": json_opt_f64(median_f64(&ngf_match_counts)),
            "gen_s_median": json_opt_f64(median_f64(&ngf_gen_s)),
            "spoof_s_median": json_opt_f64(median_f64(&ngf_spoof_s)),
            "auc_s_relief": json_opt_f64(auc_ngf),
        }));
    }

    // 5. Coaxial / sub-threshold baseline abstention (b = 0, 2 mm).
    let coaxial_matches = project_rig_vertices(
        k_rgb,
        k_ir,
        &r_id,
        [0.0, 0.0, 0.0],
        0.0,
        [0.0, 0.0, 50.0],
        &StereoSurface::Genuine3D,
    )
    .map(|(rlm, ilm, _, _, iod_ir)| {
        let m = extract_dual_mesh_matches(&rlm, &ilm, None);
        evaluate_plane_plus_parallax(
            &m,
            EpipoleDirection::UnitDir([1.0, 0.0]),
            iod_ir,
            None,
            Some(0.5),
        )
    });
    let coaxial_abstain_ok = coaxial_matches
        .is_some_and(|m| m.abstain_reason == Some(StereoAbstainReason::SubThresholdBaseline));

    // 6. Single-modality consecutive-frame (t vs t+1) repeatability on oulu_casia_nir/NI.
    let consec_report = nir_cache.map(|c| {
        let mut disp_px_all = Vec::new();
        let mut disp_iod_all = Vec::new();
        let mut yaw_jit = Vec::new();
        let mut pitch_jit = Vec::new();
        let mut roll_jit = Vec::new();
        let mut sigma_perp_all = Vec::new();
        let mut used_pairs = 0usize;
        for (_s, o0, o1) in &c.oulu_consec_pairs {
            let (Some(lm0), Some(lm1), Some(iod)) = (
                o0.mesh_landmarks.as_deref(),
                o1.mesh_landmarks.as_deref(),
                o0.iod_px,
            ) else {
                continue;
            };
            used_pairs += 1;
            let mut pair_disps = Vec::with_capacity(RIGID_STEREO_VERTEX_COUNT);
            for v in &RIGID_STEREO_VERTICES {
                let idx = usize::from(v.id);
                let d = (f64::from(lm1[idx].0) - f64::from(lm0[idx].0))
                    .hypot(f64::from(lm1[idx].1) - f64::from(lm0[idx].1));
                if d.is_finite() {
                    pair_disps.push(d);
                }
            }
            if let Some(md) = median_f64(&pair_disps) {
                disp_px_all.push(md);
                disp_iod_all.push(md / iod);
            }
            if let (Some(p0), Some(p1)) = (o0.pose, o1.pose) {
                yaw_jit.push(f64::from((p1.yaw_deg - p0.yaw_deg).abs()));
                pitch_jit.push(f64::from((p1.pitch_deg - p0.pitch_deg).abs()));
                roll_jit.push(f64::from((p1.roll_deg - p0.roll_deg).abs()));
            }
            let dm = extract_dual_mesh_matches(lm0, lm1, o0.pose.as_ref());
            let rm = evaluate_plane_plus_parallax(
                &dm,
                EpipoleDirection::UnitDir([1.0, 0.0]),
                iod,
                o0.pose.as_ref(),
                None,
            );
            if let Some(sp) = rm.sigma_perp_px {
                sigma_perp_all.push(sp);
            }
        }
        json!({
            "attempted_pairs": c.oulu_consec_pairs.len(),
            "valid_pairs": used_pairs,
            "strictly_single_modality_ni": true,
            "vertex_disp_median_px": json_opt_f64(median_f64(&disp_px_all)),
            "vertex_disp_p90_px": json_opt_f64(quantile_f64(&disp_px_all, 0.90)),
            "vertex_disp_iod_frac_median": json_opt_f64(median_f64(&disp_iod_all)),
            "yaw_jitter_median_deg": json_opt_f64(median_f64(&yaw_jit)),
            "pitch_jitter_median_deg": json_opt_f64(median_f64(&pitch_jit)),
            "roll_jitter_median_deg": json_opt_f64(median_f64(&roll_jit)),
            "sigma_perp_median_px": json_opt_f64(median_f64(&sigma_perp_all)),
        })
    });

    let overall_pass = epipole_cont_pass
        && calib_pass
        && bulk_pass
        && anchor_ok
        && relief_pass
        && coaxial_abstain_ok;

    json!({
        "gate": "2.3_stereo",
        "pass": overall_pass,
        "epipole_branchless_continuity": {
            "dot_axis_neg_zero": json_opt_f64(dot_axis_neg_zero),
            "dot_axis_zero_pos": json_opt_f64(dot_axis_zero_pos),
            "dot_off_neg_zero": json_opt_f64(dot_off_neg_zero),
            "dot_off_zero_pos": json_opt_f64(dot_off_zero_pos),
            "pass": epipole_cont_pass,
        },
        "heterogeneous_rig_calibration": calib_rows,
        "bulk_scale_phone_05x_b5mm": bulk_sep_rows,
        "single_depth_anchor_fallback": anchor_ok,
        "dual_face_mesh_relief": dual_auc_rows,
        "rgb_master_ngf_epipolar_relief": ngf_auc_rows,
        "coaxial_baseline_abstain": {
            "abstain_reason": coaxial_matches.and_then(|m| m.abstain_reason.map(|r| format!("{r:?}"))),
            "pass": coaxial_abstain_ok,
        },
        "oulu_ni_consecutive_frame_repeatability": consec_report,
    })
}

// ---------------------------------------------------------------------------
// Gate 2.4: flat_cross Graduation
// ---------------------------------------------------------------------------

fn encode_raw_snapshot(
    upright_vals: &[u16],
    uw: u32,
    uh: u32,
    pixel: RawIrPixelFormat,
    rotation: SensorRotation,
) -> RawIrFrameSnapshot {
    let (raw_w, raw_h) = match rotation {
        SensorRotation::Deg0 | SensorRotation::Deg180 => (uw, uh),
        SensorRotation::Deg90 | SensorRotation::Deg270 => (uh, uw),
    };
    let rwu = raw_w as usize;
    let rhu = raw_h as usize;
    let uwu = uw as usize;
    let uhu = uh as usize;
    let mut sensor = vec![0u16; rwu * rhu];
    for y in 0..uhu {
        for x in 0..uwu {
            let (sx, sy) = match rotation {
                SensorRotation::Deg0 => (x, y),
                SensorRotation::Deg90 => (uhu - 1 - y, x),
                SensorRotation::Deg180 => (uwu - 1 - x, uhu - 1 - y),
                SensorRotation::Deg270 => (y, uwu - 1 - x),
            };
            sensor[sy * rwu + sx] = upright_vals[y * uwu + x];
        }
    }
    match pixel {
        RawIrPixelFormat::Grey8 => RawIrFrameSnapshot {
            payload: sensor.iter().map(|&v| v.min(255) as u8).collect(),
            pixel,
            width: raw_w,
            height: raw_h,
            stride_bytes: rwu,
        },
        RawIrPixelFormat::Nv12Luma => {
            let mut payload = vec![128u8; rwu * rhu * 3 / 2];
            for (i, &v) in sensor.iter().enumerate() {
                payload[i] = v.min(255) as u8;
            }
            RawIrFrameSnapshot {
                payload,
                pixel,
                width: raw_w,
                height: raw_h,
                stride_bytes: rwu,
            }
        }
        RawIrPixelFormat::YuyvLuma => {
            let mut payload = vec![128u8; rwu * rhu * 2];
            for (i, &v) in sensor.iter().enumerate() {
                payload[i * 2] = v.min(255) as u8;
            }
            RawIrFrameSnapshot {
                payload,
                pixel,
                width: raw_w,
                height: raw_h,
                stride_bytes: rwu * 2,
            }
        }
        RawIrPixelFormat::Grey16 | RawIrPixelFormat::MjpgLuma => {
            let mut payload = Vec::with_capacity(rwu * rhu * 2);
            for &v in &sensor {
                payload.extend_from_slice(&v.to_le_bytes());
            }
            RawIrFrameSnapshot {
                payload,
                pixel: RawIrPixelFormat::Grey16,
                width: raw_w,
                height: raw_h,
                stride_bytes: rwu * 2,
            }
        }
    }
}

fn summarize_real_flat_cross(obs: &[RealNirFrameObs], dataset_label: &str) -> Value {
    let evals: Vec<&RealNirFrameObs> = obs
        .iter()
        .filter(|o| o.flat_cross_washout.is_some())
        .collect();
    let unclipped: Vec<&RealNirFrameObs> = evals
        .iter()
        .copied()
        .filter(|o| o.max_byte < 254 && o.face_max_byte < 254)
        .collect();
    let clipped: Vec<&RealNirFrameObs> = evals
        .iter()
        .copied()
        .filter(|o| o.max_byte >= 254 || o.face_max_byte >= 254)
        .collect();
    let unclipped_flagged: Vec<&RealNirFrameObs> = unclipped
        .iter()
        .copied()
        .filter(|o| o.flat_cross_washout == Some(true))
        .collect();
    let clipped_flagged = clipped
        .iter()
        .filter(|o| o.flat_cross_washout == Some(true))
        .count();
    let backlight_flagged = evals
        .iter()
        .filter(|o| o.flat_cross_backlight == Some(true))
        .count();
    let unclipped_fp_rate = if unclipped.is_empty() {
        f64::NAN
    } else {
        unclipped_flagged.len() as f64 / unclipped.len() as f64
    };
    let examples: Vec<Value> = unclipped_flagged
        .iter()
        .take(5)
        .map(|o| {
            json!({
                "path": o.path_name,
                "group": o.lighting_or_group,
                "frame_max": o.max_byte,
                "face_max": o.face_max_byte,
                "tight_bright_frac": json_opt_f64(o.flat_cross_bright_frac),
                "tight_dark_frac": json_opt_f64(o.flat_cross_dark_frac),
            })
        })
        .collect();
    json!({
        "dataset": dataset_label,
        "evaluated": evals.len(),
        "unclipped_count": unclipped.len(),
        "unclipped_washout_flagged": unclipped_flagged.len(),
        "unclipped_false_washout_rate": json_opt_f64(unclipped_fp_rate.is_finite().then_some(unclipped_fp_rate)),
        "clipped_present_count": clipped.len(),
        "clipped_present_washout_flagged": clipped_flagged,
        "extended_backlight_flagged": backlight_flagged,
        "unclipped_flagged_examples": examples,
    })
}

fn run_gate_flat_cross(seed: u64, nir_cache: Option<&NirDatasetCache>) -> Value {
    let mut rng = SplitMix64::new(seed ^ 0x2400);
    let (uw, uh) = (160u32, 120u32);
    let bbox = [40.0_f32, 20.0, 120.0, 100.0];
    let lm = [
        [62.0_f32, 48.0],
        [98.0, 48.0],
        [80.0, 64.0],
        [66.0, 82.0],
        [94.0, 82.0],
    ];
    let formats = [
        ("grey8_235", RawIrPixelFormat::Grey8, 235u16),
        ("grey8_255", RawIrPixelFormat::Grey8, 255u16),
        ("grey16_10bit", RawIrPixelFormat::Grey16, 1023u16),
        ("grey16_12bit", RawIrPixelFormat::Grey16, 4095u16),
        ("grey16_16bit", RawIrPixelFormat::Grey16, 65535u16),
        ("yuyv_235", RawIrPixelFormat::YuyvLuma, 235u16),
        ("yuyv_255", RawIrPixelFormat::YuyvLuma, 255u16),
        ("nv12_235", RawIrPixelFormat::Nv12Luma, 235u16),
        ("nv12_255", RawIrPixelFormat::Nv12Luma, 255u16),
    ];
    let rotations = [
        SensorRotation::Deg0,
        SensorRotation::Deg90,
        SensorRotation::Deg180,
        SensorRotation::Deg270,
    ];

    let mut total_checks = 0usize;
    let mut agreed_checks = 0usize;
    let mut glint_total = 0usize;
    let mut glint_fp = 0usize;

    for scene in ["smooth", "washout_15pct", "washout_30pct", "glasses_glint"] {
        let expect_flag = scene.starts_with("washout_");
        for &(_fname, fmt, rail) in &formats {
            for &rot in &rotations {
                let mut vals = vec![0u16; (uw * uh) as usize];
                for y in 0..uh as usize {
                    for x in 0..uw as usize {
                        let base =
                            0.35 + 0.12 * (x as f64 * 0.08).sin() + 0.08 * (y as f64 * 0.09).cos();
                        // Deterministic fine texture prevents accidental unclipped flat crosses.
                        let jitter = 0.015 * rng.next_normal();
                        let mut v =
                            ((base + jitter).clamp(0.05, 0.85) * f64::from(rail)).round() as u16;
                        let is_clip = (scene == "washout_15pct"
                            && (46..80).contains(&x)
                            && (22..50).contains(&y))
                            || (scene == "washout_30pct"
                                && (44..116).contains(&x)
                                && (22..52).contains(&y))
                            || (scene == "glasses_glint"
                                && (((56..66).contains(&x) && (44..52).contains(&y))
                                    || ((92..102).contains(&x) && (44..52).contains(&y))));
                        if is_clip {
                            v = rail;
                        }
                        vals[y * uw as usize + x] = v;
                    }
                }
                let snap = encode_raw_snapshot(&vals, uw, uh, fmt, rot);
                let fc = evaluate_oriented_flat_cross_saturation(&snap, &bbox, &lm, rot);
                total_checks += 1;
                if fc.is_some_and(|r| r.tight_washout_flagged == expect_flag) {
                    agreed_checks += 1;
                }
                if scene == "glasses_glint" {
                    glint_total += 1;
                    if fc.is_some_and(|r| r.tight_washout_flagged) {
                        glint_fp += 1;
                    }
                }
            }
        }
    }

    let synth_agreement = agreed_checks as f64 / total_checks.max(1) as f64;
    let glint_fp_rate = glint_fp as f64 / glint_total.max(1) as f64;

    let oulu_fc = nir_cache.map(|c| summarize_real_flat_cross(&c.oulu_obs, "oulu_casia_nir/NI"));
    let cbsr_fc = nir_cache.map(|c| summarize_real_flat_cross(&c.cbsr_obs, "cbsr_nir"));
    let real_ok = match (oulu_fc.as_ref(), cbsr_fc.as_ref()) {
        (Some(o), Some(cb)) => {
            let o_cnt = o
                .get("unclipped_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let c_cnt = cb
                .get("unclipped_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let o_rate = o
                .get("unclipped_false_washout_rate")
                .and_then(|v| v.as_f64());
            let c_rate = cb
                .get("unclipped_false_washout_rate")
                .and_then(|v| v.as_f64());
            o_cnt > 0
                && c_cnt > 0
                && o_rate.is_some_and(|r| r < 0.01)
                && c_rate.is_some_and(|r| r < 0.01)
        }
        _ => true,
    };

    json!({
        "gate": "2.4_flat_cross",
        "pass": synth_agreement >= 0.98 && glint_fp_rate < 0.01 && real_ok,
        "synthetic_cross_format_rotation": {
            "total_checks": total_checks,
            "agreed_checks": agreed_checks,
            "agreement_rate": synth_agreement,
            "glasses_glint_trials": glint_total,
            "glasses_glint_false_washout": glint_fp,
            "glasses_glint_false_washout_rate": glint_fp_rate,
        },
        "real_oulu_casia_nir_ni": oulu_fc,
        "real_cbsr_nir": cbsr_fc,
    })
}

// ---------------------------------------------------------------------------
// Gate 2.5: Failure-Mode Hygiene, Latency, RGB Mesh Coverage & Pad-Results
// ---------------------------------------------------------------------------

fn check_pad_results_consistency(repo_root: &Path) -> Result<Value, String> {
    let load_jsonl = |rel: &str| -> Result<Vec<Value>, String> {
        let path = repo_root.join(rel);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(t)
                .map_err(|e| format!("{}:{}: {e}", path.display(), i + 1))?;
            out.push(v);
        }
        Ok(out)
    };

    let relief = load_jsonl("docs/pad-results/2026-08-04-landmark-relief.jsonl")?;
    let ambient = load_jsonl("docs/pad-results/2026-08-04-ambient.jsonl")?;

    let mut face_cc = Vec::new();
    let mut face_fc = Vec::new();
    let mut print_cc = Vec::new();
    let mut print_fc = Vec::new();
    for rec in &relief {
        let cond = rec.get("condition").and_then(|v| v.as_str()).unwrap_or("");
        let cheek = rec
            .get("cheek")
            .and_then(|v| v.as_f64())
            .unwrap_or(f64::NAN);
        let fore = rec
            .get("forehead")
            .and_then(|v| v.as_f64())
            .unwrap_or(f64::NAN);
        let chin = rec.get("chin").and_then(|v| v.as_f64()).unwrap_or(f64::NAN);
        if chin <= 0.0 || !cheek.is_finite() || !fore.is_finite() {
            continue;
        }
        if cond.starts_with("face_") {
            face_cc.push(cheek / chin);
            face_fc.push(fore / chin);
        } else {
            print_cc.push(cheek / chin);
            print_fc.push(fore / chin);
        }
    }

    let mut amb_on_fore = Vec::new();
    let mut amb_off_fore = Vec::new();
    let mut amb_on_chin = Vec::new();
    let mut amb_off_chin = Vec::new();
    for rec in &ambient {
        let em = rec.get("emitter").and_then(|v| v.as_str()).unwrap_or("");
        let fore = rec
            .get("forehead")
            .and_then(|v| v.as_f64())
            .unwrap_or(f64::NAN);
        let chin = rec.get("chin").and_then(|v| v.as_f64()).unwrap_or(f64::NAN);
        if em == "on" {
            amb_on_fore.push(fore);
            amb_on_chin.push(chin);
        } else if em == "off" {
            amb_off_fore.push(fore);
            amb_off_chin.push(chin);
        }
    }

    let min_of = |v: &[f64]| v.iter().copied().reduce(f64::min);
    let max_of = |v: &[f64]| v.iter().copied().reduce(f64::max);
    let face_cc_min = min_of(&face_cc);
    let print_cc_max = max_of(&print_cc);
    let counts_match = relief.len() == 462 && ambient.len() == 40;
    Ok(json!({
        "landmark_relief_rows": relief.len(),
        "ambient_rows": ambient.len(),
        "counts_match_docs": counts_match,
        "face_cheek_over_chin_min": json_opt_f64(face_cc_min),
        "face_cheek_over_chin_max": json_opt_f64(max_of(&face_cc)),
        "print_cheek_over_chin_min": json_opt_f64(min_of(&print_cc)),
        "print_cheek_over_chin_max": json_opt_f64(print_cc_max),
        "face_forehead_over_chin_min": json_opt_f64(min_of(&face_fc)),
        "face_forehead_over_chin_max": json_opt_f64(max_of(&face_fc)),
        "print_forehead_over_chin_min": json_opt_f64(min_of(&print_fc)),
        "print_forehead_over_chin_max": json_opt_f64(max_of(&print_fc)),
        "ambient_on_forehead_median": json_opt_f64(median_f64(&amb_on_fore)),
        "ambient_off_forehead_median": json_opt_f64(median_f64(&amb_off_fore)),
        "ambient_on_chin_median": json_opt_f64(median_f64(&amb_on_chin)),
        "ambient_off_chin_median": json_opt_f64(median_f64(&amb_off_chin)),
    }))
}

fn eval_rgb_dataset_coverage(
    models: &mut Models,
    paths: &[(String, PathBuf)],
    label: &str,
) -> Result<Value, String> {
    let mut det_ok = 0usize;
    let mut mesh_ok = 0usize;
    let mut pose_ok = 0usize;
    let mut mesh_ms = Vec::new();
    for (_cls, p) in paths {
        let img = load_image(p)?;
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        let top = models.det.detect(&view).ok().and_then(|dets| {
            dets.into_iter()
                .filter(detection_is_finite)
                .max_by(|a, b| a.score.total_cmp(&b.score))
        });
        let Some(det) = top else {
            continue;
        };
        det_ok += 1;
        let t0 = Instant::now();
        let lm = models.mesh.landmarks(&view, &det.bbox, MESH_MARGIN).ok();
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if let Some(lm_v) = lm {
            mesh_ok += 1;
            mesh_ms.push(dt_ms);
            if solve_odlt_lost(&lm_v, img.width, img.height, None).is_some() {
                pose_ok += 1;
            }
        }
    }
    Ok(json!({
        "dataset": label,
        "sampled": paths.len(),
        "det_ok": det_ok,
        "mesh_ok": mesh_ok,
        "pose_ok": pose_ok,
        "mesh_ms_median": json_opt_f64(median_f64(&mesh_ms)),
        "mesh_ms_p95": json_opt_f64(quantile_f64(&mesh_ms, 0.95)),
    }))
}

fn run_gate_hygiene(
    seed: u64,
    datasets_root: &Path,
    repo_root: &Path,
    models: &mut Models,
) -> Result<Value, String> {
    let mut rng = SplitMix64::new(seed ^ 0x2500);

    // 1. Fail-closed pathology matrix across Tracks 2.1, 2.2, 2.3.
    let mut path_checks = Vec::new();
    let mut permissive_failures = 0usize;
    let mut record = |name: &str, failed_closed: bool| {
        if !failed_closed {
            permissive_failures += 1;
        }
        path_checks.push(json!({ "case": name, "failed_closed": failed_closed }));
    };

    let lut = InverseCrfLut::new(InverseCrfModel::Linear, CodeRange::Full0To255, 0.0);
    let base_ctx = StrobeDemodContext {
        width: 32,
        height: 32,
        face_bbox: [4.0, 4.0, 28.0, 28.0],
        lut,
        white_level: Some(255),
        grey16_shift: None,
        flat_cross_tight_washout: false,
        metadata_inverted: false,
        max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
    };
    let px32 = vec![120u8; 32 * 32];
    fn mk_f<'a>(
        pixels: &'a [u8],
        ill: BurstIllumination,
        ts: u64,
        epoch: u64,
        disc: bool,
    ) -> BurstFrameInput<'a> {
        BurstFrameInput {
            pixels,
            illumination: ill,
            capture_stats: None,
            timestamp_us: ts,
            stream_epoch: epoch,
            discontinuity: disc,
            timestamp_source_id: 1,
            plateau_mask: None,
            is_gate_frame: true,
            centroids: None,
        }
    }
    record(
        "rad_empty_burst",
        demodulate_strobe_burst(&[], &base_ctx)
            .quality
            .abstain_reason
            .is_some(),
    );
    record(
        "rad_zero_dims",
        demodulate_strobe_burst(
            &[mk_f(&px32, BurstIllumination::Lit, 1, 1, false)],
            &StrobeDemodContext {
                width: 0,
                ..base_ctx
            },
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_nan_bbox",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 1000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 2000, 1, false),
            ],
            &StrobeDemodContext {
                face_bbox: [f32::NAN; 4],
                ..base_ctx
            },
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_inverted_bbox",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 1000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 2000, 1, false),
            ],
            &StrobeDemodContext {
                face_bbox: [28.0, 28.0, 4.0, 4.0],
                ..base_ctx
            },
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_inverted_metadata",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 1000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 2000, 1, false),
            ],
            &StrobeDemodContext {
                metadata_inverted: true,
                ..base_ctx
            },
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_non_monotonic_ts",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 2000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 1000, 1, false),
            ],
            &base_ctx,
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_mismatched_epoch",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 1000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 2000, 2, false),
            ],
            &base_ctx,
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_discontinuity",
        demodulate_strobe_burst(
            &[
                mk_f(&px32, BurstIllumination::Lit, 1000, 1, false),
                mk_f(&px32, BurstIllumination::Dark, 2000, 1, true),
            ],
            &base_ctx,
        )
        .quality
        .abstain_reason
        .is_some(),
    );
    record(
        "rad_extreme_exposure_transient",
        demodulate_strobe_burst(
            &[
                BurstFrameInput {
                    capture_stats: Some(BurstCaptureStats {
                        exposure_time_100ns: Some(100_000),
                        iso_speed: Some(100),
                    }),
                    ..mk_f(&px32, BurstIllumination::Lit, 1000, 1, false)
                },
                BurstFrameInput {
                    capture_stats: Some(BurstCaptureStats {
                        exposure_time_100ns: Some(1_000_000),
                        iso_speed: Some(100),
                    }),
                    ..mk_f(&px32, BurstIllumination::Dark, 2000, 1, false)
                },
            ],
            &base_ctx,
        )
        .quality
        .abstain_reason
        .is_some(),
    );

    // Track 2.2 pathologies.
    let valid_scene = render_photometry_scene(
        make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]),
        &[[4.0, -3.0, 0.0]],
        1_100.0,
        1.0,
        0.0,
        &|_, _, _, r| r,
        false,
        None,
    )
    .ok_or_else(|| "failed to build hygiene photometry scene".to_string())?;
    let pcfg = MeshPhotometryConfig::default();
    let nan_pose = make_pose(f32::NAN, 0.0, 0.0, [0.0, 0.0, 50.0]);
    let behind_pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, -20.0]);
    let offframe_lm = vec![(-500.0_f32, -500.0_f32); 478];
    let collapsed_lm = vec![(100.0_f32, 100.0_f32); 478];
    let nan_lm = vec![(f32::NAN, f32::NAN); 478];
    let mut nan_rad = valid_scene.rad.clone();
    for v in &mut nan_rad.active_delta_l {
        *v = f32::NAN;
    }
    record(
        "phot_nan_pose",
        evaluate_mesh_photometry(
            &valid_scene.rad,
            &nan_pose,
            IrSamplingSource::IrNativeMesh(&valid_scene.ir_landmarks),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "phot_behind_camera_pose",
        evaluate_mesh_photometry(
            &valid_scene.rad,
            &behind_pose,
            IrSamplingSource::IrNativeMesh(&valid_scene.ir_landmarks),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "phot_offframe_landmarks",
        evaluate_mesh_photometry(
            &valid_scene.rad,
            &valid_scene.pose,
            IrSamplingSource::IrNativeMesh(&offframe_lm),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "phot_collapsed_landmarks",
        evaluate_mesh_photometry(
            &valid_scene.rad,
            &valid_scene.pose,
            IrSamplingSource::IrNativeMesh(&collapsed_lm),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "phot_nan_landmarks",
        evaluate_mesh_photometry(
            &valid_scene.rad,
            &valid_scene.pose,
            IrSamplingSource::IrNativeMesh(&nan_lm),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "phot_nan_radiance",
        evaluate_mesh_photometry(
            &nan_rad,
            &valid_scene.pose,
            IrSamplingSource::IrNativeMesh(&valid_scene.ir_landmarks),
            &pcfg,
        )
        .abstain_reason
        .is_some(),
    );

    // Track 2.3 pathologies.
    record(
        "stereo_epipole_nan",
        oriented_epipole_unit_dir([f64::NAN, 0.0, 0.0], [10.0, 10.0]).is_none(),
    );
    record(
        "stereo_epipole_coincident",
        oriented_epipole_unit_dir([10.0, 20.0, 1.0], [10.0, 20.0]).is_none(),
    );
    record(
        "stereo_empty_matches",
        evaluate_plane_plus_parallax(&[], EpipoleDirection::UnitDir([1.0, 0.0]), 50.0, None, None)
            .abstain_reason
            .is_some(),
    );
    let collapsed_matches: Vec<StereoMatch> = (0..20)
        .map(|_| StereoMatch {
            vertex_id: Some(4),
            rgb_xy: [100.0, 100.0],
            ir_xy: [100.0, 100.0],
            canon_relief_cm: 0.0,
            weight: 1.0,
        })
        .collect();
    record(
        "stereo_collapsed_matches",
        evaluate_plane_plus_parallax(
            &collapsed_matches,
            EpipoleDirection::UnitDir([1.0, 0.0]),
            50.0,
            None,
            None,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "stereo_nan_iod",
        evaluate_plane_plus_parallax(
            &collapsed_matches,
            EpipoleDirection::UnitDir([1.0, 0.0]),
            f64::NAN,
            None,
            None,
        )
        .abstain_reason
        .is_some(),
    );
    record(
        "stereo_gric_zero_sigma",
        pooled_enrollment_torr_gric(
            &[[0.0, 0.0]; 10],
            &[[0.0, 0.0]; 10],
            &[[0.0; 3]; 3],
            &[[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            0.0,
        )
        .is_none(),
    );

    // 2. Real RGB FaceMesh + Pose3D coverage on oulu_npu & casia_fasd (celeba_spoof_hf note).
    let npu_true = list_sorted_images(
        &datasets_root.join("oulu_npu").join("true"),
        &["jpg", "jpeg"],
    )?;
    let npu_false = list_sorted_images(
        &datasets_root.join("oulu_npu").join("false"),
        &["jpg", "jpeg"],
    )?;
    let mut npu_paths = Vec::new();
    for i in evenly_spaced_indices(npu_true.len(), OULU_NPU_PER_CLASS) {
        npu_paths.push(("true".to_string(), npu_true[i].clone()));
    }
    for i in evenly_spaced_indices(npu_false.len(), OULU_NPU_PER_CLASS) {
        npu_paths.push(("false".to_string(), npu_false[i].clone()));
    }
    let npu_cov = eval_rgb_dataset_coverage(models, &npu_paths, "oulu_npu (1080x1920)");

    let casia_live = list_sorted_images(
        &datasets_root.join("casia_fasd").join("test").join("live"),
        &["png"],
    )?;
    let casia_spoof = list_sorted_images(
        &datasets_root.join("casia_fasd").join("test").join("spoof"),
        &["png"],
    )?;
    let mut casia_paths = Vec::new();
    for i in evenly_spaced_indices(casia_live.len(), CASIA_FASD_PER_CLASS) {
        casia_paths.push(("live".to_string(), casia_live[i].clone()));
    }
    for i in evenly_spaced_indices(casia_spoof.len(), CASIA_FASD_PER_CLASS) {
        casia_paths.push(("spoof".to_string(), casia_spoof[i].clone()));
    }
    let casia_cov = eval_rgb_dataset_coverage(models, &casia_paths, "casia_fasd/test (112x112)");

    let celeba_shards = fs::read_dir(datasets_root.join("celeba_spoof_hf").join("data"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| has_image_ext(&e.path(), &["parquet"]))
                .count()
        })
        .unwrap_or(0);

    // 3. Release-mode incremental CPU latency (Track 2.1 + 2.2 + 2.3 NGF vs DualMesh).
    let (iw, ih) = (640u32, 400u32);
    let ibox = [180.0_f32, 60.0, 460.0, 340.0];
    let burst_bufs: Vec<Vec<u8>> = (0..3)
        .map(|k| {
            let mut b = vec![40u8; (iw * ih) as usize];
            let add = if k % 2 == 0 { 90u8 } else { 0u8 };
            for y in 60..340 {
                for x in 180..460 {
                    let tex =
                        ((x as f64 * 0.15).sin() * 12.0 + (y as f64 * 0.12).cos() * 10.0) as i32;
                    b[y * iw as usize + x] = (40 + i32::from(add) + tex).clamp(0, 240) as u8;
                }
            }
            b
        })
        .collect();
    let burst_ctx = StrobeDemodContext {
        width: iw,
        height: ih,
        face_bbox: ibox,
        lut: InverseCrfLut::new(
            InverseCrfModel::PowerGamma { gamma: 2.2 },
            CodeRange::Full0To255,
            0.0,
        ),
        white_level: Some(255),
        grey16_shift: None,
        flat_cross_tight_washout: false,
        metadata_inverted: false,
        max_bracket_span_us: DEFAULT_MAX_BRACKET_SPAN_US,
    };
    let burst_in: Vec<BurstFrameInput<'_>> = burst_bufs
        .iter()
        .enumerate()
        .map(|(k, b)| BurstFrameInput {
            pixels: b.as_slice(),
            illumination: if k % 2 == 0 {
                BurstIllumination::Lit
            } else {
                BurstIllumination::Dark
            },
            capture_stats: None,
            timestamp_us: 10_000 + k as u64 * 33_000,
            stream_epoch: 1,
            discontinuity: false,
            timestamp_source_id: 1,
            plateau_mask: None,
            is_gate_frame: k == 0,
            centroids: None,
        })
        .collect();

    let k_rgb = intrinsics_from_hfov(1280, 720, 70.0);
    let k_ir = intrinsics_from_hfov(640, 400, 55.0);
    let r_id = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
    let stereo_pair = render_textured_stereo_pair(
        1280,
        720,
        640,
        400,
        k_rgb,
        k_ir,
        &r_id,
        [1.5, 0.0, 0.0],
        [0.0, 0.0, 50.0],
        &StereoSurface::Genuine3D,
        &mut rng,
    )
    .ok_or_else(|| "failed to render latency stereo pair".to_string())?;
    let (rgb_lin, ir_lin, rlm, ilm, iod_ir) = stereo_pair;
    let seed_aff = Affine2 {
        m: [0.55, 0.0, -32.0, 0.0, 0.55, 2.0],
    };
    let bench_pose = make_pose(0.0, 0.0, 0.0, [0.0, 0.0, 50.0]);
    let ir_rgb_dummy: Vec<u8> = ir_lin
        .iter()
        .flat_map(|&v| {
            let b = quantize_u8(f64::from(v));
            [b, b, b]
        })
        .collect();
    let ir_view = RgbView {
        data: &ir_rgb_dummy,
        width: iw,
        height: ih,
    };

    let mut t21_ms = Vec::new();
    let mut t22_ms = Vec::new();
    let mut t23_ngf_ms = Vec::new();
    let mut t23_dual_ms = Vec::new();
    let ep = EpipoleDirection::UnitDir([1.0, 0.0]);
    for iter in 0..12 {
        let t0 = Instant::now();
        let rad = demodulate_strobe_burst(&burst_in, &burst_ctx);
        let d21 = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let _pm = evaluate_mesh_photometry(
            &valid_scene.rad,
            &valid_scene.pose,
            IrSamplingSource::IrNativeMesh(&valid_scene.ir_landmarks),
            &pcfg,
        );
        let d22 = t1.elapsed().as_secs_f64() * 1000.0;

        let t2 = Instant::now();
        let ngf_m = extract_ngf_epipolar_matches(
            &rgb_lin,
            1280,
            720,
            &ir_lin,
            640,
            400,
            &rlm,
            &seed_aff,
            ep,
            Some(&bench_pose),
            NgfMatchConfig::default(),
        );
        let _sr = evaluate_plane_plus_parallax(&ngf_m, ep, iod_ir, Some(&bench_pose), None);
        let d23_ngf = t2.elapsed().as_secs_f64() * 1000.0;

        let t3 = Instant::now();
        let _ir_mesh = models.mesh.landmarks(&ir_view, &ibox, MESH_MARGIN).ok();
        let dm = extract_dual_mesh_matches(&rlm, &ilm, Some(&bench_pose));
        let _sr2 = evaluate_plane_plus_parallax(&dm, ep, iod_ir, Some(&bench_pose), None);
        let d23_dual = t3.elapsed().as_secs_f64() * 1000.0;

        let _ = rad.quality.active_median;
        if iter >= 2 {
            t21_ms.push(d21);
            t22_ms.push(d22);
            t23_ngf_ms.push(d23_ngf);
            t23_dual_ms.push(d23_dual);
        }
    }
    let med21 = median_f64(&t21_ms).unwrap_or(f64::NAN);
    let med22 = median_f64(&t22_ms).unwrap_or(f64::NAN);
    let med23_ngf = median_f64(&t23_ngf_ms).unwrap_or(f64::NAN);
    let med23_dual = median_f64(&t23_dual_ms).unwrap_or(f64::NAN);
    let total_ngf_ms = med21 + med22 + med23_ngf;
    let total_dual_ms = med21 + med22 + med23_dual;

    let pad_results = check_pad_results_consistency(repo_root)?;

    let overall_pass = permissive_failures == 0 && total_ngf_ms <= 4.0 && total_dual_ms <= 10.0;

    Ok(json!({
        "gate": "2.5_hygiene",
        "pass": overall_pass,
        "pathology_checks": {
            "total": path_checks.len(),
            "permissive_failures": permissive_failures,
            "cases": path_checks,
        },
        "rgb_mesh_coverage": {
            "oulu_npu": npu_cov?,
            "casia_fasd": casia_cov?,
            "celeba_spoof_hf": {
                "parquet_shards_present": celeba_shards,
                "status": "skipped_no_parquet_reader_in_workspace_or_host_python",
            },
        },
        "incremental_cpu_latency_ms": {
            "track_2_1_radiometry_n3_640x400_median_ms": med21,
            "track_2_2_photometry_1280x960_median_ms": med22,
            "track_2_3_ngf_1280x720_to_640x400_median_ms": med23_ngf,
            "track_2_3_dual_mesh_median_ms": med23_dual,
            "total_ngf_path_median_ms": total_ngf_ms,
            "total_dual_mesh_path_median_ms": total_dual_ms,
            "budget_ngf_ms": 4.0,
            "budget_dual_mesh_ms": 10.0,
        },
        "pad_results_2026_08_04": pad_results,
    }))
}

// ---------------------------------------------------------------------------
// CLI & Main
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateSelection {
    All,
    Radiometry,
    Photometry,
    Stereo,
    FlatCross,
    Hygiene,
}

struct Cli {
    gate: GateSelection,
    datasets: PathBuf,
    models: PathBuf,
    repo_root: PathBuf,
    json_out: Option<PathBuf>,
    seed: u64,
}

fn print_usage() {
    println!(
        "Usage: phase2_ablation [--gate all|radiometry|photometry|stereo|flat-cross|hygiene]\n\
         \t[--datasets DIR] [--models DIR] [--repo-root DIR] [--json PATH] [--seed U64]"
    );
}

fn parse_args() -> Result<Option<Cli>, String> {
    let mut args = std::env::args().skip(1);
    let mut gate = GateSelection::All;
    let mut datasets = std::env::var_os("IRLUME_DATASETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("datasets"));
    let mut models = PathBuf::from("/usr/share/irlume/models");
    let mut repo_root = PathBuf::from(".");
    let mut json_out = None;
    let mut seed = DEFAULT_SEED;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--gate" => {
                let v = args.next().ok_or("--gate requires a value")?;
                gate = match v.as_str() {
                    "all" => GateSelection::All,
                    "radiometry" => GateSelection::Radiometry,
                    "photometry" => GateSelection::Photometry,
                    "stereo" => GateSelection::Stereo,
                    "flat-cross" => GateSelection::FlatCross,
                    "hygiene" => GateSelection::Hygiene,
                    other => return Err(format!("unknown --gate '{other}'")),
                };
            }
            "--datasets" => {
                datasets = PathBuf::from(args.next().ok_or("--datasets requires a path")?);
            }
            "--models" => {
                models = PathBuf::from(args.next().ok_or("--models requires a path")?);
            }
            "--repo-root" => {
                repo_root = PathBuf::from(args.next().ok_or("--repo-root requires a path")?);
            }
            "--json" => {
                json_out = Some(PathBuf::from(args.next().ok_or("--json requires a path")?));
            }
            "--seed" => {
                let raw = args.next().ok_or("--seed requires an integer")?;
                seed = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --seed '{raw}': {e}"))?;
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }
    Ok(Some(Cli {
        gate,
        datasets,
        models,
        repo_root,
        json_out,
        seed,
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

    let need_models = matches!(
        cli.gate,
        GateSelection::All
            | GateSelection::Photometry
            | GateSelection::Stereo
            | GateSelection::FlatCross
            | GateSelection::Hygiene
    );
    let need_nir = matches!(
        cli.gate,
        GateSelection::All
            | GateSelection::Photometry
            | GateSelection::Stereo
            | GateSelection::FlatCross
    );
    let need_consec = matches!(cli.gate, GateSelection::All | GateSelection::Stereo);

    let mut models = if need_models {
        match Models::load(&cli.models) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let nir_cache = if need_nir {
        match models.as_mut() {
            Some(m) => match load_and_eval_nir_datasets(&cli.datasets, m, need_consec) {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("error: failed loading NIR datasets: {e}");
                    return ExitCode::FAILURE;
                }
            },
            None => None,
        }
    } else {
        None
    };

    let mut gates = serde_json::Map::new();
    let mut all_pass = true;

    if matches!(cli.gate, GateSelection::All | GateSelection::Radiometry) {
        let g = run_gate_radiometry(cli.seed);
        let p = g.get("pass").and_then(|v| v.as_bool()).unwrap_or(false);
        all_pass &= p;
        println!("Gate 2.1 (radiometry): {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_2_1_radiometry".to_string(), g);
    }
    if matches!(cli.gate, GateSelection::All | GateSelection::Photometry) {
        let g = run_gate_photometry(cli.seed, nir_cache.as_ref());
        let p = g.get("pass").and_then(|v| v.as_bool()).unwrap_or(false);
        all_pass &= p;
        println!("Gate 2.2 (photometry): {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_2_2_photometry".to_string(), g);
    }
    if matches!(cli.gate, GateSelection::All | GateSelection::Stereo) {
        let g = run_gate_stereo(cli.seed, nir_cache.as_ref());
        let p = g.get("pass").and_then(|v| v.as_bool()).unwrap_or(false);
        all_pass &= p;
        println!("Gate 2.3 (stereo):     {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_2_3_stereo".to_string(), g);
    }
    if matches!(cli.gate, GateSelection::All | GateSelection::FlatCross) {
        let g = run_gate_flat_cross(cli.seed, nir_cache.as_ref());
        let p = g.get("pass").and_then(|v| v.as_bool()).unwrap_or(false);
        all_pass &= p;
        println!("Gate 2.4 (flat-cross): {}", if p { "PASS" } else { "FAIL" });
        gates.insert("gate_2_4_flat_cross".to_string(), g);
    }
    if matches!(cli.gate, GateSelection::All | GateSelection::Hygiene) {
        let Some(m) = models.as_mut() else {
            eprintln!("error: models missing for hygiene gate");
            return ExitCode::FAILURE;
        };
        match run_gate_hygiene(cli.seed, &cli.datasets, &cli.repo_root, m) {
            Ok(g) => {
                let p = g.get("pass").and_then(|v| v.as_bool()).unwrap_or(false);
                all_pass &= p;
                println!("Gate 2.5 (hygiene):    {}", if p { "PASS" } else { "FAIL" });
                gates.insert("gate_2_5_hygiene".to_string(), g);
            }
            Err(e) => {
                eprintln!("error: hygiene gate failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let report = json!({
        "seed": format!("0x{:016x}", cli.seed),
        "datasets_root": cli.datasets.to_string_lossy(),
        "models_root": cli.models.to_string_lossy(),
        "sample_caps": {
            "oulu_ni_subjects_per_light": OULU_NI_SUBJECTS_PER_LIGHT,
            "oulu_ni_exprs_per_subject": OULU_NI_EXPRS_PER_SUBJECT,
            "oulu_ni_consec_pairs_per_light": OULU_NI_CONSEC_PAIRS_PER_LIGHT,
            "cbsr_nir_limit": CBSR_SAMPLE_LIMIT,
            "oulu_npu_per_class": OULU_NPU_PER_CLASS,
            "casia_fasd_per_class": CASIA_FASD_PER_CLASS,
        },
        "all_pass": all_pass,
        "gates": Value::Object(gates),
    });

    if let Some(ref out_path) = cli.json_out {
        let serialized = match serde_json::to_string_pretty(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to serialize JSON: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut f = match fs::File::create(out_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("error: failed to create {}: {e}", out_path.display());
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = f.write_all(serialized.as_bytes()) {
            eprintln!("error: failed to write {}: {e}", out_path.display());
            return ExitCode::FAILURE;
        }
        println!("wrote JSON report to {}", out_path.display());
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    }

    if all_pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmp_decoder_parses_8bit_paletted_bottom_up() {
        let mut bmp = vec![0u8; 54 + 1024 + 8];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[10..14].copy_from_slice(&(54u32 + 1024).to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&2i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&2i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&8u16.to_le_bytes());
        for i in 0..256usize {
            let v = i as u8;
            bmp[54 + i * 4] = v;
            bmp[54 + i * 4 + 1] = v;
            bmp[54 + i * 4 + 2] = v;
        }
        // Row 0 in file is bottom row (y = 1): [10, 20, pad, pad].
        // Row 1 in file is top row (y = 0): [30, 40, pad, pad].
        let px_off = 54 + 1024;
        bmp[px_off] = 10;
        bmp[px_off + 1] = 20;
        bmp[px_off + 4] = 30;
        bmp[px_off + 5] = 40;
        let img = decode_bmp(&bmp).expect("valid bmp");
        assert_eq!((img.width, img.height), (2, 2));
        assert_eq!(img.grey, vec![30, 40, 10, 20]);
        assert_eq!(img.max_byte, 40);

        // Crafted 54-byte header with i32::MAX x i32::MAX dimensions must fail
        // payload validation before allocating image buffers.
        let mut huge = [0u8; 54];
        huge[0..2].copy_from_slice(b"BM");
        huge[10..14].copy_from_slice(&54u32.to_le_bytes());
        huge[14..18].copy_from_slice(&40u32.to_le_bytes());
        huge[18..22].copy_from_slice(&i32::MAX.to_le_bytes());
        huge[22..26].copy_from_slice(&i32::MAX.to_le_bytes());
        huge[26..28].copy_from_slice(&1u16.to_le_bytes());
        huge[28..30].copy_from_slice(&24u16.to_le_bytes());
        assert!(
            decode_bmp(&huge).is_err(),
            "truncated huge-dimension BMP must return Err without OOM allocation"
        );
    }

    #[test]
    fn roc_auc_handles_perfect_and_tied_distributions() {
        assert!((roc_auc(&[1.0, 2.0], &[0.0, 0.5]).expect("auc") - 1.0).abs() < 1e-12);
        assert!((roc_auc(&[1.0, 2.0], &[1.0, 2.0]).expect("auc") - 0.5).abs() < 1e-12);
        assert!((roc_auc(&[0.0], &[1.0]).expect("auc")).abs() < 1e-12);
    }

    #[test]
    fn gate_2_1_radiometry_passes_offline() {
        let g = run_gate_radiometry(DEFAULT_SEED);
        assert_eq!(
            g.get("pass").and_then(|v| v.as_bool()),
            Some(true),
            "gate 2.1 failed: {g}"
        );
    }

    #[test]
    fn gate_2_2_photometry_synthetic_measures_expected_separation() {
        let g = run_gate_photometry(DEFAULT_SEED, None);
        assert_eq!(g["chin_occluder_exact_delta"].as_f64(), Some(0.0));
        assert_eq!(
            g["glossy_vinyl_tilted_70"]["apcer_at_0_05"].as_f64(),
            Some(0.0)
        );
        assert_eq!(
            g["curved_cylindrical_30"]["apcer_at_0_05"].as_f64(),
            Some(0.0)
        );
        assert_eq!(g["noise_free_bpcer_live_at_0_05"].as_f64(), Some(0.0));
        assert_eq!(g["fitzpatrick_sweep"]["dark_025_bpcer"].as_f64(), Some(0.0));
        // 3-pass refinement shrinks noise-free residuals to ~1e-4 * med_y, so f32 mantissa
        // rounding on non-power-of-two albedos shifts huber_ratio (~274) by up to ~6.4e-5
        // relative while core metrics stay strictly < 1e-5.
        assert!(g["fitzpatrick_sweep"]["noise_free_max_delta"]
            .as_f64()
            .is_some_and(|v| v < 1e-4));
        let fitz_rows = g["fitzpatrick_sweep"]["rows"]
            .as_array()
            .expect("fitzpatrick rows");
        assert!(!fitz_rows.is_empty());
        for row in fitz_rows {
            let detail = &row["noise_free_detail"];
            for key in ["d_r2", "d_dr2", "d_led"] {
                assert!(
                    detail[key].as_f64().is_some_and(|v| v < 1e-5),
                    "albedo {} {key} exceeded 1e-5: {detail}",
                    row["albedo"]
                );
            }
        }
        assert!(g["dual_led_symmetric_bezel"]["err_cm"]
            .as_f64()
            .is_some_and(|v| v < 0.5));
        assert!(g["live_3d_envelope"]["frontal_max_led_err_cm"]
            .as_f64()
            .is_some_and(|v| v < 0.5));
        assert!(g["live_3d_envelope"]["led_err_median_cm"]
            .as_f64()
            .is_some_and(|v| v < 0.5));
    }

    #[test]
    fn gate_2_3_stereo_synthetic_passes_offline() {
        let g = run_gate_stereo(DEFAULT_SEED, None);
        assert_eq!(
            g.get("pass").and_then(|v| v.as_bool()),
            Some(true),
            "gate 2.3 failed: {g}"
        );
    }

    #[test]
    fn gate_2_4_flat_cross_synthetic_passes_offline() {
        let g = run_gate_flat_cross(DEFAULT_SEED, None);
        assert_eq!(
            g.get("pass").and_then(|v| v.as_bool()),
            Some(true),
            "gate 2.4 failed: {g}"
        );
    }

    #[test]
    fn gate_2_4_flat_cross_fails_when_real_cache_has_zero_unclipped_coverage() {
        let empty_cache = NirDatasetCache {
            oulu_obs: Vec::new(),
            cbsr_obs: Vec::new(),
            oulu_consec_pairs: Vec::new(),
            oulu_grey_equal_rgb: 0,
            oulu_checked_rgb: 0,
        };
        let g = run_gate_flat_cross(DEFAULT_SEED, Some(&empty_cache));
        assert_eq!(
            g.get("pass").and_then(|v| v.as_bool()),
            Some(false),
            "gate 2.4 must fail when a real dataset cache yields zero unclipped observations: {g}"
        );
    }
}

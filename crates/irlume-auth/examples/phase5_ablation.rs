// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Offline empirical ablation harness for Phase 5A (Gates 5.1 through 5.5).
//!
//! Evaluates:
//! - Gate 5.1 (`safety_fsm`): WCAG 2.2 / ITU-R BT.1702-3 / ISO 9241-391
//!   photosensitive safety policy, closed chromaticity polytope, mid-run abort
//!   backwards-timestamp clamping under 15,000 ms retry hammering across all
//!   four challenge modes, polarity binding, `HoldWhite`, and rolling-shutter
//!   tear rejection.
//! - Gate 5.2 (`clr`): split-screen `C_LR` active 3D photometric stereo across
//!   35..65 cm / +-15 deg yaw / +-10 deg pitch in `DarkBaseline` and
//!   `EqualFluxNeutral` against flat planes, bent cylinders (`R = 8/10 cm`),
//!   pinched-nose flat paper (`h = 1.0..2.5 cm`, `w = 1.1..1.7 cm`), glossy
//!   mirror-steps, 100-trial/bin `MST-1..10` Monte Carlo fairness, and real
//!   `fairface` 7-group faces composited onto real `oulu_npu` backgrounds.
//! - Gate 5.3 (`specdiff`): linearized `SpecDiff` white-flash photometry with
//!   trimmed `Y_lin >= 0.004` background gain rescue, 4-quadrant spill guard,
//!   tight-crop `BackgroundUnavailable`, 10-case C1 directional-ambient
//!   matrix, physical `320x200 mm` corneal prominence (`a50 <= 0.22`), MST-10
//!   bare sclera safety, uncoated glasses glare, matte 3D masks, and real
//!   `oulu_npu` / `fairface`-on-`oulu_npu` composites.
//! - Gate 5.4 (`iris_and_plr`): 478-point iris-in-eye geometry validation,
//!   real `wflw` pupil NME across strata, real `lfw` double-nested validity,
//!   real `cbsr_nir` 8-bit `480x640` BMP glare/stability audit, real
//!   `oulu_casia_nir` `320x240` RGB-to-`Grey8View` small-iris abstention, and
//!   synthetic 480p NIR glint-inpainted dark-flux PLR (`rho_pi^2`).
//! - Gate 5.5 (`combiner_hygiene_latency`): exhaustive `(C_LR, SpecDiff, PLR)`
//!   truth table, NaN/Inf/468-pt pathology fuzz matrix, `ADR-0008` telemetry
//!   log hygiene audit (`< 384` bytes, zero forbidden substrings), fail-closed
//!   repo isolation checks, and release CPU latency benchmarks (`< 3.0 ms`
//!   per-frame incremental and `< 5.0 ms` full challenge).

use irlume_auth::tier2_shadow::{
    evaluate_tier2_sequence, evaluate_tier2_sequence_with_scheduler, format_tier2_telemetry_log,
    Tier2ChallengeSequence, Tier2EvaluationConfig, Tier2EvaluationTelemetry, Tier2NirFrame,
    Tier2RgbFrame,
};
use irlume_core::tier2_challenge::{
    combine_tier2_evidence, CueVerdict, FramePhaseDisposition, PlrAbstainReason, PlrOutcome,
    PlrSample, PlrTraceAnalyzer, PlrTraceConfig, SafetyRejection, SplitPolarity, StimulusPhase,
    StimulusTimingConfig, Tier2AbortReason, Tier2AbstainReason, Tier2ChallengeMode,
    Tier2CombinedDecision, Tier2SafetyPolicy, Tier2SpoofReason, Tier2StimulusScheduler,
    Tier2Verdict, TIER2_MAX_CUMULATIVE_EXPOSURE_MS, TIER2_MAX_FLASHES_PER_ROLLING_SEC,
    TIER2_MAX_PRESENTATION_DELAY_MS,
};
use irlume_vision::align::{Grey8View, RgbView};
use irlume_vision::photometry::PHOTOMETRY_SKIN_MESH;
use irlume_vision::pnp::{solve_odlt_lost, CameraIntrinsics, OfiqHeadPoseQuality, Pose3D};
use irlume_vision::radiometry::{CodeRange, InverseCrfLut, InverseCrfModel};
use irlume_vision::tier2_photometry::{
    evaluate_specdiff_flash, evaluate_split_screen_clr, measure_nir_pupil_dark_flux,
    validate_iris_geometry, ClrFrameInput, ClrStatus, CornealSpecularStatus, DisplayGeometryCm,
    IrisValidationError, NirPupilStatus, PhotometryCueAbstain, SpecDiffConfig, SpecDiffReport,
    SpecDiffStatus, SplitBaselineMode, SplitScreenClrConfig, ValidatedIrisPair, EYE_OPEN_EAR_MIN,
    MEDIAPIPE_LEFT_IRIS, MEDIAPIPE_RIGHT_IRIS, NIR_PUPIL_MAX_IRIS_GLINT_FRAC,
    NIR_PUPIL_MAX_ORBIT_RAILED_FRAC, NIR_PUPIL_MIN_IRIS_DIAM_PX, TIER2_MESH_N_IRIS,
};
use irlume_vision::{detection_is_finite, Detector, FaceMesh};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::PI;
use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

const DEFAULT_SEED: u64 = 0x5A00_2026_1228_0001;
const DEFAULT_MAX_PER_GROUP: usize = 40;
const DEFAULT_MAX_SAMPLES: usize = 200;
const QUICK_MAX_PER_GROUP: usize = 25;
const QUICK_MAX_SAMPLES: usize = 80;
const MESH_MARGIN: f32 = 0.25;

const FAIRFACE_GROUPS: [&str; 7] = [
    "Black",
    "East_Asian",
    "Indian",
    "Latino_Hispanic",
    "Middle_Eastern",
    "Southeast_Asian",
    "White",
];

const LEFT_EYE_CONTOUR: [usize; 16] = [
    33, 7, 163, 144, 145, 153, 154, 155, 133, 173, 157, 158, 159, 160, 161, 246,
];
const RIGHT_EYE_CONTOUR: [usize; 16] = [
    362, 382, 381, 380, 374, 373, 390, 249, 263, 466, 388, 387, 386, 385, 384, 398,
];

const MST_ALBEDOS: [f64; 10] = [0.55, 0.49, 0.43, 0.37, 0.31, 0.25, 0.19, 0.14, 0.10, 0.06];

// ---------------------------------------------------------------------------
// Deterministic PRNG & statistics helpers (zero external RNG crates)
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

    /// Zero-transcendental unit-variance normal approximation from 4 independent
    /// 16-bit uniform lanes packed inside a single SplitMix64 draw (mean 0, var 1).
    fn next_fast_normal(&mut self) -> f64 {
        let r = self.next_u64();
        let u0 = (r & 0xFFFF) as f64;
        let u1 = ((r >> 16) & 0xFFFF) as f64;
        let u2 = ((r >> 32) & 0xFFFF) as f64;
        let u3 = ((r >> 48) & 0xFFFF) as f64;
        let sum_u = (u0 + u1 + u2 + u3 + 2.0) / 65_536.0;
        (sum_u - 2.0) * 1.732_050_807_568_877_2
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

fn linear_to_srgb_dn(lin: f64) -> f64 {
    let l = lin.clamp(0.0, 1.0);
    let s = if l <= 0.003_130_8 {
        12.92 * l
    } else {
        1.055 * l.powf(1.0 / 2.4) - 0.055
    };
    s * 255.0
}

fn linear_to_srgb_u8(lin: f64) -> u8 {
    linear_to_srgb_dn(lin).round().clamp(0.0, 255.0) as u8
}

fn linear_to_srgb_noisy_u8(lin: f64, sigma_dn: f64, rng: &mut SplitMix64) -> u8 {
    let dn = linear_to_srgb_dn(lin) + sigma_dn * rng.next_fast_normal();
    dn.round().clamp(0.0, 255.0) as u8
}

fn rgb_to_grey8_rec709(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let w = usize::try_from(width).map_err(|_| "width overflow".to_string())?;
    let h = usize::try_from(height).map_err(|_| "height overflow".to_string())?;
    let npix = w
        .checked_mul(h)
        .ok_or_else(|| "pixel count overflow".to_string())?;
    let need = npix
        .checked_mul(3)
        .ok_or_else(|| "rgb byte count overflow".to_string())?;
    if rgb.len() < need {
        return Err("truncated RGB buffer for Grey8 conversion".to_string());
    }
    let mut grey = Vec::with_capacity(npix);
    for px in rgb[..need].chunks_exact(3) {
        let y = 0.2126 * f64::from(px[0]) + 0.7152 * f64::from(px[1]) + 0.0722 * f64::from(px[2]);
        grey.push(y.round().clamp(0.0, 255.0) as u8);
    }
    Ok(grey)
}

// ---------------------------------------------------------------------------
// Zero-crate image loaders (pure-Rust 8-bit/24-bit BMP + chunked magick P6)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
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
    let header_end = 14usize
        .checked_add(dib_size)
        .ok_or("BMP header size overflow")?;
    if dib_size < 40 || header_end > bytes.len() {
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
    let width_u32 = u32::try_from(w).map_err(|_| "BMP width u32 overflow".to_string())?;
    let height_u32 = u32::try_from(h).map_err(|_| "BMP height u32 overflow".to_string())?;
    let npix = w.checked_mul(h).ok_or("BMP pixel count overflow")?;
    let rgb_len = npix.checked_mul(3).ok_or("BMP RGB size overflow")?;

    let mut rgb = match bpp {
        8 => {
            let pal_start = header_end;
            let pal_raw = read_le_u32(bytes, 46)? as usize;
            let pal_entries = if pal_raw == 0 { 256 } else { pal_raw.min(256) };
            let pal_end = pal_start
                .checked_add(
                    pal_entries
                        .checked_mul(4)
                        .ok_or("BMP palette size overflow")?,
                )
                .ok_or("BMP palette overflow")?;
            if pal_end > bytes.len() || pal_end > data_off {
                return Err("BMP palette truncated".to_string());
            }
            let row_stride = w.checked_add(3).ok_or("BMP row stride overflow")? & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 8-bit payload truncated".to_string());
            }
            let mut buf = vec![0u8; rgb_len];
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src_start = data_off + row * row_stride;
                let src = &bytes[src_start..src_start + w];
                for (x, &idx_u8) in src.iter().enumerate() {
                    let idx = usize::from(idx_u8);
                    if idx >= pal_entries {
                        return Err(format!("BMP palette index {idx} out of range"));
                    }
                    let po = pal_start + idx * 4;
                    let pi = (dst_y * w + x) * 3;
                    buf[pi] = bytes[po + 2];
                    buf[pi + 1] = bytes[po + 1];
                    buf[pi + 2] = bytes[po];
                }
            }
            buf
        }
        24 => {
            if data_off < header_end {
                return Err("BMP 24-bit data offset precedes DIB header".to_string());
            }
            let row_bytes = w.checked_mul(3).ok_or("BMP row bytes overflow")?;
            let row_stride = row_bytes.checked_add(3).ok_or("BMP row stride overflow")? & !3;
            let need = row_stride.checked_mul(h).ok_or("BMP stride overflow")?;
            if data_off.checked_add(need).is_none_or(|e| e > bytes.len()) {
                return Err("BMP 24-bit payload truncated".to_string());
            }
            let mut buf = vec![0u8; rgb_len];
            for row in 0..h {
                let dst_y = if top_down { row } else { h - 1 - row };
                let src_start = data_off + row * row_stride;
                let src = &bytes[src_start..src_start + row_bytes];
                for x in 0..w {
                    let pi = (dst_y * w + x) * 3;
                    buf[pi] = src[x * 3 + 2];
                    buf[pi + 1] = src[x * 3 + 1];
                    buf[pi + 2] = src[x * 3];
                }
            }
            buf
        }
        other => return Err(format!("unsupported BMP bit depth {other}")),
    };

    // Ensure buffer matches validated geometry length.
    if rgb.len() != rgb_len {
        rgb.truncate(rgb_len);
    }

    Ok(LoadedImage {
        rgb,
        width: width_u32,
        height: height_u32,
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
    if w == 0 || h == 0 || maxval != 255 {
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
        .and_then(|(img, end)| {
            if out.stdout[end..].iter().all(u8::is_ascii_whitespace) {
                Ok(img)
            } else {
                Err("trailing non-whitespace bytes after P6 payload".to_string())
            }
        })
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
                if ok
                    && parsed.len() == chunk.len()
                    && out.stdout[pos..].iter().all(u8::is_ascii_whitespace)
                {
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
// Dataset annotation parsers (WFLW 207-token & CBSR NIR eye GT)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct WflwRecord {
    left_outer_corner: [f64; 2],
    right_outer_corner: [f64; 2],
    left_pupil: [f64; 2],
    right_pupil: [f64; 2],
    gt_bbox: [f32; 4],
    pose_large: bool,
    expression: bool,
    illumination: bool,
    makeup: bool,
    occlusion: bool,
    blur: bool,
    rel_path: String,
}

impl WflwRecord {
    fn is_normal(&self) -> bool {
        !self.pose_large
            && !self.expression
            && !self.illumination
            && !self.makeup
            && !self.occlusion
            && !self.blur
    }
}

fn parse_wflw_line(line: &str) -> Result<WflwRecord, String> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() != 207 {
        return Err(format!("expected 207 WFLW tokens, got {}", toks.len()));
    }
    let parse_f64 = |idx: usize| -> Result<f64, String> {
        let v = toks[idx]
            .parse::<f64>()
            .map_err(|e| format!("bad WFLW float at token {idx}: {e}"))?;
        if !v.is_finite() {
            return Err(format!("non-finite WFLW float at token {idx}"));
        }
        Ok(v)
    };
    let parse_flag = |idx: usize| -> Result<bool, String> {
        match toks[idx] {
            "0" => Ok(false),
            "1" => Ok(true),
            other => Err(format!("invalid WFLW attr flag '{other}' at token {idx}")),
        }
    };
    let loc_x = parse_f64(120)?;
    let loc_y = parse_f64(121)?;
    let roc_x = parse_f64(144)?;
    let roc_y = parse_f64(145)?;
    let lx = parse_f64(192)?;
    let ly = parse_f64(193)?;
    let rx = parse_f64(194)?;
    let ry = parse_f64(195)?;
    let bx0 = parse_f64(196)? as f32;
    let by0 = parse_f64(197)? as f32;
    let bx1 = parse_f64(198)? as f32;
    let by1 = parse_f64(199)? as f32;
    if !(bx0.is_finite() && by0.is_finite() && bx1.is_finite() && by1.is_finite()) {
        return Err("WFLW gt_bbox overflowed f32".to_string());
    }
    if !(bx1 > bx0 && by1 > by0) {
        return Err("degenerate WFLW gt_bbox".to_string());
    }
    Ok(WflwRecord {
        left_outer_corner: [loc_x, loc_y],
        right_outer_corner: [roc_x, roc_y],
        left_pupil: [lx, ly],
        right_pupil: [rx, ry],
        gt_bbox: [bx0, by0, bx1, by1],
        pose_large: parse_flag(200)?,
        expression: parse_flag(201)?,
        illumination: parse_flag(202)?,
        makeup: parse_flag(203)?,
        occlusion: parse_flag(204)?,
        blur: parse_flag(205)?,
        rel_path: toks[206].to_string(),
    })
}

fn load_cbsr_eye_gt(cbsr_root: &Path) -> BTreeMap<String, ([f64; 2], [f64; 2])> {
    let mut map = BTreeMap::new();
    for fname in ["gallery-groundtruth.txt", "probe-groundtruth.txt"] {
        let p = cbsr_root.join(fname);
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.trim().split(',').collect();
            if parts.len() != 5 {
                continue;
            }
            let coords: Result<Vec<f64>, _> =
                parts[1..5].iter().map(|s| s.parse::<f64>()).collect();
            if let Ok(c) = coords {
                if c.iter().all(|v| v.is_finite()) {
                    map.insert(parts[0].to_string(), ([c[0], c[1]], [c[2], c[3]]));
                }
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Shipped vision model bundle (Detector + 478-pt FaceMesh)
// ---------------------------------------------------------------------------

struct VisionModels {
    det: Detector,
    mesh: FaceMesh,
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
        let mesh_p = load_str("face_landmarks_detector.tflite")?;
        let det =
            Detector::load_from_file(&det_p).map_err(|e| format!("load YuNet {det_p}: {e}"))?;
        let mesh = FaceMesh::load_from_file(&mesh_p)
            .map_err(|e| format!("load FaceMesh {mesh_p}: {e}"))?;
        Ok(Self { det, mesh })
    }

    fn detect_all(&mut self, img: &LoadedImage) -> Vec<[f32; 4]> {
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        let Ok(dets) = self.det.detect(&view) else {
            return Vec::new();
        };
        let mut finite: Vec<_> = dets.into_iter().filter(detection_is_finite).collect();
        finite.sort_by(|a, b| b.score.total_cmp(&a.score));
        finite.into_iter().map(|d| d.bbox).collect()
    }

    fn detect_top(&mut self, img: &LoadedImage) -> Option<[f32; 4]> {
        self.detect_all(img).into_iter().next()
    }

    fn extract_mesh_478(&mut self, img: &LoadedImage, bbox: &[f32; 4]) -> Option<Vec<(f32, f32)>> {
        let view = RgbView {
            data: &img.rgb,
            width: img.width,
            height: img.height,
        };
        let lm = self.mesh.landmarks(&view, bbox, MESH_MARGIN).ok()?;
        (lm.len() >= TIER2_MESH_N_IRIS).then_some(lm)
    }
}

fn bbox_iou(a: &[f32; 4], b: &[f32; 4]) -> f64 {
    let x0 = f64::from(a[0]).max(f64::from(b[0]));
    let y0 = f64::from(a[1]).max(f64::from(b[1]));
    let x1 = f64::from(a[2]).min(f64::from(b[2]));
    let y1 = f64::from(a[3]).min(f64::from(b[3]));
    let inter = (x1 - x0).max(0.0) * (y1 - y0).max(0.0);
    let area_a =
        (f64::from(a[2]) - f64::from(a[0])).max(0.0) * (f64::from(a[3]) - f64::from(a[1])).max(0.0);
    let area_b =
        (f64::from(b[2]) - f64::from(b[0])).max(0.0) * (f64::from(b[3]) - f64::from(b[1])).max(0.0);
    let union = area_a + area_b - inter;
    if union <= 1e-9 {
        0.0
    } else {
        inter / union
    }
}

// ---------------------------------------------------------------------------
// Physics-grounded synthetic forward renderers (exact 32x20 cm Z^2/r^4)
// ---------------------------------------------------------------------------

fn make_pose(yaw_deg: f32, pitch_deg: f32, z_cm: f32) -> Pose3D {
    Pose3D {
        yaw_deg,
        pitch_deg,
        roll_deg: 0.0,
        translation_cm: [0.0, 0.0, z_cm],
        reproj_rms_px: 0.4,
        ofiq_pose_q: OfiqHeadPoseQuality {
            yaw_q: 100,
            pitch_q: 100,
            roll_q: 100,
        },
        arcface_pose_utility: 1.0,
    }
}

fn project_pt(intr: &CameraIntrinsics, pose: &Pose3D, p_w: [f64; 3]) -> Option<(f32, f32)> {
    let pc = pose.transform_point_cm(p_w)?;
    if pc[2].abs() <= 1e-6 {
        return None;
    }
    let u = intr.fx * (pc[0] / pc[2]) + intr.cx;
    let v = intr.fy * (pc[1] / pc[2]) + intr.cy;
    (u.is_finite() && v.is_finite()).then_some((u as f32, v as f32))
}

fn populate_eye_landmarks(
    lm: &mut [(f32, f32)],
    contour_ids: &[usize; 16],
    iris_ids: &[usize; 5],
    center: [f64; 2],
    half_axes: [f64; 2],
    r_iris: f64,
) {
    let [cx, cy] = center;
    let [eye_half_w, eye_half_h] = half_axes;
    for (i, &vid) in contour_ids.iter().enumerate() {
        let theta = if i <= 8 {
            PI - (i as f64) * PI / 8.0
        } else {
            -((i - 8) as f64) * PI / 8.0
        };
        let x = cx + eye_half_w * theta.cos();
        let y = cy + eye_half_h * theta.sin();
        lm[vid] = (x as f32, y as f32);
    }
    if lm.len() >= TIER2_MESH_N_IRIS {
        lm[iris_ids[0]] = (cx as f32, cy as f32);
        lm[iris_ids[1]] = ((cx + r_iris) as f32, cy as f32);
        lm[iris_ids[2]] = (cx as f32, (cy - r_iris) as f32);
        lm[iris_ids[3]] = ((cx - r_iris) as f32, cy as f32);
        lm[iris_ids[4]] = (cx as f32, (cy + r_iris) as f32);
    }
}

type SyntheticLandmarks = (Vec<(f32, f32)>, [f32; 4]);

fn build_synthetic_landmarks(
    width: u32,
    height: u32,
    pose: &Pose3D,
    len: usize,
    ear_scale: f64,
    r_iris: f64,
) -> Result<SyntheticLandmarks, String> {
    let intr = CameraIntrinsics::default_for_frame(width, height)
        .ok_or_else(|| "invalid camera intrinsics".to_string())?;
    let center = project_pt(&intr, pose, [0.0, 0.0, -5.0])
        .ok_or_else(|| "failed to project face center".to_string())?;
    let mut lm = vec![center; len];

    for v in &PHOTOMETRY_SKIN_MESH {
        let pt = project_pt(&intr, pose, v.pos_w)
            .ok_or_else(|| "failed to project skin mesh vertex".to_string())?;
        let idx = usize::from(v.id);
        if idx < lm.len() {
            lm[idx] = pt;
        }
    }

    let le_outer = project_pt(&intr, pose, [-4.445_859, -2.663_991, -3.173_422])
        .ok_or_else(|| "left outer eye projection failed".to_string())?;
    let le_inner = project_pt(&intr, pose, [-1.856_432, -2.585_245, -3.757_904])
        .ok_or_else(|| "left inner eye projection failed".to_string())?;
    let re_inner = project_pt(&intr, pose, [1.856_432, -2.585_245, -3.757_904])
        .ok_or_else(|| "right inner eye projection failed".to_string())?;
    let re_outer = project_pt(&intr, pose, [4.445_859, -2.663_991, -3.173_422])
        .ok_or_else(|| "right outer eye projection failed".to_string())?;

    let le_cx = 0.5 * f64::from(le_outer.0) + 0.5 * f64::from(le_inner.0);
    let le_cy = 0.5 * f64::from(le_outer.1) + 0.5 * f64::from(le_inner.1);
    let le_hw = (0.5 * (f64::from(le_inner.0) - f64::from(le_outer.0)).abs()).max(14.0);
    let re_cx = 0.5 * f64::from(re_inner.0) + 0.5 * f64::from(re_outer.0);
    let re_cy = 0.5 * f64::from(re_inner.1) + 0.5 * f64::from(re_outer.1);
    let re_hw = (0.5 * (f64::from(re_outer.0) - f64::from(re_inner.0)).abs()).max(14.0);
    let sin_3pi8 = (3.0 * PI / 8.0).sin();

    populate_eye_landmarks(
        &mut lm,
        &LEFT_EYE_CONTOUR,
        &MEDIAPIPE_LEFT_IRIS,
        [le_cx, le_cy],
        [le_hw, le_hw * ear_scale / sin_3pi8],
        r_iris,
    );
    populate_eye_landmarks(
        &mut lm,
        &RIGHT_EYE_CONTOUR,
        &MEDIAPIPE_RIGHT_IRIS,
        [re_cx, re_cy],
        [re_hw, re_hw * ear_scale / sin_3pi8],
        r_iris,
    );

    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for v in &PHOTOMETRY_SKIN_MESH {
        let (x, y) = lm[usize::from(v.id)];
        min_x = min_x.min(x);
        min_y = min_y.min(y);
        max_x = max_x.max(x);
        max_y = max_y.max(y);
    }
    let pad_x = 0.25 * (max_x - min_x);
    let pad_y = 0.25 * (max_y - min_y);
    let bbox = [
        (min_x - pad_x).max(0.0),
        (min_y - pad_y).max(0.0),
        (max_x + pad_x).min(width as f32),
        (max_y + pad_y).min(height as f32),
    ];
    Ok((lm, bbox))
}

fn panel_half_irrad(pos_c: [f64; 3], n_c: [f64; 3], pos_x_half: bool) -> f64 {
    let (x0, x1) = if pos_x_half {
        (0.0, 16.0)
    } else {
        (-16.0, 0.0)
    };
    let (y0, y1) = (0.0, 20.0);
    let dx = (x1 - x0) / 4.0;
    let dy = (y1 - y0) / 4.0;
    let da = dx * dy;
    let mut sum = 0.0;
    for ix in 0..4 {
        let sx = x0 + (ix as f64 + 0.5) * dx;
        for iy in 0..4 {
            let sy = y0 + (iy as f64 + 0.5) * dy;
            let vx = sx - pos_c[0];
            let vy = sy - pos_c[1];
            let vz = -pos_c[2];
            let r2 = vx * vx + vy * vy + vz * vz;
            let r = r2.sqrt();
            if r <= 1e-9 {
                continue;
            }
            let cos_src = (-vz) / r;
            let cos_surf = (vx * n_c[0] + vy * n_c[1] + vz * n_c[2]) / r;
            if cos_src > 0.0 && cos_surf > 0.0 {
                sum += (cos_src * cos_surf / r2) * da;
            }
        }
    }
    sum
}

/// Precomputed nearest-vertex Voronoi index map over the face bounding box so
/// 2,000-trial Monte Carlo renders stay exact and run in milliseconds.
struct PoseVoronoiCache {
    width: u32,
    height: u32,
    pose: Pose3D,
    landmarks: Vec<(f32, f32)>,
    bbox: [f32; 4],
    bx0: usize,
    by0: usize,
    bx1: usize,
    by1: usize,
    nearest_vert: Vec<u8>,
}

impl PoseVoronoiCache {
    fn new(width: u32, height: u32, pose: Pose3D, lm_len: usize) -> Result<Self, String> {
        let (landmarks, bbox) = build_synthetic_landmarks(width, height, &pose, lm_len, 0.30, 7.0)?;
        let w = width as usize;
        let h = height as usize;
        let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
        let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
        let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
        let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
        let bw = bx1 - bx0 + 1;
        let bh = by1 - by0 + 1;
        let mut nearest_vert = vec![0u8; bw * bh];
        let v_coords: [(f64, f64); 82] = std::array::from_fn(|i| {
            let (mx, my) = landmarks[usize::from(PHOTOMETRY_SKIN_MESH[i].id)];
            (f64::from(mx), f64::from(my))
        });
        for py in by0..=by1 {
            let yf = py as f64;
            let row_off = (py - by0) * bw;
            for px in bx0..=bx1 {
                let xf = px as f64;
                let mut best_i = 0usize;
                let mut best_d2 = f64::INFINITY;
                for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                    let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                    if d2 < best_d2 {
                        best_d2 = d2;
                        best_i = i;
                    }
                }
                nearest_vert[row_off + (px - bx0)] = best_i as u8;
            }
        }
        Ok(Self {
            width,
            height,
            pose,
            landmarks,
            bbox,
            bx0,
            by0,
            bx1,
            by1,
            nearest_vert,
        })
    }
}

#[derive(Clone, Copy)]
enum ClrSurface {
    Real3D,
    FlatPlane,
    FlatGlossy { spec_frac: f64 },
    BentCylinder { radius_cm: f64 },
    PinchedNose { height_cm: f64, width_cm: f64 },
    GlossyMirrorStep { width_cm: f64 },
}

struct ClrRenderOpts {
    surface: ClrSurface,
    albedo: f64,
    screen_scale: f64,
    amb_to_screen: f64,
    bg_lin: f64,
    bg_gain_pos: [f64; 3],
    bg_gain_neg: [f64; 3],
    sigma_dn: f64,
    equal_flux_base: bool,
}

type HoldBufferTriplet = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>);

fn render_clr_triplet_cached(
    cache: &PoseVoronoiCache,
    opts: &ClrRenderOpts,
    n_frames_per_hold: usize,
    rng: &mut SplitMix64,
) -> Result<HoldBufferTriplet, String> {
    let z_cm = f64::from(cache.pose.translation_cm[2]);
    let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
        + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
    let norm_screen = opts.screen_scale / e_ref.max(1e-9);
    let e_amb = opts.amb_to_screen * opts.screen_scale;

    let mut vert_base = [0.0_f64; 82];
    let mut vert_pos = [0.0_f64; 82];
    let mut vert_neg = [0.0_f64; 82];

    for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
        let pc = cache
            .pose
            .transform_point_cm(v.pos_w)
            .ok_or_else(|| "pose transform failed".to_string())?;
        let nc = cache
            .pose
            .rotate_normal(v.n_w)
            .ok_or_else(|| "pose normal failed".to_string())?;
        let (ep_raw, em_raw) = match opts.surface {
            ClrSurface::Real3D => (
                panel_half_irrad(pc, nc, true) * norm_screen,
                panel_half_irrad(pc, nc, false) * norm_screen,
            ),
            ClrSurface::FlatPlane => (
                panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], true) * norm_screen,
                panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], false) * norm_screen,
            ),
            ClrSurface::FlatGlossy { spec_frac } => {
                let ep_d =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], true) * norm_screen;
                let em_d =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], false) * norm_screen;
                let spec = spec_frac * opts.screen_scale;
                let ramp = (pc[0] / 8.0).clamp(-1.0, 1.0);
                (
                    ep_d + spec * 0.5 * (1.0 + ramp),
                    em_d + spec * 0.5 * (1.0 - ramp),
                )
            }
            ClrSurface::BentCylinder { radius_cm } => {
                let x = v.pos_w[0];
                let z_cyl = z_cm - ((radius_cm * radius_cm - x * x).max(1.0).sqrt() - radius_cm);
                let sin_a = (x / radius_cm).clamp(-0.95, 0.95);
                let cos_a = (1.0 - sin_a * sin_a).max(0.01).sqrt();
                let n_cyl = [sin_a, 0.0, -cos_a];
                (
                    panel_half_irrad([x, v.pos_w[1], z_cyl], n_cyl, true) * norm_screen,
                    panel_half_irrad([x, v.pos_w[1], z_cyl], n_cyl, false) * norm_screen,
                )
            }
            ClrSurface::PinchedNose {
                height_cm,
                width_cm,
            } => {
                let x = v.pos_w[0];
                let y = v.pos_w[1];
                let gy = (-((y + 0.5) / 3.5).powi(2)).exp();
                let gx = (-(x / width_cm).powi(2)).exp();
                let z_p = z_cm - height_cm * gx * gy;
                let dzdx = -height_cm * (-2.0 * x / (width_cm * width_cm)) * gx * gy;
                let dzdy = -height_cm * (-2.0 * (y + 0.5) / (3.5 * 3.5)) * gx * gy;
                let nl = (dzdx * dzdx + dzdy * dzdy + 1.0).sqrt();
                let n_p = [dzdx / nl, dzdy / nl, -1.0 / nl];
                (
                    panel_half_irrad([x, y, z_p], n_p, true) * norm_screen,
                    panel_half_irrad([x, y, z_p], n_p, false) * norm_screen,
                )
            }
            ClrSurface::GlossyMirrorStep { width_cm } => {
                let ep_d = panel_half_irrad([v.pos_w[0], v.pos_w[1], z_cm], [0.0, 0.0, -1.0], true)
                    * norm_screen;
                let em_d =
                    panel_half_irrad([v.pos_w[0], v.pos_w[1], z_cm], [0.0, 0.0, -1.0], false)
                        * norm_screen;
                let step = (v.pos_w[0] / width_cm).tanh();
                let spec = 0.25 * opts.screen_scale;
                (
                    ep_d + spec * 0.5 * (1.0 + step),
                    em_d + spec * 0.5 * (1.0 - step),
                )
            }
        };
        let eb = if opts.equal_flux_base {
            e_amb + 0.5 * (ep_raw + em_raw)
        } else {
            e_amb
        };
        vert_base[i] = opts.albedo * eb;
        vert_pos[i] = opts.albedo * (e_amb + ep_raw);
        vert_neg[i] = opts.albedo * (e_amb + em_raw);
    }

    let w = cache.width as usize;
    let h = cache.height as usize;
    let bw = cache.bx1 - cache.bx0 + 1;
    let noisy = opts.sigma_dn > 0.0;
    let mut noise_lut = [0i16; 1024];
    if noisy {
        for slot in &mut noise_lut {
            *slot = (opts.sigma_dn * rng.next_normal() * 256.0)
                .round()
                .clamp(-32_000.0, 32_000.0) as i16;
        }
    }

    let mut paint_hold = |vert_y: &[f64; 82], gain: [f64; 3]| -> Vec<Vec<u8>> {
        let mut frames = Vec::with_capacity(n_frames_per_hold);
        let bg_dn = [
            linear_to_srgb_dn(opts.bg_lin * gain[0]),
            linear_to_srgb_dn(opts.bg_lin * gain[1]),
            linear_to_srgb_dn(opts.bg_lin * gain[2]),
        ];
        let bg_fp = [
            (bg_dn[0] * 256.0).round() as i32 + 128,
            (bg_dn[1] * 256.0).round() as i32 + 128,
            (bg_dn[2] * 256.0).round() as i32 + 128,
        ];
        let bg_u8 = [
            bg_dn[0].round().clamp(0.0, 255.0) as u8,
            bg_dn[1].round().clamp(0.0, 255.0) as u8,
            bg_dn[2].round().clamp(0.0, 255.0) as u8,
        ];
        let mut vert_fp = [[0i32; 3]; 82];
        let mut vert_u8 = [[0u8; 3]; 82];
        for (i, &vy) in vert_y.iter().enumerate() {
            for (c, &gc) in gain.iter().enumerate() {
                let d = linear_to_srgb_dn(vy * gc);
                vert_fp[i][c] = (d * 256.0).round() as i32 + 128;
                vert_u8[i][c] = d.round().clamp(0.0, 255.0) as u8;
            }
        }
        let fill_bg_noisy = |slice: &mut [u8], r_gen: &mut SplitMix64| {
            let mut pairs = slice.chunks_exact_mut(6);
            for p in &mut pairs {
                let r = r_gen.next_u64();
                p[0] = ((bg_fp[0] + i32::from(noise_lut[(r & 1023) as usize])) >> 8).clamp(0, 255)
                    as u8;
                p[1] = ((bg_fp[1] + i32::from(noise_lut[((r >> 10) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
                p[2] = ((bg_fp[2] + i32::from(noise_lut[((r >> 20) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
                p[3] = ((bg_fp[0] + i32::from(noise_lut[((r >> 30) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
                p[4] = ((bg_fp[1] + i32::from(noise_lut[((r >> 40) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
                p[5] = ((bg_fp[2] + i32::from(noise_lut[((r >> 50) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
            }
            let rem = pairs.into_remainder();
            if rem.len() == 3 {
                let r = r_gen.next_u64();
                rem[0] = ((bg_fp[0] + i32::from(noise_lut[(r & 1023) as usize])) >> 8).clamp(0, 255)
                    as u8;
                rem[1] = ((bg_fp[1] + i32::from(noise_lut[((r >> 10) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
                rem[2] = ((bg_fp[2] + i32::from(noise_lut[((r >> 20) & 1023) as usize])) >> 8)
                    .clamp(0, 255) as u8;
            }
        };
        let fill_bg_clean = |slice: &mut [u8]| {
            for px in slice.chunks_exact_mut(3) {
                px.copy_from_slice(&bg_u8);
            }
        };
        let row_bytes = w * 3;
        let left_bytes = cache.bx0 * 3;
        let right_byte_start = (cache.bx1 + 1) * 3;
        for _ in 0..n_frames_per_hold {
            let mut buf = vec![0u8; w * h * 3];
            let top_end = cache.by0 * row_bytes;
            let bot_start = (cache.by1 + 1) * row_bytes;
            if noisy {
                fill_bg_noisy(&mut buf[..top_end], rng);
                fill_bg_noisy(&mut buf[bot_start..], rng);
            } else {
                fill_bg_clean(&mut buf[..top_end]);
                fill_bg_clean(&mut buf[bot_start..]);
            }
            for py in cache.by0..=cache.by1 {
                let row_start = py * row_bytes;
                let row_slice = &mut buf[row_start..row_start + row_bytes];
                if noisy {
                    fill_bg_noisy(&mut row_slice[..left_bytes], rng);
                    fill_bg_noisy(&mut row_slice[right_byte_start..], rng);
                } else {
                    fill_bg_clean(&mut row_slice[..left_bytes]);
                    fill_bg_clean(&mut row_slice[right_byte_start..]);
                }
                let row_v = (py - cache.by0) * bw;
                let face_slice = &mut row_slice[left_bytes..right_byte_start];
                let nearest_row = &cache.nearest_vert[row_v..row_v + bw];
                if noisy {
                    for (px_chunk, &vi_u8) in face_slice.chunks_exact_mut(3).zip(nearest_row.iter())
                    {
                        let vfp = vert_fp[usize::from(vi_u8)];
                        let r = rng.next_u64();
                        px_chunk[0] = ((vfp[0] + i32::from(noise_lut[(r & 1023) as usize])) >> 8)
                            .clamp(0, 255) as u8;
                        px_chunk[1] = ((vfp[1] + i32::from(noise_lut[((r >> 10) & 1023) as usize]))
                            >> 8)
                            .clamp(0, 255) as u8;
                        px_chunk[2] = ((vfp[2] + i32::from(noise_lut[((r >> 20) & 1023) as usize]))
                            >> 8)
                            .clamp(0, 255) as u8;
                    }
                } else {
                    for (px_chunk, &vi_u8) in face_slice.chunks_exact_mut(3).zip(nearest_row.iter())
                    {
                        px_chunk.copy_from_slice(&vert_u8[usize::from(vi_u8)]);
                    }
                }
            }
            frames.push(buf);
        }
        frames
    };

    Ok((
        paint_hold(&vert_base, [1.0, 1.0, 1.0]),
        paint_hold(&vert_pos, opts.bg_gain_pos),
        paint_hold(&vert_neg, opts.bg_gain_neg),
    ))
}

fn gaussian_blur_grid(grid: &[f64], w: usize, h: usize, sigma: f64) -> Vec<f64> {
    if sigma <= 0.0 {
        return grid.to_vec();
    }
    let rad = (3.0 * sigma).ceil() as isize;
    let mut kern = Vec::new();
    let mut ksum = 0.0;
    for k in -rad..=rad {
        let v = (-0.5 * ((k as f64) / sigma).powi(2)).exp();
        kern.push(v);
        ksum += v;
    }
    for v in &mut kern {
        *v /= ksum;
    }
    let mut tmp = vec![0.0_f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0;
            for (ki, &kv) in kern.iter().enumerate() {
                let dx = ki as isize - rad;
                let xx = (x as isize + dx).clamp(0, w as isize - 1) as usize;
                acc += kv * grid[y * w + xx];
            }
            tmp[y * w + x] = acc;
        }
    }
    let mut out = vec![0.0_f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0;
            for (ki, &kv) in kern.iter().enumerate() {
                let dy = ki as isize - rad;
                let yy = (y as isize + dy).clamp(0, h as isize - 1) as usize;
                acc += kv * tmp[yy * w + x];
            }
            out[y * w + x] = acc;
        }
    }
    out
}

#[derive(Clone, Copy)]
struct SpecDiffSceneParams {
    width: u32,
    height: u32,
    is_flat: bool,
    glossy_tablet_spec: f64,
    amb_dir: [f64; 3],
    amb_weight: f64,
    rho_skin: f64,
    rho_iris: f64,
    rho_sclera: f64,
    has_cornea: bool,
    cornea_f0: f64,
    glasses_f: f64,
    psf_sigma: f64,
    bg_lin: f64,
    bg_gain: [f64; 3],
    bg_quad_spill: bool,
    tight_crop: bool,
    lm_len: usize,
    ear_scale: f64,
}

impl SpecDiffSceneParams {
    fn default_live() -> Self {
        Self {
            width: 640,
            height: 480,
            is_flat: false,
            glossy_tablet_spec: 0.0,
            amb_dir: [0.0, 0.0, 1.0],
            amb_weight: 0.0,
            rho_skin: 0.50,
            rho_iris: 0.08,
            rho_sclera: 0.70,
            has_cornea: true,
            cornea_f0: 0.025,
            glasses_f: 0.0,
            psf_sigma: 0.9,
            bg_lin: 0.08,
            bg_gain: [1.0, 1.0, 1.0],
            bg_quad_spill: false,
            tight_crop: false,
            lm_len: TIER2_MESH_N_IRIS,
            ear_scale: 0.30,
        }
    }
}

struct SpecDiffFixture {
    pose: Pose3D,
    landmarks: Vec<(f32, f32)>,
    bbox: [f32; 4],
    base_rgb: Vec<u8>,
    flash_rgb: Vec<u8>,
}

fn render_specdiff_pair(p: &SpecDiffSceneParams) -> Result<SpecDiffFixture, String> {
    let pose = make_pose(0.0, 0.0, 45.0);
    let (lm, mut bbox) =
        build_synthetic_landmarks(p.width, p.height, &pose, p.lm_len, p.ear_scale, 7.0)?;
    if p.tight_crop {
        bbox = [4.0, 4.0, p.width as f32 - 4.0, p.height as f32 - 4.0];
    }
    let w = p.width as usize;
    let h = p.height as usize;

    let e_flash_scale = 0.25_f64;
    let e_amb_base = 0.30_f64;
    let mut base_grid = vec![p.bg_lin; w * h];
    let mut flash_grid = vec![p.bg_lin; w * h];

    let mut vert_yb = [0.0_f64; 82];
    let mut vert_yf = [0.0_f64; 82];
    let mut v_coords = [(0.0_f64, 0.0_f64); 82];
    for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
        let nc = pose
            .rotate_normal(v.n_w)
            .ok_or_else(|| "specdiff pose normal failed".to_string())?;
        let nt = [nc[0], -nc[1], -nc[2]];
        let surf_n = if p.is_flat { [0.0, 0.0, 1.0] } else { nt };
        let dot_a =
            (surf_n[0] * p.amb_dir[0] + surf_n[1] * p.amb_dir[1] + surf_n[2] * p.amb_dir[2])
                .max(0.0);
        let e_amb = e_amb_base * ((1.0 - p.amb_weight) + p.amb_weight * 2.0 * dot_a);
        let e_fl = e_flash_scale * surf_n[2].max(0.0);
        vert_yb[i] = p.rho_skin * e_amb;
        vert_yf[i] = p.rho_skin * (e_amb + e_fl) + p.glossy_tablet_spec * e_flash_scale;
        let (mx, my) = lm[usize::from(v.id)];
        v_coords[i] = (f64::from(mx), f64::from(my));
    }

    let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
    let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
    let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
    let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
    for y in by0..=by1 {
        let yf = y as f64;
        for x in bx0..=bx1 {
            let xf = x as f64;
            let mut best_i = 0usize;
            let mut best_d2 = f64::INFINITY;
            for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                if d2 < best_d2 {
                    best_d2 = d2;
                    best_i = i;
                }
            }
            base_grid[y * w + x] = vert_yb[best_i];
            flash_grid[y * w + x] = vert_yf[best_i];
        }
    }

    if p.lm_len >= TIER2_MESH_N_IRIS {
        if let Ok(pair) = validate_iris_geometry(&lm, p.width, p.height) {
            for eye in [&pair.left, &pair.right] {
                let ox0 =
                    (eye.orbit_bbox[0].floor() as isize - 4).clamp(0, w as isize - 1) as usize;
                let oy0 =
                    (eye.orbit_bbox[1].floor() as isize - 4).clamp(0, h as isize - 1) as usize;
                let ox1 = (eye.orbit_bbox[2].ceil() as isize + 4).clamp(0, w as isize - 1) as usize;
                let oy1 = (eye.orbit_bbox[3].ceil() as isize + 4).clamp(0, h as isize - 1) as usize;
                let pw = ox1 - ox0 + 1;
                let ph = oy1 - oy0 + 1;
                let mut patch_b = vec![0.0_f64; pw * ph];
                let mut patch_f = vec![0.0_f64; pw * ph];
                let cx = eye.center_px[0];
                let cy = eye.center_px[1];
                let eye_a = 0.5 * eye.eye_width_px;
                let eye_b = (cy - eye.upper_lid_y_px).max(1.0);
                for py in 0..ph {
                    let y = (oy0 + py) as f64;
                    for px in 0..pw {
                        let x = (ox0 + px) as f64;
                        let d = (x - cx).hypot(y - cy);
                        let in_eye = ((x - cx) / eye_a).powi(2) + ((y - cy) / eye_b).powi(2) <= 1.0;
                        let rho = if in_eye {
                            if d <= eye.radius_px {
                                p.rho_iris
                            } else {
                                p.rho_sclera
                            }
                        } else {
                            p.rho_skin
                        };
                        let yb = rho * e_amb_base;
                        let mut yf = rho * (e_amb_base + e_flash_scale);
                        if p.has_cornea
                            && (x - (cx + 0.5)).abs() <= 1.42
                            && (y - (cy - 0.3)).abs() <= 0.885
                        {
                            yf += p.cornea_f0 * (e_flash_scale / 0.10);
                        }
                        if p.glasses_f > 0.0 && (x - cx).abs() <= 18.0 && (y - cy).abs() <= 10.0 {
                            yf += p.glasses_f * (e_flash_scale / 0.10);
                        }
                        patch_b[py * pw + px] = yb;
                        patch_f[py * pw + px] = yf;
                    }
                }
                let blur_b = gaussian_blur_grid(&patch_b, pw, ph, p.psf_sigma);
                let blur_f = gaussian_blur_grid(&patch_f, pw, ph, p.psf_sigma);
                for py in 0..ph {
                    for px in 0..pw {
                        base_grid[(oy0 + py) * w + (ox0 + px)] = blur_b[py * pw + px];
                        flash_grid[(oy0 + py) * w + (ox0 + px)] = blur_f[py * pw + px];
                    }
                }
            }
        }
    }

    let mut base_rgb = vec![0u8; w * h * 3];
    let mut flash_rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let idx = y * w + x;
            let off = idx * 3;
            let quad_mult = if p.bg_quad_spill && x < w / 2 && y < h / 2 {
                1.45
            } else {
                1.0
            };
            for c in 0..3 {
                base_rgb[off + c] = linear_to_srgb_u8(base_grid[idx]);
                flash_rgb[off + c] = linear_to_srgb_u8(flash_grid[idx] * p.bg_gain[c] * quad_mult);
            }
        }
    }

    Ok(SpecDiffFixture {
        pose,
        landmarks: lm,
        bbox,
        base_rgb,
        flash_rgb,
    })
}

#[derive(Clone, Copy)]
struct NirRenderParams {
    width: u32,
    height: u32,
    d_pupil_left: f64,
    d_pupil_right: f64,
    glint_offset: Option<(isize, isize)>,
    gaze_dx: f64,
    gain: f64,
    pedestal: f64,
    i_iris: f64,
    i_pupil: f64,
}

fn render_nir_eye_frame(pair: &ValidatedIrisPair, p: &NirRenderParams) -> Vec<u8> {
    let w = p.width as usize;
    let h = p.height as usize;
    let mut img = vec![150u8; w * h];

    for (eye, d_pupil) in [(&pair.left, p.d_pupil_left), (&pair.right, p.d_pupil_right)] {
        let r_p = 0.5 * d_pupil;
        let cx = eye.center_px[0];
        let cy = eye.center_px[1];
        let r_i = eye.radius_px;
        let x0 = ((cx - 2.0 * r_i).floor() as isize).max(0) as usize;
        let x1 = ((cx + 2.0 * r_i).ceil() as isize).min(w as isize - 1) as usize;
        let y0 = ((cy - 2.0 * r_i).floor() as isize).max(0) as usize;
        let y1 = ((cy + 2.0 * r_i).ceil() as isize).min(h as isize - 1) as usize;

        for y in y0..=y1 {
            for x in x0..=x1 {
                let mut acc = 0.0;
                for sy in 0..5 {
                    let py = y as f64 - 0.4 + 0.2 * sy as f64;
                    for sx in 0..5 {
                        let px = x as f64 - 0.4 + 0.2 * sx as f64;
                        let dp = (px - (cx + p.gaze_dx)).hypot(py - cy);
                        let di = (px - cx).hypot(py - cy);
                        let v = if dp <= r_p {
                            p.i_pupil
                        } else if di <= r_i {
                            p.i_iris
                        } else {
                            155.0
                        };
                        acc += v;
                    }
                }
                let val = (p.gain * (acc / 25.0) + p.pedestal)
                    .round()
                    .clamp(0.0, 255.0) as u8;
                img[y * w + x] = val;
            }
        }

        if let Some((gx_off, gy_off)) = p.glint_offset {
            let gx0 = cx.round() as isize + gx_off;
            let gy0 = cy.round() as isize + gy_off;
            for dy in 0..=1 {
                for dx in 0..=1 {
                    let xx = gx0 + dx;
                    let yy = gy0 + dy;
                    if xx >= 0 && yy >= 0 && (xx as usize) < w && (yy as usize) < h {
                        img[(yy as usize) * w + (xx as usize)] = 252;
                    }
                }
            }
        }
    }
    img
}

struct UnifiedRgbFixture {
    width: u32,
    height: u32,
    pose: Pose3D,
    landmarks: Vec<(f32, f32)>,
    bbox: [f32; 4],
    base_rgb: Vec<u8>,
    white_rgb: Vec<u8>,
    pos_x_rgb: Vec<u8>,
    neg_x_rgb: Vec<u8>,
    torn_rgb: Vec<u8>,
}

fn build_unified_live_rgb_fixture(width: u32, height: u32) -> Result<UnifiedRgbFixture, String> {
    let w = width as usize;
    let h = height as usize;
    let pose = make_pose(0.0, 0.0, 45.0);
    let r_iris = if width >= 640 && height >= 480 {
        9.0
    } else {
        7.0
    };
    let (lm, bbox) =
        build_synthetic_landmarks(width, height, &pose, TIER2_MESH_N_IRIS, 0.30, r_iris)?;

    let rho_skin = 0.45_f64;
    let e_amb = 0.30_f64;
    let e_flash_scale = 0.25_f64;
    let screen_scale = 0.30_f64;
    let bg_lin = 0.08_f64;

    let z_cm = f64::from(pose.translation_cm[2]);
    let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
        + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
    let norm_screen = screen_scale / e_ref.max(1e-9);

    let mut vert_base = [0.0_f64; 82];
    let mut vert_white = [0.0_f64; 82];
    let mut vert_pos = [0.0_f64; 82];
    let mut vert_neg = [0.0_f64; 82];
    let mut v_coords = [(0.0_f64, 0.0_f64); 82];

    for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
        let pc = pose
            .transform_point_cm(v.pos_w)
            .ok_or_else(|| "unified pose transform failed".to_string())?;
        let nc = pose
            .rotate_normal(v.n_w)
            .ok_or_else(|| "unified pose normal failed".to_string())?;
        let nt = [nc[0], -nc[1], -nc[2]];
        let ep = panel_half_irrad(pc, nc, true) * norm_screen;
        let em = panel_half_irrad(pc, nc, false) * norm_screen;
        vert_base[i] = rho_skin * e_amb;
        vert_white[i] = rho_skin * (e_amb + e_flash_scale * nt[2].max(0.0));
        vert_pos[i] = rho_skin * (e_amb + ep);
        vert_neg[i] = rho_skin * (e_amb + em);
        let (mx, my) = lm[usize::from(v.id)];
        v_coords[i] = (f64::from(mx), f64::from(my));
    }

    let mut base_grid = vec![bg_lin; w * h];
    let mut white_grid = vec![bg_lin; w * h];
    let mut pos_grid = vec![bg_lin; w * h];
    let mut neg_grid = vec![bg_lin; w * h];

    let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
    let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
    let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
    let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
    for y in by0..=by1 {
        let yf = y as f64;
        for x in bx0..=bx1 {
            let xf = x as f64;
            let mut best_i = 0usize;
            let mut best_d2 = f64::INFINITY;
            for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                if d2 < best_d2 {
                    best_d2 = d2;
                    best_i = i;
                }
            }
            let idx = y * w + x;
            base_grid[idx] = vert_base[best_i];
            white_grid[idx] = vert_white[best_i];
            pos_grid[idx] = vert_pos[best_i];
            neg_grid[idx] = vert_neg[best_i];
        }
    }

    let pair = validate_iris_geometry(&lm, width, height)
        .map_err(|e| format!("unified iris invalid: {e:?}"))?;
    for eye in [&pair.left, &pair.right] {
        let ox0 = (eye.orbit_bbox[0].floor() as isize - 4).clamp(0, w as isize - 1) as usize;
        let oy0 = (eye.orbit_bbox[1].floor() as isize - 4).clamp(0, h as isize - 1) as usize;
        let ox1 = (eye.orbit_bbox[2].ceil() as isize + 4).clamp(0, w as isize - 1) as usize;
        let oy1 = (eye.orbit_bbox[3].ceil() as isize + 4).clamp(0, h as isize - 1) as usize;
        let pw = ox1 - ox0 + 1;
        let ph = oy1 - oy0 + 1;
        let mut patch_b = vec![0.0_f64; pw * ph];
        let mut patch_w = vec![0.0_f64; pw * ph];
        let cx = eye.center_px[0];
        let cy = eye.center_px[1];
        let eye_a = 0.5 * eye.eye_width_px;
        let eye_b = (cy - eye.upper_lid_y_px).max(1.0);
        for py in 0..ph {
            let y = (oy0 + py) as f64;
            for px in 0..pw {
                let x = (ox0 + px) as f64;
                let d = (x - cx).hypot(y - cy);
                let in_eye = ((x - cx) / eye_a).powi(2) + ((y - cy) / eye_b).powi(2) <= 1.0;
                let rho = if in_eye {
                    if d <= eye.radius_px {
                        0.08
                    } else {
                        0.65
                    }
                } else {
                    rho_skin
                };
                let yb = rho * e_amb;
                let mut yw = rho * (e_amb + e_flash_scale);
                if (x - (cx + 0.5)).abs() <= 1.42 && (y - (cy - 0.3)).abs() <= 0.885 {
                    yw += 0.025 * (e_flash_scale / 0.10);
                }
                patch_b[py * pw + px] = yb;
                patch_w[py * pw + px] = yw;
            }
        }
        let blur_b = gaussian_blur_grid(&patch_b, pw, ph, 0.8);
        let blur_w = gaussian_blur_grid(&patch_w, pw, ph, 0.8);
        for py in 0..ph {
            for px in 0..pw {
                let idx = (oy0 + py) * w + (ox0 + px);
                base_grid[idx] = blur_b[py * pw + px];
                white_grid[idx] = blur_w[py * pw + px];
            }
        }
    }

    let mut torn_grid = pos_grid.clone();
    let mid_y = (by0 + by1) / 2;
    for y in by0..=by1 {
        for x in bx0..=bx1 {
            torn_grid[y * w + x] = if y < mid_y { 0.72 } else { 0.10 };
        }
    }

    let to_rgb = |grid: &[f64]| -> Vec<u8> {
        let mut buf = vec![0u8; w * h * 3];
        for (idx, &val) in grid.iter().enumerate() {
            let u = linear_to_srgb_u8(val);
            let off = idx * 3;
            buf[off] = u;
            buf[off + 1] = u;
            buf[off + 2] = u;
        }
        buf
    };

    Ok(UnifiedRgbFixture {
        width,
        height,
        pose,
        landmarks: lm,
        bbox,
        base_rgb: to_rgb(&base_grid),
        white_rgb: to_rgb(&white_grid),
        pos_x_rgb: to_rgb(&pos_grid),
        neg_x_rgb: to_rgb(&neg_grid),
        torn_rgb: to_rgb(&torn_grid),
    })
}

fn push_rgb<'a>(
    out: &mut Vec<Tier2RgbFrame<'a>>,
    fx: &'a UnifiedRgbFixture,
    ts: u64,
    buf: &'a [u8],
) {
    out.push(Tier2RgbFrame {
        timestamp_ms: ts,
        view: RgbView {
            data: buf,
            width: fx.width,
            height: fx.height,
        },
        bbox: fx.bbox,
        landmarks: &fx.landmarks,
        pose: fx.pose,
    });
}

fn build_unified_rgb_timeline<'a>(
    fx: &'a UnifiedRgbFixture,
    run_start_ms: u64,
    baseline_pre_ms: u64,
    physical_pos_first: bool,
    tear_mode: Option<bool>,
) -> Vec<Tier2RgbFrame<'a>> {
    let b0 = baseline_pre_ms;
    let (buf_a, buf_b) = if physical_pos_first {
        (&fx.pos_x_rgb, &fx.neg_x_rgb)
    } else {
        (&fx.neg_x_rgb, &fx.pos_x_rgb)
    };
    let mut frames = Vec::with_capacity(15);
    push_rgb(&mut frames, fx, run_start_ms, &fx.base_rgb);
    push_rgb(&mut frames, fx, run_start_ms + 33, &fx.base_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 20, &fx.white_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 160, &fx.white_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 193, &fx.white_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 245, buf_a);

    match tear_mode {
        None => {
            push_rgb(&mut frames, fx, run_start_ms + b0 + 385, buf_a);
            push_rgb(&mut frames, fx, run_start_ms + b0 + 418, buf_a);
        }
        Some(true) => {
            push_rgb(&mut frames, fx, run_start_ms + b0 + 382, buf_a);
            push_rgb(&mut frames, fx, run_start_ms + b0 + 400, &fx.torn_rgb);
            push_rgb(&mut frames, fx, run_start_ms + b0 + 420, buf_a);
        }
        Some(false) => {
            push_rgb(&mut frames, fx, run_start_ms + b0 + 385, buf_a);
            push_rgb(&mut frames, fx, run_start_ms + b0 + 418, &fx.torn_rgb);
        }
    }

    push_rgb(&mut frames, fx, run_start_ms + b0 + 470, buf_b);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 610, buf_b);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 643, buf_b);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 695, &fx.base_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 730, &fx.base_rgb);
    push_rgb(&mut frames, fx, run_start_ms + b0 + 760, &fx.base_rgb);
    frames
}

// ---------------------------------------------------------------------------
// Shared real FairFace-on-OULU-NPU bounded-memory metadata cache (Gates 5.2 & 5.3)
// ---------------------------------------------------------------------------

struct RealFaceCompositeMeta {
    group: &'static str,
    face_path: PathBuf,
    bg_idx: usize,
    raw_bbox: [f32; 4],
    raw_landmarks: Vec<(f32, f32)>,
    raw_pose: Pose3D,
    bbox: [f32; 4],
    landmarks: Vec<(f32, f32)>,
    pose: Pose3D,
    paste_x0: usize,
    paste_y0: usize,
    paste_w: usize,
    paste_h: usize,
}

struct RealFaceComposite<'a> {
    meta: &'a RealFaceCompositeMeta,
    canvas: LoadedImage,
    raw_face_crop: LoadedImage,
}

fn materialize_composite<'a>(
    meta: &'a RealFaceCompositeMeta,
    face_img: LoadedImage,
    bgs: &[LoadedImage],
) -> Option<RealFaceComposite<'a>> {
    let bg = bgs.get(meta.bg_idx)?;
    let fw = face_img.width as usize;
    let fh = face_img.height as usize;
    let cw = bg.width as usize;
    let ch = bg.height as usize;
    if fw != meta.paste_w
        || fh != meta.paste_h
        || meta.paste_x0 + fw > cw
        || meta.paste_y0 + fh > ch
    {
        return None;
    }
    let mut canvas_rgb = bg.rgb.clone();
    for y in 0..fh {
        let src_row = y * fw * 3;
        let dst_row = ((meta.paste_y0 + y) * cw + meta.paste_x0) * 3;
        canvas_rgb[dst_row..dst_row + fw * 3]
            .copy_from_slice(&face_img.rgb[src_row..src_row + fw * 3]);
    }
    Some(RealFaceComposite {
        meta,
        canvas: LoadedImage {
            rgb: canvas_rgb,
            width: bg.width,
            height: bg.height,
        },
        raw_face_crop: face_img,
    })
}

struct RealDatasetCache {
    oulu_bgs: Option<Vec<LoadedImage>>,
    fairface_metas: Option<Vec<RealFaceCompositeMeta>>,
}

impl RealDatasetCache {
    fn empty() -> Self {
        Self {
            oulu_bgs: None,
            fairface_metas: None,
        }
    }

    fn ensure_oulu_bgs(
        &mut self,
        datasets_root: &Path,
        max_bgs: usize,
    ) -> Result<&[LoadedImage], String> {
        if self.oulu_bgs.is_none() {
            let oulu_root = datasets_root.join("oulu_npu");
            let mut all_paths = Vec::new();
            for sub in ["true", "false"] {
                let d = oulu_root.join(sub);
                if d.is_dir() {
                    all_paths.extend(list_sorted_images(&d, &["jpg", "jpeg", "png"])?);
                }
            }
            all_paths.sort();
            let idxs = evenly_spaced_indices(all_paths.len(), max_bgs.max(4));
            let chosen: Vec<PathBuf> = idxs.into_iter().map(|i| all_paths[i].clone()).collect();
            let mut bgs = Vec::new();
            let lut =
                InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
            for chunk in chosen.chunks(16) {
                for img in load_images_chunked(chunk, 16).into_iter().flatten() {
                    if let Some(bg640) = extract_oulu_background_canvas(&img, &lut) {
                        bgs.push(bg640);
                    }
                }
            }
            if bgs.is_empty() {
                return Err(format!(
                    "no valid 640x480 oulu_npu background canvases found under {}",
                    oulu_root.display()
                ));
            }
            self.oulu_bgs = Some(bgs);
        }
        self.oulu_bgs
            .as_deref()
            .ok_or_else(|| "oulu_npu bg cache unavailable".to_string())
    }

    fn ensure_fairface_metas(
        &mut self,
        datasets_root: &Path,
        recog_root: &Path,
        models: &mut VisionModels,
        max_per_group: usize,
    ) -> Result<(&[RealFaceCompositeMeta], &[LoadedImage]), String> {
        if self.fairface_metas.is_none() {
            let bg_cap = max_per_group.clamp(12, 40);
            let bgs = self.ensure_oulu_bgs(datasets_root, bg_cap)?.to_vec();
            let ff_root = recog_root.join("fairface");
            let mut out = Vec::new();
            let mut bg_idx = 0usize;

            for group in FAIRFACE_GROUPS {
                let dir = ff_root.join(group);
                let all_imgs = list_sorted_images(&dir, &["jpg", "jpeg", "png"])?;
                let idxs = evenly_spaced_indices(all_imgs.len(), max_per_group);
                let paths: Vec<PathBuf> = idxs.into_iter().map(|i| all_imgs[i].clone()).collect();

                for chunk in paths.chunks(32) {
                    let loaded = load_images_chunked(chunk, 32);
                    for (path, face_res) in chunk.iter().zip(loaded.into_iter()) {
                        let Ok(face_img) = face_res else {
                            continue;
                        };
                        let Some(raw_bbox) = models.detect_top(&face_img) else {
                            continue;
                        };
                        let Some(raw_lm) = models.extract_mesh_478(&face_img, &raw_bbox) else {
                            continue;
                        };
                        let Some(raw_pose) =
                            solve_odlt_lost(&raw_lm, face_img.width, face_img.height, None)
                        else {
                            continue;
                        };
                        let chosen_bg = bg_idx % bgs.len();
                        let bg = &bgs[chosen_bg];
                        bg_idx += 1;

                        let fw = face_img.width as usize;
                        let fh = face_img.height as usize;
                        let cw = bg.width as usize;
                        let ch = bg.height as usize;
                        if fw >= cw || fh >= ch {
                            continue;
                        }
                        let paste_x0 = (cw - fw) / 2;
                        let paste_y0 = (ch - fh) / 2;
                        let mut canvas_rgb = bg.rgb.clone();
                        for y in 0..fh {
                            let src_row = y * fw * 3;
                            let dst_row = ((paste_y0 + y) * cw + paste_x0) * 3;
                            canvas_rgb[dst_row..dst_row + fw * 3]
                                .copy_from_slice(&face_img.rgb[src_row..src_row + fw * 3]);
                        }
                        let canvas = LoadedImage {
                            rgb: canvas_rgb,
                            width: bg.width,
                            height: bg.height,
                        };
                        let shifted_bbox = [
                            raw_bbox[0] + paste_x0 as f32,
                            raw_bbox[1] + paste_y0 as f32,
                            raw_bbox[2] + paste_x0 as f32,
                            raw_bbox[3] + paste_y0 as f32,
                        ];
                        let Some(comp_lm) = models.extract_mesh_478(&canvas, &shifted_bbox) else {
                            continue;
                        };
                        let Some(comp_pose) =
                            solve_odlt_lost(&comp_lm, canvas.width, canvas.height, None)
                        else {
                            continue;
                        };
                        out.push(RealFaceCompositeMeta {
                            group,
                            face_path: path.clone(),
                            bg_idx: chosen_bg,
                            raw_bbox,
                            raw_landmarks: raw_lm,
                            raw_pose,
                            bbox: shifted_bbox,
                            landmarks: comp_lm,
                            pose: comp_pose,
                            paste_x0,
                            paste_y0,
                            paste_w: fw,
                            paste_h: fh,
                        });
                    }
                }
            }
            self.fairface_metas = Some(out);
        }
        let metas = self
            .fairface_metas
            .as_deref()
            .ok_or_else(|| "fairface composite metadata cache unavailable".to_string())?;
        let bgs = self
            .oulu_bgs
            .as_deref()
            .ok_or_else(|| "oulu_npu bg cache unavailable".to_string())?;
        Ok((metas, bgs))
    }
}

/// Extract a 640x480 room-background tile from an uncropped `oulu_npu` frame
/// (`1080x1920`), picking the upper background region above the subject and
/// verifying `Y_lin >= 0.004` / unclipped pixel validity.
fn extract_oulu_background_canvas(img: &LoadedImage, lut: &InverseCrfLut) -> Option<LoadedImage> {
    let w = img.width as usize;
    let h = img.height as usize;
    let tw = 640usize;
    let th = 480usize;
    if w < tw || h < th {
        return None;
    }
    let candidates = [
        ((w - tw) / 2, 0usize),
        (0usize, 0usize),
        (w - tw, 0usize),
        ((w - tw) / 2, h - th),
    ];
    for (ox, oy) in candidates {
        let mut rgb = vec![0u8; tw * th * 3];
        let mut valid = 0usize;
        let mut total = 0usize;
        for y in 0..th {
            let src = ((oy + y) * w + ox) * 3;
            let dst = y * tw * 3;
            rgb[dst..dst + tw * 3].copy_from_slice(&img.rgb[src..src + tw * 3]);
            if y % 8 == 0 {
                for x in (0..tw).step_by(8) {
                    let off = dst + x * 3;
                    let r = rgb[off];
                    let g = rgb[off + 1];
                    let b = rgb[off + 2];
                    let mx = r.max(g).max(b);
                    let yl = 0.2126 * f64::from(lut.lookup(r))
                        + 0.7152 * f64::from(lut.lookup(g))
                        + 0.0722 * f64::from(lut.lookup(b));
                    if mx < 240 && yl >= 0.006 {
                        valid += 1;
                    }
                    total += 1;
                }
            }
        }
        if total > 0 && (valid as f64 / total as f64) >= 0.60 {
            return Some(LoadedImage {
                rgb,
                width: tw as u32,
                height: th as u32,
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Gate 5.1: Photosensitive Safety & Timeline FSM
// ---------------------------------------------------------------------------

fn run_gate_5_1_safety_fsm(_cli: &Cli) -> Result<Value, String> {
    // 1. Opt-in default false & reduced-motion unconditional refusal.
    let def_policy = Tier2SafetyPolicy::default();
    let default_disabled_ok = def_policy.validate() == Err(SafetyRejection::DisabledByDefault);

    let rm_policy = Tier2SafetyPolicy {
        enabled: true,
        reduced_motion_active: true,
        ..Tier2SafetyPolicy::default()
    };
    let reduced_motion_ok = rm_policy.validate() == Err(SafetyRejection::ReducedMotionActive);

    // 2. Closed chromaticity polytope sweep (2 allowed, 7 rejected) + policy bounds.
    let allowed_chroma = [
        ("d65_white", [1.0, 1.0, 1.0]),
        ("cool_blue_white", [0.80, 0.92, 1.0]),
    ];
    let mut allowed_chroma_ok = 0usize;
    for &(_, rgb) in &allowed_chroma {
        let pol = Tier2SafetyPolicy {
            enabled: true,
            stimulus_linear_rgb: rgb,
            ..Tier2SafetyPolicy::default()
        };
        if pol.validate().is_ok() {
            allowed_chroma_ok += 1;
        }
    }

    let rejected_chroma = [
        ("pure_green", [0.0, 1.0, 0.0]),
        ("pure_blue", [0.0, 0.0, 1.0]),
        ("neon_cyan", [0.0, 1.0, 1.0]),
        ("near_black", [0.01, 0.01, 0.01]),
        ("warm_red", [1.0, 0.50, 0.50]),
        ("nan_channel", [f64::NAN, 1.0, 1.0]),
        ("over_unity", [1.05, 1.0, 1.0]),
    ];
    let mut rejected_chroma_ok = 0usize;
    for &(_, rgb) in &rejected_chroma {
        let pol = Tier2SafetyPolicy {
            enabled: true,
            stimulus_linear_rgb: rgb,
            ..Tier2SafetyPolicy::default()
        };
        if pol.validate() == Err(SafetyRejection::InvalidChromaticity) {
            rejected_chroma_ok += 1;
        }
    }

    let bounds_checks = [
        Tier2SafetyPolicy {
            enabled: true,
            ramp_ms: 32,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::RampDurationOutOfBounds),
        Tier2SafetyPolicy {
            enabled: true,
            ramp_ms: 51,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::RampDurationOutOfBounds),
        Tier2SafetyPolicy {
            enabled: true,
            min_cooldown_ms: 2_499,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::CooldownTooShort),
        Tier2SafetyPolicy {
            enabled: true,
            max_retries_per_session: 3,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::SessionRetryCapReached),
        Tier2SafetyPolicy {
            enabled: true,
            max_flashes_per_challenge: 0,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::InvalidFlashLimit),
        Tier2SafetyPolicy {
            enabled: true,
            max_flashes_per_challenge: 3,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::InvalidFlashLimit),
        Tier2SafetyPolicy {
            enabled: true,
            spatial_light_dark_pairs: 2,
            ..Tier2SafetyPolicy::default()
        }
        .validate()
            == Err(SafetyRejection::PatternStripeViolation),
        (Tier2SafetyPolicy::cosine_ramp_weight(0, 40) - 0.0).abs() < 1e-12,
        (Tier2SafetyPolicy::cosine_ramp_weight(20, 40) - 0.5).abs() < 1e-12,
        (Tier2SafetyPolicy::cosine_ramp_weight(40, 40) - 1.0).abs() < 1e-12,
    ];
    let policy_bounds_ok = bounds_checks.iter().all(|&b| b);

    // 3. Adversarial 15,000 ms (50 ms step) retry + mid-run abort hammer across all 4 modes.
    let valid_policy = Tier2SafetyPolicy {
        enabled: true,
        min_cooldown_ms: 2_500,
        ..Tier2SafetyPolicy::default()
    };
    let modes = [
        (Tier2ChallengeMode::SplitScreenClr, 490u64, 1_470u64),
        (Tier2ChallengeMode::SpecDiffWhite, 265u64, 795u64),
        (Tier2ChallengeMode::UnifiedClrAndSpecDiff, 715u64, 2_145u64),
        (Tier2ChallengeMode::OpportunisticPlrStep, 1_330u64, 3_990u64),
    ];

    let mut mode_reports = Vec::new();
    let mut all_modes_ok = true;
    let mut global_max_flashes_1s = 0usize;
    let mut global_max_3run_exposure_ms = 0u64;

    for &(mode, exp_single_ms, exp_three_ms) in &modes {
        let timing = StimulusTimingConfig::default_for_mode(mode);
        let single_ms = timing.active_modulation_ms(valid_policy.ramp_ms, mode);
        let three_ms = single_ms.saturating_mul(3);
        global_max_3run_exposure_ms = global_max_3run_exposure_ms.max(three_ms);

        // (a) Full 3-run completion hammer (50 ms step over 15,000 ms).
        let mut sched_norm = Tier2StimulusScheduler::new(valid_policy, mode, timing)
            .map_err(|e| format!("scheduler init {mode:?}: {e:?}"))?;
        let mut norm_runs = 0usize;
        let mut norm_retry_cap_hit = false;
        let mut norm_max_1s = 0usize;
        let mut t = 1_000u64;
        while t <= 16_000 {
            if sched_norm.phase() == StimulusPhase::Idle
                || sched_norm.phase() == StimulusPhase::Complete
            {
                match sched_norm.begin_run(t, SplitPolarity::PosXFirst, 100) {
                    Ok(_) => {
                        norm_runs += 1;
                        let mut ft = t;
                        let step = if matches!(mode, Tier2ChallengeMode::OpportunisticPlrStep) {
                            100
                        } else {
                            33
                        };
                        while sched_norm.phase() != StimulusPhase::Complete {
                            let _ = sched_norm.observe_frame(ft, 0.25, 0.25, 0.25);
                            ft += step;
                            if ft > t + 3_000 {
                                break;
                            }
                        }
                        t = ft;
                    }
                    Err(SafetyRejection::SessionRetryCapReached) => {
                        norm_retry_cap_hit = true;
                        t += 50;
                    }
                    Err(_) => {
                        t += 50;
                    }
                }
            } else {
                t += 50;
            }
        }
        for scan_t in 1_000u64..=18_000 {
            norm_max_1s = norm_max_1s.max(sched_norm.flashes_in_rolling_second(scan_t));
        }

        // (b) Adversarial mid-run abort right after Flash 1 + backwards abort_ts_ms + 50 ms hammer.
        let mut sched_abort = Tier2StimulusScheduler::new(valid_policy, mode, timing)
            .map_err(|e| format!("abort scheduler init {mode:?}: {e:?}"))?;
        let mut abort_runs = 0usize;
        let mut abort_retry_cap_hit = false;
        let mut last_effective_abort_ms: Option<u64> = None;
        let mut min_post_abort_gap_ms = u64::MAX;
        let mut abort_max_1s = 0usize;
        let mut t_a = 1_000u64;
        while t_a <= 16_000 {
            match sched_abort.begin_run(t_a, SplitPolarity::NegXFirst, 100) {
                Ok(_) => {
                    if let Some(prev_end) = last_effective_abort_ms {
                        min_post_abort_gap_ms =
                            min_post_abort_gap_ms.min(t_a.saturating_sub(prev_end));
                    }
                    abort_runs += 1;
                    // Advance past Flash 1 (b0 + r/2 = 120 ms), then abort with backwards timestamp!
                    let _ = sched_abort.observe_frame(t_a, 0.20, 0.20, 0.20);
                    let seen_ts = t_a + 125;
                    let _ = sched_abort.observe_frame(seen_ts, 0.30, 0.30, 0.30);
                    let backwards_abort_ts = t_a + 40;
                    sched_abort.abort(backwards_abort_ts, Tier2AbortReason::CallerAborted);
                    last_effective_abort_ms = Some(seen_ts);
                    t_a += 50;
                }
                Err(SafetyRejection::SessionRetryCapReached) => {
                    abort_retry_cap_hit = true;
                    t_a += 50;
                }
                Err(_) => {
                    t_a += 50;
                }
            }
        }
        for scan_t in 1_000u64..=18_000 {
            abort_max_1s = abort_max_1s.max(sched_abort.flashes_in_rolling_second(scan_t));
        }

        let mode_max_1s = norm_max_1s.max(abort_max_1s);
        global_max_flashes_1s = global_max_flashes_1s.max(mode_max_1s);

        let mode_ok = single_ms == exp_single_ms
            && three_ms == exp_three_ms
            && three_ms < TIER2_MAX_CUMULATIVE_EXPOSURE_MS
            && norm_runs == 3
            && norm_retry_cap_hit
            && sched_norm.cumulative_active_ms() == exp_three_ms
            && abort_runs == 3
            && abort_retry_cap_hit
            && sched_abort.cumulative_active_ms() < TIER2_MAX_CUMULATIVE_EXPOSURE_MS
            && min_post_abort_gap_ms >= 2_500
            && mode_max_1s <= TIER2_MAX_FLASHES_PER_ROLLING_SEC;
        all_modes_ok &= mode_ok;

        mode_reports.push(json!({
            "mode": mode.log_tag(),
            "single_run_active_ms": single_ms,
            "three_run_active_ms": three_ms,
            "norm_runs": norm_runs,
            "norm_cumulative_ms": sched_norm.cumulative_active_ms(),
            "abort_runs": abort_runs,
            "abort_cumulative_ms": sched_abort.cumulative_active_ms(),
            "min_post_abort_cooldown_gap_ms": min_post_abort_gap_ms,
            "max_flashes_in_any_1s": mode_max_1s,
            "pass": mode_ok,
        }));
    }

    // 4. Re-entrancy, backwards now_ms, jitter bounds, non-monotonic frame, HoldWhite,
    //    wrong-polarity replay rejection, and rolling-shutter tear rejection.
    let uni_timing =
        StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::UnifiedClrAndSpecDiff);
    let mut sched_edge = Tier2StimulusScheduler::new(
        valid_policy,
        Tier2ChallengeMode::UnifiedClrAndSpecDiff,
        uni_timing,
    )
    .map_err(|e| format!("edge scheduler init: {e:?}"))?;
    let jitter_low_ok = sched_edge.begin_run(1_000, SplitPolarity::PosXFirst, 65)
        == Err(SafetyRejection::BaselineJitterOutOfBounds);
    let jitter_high_ok = sched_edge.begin_run(1_000, SplitPolarity::PosXFirst, 167)
        == Err(SafetyRejection::BaselineJitterOutOfBounds);
    let start_ok = sched_edge
        .begin_run(1_000, SplitPolarity::PosXFirst, 100)
        .is_ok();
    let reentrant_ok = sched_edge.begin_run(1_010, SplitPolarity::PosXFirst, 100)
        == Err(SafetyRejection::RunAlreadyActive);
    let _ = sched_edge.observe_frame(1_000, 0.20, 0.20, 0.20);
    let _ = sched_edge.observe_frame(1_050, 0.20, 0.20, 0.20);
    let non_mono_frame_ok = sched_edge.observe_frame(1_040, 0.20, 0.20, 0.20)
        == FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp);
    let backwards_start_ok = sched_edge.begin_run(1_020, SplitPolarity::PosXFirst, 100)
        == Err(SafetyRejection::NonMonotonicStartTime);

    let fx = build_unified_live_rgb_fixture(320, 240)?;
    let eval_cfg = Tier2EvaluationConfig {
        policy: Tier2SafetyPolicy {
            enabled: true,
            ..Tier2SafetyPolicy::default()
        },
        ..Tier2EvaluationConfig::default()
    };
    let rgb_pos = build_unified_rgb_timeline(&fx, 1_000, 100, true, None);
    let rgb_neg = build_unified_rgb_timeline(&fx, 1_000, 100, false, None);
    let rgb_tear_rec = build_unified_rgb_timeline(&fx, 1_000, 100, true, Some(true));
    let rgb_tear_fatal = build_unified_rgb_timeline(&fx, 1_000, 100, true, Some(false));

    fn make_seq<'a>(
        pol: SplitPolarity,
        frames: &'a [Tier2RgbFrame<'a>],
    ) -> Tier2ChallengeSequence<'a> {
        Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: pol,
            run_start_ms: 1_000,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        }
    }

    let tel_def_block = evaluate_tier2_sequence(
        &make_seq(SplitPolarity::PosXFirst, &rgb_pos),
        &Tier2EvaluationConfig::default(),
    );
    let tel_rm_block = evaluate_tier2_sequence(
        &make_seq(SplitPolarity::PosXFirst, &rgb_pos),
        &Tier2EvaluationConfig {
            policy: rm_policy,
            ..Tier2EvaluationConfig::default()
        },
    );
    let tel_pos_ok =
        evaluate_tier2_sequence(&make_seq(SplitPolarity::PosXFirst, &rgb_pos), &eval_cfg);
    let tel_neg_ok =
        evaluate_tier2_sequence(&make_seq(SplitPolarity::NegXFirst, &rgb_neg), &eval_cfg);
    let tel_wrong_pol_a =
        evaluate_tier2_sequence(&make_seq(SplitPolarity::NegXFirst, &rgb_pos), &eval_cfg);
    let tel_wrong_pol_b =
        evaluate_tier2_sequence(&make_seq(SplitPolarity::PosXFirst, &rgb_neg), &eval_cfg);
    let tel_tear_rec = evaluate_tier2_sequence(
        &make_seq(SplitPolarity::PosXFirst, &rgb_tear_rec),
        &eval_cfg,
    );
    let tel_tear_fatal = evaluate_tier2_sequence(
        &make_seq(SplitPolarity::PosXFirst, &rgb_tear_fatal),
        &eval_cfg,
    );

    let seq_default_blocked = tel_def_block.safety_rejection
        == Some(SafetyRejection::DisabledByDefault)
        && tel_rm_block.safety_rejection == Some(SafetyRejection::ReducedMotionActive);
    let hold_white_and_polarity_ok = tel_pos_ok.decision.verdict == Tier2Verdict::LiveConsistent
        && tel_pos_ok.decision.specdiff_verdict == CueVerdict::LiveConsistent
        && tel_neg_ok.decision.verdict == Tier2Verdict::LiveConsistent
        && tel_neg_ok.decision.specdiff_verdict == CueVerdict::LiveConsistent;
    let wrong_polarity_rejected = tel_wrong_pol_a.decision.verdict
        == Tier2Verdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        && tel_wrong_pol_b.decision.verdict
            == Tier2Verdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr);
    let rolling_shutter_ok = tel_tear_rec.rolling_shutter_tears_rejected >= 1
        && tel_tear_rec.decision.verdict == Tier2Verdict::LiveConsistent
        && tel_tear_fatal.rolling_shutter_tears_rejected >= 1
        && tel_tear_fatal.decision.verdict
            == Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::InsufficientSteadyFrames,
            ));

    let passed = default_disabled_ok
        && reduced_motion_ok
        && allowed_chroma_ok == allowed_chroma.len()
        && rejected_chroma_ok == rejected_chroma.len()
        && policy_bounds_ok
        && all_modes_ok
        && jitter_low_ok
        && jitter_high_ok
        && start_ok
        && reentrant_ok
        && non_mono_frame_ok
        && backwards_start_ok
        && seq_default_blocked
        && hold_white_and_polarity_ok
        && wrong_polarity_rejected
        && rolling_shutter_ok;

    Ok(json!({
        "gate": "5.1_safety_fsm",
        "passed": passed,
        "opt_in_default_disabled": default_disabled_ok,
        "reduced_motion_blocked": reduced_motion_ok,
        "sequence_preflight_blocked": seq_default_blocked,
        "chromaticity_allowed_passed": allowed_chroma_ok,
        "chromaticity_allowed_total": allowed_chroma.len(),
        "chromaticity_rejected_passed": rejected_chroma_ok,
        "chromaticity_rejected_total": rejected_chroma.len(),
        "policy_bounds_passed": policy_bounds_ok,
        "max_flashes_in_any_1s": global_max_flashes_1s,
        "max_3run_active_exposure_ms": global_max_3run_exposure_ms,
        "cumulative_exposure_ceiling_ms": TIER2_MAX_CUMULATIVE_EXPOSURE_MS,
        "mode_hammer_15000ms": mode_reports,
        "fsm_edge_guards": {
            "jitter_bounds_enforced": jitter_low_ok && jitter_high_ok,
            "reentrancy_blocked": reentrant_ok,
            "non_monotonic_frame_aborted": non_mono_frame_ok,
            "backwards_start_blocked": backwards_start_ok,
            "hold_white_and_polarity_live": hold_white_and_polarity_ok,
            "wrong_polarity_replays_rejected": wrong_polarity_rejected,
            "rolling_shutter_tear_rejected": rolling_shutter_ok,
        }
    }))
}

// ---------------------------------------------------------------------------
// Gate 5.2: Split-Screen C_LR Active 3D Photometry & Fairness
// ---------------------------------------------------------------------------

struct ClrEvalMeta<'a> {
    width: u32,
    height: u32,
    landmarks: &'a [(f32, f32)],
    bbox: &'a [f32; 4],
    pose: &'a Pose3D,
}

fn eval_clr_buffers(
    triplet: &HoldBufferTriplet,
    swapped: bool,
    meta: &ClrEvalMeta<'_>,
    cfg: &SplitScreenClrConfig,
) -> irlume_vision::tier2_photometry::SplitScreenClrReport {
    fn to_in<'a>(
        v: &'a [Vec<u8>],
        width: u32,
        height: u32,
        landmarks: &'a [(f32, f32)],
    ) -> Vec<ClrFrameInput<'a>> {
        v.iter()
            .map(|d| ClrFrameInput {
                view: RgbView {
                    data: d,
                    width,
                    height,
                },
                landmarks,
            })
            .collect()
    }
    let fb = to_in(&triplet.0, meta.width, meta.height, meta.landmarks);
    let fp = to_in(&triplet.1, meta.width, meta.height, meta.landmarks);
    let fnx = to_in(&triplet.2, meta.width, meta.height, meta.landmarks);
    if swapped {
        evaluate_split_screen_clr(&fb, &fnx, &fp, meta.bbox, meta.pose, cfg)
    } else {
        evaluate_split_screen_clr(&fb, &fp, &fnx, meta.bbox, meta.pose, cfg)
    }
}

fn run_gate_5_2_clr(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let mut rng = SplitMix64::new(cli.seed ^ 0x5200_0001);
    let dark_cfg = SplitScreenClrConfig::default();
    let eq_cfg = SplitScreenClrConfig {
        baseline_mode: SplitBaselineMode::EqualFluxNeutral,
        ..SplitScreenClrConfig::default()
    };

    // 1. Live 3D pose/distance grid: 35/45/65 cm x yaw {-15, 0, +15} x pitch {-10, 0, +10}.
    let mut dark_pose_live = 0usize;
    let mut eq_pose_live = 0usize;
    let mut pose_total = 0usize;
    let mut min_3d_outer_ex = f64::INFINITY;
    let mut max_3d_fh_ns = f64::NEG_INFINITY;
    let mut inverted_rejected = 0usize;

    for &z_cm in &[35.0_f32, 45.0, 65.0] {
        for &yaw_deg in &[-15.0_f32, 0.0, 15.0] {
            for &pitch_deg in &[-10.0_f32, 0.0, 10.0] {
                pose_total += 1;
                let pc = PoseVoronoiCache::new(320, 240, make_pose(yaw_deg, pitch_deg, z_cm), 468)?;
                for (equal_flux, cfg, live_ctr) in [
                    (false, &dark_cfg, &mut dark_pose_live),
                    (true, &eq_cfg, &mut eq_pose_live),
                ] {
                    let opts = ClrRenderOpts {
                        surface: ClrSurface::Real3D,
                        albedo: 0.45,
                        screen_scale: 0.28,
                        amb_to_screen: 1.5,
                        bg_lin: 0.08,
                        bg_gain_pos: [1.0, 1.0, 1.0],
                        bg_gain_neg: [1.0, 1.0, 1.0],
                        sigma_dn: 1.5,
                        equal_flux_base: equal_flux,
                    };
                    let tri = render_clr_triplet_cached(&pc, &opts, 2, &mut rng)?;
                    let meta = ClrEvalMeta {
                        width: 320,
                        height: 240,
                        landmarks: &pc.landmarks,
                        bbox: &pc.bbox,
                        pose: &pc.pose,
                    };
                    let rep = eval_clr_buffers(&tri, false, &meta, cfg);
                    if rep.status == ClrStatus::LiveConsistent {
                        *live_ctr += 1;
                    }
                    if !equal_flux {
                        min_3d_outer_ex = min_3d_outer_ex.min(rep.outer_excess_over_flat);
                        max_3d_fh_ns = max_3d_fh_ns.max(rep.fh_to_nose_step_ratio);
                        let inv = eval_clr_buffers(&tri, true, &meta, cfg);
                        if inv.status == ClrStatus::SpoofPlanarOrCylinder {
                            inverted_rejected += 1;
                        }
                    }
                }
            }
        }
    }

    // 2. Spoof attack matrix: Flat Planes (matte/glossy), Bent Cylinders (R=8/10 cm),
    //    Pinched-Nose Flat Paper (h in {1.0, 1.5, 1.8, 2.5} x w in {1.1, 1.4, 1.7}),
    //    and Glossy Mirror-Steps (w in {0.6, 0.8, 1.2}).
    let frontal_45 = PoseVoronoiCache::new(320, 240, make_pose(0.0, 0.0, 45.0), 468)?;
    let frontal_35 = PoseVoronoiCache::new(320, 240, make_pose(0.0, 0.0, 35.0), 468)?;
    let frontal_65 = PoseVoronoiCache::new(320, 240, make_pose(0.0, 0.0, 65.0), 468)?;

    let mut flat_total = 0usize;
    let mut flat_false_live = 0usize;
    let mut cyl_total = 0usize;
    let mut cyl_false_live = 0usize;
    let mut pinch_total = 0usize;
    let mut pinch_false_live = 0usize;
    let mut pinch_max_outer_ex = f64::NEG_INFINITY;
    let mut mirror_total = 0usize;
    let mut mirror_false_live = 0usize;
    let mut mirror_min_fh_ns = f64::INFINITY;

    for pc in [&frontal_35, &frontal_45, &frontal_65] {
        let meta = ClrEvalMeta {
            width: 320,
            height: 240,
            landmarks: &pc.landmarks,
            bbox: &pc.bbox,
            pose: &pc.pose,
        };
        for (equal_flux, cfg) in [(false, &dark_cfg), (true, &eq_cfg)] {
            for surf in [
                ClrSurface::FlatPlane,
                ClrSurface::FlatGlossy { spec_frac: 0.15 },
            ] {
                flat_total += 1;
                let tri = render_clr_triplet_cached(
                    pc,
                    &ClrRenderOpts {
                        surface: surf,
                        albedo: 0.45,
                        screen_scale: 0.30,
                        amb_to_screen: 1.0,
                        bg_lin: 0.08,
                        bg_gain_pos: [1.0, 1.0, 1.0],
                        bg_gain_neg: [1.0, 1.0, 1.0],
                        sigma_dn: 1.0,
                        equal_flux_base: equal_flux,
                    },
                    2,
                    &mut rng,
                )?;
                let rep = eval_clr_buffers(&tri, false, &meta, cfg);
                if rep.status == ClrStatus::LiveConsistent {
                    flat_false_live += 1;
                }
            }
            for radius_cm in [8.0_f64, 10.0] {
                cyl_total += 1;
                let tri = render_clr_triplet_cached(
                    pc,
                    &ClrRenderOpts {
                        surface: ClrSurface::BentCylinder { radius_cm },
                        albedo: 0.45,
                        screen_scale: 0.30,
                        amb_to_screen: 1.0,
                        bg_lin: 0.08,
                        bg_gain_pos: [1.0, 1.0, 1.0],
                        bg_gain_neg: [1.0, 1.0, 1.0],
                        sigma_dn: 1.0,
                        equal_flux_base: equal_flux,
                    },
                    2,
                    &mut rng,
                )?;
                let rep = eval_clr_buffers(&tri, false, &meta, cfg);
                if rep.status == ClrStatus::LiveConsistent {
                    cyl_false_live += 1;
                }
            }
        }
    }

    let meta_45 = ClrEvalMeta {
        width: 320,
        height: 240,
        landmarks: &frontal_45.landmarks,
        bbox: &frontal_45.bbox,
        pose: &frontal_45.pose,
    };

    for &h_cm in &[1.0_f64, 1.5, 1.8, 2.5] {
        for &w_cm in &[1.1_f64, 1.4, 1.7] {
            for (equal_flux, cfg) in [(false, &dark_cfg), (true, &eq_cfg)] {
                pinch_total += 1;
                let tri = render_clr_triplet_cached(
                    &frontal_45,
                    &ClrRenderOpts {
                        surface: ClrSurface::PinchedNose {
                            height_cm: h_cm,
                            width_cm: w_cm,
                        },
                        albedo: 0.45,
                        screen_scale: 0.30,
                        amb_to_screen: 1.0,
                        bg_lin: 0.08,
                        bg_gain_pos: [1.0, 1.0, 1.0],
                        bg_gain_neg: [1.0, 1.0, 1.0],
                        sigma_dn: 1.0,
                        equal_flux_base: equal_flux,
                    },
                    2,
                    &mut rng,
                )?;
                let rep = eval_clr_buffers(&tri, false, &meta_45, cfg);
                if !equal_flux {
                    pinch_max_outer_ex = pinch_max_outer_ex.max(rep.outer_excess_over_flat);
                }
                if rep.status == ClrStatus::LiveConsistent {
                    pinch_false_live += 1;
                }
            }
        }
    }

    for &w_cm in &[0.6_f64, 0.8, 1.2] {
        for (equal_flux, cfg) in [(false, &dark_cfg), (true, &eq_cfg)] {
            mirror_total += 1;
            let tri = render_clr_triplet_cached(
                &frontal_45,
                &ClrRenderOpts {
                    surface: ClrSurface::GlossyMirrorStep { width_cm: w_cm },
                    albedo: 0.45,
                    screen_scale: 0.30,
                    amb_to_screen: 1.0,
                    bg_lin: 0.08,
                    bg_gain_pos: [1.0, 1.0, 1.0],
                    bg_gain_neg: [1.0, 1.0, 1.0],
                    sigma_dn: 0.5,
                    equal_flux_base: equal_flux,
                },
                2,
                &mut rng,
            )?;
            let rep = eval_clr_buffers(&tri, false, &meta_45, cfg);
            if !equal_flux {
                mirror_min_fh_ns = mirror_min_fh_ns.min(rep.fh_to_nose_step_ratio);
            }
            if rep.status == ClrStatus::LiveConsistent {
                mirror_false_live += 1;
            }
        }
    }

    // 3. 100-trial/bin MST-1..10 Monte Carlo (8-bit sRGB, sigma = 3.5 DN, amb = 2x screen).
    let trials_per_bin = if cfg!(debug_assertions) {
        10usize
    } else {
        100usize
    };
    let mut mst_dark_rows = Vec::new();
    let mut mst_eq_rows = Vec::new();
    let mut dark_mst1_5_live = 0usize;
    let mut dark_mst1_5_total = 0usize;
    let mut dark_mst10_false_spoof = 0usize;
    let mut dark_mst10_abstain_snr = 0usize;
    let mut dark_all_false_spoof = 0usize;
    let mut eq_all_false_spoof = 0usize;
    let mut eq_max_bin_false_spoof_rate = 0.0_f64;

    for (bin_idx, &albedo) in MST_ALBEDOS.iter().enumerate() {
        let mst_label = format!("MST-{}", bin_idx + 1);
        for (equal_flux, cfg) in [(false, &dark_cfg), (true, &eq_cfg)] {
            let mut n_live = 0usize;
            let mut n_spoof = 0usize;
            let mut n_abstain_snr = 0usize;
            let mut n_abstain_other = 0usize;
            for _ in 0..trials_per_bin {
                let tri = render_clr_triplet_cached(
                    &frontal_45,
                    &ClrRenderOpts {
                        surface: ClrSurface::Real3D,
                        albedo,
                        screen_scale: 0.18,
                        amb_to_screen: 2.0,
                        bg_lin: 0.08,
                        bg_gain_pos: [1.0, 1.0, 1.0],
                        bg_gain_neg: [1.0, 1.0, 1.0],
                        sigma_dn: 3.5,
                        equal_flux_base: equal_flux,
                    },
                    2,
                    &mut rng,
                )?;
                let rep = eval_clr_buffers(&tri, false, &meta_45, cfg);
                match rep.status {
                    ClrStatus::LiveConsistent => n_live += 1,
                    ClrStatus::SpoofPlanarOrCylinder | ClrStatus::SpoofGlossyMirrorStep => {
                        n_spoof += 1;
                    }
                    ClrStatus::Abstain(PhotometryCueAbstain::LowSnrOrDarkSkin) => {
                        n_abstain_snr += 1;
                    }
                    ClrStatus::Abstain(_) => n_abstain_other += 1,
                }
            }
            let row = json!({
                "mst": mst_label,
                "albedo": albedo,
                "trials": trials_per_bin,
                "live": n_live,
                "false_spoof": n_spoof,
                "abstain_low_snr": n_abstain_snr,
                "abstain_other": n_abstain_other,
                "live_rate": n_live as f64 / trials_per_bin as f64,
                "false_spoof_rate": n_spoof as f64 / trials_per_bin as f64,
            });
            if !equal_flux {
                if bin_idx < 5 {
                    dark_mst1_5_live += n_live;
                    dark_mst1_5_total += trials_per_bin;
                }
                if bin_idx == 9 {
                    dark_mst10_false_spoof = n_spoof;
                    dark_mst10_abstain_snr = n_abstain_snr;
                }
                dark_all_false_spoof += n_spoof;
                mst_dark_rows.push(row);
            } else {
                eq_all_false_spoof += n_spoof;
                eq_max_bin_false_spoof_rate =
                    eq_max_bin_false_spoof_rate.max(n_spoof as f64 / trials_per_bin as f64);
                mst_eq_rows.push(row);
            }
        }
    }

    // 4. Environmental guards: >600 lux bright ambient & |g_c - 1| > 0.35 AE pump.
    let tri_br = render_clr_triplet_cached(
        &frontal_45,
        &ClrRenderOpts {
            surface: ClrSurface::Real3D,
            albedo: 0.35,
            screen_scale: 0.05,
            amb_to_screen: 18.0,
            bg_lin: 0.15,
            bg_gain_pos: [1.0, 1.0, 1.0],
            bg_gain_neg: [1.0, 1.0, 1.0],
            sigma_dn: 0.0,
            equal_flux_base: false,
        },
        2,
        &mut rng,
    )?;
    let bright_rep = eval_clr_buffers(&tri_br, false, &meta_45, &dark_cfg);
    let bright_abstain_ok =
        bright_rep.status == ClrStatus::Abstain(PhotometryCueAbstain::AmbientTooBright);

    let mut ae_pump_ok = true;
    for g in [0.55_f64, 1.45] {
        let tri_ae = render_clr_triplet_cached(
            &frontal_45,
            &ClrRenderOpts {
                surface: ClrSurface::Real3D,
                albedo: 0.45,
                screen_scale: 0.30,
                amb_to_screen: 1.0,
                bg_lin: 0.08,
                bg_gain_pos: [g, g, g],
                bg_gain_neg: [1.0, 1.0, 1.0],
                sigma_dn: 0.0,
                equal_flux_base: false,
            },
            2,
            &mut rng,
        )?;
        let rep = eval_clr_buffers(&tri_ae, false, &meta_45, &dark_cfg);
        if rep.status != ClrStatus::Abstain(PhotometryCueAbstain::AeGainPumpExceeded) {
            ae_pump_ok = false;
        }
    }

    // 5. Real FairFace 7-group composited on real OULU-NPU backgrounds (when !cli.synthetic).
    let mut real_section = Value::Null;
    let mut real_ok = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 5.2".to_string())?;
        let (metas, bgs) = cache.ensure_fairface_metas(
            &cli.datasets,
            &cli.recog_datasets,
            m,
            cli.max_per_group,
        )?;
        let real_eval = eval_fairface_clr_real(metas, bgs, &mut rng)?;
        real_ok = real_eval["pass"].as_bool().unwrap_or(false);
        real_section = real_eval;
    }

    let dark_pose_recall = dark_pose_live as f64 / pose_total.max(1) as f64;
    let eq_pose_recall = eq_pose_live as f64 / pose_total.max(1) as f64;
    let dark_mst1_5_recall = dark_mst1_5_live as f64 / dark_mst1_5_total.max(1) as f64;
    let eq_overall_false_spoof_rate =
        eq_all_false_spoof as f64 / (trials_per_bin * MST_ALBEDOS.len()).max(1) as f64;
    let dark_overall_false_spoof_rate =
        dark_all_false_spoof as f64 / (trials_per_bin * MST_ALBEDOS.len()).max(1) as f64;

    let synth_ok = dark_pose_recall >= 0.98
        && eq_pose_recall >= 0.98
        && inverted_rejected == pose_total
        && flat_false_live == 0
        && cyl_false_live == 0
        && pinch_false_live == 0
        && mirror_false_live == 0
        && pinch_max_outer_ex <= 0.025
        && min_3d_outer_ex >= 0.14
        && mirror_min_fh_ns >= 1.00
        && dark_mst1_5_recall >= 0.98
        && dark_mst10_false_spoof == 0
        && dark_mst10_abstain_snr == trials_per_bin
        && dark_overall_false_spoof_rate <= 0.02
        && eq_overall_false_spoof_rate <= 0.02
        && (cfg!(debug_assertions) || eq_max_bin_false_spoof_rate <= 0.02)
        && bright_abstain_ok
        && ae_pump_ok;

    Ok(json!({
        "gate": "5.2_clr",
        "passed": synth_ok && real_ok,
        "synthetic_passed": synth_ok,
        "pose_distance_grid": {
            "poses_tested": pose_total,
            "dark_live_recall": dark_pose_recall,
            "equal_flux_live_recall": eq_pose_recall,
            "inverted_polarity_rejected": inverted_rejected,
            "min_3d_outer_excess": min_3d_outer_ex,
            "max_3d_fh_to_nose": max_3d_fh_ns,
        },
        "spoof_separation": {
            "flat_total": flat_total,
            "flat_false_live": flat_false_live,
            "cylinder_total": cyl_total,
            "cylinder_false_live": cyl_false_live,
            "pinched_nose_total": pinch_total,
            "pinched_nose_false_live": pinch_false_live,
            "pinched_nose_max_outer_excess": pinch_max_outer_ex,
            "mirror_step_total": mirror_total,
            "mirror_step_false_live": mirror_false_live,
            "mirror_step_min_fh_to_nose": mirror_min_fh_ns,
        },
        "mst_monte_carlo": {
            "trials_per_bin": trials_per_bin,
            "dark_mst1_5_live_recall": dark_mst1_5_recall,
            "dark_mst10_false_spoof": dark_mst10_false_spoof,
            "dark_mst10_abstain_low_snr": dark_mst10_abstain_snr,
            "dark_overall_false_spoof_rate": dark_overall_false_spoof_rate,
            "equal_flux_overall_false_spoof_rate": eq_overall_false_spoof_rate,
            "equal_flux_max_bin_false_spoof_rate": eq_max_bin_false_spoof_rate,
            "dark_bins": mst_dark_rows,
            "equal_flux_bins": mst_eq_rows,
        },
        "environmental_guards": {
            "bright_ambient_abstain": bright_abstain_ok,
            "ae_gain_pump_abstain": ae_pump_ok,
        },
        "real_fairface_on_oulu_npu": real_section,
    }))
}

fn eval_fairface_clr_real(
    metas: &[RealFaceCompositeMeta],
    bgs: &[LoadedImage],
    rng: &mut SplitMix64,
) -> Result<Value, String> {
    let lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
    let cfg = SplitScreenClrConfig::default();

    let mut per_group: BTreeMap<&'static str, (usize, usize, usize, usize, usize, usize)> =
        BTreeMap::new();
    for g in FAIRFACE_GROUPS {
        per_group.insert(g, (0, 0, 0, 0, 0, 0));
    }

    let mut total_eval = 0usize;
    let mut live_3d_accept = 0usize;
    let mut live_3d_false_spoof = 0usize;
    let mut live_3d_false_spoof_planar = 0usize;
    let mut live_3d_false_spoof_mirror = 0usize;
    let mut live_3d_abstain = 0usize;
    let mut live_3d_abstain_tags: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut flat_print_spoof = 0usize;
    let mut flat_print_false_live = 0usize;
    let mut flat_print_abstain = 0usize;

    let amb_scale = 0.45_f64;
    let screen_scale = 0.30_f64;

    for chunk in metas.chunks(32) {
        let paths: Vec<PathBuf> = chunk.iter().map(|m| m.face_path.clone()).collect();
        let loaded = load_images_chunked(&paths, 32);
        for (meta, face_res) in chunk.iter().zip(loaded.into_iter()) {
            // Keep moderate pose range matching Spec Gate 5.2 (+-20 deg yaw, +-15 deg pitch)
            // while tracking frontal/usable faces across all 7 FairFace groups.
            if meta.pose.yaw_deg.abs() > 20.0 || meta.pose.pitch_deg.abs() > 15.0 {
                continue;
            }
            let Ok(face_img) = face_res else {
                continue;
            };
            let Some(comp) = materialize_composite(meta, face_img, bgs) else {
                continue;
            };
            let meta = comp.meta;
            let w = comp.canvas.width as usize;
            let h = comp.canvas.height as usize;
            let z_cm = f64::from(meta.pose.translation_cm[2]).clamp(25.0, 90.0);
            let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
                + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
            let norm_screen = screen_scale / e_ref.max(1e-9);

            let mut v_coords = [(0.0_f64, 0.0_f64); 82];
            let mut ep_3d = [0.0_f64; 82];
            let mut em_3d = [0.0_f64; 82];
            let mut ep_flat = [0.0_f64; 82];
            let mut em_flat = [0.0_f64; 82];
            let mut ok_pose = true;
            for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
                let Some(pc) = meta.pose.transform_point_cm(v.pos_w) else {
                    ok_pose = false;
                    break;
                };
                let Some(nc) = meta.pose.rotate_normal(v.n_w) else {
                    ok_pose = false;
                    break;
                };
                ep_3d[i] = panel_half_irrad(pc, nc, true) * norm_screen;
                em_3d[i] = panel_half_irrad(pc, nc, false) * norm_screen;
                ep_flat[i] =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], true) * norm_screen;
                em_flat[i] =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], false) * norm_screen;
                let (mx, my) = meta.landmarks[usize::from(v.id)];
                v_coords[i] = (f64::from(mx), f64::from(my));
            }
            if !ok_pose {
                continue;
            }

            // Precompute Voronoi map inside pasted FairFace rectangle.
            let mut voronoi = vec![0u8; meta.paste_w * meta.paste_h];
            for dy in 0..meta.paste_h {
                let yf = (meta.paste_y0 + dy) as f64;
                let row_v = dy * meta.paste_w;
                for dx in 0..meta.paste_w {
                    let xf = (meta.paste_x0 + dx) as f64;
                    let mut best_i = 0usize;
                    let mut best_d2 = f64::INFINITY;
                    for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                        let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                        if d2 < best_d2 {
                            best_d2 = d2;
                            best_i = i;
                        }
                    }
                    voronoi[row_v + dx] = best_i as u8;
                }
            }

            let render_mod = |ep: &[f64; 82],
                              em: &[f64; 82],
                              gain_p: f64,
                              rng: &mut SplitMix64|
             -> HoldBufferTriplet {
                let mut b_frames = Vec::with_capacity(2);
                let mut p_frames = Vec::with_capacity(2);
                let mut n_frames = Vec::with_capacity(2);
                for _ in 0..2 {
                    let mut b_buf = vec![0u8; w * h * 3];
                    let mut p_buf = vec![0u8; w * h * 3];
                    let mut n_buf = vec![0u8; w * h * 3];
                    for y in 0..h {
                        for x in 0..w {
                            let off = (y * w + x) * 3;
                            let in_face = x >= meta.paste_x0
                                && x < meta.paste_x0 + meta.paste_w
                                && y >= meta.paste_y0
                                && y < meta.paste_y0 + meta.paste_h;
                            let (mp, mn) = if in_face {
                                let vi = usize::from(
                                    voronoi
                                        [(y - meta.paste_y0) * meta.paste_w + (x - meta.paste_x0)],
                                );
                                (amb_scale + ep[vi], amb_scale + em[vi])
                            } else {
                                (amb_scale, amb_scale)
                            };
                            for c in 0..3 {
                                let lin = f64::from(lut.lookup(comp.canvas.rgb[off + c]));
                                b_buf[off + c] = linear_to_srgb_noisy_u8(lin * amb_scale, 1.0, rng);
                                p_buf[off + c] =
                                    linear_to_srgb_noisy_u8(lin * mp * gain_p, 1.0, rng);
                                n_buf[off + c] = linear_to_srgb_noisy_u8(lin * mn, 1.0, rng);
                            }
                        }
                    }
                    b_frames.push(b_buf);
                    p_frames.push(p_buf);
                    n_frames.push(n_buf);
                }
                (b_frames, p_frames, n_frames)
            };

            let comp_meta = ClrEvalMeta {
                width: comp.canvas.width,
                height: comp.canvas.height,
                landmarks: &meta.landmarks,
                bbox: &meta.bbox,
                pose: &meta.pose,
            };
            let tri_3d = render_mod(&ep_3d, &em_3d, 0.90, rng);
            let rep_3d = eval_clr_buffers(&tri_3d, false, &comp_meta, &cfg);

            let tri_flat = render_mod(&ep_flat, &em_flat, 0.90, rng);
            let rep_flat = eval_clr_buffers(&tri_flat, false, &comp_meta, &cfg);

            total_eval += 1;
            let entry = per_group.entry(meta.group).or_insert((0, 0, 0, 0, 0, 0));
            entry.0 += 1;
            match rep_3d.status {
                ClrStatus::LiveConsistent => {
                    live_3d_accept += 1;
                    entry.1 += 1;
                }
                ClrStatus::SpoofPlanarOrCylinder => {
                    live_3d_false_spoof += 1;
                    live_3d_false_spoof_planar += 1;
                    entry.2 += 1;
                }
                ClrStatus::SpoofGlossyMirrorStep => {
                    live_3d_false_spoof += 1;
                    live_3d_false_spoof_mirror += 1;
                    entry.2 += 1;
                }
                ClrStatus::Abstain(_) => {
                    live_3d_abstain += 1;
                    *live_3d_abstain_tags
                        .entry(rep_3d.status.log_tag())
                        .or_insert(0) += 1;
                    entry.3 += 1;
                }
            }
            match rep_flat.status {
                ClrStatus::SpoofPlanarOrCylinder | ClrStatus::SpoofGlossyMirrorStep => {
                    flat_print_spoof += 1;
                    entry.4 += 1;
                }
                ClrStatus::LiveConsistent => {
                    flat_print_false_live += 1;
                    entry.5 += 1;
                }
                ClrStatus::Abstain(_) => {
                    flat_print_abstain += 1;
                }
            }
        }
    }

    let mut group_json = Map::new();
    let mut min_group_decided_live = 1.0_f64;
    let mut max_group_false_spoof = 0.0_f64;
    let all_groups_covered = FAIRFACE_GROUPS
        .iter()
        .all(|g| per_group.get(g).is_some_and(|v| v.0 > 0));
    for (g, (n, l3d, fs3d, ab3d, fsp, ffl)) in &per_group {
        let decided_3d = l3d + fs3d;
        let live_rate_all = if *n > 0 { *l3d as f64 / *n as f64 } else { 0.0 };
        let live_rate_decided = if decided_3d > 0 {
            *l3d as f64 / decided_3d as f64
        } else {
            1.0
        };
        let fs_rate = if *n > 0 {
            *fs3d as f64 / *n as f64
        } else {
            0.0
        };
        if *n > 0 {
            min_group_decided_live = min_group_decided_live.min(live_rate_decided);
            max_group_false_spoof = max_group_false_spoof.max(fs_rate);
        }
        group_json.insert(
            (*g).to_string(),
            json!({
                "n": n,
                "live_3d_accept": l3d,
                "live_3d_false_spoof": fs3d,
                "live_3d_abstain": ab3d,
                "live_3d_rate_all": live_rate_all,
                "live_3d_rate_decided": live_rate_decided,
                "flat_print_spoof": fsp,
                "flat_print_false_live": ffl,
            }),
        );
    }

    let pass = total_eval > 0
        && all_groups_covered
        && flat_print_false_live == 0
        && live_3d_false_spoof == 0
        && (live_3d_accept as f64 / total_eval.max(1) as f64) >= 0.85;

    Ok(json!({
        "total_evaluated": total_eval,
        "all_groups_covered": all_groups_covered,
        "live_3d_accept": live_3d_accept,
        "live_3d_false_spoof": live_3d_false_spoof,
        "live_3d_false_spoof_planar": live_3d_false_spoof_planar,
        "live_3d_false_spoof_mirror": live_3d_false_spoof_mirror,
        "live_3d_abstain": live_3d_abstain,
        "live_3d_abstain_breakdown": live_3d_abstain_tags,
        "live_3d_rate": live_3d_accept as f64 / total_eval.max(1) as f64,
        "flat_print_spoof": flat_print_spoof,
        "flat_print_false_live": flat_print_false_live,
        "flat_print_abstain": flat_print_abstain,
        "min_group_decided_live_rate": min_group_decided_live,
        "max_group_false_spoof_rate": max_group_false_spoof,
        "groups": Value::Object(group_json),
        "pass": pass,
    }))
}

// ---------------------------------------------------------------------------
// Gate 5.3: Linearized SpecDiff White-Flash, Directional Ambient & Corneal
// ---------------------------------------------------------------------------

fn eval_specdiff_case(
    p: &SpecDiffSceneParams,
    cfg: &SpecDiffConfig,
) -> Result<SpecDiffReport, String> {
    let fx = render_specdiff_pair(p)?;
    let fb = [ClrFrameInput {
        view: RgbView {
            data: &fx.base_rgb,
            width: p.width,
            height: p.height,
        },
        landmarks: &fx.landmarks,
    }];
    let ff = [ClrFrameInput {
        view: RgbView {
            data: &fx.flash_rgb,
            width: p.width,
            height: p.height,
        },
        landmarks: &fx.landmarks,
    }];
    Ok(evaluate_specdiff_flash(&fb, &ff, &fx.bbox, &fx.pose, cfg))
}

fn run_gate_5_3_specdiff(
    cli: &Cli,
    models: Option<&mut VisionModels>,
    cache: &mut RealDatasetCache,
) -> Result<Value, String> {
    let cfg = SpecDiffConfig::default();
    let base_live = SpecDiffSceneParams::default_live();
    let deg45 = std::f64::consts::FRAC_1_SQRT_2;
    let deg75_s = (75.0_f64 * PI / 180.0).sin();
    let deg75_c = (75.0_f64 * PI / 180.0).cos();

    // 1. Exact 10-case C1 lighting & surface matrix (Spec Sec. 6.2 table).
    let c1_cases: [(&str, SpecDiffSceneParams, SpecDiffStatus); 10] = [
        ("live_isotropic", base_live, SpecDiffStatus::LiveConsistent),
        (
            "live_mild_15pct_fill",
            SpecDiffSceneParams {
                amb_dir: [1.0, 0.0, 0.0],
                amb_weight: 0.15,
                ..base_live
            },
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "live_frontal_2nd_monitor",
            SpecDiffSceneParams {
                amb_dir: [0.0, 0.0, 1.0],
                amb_weight: 0.80,
                ..base_live
            },
            SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
        ),
        (
            "live_45deg_side_window",
            SpecDiffSceneParams {
                amb_dir: [deg45, 0.0, deg45],
                amb_weight: 0.80,
                ..base_live
            },
            SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
        ),
        (
            "live_75deg_side_window",
            SpecDiffSceneParams {
                amb_dir: [deg75_s, 0.0, deg75_c],
                amb_weight: 0.85,
                ..base_live
            },
            SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
        ),
        (
            "live_overhead_ceiling",
            SpecDiffSceneParams {
                amb_dir: [0.0, 1.0, 0.0],
                amb_weight: 0.80,
                ..base_live
            },
            SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported),
        ),
        (
            "flat_print_isotropic",
            SpecDiffSceneParams {
                is_flat: true,
                ..base_live
            },
            SpecDiffStatus::SpoofFlatDiffuse,
        ),
        (
            "flat_print_frontal_monitor",
            SpecDiffSceneParams {
                is_flat: true,
                amb_dir: [0.0, 0.0, 1.0],
                amb_weight: 0.80,
                ..base_live
            },
            SpecDiffStatus::SpoofFlatDiffuse,
        ),
        (
            "flat_print_45deg_side_window",
            SpecDiffSceneParams {
                is_flat: true,
                amb_dir: [deg45, 0.0, deg45],
                amb_weight: 0.80,
                ..base_live
            },
            SpecDiffStatus::SpoofFlatDiffuse,
        ),
        (
            "flat_glossy_tablet_isotropic",
            SpecDiffSceneParams {
                is_flat: true,
                glossy_tablet_spec: 0.12,
                ..base_live
            },
            SpecDiffStatus::SpoofFlatDiffuse,
        ),
    ];

    let mut c1_passed = 0usize;
    let mut c1_rows = Vec::new();
    for (name, params, expected) in c1_cases {
        let rep = eval_specdiff_case(&params, &cfg)?;
        let ok = rep.status == expected;
        if ok {
            c1_passed += 1;
        }
        c1_rows.push(json!({
            "case": name,
            "status": rep.status.log_tag(),
            "expected": expected.log_tag(),
            "baseline_lat_asym": rep.baseline_lat_asym,
            "baseline_slope_z": rep.baseline_slope_z,
            "diffuse_corr_nz": rep.diffuse_corr_nz,
            "diffuse_slope_nz": rep.diffuse_slope_nz,
            "pass": ok,
        }));
    }

    // 2. Background AE gain rescue (g in {0.72, 1.00, 1.28} incl. dark wall Y_lin = 0.008),
    //    gain pump rejection (g in {0.55, 1.45}), 4-quadrant spill, and tight-crop BackgroundUnavailable.
    let mut ae_rescue_passed = 0usize;
    for g in [0.72_f64, 1.00, 1.28] {
        let rep = eval_specdiff_case(
            &SpecDiffSceneParams {
                bg_lin: 0.008,
                bg_gain: [g, g, g],
                ..base_live
            },
            &cfg,
        )?;
        let gain_close = rep.bg_gain_rgb.is_some_and(|est| (est[0] - g).abs() < 0.06);
        if rep.status == SpecDiffStatus::LiveConsistent && gain_close {
            ae_rescue_passed += 1;
        }
    }

    let mut ae_pump_rejected = 0usize;
    for g in [0.55_f64, 1.45] {
        let rep = eval_specdiff_case(
            &SpecDiffSceneParams {
                bg_lin: 0.08,
                bg_gain: [g, g, g],
                ..base_live
            },
            &cfg,
        )?;
        if rep.status == SpecDiffStatus::Abstain(PhotometryCueAbstain::AeGainPumpExceeded) {
            ae_pump_rejected += 1;
        }
    }

    let spill_rep = eval_specdiff_case(
        &SpecDiffSceneParams {
            bg_quad_spill: true,
            ..base_live
        },
        &cfg,
    )?;
    let spill_ok = spill_rep.status
        == SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundSpillNonUniform);

    let nobg_rep = eval_specdiff_case(
        &SpecDiffSceneParams {
            tight_crop: true,
            ..base_live
        },
        &cfg,
    )?;
    let nobg_ok =
        nobg_rep.status == SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable);

    // 3. Corneal prominence & MST-10 sclera safety matrix (physical 320x200 mm -> 2.84x1.77 px
    //    spot + webcam PSF sigma in {0.8, 0.9, 1.0 px}).
    let corneal_cases: [(
        &str,
        SpecDiffSceneParams,
        CornealSpecularStatus,
        SpecDiffStatus,
    ); 12] = [
        (
            "bare_fair_dark_iris_psf08",
            SpecDiffSceneParams {
                psf_sigma: 0.8,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "bare_fair_dark_iris_psf10",
            SpecDiffSceneParams {
                psf_sigma: 1.0,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "bare_fair_hazel_iris_psf08",
            SpecDiffSceneParams {
                rho_iris: 0.16,
                psf_sigma: 0.8,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "bare_fair_hazel_iris_psf10",
            SpecDiffSceneParams {
                rho_iris: 0.16,
                psf_sigma: 1.0,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "bare_fair_light_blue_iris",
            SpecDiffSceneParams {
                rho_skin: 0.50,
                rho_iris: 0.30,
                cornea_f0: 0.008,
                psf_sigma: 1.1,
                ..base_live
            },
            CornealSpecularStatus::AbstainLightIris,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "mst10_dark_skin_white_sclera_psf08",
            SpecDiffSceneParams {
                rho_skin: 0.10,
                rho_iris: 0.08,
                rho_sclera: 0.70,
                psf_sigma: 0.8,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "mst10_dark_skin_white_sclera_psf10",
            SpecDiffSceneParams {
                rho_skin: 0.10,
                rho_iris: 0.08,
                rho_sclera: 0.70,
                psf_sigma: 1.0,
                ..base_live
            },
            CornealSpecularStatus::CompactCornealSpot,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "uncoated_glasses_fair_skin",
            SpecDiffSceneParams {
                glasses_f: 0.075,
                ..base_live
            },
            CornealSpecularStatus::AbstainSpectacleGlare,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "uncoated_glasses_mst10_dark_skin",
            SpecDiffSceneParams {
                rho_skin: 0.10,
                rho_iris: 0.08,
                rho_sclera: 0.70,
                glasses_f: 0.075,
                ..base_live
            },
            CornealSpecularStatus::AbstainSpectacleGlare,
            SpecDiffStatus::LiveConsistent,
        ),
        (
            "matte_3d_mask_rho35",
            SpecDiffSceneParams {
                rho_skin: 0.35,
                has_cornea: false,
                ..base_live
            },
            CornealSpecularStatus::BroadOrAbsent,
            SpecDiffStatus::SpoofNoCornealCompactness,
        ),
        (
            "matte_3d_mask_rho50",
            SpecDiffSceneParams {
                rho_skin: 0.50,
                has_cornea: false,
                ..base_live
            },
            CornealSpecularStatus::BroadOrAbsent,
            SpecDiffStatus::SpoofNoCornealCompactness,
        ),
        (
            "legacy_468_mesh",
            SpecDiffSceneParams {
                lm_len: 468,
                ..base_live
            },
            CornealSpecularStatus::AbstainLegacy468,
            SpecDiffStatus::LiveConsistent,
        ),
    ];

    let mut corneal_passed = 0usize;
    let mut mst10_bare_false_glare = 0usize;
    let mut corneal_rows = Vec::new();
    for (name, params, exp_c, exp_s) in corneal_cases {
        let rep = eval_specdiff_case(&params, &cfg)?;
        let ok = rep.corneal_left == exp_c && rep.corneal_right == exp_c && rep.status == exp_s;
        if ok {
            corneal_passed += 1;
        }
        if name.starts_with("mst10_dark_skin_white_sclera")
            && (rep.corneal_left == CornealSpecularStatus::AbstainSpectacleGlare
                || rep.corneal_right == CornealSpecularStatus::AbstainSpectacleGlare)
        {
            mst10_bare_false_glare += 1;
        }
        corneal_rows.push(json!({
            "case": name,
            "corneal_left": rep.corneal_left.log_tag(),
            "corneal_right": rep.corneal_right.log_tag(),
            "status": rep.status.log_tag(),
            "pass": ok,
        }));
    }

    // 4. Real FairFace-on-OULU-NPU, genuine tight-crop BackgroundUnavailable, and
    //    uncropped OULU-NPU full-frame SpecDiff audit (Spec Sec. 6.2 L1096 & Gate 5.3 L1455).
    let mut real_section = Value::Null;
    let mut real_ok = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 5.3".to_string())?;
        let (metas, bgs) = cache.ensure_fairface_metas(
            &cli.datasets,
            &cli.recog_datasets,
            m,
            cli.max_per_group,
        )?;
        let ff_eval = eval_fairface_specdiff_real(metas, bgs)?;
        let oulu_eval = eval_oulu_npu_fullframe_specdiff(&cli.datasets, m, cli)?;
        let ff_ok = ff_eval["pass"].as_bool().unwrap_or(false);
        let oulu_ok = oulu_eval["pass"].as_bool().unwrap_or(false);
        real_ok = ff_ok && oulu_ok;
        real_section = json!({
            "fairface_on_oulu_npu": ff_eval,
            "oulu_npu_fullframe": oulu_eval,
            "pass": real_ok,
        });
    }

    let synth_ok = c1_passed == c1_cases.len()
        && ae_rescue_passed == 3
        && ae_pump_rejected == 2
        && spill_ok
        && nobg_ok
        && corneal_passed == corneal_cases.len()
        && mst10_bare_false_glare == 0;

    Ok(json!({
        "gate": "5.3_specdiff",
        "passed": synth_ok && real_ok,
        "synthetic_passed": synth_ok,
        "c1_lighting_matrix": {
            "passed_count": c1_passed,
            "total_count": c1_cases.len(),
            "cases": c1_rows,
        },
        "background_and_ae": {
            "ae_rescue_passed": ae_rescue_passed,
            "ae_rescue_total": 3,
            "ae_pump_rejected": ae_pump_rejected,
            "ae_pump_total": 2,
            "close_wall_spill_abstain": spill_ok,
            "tight_crop_bg_unavailable": nobg_ok,
        },
        "corneal_and_sclera_matrix": {
            "passed_count": corneal_passed,
            "total_count": corneal_cases.len(),
            "mst10_bare_false_glare": mst10_bare_false_glare,
            "cases": corneal_rows,
        },
        "real_fairface_and_oulu_npu": real_section,
    }))
}

#[derive(Clone, Copy)]
struct FairFaceSpecDiffCounts {
    genuine_tight_checked: usize,
    genuine_tight_bg_unavail: usize,
    print_total: usize,
    print_sd_false_live: usize,
    print_sd_dir_amb_abstain: usize,
    print_dir_amb_clr_false_live: usize,
    print_dir_amb_clr_spoof: usize,
    print_combined_false_live: usize,
    bg_err_med: Option<f64>,
}

fn fairface_specdiff_real_passed(c: &FairFaceSpecDiffCounts) -> bool {
    c.genuine_tight_checked > 0
        && c.genuine_tight_bg_unavail == c.genuine_tight_checked
        && c.print_total > 0
        && c.print_sd_false_live == 0
        && c.print_sd_dir_amb_abstain > 0
        && c.print_dir_amb_clr_false_live == 0
        && c.print_dir_amb_clr_spoof == c.print_sd_dir_amb_abstain
        && c.print_combined_false_live == 0
        && c.bg_err_med.is_some_and(|e| e < 0.02)
}

fn eval_fairface_specdiff_real(
    metas: &[RealFaceCompositeMeta],
    bgs: &[LoadedImage],
) -> Result<Value, String> {
    let lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
    let sd_cfg = SpecDiffConfig::default();
    let clr_cfg = SplitScreenClrConfig::default();

    let amb_scale = 0.45_f64;
    let flash_scale = 0.25_f64;
    let bg_gain = 0.85_f64;

    let mut genuine_tight_checked = 0usize;
    let mut genuine_tight_bg_unavail = 0usize;
    let mut raw_224_checked = 0usize;
    let mut raw_224_bg_unavail = 0usize;

    let mut print_total = 0usize;
    let mut print_sd_spoof_flat = 0usize;
    let mut print_sd_spoof_no_cornea = 0usize;
    let mut print_sd_dir_amb_abstain = 0usize;
    let mut print_sd_other_abstain = 0usize;
    let mut print_sd_false_live = 0usize;
    let mut print_dir_amb_clr_spoof = 0usize;
    let mut print_dir_amb_clr_false_live = 0usize;
    let mut print_combined_false_live = 0usize;
    let mut bg_gain_rescue_err_abs: Vec<f64> = Vec::new();

    for chunk in metas.chunks(32) {
        let paths: Vec<PathBuf> = chunk.iter().map(|m| m.face_path.clone()).collect();
        let loaded = load_images_chunked(&paths, 32);
        for (meta, face_res) in chunk.iter().zip(loaded.into_iter()) {
            let Ok(face_img) = face_res else {
                continue;
            };
            let Some(comp) = materialize_composite(meta, face_img, bgs) else {
                continue;
            };
            let meta = comp.meta;
            // (a) Check raw 224x224 FairFace crop as shipped (informational: many 224x224 crops
            //     still retain >= 32 px background border strips outside 1.2x face bbox).
            let rw = comp.raw_face_crop.width as usize;
            let rh = comp.raw_face_crop.height as usize;
            let mut raw_base = vec![0u8; rw * rh * 3];
            let mut raw_flash = vec![0u8; rw * rh * 3];
            for i in 0..(rw * rh * 3) {
                let lin = f64::from(lut.lookup(comp.raw_face_crop.rgb[i]));
                raw_base[i] = linear_to_srgb_u8(lin * amb_scale);
                raw_flash[i] = linear_to_srgb_u8(lin * (amb_scale + flash_scale));
            }
            let raw_rep = evaluate_specdiff_flash(
                &[ClrFrameInput {
                    view: RgbView {
                        data: &raw_base,
                        width: comp.raw_face_crop.width,
                        height: comp.raw_face_crop.height,
                    },
                    landmarks: &meta.raw_landmarks,
                }],
                &[ClrFrameInput {
                    view: RgbView {
                        data: &raw_flash,
                        width: comp.raw_face_crop.width,
                        height: comp.raw_face_crop.height,
                    },
                    landmarks: &meta.raw_landmarks,
                }],
                &meta.raw_bbox,
                &meta.raw_pose,
                &sd_cfg,
            );
            raw_224_checked += 1;
            if raw_rep.status
                == SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable)
            {
                raw_224_bg_unavail += 1;
            }

            // (b) Check genuine tight crop around the face bbox (+4% margin) -> must 100%
            //     abstain BackgroundUnavailable because the 1.2x face exclusion box leaves no
            //     disjoint >= 32x32 background region.
            let bw_f = (meta.raw_bbox[2] - meta.raw_bbox[0]).max(1.0);
            let bh_f = (meta.raw_bbox[3] - meta.raw_bbox[1]).max(1.0);
            let mx = 0.04 * bw_f;
            let my = 0.04 * bh_f;
            let cx0 = (meta.raw_bbox[0] - mx).floor().max(0.0) as usize;
            let cy0 = (meta.raw_bbox[1] - my).floor().max(0.0) as usize;
            let cx1 = ((meta.raw_bbox[2] + mx).ceil() as usize).min(rw);
            let cy1 = ((meta.raw_bbox[3] + my).ceil() as usize).min(rh);
            if cx1 > cx0 + 16 && cy1 > cy0 + 16 {
                let cw = cx1 - cx0;
                let ch = cy1 - cy0;
                let mut tight_base = vec![0u8; cw * ch * 3];
                let mut tight_flash = vec![0u8; cw * ch * 3];
                for y in 0..ch {
                    let src_row = ((cy0 + y) * rw + cx0) * 3;
                    let dst_row = y * cw * 3;
                    tight_base[dst_row..dst_row + cw * 3]
                        .copy_from_slice(&raw_base[src_row..src_row + cw * 3]);
                    tight_flash[dst_row..dst_row + cw * 3]
                        .copy_from_slice(&raw_flash[src_row..src_row + cw * 3]);
                }
                let tight_bbox = [
                    meta.raw_bbox[0] - cx0 as f32,
                    meta.raw_bbox[1] - cy0 as f32,
                    meta.raw_bbox[2] - cx0 as f32,
                    meta.raw_bbox[3] - cy0 as f32,
                ];
                let tight_lm: Vec<(f32, f32)> = meta
                    .raw_landmarks
                    .iter()
                    .map(|&(x, y)| (x - cx0 as f32, y - cy0 as f32))
                    .collect();
                let tight_rep = evaluate_specdiff_flash(
                    &[ClrFrameInput {
                        view: RgbView {
                            data: &tight_base,
                            width: cw as u32,
                            height: ch as u32,
                        },
                        landmarks: &tight_lm,
                    }],
                    &[ClrFrameInput {
                        view: RgbView {
                            data: &tight_flash,
                            width: cw as u32,
                            height: ch as u32,
                        },
                        landmarks: &tight_lm,
                    }],
                    &tight_bbox,
                    &meta.raw_pose,
                    &sd_cfg,
                );
                genuine_tight_checked += 1;
                if tight_rep.status
                    == SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable)
                {
                    genuine_tight_bg_unavail += 1;
                }
            }

            if meta.pose.yaw_deg.abs() > 20.0 || meta.pose.pitch_deg.abs() > 15.0 {
                continue;
            }

            // Printed real FairFace photograph composited onto real OULU-NPU background + AE gain 0.85.
            let w = comp.canvas.width as usize;
            let h = comp.canvas.height as usize;
            let mut base_rgb = vec![0u8; w * h * 3];
            let mut flash_rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 3;
                    let in_face = x >= meta.paste_x0
                        && x < meta.paste_x0 + meta.paste_w
                        && y >= meta.paste_y0
                        && y < meta.paste_y0 + meta.paste_h;
                    let mult_f = if in_face {
                        (amb_scale + flash_scale) * bg_gain
                    } else {
                        amb_scale * bg_gain
                    };
                    for c in 0..3 {
                        let lin = f64::from(lut.lookup(comp.canvas.rgb[off + c]));
                        base_rgb[off + c] = linear_to_srgb_u8(lin * amb_scale);
                        flash_rgb[off + c] = linear_to_srgb_u8(lin * mult_f);
                    }
                }
            }
            let sd_rep = evaluate_specdiff_flash(
                &[ClrFrameInput {
                    view: RgbView {
                        data: &base_rgb,
                        width: comp.canvas.width,
                        height: comp.canvas.height,
                    },
                    landmarks: &meta.landmarks,
                }],
                &[ClrFrameInput {
                    view: RgbView {
                        data: &flash_rgb,
                        width: comp.canvas.width,
                        height: comp.canvas.height,
                    },
                    landmarks: &meta.landmarks,
                }],
                &meta.bbox,
                &meta.pose,
                &sd_cfg,
            );
            if let Some(est_g) = sd_rep.bg_gain_rgb {
                bg_gain_rescue_err_abs.push((est_g[1] - bg_gain).abs());
            }

            // Also run primary C_LR on the exact same flat-printed FairFace composite so
            // side-lit real photos that abstain DirectionalAmbientUnsupported in SpecDiff
            // are proven rejected by C_LR (Spec Sec. 6.2 L1096 & Gate 5.3 L1455).
            let z_cm = f64::from(meta.pose.translation_cm[2]).clamp(25.0, 90.0);
            let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
                + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
            let norm_screen = 0.30 / e_ref.max(1e-9);
            let mut v_coords = [(0.0_f64, 0.0_f64); 82];
            let mut ep_flat = [0.0_f64; 82];
            let mut em_flat = [0.0_f64; 82];
            let mut pose_ok = true;
            for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
                let Some(pc) = meta.pose.transform_point_cm(v.pos_w) else {
                    pose_ok = false;
                    break;
                };
                ep_flat[i] =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], true) * norm_screen;
                em_flat[i] =
                    panel_half_irrad([pc[0], pc[1], z_cm], [0.0, 0.0, -1.0], false) * norm_screen;
                let (mx, my) = meta.landmarks[usize::from(v.id)];
                v_coords[i] = (f64::from(mx), f64::from(my));
            }
            if !pose_ok {
                continue;
            }
            let mut pos_rgb = vec![0u8; w * h * 3];
            let mut neg_rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                let yf = y as f64;
                for x in 0..w {
                    let off = (y * w + x) * 3;
                    let in_face = x >= meta.paste_x0
                        && x < meta.paste_x0 + meta.paste_w
                        && y >= meta.paste_y0
                        && y < meta.paste_y0 + meta.paste_h;
                    let (mp, mn) = if in_face {
                        let xf = x as f64;
                        let mut best_i = 0usize;
                        let mut best_d2 = f64::INFINITY;
                        for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                            let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                            if d2 < best_d2 {
                                best_d2 = d2;
                                best_i = i;
                            }
                        }
                        (amb_scale + ep_flat[best_i], amb_scale + em_flat[best_i])
                    } else {
                        (amb_scale, amb_scale)
                    };
                    for c in 0..3 {
                        let lin = f64::from(lut.lookup(comp.canvas.rgb[off + c]));
                        pos_rgb[off + c] = linear_to_srgb_u8(lin * mp);
                        neg_rgb[off + c] = linear_to_srgb_u8(lin * mn);
                    }
                }
            }
            let clr_rep = evaluate_split_screen_clr(
                &[ClrFrameInput {
                    view: RgbView {
                        data: &base_rgb,
                        width: comp.canvas.width,
                        height: comp.canvas.height,
                    },
                    landmarks: &meta.landmarks,
                }],
                &[ClrFrameInput {
                    view: RgbView {
                        data: &pos_rgb,
                        width: comp.canvas.width,
                        height: comp.canvas.height,
                    },
                    landmarks: &meta.landmarks,
                }],
                &[ClrFrameInput {
                    view: RgbView {
                        data: &neg_rgb,
                        width: comp.canvas.width,
                        height: comp.canvas.height,
                    },
                    landmarks: &meta.landmarks,
                }],
                &meta.bbox,
                &meta.pose,
                &clr_cfg,
            );

            let clr_v = match clr_rep.status {
                ClrStatus::LiveConsistent => CueVerdict::LiveConsistent,
                ClrStatus::SpoofPlanarOrCylinder => {
                    CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
                }
                ClrStatus::SpoofGlossyMirrorStep => {
                    CueVerdict::DetectedSpoof(Tier2SpoofReason::GlossyMirrorStepClr)
                }
                ClrStatus::Abstain(_) => CueVerdict::Abstain(Tier2AbstainReason::LowSnrOrDarkSkin),
            };
            let sd_v = match sd_rep.status {
                SpecDiffStatus::LiveConsistent => CueVerdict::LiveConsistent,
                SpecDiffStatus::SpoofFlatDiffuse => {
                    CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse)
                }
                SpecDiffStatus::SpoofNoCornealCompactness => {
                    CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness)
                }
                SpecDiffStatus::Abstain(_) => {
                    CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported)
                }
            };
            let combined = combine_tier2_evidence(
                clr_v,
                sd_v,
                PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples),
            );

            print_total += 1;
            match sd_rep.status {
                SpecDiffStatus::SpoofFlatDiffuse => print_sd_spoof_flat += 1,
                SpecDiffStatus::SpoofNoCornealCompactness => print_sd_spoof_no_cornea += 1,
                SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported) => {
                    print_sd_dir_amb_abstain += 1;
                    if matches!(
                        clr_rep.status,
                        ClrStatus::SpoofPlanarOrCylinder | ClrStatus::SpoofGlossyMirrorStep
                    ) {
                        print_dir_amb_clr_spoof += 1;
                    } else if clr_rep.status == ClrStatus::LiveConsistent {
                        print_dir_amb_clr_false_live += 1;
                    }
                }
                SpecDiffStatus::LiveConsistent => print_sd_false_live += 1,
                SpecDiffStatus::Abstain(_) => {
                    print_sd_other_abstain += 1;
                }
            }
            if combined.verdict == Tier2Verdict::LiveConsistent {
                print_combined_false_live += 1;
            }
        }
    }

    let genuine_unavail_rate =
        genuine_tight_bg_unavail as f64 / genuine_tight_checked.max(1) as f64;
    let raw_224_unavail_rate = raw_224_bg_unavail as f64 / raw_224_checked.max(1) as f64;
    let dir_amb_clr_reject_rate = (print_sd_dir_amb_abstain > 0)
        .then(|| print_dir_amb_clr_spoof as f64 / print_sd_dir_amb_abstain as f64);
    let bg_err_med = median_f64(&bg_gain_rescue_err_abs);
    let pass = fairface_specdiff_real_passed(&FairFaceSpecDiffCounts {
        genuine_tight_checked,
        genuine_tight_bg_unavail,
        print_total,
        print_sd_false_live,
        print_sd_dir_amb_abstain,
        print_dir_amb_clr_false_live,
        print_dir_amb_clr_spoof,
        print_combined_false_live,
        bg_err_med,
    });

    Ok(json!({
        "genuine_tight_crop_checked": genuine_tight_checked,
        "genuine_tight_crop_bg_unavailable": genuine_tight_bg_unavail,
        "genuine_tight_crop_bg_unavailable_rate": genuine_unavail_rate,
        "raw_fairface_224_checked": raw_224_checked,
        "raw_fairface_224_bg_unavailable": raw_224_bg_unavail,
        "raw_fairface_224_bg_unavailable_rate": raw_224_unavail_rate,
        "printed_fairface_total": print_total,
        "specdiff_spoof_flat_diffuse": print_sd_spoof_flat,
        "specdiff_spoof_no_corneal_compactness": print_sd_spoof_no_cornea,
        "specdiff_directional_ambient_abstain": print_sd_dir_amb_abstain,
        "specdiff_directional_ambient_frac": print_sd_dir_amb_abstain as f64 / print_total.max(1) as f64,
        "specdiff_other_abstain": print_sd_other_abstain,
        "specdiff_false_live": print_sd_false_live,
        "directional_ambient_covered": print_sd_dir_amb_abstain > 0,
        "side_lit_rejected_by_clr": print_dir_amb_clr_spoof,
        "side_lit_clr_reject_rate": json_opt(dir_amb_clr_reject_rate),
        "side_lit_clr_false_live": print_dir_amb_clr_false_live,
        "combined_false_live": print_combined_false_live,
        "bg_gain_rescue_median_abs_err": json_opt(bg_err_med),
        "pass": pass,
    }))
}

fn downsample_2x_box(img: &LoadedImage) -> LoadedImage {
    let sw = img.width as usize;
    let sh = img.height as usize;
    let dw = (sw / 2).max(1);
    let dh = (sh / 2).max(1);
    let mut rgb = vec![0u8; dw * dh * 3];
    for y in 0..dh {
        let sy0 = y * 2;
        let sy1 = (sy0 + 1).min(sh - 1);
        for x in 0..dw {
            let sx0 = x * 2;
            let sx1 = (sx0 + 1).min(sw - 1);
            let o00 = (sy0 * sw + sx0) * 3;
            let o01 = (sy0 * sw + sx1) * 3;
            let o10 = (sy1 * sw + sx0) * 3;
            let o11 = (sy1 * sw + sx1) * 3;
            let d = (y * dw + x) * 3;
            for c in 0..3 {
                let s = u16::from(img.rgb[o00 + c])
                    + u16::from(img.rgb[o01 + c])
                    + u16::from(img.rgb[o10 + c])
                    + u16::from(img.rgb[o11 + c]);
                rgb[d + c] = ((s + 2) / 4) as u8;
            }
        }
    }
    LoadedImage {
        rgb,
        width: dw as u32,
        height: dh as u32,
    }
}

fn eval_oulu_npu_fullframe_specdiff(
    datasets_root: &Path,
    models: &mut VisionModels,
    cli: &Cli,
) -> Result<Value, String> {
    let oulu_root = datasets_root.join("oulu_npu");
    let per_sub = if cli.full {
        30
    } else if cli.quick {
        8
    } else {
        16
    };
    let mut paths = Vec::new();
    for sub in ["true", "false"] {
        let d = oulu_root.join(sub);
        if d.is_dir() {
            let imgs = list_sorted_images(&d, &["jpg", "jpeg", "png"])?;
            for idx in evenly_spaced_indices(imgs.len(), per_sub) {
                paths.push(imgs[idx].clone());
            }
        }
    }
    let lut = InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0);
    let sd_cfg = SpecDiffConfig::default();
    let amb_scale = 0.45_f64;
    let flash_scale = 0.25_f64;
    let bg_gain = 0.85_f64;

    let mut sampled = 0usize;
    let mut evaluated = 0usize;
    let mut bg_available = 0usize;
    let mut bg_gain_err_abs = Vec::new();
    let mut flat_spoof = 0usize;
    let mut corneal_spoof = 0usize;
    let mut dir_amb_abstain = 0usize;
    let mut other_abstain = 0usize;
    let mut false_live = 0usize;

    for chunk in paths.chunks(8) {
        for raw_img in load_images_chunked(chunk, 8).into_iter().flatten() {
            sampled += 1;
            let img = if raw_img.width > 800 || raw_img.height > 1000 {
                downsample_2x_box(&raw_img)
            } else {
                raw_img
            };
            let Some(bbox) = models.detect_top(&img) else {
                continue;
            };
            let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
                continue;
            };
            let Some(pose) = solve_odlt_lost(&lm, img.width, img.height, None) else {
                continue;
            };
            let w = img.width as usize;
            let h = img.height as usize;
            let bx0 = (bbox[0].floor().max(0.0) as usize).min(w);
            let by0 = (bbox[1].floor().max(0.0) as usize).min(h);
            let bx1 = (bbox[2].ceil().max(0.0) as usize).min(w);
            let by1 = (bbox[3].ceil().max(0.0) as usize).min(h);

            let mut base_rgb = vec![0u8; w * h * 3];
            let mut flash_rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                for x in 0..w {
                    let off = (y * w + x) * 3;
                    let in_face = x >= bx0 && x < bx1 && y >= by0 && y < by1;
                    let mult_f = if in_face {
                        (amb_scale + flash_scale) * bg_gain
                    } else {
                        amb_scale * bg_gain
                    };
                    for c in 0..3 {
                        let lin = f64::from(lut.lookup(img.rgb[off + c]));
                        base_rgb[off + c] = linear_to_srgb_u8(lin * amb_scale);
                        flash_rgb[off + c] = linear_to_srgb_u8(lin * mult_f);
                    }
                }
            }
            let rep = evaluate_specdiff_flash(
                &[ClrFrameInput {
                    view: RgbView {
                        data: &base_rgb,
                        width: img.width,
                        height: img.height,
                    },
                    landmarks: &lm,
                }],
                &[ClrFrameInput {
                    view: RgbView {
                        data: &flash_rgb,
                        width: img.width,
                        height: img.height,
                    },
                    landmarks: &lm,
                }],
                &bbox,
                &pose,
                &sd_cfg,
            );
            evaluated += 1;
            if rep.status != SpecDiffStatus::Abstain(PhotometryCueAbstain::BackgroundUnavailable) {
                bg_available += 1;
            }
            if let Some(g) = rep.bg_gain_rgb {
                bg_gain_err_abs.push((g[1] - bg_gain).abs());
            }
            match rep.status {
                SpecDiffStatus::SpoofFlatDiffuse => flat_spoof += 1,
                SpecDiffStatus::SpoofNoCornealCompactness => corneal_spoof += 1,
                SpecDiffStatus::Abstain(PhotometryCueAbstain::DirectionalAmbientUnsupported) => {
                    dir_amb_abstain += 1;
                }
                SpecDiffStatus::LiveConsistent => false_live += 1,
                SpecDiffStatus::Abstain(_) => {
                    other_abstain += 1;
                }
            }
        }
    }

    let bg_avail_rate = bg_available as f64 / evaluated.max(1) as f64;
    let err_med = median_f64(&bg_gain_err_abs);
    let pass =
        evaluated > 0 && bg_available > 0 && false_live == 0 && err_med.is_some_and(|e| e < 0.02);

    Ok(json!({
        "sampled": sampled,
        "evaluated": evaluated,
        "bg_available": bg_available,
        "bg_available_rate": bg_avail_rate,
        "bg_gain_rescue_median_abs_err": json_opt(err_med),
        "flat_spoof": flat_spoof,
        "corneal_spoof": corneal_spoof,
        "dir_amb_abstain": dir_amb_abstain,
        "other_abstain": other_abstain,
        "false_live": false_live,
        "pass": pass,
    }))
}

// ---------------------------------------------------------------------------
// Gate 5.4: 478-pt Iris Geometry & Opportunistic 480p NIR PLR
// ---------------------------------------------------------------------------

fn run_gate_5_4_iris_and_plr(
    cli: &Cli,
    models: Option<&mut VisionModels>,
) -> Result<Value, String> {
    let mut rng = SplitMix64::new(cli.seed ^ 0x5400_0001);
    let pose = make_pose(0.0, 0.0, 45.0);

    // 1. Synthetic 478-pt iris geometry validation (468-pt rejection, OOB/NaN, outside contour,
    //    degenerate ring, anatomical ratio, open/closed EAR).
    let (lm_468, _) = build_synthetic_landmarks(320, 240, &pose, 468, 0.30, 7.0)?;
    let (lm_478, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.35, 7.0)?;
    let (lm_closed, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.15, 7.0)?;
    let (lm_small_r, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.30, 1.4)?;
    let (lm_small_nir, _) = build_synthetic_landmarks(320, 240, &pose, 478, 0.35, 4.0)?;

    let mut lm_nan = lm_478.clone();
    lm_nan[468] = (f32::NAN, 100.0);
    let mut lm_oob = lm_478.clone();
    lm_oob[473] = (400.0, 100.0);
    let mut lm_out = lm_478.clone();
    lm_out[468].1 -= 25.0;
    let mut lm_deg = lm_478.clone();
    lm_deg[469].0 = lm_deg[468].0 + 14.0;
    lm_deg[470].1 = lm_deg[468].1 - 5.0;

    let pair_open = validate_iris_geometry(&lm_478, 320, 240)
        .map_err(|e| format!("synthetic open iris invalid: {e:?}"))?;
    let pair_closed = validate_iris_geometry(&lm_closed, 320, 240)
        .map_err(|e| format!("synthetic closed iris invalid: {e:?}"))?;
    let pair_small_nir = validate_iris_geometry(&lm_small_nir, 320, 240)
        .map_err(|e| format!("synthetic small NIR iris invalid: {e:?}"))?;

    let iris_synth_checks = [
        validate_iris_geometry(&lm_468, 320, 240) == Err(IrisValidationError::Legacy468Mesh),
        validate_iris_geometry(&lm_nan, 320, 240)
            == Err(IrisValidationError::NonFiniteOrOutOfBounds),
        validate_iris_geometry(&lm_oob, 320, 240)
            == Err(IrisValidationError::NonFiniteOrOutOfBounds),
        validate_iris_geometry(&lm_out, 320, 240)
            == Err(IrisValidationError::CenterOutsideEyeContour),
        validate_iris_geometry(&lm_deg, 320, 240) == Err(IrisValidationError::DegenerateIrisRing),
        validate_iris_geometry(&lm_small_r, 320, 240)
            == Err(IrisValidationError::AnatomicalRatioOutOfRange),
        pair_open.left.eye_open
            && pair_open.right.eye_open
            && pair_open.left.ear >= EYE_OPEN_EAR_MIN,
        !pair_closed.left.eye_open && !pair_closed.right.eye_open,
    ];
    let iris_synth_ok = iris_synth_checks.iter().all(|&b| b);

    // 2. Synthetic NIR dark-flux & glint-inpainting suite.
    let base_nir = NirRenderParams {
        width: 320,
        height: 240,
        d_pupil_left: 4.5,
        d_pupil_right: 4.5,
        glint_offset: Some((0, 0)),
        gaze_dx: 0.0,
        gain: 1.0,
        pedestal: 0.0,
        i_iris: 130.0,
        i_pupil: 35.0,
    };

    let measure_buf = |buf: &[u8], pair: &ValidatedIrisPair| {
        measure_nir_pupil_dark_flux(
            &Grey8View {
                data: buf,
                width: 320,
                height: 240,
            },
            pair,
        )
    };

    // Center 2x2 P1 glint constriction 4.5 -> 3.38 px (k = 3 darkest-core median floor).
    let mc_base = measure_buf(&render_nir_eye_frame(&pair_open, &base_nir), &pair_open);
    let mc_con = measure_buf(
        &render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil_left: 3.38,
                d_pupil_right: 3.38,
                ..base_nir
            },
        ),
        &pair_open,
    );
    let center_glint_drop = if mc_base.left.pupil_area_ratio > 0.0 {
        (mc_base.left.pupil_area_ratio - mc_con.left.pupil_area_ratio)
            / mc_base.left.pupil_area_ratio
    } else {
        0.0
    };

    // Edge 2x2 P1 glint constriction 4.5 -> 3.38 px.
    let me_base = measure_buf(
        &render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                glint_offset: Some((2, 0)),
                ..base_nir
            },
        ),
        &pair_open,
    );
    let me_con = measure_buf(
        &render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil_left: 3.38,
                d_pupil_right: 3.38,
                glint_offset: Some((2, 0)),
                ..base_nir
            },
        ),
        &pair_open,
    );
    let edge_glint_drop = if me_base.left.pupil_area_ratio > 0.0 {
        (me_base.left.pupil_area_ratio - me_con.left.pupil_area_ratio)
            / me_base.left.pupil_area_ratio
    } else {
        0.0
    };

    // Static +20 DN pedestal + 12% gain droop drift (< 1.0%).
    let stat0_buf = render_nir_eye_frame(
        &pair_open,
        &NirRenderParams {
            d_pupil_left: 5.0,
            d_pupil_right: 5.0,
            glint_offset: Some((2, 0)),
            ..base_nir
        },
    );
    let stat1_buf = render_nir_eye_frame(
        &pair_open,
        &NirRenderParams {
            d_pupil_left: 5.0,
            d_pupil_right: 5.0,
            glint_offset: Some((2, 0)),
            gain: 0.88,
            pedestal: 20.0,
            ..base_nir
        },
    );
    let ms0 = measure_buf(&stat0_buf, &pair_open);
    let ms1 = measure_buf(&stat1_buf, &pair_open);
    let pedestal_gain_drift = (ms1.left.pupil_area_ratio - ms0.left.pupil_area_ratio).abs()
        / ms0.left.pupil_area_ratio.max(1e-9);

    // 1.5 px gaze shift invariance.
    let gaze_buf = render_nir_eye_frame(
        &pair_open,
        &NirRenderParams {
            d_pupil_left: 5.0,
            d_pupil_right: 5.0,
            glint_offset: Some((2, 0)),
            gaze_dx: 1.5,
            ..base_nir
        },
    );
    let mg = measure_buf(&gaze_buf, &pair_open);
    let gaze_shift_err = (mg.left.pupil_area_ratio - ms0.left.pupil_area_ratio).abs()
        / ms0.left.pupil_area_ratio.max(1e-9);

    // NIR guard abstentions (closed, small iris, orbit glare, interior glare).
    let nir_closed_ok =
        measure_buf(&stat0_buf, &pair_closed).left.status == NirPupilStatus::AbstainEyeClosed;
    let nir_small_ok =
        measure_buf(&stat0_buf, &pair_small_nir).left.status == NirPupilStatus::AbstainSmallIris;

    let mut inner_glare_buf = stat0_buf.clone();
    let lcx = pair_open.left.center_px[0].round() as usize;
    let lcy = pair_open.left.center_px[1].round() as usize;
    for dy in -2isize..=2 {
        for dx in -2isize..=3 {
            let x = (lcx as isize + dx) as usize;
            let y = (lcy as isize + dy) as usize;
            inner_glare_buf[y * 320 + x] = 240;
        }
    }
    let m_ig = measure_buf(&inner_glare_buf, &pair_open);
    let nir_interior_glare_ok = m_ig.left.status == NirPupilStatus::AbstainGlassesGlare
        && m_ig.left.orbit_railed_frac <= NIR_PUPIL_MAX_ORBIT_RAILED_FRAC
        && m_ig.left.iris_glint_frac > NIR_PUPIL_MAX_IRIS_GLINT_FRAC;

    // 3. Synthetic 7.5 fps D1 strobe PLR trace suite.
    let analyzer = PlrTraceAnalyzer::new(PlrTraceConfig::default())
        .ok_or_else(|| "default PlrTraceAnalyzer failed".to_string())?;
    let onset_ms = 1_000u64;
    let offsets_7_5fps: [i64; 11] = [-133, 0, 133, 266, 399, 532, 665, 798, 931, 1064, 1197];

    // (a) Live 7.5 fps D1 strobe + 18% anisocoria + 140 ms blink + 1.5 px gaze shift (end-to-end rendered!).
    let mut live_aniso_samples = Vec::with_capacity(offsets_7_5fps.len());
    for &off in &offsets_7_5fps {
        let ts = if off < 0 {
            onset_ms.saturating_sub(off.unsigned_abs())
        } else {
            onset_ms.saturating_add(off as u64)
        };
        if off == 399 {
            // 140 ms blink window: eye closed/invalid.
            live_aniso_samples.push(PlrSample {
                timestamp_ms: ts,
                left_pupil_area_ratio: 0.0,
                right_pupil_area_ratio: 0.0,
                left_iris_radius_px: 7.0,
                right_iris_radius_px: 7.0,
                left_iris_reflectance: 130.0,
                right_iris_reflectance: 130.0,
                left_pupil_eff_px: 0.0,
                right_pupil_eff_px: 0.0,
                left_ear: 0.12,
                right_ear: 0.12,
                left_valid: false,
                right_valid: false,
            });
            continue;
        }
        let u = if off <= 150 {
            0.0
        } else {
            1.0 - (-((off - 160).max(0) as f64) / 210.0).exp()
        };
        let d_l = 5.2 * (1.0 - 0.28 * u);
        let d_r = 5.2 * 1.18 * (1.0 - 0.28 * u); // 18% physiological anisocoria
        let buf = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil_left: d_l,
                d_pupil_right: d_r,
                glint_offset: Some((2, 0)),
                gaze_dx: if off >= 266 { 1.5 } else { 0.0 },
                ..base_nir
            },
        );
        let m = measure_buf(&buf, &pair_open);
        live_aniso_samples.push(PlrSample {
            timestamp_ms: ts,
            left_pupil_area_ratio: m.left.pupil_area_ratio,
            right_pupil_area_ratio: m.right.pupil_area_ratio,
            left_iris_radius_px: m.left.iris_radius_px,
            right_iris_radius_px: m.right.iris_radius_px,
            left_iris_reflectance: m.left.iris_reflectance_bar,
            right_iris_reflectance: m.right.iris_reflectance_bar,
            left_pupil_eff_px: m.left.effective_pupil_diam_px,
            right_pupil_eff_px: m.right.effective_pupil_diam_px,
            left_ear: m.left.ear,
            right_ear: m.right.ear,
            left_valid: m.left.status == NirPupilStatus::Valid,
            right_valid: m.right.status == NirPupilStatus::Valid,
        });
    }
    let live_aniso_rep = analyzer.analyze(onset_ms, Some(40.0), &live_aniso_samples);
    let live_aniso_ok = live_aniso_rep.outcome == PlrOutcome::LiveReflexConsistent
        && live_aniso_rep.bilateral_corr >= 0.90;

    // (b) End-to-end center-glint 4.8 -> 3.5 px trace -> LiveReflexConsistent.
    let mut center_glint_samples = Vec::with_capacity(offsets_7_5fps.len());
    for &off in &offsets_7_5fps {
        let ts = if off < 0 {
            onset_ms.saturating_sub(off.unsigned_abs())
        } else {
            onset_ms.saturating_add(off as u64)
        };
        let u = if off <= 150 {
            0.0
        } else {
            1.0 - (-((off - 160).max(0) as f64) / 210.0).exp()
        };
        let d_p = 4.8 - 1.3 * u;
        let buf = render_nir_eye_frame(
            &pair_open,
            &NirRenderParams {
                d_pupil_left: d_p,
                d_pupil_right: d_p,
                glint_offset: Some((0, 0)),
                ..base_nir
            },
        );
        let m = measure_buf(&buf, &pair_open);
        center_glint_samples.push(PlrSample {
            timestamp_ms: ts,
            left_pupil_area_ratio: m.left.pupil_area_ratio,
            right_pupil_area_ratio: m.right.pupil_area_ratio,
            left_iris_radius_px: m.left.iris_radius_px,
            right_iris_radius_px: m.right.iris_radius_px,
            left_iris_reflectance: m.left.iris_reflectance_bar,
            right_iris_reflectance: m.right.iris_reflectance_bar,
            left_pupil_eff_px: m.left.effective_pupil_diam_px,
            right_pupil_eff_px: m.right.effective_pupil_diam_px,
            left_ear: m.left.ear,
            right_ear: m.right.ear,
            left_valid: m.left.status == NirPupilStatus::Valid,
            right_valid: m.right.status == NirPupilStatus::Valid,
        });
    }
    let center_glint_trace_rep = analyzer.analyze(onset_ms, Some(40.0), &center_glint_samples);
    let center_glint_trace_ok = center_glint_trace_rep.outcome == PlrOutcome::LiveReflexConsistent;

    // (c) Attacks 1, 2, 5 (12-13.5% AND sub-guard 8%): 0% LiveReflexConsistent.
    let build_static_trace =
        |ae_droop_frac: f64, radius_shift_frac: f64, pedestal_dn: f64, gain_droop_frac: f64| {
            offsets_7_5fps
                .iter()
                .map(|&off| {
                    let ts = if off < 0 {
                        onset_ms.saturating_sub(off.unsigned_abs())
                    } else {
                        onset_ms.saturating_add(off as u64)
                    };
                    let u = if off <= 150 {
                        0.0
                    } else {
                        ((off - 150) as f64 / 700.0).clamp(0.0, 1.0)
                    };
                    let gain = (1.0 - ae_droop_frac * u) * (1.0 - gain_droop_frac * u);
                    let ped = pedestal_dn * u;
                    let r_scale = 1.0 - radius_shift_frac * u;
                    let buf = render_nir_eye_frame(
                        &pair_open,
                        &NirRenderParams {
                            d_pupil_left: 5.0,
                            d_pupil_right: 5.0,
                            glint_offset: Some((2, 0)),
                            gain,
                            pedestal: ped,
                            ..base_nir
                        },
                    );
                    let m = measure_buf(&buf, &pair_open);
                    PlrSample {
                        timestamp_ms: ts,
                        left_pupil_area_ratio: m.left.pupil_area_ratio,
                        right_pupil_area_ratio: m.right.pupil_area_ratio,
                        left_iris_radius_px: m.left.iris_radius_px * r_scale,
                        right_iris_radius_px: m.right.iris_radius_px * r_scale,
                        left_iris_reflectance: m.left.iris_reflectance_bar,
                        right_iris_reflectance: m.right.iris_reflectance_bar,
                        left_pupil_eff_px: m.left.effective_pupil_diam_px * r_scale,
                        right_pupil_eff_px: m.right.effective_pupil_diam_px * r_scale,
                        left_ear: m.left.ear,
                        right_ear: m.right.ear,
                        left_valid: m.left.status == NirPupilStatus::Valid,
                        right_valid: m.right.status == NirPupilStatus::Valid,
                    }
                })
                .collect::<Vec<_>>()
        };

    let attack_cases = [
        (
            "atk1_ae_droop_13_5pct",
            build_static_trace(0.135, 0.0, 0.0, 0.0),
        ),
        (
            "atk1_subguard_ae_8pct",
            build_static_trace(0.08, 0.0, 0.0, 0.0),
        ),
        (
            "atk2_shift_3_2cm_12pct",
            build_static_trace(0.0, 0.12, 0.0, 0.0),
        ),
        (
            "atk2_subguard_shift_8pct",
            build_static_trace(0.0, 0.08, 0.0, 0.0),
        ),
        (
            "atk5_pedestal20_gain12pct",
            build_static_trace(0.0, 0.0, 20.0, 0.12),
        ),
    ];
    let mut attack_false_live = 0usize;
    let mut attack_rows = Vec::new();
    for (name, samples) in attack_cases {
        let rep = analyzer.analyze(onset_ms, Some(40.0), &samples);
        if rep.outcome == PlrOutcome::LiveReflexConsistent {
            attack_false_live += 1;
        }
        attack_rows.push(json!({
            "attack": name,
            "outcome": rep.outcome.log_tag(),
            "peak_drop_left": rep.peak_drop_left,
            "iris_ae_drift": rep.iris_ae_drift,
            "iris_radius_drift": rep.iris_radius_drift,
        }));
    }

    // (d) 200 deterministic noisy static spoof trials (sigma_rho = 0.008, A_true = 0).
    let n_static_trials = 200usize;
    let mut static_no_reflex = 0usize;
    let mut static_premature = 0usize;
    let mut static_false_live = 0usize;
    for _ in 0..n_static_trials {
        let mut s = Vec::with_capacity(offsets_7_5fps.len());
        for &off in &offsets_7_5fps {
            let ts = if off < 0 {
                onset_ms.saturating_sub(off.unsigned_abs())
            } else {
                onset_ms.saturating_add(off as u64)
            };
            let rho_l = (0.18 + 0.0014 * rng.next_normal()).max(0.05);
            let rho_r = (0.18 + 0.0014 * rng.next_normal()).max(0.05);
            s.push(PlrSample {
                timestamp_ms: ts,
                left_pupil_area_ratio: rho_l,
                right_pupil_area_ratio: rho_r,
                left_iris_radius_px: 7.0,
                right_iris_radius_px: 7.0,
                left_iris_reflectance: 130.0,
                right_iris_reflectance: 130.0,
                left_pupil_eff_px: 5.5,
                right_pupil_eff_px: 5.5,
                left_ear: 0.30,
                right_ear: 0.30,
                left_valid: true,
                right_valid: true,
            });
        }
        let rep = analyzer.analyze(onset_ms, Some(40.0), &s);
        match rep.outcome {
            PlrOutcome::StaticNoReflex => static_no_reflex += 1,
            PlrOutcome::LiveReflexConsistent => static_false_live += 1,
            PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep) => {
                static_premature += 1;
            }
            PlrOutcome::Abstain(_) => {}
        }
    }
    let static_no_reflex_rate = static_no_reflex as f64 / n_static_trials as f64;

    // (e) Confound & safety abstentions: bright office (>= 150 lux), senile miosis (< 4.5 px),
    //     dazzle squint (|dEAR| > 0.04), unstable baseline (|c_e| > 0.10), premature step.
    let bright_plr_ok = analyzer
        .analyze(onset_ms, Some(150.0), &live_aniso_samples)
        .outcome
        == PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient);

    let mut miosis_samples = live_aniso_samples.clone();
    for s in &mut miosis_samples {
        if s.left_valid {
            s.left_pupil_eff_px = 4.0;
            s.right_pupil_eff_px = 4.0;
        }
    }
    let miosis_ok = analyzer
        .analyze(onset_ms, Some(40.0), &miosis_samples)
        .outcome
        == PlrOutcome::Abstain(PlrAbstainReason::SmallBaselinePupilOrMiosis);

    let mut squint_samples = live_aniso_samples.clone();
    for s in &mut squint_samples {
        if s.timestamp_ms >= onset_ms + 266 && s.left_valid {
            s.left_ear = 0.21;
            s.right_ear = 0.21;
        } else if s.left_valid {
            s.left_ear = 0.30;
            s.right_ear = 0.30;
        }
    }
    let squint_ok = analyzer
        .analyze(onset_ms, Some(40.0), &squint_samples)
        .outcome
        == PlrOutcome::Abstain(PlrAbstainReason::DazzleSquintOrLidDrift);

    let mut unstable_samples: Vec<PlrSample> = offsets_7_5fps
        .iter()
        .map(|&off| {
            let ts = if off < 0 {
                onset_ms.saturating_sub(off.unsigned_abs())
            } else {
                onset_ms.saturating_add(off as u64)
            };
            PlrSample {
                timestamp_ms: ts,
                left_pupil_area_ratio: if off == 0 { 0.14 } else { 0.18 },
                right_pupil_area_ratio: 0.18,
                left_iris_radius_px: 7.0,
                right_iris_radius_px: 7.0,
                left_iris_reflectance: 130.0,
                right_iris_reflectance: 130.0,
                left_pupil_eff_px: 5.5,
                right_pupil_eff_px: 5.5,
                left_ear: 0.30,
                right_ear: 0.30,
                left_valid: true,
                right_valid: true,
            }
        })
        .collect();
    let unstable_ok = analyzer
        .analyze(onset_ms, Some(40.0), &unstable_samples)
        .outcome
        == PlrOutcome::Abstain(PlrAbstainReason::UnstableBaseline);

    // Premature step at onset + 80 ms with real post-onset drop.
    unstable_samples.clear();
    for &(off, c) in &[
        (-133i64, 0.0_f64),
        (0, 0.0),
        (80, 0.22),
        (266, 0.28),
        (450, 0.30),
        (665, 0.30),
        (860, 0.30),
        (1064, 0.28),
    ] {
        let ts = if off < 0 {
            onset_ms.saturating_sub(off.unsigned_abs())
        } else {
            onset_ms.saturating_add(off as u64)
        };
        let rho = 0.18 * (1.0 - c);
        unstable_samples.push(PlrSample {
            timestamp_ms: ts,
            left_pupil_area_ratio: rho,
            right_pupil_area_ratio: rho,
            left_iris_radius_px: 7.0,
            right_iris_radius_px: 7.0,
            left_iris_reflectance: 130.0,
            right_iris_reflectance: 130.0,
            left_pupil_eff_px: 5.5,
            right_pupil_eff_px: 5.5,
            left_ear: 0.30,
            right_ear: 0.30,
            left_valid: true,
            right_valid: true,
        });
    }
    let premature_ok = analyzer
        .analyze(onset_ms, Some(40.0), &unstable_samples)
        .outcome
        == PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep);

    // 4. Real Archhost corpora (`wflw`, `lfw`, `cbsr_nir`, `oulu_casia_nir`) when `!cli.synthetic`.
    let mut real_section = Value::Null;
    let mut real_ok = true;
    if !cli.synthetic {
        let m = models.ok_or_else(|| "VisionModels required for real Gate 5.4".to_string())?;
        let wflw = eval_wflw_real(&cli.datasets, m, cli)?;
        let lfw = eval_lfw_real(&cli.datasets, m, cli)?;
        let cbsr = eval_cbsr_nir_real(&cli.datasets, m, cli)?;
        let oulu_nir = eval_oulu_casia_nir_real(&cli.datasets, m, cli)?;
        real_ok = wflw["pass"].as_bool().unwrap_or(false)
            && lfw["pass"].as_bool().unwrap_or(false)
            && cbsr["pass"].as_bool().unwrap_or(false)
            && oulu_nir["pass"].as_bool().unwrap_or(false);
        real_section = json!({
            "wflw": wflw,
            "lfw": lfw,
            "cbsr_nir": cbsr,
            "oulu_casia_nir": oulu_nir,
            "pass": real_ok,
        });
    }

    let synth_ok = iris_synth_ok
        && mc_base.left.status == NirPupilStatus::Valid
        && mc_con.left.status == NirPupilStatus::Valid
        && center_glint_drop >= 0.25
        && edge_glint_drop >= 0.30
        && pedestal_gain_drift < 0.01
        && gaze_shift_err < 0.05
        && nir_closed_ok
        && nir_small_ok
        && nir_interior_glare_ok
        && live_aniso_ok
        && center_glint_trace_ok
        && attack_false_live == 0
        && static_no_reflex_rate >= 0.95
        && static_premature == 0
        && static_false_live == 0
        && bright_plr_ok
        && miosis_ok
        && squint_ok
        && unstable_ok
        && premature_ok;

    Ok(json!({
        "gate": "5.4_iris_and_plr",
        "passed": synth_ok && real_ok,
        "synthetic_passed": synth_ok,
        "synthetic_iris_validation_passed": iris_synth_ok,
        "synthetic_nir_dark_flux": {
            "center_glint_drop": center_glint_drop,
            "edge_glint_drop": edge_glint_drop,
            "pedestal20_gain12_drift": pedestal_gain_drift,
            "gaze_shift_1_5px_err": gaze_shift_err,
            "closed_eye_abstain": nir_closed_ok,
            "small_iris_abstain": nir_small_ok,
            "interior_glare_abstain": nir_interior_glare_ok,
        },
        "synthetic_plr_traces": {
            "live_anisocoria_blink_gaze_ok": live_aniso_ok,
            "live_anisocoria_bilateral_corr": live_aniso_rep.bilateral_corr,
            "live_anisocoria_onset_ms": live_aniso_rep.onset_latency_ms,
            "live_anisocoria_peak_ms": live_aniso_rep.peak_time_ms,
            "center_glint_trace_live_ok": center_glint_trace_ok,
            "attacks_false_live": attack_false_live,
            "attacks": attack_rows,
            "static_trials": n_static_trials,
            "static_no_reflex_count": static_no_reflex,
            "static_no_reflex_rate": static_no_reflex_rate,
            "static_premature_count": static_premature,
            "static_false_live_count": static_false_live,
            "bright_ambient_abstain": bright_plr_ok,
            "senile_miosis_abstain": miosis_ok,
            "dazzle_squint_abstain": squint_ok,
            "unstable_baseline_abstain": unstable_ok,
            "premature_step_abstain": premature_ok,
        },
        "real_corpora": real_section,
    }))
}

fn eval_wflw_real(
    datasets_root: &Path,
    models: &mut VisionModels,
    cli: &Cli,
) -> Result<Value, String> {
    let wflw_root = datasets_root.join("wflw");
    let ann_path = wflw_root
        .join("WFLW_annotations")
        .join("list_98pt_rect_attr_train_test")
        .join("list_98pt_rect_attr_test.txt");
    let img_root = wflw_root.join("WFLW_images");
    let text = fs::read_to_string(&ann_path)
        .map_err(|e| format!("read WFLW {}: {e}", ann_path.display()))?;

    let mut records = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        records.push(parse_wflw_line(trimmed)?);
    }

    let cap_per_stratum = if cli.full {
        usize::MAX
    } else {
        (cli.max_samples / 4).max(1)
    };

    let mut normal_idx = Vec::new();
    let mut illum_idx = Vec::new();
    let mut occl_idx = Vec::new();
    let mut blur_idx = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if r.is_normal() {
            normal_idx.push(i);
        }
        if r.illumination {
            illum_idx.push(i);
        }
        if r.occlusion {
            occl_idx.push(i);
        }
        if r.blur {
            blur_idx.push(i);
        }
    }

    let mut selected_set = BTreeSet::new();
    for bucket in [&normal_idx, &illum_idx, &occl_idx, &blur_idx] {
        for pos in evenly_spaced_indices(bucket.len(), cap_per_stratum) {
            selected_set.insert(bucket[pos]);
        }
    }
    let selected: Vec<usize> = selected_set.into_iter().collect();

    let mut all_nmes = Vec::new();
    let mut all_nmes_io = Vec::new();
    let mut normal_nmes = Vec::new();
    let mut normal_nmes_io = Vec::new();
    let mut illum_nmes = Vec::new();
    let mut occl_nmes = Vec::new();
    let mut blur_nmes = Vec::new();
    let mut webcam_scale_nmes = Vec::new();
    let mut webcam_scale_nmes_io = Vec::new();
    let mut small_face_nmes = Vec::new();
    let mut total_sampled = 0usize;
    let mut det_matched = 0usize;
    let mut gt_fallback = 0usize;
    let mut mesh_478_ok = 0usize;
    let mut iris_valid = 0usize;

    for chunk in selected.chunks(32) {
        let paths: Vec<PathBuf> = chunk
            .iter()
            .map(|&idx| img_root.join(&records[idx].rel_path))
            .collect();
        let decoded = load_images_chunked(&paths, 32);
        for (&idx, img_res) in chunk.iter().zip(decoded.into_iter()) {
            let Ok(img) = img_res else {
                continue;
            };
            let rec = &records[idx];
            total_sampled += 1;
            let gt_iod = (rec.right_pupil[0] - rec.left_pupil[0])
                .hypot(rec.right_pupil[1] - rec.left_pupil[1]);
            let gt_io = (rec.right_outer_corner[0] - rec.left_outer_corner[0])
                .hypot(rec.right_outer_corner[1] - rec.left_outer_corner[1]);
            if gt_iod <= 1.0 {
                continue;
            }
            let dets = models.detect_all(&img);
            let best_det = dets
                .into_iter()
                .map(|b| (bbox_iou(&b, &rec.gt_bbox), b))
                .max_by(|a, b| a.0.total_cmp(&b.0));
            let bbox = match best_det {
                Some((iou, b)) if iou >= 0.25 => {
                    det_matched += 1;
                    b
                }
                _ => {
                    gt_fallback += 1;
                    rec.gt_bbox
                }
            };
            let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
                continue;
            };
            mesh_478_ok += 1;
            let Ok(pair) = validate_iris_geometry(&lm, img.width, img.height) else {
                continue;
            };
            iris_valid += 1;
            let d_l = (pair.left.center_px[0] - rec.left_pupil[0])
                .hypot(pair.left.center_px[1] - rec.left_pupil[1]);
            let d_r = (pair.right.center_px[0] - rec.right_pupil[0])
                .hypot(pair.right.center_px[1] - rec.right_pupil[1]);
            let mean_err = 0.5 * (d_l + d_r);
            let nme = mean_err / gt_iod;
            let nme_io = if gt_io > 1.0 {
                Some(mean_err / gt_io)
            } else {
                None
            };
            if nme.is_finite() {
                all_nmes.push(nme);
                if let Some(nio) = nme_io {
                    if nio.is_finite() {
                        all_nmes_io.push(nio);
                        if rec.is_normal() {
                            normal_nmes_io.push(nio);
                        }
                        if gt_iod >= 40.0 {
                            webcam_scale_nmes_io.push(nio);
                        }
                    }
                }
                if gt_iod >= 40.0 {
                    webcam_scale_nmes.push(nme);
                } else {
                    small_face_nmes.push(nme);
                }
                if rec.is_normal() {
                    normal_nmes.push(nme);
                }
                if rec.illumination {
                    illum_nmes.push(nme);
                }
                if rec.occlusion {
                    occl_nmes.push(nme);
                }
                if rec.blur {
                    blur_nmes.push(nme);
                }
            }
        }
    }

    let stratum_summary = |vals: &[f64]| {
        json!({
            "n": vals.len(),
            "median_nme": json_opt(median_f64(vals)),
            "mean_nme": json_opt(mean_f64(vals)),
            "p90_nme": json_opt(quantile_f64(vals, 0.90)),
        })
    };

    let overall_median = median_f64(&all_nmes);
    let normal_median = median_f64(&normal_nmes);
    let pass = !all_nmes.is_empty() && overall_median.is_some_and(|m| m < 0.03);

    Ok(json!({
        "annotations_total": records.len(),
        "sampled": total_sampled,
        "detector_matched": det_matched,
        "gt_bbox_fallback": gt_fallback,
        "mesh_478_count": mesh_478_ok,
        "iris_valid_count": iris_valid,
        "iris_valid_rate": iris_valid as f64 / mesh_478_ok.max(1) as f64,
        "overall": stratum_summary(&all_nmes),
        "overall_outer_corner_io": stratum_summary(&all_nmes_io),
        "strata": {
            "normal": stratum_summary(&normal_nmes),
            "normal_outer_corner_io": stratum_summary(&normal_nmes_io),
            "illumination": stratum_summary(&illum_nmes),
            "occlusion": stratum_summary(&occl_nmes),
            "blur": stratum_summary(&blur_nmes),
        },
        "scale_strata": {
            "webcam_scale_ipd_ge_40px": stratum_summary(&webcam_scale_nmes),
            "webcam_scale_ipd_ge_40px_outer_corner_io": stratum_summary(&webcam_scale_nmes_io),
            "small_face_ipd_lt_40px": stratum_summary(&small_face_nmes),
        },
        "criterion_median_nme_lt_0_03": overall_median.is_some_and(|m| m < 0.03),
        "normal_median_nme_lt_0_03": normal_median.is_some_and(|m| m < 0.03),
        "pass": pass,
    }))
}

fn eval_lfw_real(
    datasets_root: &Path,
    models: &mut VisionModels,
    cli: &Cli,
) -> Result<Value, String> {
    let lfw_dir = datasets_root
        .join("lfw")
        .join("lfw-deepfunneled")
        .join("lfw-deepfunneled");
    let person_dirs = list_sorted_dirs(&lfw_dir)?;
    let mut all_imgs = Vec::new();
    for pdir in person_dirs {
        all_imgs.extend(list_sorted_images(&pdir, &["jpg", "jpeg", "png"])?);
    }
    let cap = if cli.full {
        usize::MAX
    } else {
        cli.max_samples
    };
    let idxs = evenly_spaced_indices(all_imgs.len(), cap);
    let paths: Vec<PathBuf> = idxs.into_iter().map(|i| all_imgs[i].clone()).collect();

    let mut total = 0usize;
    let mut detected = 0usize;
    let mut mesh_478 = 0usize;
    let mut valid = 0usize;
    let mut err_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    for chunk in paths.chunks(32) {
        for img in load_images_chunked(chunk, 32).into_iter().flatten() {
            total += 1;
            let Some(bbox) = models.detect_top(&img) else {
                continue;
            };
            detected += 1;
            let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
                continue;
            };
            mesh_478 += 1;
            match validate_iris_geometry(&lm, img.width, img.height) {
                Ok(_) => valid += 1,
                Err(e) => {
                    let k = match e {
                        IrisValidationError::Legacy468Mesh => "legacy_468",
                        IrisValidationError::NonFiniteOrOutOfBounds => "oob_or_nan",
                        IrisValidationError::CenterOutsideEyeContour => "outside_contour",
                        IrisValidationError::DegenerateIrisRing => "degenerate_ring",
                        IrisValidationError::AnatomicalRatioOutOfRange => "anatomical_ratio",
                    };
                    *err_counts.entry(k).or_insert(0) += 1;
                }
            }
        }
    }

    let valid_rate = valid as f64 / mesh_478.max(1) as f64;
    let pass = mesh_478 > 0 && valid_rate >= 0.99;

    Ok(json!({
        "dataset_total_images": all_imgs.len(),
        "sampled": total,
        "detected": detected,
        "mesh_478": mesh_478,
        "iris_valid": valid,
        "iris_valid_rate": valid_rate,
        "error_breakdown": err_counts,
        "pass": pass,
    }))
}

fn eval_cbsr_nir_real(
    datasets_root: &Path,
    models: &mut VisionModels,
    cli: &Cli,
) -> Result<Value, String> {
    let cbsr_root = datasets_root.join("cbsr_nir");
    let img_dir = cbsr_root.join("NIR_face_dataset").join("NIR_face_dataset");
    let gt_map = load_cbsr_eye_gt(&cbsr_root);
    let all_bmps = list_sorted_images(&img_dir, &["bmp"])?;

    let mut non_glasses = Vec::new();
    let mut glasses = Vec::new();
    for p in all_bmps {
        let is_g = p
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with("-g.bmp"));
        if is_g {
            glasses.push(p);
        } else {
            non_glasses.push(p);
        }
    }

    let per_class = if cli.full {
        usize::MAX
    } else {
        (cli.max_samples / 2).max(1)
    };

    // For non-glasses, pick consecutive images per sampled subject so we can also
    // evaluate within-subject dark-flux stability.
    let ng_paths: Vec<PathBuf> = if per_class >= non_glasses.len() {
        non_glasses
    } else {
        let mut by_subj: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for p in non_glasses {
            let subj = p
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|n| n.split('-').next())
                .unwrap_or("unk")
                .to_string();
            by_subj.entry(subj).or_default().push(p);
        }
        let subjs: Vec<Vec<PathBuf>> = by_subj.into_values().collect();
        let n_subjs = (per_class / 4).max(1).min(subjs.len());
        let mut chosen = Vec::new();
        for s_idx in evenly_spaced_indices(subjs.len(), n_subjs) {
            for p in subjs[s_idx].iter().take(4) {
                chosen.push(p.clone());
                if chosen.len() >= per_class {
                    break;
                }
            }
            if chosen.len() >= per_class {
                break;
            }
        }
        chosen
    };

    let g_idxs = evenly_spaced_indices(glasses.len(), per_class);
    let g_paths: Vec<PathBuf> = g_idxs.into_iter().map(|i| glasses[i].clone()).collect();

    let mut ng_total = 0usize;
    let mut ng_eyes_valid = 0usize;
    let mut ng_eyes_glare = 0usize;
    let mut ng_eyes_other_abstain = 0usize;
    let mut ng_d_iris = Vec::new();
    let mut ng_rho = Vec::new();
    let mut ng_d_eff = Vec::new();
    let mut ng_gt_nmes = Vec::new();
    let mut subj_rhos: BTreeMap<(String, &'static str), Vec<f64>> = BTreeMap::new();

    for p in &ng_paths {
        let Ok(img) = load_image_single(p) else {
            continue;
        };
        ng_total += 1;
        let Some(bbox) = models.detect_top(&img) else {
            continue;
        };
        let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
            continue;
        };
        let Ok(pair) = validate_iris_geometry(&lm, img.width, img.height) else {
            continue;
        };
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if let Some(&(gt_l, gt_r)) = gt_map.get(&fname) {
            let gt_iod = (gt_r[0] - gt_l[0]).hypot(gt_r[1] - gt_l[1]);
            if gt_iod > 1.0 {
                let dl = (pair.left.center_px[0] - gt_l[0]).hypot(pair.left.center_px[1] - gt_l[1]);
                let dr =
                    (pair.right.center_px[0] - gt_r[0]).hypot(pair.right.center_px[1] - gt_r[1]);
                ng_gt_nmes.push(0.5 * (dl + dr) / gt_iod);
            }
        }
        let grey = rgb_to_grey8_rec709(&img.rgb, img.width, img.height)?;
        let flux = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &grey,
                width: img.width,
                height: img.height,
            },
            &pair,
        );
        let subj = fname.split('-').next().unwrap_or("unk").to_string();
        for (eye_side, eye) in [("L", flux.left), ("R", flux.right)] {
            if eye.iris_radius_px > 0.0 {
                ng_d_iris.push(2.0 * eye.iris_radius_px);
            }
            match eye.status {
                NirPupilStatus::Valid => {
                    ng_eyes_valid += 1;
                    ng_rho.push(eye.pupil_area_ratio);
                    ng_d_eff.push(eye.effective_pupil_diam_px);
                    subj_rhos
                        .entry((subj.clone(), eye_side))
                        .or_default()
                        .push(eye.pupil_area_ratio);
                }
                NirPupilStatus::AbstainGlassesGlare => ng_eyes_glare += 1,
                _ => ng_eyes_other_abstain += 1,
            }
        }
    }

    let subj_rel_iqrs = compute_per_eye_rel_iqrs(&subj_rhos);

    let mut g_total = 0usize;
    let mut g_open_eyes = 0usize;
    let mut g_glare_triggered_eyes = 0usize;
    let mut g_glare_abstained_eyes = 0usize;
    let mut g_orbit_glare_eyes = 0usize;
    let mut g_interior_glare_eyes = 0usize;
    let mut g_valid_eyes = 0usize;
    let mut g_other_abstain_eyes = 0usize;

    for p in &g_paths {
        let Ok(img) = load_image_single(p) else {
            continue;
        };
        g_total += 1;
        let Some(bbox) = models.detect_top(&img) else {
            continue;
        };
        let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
            continue;
        };
        let Ok(pair) = validate_iris_geometry(&lm, img.width, img.height) else {
            continue;
        };
        let grey = rgb_to_grey8_rec709(&img.rgb, img.width, img.height)?;
        let flux = measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &grey,
                width: img.width,
                height: img.height,
            },
            &pair,
        );
        for (ve, eye) in [(&pair.left, flux.left), (&pair.right, flux.right)] {
            if !ve.eye_open || ve.diameter_px < NIR_PUPIL_MIN_IRIS_DIAM_PX {
                g_other_abstain_eyes += 1;
                continue;
            }
            g_open_eyes += 1;
            let orbit_hit = eye.orbit_railed_frac > NIR_PUPIL_MAX_ORBIT_RAILED_FRAC;
            let interior_hit = eye.iris_glint_frac > NIR_PUPIL_MAX_IRIS_GLINT_FRAC;
            if orbit_hit {
                g_orbit_glare_eyes += 1;
            }
            if interior_hit {
                g_interior_glare_eyes += 1;
            }
            if orbit_hit || interior_hit {
                g_glare_triggered_eyes += 1;
                if eye.status == NirPupilStatus::AbstainGlassesGlare {
                    g_glare_abstained_eyes += 1;
                }
            }
            match eye.status {
                NirPupilStatus::Valid => g_valid_eyes += 1,
                NirPupilStatus::AbstainGlassesGlare => {}
                _ => g_other_abstain_eyes += 1,
            }
        }
    }

    let glare_abstain_precision = if g_glare_triggered_eyes > 0 {
        Some(g_glare_abstained_eyes as f64 / g_glare_triggered_eyes as f64)
    } else {
        None
    };
    let g_unabstained_open_eyes = g_open_eyes.saturating_sub(g_glare_abstained_eyes);
    let g_glare_abstain_frac = if g_open_eyes > 0 {
        Some(g_glare_abstained_eyes as f64 / g_open_eyes as f64)
    } else {
        None
    };
    let ng_eyes_total = ng_eyes_valid + ng_eyes_glare + ng_eyes_other_abstain;
    let ng_valid_rate = if ng_eyes_total > 0 {
        Some(ng_eyes_valid as f64 / ng_eyes_total as f64)
    } else {
        None
    };
    let pass = ng_eyes_valid > 0
        && g_total > 0
        && g_open_eyes > 0
        && ng_valid_rate.is_some_and(|r| r >= 0.70);

    Ok(json!({
        "non_glasses_sampled": ng_total,
        "non_glasses_eyes_valid": ng_eyes_valid,
        "non_glasses_eyes_glare_abstain": ng_eyes_glare,
        "non_glasses_eyes_other_abstain": ng_eyes_other_abstain,
        "non_glasses_valid_rate": json_opt(ng_valid_rate),
        "non_glasses_d_iris_median_px": json_opt(median_f64(&ng_d_iris)),
        "non_glasses_rho_pi_sq_median": json_opt(median_f64(&ng_rho)),
        "non_glasses_d_eff_median_px": json_opt(median_f64(&ng_d_eff)),
        "non_glasses_within_subject_rel_iqr_median": json_opt(median_f64(&subj_rel_iqrs)),
        "non_glasses_gt_eye_median_nme": json_opt(median_f64(&ng_gt_nmes)),
        "glasses_sampled": g_total,
        "glasses_open_eyes": g_open_eyes,
        "glasses_glare_affected_eyes": g_glare_triggered_eyes,
        "glasses_orbit_railed_eyes": g_orbit_glare_eyes,
        "glasses_interior_glint_eyes": g_interior_glare_eyes,
        "glasses_glare_abstained_eyes": g_glare_abstained_eyes,
        "glasses_unabstained_open_eyes": g_unabstained_open_eyes,
        "glasses_glare_abstain_rate_on_affected": json_opt(glare_abstain_precision),
        "glasses_overall_glare_abstain_rate": json_opt(g_glare_abstain_frac),
        "glasses_valid_eyes": g_valid_eyes,
        "glasses_other_abstain_eyes": g_other_abstain_eyes,
        "pass": pass,
    }))
}

fn compute_per_eye_rel_iqrs(eye_rhos: &BTreeMap<(String, &'static str), Vec<f64>>) -> Vec<f64> {
    let mut out = Vec::new();
    for vals in eye_rhos.values() {
        if vals.len() >= 4 {
            if let (Some(med), Some(q25), Some(q75)) = (
                median_f64(vals),
                quantile_f64(vals, 0.25),
                quantile_f64(vals, 0.75),
            ) {
                if med > 1e-6 {
                    out.push((q75 - q25) / med);
                }
            }
        }
    }
    out
}

fn eval_oulu_casia_nir_real(
    datasets_root: &Path,
    models: &mut VisionModels,
    cli: &Cli,
) -> Result<Value, String> {
    let ni_root = datasets_root.join("oulu_casia_nir").join("NI");
    let cap_per_level = if cli.full {
        usize::MAX
    } else {
        (cli.max_samples / 3).max(1)
    };

    let mut level_reports = Map::new();
    let mut total_small_open_eyes = 0usize;
    let mut total_small_abstained = 0usize;
    let mut total_evaluated_frames = 0usize;
    let mut total_open_eyes = 0usize;

    for level in ["Dark", "Weak", "Strong"] {
        let level_dir = ni_root.join(level);
        let mut all_jpegs = Vec::new();
        for pdir in list_sorted_dirs(&level_dir)? {
            for edir in list_sorted_dirs(&pdir)? {
                all_jpegs.extend(list_sorted_images(&edir, &["jpeg", "jpg"])?);
            }
        }
        let idxs = evenly_spaced_indices(all_jpegs.len(), cap_per_level);
        let paths: Vec<PathBuf> = idxs.into_iter().map(|i| all_jpegs[i].clone()).collect();

        let mut sampled = 0usize;
        let mut detected = 0usize;
        let mut iris_valid = 0usize;
        let mut open_eyes = 0usize;
        let mut small_open_eyes = 0usize;
        let mut small_abstained = 0usize;
        let mut valid_eyes = 0usize;
        let mut closed_eyes = 0usize;
        let mut glare_eyes = 0usize;
        let mut low_con_eyes = 0usize;
        let mut d_iris_vals = Vec::new();

        for chunk in paths.chunks(32) {
            for img in load_images_chunked(chunk, 32).into_iter().flatten() {
                sampled += 1;
                let Some(bbox) = models.detect_top(&img) else {
                    continue;
                };
                detected += 1;
                let Some(lm) = models.extract_mesh_478(&img, &bbox) else {
                    continue;
                };
                let Ok(pair) = validate_iris_geometry(&lm, img.width, img.height) else {
                    continue;
                };
                iris_valid += 1;
                let grey = rgb_to_grey8_rec709(&img.rgb, img.width, img.height)?;
                let flux = measure_nir_pupil_dark_flux(
                    &Grey8View {
                        data: &grey,
                        width: img.width,
                        height: img.height,
                    },
                    &pair,
                );
                for (ve, eye) in [(&pair.left, flux.left), (&pair.right, flux.right)] {
                    d_iris_vals.push(ve.diameter_px);
                    if ve.eye_open {
                        open_eyes += 1;
                        if ve.diameter_px < NIR_PUPIL_MIN_IRIS_DIAM_PX {
                            small_open_eyes += 1;
                            if eye.status == NirPupilStatus::AbstainSmallIris {
                                small_abstained += 1;
                            }
                        }
                    }
                    match eye.status {
                        NirPupilStatus::Valid => valid_eyes += 1,
                        NirPupilStatus::AbstainEyeClosed => closed_eyes += 1,
                        NirPupilStatus::AbstainGlassesGlare => glare_eyes += 1,
                        NirPupilStatus::AbstainLowContrast => low_con_eyes += 1,
                        NirPupilStatus::AbstainSmallIris | NirPupilStatus::AbstainInvalidRoi => {}
                    }
                }
            }
        }

        total_evaluated_frames += sampled;
        total_open_eyes += open_eyes;
        total_small_open_eyes += small_open_eyes;
        total_small_abstained += small_abstained;

        level_reports.insert(
            level.to_string(),
            json!({
                "sampled": sampled,
                "detected": detected,
                "iris_valid": iris_valid,
                "open_eyes": open_eyes,
                "d_iris_p10_px": json_opt(quantile_f64(&d_iris_vals, 0.10)),
                "d_iris_p50_px": json_opt(median_f64(&d_iris_vals)),
                "d_iris_p90_px": json_opt(quantile_f64(&d_iris_vals, 0.90)),
                "small_iris_open_eyes": small_open_eyes,
                "small_iris_open_fraction": json_opt(if open_eyes > 0 {
                    Some(small_open_eyes as f64 / open_eyes as f64)
                } else {
                    None
                }),
                "small_iris_abstained": small_abstained,
                "small_iris_abstain_rate": json_opt(if small_open_eyes > 0 {
                    Some(small_abstained as f64 / small_open_eyes as f64)
                } else {
                    None
                }),
                "valid_eyes": valid_eyes,
                "closed_eyes": closed_eyes,
                "glare_eyes": glare_eyes,
                "low_contrast_eyes": low_con_eyes,
            }),
        );
    }

    let pass = total_evaluated_frames > 0 && total_open_eyes > 0;

    Ok(json!({
        "frames_sampled_total": total_evaluated_frames,
        "open_eyes_total": total_open_eyes,
        "small_iris_open_eyes_total": total_small_open_eyes,
        "small_iris_open_fraction": json_opt(if total_open_eyes > 0 {
            Some(total_small_open_eyes as f64 / total_open_eyes as f64)
        } else {
            None
        }),
        "small_iris_abstained_total": total_small_abstained,
        "small_iris_abstain_rate": json_opt(if total_small_open_eyes > 0 {
            Some(total_small_abstained as f64 / total_small_open_eyes as f64)
        } else {
            None
        }),
        "levels": Value::Object(level_reports),
        "pass": pass,
    }))
}

// ---------------------------------------------------------------------------
// Gate 5.5: Combiner, Hygiene, PAM Isolation & Release-Mode CPU Latency
// ---------------------------------------------------------------------------

/// Strips Rust comments (`//`, nested `/* */`), normal/byte/c string literals,
/// raw string literals (`r#"..."#`, `br#"..."#`, `cr#"..."#`), and char/byte-char
/// literals (`'"'`, `b'"'`, `'\''`) while preserving lifetimes (`'a`) and line breaks.
fn strip_rust_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut cleaned = String::with_capacity(n);
    let mut i = 0usize;
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    while i < n {
        let b = bytes[i];
        // 1. Line comments `// ...`
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            if i < n {
                cleaned.push('\n');
                i += 1;
            }
            continue;
        }
        // 2. Nested block comments `/* ... */`
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        cleaned.push('\n');
                    }
                    i += 1;
                }
            }
            cleaned.push(' ');
            continue;
        }

        let prev_non_ident = i == 0 || !is_ident(bytes[i - 1]);

        // 3. Raw strings: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if prev_non_ident {
            let prefix_len = if b == b'r' {
                1usize
            } else if i + 1 < n && (b == b'b' || b == b'c') && bytes[i + 1] == b'r' {
                2usize
            } else {
                0usize
            };
            if prefix_len > 0 {
                let mut j = i + prefix_len;
                let mut hashes = 0usize;
                while j < n && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    i = j + 1;
                    while i < n {
                        if bytes[i] == b'"' {
                            let mut matched = 0usize;
                            while matched < hashes && i + 1 + matched < n {
                                if bytes[i + 1 + matched] == b'#' {
                                    matched += 1;
                                } else {
                                    break;
                                }
                            }
                            if matched == hashes {
                                i += 1 + hashes;
                                break;
                            }
                        }
                        if bytes[i] == b'\n' {
                            cleaned.push('\n');
                        }
                        i += 1;
                    }
                    cleaned.push(' ');
                    continue;
                }
            }
        }

        // 4. Normal / byte / c double-quoted strings: `"..."`, `b"..."`, `c"..."`
        let str_open_len = if b == b'"' {
            1usize
        } else if prev_non_ident && i + 1 < n && (b == b'b' || b == b'c') && bytes[i + 1] == b'"' {
            2usize
        } else {
            0usize
        };
        if str_open_len > 0 {
            i += str_open_len;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        cleaned.push('\n');
                    }
                    i += 1;
                }
            }
            cleaned.push(' ');
            continue;
        }

        // 5. Byte char literal: `b'...'`
        if prev_non_ident && i + 1 < n && b == b'b' && bytes[i + 1] == b'\'' {
            i += 2;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    i += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    break;
                } else {
                    i += 1;
                }
            }
            cleaned.push(' ');
            continue;
        }

        // 6. Char literal `'...'` (distinct from lifetimes `'a`, `'static`)
        if b == b'\'' && i + 1 < n {
            if bytes[i + 1] == b'\\' && i + 2 < n {
                let mut j = i + 3;
                while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    i = j + 1;
                    cleaned.push(' ');
                    continue;
                }
            } else if let Some(ch) = src[i + 1..].chars().next() {
                if ch != '\'' && ch != '\n' && ch != '\r' {
                    let close = i + 1 + ch.len_utf8();
                    if close < n && bytes[close] == b'\'' {
                        i = close + 1;
                        cleaned.push(' ');
                        continue;
                    }
                }
            }
        }

        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        cleaned.push(ch);
        i += ch.len_utf8();
    }
    cleaned
}

/// Counts standalone Rust `unsafe` keyword tokens outside comments, strings,
/// raw strings, and char/byte-char literals.
fn count_unsafe_code_keywords(src: &str) -> usize {
    let cleaned = strip_rust_comments_and_literals(src);
    let bytes = cleaned.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut count = 0usize;
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    while i + 6 <= n {
        if &bytes[i..i + 6] == b"unsafe" {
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

/// Matches an outer `#[cfg(test)]` attribute starting at `bytes[start]`
/// (ignoring ASCII whitespace inside brackets) and returns the index right after `]`.
fn match_cfg_test_attr(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start).copied() != Some(b'#') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i).copied() != Some(b'[') {
        return None;
    }
    let open = i;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let compact: Vec<u8> = bytes[open + 1..i]
                        .iter()
                        .copied()
                        .filter(|b| !b.is_ascii_whitespace())
                        .collect();
                    if compact == b"cfg(test)" {
                        return Some(i + 1);
                    }
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Skips any outer attributes stacked after `#[cfg(test)]` and the attached item
/// (terminated by `;` or balanced `{...}` at top-level delimiter depth).
/// Returns `None` on unbalanced or incomplete input so callers fail closed.
fn skip_cfg_test_item(bytes: &[u8], after_cfg_test: usize) -> Option<usize> {
    let n = bytes.len();
    let mut j = after_cfg_test;
    loop {
        while j < n && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < n && bytes[j] == b'#' {
            let mut k = j + 1;
            while k < n && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && bytes[k] == b'[' {
                let mut depth = 0usize;
                while k < n {
                    match bytes[k] {
                        b'[' => depth += 1,
                        b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                j = k + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                if depth != 0 {
                    return None;
                }
                continue;
            }
        }
        break;
    }

    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    while j < n {
        match bytes[j] {
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return None;
                }
                paren_depth -= 1;
            }
            b'[' => bracket_depth += 1,
            b']' => {
                if bracket_depth == 0 {
                    return None;
                }
                bracket_depth -= 1;
            }
            b';' if paren_depth == 0 && bracket_depth == 0 => {
                return Some(j + 1);
            }
            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                let mut brace_depth = 0usize;
                while j < n {
                    match bytes[j] {
                        b'{' => brace_depth += 1,
                        b'}' => {
                            brace_depth = brace_depth.saturating_sub(1);
                            if brace_depth == 0 {
                                return Some(j + 1);
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                return None;
            }
            b'}' if paren_depth == 0 && bracket_depth == 0 => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

/// Strips comments and string/char literals first, then removes `#[cfg(test)]`
/// items by balanced delimiter matching so comments containing `#[cfg(test)]`
/// or production items following a test item are never silently skipped.
fn strip_prod_comments_and_strings(src: &str) -> String {
    let cleaned = strip_rust_comments_and_literals(src);
    let bytes = cleaned.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut copy_start = 0usize;
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'#' {
            if let Some(after_attr) = match_cfg_test_attr(bytes, i) {
                if let Some(item_end) = skip_cfg_test_item(bytes, after_attr) {
                    out.push_str(&cleaned[copy_start..i]);
                    out.push(' ');
                    i = item_end;
                    copy_start = item_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&cleaned[copy_start..]);
    out
}

/// Counts occurrences of forbidden non-test tokens (`.unwrap(`, `.expect(`, `panic!(`,
/// `todo!(`, `unimplemented!(`, `#[allow(`, `#![allow(`, `#[expect(`) in production
/// code before `#[cfg(test)]`, outside comments and string/char literals.
fn count_prod_forbidden_patterns(src: &str) -> usize {
    let cleaned = strip_prod_comments_and_strings(src);
    cleaned.matches(".unwrap(").count()
        + cleaned.matches(".expect(").count()
        + cleaned.matches("panic!(").count()
        + cleaned.matches("todo!(").count()
        + cleaned.matches("unimplemented!(").count()
        + cleaned.matches("#[allow(").count()
        + cleaned.matches("#![allow(").count()
        + cleaned.matches("#[expect(").count()
}

fn run_gate_5_5_combiner_hygiene_latency(cli: &Cli) -> Result<Value, String> {
    // 1. Exhaustive (C_LR, SpecDiff, PLR) combiner truth table.
    let cue_states = [
        CueVerdict::LiveConsistent,
        CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr),
        CueVerdict::DetectedSpoof(Tier2SpoofReason::GlossyMirrorStepClr),
        CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse),
        CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
        CueVerdict::Abstain(Tier2AbstainReason::LowSnrOrDarkSkin),
        CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported),
        CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable),
    ];
    let plr_states = [
        PlrOutcome::LiveReflexConsistent,
        PlrOutcome::StaticNoReflex,
        PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
    ];
    let mut tt_total = 0usize;
    let mut tt_matches = 0usize;
    for &clr in &cue_states {
        for &sd in &cue_states {
            for &plr in &plr_states {
                tt_total += 1;
                let dec = combine_tier2_evidence(clr, sd, plr);
                let exp_verdict = match (clr, sd) {
                    (CueVerdict::DetectedSpoof(r), _) => Tier2Verdict::DetectedSpoof(r),
                    (
                        CueVerdict::LiveConsistent,
                        CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
                    ) => {
                        Tier2Verdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness)
                    }
                    (CueVerdict::LiveConsistent, _) => Tier2Verdict::LiveConsistent,
                    (CueVerdict::Abstain(_), CueVerdict::DetectedSpoof(r)) => {
                        Tier2Verdict::DetectedSpoof(r)
                    }
                    (CueVerdict::Abstain(_), CueVerdict::LiveConsistent) => {
                        Tier2Verdict::LiveConsistent
                    }
                    (CueVerdict::Abstain(a), CueVerdict::Abstain(b)) => {
                        if a == Tier2AbstainReason::CueUnavailable {
                            Tier2Verdict::Abstain(b)
                        } else {
                            Tier2Verdict::Abstain(a)
                        }
                    }
                };
                let exp_cor = exp_verdict == Tier2Verdict::LiveConsistent
                    && plr == PlrOutcome::LiveReflexConsistent;
                if dec.verdict == exp_verdict && dec.plr_corroborated == exp_cor {
                    tt_matches += 1;
                }
            }
        }
    }
    let truth_table_ok = tt_matches == tt_total;

    // 2. Adversarial NaN/Inf/468-pt/empty fuzz matrix (0 panics, all fail closed).
    let good_pose = make_pose(0.0, 0.0, 45.0);
    let mut nan_pose = good_pose;
    nan_pose.yaw_deg = f32::NAN;
    let (lm_468, bbox) = build_synthetic_landmarks(320, 240, &good_pose, 468, 0.30, 7.0)?;
    let (lm_478, _) = build_synthetic_landmarks(320, 240, &good_pose, 478, 0.30, 7.0)?;
    let valid_pair =
        validate_iris_geometry(&lm_478, 320, 240).map_err(|e| format!("fuzz valid pair: {e:?}"))?;
    let mut huge_pair = valid_pair;
    huge_pair.left.radius_px = 1e200;
    huge_pair.left.diameter_px = 2e200;
    huge_pair.right.radius_px = 1e308;
    huge_pair.right.diameter_px = 1e308;

    let ok_rgb = vec![128u8; 320 * 240 * 3];
    let ok_frame = [ClrFrameInput {
        view: RgbView {
            data: &ok_rgb,
            width: 320,
            height: 240,
        },
        landmarks: &lm_468,
    }];
    let trunc_rgb = [0u8; 10];
    let trunc_frame = [ClrFrameInput {
        view: RgbView {
            data: &trunc_rgb,
            width: 320,
            height: 240,
        },
        landmarks: &lm_468,
    }];
    let clr_cfg = SplitScreenClrConfig::default();
    let sd_cfg = SpecDiffConfig::default();

    let fuzz_checks = [
        evaluate_split_screen_clr(&[], &[], &[], &bbox, &good_pose, &clr_cfg).status
            == ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        evaluate_specdiff_flash(&[], &[], &bbox, &good_pose, &sd_cfg).status
            == SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        evaluate_split_screen_clr(
            &trunc_frame,
            &trunc_frame,
            &trunc_frame,
            &bbox,
            &good_pose,
            &clr_cfg,
        )
        .status
            == ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        evaluate_specdiff_flash(&trunc_frame, &trunc_frame, &bbox, &good_pose, &sd_cfg).status
            == SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        evaluate_split_screen_clr(&ok_frame, &ok_frame, &ok_frame, &bbox, &nan_pose, &clr_cfg)
            .status
            == ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        evaluate_specdiff_flash(
            &ok_frame,
            &ok_frame,
            &[f32::NAN, 0.0, 100.0, 100.0],
            &good_pose,
            &sd_cfg,
        )
        .status
            == SpecDiffStatus::Abstain(PhotometryCueAbstain::InvalidInputs),
        validate_iris_geometry(&lm_468, 320, 240) == Err(IrisValidationError::Legacy468Mesh),
        measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &[],
                width: 0,
                height: 0,
            },
            &valid_pair,
        )
        .left
        .status
            == NirPupilStatus::AbstainInvalidRoi,
        measure_nir_pupil_dark_flux(
            &Grey8View {
                data: &vec![120u8; 320 * 240],
                width: 320,
                height: 240,
            },
            &huge_pair,
        )
        .left
        .status
            == NirPupilStatus::AbstainInvalidRoi,
        PlrTraceAnalyzer::new(PlrTraceConfig {
            static_max_drop: 0.20,
            min_constriction_drop: 0.12,
            ..PlrTraceConfig::default()
        })
        .is_none(),
    ];
    let fuzz_failures = fuzz_checks.iter().filter(|&&ok| !ok).count();

    // 3. ADR-0008 log hygiene audit across ALL enum variants + format_tier2_telemetry_log.
    let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
    let mut adr0008_violations = 0usize;
    let mut max_line_bytes = 0usize;
    let mut lines_checked = 0usize;

    let check_clean = |text: &str, violations: &mut usize| {
        let lower = text.to_ascii_lowercase();
        if text.is_empty() || !text.is_ascii() || forbidden.iter().any(|w| lower.contains(w)) {
            *violations += 1;
        }
    };

    let all_safety = [
        SafetyRejection::DisabledByDefault,
        SafetyRejection::ReducedMotionActive,
        SafetyRejection::InvalidChromaticity,
        SafetyRejection::RampDurationOutOfBounds,
        SafetyRejection::CooldownTooShort,
        SafetyRejection::CooldownActive,
        SafetyRejection::SessionRetryCapReached,
        SafetyRejection::CumulativeExposureExceeded,
        SafetyRejection::PatternStripeViolation,
        SafetyRejection::InvalidFlashLimit,
        SafetyRejection::InvalidTimingConfig,
        SafetyRejection::RunAlreadyActive,
        SafetyRejection::NonMonotonicStartTime,
        SafetyRejection::BaselineJitterOutOfBounds,
    ];
    let all_abort = [
        Tier2AbortReason::SafetyBlocked(SafetyRejection::DisabledByDefault),
        Tier2AbortReason::NonMonotonicTimestamp,
        Tier2AbortReason::FrameDropoutTimeout,
        Tier2AbortReason::RollingShutterTear,
        Tier2AbortReason::InsufficientSteadyFrames,
        Tier2AbortReason::CallerAborted,
    ];
    let all_plr_abs = [
        PlrAbstainReason::BrightAmbient,
        PlrAbstainReason::SmallBaselinePupilOrMiosis,
        PlrAbstainReason::InsufficientCleanSamples,
        PlrAbstainReason::DazzleSquintOrLidDrift,
        PlrAbstainReason::IrisRadiusDrift,
        PlrAbstainReason::CameraAeDrift,
        PlrAbstainReason::UnstableBaseline,
        PlrAbstainReason::PrematureNonPhysiologicalStep,
        PlrAbstainReason::AmbiguousOrLowSnr,
        PlrAbstainReason::NonMonotonicTimestamps,
    ];
    let all_spoof = [
        Tier2SpoofReason::PlanarOrCylinderClr,
        Tier2SpoofReason::GlossyMirrorStepClr,
        Tier2SpoofReason::SpecDiffFlatDiffuse,
        Tier2SpoofReason::SpecDiffNoCornealCompactness,
    ];
    let all_corneal = [
        CornealSpecularStatus::CompactCornealSpot,
        CornealSpecularStatus::BroadOrAbsent,
        CornealSpecularStatus::AbstainSpectacleGlare,
        CornealSpecularStatus::AbstainLightIris,
        CornealSpecularStatus::AbstainEyeClosed,
        CornealSpecularStatus::AbstainLegacy468,
    ];
    let all_photo_abs = [
        PhotometryCueAbstain::InvalidInputs,
        PhotometryCueAbstain::AmbientTooBright,
        PhotometryCueAbstain::LowSnrOrDarkSkin,
        PhotometryCueAbstain::DirectionalAmbientUnsupported,
        PhotometryCueAbstain::BackgroundUnavailable,
        PhotometryCueAbstain::AeGainPumpExceeded,
        PhotometryCueAbstain::BackgroundSpillNonUniform,
        PhotometryCueAbstain::FaceSpecularClipped,
        PhotometryCueAbstain::LandmarkDriftOrBlur,
        PhotometryCueAbstain::InsufficientSkinVertices,
    ];

    for r in all_safety {
        check_clean(r.log_tag(), &mut adr0008_violations);
    }
    for a in all_abort {
        check_clean(a.log_tag(), &mut adr0008_violations);
    }
    for p in all_plr_abs {
        check_clean(p.log_tag(), &mut adr0008_violations);
        check_clean(PlrOutcome::Abstain(p).log_tag(), &mut adr0008_violations);
    }
    for s in all_spoof {
        check_clean(s.log_tag(), &mut adr0008_violations);
    }
    for c in all_corneal {
        check_clean(c.log_tag(), &mut adr0008_violations);
    }
    for pa in all_photo_abs {
        check_clean(pa.log_tag(), &mut adr0008_violations);
        check_clean(ClrStatus::Abstain(pa).log_tag(), &mut adr0008_violations);
        check_clean(
            SpecDiffStatus::Abstain(pa).log_tag(),
            &mut adr0008_violations,
        );
    }
    for n in [
        NirPupilStatus::Valid,
        NirPupilStatus::AbstainEyeClosed,
        NirPupilStatus::AbstainSmallIris,
        NirPupilStatus::AbstainGlassesGlare,
        NirPupilStatus::AbstainLowContrast,
        NirPupilStatus::AbstainInvalidRoi,
    ] {
        check_clean(n.log_tag(), &mut adr0008_violations);
    }

    let all_modes = [
        Tier2ChallengeMode::SplitScreenClr,
        Tier2ChallengeMode::SpecDiffWhite,
        Tier2ChallengeMode::UnifiedClrAndSpecDiff,
        Tier2ChallengeMode::OpportunisticPlrStep,
    ];
    let all_pols = [SplitPolarity::PosXFirst, SplitPolarity::NegXFirst];
    let mut all_t2_abs = vec![
        Tier2AbstainReason::AmbientTooBright,
        Tier2AbstainReason::LowSnrOrDarkSkin,
        Tier2AbstainReason::DirectionalAmbientUnsupported,
        Tier2AbstainReason::BackgroundUnavailable,
        Tier2AbstainReason::AeGainPumpExceeded,
        Tier2AbstainReason::BackgroundSpillNonUniform,
        Tier2AbstainReason::FaceSpecularClipped,
        Tier2AbstainReason::LandmarkDriftOrBlur,
        Tier2AbstainReason::InsufficientSkinVertices,
        Tier2AbstainReason::Legacy468OrInvalidIris,
        Tier2AbstainReason::SpectacleGlareOnly,
        Tier2AbstainReason::CueUnavailable,
    ];
    for r in all_safety {
        all_t2_abs.push(Tier2AbstainReason::SafetyDisabledOrBlocked(r));
    }
    for a in all_abort {
        all_t2_abs.push(Tier2AbstainReason::TimelineAborted(a));
    }

    let sweep_n = all_t2_abs.len().max(all_plr_abs.len());
    for i in 0..(sweep_n * 3) {
        let mode = all_modes[i % all_modes.len()];
        let pol = all_pols[i % all_pols.len()];
        let abs = all_t2_abs[i % all_t2_abs.len()];
        let sp = all_spoof[i % all_spoof.len()];
        let plr = match i % 3 {
            0 => PlrOutcome::LiveReflexConsistent,
            1 => PlrOutcome::StaticNoReflex,
            _ => PlrOutcome::Abstain(all_plr_abs[i % all_plr_abs.len()]),
        };
        let (clr_v, sd_v, verdict) = match i % 3 {
            0 => (
                CueVerdict::LiveConsistent,
                CueVerdict::LiveConsistent,
                Tier2Verdict::LiveConsistent,
            ),
            1 => (
                CueVerdict::DetectedSpoof(sp),
                CueVerdict::Abstain(abs),
                Tier2Verdict::DetectedSpoof(sp),
            ),
            _ => (
                CueVerdict::Abstain(abs),
                CueVerdict::Abstain(abs),
                Tier2Verdict::Abstain(abs),
            ),
        };
        let tel = Tier2EvaluationTelemetry {
            mode,
            polarity: pol,
            decision: Tier2CombinedDecision {
                verdict,
                clr_verdict: clr_v,
                specdiff_verdict: sd_v,
                plr_outcome: plr,
                plr_corroborated: verdict == Tier2Verdict::LiveConsistent
                    && plr == PlrOutcome::LiveReflexConsistent,
            },
            safety_rejection: (i % 2 == 0).then_some(all_safety[i % all_safety.len()]),
            rolling_shutter_tears_rejected: i % 5,
            clr_partial_corr: if i % 3 == 2 {
                Some(f64::NAN)
            } else {
                Some(0.97)
            },
            clr_nose_dipole: if i % 3 == 2 {
                Some(f64::INFINITY)
            } else {
                Some(0.48)
            },
            clr_raw_cheek_rev: Some(0.20),
            clr_fh_ns_ratio: Some(0.29),
            clr_outer_excess: Some(0.27),
            clr_snr: Some(12.4),
            specdiff_r_flash: Some(0.23),
            specdiff_diffuse_corr: Some(0.96),
            specdiff_corneal_left: Some(all_corneal[i % all_corneal.len()]),
            specdiff_corneal_right: Some(all_corneal[(i + 1) % all_corneal.len()]),
            plr_clean_samples: 11,
            plr_peak_drop_min: Some(0.41),
            plr_bilateral_corr: Some(0.98),
            plr_baseline_pupil_px: Some(5.8),
        };
        let line = format_tier2_telemetry_log(&tel);
        lines_checked += 1;
        max_line_bytes = max_line_bytes.max(line.len());
        if !line.starts_with("tier2(shadow): ") || line.len() >= 384 {
            adr0008_violations += 1;
        }
        check_clean(&line, &mut adr0008_violations);
    }
    let adr0008_ok = adr0008_violations == 0 && max_line_bytes < 384;

    // 4. Release-mode CPU latency benchmark at full 640x480 RGB (14 frames) + 640x480 NIR
    //    (11 frames): BOTH per-frame incremental (< 3.0 ms) AND full-challenge (< 5.0 ms).
    let fx = build_unified_live_rgb_fixture(640, 480)?;
    let iris_pair = validate_iris_geometry(&fx.landmarks, fx.width, fx.height)
        .map_err(|e| format!("bench iris invalid: {e:?}"))?;
    let onset_ms = 1_100u64;
    let offsets_nir: [i64; 11] = [-133, 0, 133, 266, 399, 532, 665, 798, 931, 1064, 1197];
    let nir_bufs: Vec<(u64, Vec<u8>)> = offsets_nir
        .iter()
        .map(|&off| {
            let ts = if off < 0 {
                onset_ms.saturating_sub(off.unsigned_abs())
            } else {
                onset_ms.saturating_add(off as u64)
            };
            let u = if off <= 150 {
                0.0
            } else {
                ((off - 150) as f64 / 700.0).clamp(0.0, 1.0)
            };
            let d = 7.6 - 2.2 * u;
            let buf = render_nir_eye_frame(
                &iris_pair,
                &NirRenderParams {
                    width: fx.width,
                    height: fx.height,
                    d_pupil_left: d,
                    d_pupil_right: d,
                    glint_offset: Some((2, 0)),
                    gaze_dx: 0.0,
                    gain: 1.0,
                    pedestal: 0.0,
                    i_iris: 130.0,
                    i_pupil: 35.0,
                },
            );
            (ts, buf)
        })
        .collect();
    let nir_frames: Vec<Tier2NirFrame<'_>> = nir_bufs
        .iter()
        .map(|(ts, buf)| Tier2NirFrame {
            timestamp_ms: *ts,
            view: Grey8View {
                data: buf,
                width: fx.width,
                height: fx.height,
            },
            landmarks: &fx.landmarks,
        })
        .collect();

    let rgb_timeline = build_unified_rgb_timeline(&fx, 1_000, 100, true, None);
    let bench_seq = Tier2ChallengeSequence {
        mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
        polarity: SplitPolarity::PosXFirst,
        run_start_ms: 1_000,
        baseline_pre_ms: 100,
        ambient_lux_estimate: Some(50.0),
        rgb_frames: &rgb_timeline,
        plr_onset_ms: None,
        plr_nir_frames: &[],
    };
    let plr_bench_seq = Tier2ChallengeSequence {
        mode: Tier2ChallengeMode::OpportunisticPlrStep,
        polarity: SplitPolarity::PosXFirst,
        run_start_ms: 1_000,
        baseline_pre_ms: 100,
        ambient_lux_estimate: Some(50.0),
        rgb_frames: &[],
        plr_onset_ms: Some(onset_ms),
        plr_nir_frames: &nir_frames,
    };
    let eval_cfg = Tier2EvaluationConfig {
        policy: Tier2SafetyPolicy {
            enabled: true,
            ..Tier2SafetyPolicy::default()
        },
        ..Tier2EvaluationConfig::default()
    };

    // Pre-build 1-frame hold slices + PLR sample vector for per-frame incremental benchmark.
    let base_1f = [ClrFrameInput {
        view: RgbView {
            data: &fx.base_rgb,
            width: fx.width,
            height: fx.height,
        },
        landmarks: &fx.landmarks,
    }];
    let pos_1f = [ClrFrameInput {
        view: RgbView {
            data: &fx.pos_x_rgb,
            width: fx.width,
            height: fx.height,
        },
        landmarks: &fx.landmarks,
    }];
    let neg_1f = [ClrFrameInput {
        view: RgbView {
            data: &fx.neg_x_rgb,
            width: fx.width,
            height: fx.height,
        },
        landmarks: &fx.landmarks,
    }];
    let white_1f = [ClrFrameInput {
        view: RgbView {
            data: &fx.white_rgb,
            width: fx.width,
            height: fx.height,
        },
        landmarks: &fx.landmarks,
    }];
    let nir_1f = Grey8View {
        data: &nir_bufs[0].1,
        width: fx.width,
        height: fx.height,
    };
    let plr_analyzer = PlrTraceAnalyzer::new(PlrTraceConfig::default())
        .ok_or_else(|| "bench PlrTraceAnalyzer failed".to_string())?;
    let pre_plr_samples: Vec<PlrSample> = nir_frames
        .iter()
        .map(|nf| {
            let m = measure_nir_pupil_dark_flux(&nf.view, &iris_pair);
            PlrSample {
                timestamp_ms: nf.timestamp_ms,
                left_pupil_area_ratio: m.left.pupil_area_ratio,
                right_pupil_area_ratio: m.right.pupil_area_ratio,
                left_iris_radius_px: m.left.iris_radius_px,
                right_iris_radius_px: m.right.iris_radius_px,
                left_iris_reflectance: m.left.iris_reflectance_bar,
                right_iris_reflectance: m.right.iris_reflectance_bar,
                left_pupil_eff_px: m.left.effective_pupil_diam_px,
                right_pupil_eff_px: m.right.effective_pupil_diam_px,
                left_ear: m.left.ear,
                right_ear: m.right.ear,
                left_valid: m.left.status == NirPupilStatus::Valid,
                right_valid: m.right.status == NirPupilStatus::Valid,
            }
        })
        .collect();

    let (n_warmup, n_meas) = if cfg!(debug_assertions) {
        (5usize, 25usize)
    } else {
        (40usize, 1_000usize)
    };
    let mut iris_us = Vec::with_capacity(n_meas);
    let mut clr_us = Vec::with_capacity(n_meas);
    let mut sd_us = Vec::with_capacity(n_meas);
    let mut nir_us = Vec::with_capacity(n_meas);
    let mut core_log_us = Vec::with_capacity(n_meas);
    let mut per_frame_ms = Vec::with_capacity(n_meas);
    let mut full_challenge_ms = Vec::with_capacity(n_meas);
    let mut bench_verdict_live = true;

    for iter in 0..(n_warmup + n_meas) {
        let t_pf = Instant::now();
        let t0 = Instant::now();
        let ip = black_box(validate_iris_geometry(
            black_box(&fx.landmarks),
            fx.width,
            fx.height,
        ));
        let d_iris = t0.elapsed().as_secs_f64() * 1e6;

        let t1 = Instant::now();
        let clr_r = black_box(evaluate_split_screen_clr(
            black_box(&base_1f),
            black_box(&pos_1f),
            black_box(&neg_1f),
            &fx.bbox,
            &fx.pose,
            &clr_cfg,
        ));
        let d_clr = t1.elapsed().as_secs_f64() * 1e6;

        let t2 = Instant::now();
        let sd_r = black_box(evaluate_specdiff_flash(
            black_box(&base_1f),
            black_box(&white_1f),
            &fx.bbox,
            &fx.pose,
            &sd_cfg,
        ));
        let d_sd = t2.elapsed().as_secs_f64() * 1e6;

        let t3 = Instant::now();
        let nir_r = black_box(measure_nir_pupil_dark_flux(
            black_box(&nir_1f),
            ip.as_ref().unwrap_or(&iris_pair),
        ));
        let d_nir = t3.elapsed().as_secs_f64() * 1e6;

        let t4 = Instant::now();
        let plr_r =
            black_box(plr_analyzer.analyze(onset_ms, Some(50.0), black_box(&pre_plr_samples)));
        let dec = black_box(combine_tier2_evidence(
            if clr_r.status == ClrStatus::LiveConsistent {
                CueVerdict::LiveConsistent
            } else {
                CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable)
            },
            if sd_r.status == SpecDiffStatus::LiveConsistent {
                CueVerdict::LiveConsistent
            } else {
                CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable)
            },
            plr_r.outcome,
        ));
        let tel_pf = Tier2EvaluationTelemetry {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            decision: dec,
            safety_rejection: None,
            rolling_shutter_tears_rejected: 0,
            clr_partial_corr: Some(clr_r.partial_corr),
            clr_nose_dipole: Some(clr_r.nose_dipole),
            clr_raw_cheek_rev: Some(clr_r.raw_cheek_reversal),
            clr_fh_ns_ratio: Some(clr_r.fh_to_nose_step_ratio),
            clr_outer_excess: Some(clr_r.outer_excess_over_flat),
            clr_snr: Some(clr_r.snr_clr),
            specdiff_r_flash: Some(sd_r.r_flash),
            specdiff_diffuse_corr: Some(sd_r.diffuse_corr_nz),
            specdiff_corneal_left: Some(sd_r.corneal_left),
            specdiff_corneal_right: Some(sd_r.corneal_right),
            plr_clean_samples: plr_r.clean_sample_count,
            plr_peak_drop_min: Some(plr_r.peak_drop_left.min(plr_r.peak_drop_right)),
            plr_bilateral_corr: Some(plr_r.bilateral_corr),
            plr_baseline_pupil_px: Some(nir_r.left.effective_pupil_diam_px),
        };
        let _ = black_box(format_tier2_telemetry_log(&tel_pf));
        let d_core = t4.elapsed().as_secs_f64() * 1e6;
        let d_pf_ms = t_pf.elapsed().as_secs_f64() * 1e3;

        // Full multi-frame UnifiedClrAndSpecDiff + dedicated OpportunisticPlrStep 11-frame NIR PLR bench.
        let t_fc = Instant::now();
        let mut sched = Tier2StimulusScheduler::new(
            eval_cfg.policy,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::UnifiedClrAndSpecDiff),
        )
        .map_err(|e| format!("bench scheduler init: {e:?}"))?;
        let tel_fc = black_box(evaluate_tier2_sequence_with_scheduler(
            black_box(&bench_seq),
            &mut sched,
            &eval_cfg,
        ));
        let _ = black_box(format_tier2_telemetry_log(&tel_fc));
        let mut plr_sched = Tier2StimulusScheduler::new(
            eval_cfg.policy,
            Tier2ChallengeMode::OpportunisticPlrStep,
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep),
        )
        .map_err(|e| format!("bench plr scheduler init: {e:?}"))?;
        let tel_plr_fc = black_box(evaluate_tier2_sequence_with_scheduler(
            black_box(&plr_bench_seq),
            &mut plr_sched,
            &eval_cfg,
        ));
        let _ = black_box(format_tier2_telemetry_log(&tel_plr_fc));
        let d_fc_ms = t_fc.elapsed().as_secs_f64() * 1e3;

        if tel_fc.decision.verdict != Tier2Verdict::LiveConsistent
            || tel_fc.decision.plr_corroborated
            || tel_plr_fc.decision.plr_outcome != PlrOutcome::LiveReflexConsistent
        {
            bench_verdict_live = false;
        }
        if iter >= n_warmup {
            iris_us.push(d_iris);
            clr_us.push(d_clr);
            sd_us.push(d_sd);
            nir_us.push(d_nir);
            core_log_us.push(d_core);
            per_frame_ms.push(d_pf_ms);
            full_challenge_ms.push(d_fc_ms);
        }
    }

    let pf_p50 = median_f64(&per_frame_ms).unwrap_or(f64::NAN);
    let pf_p95 = quantile_f64(&per_frame_ms, 0.95).unwrap_or(f64::NAN);
    let fc_p50 = median_f64(&full_challenge_ms).unwrap_or(f64::NAN);
    let fc_p95 = quantile_f64(&full_challenge_ms, 0.95).unwrap_or(f64::NAN);
    let pf_budget_ms = 3.0_f64;
    let fc_budget_ms = 5.0_f64;

    let strict_release_latency_ok = pf_p50.is_finite()
        && pf_p95.is_finite()
        && fc_p50.is_finite()
        && fc_p95.is_finite()
        && pf_p50 < pf_budget_ms
        && pf_p95 < pf_budget_ms
        && fc_p50 < fc_budget_ms
        && fc_p95 < fc_budget_ms;
    let latency_ok = bench_verdict_live
        && if cfg!(debug_assertions) {
            pf_p50.is_finite() && pf_p95.is_finite() && fc_p50.is_finite() && fc_p95.is_finite()
        } else {
            strict_release_latency_ok
        };

    // 5. Fail-closed repo & PAM-isolation source-shape audit.
    let auth_lib_path = cli.repo_root.join("crates/irlume-auth/src/lib.rs");
    let core_toml_path = cli.repo_root.join("crates/irlume-core/Cargo.toml");
    let shadow_path = cli.repo_root.join("crates/irlume-auth/src/tier2_shadow.rs");

    let ofiq_count = fs::read_to_string(&auth_lib_path).ok().map(|src| {
        let prod = src.split("\nmod tests {").next().unwrap_or(&src);
        prod.matches("self.rgb_ofiq_eligible(&assessment)").count()
    });
    let auth_tier2_mentions = fs::read_to_string(&auth_lib_path).ok().map(|src| {
        let prod = src.split("\nmod tests {").next().unwrap_or(&src);
        prod.matches("tier2_shadow").count()
    });
    let core_has_subtle = fs::read_to_string(&core_toml_path)
        .ok()
        .map(|s| s.contains("subtle"));
    let telemetry_non_serde = fs::read_to_string(&shadow_path).ok().map(|src| {
        let cleaned = strip_prod_comments_and_strings(&src);
        cleaned.contains("pub struct Tier2EvaluationTelemetry")
            && !cleaned.contains("Serialize")
            && !cleaned.contains("Deserialize")
    });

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

    let mut phase5_unsafe_count: Option<usize> = Some(0);
    let mut phase5_prod_forbidden_count: Option<usize> = Some(0);
    for rel in [
        "crates/irlume-core/src/tier2_challenge.rs",
        "crates/irlume-vision/src/tier2_photometry.rs",
        "crates/irlume-auth/src/tier2_shadow.rs",
    ] {
        match fs::read_to_string(cli.repo_root.join(rel)) {
            Ok(src) => {
                if let Some(ref mut u) = phase5_unsafe_count {
                    *u += count_unsafe_code_keywords(&src);
                }
                if let Some(ref mut f) = phase5_prod_forbidden_count {
                    *f += count_prod_forbidden_patterns(&src);
                }
            }
            Err(_) => {
                phase5_unsafe_count = None;
                phase5_prod_forbidden_count = None;
                break;
            }
        }
    }

    let repo_invariants_ok = ofiq_count == Some(3)
        && auth_tier2_mentions == Some(1)
        && vit_clear_count == Some(1)
        && core_has_subtle == Some(false)
        && telemetry_non_serde == Some(true)
        && phase5_unsafe_count == Some(0)
        && phase5_prod_forbidden_count == Some(0);

    // 6. Deterministic Phase 5B remediation regression checks (ADR-0053).
    // (a) 3 px inter-frame corneal saccade alignment preserves CompactCornealSpot.
    let shift_x = 3isize;
    let mut white_shifted = vec![0u8; fx.white_rgb.len()];
    let fw = fx.width as usize;
    let fh = fx.height as usize;
    for y in 0..fh {
        for x in 0..fw {
            let sx = (x as isize - shift_x).clamp(0, fw as isize - 1) as usize;
            let d = (y * fw + x) * 3;
            let s = (y * fw + sx) * 3;
            white_shifted[d..d + 3].copy_from_slice(&fx.white_rgb[s..s + 3]);
        }
    }
    let mut lm_shifted = fx.landmarks.clone();
    for p in &mut lm_shifted {
        p.0 += shift_x as f32;
    }
    let white_saccade = [
        ClrFrameInput {
            view: RgbView {
                data: &fx.white_rgb,
                width: fx.width,
                height: fx.height,
            },
            landmarks: &fx.landmarks,
        },
        ClrFrameInput {
            view: RgbView {
                data: &white_shifted,
                width: fx.width,
                height: fx.height,
            },
            landmarks: &lm_shifted,
        },
    ];
    let sd_saccade = evaluate_specdiff_flash(
        &base_1f,
        &white_saccade,
        &fx.bbox,
        &fx.pose,
        &SpecDiffConfig::default(),
    );
    let corneal_saccade_ok = sd_saccade.corneal_left == CornealSpecularStatus::CompactCornealSpot
        && sd_saccade.corneal_right == CornealSpecularStatus::CompactCornealSpot;

    // (b) Parameterized 60x34 cm desktop monitor + (tx, ty) = (8.0, -4.0) cm translation.
    let desktop_geom = DisplayGeometryCm {
        width_cm: 60.0,
        height_cm: 34.0,
        camera_offset_x_cm: 0.0,
        camera_offset_y_cm: 0.0,
    };
    let desktop_pose = Pose3D {
        translation_cm: [8.0, -4.0, fx.pose.translation_cm[2]],
        ..fx.pose
    };
    let desktop_cfg = SplitScreenClrConfig {
        display_geometry: desktop_geom,
        ..SplitScreenClrConfig::default()
    };
    let desktop_rep = evaluate_split_screen_clr(
        &base_1f,
        &pos_1f,
        &neg_1f,
        &fx.bbox,
        &desktop_pose,
        &desktop_cfg,
    );
    let bad_geom_rep = evaluate_split_screen_clr(
        &base_1f,
        &pos_1f,
        &neg_1f,
        &fx.bbox,
        &desktop_pose,
        &SplitScreenClrConfig {
            display_geometry: DisplayGeometryCm {
                camera_offset_x_cm: 120.0,
                ..desktop_geom
            },
            ..SplitScreenClrConfig::default()
        },
    );
    let display_geom_ok = desktop_geom.is_valid()
        && desktop_rep.valid_vertices >= desktop_cfg.min_valid_vertices
        && bad_geom_rep.status == ClrStatus::Abstain(PhotometryCueAbstain::InvalidInputs);

    // (c) Relative delta_tb dark-chin robustness, cumulative hold_anchor_luma AE drift
    //     rejection, and presentation-feedback monotonicity guard.
    let pol_on = Tier2SafetyPolicy {
        enabled: true,
        ..Tier2SafetyPolicy::default()
    };
    let mut sd_long_timing =
        StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
    sd_long_timing.hold_steady_ms = 240;
    let mut r_sched =
        Tier2StimulusScheduler::new(pol_on, Tier2ChallengeMode::SpecDiffWhite, sd_long_timing)
            .map_err(|e| format!("phase5b sched init: {e:?}"))?;
    let mut dark_chin_ok = r_sched
        .begin_run(1_000, SplitPolarity::PosXFirst, 66)
        .is_ok()
        && r_sched.observe_frame(1_010, 0.20, 0.20, 0.20)
            == FramePhaseDisposition::AcceptBaselinePre
        && r_sched.observe_frame(1_225, 0.50, 0.50, 0.01)
            == FramePhaseDisposition::AcceptSteadyWhite
        && r_sched.observe_frame(1_255, 0.50, 0.52, 0.01)
            == FramePhaseDisposition::AcceptSteadyWhite;
    let mut ae_sched =
        Tier2StimulusScheduler::new(pol_on, Tier2ChallengeMode::SpecDiffWhite, sd_long_timing)
            .map_err(|e| format!("phase5b ae sched init: {e:?}"))?;
    let mut ae_ramp_ok = ae_sched
        .begin_run(1_000, SplitPolarity::PosXFirst, 66)
        .is_ok()
        && ae_sched.observe_frame(1_010, 0.20, 0.20, 0.20)
            == FramePhaseDisposition::AcceptBaselinePre
        && ae_sched.observe_frame(1_225, 0.50, 0.50, 0.50)
            == FramePhaseDisposition::AcceptSteadyWhite;
    let mut face_l = 0.50_f64;
    for step in 1..=4u64 {
        face_l *= 1.03;
        ae_ramp_ok = ae_ramp_ok
            && ae_sched.observe_frame(1_225 + step * 30, face_l, face_l, face_l)
                == FramePhaseDisposition::AcceptSteadyWhite;
    }
    face_l *= 1.03;
    let ae_ramp_rejected = ae_sched.observe_frame(1_225 + 5 * 30, face_l, face_l, face_l)
        == FramePhaseDisposition::RejectRollingShutterTear;
    dark_chin_ok = dark_chin_ok && ae_ramp_ok && ae_ramp_rejected;

    let mut p_sched =
        Tier2StimulusScheduler::new(pol_on, Tier2ChallengeMode::SpecDiffWhite, sd_long_timing)
            .map_err(|e| format!("phase5b pres sched init: {e:?}"))?;
    let pres_offset_ok = p_sched
        .begin_run(2_000, SplitPolarity::PosXFirst, 66)
        .is_ok()
        && p_sched.observe_frame_with_presentation_offset(2_040, 10, 0.20, 0.20, 0.20)
            == FramePhaseDisposition::AcceptBaselinePre
        && p_sched.observe_frame_with_presentation_offset(2_060, 40, 0.20, 0.20, 0.20)
            == FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp);
    let mut d_sched =
        Tier2StimulusScheduler::new(pol_on, Tier2ChallengeMode::SpecDiffWhite, sd_long_timing)
            .map_err(|e| format!("phase5b delay sched init: {e:?}"))?;
    let pres_delay_ok = d_sched
        .begin_run(3_000, SplitPolarity::PosXFirst, 66)
        .is_ok()
        && d_sched.observe_frame_with_presentation_offset(
            3_040,
            TIER2_MAX_PRESENTATION_DELAY_MS + 1,
            0.20,
            0.20,
            0.20,
        ) == FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout);

    // (d) 1-frame PLR baseline rejection, 2-pass endpoint impulse filtering,
    //     non-PLR gating on short UnifiedClrAndSpecDiff, and combiner SpecDiff abstain propagation.
    let plr_an = PlrTraceAnalyzer::new(PlrTraceConfig::default())
        .ok_or_else(|| "default PLR analyzer".to_string())?;
    let mk_s = |ts: u64, c: f64| PlrSample {
        timestamp_ms: ts,
        left_pupil_area_ratio: 0.20 * (1.0 - c),
        right_pupil_area_ratio: 0.20 * (1.0 - c),
        left_iris_radius_px: 12.0,
        right_iris_radius_px: 12.0,
        left_iris_reflectance: 100.0,
        right_iris_reflectance: 100.0,
        left_pupil_eff_px: 6.0,
        right_pupil_eff_px: 6.0,
        left_ear: 0.30,
        right_ear: 0.30,
        left_valid: true,
        right_valid: true,
    };
    let one_base_rep = plr_an.analyze(
        1_000,
        None,
        &[
            mk_s(1_000, 0.0),
            mk_s(1_250, 0.12),
            mk_s(1_500, 0.20),
            mk_s(1_800, 0.28),
            mk_s(2_000, 0.22),
            mk_s(2_150, 0.18),
        ],
    );
    let last_ep_rep = plr_an.analyze(
        1_000,
        Some(40.0),
        &[
            mk_s(900, 0.0),
            mk_s(1_000, 0.0),
            mk_s(1_250, 0.10),
            mk_s(1_500, 0.20),
            mk_s(1_800, 0.26),
            mk_s(2_000, 0.20),
            mk_s(2_100, 0.16),
            mk_s(2_200, 0.90),
        ],
    );
    let k1_spike_rep = plr_an.analyze(
        1_000,
        Some(40.0),
        &[
            mk_s(900, 0.0),
            mk_s(1_000, 0.0),
            mk_s(1_250, 0.10),
            mk_s(1_380, 0.90),
            mk_s(1_500, 0.20),
            mk_s(1_800, 0.26),
            mk_s(2_000, 0.20),
            mk_s(2_150, 0.16),
        ],
    );
    let short_uni_plr_seq = Tier2ChallengeSequence {
        plr_onset_ms: Some(onset_ms),
        plr_nir_frames: &nir_frames,
        ..bench_seq
    };
    let short_uni_rep = evaluate_tier2_sequence(&short_uni_plr_seq, &eval_cfg);
    let combine_prop_ok = combine_tier2_evidence(
        CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable),
        CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported),
        PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
    )
    .verdict
        == Tier2Verdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported);
    let plr_remed_ok = one_base_rep.outcome
        == PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        && !one_base_rep.ambient_lux_known
        && last_ep_rep.outcome == PlrOutcome::LiveReflexConsistent
        && last_ep_rep.ambient_lux_known
        && k1_spike_rep.outcome == PlrOutcome::LiveReflexConsistent
        && k1_spike_rep.onset_latency_ms == Some(250)
        && !short_uni_rep.decision.plr_corroborated
        && combine_prop_ok;
    let phase5b_ok = corneal_saccade_ok
        && display_geom_ok
        && dark_chin_ok
        && pres_offset_ok
        && pres_delay_ok
        && plr_remed_ok;

    let passed = truth_table_ok
        && fuzz_failures == 0
        && adr0008_ok
        && latency_ok
        && repo_invariants_ok
        && phase5b_ok;

    Ok(json!({
        "gate": "5.5_combiner_hygiene_latency",
        "passed": passed,
        "phase5b_remediations": {
            "corneal_saccade_alignment_ok": corneal_saccade_ok,
            "display_geometry_desktop_ok": display_geom_ok,
            "dark_chin_and_anchor_ae_ok": dark_chin_ok,
            "presentation_offset_monotonic_ok": pres_offset_ok,
            "presentation_offset_cap_ok": pres_delay_ok,
            "plr_baseline_two_pass_and_combine_ok": plr_remed_ok,
            "pass": phase5b_ok,
        },
        "combiner_truth_table": {
            "exact_matches": tt_matches,
            "total_states": tt_total,
            "pass": truth_table_ok,
        },
        "pathology_fuzz_matrix": {
            "total_checks": fuzz_checks.len(),
            "failures": fuzz_failures,
            "pass": fuzz_failures == 0,
        },
        "adr_0008_log_hygiene": {
            "lines_checked": lines_checked,
            "max_line_bytes": max_line_bytes,
            "byte_limit": 384,
            "violations": adr0008_violations,
            "passed": adr0008_ok,
        },
        "cpu_latency_ms": {
            "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "frame_width": fx.width,
            "frame_height": fx.height,
            "rgb_frames": rgb_timeline.len(),
            "nir_frames": nir_frames.len(),
            "warmup_iters": n_warmup,
            "measured_iters": n_meas,
            "bench_verdict_live_corroborated": bench_verdict_live,
            "iris_validate_median_us": json_opt(median_f64(&iris_us)),
            "clr_median_us": json_opt(median_f64(&clr_us)),
            "specdiff_median_us": json_opt(median_f64(&sd_us)),
            "nir_flux_median_us": json_opt(median_f64(&nir_us)),
            "core_plr_combine_log_median_us": json_opt(median_f64(&core_log_us)),
            "per_frame_median_ms": pf_p50,
            "per_frame_p95_ms": pf_p95,
            "per_frame_budget_ms": pf_budget_ms,
            "full_challenge_median_ms": fc_p50,
            "full_challenge_p95_ms": fc_p95,
            "full_challenge_budget_ms": fc_budget_ms,
            "strict_release_budgets_pass": strict_release_latency_ok,
            "pass": latency_ok,
        },
        "repo_invariants": {
            "rgb_ofiq_eligible_prod_calls": ofiq_count,
            "auth_lib_tier2_shadow_prod_mentions": auth_tier2_mentions,
            "vit_scores_clear_prod_calls": vit_clear_count,
            "irlume_core_cargo_has_subtle": core_has_subtle,
            "tier2_telemetry_non_serde": telemetry_non_serde,
            "phase5_modules_unsafe_count": phase5_unsafe_count,
            "phase5_modules_prod_forbidden_count": phase5_prod_forbidden_count,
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
    Gate51,
    Gate52,
    Gate53,
    Gate54,
    Gate55,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cli {
    gate: GateSelection,
    synthetic: bool,
    quick: bool,
    full: bool,
    datasets: PathBuf,
    recog_datasets: PathBuf,
    models: PathBuf,
    repo_root: PathBuf,
    max_per_group: usize,
    max_samples: usize,
    json_out: Option<PathBuf>,
    seed: u64,
}

fn print_usage() {
    println!(
        "Usage: phase5_ablation [--gate 5.1|5.2|5.3|5.4|5.5|all] [--synthetic|--quick|--full]\n\
         \t[--datasets DIR] [--recog-datasets DIR] [--models DIR] [--repo-root DIR]\n\
         \t[--max-per-group N] [--max-samples N] [--json PATH] [--seed U64]"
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
    let mut quick = false;
    let mut full = false;
    let mut datasets = std::env::var_os("IRLUME_DATASETS_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("datasets"), PathBuf::from);
    let mut recog_datasets = PathBuf::from("datasets-recog");
    let mut models = PathBuf::from("/usr/share/irlume/models");
    let mut repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let mut max_per_group_opt: Option<usize> = None;
    let mut max_samples_opt: Option<usize> = None;
    let mut json_out = None;
    let mut seed = DEFAULT_SEED;

    while let Some(arg) = args.next() {
        match arg.as_ref() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--synthetic" => synthetic = true,
            "--quick" => quick = true,
            "--full" => full = true,
            "--gate" => {
                let v = args.next().ok_or("--gate requires a value")?;
                gate = match v.as_ref() {
                    "all" => GateSelection::All,
                    "5.1" => GateSelection::Gate51,
                    "5.2" => GateSelection::Gate52,
                    "5.3" => GateSelection::Gate53,
                    "5.4" => GateSelection::Gate54,
                    "5.5" => GateSelection::Gate55,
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
                let n = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-per-group '{}': {e}", raw.as_ref()))?;
                if n == 0 {
                    return Err("--max-per-group must be >= 1".to_string());
                }
                max_per_group_opt = Some(n);
            }
            "--max-samples" => {
                let raw = args.next().ok_or("--max-samples requires an integer")?;
                let n = raw
                    .as_ref()
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-samples '{}': {e}", raw.as_ref()))?;
                if n == 0 {
                    return Err("--max-samples must be >= 1".to_string());
                }
                max_samples_opt = Some(n);
            }
            "--json" => {
                let v = args.next().ok_or("--json requires a path")?;
                json_out = Some(PathBuf::from(v.as_ref()));
            }
            "--seed" => {
                let raw = args.next().ok_or("--seed requires an integer")?;
                let s = raw.as_ref();
                seed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16)
                        .map_err(|e| format!("invalid hex --seed '{s}': {e}"))?
                } else {
                    s.parse::<u64>()
                        .map_err(|e| format!("invalid --seed '{s}': {e}"))?
                };
            }
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    if quick && full {
        return Err("cannot combine --quick and --full".to_string());
    }
    let (max_per_group, max_samples) = if full {
        (usize::MAX, usize::MAX)
    } else if quick {
        (
            max_per_group_opt.unwrap_or(QUICK_MAX_PER_GROUP),
            max_samples_opt.unwrap_or(QUICK_MAX_SAMPLES),
        )
    } else {
        (
            max_per_group_opt.unwrap_or(DEFAULT_MAX_PER_GROUP),
            max_samples_opt.unwrap_or(DEFAULT_MAX_SAMPLES),
        )
    };

    Ok(Some(Cli {
        gate,
        synthetic,
        quick,
        full,
        datasets,
        recog_datasets,
        models,
        repo_root,
        max_per_group,
        max_samples,
        json_out,
        seed,
    }))
}

fn exit_code_for_report(report: &Value) -> ExitCode {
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

fn run_pipeline(cli: &Cli) -> Result<Value, String> {
    let need_models = !cli.synthetic
        && matches!(
            cli.gate,
            GateSelection::All
                | GateSelection::Gate52
                | GateSelection::Gate53
                | GateSelection::Gate54
        );
    let mut models = if need_models {
        let model_dir = if cli.models.is_dir() {
            cli.models.clone()
        } else {
            let fallback = cli.repo_root.join("models");
            if fallback.is_dir() {
                fallback
            } else {
                cli.models.clone()
            }
        };
        Some(VisionModels::load(&model_dir)?)
    } else {
        None
    };

    let mut cache = RealDatasetCache::empty();
    let mut gates = Map::new();
    let mut all_pass = true;

    if matches!(cli.gate, GateSelection::All | GateSelection::Gate51) {
        if !cli.synthetic {
            eprintln!("[phase5_ablation] starting Gate 5.1 (safety_fsm)...");
        }
        let g = run_gate_5_1_safety_fsm(cli)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!(
            "Gate 5.1 (safety_fsm):              {}",
            if p { "PASS" } else { "FAIL" }
        );
        gates.insert("gate_5_1_safety_fsm".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Gate52) {
        if !cli.synthetic {
            eprintln!("[phase5_ablation] starting Gate 5.2 (clr)...");
        }
        let g = run_gate_5_2_clr(cli, models.as_mut(), &mut cache)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!(
            "Gate 5.2 (clr):                     {}",
            if p { "PASS" } else { "FAIL" }
        );
        gates.insert("gate_5_2_clr".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Gate53) {
        if !cli.synthetic {
            eprintln!("[phase5_ablation] starting Gate 5.3 (specdiff)...");
        }
        let g = run_gate_5_3_specdiff(cli, models.as_mut(), &mut cache)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!(
            "Gate 5.3 (specdiff):                {}",
            if p { "PASS" } else { "FAIL" }
        );
        gates.insert("gate_5_3_specdiff".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Gate54) {
        if !cli.synthetic {
            eprintln!("[phase5_ablation] starting Gate 5.4 (iris_and_plr)...");
        }
        let g = run_gate_5_4_iris_and_plr(cli, models.as_mut())?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!(
            "Gate 5.4 (iris_and_plr):            {}",
            if p { "PASS" } else { "FAIL" }
        );
        gates.insert("gate_5_4_iris_and_plr".to_string(), g);
    }

    if matches!(cli.gate, GateSelection::All | GateSelection::Gate55) {
        if !cli.synthetic {
            eprintln!("[phase5_ablation] starting Gate 5.5 (combiner_hygiene_latency)...");
        }
        let g = run_gate_5_5_combiner_hygiene_latency(cli)?;
        let p = g.get("passed").and_then(Value::as_bool).unwrap_or(false);
        all_pass &= p;
        println!(
            "Gate 5.5 (combiner_hygiene_latency): {}",
            if p { "PASS" } else { "FAIL" }
        );
        gates.insert("gate_5_5_combiner_hygiene_latency".to_string(), g);
    }

    Ok(json!({
        "seed": format!("0x{:016x}", cli.seed),
        "synthetic": cli.synthetic,
        "quick": cli.quick,
        "full": cli.full,
        "datasets_root": cli.datasets.to_string_lossy(),
        "recog_datasets_root": cli.recog_datasets.to_string_lossy(),
        "models_root": cli.models.to_string_lossy(),
        "sampling_caps": {
            "max_per_group": if cli.full { json!("full") } else { json!(cli.max_per_group) },
            "max_samples": if cli.full { json!("full") } else { json!(cli.max_samples) },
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

    exit_code_for_report(&report)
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

    fn build_test_bmp(width: usize, height: usize, bpp: u16, top_down: bool) -> Vec<u8> {
        let pal_size = if bpp == 8 { 256 * 4 } else { 0 };
        let data_off = 54 + pal_size;
        let row_bytes = if bpp == 8 { width } else { width * 3 };
        let row_stride = (row_bytes + 3) & !3;
        let payload_len = row_stride * height;
        let file_size = data_off + payload_len;
        let mut buf = vec![0u8; file_size];
        buf[0] = b'B';
        buf[1] = b'M';
        buf[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
        buf[10..14].copy_from_slice(&(data_off as u32).to_le_bytes());
        buf[14..18].copy_from_slice(&40u32.to_le_bytes());
        buf[18..22].copy_from_slice(&(width as i32).to_le_bytes());
        let h_i32 = if top_down {
            -(height as i32)
        } else {
            height as i32
        };
        buf[22..26].copy_from_slice(&h_i32.to_le_bytes());
        buf[26..28].copy_from_slice(&1u16.to_le_bytes());
        buf[28..30].copy_from_slice(&bpp.to_le_bytes());
        if bpp == 8 {
            buf[46..50].copy_from_slice(&256u32.to_le_bytes());
            for i in 0..256usize {
                let po = 54 + i * 4;
                buf[po] = i as u8;
                buf[po + 1] = i as u8;
                buf[po + 2] = i as u8;
            }
        }
        for dst_y in 0..height {
            let file_row = if top_down { dst_y } else { height - 1 - dst_y };
            let base = data_off + file_row * row_stride;
            for x in 0..width {
                let val = ((dst_y * 37 + x * 13) % 256) as u8;
                if bpp == 8 {
                    buf[base + x] = val;
                } else {
                    buf[base + x * 3] = val.wrapping_add(2); // B
                    buf[base + x * 3 + 1] = val.wrapping_add(1); // G
                    buf[base + x * 3 + 2] = val; // R
                }
            }
        }
        buf
    }

    #[test]
    fn cli_arg_parser_supports_gate_selector_synthetic_quick_full_and_json() {
        let def = parse_args_from(Vec::<&str>::new())
            .expect("default")
            .expect("not help");
        assert_eq!(def.gate, GateSelection::All);
        assert!(!def.synthetic);
        assert!(!def.quick);
        assert!(!def.full);
        assert_eq!(def.max_per_group, DEFAULT_MAX_PER_GROUP);
        assert_eq!(def.max_samples, DEFAULT_MAX_SAMPLES);
        let expected_datasets = std::env::var_os("IRLUME_DATASETS_DIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("datasets"), PathBuf::from);
        assert_eq!(def.datasets, expected_datasets);
        assert_eq!(def.recog_datasets, PathBuf::from("datasets-recog"));
        assert_eq!(def.models, PathBuf::from("/usr/share/irlume/models"));

        for (raw, exp) in [
            ("5.1", GateSelection::Gate51),
            ("5.2", GateSelection::Gate52),
            ("5.3", GateSelection::Gate53),
            ("5.4", GateSelection::Gate54),
            ("5.5", GateSelection::Gate55),
            ("all", GateSelection::All),
        ] {
            let parsed = parse_args_from(["--gate", raw])
                .expect("valid gate")
                .expect("not help");
            assert_eq!(parsed.gate, exp);
        }

        let q = parse_args_from([
            "--gate",
            "5.3",
            "--quick",
            "--models",
            "models",
            "--json",
            "/tmp/p5.json",
        ])
        .expect("quick")
        .expect("not help");
        assert!(q.quick);
        assert_eq!(q.max_per_group, QUICK_MAX_PER_GROUP);
        assert_eq!(q.max_samples, QUICK_MAX_SAMPLES);
        assert_eq!(q.models, PathBuf::from("models"));
        assert_eq!(q.json_out, Some(PathBuf::from("/tmp/p5.json")));

        let f = parse_args_from(["--gate", "5.4", "--full", "--seed", "77"])
            .expect("full")
            .expect("not help");
        assert!(f.full);
        assert_eq!(f.max_per_group, usize::MAX);
        assert_eq!(f.max_samples, usize::MAX);
        assert_eq!(f.seed, 77);

        let hex_lo = parse_args_from(["--seed", "0x5a00202612280001"])
            .expect("hex seed")
            .expect("not help");
        assert_eq!(hex_lo.seed, 0x5a00_2026_1228_0001);
        let hex_hi = parse_args_from(["--seed", "0XdeadBEEF"])
            .expect("hex upper seed")
            .expect("not help");
        assert_eq!(hex_hi.seed, 0xdead_beef);

        assert!(parse_args_from(["--help"]).expect("help").is_none());
        assert!(parse_args_from(["--quick", "--full"]).is_err());
        assert!(parse_args_from(["--gate", "5.9"]).is_err());
        assert!(parse_args_from(["--max-per-group", "0"]).is_err());
        assert!(parse_args_from(["--max-samples", "0"]).is_err());
        assert!(parse_args_from(["--seed", "0xZZZ"]).is_err());
        assert!(parse_args_from(["--unknown-flag"]).is_err());
    }

    #[test]
    fn decode_bmp_handles_8bit_24bit_top_down_bottom_up_and_rejects_malformed() {
        for &(bpp, top_down) in &[(8u16, false), (8, true), (24, false), (24, true)] {
            let bytes = build_test_bmp(5, 3, bpp, top_down);
            let img = decode_bmp(&bytes).expect("valid BMP");
            assert_eq!(img.width, 5);
            assert_eq!(img.height, 3);
            for y in 0..3usize {
                for x in 0..5usize {
                    let val = ((y * 37 + x * 13) % 256) as u8;
                    let off = (y * 5 + x) * 3;
                    if bpp == 8 {
                        assert_eq!(&img.rgb[off..off + 3], &[val, val, val]);
                    } else {
                        assert_eq!(
                            &img.rgb[off..off + 3],
                            &[val, val.wrapping_add(1), val.wrapping_add(2)]
                        );
                    }
                }
            }
        }

        assert!(decode_bmp(&[]).is_err());
        assert!(decode_bmp(&[0u8; 64]).is_err());
        let mut trunc = build_test_bmp(5, 3, 8, false);
        trunc.truncate(trunc.len() - 4);
        assert!(decode_bmp(&trunc).is_err());

        let mut bad_bpp = build_test_bmp(4, 2, 24, false);
        bad_bpp[28..30].copy_from_slice(&16u16.to_le_bytes());
        assert!(decode_bmp(&bad_bpp).is_err());

        // Crafted 54-byte header claiming 100,000 x 100,000 must fail before any RGB allocation.
        let mut huge_hdr = vec![0u8; 54];
        huge_hdr[0] = b'B';
        huge_hdr[1] = b'M';
        huge_hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
        huge_hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
        huge_hdr[18..22].copy_from_slice(&100_000i32.to_le_bytes());
        huge_hdr[22..26].copy_from_slice(&100_000i32.to_le_bytes());
        huge_hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
        huge_hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
        assert!(decode_bmp(&huge_hdr).is_err());

        // 24-bit BMP with data_off = 0 (preceding DIB header) must fail even with ample bytes.
        let mut bad_off = build_test_bmp(4, 2, 24, false);
        bad_off[10..14].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode_bmp(&bad_off).is_err());
    }

    #[test]
    fn wflw_207_token_parser_extracts_pupils_bbox_attributes_and_rejects_malformed() {
        let mut tokens: Vec<String> = (0..192).map(|i| format!("{i}.0")).collect();
        tokens.extend(["238.453801", "311.748538", "299.024561", "308.745029"].map(String::from));
        tokens.extend(["198", "242", "331", "385"].map(String::from));
        tokens.extend(["0", "0", "1", "0", "1", "0"].map(String::from));
        tokens.push("37--Soccer/37_Soccer_soccer_ball_37_45.jpg".to_string());
        let line = tokens.join(" ");
        let rec = parse_wflw_line(&line).expect("valid 207-token line");
        assert!((rec.left_outer_corner[0] - 120.0).abs() < 1e-6);
        assert!((rec.left_outer_corner[1] - 121.0).abs() < 1e-6);
        assert!((rec.right_outer_corner[0] - 144.0).abs() < 1e-6);
        assert!((rec.right_outer_corner[1] - 145.0).abs() < 1e-6);
        assert!((rec.left_pupil[0] - 238.453_801).abs() < 1e-6);
        assert!((rec.left_pupil[1] - 311.748_538).abs() < 1e-6);
        assert!((rec.right_pupil[0] - 299.024_561).abs() < 1e-6);
        assert!((rec.right_pupil[1] - 308.745_029).abs() < 1e-6);
        assert_eq!(rec.gt_bbox, [198.0, 242.0, 331.0, 385.0]);
        assert!(rec.illumination && rec.occlusion && !rec.blur && !rec.is_normal());
        assert_eq!(rec.rel_path, "37--Soccer/37_Soccer_soccer_ball_37_45.jpg");

        assert!(parse_wflw_line("too few tokens").is_err());
        let mut bad_nan = tokens.clone();
        bad_nan[192] = "NaN".to_string();
        assert!(parse_wflw_line(&bad_nan.join(" ")).is_err());
        let mut bad_f32_overflow = tokens.clone();
        bad_f32_overflow[198] = "1e300".to_string();
        assert!(parse_wflw_line(&bad_f32_overflow.join(" ")).is_err());
        let mut bad_flag = tokens;
        bad_flag[202] = "2".to_string();
        assert!(parse_wflw_line(&bad_flag.join(" ")).is_err());
    }

    #[test]
    fn synthetic_gates_5_1_through_5_5_all_pass() {
        let cli = parse_args_from(["--synthetic"])
            .expect("synthetic args")
            .expect("not help");
        let report = run_pipeline(&cli).expect("synthetic pipeline must succeed");
        assert_all_numbers_finite(&report, "report");
        assert_eq!(
            report["all_pass"].as_bool(),
            Some(true),
            "synthetic all_pass must be true: {report}"
        );
        assert_eq!(exit_code_for_report(&report), ExitCode::SUCCESS);

        for key in [
            "gate_5_1_safety_fsm",
            "gate_5_2_clr",
            "gate_5_3_specdiff",
            "gate_5_4_iris_and_plr",
            "gate_5_5_combiner_hygiene_latency",
        ] {
            assert_eq!(
                report["gates"][key]["passed"].as_bool(),
                Some(true),
                "{key} must pass in synthetic mode: {}",
                report["gates"][key]
            );
        }

        let log_audit =
            &report["gates"]["gate_5_5_combiner_hygiene_latency"]["adr_0008_log_hygiene"];
        assert_eq!(log_audit["passed"].as_bool(), Some(true));
        assert_eq!(log_audit["violations"].as_u64(), Some(0));
        assert!(log_audit["max_line_bytes"].as_u64().unwrap_or(999) < 384);

        let lat = &report["gates"]["gate_5_5_combiner_hygiene_latency"]["cpu_latency_ms"];
        assert_eq!(lat["frame_width"].as_u64(), Some(640));
        assert_eq!(lat["frame_height"].as_u64(), Some(480));
        let pf_p50 = lat["per_frame_median_ms"].as_f64().unwrap_or(f64::NAN);
        let pf_p95 = lat["per_frame_p95_ms"].as_f64().unwrap_or(f64::NAN);
        let fc_p50 = lat["full_challenge_median_ms"].as_f64().unwrap_or(f64::NAN);
        let fc_p95 = lat["full_challenge_p95_ms"].as_f64().unwrap_or(f64::NAN);
        assert!(pf_p50.is_finite() && pf_p95.is_finite());
        assert!(fc_p50.is_finite() && fc_p95.is_finite());
        if !cfg!(debug_assertions) {
            assert!(pf_p50 < 3.0 && pf_p95 < 3.0, "per-frame latency: {lat}");
            assert!(
                fc_p50 < 5.0 && fc_p95 < 5.0,
                "full-challenge latency: {lat}"
            );
        }
    }

    #[test]
    fn honest_fail_closed_gate_checks_on_unreadable_repo_and_scanners() {
        let mut cli = parse_args_from(["--synthetic", "--gate", "5.5"])
            .expect("args")
            .expect("not help");
        cli.repo_root = PathBuf::from("/nonexistent/irlume/repo");
        let rep = run_gate_5_5_combiner_hygiene_latency(&cli).expect("gate 5.5 report");
        assert_eq!(rep["repo_invariants"]["pass"].as_bool(), Some(false));
        assert_eq!(rep["passed"].as_bool(), Some(false));

        let failing_report = json!({ "all_pass": false });
        assert_eq!(exit_code_for_report(&failing_report), ExitCode::from(2));

        let clean = r###"
            // unsafe { comment } .unwrap() panic!("nope") #[allow(all)]
            /* unsafe fn x() {} */
            let s = "unsafe .expect(\"x\")";
            let q = '"';
            let bq = b'"';
            let sq = '\'';
            let raw = r#"unsafe .unwrap() todo!() #[expect(dead_code)]"#;
            let braw = br#"panic!("x") unimplemented!() #![allow(unused)]"#;
            fn safe_unsafe_helper<'a>(x: &'a str) -> &'a str { x }
            #[cfg(test)]
            mod tests {
                fn t() { Some(1).unwrap(); }
            }
        "###;
        assert_eq!(count_unsafe_code_keywords(clean), 0);
        assert_eq!(count_prod_forbidden_patterns(clean), 0);

        let dirty = r###"
            #![allow(clippy::all)]
            #[allow(dead_code)]
            #[expect(unused)]
            let q = '"';
            unsafe fn bad() {
                Some(1).unwrap();
                Some(2).expect("x");
                panic!("boom");
                todo!("later");
                unimplemented!();
            }
        "###;
        assert_eq!(count_unsafe_code_keywords(dirty), 1);
        assert_eq!(count_prod_forbidden_patterns(dirty), 8);

        // A `#[cfg(test)]` marker inside a block comment or string literal must
        // never truncate or hide subsequent production code.
        let commented_cfg = r###"
            /*
            #[cfg(test)]
            */
            fn production() { Some(1).unwrap(); }
        "###;
        assert_eq!(count_prod_forbidden_patterns(commented_cfg), 1);

        let string_cfg = r###"
            const TAG: &str = "#[cfg(test)]";
            fn production() { Some(1).expect("hidden"); }
        "###;
        assert_eq!(count_prod_forbidden_patterns(string_cfg), 1);

        // Production code placed after an actual `#[cfg(test)]` item must still be scanned,
        // while stacked attributes on the test item itself are ignored.
        let interleaved = r###"
            #[cfg(test)]
            #[allow(dead_code)]
            mod tests {
                fn helper() { Some(1).unwrap(); }
            }
            fn later_production() { Some(2).unwrap(); }
        "###;
        assert_eq!(count_prod_forbidden_patterns(interleaved), 1);
    }

    #[test]
    fn per_eye_rel_iqr_keeps_left_and_right_series_separate() {
        let mut eye_rhos: BTreeMap<(String, &'static str), Vec<f64>> = BTreeMap::new();
        for _ in 0..4 {
            eye_rhos
                .entry(("subj1".to_string(), "L"))
                .or_default()
                .push(0.10);
            eye_rhos
                .entry(("subj1".to_string(), "R"))
                .or_default()
                .push(0.14);
        }
        let iqrs = compute_per_eye_rel_iqrs(&eye_rhos);
        assert_eq!(iqrs.len(), 2);
        for v in iqrs {
            assert!(
                v.abs() < 1e-12,
                "constant left/right eye series must yield 0.0 rel IQR, got {v}"
            );
        }
    }

    #[test]
    fn fairface_specdiff_real_predicate_requires_directional_ambient_coverage_and_full_clr_rejection(
    ) {
        let base = FairFaceSpecDiffCounts {
            genuine_tight_checked: 10,
            genuine_tight_bg_unavail: 10,
            print_total: 20,
            print_sd_false_live: 0,
            print_sd_dir_amb_abstain: 5,
            print_dir_amb_clr_false_live: 0,
            print_dir_amb_clr_spoof: 5,
            print_combined_false_live: 0,
            bg_err_med: Some(0.005),
        };
        assert!(fairface_specdiff_real_passed(&base));

        // Zero directional-ambient coverage must not pass vacuously.
        assert!(!fairface_specdiff_real_passed(&FairFaceSpecDiffCounts {
            print_sd_dir_amb_abstain: 0,
            print_dir_amb_clr_spoof: 0,
            ..base
        }));

        // Partial C_LR rejection of side-lit prints must fail.
        assert!(!fairface_specdiff_real_passed(&FairFaceSpecDiffCounts {
            print_dir_amb_clr_spoof: 4,
            ..base
        }));
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Replay-side codecs, deserializers, and SHA-256 integrity verifiers for
//! `phase2_hw_bundle/v1`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use irlume_camera::flat_cross::{RawIrFrameSnapshot, RawIrPixelFormat};
use irlume_camera::sensor_mount::SensorRotation;
use irlume_vision::radiometry::BurstIllumination;
use serde_json::{Map, Value};

use crate::phase2_hw_common::{
    is_safe_burst_rel_path, min_raw_plane_bytes, sha256_prefix_hex, BurstFrameManifest,
    CampaignManifest, CaptureMode, CaptureStatsManifest, CrfMethod, CrfSweepMeta, IrFrameManifest,
    RawSnapshotMeta, RgbFrameManifest, RoiPhase, Stratum, TrialManifest, BUNDLE_SCHEMA_V1,
    CAMPAIGN_FILE, IR_GATE_FILE, IR_RAW_GATE_FILE, MANIFEST_FILE, PGM_MAGIC, PPM_MAGIC, RGB_FILE,
};

/// Verified in-memory representation of one `phase2_hw_bundle/v1` trial.
#[derive(Clone, Debug, PartialEq)]
pub struct LoadedTrialBundle {
    pub trial_dir_name: String,
    pub manifest: TrialManifest,
    pub rgb: Vec<u8>,
    pub ir_gate: Vec<u8>,
    pub burst_pixels: Vec<Vec<u8>>,
    pub raw_gate: Option<RawIrFrameSnapshot>,
}

fn parse_raw_pixel_format(s: &str) -> Result<RawIrPixelFormat, String> {
    match s {
        "Grey8" => Ok(RawIrPixelFormat::Grey8),
        "Grey16" => Ok(RawIrPixelFormat::Grey16),
        "Nv12Luma" => Ok(RawIrPixelFormat::Nv12Luma),
        "YuyvLuma" => Ok(RawIrPixelFormat::YuyvLuma),
        "MjpgLuma" => Ok(RawIrPixelFormat::MjpgLuma),
        other => Err(format!("invalid RawIrPixelFormat '{other}'")),
    }
}

fn parse_sensor_rotation(s: &str) -> Result<SensorRotation, String> {
    match s {
        "Deg0" => Ok(SensorRotation::Deg0),
        "Deg90" => Ok(SensorRotation::Deg90),
        "Deg180" => Ok(SensorRotation::Deg180),
        "Deg270" => Ok(SensorRotation::Deg270),
        other => Err(format!("invalid SensorRotation '{other}'")),
    }
}

fn parse_burst_illumination(s: &str) -> Result<BurstIllumination, String> {
    match s {
        "Lit" => Ok(BurstIllumination::Lit),
        "Dark" => Ok(BurstIllumination::Dark),
        other => Err(format!("invalid BurstIllumination '{other}'")),
    }
}

fn parse_roi_phase(s: &str) -> Result<RoiPhase, String> {
    match s {
        "none" => Ok(RoiPhase::None),
        "pre_settle" => Ok(RoiPhase::PreSettle),
        "post_settle" => Ok(RoiPhase::PostSettle),
        other => Err(format!("invalid RoiPhase '{other}'")),
    }
}

fn is_pnm_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn next_pnm_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a str, String> {
    loop {
        while *pos < bytes.len() && is_pnm_ws(bytes[*pos]) {
            *pos += 1;
        }
        if bytes.get(*pos) == Some(&b'#') {
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            if *pos < bytes.len() {
                *pos += 1;
            }
        } else {
            break;
        }
    }
    let start = *pos;
    while *pos < bytes.len() && !is_pnm_ws(bytes[*pos]) && bytes[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return Err("unexpected EOF while parsing PNM header".to_string());
    }
    std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| "non-UTF-8 token in PNM header".to_string())
}

fn parse_pnm(
    bytes: &[u8],
    expected_magic: &str,
    channels: usize,
) -> Result<(u32, u32, Vec<u8>), String> {
    let mut pos = 0usize;
    let magic = next_pnm_token(bytes, &mut pos)?;
    if magic != expected_magic {
        return Err(format!(
            "PNM magic mismatch: expected '{expected_magic}', got '{magic}'"
        ));
    }
    let width: u32 = next_pnm_token(bytes, &mut pos)?
        .parse()
        .map_err(|_| "invalid PNM width".to_string())?;
    let height: u32 = next_pnm_token(bytes, &mut pos)?
        .parse()
        .map_err(|_| "invalid PNM height".to_string())?;
    let maxval: u32 = next_pnm_token(bytes, &mut pos)?
        .parse()
        .map_err(|_| "invalid PNM maxval".to_string())?;
    if width == 0 || height == 0 {
        return Err("PNM width and height must be positive".to_string());
    }
    if maxval != 255 {
        return Err(format!("unsupported PNM maxval {maxval}; expected 255"));
    }
    // Allow an optional trailing header comment immediately after maxval,
    // then require exactly one single ASCII whitespace byte before raw pixels.
    if bytes.get(pos) == Some(&b'#') {
        while pos < bytes.len() && bytes[pos] != b'\n' {
            pos += 1;
        }
    }
    match bytes.get(pos) {
        Some(&b) if is_pnm_ws(b) => {
            pos += 1;
        }
        _ => {
            return Err("missing single whitespace separator after PNM maxval".to_string());
        }
    }
    let expected_len = usize::try_from(width)
        .ok()
        .and_then(|w| {
            usize::try_from(height)
                .ok()?
                .checked_mul(w)?
                .checked_mul(channels)
        })
        .ok_or_else(|| "PNM dimensions overflow".to_string())?;
    let payload = &bytes[pos..];
    if payload.len() != expected_len {
        return Err(format!(
            "PNM payload length {} disagrees with expected {} ({}x{}x{})",
            payload.len(),
            expected_len,
            width,
            height,
            channels
        ));
    }
    Ok((width, height, payload.to_vec()))
}

fn read_regular_file_bytes(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("failed to inspect {label}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{label} must be a non-symlink regular file"));
    }
    fs::read(path).map_err(|e| format!("failed to read {label}: {e}"))
}

fn read_regular_file_string(path: &Path, label: &str) -> Result<String, String> {
    let bytes = read_regular_file_bytes(path, label)?;
    String::from_utf8(bytes).map_err(|_| format!("{label} is not valid UTF-8"))
}

fn read_ppm_p6(path: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let bytes = read_regular_file_bytes(path, "PPM file")?;
    parse_pnm(&bytes, PPM_MAGIC, 3)
}

fn read_pgm_p5(path: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let bytes = read_regular_file_bytes(path, "PGM file")?;
    parse_pnm(&bytes, PGM_MAGIC, 1)
}

fn get_obj<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Map<String, Value>, String> {
    map.get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing or non-object field '{key}'"))
}

fn get_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn get_bool(map: &Map<String, Value>, key: &str) -> Result<bool, String> {
    map.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing or non-bool field '{key}'"))
}

fn get_u64(map: &Map<String, Value>, key: &str) -> Result<u64, String> {
    map.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or invalid u64 field '{key}'"))
}

fn get_u32(map: &Map<String, Value>, key: &str) -> Result<u32, String> {
    let v = get_u64(map, key)?;
    u32::try_from(v).map_err(|_| format!("u32 overflow in field '{key}'"))
}

fn get_usize(map: &Map<String, Value>, key: &str) -> Result<usize, String> {
    let v = get_u64(map, key)?;
    usize::try_from(v).map_err(|_| format!("usize overflow in field '{key}'"))
}

fn get_opt_u64(map: &Map<String, Value>, key: &str) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("invalid optional u64 field '{key}'")),
    }
}

fn get_opt_u32(map: &Map<String, Value>, key: &str) -> Result<Option<u32>, String> {
    match get_opt_u64(map, key)? {
        None => Ok(None),
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(|_| format!("u32 overflow in optional field '{key}'")),
    }
}

fn get_opt_u8(map: &Map<String, Value>, key: &str) -> Result<Option<u8>, String> {
    match get_opt_u64(map, key)? {
        None => Ok(None),
        Some(v) => u8::try_from(v)
            .map(Some)
            .map_err(|_| format!("u8 overflow in optional field '{key}'")),
    }
}

fn get_opt_usize(map: &Map<String, Value>, key: &str) -> Result<Option<usize>, String> {
    match get_opt_u64(map, key)? {
        None => Ok(None),
        Some(v) => usize::try_from(v)
            .map(Some)
            .map_err(|_| format!("usize overflow in optional field '{key}'")),
    }
}

fn get_f64(map: &Map<String, Value>, key: &str) -> Result<f64, String> {
    let v = map
        .get(key)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("missing or invalid float field '{key}'"))?;
    if !v.is_finite() {
        return Err(format!("non-finite float field '{key}'"));
    }
    Ok(v)
}

fn get_f32(map: &Map<String, Value>, key: &str) -> Result<f32, String> {
    let v = get_f64(map, key)? as f32;
    if !v.is_finite() {
        return Err(format!("non-finite f32 field '{key}'"));
    }
    Ok(v)
}

fn parse_crf_meta(val: &Value) -> Result<Option<CrfSweepMeta>, String> {
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| "crf_meta must be null or object".to_string())?;
    let method = CrfMethod::from_str(get_str(obj, "method")?)?;
    let step_label = get_str(obj, "step_label")?.to_string();
    let patch_reflectances = match obj.get("patch_reflectances") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let f = item
                    .as_f64()
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| "invalid float in crf_meta.patch_reflectances".to_string())?;
                out.push(f);
            }
            Some(out)
        }
        Some(_) => {
            return Err("crf_meta.patch_reflectances must be null or array".to_string());
        }
    };
    let patch_boxes_norm = match obj.get("patch_boxes_norm") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let coords = item
                    .as_array()
                    .filter(|a| a.len() == 4)
                    .ok_or_else(|| "patch_boxes_norm entry must be 4-element array".to_string())?;
                let mut box4 = [0.0_f32; 4];
                for (slot, c) in box4.iter_mut().zip(coords) {
                    let v = c
                        .as_f64()
                        .filter(|x| x.is_finite())
                        .ok_or_else(|| "invalid float in patch_boxes_norm".to_string())?
                        as f32;
                    if !v.is_finite() {
                        return Err("non-finite f32 in patch_boxes_norm".to_string());
                    }
                    *slot = v;
                }
                out.push(box4);
            }
            Some(out)
        }
        Some(_) => {
            return Err("crf_meta.patch_boxes_norm must be null or array".to_string());
        }
    };
    let manual_exposure_100ns = get_opt_u64(obj, "manual_exposure_100ns")?;
    Ok(Some(CrfSweepMeta {
        method,
        step_label,
        patch_reflectances,
        patch_boxes_norm,
        manual_exposure_100ns,
    }))
}

fn parse_capture_stats(val: &Value) -> Result<Option<CaptureStatsManifest>, String> {
    if val.is_null() {
        return Ok(None);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| "capture_stats must be null or object".to_string())?;
    Ok(Some(CaptureStatsManifest {
        exposure_time_100ns: get_opt_u64(obj, "exposure_time_100ns")?,
        iso_speed: get_opt_u32(obj, "iso_speed")?,
        sensor_framerate_num: get_opt_u32(obj, "sensor_framerate_num")?,
        sensor_framerate_den: get_opt_u32(obj, "sensor_framerate_den")?,
    }))
}

pub fn read_campaign_manifest(campaign_dir: &Path) -> Result<CampaignManifest, String> {
    let raw = read_regular_file_string(&campaign_dir.join(CAMPAIGN_FILE), CAMPAIGN_FILE)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid campaign.json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "campaign.json root must be an object".to_string())?;
    let schema = get_str(obj, "schema")?.to_string();
    if schema != BUNDLE_SCHEMA_V1 {
        return Err(format!(
            "unsupported campaign schema '{schema}'; expected '{BUNDLE_SCHEMA_V1}'"
        ));
    }
    Ok(CampaignManifest {
        schema,
        camera_tag: get_str(obj, "camera_tag")?.to_string(),
        vid_pid: get_str(obj, "vid_pid")?.to_string(),
        driver: get_str(obj, "driver")?.to_string(),
        kernel: get_str(obj, "kernel")?.to_string(),
        mode: CaptureMode::from_str(get_str(obj, "mode")?)?,
        git_sha: get_str(obj, "git_sha")?.to_string(),
        created_utc: get_str(obj, "created_utc")?.to_string(),
    })
}

/// Load and verify a single `phase2_hw_bundle/v1` trial directory.
///
/// # Errors
///
/// Returns an error if `manifest.json`, image payloads, burst files, or the
/// raw pre-decode snapshot fail schema, dimension, stride, or SHA-256 checks.
pub fn read_trial_bundle(trial_dir: &Path) -> Result<LoadedTrialBundle, String> {
    let dir_meta = fs::symlink_metadata(trial_dir)
        .map_err(|e| format!("failed to inspect trial directory: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("trial path must be a non-symlink directory".to_string());
    }
    let trial_dir_name = trial_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "trial directory has invalid UTF-8 name".to_string())?
        .to_string();

    let raw = read_regular_file_string(&trial_dir.join(MANIFEST_FILE), MANIFEST_FILE)?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid manifest.json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "manifest.json root must be an object".to_string())?;

    let schema = get_str(obj, "schema")?.to_string();
    if schema != BUNDLE_SCHEMA_V1 {
        return Err(format!(
            "unsupported trial schema '{schema}'; expected '{BUNDLE_SCHEMA_V1}'"
        ));
    }
    let stratum = Stratum::from_str(get_str(obj, "stratum")?)?;
    let trial_index = get_u32(obj, "trial_index")?;
    let roi_phase = parse_roi_phase(get_str(obj, "roi_phase")?)?;
    let roi_apply_outcome = match obj.get("roi_apply_outcome") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err("invalid optional string field 'roi_apply_outcome'".to_string());
        }
    };
    let chained_bursts = get_u32(obj, "chained_bursts")?;
    let crf_meta = match obj.get("crf_meta") {
        None => None,
        Some(v) => parse_crf_meta(v)?,
    };
    let mode = CaptureMode::from_str(get_str(obj, "mode")?)?;

    let rgb_obj = get_obj(obj, "rgb")?;
    let rgb_manifest = RgbFrameManifest {
        width: get_u32(rgb_obj, "width")?,
        height: get_u32(rgb_obj, "height")?,
        sensor_rotation: parse_sensor_rotation(get_str(rgb_obj, "sensor_rotation")?)?,
        capture_start_offset_us: get_u64(rgb_obj, "capture_start_offset_us")?,
        capture_end_offset_us: get_u64(rgb_obj, "capture_end_offset_us")?,
    };

    let ir_obj = get_obj(obj, "ir")?;
    let ir_manifest = IrFrameManifest {
        width: get_u32(ir_obj, "width")?,
        height: get_u32(ir_obj, "height")?,
        sensor_rotation: parse_sensor_rotation(get_str(ir_obj, "sensor_rotation")?)?,
        ir_metadata_crop: get_str(ir_obj, "ir_metadata_crop")?.to_string(),
        ir_wire_pixel_format: parse_raw_pixel_format(get_str(ir_obj, "ir_wire_pixel_format")?)?,
        white_level: get_opt_u8(ir_obj, "white_level")?,
        grey16_shift: get_opt_u32(ir_obj, "grey16_shift")?,
        metadata_inverted: get_bool(ir_obj, "metadata_inverted")?,
        ambient_observed: get_bool(ir_obj, "ambient_observed")?,
        camera_classified_frames: get_usize(ir_obj, "camera_classified_frames")?,
        camera_lit_frames: get_usize(ir_obj, "camera_lit_frames")?,
        gate_index: get_opt_usize(ir_obj, "gate_index")?,
        lit_mean: get_f32(ir_obj, "lit_mean")?,
        ambient_mean: get_f32(ir_obj, "ambient_mean")?,
        rgb_ir_skew_ms: get_f64(ir_obj, "rgb_ir_skew_ms")?,
    };

    let raw_gate_snapshot = match obj.get("raw_gate_snapshot") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let r = v
                .as_object()
                .ok_or_else(|| "raw_gate_snapshot must be null or object".to_string())?;
            Some(RawSnapshotMeta {
                pixel: parse_raw_pixel_format(get_str(r, "pixel")?)?,
                width: get_u32(r, "width")?,
                height: get_u32(r, "height")?,
                stride_bytes: get_usize(r, "stride_bytes")?,
                byte_len: get_usize(r, "byte_len")?,
                sha256_prefix_hex: get_str(r, "sha256_prefix_hex")?.to_string(),
            })
        }
    };

    let burst_arr = obj
        .get("burst_frames")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing or non-array field 'burst_frames'".to_string())?;
    let mut burst_frames = Vec::with_capacity(burst_arr.len());
    let mut seen_burst_files: BTreeSet<String> = BTreeSet::new();
    for entry in burst_arr {
        let b = entry
            .as_object()
            .ok_or_else(|| "burst_frames entry must be an object".to_string())?;
        let file = get_str(b, "file")?.to_string();
        if !is_safe_burst_rel_path(&file) {
            return Err(format!("unsafe burst frame path '{file}'"));
        }
        if !seen_burst_files.insert(file.clone()) {
            return Err(format!("duplicate burst frame path '{file}'"));
        }
        let capture_stats = match b.get("capture_stats") {
            None => None,
            Some(v) => parse_capture_stats(v)?,
        };
        burst_frames.push(BurstFrameManifest {
            index: get_usize(b, "index")?,
            sub_burst_index: get_u32(b, "sub_burst_index")?,
            file,
            illumination: parse_burst_illumination(get_str(b, "illumination")?)?,
            capture_stats,
            timestamp_us: get_u64(b, "timestamp_us")?,
            clock: get_str(b, "clock")?.to_string(),
            source: get_str(b, "source")?.to_string(),
            stream_epoch: get_u64(b, "stream_epoch")?,
            discontinuity: get_bool(b, "discontinuity")?,
            mean_luma: get_f64(b, "mean_luma")?,
            is_gate_frame: get_bool(b, "is_gate_frame")?,
        });
    }

    if let Some(gi) = ir_manifest.gate_index {
        if gi >= burst_frames.len() {
            return Err(format!(
                "ir.gate_index {gi} out of bounds for {} burst frames",
                burst_frames.len()
            ));
        }
    }

    let (rgb_w, rgb_h, rgb) = read_ppm_p6(&trial_dir.join(RGB_FILE))?;
    if (rgb_w, rgb_h) != (rgb_manifest.width, rgb_manifest.height) {
        return Err(format!(
            "rgb.ppm dimensions {rgb_w}x{rgb_h} disagree with manifest {}x{}",
            rgb_manifest.width, rgb_manifest.height
        ));
    }

    let (ir_w, ir_h, ir_gate) = read_pgm_p5(&trial_dir.join(IR_GATE_FILE))?;
    if (ir_w, ir_h) != (ir_manifest.width, ir_manifest.height) {
        return Err(format!(
            "ir_gate.pgm dimensions {ir_w}x{ir_h} disagree with manifest {}x{}",
            ir_manifest.width, ir_manifest.height
        ));
    }

    let mut burst_pixels = Vec::with_capacity(burst_frames.len());
    for bf in &burst_frames {
        let (bw, bh, px) = read_pgm_p5(&trial_dir.join(&bf.file))?;
        if (bw, bh) != (ir_manifest.width, ir_manifest.height) {
            return Err(format!(
                "burst frame '{}' dimensions {bw}x{bh} disagree with IR {}x{}",
                bf.file, ir_manifest.width, ir_manifest.height
            ));
        }
        burst_pixels.push(px);
    }

    let raw_gate = match &raw_gate_snapshot {
        None => None,
        Some(meta) => {
            let bytes =
                read_regular_file_bytes(&trial_dir.join(IR_RAW_GATE_FILE), IR_RAW_GATE_FILE)?;
            if bytes.len() != meta.byte_len {
                return Err(format!(
                    "ir_raw_gate.bin length {} disagrees with manifest byte_len {}",
                    bytes.len(),
                    meta.byte_len
                ));
            }
            let actual_hash = sha256_prefix_hex(&bytes);
            if actual_hash != meta.sha256_prefix_hex {
                return Err(format!(
                    "ir_raw_gate.bin sha256_prefix_hex mismatch: manifest '{}' vs actual '{actual_hash}'",
                    meta.sha256_prefix_hex
                ));
            }
            if ir_manifest
                .sensor_rotation
                .oriented_dims(meta.width, meta.height)
                != (ir_manifest.width, ir_manifest.height)
            {
                return Err(
                    "raw_gate_snapshot dimensions disagree with oriented IR dimensions".to_string(),
                );
            }
            if meta.pixel != RawIrPixelFormat::MjpgLuma {
                let min_bytes =
                    min_raw_plane_bytes(meta.pixel, meta.width, meta.height, meta.stride_bytes)
                        .ok_or_else(|| {
                            "raw_gate_snapshot has invalid stride or dimensions".to_string()
                        })?;
                if bytes.len() < min_bytes {
                    return Err(format!(
                        "ir_raw_gate.bin truncated: {} bytes < required {} bytes",
                        bytes.len(),
                        min_bytes
                    ));
                }
            }
            Some(RawIrFrameSnapshot {
                payload: bytes,
                pixel: meta.pixel,
                width: meta.width,
                height: meta.height,
                stride_bytes: meta.stride_bytes,
            })
        }
    };

    let manifest = TrialManifest {
        schema,
        stratum,
        trial_index,
        roi_phase,
        roi_apply_outcome,
        chained_bursts,
        crf_meta,
        mode,
        rgb: rgb_manifest,
        ir: ir_manifest,
        raw_gate_snapshot,
        burst_frames,
    };

    Ok(LoadedTrialBundle {
        trial_dir_name,
        manifest,
        rgb,
        ir_gate,
        burst_pixels,
        raw_gate,
    })
}

/// Load `campaign.json` and all `<stratum>/<trial_*>` bundles in deterministic
/// sorted order.
///
/// # Errors
///
/// Returns an error if `campaign.json` or any discovered trial bundle fails
/// validation.
pub fn load_campaign_trials(
    campaign_dir: &Path,
) -> Result<(CampaignManifest, Vec<LoadedTrialBundle>), String> {
    let campaign = read_campaign_manifest(campaign_dir)?;
    let entries = fs::read_dir(campaign_dir)
        .map_err(|e| format!("failed to list campaign directory: {e}"))?;

    let mut stratum_dirs: Vec<(String, Stratum, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read campaign dir entry: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("failed to stat campaign entry: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Ok(stratum) = Stratum::from_str(&name) {
            stratum_dirs.push((name, stratum, path));
        }
    }
    stratum_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut trials = Vec::new();
    for (_stratum_name, expected_stratum, stratum_path) in stratum_dirs {
        let sub_entries = fs::read_dir(&stratum_path)
            .map_err(|e| format!("failed to list stratum directory: {e}"))?;
        let mut trial_dirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in sub_entries {
            let entry = entry.map_err(|e| format!("failed to read stratum dir entry: {e}"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("failed to stat trial entry: {e}"))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with("trial_") {
                trial_dirs.push((name, path));
            }
        }
        trial_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        for (_trial_name, trial_path) in trial_dirs {
            let bundle = read_trial_bundle(&trial_path)?;
            if bundle.manifest.stratum != expected_stratum {
                return Err(format!(
                    "trial '{}' stratum '{}' disagrees with parent directory '{}'",
                    bundle.trial_dir_name,
                    bundle.manifest.stratum.as_str(),
                    expected_stratum.as_str()
                ));
            }
            if bundle.manifest.mode != campaign.mode {
                return Err(format!(
                    "trial '{}' mode '{}' disagrees with campaign mode '{}'",
                    bundle.trial_dir_name,
                    bundle.manifest.mode.as_str(),
                    campaign.mode.as_str()
                ));
            }
            trials.push(bundle);
        }
    }

    Ok((campaign, trials))
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Capture-side codecs and mode-`0600` / `0700` bundle writers for
//! `phase2_hw_bundle/v1`.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use irlume_camera::flat_cross::RawIrPixelFormat;
use irlume_camera::sensor_mount::SensorRotation;
use irlume_vision::radiometry::BurstIllumination;
use serde_json::{json, Value};

use crate::phase2_hw_common::{
    is_safe_burst_rel_path, min_raw_plane_bytes, sha256_prefix_hex, CampaignManifest,
    CaptureStatsManifest, CrfSweepMeta, TrialManifest, BUNDLE_SCHEMA_V1, CAMPAIGN_FILE,
    IR_BURST_DIR, IR_GATE_FILE, IR_RAW_GATE_FILE, MANIFEST_FILE, PGM_MAGIC, PPM_MAGIC, RGB_FILE,
};

fn raw_pixel_format_to_str(pixel: RawIrPixelFormat) -> &'static str {
    match pixel {
        RawIrPixelFormat::Grey8 => "Grey8",
        RawIrPixelFormat::Grey16 => "Grey16",
        RawIrPixelFormat::Nv12Luma => "Nv12Luma",
        RawIrPixelFormat::YuyvLuma => "YuyvLuma",
        RawIrPixelFormat::MjpgLuma => "MjpgLuma",
    }
}

fn sensor_rotation_to_str(rot: SensorRotation) -> &'static str {
    match rot {
        SensorRotation::Deg0 => "Deg0",
        SensorRotation::Deg90 => "Deg90",
        SensorRotation::Deg180 => "Deg180",
        SensorRotation::Deg270 => "Deg270",
    }
}

fn burst_illumination_to_str(illum: BurstIllumination) -> &'static str {
    match illum {
        BurstIllumination::Lit => "Lit",
        BurstIllumination::Dark => "Dark",
    }
}

fn create_new_dir_0700(dir: &Path) -> Result<(), String> {
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_0700(parent)?;
        }
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            return Err(format!(
                "refusing to overwrite existing trial directory '{}'",
                dir.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("<non-utf8>")
            ));
        }
        Err(err) => {
            return Err(format!("failed to create mode-0700 trial directory: {err}"));
        }
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to verify trial directory metadata: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() || (meta.mode() & 0o077) != 0 {
        return Err("trial directory failed mode-0700 verification".to_string());
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("bundle subdirectory path is not a regular directory".to_string());
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(format!(
                    "bundle subdirectory permissions {:04o} allow group/other access; require 0700",
                    meta.mode() & 0o777
                ));
            }
            return Ok(());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(format!("failed to stat bundle subdirectory: {err}")),
    }

    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_0700(parent)?;
        }
    }
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(format!(
                "failed to create mode-0700 bundle directory: {err}"
            ))
        }
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("failed to verify bundle directory metadata: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() || (meta.mode() & 0o077) != 0 {
        return Err("bundle directory failed mode-0700 verification".to_string());
    }
    Ok(())
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("refusing to write bundle file through symlink or non-file".to_string());
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(format!(
                    "existing bundle file permissions {:04o} allow group/other access; require 0600",
                    meta.mode() & 0o777
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(format!("failed to stat target bundle file: {err}")),
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to open mode-0600 bundle file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to inspect opened bundle file metadata: {e}"))?;
    if !meta.is_file() || (meta.mode() & 0o077) != 0 {
        return Err("opened bundle file failed mode-0600 verification".to_string());
    }
    file.write_all(bytes)
        .map_err(|e| format!("failed to write bundle file bytes: {e}"))?;
    file.flush()
        .map_err(|e| format!("failed to flush bundle file: {e}"))?;
    Ok(())
}

fn write_ppm_p6(path: &Path, width: u32, height: u32, rgb: &[u8]) -> Result<(), String> {
    let expected = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok()?.checked_mul(w)?.checked_mul(3))
        .ok_or_else(|| "RGB dimensions overflow".to_string())?;
    if width == 0 || height == 0 || rgb.len() != expected {
        return Err(format!(
            "RGB byte length {} disagrees with {}x{}x3",
            rgb.len(),
            width,
            height
        ));
    }
    let header = format!("{PPM_MAGIC}\n{width} {height}\n255\n");
    let mut buf = Vec::with_capacity(header.len() + rgb.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(rgb);
    write_file_0600(path, &buf)
}

fn write_pgm_p5(path: &Path, width: u32, height: u32, grey: &[u8]) -> Result<(), String> {
    let expected = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok()?.checked_mul(w))
        .ok_or_else(|| "IR dimensions overflow".to_string())?;
    if width == 0 || height == 0 || grey.len() != expected {
        return Err(format!(
            "PGM byte length {} disagrees with {}x{}",
            grey.len(),
            width,
            height
        ));
    }
    let header = format!("{PGM_MAGIC}\n{width} {height}\n255\n");
    let mut buf = Vec::with_capacity(header.len() + grey.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(grey);
    write_file_0600(path, &buf)
}

fn write_raw_bin(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_0600(path, bytes)
}

fn crf_meta_to_json(crf: &CrfSweepMeta) -> Result<Value, String> {
    if let Some(refs) = &crf.patch_reflectances {
        if !refs.iter().all(|v| v.is_finite()) {
            return Err("crf_meta.patch_reflectances contains non-finite value".to_string());
        }
    }
    if let Some(boxes) = &crf.patch_boxes_norm {
        if !boxes.iter().all(|b| b.iter().all(|v| v.is_finite())) {
            return Err("crf_meta.patch_boxes_norm contains non-finite value".to_string());
        }
    }
    Ok(json!({
        "method": crf.method.as_str(),
        "step_label": crf.step_label,
        "patch_reflectances": crf.patch_reflectances,
        "patch_boxes_norm": crf.patch_boxes_norm,
        "manual_exposure_100ns": crf.manual_exposure_100ns,
    }))
}

fn capture_stats_to_json(stats: &CaptureStatsManifest) -> Value {
    json!({
        "exposure_time_100ns": stats.exposure_time_100ns,
        "iso_speed": stats.iso_speed,
        "sensor_framerate_num": stats.sensor_framerate_num,
        "sensor_framerate_den": stats.sensor_framerate_den,
    })
}

/// Write `campaign.json` inside `out_dir` with mode `0600`.
///
/// # Errors
///
/// Returns an error if the manifest schema is invalid, JSON formatting fails,
/// or directory/file permission checks fail.
pub fn write_campaign_manifest(out_dir: &Path, manifest: &CampaignManifest) -> Result<(), String> {
    if manifest.schema != BUNDLE_SCHEMA_V1 {
        return Err(format!(
            "invalid campaign schema '{}'; expected '{BUNDLE_SCHEMA_V1}'",
            manifest.schema
        ));
    }
    ensure_dir_0700(out_dir)?;
    let value = json!({
        "schema": manifest.schema,
        "camera_tag": manifest.camera_tag,
        "vid_pid": manifest.vid_pid,
        "driver": manifest.driver,
        "kernel": manifest.kernel,
        "mode": manifest.mode.as_str(),
        "git_sha": manifest.git_sha,
        "created_utc": manifest.created_utc,
    });
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("failed to serialize campaign manifest: {e}"))?;
    text.push('\n');
    write_file_0600(&out_dir.join(CAMPAIGN_FILE), text.as_bytes())
}

/// Write a complete `phase2_hw_bundle/v1` trial directory (`rgb.ppm`,
/// `ir_gate.pgm`, `ir_burst/frame_XX.pgm`, optional `ir_raw_gate.bin`, and
/// `manifest.json`) with mode `0700` dirs and mode `0600` files.
///
/// # Errors
///
/// Returns an error if schema fields, dimensions, strides, SHA-256 prefixes,
/// finite float checks, relative burst paths, or mode-`0600`/`0700` I/O fail.
pub fn write_trial_bundle(
    trial_dir: &Path,
    manifest: &TrialManifest,
    rgb: &[u8],
    ir_gate: &[u8],
    burst_pixels: &[&[u8]],
    raw_gate: Option<&[u8]>,
) -> Result<(), String> {
    if manifest.schema != BUNDLE_SCHEMA_V1 {
        return Err(format!(
            "invalid trial schema '{}'; expected '{BUNDLE_SCHEMA_V1}'",
            manifest.schema
        ));
    }
    let expected_rgb = usize::try_from(manifest.rgb.width)
        .ok()
        .and_then(|w| {
            usize::try_from(manifest.rgb.height)
                .ok()?
                .checked_mul(w)?
                .checked_mul(3)
        })
        .ok_or_else(|| "RGB dimensions overflow".to_string())?;
    if manifest.rgb.width == 0 || manifest.rgb.height == 0 || rgb.len() != expected_rgb {
        return Err(format!(
            "RGB buffer length {} disagrees with {}x{}x3",
            rgb.len(),
            manifest.rgb.width,
            manifest.rgb.height
        ));
    }
    let expected_ir = usize::try_from(manifest.ir.width)
        .ok()
        .and_then(|w| usize::try_from(manifest.ir.height).ok()?.checked_mul(w))
        .ok_or_else(|| "IR dimensions overflow".to_string())?;
    if manifest.ir.width == 0 || manifest.ir.height == 0 || ir_gate.len() != expected_ir {
        return Err(format!(
            "IR gate buffer length {} disagrees with {}x{}",
            ir_gate.len(),
            manifest.ir.width,
            manifest.ir.height
        ));
    }
    if !manifest.ir.lit_mean.is_finite()
        || !manifest.ir.ambient_mean.is_finite()
        || !manifest.ir.rgb_ir_skew_ms.is_finite()
    {
        return Err("IR manifest contains non-finite float fields".to_string());
    }
    if burst_pixels.len() != manifest.burst_frames.len() {
        return Err(format!(
            "burst pixel count {} disagrees with manifest burst_frames count {}",
            burst_pixels.len(),
            manifest.burst_frames.len()
        ));
    }
    if let Some(gate_idx) = manifest.ir.gate_index {
        if gate_idx >= manifest.burst_frames.len() {
            return Err(format!(
                "ir.gate_index {gate_idx} out of bounds for {} burst frames",
                manifest.burst_frames.len()
            ));
        }
    }
    let mut seen_burst_files: BTreeSet<&str> = BTreeSet::new();
    for (idx, (bf, px)) in manifest.burst_frames.iter().zip(burst_pixels).enumerate() {
        if px.len() != expected_ir {
            return Err(format!(
                "burst frame {idx} length {} disagrees with {}x{}",
                px.len(),
                manifest.ir.width,
                manifest.ir.height
            ));
        }
        if !is_safe_burst_rel_path(&bf.file) {
            return Err(format!("unsafe burst frame path '{}'", bf.file));
        }
        if !seen_burst_files.insert(bf.file.as_str()) {
            return Err(format!("duplicate burst frame path '{}'", bf.file));
        }
        if !bf.mean_luma.is_finite() {
            return Err(format!("burst frame {idx} mean_luma is non-finite"));
        }
    }

    match (raw_gate, &manifest.raw_gate_snapshot) {
        (Some(bytes), Some(meta)) => {
            if bytes.len() != meta.byte_len {
                return Err(format!(
                    "raw_gate length {} disagrees with manifest byte_len {}",
                    bytes.len(),
                    meta.byte_len
                ));
            }
            let expected_hash = sha256_prefix_hex(bytes);
            if meta.sha256_prefix_hex != expected_hash {
                return Err(format!(
                    "raw_gate sha256_prefix_hex mismatch: manifest '{}' vs actual '{expected_hash}'",
                    meta.sha256_prefix_hex
                ));
            }
            if manifest
                .ir
                .sensor_rotation
                .oriented_dims(meta.width, meta.height)
                != (manifest.ir.width, manifest.ir.height)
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
                        "raw_gate buffer truncated: {} bytes < required {} bytes",
                        bytes.len(),
                        min_bytes
                    ));
                }
            }
        }
        (None, None) => {}
        _ => {
            return Err(
                "raw_gate payload presence disagrees with manifest.raw_gate_snapshot".to_string(),
            );
        }
    }

    let crf_json = match &manifest.crf_meta {
        Some(crf) => Some(crf_meta_to_json(crf)?),
        None => None,
    };
    let raw_json = manifest.raw_gate_snapshot.as_ref().map(|meta| {
        json!({
            "pixel": raw_pixel_format_to_str(meta.pixel),
            "width": meta.width,
            "height": meta.height,
            "stride_bytes": meta.stride_bytes,
            "byte_len": meta.byte_len,
            "sha256_prefix_hex": meta.sha256_prefix_hex,
        })
    });
    let burst_json: Vec<Value> = manifest
        .burst_frames
        .iter()
        .map(|bf| {
            json!({
                "index": bf.index,
                "sub_burst_index": bf.sub_burst_index,
                "file": bf.file,
                "illumination": burst_illumination_to_str(bf.illumination),
                "capture_stats": bf.capture_stats.as_ref().map(capture_stats_to_json),
                "timestamp_us": bf.timestamp_us,
                "clock": bf.clock,
                "source": bf.source,
                "stream_epoch": bf.stream_epoch,
                "discontinuity": bf.discontinuity,
                "mean_luma": bf.mean_luma,
                "is_gate_frame": bf.is_gate_frame,
            })
        })
        .collect();

    let manifest_json = json!({
        "schema": manifest.schema,
        "stratum": manifest.stratum.as_str(),
        "trial_index": manifest.trial_index,
        "roi_phase": manifest.roi_phase.as_str(),
        "roi_apply_outcome": manifest.roi_apply_outcome,
        "chained_bursts": manifest.chained_bursts,
        "crf_meta": crf_json,
        "mode": manifest.mode.as_str(),
        "rgb": {
            "width": manifest.rgb.width,
            "height": manifest.rgb.height,
            "sensor_rotation": sensor_rotation_to_str(manifest.rgb.sensor_rotation),
            "capture_start_offset_us": manifest.rgb.capture_start_offset_us,
            "capture_end_offset_us": manifest.rgb.capture_end_offset_us,
        },
        "ir": {
            "width": manifest.ir.width,
            "height": manifest.ir.height,
            "sensor_rotation": sensor_rotation_to_str(manifest.ir.sensor_rotation),
            "ir_metadata_crop": manifest.ir.ir_metadata_crop,
            "ir_wire_pixel_format": raw_pixel_format_to_str(manifest.ir.ir_wire_pixel_format),
            "white_level": manifest.ir.white_level,
            "grey16_shift": manifest.ir.grey16_shift,
            "metadata_inverted": manifest.ir.metadata_inverted,
            "ambient_observed": manifest.ir.ambient_observed,
            "camera_classified_frames": manifest.ir.camera_classified_frames,
            "camera_lit_frames": manifest.ir.camera_lit_frames,
            "gate_index": manifest.ir.gate_index,
            "lit_mean": manifest.ir.lit_mean,
            "ambient_mean": manifest.ir.ambient_mean,
            "rgb_ir_skew_ms": manifest.ir.rgb_ir_skew_ms,
        },
        "raw_gate_snapshot": raw_json,
        "burst_frames": burst_json,
    });
    let mut manifest_text = serde_json::to_string_pretty(&manifest_json)
        .map_err(|e| format!("failed to serialize trial manifest: {e}"))?;
    manifest_text.push('\n');

    create_new_dir_0700(trial_dir)?;
    ensure_dir_0700(&trial_dir.join(IR_BURST_DIR))?;

    write_ppm_p6(
        &trial_dir.join(RGB_FILE),
        manifest.rgb.width,
        manifest.rgb.height,
        rgb,
    )?;
    write_pgm_p5(
        &trial_dir.join(IR_GATE_FILE),
        manifest.ir.width,
        manifest.ir.height,
        ir_gate,
    )?;
    for (bf, px) in manifest.burst_frames.iter().zip(burst_pixels) {
        write_pgm_p5(
            &trial_dir.join(&bf.file),
            manifest.ir.width,
            manifest.ir.height,
            px,
        )?;
    }
    if let Some(bytes) = raw_gate {
        write_raw_bin(&trial_dir.join(IR_RAW_GATE_FILE), bytes)?;
    }
    write_file_0600(&trial_dir.join(MANIFEST_FILE), manifest_text.as_bytes())
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Attended non-granting paired RGB + IR hardware qualification recorder
//! (`phase2_hw_bundle/v1`).
//!
//! Never opens enrollment stores, templates, TPM keys, PAM sockets, or
//! `irlumed` IPC, and never calls `Engine::authenticate` or any grant path.
//! Refuses to run unless `IRLUME_PHASE2_SHADOW_TELEMETRY=1` is set in the
//! process environment and `--out-dir` passes local-filesystem and mode-`0700`
//! checks.

mod phase2_hw_common;

#[path = "phase2_hw_common/writer.rs"]
mod bundle_writer;

#[cfg_attr(not(test), allow(dead_code))]
#[path = "phase2_hw_common/reader.rs"]
mod bundle_reader;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use irlume_camera::frame_provenance::{TimestampClock, TimestampSource};
use irlume_camera::ir_metadata::{FrameCaptureStats, Illumination};
use irlume_camera::ir_roi::RoiApplyOutcome;
use irlume_camera::realtek_ir_crop::IrMetadataCrop;
use irlume_camera::{
    capture_pair_with, capture_rgb_denoised, drain_pair_for_roi_settle, establish_pair_rate, lease,
    no_progress, CaptureControl, Frame, IrCamera, IrCaptureStats, StrobeBurstTelemetry,
};
use irlume_vision::align::RgbView;
use irlume_vision::{detection_is_finite, radiometry::BurstIllumination, Detector};

use phase2_hw_common::{
    sha256_prefix_hex, validate_local_private_dir, BurstFrameManifest, CampaignManifest,
    CaptureMode, CaptureStatsManifest, CrfMethod, CrfSweepMeta, IrFrameManifest, RawSnapshotMeta,
    RgbFrameManifest, RoiPhase, Stratum, TrialManifest, BUNDLE_SCHEMA_V1, CAMPAIGN_FILE,
    IR_BURST_DIR,
};

const SEQUENTIAL_IR_BUDGET: Duration = Duration::from_millis(3500);
const SEQUENTIAL_POST_BURST_HEADROOM: Duration = Duration::from_millis(1000);
const CONCURRENT_ROI_SETTLE_BUDGET: Duration = Duration::from_millis(2500);

#[derive(Clone, Debug, PartialEq)]
struct CliArgs {
    rgb: String,
    ir: String,
    mode: CaptureMode,
    camera_tag: String,
    vid_pid: Option<String>,
    out_dir: PathBuf,
    stratum: Stratum,
    trials: u32,
    chained_bursts: u32,
    interactive: bool,
    ir_roi: bool,
    models: Option<PathBuf>,
    crf_meta: Option<CrfSweepMeta>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InteractiveCommand {
    Ready,
    Skip,
    Abort,
}

#[derive(Clone, Debug, PartialEq)]
struct AccumulatedBurst {
    manifests: Vec<BurstFrameManifest>,
    pixels: Vec<Vec<u8>>,
    gate_index: Option<usize>,
}

fn require_shadow_telemetry_env(value: Option<&str>) -> Result<(), String> {
    match value {
        Some(v) if irlume_common::config::truthy(v) => Ok(()),
        _ => Err(
            "IRLUME_PHASE2_SHADOW_TELEMETRY=1 is required so irlume-camera retains full strobe bursts and raw pre-decode IR snapshots"
                .to_string(),
        ),
    }
}

fn default_chained_bursts(stratum: Stratum) -> u32 {
    match stratum {
        Stratum::AeSync => 5,
        Stratum::Moving => 3,
        _ => 1,
    }
}

fn default_crf_patch_boxes_norm(count: usize) -> Vec<[f32; 4]> {
    if count == 0 {
        return Vec::new();
    }
    let x_start = 0.15_f32;
    let span = 0.70_f32;
    let cell_w = span / (count as f32);
    let pad = 0.20_f32 * cell_w;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let c0 = x_start + (i as f32) * cell_w;
        let c1 = c0 + cell_w;
        out.push([c0 + pad, 0.35_f32, c1 - pad, 0.65_f32]);
    }
    out
}

fn sanitize_tag(raw: &str, field: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid {field}: expected 1..=64 ASCII [A-Za-z0-9._-] characters"
        ));
    }
    Ok(raw.to_string())
}

fn validate_vid_pid(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 9
        || bytes[4] != b':'
        || !bytes[..4].iter().all(u8::is_ascii_hexdigit)
        || !bytes[5..].iter().all(u8::is_ascii_hexdigit)
    {
        return Err(format!(
            "invalid --vid-pid '{raw}': expected 4 hex digits, ':', 4 hex digits (hhhh:hhhh)"
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

fn parse_reflectances(raw: &str) -> Result<Vec<f64>, String> {
    let mut vals = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        let v: f64 = trimmed
            .parse()
            .map_err(|_| format!("invalid reflectance '{trimmed}'"))?;
        if !v.is_finite() || v <= 0.0 {
            return Err(format!(
                "reflectance '{trimmed}' must be a finite positive number"
            ));
        }
        vals.push(v);
    }
    if vals.is_empty() {
        return Err("--crf-patch-reflectances must contain at least one value".to_string());
    }
    Ok(vals)
}

fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut it = args.into_iter().skip(1);
    let mut rgb: Option<String> = None;
    let mut ir: Option<String> = None;
    let mut mode: Option<CaptureMode> = None;
    let mut camera_tag: Option<String> = None;
    let mut vid_pid: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut stratum: Option<Stratum> = None;
    let mut trials: Option<u32> = None;
    let mut chained_bursts: Option<u32> = None;
    let mut interactive = false;
    let mut ir_roi = false;
    let mut models: Option<PathBuf> = None;
    let mut crf_method: Option<CrfMethod> = None;
    let mut crf_step_label: Option<String> = None;
    let mut crf_patch_reflectances: Option<Vec<f64>> = None;
    let mut crf_manual_exposure_100ns: Option<u64> = None;

    while let Some(arg) = it.next() {
        let flag = arg.as_ref();
        let next_val =
            |iter: &mut std::iter::Skip<I::IntoIter>, name: &str| -> Result<String, String> {
                iter.next()
                    .map(|s| s.as_ref().to_string())
                    .ok_or_else(|| format!("missing value for {name}"))
            };
        match flag {
            "--rgb" => rgb = Some(next_val(&mut it, "--rgb")?),
            "--ir" => ir = Some(next_val(&mut it, "--ir")?),
            "--mode" => mode = Some(CaptureMode::from_str(&next_val(&mut it, "--mode")?)?),
            "--camera-tag" => {
                camera_tag = Some(sanitize_tag(
                    &next_val(&mut it, "--camera-tag")?,
                    "--camera-tag",
                )?);
            }
            "--vid-pid" => vid_pid = Some(validate_vid_pid(&next_val(&mut it, "--vid-pid")?)?),
            "--out-dir" => out_dir = Some(PathBuf::from(next_val(&mut it, "--out-dir")?)),
            "--stratum" => stratum = Some(Stratum::from_str(&next_val(&mut it, "--stratum")?)?),
            "--trials" => {
                let raw = next_val(&mut it, "--trials")?;
                let n: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid --trials '{raw}'"))?;
                if n == 0 {
                    return Err("--trials must be >= 1".to_string());
                }
                trials = Some(n);
            }
            "--chained-bursts" => {
                let raw = next_val(&mut it, "--chained-bursts")?;
                let k: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid --chained-bursts '{raw}'"))?;
                if k == 0 {
                    return Err("--chained-bursts must be >= 1".to_string());
                }
                chained_bursts = Some(k);
            }
            "--interactive" => interactive = true,
            "--ir-roi" => {
                let raw = next_val(&mut it, "--ir-roi")?;
                match raw.as_str() {
                    "on" => ir_roi = true,
                    "off" => ir_roi = false,
                    other => {
                        return Err(format!(
                            "invalid --ir-roi '{other}': expected 'on' or 'off'"
                        ));
                    }
                }
            }
            "--models" => models = Some(PathBuf::from(next_val(&mut it, "--models")?)),
            "--crf-method" => {
                crf_method = Some(CrfMethod::from_str(&next_val(&mut it, "--crf-method")?)?);
            }
            "--crf-step-label" => {
                crf_step_label = Some(sanitize_tag(
                    &next_val(&mut it, "--crf-step-label")?,
                    "--crf-step-label",
                )?);
            }
            "--crf-patch-reflectances" => {
                crf_patch_reflectances = Some(parse_reflectances(&next_val(
                    &mut it,
                    "--crf-patch-reflectances",
                )?)?);
            }
            "--crf-manual-exposure-100ns" => {
                let raw = next_val(&mut it, "--crf-manual-exposure-100ns")?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --crf-manual-exposure-100ns '{raw}'"))?;
                if v == 0 {
                    return Err("--crf-manual-exposure-100ns must be > 0".to_string());
                }
                crf_manual_exposure_100ns = Some(v);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let rgb = rgb.ok_or_else(|| "missing required --rgb <device>".to_string())?;
    let ir = ir.ok_or_else(|| "missing required --ir <device>".to_string())?;
    let mode = mode.ok_or_else(|| "missing required --mode <concurrent|sequential>".to_string())?;
    let camera_tag = camera_tag.ok_or_else(|| "missing required --camera-tag <tag>".to_string())?;
    let out_dir = out_dir.ok_or_else(|| "missing required --out-dir <dir>".to_string())?;
    let stratum = stratum.ok_or_else(|| "missing required --stratum <stratum>".to_string())?;
    let trials = trials.ok_or_else(|| "missing required --trials <N>".to_string())?;

    if ir_roi && models.is_none() {
        return Err("--ir-roi on requires --models <dir>".to_string());
    }

    let crf_meta = match crf_method {
        Some(method) => {
            let patch_boxes_norm = crf_patch_reflectances
                .as_ref()
                .map(|r| default_crf_patch_boxes_norm(r.len()));
            Some(CrfSweepMeta {
                method,
                step_label: crf_step_label.unwrap_or_else(|| "default".to_string()),
                patch_reflectances: crf_patch_reflectances,
                patch_boxes_norm,
                manual_exposure_100ns: crf_manual_exposure_100ns,
            })
        }
        None => {
            if crf_step_label.is_some()
                || crf_patch_reflectances.is_some()
                || crf_manual_exposure_100ns.is_some()
            {
                return Err(
                    "--crf-method is required when any --crf-* option is specified".to_string(),
                );
            }
            None
        }
    };

    let chained_bursts = chained_bursts.unwrap_or_else(|| default_chained_bursts(stratum));

    Ok(CliArgs {
        rgb,
        ir,
        mode,
        camera_tag,
        vid_pid,
        out_dir,
        stratum,
        trials,
        chained_bursts,
        interactive,
        ir_roi,
        models,
        crf_meta,
    })
}

fn parse_interactive_command(input: &str) -> Result<InteractiveCommand, String> {
    match input.trim() {
        "READY" => Ok(InteractiveCommand::Ready),
        "SKIP" => Ok(InteractiveCommand::Skip),
        "ABORT" => Ok(InteractiveCommand::Abort),
        other => Err(format!(
            "unrecognized interactive command '{other}': expected READY, SKIP, or ABORT"
        )),
    }
}

fn ir_metadata_crop_to_str(crop: IrMetadataCrop) -> String {
    match crop {
        IrMetadataCrop::None => "none".to_string(),
        IrMetadataCrop::Realtek340x374To340x340(pid) => {
            format!("realtek_340x374_to_340x340_{:04x}", pid.get())
        }
        IrMetadataCrop::SunplusCenter400x400To340x340(id) => {
            format!(
                "sunplus_400x400_to_340x340_{:04x}_{:04x}",
                id.vid(),
                id.pid()
            )
        }
        _ => "unknown".to_string(),
    }
}

fn timestamp_clock_to_str(clock: TimestampClock) -> &'static str {
    match clock {
        TimestampClock::Unknown => "Unknown",
        TimestampClock::Monotonic => "Monotonic",
        TimestampClock::Copy => "Copy",
    }
}

fn timestamp_source_to_str(source: TimestampSource) -> &'static str {
    match source {
        TimestampSource::EndOfFrame => "EndOfFrame",
        TimestampSource::StartOfExposure => "StartOfExposure",
    }
}

fn map_illumination(illum: Illumination) -> BurstIllumination {
    match illum {
        Illumination::Lit => BurstIllumination::Lit,
        Illumination::Dark => BurstIllumination::Dark,
    }
}

fn map_capture_stats(stats: FrameCaptureStats) -> CaptureStatsManifest {
    CaptureStatsManifest {
        exposure_time_100ns: stats.exposure_time_100ns,
        iso_speed: stats.iso_speed,
        sensor_framerate_num: stats.sensor_framerate_num,
        sensor_framerate_den: stats.sensor_framerate_den,
    }
}

fn mean_luma_u8(pixels: &[u8]) -> f64 {
    if pixels.is_empty() {
        return 0.0;
    }
    let sum: u64 = pixels.iter().map(|&p| u64::from(p)).sum();
    (sum as f64) / (pixels.len() as f64)
}

fn accumulate_chained_burst_frames(
    sub_bursts: &[Option<&StrobeBurstTelemetry>],
    primary_sub_burst: usize,
) -> AccumulatedBurst {
    struct Entry {
        timestamp_us: u64,
        sub_burst_index: u32,
        seq: usize,
        manifest: BurstFrameManifest,
        pixels: Vec<u8>,
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut seq = 0usize;
    let mut primary_gate_assigned = false;

    for (sub_idx, maybe_burst) in sub_bursts.iter().enumerate() {
        let Some(burst) = maybe_burst else {
            continue;
        };
        let sub_burst_index = u32::try_from(sub_idx).unwrap_or(u32::MAX);
        for (local_idx, frame) in burst.frames.iter().enumerate() {
            let timestamp_us = u64::try_from(frame.timestamp.micros()).unwrap_or(0);
            let is_primary_gate = sub_idx == primary_sub_burst
                && !primary_gate_assigned
                && (frame.is_gate_frame || local_idx == burst.gate_index);
            if is_primary_gate {
                primary_gate_assigned = true;
            }
            let manifest = BurstFrameManifest {
                index: 0,
                sub_burst_index,
                file: String::new(),
                illumination: map_illumination(frame.illumination),
                capture_stats: frame.capture_stats.map(map_capture_stats),
                timestamp_us,
                clock: timestamp_clock_to_str(frame.timestamp.clock()).to_string(),
                source: timestamp_source_to_str(frame.timestamp.source()).to_string(),
                stream_epoch: frame.timestamp.stream_epoch(),
                discontinuity: frame.timestamp.discontinuity(),
                mean_luma: mean_luma_u8(&frame.pixels),
                is_gate_frame: is_primary_gate,
            };
            entries.push(Entry {
                timestamp_us,
                sub_burst_index,
                seq,
                manifest,
                pixels: frame.pixels.clone(),
            });
            seq += 1;
        }
    }

    entries.sort_by(|a, b| {
        a.manifest
            .stream_epoch
            .cmp(&b.manifest.stream_epoch)
            .then_with(|| a.timestamp_us.cmp(&b.timestamp_us))
            .then_with(|| a.sub_burst_index.cmp(&b.sub_burst_index))
            .then_with(|| a.seq.cmp(&b.seq))
    });

    let mut manifests = Vec::with_capacity(entries.len());
    let mut pixels = Vec::with_capacity(entries.len());
    let mut gate_index = None;
    for (idx, mut entry) in entries.into_iter().enumerate() {
        entry.manifest.index = idx;
        entry.manifest.file = format!("{IR_BURST_DIR}/frame_{idx:02}.pgm");
        if entry.manifest.is_gate_frame {
            gate_index = Some(idx);
        }
        manifests.push(entry.manifest);
        pixels.push(entry.pixels);
    }

    AccumulatedBurst {
        manifests,
        pixels,
        gate_index,
    }
}

fn format_scalar_health_line(manifest: &TrialManifest) -> String {
    let lit_n = manifest
        .burst_frames
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Lit)
        .count();
    let dark_n = manifest
        .burst_frames
        .iter()
        .filter(|f| f.illumination == BurstIllumination::Dark)
        .count();
    let stats_present_n = manifest
        .burst_frames
        .iter()
        .filter(|f| f.capture_stats.is_some())
        .count();
    let white_level = match manifest.ir.white_level {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    let raw_snap_ok = manifest.raw_gate_snapshot.is_some();
    format!(
        "stratum={} trial={} roi={} lit_n={} dark_n={} stats_present_n={} white_level={} raw_snap_ok={} metadata_inverted={} rgb_ir_skew_ms={:.2} lit_mean={:.2} ambient_mean={:.2}",
        manifest.stratum.as_str(),
        manifest.trial_index,
        manifest.roi_phase.as_str(),
        lit_n,
        dark_n,
        stats_present_n,
        white_level,
        raw_snap_ok,
        manifest.ir.metadata_inverted,
        manifest.ir.rgb_ir_skew_ms,
        manifest.ir.lit_mean,
        manifest.ir.ambient_mean,
    )
}

fn format_utc_iso8601(secs_since_epoch: u64) -> String {
    let days = (secs_since_epoch / 86_400) as i64;
    let rem = secs_since_epoch % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y_base = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y_base + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_utc_iso8601(secs)
}

fn video_node_name(dev_path: &str) -> Option<String> {
    let resolved = fs::canonicalize(dev_path).unwrap_or_else(|_| PathBuf::from(dev_path));
    let name = resolved.file_name()?.to_str()?;
    let digits = name.strip_prefix("video")?;
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(name.to_string())
    } else {
        None
    }
}

fn read_sysfs_vid_pid(dev_path: &str) -> Option<String> {
    let node = video_node_name(dev_path)?;
    let sys_dev = Path::new("/sys/class/video4linux")
        .join(node)
        .join("device");
    let mut cur = fs::canonicalize(sys_dev).ok()?;
    for _ in 0..6 {
        if !cur.starts_with("/sys/devices") {
            break;
        }
        // Strictly read idVendor and idProduct only; never open serial/iSerial.
        let vid_path = cur.join("idVendor");
        let pid_path = cur.join("idProduct");
        if let (Ok(vid), Ok(pid)) = (fs::read_to_string(&vid_path), fs::read_to_string(&pid_path)) {
            let candidate = format!("{}:{}", vid.trim(), pid.trim());
            if let Ok(valid) = validate_vid_pid(&candidate) {
                return Some(valid);
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    None
}

fn read_sysfs_driver(dev_path: &str) -> String {
    let fallback = "uvcvideo".to_string();
    let Some(node) = video_node_name(dev_path) else {
        return fallback;
    };
    let link = Path::new("/sys/class/video4linux")
        .join(node)
        .join("device")
        .join("driver");
    let Ok(target) = fs::read_link(link) else {
        return fallback;
    };
    let Some(base) = target.file_name().and_then(|s| s.to_str()) else {
        return fallback;
    };
    sanitize_tag(base, "driver").unwrap_or(fallback)
}

fn read_kernel_osrelease() -> String {
    let Ok(raw) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return "unknown".to_string();
    };
    let Some(tok) = raw.split_whitespace().next() else {
        return "unknown".to_string();
    };
    sanitize_tag(tok, "kernel").unwrap_or_else(|_| "unknown".to_string())
}

fn read_git_sha() -> String {
    let Ok(output) = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
    else {
        return "unknown".to_string();
    };
    if !output.status.success() {
        return "unknown".to_string();
    }
    let Ok(text) = String::from_utf8(output.stdout) else {
        return "unknown".to_string();
    };
    let trimmed = text.trim();
    if (4..=40).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        "unknown".to_string()
    }
}

fn next_trial_start_index(stratum_dir: &Path) -> u32 {
    let Ok(entries) = fs::read_dir(stratum_dir) else {
        return 1;
    };
    let mut max_idx = 0u32;
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("trial_") else {
            continue;
        };
        let digits = rest.split('_').next().unwrap_or("");
        if let Ok(idx) = digits.parse::<u32>() {
            max_idx = max_idx.max(idx);
        }
    }
    max_idx.saturating_add(1)
}

struct TrialCaptureInput<'a> {
    args: &'a CliArgs,
    campaign_t0: Instant,
    trial_index: u32,
    roi_phase: RoiPhase,
    roi_apply_outcome: Option<&'a str>,
    rgb: &'a Frame,
    ir: &'a Frame,
    primary_stats: &'a IrCaptureStats,
    extra_stats: &'a [IrCaptureStats],
}

fn build_trial_bundle_data(input: &TrialCaptureInput<'_>) -> (TrialManifest, Vec<Vec<u8>>) {
    let args = input.args;
    let rgb = input.rgb;
    let ir = input.ir;
    let primary_stats = input.primary_stats;
    let extra_stats = input.extra_stats;

    let mut burst_refs: Vec<Option<&StrobeBurstTelemetry>> =
        Vec::with_capacity(1 + extra_stats.len());
    burst_refs.push(primary_stats.strobe_burst.as_ref());
    for extra in extra_stats {
        burst_refs.push(extra.strobe_burst.as_ref());
    }
    let accumulated = accumulate_chained_burst_frames(&burst_refs, 0);

    let capture_start_offset_us = u64::try_from(
        rgb.captured
            .start
            .saturating_duration_since(input.campaign_t0)
            .as_micros(),
    )
    .unwrap_or(u64::MAX);
    let capture_end_offset_us = u64::try_from(
        rgb.captured
            .end
            .saturating_duration_since(input.campaign_t0)
            .as_micros(),
    )
    .unwrap_or(u64::MAX);
    let rgb_ir_skew_ms = rgb.captured.gap_to(ir.captured).as_secs_f64() * 1e3;

    let raw_gate_snapshot = primary_stats
        .raw_frame_snapshot
        .as_ref()
        .map(|snap| RawSnapshotMeta {
            pixel: snap.pixel,
            width: snap.width,
            height: snap.height,
            stride_bytes: snap.stride_bytes,
            byte_len: snap.payload.len(),
            sha256_prefix_hex: sha256_prefix_hex(&snap.payload),
        });

    let camera_classified_frames = primary_stats.camera_classified_frames
        + extra_stats
            .iter()
            .map(|s| s.camera_classified_frames)
            .sum::<usize>();
    let camera_lit_frames = primary_stats.camera_lit_frames
        + extra_stats
            .iter()
            .map(|s| s.camera_lit_frames)
            .sum::<usize>();
    let metadata_inverted = primary_stats.illumination_metadata_inverted
        || extra_stats.iter().any(|s| s.illumination_metadata_inverted);
    let ambient_observed =
        primary_stats.ambient_observed || extra_stats.iter().any(|s| s.ambient_observed);
    let chained_bursts = u32::try_from(1 + extra_stats.len()).unwrap_or(u32::MAX);

    let manifest = TrialManifest {
        schema: BUNDLE_SCHEMA_V1.to_string(),
        stratum: args.stratum,
        trial_index: input.trial_index,
        roi_phase: input.roi_phase,
        roi_apply_outcome: input.roi_apply_outcome.map(ToString::to_string),
        chained_bursts,
        crf_meta: args.crf_meta.clone(),
        mode: args.mode,
        rgb: RgbFrameManifest {
            width: rgb.width,
            height: rgb.height,
            sensor_rotation: rgb.sensor_rotation(),
            capture_start_offset_us,
            capture_end_offset_us,
        },
        ir: IrFrameManifest {
            width: ir.width,
            height: ir.height,
            sensor_rotation: ir.sensor_rotation(),
            ir_metadata_crop: ir_metadata_crop_to_str(ir.ir_metadata_crop()),
            ir_wire_pixel_format: primary_stats.ir_wire_pixel_format,
            white_level: primary_stats.white_level,
            grey16_shift: primary_stats.grey16_shift,
            metadata_inverted,
            ambient_observed,
            camera_classified_frames,
            camera_lit_frames,
            gate_index: accumulated.gate_index,
            lit_mean: primary_stats.lit_mean,
            ambient_mean: primary_stats.ambient_mean,
            rgb_ir_skew_ms,
        },
        raw_gate_snapshot,
        burst_frames: accumulated.manifests,
    };

    (manifest, accumulated.pixels)
}

fn write_and_report_trial(
    trial_dir: &Path,
    manifest: &TrialManifest,
    rgb: &Frame,
    ir: &Frame,
    burst_pixels: &[Vec<u8>],
    primary_stats: &IrCaptureStats,
) -> Result<(), String> {
    let burst_refs: Vec<&[u8]> = burst_pixels.iter().map(Vec::as_slice).collect();
    let raw_bytes = primary_stats
        .raw_frame_snapshot
        .as_ref()
        .map(|s| s.payload.as_slice());
    bundle_writer::write_trial_bundle(
        trial_dir,
        manifest,
        &rgb.data,
        &ir.data,
        &burst_refs,
        raw_bytes,
    )?;
    println!("{}", format_scalar_health_line(manifest));
    Ok(())
}

fn detect_ir_face_norm_bbox(
    detector: &mut Detector,
    ir: &Frame,
) -> Result<Option<[f32; 4]>, String> {
    if ir.width == 0 || ir.height == 0 {
        return Ok(None);
    }
    let mut rgb3 = Vec::with_capacity(ir.data.len().saturating_mul(3));
    for &p in &ir.data {
        rgb3.push(p);
        rgb3.push(p);
        rgb3.push(p);
    }
    let view = RgbView {
        data: &rgb3,
        width: ir.width,
        height: ir.height,
    };
    let detections = detector
        .detect(&view)
        .map_err(|e| format!("YuNet IR detection failed: {e}"))?;
    let best = detections
        .into_iter()
        .filter(detection_is_finite)
        .max_by(|a, b| a.score.total_cmp(&b.score));
    let Some(det) = best else {
        return Ok(None);
    };
    let w = ir.width as f32;
    let h = ir.height as f32;
    let x0 = (det.bbox[0] / w).clamp(0.0, 1.0);
    let y0 = (det.bbox[1] / h).clamp(0.0, 1.0);
    let x1 = (det.bbox[2] / w).clamp(0.0, 1.0);
    let y1 = (det.bbox[3] / h).clamp(0.0, 1.0);
    if !x0.is_finite()
        || !y0.is_finite()
        || !x1.is_finite()
        || !y1.is_finite()
        || x0 >= x1
        || y0 >= y1
    {
        return Ok(None);
    }
    Ok(Some([x0, y0, x1, y1]))
}

fn should_settle_after_roi_apply(outcome: RoiApplyOutcome) -> bool {
    outcome == RoiApplyOutcome::Applied
}

fn pre_trial_roi_phase(outcome: Option<RoiApplyOutcome>) -> RoiPhase {
    if outcome.is_some_and(should_settle_after_roi_apply) {
        RoiPhase::PreSettle
    } else {
        RoiPhase::None
    }
}

fn roi_apply_outcome_label(outcome: RoiApplyOutcome) -> String {
    match outcome {
        RoiApplyOutcome::Applied => "applied".to_string(),
        RoiApplyOutcome::Disabled => "disabled".to_string(),
        RoiApplyOutcome::Unsupported => "unsupported".to_string(),
        RoiApplyOutcome::Rejected => "rejected".to_string(),
        RoiApplyOutcome::Contended => "contended".to_string(),
        RoiApplyOutcome::CircuitBroken(reason) => format!("circuit_broken:{reason}"),
    }
}

fn sequential_roi_settle_deadline(t_ir_open: Instant, now: Instant) -> Option<Instant> {
    let settle_deadline = t_ir_open
        .checked_add(SEQUENTIAL_IR_BUDGET.saturating_sub(SEQUENTIAL_POST_BURST_HEADROOM))?;
    (now < settle_deadline).then_some(settle_deadline)
}

fn capture_concurrent_trial(
    args: &CliArgs,
    out_dir: &Path,
    campaign_t0: Instant,
    trial_index: u32,
    detector: Option<&mut Detector>,
) -> Result<(), String> {
    let operation = lease::acquire_camera_operation(
        &[args.rgb.as_str(), args.ir.as_str()],
        lease::CameraOperationKind::Diagnostics,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("pair lease failed: {e}"))?;
    let rgb_cam = operation
        .open_rgb(&args.rgb)
        .map_err(|e| format!("RGB camera open failed: {e}"))?;
    let ir_cam = operation
        .open_ir(&args.ir)
        .map_err(|e| format!("IR camera open failed: {e}"))?;
    let control = CaptureControl::with_progress(no_progress());
    let mut rgb_session = rgb_cam
        .session_with_control(&control)
        .map_err(|e| format!("RGB pair session start failed: {e}"))?;
    let mut ir_session = ir_cam
        .session_for_pair_with_control(&control)
        .map_err(|e| format!("IR pair session start failed: {e}"))?;

    struct PendingWrite {
        dir_name: String,
        roi_phase: RoiPhase,
        roi_apply_outcome: Option<String>,
        rgb: Frame,
        ir: Frame,
        primary_stats: IrCaptureStats,
        extra_stats: Vec<IrCaptureStats>,
    }

    let captured = (|| -> Result<Vec<PendingWrite>, String> {
        establish_pair_rate(&mut rgb_session, &mut ir_session)
            .map_err(|e| format!("pair rate establishment failed: {e}"))?;

        let (rgb_res, ir_res) = capture_pair_with(
            &mut rgb_session,
            &mut ir_session,
            |rgb| rgb.denoised(),
            |ir| ir.capture_with_stats(),
        );
        let rgb_frame = rgb_res.map_err(|e| format!("RGB capture failed: {e}"))?;
        let (ir_frame, primary_stats) = ir_res.map_err(|e| format!("IR capture failed: {e}"))?;

        if args.ir_roi {
            let maybe_bbox = match detector {
                Some(det) => detect_ir_face_norm_bbox(det, &ir_frame)?,
                None => None,
            };
            let mut writes = vec![PendingWrite {
                dir_name: format!("trial_{trial_index:03}"),
                roi_phase: RoiPhase::None,
                roi_apply_outcome: None,
                rgb: rgb_frame,
                ir: ir_frame,
                primary_stats,
                extra_stats: Vec::new(),
            }];

            if let Some(norm_bbox) = maybe_bbox {
                let outcome = ir_session.apply_face_roi(norm_bbox);
                println!("roi_apply={outcome:?}");
                let outcome_label = roi_apply_outcome_label(outcome);
                let pre_phase = pre_trial_roi_phase(Some(outcome));
                writes[0].roi_phase = pre_phase;
                writes[0].roi_apply_outcome = Some(outcome_label.clone());
                if pre_phase == RoiPhase::PreSettle {
                    writes[0].dir_name = format!("trial_{trial_index:03}_pre");
                }
                if should_settle_after_roi_apply(outcome) {
                    let settle = drain_pair_for_roi_settle(
                        &mut rgb_session,
                        &mut ir_session,
                        Instant::now() + CONCURRENT_ROI_SETTLE_BUDGET,
                    )
                    .map_err(|e| format!("concurrent ROI settle drain failed: {e}"))?;
                    println!(
                        "roi_settle ir_frames={} lit_frames={} rgb_frames={}",
                        settle.ir_frames, settle.lit_frames, settle.rgb_frames
                    );

                    let (post_rgb_res, post_ir_res) = capture_pair_with(
                        &mut rgb_session,
                        &mut ir_session,
                        |rgb| rgb.denoised(),
                        |ir| ir.capture_with_stats(),
                    );
                    let post_rgb =
                        post_rgb_res.map_err(|e| format!("post-settle RGB capture failed: {e}"))?;
                    let (post_ir, post_primary_stats) =
                        post_ir_res.map_err(|e| format!("post-settle IR capture failed: {e}"))?;

                    let mut extra_stats = Vec::new();
                    for _ in 1..args.chained_bursts {
                        let (extra_rgb, extra_ir) = capture_pair_with(
                            &mut rgb_session,
                            &mut ir_session,
                            |rgb| rgb.denoised(),
                            |ir| ir.capture_with_stats(),
                        );
                        let _ = extra_rgb
                            .map_err(|e| format!("chained post-settle RGB capture failed: {e}"))?;
                        let (_frame, stats) = extra_ir
                            .map_err(|e| format!("chained post-settle IR capture failed: {e}"))?;
                        extra_stats.push(stats);
                    }
                    writes.push(PendingWrite {
                        dir_name: format!("trial_{trial_index:03}_post"),
                        roi_phase: RoiPhase::PostSettle,
                        roi_apply_outcome: Some(outcome_label),
                        rgb: post_rgb,
                        ir: post_ir,
                        primary_stats: post_primary_stats,
                        extra_stats,
                    });
                } else {
                    println!("roi_applied=false roi_outcome={outcome:?} skipping_post_settle=true");
                }
            } else {
                println!("roi_face_detected=false skipping_post_settle=true");
            }
            Ok(writes)
        } else {
            let mut extra_stats = Vec::new();
            for _ in 1..args.chained_bursts {
                let (extra_rgb, extra_ir) = capture_pair_with(
                    &mut rgb_session,
                    &mut ir_session,
                    |rgb| rgb.denoised(),
                    |ir| ir.capture_with_stats(),
                );
                let _ =
                    extra_rgb.map_err(|e| format!("chained concurrent RGB capture failed: {e}"))?;
                let (_frame, stats) =
                    extra_ir.map_err(|e| format!("chained concurrent IR capture failed: {e}"))?;
                extra_stats.push(stats);
            }
            Ok(vec![PendingWrite {
                dir_name: format!("trial_{trial_index:03}"),
                roi_phase: RoiPhase::None,
                roi_apply_outcome: None,
                rgb: rgb_frame,
                ir: ir_frame,
                primary_stats,
                extra_stats,
            }])
        }
    })();

    // ADR-0027 release order: drop RGB before IR on both success and error,
    // and perform disk writes only after live streams are closed.
    drop(rgb_session);
    drop(ir_session);

    let stratum_dir = out_dir.join(args.stratum.as_str());
    for item in captured? {
        let (manifest, burst_pixels) = build_trial_bundle_data(&TrialCaptureInput {
            args,
            campaign_t0,
            trial_index,
            roi_phase: item.roi_phase,
            roi_apply_outcome: item.roi_apply_outcome.as_deref(),
            rgb: &item.rgb,
            ir: &item.ir,
            primary_stats: &item.primary_stats,
            extra_stats: &item.extra_stats,
        });
        write_and_report_trial(
            &stratum_dir.join(&item.dir_name),
            &manifest,
            &item.rgb,
            &item.ir,
            &burst_pixels,
            &item.primary_stats,
        )?;
    }
    Ok(())
}

/// Classify an optional post-primary capture or ROI settle operation under
/// `SEQUENTIAL_IR_BUDGET`: `Error::DeadlineExpired` cleanly truncates optional
/// work (`Ok(None)`) so completed captures are still written to disk, whereas
/// all other camera errors propagate.
fn classify_optional_burst_result<T>(
    res: irlume_common::Result<T>,
    context: &str,
) -> Result<Option<T>, String> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(irlume_common::Error::DeadlineExpired) => Ok(None),
        Err(other) => Err(format!("{context}: {other}")),
    }
}

fn capture_sequential_trial(
    args: &CliArgs,
    out_dir: &Path,
    campaign_t0: Instant,
    trial_index: u32,
    detector: Option<&mut Detector>,
) -> Result<(), String> {
    // Complete RGB capture and teardown before opening IR.
    let rgb_frame = capture_rgb_denoised(&args.rgb)
        .map_err(|e| format!("sequential RGB capture failed: {e}"))?;

    let ir_cam = IrCamera::open(&args.ir).map_err(|e| format!("IR camera open failed: {e}"))?;
    // Start timing BEFORE session_with_control() because IrSessionStartup::Fixed
    // enables the emitter and runs warm-up/rate-fill frames before returning.
    // Binding CaptureControl::with_deadline enforces SEQUENTIAL_IR_BUDGET across
    // startup warm-up and every subsequent capture on the session.
    let t_ir_open = Instant::now();
    let ir_control = CaptureControl::with_progress(no_progress())
        .with_deadline(Some(t_ir_open + SEQUENTIAL_IR_BUDGET));
    let mut ir_session = ir_cam
        .session_with_control(&ir_control)
        .map_err(|e| format!("IR session start failed: {e}"))?;
    let stratum_dir = out_dir.join(args.stratum.as_str());

    if args.ir_roi {
        let (ir_pre_frame, pre_stats) = ir_session
            .capture_with_stats()
            .map_err(|e| format!("sequential pre-settle IR capture failed: {e}"))?;

        let mut post_capture: Option<(Frame, IrCaptureStats, Vec<IrCaptureStats>)> = None;
        let mut pre_roi_phase = RoiPhase::None;
        let mut roi_apply_outcome: Option<String> = None;

        // Check remaining sequential IR budget before running synchronous ROI
        // detection (and again immediately after detection, before applying
        // ROI) so a slow detector cannot leave the IR emitter on for extra
        // control/settle/capture steps past SEQUENTIAL_IR_BUDGET.
        if sequential_roi_settle_deadline(t_ir_open, Instant::now()).is_none() {
            println!("roi_detect_budget_exhausted=true skipping_post_settle=true");
        } else {
            let maybe_bbox = match detector {
                Some(det) => detect_ir_face_norm_bbox(det, &ir_pre_frame)?,
                None => None,
            };

            if let Some(norm_bbox) = maybe_bbox {
                if sequential_roi_settle_deadline(t_ir_open, Instant::now()).is_none() {
                    println!("roi_post_detect_budget_exhausted=true skipping_post_settle=true");
                } else {
                    let outcome = ir_session.apply_face_roi(norm_bbox);
                    println!("roi_apply={outcome:?}");
                    roi_apply_outcome = Some(roi_apply_outcome_label(outcome));
                    pre_roi_phase = pre_trial_roi_phase(Some(outcome));
                    if should_settle_after_roi_apply(outcome) {
                        if let Some(settle_deadline) =
                            sequential_roi_settle_deadline(t_ir_open, Instant::now())
                        {
                            if let Some(settle) = classify_optional_burst_result(
                                ir_session.drain_for_roi_settle(settle_deadline),
                                "sequential IR ROI settle drain failed",
                            )? {
                                println!(
                                    "roi_settle ir_frames={} lit_frames={} rgb_frames={}",
                                    settle.ir_frames, settle.lit_frames, settle.rgb_frames
                                );

                                if t_ir_open.elapsed() >= SEQUENTIAL_IR_BUDGET {
                                    println!(
                                        "roi_post_settle_budget_exhausted=true skipping_post_settle=true"
                                    );
                                } else if let Some((ir_post_frame, post_primary_stats)) =
                                    classify_optional_burst_result(
                                        ir_session.capture_with_stats(),
                                        "sequential post-settle IR capture failed",
                                    )?
                                {
                                    let mut extra_stats = Vec::new();
                                    for _ in 1..args.chained_bursts {
                                        if t_ir_open.elapsed() >= SEQUENTIAL_IR_BUDGET {
                                            break;
                                        }
                                        let Some((_frame, stats)) = classify_optional_burst_result(
                                            ir_session.capture_with_stats(),
                                            "chained sequential post-settle IR capture failed",
                                        )?
                                        else {
                                            break;
                                        };
                                        extra_stats.push(stats);
                                    }
                                    post_capture =
                                        Some((ir_post_frame, post_primary_stats, extra_stats));
                                } else {
                                    println!(
                                        "roi_post_settle_deadline_expired=true skipping_post_settle=true"
                                    );
                                }
                            } else {
                                println!(
                                    "roi_settle_deadline_expired=true skipping_post_settle=true"
                                );
                            }
                        } else {
                            println!("roi_settle_budget_exhausted=true skipping_post_settle=true");
                        }
                    } else {
                        println!(
                            "roi_applied=false roi_outcome={outcome:?} skipping_post_settle=true"
                        );
                    }
                }
            } else {
                println!("roi_face_detected=false skipping_post_settle=true");
            }
        }

        // Tear down IR stream (and restore ROI via RAII) before any disk I/O so
        // ASUS's ~6 s emitter eye-safety cliff is never approached.
        drop(ir_session);
        drop(ir_cam);

        let (pre_manifest, pre_pixels) = build_trial_bundle_data(&TrialCaptureInput {
            args,
            campaign_t0,
            trial_index,
            roi_phase: pre_roi_phase,
            roi_apply_outcome: roi_apply_outcome.as_deref(),
            rgb: &rgb_frame,
            ir: &ir_pre_frame,
            primary_stats: &pre_stats,
            extra_stats: &[],
        });
        let pre_dir_name = if pre_roi_phase == RoiPhase::PreSettle {
            format!("trial_{trial_index:03}_pre")
        } else {
            format!("trial_{trial_index:03}")
        };
        write_and_report_trial(
            &stratum_dir.join(pre_dir_name),
            &pre_manifest,
            &rgb_frame,
            &ir_pre_frame,
            &pre_pixels,
            &pre_stats,
        )?;

        if let Some((ir_post_frame, post_primary_stats, extra_stats)) = post_capture {
            let (post_manifest, post_pixels) = build_trial_bundle_data(&TrialCaptureInput {
                args,
                campaign_t0,
                trial_index,
                roi_phase: RoiPhase::PostSettle,
                roi_apply_outcome: roi_apply_outcome.as_deref(),
                rgb: &rgb_frame,
                ir: &ir_post_frame,
                primary_stats: &post_primary_stats,
                extra_stats: &extra_stats,
            });
            write_and_report_trial(
                &stratum_dir.join(format!("trial_{trial_index:03}_post")),
                &post_manifest,
                &rgb_frame,
                &ir_post_frame,
                &post_pixels,
                &post_primary_stats,
            )?;
        }
    } else {
        let (ir_frame, primary_stats) = ir_session
            .capture_with_stats()
            .map_err(|e| format!("sequential IR capture failed: {e}"))?;
        let mut extra_stats = Vec::new();
        for _ in 1..args.chained_bursts {
            if t_ir_open.elapsed() >= SEQUENTIAL_IR_BUDGET {
                break;
            }
            let Some((_frame, stats)) = classify_optional_burst_result(
                ir_session.capture_with_stats(),
                "chained sequential IR capture failed",
            )?
            else {
                break;
            };
            extra_stats.push(stats);
        }
        drop(ir_session);
        drop(ir_cam);

        let (manifest, burst_pixels) = build_trial_bundle_data(&TrialCaptureInput {
            args,
            campaign_t0,
            trial_index,
            roi_phase: RoiPhase::None,
            roi_apply_outcome: None,
            rgb: &rgb_frame,
            ir: &ir_frame,
            primary_stats: &primary_stats,
            extra_stats: &extra_stats,
        });
        write_and_report_trial(
            &stratum_dir.join(format!("trial_{trial_index:03}")),
            &manifest,
            &rgb_frame,
            &ir_frame,
            &burst_pixels,
            &primary_stats,
        )?;
    }

    Ok(())
}

fn prompt_operator(stratum: Stratum, step: u32, total: u32) -> Result<InteractiveCommand, String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    loop {
        write!(
            stdout,
            "[stratum={} trial={}/{}] Type READY, SKIP, or ABORT: ",
            stratum.as_str(),
            step,
            total
        )
        .map_err(|e| format!("failed to write interactive prompt: {e}"))?;
        stdout
            .flush()
            .map_err(|e| format!("failed to flush interactive prompt: {e}"))?;
        let mut line = String::new();
        let read = stdin
            .read_line(&mut line)
            .map_err(|e| format!("failed to read operator input: {e}"))?;
        if read == 0 {
            return Ok(InteractiveCommand::Abort);
        }
        match parse_interactive_command(&line) {
            Ok(cmd) => return Ok(cmd),
            Err(msg) => eprintln!("{msg}"),
        }
    }
}

fn print_usage() {
    println!(
        "Usage: IRLUME_PHASE2_SHADOW_TELEMETRY=1 phase2_hw_capture \\\n\
         \x20 --rgb <dev> --ir <dev> --mode <concurrent|sequential> \\\n\
         \x20 --camera-tag <tag> --out-dir <mode-0700-local-dir> \\\n\
         \x20 --stratum <stratum> --trials <N> \\\n\
         \x20 [--chained-bursts <K>] [--interactive] [--vid-pid <hhhh:hhhh>] \\\n\
         \x20 [--ir-roi <off|on> --models <dir>] \\\n\
         \x20 [--crf-method <strobe_superposition|greyscale_chart|manual_exposure>] \\\n\
         \x20 [--crf-step-label <label>] [--crf-patch-reflectances <r1,r2,...>] \\\n\
         \x20 [--crf-manual-exposure-100ns <u64>]"
    );
}

fn ensure_or_validate_campaign_manifest(
    out_dir: &Path,
    expected: &CampaignManifest,
) -> Result<(), String> {
    let campaign_path = out_dir.join(CAMPAIGN_FILE);
    if campaign_path.exists() {
        let existing = bundle_reader::read_campaign_manifest(out_dir)?;
        if existing.camera_tag != expected.camera_tag {
            return Err(format!(
                "existing {CAMPAIGN_FILE} camera_tag '{}' disagrees with requested '{}'",
                existing.camera_tag, expected.camera_tag
            ));
        }
        if existing.vid_pid != expected.vid_pid {
            return Err(format!(
                "existing {CAMPAIGN_FILE} vid_pid '{}' disagrees with resolved '{}'",
                existing.vid_pid, expected.vid_pid
            ));
        }
        if existing.mode != expected.mode {
            return Err(format!(
                "existing {CAMPAIGN_FILE} mode '{}' disagrees with requested '{}'",
                existing.mode.as_str(),
                expected.mode.as_str()
            ));
        }
        return Ok(());
    }
    bundle_writer::write_campaign_manifest(out_dir, expected)
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }

    let env_val = std::env::var("IRLUME_PHASE2_SHADOW_TELEMETRY").ok();
    require_shadow_telemetry_env(env_val.as_deref())?;

    let args = parse_cli_args(&raw_args)?;
    let out_dir = validate_local_private_dir(&args.out_dir, true)?;

    let vid_pid = args
        .vid_pid
        .clone()
        .or_else(|| read_sysfs_vid_pid(&args.ir))
        .or_else(|| read_sysfs_vid_pid(&args.rgb))
        .unwrap_or_else(|| "0000:0000".to_string());
    let campaign = CampaignManifest {
        schema: BUNDLE_SCHEMA_V1.to_string(),
        camera_tag: args.camera_tag.clone(),
        vid_pid,
        driver: read_sysfs_driver(&args.ir),
        kernel: read_kernel_osrelease(),
        mode: args.mode,
        git_sha: read_git_sha(),
        created_utc: now_utc_iso8601(),
    };
    ensure_or_validate_campaign_manifest(&out_dir, &campaign)?;

    let mut detector = if args.ir_roi {
        let models_dir = args
            .models
            .as_ref()
            .ok_or_else(|| "--ir-roi on requires --models <dir>".to_string())?;
        let yunet_path = models_dir.join("face_detection_yunet_2023mar.onnx");
        let yunet_str = yunet_path
            .to_str()
            .ok_or_else(|| "YuNet model path is not valid UTF-8".to_string())?;
        Some(
            Detector::load_from_file(yunet_str)
                .map_err(|e| format!("failed to load YuNet detector: {e}"))?,
        )
    } else {
        None
    };

    let campaign_t0 = Instant::now();
    let start_idx = next_trial_start_index(&out_dir.join(args.stratum.as_str()));

    for offset in 0..args.trials {
        let trial_index = start_idx.saturating_add(offset);
        if args.interactive {
            match prompt_operator(args.stratum, offset + 1, args.trials)? {
                InteractiveCommand::Ready => {}
                InteractiveCommand::Skip => {
                    println!(
                        "stratum={} trial={} status=skipped",
                        args.stratum.as_str(),
                        trial_index
                    );
                    continue;
                }
                InteractiveCommand::Abort => {
                    println!(
                        "stratum={} trial={} status=aborted",
                        args.stratum.as_str(),
                        trial_index
                    );
                    break;
                }
            }
        }

        match args.mode {
            CaptureMode::Concurrent => capture_concurrent_trial(
                &args,
                &out_dir,
                campaign_t0,
                trial_index,
                detector.as_mut(),
            )?,
            CaptureMode::Sequential => capture_sequential_trial(
                &args,
                &out_dir,
                campaign_t0,
                trial_index,
                detector.as_mut(),
            )?,
        }
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("phase2_hw_capture error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use irlume_camera::compute_oriented_bright_plateau_mask;
    use irlume_camera::flat_cross::{RawIrFrameSnapshot, RawIrPixelFormat};
    use irlume_camera::frame_provenance::{TimestampClock, TimestampSource, TimestampTracker};
    use irlume_camera::ir_metadata::{FrameCaptureStats, Illumination};
    use irlume_camera::sensor_mount::SensorRotation;
    use irlume_camera::{StrobeBurstFrame, StrobeBurstTelemetry};
    use irlume_vision::radiometry::BurstIllumination;

    use crate::bundle_reader::{load_campaign_trials, read_trial_bundle};
    use crate::bundle_writer::{write_campaign_manifest, write_trial_bundle};
    use crate::phase2_hw_common::{
        find_mount_fstype, is_forbidden_fstype, is_forbidden_path_prefix, sha256_prefix_hex,
        validate_local_private_dir, BurstFrameManifest, CampaignManifest, CaptureMode,
        CaptureStatsManifest, CrfMethod, CrfSweepMeta, IrFrameManifest, RawSnapshotMeta,
        RgbFrameManifest, RoiPhase, Stratum, TrialManifest, BUNDLE_SCHEMA_V1, CAMPAIGN_FILE,
        IR_BURST_DIR, IR_GATE_FILE, IR_RAW_GATE_FILE, MANIFEST_FILE, RGB_FILE,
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
                .join(format!("irlume-phase2-hw-capture-test-{label}-{pid}-{seq}"));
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

    fn make_raw_snapshot(
        raw_w: u32,
        raw_h: u32,
        pixel: RawIrPixelFormat,
        pad_bytes: usize,
    ) -> RawIrFrameSnapshot {
        let min_row = match pixel {
            RawIrPixelFormat::Grey8 | RawIrPixelFormat::Nv12Luma => raw_w as usize,
            RawIrPixelFormat::Grey16 | RawIrPixelFormat::YuyvLuma => (raw_w as usize) * 2,
            RawIrPixelFormat::MjpgLuma => unreachable!(),
        };
        let stride_bytes = min_row + pad_bytes;
        let mut payload = vec![0xA5u8; stride_bytes * (raw_h as usize)];
        for y in 0..raw_h as usize {
            for x in 0..raw_w as usize {
                let is_plateau = (4..12).contains(&y) && (6..18).contains(&x);
                let luma: u8 = if is_plateau {
                    235
                } else {
                    40_u8.wrapping_add(((x * 13 + y * 7) % 80) as u8)
                };
                let row = y * stride_bytes;
                match pixel {
                    RawIrPixelFormat::Grey8 | RawIrPixelFormat::Nv12Luma => {
                        payload[row + x] = luma;
                    }
                    RawIrPixelFormat::YuyvLuma => {
                        payload[row + x * 2] = luma;
                        payload[row + x * 2 + 1] = 128;
                    }
                    RawIrPixelFormat::Grey16 => {
                        let val10: u16 = if is_plateau {
                            1023
                        } else {
                            u16::from(luma) * 4
                        };
                        let le = val10.to_le_bytes();
                        payload[row + x * 2] = le[0];
                        payload[row + x * 2 + 1] = le[1];
                    }
                    RawIrPixelFormat::MjpgLuma => unreachable!(),
                }
            }
        }
        RawIrFrameSnapshot {
            payload,
            pixel,
            width: raw_w,
            height: raw_h,
            stride_bytes,
        }
    }

    #[test]
    fn local_private_dir_validator_rejects_symlinks_wide_perms_bare_tmp_and_remote_mounts() {
        let mountinfo = "\
44 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
80 44 0:51 / /home/u/pCloudDrive rw,nosuid,nodev - fuse.pcloud pCloud.fs rw
81 44 0:52 / /home/u/My\\040Drive rw,nosuid,nodev - fuse.rclone remote: rw
82 44 0:53 / /srv/share rw,relatime - nfs4 10.0.0.1:/export rw
83 44 0:54 / /srv/smb rw,relatime - smb3 //10.0.0.2/share rw
84 44 0:55 / /mnt/nas rw,relatime - cifs //10.0.0.3/nas rw
85 44 0:56 / /home/u/stacked rw,relatime - ext4 /dev/sda1 rw
86 85 0:57 / /home/u/stacked rw,nosuid,nodev - fuse.sshfs host:/dir rw
87 44 0:58 / /home/u/Tab\\011And\\134Slash rw,nosuid - davfs https://example.invalid/dav rw
";

        assert_eq!(
            find_mount_fstype(Path::new("/home/u/Tab\tAnd\\Slash/x"), mountinfo).as_deref(),
            Some("davfs")
        );

        assert_eq!(
            find_mount_fstype(Path::new("/home/u/local/bundle"), mountinfo).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/home/u/pCloudDrive/sub"), mountinfo).as_deref(),
            Some("fuse.pcloud")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/home/u/pCloudDrive2/sub"), mountinfo).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/home/u/My Drive/sub"), mountinfo).as_deref(),
            Some("fuse.rclone")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/srv/share/a/b"), mountinfo).as_deref(),
            Some("nfs4")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/srv/smb/a"), mountinfo).as_deref(),
            Some("smb3")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/mnt/nas/a"), mountinfo).as_deref(),
            Some("cifs")
        );
        assert_eq!(
            find_mount_fstype(Path::new("/home/u/stacked/a"), mountinfo).as_deref(),
            Some("fuse.sshfs")
        );

        for forbidden in [
            "fuse",
            "fuse.pcloud",
            "fuse.sshfs",
            "fuse.rclone",
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "9p",
            "afs",
            "davfs",
        ] {
            assert!(
                is_forbidden_fstype(forbidden),
                "expected forbidden fstype: {forbidden}"
            );
        }
        for allowed in ["ext4", "btrfs", "xfs", "tmpfs"] {
            assert!(
                !is_forbidden_fstype(allowed),
                "expected allowed fstype: {allowed}"
            );
        }

        for bad_path in ["/mnt", "/mnt/usb", "/media", "/media/disk", "/tmp"] {
            assert!(
                is_forbidden_path_prefix(Path::new(bad_path)),
                "expected forbidden prefix: {bad_path}"
            );
        }
        for good_path in [
            "/tmp/irlume-0700-sub",
            "/home/u/.local/share/irlume-hw-qual/c1",
            "/mnt-local/work",
        ] {
            assert!(
                !is_forbidden_path_prefix(Path::new(good_path)),
                "expected allowed prefix: {good_path}"
            );
        }

        let root = PrivateTempDir::new("validator");
        let accepted = validate_local_private_dir(root.path(), false)
            .expect("existing 0700 tempdir must be accepted");
        assert_eq!(accepted, fs::canonicalize(root.path()).expect("canon root"));

        let nested = root.path().join("campaign").join("sub");
        assert!(
            validate_local_private_dir(&nested, false).is_err(),
            "missing dir must fail when create_if_missing=false"
        );
        let created = validate_local_private_dir(&nested, true)
            .expect("missing nested child must be created with 0700");
        assert_eq!(
            fs::symlink_metadata(&created).expect("meta").mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(root.path().join("campaign"))
                .expect("parent meta")
                .mode()
                & 0o777,
            0o700
        );

        let wide_dir = root.path().join("wide_0755");
        DirBuilder::new()
            .mode(0o755)
            .create(&wide_dir)
            .expect("create wide dir");
        fs::set_permissions(&wide_dir, Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(
            validate_local_private_dir(&wide_dir, true).is_err(),
            "0755 dir must be refused"
        );

        let link_path = root.path().join("link_to_0700");
        std::os::unix::fs::symlink(&created, &link_path).expect("create symlink");
        assert!(
            validate_local_private_dir(&link_path, true).is_err(),
            "symlink leaf pointing to 0700 dir must be refused"
        );
        assert!(
            validate_local_private_dir(&link_path.join("child"), true).is_err(),
            "child under symlinked parent must be refused"
        );

        assert!(
            validate_local_private_dir(Path::new("/tmp"), true).is_err(),
            "bare /tmp must be refused"
        );
    }

    #[test]
    fn bundle_v1_round_trip_preserves_all_formats_rotations_padded_strides_and_empty_burst() {
        let root = PrivateTempDir::new("roundtrip");
        let campaign_dir = validate_local_private_dir(&root.path().join("c1"), true)
            .expect("create private campaign dir");

        let campaign = CampaignManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            camera_tag: "nexigo_n930w".to_string(),
            vid_pid: "3443:c803".to_string(),
            driver: "uvcvideo".to_string(),
            kernel: "6.15.0-arch1-1".to_string(),
            mode: CaptureMode::Concurrent,
            git_sha: "04007498".to_string(),
            created_utc: "2026-12-28T06:00:00Z".to_string(),
        };
        write_campaign_manifest(&campaign_dir, &campaign).expect("write campaign.json");
        let camp_meta =
            fs::symlink_metadata(campaign_dir.join(CAMPAIGN_FILE)).expect("campaign.json meta");
        assert_eq!(camp_meta.mode() & 0o077, 0);

        struct Case {
            stratum: Stratum,
            dir_name: &'static str,
            trial_index: u32,
            roi_phase: RoiPhase,
            pixel: RawIrPixelFormat,
            rotation: SensorRotation,
            pad: usize,
            white_level: Option<u8>,
            grey16_shift: Option<u32>,
            empty_burst: bool,
        }

        let cases = [
            Case {
                stratum: Stratum::CrfChart,
                dir_name: "trial_001",
                trial_index: 1,
                roi_phase: RoiPhase::None,
                pixel: RawIrPixelFormat::Grey8,
                rotation: SensorRotation::Deg0,
                pad: 0,
                white_level: Some(255),
                grey16_shift: None,
                empty_burst: false,
            },
            Case {
                stratum: Stratum::CloseWashout,
                dir_name: "trial_001_pre",
                trial_index: 1,
                roi_phase: RoiPhase::PreSettle,
                pixel: RawIrPixelFormat::Grey16,
                rotation: SensorRotation::Deg90,
                pad: 12,
                white_level: None,
                grey16_shift: Some(2),
                empty_burst: false,
            },
            Case {
                stratum: Stratum::CloseWashout,
                dir_name: "trial_001_post",
                trial_index: 1,
                roi_phase: RoiPhase::PostSettle,
                pixel: RawIrPixelFormat::YuyvLuma,
                rotation: SensorRotation::Deg180,
                pad: 8,
                white_level: Some(235),
                grey16_shift: None,
                empty_burst: false,
            },
            Case {
                stratum: Stratum::BonafideFrontal,
                dir_name: "trial_002",
                trial_index: 2,
                roi_phase: RoiPhase::None,
                pixel: RawIrPixelFormat::Nv12Luma,
                rotation: SensorRotation::Deg270,
                pad: 16,
                white_level: None,
                grey16_shift: None,
                empty_burst: false,
            },
            Case {
                stratum: Stratum::AeSync,
                dir_name: "trial_003",
                trial_index: 3,
                roi_phase: RoiPhase::None,
                pixel: RawIrPixelFormat::Grey8,
                rotation: SensorRotation::Deg0,
                pad: 4,
                white_level: Some(255),
                grey16_shift: None,
                empty_burst: true,
            },
        ];

        let mut expected_snapshots: Vec<(PathBuf, RawIrFrameSnapshot, SensorRotation, u32, u32)> =
            Vec::new();
        let mut first_trial_dir = None;

        for c in &cases {
            let raw_w = 24u32;
            let raw_h = 16u32;
            let (ir_w, ir_h) = c.rotation.oriented_dims(raw_w, raw_h);
            let (rgb_w, rgb_h) = c.rotation.oriented_dims(20, 14);
            let raw_snap = make_raw_snapshot(raw_w, raw_h, c.pixel, c.pad);

            let mut rgb = vec![0u8; (rgb_w * rgb_h * 3) as usize];
            for (idx, b) in rgb.iter_mut().enumerate() {
                *b = if idx == 0 {
                    b' '
                } else {
                    ((idx * 29 + 11) % 256) as u8
                };
            }
            let mut ir_gate = vec![0u8; (ir_w * ir_h) as usize];
            for (idx, b) in ir_gate.iter_mut().enumerate() {
                *b = if idx == 0 {
                    b'\n'
                } else {
                    ((idx * 17 + 5) % 256) as u8
                };
            }

            let (burst_manifests, burst_bufs, gate_index, metadata_inverted, ambient_observed) =
                if c.empty_burst {
                    (Vec::new(), Vec::new(), None, true, false)
                } else {
                    let b0 = ir_gate.clone();
                    let b1: Vec<u8> = ir_gate.iter().map(|v| v.saturating_sub(30)).collect();
                    let manifests = vec![
                        BurstFrameManifest {
                            index: 0,
                            sub_burst_index: 0,
                            file: format!("{IR_BURST_DIR}/frame_00.pgm"),
                            illumination: BurstIllumination::Lit,
                            capture_stats: Some(CaptureStatsManifest {
                                exposure_time_100ns: Some(12_000),
                                iso_speed: Some(200),
                                sensor_framerate_num: Some(15),
                                sensor_framerate_den: Some(1),
                            }),
                            timestamp_us: 1_000_000,
                            clock: "Monotonic".to_string(),
                            source: "EndOfFrame".to_string(),
                            stream_epoch: 1,
                            discontinuity: false,
                            mean_luma: 118.5,
                            is_gate_frame: true,
                        },
                        BurstFrameManifest {
                            index: 1,
                            sub_burst_index: 0,
                            file: format!("{IR_BURST_DIR}/frame_01.pgm"),
                            illumination: BurstIllumination::Dark,
                            capture_stats: Some(CaptureStatsManifest {
                                exposure_time_100ns: Some(12_000),
                                iso_speed: Some(200),
                                sensor_framerate_num: Some(15),
                                sensor_framerate_den: Some(1),
                            }),
                            timestamp_us: 1_066_667,
                            clock: "Monotonic".to_string(),
                            source: "EndOfFrame".to_string(),
                            stream_epoch: 1,
                            discontinuity: false,
                            mean_luma: 22.25,
                            is_gate_frame: false,
                        },
                    ];
                    (manifests, vec![b0, b1], Some(0), false, true)
                };

            let crf_meta = if c.stratum == Stratum::CrfChart {
                Some(CrfSweepMeta {
                    method: CrfMethod::GreyscaleChart,
                    step_label: "chart_indoor".to_string(),
                    patch_reflectances: Some(vec![0.10, 0.35, 0.65, 0.90]),
                    patch_boxes_norm: Some(vec![
                        [0.185, 0.35, 0.29, 0.65],
                        [0.36, 0.35, 0.465, 0.65],
                        [0.535, 0.35, 0.64, 0.65],
                        [0.71, 0.35, 0.815, 0.65],
                    ]),
                    manual_exposure_100ns: None,
                })
            } else {
                None
            };

            let manifest = TrialManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                stratum: c.stratum,
                trial_index: c.trial_index,
                roi_phase: c.roi_phase,
                roi_apply_outcome: None,
                chained_bursts: 1,
                crf_meta,
                mode: CaptureMode::Concurrent,
                rgb: RgbFrameManifest {
                    width: rgb_w,
                    height: rgb_h,
                    sensor_rotation: c.rotation,
                    capture_start_offset_us: 100,
                    capture_end_offset_us: 450,
                },
                ir: IrFrameManifest {
                    width: ir_w,
                    height: ir_h,
                    sensor_rotation: c.rotation,
                    ir_metadata_crop: "none".to_string(),
                    ir_wire_pixel_format: c.pixel,
                    white_level: c.white_level,
                    grey16_shift: c.grey16_shift,
                    metadata_inverted,
                    ambient_observed,
                    camera_classified_frames: burst_manifests.len(),
                    camera_lit_frames: usize::from(!c.empty_burst),
                    gate_index,
                    lit_mean: 118.5,
                    ambient_mean: 22.25,
                    rgb_ir_skew_ms: 1.5,
                },
                raw_gate_snapshot: Some(RawSnapshotMeta {
                    pixel: raw_snap.pixel,
                    width: raw_snap.width,
                    height: raw_snap.height,
                    stride_bytes: raw_snap.stride_bytes,
                    byte_len: raw_snap.payload.len(),
                    sha256_prefix_hex: sha256_prefix_hex(&raw_snap.payload),
                }),
                burst_frames: burst_manifests,
            };

            let trial_dir = campaign_dir.join(c.stratum.as_str()).join(c.dir_name);
            let burst_refs: Vec<&[u8]> = burst_bufs.iter().map(Vec::as_slice).collect();
            write_trial_bundle(
                &trial_dir,
                &manifest,
                &rgb,
                &ir_gate,
                &burst_refs,
                Some(&raw_snap.payload),
            )
            .expect("write trial bundle");

            for rel in [RGB_FILE, IR_GATE_FILE, IR_RAW_GATE_FILE, MANIFEST_FILE] {
                let m = fs::symlink_metadata(trial_dir.join(rel)).expect("file meta");
                assert_eq!(m.mode() & 0o077, 0, "expected mode 0600 on {rel}");
            }
            if !c.empty_burst {
                let m = fs::symlink_metadata(trial_dir.join(IR_BURST_DIR).join("frame_00.pgm"))
                    .expect("burst file meta");
                assert_eq!(m.mode() & 0o077, 0, "expected mode 0600 on burst frame");
            }

            let loaded = read_trial_bundle(&trial_dir).expect("read back single trial bundle");
            assert_eq!(loaded.trial_dir_name, c.dir_name);
            assert_eq!(loaded.manifest, manifest);
            assert_eq!(loaded.rgb, rgb);
            assert_eq!(loaded.ir_gate, ir_gate);
            assert_eq!(loaded.burst_pixels, burst_bufs);
            assert_eq!(loaded.raw_gate.as_ref(), Some(&raw_snap));

            if first_trial_dir.is_none() {
                first_trial_dir = Some(trial_dir.clone());
            }
            expected_snapshots.push((trial_dir, raw_snap, c.rotation, ir_w, ir_h));
        }

        let (loaded_campaign, loaded_trials) =
            load_campaign_trials(&campaign_dir).expect("load full campaign");
        assert_eq!(loaded_campaign, campaign);
        assert_eq!(loaded_trials.len(), cases.len());
        assert_eq!(
            next_trial_start_index(&campaign_dir.join(Stratum::CloseWashout.as_str())),
            2
        );
        assert_eq!(
            next_trial_start_index(&campaign_dir.join(Stratum::BonafideFrontal.as_str())),
            3
        );
        assert_eq!(
            next_trial_start_index(&campaign_dir.join(Stratum::Sunlight.as_str())),
            1
        );

        // Verify bit-identical upright plateau masks after round-trip across all formats & rotations.
        for (trial_dir, orig_snap, rot, ir_w, ir_h) in &expected_snapshots {
            let loaded = read_trial_bundle(trial_dir).expect("reload for plateau mask parity");
            let loaded_snap = loaded.raw_gate.as_ref().expect("raw_gate present");
            let face_bbox = [2.0_f32, 2.0_f32, (*ir_w - 2) as f32, (*ir_h - 2) as f32];
            let m_orig =
                compute_oriented_bright_plateau_mask(orig_snap, *rot, *ir_w, *ir_h, &face_bbox);
            let m_loaded =
                compute_oriented_bright_plateau_mask(loaded_snap, *rot, *ir_w, *ir_h, &face_bbox);
            assert!(m_orig.is_some());
            assert_eq!(m_orig, m_loaded);
        }

        // Tampering 1 byte in ir_raw_gate.bin must fail sha256_prefix_hex verification.
        let tamper_dir = first_trial_dir.expect("first trial dir");
        let raw_path = tamper_dir.join(IR_RAW_GATE_FILE);
        let mut raw_bytes = fs::read(&raw_path).expect("read raw bin");
        raw_bytes[0] ^= 0xFF;
        fs::write(&raw_path, &raw_bytes).expect("write tampered raw bin");
        assert!(
            read_trial_bundle(&tamper_dir).is_err(),
            "tampered raw bin must fail sha256 check"
        );

        // Truncating ir_raw_gate.bin must fail cleanly without panic.
        raw_bytes.truncate(10);
        fs::write(&raw_path, &raw_bytes).expect("write truncated raw bin");
        assert!(
            read_trial_bundle(&tamper_dir).is_err(),
            "truncated raw bin must fail cleanly"
        );

        // PGM header comments must parse cleanly; corrupted raw stride must fail cleanly.
        let second_trial_dir = &expected_snapshots[1].0;
        let orig_loaded = read_trial_bundle(second_trial_dir).expect("read second trial");
        let mut commented_pgm = format!(
            "P5\n# header comment line\n{} {} # inline dims\n255\n",
            orig_loaded.manifest.ir.width, orig_loaded.manifest.ir.height
        )
        .into_bytes();
        commented_pgm.extend_from_slice(&orig_loaded.ir_gate);
        fs::write(second_trial_dir.join(IR_GATE_FILE), &commented_pgm)
            .expect("write commented pgm");
        let reloaded_commented =
            read_trial_bundle(second_trial_dir).expect("commented PGM header must parse");
        assert_eq!(reloaded_commented.ir_gate, orig_loaded.ir_gate);

        let manifest_path = second_trial_dir.join(MANIFEST_FILE);
        let manifest_text = fs::read_to_string(&manifest_path).expect("read manifest.json");
        // Legacy pre-fix manifests omitting "roi_apply_outcome" must load as None,
        // while non-string "roi_apply_outcome" values must fail closed.
        let mut legacy_val: serde_json::Value =
            serde_json::from_str(&manifest_text).expect("parse manifest json");
        legacy_val
            .as_object_mut()
            .expect("manifest object")
            .remove("roi_apply_outcome");
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&legacy_val).expect("serialize legacy manifest"),
        )
        .expect("write legacy manifest");
        let reloaded_legacy =
            read_trial_bundle(second_trial_dir).expect("legacy manifest without roi_apply_outcome");
        assert_eq!(reloaded_legacy.manifest.roi_apply_outcome, None);

        let mut bad_outcome_val = legacy_val;
        bad_outcome_val
            .as_object_mut()
            .expect("manifest object")
            .insert("roi_apply_outcome".to_string(), serde_json::json!(42));
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&bad_outcome_val).expect("serialize bad outcome manifest"),
        )
        .expect("write bad outcome manifest");
        assert!(
            read_trial_bundle(second_trial_dir).is_err(),
            "non-string roi_apply_outcome must fail closed"
        );
        fs::write(&manifest_path, &manifest_text).expect("restore valid manifest");

        let bad_stride = manifest_text.replace(
            &format!(
                "\"stride_bytes\": {}",
                orig_loaded
                    .manifest
                    .raw_gate_snapshot
                    .as_ref()
                    .expect("raw meta")
                    .stride_bytes
            ),
            "\"stride_bytes\": 4",
        );
        fs::write(&manifest_path, bad_stride).expect("write bad stride manifest");
        assert!(
            read_trial_bundle(second_trial_dir).is_err(),
            "undersized stride_bytes must fail cleanly without panic"
        );
    }

    #[test]
    fn capture_cli_env_guard_chained_defaults_and_interactive_parser() {
        assert!(require_shadow_telemetry_env(None).is_err());
        assert!(require_shadow_telemetry_env(Some("0")).is_err());
        assert!(require_shadow_telemetry_env(Some("1")).is_ok());

        let all_strata = [
            ("crf_strobe", Stratum::CrfStrobe, 1u32),
            ("crf_chart", Stratum::CrfChart, 1),
            ("crf_manual", Stratum::CrfManual, 1),
            ("ae_sync", Stratum::AeSync, 5),
            ("enroll_pool", Stratum::EnrollPool, 1),
            ("bonafide_frontal", Stratum::BonafideFrontal, 1),
            ("bonafide_pose", Stratum::BonafidePose, 1),
            ("bonafide_dist", Stratum::BonafideDist, 1),
            ("bonafide_glasses", Stratum::BonafideGlasses, 1),
            ("bonafide_dark", Stratum::BonafideDark, 1),
            ("bonafide_window", Stratum::BonafideWindow, 1),
            ("vinyl_flat", Stratum::VinylFlat, 1),
            ("vinyl_tilt", Stratum::VinylTilt, 1),
            ("vinyl_curved", Stratum::VinylCurved, 1),
            ("vinyl_cotton", Stratum::VinylCotton, 1),
            ("vinyl_tripod", Stratum::VinylTripod, 1),
            ("print_matte", Stratum::PrintMatte, 1),
            ("phone_oled", Stratum::PhoneOled, 1),
            ("phone_lcd", Stratum::PhoneLcd, 1),
            ("cutout", Stratum::Cutout, 1),
            ("moving", Stratum::Moving, 3),
            ("sunlight", Stratum::Sunlight, 1),
            ("close_washout", Stratum::CloseWashout, 1),
            ("window_backlight", Stratum::WindowBacklight, 1),
        ];
        assert_eq!(all_strata.len(), 24);
        for (name, expected_stratum, expected_chained) in all_strata {
            assert_eq!(Stratum::from_str(name), Ok(expected_stratum));
            assert_eq!(expected_stratum.as_str(), name);
            let parsed = parse_cli_args([
                "phase2_hw_capture",
                "--rgb",
                "/dev/video0",
                "--ir",
                "/dev/video2",
                "--mode",
                "concurrent",
                "--camera-tag",
                "nexigo_n930w",
                "--out-dir",
                "/tmp/irlume-test-out",
                "--stratum",
                name,
                "--trials",
                "2",
            ])
            .expect("parse valid CLI args");
            assert_eq!(parsed.stratum, expected_stratum);
            assert_eq!(parsed.chained_bursts, expected_chained);
        }

        for (name, expected_method) in [
            ("strobe_superposition", CrfMethod::StrobeSuperposition),
            ("greyscale_chart", CrfMethod::GreyscaleChart),
            ("manual_exposure", CrfMethod::ManualExposure),
        ] {
            assert_eq!(CrfMethod::from_str(name), Ok(expected_method));
            let parsed = parse_cli_args([
                "phase2_hw_capture",
                "--rgb",
                "/dev/video0",
                "--ir",
                "/dev/video2",
                "--mode",
                "sequential",
                "--camera-tag",
                "asus_ux5406s",
                "--out-dir",
                "/tmp/irlume-test-out",
                "--stratum",
                "crf_chart",
                "--trials",
                "1",
                "--crf-method",
                name,
                "--crf-step-label",
                "lvl1",
                "--crf-patch-reflectances",
                "0.1,0.3,0.6,0.9",
                "--crf-manual-exposure-100ns",
                "15000",
                "--vid-pid",
                "3277:0059",
            ])
            .expect("parse CRF CLI args");
            let meta = parsed.crf_meta.expect("crf_meta present");
            assert_eq!(meta.method, expected_method);
            let boxes = meta.patch_boxes_norm.expect("patch_boxes_norm generated");
            assert_eq!(boxes.len(), 4);
            for b in &boxes {
                assert!(b[0] >= 0.15 && b[2] <= 0.85 && b[0] < b[2]);
                assert!((b[1] - 0.35).abs() < 1e-6);
                assert!((b[3] - 0.65).abs() < 1e-6);
            }
            for pair in boxes.windows(2) {
                assert!(pair[0][2] < pair[1][0]);
            }
        }

        // Reject --chained-bursts 0.
        assert!(parse_cli_args([
            "phase2_hw_capture",
            "--rgb",
            "/dev/video0",
            "--ir",
            "/dev/video2",
            "--mode",
            "concurrent",
            "--camera-tag",
            "nexigo_n930w",
            "--out-dir",
            "/tmp/irlume-test-out",
            "--stratum",
            "ae_sync",
            "--trials",
            "1",
            "--chained-bursts",
            "0",
        ])
        .is_err());

        // Reject --ir-roi on without --models.
        assert!(parse_cli_args([
            "phase2_hw_capture",
            "--rgb",
            "/dev/video0",
            "--ir",
            "/dev/video2",
            "--mode",
            "sequential",
            "--camera-tag",
            "asus_ux5406s",
            "--out-dir",
            "/tmp/irlume-test-out",
            "--stratum",
            "close_washout",
            "--trials",
            "1",
            "--ir-roi",
            "on",
        ])
        .is_err());

        // Reject malformed --vid-pid.
        assert!(validate_vid_pid("SN12345678").is_err());
        assert_eq!(validate_vid_pid("3443:C803"), Ok("3443:c803".to_string()));
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_709_208_000), "2024-02-29T12:00:00Z");

        // Interactive command parser.
        assert_eq!(
            parse_interactive_command("READY"),
            Ok(InteractiveCommand::Ready)
        );
        assert_eq!(
            parse_interactive_command("SKIP\n"),
            Ok(InteractiveCommand::Skip)
        );
        assert_eq!(
            parse_interactive_command("  ABORT  "),
            Ok(InteractiveCommand::Abort)
        );
        assert!(parse_interactive_command("UNKNOWN").is_err());
        assert!(parse_interactive_command("ready").is_err());

        // Chained burst accumulator with K = 3 sub-bursts.
        let mut tracker = TimestampTracker::new();
        let make_sub = |tracker: &mut TimestampTracker, base_us: i64, luma_lit: u8| {
            let t0 = tracker
                .observe(
                    base_us,
                    TimestampClock::Monotonic,
                    TimestampSource::EndOfFrame,
                )
                .expect("obs t0");
            let t1 = tracker
                .observe(
                    base_us + 66_667,
                    TimestampClock::Monotonic,
                    TimestampSource::EndOfFrame,
                )
                .expect("obs t1");
            StrobeBurstTelemetry {
                frames: vec![
                    StrobeBurstFrame {
                        pixels: vec![luma_lit; 16],
                        illumination: Illumination::Lit,
                        capture_stats: Some(FrameCaptureStats {
                            exposure_time_100ns: Some(10_000),
                            iso_speed: Some(100),
                            sensor_framerate_num: Some(15),
                            sensor_framerate_den: Some(1),
                        }),
                        timestamp: t0,
                        is_gate_frame: true,
                    },
                    StrobeBurstFrame {
                        pixels: vec![20; 16],
                        illumination: Illumination::Dark,
                        capture_stats: None,
                        timestamp: t1,
                        is_gate_frame: false,
                    },
                ],
                gate_index: 0,
            }
        };
        let b0 = make_sub(&mut tracker, 1_000_000, 120);
        let b1 = make_sub(&mut tracker, 1_200_000, 130);
        let b2 = make_sub(&mut tracker, 1_400_000, 140);
        let merged = accumulate_chained_burst_frames(&[Some(&b0), Some(&b1), Some(&b2)], 0);
        assert_eq!(merged.manifests.len(), 6);
        assert_eq!(merged.pixels.len(), 6);
        assert_eq!(merged.gate_index, Some(0));
        let sub_indices: Vec<u32> = merged.manifests.iter().map(|m| m.sub_burst_index).collect();
        assert_eq!(sub_indices, vec![0, 0, 1, 1, 2, 2]);
        for pair in merged.manifests.windows(2) {
            assert!(pair[0].timestamp_us <= pair[1].timestamp_us);
        }
        let gate_count = merged.manifests.iter().filter(|m| m.is_gate_frame).count();
        assert_eq!(gate_count, 1);
        assert!(merged.manifests[0].is_gate_frame);

        let empty_merged = accumulate_chained_burst_frames(&[None, None, None], 0);
        assert!(empty_merged.manifests.is_empty());
        assert!(empty_merged.pixels.is_empty());
        assert_eq!(empty_merged.gate_index, None);

        // Scalar health line check.
        let sample_manifest = TrialManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            stratum: Stratum::BonafideFrontal,
            trial_index: 1,
            roi_phase: RoiPhase::None,
            roi_apply_outcome: None,
            chained_bursts: 3,
            crf_meta: None,
            mode: CaptureMode::Concurrent,
            rgb: RgbFrameManifest {
                width: 640,
                height: 480,
                sensor_rotation: SensorRotation::Deg0,
                capture_start_offset_us: 10,
                capture_end_offset_us: 20,
            },
            ir: IrFrameManifest {
                width: 640,
                height: 400,
                sensor_rotation: SensorRotation::Deg0,
                ir_metadata_crop: "none".to_string(),
                ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                white_level: Some(255),
                grey16_shift: None,
                metadata_inverted: false,
                ambient_observed: true,
                camera_classified_frames: 6,
                camera_lit_frames: 3,
                gate_index: merged.gate_index,
                lit_mean: 120.0,
                ambient_mean: 20.0,
                rgb_ir_skew_ms: 0.75,
            },
            raw_gate_snapshot: Some(RawSnapshotMeta {
                pixel: RawIrPixelFormat::Grey8,
                width: 640,
                height: 400,
                stride_bytes: 640,
                byte_len: 256_000,
                sha256_prefix_hex: "0123456789abcdef".to_string(),
            }),
            burst_frames: merged.manifests,
        };
        let line = format_scalar_health_line(&sample_manifest);
        for field in [
            "lit_n=3",
            "dark_n=3",
            "stats_present_n=3",
            "white_level=255",
            "raw_snap_ok=true",
            "metadata_inverted=false",
            "rgb_ir_skew_ms=0.75",
            "lit_mean=120.00",
            "ambient_mean=20.00",
        ] {
            assert!(
                line.contains(field),
                "health line missing '{field}': {line}"
            );
        }
        assert!(!line.contains("/dev/"));
        assert!(!line.contains("serial"));
    }

    #[test]
    fn roi_apply_gate_and_sequential_settle_headroom_contracts() {
        // Only RoiApplyOutcome::Applied authorizes ROI settle draining and post_settle recording.
        assert!(should_settle_after_roi_apply(RoiApplyOutcome::Applied));
        assert_eq!(
            pre_trial_roi_phase(Some(RoiApplyOutcome::Applied)),
            RoiPhase::PreSettle
        );
        assert_eq!(pre_trial_roi_phase(None), RoiPhase::None);
        for non_applied in [
            RoiApplyOutcome::Disabled,
            RoiApplyOutcome::Unsupported,
            RoiApplyOutcome::Rejected,
            RoiApplyOutcome::Contended,
            RoiApplyOutcome::CircuitBroken("test"),
        ] {
            assert!(
                !should_settle_after_roi_apply(non_applied),
                "non-Applied outcome must skip settle and post_settle: {non_applied:?}"
            );
            assert_eq!(
                pre_trial_roi_phase(Some(non_applied)),
                RoiPhase::None,
                "non-Applied outcome must keep pre-trial roi_phase as None: {non_applied:?}"
            );
        }

        // Sequential settle deadline reserves SEQUENTIAL_POST_BURST_HEADROOM (1000 ms) inside
        // SEQUENTIAL_IR_BUDGET (3500 ms) -> cap at t_ir_open + 2500 ms.
        let t0 = Instant::now();
        let expected_cap = t0 + Duration::from_millis(2500);
        assert_eq!(
            sequential_roi_settle_deadline(t0, t0 + Duration::from_millis(1200)),
            Some(expected_cap)
        );
        assert_eq!(
            sequential_roi_settle_deadline(t0, t0 + Duration::from_millis(2499)),
            Some(expected_cap)
        );
        assert_eq!(
            sequential_roi_settle_deadline(t0, t0 + Duration::from_millis(2500)),
            None
        );
        assert_eq!(
            sequential_roi_settle_deadline(t0, t0 + Duration::from_millis(3200)),
            None
        );

        // video_node_name rejects bare "video" and resolves persistent V4L2 symlinks.
        assert_eq!(video_node_name("/dev/video0").as_deref(), Some("video0"));
        assert_eq!(video_node_name("/dev/video"), None);
        assert_eq!(video_node_name("/dev/videoX"), None);
        let root = PrivateTempDir::new("v4l-symlink");
        let fake_node = root.path().join("video2");
        fs::write(&fake_node, b"").expect("create fake node file");
        let by_id_link = root.path().join("usb-Camera-video-index0");
        std::os::unix::fs::symlink(&fake_node, &by_id_link).expect("create by-id symlink");
        assert_eq!(
            video_node_name(by_id_link.to_str().expect("utf8 path")).as_deref(),
            Some("video2")
        );

        // Multi-epoch chained bursts sort by stream_epoch ahead of timestamp_us.
        let mut tracker = TimestampTracker::new();
        let t_e0 = tracker
            .observe(
                5_000_000,
                TimestampClock::Monotonic,
                TimestampSource::EndOfFrame,
            )
            .expect("obs epoch 0");
        tracker.begin_new_epoch().expect("bump epoch");
        let t_e1 = tracker
            .observe(
                100_000,
                TimestampClock::Monotonic,
                TimestampSource::EndOfFrame,
            )
            .expect("obs epoch 1");
        let b_e1 = StrobeBurstTelemetry {
            frames: vec![StrobeBurstFrame {
                pixels: vec![90; 4],
                illumination: Illumination::Lit,
                capture_stats: None,
                timestamp: t_e1,
                is_gate_frame: true,
            }],
            gate_index: 0,
        };
        let b_e0 = StrobeBurstTelemetry {
            frames: vec![StrobeBurstFrame {
                pixels: vec![80; 4],
                illumination: Illumination::Dark,
                capture_stats: None,
                timestamp: t_e0,
                is_gate_frame: false,
            }],
            gate_index: 0,
        };
        let ordered = accumulate_chained_burst_frames(&[Some(&b_e1), Some(&b_e0)], 0);
        assert_eq!(ordered.manifests.len(), 2);
        assert_eq!(ordered.manifests[0].stream_epoch, 0);
        assert_eq!(ordered.manifests[1].stream_epoch, 1);
        assert_eq!(ordered.gate_index, Some(1));

        // Reader rejects symlinked files and duplicate burst frame paths.
        let bundle_dir = root.path().join("trial_001");
        let rgb = vec![10u8; 4 * 4 * 3];
        let ir = vec![20u8; 4 * 4];
        let manifest = TrialManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            stratum: Stratum::BonafideFrontal,
            trial_index: 1,
            roi_phase: RoiPhase::None,
            roi_apply_outcome: None,
            chained_bursts: 1,
            crf_meta: None,
            mode: CaptureMode::Sequential,
            rgb: RgbFrameManifest {
                width: 4,
                height: 4,
                sensor_rotation: SensorRotation::Deg0,
                capture_start_offset_us: 0,
                capture_end_offset_us: 10,
            },
            ir: IrFrameManifest {
                width: 4,
                height: 4,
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
                lit_mean: 20.0,
                ambient_mean: 10.0,
                rgb_ir_skew_ms: 0.0,
            },
            raw_gate_snapshot: None,
            burst_frames: vec![
                BurstFrameManifest {
                    index: 0,
                    sub_burst_index: 0,
                    file: format!("{IR_BURST_DIR}/frame_00.pgm"),
                    illumination: BurstIllumination::Lit,
                    capture_stats: None,
                    timestamp_us: 100,
                    clock: "Monotonic".to_string(),
                    source: "EndOfFrame".to_string(),
                    stream_epoch: 0,
                    discontinuity: false,
                    mean_luma: 20.0,
                    is_gate_frame: true,
                },
                BurstFrameManifest {
                    index: 1,
                    sub_burst_index: 0,
                    file: format!("{IR_BURST_DIR}/frame_01.pgm"),
                    illumination: BurstIllumination::Dark,
                    capture_stats: None,
                    timestamp_us: 200,
                    clock: "Monotonic".to_string(),
                    source: "EndOfFrame".to_string(),
                    stream_epoch: 0,
                    discontinuity: false,
                    mean_luma: 10.0,
                    is_gate_frame: false,
                },
            ],
        };
        write_trial_bundle(
            &bundle_dir,
            &manifest,
            &rgb,
            &ir,
            &[ir.as_slice(), ir.as_slice()],
            None,
        )
        .expect("write baseline trial");

        // Duplicate burst file in manifest.json must be rejected by reader.
        let m_path = bundle_dir.join(MANIFEST_FILE);
        let orig_manifest = fs::read_to_string(&m_path).expect("read manifest");
        let dup_manifest = orig_manifest.replace("frame_01.pgm", "frame_00.pgm");
        fs::write(&m_path, &dup_manifest).expect("write dup manifest");
        assert!(
            read_trial_bundle(&bundle_dir).is_err(),
            "reader must reject duplicate burst frame paths"
        );
        fs::write(&m_path, &orig_manifest).expect("restore manifest");

        // Symlinked rgb.ppm must be rejected by reader.
        let real_rgb = root.path().join("external.ppm");
        fs::copy(bundle_dir.join(RGB_FILE), &real_rgb).expect("copy rgb");
        fs::remove_file(bundle_dir.join(RGB_FILE)).expect("remove rgb");
        std::os::unix::fs::symlink(&real_rgb, bundle_dir.join(RGB_FILE)).expect("symlink rgb");
        assert!(
            read_trial_bundle(&bundle_dir).is_err(),
            "reader must reject symlinked rgb.ppm"
        );
    }

    #[test]
    fn existing_campaign_validation_and_reader_reject_incompatible_appends() {
        let root = PrivateTempDir::new("campaign-compat");
        let mk_campaign =
            |tag: &str, vp: &str, mode: CaptureMode, created: &str| CampaignManifest {
                schema: BUNDLE_SCHEMA_V1.to_string(),
                camera_tag: tag.to_string(),
                vid_pid: vp.to_string(),
                driver: "uvcvideo".to_string(),
                kernel: "6.12.0".to_string(),
                mode,
                git_sha: "deadbeef".to_string(),
                created_utc: created.to_string(),
            };
        ensure_or_validate_campaign_manifest(
            root.path(),
            &mk_campaign(
                "cam_alpha",
                "046d:085e",
                CaptureMode::Concurrent,
                "2026-12-28T00:00:00Z",
            ),
        )
        .expect("create initial campaign manifest");

        // Matching identity succeeds without clobbering existing metadata.
        ensure_or_validate_campaign_manifest(
            root.path(),
            &mk_campaign(
                "cam_alpha",
                "046d:085e",
                CaptureMode::Concurrent,
                "2026-12-29T00:00:00Z",
            ),
        )
        .expect("compatible append must succeed");
        let persisted =
            bundle_reader::read_campaign_manifest(root.path()).expect("read persisted campaign");
        assert_eq!(persisted.created_utc, "2026-12-28T00:00:00Z");

        // Mismatched camera_tag, vid_pid, or mode must fail closed.
        for (tag, vp, mode, label) in [
            (
                "cam_beta",
                "046d:085e",
                CaptureMode::Concurrent,
                "camera_tag",
            ),
            ("cam_alpha", "3277:0059", CaptureMode::Concurrent, "vid_pid"),
            ("cam_alpha", "046d:085e", CaptureMode::Sequential, "mode"),
        ] {
            assert!(
                ensure_or_validate_campaign_manifest(
                    root.path(),
                    &mk_campaign(tag, vp, mode, "2026-12-29T00:00:00Z"),
                )
                .is_err(),
                "expected mismatch rejection for {label}"
            );
        }

        // load_campaign_trials must also reject a trial whose mode disagrees
        // with campaign.json, and write_trial_bundle must refuse overwriting
        // an existing trial directory.
        let bundle_dir = root
            .path()
            .join(Stratum::EnrollPool.as_str())
            .join("trial_000");
        let rgb = vec![120u8; 4 * 4 * 3];
        let ir = vec![80u8; 4 * 4];
        let manifest = TrialManifest {
            schema: BUNDLE_SCHEMA_V1.to_string(),
            stratum: Stratum::EnrollPool,
            trial_index: 0,
            roi_phase: RoiPhase::None,
            roi_apply_outcome: None,
            chained_bursts: 1,
            crf_meta: None,
            mode: CaptureMode::Sequential,
            rgb: RgbFrameManifest {
                width: 4,
                height: 4,
                sensor_rotation: SensorRotation::Deg0,
                capture_start_offset_us: 0,
                capture_end_offset_us: 10,
            },
            ir: IrFrameManifest {
                width: 4,
                height: 4,
                sensor_rotation: SensorRotation::Deg0,
                ir_metadata_crop: "none".to_string(),
                ir_wire_pixel_format: RawIrPixelFormat::Grey8,
                white_level: Some(255),
                grey16_shift: None,
                metadata_inverted: false,
                ambient_observed: true,
                camera_classified_frames: 1,
                camera_lit_frames: 1,
                gate_index: Some(0),
                lit_mean: 80.0,
                ambient_mean: 10.0,
                rgb_ir_skew_ms: 0.0,
            },
            raw_gate_snapshot: None,
            burst_frames: vec![BurstFrameManifest {
                index: 0,
                sub_burst_index: 0,
                file: format!("{IR_BURST_DIR}/frame_00.pgm"),
                illumination: BurstIllumination::Lit,
                capture_stats: None,
                timestamp_us: 100,
                clock: "Monotonic".to_string(),
                source: "EndOfFrame".to_string(),
                stream_epoch: 0,
                discontinuity: false,
                mean_luma: 80.0,
                is_gate_frame: true,
            }],
        };
        write_trial_bundle(&bundle_dir, &manifest, &rgb, &ir, &[ir.as_slice()], None)
            .expect("write mismatched-mode trial");

        // Writing a second time to the same trial_dir must fail without
        // modifying existing files.
        let orig_rgb = fs::read(bundle_dir.join(RGB_FILE)).expect("read original rgb.ppm");
        let alt_rgb = vec![10u8; 4 * 4 * 3];
        let dup_err = write_trial_bundle(
            &bundle_dir,
            &manifest,
            &alt_rgb,
            &ir,
            &[ir.as_slice()],
            None,
        )
        .expect_err("write_trial_bundle must refuse existing trial directory");
        assert!(
            dup_err.contains("refusing to overwrite existing trial directory"),
            "unexpected overwrite error: {dup_err}"
        );
        assert_eq!(
            fs::read(bundle_dir.join(RGB_FILE)).expect("re-read rgb.ppm"),
            orig_rgb,
            "existing trial payload must remain untouched on overwrite refusal"
        );

        let err = load_campaign_trials(root.path())
            .expect_err("load_campaign_trials must reject trial/campaign mode mismatch");
        assert!(
            err.contains("disagrees with campaign mode"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn optional_burst_classifier_preserves_completed_captures_on_deadline_and_slow_detection_skips_roi(
    ) {
        assert_eq!(
            classify_optional_burst_result::<u32>(Ok(42), "ctx"),
            Ok(Some(42))
        );
        assert_eq!(
            classify_optional_burst_result::<u32>(
                Err(irlume_common::Error::DeadlineExpired),
                "ctx"
            ),
            Ok(None),
            "DeadlineExpired during optional chained/post-settle burst must truncate cleanly"
        );
        let hw_err = classify_optional_burst_result::<u32>(
            Err(irlume_common::Error::Hardware("bus reset".into())),
            "chained sequential IR capture failed",
        )
        .expect_err("non-deadline hardware errors must still propagate");
        assert!(hw_err.contains("chained sequential IR capture failed"));
        assert!(hw_err.contains("bus reset"));

        // Simulated slow detection consuming the remaining sequential IR budget
        // leaves no ROI settle headroom, causing post-detection ROI apply/settle
        // and post-settle capture to be skipped before tearing down the session.
        let t_open = Instant::now();
        let after_slow_detect = t_open + SEQUENTIAL_IR_BUDGET;
        assert!(
            sequential_roi_settle_deadline(t_open, after_slow_detect).is_none(),
            "slow detection past SEQUENTIAL_IR_BUDGET must skip ROI apply/settle/post-capture"
        );
    }
}

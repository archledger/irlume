// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared `phase2_hw_bundle/v1` schema types, constants, SHA-256 prefix helper,
//! and zero-`unsafe` local private storage validator for `phase2_hw_capture` and
//! `phase2_hw_replay`.

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use irlume_camera::flat_cross::RawIrPixelFormat;
use irlume_camera::sensor_mount::SensorRotation;
use irlume_vision::radiometry::BurstIllumination;
use sha2::{Digest, Sha256};

pub const BUNDLE_SCHEMA_V1: &str = "phase2_hw_bundle/v1";
pub const CAMPAIGN_FILE: &str = "campaign.json";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const RGB_FILE: &str = "rgb.ppm";
pub const IR_GATE_FILE: &str = "ir_gate.pgm";
pub const IR_RAW_GATE_FILE: &str = "ir_raw_gate.bin";
pub const IR_BURST_DIR: &str = "ir_burst";
pub const PPM_MAGIC: &str = "P6";
pub const PGM_MAGIC: &str = "P5";

/// Capture schedule used when acquiring paired RGB and IR trials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    Concurrent,
    Sequential,
}

impl CaptureMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Concurrent => "concurrent",
            Self::Sequential => "sequential",
        }
    }
}

impl FromStr for CaptureMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "concurrent" => Ok(Self::Concurrent),
            "sequential" => Ok(Self::Sequential),
            other => Err(format!(
                "invalid capture mode '{other}': expected 'concurrent' or 'sequential'"
            )),
        }
    }
}

/// Phase of an ADR-0048 Face-AE ROI settle trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoiPhase {
    None,
    PreSettle,
    PostSettle,
}

impl RoiPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::PreSettle => "pre_settle",
            Self::PostSettle => "post_settle",
        }
    }
}

/// AE-resilient CRF calibration method (`HW-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrfMethod {
    StrobeSuperposition,
    GreyscaleChart,
    ManualExposure,
}

impl CrfMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrobeSuperposition => "strobe_superposition",
            Self::GreyscaleChart => "greyscale_chart",
            Self::ManualExposure => "manual_exposure",
        }
    }
}

impl FromStr for CrfMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "strobe_superposition" => Ok(Self::StrobeSuperposition),
            "greyscale_chart" => Ok(Self::GreyscaleChart),
            "manual_exposure" => Ok(Self::ManualExposure),
            other => Err(format!(
                "invalid crf method '{other}': expected 'strobe_superposition', 'greyscale_chart', or 'manual_exposure'"
            )),
        }
    }
}

/// Frozen qualification campaign strata (Spec Section 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stratum {
    CrfStrobe,
    CrfChart,
    CrfManual,
    AeSync,
    EnrollPool,
    BonafideFrontal,
    BonafidePose,
    BonafideDist,
    BonafideGlasses,
    BonafideDark,
    BonafideWindow,
    VinylFlat,
    VinylTilt,
    VinylCurved,
    VinylCotton,
    VinylTripod,
    PrintMatte,
    PhoneOled,
    PhoneLcd,
    Cutout,
    Moving,
    Sunlight,
    CloseWashout,
    WindowBacklight,
}

impl Stratum {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrfStrobe => "crf_strobe",
            Self::CrfChart => "crf_chart",
            Self::CrfManual => "crf_manual",
            Self::AeSync => "ae_sync",
            Self::EnrollPool => "enroll_pool",
            Self::BonafideFrontal => "bonafide_frontal",
            Self::BonafidePose => "bonafide_pose",
            Self::BonafideDist => "bonafide_dist",
            Self::BonafideGlasses => "bonafide_glasses",
            Self::BonafideDark => "bonafide_dark",
            Self::BonafideWindow => "bonafide_window",
            Self::VinylFlat => "vinyl_flat",
            Self::VinylTilt => "vinyl_tilt",
            Self::VinylCurved => "vinyl_curved",
            Self::VinylCotton => "vinyl_cotton",
            Self::VinylTripod => "vinyl_tripod",
            Self::PrintMatte => "print_matte",
            Self::PhoneOled => "phone_oled",
            Self::PhoneLcd => "phone_lcd",
            Self::Cutout => "cutout",
            Self::Moving => "moving",
            Self::Sunlight => "sunlight",
            Self::CloseWashout => "close_washout",
            Self::WindowBacklight => "window_backlight",
        }
    }
}

impl FromStr for Stratum {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "crf_strobe" => Ok(Self::CrfStrobe),
            "crf_chart" => Ok(Self::CrfChart),
            "crf_manual" => Ok(Self::CrfManual),
            "ae_sync" => Ok(Self::AeSync),
            "enroll_pool" => Ok(Self::EnrollPool),
            "bonafide_frontal" => Ok(Self::BonafideFrontal),
            "bonafide_pose" => Ok(Self::BonafidePose),
            "bonafide_dist" => Ok(Self::BonafideDist),
            "bonafide_glasses" => Ok(Self::BonafideGlasses),
            "bonafide_dark" => Ok(Self::BonafideDark),
            "bonafide_window" => Ok(Self::BonafideWindow),
            "vinyl_flat" => Ok(Self::VinylFlat),
            "vinyl_tilt" => Ok(Self::VinylTilt),
            "vinyl_curved" => Ok(Self::VinylCurved),
            "vinyl_cotton" => Ok(Self::VinylCotton),
            "vinyl_tripod" => Ok(Self::VinylTripod),
            "print_matte" => Ok(Self::PrintMatte),
            "phone_oled" => Ok(Self::PhoneOled),
            "phone_lcd" => Ok(Self::PhoneLcd),
            "cutout" => Ok(Self::Cutout),
            "moving" => Ok(Self::Moving),
            "sunlight" => Ok(Self::Sunlight),
            "close_washout" => Ok(Self::CloseWashout),
            "window_backlight" => Ok(Self::WindowBacklight),
            other => Err(format!("invalid stratum '{other}'")),
        }
    }
}

/// Share-safe campaign header stored in `campaign.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignManifest {
    pub schema: String,
    pub camera_tag: String,
    pub vid_pid: String,
    pub driver: String,
    pub kernel: String,
    pub mode: CaptureMode,
    pub git_sha: String,
    pub created_utc: String,
}

/// Optional CRF calibration metadata attached to `crf_*` trials.
#[derive(Clone, Debug, PartialEq)]
pub struct CrfSweepMeta {
    pub method: CrfMethod,
    pub step_label: String,
    pub patch_reflectances: Option<Vec<f64>>,
    pub patch_boxes_norm: Option<Vec<[f32; 4]>>,
    pub manual_exposure_100ns: Option<u64>,
}

/// RGB frame geometry and monotonic capture window offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbFrameManifest {
    pub width: u32,
    pub height: u32,
    pub sensor_rotation: SensorRotation,
    pub capture_start_offset_us: u64,
    pub capture_end_offset_us: u64,
}

/// IR gate frame geometry, format telemetry, and cross-spectrum skew.
#[derive(Clone, Debug, PartialEq)]
pub struct IrFrameManifest {
    pub width: u32,
    pub height: u32,
    pub sensor_rotation: SensorRotation,
    pub ir_metadata_crop: String,
    pub ir_wire_pixel_format: RawIrPixelFormat,
    pub white_level: Option<u8>,
    pub grey16_shift: Option<u32>,
    pub metadata_inverted: bool,
    pub ambient_observed: bool,
    pub camera_classified_frames: usize,
    pub camera_lit_frames: usize,
    pub gate_index: Option<usize>,
    pub lit_mean: f32,
    pub ambient_mean: f32,
    pub rgb_ir_skew_ms: f64,
}

/// Metadata and SHA-256 prefix for `ir_raw_gate.bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSnapshotMeta {
    pub pixel: RawIrPixelFormat,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: usize,
    pub byte_len: usize,
    pub sha256_prefix_hex: String,
}

/// Per-frame UVC `MetadataId_CaptureStats` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureStatsManifest {
    pub exposure_time_100ns: Option<u64>,
    pub iso_speed: Option<u32>,
    pub sensor_framerate_num: Option<u32>,
    pub sensor_framerate_den: Option<u32>,
}

/// Per-frame metadata for one oriented strobe burst frame.
#[derive(Clone, Debug, PartialEq)]
pub struct BurstFrameManifest {
    pub index: usize,
    pub sub_burst_index: u32,
    pub file: String,
    pub illumination: BurstIllumination,
    pub capture_stats: Option<CaptureStatsManifest>,
    pub timestamp_us: u64,
    pub clock: String,
    pub source: String,
    pub stream_epoch: u64,
    pub discontinuity: bool,
    pub mean_luma: f64,
    pub is_gate_frame: bool,
}

/// Complete manifest written to `<trial_dir>/manifest.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct TrialManifest {
    pub schema: String,
    pub stratum: Stratum,
    pub trial_index: u32,
    pub roi_phase: RoiPhase,
    pub roi_apply_outcome: Option<String>,
    pub chained_bursts: u32,
    pub crf_meta: Option<CrfSweepMeta>,
    pub mode: CaptureMode,
    pub rgb: RgbFrameManifest,
    pub ir: IrFrameManifest,
    pub raw_gate_snapshot: Option<RawSnapshotMeta>,
    pub burst_frames: Vec<BurstFrameManifest>,
}

/// Return the first 16 lowercase hexadecimal characters of SHA-256 over `bytes`.
#[must_use]
pub fn sha256_prefix_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(16);
    for &b in digest.iter().take(8) {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

/// Minimum required bytes for an uncompressed raw pre-decode IR plane, or
/// `None` for compressed `MjpgLuma`, zero dimensions, undersized stride, or
/// arithmetic overflow.
#[must_use]
pub fn min_raw_plane_bytes(
    pixel: RawIrPixelFormat,
    width: u32,
    height: u32,
    stride_bytes: usize,
) -> Option<usize> {
    let w = usize::try_from(width).ok()?;
    let h = usize::try_from(height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    let min_row = match pixel {
        RawIrPixelFormat::Grey8 | RawIrPixelFormat::Nv12Luma => w,
        RawIrPixelFormat::Grey16 | RawIrPixelFormat::YuyvLuma => w.checked_mul(2)?,
        RawIrPixelFormat::MjpgLuma => return None,
    };
    if stride_bytes < min_row {
        return None;
    }
    (h - 1).checked_mul(stride_bytes)?.checked_add(min_row)
}

/// Return `true` iff `rel` is a safe two-component relative path directly under
/// `ir_burst/` naming a `.pgm` file without traversal or separators.
#[must_use]
pub fn is_safe_burst_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    let mut comps = p.components();
    let Some(Component::Normal(dir)) = comps.next() else {
        return false;
    };
    let Some(Component::Normal(file)) = comps.next() else {
        return false;
    };
    if comps.next().is_some() || dir != OsStr::new(IR_BURST_DIR) {
        return false;
    }
    let Some(name) = file.to_str() else {
        return false;
    };
    name.ends_with(".pgm")
        && name.len() > 4
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Return `true` when `canon` sits at or under `/mnt`, `/media`, or bare `/tmp`.
#[must_use]
pub fn is_forbidden_path_prefix(canon: &Path) -> bool {
    canon == Path::new("/mnt")
        || canon.starts_with("/mnt/")
        || canon == Path::new("/media")
        || canon.starts_with("/media/")
        || canon == Path::new("/tmp")
}

/// Return `true` when `fstype` names a FUSE or network/remote filesystem.
#[must_use]
pub fn is_forbidden_fstype(fstype: &str) -> bool {
    fstype == "fuse"
        || fstype.starts_with("fuse.")
        || matches!(
            fstype,
            "nfs" | "nfs4" | "cifs" | "smb3" | "9p" | "afs" | "davfs"
        )
}

fn unescape_mountinfo_path(escaped: &str) -> PathBuf {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Resolve the longest component-aligned mountpoint filesystem type for `canon`
/// from `/proc/self/mountinfo` text.
#[must_use]
pub fn find_mount_fstype(canon: &Path, mountinfo: &str) -> Option<String> {
    let mut best_depth = 0usize;
    let mut best_fstype: Option<String> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(raw_mp) = left.split_whitespace().nth(4) else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        let mount_path = unescape_mountinfo_path(raw_mp);
        if canon.starts_with(&mount_path) {
            let depth = mount_path.components().count();
            if depth >= best_depth {
                best_depth = depth;
                best_fstype = Some(fstype.to_string());
            }
        }
    }
    best_fstype
}

/// Validate that `path` is a local, non-symlink, mode-`0700` directory outside
/// forbidden prefixes and remote/FUSE mounts, optionally creating missing dirs
/// with mode `0700`.
///
/// # Errors
///
/// Returns an error if `path` is empty, contains `..`, traverses or targets a
/// symlink, sits under a forbidden prefix or remote/FUSE mount, fails
/// `/proc/self/mountinfo` inspection, is missing when `create_if_missing` is
/// `false`, or has group or world permission bits set.
pub fn validate_local_private_dir(path: &Path, create_if_missing: bool) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("target directory path must not be empty".to_string());
    }
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current directory: {e}"))?
            .join(path)
    };

    let mut cur = PathBuf::new();
    let mut existing_ancestor = PathBuf::new();
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut seen_missing = false;

    for comp in abs_path.components() {
        match comp {
            Component::RootDir => {
                cur.push(Component::RootDir.as_os_str());
                existing_ancestor = cur.clone();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(
                    "refusing directory path containing parent '..' traversal components"
                        .to_string(),
                );
            }
            Component::Prefix(_) => {
                return Err("unsupported path prefix component".to_string());
            }
            Component::Normal(part) => {
                if seen_missing {
                    missing_tail.push(part.to_os_string());
                    continue;
                }
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err("refusing symlink in raw bundle directory path".to_string());
                        }
                        if !meta.is_dir() {
                            return Err(
                                "non-directory path component encountered in raw bundle path"
                                    .to_string(),
                            );
                        }
                        existing_ancestor = cur.clone();
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        seen_missing = true;
                        missing_tail.push(part.to_os_string());
                    }
                    Err(err) => {
                        return Err(format!("failed to stat directory component: {err}"));
                    }
                }
            }
        }
    }

    if existing_ancestor.as_os_str().is_empty() {
        return Err("failed to resolve an existing ancestor directory".to_string());
    }

    let canon_ancestor = fs::canonicalize(&existing_ancestor)
        .map_err(|e| format!("failed to canonicalize existing ancestor directory: {e}"))?;
    let mut canon_target = canon_ancestor.clone();
    for part in &missing_tail {
        canon_target.push(part);
    }

    if is_forbidden_path_prefix(&canon_target) {
        return Err(
            "refusing forbidden raw bundle destination (/mnt, /media, or bare /tmp)".to_string(),
        );
    }

    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("failed to read /proc/self/mountinfo (failing closed): {e}"))?;
    let Some(fstype) = find_mount_fstype(&canon_target, &mountinfo) else {
        return Err("unable to resolve filesystem type from /proc/self/mountinfo".to_string());
    };
    if is_forbidden_fstype(&fstype) {
        return Err(format!(
            "refusing remote/FUSE filesystem '{fstype}' for private raw bundle storage"
        ));
    }

    if !missing_tail.is_empty() {
        if !create_if_missing {
            return Err("raw bundle directory does not exist".to_string());
        }
        let mut build = canon_ancestor;
        for part in &missing_tail {
            build.push(part);
            match DirBuilder::new().mode(0o700).create(&build) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!("failed to create mode-0700 directory: {err}"));
                }
            }
            let created_meta = fs::symlink_metadata(&build)
                .map_err(|e| format!("failed to verify created directory metadata: {e}"))?;
            if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                return Err("created target is not a private directory".to_string());
            }
            if (created_meta.mode() & 0o077) != 0 {
                return Err(format!(
                    "created directory has broad permissions {:04o}; expected mode 0700",
                    created_meta.mode() & 0o777
                ));
            }
        }
    }

    let final_meta = fs::symlink_metadata(&canon_target)
        .map_err(|e| format!("failed to inspect target directory metadata: {e}"))?;
    if final_meta.file_type().is_symlink() {
        return Err("target raw bundle directory must not be a symlink".to_string());
    }
    if !final_meta.is_dir() {
        return Err("target raw bundle path is not a directory".to_string());
    }
    if (final_meta.mode() & 0o077) != 0 {
        return Err(format!(
            "target directory permissions {:04o} allow group/other access; require mode 0700",
            final_meta.mode() & 0o777
        ));
    }

    Ok(canon_target)
}

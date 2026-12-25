// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Loader for shipped per-camera-model profiles (ADR-0023): read-only data
//! under `cameras.d/`, strictly parsed, supporting evidence-only schema v1 and
//! optional capture preferences in schema v2 (ADR-0045 Phase 2).
//!
//! A profile is an OPTIONAL capture preference document. Nothing here
//! creates, extends, or substitutes a capture qualification, influences
//! authorization, or enforces any authentication-safety requirement: their
//! absence, rejection, or incompatibility never bypasses a runtime gate.
//! Schema v1 carries identity and evidence only (zero executable tuning
//! fields). Schema v2 adds an optional `[capture]` block for per-camera RGB
//! format preference and parallel stream activation opt-in, always subject to
//! runtime fallback, ADR-0007 qualification, and delivered-rate floors.
//!
//! Strictness is the contract: unknown keys at any level, unknown values,
//! noncanonical filenames, identity/filename disagreement, duplicate
//! identities, oversized files, symlinks, and group- or world-writable
//! permission bits each reject that one file (recorded with a reason); the
//! rest of the set still loads. Loading is startup-only.

#![forbid(unsafe_code)]

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Schema version 1: identity and evidence only (zero executable fields).
pub const PROFILE_SCHEMA_VERSION_V1: u32 = 1;

/// Schema version 2: adds optional `[capture]` preferences (ADR-0023,
/// ADR-0045 Phase 2).
pub const PROFILE_SCHEMA_VERSION_V2: u32 = 2;

/// Legacy alias for schema version 1 kept for callers that predate schema v2.
pub const PROFILE_SCHEMA_VERSION: u32 = PROFILE_SCHEMA_VERSION_V1;

/// Default installed directory for read-only shipped camera profiles.
pub const DEFAULT_PROFILES_DIR: &str = "/usr/share/irlume/cameras.d";

/// Rollback environment variable disabling schema v2
/// `[capture].preferred_rgb_format` preferences when set to `"0"`
/// (ADR-0045 Phase 2).
pub const PROFILE_RGB_FORMAT_ENV: &str = "IRLUME_PROFILE_RGB_FORMAT";

/// Pure predicate deciding whether schema v2 `[capture].preferred_rgb_format`
/// is enabled given an optional environment variable value.
///
/// Enabled by default (when unset or set to any value other than `"0"` after
/// trimming whitespace); disabled only when the trimmed value equals `"0"`.
#[must_use]
pub fn profile_rgb_format_enabled_from_env(value: Option<&str>) -> bool {
    value.map(str::trim) != Some("0")
}

/// Whether schema v2 `[capture].preferred_rgb_format` is enabled
/// (`IRLUME_PROFILE_RGB_FORMAT` > `settings.conf` `profile_rgb_format` > `auto`).
#[must_use]
pub fn profile_rgb_format_enabled() -> bool {
    irlume_common::settings::profile_rgb_format_enabled()
}

/// Upper bound on one profile file.
pub const MAX_PROFILE_BYTES: u64 = 64 * 1024;

/// Upper bound on any string field inside a profile.
pub const MAX_STRING_BYTES: usize = 256;

/// Process-wide loaded profile set shared across capture and `doctor` so both
/// resolve the same preferences without IPC or drift.
static RUNTIME_PROFILES: OnceLock<Vec<CameraProfile>> = OnceLock::new();

/// A parse/validation refusal for one file, with the reason a support
/// reader can act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredProfile {
    pub path: PathBuf,
    pub reason: String,
}

/// Optional preferred RGB pixel format declared by a schema v2 profile
/// (ADR-0045 Phase 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PreferredRgbFormat {
    Yuyv,
    Nv12,
    Mjpg,
}

impl PreferredRgbFormat {
    /// Four-byte V4L2 fourcc representation.
    #[must_use]
    pub const fn fourcc(self) -> [u8; 4] {
        match self {
            Self::Yuyv => *b"YUYV",
            Self::Nv12 => *b"NV12",
            Self::Mjpg => *b"MJPG",
        }
    }

    /// Canonical uppercase fourcc label (`"YUYV"`, `"NV12"`, or `"MJPG"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yuyv => "YUYV",
            Self::Nv12 => "NV12",
            Self::Mjpg => "MJPG",
        }
    }
}

/// USB link-speed scope constraining when a profile's `preferred_rgb_format`
/// applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BusSpeedScope {
    #[default]
    Any,
    /// USB 1.x / 2.0 links (`0 < speed_millimbps <= 480_000`).
    Usb2,
    /// USB 3.x SuperSpeed links (`speed_millimbps >= 5_000_000`).
    Usb3,
}

impl BusSpeedScope {
    /// Canonical lowercase scope label (`"any"`, `"usb2"`, or `"usb3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Usb2 => "usb2",
            Self::Usb3 => "usb3",
        }
    }

    /// Whether `speed_millimbps` (from sysfs USB link speed) falls within this
    /// scope.
    #[must_use]
    pub const fn matches(self, speed_millimbps: u64) -> bool {
        match self {
            Self::Any => true,
            Self::Usb2 => speed_millimbps > 0 && speed_millimbps <= 480_000,
            Self::Usb3 => speed_millimbps >= 5_000_000,
        }
    }
}

/// Optional capture preference block allowed only in `schema_version = 2`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileCapturePreferences {
    /// Optional preferred RGB pixel format (ADR-0045 Phase 2).
    #[serde(default)]
    pub preferred_rgb_format: Option<PreferredRgbFormat>,
    /// Optional USB bus speed scope for `preferred_rgb_format`. Rejected if
    /// specified without `preferred_rgb_format`.
    #[serde(default)]
    pub preferred_rgb_bus_speed: Option<BusSpeedScope>,
    /// Optional opt-in for parallel RGB+IR stream activation.
    #[serde(default)]
    pub parallel_stream_start: Option<bool>,
}

/// Effective optional capture preferences resolved for one camera identity and
/// USB link speed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolvedCapturePreferences {
    pub preferred_rgb_format: Option<[u8; 4]>,
    pub parallel_stream_start: Option<bool>,
}

/// One loaded profile: identity, evidence provenance, and (in schema v2)
/// optional capture preferences.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraProfile {
    pub schema_version: u32,
    pub identity: ProfileIdentity,
    pub evidence: ProfileEvidence,
    #[serde(default)]
    pub capture: Option<ProfileCapturePreferences>,
}

/// The camera a profile describes. `vid`/`pid` are lowercase hex, four
/// characters each; the canonical filename must repeat them as
/// `<vid>-<pid>.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileIdentity {
    pub vid: String,
    pub pid: String,
    #[serde(rename = "model")]
    pub model: String,
}

/// Evidence provenance for the measurements behind the profile. The
/// artifact itself accompanies the profile's PR (ADR-0023 §8): a digest
/// identifies it, it does not replace it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEvidence {
    /// Unix seconds when the evidence artifact was produced.
    pub measured_at_unix: u64,
    /// How it was produced (e.g. "irlume camera-tune --emit-record").
    pub method: String,
    /// SHA-256 of the attached share-safe evidence artifact, lowercase hex.
    pub artifact_sha256: String,
}

/// The result of loading a directory: the profiles that passed every gate,
/// and one recorded reason per file that did not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadedProfiles {
    pub profiles: Vec<CameraProfile>,
    pub ignored: Vec<IgnoredProfile>,
}

/// Errors loading one file that are structural (I/O) rather than a
/// per-file refusal.
#[derive(Debug)]
pub enum LoadError {
    NotADirectory(PathBuf),
    Io(std::io::Error),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::NotADirectory(path) => {
                write!(f, "{} is not a directory", path.display())
            }
            LoadError::Io(error) => write!(f, "reading profiles: {error}"),
        }
    }
}

impl std::error::Error for LoadError {}

fn is_four_hex(value: &str) -> bool {
    value.len() == 4
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse or validation refusal for one camera profile document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileParseError {
    /// Human-readable refusal reason matching [`IgnoredProfile::reason`].
    pub reason: String,
    /// True when refused only because `schema_version` exceeds the highest
    /// schema version supported by this build (ADR-0023 §1 future data).
    pub future_schema: bool,
}

impl ProfileParseError {
    fn malformed(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            future_schema: false,
        }
    }

    fn future_schema(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            future_schema: true,
        }
    }
}

impl std::fmt::Display for ProfileParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ProfileParseError {}

struct LoadedDirWithRefusals {
    profiles: Vec<CameraProfile>,
    ignored: Vec<(PathBuf, ProfileParseError)>,
}

fn load_dir_with_refusals(dir: &Path) -> Result<LoadedDirWithRefusals, LoadError> {
    let mut profiles = Vec::new();
    let mut ignored = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadedDirWithRefusals { profiles, ignored });
        }
        Err(error) => return Err(LoadError::Io(error)),
    };
    // Do not call `path.is_file()` here: that follows symlinks via `stat(2)`
    // and would silently drop dangling `.toml` symlinks or symlinks to
    // directories/unreadable targets instead of recording them as refusals in
    // `load_one` via `symlink_metadata`.
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "toml"))
        .collect();
    paths.sort();
    for path in paths {
        match load_one(&path) {
            Ok(profile) => {
                let already = profiles.iter().any(|existing: &CameraProfile| {
                    existing.identity.vid == profile.identity.vid
                        && existing.identity.pid == profile.identity.pid
                });
                if already {
                    ignored.push((
                        path,
                        ProfileParseError::malformed(format!(
                            "duplicate identity {}:{} (first file wins)",
                            profile.identity.vid, profile.identity.pid
                        )),
                    ));
                } else {
                    profiles.push(profile);
                }
            }
            Err(refusal) => ignored.push((path, refusal)),
        }
    }
    Ok(LoadedDirWithRefusals { profiles, ignored })
}

/// Loads every profile in `dir`. A missing `dir` is an empty set, not an
/// error: profiles are optional. Every refusal is recorded per file.
///
/// # Errors
///
/// Returns [`LoadError`] only for structural problems (the path exists but
/// is not a directory; the directory cannot be read). Per-file problems are
/// refusals recorded in [`LoadedProfiles::ignored`].
pub fn load_dir(dir: &Path) -> Result<LoadedProfiles, LoadError> {
    let loaded = load_dir_with_refusals(dir)?;
    Ok(LoadedProfiles {
        profiles: loaded.profiles,
        ignored: loaded
            .ignored
            .into_iter()
            .map(|(path, refusal)| IgnoredProfile {
                path,
                reason: refusal.reason,
            })
            .collect(),
    })
}

fn parse_canonical_filename(file_name: &str) -> Result<(&str, &str), ProfileParseError> {
    if file_name.len() > MAX_STRING_BYTES {
        return Err(ProfileParseError::malformed(format!(
            "filename larger than {MAX_STRING_BYTES} bytes"
        )));
    }
    let stem = file_name
        .strip_suffix(".toml")
        .ok_or_else(|| ProfileParseError::malformed("not a .toml file"))?;
    let (vid, pid) = stem.split_once('-').ok_or_else(|| {
        ProfileParseError::malformed(format!("filename {file_name} is not <vid>-<pid>.toml"))
    })?;
    if !is_four_hex(vid) || !is_four_hex(pid) {
        return Err(ProfileParseError::malformed(format!(
            "filename {file_name} does not name lowercase four-hex vid and pid"
        )));
    }
    Ok((vid, pid))
}

fn parse_profile_body(
    file_name: &str,
    vid: &str,
    pid: &str,
    text: &str,
) -> Result<CameraProfile, ProfileParseError> {
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err(ProfileParseError::malformed(format!(
            "larger than {MAX_PROFILE_BYTES} bytes"
        )));
    }
    // Parse into a generic TOML table first so syntax/duplicate-key errors
    // still fail as malformed while valid future `schema_version > 2` profiles
    // carrying new fields/tables are recognized before strict
    // `#[serde(deny_unknown_fields)]` deserialization (ADR-0023 §1).
    let table: toml::Table = toml::from_str(text)
        .map_err(|error| ProfileParseError::malformed(format!("rejected: {error}")))?;
    if let Some(toml::Value::Integer(version)) = table.get("schema_version") {
        if *version > i64::from(PROFILE_SCHEMA_VERSION_V2) {
            return Err(ProfileParseError::future_schema(format!(
                "unsupported schema_version {version} (loader supports {PROFILE_SCHEMA_VERSION_V1} or {PROFILE_SCHEMA_VERSION_V2})"
            )));
        }
        if *version <= 0 {
            return Err(ProfileParseError::malformed(format!(
                "unsupported schema_version {version} (loader supports {PROFILE_SCHEMA_VERSION_V1} or {PROFILE_SCHEMA_VERSION_V2})"
            )));
        }
    }
    let profile: CameraProfile = toml::from_str(text)
        .map_err(|error| ProfileParseError::malformed(format!("rejected: {error}")))?;
    if !matches!(
        profile.schema_version,
        PROFILE_SCHEMA_VERSION_V1 | PROFILE_SCHEMA_VERSION_V2
    ) {
        return Err(ProfileParseError::malformed(format!(
            "unsupported schema_version {} (loader supports {PROFILE_SCHEMA_VERSION_V1} or {PROFILE_SCHEMA_VERSION_V2})",
            profile.schema_version
        )));
    }
    if profile.schema_version == PROFILE_SCHEMA_VERSION_V1 && profile.capture.is_some() {
        return Err(ProfileParseError::malformed(
            "[capture] section is only allowed in schema_version 2",
        ));
    }
    if let Some(capture) = profile.capture.as_ref() {
        if capture.preferred_rgb_bus_speed.is_some() && capture.preferred_rgb_format.is_none() {
            return Err(ProfileParseError::malformed(
                "preferred_rgb_bus_speed requires preferred_rgb_format",
            ));
        }
    }
    for field in [
        &profile.identity.vid,
        &profile.identity.pid,
        &profile.identity.model,
        &profile.evidence.method,
        &profile.evidence.artifact_sha256,
    ] {
        if field.is_empty() || field.len() > MAX_STRING_BYTES {
            return Err(ProfileParseError::malformed(
                "string field empty or out of bounds",
            ));
        }
    }
    if profile.identity.vid != vid || profile.identity.pid != pid {
        return Err(ProfileParseError::malformed(format!(
            "identity {}:{} disagrees with filename {file_name}",
            profile.identity.vid, profile.identity.pid
        )));
    }
    if profile.evidence.artifact_sha256.len() != 64
        || !profile
            .evidence
            .artifact_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProfileParseError::malformed(
            "artifact_sha256 is not 64 lowercase hex characters",
        ));
    }
    Ok(profile)
}

/// Parses and strictly validates one camera profile TOML document against its
/// canonical `<vid>-<pid>.toml` `file_name` without performing filesystem I/O.
///
/// Enforces the canonical filename grammar, [`MAX_PROFILE_BYTES`] size ceiling,
/// future-schema detection (`schema_version > 2`), strict schema v1/v2
/// deserialization (`#[serde(deny_unknown_fields)]`), field length bounds,
/// identity/filename agreement, and 64-hex `artifact_sha256` validation.
///
/// # Errors
/// Returns [`ProfileParseError`] when `file_name` is noncanonical, `text`
/// exceeds [`MAX_PROFILE_BYTES`], TOML syntax or strict schema deserialization
/// fails, `schema_version` is unsupported, or field bounds, identity, or
/// digest checks fail.
pub fn parse_profile_str(file_name: &str, text: &str) -> Result<CameraProfile, ProfileParseError> {
    let (vid, pid) = parse_canonical_filename(file_name)?;
    parse_profile_body(file_name, vid, pid, text)
}

/// Loads and validates one file. The checks, in order: the filename is the
/// canonical `<vid>-<pid>.toml` (no traversal shape survives this), the
/// file is a regular non-symlink file within the trusted tree with sane
/// size and no group/world-write permission bits, TOML syntax parses and
/// `schema_version` is checked before strict schema deserialization (so a
/// valid future `schema_version > 2` file carrying new fields is ignored as
/// future data per ADR-0023 §1), supported versions deserialize with no
/// unknown keys at any level, field bounds hold, and the identity agrees
/// with the filename.
fn load_one(path: &Path) -> Result<CameraProfile, ProfileParseError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| ProfileParseError::malformed("filename is not UTF-8"))?;
    let (vid, pid) = parse_canonical_filename(file_name)?;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| ProfileParseError::malformed(format!("cannot stat: {error}")))?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() {
        return Err(ProfileParseError::malformed("not a regular file"));
    }
    if metadata.len() > MAX_PROFILE_BYTES {
        return Err(ProfileParseError::malformed(format!(
            "larger than {MAX_PROFILE_BYTES} bytes"
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(ProfileParseError::malformed("group- or world-writable"));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| ProfileParseError::malformed(format!("cannot read: {error}")))?;
    parse_profile_body(file_name, vid, pid, &text)
}

fn load_and_install_into(
    slot: &OnceLock<Vec<CameraProfile>>,
    dir: &Path,
) -> Result<LoadedProfiles, LoadError> {
    let loaded = load_dir(dir)?;
    let _ = slot.set(loaded.profiles.clone());
    Ok(loaded)
}

fn runtime_profiles_in<'a>(
    slot: &'a OnceLock<Vec<CameraProfile>>,
    dir: &Path,
) -> &'a [CameraProfile] {
    slot.get_or_init(|| {
        load_dir(dir)
            .map(|loaded| loaded.profiles)
            .unwrap_or_default()
    })
    .as_slice()
}

/// Loads profiles from [`DEFAULT_PROFILES_DIR`] and installs them into the
/// process-wide runtime profile table if not already installed.
///
/// Idempotent: if profiles were already installed earlier in this process, the
/// directory is still read and returned for startup reporting while the
/// installed runtime table stays immutable for the process lifetime.
///
/// # Errors
///
/// Returns [`LoadError`] for structural directory/I/O problems, matching
/// [`load_dir`].
pub fn load_and_install_default() -> Result<LoadedProfiles, LoadError> {
    load_and_install_into(&RUNTIME_PROFILES, Path::new(DEFAULT_PROFILES_DIR))
}

/// Returns the process-wide loaded camera profiles, lazily loading
/// [`DEFAULT_PROFILES_DIR`] once on first call if [`load_and_install_default`]
/// has not run yet.
///
/// Missing or unreadable directories resolve to an empty slice so read-only
/// callers such as `irlume doctor` never fail when no profiles are installed.
#[must_use]
pub fn runtime_profiles() -> &'static [CameraProfile] {
    runtime_profiles_in(&RUNTIME_PROFILES, Path::new(DEFAULT_PROFILES_DIR))
}

/// Resolves optional schema v2 capture preferences for `(vid, pid)` at USB
/// link speed `speed_millimbps` from `profiles`.
///
/// Unknown devices, schema v1 profiles, profiles without `[capture]`, and
/// `preferred_rgb_format` entries whose `preferred_rgb_bus_speed` does not
/// match `speed_millimbps` return default (`None`) preferences.
#[must_use]
pub fn resolve_capture_preferences(
    profiles: &[CameraProfile],
    vid: u16,
    pid: u16,
    speed_millimbps: u64,
) -> ResolvedCapturePreferences {
    let vid_hex = format!("{vid:04x}");
    let pid_hex = format!("{pid:04x}");
    let Some(profile) = profiles
        .iter()
        .find(|p| p.identity.vid == vid_hex && p.identity.pid == pid_hex)
    else {
        return ResolvedCapturePreferences::default();
    };
    if profile.schema_version < PROFILE_SCHEMA_VERSION_V2 {
        return ResolvedCapturePreferences::default();
    }
    let Some(capture) = profile.capture.as_ref() else {
        return ResolvedCapturePreferences::default();
    };
    let preferred_rgb_format = capture.preferred_rgb_format.and_then(|fmt| {
        let scope = capture.preferred_rgb_bus_speed.unwrap_or_default();
        scope.matches(speed_millimbps).then_some(fmt.fourcc())
    });
    ResolvedCapturePreferences {
        preferred_rgb_format,
        parallel_stream_start: capture.parallel_stream_start,
    }
}

/// Passive USB identity and link facts for a selected RGB camera used by
/// [`summarize_profiles_dir`] to explain profile applicability without opening
/// `/dev/video*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedRgbIdentity {
    /// USB vendor ID.
    pub vid: u16,
    /// USB product ID.
    pub pid: u16,
    /// Sysfs USB link speed in milli-Mbps (`480_000` for USB 2.0 High-Speed,
    /// `5_000_000` for USB 3.x SuperSpeed, `0` when unknown).
    pub speed_millimbps: u64,
    /// True when the hardware-verified Logitech BRIO `800x600 YUYV` concurrent
    /// quirk takes precedence over profile `preferred_rgb_format`.
    pub brio_concurrent_quirk: bool,
}

/// Share-safe summary of one ignored file in `cameras.d` for diagnostics
/// (ADR-0023 §1, §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredProfileSummary {
    /// File basename only (no directory prefix).
    pub file_name: String,
    /// Refusal reason produced by [`load_dir`].
    pub reason: String,
    /// True when ignored only because `schema_version` exceeds the highest
    /// schema version supported by this build (ADR-0023 §1 future data).
    pub future_schema: bool,
}

/// How loaded `cameras.d` profiles apply to the selected RGB camera's pixel
/// format selection (ADR-0023 §8, ADR-0045 Phase 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedRgbProfilePreference {
    /// No loaded profile matches the selected RGB camera's `vid:pid`.
    NoMatchingProfile,
    /// A matching profile loaded, but it declares no `preferred_rgb_format`
    /// (schema v1 evidence-only, or schema v2 without `preferred_rgb_format`).
    NoRgbFormatPreference {
        vid: String,
        pid: String,
        schema_version: u32,
    },
    /// A matching schema v2 profile declares `preferred_rgb_format`, but the
    /// hardware-verified Logitech BRIO `800x600 YUYV` concurrent quirk
    /// takes precedence.
    BrioQuirkPreserved {
        vid: String,
        pid: String,
        format: PreferredRgbFormat,
    },
    /// A matching schema v2 profile declares `preferred_rgb_format`, but its
    /// `preferred_rgb_bus_speed` scope does not match the live USB link.
    BusSpeedMismatch {
        vid: String,
        pid: String,
        format: PreferredRgbFormat,
        scope: BusSpeedScope,
        speed_millimbps: u64,
    },
    /// A matching schema v2 profile's `preferred_rgb_format` applies at this
    /// link speed, but `IRLUME_PROFILE_RGB_FORMAT=0` suppresses it.
    SuppressedByEnv {
        vid: String,
        pid: String,
        format: PreferredRgbFormat,
    },
    /// A matching schema v2 profile's `preferred_rgb_format` is active.
    Active {
        vid: String,
        pid: String,
        format: PreferredRgbFormat,
        scope: BusSpeedScope,
    },
}

/// Passive read-only summary of a `cameras.d` directory and its effect on the
/// selected RGB camera (ADR-0023 §8, ADR-0045 Phase 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraProfilesSummary {
    /// Number of valid loaded schema v1 (evidence-only) profiles.
    pub v1_count: usize,
    /// Number of valid loaded schema v2 (capture-preference) profiles.
    pub v2_count: usize,
    /// Per-file refusals from `cameras.d`.
    pub ignored: Vec<IgnoredProfileSummary>,
    /// Structural error reading `cameras.d` (distinct from a missing directory,
    /// which yields zero loaded profiles and `None`).
    pub load_error: Option<String>,
    /// Whether `IRLUME_PROFILE_RGB_FORMAT` permits schema v2
    /// `[capture].preferred_rgb_format`.
    pub profile_rgb_format_enabled: bool,
    /// How loaded profiles apply to the selected RGB camera, or `None` when no
    /// USB RGB camera identity was available.
    pub selected_rgb: Option<SelectedRgbProfilePreference>,
}

impl CameraProfilesSummary {
    /// Total number of valid loaded profiles (v1 + v2).
    #[must_use]
    pub const fn total_loaded(&self) -> usize {
        self.v1_count + self.v2_count
    }

    /// Number of ignored files rejected as malformed or invalid (excluding
    /// unsupported future schema versions).
    #[must_use]
    pub fn malformed_ignored_count(&self) -> usize {
        self.ignored.iter().filter(|i| !i.future_schema).count()
    }
}

/// Passively summarize `dir` and any schema v2 RGB format preference applying
/// to `selected_rgb` without mutating process-wide state or opening
/// `/dev/video*` (ADR-0023 §8, ADR-0045 Phase 2).
#[must_use]
pub fn summarize_profiles_dir(
    dir: &Path,
    selected_rgb: Option<SelectedRgbIdentity>,
    profile_rgb_format_enabled: bool,
) -> CameraProfilesSummary {
    let LoadedDirWithRefusals {
        profiles,
        ignored: refusals,
    } = match load_dir_with_refusals(dir) {
        Ok(loaded) => loaded,
        Err(error) => {
            return CameraProfilesSummary {
                v1_count: 0,
                v2_count: 0,
                ignored: Vec::new(),
                load_error: Some(error.to_string()),
                profile_rgb_format_enabled,
                selected_rgb: None,
            };
        }
    };

    let v1_count = profiles
        .iter()
        .filter(|p| p.schema_version == PROFILE_SCHEMA_VERSION_V1)
        .count();
    let v2_count = profiles
        .iter()
        .filter(|p| p.schema_version == PROFILE_SCHEMA_VERSION_V2)
        .count();
    let ignored = refusals
        .into_iter()
        .map(|(path, refusal)| {
            let file_name = path.file_name().map_or_else(
                || "<unknown>".to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            IgnoredProfileSummary {
                file_name,
                reason: refusal.reason,
                future_schema: refusal.future_schema,
            }
        })
        .collect();

    let selected_rgb = selected_rgb.map(|sel| {
        let vid_hex = format!("{:04x}", sel.vid);
        let pid_hex = format!("{:04x}", sel.pid);
        let Some(profile) = profiles
            .iter()
            .find(|p| p.identity.vid == vid_hex && p.identity.pid == pid_hex)
        else {
            return SelectedRgbProfilePreference::NoMatchingProfile;
        };
        let preferred_format = if profile.schema_version >= PROFILE_SCHEMA_VERSION_V2 {
            profile
                .capture
                .as_ref()
                .and_then(|capture| capture.preferred_rgb_format)
        } else {
            None
        };
        let Some(format) = preferred_format else {
            return SelectedRgbProfilePreference::NoRgbFormatPreference {
                vid: vid_hex,
                pid: pid_hex,
                schema_version: profile.schema_version,
            };
        };
        if sel.brio_concurrent_quirk {
            return SelectedRgbProfilePreference::BrioQuirkPreserved {
                vid: vid_hex,
                pid: pid_hex,
                format,
            };
        }
        let scope = profile
            .capture
            .as_ref()
            .and_then(|capture| capture.preferred_rgb_bus_speed)
            .unwrap_or_default();
        if !scope.matches(sel.speed_millimbps) {
            return SelectedRgbProfilePreference::BusSpeedMismatch {
                vid: vid_hex,
                pid: pid_hex,
                format,
                scope,
                speed_millimbps: sel.speed_millimbps,
            };
        }
        if !profile_rgb_format_enabled {
            return SelectedRgbProfilePreference::SuppressedByEnv {
                vid: vid_hex,
                pid: pid_hex,
                format,
            };
        }
        SelectedRgbProfilePreference::Active {
            vid: vid_hex,
            pid: pid_hex,
            format,
            scope,
        }
    });

    CameraProfilesSummary {
        v1_count,
        v2_count,
        ignored,
        load_error: None,
        profile_rgb_format_enabled,
        selected_rgb,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory of this test's own. The name carries a per-process
    /// counter, not only a timestamp: tests run in parallel, and on a
    /// coarse clock two of them can start in the same tick and would then
    /// share (and delete) one directory — seen on CI as one test loading
    /// another's files.
    fn dir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "irlume-profiles-{}-{}-{:x}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).expect("write profile");
    }

    fn valid_body(vid: &str, pid: &str) -> String {
        format!(
            "schema_version = 1\n\
             [identity]\n\
             vid = \"{vid}\"\n\
             pid = \"{pid}\"\n\
             model = \"Test Camera\"\n\
             [evidence]\n\
             measured_at_unix = 1789495789\n\
             method = \"irlume camera-tune --emit-record\"\n\
             artifact_sha256 = \"{}\"\n",
            "a".repeat(64)
        )
    }

    #[test]
    fn a_valid_profile_loads_and_a_missing_directory_is_empty() {
        let empty = load_dir(Path::new("/nonexistent-irlume-profiles"))
            .expect("missing dir is not an error");
        assert_eq!(empty, LoadedProfiles::default());
        let d = dir();
        write(&d, "046d-085e.toml", &valid_body("046d", "085e"));
        let loaded = load_dir(&d).expect("load");
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].identity.model, "Test Camera");
        assert!(loaded.ignored.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_keys_reject_at_every_level() {
        let d = dir();
        write(
            &d,
            "046d-085e.toml",
            &format!("{}\nspeculative_knob = true\n", valid_body("046d", "085e")),
        );
        let loaded = load_dir(&d).expect("load");
        assert!(loaded.profiles.is_empty());
        assert!(loaded.ignored[0].reason.contains("rejected"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nested_unknown_keys_reject_whole_file() {
        let d = dir();
        write(
            &d,
            "046d-085e.toml",
            &format!(
                "schema_version = 1\n\
                 [identity]\n\
                 vid = \"046d\"\n\
                 pid = \"085e\"\n\
                 model = \"Test\"\n\
                 [evidence]\n\
                 measured_at_unix = 1\n\
                 method = \"m\"\n\
                 relaxed_after_seeing_results = false\n\
                 artifact_sha256 = \"{}\"\n",
                "a".repeat(64)
            ),
        );
        let loaded = load_dir(&d).expect("load");
        assert!(loaded.profiles.is_empty());
        assert!(loaded.ignored[0].reason.contains("rejected"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn filename_identity_disagreement_and_noncanonical_names_reject() {
        let d = dir();
        write(&d, "046d-085e.toml", &valid_body("3443", "c803"));
        write(&d, "not-a-camera.toml", &valid_body("046d", "085e"));
        let loaded = load_dir(&d).expect("load");
        assert!(loaded.profiles.is_empty());
        assert_eq!(loaded.ignored.len(), 2);
        assert!(loaded
            .ignored
            .iter()
            .any(|i| i.reason.contains("disagrees with filename")));
        assert!(loaded
            .ignored
            .iter()
            .any(|i| i.reason.contains("does not name lowercase four-hex")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn symlinks_and_world_writable_files_reject() {
        let d = dir();
        write(&d, "046d-085e.toml", &valid_body("046d", "085e"));
        let _ = std::fs::remove_file(d.join("046d-085e.toml"));
        let target = d.join("real.toml");
        std::fs::write(&target, valid_body("046d", "085e")).expect("target");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, d.join("046d-085e.toml")).expect("symlink");
        let loaded = load_dir(&d).expect("load");
        assert!(loaded.ignored.iter().any(|i| i
            .path
            .file_name()
            .is_some_and(|n| n == "046d-085e.toml")
            && i.reason.contains("not a regular file")));
        // The link target itself has a noncanonical name and is refused
        // before its permissions matter.
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn canonical_filenames_make_duplicate_identities_structurally_impossible() {
        // The filename IS the identity (enforced by the agreement check), so
        // two files cannot claim one identity. The duplicate guard in
        // load_dir is defense in depth for any future relaxation of the
        // naming rule; it cannot be reached through canonical files today.
        let d = dir();
        write(&d, "046d-085e.toml", &valid_body("046d", "085e"));
        write(&d, "3443-c803.toml", &valid_body("3443", "c803"));
        let loaded = load_dir(&d).expect("load");
        assert_eq!(loaded.profiles.len(), 2);
        assert!(loaded.ignored.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_digest_length_and_bad_schema_version_reject() {
        let d1 = dir();
        let short = valid_body("046d", "085e").replace(&"a".repeat(64), &"a".repeat(63));
        write(&d1, "046d-085e.toml", &short);
        let loaded = load_dir(&d1).expect("load");
        assert!(loaded.ignored[0].reason.contains("artifact_sha256"));
        let _ = std::fs::remove_dir_all(&d1);

        for bad_version in [0u32, 3u32] {
            let d2 = dir();
            write(
                &d2,
                "046d-085e.toml",
                &valid_body("046d", "085e").replace(
                    "schema_version = 1",
                    &format!("schema_version = {bad_version}"),
                ),
            );
            let loaded = load_dir(&d2).expect("load");
            assert!(
                loaded.profiles.is_empty(),
                "schema_version {bad_version} must not load"
            );
            assert!(
                loaded.ignored[0]
                    .reason
                    .contains("unsupported schema_version"),
                "unexpected reason for schema_version {bad_version}: {}",
                loaded.ignored[0].reason
            );
            let _ = std::fs::remove_dir_all(&d2);
        }
    }

    #[test]
    fn schema_v1_rejects_capture_section_and_v2_parses_optional_preferences() {
        for (label, capture_block) in [
            (
                "populated [capture]",
                "[capture]\npreferred_rgb_format = \"MJPG\"\n",
            ),
            ("empty [capture]", "[capture]\n"),
        ] {
            let d = dir();
            let v1_with_capture = format!("{}\n{capture_block}", valid_body("046d", "085e"));
            write(&d, "046d-085e.toml", &v1_with_capture);
            let loaded = load_dir(&d).expect("load");
            assert!(
                loaded.profiles.is_empty(),
                "schema v1 with {label} must be rejected"
            );
            assert!(
                loaded.ignored[0].reason.contains("capture"),
                "unexpected reason for {label}: {}",
                loaded.ignored[0].reason
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        let d = dir();
        let v2_body = |vid: &str, pid: &str, capture: &str| {
            format!(
                "{}{capture}",
                valid_body(vid, pid).replace("schema_version = 1", "schema_version = 2")
            )
        };
        write(
            &d,
            "04f2-b6bf.toml",
            &v2_body(
                "04f2",
                "b6bf",
                "[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"usb2\"\nparallel_stream_start = true\n",
            ),
        );
        write(
            &d,
            "3443-c803.toml",
            &v2_body(
                "3443",
                "c803",
                "[capture]\npreferred_rgb_format = \"NV12\"\npreferred_rgb_bus_speed = \"usb3\"\n",
            ),
        );
        write(
            &d,
            "1234-5678.toml",
            &v2_body(
                "1234",
                "5678",
                "[capture]\npreferred_rgb_format = \"YUYV\"\npreferred_rgb_bus_speed = \"any\"\n",
            ),
        );
        write(&d, "abcd-ef01.toml", &v2_body("abcd", "ef01", ""));
        let loaded = load_dir(&d).expect("load");
        assert!(
            loaded.ignored.is_empty(),
            "unexpected ignored: {:?}",
            loaded.ignored
        );
        assert_eq!(loaded.profiles.len(), 4);

        let p0 = loaded
            .profiles
            .iter()
            .find(|p| p.identity.vid == "04f2")
            .unwrap();
        assert_eq!(p0.schema_version, PROFILE_SCHEMA_VERSION_V2);
        assert_eq!(
            p0.capture,
            Some(ProfileCapturePreferences {
                preferred_rgb_format: Some(PreferredRgbFormat::Mjpg),
                preferred_rgb_bus_speed: Some(BusSpeedScope::Usb2),
                parallel_stream_start: Some(true),
            })
        );
        let p3 = loaded
            .profiles
            .iter()
            .find(|p| p.identity.vid == "abcd")
            .unwrap();
        assert_eq!(p3.capture, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn schema_v2_rejects_bus_speed_without_format_and_unknown_capture_keys() {
        let v2_prefix =
            valid_body("04f2", "b6bf").replace("schema_version = 1", "schema_version = 2");

        for (label, extra, expected_substr) in [
            (
                "bus speed without format",
                "[capture]\npreferred_rgb_bus_speed = \"usb2\"\n",
                "preferred_rgb_format",
            ),
            (
                "unknown capture key",
                "[capture]\npreferred_rgb_format = \"MJPG\"\nunknown_flag = true\n",
                "rejected",
            ),
            (
                "unknown format value",
                "[capture]\npreferred_rgb_format = \"RGB3\"\n",
                "rejected",
            ),
            (
                "unknown bus speed value",
                "[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"usb4\"\n",
                "rejected",
            ),
        ] {
            let d = dir();
            write(&d, "04f2-b6bf.toml", &format!("{v2_prefix}{extra}"));
            let loaded = load_dir(&d).expect("load");
            assert!(loaded.profiles.is_empty(), "{label} must be rejected");
            assert!(
                loaded.ignored[0].reason.contains(expected_substr),
                "{label} unexpected reason: {}",
                loaded.ignored[0].reason
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn resolve_capture_preferences_enforces_usb_bus_speed_scopes() {
        let d = dir();
        let v2 = |vid: &str, pid: &str, capture: &str| {
            format!(
                "{}{capture}",
                valid_body(vid, pid).replace("schema_version = 1", "schema_version = 2")
            )
        };
        write(&d, "0001-0001.toml", &valid_body("0001", "0001"));
        write(
            &d,
            "04f2-b6bf.toml",
            &v2(
                "04f2",
                "b6bf",
                "[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"usb2\"\nparallel_stream_start = true\n",
            ),
        );
        write(
            &d,
            "3443-c803.toml",
            &v2(
                "3443",
                "c803",
                "[capture]\npreferred_rgb_format = \"NV12\"\npreferred_rgb_bus_speed = \"usb3\"\n",
            ),
        );
        write(
            &d,
            "1111-2222.toml",
            &v2(
                "1111",
                "2222",
                "[capture]\npreferred_rgb_format = \"MJPG\"\n",
            ),
        );
        let loaded = load_dir(&d).expect("load");
        let _ = std::fs::remove_dir_all(&d);

        // v1 profile yields no capture preferences.
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x0001, 0x0001, 480_000),
            ResolvedCapturePreferences::default()
        );
        // usb2 matches 480_000, skips 0 and 5_000_000; parallel_stream_start persists.
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x04f2, 0xb6bf, 480_000),
            ResolvedCapturePreferences {
                preferred_rgb_format: Some(*b"MJPG"),
                parallel_stream_start: Some(true),
            }
        );
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x04f2, 0xb6bf, 5_000_000),
            ResolvedCapturePreferences {
                preferred_rgb_format: None,
                parallel_stream_start: Some(true),
            }
        );
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x04f2, 0xb6bf, 0),
            ResolvedCapturePreferences {
                preferred_rgb_format: None,
                parallel_stream_start: Some(true),
            }
        );
        // usb3 matches 5_000_000 and skips 480_000.
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x3443, 0xc803, 5_000_000),
            ResolvedCapturePreferences {
                preferred_rgb_format: Some(*b"NV12"),
                parallel_stream_start: None,
            }
        );
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x3443, 0xc803, 480_000),
            ResolvedCapturePreferences::default()
        );
        // Omitted bus speed defaults to Any (matches both USB 2 and USB 3).
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x1111, 0x2222, 480_000)
                .preferred_rgb_format,
            Some(*b"MJPG")
        );
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x1111, 0x2222, 5_000_000)
                .preferred_rgb_format,
            Some(*b"MJPG")
        );
        // Unknown device returns default.
        assert_eq!(
            resolve_capture_preferences(&loaded.profiles, 0x9999, 0x8888, 480_000),
            ResolvedCapturePreferences::default()
        );
    }

    #[test]
    fn runtime_profile_slot_installs_once_and_missing_lazy_dir_is_empty() {
        let missing_slot = OnceLock::new();
        assert!(runtime_profiles_in(
            &missing_slot,
            Path::new("/nonexistent-irlume-profiles-slot")
        )
        .is_empty());

        let d1 = dir();
        write(&d1, "046d-085e.toml", &valid_body("046d", "085e"));
        let d2 = dir();
        write(&d2, "3443-c803.toml", &valid_body("3443", "c803"));

        let slot = OnceLock::new();
        let first = load_and_install_into(&slot, &d1).expect("first install");
        assert_eq!(first.profiles.len(), 1);
        assert_eq!(runtime_profiles_in(&slot, &d2).len(), 1);
        assert_eq!(runtime_profiles_in(&slot, &d2)[0].identity.vid, "046d");

        // Second install is idempotent: returns d2 scan without replacing slot.
        let second = load_and_install_into(&slot, &d2).expect("second install");
        assert_eq!(second.profiles[0].identity.vid, "3443");
        assert_eq!(runtime_profiles_in(&slot, &d2)[0].identity.vid, "046d");

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn profile_rgb_format_env_defaults_on_and_disables_only_on_zero() {
        assert!(profile_rgb_format_enabled_from_env(None));
        assert!(profile_rgb_format_enabled_from_env(Some("")));
        assert!(profile_rgb_format_enabled_from_env(Some("1")));
        assert!(profile_rgb_format_enabled_from_env(Some("true")));
        assert!(profile_rgb_format_enabled_from_env(Some("false")));
        assert!(!profile_rgb_format_enabled_from_env(Some("0")));
        assert!(!profile_rgb_format_enabled_from_env(Some(" 0 \n")));
    }

    #[test]
    fn summarize_profiles_dir_reports_counts_ignored_reasons_and_rgb_applicability() {
        let missing = summarize_profiles_dir(
            Path::new("/nonexistent-irlume-profiles-summary"),
            None,
            true,
        );
        assert_eq!(missing.total_loaded(), 0);
        assert!(missing.ignored.is_empty());
        assert_eq!(missing.load_error, None);
        assert_eq!(missing.selected_rgb, None);
        assert!(missing.profile_rgb_format_enabled);

        let d = dir();
        let v2 = |vid: &str, pid: &str, capture: &str| {
            format!(
                "{}{capture}",
                valid_body(vid, pid).replace("schema_version = 1", "schema_version = 2")
            )
        };
        write(&d, "0001-0001.toml", &valid_body("0001", "0001"));
        write(
            &d,
            "04f2-b6bf.toml",
            &v2(
                "04f2",
                "b6bf",
                "[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"usb2\"\n",
            ),
        );
        write(
            &d,
            "046d-085e.toml",
            &v2(
                "046d",
                "085e",
                "[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"any\"\n",
            ),
        );
        // Future schema version 3: ignored as future data, not malformed.
        write(
            &d,
            "2222-3333.toml",
            &valid_body("2222", "3333").replace("schema_version = 1", "schema_version = 3"),
        );
        // Schema version 0 and noncanonical filename: malformed refusals.
        write(
            &d,
            "4444-5555.toml",
            &valid_body("4444", "5555").replace("schema_version = 1", "schema_version = 0"),
        );
        write(&d, "bad-name.toml", &valid_body("04f2", "b6bf"));

        let active = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x04f2,
                pid: 0xb6bf,
                speed_millimbps: 480_000,
                brio_concurrent_quirk: false,
            }),
            true,
        );
        assert_eq!(active.v1_count, 1);
        assert_eq!(active.v2_count, 2);
        assert_eq!(active.total_loaded(), 3);
        assert_eq!(active.ignored.len(), 3);
        assert_eq!(active.malformed_ignored_count(), 2);
        assert!(active
            .ignored
            .iter()
            .any(|i| i.file_name == "2222-3333.toml" && i.future_schema));
        assert!(active
            .ignored
            .iter()
            .any(|i| i.file_name == "4444-5555.toml" && !i.future_schema));
        assert!(active
            .ignored
            .iter()
            .any(|i| i.file_name == "bad-name.toml" && !i.future_schema));
        assert_eq!(
            active.selected_rgb,
            Some(SelectedRgbProfilePreference::Active {
                vid: "04f2".into(),
                pid: "b6bf".into(),
                format: PreferredRgbFormat::Mjpg,
                scope: BusSpeedScope::Usb2,
            })
        );

        // Suppressed by IRLUME_PROFILE_RGB_FORMAT=0.
        let suppressed = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x04f2,
                pid: 0xb6bf,
                speed_millimbps: 480_000,
                brio_concurrent_quirk: false,
            }),
            false,
        );
        assert!(!suppressed.profile_rgb_format_enabled);
        assert_eq!(
            suppressed.selected_rgb,
            Some(SelectedRgbProfilePreference::SuppressedByEnv {
                vid: "04f2".into(),
                pid: "b6bf".into(),
                format: PreferredRgbFormat::Mjpg,
            })
        );

        // Bus speed mismatch (usb2 scope on USB 3.0 link).
        let mismatch = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x04f2,
                pid: 0xb6bf,
                speed_millimbps: 5_000_000,
                brio_concurrent_quirk: false,
            }),
            true,
        );
        assert_eq!(
            mismatch.selected_rgb,
            Some(SelectedRgbProfilePreference::BusSpeedMismatch {
                vid: "04f2".into(),
                pid: "b6bf".into(),
                format: PreferredRgbFormat::Mjpg,
                scope: BusSpeedScope::Usb2,
                speed_millimbps: 5_000_000,
            })
        );

        // BRIO concurrent quirk preserved over schema v2 preference.
        let brio = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x046d,
                pid: 0x085e,
                speed_millimbps: 480_000,
                brio_concurrent_quirk: true,
            }),
            true,
        );
        assert_eq!(
            brio.selected_rgb,
            Some(SelectedRgbProfilePreference::BrioQuirkPreserved {
                vid: "046d".into(),
                pid: "085e".into(),
                format: PreferredRgbFormat::Mjpg,
            })
        );

        // Schema v1 profile declares no RGB format preference.
        let v1_match = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x0001,
                pid: 0x0001,
                speed_millimbps: 480_000,
                brio_concurrent_quirk: false,
            }),
            true,
        );
        assert_eq!(
            v1_match.selected_rgb,
            Some(SelectedRgbProfilePreference::NoRgbFormatPreference {
                vid: "0001".into(),
                pid: "0001".into(),
                schema_version: PROFILE_SCHEMA_VERSION_V1,
            })
        );

        // Unknown camera reports NoMatchingProfile.
        let unknown = summarize_profiles_dir(
            &d,
            Some(SelectedRgbIdentity {
                vid: 0x9999,
                pid: 0x8888,
                speed_millimbps: 480_000,
                brio_concurrent_quirk: false,
            }),
            true,
        );
        assert_eq!(
            unknown.selected_rgb,
            Some(SelectedRgbProfilePreference::NoMatchingProfile)
        );

        // Structural I/O error (regular file passed as directory).
        let not_a_dir = d.join("0001-0001.toml");
        let errored = summarize_profiles_dir(&not_a_dir, None, true);
        assert!(errored.load_error.is_some());
        assert_eq!(errored.total_loaded(), 0);

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn future_schema_version_with_new_fields_stays_future_data_while_broken_toml_is_malformed() {
        let d_future = dir();
        // Realistic future schema v3 file carrying new top-level keys, new
        // [capture] keys, new enum values, and a brand-new section.
        write(
            &d_future,
            "04f2-b6bf.toml",
            &format!(
                "schema_version = 3\n\
                 future_top_level_flag = true\n\
                 [identity]\n\
                 vid = \"04f2\"\n\
                 pid = \"b6bf\"\n\
                 model = \"Future Camera\"\n\
                 [evidence]\n\
                 measured_at_unix = 1789495789\n\
                 method = \"irlume camera-tune --emit-record\"\n\
                 artifact_sha256 = \"{}\"\n\
                 [capture]\n\
                 preferred_rgb_format = \"H264\"\n\
                 future_capture_knob = 42\n\
                 [future_v3_section]\n\
                 enabled = true\n",
                "b".repeat(64)
            ),
        );
        let future_summary = summarize_profiles_dir(&d_future, None, true);
        assert_eq!(future_summary.total_loaded(), 0);
        assert_eq!(future_summary.ignored.len(), 1);
        assert_eq!(future_summary.malformed_ignored_count(), 0);
        assert!(future_summary.ignored[0].future_schema);
        assert!(
            future_summary.ignored[0]
                .reason
                .contains("unsupported schema_version 3"),
            "unexpected reason: {}",
            future_summary.ignored[0].reason
        );
        let _ = std::fs::remove_dir_all(&d_future);

        // Broken TOML syntax claiming schema_version = 3 must stay malformed.
        let d_broken = dir();
        write(
            &d_broken,
            "04f2-b6bf.toml",
            "schema_version = 3\nbroken = [unterminated\n",
        );
        let broken_summary = summarize_profiles_dir(&d_broken, None, true);
        assert_eq!(broken_summary.total_loaded(), 0);
        assert_eq!(broken_summary.ignored.len(), 1);
        assert_eq!(broken_summary.malformed_ignored_count(), 1);
        assert!(!broken_summary.ignored[0].future_schema);
        let _ = std::fs::remove_dir_all(&d_broken);

        // Non-positive schema versions (0, -1) are malformed, not future data.
        for bad_ver in [0i64, -1i64] {
            let d_bad = dir();
            write(
                &d_bad,
                "04f2-b6bf.toml",
                &valid_body("04f2", "b6bf")
                    .replace("schema_version = 1", &format!("schema_version = {bad_ver}")),
            );
            let bad_summary = summarize_profiles_dir(&d_bad, None, true);
            assert_eq!(bad_summary.total_loaded(), 0);
            assert_eq!(bad_summary.malformed_ignored_count(), 1);
            assert!(!bad_summary.ignored[0].future_schema);
            let _ = std::fs::remove_dir_all(&d_bad);
        }
    }

    #[cfg(unix)]
    #[test]
    fn summarize_profiles_dir_rejects_live_and_dangling_symlinks_and_writable_files() {
        use std::os::unix::fs::PermissionsExt;

        let d = dir();
        let target_dir = dir();
        let target_file = target_dir.join("real.toml");
        std::fs::write(&target_file, valid_body("046d", "085e")).expect("write target");

        // 1. Live symlink to regular file.
        std::os::unix::fs::symlink(&target_file, d.join("046d-085e.toml")).expect("live symlink");
        // 2. Dangling symlink to nonexistent target (must NOT be silently skipped).
        std::os::unix::fs::symlink(
            target_dir.join("does-not-exist.toml"),
            d.join("1111-2222.toml"),
        )
        .expect("dangling symlink");
        // 3. Symlink to a directory.
        std::os::unix::fs::symlink(&target_dir, d.join("3333-4444.toml")).expect("dir symlink");
        // 4. Group-writable (0o664) regular file.
        let group_writable = d.join("5555-6666.toml");
        std::fs::write(&group_writable, valid_body("5555", "6666")).expect("group writable");
        std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o664))
            .expect("chmod 0664");
        // 5. World-writable (0o666) regular file.
        let world_writable = d.join("7777-8888.toml");
        std::fs::write(&world_writable, valid_body("7777", "8888")).expect("world writable");
        std::fs::set_permissions(&world_writable, std::fs::Permissions::from_mode(0o666))
            .expect("chmod 0666");

        let summary = summarize_profiles_dir(&d, None, true);
        assert_eq!(summary.total_loaded(), 0);
        assert_eq!(summary.ignored.len(), 5, "{:?}", summary.ignored);
        assert_eq!(summary.malformed_ignored_count(), 5);
        for item in &summary.ignored {
            assert!(!item.future_schema, "{item:?}");
        }
        for name in ["046d-085e.toml", "1111-2222.toml", "3333-4444.toml"] {
            assert!(
                summary
                    .ignored
                    .iter()
                    .any(|i| i.file_name == name && i.reason.contains("not a regular file")),
                "expected symlink refusal for {name}, got {:?}",
                summary.ignored
            );
        }
        for name in ["5555-6666.toml", "7777-8888.toml"] {
            assert!(
                summary
                    .ignored
                    .iter()
                    .any(|i| i.file_name == name && i.reason.contains("group- or world-writable")),
                "expected permission refusal for {name}, got {:?}",
                summary.ignored
            );
        }

        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn profile_rgb_format_enabled_reads_process_env_under_lock() {
        let _lock = crate::testenv::env_lock();
        let _cfg = crate::testenv::empty_config_dir();
        let _unset = crate::testenv::EnvGuard::unset(PROFILE_RGB_FORMAT_ENV);
        assert!(profile_rgb_format_enabled());
        let _off = crate::testenv::EnvGuard::set(PROFILE_RGB_FORMAT_ENV, "0");
        assert!(!profile_rgb_format_enabled());
        let _off_ws = crate::testenv::EnvGuard::set(PROFILE_RGB_FORMAT_ENV, " 0 ");
        assert!(!profile_rgb_format_enabled());
        let _on = crate::testenv::EnvGuard::set(PROFILE_RGB_FORMAT_ENV, "1");
        assert!(profile_rgb_format_enabled());
        let _other = crate::testenv::EnvGuard::set(PROFILE_RGB_FORMAT_ENV, "false");
        assert!(profile_rgb_format_enabled());
    }

    #[test]
    fn profile_rgb_format_reads_settings_conf_live_with_env_precedence() {
        let _lock = crate::testenv::env_lock();
        let dir = std::env::temp_dir().join(format!(
            "irlume-profile-rgb-fmt-settings-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cfg = crate::testenv::EnvGuard::set("IRLUME_CONFIG_DIR", dir.to_str().unwrap());
        let _unset = crate::testenv::EnvGuard::unset(PROFILE_RGB_FORMAT_ENV);

        std::fs::write(dir.join("settings.conf"), "profile_rgb_format=ignore\n").unwrap();
        assert!(!profile_rgb_format_enabled());

        let _env_auto = crate::testenv::EnvGuard::set(PROFILE_RGB_FORMAT_ENV, "1");
        assert!(profile_rgb_format_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_profile_str_validates_v1_v2_future_oversized_and_malformed_inputs() {
        let v1 = parse_profile_str("046d-085e.toml", &valid_body("046d", "085e"))
            .expect("valid v1 profile");
        assert_eq!(v1.schema_version, PROFILE_SCHEMA_VERSION_V1);
        assert_eq!(v1.capture, None);

        let v2_text = format!(
            "{}[capture]\npreferred_rgb_format = \"MJPG\"\npreferred_rgb_bus_speed = \"usb2\"\nparallel_stream_start = true\n",
            valid_body("04f2", "b6bf").replace("schema_version = 1", "schema_version = 2")
        );
        let v2 = parse_profile_str("04f2-b6bf.toml", &v2_text).expect("valid v2 profile");
        assert_eq!(v2.schema_version, PROFILE_SCHEMA_VERSION_V2);
        assert_eq!(
            v2.capture,
            Some(ProfileCapturePreferences {
                preferred_rgb_format: Some(PreferredRgbFormat::Mjpg),
                preferred_rgb_bus_speed: Some(BusSpeedScope::Usb2),
                parallel_stream_start: Some(true),
            })
        );

        let future_text = format!(
            "{}future_flag = true\n",
            valid_body("04f2", "b6bf").replace("schema_version = 1", "schema_version = 3")
        );
        let future_err =
            parse_profile_str("04f2-b6bf.toml", &future_text).expect_err("v3 must be refused");
        assert!(future_err.future_schema);
        assert!(future_err
            .to_string()
            .contains("unsupported schema_version 3"));

        let oversized = "a".repeat((MAX_PROFILE_BYTES as usize) + 1);
        let size_err =
            parse_profile_str("04f2-b6bf.toml", &oversized).expect_err("oversized must fail");
        assert!(!size_err.future_schema);
        assert!(size_err.reason.contains("larger than"));

        let name_err = parse_profile_str("../04f2-b6bf.toml", &valid_body("04f2", "b6bf"))
            .expect_err("traversal filename must fail");
        assert!(!name_err.future_schema);

        let huge_name = format!("{}.toml", "x".repeat(4096));
        let huge_name_err = parse_profile_str(&huge_name, &valid_body("04f2", "b6bf"))
            .expect_err("oversized filename must fail with bounded error");
        assert!(!huge_name_err.future_schema);
        assert!(huge_name_err.reason.contains("larger than"));
        assert!(
            huge_name_err.reason.len() < 128,
            "oversized filename error must not echo input (got {} bytes)",
            huge_name_err.reason.len()
        );

        // Deeply nested TOML must fail cleanly without stack overflow.
        let deep = format!("a = {}{}", "[".repeat(256), "]".repeat(256));
        let deep_err =
            parse_profile_str("04f2-b6bf.toml", &deep).expect_err("deep nesting must fail");
        assert!(!deep_err.future_schema);
    }
}

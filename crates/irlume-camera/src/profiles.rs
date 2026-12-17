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

/// Loads every profile in `dir`. A missing `dir` is an empty set, not an
/// error: profiles are optional. Every refusal is recorded per file.
///
/// # Errors
///
/// Returns [`LoadError`] only for structural problems (the path exists but
/// is not a directory; the directory cannot be read). Per-file problems are
/// refusals recorded in [`LoadedProfiles::ignored`].
pub fn load_dir(dir: &Path) -> Result<LoadedProfiles, LoadError> {
    let mut loaded = LoadedProfiles::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(loaded),
        Err(error) => return Err(LoadError::Io(error)),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_file() && path.extension().is_some_and(|e| e == "toml"))
        .collect();
    paths.sort();
    for path in paths {
        match load_one(&path) {
            Ok(profile) => {
                let already = loaded.profiles.iter().any(|existing| {
                    existing.identity.vid == profile.identity.vid
                        && existing.identity.pid == profile.identity.pid
                });
                if already {
                    loaded.ignored.push(IgnoredProfile {
                        reason: format!(
                            "duplicate identity {}:{} (first file wins)",
                            profile.identity.vid, profile.identity.pid
                        ),
                        path,
                    });
                } else {
                    loaded.profiles.push(profile);
                }
            }
            Err(reason) => loaded.ignored.push(IgnoredProfile { path, reason }),
        }
    }
    Ok(loaded)
}

/// Loads and validates one file. The checks, in order: the filename is the
/// canonical `<vid>-<pid>.toml` (no traversal shape survives this), the
/// file is a regular non-symlink file within the trusted tree with sane
/// size and no group/world-write permission bits, the TOML parses with no
/// unknown keys at any level,
/// the schema version is supported, field bounds hold, and the identity
/// agrees with the filename.
fn load_one(path: &Path) -> Result<CameraProfile, String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "filename is not UTF-8".to_string())?;
    let stem = file_name
        .strip_suffix(".toml")
        .ok_or_else(|| "not a .toml file".to_string())?;
    let (vid, pid) = stem
        .split_once('-')
        .ok_or_else(|| format!("filename {file_name} is not <vid>-<pid>.toml"))?;
    if !is_four_hex(vid) || !is_four_hex(pid) {
        return Err(format!(
            "filename {file_name} does not name lowercase four-hex vid and pid"
        ));
    }
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| format!("cannot stat: {error}"))?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() {
        return Err("not a regular file".to_string());
    }
    if metadata.len() > MAX_PROFILE_BYTES {
        return Err(format!("larger than {MAX_PROFILE_BYTES} bytes"));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err("group- or world-writable".to_string());
    }
    let text = std::fs::read_to_string(path).map_err(|error| format!("cannot read: {error}"))?;
    let profile: CameraProfile =
        toml::from_str(&text).map_err(|error| format!("rejected: {error}"))?;
    if !matches!(
        profile.schema_version,
        PROFILE_SCHEMA_VERSION_V1 | PROFILE_SCHEMA_VERSION_V2
    ) {
        return Err(format!(
            "unsupported schema_version {} (loader supports {PROFILE_SCHEMA_VERSION_V1} or {PROFILE_SCHEMA_VERSION_V2})",
            profile.schema_version
        ));
    }
    if profile.schema_version == PROFILE_SCHEMA_VERSION_V1 && profile.capture.is_some() {
        return Err("[capture] section is only allowed in schema_version 2".to_string());
    }
    if let Some(capture) = profile.capture.as_ref() {
        if capture.preferred_rgb_bus_speed.is_some() && capture.preferred_rgb_format.is_none() {
            return Err("preferred_rgb_bus_speed requires preferred_rgb_format".to_string());
        }
    }
    for text in [
        &profile.identity.vid,
        &profile.identity.pid,
        &profile.identity.model,
        &profile.evidence.method,
        &profile.evidence.artifact_sha256,
    ] {
        if text.is_empty() || text.len() > MAX_STRING_BYTES {
            return Err("string field empty or out of bounds".to_string());
        }
    }
    if profile.identity.vid != vid || profile.identity.pid != pid {
        return Err(format!(
            "identity {}:{} disagrees with filename {file_name}",
            profile.identity.vid, profile.identity.pid
        ));
    }
    if profile.evidence.artifact_sha256.len() != 64
        || !profile
            .evidence
            .artifact_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("artifact_sha256 is not 64 lowercase hex characters".to_string());
    }
    Ok(profile)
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
}

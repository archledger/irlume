// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Canonical typed registry and live readers for `/etc/irlume/settings.conf`.
//!
//! Every operator-tunable setting stored in `settings.conf` (and its optional
//! `IRLUME_*` environment override) is defined once here so `irlume-camera`,
//! `irlume-auth`, `irlume-daemon`, and `irlume-cli` share identical keys,
//! precedence, validation, canonicalization, and non-secret observation
//! semantics.
//!
//! Precedence for settings that support an environment variable is always:
//! `IRLUME_*` environment variable > `/etc/irlume/settings.conf` > built-in default.
//!
//! Deliberately out of scope (never registered here): raw persistent V4L2
//! sliders, raw UVC extension-unit hex writes (#159), PAD disable switches,
//! TPM cryptographic keys, and systemd unit/drop-in rewriting.

#![forbid(unsafe_code)]

use crate::config::{self, KvLine, SETTINGS_CONF};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fmt;
use std::str::FromStr;

/// Current schema version of [`SettingsSnapshot`].
pub const SETTINGS_SNAPSHOT_SCHEMA: u32 = 1;

/// Maximum explicit authentication grace window accepted by `grace_ms` and
/// `IRLUME_GRACE_MS` (milliseconds). Matches `irlume-auth`'s ceiling.
pub const MAX_GRACE_MS: u64 = 60_000;

/// Built-in default grace window for login and lock-screen services (ms).
pub const DEFAULT_LOGIN_GRACE_MS: u64 = 15_000;

/// Built-in default grace window for privileged services (`sudo`, `su`,
/// `doas`, polkit) when grouped PAD collection is not used (ms).
pub const DEFAULT_PRIVILEGED_GRACE_MS: u64 = 10_000;

/// Top-level CLI and TUI grouping for a registered setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSection {
    /// Camera lighting, IR washout, and camera hardware policy settings.
    Camera,
    /// General authentication security, performance, and model cache settings.
    Settings,
    /// Forward-compatibility fallback for sections sent by a newer daemon.
    #[default]
    #[serde(other)]
    Unknown,
}

impl SettingSection {
    /// Canonical lowercase CLI/JSON slug for this section.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Camera => "camera",
            Self::Settings => "settings",
            Self::Unknown => "unknown",
        }
    }
}

/// Fine-grained category grouping for a registered setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingCategory {
    /// RGB camera lighting, exposure, focus, zoom, and shipped format profile settings.
    CameraRgb,
    /// IR camera Face-AE ROI, zoom reset, and ambient subtraction settings.
    CameraIr,
    /// Camera trust, laptop lid posture, and paired stream startup ordering.
    CameraHardware,
    /// Machine-wide sensor policy, privileged consent, biopolicy, and split-camera policy.
    GeneralSecurity,
    /// Authentication grace window and prepacked ONNX model cache settings.
    PerformanceCache,
    /// Forward-compatibility fallback for categories sent by a newer daemon.
    #[default]
    #[serde(other)]
    Unknown,
}

impl SettingCategory {
    /// Canonical order of all known categories.
    pub const ALL: &'static [Self] = &[
        Self::CameraRgb,
        Self::CameraIr,
        Self::CameraHardware,
        Self::GeneralSecurity,
        Self::PerformanceCache,
    ];

    /// Top-level section that owns this category.
    #[must_use]
    pub const fn section(self) -> SettingSection {
        match self {
            Self::CameraRgb | Self::CameraIr | Self::CameraHardware => SettingSection::Camera,
            Self::GeneralSecurity | Self::PerformanceCache => SettingSection::Settings,
            Self::Unknown => SettingSection::Unknown,
        }
    }

    /// Human-readable heading for terminal and TUI views.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::CameraRgb => "Camera Controls - RGB Lighting",
            Self::CameraIr => "Camera Controls - IR & Washout",
            Self::CameraHardware => "Camera Controls - Hardware Policy",
            Self::GeneralSecurity => "General & Security",
            Self::PerformanceCache => "Performance & Cache",
            Self::Unknown => "Other",
        }
    }
}

/// When a saved change in `/etc/irlume/settings.conf` takes effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingApplyMode {
    /// Read live on the next camera open or authentication attempt; no restart needed.
    #[default]
    Live,
    /// Read live on per-request checks, and also evaluated at daemon startup;
    /// restarting `irlumed` is recommended so startup behavior matches.
    RestartRecommended,
    /// Read at `irlumed` startup only; requires `sudo systemctl restart irlumed`.
    RestartRequired,
    /// Forward-compatibility fallback for apply modes sent by a newer daemon.
    #[serde(other)]
    Unknown,
}

impl SettingApplyMode {
    /// Canonical lowercase slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::RestartRecommended => "restart_recommended",
            Self::RestartRequired => "restart_required",
            Self::Unknown => "unknown",
        }
    }
}

/// Value domain for a registered setting definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingValueKind {
    /// Boolean flag stored canonically as `"1"` or `"0"`.
    Bool,
    /// Closed set of canonical lowercase enum strings.
    Enum(&'static [&'static str]),
    /// Optional bounded unsigned integer (absent restores built-in defaults).
    BoundedU64 { min: u64, max: u64 },
}

impl SettingValueKind {
    /// Wire-safe representation for [`SettingObservation`].
    #[must_use]
    pub const fn wire_kind(self) -> SettingValueKindWire {
        match self {
            Self::Bool => SettingValueKindWire::Bool,
            Self::Enum(_) => SettingValueKindWire::Enum,
            Self::BoundedU64 { .. } => SettingValueKindWire::BoundedU64,
        }
    }
}

/// Forward-compatible wire tag describing a setting's value kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingValueKindWire {
    /// Boolean (`"1"` / `"0"`).
    #[default]
    Bool,
    /// Closed enum string.
    Enum,
    /// Bounded unsigned 64-bit integer.
    BoundedU64,
    /// Forward-compatibility fallback for kinds sent by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Security and risk classification for a registered setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSafety {
    /// Routine tuning or performance setting without direct security relaxation.
    #[default]
    Standard,
    /// Experimental capture or matching behavior that requires care (such as re-enrollment).
    Experimental,
    /// Opt-in security hardening gate (default off; turning off or resetting weakens posture).
    SecurityHardening,
    /// Security-sensitive policy where moving away from the safe default weakens protection
    /// or enters an unqualified mode and requires explicit `--yes` confirmation.
    SecurityImpact,
    /// Forward-compatibility fallback for safety levels sent by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Provenance of one observed setting value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    /// Neither env override nor `settings.conf` specifies the key; built-in default applies.
    #[default]
    Default,
    /// Active value comes from `/etc/irlume/settings.conf`.
    File,
    /// Active value comes from an `IRLUME_*` environment override.
    EnvOverride,
    /// `settings.conf` exists (or traverses a dangling link) but could not be read.
    Unreadable,
    /// `settings.conf` holds a malformed, duplicate, or out-of-range value for this key.
    Invalid,
    /// Forward-compatibility fallback for sources sent by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Overall readability state of `/etc/irlume/settings.conf` during snapshot observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsFileState {
    /// `settings.conf` does not exist (built-in defaults apply unless env-overridden).
    #[default]
    Absent,
    /// `settings.conf` exists and was read cleanly as a regular UTF-8 file.
    Readable,
    /// `settings.conf` exists (or traverses a dangling symlink) and could not be read.
    Unreadable,
    /// Forward-compatibility fallback for states sent by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// Policy controlling `V4L2_CID_BACKLIGHT_COMPENSATION` during RGB capture sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RgbBlcPolicy {
    /// Boost cameras whose valid hardware `GET_DEF` is `0` up to `min(2, max)`;
    /// leave cameras with hardware `GET_DEF >= 1` (or out-of-range `GET_DEF`)
    /// untouched (default).
    #[default]
    Auto,
    /// Temporarily boost writable integer backlight compensation up to
    /// `min(2, max)` and restore on session drop.
    Boost,
    /// Leave `V4L2_CID_BACKLIGHT_COMPENSATION` untouched (zero V4L2 control ioctls).
    Keep,
    /// Actively write hardware `0` (when `minimum == 0`) during RGB sessions
    /// and restore the displaced value on session drop.
    Zero,
}

impl RgbBlcPolicy {
    /// Canonical lowercase config string (`"auto"`, `"boost"`, `"keep"`, or `"zero"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Boost => "boost",
            Self::Keep => "keep",
            Self::Zero => "zero",
        }
    }

    /// Parse a canonical RGB backlight-compensation policy token (ASCII
    /// case-insensitive, trimmed).
    ///
    /// Rejects `"off"`, `"0"`, `"1"`, and all boolean aliases so `"off"` can
    /// never silently invert between `keep` (leave hardware untouched) and
    /// `zero` (write hardware `0`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            Some(Self::Auto)
        } else if trimmed.eq_ignore_ascii_case("boost") {
            Some(Self::Boost)
        } else if trimmed.eq_ignore_ascii_case("keep") {
            Some(Self::Keep)
        } else if trimmed.eq_ignore_ascii_case("zero") {
            Some(Self::Zero)
        } else {
            None
        }
    }
}

impl fmt::Display for RgbBlcPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RgbBlcPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("invalid rgb_blc_policy '{s}'"))
    }
}

/// Behavior of shipped schema-v2 `[capture].preferred_rgb_format` preferences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileRgbFormat {
    /// Honor shipped schema-v2 `[capture].preferred_rgb_format` preferences (default).
    #[default]
    Auto,
    /// Ignore shipped profile RGB format preferences and fall through to standard/USB 2.0 order.
    Ignore,
}

impl ProfileRgbFormat {
    /// Canonical config string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ignore => "ignore",
        }
    }

    /// Whether shipped schema-v2 `[capture].preferred_rgb_format` preferences are enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Auto)
    }
}

/// Behavior of shipped schema-v3 `[capture].preferred_rgb_blc` preferences.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileRgbBlc {
    /// Honor shipped schema-v3 `[capture].preferred_rgb_blc` preferences (default).
    #[default]
    Auto,
    /// Ignore shipped profile RGB BLC preferences and fall through to compiled `auto`.
    Ignore,
}

impl ProfileRgbBlc {
    /// Canonical config string (`"auto"` or `"ignore"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ignore => "ignore",
        }
    }

    /// Whether shipped schema-v3 `[capture].preferred_rgb_blc` preferences are enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Auto)
    }
}

/// Startup activation ordering policy for paired RGB+IR UVC sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParallelStreamStart {
    /// Automatic selection (distinct endpoints parallel, BRIO IR-first, profile opt-out respected).
    #[default]
    Auto,
    /// Force RGB-first sequential stream activation (`IRLUME_PARALLEL_STREAM_START=0`).
    Sequential,
    /// Force parallel stream activation with RGB-first fallback on non-split, non-blocklisted pairs (`IRLUME_PARALLEL_STREAM_START=1`).
    Parallel,
}

impl ParallelStreamStart {
    /// Canonical config string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Sequential => "sequential",
            Self::Parallel => "parallel",
        }
    }

    /// Compatibility token for `irlume-camera`'s `resolve_pair_startup_order` and
    /// `clamp_pair_startup_order` (`None` for auto, `Some("0")` for sequential,
    /// `Some("1")` for parallel).
    #[must_use]
    pub const fn as_override_token(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Sequential => Some("0"),
            Self::Parallel => Some("1"),
        }
    }
}

/// Canonical identifier for every registered setting on this build (23 keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingKey {
    /// `rgb_blc` (`IRLUME_RGB_BLC`).
    RgbBlc,
    /// `rgb_blc_policy` (`IRLUME_RGB_BLC_POLICY`).
    RgbBlcPolicy,
    /// `rgb_fixed_framerate` (`IRLUME_RGB_FIXED_FRAMERATE`).
    RgbFixedFramerate,
    /// `rgb_auto_exposure` (`IRLUME_RGB_AUTO_EXPOSURE`).
    RgbAutoExposure,
    /// `rgb_antiflicker` (`IRLUME_RGB_ANTIFLICKER`).
    RgbAntiflicker,
    /// `rgb_auto_focus` (`IRLUME_RGB_AUTO_FOCUS`).
    RgbAutoFocus,
    /// `rgb_zoom_reset` (`IRLUME_RGB_ZOOM_RESET`).
    RgbZoomReset,
    /// `profile_rgb_format` (`IRLUME_PROFILE_RGB_FORMAT`).
    ProfileRgbFormat,
    /// `profile_rgb_blc` (`IRLUME_PROFILE_RGB_BLC`).
    ProfileRgbBlc,
    /// `ir_face_roi` (`IRLUME_IR_FACE_ROI`).
    IrFaceRoi,
    /// `ir_face_roi_proactive` (`IRLUME_IR_FACE_ROI_PROACTIVE`).
    IrFaceRoiProactive,
    /// `ir_zoom_reset` (`IRLUME_IR_ZOOM_RESET`).
    IrZoomReset,
    /// `ir_ambient_subtract` (`IRLUME_IR_AMBIENT_SUBTRACT`).
    IrAmbientSubtract,
    /// `forbid_external_cameras` (`IRLUME_FORBID_EXTERNAL_CAMERAS`, legacy `IRLUME_CAMERA_REQUIRE_FIXED`).
    ForbidExternalCameras,
    /// `ignore_lid_state` (`IRLUME_IGNORE_LID_STATE`).
    IgnoreLidState,
    /// `parallel_stream_start` (`IRLUME_PARALLEL_STREAM_START`).
    ParallelStreamStart,
    /// `face_sensor_policy` (no env override).
    FaceSensorPolicy,
    /// `privileged_face_consent` (`IRLUME_PRIVILEGED_FACE_CONSENT`).
    PrivilegedFaceConsent,
    /// `enforce_biopolicy` (`IRLUME_ENFORCE_BIOPOLICY`).
    EnforceBiopolicy,
    /// `privileged_grouped_pad_evidence` (`IRLUME_PRIVILEGED_GROUPED_PAD`).
    PrivilegedGroupedPadEvidence,
    /// `allow_external_split_cameras` (no env override).
    AllowExternalSplitCameras,
    /// `grace_ms` (`IRLUME_GRACE_MS`).
    GraceMs,
    /// `model_cache` (`IRLUME_MODEL_CACHE`).
    ModelCache,
}

impl SettingKey {
    /// All 23 registered settings in canonical display order.
    pub const ALL: &'static [Self; 23] = &[
        Self::RgbBlc,
        Self::RgbBlcPolicy,
        Self::RgbFixedFramerate,
        Self::RgbAutoExposure,
        Self::RgbAntiflicker,
        Self::RgbAutoFocus,
        Self::RgbZoomReset,
        Self::ProfileRgbFormat,
        Self::ProfileRgbBlc,
        Self::IrFaceRoi,
        Self::IrFaceRoiProactive,
        Self::IrZoomReset,
        Self::IrAmbientSubtract,
        Self::ForbidExternalCameras,
        Self::IgnoreLidState,
        Self::ParallelStreamStart,
        Self::FaceSensorPolicy,
        Self::PrivilegedFaceConsent,
        Self::EnforceBiopolicy,
        Self::PrivilegedGroupedPadEvidence,
        Self::AllowExternalSplitCameras,
        Self::GraceMs,
        Self::ModelCache,
    ];

    /// Look up a registered setting key by its canonical `settings.conf` name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let trimmed = name.trim();
        ALL_SETTINGS
            .iter()
            .find(|def| def.name == trimmed)
            .map(|def| def.key)
    }

    /// Canonical `settings.conf` key name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.def().name
    }

    /// Static registry metadata for this key.
    #[must_use]
    pub const fn def(self) -> &'static SettingDef {
        &ALL_SETTINGS[self as usize]
    }
}

impl fmt::Display for SettingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SettingKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown setting '{s}'"))
    }
}

/// Static metadata describing one registered setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingDef {
    /// Typed key identifier.
    pub key: SettingKey,
    /// Canonical `settings.conf` key name.
    pub name: &'static str,
    /// Primary environment variable override, when supported.
    pub env_var: Option<&'static str>,
    /// Legacy environment variable override, when supported.
    pub legacy_env_var: Option<&'static str>,
    /// Grouping category.
    pub category: SettingCategory,
    /// Value domain and validation rules.
    pub value_kind: SettingValueKind,
    /// Built-in default in canonical form, or `None` when service-dependent (`grace_ms`).
    pub default_value: Option<&'static str>,
    /// When a saved change takes effect.
    pub apply_mode: SettingApplyMode,
    /// Security classification.
    pub safety: SettingSafety,
    /// Short one-line description for CLI and TUI help.
    pub summary: &'static str,
}

const RGB_BLC_POLICY_VALUES: &[&str] = &["auto", "boost", "keep", "zero"];
const PROFILE_RGB_FORMAT_VALUES: &[&str] = &["auto", "ignore"];
const PARALLEL_STREAM_START_VALUES: &[&str] = &["auto", "sequential", "parallel"];
const FACE_SENSOR_POLICY_VALUES: &[&str] = &["dual", "ir-only-experimental"];

/// Complete canonical table of all 23 registered settings, indexed by `SettingKey as usize`.
pub const ALL_SETTINGS: [SettingDef; 23] = [
    SettingDef {
        key: SettingKey::RgbBlc,
        name: "rgb_blc",
        env_var: Some("IRLUME_RGB_BLC"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Master kill switch for V4L2 backlight compensation during RGB sessions (0 forces keep)",
    },
    SettingDef {
        key: SettingKey::RgbBlcPolicy,
        name: "rgb_blc_policy",
        env_var: Some("IRLUME_RGB_BLC_POLICY"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Enum(RGB_BLC_POLICY_VALUES),
        default_value: Some("auto"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "V4L2 backlight compensation policy when rgb_blc=1: auto (boost def=0 only), boost, keep, or zero",
    },
    SettingDef {
        key: SettingKey::RgbFixedFramerate,
        name: "rgb_fixed_framerate",
        env_var: Some("IRLUME_RGB_FIXED_FRAMERATE"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily disable V4L2 exposure-auto-priority to keep steady RGB frame rate",
    },
    SettingDef {
        key: SettingKey::RgbAutoExposure,
        name: "rgb_auto_exposure",
        env_var: Some("IRLUME_RGB_AUTO_EXPOSURE"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily switch manual RGB exposure to aperture-priority or auto during capture",
    },
    SettingDef {
        key: SettingKey::RgbAntiflicker,
        name: "rgb_antiflicker",
        env_var: Some("IRLUME_RGB_ANTIFLICKER"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily enable auto power-line anti-flicker when disabled (preserves 50/60 Hz)",
    },
    SettingDef {
        key: SettingKey::RgbAutoFocus,
        name: "rgb_auto_focus",
        env_var: Some("IRLUME_RGB_AUTO_FOCUS"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily enable continuous RGB autofocus when disabled and restore on exit",
    },
    SettingDef {
        key: SettingKey::RgbZoomReset,
        name: "rgb_zoom_reset",
        env_var: Some("IRLUME_RGB_ZOOM_RESET"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily reset RGB digital zoom to wide angle during capture and restore on exit",
    },
    SettingDef {
        key: SettingKey::ProfileRgbFormat,
        name: "profile_rgb_format",
        env_var: Some("IRLUME_PROFILE_RGB_FORMAT"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Enum(PROFILE_RGB_FORMAT_VALUES),
        default_value: Some("auto"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Honor (auto) or ignore (ignore) shipped schema-v2 camera RGB format preferences",
    },
    SettingDef {
        key: SettingKey::ProfileRgbBlc,
        name: "profile_rgb_blc",
        env_var: Some("IRLUME_PROFILE_RGB_BLC"),
        legacy_env_var: None,
        category: SettingCategory::CameraRgb,
        value_kind: SettingValueKind::Enum(PROFILE_RGB_FORMAT_VALUES),
        default_value: Some("auto"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Honor (auto) or ignore (ignore) shipped schema-v3 camera RGB BLC preferences",
    },
    SettingDef {
        key: SettingKey::IrFaceRoi,
        name: "ir_face_roi",
        env_var: Some("IRLUME_IR_FACE_ROI"),
        legacy_env_var: None,
        category: SettingCategory::CameraIr,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Enable native-IR UVC 1.50 Face-AE ROI (proactive Round 1 and reactive washout) on Linux >= 6.15",
    },
    SettingDef {
        key: SettingKey::IrFaceRoiProactive,
        name: "ir_face_roi_proactive",
        env_var: Some("IRLUME_IR_FACE_ROI_PROACTIVE"),
        legacy_env_var: None,
        category: SettingCategory::CameraIr,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Enable proactive Round-1 native-IR UVC 1.50 Face-AE ROI on clean detections (also disabled when ir_face_roi=0)",
    },
    SettingDef {
        key: SettingKey::IrZoomReset,
        name: "ir_zoom_reset",
        env_var: Some("IRLUME_IR_ZOOM_RESET"),
        legacy_env_var: None,
        category: SettingCategory::CameraIr,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Temporarily reset IR digital zoom to wide angle during capture and restore on exit",
    },
    SettingDef {
        key: SettingKey::IrAmbientSubtract,
        name: "ir_ambient_subtract",
        env_var: Some("IRLUME_IR_AMBIENT_SUBTRACT"),
        legacy_env_var: None,
        category: SettingCategory::CameraIr,
        value_kind: SettingValueKind::Bool,
        default_value: Some("0"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Experimental,
        summary: "Experimental motion-compensated lit-minus-ambient IR subtraction (re-enroll after toggling)",
    },
    SettingDef {
        key: SettingKey::ForbidExternalCameras,
        name: "forbid_external_cameras",
        env_var: Some("IRLUME_FORBID_EXTERNAL_CAMERAS"),
        legacy_env_var: Some("IRLUME_CAMERA_REQUIRE_FIXED"),
        category: SettingCategory::CameraHardware,
        value_kind: SettingValueKind::Bool,
        default_value: Some("0"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityHardening,
        summary: "Restrict face authentication to cameras the kernel reports as removable: fixed",
    },
    SettingDef {
        key: SettingKey::IgnoreLidState,
        name: "ignore_lid_state",
        env_var: Some("IRLUME_IGNORE_LID_STATE"),
        legacy_env_var: None,
        category: SettingCategory::CameraHardware,
        value_kind: SettingValueKind::Bool,
        default_value: Some("0"),
        apply_mode: SettingApplyMode::RestartRecommended,
        safety: SettingSafety::SecurityImpact,
        summary: "Ignore systemd-logind LidClosed state (live per check; restart skips persistent D-Bus monitor)",
    },
    SettingDef {
        key: SettingKey::ParallelStreamStart,
        name: "parallel_stream_start",
        env_var: Some("IRLUME_PARALLEL_STREAM_START"),
        legacy_env_var: None,
        category: SettingCategory::CameraHardware,
        value_kind: SettingValueKind::Enum(PARALLEL_STREAM_START_VALUES),
        default_value: Some("auto"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Paired RGB+IR stream activation ordering: auto, sequential (RGB-first), or parallel",
    },
    SettingDef {
        key: SettingKey::FaceSensorPolicy,
        name: "face_sensor_policy",
        env_var: None,
        legacy_env_var: None,
        category: SettingCategory::GeneralSecurity,
        value_kind: SettingValueKind::Enum(FACE_SENSOR_POLICY_VALUES),
        default_value: Some("dual"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityImpact,
        summary: "Machine-wide sensor policy: dual (default) or ir-only-experimental (fail-closed)",
    },
    SettingDef {
        key: SettingKey::PrivilegedFaceConsent,
        name: "privileged_face_consent",
        env_var: Some("IRLUME_PRIVILEGED_FACE_CONSENT"),
        legacy_env_var: None,
        category: SettingCategory::GeneralSecurity,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityImpact,
        summary: "Require literal 'yes' confirmation at sudo/su/doas/polkit prompts (pam_irlume + irlumed)",
    },
    SettingDef {
        key: SettingKey::EnforceBiopolicy,
        name: "enforce_biopolicy",
        env_var: Some("IRLUME_ENFORCE_BIOPOLICY"),
        legacy_env_var: None,
        category: SettingCategory::GeneralSecurity,
        value_kind: SettingValueKind::Bool,
        default_value: Some("0"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityHardening,
        summary: "Opt-in operation-class gate restricting which PAM services a face may satisfy",
    },
    SettingDef {
        key: SettingKey::PrivilegedGroupedPadEvidence,
        name: "privileged_grouped_pad_evidence",
        env_var: Some("IRLUME_PRIVILEGED_GROUPED_PAD"),
        legacy_env_var: None,
        category: SettingCategory::GeneralSecurity,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityImpact,
        summary: "Allow privileged prompts to use bounded grouped/concurrent PAD collection and login window",
    },
    SettingDef {
        key: SettingKey::AllowExternalSplitCameras,
        name: "allow_external_split_cameras",
        env_var: None,
        legacy_env_var: None,
        category: SettingCategory::GeneralSecurity,
        value_kind: SettingValueKind::Bool,
        default_value: Some("0"),
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::SecurityImpact,
        summary: "Allow split camera pairs on cameras not reported as removable: fixed (fail-closed)",
    },
    SettingDef {
        key: SettingKey::GraceMs,
        name: "grace_ms",
        env_var: Some("IRLUME_GRACE_MS"),
        legacy_env_var: None,
        category: SettingCategory::PerformanceCache,
        value_kind: SettingValueKind::BoundedU64 {
            min: 0,
            max: MAX_GRACE_MS,
        },
        default_value: None,
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        summary: "Explicit authentication grace window in ms (0..=60000; unset uses 15000 login / 10000 privileged)",
    },
    SettingDef {
        key: SettingKey::ModelCache,
        name: "model_cache",
        env_var: Some("IRLUME_MODEL_CACHE"),
        legacy_env_var: None,
        category: SettingCategory::PerformanceCache,
        value_kind: SettingValueKind::Bool,
        default_value: Some("1"),
        apply_mode: SettingApplyMode::RestartRequired,
        safety: SettingSafety::Standard,
        summary: "Enable host-local prepacked ONNX model cache under /var/cache/irlume/onnx (ignored under LiteRT)",
    },
];

impl SettingDef {
    /// Top-level section (`camera` or `settings`).
    #[must_use]
    pub const fn section(&self) -> SettingSection {
        self.category.section()
    }

    /// Validate and canonicalize a user-supplied value for `irlume config set`.
    ///
    /// # Errors
    /// Returns a human-readable validation error describing the accepted values
    /// when `raw` does not match this setting's domain.
    pub fn validate_and_canonicalize(&self, raw: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        match self.key {
            SettingKey::RgbBlcPolicy => match RgbBlcPolicy::parse(trimmed) {
                Some(v) => Ok(v.as_str().to_owned()),
                None => {
                    if trimmed.eq_ignore_ascii_case("off") {
                        Err("expected one of: auto, boost, keep, zero ('off' is rejected because rgb_blc=off leaves hardware untouched; use 'keep' to leave hardware untouched or 'zero' to write hardware 0)".to_owned())
                    } else {
                        Err("expected one of: auto, boost, keep, zero".to_owned())
                    }
                }
            },
            SettingKey::ProfileRgbFormat => match parse_profile_rgb_format_strict(trimmed) {
                Some(v) => Ok(v.as_str().to_owned()),
                None => Err("expected one of: auto, ignore (or 1, 0)".to_owned()),
            },
            SettingKey::ProfileRgbBlc => match parse_profile_rgb_blc_strict(trimmed) {
                Some(v) => Ok(v.as_str().to_owned()),
                None => Err("expected one of: auto, ignore (or 1, 0)".to_owned()),
            },
            SettingKey::ParallelStreamStart => match parse_parallel_stream_start_strict(trimmed) {
                Some(v) => Ok(v.as_str().to_owned()),
                None => Err("expected one of: auto, sequential, parallel (or 0, 1)".to_owned()),
            },
            SettingKey::FaceSensorPolicy => match trimmed {
                "dual" => Ok("dual".to_owned()),
                "ir-only-experimental" => Ok("ir-only-experimental".to_owned()),
                _ => Err("expected one of: dual, ir-only-experimental".to_owned()),
            },
            SettingKey::GraceMs => match parse_grace_ms_strict(trimmed) {
                Some(ms) => Ok(ms.to_string()),
                None => Err(format!(
                    "expected an integer between 0 and {MAX_GRACE_MS} (milliseconds)"
                )),
            },
            _ => {
                if config::truthy(trimmed) {
                    Ok("1".to_owned())
                } else if config::falsy(trimmed) {
                    Ok("0".to_owned())
                } else {
                    Err("expected a boolean: 1/0, true/false, on/off, or yes/no".to_owned())
                }
            }
        }
    }

    /// Human-readable description of accepted CLI values.
    #[must_use]
    pub const fn accepted_values_hint(&self) -> &'static str {
        match self.key {
            SettingKey::RgbBlcPolicy => "auto | boost | keep | zero",
            SettingKey::ProfileRgbFormat | SettingKey::ProfileRgbBlc => {
                "auto | ignore (also accepts 1 | 0)"
            }
            SettingKey::ParallelStreamStart => "auto | sequential | parallel (also accepts 0 | 1)",
            SettingKey::FaceSensorPolicy => "dual | ir-only-experimental",
            SettingKey::GraceMs => "integer 0..=60000 (milliseconds)",
            _ => "1 | 0 (also accepts true/false, on/off, yes/no)",
        }
    }

    /// Whether setting this key to `canonical_value` requires explicit `--yes`
    /// confirmation because it weakens a security protection or enters an
    /// unqualified experimental policy.
    #[must_use]
    pub fn requires_confirmation_for_set(&self, canonical_value: &str) -> bool {
        match self.key {
            SettingKey::PrivilegedFaceConsent => canonical_value == "0",
            SettingKey::FaceSensorPolicy => canonical_value == "ir-only-experimental",
            SettingKey::AllowExternalSplitCameras => canonical_value == "1",
            SettingKey::IgnoreLidState => canonical_value == "1",
            SettingKey::PrivilegedGroupedPadEvidence => canonical_value == "0",
            SettingKey::ForbidExternalCameras => canonical_value == "0",
            SettingKey::EnforceBiopolicy => canonical_value == "0",
            _ => false,
        }
    }

    /// Whether resetting this key alone to its default requires `--yes`
    /// confirmation (true for opt-in security hardening gates whose default is off).
    #[must_use]
    pub const fn requires_confirmation_for_reset(&self) -> bool {
        matches!(self.safety, SettingSafety::SecurityHardening)
    }
}

/// Non-secret observation of one setting in a [`SettingsSnapshot`].
///
/// Only canonical validated values are ever placed in `effective_value` and
/// `file_value`; raw untrusted file lines or environment strings are never echoed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingObservation {
    /// Canonical `settings.conf` key name (kept as `String` so older clients
    /// still deserialize snapshots containing keys added by a newer daemon).
    #[serde(default)]
    pub key: String,
    /// Top-level section (`camera` or `settings`).
    #[serde(default)]
    pub section: SettingSection,
    /// Fine-grained category.
    #[serde(default)]
    pub category: SettingCategory,
    /// Value domain tag.
    #[serde(default)]
    pub value_kind: SettingValueKindWire,
    /// When a saved `settings.conf` change takes effect.
    #[serde(default)]
    pub apply_mode: SettingApplyMode,
    /// Security classification.
    #[serde(default)]
    pub safety: SettingSafety,
    /// Primary `IRLUME_*` environment variable name, if this setting supports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Exact environment variable currently overriding this setting, if any
    /// (for example `IRLUME_CAMERA_REQUIRE_FIXED` or `IRLUME_FORBID_EXTERNAL_CAMERAS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_env_var: Option<String>,
    /// Where the effective value came from.
    #[serde(default)]
    pub source: SettingSource,
    /// Canonical effective value in force, or `None` when unreadable, invalid
    /// with fail-closed refusal (`face_sensor_policy`), or using per-service
    /// defaults (`grace_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_value: Option<String>,
    /// Canonical saved value in `settings.conf`, when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_value: Option<String>,
    /// Whether `settings.conf` holds an invalid or malformed entry for this key
    /// (retained even when an environment override masks `source`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub file_invalid: bool,
    /// Canonical built-in default, or `None` for service-dependent defaults (`grace_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    /// Whether an environment variable is currently overriding `settings.conf`.
    #[serde(default)]
    pub env_overridden: bool,
    /// Whether an invalid or unreadable reading engaged fail-closed protection.
    #[serde(default)]
    pub fail_closed: bool,
}

impl SettingObservation {
    /// Resolve `self.key` to a known [`SettingKey`] in this build, if recognized.
    #[must_use]
    pub fn setting_key(&self) -> Option<SettingKey> {
        SettingKey::parse(&self.key)
    }
}

/// Non-secret, camera-free snapshot of all registered machine settings as
/// observed in one process (typically `irlumed` over `Request::SettingsStatus`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsSnapshot {
    /// Snapshot schema version (currently [`SETTINGS_SNAPSHOT_SCHEMA`]).
    #[serde(default)]
    pub schema_version: u32,
    /// Whether `settings.conf` was absent, readable, or unreadable.
    #[serde(default)]
    pub file_state: SettingsFileState,
    /// One observation per registered setting in canonical registry order.
    #[serde(default)]
    pub settings: Vec<SettingObservation>,
}

impl SettingsSnapshot {
    /// Observe all registered settings from one atomic read of `settings.conf`
    /// combined with this process's `IRLUME_*` environment overrides.
    #[must_use]
    pub fn observe() -> Self {
        let file = read_settings_snapshot();
        let file_state = file.state();
        let settings = SettingKey::ALL
            .iter()
            .map(|&key| observe_key_from_snapshot(key, &file))
            .collect();
        Self {
            schema_version: SETTINGS_SNAPSHOT_SCHEMA,
            file_state,
            settings,
        }
    }

    /// Look up one setting's observation by typed key.
    #[must_use]
    pub fn get(&self, key: SettingKey) -> Option<&SettingObservation> {
        let name = key.as_str();
        self.settings.iter().find(|obs| obs.key == name)
    }
}

/// Single-read snapshot of `settings.conf` used by [`SettingsSnapshot::observe`].
enum FileSnapshot {
    Absent,
    Readable(String),
    Unreadable,
}

impl FileSnapshot {
    fn state(&self) -> SettingsFileState {
        match self {
            Self::Absent => SettingsFileState::Absent,
            Self::Readable(_) => SettingsFileState::Readable,
            Self::Unreadable => SettingsFileState::Unreadable,
        }
    }
}

fn read_settings_snapshot() -> FileSnapshot {
    let path = config::config_path(SETTINGS_CONF);
    match config::read_regular_file(&path) {
        Ok(text) => FileSnapshot::Readable(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if config::no_dangling_link_on(&path) {
                FileSnapshot::Absent
            } else {
                FileSnapshot::Unreadable
            }
        }
        Err(_) => FileSnapshot::Unreadable,
    }
}

/// Read the raw OS value of the primary `IRLUME_*` environment variable for `key`.
///
/// Each literal `std::env::var_os("IRLUME_...")` call stays explicit so static
/// documentation audits (`scripts/ci/sync-docs.py`) trace every read cleanly.
fn read_env_raw(key: SettingKey) -> Option<OsString> {
    match key {
        SettingKey::RgbBlc => std::env::var_os("IRLUME_RGB_BLC"),
        SettingKey::RgbBlcPolicy => std::env::var_os("IRLUME_RGB_BLC_POLICY"),
        SettingKey::RgbFixedFramerate => std::env::var_os("IRLUME_RGB_FIXED_FRAMERATE"),
        SettingKey::RgbAutoExposure => std::env::var_os("IRLUME_RGB_AUTO_EXPOSURE"),
        SettingKey::RgbAntiflicker => std::env::var_os("IRLUME_RGB_ANTIFLICKER"),
        SettingKey::RgbAutoFocus => std::env::var_os("IRLUME_RGB_AUTO_FOCUS"),
        SettingKey::RgbZoomReset => std::env::var_os("IRLUME_RGB_ZOOM_RESET"),
        SettingKey::ProfileRgbFormat => std::env::var_os("IRLUME_PROFILE_RGB_FORMAT"),
        SettingKey::ProfileRgbBlc => std::env::var_os("IRLUME_PROFILE_RGB_BLC"),
        SettingKey::IrFaceRoi => std::env::var_os("IRLUME_IR_FACE_ROI"),
        SettingKey::IrFaceRoiProactive => std::env::var_os("IRLUME_IR_FACE_ROI_PROACTIVE"),
        SettingKey::IrZoomReset => std::env::var_os("IRLUME_IR_ZOOM_RESET"),
        SettingKey::IrAmbientSubtract => std::env::var_os("IRLUME_IR_AMBIENT_SUBTRACT"),
        SettingKey::ForbidExternalCameras => {
            crate::client::secure_env("IRLUME_FORBID_EXTERNAL_CAMERAS")
        }
        SettingKey::IgnoreLidState => std::env::var_os("IRLUME_IGNORE_LID_STATE"),
        SettingKey::ParallelStreamStart => std::env::var_os("IRLUME_PARALLEL_STREAM_START"),
        SettingKey::FaceSensorPolicy => None,
        SettingKey::PrivilegedFaceConsent => {
            crate::client::secure_env("IRLUME_PRIVILEGED_FACE_CONSENT")
        }
        SettingKey::EnforceBiopolicy => crate::client::secure_env("IRLUME_ENFORCE_BIOPOLICY"),
        SettingKey::PrivilegedGroupedPadEvidence => {
            crate::client::secure_env("IRLUME_PRIVILEGED_GROUPED_PAD")
        }
        SettingKey::AllowExternalSplitCameras => None,
        SettingKey::GraceMs => std::env::var_os("IRLUME_GRACE_MS"),
        SettingKey::ModelCache => std::env::var_os("IRLUME_MODEL_CACHE"),
    }
}

/// Whether the legacy `IRLUME_CAMERA_REQUIRE_FIXED=1` gate is active in this process.
#[must_use]
pub fn legacy_camera_require_fixed_env() -> bool {
    crate::client::secure_env("IRLUME_CAMERA_REQUIRE_FIXED").is_some_and(|v| v == "1")
}

/// Name of the `IRLUME_*` environment variable currently overriding `key` in
/// this process, if any.
#[must_use]
pub fn active_env_var(key: SettingKey) -> Option<&'static str> {
    match key {
        SettingKey::ForbidExternalCameras => {
            if legacy_camera_require_fixed_env() {
                Some("IRLUME_CAMERA_REQUIRE_FIXED")
            } else {
                match config::parse_hardening_bool_env(crate::client::secure_env(
                    "IRLUME_FORBID_EXTERNAL_CAMERAS",
                )) {
                    config::HardeningBoolEnv::Unset => None,
                    config::HardeningBoolEnv::Valid(_)
                    | config::HardeningBoolEnv::InvalidFailClosed => {
                        Some("IRLUME_FORBID_EXTERNAL_CAMERAS")
                    }
                }
            }
        }
        SettingKey::EnforceBiopolicy => {
            match config::parse_hardening_bool_env(crate::client::secure_env(
                "IRLUME_ENFORCE_BIOPOLICY",
            )) {
                config::HardeningBoolEnv::Unset => None,
                config::HardeningBoolEnv::Valid(_)
                | config::HardeningBoolEnv::InvalidFailClosed => Some("IRLUME_ENFORCE_BIOPOLICY"),
            }
        }
        _ => read_env_raw(key).and_then(|_| key.def().env_var),
    }
}

fn parse_profile_rgb_format_strict(raw: &str) -> Option<ProfileRgbFormat> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "1" => Some(ProfileRgbFormat::Auto),
        "ignore" | "0" => Some(ProfileRgbFormat::Ignore),
        _ => None,
    }
}

fn parse_profile_rgb_format_runtime(raw: &str) -> ProfileRgbFormat {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "ignore" => ProfileRgbFormat::Ignore,
        _ => ProfileRgbFormat::Auto,
    }
}

fn parse_profile_rgb_blc_strict(raw: &str) -> Option<ProfileRgbBlc> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "1" => Some(ProfileRgbBlc::Auto),
        "ignore" | "0" => Some(ProfileRgbBlc::Ignore),
        _ => None,
    }
}

fn parse_profile_rgb_blc_runtime(raw: &str) -> ProfileRgbBlc {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "ignore" => ProfileRgbBlc::Ignore,
        _ => ProfileRgbBlc::Auto,
    }
}

fn parse_parallel_stream_start_strict(raw: &str) -> Option<ParallelStreamStart> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(ParallelStreamStart::Auto),
        "sequential" | "0" => Some(ParallelStreamStart::Sequential),
        "parallel" | "1" => Some(ParallelStreamStart::Parallel),
        _ => None,
    }
}

fn parse_parallel_stream_start_runtime(raw: &str) -> ParallelStreamStart {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "sequential" => ParallelStreamStart::Sequential,
        "1" | "parallel" => ParallelStreamStart::Parallel,
        _ => ParallelStreamStart::Auto,
    }
}

fn parse_grace_ms_strict(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&ms| ms <= MAX_GRACE_MS)
}

fn parse_grace_ms_runtime(raw: &str) -> Option<u64> {
    raw.trim()
        .parse::<u64>()
        .ok()
        .filter(|&ms| ms <= MAX_GRACE_MS)
}

enum ParsedFileValue {
    Absent,
    Unreadable,
    Valid(String),
    Invalid,
}

impl ParsedFileValue {
    fn as_valid(&self) -> Option<String> {
        match self {
            Self::Valid(v) => Some(v.clone()),
            Self::Absent | Self::Unreadable | Self::Invalid => None,
        }
    }

    const fn is_invalid(&self) -> bool {
        matches!(self, Self::Invalid)
    }
}

fn inspect_bool_file(file: &FileSnapshot, name: &str, empty_is_invalid: bool) -> ParsedFileValue {
    match file {
        FileSnapshot::Absent => ParsedFileValue::Absent,
        FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
        FileSnapshot::Readable(text) => match config::scan_kv(text, name) {
            KvLine::Absent => ParsedFileValue::Absent,
            KvLine::Empty => {
                if empty_is_invalid {
                    ParsedFileValue::Invalid
                } else {
                    ParsedFileValue::Absent
                }
            }
            KvLine::Value(v) => {
                if config::truthy(v) {
                    ParsedFileValue::Valid("1".to_owned())
                } else if config::falsy(v) {
                    ParsedFileValue::Valid("0".to_owned())
                } else {
                    ParsedFileValue::Invalid
                }
            }
        },
    }
}

fn inspect_strict_bool_file(file: &FileSnapshot, name: &str) -> ParsedFileValue {
    match file {
        FileSnapshot::Absent => ParsedFileValue::Absent,
        FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
        FileSnapshot::Readable(text) => match config::parse_strict_bool_setting(text, name) {
            config::StrictBoolFile::Absent => ParsedFileValue::Absent,
            config::StrictBoolFile::Valid(true) => ParsedFileValue::Valid("1".to_owned()),
            config::StrictBoolFile::Valid(false) => ParsedFileValue::Valid("0".to_owned()),
            config::StrictBoolFile::Invalid => ParsedFileValue::Invalid,
            config::StrictBoolFile::Unreadable => ParsedFileValue::Unreadable,
        },
    }
}

fn base_observation(def: &'static SettingDef) -> SettingObservation {
    SettingObservation {
        key: def.name.to_owned(),
        section: def.section(),
        category: def.category,
        value_kind: def.value_kind.wire_kind(),
        apply_mode: def.apply_mode,
        safety: def.safety,
        env_var: def.env_var.map(str::to_owned),
        active_env_var: None,
        source: SettingSource::Default,
        effective_value: None,
        file_value: None,
        file_invalid: false,
        default_value: def.default_value.map(str::to_owned),
        env_overridden: false,
        fail_closed: false,
    }
}

fn observe_key_from_snapshot(key: SettingKey, file: &FileSnapshot) -> SettingObservation {
    let def = key.def();
    let mut obs = base_observation(def);

    match key {
        // Default-on standard boolean rollback valves + model_cache.
        SettingKey::RgbBlc
        | SettingKey::RgbFixedFramerate
        | SettingKey::RgbAutoExposure
        | SettingKey::RgbAntiflicker
        | SettingKey::RgbAutoFocus
        | SettingKey::RgbZoomReset
        | SettingKey::IrFaceRoi
        | SettingKey::IrFaceRoiProactive
        | SettingKey::IrZoomReset
        | SettingKey::ModelCache => {
            let file_val = inspect_bool_file(file, def.name, false);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let enabled = !raw.to_str().is_some_and(config::falsy);
                obs.effective_value = Some(if enabled { "1" } else { "0" }.to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some("1".to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some("1".to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Default-off booleans with single env override (`var_os`).
        SettingKey::IrAmbientSubtract | SettingKey::IgnoreLidState => {
            let file_val = inspect_bool_file(file, def.name, false);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let enabled = raw.to_str().is_some_and(config::truthy);
                obs.effective_value = Some(if enabled { "1" } else { "0" }.to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some("0".to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some("0".to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Default-off biopolicy gate: empty/whitespace UTF-8 env values fall
        // through to settings.conf so saved hardening cannot be downgraded;
        // non-UTF-8 or unrecognized non-empty env tokens, malformed/duplicated
        // lines, and unreadable settings.conf all fail closed.
        SettingKey::EnforceBiopolicy => {
            let file_val = inspect_strict_bool_file(file, def.name);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            match config::parse_hardening_bool_env(crate::client::secure_env(
                "IRLUME_ENFORCE_BIOPOLICY",
            )) {
                config::HardeningBoolEnv::Valid(enabled) => {
                    obs.env_overridden = true;
                    obs.active_env_var = def.env_var.map(str::to_owned);
                    obs.source = SettingSource::EnvOverride;
                    obs.effective_value = Some(if enabled { "1" } else { "0" }.to_owned());
                }
                config::HardeningBoolEnv::InvalidFailClosed => {
                    obs.env_overridden = true;
                    obs.active_env_var = def.env_var.map(str::to_owned);
                    obs.source = SettingSource::EnvOverride;
                    obs.effective_value = Some("1".to_owned());
                    obs.fail_closed = true;
                }
                config::HardeningBoolEnv::Unset => match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some("0".to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some("1".to_owned());
                        obs.fail_closed = true;
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                        obs.fail_closed = true;
                    }
                },
            }
        }

        // Default-off external-camera prohibition with legacy IRLUME_CAMERA_REQUIRE_FIXED=1.
        // Empty/whitespace UTF-8 IRLUME_FORBID_EXTERNAL_CAMERAS falls through
        // to settings.conf so saved hardening cannot be silently downgraded;
        // non-UTF-8 or unrecognized non-empty env tokens, malformed/duplicated
        // lines, and unreadable settings.conf fail closed.
        SettingKey::ForbidExternalCameras => {
            let file_val = inspect_strict_bool_file(file, def.name);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if legacy_camera_require_fixed_env() {
                obs.env_overridden = true;
                obs.active_env_var = Some("IRLUME_CAMERA_REQUIRE_FIXED".to_owned());
                obs.source = SettingSource::EnvOverride;
                obs.effective_value = Some("1".to_owned());
            } else {
                match config::parse_hardening_bool_env(crate::client::secure_env(
                    "IRLUME_FORBID_EXTERNAL_CAMERAS",
                )) {
                    config::HardeningBoolEnv::Valid(enabled) => {
                        obs.env_overridden = true;
                        obs.active_env_var = def.env_var.map(str::to_owned);
                        obs.source = SettingSource::EnvOverride;
                        obs.effective_value = Some(if enabled { "1" } else { "0" }.to_owned());
                    }
                    config::HardeningBoolEnv::InvalidFailClosed => {
                        obs.env_overridden = true;
                        obs.active_env_var = def.env_var.map(str::to_owned);
                        obs.source = SettingSource::EnvOverride;
                        obs.effective_value = Some("1".to_owned());
                        obs.fail_closed = true;
                    }
                    config::HardeningBoolEnv::Unset => match file_val {
                        ParsedFileValue::Valid(v) => {
                            obs.source = SettingSource::File;
                            obs.effective_value = Some(v);
                        }
                        ParsedFileValue::Absent => {
                            obs.source = SettingSource::Default;
                            obs.effective_value = Some("0".to_owned());
                        }
                        ParsedFileValue::Invalid => {
                            obs.source = SettingSource::Invalid;
                            obs.effective_value = Some("1".to_owned());
                            obs.fail_closed = true;
                        }
                        ParsedFileValue::Unreadable => {
                            obs.source = SettingSource::Unreadable;
                            obs.fail_closed = true;
                        }
                    },
                }
            }
        }

        // RGB backlight compensation policy enum (auto | boost | keep | zero).
        SettingKey::RgbBlcPolicy => {
            let file_val = match file {
                FileSnapshot::Absent => ParsedFileValue::Absent,
                FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
                FileSnapshot::Readable(text) => match config::scan_kv(text, def.name) {
                    KvLine::Absent | KvLine::Empty => ParsedFileValue::Absent,
                    KvLine::Value(v) => match RgbBlcPolicy::parse(v) {
                        Some(parsed) => ParsedFileValue::Valid(parsed.as_str().to_owned()),
                        None => ParsedFileValue::Invalid,
                    },
                },
            };
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let resolved = raw
                    .to_str()
                    .and_then(RgbBlcPolicy::parse)
                    .unwrap_or(RgbBlcPolicy::Auto);
                obs.effective_value = Some(resolved.as_str().to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some(RgbBlcPolicy::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some(RgbBlcPolicy::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Profile RGB format enum (auto | ignore).
        SettingKey::ProfileRgbFormat => {
            let file_val = match file {
                FileSnapshot::Absent => ParsedFileValue::Absent,
                FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
                FileSnapshot::Readable(text) => match config::scan_kv(text, def.name) {
                    KvLine::Absent | KvLine::Empty => ParsedFileValue::Absent,
                    KvLine::Value(v) => match parse_profile_rgb_format_strict(v) {
                        Some(parsed) => ParsedFileValue::Valid(parsed.as_str().to_owned()),
                        None => ParsedFileValue::Invalid,
                    },
                },
            };
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let resolved = raw
                    .to_str()
                    .map_or(ProfileRgbFormat::Auto, parse_profile_rgb_format_runtime);
                obs.effective_value = Some(resolved.as_str().to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some(ProfileRgbFormat::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some(ProfileRgbFormat::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Profile RGB BLC rollback valve enum (auto | ignore).
        SettingKey::ProfileRgbBlc => {
            let file_val = match file {
                FileSnapshot::Absent => ParsedFileValue::Absent,
                FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
                FileSnapshot::Readable(text) => match config::scan_kv(text, def.name) {
                    KvLine::Absent | KvLine::Empty => ParsedFileValue::Absent,
                    KvLine::Value(v) => match parse_profile_rgb_blc_strict(v) {
                        Some(parsed) => ParsedFileValue::Valid(parsed.as_str().to_owned()),
                        None => ParsedFileValue::Invalid,
                    },
                },
            };
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let resolved = raw
                    .to_str()
                    .map_or(ProfileRgbBlc::Auto, parse_profile_rgb_blc_runtime);
                obs.effective_value = Some(resolved.as_str().to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some(ProfileRgbBlc::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some(ProfileRgbBlc::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Parallel stream start enum (auto | sequential | parallel).
        SettingKey::ParallelStreamStart => {
            let file_val = match file {
                FileSnapshot::Absent => ParsedFileValue::Absent,
                FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
                FileSnapshot::Readable(text) => match config::scan_kv(text, def.name) {
                    KvLine::Absent | KvLine::Empty => ParsedFileValue::Absent,
                    KvLine::Value(v) => match parse_parallel_stream_start_strict(v) {
                        Some(parsed) => ParsedFileValue::Valid(parsed.as_str().to_owned()),
                        None => ParsedFileValue::Invalid,
                    },
                },
            };
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let resolved = raw.to_str().map_or(
                    ParallelStreamStart::Auto,
                    parse_parallel_stream_start_runtime,
                );
                obs.effective_value = Some(resolved.as_str().to_owned());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some(ParallelStreamStart::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some(ParallelStreamStart::Auto.as_str().to_owned());
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }

        // Strict fail-closed sensor policy (no env override).
        SettingKey::FaceSensorPolicy => match file {
            FileSnapshot::Absent => {
                obs.source = SettingSource::Default;
                obs.effective_value = Some("dual".to_owned());
            }
            FileSnapshot::Unreadable => {
                obs.source = SettingSource::Unreadable;
                obs.fail_closed = true;
            }
            FileSnapshot::Readable(text) => match config::strict_setting(text, def.name) {
                Ok(None) => {
                    obs.source = SettingSource::Default;
                    obs.effective_value = Some("dual".to_owned());
                }
                Ok(Some("dual")) => {
                    obs.source = SettingSource::File;
                    obs.effective_value = Some("dual".to_owned());
                    obs.file_value = Some("dual".to_owned());
                }
                Ok(Some("ir-only-experimental")) => {
                    obs.source = SettingSource::File;
                    obs.effective_value = Some("ir-only-experimental".to_owned());
                    obs.file_value = Some("ir-only-experimental".to_owned());
                }
                Ok(Some(_)) | Err(()) => {
                    obs.source = SettingSource::Invalid;
                    obs.file_invalid = true;
                    obs.fail_closed = true;
                }
            },
        },

        // Fail-closed privileged consent (defaults on; invalid/duplicated/unreadable keeps confirmation).
        SettingKey::PrivilegedFaceConsent => {
            let file_val = inspect_strict_bool_file(file, def.name);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let required = !raw.to_str().is_some_and(config::falsy);
                obs.effective_value = Some(if required { "1" } else { "0" }.to_owned());
                obs.fail_closed = !raw
                    .to_str()
                    .is_some_and(|s| config::truthy(s) || config::falsy(s));
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some("1".to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some("1".to_owned());
                        obs.fail_closed = true;
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                        obs.fail_closed = true;
                    }
                }
            }
        }

        // Fail-closed grouped PAD evidence (defaults on; empty/invalid/unreadable -> off).
        SettingKey::PrivilegedGroupedPadEvidence => {
            let file_val = inspect_bool_file(file, def.name, true);
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                let enabled = raw.to_str().is_some_and(config::truthy);
                obs.effective_value = Some(if enabled { "1" } else { "0" }.to_owned());
                obs.fail_closed = !raw
                    .to_str()
                    .is_some_and(|s| config::truthy(s) || config::falsy(s));
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                        obs.effective_value = Some("1".to_owned());
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                        obs.effective_value = Some("0".to_owned());
                        obs.fail_closed = true;
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                        obs.fail_closed = true;
                    }
                }
            }
        }

        // Strict fail-closed external split cameras (no env override).
        SettingKey::AllowExternalSplitCameras => match file {
            FileSnapshot::Absent => {
                obs.source = SettingSource::Default;
                obs.effective_value = Some("0".to_owned());
            }
            FileSnapshot::Unreadable => {
                obs.source = SettingSource::Unreadable;
                obs.fail_closed = true;
            }
            FileSnapshot::Readable(text) => match config::strict_setting(text, def.name) {
                Ok(None) => {
                    obs.source = SettingSource::Default;
                    obs.effective_value = Some("0".to_owned());
                }
                Ok(Some(v)) if config::truthy(v) => {
                    obs.source = SettingSource::File;
                    obs.effective_value = Some("1".to_owned());
                    obs.file_value = Some("1".to_owned());
                }
                Ok(Some(v)) if config::falsy(v) => {
                    obs.source = SettingSource::File;
                    obs.effective_value = Some("0".to_owned());
                    obs.file_value = Some("0".to_owned());
                }
                Ok(Some(_)) | Err(()) => {
                    obs.source = SettingSource::Invalid;
                    obs.file_invalid = true;
                    obs.effective_value = Some("0".to_owned());
                    obs.fail_closed = true;
                }
            },
        },

        // Bounded integer grace window (0..=60000 ms; unset -> per-service defaults).
        SettingKey::GraceMs => {
            let file_val = match file {
                FileSnapshot::Absent => ParsedFileValue::Absent,
                FileSnapshot::Unreadable => ParsedFileValue::Unreadable,
                FileSnapshot::Readable(text) => match config::scan_kv(text, def.name) {
                    KvLine::Absent | KvLine::Empty => ParsedFileValue::Absent,
                    KvLine::Value(v) => match parse_grace_ms_runtime(v) {
                        Some(ms) => ParsedFileValue::Valid(ms.to_string()),
                        None => ParsedFileValue::Invalid,
                    },
                },
            };
            obs.file_value = file_val.as_valid();
            obs.file_invalid = file_val.is_invalid();
            if let Some(raw) = read_env_raw(key) {
                obs.env_overridden = true;
                obs.active_env_var = def.env_var.map(str::to_owned);
                obs.source = SettingSource::EnvOverride;
                obs.effective_value = raw
                    .to_str()
                    .and_then(parse_grace_ms_runtime)
                    .map(|ms| ms.to_string());
            } else {
                match file_val {
                    ParsedFileValue::Valid(v) => {
                        obs.source = SettingSource::File;
                        obs.effective_value = Some(v);
                    }
                    ParsedFileValue::Absent => {
                        obs.source = SettingSource::Default;
                    }
                    ParsedFileValue::Invalid => {
                        obs.source = SettingSource::Invalid;
                    }
                    ParsedFileValue::Unreadable => {
                        obs.source = SettingSource::Unreadable;
                    }
                }
            }
        }
    }

    obs
}

// ---------------------------------------------------------------------------
// Live runtime readers shared across irlume-camera, irlume-auth, irlume-daemon
// ---------------------------------------------------------------------------

fn read_default_on_bool(key: SettingKey) -> bool {
    if let Some(raw) = read_env_raw(key) {
        return !raw.to_str().is_some_and(config::falsy);
    }
    match config::observe_kv(SETTINGS_CONF, key.as_str()) {
        config::KvObservation::Value(v) => !config::falsy(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => true,
    }
}

fn read_default_off_bool(key: SettingKey) -> bool {
    if let Some(raw) = read_env_raw(key) {
        return raw.to_str().is_some_and(config::truthy);
    }
    match config::observe_kv(SETTINGS_CONF, key.as_str()) {
        config::KvObservation::Value(v) => config::truthy(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => false,
    }
}

/// Whether `V4L2_CID_BACKLIGHT_COMPENSATION` tuning is enabled for RGB sessions.
/// Precedence: `IRLUME_RGB_BLC` > `settings.conf` `rgb_blc` > `true`.
#[must_use]
pub fn rgb_blc_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbBlc)
}

/// Configured `rgb_blc_policy` key value independent of the master `rgb_blc`
/// kill switch (callers evaluating a session use [`effective_rgb_blc_policy`]).
/// Precedence: `IRLUME_RGB_BLC_POLICY` > `settings.conf` `rgb_blc_policy` > `Auto`.
#[must_use]
pub fn rgb_blc_policy() -> RgbBlcPolicy {
    if let Some(raw) = read_env_raw(SettingKey::RgbBlcPolicy) {
        return raw
            .to_str()
            .and_then(RgbBlcPolicy::parse)
            .unwrap_or_else(|| {
                crate::dlog!("ignoring invalid IRLUME_RGB_BLC_POLICY; using auto");
                RgbBlcPolicy::Auto
            });
    }
    match config::observe_kv(SETTINGS_CONF, SettingKey::RgbBlcPolicy.as_str()) {
        config::KvObservation::Value(v) => RgbBlcPolicy::parse(&v).unwrap_or_else(|| {
            crate::dlog!("ignoring invalid settings.conf rgb_blc_policy; using auto");
            RgbBlcPolicy::Auto
        }),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => RgbBlcPolicy::Auto,
    }
}

/// Winning provenance tier for [`effective_rgb_blc_policy_with_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RgbBlcPolicySource {
    /// Master kill switch from `IRLUME_RGB_BLC=0`.
    KillSwitchEnv,
    /// Master kill switch from `settings.conf` `rgb_blc=0`.
    KillSwitchSettingsConf,
    /// Explicit `IRLUME_RGB_BLC_POLICY` environment override (invalid values resolve to `Auto`).
    PolicyEnv,
    /// Explicit valid `settings.conf` `rgb_blc_policy`.
    PolicySettingsConf,
    /// Shipped `cameras.d` schema-v3 `[capture].preferred_rgb_blc` preference.
    CameraProfile,
    /// Matched `cameras.d` schema-v3 preference suppressed at Tier 4 by `IRLUME_PROFILE_RGB_BLC=0`.
    ProfileSuppressedEnvZero,
    /// Matched `cameras.d` schema-v3 preference suppressed at Tier 4 by `IRLUME_PROFILE_RGB_BLC=ignore`.
    ProfileSuppressedEnvIgnore,
    /// Matched `cameras.d` schema-v3 preference suppressed at Tier 4 by `settings.conf` `profile_rgb_blc=ignore`.
    ProfileSuppressedSettingsConf,
    /// Built-in compiled `auto` default.
    CompiledDefault,
}

impl RgbBlcPolicySource {
    /// Label for a Tier-4 rollback-valve suppression, or `None` when Tier 4
    /// was not suppressed (either a higher tier won, the profile applied, or
    /// no profile preference was supplied).
    #[must_use]
    pub const fn profile_suppression_label(self) -> Option<&'static str> {
        match self {
            Self::ProfileSuppressedEnvZero => Some("IRLUME_PROFILE_RGB_BLC=0"),
            Self::ProfileSuppressedEnvIgnore => Some("IRLUME_PROFILE_RGB_BLC=ignore"),
            Self::ProfileSuppressedSettingsConf => Some("settings.conf profile_rgb_blc=ignore"),
            Self::KillSwitchEnv
            | Self::KillSwitchSettingsConf
            | Self::PolicyEnv
            | Self::PolicySettingsConf
            | Self::CameraProfile
            | Self::CompiledDefault => None,
        }
    }

    /// Honest provenance label when the effective policy resolved to [`RgbBlcPolicy::Keep`].
    #[must_use]
    pub const fn keep_reason_label(self) -> &'static str {
        match self {
            Self::KillSwitchEnv => "IRLUME_RGB_BLC=0",
            Self::KillSwitchSettingsConf => "settings.conf rgb_blc=0",
            Self::PolicyEnv => "IRLUME_RGB_BLC_POLICY=keep",
            Self::PolicySettingsConf => "settings.conf rgb_blc_policy=keep",
            Self::CameraProfile => "cameras.d profile preferred_rgb_blc=keep",
            Self::ProfileSuppressedEnvZero
            | Self::ProfileSuppressedEnvIgnore
            | Self::ProfileSuppressedSettingsConf
            | Self::CompiledDefault => "policy=keep",
        }
    }
}

fn effective_rgb_blc_policy_with_source_from_parts(
    env_blc: Option<&std::ffi::OsStr>,
    env_policy: Option<&std::ffi::OsStr>,
    env_profile_blc: Option<&std::ffi::OsStr>,
    file: &FileSnapshot,
    profile_override: Option<RgbBlcPolicy>,
) -> (RgbBlcPolicy, RgbBlcPolicySource) {
    // Tier 1: master kill switch (`IRLUME_RGB_BLC` > `settings.conf rgb_blc`).
    match env_blc {
        Some(raw) => {
            if raw.to_str().is_some_and(config::falsy) {
                return (RgbBlcPolicy::Keep, RgbBlcPolicySource::KillSwitchEnv);
            }
        }
        None => {
            if let FileSnapshot::Readable(text) = file {
                if let KvLine::Value(v) = config::scan_kv(text, SettingKey::RgbBlc.as_str()) {
                    if config::falsy(v) {
                        return (
                            RgbBlcPolicy::Keep,
                            RgbBlcPolicySource::KillSwitchSettingsConf,
                        );
                    }
                }
            }
        }
    }

    // Tier 2: explicit `IRLUME_RGB_BLC_POLICY` environment override.
    if let Some(raw) = env_policy {
        let policy = raw
            .to_str()
            .and_then(RgbBlcPolicy::parse)
            .unwrap_or_else(|| {
                crate::dlog!("ignoring invalid IRLUME_RGB_BLC_POLICY; using auto");
                RgbBlcPolicy::Auto
            });
        return (policy, RgbBlcPolicySource::PolicyEnv);
    }

    // Tier 3: explicit valid `settings.conf` `rgb_blc_policy` from the SAME snapshot.
    if let FileSnapshot::Readable(text) = file {
        if let KvLine::Value(v) = config::scan_kv(text, SettingKey::RgbBlcPolicy.as_str()) {
            if let Some(policy) = RgbBlcPolicy::parse(v) {
                return (policy, RgbBlcPolicySource::PolicySettingsConf);
            }
            crate::dlog!("ignoring invalid settings.conf rgb_blc_policy; using fallback policy");
        }
    }

    // Tier 4: matched `cameras.d` schema-v3 preference gated by `profile_rgb_blc`.
    // Reached ONLY when Tiers 1-3 did not match.
    if let Some(policy) = profile_override {
        if let Some(raw) = env_profile_blc {
            if let Some(s) = raw.to_str() {
                let trimmed = s.trim();
                if trimmed == "0" {
                    return (
                        RgbBlcPolicy::Auto,
                        RgbBlcPolicySource::ProfileSuppressedEnvZero,
                    );
                }
                if trimmed.eq_ignore_ascii_case("ignore") {
                    return (
                        RgbBlcPolicy::Auto,
                        RgbBlcPolicySource::ProfileSuppressedEnvIgnore,
                    );
                }
            }
            return (policy, RgbBlcPolicySource::CameraProfile);
        }
        if let FileSnapshot::Readable(text) = file {
            if let KvLine::Value(v) = config::scan_kv(text, SettingKey::ProfileRgbBlc.as_str()) {
                if parse_profile_rgb_blc_runtime(v) == ProfileRgbBlc::Ignore {
                    return (
                        RgbBlcPolicy::Auto,
                        RgbBlcPolicySource::ProfileSuppressedSettingsConf,
                    );
                }
            }
        }
        return (policy, RgbBlcPolicySource::CameraProfile);
    }

    // Tier 5: compiled default.
    (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
}

/// Effective `V4L2_CID_BACKLIGHT_COMPENSATION` policy and its winning
/// precedence tier for an RGB capture session, evaluated against at most one
/// snapshot of `settings.conf` so `rgb_blc`, `rgb_blc_policy`, and
/// `profile_rgb_blc` never race across separate opens.
///
/// Precedence:
/// 1. `rgb_blc=0` kill switch (`IRLUME_RGB_BLC` > `settings.conf rgb_blc`) -> `Keep` (`KillSwitchEnv` / `KillSwitchSettingsConf`).
/// 2. Explicit `IRLUME_RGB_BLC_POLICY` env override (invalid values fall back safely to `Auto`, `PolicyEnv`).
/// 3. Explicit valid `settings.conf` `rgb_blc_policy` (`PolicySettingsConf`).
/// 4. `profile_override` (shipped `cameras.d` schema-v3 profile preference), gated by
///    `profile_rgb_blc` (`IRLUME_PROFILE_RGB_BLC` > `settings.conf profile_rgb_blc` > `auto`):
///    evaluated only when Tiers 1-3 did not match (`CameraProfile`, or `Auto` with
///    `ProfileSuppressedEnvZero` / `ProfileSuppressedEnvIgnore` / `ProfileSuppressedSettingsConf`).
/// 5. Built-in default -> `Auto` (`CompiledDefault`).
#[must_use]
pub fn effective_rgb_blc_policy_with_source(
    profile_override: Option<RgbBlcPolicy>,
) -> (RgbBlcPolicy, RgbBlcPolicySource) {
    let env_blc = read_env_raw(SettingKey::RgbBlc);
    if env_blc
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(config::falsy)
    {
        return (RgbBlcPolicy::Keep, RgbBlcPolicySource::KillSwitchEnv);
    }
    let env_policy = read_env_raw(SettingKey::RgbBlcPolicy);
    let env_profile_blc = if env_policy.is_none() && profile_override.is_some() {
        read_env_raw(SettingKey::ProfileRgbBlc)
    } else {
        None
    };
    let file = if env_blc.is_none() || env_policy.is_none() {
        read_settings_snapshot()
    } else {
        FileSnapshot::Absent
    };
    effective_rgb_blc_policy_with_source_from_parts(
        env_blc.as_deref(),
        env_policy.as_deref(),
        env_profile_blc.as_deref(),
        &file,
        profile_override,
    )
}

/// Effective `V4L2_CID_BACKLIGHT_COMPENSATION` policy for an RGB capture session.
///
/// Reads `settings.conf` at most once into a single snapshot so `rgb_blc`,
/// `rgb_blc_policy`, and `profile_rgb_blc` are always evaluated consistently
/// without a multi-open race.
///
/// Precedence:
/// 1. `!rgb_blc_enabled()` (`IRLUME_RGB_BLC=0` or `settings.conf rgb_blc=0`) -> [`RgbBlcPolicy::Keep`].
/// 2. Explicit `IRLUME_RGB_BLC_POLICY` env override (invalid values fall back safely to [`RgbBlcPolicy::Auto`]).
/// 3. Explicit valid `settings.conf` `rgb_blc_policy`.
/// 4. `profile_override` (shipped `cameras.d` schema-v3 profile preference when `profile_rgb_blc=auto`).
/// 5. Built-in default -> [`RgbBlcPolicy::Auto`].
#[must_use]
pub fn effective_rgb_blc_policy(profile_override: Option<RgbBlcPolicy>) -> RgbBlcPolicy {
    effective_rgb_blc_policy_with_source(profile_override).0
}

/// Whether `V4L2_CID_EXPOSURE_AUTO_PRIORITY` fixed-framerate tuning is enabled.
/// Precedence: `IRLUME_RGB_FIXED_FRAMERATE` > `settings.conf` `rgb_fixed_framerate` > `true`.
#[must_use]
pub fn rgb_fixed_framerate_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbFixedFramerate)
}

/// Whether `V4L2_CID_EXPOSURE_AUTO` temporary override is enabled for RGB sessions.
/// Precedence: `IRLUME_RGB_AUTO_EXPOSURE` > `settings.conf` `rgb_auto_exposure` > `true`.
#[must_use]
pub fn rgb_auto_exposure_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbAutoExposure)
}

/// Whether `V4L2_CID_POWER_LINE_FREQUENCY` auto anti-flicker tuning is enabled.
/// Precedence: `IRLUME_RGB_ANTIFLICKER` > `settings.conf` `rgb_antiflicker` > `true`.
#[must_use]
pub fn rgb_antiflicker_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbAntiflicker)
}

/// Whether `V4L2_CID_FOCUS_AUTO` temporary continuous autofocus is enabled.
/// Precedence: `IRLUME_RGB_AUTO_FOCUS` > `settings.conf` `rgb_auto_focus` > `true`.
#[must_use]
pub fn rgb_auto_focus_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbAutoFocus)
}

/// Whether wide-angle `V4L2_CID_ZOOM_ABSOLUTE` reset is enabled for RGB sessions.
/// Precedence: `IRLUME_RGB_ZOOM_RESET` > `settings.conf` `rgb_zoom_reset` > `true`.
#[must_use]
pub fn rgb_zoom_reset_enabled() -> bool {
    read_default_on_bool(SettingKey::RgbZoomReset)
}

/// Effective policy for shipped schema-v2 `[capture].preferred_rgb_format` preferences.
/// Precedence: `IRLUME_PROFILE_RGB_FORMAT` > `settings.conf` `profile_rgb_format` > `Auto`.
#[must_use]
pub fn profile_rgb_format() -> ProfileRgbFormat {
    if let Some(raw) = read_env_raw(SettingKey::ProfileRgbFormat) {
        return raw
            .to_str()
            .map_or(ProfileRgbFormat::Auto, parse_profile_rgb_format_runtime);
    }
    match config::observe_kv(SETTINGS_CONF, SettingKey::ProfileRgbFormat.as_str()) {
        config::KvObservation::Value(v) => parse_profile_rgb_format_runtime(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => ProfileRgbFormat::Auto,
    }
}

/// Whether shipped schema-v2 `[capture].preferred_rgb_format` preferences are enabled.
#[must_use]
pub fn profile_rgb_format_enabled() -> bool {
    profile_rgb_format().is_enabled()
}

/// Effective policy for shipped schema-v3 `[capture].preferred_rgb_blc` preferences.
/// Precedence: `IRLUME_PROFILE_RGB_BLC` > `settings.conf` `profile_rgb_blc` > `Auto`.
#[must_use]
pub fn profile_rgb_blc() -> ProfileRgbBlc {
    if let Some(raw) = read_env_raw(SettingKey::ProfileRgbBlc) {
        return raw
            .to_str()
            .map_or(ProfileRgbBlc::Auto, parse_profile_rgb_blc_runtime);
    }
    match config::observe_kv(SETTINGS_CONF, SettingKey::ProfileRgbBlc.as_str()) {
        config::KvObservation::Value(v) => parse_profile_rgb_blc_runtime(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => ProfileRgbBlc::Auto,
    }
}

/// Whether shipped schema-v3 `[capture].preferred_rgb_blc` preferences are enabled.
#[must_use]
pub fn profile_rgb_blc_enabled() -> bool {
    profile_rgb_blc().is_enabled()
}

/// Whether washout-only native-IR UVC 1.50 Face-AE ROI is enabled.
/// Precedence: `IRLUME_IR_FACE_ROI` > `settings.conf` `ir_face_roi` > `true`.
#[must_use]
pub fn ir_face_roi_enabled() -> bool {
    read_default_on_bool(SettingKey::IrFaceRoi)
}

/// Whether proactive Round-1 native-IR UVC 1.50 Face-AE ROI is enabled
/// (independent of the master `ir_face_roi` switch; callers combine both).
/// Precedence: `IRLUME_IR_FACE_ROI_PROACTIVE` > `settings.conf` `ir_face_roi_proactive` > `true`.
#[must_use]
pub fn ir_face_roi_proactive_enabled() -> bool {
    read_default_on_bool(SettingKey::IrFaceRoiProactive)
}

/// Whether wide-angle `V4L2_CID_ZOOM_ABSOLUTE` reset is enabled for IR sessions.
/// Precedence: `IRLUME_IR_ZOOM_RESET` > `settings.conf` `ir_zoom_reset` > `true`.
#[must_use]
pub fn ir_zoom_reset_enabled() -> bool {
    read_default_on_bool(SettingKey::IrZoomReset)
}

/// Whether experimental motion-compensated lit-minus-ambient IR subtraction is enabled.
/// Precedence: `IRLUME_IR_AMBIENT_SUBTRACT` > `settings.conf` `ir_ambient_subtract` > `false`.
#[must_use]
pub fn ir_ambient_subtract_enabled() -> bool {
    read_default_off_bool(SettingKey::IrAmbientSubtract)
}

/// Whether laptop lid-closed state from `systemd-logind` should be ignored.
/// Precedence: `IRLUME_IGNORE_LID_STATE` > `settings.conf` `ignore_lid_state` > `false`.
#[must_use]
pub fn ignore_lid_state_enabled() -> bool {
    read_default_off_bool(SettingKey::IgnoreLidState)
}

/// Effective paired RGB+IR stream startup ordering preference.
/// Precedence: `IRLUME_PARALLEL_STREAM_START` > `settings.conf` `parallel_stream_start` > `Auto`.
#[must_use]
pub fn parallel_stream_start() -> ParallelStreamStart {
    if let Some(raw) = read_env_raw(SettingKey::ParallelStreamStart) {
        return raw.to_str().map_or(
            ParallelStreamStart::Auto,
            parse_parallel_stream_start_runtime,
        );
    }
    match config::observe_kv(SETTINGS_CONF, SettingKey::ParallelStreamStart.as_str()) {
        config::KvObservation::Value(v) => parse_parallel_stream_start_runtime(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => {
            ParallelStreamStart::Auto
        }
    }
}

/// Operator-configured explicit authentication grace window in milliseconds,
/// or `None` when unset or invalid (restoring per-service defaults).
/// Precedence: `IRLUME_GRACE_MS` > `settings.conf` `grace_ms` > `None`.
#[must_use]
pub fn grace_window_override_ms() -> Option<u64> {
    if let Some(raw) = read_env_raw(SettingKey::GraceMs) {
        return raw.to_str().and_then(parse_grace_ms_runtime);
    }
    match config::observe_kv(SETTINGS_CONF, SettingKey::GraceMs.as_str()) {
        config::KvObservation::Value(v) => parse_grace_ms_runtime(&v),
        config::KvObservation::Absent | config::KvObservation::Unknown(_) => None,
    }
}

/// Whether the host-local prepacked ONNX model cache is enabled (ADR-0047).
/// Precedence: `IRLUME_MODEL_CACHE` > `settings.conf` `model_cache` > `true`.
#[must_use]
pub fn model_cache_enabled() -> bool {
    read_default_on_bool(SettingKey::ModelCache)
}

/// Whether opt-in biopolicy operation-class gating is enabled.
///
/// Precedence: `IRLUME_ENFORCE_BIOPOLICY` > `settings.conf`
/// `enforce_biopolicy` > `false` when the file or key is absent. Fails closed
/// (`true`) when `settings.conf` exists (or traverses a dangling symlink) and
/// cannot be read with no effective environment override, when the key is
/// malformed or duplicated in `settings.conf`, or when the environment
/// variable carries a non-UTF-8 or unrecognized non-empty token, matching
/// [`forbid_external_cameras_enabled`] and [`SettingsSnapshot`].
#[must_use]
pub fn enforce_biopolicy_enabled() -> bool {
    config::enforce_biopolicy_visible().unwrap_or(true)
}

/// Whether face authentication is restricted to cameras the kernel reports as
/// `removable: fixed`.
///
/// Precedence: `IRLUME_CAMERA_REQUIRE_FIXED=1`, else
/// `IRLUME_FORBID_EXTERNAL_CAMERAS`, else `settings.conf`
/// `forbid_external_cameras`, else `false` when the file or key is absent.
/// Fails closed (`true`) when `settings.conf` exists (or traverses a dangling
/// symlink) and cannot be read with no environment override in force, matching
/// `irlume-auth` and [`SettingsSnapshot`].
#[must_use]
pub fn forbid_external_cameras_enabled() -> bool {
    config::forbid_external_cameras_visible().unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv;
    use std::collections::HashSet;

    /// Clear every setting-related environment variable for a deterministic test
    /// and restore previous values on drop.
    struct SettingsEnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl SettingsEnvGuard {
        fn clear_all(config_dir: &std::path::Path) -> Self {
            let mut vars: Vec<&'static str> = vec!["IRLUME_CONFIG_DIR"];
            for def in &ALL_SETTINGS {
                if let Some(env) = def.env_var {
                    vars.push(env);
                }
                if let Some(env) = def.legacy_env_var {
                    vars.push(env);
                }
            }
            let mut saved = Vec::with_capacity(vars.len());
            for var in vars {
                saved.push((var, std::env::var_os(var)));
                std::env::remove_var(var);
            }
            std::env::set_var("IRLUME_CONFIG_DIR", config_dir);
            Self { saved }
        }
    }

    impl Drop for SettingsEnvGuard {
        fn drop(&mut self) {
            for (var, prev) in &self.saved {
                match prev {
                    Some(v) => std::env::set_var(var, v),
                    None => std::env::remove_var(var),
                }
            }
        }
    }

    fn temp_config_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("irlume-settings-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn registry_is_complete_unique_and_excludes_out_of_scope_keys() {
        assert_eq!(ALL_SETTINGS.len(), 23);
        assert_eq!(SettingKey::ALL.len(), 23);

        let mut names = HashSet::new();
        let mut envs = HashSet::new();
        for (idx, (key, def)) in SettingKey::ALL.iter().zip(ALL_SETTINGS.iter()).enumerate() {
            assert_eq!(
                *key as usize, idx,
                "registry order must match enum discriminant"
            );
            assert_eq!(def.key, *key);
            assert!(names.insert(def.name), "duplicate key {}", def.name);
            assert_eq!(SettingKey::parse(def.name), Some(*key));
            assert_eq!(key.as_str(), def.name);
            assert_eq!(def.key.def(), def);
            if let Some(env) = def.env_var {
                assert!(envs.insert(env), "duplicate env var {env}");
            }
            assert!(
                !def.summary.contains('\u{2014}'),
                "no em dash in {}",
                def.name
            );
            if let Some(default) = def.default_value {
                assert_eq!(
                    def.validate_and_canonicalize(default).as_deref(),
                    Ok(default),
                    "default for {} must canonicalize to itself",
                    def.name
                );
            }
        }

        // Explicitly out-of-scope or not-yet-landed keys must never be registered.
        for forbidden in [
            "pad_vit",
            "pad_ir",
            "split_camera_pairs",
            "ir_emitter",
            "tpm_key",
            "brightness",
        ] {
            assert_eq!(
                SettingKey::parse(forbidden),
                None,
                "{forbidden} must not be registered"
            );
        }
    }

    #[test]
    fn validation_and_canonicalization_cover_every_kind() {
        let blc = SettingKey::RgbBlc.def();
        for truthy in ["1", "true", "TRUE", " yes ", "On"] {
            assert_eq!(blc.validate_and_canonicalize(truthy).as_deref(), Ok("1"));
        }
        for falsy in ["0", "false", "FALSE", " no ", "Off"] {
            assert_eq!(blc.validate_and_canonicalize(falsy).as_deref(), Ok("0"));
        }
        for bad in ["", "2", "maybe", "1\nrgb=x"] {
            assert!(blc.validate_and_canonicalize(bad).is_err(), "{bad:?}");
        }

        let fmt = SettingKey::ProfileRgbFormat.def();
        assert_eq!(fmt.validate_and_canonicalize("auto").as_deref(), Ok("auto"));
        assert_eq!(fmt.validate_and_canonicalize("1").as_deref(), Ok("auto"));
        assert_eq!(
            fmt.validate_and_canonicalize("ignore").as_deref(),
            Ok("ignore")
        );
        assert_eq!(fmt.validate_and_canonicalize("0").as_deref(), Ok("ignore"));
        assert!(fmt.validate_and_canonicalize("false").is_err());

        let blc_prof = SettingKey::ProfileRgbBlc.def();
        assert_eq!(
            blc_prof.validate_and_canonicalize("auto").as_deref(),
            Ok("auto")
        );
        assert_eq!(
            blc_prof.validate_and_canonicalize("1").as_deref(),
            Ok("auto")
        );
        assert_eq!(
            blc_prof.validate_and_canonicalize("ignore").as_deref(),
            Ok("ignore")
        );
        assert_eq!(
            blc_prof.validate_and_canonicalize("0").as_deref(),
            Ok("ignore")
        );
        assert!(blc_prof.validate_and_canonicalize("false").is_err());
        assert!(blc_prof.validate_and_canonicalize("off").is_err());

        let par = SettingKey::ParallelStreamStart.def();
        assert_eq!(par.validate_and_canonicalize("auto").as_deref(), Ok("auto"));
        assert_eq!(
            par.validate_and_canonicalize("sequential").as_deref(),
            Ok("sequential")
        );
        assert_eq!(
            par.validate_and_canonicalize("0").as_deref(),
            Ok("sequential")
        );
        assert_eq!(
            par.validate_and_canonicalize("parallel").as_deref(),
            Ok("parallel")
        );
        assert_eq!(
            par.validate_and_canonicalize("1").as_deref(),
            Ok("parallel")
        );
        assert!(par.validate_and_canonicalize("true").is_err());

        let sensor = SettingKey::FaceSensorPolicy.def();
        assert_eq!(
            sensor.validate_and_canonicalize("dual").as_deref(),
            Ok("dual")
        );
        assert_eq!(
            sensor
                .validate_and_canonicalize("ir-only-experimental")
                .as_deref(),
            Ok("ir-only-experimental")
        );
        assert!(sensor.validate_and_canonicalize("ir-only").is_err());
        assert!(sensor.validate_and_canonicalize("DUAL").is_err());

        let grace = SettingKey::GraceMs.def();
        assert_eq!(grace.validate_and_canonicalize("0").as_deref(), Ok("0"));
        assert_eq!(
            grace.validate_and_canonicalize(" 12000 ").as_deref(),
            Ok("12000")
        );
        assert_eq!(
            grace.validate_and_canonicalize("60000").as_deref(),
            Ok("60000")
        );
        for bad in ["", "-1", "+100", "60001", "abc", "100ms"] {
            assert!(grace.validate_and_canonicalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn precedence_is_env_over_settings_conf_over_default_for_all_live_readers() {
        let _g = testenv::lock();
        let dir = temp_config_dir("precedence");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // Built-in defaults with absent settings.conf.
        assert!(rgb_blc_enabled());
        assert!(rgb_fixed_framerate_enabled());
        assert!(rgb_auto_exposure_enabled());
        assert!(rgb_antiflicker_enabled());
        assert!(rgb_auto_focus_enabled());
        assert!(rgb_zoom_reset_enabled());
        assert_eq!(profile_rgb_format(), ProfileRgbFormat::Auto);
        assert!(profile_rgb_format_enabled());
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        assert!(profile_rgb_blc_enabled());
        assert!(ir_face_roi_enabled());
        assert!(ir_face_roi_proactive_enabled());
        assert!(ir_zoom_reset_enabled());
        assert!(!ir_ambient_subtract_enabled());
        assert!(!ignore_lid_state_enabled());
        assert_eq!(parallel_stream_start(), ParallelStreamStart::Auto);
        assert_eq!(grace_window_override_ms(), None);
        assert!(model_cache_enabled());

        // Write non-default values to settings.conf and confirm live reads pick them up.
        std::fs::write(
            dir.join("settings.conf"),
            concat!(
                "rgb_blc=0\n",
                "rgb_fixed_framerate=0\n",
                "rgb_auto_exposure=0\n",
                "rgb_antiflicker=0\n",
                "rgb_auto_focus=0\n",
                "rgb_zoom_reset=0\n",
                "profile_rgb_format=ignore\n",
                "profile_rgb_blc=ignore\n",
                "ir_face_roi=0\n",
                "ir_face_roi_proactive=0\n",
                "ir_zoom_reset=0\n",
                "ir_ambient_subtract=1\n",
                "ignore_lid_state=1\n",
                "parallel_stream_start=sequential\n",
                "grace_ms=7500\n",
                "model_cache=0\n",
            ),
        )
        .unwrap();

        assert!(!rgb_blc_enabled());
        assert!(!rgb_fixed_framerate_enabled());
        assert!(!rgb_auto_exposure_enabled());
        assert!(!rgb_antiflicker_enabled());
        assert!(!rgb_auto_focus_enabled());
        assert!(!rgb_zoom_reset_enabled());
        assert_eq!(profile_rgb_format(), ProfileRgbFormat::Ignore);
        assert!(!profile_rgb_format_enabled());
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Ignore);
        assert!(!profile_rgb_blc_enabled());
        assert!(!ir_face_roi_enabled());
        assert!(!ir_face_roi_proactive_enabled());
        assert!(!ir_zoom_reset_enabled());
        assert!(ir_ambient_subtract_enabled());
        assert!(ignore_lid_state_enabled());
        assert_eq!(parallel_stream_start(), ParallelStreamStart::Sequential);
        assert_eq!(grace_window_override_ms(), Some(7500));
        assert!(!model_cache_enabled());

        // Env overrides beat settings.conf in every direction.
        std::env::set_var("IRLUME_RGB_BLC", "1");
        std::env::set_var("IRLUME_PROFILE_RGB_FORMAT", "auto");
        std::env::set_var("IRLUME_PROFILE_RGB_BLC", "auto");
        std::env::set_var("IRLUME_IR_FACE_ROI_PROACTIVE", "1");
        std::env::set_var("IRLUME_IR_AMBIENT_SUBTRACT", "0");
        std::env::set_var("IRLUME_IGNORE_LID_STATE", "0");
        std::env::set_var("IRLUME_PARALLEL_STREAM_START", "1");
        std::env::set_var("IRLUME_GRACE_MS", "2500");
        std::env::set_var("IRLUME_MODEL_CACHE", "1");

        assert!(rgb_blc_enabled());
        assert_eq!(profile_rgb_format(), ProfileRgbFormat::Auto);
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        // `ir_face_roi_proactive_enabled()` and `SettingsSnapshot` report the
        // key's own value independently of master `ir_face_roi=0` in settings.conf.
        assert!(!ir_face_roi_enabled());
        assert!(ir_face_roi_proactive_enabled());
        let snap = SettingsSnapshot::observe();
        let proactive_obs = snap.get(SettingKey::IrFaceRoiProactive).unwrap();
        assert_eq!(proactive_obs.source, SettingSource::EnvOverride);
        assert_eq!(proactive_obs.effective_value.as_deref(), Some("1"));
        assert_eq!(proactive_obs.file_value.as_deref(), Some("0"));
        assert_eq!(
            snap.get(SettingKey::IrFaceRoi)
                .unwrap()
                .effective_value
                .as_deref(),
            Some("0")
        );
        assert!(!ir_ambient_subtract_enabled());
        assert!(!ignore_lid_state_enabled());
        assert_eq!(parallel_stream_start(), ParallelStreamStart::Parallel);
        assert_eq!(grace_window_override_ms(), Some(2500));
        assert!(model_cache_enabled());

        // Invalid env override on grace_ms does not fall through to settings.conf.
        std::env::set_var("IRLUME_GRACE_MS", "99999");
        assert_eq!(grace_window_override_ms(), None);

        // Legacy IRLUME_PROFILE_RGB_FORMAT=false preserves profiles.rs semantics (still enabled).
        std::env::set_var("IRLUME_PROFILE_RGB_FORMAT", "false");
        assert!(profile_rgb_format_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_observes_fail_closed_invalid_unreadable_and_legacy_override_without_echoing_raw() {
        let _g = testenv::lock();
        let dir = temp_config_dir("snapshot");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // Absent file -> all 23 settings at Default.
        let empty = SettingsSnapshot::observe();
        assert_eq!(empty.schema_version, SETTINGS_SNAPSHOT_SCHEMA);
        assert_eq!(empty.file_state, SettingsFileState::Absent);
        assert_eq!(empty.settings.len(), 23);
        let proactive_default = empty.get(SettingKey::IrFaceRoiProactive).unwrap();
        assert_eq!(proactive_default.section, SettingSection::Camera);
        assert_eq!(proactive_default.category, SettingCategory::CameraIr);
        assert_eq!(proactive_default.source, SettingSource::Default);
        assert_eq!(proactive_default.effective_value.as_deref(), Some("1"));
        assert_eq!(proactive_default.default_value.as_deref(), Some("1"));
        assert_eq!(
            empty.get(SettingKey::GraceMs).unwrap().effective_value,
            None
        );

        // Malformed security keys fail closed and never echo raw strings.
        std::fs::write(
            dir.join("settings.conf"),
            concat!(
                "face_sensor_policy=secret_raw_token\n",
                "privileged_face_consent=not_a_bool\n",
                "privileged_grouped_pad_evidence=\n",
                "allow_external_split_cameras=1\n",
                "allow_external_split_cameras=1\n",
                "forbid_external_cameras=0\n",
                "grace_ms=70000\n",
            ),
        )
        .unwrap();
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");

        let snap = SettingsSnapshot::observe();
        assert_eq!(snap.file_state, SettingsFileState::Readable);
        let serialized = serde_json::to_string(&snap).unwrap();
        assert!(
            !serialized.contains("secret_raw_token") && !serialized.contains("not_a_bool"),
            "snapshot must never echo raw unvalidated text: {serialized}"
        );

        let sensor = snap.get(SettingKey::FaceSensorPolicy).unwrap();
        assert_eq!(sensor.source, SettingSource::Invalid);
        assert_eq!(sensor.effective_value, None);
        assert!(sensor.fail_closed);

        let consent = snap.get(SettingKey::PrivilegedFaceConsent).unwrap();
        assert_eq!(consent.source, SettingSource::Invalid);
        assert_eq!(consent.effective_value.as_deref(), Some("1"));
        assert!(consent.fail_closed);

        let grouped = snap.get(SettingKey::PrivilegedGroupedPadEvidence).unwrap();
        assert_eq!(grouped.source, SettingSource::Invalid);
        assert_eq!(grouped.effective_value.as_deref(), Some("0"));
        assert!(grouped.fail_closed);

        let split_ext = snap.get(SettingKey::AllowExternalSplitCameras).unwrap();
        assert_eq!(split_ext.source, SettingSource::Invalid);
        assert_eq!(split_ext.effective_value.as_deref(), Some("0"));
        assert!(split_ext.fail_closed);

        let forbid = snap.get(SettingKey::ForbidExternalCameras).unwrap();
        assert_eq!(forbid.source, SettingSource::EnvOverride);
        assert_eq!(
            forbid.active_env_var.as_deref(),
            Some("IRLUME_CAMERA_REQUIRE_FIXED")
        );
        assert_eq!(forbid.effective_value.as_deref(), Some("1"));
        assert_eq!(forbid.file_value.as_deref(), Some("0"));
        assert!(forbid.env_overridden);

        let grace = snap.get(SettingKey::GraceMs).unwrap();
        assert_eq!(grace.source, SettingSource::Invalid);
        assert_eq!(grace.effective_value, None);

        // Unreadable settings.conf (a directory in its place) marks unreadable without guessing.
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();

        let unread = SettingsSnapshot::observe();
        assert_eq!(unread.file_state, SettingsFileState::Unreadable);
        for obs in &unread.settings {
            assert_eq!(obs.source, SettingSource::Unreadable, "{}", obs.key);
            assert_eq!(obs.effective_value, None, "{}", obs.key);
        }
        assert!(
            unread
                .get(SettingKey::FaceSensorPolicy)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread
                .get(SettingKey::PrivilegedFaceConsent)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread
                .get(SettingKey::PrivilegedGroupedPadEvidence)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread
                .get(SettingKey::AllowExternalSplitCameras)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread
                .get(SettingKey::ForbidExternalCameras)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread
                .get(SettingKey::EnforceBiopolicy)
                .unwrap()
                .fail_closed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forbid_external_cameras_and_enforce_biopolicy_match_snapshot_and_handle_non_utf8_env() {
        use std::os::unix::ffi::OsStringExt as _;

        let _g = testenv::lock();
        let dir = temp_config_dir("policy-parity");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // Absent file -> both off, snapshot agrees with runtime and *_visible().
        assert!(!forbid_external_cameras_enabled());
        assert!(!enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(false));
        assert_eq!(config::enforce_biopolicy_visible(), Some(false));
        let snap = SettingsSnapshot::observe();
        assert_eq!(
            snap.get(SettingKey::ForbidExternalCameras)
                .unwrap()
                .effective_value
                .as_deref(),
            Some("0")
        );
        assert_eq!(
            snap.get(SettingKey::EnforceBiopolicy)
                .unwrap()
                .effective_value
                .as_deref(),
            Some("0")
        );

        // File enables both.
        std::fs::write(
            dir.join("settings.conf"),
            "forbid_external_cameras=yes\nenforce_biopolicy=YES\n",
        )
        .unwrap();
        assert!(forbid_external_cameras_enabled());
        assert!(enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(true));
        assert_eq!(config::enforce_biopolicy_visible(), Some(true));

        // Non-UTF-8 env var on hardening keys fails closed (`true`) without
        // ever downgrading saved settings.conf=1; runtime, *_visible(),
        // active_env_var(), and SettingsSnapshot all agree.
        let bad_os = OsString::from_vec(vec![0xff]);
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", &bad_os);
        std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", &bad_os);
        assert!(forbid_external_cameras_enabled());
        assert!(enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(true));
        assert_eq!(config::enforce_biopolicy_visible(), Some(true));
        assert_eq!(
            active_env_var(SettingKey::ForbidExternalCameras),
            Some("IRLUME_FORBID_EXTERNAL_CAMERAS")
        );
        assert_eq!(
            active_env_var(SettingKey::EnforceBiopolicy),
            Some("IRLUME_ENFORCE_BIOPOLICY")
        );
        let non_utf8_snap = SettingsSnapshot::observe();
        let forbid_obs = non_utf8_snap
            .get(SettingKey::ForbidExternalCameras)
            .unwrap();
        assert_eq!(forbid_obs.source, SettingSource::EnvOverride);
        assert!(forbid_obs.env_overridden);
        assert!(forbid_obs.fail_closed);
        assert_eq!(forbid_obs.effective_value.as_deref(), Some("1"));
        assert_eq!(forbid_obs.file_value.as_deref(), Some("1"));
        let bio_obs = non_utf8_snap.get(SettingKey::EnforceBiopolicy).unwrap();
        assert_eq!(bio_obs.source, SettingSource::EnvOverride);
        assert!(bio_obs.env_overridden);
        assert!(bio_obs.fail_closed);
        assert_eq!(bio_obs.effective_value.as_deref(), Some("1"));
        assert_eq!(bio_obs.file_value.as_deref(), Some("1"));

        // Non-UTF-8 env var also fails closed when settings.conf is off/absent.
        std::fs::write(
            dir.join("settings.conf"),
            "forbid_external_cameras=0\nenforce_biopolicy=0\n",
        )
        .unwrap();
        assert!(forbid_external_cameras_enabled());
        assert!(enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(true));
        assert_eq!(config::enforce_biopolicy_visible(), Some(true));
        std::fs::write(
            dir.join("settings.conf"),
            "forbid_external_cameras=yes\nenforce_biopolicy=YES\n",
        )
        .unwrap();

        // Explicit UTF-8 "0" still overrides settings.conf=1 cleanly.
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", "0");
        assert!(!forbid_external_cameras_enabled());
        assert!(!enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(false));
        assert_eq!(config::enforce_biopolicy_visible(), Some(false));

        // Legacy IRLUME_CAMERA_REQUIRE_FIXED=1 overrides even an explicit falsy primary env var.
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        assert!(forbid_external_cameras_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), Some(true));
        let legacy_snap = SettingsSnapshot::observe();
        let legacy_obs = legacy_snap.get(SettingKey::ForbidExternalCameras).unwrap();
        assert_eq!(
            legacy_obs.active_env_var.as_deref(),
            Some("IRLUME_CAMERA_REQUIRE_FIXED")
        );
        assert_eq!(legacy_obs.effective_value.as_deref(), Some("1"));
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

        // Unreadable settings.conf (directory): both forbid_external_cameras and
        // enforce_biopolicy fail closed (true), and snapshot fail_closed flags match.
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert!(forbid_external_cameras_enabled());
        assert!(enforce_biopolicy_enabled());
        assert_eq!(config::forbid_external_cameras_visible(), None);
        assert_eq!(config::enforce_biopolicy_visible(), None);
        let unread_snap = SettingsSnapshot::observe();
        assert!(
            unread_snap
                .get(SettingKey::ForbidExternalCameras)
                .unwrap()
                .fail_closed
        );
        assert!(
            unread_snap
                .get(SettingKey::EnforceBiopolicy)
                .unwrap()
                .fail_closed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_policy_hardening_env_typos_empty_duplicates_and_unreadable_parity() {
        let _g = testenv::lock();
        let dir = temp_config_dir("sec-policy-hardening");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // Duplicate keys in settings.conf fail closed across all three security
        // policy boolean keys in both runtime readers and SettingsSnapshot.
        std::fs::write(
            dir.join("settings.conf"),
            concat!(
                "enforce_biopolicy=0\n",
                "enforce_biopolicy=1\n",
                "forbid_external_cameras=0\n",
                "forbid_external_cameras=1\n",
                "privileged_face_consent=0\n",
                "privileged_face_consent=1\n",
            ),
        )
        .unwrap();
        assert!(enforce_biopolicy_enabled());
        assert!(forbid_external_cameras_enabled());
        assert!(config::privileged_face_consent_required());
        let dup_snap = SettingsSnapshot::observe();
        for key in [
            SettingKey::EnforceBiopolicy,
            SettingKey::ForbidExternalCameras,
            SettingKey::PrivilegedFaceConsent,
        ] {
            let obs = dup_snap.get(key).unwrap();
            assert_eq!(obs.source, SettingSource::Invalid, "{key:?}");
            assert!(obs.file_invalid, "{key:?}");
            assert!(obs.fail_closed, "{key:?}");
            assert_eq!(obs.effective_value.as_deref(), Some("1"), "{key:?}");
        }

        // Empty / whitespace env vars on enforce_biopolicy and
        // forbid_external_cameras do not override or downgrade settings.conf=1.
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=1\nforbid_external_cameras=1\n",
        )
        .unwrap();
        for empty in ["", "   "] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", empty);
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", empty);
            assert!(enforce_biopolicy_enabled());
            assert!(forbid_external_cameras_enabled());
            assert_eq!(active_env_var(SettingKey::EnforceBiopolicy), None);
            assert_eq!(active_env_var(SettingKey::ForbidExternalCameras), None);
            let snap = SettingsSnapshot::observe();
            for key in [
                SettingKey::EnforceBiopolicy,
                SettingKey::ForbidExternalCameras,
            ] {
                let obs = snap.get(key).unwrap();
                assert!(!obs.env_overridden, "{key:?} with {empty:?}");
                assert_eq!(obs.active_env_var, None, "{key:?} with {empty:?}");
                assert_eq!(obs.source, SettingSource::File, "{key:?} with {empty:?}");
                assert_eq!(obs.effective_value.as_deref(), Some("1"));
                assert!(!obs.fail_closed);
            }
        }

        // Unrecognized non-empty UTF-8 env typos fail closed even over settings.conf=0.
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=0\nforbid_external_cameras=0\n",
        )
        .unwrap();
        for typo in ["enabled", "on_please", "2"] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", typo);
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", typo);
            assert!(enforce_biopolicy_enabled(), "{typo:?}");
            assert!(forbid_external_cameras_enabled(), "{typo:?}");
            assert_eq!(
                active_env_var(SettingKey::EnforceBiopolicy),
                Some("IRLUME_ENFORCE_BIOPOLICY")
            );
            assert_eq!(
                active_env_var(SettingKey::ForbidExternalCameras),
                Some("IRLUME_FORBID_EXTERNAL_CAMERAS")
            );
            let snap = SettingsSnapshot::observe();
            for key in [
                SettingKey::EnforceBiopolicy,
                SettingKey::ForbidExternalCameras,
            ] {
                let obs = snap.get(key).unwrap();
                assert!(obs.env_overridden, "{key:?} with {typo:?}");
                assert_eq!(obs.source, SettingSource::EnvOverride);
                assert_eq!(obs.effective_value.as_deref(), Some("1"));
                assert!(
                    obs.fail_closed,
                    "{key:?} with {typo:?} must mark fail_closed"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dangling_settings_symlink_fails_closed_identically_in_runtime_and_snapshot() {
        let _g = testenv::lock();
        let dir = temp_config_dir("dangling-parity");
        let _env = SettingsEnvGuard::clear_all(&dir);

        let link = dir.join("settings.conf");
        std::os::unix::fs::symlink(dir.join("missing-volume/settings.conf"), &link).unwrap();

        assert_eq!(
            config::observe_face_sensor_policy(),
            config::FaceSensorPolicyObservation::Unreadable
        );
        assert_eq!(
            config::observe_split_camera_pairs(),
            config::SplitCameraPairsObservation::Unreadable
        );
        assert_eq!(
            config::observe_allow_external_split_cameras(),
            config::AllowExternalSplitCamerasObservation::Unreadable
        );
        assert!(!config::allow_external_split_cameras());
        assert!(!config::privileged_grouped_pad_evidence_enabled());
        assert!(config::privileged_face_consent_required());
        assert!(forbid_external_cameras_enabled());
        assert!(enforce_biopolicy_enabled());

        let snap = SettingsSnapshot::observe();
        assert_eq!(snap.file_state, SettingsFileState::Unreadable);
        for key in [
            SettingKey::FaceSensorPolicy,
            SettingKey::AllowExternalSplitCameras,
            SettingKey::PrivilegedFaceConsent,
            SettingKey::PrivilegedGroupedPadEvidence,
            SettingKey::ForbidExternalCameras,
            SettingKey::EnforceBiopolicy,
        ] {
            let obs = snap.get(key).unwrap();
            assert_eq!(obs.source, SettingSource::Unreadable, "{key:?}");
            assert!(obs.fail_closed, "{key:?} must fail closed on dangling link");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_retains_file_invalid_even_under_active_env_override() {
        let _g = testenv::lock();
        let dir = temp_config_dir("file-invalid-env");
        let _env = SettingsEnvGuard::clear_all(&dir);

        std::fs::write(
            dir.join("settings.conf"),
            "rgb_blc=bogus\ngrace_ms=999999\nallow_external_split_cameras: 1\n",
        )
        .unwrap();
        std::env::set_var("IRLUME_RGB_BLC", "0");
        std::env::set_var("IRLUME_GRACE_MS", "5000");

        let snap = SettingsSnapshot::observe();
        let blc = snap.get(SettingKey::RgbBlc).unwrap();
        assert_eq!(blc.source, SettingSource::EnvOverride);
        assert_eq!(blc.effective_value.as_deref(), Some("0"));
        assert_eq!(blc.file_value, None);
        assert!(blc.file_invalid);

        let grace = snap.get(SettingKey::GraceMs).unwrap();
        assert_eq!(grace.source, SettingSource::EnvOverride);
        assert_eq!(grace.effective_value.as_deref(), Some("5000"));
        assert_eq!(grace.file_value, None);
        assert!(grace.file_invalid);

        let split = snap.get(SettingKey::AllowExternalSplitCameras).unwrap();
        assert_eq!(split.source, SettingSource::Invalid);
        assert!(split.file_invalid);
        assert!(split.fail_closed);

        // Clean setting omits file_invalid from JSON.
        let roi = snap.get(SettingKey::IrFaceRoi).unwrap();
        assert!(!roi.file_invalid);
        let roi_json = serde_json::to_value(roi).unwrap();
        assert!(roi_json.get("file_invalid").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_wire_deserialization_is_forward_and_backward_compatible() {
        // Older/minimal payload with omitted optional fields deserializes via #[serde(default)].
        let minimal: SettingsSnapshot = serde_json::from_str("{}").unwrap();
        assert_eq!(minimal.schema_version, 0);
        assert_eq!(minimal.file_state, SettingsFileState::Absent);
        assert!(minimal.settings.is_empty());

        // Registered `ir_face_roi_proactive` round-trips cleanly through JSON.
        let known = serde_json::json!({
            "schema_version": SETTINGS_SNAPSHOT_SCHEMA,
            "file_state": "readable",
            "settings": [
                {
                    "key": "ir_face_roi_proactive",
                    "section": "camera",
                    "category": "camera_ir",
                    "value_kind": "bool",
                    "apply_mode": "live",
                    "safety": "standard",
                    "env_var": "IRLUME_IR_FACE_ROI_PROACTIVE",
                    "source": "file",
                    "effective_value": "0",
                    "file_value": "0",
                    "default_value": "1",
                    "env_overridden": false,
                    "fail_closed": false
                }
            ]
        });
        let decoded_known: SettingsSnapshot = serde_json::from_value(known).unwrap();
        let proactive = decoded_known
            .get(SettingKey::IrFaceRoiProactive)
            .expect("ir_face_roi_proactive entry");
        assert_eq!(
            proactive.setting_key(),
            Some(SettingKey::IrFaceRoiProactive)
        );
        assert_eq!(proactive.section, SettingSection::Camera);
        assert_eq!(proactive.category, SettingCategory::CameraIr);
        assert_eq!(proactive.effective_value.as_deref(), Some("0"));
        assert_eq!(proactive.file_value.as_deref(), Some("0"));
        let roundtrip: SettingsSnapshot =
            serde_json::from_str(&serde_json::to_string(&decoded_known).unwrap()).unwrap();
        assert_eq!(roundtrip, decoded_known);

        // Future daemon adding a 24th setting, unknown enum variants, and extra fields.
        let future = serde_json::json!({
            "schema_version": 2,
            "file_state": "future_state",
            "future_top_level": true,
            "settings": [
                {
                    "key": "future_camera_tuning",
                    "section": "future_section",
                    "category": "future_category",
                    "value_kind": "future_kind",
                    "apply_mode": "future_mode",
                    "safety": "future_safety",
                    "source": "future_source",
                    "effective_value": "1",
                    "extra_field": 42
                }
            ]
        });
        let decoded: SettingsSnapshot = serde_json::from_value(future).unwrap();
        assert_eq!(decoded.file_state, SettingsFileState::Unknown);
        assert_eq!(decoded.settings.len(), 1);
        let entry = &decoded.settings[0];
        assert_eq!(entry.key, "future_camera_tuning");
        assert_eq!(entry.setting_key(), None);
        assert_eq!(entry.section, SettingSection::Unknown);
        assert_eq!(entry.category, SettingCategory::Unknown);
        assert_eq!(entry.value_kind, SettingValueKindWire::Unknown);
        assert_eq!(entry.apply_mode, SettingApplyMode::Unknown);
        assert_eq!(entry.safety, SettingSafety::Unknown);
        assert_eq!(entry.source, SettingSource::Unknown);
        assert_eq!(entry.effective_value.as_deref(), Some("1"));
    }

    #[test]
    fn remove_kvs_and_remove_kv_preserve_comments_and_refuse_unsafe_files() {
        let _g = testenv::lock();
        let dir = temp_config_dir("remove-kvs");
        let _env = SettingsEnvGuard::clear_all(&dir);
        let path = config::config_path(SETTINGS_CONF);

        // Missing file is a no-op and does not create settings.conf.
        config::remove_kv(SETTINGS_CONF, "rgb_blc").unwrap();
        assert!(!path.exists());

        // Remove single and multiple keys while preserving comments, duplicates collapsed, and unrelated keys intact.
        std::fs::write(
            &path,
            concat!(
                "# operator header\n",
                "split_camera_pairs=experimental\n",
                "rgb_blc=0\n",
                "rgb_blc = 1\n",
                "grace_ms=5000\n",
                "pad_vit=0\n",
            ),
        )
        .unwrap();
        config::remove_kvs(SETTINGS_CONF, &["rgb_blc", "grace_ms"]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "# operator header\nsplit_camera_pairs=experimental\npad_vit=0\n"
        );

        // Invalid key is refused before touching the file.
        let err = config::remove_kv(SETTINGS_CONF, "bad\nkey").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        // Non-UTF-8 file is refused without rewriting.
        let corrupt = b"# keep\nrgb_blc=0\n\xff\n";
        std::fs::write(&path, corrupt).unwrap();
        let err = config::remove_kv(SETTINGS_CONF, "rgb_blc").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);

        // Dangling symlink is refused without replacing the link.
        std::fs::remove_file(&path).unwrap();
        let missing_target = dir.join("missing-volume/settings.conf");
        std::os::unix::fs::symlink(&missing_target, &path).unwrap();
        let err = config::remove_kv(SETTINGS_CONF, "rgb_blc").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(std::fs::read_link(&path).unwrap(), missing_target);
        assert!(!missing_target.exists());

        // Directory in file's place is refused.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = config::remove_kv(SETTINGS_CONF, "rgb_blc").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::IsADirectory);
        assert!(path.is_dir());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rgb_blc_policy_validation_rejects_off_and_booleans() {
        let def = SettingKey::RgbBlcPolicy.def();
        assert_eq!(def.name, "rgb_blc_policy");
        assert_eq!(def.env_var, Some("IRLUME_RGB_BLC_POLICY"));
        assert_eq!(def.section(), SettingSection::Camera);
        assert_eq!(def.category, SettingCategory::CameraRgb);
        assert_eq!(def.value_kind.wire_kind(), SettingValueKindWire::Enum);
        assert_eq!(def.default_value, Some("auto"));
        assert_eq!(def.apply_mode, SettingApplyMode::Live);
        assert_eq!(def.safety, SettingSafety::Standard);
        assert!(!def.requires_confirmation_for_set("zero"));
        assert!(!def.requires_confirmation_for_reset());

        for (raw, expected) in [
            ("auto", RgbBlcPolicy::Auto),
            (" AUTO ", RgbBlcPolicy::Auto),
            ("boost", RgbBlcPolicy::Boost),
            ("Boost", RgbBlcPolicy::Boost),
            ("keep", RgbBlcPolicy::Keep),
            (" KEEP ", RgbBlcPolicy::Keep),
            ("zero", RgbBlcPolicy::Zero),
            ("ZeRo", RgbBlcPolicy::Zero),
        ] {
            assert_eq!(RgbBlcPolicy::parse(raw), Some(expected), "{raw:?}");
            assert_eq!(raw.parse::<RgbBlcPolicy>().ok(), Some(expected), "{raw:?}");
            assert_eq!(
                def.validate_and_canonicalize(raw).as_deref(),
                Ok(expected.as_str()),
                "{raw:?}"
            );
            assert_eq!(expected.to_string(), expected.as_str());
        }

        // Explicitly reject "off" with an explanatory message so it can never
        // invert between `keep` (leave untouched) and `zero` (write hardware 0).
        for off in ["off", "OFF", " Off "] {
            assert_eq!(RgbBlcPolicy::parse(off), None);
            let err = def
                .validate_and_canonicalize(off)
                .expect_err("off must be rejected");
            assert!(
                err.contains("keep") && err.contains("zero"),
                "off rejection must name keep and zero: {err}"
            );
        }

        for rejected in [
            "",
            "0",
            "1",
            "2",
            "on",
            "true",
            "false",
            "yes",
            "no",
            "disable",
            "zero\nrgb_blc=0",
        ] {
            assert_eq!(RgbBlcPolicy::parse(rejected), None, "{rejected:?}");
            assert!(
                def.validate_and_canonicalize(rejected).is_err(),
                "{rejected:?}"
            );
        }

        // SettingKey::RgbBlc keeps its exact Contract 1 bool domain untouched.
        let legacy = SettingKey::RgbBlc.def();
        assert_eq!(legacy.value_kind, SettingValueKind::Bool);
        assert_eq!(legacy.default_value, Some("1"));
        assert_eq!(legacy.validate_and_canonicalize("off").as_deref(), Ok("0"));
        assert_eq!(legacy.validate_and_canonicalize("1").as_deref(), Ok("1"));
    }

    #[test]
    fn rgb_blc_policy_precedence_matrix_and_unreadable_fallback() {
        use std::os::unix::ffi::OsStringExt as _;

        let _g = testenv::lock();
        let dir = temp_config_dir("blc-policy-precedence");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // 5. Compiled default when absent and no profile override -> Auto.
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(effective_rgb_blc_policy(None), RgbBlcPolicy::Auto);

        // 4. Profile override wins over compiled default when user did not configure.
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Zero
        );
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Boost)),
            RgbBlcPolicy::Boost
        );

        // 3. Explicit valid settings.conf beats profile_override (including explicit "auto").
        std::fs::write(dir.join("settings.conf"), "rgb_blc_policy=auto\n").unwrap();
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Auto
        );

        std::fs::write(dir.join("settings.conf"), "rgb_blc_policy=zero\n").unwrap();
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Zero);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Boost)),
            RgbBlcPolicy::Zero
        );

        // Invalid settings.conf value falls back to profile_override (else Auto) and marks Invalid in snapshot.
        std::fs::write(dir.join("settings.conf"), "rgb_blc_policy=off\n").unwrap();
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Zero
        );
        assert_eq!(effective_rgb_blc_policy(None), RgbBlcPolicy::Auto);
        let invalid_snap = SettingsSnapshot::observe();
        let invalid_obs = invalid_snap.get(SettingKey::RgbBlcPolicy).unwrap();
        assert_eq!(invalid_obs.source, SettingSource::Invalid);
        assert!(invalid_obs.file_invalid);
        assert!(!invalid_obs.fail_closed);
        assert_eq!(invalid_obs.effective_value.as_deref(), Some("auto"));

        // 2. Explicit IRLUME_RGB_BLC_POLICY overrides settings.conf and profile_override.
        std::fs::write(dir.join("settings.conf"), "rgb_blc_policy=boost\n").unwrap();
        std::env::set_var("IRLUME_RGB_BLC_POLICY", "zero");
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Zero);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Keep)),
            RgbBlcPolicy::Zero
        );

        // Invalid or non-UTF-8 IRLUME_RGB_BLC_POLICY falls back safely to Auto (does not fall through).
        std::env::set_var("IRLUME_RGB_BLC_POLICY", "off");
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Auto
        );
        std::env::set_var("IRLUME_RGB_BLC_POLICY", OsString::from_vec(vec![0xff]));
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Auto
        );

        // 1. Hard kill switch (`rgb_blc=0` via env or file) forces Keep over everything.
        std::env::set_var("IRLUME_RGB_BLC_POLICY", "zero");
        std::env::set_var("IRLUME_RGB_BLC", "0");
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Zero);
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Boost)),
            RgbBlcPolicy::Keep
        );

        std::env::remove_var("IRLUME_RGB_BLC");
        std::fs::write(
            dir.join("settings.conf"),
            "rgb_blc=0\nrgb_blc_policy=zero\n",
        )
        .unwrap();
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Boost)),
            RgbBlcPolicy::Keep
        );

        // Snapshot wire serialization preserves both rgb_blc (bool) and rgb_blc_policy (enum).
        let snap = SettingsSnapshot::observe();
        let blc_obs = snap.get(SettingKey::RgbBlc).unwrap();
        assert_eq!(blc_obs.value_kind, SettingValueKindWire::Bool);
        assert_eq!(blc_obs.effective_value.as_deref(), Some("0"));
        let pol_obs = snap.get(SettingKey::RgbBlcPolicy).unwrap();
        assert_eq!(pol_obs.value_kind, SettingValueKindWire::Enum);
        assert_eq!(pol_obs.source, SettingSource::EnvOverride);
        assert_eq!(
            pol_obs.active_env_var.as_deref(),
            Some("IRLUME_RGB_BLC_POLICY")
        );
        assert_eq!(pol_obs.effective_value.as_deref(), Some("zero"));
        assert_eq!(pol_obs.file_value.as_deref(), Some("zero"));
        assert_eq!(pol_obs.default_value.as_deref(), Some("auto"));
        assert!(!pol_obs.fail_closed);
        let roundtrip: SettingsSnapshot =
            serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
        assert_eq!(roundtrip, snap);

        // Unreadable settings.conf (directory in its place) under testenv::lock().
        std::env::remove_var("IRLUME_RGB_BLC_POLICY");
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert_eq!(rgb_blc_policy(), RgbBlcPolicy::Auto);
        assert_eq!(effective_rgb_blc_policy(None), RgbBlcPolicy::Auto);
        assert_eq!(
            effective_rgb_blc_policy_with_source(None),
            (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
        );
        assert_eq!(
            effective_rgb_blc_policy(Some(RgbBlcPolicy::Zero)),
            RgbBlcPolicy::Zero
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Zero)),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::CameraProfile)
        );
        let unread = SettingsSnapshot::observe();
        let unread_pol = unread.get(SettingKey::RgbBlcPolicy).unwrap();
        assert_eq!(unread_pol.source, SettingSource::Unreadable);
        assert_eq!(unread_pol.effective_value, None);
        assert!(!unread_pol.fail_closed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_rgb_blc_policy_resolves_single_snapshot_and_env_precedence() {
        use std::ffi::OsStr;

        // Single readable snapshot carrying both rgb_blc=0 and rgb_blc_policy=zero:
        // kill switch wins unless IRLUME_RGB_BLC=1 overrides rgb_blc in env.
        let both_disabled = FileSnapshot::Readable("rgb_blc=0\nrgb_blc_policy=zero\n".to_owned());
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &both_disabled,
                Some(RgbBlcPolicy::Boost)
            ),
            (
                RgbBlcPolicy::Keep,
                RgbBlcPolicySource::KillSwitchSettingsConf
            )
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                Some(OsStr::new("1")),
                None,
                None,
                &both_disabled,
                Some(RgbBlcPolicy::Boost)
            ),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::PolicySettingsConf)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                Some(OsStr::new("1")),
                Some(OsStr::new("boost")),
                None,
                &both_disabled,
                Some(RgbBlcPolicy::Zero)
            ),
            (RgbBlcPolicy::Boost, RgbBlcPolicySource::PolicyEnv)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                Some(OsStr::new("0")),
                Some(OsStr::new("zero")),
                None,
                &FileSnapshot::Readable("rgb_blc=1\nrgb_blc_policy=boost\n".to_owned()),
                Some(RgbBlcPolicy::Boost)
            ),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::KillSwitchEnv)
        );

        // Invalid settings.conf rgb_blc_policy falls through to profile_override / Auto.
        let invalid_policy = FileSnapshot::Readable("rgb_blc=1\nrgb_blc_policy=off\n".to_owned());
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &invalid_policy,
                Some(RgbBlcPolicy::Zero)
            ),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::CameraProfile)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &invalid_policy,
                None
            ),
            (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
        );

        // Tier-4 profile_rgb_blc=ignore in the same snapshot suppresses profile override
        // unless IRLUME_PROFILE_RGB_BLC=auto overrides it in env.
        let profile_ignored = FileSnapshot::Readable("profile_rgb_blc=ignore\n".to_owned());
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &profile_ignored,
                Some(RgbBlcPolicy::Zero)
            ),
            (
                RgbBlcPolicy::Auto,
                RgbBlcPolicySource::ProfileSuppressedSettingsConf
            )
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                Some(OsStr::new("auto")),
                &profile_ignored,
                Some(RgbBlcPolicy::Zero)
            ),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::CameraProfile)
        );

        // Unreadable file falls back safely to profile_override / Auto (and respects env overrides).
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &FileSnapshot::Unreadable,
                Some(RgbBlcPolicy::Zero)
            ),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::CameraProfile)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                None,
                None,
                &FileSnapshot::Unreadable,
                None
            ),
            (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                None,
                Some(OsStr::new("zero")),
                None,
                &FileSnapshot::Unreadable,
                None
            ),
            (RgbBlcPolicy::Zero, RgbBlcPolicySource::PolicyEnv)
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source_from_parts(
                Some(OsStr::new("0")),
                Some(OsStr::new("zero")),
                None,
                &FileSnapshot::Unreadable,
                None
            ),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::KillSwitchEnv)
        );
    }

    #[test]
    fn profile_rgb_blc_validation_precedence_and_unreadable_fallback() {
        use std::os::unix::ffi::OsStringExt as _;

        let _g = testenv::lock();
        let dir = temp_config_dir("profile-rgb-blc");
        let _env = SettingsEnvGuard::clear_all(&dir);

        let def = SettingKey::ProfileRgbBlc.def();
        assert_eq!(def.name, "profile_rgb_blc");
        assert_eq!(def.env_var, Some("IRLUME_PROFILE_RGB_BLC"));
        assert_eq!(def.section(), SettingSection::Camera);
        assert_eq!(def.category, SettingCategory::CameraRgb);
        assert_eq!(def.value_kind.wire_kind(), SettingValueKindWire::Enum);
        assert_eq!(def.default_value, Some("auto"));
        assert_eq!(def.apply_mode, SettingApplyMode::Live);
        assert_eq!(def.safety, SettingSafety::Standard);
        assert!(!def.requires_confirmation_for_set("ignore"));
        assert!(!def.requires_confirmation_for_reset());

        for (raw, expected) in [
            ("auto", "auto"),
            (" AUTO ", "auto"),
            ("1", "auto"),
            ("ignore", "ignore"),
            (" IGNORE ", "ignore"),
            ("0", "ignore"),
        ] {
            assert_eq!(
                def.validate_and_canonicalize(raw).as_deref(),
                Ok(expected),
                "{raw:?}"
            );
        }
        for rejected in ["", "off", "on", "true", "false", "keep", "zero", "2"] {
            assert!(
                def.validate_and_canonicalize(rejected).is_err(),
                "{rejected:?}"
            );
        }

        // Default when absent -> Auto (enabled).
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        assert!(profile_rgb_blc_enabled());

        // settings.conf profile_rgb_blc=ignore disables; invalid falls back to Auto with Invalid source.
        std::fs::write(dir.join("settings.conf"), "profile_rgb_blc=ignore\n").unwrap();
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Ignore);
        assert!(!profile_rgb_blc_enabled());
        let file_snap = SettingsSnapshot::observe();
        let file_obs = file_snap.get(SettingKey::ProfileRgbBlc).unwrap();
        assert_eq!(file_obs.source, SettingSource::File);
        assert_eq!(file_obs.effective_value.as_deref(), Some("ignore"));
        assert_eq!(file_obs.file_value.as_deref(), Some("ignore"));
        assert!(!file_obs.fail_closed);

        std::fs::write(dir.join("settings.conf"), "profile_rgb_blc=bogus\n").unwrap();
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        assert!(profile_rgb_blc_enabled());
        let invalid_snap = SettingsSnapshot::observe();
        let invalid_obs = invalid_snap.get(SettingKey::ProfileRgbBlc).unwrap();
        assert_eq!(invalid_obs.source, SettingSource::Invalid);
        assert!(invalid_obs.file_invalid);
        assert!(!invalid_obs.fail_closed);
        assert_eq!(invalid_obs.effective_value.as_deref(), Some("auto"));

        // Env precedence: IRLUME_PROFILE_RGB_BLC=0 / ignore disables; auto / 1 / false / non-UTF-8 enable.
        std::fs::write(dir.join("settings.conf"), "profile_rgb_blc=auto\n").unwrap();
        for disable_val in ["0", " 0 ", "ignore", "IGNORE", " Ignore "] {
            std::env::set_var("IRLUME_PROFILE_RGB_BLC", disable_val);
            assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Ignore, "{disable_val:?}");
            assert!(!profile_rgb_blc_enabled(), "{disable_val:?}");
            let snap = SettingsSnapshot::observe();
            let obs = snap.get(SettingKey::ProfileRgbBlc).unwrap();
            assert_eq!(obs.source, SettingSource::EnvOverride);
            assert_eq!(
                obs.active_env_var.as_deref(),
                Some("IRLUME_PROFILE_RGB_BLC")
            );
            assert_eq!(obs.effective_value.as_deref(), Some("ignore"));
            assert!(!obs.fail_closed);
        }

        std::fs::write(dir.join("settings.conf"), "profile_rgb_blc=ignore\n").unwrap();
        for enable_val in ["auto", "1", "false", ""] {
            std::env::set_var("IRLUME_PROFILE_RGB_BLC", enable_val);
            assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto, "{enable_val:?}");
            assert!(profile_rgb_blc_enabled(), "{enable_val:?}");
        }
        std::env::set_var("IRLUME_PROFILE_RGB_BLC", OsString::from_vec(vec![0xff]));
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        assert!(profile_rgb_blc_enabled());

        // Unreadable settings.conf (directory in its place) under testenv::lock().
        std::env::remove_var("IRLUME_PROFILE_RGB_BLC");
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert_eq!(profile_rgb_blc(), ProfileRgbBlc::Auto);
        assert!(profile_rgb_blc_enabled());
        let unread = SettingsSnapshot::observe();
        let unread_obs = unread.get(SettingKey::ProfileRgbBlc).unwrap();
        assert_eq!(unread_obs.source, SettingSource::Unreadable);
        assert_eq!(unread_obs.effective_value, None);
        assert!(!unread_obs.fail_closed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_rgb_blc_policy_single_snapshot_five_tier_provenance_and_suppression() {
        let _g = testenv::lock();
        let dir = temp_config_dir("blc-single-snapshot-provenance");
        let _env = SettingsEnvGuard::clear_all(&dir);

        // Tier 5: compiled default when no profile and no config.
        assert_eq!(
            effective_rgb_blc_policy_with_source(None),
            (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
        );
        assert_eq!(
            RgbBlcPolicySource::CompiledDefault.profile_suppression_label(),
            None
        );
        assert_eq!(
            RgbBlcPolicySource::CompiledDefault.keep_reason_label(),
            "policy=keep"
        );

        // Tier 4 active: cameras.d v3 profile applies with CameraProfile provenance.
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Keep)),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::CameraProfile)
        );
        assert_eq!(
            RgbBlcPolicySource::CameraProfile.keep_reason_label(),
            "cameras.d profile preferred_rgb_blc=keep"
        );
        assert_eq!(
            RgbBlcPolicySource::CameraProfile.profile_suppression_label(),
            None
        );

        // Tier 4 suppressed by settings.conf profile_rgb_blc=ignore (only when profile is Some).
        std::fs::write(dir.join("settings.conf"), "profile_rgb_blc=ignore\n").unwrap();
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Zero)),
            (
                RgbBlcPolicy::Auto,
                RgbBlcPolicySource::ProfileSuppressedSettingsConf
            )
        );
        assert_eq!(
            RgbBlcPolicySource::ProfileSuppressedSettingsConf.profile_suppression_label(),
            Some("settings.conf profile_rgb_blc=ignore")
        );
        assert_eq!(
            effective_rgb_blc_policy_with_source(None),
            (RgbBlcPolicy::Auto, RgbBlcPolicySource::CompiledDefault)
        );

        // Tier 4 suppressed by IRLUME_PROFILE_RGB_BLC=0 vs =ignore preserves exact token label.
        std::env::set_var("IRLUME_PROFILE_RGB_BLC", "0");
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Boost)),
            (
                RgbBlcPolicy::Auto,
                RgbBlcPolicySource::ProfileSuppressedEnvZero
            )
        );
        assert_eq!(
            RgbBlcPolicySource::ProfileSuppressedEnvZero.profile_suppression_label(),
            Some("IRLUME_PROFILE_RGB_BLC=0")
        );
        std::env::set_var("IRLUME_PROFILE_RGB_BLC", "IGNORE");
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Boost)),
            (
                RgbBlcPolicy::Auto,
                RgbBlcPolicySource::ProfileSuppressedEnvIgnore
            )
        );
        assert_eq!(
            RgbBlcPolicySource::ProfileSuppressedEnvIgnore.profile_suppression_label(),
            Some("IRLUME_PROFILE_RGB_BLC=ignore")
        );

        // Tier 3 (settings.conf rgb_blc_policy) wins BEFORE Tier 4 -> never reports Tier-4 suppression.
        std::fs::write(
            dir.join("settings.conf"),
            "rgb_blc_policy=keep\nprofile_rgb_blc=ignore\n",
        )
        .unwrap();
        let (pol, src) = effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Zero));
        assert_eq!(
            (pol, src),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::PolicySettingsConf)
        );
        assert_eq!(src.profile_suppression_label(), None);
        assert_eq!(src.keep_reason_label(), "settings.conf rgb_blc_policy=keep");

        // Tier 2 (IRLUME_RGB_BLC_POLICY) wins BEFORE Tier 4 -> never reports Tier-4 suppression.
        std::env::set_var("IRLUME_RGB_BLC_POLICY", "keep");
        let (pol, src) = effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Zero));
        assert_eq!(
            (pol, src),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::PolicyEnv)
        );
        assert_eq!(src.profile_suppression_label(), None);
        assert_eq!(src.keep_reason_label(), "IRLUME_RGB_BLC_POLICY=keep");

        // Tier 1 (settings.conf rgb_blc=0) wins over env policy and Tier 4.
        std::fs::write(
            dir.join("settings.conf"),
            "rgb_blc=0\nrgb_blc_policy=zero\nprofile_rgb_blc=ignore\n",
        )
        .unwrap();
        let (pol, src) = effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Boost));
        assert_eq!(
            (pol, src),
            (
                RgbBlcPolicy::Keep,
                RgbBlcPolicySource::KillSwitchSettingsConf
            )
        );
        assert_eq!(src.profile_suppression_label(), None);
        assert_eq!(src.keep_reason_label(), "settings.conf rgb_blc=0");

        // Tier 1 env override (IRLUME_RGB_BLC=1) re-enables past settings.conf rgb_blc=0;
        // IRLUME_RGB_BLC=0 beats everything with KillSwitchEnv provenance.
        std::env::set_var("IRLUME_RGB_BLC", "1");
        assert_eq!(
            effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Boost)),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::PolicyEnv)
        );
        std::env::set_var("IRLUME_RGB_BLC", "0");
        let (pol, src) = effective_rgb_blc_policy_with_source(Some(RgbBlcPolicy::Boost));
        assert_eq!(
            (pol, src),
            (RgbBlcPolicy::Keep, RgbBlcPolicySource::KillSwitchEnv)
        );
        assert_eq!(src.profile_suppression_label(), None);
        assert_eq!(src.keep_reason_label(), "IRLUME_RGB_BLC=0");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

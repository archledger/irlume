// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Camera Controls (`SC_CAMERA_CONTROLS`), upgraded Settings (`SC_SETTINGS`)
//! registry rows, Inspector + on-demand V4L2 snapshot, `Ctrl+K` Command
//! Palette, and right-click Context Menu.

#![forbid(unsafe_code)]

use crate::tui::*;
use irlume_common::client::SettingsOrigin;
use irlume_common::settings::{
    SettingApplyMode, SettingDef, SettingKey, SettingObservation, SettingSafety, SettingSection,
    SettingSource, SettingValueKind, SettingsFileState, ALL_SETTINGS, DEFAULT_LOGIN_GRACE_MS,
    DEFAULT_PRIVILEGED_GRACE_MS,
};

/// Grace-window presets offered as clickable segments on `grace_ms`.
/// Empty canonical string represents resetting to built-in per-service default.
const GRACE_SEGMENTS: [(&str, &str); 5] = [
    ("Def", ""),
    ("10s", "10000"),
    ("15s", "15000"),
    ("20s", "20000"),
    ("30s", "30000"),
];

const RGB_BLC_POLICY_SEGMENTS: [(&str, &str); 4] = [
    ("Auto", "auto"),
    ("Boost", "boost"),
    ("Keep", "keep"),
    ("Zero", "zero"),
];

const PROFILE_RGB_SEGMENTS: [(&str, &str); 2] = [("Auto", "auto"), ("Ignore", "ignore")];

const PARALLEL_START_SEGMENTS: [(&str, &str); 3] = [
    ("Auto", "auto"),
    ("RGB-first", "sequential"),
    ("Parallel", "parallel"),
];

const FACE_SENSOR_SEGMENTS: [(&str, &str); 2] =
    [("Dual", "dual"), ("IR-only", "ir-only-experimental")];

const CONTEXT_MENU_LABELS: [&str; 3] = [
    "Toggle / Cycle value",
    "Reset key to default",
    "Copy CLI command",
];

pub(in crate::tui) type ClickLine = (Line<'static>, Vec<(u16, u16, Click)>);

/// Stable row identity on Preferences (`SC_SETTINGS`) and Camera Controls
/// (`SC_CAMERA_CONTROLS`), preserved across filter edits and sub-tab switches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) enum SettingRowId {
    Key(SettingKey),
    Extra(String),
}

struct SettingRowDraw {
    rect: Rect,
    key: SettingKey,
    row_idx: usize,
    is_selected: bool,
    is_hovered: bool,
    show_desc: bool,
}

pub(in crate::tui) fn setting_label(key: SettingKey) -> &'static str {
    match key {
        SettingKey::RgbBlc => "RGB Backlight Compensation",
        SettingKey::RgbBlcPolicy => "RGB Backlight Policy",
        SettingKey::RgbFixedFramerate => "RGB Fixed Framerate",
        SettingKey::RgbAutoExposure => "RGB Auto Exposure",
        SettingKey::RgbAntiflicker => "RGB Anti-Flicker",
        SettingKey::RgbAutoFocus => "RGB Auto Focus",
        SettingKey::RgbZoomReset => "RGB Zoom Reset",
        SettingKey::ProfileRgbFormat => "RGB Format Profiling",
        SettingKey::ProfileRgbBlc => "RGB BLC Profiling",
        SettingKey::IrFaceRoi => "IR Face ROI Exposure",
        SettingKey::IrFaceRoiProactive => "IR Proactive Round-1 ROI",
        SettingKey::IrZoomReset => "IR Zoom Reset",
        SettingKey::IrAmbientSubtract => "IR Ambient Subtraction",
        SettingKey::ForbidExternalCameras => "Forbid External Cameras",
        SettingKey::IgnoreLidState => "Ignore Laptop Lid State",
        SettingKey::ParallelStreamStart => "Parallel Stream Start",
        SettingKey::FaceSensorPolicy => "Face Sensor Policy",
        SettingKey::PrivilegedFaceConsent => "Require Confirmation",
        SettingKey::EnforceBiopolicy => "Enforce Biopolicy",
        SettingKey::PrivilegedGroupedPadEvidence => "Grouped PAD Evidence",
        SettingKey::AllowExternalSplitCameras => "Allow External Split Cameras",
        SettingKey::GraceMs => "Auth Grace Window",
        SettingKey::ModelCache => "Prepacked ONNX Model Cache",
    }
}

pub(in crate::tui) fn setting_short_desc(key: SettingKey) -> &'static str {
    match key {
        SettingKey::RgbBlc => {
            "Master kill switch for V4L2 backlight compensation (OFF forces keep)"
        }
        SettingKey::RgbBlcPolicy => {
            "BLC policy when rgb_blc=1: auto (def=0 only), boost, keep, or zero"
        }
        SettingKey::RgbFixedFramerate => "Disable dynamic framerate drops that dim RGB exposure",
        SettingKey::RgbAutoExposure => "Allow automatic exposure adaptation during RGB capture",
        SettingKey::RgbAntiflicker => "Apply power-line anti-flicker tuning on indoor lighting",
        SettingKey::RgbAutoFocus => "Keep continuous autofocus enabled during face capture",
        SettingKey::RgbZoomReset => "Reset RGB digital zoom to 1x before capturing frames",
        SettingKey::ProfileRgbFormat => "Pick fastest decodable RGB format or ignore saved profile",
        SettingKey::ProfileRgbBlc => "Honor or ignore shipped schema-v3 camera RGB BLC profiles",
        SettingKey::IrFaceRoi => "Meter IR exposure around the detected face region",
        SettingKey::IrFaceRoiProactive => {
            "Send fire-and-forget Round-1 IR Face-AE ROI on clean detections"
        }
        SettingKey::IrZoomReset => "Reset IR digital zoom to 1x before capturing frames",
        SettingKey::IrAmbientSubtract => {
            "Subtract ambient IR frame (experimental; re-enroll after change)"
        }
        SettingKey::ForbidExternalCameras => {
            "Block removable USB cameras from authenticating (hardening)"
        }
        SettingKey::IgnoreLidState => "Allow built-in camera when ACPI lid reports closed",
        SettingKey::ParallelStreamStart => {
            "Stream startup order: Auto, RGB-first safe, or Parallel"
        }
        SettingKey::FaceSensorPolicy => "Dual RGB+IR (default) or experimental IR-only login",
        SettingKey::PrivilegedFaceConsent => {
            "Require 'yes' confirmation at sudo/polkit prompts (OFF = hands-free)"
        }
        SettingKey::EnforceBiopolicy => {
            "Enforce full service-class auth policy (keyring release, lock-screen, elevation)"
        }
        SettingKey::PrivilegedGroupedPadEvidence => {
            "Permit grouped PAD evidence on eligible sequential/concurrent privileged prompts"
        }
        SettingKey::AllowExternalSplitCameras => {
            "Permit split camera pairs on devices not reported as fixed"
        }
        SettingKey::GraceMs => "Override per-service auth timeout (default 15s login / 10s sudo)",
        SettingKey::ModelCache => "Cache prepacked ONNX models on disk (requires daemon restart)",
    }
}

pub(in crate::tui) fn setting_safety_note(key: SettingKey) -> &'static str {
    match key {
        SettingKey::RgbBlc => {
            "When ON (default), follows rgb_blc_policy (auto boosts def=0 up to min(2, maximum), leaves def>=1 untouched) and restores on close. When OFF, kill switch forcing keep (untouched). Takes effect live."
        }
        SettingKey::RgbBlcPolicy => {
            "V4L2 BLC (rgb_blc=1): auto boosts def=0 (keeps def>=1); boost forces min(2, max); keep skips BLC ioctls; zero writes 0 (min=0) with best-effort RAII restore. Permanent zero needs two-sided PAD verification (genuine + print/screen attacks); rgb_blc=0 forces keep. Live."
        }
        SettingKey::ProfileRgbBlc => {
            "Auto (default) honors cameras.d v3 preferred_rgb_blc when rgb_blc=1 and rgb_blc_policy is unset. Ignore (or IRLUME_PROFILE_RGB_BLC=0/ignore) skips shipped BLC profiles and uses compiled auto. Takes effect live."
        }
        SettingKey::IrFaceRoiProactive => {
            "Issues a fire-and-forget Round-1 IR Face-AE ROI write on clean detections to prevent Round-2 AE overshoot while preserving Vote 1 with zero settle drain. Also disabled when ir_face_roi=0. Takes effect live."
        }
        SettingKey::IrAmbientSubtract => {
            "Experimental: changes IR frames seen by the matcher; re-enroll your face profile after toggling."
        }
        SettingKey::ForbidExternalCameras => {
            "Security hardening: when ON, removable USB cameras cannot authenticate."
        }
        SettingKey::IgnoreLidState => {
            "Escape hatch for faulty ACPI lid switches. Takes effect live on checks while keeping the persistent PrepareForSleep D-Bus monitor active."
        }
        SettingKey::FaceSensorPolicy => {
            "Experimental IR-only skips RGB liveness checks and is not qualified. While Dual is selected, check prerequisites manually (IR pair, enrollment, calibrated IR ratio) before opting in; `irlume auth sensor preflight` validates IR-only once selected (exits non-zero under Dual). Enabled policy does not guarantee readiness or a successful login."
        }
        SettingKey::PrivilegedFaceConsent => {
            "Machine-wide for sudo/polkit: both pam_irlume and irlumed evaluate this policy and must agree. ON requires typing 'yes' before one face attempt; OFF enables hands-free prompts. An environment override (IRLUME_PRIVILEGED_FACE_CONSENT) locks the saved setting."
        }
        SettingKey::EnforceBiopolicy => {
            "Opt-in service-class gate: restricts keyring release to Login/Elevation while lock screens stay verify-only. When OFF, separate RGB-only login and polkit service limits still apply; password always remains available. An environment override (IRLUME_ENFORCE_BIOPOLICY) locks the saved setting."
        }
        SettingKey::PrivilegedGroupedPadEvidence => {
            "When ON (default), privileged prompts permit grouped PAD evidence collection on eligible sequential or concurrent capture routes within the privileged grace window."
        }
        SettingKey::AllowExternalSplitCameras => {
            "Permits split camera pairs not reported as fixed; forbid_external_cameras=1 still blocks external cameras."
        }
        SettingKey::ModelCache => {
            "Applies only to the Hybrid/ONNX Runtime backend. Requires restarting irlumed after changing."
        }
        SettingKey::GraceMs => {
            "Range 0..=60000 ms. Unset uses per-service defaults (15000 ms login/lock, 10000 ms sudo/polkit)."
        }
        _ => "Takes effect live on the next camera open or authentication attempt; no daemon restart needed.",
    }
}

pub(in crate::tui) fn setting_segments(
    key: SettingKey,
) -> Option<&'static [(&'static str, &'static str)]> {
    match key {
        SettingKey::RgbBlcPolicy => Some(&RGB_BLC_POLICY_SEGMENTS),
        SettingKey::ProfileRgbFormat | SettingKey::ProfileRgbBlc => Some(&PROFILE_RGB_SEGMENTS),
        SettingKey::ParallelStreamStart => Some(&PARALLEL_START_SEGMENTS),
        SettingKey::FaceSensorPolicy => Some(&FACE_SENSOR_SEGMENTS),
        SettingKey::GraceMs => Some(&GRACE_SEGMENTS),
        _ => None,
    }
}

pub(in crate::tui) fn setting_needs_tui_confirmation(
    def: &SettingDef,
    canonical_val: &str,
) -> bool {
    def.requires_confirmation_for_set(canonical_val)
        || def.safety == SettingSafety::Experimental
        || def.safety == SettingSafety::SecurityHardening
        || def.safety == SettingSafety::SecurityImpact
}

pub(in crate::tui) fn source_badge_parts(source: SettingSource) -> (&'static str, Color, bool) {
    let theme = th();
    match source {
        SettingSource::Default => ("default", theme.muted, false),
        SettingSource::File => ("◆ saved", theme.accent, false),
        SettingSource::EnvOverride => ("▲ env override", theme.warn, true),
        SettingSource::Invalid => ("▲ invalid", theme.err, true),
        SettingSource::Unreadable => ("▲ unreadable", theme.err, true),
        SettingSource::Unknown => ("◐ unknown", theme.warn, false),
    }
}

pub(in crate::tui) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

impl App {
    /// Dynamic list of `SettingSection::Camera` keys matching the active sub-tab
    /// and any inline `/` / `Ctrl+F` filter query.
    pub(in crate::tui) fn camera_control_keys(&self) -> Vec<SettingKey> {
        let filter = (self.screen == SC_CAMERA_CONTROLS)
            .then(|| self.active_filter_query())
            .flatten();
        ALL_SETTINGS
            .iter()
            .filter(|def| {
                def.section() == SettingSection::Camera
                    && self.cam_ctrl_tab.matches(def.category)
                    && filter.is_none_or(|q| {
                        Self::filter_matches(
                            q,
                            &format!(
                                "{} {} {}",
                                setting_label(def.key),
                                def.key.as_str(),
                                setting_short_desc(def.key)
                            ),
                        )
                    })
            })
            .map(|def| def.key)
            .collect()
    }

    /// Forward-compatible camera settings reported by a newer daemon that are
    /// not yet compiled into `ALL_SETTINGS` (rendered read-only on `All`).
    pub(in crate::tui) fn extra_camera_observations(&self) -> Vec<&SettingObservation> {
        let Some(snapshot) = self.settings_snapshot.as_ref() else {
            return Vec::new();
        };
        let filter = (self.screen == SC_CAMERA_CONTROLS)
            .then(|| self.active_filter_query())
            .flatten();
        snapshot
            .settings
            .iter()
            .filter(|obs| {
                obs.section == SettingSection::Camera
                    && obs.setting_key().is_none()
                    && (self.cam_ctrl_tab == CameraControlsTab::All
                        || self.cam_ctrl_tab.matches(obs.category))
                    && filter.is_none_or(|q| Self::filter_matches(q, &obs.key))
            })
            .collect()
    }

    /// Total selectable rows on `SC_CAMERA_CONTROLS` (compiled registry keys
    /// plus forward-compatible unknown camera keys reported by a newer daemon).
    pub(in crate::tui) fn camera_controls_row_count(&self) -> usize {
        self.camera_control_keys().len() + self.extra_camera_observations().len()
    }

    /// Clamp a list selection index identically for rendering and keyboard/mouse
    /// actions (`sel.min(total_rows - 1)`), so when trailing extra daemon rows
    /// disappear, selection lands on the last remaining row rather than jumping
    /// to row 0.
    fn clamped_setting_selection(sel: usize, keys_len: usize, extras_len: usize) -> usize {
        let total = keys_len + extras_len;
        if total == 0 {
            0
        } else {
            sel.min(total.saturating_sub(1))
        }
    }

    /// Currently selected forward-compatible camera observation (read-only) on
    /// `SC_CAMERA_CONTROLS`, if selection rests past the compiled registry keys.
    pub(in crate::tui) fn selected_extra_camera_observation(&self) -> Option<&SettingObservation> {
        if self.screen != SC_CAMERA_CONTROLS {
            return None;
        }
        let keys_len = self.camera_control_keys().len();
        let extras = self.extra_camera_observations();
        let idx = Self::clamped_setting_selection(self.cam_ctrl_sel, keys_len, extras.len());
        (idx >= keys_len)
            .then(|| extras.get(idx - keys_len).copied())
            .flatten()
    }

    /// Dynamic list of `SettingSection::Settings` keys matching the active sub-tab
    /// and any inline `/` / `Ctrl+F` filter query.
    pub(in crate::tui) fn settings_section_keys(&self) -> Vec<SettingKey> {
        let filter = (self.screen == SC_SETTINGS)
            .then(|| self.active_filter_query())
            .flatten();
        ALL_SETTINGS
            .iter()
            .filter(|def| {
                def.section() == SettingSection::Settings
                    && self.settings_tab.matches(def.category)
                    && filter.is_none_or(|q| {
                        Self::filter_matches(
                            q,
                            &format!(
                                "{} {} {}",
                                setting_label(def.key),
                                def.key.as_str(),
                                setting_short_desc(def.key)
                            ),
                        )
                    })
            })
            .map(|def| def.key)
            .collect()
    }

    /// Forward-compatible `SettingSection::Settings` entries reported by a newer
    /// daemon that are not yet compiled into `ALL_SETTINGS` (rendered read-only).
    pub(in crate::tui) fn extra_settings_observations(&self) -> Vec<&SettingObservation> {
        let Some(snapshot) = self.settings_snapshot.as_ref() else {
            return Vec::new();
        };
        let filter = (self.screen == SC_SETTINGS)
            .then(|| self.active_filter_query())
            .flatten();
        snapshot
            .settings
            .iter()
            .filter(|obs| {
                obs.section == SettingSection::Settings
                    && obs.setting_key().is_none()
                    && (self.settings_tab == SettingsControlsTab::All
                        || self.settings_tab.matches(obs.category))
                    && filter.is_none_or(|q| Self::filter_matches(q, &obs.key))
            })
            .collect()
    }

    /// Total selectable rows on `SC_SETTINGS` (compiled registry keys plus
    /// forward-compatible unknown settings reported by a newer daemon).
    pub(in crate::tui) fn settings_section_row_count(&self) -> usize {
        self.settings_section_keys().len() + self.extra_settings_observations().len()
    }

    /// Currently selected forward-compatible settings observation (read-only) on
    /// `SC_SETTINGS`, if selection rests past the compiled registry keys.
    pub(in crate::tui) fn selected_extra_settings_observation(
        &self,
    ) -> Option<&SettingObservation> {
        if self.screen != SC_SETTINGS {
            return None;
        }
        let keys_len = self.settings_section_keys().len();
        let extras = self.extra_settings_observations();
        let idx = Self::clamped_setting_selection(self.settings_sel, keys_len, extras.len());
        (idx >= keys_len)
            .then(|| extras.get(idx - keys_len).copied())
            .flatten()
    }

    /// Action key table for Camera Controls (`SC_CAMERA_CONTROLS`), omitting
    /// row-bound `space`/`enter` when filtering leaves zero matching rows.
    pub(in crate::tui) fn camera_controls_screen_actions(
        &self,
    ) -> &'static [(&'static str, &'static str)] {
        match (self.camera_controls_row_count() > 0, self.restart_needed) {
            (true, true) => &[
                ("space", "Toggle Setting…"),
                ("f", "Filter Category"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("r", "Refresh"),
                ("enter", "Toggle Details"),
            ],
            (true, false) => &[
                ("space", "Toggle Setting…"),
                ("f", "Filter Category"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
                ("r", "Refresh"),
                ("enter", "Toggle Details"),
            ],
            (false, true) => &[
                ("f", "Filter Category"),
                ("r", "Refresh"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
            ],
            (false, false) => &[
                ("f", "Filter Category"),
                ("r", "Refresh"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
            ],
        }
    }

    /// True when the currently highlighted Preferences row is `SettingKey::GraceMs`.
    pub(in crate::tui) fn settings_grace_ms_selected(&self) -> bool {
        let keys = self.settings_section_keys();
        let idx = Self::clamped_setting_selection(
            self.settings_sel,
            keys.len(),
            self.extra_settings_observations().len(),
        );
        keys.get(idx).copied() == Some(SettingKey::GraceMs)
    }

    /// Action key table for Preferences (`SC_SETTINGS`), unifying `[o]` as
    /// `Sensor Policy…` and `[c]` as `Readiness…` across buttons, F6, footer,
    /// and Help, conditionally advertising `[e]` `Custom Grace…` when
    /// `SettingKey::GraceMs` is selected, and omitting row-bound `space`/`enter`
    /// when zero rows match.
    pub(in crate::tui) fn settings_screen_actions(
        &self,
    ) -> &'static [(&'static str, &'static str)] {
        let row_mode: u8 = if self.settings_section_row_count() == 0 {
            0
        } else if self.settings_grace_ms_selected() {
            2
        } else {
            1
        };
        match (
            self.consent_override_active(),
            self.biopolicy_override_active(),
            self.restart_needed,
            row_mode,
        ) {
            (true, true, true, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, true, true, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, true, true, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
            ],
            (true, true, false, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, true, false, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, true, false, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
            ],
            (true, false, true, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, false, true, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, false, true, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
            ],
            (true, false, false, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, false, false, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (true, false, false, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
            ],
            (false, true, true, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, true, true, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, true, true, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
            ],
            (false, true, false, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, true, false, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, true, false, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
            ],
            (false, false, true, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, false, true, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, false, true, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
            ],
            (false, false, false, 2) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("e", "Custom Grace…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, false, false, 1) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            (false, false, false, _) => &[
                ("o", "Sensor Policy…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
            ],
        }
    }

    /// Currently selected `SettingKey` on `SC_CAMERA_CONTROLS` or `SC_SETTINGS`.
    /// Uses the same clamped index as rendering so when trailing extra daemon
    /// rows disappear, selection lands on the last remaining key rather than
    /// disagreeing with the highlighted row.
    pub(in crate::tui) fn selected_setting_key(&self) -> Option<SettingKey> {
        match self.screen {
            SC_CAMERA_CONTROLS => {
                let keys = self.camera_control_keys();
                let idx = Self::clamped_setting_selection(
                    self.cam_ctrl_sel,
                    keys.len(),
                    self.extra_camera_observations().len(),
                );
                keys.get(idx).copied()
            }
            SC_SETTINGS => {
                let keys = self.settings_section_keys();
                let idx = Self::clamped_setting_selection(
                    self.settings_sel,
                    keys.len(),
                    self.extra_settings_observations().len(),
                );
                keys.get(idx).copied()
            }
            _ => None,
        }
    }

    /// Stable row identity for the currently selected Preferences or Camera
    /// Controls row (`None` when the current filtered list is empty).
    pub(in crate::tui) fn selected_setting_row_id(&self) -> Option<SettingRowId> {
        match self.screen {
            SC_CAMERA_CONTROLS => {
                let keys = self.camera_control_keys();
                let extras = self.extra_camera_observations();
                if keys.is_empty() && extras.is_empty() {
                    return None;
                }
                let idx =
                    Self::clamped_setting_selection(self.cam_ctrl_sel, keys.len(), extras.len());
                if let Some(&key) = keys.get(idx) {
                    Some(SettingRowId::Key(key))
                } else {
                    extras
                        .get(idx.saturating_sub(keys.len()))
                        .map(|obs| SettingRowId::Extra(obs.key.clone()))
                }
            }
            SC_SETTINGS => {
                let keys = self.settings_section_keys();
                let extras = self.extra_settings_observations();
                if keys.is_empty() && extras.is_empty() {
                    return None;
                }
                let idx =
                    Self::clamped_setting_selection(self.settings_sel, keys.len(), extras.len());
                if let Some(&key) = keys.get(idx) {
                    Some(SettingRowId::Key(key))
                } else {
                    extras
                        .get(idx.saturating_sub(keys.len()))
                        .map(|obs| SettingRowId::Extra(obs.key.clone()))
                }
            }
            _ => None,
        }
    }

    /// Find the index of `target` in the current filtered list on
    /// `SC_CAMERA_CONTROLS` or `SC_SETTINGS`.
    fn find_setting_row_index(&self, target: &SettingRowId) -> Option<usize> {
        match self.screen {
            SC_CAMERA_CONTROLS => {
                let keys = self.camera_control_keys();
                match target {
                    SettingRowId::Key(k) => keys.iter().position(|other| other == k),
                    SettingRowId::Extra(name) => self
                        .extra_camera_observations()
                        .iter()
                        .position(|obs| obs.key == *name)
                        .map(|pos| keys.len() + pos),
                }
            }
            SC_SETTINGS => {
                let keys = self.settings_section_keys();
                match target {
                    SettingRowId::Key(k) => keys.iter().position(|other| other == k),
                    SettingRowId::Extra(name) => self
                        .extra_settings_observations()
                        .iter()
                        .position(|obs| obs.key == *name)
                        .map(|pos| keys.len() + pos),
                }
            }
            _ => None,
        }
    }

    /// Restore `prev` (or a remembered anchor from before a zero-match filter)
    /// when it survives a filter or sub-tab change, falling back to row 0 only
    /// when the previously selected setting is no longer in the result set.
    pub(in crate::tui) fn restore_setting_selection(
        &mut self,
        prev: Option<SettingRowId>,
        clear_anchor_if_restored: bool,
    ) {
        let prev_idx = prev.as_ref().and_then(|id| self.find_setting_row_index(id));
        let (restored, next_anchor) = if let Some(idx) = prev_idx {
            let anchor = if clear_anchor_if_restored { None } else { prev };
            (Some(idx), anchor)
        } else if let Some(idx) = self
            .settings_filter_anchor
            .as_ref()
            .and_then(|id| self.find_setting_row_index(id))
        {
            let anchor = if clear_anchor_if_restored {
                None
            } else {
                self.settings_filter_anchor.clone()
            };
            (Some(idx), anchor)
        } else {
            let anchor = self.settings_filter_anchor.clone().or(prev);
            (None, anchor)
        };
        match self.screen {
            SC_CAMERA_CONTROLS => {
                let new_sel = restored.unwrap_or(0);
                self.cam_ctrl_sel = new_sel;
                self.inspector_scroll = 0;
                if new_sel == 0 {
                    self.cam_ctrl_scroll.set(0);
                }
                self.settings_filter_anchor = next_anchor;
            }
            SC_SETTINGS => {
                let new_sel = restored.unwrap_or(0);
                self.settings_sel = new_sel;
                self.inspector_scroll = 0;
                if new_sel == 0 {
                    let (sc, bounds, _, max) = self.page_view.get();
                    if sc == SC_SETTINGS {
                        self.page_view.set((sc, bounds, 0, max));
                    }
                }
                self.settings_reveal.set(true);
                self.settings_filter_anchor = next_anchor;
            }
            _ => {}
        }
    }

    /// True when the Inference backend section on `SC_SETTINGS` is shown for
    /// the current sub-tab and active filter query.
    pub(in crate::tui) fn settings_backend_matches_filter(&self) -> bool {
        let show_perf = matches!(
            self.settings_tab,
            SettingsControlsTab::All | SettingsControlsTab::PerformanceCache
        );
        show_perf
            && self
                .active_filter_query()
                .is_none_or(|q| Self::filter_matches(q, "inference backend onnx litert hybrid"))
    }

    /// Formatted match count badge for the inline `/` / `Ctrl+F` filter bar.
    /// On Preferences, counts a visible Inference backend match alongside
    /// setting rows so searching `litert` reports `Backend + 0/7 settings`
    /// instead of a misleading `0/7`.
    pub(in crate::tui) fn filter_bar_badge(&self) -> String {
        let (shown, total) = self.filter_match_counts();
        if self.screen == SC_SETTINGS
            && self.active_filter_query().is_some()
            && self.settings_backend_matches_filter()
        {
            format!(" Backend + {shown}/{total} settings ")
        } else {
            format!(" {shown}/{total} ")
        }
    }

    /// Handle `Space` on `SC_SETTINGS`. When Preferences has already been drawn
    /// and the selected row is scrolled offscreen (with no pending reveal), the
    /// first `Space` brings that row into view instead of proposing a change
    /// for an unseen setting.
    pub(in crate::tui) fn handle_settings_space(&mut self) {
        if let Some(key) = self.selected_setting_key() {
            let rendered_settings = self.page_view.get().0 == SC_SETTINGS;
            let row_visible = self.settings_selected_primary_visible.get();
            if rendered_settings && !self.settings_reveal.get() && !row_visible {
                self.settings_reveal.set(true);
                self.log(
                    '·',
                    format!(
                        "scrolled {} into view; press Space again to change",
                        setting_label(key)
                    ),
                );
                return;
            }
            self.request_setting_toggle(key);
        } else if let Some(extra) = self.selected_extra_settings_observation() {
            let msg = format!(
                "Read-only setting ({}): reported by a newer daemon; edit via CLI",
                extra.key
            );
            self.log('·', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
        } else {
            self.log(
                '·',
                "No matching setting selected (press Esc to clear filter or f to change category)",
            );
            self.show_toast("No matching setting selected", false);
        }
    }

    /// Shared focus transition when opening a settings row context menu from
    /// either the keyboard (`Shift+F10` / `Alt+Enter`) or a right-click.
    /// Ends inline filter editing while retaining any non-empty filter query,
    /// clears `F6` action focus and reveal, selects `idx` when provided, and
    /// resets inspector scroll when selection identity changes.
    pub(in crate::tui) fn prepare_settings_row_context_menu(
        &mut self,
        key: SettingKey,
        row_idx: Option<usize>,
        anchor_x: u16,
        anchor_y: u16,
    ) {
        self.action_focus = None;
        self.action_reveal.set(false);
        if let Some(fb) = self.filter_bar.as_mut() {
            if fb.input.is_empty() {
                self.filter_bar = None;
            } else {
                fb.editing = false;
            }
        }
        self.page_context_menu = None;
        if let Some(idx) = row_idx {
            self.settings_filter_anchor = None;
            match self.screen {
                SC_CAMERA_CONTROLS if self.cam_ctrl_sel != idx => {
                    self.cam_ctrl_sel = idx;
                    self.inspector_scroll = 0;
                }
                SC_SETTINGS if self.settings_sel != idx => {
                    self.settings_sel = idx;
                    self.inspector_scroll = 0;
                }
                _ => {}
            }
        }
        self.context_menu = Some(ContextMenuState {
            key,
            anchor_x,
            anchor_y,
            selected: 0,
        });
    }

    /// True when an observation has no known effective value due to missing,
    /// unreadable, or invalid state (never true for `GraceMs` built-in default,
    /// where `effective_value` is `None` with `SettingSource::Default`).
    pub(in crate::tui) fn setting_observation_unknown(obs: &SettingObservation) -> bool {
        obs.effective_value.is_none()
            && matches!(
                obs.source,
                SettingSource::Unknown | SettingSource::Unreadable | SettingSource::Invalid
            )
    }

    /// True when a live camera is observed on this host (distinct from whether
    /// the saved Camera Controls screen itself is open offline).
    pub(in crate::tui) fn live_camera_observed(&self) -> bool {
        self.caps.rgb
            || self.reported_caps.rgb
            || self
                .current_inventory()
                .is_some_and(|inv| !inv.candidates.is_empty())
            || !self.pairs.is_empty()
    }

    /// True when `SC_CAMERA_CONTROLS` is available on this host (either already
    /// visible or backed by detected/reported camera hardware).
    #[cfg(test)]
    pub(in crate::tui) fn camera_controls_available(&self) -> bool {
        self.visible.contains(&SC_CAMERA_CONTROLS)
            || self.caps.rgb
            || self.reported_caps.rgb
            || self.current_inventory().is_some()
    }

    /// Short human-facing banner/toast text for a read-only `settings.conf` symlink.
    fn readonly_notice(reason: &str) -> &'static str {
        if reason.contains("NixOS") {
            "Read-only settings.conf (NixOS): update environment.etc.\"irlume/settings.conf\" and rebuild"
        } else {
            "Read-only settings.conf: update the declarative source instead"
        }
    }

    /// Shared guard blocking mutations when `/etc/irlume/settings.conf` is a
    /// declarative read-only symlink (e.g. NixOS). Emits log + warning toast.
    pub(in crate::tui) fn guard_settings_writable(&mut self, action_label: &str) -> bool {
        let Some(reason) = self.settings_read_only.clone() else {
            return true;
        };
        let short = Self::readonly_notice(&reason);
        self.log('!', format!("blocked {action_label}: {reason}"));
        self.show_toast_kind(short, ToastKind::Warn);
        false
    }

    fn usable_preferences_covers_key(
        pref_usable: Option<irlume_common::PreferencesState>,
        key: SettingKey,
    ) -> bool {
        pref_usable.is_some_and(|pref| {
            matches!(
                key,
                SettingKey::FaceSensorPolicy
                    | SettingKey::PrivilegedFaceConsent
                    | SettingKey::EnforceBiopolicy
            ) || (key == SettingKey::ForbidExternalCameras
                && pref.forbid_external_cameras.is_some())
        })
    }

    /// Resolve one key's current observation from `settings_snapshot`,
    /// preferring strictly newer daemon `PreferencesState` from `light_load`
    /// when present, and preserving honest `SettingSource::Unknown` (`◐`) until
    /// an observation arrives rather than fabricating built-in defaults.
    pub(in crate::tui) fn setting_observation(&self, key: SettingKey) -> SettingObservation {
        let pref_usable = self
            .preferences
            .filter(|_| self.source_usable(Source::Preferences));
        let pref_covers_key = Self::usable_preferences_covers_key(pref_usable, key);
        let prefer_fresher_light_pref =
            pref_covers_key && self.preferences_strictly_newer_than_settings();

        if !prefer_fresher_light_pref {
            if let Some(obs) = self
                .settings_snapshot
                .as_ref()
                .and_then(|snap| snap.get(key))
            {
                // When talking to an older daemon (pre-SettingsStatus) or a local
                // fallback snapshot, local file reads cannot see daemon systemd
                // drop-ins and may reflect the unprivileged TUI client's own env
                // vars. Prefer usable daemon `PreferencesState` for daemon-gated
                // security preferences and any locally unreadable/overridden keys.
                let prefer_legacy_over_local = self.settings_origin != Some(SettingsOrigin::Daemon)
                    && pref_covers_key
                    && (matches!(
                        key,
                        SettingKey::PrivilegedFaceConsent | SettingKey::EnforceBiopolicy
                    ) || Self::setting_observation_unknown(obs)
                        || pref_usable.is_some_and(|pref| {
                            (key == SettingKey::PrivilegedFaceConsent && pref.consent_overridden)
                                || (key == SettingKey::EnforceBiopolicy
                                    && pref.biopolicy_overridden)
                        }));
                if !prefer_legacy_over_local {
                    return obs.clone();
                }
            }
        }
        let def = key.def();
        let mut obs = SettingObservation {
            key: def.key.as_str().to_owned(),
            section: def.section(),
            category: def.category,
            value_kind: def.value_kind.wire_kind(),
            apply_mode: def.apply_mode,
            safety: def.safety,
            env_var: def.env_var.map(str::to_owned),
            source: SettingSource::Unknown,
            effective_value: None,
            default_value: def.default_value.map(str::to_owned),
            file_value: None,
            file_invalid: false,
            active_env_var: None,
            env_overridden: false,
            fail_closed: false,
        };
        // Overlay local process env var only when usable daemon
        // `PreferencesState` does not already provide an authoritative value
        // for this key (a local unprivileged env override is surfaced
        // separately via `local_env_override` / `[env locked]` so the switch
        // never contradicts the daemon's enforced state).
        if !pref_covers_key {
            if let Some(env_name) = irlume_common::settings::active_env_var(key) {
                obs.source = SettingSource::EnvOverride;
                obs.env_overridden = true;
                obs.active_env_var = Some(env_name.to_owned());
                if let Ok(raw) = std::env::var(env_name) {
                    if let Ok(canonical) = def.validate_and_canonicalize(&raw) {
                        obs.effective_value = Some(canonical);
                    }
                }
                return obs;
            }
        }
        // Overlay usable daemon `PreferencesState` for the legacy preference keys
        // when `settings_snapshot` is absent, older, or locally unreadable.
        if let Some(pref) = pref_usable {
            match key {
                SettingKey::FaceSensorPolicy => match pref.face_sensor_policy.resolve() {
                    Ok(irlume_common::config::FaceSensorPolicy::IrOnlyExperimental) => {
                        obs.effective_value = Some("ir-only-experimental".into());
                        obs.file_value = Some("ir-only-experimental".into());
                        obs.source = SettingSource::File;
                    }
                    Ok(irlume_common::config::FaceSensorPolicy::Dual) => {
                        obs.effective_value = Some("dual".into());
                        obs.source = if matches!(
                            pref.face_sensor_policy,
                            irlume_common::config::FaceSensorPolicyObservation::Explicit(_)
                        ) {
                            obs.file_value = Some("dual".into());
                            SettingSource::File
                        } else {
                            SettingSource::Default
                        };
                    }
                    Err(_) => {
                        obs.effective_value = None;
                        obs.source = if matches!(
                            pref.face_sensor_policy,
                            irlume_common::config::FaceSensorPolicyObservation::Invalid
                        ) {
                            SettingSource::Invalid
                        } else {
                            SettingSource::Unreadable
                        };
                    }
                },
                SettingKey::PrivilegedFaceConsent => {
                    if pref.consent_overridden {
                        obs.source = SettingSource::EnvOverride;
                        obs.env_overridden = true;
                        obs.active_env_var = Some("IRLUME_PRIVILEGED_FACE_CONSENT".into());
                    }
                    match pref.privileged_face_consent {
                        Some(true) => {
                            obs.effective_value = Some("1".into());
                            if !pref.consent_overridden {
                                obs.source = SettingSource::Default;
                            }
                        }
                        Some(false) => {
                            obs.effective_value = Some("0".into());
                            if !pref.consent_overridden {
                                obs.file_value = Some("0".into());
                                obs.source = SettingSource::File;
                            }
                        }
                        None => {
                            obs.effective_value = None;
                            if !pref.consent_overridden {
                                obs.source = SettingSource::Unreadable;
                            }
                        }
                    }
                }
                SettingKey::EnforceBiopolicy => {
                    if pref.biopolicy_overridden {
                        obs.source = SettingSource::EnvOverride;
                        obs.env_overridden = true;
                        obs.active_env_var = Some("IRLUME_ENFORCE_BIOPOLICY".into());
                    }
                    match pref.enforce_biopolicy {
                        Some(true) => {
                            obs.effective_value = Some("1".into());
                            if !pref.biopolicy_overridden {
                                obs.file_value = Some("1".into());
                                obs.source = SettingSource::File;
                            }
                        }
                        Some(false) => {
                            obs.effective_value = Some("0".into());
                            if !pref.biopolicy_overridden {
                                obs.source = SettingSource::Default;
                            }
                        }
                        None => {
                            obs.effective_value = None;
                            if !pref.biopolicy_overridden {
                                obs.source = SettingSource::Unreadable;
                            }
                        }
                    }
                }
                SettingKey::ForbidExternalCameras => {
                    if let Some(forbid) = pref.forbid_external_cameras {
                        obs.effective_value = Some(if forbid { "1" } else { "0" }.into());
                        if forbid {
                            obs.file_value = Some("1".into());
                            obs.source = SettingSource::File;
                        } else {
                            obs.source = SettingSource::Default;
                        }
                    }
                }
                _ => {}
            }
            // `PreferencesState` cannot distinguish:
            // 1. An explicit default-valued entry saved in `settings.conf`
            //    (e.g. `privileged_face_consent=1` or `forbid_external_cameras=0`)
            //    from an unset built-in default;
            // 2. A daemon `EnvOverride` on `ForbidExternalCameras` (since
            //    `PreferencesState` carries no override flag or `active_env_var`
            //    for `IRLUME_CAMERA_REQUIRE_FIXED` / `IRLUME_FORBID_EXTERNAL_CAMERAS`); or
            // 3. The underlying shadowed `settings.conf` value (`file_value`,
            //    `file_invalid`, `fail_closed`) when `PrivilegedFaceConsent` or
            //    `EnforceBiopolicy` is overridden by a daemon env var.
            // When the fresh effective value still matches `settings_snapshot`,
            // preserve the snapshot's richer provenance instead of clobbering it.
            if let Some(snap_obs) = self
                .settings_snapshot
                .as_ref()
                .and_then(|snap| snap.get(key))
            {
                if key == SettingKey::ForbidExternalCameras
                    && self.settings_origin == Some(SettingsOrigin::Daemon)
                    && snap_obs.source == SettingSource::EnvOverride
                    && snap_obs.effective_value == obs.effective_value
                {
                    obs.source = SettingSource::EnvOverride;
                    obs.env_overridden = snap_obs.env_overridden;
                    obs.active_env_var = snap_obs.active_env_var.clone();
                    obs.file_value = snap_obs.file_value.clone();
                    obs.file_invalid = snap_obs.file_invalid;
                    obs.fail_closed = snap_obs.fail_closed;
                } else if obs.env_overridden
                    && matches!(
                        key,
                        SettingKey::PrivilegedFaceConsent | SettingKey::EnforceBiopolicy
                    )
                    && self.settings_origin == Some(SettingsOrigin::Daemon)
                    && snap_obs.source == SettingSource::EnvOverride
                    && snap_obs.effective_value == obs.effective_value
                {
                    obs.file_value = snap_obs.file_value.clone();
                    obs.file_invalid = snap_obs.file_invalid;
                    obs.fail_closed = snap_obs.fail_closed;
                } else if !obs.env_overridden
                    && obs.source == SettingSource::Default
                    && snap_obs.source == SettingSource::File
                    && snap_obs.effective_value == obs.effective_value
                    && snap_obs.file_value.is_some()
                {
                    obs.source = SettingSource::File;
                    obs.file_value = snap_obs.file_value.clone();
                }
            }
        }
        obs
    }

    /// Local process `IRLUME_*` environment override for `key`, if any.
    pub(in crate::tui) fn local_env_override(key: SettingKey) -> Option<&'static str> {
        irlume_common::settings::active_env_var(key)
    }

    /// Daemon-side `IRLUME_*` override (e.g. systemd drop-in) when observed from
    /// `irlumed`, distinct from a local process override. Independently honors
    /// usable `self.preferences` override flags even when `settings_snapshot`
    /// fell back to a local observation (`LocalOlderDaemon` / unavailable).
    pub(in crate::tui) fn daemon_env_override(
        &self,
        key: SettingKey,
        obs: &SettingObservation,
    ) -> Option<String> {
        if Self::local_env_override(key).is_some() {
            return None;
        }
        let pref_usable = self
            .preferences
            .filter(|_| self.source_usable(Source::Preferences));
        let pref_authoritative = self.settings_origin != Some(SettingsOrigin::Daemon)
            || self.preferences_strictly_newer_than_settings()
            || self.settings_snapshot.is_none();
        if pref_authoritative {
            if let Some(pref) = pref_usable {
                if key == SettingKey::PrivilegedFaceConsent && pref.consent_overridden {
                    return Some("IRLUME_PRIVILEGED_FACE_CONSENT".to_owned());
                }
                if key == SettingKey::EnforceBiopolicy && pref.biopolicy_overridden {
                    return Some("IRLUME_ENFORCE_BIOPOLICY".to_owned());
                }
            }
        }
        // Only `PrivilegedFaceConsent` and `EnforceBiopolicy` carry explicit
        // override booleans in `PreferencesState`; `ForbidExternalCameras`
        // preserves its daemon `EnvOverride` provenance from `settings_snapshot`.
        let pref_covers_override_flag = matches!(
            key,
            SettingKey::PrivilegedFaceConsent | SettingKey::EnforceBiopolicy
        ) && pref_usable.is_some();
        let from_daemon = self.settings_origin == Some(SettingsOrigin::Daemon)
            && !(pref_covers_override_flag && self.preferences_strictly_newer_than_settings());
        if from_daemon && obs.env_overridden {
            Some(
                obs.active_env_var
                    .clone()
                    .or_else(|| key.def().env_var.map(str::to_owned))
                    .unwrap_or_else(|| "IRLUME_*".to_owned()),
            )
        } else {
            None
        }
    }

    /// Next canonical value when toggling/cycling `key`. Returns `None` when
    /// cycling `grace_ms` back to built-in default (which maps to `config reset`).
    pub(in crate::tui) fn setting_next_value(&self, key: SettingKey) -> Option<String> {
        let obs = self.setting_observation(key);
        let current = obs.effective_value.as_deref();
        match key.def().value_kind {
            SettingValueKind::Bool => {
                let is_on = current == Some("1");
                Some(if is_on { "0" } else { "1" }.to_owned())
            }
            SettingValueKind::Enum(_) => {
                if let Some(segments) = setting_segments(key) {
                    let idx = current
                        .and_then(|cur| segments.iter().position(|(_, val)| *val == cur))
                        .unwrap_or(0);
                    let next = segments[(idx + 1) % segments.len()].1;
                    Some(next.to_owned())
                } else {
                    key.def().default_value.map(str::to_owned)
                }
            }
            SettingValueKind::BoundedU64 { .. } => {
                // Cycle Def ("") -> 10000 -> 15000 -> 20000 -> 30000 -> Def ("")
                let cur = current.unwrap_or("");
                let idx = GRACE_SEGMENTS
                    .iter()
                    .position(|(_, val)| *val == cur)
                    .unwrap_or(0);
                let next = GRACE_SEGMENTS[(idx + 1) % GRACE_SEGMENTS.len()].1;
                if next.is_empty() {
                    None
                } else {
                    Some(next.to_owned())
                }
            }
        }
    }

    /// Exact copyable CLI command for changing `key` to `next_value` (or resetting
    /// when `next_value` is `None`).
    pub(in crate::tui) fn setting_cli_command(key: SettingKey, next_value: Option<&str>) -> String {
        let def = key.def();
        match next_value {
            Some(val) => {
                if def.requires_confirmation_for_set(val) {
                    format!("sudo irlume config set {} {} --yes", key.as_str(), val)
                } else {
                    format!("sudo irlume config set {} {}", key.as_str(), val)
                }
            }
            None => {
                if def.requires_confirmation_for_reset() {
                    format!("sudo irlume config reset {} --yes", key.as_str())
                } else {
                    format!("sudo irlume config reset {}", key.as_str())
                }
            }
        }
    }

    /// Exact copyable CLI command for inspecting or changing `key`, never
    /// guessing a mutation when the current observation is unknown/unreadable.
    pub(in crate::tui) fn setting_cli_command_for_obs(
        key: SettingKey,
        obs: &SettingObservation,
        next_value: Option<&str>,
    ) -> String {
        if Self::setting_observation_unknown(obs) {
            format!("sudo irlume config get {}", key.as_str())
        } else {
            Self::setting_cli_command(key, next_value)
        }
    }

    /// True when live daemon observation is available for daemon-gated security
    /// preferences (`PrivilegedFaceConsent`, `EnforceBiopolicy`), via either
    /// daemon `SettingsStatus` or usable daemon `PreferencesState`.
    fn daemon_security_preferences_observed(&self) -> bool {
        self.daemon_up
            && (self.settings_origin == Some(SettingsOrigin::Daemon)
                || (self.source_usable(Source::Preferences) && self.preferences.is_some()))
    }

    /// Block `PrivilegedFaceConsent` and `EnforceBiopolicy` mutations when
    /// daemon observation is unavailable (matching legacy `[p]`/`[b]`, since
    /// local reads cannot see daemon systemd drop-in overrides).
    fn guard_daemon_security_available(&mut self, key: SettingKey) -> bool {
        if matches!(
            key,
            SettingKey::PrivilegedFaceConsent | SettingKey::EnforceBiopolicy
        ) && !self.daemon_security_preferences_observed()
        {
            let screen = self.screen_title(SC_REPAIR);
            let msg = format!(
                "Cannot change {}: daemon observation unavailable; open {screen} to check irlumed, then press r to refresh",
                key.as_str()
            );
            self.log('!', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return false;
        }
        true
    }

    /// Block `PrivilegedFaceConsent` and `EnforceBiopolicy` mutations when an
    /// active daemon environment override (systemd drop-in) controls them,
    /// matching `[p]` / `[b]` and `docs/reference/TUI.md`.
    fn guard_daemon_security_env_override(
        &mut self,
        key: SettingKey,
        obs: &SettingObservation,
    ) -> bool {
        if matches!(
            key,
            SettingKey::PrivilegedFaceConsent | SettingKey::EnforceBiopolicy
        ) {
            if let Some(env_var) = self.daemon_env_override(key, obs) {
                let msg = format!(
                    "Daemon environment override {env_var} controls {}; remove it before changing the saved setting",
                    key.as_str()
                );
                self.log('!', msg.clone());
                self.show_toast_kind(msg, ToastKind::Warn);
                return false;
            }
        }
        true
    }

    /// Request toggling or cycling `key`, refusing to guess a toggle direction
    /// on unknown/unreadable/invalid observations, enforcing NixOS read-only
    /// and env-override locks, and opening an elevated confirmation modal.
    pub(in crate::tui) fn request_setting_toggle(&mut self, key: SettingKey) {
        if !self.guard_settings_writable(key.as_str()) {
            return;
        }
        let obs = self.setting_observation(key);
        if Self::setting_observation_unknown(&obs) {
            let state_word = match obs.source {
                SettingSource::Invalid => "invalid",
                SettingSource::Unreadable => "unreadable",
                _ => "unavailable",
            };
            let msg = format!(
                "Cannot toggle {}: state is {state_word}; inspect with `sudo irlume config get {}` or press r to refresh",
                key.as_str(),
                key.as_str()
            );
            self.log('!', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        match self.setting_next_value(key) {
            Some(val) => self.request_setting_set(key, &val),
            None => self.request_setting_reset(ConfigResetTarget::Key(key)),
        }
    }

    /// Request setting `key` to canonical `value` through `sudo irlume config set`.
    pub(in crate::tui) fn request_setting_set(&mut self, key: SettingKey, value: &str) {
        if !self.guard_settings_writable(key.as_str()) {
            return;
        }
        if value.is_empty() && key == SettingKey::GraceMs {
            let obs = self.setting_observation(key);
            if obs.source == SettingSource::Default
                && obs.effective_value.is_none()
                && obs.file_value.is_none()
            {
                let msg = "grace_ms is already using per-service defaults";
                self.log('·', msg);
                self.show_toast(msg, false);
                return;
            }
            self.request_setting_reset(ConfigResetTarget::Key(key));
            return;
        }
        if let Some(env_var) = Self::local_env_override(key) {
            let msg = format!(
                "Locked by local env {env_var}; unset it before saving {}",
                key.as_str()
            );
            self.log('!', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        if !self.guard_daemon_security_available(key) {
            return;
        }
        let obs = self.setting_observation(key);
        if !self.guard_daemon_security_env_override(key, &obs) {
            return;
        }
        if (Self::setting_observation_unknown(&obs)
            || matches!(
                obs.source,
                SettingSource::Unreadable | SettingSource::Invalid
            ))
            && matches!(
                key,
                SettingKey::FaceSensorPolicy | SettingKey::AllowExternalSplitCameras
            )
        {
            let state_word = match obs.source {
                SettingSource::Invalid => "invalid",
                SettingSource::Unreadable => "unreadable",
                _ => "unavailable",
            };
            let msg = format!(
                "Cannot change {}: settings.conf is {state_word} (inspect with sudo irlume config get {})",
                key.as_str(),
                key.as_str()
            );
            self.log('!', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        let def = key.def();
        let canonical = match def.validate_and_canonicalize(value) {
            Ok(v) => v,
            Err(err) => {
                self.show_toast_kind(format!("Invalid value: {err}"), ToastKind::Error);
                return;
            }
        };
        // Avoid opening a redundant no-op confirmation when clicking an already
        // active segmented option matching the current effective & saved state.
        // Exception: saving `rgb_blc_policy=auto` explicitly to `settings.conf`
        // overrides any matched `cameras.d` schema-v3 `preferred_rgb_blc`
        // (whereas an absent/default setting does not), so allow saving `auto`
        // whenever `file_value` is still absent.
        let default_matches_explicit_save = obs.file_value.is_none()
            && obs.source == SettingSource::Default
            && key != SettingKey::RgbBlcPolicy;
        let already_active = !matches!(
            obs.source,
            SettingSource::Invalid | SettingSource::Unreadable | SettingSource::Unknown
        ) && obs.effective_value.as_deref() == Some(canonical.as_str())
            && (obs.file_value.as_deref() == Some(canonical.as_str())
                || default_matches_explicit_save);
        if already_active {
            let msg = format!("{} is already set to {canonical}", key.as_str());
            self.log('·', msg.clone());
            self.show_toast(msg, false);
            return;
        }
        let needs_yes = def.requires_confirmation_for_set(&canonical);
        let body = self.build_setting_confirm_body(key, &canonical, &obs, needs_yes);
        let verb = if setting_needs_tui_confirmation(def, &canonical) {
            "Confirm Change"
        } else {
            "Save Setting"
        };
        self.confirm = Some((
            body,
            verb,
            ConfirmAct::Sus(Suspend::ConfigSet {
                key,
                value: canonical,
                needs_yes,
            }),
        ));
    }

    /// Request resetting one setting key or an entire section to built-in defaults.
    pub(in crate::tui) fn request_setting_reset(&mut self, target: ConfigResetTarget) {
        if !self.guard_settings_writable("reset") {
            return;
        }
        let affected_keys: Vec<SettingKey> = match target {
            ConfigResetTarget::Key(key) => vec![key],
            ConfigResetTarget::Section(section) => ALL_SETTINGS
                .iter()
                .filter(|d| d.section() == section)
                .map(|d| d.key)
                .collect(),
            ConfigResetTarget::All => ALL_SETTINGS.iter().map(|d| d.key).collect(),
        };
        if let Some((key, env_var)) = affected_keys
            .iter()
            .find_map(|&k| Self::local_env_override(k).map(|v| (k, v)))
        {
            let msg = format!(
                "Locked by local env {env_var} ({}); unset it before resetting",
                key.as_str()
            );
            self.log('!', msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        for &key in &affected_keys {
            if !self.guard_daemon_security_available(key) {
                return;
            }
            let obs = self.setting_observation(key);
            if !self.guard_daemon_security_env_override(key, &obs) {
                return;
            }
        }
        let needs_yes = match target {
            ConfigResetTarget::Key(key) => key.def().requires_confirmation_for_reset(),
            ConfigResetTarget::Section(_) | ConfigResetTarget::All => true,
        };
        let body = self.build_reset_confirm_body(target, needs_yes);
        let verb = match target {
            ConfigResetTarget::Key(_) => "Reset Key",
            ConfigResetTarget::Section(_) => "Reset Defaults",
            ConfigResetTarget::All => "Reset All",
        };
        self.confirm = Some((
            body,
            verb,
            ConfirmAct::Sus(Suspend::ConfigReset { target, needs_yes }),
        ));
    }

    fn build_setting_confirm_body(
        &self,
        key: SettingKey,
        canonical: &str,
        obs: &SettingObservation,
        needs_yes: bool,
    ) -> String {
        let def = key.def();
        let current = crate::config_cmd::format_effective_value(obs);
        let cmd = Self::setting_cli_command(key, Some(canonical));
        let mut lines = Vec::new();
        if needs_yes || def.safety == SettingSafety::Experimental {
            lines.push(format!(
                "Security / Safety Confirmation: {}",
                setting_label(key)
            ));
            lines.push(String::new());
            if needs_yes {
                lines.push(crate::config_cmd::set_confirmation_warning(key, canonical));
            } else {
                lines.push(setting_safety_note(key).to_owned());
            }
            lines.push(String::new());
        } else {
            lines.push(format!(
                "Update {} in /etc/irlume/settings.conf?",
                setting_label(key)
            ));
            lines.push(String::new());
        }
        lines.push(format!(
            "Key:     {} ({current} -> {canonical})",
            key.as_str()
        ));
        lines.push(format!(
            "Apply:   {}",
            crate::config_cmd::apply_mode_detail(def.apply_mode)
        ));
        lines.push(format!("Command: {cmd}"));
        if let Some(daemon_var) = self.daemon_env_override(key, obs) {
            lines.push(String::new());
            lines.push(format!(
                "Note: running irlumed overrides this key via systemd drop-in {daemon_var}. Run `sudo systemctl edit irlumed` and `sudo systemctl restart irlumed` for settings.conf to take effect."
            ));
        }
        if key == SettingKey::PrivilegedFaceConsent {
            lines.push(String::new());
            lines.push(
                "Note: both pam_irlume and irlumed enforce this policy and must agree.".to_owned(),
            );
        }
        lines.join("\n")
    }

    fn build_reset_confirm_body(&self, target: ConfigResetTarget, needs_yes: bool) -> String {
        let mut lines = Vec::new();
        match target {
            ConfigResetTarget::Key(key) => {
                let def = key.def();
                let default_str = crate::config_cmd::format_default_value(def);
                let cmd = Self::setting_cli_command(key, None);
                lines.push(format!("Reset {} to built-in default?", setting_label(key)));
                lines.push(String::new());
                lines.push(format!(
                    "Removes '{}' from /etc/irlume/settings.conf and restores default ({default_str}).",
                    key.as_str()
                ));
                if needs_yes {
                    lines.push(
                        "Warning: resetting this key disables an explicit security hardening gate."
                            .to_owned(),
                    );
                }
                lines.push(String::new());
                lines.push(format!("Command: {cmd}"));
            }
            ConfigResetTarget::Section(section) => {
                let title = if section == SettingSection::Camera {
                    "Camera Controls"
                } else {
                    "Settings"
                };
                let flag = if needs_yes { " --yes" } else { "" };
                let cmd = format!(
                    "sudo irlume config reset --section {}{flag}",
                    section.as_str()
                );
                lines.push(format!("Reset all {title} to built-in defaults?"));
                lines.push(String::new());
                lines.push(format!(
                    "Removes all saved '{}' keys from /etc/irlume/settings.conf (including any security hardening overrides in this section). Comments and unrelated keys stay intact.",
                    section.as_str()
                ));
                lines.push(String::new());
                lines.push(format!("Command: {cmd}"));
            }
            ConfigResetTarget::All => {
                let flag = if needs_yes { " --yes" } else { "" };
                let cmd = format!("sudo irlume config reset --all{flag}");
                lines.push(
                    "Reset ALL Camera Controls and Settings to built-in defaults?".to_owned(),
                );
                lines.push(String::new());
                lines.push(
                    "Removes all saved registered keys across both sections in /etc/irlume/settings.conf in one atomic operation (including any security hardening overrides). Comments and unrelated keys stay intact."
                        .to_owned(),
                );
                lines.push(String::new());
                lines.push(format!("Command: {cmd}"));
            }
        }
        lines.join("\n")
    }

    /// Copy the exact `sudo irlume config ...` CLI command for `key` to the
    /// clipboard via OSC 52 when supported (skipped on `dumb`, `linux`, `vt*`,
    /// `TMUX`/`STY`, or non-TTY), returning whether OSC 52 was written and
    /// surfacing an accurate toast either way.
    pub(in crate::tui) fn copy_setting_cli_command(&mut self, key: SettingKey) -> bool {
        let obs = self.setting_observation(key);
        let next = self.setting_next_value(key);
        let cmd = Self::setting_cli_command_for_obs(key, &obs, next.as_deref());
        let emitted = widgets::context_menu::copy_via_osc52(&cmd);
        #[cfg(test)]
        if let Some(ref seq) = emitted {
            self.clipboard_output.extend_from_slice(seq.as_bytes());
        }
        let copied = emitted.is_some();
        if copied {
            self.log('·', format!("clipboard request sent (CLI command): {cmd}"));
            self.show_toast(format!("Clipboard request sent: {cmd}"), false);
        } else {
            let msg = format!("CLI command (clipboard unavailable): {cmd}");
            self.log('·', msg.clone());
            self.show_toast(msg, false);
        }
        copied
    }

    /// Open or toggle the `Ctrl+K` Command Palette shadow modal when idle.
    pub(in crate::tui) fn toggle_command_palette(&mut self) {
        if self.palette.is_some() {
            self.palette = None;
            return;
        }
        if self.dialog_open()
            || self.more_actions.is_some()
            || self.sections.is_some()
            || self.activity_history_open
            || self.active_sheet_open()
            || self.enroll.is_some()
            || self.daemon_task_running()
        {
            return;
        }
        self.context_menu = None;
        self.action_focus = None;
        self.palette_scroll.set(0);
        let first_action = self.palette_matches("").0.first().map(|m| m.item.action);
        self.palette = Some(CommandPaletteState {
            query: String::new(),
            selected: 0,
            selected_action: first_action,
            vanished_notice: None,
        });
    }

    /// Build live filtered Command Palette entries for `query` using the Wave 3
    /// fuzzy categorized matcher.
    pub(in crate::tui) fn palette_entries(
        &self,
        query: &str,
    ) -> Vec<(String, String, PaletteAction)> {
        let (matches, _) = self.palette_matches(query);
        matches
            .into_iter()
            .map(|m| (m.item.title, m.item.preview, m.item.action))
            .collect()
    }

    /// Execute a Command Palette action. Closes any active sheet first so two
    /// sheets can never stack, and records the action in MRU `Recent` only
    /// after availability/guard checks pass.
    pub(in crate::tui) fn execute_palette_action(&mut self, action: PaletteAction) {
        self.palette = None;
        self.close_active_sheets();
        match action {
            PaletteAction::GotoScreen(screen) => {
                if !self.visible.contains(&screen)
                    && Self::is_advanced_only_screen(screen)
                    && !self.advanced
                {
                    self.enable_session_advanced();
                }
                if !self.visible.contains(&screen) {
                    let msg = format!(
                        "{} is unavailable: {}",
                        SCREENS[screen],
                        self.hidden_section_reason(screen)
                    );
                    self.log('·', msg.clone());
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                self.record_palette_recent(action);
                self.enter_screen(screen);
            }
            PaletteAction::JumpSetting(key) => {
                let target_screen = if key.def().section() == SettingSection::Camera {
                    SC_CAMERA_CONTROLS
                } else {
                    SC_SETTINGS
                };
                if !self.advanced {
                    self.enable_session_advanced();
                }
                // `R2-PARITY-024`: saved Camera Controls settings stay reachable
                // offline from Command Palette (settings-only view, matching
                // `--page camera-controls`), while live V4L2 probes remain gated.
                if target_screen == SC_CAMERA_CONTROLS
                    && !self.visible.contains(&SC_CAMERA_CONTROLS)
                {
                    let insert_at = self
                        .visible
                        .iter()
                        .position(|screen| *screen == SC_SETTINGS)
                        .unwrap_or(self.visible.len());
                    self.visible.insert(insert_at, SC_CAMERA_CONTROLS);
                }
                if !self.visible.contains(&target_screen) {
                    let msg = format!(
                        "{} is unavailable: {}",
                        SCREENS[target_screen],
                        self.hidden_section_reason(target_screen)
                    );
                    self.log('·', msg.clone());
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                self.record_palette_recent(action);
                // Switch screen first so any active inline filter bar is
                // cleared before resolving the target setting index.
                self.enter_screen(target_screen);
                if target_screen == SC_CAMERA_CONTROLS {
                    self.cam_ctrl_tab = CameraControlsTab::All;
                    let idx = self
                        .camera_control_keys()
                        .iter()
                        .position(|&k| k == key)
                        .unwrap_or(0);
                    self.cam_ctrl_sel = idx;
                } else {
                    self.settings_tab = SettingsControlsTab::All;
                    let idx = self
                        .settings_section_keys()
                        .iter()
                        .position(|&k| k == key)
                        .unwrap_or(0);
                    self.settings_sel = idx;
                    self.settings_reveal.set(true);
                }
            }
            PaletteAction::CustomGraceMs => {
                self.record_palette_recent(action);
                self.open_custom_grace_ms_prompt();
            }
            PaletteAction::InspectV4l2 => {
                if !self.live_camera_observed() {
                    let msg = "Live V4L2 inspection requires a detected camera.";
                    self.log('·', msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                if !self.advanced {
                    self.enable_session_advanced();
                }
                if !self.visible.contains(&SC_CAMERA_CONTROLS) {
                    let msg = format!(
                        "Camera Controls is unavailable: {}",
                        self.hidden_section_reason(SC_CAMERA_CONTROLS)
                    );
                    self.log('·', msg.clone());
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                self.record_palette_recent(action);
                if self.screen != SC_CAMERA_CONTROLS {
                    self.enter_screen(SC_CAMERA_CONTROLS);
                }
                self.open_v4l2_inspect_confirm();
            }
            PaletteAction::ResetSection(section) => {
                self.record_palette_recent(action);
                self.request_setting_reset(ConfigResetTarget::Section(section));
            }
            PaletteAction::ResetAllSettings => {
                self.record_palette_recent(action);
                self.request_setting_reset(ConfigResetTarget::All);
            }
            PaletteAction::IrPreflight => {
                self.record_palette_recent(action);
                self.prepare_action(actions::Invocation {
                    action: &actions::SENSOR_PREFLIGHT,
                    values: Vec::new(),
                });
            }
            PaletteAction::RestartDaemon => {
                self.record_palette_recent(action);
                self.open_restart_daemon_confirm();
            }
            PaletteAction::OpenDoctorSheet => {
                self.record_palette_recent(action);
                self.open_doctor_sheet();
            }
            PaletteAction::OpenCameraDiagSheet => {
                if !self.capture_blocked() {
                    self.record_palette_recent(action);
                }
                self.prompt_camera_diagnostics();
            }
            PaletteAction::OpenSupportReportSheet => {
                self.record_palette_recent(action);
                if self.support_report_bg.is_some() {
                    self.start_support_report_sheet();
                } else {
                    self.log(
                        '→',
                        "irlume support-report: read-only report (no camera capture; review before sharing)",
                    );
                    self.confirm = Some((
                        "Create a support report in the current directory? No camera capture is performed. Inspect the report before sharing.".into(),
                        "Create",
                        ConfirmAct::SupportReport,
                    ));
                }
            }
            PaletteAction::OpenLogsDrawer => {
                self.record_palette_recent(action);
                self.open_logs_drawer();
            }
            PaletteAction::OpenAuthTestSheet => {
                if !self.capture_blocked() {
                    self.record_palette_recent(action);
                }
                self.prompt_auth_test();
            }
            PaletteAction::ResetSplitRatio => {
                self.record_palette_recent(action);
                self.split_ratio_pct = None;
                self.persist_split_layout(Some("Split layout reset to default"));
            }
            PaletteAction::RefreshStatus => {
                self.record_palette_recent(action);
                self.refresh();
                self.show_toast("Refreshing status…", false);
            }
        }
    }

    /// Open a blocking confirmation modal before invoking `Request::CameraDiagnostics`
    /// for live RGB V4L2 control inspection (disclosing the brief camera open
    /// and temporary control restoration on close).
    pub(in crate::tui) fn open_v4l2_inspect_confirm(&mut self) {
        if self.capture_blocked() {
            let msg = crate::CAPTURE_BLOCKED.to_string();
            self.v4l2_inspect = V4l2InspectState::Error(msg.clone());
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        if self.v4l2_inspect_load.is_some() {
            return;
        }
        self.snapshot_configured_pair_confirmation();
        self.confirm = Some((
            "Inspect live RGB V4L2 controls via camera diagnostics?\n\n\
             This briefly opens the camera session (and runs IR diagnostics when present), \
             reads pre-tuning RGB V4L2 controls before session tuning, and restores temporary \
             session controls on close (best-effort; does not write persistent config)."
                .into(),
            "Inspect V4L2",
            ConfirmAct::InspectV4l2,
        ));
    }

    pub(in crate::tui) fn open_restart_daemon_confirm(&mut self) {
        self.confirm = Some((
            "Restart irlumed so saved restart-requiring settings take effect?\n\n\
             Command: sudo systemctl restart irlumed\n\
             Active authentications or captures may be interrupted briefly."
                .into(),
            "Restart irlumed",
            ConfirmAct::Sus(Suspend::RestartDaemonOnly),
        ));
    }

    /// Open the validated custom millisecond prompt for `grace_ms` (`0..=60000`,
    /// where `0` enables single-attempt behavior and blank resets to defaults)
    /// (`R2-PARITY-023`).
    pub(in crate::tui) fn open_custom_grace_ms_prompt(&mut self) {
        if !self.guard_settings_writable(SettingKey::GraceMs.as_str()) {
            return;
        }
        let obs = self.setting_observation(SettingKey::GraceMs);
        let initial = obs.effective_value.unwrap_or_default();
        self.input = Some((
            "Auth grace window in milliseconds (0..=60000; 0 = single attempt, blank = per-service defaults):".into(),
            initial,
            Pending::GraceMs,
        ));
    }

    /// Number of items shown in the settings row right-click context menu.
    pub(in crate::tui) fn context_menu_item_count(key: SettingKey) -> usize {
        if key == SettingKey::GraceMs {
            CONTEXT_MENU_LABELS.len() + 1
        } else {
            CONTEXT_MENU_LABELS.len()
        }
    }

    /// Execute one item of the open right-click Context Menu.
    pub(in crate::tui) fn execute_context_menu_item(&mut self, idx: usize) {
        let Some(menu) = self.context_menu.take() else {
            return;
        };
        match idx {
            0 => self.request_setting_toggle(menu.key),
            1 => self.request_setting_reset(ConfigResetTarget::Key(menu.key)),
            2 => {
                let _ = self.copy_setting_cli_command(menu.key);
            }
            3 if menu.key == SettingKey::GraceMs => self.open_custom_grace_ms_prompt(),
            _ => {}
        }
    }

    /// Open the floating Context Menu if a right-click landed on a rendered setting row.
    /// Routes through `top_layer()` so open context menus, sheets, modals, and
    /// floating toasts never fall through to underlying rows (`R2-TUI-BUG-006`/`010`).
    pub(in crate::tui) fn on_right_click(&mut self, col: u16, row: u16, _area: Rect) {
        match self.top_layer() {
            TopLayer::ContextMenu => {
                if !self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    self.context_menu = None;
                }
                return;
            }
            TopLayer::PageContextMenu => {
                if !self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    self.page_context_menu = None;
                }
                return;
            }
            TopLayer::Page => {}
            _ => return,
        }
        if self.enroll.is_some() || self.daemon_task_running() {
            return;
        }
        if self.toast_hit_at(col, row).is_some() {
            return;
        }
        let hit = self
            .setting_row_hits
            .borrow()
            .iter()
            .find(|(rect, _, _)| rect.contains((col, row).into()))
            .map(|&(_, key, idx)| (key, idx));
        let Some((key, idx)) = hit else {
            self.context_menu = None;
            self.on_page_right_click(col, row);
            return;
        };
        self.prepare_settings_row_context_menu(key, Some(idx), col, row);
    }

    /// Render the Camera Controls screen (`SC_CAMERA_CONTROLS`).
    pub(in crate::tui) fn draw_camera_controls(&self, f: &mut Frame, area: Rect) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let theme = th();
        let overlay_open = self.any_overlay_open();
        let keys = self.camera_control_keys();
        let extras = self.extra_camera_observations();
        let total_rows = keys.len() + extras.len();
        let selected_idx =
            Self::clamped_setting_selection(self.cam_ctrl_sel, keys.len(), extras.len());
        let selected_key = keys.get(selected_idx).copied();
        let selected_extra = if selected_idx >= keys.len() {
            extras.get(selected_idx - keys.len()).copied()
        } else {
            None
        };

        // Build top banners (sub-tab strip + optional NixOS / Restart / Origin notices).
        let mut header_rows: Vec<ClickLine> = Vec::new();
        header_rows.push(self.build_camera_subtabs_row(area.width));
        if let Some(banner) = self.build_readonly_banner_row(area.width) {
            header_rows.push(banner);
        }
        if let Some(banner) = self.build_restart_banner_row(area.width) {
            header_rows.push(banner);
        }
        if let Some(origin_row) = self.build_settings_origin_row(area.width) {
            header_rows.push(origin_row);
        }

        let header_h = (header_rows.len() as u16).min(area.height.saturating_sub(1));
        let [top_area, main_area] =
            Layout::vertical([Constraint::Length(header_h), Constraint::Min(1)]).areas(area);

        for (i, (mut line, hits)) in header_rows
            .into_iter()
            .take(usize::from(top_area.height))
            .enumerate()
        {
            let y = top_area.y.saturating_add(i as u16);
            for (start, end, click) in hits {
                if start < top_area.width {
                    let rect = Rect::new(
                        top_area.x.saturating_add(start),
                        y,
                        end.min(top_area.width).saturating_sub(start),
                        1,
                    );
                    if !overlay_open && self.is_hovered(rect) {
                        line = highlight_columns_style(line, (start, end), hover_style());
                    }
                    self.hit(rect, click);
                }
            }
            f.render_widget(
                Paragraph::new(clip_line(line, usize::from(top_area.width))),
                Rect::new(top_area.x, y, top_area.width, 1),
            );
        }

        // Responsive wide split: >= 120 total cols yields inner content >= 90 cols.
        let inspector_w: u16 = if main_area.width >= 106 { 42 } else { 38 };
        let (list_pane, inspector_pane, compact_strip) = if let (left, Some(right)) =
            self.wide_split_layout(main_area, 90, inspector_w)
        {
            (left, Some(right), None)
        } else {
            let strip_h =
                self.compact_inspector_strip_height(main_area, selected_key, selected_extra, true);
            let [top, bottom] = Layout::vertical([Constraint::Min(3), Constraint::Length(strip_h)])
                .areas(main_area);
            (top, None, (strip_h > 0).then_some(bottom))
        };

        // Render scrollable Camera Controls list with VerticalRight scrollbar.
        let row_height: u16 = if list_pane.height >= 8 { 2 } else { 1 };
        let visible_capacity = usize::from(list_pane.height / row_height).max(1);
        self.cam_ctrl_page_h.set(visible_capacity);
        let show_scrollbar =
            total_rows > visible_capacity && list_pane.width > 5 && list_pane.height >= 2;
        let list_draw_area = if show_scrollbar {
            Rect::new(
                list_pane.x,
                list_pane.y,
                list_pane.width.saturating_sub(2),
                list_pane.height,
            )
        } else {
            list_pane
        };
        let max_scroll = total_rows.saturating_sub(visible_capacity);
        let mut offset = self.cam_ctrl_scroll.get().min(max_scroll);
        if selected_idx < offset {
            offset = selected_idx;
        } else if selected_idx >= offset.saturating_add(visible_capacity) {
            offset = selected_idx
                .saturating_add(1)
                .saturating_sub(visible_capacity);
        }
        offset = offset.min(max_scroll);
        self.cam_ctrl_scroll.set(offset);

        let mut cursor_y = list_draw_area.y;
        if total_rows == 0 && self.active_filter_query().is_some() && list_draw_area.height > 0 {
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    "  No settings match the active filter (press Esc to clear).",
                    theme.muted_style(),
                ))),
                Rect::new(list_draw_area.x, cursor_y, list_draw_area.width, 1),
            );
        }
        for row_idx in offset..total_rows {
            if cursor_y >= list_draw_area.bottom() {
                break;
            }
            let avail_h = list_draw_area.bottom().saturating_sub(cursor_y);
            let h = row_height.min(avail_h);
            let row_rect = Rect::new(list_draw_area.x, cursor_y, list_draw_area.width, h);
            if let Some(&key) = keys.get(row_idx) {
                let is_selected = row_idx == selected_idx;
                let is_hovered = !overlay_open && self.is_hovered(row_rect);
                self.draw_setting_list_row(
                    f,
                    SettingRowDraw {
                        rect: row_rect,
                        key,
                        row_idx,
                        is_selected,
                        is_hovered,
                        show_desc: h >= 2,
                    },
                );
            } else if let Some(extra_obs) = extras.get(row_idx.saturating_sub(keys.len())) {
                let is_selected = row_idx == selected_idx;
                let is_hovered = !overlay_open && self.is_hovered(row_rect);
                let row_bg = if is_selected && theme.uses_surface_elevation() {
                    Some(theme.bg_selected)
                } else if is_hovered && theme.uses_surface_elevation() {
                    Some(theme.bg_hover)
                } else {
                    None
                };
                let val = crate::config_cmd::format_effective_value(extra_obs);
                let (badge, color, bold) = source_badge_parts(extra_obs.source);
                let mut badge_style = Style::new().fg(color);
                if bold {
                    badge_style = badge_style.add_modifier(Modifier::BOLD);
                }
                let mut key_style = if is_selected && !theme.uses_surface_elevation() {
                    theme.selected_style()
                } else {
                    Style::new().add_modifier(Modifier::BOLD)
                };
                let mut val_style = theme.muted_style();
                if let Some(bg) = row_bg {
                    badge_style = badge_style.bg(bg);
                    key_style = key_style.fg(theme.fg_primary).bg(bg);
                    val_style = val_style.bg(bg);
                }
                let lead = if is_selected {
                    let mut st = Style::new().fg(theme.accent).add_modifier(Modifier::BOLD);
                    if let Some(bg) = row_bg {
                        st = st.bg(bg);
                    }
                    Span::styled(
                        if theme.uses_surface_elevation() {
                            "▎ "
                        } else {
                            "› "
                        },
                        st,
                    )
                } else {
                    Span::raw("  ")
                };
                let mut line = clip_line(
                    Line::from(vec![
                        lead,
                        Span::styled(extra_obs.key.clone(), key_style),
                        Span::raw("  "),
                        Span::styled(badge, badge_style),
                        Span::styled(format!("  {val} (read-only)"), val_style),
                    ]),
                    usize::from(row_rect.width),
                );
                if let Some(bg) = row_bg {
                    line = line.style(theme.surface_style(bg));
                } else if is_hovered && !is_selected {
                    line = line.style(hover_style());
                }
                self.hit(row_rect, Click::SettingSelect(row_idx));
                f.render_widget(
                    Paragraph::new(line),
                    Rect::new(row_rect.x, row_rect.y, row_rect.width, 1),
                );
                if h >= 2 {
                    let note = fit_columns(
                        "  Newer daemon camera setting (read-only in this TUI)",
                        usize::from(row_rect.width),
                    );
                    let mut note_style = theme.muted_style();
                    if let Some(bg) = row_bg {
                        note_style = note_style.bg(bg);
                    }
                    f.render_widget(
                        Paragraph::new(Line::from(Span::styled(note, note_style))),
                        Rect::new(row_rect.x, row_rect.y.saturating_add(1), row_rect.width, 1),
                    );
                }
            }
            cursor_y = cursor_y.saturating_add(h);
        }

        if show_scrollbar {
            let track = Rect::new(
                list_pane.right().saturating_sub(1),
                list_pane.y,
                1,
                list_pane.height,
            );
            let mut bar_state = ScrollbarState::new(max_scroll.saturating_add(1)).position(offset);
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(theme.muted_style());
            f.render_stateful_widget(bar, list_pane, &mut bar_state);
            self.register_drag(
                track,
                DragTarget::PageScrollbar {
                    kind: ScrollbarKind::CameraControls,
                    track,
                    max: max_scroll,
                },
            );
            let h = track.height;
            for r in 0..h {
                let target = if h <= 1 {
                    0
                } else {
                    (usize::from(r).saturating_mul(max_scroll)) / usize::from(h - 1)
                };
                self.hit(
                    Rect::new(track.x, track.y + r, 1, 1),
                    Click::ScrollCameraControls(target),
                );
            }
        }

        if let Some(insp) = inspector_pane {
            self.draw_settings_inspector(f, insp, selected_key, selected_extra, true);
        } else if let Some(strip) = compact_strip {
            self.draw_compact_inspector_strip(f, strip, selected_key, selected_extra, true);
        }
    }

    fn build_subtabs_bar(
        width: u16,
        lead_spaces: u16,
        compact: bool,
        tabs: &[(&str, bool, Click)],
        reset_section: SettingSection,
    ) -> ClickLine {
        let theme = th();
        let mut spans: Vec<Span<'static>> = vec![Span::raw(" ".repeat(usize::from(lead_spaces)))];
        let mut hits: Vec<(u16, u16, Click)> = Vec::new();
        let mut col: u16 = lead_spaces;
        for &(label, active, click) in tabs {
            let text = if active {
                format!("[ {label} ]")
            } else {
                format!(" {label} ")
            };
            let w = Line::raw(&text).width() as u16;
            let style = if active {
                theme.pill_active_style()
            } else {
                theme.pill_inactive_style()
            };
            hits.push((col, col.saturating_add(w), click));
            spans.push(Span::styled(text, style));
            col = col.saturating_add(w);
            spans.push(Span::raw(" "));
            col = col.saturating_add(1);
        }
        let full_reset = "[R] Reset defaults";
        let short_reset = "[R] Reset";
        let reset_text = if !compact
            && col
                .saturating_add(Line::raw(full_reset).width() as u16)
                .saturating_add(1)
                <= width
        {
            Some(full_reset)
        } else if col
            .saturating_add(Line::raw(short_reset).width() as u16)
            .saturating_add(1)
            <= width
        {
            Some(short_reset)
        } else {
            None
        };
        if let Some(reset_text) = reset_text {
            let reset_w = Line::raw(reset_text).width() as u16;
            let pad = width.saturating_sub(col.saturating_add(reset_w));
            if pad > 0 {
                spans.push(Span::raw(" ".repeat(usize::from(pad))));
                col = col.saturating_add(pad);
            }
            hits.push((
                col,
                col.saturating_add(reset_w),
                Click::ResetSection(reset_section),
            ));
            spans.push(Span::styled(reset_text, Style::new().fg(theme.accent)));
        }
        (Line::from(spans), hits)
    }

    fn build_camera_subtabs_row(&self, width: u16) -> ClickLine {
        let compact = width < 74;
        let tabs: Vec<(&str, bool, Click)> = CameraControlsTab::ALL
            .iter()
            .map(|&tab| {
                let label = if compact {
                    match tab {
                        CameraControlsTab::All => "All",
                        CameraControlsTab::RgbLighting => "RGB",
                        CameraControlsTab::IrWashout => "IR",
                        CameraControlsTab::HardwarePolicy => "Policy",
                    }
                } else {
                    tab.label()
                };
                (label, tab == self.cam_ctrl_tab, Click::CameraTab(tab))
            })
            .collect();
        Self::build_subtabs_bar(width, 1, compact, &tabs, SettingSection::Camera)
    }

    pub(in crate::tui) fn build_settings_subtabs_row(&self, width: u16) -> ClickLine {
        let compact = width < 64;
        let tabs: Vec<(&str, bool, Click)> = SettingsControlsTab::ALL
            .iter()
            .map(|&tab| {
                let label = if compact {
                    match tab {
                        SettingsControlsTab::All => "All",
                        SettingsControlsTab::GeneralSecurity => "Security",
                        SettingsControlsTab::PerformanceCache => "Cache",
                    }
                } else {
                    tab.label()
                };
                (label, tab == self.settings_tab, Click::SettingsTab(tab))
            })
            .collect();
        Self::build_subtabs_bar(width, 2, compact, &tabs, SettingSection::Settings)
    }

    pub(in crate::tui) fn build_readonly_banner_row(&self, width: u16) -> Option<ClickLine> {
        let reason = self.settings_read_only.as_deref()?;
        let full = format!(" ⚠ {} ", Self::readonly_notice(reason));
        let msg = if Line::raw(&full).width() <= usize::from(width) {
            full
        } else if reason.contains("NixOS") {
            " ⚠ Read-only (NixOS): environment.etc.\"irlume/settings.conf\" ".to_owned()
        } else {
            " ⚠ Read-only settings.conf: update declarative source ".to_owned()
        };
        let fitted = fit_columns(&msg, usize::from(width));
        Some((
            Line::from(Span::styled(fitted, th().banner_warn_style())),
            Vec::new(),
        ))
    }

    pub(in crate::tui) fn build_restart_banner_row(&self, width: u16) -> Option<ClickLine> {
        if !self.restart_needed {
            return None;
        }
        let theme = th();
        let btn = "[x] Restart irlumed";
        let btn_w = Line::raw(btn).width() as u16;
        let msg = if width >= 62 {
            " ⚠ Daemon restart needed for saved changes  "
        } else {
            " ⚠ Restart needed  "
        };
        let max_msg = usize::from(width.saturating_sub(btn_w.saturating_add(1)));
        let fitted_msg = fit_columns(msg, max_msg);
        let msg_w = Line::raw(&fitted_msg).width() as u16;
        let btn_start = msg_w;
        let btn_end = btn_start.saturating_add(btn_w);
        let line = Line::from(vec![
            Span::styled(fitted_msg, theme.banner_warn_style()),
            Span::styled(btn, theme.pill_active_style()),
        ]);
        Some((line, vec![(btn_start, btn_end, Click::RestartDaemonBanner)]))
    }

    pub(in crate::tui) fn build_settings_origin_row(&self, width: u16) -> Option<ClickLine> {
        let msg = match self.settings_origin {
            Some(SettingsOrigin::LocalOlderDaemon) => {
                " ◐ Older irlumed (pre-SettingsStatus): showing local observation; upgrade/restart daemon"
            }
            Some(SettingsOrigin::LocalDaemonUnavailable) => {
                " ◐ Daemon unreachable: showing local observation (root-only keys may show unreadable)"
            }
            _ => return None,
        };
        let fitted = fit_columns(msg, usize::from(width));
        Some((
            Line::from(Span::styled(fitted, Style::new().fg(th().warn))),
            Vec::new(),
        ))
    }

    /// Render one interactive setting row with selection bar `▎`, elevated
    /// selection/hover surface, source badge, optional restart pill, 1-line
    /// description, and right-aligned toggle or segmented control.
    fn draw_setting_list_row(&self, f: &mut Frame, row: SettingRowDraw) {
        let SettingRowDraw {
            rect,
            key,
            row_idx,
            is_selected,
            is_hovered,
            show_desc,
        } = row;
        let theme = th();
        let def = key.def();
        let obs = self.setting_observation(key);
        let width = usize::from(rect.width);
        let row_bg = if is_selected && theme.uses_surface_elevation() {
            Some(theme.bg_selected)
        } else if is_hovered && theme.uses_surface_elevation() {
            Some(theme.bg_hover)
        } else {
            None
        };

        // Build right-aligned control spans and their relative widths, switching
        // to a compact single-value toggle pill before any segment can clip.
        let (control_spans, control_clicks, control_w) = self
            .build_setting_control_widget_for_width(
                key,
                &obs,
                row_bg,
                Some(width.saturating_sub(14)),
            );

        let lead = if is_selected {
            Span::styled(
                if theme.uses_surface_elevation() {
                    "▎ "
                } else {
                    "› "
                },
                Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw("  ")
        };

        let (badge_txt, badge_color, badge_bold) = source_badge_parts(obs.source);
        let mut badge_style = Style::new().fg(badge_color);
        if badge_bold {
            badge_style = badge_style.add_modifier(Modifier::BOLD);
        }
        if let Some(bg) = row_bg {
            badge_style = badge_style.bg(bg);
        }

        let restart_pill = match def.apply_mode {
            SettingApplyMode::RestartRequired => Some("restart"),
            SettingApplyMode::RestartRecommended => Some("restart*"),
            _ => None,
        };
        let restart_w = restart_pill.map_or(0, |r| r.len() + 2);
        let badge_w = Line::raw(badge_txt).width() + 2;
        let left_budget = width.saturating_sub(control_w + 3);
        let show_badge = left_budget >= 24 + badge_w;
        let show_restart = restart_pill.is_some() && left_budget >= 20 + badge_w + restart_w;
        let label_budget = left_budget
            .saturating_sub(if show_badge { badge_w } else { 0 })
            .saturating_sub(if show_restart { restart_w } else { 0 })
            .max(left_budget.min(8));

        let label = fit_columns(setting_label(key), label_budget);
        let mut label_style = if is_selected {
            if theme.uses_surface_elevation() {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                theme.selected_style()
            }
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        };
        if let Some(bg) = row_bg {
            label_style = label_style.fg(theme.fg_primary).bg(bg);
        }

        let mut spans = vec![lead, Span::styled(label, label_style)];
        if show_badge {
            spans.push(Span::raw("  "));
            spans.push(Span::styled(badge_txt, badge_style));
        }
        if show_restart {
            if let Some(pill) = restart_pill {
                let mut r_style = Style::new().fg(theme.warn);
                if let Some(bg) = row_bg {
                    r_style = r_style.bg(bg);
                }
                spans.push(Span::raw("  "));
                spans.push(Span::styled(pill, r_style));
            }
        }

        let left_w: usize = spans.iter().map(Span::width).sum();
        let pad = width.saturating_sub(left_w + control_w);
        if pad > 0 {
            let mut pad_style = Style::new();
            if let Some(bg) = row_bg {
                pad_style = pad_style.bg(bg);
            }
            spans.push(Span::styled(" ".repeat(pad), pad_style));
        }
        let control_start = left_w.saturating_add(pad) as u16;
        spans.extend(control_spans);

        let mut line1 = clip_line(Line::from(spans), width);
        if let Some(bg) = row_bg {
            line1 = line1.style(theme.surface_style(bg));
        } else if is_hovered && !is_selected {
            line1 = line1.style(hover_style());
        }

        // Register specific control hitboxes FIRST (on_click matches first hit!),
        // skipping any segment that does not fit completely inside `rect` so no
        // clipped ellipsis cell is ever clickable, then the broader row hitbox.
        for (rel_start, rel_end, click) in control_clicks {
            let start_col = control_start.saturating_add(rel_start);
            let end_col = control_start.saturating_add(rel_end);
            if end_col <= rect.width && end_col > start_col {
                self.hit(
                    Rect::new(
                        rect.x.saturating_add(start_col),
                        rect.y,
                        end_col.saturating_sub(start_col),
                        1,
                    ),
                    click,
                );
            }
        }
        self.hit(rect, Click::SettingSelect(row_idx));
        self.setting_row_hits
            .borrow_mut()
            .push((rect, key, row_idx));

        f.render_widget(
            Paragraph::new(line1),
            Rect::new(rect.x, rect.y, rect.width, 1),
        );

        if show_desc && rect.height >= 2 {
            let desc_text = format!(
                "  {}",
                fit_columns(setting_short_desc(key), width.saturating_sub(2))
            );
            let mut desc_style = theme.muted_style();
            if let Some(bg) = row_bg {
                desc_style = desc_style.bg(bg);
            }
            let desc_w = Line::raw(&desc_text).width();
            let padded_desc = if desc_w < width {
                format!("{desc_text}{}", " ".repeat(width.saturating_sub(desc_w)))
            } else {
                desc_text
            };
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(padded_desc, desc_style))),
                Rect::new(rect.x, rect.y.saturating_add(1), rect.width, 1),
            );
        }
    }

    /// Build right-aligned toggle pill or segmented control spans + relative click hitboxes,
    /// optionally falling back to a compact pill when `max_width` cannot fit all segments.
    fn build_setting_control_widget_for_width(
        &self,
        key: SettingKey,
        obs: &SettingObservation,
        row_bg: Option<Color>,
        max_width: Option<usize>,
    ) -> (Vec<Span<'static>>, Vec<(u16, u16, Click)>, usize) {
        let theme = th();
        if let Some(segments) = setting_segments(key) {
            if Self::setting_observation_unknown(obs) {
                let label = "[ ◐ pending ]";
                let mut style = Style::new().fg(theme.warn).add_modifier(Modifier::BOLD);
                if let Some(bg) = row_bg {
                    style = style.bg(bg);
                }
                let w = Line::raw(label).width() as u16;
                return (
                    vec![Span::styled(label, style)],
                    vec![(0, w, Click::SettingToggle(key))],
                    usize::from(w),
                );
            }
            let current = obs.effective_value.as_deref().unwrap_or("");
            let full_w: usize = 2
                + segments.len().saturating_sub(1)
                + segments
                    .iter()
                    .map(|&(label, _)| Line::raw(label).width() + 2)
                    .sum::<usize>();
            if max_width.is_some_and(|cap| full_w > cap) {
                let active_label: String = segments
                    .iter()
                    .find_map(|&(label, canonical)| {
                        let is_active = if canonical.is_empty() {
                            obs.effective_value.is_none() && obs.source == SettingSource::Default
                        } else {
                            current == canonical
                        };
                        is_active.then(|| label.to_owned())
                    })
                    .or_else(|| {
                        obs.effective_value
                            .as_deref()
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(|v| {
                                let clean = printable(v);
                                if key == SettingKey::GraceMs {
                                    if let Ok(ms) = clean.parse::<u64>() {
                                        if ms >= 1000 && ms % 1000 == 0 {
                                            format!("{}s", ms / 1000)
                                        } else if ms >= 1000 && ms % 100 == 0 {
                                            format!("{}.{}s", ms / 1000, (ms % 1000) / 100)
                                        } else {
                                            format!("{ms}ms")
                                        }
                                    } else {
                                        format!("{clean}ms")
                                    }
                                } else {
                                    clean
                                }
                            })
                    })
                    .or_else(|| segments.first().map(|&(label, _)| label.to_owned()))
                    .unwrap_or_else(|| "?".to_owned());
                let raw_text = format!("[ ▸ {active_label} ]");
                let text = match max_width {
                    Some(cap) if Line::raw(raw_text.as_str()).width() > cap => {
                        let inner_cap = cap.saturating_sub(6);
                        if inner_cap > 0 {
                            format!("[ ▸ {} ]", clip_columns(&active_label, inner_cap))
                        } else {
                            clip_columns(&raw_text, cap)
                        }
                    }
                    _ => raw_text,
                };
                let w = Line::raw(text.as_str()).width() as u16;
                let style = theme.pill_active_style();
                return (
                    vec![Span::styled(text, style)],
                    vec![(0, w, Click::SettingToggle(key))],
                    usize::from(w),
                );
            }
            let mut spans = Vec::new();
            let mut clicks = Vec::new();
            let mut col = 0u16;
            let mut bracket_style = theme.pill_inactive_style();
            if let Some(bg) = row_bg {
                bracket_style = bracket_style.bg(bg);
            }
            spans.push(Span::styled("[", bracket_style));
            col = col.saturating_add(1);
            for (idx, &(label, canonical)) in segments.iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::styled("|", bracket_style));
                    col = col.saturating_add(1);
                }
                let text = format!(" {label} ");
                let w = Line::raw(&text).width() as u16;
                let active = if canonical.is_empty() {
                    obs.effective_value.is_none() && obs.source == SettingSource::Default
                } else {
                    current == canonical
                };
                let style = if active {
                    theme.pill_active_style()
                } else {
                    let mut st = theme.pill_inactive_style();
                    if let Some(bg) = row_bg {
                        st = st.bg(bg);
                    }
                    st
                };
                clicks.push((
                    col,
                    col.saturating_add(w),
                    Click::SettingSet(key, canonical),
                ));
                spans.push(Span::styled(text, style));
                col = col.saturating_add(w);
            }
            spans.push(Span::styled("]", bracket_style));
            col = col.saturating_add(1);
            return (spans, clicks, usize::from(col));
        }
        // Boolean toggle pill
        let state = match obs.effective_value.as_deref() {
            Some("1") => Some(true),
            Some("0") => Some(false),
            _ => None,
        };
        let (label, color) = match state {
            Some(true) => ("[ ● ON ]", theme.ok),
            Some(false) => (
                "[ ○ OFF ]",
                if theme.uses_surface_elevation() {
                    theme.muted
                } else {
                    Color::Reset
                },
            ),
            None => ("[ ◐ ? ]", theme.warn),
        };
        let mut style = Style::new().fg(color).add_modifier(Modifier::BOLD);
        if let Some(bg) = row_bg {
            style = style.bg(bg);
        }
        let w = Line::raw(label).width() as u16;
        (
            vec![Span::styled(label, style)],
            vec![(0, w, Click::SettingToggle(key))],
            usize::from(w),
        )
    }

    /// Right-hand Inspector pane for wide viewports (`>= 118` cols with sidebar),
    /// shared by `SC_CAMERA_CONTROLS` (with Live RGB V4L2 Controls snapshot) and
    /// `SC_SETTINGS`.
    pub(in crate::tui) fn draw_settings_inspector(
        &self,
        f: &mut Frame,
        area: Rect,
        selected_key: Option<SettingKey>,
        selected_extra: Option<&SettingObservation>,
        include_v4l2: bool,
    ) {
        if area.width < 6 || area.height < 3 {
            return;
        }
        let theme = th();
        let muted = theme.muted_style();
        let divider_style = if self.split_divider_style(area) != Style::default() {
            self.split_divider_style(area)
        } else {
            theme.inactive_border_style()
        };
        let blk = Block::new()
            .borders(ratatui::widgets::Borders::LEFT)
            .border_style(divider_style)
            .padding(ratatui::widgets::Padding::left(1));
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let (top_area, v4l2_area) = if include_v4l2 && inner.height >= 12 {
            let v4l2_h = if self.cam_ctrl_details_expanded {
                // Tuck V4L2 into its 1-line summary header + button so long
                // descriptions and safety notes expand cleanly without clipping.
                2
            } else {
                (inner.height / 2).clamp(6, 12)
            };
            let [top, bottom] =
                Layout::vertical([Constraint::Min(6), Constraint::Length(v4l2_h)]).areas(inner);
            (top, Some(bottom))
        } else {
            (inner, None)
        };

        let mut lines: Vec<Line<'static>> = Vec::new();
        if let Some(key) = selected_key {
            let def = key.def();
            let obs = self.setting_observation(key);
            let (badge_txt, badge_color, badge_bold) = source_badge_parts(obs.source);
            let mut badge_style = Style::new().fg(badge_color);
            if badge_bold {
                badge_style = badge_style.add_modifier(Modifier::BOLD);
            }
            lines.push(Line::from(vec![
                Span::styled(
                    setting_label(key),
                    Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(badge_txt, badge_style),
            ]));
            lines.push(Line::from(Span::styled(setting_short_desc(key), muted)));
            lines.push(Line::raw(""));

            let file_state = self
                .settings_snapshot
                .as_ref()
                .map_or(SettingsFileState::Absent, |s| s.file_state);
            let saved_line = match obs.file_value.as_deref() {
                Some(val) => format!("/etc/irlume/settings.conf -> {}={val}", key.as_str()),
                None => format!(
                    "/etc/irlume/settings.conf -> {}",
                    crate::config_cmd::format_saved_file_line(&obs, file_state)
                ),
            };
            lines.push(Line::from(vec![
                Span::styled("Config ", muted),
                Span::raw(saved_line),
            ]));

            let default_str = if key == SettingKey::GraceMs {
                format!("per-service ({DEFAULT_LOGIN_GRACE_MS}/{DEFAULT_PRIVILEGED_GRACE_MS} ms)")
            } else {
                def.default_value.unwrap_or("unset").to_owned()
            };
            let eff_str = crate::config_cmd::format_effective_value(&obs);
            lines.push(Line::from(vec![
                Span::styled("Value  ", muted),
                Span::styled(eff_str, Style::new().add_modifier(Modifier::BOLD)),
                Span::styled(format!(" (def: {default_str})"), muted),
            ]));

            let env_name = def.env_var.unwrap_or("(none)");
            let env_status = if let Some(local) = Self::local_env_override(key) {
                Span::styled(
                    format!("{local} (LOCAL LOCKED)"),
                    Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                )
            } else if let Some(daemon_var) = self.daemon_env_override(key, &obs) {
                Span::styled(
                    format!("{daemon_var} (DAEMON DROP-IN)"),
                    Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(format!("{env_name} (unset)"), muted)
            };
            lines.push(Line::from(vec![Span::styled("Env    ", muted), env_status]));

            let apply_color = match def.apply_mode {
                SettingApplyMode::Live => theme.ok,
                SettingApplyMode::RestartRequired | SettingApplyMode::RestartRecommended => {
                    theme.warn
                }
                SettingApplyMode::Unknown => theme.muted,
            };
            let apply_short = match def.apply_mode {
                SettingApplyMode::Live => "Live (next camera open / auth)",
                SettingApplyMode::RestartRecommended => {
                    "Restart recommended (live per check; restart irlumed)"
                }
                SettingApplyMode::RestartRequired => "Restart required (systemctl restart irlumed)",
                SettingApplyMode::Unknown => "Unknown",
            };
            lines.push(Line::from(vec![
                Span::styled("Apply  ", muted),
                Span::styled(apply_short, Style::new().fg(apply_color)),
            ]));

            let next = self.setting_next_value(key);
            let cli_cmd = Self::setting_cli_command_for_obs(key, &obs, next.as_deref());
            lines.push(Line::from(vec![
                Span::styled("CLI    ", muted),
                Span::styled(cli_cmd, Style::new().fg(theme.accent)),
            ]));

            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                setting_safety_note(key),
                if def.safety == SettingSafety::Standard {
                    muted
                } else {
                    Style::new().fg(theme.warn)
                },
            )));
        } else if let Some(obs) = selected_extra {
            let (badge_txt, badge_color, badge_bold) = source_badge_parts(obs.source);
            let mut badge_style = Style::new().fg(badge_color);
            if badge_bold {
                badge_style = badge_style.add_modifier(Modifier::BOLD);
            }
            lines.push(Line::from(vec![
                Span::styled(
                    obs.key.clone(),
                    Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(badge_txt, badge_style),
            ]));
            lines.push(Line::from(Span::styled(
                "Reported by a newer daemon (read-only in this TUI).",
                muted,
            )));
            lines.push(Line::raw(""));
            let eff_str = crate::config_cmd::format_effective_value(obs);
            let def_str = obs.default_value.as_deref().unwrap_or("unset");
            lines.push(Line::from(vec![
                Span::styled("Value  ", muted),
                Span::styled(eff_str, Style::new().add_modifier(Modifier::BOLD)),
                Span::styled(format!(" (def: {def_str})"), muted),
            ]));
            if let Some(env_var) = obs.active_env_var.as_deref().or(obs.env_var.as_deref()) {
                lines.push(Line::from(vec![
                    Span::styled("Env    ", muted),
                    Span::styled(
                        if obs.env_overridden {
                            format!("{env_var} (ACTIVE)")
                        } else {
                            format!("{env_var} (unset)")
                        },
                        if obs.env_overridden {
                            Style::new().fg(theme.warn).add_modifier(Modifier::BOLD)
                        } else {
                            muted
                        },
                    ),
                ]));
            }
            lines.push(Line::from(vec![
                Span::styled("CLI    ", muted),
                Span::styled(
                    format!("sudo irlume config get {}", obs.key),
                    Style::new().fg(theme.accent),
                ),
            ]));
        } else {
            lines.push(Line::from(Span::styled(
                "Select a setting to inspect its details.",
                muted,
            )));
        }

        let para = Paragraph::new(lines).wrap(Wrap { trim: true });
        let full_h = para.line_count(top_area.width);
        let has_bar = full_h > usize::from(top_area.height) && top_area.width >= 5;
        let text_w = if has_bar {
            top_area.width.saturating_sub(2)
        } else {
            top_area.width
        };
        let total_h = para.line_count(text_w);
        let max_scroll = total_h
            .saturating_sub(usize::from(top_area.height))
            .min(usize::from(u16::MAX)) as u16;
        let scroll = self.inspector_scroll.min(max_scroll);
        let insp_bounds = Rect::new(area.x, top_area.y, area.width, top_area.height);
        self.inspector_view
            .set((self.screen, insp_bounds, scroll, max_scroll));
        f.render_widget(
            para.scroll((scroll, 0)),
            Rect::new(top_area.x, top_area.y, text_w, top_area.height),
        );
        if has_bar && max_scroll > 0 && top_area.height > 0 {
            let track = Rect::new(
                top_area.right().saturating_sub(1),
                top_area.y,
                1,
                top_area.height,
            );
            let mut sb_state = ScrollbarState::new(usize::from(max_scroll).saturating_add(1))
                .position(usize::from(scroll));
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(theme.muted_style());
            f.render_stateful_widget(bar, track, &mut sb_state);
            self.register_drag(
                track,
                DragTarget::PageScrollbar {
                    kind: ScrollbarKind::Inspector,
                    track,
                    max: usize::from(max_scroll),
                },
            );
            let h = track.height;
            for row in 0..h {
                let target = if h <= 1 {
                    0
                } else {
                    ((u32::from(row) * u32::from(max_scroll)) / u32::from(h - 1)) as u16
                };
                self.hit(
                    Rect::new(track.x, track.y.saturating_add(row), 1, 1),
                    Click::ScrollInspector(target),
                );
            }
        }

        if let Some(v_area) = v4l2_area {
            self.draw_v4l2_inspector_panel(f, v_area);
        }
    }

    fn draw_v4l2_inspector_panel(&self, f: &mut Frame, area: Rect) {
        let theme = th();
        let muted = theme.muted_style();
        let overlay_open = self.any_overlay_open();
        let blk = Block::new()
            .borders(ratatui::widgets::Borders::TOP)
            .border_style(theme.inactive_border_style());
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let btn = "[p] Inspect V4L2";
        let btn_w = Line::raw(btn).width() as u16;
        let hdr_title = if inner.height < 2 {
            match &self.v4l2_inspect {
                V4l2InspectState::Loaded { controls, .. } => {
                    format!("V4L2 ({}) · Enter", controls.len())
                }
                V4l2InspectState::Probing => "V4L2 (…) · Enter".to_owned(),
                _ => "V4L2 · Enter".to_owned(),
            }
        } else {
            "Live RGB V4L2".to_owned()
        };
        let title_budget = usize::from(inner.width.saturating_sub(btn_w.saturating_add(1)));
        let title_fit = fit_columns(&hdr_title, title_budget);
        let pad = usize::from(inner.width)
            .saturating_sub(Line::raw(&title_fit).width() + usize::from(btn_w));
        let btn_x = inner
            .x
            .saturating_add((Line::raw(&title_fit).width() + pad) as u16);
        let btn_rect = Rect::new(
            btn_x,
            inner.y,
            btn_w.min(inner.right().saturating_sub(btn_x)),
            1,
        );
        let btn_style = if !overlay_open && self.is_hovered(btn_rect) {
            button_hover_style()
        } else {
            theme.pill_active_style()
        };
        self.hit(btn_rect, Click::InspectV4l2);
        let hdr_line = Line::from(vec![
            Span::styled(title_fit, Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(" ".repeat(pad)),
            Span::styled(btn, btn_style),
        ]);
        f.render_widget(
            Paragraph::new(hdr_line),
            Rect::new(inner.x, inner.y, inner.width, 1),
        );

        if inner.height < 2 {
            return;
        }
        let body = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        let body_lines: Vec<Line<'static>> = match &self.v4l2_inspect {
            V4l2InspectState::Idle => vec![Line::from(Span::styled(
                "On-demand camera diagnostics (asks first; briefly opens camera, restores temporary session controls on close, best-effort; no persistent config writes). Press [p] to inspect.",
                muted,
            ))],
            V4l2InspectState::Probing => {
                let mark = if self.reduce_motion {
                    "◐"
                } else {
                    SPIN[self.spin % SPIN.len()]
                };
                vec![Line::from(Span::styled(
                    format!("{mark} Inspecting RGB V4L2 controls via camera diagnostics..."),
                    Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                ))]
            }
            V4l2InspectState::Loaded { controls, .. } => {
                let key_w = controls
                    .iter()
                    .map(|c| c.key.len())
                    .max()
                    .unwrap_or(10)
                    .clamp(8, 12)
                    .min(usize::from(body.width));
                controls
                    .iter()
                    .map(|ctrl| {
                        let cur = ctrl
                            .current
                            .map_or_else(|| "?".to_owned(), |v| v.to_string());
                        let range =
                            format!("[{}..{}, def={}]", ctrl.minimum, ctrl.maximum, ctrl.default);
                        let row = format!(
                            "{:<width$} cur={cur} {range}",
                            fit_columns(&ctrl.key, key_w),
                            width = key_w
                        );
                        clip_line(
                            Line::from(vec![
                                Span::styled("● ", Style::new().fg(theme.ok)),
                                Span::raw(row),
                            ]),
                            usize::from(body.width),
                        )
                    })
                    .collect()
            }
            V4l2InspectState::Empty(msg) => vec![Line::from(Span::styled(
                format!("○ {msg}"),
                muted,
            ))],
            V4l2InspectState::Error(msg) => vec![Line::from(Span::styled(
                format!("⚠ {}", printable(msg)),
                Style::new().fg(theme.warn),
            ))],
        };
        f.render_widget(Paragraph::new(body_lines).wrap(Wrap { trim: true }), body);
    }

    fn compact_inspector_lines(
        &self,
        width: u16,
        selected_key: Option<SettingKey>,
        selected_extra: Option<&SettingObservation>,
    ) -> Vec<Line<'static>> {
        let theme = th();
        let muted = theme.muted_style();
        let mut lines: Vec<Line<'static>> = Vec::new();
        if let Some(key) = selected_key {
            let obs = self.setting_observation(key);
            let eff = crate::config_cmd::format_effective_value(&obs);
            let env_tag = if let Some(local) = Self::local_env_override(key) {
                format!(" · LOCKED ({local})")
            } else if let Some(daemon_var) = self.daemon_env_override(key, &obs) {
                format!(" · daemon env ({daemon_var})")
            } else {
                String::new()
            };
            lines.push(clip_line(
                Line::from(vec![
                    Span::styled(
                        format!("{}={eff}", key.as_str()),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(env_tag, Style::new().fg(theme.warn)),
                    Span::styled("  [Space] toggle · [Enter] details", muted),
                ]),
                usize::from(width),
            ));
            if self.current_settings_details_expanded() {
                let next = self.setting_next_value(key);
                lines.push(clip_line(
                    Line::from(Span::styled(
                        format!(
                            "CLI: {}",
                            Self::setting_cli_command_for_obs(key, &obs, next.as_deref())
                        ),
                        Style::new().fg(theme.accent),
                    )),
                    usize::from(width),
                ));
                lines.push(Line::from(Span::styled(setting_safety_note(key), muted)));
            }
        } else if let Some(obs) = selected_extra {
            let eff = crate::config_cmd::format_effective_value(obs);
            lines.push(clip_line(
                Line::from(vec![
                    Span::styled(
                        format!("{}={eff}", obs.key),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("  (read-only newer daemon key)", muted),
                ]),
                usize::from(width),
            ));
        }
        lines
    }

    fn current_settings_details_expanded(&self) -> bool {
        match self.screen {
            SC_SETTINGS => self.settings_details_expanded,
            SC_CAMERA_CONTROLS => self.cam_ctrl_details_expanded,
            _ => false,
        }
    }

    fn compact_inspector_strip_height(
        &self,
        main_area: Rect,
        selected_key: Option<SettingKey>,
        selected_extra: Option<&SettingObservation>,
        include_v4l2: bool,
    ) -> u16 {
        let max_strip = main_area.height.saturating_sub(3);
        if max_strip == 0 {
            return 0;
        }
        if !self.current_settings_details_expanded() {
            return 3u16.min(max_strip);
        }
        let lines = self.compact_inspector_lines(main_area.width, selected_key, selected_extra);
        let para = Paragraph::new(lines).wrap(Wrap { trim: true });
        let text_rows = u16::try_from(para.line_count(main_area.width)).unwrap_or(u16::MAX);
        // 1 row for Borders::TOP + optional 1 row for the V4L2 action footer.
        let chrome: u16 = if include_v4l2 { 2 } else { 1 };
        text_rows.saturating_add(chrome).max(8).min(max_strip)
    }

    /// Compact bottom detail strip for narrow viewports (`80x24`, `90x24`) on
    /// `SC_CAMERA_CONTROLS` or `SC_SETTINGS`.
    pub(in crate::tui) fn draw_compact_inspector_strip(
        &self,
        f: &mut Frame,
        area: Rect,
        selected_key: Option<SettingKey>,
        selected_extra: Option<&SettingObservation>,
        include_v4l2: bool,
    ) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let theme = th();
        let muted = theme.muted_style();
        let blk = Block::new()
            .borders(ratatui::widgets::Borders::TOP)
            .border_style(theme.inactive_border_style());
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }
        let show_v4l2_row = include_v4l2 && inner.height >= 2;
        let text_h = if show_v4l2_row {
            inner.height.saturating_sub(1)
        } else {
            inner.height
        };
        let text_area = Rect::new(inner.x, inner.y, inner.width, text_h);
        let lines = self.compact_inspector_lines(text_area.width, selected_key, selected_extra);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), text_area);
        if show_v4l2_row {
            let v4l2_status = match &self.v4l2_inspect {
                V4l2InspectState::Idle => "idle (on-demand)".to_owned(),
                V4l2InspectState::Probing => {
                    let mark = if self.reduce_motion {
                        "◐"
                    } else {
                        SPIN[self.spin % SPIN.len()]
                    };
                    format!("{mark} probing...")
                }
                V4l2InspectState::Loaded { controls, .. } => {
                    let preview: Vec<String> = controls
                        .iter()
                        .take(3)
                        .map(|c| {
                            format!(
                                "{}={}",
                                c.key,
                                c.current.map_or_else(|| "?".into(), |v| v.to_string())
                            )
                        })
                        .collect();
                    format!("{} controls: {}", controls.len(), preview.join(", "))
                }
                V4l2InspectState::Empty(m) => m.clone(),
                V4l2InspectState::Error(m) => format!("⚠ {}", printable(m)),
            };
            let btn = "[p] Inspect V4L2";
            let btn_w = Line::raw(btn).width() as u16;
            let btn_y = inner.bottom().saturating_sub(1);
            self.hit(
                Rect::new(inner.x, btn_y, btn_w.min(inner.width), 1),
                Click::InspectV4l2,
            );
            let v4l2_line = clip_line(
                Line::from(vec![
                    Span::styled(btn, theme.pill_active_style()),
                    Span::raw("  "),
                    Span::styled(v4l2_status, muted),
                ]),
                usize::from(inner.width),
            );
            f.render_widget(
                Paragraph::new(v4l2_line),
                Rect::new(inner.x, btn_y, inner.width, 1),
            );
        }
    }

    /// Upgraded Preferences (`SC_SETTINGS`) view: unifies ALL 7
    /// `SettingSection::Settings` keys (including Face Sensor Policy,
    /// Require Confirmation, and Enforce Biopolicy) onto Camera Controls'
    /// crisp 2-line `bg_selected` and right-aligned segmented/toggle grammar,
    /// while preserving `[o]`, `[c]`, `[s]`, `[p]`, `[b]`, Inference Backend
    /// and LiteRT tier notes, NixOS/restart banners, env-override locks, and
    /// the wide-viewport right-side Inspector pane.
    pub(in crate::tui) fn draw_settings_upgraded(&self, f: &mut Frame, area: Rect) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let inspector_w: u16 = if area.width >= 106 {
            42
        } else if area.width >= 98 {
            36
        } else {
            28
        };
        let (left_area, inspector_area) = self.wide_split_layout(area, 90, inspector_w);
        let wide = inspector_area.is_some();
        let main_area = Self::split_left_with_gutter(left_area, wide);

        let keys = self.settings_section_keys();
        let extra_obs = self.extra_settings_observations();
        let selected_idx =
            Self::clamped_setting_selection(self.settings_sel, keys.len(), extra_obs.len());
        let selected_key = keys.get(selected_idx).copied();
        let selected_extra = if selected_idx >= keys.len() {
            extra_obs.get(selected_idx - keys.len()).copied()
        } else {
            None
        };

        let mut page_actions = Vec::new();
        let mut inline_targets: Vec<PageTarget> = Vec::new();
        let mut lines: Vec<Line<'static>> = Vec::new();

        let muted = th().muted_style();
        let state = self.preference_state();
        let compact_hdr = main_area.height < 20;

        let state_text = if (self.preferences.is_some()
            || (self.settings_origin == Some(SettingsOrigin::Daemon)
                && self.settings_snapshot.is_some()))
            && self.source_usable(Source::Preferences)
        {
            "State: daemon observed (refreshes automatically)"
        } else {
            "State: daemon preferences unavailable"
        };

        // In wide split mode, `draw_page_paragraph_rects` reserves 2 cols at
        // the right of `main_area` when scrolling (1 blank gap + 1 scrollbar
        // track, keeping the split-divider gutter blank), so build banners,
        // sub-tabs, and inline controls to match.
        let row_w = if wide && main_area.width > 8 {
            main_area.width.saturating_sub(2)
        } else {
            main_area.width
        };

        if compact_hdr {
            lines.push(clip_line(
                Line::raw(format!(
                    "  {state_text} · {}",
                    self.source_status(Source::Preferences)
                )),
                usize::from(row_w),
            ));
        } else {
            lines.push(Line::raw(format!("  {state_text}")));
            lines.push(Line::raw(format!(
                "  {}",
                self.source_status(Source::Preferences)
            )));
        }

        if let Some((line, hits)) = self.build_readonly_banner_row(row_w) {
            let row = lines.len();
            lines.push(line);
            for (s, e, click) in hits {
                inline_targets.push(PageTarget {
                    line: row,
                    columns: Some((s, e)),
                    click,
                });
            }
        }
        if let Some((line, hits)) = self.build_restart_banner_row(row_w) {
            let row = lines.len();
            lines.push(line);
            for (s, e, click) in hits {
                inline_targets.push(PageTarget {
                    line: row,
                    columns: Some((s, e)),
                    click,
                });
            }
        }
        if let Some((line, _)) = self.build_settings_origin_row(row_w) {
            lines.push(line);
        }

        // Sub-tabs bar (`All`, `General & Security`, `Performance & Cache`) + `[R]` Reset.
        let (tab_line, tab_hits) = self.build_settings_subtabs_row(row_w);
        let tab_row = lines.len();
        lines.push(tab_line);
        for (s, e, click) in tab_hits {
            inline_targets.push(PageTarget {
                line: tab_row,
                columns: Some((s, e)),
                click,
            });
        }

        let filter_q = self.active_filter_query();
        let show_backend = self.settings_backend_matches_filter();

        let mut row_key_lines: Vec<(usize, usize, Option<SettingKey>, usize)> = Vec::new();
        let push_narrow_inline_detail =
            |lines: &mut Vec<Line<'static>>, key: SettingKey| -> usize {
                let obs = self.setting_observation(key);
                let next = self.setting_next_value(key);
                lines.push(Line::from(Span::styled(
                    format!(
                        "    Detail: {} = {} · {}",
                        key.as_str(),
                        crate::config_cmd::format_effective_value(&obs),
                        Self::setting_cli_command_for_obs(key, &obs, next.as_deref())
                    ),
                    Style::new().fg(th().accent),
                )));
                lines.push(Line::from(Span::styled(
                    format!("    {}", setting_safety_note(key)),
                    muted,
                )));
                lines.len()
            };

        let general_keys: Vec<(usize, SettingKey)> = keys
            .iter()
            .enumerate()
            .filter(|(_, k)| {
                k.def().category == irlume_common::settings::SettingCategory::GeneralSecurity
            })
            .map(|(i, &k)| (i, k))
            .collect();
        let perf_keys: Vec<(usize, SettingKey)> = keys
            .iter()
            .enumerate()
            .filter(|(_, k)| {
                k.def().category == irlume_common::settings::SettingCategory::PerformanceCache
            })
            .map(|(i, &k)| (i, k))
            .collect();

        let render_unified_group =
            |lines: &mut Vec<Line<'static>>,
             inline_targets: &mut Vec<PageTarget>,
             row_key_lines: &mut Vec<(usize, usize, Option<SettingKey>, usize)>,
             heading: &str,
             group_keys: &[(usize, SettingKey)],
             leading_blank: bool| {
                if group_keys.is_empty() {
                    return;
                }
                if leading_blank {
                    lines.push(Line::raw(""));
                }
                lines.push(section(heading));
                for &(idx, key) in group_keys {
                    let row = lines.len();
                    let is_sel = selected_key == Some(key);
                    let env_locked = (key == SettingKey::PrivilegedFaceConsent
                        && self.consent_override_active())
                        || (key == SettingKey::EnforceBiopolicy
                            && self.biopolicy_override_active());
                    let (line1, line2, ctrl_hits) =
                        self.build_unified_settings_row_pair(key, row_w, is_sel, env_locked, state);
                    lines.push(line1);
                    if !env_locked {
                        for (s, e, click) in ctrl_hits {
                            inline_targets.push(PageTarget {
                                line: row,
                                columns: Some((s, e)),
                                click,
                            });
                        }
                    }
                    inline_targets.push(PageTarget::whole(row, Click::SettingSelect(idx)));
                    let row2 = lines.len();
                    lines.push(line2);
                    inline_targets.push(PageTarget::whole(row2, Click::SettingSelect(idx)));
                    let mut end_line = lines.len();
                    if !wide && self.settings_details_expanded && is_sel {
                        end_line = push_narrow_inline_detail(lines, key);
                    }
                    row_key_lines.push((row, end_line, Some(key), idx));
                }
            };

        // Inference backend stays near the top on `All` and `Performance & Cache`.
        // On compact viewports (80x24 / 90x24) use a compact 4-line summary so
        // actionable settings below are immediately visible on screen entry.
        let compact_backend = compact_hdr && filter_q.is_none();
        if show_backend {
            if compact_backend {
                self.push_backend_preferences_compact(
                    &mut lines,
                    &mut page_actions,
                    usize::from(row_w),
                );
            } else {
                self.push_backend_preferences(&mut lines, &mut page_actions);
            }
        }

        render_unified_group(
            &mut lines,
            &mut inline_targets,
            &mut row_key_lines,
            "General & Security",
            &general_keys,
            !compact_backend,
        );
        render_unified_group(
            &mut lines,
            &mut inline_targets,
            &mut row_key_lines,
            "Performance & Cache",
            &perf_keys,
            !compact_backend || !general_keys.is_empty(),
        );

        if !extra_obs.is_empty() {
            let theme = th();
            lines.push(Line::raw(""));
            lines.push(section("Additional daemon settings (read-only)"));
            for (extra_i, obs) in extra_obs.iter().enumerate() {
                let idx = keys.len() + extra_i;
                let row = lines.len();
                let is_sel = idx == selected_idx;
                let row_bg =
                    (is_sel && theme.uses_surface_elevation()).then_some(theme.bg_selected);
                let val = crate::config_cmd::format_effective_value(obs);
                let (badge, color, bold) = source_badge_parts(obs.source);
                let mut badge_style = Style::new().fg(color);
                if bold {
                    badge_style = badge_style.add_modifier(Modifier::BOLD);
                }
                let mut key_style = if is_sel && !theme.uses_surface_elevation() {
                    theme.selected_style()
                } else {
                    Style::new().add_modifier(Modifier::BOLD)
                };
                let mut val_style = muted;
                if let Some(bg) = row_bg {
                    badge_style = badge_style.bg(bg);
                    key_style = key_style.fg(theme.fg_primary).bg(bg);
                    val_style = val_style.bg(bg);
                }
                let lead = if is_sel {
                    let mut st = Style::new().fg(theme.accent).add_modifier(Modifier::BOLD);
                    if let Some(bg) = row_bg {
                        st = st.bg(bg);
                    }
                    Span::styled(
                        if theme.uses_surface_elevation() {
                            "▎ "
                        } else {
                            "› "
                        },
                        st,
                    )
                } else {
                    Span::raw("  ")
                };
                let mut line = clip_line(
                    Line::from(vec![
                        lead,
                        Span::styled(obs.key.clone(), key_style),
                        Span::raw("  "),
                        Span::styled(badge, badge_style),
                        Span::styled(format!("  {val} (read-only)"), val_style),
                    ]),
                    usize::from(main_area.width),
                );
                if let Some(bg) = row_bg {
                    line = line.style(theme.surface_style(bg));
                }
                lines.push(line);
                inline_targets.push(PageTarget::whole(row, Click::SettingSelect(idx)));
                let mut end_line = lines.len();
                if !wide && self.settings_details_expanded && is_sel {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "    Detail: {} = {} · sudo irlume config get {}",
                            obs.key, val, obs.key
                        ),
                        Style::new().fg(theme.accent),
                    )));
                    lines.push(Line::from(Span::styled(
                        "    Reported by a newer daemon (read-only in this TUI).",
                        muted,
                    )));
                    end_line = lines.len();
                }
                row_key_lines.push((row, end_line, None, idx));
            }
        } else if filter_q.is_some() && keys.is_empty() && !show_backend {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "  No preferences match the active filter (press Esc to clear).",
                muted,
            )));
        }

        if filter_q.is_none() {
            lines.push(Line::raw(""));
            let mut pref_buttons = vec![
                widgets::ActionButton::secondary("o", "Sensor Policy"),
                widgets::ActionButton::secondary("c", "Readiness"),
            ];
            if !self.consent_override_active() {
                pref_buttons.push(widgets::ActionButton::secondary("p", "Confirmation"));
            }
            if !self.biopolicy_override_active() {
                pref_buttons.push(widgets::ActionButton::secondary("b", "Biopolicy"));
            }
            if selected_key == Some(SettingKey::GraceMs) {
                pref_buttons.push(widgets::ActionButton::secondary("e", "Custom Grace"));
            }
            pref_buttons.push(widgets::ActionButton::secondary("R", "Reset Defaults"));
            if self.restart_needed {
                pref_buttons.push(widgets::ActionButton::primary("x", "Restart irlumed"));
            }
            self.push_action_bar_lines(
                &mut lines,
                &mut inline_targets,
                &pref_buttons,
                row_w,
                2,
                false,
            );
            lines.push(Line::raw(""));
            lines.push(section("Match thresholds (read-only)"));
            lines.push(Line::from(Span::styled(
                "  Calibrated per modality (RGB/IR), auto-scaled by enrolled scan count.",
                muted,
            )));
        } else if selected_key == Some(SettingKey::GraceMs) {
            lines.push(Line::raw(""));
            self.push_action_bar_lines(
                &mut lines,
                &mut inline_targets,
                &[widgets::ActionButton::secondary("e", "Custom Grace")],
                row_w,
                2,
                false,
            );
        }

        let cur_dims = (main_area.width, main_area.height);
        let prev_dims = self.settings_last_area.replace(cur_dims);
        let geometry_changed = prev_dims != (0, 0) && prev_dims != cur_dims;
        let page_switched = self.page_view.get().0 != SC_SETTINGS;
        let want_reveal = self.settings_reveal.replace(false) || geometry_changed || page_switched;
        let reveal = if want_reveal {
            row_key_lines
                .iter()
                .find(|(_, _, _, idx)| *idx == selected_idx)
                .map(|(line_idx, end_idx, _, _)| {
                    let first = if selected_idx == 0
                        && !self.settings_details_expanded
                        && *end_idx <= usize::from(main_area.height)
                    {
                        0
                    } else {
                        *line_idx
                    };
                    let padded_end = if selected_idx > 0 || self.settings_details_expanded {
                        end_idx.saturating_add(1).min(lines.len())
                    } else {
                        *end_idx
                    };
                    first..padded_end
                })
                .or_else(|| (selected_idx == 0).then_some(0..1))
        } else {
            None
        };
        let mut targets = inline_targets;
        targets.extend(
            page_actions
                .into_iter()
                .map(|(row, key)| PageTarget::whole(row, Click::Key(key))),
        );
        let rendered_rects = self.draw_page_paragraph_rects(f, main_area, lines, &targets, reveal);

        // Map rendered editable setting lines (both the primary line and its
        // description line) into exact screen-space `setting_row_hits`
        // (tracking wrapped visual heights and scroll offsets).
        {
            self.settings_selected_primary_visible.set(false);
            let mut hits_ref = self.setting_row_hits.borrow_mut();
            for (line_idx, end_idx, key_opt, sel_idx) in row_key_lines {
                if let Some(key) = key_opt {
                    if selected_key == Some(key)
                        && rendered_rects.get(line_idx).is_some_and(Option::is_some)
                    {
                        self.settings_selected_primary_visible.set(true);
                    }
                    let row_end = line_idx.saturating_add(2).min(end_idx);
                    for rendered_line in line_idx..row_end {
                        if let Some(Some(rect)) = rendered_rects.get(rendered_line) {
                            hits_ref.push((*rect, key, sel_idx));
                        }
                    }
                }
            }
        }

        if let Some(insp) = inspector_area {
            self.draw_settings_inspector(f, insp, selected_key, selected_extra, false);
        }
    }

    /// Build a unified 2-line setting row pair matching Camera Controls' visual
    /// grammar (`▎ Label  [source / env locked] ... [ right-aligned control ]`
    /// + `  short description`) for all 7 Preferences keys.
    fn build_unified_settings_row_pair(
        &self,
        key: SettingKey,
        width: u16,
        is_selected: bool,
        env_locked: bool,
        pref_state: irlume_common::PreferencesState,
    ) -> (Line<'static>, Line<'static>, Vec<(u16, u16, Click)>) {
        let theme = th();
        let def = key.def();
        let obs = self.setting_observation(key);
        let row_bg = (is_selected && theme.uses_surface_elevation()).then_some(theme.bg_selected);
        let w = usize::from(width);
        let (ctrl_spans, ctrl_clicks, ctrl_w) = self.build_setting_control_widget_for_width(
            key,
            &obs,
            row_bg,
            Some(w.saturating_sub(14)),
        );
        let (badge_txt, badge_color, badge_bold) = if env_locked {
            ("[env locked]", theme.warn, true)
        } else {
            source_badge_parts(obs.source)
        };
        let mut badge_style = Style::new().fg(badge_color);
        if badge_bold {
            badge_style = badge_style.add_modifier(Modifier::BOLD);
        }
        if let Some(bg) = row_bg {
            badge_style = badge_style.bg(bg);
        }
        let restart_pill =
            (def.apply_mode == SettingApplyMode::RestartRequired).then_some("restart");
        let lead = if is_selected {
            let mut st = Style::new().fg(theme.accent).add_modifier(Modifier::BOLD);
            if let Some(bg) = row_bg {
                st = st.bg(bg);
            }
            Span::styled(
                if theme.uses_surface_elevation() {
                    "▎ "
                } else {
                    "› "
                },
                st,
            )
        } else {
            Span::raw("  ")
        };
        let badge_w = Line::raw(badge_txt).width() + 2;
        let restart_w = restart_pill.map_or(0, |r| r.len() + 2);
        let min_gap = usize::from(w > ctrl_w.saturating_add(2));
        let avail_left = w.saturating_sub(ctrl_w.saturating_add(2).saturating_add(min_gap));
        let show_badge = env_locked || avail_left >= 20 + badge_w;
        let show_restart = restart_pill.is_some() && avail_left >= 18 + badge_w + restart_w;
        let lbl_w = avail_left
            .saturating_sub(if show_badge { badge_w } else { 0 })
            .saturating_sub(if show_restart { restart_w } else { 0 })
            .max(avail_left.min(8));
        let mut lbl_style = if is_selected {
            if theme.uses_surface_elevation() {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                theme.selected_style()
            }
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        };
        if let Some(bg) = row_bg {
            lbl_style = lbl_style.fg(theme.fg_primary).bg(bg);
        }
        let mut spans = vec![
            lead,
            Span::styled(fit_columns(setting_label(key), lbl_w), lbl_style),
        ];
        if show_badge {
            let mut gap_style = Style::new();
            if let Some(bg) = row_bg {
                gap_style = gap_style.bg(bg);
            }
            spans.push(Span::styled("  ", gap_style));
            spans.push(Span::styled(badge_txt, badge_style));
        }
        if show_restart {
            if let Some(pill) = restart_pill {
                let mut st = Style::new().fg(theme.warn);
                let mut gap_style = Style::new();
                if let Some(bg) = row_bg {
                    st = st.bg(bg);
                    gap_style = gap_style.bg(bg);
                }
                spans.push(Span::styled("  ", gap_style));
                spans.push(Span::styled(pill, st));
            }
        }
        let left_w: usize = spans.iter().map(Span::width).sum();
        let pad = w.saturating_sub(left_w.saturating_add(ctrl_w));
        let ctrl_start = left_w.saturating_add(pad) as u16;
        if pad > 0 {
            let mut pad_style = Style::new();
            if let Some(bg) = row_bg {
                pad_style = pad_style.bg(bg);
            }
            spans.push(Span::styled(" ".repeat(pad), pad_style));
        }
        spans.extend(ctrl_spans);

        let mut line1 = clip_line(Line::from(spans), w);
        if let Some(bg) = row_bg {
            line1 = line1.style(theme.surface_style(bg));
        }

        // Line 2: concise subtitle matching Camera Controls' 2-line row rhythm,
        // surfacing live state notes (env-locked notice or policy state).
        let sub_text = match key {
            SettingKey::FaceSensorPolicy => {
                crate::sensor_policy::state_label(pref_state.face_sensor_policy).to_string()
            }
            SettingKey::PrivilegedFaceConsent => {
                let mode = match pref_state.privileged_face_consent {
                    Some(true) => "required",
                    Some(false) => "hands-free",
                    None => "unknown",
                };
                if env_locked {
                    if pref_state.consent_overridden && self.source_usable(Source::Preferences) {
                        format!("Daemon environment override: privileged {mode}")
                    } else {
                        format!("Local environment override (daemon: privileged {mode})")
                    }
                } else {
                    match pref_state.privileged_face_consent {
                        Some(true) => {
                            "Confirmation required (pam_irlume and irlumed must agree)".to_string()
                        }
                        Some(false) => {
                            "Hands-free privileged (pam_irlume and irlumed must agree)".to_string()
                        }
                        None => {
                            "Require confirmation (pam_irlume and irlumed must agree)".to_string()
                        }
                    }
                }
            }
            SettingKey::EnforceBiopolicy => {
                if env_locked {
                    if pref_state.biopolicy_overridden && self.source_usable(Source::Preferences) {
                        let tag = match pref_state.enforce_biopolicy {
                            Some(true) => " (ENFORCING)",
                            Some(false) => " (OFF)",
                            None => "",
                        };
                        format!("Daemon environment override controls biopolicy{tag}")
                    } else {
                        match pref_state.enforce_biopolicy {
                            Some(true) => {
                                "Local environment override (daemon: ENFORCING)".to_string()
                            }
                            Some(false) => "Local environment override (daemon: OFF)".to_string(),
                            None => "Local environment override".to_string(),
                        }
                    }
                } else {
                    match pref_state.enforce_biopolicy {
                        Some(true) => "ENFORCING: restricts keyring release to login/elevation; password stays available".to_string(),
                        Some(false) => "OFF: all wired surfaces may verify; password stays available".to_string(),
                        None => "Restrict keyring release to login/elevation; password stays available".to_string(),
                    }
                }
            }
            _ => setting_short_desc(key).to_string(),
        };
        let lead2 = if is_selected && theme.uses_surface_elevation() {
            let mut st = Style::new().fg(theme.accent);
            if let Some(bg) = row_bg {
                st = st.bg(bg);
            }
            Span::styled("▎ ", st)
        } else {
            let mut st = Style::new();
            if let Some(bg) = row_bg {
                st = st.bg(bg);
            }
            Span::styled("  ", st)
        };
        let mut sub_style = if env_locked {
            Style::new().fg(theme.warn)
        } else {
            theme.muted_style()
        };
        if let Some(bg) = row_bg {
            sub_style = sub_style.bg(bg);
        }
        let fitted_sub = fit_columns(&sub_text, w.saturating_sub(2));
        let mut line2 = clip_line(
            Line::from(vec![lead2, Span::styled(fitted_sub, sub_style)]),
            w,
        );
        if let Some(bg) = row_bg {
            line2 = line2.style(theme.surface_style(bg));
        }

        let clicks = ctrl_clicks
            .into_iter()
            .filter_map(|(s, e, c)| {
                let start = ctrl_start.saturating_add(s);
                let end = ctrl_start.saturating_add(e);
                (end <= width && end > start).then_some((start, end, c))
            })
            .collect();
        (line1, line2, clicks)
    }

    /// Elevated shadow modal for the `Ctrl+K` Command Palette (delegates to the
    /// Wave 3 fuzzy categorized Command Palette renderer).
    pub(in crate::tui) fn draw_command_palette(&self, f: &mut Frame) {
        self.draw_command_palette_upgraded(f);
    }

    /// Elevated floating shadow Context Menu anchored near a right-clicked setting row.
    pub(in crate::tui) fn draw_context_menu(&self, f: &mut Frame) {
        let Some(menu) = self.context_menu else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let max_w = bounds.width.saturating_sub(2).max(1);
        let max_h = bounds.height.saturating_sub(1).max(3).min(bounds.height);
        let item_count = Self::context_menu_item_count(menu.key);
        let width: u16 = 34u16.min(max_w);
        let height: u16 = u16::try_from(item_count + 2).unwrap_or(6).min(max_h);
        if width < 6 || height < 3 {
            // Keep outside-click dismissal functional even in an undersized viewport.
            self.overlay_rect.set(Some(Rect::default()));
            return;
        }
        let max_x = bounds
            .right()
            .saturating_sub(width.saturating_add(2))
            .max(bounds.x);
        let max_y = bounds
            .bottom()
            .saturating_sub(height.saturating_add(1))
            .max(bounds.y);
        let rect = Rect::new(
            menu.anchor_x.clamp(bounds.x, max_x),
            menu.anchor_y.clamp(bounds.y, max_y),
            width,
            height,
        );
        self.overlay_rect.set(Some(rect));
        f.render_widget(Clear, rect);

        let theme = th();
        let close_rect = Self::corner_close_rect(rect);
        let close_style = if close_rect.is_some_and(|r| self.is_hovered(r)) {
            button_hover_style()
        } else {
            theme.muted_style()
        };
        let title_budget =
            usize::from(width.saturating_sub(if close_rect.is_some() { 9 } else { 4 }));
        let title = format!(" {} ", clip_columns(menu.key.as_str(), title_budget));
        let mut block = Block::bordered()
            .border_type(theme.border_type())
            .title(title)
            .border_style(theme.active_border_style())
            .shadow(theme.modal_shadow());
        if close_rect.is_some() {
            block = block.title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned());
        }
        if theme.uses_surface_elevation() {
            block = block.style(theme.card_surface_style());
        }
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }

        let mut labels: Vec<&str> = CONTEXT_MENU_LABELS.to_vec();
        if menu.key == SettingKey::GraceMs {
            labels.push("Enter custom ms (0..=60000)…");
        }
        for (idx, label) in labels.iter().enumerate().take(usize::from(inner.height)) {
            let row_rect = Rect::new(inner.x, inner.y.saturating_add(idx as u16), inner.width, 1);
            let hovered = self.is_hovered(row_rect);
            let style = if idx == menu.selected {
                list_selection_style()
            } else if hovered {
                hover_style()
            } else {
                theme.card_surface_style()
            };
            let prefix = if idx == menu.selected {
                if theme.uses_surface_elevation() {
                    "▎ "
                } else {
                    "› "
                }
            } else {
                "  "
            };
            let text = fit_columns(&format!("{prefix}{label}"), usize::from(inner.width));
            f.render_widget(Paragraph::new(text).style(style), row_rect);
            self.hit(row_rect, Click::ContextMenuItem(idx));
        }
    }

    pub(in crate::tui) fn any_overlay_open(&self) -> bool {
        self.dialog_open()
            || self.more_actions.is_some()
            || self.sections.is_some()
            || self.activity_history_open
            || self.palette.is_some()
            || self.context_menu.is_some()
            || self.page_context_menu.is_some()
            || self.active_sheet_open()
    }
}

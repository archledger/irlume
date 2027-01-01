// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Read-only V4L2 RGB control snapshot for `IRLUME_LOG=debug` and diagnostics.
//!
//! Queries the seven tuned RGB V4L2 controls via read-only
//! `VIDIOC_QUERY_EXT_CTRL` and `VIDIOC_G_EXT_CTRLS` without ever writing a
//! control. Callers on the session hot path go through
//! `log_rgb_control_snapshot_with_policy`, which short-circuits immediately when
//! `irlume_common::dbglog::on()` is false so default-off runs issue zero V4L2
//! ioctls and perform zero heap allocations; when debug logging is active, it
//! also appends read-only `V4L2_CID_SHARPNESS` (`"sharpness"`) if advertised
//! without altering the 7-control Machine API snapshot returned by
//! `probe_rgb_controls` and `probe_rgb_control_diagnostics`.

#![forbid(unsafe_code)]

/// V4L2 control classification captured in a read-only RGB control snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbControlKind {
    /// Signed 32-bit or 64-bit integer control (`V4L2_CTRL_TYPE_INTEGER[64]`).
    Integer,
    /// Boolean control (`V4L2_CTRL_TYPE_BOOLEAN`), formatted as `0` or `1`.
    Boolean,
    /// Menu or integer-menu control (`V4L2_CTRL_TYPE_[INTEGER_]MENU`).
    Menu,
    /// Any other V4L2 control type identifier reported by the driver.
    Other(u32),
}

impl RgbControlKind {
    /// Classify a raw `v4l2_query_ext_ctrl.type_` constant.
    #[must_use]
    pub const fn from_v4l2_type(ctrl_type: u32) -> Self {
        use v4l::v4l_sys as raw;

        match ctrl_type {
            raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER
            | raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER64 => Self::Integer,
            raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN => Self::Boolean,
            raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU
            | raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER_MENU => Self::Menu,
            other => Self::Other(other),
        }
    }

    /// Return the share-safe symbolic Machine API label for this control type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Boolean => "boolean",
            Self::Menu => "menu",
            Self::Other(_) => "other",
        }
    }
}

/// Read-only snapshot of one RGB V4L2 control (tuned Machine API set or
/// debug-only read-only sharpness metadata).
///
/// Share-safe by construction: contains only static control keys, numeric
/// bounds/values, and V4L2 control flag bits (never device paths, driver name
/// strings, or serial numbers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbControlSnapshotEntry {
    /// V4L2 control identifier (`V4L2_CID_*`).
    pub id: u32,
    /// Short share-safe identifier key (for example `"blc"` or `"ae_prio"`).
    pub key: &'static str,
    /// Control type reported by `VIDIOC_QUERY_EXT_CTRL`.
    pub kind: RgbControlKind,
    /// Current control value (`0`/`1` for booleans), or `None` when unreadable.
    pub current: Option<i64>,
    /// Driver-advertised default value (`v4l2_query_ext_ctrl.default_value`).
    pub default: i64,
    /// Inclusive lower bound (`v4l2_query_ext_ctrl.minimum`).
    pub minimum: i64,
    /// Inclusive upper bound (`v4l2_query_ext_ctrl.maximum`).
    pub maximum: i64,
    /// Step size (`v4l2_query_ext_ctrl.step`).
    pub step: u64,
    /// Raw `V4L2_CTRL_FLAG_*` bitmask from `VIDIOC_QUERY_EXT_CTRL`.
    pub flags: u32,
}

#[derive(Debug, Clone, Copy)]
struct ControlSpec {
    id: u32,
    key: &'static str,
}

/// Ordered list of the seven RGB V4L2 controls tuned during RGB sessions.
const RGB_SNAPSHOT_CONTROLS: [ControlSpec; 7] = [
    ControlSpec {
        id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
        key: "blc",
    },
    ControlSpec {
        id: crate::V4L2_CID_EXPOSURE_AUTO,
        key: "ae",
    },
    ControlSpec {
        id: crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
        key: "ae_prio",
    },
    ControlSpec {
        id: crate::V4L2_CID_POWER_LINE_FREQUENCY,
        key: "plf",
    },
    ControlSpec {
        id: crate::V4L2_CID_AUTO_WHITE_BALANCE,
        key: "awb",
    },
    ControlSpec {
        id: crate::V4L2_CID_FOCUS_AUTO,
        key: "af",
    },
    ControlSpec {
        id: crate::V4L2_CID_ZOOM_ABSOLUTE,
        key: "zoom",
    },
];

/// Debug-only read-only sharpness control appended by
/// `log_rgb_control_snapshot_with_policy` when `IRLUME_LOG=debug` is enabled.
/// Kept out of `RGB_SNAPSHOT_CONTROLS` so the closed 7-key Machine API schema
/// remains unchanged.
const RGB_DEBUG_SHARPNESS_CONTROL: ControlSpec = ControlSpec {
    id: crate::V4L2_CID_SHARPNESS,
    key: "sharpness",
};

/// Safe projection of `v4l2_query_ext_ctrl` for transport-injectable probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawControlQuery {
    id: u32,
    ctrl_type: u32,
    minimum: i64,
    maximum: i64,
    step: u64,
    default_value: i64,
    flags: u32,
    name_safe_utf8: bool,
}

/// Verify that `v4l2_query_ext_ctrl.name` contains a NUL terminator and valid
/// UTF-8 before calling `v4l::Device::control`, whose internal `Description`
/// conversion unwraps `CStr::to_str`.
fn query_name_is_safe_utf8(name: &[std::os::raw::c_char]) -> bool {
    let mut bytes = [0u8; 32];
    let mut nul_pos = None;
    for (i, &ch) in name.iter().take(bytes.len()).enumerate() {
        let byte = ch.to_ne_bytes()[0];
        if byte == 0 {
            nul_pos = Some(i);
            break;
        }
        bytes[i] = byte;
    }
    nul_pos.is_some_and(|len| std::str::from_utf8(&bytes[..len]).is_ok())
}

fn raw_query_from_v4l2(query: &v4l::v4l_sys::v4l2_query_ext_ctrl) -> RawControlQuery {
    RawControlQuery {
        id: query.id,
        ctrl_type: query.type_,
        minimum: query.minimum,
        maximum: query.maximum,
        step: query.step,
        default_value: query.default_value,
        flags: query.flags,
        name_safe_utf8: query_name_is_safe_utf8(&query.name),
    }
}

/// Guard `v4l::Device::control` against panicking on unknown control types or
/// malformed driver names and skip guaranteed-unreadable controls.
fn can_safely_read_value(query: &RawControlQuery) -> bool {
    use v4l::v4l_sys as raw;

    let unreadable_flags = raw::V4L2_CTRL_FLAG_DISABLED
        | raw::V4L2_CTRL_FLAG_WRITE_ONLY
        | raw::V4L2_CTRL_FLAG_HAS_PAYLOAD;
    let v4l_supported_type = matches!(
        query.ctrl_type,
        raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER
            | raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER64
            | raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN
            | raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU
    );
    query.name_safe_utf8 && v4l_supported_type && (query.flags & unreadable_flags) == 0
}

fn control_value_to_i64(ctrl: &v4l::control::Control) -> Option<i64> {
    match ctrl.value {
        v4l::control::Value::Integer(val) => Some(val),
        v4l::control::Value::Boolean(val) => Some(i64::from(val)),
        _ => None,
    }
}

fn probe_control_spec_with(
    spec: ControlSpec,
    query: &mut impl FnMut(u32) -> std::io::Result<RawControlQuery>,
    read: &mut impl FnMut(u32) -> std::io::Result<v4l::control::Control>,
) -> Option<RgbControlSnapshotEntry> {
    let meta = query(spec.id).ok()?;
    if meta.id != spec.id {
        return None;
    }
    let current = if can_safely_read_value(&meta) {
        read(spec.id).ok().as_ref().and_then(control_value_to_i64)
    } else {
        None
    };
    Some(RgbControlSnapshotEntry {
        id: spec.id,
        key: spec.key,
        kind: RgbControlKind::from_v4l2_type(meta.ctrl_type),
        current,
        default: meta.default_value,
        minimum: meta.minimum,
        maximum: meta.maximum,
        step: meta.step,
        flags: meta.flags,
    })
}

fn probe_rgb_controls_filtered_with(
    include_blc: bool,
    mut query: impl FnMut(u32) -> std::io::Result<RawControlQuery>,
    mut read: impl FnMut(u32) -> std::io::Result<v4l::control::Control>,
) -> Vec<RgbControlSnapshotEntry> {
    let mut entries = Vec::with_capacity(RGB_SNAPSHOT_CONTROLS.len());
    for spec in RGB_SNAPSHOT_CONTROLS {
        if !include_blc && spec.id == crate::V4L2_CID_BACKLIGHT_COMPENSATION {
            continue;
        }
        if let Some(entry) = probe_control_spec_with(spec, &mut query, &mut read) {
            entries.push(entry);
        }
    }
    entries
}

fn probe_rgb_sharpness_with(
    mut query: impl FnMut(u32) -> std::io::Result<RawControlQuery>,
    mut read: impl FnMut(u32) -> std::io::Result<v4l::control::Control>,
) -> Option<RgbControlSnapshotEntry> {
    probe_control_spec_with(RGB_DEBUG_SHARPNESS_CONTROL, &mut query, &mut read)
}

fn probe_rgb_controls_with(
    query: impl FnMut(u32) -> std::io::Result<RawControlQuery>,
    read: impl FnMut(u32) -> std::io::Result<v4l::control::Control>,
) -> Vec<RgbControlSnapshotEntry> {
    probe_rgb_controls_filtered_with(true, query, read)
}

/// Probe the seven tuned RGB V4L2 controls on an already-opened capture device
/// using read-only `VIDIOC_QUERY_EXT_CTRL` and `VIDIOC_G_EXT_CTRLS` ioctls.
///
/// Performs zero control writes. Controls not advertised by the driver are
/// omitted from the returned vector.
#[must_use]
pub fn probe_rgb_controls(dev: &v4l::Device) -> Vec<RgbControlSnapshotEntry> {
    probe_rgb_controls_with(
        |id| crate::query_v4l2_ext_ctrl(dev, id).map(|q| raw_query_from_v4l2(&q)),
        |id| crate::read_v4l2_ext_ctrl(dev, id),
    )
}

pub(crate) fn probe_rgb_controls_without_blc(dev: &v4l::Device) -> Vec<RgbControlSnapshotEntry> {
    probe_rgb_controls_filtered_with(
        false,
        |id| crate::query_v4l2_ext_ctrl(dev, id).map(|q| raw_query_from_v4l2(&q)),
        |id| crate::read_v4l2_ext_ctrl(dev, id),
    )
}

fn probe_rgb_sharpness(dev: &v4l::Device) -> Option<RgbControlSnapshotEntry> {
    probe_rgb_sharpness_with(
        |id| crate::query_v4l2_ext_ctrl(dev, id).map(|q| raw_query_from_v4l2(&q)),
        |id| crate::read_v4l2_ext_ctrl(dev, id),
    )
}

/// Write-blocking or diagnostic V4L2 control flags rendered in `flags=...`.
///
/// Advisory UI/notification flags (`UPDATE`, `SLIDER`, `VOLATILE`) are
/// preserved on [`RgbControlSnapshotEntry::flags`] but omitted from compact
/// summaries and wire diagnostics so ordinary UVC controls stay quiet.
const SNAPSHOT_FLAG_LABELS: [(u32, &str); 6] = [
    (v4l::v4l_sys::V4L2_CTRL_FLAG_DISABLED, "disabled"),
    (v4l::v4l_sys::V4L2_CTRL_FLAG_GRABBED, "grabbed"),
    (v4l::v4l_sys::V4L2_CTRL_FLAG_READ_ONLY, "ro"),
    (v4l::v4l_sys::V4L2_CTRL_FLAG_INACTIVE, "inactive"),
    (v4l::v4l_sys::V4L2_CTRL_FLAG_WRITE_ONLY, "wo"),
    (v4l::v4l_sys::V4L2_CTRL_FLAG_HAS_PAYLOAD, "payload"),
];

fn snapshot_flag_labels(flags: u32) -> impl Iterator<Item = &'static str> {
    SNAPSHOT_FLAG_LABELS
        .into_iter()
        .filter_map(move |(bit, label)| (flags & bit != 0).then_some(label))
}

impl RgbControlSnapshotEntry {
    /// Convert this snapshot entry into a share-safe Machine API wire record.
    ///
    /// Advisory UI/notification flags are stripped; only the symbolic flag
    /// names in `SNAPSHOT_FLAG_LABELS`, static control keys/kinds, and numeric
    /// values/bounds are retained.
    #[must_use]
    pub fn to_diagnostic(&self) -> irlume_common::RgbControlDiagnostic {
        irlume_common::RgbControlDiagnostic {
            key: self.key.to_owned(),
            kind: self.kind.as_str().to_owned(),
            current: self.current,
            default: self.default,
            minimum: self.minimum,
            maximum: self.maximum,
            step: self.step,
            flags: snapshot_flag_labels(self.flags)
                .map(str::to_owned)
                .collect(),
        }
    }
}

impl From<&RgbControlSnapshotEntry> for irlume_common::RgbControlDiagnostic {
    fn from(entry: &RgbControlSnapshotEntry) -> Self {
        entry.to_diagnostic()
    }
}

/// Convert read-only RGB control snapshot entries into share-safe Machine API
/// wire diagnostics.
#[must_use]
pub fn rgb_control_diagnostics(
    entries: &[RgbControlSnapshotEntry],
) -> Vec<irlume_common::RgbControlDiagnostic> {
    entries
        .iter()
        .map(RgbControlSnapshotEntry::to_diagnostic)
        .collect()
}

/// Format a read-only RGB control snapshot into a compact, share-safe summary.
///
/// Returns `"none"` when no controls were advertised. Never includes device
/// paths, driver strings, or serial numbers.
#[must_use]
pub fn format_rgb_control_snapshot(entries: &[RgbControlSnapshotEntry]) -> String {
    if entries.is_empty() {
        return String::from("none");
    }
    let diagnostics = rgb_control_diagnostics(entries);
    irlume_common::format_rgb_control_diagnostics(&diagnostics)
}

/// Probe the tuned RGB V4L2 controls on an already-opened [`crate::RgbCamera`]
/// for diagnostics reporting, verifying its lease endpoint first.
///
/// Performs strictly read-only `VIDIOC_QUERY_EXT_CTRL` and
/// `VIDIOC_G_EXT_CTRLS` ioctls and zero control writes. When the camera's
/// effective BLC policy is [`irlume_common::settings::RgbBlcPolicy::Keep`],
/// excludes `V4L2_CID_BACKLIGHT_COMPENSATION` so `Keep` issues zero BLC V4L2
/// ioctls (matching [`log_rgb_control_snapshot_with_policy`]). Returns `None`
/// if the camera's lease no longer covers its endpoint.
pub(crate) fn probe_rgb_control_diagnostics(
    cam: &crate::RgbCamera,
) -> Option<Vec<irlume_common::RgbControlDiagnostic>> {
    cam.lease.require_endpoint(&cam.device).ok()?;
    let entries = if cam.effective_rgb_blc_policy() == irlume_common::settings::RgbBlcPolicy::Keep {
        probe_rgb_controls_without_blc(&cam.dev)
    } else {
        probe_rgb_controls(&cam.dev)
    };
    Some(rgb_control_diagnostics(&entries))
}

/// Log a read-only pre-tune RGB control snapshot under `IRLUME_LOG=debug`,
/// honoring a single pre-resolved BLC policy (used by both production sessions
/// and diagnostic captures).
///
/// Short-circuits immediately when `irlume_common::dbglog::on()` is false so
/// default-off runs issue zero V4L2 ioctls and perform zero allocations.
/// When `policy` is `Keep` (from `rgb_blc=0`, explicit `rgb_blc_policy=keep`,
/// or a matched `cameras.d` schema-v3 `preferred_rgb_blc = "keep"`), excludes
/// `V4L2_CID_BACKLIGHT_COMPENSATION` so `Keep` issues zero BLC V4L2 ioctls
/// during RGB sessions even with debug logging enabled. When debug logging is
/// active, also appends read-only `V4L2_CID_SHARPNESS` (`"sharpness"`) if
/// advertised by the camera without altering Machine API control schemas.
pub(crate) fn log_rgb_control_snapshot_with_policy(
    cam: &crate::RgbCamera,
    policy: irlume_common::settings::RgbBlcPolicy,
) {
    if !irlume_common::dbglog::on() {
        return;
    }
    if cam.lease.require_endpoint(&cam.device).is_err() {
        return;
    }
    let mut entries = if policy == irlume_common::settings::RgbBlcPolicy::Keep {
        probe_rgb_controls_without_blc(&cam.dev)
    } else {
        probe_rgb_controls(&cam.dev)
    };
    if let Some(sharpness) = probe_rgb_sharpness(&cam.dev) {
        entries.push(sharpness);
    }
    let summary = format_rgb_control_snapshot(&entries);
    irlume_common::dlog!(
        "{}: rgb controls (pre-tune): {summary}",
        crate::camera_text(&cam.device)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use v4l::v4l_sys as raw;

    fn raw_query(
        id: u32,
        ctrl_type: u32,
        minimum: i64,
        maximum: i64,
        step: u64,
        default_value: i64,
        flags: u32,
    ) -> RawControlQuery {
        RawControlQuery {
            id,
            ctrl_type,
            minimum,
            maximum,
            step,
            default_value,
            flags,
            name_safe_utf8: true,
        }
    }

    #[test]
    fn format_empty_snapshot_returns_none() {
        assert_eq!(format_rgb_control_snapshot(&[]), "none");
    }

    #[test]
    fn probe_and_format_typical_rgb_controls() {
        let entries = probe_rgb_controls_with(
            |id| match id {
                crate::V4L2_CID_BACKLIGHT_COMPENSATION => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    2,
                    1,
                    1,
                    raw::V4L2_CTRL_FLAG_SLIDER,
                )),
                crate::V4L2_CID_EXPOSURE_AUTO => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU,
                    0,
                    3,
                    1,
                    3,
                    raw::V4L2_CTRL_FLAG_UPDATE,
                )),
                crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN,
                    0,
                    1,
                    1,
                    0,
                    0,
                )),
                crate::V4L2_CID_POWER_LINE_FREQUENCY => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU,
                    0,
                    2,
                    1,
                    1,
                    0,
                )),
                crate::V4L2_CID_AUTO_WHITE_BALANCE => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN,
                    0,
                    0,
                    0,
                    1,
                    raw::V4L2_CTRL_FLAG_UPDATE,
                )),
                // Focus auto and zoom absent on this camera.
                _ => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            },
            |id| {
                let value = match id {
                    crate::V4L2_CID_BACKLIGHT_COMPENSATION => v4l::control::Value::Integer(1),
                    crate::V4L2_CID_EXPOSURE_AUTO => v4l::control::Value::Integer(3),
                    crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY => v4l::control::Value::Boolean(true),
                    crate::V4L2_CID_POWER_LINE_FREQUENCY => v4l::control::Value::Integer(1),
                    crate::V4L2_CID_AUTO_WHITE_BALANCE => v4l::control::Value::Boolean(true),
                    other => panic!("unexpected read for absent control {other:#x}"),
                };
                Ok(v4l::control::Control { id, value })
            },
        );

        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].kind, RgbControlKind::Integer);
        assert_eq!(entries[0].flags, raw::V4L2_CTRL_FLAG_SLIDER);
        assert_eq!(entries[1].kind, RgbControlKind::Menu);
        assert_eq!(entries[2].kind, RgbControlKind::Boolean);
        assert_eq!(entries[2].current, Some(1));
        assert_eq!(
            format_rgb_control_snapshot(&entries),
            "blc=1(def=1,0..=2) ae=3(def=3,0..=3) ae_prio=1(def=0,0..=1) plf=1(def=1,0..=2) awb=1(def=1)"
        );
    }

    #[test]
    fn probe_and_format_flags_step_and_unreadable_controls() {
        let mut reads = Vec::new();
        let entries = probe_rgb_controls_with(
            |id| match id {
                crate::V4L2_CID_BACKLIGHT_COMPENSATION => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    2,
                    1,
                    0,
                    raw::V4L2_CTRL_FLAG_READ_ONLY,
                )),
                crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN,
                    0,
                    1,
                    1,
                    0,
                    raw::V4L2_CTRL_FLAG_INACTIVE,
                )),
                crate::V4L2_CID_FOCUS_AUTO => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN,
                    0,
                    1,
                    1,
                    1,
                    raw::V4L2_CTRL_FLAG_DISABLED | raw::V4L2_CTRL_FLAG_GRABBED,
                )),
                crate::V4L2_CID_ZOOM_ABSOLUTE => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    100,
                    500,
                    10,
                    100,
                    raw::V4L2_CTRL_FLAG_GRABBED,
                )),
                _ => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            },
            |id| {
                reads.push(id);
                match id {
                    crate::V4L2_CID_BACKLIGHT_COMPENSATION => Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::Integer(1),
                    }),
                    crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY => Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::Boolean(false),
                    }),
                    crate::V4L2_CID_ZOOM_ABSOLUTE => Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::Integer(200),
                    }),
                    other => panic!("disabled control {other:#x} must not be read"),
                }
            },
        );

        assert_eq!(
            reads,
            vec![
                crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                crate::V4L2_CID_EXPOSURE_AUTO_PRIORITY,
                crate::V4L2_CID_ZOOM_ABSOLUTE,
            ]
        );
        assert_eq!(
            format_rgb_control_snapshot(&entries),
            "blc=1(def=0,0..=2,flags=ro) ae_prio=0(def=0,0..=1,flags=inactive) af=?(def=1,0..=1,flags=disabled|grabbed) zoom=200(def=100,100..=500,step=10,flags=grabbed)"
        );
    }

    #[test]
    fn probe_guards_against_mismatched_id_bad_utf8_and_non_numeric_values() {
        let mut reads = Vec::new();
        let entries = probe_rgb_controls_with(
            |id| match id {
                // Driver returned wrong control id: must be ignored.
                crate::V4L2_CID_BACKLIGHT_COMPENSATION => Ok(raw_query(
                    crate::V4L2_CID_PRIVACY,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    2,
                    1,
                    0,
                    0,
                )),
                // Malformed non-UTF-8 name: must skip v4l::Device::control read.
                crate::V4L2_CID_EXPOSURE_AUTO => Ok(RawControlQuery {
                    id,
                    ctrl_type: raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU,
                    minimum: 0,
                    maximum: 3,
                    step: 1,
                    default_value: 3,
                    flags: 0,
                    name_safe_utf8: false,
                }),
                // Write-only or payload-backed controls must not be read.
                crate::V4L2_CID_POWER_LINE_FREQUENCY => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU,
                    0,
                    3,
                    1,
                    3,
                    raw::V4L2_CTRL_FLAG_WRITE_ONLY,
                )),
                // Read returns string payload: never logged, becomes None.
                crate::V4L2_CID_AUTO_WHITE_BALANCE => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN,
                    0,
                    1,
                    1,
                    1,
                    0,
                )),
                // Read fails with EIO: becomes None.
                crate::V4L2_CID_ZOOM_ABSOLUTE => Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    0,
                    1,
                    0,
                    0,
                )),
                _ => Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            },
            |id| {
                reads.push(id);
                match id {
                    crate::V4L2_CID_AUTO_WHITE_BALANCE => Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::String(String::from("SENSITIVE-SERIAL")),
                    }),
                    crate::V4L2_CID_ZOOM_ABSOLUTE => {
                        Err(std::io::Error::from_raw_os_error(libc::EIO))
                    }
                    other => panic!("unsafe or unreadable control {other:#x} must not be read"),
                }
            },
        );

        assert_eq!(
            reads,
            vec![
                crate::V4L2_CID_AUTO_WHITE_BALANCE,
                crate::V4L2_CID_ZOOM_ABSOLUTE,
            ]
        );
        let formatted = format_rgb_control_snapshot(&entries);
        assert!(!formatted.contains("SENSITIVE-SERIAL"));
        assert_eq!(
            formatted,
            "ae=?(def=3,0..=3) plf=?(def=3,0..=3,flags=wo) awb=?(def=1,0..=1) zoom=?(def=0,0..=0)"
        );
    }

    #[test]
    fn query_name_utf8_guard_rejects_unterminated_and_invalid_utf8() {
        let mut ok = [0 as std::os::raw::c_char; 32];
        for (slot, byte) in ok.iter_mut().zip(b"Backlight Compensation\0") {
            *slot = *byte as std::os::raw::c_char;
        }
        assert!(query_name_is_safe_utf8(&ok));

        let unterminated = [b'A' as std::os::raw::c_char; 32];
        assert!(!query_name_is_safe_utf8(&unterminated));

        let mut bad_utf8 = [0 as std::os::raw::c_char; 32];
        bad_utf8[0] = 0xffu8 as std::os::raw::c_char;
        bad_utf8[1] = 0;
        assert!(!query_name_is_safe_utf8(&bad_utf8));
    }

    #[test]
    fn control_kind_classification_covers_all_v4l2_types() {
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER),
            RgbControlKind::Integer
        );
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER64),
            RgbControlKind::Integer
        );
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BOOLEAN),
            RgbControlKind::Boolean
        );
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_MENU),
            RgbControlKind::Menu
        );
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER_MENU),
            RgbControlKind::Menu
        );
        assert_eq!(
            RgbControlKind::from_v4l2_type(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BUTTON),
            RgbControlKind::Other(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BUTTON)
        );
        assert_eq!(RgbControlKind::Integer.as_str(), "integer");
        assert_eq!(RgbControlKind::Boolean.as_str(), "boolean");
        assert_eq!(RgbControlKind::Menu.as_str(), "menu");
        assert_eq!(RgbControlKind::Other(99).as_str(), "other");
    }

    #[test]
    fn snapshot_to_diagnostic_conversion_strips_advisory_flags_and_matches_formatter() {
        let entries = vec![
            RgbControlSnapshotEntry {
                id: crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                key: "blc",
                kind: RgbControlKind::Integer,
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: raw::V4L2_CTRL_FLAG_SLIDER
                    | raw::V4L2_CTRL_FLAG_UPDATE
                    | raw::V4L2_CTRL_FLAG_VOLATILE,
            },
            RgbControlSnapshotEntry {
                id: crate::V4L2_CID_FOCUS_AUTO,
                key: "af",
                kind: RgbControlKind::Boolean,
                current: None,
                default: 1,
                minimum: 0,
                maximum: 1,
                step: 1,
                flags: raw::V4L2_CTRL_FLAG_DISABLED
                    | raw::V4L2_CTRL_FLAG_GRABBED
                    | raw::V4L2_CTRL_FLAG_READ_ONLY
                    | raw::V4L2_CTRL_FLAG_INACTIVE
                    | raw::V4L2_CTRL_FLAG_WRITE_ONLY
                    | raw::V4L2_CTRL_FLAG_HAS_PAYLOAD
                    | raw::V4L2_CTRL_FLAG_UPDATE,
            },
            RgbControlSnapshotEntry {
                id: crate::V4L2_CID_ZOOM_ABSOLUTE,
                key: "zoom",
                kind: RgbControlKind::Other(raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_BUTTON),
                current: None,
                default: 0,
                minimum: 0,
                maximum: 0,
                step: 0,
                flags: 0,
            },
        ];

        let diagnostics = rgb_control_diagnostics(&entries);
        assert_eq!(diagnostics.len(), 3);
        assert_eq!(
            diagnostics[0],
            irlume_common::RgbControlDiagnostic {
                key: "blc".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            }
        );
        assert_eq!(
            diagnostics[1],
            irlume_common::RgbControlDiagnostic {
                key: "af".into(),
                kind: "boolean".into(),
                current: None,
                default: 1,
                minimum: 0,
                maximum: 1,
                step: 1,
                flags: vec![
                    "disabled".into(),
                    "grabbed".into(),
                    "ro".into(),
                    "inactive".into(),
                    "wo".into(),
                    "payload".into(),
                ],
            }
        );
        assert_eq!(diagnostics[2].kind, "other");
        assert_eq!(
            irlume_common::RgbControlDiagnostic::from(&entries[0]),
            diagnostics[0]
        );
        assert_eq!(
            format_rgb_control_snapshot(&entries),
            irlume_common::format_rgb_control_diagnostics(&diagnostics)
        );
    }

    #[test]
    fn probe_without_blc_skips_backlight_compensation_completely() {
        let mut queried = Vec::new();
        let mut read_ids = Vec::new();
        let entries = probe_rgb_controls_filtered_with(
            false,
            |id| {
                queried.push(id);
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    2,
                    1,
                    1,
                    0,
                ))
            },
            |id| {
                read_ids.push(id);
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Integer(1),
                })
            },
        );
        assert!(
            !queried.contains(&crate::V4L2_CID_BACKLIGHT_COMPENSATION),
            "Keep pre-tune snapshot must never query V4L2_CID_BACKLIGHT_COMPENSATION: {queried:?}"
        );
        assert!(
            !read_ids.contains(&crate::V4L2_CID_BACKLIGHT_COMPENSATION),
            "Keep pre-tune snapshot must never read V4L2_CID_BACKLIGHT_COMPENSATION: {read_ids:?}"
        );
        assert_eq!(entries.len(), RGB_SNAPSHOT_CONTROLS.len() - 1);
        assert!(entries.iter().all(|e| e.key != "blc"));
    }

    #[test]
    fn probe_rgb_control_diagnostics_respects_keep_blc_policy() {
        let src = include_str!("rgb_controls.rs");
        let start = src
            .find("\npub(crate) fn probe_rgb_control_diagnostics(")
            .expect("probe_rgb_control_diagnostics");
        let end = src[start..]
            .find("\npub(crate) fn log_rgb_control_snapshot_with_policy(")
            .expect("end of probe_rgb_control_diagnostics");
        let body = &src[start..start + end];
        assert!(
            body.contains("effective_rgb_blc_policy()")
                && body.contains("RgbBlcPolicy::Keep")
                && body.contains("probe_rgb_controls_without_blc(&cam.dev)"),
            "probe_rgb_control_diagnostics must skip BLC queries under RgbBlcPolicy::Keep"
        );

        // Behavioral verification across all BLC policies: Keep issues zero
        // BLC queries/reads; Auto/Zero/Boost include BLC in diagnostics.
        for policy in [
            irlume_common::settings::RgbBlcPolicy::Keep,
            irlume_common::settings::RgbBlcPolicy::Auto,
            irlume_common::settings::RgbBlcPolicy::Zero,
            irlume_common::settings::RgbBlcPolicy::Boost,
        ] {
            let include_blc = policy != irlume_common::settings::RgbBlcPolicy::Keep;
            let mut queried = Vec::new();
            let entries = probe_rgb_controls_filtered_with(
                include_blc,
                |id| {
                    queried.push(id);
                    Ok(raw_query(
                        id,
                        raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                        0,
                        2,
                        1,
                        1,
                        0,
                    ))
                },
                |id| {
                    Ok(v4l::control::Control {
                        id,
                        value: v4l::control::Value::Integer(1),
                    })
                },
            );
            let diags = rgb_control_diagnostics(&entries);
            assert_eq!(
                queried.contains(&crate::V4L2_CID_BACKLIGHT_COMPENSATION),
                include_blc,
                "policy {policy:?}"
            );
            assert_eq!(
                diags.iter().any(|d| d.key == "blc"),
                include_blc,
                "policy {policy:?}"
            );
        }
    }

    #[test]
    fn machine_api_probe_never_queries_or_emits_sharpness() {
        let mut queried = Vec::new();
        let entries = probe_rgb_controls_with(
            |id| {
                queried.push(id);
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    0,
                ))
            },
            |id| {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Integer(2),
                })
            },
        );
        assert!(
            !queried.contains(&crate::V4L2_CID_SHARPNESS),
            "Machine API probe_rgb_controls must never query V4L2_CID_SHARPNESS: {queried:?}"
        );
        let diags = rgb_control_diagnostics(&entries);
        assert_eq!(diags.len(), RGB_SNAPSHOT_CONTROLS.len());
        assert!(diags.iter().all(|d| d.key != "sharpness"));
    }

    #[test]
    fn probe_rgb_sharpness_reads_valid_control_and_guards_errors() {
        assert_eq!(crate::V4L2_CID_SHARPNESS, 0x0098_091b);

        let valid = probe_rgb_sharpness_with(
            |id| {
                assert_eq!(id, crate::V4L2_CID_SHARPNESS);
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    raw::V4L2_CTRL_FLAG_SLIDER,
                ))
            },
            |id| {
                assert_eq!(id, crate::V4L2_CID_SHARPNESS);
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::Integer(3),
                })
            },
        )
        .expect("advertised sharpness control must produce an entry");
        assert_eq!(valid.key, "sharpness");
        assert_eq!(valid.current, Some(3));
        assert_eq!(
            format_rgb_control_snapshot(&[valid]),
            "sharpness=3(def=2,0..=7)"
        );

        // Absent control (EINVAL) omits sharpness cleanly.
        let absent = probe_rgb_sharpness_with(
            |_| Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
            |_| panic!("absent sharpness must not be read"),
        );
        assert!(absent.is_none());

        // Mismatched driver-returned control id is ignored.
        let mismatched = probe_rgb_sharpness_with(
            |_| {
                Ok(raw_query(
                    crate::V4L2_CID_BACKLIGHT_COMPENSATION,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    0,
                ))
            },
            |_| panic!("mismatched id must not be read"),
        );
        assert!(mismatched.is_none());

        // Bad UTF-8 name skips v4l::Device::control read safely and yields current: None.
        let bad_utf8 = probe_rgb_sharpness_with(
            |id| {
                Ok(RawControlQuery {
                    id,
                    ctrl_type: raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    minimum: 0,
                    maximum: 7,
                    step: 1,
                    default_value: 2,
                    flags: 0,
                    name_safe_utf8: false,
                })
            },
            |_| panic!("bad UTF-8 control must not be read"),
        )
        .expect("metadata still retained with current=None");
        assert_eq!(bad_utf8.current, None);
        assert_eq!(
            format_rgb_control_snapshot(&[bad_utf8]),
            "sharpness=?(def=2,0..=7)"
        );

        // Write-only sharpness skips read and records flags=wo.
        let write_only = probe_rgb_sharpness_with(
            |id| {
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    raw::V4L2_CTRL_FLAG_WRITE_ONLY,
                ))
            },
            |_| panic!("write-only control must not be read"),
        )
        .expect("write-only metadata retained");
        assert_eq!(
            format_rgb_control_snapshot(&[write_only]),
            "sharpness=?(def=2,0..=7,flags=wo)"
        );

        // Read EIO and non-numeric Value::String both degrade safely to current: None.
        let eio = probe_rgb_sharpness_with(
            |id| {
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    0,
                ))
            },
            |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
        )
        .expect("EIO metadata retained");
        assert_eq!(eio.current, None);
        assert_eq!(
            format_rgb_control_snapshot(&[eio]),
            "sharpness=?(def=2,0..=7)"
        );

        let string_val = probe_rgb_sharpness_with(
            |id| {
                Ok(raw_query(
                    id,
                    raw::v4l2_ctrl_type_V4L2_CTRL_TYPE_INTEGER,
                    0,
                    7,
                    1,
                    2,
                    0,
                ))
            },
            |id| {
                Ok(v4l::control::Control {
                    id,
                    value: v4l::control::Value::String(String::from("SENSITIVE-STRING")),
                })
            },
        )
        .expect("string-payload metadata retained");
        assert_eq!(string_val.current, None);
        let formatted = format_rgb_control_snapshot(&[string_val]);
        assert!(!formatted.contains("SENSITIVE-STRING"));
        assert_eq!(formatted, "sharpness=?(def=2,0..=7)");
    }
}

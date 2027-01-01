// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Read-only V4L2 camera mount orientation and sensor rotation correction.
//!
//! Queries `V4L2_CID_CAMERA_ORIENTATION` (`0x009a_0922`) and
//! `V4L2_CID_CAMERA_SENSOR_ROTATION` (`0x009a_0923`) via
//! `VIDIOC_QUERY_EXT_CTRL` / `VIDIOC_G_EXT_CTRLS` (`v4l::Device::control`) on
//! the open capture descriptor (ADR-0029 section 1). The kernel documents
//! `VIDIOC_G_CTRL` for user controls; both IDs belong to the camera class.
//!
//! Per the Linux kernel V4L2 specification, `V4L2_CID_CAMERA_SENSOR_ROTATION`
//! reports the counter-clockwise (CCW) rotation correction in degrees to apply
//! to captured frames to bring them upright. Normalized bounding boxes derived
//! from rotated frames are mapped back to raw sensor coordinates via
//! [`SensorRotation::unrotate_norm_bbox_to_sensor`] before computing hardware
//! UVC 1.50 Face-AE ROI coordinates (ADR-0048).

use v4l::control::{Control, Value};

/// `V4L2_CID_CAMERA_ORIENTATION` (`V4L2_CID_CAMERA_CLASS_BASE + 34`).
pub const V4L2_CID_CAMERA_ORIENTATION: u32 = 0x009a_0922;
/// `V4L2_CID_CAMERA_SENSOR_ROTATION` (`V4L2_CID_CAMERA_CLASS_BASE + 35`).
pub const V4L2_CID_CAMERA_SENSOR_ROTATION: u32 = 0x009a_0923;

/// `V4L2_CAMERA_ORIENTATION_FRONT` (faces the user).
pub const V4L2_CAMERA_ORIENTATION_FRONT: i64 = 0;
/// `V4L2_CAMERA_ORIENTATION_BACK` (faces away from the user).
pub const V4L2_CAMERA_ORIENTATION_BACK: i64 = 1;
/// `V4L2_CAMERA_ORIENTATION_EXTERNAL` (independent/detachable camera).
pub const V4L2_CAMERA_ORIENTATION_EXTERNAL: i64 = 2;

/// Physical camera mounting orientation reported by `V4L2_CID_CAMERA_ORIENTATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CameraOrientation {
    Front,
    Back,
    External,
}

impl CameraOrientation {
    /// Decode a raw `V4L2_CID_CAMERA_ORIENTATION` menu value.
    #[must_use]
    pub const fn from_v4l2(raw: i64) -> Option<Self> {
        match raw {
            V4L2_CAMERA_ORIENTATION_FRONT => Some(Self::Front),
            V4L2_CAMERA_ORIENTATION_BACK => Some(Self::Back),
            V4L2_CAMERA_ORIENTATION_EXTERNAL => Some(Self::External),
            _ => None,
        }
    }
}

/// Supported right-angle counter-clockwise (CCW) rotation corrections reported
/// by `V4L2_CID_CAMERA_SENSOR_ROTATION`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SensorRotation {
    #[default]
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

impl SensorRotation {
    /// Decode a `V4L2_CID_CAMERA_SENSOR_ROTATION` integer value in degrees CCW.
    /// Rejects any non-right-angle or out-of-range value.
    #[must_use]
    pub const fn from_ccw_degrees(deg: i64) -> Option<Self> {
        match deg {
            0 => Some(Self::Deg0),
            90 => Some(Self::Deg90),
            180 => Some(Self::Deg180),
            270 => Some(Self::Deg270),
            _ => None,
        }
    }

    /// Angle in degrees counter-clockwise (`0`, `90`, `180`, or `270`).
    #[must_use]
    pub const fn ccw_degrees(self) -> u16 {
        match self {
            Self::Deg0 => 0,
            Self::Deg90 => 90,
            Self::Deg180 => 180,
            Self::Deg270 => 270,
        }
    }

    /// Output `(width, height)` after applying this CCW rotation to raw sensor
    /// dimensions `(raw_w, raw_h)`.
    #[must_use]
    pub const fn oriented_dims(self, raw_w: u32, raw_h: u32) -> (u32, u32) {
        match self {
            Self::Deg0 | Self::Deg180 => (raw_w, raw_h),
            Self::Deg90 | Self::Deg270 => (raw_h, raw_w),
        }
    }

    /// Rotate an interleaved packed pixel buffer (`bytes_per_pixel` bytes per
    /// pixel, e.g. `1` for GREY8 or `3` for RGB8) counter-clockwise by `self`.
    ///
    /// For [`Self::Deg0`], returns `src` untouched with zero allocation and
    /// zero copying. Returns `None` if `bytes_per_pixel == 0`, dimensions
    /// overflow, or `src.len() != raw_w * raw_h * bytes_per_pixel`.
    #[must_use]
    pub fn rotate_pixels(
        self,
        src: Vec<u8>,
        raw_w: u32,
        raw_h: u32,
        bytes_per_pixel: usize,
    ) -> Option<(u32, u32, Vec<u8>)> {
        if bytes_per_pixel == 0 {
            return None;
        }
        let w = usize::try_from(raw_w).ok()?;
        let h = usize::try_from(raw_h).ok()?;
        let expected = w.checked_mul(h)?.checked_mul(bytes_per_pixel)?;
        if src.len() != expected {
            return None;
        }
        if self == Self::Deg0 {
            return Some((raw_w, raw_h, src));
        }
        let (out_w_u32, out_h_u32) = self.oriented_dims(raw_w, raw_h);
        let out_w = usize::try_from(out_w_u32).ok()?;
        let mut dst = vec![0u8; expected];
        for y in 0..h {
            for x in 0..w {
                let (dx, dy) = match self {
                    Self::Deg0 => (x, y),
                    Self::Deg90 => (y, (w - 1) - x),
                    Self::Deg180 => ((w - 1) - x, (h - 1) - y),
                    Self::Deg270 => ((h - 1) - y, x),
                };
                let src_i = (y * w + x) * bytes_per_pixel;
                let dst_i = (dy * out_w + dx) * bytes_per_pixel;
                dst[dst_i..dst_i + bytes_per_pixel]
                    .copy_from_slice(&src[src_i..src_i + bytes_per_pixel]);
            }
        }
        Some((out_w_u32, out_h_u32, dst))
    }

    /// Map a continuous, normalized landmark from the upright frame to the sensor.
    #[must_use]
    pub const fn unrotate_norm_point_to_sensor(self, x: f32, y: f32) -> (f32, f32) {
        match self {
            Self::Deg0 => (x, y),
            Self::Deg90 => (1.0 - y, x),
            Self::Deg180 => (1.0 - x, 1.0 - y),
            Self::Deg270 => (y, 1.0 - x),
        }
    }

    /// Map an upright normalized `[x0, y0, x1, y1]` box to sensor coordinates
    /// for camera registration and hardware ROI selection (ADR-0048).
    #[must_use]
    pub const fn unrotate_norm_bbox_to_sensor(self, norm_bbox: [f32; 4]) -> [f32; 4] {
        let [x0, y0, x1, y1] = norm_bbox;
        match self {
            Self::Deg0 => norm_bbox,
            Self::Deg90 => [1.0 - y1, x0, 1.0 - y0, x1],
            Self::Deg180 => [1.0 - x1, 1.0 - y1, 1.0 - x0, 1.0 - y0],
            Self::Deg270 => [y0, 1.0 - x1, y1, 1.0 - x0],
        }
    }
}

/// Read-only mount metadata queried once when a capture handle is opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SensorMount {
    /// Physical mounting orientation from `V4L2_CID_CAMERA_ORIENTATION`, if
    /// advertised and recognized.
    pub orientation: Option<CameraOrientation>,
    /// Counter-clockwise rotation correction from
    /// `V4L2_CID_CAMERA_SENSOR_ROTATION`, if advertised and in `{0, 90, 180, 270}`.
    pub reported_rotation: Option<SensorRotation>,
}

impl SensorMount {
    fn rear_warning(self, device_label: &str) -> Option<String> {
        (self.orientation == Some(CameraOrientation::Back)).then(|| {
            let safe_label = crate::camera_text(device_label);
            format!("[camera] {safe_label}: sensor reports V4L2_CAMERA_ORIENTATION_BACK (rear-facing); verify camera selection")
        })
    }

    /// Effective CCW rotation correction to apply to decoded frames
    /// (`SensorRotation::Deg0` when the driver did not report one).
    #[must_use]
    pub const fn effective_rotation(self) -> SensorRotation {
        match self.reported_rotation {
            Some(rot) => rot,
            None => SensorRotation::Deg0,
        }
    }
}

fn control_as_i64(ctrl: &Control) -> Option<i64> {
    // `v4l` 0.14 maps both `Type::Integer` (`V4L2_CID_CAMERA_SENSOR_ROTATION`)
    // and `Type::Menu` (`V4L2_CID_CAMERA_ORIENTATION`) into `Value::Integer`.
    match ctrl.value {
        Value::Integer(v) => Some(v),
        _ => None,
    }
}

/// Pure, transport-injectable reader for `V4L2_CID_CAMERA_ORIENTATION` and
/// `V4L2_CID_CAMERA_SENSOR_ROTATION`. Any `EINVAL`/`ENOTTY`/unsupported read
/// degrades cleanly to `None`.
pub(crate) fn probe_sensor_mount_via(
    mut read_ctrl: impl FnMut(u32) -> std::io::Result<Control>,
) -> SensorMount {
    let orientation = read_ctrl(V4L2_CID_CAMERA_ORIENTATION)
        .ok()
        .as_ref()
        .and_then(control_as_i64)
        .and_then(CameraOrientation::from_v4l2);
    let reported_rotation = read_ctrl(V4L2_CID_CAMERA_SENSOR_ROTATION)
        .ok()
        .as_ref()
        .and_then(control_as_i64)
        .and_then(SensorRotation::from_ccw_degrees);
    SensorMount {
        orientation,
        reported_rotation,
    }
}

/// Read-only query on an already-opened V4L2 capture handle (zero extra opens).
pub(crate) fn probe_sensor_mount(dev: &v4l::Device, device_label: &str) -> SensorMount {
    let mount = probe_sensor_mount_via(|id| crate::read_v4l2_ext_ctrl(dev, id));
    if let Some(warning) = mount.rear_warning(device_label) {
        eprintln!("{warning}");
    }
    if let Some(rot) = mount.reported_rotation {
        if rot != SensorRotation::Deg0 {
            irlume_common::dlog!(
                "[camera] {}: applying {} deg CCW sensor rotation correction",
                crate::camera_text(device_label),
                rot.ccw_degrees()
            );
        }
    }
    mount
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn rotate_pixels_and_unrotate_bbox_roundtrip_exactly_for_all_four_orientations() {
        // 4x2 asymmetric raw sensor grid where every pixel has a unique value.
        let (raw_w, raw_h) = (4u32, 2u32);
        let raw_grey: Vec<u8> = (10u8..18u8).collect();
        // Select a single concrete pixel (x=3, y=0) -> value 13, normalized raw box:
        // [3/4, 0/2, 4/4, 1/2] = [0.75, 0.0, 1.0, 0.5].
        let target_val = raw_grey[3];
        let raw_box = [0.75f32, 0.0, 1.0, 0.5];

        for rot in [
            SensorRotation::Deg0,
            SensorRotation::Deg90,
            SensorRotation::Deg180,
            SensorRotation::Deg270,
        ] {
            let (out_w, out_h, rotated) = rot
                .rotate_pixels(raw_grey.clone(), raw_w, raw_h, 1)
                .expect("grey rotation succeeds");
            assert_eq!((out_w, out_h), rot.oriented_dims(raw_w, raw_h));

            // Locate where target_val landed in the rotated frame.
            let pos = rotated
                .iter()
                .position(|&p| p == target_val)
                .expect("target pixel must exist after rotation");
            let rx = (pos as u32) % out_w;
            let ry = (pos as u32) / out_w;
            let rot_box = [
                rx as f32 / out_w as f32,
                ry as f32 / out_h as f32,
                (rx + 1) as f32 / out_w as f32,
                (ry + 1) as f32 / out_h as f32,
            ];
            let unrotated = rot.unrotate_norm_bbox_to_sensor(rot_box);
            for i in 0..4 {
                assert!(
                    (unrotated[i] - raw_box[i]).abs() < 1e-6,
                    "rot={rot:?} i={i}: unrotated={unrotated:?} expected={raw_box:?}"
                );
            }
        }

        // Verify exact layout for 90 deg CCW on 3x2:
        // raw:  [[A, B, C], [D, E, F]] -> 90 CCW (2x3): [[C, F], [B, E], [A, D]]
        let raw_3x2 = b"ABCDEF".to_vec();
        let (w90, h90, r90) = SensorRotation::Deg90
            .rotate_pixels(raw_3x2.clone(), 3, 2, 1)
            .unwrap();
        assert_eq!((w90, h90), (2, 3));
        assert_eq!(r90, b"CFBEAD");

        // 180 deg CCW (3x2): [[F, E, D], [C, B, A]]
        let (w180, h180, r180) = SensorRotation::Deg180
            .rotate_pixels(raw_3x2.clone(), 3, 2, 1)
            .unwrap();
        assert_eq!((w180, h180), (3, 2));
        assert_eq!(r180, b"FEDCBA");

        // 270 deg CCW (2x3): [[D, A], [E, B], [F, C]]
        let (w270, h270, r270) = SensorRotation::Deg270
            .rotate_pixels(raw_3x2, 3, 2, 1)
            .unwrap();
        assert_eq!((w270, h270), (2, 3));
        assert_eq!(r270, b"DAEBFC");

        // RGB8 (3 bytes/pixel) preserves R,G,B triplets intact across 90 deg CCW.
        let rgb_2x1 = vec![1, 2, 3, 4, 5, 6];
        let (rw, rh, rrgb) = SensorRotation::Deg90
            .rotate_pixels(rgb_2x1, 2, 1, 3)
            .unwrap();
        assert_eq!((rw, rh), (1, 2));
        assert_eq!(rrgb, vec![4, 5, 6, 1, 2, 3]);
    }

    #[test]
    fn rotate_pixels_rejects_mismatched_lengths_and_zero_bpp() {
        assert!(SensorRotation::Deg0
            .rotate_pixels(vec![0u8; 5], 2, 2, 1)
            .is_none());
        assert!(SensorRotation::Deg90
            .rotate_pixels(vec![0u8; 4], 2, 2, 0)
            .is_none());
        assert!(SensorRotation::Deg90
            .rotate_pixels(Vec::new(), u32::MAX, u32::MAX, 3)
            .is_none());
    }

    #[test]
    fn rear_warning_is_single_line_and_exclusive_to_back_sensors() {
        for orientation in [
            None,
            Some(CameraOrientation::Front),
            Some(CameraOrientation::External),
        ] {
            let mount = SensorMount {
                orientation,
                reported_rotation: None,
            };
            assert!(mount.rear_warning("camera").is_none());
        }
        let back = SensorMount {
            orientation: Some(CameraOrientation::Back),
            reported_rotation: None,
        };
        let warning = back.rear_warning("rear\nsensor").unwrap();
        assert!(warning.contains("rear sensor"));
        assert!(warning.contains("V4L2_CAMERA_ORIENTATION_BACK"));
        assert_eq!(warning.lines().count(), 1);
    }

    #[test]
    fn probe_sensor_mount_via_handles_absent_einval_unknown_and_back_orientation() {
        let einval = || Err(io::Error::from_raw_os_error(libc::EINVAL));
        let absent = probe_sensor_mount_via(|_| einval());
        assert_eq!(absent, SensorMount::default());
        assert_eq!(absent.effective_rotation(), SensorRotation::Deg0);
        let unsupported =
            probe_sensor_mount_via(|_| Err(io::Error::from_raw_os_error(libc::ENOTTY)));
        assert_eq!(unsupported, SensorMount::default());

        let back_rot = probe_sensor_mount_via(|id| match id {
            V4L2_CID_CAMERA_ORIENTATION => Ok(Control {
                id,
                value: Value::Integer(V4L2_CAMERA_ORIENTATION_BACK),
            }),
            V4L2_CID_CAMERA_SENSOR_ROTATION => Ok(Control {
                id,
                value: Value::Integer(270),
            }),
            _ => einval(),
        });
        assert_eq!(back_rot.orientation, Some(CameraOrientation::Back));
        assert_eq!(back_rot.reported_rotation, Some(SensorRotation::Deg270));
        assert_eq!(back_rot.effective_rotation(), SensorRotation::Deg270);

        // Non-right-angle rotation (e.g. 45 deg) or unknown orientation degrades to None.
        let bogus = probe_sensor_mount_via(|id| match id {
            V4L2_CID_CAMERA_ORIENTATION => Ok(Control {
                id,
                value: Value::Integer(99),
            }),
            V4L2_CID_CAMERA_SENSOR_ROTATION => Ok(Control {
                id,
                value: Value::Integer(45),
            }),
            _ => einval(),
        });
        assert_eq!(bogus.orientation, None);
        assert_eq!(bogus.reported_rotation, None);
        assert_eq!(bogus.effective_rotation(), SensorRotation::Deg0);
    }

    #[test]
    fn unrotate_norm_bbox_integrates_with_adr0048_compute_inner_face_roi() {
        // Suppose raw IR sensor is 640x400 mounted rotated 90 deg CCW -> upright is 400x640.
        // A face at the top-left of the upright frame [0.0, 0.0, 0.5, 0.25] came from the
        // top-right of the raw sensor: x in [0.75, 1.0], y in [0.0, 0.5] -> pixels [480..640, 0..200].
        let upright_bbox = [0.0f32, 0.0, 0.5, 0.25];
        let sensor_bbox = SensorRotation::Deg90.unrotate_norm_bbox_to_sensor(upright_bbox);
        assert!((sensor_bbox[0] - 0.75).abs() < 1e-6);
        assert!((sensor_bbox[1] - 0.0).abs() < 1e-6);
        assert!((sensor_bbox[2] - 1.0).abs() < 1e-6);
        assert!((sensor_bbox[3] - 0.5).abs() < 1e-6);

        let max_rect = crate::ir_roi::RoiRect {
            left: 0,
            top: 0,
            width: 640,
            height: 400,
        };
        let roi = crate::ir_roi::compute_inner_face_roi(sensor_bbox, max_rect)
            .expect("unrotated sensor bbox produces valid hardware ROI");
        assert!(
            roi.left >= 480,
            "ROI must stay on raw sensor right edge: {roi:?}"
        );
        assert!(
            i64::from(roi.top) + i64::from(roi.height) <= 200,
            "ROI must stay in raw sensor top half: {roi:?}"
        );

        // Non-finite input stays non-finite so compute_inner_face_roi still rejects it.
        let nan_sensor =
            SensorRotation::Deg270.unrotate_norm_bbox_to_sensor([f32::NAN, 0.1, 0.5, 0.5]);
        assert!(crate::ir_roi::compute_inner_face_roi(nan_sensor, max_rect).is_none());
    }
}

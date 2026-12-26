// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! SunplusIT `400x400 -> 340x340` `YUYV`-to-`L8` IR center crop.
//!
//! Static analysis of SunplusIT's Windows IR DMFTs (Lenovo `SpITIRDmft64.dll`
//! at `0x1800cae60` and HP `SpITIRMft64.dll` at `0x1801ac070`) shows an
//! identical eight-device USB `(VID, PID)` table where `BIT1_CROP_YUY2_TO_L8`
//! crops `400x400` `YUY2` (`V4L2_PIX_FMT_YUYV`) input frames to centered
//! `340x340` `L8` (`115,600` bytes), stripping a `30` px border from all four
//! sides (`x in 30..370`, `y in 30..370`).
//!
//! Stripping those `30` px margins immediately after `YUYV` luma extraction
//! and before [`crate::sensor_mount::SensorRotation`] orientation produces the
//! active `340x340` (`115,600` bytes) IR image consistently for frame decoding,
//! emitter-setup burst measurement, burst brightness and clipping statistics,
//! ambient subtraction, and raw flat-cross shadow snapshots, while keeping the
//! raw negotiated `400x400` `YUYV` format intact in runtime provenance.

#![forbid(unsafe_code)]

pub use crate::realtek_ir_crop::IrMetadataCrop;
use crate::uvc_descriptor;

/// Exact eight SunplusIT `(VID, PID)` pairs verified identically across Lenovo
/// `SpITIRDmft64.dll` (`0x1800cae60`) and HP `SpITIRMft64.dll` (`0x1801ac070`)
/// with `BIT1_CROP_YUY2_TO_L8` (`400x400` `YUY2` -> `340x340` `L8`).
pub const SUNPLUS_400X400_IDS: [(u16, u16); 8] = [
    (0x04F2, 0xB5AC),
    (0x04F2, 0xB5CF),
    (0x04F2, 0xB613),
    (0x04F2, 0xB615),
    (0x5986, 0x2106),
    (0x5986, 0x2117),
    (0x5986, 0x211A),
    (0x5986, 0x2123),
];

/// Raw negotiated V4L2 frame width (pixels) targeted by the SunplusIT center crop.
pub const RAW_WIDTH: u32 = 400;

/// Raw negotiated V4L2 frame height (pixels) targeted by the SunplusIT center crop.
pub const RAW_HEIGHT: u32 = 400;

/// Active IR frame width (pixels) after center cropping.
pub const CROPPED_WIDTH: u32 = 340;

/// Active IR frame height (pixels) after center cropping.
pub const CROPPED_HEIGHT: u32 = 340;

/// Horizontal border margin (pixels) stripped from both left and right edges.
pub const CROP_MARGIN_X: u32 = (RAW_WIDTH - CROPPED_WIDTH) / 2;

/// Vertical border margin (pixels) stripped from both top and bottom edges.
pub const CROP_MARGIN_Y: u32 = (RAW_HEIGHT - CROPPED_HEIGHT) / 2;

/// Exact byte length of one tightly packed decoded `400x400` 8-bit luma frame.
pub const RAW_LUMA_BYTES: usize = (RAW_WIDTH as usize) * (RAW_HEIGHT as usize);

/// Exact byte length of one tightly packed raw `400x400` `YUYV` frame.
pub const RAW_YUYV_BYTES: usize = RAW_LUMA_BYTES * 2;

/// Exact byte length of one active center-cropped `340x340` 8-bit greyscale frame.
pub const CROPPED_BYTES: usize = (CROPPED_WIDTH as usize) * (CROPPED_HEIGHT as usize);

const _: () = assert!(CROP_MARGIN_X == 30);
const _: () = assert!(CROP_MARGIN_Y == 30);
const _: () = assert!(CROP_MARGIN_X * 2 + CROPPED_WIDTH == RAW_WIDTH);
const _: () = assert!(CROP_MARGIN_Y * 2 + CROPPED_HEIGHT == RAW_HEIGHT);
const _: () = assert!(RAW_LUMA_BYTES == 160_000);
const _: () = assert!(RAW_YUYV_BYTES == 320_000);
const _: () = assert!(CROPPED_BYTES == 115_600);

/// Whether `(vid, pid)` belongs to the exact allowlisted SunplusIT `400x400`
/// `YUYV` IR `(VID, PID)` set.
#[must_use]
pub const fn is_allowlisted_id(vid: u16, pid: u16) -> bool {
    let mut i = 0;
    while i < SUNPLUS_400X400_IDS.len() {
        let (v, p) = SUNPLUS_400X400_IDS[i];
        if v == vid && p == pid {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `fourcc` is packed `YUYV` (`b"YUYV"`, Windows Media Foundation `YUY2`).
#[must_use]
pub const fn is_yuyv_fourcc(fourcc: [u8; 4]) -> bool {
    matches!(&fourcc, b"YUYV")
}

/// Verified USB `(VID, PID)` pair from [`SUNPLUS_400X400_IDS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SunplusCropId {
    vid: u16,
    pid: u16,
}

impl SunplusCropId {
    /// Validate `(vid, pid)` against [`SUNPLUS_400X400_IDS`].
    #[must_use]
    pub const fn new(vid: u16, pid: u16) -> Option<Self> {
        if is_allowlisted_id(vid, pid) {
            Some(Self { vid, pid })
        } else {
            None
        }
    }

    /// Underlying USB Vendor ID.
    #[must_use]
    pub const fn vid(self) -> u16 {
        self.vid
    }

    /// Underlying USB Product ID.
    #[must_use]
    pub const fn pid(self) -> u16 {
        self.pid
    }
}

/// Policy decision for one opened IR stream after checking fd-bound USB
/// identity, negotiated format, and the `IRLUME_IR_SUNPLUS_CROP` rollback valve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SunplusCropDecision {
    /// Stream does not match an allowlisted SunplusIT `400x400` `YUYV` IR
    /// device; no crop applies and no diagnostic line is logged.
    NotApplicable,
    /// Stream matches and `IRLUME_IR_SUNPLUS_CROP` is enabled; center-crop
    /// `400x400 -> 340x340` (`30` px margin on all four sides) into `L8`.
    Apply { id: SunplusCropId },
    /// Stream matches, but `IRLUME_IR_SUNPLUS_CROP=0` disabled cropping.
    SkippedByRollback { id: SunplusCropId },
}

impl SunplusCropDecision {
    /// Convert this policy decision into the frame-level [`IrMetadataCrop`].
    #[must_use]
    pub const fn crop(self) -> IrMetadataCrop {
        match self {
            Self::Apply { id } => IrMetadataCrop::SunplusCenter400x400To340x340(id),
            Self::NotApplicable | Self::SkippedByRollback { .. } => IrMetadataCrop::None,
        }
    }

    /// Format a single-line, `camera_text`-sanitized diagnostic message when the
    /// crop is active or skipped by `IRLUME_IR_SUNPLUS_CROP=0`.
    #[must_use]
    pub(crate) fn log_line(self, device_label: &str) -> Option<String> {
        match self {
            Self::NotApplicable => None,
            Self::Apply { id } => Some(format!(
                "[ir] {}: SunplusIT {:04x}:{:04x} 400x400 YUYV -> 340x340 L8 center crop active (margin {}px)",
                crate::camera_text(device_label),
                id.vid(),
                id.pid(),
                CROP_MARGIN_X
            )),
            Self::SkippedByRollback { id } => Some(format!(
                "[ir] {}: SunplusIT {:04x}:{:04x} 400x400 YUYV -> 340x340 L8 center crop skipped (IRLUME_IR_SUNPLUS_CROP=0)",
                crate::camera_text(device_label),
                id.vid(),
                id.pid()
            )),
        }
    }
}

/// Extract the centered `340x340` active luma window (`x in 30..370`,
/// `y in 30..370`) from a tightly packed `400x400` 8-bit luma plane.
///
/// Returns `None` unless `src.len() == RAW_LUMA_BYTES` (`160,000`).
#[must_use]
pub(crate) fn center_crop_luma_400x400_to_340x340(src: &[u8]) -> Option<Vec<u8>> {
    if src.len() != RAW_LUMA_BYTES {
        return None;
    }
    let raw_w = RAW_WIDTH as usize;
    let crop_w = CROPPED_WIDTH as usize;
    let crop_h = CROPPED_HEIGHT as usize;
    let margin_x = CROP_MARGIN_X as usize;
    let margin_y = CROP_MARGIN_Y as usize;
    let mut out = Vec::with_capacity(CROPPED_BYTES);
    for row in src.chunks_exact(raw_w).skip(margin_y).take(crop_h) {
        out.extend_from_slice(&row[margin_x..margin_x + crop_w]);
    }
    debug_assert_eq!(out.len(), CROPPED_BYTES);
    Some(out)
}

/// Whether a negotiated V4L2 format has the exact `400x400` `YUYV` shape
/// targeted by the SunplusIT center crop.
#[must_use]
pub(crate) fn format_matches_raw_geometry(format: &v4l::Format) -> bool {
    is_yuyv_fourcc(format.fourcc.repr) && format.width == RAW_WIDTH && format.height == RAW_HEIGHT
}

/// Evaluate the SunplusIT `400x400 -> 340x340` crop decision purely from
/// verified fd-bound USB identity (`FdCameraContext`), negotiated format
/// fields, and the rollback valve state.
#[must_use]
pub(crate) fn resolve_decision(
    fd_context: Option<&uvc_descriptor::FdCameraContext>,
    fourcc: [u8; 4],
    raw_width: u32,
    raw_height: u32,
    enabled: bool,
) -> SunplusCropDecision {
    let Some(context) = fd_context else {
        return SunplusCropDecision::NotApplicable;
    };
    if context.connection.driver != "uvcvideo" {
        return SunplusCropDecision::NotApplicable;
    }
    let Some(id) = SunplusCropId::new(context.identity.vid, context.identity.pid) else {
        return SunplusCropDecision::NotApplicable;
    };
    if !is_yuyv_fourcc(fourcc) || raw_width != RAW_WIDTH || raw_height != RAW_HEIGHT {
        return SunplusCropDecision::NotApplicable;
    }
    if enabled {
        SunplusCropDecision::Apply { id }
    } else {
        SunplusCropDecision::SkippedByRollback { id }
    }
}

/// Resolve the crop decision for an opened IR camera and log once via `dlog!`
/// when the SunplusIT center crop is active or skipped via
/// `IRLUME_IR_SUNPLUS_CROP=0`.
#[must_use]
pub(crate) fn resolve_and_log(
    fd_context: Option<&uvc_descriptor::FdCameraContext>,
    device_label: &str,
    format: &v4l::Format,
    enabled: bool,
) -> IrMetadataCrop {
    let decision = resolve_decision(
        fd_context,
        format.fourcc.repr,
        format.width,
        format.height,
        enabled,
    );
    if let Some(line) = decision.log_line(device_label) {
        irlume_common::dlog!("{line}");
    }
    decision.crop()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flat_cross::{
        evaluate_oriented_flat_cross_saturation, RawIrFrameSnapshot, RawIrPixelFormat,
    };
    use crate::frame_provenance::ValidatedFormatIdentity;
    use crate::sensor_mount::SensorRotation;
    use crate::{IrDecoder, IrPixel, Spectrum};
    use v4l::format::Quantization;

    fn make_fd_context(vid: u16, pid: u16, driver: &str) -> uvc_descriptor::FdCameraContext {
        uvc_descriptor::FdCameraContext {
            identity: uvc_descriptor::CameraIdentity {
                descriptors: Vec::new(),
                active_configuration: 1,
                interface_number: 2,
                vid,
                pid,
                serial: None,
                usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb1/1-4".into(),
            },
            connection: uvc_descriptor::UsbConnectionFacts {
                controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
                speed_millimbps: 480_000,
                driver: driver.into(),
            },
        }
    }

    /// Build a synthetic `400x400` `YUYV` frame (`320,000` bytes) and its
    /// expected `340x340` center-cropped `L8` plane (`115,600` bytes).
    ///
    /// All four `30` px borders carry unmistakable luma sentinel `0xEE`; the
    /// active `340x340` center (`x in 30..370`, `y in 30..370`) carries
    /// deterministic values in `0x01..=0xDF` plus distinct corner markers
    /// `0xE1..=0xE4`, while every odd chroma byte carries `0x80`.
    fn make_raw_400x400_yuyv_and_expected_crop() -> (Vec<u8>, Vec<u8>) {
        let raw_w = RAW_WIDTH as usize;
        let raw_h = RAW_HEIGHT as usize;
        let margin_x = CROP_MARGIN_X as usize;
        let margin_y = CROP_MARGIN_Y as usize;
        let crop_w = CROPPED_WIDTH as usize;
        let crop_h = CROPPED_HEIGHT as usize;

        let mut yuyv = vec![0x80u8; RAW_YUYV_BYTES];
        let mut expected = vec![0u8; CROPPED_BYTES];

        for y in 0..raw_h {
            for x in 0..raw_w {
                let in_x = (margin_x..margin_x + crop_w).contains(&x);
                let in_y = (margin_y..margin_y + crop_h).contains(&y);
                let luma = if in_x && in_y {
                    let cx = x - margin_x;
                    let cy = y - margin_y;
                    let v = match (cx, cy) {
                        (0, 0) => 0xE1,
                        (339, 0) => 0xE2,
                        (0, 339) => 0xE3,
                        (339, 339) => 0xE4,
                        _ => 1u8 + (((cx * 7 + cy * 13 + (cx ^ cy) * 3) % 220) as u8),
                    };
                    expected[cy * crop_w + cx] = v;
                    v
                } else {
                    0xEE
                };
                yuyv[2 * (y * raw_w + x)] = luma;
            }
        }
        (yuyv, expected)
    }

    #[test]
    fn all_eight_allowlisted_sunplus_ids_match_yuyv_400x400() {
        for (vid, pid) in SUNPLUS_400X400_IDS {
            let ctx = make_fd_context(vid, pid, "uvcvideo");
            let decision = resolve_decision(Some(&ctx), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true);
            let expected_id = SunplusCropId::new(vid, pid).expect("allowlisted VID:PID");
            assert_eq!(
                decision,
                SunplusCropDecision::Apply { id: expected_id },
                "{vid:04x}:{pid:04x} with YUYV 400x400 must match"
            );
            let crop = decision.crop();
            assert!(crop.is_active());
            assert_eq!(crop.stripped_trailing_rows(), 0);
            let mut fmt = v4l::Format::new(RAW_WIDTH, RAW_HEIGHT, v4l::FourCC::new(b"YUYV"));
            fmt.stride = RAW_WIDTH * 2;
            fmt.size = RAW_YUYV_BYTES as u32;
            assert!(format_matches_raw_geometry(&fmt));
            let format_id = ValidatedFormatIdentity::from_stable_format(&fmt);
            assert_eq!(
                crop.cropped_dims_for(Spectrum::Ir, &format_id),
                Some((CROPPED_WIDTH, CROPPED_HEIGHT))
            );
            assert_eq!(crop.cropped_dims_for(Spectrum::Rgb, &format_id), None);
        }
    }

    #[test]
    fn neighbor_ids_swapped_vids_other_vids_and_non_uvcvideo_never_match() {
        // Adjacent PIDs to every allowlisted SunplusIT entry.
        for (vid, pid) in SUNPLUS_400X400_IDS {
            for neighbor in [pid.saturating_sub(1), pid.saturating_add(1)] {
                assert!(
                    SunplusCropId::new(vid, neighbor).is_none(),
                    "neighbor {vid:04x}:{neighbor:04x} must not be allowlisted"
                );
                let ctx = make_fd_context(vid, neighbor, "uvcvideo");
                assert_eq!(
                    resolve_decision(Some(&ctx), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true),
                    SunplusCropDecision::NotApplicable
                );
            }
        }

        // Cross-swapped VID/PID pairs (e.g. 04F2 with 5986's PIDs and vice versa)
        // plus unrelated Sunplus/Chicony/Bison/Realtek cameras.
        for (vid, pid) in [
            (0x04F2, 0x2106),
            (0x04F2, 0x2117),
            (0x04F2, 0x211A),
            (0x04F2, 0x2123),
            (0x5986, 0xB5AC),
            (0x5986, 0xB5CF),
            (0x5986, 0xB613),
            (0x5986, 0xB615),
            (0x5986, 0x1141),
            (0x0BDA, 0x5690),
            (0x13D3, 0xB5AC),
            (0x3277, 0x2106),
            (0x0000, 0x0000),
            (0xFFFF, 0xFFFF),
        ] {
            assert!(SunplusCropId::new(vid, pid).is_none());
            let ctx = make_fd_context(vid, pid, "uvcvideo");
            assert_eq!(
                resolve_decision(Some(&ctx), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true),
                SunplusCropDecision::NotApplicable,
                "non-allowlisted {vid:04x}:{pid:04x} must not match"
            );
        }

        // Missing fd context or non-uvcvideo driver never matches.
        assert_eq!(
            resolve_decision(None, *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true),
            SunplusCropDecision::NotApplicable
        );
        let non_uvc = make_fd_context(0x04F2, 0xB5AC, "v4l2loopback");
        assert_eq!(
            resolve_decision(Some(&non_uvc), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true),
            SunplusCropDecision::NotApplicable
        );
    }

    #[test]
    fn non_400x400_dimensions_and_non_yuyv_formats_never_crop() {
        let ctx = make_fd_context(0x5986, 0x211A, "uvcvideo");

        for (w, h) in [
            (340, 340),
            (340, 374),
            (400, 399),
            (400, 401),
            (399, 400),
            (401, 400),
            (400, 480),
            (480, 400),
            (640, 400),
            (640, 360),
        ] {
            assert_eq!(
                resolve_decision(Some(&ctx), *b"YUYV", w, h, true),
                SunplusCropDecision::NotApplicable,
                "geometry {w}x{h} must not match"
            );
            assert_eq!(
                resolve_decision(Some(&ctx), *b"YUYV", w, h, false),
                SunplusCropDecision::NotApplicable,
                "geometry {w}x{h} must remain NotApplicable even when rollback valve is 0"
            );
        }

        for fourcc in [
            *b"GREY", *b"Y8  ", *b"Y800", *b"NV12", *b"Y16 ", *b"Y10 ", *b"Y12 ", *b"MJPG",
        ] {
            assert_eq!(
                resolve_decision(Some(&ctx), fourcc, RAW_WIDTH, RAW_HEIGHT, true),
                SunplusCropDecision::NotApplicable,
                "non-YUYV fourcc {:?} must not match",
                std::str::from_utf8(&fourcc)
            );
        }
    }

    #[test]
    fn center_crop_strips_exact_30px_margins_on_all_four_sides_and_rejects_bad_inputs() {
        let id = SunplusCropId::new(0x04F2, 0xB615).expect("allowlisted ID");
        let crop = IrMetadataCrop::SunplusCenter400x400To340x340(id);
        let (yuyv, expected) = make_raw_400x400_yuyv_and_expected_crop();
        assert_eq!(yuyv.len(), RAW_YUYV_BYTES);

        let mut dec = IrDecoder::new(IrPixel::YuyvLuma, Quantization::FullRange);
        let decoded = dec
            .decode(&yuyv, RAW_WIDTH, RAW_HEIGHT)
            .expect("YUYV 400x400 decode succeeds");
        assert_eq!(decoded.len(), RAW_LUMA_BYTES);

        let cropped = crop
            .crop_decoded_luma(
                decoded.clone(),
                RAW_WIDTH,
                RAW_HEIGHT,
                IrPixel::YuyvLuma,
                *b"YUYV",
                "/dev/video2",
            )
            .expect("exact 160,000-byte 400x400 YUYV luma frame center-crops cleanly");
        assert_eq!(cropped.len(), CROPPED_BYTES);
        assert_eq!(cropped, expected);
        assert!(
            !cropped.contains(&0xEE),
            "all four 30px border sentinel margins must be completely stripped"
        );
        // Verify all four corner markers from (30,30), (369,30), (30,369), (369,369).
        assert_eq!(cropped[0], 0xE1);
        assert_eq!(cropped[339], 0xE2);
        assert_eq!(cropped[339 * 340], 0xE3);
        assert_eq!(cropped[339 * 340 + 339], 0xE4);

        // Wrong decoded lengths fail closed.
        for bad_len in [
            0,
            CROPPED_BYTES,
            RAW_LUMA_BYTES - 1,
            RAW_LUMA_BYTES + 1,
            RAW_YUYV_BYTES,
        ] {
            let err = crop
                .crop_decoded_luma(
                    vec![0u8; bad_len],
                    RAW_WIDTH,
                    RAW_HEIGHT,
                    IrPixel::YuyvLuma,
                    *b"YUYV",
                    "/dev/video2",
                )
                .expect_err("wrong luma buffer length must fail closed");
            assert!(err.to_string().contains("160000"), "{err}");
        }

        // Wrong pixel type, fourcc, or dimensions fail closed when crop is active.
        for bad_pixel in [
            IrPixel::Grey8,
            IrPixel::Grey16,
            IrPixel::Nv12Luma,
            IrPixel::MjpgLuma,
        ] {
            assert!(crop
                .crop_decoded_luma(
                    decoded.clone(),
                    RAW_WIDTH,
                    RAW_HEIGHT,
                    bad_pixel,
                    *b"YUYV",
                    "/dev/video2"
                )
                .is_err());
        }
        assert!(crop
            .crop_decoded_luma(
                decoded.clone(),
                RAW_WIDTH,
                RAW_HEIGHT,
                IrPixel::YuyvLuma,
                *b"GREY",
                "/dev/video2"
            )
            .is_err());
        assert!(crop
            .crop_decoded_luma(
                decoded.clone(),
                340,
                340,
                IrPixel::YuyvLuma,
                *b"YUYV",
                "/dev/video2"
            )
            .is_err());

        // IrMetadataCrop::None is an exact no-op.
        let untouched = IrMetadataCrop::None
            .crop_decoded_luma(
                decoded.clone(),
                RAW_WIDTH,
                RAW_HEIGHT,
                IrPixel::YuyvLuma,
                *b"YUYV",
                "/dev/video2",
            )
            .expect("None crop leaves buffer untouched");
        assert_eq!(untouched, decoded);
    }

    #[test]
    fn center_crop_composes_before_all_four_sensor_rotations_and_flat_cross_snapshot() {
        let id = SunplusCropId::new(0x5986, 0x2123).expect("allowlisted ID");
        let crop = IrMetadataCrop::SunplusCenter400x400To340x340(id);
        let (yuyv, _) = make_raw_400x400_yuyv_and_expected_crop();
        let mut dec = IrDecoder::new(IrPixel::YuyvLuma, Quantization::FullRange);
        let decoded = dec
            .decode(&yuyv, RAW_WIDTH, RAW_HEIGHT)
            .expect("decode YUYV");
        let cropped = crop
            .crop_decoded_luma(
                decoded,
                RAW_WIDTH,
                RAW_HEIGHT,
                IrPixel::YuyvLuma,
                *b"YUYV",
                "/dev/video2",
            )
            .expect("crop succeeds");

        let snapshot = RawIrFrameSnapshot {
            payload: cropped.clone(),
            pixel: RawIrPixelFormat::Grey8,
            width: CROPPED_WIDTH,
            height: CROPPED_HEIGHT,
            stride_bytes: CROPPED_WIDTH as usize,
        };

        let expected_corners = [
            (SensorRotation::Deg0, (0xE1, 0xE2, 0xE3, 0xE4)),
            (SensorRotation::Deg90, (0xE2, 0xE4, 0xE1, 0xE3)),
            (SensorRotation::Deg180, (0xE4, 0xE3, 0xE2, 0xE1)),
            (SensorRotation::Deg270, (0xE3, 0xE1, 0xE4, 0xE2)),
        ];

        let face_bbox = [90.0f32, 90.0, 250.0, 250.0];
        let landmarks = [
            [135.0f32, 145.0],
            [205.0, 145.0],
            [170.0, 175.0],
            [145.0, 210.0],
            [195.0, 210.0],
        ];

        for (rot, (tl, tr, bl, br)) in expected_corners {
            let (out_w, out_h, oriented) = rot
                .rotate_pixels(cropped.clone(), CROPPED_WIDTH, CROPPED_HEIGHT, 1)
                .expect("rotation of cropped 340x340 succeeds");
            assert_eq!((out_w, out_h), (340, 340));
            assert_eq!(oriented.len(), CROPPED_BYTES);
            assert!(!oriented.contains(&0xEE));
            assert_eq!(oriented[0], tl, "rot={rot:?} TL");
            assert_eq!(oriented[339], tr, "rot={rot:?} TR");
            assert_eq!(oriented[339 * 340], bl, "rot={rot:?} BL");
            assert_eq!(oriented[339 * 340 + 339], br, "rot={rot:?} BR");

            let reading =
                evaluate_oriented_flat_cross_saturation(&snapshot, &face_bbox, &landmarks, rot)
                    .expect("flat_cross evaluates on center-cropped 340x340 snapshot");
            assert!(reading.tight_samples > 0);
            assert!(!reading.tight_washout_flagged);
        }
    }

    #[test]
    fn env_rollback_valve_and_sanitized_log_lines_contract() {
        let _lock = crate::testenv::env_lock();
        {
            let _unset = crate::testenv::EnvGuard::unset(crate::IR_SUNPLUS_CROP_ENV);
            assert!(crate::sunplus_ir_crop_enabled());
        }
        {
            let _zero = crate::testenv::EnvGuard::set(crate::IR_SUNPLUS_CROP_ENV, "0");
            assert!(!crate::sunplus_ir_crop_enabled());
        }
        {
            let _padded_zero = crate::testenv::EnvGuard::set(crate::IR_SUNPLUS_CROP_ENV, " 0 ");
            assert!(!crate::sunplus_ir_crop_enabled());
        }
        {
            let _one = crate::testenv::EnvGuard::set(crate::IR_SUNPLUS_CROP_ENV, "1");
            assert!(crate::sunplus_ir_crop_enabled());
        }

        let ctx = make_fd_context(0x04F2, 0xB5CF, "uvcvideo");
        let active = resolve_decision(Some(&ctx), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, true);
        let skipped = resolve_decision(Some(&ctx), *b"YUYV", RAW_WIDTH, RAW_HEIGHT, false);
        assert_eq!(skipped.crop(), IrMetadataCrop::None);

        let active_line = active
            .log_line("/dev/video2\ninjected")
            .expect("active crop emits log line");
        assert_eq!(active_line.lines().count(), 1);
        assert!(active_line.contains("04f2:b5cf"), "{active_line}");
        assert!(
            active_line.contains("400x400 YUYV -> 340x340 L8"),
            "{active_line}"
        );
        assert!(active_line.contains("active"), "{active_line}");

        let skipped_line = skipped
            .log_line("/dev/video2\rinjected")
            .expect("skipped crop emits log line");
        assert_eq!(skipped_line.lines().count(), 1);
        assert!(skipped_line.contains("04f2:b5cf"), "{skipped_line}");
        assert!(
            skipped_line.contains("IRLUME_IR_SUNPLUS_CROP=0"),
            "{skipped_line}"
        );

        assert!(SunplusCropDecision::NotApplicable
            .log_line("/dev/video2")
            .is_none());
    }

    #[test]
    fn uncrop_norm_helpers_preserve_raw_400x400_sensor_coordinates_across_rotations() {
        let id = SunplusCropId::new(0x5986, 0x2106).expect("allowlisted ID");
        let crop = IrMetadataCrop::SunplusCenter400x400To340x340(id);

        // Exact boundary and center points.
        let (x0, y0) = crop.uncrop_norm_point_to_raw_sensor(0.0, 0.0);
        assert!((x0 - 0.075).abs() < 1e-6 && (y0 - 0.075).abs() < 1e-6);
        let (xc, yc) = crop.uncrop_norm_point_to_raw_sensor(0.5, 0.5);
        assert!((xc - 0.5).abs() < 1e-6 && (yc - 0.5).abs() < 1e-6);
        let (x1, y1) = crop.uncrop_norm_point_to_raw_sensor(1.0, 1.0);
        assert!((x1 - 0.925).abs() < 1e-6 && (y1 - 0.925).abs() < 1e-6);

        // Raw-sensor point (x=132, y=200) and box [98, 64, 302, 336] in 400x400
        // sit at (102, 170) and [68, 34, 272, 306] in pre-rotation cropped 340x340.
        let (rx, ry) = (132.0f32, 200.0f32);
        let raw_pt = (rx / RAW_WIDTH as f32, ry / RAW_HEIGHT as f32);
        let raw_box = [
            98.0f32 / RAW_WIDTH as f32,
            64.0f32 / RAW_HEIGHT as f32,
            302.0f32 / RAW_WIDTH as f32,
            336.0f32 / RAW_HEIGHT as f32,
        ];
        let crop_pt = (
            (rx - CROP_MARGIN_X as f32) / CROPPED_WIDTH as f32,
            (ry - CROP_MARGIN_Y as f32) / CROPPED_HEIGHT as f32,
        );
        let crop_box = [
            (98.0f32 - CROP_MARGIN_X as f32) / CROPPED_WIDTH as f32,
            (64.0f32 - CROP_MARGIN_Y as f32) / CROPPED_HEIGHT as f32,
            (302.0f32 - CROP_MARGIN_X as f32) / CROPPED_WIDTH as f32,
            (336.0f32 - CROP_MARGIN_Y as f32) / CROPPED_HEIGHT as f32,
        ];

        let rotate_pt = |rot: SensorRotation, (x, y): (f32, f32)| -> (f32, f32) {
            match rot {
                SensorRotation::Deg0 => (x, y),
                SensorRotation::Deg90 => (y, 1.0 - x),
                SensorRotation::Deg180 => (1.0 - x, 1.0 - y),
                SensorRotation::Deg270 => (1.0 - y, x),
            }
        };
        let rotate_box = |rot: SensorRotation, [x0, y0, x1, y1]: [f32; 4]| -> [f32; 4] {
            match rot {
                SensorRotation::Deg0 => [x0, y0, x1, y1],
                SensorRotation::Deg90 => [y0, 1.0 - x1, y1, 1.0 - x0],
                SensorRotation::Deg180 => [1.0 - x1, 1.0 - y1, 1.0 - x0, 1.0 - y0],
                SensorRotation::Deg270 => [1.0 - y1, x0, 1.0 - y0, x1],
            }
        };

        for rot in [
            SensorRotation::Deg0,
            SensorRotation::Deg90,
            SensorRotation::Deg180,
            SensorRotation::Deg270,
        ] {
            let (ux, uy) = rotate_pt(rot, crop_pt);
            let (sx, sy) = rot.unrotate_norm_point_to_sensor(ux, uy);
            let (got_x, got_y) = crop.uncrop_norm_point_to_raw_sensor(sx, sy);
            assert!((got_x - raw_pt.0).abs() < 1e-6, "rot={rot:?} x");
            assert!((got_y - raw_pt.1).abs() < 1e-6, "rot={rot:?} y");

            let ub = rotate_box(rot, crop_box);
            let sb = rot.unrotate_norm_bbox_to_sensor(ub);
            let got_b = crop.uncrop_norm_bbox_to_raw_sensor(sb);
            for i in 0..4 {
                assert!((got_b[i] - raw_box[i]).abs() < 1e-6, "rot={rot:?} box[{i}]");
            }
        }

        // Non-finite coordinates propagate cleanly rather than silently clamping.
        let (nan_x, nan_y) = crop.uncrop_norm_point_to_raw_sensor(f32::NAN, f32::NAN);
        assert!(nan_x.is_nan() && nan_y.is_nan());
        let inf_box =
            crop.uncrop_norm_bbox_to_raw_sensor([f32::INFINITY, 0.2, 0.5, f32::NEG_INFINITY]);
        assert!(inf_box[0].is_infinite() && inf_box[3].is_infinite());
    }
}

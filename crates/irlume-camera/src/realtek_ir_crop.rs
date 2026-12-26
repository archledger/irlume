// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Realtek `340x374 -> 340x340` 8-bit greyscale IR trailing metadata-row crop.
//!
//! Static analysis of Realtek's Windows IR DMFT (`RsDMFTIR64.dll`,
//! `IRController::BridgeInputPinOutputPin`, `0x18000c41b..0x18000c4d5`) shows
//! that on its `MFVideoFormat_YUY2 -> MFVideoFormat_L8` pin bridge, seven
//! Realtek USB PIDs under VID `0x0BDA` rewrite `340x374` input streams to
//! `340x340` `L8` (`115,600` bytes), stripping 34 trailing firmware metadata
//! rows below the active `340x340` IR image.
//!
//! `irlume` currently applies this trailing 34-row strip conservatively to
//! native uncompressed 8-bit greyscale (`GREY`/`Y8  `/`Y800`) streams only,
//! leaving `YUYV` IR streams untouched without live hardware verification and
//! ADR-0031 section 4 proof. Stripping those 34 trailing rows before
//! [`crate::sensor_mount::SensorRotation`] orientation produces the active
//! `340x340` (`115,600` bytes) IR image consistently for frame decoding,
//! emitter-setup burst measurement, burst brightness and clipping statistics,
//! ambient subtraction, and raw flat-cross shadow snapshots, while keeping the
//! raw negotiated format intact in runtime provenance.

#![forbid(unsafe_code)]

use crate::frame_provenance::ValidatedFormatIdentity;
use crate::{uvc_descriptor, IrPixel, Spectrum};
use irlume_common::Error;

/// Realtek USB Vendor ID (`0x0BDA`).
pub const REALTEK_VID: u16 = 0x0BDA;

/// Exact Realtek USB Product IDs verified in `RsDMFTIR64.dll`
/// (`IRController::BridgeInputPinOutputPin`, `0x18000c41b..0x18000c4d5`) to
/// rewrite `340x374` to `340x340` `L8` (`115,600` bytes) on the DMFT's
/// `YUY2 -> L8` pin bridge, stripping 34 trailing metadata rows.
pub const REALTEK_340X374_PIDS: [u16; 7] = [0x5690, 0x5691, 0x5694, 0x5696, 0x58C7, 0x58C8, 0x58F3];

/// Raw negotiated V4L2 frame width (pixels) targeted by the Realtek metadata strip.
pub const RAW_WIDTH: u32 = 340;

/// Raw negotiated V4L2 frame height (pixels) including the 34 trailing metadata rows.
pub const RAW_HEIGHT: u32 = 374;

/// Active IR frame width (pixels) after stripping trailing metadata rows.
pub const CROPPED_WIDTH: u32 = 340;

/// Active IR frame height (pixels) after stripping trailing metadata rows.
pub const CROPPED_HEIGHT: u32 = 340;

/// Count of trailing firmware metadata rows removed from `340x374` frames.
pub const STRIPPED_METADATA_ROWS: u32 = RAW_HEIGHT - CROPPED_HEIGHT;

/// Exact byte length of one tightly packed raw `340x374` 8-bit greyscale frame.
pub const RAW_BYTES: usize = (RAW_WIDTH as usize) * (RAW_HEIGHT as usize);

/// Exact byte length of one active cropped `340x340` 8-bit greyscale frame.
pub const CROPPED_BYTES: usize = (CROPPED_WIDTH as usize) * (CROPPED_HEIGHT as usize);

const _: () = assert!(STRIPPED_METADATA_ROWS == 34);
const _: () = assert!(RAW_BYTES == 127_160);
const _: () = assert!(CROPPED_BYTES == 115_600);

/// Whether `pid` belongs to the exact allowlisted Realtek `340x374` IR PID set.
#[must_use]
pub const fn is_allowlisted_pid(pid: u16) -> bool {
    let mut i = 0;
    while i < REALTEK_340X374_PIDS.len() {
        if REALTEK_340X374_PIDS[i] == pid {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `fourcc` names an uncompressed 8-bit single-plane greyscale format
/// decoded by `irlume-camera` (`GREY`, `Y8  `, or `Y800`).
#[must_use]
pub const fn is_grey8_fourcc(fourcc: [u8; 4]) -> bool {
    matches!(&fourcc, b"GREY" | b"Y8  " | b"Y800")
}

/// Verified USB Product ID from [`REALTEK_340X374_PIDS`] under [`REALTEK_VID`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealtekCropPid(u16);

impl RealtekCropPid {
    /// Validate `pid` against [`REALTEK_340X374_PIDS`].
    #[must_use]
    pub const fn new(pid: u16) -> Option<Self> {
        if is_allowlisted_pid(pid) {
            Some(Self(pid))
        } else {
            None
        }
    }

    /// Underlying USB Product ID.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Explicit, auditable pre-rotation IR sensor crop applied to a decoded IR
/// frame before [`crate::sensor_mount::SensorRotation`] orientation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum IrMetadataCrop {
    /// No pre-rotation IR crop applied; active geometry equals the negotiated
    /// V4L2 format.
    #[default]
    None,
    /// Trailing 34-row firmware metadata strip (`340x374 -> 340x340`, native
    /// 8-bit greyscale `GREY`/`Y8  `/`Y800`) authorized for an fd-verified
    /// Realtek device in [`REALTEK_340X374_PIDS`].
    Realtek340x374To340x340(RealtekCropPid),
    /// Centered `400x400 -> 340x340` `YUYV`-to-`L8` border crop (`30` px
    /// margin on all four sides) authorized for an fd-verified SunplusIT
    /// device in [`crate::sunplus_ir_crop::SUNPLUS_400X400_IDS`].
    SunplusCenter400x400To340x340(crate::sunplus_ir_crop::SunplusCropId),
}

impl IrMetadataCrop {
    /// Whether this value authorizes cropping a decoded IR frame before rotation.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Realtek340x374To340x340(_) | Self::SunplusCenter400x400To340x340(_)
        )
    }

    /// Count of trailing metadata rows stripped (`34` for Realtek trailing
    /// metadata-row stripping, `0` otherwise).
    #[must_use]
    pub const fn stripped_trailing_rows(self) -> u32 {
        match self {
            Self::None | Self::SunplusCenter400x400To340x340(_) => 0,
            Self::Realtek340x374To340x340(_) => STRIPPED_METADATA_ROWS,
        }
    }

    /// Resolve the pre-rotation `(width, height)` authorized by this crop for
    /// `spectrum` and the validated negotiated `format`, or `None` when the
    /// crop does not match that spectrum or format.
    ///
    /// Fails closed: `Self::None` always requires the exact negotiated
    /// `(format.width(), format.height())`; `Self::Realtek340x374To340x340`
    /// only authorizes `(340, 340)` for an IR stream negotiated at `340x374`
    /// in an uncompressed 8-bit greyscale fourcc (`GREY`/`Y8  `/`Y800`) with
    /// an allowlisted PID; `Self::SunplusCenter400x400To340x340` only
    /// authorizes `(340, 340)` for an IR stream negotiated at `400x400` in
    /// `YUYV` with an allowlisted SunplusIT `(VID, PID)`.
    #[must_use]
    pub const fn cropped_dims_for(
        self,
        spectrum: Spectrum,
        format: &ValidatedFormatIdentity,
    ) -> Option<(u32, u32)> {
        match self {
            Self::None => Some((format.width(), format.height())),
            Self::Realtek340x374To340x340(pid) => {
                if matches!(spectrum, Spectrum::Ir)
                    && is_allowlisted_pid(pid.get())
                    && is_grey8_fourcc(format.fourcc())
                    && format.width() == RAW_WIDTH
                    && format.height() == RAW_HEIGHT
                {
                    Some((CROPPED_WIDTH, CROPPED_HEIGHT))
                } else {
                    None
                }
            }
            Self::SunplusCenter400x400To340x340(id) => {
                if matches!(spectrum, Spectrum::Ir)
                    && crate::sunplus_ir_crop::is_allowlisted_id(id.vid(), id.pid())
                    && crate::sunplus_ir_crop::is_yuyv_fourcc(format.fourcc())
                    && format.width() == crate::sunplus_ir_crop::RAW_WIDTH
                    && format.height() == crate::sunplus_ir_crop::RAW_HEIGHT
                {
                    Some((
                        crate::sunplus_ir_crop::CROPPED_WIDTH,
                        crate::sunplus_ir_crop::CROPPED_HEIGHT,
                    ))
                } else {
                    None
                }
            }
        }
    }

    /// Map a pre-rotation cropped normalized point `(x, y)` back into raw
    /// uncropped sensor normalized coordinates (`0.0..=1.0`).
    ///
    /// When [`Self::None`], returns `(x, y)` unchanged. When
    /// [`Self::Realtek340x374To340x340`], rescales `y` by `340 / 374` because
    /// rows `0..340` sit verbatim at the top of the raw `340x374` sensor frame.
    /// When [`Self::SunplusCenter400x400To340x340`], maps both `x` and `y` via
    /// `(30 + v * 340) / 400` because the active `340x340` window sits
    /// centered at `(30..370, 30..370)` inside the raw `400x400` sensor frame.
    #[must_use]
    pub const fn uncrop_norm_point_to_raw_sensor(self, x: f32, y: f32) -> (f32, f32) {
        match self {
            Self::None => (x, y),
            Self::Realtek340x374To340x340(_) => (
                x,
                ((y as f64) * (CROPPED_HEIGHT as f64) / (RAW_HEIGHT as f64)) as f32,
            ),
            Self::SunplusCenter400x400To340x340(_) => (
                (((crate::sunplus_ir_crop::CROP_MARGIN_X as f64)
                    + (x as f64) * (crate::sunplus_ir_crop::CROPPED_WIDTH as f64))
                    / (crate::sunplus_ir_crop::RAW_WIDTH as f64)) as f32,
                (((crate::sunplus_ir_crop::CROP_MARGIN_Y as f64)
                    + (y as f64) * (crate::sunplus_ir_crop::CROPPED_HEIGHT as f64))
                    / (crate::sunplus_ir_crop::RAW_HEIGHT as f64)) as f32,
            ),
        }
    }

    /// Map a pre-rotation cropped normalized `[x0, y0, x1, y1]` box back into
    /// raw uncropped sensor normalized coordinates so persisted
    /// `IrToRgbRegistration` matrices stay valid across upgrades and
    /// `IRLUME_IR_REALTEK_CROP=0` / `IRLUME_IR_SUNPLUS_CROP=0` rollbacks.
    #[must_use]
    pub const fn uncrop_norm_bbox_to_raw_sensor(self, norm_bbox: [f32; 4]) -> [f32; 4] {
        let [x0, y0, x1, y1] = norm_bbox;
        let (rx0, ry0) = self.uncrop_norm_point_to_raw_sensor(x0, y0);
        let (rx1, ry1) = self.uncrop_norm_point_to_raw_sensor(x1, y1);
        [rx0, ry0, rx1, ry1]
    }

    /// Apply this crop to a freshly decoded 8-bit luma frame before rotation.
    ///
    /// When `Self::None`, returns `data` untouched. When active, verifies the
    /// exact variant preconditions and decoded buffer length before cropping
    /// to the active `340x340` (`115,600`-byte) `L8` plane.
    pub(crate) fn crop_decoded_luma(
        self,
        mut data: Vec<u8>,
        raw_width: u32,
        raw_height: u32,
        pixel: IrPixel,
        fourcc: [u8; 4],
        device: &str,
    ) -> irlume_common::Result<Vec<u8>> {
        match self {
            Self::None => Ok(data),
            Self::Realtek340x374To340x340(pid) => {
                if !is_allowlisted_pid(pid.get())
                    || pixel != IrPixel::Grey8
                    || !is_grey8_fourcc(fourcc)
                    || raw_width != RAW_WIDTH
                    || raw_height != RAW_HEIGHT
                {
                    return Err(Error::Hardware(format!(
                        "{}: Realtek 340x374 IR metadata crop precondition violated ({raw_width}x{raw_height}, {pixel:?})",
                        crate::camera_text(device)
                    )));
                }
                if data.len() != RAW_BYTES {
                    return Err(Error::Hardware(format!(
                        "{}: Realtek 340x374 IR frame length {} disagrees with expected {RAW_BYTES} bytes",
                        crate::camera_text(device),
                        data.len()
                    )));
                }
                data.truncate(CROPPED_BYTES);
                Ok(data)
            }
            Self::SunplusCenter400x400To340x340(id) => {
                if !crate::sunplus_ir_crop::is_allowlisted_id(id.vid(), id.pid())
                    || pixel != IrPixel::YuyvLuma
                    || !crate::sunplus_ir_crop::is_yuyv_fourcc(fourcc)
                    || raw_width != crate::sunplus_ir_crop::RAW_WIDTH
                    || raw_height != crate::sunplus_ir_crop::RAW_HEIGHT
                {
                    return Err(Error::Hardware(format!(
                        "{}: SunplusIT 400x400 YUYV IR center crop precondition violated ({raw_width}x{raw_height}, {pixel:?})",
                        crate::camera_text(device)
                    )));
                }
                crate::sunplus_ir_crop::center_crop_luma_400x400_to_340x340(&data).ok_or_else(
                    || {
                        Error::Hardware(format!(
                            "{}: SunplusIT 400x400 YUYV IR frame length {} disagrees with expected {} bytes",
                            crate::camera_text(device),
                            data.len(),
                            crate::sunplus_ir_crop::RAW_LUMA_BYTES
                        ))
                    },
                )
            }
        }
    }
}

/// Policy decision for one opened IR stream after checking fd-bound USB
/// identity, negotiated format, and the `IRLUME_IR_REALTEK_CROP` rollback valve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RealtekCropDecision {
    /// Stream does not match an allowlisted Realtek `340x374` 8-bit greyscale IR
    /// device; no crop applies and no diagnostic line is logged.
    NotApplicable,
    /// Stream matches and `IRLUME_IR_REALTEK_CROP` is enabled; strip 34 trailing
    /// metadata rows (`340x374 -> 340x340`).
    Apply { pid: RealtekCropPid },
    /// Stream matches, but `IRLUME_IR_REALTEK_CROP=0` disabled stripping.
    SkippedByRollback { pid: RealtekCropPid },
}

impl RealtekCropDecision {
    /// Convert this policy decision into the frame-level [`IrMetadataCrop`].
    #[must_use]
    pub const fn crop(self) -> IrMetadataCrop {
        match self {
            Self::Apply { pid } => IrMetadataCrop::Realtek340x374To340x340(pid),
            Self::NotApplicable | Self::SkippedByRollback { .. } => IrMetadataCrop::None,
        }
    }

    /// Format a single-line, `camera_text`-sanitized diagnostic message when the
    /// crop is active or skipped by `IRLUME_IR_REALTEK_CROP=0`.
    #[must_use]
    pub(crate) fn log_line(self, device_label: &str) -> Option<String> {
        match self {
            Self::NotApplicable => None,
            Self::Apply { pid } => Some(format!(
                "[ir] {}: Realtek {:04x}:{:04x} 340x374 -> 340x340 L8 metadata strip active (dropping {} trailing rows)",
                crate::camera_text(device_label),
                REALTEK_VID,
                pid.get(),
                STRIPPED_METADATA_ROWS
            )),
            Self::SkippedByRollback { pid } => Some(format!(
                "[ir] {}: Realtek {:04x}:{:04x} 340x374 -> 340x340 L8 metadata strip skipped (IRLUME_IR_REALTEK_CROP=0)",
                crate::camera_text(device_label),
                REALTEK_VID,
                pid.get()
            )),
        }
    }
}

/// Whether a negotiated V4L2 format has the exact `340x374` 8-bit greyscale
/// shape targeted by the Realtek trailing metadata strip.
#[must_use]
pub(crate) fn format_matches_raw_geometry(format: &v4l::Format) -> bool {
    is_grey8_fourcc(format.fourcc.repr) && format.width == RAW_WIDTH && format.height == RAW_HEIGHT
}

/// Evaluate the Realtek `340x374 -> 340x340` crop decision purely from verified
/// fd-bound USB identity (`FdCameraContext`), negotiated format fields, and the
/// rollback valve state.
#[must_use]
pub(crate) fn resolve_decision(
    fd_context: Option<&uvc_descriptor::FdCameraContext>,
    fourcc: [u8; 4],
    raw_width: u32,
    raw_height: u32,
    enabled: bool,
) -> RealtekCropDecision {
    let Some(context) = fd_context else {
        return RealtekCropDecision::NotApplicable;
    };
    if context.connection.driver != "uvcvideo" || context.identity.vid != REALTEK_VID {
        return RealtekCropDecision::NotApplicable;
    }
    let Some(pid) = RealtekCropPid::new(context.identity.pid) else {
        return RealtekCropDecision::NotApplicable;
    };
    if !is_grey8_fourcc(fourcc) || raw_width != RAW_WIDTH || raw_height != RAW_HEIGHT {
        return RealtekCropDecision::NotApplicable;
    }
    if enabled {
        RealtekCropDecision::Apply { pid }
    } else {
        RealtekCropDecision::SkippedByRollback { pid }
    }
}

/// Resolve the crop decision for an opened IR camera and log once via `dlog!`
/// when the Realtek metadata strip is active or skipped via
/// `IRLUME_IR_REALTEK_CROP=0`.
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
    use crate::sensor_mount::SensorRotation;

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

    fn make_raw_340x374_frame() -> Vec<u8> {
        let mut buf = vec![0u8; RAW_BYTES];
        // Fill rows 0..340 with deterministic unique-ish values in 0x01..=0xDF
        // so rows 340..374 sentinel 0xEE can never collide with active pixels.
        for y in 0..(CROPPED_HEIGHT as usize) {
            for x in 0..(CROPPED_WIDTH as usize) {
                let v = 1u8 + (((x * 7 + y * 13 + (x ^ y) * 3) % 220) as u8);
                buf[y * (RAW_WIDTH as usize) + x] = v;
            }
        }
        // Distinct corner markers inside the active 340x340 image.
        buf[0] = 0xE1; // (0, 0) top-left
        buf[339] = 0xE2; // (339, 0) top-right
        buf[339 * 340] = 0xE3; // (0, 339) bottom-left
        buf[339 * 340 + 339] = 0xE4; // (339, 339) bottom-right

        // Fill trailing 34 metadata rows (340..374) with unmistakable sentinel 0xEE.
        for byte in &mut buf[CROPPED_BYTES..] {
            *byte = 0xEE;
        }
        buf
    }

    #[test]
    fn all_seven_allowlisted_realtek_pids_match_grey8_340x374() {
        for pid in REALTEK_340X374_PIDS {
            let ctx = make_fd_context(REALTEK_VID, pid, "uvcvideo");
            for fourcc in [*b"GREY", *b"Y8  ", *b"Y800"] {
                let decision = resolve_decision(Some(&ctx), fourcc, RAW_WIDTH, RAW_HEIGHT, true);
                let expected_pid = RealtekCropPid::new(pid).expect("allowlisted PID");
                assert_eq!(
                    decision,
                    RealtekCropDecision::Apply { pid: expected_pid },
                    "0bda:{pid:04x} with fourcc {:?} must match",
                    std::str::from_utf8(&fourcc)
                );
                let crop = decision.crop();
                assert!(crop.is_active());
                assert_eq!(crop.stripped_trailing_rows(), 34);
                let mut fmt = v4l::Format::new(RAW_WIDTH, RAW_HEIGHT, v4l::FourCC::new(&fourcc));
                fmt.stride = RAW_WIDTH;
                fmt.size = RAW_BYTES as u32;
                let format_id = ValidatedFormatIdentity::from_stable_format(&fmt);
                assert_eq!(
                    crop.cropped_dims_for(Spectrum::Ir, &format_id),
                    Some((CROPPED_WIDTH, CROPPED_HEIGHT))
                );
            }
        }
    }

    #[test]
    fn non_allowlisted_realtek_pids_other_vids_and_missing_context_never_match() {
        // Non-allowlisted 0BDA PIDs (including adjacent PIDs and unrelated Realtek cameras).
        for pid in [
            0x568F, 0x5692, 0x5693, 0x5695, 0x5697, 0x58C6, 0x58C9, 0x58F2, 0x58F4, 0x564E, 0x5856,
            0x0000, 0xFFFF,
        ] {
            assert!(RealtekCropPid::new(pid).is_none());
            let ctx = make_fd_context(REALTEK_VID, pid, "uvcvideo");
            assert_eq!(
                resolve_decision(Some(&ctx), *b"GREY", RAW_WIDTH, RAW_HEIGHT, true),
                RealtekCropDecision::NotApplicable,
                "non-allowlisted 0bda:{pid:04x} must not match"
            );
        }

        // Non-0BDA VIDs carrying the exact same PID values (e.g. 13D3:5691).
        for vid in [
            0x13D3, 0x04F2, 0x5986, 0x3277, 0x046D, 0x3443, 0x0BDB, 0x0000,
        ] {
            for pid in REALTEK_340X374_PIDS {
                let ctx = make_fd_context(vid, pid, "uvcvideo");
                assert_eq!(
                    resolve_decision(Some(&ctx), *b"GREY", RAW_WIDTH, RAW_HEIGHT, true),
                    RealtekCropDecision::NotApplicable,
                    "non-Realtek {vid:04x}:{pid:04x} must not match"
                );
            }
        }

        // Missing fd context or non-uvcvideo driver never matches.
        assert_eq!(
            resolve_decision(None, *b"GREY", RAW_WIDTH, RAW_HEIGHT, true),
            RealtekCropDecision::NotApplicable
        );
        let non_uvc = make_fd_context(REALTEK_VID, 0x5690, "v4l2loopback");
        assert_eq!(
            resolve_decision(Some(&non_uvc), *b"GREY", RAW_WIDTH, RAW_HEIGHT, true),
            RealtekCropDecision::NotApplicable
        );
    }

    #[test]
    fn non_340x374_dimensions_and_non_grey8_formats_never_crop() {
        let ctx = make_fd_context(REALTEK_VID, 0x5690, "uvcvideo");

        // Other geometries never match.
        for (w, h) in [
            (340, 340),
            (374, 340),
            (340, 373),
            (340, 375),
            (339, 374),
            (341, 374),
            (640, 400),
            (640, 360),
            (400, 400),
        ] {
            assert_eq!(
                resolve_decision(Some(&ctx), *b"GREY", w, h, true),
                RealtekCropDecision::NotApplicable,
                "geometry {w}x{h} must not match"
            );
            assert_eq!(
                resolve_decision(Some(&ctx), *b"GREY", w, h, false),
                RealtekCropDecision::NotApplicable,
                "geometry {w}x{h} must remain NotApplicable even when rollback valve is 0"
            );
        }

        // Non-8-bit-greyscale formats never match even at 340x374.
        for fourcc in [*b"YUYV", *b"NV12", *b"Y16 ", *b"Y10 ", *b"Y12 ", *b"MJPG"] {
            assert_eq!(
                resolve_decision(Some(&ctx), fourcc, RAW_WIDTH, RAW_HEIGHT, true),
                RealtekCropDecision::NotApplicable,
                "non-grey8 fourcc {:?} must not match",
                std::str::from_utf8(&fourcc)
            );
        }
    }

    #[test]
    fn crop_preserves_exact_rows_0_to_340_strips_340_to_374_and_rejects_bad_lengths() {
        let pid = RealtekCropPid::new(0x58F3).expect("allowlisted PID");
        let crop = IrMetadataCrop::Realtek340x374To340x340(pid);
        let raw = make_raw_340x374_frame();
        assert_eq!(raw.len(), 127_160);

        let cropped = crop
            .crop_decoded_luma(
                raw.clone(),
                340,
                374,
                IrPixel::Grey8,
                *b"GREY",
                "/dev/video2",
            )
            .expect("exact 127,160-byte 340x374 GREY frame crops cleanly");
        assert_eq!(cropped.len(), 115_600);
        assert_eq!(cropped.as_slice(), &raw[..115_600]);
        assert!(
            !cropped.contains(&0xEE),
            "trailing metadata sentinel bytes must be completely stripped"
        );

        // Wrong decoded lengths fail closed instead of silently truncating or returning raw.
        for bad_len in [0, 115_600, 127_159, 127_161] {
            let err = crop
                .crop_decoded_luma(
                    vec![0u8; bad_len],
                    340,
                    374,
                    IrPixel::Grey8,
                    *b"GREY",
                    "/dev/video2",
                )
                .expect_err("wrong luma buffer length must fail closed");
            assert!(err.to_string().contains("127160"), "{err}");
        }

        // Wrong pixel type, fourcc, or dimensions fail closed when crop is active.
        assert!(crop
            .crop_decoded_luma(
                raw.clone(),
                340,
                374,
                IrPixel::YuyvLuma,
                *b"GREY",
                "/dev/video2"
            )
            .is_err());
        assert!(crop
            .crop_decoded_luma(
                raw.clone(),
                340,
                374,
                IrPixel::Grey8,
                *b"YUYV",
                "/dev/video2"
            )
            .is_err());
        assert!(crop
            .crop_decoded_luma(
                raw.clone(),
                340,
                340,
                IrPixel::Grey8,
                *b"GREY",
                "/dev/video2"
            )
            .is_err());

        // IrMetadataCrop::None is an exact no-op.
        let untouched = IrMetadataCrop::None
            .crop_decoded_luma(
                raw.clone(),
                340,
                374,
                IrPixel::Grey8,
                *b"GREY",
                "/dev/video2",
            )
            .expect("None crop leaves buffer untouched");
        assert_eq!(untouched, raw);
    }

    #[test]
    fn crop_composes_before_all_four_sensor_rotations_and_flat_cross_snapshot() {
        let pid = RealtekCropPid::new(0x5694).expect("allowlisted PID");
        let crop = IrMetadataCrop::Realtek340x374To340x340(pid);
        let raw = make_raw_340x374_frame();
        let cropped = crop
            .crop_decoded_luma(raw, 340, 374, IrPixel::Grey8, *b"GREY", "/dev/video2")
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
            // 90 deg CCW: top-right -> top-left, bottom-right -> top-right,
            // top-left -> bottom-left, bottom-left -> bottom-right.
            (SensorRotation::Deg90, (0xE2, 0xE4, 0xE1, 0xE3)),
            // 180 deg CCW: bottom-right -> top-left, bottom-left -> top-right,
            // top-right -> bottom-left, top-left -> bottom-right.
            (SensorRotation::Deg180, (0xE4, 0xE3, 0xE2, 0xE1)),
            // 270 deg CCW: bottom-left -> top-left, top-left -> top-right,
            // bottom-right -> bottom-left, top-right -> bottom-right.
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
            assert_eq!(oriented.len(), 115_600);
            assert!(!oriented.contains(&0xEE));
            assert_eq!(oriented[0], tl, "rot={rot:?} TL");
            assert_eq!(oriented[339], tr, "rot={rot:?} TR");
            assert_eq!(oriented[339 * 340], bl, "rot={rot:?} BL");
            assert_eq!(oriented[339 * 340 + 339], br, "rot={rot:?} BR");

            // Flat-cross evaluation on the pre-rotation 340x340 snapshot with the
            // upright rotation produces valid readings matching the clean image.
            let reading =
                evaluate_oriented_flat_cross_saturation(&snapshot, &face_bbox, &landmarks, rot)
                    .expect("flat_cross evaluates on cropped 340x340 snapshot");
            assert!(reading.tight_samples > 0);
            assert!(!reading.tight_washout_flagged);
        }
    }

    #[test]
    fn env_rollback_valve_and_sanitized_log_lines_contract() {
        let _lock = crate::testenv::env_lock();
        {
            let _unset = crate::testenv::EnvGuard::unset(crate::IR_REALTEK_CROP_ENV);
            assert!(crate::realtek_ir_crop_enabled());
        }
        {
            let _zero = crate::testenv::EnvGuard::set(crate::IR_REALTEK_CROP_ENV, "0");
            assert!(!crate::realtek_ir_crop_enabled());
        }
        {
            let _padded_zero = crate::testenv::EnvGuard::set(crate::IR_REALTEK_CROP_ENV, " 0 ");
            assert!(!crate::realtek_ir_crop_enabled());
        }
        {
            let _one = crate::testenv::EnvGuard::set(crate::IR_REALTEK_CROP_ENV, "1");
            assert!(crate::realtek_ir_crop_enabled());
        }

        let ctx = make_fd_context(REALTEK_VID, 0x58C7, "uvcvideo");
        let active = resolve_decision(Some(&ctx), *b"GREY", RAW_WIDTH, RAW_HEIGHT, true);
        let skipped = resolve_decision(Some(&ctx), *b"GREY", RAW_WIDTH, RAW_HEIGHT, false);
        assert_eq!(skipped.crop(), IrMetadataCrop::None);

        let active_line = active
            .log_line("/dev/video2\ninjected")
            .expect("active crop emits log line");
        assert_eq!(active_line.lines().count(), 1);
        assert!(active_line.contains("0bda:58c7"), "{active_line}");
        assert!(active_line.contains("340x374 -> 340x340"), "{active_line}");
        assert!(active_line.contains("active"), "{active_line}");

        let skipped_line = skipped
            .log_line("/dev/video2\rinjected")
            .expect("skipped crop emits log line");
        assert_eq!(skipped_line.lines().count(), 1);
        assert!(skipped_line.contains("0bda:58c7"), "{skipped_line}");
        assert!(
            skipped_line.contains("IRLUME_IR_REALTEK_CROP=0"),
            "{skipped_line}"
        );

        assert!(RealtekCropDecision::NotApplicable
            .log_line("/dev/video2")
            .is_none());
    }

    #[test]
    fn uncrop_norm_helpers_preserve_raw_340x374_sensor_coordinates_across_rotations() {
        let pid = RealtekCropPid::new(0x5690).expect("allowlisted PID");
        let crop = IrMetadataCrop::Realtek340x374To340x340(pid);

        // IrMetadataCrop::None is an exact identity on points and boxes.
        assert_eq!(
            IrMetadataCrop::None.uncrop_norm_point_to_raw_sensor(0.25, 0.5),
            (0.25, 0.5)
        );
        assert_eq!(
            IrMetadataCrop::None.uncrop_norm_bbox_to_raw_sensor([0.1, 0.2, 0.8, 0.9]),
            [0.1, 0.2, 0.8, 0.9]
        );

        // A raw-sensor point (x=102, y=170) and box [68, 34, 272, 306] in 340x374
        // live at identical pixel coordinates in pre-rotation cropped 340x340.
        let (rx, ry) = (102.0f32, 170.0f32);
        let raw_pt = (rx / RAW_WIDTH as f32, ry / RAW_HEIGHT as f32);
        let raw_box = [
            68.0f32 / RAW_WIDTH as f32,
            34.0f32 / RAW_HEIGHT as f32,
            272.0f32 / RAW_WIDTH as f32,
            306.0f32 / RAW_HEIGHT as f32,
        ];
        let crop_pt = (rx / CROPPED_WIDTH as f32, ry / CROPPED_HEIGHT as f32);
        let crop_box = [
            68.0f32 / CROPPED_WIDTH as f32,
            34.0f32 / CROPPED_HEIGHT as f32,
            272.0f32 / CROPPED_WIDTH as f32,
            306.0f32 / CROPPED_HEIGHT as f32,
        ];

        // Forward CCW rotation on normalized cropped coordinates, followed by
        // unrotate then uncrop, recovers raw 340x374 normalized sensor coords
        // across all four V4L2_CID_CAMERA_SENSOR_ROTATION orientations.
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
        let (_, nan_y) = crop.uncrop_norm_point_to_raw_sensor(0.5, f32::NAN);
        assert!(nan_y.is_nan());
        let inf_box = crop.uncrop_norm_bbox_to_raw_sensor([0.1, f32::INFINITY, 0.5, 0.8]);
        assert!(inf_box[1].is_infinite());
    }
}

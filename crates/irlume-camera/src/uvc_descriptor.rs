// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Read a camera's UVC extension units from its USB descriptors.
//!
//! irlume used to look for an IR-emitter control by writing guessed `SET_CUR`
//! payloads to every unit 0..=31 and selector 0..=15 until the IR image got
//! brighter. That destroyed a reporter's camera (#159): on a Lenovo ThinkPad camera
//! (USB 174f:11b4), guessed writes to an undocumented vendor unit left the
//! device unable to enumerate on the USB bus, and no power cycle recovered it.
//!
//! The information needed to avoid that is in the USB configuration descriptor,
//! normally readable without privileges at
//! `/sys/bus/usb/devices/*/descriptors`. It states which extension units exist,
//! what each one is (`guidExtensionCode`), and exactly which control selectors
//! each one implements (`bmControls`). irlume never read any of it.
//!
//! Sysfs can be absent, restricted, or namespaced differently inside a
//! container. That is an error, never a reason to fall back to probing: without
//! the descriptor there is no basis for writing anything, so the emitter simply
//! stays off.
//!
//! This module reads it, so the emitter path can address a documented control on
//! a unit that says it implements it, instead of guessing.
//!
//! The same descriptor also states whether a video function produces infrared
//! data: Microsoft's face-authentication control applies only to such cameras.
//! Discovery reads that statement for nodes that offer only YUYV (ADR-0031 §1),
//! from sysfs alone, and capture re-derives it from the open file descriptor.

use std::path::{Path, PathBuf};

/// `MS_CAMERA_CONTROL_XU`, the extension unit Microsoft defines for its UVC 1.5
/// extensions, in descriptor byte order.
///
/// Microsoft publishes it as `{0F3F95DC-2632-4C4E-92C9-A04782F43BC8}`, but a
/// GUID is stored with its first three components little-endian, so the bytes on
/// the wire are not the bytes as printed. Confirmed against a real descriptor:
/// searching for the printed order finds nothing, searching for the bytes below
/// finds the unit that `lsusb -v` prints with that GUID.
pub const MS_CAMERA_CONTROL_XU: [u8; 16] = [
    0xDC, 0x95, 0x3F, 0x0F, 0x32, 0x26, 0x4E, 0x4C, 0x92, 0xC9, 0xA0, 0x47, 0x82, 0xF4, 0x3B, 0xC8,
];

/// `MSXU_CONTROL_EXPOSURE`. Microsoft UVC 1.5 extended exposure mode control.
pub const MSXU_EXPOSURE: u8 = 0x02;

/// `MSXU_CONTROL_FACE_AUTHENTICATION`. Selects a streaming interface's
/// face-authentication mode, which is what drives the illuminator on the Hello
/// cameras irlume targets.
pub const MSXU_FACE_AUTHENTICATION: u8 = 0x06;

/// `MSXU_CONTROL_CAMERA_EXTRINSICS`. Per-endpoint 3D camera extrinsics table.
pub const MSXU_CAMERA_EXTRINSICS: u8 = 0x07;

/// `MSXU_CONTROL_CAMERA_INTRINSICS`. Per-endpoint pinhole camera intrinsics.
pub const MSXU_CAMERA_INTRINSICS: u8 = 0x08;

/// `MSXU_CONTROL_METADATA`. A unit advertising it can carry per-frame
/// illumination records (`uvc_meta_detect_msxu`); one that cannot leaves the
/// burst's own alternation as the only active-IR evidence (ADR-0031 §4).
pub const MSXU_METADATA: u8 = 0x09;

/// `MSXU_CONTROL_IR_TORCH`. Direct control of the IR lamp's power and mode.
pub const MSXU_IR_TORCH: u8 = 0x0A;

/// SunplusIT isolated IR LED / firmware torch Extension Unit
/// (`{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}`), in USB descriptor little-endian
/// byte order.
///
/// Separate from SunplusIT's primary ASIC/SPI-flash XU chain (`{63610682-...}`,
/// `{C385B80F-...}`, `{7D5A1D99-...}`), exposing only a dedicated 1-byte IR LED
/// control on selector `0x02` (`0x00` OFF, `0x01..=0x64` intensity, `0x65`
/// firmware auto-ON).
pub const SUNPLUS_IR_LED_XU: [u8; 16] = [
    0x91, 0x20, 0x18, 0x52, 0xD0, 0x70, 0xF5, 0x4F, 0xAC, 0xBC, 0x0D, 0x04, 0xCC, 0x5F, 0x5A, 0x64,
];

/// SunplusIT isolated IR LED selector on [`SUNPLUS_IR_LED_XU`].
pub const SUNPLUS_IR_LED_SELECTOR: u8 = 0x02;

/// Expected UVC `GET_LEN` payload size (in bytes) for [`SUNPLUS_IR_LED_XU`]
/// selector [`SUNPLUS_IR_LED_SELECTOR`].
pub const SUNPLUS_IR_LED_LEN: usize = 1;

/// Firmware auto-ON byte for [`SUNPLUS_IR_LED_XU`] selector
/// [`SUNPLUS_IR_LED_SELECTOR`] (`0x00` turns the LED off; `0x65` selects
/// firmware-managed IR LED illumination).
pub const SUNPLUS_IR_LED_AUTO_ON: u8 = 0x65;

/// Realtek ISP Extended Control Extension Unit
/// (`{26B8105A-0713-4870-979D-DA79444BB68E}`), in USB descriptor little-endian
/// byte order.
///
/// Separate from Realtek's denylisted vendor command XU (`{1229A78C-...}`).
/// Selector `0x0E` (`RTK_EXT_MIRAMATRIX_IR_LED_CTL`) exposes a 2-byte IR LED
/// control `[flags & 3, level]` (`0x01` OFF, `0x02` ON).
pub const REALTEK_ISP_EXT_XU: [u8; 16] = [
    0x5A, 0x10, 0xB8, 0x26, 0x13, 0x07, 0x70, 0x48, 0x97, 0x9D, 0xDA, 0x79, 0x44, 0x4B, 0xB6, 0x8E,
];

/// Realtek Mirametrix IR LED selector (`RTK_EXT_MIRAMATRIX_IR_LED_CTL`) on
/// [`REALTEK_ISP_EXT_XU`].
pub const REALTEK_MIRAMETRIX_IR_LED_SELECTOR: u8 = 0x0E;

/// Expected UVC `GET_LEN` payload size (in bytes) for [`REALTEK_ISP_EXT_XU`]
/// selector [`REALTEK_MIRAMETRIX_IR_LED_SELECTOR`].
pub const REALTEK_MIRAMETRIX_IR_LED_LEN: usize = 2;

/// Flag byte (`KSCAMERA_EXTENDEDPROP_VIDEOTORCH_ON`) for
/// [`REALTEK_ISP_EXT_XU`] selector [`REALTEK_MIRAMETRIX_IR_LED_SELECTOR`].
pub const REALTEK_MIRAMETRIX_IR_LED_ON: u8 = 0x02;

/// `KSDATAFORMAT_SUBTYPE_L8_IR` (`{00000032-0002-0010-8000-00aa00389b71}`),
/// in USB descriptor little-endian byte order. Microsoft's UVC IR subtype for
/// uncompressed 8-bit luma-only IR frames (`Data2 == 0x0002`). Linux
/// `uvcvideo` maps this GUID to `V4L2_PIX_FMT_GREY`, stripping the IR tag.
pub const KSMEDIA_L8_IR: [u8; 16] = [
    0x32, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// `KSDATAFORMAT_SUBTYPE_L16_IR` (`{00000051-0002-0010-8000-00aa00389b71}`),
/// in USB descriptor little-endian byte order. Microsoft's UVC IR subtype for
/// uncompressed 16-bit luma-only IR frames (`Data2 == 0x0002`). Linux
/// `uvcvideo` has no `uvc_fmts[]` entry for this GUID and drops it from
/// `VIDIOC_ENUM_FMT`.
pub const KSMEDIA_L16_IR: [u8; 16] = [
    0x51, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// `KSDATAFORMAT_SUBTYPE_MJPG_IR` (`{47504a4d-0002-0010-8000-00aa00389b71}`),
/// in USB descriptor little-endian byte order. Microsoft's UVC IR subtype for
/// MJPEG-compressed luma-only IR frames (`Data2 == 0x0002`). Linux `uvcvideo`
/// has no `uvc_fmts[]` entry for this GUID and drops it from
/// `VIDIOC_ENUM_FMT`.
pub const KSMEDIA_MJPG_IR: [u8; 16] = [
    0x4D, 0x4A, 0x50, 0x47, 0x02, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Microsoft `ksmedia.h` infrared format GUIDs observed in a VideoStreaming
/// interface's raw USB descriptors (`VS_FORMAT_UNCOMPRESSED` or
/// `VS_FORMAT_FRAME_BASED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IrFormatGuid {
    /// `KSDATAFORMAT_SUBTYPE_L8_IR` (mapped to `GREY` by Linux `uvcvideo`).
    L8Ir,
    /// `KSDATAFORMAT_SUBTYPE_L16_IR` (not mapped in Linux `uvcvideo`).
    L16Ir,
    /// `KSDATAFORMAT_SUBTYPE_MJPG_IR` (not mapped in Linux `uvcvideo`).
    MjpgIr,
}

impl IrFormatGuid {
    /// Short identifier for census evidence lines.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::L8Ir => "KSMEDIA_L8_IR",
            Self::L16Ir => "KSMEDIA_L16_IR",
            Self::MjpgIr => "KSMEDIA_MJPG_IR",
        }
    }

    /// Whether upstream Linux `uvcvideo` currently lacks a `uvc_fmts[]` entry
    /// for this GUID and silently drops it from `VIDIOC_ENUM_FMT`.
    #[must_use]
    pub fn kernel_drops_guid(self) -> bool {
        matches!(self, Self::L16Ir | Self::MjpgIr)
    }

    /// V4L2 pixel format fourcc that a supporting Linux `uvcvideo` driver maps
    /// this GUID to (`L8Ir -> GREY`, `L16Ir -> Y16 `, `MjpgIr -> MJPG`).
    #[must_use]
    pub fn expected_v4l2_fourcc(self) -> [u8; 4] {
        match self {
            Self::L8Ir => *b"GREY",
            Self::L16Ir => *b"Y16 ",
            Self::MjpgIr => *b"MJPG",
        }
    }

    fn from_bytes(guid: &[u8]) -> Option<Self> {
        if guid == KSMEDIA_L8_IR {
            Some(Self::L8Ir)
        } else if guid == KSMEDIA_L16_IR {
            Some(Self::L16Ir)
        } else if guid == KSMEDIA_MJPG_IR {
            Some(Self::MjpgIr)
        } else {
            None
        }
    }
}

/// One VideoStreaming interface (`0e:02`, alt-setting 0) whose advertised UVC
/// format descriptors are exclusively kernel-unmapped Microsoft IR GUIDs
/// (`KSMEDIA_L16_IR` and/or `KSMEDIA_MJPG_IR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmappedIrStream {
    /// USB `bInterfaceNumber` of the VideoStreaming interface.
    pub vs_interface: u8,
    /// Distinct kernel-unmapped IR format GUIDs advertised on this interface,
    /// in deterministic order.
    pub guids: Vec<IrFormatGuid>,
}

/// The descriptor-attested YUYV IR cameras that supply no per-frame
/// illumination records: an IR-only USB device whose Microsoft unit advertises
/// the face-authentication control but not the Metadata control (#1069). Their
/// active-IR evidence comes from the burst's own proven alternation, and the
/// reads around a burst are complete only while the seat user cannot open the
/// node, so the packaged udev rule
/// (`packaging/udev/72-irlume-ir-nodes.rules`) removes the `uaccess` tag from
/// exactly these USB identities. `scripts/check-packaging-parity.sh` pins the
/// rule to this table, and the table's test pins each entry against its
/// committed descriptor fixture. An entry must be an IR-only device: the rule
/// matches the whole USB identity, so a composite RGB+IR device would lose its
/// RGB node with it; such a camera needs a finer mechanism, not a table row.
pub const NO_RECORDS_YUYV_IR: &[(u16, u16)] = &[(0x5986, 0x1141)];

const DESC_DEVICE: u8 = 0x01;
const DESC_CONFIGURATION: u8 = 0x02;
const DESC_INTERFACE: u8 = 0x04;
const DESC_ENDPOINT: u8 = 0x05;
const DESC_CS_INTERFACE: u8 = 0x24;
const DESC_SS_ENDPOINT_COMPANION: u8 = 0x30;
const DESC_SSP_ISOCH_ENDPOINT_COMPANION: u8 = 0x31;
const SUBTYPE_VC_HEADER: u8 = 0x01;
const SUBTYPE_PROCESSING_UNIT: u8 = 0x05;
const SUBTYPE_EXTENSION_UNIT: u8 = 0x06;
const SUBTYPE_VS_INPUT_HEADER: u8 = 0x01;
const SUBTYPE_VS_FORMAT_UNCOMPRESSED: u8 = 0x04;
const SUBTYPE_VS_FRAME_UNCOMPRESSED: u8 = 0x05;
const SUBTYPE_VS_FORMAT_MJPEG: u8 = 0x06;
const SUBTYPE_VS_FORMAT_MPEG2TS: u8 = 0x0A;
const SUBTYPE_VS_FORMAT_DV: u8 = 0x0C;
const SUBTYPE_VS_COLORFORMAT: u8 = 0x0D;
const SUBTYPE_VS_FORMAT_FRAME_BASED: u8 = 0x10;
const SUBTYPE_VS_FRAME_FRAME_BASED: u8 = 0x11;
const SUBTYPE_VS_FORMAT_STREAM_BASED: u8 = 0x12;
// UVC 1.5 Table A-6: 0x14 is VS_FRAME_H264 and 0x17 is VS_FRAME_VP8.
const SUBTYPE_VS_FORMAT_H264: u8 = 0x13;
const SUBTYPE_VS_FORMAT_H264_SIMULCAST: u8 = 0x15;
const SUBTYPE_VS_FORMAT_VP8: u8 = 0x16;
const SUBTYPE_VS_FORMAT_VP8_SIMULCAST: u8 = 0x18;
const CLASS_VIDEO: u8 = 0x0E;
const SUBCLASS_VIDEOCONTROL: u8 = 0x01;
const SUBCLASS_VIDEOSTREAMING: u8 = 0x02;

/// USB 2.0 §5.6.4 maximum payload for a single High-Speed isochronous endpoint
/// (`3 * 1024 = 3,072` bytes per `125 us` microframe).
///
/// Used as `irlume`'s conservative combined RGB+IR USB 2.0 pair threshold for
/// preferring uncompressed `NV12` over `YUYV` on composite cameras: the
/// bus-wide USB 2.0 periodic limit is 80% of microframe bus time (`100 us`),
/// which can schedule multiple endpoints totaling more than `3,072 B/uf` on an
/// otherwise idle bus, while capping combined RGB+IR at one full High-Speed
/// endpoint slot preserves shared-hub headroom for audio, HID, and parallel
/// startup.
pub const USB2_HS_CONSERVATIVE_PAIR_THRESHOLD_BYTES_PER_UFRAME: u32 = 3_072;

/// Standard UVC payload header bytes added per microframe in Linux
/// `uvc_fixup_video_ctrl` bandwidth calculation.
pub const UVC_PAYLOAD_HEADER_BYTES: u32 = 12;

const UVC_STANDARD_GUID_TAIL: [u8; 12] = [
    0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Processing Unit `bmControls` bits that only a colour sensor has a use for
/// (UVC 1.5 section 3.7.2.5): hue (D2), saturation (D3), white balance
/// temperature (D6), white balance component (D7), hue auto (D11), white
/// balance temperature auto (D12) and white balance component auto (D13).
///
/// Brightness, contrast, gain, gamma, sharpness, backlight compensation and
/// power-line frequency are deliberately absent: a monochrome IR sensor can
/// reasonably offer each of them, so they say nothing about colour. The
/// ThinkPad T480 IR function advertises no Processing Unit control at all,
/// and its colour sibling advertises 0x157f, of which 0x104c is in this mask.
pub(crate) const PU_COLOUR_CONTROLS: u32 = 0x0000_38CC;
/// One `VC_EXTENSION_UNIT` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUnit {
    pub unit_id: u8,
    pub guid: [u8; 16],
    /// `bmControls`, a little-endian bitmap: bit 0 is selector 1.
    pub bm_controls: Vec<u8>,
    /// `bNumControls`, the count the descriptor claims.
    pub num_controls: u8,
}

impl ExtensionUnit {
    pub fn is_microsoft_xu(&self) -> bool {
        self.guid == MS_CAMERA_CONTROL_XU
    }

    /// Whether this unit is SunplusIT's isolated IR LED extension unit
    /// (`{52182091-70D0-4FF5-ACBC-0D04CC5F5A64}`).
    #[must_use]
    pub fn is_sunplus_ir_led_xu(&self) -> bool {
        self.guid == SUNPLUS_IR_LED_XU
    }

    /// Whether this unit is Realtek's ISP Extended Control extension unit
    /// (`{26B8105A-0713-4870-979D-DA79444BB68E}`).
    #[must_use]
    pub fn is_realtek_isp_ext_xu(&self) -> bool {
        self.guid == REALTEK_ISP_EXT_XU
    }

    /// Whether the unit advertises `selector`.
    ///
    /// UVC numbers control selectors from 1, and `bmControls` bit 0 describes
    /// the first one, so selector N is bit N-1. Checked twice against real
    /// hardware: an ASUS Hello camera's Microsoft-XU reports `20 01 00 00`, and
    /// Microsoft's table puts Face Authentication (0x06) at D5 and Metadata
    /// (0x09) at D8, which is exactly the two bits set.
    ///
    /// A descriptor that sets more bits than `bNumControls` claims is
    /// self-contradictory, and this decides whether irlume writes to hardware,
    /// so such a unit advertises nothing at all rather than being read
    /// optimistically.
    pub fn advertises(&self, selector: u8) -> bool {
        if selector == 0 {
            return false; // 0x00 is MSXU_CONTROL_UNDEFINED; it has no bit.
        }
        if !self.bitmap_is_self_consistent() {
            return false;
        }
        let bit = usize::from(selector - 1);
        match self.bm_controls.get(bit / 8) {
            Some(byte) => byte & (1 << (bit % 8)) != 0,
            None => false,
        }
    }

    fn bitmap_is_self_consistent(&self) -> bool {
        let set: u32 = self.bm_controls.iter().map(|b| b.count_ones()).sum();
        set <= u32::from(self.num_controls)
    }
}

/// Extension units declared by VideoControl interface `interface_number`.
///
/// The interface number matters on composite cameras. The ASUS Hello module this
/// was developed against exposes two independent VideoControl functions on one
/// USB device: interface 0 owns units 4 and 7, interface 2 owns units 10, 11 and
/// the Microsoft-XU at 14. A unit number alone is therefore not an address, and
/// the blind sweep that treated it as one was writing to whatever answered.
///
/// Parsing walks the descriptor chain by `bLength` and only accepts an extension
/// unit while inside the requested VideoControl interface. It never scans for
/// the `0x24 0x06` byte pair directly, because those bytes occur inside other
/// descriptors' payloads.
///
/// The input must contain exactly one configuration, obtained from the active
/// descriptor view returned by this module. An unscoped multi-configuration
/// blob has no authority to select a unit. Malformed tails invalidate the whole
/// result rather than allowing a previously seen prefix to authorize a control.
pub fn extension_units_for_interface(desc: &[u8], interface_number: u8) -> Vec<ExtensionUnit> {
    let mut out = Vec::new();
    let mut in_target_vc = false;
    let mut i = 0usize;
    let mut configurations = 0;

    while i < desc.len() {
        let Some(header_end) = i.checked_add(2) else {
            return Vec::new();
        };
        let Some(header) = desc.get(i..header_end) else {
            return Vec::new();
        };
        let len = usize::from(header[0]);
        // A zero length would not advance, and anything overrunning the buffer
        // means the chain is malformed. Refuse the whole stream, not its tail.
        let Some(end) = i.checked_add(len) else {
            return Vec::new();
        };
        if len < 2 || end > desc.len() {
            return Vec::new();
        }
        let d = &desc[i..end];

        match d[1] {
            DESC_CONFIGURATION => {
                configurations += 1;
                if configurations != 1 || len < 9 || d[5] == 0 {
                    return Vec::new();
                }
                in_target_vc = false;
            }
            DESC_INTERFACE => {
                if len < 9 {
                    return Vec::new();
                }
                in_target_vc = d[2] == interface_number
                    && configurations == 1
                    && d[5] == CLASS_VIDEO
                    && d[6] == SUBCLASS_VIDEOCONTROL;
            }
            DESC_CS_INTERFACE if in_target_vc => {
                if len < 3 {
                    return Vec::new();
                }
                if d[2] == SUBTYPE_EXTENSION_UNIT {
                    let Some(unit) = parse_extension_unit(d) else {
                        return Vec::new();
                    };
                    out.push(unit);
                }
            }
            _ => {}
        }
        i = end;
    }
    out
}

/// Select only bytes belonging to the active configuration, retaining the
/// original device prefix. `bNumConfigurations` in that prefix still describes
/// the physical device; this is an observation view, not a replacement USB blob.
/// Single-configuration devices retain their exact historical descriptor bytes.
/// Exposed only for the untrusted-input fuzz harness; this pure parser does not
/// establish which configuration is active on an actual device.
#[doc(hidden)]
pub fn active_descriptor_view(raw: &[u8], active: u8) -> Option<Vec<u8>> {
    if active == 0 || raw.len() < 18 || raw[0] != 18 || raw[1] != DESC_DEVICE {
        return None;
    }
    let mut seen = [false; 256];
    let mut count = 0usize;
    let mut prefix_end = None;
    let mut selected = None;
    let mut current = None;
    let mut at = 18;
    while at < raw.len() {
        let header = raw.get(at..at.checked_add(2)?)?;
        let length = usize::from(header[0]);
        if length < 2 {
            return None;
        }
        let end = at.checked_add(length)?;
        let descriptor = raw.get(at..end)?;
        match header[1] {
            DESC_DEVICE => return None,
            DESC_CONFIGURATION => {
                if length < 9 {
                    return None;
                }
                if let Some((value, start)) = current {
                    if value == active {
                        selected = Some(start..at);
                    }
                }
                let value = descriptor[5];
                if value == 0 || seen[usize::from(value)] {
                    return None;
                }
                seen[usize::from(value)] = true;
                count += 1;
                prefix_end.get_or_insert(at);
                current = Some((value, at));
            }
            DESC_INTERFACE if length < 9 || current.is_none() => return None,
            _ => {}
        }
        // wTotalLength is explicitly not trustworthy in the Linux sysfs ABI.
        at = end;
    }
    if let Some((value, start)) = current {
        if value == active {
            selected = Some(start..raw.len());
        }
    }
    if count != usize::from(raw[17]) {
        return None;
    }
    let range = selected?;
    let mut view = raw[..prefix_end?].to_vec();
    view.extend_from_slice(&raw[range]);
    Some(view)
}

/// Layout from UVC 1.5 section 3.7.2.7:
///
/// ```text
/// 0  bLength            3  bUnitID           21     bNrInPins = p
/// 1  bDescriptorType    4  guidExtensionCode 22     baSourceID[p]
/// 2  bDescriptorSubtype 20 bNumControls      22+p   bControlSize = n
///                                            23+p   bmControls[n]
/// ```
///
/// Every offset is bounds-checked against the descriptor's own `bLength`: a
/// truncated or inconsistent descriptor yields no unit rather than a read past
/// the end or a bitmap built from neighbouring bytes.
fn parse_extension_unit(d: &[u8]) -> Option<ExtensionUnit> {
    let unit_id = *d.get(3)?;
    let guid: [u8; 16] = d.get(4..20)?.try_into().ok()?;
    let num_in_pins = usize::from(*d.get(21)?);
    let control_size_at = 22 + num_in_pins;
    let control_size = usize::from(*d.get(control_size_at)?);
    let bm_controls = d.get(control_size_at + 1..control_size_at + 1 + control_size)?;
    Some(ExtensionUnit {
        unit_id,
        guid,
        bm_controls: bm_controls.to_vec(),
        num_controls: *d.get(20)?,
    })
}

/// What one VideoControl function declares about itself, from its
/// class-specific descriptors: the streaming interfaces its header lists,
/// each Processing Unit's controls and its extension units.
///
/// Exposed only for the untrusted-input fuzz harness, which pins that
/// [`Self::extension_units`] always equals what
/// [`extension_units_for_interface`] returns for the same input.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoControlFunction {
    /// `baInterfaceNr[]` from the function's one `VC_HEADER`, in the order
    /// the header lists them.
    pub streaming_interfaces: Vec<u8>,
    /// Each `VC_PROCESSING_UNIT`'s `bmControls`, its first four bytes read
    /// little-endian.
    pub processing_controls: Vec<u32>,
    /// Every `VC_EXTENSION_UNIT`, parsed exactly as the emitter path parses
    /// it.
    pub extension_units: Vec<ExtensionUnit>,
}

/// The VideoControl function at `interface_number`, read strictly, or `None`.
///
/// This decides a role (ADR-0031 §1) rather than authorizing a write, but it
/// is held to the same framing rules as [`extension_units_for_interface`]:
/// the walk steps by `bLength` through exactly one configuration, never
/// scans for byte pairs, and any truncated, zero-length or overrunning
/// descriptor refuses the whole answer rather than keeping a prefix. On top
/// of those it refuses a function that has no `VC_HEADER` or more than one,
/// a header too short for the interfaces it counts, a Processing Unit too
/// short for the bitmap it declares, and a header that lists an interface
/// which is not a VideoStreaming interface of the same configuration. It
/// also refuses a `VC_HEADER` whose own `wTotalLength` differs from the
/// header and the terminals and units that follow it (UVC 1.5 Table 3-3;
/// the interrupt endpoint and its class-specific descriptor are not
/// counted), and a terminal or unit whose sources are not sound (see
/// [`source_graph_is_sound`]).
///
/// Like [`active_descriptor_view`], it does not read the configuration's
/// `wTotalLength`: the device writes both the header and the chain, so a
/// length check would prove nothing a device could not also fake, and it
/// would refuse a real IR camera whose file came up short. A chain
/// is judged on the descriptors it holds; one cut inside a descriptor is
/// still malformed. The `VC_HEADER`'s total is another matter: it covers
/// only the control block, which the walk reads whole, so a total that
/// disagrees with that block is an inconsistency inside the descriptors
/// read (#913). Every real control block checked agrees with its total:
/// the T480 pair, the ASUS module, a Logitech BRIO and a NexiGo N930W.
///
/// `extension_units_for_interface` is left as it is on purpose: it decides
/// which bytes irlume may write to a camera (#159), and a parser shared with
/// a new consumer is a parser whose next change can move that decision.
/// This walker reuses only its unit parsing, and a test and the fuzz target
/// pin that both return the same units.
///
/// A well-formed configuration with no VideoControl interface numbered
/// `interface_number` is also `None` here; [`video_control_walk`] keeps that
/// case apart for the role check.
#[doc(hidden)]
pub fn video_control_function(desc: &[u8], interface_number: u8) -> Option<VideoControlFunction> {
    match video_control_walk(desc, interface_number)? {
        VideoControlWalk::Function(function) => Some(function),
        VideoControlWalk::NotVideoControl => None,
    }
}

/// What a strict walk of one configuration found at an interface number.
///
/// `None` from [`video_control_walk`] is malformed framing or an
/// inconsistent function. A walk that consumed the whole configuration
/// without meeting a VideoControl interface with that number says so
/// separately, because the descriptor is then well formed and the node is
/// simply not behind a UVC VideoControl interface (a vendor-class video
/// grabber, for example), and the census reports the two differently.
enum VideoControlWalk {
    Function(VideoControlFunction),
    NotVideoControl,
}

/// The walk behind [`video_control_function`], with the "no such
/// VideoControl interface" outcome kept apart from malformed input.
fn video_control_walk(desc: &[u8], interface_number: u8) -> Option<VideoControlWalk> {
    let mut in_target_vc = false;
    let mut found_target_vc = false;
    let mut configurations = 0;
    let mut declared_interfaces = 0usize;
    let mut vc_block_closed = false;
    // Entity ID to (subtype, source IDs), for the source graph (#913).
    let mut entities = std::collections::BTreeMap::new();
    let mut header_total = None;
    let mut block_length = 0usize;
    let mut endpoint_count = None;
    let mut endpoint_addresses = std::collections::BTreeSet::new();
    let mut headers = 0usize;
    let mut uvc_version = None;
    let mut streaming_interfaces = Vec::new();
    let mut processing_controls = Vec::new();
    let mut extension_units = Vec::new();
    let mut videostreaming = [false; 256];
    let mut interface_alternates = std::collections::BTreeSet::new();
    let mut i = 0usize;

    while i < desc.len() {
        let header = desc.get(i..i.checked_add(2)?)?;
        let len = usize::from(header[0]);
        let end = i.checked_add(len)?;
        if len < 2 || end > desc.len() {
            return None;
        }
        let d = &desc[i..end];

        match d[1] {
            DESC_CONFIGURATION => {
                configurations += 1;
                if configurations != 1 || len < 9 || d[5] == 0 {
                    return None;
                }
                declared_interfaces = usize::from(d[4]);
                in_target_vc = false;
            }
            DESC_INTERFACE => {
                if len < 9 {
                    return None;
                }
                if endpoint_count.is_some_and(|count| count != endpoint_addresses.len()) {
                    return None;
                }
                endpoint_count = Some(usize::from(d[4]));
                endpoint_addresses.clear();
                if configurations != 1 || !interface_alternates.insert((d[2], d[3])) {
                    return None;
                }
                let video = configurations == 1 && d[5] == CLASS_VIDEO;
                if video && d[6] == SUBCLASS_VIDEOSTREAMING && d[3] == 0 && d[2] != interface_number
                {
                    videostreaming[usize::from(d[2])] = true;
                }
                in_target_vc = video && d[2] == interface_number && d[6] == SUBCLASS_VIDEOCONTROL;
                // A VideoControl function has one default alternate. Never
                // combine a header or PU from one alternate with an XU from
                // another, including a duplicate default interface.
                if in_target_vc && (d[3] != 0 || found_target_vc) {
                    return None;
                }
                found_target_vc |= in_target_vc;
                vc_block_closed = false;
            }
            DESC_CS_INTERFACE if in_target_vc => {
                if len < 3 || vc_block_closed {
                    return None;
                }
                if d[2] != SUBTYPE_VC_HEADER && headers != 1 {
                    return None;
                }
                block_length += len;
                // UVC terminals and units share one entity-ID namespace.
                if matches!(d[2], 2..=7) {
                    let id = *d.get(3)?;
                    if id == 0 || entities.contains_key(&id) {
                        return None;
                    }
                    entities.insert(id, (d[2], Vec::new()));
                }
                match d[2] {
                    SUBTYPE_VC_HEADER => {
                        headers += 1;
                        let version = u16::from_le_bytes([*d.get(3)?, *d.get(4)?]);
                        if !matches!(version, 0x0100 | 0x0110 | 0x0150) {
                            return None;
                        }
                        uvc_version = Some(version);
                        header_total =
                            Some(usize::from(u16::from_le_bytes([*d.get(5)?, *d.get(6)?])));
                        let count = usize::from(*d.get(11)?);
                        streaming_interfaces = d.get(12..12 + count)?.to_vec();
                    }
                    SUBTYPE_PROCESSING_UNIT => {
                        // `iProcessing` follows `bmControls` in every UVC
                        // version. UVC 1.1 and later also require the final
                        // `bmVideoStandards` byte.
                        let size = usize::from(*d.get(7)?);
                        let minimum = if uvc_version? >= 0x0110 { 10 } else { 9 };
                        if len < minimum + size {
                            return None;
                        }
                        processing_controls.push(processing_unit_controls(d)?);
                        entities.get_mut(&d[3])?.1.push(d[4]);
                    }
                    2 => {
                        // USB input terminals are eight bytes; camera and
                        // media-transport inputs carry variable control data.
                        let terminal = u16::from_le_bytes([*d.get(4)?, *d.get(5)?]);
                        let minimum = match terminal {
                            0x0201 => 15 + usize::from(*d.get(14)?),
                            0x0202 => {
                                let controls = usize::from(*d.get(8)?);
                                10 + controls + usize::from(*d.get(9 + controls)?)
                            }
                            _ => 8,
                        };
                        if len < minimum {
                            return None;
                        }
                    }
                    3 => {
                        if len < 9 {
                            return None;
                        }
                        entities.get_mut(&d[3])?.1.push(d[7]);
                    }
                    4 => {
                        let pins = usize::from(*d.get(4)?);
                        if len < 6 + pins {
                            return None;
                        }
                        entities
                            .get_mut(&d[3])?
                            .1
                            .extend_from_slice(&d[5..5 + pins]);
                    }
                    7 => {
                        // Both bmControls and bmControlsRuntime have the
                        // declared bControlSize (UVC 1.5 Encoding Unit).
                        if uvc_version? != 0x0150 || len < 7 + 2 * usize::from(*d.get(6)?) {
                            return None;
                        }
                        entities.get_mut(&d[3])?.1.push(d[4]);
                    }
                    SUBTYPE_EXTENSION_UNIT => {
                        // bLength is 24 + bNrInPins + bControlSize, closed
                        // by `iExtension`. The emitter's parser is left as
                        // it is; this walk decides a role, so a unit cut
                        // short is refused.
                        let pins = usize::from(*d.get(21)?);
                        let size = usize::from(*d.get(22 + pins)?);
                        if len < 24 + pins + size {
                            return None;
                        }
                        extension_units.push(parse_extension_unit(d)?);
                        entities
                            .get_mut(&d[3])?
                            .1
                            .extend_from_slice(&d[22..22 + pins]);
                    }
                    _ => return None,
                }
            }
            0x05 => {
                if len < 7
                    || endpoint_count.is_none()
                    || d[2] & 0x0f == 0
                    || d[2] & 0x70 != 0
                    || !endpoint_addresses.insert(d[2])
                {
                    return None;
                }
                if in_target_vc && (d[2] & 0x80 == 0 || d[3] & 0x03 != 0x03) {
                    return None;
                }
                if in_target_vc {
                    vc_block_closed = true;
                }
            }
            _ if in_target_vc => vc_block_closed = true,
            _ => {}
        }
        i = end;
    }

    if endpoint_count.is_some_and(|count| count != endpoint_addresses.len()) {
        return None;
    }
    let interface_count = interface_alternates
        .iter()
        .map(|(number, _)| number)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if interface_count != declared_interfaces {
        return None;
    }
    if !found_target_vc {
        return Some(VideoControlWalk::NotVideoControl);
    }
    if headers != 1 {
        return None;
    }
    if header_total != Some(block_length) {
        return None;
    }
    if !source_graph_is_sound(&entities) {
        return None;
    }
    if streaming_interfaces
        .iter()
        .any(|number| !videostreaming[usize::from(*number)])
    {
        return None;
    }
    Some(VideoControlWalk::Function(VideoControlFunction {
        streaming_interfaces,
        processing_controls,
        extension_units,
    }))
}

/// Every source a terminal or unit names is another entity of the same
/// function that has an output: nonzero, not itself, not an Output
/// Terminal, and the references form no cycle (#913). Every unit has at
/// least one input (UVC 1.5 section 2.3); only an Input Terminal has none.
/// Together these make every entity's inputs lead back to an Input
/// Terminal, so no unit is disconnected from the function it claims to
/// belong to.
///
/// The references are resolved once the whole block has been read, not in
/// descriptor order: the specification leaves the order free, and the T480
/// IR camera and the ASUS module list their Output Terminal before the
/// units it reads. Fan-out, more than one Output Terminal and a unit whose
/// output nothing reads are allowed, as on the Logitech BRIO.
fn source_graph_is_sound(entities: &std::collections::BTreeMap<u8, (u8, Vec<u8>)>) -> bool {
    for (id, (subtype, sources)) in entities {
        if *subtype != 2 && sources.is_empty() {
            return false;
        }
        for source in sources {
            if *source == 0 || source == id {
                return false;
            }
            match entities.get(source) {
                Some((3, _)) | None => return false,
                Some(_) => {}
            }
        }
    }
    // Remove entities whose sources are all removed; what remains after
    // no removal is possible lies on or behind a cycle.
    let mut placed = std::collections::BTreeSet::new();
    loop {
        let before = placed.len();
        for (id, (_, sources)) in entities {
            if !placed.contains(id) && sources.iter().all(|source| placed.contains(source)) {
                placed.insert(*id);
            }
        }
        if placed.len() == entities.len() {
            return true;
        }
        if placed.len() == before {
            return false;
        }
    }
}

/// `bmControls` of one `VC_PROCESSING_UNIT` (UVC 1.5 section 3.7.2.5):
///
/// ```text
/// 0 bLength  3 bUnitID  4 bSourceID  5 wMaxMultiplier  7 bControlSize = n
///                                                      8 bmControls[n]
/// ```
///
/// UVC 1.0 devices end the descriptor after `iProcessing`, later versions
/// add `bmVideoStandards`; neither is read, so the only length that matters
/// is the bitmap's own. The bitmap is little-endian and UVC defines no
/// control above D18, so only its first four bytes are kept. A descriptor
/// too short for the bitmap it declares yields `None`.
fn processing_unit_controls(d: &[u8]) -> Option<u32> {
    let size = usize::from(*d.get(7)?);
    let bitmap = d.get(8..8 + size)?;
    Some(
        bitmap
            .iter()
            .take(4)
            .enumerate()
            .fold(0u32, |bits, (at, byte)| bits | u32::from(*byte) << (8 * at)),
    )
}

/// Why a VideoControl function does not attest that its stream is infrared
/// (ADR-0031 §1). Each variant names the clause that failed, because the
/// census and doctor print it as the evidence for keeping a node RGB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IrFunctionRefusal {
    /// No descriptor could be read for the node: it has no USB parent (a
    /// loopback or platform node), sysfs is absent or restricted, or the
    /// active configuration changed during the read.
    Unreadable,
    /// The descriptor file holds no complete active configuration, the
    /// descriptor chain is truncated or inconsistent, the function has no
    /// single `VC_HEADER`, its header lists an interface that is not
    /// VideoStreaming or states a length its control block does not have, a
    /// terminal or unit names a source that is zero, missing, itself, an
    /// Output Terminal or part of a loop, or a unit has no input.
    Malformed,
    /// The descriptor is well formed, but the node's USB interface is not a
    /// UVC VideoControl interface of the active configuration, as for a
    /// video grabber that uvcvideo does not drive. Kept apart from
    /// [`Self::Malformed`] so the census never calls a sound descriptor
    /// malformed.
    NotVideoControl,
    /// The function lists this many streaming interfaces instead of one, so
    /// its claims cannot be attributed to one node (clause b).
    StreamingInterfaces(usize),
    /// The function has no Microsoft camera-control unit (clause c).
    NoMicrosoftXu,
    /// The function has more than one Microsoft camera-control unit, which
    /// makes the unit ambiguous, as it is for the emitter path (clause c).
    AmbiguousMicrosoftXu,
    /// The Microsoft unit does not advertise selector 0x06 within
    /// `bNumControls` (clause c).
    NoFaceAuthentication,
    /// A Processing Unit advertises these colour controls (clause d).
    ColourProcessing(u32),
}

impl std::fmt::Display for IrFunctionRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable => formatter.write_str("no readable USB descriptor"),
            Self::Malformed => formatter.write_str("the USB descriptor is malformed"),
            Self::NotVideoControl => {
                formatter.write_str("its USB interface is not a UVC VideoControl interface")
            }
            Self::StreamingInterfaces(count) => {
                write!(
                    formatter,
                    "its video function lists {count} streams, not one"
                )
            }
            Self::NoMicrosoftXu => formatter.write_str("no Microsoft camera-control unit"),
            Self::AmbiguousMicrosoftXu => {
                formatter.write_str("more than one Microsoft camera-control unit")
            }
            Self::NoFaceAuthentication => formatter
                .write_str("its Microsoft camera-control unit has no face-authentication control"),
            Self::ColourProcessing(bits) => write!(
                formatter,
                "colour controls advertised (Processing Unit bits 0x{bits:04x})"
            ),
        }
    }
}

/// What an attested VideoControl function stated (ADR-0031 §1): the
/// Microsoft unit carrying the face-authentication control and the one
/// streaming interface the claim belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IrFunctionEvidence {
    pub(crate) msxu_unit: u8,
    pub(crate) streaming_interface: u8,
}

/// What attested a single-stream MJPEG-only USB VideoControl function as
/// infrared under the `IRLUME_IR_MJPG=1` lab gate: either a Microsoft
/// `KSDATAFORMAT_SUBTYPE_MJPG_IR` (`Data2 = 0x0002`) format GUID on its sole
/// VideoStreaming interface, or ADR-0031 §1's single-stream
/// `MS_CAMERA_CONTROL_XU` `0x06` + no-colour-controls evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MjpgIrEvidence {
    /// Single VideoStreaming interface carries `KSDATAFORMAT_SUBTYPE_MJPG_IR`
    /// (`Data2 = 0x0002`).
    MjpgIrGuid { streaming_interface: u8 },
    /// ADR-0031 §1 VideoControl function attestation (one stream, MS-XU
    /// face-authentication control 0x06, no colour Processing Unit controls).
    MsXuFunction(IrFunctionEvidence),
}

/// Whether the VideoControl function at `vc_interface` of the active
/// descriptor view `view` attests an infrared stream (ADR-0031 §1, clauses
/// b to d; clause a, the node's formats, is the caller's).
///
/// Microsoft's UVC 1.5 extensions (section 2.2.2.6) define the
/// face-authentication control as applicable only to cameras that produce
/// infrared data. Its presence alone is not enough: the claim describes a
/// function, so it is attributed to a node only when the function has one
/// streaming interface; a colour function that carries the unit anyway is
/// caught by its colour controls; and a unit whose bitmap contradicts its
/// own `bNumControls` advertises nothing, as for the emitter path. Pure over
/// the bytes, so every clause is testable without a camera.
pub(crate) fn ir_function_evidence(
    view: &[u8],
    vc_interface: u8,
) -> Result<IrFunctionEvidence, IrFunctionRefusal> {
    let function = match video_control_walk(view, vc_interface) {
        Some(VideoControlWalk::Function(function)) => function,
        Some(VideoControlWalk::NotVideoControl) => return Err(IrFunctionRefusal::NotVideoControl),
        None => return Err(IrFunctionRefusal::Malformed),
    };
    let streaming_interface = match function.streaming_interfaces.as_slice() {
        [only] => *only,
        other => return Err(IrFunctionRefusal::StreamingInterfaces(other.len())),
    };
    let mut microsoft = function
        .extension_units
        .iter()
        .filter(|unit| unit.is_microsoft_xu());
    let unit = match (microsoft.next(), microsoft.next()) {
        (Some(only), None) => only,
        (None, _) => return Err(IrFunctionRefusal::NoMicrosoftXu),
        (Some(_), Some(_)) => return Err(IrFunctionRefusal::AmbiguousMicrosoftXu),
    };
    if !unit.advertises(MSXU_FACE_AUTHENTICATION) {
        return Err(IrFunctionRefusal::NoFaceAuthentication);
    }
    let colour = function
        .processing_controls
        .iter()
        .fold(0, |bits, controls| bits | controls)
        & PU_COLOUR_CONTROLS;
    if colour != 0 {
        return Err(IrFunctionRefusal::ColourProcessing(colour));
    }
    Ok(IrFunctionEvidence {
        msxu_unit: unit.unit_id,
        streaming_interface,
    })
}

/// [`ir_function_evidence`] for the function behind `video_device`, from
/// sysfs alone.
///
/// This is the only attestation discovery, the census and the doctor use:
/// it reads the USB device's `descriptors` file and opens nothing under
/// `/dev`, so classifying a node never streams a frame or touches the
/// camera's controls (ADR-0029 §1, §9). Any failure to read is a refusal,
/// which keeps the node RGB.
pub(crate) fn ir_function_evidence_for_node(
    video_device: &str,
) -> Result<IrFunctionEvidence, IrFunctionRefusal> {
    let iface_dir = interface_dir(video_device).map_err(|_| IrFunctionRefusal::Unreadable)?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors").ok_or(IrFunctionRefusal::Unreadable)?;
    ir_function_evidence_from_dirs(&iface_dir, &dev_dir)
}

/// [`ir_function_evidence_for_node`] once the node's USB interface and
/// device directories are known.
///
/// Reading and parsing fail differently on purpose: a missing or restricted
/// file, or a configuration change during the read, is
/// [`IrFunctionRefusal::Unreadable`], while a file that was read but holds
/// no complete active configuration is [`IrFunctionRefusal::Malformed`].
/// The census prints the refusal as the reason a node stayed RGB, and a
/// descriptor that was read is not "unreadable".
fn ir_function_evidence_from_dirs(
    iface_dir: &Path,
    dev_dir: &Path,
) -> Result<IrFunctionEvidence, IrFunctionRefusal> {
    let (raw, configuration, vc_interface) =
        raw_descriptors_from_dirs(iface_dir, dev_dir).map_err(|_| IrFunctionRefusal::Unreadable)?;
    let view = active_descriptor_view(&raw, configuration).ok_or(IrFunctionRefusal::Malformed)?;
    ir_function_evidence(&view, vc_interface)
}

/// Whether the VideoControl function at `vc_interface` of the active
/// descriptor view `view` attests an MJPEG-only infrared stream: accepts
/// either single-VS `KSDATAFORMAT_SUBTYPE_MJPG_IR` (`Data2 = 0x0002`) when
/// the same VideoStreaming interface does not also advertise ordinary
/// non-IR `MJPG`, OR ADR-0031 §1's single-stream + `MS_CAMERA_CONTROL_XU`
/// `0x06` + no colour Processing Unit controls.
pub(crate) fn mjpg_ir_evidence(
    view: &[u8],
    vc_interface: u8,
) -> Result<MjpgIrEvidence, IrFunctionRefusal> {
    let function = match video_control_walk(view, vc_interface) {
        Some(VideoControlWalk::Function(function)) => function,
        Some(VideoControlWalk::NotVideoControl) => return Err(IrFunctionRefusal::NotVideoControl),
        None => return Err(IrFunctionRefusal::Malformed),
    };
    let streaming_interface = match function.streaming_interfaces.as_slice() {
        [only] => *only,
        other => return Err(IrFunctionRefusal::StreamingInterfaces(other.len())),
    };
    let Some((guids, overlapping_fourccs)) = ir_format_scan_for_function(view, vc_interface) else {
        return Err(IrFunctionRefusal::Malformed);
    };
    if guids.contains(&IrFormatGuid::MjpgIr) && !overlapping_fourccs.contains(b"MJPG") {
        return Ok(MjpgIrEvidence::MjpgIrGuid {
            streaming_interface,
        });
    }
    ir_function_evidence(view, vc_interface).map(MjpgIrEvidence::MsXuFunction)
}

/// [`mjpg_ir_evidence`] for the function behind `video_device`, from sysfs
/// alone (never opens `/dev/video*` or streams frames).
pub(crate) fn mjpg_ir_evidence_for_node(
    video_device: &str,
) -> Result<MjpgIrEvidence, IrFunctionRefusal> {
    let iface_dir = interface_dir(video_device).map_err(|_| IrFunctionRefusal::Unreadable)?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors").ok_or(IrFunctionRefusal::Unreadable)?;
    mjpg_ir_evidence_from_dirs(&iface_dir, &dev_dir)
}

fn mjpg_ir_evidence_from_dirs(
    iface_dir: &Path,
    dev_dir: &Path,
) -> Result<MjpgIrEvidence, IrFunctionRefusal> {
    let (raw, configuration, vc_interface) =
        raw_descriptors_from_dirs(iface_dir, dev_dir).map_err(|_| IrFunctionRefusal::Unreadable)?;
    let view = active_descriptor_view(&raw, configuration).ok_or(IrFunctionRefusal::Malformed)?;
    mjpg_ir_evidence(&view, vc_interface)
}

/// Microsoft `KSDATAFORMAT_SUBTYPE_*_IR` format GUIDs advertised on the single
/// VideoStreaming interface owned by VideoControl interface `vc_interface`.
///
/// Follows the same attribution boundary as ADR-0031 §1: a VideoControl
/// function with more than one streaming interface (such as a composite RGB+IR
/// function sharing one VideoControl interface) cannot be attributed to one
/// `/dev/videoN` node from sysfs alone, so this returns `None` rather than
/// risking cross-stream misattribution. Malformed or truncated VS format
/// descriptors also return `None`.
/// Map an ordinary (non-IR) UVC format GUID to the V4L2 fourcc it can expose
/// when that fourcc overlaps an [`IrFormatGuid::expected_v4l2_fourcc`].
fn non_ir_overlapping_fourcc(guid: &[u8]) -> Option<[u8; 4]> {
    if guid.len() != 16 || IrFormatGuid::from_bytes(guid).is_some() {
        return None;
    }
    match &guid[0..4] {
        b"MJPG" => Some(*b"MJPG"),
        b"Y16 " | b"INVZ" => Some(*b"Y16 "),
        b"GREY" | b"Y800" | b"Y8  " | b"INVI" => Some(*b"GREY"),
        _ => None,
    }
}

/// Microsoft `ksmedia.h` IR format GUIDs AND any overlapping ordinary (non-IR)
/// V4L2 fourccs (`MJPG`, `Y16 `, `GREY`) advertised on the single
/// VideoStreaming interface owned by VideoControl interface `vc_interface`.
///
/// Follows the same attribution boundary as ADR-0031 §1: a VideoControl
/// function with more than one streaming interface (such as a composite RGB+IR
/// function sharing one VideoControl interface) cannot be attributed to one
/// `/dev/videoN` node from sysfs alone, so this returns `None` rather than
/// risking cross-stream misattribution. Malformed or truncated VS format
/// descriptors also return `None`.
#[doc(hidden)]
pub fn ir_format_scan_for_function(
    desc: &[u8],
    vc_interface: u8,
) -> Option<(Vec<IrFormatGuid>, Vec<[u8; 4]>)> {
    let function = video_control_function(desc, vc_interface)?;
    let [streaming_interface] = function.streaming_interfaces.as_slice() else {
        return None;
    };
    let mut in_target_vs = false;
    let mut vs_block_closed = false;
    let mut found = std::collections::BTreeSet::new();
    let mut overlapping_non_ir = std::collections::BTreeSet::new();
    let mut i = 0usize;
    while i < desc.len() {
        let len = usize::from(desc[i]);
        let end = i.checked_add(len)?;
        if len < 2 || end > desc.len() {
            return None;
        }
        let d = &desc[i..end];
        match d[1] {
            DESC_INTERFACE if len >= 9 => {
                in_target_vs = d[2] == *streaming_interface
                    && d[3] == 0
                    && d[5] == CLASS_VIDEO
                    && d[6] == SUBCLASS_VIDEOSTREAMING;
                vs_block_closed = false;
            }
            DESC_CS_INTERFACE if in_target_vs => {
                if len < 3 || vs_block_closed {
                    return None;
                }
                match d[2] {
                    SUBTYPE_VS_FORMAT_UNCOMPRESSED => {
                        if len < 27 {
                            return None;
                        }
                        if let Some(guid) = IrFormatGuid::from_bytes(&d[5..21]) {
                            found.insert(guid);
                        } else if let Some(fourcc) = non_ir_overlapping_fourcc(&d[5..21]) {
                            overlapping_non_ir.insert(fourcc);
                        }
                    }
                    SUBTYPE_VS_FORMAT_FRAME_BASED => {
                        if len < 28 {
                            return None;
                        }
                        if let Some(guid) = IrFormatGuid::from_bytes(&d[5..21]) {
                            found.insert(guid);
                        } else if let Some(fourcc) = non_ir_overlapping_fourcc(&d[5..21]) {
                            overlapping_non_ir.insert(fourcc);
                        }
                    }
                    SUBTYPE_VS_FORMAT_MJPEG => {
                        if len < 11 {
                            return None;
                        }
                        overlapping_non_ir.insert(*b"MJPG");
                    }
                    _ => {}
                }
            }
            _ if in_target_vs => vs_block_closed = true,
            _ => {}
        }
        i = end;
    }
    Some((
        found.into_iter().collect(),
        overlapping_non_ir.into_iter().collect(),
    ))
}

/// Microsoft `ksmedia.h` IR format GUIDs advertised on the single
/// VideoStreaming interface owned by VideoControl interface `vc_interface`.
#[doc(hidden)]
pub fn ir_format_guids_for_function(desc: &[u8], vc_interface: u8) -> Option<Vec<IrFormatGuid>> {
    ir_format_scan_for_function(desc, vc_interface).map(|(guids, _)| guids)
}

/// Passively scan a raw USB `descriptors` blob for VideoStreaming interfaces
/// whose format descriptors are exclusively kernel-unmapped Microsoft IR GUIDs
/// (`KSMEDIA_L16_IR` / `KSMEDIA_MJPG_IR`).
///
/// Selects the active configuration via [`active_descriptor_view`] and inspects
/// every VideoStreaming interface (`0e:02`, alt-setting 0) whose interface
/// number is listed in `target_interfaces` or owned by a VideoControl interface
/// (`0e:01`, alt-setting 0, via its `VC_HEADER` `baInterfaceNr` array) listed
/// in `target_interfaces`. Handles both single-stream VideoControl functions
/// and multi-stream composite functions where `uvc_probe` unwound every
/// interface.
///
/// Emits an [`UnmappedIrStream`] only when the VideoStreaming interface
/// advertises at least one UVC format descriptor and every advertised format
/// descriptor on that interface is a kernel-unmapped IR GUID. Malformed or
/// truncated descriptors fail closed returning an empty list.
#[must_use]
pub fn unmapped_ir_streams_in_descriptors(
    raw: &[u8],
    configuration: u8,
    target_interfaces: &[u8],
) -> Vec<UnmappedIrStream> {
    if target_interfaces.is_empty() {
        return Vec::new();
    }
    let Some(view) = active_descriptor_view(raw, configuration) else {
        return Vec::new();
    };
    if view.len() < 18 || view[0] != 18 || view[1] != DESC_DEVICE {
        return Vec::new();
    }

    let mut target_set = [false; 256];
    let mut targeted_vs = [false; 256];
    for &iface in target_interfaces {
        target_set[usize::from(iface)] = true;
        targeted_vs[usize::from(iface)] = true;
    }

    #[derive(Default)]
    struct VsFormatScan {
        total_formats: usize,
        unmapped_ir_formats: usize,
        unmapped_guids: std::collections::BTreeSet<IrFormatGuid>,
    }

    let mut configurations = 0usize;
    let mut seen_iface_alt = std::collections::BTreeSet::new();
    let mut current_vc: Option<u8> = None;
    let mut vc_saw_header = false;
    let mut vc_block_closed = false;
    let mut current_vs: Option<u8> = None;
    let mut vs_block_closed = false;
    let mut vs_scans: std::collections::BTreeMap<u8, VsFormatScan> =
        std::collections::BTreeMap::new();

    let mut i = 18usize;
    while i < view.len() {
        let Some(header_end) = i.checked_add(2) else {
            return Vec::new();
        };
        let Some(header) = view.get(i..header_end) else {
            return Vec::new();
        };
        let len = usize::from(header[0]);
        let Some(end) = i.checked_add(len) else {
            return Vec::new();
        };
        if len < 2 || end > view.len() {
            return Vec::new();
        }
        let d = &view[i..end];

        match d[1] {
            DESC_DEVICE => return Vec::new(),
            DESC_CONFIGURATION => {
                configurations += 1;
                if configurations != 1 || len < 9 || d[5] != configuration || d[5] == 0 {
                    return Vec::new();
                }
                current_vc = None;
                vc_saw_header = false;
                vc_block_closed = false;
                current_vs = None;
                vs_block_closed = false;
            }
            DESC_INTERFACE => {
                if len < 9 || configurations != 1 || !seen_iface_alt.insert((d[2], d[3])) {
                    return Vec::new();
                }
                current_vc = None;
                vc_saw_header = false;
                vc_block_closed = false;
                current_vs = None;
                vs_block_closed = false;
                if d[5] == CLASS_VIDEO && d[3] == 0 {
                    if d[6] == SUBCLASS_VIDEOCONTROL {
                        current_vc = Some(d[2]);
                    } else if d[6] == SUBCLASS_VIDEOSTREAMING {
                        current_vs = Some(d[2]);
                        vs_scans.entry(d[2]).or_default();
                    }
                }
            }
            DESC_CS_INTERFACE if current_vc.is_some() => {
                if len < 3 || vc_block_closed {
                    return Vec::new();
                }
                if d[2] == SUBTYPE_VC_HEADER {
                    if vc_saw_header || len < 12 {
                        return Vec::new();
                    }
                    vc_saw_header = true;
                    let count = usize::from(d[11]);
                    let Some(streams) = d.get(12..12 + count) else {
                        return Vec::new();
                    };
                    if let Some(vc_iface) = current_vc {
                        if target_set[usize::from(vc_iface)] {
                            for &vs in streams {
                                targeted_vs[usize::from(vs)] = true;
                            }
                        }
                    }
                }
            }
            DESC_CS_INTERFACE if current_vs.is_some() => {
                if len < 3 || vs_block_closed {
                    return Vec::new();
                }
                let Some(vs_iface) = current_vs else {
                    return Vec::new();
                };
                let Some(scan) = vs_scans.get_mut(&vs_iface) else {
                    return Vec::new();
                };
                match d[2] {
                    SUBTYPE_VS_FORMAT_UNCOMPRESSED => {
                        if len < 27 {
                            return Vec::new();
                        }
                        scan.total_formats += 1;
                        if let Some(guid) = IrFormatGuid::from_bytes(&d[5..21]) {
                            if guid.kernel_drops_guid() {
                                scan.unmapped_ir_formats += 1;
                                scan.unmapped_guids.insert(guid);
                            }
                        }
                    }
                    SUBTYPE_VS_FORMAT_FRAME_BASED => {
                        if len < 28 {
                            return Vec::new();
                        }
                        scan.total_formats += 1;
                        if let Some(guid) = IrFormatGuid::from_bytes(&d[5..21]) {
                            if guid.kernel_drops_guid() {
                                scan.unmapped_ir_formats += 1;
                                scan.unmapped_guids.insert(guid);
                            }
                        }
                    }
                    SUBTYPE_VS_FORMAT_MJPEG => {
                        if len < 11 {
                            return Vec::new();
                        }
                        scan.total_formats += 1;
                    }
                    SUBTYPE_VS_FORMAT_MPEG2TS
                    | SUBTYPE_VS_FORMAT_DV
                    | SUBTYPE_VS_FORMAT_STREAM_BASED
                    | SUBTYPE_VS_FORMAT_H264
                    | SUBTYPE_VS_FORMAT_H264_SIMULCAST
                    | SUBTYPE_VS_FORMAT_VP8
                    | SUBTYPE_VS_FORMAT_VP8_SIMULCAST => {
                        scan.total_formats += 1;
                    }
                    _ => {}
                }
            }
            _ if current_vc.is_some() => vc_block_closed = true,
            _ if current_vs.is_some() => vs_block_closed = true,
            _ => {}
        }
        i = end;
    }

    if configurations != 1 {
        return Vec::new();
    }

    vs_scans
        .into_iter()
        .filter(|(vs_iface, scan)| {
            targeted_vs[usize::from(*vs_iface)]
                && scan.total_formats > 0
                && scan.unmapped_ir_formats == scan.total_formats
        })
        .map(|(vs_interface, scan)| UnmappedIrStream {
            vs_interface,
            guids: scan.unmapped_guids.into_iter().collect(),
        })
        .collect()
}

/// Passively inspect a USB device's sysfs `descriptors` file for unbound
/// VideoStreaming interfaces that advertise exclusively kernel-unmapped
/// Microsoft IR GUIDs (`KSMEDIA_L16_IR` / `KSMEDIA_MJPG_IR`).
///
/// Reads only `<dev_dir>/bConfigurationValue`, `<dev_dir>/descriptors`, and
/// optional `<iface>/bInterfaceNumber` attributes from sysfs; never opens
/// any video device node or issues USB control transfers. Fails closed
/// returning an empty list on missing, unreadable, inconsistent, or
/// malformed sysfs files.
#[must_use]
pub fn unmapped_ir_streams_for_usb_device(
    dev_dir: &Path,
    unbound_iface_names: &[String],
) -> Vec<UnmappedIrStream> {
    if unbound_iface_names.is_empty() {
        return Vec::new();
    }
    let Some(configuration) =
        read_decimal_u8(&dev_dir.join("bConfigurationValue")).filter(|value| *value != 0)
    else {
        return Vec::new();
    };
    let Ok(raw) = std::fs::read(dev_dir.join("descriptors")) else {
        return Vec::new();
    };
    if read_decimal_u8(&dev_dir.join("bConfigurationValue")) != Some(configuration) {
        return Vec::new();
    }
    let mut targets = Vec::new();
    for iface_name in unbound_iface_names {
        if let Some(iface_num) =
            resolve_unbound_interface_number(dev_dir, configuration, iface_name)
        {
            targets.push(iface_num);
        }
    }
    if targets.is_empty() {
        return Vec::new();
    }
    unmapped_ir_streams_in_descriptors(&raw, configuration, &targets)
}

fn parse_decimal_u8(raw: &str) -> Option<u8> {
    let raw = raw.trim();
    (!raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| raw.parse().ok())
        .flatten()
}

fn read_decimal_u8(path: &Path) -> Option<u8> {
    let raw = std::fs::read_to_string(path).ok()?;
    parse_decimal_u8(&raw)
}

fn read_optional_hex_u8(path: &Path) -> Result<Option<u8>, ()> {
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(());
            }
            u8::from_str_radix(trimmed, 16).map(Some).map_err(|_| ())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn resolve_unbound_interface_number(
    dev_dir: &Path,
    active_configuration: u8,
    iface_name: &str,
) -> Option<u8> {
    let (dev_part, cfg_if) = iface_name.split_once(':')?;
    if dev_part.is_empty()
        || dev_part.starts_with('.')
        || dev_part.ends_with('.')
        || dev_part.contains("..")
        || !dev_part
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '.')
    {
        return None;
    }
    if dev_dir.file_name().and_then(|name| name.to_str()) != Some(dev_part) {
        return None;
    }
    let (cfg_str, if_str) = cfg_if.split_once('.')?;
    let cfg = parse_decimal_u8(cfg_str)?;
    if cfg != active_configuration {
        return None;
    }
    let parsed_if = parse_decimal_u8(if_str)?;

    // Prefer sysfs `bInterfaceNumber` (hex) when present under either the
    // device directory (real `/sys/devices/...` hierarchy) or its parent
    // directory (`/sys/bus/usb/devices` sibling layout), falling back to
    // the decimal `<ifnum>` suffix for minimal synthetic fixtures.
    let from_child =
        read_optional_hex_u8(&dev_dir.join(iface_name).join("bInterfaceNumber")).ok()?;
    if let Some(hex_if) = from_child {
        return (hex_if == parsed_if).then_some(hex_if);
    }
    if let Some(parent) = dev_dir.parent() {
        let from_sibling =
            read_optional_hex_u8(&parent.join(iface_name).join("bInterfaceNumber")).ok()?;
        if let Some(hex_if) = from_sibling {
            return (hex_if == parsed_if).then_some(hex_if);
        }
    }
    Some(parsed_if)
}

/// Summary of the documented Microsoft `MS_CAMERA_CONTROL_XU` extension unit
/// (`{0F3F95DC-2632-4C4E-92C9-A04782F43BC8}`) on one VideoControl interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsXuSummary {
    pub unit_id: u8,
    pub face_auth: bool,
    pub metadata: bool,
    pub ir_torch: bool,
}

impl MsXuSummary {
    /// Human-readable comma-separated summary of the tracked MS-XU controls,
    /// or `"none"` when all three tracked bits are clear.
    #[must_use]
    pub fn controls_label(&self) -> String {
        let mut parts = Vec::with_capacity(3);
        if self.face_auth {
            parts.push("face-auth");
        }
        if self.metadata {
            parts.push("metadata");
        }
        if self.ir_torch {
            parts.push("ir-torch");
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(", ")
        }
    }
}

impl From<MsXuSummary> for irlume_common::diagnostics::SanitizedMsXu {
    fn from(summary: MsXuSummary) -> Self {
        Self {
            unit_id: summary.unit_id,
            face_auth: summary.face_auth,
            metadata: summary.metadata,
            ir_torch: summary.ir_torch,
        }
    }
}

/// Share-safe passive UVC descriptor metadata for one VideoControl function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcDescriptorSummary {
    /// USB Device Descriptor `bcdDevice` (hardware/firmware revision in BCD).
    pub bcd_device: u16,
    /// UVC Class-Specific `VC_HEADER` `bcdUVC`, when a single well-formed
    /// default-alternate VideoControl header is present for the interface.
    pub bcd_uvc: Option<u16>,
    /// Self-consistent, unambiguous Microsoft `MS_CAMERA_CONTROL_XU` summary
    /// on this VideoControl interface, when present.
    pub ms_xu: Option<MsXuSummary>,
}

impl From<UvcDescriptorSummary> for irlume_common::diagnostics::SanitizedUvcDescriptor {
    fn from(summary: UvcDescriptorSummary) -> Self {
        Self {
            bcd_device: summary.bcd_device,
            bcd_uvc: summary.bcd_uvc,
            ms_xu: summary.ms_xu.map(Into::into),
        }
    }
}

/// Passively parse `bcdDevice`, `bcdUVC`, and Microsoft `MS_CAMERA_CONTROL_XU`
/// capabilities for VideoControl `interface_number` from one active USB
/// descriptor view (as returned by [`active_descriptor_view`]).
///
/// Fails closed (`None`) on truncated descriptors, zero/short lengths, extra
/// device descriptors, multiple configurations, duplicate default-alternate
/// target VideoControl interfaces, or duplicate `VC_HEADER` descriptors.
/// Ambiguous or self-contradictory `MS_CAMERA_CONTROL_XU` units fail closed on
/// `ms_xu` (`None`) while retaining `bcd_device` and `bcd_uvc`. Never reads
/// string descriptors or serial numbers.
#[must_use]
pub fn parse_uvc_descriptor_summary(
    active_view: &[u8],
    interface_number: u8,
) -> Option<UvcDescriptorSummary> {
    if active_view.len() < 18 || active_view[0] != 18 || active_view[1] != DESC_DEVICE {
        return None;
    }
    let bcd_device = u16::from_le_bytes([active_view[12], active_view[13]]);
    let mut configurations = 0usize;
    let mut found_target_vc = false;
    let mut in_target_vc = false;
    let mut vc_block_closed = false;
    let mut bcd_uvc: Option<u16> = None;
    let mut ms_xu: Option<MsXuSummary> = None;
    let mut ms_xu_ambiguous = false;

    let mut i = 18usize;
    while i < active_view.len() {
        let header_end = i.checked_add(2)?;
        let header = active_view.get(i..header_end)?;
        let len = usize::from(header[0]);
        let end = i.checked_add(len)?;
        if len < 2 || end > active_view.len() {
            return None;
        }
        let d = &active_view[i..end];

        match d[1] {
            DESC_DEVICE => return None,
            DESC_CONFIGURATION => {
                configurations += 1;
                if configurations != 1 || len < 9 || d[5] == 0 {
                    return None;
                }
                in_target_vc = false;
                vc_block_closed = false;
            }
            DESC_INTERFACE => {
                if len < 9 || configurations != 1 {
                    return None;
                }
                let is_target_vc = d[2] == interface_number
                    && d[5] == CLASS_VIDEO
                    && d[6] == SUBCLASS_VIDEOCONTROL;
                if is_target_vc && d[3] == 0 {
                    if found_target_vc {
                        return None;
                    }
                    found_target_vc = true;
                    in_target_vc = true;
                    vc_block_closed = false;
                } else {
                    in_target_vc = false;
                    vc_block_closed = false;
                }
            }
            DESC_CS_INTERFACE if in_target_vc => {
                if len < 3 || vc_block_closed {
                    return None;
                }
                match d[2] {
                    SUBTYPE_VC_HEADER => {
                        if bcd_uvc.is_some() || len < 12 {
                            return None;
                        }
                        let in_collection = usize::from(d[11]);
                        if len < 12 + in_collection {
                            return None;
                        }
                        bcd_uvc = Some(u16::from_le_bytes([d[3], d[4]]));
                    }
                    SUBTYPE_EXTENSION_UNIT => {
                        // bLength is 24 + bNrInPins + bControlSize, closed by iExtension.
                        let pins = usize::from(*d.get(21)?);
                        let control_size = usize::from(*d.get(22 + pins)?);
                        if len < 24 + pins + control_size {
                            return None;
                        }
                        let unit = parse_extension_unit(d)?;
                        if unit.is_microsoft_xu() && !ms_xu_ambiguous {
                            if unit.unit_id == 0
                                || !unit.bitmap_is_self_consistent()
                                || ms_xu.is_some()
                            {
                                ms_xu = None;
                                ms_xu_ambiguous = true;
                            } else {
                                ms_xu = Some(MsXuSummary {
                                    unit_id: unit.unit_id,
                                    face_auth: unit.advertises(MSXU_FACE_AUTHENTICATION),
                                    metadata: unit.advertises(MSXU_METADATA),
                                    ir_torch: unit.advertises(MSXU_IR_TORCH),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ if in_target_vc => vc_block_closed = true,
            _ => {}
        }
        i = end;
    }

    if configurations != 1 {
        return None;
    }
    Some(UvcDescriptorSummary {
        bcd_device,
        bcd_uvc,
        ms_xu,
    })
}

/// Derive passive UVC descriptor metadata from an already-collected
/// [`CameraIdentity`] without extra sysfs I/O.
pub(crate) fn uvc_descriptor_summary_from_identity(
    identity: &CameraIdentity,
) -> Option<UvcDescriptorSummary> {
    let view = active_descriptor_view(&identity.descriptors, identity.active_configuration)?;
    parse_uvc_descriptor_summary(&view, identity.interface_number)
}

/// [`parse_uvc_descriptor_summary`] for the USB device behind `video_device`,
/// read passively from sysfs alone (never opens `/dev/video*`).
pub(crate) fn uvc_descriptor_summary_for_node(video_device: &str) -> Option<UvcDescriptorSummary> {
    let iface_dir = interface_dir(video_device).ok()?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors")?;
    let (raw, configuration, vc_interface) =
        raw_descriptors_from_dirs(&iface_dir, &dev_dir).ok()?;
    let view = active_descriptor_view(&raw, configuration)?;
    parse_uvc_descriptor_summary(&view, vc_interface)
}

/// [`ir_format_guids_for_function`] for the USB device behind `video_device`,
/// read passively from sysfs alone (never opens `/dev/video*`).
pub(crate) fn ir_format_scan_for_node(
    video_device: &str,
) -> Option<(Vec<IrFormatGuid>, Vec<[u8; 4]>)> {
    let iface_dir = interface_dir(video_device).ok()?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors")?;
    let (raw, configuration, vc_interface) =
        raw_descriptors_from_dirs(&iface_dir, &dev_dir).ok()?;
    let view = active_descriptor_view(&raw, configuration)?;
    ir_format_scan_for_function(&view, vc_interface)
}

/// The USB `idVendor:idProduct` behind `video_device`.
///
/// A camera is identified by what the USB bus says it is, not by the V4L card
/// string. `card.contains("ASUS")` matched any camera with that word in its
/// name and wrote nine bytes to it.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn usb_ids(video_device: &str) -> std::io::Result<(u16, u16)> {
    let dir = usb_device_dir(video_device)?;
    let vid = read_hex_u16(&dir.join("idVendor"))
        .ok_or_else(|| bad(format!("{} has no idVendor", dir.display())))?;
    let pid = read_hex_u16(&dir.join("idProduct"))
        .ok_or_else(|| bad(format!("{} has no idProduct", dir.display())))?;
    Ok((vid, pid))
}

fn read_hex_u16(path: &Path) -> Option<u16> {
    u16::from_str_radix(std::fs::read_to_string(path).ok()?.trim(), 16).ok()
}

/// The active USB descriptor view and VideoControl interface number backing
/// `video_device` (for example `/dev/video2`).
///
/// uvcvideo binds a video node to its VideoControl interface, so the interface
/// number comes straight from sysfs and no descriptor-level association is
/// needed: `/dev/video0` resolves to `3-5:1.0` and `/dev/video2` to `3-5:1.2` on
/// the two-function camera above.
///
/// An unreadable descriptor is an error, never a reason to fall back to probing.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn usb_context(video_device: &str) -> std::io::Result<(Vec<u8>, u8)> {
    let iface_dir = interface_dir(video_device)?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors")
        .ok_or_else(|| bad("no USB descriptor parent for the interface".into()))?;
    let (descriptors, configuration, interface_number) =
        descriptor_context_from_dirs(&iface_dir, &dev_dir)?;
    let view = active_descriptor_view(&descriptors, configuration)
        .ok_or_else(|| bad("invalid active USB descriptor view".into()))?;
    Ok((view, interface_number))
}

/// Everything needed to decide whether a control may be written, resolved from
/// the open file descriptor that will receive the write.
///
/// Taking a path here instead would let the descriptor that authorises a write
/// and the device that receives it be two different cameras: a path can be
/// re-pointed by a replug between the check and the ioctl, and nothing stops a
/// caller passing an `fd` and a path that disagree. A file descriptor names a
/// kernel object. `/sys/dev/char/<major>:<minor>` turns that back into the exact
/// sysfs node, so the answer describes the device being written to.
pub struct CameraIdentity {
    /// Complete cached USB descriptor blob, including inactive configurations.
    /// All of these bytes remain identity evidence. Use descriptor_fingerprint
    /// to bind that evidence to the separately observed active configuration.
    pub descriptors: Vec<u8>,
    /// bConfigurationValue observed and checked against the fd's interface.
    pub active_configuration: u8,
    pub interface_number: u8,
    pub vid: u16,
    pub pid: u16,
    /// The USB serial string, when the device publishes one.
    ///
    /// NOT a unique physical identity, and must not be trusted as one: the ASUS
    /// module this project develops against reports `200901010001`, a batch
    /// number of the kind webcam vendors repeat across every unit they ship.
    /// It narrows a match; it does not settle one.
    pub serial: Option<String>,
    /// Resolved sysfs path of the USB DEVICE, `/devices/...` with no `/sys`
    /// prefix and no interface suffix.
    ///
    /// The only identifier here that distinguishes two identical units attached
    /// at the same time, because it names the port rather than the model. It is
    /// stable across reboots for a fixed port and changes when the device is
    /// moved to another one, which is the right way round for a record that has
    /// to survive a power loss.
    ///
    /// It is NOT a physical-device identity. The kernel calls it the device's
    /// key "at that point in time": the same path is reused by whatever is
    /// plugged into that port next. So a path match says "the same place", never
    /// "the same camera", and anything authorising a write on a path match alone
    /// is trusting a port.
    pub usb_devpath: String,
}

/// USB connection facts whose change invalidates a concurrency measurement.
#[derive(Debug)]
pub(crate) struct UsbConnectionFacts {
    pub(crate) controller_devpath: String,
    /// Exact sysfs `speed` value in thousandths of a megabit per second.
    pub(crate) speed_millimbps: u64,
    pub(crate) driver: String,
}

/// Persistent camera identity and connection facts resolved from one live fd.
pub(crate) struct FdCameraContext {
    pub(crate) identity: CameraIdentity,
    pub(crate) connection: UsbConnectionFacts,
}

#[cfg(test)]
pub(crate) fn make_fd_context(vid: u16, pid: u16, driver: &str) -> FdCameraContext {
    FdCameraContext {
        identity: CameraIdentity {
            descriptors: Vec::new(),
            active_configuration: 1,
            interface_number: 2,
            vid,
            pid,
            serial: None,
            usb_devpath: "/devices/pci0000:00/0000:00:14.0/usb1/1-4".into(),
        },
        connection: UsbConnectionFacts {
            controller_devpath: "/devices/pci0000:00/0000:00:14.0".into(),
            speed_millimbps: 480_000,
            driver: driver.into(),
        },
    }
}

#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn identity_from_fd(fd: std::os::raw::c_int) -> std::io::Result<CameraIdentity> {
    let (iface_dir, dev_dir) = fd_usb_dirs(fd)?;
    identity_from_dirs(&iface_dir, &dev_dir)
}

/// Resolve qualification identity and link facts from the fd that will stream.
///
/// Missing controller, speed, or driver evidence is an error. Concurrent
/// authority must never be scoped by an invented default.
pub(crate) fn identity_and_connection_from_fd(
    fd: std::os::raw::c_int,
) -> std::io::Result<FdCameraContext> {
    let (iface_dir, dev_dir) = fd_usb_dirs(fd)?;
    Ok(FdCameraContext {
        identity: identity_from_dirs(&iface_dir, &dev_dir)?,
        connection: connection_facts_from_dirs(&dev_dir, &iface_dir, &crate::hostfs::sys_root())?,
    })
}

/// Resolve only the parent USB device sysfs path (`/devices/...`, no interface
/// suffix) for an already-opened video descriptor.
///
/// Used as a zero-overhead fallback by `usb_open_lock` when strict descriptor
/// or link-fact parsing returned `None` on a real USB camera, while still
/// returning an error for non-USB or synthetic endpoints.
pub(crate) fn usb_devpath_from_fd(fd: std::os::raw::c_int) -> std::io::Result<String> {
    let (_, dev_dir) = fd_usb_dirs(fd)?;
    Ok(devpath_from_dev_dir(&dev_dir))
}

fn devpath_from_dev_dir(dev_dir: &Path) -> String {
    dev_dir
        .strip_prefix(crate::hostfs::sys_root())
        .map(|p| std::path::Path::new("/").join(p))
        .unwrap_or_else(|_| dev_dir.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn fd_usb_dirs(fd: std::os::raw::c_int) -> std::io::Result<(PathBuf, PathBuf)> {
    let (major, minor) = device_numbers(fd)?;
    usb_dirs_for_numbers(major, minor)
}

/// Metadata-only observation for a non-authoritative time-budget hint.
/// Unlike the fd collector, this never opens the video node or issues ioctls.
/// Path/stat/sysfs races are acceptable only because capture revalidates its
/// own fd-derived contract; this observation must never authorize capture.
pub(crate) fn identity_and_connection_for_budget_hint(
    path: &str,
) -> std::io::Result<(CameraIdentity, UsbConnectionFacts)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = std::fs::metadata(path)?;
    if !metadata.file_type().is_char_device() {
        return Err(bad("budget hint requires a character-device path".into()));
    }
    let (iface_dir, dev_dir) =
        usb_dirs_for_numbers(libc::major(metadata.rdev()), libc::minor(metadata.rdev()))?;
    Ok((
        identity_from_dirs(&iface_dir, &dev_dir)?,
        connection_facts_from_dirs(&dev_dir, &iface_dir, &crate::hostfs::sys_root())?,
    ))
}

/// The USB identity alone (descriptors, ids, serial, device path) for a
/// character-device path, from sysfs, without the link diagnostics that
/// [`identity_and_connection_for_budget_hint`] also requires: a location
/// (ADR-0030 §5) needs the identity and nothing about the link. Never
/// authorizes capture.
pub(crate) fn identity_for_location(path: &str) -> std::io::Result<CameraIdentity> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = std::fs::metadata(path)?;
    if !metadata.file_type().is_char_device() {
        return Err(bad(
            "a camera location requires a character-device path".into()
        ));
    }
    let (iface_dir, dev_dir) =
        usb_dirs_for_numbers(libc::major(metadata.rdev()), libc::minor(metadata.rdev()))?;
    identity_from_dirs(&iface_dir, &dev_dir)
}

fn usb_dirs_for_numbers(major: u32, minor: u32) -> std::io::Result<(PathBuf, PathBuf)> {
    let node =
        std::fs::canonicalize(crate::hostfs::sys_dev_char_root().join(format!("{major}:{minor}")))?;

    let iface_dir = ancestor_with(&node, "bInterfaceNumber").ok_or_else(|| {
        bad(format!(
            "no USB interface above {} (not a UVC device?)",
            node.display()
        ))
    })?;
    let dev_dir = ancestor_with(&iface_dir, "descriptors")
        .ok_or_else(|| bad(format!("no USB descriptors above {}", iface_dir.display())))?;

    Ok((iface_dir, dev_dir))
}

fn identity_from_dirs(iface_dir: &Path, dev_dir: &Path) -> std::io::Result<CameraIdentity> {
    identity_from_dirs_with(iface_dir, dev_dir, || {})
}

fn identity_from_dirs_with(
    iface_dir: &Path,
    dev_dir: &Path,
    after_read: impl FnOnce(),
) -> std::io::Result<CameraIdentity> {
    let (descriptors, configuration, interface_number) =
        descriptor_context_from_dirs(iface_dir, dev_dir)?;
    let identity = CameraIdentity {
        descriptors,
        active_configuration: configuration,
        interface_number,
        vid: read_hex_u16(&dev_dir.join("idVendor"))
            .ok_or_else(|| bad(format!("{} has no idVendor", dev_dir.display())))?,
        pid: read_hex_u16(&dev_dir.join("idProduct"))
            .ok_or_else(|| bad(format!("{} has no idProduct", dev_dir.display())))?,
        serial: read_optional_serial(dev_dir)?,
        // `dev_dir` came from `canonicalize`, so it is already the resolved
        // physical path. Stripping `/sys` makes the value the kernel's own
        // `DEVPATH` for this device, which is what `udevadm info -q path` prints
        // and therefore what a person comparing a record against their machine
        // will have in front of them.
        //
        // The leading slash is put back deliberately. `strip_prefix` removes the
        // component and leaves a RELATIVE path, so this recorded
        // `devices/pci0000:00/...` while every other source of the same string
        // says `/devices/pci0000:00/...`. A hardware run is what showed it: the
        // record on disk did not match the path printed beside it.
        usb_devpath: devpath_from_dev_dir(dev_dir),
    };
    after_read();
    if configuration_from_dirs(iface_dir, dev_dir)? != (configuration, interface_number) {
        return Err(bad(
            "USB configuration changed while collecting identity".into()
        ));
    }
    Ok(identity)
}

fn descriptor_context_from_dirs(
    iface_dir: &Path,
    dev_dir: &Path,
) -> std::io::Result<(Vec<u8>, u8, u8)> {
    let (raw, configuration, interface) = raw_descriptors_from_dirs(iface_dir, dev_dir)?;
    active_descriptor_view(&raw, configuration).ok_or_else(|| {
        bad("USB descriptors do not contain one complete active configuration".into())
    })?;
    Ok((raw, configuration, interface))
}

/// The device's whole `descriptors` file with the active configuration and
/// the interface number, read between two reads of the configuration so a
/// change during the read is an error. The bytes are not parsed here.
fn raw_descriptors_from_dirs(
    iface_dir: &Path,
    dev_dir: &Path,
) -> std::io::Result<(Vec<u8>, u8, u8)> {
    let (configuration, interface) = configuration_from_dirs(iface_dir, dev_dir)?;
    let raw = std::fs::read(dev_dir.join("descriptors"))?;
    if configuration_from_dirs(iface_dir, dev_dir)? != (configuration, interface) {
        return Err(bad(
            "USB configuration changed while reading descriptors".into()
        ));
    }
    Ok((raw, configuration, interface))
}

/// Read the active configuration and require the fd-resolved interface to
/// belong to it. USB core names interfaces `<device>:<configuration>.<number>`
/// using decimal numbers; bInterfaceNumber itself is a hexadecimal attribute.
pub(crate) fn configuration_from_dirs(
    iface_dir: &Path,
    dev_dir: &Path,
) -> std::io::Result<(u8, u8)> {
    let decimal = |raw: &str| -> Option<u8> {
        let raw = raw.trim();
        (!raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| raw.parse().ok())
            .flatten()
    };
    let active_path = dev_dir.join("bConfigurationValue");
    let raw = std::fs::read_to_string(&active_path)?;
    let active = decimal(&raw).filter(|value| *value != 0).ok_or_else(|| {
        bad(format!(
            "{} has no valid active configuration",
            active_path.display()
        ))
    })?;
    let interface = read_hex_u8(&iface_dir.join("bInterfaceNumber")).ok_or_else(|| {
        bad(format!(
            "{} has an unreadable bInterfaceNumber",
            iface_dir.display()
        ))
    })?;
    let device_name = dev_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| bad("USB device has no directory name".into()))?;
    let suffix = iface_dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(&format!("{device_name}:")))
        .and_then(|name| name.split_once('.'));
    if iface_dir.parent() != Some(dev_dir)
        || suffix
            .and_then(|(configuration, number)| Some((decimal(configuration)?, decimal(number)?)))
            != Some((active, interface))
    {
        return Err(bad(
            "USB interface does not belong to the active configuration".into(),
        ));
    }
    Ok((active, interface))
}

pub(crate) fn validate_fd_configuration(fd: std::os::raw::c_int) -> std::io::Result<()> {
    let (interface, device) = fd_usb_dirs(fd)?;
    configuration_from_dirs(&interface, &device).map(|_| ())
}

fn connection_facts_from_dirs(
    dev_dir: &Path,
    iface_dir: &Path,
    sysfs_root: &Path,
) -> std::io::Result<UsbConnectionFacts> {
    let root_hub = dev_dir
        .ancestors()
        .find(|candidate| {
            candidate.join("busnum").is_file()
                && candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.strip_prefix("usb").is_some_and(|suffix| {
                            !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
                        })
                    })
        })
        .ok_or_else(|| bad(format!("no USB root hub above {}", dev_dir.display())))?;
    let controller = root_hub.parent().ok_or_else(|| {
        bad(format!(
            "USB root hub {} has no controller",
            root_hub.display()
        ))
    })?;
    let controller_devpath = devpath_below(sysfs_root, controller)?;

    let speed_path = dev_dir.join("speed");
    let speed_raw = std::fs::read_to_string(&speed_path)
        .map_err(|error| bad(format!("could not read {}: {error}", speed_path.display())))?;
    let speed_millimbps = parse_speed_millimbps(speed_raw.trim()).ok_or_else(|| {
        bad(format!(
            "{} contains an invalid USB speed {:?}",
            speed_path.display(),
            speed_raw.trim()
        ))
    })?;

    let driver_path = iface_dir.join("driver");
    let driver_target = std::fs::read_link(&driver_path)
        .map_err(|error| bad(format!("could not read {}: {error}", driver_path.display())))?;
    let driver = driver_target
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| bad(format!("{} has no driver name", driver_path.display())))?
        .to_owned();

    Ok(UsbConnectionFacts {
        controller_devpath,
        speed_millimbps,
        driver,
    })
}

fn devpath_below(sysfs_root: &Path, path: &Path) -> std::io::Result<String> {
    let relative = path.strip_prefix(sysfs_root).map_err(|_| {
        bad(format!(
            "{} is outside sysfs root {}",
            path.display(),
            sysfs_root.display()
        ))
    })?;
    Ok(Path::new("/").join(relative).to_string_lossy().into_owned())
}

fn parse_speed_millimbps(raw: &str) -> Option<u64> {
    let (whole, fraction) = raw.split_once('.').map_or((raw, ""), |parts| parts);
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > 3
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?;
    let mut fraction_value = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().ok()?
    };
    for _ in fraction.len()..3 {
        fraction_value = fraction_value.checked_mul(10)?;
    }
    let value = whole.checked_mul(1_000)?.checked_add(fraction_value)?;
    (value > 0).then_some(value)
}

impl CameraIdentity {
    /// The observed active configuration, when it exists in the complete blob.
    pub(crate) fn configuration_value(&self) -> Option<u8> {
        active_descriptor_view(&self.descriptors, self.active_configuration)
            .map(|_| self.active_configuration)
    }

    /// Configuration-bound digest retaining every published descriptor byte.
    ///
    /// A valid single-configuration device keeps its historical plain SHA-256.
    /// Otherwise hash a fixed domain, the one-byte configuration value, and the
    /// complete blob. Filtering inactive bytes here would weaken device identity.
    pub fn descriptor_fingerprint(&self) -> String {
        if self.descriptors.get(17) == Some(&1) && self.configuration_value().is_some() {
            return irlume_common::sha256_hex(&self.descriptors);
        }
        let mut material = b"irlume-usb-configuration-v1\0".to_vec();
        material.push(self.active_configuration);
        material.extend_from_slice(&self.descriptors);
        irlume_common::sha256_hex(&material)
    }

    pub fn extension_units(&self) -> Vec<ExtensionUnit> {
        active_descriptor_view(&self.descriptors, self.active_configuration)
            .map(|view| extension_units_for_interface(&view, self.interface_number))
            .unwrap_or_default()
    }

    /// The Microsoft camera-control unit, if this camera has exactly one.
    ///
    /// Two would make a bare unit number ambiguous again, so that is treated as
    /// "no usable unit" rather than picking whichever came first.
    pub fn microsoft_xu(&self) -> Option<ExtensionUnit> {
        let units = self.extension_units();
        let mut ms = units.into_iter().filter(ExtensionUnit::is_microsoft_xu);
        match (ms.next(), ms.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        }
    }

    /// [`ir_function_evidence`] for this identity's function, bound to the
    /// file descriptor the identity was read from.
    ///
    /// Capture uses this rather than the role discovery cached: an
    /// `IRLUME_IR_DEVICE` override, a saved pin or the fallback path can
    /// open a node discovery never classified, and a path can be re-pointed
    /// by a replug between discovery and the open. The fd names the device
    /// that will stream.
    pub(crate) fn ir_function_evidence(&self) -> Result<IrFunctionEvidence, IrFunctionRefusal> {
        let view = active_descriptor_view(&self.descriptors, self.active_configuration)
            .ok_or(IrFunctionRefusal::Malformed)?;
        ir_function_evidence(&view, self.interface_number)
    }

    /// [`mjpg_ir_evidence`] for this identity's function, bound to the open
    /// file descriptor the identity was read from.
    pub(crate) fn mjpg_ir_evidence(&self) -> Result<MjpgIrEvidence, IrFunctionRefusal> {
        let view = active_descriptor_view(&self.descriptors, self.active_configuration)
            .ok_or(IrFunctionRefusal::Malformed)?;
        mjpg_ir_evidence(&view, self.interface_number)
    }

    /// Whether this fd's VideoControl function owns exactly one VideoStreaming
    /// interface (`streaming_interfaces.len() == 1`), ensuring a Camera
    /// Terminal ROI write cannot perturb a sibling RGB stream (ADR-0048 §2).
    pub(crate) fn has_single_streaming_interface(&self) -> bool {
        let Some(view) = active_descriptor_view(&self.descriptors, self.active_configuration)
        else {
            return false;
        };
        video_control_function(&view, self.interface_number)
            .is_some_and(|func| func.streaming_interfaces.len() == 1)
    }

    pub fn usb_id(&self) -> String {
        format!("{:04x}:{:04x}", self.vid, self.pid)
    }
}

fn device_numbers(fd: std::os::raw::c_int) -> std::io::Result<(u32, u32)> {
    // SAFETY: fstat writes into a zeroed stat owned here; fd is the caller's.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rdev = st.st_rdev;
    Ok((libc::major(rdev), libc::minor(rdev)))
}

/// The device's USB serial, distinguishing "publishes none" from "could not read
/// it".
///
/// `.ok()` on the read collapsed those two, and the difference decides whether
/// one camera's recorded bytes may be written into another. A record created
/// while the read failed stores `serial: None`, and `None` on the record side is
/// deliberately permissive — it has to be, because a camera that genuinely
/// publishes no serial must still be recoverable, and the NexiGo HelloCam this
/// was validated against publishes none. So an identical unit swapped into the
/// same USB port would satisfy `(None, Some(_))` and be authorized to receive
/// the first camera's undo bytes, on matching descriptors and a reused port path
/// alone. Failing the read closed keeps that authorization from ever being
/// created.
///
/// An ABSENT attribute is `None`, because sysfs simply does not publish `serial`
/// for a device with no iSerial descriptor, and that is the common case rather
/// than a fault.
///
/// An EMPTY attribute is also `None`, which is where this deliberately diverges
/// from the review that found the collapse: it proposed treating empty as an
/// error. Empty carries the same information as absent — the device names no
/// unit — and no camera here publishes one, so making it fatal would refuse
/// hardware nobody has tested against on the strength of a guess. The hole being
/// closed is the failed READ, not the empty value.
fn read_optional_serial(dev_dir: &Path) -> std::io::Result<Option<String>> {
    let path = dev_dir.join("serial");
    match std::fs::read_to_string(&path) {
        Ok(value) => {
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_owned()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(bad(format!("could not read {}: {e}", path.display()))),
    }
}

fn ancestor_with(start: &Path, marker: &str) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(d) = dir {
        if d.join(marker).exists() {
            return Some(d.to_path_buf());
        }
        dir = d.parent();
    }
    None
}

pub(crate) fn interface_dir(video_device: &str) -> std::io::Result<PathBuf> {
    let entry = crate::video_class_entry_for_device(video_device)
        .ok_or_else(|| bad(format!("{video_device} is not a device node path")))?;
    std::fs::canonicalize(entry.join("device"))
}

/// Walk up to the USB device directory, the one carrying `descriptors`.
fn usb_device_dir(video_device: &str) -> std::io::Result<PathBuf> {
    let iface_dir = interface_dir(video_device)?;
    let mut dir = iface_dir.as_path();
    loop {
        if dir.join("descriptors").is_file() {
            return Ok(dir.to_path_buf());
        }
        dir = dir
            .parent()
            .ok_or_else(|| bad(format!("no USB descriptors above {}", iface_dir.display())))?;
    }
}

fn read_hex_u8(path: &Path) -> Option<u8> {
    let raw = std::fs::read_to_string(path).ok()?;
    u8::from_str_radix(raw.trim(), 16).ok()
}

fn bad(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// One UVC 1.5 §3.9.2.6 `VS_COLORFORMAT` (`0x24`, subtype `0x0d`) descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsColorFormat {
    /// `bColorPrimaries` (1 = BT.709 / sRGB, 4 = BT.470-2 M, 5 = BT.470-2 B/G, 6 = SMPTE 170M).
    pub color_primaries: u8,
    /// `bTransferCharacteristics` (1 = BT.709, 6 = SMPTE 170M, 7 = SMPTE 240M).
    pub transfer_characteristics: u8,
    /// `bMatrixCoefficients` (1 = BT.709, 4 = FCC, 6 = SMPTE 170M / BT.601).
    pub matrix_coefficients: u8,
}

/// One uncompressed or frame-based mode advertised on a VideoStreaming alt-0 interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsUncompressedFrame {
    /// Mapped V4L2-style fourcc (`YUYV` for `YUY2`, `NV12`, `GREY` for `KSMEDIA_L8_IR`,
    /// `Y16 ` for `KSMEDIA_L16_IR`). Unknown GUIDs are skipped safely.
    pub fourcc: [u8; 4],
    /// True when the owning format descriptor carried a Microsoft `KSMEDIA_*_IR` GUID.
    pub is_ms_ir_guid: bool,
    /// Bits per pixel from `VS_FORMAT_UNCOMPRESSED.bBitsPerPixel` or `VS_FORMAT_FRAME_BASED`.
    pub bpp: u8,
    pub width: u16,
    pub height: u16,
    /// `dwDefaultFrameInterval` in 100 ns units (e.g., `333_333` = 30 fps, `666_666` = 15 fps).
    pub default_frame_interval_100ns: u32,
}

/// One isochronous VideoStreaming alternate setting (`alt >= 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsIsochAltSetting {
    pub alt_setting: u8,
    pub endpoint_address: u8,
    /// Raw USB `bInterval` field (`1..=16`, polling period `2^(bInterval - 1)` microframes on HS).
    pub b_interval: u8,
    /// Raw USB `wMaxPacketSize` field.
    pub raw_max_packet_size: u16,
    /// Effective USB 2.0 High-Speed bytes per service interval:
    /// `(raw & 0x07ff) * (((raw >> 11) & 0x03) + 1)`.
    pub hs_bytes_per_uframe: u16,
    /// USB 3.0+ bytes per service interval from `DESC_SS_ENDPOINT_COMPANION` (`0x30`)
    /// `wBytesPerInterval` (or `DESC_SSP_ISOCH_ENDPOINT_COMPANION` `0x31` `dwBytesPerInterval`
    /// when `0x30` `bmAttributes & 0x80 != 0`), if present.
    pub ss_bytes_per_interval: Option<u32>,
}

/// Transfer mode declared by a VideoStreaming interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VsTransferMode {
    /// Zero-bandwidth alt 0 plus one or more isochronous IN alt settings (`alt >= 1`).
    Isochronous {
        alt_settings: Vec<VsIsochAltSetting>,
    },
    /// Bulk IN endpoint declared on alt 0 (`bmAttributes & 0x03 == 0x02`).
    Bulk {
        endpoint_address: u8,
        max_packet_size: u16,
        ss_max_burst: Option<u8>,
    },
}

/// Read-only capabilities of one VideoStreaming interface owned by a VideoControl function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsInterfaceCapabilities {
    pub vs_interface: u8,
    pub transfer_mode: VsTransferMode,
    /// Distinct `VS_COLORFORMAT` descriptors observed on alt 0, in declaration order.
    pub color_formats: Vec<VsColorFormat>,
    /// Uncompressed / frame-based modes observed on alt 0
    /// (`YUYV`, `NV12`, `GREY`, `Y16 `, `Y10 `, `Y12 `).
    pub uncompressed_frames: Vec<VsUncompressedFrame>,
    /// Whether alt 0 declares an MJPEG format descriptor (`VS_FORMAT_MJPEG` or
    /// frame-based `MJPG`).
    pub has_mjpeg_format: bool,
    /// Whether alt 0 declares any other format descriptor whose fourcc/GUID is
    /// not modeled in `uncompressed_frames` or `has_mjpeg_format`.
    pub has_unmapped_format: bool,
}

/// Read-only streaming and clock capabilities of one VideoControl function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcStreamingCapabilities {
    pub vc_interface: u8,
    pub uvc_version: u16,
    /// `VC_HEADER.dwClockFrequency` (Hz, bytes `7..11`, little-endian).
    pub clock_frequency_hz: u32,
    /// Owned VideoStreaming interfaces listed by `VC_HEADER.baInterfaceNr[]`.
    pub streams: Vec<VsInterfaceCapabilities>,
}

fn map_vs_uncompressed_guid(guid: &[u8]) -> Option<([u8; 4], bool)> {
    if guid.len() != 16 {
        return None;
    }
    if guid == KSMEDIA_L8_IR {
        return Some((*b"GREY", true));
    }
    if guid == KSMEDIA_L16_IR {
        return Some((*b"Y16 ", true));
    }
    if guid[4..16] != UVC_STANDARD_GUID_TAIL {
        return None;
    }
    match &guid[0..4] {
        b"YUY2" => Some((*b"YUYV", false)),
        b"NV12" => Some((*b"NV12", false)),
        b"GREY" | b"Y800" | b"Y8  " => Some((*b"GREY", false)),
        b"Y16 " => Some((*b"Y16 ", false)),
        b"Y10 " => Some((*b"Y10 ", false)),
        b"Y12 " => Some((*b"Y12 ", false)),
        _ => None,
    }
}

fn is_standard_mjpg_guid(guid: &[u8]) -> bool {
    guid.len() == 16 && &guid[0..4] == b"MJPG" && guid[4..16] == UVC_STANDARD_GUID_TAIL
}

#[derive(Default)]
struct RawVsState {
    input_header_endpoint: Option<u8>,
    color_formats: Vec<VsColorFormat>,
    seen_color_formats: std::collections::BTreeSet<(u8, u8, u8)>,
    uncompressed_frames: Vec<VsUncompressedFrame>,
    has_mjpeg_format: bool,
    has_unmapped_format: bool,
    alt_settings: Vec<VsIsochAltSetting>,
    bulk: Option<(u8, u16, Option<u8>)>,
}

struct RawVcHeader {
    uvc_version: u16,
    clock_frequency_hz: u32,
    streaming_interfaces: Vec<u8>,
}

#[derive(Clone, Copy)]
enum ActiveVsFormat {
    Uncompressed {
        fourcc: [u8; 4],
        is_ms_ir: bool,
        bpp: u8,
    },
    FrameBased {
        fourcc: [u8; 4],
        is_ms_ir: bool,
        bpp: u8,
    },
}

#[derive(Clone, Copy)]
enum LastEndpoint {
    None,
    Other,
    OtherSs {
        expect_ssp: bool,
    },
    VsIsoch {
        vs_iface: u8,
        alt_idx: usize,
    },
    VsIsochSs {
        vs_iface: u8,
        alt_idx: usize,
        expect_ssp: bool,
    },
    VsBulk {
        vs_iface: u8,
    },
}

/// Passively parse read-only VideoStreaming bandwidth, transfer-mode, frame,
/// clock, and colorimetry capabilities for every VideoControl function in one
/// active USB configuration descriptor slice.
///
/// Strictly read-only and separate from [`extension_units_for_interface`]
/// (`#159`); never authorizes USB control writes. Malformed, truncated, or
/// ambiguous descriptors fail closed returning `None`.
#[doc(hidden)]
#[must_use]
pub fn all_vc_streaming_capabilities(desc: &[u8]) -> Option<Vec<VcStreamingCapabilities>> {
    let mut configurations = 0usize;
    let mut declared_interfaces = 0usize;
    let mut interface_alternates = std::collections::BTreeSet::new();
    let mut endpoint_count: Option<usize> = None;
    let mut endpoint_addresses = std::collections::BTreeSet::new();

    let mut current_vc: Option<u8> = None;
    let mut current_vs: Option<(u8, u8)> = None;
    let mut active_format: Option<ActiveVsFormat> = None;
    let mut last_ep = LastEndpoint::None;

    let mut vc_interfaces: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
    let mut vc_headers: std::collections::BTreeMap<u8, RawVcHeader> =
        std::collections::BTreeMap::new();
    let mut vs_states: std::collections::BTreeMap<u8, RawVsState> =
        std::collections::BTreeMap::new();

    let expects_ssp_companion = |ep: LastEndpoint| {
        matches!(
            ep,
            LastEndpoint::VsIsochSs {
                expect_ssp: true,
                ..
            } | LastEndpoint::OtherSs { expect_ssp: true }
        )
    };

    let mut i = 0usize;
    while i < desc.len() {
        let header = desc.get(i..i.checked_add(2)?)?;
        let len = usize::from(header[0]);
        let end = i.checked_add(len)?;
        if len < 2 || end > desc.len() {
            return None;
        }
        let d = &desc[i..end];

        if d[1] != DESC_SSP_ISOCH_ENDPOINT_COMPANION && expects_ssp_companion(last_ep) {
            return None;
        }

        match d[1] {
            DESC_CONFIGURATION => {
                configurations += 1;
                if configurations != 1 || len < 9 || d[5] == 0 {
                    return None;
                }
                declared_interfaces = usize::from(d[4]);
                current_vc = None;
                current_vs = None;
                active_format = None;
                last_ep = LastEndpoint::None;
            }
            DESC_INTERFACE => {
                if len < 9 || configurations != 1 {
                    return None;
                }
                if endpoint_count.is_some_and(|count| count != endpoint_addresses.len()) {
                    return None;
                }
                let iface = d[2];
                let alt = d[3];
                if !interface_alternates.insert((iface, alt)) {
                    return None;
                }
                endpoint_count = Some(usize::from(d[4]));
                endpoint_addresses.clear();
                active_format = None;
                last_ep = LastEndpoint::None;

                if d[5] == CLASS_VIDEO && d[6] == SUBCLASS_VIDEOCONTROL && alt == 0 {
                    current_vc = Some(iface);
                    current_vs = None;
                    vc_interfaces.insert(iface);
                } else if d[5] == CLASS_VIDEO && d[6] == SUBCLASS_VIDEOSTREAMING {
                    current_vc = None;
                    current_vs = Some((iface, alt));
                    vs_states.entry(iface).or_default();
                } else {
                    current_vc = None;
                    current_vs = None;
                }
            }
            DESC_CS_INTERFACE => {
                last_ep = LastEndpoint::None;
                if let Some(vc_iface) = current_vc {
                    if len < 3 {
                        return None;
                    }
                    if d[2] == SUBTYPE_VC_HEADER {
                        if len < 12 || vc_headers.contains_key(&vc_iface) {
                            return None;
                        }
                        let version = u16::from_le_bytes([*d.get(3)?, *d.get(4)?]);
                        if !matches!(version, 0x0100 | 0x0110 | 0x0150) {
                            return None;
                        }
                        let clock_frequency_hz =
                            u32::from_le_bytes([*d.get(7)?, *d.get(8)?, *d.get(9)?, *d.get(10)?]);
                        let count = usize::from(*d.get(11)?);
                        let streams = d.get(12..12 + count)?;
                        let mut seen = [false; 256];
                        for &vs in streams {
                            if seen[usize::from(vs)] {
                                return None;
                            }
                            seen[usize::from(vs)] = true;
                        }
                        vc_headers.insert(
                            vc_iface,
                            RawVcHeader {
                                uvc_version: version,
                                clock_frequency_hz,
                                streaming_interfaces: streams.to_vec(),
                            },
                        );
                    }
                } else if let Some((vs_iface, 0)) = current_vs {
                    if len < 3 {
                        return None;
                    }
                    let state = vs_states.entry(vs_iface).or_default();
                    match d[2] {
                        SUBTYPE_VS_INPUT_HEADER => {
                            if len < 13 || state.input_header_endpoint.is_some() {
                                return None;
                            }
                            let control_table_len =
                                usize::from(d[3]).checked_mul(usize::from(d[12]))?;
                            let required_len = 13usize.checked_add(control_table_len)?;
                            if len < required_len {
                                return None;
                            }
                            let ep = d[6];
                            if (ep & 0x80) == 0 || (ep & 0x0f) == 0 || (ep & 0x70) != 0 {
                                return None;
                            }
                            active_format = None;
                            state.input_header_endpoint = Some(ep);
                        }
                        SUBTYPE_VS_COLORFORMAT => {
                            if len < 6 {
                                return None;
                            }
                            active_format = None;
                            if state.seen_color_formats.insert((d[3], d[4], d[5])) {
                                state.color_formats.push(VsColorFormat {
                                    color_primaries: d[3],
                                    transfer_characteristics: d[4],
                                    matrix_coefficients: d[5],
                                });
                            }
                        }
                        SUBTYPE_VS_FORMAT_UNCOMPRESSED => {
                            if len < 27 {
                                return None;
                            }
                            let guid = &d[5..21];
                            if let Some((fourcc, is_ms_ir)) = map_vs_uncompressed_guid(guid) {
                                active_format = Some(ActiveVsFormat::Uncompressed {
                                    fourcc,
                                    is_ms_ir,
                                    bpp: d[21],
                                });
                            } else {
                                active_format = None;
                                state.has_unmapped_format = true;
                            }
                        }
                        SUBTYPE_VS_FRAME_UNCOMPRESSED => {
                            if len < 26 {
                                return None;
                            }
                            let interval_type = d[25];
                            let required_len = if interval_type == 0 {
                                38
                            } else {
                                26usize.checked_add(usize::from(interval_type).checked_mul(4)?)?
                            };
                            if len < required_len {
                                return None;
                            }
                            if let Some(ActiveVsFormat::Uncompressed {
                                fourcc,
                                is_ms_ir,
                                bpp,
                            }) = active_format
                            {
                                state.uncompressed_frames.push(VsUncompressedFrame {
                                    fourcc,
                                    is_ms_ir_guid: is_ms_ir,
                                    bpp,
                                    width: u16::from_le_bytes([d[5], d[6]]),
                                    height: u16::from_le_bytes([d[7], d[8]]),
                                    default_frame_interval_100ns: u32::from_le_bytes([
                                        d[21], d[22], d[23], d[24],
                                    ]),
                                });
                            }
                        }
                        SUBTYPE_VS_FORMAT_FRAME_BASED => {
                            if len < 28 {
                                return None;
                            }
                            let guid = &d[5..21];
                            if let Some((fourcc, is_ms_ir)) = map_vs_uncompressed_guid(guid) {
                                active_format = Some(ActiveVsFormat::FrameBased {
                                    fourcc,
                                    is_ms_ir,
                                    bpp: d[21],
                                });
                            } else {
                                active_format = None;
                                if is_standard_mjpg_guid(guid) {
                                    state.has_mjpeg_format = true;
                                } else {
                                    state.has_unmapped_format = true;
                                }
                            }
                        }
                        SUBTYPE_VS_FRAME_FRAME_BASED => {
                            if len < 26 {
                                return None;
                            }
                            let interval_type = d[21];
                            let required_len = if interval_type == 0 {
                                38
                            } else {
                                26usize.checked_add(usize::from(interval_type).checked_mul(4)?)?
                            };
                            if len < required_len {
                                return None;
                            }
                            if let Some(ActiveVsFormat::FrameBased {
                                fourcc,
                                is_ms_ir,
                                bpp,
                            }) = active_format
                            {
                                state.uncompressed_frames.push(VsUncompressedFrame {
                                    fourcc,
                                    is_ms_ir_guid: is_ms_ir,
                                    bpp,
                                    width: u16::from_le_bytes([d[5], d[6]]),
                                    height: u16::from_le_bytes([d[7], d[8]]),
                                    default_frame_interval_100ns: u32::from_le_bytes([
                                        d[17], d[18], d[19], d[20],
                                    ]),
                                });
                            }
                        }
                        SUBTYPE_VS_FORMAT_MJPEG => {
                            if len < 11 {
                                return None;
                            }
                            active_format = None;
                            state.has_mjpeg_format = true;
                        }
                        SUBTYPE_VS_FORMAT_MPEG2TS
                        | SUBTYPE_VS_FORMAT_DV
                        | SUBTYPE_VS_FORMAT_STREAM_BASED
                        | SUBTYPE_VS_FORMAT_H264
                        | SUBTYPE_VS_FORMAT_H264_SIMULCAST
                        | SUBTYPE_VS_FORMAT_VP8
                        | SUBTYPE_VS_FORMAT_VP8_SIMULCAST => {
                            active_format = None;
                            state.has_unmapped_format = true;
                        }
                        _ => {
                            active_format = None;
                        }
                    }
                }
            }
            DESC_ENDPOINT => {
                active_format = None;
                if len < 7
                    || endpoint_count.is_none()
                    || d[2] & 0x0f == 0
                    || d[2] & 0x70 != 0
                    || !endpoint_addresses.insert(d[2])
                {
                    return None;
                }
                let is_in = (d[2] & 0x80) != 0;
                let xfer = d[3] & 0x03;
                match current_vs {
                    Some((vs_iface, alt)) if alt >= 1 && is_in && xfer == 0x01 => {
                        let raw = u16::from_le_bytes([d[4], d[5]]);
                        let base = raw & 0x07ff;
                        let extra_tx = (raw >> 11) & 0x03;
                        let reserved = raw >> 13;
                        let b_interval = d[6];
                        if extra_tx == 3
                            || base > 1024
                            || reserved != 0
                            || b_interval == 0
                            || b_interval > 16
                        {
                            return None;
                        }
                        let hs_bytes_per_uframe = base.checked_mul(extra_tx + 1)?;
                        let state = vs_states.entry(vs_iface).or_default();
                        if state.alt_settings.iter().any(|a| a.alt_setting == alt) {
                            return None;
                        }
                        let alt_idx = state.alt_settings.len();
                        state.alt_settings.push(VsIsochAltSetting {
                            alt_setting: alt,
                            endpoint_address: d[2],
                            b_interval,
                            raw_max_packet_size: raw,
                            hs_bytes_per_uframe,
                            ss_bytes_per_interval: None,
                        });
                        last_ep = LastEndpoint::VsIsoch { vs_iface, alt_idx };
                    }
                    Some((vs_iface, 0)) if is_in && xfer == 0x02 => {
                        let max_packet_size = u16::from_le_bytes([d[4], d[5]]);
                        if max_packet_size == 0 {
                            return None;
                        }
                        let state = vs_states.entry(vs_iface).or_default();
                        if state.bulk.is_some() {
                            return None;
                        }
                        state.bulk = Some((d[2], max_packet_size, None));
                        last_ep = LastEndpoint::VsBulk { vs_iface };
                    }
                    _ => {
                        last_ep = LastEndpoint::Other;
                    }
                }
            }
            DESC_SS_ENDPOINT_COMPANION => {
                if len < 6 {
                    return None;
                }
                match last_ep {
                    LastEndpoint::VsIsoch { vs_iface, alt_idx } => {
                        let state = vs_states.get_mut(&vs_iface)?;
                        let alt = state.alt_settings.get_mut(alt_idx)?;
                        alt.ss_bytes_per_interval =
                            Some(u32::from(u16::from_le_bytes([d[4], d[5]])));
                        let expect_ssp = (d[3] & 0x80) != 0;
                        last_ep = LastEndpoint::VsIsochSs {
                            vs_iface,
                            alt_idx,
                            expect_ssp,
                        };
                    }
                    LastEndpoint::VsBulk { vs_iface } => {
                        if d[2] > 15 {
                            return None;
                        }
                        let state = vs_states.get_mut(&vs_iface)?;
                        let (_, _, max_burst) = state.bulk.as_mut()?;
                        *max_burst = Some(d[2]);
                        last_ep = LastEndpoint::None;
                    }
                    LastEndpoint::Other => {
                        last_ep = LastEndpoint::OtherSs {
                            expect_ssp: (d[3] & 0x80) != 0,
                        };
                    }
                    LastEndpoint::None
                    | LastEndpoint::VsIsochSs { .. }
                    | LastEndpoint::OtherSs { .. } => {
                        return None;
                    }
                }
            }
            DESC_SSP_ISOCH_ENDPOINT_COMPANION => {
                if len < 8 {
                    return None;
                }
                match last_ep {
                    LastEndpoint::VsIsochSs {
                        vs_iface,
                        alt_idx,
                        expect_ssp: true,
                    } => {
                        let state = vs_states.get_mut(&vs_iface)?;
                        let alt = state.alt_settings.get_mut(alt_idx)?;
                        alt.ss_bytes_per_interval =
                            Some(u32::from_le_bytes([d[4], d[5], d[6], d[7]]));
                        last_ep = LastEndpoint::None;
                    }
                    LastEndpoint::OtherSs { expect_ssp: true } => {
                        last_ep = LastEndpoint::None;
                    }
                    _ => return None,
                }
            }
            _ => {
                active_format = None;
                last_ep = LastEndpoint::None;
            }
        }
        i = end;
    }

    if configurations != 1 || expects_ssp_companion(last_ep) {
        return None;
    }
    if endpoint_count.is_some_and(|count| count != endpoint_addresses.len()) {
        return None;
    }
    let interface_count = interface_alternates
        .iter()
        .map(|(number, _)| number)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if interface_count != declared_interfaces || vc_interfaces.len() != vc_headers.len() {
        return None;
    }

    let mut out = Vec::with_capacity(vc_headers.len());
    for (vc_iface, hdr) in vc_headers {
        let func = video_control_function(desc, vc_iface)?;
        if func.streaming_interfaces != hdr.streaming_interfaces {
            return None;
        }
        let mut streams = Vec::with_capacity(hdr.streaming_interfaces.len());
        for vs_iface in hdr.streaming_interfaces {
            let mut state = vs_states.remove(&vs_iface)?;
            let expected_ep = state.input_header_endpoint?;
            let transfer_mode = match (state.bulk, state.alt_settings.is_empty()) {
                (Some((endpoint_address, max_packet_size, ss_max_burst)), true)
                    if endpoint_address == expected_ep =>
                {
                    VsTransferMode::Bulk {
                        endpoint_address,
                        max_packet_size,
                        ss_max_burst,
                    }
                }
                (None, false) => {
                    state
                        .alt_settings
                        .retain(|a| a.endpoint_address == expected_ep);
                    if state.alt_settings.is_empty() {
                        return None;
                    }
                    state.alt_settings.sort_by_key(|a| a.alt_setting);
                    VsTransferMode::Isochronous {
                        alt_settings: state.alt_settings,
                    }
                }
                _ => return None,
            };
            streams.push(VsInterfaceCapabilities {
                vs_interface: vs_iface,
                transfer_mode,
                color_formats: state.color_formats,
                uncompressed_frames: state.uncompressed_frames,
                has_mjpeg_format: state.has_mjpeg_format,
                has_unmapped_format: state.has_unmapped_format,
            });
        }
        out.push(VcStreamingCapabilities {
            vc_interface: vc_iface,
            uvc_version: hdr.uvc_version,
            clock_frequency_hz: hdr.clock_frequency_hz,
            streams,
        });
    }
    Some(out)
}

/// Passively parse read-only VideoStreaming capabilities for one VideoControl
/// interface in an active USB configuration descriptor slice.
#[doc(hidden)]
#[must_use]
pub fn video_streaming_capabilities(
    desc: &[u8],
    vc_interface: u8,
) -> Option<VcStreamingCapabilities> {
    all_vc_streaming_capabilities(desc)?
        .into_iter()
        .find(|vc| vc.vc_interface == vc_interface)
}

fn hs_uncompressed_bytes_per_uframe_for_interval(
    frame: &VsUncompressedFrame,
    eff_interval_100ns: u128,
) -> Option<u32> {
    let min_bpp = match &frame.fourcc {
        b"YUYV" | b"Y16 " => 16,
        b"NV12" => 12,
        b"GREY" => 8,
        _ => 1,
    };
    if frame.width == 0
        || frame.height == 0
        || frame.bpp < min_bpp
        || frame.default_frame_interval_100ns == 0
        || eff_interval_100ns == 0
    {
        return None;
    }
    let frame_bits = u128::from(frame.width)
        .checked_mul(u128::from(frame.height))?
        .checked_mul(u128::from(frame.bpp))?;
    let frame_bytes = frame_bits.div_ceil(8);
    let bytes = frame_bytes
        .checked_mul(1_250)?
        .div_ceil(eff_interval_100ns)
        .checked_add(u128::from(UVC_PAYLOAD_HEADER_BYTES))?;
    u32::try_from(bytes).ok()
}

/// Required USB 2.0 High-Speed bytes per 125 us microframe for one uncompressed
/// frame mode, using exact microframe rate arithmetic (`8,000 uframes/s`,
/// `10,000,000 / 8,000 = 1,250` 100 ns ticks per microframe) plus the 12-byte
/// UVC payload header and `irlume`'s 30 fps (`333,333` 100 ns) cap.
#[doc(hidden)]
#[must_use]
pub fn hs_uncompressed_bytes_per_uframe(frame: &VsUncompressedFrame) -> Option<u32> {
    let eff_interval = u128::from(frame.default_frame_interval_100ns).max(333_333);
    hs_uncompressed_bytes_per_uframe_for_interval(frame, eff_interval)
}

/// Required USB 2.0 High-Speed bytes per 125 us microframe for one uncompressed
/// frame mode at its declared `default_frame_interval_100ns` without clamping
/// faster-than-30fps defaults down to 30 fps. Used for formats (such as `NV12`)
/// whose stream runs at its factory-default interval rather than an explicit
/// 30 fps cap.
#[doc(hidden)]
#[must_use]
pub fn hs_uncompressed_bytes_per_uframe_at_default_interval(
    frame: &VsUncompressedFrame,
) -> Option<u32> {
    hs_uncompressed_bytes_per_uframe_for_interval(
        frame,
        u128::from(frame.default_frame_interval_100ns),
    )
}

/// Select the smallest `bInterval == 1` isochronous alternate setting whose
/// High-Speed per-microframe payload capacity covers `required_bytes_per_uframe`.
/// Alternates with `bInterval > 1` transmit less than once per microframe and
/// are excluded from automatic High-Speed bandwidth policy selection.
#[doc(hidden)]
#[must_use]
pub fn select_hs_isoch_alt(
    alts: &[VsIsochAltSetting],
    required_bytes_per_uframe: u32,
) -> Option<VsIsochAltSetting> {
    alts.iter()
        .copied()
        .filter(|alt| {
            alt.b_interval == 1 && u32::from(alt.hs_bytes_per_uframe) >= required_bytes_per_uframe
        })
        .min_by_key(|alt| (alt.hs_bytes_per_uframe, alt.alt_setting))
}

#[cfg(test)]
mod tests {
    mod t480;
    mod vs_capabilities;

    #[test]
    fn budget_hint_metadata_rejects_non_usb_paths_without_opening_them() {
        use std::os::unix::fs::{symlink, MetadataExt};

        // /dev/null is a character device, so the refusal must come from the
        // sysfs walk. The fixture lists it the way every kernel does: its
        // /sys/dev/char entry resolves to /sys/devices/virtual/mem/null,
        // which has no USB interface above it, so the lookup reaches the
        // ancestor walk and is refused there rather than at a missing entry.
        let rdev = std::fs::metadata("/dev/null").unwrap().rdev();
        let char_entry = format!("{}:{}", libc::major(rdev), libc::minor(rdev));
        let roots = crate::hostfs::test::fixture_with(|_, sys| {
            std::fs::create_dir_all(sys.join("devices/virtual/mem/null")).unwrap();
            std::fs::create_dir_all(sys.join("dev/char")).unwrap();
            symlink(
                "../../devices/virtual/mem/null",
                sys.join("dev/char").join(&char_entry),
            )
            .unwrap();
        });
        let Err(refused) = super::identity_and_connection_for_budget_hint("/dev/null") else {
            panic!("/dev/null must not yield a USB identity");
        };
        let refused = refused.to_string();
        let null_node = roots.sys().join("devices/virtual/mem/null");
        assert!(
            refused.contains(&format!("no USB interface above {}", null_node.display())),
            "/dev/null must be refused by the ancestor walk from its sysfs node: {refused}"
        );
        assert!(
            super::identity_and_connection_for_budget_hint("/dev/irlume-missing-budget-hint")
                .is_err()
        );
        let path =
            std::env::temp_dir().join(format!("irlume-budget-regular-{}", std::process::id()));
        std::fs::write(&path, b"not a camera").unwrap();
        assert!(super::identity_and_connection_for_budget_hint(path.to_str().unwrap()).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn connection_facts_bind_controller_speed_and_driver_without_bus_numbers() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("irlume-usb-connection-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("sys");
        let controller = sys.join("devices/pci0000:00/0000:00:14.0");
        let root_hub = controller.join("usb3");
        let device = root_hub.join("3-2");
        let interface = device.join("3-2:1.0");
        let driver = sys.join("bus/usb/drivers/uvcvideo");
        std::fs::create_dir_all(&interface).unwrap();
        std::fs::create_dir_all(&driver).unwrap();
        std::fs::write(root_hub.join("busnum"), "3\n").unwrap();
        std::fs::write(device.join("speed"), "5000\n").unwrap();
        symlink(&driver, interface.join("driver")).unwrap();

        let facts = super::connection_facts_from_dirs(&device, &interface, &sys).unwrap();
        assert_eq!(facts.controller_devpath, "/devices/pci0000:00/0000:00:14.0");
        assert_eq!(facts.speed_millimbps, 5_000_000);
        assert_eq!(facts.driver, "uvcvideo");
        assert!(!facts.controller_devpath.contains("busnum"));

        std::fs::write(device.join("speed"), "1.5\n").unwrap();
        let low_speed = super::connection_facts_from_dirs(&device, &interface, &sys).unwrap();
        assert_eq!(low_speed.speed_millimbps, 1_500);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_connection_evidence_is_an_error_not_a_permissive_default() {
        let root = std::env::temp_dir().join(format!(
            "irlume-usb-connection-missing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("sys");
        let controller = sys.join("devices/platform/controller");
        let root_hub = controller.join("usb1");
        let device = root_hub.join("1-1");
        let interface = device.join("1-1:1.0");
        std::fs::create_dir_all(&interface).unwrap();
        std::fs::write(root_hub.join("busnum"), "1\n").unwrap();

        let error = super::connection_facts_from_dirs(&device, &interface, &sys)
            .expect_err("missing speed and driver must fail closed");
        assert!(error.to_string().contains("speed"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A serial that could not be READ is not the same as a camera that has
    /// none, and the difference decides whether one camera's undo bytes may be
    /// written into another.
    ///
    /// `.ok()` collapsed the two. A record created during a failed read stored
    /// `serial: None`, and `None` on the record side is deliberately permissive
    /// because a camera that publishes no serial must still be recoverable. So
    /// an identical unit swapped into the same USB port matched on descriptors
    /// and port alone. A test over `CameraIdentity { serial: None }` cannot see
    /// this: it has to be exercised at the filesystem boundary.
    #[test]
    fn a_serial_that_cannot_be_read_is_an_error_not_an_absent_serial() {
        let root = std::env::temp_dir().join(format!("irlume-serial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // No `serial` attribute at all: the ordinary case for a device with no
        // iSerial descriptor, and the NexiGo this was validated against.
        let absent = root.join("absent");
        std::fs::create_dir_all(&absent).expect("scratch");
        assert_eq!(
            super::read_optional_serial(&absent).expect("an absent serial is not an error"),
            None
        );

        // Present and readable.
        let present = root.join("present");
        std::fs::create_dir_all(&present).expect("scratch");
        std::fs::write(present.join("serial"), " 200901010001\n").expect("write");
        assert_eq!(
            super::read_optional_serial(&present).expect("readable"),
            Some("200901010001".to_string())
        );

        // Present and empty carries the same information as absent: the device
        // names no unit.
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("scratch");
        std::fs::write(empty.join("serial"), "  \n").expect("write");
        assert_eq!(super::read_optional_serial(&empty).expect("readable"), None);

        // Present and UNREADABLE. A directory where the attribute belongs makes
        // the read fail with EISDIR, which is neither NotFound nor success, and
        // is the shape of every transient sysfs failure this guards against.
        let broken = root.join("broken");
        std::fs::create_dir_all(broken.join("serial")).expect("scratch");
        let e = super::read_optional_serial(&broken)
            .expect_err("a serial that cannot be read must NOT read as absent");
        assert!(
            e.to_string().contains("could not read"),
            "the error must name what failed, got: {e}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
    use super::*;

    /// Captured from the ASUS Hello camera (USB 3277:0059) this was developed
    /// against, so the parser is exercised against bytes a real camera emitted
    /// rather than bytes written to match the parser.
    const ASUS: &[u8] = include_bytes!("../tests/fixtures/asus-3277-0059.descriptors");

    struct UsbFixture {
        root: PathBuf,
        device: PathBuf,
        interface: PathBuf,
        /// Identity collection resolves the sysfs root (the recorded devpath
        /// is prefixed with it), so the fixture carries the host roots its
        /// test thread reads: the empty camera-less trees, never the host's.
        _roots: crate::hostfs::test::FixtureGuard,
    }

    impl UsbFixture {
        fn new(label: &str, configuration: u8, interface: u8, descriptors: &[u8]) -> Self {
            let _roots = crate::hostfs::test::empty_fixture();
            let root =
                std::env::temp_dir().join(format!("irlume-ms02-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let device = root.join("3-5");
            let interface_path = device.join(format!("3-5:{configuration}.{interface}"));
            std::fs::create_dir_all(&interface_path).unwrap();
            std::fs::write(
                interface_path.join("bInterfaceNumber"),
                format!("{interface:02x}\n"),
            )
            .unwrap();
            std::fs::write(
                device.join("bConfigurationValue"),
                format!("{configuration}\n"),
            )
            .unwrap();
            std::fs::write(device.join("idVendor"), "3277\n").unwrap();
            std::fs::write(device.join("idProduct"), "0059\n").unwrap();
            std::fs::write(device.join("descriptors"), descriptors).unwrap();
            Self {
                root,
                device,
                interface: interface_path,
                _roots,
            }
        }

        fn identity(&self) -> std::io::Result<CameraIdentity> {
            identity_from_dirs(&self.interface, &self.device)
        }
    }

    impl Drop for UsbFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn configuration(value: u8, guid: [u8; 16]) -> Vec<u8> {
        // USB configuration, VC interface 0, XU unit 14 advertising FaceAuth.
        let mut bytes = vec![9, 2, 44, 0, 1, value, 0, 0x80, 50];
        bytes.extend_from_slice(&[9, 4, 0, 0, 0, 0x0e, 1, 0, 0]);
        bytes.extend_from_slice(&[26, 0x24, 6, 14]);
        bytes.extend_from_slice(&guid);
        bytes.extend_from_slice(&[1, 1, 1, 1, 0x20, 0]);
        bytes
    }

    fn usb_descriptors(configurations: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![
            18,
            1,
            0,
            2,
            0,
            0,
            0,
            64,
            0x77,
            0x32,
            0x59,
            0,
            0,
            1,
            0,
            0,
            0,
            configurations.len() as u8,
        ];
        for configuration in configurations {
            bytes.extend_from_slice(configuration);
        }
        bytes
    }

    #[test]
    fn inactive_configuration_never_supplies_the_microsoft_unit() {
        let raw = usb_descriptors(&[
            configuration(1, [0x42; 16]),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        let fixture = UsbFixture::new("inactive", 1, 0, &raw);
        assert!(fixture.identity().unwrap().microsoft_xu().is_none());
    }

    #[test]
    fn inactive_duplicate_does_not_hide_the_active_microsoft_unit() {
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        let fixture = UsbFixture::new("duplicate", 1, 0, &raw);
        let unit = fixture
            .identity()
            .unwrap()
            .microsoft_xu()
            .expect("one active Microsoft unit");
        assert_eq!(unit.unit_id, 14);
        assert!(unit.advertises(MSXU_FACE_AUTHENTICATION));
    }

    #[test]
    fn configuration_observations_have_distinct_persistent_fingerprints() {
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        let first = UsbFixture::new("fingerprint-one", 1, 0, &raw)
            .identity()
            .unwrap();
        let second = UsbFixture::new("fingerprint-two", 2, 0, &raw)
            .identity()
            .unwrap();
        assert_ne!(
            crate::emitter_journal::fingerprint(&first),
            crate::emitter_journal::fingerprint(&second)
        );
        assert_eq!(
            first.descriptors, second.descriptors,
            "retain the entire physical descriptor evidence"
        );
        assert_ne!(
            first.descriptor_fingerprint(),
            second.descriptor_fingerprint()
        );
    }

    #[test]
    fn configuration_binding_retains_inactive_descriptor_identity_evidence() {
        let first = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, [0x42; 16]),
        ]);
        let second = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, [0x33; 16]),
        ]);
        let fixture = UsbFixture::new("whole-identity", 1, 0, &first);
        let first = fixture.identity().unwrap();
        std::fs::write(fixture.device.join("descriptors"), second).unwrap();
        let second = fixture.identity().unwrap();
        assert_eq!(first.usb_devpath, second.usb_devpath);
        assert_eq!(first.active_configuration, second.active_configuration);
        assert_eq!(first.extension_units(), second.extension_units());
        assert_ne!(
            crate::emitter_journal::fingerprint(&first),
            crate::emitter_journal::fingerprint(&second),
            "adding configuration scope must not discard existing whole-device identity evidence"
        );
    }

    #[test]
    fn configuration_must_be_readable_nonzero_and_match_the_bound_interface() {
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        let fixture = UsbFixture::new("configuration-read", 1, 0, &raw);
        for value in ["", "0\n", "-1\n", "256\n", "garbage", "2\n"] {
            std::fs::write(fixture.device.join("bConfigurationValue"), value).unwrap();
            assert!(
                fixture.identity().is_err(),
                "must refuse active configuration {value:?}"
            );
        }
        std::fs::remove_file(fixture.device.join("bConfigurationValue")).unwrap();
        assert!(fixture.identity().is_err());
    }

    #[test]
    fn configuration_truncated_chain_does_not_authorize_a_valid_prefix() {
        let mut raw = usb_descriptors(&[configuration(1, MS_CAMERA_CONTROL_XU)]);
        raw.extend_from_slice(&[9, 2, 44]);
        let fixture = UsbFixture::new("truncated", 1, 0, &raw);
        assert!(fixture.identity().is_err());
    }

    #[test]
    fn configuration_single_camera_preserves_the_existing_descriptor_bytes() {
        let fixture = UsbFixture::new("single-asus", 1, 2, ASUS);
        assert_eq!(fixture.identity().unwrap().descriptors, ASUS);
        assert_eq!(
            fixture.identity().unwrap().descriptor_fingerprint(),
            irlume_common::sha256_hex(ASUS)
        );
        let raw = usb_descriptors(&[configuration(10, MS_CAMERA_CONTROL_XU)]);
        let fixture = UsbFixture::new("decimal", 10, 0, &raw);
        assert_eq!(fixture.identity().unwrap().descriptors, raw);
        assert!(fixture.identity().unwrap().microsoft_xu().is_some());
    }

    #[test]
    fn configuration_total_length_never_selects_or_skips_a_configuration() {
        let mut inactive = configuration(1, [0x42; 16]);
        inactive[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
        let mut active = configuration(2, MS_CAMERA_CONTROL_XU);
        active[2..4].copy_from_slice(&0u16.to_le_bytes());
        let raw = usb_descriptors(&[inactive, active.clone()]);
        let fixture = UsbFixture::new("total-length", 2, 0, &raw);
        let id = fixture.identity().unwrap();
        assert_eq!(id.descriptors, raw);
        assert_eq!(
            active_descriptor_view(&raw, 2).unwrap(),
            [raw[..18].to_vec(), active].concat()
        );
        assert_eq!(id.configuration_value(), Some(2));
        assert_eq!(id.microsoft_xu().unwrap().unit_id, 14);
        assert!(
            extension_units_for_interface(&raw, 0).is_empty(),
            "unscoped raw input must not guess which configuration is active"
        );
    }

    #[test]
    fn configuration_duplicate_missing_and_truncated_layouts_refuse() {
        let duplicate = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(1, MS_CAMERA_CONTROL_XU),
        ]);
        assert!(active_descriptor_view(&duplicate, 1).is_none());
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        assert!(active_descriptor_view(&raw, 3).is_none());
        assert!(active_descriptor_view(&raw, 0).is_none());
        let mut at = 0;
        while at < raw.len() {
            let end = at + usize::from(raw[at]);
            for cut in at + 1..end {
                assert!(
                    active_descriptor_view(&raw[..cut], 1).is_none(),
                    "incomplete descriptor at {cut}"
                );
            }
            at = end;
        }
        for (offset, value) in [(18, 0), (18, 2), (19, DESC_DEVICE), (23, 0)] {
            let mut broken = raw.clone();
            broken[offset] = value;
            assert!(active_descriptor_view(&broken, 1).is_none());
        }
    }

    #[test]
    fn configuration_change_or_disappearance_during_collection_refuses_identity() {
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, MS_CAMERA_CONTROL_XU),
        ]);
        let fixture = UsbFixture::new("changed", 1, 0, &raw);
        let result = identity_from_dirs_with(&fixture.interface, &fixture.device, || {
            std::fs::write(fixture.device.join("bConfigurationValue"), "2\n").unwrap();
        });
        assert!(result.is_err());
        std::fs::write(fixture.device.join("bConfigurationValue"), "1\n").unwrap();
        let result = identity_from_dirs_with(&fixture.interface, &fixture.device, || {
            std::fs::remove_file(fixture.device.join("bConfigurationValue")).unwrap();
        });
        assert!(result.is_err());
        std::fs::write(fixture.device.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(fixture.interface.join("bInterfaceNumber"), "01\n").unwrap();
        assert!(
            fixture.identity().is_err(),
            "interface attribute must match its fd-derived path"
        );
    }

    #[test]
    fn configuration_scoped_records_cannot_restore_in_another_configuration() {
        let raw = usb_descriptors(&[
            configuration(1, MS_CAMERA_CONTROL_XU),
            configuration(2, [0x42; 16]),
        ]);
        let mut fixture = UsbFixture::new("record-scope", 1, 0, &raw);
        let first = fixture.identity().unwrap();
        let original = "010001000000000000";
        let applied = "010002000000000000";
        let pending: crate::emitter_journal::PendingWrite = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "engine_version": "fixture", "descriptor_sha256": crate::emitter_journal::fingerprint(&first),
            "usb_id": first.usb_id(), "interface_number": 0, "unit": 14, "selector": 6,
            "len": 9, "original": original, "attempted": applied, "restore_attempts": 0,
            "usb_devpath": first.usb_devpath,
        })).unwrap();
        let stream: crate::stream_record::StreamWrite = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "engine_version": "fixture", "descriptor_sha256": crate::emitter_journal::fingerprint(&first),
            "usb_id": first.usb_id(), "interface_number": 0, "unit": 14, "selector": 6,
            "state": "applied", "applied": applied, "displaced": original, "restore_attempts": 0,
            "usb_devpath": first.usb_devpath,
        })).unwrap();
        let current = crate::emitter_journal::from_hex(applied).unwrap();
        assert!(crate::emitter_journal::record_applies(&pending, &first).is_ok());
        assert!(crate::stream_record::record_claims(&stream, &first, 14, 6, &current).is_ok());
        fixture.interface = fixture.device.join("3-5:2.0");
        std::fs::create_dir(&fixture.interface).unwrap();
        std::fs::write(fixture.interface.join("bInterfaceNumber"), "00\n").unwrap();
        std::fs::write(fixture.device.join("bConfigurationValue"), "2\n").unwrap();
        let second = fixture.identity().unwrap();
        assert_eq!(first.usb_devpath, second.usb_devpath);
        assert!(second.microsoft_xu().is_none());
        assert!(crate::emitter_journal::record_applies(&pending, &second).is_err());
        assert!(crate::stream_record::record_claims(&stream, &second, 14, 6, &current).is_err());
        assert!(
            !crate::emitter_journal::identity_authorizes(
                &irlume_common::sha256_hex(&raw),
                &first.usb_devpath,
                None,
                &first
            ),
            "legacy unscoped multi-configuration records must not acquire restore authority"
        );
    }

    #[test]
    fn configuration_parser_rejects_malformed_tails_and_opaque_payload_matches() {
        let mut view = usb_descriptors(&[configuration(1, MS_CAMERA_CONTROL_XU)]);
        view.extend_from_slice(&[2, DESC_CS_INTERFACE]);
        assert!(extension_units_for_interface(&view, 0).is_empty());
        let mut view = usb_descriptors(&[configuration(1, MS_CAMERA_CONTROL_XU)]);
        view.push(0);
        assert!(extension_units_for_interface(&view, 0).is_empty());
        // Bytes resembling configuration/interface headers inside an unknown
        // descriptor are payload, never a reason to restart the chain walk.
        let mut active = configuration(1, MS_CAMERA_CONTROL_XU);
        active.extend_from_slice(&[8, 0xff, 9, 2, 44, 0, 1, 2]);
        let view = usb_descriptors(&[active]);
        assert_eq!(extension_units_for_interface(&view, 0).len(), 1);
    }

    #[test]
    fn finds_the_microsoft_xu_on_the_interface_that_owns_it() {
        let units = extension_units_for_interface(ASUS, 2);
        let ids: Vec<u8> = units.iter().map(|u| u.unit_id).collect();
        assert_eq!(ids, vec![11, 10, 14]);

        let ms: Vec<&ExtensionUnit> = units.iter().filter(|u| u.is_microsoft_xu()).collect();
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].unit_id, 14);
        assert_eq!(ms[0].bm_controls, vec![0x20, 0x01, 0x00, 0x00]);
    }

    /// The whole point of scoping by interface. Interface 0 is a second, separate
    /// VideoControl function on the same physical camera, and it has no
    /// Microsoft-XU. A unit number is meaningless without it.
    #[test]
    fn the_other_videocontrol_function_has_different_units_and_no_microsoft_xu() {
        let units = extension_units_for_interface(ASUS, 0);
        let ids: Vec<u8> = units.iter().map(|u| u.unit_id).collect();
        assert_eq!(ids, vec![4, 7]);
        assert!(!units.iter().any(|u| u.is_microsoft_xu()));
    }

    #[test]
    fn an_interface_that_is_not_videocontrol_yields_nothing() {
        // Interface 1 is VideoStreaming, interface 4 is audio.
        assert!(extension_units_for_interface(ASUS, 1).is_empty());
        assert!(extension_units_for_interface(ASUS, 4).is_empty());
    }

    /// Microsoft puts Face Authentication at D5 and Metadata at D8. The camera
    /// reports exactly those two, and reports `bNumControls` = 2 to match.
    #[test]
    fn advertised_selectors_match_the_published_control_table() {
        let units = extension_units_for_interface(ASUS, 2);
        let ms = units.iter().find(|u| u.is_microsoft_xu()).unwrap();

        assert!(ms.advertises(MSXU_FACE_AUTHENTICATION));
        assert!(ms.advertises(0x09)); // MSXU_CONTROL_METADATA
        assert_eq!(
            ms.bm_controls.iter().map(|b| b.count_ones()).sum::<u32>(),
            2
        );

        // The one this camera does NOT implement. Writing to it would be the old
        // behaviour: addressing a selector the device never claimed.
        assert!(!ms.advertises(MSXU_IR_TORCH));
        assert!(!ms.advertises(0x01));
        assert!(!ms.advertises(0));
    }

    #[test]
    fn a_selector_beyond_the_bitmap_is_not_advertised() {
        let unit = ExtensionUnit {
            unit_id: 1,
            guid: MS_CAMERA_CONTROL_XU,
            bm_controls: vec![0xFF],
            num_controls: 8,
        };
        assert!(unit.advertises(8)); // last bit of the only byte
        assert!(!unit.advertises(9)); // past the end, not "assume yes"
    }

    /// A descriptor claiming one control while setting several bits is
    /// contradicting itself, and this decides whether irlume writes to the
    /// hardware. It advertises nothing rather than the optimistic reading.
    #[test]
    fn a_bitmap_claiming_more_controls_than_bnumcontrols_advertises_nothing() {
        let honest = ExtensionUnit {
            unit_id: 14,
            guid: MS_CAMERA_CONTROL_XU,
            bm_controls: vec![0x20, 0x01],
            num_controls: 2,
        };
        assert!(honest.advertises(MSXU_FACE_AUTHENTICATION));

        let lying = ExtensionUnit {
            num_controls: 1,
            ..honest.clone()
        };
        assert!(!lying.advertises(MSXU_FACE_AUTHENTICATION));
        assert!(!lying.advertises(0x09));
    }

    #[test]
    fn the_guid_is_matched_in_descriptor_byte_order_not_as_printed() {
        // The printed order must NOT appear anywhere in a real descriptor.
        let printed: [u8; 16] = [
            0x0F, 0x3F, 0x95, 0xDC, 0x26, 0x32, 0x4C, 0x4E, 0x92, 0xC9, 0xA0, 0x47, 0x82, 0xF4,
            0x3B, 0xC8,
        ];
        assert!(!ASUS.windows(16).any(|w| w == printed));
        assert!(ASUS.windows(16).any(|w| w == MS_CAMERA_CONTROL_XU));
    }

    #[test]
    fn malformed_descriptors_stop_the_walk_instead_of_looping_or_overrunning() {
        assert!(extension_units_for_interface(&[], 0).is_empty());
        // bLength 0 would never advance the cursor.
        assert!(extension_units_for_interface(&[0x00, 0x04, 0x00], 0).is_empty());
        // bLength runs past the end of the buffer.
        assert!(extension_units_for_interface(&[0x40, 0x04, 0x00], 0).is_empty());
        // A truncated extension unit inside a valid VideoControl interface.
        let mut buf = vec![
            9,
            DESC_INTERFACE,
            0,
            0,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOCONTROL,
            0,
            0,
        ];
        buf.extend_from_slice(&[6, DESC_CS_INTERFACE, SUBTYPE_EXTENSION_UNIT, 14, 0, 0]);
        assert!(extension_units_for_interface(&buf, 0).is_empty());
    }

    /// The recorded device path is the kernel's own `DEVPATH`, leading slash and
    /// all.
    ///
    /// `strip_prefix` leaves a RELATIVE path, so this recorded
    /// `devices/pci0000:00/...` while `udevadm info -q path` prints
    /// `/devices/pci0000:00/...` for the same device. Both sides of the match
    /// computed it the same way, so nothing broke, which is exactly why only a
    /// transcript from real hardware showed it: the record on disk did not look
    /// like the path printed next to it.
    #[test]
    fn a_recorded_device_path_looks_like_the_kernels_own() {
        let sys = std::path::Path::new("/sys/devices/pci0000:00/0000:00:14.0/usb3/3-5");
        let devpath = sys
            .strip_prefix("/sys")
            .map(|p| std::path::Path::new("/").join(p))
            .unwrap_or_else(|_| sys.to_path_buf())
            .to_string_lossy()
            .into_owned();
        assert_eq!(devpath, "/devices/pci0000:00/0000:00:14.0/usb3/3-5");
        assert!(
            devpath.starts_with('/'),
            "a relative path here is not a DEVPATH"
        );
    }

    /// Every descriptor in the real chain must be consumed exactly, with no
    /// trailing slop, or the walk is mis-stepping through the buffer.
    #[test]
    fn the_walk_consumes_the_whole_real_descriptor_chain() {
        let mut i = 0usize;
        while i + 2 <= ASUS.len() {
            let len = usize::from(ASUS[i]);
            assert!(len >= 2, "zero-length descriptor at {i}");
            assert!(i + len <= ASUS.len(), "descriptor at {i} overruns");
            i += len;
        }
        assert_eq!(i, ASUS.len());
    }

    /// The ThinkPad T480 IR camera (USB 5986:1141): the #887 reporter's
    /// sysfs `descriptors` file, one complete configuration.
    const T480_IR: &[u8] = include_bytes!("../tests/fixtures/bison-5986-1141.descriptors");

    /// The ThinkPad T480 colour camera (USB 5986:2113): the #887 reporter's
    /// file from the same machine, the 1044 bytes sysfs gives (sha256
    /// `7d1873db…`). Its configuration's 1026 bytes agree with the
    /// `wTotalLength` its header claims: nine MJPEG frames, 960x540
    /// included, and YUYV frames numbered 1 to 9, as linuxhw LsUSB
    /// `31A261423C` (bcdDevice 54.22) lists them. An earlier copy of this
    /// file, from a clipped paste, lacked the 960x540 frame and one frame
    /// index.
    const T480_RGB: &[u8] = include_bytes!("../tests/fixtures/bison-5986-2113.descriptors");

    /// Both T480 files walk by `bLength` to their last byte with no slop,
    /// and each single configuration is its own active view and as long as
    /// its header says. The lengths are pinned so a replacement file that
    /// differs is noticed.
    #[test]
    fn t480_descriptor_files_walk_cleanly_and_are_their_own_active_view() {
        for (label, bytes, total) in [("5986:1141", T480_IR, 412), ("5986:2113", T480_RGB, 1026)] {
            assert_eq!(u16::from_le_bytes([bytes[20], bytes[21]]), total, "{label}");
            let mut at = 0usize;
            while at < bytes.len() {
                let len = usize::from(bytes[at]);
                assert!(len >= 2 && at + len <= bytes.len(), "{label} at {at}");
                at += len;
            }
            assert_eq!(at, bytes.len(), "{label}");
            assert_eq!(
                active_descriptor_view(bytes, 1).as_deref(),
                Some(bytes),
                "{label}"
            );
        }
        assert_eq!(T480_IR.len(), 18 + 412);
        assert_eq!(T480_RGB.len(), 18 + 1026);
    }

    /// #1069: every entry of [`NO_RECORDS_YUYV_IR`] is proven against its
    /// committed descriptor fixture: an attested IR function whose Microsoft
    /// unit offers the face-authentication control but not the Metadata
    /// control (so no per-frame illumination records), on an IR-only USB
    /// device (no second VideoControl function, so the udev rule's device-wide
    /// match cannot touch an RGB node). The T480's colour sibling shows the
    /// negative: no Microsoft unit, so it can never qualify.
    #[test]
    fn the_no_records_yuyv_ir_table_matches_its_descriptor_fixtures() {
        assert_eq!(NO_RECORDS_YUYV_IR, &[(0x5986, 0x1141)]);
        let function = video_control_function(T480_IR, 0).expect("the T480 IR function parses");
        assert_eq!(
            function.streaming_interfaces.as_slice(),
            &[1],
            "one streaming interface, the attested shape"
        );
        let microsoft: Vec<_> = function
            .extension_units
            .iter()
            .filter(|unit| unit.is_microsoft_xu())
            .collect();
        let [unit] = microsoft.as_slice() else {
            panic!("the T480 IR function has exactly one Microsoft unit");
        };
        assert!(
            unit.advertises(MSXU_FACE_AUTHENTICATION),
            "the emitter control the burst proof reads"
        );
        assert!(
            !unit.advertises(MSXU_METADATA),
            "a records-capable camera never needed this table"
        );
        assert!(
            video_control_function(T480_IR, 2).is_none()
                && extension_units_for_interface(T480_IR, 2).is_empty(),
            "a second function would make the device composite"
        );
        assert!(matches!(
            ir_function_evidence(T480_RGB, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        ));
    }

    /// Each builder the synthetic counter-cases use lays its descriptor out
    /// exactly as the real 5986:1141 file does, and each counter-case
    /// differs from [`attested_shape`] only in the field it names, with the
    /// `VC_HEADER` total kept equal to its control block.
    #[test]
    fn the_counter_case_builders_match_the_real_t480_bytes() {
        assert!(T480_IR.starts_with(&t480::device(0x1141, 0x3759, [3, 1, 2])));
        for piece in [
            t480::configuration(0x019C, 2, 4),
            t480::interface(0, 0, 1, SUBCLASS_VIDEOCONTROL, 1, 5),
            t480::vc_header(0x0150, 0x0088, 15_000_000, &[1]),
            t480::camera_terminal(1, [0, 0, 0x20]),
            t480::processing_unit(2, 1, 0, 3, 0, &[0, 0]),
            t480::output_terminal(3, 8),
            t480::extension_unit(8, MSXU, 2, 6, &[0x22, 0x00], 7),
            t480::interrupt_endpoint(0x83, 6),
            t480::interface(1, 0, 0, SUBCLASS_VIDEOSTREAMING, 1, 0),
            t480::vs_input_header(0x0075, 3, &[0]),
        ] {
            assert!(
                T480_IR.windows(piece.len()).any(|window| window == piece),
                "{piece:02x?}"
            );
        }
    }

    /// ADR-0031 §1 against a camera's real bytes: the ASUS module's IR
    /// function (VideoControl interface 2) streams GREY, so its role never
    /// depended on this rule, but its descriptor is the shape the rule
    /// attests, and its RGB function (interface 0) is not.
    #[test]
    fn asus_ir_function_is_attested_and_its_rgb_function_is_not() {
        assert_eq!(
            ir_function_evidence(ASUS, 2),
            Ok(IrFunctionEvidence {
                msxu_unit: 14,
                streaming_interface: 3,
            })
        );
        assert_eq!(
            ir_function_evidence(ASUS, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
        assert_eq!(
            video_control_function(ASUS, 0).unwrap().processing_controls,
            [0x177F],
            "the RGB function advertises hue, saturation and white balance"
        );
        // Its streaming, audio and absent interfaces are sound descriptors
        // that simply are not a VideoControl interface.
        for not_videocontrol in [1, 3, 4, 5, 9] {
            assert_eq!(
                ir_function_evidence(ASUS, not_videocontrol),
                Err(IrFunctionRefusal::NotVideoControl),
                "interface {not_videocontrol}"
            );
        }
    }

    /// #887: the ThinkPad T480 IR camera offers only YUYV, and its
    /// descriptor names it an IR function: one stream, the Microsoft unit 8
    /// with face authentication (`22 00`, two controls), no colour controls.
    /// Unit 4, a vendor unit whose `00 06` would read as selectors 0x0A and
    /// 0x0B, is not the Microsoft unit and plays no part.
    #[test]
    fn t480_bison_1141_is_attested() {
        assert_eq!(
            ir_function_evidence(T480_IR, 0),
            Ok(IrFunctionEvidence {
                msxu_unit: 8,
                streaming_interface: 1,
            })
        );
        let function = video_control_function(T480_IR, 0).expect("a well-formed UVC 1.5 function");
        assert_eq!(function.streaming_interfaces, [1]);
        assert_eq!(function.processing_controls, [0]);
        let microsoft: Vec<&ExtensionUnit> = function
            .extension_units
            .iter()
            .filter(|unit| unit.is_microsoft_xu())
            .collect();
        assert_eq!(microsoft.len(), 1);
        assert_eq!(microsoft[0].unit_id, 8);
        assert_eq!(microsoft[0].num_controls, 2);
        assert_eq!(microsoft[0].bm_controls, [0x22, 0x00]);
        assert!(microsoft[0].advertises(MSXU_FACE_AUTHENTICATION));
        assert!(microsoft[0].advertises(0x02));
        assert!(!microsoft[0].advertises(MSXU_IR_TORCH));
        let vendor = &function.extension_units[0];
        assert_eq!((vendor.unit_id, vendor.is_microsoft_xu()), (4, false));
        assert_eq!(vendor.bm_controls, [0x00, 0x06]);
    }

    /// The T480's colour camera has no Microsoft unit, and its colour
    /// controls would refuse it on their own.
    ///
    /// The walk judges a function on the descriptors it holds: no walker in
    /// this module reads the configuration's `wTotalLength` (the
    /// `VC_HEADER`'s own total is checked), so a chain that ends cleanly at
    /// a descriptor boundary is not malformed, while a descriptor cut in
    /// the middle still is. An IR function stays attested with its header
    /// overstating its length by 30 bytes, so a file that comes up short
    /// does not cost a real IR camera its role.
    #[test]
    fn t480_2113_is_not() {
        assert_eq!(
            ir_function_evidence(T480_RGB, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
        let function =
            video_control_function(T480_RGB, 0).expect("a well-formed UVC 1.00 function");
        assert_eq!(function.streaming_interfaces, [1]);
        assert_eq!(function.processing_controls, [0x157F]);
        assert_eq!(0x157F & PU_COLOUR_CONTROLS, 0x104C);
        assert_eq!(
            function
                .extension_units
                .iter()
                .map(|unit| (unit.unit_id, unit.is_microsoft_xu()))
                .collect::<Vec<_>>(),
            [(3, false), (4, false)]
        );

        let mut overstated = T480_IR.to_vec();
        overstated[20..22].copy_from_slice(&(412u16 + 30).to_le_bytes());
        assert_eq!(
            ir_function_evidence(&overstated, 0),
            ir_function_evidence(T480_IR, 0)
        );
        let mut cut = T480_RGB.to_vec();
        cut.pop();
        assert_eq!(
            ir_function_evidence(&cut, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    const MSXU: &str = "0f3f95dc-2632-4c4e-92c9-a04782f43bc8";

    /// One extension unit for [`function`]: (unit, printed GUID,
    /// `bNumControls`, `bmControls`).
    type Unit<'a> = (u8, &'a str, u8, &'a [u8]);

    /// A one-configuration device whose VideoControl interface 0 lists
    /// `streams` in its header, followed by a VideoStreaming interface for
    /// each of `videostreaming`. Built from pieces laid out as the real
    /// 5986:1141 file lays them out, with [`attested_shape`] as the default,
    /// so each counter-case differs from that synthetic shape, not from the
    /// real file, only in the field it names. The control block is a
    /// complete source graph ([`control_block`]) and the header's total is
    /// its length, so a counter-case is refused only by its own clause.
    fn function(
        streams: &[u8],
        videostreaming: &[u8],
        processing: &[u32],
        units: &[Unit<'_>],
    ) -> Vec<u8> {
        let mut bytes = t480::device(0x1141, 0x3759, [3, 1, 2]);
        let interface_count = videostreaming
            .iter()
            .copied()
            .chain([0])
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        bytes.extend(t480::configuration(0, interface_count as u8, 0));
        bytes.extend(t480::interface(0, 0, 1, SUBCLASS_VIDEOCONTROL, 1, 0));
        let (block, output) = control_block(processing, units);
        bytes.extend(t480::vc_header(
            0x0150,
            (12 + streams.len() + block.len()) as u16,
            15_000_000,
            streams,
        ));
        bytes.extend(block);
        bytes.extend(t480::interrupt_endpoint(0x83, 6));
        for number in videostreaming {
            bytes.extend(t480::interface(
                *number,
                0,
                0,
                SUBCLASS_VIDEOSTREAMING,
                1,
                0,
            ));
            bytes.extend(t480::vs_input_header(0, output, &[0]));
        }
        bytes
    }

    /// The terminals and units after a synthetic `VC_HEADER`, as one
    /// complete source graph: Processing Units 2 onward fed by the camera
    /// Input Terminal 1, a USB streaming Output Terminal fed by the last of
    /// them (or by the camera), and each extension unit fed by the camera
    /// with nothing reading it, as the Logitech BRIO's units are. Returns
    /// the bytes and the Output Terminal's ID. The Processing Units come
    /// first so their offset after the header stays fixed.
    fn control_block(processing: &[u32], units: &[Unit<'_>]) -> (Vec<u8>, u8) {
        let mut block = Vec::new();
        for (index, controls) in processing.iter().enumerate() {
            block.extend(t480::processing_unit(
                2 + index as u8,
                1,
                0,
                3,
                *controls,
                &[0, 0],
            ));
        }
        let output = 2 + processing.len() as u8;
        block.extend(t480::camera_terminal(1, [0, 0, 0x20]));
        block.extend(t480::output_terminal(output, output - 1));
        for (unit, guid, count, bitmap) in units {
            block.extend(t480::extension_unit(*unit, guid, *count, 1, bitmap, 0));
        }
        (block, output)
    }

    /// Rewrites the synthetic function's `VC_HEADER` `wTotalLength` to the
    /// class-specific descriptors that follow it, for a counter-case that
    /// adds or removes bytes there, so only the clause it names refuses it.
    fn refresh_vc_total(bytes: &mut [u8]) {
        let header_at = 18 + 9 + 9;
        assert_eq!(bytes[header_at + 2], SUBTYPE_VC_HEADER);
        let mut at = header_at;
        while at + 1 < bytes.len() && bytes[at + 1] == DESC_CS_INTERFACE && bytes[at] >= 2 {
            at += usize::from(bytes[at]);
        }
        let total = (at - header_at) as u16;
        bytes[header_at + 5..header_at + 7].copy_from_slice(&total.to_le_bytes());
    }

    /// The offset of entity `id` in the synthetic function's control block.
    fn entity_at(bytes: &[u8], id: u8) -> usize {
        let mut at = 18 + 9 + 9;
        while bytes[at + 1] == DESC_CS_INTERFACE {
            if matches!(bytes[at + 2], 2..=7) && bytes[at + 3] == id {
                return at;
            }
            at += usize::from(bytes[at]);
        }
        panic!("no entity {id}");
    }

    fn attested_shape() -> Vec<u8> {
        function(&[1], &[1], &[0], &[(8, MSXU, 2, &[0x22, 0x00])])
    }

    #[test]
    fn the_synthetic_attested_shape_is_attested() {
        assert_eq!(
            ir_function_evidence(&attested_shape(), 0),
            Ok(IrFunctionEvidence {
                msxu_unit: 8,
                streaming_interface: 1,
            })
        );
        // No Processing Unit at all is no colour control at all.
        let bare = function(&[1], &[1], &[], &[(8, MSXU, 2, &[0x22, 0x00])]);
        assert!(ir_function_evidence(&bare, 0).is_ok());
    }

    /// Clause b: a function with two streams cannot say which node its
    /// face-authentication claim is about (#428, #704).
    #[test]
    fn two_streams_are_not_attributable_to_one_node() {
        let two = function(&[1, 2], &[1, 2], &[0], &[(8, MSXU, 2, &[0x22, 0x00])]);
        assert_eq!(
            ir_function_evidence(&two, 0),
            Err(IrFunctionRefusal::StreamingInterfaces(2))
        );
        let none = function(&[], &[1], &[0], &[(8, MSXU, 2, &[0x22, 0x00])]);
        assert_eq!(
            ir_function_evidence(&none, 0),
            Err(IrFunctionRefusal::StreamingInterfaces(0))
        );
    }

    /// Clause d: each colour control alone refuses, and the controls a
    /// monochrome sensor may carry do not.
    ///
    /// The expected answer for each bit comes from this list, written out
    /// from the Processing Unit `bmControls` layout in UVC 1.5 section
    /// 3.7.2.5 (D2 hue, D3 saturation, D6 white balance temperature, D7 white
    /// balance component, D11 hue auto, D12 white balance temperature auto,
    /// D13 white balance component auto), not from `PU_COLOUR_CONTROLS`, so a
    /// change to the mask that drops or adds a bit fails here.
    #[test]
    fn each_colour_control_alone_refuses_and_the_others_do_not() {
        const UVC_COLOUR_BITS: [u32; 7] = [2, 3, 6, 7, 11, 12, 13];
        for d in 0..19u32 {
            let bit = 1u32 << d;
            let shape = function(&[1], &[1], &[bit], &[(8, MSXU, 2, &[0x22, 0x00])]);
            let got = ir_function_evidence(&shape, 0);
            if UVC_COLOUR_BITS.contains(&d) {
                assert_eq!(
                    got,
                    Err(IrFunctionRefusal::ColourProcessing(bit)),
                    "{bit:#x}"
                );
            } else {
                assert!(got.is_ok(), "{bit:#x}: {got:?}");
            }
        }
        // Brightness, contrast, gain, backlight and power-line frequency.
        let monochrome = function(&[1], &[1], &[0x0703], &[(8, MSXU, 2, &[0x22, 0x00])]);
        assert!(ir_function_evidence(&monochrome, 0).is_ok());
        // A colour bit on a second Processing Unit counts as much as on the first.
        let second = function(&[1], &[1], &[0, 0x08], &[(8, MSXU, 2, &[0x22, 0x00])]);
        assert_eq!(
            ir_function_evidence(&second, 0),
            Err(IrFunctionRefusal::ColourProcessing(0x08))
        );
    }

    /// Clause c: the Microsoft unit must carry selector 0x06, advertised
    /// within its own `bNumControls`, and must be the only one.
    #[test]
    fn the_microsoft_unit_must_advertise_face_authentication_honestly() {
        // A ThinkPad P16s Gen 2 colour function: selectors 2, 3 and 9.
        let p16s = function(&[1], &[1], &[0], &[(8, MSXU, 3, &[0x06, 0x01])]);
        assert_eq!(
            ir_function_evidence(&p16s, 0),
            Err(IrFunctionRefusal::NoFaceAuthentication)
        );
        let overclaimed = function(&[1], &[1], &[0], &[(8, MSXU, 1, &[0x22, 0x00])]);
        assert_eq!(
            ir_function_evidence(&overclaimed, 0),
            Err(IrFunctionRefusal::NoFaceAuthentication)
        );
        let two = function(
            &[1],
            &[1],
            &[0],
            &[(8, MSXU, 2, &[0x22, 0x00]), (9, MSXU, 2, &[0x22, 0x00])],
        );
        assert_eq!(
            ir_function_evidence(&two, 0),
            Err(IrFunctionRefusal::AmbiguousMicrosoftXu)
        );
        let vendor_only = function(
            &[1],
            &[1],
            &[0],
            &[(4, "1229a78c-47b4-4094-b0ce-db07386fb938", 2, &[0x22, 0x00])],
        );
        assert_eq!(
            ir_function_evidence(&vendor_only, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
    }

    /// Truncation anywhere refuses the whole answer, as it does for the
    /// emitter parser: no prefix may attest.
    #[test]
    fn processing_unit_tail_matches_the_declared_uvc_version() {
        let header_at = 18 + 9 + 9;
        let pu_at = header_at + 13;
        for version in [0x0100u16, 0x0110, 0x0150] {
            let mut whole = attested_shape();
            whole[header_at + 3..header_at + 5].copy_from_slice(&version.to_le_bytes());
            assert!(ir_function_evidence(&whole, 0).is_ok());
            let length = usize::from(whole[pu_at]);
            whole[pu_at] -= 1;
            whole.remove(pu_at + length - 1);
            refresh_vc_total(&mut whole);
            if version == 0x0100 {
                assert!(ir_function_evidence(&whole, 0).is_ok());
            } else {
                assert_eq!(
                    ir_function_evidence(&whole, 0),
                    Err(IrFunctionRefusal::Malformed)
                );
            }
        }
    }

    #[test]
    fn a_video_control_alternate_cannot_supply_another_alternates_unit() {
        let whole = attested_shape();
        let unit_at = whole
            .windows(16)
            .position(|w| w == t480::guid(MSXU))
            .unwrap()
            - 4;
        for alternate in [0, 1] {
            let mut split = whole.clone();
            split.splice(
                unit_at..unit_at,
                t480::interface(0, alternate, 1, SUBCLASS_VIDEOCONTROL, 1, 0),
            );
            assert_eq!(
                ir_function_evidence(&split, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
    }

    #[test]
    fn an_extension_unit_before_the_control_header_is_malformed() {
        let mut bytes = function(&[1], &[1], &[], &[(8, MSXU, 2, &[0x22, 0x00])]);
        let header_at = 18 + 9 + 9;
        let unit_at = entity_at(&bytes, 8);
        let unit: Vec<_> = bytes
            .drain(unit_at..unit_at + usize::from(bytes[unit_at]))
            .collect();
        bytes.splice(header_at..header_at, unit);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn the_stream_must_be_a_distinct_interfaces_default_alternate() {
        let whole = attested_shape();
        let header_at = 18 + 9 + 9;
        let stream_at = whole
            .windows(9)
            .rposition(|d| d[0] == 9 && d[1] == DESC_INTERFACE && d[6] == SUBCLASS_VIDEOSTREAMING)
            .unwrap();
        for (number, alternate) in [(0, 0), (0, 1), (1, 1)] {
            let mut desc = whole.clone();
            desc[header_at + 12] = number;
            desc[stream_at + 2] = number;
            desc[stream_at + 3] = alternate;
            assert_eq!(
                ir_function_evidence(&desc, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
    }

    #[test]
    fn duplicate_interface_alternate_pairs_are_malformed() {
        let whole = attested_shape();
        let alternate = t480::interface(1, 1, 0, SUBCLASS_VIDEOSTREAMING, 1, 0);
        let mut valid_alternate = whole.clone();
        valid_alternate.extend(&alternate);
        assert!(ir_function_evidence(&valid_alternate, 0).is_ok());
        let mut duplicate_alternate = valid_alternate;
        duplicate_alternate.extend(&alternate);
        assert_eq!(
            ir_function_evidence(&duplicate_alternate, 0),
            Err(IrFunctionRefusal::Malformed)
        );
        for class in [CLASS_VIDEO, 0xff] {
            let mut duplicate = t480::interface(1, 0, 0, SUBCLASS_VIDEOSTREAMING, 1, 0);
            duplicate[5] = class;
            let mut desc = whole.clone();
            desc.extend(duplicate);
            assert_eq!(
                ir_function_evidence(&desc, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
    }

    #[test]
    fn units_after_an_endpoint_do_not_contribute_ir_evidence() {
        let whole = attested_shape();
        let xu_at = whole
            .windows(16)
            .position(|w| w == t480::guid(MSXU))
            .unwrap()
            - 4;
        let mut bytes = whole;
        let endpoint_at = xu_at + usize::from(bytes[xu_at]);
        let endpoint: Vec<_> = bytes.drain(endpoint_at..endpoint_at + 12).collect();
        bytes.splice(xu_at..xu_at, endpoint);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn terminals_and_units_cannot_reuse_entity_ids() {
        let whole = attested_shape();
        let xu_at = whole
            .windows(16)
            .position(|w| w == t480::guid(MSXU))
            .unwrap()
            - 4;
        for id in [0, 2] {
            let mut bytes = whole.clone();
            bytes[xu_at + 3] = id;
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        let mut bytes = whole;
        // A complete USB input terminal with the XU's ID.
        bytes.splice(xu_at..xu_at, [8, DESC_CS_INTERFACE, 2, 8, 0, 2, 0, 0]);
        refresh_vc_total(&mut bytes);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn the_configuration_counts_interfaces_without_counting_alternates() {
        let whole = attested_shape();
        for count in [0, 1, 3] {
            let mut bytes = whole.clone();
            bytes[18 + 4] = count;
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        let mut bytes = whole;
        bytes.extend(t480::interface(1, 1, 0, SUBCLASS_VIDEOSTREAMING, 1, 0));
        assert!(ir_function_evidence(&bytes, 0).is_ok());
    }

    #[test]
    fn every_interface_alternate_keeps_its_declared_endpoint_count() {
        let whole = attested_shape();
        let endpoint_at = whole
            .windows(7)
            .rposition(|d| d[0] == 7 && d[1] == 5)
            .unwrap();
        for address in [0, 0x80, 0x91] {
            let mut bytes = whole.clone();
            bytes[endpoint_at + 2] = address;
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        for (address, attributes) in [(0x01, 3), (0x83, 2), (0x83, 1), (0x83, 0)] {
            let mut bytes = whole.clone();
            bytes[endpoint_at + 2] = address;
            bytes[endpoint_at + 3] = attributes;
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        for count in [0, 2] {
            let mut bytes = whole.clone();
            bytes[18 + 9 + 4] = count;
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        let stream_at = whole
            .windows(9)
            .rposition(|d| d[0] == 9 && d[1] == DESC_INTERFACE)
            .unwrap();
        let mut missing = whole.clone();
        missing[stream_at + 4] = 1;
        assert_eq!(
            ir_function_evidence(&missing, 0),
            Err(IrFunctionRefusal::Malformed)
        );
        let mut repeated = whole;
        repeated[18 + 9 + 4] = 2;
        repeated.splice(stream_at..stream_at, t480::interrupt_endpoint(0x83, 6));
        assert_eq!(
            ir_function_evidence(&repeated, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn unused_entity_fields_still_require_complete_descriptors() {
        let whole = attested_shape();
        let at = 18 + 9 + 9 + 13;
        let entities = [
            vec![8, DESC_CS_INTERFACE, 2, 4, 1, 1, 0, 0],
            vec![
                18,
                DESC_CS_INTERFACE,
                2,
                4,
                1,
                2,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
            ],
            vec![12, DESC_CS_INTERFACE, 2, 4, 2, 2, 0, 0, 1, 0, 1, 0],
            vec![9, DESC_CS_INTERFACE, 3, 4, 1, 1, 0, 2, 0],
            vec![7, DESC_CS_INTERFACE, 4, 4, 1, 2, 0],
            vec![13, DESC_CS_INTERFACE, 7, 4, 2, 0, 3, 0, 0, 0, 0, 0, 0],
        ];
        for entity in entities {
            let mut valid = whole.clone();
            valid.splice(at..at, entity.clone());
            refresh_vc_total(&mut valid);
            assert!(ir_function_evidence(&valid, 0).is_ok(), "{entity:?}");
            for length in 3..entity.len() {
                let mut short = entity[..length].to_vec();
                short[0] = length as u8;
                let mut bytes = whole.clone();
                bytes.splice(at..at, short);
                refresh_vc_total(&mut bytes);
                assert_eq!(
                    ir_function_evidence(&bytes, 0),
                    Err(IrFunctionRefusal::Malformed),
                    "{entity:?}, length {length}"
                );
            }
        }
    }

    #[test]
    fn unknown_control_versions_and_entity_layouts_do_not_attest() {
        let whole = attested_shape();
        let header_at = 18 + 9 + 9;
        for version in [0x0100u16, 0x0110] {
            let mut bytes = whole.clone();
            bytes[header_at + 3..header_at + 5].copy_from_slice(&version.to_le_bytes());
            bytes.splice(
                header_at + 13..header_at + 13,
                [13, DESC_CS_INTERFACE, 7, 4, 2, 0, 3, 0, 0, 0, 0, 0, 0],
            );
            refresh_vc_total(&mut bytes);
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        for version in [0u16, 0x0101, 0x0111, 0x0151, 0x0200] {
            let mut bytes = whole.clone();
            bytes[header_at + 3..header_at + 5].copy_from_slice(&version.to_le_bytes());
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed)
            );
        }
        let mut bytes = whole;
        bytes.splice(
            header_at + 13..header_at + 13,
            [4, DESC_CS_INTERFACE, 0xff, 4],
        );
        refresh_vc_total(&mut bytes);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn a_truncated_header_unit_or_tail_is_malformed() {
        let whole = attested_shape();
        let header_at = 18 + 9 + 9;
        assert_eq!(whole[header_at + 2], SUBTYPE_VC_HEADER);

        // The header counts one interface but ends before listing it.
        let mut short_header = whole.clone();
        short_header[header_at] = 12;
        short_header.remove(header_at + 12);
        refresh_vc_total(&mut short_header);
        assert_eq!(
            ir_function_evidence(&short_header, 0),
            Err(IrFunctionRefusal::Malformed)
        );

        // The Processing Unit declares three bitmap bytes and carries two.
        let pu_at = header_at + 13;
        assert_eq!(whole[pu_at + 2], SUBTYPE_PROCESSING_UNIT);
        let mut short_pu = whole.clone();
        short_pu[pu_at] = 10;
        short_pu.drain(pu_at + 10..pu_at + 13);
        refresh_vc_total(&mut short_pu);
        assert_eq!(
            ir_function_evidence(&short_pu, 0),
            Err(IrFunctionRefusal::Malformed)
        );

        // A Processing Unit whose bLength stops right after bmControls,
        // leaving out iProcessing.
        let pu_len = usize::from(whole[pu_at]);
        let control_size = usize::from(whole[pu_at + 7]);
        let mut no_i_processing = whole.clone();
        no_i_processing[pu_at] = (8 + control_size) as u8;
        no_i_processing.drain(pu_at + 8 + control_size..pu_at + pu_len);
        refresh_vc_total(&mut no_i_processing);
        assert_eq!(
            ir_function_evidence(&no_i_processing, 0),
            Err(IrFunctionRefusal::Malformed)
        );

        // A Microsoft unit whose bLength stops right after bmControls,
        // leaving out iExtension, with the face-authentication bit set.
        let guid_at = whole
            .windows(16)
            .position(|window| window == t480::guid(MSXU))
            .expect("the Microsoft unit");
        let xu_at = guid_at - 4;
        assert_eq!(whole[xu_at + 2], 0x06);
        let xu_len = usize::from(whole[xu_at]);
        let mut no_i_extension = whole.clone();
        no_i_extension[xu_at] = (xu_len - 1) as u8;
        no_i_extension.remove(xu_at + xu_len - 1);
        refresh_vc_total(&mut no_i_extension);
        assert_eq!(
            ir_function_evidence(&no_i_extension, 0),
            Err(IrFunctionRefusal::Malformed)
        );

        // A tail that stops mid-descriptor, or leaves one stray byte.
        let mut short_tail = T480_IR.to_vec();
        short_tail.pop();
        assert_eq!(
            ir_function_evidence(&short_tail, 0),
            Err(IrFunctionRefusal::Malformed)
        );
        let mut stray = T480_IR.to_vec();
        stray.push(0);
        assert_eq!(
            ir_function_evidence(&stray, 0),
            Err(IrFunctionRefusal::Malformed)
        );

        // Two headers make the function's stream list ambiguous.
        let mut two_headers = whole.clone();
        let header = whole[header_at..header_at + 13].to_vec();
        two_headers.splice(header_at..header_at, header);
        refresh_vc_total(&mut two_headers);
        assert_eq!(
            ir_function_evidence(&two_headers, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    /// #913: the `VC_HEADER`'s own `wTotalLength` counts the header and
    /// every terminal and unit after it, and nothing else: not the
    /// class-specific interrupt endpoint that follows, and never the
    /// configuration's `wTotalLength`, which the T480 colour file overstates.
    #[test]
    fn the_control_header_total_length_counts_its_own_block() {
        let whole = attested_shape();
        let header_at = 18 + 9 + 9;
        let total = u16::from_le_bytes([whole[header_at + 5], whole[header_at + 6]]);
        assert_eq!(total, 13 + 13 + 18 + 9 + 27);
        for wrong in [0, total - 1, total + 1, total - 13, total + 5, u16::MAX] {
            let mut bytes = whole.clone();
            bytes[header_at + 5..header_at + 7].copy_from_slice(&wrong.to_le_bytes());
            assert_eq!(
                ir_function_evidence(&bytes, 0),
                Err(IrFunctionRefusal::Malformed),
                "{wrong}"
            );
        }
        // The real functions: T480 IR at 44 (136), T480 colour at 44 (109),
        // ASUS at 44 (110) and 905 (127).
        for (label, bytes, header_at, interface, total) in [
            ("5986:1141", T480_IR, 44, 0, 136u16),
            ("5986:2113", T480_RGB, 44, 0, 109),
            ("3277:0059 RGB", ASUS, 44, 0, 110),
            ("3277:0059 IR", ASUS, 905, 2, 127),
        ] {
            assert_eq!(bytes[header_at + 2], SUBTYPE_VC_HEADER, "{label}");
            assert_eq!(
                u16::from_le_bytes([bytes[header_at + 5], bytes[header_at + 6]]),
                total,
                "{label}"
            );
            assert!(
                video_control_function(bytes, interface).is_some(),
                "{label}"
            );
            for wrong in [total - 1, total + 1] {
                let mut changed = bytes.to_vec();
                changed[header_at + 5..header_at + 7].copy_from_slice(&wrong.to_le_bytes());
                assert!(
                    video_control_function(&changed, interface).is_none(),
                    "{label} {wrong}"
                );
            }
        }
    }

    /// #913: every source a terminal or unit names is another entity of
    /// the same function with an output. Zero, a missing ID, the entity
    /// itself, an Output Terminal and a cycle refuse; a forward reference,
    /// fan-out and a unit whose output nothing reads, all on real cameras,
    /// do not.
    #[test]
    fn every_source_names_another_entity_of_the_function() {
        // PU 2 <- IT 1, OT 3 <- PU 2, XU 8 <- IT 1.
        let whole = attested_shape();
        let set = |pairs: &[(u8, usize, u8)]| {
            let mut bytes = whole.clone();
            for (id, field, source) in pairs {
                let at = entity_at(&bytes, *id);
                bytes[at + field] = *source;
            }
            ir_function_evidence(&bytes, 0)
        };
        const PU: usize = 4;
        const OT: usize = 7;
        const XU: usize = 22;
        for (label, pairs) in [
            ("zero", &[(3, OT, 0)][..]),
            ("missing", &[(3, OT, 0x42)]),
            ("self", &[(8, XU, 8)]),
            ("output terminal", &[(8, XU, 3)]),
            ("cycle", &[(2, PU, 8), (8, XU, 2)]),
        ] {
            assert_eq!(set(pairs), Err(IrFunctionRefusal::Malformed), "{label}");
        }
        // T480 5986:1141 and ASUS read their Output Terminal's source
        // further down the block.
        assert!(set(&[(3, OT, 8)]).is_ok(), "forward reference");

        // A selector unit with a valid pin does not hide a cycle behind
        // its other pin, and a zero pin refuses.
        for (label, pins, result_ok) in [
            ("valid pins", [1u8, 2], true),
            ("zero pin", [1, 0], false),
            ("cycle behind a valid pin", [1, 8], false),
        ] {
            let mut bytes = whole.clone();
            let xu_at = entity_at(&bytes, 8);
            bytes[xu_at + XU] = 5;
            let at = entity_at(&bytes, 2);
            bytes.splice(at..at, [8, DESC_CS_INTERFACE, 4, 5, 2, pins[0], pins[1], 0]);
            refresh_vc_total(&mut bytes);
            assert_eq!(
                ir_function_evidence(&bytes, 0).is_ok(),
                result_ok,
                "{label}"
            );
        }

        // A unit with no input is disconnected from the function (UVC 1.5
        // section 2.3: one or more input pins): the Microsoft unit with
        // `bNrInPins` 0, and a Selector Unit with none.
        let mut bytes = whole.clone();
        let xu_at = entity_at(&bytes, 8);
        assert_eq!(bytes[xu_at + 21], 1);
        bytes[xu_at + 21] = 0;
        bytes.remove(xu_at + XU);
        bytes[xu_at] -= 1;
        refresh_vc_total(&mut bytes);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed),
            "a Microsoft unit with no input"
        );
        let mut bytes = whole.clone();
        let at = entity_at(&bytes, 2);
        bytes.splice(at..at, [6, DESC_CS_INTERFACE, 4, 5, 0, 0]);
        refresh_vc_total(&mut bytes);
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::Malformed),
            "a selector unit with no input"
        );
    }

    /// #913: a unit cannot take its input from another VideoControl
    /// function's entity; each function is its own ID namespace.
    #[test]
    fn a_source_in_another_function_is_missing_here() {
        // Interface 0: IT 1, PU 2, PU 3, OT 4. Interface 2: IT 1, OT 2, XU 14.
        let mut bytes = function(&[1], &[1], &[0, 0], &[]);
        bytes[18 + 4] = 4;
        bytes.extend(t480::interface(2, 0, 1, SUBCLASS_VIDEOCONTROL, 1, 0));
        let (mut block, _) = control_block(&[], &[(14, MSXU, 2, &[0x22, 0x00])]);
        let xu_at = block.len() - 27;
        block[xu_at + 22] = 3; // PU 3 exists only in interface 0
        bytes.extend(t480::vc_header(
            0x0150,
            (13 + block.len()) as u16,
            15_000_000,
            &[3],
        ));
        bytes.extend(block);
        bytes.extend(t480::interrupt_endpoint(0x84, 6));
        bytes.extend(t480::interface(3, 0, 0, SUBCLASS_VIDEOSTREAMING, 1, 0));
        assert_eq!(
            video_control_function(&bytes, 0)
                .expect("interface 0 is well formed")
                .processing_controls
                .len(),
            2,
            "PU 3 exists in interface 0"
        );
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
        assert_eq!(
            ir_function_evidence(&bytes, 2),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    /// A Logitech BRIO (USB 046d:085e, bcdDevice 3.17), read from sysfs on
    /// a maintainer machine: one function, two streams, two USB streaming
    /// Output Terminals fed by Processing Unit 3, and eight extension units,
    /// the Microsoft one among them, fed by it with nothing reading them.
    const BRIO: &[u8] = include_bytes!("../tests/fixtures/logitech-046d-085e.descriptors");

    /// A NexiGo N930W (USB 3443:c803, bcdDevice 0.07) from the same
    /// machine: two functions with the same entity IDs, each listing its
    /// Output Terminal first and its Input Terminal fourth, so an Output
    /// Terminal and an extension unit read entities listed after them.
    const NEXIGO: &[u8] = include_bytes!("../tests/fixtures/nexigo-3443-c803.descriptors");

    /// #913 on real graphs: every real control block has a sound source
    /// graph and a header total equal to its block, including the shapes
    /// the checks must allow (fan-out, two Output Terminals, units nothing
    /// reads, entities read before they are listed). Each function keeps
    /// the outcome its clauses b to d give it.
    #[test]
    fn real_control_blocks_pass_the_length_and_source_checks() {
        for (label, bytes) in [("BRIO", BRIO), ("NexiGo", NEXIGO)] {
            assert_eq!(
                active_descriptor_view(bytes, 1).as_deref(),
                Some(bytes),
                "{label}"
            );
        }
        let brio = video_control_function(BRIO, 0).expect("a well-formed BRIO function");
        assert_eq!(brio.streaming_interfaces, [1, 2]);
        assert_eq!(brio.extension_units.len(), 8);
        assert_eq!(
            ir_function_evidence(BRIO, 0),
            Err(IrFunctionRefusal::StreamingInterfaces(2))
        );
        assert_eq!(
            ir_function_evidence(NEXIGO, 0),
            Err(IrFunctionRefusal::NoFaceAuthentication)
        );
        assert_eq!(
            ir_function_evidence(NEXIGO, 2),
            Ok(IrFunctionEvidence {
                msxu_unit: 4,
                streaming_interface: 3,
            })
        );
        for (label, bytes, interface) in [
            ("5986:1141", T480_IR, 0),
            ("5986:2113", T480_RGB, 0),
            ("3277:0059 RGB", ASUS, 0),
            ("3277:0059 IR", ASUS, 2),
            ("BRIO", BRIO, 0),
            ("NexiGo RGB", NEXIGO, 0),
            ("NexiGo IR", NEXIGO, 2),
        ] {
            assert!(
                video_control_function(bytes, interface).is_some(),
                "{label}"
            );
            assert_eq!(
                video_control_function(bytes, interface)
                    .unwrap()
                    .extension_units,
                extension_units_for_interface(bytes, interface),
                "{label}"
            );
        }
    }

    /// A NexiGo N930W 60fps (USB 3443:930d, bcdDevice 0.06): the sysfs
    /// `descriptors` file its contributor posted on #1311, 1071 bytes
    /// (sha256 `eafaaee9…`). Its IR function is byte for byte the
    /// `3443:c803` one. Its colour function has the same entity IDs, a
    /// vendor unit with a one-byte bitmap and a 60 fps interval on each MJPEG
    /// frame, and a USB Audio function (interfaces 4 and 5) follows.
    const NEXIGO_930D: &[u8] = include_bytes!("../tests/fixtures/nexigo-3443-930d.descriptors");

    /// The file is the identity it is filed under, with one configuration
    /// as long as its header says, and walks by `bLength` to its last byte.
    /// The built-in emitter entry applies only to a one-configuration
    /// device.
    #[test]
    fn the_930d_file_is_one_whole_configuration_of_that_identity() {
        let bytes = NEXIGO_930D;
        assert_eq!(bytes.len(), 1071);
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 0x3443);
        assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), 0x930d);
        assert_eq!(u16::from_le_bytes([bytes[12], bytes[13]]), 0x0006);
        assert_eq!(bytes[17], 1, "bNumConfigurations");
        assert_eq!(
            usize::from(u16::from_le_bytes([bytes[20], bytes[21]])),
            bytes.len() - 18
        );
        let mut i = 0;
        while i < bytes.len() {
            let len = bytes[i] as usize;
            assert!(len >= 2, "zero-length descriptor at {i}");
            assert!(i + len <= bytes.len(), "descriptor at {i} overruns");
            i += len;
        }
        assert_eq!(i, bytes.len());
        assert_eq!(active_descriptor_view(bytes, 1).as_deref(), Some(bytes));
    }

    /// Its IR function is the one that carries the face-authentication
    /// control, on Microsoft unit 4 with streaming interface 3. The units
    /// are what `ir-setup --dry-run` listed on this unit and on the one in
    /// #449: a vendor unit advertising nothing and the Microsoft unit
    /// advertising selectors 0x06 and 0x09. The colour function has the
    /// same two unit IDs, with the vendor unit advertising selectors 1 to 6
    /// and 8 and the Microsoft unit advertising nothing.
    #[test]
    fn the_930d_ir_function_carries_the_face_authentication_unit() {
        fn listed(interface: u8) -> Vec<(u8, bool, Vec<u8>)> {
            extension_units_for_interface(NEXIGO_930D, interface)
                .iter()
                .map(|unit| {
                    (
                        unit.unit_id,
                        unit.is_microsoft_xu(),
                        (1u8..=64).filter(|s| unit.advertises(*s)).collect(),
                    )
                })
                .collect()
        }
        assert_eq!(
            ir_function_evidence(NEXIGO_930D, 2),
            Ok(IrFunctionEvidence {
                msxu_unit: 4,
                streaming_interface: 3,
            })
        );
        assert_eq!(listed(2), [(3, false, vec![]), (4, true, vec![6, 9])]);
        assert_eq!(
            ir_function_evidence(NEXIGO_930D, 0),
            Err(IrFunctionRefusal::NoFaceAuthentication)
        );
        assert_eq!(
            listed(0),
            [(3, false, vec![1, 2, 3, 4, 5, 6, 8]), (4, true, vec![])]
        );
        for interface in [0, 2] {
            assert_eq!(
                video_control_function(NEXIGO_930D, interface)
                    .expect("a well-formed function")
                    .extension_units,
                extension_units_for_interface(NEXIGO_930D, interface),
                "interface {interface}"
            );
        }
    }

    /// The header must list a VideoStreaming interface of the same
    /// configuration: listing the control interface itself, or one that
    /// does not exist, is a malformed function, not a stream.
    #[test]
    fn a_listed_interface_that_is_not_videostreaming_is_malformed() {
        for listed in [0u8, 3] {
            let shape = function(&[listed], &[1], &[0], &[(8, MSXU, 2, &[0x22, 0x00])]);
            assert_eq!(
                ir_function_evidence(&shape, 0),
                Err(IrFunctionRefusal::Malformed),
                "interface {listed}"
            );
        }
    }

    /// A face-authentication unit belongs to its own function: a second
    /// VideoControl function on the device cannot lend it to the first.
    #[test]
    fn a_face_authentication_unit_on_another_interface_attests_nothing_here() {
        let mut bytes = function(&[1], &[1], &[0], &[]);
        bytes[18 + 4] = 4;
        bytes.extend(t480::interface(2, 0, 1, SUBCLASS_VIDEOCONTROL, 1, 0));
        let (block, _) = control_block(&[], &[(14, MSXU, 2, &[0x22, 0x00])]);
        bytes.extend(t480::vc_header(
            0x0150,
            (13 + block.len()) as u16,
            15_000_000,
            &[3],
        ));
        bytes.extend(block);
        bytes.extend(t480::interrupt_endpoint(0x84, 6));
        bytes.extend(t480::interface(3, 0, 0, SUBCLASS_VIDEOSTREAMING, 1, 0));
        assert_eq!(
            ir_function_evidence(&bytes, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
        assert_eq!(
            ir_function_evidence(&bytes, 2),
            Ok(IrFunctionEvidence {
                msxu_unit: 14,
                streaming_interface: 3,
            })
        );
    }

    /// The fd-bound attestation reads the descriptor of the identity it was
    /// resolved from, scoped to the active configuration and the bound
    /// interface.
    #[test]
    fn the_camera_identity_attests_from_its_own_descriptor() {
        let fixture = UsbFixture::new("t480-ir", 1, 0, T480_IR);
        assert_eq!(
            fixture.identity().unwrap().ir_function_evidence(),
            Ok(IrFunctionEvidence {
                msxu_unit: 8,
                streaming_interface: 1,
            })
        );
        let streaming = UsbFixture::new("t480-vs", 1, 1, T480_IR);
        assert_eq!(
            streaming.identity().unwrap().ir_function_evidence(),
            Err(IrFunctionRefusal::NotVideoControl),
            "a streaming interface is not a VideoControl function"
        );
        let rgb = UsbFixture::new("t480-rgb", 1, 0, T480_RGB);
        assert_eq!(
            rgb.identity().unwrap().ir_function_evidence(),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
    }

    /// A node with no USB parent (a loopback feeder, `/dev/null`, a path
    /// that does not exist) has no descriptor, and no descriptor is no
    /// attestation.
    #[test]
    fn node_evidence_fails_closed_without_a_usb_parent() {
        let _fixture = crate::hostfs::test::empty_fixture();
        for node in ["/dev/null", "/dev/irlume-no-such-node"] {
            assert_eq!(
                ir_function_evidence_for_node(node),
                Err(IrFunctionRefusal::Unreadable),
                "{node}"
            );
        }
    }

    /// A descriptor file that was read but does not hold one complete
    /// active configuration is malformed, not unreadable: the census prints
    /// the refusal as the reason, and "no readable USB descriptor" would
    /// send a reporter looking for a permissions problem. A file that is
    /// missing, or a configuration that cannot be read, stays unreadable.
    #[test]
    fn a_descriptor_file_that_was_read_but_is_malformed_is_not_unreadable() {
        let sound = UsbFixture::new("887-sound", 1, 0, T480_IR);
        assert!(ir_function_evidence_from_dirs(&sound.interface, &sound.device).is_ok());

        let mut miscounted = T480_IR.to_vec();
        miscounted[17] = 2;
        let mut zero_length = T480_IR.to_vec();
        zero_length.extend_from_slice(&[0, 0]);
        let mut duplicate = T480_IR.to_vec();
        duplicate[17] = 2;
        duplicate.extend(t480::configuration(0, 2, 0));
        for (label, bytes) in [
            ("887-miscounted", miscounted),
            ("887-zero-length", zero_length),
            ("887-duplicate", duplicate),
        ] {
            let fixture = UsbFixture::new(label, 1, 0, &bytes);
            assert_eq!(
                ir_function_evidence_from_dirs(&fixture.interface, &fixture.device),
                Err(IrFunctionRefusal::Malformed),
                "{label}"
            );
        }

        let missing = UsbFixture::new("887-missing", 1, 0, T480_IR);
        std::fs::remove_file(missing.device.join("descriptors")).unwrap();
        assert_eq!(
            ir_function_evidence_from_dirs(&missing.interface, &missing.device),
            Err(IrFunctionRefusal::Unreadable)
        );
        let unconfigured = UsbFixture::new("887-unconfigured", 1, 0, T480_IR);
        std::fs::write(unconfigured.device.join("bConfigurationValue"), "\n").unwrap();
        assert_eq!(
            ir_function_evidence_from_dirs(&unconfigured.interface, &unconfigured.device),
            Err(IrFunctionRefusal::Unreadable)
        );
    }

    /// A video node on USB that uvcvideo does not drive, such as a
    /// vendor-class analogue grabber offering only YUYV, sits behind an
    /// interface that is not a UVC VideoControl interface. Its descriptor is
    /// well formed, and the refusal says what it is instead of calling it
    /// malformed.
    #[test]
    fn a_well_formed_interface_that_is_not_videocontrol_is_named_as_such() {
        // A Fushicai USBTV007 (1b71:3002) shape: one configuration whose
        // interface 0 is vendor class 0xFF with one bulk endpoint.
        let mut grabber = vec![
            18, 0x01, 0x00, 0x02, 0, 0, 0, 64, 0x71, 0x1B, 0x02, 0x30, 0x00, 0x01, 1, 2, 0, 1,
        ];
        grabber.extend(t480::configuration(0, 1, 0));
        grabber.extend_from_slice(&[9, DESC_INTERFACE, 0, 0, 1, 0xFF, 0, 0, 0]);
        grabber.extend_from_slice(&[7, 0x05, 0x81, 0x02, 0x00, 0x02, 0]);
        assert_eq!(active_descriptor_view(&grabber, 1), Some(grabber.clone()));
        assert_eq!(
            ir_function_evidence(&grabber, 0),
            Err(IrFunctionRefusal::NotVideoControl)
        );
        let fixture = UsbFixture::new("887-grabber", 1, 0, &grabber);
        assert_eq!(
            ir_function_evidence_from_dirs(&fixture.interface, &fixture.device),
            Err(IrFunctionRefusal::NotVideoControl)
        );
        // Framing that breaks before the walk can tell stays malformed.
        let mut broken = grabber.clone();
        broken.push(0);
        assert_eq!(
            ir_function_evidence(&broken, 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    /// The census prints these as "not IR by USB descriptor: ...".
    #[test]
    fn refusals_name_the_clause_that_failed() {
        for (refusal, text) in [
            (IrFunctionRefusal::Unreadable, "no readable USB descriptor"),
            (
                IrFunctionRefusal::Malformed,
                "the USB descriptor is malformed",
            ),
            (
                IrFunctionRefusal::NotVideoControl,
                "its USB interface is not a UVC VideoControl interface",
            ),
            (
                IrFunctionRefusal::StreamingInterfaces(2),
                "its video function lists 2 streams, not one",
            ),
            (
                IrFunctionRefusal::NoMicrosoftXu,
                "no Microsoft camera-control unit",
            ),
            (
                IrFunctionRefusal::AmbiguousMicrosoftXu,
                "more than one Microsoft camera-control unit",
            ),
            (
                IrFunctionRefusal::NoFaceAuthentication,
                "its Microsoft camera-control unit has no face-authentication control",
            ),
            (
                IrFunctionRefusal::ColourProcessing(0x104C),
                "colour controls advertised (Processing Unit bits 0x104c)",
            ),
        ] {
            assert_eq!(refusal.to_string(), text);
        }
    }

    /// The role walker and the emitter's parser read extension units the
    /// same way, on three real devices' bytes and on every interface. The
    /// fuzz target asserts the same on arbitrary input.
    #[test]
    fn video_control_function_xus_match_the_emitter_parser() {
        let mut short = T480_IR.to_vec();
        short.pop();
        for (label, bytes) in [
            ("ASUS", ASUS.to_vec()),
            ("5986:1141", T480_IR.to_vec()),
            ("5986:2113", T480_RGB.to_vec()),
            ("truncated", short),
        ] {
            for interface in 0..=5u8 {
                let emitter = extension_units_for_interface(&bytes, interface);
                match video_control_function(&bytes, interface) {
                    Some(function) => {
                        assert_eq!(function.extension_units, emitter, "{label} {interface}");
                    }
                    // On these inputs the walker refuses only what the
                    // emitter parser also finds nothing in: interfaces that
                    // are not VideoControl, and the truncated chain.
                    None => assert!(
                        emitter.is_empty(),
                        "{label} {interface}: the walker refused a function the emitter parsed"
                    ),
                }
            }
        }
        assert_eq!(
            video_control_function(ASUS, 2).unwrap().extension_units,
            extension_units_for_interface(ASUS, 2),
        );
        assert_eq!(
            video_control_function(T480_IR, 0)
                .unwrap()
                .extension_units
                .iter()
                .map(|unit| unit.unit_id)
                .collect::<Vec<_>>(),
            [4, 6, 8]
        );
    }

    #[test]
    fn ir_format_guids_match_committed_hardware_descriptors_and_skip_multistream() {
        // Single-streaming-interface IR functions on ASUS 3277:0059 and both
        // NexiGo HelloCam modules advertise KSDATAFORMAT_SUBTYPE_L8_IR on VS 3
        // (owned by VC 2), while their RGB functions (VC 0 -> VS 1) carry none.
        assert_eq!(
            ir_format_guids_for_function(ASUS, 2),
            Some(vec![IrFormatGuid::L8Ir])
        );
        assert_eq!(ir_format_guids_for_function(ASUS, 0), Some(Vec::new()));
        assert_eq!(
            ir_format_guids_for_function(NEXIGO, 2),
            Some(vec![IrFormatGuid::L8Ir])
        );
        assert_eq!(ir_format_guids_for_function(NEXIGO, 0), Some(Vec::new()));
        assert_eq!(
            ir_format_guids_for_function(NEXIGO_930D, 2),
            Some(vec![IrFormatGuid::L8Ir])
        );
        assert_eq!(
            ir_format_guids_for_function(NEXIGO_930D, 0),
            Some(Vec::new())
        );
        // ThinkPad T480 IR streams YUY2 without a KSMEDIA_*_IR subtype GUID.
        assert_eq!(ir_format_guids_for_function(T480_IR, 0), Some(Vec::new()));
        assert_eq!(ir_format_guids_for_function(T480_RGB, 0), Some(Vec::new()));
        // Logitech BRIO shares VC 0 across VS 1 (RGB) and VS 2 (IR): multi-stream
        // functions must return None so IR GUIDs never misattribute to RGB.
        assert_eq!(ir_format_guids_for_function(BRIO, 0), None);
    }

    #[test]
    fn ir_format_guids_detect_unmapped_frame_based_l16_ir_and_mjpg_ir_and_reject_short() {
        let build_vs_ir = |extra_vs: &[u8]| -> Vec<u8> {
            // Minimal valid single-configuration USB descriptor:
            // VC 0 -> [VS 1] (1 Input Terminal -> 1 Output Terminal), plus VS 1 alt 0.
            let mut vc_block = Vec::new();
            let header = [
                13,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x00,
                0x01,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
            ];
            let it = [
                18,
                DESC_CS_INTERFACE,
                2,
                1,
                0x01,
                0x02,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
            ];
            let ot = [9, DESC_CS_INTERFACE, 3, 2, 0x01, 0x01, 0, 1, 0];
            let total = (header.len() + it.len() + ot.len()) as u16;
            vc_block.extend_from_slice(&header);
            vc_block[5..7].copy_from_slice(&total.to_le_bytes());
            vc_block.extend_from_slice(&it);
            vc_block.extend_from_slice(&ot);

            let mut out = vec![9, DESC_CONFIGURATION, 0, 0, 2, 1, 0, 0x80, 50];
            out.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                0,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOCONTROL,
                0,
                0,
            ]);
            out.extend_from_slice(&vc_block);
            out.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                1,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOSTREAMING,
                0,
                0,
            ]);
            out.extend_from_slice(extra_vs);
            let cfg_len = out.len() as u16;
            out[2..4].copy_from_slice(&cfg_len.to_le_bytes());
            out
        };

        let mut frame_based_mjpg = vec![28, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_FRAME_BASED, 1, 1];
        frame_based_mjpg.extend_from_slice(&KSMEDIA_MJPG_IR);
        frame_based_mjpg.extend_from_slice(&[0; 7]);
        let mut uncomp_l16 = vec![27, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_UNCOMPRESSED, 2, 1];
        uncomp_l16.extend_from_slice(&KSMEDIA_L16_IR);
        uncomp_l16.extend_from_slice(&[0; 6]);
        let mut both = frame_based_mjpg.clone();
        both.extend_from_slice(&uncomp_l16);
        let desc = build_vs_ir(&both);
        assert_eq!(
            ir_format_guids_for_function(&desc, 0),
            Some(vec![IrFormatGuid::L16Ir, IrFormatGuid::MjpgIr])
        );
        assert!(IrFormatGuid::L16Ir.kernel_drops_guid());
        assert!(IrFormatGuid::MjpgIr.kernel_drops_guid());
        assert!(!IrFormatGuid::L8Ir.kernel_drops_guid());

        // Non-zero alternate settings must not smuggle format descriptors.
        let mut alt1 = vec![
            9,
            DESC_INTERFACE,
            1,
            1,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOSTREAMING,
            0,
            0,
        ];
        alt1.extend_from_slice(&frame_based_mjpg);
        let alt_desc = build_vs_ir(&alt1);
        assert_eq!(ir_format_guids_for_function(&alt_desc, 0), Some(Vec::new()));

        // Short VS_FORMAT_UNCOMPRESSED (< 27) or FRAME_BASED (< 28) is refused.
        let mut short_uncomp = vec![26, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_UNCOMPRESSED, 1, 1];
        short_uncomp.extend_from_slice(&KSMEDIA_L8_IR);
        short_uncomp.extend_from_slice(&[0; 5]);
        assert_eq!(
            ir_format_guids_for_function(&build_vs_ir(&short_uncomp), 0),
            None
        );
        let mut short_fb = vec![27, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_FRAME_BASED, 1, 1];
        short_fb.extend_from_slice(&KSMEDIA_MJPG_IR);
        short_fb.extend_from_slice(&[0; 6]);
        assert_eq!(
            ir_format_guids_for_function(&build_vs_ir(&short_fb), 0),
            None
        );

        // A truncated 2-byte CS_INTERFACE descriptor inside VS alt 0 is refused.
        let truncated_cs = [2, DESC_CS_INTERFACE];
        assert_eq!(
            ir_format_guids_for_function(&build_vs_ir(&truncated_cs), 0),
            None
        );

        // A CS_INTERFACE descriptor smuggled after an endpoint on VS alt 0 is refused.
        let mut after_ep = build_vs_ir(&[]);
        // Set bNumEndpoints = 1 on the VS 1 alt 0 interface descriptor (last 9 bytes).
        let vs_iface_offset = after_ep.len() - 9;
        after_ep[vs_iface_offset + 4] = 1;
        // Bulk IN endpoint 0x81, followed by a smuggled VS_FORMAT_UNCOMPRESSED.
        after_ep.extend_from_slice(&[7, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00]);
        after_ep.extend_from_slice(&uncomp_l16);
        let cfg_len = after_ep.len() as u16;
        after_ep[2..4].copy_from_slice(&cfg_len.to_le_bytes());
        assert_eq!(ir_format_guids_for_function(&after_ep, 0), None);
    }

    fn build_uvc_summary_blob(
        bcd_device: u16,
        interface_number: u8,
        vc_header_bcd_uvc: Option<u16>,
        extra_vc: &[u8],
    ) -> Vec<u8> {
        let mut dev = vec![0u8; 18];
        dev[0] = 18;
        dev[1] = DESC_DEVICE;
        dev[12..14].copy_from_slice(&bcd_device.to_le_bytes());
        dev[17] = 1; // bNumConfigurations

        let mut cfg = vec![9, DESC_CONFIGURATION, 0, 0, 2, 1, 0, 0x80, 50];
        cfg.extend_from_slice(&[
            9,
            DESC_INTERFACE,
            interface_number,
            0, // alt 0
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOCONTROL,
            0,
            0,
        ]);
        if let Some(uvc) = vc_header_bcd_uvc {
            let [lo, hi] = uvc.to_le_bytes();
            cfg.extend_from_slice(&[
                13,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                lo,
                hi,
                13,
                0,
                0,
                0,
                0,
                0,
                1,
                interface_number.saturating_add(1),
            ]);
        }
        cfg.extend_from_slice(extra_vc);
        let cfg_len = cfg.len() as u16;
        cfg[2..4].copy_from_slice(&cfg_len.to_le_bytes());
        dev.extend_from_slice(&cfg);
        dev
    }

    fn ms_xu_descriptor(unit_id: u8, num_controls: u8, bm_controls: &[u8]) -> Vec<u8> {
        let mut d = vec![
            (24 + bm_controls.len()) as u8,
            DESC_CS_INTERFACE,
            SUBTYPE_EXTENSION_UNIT,
            unit_id,
        ];
        d.extend_from_slice(&MS_CAMERA_CONTROL_XU);
        d.push(num_controls);
        d.push(0); // bNrInPins = 0
        d.push(bm_controls.len() as u8);
        d.extend_from_slice(bm_controls);
        d.push(0); // iExtension
        d
    }

    #[test]
    fn parse_uvc_descriptor_summary_extracts_bcd_and_ms_xu() {
        // Face-auth (0x06 -> D5 = 0x20) + Metadata (0x09 -> D8 = 0x01 in byte 1)
        let xu = ms_xu_descriptor(10, 2, &[0x20, 0x01, 0x00, 0x00]);
        let desc = build_uvc_summary_blob(0x0013, 2, Some(0x0150), &xu);
        let summary = parse_uvc_descriptor_summary(&desc, 2).expect("valid UVC summary");
        assert_eq!(
            summary,
            UvcDescriptorSummary {
                bcd_device: 0x0013,
                bcd_uvc: Some(0x0150),
                ms_xu: Some(MsXuSummary {
                    unit_id: 10,
                    face_auth: true,
                    metadata: true,
                    ir_torch: false,
                }),
            }
        );
        assert_eq!(
            summary.ms_xu.unwrap().controls_label(),
            "face-auth, metadata"
        );

        // RGB interface without MS-XU keeps bcd_device and bcd_uvc
        let rgb_desc = build_uvc_summary_blob(0x0317, 0, Some(0x0100), &[]);
        assert_eq!(
            parse_uvc_descriptor_summary(&rgb_desc, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0317,
                bcd_uvc: Some(0x0100),
                ms_xu: None,
            })
        );

        // Quirky vendor bcdUVC (0x0101) stays diagnostically visible
        let quirky = build_uvc_summary_blob(0x0001, 0, Some(0x0101), &[]);
        assert_eq!(
            parse_uvc_descriptor_summary(&quirky, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0001,
                bcd_uvc: Some(0x0101),
                ms_xu: None,
            })
        );

        // MS-XU with all 3 tracked bits clear reports "none"
        let empty_xu = ms_xu_descriptor(12, 1, &[0x01, 0x00, 0x00, 0x00]);
        let empty_desc = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &empty_xu);
        let parsed = parse_uvc_descriptor_summary(&empty_desc, 0).unwrap();
        assert_eq!(parsed.ms_xu.unwrap().controls_label(), "none");
    }

    #[test]
    fn parse_uvc_descriptor_summary_partial_and_full_fail_closed() {
        // Duplicate MS-XU on the same VC interface -> fail closed on ms_xu only
        let mut dup_xu = ms_xu_descriptor(10, 2, &[0x20, 0x01, 0x00, 0x00]);
        dup_xu.extend_from_slice(&ms_xu_descriptor(11, 1, &[0x20, 0x00, 0x00, 0x00]));
        let dup_desc = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &dup_xu);
        assert_eq!(
            parse_uvc_descriptor_summary(&dup_desc, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0013,
                bcd_uvc: Some(0x0150),
                ms_xu: None,
            })
        );

        // Inconsistent bitmap (more bits set than num_controls) -> fail closed on ms_xu only
        let bad_bm = ms_xu_descriptor(10, 1, &[0x20, 0x01, 0x00, 0x00]);
        let bad_bm_desc = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &bad_bm);
        assert_eq!(
            parse_uvc_descriptor_summary(&bad_bm_desc, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0013,
                bcd_uvc: Some(0x0150),
                ms_xu: None,
            })
        );

        // unit_id == 0 -> fail closed on ms_xu only
        let zero_id = ms_xu_descriptor(0, 1, &[0x20, 0x00, 0x00, 0x00]);
        let zero_id_desc = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &zero_id);
        assert_eq!(
            parse_uvc_descriptor_summary(&zero_id_desc, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0013,
                bcd_uvc: Some(0x0150),
                ms_xu: None,
            })
        );

        // Full fail-closed cases (truncated, zero/one bLength, extra DESC_DEVICE, two configs,
        // duplicate target VC alt 0, duplicate VC_HEADER)
        let valid = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &[]);
        assert_eq!(parse_uvc_descriptor_summary(&valid[..17], 0), None);
        assert_eq!(
            parse_uvc_descriptor_summary(&valid[..valid.len() - 1], 0),
            None
        );

        let mut zero_len = valid.clone();
        zero_len.extend_from_slice(&[0, DESC_INTERFACE]);
        assert_eq!(parse_uvc_descriptor_summary(&zero_len, 0), None);

        let mut one_len = valid.clone();
        one_len.extend_from_slice(&[1, DESC_INTERFACE]);
        assert_eq!(parse_uvc_descriptor_summary(&one_len, 0), None);

        let mut extra_dev = valid.clone();
        extra_dev.extend_from_slice(&valid[..18]);
        assert_eq!(parse_uvc_descriptor_summary(&extra_dev, 0), None);

        let mut two_cfg = valid.clone();
        two_cfg.extend_from_slice(&[9, DESC_CONFIGURATION, 9, 0, 0, 2, 0, 0x80, 50]);
        assert_eq!(parse_uvc_descriptor_summary(&two_cfg, 0), None);

        let mut dup_vc = valid.clone();
        dup_vc.extend_from_slice(&[
            9,
            DESC_INTERFACE,
            0,
            0,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOCONTROL,
            0,
            0,
        ]);
        assert_eq!(parse_uvc_descriptor_summary(&dup_vc, 0), None);

        let dup_hdr = build_uvc_summary_blob(
            0x0013,
            0,
            Some(0x0150),
            &[
                13,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x50,
                0x01,
                13,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
            ],
        );
        assert_eq!(parse_uvc_descriptor_summary(&dup_hdr, 0), None);

        // 12-byte VC_HEADER with bInCollection = 0 is valid; with bInCollection = 1 it is
        // missing its required baInterfaceNr byte and must fail closed.
        let hdr_zero_streams = build_uvc_summary_blob(
            0x0013,
            0,
            None,
            &[
                12,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x50,
                0x01,
                12,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        assert_eq!(
            parse_uvc_descriptor_summary(&hdr_zero_streams, 0),
            Some(UvcDescriptorSummary {
                bcd_device: 0x0013,
                bcd_uvc: Some(0x0150),
                ms_xu: None,
            })
        );
        let hdr_missing_iface = build_uvc_summary_blob(
            0x0013,
            0,
            None,
            &[
                12,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x50,
                0x01,
                12,
                0,
                0,
                0,
                0,
                0,
                1,
            ],
        );
        assert_eq!(parse_uvc_descriptor_summary(&hdr_missing_iface, 0), None);

        // Extension unit truncated right after bmControls (missing trailing iExtension byte)
        // must fail closed for both bNrInPins = 0 and bNrInPins > 0.
        let mut xu_no_iext = ms_xu_descriptor(10, 2, &[0x20, 0x01, 0x00, 0x00]);
        xu_no_iext.pop();
        xu_no_iext[0] = xu_no_iext.len() as u8;
        let xu_no_iext_desc = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &xu_no_iext);
        assert_eq!(parse_uvc_descriptor_summary(&xu_no_iext_desc, 0), None);

        let mut xu_two_pins = vec![0, DESC_CS_INTERFACE, SUBTYPE_EXTENSION_UNIT, 10];
        xu_two_pins.extend_from_slice(&MS_CAMERA_CONTROL_XU);
        xu_two_pins.push(2); // bNumControls
        xu_two_pins.push(2); // bNrInPins
        xu_two_pins.extend_from_slice(&[1, 2]); // baSourceID
        xu_two_pins.push(4); // bControlSize
        xu_two_pins.extend_from_slice(&[0x20, 0x01, 0x00, 0x00]); // bmControls
                                                                  // Without trailing iExtension -> rejected.
        xu_two_pins[0] = xu_two_pins.len() as u8;
        let xu_two_pins_short = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &xu_two_pins);
        assert_eq!(parse_uvc_descriptor_summary(&xu_two_pins_short, 0), None);
        // With trailing iExtension -> accepted.
        xu_two_pins.push(0); // iExtension
        xu_two_pins[0] = xu_two_pins.len() as u8;
        let xu_two_pins_ok = build_uvc_summary_blob(0x0013, 0, Some(0x0150), &xu_two_pins);
        assert!(parse_uvc_descriptor_summary(&xu_two_pins_ok, 0)
            .and_then(|s| s.ms_xu)
            .is_some());
    }

    const YUY2_GUID: [u8; 16] = [
        0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B,
        0x71,
    ];

    fn vs_format_uncompressed(index: u8, guid: &[u8; 16]) -> Vec<u8> {
        let mut d = vec![
            27,
            DESC_CS_INTERFACE,
            SUBTYPE_VS_FORMAT_UNCOMPRESSED,
            index,
            1,
        ];
        d.extend_from_slice(guid);
        d.extend_from_slice(&[0; 6]);
        d
    }

    fn vs_format_frame_based(index: u8, guid: &[u8; 16]) -> Vec<u8> {
        let mut d = vec![
            28,
            DESC_CS_INTERFACE,
            SUBTYPE_VS_FORMAT_FRAME_BASED,
            index,
            1,
        ];
        d.extend_from_slice(guid);
        d.extend_from_slice(&[0; 7]);
        d
    }

    fn vs_format_mjpeg(index: u8) -> Vec<u8> {
        vec![
            11,
            DESC_CS_INTERFACE,
            SUBTYPE_VS_FORMAT_MJPEG,
            index,
            1,
            0,
            1,
            0,
            0,
            0,
            0,
        ]
    }

    fn build_uvc_config_blob(configs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut raw = vec![0u8; 18];
        raw[0] = 18;
        raw[1] = DESC_DEVICE;
        raw[17] = configs.len() as u8;
        for &(cfg_value, body) in configs {
            let total = (9 + body.len()) as u16;
            let [lo, hi] = total.to_le_bytes();
            raw.extend_from_slice(&[9, DESC_CONFIGURATION, lo, hi, 0, cfg_value, 0, 0x80, 50]);
            raw.extend_from_slice(body);
        }
        raw
    }

    fn vc_interface_with_streams(vc_iface: u8, vs_ifaces: &[u8]) -> Vec<u8> {
        let mut out = vec![
            9,
            DESC_INTERFACE,
            vc_iface,
            0,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOCONTROL,
            0,
            0,
        ];
        let hdr_len = (12 + vs_ifaces.len()) as u8;
        out.extend_from_slice(&[
            hdr_len,
            DESC_CS_INTERFACE,
            SUBTYPE_VC_HEADER,
            0x50,
            0x01,
            hdr_len,
            0,
            0,
            0,
            0,
            0,
            vs_ifaces.len() as u8,
        ]);
        out.extend_from_slice(vs_ifaces);
        out
    }

    fn vs_interface_with_cs(vs_iface: u8, alt: u8, cs_bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![
            9,
            DESC_INTERFACE,
            vs_iface,
            alt,
            0,
            CLASS_VIDEO,
            SUBCLASS_VIDEOSTREAMING,
            0,
            0,
        ];
        out.extend_from_slice(cs_bytes);
        out
    }

    #[test]
    fn expected_v4l2_fourcc_matches_each_ir_guid() {
        assert_eq!(IrFormatGuid::L8Ir.expected_v4l2_fourcc(), *b"GREY");
        assert_eq!(IrFormatGuid::L16Ir.expected_v4l2_fourcc(), *b"Y16 ");
        assert_eq!(IrFormatGuid::MjpgIr.expected_v4l2_fourcc(), *b"MJPG");
    }

    #[test]
    fn unmapped_ir_streams_detects_case_a_separate_vc_l16_and_mjpg_only() {
        // Case A: RGB VC 0 -> VS 1 (YUY2 + MJPEG), separate IR VC 2 -> VS 3 (L16_IR only,
        // surrounded by standard non-format VS descriptors: INPUT_HEADER, FRAME, COLORFORMAT).
        let mut body = vc_interface_with_streams(0, &[1]);
        let mut rgb_cs = vs_format_uncompressed(1, &YUY2_GUID);
        rgb_cs.extend_from_slice(&vs_format_mjpeg(2));
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &rgb_cs));
        body.extend_from_slice(&vc_interface_with_streams(2, &[3]));
        let mut ir_cs = vec![
            14,
            DESC_CS_INTERFACE,
            0x01,
            1,
            0,
            0,
            0x82,
            0,
            1,
            0,
            0,
            0,
            1,
            0,
        ];
        ir_cs.extend_from_slice(&vs_format_uncompressed(1, &KSMEDIA_L16_IR));
        ir_cs.extend_from_slice(&[
            30,
            DESC_CS_INTERFACE,
            0x05,
            1,
            0,
            0x80,
            0x02,
            0x90,
            0x01,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
        ]);
        ir_cs.extend_from_slice(&[6, DESC_CS_INTERFACE, 0x0D, 1, 1, 4]);
        body.extend_from_slice(&vs_interface_with_cs(3, 0, &ir_cs));
        // Standard alt-setting 1 with isochronous endpoint must not break alt-0 scan.
        body.extend_from_slice(&[
            9,
            DESC_INTERFACE,
            3,
            1,
            1,
            CLASS_VIDEO,
            SUBCLASS_VIDEOSTREAMING,
            0,
            0,
            7,
            0x05,
            0x82,
            0x05,
            0x00,
            0x04,
            0x01,
        ]);
        let raw_l16 = build_uvc_config_blob(&[(1, &body)]);

        let expected_l16 = vec![UnmappedIrStream {
            vs_interface: 3,
            guids: vec![IrFormatGuid::L16Ir],
        }];
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_l16, 1, &[2, 3]),
            expected_l16
        );
        // Targeting only VC 2 resolves VS 3 via baInterfaceNr.
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_l16, 1, &[2]),
            expected_l16
        );
        // Targeting only VS 3 directly also works.
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_l16, 1, &[3]),
            expected_l16
        );
        // Targeting only the RGB function does not blame the IR stream.
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_l16, 1, &[0, 1]),
            Vec::new()
        );
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_l16, 1, &[]),
            Vec::new()
        );

        // Separate IR VC 2 -> VS 3 advertising only MJPG_IR (FRAME_BASED 0x10).
        let mut body_mjpg = vc_interface_with_streams(0, &[1]);
        body_mjpg.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &YUY2_GUID),
        ));
        body_mjpg.extend_from_slice(&vc_interface_with_streams(2, &[3]));
        body_mjpg.extend_from_slice(&vs_interface_with_cs(
            3,
            0,
            &vs_format_frame_based(1, &KSMEDIA_MJPG_IR),
        ));
        let raw_mjpg = build_uvc_config_blob(&[(1, &body_mjpg)]);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_mjpg, 1, &[2, 3]),
            vec![UnmappedIrStream {
                vs_interface: 3,
                guids: vec![IrFormatGuid::MjpgIr],
            }]
        );

        // Both L16_IR and MJPG_IR on the same IR VS interface (and zero mapped formats).
        let mut both_cs = vs_format_frame_based(1, &KSMEDIA_MJPG_IR);
        both_cs.extend_from_slice(&vs_format_uncompressed(2, &KSMEDIA_L16_IR));
        let mut body_both = vc_interface_with_streams(2, &[3]);
        body_both.extend_from_slice(&vs_interface_with_cs(3, 0, &both_cs));
        let raw_both = build_uvc_config_blob(&[(1, &body_both)]);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw_both, 1, &[2, 3]),
            vec![UnmappedIrStream {
                vs_interface: 3,
                guids: vec![IrFormatGuid::L16Ir, IrFormatGuid::MjpgIr],
            }]
        );
    }

    #[test]
    fn unmapped_ir_streams_detects_case_b_composite_vc_and_flags_only_ir_vs() {
        // Case B: shared VC 0 owns RGB VS 1 (YUY2) and IR VS 2 (MJPG_IR-only).
        // When uvc_probe unwinds all interfaces (0, 1, 2), only VS 2 is reported.
        let mut body = vc_interface_with_streams(0, &[1, 2]);
        body.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &YUY2_GUID),
        ));
        body.extend_from_slice(&vs_interface_with_cs(
            2,
            0,
            &vs_format_frame_based(1, &KSMEDIA_MJPG_IR),
        ));
        let raw = build_uvc_config_blob(&[(1, &body)]);

        let expected = vec![UnmappedIrStream {
            vs_interface: 2,
            guids: vec![IrFormatGuid::MjpgIr],
        }];
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw, 1, &[0, 1, 2]),
            expected
        );
        assert_eq!(unmapped_ir_streams_in_descriptors(&raw, 1, &[0]), expected);
        assert_eq!(unmapped_ir_streams_in_descriptors(&raw, 1, &[2]), expected);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&raw, 1, &[1]),
            Vec::new()
        );
    }

    #[test]
    fn unmapped_ir_streams_skips_mixed_mapped_formats_empty_vs_and_real_hardware() {
        // Mixed L8_IR + L16_IR on one VS interface is NOT ghost-IR (L8_IR creates a capture node).
        let mixed_cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "L8_IR + L16_IR",
                [
                    vs_format_uncompressed(1, &KSMEDIA_L8_IR),
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "YUY2 + L16_IR",
                [
                    vs_format_uncompressed(1, &YUY2_GUID),
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "VS_FORMAT_MJPEG + MJPG_IR",
                [
                    vs_format_mjpeg(1),
                    vs_format_frame_based(2, &KSMEDIA_MJPG_IR),
                ]
                .concat(),
            ),
            (
                "MPEG2TS + L16_IR",
                [
                    vec![7, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_MPEG2TS, 1, 0, 0, 0],
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "DV + L16_IR",
                [
                    vec![9, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_DV, 1, 0, 0, 0, 0, 0],
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "STREAM_BASED + L16_IR",
                [
                    vec![
                        24,
                        DESC_CS_INTERFACE,
                        SUBTYPE_VS_FORMAT_STREAM_BASED,
                        1,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "H264 + MJPG_IR",
                [
                    vec![8, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_H264, 1, 0, 0, 0, 0],
                    vs_format_frame_based(2, &KSMEDIA_MJPG_IR),
                ]
                .concat(),
            ),
            (
                "H264_SIMULCAST + MJPG_IR",
                [
                    vec![
                        8,
                        DESC_CS_INTERFACE,
                        SUBTYPE_VS_FORMAT_H264_SIMULCAST,
                        1,
                        0,
                        0,
                        0,
                        0,
                    ],
                    vs_format_frame_based(2, &KSMEDIA_MJPG_IR),
                ]
                .concat(),
            ),
            (
                "VP8 + L16_IR",
                [
                    vec![8, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_VP8, 1, 0, 0, 0, 0],
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            (
                "VP8_SIMULCAST + L16_IR",
                [
                    vec![
                        8,
                        DESC_CS_INTERFACE,
                        SUBTYPE_VS_FORMAT_VP8_SIMULCAST,
                        1,
                        0,
                        0,
                        0,
                        0,
                    ],
                    vs_format_uncompressed(2, &KSMEDIA_L16_IR),
                ]
                .concat(),
            ),
            ("L8_IR only", vs_format_uncompressed(1, &KSMEDIA_L8_IR)),
            ("zero formats", Vec::new()),
        ];

        for (label, cs) in mixed_cases {
            let mut body = vc_interface_with_streams(0, &[1]);
            body.extend_from_slice(&vs_interface_with_cs(1, 0, &cs));
            let raw = build_uvc_config_blob(&[(1, &body)]);
            assert_eq!(
                unmapped_ir_streams_in_descriptors(&raw, 1, &[0, 1]),
                Vec::new(),
                "case {label} must not be flagged as ghost-IR"
            );
        }

        // Format smuggled only on non-zero alt-setting is ignored.
        let mut alt1_body = vc_interface_with_streams(0, &[1]);
        alt1_body.extend_from_slice(&vs_interface_with_cs(1, 0, &[]));
        alt1_body.extend_from_slice(&vs_interface_with_cs(
            1,
            1,
            &vs_format_uncompressed(1, &KSMEDIA_L16_IR),
        ));
        let alt1_raw = build_uvc_config_blob(&[(1, &alt1_body)]);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&alt1_raw, 1, &[0, 1]),
            Vec::new()
        );

        // Multi-configuration device: only the active configuration is inspected.
        let mut cfg1 = vc_interface_with_streams(0, &[1]);
        cfg1.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &YUY2_GUID),
        ));
        let mut cfg2 = vc_interface_with_streams(0, &[1]);
        cfg2.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &KSMEDIA_L16_IR),
        ));
        let multi = build_uvc_config_blob(&[(1, &cfg1), (2, &cfg2)]);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&multi, 1, &[0, 1]),
            Vec::new()
        );
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&multi, 2, &[0, 1]),
            vec![UnmappedIrStream {
                vs_interface: 1,
                guids: vec![IrFormatGuid::L16Ir],
            }]
        );
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&multi, 0, &[0, 1]),
            Vec::new()
        );
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&multi, 3, &[0, 1]),
            Vec::new()
        );

        // Real committed hardware descriptors produce zero false positives.
        for (name, raw) in [
            ("ASUS", ASUS),
            ("NEXIGO", NEXIGO),
            ("NEXIGO_930D", NEXIGO_930D),
            ("T480_IR", T480_IR),
            ("T480_RGB", T480_RGB),
            ("BRIO", BRIO),
        ] {
            assert_eq!(
                unmapped_ir_streams_in_descriptors(raw, 1, &[0, 1, 2, 3]),
                Vec::new(),
                "real hardware fixture {name} must report no unmapped-only IR streams"
            );
        }
    }

    #[test]
    fn unmapped_ir_streams_fails_closed_on_malformed_or_truncated_descriptors() {
        let mut valid_body = vc_interface_with_streams(0, &[1]);
        valid_body.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &KSMEDIA_L16_IR),
        ));
        let valid = build_uvc_config_blob(&[(1, &valid_body)]);
        assert_eq!(
            unmapped_ir_streams_in_descriptors(&valid, 1, &[0, 1]).len(),
            1
        );

        // Empty and truncated blobs.
        assert!(unmapped_ir_streams_in_descriptors(&[], 1, &[0, 1]).is_empty());
        assert!(unmapped_ir_streams_in_descriptors(&valid[..17], 1, &[0, 1]).is_empty());
        assert!(
            unmapped_ir_streams_in_descriptors(&valid[..valid.len() - 1], 1, &[0, 1]).is_empty()
        );

        // Zero-length trailing descriptor.
        let mut zero_len = valid.clone();
        zero_len.extend_from_slice(&[0, DESC_INTERFACE]);
        assert!(unmapped_ir_streams_in_descriptors(&zero_len, 1, &[0, 1]).is_empty());

        // Short VS_FORMAT_UNCOMPRESSED (< 27).
        let mut short_uncomp = vec![26, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_UNCOMPRESSED, 1, 1];
        short_uncomp.extend_from_slice(&KSMEDIA_L16_IR);
        short_uncomp.extend_from_slice(&[0; 5]);
        let mut body = vc_interface_with_streams(0, &[1]);
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &short_uncomp));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &body)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // Short VS_FORMAT_FRAME_BASED (< 28).
        let mut short_fb = vec![27, DESC_CS_INTERFACE, SUBTYPE_VS_FORMAT_FRAME_BASED, 1, 1];
        short_fb.extend_from_slice(&KSMEDIA_MJPG_IR);
        short_fb.extend_from_slice(&[0; 6]);
        let mut body = vc_interface_with_streams(0, &[1]);
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &short_fb));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &body)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // Short VS_FORMAT_MJPEG (< 11).
        let short_mjpeg = [
            10,
            DESC_CS_INTERFACE,
            SUBTYPE_VS_FORMAT_MJPEG,
            1,
            1,
            0,
            1,
            0,
            0,
            0,
        ];
        let mut body = vc_interface_with_streams(0, &[1]);
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &short_mjpeg));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &body)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // Truncated CS_INTERFACE (< 3 bytes).
        let mut body = vc_interface_with_streams(0, &[1]);
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &[2, DESC_CS_INTERFACE]));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &body)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // CS_INTERFACE smuggled after an endpoint inside VS alt 0.
        let mut smuggled = vec![7, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00];
        smuggled.extend_from_slice(&vs_format_uncompressed(1, &KSMEDIA_L16_IR));
        let mut body = vc_interface_with_streams(0, &[1]);
        body.extend_from_slice(&vs_interface_with_cs(1, 0, &smuggled));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &body)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // Duplicate VC_HEADER on one VC interface.
        let mut dup_vc = vc_interface_with_streams(0, &[1]);
        dup_vc.extend_from_slice(&[
            13,
            DESC_CS_INTERFACE,
            SUBTYPE_VC_HEADER,
            0x50,
            0x01,
            13,
            0,
            0,
            0,
            0,
            0,
            1,
            1,
        ]);
        dup_vc.extend_from_slice(&vs_interface_with_cs(
            1,
            0,
            &vs_format_uncompressed(1, &KSMEDIA_L16_IR),
        ));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &dup_vc)]),
            1,
            &[0, 1]
        )
        .is_empty());

        // Duplicate (interface, alt) pair.
        let mut dup_vs = valid_body.clone();
        dup_vs.extend_from_slice(&vs_interface_with_cs(1, 0, &[]));
        assert!(unmapped_ir_streams_in_descriptors(
            &build_uvc_config_blob(&[(1, &dup_vs)]),
            1,
            &[0, 1]
        )
        .is_empty());
    }

    #[test]
    fn unmapped_ir_streams_for_usb_device_reads_hex_interface_number_or_falls_back_to_name() {
        let root =
            std::env::temp_dir().join(format!("irlume-ghost-ir-sysfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        // Device 2-1: VC 9 -> VS 10 (0x0a hex), testing hex bInterfaceNumber vs decimal name.
        let dev = root.join("2-1");
        let child_vc = dev.join("2-1:1.9");
        let child_vs = dev.join("2-1:1.10");
        std::fs::create_dir_all(&child_vc).unwrap();
        std::fs::create_dir_all(&child_vs).unwrap();

        let mut body = vc_interface_with_streams(9, &[10]);
        body.extend_from_slice(&vs_interface_with_cs(
            10,
            0,
            &vs_format_uncompressed(1, &KSMEDIA_L16_IR),
        ));
        let raw = build_uvc_config_blob(&[(1, &body)]);
        std::fs::write(dev.join("descriptors"), &raw).unwrap();
        std::fs::write(dev.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(child_vc.join("bInterfaceNumber"), "09\n").unwrap();
        std::fs::write(child_vs.join("bInterfaceNumber"), "0a\n").unwrap();

        let expected = vec![UnmappedIrStream {
            vs_interface: 10,
            guids: vec![IrFormatGuid::L16Ir],
        }];
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1:1.9".into(), "2-1:1.10".into()]),
            expected
        );

        // Mismatched bInterfaceNumber vs sysfs name fails closed.
        std::fs::write(child_vs.join("bInterfaceNumber"), "0b\n").unwrap();
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1:1.10".into()]),
            Vec::new()
        );

        // Remove bInterfaceNumber files -> fallback to :<cfg>.<ifnum> works.
        std::fs::remove_file(child_vc.join("bInterfaceNumber")).unwrap();
        std::fs::remove_file(child_vs.join("bInterfaceNumber")).unwrap();
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1:1.10".into()]),
            expected
        );

        // Sibling interface directory (census.rs layout: root/2-1 + root/2-1:1.10).
        let sib_vs = root.join("2-1:1.10");
        std::fs::create_dir_all(&sib_vs).unwrap();
        std::fs::write(sib_vs.join("bInterfaceNumber"), "0a\n").unwrap();
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1:1.10".into()]),
            expected
        );

        // Wrong configuration in interface name is ignored.
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1:2.10".into()]),
            Vec::new()
        );
        // Foreign device prefix is rejected even without bInterfaceNumber files.
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["3-9:1.10".into()]),
            Vec::new()
        );
        // Device-level entry (no :cfg.ifnum) returns empty.
        assert_eq!(
            unmapped_ir_streams_for_usb_device(&dev, &["2-1".into()]),
            Vec::new()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fuzz_seed_raw_unmapped_ir_stream_exercises_positive_path() {
        let seed =
            include_bytes!("../../../fuzz/seeds/uvc_illumination/uvc-raw-unmapped-ir-stream.bin");
        assert_eq!(
            unmapped_ir_streams_in_descriptors(seed, 1, &[0, 1]),
            vec![UnmappedIrStream {
                vs_interface: 1,
                guids: vec![IrFormatGuid::L16Ir, IrFormatGuid::MjpgIr],
            }]
        );
    }

    #[test]
    fn ir_format_scan_reports_overlapping_ordinary_mjpg_and_y16_formats() {
        let build_complete = |extra_vs: &[u8]| {
            let mut vc_block = Vec::new();
            let header = [
                13u8,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x00,
                0x01,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
            ];
            let it = [
                18,
                DESC_CS_INTERFACE,
                2,
                1,
                0x01,
                0x02,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
            ];
            let ot = [9, DESC_CS_INTERFACE, 3, 2, 0x01, 0x01, 0, 1, 0];
            let total = (header.len() + it.len() + ot.len()) as u16;
            vc_block.extend_from_slice(&header);
            vc_block[5..7].copy_from_slice(&total.to_le_bytes());
            vc_block.extend_from_slice(&it);
            vc_block.extend_from_slice(&ot);

            let mut out = vec![9, DESC_CONFIGURATION, 0, 0, 2, 1, 0, 0x80, 50];
            out.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                0,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOCONTROL,
                0,
                0,
            ]);
            out.extend_from_slice(&vc_block);
            out.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                1,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOSTREAMING,
                0,
                0,
            ]);
            out.extend_from_slice(extra_vs);
            let cfg_len = out.len() as u16;
            out[2..4].copy_from_slice(&cfg_len.to_le_bytes());
            out
        };

        let y16_ordinary: [u8; 16] = [
            0x59, 0x31, 0x36, 0x20, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
            0x9B, 0x71,
        ];
        let yuy2_ordinary: [u8; 16] = [
            0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
            0x9B, 0x71,
        ];
        let vs_mjpeg_desc = [
            11u8,
            DESC_CS_INTERFACE,
            SUBTYPE_VS_FORMAT_MJPEG,
            1,
            1,
            1,
            1,
            0,
            0,
            0,
            0,
        ];

        // Mixed ordinary MJPEG + KSMEDIA_MJPG_IR flags overlapping MJPG.
        let mut mixed_mjpg_cs = Vec::new();
        mixed_mjpg_cs.extend_from_slice(&vs_mjpeg_desc);
        mixed_mjpg_cs.extend_from_slice(&vs_format_frame_based(2, &KSMEDIA_MJPG_IR));
        assert_eq!(
            ir_format_scan_for_function(&build_complete(&mixed_mjpg_cs), 0),
            Some((vec![IrFormatGuid::MjpgIr], vec![*b"MJPG"]))
        );

        // Mixed ordinary Y16 + KSMEDIA_L16_IR flags overlapping Y16.
        let mut mixed_y16_cs = Vec::new();
        mixed_y16_cs.extend_from_slice(&vs_format_uncompressed(1, &y16_ordinary));
        mixed_y16_cs.extend_from_slice(&vs_format_uncompressed(2, &KSMEDIA_L16_IR));
        assert_eq!(
            ir_format_scan_for_function(&build_complete(&mixed_y16_cs), 0),
            Some((vec![IrFormatGuid::L16Ir], vec![*b"Y16 "]))
        );

        // Ordinary YUY2 + KSMEDIA_MJPG_IR has no overlapping fourcc for MJPG.
        let mut non_overlap_cs = Vec::new();
        non_overlap_cs.extend_from_slice(&vs_format_uncompressed(1, &yuy2_ordinary));
        non_overlap_cs.extend_from_slice(&vs_format_frame_based(2, &KSMEDIA_MJPG_IR));
        assert_eq!(
            ir_format_scan_for_function(&build_complete(&non_overlap_cs), 0),
            Some((vec![IrFormatGuid::MjpgIr], Vec::new()))
        );
    }

    #[test]
    fn mjpg_ir_evidence_accepts_mjpg_ir_guid_or_msxu_and_rejects_rgb_multistream_and_malformed() {
        // Minimal valid single-stream UVC descriptor with configurable VS CS descriptors.
        let build_single_vs = |extra_vs: &[u8]| -> Vec<u8> {
            let mut vc_block = Vec::new();
            let header = [
                13,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x00,
                0x01,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
            ];
            let it = [
                18,
                DESC_CS_INTERFACE,
                2,
                1,
                0x01,
                0x02,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
            ];
            let ot = [9, DESC_CS_INTERFACE, 3, 2, 0x01, 0x01, 0, 1, 0];
            vc_block.extend_from_slice(&header);
            vc_block.extend_from_slice(&it);
            vc_block.extend_from_slice(&ot);
            let total = u16::try_from(vc_block.len()).unwrap().to_le_bytes();
            vc_block[5] = total[0];
            vc_block[6] = total[1];

            let mut body = Vec::new();
            body.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                0,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOCONTROL,
                0,
                0,
            ]);
            body.extend_from_slice(&vc_block);
            body.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                1,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOSTREAMING,
                0,
                0,
            ]);
            body.extend_from_slice(extra_vs);
            let mut raw = vec![0u8; 18];
            raw[0] = 18;
            raw[1] = DESC_DEVICE;
            raw[17] = 1;
            let total_cfg = u16::try_from(9 + body.len()).unwrap().to_le_bytes();
            raw.extend_from_slice(&[
                9,
                DESC_CONFIGURATION,
                total_cfg[0],
                total_cfg[1],
                2, // bNumInterfaces: VC 0 + VS 1
                1, // bConfigurationValue
                0,
                0x80,
                50,
            ]);
            raw.extend_from_slice(&body);
            raw
        };

        // 1. Single-VS KSMEDIA_MJPG_IR (Data2 = 0x0002) passes WITHOUT MS-XU.
        let mjpg_ir_blob = build_single_vs(&vs_format_frame_based(1, &KSMEDIA_MJPG_IR));
        assert_eq!(
            mjpg_ir_evidence(&mjpg_ir_blob, 0),
            Ok(MjpgIrEvidence::MjpgIrGuid {
                streaming_interface: 1,
            })
        );

        // fd-bound CameraIdentity agrees with the pure descriptor parser.
        let fd_id = CameraIdentity {
            descriptors: mjpg_ir_blob.clone(),
            active_configuration: 1,
            interface_number: 0,
            vid: 0x1234,
            pid: 0x5678,
            serial: None,
            usb_devpath: "/devices/pci0000:00/usb1/1-1".into(),
        };
        assert_eq!(
            fd_id.mjpg_ir_evidence(),
            Ok(MjpgIrEvidence::MjpgIrGuid {
                streaming_interface: 1,
            })
        );

        // Sysfs reader mjpg_ir_evidence_from_dirs also agrees without opening /dev.
        let root =
            std::env::temp_dir().join(format!("irlume-mjpg-ir-ev-sysfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dev = root.join("1-1");
        let iface = dev.join("1-1:1.0");
        std::fs::create_dir_all(&iface).unwrap();
        std::fs::write(dev.join("descriptors"), &mjpg_ir_blob).unwrap();
        std::fs::write(dev.join("bConfigurationValue"), "1\n").unwrap();
        std::fs::write(iface.join("bInterfaceNumber"), "00\n").unwrap();
        assert_eq!(
            mjpg_ir_evidence_from_dirs(&iface, &dev),
            Ok(MjpgIrEvidence::MjpgIrGuid {
                streaming_interface: 1,
            })
        );
        let _ = std::fs::remove_dir_all(&root);

        // 2. Single-VS standard UVC without KSMEDIA_MJPG_IR falls back to ADR-0031 §1
        //    MS-XU 0x06 + no colour controls (proven against real T480_IR & ASUS VC 2).
        assert_eq!(
            mjpg_ir_evidence(T480_IR, 0),
            Ok(MjpgIrEvidence::MsXuFunction(IrFunctionEvidence {
                msxu_unit: 8,
                streaming_interface: 1,
            }))
        );
        assert!(matches!(
            mjpg_ir_evidence(ASUS, 2),
            Ok(MjpgIrEvidence::MsXuFunction(IrFunctionEvidence {
                streaming_interface: 3,
                ..
            }))
        ));

        // 3. Ordinary RGB functions (no MjpgIr GUID, no MS-XU or colour PU controls) refuse.
        assert_eq!(
            mjpg_ir_evidence(&build_single_vs(&vs_format_mjpeg(1)), 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );
        assert!(matches!(
            mjpg_ir_evidence(T480_RGB, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu | IrFunctionRefusal::ColourProcessing(_))
        ));
        assert!(matches!(
            mjpg_ir_evidence(ASUS, 0),
            Err(IrFunctionRefusal::NoMicrosoftXu | IrFunctionRefusal::ColourProcessing(_))
        ));

        // 4. Multi-stream VC (BRIO VC 0 -> VS 1 + VS 2) refuses with StreamingInterfaces(2).
        assert_eq!(
            mjpg_ir_evidence(BRIO, 0),
            Err(IrFunctionRefusal::StreamingInterfaces(2))
        );

        // 5. Malformed VS frame-based descriptor (< 28 bytes) fails closed as Malformed.
        let mut short_fb = vs_format_frame_based(1, &KSMEDIA_MJPG_IR);
        short_fb.truncate(27);
        short_fb[0] = 27;
        assert_eq!(
            mjpg_ir_evidence(&build_single_vs(&short_fb), 0),
            Err(IrFunctionRefusal::Malformed)
        );
    }

    #[test]
    fn mjpg_ir_evidence_rejects_mjpg_ir_guid_when_ordinary_mjpg_overlaps_unless_msxu_attests() {
        let build_vc = |with_msxu: bool, extra_vs: &[u8]| -> Vec<u8> {
            let mut vc_block = Vec::new();
            let header = [
                13u8,
                DESC_CS_INTERFACE,
                SUBTYPE_VC_HEADER,
                0x00,
                0x01,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
            ];
            let it = [
                18u8,
                DESC_CS_INTERFACE,
                2,
                1,
                0x01,
                0x02,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                3,
                0,
                0,
                0,
            ];
            let ot_src = if with_msxu { 8 } else { 1 };
            let ot = [9u8, DESC_CS_INTERFACE, 3, 2, 0x01, 0x01, 0, ot_src, 0];
            vc_block.extend_from_slice(&header);
            vc_block.extend_from_slice(&it);
            if with_msxu {
                // UVC Extension Unit: 4-byte header + 16-byte GUID + 6-byte body = 26 bytes.
                // unit_id=8, MS_CAMERA_CONTROL_XU, bNumControls=1, bNrInPins=1,
                // baSourceID=[1], bControlSize=1, bmControls=[1<<5] (selector 6), iExtension=0.
                let mut xu = Vec::with_capacity(26);
                xu.extend_from_slice(&[26u8, DESC_CS_INTERFACE, SUBTYPE_EXTENSION_UNIT, 8]);
                xu.extend_from_slice(&MS_CAMERA_CONTROL_XU);
                xu.extend_from_slice(&[1, 1, 1, 1, 1 << (MSXU_FACE_AUTHENTICATION - 1), 0]);
                vc_block.extend_from_slice(&xu);
            }
            vc_block.extend_from_slice(&ot);
            let total = u16::try_from(vc_block.len()).unwrap().to_le_bytes();
            vc_block[5] = total[0];
            vc_block[6] = total[1];

            let mut body = Vec::new();
            body.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                0,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOCONTROL,
                0,
                0,
            ]);
            body.extend_from_slice(&vc_block);
            body.extend_from_slice(&[
                9,
                DESC_INTERFACE,
                1,
                0,
                0,
                CLASS_VIDEO,
                SUBCLASS_VIDEOSTREAMING,
                0,
                0,
            ]);
            body.extend_from_slice(extra_vs);
            let mut raw = vec![0u8; 18];
            raw[0] = 18;
            raw[1] = DESC_DEVICE;
            raw[17] = 1;
            let total_cfg = u16::try_from(9 + body.len()).unwrap().to_le_bytes();
            raw.extend_from_slice(&[
                9,
                DESC_CONFIGURATION,
                total_cfg[0],
                total_cfg[1],
                2,
                1,
                0,
                0x80,
                50,
            ]);
            raw.extend_from_slice(&body);
            raw
        };

        let yuy2_ordinary: [u8; 16] = [
            0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38,
            0x9B, 0x71,
        ];

        // 1. Overlapping ordinary VS_FORMAT_MJPEG + KSMEDIA_MJPG_IR without MS-XU must refuse
        //    so unpatched kernels exposing only ordinary MJPG cannot pass GUID attestation.
        let mut mixed_mjpg = Vec::new();
        mixed_mjpg.extend_from_slice(&vs_format_mjpeg(1));
        mixed_mjpg.extend_from_slice(&vs_format_frame_based(2, &KSMEDIA_MJPG_IR));
        assert_eq!(
            mjpg_ir_evidence(&build_vc(false, &mixed_mjpg), 0),
            Err(IrFunctionRefusal::NoMicrosoftXu)
        );

        // 2. Non-overlapping ordinary YUY2 + KSMEDIA_MJPG_IR preserves GUID-only acceptance.
        let mut non_overlap = Vec::new();
        non_overlap.extend_from_slice(&vs_format_uncompressed(1, &yuy2_ordinary));
        non_overlap.extend_from_slice(&vs_format_frame_based(2, &KSMEDIA_MJPG_IR));
        assert_eq!(
            mjpg_ir_evidence(&build_vc(false, &non_overlap), 0),
            Ok(MjpgIrEvidence::MjpgIrGuid {
                streaming_interface: 1,
            })
        );

        // 3. Overlapping ordinary MJPEG + KSMEDIA_MJPG_IR with valid ADR-0031 MS-XU falls back
        //    to independent MsXuFunction attestation.
        assert_eq!(
            mjpg_ir_evidence(&build_vc(true, &mixed_mjpg), 0),
            Ok(MjpgIrEvidence::MsXuFunction(IrFunctionEvidence {
                msxu_unit: 8,
                streaming_interface: 1,
            }))
        );
    }

    #[test]
    fn usb_devpath_from_fd_resolves_parent_usb_device_and_rejects_non_usb() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::symlink;

        let guard = crate::hostfs::test::empty_fixture();
        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        let fd = file.as_raw_fd();

        // Non-USB / missing sysfs node returns Err so non-USB opens stay unlocked.
        assert!(usb_devpath_from_fd(fd).is_err());

        // A USB node missing strict connection facts (`speed`, `driver`, `idVendor`)
        // fails `identity_and_connection_from_fd` yet still resolves its parent
        // USB `usb_devpath` via `usb_devpath_from_fd`.
        let (major, minor) = device_numbers(fd).expect("device numbers for /dev/null");
        let dev_dir = guard.sys().join("devices/pci0000:00/0000:00:14.0/usb4/4-2");
        let iface_dir = dev_dir.join("4-2:1.0");
        let video_dir = iface_dir.join("video4linux/video0");
        std::fs::create_dir_all(&video_dir).expect("create fake video sysfs dir");
        std::fs::write(dev_dir.join("descriptors"), b"").expect("descriptors marker");
        std::fs::write(iface_dir.join("bInterfaceNumber"), b"00\n").expect("iface marker");
        let dev_char = guard.sys().join("dev/char");
        std::fs::create_dir_all(&dev_char).expect("create dev/char");
        symlink(&video_dir, dev_char.join(format!("{major}:{minor}"))).expect("symlink dev/char");

        assert!(identity_and_connection_from_fd(fd).is_err());
        assert_eq!(
            usb_devpath_from_fd(fd).expect("parent usb_devpath fallback"),
            "/devices/pci0000:00/0000:00:14.0/usb4/4-2"
        );
    }

    #[test]
    fn interface_dir_resolves_by_id_and_by_path_symlinks() {
        let fixture = crate::hostfs::test::fixture_with(|dev, sys| {
            let iface = sys.join("devices/pci0000:00/0000:00:14.0/usb3/3-5/3-5:1.2");
            std::fs::create_dir_all(&iface).unwrap();
            let class = sys.join("class/video4linux/video2");
            std::fs::create_dir_all(&class).unwrap();
            std::os::unix::fs::symlink(&iface, class.join("device")).unwrap();

            std::fs::write(dev.join("video2"), b"").unwrap();
            std::fs::create_dir_all(dev.join("v4l/by-id")).unwrap();
            std::fs::create_dir_all(dev.join("v4l/by-path")).unwrap();
            std::os::unix::fs::symlink(
                "../../video2",
                dev.join("v4l/by-id/usb-ASUS_IR-video-index0"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "../../video2",
                dev.join("v4l/by-path/pci-0000:00:14.0-usb-0:5:1.2-video-index0"),
            )
            .unwrap();
        });

        let direct = interface_dir(fixture.dev().join("video2").to_str().unwrap())
            .expect("direct video2 interface_dir");
        let by_id = interface_dir(
            fixture
                .dev()
                .join("v4l/by-id/usb-ASUS_IR-video-index0")
                .to_str()
                .unwrap(),
        )
        .expect("by-id alias must resolve interface_dir");
        let by_path = interface_dir(
            fixture
                .dev()
                .join("v4l/by-path/pci-0000:00:14.0-usb-0:5:1.2-video-index0")
                .to_str()
                .unwrap(),
        )
        .expect("by-path alias must resolve interface_dir");
        assert_eq!(by_id, direct);
        assert_eq!(by_path, direct);
    }
}

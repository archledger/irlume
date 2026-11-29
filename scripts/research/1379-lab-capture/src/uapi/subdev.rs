// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `linux/v4l2-subdev.h`, `linux/v4l2-mediabus.h` and
//! `linux/media-bus-format.h`: subdevice pad formats.

use core::mem::{offset_of, size_of};

use super::{iocr, iocwr};

pub const V4L2_SUBDEV_FORMAT_ACTIVE: u32 = 1;
pub const MEDIA_BUS_FMT_Y10_1X10: u32 = 0x200a;
pub const MEDIA_BUS_FMT_SBGGR10_1X10: u32 = 0x3007;
pub const MEDIA_BUS_FMT_SGBRG10_1X10: u32 = 0x300e;
pub const MEDIA_BUS_FMT_SGRBG10_1X10: u32 = 0x300a;
pub const MEDIA_BUS_FMT_SRGGB10_1X10: u32 = 0x300f;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2MbusFramefmt {
    pub width: u32,
    pub height: u32,
    pub code: u32,
    pub field: u32,
    pub colorspace: u32,
    /// The C side is an anonymous union of `ycbcr_enc` and `hsv_enc`, both
    /// `__u16`.
    pub ycbcr_enc: u16,
    pub quantization: u16,
    pub xfer_func: u16,
    pub flags: u16,
    pub reserved: [u16; 10],
}
const _: () = assert!(size_of::<V4l2MbusFramefmt>() == 48);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2SubdevFormat {
    pub which: u32,
    pub pad: u32,
    pub format: V4l2MbusFramefmt,
    pub stream: u32,
    pub reserved: [u32; 7],
}
const _: () = assert!(
    size_of::<V4l2SubdevFormat>() == 88
        && offset_of!(V4l2SubdevFormat, format) == 8
        && offset_of!(V4l2SubdevFormat, stream) == 56
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2SubdevCapability {
    pub version: u32,
    pub capabilities: u32,
    pub reserved: [u32; 14],
}
const _: () = assert!(size_of::<V4l2SubdevCapability>() == 64);

pub const VIDIOC_SUBDEV_QUERYCAP: u32 = iocr(0, size_of::<V4l2SubdevCapability>());
pub const VIDIOC_SUBDEV_G_FMT: u32 = iocwr(4, size_of::<V4l2SubdevFormat>());
pub const VIDIOC_SUBDEV_S_FMT: u32 = iocwr(5, size_of::<V4l2SubdevFormat>());

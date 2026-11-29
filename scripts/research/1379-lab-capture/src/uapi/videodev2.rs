// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `linux/videodev2.h` and `linux/v4l2-controls.h`: capture queue, buffers
//! and controls.

use core::mem::{align_of, offset_of, size_of};

use super::{iocr, iocw, iocwr};

pub const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;
pub const V4L2_BUF_FLAG_ERROR: u32 = 0x0000_0040;
pub const V4L2_FIELD_NONE: u32 = 1;
pub const V4L2_MEMORY_MMAP: u32 = 1;
pub const V4L2_CTRL_TYPE_INTEGER: u32 = 1;
pub const V4L2_CTRL_TYPE_BOOLEAN: u32 = 2;
/// `v4l2_fourcc('i', 'p', '3', 'y')`.
pub const V4L2_PIX_FMT_IPU3_Y10: u32 = 0x7933_7069;
/// `v4l2_fourcc('i', 'p', '3', 'b')`.
pub const V4L2_PIX_FMT_IPU3_SBGGR10: u32 = 0x6233_7069;
/// `v4l2_fourcc('i', 'p', '3', 'g')`.
pub const V4L2_PIX_FMT_IPU3_SGBRG10: u32 = 0x6733_7069;
/// `v4l2_fourcc('i', 'p', '3', 'G')`.
pub const V4L2_PIX_FMT_IPU3_SGRBG10: u32 = 0x4733_7069;
/// `v4l2_fourcc('i', 'p', '3', 'r')`.
pub const V4L2_PIX_FMT_IPU3_SRGGB10: u32 = 0x7233_7069;

pub const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
pub const V4L2_CAP_VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
pub const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
pub const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;
pub const V4L2_BUF_FLAG_MAPPED: u32 = 0x0000_0001;
pub const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
pub const V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC: u32 = 0x0000_2000;
/// The timestamp is taken at the end of the frame; its value is 0.
pub const V4L2_BUF_FLAG_TSTAMP_SRC_EOF: u32 = 0x0000_0000;

pub const V4L2_CID_EXPOSURE: u32 = 0x0098_0911;
pub const V4L2_CID_GAIN: u32 = 0x0098_0913;
pub const V4L2_CID_FLASH_STROBE_OE: u32 = 0x009c_090e;
pub const V4L2_CID_VBLANK: u32 = 0x009e_0901;
pub const V4L2_CID_ANALOGUE_GAIN: u32 = 0x009e_0903;

/// `VIDEO_MAX_PLANES`.
const VIDEO_MAX_PLANES: usize = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Capability {
    pub driver: [u8; 16],
    pub card: [u8; 32],
    pub bus_info: [u8; 32],
    pub version: u32,
    pub capabilities: u32,
    pub device_caps: u32,
    pub reserved: [u32; 3],
}
const _: () = assert!(size_of::<V4l2Capability>() == 104);

// The header declares this struct and the next one packed. Plain `repr(C)`
// gives the same layout because no field needs more than 4-byte alignment;
// the size and offset assertions prove it.

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2PlanePixFormat {
    pub sizeimage: u32,
    pub bytesperline: u32,
    pub reserved: [u16; 6],
}
const _: () = assert!(size_of::<V4l2PlanePixFormat>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2PixFormatMplane {
    pub width: u32,
    pub height: u32,
    pub pixelformat: u32,
    pub field: u32,
    pub colorspace: u32,
    pub plane_fmt: [V4l2PlanePixFormat; VIDEO_MAX_PLANES],
    pub num_planes: u8,
    pub flags: u8,
    /// The C side is an anonymous union of `ycbcr_enc` and `hsv_enc`, both
    /// `__u8`.
    pub ycbcr_enc: u8,
    pub quantization: u8,
    pub xfer_func: u8,
    pub reserved: [u8; 7],
}
const _: () = assert!(
    size_of::<V4l2PixFormatMplane>() == 192
        && offset_of!(V4l2PixFormatMplane, plane_fmt) == 20
        && offset_of!(V4l2PixFormatMplane, num_planes) == 180
);

/// `struct v4l2_format`. The `fmt` union holds pointers (`v4l2_window`), so
/// it is 8-byte aligned and starts at offset 8, not 4: it is mirrored as
/// `[u64; 25]` after an explicit padding word.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Format {
    pub type_: u32,
    pub pad: u32,
    pub fmt: [u64; 25],
}
const _: () = assert!(size_of::<V4l2Format>() == 208 && offset_of!(V4l2Format, fmt) == 8);
const _: () = assert!(size_of::<V4l2PixFormatMplane>() <= size_of::<[u64; 25]>());
const _: () = assert!(align_of::<V4l2PixFormatMplane>() <= align_of::<u64>());

impl V4l2Format {
    /// The `fmt.pix_mp` member of the union.
    #[must_use]
    pub fn pix_mp(&self) -> &V4l2PixFormatMplane {
        // SAFETY: `fmt` is 200 bytes aligned to 8, and `V4l2PixFormatMplane`
        // is 192 bytes with an alignment of at most 8 (both asserted above),
        // so the cast stays in bounds and aligned. The mirror holds only integers, so every bit
        // pattern is a valid value, and the borrow is tied to `&self`.
        unsafe { &*self.fmt.as_ptr().cast::<V4l2PixFormatMplane>() }
    }

    /// The `fmt.pix_mp` member of the union, writable.
    #[must_use]
    pub fn pix_mp_mut(&mut self) -> &mut V4l2PixFormatMplane {
        // SAFETY: as in `pix_mp`; the exclusive borrow of `self` makes the
        // returned reference the only access to these bytes.
        unsafe { &mut *self.fmt.as_mut_ptr().cast::<V4l2PixFormatMplane>() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2RequestBuffers {
    pub count: u32,
    pub type_: u32,
    pub memory: u32,
    pub capabilities: u32,
    pub flags: u8,
    pub reserved: [u8; 3],
}
const _: () = assert!(size_of::<V4l2RequestBuffers>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Timecode {
    pub type_: u32,
    pub flags: u32,
    pub frames: u8,
    pub seconds: u8,
    pub minutes: u8,
    pub hours: u8,
    pub userbits: [u8; 4],
}
const _: () = assert!(size_of::<V4l2Timecode>() == 16);

/// `struct v4l2_plane`. `align(8)` keeps the alignment that the `unsigned
/// long userptr` member gives the C union `m`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct V4l2Plane {
    pub bytesused: u32,
    pub length: u32,
    /// The union of `__u32 mem_offset`, `unsigned long userptr` and
    /// `__s32 fd`; see [`Self::mem_offset`] and [`Self::fd`].
    pub m: [u8; 8],
    pub data_offset: u32,
    pub reserved: [u32; 11],
}
const _: () = assert!(
    size_of::<V4l2Plane>() == 64
        && offset_of!(V4l2Plane, m) == 8
        && offset_of!(V4l2Plane, data_offset) == 16
);
const _: () = assert!(align_of::<V4l2Plane>() == 8);

impl V4l2Plane {
    /// `m.mem_offset`, the MMAP offset of this plane.
    #[must_use]
    pub fn mem_offset(&self) -> u32 {
        u32::from_ne_bytes([self.m[0], self.m[1], self.m[2], self.m[3]])
    }

    /// `m.fd`, the DMABUF descriptor of this plane.
    #[must_use]
    pub fn fd(&self) -> i32 {
        i32::from_ne_bytes([self.m[0], self.m[1], self.m[2], self.m[3]])
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Buffer {
    pub index: u32,
    pub type_: u32,
    pub bytesused: u32,
    pub flags: u32,
    pub field: u32,
    pub timestamp: libc::timeval,
    pub timecode: V4l2Timecode,
    pub sequence: u32,
    pub memory: u32,
    /// The union of `__u32 offset`, `unsigned long userptr`,
    /// `struct v4l2_plane *planes` and `__s32 fd`; see the accessors.
    pub m: u64,
    pub length: u32,
    pub reserved2: u32,
    /// The C side is an anonymous union of `__s32 request_fd` and
    /// `__u32 reserved`.
    pub request_fd: i32,
}
const _: () = assert!(
    size_of::<V4l2Buffer>() == 88
        && offset_of!(V4l2Buffer, timestamp) == 24
        && offset_of!(V4l2Buffer, sequence) == 56
        && offset_of!(V4l2Buffer, m) == 64
        && offset_of!(V4l2Buffer, length) == 72
);

impl V4l2Buffer {
    /// `m.offset`, the MMAP offset of a single-planar buffer.
    #[must_use]
    pub fn offset(&self) -> u32 {
        let m = self.m.to_ne_bytes();
        u32::from_ne_bytes([m[0], m[1], m[2], m[3]])
    }

    /// `m.fd`, the DMABUF descriptor of a single-planar buffer.
    #[must_use]
    pub fn fd(&self) -> i32 {
        let m = self.m.to_ne_bytes();
        i32::from_ne_bytes([m[0], m[1], m[2], m[3]])
    }

    /// `m.planes`, the plane array of a multiplanar buffer; `length` holds
    /// its element count.
    #[must_use]
    pub fn planes(&self) -> *mut V4l2Plane {
        self.m as usize as *mut V4l2Plane
    }

    /// Sets `m.planes`.
    pub fn set_planes(&mut self, planes: *mut V4l2Plane) {
        self.m = planes as usize as u64;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2QueryCtrl {
    pub id: u32,
    pub type_: u32,
    pub name: [u8; 32],
    pub minimum: i32,
    pub maximum: i32,
    pub step: i32,
    pub default_value: i32,
    pub flags: u32,
    pub reserved: [u32; 2],
}
const _: () = assert!(size_of::<V4l2QueryCtrl>() == 68);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Control {
    pub id: u32,
    pub value: i32,
}
const _: () = assert!(size_of::<V4l2Control>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2EventSubscription {
    pub type_: u32,
    pub id: u32,
    pub flags: u32,
    pub reserved: [u32; 5],
}
const _: () = assert!(size_of::<V4l2EventSubscription>() == 32);

pub const VIDIOC_QUERYCAP: u32 = iocr(0, size_of::<V4l2Capability>());
pub const VIDIOC_G_FMT: u32 = iocwr(4, size_of::<V4l2Format>());
pub const VIDIOC_S_FMT: u32 = iocwr(5, size_of::<V4l2Format>());
pub const VIDIOC_REQBUFS: u32 = iocwr(8, size_of::<V4l2RequestBuffers>());
pub const VIDIOC_QUERYBUF: u32 = iocwr(9, size_of::<V4l2Buffer>());
pub const VIDIOC_QBUF: u32 = iocwr(15, size_of::<V4l2Buffer>());
pub const VIDIOC_DQBUF: u32 = iocwr(17, size_of::<V4l2Buffer>());
pub const VIDIOC_STREAMON: u32 = iocw(18, size_of::<libc::c_int>());
pub const VIDIOC_STREAMOFF: u32 = iocw(19, size_of::<libc::c_int>());
pub const VIDIOC_G_CTRL: u32 = iocwr(27, size_of::<V4l2Control>());
pub const VIDIOC_S_CTRL: u32 = iocwr(28, size_of::<V4l2Control>());
pub const VIDIOC_QUERYCTRL: u32 = iocwr(36, size_of::<V4l2QueryCtrl>());
pub const VIDIOC_TRY_FMT: u32 = iocwr(64, size_of::<V4l2Format>());
pub const VIDIOC_SUBSCRIBE_EVENT: u32 = iocw(90, size_of::<V4l2EventSubscription>());

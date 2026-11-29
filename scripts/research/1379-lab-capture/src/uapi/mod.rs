// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Hand-written mirrors of the media, V4L2 and subdevice UAPI.
//!
//! Every size, offset, constant and request number here is pinned twice: by
//! a `const` assertion beside its mirror, and by the test below against
//! `fixtures/uapi-host.txt`, which `native/check_uapi.sh` prints from the
//! exported headers of Linux 988117cc1bb17338c586a4e21ade88b5397eac33.
//!
//! Every mirror is `#[repr(C)]`, `Copy`, and holds only integers and integer
//! arrays (pointer-holding unions are stored as `u64`), so the all-zero bit
//! pattern from `core::mem::zeroed()` is a valid value of each.

pub mod media;
pub mod subdev;
pub mod videodev2;

pub use self::media::*;
pub use self::subdev::*;
pub use self::videodev2::*;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
/// `_IOC_SIZEBITS` in `asm-generic/ioctl.h`.
const IOC_SIZE_LIMIT: usize = 1 << 14;
/// The V4L2 and subdevice ioctl type byte.
const V4L2_TYPE: u8 = b'V';

/// `_IOC(dir, ty, nr, size)` from `asm-generic/ioctl.h`.
///
/// # Panics
///
/// Panics, at compile time when used in a constant, if `size` does not fit
/// the 14-bit size field.
pub(crate) const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    assert!(size < IOC_SIZE_LIMIT, "ioctl argument too large");
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | nr as u32
}

/// `_IOWR('V', nr, T)` with `size == size_of::<T>()`.
///
/// # Panics
///
/// Panics if `size` does not fit the 14-bit size field.
#[must_use]
pub const fn iocwr(nr: u8, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, V4L2_TYPE, nr, size)
}

/// `_IOW('V', nr, T)` with `size == size_of::<T>()`.
///
/// # Panics
///
/// Panics if `size` does not fit the 14-bit size field.
#[must_use]
pub const fn iocw(nr: u8, size: usize) -> u32 {
    ioc(IOC_WRITE, V4L2_TYPE, nr, size)
}

/// `_IOR('V', nr, T)` with `size == size_of::<T>()`.
///
/// # Panics
///
/// Panics if `size` does not fit the 14-bit size field.
#[must_use]
pub const fn iocr(nr: u8, size: usize) -> u32 {
    ioc(IOC_READ, V4L2_TYPE, nr, size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    const WITNESS: &str = include_str!("../../fixtures/uapi-host.txt");

    fn rust_size(name: &str) -> Option<usize> {
        Some(match name {
            "v4l2_capability" => size_of::<V4l2Capability>(),
            "v4l2_format" => size_of::<V4l2Format>(),
            "v4l2_pix_format_mplane" => size_of::<V4l2PixFormatMplane>(),
            "v4l2_plane_pix_format" => size_of::<V4l2PlanePixFormat>(),
            "v4l2_requestbuffers" => size_of::<V4l2RequestBuffers>(),
            "v4l2_buffer" => size_of::<V4l2Buffer>(),
            "v4l2_plane" => size_of::<V4l2Plane>(),
            "v4l2_timecode" => size_of::<V4l2Timecode>(),
            "v4l2_queryctrl" => size_of::<V4l2QueryCtrl>(),
            "v4l2_control" => size_of::<V4l2Control>(),
            "v4l2_event_subscription" => size_of::<V4l2EventSubscription>(),
            "v4l2_subdev_format" => size_of::<V4l2SubdevFormat>(),
            "v4l2_mbus_framefmt" => size_of::<V4l2MbusFramefmt>(),
            "v4l2_subdev_capability" => size_of::<V4l2SubdevCapability>(),
            "media_device_info" => size_of::<MediaDeviceInfo>(),
            "media_v2_topology" => size_of::<MediaV2Topology>(),
            "media_v2_entity" => size_of::<MediaV2Entity>(),
            "media_v2_interface" => size_of::<MediaV2Interface>(),
            "media_v2_pad" => size_of::<MediaV2Pad>(),
            "media_v2_link" => size_of::<MediaV2Link>(),
            "media_link_desc" => size_of::<MediaLinkDesc>(),
            "media_pad_desc" => size_of::<MediaPadDesc>(),
            _ => return None,
        })
    }

    fn rust_offset(name: &str) -> Option<usize> {
        Some(match name {
            "v4l2_buffer.timestamp" => offset_of!(V4l2Buffer, timestamp),
            "v4l2_buffer.sequence" => offset_of!(V4l2Buffer, sequence),
            "v4l2_buffer.m" => offset_of!(V4l2Buffer, m),
            "v4l2_buffer.length" => offset_of!(V4l2Buffer, length),
            "v4l2_plane.m" => offset_of!(V4l2Plane, m),
            "v4l2_plane.data_offset" => offset_of!(V4l2Plane, data_offset),
            "v4l2_format.fmt" => offset_of!(V4l2Format, fmt),
            "v4l2_pix_format_mplane.plane_fmt" => offset_of!(V4l2PixFormatMplane, plane_fmt),
            "v4l2_pix_format_mplane.num_planes" => offset_of!(V4l2PixFormatMplane, num_planes),
            "v4l2_subdev_format.format" => offset_of!(V4l2SubdevFormat, format),
            "v4l2_subdev_format.stream" => offset_of!(V4l2SubdevFormat, stream),
            "media_v2_interface.raw" => offset_of!(MediaV2Interface, raw),
            "media_v2_entity.function" => offset_of!(MediaV2Entity, function),
            "media_link_desc.flags" => offset_of!(MediaLinkDesc, flags),
            _ => return None,
        })
    }

    fn rust_const(name: &str) -> Option<u64> {
        Some(u64::from(match name {
            "V4L2_BUF_FLAG_DONE" => V4L2_BUF_FLAG_DONE,
            "V4L2_BUF_FLAG_ERROR" => V4L2_BUF_FLAG_ERROR,
            "V4L2_FIELD_NONE" => V4L2_FIELD_NONE,
            "V4L2_MEMORY_MMAP" => V4L2_MEMORY_MMAP,
            "V4L2_SUBDEV_FORMAT_ACTIVE" => V4L2_SUBDEV_FORMAT_ACTIVE,
            "V4L2_CID_FLASH_STROBE_OE" => V4L2_CID_FLASH_STROBE_OE,
            "V4L2_CID_EXPOSURE" => V4L2_CID_EXPOSURE,
            "V4L2_CID_VBLANK" => V4L2_CID_VBLANK,
            "V4L2_CID_GAIN" => V4L2_CID_GAIN,
            "V4L2_CID_ANALOGUE_GAIN" => V4L2_CID_ANALOGUE_GAIN,
            "V4L2_CTRL_TYPE_BOOLEAN" => V4L2_CTRL_TYPE_BOOLEAN,
            "V4L2_CTRL_TYPE_INTEGER" => V4L2_CTRL_TYPE_INTEGER,
            "MEDIA_ENT_F_CAM_SENSOR" => MEDIA_ENT_F_CAM_SENSOR,
            "MEDIA_ENT_F_VID_IF_BRIDGE" => MEDIA_ENT_F_VID_IF_BRIDGE,
            "MEDIA_ENT_F_IO_V4L" => MEDIA_ENT_F_IO_V4L,
            "MEDIA_LNK_FL_ENABLED" => MEDIA_LNK_FL_ENABLED,
            "MEDIA_LNK_FL_IMMUTABLE" => MEDIA_LNK_FL_IMMUTABLE,
            "MEDIA_LNK_FL_DYNAMIC" => MEDIA_LNK_FL_DYNAMIC,
            "MEDIA_LNK_FL_INTERFACE_LINK" => MEDIA_LNK_FL_INTERFACE_LINK,
            "MEDIA_PAD_FL_SINK" => MEDIA_PAD_FL_SINK,
            "MEDIA_PAD_FL_SOURCE" => MEDIA_PAD_FL_SOURCE,
            "MEDIA_PAD_FL_MUST_CONNECT" => MEDIA_PAD_FL_MUST_CONNECT,
            "MEDIA_INTF_T_V4L_VIDEO" => MEDIA_INTF_T_V4L_VIDEO,
            "MEDIA_INTF_T_V4L_SUBDEV" => MEDIA_INTF_T_V4L_SUBDEV,
            "MEDIA_BUS_FMT_Y10_1X10" => MEDIA_BUS_FMT_Y10_1X10,
            "V4L2_PIX_FMT_IPU3_Y10" => V4L2_PIX_FMT_IPU3_Y10,
            "V4L2_PIX_FMT_IPU3_SBGGR10" => V4L2_PIX_FMT_IPU3_SBGGR10,
            "V4L2_PIX_FMT_IPU3_SGBRG10" => V4L2_PIX_FMT_IPU3_SGBRG10,
            "V4L2_PIX_FMT_IPU3_SGRBG10" => V4L2_PIX_FMT_IPU3_SGRBG10,
            "V4L2_PIX_FMT_IPU3_SRGGB10" => V4L2_PIX_FMT_IPU3_SRGGB10,
            "MEDIA_BUS_FMT_SBGGR10_1X10" => MEDIA_BUS_FMT_SBGGR10_1X10,
            "MEDIA_BUS_FMT_SGBRG10_1X10" => MEDIA_BUS_FMT_SGBRG10_1X10,
            "MEDIA_BUS_FMT_SGRBG10_1X10" => MEDIA_BUS_FMT_SGRBG10_1X10,
            "MEDIA_BUS_FMT_SRGGB10_1X10" => MEDIA_BUS_FMT_SRGGB10_1X10,
            "V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE" => V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
            "V4L2_CAP_VIDEO_CAPTURE_MPLANE" => V4L2_CAP_VIDEO_CAPTURE_MPLANE,
            "V4L2_CAP_STREAMING" => V4L2_CAP_STREAMING,
            "V4L2_CAP_DEVICE_CAPS" => V4L2_CAP_DEVICE_CAPS,
            "V4L2_BUF_FLAG_MAPPED" => V4L2_BUF_FLAG_MAPPED,
            "MEDIA_LNK_FL_LINK_TYPE" => MEDIA_LNK_FL_LINK_TYPE,
            "MEDIA_LNK_FL_DATA_LINK" => MEDIA_LNK_FL_DATA_LINK,
            _ => return None,
        }))
    }

    fn rust_ioctl(name: &str) -> Option<u32> {
        Some(match name {
            "VIDIOC_QUERYCAP" => VIDIOC_QUERYCAP,
            "VIDIOC_G_FMT" => VIDIOC_G_FMT,
            "VIDIOC_S_FMT" => VIDIOC_S_FMT,
            "VIDIOC_TRY_FMT" => VIDIOC_TRY_FMT,
            "VIDIOC_REQBUFS" => VIDIOC_REQBUFS,
            "VIDIOC_QUERYBUF" => VIDIOC_QUERYBUF,
            "VIDIOC_QBUF" => VIDIOC_QBUF,
            "VIDIOC_DQBUF" => VIDIOC_DQBUF,
            "VIDIOC_STREAMON" => VIDIOC_STREAMON,
            "VIDIOC_STREAMOFF" => VIDIOC_STREAMOFF,
            "VIDIOC_QUERYCTRL" => VIDIOC_QUERYCTRL,
            "VIDIOC_G_CTRL" => VIDIOC_G_CTRL,
            "VIDIOC_S_CTRL" => VIDIOC_S_CTRL,
            "VIDIOC_SUBDEV_QUERYCAP" => VIDIOC_SUBDEV_QUERYCAP,
            "VIDIOC_SUBDEV_G_FMT" => VIDIOC_SUBDEV_G_FMT,
            "VIDIOC_SUBDEV_S_FMT" => VIDIOC_SUBDEV_S_FMT,
            "VIDIOC_SUBSCRIBE_EVENT" => VIDIOC_SUBSCRIBE_EVENT,
            "MEDIA_IOC_DEVICE_INFO" => MEDIA_IOC_DEVICE_INFO,
            "MEDIA_IOC_G_TOPOLOGY" => MEDIA_IOC_G_TOPOLOGY,
            "MEDIA_IOC_SETUP_LINK" => MEDIA_IOC_SETUP_LINK,
            _ => return None,
        })
    }

    fn number(text: &str) -> u64 {
        match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => text.parse(),
        }
        .unwrap_or_else(|_| panic!("bad witness value {text:?}"))
    }

    #[test]
    fn rust_mirrors_match_the_committed_witness() {
        let mut counts = [0_usize; 4];
        for line in WITNESS.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let [kind, name, value] = fields[..] else {
                panic!("malformed witness line {line:?}");
            };
            let want = number(value);
            let (slot, got) = match kind {
                "size" => (0, rust_size(name).map(|n| n as u64)),
                "off" => (1, rust_offset(name).map(|n| n as u64)),
                "const" => (2, rust_const(name)),
                "ioctl" => (3, rust_ioctl(name).map(u64::from)),
                _ => panic!("unknown witness kind in {line:?}"),
            };
            let got = got.unwrap_or_else(|| panic!("no Rust mirror for {line:?}"));
            assert_eq!(got, want, "{line}");
            counts[slot] += 1;
        }
        assert_eq!(counts, [22, 14, 41, 20], "witness line counts");

        assert_eq!(core::mem::size_of::<V4l2Buffer>(), 88);
        assert_eq!(core::mem::offset_of!(V4l2Buffer, sequence), 56);
        assert_eq!(VIDIOC_DQBUF, 0xC058_5611);
        assert_eq!(core::mem::offset_of!(V4l2Format, fmt), 8);
    }
}

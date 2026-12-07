// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `linux/media.h`: the media controller device, topology and link setup.

use core::mem::{offset_of, size_of};

pub const MEDIA_ENT_F_IO_V4L: u32 = 0x0001_0001;
pub const MEDIA_ENT_F_CAM_SENSOR: u32 = 0x0002_0001;
pub const MEDIA_ENT_F_LENS: u32 = 0x0002_0003;
pub const MEDIA_ENT_F_VID_IF_BRIDGE: u32 = 0x0000_5002;
/// The function `check_binding` requires of the front route's ImgU entity.
pub const MEDIA_ENT_F_PROC_VIDEO_STATISTICS: u32 = 0x0000_4006;

pub const MEDIA_PAD_FL_SINK: u32 = 1 << 0;
pub const MEDIA_PAD_FL_SOURCE: u32 = 1 << 1;
pub const MEDIA_PAD_FL_MUST_CONNECT: u32 = 1 << 2;

pub const MEDIA_LNK_FL_ENABLED: u32 = 1 << 0;
pub const MEDIA_LNK_FL_IMMUTABLE: u32 = 1 << 1;
pub const MEDIA_LNK_FL_DYNAMIC: u32 = 1 << 2;

pub const MEDIA_INTF_T_V4L_VIDEO: u32 = 0x0000_0200;
pub const MEDIA_INTF_T_V4L_SUBDEV: u32 = 0x0000_0203;

// From here to the end of `MediaV2Link`, from
// crates/irlume-camera/src/media_graph.rs:33-123 with its comments: the
// structs copied with their fields made public, and `media_iowr` rewritten
// on `super::ioc`, typed `u8`/`u32` and made public. The mask-and-compare
// rule sits here on `MEDIA_LNK_FL_LINK_TYPE`, the mask it is about.

/// `_IOWR('|', nr, T)`. The media ioctl type byte is `'|'`, not the V4L2
/// `'V'` that [`super::iocwr`] encodes.
///
/// # Panics
///
/// Panics if `size` does not fit the 14-bit size field.
#[must_use]
pub const fn media_iowr(nr: u8, size: usize) -> u32 {
    super::ioc(super::IOC_READ | super::IOC_WRITE, b'|', nr, size)
}

pub const MEDIA_LNK_FL_INTERFACE_LINK: u32 = 1 << 28;
pub const MEDIA_LNK_FL_ANCILLARY_LINK: u32 = 2 << 28;
/// The link-type field is the top nibble of the flags word, and DATA_LINK is
/// its ZERO value, so link kinds are told apart by mask-and-compare with this
/// mask, never by testing a bit. The header's `(0xf << 28)` is a signed
/// `int`, and this is its bit pattern in the `__u32` flags word.
pub const MEDIA_LNK_FL_LINK_TYPE: u32 = 0xf << 28;
pub const MEDIA_LNK_FL_DATA_LINK: u32 = 0;

// The C structs from include/uapi/linux/media.h. They are declared packed
// there, but every field already sits at its natural alignment (the
// topology's u64s land at offsets 0, 16, 32, 48, 64), so plain `repr(C)`
// reproduces the layout without Rust's packed-field reference restrictions.
// The size assertions are the guard that matters: the struct size is encoded
// in the ioctl request number, and a wrong size makes every call answer
// ENOTTY, which reads exactly like a kernel without the media API.

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaV2Topology {
    pub topology_version: u64,
    pub num_entities: u32,
    pub reserved1: u32,
    pub ptr_entities: u64,
    pub num_interfaces: u32,
    pub reserved2: u32,
    pub ptr_interfaces: u64,
    pub num_pads: u32,
    pub reserved3: u32,
    pub ptr_pads: u64,
    pub num_links: u32,
    pub reserved4: u32,
    pub ptr_links: u64,
}
const _: () = assert!(size_of::<MediaV2Topology>() == 72);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaV2Entity {
    pub id: u32,
    pub name: [u8; 64],
    pub function: u32,
    pub flags: u32,
    pub reserved: [u32; 5],
}
const _: () =
    assert!(size_of::<MediaV2Entity>() == 96 && offset_of!(MediaV2Entity, function) == 68);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaV2Interface {
    pub id: u32,
    pub intf_type: u32,
    pub flags: u32,
    pub reserved: [u32; 9],
    /// The C side is a union sized by `__u32 raw[16]`; for a devnode
    /// interface, `raw[0]` is the major and `raw[1]` the minor
    /// (`media_v2_intf_devnode`).
    pub raw: [u32; 16],
}
const _: () =
    assert!(size_of::<MediaV2Interface>() == 112 && offset_of!(MediaV2Interface, raw) == 48);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaV2Pad {
    pub id: u32,
    pub entity_id: u32,
    pub flags: u32,
    pub index: u32,
    pub reserved: [u32; 4],
}
const _: () = assert!(size_of::<MediaV2Pad>() == 32);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaV2Link {
    pub id: u32,
    pub source_id: u32,
    pub sink_id: u32,
    pub flags: u32,
    pub reserved: [u32; 6],
}
const _: () = assert!(size_of::<MediaV2Link>() == 40);

// End of the copy from media_graph.rs.

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaDeviceInfo {
    pub driver: [u8; 16],
    pub model: [u8; 32],
    pub serial: [u8; 40],
    pub bus_info: [u8; 32],
    pub media_version: u32,
    pub hw_revision: u32,
    pub driver_version: u32,
    pub reserved: [u32; 31],
}
const _: () = assert!(size_of::<MediaDeviceInfo>() == 256);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaPadDesc {
    pub entity: u32,
    pub index: u16,
    pub flags: u32,
    pub reserved: [u32; 2],
}
const _: () = assert!(size_of::<MediaPadDesc>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MediaLinkDesc {
    pub source: MediaPadDesc,
    pub sink: MediaPadDesc,
    pub flags: u32,
    pub reserved: [u32; 2],
}
const _: () = assert!(size_of::<MediaLinkDesc>() == 52 && offset_of!(MediaLinkDesc, flags) == 40);

pub const MEDIA_IOC_DEVICE_INFO: u32 = media_iowr(0x00, size_of::<MediaDeviceInfo>());
pub const MEDIA_IOC_SETUP_LINK: u32 = media_iowr(0x03, size_of::<MediaLinkDesc>());
pub const MEDIA_IOC_G_TOPOLOGY: u32 = media_iowr(0x04, size_of::<MediaV2Topology>());

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The fake driver every test drives: the lab graph of `front.contract`
//! behind fake media, subdevice and video nodes that share one [`Sim`].
//!
//! The IR route's sensor (`ov7251`, the antoine79 backport at
//! `0126416f472674c47f652f4062ca4e69db4e70a8`), CSI-2 receiver and video
//! node (`ipu3-cio2` of Linux `988117cc1bb17338c586a4e21ade88b5397eac33`)
//! are modelled; every other entity exists only in the graph. Each node
//! appends a `dev <name>` line to the shared timeline on each call and
//! `dev close <node>` when dropped.
//!
//! Not modelled: TRY formats, link validation at `STREAMON`, colorimetry
//! fields, the exposure range that follows `VBLANK`, and buffers orphaned
//! by `REQBUFS` while still mapped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::{
    node_id, not_served, zeroed, Dequeued, Mapping, MappingTarget, MunmapError, NodeFactory,
    NodeIo, PlaneQuery, TopologyBufs,
};
use crate::reservation::{parse_reservation, BindMedia, BindNode, IrRoute, Reservation};
use crate::testing::{FakeClock, Timeline};
use crate::uapi::{
    MediaDeviceInfo, MediaLinkDesc, MediaV2Interface, MediaV2Link, MediaV2Pad, MediaV2Topology,
    V4l2Capability, V4l2MbusFramefmt, V4l2PixFormatMplane, V4l2QueryCtrl,
    MEDIA_BUS_FMT_SBGGR10_1X10, MEDIA_BUS_FMT_SGBRG10_1X10, MEDIA_BUS_FMT_SGRBG10_1X10,
    MEDIA_BUS_FMT_SRGGB10_1X10, MEDIA_BUS_FMT_Y10_1X10, MEDIA_INTF_T_V4L_SUBDEV,
    MEDIA_INTF_T_V4L_VIDEO, MEDIA_LNK_FL_DATA_LINK, MEDIA_LNK_FL_DYNAMIC, MEDIA_LNK_FL_ENABLED,
    MEDIA_LNK_FL_IMMUTABLE, MEDIA_LNK_FL_INTERFACE_LINK, MEDIA_LNK_FL_LINK_TYPE,
    MEDIA_PAD_FL_MUST_CONNECT, MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SOURCE, V4L2_BUF_FLAG_ERROR,
    V4L2_BUF_FLAG_MAPPED, V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC, V4L2_BUF_FLAG_TSTAMP_SRC_EOF,
    V4L2_CAP_DEVICE_CAPS, V4L2_CAP_STREAMING, V4L2_CAP_VIDEO_CAPTURE_MPLANE,
    V4L2_CID_ANALOGUE_GAIN, V4L2_CID_EXPOSURE, V4L2_CID_FLASH_STROBE_OE, V4L2_CID_GAIN,
    V4L2_CID_VBLANK, V4L2_CTRL_TYPE_BOOLEAN, V4L2_CTRL_TYPE_INTEGER, V4L2_FIELD_NONE,
    V4L2_PIX_FMT_IPU3_SBGGR10, V4L2_PIX_FMT_IPU3_SGBRG10, V4L2_PIX_FMT_IPU3_SGRBG10,
    V4L2_PIX_FMT_IPU3_SRGGB10, V4L2_PIX_FMT_IPU3_Y10, V4L2_SUBDEV_FORMAT_ACTIVE,
};

const LAB: &str = include_str!("../../fixtures/reservation/valid-lab.txt");

/// The flags of every buffer `VIDIOC_DQBUF` returns, besides
/// `V4L2_BUF_FLAG_MAPPED` while the buffer is mapped (videobuf2-v4l2.c:575-576)
/// and `V4L2_BUF_FLAG_ERROR` for one completed in error (:558-560).
/// `__fill_v4l2_buffer` clears the state flags and sets the queue's
/// timestamp type and source (:539-547); CIO2 asks for monotonic
/// timestamps (ipu3-cio2.c:1566) and leaves the source at end of frame,
/// 0. A completed buffer is filled with `V4L2_BUF_FLAG_DONE` (:561-562),
/// which `vb2_ioctl_dqbuf` clears before returning (:845-850). So never
/// `DONE`, never `QUEUED`.
pub const DEQUEUED_FLAGS: u32 = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC | V4L2_BUF_FLAG_TSTAMP_SRC_EOF;

/// One frame per 33 ms of fake time while streaming with a buffer queued.
const FRAME: Duration = Duration::from_millis(33);
/// `CIO2_MAX_BUFFERS` (ipu3-cio2.h) and `VB2_MAX_FRAME`.
const MAX_BUFFERS: u32 = 32;
/// `min_reqbufs_allocation`: `min_queued_buffers` 1 (ipu3-cio2.c:1567)
/// plus one (videobuf2-core.c:2639).
const MIN_BUFFERS: u32 = 2;
/// The distance between the fake MMAP offsets of two buffers.
const OFFSET_STRIDE: u64 = 1 << 20;
/// `CIO2_IMAGE_MAX_WIDTH` and `CIO2_IMAGE_MAX_HEIGHT` (ipu3-cio2.h:34-35).
const MAX_WIDTH: u32 = 4224;
const MAX_HEIGHT: u32 = 3136;
/// The queue's and the receiver's default size (ipu3-cio2.c:1490-1491 and
/// :1209-1210).
const DEFAULT_WIDTH: u32 = 1936;
const DEFAULT_HEIGHT: u32 = 1096;
/// The sensor's one mode (ov7251 backport `ov7251_mode_info_data[0]`).
const SENSOR_WIDTH: u32 = 640;
const SENSOR_HEIGHT: u32 = 480;
const SENSOR_VTS: i32 = 1724;
/// The exposure range is the backport's, 1 to 1704, while the lab
/// simulator's is 1 to 32 (`book2_lab_sim.c:278`); only the gain, 16 to 1023,
/// is the lab's. `IrPhase::preflight` checks requested exposure and gain
/// against each queried `[minimum, maximum]` range.
const EXPOSURE_MAX: i32 = 1704;
const EXPOSURE_DEF: i32 = 504;
const GAIN_DEF: i32 = 16;
/// `OV7251_TIMING_MIN_VTS` and `OV7251_TIMING_MAX_VTS`.
const VTS_MIN: i32 = 1;
const VTS_MAX: i32 = 0xffff;

/// The `formats` table of ipu3-cio2.c:50-77, in order: media bus code and
/// FourCC.
const FORMATS: [(u32, u32); 5] = [
    (MEDIA_BUS_FMT_SGRBG10_1X10, V4L2_PIX_FMT_IPU3_SGRBG10),
    (MEDIA_BUS_FMT_SGBRG10_1X10, V4L2_PIX_FMT_IPU3_SGBRG10),
    (MEDIA_BUS_FMT_SBGGR10_1X10, V4L2_PIX_FMT_IPU3_SBGGR10),
    (MEDIA_BUS_FMT_SRGGB10_1X10, V4L2_PIX_FMT_IPU3_SRGGB10),
    (MEDIA_BUS_FMT_Y10_1X10, V4L2_PIX_FMT_IPU3_Y10),
];

/// The node calls a fault can be injected into, one per [`NodeIo`] method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Call {
    Topology,
    DeviceInfo,
    SetupLink,
    Querycap,
    SubdevGFmt,
    SubdevSFmt,
    Queryctrl,
    GCtrl,
    SCtrl,
    GFmt,
    SFmt,
    Reqbufs,
    Querybuf,
    Mmap,
    CopyMapping,
    Munmap,
    Qbuf,
    Poll,
    Dqbuf,
    Streamon,
    Streamoff,
}

/// Whether an injected fault fails a call before its effect or after it.
/// A failed `mmap` or `munmap` has no effect, so on those two both modes
/// leave the buffer's mapping count as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    Before,
    After,
}

/// One scripted frame. `None` fields take the normal value: the running
/// sequence, the completion time in nanoseconds, and `bytes_used` the
/// payload plus `data_offset`, saturating at `usize::MAX`. `plane_count` is reported as written.
/// `error` completes the buffer in vb2's error state, so its dequeue
/// carries `V4L2_BUF_FLAG_ERROR`; the other flags are those of every
/// dequeued buffer ([`DEQUEUED_FLAGS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameScript {
    pub sequence: Option<u32>,
    pub timestamp: Option<u64>,
    pub error: bool,
    pub plane_count: u32,
    pub bytes_used: Option<usize>,
    pub data_offset: usize,
}

#[derive(Debug, Clone, Copy)]
struct Fault {
    call: Call,
    n: u32,
    mode: FailMode,
    errno: i32,
}

/// A data link another client sets before the `n`th call of `call`.
#[derive(Debug, Clone)]
struct LinkChange {
    call: Call,
    n: u32,
    source: String,
    source_pad: u32,
    flags: u32,
}

/// An entity of a fake media device.
#[derive(Debug, Clone)]
struct Entity {
    id: u32,
    label: String,
    function: u32,
}

/// One media device of the lab graph.
struct Device {
    role: String,
    driver: String,
    model: String,
    version: u64,
    entities: Vec<Entity>,
    interfaces: Vec<MediaV2Interface>,
    pads: Vec<MediaV2Pad>,
    links: Vec<MediaV2Link>,
}

impl Device {
    fn entity(&self, label: &str) -> Option<&Entity> {
        self.entities.iter().find(|e| e.label == label)
    }

    fn pad(&self, entity: u32, index: u32) -> Option<&MediaV2Pad> {
        self.pads
            .iter()
            .find(|p| p.entity_id == entity && p.index == index)
    }

    fn data_link(&self, source: u32, sink: u32) -> Option<usize> {
        self.links.iter().position(|l| {
            l.flags & MEDIA_LNK_FL_LINK_TYPE == MEDIA_LNK_FL_DATA_LINK
                && l.source_id == source
                && l.sink_id == sink
        })
    }
}

/// A kernel name from its record token: `_` stands for a space.
fn kernel_name(label: &str, out: &mut [u8]) {
    for (slot, byte) in out.iter_mut().zip(label.bytes()) {
        *slot = if byte == b'_' { b' ' } else { byte };
    }
}

fn hex(token: &str) -> u32 {
    let digits = token.strip_prefix("0x").expect("hex record field");
    u32::from_str_radix(digits, 16).expect("hex record field")
}

fn endpoint(token: &str) -> (&str, u32) {
    let (name, pad) = token.rsplit_once(':').expect("endpoint");
    (name, pad.parse().expect("pad index"))
}

/// The lab graph's media devices, ids taken from the `bind-node` records
/// where the reservation binds the entity.
fn lab_devices(reservation: &crate::reservation::Reservation) -> Vec<Device> {
    let bound: BTreeMap<&str, &BindNode> = reservation
        .nodes
        .iter()
        .map(|n| (n.entity.as_str(), n))
        .collect();
    let reserved: BTreeSet<u32> = reservation.nodes.iter().map(|n| n.entity_id).collect();
    let mut used_minors: BTreeSet<u32> = reservation.nodes.iter().map(|n| n.minor).collect();
    let mut devices: Vec<Device> = Vec::new();
    let mut entity_role = BTreeMap::new();
    let records: Vec<Vec<&str>> = reservation
        .graph
        .iter()
        .map(|g| g.split(' ').collect())
        .collect();
    for t in records.iter().filter(|t| t[0] == "media") {
        let version = reservation
            .media
            .iter()
            .find(|m| m.role == t[1])
            .map_or(1, |m| m.version);
        devices.push(Device {
            role: t[1].to_string(),
            driver: t[2].to_string(),
            model: t[3].to_string(),
            version,
            entities: Vec::new(),
            interfaces: Vec::new(),
            pads: Vec::new(),
            links: Vec::new(),
        });
    }
    let device_of = |devices: &mut Vec<Device>, role: &str| -> usize {
        devices
            .iter()
            .position(|d| d.role == role)
            .expect("media record for role")
    };
    // Graph objects other than entities take `type << 24 | n`, as
    // MEDIA_GOBJ_ID does; entities keep small ids.
    let mut next_entity = 1;
    let mut next_object = 1;
    for t in records.iter().filter(|t| t[0] == "entity") {
        let d = device_of(&mut devices, t[1]);
        let id = match bound.get(t[2]) {
            Some(node) => node.entity_id,
            None => {
                while reserved.contains(&next_entity) {
                    next_entity += 1;
                }
                next_entity += 1;
                next_entity - 1
            }
        };
        entity_role.insert(t[2], d);
        devices[d].entities.push(Entity {
            id,
            label: t[2].to_string(),
            function: hex(t[3]),
        });
        for (index, direction) in t[4..].iter().enumerate() {
            let mut pad: MediaV2Pad = zeroed();
            pad.id = 0x0100_0000 | next_object;
            next_object += 1;
            pad.entity_id = id;
            pad.index = u32::try_from(index).expect("pad index");
            pad.flags = match *direction {
                "sink" => MEDIA_PAD_FL_SINK,
                "must-connect-sink" => MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT,
                _ => MEDIA_PAD_FL_SOURCE,
            };
            devices[d].pads.push(pad);
        }
    }
    for t in records.iter().filter(|t| t[0] == "link") {
        let d = device_of(&mut devices, t[1]);
        let ((source, source_pad), (sink, sink_pad)) = (endpoint(t[2]), endpoint(t[3]));
        let device = &devices[d];
        let pad_id = |name: &str, index: u32| {
            let entity = device.entity(name).expect("link entity").id;
            device.pad(entity, index).expect("link pad").id
        };
        let mut link: MediaV2Link = zeroed();
        link.id = 0x0200_0000 | next_object;
        next_object += 1;
        link.source_id = pad_id(source, source_pad);
        link.sink_id = pad_id(sink, sink_pad);
        link.flags = hex(t[4]);
        devices[d].links.push(link);
    }
    for t in records.iter().filter(|t| t[0] == "ancillary") {
        let d = device_of(&mut devices, t[1]);
        let primary = devices[d].entity(t[2]).expect("ancillary primary").id;
        let ancillary = devices[d].entity(t[3]).expect("ancillary entity").id;
        let mut link: MediaV2Link = zeroed();
        link.id = 0x0200_0000 | next_object;
        next_object += 1;
        link.source_id = primary;
        link.sink_id = ancillary;
        link.flags = hex(t[4]);
        devices[d].links.push(link);
    }
    let mut next_minor = 100;
    for t in records.iter().filter(|t| t[0] == "node") {
        let d = *entity_role.get(t[1]).expect("node entity");
        let (major, minor) = match bound.get(t[1]) {
            Some(node) => (node.major, node.minor),
            None => {
                while used_minors.contains(&next_minor) {
                    next_minor += 1;
                }
                used_minors.insert(next_minor);
                (81, next_minor)
            }
        };
        let mut intf: MediaV2Interface = zeroed();
        intf.id = 0x0300_0000 | next_object;
        next_object += 1;
        intf.intf_type = if t[2] == "video" {
            MEDIA_INTF_T_V4L_VIDEO
        } else {
            MEDIA_INTF_T_V4L_SUBDEV
        };
        intf.raw[0] = major;
        intf.raw[1] = minor;
        let entity = devices[d].entity(t[1]).expect("node entity").id;
        // video_register_media_controller and v4l2_device_register_subdev
        // link each devnode ENABLED | IMMUTABLE.
        let mut link: MediaV2Link = zeroed();
        link.id = 0x0200_0000 | next_object;
        next_object += 1;
        link.source_id = intf.id;
        link.sink_id = entity;
        link.flags = MEDIA_LNK_FL_INTERFACE_LINK | MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE;
        devices[d].interfaces.push(intf);
        devices[d].links.push(link);
    }
    devices
}

/// One sensor control: its range, cached value and the value in the
/// sensor's registers.
#[derive(Debug, Clone)]
struct Control {
    id: u32,
    name: &'static str,
    kind: u32,
    minimum: i32,
    maximum: i32,
    step: i32,
    default: i32,
    cached: i32,
    hardware: i32,
}

impl Control {
    fn new(id: u32, name: &'static str, kind: u32, range: (i32, i32, i32), default: i32) -> Self {
        Self {
            id,
            name,
            kind,
            minimum: range.0,
            maximum: range.1,
            step: range.2,
            default,
            cached: default,
            hardware: default,
        }
    }

    /// `v4l2_ctrl_type_op_validate`'s ROUND_TO_RANGE for integer and
    /// boolean controls.
    fn round(&self, value: i32) -> i32 {
        let value = value.clamp(self.minimum, self.maximum);
        let offset = value - self.minimum;
        let step = self.step.max(1);
        let rounded = self.minimum + (offset + step / 2) / step * step;
        rounded.min(self.maximum)
    }
}

/// The controls the backport registers that a route touches
/// (ov7251 backport:1641-1687), after `init_state` set the 640x480 mode,
/// with the gain control of the lab's simulated OV7251: `V4L2_CID_GAIN`
/// only (`book2_lab_sim.c:273-279`, the ov7251 entry of
/// `sim_sensor_descs`), where the backport registers
/// `V4L2_CID_ANALOGUE_GAIN`. [`Sim::gain_controls`] makes the other
/// variants.
fn sensor_controls() -> Vec<Control> {
    vec![
        Control::new(
            V4L2_CID_EXPOSURE,
            "Exposure",
            V4L2_CTRL_TYPE_INTEGER,
            (1, EXPOSURE_MAX, 1),
            EXPOSURE_DEF,
        ),
        Control::new(
            V4L2_CID_GAIN,
            "Gain",
            V4L2_CTRL_TYPE_INTEGER,
            (16, 1023, 1),
            GAIN_DEF,
        ),
        Control::new(
            V4L2_CID_VBLANK,
            "Vertical Blanking",
            V4L2_CTRL_TYPE_INTEGER,
            (VTS_MIN, VTS_MAX - SENSOR_HEIGHT as i32, 1),
            SENSOR_VTS - SENSOR_HEIGHT as i32,
        ),
        Control::new(
            V4L2_CID_FLASH_STROBE_OE,
            "Strobe Output Enable",
            V4L2_CTRL_TYPE_BOOLEAN,
            (0, 1, 1),
            0,
        ),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BufState {
    Dequeued,
    Queued,
    Done,
}

#[derive(Debug)]
struct Buffer {
    length: usize,
    data: Vec<u8>,
    mapped: u32,
    /// The payload `cio2_vb2_buf_queue` set: `sizeimage` when the buffer
    /// reached the driver.
    payload: usize,
    state: BufState,
}

/// A completed buffer waiting for DQBUF; its flags are set at the dequeue.
#[derive(Debug, Clone, Copy)]
struct Done {
    frame: Dequeued,
    /// Completed in vb2's error state.
    error: bool,
}

/// The vb2 capture queue of the IR video node.
struct Queue {
    format: V4l2PixFormatMplane,
    buffers: Vec<Buffer>,
    generation: u64,
    owner: Option<u64>,
    /// vb2's `streaming`: STREAMON succeeded.
    streaming: bool,
    /// vb2's `start_streaming_called`: the driver started, which needs
    /// STREAMON and one queued buffer (videobuf2-core.c:2335 and
    /// :1955-1957, `min_queued_buffers` 1 at ipu3-cio2.c:1567).
    started: bool,
    /// vb2's `waiting_for_buffers`: set when buffers are allocated and at
    /// STREAMOFF, cleared by QBUF.
    waiting: bool,
    queued: VecDeque<u32>,
    /// Buffers the hardware filled whose interrupt is not yet serviced,
    /// with the time it will be: not on vb2's done list, so no poll or
    /// dequeue sees them.
    filled: VecDeque<(Duration, Done)>,
    done: VecDeque<Done>,
    next_tick: Duration,
    sequence: u32,
}

impl Queue {
    /// The service time of a completion whose own lag would put it at
    /// `at`: no earlier than that of the filled buffer before it. A buffer
    /// already on the done list was serviced by an earlier `process`, so
    /// before any tick still to complete; `filled` empties with the rest
    /// of the queue.
    fn service_after(&self, at: Duration) -> Duration {
        self.filled.back().map_or(at, |(last, _)| at.max(*last))
    }
}

/// `cio2_bytesperline`: 64 bytes for every 50 pixels.
fn bytesperline(width: u32) -> u32 {
    width.div_ceil(50) * 64
}

/// `cio2_v4l2_try_fmt`, ipu3-cio2.c:1095-1124.
fn try_fmt(f: &mut V4l2PixFormatMplane) {
    let fourcc = FORMATS
        .iter()
        .find(|(_, fourcc)| *fourcc == f.pixelformat)
        .map_or(FORMATS[0].1, |(_, fourcc)| *fourcc);
    f.width = f.width.min(MAX_WIDTH);
    f.height = f.height.min(MAX_HEIGHT);
    f.num_planes = 1;
    f.pixelformat = fourcc;
    f.field = V4L2_FIELD_NONE;
    f.plane_fmt[0].bytesperline = bytesperline(f.width);
    f.plane_fmt[0].sizeimage = f.plane_fmt[0].bytesperline * f.height;
    f.ycbcr_enc = 0;
    f.quantization = 0;
    f.xfer_func = 0;
}

fn sizeimage(f: &V4l2PixFormatMplane) -> usize {
    f.plane_fmt[0].sizeimage as usize
}

/// The kind of a fake node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Media(usize),
    Sensor,
    Receiver,
    Video,
}

/// Everything the fake nodes of one [`Sim`] share.
struct SimState {
    devices: Vec<Device>,
    ir: IrRoute,
    formats: BTreeMap<(String, u32), V4l2MbusFramefmt>,
    controls: Vec<Control>,
    readback: VecDeque<i32>,
    armed_outside: bool,
    sensor_streaming: bool,
    queue: Queue,
    substitute: Option<u32>,
    drift: bool,
    frames: VecDeque<FrameScript>,
    /// The time from a frame's completion to the service of its interrupt.
    interrupt_lag: Duration,
    journal: Option<PathBuf>,
    counts: BTreeMap<Call, u32>,
    faults: Vec<Fault>,
    link_changes: Vec<LinkChange>,
    /// The media devices whose topology version advances just before the
    /// `n`th call of a call: `(call, n, role)`.
    version_bumps: Vec<(Call, u32, String)>,
}

impl SimState {
    fn control(&mut self, id: u32) -> Option<&mut Control> {
        self.controls.iter_mut().find(|c| c.id == id)
    }

    fn strobe(&self) -> (i32, i32) {
        self.controls
            .iter()
            .find(|c| c.id == V4L2_CID_FLASH_STROBE_OE)
            .map_or((0, 0), |c| (c.cached, c.hardware))
    }

    /// Latches `armed_outside` when the sensor's strobe is 1 while it does
    /// not stream.
    fn observe(&mut self) {
        if self.strobe().1 == 1 && !self.sensor_streaming {
            self.armed_outside = true;
        }
    }

    /// The control write of `ov7251_s_ctrl`: the cache always, the sensor
    /// only while it streams (ov7251 backport:1070-1073).
    fn write_control(&mut self, id: u32, value: i32) {
        let streaming = self.sensor_streaming;
        if let Some(control) = self.control(id) {
            control.cached = control.round(value);
            if streaming {
                control.hardware = control.cached;
            }
        }
    }

    /// Counts one call of `call`, applies the link changes due before it,
    /// and returns the fault injected into it.
    fn enter(&mut self, call: Call) -> Option<(FailMode, i32)> {
        let n = self.counts.entry(call).or_insert(0);
        *n += 1;
        let n = *n;
        let due: Vec<LinkChange> = self
            .link_changes
            .iter()
            .filter(|c| c.call == call && c.n == n)
            .cloned()
            .collect();
        for change in due {
            self.set_link(&change.source, change.source_pad, change.flags);
        }
        let bumps: Vec<String> = self
            .version_bumps
            .iter()
            .filter(|(c, at, _)| *c == call && *at == n)
            .map(|(_, _, role)| role.clone())
            .collect();
        for role in bumps {
            self.bump_version(&role);
        }
        self.faults
            .iter()
            .find(|f| f.call == call && f.n == n)
            .map(|f| (f.mode, f.errno))
    }

    /// Advances the topology version of the media device of `role` by one.
    fn bump_version(&mut self, role: &str) {
        let device = self
            .devices
            .iter_mut()
            .find(|d| d.role == role)
            .expect("media device of the lab graph");
        device.version += 1;
    }

    /// Sets the flags of the data link out of `source:source_pad`.
    fn set_link(&mut self, source: &str, source_pad: u32, flags: u32) {
        let device = self
            .devices
            .iter_mut()
            .find(|d| d.entity(source).is_some())
            .expect("entity of the lab graph");
        let entity = device.entity(source).expect("entity").id;
        let pad = device.pad(entity, source_pad).expect("pad").id;
        let link = device
            .links
            .iter_mut()
            .find(|l| l.flags & MEDIA_LNK_FL_INTERFACE_LINK == 0 && l.source_id == pad)
            .expect("data link out of the pad");
        link.flags = flags;
    }

    /// Completes every frame due by `now`, then hands vb2 every filled
    /// buffer whose interrupt is serviced by `now`.
    fn process(&mut self, now: Duration) {
        let queue = &mut self.queue;
        if !queue.started {
            return;
        }
        while queue.next_tick <= now {
            let tick = queue.next_tick;
            let Some(index) = queue.queued.pop_front() else {
                // No buffer for these frames: move to the first tick after
                // `now` without completing anything. Each missed frame lands
                // in the dummy buffer and still advances the sequence
                // (cio2_buffer_done, ipu3-cio2.c:595).
                let missed = (now - tick).as_nanos() / FRAME.as_nanos() + 1;
                let missed = u32::try_from(missed).unwrap_or(u32::MAX);
                queue.next_tick = tick + FRAME * missed;
                queue.sequence = queue.sequence.wrapping_add(missed);
                break;
            };
            queue.next_tick = tick + FRAME;
            let sequence = queue.sequence;
            queue.sequence = queue.sequence.wrapping_add(1);
            // cio2_buffer_done stamps the buffer with the time it services
            // the interrupt (ipu3-cio2.c:558, :586) and only then hands it
            // to vb2 (:593), whose done list a poll reads
            // (videobuf2-core.c:1207): the stamp is never later than the
            // moment the buffer becomes pollable. It services the ready
            // buffers in ring order (:565-598), so a completion is never
            // serviced before the one before it, even when the lag fell
            // between the two.
            let serviced = queue.service_after(tick.saturating_add(self.interrupt_lag));
            let buffer = &mut queue.buffers[index as usize];
            for (i, byte) in buffer.data.iter_mut().enumerate() {
                *byte = (sequence as u8).wrapping_add(i as u8);
            }
            buffer.state = BufState::Done;
            let tick_ns = u64::try_from(serviced.as_nanos()).unwrap_or(u64::MAX);
            let script = self.frames.pop_front();
            let frame = match script {
                Some(s) => Dequeued {
                    index,
                    sequence: s.sequence.unwrap_or(sequence),
                    timestamp: s.timestamp.unwrap_or(tick_ns),
                    flags: 0,
                    plane_count: s.plane_count,
                    // Computed only without a scripted extent; an offset no
                    // extent can follow saturates, which no buffer passes.
                    bytes_used: s
                        .bytes_used
                        .unwrap_or_else(|| buffer.payload.saturating_add(s.data_offset)),
                    data_offset: s.data_offset,
                },
                None => Dequeued {
                    index,
                    sequence,
                    timestamp: tick_ns,
                    flags: 0,
                    plane_count: 1,
                    bytes_used: buffer.payload,
                    data_offset: 0,
                },
            };
            queue.filled.push_back((
                serviced,
                Done {
                    frame,
                    error: script.is_some_and(|s| s.error),
                },
            ));
        }
        while queue.filled.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, done)) = queue.filled.pop_front() {
                queue.done.push_back(done);
            }
        }
    }

    /// When the next buffer reaches vb2's done list if nothing is queued
    /// meanwhile: the first filled buffer's service, or the service of
    /// the next tick's completion when a buffer is queued for it, which is
    /// no earlier than the last filled buffer's.
    fn next_ready(&self) -> Option<Duration> {
        let queue = &self.queue;
        let filled = queue.filled.front().map(|(at, _)| *at);
        let next = (queue.started && !queue.queued.is_empty())
            .then(|| queue.service_after(queue.next_tick.saturating_add(self.interrupt_lag)));
        match (filled, next) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// vb2's queue cancel: every buffer back to the dequeued state.
    fn cancel(&mut self) {
        let queue = &mut self.queue;
        queue.queued.clear();
        queue.filled.clear();
        queue.done.clear();
        for buffer in &mut queue.buffers {
            buffer.state = BufState::Dequeued;
        }
    }

    /// `vb2_core_streamoff`, and `ov7251_s_stream(0)` when the sensor
    /// streamed: the sensor stops, its registers keep their values
    /// (ov7251 backport:1371-1428).
    fn stop(&mut self) {
        self.cancel();
        self.queue.waiting = true;
        self.queue.streaming = false;
        if self.queue.started {
            self.queue.started = false;
            self.sensor_streaming = false;
        }
    }

    /// `vb2_start_streaming` and `cio2_vb2_start_streaming`
    /// (ipu3-cio2.c:992-1017): the queued buffers reach the driver, the
    /// sequence restarts at 0 (:1000), and the sensor's `s_stream(1)` runs
    /// `__v4l2_ctrl_handler_setup`, writing every cached control before
    /// MODE_SELECT_STREAMING (ov7251 backport:1371-1428).
    fn start(&mut self, now: Duration) {
        let payload = sizeimage(&self.queue.format);
        for buffer in &mut self.queue.buffers {
            if buffer.state == BufState::Queued {
                buffer.payload = payload;
            }
        }
        for control in &mut self.controls {
            control.hardware = control.cached;
        }
        self.queue.sequence = 0;
        self.queue.next_tick = now + FRAME;
        self.queue.started = true;
        self.sensor_streaming = true;
    }

    /// `vb2_core_reqbufs` freeing every buffer.
    fn free(&mut self) {
        self.cancel();
        self.queue.buffers.clear();
        self.queue.generation += 1;
    }

    fn busy(&self, node: u64) -> bool {
        self.queue.owner.is_some_and(|owner| owner != node)
    }

    /// Whether `pad` takes part in the started IR pipeline.
    fn pad_streaming(&self, device: usize, pad: &MediaV2Pad) -> bool {
        if !self.queue.started || self.devices[device].role != "cio2" {
            return false;
        }
        let ir = &self.ir;
        self.devices[device]
            .entities
            .iter()
            .find(|e| e.id == pad.entity_id)
            .is_some_and(|e| [&ir.sensor, &ir.csi2, &ir.video].contains(&&e.label))
    }
}

/// Whether `dir` holds an `arm.*` record.
fn arm_record_present(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with("arm."))
    })
}

struct SimInner {
    timeline: Timeline,
    clock: FakeClock,
    state: Mutex<SimState>,
}

/// The fake driver: a clone handle on one shared state.
#[derive(Clone)]
pub struct Sim(Arc<SimInner>);

impl Sim {
    /// The lab graph of `front.contract` (from `valid-lab.txt`), with every
    /// node idle, the strobe 0 and the queue at its default format.
    ///
    /// # Panics
    ///
    /// When the committed lab reservation does not parse.
    pub fn lab(timeline: Timeline, clock: FakeClock) -> Sim {
        let reservation = parse_reservation(LAB).expect("the lab reservation parses");
        Sim::for_reservation(&reservation, timeline, clock)
    }

    /// The graph of `reservation`, as [`Sim::lab`] builds the committed lab
    /// reservation's: every bound entity takes the id and device number of
    /// its bind record, and the IR route is `reservation.ir`.
    ///
    /// # Panics
    ///
    /// When a graph record of `reservation` names an entity or pad the
    /// graph does not hold.
    pub fn for_reservation(reservation: &Reservation, timeline: Timeline, clock: FakeClock) -> Sim {
        let devices = lab_devices(reservation);
        let mut formats = BTreeMap::new();
        let mut sensor: V4l2MbusFramefmt = zeroed();
        sensor.width = SENSOR_WIDTH;
        sensor.height = SENSOR_HEIGHT;
        sensor.code = MEDIA_BUS_FMT_Y10_1X10;
        sensor.field = V4L2_FIELD_NONE;
        formats.insert((reservation.ir.sensor.clone(), 0), sensor);
        let mut receiver: V4l2MbusFramefmt = zeroed();
        receiver.width = DEFAULT_WIDTH;
        receiver.height = DEFAULT_HEIGHT;
        receiver.code = FORMATS[0].0;
        receiver.field = V4L2_FIELD_NONE;
        formats.insert((reservation.ir.csi2.clone(), 0), receiver);
        formats.insert((reservation.ir.csi2.clone(), 1), receiver);
        let mut format = zeroed::<V4l2PixFormatMplane>();
        format.width = DEFAULT_WIDTH;
        format.height = DEFAULT_HEIGHT;
        format.pixelformat = FORMATS[0].1;
        try_fmt(&mut format);
        let state = SimState {
            devices,
            ir: reservation.ir.clone(),
            formats,
            controls: sensor_controls(),
            readback: VecDeque::new(),
            armed_outside: false,
            sensor_streaming: false,
            queue: Queue {
                format,
                buffers: Vec::new(),
                generation: 0,
                owner: None,
                streaming: false,
                started: false,
                waiting: false,
                queued: VecDeque::new(),
                filled: VecDeque::new(),
                done: VecDeque::new(),
                next_tick: Duration::ZERO,
                sequence: 0,
            },
            substitute: None,
            drift: false,
            frames: VecDeque::new(),
            interrupt_lag: Duration::ZERO,
            journal: None,
            counts: BTreeMap::new(),
            faults: Vec::new(),
            link_changes: Vec::new(),
            version_bumps: Vec::new(),
        };
        Sim(Arc::new(SimInner {
            timeline,
            clock,
            state: Mutex::new(state),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, SimState> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, line: &str) {
        self.0
            .timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("dev {line}"));
    }

    /// Fails the `n`th call of `call`, counting from 1 over every node,
    /// with `errno`, before or after its effect.
    pub fn fail_nth(&self, call: Call, n: u32, mode: FailMode, errno: i32) {
        self.lock().faults.push(Fault {
            call,
            n,
            mode,
            errno,
        });
    }

    /// Makes every later `S_FMT` return `fourcc` whatever was asked.
    pub fn substitute_format(&self, fourcc: u32) {
        self.lock().substitute = Some(fourcc);
    }

    /// Makes the next `STREAMON` change the queue's format (two lines
    /// taller) before the stream starts.
    pub fn drift_format_before_streamon(&self) {
        self.lock().drift = true;
    }

    /// Queues scripted frames: each later completion takes the next one.
    pub fn frames(&self, frames: Vec<FrameScript>) {
        self.lock().frames.extend(frames);
    }

    /// Services the interrupt of every later completion `lag` after the
    /// frame completed, as the driver does: the buffer is filled at its
    /// tick, from the buffer then first in the queue, but reaches vb2's
    /// done list, and so a poll or a dequeue, only at the tick plus `lag`,
    /// stamped with that later time (`ktime_get_ns()` at ipu3-cio2.c:558,
    /// written at :586, handed over at :593). The driver services buffers
    /// in ring order (:565-598), so a completion is never serviced before
    /// the one before it: after a lower `lag`, a completion waits for the
    /// service of the one still pending before it and takes its time. A
    /// scripted timestamp is kept as written.
    pub fn interrupt_lag(&self, lag: Duration) {
        self.lock().interrupt_lag = lag;
    }

    /// Sets the flags of the data link out of `source:source_pad` behind
    /// the worker's back.
    ///
    /// # Panics
    ///
    /// When the lab graph has no such link.
    pub fn mutate_link(&self, source: &str, source_pad: u32, flags: u32) {
        self.lock().set_link(source, source_pad, flags);
    }

    /// Sets the flags of the data link out of `source:source_pad` behind
    /// the worker's back just before the `n`th call of `call`, counting
    /// from 1 over every node, as [`Sim::fail_nth`] counts.
    ///
    /// # Panics
    ///
    /// The `n`th call of `call` panics when the lab graph has no such link.
    pub fn mutate_link_before_nth(
        &self,
        call: Call,
        n: u32,
        source: &str,
        source_pad: u32,
        flags: u32,
    ) {
        self.lock().link_changes.push(LinkChange {
            call,
            n,
            source: source.to_owned(),
            source_pad,
            flags,
        });
    }

    /// Advances the topology version of the media device of `role` by one,
    /// as a graph that changed behind the worker's back reports it
    /// (`media_device_get_topology` copies `topology_version`).
    ///
    /// # Panics
    ///
    /// When the lab graph has no media device of `role`.
    pub fn bump_topology_version(&self, role: &str) {
        self.lock().bump_version(role);
    }

    /// Advances the topology version of the media device of `role` by one
    /// just before the `n`th call of `call`, counting from 1 over every
    /// node, as [`Sim::fail_nth`] counts.
    ///
    /// # Panics
    ///
    /// The `n`th call of `call` panics when the lab graph has no media
    /// device of `role`.
    pub fn bump_topology_version_before_nth(&self, call: Call, n: u32, role: &str) {
        self.lock().version_bumps.push((call, n, role.to_owned()));
    }

    /// Sets the strobe control's cached value, as an earlier user left it;
    /// the sensor's register is untouched.
    pub fn preset_strobe(&self, value: i32) {
        if let Some(c) = self.lock().control(V4L2_CID_FLASH_STROBE_OE) {
            c.cached = value;
        }
    }

    /// Makes the sensor offer exactly the gain controls in `ids`, of
    /// `V4L2_CID_ANALOGUE_GAIN` (the backport's) and `V4L2_CID_GAIN` (the
    /// lab sensor's and mainline's, offered by default), each with the
    /// range 16 to 1023.
    pub fn gain_controls(&self, ids: &[u32]) {
        let mut state = self.lock();
        let gains = [V4L2_CID_ANALOGUE_GAIN, V4L2_CID_GAIN];
        state.controls.retain(|c| !gains.contains(&c.id));
        for &id in ids.iter().filter(|id| gains.contains(id)) {
            let name = if id == V4L2_CID_GAIN {
                "Gain"
            } else {
                "Analogue Gain"
            };
            let gain = Control::new(id, name, V4L2_CTRL_TYPE_INTEGER, (16, 1023, 1), GAIN_DEF);
            state.controls.push(gain);
        }
    }

    /// Sets the `QUERYCTRL` `[minimum, maximum]` bounds reported for control
    /// `id`; its value is untouched.
    pub fn control_range(&self, id: u32, minimum: i32, maximum: i32) {
        if let Some(c) = self.lock().control(id) {
            c.minimum = minimum;
            c.maximum = maximum;
        }
    }

    /// Makes the strobe control's `QUERYCTRL` answer report `kind`,
    /// `maximum` and `default`; its value is untouched.
    pub fn strobe_query(&self, kind: u32, maximum: i32, default: i32) {
        if let Some(c) = self.lock().control(V4L2_CID_FLASH_STROBE_OE) {
            c.kind = kind;
            c.maximum = maximum;
            c.default = default;
        }
    }

    /// Values the next strobe `G_CTRL` calls return, in order, before the
    /// cached value again.
    pub fn strobe_readback(&self, values: Vec<i32>) {
        self.lock().readback.extend(values);
    }

    /// Makes each strobe write of 1 note whether `dir` holds an `arm.*`
    /// record.
    pub fn watch_journal(&self, dir: PathBuf) {
        self.lock().journal = Some(dir);
    }

    /// The strobe control's cached value and the sensor's register.
    pub fn strobe(&self) -> (i32, i32) {
        self.lock().strobe()
    }

    /// Whether the sensor streams.
    pub fn streaming(&self) -> bool {
        self.lock().sensor_streaming
    }

    /// Whether the sensor's strobe register was ever 1 while it did not
    /// stream.
    pub fn armed_outside_stream(&self) -> bool {
        self.lock().armed_outside
    }

    fn node(&self, kind: Kind, name: &str) -> Box<dyn NodeIo> {
        Box::new(FakeNode {
            sim: self.clone(),
            kind,
            name: name.to_string(),
            id: node_id(),
        })
    }
}

impl NodeFactory for Sim {
    /// The media node of `bind.role`; the path is not opened.
    fn open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>> {
        let device = self.lock().devices.iter().position(|d| d.role == bind.role);
        match device {
            Some(d) => Ok(self.node(Kind::Media(d), &bind.role)),
            None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
        }
    }

    /// The node of `bind.entity`; the path is not opened. Only the IR
    /// route's nodes are modelled: any other entity is `ENODEV`.
    fn open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>> {
        let kind = {
            let state = self.lock();
            let ir = &state.ir;
            if bind.entity == ir.sensor {
                Kind::Sensor
            } else if bind.entity == ir.csi2 {
                Kind::Receiver
            } else if bind.entity == ir.video {
                Kind::Video
            } else {
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            }
        };
        Ok(self.node(kind, &bind.entity))
    }
}

/// One open fake node.
struct FakeNode {
    sim: Sim,
    kind: Kind,
    name: String,
    id: u64,
}

fn os<T>(errno: i32) -> io::Result<T> {
    Err(io::Error::from_raw_os_error(errno))
}

/// The fault of a `Before` injection.
fn before(fault: Option<(FailMode, i32)>) -> io::Result<()> {
    match fault {
        Some((FailMode::Before, errno)) => os(errno),
        _ => Ok(()),
    }
}

/// The call's result, or the fault of an `After` injection.
fn after<T>(fault: Option<(FailMode, i32)>, result: io::Result<T>) -> io::Result<T> {
    match (fault, result) {
        (_, Err(error)) => Err(error),
        (Some((FailMode::After, errno)), Ok(_)) => os(errno),
        (_, ok) => ok,
    }
}

impl FakeNode {
    /// Locks the state, counts `call` and notes `line`.
    fn enter(&self, call: Call, line: &str) -> (MutexGuard<'_, SimState>, Option<(FailMode, i32)>) {
        let mut state = self.sim.lock();
        let fault = state.enter(call);
        self.sim.note(line);
        (state, fault)
    }

    fn is_subdev(&self) -> bool {
        matches!(self.kind, Kind::Sensor | Kind::Receiver)
    }

    fn now(&self) -> Duration {
        self.sim.0.clock.now()
    }
}

impl NodeIo for FakeNode {
    fn topology(
        &self,
        top: &mut MediaV2Topology,
        bufs: Option<TopologyBufs<'_>>,
    ) -> io::Result<()> {
        let (state, fault) = self.enter(Call::Topology, "topology");
        let Kind::Media(d) = self.kind else {
            return not_served();
        };
        before(fault)?;
        let device = &state.devices[d];
        let mut out: MediaV2Topology = zeroed();
        out.topology_version = device.version;
        out.num_entities = device.entities.len() as u32;
        out.num_interfaces = device.interfaces.len() as u32;
        out.num_pads = device.pads.len() as u32;
        out.num_links = device.links.len() as u32;
        if let Some(bufs) = bufs {
            // media_device_get_topology: ENOSPC when an array is short,
            // and nothing is copied back on an error.
            if bufs.entities.len() < device.entities.len()
                || bufs.interfaces.len() < device.interfaces.len()
                || bufs.pads.len() < device.pads.len()
                || bufs.links.len() < device.links.len()
            {
                return os(libc::ENOSPC);
            }
            for (slot, entity) in bufs.entities.iter_mut().zip(&device.entities) {
                *slot = zeroed();
                slot.id = entity.id;
                slot.function = entity.function;
                kernel_name(&entity.label, &mut slot.name);
            }
            for (slot, intf) in bufs.interfaces.iter_mut().zip(&device.interfaces) {
                *slot = *intf;
            }
            for (slot, pad) in bufs.pads.iter_mut().zip(&device.pads) {
                *slot = *pad;
            }
            for (slot, link) in bufs.links.iter_mut().zip(&device.links) {
                *slot = *link;
            }
        }
        *top = out;
        after(fault, Ok(()))
    }

    fn device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()> {
        let (state, fault) = self.enter(Call::DeviceInfo, "device-info");
        let Kind::Media(d) = self.kind else {
            return not_served();
        };
        before(fault)?;
        let device = &state.devices[d];
        *info = zeroed();
        for (slot, byte) in info.driver.iter_mut().zip(device.driver.bytes()) {
            *slot = byte;
        }
        kernel_name(&device.model, &mut info.model);
        let bus = format!("PCI:{}", device.role);
        for (slot, byte) in info.bus_info.iter_mut().zip(bus.bytes()) {
            *slot = byte;
        }
        after(fault, Ok(()))
    }

    fn setup_link(&self, link: &mut MediaLinkDesc) -> io::Result<()> {
        let line = format!("setup-link 0x{:x}", link.flags);
        let (mut state, fault) = self.enter(Call::SetupLink, &line);
        let Kind::Media(d) = self.kind else {
            return not_served();
        };
        before(fault)?;
        // media_device_setup_link (mc-device.c) finds the link, then
        // __media_entity_setup_link (mc-entity.c:1311-1354) applies it.
        let device = &state.devices[d];
        let known = |id: u32| device.entities.iter().any(|e| e.id == id);
        if !known(link.source.entity) || !known(link.sink.entity) {
            return os(libc::EINVAL);
        }
        let (Some(source), Some(sink)) = (
            device.pad(link.source.entity, u32::from(link.source.index)),
            device.pad(link.sink.entity, u32::from(link.sink.index)),
        ) else {
            return os(libc::EINVAL);
        };
        let (source, sink) = (*source, *sink);
        let Some(index) = device.data_link(source.id, sink.id) else {
            return os(libc::EINVAL);
        };
        link.reserved = [0; 2];
        let current = device.links[index].flags;
        let flags = link.flags;
        if current & !MEDIA_LNK_FL_ENABLED != flags & !MEDIA_LNK_FL_ENABLED {
            return os(libc::EINVAL);
        }
        if current & MEDIA_LNK_FL_IMMUTABLE != 0 {
            return if current == flags {
                after(fault, Ok(()))
            } else {
                os(libc::EINVAL)
            };
        }
        if current == flags {
            return after(fault, Ok(()));
        }
        if current & MEDIA_LNK_FL_DYNAMIC == 0
            && (state.pad_streaming(d, &source) || state.pad_streaming(d, &sink))
        {
            return os(libc::EBUSY);
        }
        state.devices[d].links[index].flags = flags;
        after(fault, Ok(()))
    }

    fn subdev_g_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let line = format!("subdev-g-fmt {} {pad}", self.name);
        let (state, fault) = self.enter(Call::SubdevGFmt, &line);
        if !self.is_subdev() {
            return not_served();
        }
        before(fault)?;
        if which != V4L2_SUBDEV_FORMAT_ACTIVE {
            return os(libc::EINVAL);
        }
        let Some(current) = state.formats.get(&(self.name.clone(), pad)) else {
            return os(libc::EINVAL);
        };
        *fmt = *current;
        after(fault, Ok(()))
    }

    fn subdev_s_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()> {
        let line = format!("subdev-s-fmt {} {pad}", self.name);
        let (mut state, fault) = self.enter(Call::SubdevSFmt, &line);
        if !self.is_subdev() {
            return not_served();
        }
        before(fault)?;
        if which != V4L2_SUBDEV_FORMAT_ACTIVE
            || !state.formats.contains_key(&(self.name.clone(), pad))
        {
            return os(libc::EINVAL);
        }
        let mut chosen: V4l2MbusFramefmt = zeroed();
        if self.kind == Kind::Sensor {
            // ov7251_set_format: the one mode, Y10, and on ACTIVE the
            // exposure, gain and vblank reset to the mode's defaults.
            chosen.width = SENSOR_WIDTH;
            chosen.height = SENSOR_HEIGHT;
            chosen.code = MEDIA_BUS_FMT_Y10_1X10;
            chosen.field = V4L2_FIELD_NONE;
            state.write_control(V4L2_CID_EXPOSURE, EXPOSURE_DEF);
            state.write_control(V4L2_CID_ANALOGUE_GAIN, GAIN_DEF);
            state.write_control(V4L2_CID_GAIN, GAIN_DEF);
            state.write_control(V4L2_CID_VBLANK, SENSOR_VTS - SENSOR_HEIGHT as i32);
            state.formats.insert((self.name.clone(), 0), chosen);
        } else if pad == 1 {
            // cio2_subdev_set_fmt: the source pad only reports the sink's
            // format (ipu3-cio2.c:1243-1244).
            chosen = state.formats[&(self.name.clone(), 1)];
        } else {
            // cio2_subdev_set_fmt, ipu3-cio2.c:1246-1266.
            chosen = *fmt;
            if !FORMATS.iter().any(|(code, _)| *code == fmt.code) {
                chosen.code = FORMATS[0].0;
            }
            chosen.width = chosen.width.min(MAX_WIDTH);
            chosen.height = chosen.height.min(MAX_HEIGHT);
            chosen.field = V4L2_FIELD_NONE;
            state.formats.insert((self.name.clone(), 0), chosen);
            state.formats.insert((self.name.clone(), 1), chosen);
        }
        *fmt = chosen;
        state.observe();
        after(fault, Ok(()))
    }

    fn queryctrl(&self, q: &mut V4l2QueryCtrl) -> io::Result<()> {
        let line = format!("queryctrl 0x{:x}", q.id);
        let (mut state, fault) = self.enter(Call::Queryctrl, &line);
        if self.kind != Kind::Sensor {
            return not_served();
        }
        before(fault)?;
        let Some(control) = state.control(q.id) else {
            return os(libc::EINVAL);
        };
        let id = q.id;
        *q = zeroed();
        q.id = id;
        q.type_ = control.kind;
        for (slot, byte) in q.name.iter_mut().zip(control.name.bytes()) {
            *slot = byte;
        }
        q.minimum = control.minimum;
        q.maximum = control.maximum;
        q.step = control.step;
        q.default_value = control.default;
        after(fault, Ok(()))
    }

    fn g_ctrl(&self, id: u32) -> io::Result<i32> {
        let (mut state, fault) = self.enter(Call::GCtrl, &format!("g-ctrl 0x{id:x}"));
        if self.kind != Kind::Sensor {
            return not_served();
        }
        before(fault)?;
        if id == V4L2_CID_FLASH_STROBE_OE {
            if let Some(value) = state.readback.pop_front() {
                return after(fault, Ok(value));
            }
        }
        let Some(control) = state.control(id) else {
            return os(libc::EINVAL);
        };
        let value = control.cached;
        after(fault, Ok(value))
    }

    fn s_ctrl(&self, id: u32, value: i32) -> io::Result<()> {
        let mut line = format!("s-ctrl 0x{id:x} {value}");
        {
            let state = self.sim.lock();
            if id == V4L2_CID_FLASH_STROBE_OE && value == 1 {
                if let Some(dir) = &state.journal {
                    line.push_str(&format!(" arm-record-present={}", arm_record_present(dir)));
                }
            }
        }
        let (mut state, fault) = self.enter(Call::SCtrl, &line);
        if self.kind != Kind::Sensor {
            return not_served();
        }
        before(fault)?;
        if state.control(id).is_none() {
            return os(libc::EINVAL);
        }
        state.write_control(id, value);
        state.observe();
        after(fault, Ok(()))
    }

    fn querycap(&self, cap: &mut V4l2Capability) -> io::Result<()> {
        let (_state, fault) = self.enter(Call::Querycap, "querycap");
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        *cap = zeroed();
        for (slot, byte) in cap.driver.iter_mut().zip(b"ipu3-cio2") {
            *slot = *byte;
        }
        for (slot, byte) in cap.card.iter_mut().zip(b"Intel IPU3 CIO2") {
            *slot = *byte;
        }
        for (slot, byte) in cap.bus_info.iter_mut().zip(b"PCI:0000:00:14.3") {
            *slot = *byte;
        }
        // ipu3-cio2.c:1585, and v4l_querycap adds V4L2_CAP_DEVICE_CAPS.
        cap.device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING;
        cap.capabilities = cap.device_caps | V4L2_CAP_DEVICE_CAPS;
        after(fault, Ok(()))
    }

    fn g_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let (state, fault) = self.enter(Call::GFmt, "g-fmt");
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        *f = state.queue.format;
        after(fault, Ok(()))
    }

    fn s_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()> {
        let (mut state, fault) = self.enter(Call::SFmt, "s-fmt");
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        // cio2_v4l2_s_fmt: try_fmt, then store, with no busy check.
        try_fmt(f);
        if let Some(fourcc) = state.substitute {
            f.pixelformat = fourcc;
        }
        state.queue.format = *f;
        after(fault, Ok(()))
    }

    fn reqbufs(&self, count: u32) -> io::Result<u32> {
        let (mut state, fault) = self.enter(Call::Reqbufs, &format!("reqbufs {count}"));
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        // vb2_ioctl_reqbufs, then vb2_core_reqbufs (videobuf2-core.c:867).
        if state.busy(self.id) || state.queue.streaming {
            return os(libc::EBUSY);
        }
        state.free();
        if count == 0 {
            state.queue.owner = None;
            return after(fault, Ok(0));
        }
        let granted = count.clamp(MIN_BUFFERS, MAX_BUFFERS);
        let length = sizeimage(&state.queue.format);
        state.queue.buffers = (0..granted)
            .map(|_| Buffer {
                length,
                data: vec![0; length],
                mapped: 0,
                payload: length,
                state: BufState::Dequeued,
            })
            .collect();
        state.queue.owner = Some(self.id);
        state.queue.waiting = true;
        after(fault, Ok(granted))
    }

    fn querybuf(&self, index: u32) -> io::Result<PlaneQuery> {
        let (state, fault) = self.enter(Call::Querybuf, &format!("querybuf {index}"));
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        let Some(buffer) = state.queue.buffers.get(index as usize) else {
            return os(libc::EINVAL);
        };
        let plane = PlaneQuery {
            length: buffer.length,
            mem_offset: u64::from(index) * OFFSET_STRIDE,
        };
        after(fault, Ok(plane))
    }

    fn mmap(&self, offset: u64, length: usize) -> io::Result<Mapping> {
        let index = offset / OFFSET_STRIDE;
        let (mut state, fault) = self.enter(Call::Mmap, &format!("mmap {index}"));
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        let generation = state.queue.generation;
        let buffer = usize::try_from(index)
            .ok()
            .filter(|_| offset % OFFSET_STRIDE == 0)
            .and_then(|i| state.queue.buffers.get_mut(i));
        let Some(buffer) = buffer.filter(|b| length > 0 && length <= b.length) else {
            return os(libc::EINVAL);
        };
        buffer.mapped += 1;
        let mapping = Mapping {
            target: MappingTarget::Fake {
                index: index as u32,
                generation,
            },
            length,
            owner: self.id,
        };
        match fault {
            Some((FailMode::After, errno)) => {
                buffer.mapped -= 1;
                os(errno)
            }
            _ => Ok(mapping),
        }
    }

    fn copy_mapping(&self, m: &Mapping) -> io::Result<Vec<u8>> {
        let bytes = {
            let mut state = self.sim.lock();
            let fault = state.enter(Call::CopyMapping);
            if self.kind != Kind::Video {
                return not_served();
            }
            before(fault)?;
            let MappingTarget::Fake { index, generation } = m.target else {
                return os(libc::EINVAL);
            };
            if m.owner != self.id {
                return os(libc::EINVAL);
            }
            if generation != state.queue.generation {
                return os(libc::EINVAL);
            }
            let Some(buffer) = state.queue.buffers.get(index as usize) else {
                return os(libc::EINVAL);
            };
            // Queued, or done and not dequeued: the device may write it.
            if buffer.state != BufState::Dequeued {
                return os(libc::EBUSY);
            }
            if let Some((FailMode::After, errno)) = fault {
                return os(errno);
            }
            buffer.data[..m.length].to_vec()
        };
        Ok(bytes)
    }

    fn munmap(&self, m: Mapping) -> Result<(), MunmapError> {
        let refused = |m, errno| Err(MunmapError::new(m, io::Error::from_raw_os_error(errno)));
        let MappingTarget::Fake { index, generation } = m.target else {
            let _ = self.sim.lock().enter(Call::Munmap);
            return refused(m, libc::EINVAL);
        };
        if m.owner != self.id {
            let _ = self.sim.lock().enter(Call::Munmap);
            return refused(m, libc::EINVAL);
        }
        let (mut state, fault) = self.enter(Call::Munmap, &format!("munmap {index}"));
        if self.kind != Kind::Video {
            return refused(m, libc::ENOTTY);
        }
        // A failed `munmap` has no effect and hands the handle back, so a
        // failure injected before or after the effect leaves the mapping
        // counted: the caller's handling of the failure, a retry among it,
        // is what the fault exercises.
        if let Some((_, errno)) = fault {
            return refused(m, errno);
        }
        if generation == state.queue.generation {
            if let Some(buffer) = state.queue.buffers.get_mut(index as usize) {
                buffer.mapped = buffer.mapped.saturating_sub(1);
            }
        }
        Ok(())
    }

    fn qbuf(&self, index: u32) -> io::Result<()> {
        let now = self.now();
        let (mut state, fault) = self.enter(Call::Qbuf, &format!("qbuf {index}"));
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        if state.busy(self.id) {
            return os(libc::EBUSY);
        }
        state.process(now);
        let started = state.queue.started;
        let payload = sizeimage(&state.queue.format);
        let Some(buffer) = state.queue.buffers.get_mut(index as usize) else {
            return os(libc::EINVAL);
        };
        if buffer.state != BufState::Dequeued {
            return os(libc::EINVAL);
        }
        buffer.state = BufState::Queued;
        if started {
            // cio2_vb2_buf_queue sets the payload when the buffer reaches
            // the driver (ipu3-cio2.c:961-962).
            buffer.payload = payload;
        }
        state.queue.queued.push_back(index);
        state.queue.waiting = false;
        if state.queue.streaming && !started {
            // vb2_core_qbuf starts a deferred stream (videobuf2-core.c
            // :1955-1957).
            state.start(now);
        }
        state.observe();
        after(fault, Ok(()))
    }

    fn poll(&self, timeout: Duration) -> io::Result<bool> {
        let clock = self.sim.0.clock.clone();
        let (fault, target) = {
            let mut state = self.sim.lock();
            let fault = state.enter(Call::Poll);
            if self.kind != Kind::Video {
                self.sim.note("poll error");
                return not_served();
            }
            if let Some((FailMode::Before, errno)) = fault {
                self.sim.note("poll error");
                return os(errno);
            }
            // vb2_core_poll (videobuf2-core.c:2731-2742): EPOLLERR at once
            // when the queue does not stream or no QBUF came since the
            // buffers were allocated or the stream stopped. SysNode maps
            // POLLERR to EIO.
            if !state.queue.streaming || state.queue.waiting {
                self.sim.note("poll error");
                return os(libc::EIO);
            }
            let now = clock.now();
            state.process(now);
            let target = if !state.queue.done.is_empty() {
                None
            } else {
                Some(
                    state
                        .next_ready()
                        .filter(|at| *at <= now + timeout)
                        .unwrap_or(now + timeout),
                )
            };
            (fault, target)
        };
        if let Some(target) = target {
            if let Err(error) = clock.advance_to(target) {
                self.sim.note("poll error");
                return Err(error);
            }
        }
        let mut state = self.sim.lock();
        state.process(clock.now());
        let ready = !state.queue.done.is_empty();
        self.sim
            .note(if ready { "poll ready" } else { "poll timeout" });
        after(fault, Ok(ready))
    }

    fn dqbuf(&self) -> io::Result<Dequeued> {
        let now = self.now();
        let mut state = self.sim.lock();
        let fault = state.enter(Call::Dqbuf);
        let result = (|| {
            if self.kind != Kind::Video {
                return not_served();
            }
            before(fault)?;
            if state.busy(self.id) {
                return os(libc::EBUSY);
            }
            state.process(now);
            if !state.queue.streaming {
                return os(libc::EINVAL);
            }
            let Some(done) = state.queue.done.pop_front() else {
                return os(libc::EAGAIN);
            };
            let mut frame = done.frame;
            let buffer = &mut state.queue.buffers[frame.index as usize];
            buffer.state = BufState::Dequeued;
            // __fill_v4l2_buffer (videobuf2-v4l2.c:539-576) and
            // vb2_ioctl_dqbuf (:845-850): see DEQUEUED_FLAGS.
            frame.flags = DEQUEUED_FLAGS;
            if done.error {
                frame.flags |= V4L2_BUF_FLAG_ERROR;
            }
            if buffer.mapped > 0 {
                frame.flags |= V4L2_BUF_FLAG_MAPPED;
            }
            Ok(frame)
        })();
        match &result {
            Ok(frame) => self.sim.note(&format!("dqbuf {}", frame.sequence)),
            Err(_) => self.sim.note("dqbuf error"),
        }
        after(fault, result)
    }

    fn streamon(&self) -> io::Result<()> {
        let now = self.now();
        let (mut state, fault) = self.enter(Call::Streamon, "streamon");
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        if state.busy(self.id) {
            return os(libc::EBUSY);
        }
        if state.queue.buffers.is_empty() {
            return os(libc::EINVAL);
        }
        if !state.queue.streaming {
            if std::mem::take(&mut state.drift) {
                let format = &mut state.queue.format;
                format.height = (format.height + 2).min(MAX_HEIGHT);
                try_fmt(format);
            }
            state.queue.streaming = true;
            // vb2_core_streamon starts the driver only with a buffer
            // queued (videobuf2-core.c:2335); otherwise the first QBUF does.
            if !state.queue.queued.is_empty() {
                state.start(now);
            }
        }
        state.observe();
        after(fault, Ok(()))
    }

    fn streamoff(&self) -> io::Result<()> {
        let (mut state, fault) = self.enter(Call::Streamoff, "streamoff");
        if self.kind != Kind::Video {
            return not_served();
        }
        before(fault)?;
        if state.busy(self.id) {
            return os(libc::EBUSY);
        }
        state.stop();
        state.observe();
        after(fault, Ok(()))
    }
}

impl Drop for FakeNode {
    fn drop(&mut self) {
        let mut state = self.sim.lock();
        // vb2_fop_release: closing the owner, or any file of an unowned
        // queue, stops the stream and frees the buffers.
        if self.kind == Kind::Video && !state.busy(self.id) {
            state.stop();
            state.free();
            state.queue.owner = None;
            state.observe();
        }
        self.sim.note(&format!("close {}", self.name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::{zeroed, NodeFactory, NodeIo};
    use crate::reservation::{parse_reservation, BindMedia, BindNode, Reservation};
    use crate::testing::{CaseDir, FakeClock, Timeline};
    use crate::topology::read_topology;
    use crate::uapi::*;
    use std::io;
    use std::sync::{Arc, PoisonError};
    use std::time::Duration;

    const LAB: &str = include_str!("../../fixtures/reservation/valid-lab.txt");
    const STROBE: u32 = V4L2_CID_FLASH_STROBE_OE;
    const POLL: Duration = Duration::from_millis(100);

    fn lab() -> Reservation {
        parse_reservation(LAB).expect("the lab reservation parses")
    }

    fn media_bind<'r>(r: &'r Reservation, role: &str) -> &'r BindMedia {
        r.media.iter().find(|m| m.role == role).expect("bound role")
    }

    fn node_bind<'r>(r: &'r Reservation, entity: &str) -> &'r BindNode {
        r.nodes
            .iter()
            .find(|n| n.entity == entity)
            .expect("bound entity")
    }

    fn errno<T>(result: io::Result<T>) -> Option<i32> {
        result.err().and_then(|e| e.raw_os_error())
    }

    fn lines(timeline: &Timeline) -> Vec<String> {
        timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn pix(width: u32, height: u32, fourcc: u32) -> V4l2PixFormatMplane {
        let mut f: V4l2PixFormatMplane = zeroed();
        f.width = width;
        f.height = height;
        f.pixelformat = fourcc;
        f
    }

    /// The descriptor of the data link `source:source_pad -> sink:sink_pad`
    /// of `media`'s graph, asking for `flags`.
    fn link(
        media: &dyn NodeIo,
        source: &str,
        source_pad: u16,
        sink: &str,
        sink_pad: u16,
        flags: u32,
    ) -> MediaLinkDesc {
        let top = read_topology(media).expect("topology");
        let id = |name: &str| {
            top.entities
                .iter()
                .find(|e| crate::topology::label(&e.name).as_deref() == Some(name))
                .map(|e| e.id)
                .expect("entity")
        };
        let mut desc: MediaLinkDesc = zeroed();
        desc.source.entity = id(source);
        desc.source.index = source_pad;
        desc.sink.entity = id(sink);
        desc.sink.index = sink_pad;
        desc.flags = flags;
        desc
    }

    /// The flags the topology reports for the data link out of
    /// `source:source_pad`.
    fn link_flags(media: &dyn NodeIo, source: &str, source_pad: u32) -> u32 {
        let top = read_topology(media).expect("topology");
        let records = crate::topology::graph_records(&top).expect("records");
        let prefix = format!("link cio2 {source}:{source_pad} ");
        let record = records
            .iter()
            .find(|r| r.starts_with(&prefix))
            .expect("link record");
        let flags = record.rsplit(' ').next().expect("flags");
        u32::from_str_radix(flags.trim_start_matches("0x"), 16).expect("hex flags")
    }

    fn frame(timestamp: Option<u64>) -> FrameScript {
        FrameScript {
            sequence: None,
            timestamp,
            error: false,
            plane_count: 1,
            bytes_used: None,
            data_offset: 0,
        }
    }

    #[test]
    fn a_mapping_works_only_on_the_node_that_made_it() {
        // Two fresh simulations allocate buffer 0 at the same generation.
        let r = lab();
        let open = || {
            let sim = Sim::lab(Timeline::default(), FakeClock::new());
            let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
            assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
            (sim, video)
        };
        let (sim_a, video_a) = open();
        let (_sim_b, video_b) = open();
        let plane = video_a.querybuf(0).expect("querybuf");
        let mapping = video_a.mmap(plane.mem_offset, plane.length).expect("mmap");
        assert_eq!(errno(video_b.copy_mapping(&mapping)), Some(libc::EINVAL));
        // Another node of the same simulation is foreign too.
        let rival = sim_a.open_node(node_bind(&r, &r.ir.video)).expect("video");
        assert_eq!(errno(rival.copy_mapping(&mapping)), Some(libc::EINVAL));
        // The owner copies the plane out, all of it.
        let copy = video_a.copy_mapping(&mapping).expect("copy");
        assert_eq!(copy.len(), plane.length);
        // A foreign unmap leaves the mapping counted on its own queue and
        // hands it back, so its own node can still unmap it.
        let second = video_a.mmap(plane.mem_offset, plane.length).expect("mmap");
        let refused = video_b.munmap(second).expect_err("a foreign unmap");
        assert_eq!(refused.error.raw_os_error(), Some(libc::EINVAL));
        assert_eq!(sim_a.lock().queue.buffers[0].mapped, 2);
        video_a
            .munmap(refused.mapping)
            .expect("its own node unmaps the returned mapping");
        assert_eq!(sim_a.lock().queue.buffers[0].mapped, 1);
        video_a.munmap(mapping).expect("munmap");
        assert_eq!(sim_a.lock().queue.buffers[0].mapped, 0);
    }

    #[test]
    fn a_completion_is_never_serviced_before_the_one_before_it() {
        // ipu3-cio2.c L553-L598: cio2_buffer_done services the ready
        // buffers from bufs_first in ring order with one stamp, so a later
        // completion is never handed to vb2 before an earlier one. A lag
        // lowered between two completions must not let the second overtake
        // the first, nor wake a poll for it before it is serviced.
        let r = lab();
        let clock = FakeClock::new();
        let sim = Sim::lab(Timeline::default(), clock.clone());
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
        assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
        video.qbuf(0).expect("qbuf");
        video.qbuf(1).expect("qbuf");
        video.streamon().expect("streamon");
        sim.interrupt_lag(Duration::from_millis(100));
        let first = sim.lock().queue.next_tick;
        clock
            .advance_to(first)
            .expect("advance to the first completion");
        assert!(!video.poll(Duration::ZERO).expect("poll at the completion"));
        sim.interrupt_lag(Duration::ZERO);
        let serviced = first + Duration::from_millis(100);
        assert!(video.poll(POLL).expect("poll for the second completion"));
        assert_eq!(clock.now(), serviced);
        let a = video.dqbuf().expect("the first frame");
        let b = video.dqbuf().expect("the second frame, serviced with it");
        assert_eq!((a.sequence, b.sequence), (0, 1));
        assert_eq!((a.index, b.index), (0, 1));
        assert_eq!(u128::from(a.timestamp), serviced.as_nanos());
        assert_eq!(u128::from(b.timestamp), serviced.as_nanos());
    }

    #[test]
    fn a_failed_unmap_leaves_the_mapping_counted() {
        // A failed munmap has no effect: the buffer stays mapped once per
        // live mapping, so a retry that succeeds removes that mapping once
        // and the other still reports MAPPED (videobuf2-v4l2.c:575-576).
        let r = lab();
        let sim = Sim::lab(Timeline::default(), FakeClock::new());
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
        assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
        let plane = video.querybuf(0).expect("querybuf");
        let first = video.mmap(plane.mem_offset, plane.length).expect("mmap");
        let second = video.mmap(plane.mem_offset, plane.length).expect("mmap");
        sim.fail_nth(Call::Munmap, 1, FailMode::After, libc::EIO);
        let refused = video.munmap(first).expect_err("the injected failure");
        assert_eq!(refused.error.raw_os_error(), Some(libc::EIO));
        assert_eq!(sim.lock().queue.buffers[0].mapped, 2);
        video.munmap(refused.mapping).expect("the retry");
        assert_eq!(sim.lock().queue.buffers[0].mapped, 1);
        video.qbuf(0).expect("qbuf");
        video.streamon().expect("streamon");
        assert!(video.poll(POLL).expect("poll"));
        let frame = video.dqbuf().expect("dqbuf");
        assert_ne!(frame.flags & V4L2_BUF_FLAG_MAPPED, 0);
        video.munmap(second).expect("munmap");
        video.qbuf(0).expect("qbuf");
        assert!(video.poll(POLL).expect("poll"));
        let frame = video.dqbuf().expect("dqbuf");
        assert_eq!(frame.flags & V4L2_BUF_FLAG_MAPPED, 0);
    }

    #[test]
    fn a_mapping_is_copied_only_while_its_buffer_is_dequeued() {
        let r = lab();
        let clock = FakeClock::new();
        let sim = Sim::lab(Timeline::default(), clock.clone());
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
        assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
        let maps: Vec<Mapping> = (0..2)
            .map(|index| {
                let plane = video.querybuf(index).expect("querybuf");
                video.mmap(plane.mem_offset, plane.length).expect("mmap")
            })
            .collect();
        // vb2 allocates every buffer in the dequeued state.
        video.copy_mapping(&maps[0]).expect("a fresh buffer");
        // Queued: refused, and nothing is read; the other buffer still copies.
        video.qbuf(0).expect("qbuf");
        assert_eq!(errno(video.copy_mapping(&maps[0])), Some(libc::EBUSY));
        video.copy_mapping(&maps[1]).expect("buffer 1 is dequeued");
        // Streaming, and done but not yet dequeued: still refused.
        video.streamon().expect("streamon");
        assert!(video.poll(POLL).expect("poll"));
        assert_eq!(sim.lock().queue.buffers[0].state, BufState::Done);
        assert_eq!(errno(video.copy_mapping(&maps[0])), Some(libc::EBUSY));
        // Dequeued: the copy is the frame the device wrote.
        let frame = video.dqbuf().expect("dqbuf");
        assert_eq!(frame.index, 0);
        let copy = video.copy_mapping(&maps[0]).expect("dequeued");
        assert_eq!(copy, sim.lock().queue.buffers[0].data);
        // Given back by the requeue: refused again.
        video.qbuf(0).expect("requeue");
        assert_eq!(errno(video.copy_mapping(&maps[0])), Some(libc::EBUSY));
        // vb2_core_streamoff returns every buffer to the dequeued state.
        video.streamoff().expect("streamoff");
        video.copy_mapping(&maps[0]).expect("after STREAMOFF");
        for map in maps {
            video.munmap(map).expect("munmap");
        }
    }

    #[test]
    fn fake_reproduces_the_pinned_driver_behaviours() {
        let timeline = Timeline::default();
        let clock = FakeClock::new();
        let sim = Sim::lab(Arc::clone(&timeline), clock.clone());
        let r = lab();
        let media = sim.open_media(media_bind(&r, "cio2")).expect("media");
        let sensor = sim.open_node(node_bind(&r, &r.ir.sensor)).expect("sensor");
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
        let rival = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");

        // ipu3-cio2.c L1095-L1124: cio2_v4l2_s_fmt runs cio2_v4l2_try_fmt,
        // which turns a FourCC missing from `formats` into formats[0]
        // (IPU3_SGRBG10) and sets bytesperline to 64 bytes per 50 pixels.
        let mut f = pix(640, 480, 0x2020_2020);
        video.s_fmt(&mut f).expect("s_fmt");
        assert_eq!(
            (f.pixelformat, f.num_planes, f.field),
            (V4L2_PIX_FMT_IPU3_SGRBG10, 1, V4L2_FIELD_NONE)
        );
        assert_eq!(
            (f.plane_fmt[0].bytesperline, f.plane_fmt[0].sizeimage),
            (832, 832 * 480)
        );
        let mut f = pix(640, 480, V4L2_PIX_FMT_IPU3_Y10);
        video.s_fmt(&mut f).expect("s_fmt");
        assert_eq!(f.pixelformat, V4L2_PIX_FMT_IPU3_Y10);
        let sizeimage = f.plane_fmt[0].sizeimage as usize;

        // v4l2-ctrls-defs.c L1289-L1322: v4l2_ctrl_fill gives
        // V4L2_CID_FLASH_STROBE_OE the boolean type, range 0 to 1, step 1;
        // the backport registers it with default 0.
        let mut q: V4l2QueryCtrl = zeroed();
        q.id = STROBE;
        sensor.queryctrl(&mut q).expect("queryctrl");
        assert_eq!(
            (q.type_, q.minimum, q.maximum, q.step, q.default_value),
            (V4L2_CTRL_TYPE_BOOLEAN, 0, 1, 1, 0)
        );

        // ov7251 backport L1070-L1073: s_ctrl returns before touching the
        // sensor when pm_runtime_get_if_in_use fails, so an idle write
        // changes only the control's cached value.
        sensor.s_ctrl(STROBE, 1).expect("s_ctrl");
        assert_eq!(sim.strobe(), (1, 0));
        assert_eq!(sensor.g_ctrl(STROBE).expect("g_ctrl"), 1);

        // videobuf2-core.c vb2_core_reqbufs, through vb2_ioctl_reqbufs in
        // videobuf2-v4l2.c: a granted count makes the caller the queue's
        // owner, another file gets EBUSY, and REQBUFS(0) clears the owner.
        assert_eq!(video.reqbufs(4).expect("reqbufs"), 4);
        assert_eq!(errno(rival.reqbufs(4)), Some(libc::EBUSY));
        assert_eq!(video.reqbufs(0).expect("reqbufs"), 0);
        assert_eq!(rival.reqbufs(4).expect("reqbufs"), 4);
        assert_eq!(rival.reqbufs(0).expect("reqbufs"), 0);
        assert_eq!(video.reqbufs(4).expect("reqbufs"), 4);

        let mut enable = link(&*media, "ov7251_4-0060", 0, "ipu3-csi2_1", 0, 1);
        media.setup_link(&mut enable).expect("enable the IR link");
        for index in 0..4 {
            let plane = video.querybuf(index).expect("querybuf");
            assert_eq!(plane.length, sizeimage);
        }

        // videobuf2-core.c L2731-L2742 (vb2_core_poll): EPOLLERR at once
        // while the queue does not stream; the clock does not move.
        let before = clock.now();
        assert_eq!(errno(video.poll(POLL)), Some(libc::EIO));
        assert_eq!(clock.now(), before);

        // videobuf2-core.c L2335: vb2_core_streamon calls
        // vb2_start_streaming only once min_queued_buffers (1,
        // ipu3-cio2.c L1567) are queued, so with none queued the sensor's
        // s_stream(1) (ipu3-cio2.c L1008-L1017) has not run: the sensor
        // idles, its pads are not busy and a strobe write stays cached.
        video.streamon().expect("streamon");
        assert!(!sim.streaming());
        assert_eq!(sim.strobe(), (1, 0));
        let mut off = link(&*media, "ov7251_4-0060", 0, "ipu3-csi2_1", 0, 0);
        media
            .setup_link(&mut off)
            .expect("pads not busy before the start");
        media
            .setup_link(&mut enable)
            .expect("enable the IR link again");
        sensor.s_ctrl(STROBE, 0).expect("idle write");
        assert_eq!(sim.strobe(), (0, 0));
        sensor.s_ctrl(STROBE, 1).expect("idle write");
        assert_eq!(sim.strobe(), (1, 0));
        // videobuf2-core.c L2740-L2742: EPOLLERR too while no QBUF came
        // after STREAMON.
        assert_eq!(errno(video.poll(POLL)), Some(libc::EIO));
        assert_eq!(clock.now(), before);

        // ov7251 backport L1371-L1428: s_stream(1) runs
        // __v4l2_ctrl_handler_setup before MODE_SELECT_STREAMING, so the
        // cached strobe reaches the sensor as the stream starts, here at
        // the first QBUF (videobuf2-core.c L1955-L1957).
        video.qbuf(0).expect("qbuf");
        assert!(sim.streaming());
        assert_eq!(sim.strobe(), (1, 1));
        video.qbuf(1).expect("qbuf");

        // videobuf2-core.c vb2_core_reqbufs L879: EBUSY while streaming.
        assert_eq!(errno(video.reqbufs(2)), Some(libc::EBUSY));

        // ipu3-cio2.c L1095-L1124: cio2_v4l2_s_fmt never checks
        // vb2_is_busy, so S_FMT succeeds while the queue streams.
        let mut again = pix(640, 480, V4L2_PIX_FMT_IPU3_Y10);
        video.s_fmt(&mut again).expect("s_fmt while streaming");

        // mc-entity.c L1311-L1354: an IMMUTABLE link refuses any change and
        // accepts its own flags; an unchanged request returns 0 before the
        // busy check; a change on a streaming pad is EBUSY.
        let mut immutable = link(&*media, "ipu3-csi2_1", 1, "ipu3-cio2_1", 0, 0x2);
        assert_eq!(errno(media.setup_link(&mut immutable)), Some(libc::EINVAL));
        let mut same = link(&*media, "ipu3-csi2_1", 1, "ipu3-cio2_1", 0, 0x3);
        media
            .setup_link(&mut same)
            .expect("unchanged immutable link");
        let mut unchanged = link(&*media, "ov7251_4-0060", 0, "ipu3-csi2_1", 0, 1);
        media.setup_link(&mut unchanged).expect("unchanged link");
        let mut busy = link(&*media, "ov7251_4-0060", 0, "ipu3-csi2_1", 0, 0);
        assert_eq!(errno(media.setup_link(&mut busy)), Some(libc::EBUSY));
        assert_eq!(link_flags(&*media, "ov7251_4-0060", 0), 1);

        // ipu3-cio2.c L553-L600: cio2_buffer_done stamps every buffer one
        // interrupt completes with the same ktime_get_ns() and a rising
        // sequence, and the payload is sizeimage (set in cio2_vb2_buf_queue).
        let shared = 5_000_000_000;
        sim.frames(vec![frame(Some(shared)), frame(Some(shared))]);
        assert!(video.poll(POLL).expect("poll"));
        let first = video.dqbuf().expect("dqbuf");
        assert!(video.poll(POLL).expect("poll"));
        let second = video.dqbuf().expect("dqbuf");
        assert_eq!((first.timestamp, second.timestamp), (shared, shared));
        assert!(second.sequence > first.sequence);
        video.qbuf(first.index).expect("qbuf");
        assert!(video.poll(POLL).expect("poll"));
        let normal = video.dqbuf().expect("dqbuf");
        // videobuf2-v4l2.c L539-L576 and L845-L850: a dequeued buffer
        // carries the queue's timestamp flags (monotonic, ipu3-cio2.c
        // L1566, source end of frame), MAPPED only while mapped (none is
        // here), and neither DONE, which vb2_ioctl_dqbuf clears, nor QUEUED.
        for done in [&first, &second, &normal] {
            assert_eq!(done.bytes_used, sizeimage);
            assert_eq!((done.plane_count, done.data_offset), (1, 0));
            assert_eq!(done.flags, V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC);
            assert_eq!(done.flags & (V4L2_BUF_FLAG_DONE | V4L2_BUF_FLAG_QUEUED), 0);
        }

        // The disarm while streaming reaches the sensor; STREAMOFF then
        // writes no strobe (ov7251 backport L1371-L1428, the else branch).
        sensor.s_ctrl(STROBE, 0).expect("disarm");
        assert_eq!(sim.strobe(), (0, 0));
        video.streamoff().expect("streamoff");
        assert!(!sim.streaming());
        assert_eq!(sim.strobe(), (0, 0));

        // ipu3-cio2.c L1000: cio2_vb2_start_streaming resets the sequence
        // to 0 for each stream, and L595 advances it for a frame that found
        // no buffer, so a starved queue leaves a gap.
        video.qbuf(0).expect("qbuf");
        video.streamon().expect("second burst");
        assert!(video.poll(POLL).expect("poll"));
        assert_eq!(video.dqbuf().expect("dqbuf").sequence, 0);
        assert!(!video.poll(POLL).expect("starved poll"));
        video.qbuf(0).expect("qbuf");
        assert!(video.poll(POLL).expect("poll"));
        assert_eq!(video.dqbuf().expect("dqbuf").sequence, 4);

        // ipu3-cio2.c L558, L586 and L593, videobuf2-core.c L1207:
        // cio2_buffer_done takes the stamp when it services the interrupt
        // and only then hands the buffer to vb2, whose done list a poll
        // reads. A frame whose interrupt is serviced late is not pollable
        // before that service and carries its time as the stamp.
        let lag = Duration::from_millis(50);
        sim.interrupt_lag(lag);
        video.qbuf(0).expect("qbuf");
        let filled = sim.lock().queue.next_tick;
        clock.advance_to(filled).expect("advance to the completion");
        assert!(!video.poll(Duration::ZERO).expect("poll at the completion"));
        assert!(video.poll(POLL).expect("poll"));
        assert_eq!(clock.now(), filled + lag);
        let serviced = video.dqbuf().expect("dqbuf");
        assert_eq!(u128::from(serviced.timestamp), (filled + lag).as_nanos());
        video.streamoff().expect("streamoff");
        assert_eq!(video.reqbufs(0).expect("reqbufs"), 0);
        let mut restore = link(&*media, "ov7251_4-0060", 0, "ipu3-csi2_1", 0, 0);
        media.setup_link(&mut restore).expect("restore the IR link");
        assert_eq!(link_flags(&*media, "ov7251_4-0060", 0), 0);

        let log = lines(&timeline);
        for line in [
            "dev queryctrl 0x9c090e",
            "dev s-ctrl 0x9c090e 1",
            "dev g-ctrl 0x9c090e",
            "dev reqbufs 4",
            "dev reqbufs 0",
            "dev setup-link 0x1",
            "dev querybuf 3",
            "dev qbuf 1",
            "dev streamon",
            "dev poll ready",
            "dev streamoff",
            "dev s-fmt",
        ] {
            assert!(log.iter().any(|l| l == line), "{line} in {log:?}");
        }
        assert!(log
            .iter()
            .any(|l| l == &format!("dev dqbuf {}", first.sequence)));
        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }

    #[test]
    fn misuse_leaves_the_strobe_armed_after_streamoff() {
        let timeline = Timeline::default();
        let sim = Sim::lab(Arc::clone(&timeline), FakeClock::new());
        let r = lab();
        let sensor = sim.open_node(node_bind(&r, &r.ir.sensor)).expect("sensor");
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");

        sensor.s_ctrl(STROBE, 1).expect("arm while idle");
        assert_eq!(sim.strobe(), (1, 0));
        assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
        video.qbuf(0).expect("qbuf");
        video.streamon().expect("streamon");
        assert_eq!(sim.strobe(), (1, 1));
        assert!(!sim.armed_outside_stream());

        video.streamoff().expect("streamoff without disarming");
        assert!(!sim.streaming());
        assert_eq!(sim.strobe(), (1, 1));
        assert_eq!(sensor.g_ctrl(STROBE).expect("g_ctrl"), 1);
        assert!(sim.armed_outside_stream());

        let log = lines(&timeline);
        let tail: Vec<&str> = log.iter().map(String::as_str).collect();
        assert_eq!(
            tail,
            [
                "dev s-ctrl 0x9c090e 1",
                "dev reqbufs 2",
                "dev qbuf 0",
                "dev streamon",
                "dev streamoff",
                "dev g-ctrl 0x9c090e",
            ]
        );
    }

    #[test]
    fn fake_knobs_shape_the_calls_that_follow() {
        let timeline = Timeline::default();
        let clock = FakeClock::new();
        let sim = Sim::lab(Arc::clone(&timeline), clock.clone());
        let r = lab();
        let media = sim.open_media(media_bind(&r, "cio2")).expect("media");
        let sensor = sim.open_node(node_bind(&r, &r.ir.sensor)).expect("sensor");
        let receiver = sim.open_node(node_bind(&r, &r.ir.csi2)).expect("csi2");
        let video = sim.open_node(node_bind(&r, &r.ir.video)).expect("video");
        assert_eq!(
            errno(sim.open_node(node_bind(&r, &r.front.sensor))),
            Some(libc::ENODEV)
        );

        // Node kinds: a subdevice answers no video ioctl, a media node no
        // subdevice ioctl.
        let mut cap: V4l2Capability = zeroed();
        assert_eq!(errno(receiver.querycap(&mut cap)), Some(libc::ENOTTY));
        assert_eq!(errno(media.g_ctrl(STROBE)), Some(libc::ENOTTY));
        assert_eq!(errno(receiver.g_ctrl(STROBE)), Some(libc::ENOTTY));
        video.querycap(&mut cap).expect("querycap");
        assert_eq!(
            cap.device_caps,
            V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING
        );

        // Subdevice formats: the sensor has one 640x480 Y10 mode, and the
        // receiver propagates its sink format to its source pad.
        let mut fmt: V4l2MbusFramefmt = zeroed();
        fmt.width = 1280;
        fmt.height = 960;
        fmt.code = MEDIA_BUS_FMT_Y10_1X10;
        sensor
            .subdev_s_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut fmt)
            .expect("sensor format");
        assert_eq!((fmt.width, fmt.height, fmt.code), (640, 480, 0x200a));
        receiver
            .subdev_s_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut fmt)
            .expect("receiver format");
        let mut source: V4l2MbusFramefmt = zeroed();
        receiver
            .subdev_g_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 1, &mut source)
            .expect("receiver source format");
        assert_eq!(
            (source.width, source.height, source.code),
            (640, 480, 0x200a)
        );

        // preset_strobe sets only the cached value; strobe_readback answers
        // the next strobe reads before the cache.
        sim.preset_strobe(1);
        assert_eq!(sim.strobe(), (1, 0));
        sim.strobe_readback(vec![0, 1]);
        let reads: Vec<i32> = (0..3)
            .map(|_| sensor.g_ctrl(STROBE).expect("g_ctrl"))
            .collect();
        assert_eq!(reads, [0, 1, 1]);
        sensor.s_ctrl(STROBE, 0).expect("idle disarm");
        assert_eq!(sim.strobe(), (0, 0));

        // fail_nth: Before fails without the effect, After after it.
        sim.fail_nth(Call::SCtrl, 2, FailMode::Before, libc::EIO);
        sim.fail_nth(Call::SCtrl, 3, FailMode::After, libc::EIO);
        assert_eq!(errno(sensor.s_ctrl(STROBE, 1)), Some(libc::EIO));
        assert_eq!(sim.strobe(), (0, 0));
        assert_eq!(errno(sensor.s_ctrl(STROBE, 1)), Some(libc::EIO));
        assert_eq!(sim.strobe(), (1, 0));
        sensor.s_ctrl(STROBE, 0).expect("idle disarm");

        // watch_journal: the strobe write of 1 reports whether an arm
        // record is present.
        let case = CaseDir::new();
        sim.watch_journal(case.to_path_buf());
        sensor.s_ctrl(STROBE, 1).expect("arm");
        std::fs::write(case.join("arm.1"), "arm v1\n").expect("arm record");
        sensor.s_ctrl(STROBE, 1).expect("arm");
        sensor.s_ctrl(STROBE, 0).expect("disarm");

        // mutate_link changes the flags another process would see.
        sim.mutate_link("ov7251_4-0060", 0, 1);
        assert_eq!(link_flags(&*media, "ov7251_4-0060", 0), 1);
        sim.mutate_link("ov7251_4-0060", 0, 0);
        assert_eq!(link_flags(&*media, "ov7251_4-0060", 0), 0);

        // substitute_format overrides the FourCC S_FMT returns, and
        // drift_format_before_streamon changes the format STREAMON uses.
        sim.substitute_format(V4L2_PIX_FMT_IPU3_SGRBG10);
        let mut f = pix(640, 480, V4L2_PIX_FMT_IPU3_Y10);
        video.s_fmt(&mut f).expect("s_fmt");
        assert_eq!(f.pixelformat, V4L2_PIX_FMT_IPU3_SGRBG10);
        sim.drift_format_before_streamon();
        assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
        let plane = video.querybuf(1).expect("querybuf");
        let mapping = video.mmap(plane.mem_offset, plane.length).expect("mmap");
        assert_eq!(mapping.length(), plane.length);
        video.qbuf(0).expect("qbuf");
        video.qbuf(1).expect("qbuf");
        video.streamon().expect("streamon");
        let mut drifted = pix(0, 0, 0);
        video.g_fmt(&mut drifted).expect("g_fmt");
        assert_ne!(
            (
                drifted.width,
                drifted.height,
                drifted.plane_fmt[0].sizeimage
            ),
            (f.width, f.height, f.plane_fmt[0].sizeimage)
        );

        // frames: a scripted frame reports its fields as written and, as an
        // errored buffer, ERROR beside the dequeue flags; the next one is
        // normal again, 33 ms later, and mapped.
        sim.frames(vec![FrameScript {
            sequence: Some(7),
            timestamp: None,
            error: true,
            plane_count: 2,
            bytes_used: Some(5),
            data_offset: 3,
        }]);
        let start = clock.now();
        assert!(video.poll(POLL).expect("poll"));
        assert_eq!(clock.now() - start, Duration::from_millis(33));
        let scripted = video.dqbuf().expect("dqbuf");
        assert_eq!(
            (
                scripted.sequence,
                scripted.flags,
                scripted.plane_count,
                scripted.bytes_used,
                scripted.data_offset,
            ),
            (7, V4L2_BUF_FLAG_ERROR | DEQUEUED_FLAGS, 2, 5, 3)
        );
        assert_eq!(scripted.timestamp, 33_000_000);
        assert!(video.poll(POLL).expect("poll"));
        let normal = video.dqbuf().expect("dqbuf");
        assert_eq!(normal.index, 1);
        assert_eq!(normal.timestamp, 66_000_000);
        assert_eq!(normal.flags, DEQUEUED_FLAGS | V4L2_BUF_FLAG_MAPPED);
        let copy = video.copy_mapping(&mapping).expect("copy_mapping");
        assert_eq!(copy.len(), plane.length);
        video.munmap(mapping).expect("munmap");

        // An empty queue times out after the whole timeout.
        let before = clock.now();
        assert!(!video.poll(POLL).expect("poll"));
        assert_eq!(clock.now() - before, POLL);
        assert_eq!(errno(video.dqbuf()), Some(libc::EAGAIN));

        // Closing the owning video node releases the queue and stops the
        // stream, as vb2_fop_release does.
        assert!(sim.streaming());
        drop(video);
        assert!(!sim.streaming());

        let log = lines(&timeline);
        for line in [
            "dev querycap",
            "dev subdev-s-fmt ov7251_4-0060 0",
            "dev subdev-s-fmt ipu3-csi2_1 0",
            "dev subdev-g-fmt ipu3-csi2_1 1",
            "dev s-ctrl 0x9c090e 1 arm-record-present=false",
            "dev s-ctrl 0x9c090e 1 arm-record-present=true",
            "dev s-ctrl 0x9c090e 0",
            "dev mmap 1",
            "dev munmap 1",
            "dev dqbuf 7",
            "dev poll timeout",
            "dev dqbuf error",
            "dev g-fmt",
            "dev close ipu3-cio2_1",
        ] {
            assert!(log.iter().any(|l| l == line), "{line} in {log:?}");
        }
        drop((sensor, receiver, media));
        let log = lines(&timeline);
        assert!(log.iter().any(|l| l == "dev close ov7251_4-0060"));
        assert!(log.iter().any(|l| l == "dev close cio2"));
        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }
}

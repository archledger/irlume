// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Steps 1 to 5 of the IR phase: read the topology and bind the nodes,
//! preflight the controls, write the undo record, enable the link and set
//! the sensor, receiver and video formats with the exposure and gain.
//!
//! Each fault takes the matching row of the IR fault policy. Until the link
//! is enabled nothing has changed, so a fault refuses, except a strobe that
//! reads 1 or an undo record that cannot be written, which hold. A format
//! fault restores the link, reads it back and removes the undo record; a
//! failed cleanup write holds.

use std::io;

use super::{FaultOutcome, IrFault, IrPhase, IrSpec, IrStep, Observed, PhaseIo};
use crate::dev::{zeroed, NodeFactory, NodeIo};
use crate::ip3y::Geometry;
use crate::journal::{FormatState, LinkState, UndoRecord, VideoState};
use crate::reservation::BindNode;
use crate::topology::{devnode, label, read_graph, read_topology, Topology};
use crate::uapi::{
    MediaLinkDesc, MediaV2Link, V4l2Capability, V4l2MbusFramefmt, V4l2PixFormatMplane,
    V4l2QueryCtrl, MEDIA_INTF_T_V4L_SUBDEV, MEDIA_INTF_T_V4L_VIDEO, MEDIA_LNK_FL_DATA_LINK,
    MEDIA_LNK_FL_ENABLED, MEDIA_LNK_FL_IMMUTABLE, MEDIA_LNK_FL_LINK_TYPE, V4L2_CAP_DEVICE_CAPS,
    V4L2_CAP_STREAMING, V4L2_CAP_VIDEO_CAPTURE_MPLANE, V4L2_CID_ANALOGUE_GAIN, V4L2_CID_EXPOSURE,
    V4L2_CID_FLASH_STROBE_OE, V4L2_CID_GAIN, V4L2_CTRL_TYPE_BOOLEAN, V4L2_CTRL_TYPE_INTEGER,
    V4L2_FIELD_NONE, V4L2_PIX_FMT_IPU3_Y10, V4L2_SUBDEV_FORMAT_ACTIVE,
};

/// The gain controls in the order they are tried: the reporter's backport
/// registers the first, mainline OV7251 the second.
const GAINS: [u32; 2] = [V4L2_CID_ANALOGUE_GAIN, V4L2_CID_GAIN];

/// Why a step stopped. [`IrPhase::bind`] turns it into an [`IrFault`],
/// parking the nodes on a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stop {
    pub(super) step: IrStep,
    pub(super) errno: Option<i32>,
    pub(super) outcome: FaultOutcome,
}

impl Stop {
    pub(super) fn refused(step: IrStep, errno: Option<i32>) -> Stop {
        Stop {
            step,
            errno,
            outcome: FaultOutcome::Refused,
        }
    }

    pub(super) fn held(step: IrStep, errno: Option<i32>) -> Stop {
        Stop {
            step,
            errno,
            outcome: FaultOutcome::Held,
        }
    }
}

pub(super) fn errno(error: &io::Error) -> Option<i32> {
    error.raw_os_error()
}

/// A refusal at `step` for a failed call.
pub(super) fn refuse(step: IrStep) -> impl Fn(io::Error) -> Stop {
    move |error| Stop::refused(step, errno(&error))
}

/// The id of pad `index` of `entity`.
fn pad_id(top: &Topology, entity: u32, index: u32) -> Option<u32> {
    top.pads
        .iter()
        .find(|p| p.entity_id == entity && p.index == index)
        .map(|p| p.id)
}

/// The data link from pad `source` to pad `sink`, each an entity id and a
/// pad index.
fn data_link(top: &Topology, source: (u32, u32), sink: (u32, u32)) -> Option<&MediaV2Link> {
    let from = pad_id(top, source.0, source.1)?;
    let to = pad_id(top, sink.0, sink.1)?;
    top.links.iter().find(|l| {
        l.flags & MEDIA_LNK_FL_LINK_TYPE == MEDIA_LNK_FL_DATA_LINK
            && l.source_id == from
            && l.sink_id == to
    })
}

/// The route's two data links as the graph reports them.
struct Route {
    /// The sensor's pad 0 to the receiver's pad 0, the link the phase
    /// enables.
    link: LinkState,
    link_id: u32,
    /// The flags of the receiver's pad 1 to the video node's pad 0.
    out_flags: u32,
}

/// The route of `spec` in `top`: each bound id names its entity, and the
/// sensor, receiver and video node are linked in that order.
fn route(top: &Topology, spec: &IrSpec) -> Option<Route> {
    let named = |n: &BindNode| {
        top.entities
            .iter()
            .any(|e| e.id == n.entity_id && label(&e.name).as_deref() == Some(n.entity.as_str()))
    };
    if !(named(&spec.sensor) && named(&spec.csi2) && named(&spec.video)) {
        return None;
    }
    let (sensor, csi2, video) = (
        spec.sensor.entity_id,
        spec.csi2.entity_id,
        spec.video.entity_id,
    );
    let into = data_link(top, (sensor, 0), (csi2, 0))?;
    let out = data_link(top, (csi2, 1), (video, 0))?;
    Some(Route {
        link: LinkState {
            source: sensor,
            source_pad: 0,
            sink: csi2,
            sink_pad: 0,
            flags: into.flags,
        },
        link_id: into.id,
        out_flags: out.flags,
    })
}

/// The binding rules of design step 1 that the graph alone decides: each
/// node's devnode is the one its `bind-node` record names, the sensor link
/// is mutable, and the receiver-to-CIO2 link is enabled and immutable.
fn bound(top: &Topology, spec: &IrSpec, route: &Route) -> bool {
    let devnode_is =
        |n: &BindNode, kind: u32| devnode(top, n.entity_id) == Some((n.major, n.minor, kind));
    let fixed = MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE;
    devnode_is(&spec.sensor, MEDIA_INTF_T_V4L_SUBDEV)
        && devnode_is(&spec.csi2, MEDIA_INTF_T_V4L_SUBDEV)
        && devnode_is(&spec.video, MEDIA_INTF_T_V4L_VIDEO)
        && route.link.flags & MEDIA_LNK_FL_IMMUTABLE == 0
        && route.out_flags & fixed == fixed
}

/// The flags of link `id`, read with [`read_graph`]: no
/// `MEDIA_IOC_DEVICE_INFO` call. The read must report topology `version`,
/// the one the phase reserved, since an id of another version may name
/// another link.
///
/// # Errors
///
/// The [`read_graph`] error; `InvalidData` for a topology of another
/// version, or a graph without the link.
pub(super) fn link_flags(media: &dyn NodeIo, id: u32, version: u64) -> io::Result<u32> {
    let top = read_graph(media)?;
    if top.version != version {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the media topology changed: its version is not the reserved one",
        ));
    }
    top.links
        .iter()
        .find(|l| l.id == id)
        .map(|l| l.flags)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the IR link is gone"))
}

/// Whether a subdevice format is `code` at `geometry`.
fn mbus_is(f: &V4l2MbusFramefmt, code: u32, geometry: Geometry) -> bool {
    (f.code, f.width, f.height) == (code, geometry.width(), geometry.height())
}

/// Whether a capture format is one-plane `ip3y` at `geometry` with the
/// driver's line length and image size.
pub(super) fn video_is(f: &V4l2PixFormatMplane, geometry: Geometry) -> bool {
    let plane = &f.plane_fmt[0];
    f.pixelformat == V4L2_PIX_FMT_IPU3_Y10
        && f.num_planes == 1
        && (f.width, f.height) == (geometry.width(), geometry.height())
        && plane.bytesperline as usize == geometry.bytes_per_line()
        && plane.sizeimage as usize == geometry.size_image()
}

fn format_state(f: &V4l2MbusFramefmt) -> FormatState {
    FormatState {
        code: f.code,
        width: f.width,
        height: f.height,
    }
}

/// Whether `value` falls within the queried integer control's `[minimum, maximum]`
/// range. Non-integer controls or inverted bounds fail closed.
fn control_in_bounds(q: &V4l2QueryCtrl, value: i32) -> bool {
    q.type_ == V4L2_CTRL_TYPE_INTEGER
        && q.minimum <= q.maximum
        && value >= q.minimum
        && value <= q.maximum
}

impl IrPhase {
    /// Steps 1 to 5 of design section 4: reads the topology, which must
    /// report the version the spec reserved, binds the sensor, receiver
    /// and video nodes, preflights the strobe, exposure
    /// and gain controls, writes `undo.<ordinal>`, enables the sensor link,
    /// then sets the sensor's ACTIVE format, the receiver's sink format,
    /// reads back the receiver's source pad, writes the exposure and gain,
    /// and sets and reads back the video format. No buffer is requested.
    ///
    /// # Errors
    ///
    /// An [`IrFault`] with the outcome of the IR fault policy's row for
    /// its step: a refusal at [`IrStep::Topology`], before any node is
    /// opened, for a topology of another version than
    /// [`IrSpec::topology_version`]. A fault of the exposure or gain write is a
    /// [`IrStep::SensorFormat`] fault. On a hold, [`IrFault::parked`] holds
    /// the three nodes; on a refusal they are closed.
    pub fn bind(
        spec: &IrSpec,
        io: &mut PhaseIo<'_>,
        factory: &dyn NodeFactory,
    ) -> Result<IrPhase, IrFault> {
        let into_fault = |stop: Stop| IrFault {
            step: stop.step,
            errno: stop.errno,
            outcome: stop.outcome,
            parked: None,
            armed: false,
            observed: Observed::default(),
        };
        let top = read_topology(io.media)
            .map_err(|e| into_fault(Stop::refused(IrStep::Topology, errno(&e))))?;
        // Ids of another topology version may name other objects.
        if top.version != spec.topology_version {
            return Err(into_fault(Stop::refused(IrStep::Topology, None)));
        }
        let route =
            route(&top, spec).ok_or_else(|| into_fault(Stop::refused(IrStep::Topology, None)))?;
        if !bound(&top, spec, &route) {
            return Err(into_fault(Stop::refused(IrStep::Bind, None)));
        }
        let open = |n: &BindNode| {
            factory
                .open_node(n)
                .map_err(|e| into_fault(Stop::refused(IrStep::Bind, errno(&e))))
        };
        let sensor = open(&spec.sensor)?;
        let csi2 = open(&spec.csi2)?;
        let video = open(&spec.video)?;
        let mut phase = IrPhase {
            sensor,
            csi2,
            video,
            link: route.link,
            link_id: route.link_id,
            version: spec.topology_version,
            ordinal: spec.ordinal,
            geometry: spec.geometry,
            link_restored: false,
        };
        match phase.configure(spec, io) {
            Ok(()) => Ok(phase),
            Err(stop) => {
                let mut fault = into_fault(stop);
                if stop.outcome == FaultOutcome::Held {
                    fault.parked = Some(phase.park());
                }
                Err(fault)
            }
        }
    }

    fn configure(&mut self, spec: &IrSpec, io: &PhaseIo<'_>) -> Result<(), Stop> {
        self.check_caps()?;
        let gain = self.preflight(spec)?;
        self.write_undo(io)?;
        self.enable_link(io)?;
        if let Err(stop) = self.set_formats(spec, gain) {
            // A completed restore leaves the format fault's refusal; a
            // failed one holds at the restore's own step.
            return Err(match self.restore_link(io) {
                Ok(()) => stop,
                Err(failed) => failed,
            });
        }
        Ok(())
    }

    /// The video node is a multi-planar streaming capture node.
    fn check_caps(&self) -> Result<(), Stop> {
        let mut cap: V4l2Capability = zeroed();
        self.video
            .querycap(&mut cap)
            .map_err(refuse(IrStep::Bind))?;
        let caps = if cap.capabilities & V4L2_CAP_DEVICE_CAPS != 0 {
            cap.device_caps
        } else {
            cap.capabilities
        };
        let wanted = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING;
        if caps & wanted != wanted {
            return Err(Stop::refused(IrStep::Bind, None));
        }
        Ok(())
    }

    /// Design step 2: the strobe is a boolean from 0 to 1 with default 0
    /// and reads 0, the exposure control exists and accepts `spec.exposure`,
    /// and the gain control is the first of [`GAINS`] that exists and
    /// accepts `spec.gain`, which is returned. Once the
    /// strobe control answers its query, its value is read before its shape
    /// is judged: any value other than 0 holds, whatever the shape, because
    /// a refusal lets the operation restore and release while the strobe
    /// may be on. A failed query or read refuses, and so does a misshaped
    /// control that reads 0 or an exposure or gain value outside the queried
    /// `[minimum, maximum]` range.
    fn preflight(&self, spec: &IrSpec) -> Result<u32, Stop> {
        let step = IrStep::ControlPreflight;
        let query = |id: u32| {
            let mut q: V4l2QueryCtrl = zeroed();
            q.id = id;
            self.sensor.queryctrl(&mut q).map(|()| q)
        };
        let strobe = query(V4L2_CID_FLASH_STROBE_OE).map_err(refuse(step))?;
        let value = self
            .sensor
            .g_ctrl(V4L2_CID_FLASH_STROBE_OE)
            .map_err(refuse(step))?;
        if value != 0 {
            return Err(Stop::held(step, None));
        }
        let shaped = strobe.type_ == V4L2_CTRL_TYPE_BOOLEAN
            && strobe.minimum == 0
            && strobe.maximum == 1
            && strobe.default_value == 0;
        if !shaped {
            return Err(Stop::refused(step, None));
        }
        let exposure = query(V4L2_CID_EXPOSURE).map_err(refuse(step))?;
        if !control_in_bounds(&exposure, spec.exposure) {
            return Err(Stop::refused(step, None));
        }
        let mut missing = None;
        let mut out_of_bounds = false;
        for id in GAINS {
            match query(id) {
                Ok(gain) => {
                    if control_in_bounds(&gain, spec.gain) {
                        return Ok(id);
                    }
                    out_of_bounds = true;
                }
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => missing = errno(&e),
                Err(e) => return Err(Stop::refused(step, errno(&e))),
            }
        }
        Err(Stop::refused(
            step,
            if out_of_bounds { None } else { missing },
        ))
    }

    /// Design step 3: reads the prior formats and writes and syncs the undo
    /// record. Any fault holds.
    fn write_undo(&self, io: &PhaseIo<'_>) -> Result<(), Stop> {
        let hold = |e: io::Error| Stop::held(IrStep::UndoRecord, errno(&e));
        let mut sensor: V4l2MbusFramefmt = zeroed();
        self.sensor
            .subdev_g_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut sensor)
            .map_err(hold)?;
        let mut receiver: V4l2MbusFramefmt = zeroed();
        self.csi2
            .subdev_g_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut receiver)
            .map_err(hold)?;
        let mut video: V4l2PixFormatMplane = zeroed();
        self.video.g_fmt(&mut video).map_err(hold)?;
        let record = UndoRecord {
            link: self.link,
            sensor: format_state(&sensor),
            receiver: format_state(&receiver),
            video: VideoState {
                fourcc: video.pixelformat,
                width: video.width,
                height: video.height,
                bytes_per_line: video.plane_fmt[0].bytesperline,
                size_image: video.plane_fmt[0].sizeimage,
            },
            strobe: 0,
        };
        io.journal
            .write_undo(io.nonce, self.ordinal, &record)
            .map_err(hold)
    }

    /// `MEDIA_IOC_SETUP_LINK` of the sensor link with `flags`.
    fn setup(&self, io: &PhaseIo<'_>, flags: u32) -> io::Result<()> {
        let pad = |index: u32| {
            u16::try_from(index).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
        };
        let mut desc: MediaLinkDesc = zeroed();
        desc.source.entity = self.link.source;
        desc.source.index = pad(self.link.source_pad)?;
        desc.sink.entity = self.link.sink;
        desc.sink.index = pad(self.link.sink_pad)?;
        desc.flags = flags;
        io.media.setup_link(&mut desc)
    }

    /// Design step 4, the link: enables it and reads it back. On a fault
    /// the link is read again: still the prior flags refuses after removing
    /// the undo record, anything else holds, a readback of another topology
    /// version among it. A failed removal holds at
    /// `ClearUndo`, the cleanup's step.
    fn enable_link(&self, io: &PhaseIo<'_>) -> Result<(), Stop> {
        let step = IrStep::EnableLink;
        let enabled = self.link.flags | MEDIA_LNK_FL_ENABLED;
        let result = self.setup(io, enabled);
        match (result, link_flags(io.media, self.link_id, self.version)) {
            (Ok(()), Ok(flags)) if flags == enabled => Ok(()),
            (result, Ok(flags)) if flags == self.link.flags => {
                io.journal
                    .clear_undo(self.ordinal)
                    .map_err(|e| Stop::held(IrStep::ClearUndo, errno(&e)))?;
                Err(Stop::refused(step, result.err().as_ref().and_then(errno)))
            }
            (Err(e), _) => Err(Stop::held(step, errno(&e))),
            (Ok(()), Err(e)) => Err(Stop::held(step, errno(&e))),
            (Ok(()), Ok(_)) => Err(Stop::held(step, None)),
        }
    }

    /// Design steps 4 and 5, the formats: the sensor's ACTIVE format, the
    /// receiver's sink format and its source pad read back, then the
    /// exposure and gain, which the sensor's format change resets, then the
    /// video format, set and read back.
    fn set_formats(&self, spec: &IrSpec, gain: u32) -> Result<(), Stop> {
        let geometry = spec.geometry;
        let step = IrStep::SensorFormat;
        let mut sensor: V4l2MbusFramefmt = zeroed();
        sensor.width = geometry.width();
        sensor.height = geometry.height();
        sensor.code = spec.code;
        sensor.field = V4L2_FIELD_NONE;
        self.sensor
            .subdev_s_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut sensor)
            .map_err(refuse(step))?;
        if !mbus_is(&sensor, spec.code, geometry) {
            return Err(Stop::refused(step, None));
        }

        let step = IrStep::ReceiverFormat;
        let mut sink = sensor;
        self.csi2
            .subdev_s_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 0, &mut sink)
            .map_err(refuse(step))?;
        let mut source: V4l2MbusFramefmt = zeroed();
        self.csi2
            .subdev_g_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, 1, &mut source)
            .map_err(refuse(step))?;
        if !(mbus_is(&sink, spec.code, geometry) && mbus_is(&source, spec.code, geometry)) {
            return Err(Stop::refused(step, None));
        }

        let step = IrStep::SensorFormat;
        self.sensor
            .s_ctrl(V4L2_CID_EXPOSURE, spec.exposure)
            .map_err(refuse(step))?;
        self.sensor.s_ctrl(gain, spec.gain).map_err(refuse(step))?;

        let step = IrStep::VideoFormat;
        let mut video: V4l2PixFormatMplane = zeroed();
        self.video.g_fmt(&mut video).map_err(refuse(step))?;
        video.width = geometry.width();
        video.height = geometry.height();
        video.pixelformat = V4L2_PIX_FMT_IPU3_Y10;
        video.field = V4L2_FIELD_NONE;
        video.num_planes = 1;
        self.video.s_fmt(&mut video).map_err(refuse(step))?;
        if !video_is(&video, geometry) {
            return Err(Stop::refused(step, None));
        }
        let mut back: V4l2PixFormatMplane = zeroed();
        self.video.g_fmt(&mut back).map_err(refuse(step))?;
        if !video_is(&back, geometry) {
            return Err(Stop::refused(step, None));
        }
        Ok(())
    }

    /// The cleanup of a refusal before any stream: reads the topology,
    /// which must still report the reserved version, then
    /// [`IrPhase::put_link_back`]. `Err` is a hold at the failed call's own
    /// step: `RestoreLink` for the read (errno `None` for another version),
    /// else as [`IrPhase::put_link_back`] says.
    pub(super) fn restore_link(&mut self, io: &PhaseIo<'_>) -> Result<(), Stop> {
        link_flags(io.media, self.link_id, self.version)
            .map_err(|e| Stop::held(IrStep::RestoreLink, errno(&e)))?;
        self.put_link_back(io)
    }

    /// Restores the sensor link to its prior flags, reads it back, removes
    /// the undo record and notes that the link is restored. The caller has
    /// just read the topology at the reserved version: [`IrPhase::restore_link`]
    /// and `finish` do. `Err` is a hold at the failed call's own step:
    /// `RestoreLink` for `MEDIA_IOC_SETUP_LINK` or its readback (errno
    /// `None` for a readback that differs or reports another version),
    /// `ClearUndo` for the journal's removal of the undo record.
    pub(super) fn put_link_back(&mut self, io: &PhaseIo<'_>) -> Result<(), Stop> {
        let restore = |e: io::Error| Stop::held(IrStep::RestoreLink, errno(&e));
        self.setup(io, self.link.flags).map_err(restore)?;
        let flags = link_flags(io.media, self.link_id, self.version).map_err(restore)?;
        if flags != self.link.flags {
            return Err(Stop::held(IrStep::RestoreLink, None));
        }
        io.journal
            .clear_undo(self.ordinal)
            .map_err(|e| Stop::held(IrStep::ClearUndo, errno(&e)))?;
        self.link_restored = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::dev::fake::{Call, FailMode, Sim};
    use crate::dev::{NodeFactory, NodeIo};
    use crate::ip3y::Geometry;
    use crate::ir::{FaultOutcome, IrFault, IrPhase, IrSpec, IrStep, PhaseIo};
    use crate::journal::Journal;
    use crate::reservation::{parse_reservation, BindMedia, BindNode, Reservation};
    use crate::testing::{CaseDir, FakeClock, Timeline};
    use crate::topology::{graph_records, read_topology};
    use crate::uapi::{
        MEDIA_LNK_FL_ENABLED, MEDIA_LNK_FL_IMMUTABLE, V4L2_CID_ANALOGUE_GAIN,
        V4L2_CID_FLASH_STROBE_OE, V4L2_CID_GAIN, V4L2_CTRL_TYPE_BOOLEAN, V4L2_CTRL_TYPE_INTEGER,
        V4L2_PIX_FMT_IPU3_SGRBG10,
    };
    use std::fs;
    use std::io;
    use std::sync::{Arc, PoisonError};

    const LAB: &str = include_str!("../../fixtures/reservation/valid-lab.txt");
    const SENSOR: &str = "ov7251_4-0060";
    const RECEIVER: &str = "ipu3-csi2_1";

    /// The timeline of a bind on the lab sensor, which offers
    /// `V4L2_CID_GAIN` only.
    const EXPECTED: [&str; 26] = [
        "dev device-info",
        "dev topology",
        "dev topology",
        "dev querycap",
        "dev queryctrl 0x9c090e",
        "dev g-ctrl 0x9c090e",
        "dev queryctrl 0x980911",
        "dev queryctrl 0x9e0903",
        "dev queryctrl 0x980913",
        "dev subdev-g-fmt ov7251_4-0060 0",
        "dev subdev-g-fmt ipu3-csi2_1 0",
        "dev g-fmt",
        "jrn write undo.2",
        "jrn sync undo.2",
        "jrn dirsync",
        "dev setup-link 0x1",
        "dev topology",
        "dev topology",
        "dev subdev-s-fmt ov7251_4-0060 0",
        "dev subdev-s-fmt ipu3-csi2_1 0",
        "dev subdev-g-fmt ipu3-csi2_1 1",
        "dev s-ctrl 0x980911 32",
        "dev s-ctrl 0x980913 16",
        "dev g-fmt",
        "dev s-fmt",
        "dev g-fmt",
    ];

    /// The tail of every refusal that restores the IR link: the
    /// restore's read at the reserved topology version, the write, its
    /// readback and the undo record's removal.
    const RESTORED: [&str; 6] = [
        "dev topology",
        "dev topology",
        "dev setup-link 0x0",
        "dev topology",
        "dev topology",
        "jrn remove undo.2",
    ];

    /// One fake lab, a journal in a case directory and the IR spec of the
    /// lab schedule, phase ordinal 2.
    struct Rig {
        timeline: Timeline,
        clock: FakeClock,
        sim: Sim,
        nonce: String,
        case: CaseDir,
        journal: Journal,
        media: Box<dyn NodeIo>,
        spec: IrSpec,
    }

    fn lab() -> Reservation {
        parse_reservation(LAB).expect("the lab reservation parses")
    }

    fn node(r: &Reservation, entity: &str) -> BindNode {
        r.nodes
            .iter()
            .find(|n| n.entity == entity)
            .cloned()
            .expect("bound entity")
    }

    fn cio2(r: &Reservation) -> &BindMedia {
        r.media.iter().find(|m| m.role == "cio2").expect("cio2")
    }

    impl Rig {
        fn new() -> Rig {
            let timeline = Timeline::default();
            let clock = FakeClock::new();
            let sim = Sim::lab(Arc::clone(&timeline), clock.clone());
            let r = lab();
            let case = CaseDir::new();
            let journal = Journal::open(&case).expect("journal");
            journal.set_tape(Arc::clone(&timeline));
            let media = sim.open_media(cio2(&r)).expect("media");
            let spec = IrSpec {
                sensor: node(&r, &r.ir.sensor),
                csi2: node(&r, &r.ir.csi2),
                video: node(&r, &r.ir.video),
                topology_version: cio2(&r).version,
                code: r.ir.code,
                geometry: Geometry::new(640, 480).expect("geometry"),
                ordinal: 2,
                exposure: 32,
                gain: 16,
            };
            Rig {
                timeline,
                clock,
                sim,
                nonce: r.nonce.clone(),
                case,
                journal,
                media,
                spec,
            }
        }

        fn bind(&self) -> Result<IrPhase, IrFault> {
            self.bind_with(&self.sim)
        }

        fn bind_with(&self, factory: &dyn NodeFactory) -> Result<IrPhase, IrFault> {
            let mut io = PhaseIo {
                media: &*self.media,
                journal: &self.journal,
                nonce: &self.nonce,
                digest: [0; 32],
                clock: &self.clock,
            };
            IrPhase::bind(&self.spec, &mut io, factory)
        }

        fn lines(&self) -> Vec<String> {
            self.timeline
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The lines from `mark` on, without the `dev close` lines.
        fn open_lines(&self, mark: usize) -> Vec<String> {
            self.lines()
                .into_iter()
                .skip(mark)
                .filter(|l| !l.starts_with("dev close"))
                .collect()
        }

        fn closes(&self) -> usize {
            self.lines()
                .iter()
                .filter(|l| l.starts_with("dev close"))
                .count()
        }

        /// The device writes in the timeline from `mark` on.
        fn writes(&self, mark: usize) -> Vec<String> {
            let write = [
                "dev setup-link",
                "dev s-ctrl",
                "dev s-fmt",
                "dev subdev-s-fmt",
            ];
            self.lines()
                .into_iter()
                .skip(mark)
                .filter(|l| write.iter().any(|w| l.starts_with(w)))
                .collect()
        }

        fn undo(&self) -> Option<String> {
            fs::read_to_string(self.case.join("undo.2")).ok()
        }

        /// The flags of the data link out of `source:pad`, as the graph
        /// reports them now.
        fn link(&self, source: &str, pad: u32) -> u32 {
            let top = read_topology(&*self.media).expect("topology");
            let prefix = format!("link cio2 {source}:{pad} ");
            let records = graph_records(&top).expect("records");
            let record = records
                .iter()
                .find(|r| r.starts_with(&prefix))
                .expect("link record");
            let flags = record.rsplit(' ').next().expect("flags");
            u32::from_str_radix(flags.trim_start_matches("0x"), 16).expect("hex flags")
        }

        /// The closing checks of a bind that never armed.
        fn unarmed(&self) {
            assert!(!self.sim.armed_outside_stream());
            assert!(!self.sim.streaming());
            assert_eq!(self.sim.strobe(), (0, 0));
        }
    }

    fn refused(result: Result<IrPhase, IrFault>, step: IrStep) -> IrFault {
        let fault = result.expect_err("a fault");
        assert_eq!((fault.step, fault.outcome), (step, FaultOutcome::Refused));
        assert!(fault.parked.is_none(), "a refusal parks nothing");
        fault
    }

    fn held(result: Result<IrPhase, IrFault>, step: IrStep) -> IrFault {
        let fault = result.expect_err("a fault");
        assert_eq!((fault.step, fault.outcome), (step, FaultOutcome::Held));
        let parked = fault.parked.as_ref().expect("a hold parks its nodes");
        assert_eq!(parked.len(), 3);
        fault
    }

    /// A refusal that changed nothing: no device write, no undo record, every
    /// node closed.
    fn no_effect(rig: &Rig, opened: usize) {
        assert_eq!(rig.writes(0), Vec::<String>::new());
        assert_eq!(rig.undo(), None);
        assert_eq!(rig.closes(), opened);
        assert_eq!(rig.link(SENSOR, 0), 0);
        rig.unarmed();
    }

    #[test]
    fn bind_follows_the_design_order() {
        let rig = Rig::new();
        let phase = rig.bind().expect("bind");
        assert_eq!(rig.lines(), EXPECTED);
        assert!(!phase.link_restored());
        let nonce = &rig.nonce;
        let undo = format!(
            "journal v1\nnonce {nonce}\nordinal 2\nlink 0x2c:0 0x7:0 0x0\n\
             sensor 0x200a 640x480\nreceiver 0x300a 1936x1096\n\
             video 0x47337069 1936x1096 2496 2735616\nstrobe 0\n"
        );
        assert_eq!(rig.undo(), Some(undo));
        assert_eq!(rig.link(SENSOR, 0), MEDIA_LNK_FL_ENABLED);

        drop(phase);
        assert_eq!(rig.closes(), 3);
        rig.unarmed();
    }

    #[test]
    fn gain_control_is_found_at_runtime() {
        for (offered, written) in [
            (V4L2_CID_ANALOGUE_GAIN, "dev s-ctrl 0x9e0903 16"),
            (V4L2_CID_GAIN, "dev s-ctrl 0x980913 16"),
        ] {
            let rig = Rig::new();
            rig.sim.gain_controls(&[offered]);
            let phase = rig.bind().expect("bind");
            let lines = rig.lines();
            assert!(lines.iter().any(|l| l == written), "{written} in {lines:?}");
            let gains = lines
                .iter()
                .filter(|l| l.starts_with("dev s-ctrl 0x9"))
                .count();
            assert_eq!(gains, 2, "exposure and one gain in {lines:?}");
            drop(phase);
            rig.unarmed();
        }

        let rig = Rig::new();
        rig.sim.gain_controls(&[]);
        let fault = refused(rig.bind(), IrStep::ControlPreflight);
        assert_eq!(fault.errno, Some(libc::EINVAL));
        let lines = rig.lines();
        assert!(lines.iter().any(|l| l == "dev queryctrl 0x980913"));
        no_effect(&rig, 3);
    }

    #[test]
    fn exposure_and_gain_bounds_are_checked_at_preflight() {
        // Fake sensor bounds: exposure [1, 1704], gain [16, 1023].
        for bad_exposure in [0, -1, 1705] {
            let mut rig = Rig::new();
            rig.spec.exposure = bad_exposure;
            let fault = refused(rig.bind(), IrStep::ControlPreflight);
            assert_eq!(fault.errno, None, "exposure {bad_exposure}");
            no_effect(&rig, 3);
        }
        for offered in [V4L2_CID_GAIN, V4L2_CID_ANALOGUE_GAIN] {
            for bad_gain in [15, 0, 1024] {
                let mut rig = Rig::new();
                rig.sim.gain_controls(&[offered]);
                rig.spec.gain = bad_gain;
                let fault = refused(rig.bind(), IrStep::ControlPreflight);
                assert_eq!(fault.errno, None, "gain 0x{offered:x} value {bad_gain}");
                no_effect(&rig, 3);
            }
        }
        // Inclusive endpoints pass preflight and bind cleanly.
        for (exposure, gain) in [(1, 16), (1704, 1023)] {
            let mut rig = Rig::new();
            rig.spec.exposure = exposure;
            rig.spec.gain = gain;
            let phase = rig.bind().expect("boundary exposure and gain bind");
            drop(phase);
            rig.unarmed();
        }
    }

    #[test]
    fn gain_preflight_falls_back_when_first_control_is_out_of_bounds() {
        // When V4L2_CID_ANALOGUE_GAIN exists but rejects spec.gain, preflight
        // tries V4L2_CID_GAIN and selects it when in range.
        let mut rig = Rig::new();
        rig.sim
            .gain_controls(&[V4L2_CID_ANALOGUE_GAIN, V4L2_CID_GAIN]);
        rig.sim.control_range(V4L2_CID_ANALOGUE_GAIN, 16, 100);
        rig.spec.gain = 200;
        let phase = rig
            .bind()
            .expect("falls back to V4L2_CID_GAIN when V4L2_CID_ANALOGUE_GAIN is out of range");
        let lines = rig.lines();
        assert!(
            lines.iter().any(|l| l == "dev s-ctrl 0x980913 200"),
            "fallback V4L2_CID_GAIN write missing in {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l == "dev s-ctrl 0x9e0903 200"),
            "out-of-range V4L2_CID_ANALOGUE_GAIN must not be written in {lines:?}"
        );
        drop(phase);
        rig.unarmed();

        // When every offered gain control rejects spec.gain, preflight refuses
        // cleanly with no errno and zero side effects.
        let mut rig = Rig::new();
        rig.sim
            .gain_controls(&[V4L2_CID_ANALOGUE_GAIN, V4L2_CID_GAIN]);
        rig.sim.control_range(V4L2_CID_ANALOGUE_GAIN, 16, 100);
        rig.sim.control_range(V4L2_CID_GAIN, 16, 150);
        rig.spec.gain = 200;
        let fault = refused(rig.bind(), IrStep::ControlPreflight);
        assert_eq!(fault.errno, None);
        no_effect(&rig, 3);
    }

    #[test]
    fn strobe_control_shape_is_checked() {
        for (kind, maximum, default) in [
            (V4L2_CTRL_TYPE_INTEGER, 1, 0),
            (V4L2_CTRL_TYPE_BOOLEAN, 2, 0),
            (V4L2_CTRL_TYPE_BOOLEAN, 1, 1),
        ] {
            let rig = Rig::new();
            rig.sim.strobe_query(kind, maximum, default);
            refused(rig.bind(), IrStep::ControlPreflight);
            // The value is read before the shape is judged; it reads 0.
            let lines = rig.lines();
            assert_eq!(
                lines.iter().filter(|l| *l == "dev g-ctrl 0x9c090e").count(),
                1,
                "{lines:?}"
            );
            no_effect(&rig, 3);
        }
    }

    #[test]
    fn strobe_value_other_than_zero_holds_whatever_its_shape() {
        // A misshaped control that reads 1, a well-shaped one that reads 2.
        for (kind, value) in [(V4L2_CTRL_TYPE_INTEGER, 1), (V4L2_CTRL_TYPE_BOOLEAN, 2)] {
            let rig = Rig::new();
            rig.sim.strobe_query(kind, 1, 0);
            rig.sim.strobe_readback(vec![value]);
            let fault = held(rig.bind(), IrStep::ControlPreflight);
            assert_eq!(fault.errno, None);
            let lines = rig.open_lines(0);
            assert_eq!(
                lines.last().map(String::as_str),
                Some("dev g-ctrl 0x9c090e"),
                "{kind} {value}"
            );
            assert_eq!(rig.writes(0), Vec::<String>::new());
            assert_eq!(rig.closes(), 0);
            assert_eq!(rig.undo(), None);
            drop(fault);
            assert_eq!(rig.closes(), 3);
        }
    }

    #[test]
    fn strobe_current_value_one_holds() {
        let rig = Rig::new();
        // An earlier client armed while idle and stopped without disarming,
        // so the cache and the register both hold 1. That setup is the
        // misuse itself, so this test, like the fake's misuse test, does not
        // assert `!armed_outside_stream()`.
        {
            let r = lab();
            let sensor = rig.sim.open_node(&node(&r, SENSOR)).expect("sensor");
            let video = rig.sim.open_node(&node(&r, &r.ir.video)).expect("video");
            sensor
                .s_ctrl(V4L2_CID_FLASH_STROBE_OE, 1)
                .expect("idle arm");
            assert_eq!(video.reqbufs(2).expect("reqbufs"), 2);
            video.qbuf(0).expect("qbuf");
            video.streamon().expect("streamon");
            video.streamoff().expect("streamoff");
            assert_eq!(video.reqbufs(0).expect("reqbufs"), 0);
        }
        assert_eq!(rig.sim.strobe(), (1, 1));
        let mark = rig.lines().len();

        let fault = held(rig.bind(), IrStep::ControlPreflight);
        let lines = rig.open_lines(mark);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("dev g-ctrl 0x9c090e")
        );
        assert_eq!(rig.writes(mark), Vec::<String>::new());
        assert_eq!(rig.lines().len() - mark, lines.len(), "a close while held");
        assert_eq!(rig.undo(), None);
        assert_eq!(rig.sim.strobe(), (1, 1));

        drop(fault);
        assert_eq!(rig.lines().len() - mark, lines.len() + 3);
        assert_eq!(rig.sim.strobe(), (1, 1));
        assert!(!rig.sim.streaming());
    }

    #[test]
    fn topology_mismatch_refuses() {
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::Topology, 1, FailMode::Before, libc::EIO);
        let fault = refused(rig.bind(), IrStep::Topology);
        assert_eq!(fault.errno, Some(libc::EIO));
        no_effect(&rig, 0);

        // A bound id that names another entity of the graph.
        let mut rig = Rig::new();
        rig.spec.sensor.entity_id = 40;
        refused(rig.bind(), IrStep::Topology);
        no_effect(&rig, 0);

        // A route that is not the one the graph links.
        let mut rig = Rig::new();
        rig.spec.video = node(&lab(), "ipu3-cio2_0");
        refused(rig.bind(), IrStep::Topology);
        no_effect(&rig, 0);
    }

    #[test]
    fn topology_version_other_than_reserved_refuses_before_any_open() {
        // A re-registered graph can render the same records with other
        // identities: the bind's read must report the reserved version
        // before any id from it is used.
        let rig = Rig::new();
        rig.sim.bump_topology_version("cio2");
        let mark = rig.lines().len();
        let fault = refused(rig.bind(), IrStep::Topology);
        assert_eq!(fault.errno, None);
        assert_eq!(
            rig.lines()[mark..],
            ["dev device-info", "dev topology", "dev topology"]
        );
        no_effect(&rig, 0);
    }

    #[test]
    fn restore_after_a_changed_topology_version_holds_before_its_write() {
        // A format fault, then the restore: of the TOPOLOGY calls, bind
        // makes 2 and the enable's readback 2, so the 5th is the restore's
        // read, which finds another version and writes nothing by id.
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::SubdevSFmt, 1, FailMode::Before, libc::EIO);
        rig.sim
            .bump_topology_version_before_nth(Call::Topology, 5, "cio2");
        let fault = held(rig.bind(), IrStep::RestoreLink);
        assert_eq!(fault.errno, None);
        let lines = rig.lines();
        assert!(
            lines.ends_with(&["dev topology".to_owned(), "dev topology".to_owned()]),
            "{lines:?}"
        );
        assert_eq!(
            rig.writes(0),
            ["dev setup-link 0x1", "dev subdev-s-fmt ov7251_4-0060 0"]
        );
        assert!(rig.undo().is_some());
        drop(fault);
        assert_eq!(rig.closes(), 3);
        assert_eq!(rig.link(SENSOR, 0), MEDIA_LNK_FL_ENABLED);
        rig.unarmed();
    }

    /// Refuses to open a node whose inode differs from its `bind-node`
    /// record, as `SysNode::open` does.
    struct Identity {
        sim: Sim,
        reservation: Reservation,
    }

    impl NodeFactory for Identity {
        fn open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>> {
            self.sim.open_media(bind)
        }

        fn open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>> {
            if node(&self.reservation, &bind.entity).inode != bind.inode {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "inode"));
            }
            self.sim.open_node(bind)
        }
    }

    #[test]
    fn wrong_devnum_or_inode_refuses() {
        let edits: [fn(&mut IrSpec); 3] = [
            |s: &mut IrSpec| s.sensor.minor += 1,
            |s: &mut IrSpec| s.csi2.major += 1,
            |s: &mut IrSpec| s.video.minor = 6,
        ];
        for edit in edits {
            let mut rig = Rig::new();
            edit(&mut rig.spec);
            refused(rig.bind(), IrStep::Bind);
            no_effect(&rig, 0);
        }

        let mut rig = Rig::new();
        rig.spec.video.inode += 1;
        let identity = Identity {
            sim: rig.sim.clone(),
            reservation: lab(),
        };
        let fault = refused(rig.bind_with(&identity), IrStep::Bind);
        assert_eq!(fault.errno, None);
        assert!(!rig.lines().iter().any(|l| l == "dev querycap"));
        no_effect(&rig, 2);
    }

    #[test]
    fn strobe_control_missing_refuses() {
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::Queryctrl, 1, FailMode::Before, libc::EINVAL);
        let fault = refused(rig.bind(), IrStep::ControlPreflight);
        assert_eq!(fault.errno, Some(libc::EINVAL));
        no_effect(&rig, 3);
    }

    #[test]
    fn sensor_link_immutable_refuses() {
        for flags in [
            MEDIA_LNK_FL_IMMUTABLE,
            MEDIA_LNK_FL_IMMUTABLE | MEDIA_LNK_FL_ENABLED,
        ] {
            let rig = Rig::new();
            rig.sim.mutate_link(SENSOR, 0, flags);
            refused(rig.bind(), IrStep::Bind);
            assert_eq!(rig.writes(0), Vec::<String>::new());
            assert_eq!(rig.undo(), None);
            assert_eq!(rig.closes(), 0);
            assert_eq!(rig.link(SENSOR, 0), flags);
            rig.unarmed();
        }
    }

    #[test]
    fn receiver_link_not_enabled_and_immutable_refuses() {
        for flags in [0, MEDIA_LNK_FL_ENABLED, MEDIA_LNK_FL_IMMUTABLE] {
            let rig = Rig::new();
            rig.sim.mutate_link(RECEIVER, 1, flags);
            refused(rig.bind(), IrStep::Bind);
            no_effect(&rig, 0);
            assert_eq!(rig.link(RECEIVER, 1), flags);
        }
    }

    #[test]
    fn undo_record_write_failure_holds_before_any_effect() {
        let rig = Rig::new();
        fs::write(rig.case.join("undo.2"), "left behind\n").expect("undo.2");
        let fault = held(rig.bind(), IrStep::UndoRecord);
        assert_eq!(fault.errno, Some(libc::EEXIST));
        assert_eq!(rig.writes(0), Vec::<String>::new());
        assert_eq!(rig.closes(), 0);
        assert_eq!(rig.lines().last().map(String::as_str), Some("dev g-fmt"));
        assert_eq!(rig.undo().as_deref(), Some("left behind\n"));

        drop(fault);
        assert_eq!(rig.closes(), 3);
        assert_eq!(rig.link(SENSOR, 0), 0);
        rig.unarmed();
    }

    #[test]
    fn enable_link_failure_restores_nothing_when_the_link_is_unchanged() {
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::SetupLink, 1, FailMode::Before, libc::EINVAL);
        let fault = refused(rig.bind(), IrStep::EnableLink);
        assert_eq!(fault.errno, Some(libc::EINVAL));
        let lines = rig.open_lines(0);
        let tail = [
            "jrn dirsync",
            "dev setup-link 0x1",
            "dev topology",
            "dev topology",
            "jrn remove undo.2",
        ];
        assert!(lines.ends_with(&tail.map(String::from)), "{lines:?}");
        assert_eq!(rig.writes(0), ["dev setup-link 0x1"]);
        assert_eq!(rig.undo(), None);
        assert_eq!(rig.closes(), 3);
        assert_eq!(rig.link(SENSOR, 0), 0);
        rig.unarmed();
    }

    #[test]
    fn enable_link_failure_with_a_changed_link_holds() {
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::SetupLink, 1, FailMode::After, libc::EIO);
        let fault = held(rig.bind(), IrStep::EnableLink);
        assert_eq!(fault.errno, Some(libc::EIO));
        let lines = rig.lines();
        let tail = ["dev setup-link 0x1", "dev topology", "dev topology"];
        assert!(lines.ends_with(&tail.map(String::from)), "{lines:?}");
        assert_eq!(rig.closes(), 0);
        assert!(rig.undo().is_some());

        drop(fault);
        assert_eq!(rig.closes(), 3);
        assert_eq!(rig.link(SENSOR, 0), MEDIA_LNK_FL_ENABLED);
        rig.unarmed();
    }

    #[test]
    fn substituted_format_refuses_before_streamon() {
        let rig = Rig::new();
        rig.sim.substitute_format(V4L2_PIX_FMT_IPU3_SGRBG10);
        refused(rig.bind(), IrStep::VideoFormat);
        let lines = rig.open_lines(0);
        let mut tail = vec!["dev g-fmt".to_string(), "dev s-fmt".to_string()];
        tail.extend(RESTORED.map(String::from));
        assert!(lines.ends_with(&tail), "{lines:?}");
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("dev reqbufs") || l == "dev streamon"));
        assert_eq!(rig.undo(), None);
        assert_eq!(rig.closes(), 3);
        assert_eq!(rig.link(SENSOR, 0), 0);
        rig.unarmed();
    }

    /// The injected faults of the three format rows, and the step each one
    /// stops.
    fn format_faults() -> [(IrStep, Call, u32); 8] {
        [
            (IrStep::SensorFormat, Call::SubdevSFmt, 1),
            (IrStep::ReceiverFormat, Call::SubdevSFmt, 2),
            (IrStep::ReceiverFormat, Call::SubdevGFmt, 3),
            (IrStep::VideoFormat, Call::SFmt, 1),
            // The exposure and the gain writes.
            (IrStep::SensorFormat, Call::SCtrl, 1),
            (IrStep::SensorFormat, Call::SCtrl, 2),
            // The first G_FMT is the undo record's: then the video
            // format's read before S_FMT and its readback after.
            (IrStep::VideoFormat, Call::GFmt, 2),
            (IrStep::VideoFormat, Call::GFmt, 3),
        ]
    }

    #[test]
    fn format_failure_restores_the_link() {
        for (step, call, n) in format_faults() {
            let rig = Rig::new();
            rig.sim.fail_nth(call, n, FailMode::Before, libc::EIO);
            let fault = refused(rig.bind(), step);
            assert_eq!(fault.errno, Some(libc::EIO), "{step:?}");
            let lines = rig.open_lines(0);
            assert!(lines.ends_with(&RESTORED.map(String::from)), "{lines:?}");
            assert_eq!(rig.undo(), None);
            assert_eq!(rig.closes(), 3);
            assert_eq!(rig.link(SENSOR, 0), 0);
            rig.unarmed();
        }
    }

    #[test]
    fn failed_cleanup_write_holds() {
        for (step, call, n) in format_faults() {
            let rig = Rig::new();
            rig.sim.fail_nth(call, n, FailMode::Before, libc::EIO);
            rig.sim
                .fail_nth(Call::SetupLink, 2, FailMode::Before, libc::EIO);
            // The failed cleanup call is the restore's.
            let fault = held(rig.bind(), IrStep::RestoreLink);
            assert_eq!(fault.errno, Some(libc::EIO), "{step:?}");
            let lines = rig.lines();
            assert_eq!(
                lines.last().map(String::as_str),
                Some("dev setup-link 0x0"),
                "{step:?}"
            );
            assert_eq!(rig.closes(), 0);
            assert!(rig.undo().is_some());

            drop(fault);
            assert_eq!(rig.closes(), 3);
            assert_eq!(rig.link(SENSOR, 0), MEDIA_LNK_FL_ENABLED);
            rig.unarmed();
        }
    }

    /// The CIO2 media node, which removes `undo.2` behind the journal's
    /// back just before its `nth` `MEDIA_IOC_SETUP_LINK`, so that the
    /// journal's `clear_undo` that follows fails with `ENOENT`.
    struct UndoThief {
        inner: Box<dyn NodeIo>,
        undo: std::path::PathBuf,
        nth: u32,
        calls: std::sync::atomic::AtomicU32,
    }

    impl NodeIo for UndoThief {
        fn topology(
            &self,
            top: &mut crate::uapi::MediaV2Topology,
            bufs: Option<crate::dev::TopologyBufs<'_>>,
        ) -> io::Result<()> {
            self.inner.topology(top, bufs)
        }
        fn device_info(&self, info: &mut crate::uapi::MediaDeviceInfo) -> io::Result<()> {
            self.inner.device_info(info)
        }
        fn setup_link(&self, link: &mut crate::uapi::MediaLinkDesc) -> io::Result<()> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n == self.nth {
                fs::remove_file(&self.undo).expect("undo.2");
            }
            self.inner.setup_link(link)
        }
    }

    impl Rig {
        /// `bind` through an [`UndoThief`] that strikes before the `nth`
        /// link setup.
        fn bind_stealing_undo(&self, nth: u32) -> Result<IrPhase, IrFault> {
            let thief = UndoThief {
                inner: self.sim.open_media(cio2(&lab())).expect("media"),
                undo: self.case.join("undo.2"),
                nth,
                calls: std::sync::atomic::AtomicU32::new(0),
            };
            let mut io = PhaseIo {
                media: &thief,
                journal: &self.journal,
                nonce: &self.nonce,
                digest: [0; 32],
                clock: &self.clock,
            };
            IrPhase::bind(&self.spec, &mut io, &self.sim)
        }
    }

    #[test]
    fn failed_undo_clear_in_a_cleanup_holds_at_clear_undo() {
        // After a format fault: the restore's link setup is the second;
        // the link is restored and read back, then clear_undo fails.
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::SubdevSFmt, 1, FailMode::Before, libc::EIO);
        let fault = held(rig.bind_stealing_undo(2), IrStep::ClearUndo);
        assert_eq!(fault.errno, Some(libc::ENOENT));
        assert_eq!(rig.link(SENSOR, 0), 0);
        // Only the wrapper's own media node has closed; the three IR nodes
        // are parked.
        assert_eq!(
            rig.lines()
                .iter()
                .filter(|l| *l == "dev close cio2")
                .count(),
            rig.closes()
        );
        drop(fault);
        rig.unarmed();

        // After a failed enable that left the link unchanged.
        let rig = Rig::new();
        rig.sim
            .fail_nth(Call::SetupLink, 1, FailMode::Before, libc::EINVAL);
        let fault = held(rig.bind_stealing_undo(1), IrStep::ClearUndo);
        assert_eq!(fault.errno, Some(libc::ENOENT));
        assert_eq!(rig.link(SENSOR, 0), 0);
        drop(fault);
        rig.unarmed();
    }

    #[test]
    fn restoring_the_link_notes_it_for_finish() {
        let rig = Rig::new();
        let mut phase = rig.bind().expect("bind");
        let mark = rig.lines().len();
        let io = PhaseIo {
            media: &*rig.media,
            journal: &rig.journal,
            nonce: &rig.nonce,
            digest: [0; 32],
            clock: &rig.clock,
        };
        assert_eq!(phase.restore_link(&io), Ok(()));
        assert!(phase.link_restored());
        assert_eq!(rig.open_lines(mark), RESTORED);
        assert_eq!(rig.undo(), None);
        drop(phase);
        assert_eq!(rig.link(SENSOR, 0), 0);
        rig.unarmed();
    }

    #[test]
    fn step_tokens_are_the_kebab_case_names() {
        let steps = [
            (IrStep::Topology, "topology"),
            (IrStep::Bind, "bind"),
            (IrStep::ControlPreflight, "control-preflight"),
            (IrStep::UndoRecord, "undo-record"),
            (IrStep::EnableLink, "enable-link"),
            (IrStep::SensorFormat, "sensor-format"),
            (IrStep::ReceiverFormat, "receiver-format"),
            (IrStep::VideoFormat, "video-format"),
            (IrStep::Buffers, "buffers"),
            (IrStep::Queue, "queue"),
            (IrStep::Start, "start"),
            (IrStep::Clearance, "clearance"),
            (IrStep::ArmRecord, "arm-record"),
            (IrStep::Arm, "arm"),
            (IrStep::Capture, "capture"),
            (IrStep::Readback, "readback"),
            (IrStep::Disarm, "disarm"),
            (IrStep::PortsIdle, "ports-idle"),
            (IrStep::Stop, "stop"),
            (IrStep::Unmap, "unmap"),
            (IrStep::Release, "release"),
            (IrStep::RestoreLink, "restore-link"),
            (IrStep::Close, "close"),
            (IrStep::ClearUndo, "clear-undo"),
        ];
        for (step, token) in steps {
            assert_eq!(step.token(), token);
        }
        let unique: std::collections::BTreeSet<&str> = steps.iter().map(|s| s.1).collect();
        assert_eq!(unique.len(), 24);
    }
}

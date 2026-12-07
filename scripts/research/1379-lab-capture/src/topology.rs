// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! A media device's graph, read with `MEDIA_IOC_G_TOPOLOGY`, rendered as the
//! `media`, `entity`, `node` and `link` records a reservation holds, and the
//! route binding rules of the lab contract.
//!
//! [`graph_records`], [`label`] and [`check_binding`] port
//! `scripts/research/1379-lab-discovery/lab/lab_contract.cpp`.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use crate::dev::{zeroed, NodeIo, TopologyBufs};
use crate::reservation::{Front, IrRoute, Reservation};
use crate::uapi::{
    MediaDeviceInfo, MediaV2Entity, MediaV2Interface, MediaV2Link, MediaV2Pad, MediaV2Topology,
    MEDIA_INTF_T_V4L_SUBDEV, MEDIA_INTF_T_V4L_VIDEO, MEDIA_LNK_FL_ANCILLARY_LINK,
    MEDIA_LNK_FL_DATA_LINK, MEDIA_LNK_FL_INTERFACE_LINK, MEDIA_LNK_FL_LINK_TYPE,
    MEDIA_PAD_FL_MUST_CONNECT, MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SOURCE,
};

/// How many count-and-fill pairs [`read_topology`] tries.
const PAIRS: usize = 4;

/// The most objects of one kind [`read_topology`] accepts from a count call,
/// far above the few dozen objects per kind of the lab graphs.
pub const MAX_OBJECTS: u32 = 4096;

/// One consistent snapshot of a media device's graph.
#[derive(Clone)]
pub struct Topology {
    pub version: u64,
    pub info: MediaDeviceInfo,
    pub entities: Vec<MediaV2Entity>,
    pub interfaces: Vec<MediaV2Interface>,
    pub pads: Vec<MediaV2Pad>,
    pub links: Vec<MediaV2Link>,
}

fn is_enospc(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOSPC)
}

/// Reads `node`'s graph: one `device_info` call, then up to four pairs of
/// `topology` calls, a count call and a fill call. `ENOSPC` from either
/// call, or a version or count that differs between the two, starts the
/// next pair. The union of `read_snapshot` (`lab_contract.cpp:478-505`) and
/// `read_topology` (`crates/irlume-camera/src/media_graph.rs:235-300`).
///
/// # Errors
///
/// The first error other than `ENOSPC`, at once; `InvalidData`, before
/// anything is allocated, when a count call reports more than
/// [`MAX_OBJECTS`] objects of one kind; `EAGAIN` when four pairs fail.
pub fn read_topology(node: &dyn NodeIo) -> io::Result<Topology> {
    let mut info: MediaDeviceInfo = zeroed();
    node.device_info(&mut info)?;
    let mut top = read_graph(node)?;
    top.info = info;
    Ok(top)
}

/// Reads `node`'s graph as [`read_topology`] does, without its
/// `device_info` call: up to four pairs of `topology` calls, a count call
/// and a fill call. The snapshot's `info` is all zero.
///
/// # Errors
///
/// As [`read_topology`], apart from the `device_info` error.
pub fn read_graph(node: &dyn NodeIo) -> io::Result<Topology> {
    for _ in 0..PAIRS {
        let mut top: MediaV2Topology = zeroed();
        match node.topology(&mut top, None) {
            Ok(()) => {}
            Err(error) if is_enospc(&error) => continue,
            Err(error) => return Err(error),
        }
        let version = top.topology_version;
        let counts = [
            top.num_entities,
            top.num_interfaces,
            top.num_pads,
            top.num_links,
        ];
        if counts.iter().any(|&n| n > MAX_OBJECTS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("topology counts {counts:?} exceed {MAX_OBJECTS} per kind"),
            ));
        }
        let mut entities = vec![zeroed::<MediaV2Entity>(); top.num_entities as usize];
        let mut interfaces = vec![zeroed::<MediaV2Interface>(); top.num_interfaces as usize];
        let mut pads = vec![zeroed::<MediaV2Pad>(); top.num_pads as usize];
        let mut links = vec![zeroed::<MediaV2Link>(); top.num_links as usize];
        let mut fill: MediaV2Topology = zeroed();
        let bufs = TopologyBufs {
            entities: &mut entities,
            interfaces: &mut interfaces,
            pads: &mut pads,
            links: &mut links,
        };
        match node.topology(&mut fill, Some(bufs)) {
            Ok(()) => {}
            Err(error) if is_enospc(&error) => continue,
            Err(error) => return Err(error),
        }
        let same = fill.topology_version == version
            && fill.num_entities as usize == entities.len()
            && fill.num_interfaces as usize == interfaces.len()
            && fill.num_pads as usize == pads.len()
            && fill.num_links as usize == links.len();
        if same {
            return Ok(Topology {
                version,
                info: zeroed(),
                entities,
                interfaces,
                pads,
                links,
            });
        }
    }
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

/// The devnode of `entity`: the major, minor and interface type of the
/// first interface linked to it.
#[must_use]
pub fn devnode(top: &Topology, entity: u32) -> Option<(u32, u32, u32)> {
    top.links
        .iter()
        .filter(|l| l.flags & MEDIA_LNK_FL_LINK_TYPE == MEDIA_LNK_FL_INTERFACE_LINK)
        .filter(|l| l.sink_id == entity)
        .find_map(|l| top.interfaces.iter().find(|i| i.id == l.source_id))
        .map(|i| (i.raw[0], i.raw[1], i.intf_type))
}

/// The bytes of a NUL-terminated name field, up to the first NUL.
fn c_bytes(name: &[u8]) -> &[u8] {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    &name[..end]
}

/// A kernel name as a record token: spaces become `_`. `None` for an empty
/// name, or one holding `_` or a byte outside printable ASCII, since the
/// token could not be told apart from another name. Port of `label`,
/// `lab_contract.cpp:464-476`.
#[must_use]
pub fn label(name: &[u8]) -> Option<String> {
    let name = c_bytes(name);
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    for &c in name {
        if c == b'_' || !(0x20..=0x7e).contains(&c) {
            return None;
        }
        out.push(if c == b' ' { '_' } else { char::from(c) });
    }
    Some(out)
}

/// Port of `role_for_driver`, `lab_contract.cpp:459-462`.
fn role_for_driver(driver: &str) -> &'static str {
    match driver {
        "ipu3-cio2" => "cio2",
        "ipu3-imgu" => "imgu",
        _ => "other",
    }
}

/// Why a graph has no record form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphError {
    /// The model or an entity name has no [`label`].
    Label,
    /// An entity's pad indices are not 0, 1, 2, ... or a pad is not
    /// exactly a sink or a source.
    Pads,
    /// A link names an interface, pad or entity that is not in the graph.
    Dangling,
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Label => "graph-label",
            Self::Pads => "graph-pads",
            Self::Dangling => "graph-dangling",
        })
    }
}

impl std::error::Error for GraphError {}

/// The graph as records: one `media` line, then an `entity` line per
/// entity, then one `node`, `link` or `ancillary` line per link, in
/// topology order. Port of `graph_records`, `lab_contract.cpp:507-582`.
///
/// # Errors
///
/// [`GraphError`] when an object has no record form.
pub fn graph_records(top: &Topology) -> Result<Vec<String>, GraphError> {
    let driver = String::from_utf8_lossy(c_bytes(&top.info.driver)).into_owned();
    let role = role_for_driver(&driver);
    let model = label(&top.info.model).ok_or(GraphError::Label)?;
    let mut out = vec![format!("media {role} {driver} {model}")];
    let entity_name = |id: u32| -> Result<String, GraphError> {
        let entity = top.entities.iter().find(|e| e.id == id);
        entity
            .and_then(|e| label(&e.name))
            .ok_or(GraphError::Dangling)
    };
    let pad = |id: u32| top.pads.iter().find(|p| p.id == id);
    for e in &top.entities {
        let name = label(&e.name).ok_or(GraphError::Label)?;
        let mut pads: Vec<&MediaV2Pad> = top.pads.iter().filter(|p| p.entity_id == e.id).collect();
        pads.sort_by_key(|p| p.index);
        let mut line = format!("entity {role} {name} 0x{:x}", e.function);
        for (i, p) in pads.iter().enumerate() {
            if p.index as usize != i {
                return Err(GraphError::Pads);
            }
            // The record names a pad sink, source or must-connect-sink
            // (the pinned ipu3-cio2's sink pads) only, so any other flag
            // cannot be compared.
            line.push_str(match p.flags {
                MEDIA_PAD_FL_SINK => " sink",
                MEDIA_PAD_FL_SOURCE => " source",
                f if f == MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT => " must-connect-sink",
                _ => return Err(GraphError::Pads),
            });
        }
        out.push(line);
    }
    for l in &top.links {
        let kind = l.flags & MEDIA_LNK_FL_LINK_TYPE;
        if kind == MEDIA_LNK_FL_INTERFACE_LINK {
            let intf = top.interfaces.iter().rev().find(|i| i.id == l.source_id);
            let intf = intf.ok_or(GraphError::Dangling)?;
            let name = entity_name(l.sink_id)?;
            let node = match intf.intf_type {
                MEDIA_INTF_T_V4L_VIDEO => "video".to_string(),
                MEDIA_INTF_T_V4L_SUBDEV => "subdev".to_string(),
                other => format!("0x{other:x}"),
            };
            out.push(format!("node {name} {node}"));
        } else if kind == MEDIA_LNK_FL_DATA_LINK {
            let (Some(src), Some(sink)) = (pad(l.source_id), pad(l.sink_id)) else {
                return Err(GraphError::Dangling);
            };
            let (a, b) = (entity_name(src.entity_id)?, entity_name(sink.entity_id)?);
            out.push(format!(
                "link {role} {a}:{} {b}:{} 0x{:x}",
                src.index, sink.index, l.flags
            ));
        } else if kind == MEDIA_LNK_FL_ANCILLARY_LINK {
            let (a, b) = (entity_name(l.source_id)?, entity_name(l.sink_id)?);
            out.push(format!("ancillary {role} {a} {b} 0x{:x}", l.flags));
        } else {
            return Err(GraphError::Dangling);
        }
    }
    Ok(out)
}

/// The route a binding check refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingError {
    /// The `front` route.
    Front,
    /// The `ir` route.
    Ir,
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Front => "front-binding",
            Self::Ir => "ir-binding",
        })
    }
}

impl std::error::Error for BindingError {}

/// An `entity` record: role, function and pad directions.
struct EntityRecord<'a> {
    role: &'a str,
    function: &'a str,
    pads: Vec<&'a str>,
}

// The function codes `check_front` compares, spelled as the graph records
// print them (`lab_contract.cpp`); `function_codes_are_the_pinned_constants`
// ties each to its `MEDIA_ENT_F_*` mirror.
const SENSOR_FUNCTION: &str = "0x20001";
const RECEIVER_FUNCTION: &str = "0x5002";
const VIDEO_FUNCTION: &str = "0x10001";
const IMGU_FUNCTION: &str = "0x4006";

/// The `entity` and `link` records of a reservation's graph.
struct Graph<'a> {
    entities: BTreeMap<&'a str, EntityRecord<'a>>,
    links: Vec<Vec<&'a str>>,
}

impl<'a> Graph<'a> {
    fn new(records: &'a [String]) -> Self {
        let mut entities = BTreeMap::new();
        let mut links = Vec::new();
        for record in records {
            let t: Vec<&str> = record.split(' ').collect();
            match t.first() {
                Some(&"entity") if t.len() >= 4 => {
                    let entity = EntityRecord {
                        role: t[1],
                        function: t[3],
                        pads: t[4..].to_vec(),
                    };
                    entities.insert(t[2], entity);
                }
                Some(&"link") if t.len() == 5 => links.push(t),
                _ => {}
            }
        }
        Self { entities, links }
    }

    fn is(&self, name: &str, role: &str, function: &str) -> bool {
        self.entities
            .get(name)
            .is_some_and(|e| e.role == role && e.function == function)
    }

    fn pad_is(&self, name: &str, index: usize, directions: &[&str]) -> bool {
        self.entities
            .get(name)
            .and_then(|e| e.pads.get(index))
            .is_some_and(|p| directions.contains(p))
    }

    /// The rules of `check_front` (`lab_contract.cpp:749-783`) for one
    /// sensor, CSI-2 receiver and video node, plus the pads those rules use:
    /// the sensor's pad 0 is a source, the receiver's pad 0 a sink and pad 1
    /// a source, the video node's pad 0 a sink. A sink is `sink` or
    /// `must-connect-sink`; the live pad tokens are compared with the
    /// reservation's records elsewhere, as strings.
    fn route_ok(&self, sensor: &str, csi2: &str, video: &str) -> bool {
        const SINK: &[&str] = &["sink", "must-connect-sink"];
        const SOURCE: &[&str] = &["source"];
        const CSI2: &str = "ipu3-csi2_";
        const VIDEO: &str = "ipu3-cio2_";
        let same_port = match (csi2.strip_prefix(CSI2), video.strip_prefix(VIDEO)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        let shaped = self.is(sensor, "cio2", SENSOR_FUNCTION)
            && self.is(csi2, "cio2", RECEIVER_FUNCTION)
            && self.is(video, "cio2", VIDEO_FUNCTION)
            && same_port
            && self.pad_is(sensor, 0, SOURCE)
            && self.pad_is(csi2, 0, SINK)
            && self.pad_is(csi2, 1, SOURCE)
            && self.pad_is(video, 0, SINK);
        let (sink, source, into_video) = (
            format!("{csi2}:0"),
            format!("{sensor}:0"),
            format!("{video}:0"),
        );
        let out_of_csi2 = format!("{csi2}:1");
        let mut into_sink = 0;
        let (mut from_sensor, mut to_video) = (false, false);
        for t in &self.links {
            if t[1] == "cio2" && t[3] == sink {
                into_sink += 1;
                from_sensor = t[2] == source;
            }
            if t[1] == "cio2" && t[2] == out_of_csi2 && t[3] == into_video {
                to_video = true;
            }
        }
        shaped && into_sink == 1 && from_sensor && to_video
    }
}

/// Applies the binding rules of `check_front` to `front` and to `ir` over
/// the reservation's graph records.
///
/// # Errors
///
/// The first route, `front` then `ir`, that breaks a rule.
pub fn check_binding(
    reservation: &Reservation,
    front: &Front,
    ir: &IrRoute,
) -> Result<(), BindingError> {
    let graph = Graph::new(&reservation.graph);
    let imgu_ok =
        graph.is(&front.imgu, "imgu", IMGU_FUNCTION) && front.imgu.starts_with("ipu3-imgu_");
    if !(imgu_ok && graph.route_ok(&front.sensor, &front.csi2, &front.video)) {
        return Err(BindingError::Front);
    }
    if !graph.route_ok(&ir.sensor, &ir.csi2, &ir.video) {
        return Err(BindingError::Ir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::fake::{Call, FailMode, Sim};
    use crate::dev::{NodeFactory, NodeIo, TopologyBufs};
    use crate::reservation::{parse_reservation, Reservation};
    use crate::testing::{FakeClock, Timeline};
    use crate::uapi::{MediaDeviceInfo, MediaV2Topology};
    use std::collections::BTreeSet;
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, PoisonError};

    const LAB: &str = include_str!("../fixtures/reservation/valid-lab.txt");

    fn lab() -> Reservation {
        parse_reservation(LAB).expect("the lab reservation parses")
    }

    fn count_lines(timeline: &Timeline, line: &str) -> usize {
        timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|l| *l == line)
            .count()
    }

    /// A media node whose next count call (`bufs` is `None`) reports a
    /// moved graph: a later version, or one link more than there is.
    struct Moving {
        inner: Box<dyn NodeIo>,
        bump_version: AtomicU32,
        extra_link: AtomicU32,
    }

    impl NodeIo for Moving {
        fn device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()> {
            self.inner.device_info(info)
        }

        fn topology(
            &self,
            top: &mut MediaV2Topology,
            bufs: Option<TopologyBufs<'_>>,
        ) -> io::Result<()> {
            let counting = bufs.is_none();
            self.inner.topology(top, bufs)?;
            if counting && self.bump_version.swap(0, Ordering::SeqCst) == 1 {
                top.topology_version += 1;
            }
            if counting && self.extra_link.swap(0, Ordering::SeqCst) == 1 {
                top.num_links += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn function_codes_are_the_pinned_constants() {
        use crate::uapi::{
            MEDIA_ENT_F_CAM_SENSOR, MEDIA_ENT_F_IO_V4L, MEDIA_ENT_F_PROC_VIDEO_STATISTICS,
            MEDIA_ENT_F_VID_IF_BRIDGE,
        };
        for (literal, constant) in [
            (SENSOR_FUNCTION, MEDIA_ENT_F_CAM_SENSOR),
            (RECEIVER_FUNCTION, MEDIA_ENT_F_VID_IF_BRIDGE),
            (VIDEO_FUNCTION, MEDIA_ENT_F_IO_V4L),
            (IMGU_FUNCTION, MEDIA_ENT_F_PROC_VIDEO_STATISTICS),
        ] {
            assert_eq!(literal, format!("0x{constant:x}"));
        }
    }

    #[test]
    fn topology_retries_on_enospc_or_a_changed_version_and_gives_up_after_four() {
        let timeline = Timeline::default();
        let sim = Sim::lab(Arc::clone(&timeline), FakeClock::new());
        let r = lab();
        let bind = r.media.iter().find(|m| m.role == "cio2").expect("cio2");
        let media = sim.open_media(bind).expect("media");
        let calls = || count_lines(&timeline, "dev topology");

        // Any other error returns at once.
        sim.fail_nth(Call::Topology, 1, FailMode::Before, libc::EIO);
        let error = read_topology(&*media).map(|_| ()).expect_err("EIO");
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(calls(), 1);

        // ENOSPC on the fill call starts the next pair.
        sim.fail_nth(Call::Topology, 3, FailMode::Before, libc::ENOSPC);
        let top = read_topology(&*media).expect("second pair");
        assert_eq!(calls(), 5);
        assert_eq!(top.version, bind.version);
        assert_eq!(top.entities.len(), 11);

        // A version or a count that moved between the two calls starts the
        // next pair too.
        for moved in [(1, 0), (0, 1)] {
            let moving = Moving {
                inner: sim.open_media(bind).expect("media"),
                bump_version: AtomicU32::new(moved.0),
                extra_link: AtomicU32::new(moved.1),
            };
            let before = calls();
            let again = read_topology(&moving).expect("second pair");
            assert_eq!(calls() - before, 4);
            assert_eq!(again.version, bind.version);
            assert_eq!(again.links.len(), top.links.len());
        }
        assert_eq!(calls(), 13);

        // Four failed pairs give up with EAGAIN.
        for n in [15, 17, 19, 21] {
            sim.fail_nth(Call::Topology, n, FailMode::After, libc::ENOSPC);
        }
        let error = read_topology(&*media).map(|_| ()).expect_err("EAGAIN");
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        assert_eq!(calls(), 21);
        assert_eq!(count_lines(&timeline, "dev device-info"), 5);

        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }

    /// A media node whose count call reports `count` objects of one kind.
    struct Huge {
        inner: Box<dyn NodeIo>,
        kind: usize,
        count: u32,
    }

    impl NodeIo for Huge {
        fn device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()> {
            self.inner.device_info(info)
        }

        fn topology(
            &self,
            top: &mut MediaV2Topology,
            bufs: Option<TopologyBufs<'_>>,
        ) -> io::Result<()> {
            assert!(bufs.is_none(), "a fill call after an oversized count");
            self.inner.topology(top, bufs)?;
            let slot = match self.kind {
                0 => &mut top.num_entities,
                1 => &mut top.num_interfaces,
                2 => &mut top.num_pads,
                _ => &mut top.num_links,
            };
            *slot = self.count;
            Ok(())
        }
    }

    #[test]
    fn topology_refuses_counts_above_the_bound_before_allocating() {
        let timeline = Timeline::default();
        let sim = Sim::lab(Arc::clone(&timeline), FakeClock::new());
        let r = lab();
        let bind = r.media.iter().find(|m| m.role == "cio2").expect("cio2");
        for kind in 0..4 {
            for count in [MAX_OBJECTS + 1, u32::MAX] {
                let huge = Huge {
                    inner: sim.open_media(bind).expect("media"),
                    kind,
                    count,
                };
                let before = count_lines(&timeline, "dev topology");
                let error = read_topology(&huge).map(|_| ()).expect_err("too many");
                assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{kind} {count}");
                assert_eq!(count_lines(&timeline, "dev topology") - before, 1);
            }
        }

        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }

    #[test]
    fn graph_records_match_the_contract_records() {
        let sim = Sim::lab(Timeline::default(), FakeClock::new());
        let r = lab();
        let mut rendered = BTreeSet::new();
        for bind in &r.media {
            let media = sim.open_media(bind).expect("media");
            let top = read_topology(&*media).expect("topology");
            assert_eq!(top.version, bind.version);
            let records = graph_records(&top).expect("records");
            let unique: BTreeSet<String> = records.iter().cloned().collect();
            assert_eq!(unique.len(), records.len(), "a repeated record");
            rendered.extend(unique);
        }
        let contract: BTreeSet<String> = r.graph.iter().cloned().collect();
        assert_eq!(rendered, contract);

        // Every reserved node is in exactly one of the graphs, with its
        // entity id and label, and its devnode is its interface's.
        let tops: Vec<Topology> = r
            .media
            .iter()
            .map(|bind| read_topology(&*sim.open_media(bind).expect("media")).expect("topology"))
            .collect();
        for node in &r.nodes {
            let found: Vec<&Topology> = tops
                .iter()
                .filter(|top| {
                    top.entities.iter().any(|e| {
                        e.id == node.entity_id
                            && label(&e.name).as_deref() == Some(node.entity.as_str())
                    })
                })
                .collect();
            assert_eq!(found.len(), 1, "{} in one graph", node.entity);
            let (major, minor, _) = devnode(found[0], node.entity_id).expect("devnode");
            assert_eq!((major, minor), (node.major, node.minor), "{}", node.entity);
        }

        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }

    #[test]
    fn binding_check_refuses_a_wrong_ir_route() {
        let r = lab();
        assert_eq!(check_binding(&r, &r.front, &r.ir), Ok(()));

        let edited = |from: &str, to: Option<&str>| {
            let mut changed = r.clone();
            let at = changed
                .graph
                .iter()
                .position(|g| g == from)
                .expect("record to edit");
            match to {
                Some(to) => changed.graph[at] = to.to_string(),
                None => {
                    changed.graph.remove(at);
                }
            }
            changed
        };

        let not_a_sensor = edited(
            "entity cio2 ov7251_4-0060 0x20001 source",
            Some("entity cio2 ov7251_4-0060 0x20002 source"),
        );
        let no_source_pad = edited(
            "entity cio2 ipu3-csi2_1 0x5002 must-connect-sink source",
            Some("entity cio2 ipu3-csi2_1 0x5002 must-connect-sink"),
        );
        let mut second_link = r.clone();
        second_link
            .graph
            .push("link cio2 ov8865_3-0010:0 ipu3-csi2_1:0 0x0".to_string());
        for wrong in [&not_a_sensor, &no_source_pad, &second_link] {
            assert_eq!(
                check_binding(wrong, &wrong.front, &wrong.ir),
                Err(BindingError::Ir)
            );
        }

        // The same rules hold the front route.
        let front_moved = edited(
            "entity cio2 ov5693_2-0036 0x20001 source",
            Some("entity cio2 ov5693_2-0036 0x20002 source"),
        );
        assert_eq!(
            check_binding(&front_moved, &front_moved.front, &front_moved.ir),
            Err(BindingError::Front)
        );
    }

    #[test]
    fn binding_check_pins_each_route_rule() {
        let r = lab();
        let edited = |from: &str, to: Option<&str>| {
            let mut changed = r.clone();
            let at = changed
                .graph
                .iter()
                .position(|g| g == from)
                .expect("record to edit");
            match to {
                Some(to) => changed.graph[at] = to.to_string(),
                None => {
                    changed.graph.remove(at);
                }
            }
            changed
        };
        let ir = |wrong: &Reservation| check_binding(wrong, &wrong.front, &wrong.ir);

        // The sensor's pad 0 is a source, the receiver's pad 0 a sink and
        // the video node's pad 0 a sink.
        for (from, to) in [
            (
                "entity cio2 ov7251_4-0060 0x20001 source",
                "entity cio2 ov7251_4-0060 0x20001 sink",
            ),
            (
                "entity cio2 ipu3-csi2_1 0x5002 must-connect-sink source",
                "entity cio2 ipu3-csi2_1 0x5002 source source",
            ),
            (
                "entity cio2 ipu3-cio2_1 0x10001 must-connect-sink",
                "entity cio2 ipu3-cio2_1 0x10001 source",
            ),
        ] {
            assert_eq!(ir(&edited(from, Some(to))), Err(BindingError::Ir), "{to}");
        }

        // The receiver-to-video link is missing.
        let unlinked = edited("link cio2 ipu3-csi2_1:1 ipu3-cio2_1:0 0x3", None);
        assert_eq!(ir(&unlinked), Err(BindingError::Ir));

        // The same-port rule alone: receiver 1 linked to video node 0.
        let mut other_port = r.clone();
        other_port
            .graph
            .push("link cio2 ipu3-csi2_1:1 ipu3-cio2_0:0 0x0".to_string());
        other_port.ir.video = "ipu3-cio2_0".into();
        assert_eq!(ir(&other_port), Err(BindingError::Ir));

        // The front's ImgU: its function, and its name's prefix.
        let not_imgu = edited(
            "entity imgu ipu3-imgu_1 0x4006 sink sink source source source",
            Some("entity imgu ipu3-imgu_1 0x4007 sink sink source source source"),
        );
        assert_eq!(ir(&not_imgu), Err(BindingError::Front));
        let mut renamed = r.clone();
        renamed
            .graph
            .push("entity imgu imgu_1 0x4006 sink".to_string());
        renamed.front.imgu = "imgu_1".into();
        assert_eq!(ir(&renamed), Err(BindingError::Front));
    }

    /// A one-entity `ipu3-cio2` graph with one pad of each `flags` value.
    fn one_entity(flags: &[u32]) -> Topology {
        let mut info: MediaDeviceInfo = zeroed();
        info.driver[..9].copy_from_slice(b"ipu3-cio2");
        info.model[..15].copy_from_slice(b"Intel IPU3 CIO2");
        let mut entity: MediaV2Entity = zeroed();
        entity.id = 1;
        entity.name[..11].copy_from_slice(b"ipu3-csi2 0");
        entity.function = 0x5002;
        let pads = (0u32..)
            .zip(flags)
            .map(|(index, &f)| {
                let mut pad: MediaV2Pad = zeroed();
                pad.id = 0x0100_0000 | (index + 1);
                pad.entity_id = 1;
                pad.index = index;
                pad.flags = f;
                pad
            })
            .collect();
        Topology {
            version: 1,
            info,
            entities: vec![entity],
            interfaces: Vec::new(),
            pads,
            links: Vec::new(),
        }
    }

    #[test]
    fn graph_records_name_must_connect_pads() {
        let must_connect_sink = MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT;
        assert_eq!(
            graph_records(&one_entity(&[must_connect_sink, MEDIA_PAD_FL_SOURCE])),
            Ok(vec![
                "media cio2 ipu3-cio2 Intel_IPU3_CIO2".to_string(),
                "entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source".to_string(),
            ])
        );
        assert_eq!(
            graph_records(&one_entity(&[MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SOURCE])),
            Ok(vec![
                "media cio2 ipu3-cio2 Intel_IPU3_CIO2".to_string(),
                "entity cio2 ipu3-csi2_0 0x5002 sink source".to_string(),
            ])
        );
    }

    #[test]
    fn other_pad_flags_still_refuse() {
        // The pinned media.h defines only SINK, SOURCE and MUST_CONNECT, so a record cannot name this flag.
        const UNDEFINED_PAD_FLAG: u32 = 1 << 3;
        assert_eq!(
            graph_records(&one_entity(&[MEDIA_PAD_FL_SINK | UNDEFINED_PAD_FLAG])),
            Err(GraphError::Pads)
        );
        assert_eq!(
            graph_records(&one_entity(&[
                MEDIA_PAD_FL_SOURCE | MEDIA_PAD_FL_MUST_CONNECT
            ])),
            Err(GraphError::Pads)
        );
        assert_eq!(
            graph_records(&one_entity(&[MEDIA_PAD_FL_MUST_CONNECT])),
            Err(GraphError::Pads)
        );
    }

    #[test]
    fn fake_reports_must_connect_pads() {
        let sim = Sim::lab(Timeline::default(), FakeClock::new());
        let r = lab();
        let bind = r.media.iter().find(|m| m.role == "cio2").expect("cio2");
        let top = read_topology(&*sim.open_media(bind).expect("media")).expect("topology");
        let flags = |name: &str, index: u32| {
            let entity = top
                .entities
                .iter()
                .find(|e| label(&e.name).as_deref() == Some(name))
                .expect("entity");
            top.pads
                .iter()
                .find(|p| p.entity_id == entity.id && p.index == index)
                .expect("pad")
                .flags
        };
        let must_connect_sink = MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT;
        for n in 0..4 {
            assert_eq!(flags(&format!("ipu3-csi2_{n}"), 0), must_connect_sink);
            assert_eq!(flags(&format!("ipu3-csi2_{n}"), 1), MEDIA_PAD_FL_SOURCE);
            assert_eq!(flags(&format!("ipu3-cio2_{n}"), 0), must_connect_sink);
        }
        assert_eq!(flags("ov5693_2-0036", 0), MEDIA_PAD_FL_SOURCE);

        assert!(!sim.armed_outside_stream());
        assert_eq!(sim.strobe(), (0, 0));
    }

    #[test]
    fn binding_check_accepts_must_connect_or_plain_sinks() {
        assert!(LAB.contains("entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source\n"));
        assert!(LAB.contains("entity cio2 ipu3-cio2_1 0x10001 must-connect-sink\n"));
        let r = lab();
        assert_eq!(check_binding(&r, &r.front, &r.ir), Ok(()));

        let plain = parse_reservation(&LAB.replace("must-connect-sink", "sink"))
            .expect("plain sinks parse");
        assert_eq!(check_binding(&plain, &plain.front, &plain.ir), Ok(()));

        assert!(
            parse_reservation(&LAB.replace("must-connect-sink", "must-connect-source")).is_err()
        );
        assert!(parse_reservation(&LAB.replace("must-connect-sink", "must-connect")).is_err());
    }

    #[test]
    fn graph_records_render_ancillary_links_and_reject_unknown_link_types() {
        use crate::uapi::{
            MEDIA_ENT_F_CAM_SENSOR, MEDIA_ENT_F_LENS, MEDIA_LNK_FL_ENABLED, MEDIA_LNK_FL_IMMUTABLE,
        };
        let mut info: MediaDeviceInfo = zeroed();
        info.driver[..9].copy_from_slice(b"ipu3-cio2");
        info.model[..15].copy_from_slice(b"Intel IPU3 CIO2");
        let mut sensor: MediaV2Entity = zeroed();
        sensor.id = 10;
        sensor.name[..13].copy_from_slice(b"ov8865 3-0010");
        sensor.function = MEDIA_ENT_F_CAM_SENSOR;
        let mut lens: MediaV2Entity = zeroed();
        lens.id = 20;
        lens.name[..13].copy_from_slice(b"dw9719 6-000c");
        lens.function = MEDIA_ENT_F_LENS;
        let mut pad: MediaV2Pad = zeroed();
        pad.id = 0x0100_0001;
        pad.entity_id = 10;
        pad.index = 0;
        pad.flags = MEDIA_PAD_FL_SOURCE;
        let mut anc: MediaV2Link = zeroed();
        anc.id = 0x0200_0001;
        anc.source_id = 10;
        anc.sink_id = 20;
        anc.flags = MEDIA_LNK_FL_ANCILLARY_LINK | MEDIA_LNK_FL_IMMUTABLE | MEDIA_LNK_FL_ENABLED;

        let top = Topology {
            version: 1,
            info,
            entities: vec![sensor, lens],
            interfaces: Vec::new(),
            pads: vec![pad],
            links: vec![anc],
        };
        assert_eq!(
            graph_records(&top),
            Ok(vec![
                "media cio2 ipu3-cio2 Intel_IPU3_CIO2".to_string(),
                "entity cio2 ov8865_3-0010 0x20001 source".to_string(),
                "entity cio2 dw9719_6-000c 0x20003".to_string(),
                "ancillary cio2 ov8865_3-0010 dw9719_6-000c 0x20000003".to_string(),
            ])
        );

        let mut bad_top = top;
        bad_top.links[0].flags = (3 << 28) | MEDIA_LNK_FL_ENABLED;
        assert_eq!(graph_records(&bad_top), Err(GraphError::Dangling));
    }
}

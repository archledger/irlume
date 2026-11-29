// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The IR phase of a lab operation, in the nine steps of design section 4,
//! and the IR fault policy that decides each step's outcome.
//!
//! [`IrPhase::bind`] runs steps 1 to 5: it binds and configures the route
//! and leaves the link enabled and the formats set. It requests no buffer
//! and starts no stream.

use std::fmt;

use crate::dev::{Clock, NodeIo, Parked};
use crate::ip3y::Geometry;
use crate::journal::{Journal, LinkState};
use crate::reservation::BindNode;

mod bind;
mod burst;
mod finish;

pub use burst::{Burst, BurstPlan, IrFrame};

/// What one IR phase binds and sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrSpec {
    /// The OV7251's subdevice.
    pub sensor: BindNode,
    /// The CSI-2 receiver's subdevice.
    pub csi2: BindNode,
    /// The CIO2 capture node.
    pub video: BindNode,
    /// The topology version the CIO2 media node's `bind-media` record
    /// reserved. Every topology read of the phase must report it before
    /// any id from that read is used: a re-registered graph can render the
    /// same records with other identities.
    pub topology_version: u64,
    /// The sensor's media bus code, from the `ir` record.
    pub code: u32,
    /// The frame size: 640x480 for the lab sensor.
    pub geometry: Geometry,
    /// The phase's ordinal, 1 to 3, which names its `undo` record.
    pub ordinal: u8,
    /// `ir-exposure`.
    pub exposure: i32,
    /// `ir-gain`.
    pub gain: i32,
}

/// What a phase shares with the operation: the media node, the journal and
/// the operation's identity.
pub struct PhaseIo<'a> {
    /// The CIO2 media node.
    pub media: &'a dyn NodeIo,
    /// The operation's journal.
    pub journal: &'a Journal,
    /// The reservation's nonce.
    pub nonce: &'a str,
    /// SHA-256 of the operation line.
    pub digest: [u8; 32],
    /// `CLOCK_MONOTONIC`.
    pub clock: &'a dyn Clock,
}

/// A step of the IR phase, as a fault names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IrStep {
    Topology,
    Bind,
    ControlPreflight,
    UndoRecord,
    EnableLink,
    SensorFormat,
    ReceiverFormat,
    VideoFormat,
    Buffers,
    Queue,
    Start,
    Clearance,
    ArmRecord,
    Arm,
    Capture,
    Readback,
    Disarm,
    PortsIdle,
    Stop,
    Unmap,
    Release,
    RestoreLink,
    Close,
    ClearUndo,
}

impl IrStep {
    /// The step's name in kebab case, the `<step>` of a `refused-at-<step>`
    /// token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Topology => "topology",
            Self::Bind => "bind",
            Self::ControlPreflight => "control-preflight",
            Self::UndoRecord => "undo-record",
            Self::EnableLink => "enable-link",
            Self::SensorFormat => "sensor-format",
            Self::ReceiverFormat => "receiver-format",
            Self::VideoFormat => "video-format",
            Self::Buffers => "buffers",
            Self::Queue => "queue",
            Self::Start => "start",
            Self::Clearance => "clearance",
            Self::ArmRecord => "arm-record",
            Self::Arm => "arm",
            Self::Capture => "capture",
            Self::Readback => "readback",
            Self::Disarm => "disarm",
            Self::PortsIdle => "ports-idle",
            Self::Stop => "stop",
            Self::Unmap => "unmap",
            Self::Release => "release",
            Self::RestoreLink => "restore-link",
            Self::Close => "close",
            Self::ClearUndo => "clear-undo",
        }
    }
}

/// The outcome of a fault, as the IR fault policy assigns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The phase refused. Formats and controls it set before the refusal
    /// stay as set. A refusal of `bind` restored the link it had enabled,
    /// or changed nothing. A refusal of `burst` at `Buffers` restored the
    /// link, which [`IrPhase::link_restored`] then reports. A refusal of
    /// `burst` from `Queue` on drained the stream but leaves the link
    /// enabled and `undo.<ordinal>` present: the caller still owes
    /// [`IrPhase::finish`], after the supervisor's confirmation.
    Refused,
    /// The state is unresolved: nothing further is written to any device.
    Held,
}

/// A fault of the IR phase.
#[derive(Debug)]
pub struct IrFault {
    /// The step that failed.
    pub step: IrStep,
    /// The failed call's errno, when it had one.
    pub errno: Option<i32>,
    /// The policy's outcome.
    pub outcome: FaultOutcome,
    /// On a hold, the nodes the phase had open, which must stay open;
    /// `None` on a refusal, and on a hold from a method that leaves the
    /// phase its nodes.
    pub parked: Option<Parked>,
    /// The burst issued the strobe write of 1 before the fault; always
    /// `false` outside `burst`.
    pub armed: bool,
    /// What the burst observed before the fault; zeros outside `burst`
    /// and for a fault before any dequeue.
    pub observed: Observed,
}

/// The counts a burst kept up to a fault, as [`Burst`] reports them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Observed {
    /// As [`Burst::pre_arm`].
    pub pre_arm: u32,
    /// As [`Burst::partial`].
    pub partial: u32,
    /// As [`Burst::gaps`].
    pub gaps: u32,
    /// As [`Burst::padding_chunks`].
    pub padding_chunks: u32,
}

/// One bound IR route: the sensor, receiver and video nodes, and the link
/// the phase enabled.
///
/// Dropping it closes the nodes and issues no ioctl. Closing the video node
/// makes the kernel stop its stream, so after a hold the caller keeps the
/// nodes through [`IrPhase::park`] instead.
pub struct IrPhase {
    sensor: Box<dyn NodeIo>,
    csi2: Box<dyn NodeIo>,
    video: Box<dyn NodeIo>,
    /// The sensor-to-receiver link: its pads and the flags before the
    /// phase enabled it.
    link: LinkState,
    /// The link's graph object id, in topology `version`.
    link_id: u32,
    /// The topology version reserved for the CIO2 media node, which every
    /// later read must report before `link_id` is used.
    version: u64,
    ordinal: u8,
    /// The frame size `bind` set, which `burst` checks the video format
    /// and every frame against.
    geometry: Geometry,
    /// Set when a refusal before any stream already restored the link.
    link_restored: bool,
}

impl IrPhase {
    /// Whether a refusal before any stream already restored the link, so
    /// that finishing the phase has nothing left to restore.
    #[must_use]
    pub fn link_restored(&self) -> bool {
        self.link_restored
    }

    /// Moves the open nodes out, to be kept open while a hold stands.
    #[must_use]
    pub fn park(self) -> Parked {
        Parked::new(vec![self.sensor, self.csi2, self.video])
    }
}

impl fmt::Debug for IrPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrPhase")
            .field("link", &self.link)
            .field("link_id", &self.link_id)
            .field("version", &self.version)
            .field("ordinal", &self.ordinal)
            .field("link_restored", &self.link_restored)
            .finish_non_exhaustive()
    }
}

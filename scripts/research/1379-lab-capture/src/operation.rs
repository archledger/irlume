// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! One lab operation, from the supervisor's operation line to `complete`,
//! `refused` or a hold.
//!
//! [`parse_operation`] reads the operation line: `operation v1`, then one
//! `key=value` token per field, in [`FIELDS`] order. [`Operation`] keeps the
//! line it was parsed from, so [`Operation::digest`] is the SHA-256 of
//! exactly the bytes passed to [`parse_operation`]. [`accept_operation`]
//! receives and answers that line; [`run_operation`] then records the
//! attempt, runs the three phases (the IR phase through [`IrPhase`], the RGB
//! phase through a [`HelperRunner`]), writes a receipt for each phase that
//! passes its after-phase checks, restores the graph, releases and resolves
//! the attempt, or holds with every open node parked.

use std::ffi::{CStr, CString};
use std::fmt;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::channel::{Channel, PhaseOutcome, ProtocolError, SupervisorLine, WorkerLine};
use crate::dev::{zeroed, Clock, NodeFactory, NodeIo, Parked};
use crate::helper::memfd::{HelperContract, CONTRACT_ID};
use crate::helper::protocol::KIND_STOP_REPORT;
use crate::helper::spawn::{check_helper, run_helper, HelperOutcome, HelperSpec};
use crate::ip3y::Geometry;
use crate::ir::{BurstPlan, FaultOutcome, IrFault, IrPhase, IrSpec, Observed, PhaseIo};
use crate::journal::{Disposition, Journal, Unresolved};
use crate::receipts::{write_receipt, IrCounts, Receipt, ReceiptFrame};
use crate::reservation::{parse_reservation, HelperBinding, Reservation, State};
use crate::sha256;
use crate::topology::{check_binding, graph_records, read_topology};
use crate::uapi::{
    MediaLinkDesc, V4l2MbusFramefmt, MEDIA_LNK_FL_ENABLED, MEDIA_LNK_FL_IMMUTABLE,
    V4L2_SUBDEV_FORMAT_ACTIVE,
};

/// The whole line's cap, checked before any field.
pub const MAX_LINE: usize = 512;

/// The fields of the operation line, in their required order.
pub const FIELDS: [&str; 19] = [
    "route",
    "nonce",
    "reservation",
    "journal",
    "helper",
    "armed",
    "rgb-mode",
    "rgb-frames",
    "rgb-deadline-ms",
    "ir-frames",
    "ir-exposure",
    "ir-gain",
    "ir-first-frame-ms",
    "ir-frame-ms",
    "clearance-ms",
    "phase-confirm-ms",
    "ports-ms",
    "control-ms",
    "helper-uid",
];

/// The phase order: `rgb-ir-rgb` or `ir-rgb-ir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    RgbIrRgb,
    IrRgbIr,
}

/// The RGB helper's capture mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbMode {
    Sim1280x960,
    Unit1280x960,
    Unit640x480,
}

/// What a phase captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseKind {
    Rgb,
    Ir,
}

/// One phase of an operation: its ordinal (1 to 3), kind, and whether its
/// IR burst arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Phase {
    pub ordinal: u8,
    pub kind: PhaseKind,
    pub armed: bool,
}

/// A parsed operation line. Each field holds the value of the line's field
/// of the same name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub route: Route,
    pub nonce: String,
    pub reservation: PathBuf,
    pub journal: PathBuf,
    pub helper: PathBuf,
    /// The armed IR ordinals, ascending; empty for `none`.
    pub armed: Vec<u8>,
    pub rgb_mode: RgbMode,
    pub rgb_frames: u32,
    pub rgb_deadline_ms: u32,
    pub ir_frames: u32,
    pub ir_exposure: i32,
    pub ir_gain: i32,
    pub ir_first_frame_ms: u32,
    pub ir_frame_ms: u32,
    pub clearance_ms: u32,
    pub phase_confirm_ms: u32,
    pub ports_ms: u32,
    pub control_ms: u32,
    pub helper_uid: u32,
    /// The line as received, the input of [`Operation::digest`].
    line: String,
}

impl Operation {
    /// The SHA-256 of the line this operation was parsed from.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256::digest(self.line.as_bytes())
    }

    /// The three phases in order, with their kinds and armed flags.
    #[must_use]
    pub fn phases(&self) -> [Phase; 3] {
        let [first, second, third] = self.route.kinds();
        [(1, first), (2, second), (3, third)].map(|(ordinal, kind)| Phase {
            ordinal,
            kind,
            armed: self.armed.contains(&ordinal),
        })
    }
}

impl Route {
    const fn kinds(self) -> [PhaseKind; 3] {
        match self {
            Self::RgbIrRgb => [PhaseKind::Rgb, PhaseKind::Ir, PhaseKind::Rgb],
            Self::IrRgbIr => [PhaseKind::Ir, PhaseKind::Rgb, PhaseKind::Ir],
        }
    }
}

/// Why an operation line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationError {
    /// More than [`MAX_LINE`] bytes.
    TooLong,
    /// A byte outside printable ASCII.
    NotPrintable,
    /// The line does not start with `operation v1`.
    Header,
    /// A token without `=`, or an empty token from a doubled, leading or
    /// trailing space.
    Malformed,
    /// A key not in [`FIELDS`].
    UnknownField,
    /// A field given twice.
    Repeated(&'static str),
    /// A field absent; the first in [`FIELDS`] order.
    Missing(&'static str),
    /// The first position whose field is not the one [`FIELDS`] puts there.
    Misordered(&'static str),
    /// A value outside its field's spelling or range.
    Invalid(&'static str),
}

impl OperationError {
    /// The refusal as an `operation-refused` reason, matching
    /// `[a-z0-9-]{1,64}`.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::TooLong => "too-long".into(),
            Self::NotPrintable => "not-printable".into(),
            Self::Header => "bad-header".into(),
            Self::Malformed => "malformed-field".into(),
            Self::UnknownField => "unknown-field".into(),
            Self::Repeated(field) => format!("repeated-{field}"),
            Self::Missing(field) => format!("missing-{field}"),
            Self::Misordered(field) => format!("misordered-{field}"),
            Self::Invalid(field) => format!("invalid-{field}"),
        }
    }
}

impl fmt::Display for OperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason())
    }
}

impl std::error::Error for OperationError {}

/// Parses the operation line, without its newline.
///
/// # Errors
///
/// Returns the first refusal: the line cap and printable check, then the
/// header and the field names, order and presence, then each value in
/// field order.
pub fn parse_operation(line: &str) -> Result<Operation, OperationError> {
    if line.len() > MAX_LINE {
        return Err(OperationError::TooLong);
    }
    if !line.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(OperationError::NotPrintable);
    }
    let mut tokens = line.split(' ');
    if tokens.next() != Some("operation") || tokens.next() != Some("v1") {
        return Err(OperationError::Header);
    }
    let mut fields: Vec<(usize, &str)> = Vec::with_capacity(FIELDS.len());
    for token in tokens {
        let (key, value) = token.split_once('=').ok_or(OperationError::Malformed)?;
        let index = FIELDS
            .iter()
            .position(|field| *field == key)
            .ok_or(OperationError::UnknownField)?;
        if fields.iter().any(|&(seen, _)| seen == index) {
            return Err(OperationError::Repeated(FIELDS[index]));
        }
        fields.push((index, value));
    }
    for (index, field) in FIELDS.iter().enumerate() {
        if !fields.iter().any(|&(seen, _)| seen == index) {
            return Err(OperationError::Missing(field));
        }
    }
    // Every field is present exactly once, so the first position that holds
    // another field is out of order.
    for (position, &(index, _)) in fields.iter().enumerate() {
        if index != position {
            return Err(OperationError::Misordered(FIELDS[position]));
        }
    }
    // Every field is now present once, so the lookup always finds it.
    let value = |field: &str| {
        fields
            .iter()
            .find(|&&(index, _)| FIELDS[index] == field)
            .map_or("", |&(_, value)| value)
    };
    let route = match value("route") {
        "rgb-ir-rgb" => Route::RgbIrRgb,
        "ir-rgb-ir" => Route::IrRgbIr,
        _ => return Err(OperationError::Invalid("route")),
    };
    let nonce = value("nonce");
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(OperationError::Invalid("nonce"));
    }
    let num = |field, min, max| number(field, value(field), min, max);
    let ms = |field| num(field, 1, 600_000);
    let exposure = |field| {
        num(field, 1, 100_000)
            .and_then(|v| i32::try_from(v).map_err(|_| OperationError::Invalid(field)))
    };
    let path = |field| absolute_path(field, value(field));
    Ok(Operation {
        route,
        nonce: nonce.to_owned(),
        reservation: path("reservation")?,
        journal: path("journal")?,
        helper: path("helper")?,
        armed: armed_ordinals(value("armed"), route)?,
        rgb_mode: match value("rgb-mode") {
            "sim-1280x960" => RgbMode::Sim1280x960,
            "unit-1280x960" => RgbMode::Unit1280x960,
            "unit-640x480" => RgbMode::Unit640x480,
            _ => return Err(OperationError::Invalid("rgb-mode")),
        },
        rgb_frames: num("rgb-frames", 1, 64)?,
        rgb_deadline_ms: ms("rgb-deadline-ms")?,
        ir_frames: num("ir-frames", 1, 64)?,
        ir_exposure: exposure("ir-exposure")?,
        ir_gain: exposure("ir-gain")?,
        ir_first_frame_ms: ms("ir-first-frame-ms")?,
        ir_frame_ms: ms("ir-frame-ms")?,
        clearance_ms: ms("clearance-ms")?,
        phase_confirm_ms: ms("phase-confirm-ms")?,
        ports_ms: ms("ports-ms")?,
        control_ms: ms("control-ms")?,
        // u32::MAX is (uid_t)-1, which names no user.
        helper_uid: num("helper-uid", 0, u32::MAX - 1)?,
        line: line.to_owned(),
    })
}

/// A decimal in `min..=max`, spelled without sign or leading zero.
fn number(field: &'static str, value: &str, min: u32, max: u32) -> Result<u32, OperationError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|c| c.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    canonical
        .then(|| value.parse::<u32>().ok())
        .flatten()
        .filter(|v| (min..=max).contains(v))
        .ok_or(OperationError::Invalid(field))
}

/// An absolute path of at most 100 bytes from `[A-Za-z0-9._/-]`.
fn absolute_path(field: &'static str, value: &str) -> Result<PathBuf, OperationError> {
    let ok = value.starts_with('/')
        && value.len() <= 100
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'));
    if ok {
        Ok(PathBuf::from(value))
    } else {
        Err(OperationError::Invalid(field))
    }
}

/// `none`, or IR ordinals of `route`, comma separated and strictly ascending.
fn armed_ordinals(value: &str, route: Route) -> Result<Vec<u8>, OperationError> {
    if value == "none" {
        return Ok(Vec::new());
    }
    let kinds = route.kinds();
    let mut out: Vec<u8> = Vec::new();
    for item in value.split(',') {
        let ordinal = match item {
            "1" => 1u8,
            "2" => 2,
            "3" => 3,
            _ => return Err(OperationError::Invalid("armed")),
        };
        let ir = kinds.get(usize::from(ordinal - 1)) == Some(&PhaseKind::Ir);
        if !ir || out.last().is_some_and(|&last| last >= ordinal) {
            return Err(OperationError::Invalid("armed"));
        }
        out.push(ordinal);
    }
    Ok(out)
}

/// Runs the RGB helper for one phase.
pub trait HelperRunner {
    /// Starts the helper under `contract` and waits for its outcome.
    ///
    /// # Errors
    ///
    /// A check, spawn or read error: the operation holds
    /// (`helper-spawn-failed`). A malformed control record is an outcome,
    /// [`HelperOutcome::MalformedControl`], not an error.
    fn run(&mut self, spec: &HelperSpec, contract: &HelperContract) -> io::Result<HelperOutcome>;
}

/// The stderr bytes [`SysHelperRunner`] keeps.
const STDERR_CAP: usize = 64 * 1024;

/// The real helper: [`check_helper`], then [`run_helper`]. The thread that
/// calls `run` is the helper's parent for `PR_SET_PDEATHSIG`, which fires
/// when that thread exits, so it must outlive an unreaped helper.
#[derive(Debug, Clone, Copy, Default)]
pub struct SysHelperRunner;

impl HelperRunner for SysHelperRunner {
    fn run(&mut self, spec: &HelperSpec, contract: &HelperContract) -> io::Result<HelperOutcome> {
        check_helper(spec)?;
        run_helper(spec, contract, STDERR_CAP)
    }
}

/// What the operation reads: the accepted line and the device opener.
pub struct OperationEnv {
    pub operation: Operation,
    pub factory: Box<dyn NodeFactory>,
}

/// What the operation writes through: the journal the caller opened, the
/// phase clock and the helper runner.
pub struct OperationIo {
    pub journal: Journal,
    pub clock: Box<dyn Clock>,
    pub helper: Box<dyn HelperRunner>,
}

/// How an operation ended.
#[derive(Debug)]
pub enum Exit {
    /// Every phase done, the graph restored, released and resolved.
    Complete,
    /// A bounded refusal: nothing was open or written, or the attempt was
    /// restored, released and resolved as refused.
    Refused(String),
    /// A hold: `parked` owns every node still open, which must stay open.
    Hold { reason: String, parked: Parked },
}

/// Sends `ready`, waits up to `wait` in real time for the operation line
/// and parses it, answering `operation-accepted` with its digest or
/// `operation-refused`. Nothing is opened or written.
///
/// # Errors
///
/// The refusal reason, matching `[a-z0-9-]{1,64}`: the parser's for a
/// malformed operation line, `unexpected-line` or `malformed-line` for
/// another line, `unexpected-line` too for any line already waiting
/// behind a valid operation line (all answered with `operation-refused`),
/// and, with no
/// answer, `ready-failed`, `operation-timeout`, `channel-error` (an I/O
/// error or end of file) or `accept-failed`.
pub fn accept_operation(channel: &mut Channel, wait: Duration) -> Result<Operation, String> {
    let refuse = |channel: &mut Channel, reason: &str| {
        let _ = channel.send(&WorkerLine::OperationRefused {
            reason: reason.to_owned(),
        });
        Err(reason.to_owned())
    };
    if channel.send(&WorkerLine::Ready).is_err() {
        return Err("ready-failed".into());
    }
    let line = match channel.recv(wait) {
        Ok(Some(SupervisorLine::Operation(line))) => line,
        Ok(Some(_)) => return refuse(channel, "unexpected-line"),
        Ok(None) => return Err("operation-timeout".into()),
        Err(ProtocolError::Malformed(_)) => return refuse(channel, "malformed-line"),
        Err(ProtocolError::Io(_)) => return Err("channel-error".into()),
    };
    match parse_operation(&line) {
        Ok(operation) => {
            // A line already waiting, such as `go` written with the
            // operation line, was sent before the acceptance it answers.
            match channel.quiet() {
                Ok(()) => {}
                Err(ProtocolError::Malformed(_)) => return refuse(channel, "unexpected-line"),
                Err(ProtocolError::Io(_)) => return Err("channel-error".into()),
            }
            let accepted = WorkerLine::OperationAccepted {
                digest: operation.digest(),
            };
            if channel.send(&accepted).is_err() {
                return Err("accept-failed".into());
            }
            Ok(operation)
        }
        Err(error) => refuse(channel, &error.reason()),
    }
}

/// Runs an accepted operation from `go` to `complete`, `refused` or a
/// hold: design section 2 read with lab boundary section 1. Nothing is
/// opened before the attempt record is synced, and no phase begins before
/// the previous one is confirmed. The calling thread is the parent of every
/// helper a [`SysHelperRunner`] spawns, for `PR_SET_PDEATHSIG`, which fires
/// when that thread exits: it must outlive an unreaped helper, so run this
/// on a thread that lives as long as the process.
pub fn run_operation(env: &OperationEnv, io: &mut OperationIo, channel: &mut Channel) -> Exit {
    let mut run = Run {
        op: &env.operation,
        factory: &*env.factory,
        journal: &io.journal,
        clock: &*io.clock,
        helper: &mut *io.helper,
        channel,
        media: Vec::new(),
    };
    match run.operate() {
        Ok(exit) => exit,
        Err(End::Refused(reason)) => {
            let _ = run.channel.send(&WorkerLine::Refused {
                reason: reason.clone(),
            });
            Exit::Refused(reason)
        }
        Err(End::Hold(reason, extra)) => {
            let _ = run.channel.send(&WorkerLine::Hold {
                reason: reason.clone(),
            });
            let mut parked = Parked::new(run.media.drain(..).map(|m| m.node).collect());
            if let Some(extra) = extra {
                parked.absorb(extra);
            }
            Exit::Hold { reason, parked }
        }
    }
}

/// Why the operation stops early: a refusal before anything is open or
/// written, or a hold with the nodes it must keep beyond the media nodes.
#[derive(Debug)]
enum End {
    Refused(String),
    Hold(String, Option<Parked>),
}

fn hold(reason: &str) -> End {
    End::Hold(reason.to_owned(), None)
}

fn hold_with(reason: &str, parked: Parked) -> End {
    End::Hold(reason.to_owned(), Some(parked))
}

fn refused(reason: &str) -> End {
    End::Refused(reason.to_owned())
}

/// How one phase's own steps ended.
struct PhaseResult {
    outcome: PhaseOutcome,
    /// An IR phase whose link is still enabled: `finish` restores it.
    phase: Option<IrPhase>,
    /// The phase's receipt, written only once its after-phase checks pass.
    receipt: Receipt,
}

const fn ms(value: u32) -> Duration {
    Duration::from_millis(value as u64)
}

fn token(outcome: &PhaseOutcome) -> String {
    match outcome {
        PhaseOutcome::Done => "done".into(),
        PhaseOutcome::RefusedAt { step } => format!("refused-at-{step}"),
    }
}

/// One running operation.
struct Run<'a> {
    op: &'a Operation,
    factory: &'a dyn NodeFactory,
    journal: &'a Journal,
    clock: &'a dyn Clock,
    helper: &'a mut dyn HelperRunner,
    channel: &'a mut Channel,
    /// The media nodes, open from step 4 on.
    media: Vec<MediaNode>,
}

/// One open media node: its role and the topology version the
/// reservation's `bind-media` record reserved for it.
struct MediaNode {
    role: String,
    version: u64,
    node: Box<dyn NodeIo>,
}

impl Run<'_> {
    fn send(&mut self, line: &WorkerLine) -> Result<(), End> {
        self.channel.send(line).map_err(|_| hold("protocol"))
    }

    /// Sends a line the supervisor answers, once [`Channel::quiet`] shows
    /// that no supervisor line, a `hold` among them, is already waiting:
    /// every supervisor line answers a request, so one that came first is
    /// out of order.
    fn request(&mut self, line: &WorkerLine) -> Result<(), End> {
        self.channel.quiet().map_err(|_| hold("protocol"))?;
        self.send(line)
    }

    fn operate(&mut self) -> Result<Exit, End> {
        let op = self.op;
        // Step 1, the second half: `go`.
        match self.channel.recv(ms(op.control_ms)) {
            Ok(Some(SupervisorLine::Go)) => {}
            Ok(None) => return Err(refused("go-missing")),
            Ok(Some(_)) | Err(ProtocolError::Malformed(_)) => return Err(refused("go-unexpected")),
            Err(ProtocolError::Io(_)) => return Err(refused("channel-error")),
        }
        // Step 2: nothing is opened or written. The journal comes first, so
        // that any start which finds an unresolved record holds.
        self.check_journal()?;
        let reservation = self.check_reservation()?;
        let spec = ir_spec(&reservation, op).ok_or_else(|| refused("reservation-invalid"))?;
        // Every `fmt` state names a node the operation can open to read it.
        let unbound = reservation.states.iter().any(|s| {
            matches!(s, State::Format(f) if !reservation.nodes.iter().any(|n| n.entity == f.entity))
        });
        if unbound {
            return Err(refused("reservation-invalid"));
        }
        // Step 3: the attempt record, before the first handle.
        self.journal
            .begin(&op.nonce, op.route, &op.digest())
            .map_err(|_| hold("attempt-record-failed"))?;
        self.send(&WorkerLine::AttemptRecorded)?;
        // Step 4: the media nodes and both graphs.
        for bind in &reservation.media {
            let node = self
                .factory
                .open_media(bind)
                .map_err(|_| hold("graph-unreadable"))?;
            self.media.push(MediaNode {
                role: bind.role.clone(),
                version: bind.version,
                node,
            });
        }
        if self.live_graph().map_err(hold)? != sorted(reservation.graph.clone()) {
            return Err(hold("graph-mismatch"));
        }
        // Steps 5 and 6: each phase, then its confirmation and checks.
        let mut refusal = None;
        for phase in op.phases() {
            self.send(&WorkerLine::PhaseBegin {
                ordinal: phase.ordinal,
                kind: phase.kind,
            })?;
            let result = match phase.kind {
                PhaseKind::Rgb => self.rgb_phase(phase, &reservation)?,
                PhaseKind::Ir => self.ir_phase(phase, &spec, &reservation)?,
            };
            let end = WorkerLine::PhaseEnd {
                ordinal: phase.ordinal,
                kind: phase.kind,
                outcome: result.outcome.clone(),
            };
            if let Err(error) = self.request(&end) {
                // A live phase is parked, never dropped.
                return Err(match result.phase {
                    Some(ir) => hold_with("protocol", ir.park()),
                    None => error,
                });
            }
            self.after_phase(phase, result.phase, &reservation)?;
            // A receipt exists only for a phase that passed its after-phase
            // checks, so `formats checked` reports a comparison that ran
            // and matched.
            write_receipt(self.journal, phase.ordinal, &result.receipt)
                .map_err(|_| hold("receipt-failed"))?;
            if result.outcome != PhaseOutcome::Done {
                refusal = Some(token(&result.outcome));
                break;
            }
        }
        // Step 7: every link back to its record.
        self.restore(&reservation)?;
        self.send(&WorkerLine::GraphRestored)?;
        // Step 8: release once, then resolve.
        self.request(&WorkerLine::ReleaseRequest)?;
        match self.channel.recv(ms(op.control_ms)) {
            Ok(Some(SupervisorLine::Released)) => {}
            Ok(Some(SupervisorLine::Hold { .. })) => return Err(hold("supervisor-hold")),
            Ok(None) => return Err(hold("release-missing")),
            Ok(Some(_)) | Err(_) => return Err(hold("protocol")),
        }
        let disposition = if refusal.is_some() {
            Disposition::Refused
        } else {
            Disposition::Complete
        };
        self.journal
            .resolve(disposition)
            .map_err(|_| hold("resolve-failed"))?;
        // The attempt is resolved: a failed last line changes nothing.
        let exit = match refusal {
            Some(reason) => {
                let _ = self.channel.send(&WorkerLine::Refused {
                    reason: reason.clone(),
                });
                Exit::Refused(reason)
            }
            None => {
                let _ = self.channel.send(&WorkerLine::Complete);
                Exit::Complete
            }
        };
        self.media.clear();
        Ok(exit)
    }

    /// Step 2's reservation checks: read, parse, nonce, binding, and the
    /// `stat` of every bound path, which opens nothing.
    fn check_reservation(&self) -> Result<Reservation, End> {
        let text = read_reservation(&self.op.reservation)
            .map_err(|_| refused("reservation-unreadable"))?;
        let reservation = parse_reservation(&text).map_err(|_| refused("reservation-invalid"))?;
        if reservation.nonce != self.op.nonce {
            return Err(refused("reservation-nonce"));
        }
        check_binding(&reservation, &reservation.front, &reservation.ir)
            .map_err(|_| refused("reservation-binding"))?;
        let bound = reservation
            .media
            .iter()
            .map(|m| (&m.path, m.major, m.minor, m.inode))
            .chain(
                reservation
                    .nodes
                    .iter()
                    .map(|n| (&n.path, n.major, n.minor, n.inode)),
            );
        for (path, major, minor, inode) in bound {
            if !self.factory.same_node(Path::new(path), major, minor, inode) {
                return Err(refused("binding-changed"));
            }
        }
        Ok(reservation)
    }

    /// Step 2's journal checks: the line names the directory the journal
    /// holds, no record is unresolved, and the directory is unused. A line
    /// naming another journal is refused before any record is read. A
    /// journal whose records cannot be read holds: a record that cannot be
    /// read is unresolved state, which a refusal would wrongly call none.
    fn check_journal(&self) -> Result<(), End> {
        match self.journal.is_dir_at(&self.op.journal) {
            Ok(true) => {}
            Ok(false) | Err(_) => return Err(refused("journal-mismatch")),
        }
        match self.journal.unresolved() {
            Ok(None) => {}
            Ok(Some(Unresolved::Attempt)) => return Err(hold("unresolved-attempt")),
            Ok(Some(Unresolved::Undo(_))) => return Err(hold("unresolved-undo")),
            Ok(Some(Unresolved::Arm(_))) => return Err(hold("unresolved-arm")),
            Err(_) => return Err(hold("journal-unreadable")),
        }
        match self.journal.used() {
            Ok(false) => Ok(()),
            Ok(true) => Err(refused("journal-used")),
            Err(_) => Err(hold("journal-unreadable")),
        }
    }

    /// Both graphs' records, sorted. Each live topology version must be
    /// the one reserved for that node (`bind-media`), as the C++ contract
    /// requires (`lab_contract.cpp:714-716`): a re-registered graph can
    /// render the same records with other identities. A differing version
    /// holds `graph-mismatch`. The error is the hold reason.
    fn live_graph(&self) -> Result<Vec<String>, &'static str> {
        let mut records = Vec::new();
        for media in &self.media {
            let top = read_topology(&*media.node).map_err(|_| "graph-unreadable")?;
            if top.version != media.version {
                return Err("graph-mismatch");
            }
            records.extend(graph_records(&top).map_err(|_| "graph-unreadable")?);
        }
        Ok(sorted(records))
    }

    /// Resets any phase-1 front links before a subsequent RGB phase when running
    /// under supervisor-bound helper directories (`rgb-ir-rgb` Phase 3).
    fn restore_before_rgb(&mut self, reservation: &Reservation, ordinal: u8) -> Result<(), End> {
        if !reservation.helper_bindings.is_empty() && ordinal > 1 {
            self.restore(reservation)?;
        }
        Ok(())
    }

    /// An RGB phase through the helper, as the helper outcome table says,
    /// and its receipt, which the caller writes after the after-phase checks.
    fn rgb_phase(&mut self, phase: Phase, reservation: &Reservation) -> Result<PhaseResult, End> {
        self.restore_before_rgb(reservation, phase.ordinal)?;
        let op = self.op;
        let home = if !reservation.helper_bindings.is_empty() {
            let (home_binding, _) = reservation
                .helper_bindings
                .get(&u32::from(phase.ordinal))
                .ok_or_else(|| hold("helper-home-failed"))?;
            if op.helper_uid != 0 && op.helper_uid != home_binding.uid {
                return Err(hold("helper-home-failed"));
            }
            check_bound_home(home_binding, None).map_err(|_| hold("helper-home-failed"))?
        } else {
            // Made through the held journal directory when no supervisor binding exists.
            let name = format!("helper-home.{}", phase.ordinal);
            self.journal
                .create_dir(&name, 0o700)
                .map_err(|_| hold("helper-home-failed"))?;
            op.journal.join(name)
        };
        let spec = HelperSpec {
            program: op.helper.clone(),
            prefix_args: Vec::new(),
            uid: op.helper_uid,
            helper_home: home,
            expected_parent: libc::pid_t::try_from(std::process::id())
                .map_err(|_| hold("helper-spawn-failed"))?,
        };
        let contract = HelperContract {
            id: CONTRACT_ID,
            mode: op.rgb_mode,
            frames: op.rgb_frames,
            deadline: ms(op.rgb_deadline_ms),
        };
        let (outcome, frames) = match self.helper.run(&spec, &contract) {
            Err(_) => return Err(hold("helper-spawn-failed")),
            Ok(HelperOutcome::Exited {
                code: 0,
                output,
                messages,
                ..
            }) => {
                let mut stop_reports = messages.iter().filter(|m| m.kind == KIND_STOP_REPORT);
                let clean_stop = match (stop_reports.next(), stop_reports.next()) {
                    (Some(m), None) => m.code == 0 && m.arg == 0,
                    _ => false,
                };
                if !clean_stop {
                    return Err(hold("helper-malformed-output"));
                }
                let frames = output
                    .parse(&contract)
                    .map_err(|_| hold("helper-malformed-output"))?;
                (PhaseOutcome::Done, frames)
            }
            Ok(HelperOutcome::Exited {
                code: code @ (2 | 3),
                ..
            }) => (
                PhaseOutcome::RefusedAt {
                    step: format!("helper-{code}"),
                },
                Vec::new(),
            ),
            Ok(HelperOutcome::Exited { .. }) => return Err(hold("helper-exited")),
            Ok(HelperOutcome::Signalled { .. }) => return Err(hold("helper-signalled")),
            Ok(HelperOutcome::Killed { .. }) => return Err(hold("helper-killed")),
            Ok(HelperOutcome::Unreaped { pidfd }) => {
                let mut parked = Parked::new(Vec::new());
                if let Some(fd) = pidfd {
                    parked.park_fd(fd);
                }
                return Err(hold_with("helper-unreaped", parked));
            }
            Ok(HelperOutcome::MalformedControl { .. }) => {
                return Err(hold("helper-malformed-output"))
            }
        };
        let receipt = Receipt {
            ordinal: phase.ordinal,
            kind: PhaseKind::Rgb,
            outcome: token(&outcome),
            frames: frames
                .iter()
                .map(|f| ReceiptFrame {
                    sequence: f.sequence,
                    timestamp: f.timestamp,
                    digest: f.digest,
                })
                .collect(),
            ir: None,
        };
        Ok(PhaseResult {
            outcome,
            phase: None,
            receipt,
        })
    }

    /// An IR phase: `bind`, `burst` and its receipt, which the caller
    /// writes after the after-phase checks. A hold parks the nodes at once;
    /// a refusal keeps a phase whose link is still enabled.
    fn ir_phase(
        &mut self,
        phase: Phase,
        spec: &IrSpec,
        reservation: &Reservation,
    ) -> Result<PhaseResult, End> {
        let op = self.op;
        let spec = IrSpec {
            ordinal: phase.ordinal,
            ..spec.clone()
        };
        let plan = BurstPlan {
            frames: op.ir_frames,
            first_frame: ms(op.ir_first_frame_ms),
            per_frame: ms(op.ir_frame_ms),
            clearance: ms(op.clearance_ms),
            ports: ms(op.ports_ms),
        };
        let cio2 = cio2(&self.media)?;
        let mut pio = PhaseIo {
            media: cio2,
            journal: self.journal,
            nonce: &op.nonce,
            digest: op.digest(),
            clock: self.clock,
        };
        // The receipt's counts: those of a completed burst, or what a
        // refused burst observed before its fault.
        let (outcome, kept, burst, armed, observed) =
            match IrPhase::bind(&spec, &mut pio, self.factory) {
                Err(fault) => match fault.outcome {
                    FaultOutcome::Held => return Err(ir_hold(fault)),
                    FaultOutcome::Refused => (
                        PhaseOutcome::RefusedAt {
                            step: fault.step.token().into(),
                        },
                        None,
                        None,
                        false,
                        Observed::default(),
                    ),
                },
                Ok(mut ir) => match ir.burst(&mut pio, self.channel, phase.armed, &plan) {
                    Ok(burst) => {
                        let armed = burst.armed;
                        let observed = Observed {
                            pre_arm: burst.pre_arm,
                            partial: burst.partial,
                            gaps: burst.gaps,
                            padding_chunks: burst.padding_chunks,
                        };
                        (PhaseOutcome::Done, Some(ir), Some(burst), armed, observed)
                    }
                    Err(fault) => match fault.outcome {
                        // Never `finish` after a held burst: park and return.
                        FaultOutcome::Held => {
                            return Err(hold_with(&held_reason(&fault), ir.park()));
                        }
                        FaultOutcome::Refused => (
                            PhaseOutcome::RefusedAt {
                                step: fault.step.token().into(),
                            },
                            Some(ir),
                            None,
                            fault.armed,
                            fault.observed,
                        ),
                    },
                },
            };
        let formats_checked = reservation
            .states
            .iter()
            .any(|s| matches!(s, State::Format(f) if f.ordinal == phase.ordinal));
        let receipt = Receipt {
            ordinal: phase.ordinal,
            kind: PhaseKind::Ir,
            outcome: token(&outcome),
            frames: burst.as_ref().map_or_else(Vec::new, |b| {
                b.frames
                    .iter()
                    .map(|f| ReceiptFrame {
                        sequence: f.sequence,
                        timestamp: f.timestamp,
                        digest: f.digest,
                    })
                    .collect()
            }),
            ir: Some(IrCounts {
                pre_arm: observed.pre_arm,
                partial: observed.partial,
                gaps: observed.gaps,
                padding_chunks: observed.padding_chunks,
                armed,
                formats_checked,
            }),
        };
        // A refusal that already restored the link leaves `finish` nothing.
        let kept = kept.filter(|ir| !ir.link_restored());
        Ok(PhaseResult {
            outcome,
            phase: kept,
            receipt,
        })
    }

    /// Step 6: `phase-confirmed` for this ordinal, both graphs against the
    /// records of this ordinal, then `finish` and both graphs again, the IR
    /// link at its `link` record.
    fn after_phase(
        &mut self,
        phase: Phase,
        ir: Option<IrPhase>,
        reservation: &Reservation,
    ) -> Result<(), End> {
        let park = |ir: Option<IrPhase>, reason: &str| match ir {
            Some(ir) => hold_with(reason, ir.park()),
            None => hold(reason),
        };
        match self.channel.recv(ms(self.op.phase_confirm_ms)) {
            Ok(Some(SupervisorLine::PhaseConfirmed { ordinal })) if ordinal == phase.ordinal => {}
            Ok(Some(SupervisorLine::Hold { .. })) => return Err(park(ir, "supervisor-hold")),
            Ok(None) => return Err(park(ir, "confirmation-missing")),
            Ok(Some(_)) | Err(_) => return Err(park(ir, "protocol")),
        }
        let ir_link = if ir.is_some() {
            IrLink::Enabled
        } else {
            IrLink::AsOthers
        };
        let expected = expected_graph(reservation, phase.ordinal, ir_link);
        let live = match self.live_graph() {
            Ok(live) => live,
            Err(reason) => return Err(park(ir, reason)),
        };
        if live != expected {
            return Err(park(ir, "graph-mismatch"));
        }
        if let Err((reason, nodes)) = self.check_formats(phase.ordinal, reservation) {
            let mut parked = Parked::new(Vec::new());
            if let Some(ir) = ir {
                parked.absorb(ir.park());
            }
            parked.absorb(nodes);
            return Err(hold_with(reason, parked));
        }
        if let Some(ir) = ir {
            let Ok(media) = cio2(&self.media) else {
                return Err(hold_with("graph-unreadable", ir.park()));
            };
            let mut pio = PhaseIo {
                media,
                journal: self.journal,
                nonce: &self.op.nonce,
                digest: self.op.digest(),
                clock: self.clock,
            };
            ir.finish(&mut pio, true).map_err(ir_hold)?;
            // The whole graph again, the IR link now restored: a link
            // another client changed since the comparison above is seen
            // before the receipt is written.
            let live = self.live_graph().map_err(hold)?;
            if live != expected_graph(reservation, phase.ordinal, IrLink::Recorded) {
                return Err(hold("graph-mismatch"));
            }
        }
        Ok(())
    }

    /// The `fmt` states of `ordinal`: every node is opened and read first
    /// and kept open, then every format is compared. `Err` is the hold
    /// reason with every node opened so far, which the hold parks, so no
    /// node closes before the hold: `graph-unreadable` for a failed open or
    /// read, `graph-mismatch` for a format that differs or an entity with
    /// no `bind-node`. On success the nodes close when they go out of scope
    /// here.
    fn check_formats(
        &self,
        ordinal: u8,
        reservation: &Reservation,
    ) -> Result<(), (&'static str, Parked)> {
        let mut nodes: Vec<Box<dyn NodeIo>> = Vec::new();
        let mut read = Vec::new();
        for state in &reservation.states {
            let State::Format(want) = state else { continue };
            if want.ordinal != ordinal {
                continue;
            }
            let Some(bind) = reservation.nodes.iter().find(|n| n.entity == want.entity) else {
                return Err(("graph-mismatch", Parked::new(nodes)));
            };
            let node = match self.factory.open_node(bind) {
                Ok(node) => node,
                Err(_) => return Err(("graph-unreadable", Parked::new(nodes))),
            };
            let mut format: V4l2MbusFramefmt = zeroed();
            let result = node.subdev_g_fmt(V4L2_SUBDEV_FORMAT_ACTIVE, want.pad, &mut format);
            nodes.push(node);
            if result.is_err() {
                return Err(("graph-unreadable", Parked::new(nodes)));
            }
            read.push((want, format));
        }
        let differs = read.iter().any(|(want, format)| {
            (format.code, format.width, format.height) != (want.code, want.width, want.height)
        });
        if differs {
            return Err(("graph-mismatch", Parked::new(nodes)));
        }
        Ok(())
    }

    /// Step 7: every data link whose flags differ from its `link` record
    /// is set back to them, then both graphs must equal the records. A
    /// first read of each media node finds the links to restore; each
    /// write then follows a fresh read of that node at its reserved
    /// version, and takes the link, its pads and their ids from that read,
    /// since link ids of another topology version may name other links.
    fn restore(&mut self, reservation: &Reservation) -> Result<(), End> {
        let recorded: Vec<(String, u32)> = reservation
            .graph
            .iter()
            .filter_map(|g| split_flags(g))
            .collect();
        for media in &self.media {
            let pending: Vec<String> = restore_links(media, &recorded)?
                .into_iter()
                .map(|(_, endpoints)| endpoints)
                .collect();
            for endpoints in pending {
                let fresh = restore_links(media, &recorded)?;
                let Some((desc, _)) = fresh.into_iter().find(|(_, e)| *e == endpoints) else {
                    // Equal to its record in this read: nothing to write.
                    continue;
                };
                let mut desc = desc?;
                media
                    .node
                    .setup_link(&mut desc)
                    .map_err(|_| hold("restore-failed"))?;
            }
        }
        if self.live_graph().map_err(hold)? != sorted(reservation.graph.clone()) {
            return Err(hold("graph-mismatch"));
        }
        Ok(())
    }
}

/// A link [`Run::restore`] must write: the descriptor that sets it back
/// to its record, built from the read that found it, or the hold that
/// refuses the write; and its endpoints, as its `link` record names them.
type RestoreLink = (Result<MediaLinkDesc, End>, String);

/// Reads `media`'s topology, which must report the reserved version
/// (`graph-mismatch` otherwise, `graph-unreadable` for a failed read), and
/// returns every data link whose flags differ from its record in
/// `recorded`, in the order the read lists them. A data link without a
/// record holds `graph-mismatch`.
fn restore_links(media: &MediaNode, recorded: &[(String, u32)]) -> Result<Vec<RestoreLink>, End> {
    let top = read_topology(&*media.node).map_err(|_| hold("graph-unreadable"))?;
    // Link ids of another topology version may name other links.
    if top.version != media.version {
        return Err(hold("graph-mismatch"));
    }
    let records = graph_records(&top).map_err(|_| hold("graph-unreadable"))?;
    // One record per link, after the media line and the entities.
    let per_link = records.get(1 + top.entities.len()..).unwrap_or(&[]);
    let mut differing = Vec::new();
    for (link, record) in top.links.iter().zip(per_link) {
        let Some((endpoints, flags)) = split_flags(record) else {
            continue;
        };
        if !record.starts_with("link ") {
            continue;
        }
        let Some(&(_, want)) = recorded.iter().find(|(e, _)| *e == endpoints) else {
            return Err(hold("graph-mismatch"));
        };
        if flags == want {
            continue;
        }
        let desc = (|| {
            if link.flags & MEDIA_LNK_FL_IMMUTABLE != 0 {
                return Err(hold("restore-failed"));
            }
            let pad = |id: u32| top.pads.iter().find(|p| p.id == id);
            let (Some(source), Some(sink)) = (pad(link.source_id), pad(link.sink_id)) else {
                return Err(hold("restore-failed"));
            };
            let (Ok(source_index), Ok(sink_index)) =
                (u16::try_from(source.index), u16::try_from(sink.index))
            else {
                return Err(hold("restore-failed"));
            };
            let mut desc: MediaLinkDesc = zeroed();
            desc.source.entity = source.entity_id;
            desc.source.index = source_index;
            desc.sink.entity = sink.entity_id;
            desc.sink.index = sink_index;
            desc.flags = want;
            Ok(desc)
        })();
        differing.push((desc, endpoints));
    }
    Ok(differing)
}

/// Verifies a supervisor-bound `helper-home.<ordinal>` directory without following
/// symlinks: `0700` directory, owned by `expected_uid.unwrap_or(binding.uid)`,
/// matching `major:minor:inode`, and containing no entries other than `.` and `..`.
fn check_bound_home(binding: &HelperBinding, expected_uid: Option<u32>) -> io::Result<PathBuf> {
    struct DirStream(*mut libc::DIR);
    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: pointer was returned by fdopendir and has not been closed yet.
            unsafe { libc::closedir(self.0) };
        }
    }

    let c_path = CString::new(binding.path.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in helper home"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: c_path is NUL-terminated; open with O_DIRECTORY | O_NOFOLLOW rejects symlinks.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw_fd was just opened above and is exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is an open directory descriptor; stat points to valid uninitialized storage.
    if unsafe { libc::fstat(raw_fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat returned 0 and initialized stat.
    let stat = unsafe { stat.assume_init() };
    let uid = expected_uid.unwrap_or(binding.uid);
    let dev = (libc::major(stat.st_dev), libc::minor(stat.st_dev));
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || (stat.st_mode & 0o7777) != 0o700
        || stat.st_uid != uid
        || dev != (binding.major, binding.minor)
        || stat.st_ino != binding.inode
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bound helper home mismatch",
        ));
    }
    let dir_fd = fd.into_raw_fd();
    // SAFETY: dir_fd is an open directory descriptor; fdopendir takes ownership on success.
    let stream = unsafe { libc::fdopendir(dir_fd) };
    if stream.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so dir_fd is still owned by us.
        unsafe { libc::close(dir_fd) };
        return Err(err);
    }
    let stream = DirStream(stream);
    loop {
        // SAFETY: clearing errno before readdir distinguishes EOF from an error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: stream.0 is a live DIR pointer until DirStream drops.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(0) {
                return Err(err);
            }
            break;
        }
        // SAFETY: d_name is a NUL-terminated C string within dirent.
        let name =
            unsafe { CStr::from_ptr(std::ptr::addr_of!((*entry).d_name).cast::<libc::c_char>()) }
                .to_bytes();
        if name != b"." && name != b".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bound helper home is not empty",
            ));
        }
    }
    Ok(PathBuf::from(&binding.path))
}

/// The cap on the reservation file's bytes.
const MAX_RESERVATION: usize = 64 * 1024;

/// The reservation file's text, read within bounds. The open is
/// nonblocking and close-on-exec, so a FIFO cannot stall it; the file must
/// be regular by `fstat`, and more than [`MAX_RESERVATION`] bytes is
/// refused. A symlink is followed: the path is an explicit argument.
fn read_reservation(path: &Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reservation is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RESERVATION as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RESERVATION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reservation is longer than 64 KiB",
        ));
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// The CIO2 media node, which the IR route runs on.
fn cio2(media: &[MediaNode]) -> Result<&dyn NodeIo, End> {
    media
        .iter()
        .find(|m| m.role == "cio2")
        .map(|m| &*m.node)
        .ok_or_else(|| hold("graph-unreadable"))
}

/// A hold from an IR fault, its parked nodes kept.
fn ir_hold(fault: IrFault) -> End {
    let reason = held_reason(&fault);
    End::Hold(reason, fault.parked)
}

fn held_reason(fault: &IrFault) -> String {
    format!("ir-held-at-{}", fault.step.token())
}

/// The IR route's binding, ordinal 1 until a phase sets its own.
fn ir_spec(reservation: &Reservation, op: &Operation) -> Option<IrSpec> {
    let node = |entity: &str| {
        reservation
            .nodes
            .iter()
            .find(|n| n.entity == entity)
            .cloned()
    };
    let ir = &reservation.ir;
    Some(IrSpec {
        sensor: node(&ir.sensor)?,
        csi2: node(&ir.csi2)?,
        video: node(&ir.video)?,
        topology_version: reservation.media.iter().find(|m| m.role == "cio2")?.version,
        code: ir.code,
        geometry: Geometry::new(IR_WIDTH, IR_HEIGHT).ok()?,
        ordinal: 1,
        exposure: op.ir_exposure,
        gain: op.ir_gain,
    })
}

/// The lab OV7251's one mode.
const IR_WIDTH: u32 = 640;
const IR_HEIGHT: u32 = 480;

fn sorted(mut records: Vec<String>) -> Vec<String> {
    records.sort();
    records
}

/// A `link` record split into everything but its flags, and the flags.
fn split_flags(record: &str) -> Option<(String, u32)> {
    if !record.starts_with("link ") {
        return None;
    }
    let (endpoints, flags) = record.rsplit_once(' ')?;
    let flags = u32::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
    Some((endpoints.to_owned(), flags))
}

/// The `link` record of the IR route's sensor link.
fn ir_link_record(reservation: &Reservation) -> Option<String> {
    let ir = &reservation.ir;
    let prefix = format!("link cio2 {}:0 {}:0 ", ir.sensor, ir.csi2);
    reservation
        .graph
        .iter()
        .find(|g| g.starts_with(&prefix))
        .cloned()
}

/// What [`expected_graph`] expects of the IR route's sensor link.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IrLink {
    /// As any other link: no IR phase holds it.
    AsOthers,
    /// Enabled: the IR phase just run still holds it.
    Enabled,
    /// At its `link` record: `finish` restored it.
    Recorded,
}

/// The graph expected after phase `ordinal`: each link at its `state`
/// record for the ordinal, else its `link` record, and the IR link as
/// `ir_link` says.
fn expected_graph(reservation: &Reservation, ordinal: u8, ir_link: IrLink) -> Vec<String> {
    let ir_record = ir_link_record(reservation);
    let records = reservation.graph.iter().map(|g| {
        let Some((endpoints, flags)) = split_flags(g) else {
            return g.clone();
        };
        let is_ir = ir_record.as_deref() == Some(g.as_str());
        let flags = if is_ir && ir_link == IrLink::Enabled {
            flags | MEDIA_LNK_FL_ENABLED
        } else if is_ir && ir_link == IrLink::Recorded {
            flags
        } else {
            reservation
                .states
                .iter()
                .find_map(|s| match s {
                    State::Link(l)
                        if l.ordinal == ordinal
                            && endpoints
                                == format!(
                                    "link {} {}:{} {}:{}",
                                    l.role, l.source, l.source_pad, l.sink, l.sink_pad
                                ) =>
                    {
                        Some(l.flags)
                    }
                    _ => None,
                })
                .unwrap_or(flags)
        };
        format!("{endpoints} 0x{flags:x}")
    });
    sorted(records.collect())
}

#[cfg(test)]
mod tests {
    use super::{parse_operation, Operation, OperationError, RgbMode, Route, MAX_LINE};
    use crate::sha256;

    const LAB_LINE: &str = "operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef \
        reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt \
        helper=/lab/rgb-helper armed=1,3 rgb-mode=sim-1280x960 rgb-frames=16 \
        rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 \
        ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 \
        control-ms=5000 helper-uid=0";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn operation_line_round_trips() {
        assert_eq!(LAB_LINE.len(), 387);
        let op = parse_operation(LAB_LINE).expect("the lab line parses");
        assert_eq!(
            op,
            Operation {
                route: Route::IrRgbIr,
                nonce: "0123456789abcdef0123456789abcdef".into(),
                reservation: "/run/book2-lab/reservation".into(),
                journal: "/run/book2-lab/attempt".into(),
                helper: "/lab/rgb-helper".into(),
                armed: vec![1, 3],
                rgb_mode: RgbMode::Sim1280x960,
                rgb_frames: 16,
                rgb_deadline_ms: 10_000,
                ir_frames: 8,
                ir_exposure: 32,
                ir_gain: 16,
                ir_first_frame_ms: 500,
                ir_frame_ms: 200,
                clearance_ms: 1000,
                phase_confirm_ms: 5000,
                ports_ms: 2000,
                control_ms: 5000,
                helper_uid: 0,
                line: LAB_LINE.into(),
            }
        );
        assert_eq!(
            hex(&op.digest()),
            "d813cb9ce4fde94d99d2f2699da5fefa80b22f4d3bfb860a0d64d6c27f09e593"
        );
        assert_eq!(op.digest(), sha256::digest(LAB_LINE.as_bytes()));

        let other = LAB_LINE
            .replace("route=ir-rgb-ir", "route=rgb-ir-rgb")
            .replace("armed=1,3", "armed=none")
            .replace("rgb-mode=sim-1280x960", "rgb-mode=unit-640x480")
            .replace("helper-uid=0", "helper-uid=4294967294");
        let op = parse_operation(&other).expect("the variant parses");
        assert_eq!(op.route, Route::RgbIrRgb);
        assert!(op.armed.is_empty());
        assert_eq!(op.rgb_mode, RgbMode::Unit640x480);
        assert_eq!(op.helper_uid, 4_294_967_294);
        assert_eq!(op.digest(), sha256::digest(other.as_bytes()));
    }

    #[test]
    fn operation_refuses_missing_unknown_misordered_and_out_of_range_fields() {
        let long_path = format!("/{}", "a".repeat(100));
        let too_long = format!("{LAB_LINE} {}", "x".repeat(MAX_LINE - LAB_LINE.len()));
        let cases: Vec<(String, OperationError)> = vec![
            (
                LAB_LINE.replace(" helper-uid=0", ""),
                OperationError::Missing("helper-uid"),
            ),
            (
                LAB_LINE.replace("ir-gain=16", "ir-gian=16"),
                OperationError::UnknownField,
            ),
            (
                LAB_LINE.replace("ir-exposure=32 ir-gain=16", "ir-gain=16 ir-exposure=32"),
                OperationError::Misordered("ir-exposure"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=65"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=2"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=1,1"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=4"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=3,1"),
                OperationError::Invalid("armed"),
            ),
            (
                format!("{LAB_LINE} helper-uid=0"),
                OperationError::Repeated("helper-uid"),
            ),
            (LAB_LINE.replace("v1", "v2"), OperationError::Header),
            (
                LAB_LINE.replace(" nonce", "  nonce"),
                OperationError::Malformed,
            ),
            (format!("{LAB_LINE}\n"), OperationError::NotPrintable),
            (too_long, OperationError::TooLong),
            (
                LAB_LINE.replace("ir-exposure=32", "ir-exposure=0"),
                OperationError::Invalid("ir-exposure"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=016"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("control-ms=5000", "control-ms=600001"),
                OperationError::Invalid("control-ms"),
            ),
            (
                LAB_LINE.replace("nonce=0123456789abcdef", "nonce=0123456789ABCDEF"),
                OperationError::Invalid("nonce"),
            ),
            (
                LAB_LINE.replace("helper=/lab/rgb-helper", "helper=lab/rgb-helper"),
                OperationError::Invalid("helper"),
            ),
            (
                LAB_LINE.replace("helper=/lab/rgb-helper", &format!("helper={long_path}")),
                OperationError::Invalid("helper"),
            ),
            (
                LAB_LINE.replace("rgb-mode=sim-1280x960", "rgb-mode=sim-640x480"),
                OperationError::Invalid("rgb-mode"),
            ),
            (
                LAB_LINE.replace("helper-uid=0", "helper-uid=4294967295"),
                OperationError::Invalid("helper-uid"),
            ),
        ];
        for (line, want) in cases {
            assert_eq!(parse_operation(&line), Err(want.clone()), "{line}");
            let reason = want.reason();
            assert!(
                (1..=64).contains(&reason.len())
                    && reason
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{reason}"
            );
        }
        // Strict spellings: a number with a sign (Rust's parse would take a
        // plus), empty, with a leading zero or past u32; a byte outside
        // printable ASCII; a path byte outside the charset; the path cap;
        // malformed armed lists.
        let strict: Vec<(String, OperationError)> = vec![
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=+16"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=-1"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames="),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=016"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("rgb-frames=16", "rgb-frames=4294967296"),
                OperationError::Invalid("rgb-frames"),
            ),
            (
                LAB_LINE.replace("ir-gain=16", "ir-gain=1\u{0}6"),
                OperationError::NotPrintable,
            ),
            (
                LAB_LINE.replace("ir-gain=16", "ir-gain=1\t6"),
                OperationError::NotPrintable,
            ),
            (
                LAB_LINE.replace("ir-gain=16", "ir-gain=1\u{e9}"),
                OperationError::NotPrintable,
            ),
            (
                LAB_LINE.replace("helper=/lab/rgb-helper", "helper=/lab/rgb+helper"),
                OperationError::Invalid("helper"),
            ),
            (
                // 101 bytes.
                LAB_LINE.replace("helper=/lab/rgb-helper", &format!("helper={long_path}")),
                OperationError::Invalid("helper"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed="),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=1,"),
                OperationError::Invalid("armed"),
            ),
            (
                LAB_LINE.replace("armed=1,3", "armed=0"),
                OperationError::Invalid("armed"),
            ),
        ];
        for (line, want) in strict {
            assert_eq!(parse_operation(&line), Err(want), "{line:?}");
        }
        // A path of exactly 100 bytes is accepted.
        let hundred = format!("/{}", "a".repeat(99));
        assert_eq!(hundred.len(), 100);
        let line = LAB_LINE.replace("helper=/lab/rgb-helper", &format!("helper={hundred}"));
        assert_eq!(
            parse_operation(&line).map(|op| op.helper),
            Ok(hundred.into())
        );

        // The cap binds at exactly MAX_LINE bytes.
        let at_cap = format!("{LAB_LINE} {}", "x".repeat(MAX_LINE - LAB_LINE.len() - 1));
        assert_eq!(at_cap.len(), MAX_LINE);
        assert_eq!(parse_operation(&at_cap), Err(OperationError::Malformed));
    }
}

#[cfg(test)]
mod run_tests {
    use super::{accept_operation, run_operation, Exit, HelperRunner, OperationEnv, OperationIo};
    use crate::dev::fake::{Call, FailMode, Sim};
    use crate::dev::NodeFactory;
    use crate::helper::memfd::{
        HelperContract, OutputMemfd, CONTRACT_ID, HEADER_LEN, MAGIC, RECORD_LEN, VERSION,
    };
    use crate::helper::protocol::{Message, KIND_STOP_REPORT};
    use crate::helper::spawn::{HelperOutcome, HelperSpec};
    use crate::journal::Journal;
    use crate::reservation::parse_reservation;
    use crate::sha256::{digest, hex};
    use crate::testing::{
        reservation, CaseDir, FakeClock, LabReservation, ScriptStep, ScriptedSupervisor, Timeline,
    };
    use crate::uapi::MEDIA_LNK_FL_ENABLED;
    use std::collections::VecDeque;
    use std::fs::{self, DirBuilder, File};
    use std::io;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    /// The front sensor's link, `0x0` in its `link` record.
    const FRONT: &str = "ov5693_2-0036";
    /// The bytes no receipt may contain.
    const MARKER: [u8; 16] = *b"PIXELS-NOT-HERE!";
    /// The device calls that write.
    const WRITES: [&str; 4] = [
        "dev setup-link",
        "dev s-ctrl",
        "dev s-fmt",
        "dev subdev-s-fmt",
    ];

    /// How the scripted helper ends one run.
    enum Play {
        /// Exits 0 with one good frame.
        Good,
        /// Exits 0 with a frame whose record digest is wrong.
        WrongDigest,
        /// Exits 0 with two good frames that carry the same sequence.
        RepeatedSequence,
        /// Exits with `code` and an unwritten output.
        Exit(u8),
        Signalled,
        Killed,
        Unreaped,
        /// Ran and sent a malformed control record.
        MalformedControl,
        /// Exits 0 with one good frame, while a writable shared mapping of
        /// its output, made after the helper wrote it, is still alive.
        WritableMapping,
        /// Exits 0 without sending `KIND_STOP_REPORT`.
        MissingStopReport,
        /// Exits 0 with `KIND_STOP_REPORT` claiming partial teardown (`code=1`).
        PartialStopReport,
        /// Exits 0 after sending a partial report followed by a clean one.
        PartialThenCleanStopReport,
        /// Exits 0 after sending two clean `KIND_STOP_REPORT` messages.
        DuplicateCleanStopReport,
        /// Unreaped child carrying an open fd to park on hold.
        UnreapedWithFd,
    }

    /// A writable shared mapping of one page, unmapped when dropped.
    struct SharedMapping(*mut libc::c_void);

    impl SharedMapping {
        fn of(file: &OutputMemfd) -> SharedMapping {
            // SAFETY: a new mapping at an address the kernel picks, of the
            // first page of an open memfd; nothing else is touched.
            let at = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    file.as_fd().as_raw_fd(),
                    0,
                )
            };
            assert_ne!(at, libc::MAP_FAILED, "{}", io::Error::last_os_error());
            SharedMapping(at)
        }
    }

    impl Drop for SharedMapping {
        fn drop(&mut self) {
            // SAFETY: the 4096-byte mapping `of` made, unmapped once; no
            // reference into it exists.
            unsafe { libc::munmap(self.0, 4096) };
        }
    }

    type Hook = Box<dyn FnMut()>;
    /// A run's ordinal and the device and inode of its `helper_home`.
    type Received = (u8, Option<(u64, u64)>);

    /// A helper that plays one [`Play`] per run, in order, after checking
    /// its home directory; a hook may run for a phase ordinal first.
    struct ScriptedHelper {
        plays: VecDeque<Play>,
        hooks: Vec<(u8, Hook)>,
        homes: Arc<Mutex<Vec<PathBuf>>>,
        /// Per run, the ordinal and the device and inode that the
        /// `helper_home` the launcher received resolves to when the run
        /// starts, before any hook or rewrite; `None` when it resolves to
        /// nothing.
        received: Arc<Mutex<Vec<Received>>>,
        /// Where the home directories are checked, by name, after the
        /// hooks ran; `None` checks the path the spec names.
        home_dir: Option<PathBuf>,
        /// Mappings of outputs, alive until the helper is dropped.
        mappings: Vec<SharedMapping>,
    }

    impl ScriptedHelper {
        fn new(plays: Vec<Play>) -> ScriptedHelper {
            ScriptedHelper {
                plays: plays.into(),
                hooks: Vec::new(),
                homes: Arc::default(),
                received: Arc::default(),
                home_dir: None,
                mappings: Vec::new(),
            }
        }

        /// Checks each home by its name in `dir` instead of at its path.
        fn homes_in(mut self, dir: PathBuf) -> ScriptedHelper {
            self.home_dir = Some(dir);
            self
        }

        fn good() -> ScriptedHelper {
            ScriptedHelper::new(vec![Play::Good, Play::Good])
        }

        fn hook(mut self, ordinal: u8, hook: impl FnMut() + 'static) -> ScriptedHelper {
            self.hooks.push((ordinal, Box::new(hook)));
            self
        }
    }

    /// Writes a header and one frame holding [`MARKER`] per entry of
    /// `sequences`, each record carrying that sequence, into `output`.
    fn write_frames(
        output: &OutputMemfd,
        contract: &HelperContract,
        sequences: &[u32],
        good: bool,
    ) {
        let file = File::from(output.as_fd().try_clone_to_owned().expect("dup memfd"));
        let bytes_per_frame = contract.bytes_per_frame();
        let mut header = [0u8; HEADER_LEN];
        header[..8].copy_from_slice(&MAGIC);
        header[8..12].copy_from_slice(&VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        header[16..24].copy_from_slice(&contract.id.to_le_bytes());
        let written = u32::try_from(sequences.len()).unwrap();
        header[24..28].copy_from_slice(&written.to_le_bytes());
        for (i, value) in contract.dimensions().into_iter().enumerate() {
            header[28 + 4 * i..32 + 4 * i].copy_from_slice(&value.to_le_bytes());
        }
        header[44..48].copy_from_slice(&u32::try_from(bytes_per_frame).unwrap().to_le_bytes());
        file.write_all_at(&header, 0).unwrap();
        let mut frame: Vec<u8> = (0..bytes_per_frame).map(|i| (i % 251) as u8).collect();
        frame[..16].copy_from_slice(&MARKER);
        let mut sum = digest(&frame);
        if !good {
            sum[0] ^= 1;
        }
        for (index, sequence) in sequences.iter().enumerate() {
            let at = contract.record_offset(index);
            file.write_all_at(&frame, (at + RECORD_LEN) as u64).unwrap();
            let mut record = [0u8; RECORD_LEN];
            record[..4].copy_from_slice(&sequence.to_le_bytes());
            record[8..16].copy_from_slice(&123_456_789u64.to_le_bytes());
            record[32..].copy_from_slice(&sum);
            file.write_all_at(&record, at as u64).unwrap();
        }
    }

    impl HelperRunner for ScriptedHelper {
        fn run(
            &mut self,
            spec: &HelperSpec,
            contract: &HelperContract,
        ) -> io::Result<HelperOutcome> {
            let ordinal: u8 = spec
                .helper_home
                .extension()
                .and_then(|e| e.to_str())
                .and_then(|e| e.parse().ok())
                .expect("home ordinal");
            let identity = fs::metadata(&spec.helper_home)
                .ok()
                .map(|m| (m.dev(), m.ino()));
            self.received
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((ordinal, identity));
            for (n, hook) in &mut self.hooks {
                if *n == ordinal {
                    hook();
                }
            }
            let home = match &self.home_dir {
                Some(dir) => dir.join(spec.helper_home.file_name().expect("home name")),
                None => spec.helper_home.clone(),
            };
            let meta = fs::symlink_metadata(&home).expect("helper home exists");
            assert!(meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
            assert_eq!(fs::read_dir(&home).unwrap().count(), 0, "home not empty");
            assert_eq!(contract.id, CONTRACT_ID);
            self.homes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spec.helper_home.clone());
            let play = self.plays.pop_front().expect("a play for every run");
            let output = || OutputMemfd::create(contract);
            Ok(match play {
                Play::Good
                | Play::WrongDigest
                | Play::RepeatedSequence
                | Play::WritableMapping
                | Play::MissingStopReport
                | Play::PartialStopReport
                | Play::PartialThenCleanStopReport
                | Play::DuplicateCleanStopReport => {
                    let memfd = output()?;
                    let sequences: &[u32] = match play {
                        Play::RepeatedSequence => &[4, 4],
                        _ => &[0],
                    };
                    write_frames(
                        &memfd,
                        contract,
                        sequences,
                        !matches!(play, Play::WrongDigest),
                    );
                    if matches!(play, Play::WritableMapping) {
                        self.mappings.push(SharedMapping::of(&memfd));
                    }
                    let messages = match play {
                        Play::MissingStopReport => Vec::new(),
                        Play::PartialStopReport => vec![Message {
                            kind: KIND_STOP_REPORT,
                            code: 1,
                            arg: 0,
                        }],
                        Play::PartialThenCleanStopReport => vec![
                            Message {
                                kind: KIND_STOP_REPORT,
                                code: 1,
                                arg: 0,
                            },
                            Message {
                                kind: KIND_STOP_REPORT,
                                code: 0,
                                arg: 0,
                            },
                        ],
                        Play::DuplicateCleanStopReport => vec![
                            Message {
                                kind: KIND_STOP_REPORT,
                                code: 0,
                                arg: 0,
                            },
                            Message {
                                kind: KIND_STOP_REPORT,
                                code: 0,
                                arg: 0,
                            },
                        ],
                        _ => vec![Message {
                            kind: KIND_STOP_REPORT,
                            code: 0,
                            arg: 0,
                        }],
                    };
                    HelperOutcome::Exited {
                        code: 0,
                        output: memfd,
                        stderr: Vec::new(),
                        messages,
                    }
                }
                Play::Exit(code) => HelperOutcome::Exited {
                    code,
                    output: output()?,
                    stderr: Vec::new(),
                    messages: Vec::new(),
                },
                Play::Signalled => HelperOutcome::Signalled {
                    stderr: Vec::new(),
                    messages: Vec::new(),
                },
                Play::Killed => HelperOutcome::Killed {
                    output: output()?,
                    stderr: Vec::new(),
                    messages: Vec::new(),
                },
                Play::Unreaped => HelperOutcome::Unreaped { pidfd: None },
                Play::UnreapedWithFd => HelperOutcome::Unreaped {
                    pidfd: Some(File::open("/dev/null").expect("/dev/null").into()),
                },
                Play::MalformedControl => HelperOutcome::MalformedControl {
                    reason: "helper control message of 31 bytes".into(),
                    stderr: Vec::new(),
                    messages: Vec::new(),
                },
            })
        }
    }

    /// One lab: a reservation file, a journal directory, the fake driver
    /// built from the reservation, and the shared timeline and clock.
    struct Lab {
        timeline: Timeline,
        clock: FakeClock,
        sim: Sim,
        fixture: LabReservation,
        /// Holds the journal directory and the reservation file.
        _case: CaseDir,
        journal_dir: PathBuf,
        reservation_file: PathBuf,
    }

    impl Lab {
        fn new(states: &[&str]) -> Lab {
            Lab::with_text(states, |text| text)
        }

        /// A lab whose reservation file holds `edit` of the reservation
        /// text; the fake follows the unedited reservation.
        fn with_text(states: &[&str], edit: impl FnOnce(String) -> String) -> Lab {
            let fixture = reservation(states);
            let parsed = parse_reservation(&fixture.text).expect("the test reservation parses");
            let timeline = Timeline::default();
            let clock = FakeClock::new();
            clock.set_watchdog(Duration::from_secs(10));
            let sim = Sim::for_reservation(&parsed, Arc::clone(&timeline), clock.clone());
            let case = CaseDir::new();
            let journal_dir = case.join("journal");
            DirBuilder::new().mode(0o700).create(&journal_dir).unwrap();
            fs::set_permissions(&journal_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let reservation_file = case.join("reservation");
            fs::write(&reservation_file, edit(fixture.text.clone())).unwrap();
            Lab {
                timeline,
                clock,
                sim,
                fixture,
                _case: case,
                journal_dir,
                reservation_file,
            }
        }

        /// The lab schedule's line for `route` and `armed`, with `changes`
        /// applied as `(from, to)` replacements.
        fn line(&self, route: &str, armed: &str, changes: &[(&str, &str)]) -> String {
            let mut line = format!(
                "operation v1 route={route} nonce={NONCE} reservation={} journal={} \
                 helper=/lab/rgb-helper armed={armed} rgb-mode=sim-1280x960 rgb-frames=16 \
                 rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 \
                 ir-first-frame-ms=500 ir-frame-ms=200 clearance-ms=1000 \
                 phase-confirm-ms=5000 ports-ms=2000 control-ms=5000 helper-uid=0",
                self.reservation_file.display(),
                self.journal_dir.display()
            );
            for (from, to) in changes {
                assert!(line.contains(from), "{from}");
                line = line.replace(from, to);
            }
            line
        }

        fn journal(&self) -> Journal {
            let journal = Journal::open(&self.journal_dir).expect("journal");
            journal.set_tape(Arc::clone(&self.timeline));
            journal
        }

        /// Runs `accept_operation` then `run_operation` against `script`,
        /// with a journal the test opened, as the caller does.
        fn run(&self, script: Vec<ScriptStep>, helper: ScriptedHelper) -> Outcome {
            self.run_io(self.journal(), script, helper, None)
        }

        fn run_io(
            &self,
            journal: Journal,
            script: Vec<ScriptStep>,
            helper: ScriptedHelper,
            fail_send: Option<u32>,
        ) -> Outcome {
            let (supervisor, mut channel) =
                ScriptedSupervisor::start(script, self.clock.clone()).expect("supervisor");
            channel.set_tape(Arc::clone(&self.timeline));
            if let Some(n) = fail_send {
                channel.fail_nth_send(n, libc::EPIPE);
            }
            let outcome = match accept_operation(&mut channel, Duration::from_secs(5)) {
                Ok(operation) => {
                    let env = OperationEnv {
                        operation,
                        factory: Box::new(self.sim.clone()),
                    };
                    let mut io = OperationIo {
                        journal,
                        clock: Box::new(self.clock.clone()),
                        helper: Box::new(helper),
                    };
                    Outcome::Ran(run_operation(&env, &mut io, &mut channel))
                }
                Err(reason) => Outcome::NotAccepted(reason),
            };
            supervisor.finish(channel);
            outcome
        }

        fn lines(&self) -> Vec<String> {
            self.timeline
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The `wrk` and `jrn` lines.
        fn protocol(&self) -> Vec<String> {
            self.lines()
                .into_iter()
                .filter(|l| l.starts_with("wrk") || l.starts_with("jrn"))
                .collect()
        }

        fn count(&self, prefix: &str) -> usize {
            self.lines()
                .iter()
                .filter(|l| l.starts_with(prefix))
                .count()
        }

        fn position(&self, line: &str) -> usize {
            self.lines()
                .iter()
                .position(|l| l == line)
                .unwrap_or_else(|| panic!("no line {line}"))
        }

        fn exists(&self, name: &str) -> bool {
            self.journal_dir.join(name).exists()
        }

        fn writes_after(&self, mark: usize) -> Vec<String> {
            self.lines()
                .into_iter()
                .skip(mark)
                .filter(|l| WRITES.iter().any(|w| l.starts_with(w)))
                .collect()
        }
    }

    #[derive(Debug)]
    enum Outcome {
        NotAccepted(String),
        Ran(Exit),
    }

    impl Outcome {
        fn exit(self) -> Exit {
            match self {
                Outcome::Ran(exit) => exit,
                Outcome::NotAccepted(reason) => panic!("not accepted: {reason}"),
            }
        }
    }

    fn expect(prefix: &str) -> ScriptStep {
        ScriptStep::Expect(prefix.into())
    }

    fn reply(text: &str) -> ScriptStep {
        ScriptStep::Reply(text.into())
    }

    /// `ready` to `attempt-recorded`.
    fn opening(line: &str) -> Vec<ScriptStep> {
        vec![
            expect("ready"),
            reply(line),
            expect("operation-accepted"),
            reply("go"),
            expect("attempt-recorded"),
        ]
    }

    /// One phase confirmed: `phase-begin`, the burst's lines for an IR
    /// phase (a cleared arm with `token` when armed), `phase-end` and
    /// `phase-confirmed`.
    fn phase(ordinal: u8, ir: bool, token: Option<&str>) -> Vec<ScriptStep> {
        let mut steps = vec![expect(&format!("phase-begin {ordinal}"))];
        if ir {
            if let Some(token) = token {
                steps.push(ScriptStep::GatedReply {
                    prefix: format!("arm-request {ordinal}"),
                    reply: format!("clear {ordinal} {token}"),
                    after: Duration::from_millis(100),
                });
                steps.push(expect(&format!("arm-recorded {ordinal}")));
            }
            steps.push(expect("ports-query"));
            steps.push(reply("ports-idle"));
        }
        steps.push(expect(&format!("phase-end {ordinal}")));
        steps.push(reply(&format!("phase-confirmed {ordinal}")));
        steps
    }

    /// `graph-restored` to `complete`.
    fn closing(last: &str) -> Vec<ScriptStep> {
        vec![
            expect("graph-restored"),
            expect("release-request"),
            reply("released"),
            expect(last),
        ]
    }

    fn whole(line: &str, kinds: [bool; 3], tokens: [Option<&str>; 3]) -> Vec<ScriptStep> {
        let mut script = opening(line);
        for (i, (ir, token)) in kinds.into_iter().zip(tokens).enumerate() {
            script.extend(phase(i as u8 + 1, ir, token));
        }
        script.extend(closing("complete"));
        script
    }

    const RGB_IR_RGB: [bool; 3] = [false, true, false];
    const IR_RGB_IR: [bool; 3] = [true, false, true];

    /// Checks a hold: the reason, `hold <reason>` on the wire once, no
    /// other worker line and no device write after it, `parked` holding
    /// `nodes` nodes, no node closed from the hold on and every parked node
    /// closed once `parked` drops.
    fn assert_held(lab: &Lab, exit: Exit, reason: &str, nodes: usize) {
        let Exit::Hold {
            reason: got,
            parked,
        } = exit
        else {
            panic!("expected a hold {reason}, got {exit:?}");
        };
        assert_eq!(got, reason);
        let held = lab.position(&format!("wrk> hold {reason}"));
        assert_eq!(lab.count("wrk> hold "), 1, "one hold line");
        assert!(
            lab.lines()[held + 1..]
                .iter()
                .all(|l| !l.starts_with("wrk>") && !WRITES.iter().any(|w| l.starts_with(w))),
            "a worker line or a device write after the hold"
        );
        assert_eq!(parked.len(), nodes, "parked nodes");
        // Nodes of a phase that ended before the hold closed then; none
        // closes from the hold decision on.
        let closes = lab.count("dev close");
        assert!(
            lab.lines()[held..]
                .iter()
                .all(|l| !l.starts_with("dev close")),
            "a node closed while held"
        );
        drop(parked);
        assert_eq!(lab.count("dev close"), closes + nodes);
        assert!(
            lab.lines()[held..]
                .iter()
                .filter(|l| l.starts_with("dev close"))
                .count()
                == nodes
        );
    }

    #[test]
    fn both_orders_one_reservation() {
        for (route, kinds) in [("rgb-ir-rgb", RGB_IR_RGB), ("ir-rgb-ir", IR_RGB_IR)] {
            let lab = Lab::new(&[]);
            let line = lab.line(route, "none", &[]);
            let exit = lab
                .run(whole(&line, kinds, [None; 3]), ScriptedHelper::good())
                .exit();
            assert!(matches!(exit, Exit::Complete), "{route}: {exit:?}");
            let hash = hex(&digest(line.as_bytes()));
            let mut want: Vec<String> = vec![
                "wrk> ready".into(),
                format!("wrk< {line}"),
                format!("wrk> operation-accepted {hash}"),
                "wrk< go".into(),
                "jrn write attempt".into(),
                "jrn sync attempt".into(),
                "jrn dirsync".into(),
                "wrk> attempt-recorded".into(),
            ];
            for (i, ir) in kinds.into_iter().enumerate() {
                let n = i + 1;
                let kind = if ir { "ir" } else { "rgb" };
                want.push(format!("wrk> phase-begin {n} {kind}"));
                if ir {
                    want.extend([
                        format!("jrn write undo.{n}"),
                        format!("jrn sync undo.{n}"),
                        "jrn dirsync".into(),
                        "wrk> ports-query".into(),
                        "wrk< ports-idle".into(),
                    ]);
                } else {
                    // The helper's home, made through the held journal.
                    want.push(format!("jrn mkdir helper-home.{n}"));
                }
                want.push(format!("wrk> phase-end {n} {kind} done"));
                want.push(format!("wrk< phase-confirmed {n}"));
                if ir {
                    want.push(format!("jrn remove undo.{n}"));
                }
                // The receipt, through the held journal, file and directory
                // synced.
                want.extend([
                    format!("jrn write receipt.{n}"),
                    format!("jrn sync receipt.{n}"),
                    "jrn dirsync".into(),
                ]);
            }
            want.extend([
                "wrk> graph-restored".into(),
                "wrk> release-request".into(),
                "wrk< released".into(),
                "jrn dirsync".into(),
                "wrk> complete".into(),
            ]);
            assert_eq!(lab.protocol(), want, "{route}");
            let ir_phases = kinds.iter().filter(|ir| **ir).count();
            assert_eq!(lab.count("dev setup-link 0x1"), ir_phases, "{route}");
            assert_eq!(lab.count("dev setup-link 0x0"), ir_phases, "{route}");
            assert_eq!(lab.count("dev setup-link"), 2 * ir_phases, "{route}");
            assert!(lab.exists("attempt.complete"));
            assert!(!lab.exists("attempt.unresolved"));
            for n in 1..=3 {
                assert!(!lab.exists(&format!("undo.{n}")));
                assert!(lab.exists(&format!("receipt.{n}")));
            }
            // The media nodes and every IR node are closed at the end.
            assert_eq!(lab.count("dev close"), 2 + 3 * ir_phases);
            assert!(!lab.sim.streaming());
            assert_eq!(lab.sim.strobe(), (0, 0));
        }
    }

    /// The four ways an operation refuses before anything is opened or
    /// written.
    #[test]
    fn no_owner_means_no_intent_or_phase() {
        let no_effect = |lab: &Lab| {
            assert_eq!(lab.count("jrn"), 0, "a journal line");
            assert_eq!(lab.count("dev"), 0, "a device line");
            assert_eq!(fs::read_dir(&lab.journal_dir).unwrap().count(), 0);
        };

        // A malformed operation line.
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("route=rgb-ir-rgb", "route=rgb-rgb")],
        );
        let script = vec![expect("ready"), reply(&line), expect("operation-refused")];
        let outcome = lab.run(script, ScriptedHelper::good());
        assert!(
            matches!(&outcome, Outcome::NotAccepted(r) if r == "invalid-route"),
            "{outcome:?}"
        );
        assert!(lab
            .lines()
            .contains(&"wrk> operation-refused invalid-route".to_owned()));
        no_effect(&lab);

        // No `go` within control-ms.
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("control-ms=5000", "control-ms=100")],
        );
        let script = vec![
            expect("ready"),
            reply(&line),
            ScriptStep::Stall {
                prefix: "operation-accepted".into(),
            },
            expect("refused"),
        ];
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "go-missing"),
            "{exit:?}"
        );
        assert!(lab.lines().contains(&"wrk> refused go-missing".to_owned()));
        no_effect(&lab);

        // A reservation whose nonce differs from the operation line's.
        let lab = Lab::with_text(&[], |t| {
            t.replacen(NONCE, "fedcba9876543210fedcba9876543210", 1)
        });
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.pop();
        script.push(expect("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "reservation-nonce"),
            "{exit:?}"
        );
        no_effect(&lab);

        // A bind-node whose path stat reports another inode or devnum. Every
        // bind record names the fixture's one regular file.
        let lab = Lab::new(&[]);
        let parsed = parse_reservation(&lab.fixture.text).unwrap();
        let bound = lab.fixture.bound.to_str().unwrap();
        assert!(parsed
            .nodes
            .iter()
            .all(|n| n.path == bound && (n.major, n.minor) == (0, 0)));
        assert!(parsed.media.iter().all(|m| m.path == bound));
        for (from, to) in [(" 0:0 ", " 0:0 1"), (" 0:0 ", " 81:5 ")] {
            let lab = Lab::with_text(&[], |t| {
                let at = t.find("bind-node ov7251_4-0060").expect("ir bind-node");
                let (head, tail) = t.split_at(at);
                format!("{head}{}", tail.replacen(from, to, 1))
            });
            let line = lab.line("rgb-ir-rgb", "none", &[]);
            let mut script = opening(&line);
            script.pop();
            script.push(expect("refused"));
            let exit = lab.run(script, ScriptedHelper::good()).exit();
            assert!(
                matches!(&exit, Exit::Refused(r) if r == "binding-changed"),
                "{to}: {exit:?}"
            );
            no_effect(&lab);
        }
    }

    #[test]
    fn unconfirmed_intent_refuses_before_effect() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let journal = lab.journal();
        journal.fail_next_begin(libc::EIO);
        let mut script = opening(&line);
        script.pop();
        script.push(expect("hold"));
        let exit = lab
            .run_io(journal, script, ScriptedHelper::good(), None)
            .exit();
        // Step 2 passed: the hold names the attempt record, not a refusal.
        assert_held(&lab, exit, "attempt-record-failed", 0);
        assert_eq!(lab.count("dev"), 0);
        assert_eq!(lab.count("jrn"), 0);
        assert!(!lab.lines().contains(&"wrk> attempt-recorded".to_owned()));
        assert!(!lab.exists("attempt.unresolved"));
    }

    #[test]
    fn handle_reads_follow_the_attempt_record() {
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let exit = lab
            .run(whole(&line, IR_RGB_IR, [None; 3]), ScriptedHelper::good())
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        let lines = lab.lines();
        let first_dev = lines
            .iter()
            .position(|l| l.starts_with("dev"))
            .expect("dev");
        let dirsync = lab.position("jrn dirsync");
        assert!(lab.position("jrn write attempt") < dirsync);
        assert!(dirsync < first_dev, "{lines:#?}");
        assert!(lab.position("wrk> attempt-recorded") < first_dev);
    }

    #[test]
    fn graph_mismatch_after_the_attempt_record_holds() {
        let lab = Lab::new(&[]);
        lab.sim.mutate_link(FRONT, 0, 0x1);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.push(expect("hold"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.writes_after(0), Vec::<String>::new());
        assert_eq!(lab.count("wrk> phase-begin"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn prior_phase_confirmation_cannot_clear_a_later_phase() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.push(expect("phase-begin 3"));
        script.push(expect("phase-end 3"));
        script.push(reply("phase-confirmed 1"));
        script.push(expect("hold"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "protocol", 2);
        assert!(lab.lines().contains(&"wrk< phase-confirmed 1".to_owned()));
        assert_eq!(lab.count("wrk> graph-restored"), 0);
        assert_eq!(lab.count("wrk> release-request"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    /// Checks a hold at a quiet check: `protocol`, no `complete`, and the
    /// request that would have followed never sent.
    fn assert_answered_early(lab: &Lab, exit: Exit, unsent: &str, nodes: usize) {
        assert_held(lab, exit, "protocol", nodes);
        assert_eq!(lab.count("wrk> complete"), 0);
        assert_eq!(lab.count(unsent), 0, "{unsent}");
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn phase_confirmed_waiting_before_phase_end_holds() {
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-idle\nphase-confirmed 1"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(lab.lines().contains(&"wrk< phase-confirmed 1".to_owned()));
        // The media nodes and the IR phase's three, its link still enabled.
        assert_answered_early(&lab, exit, "wrk> phase-end", 5);
        assert!(lab.exists("undo.1"));
        assert_eq!(lab.count("dev setup-link 0x0"), 0);
    }

    #[test]
    fn released_waiting_before_release_request_holds() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.extend([
            expect("phase-begin 3"),
            expect("phase-end 3"),
            reply("phase-confirmed 3\nreleased"),
            expect("graph-restored"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(lab.lines().contains(&"wrk< released".to_owned()));
        assert_answered_early(&lab, exit, "wrk> release-request", 2);
    }

    #[test]
    fn supervisor_hold_waiting_before_a_request_holds_protocol() {
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-idle\nhold observer-lost"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(lab.lines().contains(&"wrk< hold observer-lost".to_owned()));
        assert_answered_early(&lab, exit, "wrk> phase-end", 5);
        assert!(lab.exists("undo.1"));
    }

    #[test]
    fn entry_owner_loss_blocks_the_next_phase() {
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-idle"),
            expect("phase-end 1"),
            reply("hold observer-lost"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        // The media nodes and the IR phase's three nodes.
        assert_held(&lab, exit, "supervisor-hold", 5);
        assert_eq!(lab.count("wrk> phase-begin 2"), 0);
        assert_eq!(lab.count("wrk> phase-begin 3"), 0);
        assert!(lab.exists("undo.1"));
        assert!(lab.exists("attempt.unresolved"));
        assert_eq!(lab.count("dev setup-link 0x0"), 0);
    }

    #[test]
    fn plain_sink_record_on_a_must_connect_pad_holds() {
        // The fake follows the unedited reservation, so its receiver and
        // video sink pads report SINK | MUST_CONNECT; the reservation file
        // names them plain `sink`, which parses and passes the route check.
        let lab = Lab::with_text(&[], |t| {
            assert!(t.contains(" must-connect-sink"));
            t.replace(" must-connect-sink", " sink")
        });
        assert!(fs::read_to_string(&lab.reservation_file)
            .unwrap()
            .lines()
            .any(|l| l.starts_with("entity cio2 ipu3-csi2_0 0x5002 sink source")));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.push(expect("hold"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.writes_after(0), Vec::<String>::new());
        assert_eq!(lab.count("wrk> phase-begin"), 0);
    }

    #[test]
    fn topology_version_other_than_reserved_holds() {
        // At the baseline read, before any phase.
        let lab = Lab::new(&[]);
        lab.sim.bump_topology_version("cio2");
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.push(expect("hold"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("wrk> phase-begin"), 0);
        assert!(lab.exists("attempt.unresolved"));

        // Between phases: the graph's records are unchanged, its version
        // is not.
        let lab = Lab::new(&[]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(1, move || sim.bump_topology_version("imgu"));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        let mark = lab.position("wrk< phase-confirmed 1");
        assert_eq!(lab.writes_after(mark), Vec::<String>::new());
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("wrk> phase-begin"), 1);
        assert!(!lab.exists("receipt.1"));
    }

    #[test]
    fn topology_version_changed_before_the_ir_bind_refuses_at_topology() {
        // Of the TOPOLOGY calls, the opening makes 4 and phase 1's
        // after-phase check 4: the 9th is the IR bind's read, which finds
        // another version than the one reserved and opens nothing.
        let lab = Lab::new(&[]);
        lab.sim
            .bump_topology_version_before_nth(Call::Topology, 9, "cio2");
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend([
            expect("phase-begin 2"),
            expect("phase-end 2"),
            reply("phase-confirmed 2"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        let begin = lab.position("wrk> phase-begin 2 ir");
        let end = lab.position("wrk> phase-end 2 ir refused-at-topology");
        assert_eq!(
            lab.lines()[begin + 1..end],
            ["dev device-info", "dev topology", "dev topology"]
        );
        // The after-phase check finds the version too.
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert!(!lab.exists("undo.2"));
        assert!(!lab.exists("receipt.2"));
    }

    #[test]
    fn topology_version_changed_before_finish_holds_without_a_link_write() {
        // Of the TOPOLOGY calls, the opening makes 4, phase 1's after-phase
        // check 4, bind 2 and its enable's readback 2, phase 2's
        // after-phase check 4: the 17th is finish's read.
        let lab = Lab::new(&[]);
        lab.sim
            .bump_topology_version_before_nth(Call::Topology, 17, "cio2");
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        let mark = lab.position("wrk< phase-confirmed 2");
        assert_eq!(lab.writes_after(mark), Vec::<String>::new());
        assert_eq!(lab.count("dev setup-link 0x0"), 0);
        assert_held(&lab, exit, "ir-held-at-restore-link", 5);
        assert!(lab.exists("undo.2"));
        assert!(!lab.exists("receipt.2"));
    }

    #[test]
    fn receipts_and_helper_homes_stay_in_the_held_journal_directory() {
        // During phase 1 the journal directory is renamed and a new one
        // takes its path: every later receipt and home must still go to
        // the directory the journal holds open.
        let lab = Lab::new(&[]);
        let path = lab.journal_dir.clone();
        let held = lab.journal_dir.with_file_name("held-journal");
        let (from, to) = (path.clone(), held.clone());
        let helper = ScriptedHelper::good()
            .hook(1, move || {
                fs::rename(&from, &to).unwrap();
                DirBuilder::new().mode(0o700).create(&from).unwrap();
                fs::set_permissions(&from, fs::Permissions::from_mode(0o700)).unwrap();
            })
            .homes_in(held.clone());
        let received = Arc::clone(&helper.received);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab.run(whole(&line, RGB_IR_RGB, [None; 3]), helper).exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        // What the launcher received, by device and inode, against the
        // directories the journal created: phase 1's path still led to its
        // home when the helper started. Phase 3's path names the
        // replacement, where the journal made nothing, so it resolves to
        // nothing; giving the helper the held directory itself is the rung
        // 2 handoff item. Either path resolving to a replacement directory
        // fails here.
        let identity = |p: PathBuf| {
            let m = fs::metadata(p).unwrap();
            (m.dev(), m.ino())
        };
        assert_eq!(
            *received.lock().unwrap_or_else(PoisonError::into_inner),
            [(1, Some(identity(held.join("helper-home.1")))), (3, None)]
        );
        let names = |dir: &Path| {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(&path), Vec::<String>::new(), "the replacement");
        assert_eq!(
            names(&held),
            [
                "attempt.complete",
                "helper-home.1",
                "helper-home.3",
                "receipt.1",
                "receipt.2",
                "receipt.3"
            ]
        );
        let mode = fs::metadata(held.join("receipt.1"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o600);
        // The receipt's directory entry is synced before the next step.
        let receipt = lab.position("jrn write receipt.1");
        assert_eq!(
            lab.lines()[receipt..receipt + 3],
            [
                "jrn write receipt.1".to_owned(),
                "jrn sync receipt.1".to_owned(),
                "jrn dirsync".to_owned()
            ]
        );
    }

    #[test]
    fn graph_mismatch_after_a_phase_holds() {
        let lab = Lab::new(&[]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(3, move || sim.mutate_link(FRONT, 0, 0x1));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.extend(phase(3, false, None));
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        let mark = lab.position("wrk< phase-confirmed 3");
        assert_eq!(lab.writes_after(mark), Vec::<String>::new());
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("wrk> graph-restored"), 0);
    }

    #[test]
    fn helper_exit_3_refuses_only_with_evidence_and_ends_the_schedule() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(closing("refused"));
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::Exit(3)]))
            .exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-helper-3"),
            "{exit:?}"
        );
        let lines = lab.lines();
        for want in [
            "wrk> phase-end 1 rgb refused-at-helper-3",
            "wrk> graph-restored",
            "wrk< released",
            "wrk> refused refused-at-helper-3",
        ] {
            assert!(lines.contains(&want.to_owned()), "{want}");
        }
        assert_eq!(lab.count("wrk> phase-begin"), 1);
        assert!(lab.exists("attempt.refused"));
        assert!(!lab.exists("attempt.unresolved"));

        // Without the confirmation the refusal is a hold.
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("phase-confirm-ms=5000", "phase-confirm-ms=100")],
        );
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            ScriptStep::Stall {
                prefix: "phase-end 1".into(),
            },
        ]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::Exit(3)]))
            .exit();
        assert_held(&lab, exit, "confirmation-missing", 2);
        assert_eq!(lab.count("wrk> graph-restored"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn helper_death_or_kill_holds() {
        for (play, kind) in [
            (Play::Signalled, "signalled"),
            (Play::Killed, "killed"),
            (Play::Unreaped, "unreaped"),
            (Play::Exit(7), "exited"),
        ] {
            let lab = Lab::new(&[]);
            let line = lab.line("rgb-ir-rgb", "none", &[]);
            let mut script = opening(&line);
            script.extend([expect("phase-begin 1"), expect("hold")]);
            let exit = lab.run(script, ScriptedHelper::new(vec![play])).exit();
            assert_held(&lab, exit, &format!("helper-{kind}"), 2);
            assert_eq!(lab.count("wrk> phase-end"), 0, "{kind}");
            assert!(lab.exists("attempt.unresolved"));
        }
    }

    #[test]
    fn malformed_helper_output_holds() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::WrongDigest]))
            .exit();
        assert_held(&lab, exit, "helper-malformed-output", 2);
        assert_eq!(lab.count("wrk> phase-end"), 0);
    }

    #[test]
    fn output_still_writable_after_the_exit_holds_before_parsing() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::WritableMapping]))
            .exit();
        assert_held(&lab, exit, "helper-malformed-output", 2);
        assert_eq!(lab.count("wrk> phase-end"), 0);
        assert!(!lab.exists("receipt.1"));
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn malformed_control_record_holds_as_malformed_output() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::MalformedControl]))
            .exit();
        assert_held(&lab, exit, "helper-malformed-output", 2);
        assert_eq!(lab.count("wrk> phase-end"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn repeated_helper_sequence_holds_as_malformed_output() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::RepeatedSequence]))
            .exit();
        assert_held(&lab, exit, "helper-malformed-output", 2);
        assert_eq!(lab.count("wrk> phase-end"), 0);
        assert_eq!(lab.count("wrk> complete"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn lost_final_observation_is_not_complete() {
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("control-ms=5000", "control-ms=100")],
        );
        let mut script = whole(&line, RGB_IR_RGB, [None; 3]);
        script.truncate(script.len() - 2);
        script.push(ScriptStep::Stall {
            prefix: "release-request".into(),
        });
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "release-missing", 2);
        assert!(lab.exists("attempt.unresolved"));
        assert_eq!(lab.count("wrk> complete"), 0);
    }

    #[test]
    fn resolve_failure_after_release_holds() {
        let lab = Lab::new(&[]);
        let dir = lab.journal_dir.clone();
        // Another writer resolved the attempt behind the worker's back.
        let helper = ScriptedHelper::good().hook(3, move || {
            fs::write(dir.join("attempt.refused"), b"").unwrap();
        });
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = whole(&line, RGB_IR_RGB, [None; 3]);
        script.pop();
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        assert!(lab.lines().contains(&"wrk< released".to_owned()));
        assert_held(&lab, exit, "resolve-failed", 2);
        assert!(lab.exists("attempt.unresolved"));
        assert!(!lab.exists("attempt.complete"));
    }

    #[test]
    fn clearance_token_reuse_holds_without_arming() {
        let lab = Lab::new(&[]);
        lab.sim.watch_journal(lab.journal_dir.clone());
        let token = "00000000000000a1";
        let line = lab.line("ir-rgb-ir", "1,3", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, true, Some(token)));
        script.extend(phase(2, false, None));
        script.extend([
            expect("phase-begin 3"),
            ScriptStep::GatedReply {
                prefix: "arm-request 3".into(),
                reply: format!("clear 3 {token}"),
                after: Duration::from_millis(100),
            },
            expect("ports-query"),
            reply("ports-idle"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        let mark = lab.position("wrk> phase-begin 3 ir");
        assert_eq!(lab.count("dev s-ctrl 0x9c090e 1"), 1, "phase 1 armed once");
        assert!(lab
            .lines()
            .iter()
            .skip(mark)
            .all(|l| !l.starts_with("dev s-ctrl 0x9c090e 1")));
        assert!(lab.exists("arm.1"));
        assert!(!lab.exists("arm.3"));
        assert!(lab.exists("undo.3"));
        assert_held(&lab, exit, "ir-held-at-clearance", 5);
        assert_eq!(lab.sim.strobe(), (0, 0));
    }

    #[test]
    fn follow_up_start_refuses_on_an_unresolved_attempt() {
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("control-ms=5000", "control-ms=100")],
        );
        let mut script = whole(&line, RGB_IR_RGB, [None; 3]);
        script.truncate(script.len() - 2);
        script.push(ScriptStep::Stall {
            prefix: "release-request".into(),
        });
        let first = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, first, "release-missing", 2);
        let names = |dir: &Path| {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let before = names(&lab.journal_dir);
        lab.timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let mut script = opening(&line);
        script.pop();
        script.push(expect("hold"));
        let second = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, second, "unresolved-attempt", 0);
        assert_eq!(lab.count("jrn"), 0);
        assert_eq!(lab.count("dev"), 0);
        assert_eq!(names(&lab.journal_dir), before);

        // The unresolved record is found before the reservation is read: a
        // reservation with another nonce, then none at all, still holds.
        let text = fs::read_to_string(&lab.reservation_file).unwrap();
        let other = text.replacen(NONCE, "fedcba9876543210fedcba9876543210", 1);
        fs::write(&lab.reservation_file, other).unwrap();
        for case in ["another nonce", "no reservation file"] {
            if case == "no reservation file" {
                fs::remove_file(&lab.reservation_file).unwrap();
            }
            lab.timeline
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            let mut script = opening(&line);
            script.pop();
            script.push(expect("hold"));
            let exit = lab.run(script, ScriptedHelper::good()).exit();
            assert!(
                matches!(&exit, Exit::Hold { reason, .. } if reason == "unresolved-attempt"),
                "{case}: {exit:?}"
            );
            assert_held(&lab, exit, "unresolved-attempt", 0);
            assert_eq!(lab.count("jrn"), 0, "{case}");
            assert_eq!(lab.count("dev"), 0, "{case}");
            assert_eq!(names(&lab.journal_dir), before, "{case}");
        }
    }

    #[test]
    fn unreadable_journal_holds_before_anything() {
        let lab = Lab::new(&[]);
        fs::write(lab.journal_dir.join("arm.x"), b"leftover").unwrap();
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.pop();
        script.push(expect("hold"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "journal-unreadable", 0);
        assert_eq!(lab.count("jrn"), 0);
        assert_eq!(lab.count("dev"), 0);
        // The journal is left as it was: no attempt record is written or
        // resolved.
        let names: Vec<_> = fs::read_dir(&lab.journal_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["arm.x"]);
    }

    /// Runs a start whose operation line names `reservation` and expects
    /// `refused reservation-unreadable` within a second, before anything.
    fn reservation_refused(lab: &Lab, reservation: &str) {
        let from = format!("reservation={}", lab.reservation_file.display());
        let to = format!("reservation={reservation}");
        let line = lab.line("rgb-ir-rgb", "none", &[(&from, &to)]);
        let mut script = opening(&line);
        script.pop();
        script.push(expect("refused"));
        let start = std::time::Instant::now();
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(start.elapsed() < Duration::from_secs(1), "{reservation}");
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "reservation-unreadable"),
            "{reservation}: {exit:?}"
        );
        assert_eq!(lab.count("jrn"), 0);
        assert_eq!(lab.count("dev"), 0);
    }

    #[test]
    fn reservation_must_be_a_bounded_regular_file() {
        // Another file type: the one device node a test may open.
        reservation_refused(&Lab::new(&[]), "/dev/null");

        // A FIFO, which a blocking open would wait on forever.
        let lab = Lab::new(&[]);
        let fifo = lab.journal_dir.with_file_name("fifo");
        let c = std::ffi::CString::new(fifo.clone().into_os_string().into_encoded_bytes()).unwrap();
        // SAFETY: `c` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        reservation_refused(&lab, fifo.to_str().unwrap());

        // Exactly 64 KiB is accepted: the parser skips empty lines, so the
        // padding keeps the reservation valid.
        let lab = Lab::new(&[]);
        let full = lab.journal_dir.with_file_name("full");
        let mut text = fs::read(&lab.reservation_file).unwrap();
        assert!(text.len() < 64 * 1024);
        text.resize(64 * 1024, b'\n');
        fs::write(&full, text).unwrap();
        assert_eq!(fs::metadata(&full).unwrap().len(), 65536);
        let from = format!("reservation={}", lab.reservation_file.display());
        let to = format!("reservation={}", full.display());
        let line = lab.line("rgb-ir-rgb", "none", &[(&from, &to)]);
        let exit = lab
            .run(whole(&line, RGB_IR_RGB, [None; 3]), ScriptedHelper::good())
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");

        // One byte over 64 KiB.
        let lab = Lab::new(&[]);
        let big = lab.journal_dir.with_file_name("big");
        let mut text = fs::read(&lab.reservation_file).unwrap();
        text.resize(64 * 1024 + 1, b'\n');
        fs::write(&big, text).unwrap();
        assert_eq!(fs::metadata(&big).unwrap().len(), 65537);
        reservation_refused(&lab, big.to_str().unwrap());

        // A symlink to a valid reservation is followed.
        let lab = Lab::new(&[]);
        let link = lab.journal_dir.with_file_name("link");
        std::os::unix::fs::symlink(&lab.reservation_file, &link).unwrap();
        let from = format!("reservation={}", lab.reservation_file.display());
        let to = format!("reservation={}", link.display());
        let line = lab.line("rgb-ir-rgb", "none", &[(&from, &to)]);
        let exit = lab
            .run(whole(&line, RGB_IR_RGB, [None; 3]), ScriptedHelper::good())
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
    }

    /// The `formats` line of `receipt.<n>`.
    fn formats_line(lab: &Lab, n: u8) -> String {
        let text = fs::read_to_string(lab.journal_dir.join(format!("receipt.{n}"))).unwrap();
        text.lines()
            .find(|l| l.starts_with("formats "))
            .expect("formats line")
            .to_owned()
    }

    #[test]
    fn matching_fmt_state_completes_with_formats_checked() {
        let lab = Lab::new(&["state 2 fmt ov7251_4-0060 0 0x200a 640x480"]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(whole(&line, RGB_IR_RGB, [None; 3]), ScriptedHelper::good())
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        assert_eq!(formats_line(&lab, 2), "formats checked");
        assert_eq!(lab.count("dev subdev-g-fmt ov7251_4-0060 0"), 2);
    }

    /// The script of a run that holds after `phase-confirmed 2`.
    fn held_after_phase_2(line: &str) -> Vec<ScriptStep> {
        let mut script = opening(line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.push(expect("hold"));
        script
    }

    #[test]
    fn mismatching_fmt_state_holds_with_every_read_node_parked() {
        // The first state matches; the second does not.
        let lab = Lab::new(&[
            "state 2 fmt ov7251_4-0060 0 0x200a 640x480",
            "state 2 fmt ipu3-csi2_1 0 0x200a 1280x960",
        ]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        let confirmed = lab.position("wrk< phase-confirmed 2");
        let closes = lab.lines()[confirmed..]
            .iter()
            .filter(|l| l.starts_with("dev close"))
            .count();
        assert_eq!(closes, 0, "a node closed before the hold");
        // The media nodes, the IR phase's three and the two read nodes.
        assert_held(&lab, exit, "graph-mismatch", 7);
        assert_eq!(lab.count("wrk> graph-restored"), 0);
    }

    #[test]
    fn unopenable_fmt_node_holds_graph_unreadable() {
        // The fake models only the IR route's nodes, so the front sensor's
        // node, bound in the reservation, fails to open.
        let lab = Lab::new(&[
            "state 2 fmt ov7251_4-0060 0 0x200a 640x480",
            "state 2 fmt ov5693_2-0036 0 0x2008 1296x972",
        ]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        assert_held(&lab, exit, "graph-unreadable", 6);
    }

    #[test]
    fn failed_phase_end_send_parks_the_ir_phase() {
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-idle"),
            expect("hold"),
        ]);
        // Sends: ready, operation-accepted, attempt-recorded, phase-begin 1,
        // ports-query, then phase-end 1, the sixth, which fails.
        let exit = lab
            .run_io(lab.journal(), script, ScriptedHelper::good(), Some(6))
            .exit();
        assert_eq!(lab.count("wrk> phase-end"), 0);
        // The two media nodes and the IR phase's three, link still enabled.
        assert_held(&lab, exit, "protocol", 5);
        assert!(lab.exists("undo.1"));
        assert!(lab.exists("attempt.unresolved"));
        assert_eq!(lab.count("dev setup-link 0x0"), 0);
    }

    #[test]
    fn fmt_state_without_a_bound_node_refuses_before_anything() {
        let lab = Lab::new(&["state 1 fmt ipu3-imgu_0 0 0x200a 640x480"]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.pop();
        script.push(expect("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "reservation-invalid"),
            "{exit:?}"
        );
        assert_eq!(lab.count("jrn"), 0);
        assert_eq!(lab.count("dev"), 0);
        assert_eq!(fs::read_dir(&lab.journal_dir).unwrap().count(), 0);
    }

    /// The `armed` line of `receipt.<n>`.
    fn armed_line(lab: &Lab, n: u8) -> String {
        let text = fs::read_to_string(lab.journal_dir.join(format!("receipt.{n}"))).unwrap();
        text.lines()
            .find(|l| l.starts_with("armed "))
            .expect("armed line")
            .to_owned()
    }

    #[test]
    fn receipt_armed_line_reports_the_strobe_write() {
        // A completed armed burst, and an unarmed one in the same run.
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let exit = lab
            .run(
                whole(&line, IR_RGB_IR, [Some("00000000000000b2"), None, None]),
                ScriptedHelper::good(),
            )
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        assert_eq!(armed_line(&lab, 1), "armed 1");
        assert_eq!(armed_line(&lab, 3), "armed 0");
        // The clearance wait requeued three frames; after the strobe write
        // the four frames from buffers queued before it are pre-arm too and
        // the eighth dequeue is the partial frame, so the ninth dequeue
        // below is the burst's first frame, inside the armed window.
        let receipt = fs::read_to_string(lab.journal_dir.join("receipt.1")).unwrap();
        for want in ["pre-arm 7", "partial 1"] {
            assert!(receipt.lines().any(|l| l == want), "{want}: {receipt}");
        }

        // An armed burst whose capture fails after the strobe write of 1,
        // at the ninth dequeue (see the counts above).
        let lab = Lab::new(&[]);
        lab.sim
            .fail_nth(Call::Dqbuf, 9, FailMode::Before, libc::EIO);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, true, Some("00000000000000b3")));
        script.extend(closing("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-capture"),
            "{exit:?}"
        );
        assert_eq!(lab.count("dev s-ctrl 0x9c090e 1"), 1);
        assert_eq!(armed_line(&lab, 1), "armed 1");
        assert!(lab.exists("arm.1"));
        // The refusal's receipt reports what the burst observed: the seven
        // pre-arm frames and the partial frame.
        let receipt = fs::read_to_string(lab.journal_dir.join("receipt.1")).unwrap();
        for want in ["pre-arm 7", "partial 1", "gaps 0"] {
            assert!(receipt.lines().any(|l| l == want), "{want}: {receipt}");
        }

        // An armed burst whose clearance is denied never writes the strobe.
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            ScriptStep::GatedReply {
                prefix: "arm-request 1".into(),
                reply: "deny 1 busy".into(),
                after: Duration::from_millis(100),
            },
            expect("ports-query"),
            reply("ports-idle"),
            expect("phase-end 1"),
            reply("phase-confirmed 1"),
        ]);
        script.extend(closing("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-clearance"),
            "{exit:?}"
        );
        assert_eq!(lab.count("dev s-ctrl 0x9c090e 1"), 0);
        assert_eq!(armed_line(&lab, 1), "armed 0");
        // Denied at 100 ms, after three pre-arm frames (33, 66, 99 ms).
        let receipt = fs::read_to_string(lab.journal_dir.join("receipt.1")).unwrap();
        assert!(receipt.lines().any(|l| l == "pre-arm 3"), "{receipt}");

        // An armed burst whose clearance window closes while arm-recorded
        // is sent: the arm record stays, the strobe is never written.
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            ScriptStep::GatedReply {
                prefix: "arm-request 1".into(),
                reply: "clear 1 00000000000000b4".into(),
                after: Duration::from_millis(100),
            },
            ScriptStep::Advance {
                prefix: "arm-recorded 1".into(),
                by: Duration::from_millis(1000),
            },
            expect("ports-query"),
            reply("ports-idle"),
            expect("phase-end 1"),
            reply("phase-confirmed 1"),
        ]);
        script.extend(closing("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-clearance"),
            "{exit:?}"
        );
        assert_eq!(lab.count("dev s-ctrl 0x9c090e 1"), 0);
        assert_eq!(armed_line(&lab, 1), "armed 0");
        assert!(lab.exists("arm.1"));
    }

    #[test]
    fn a_phase_held_in_its_after_phase_checks_has_no_receipt() {
        // confirmation-missing, after an RGB phase.
        let lab = Lab::new(&[]);
        let line = lab.line(
            "rgb-ir-rgb",
            "none",
            &[("phase-confirm-ms=5000", "phase-confirm-ms=100")],
        );
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            ScriptStep::Stall {
                prefix: "phase-end 1".into(),
            },
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "confirmation-missing", 2);
        assert!(!lab.exists("receipt.1"), "confirmation-missing");

        // supervisor-hold, after an IR phase.
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-idle"),
            expect("phase-end 1"),
            reply("hold observer-lost"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "supervisor-hold", 5);
        assert!(!lab.exists("receipt.1"), "supervisor-hold");

        // protocol: a confirmation for another ordinal.
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.extend([
            expect("phase-begin 3"),
            expect("phase-end 3"),
            reply("phase-confirmed 1"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "protocol", 2);
        assert!(lab.exists("receipt.2"));
        assert!(!lab.exists("receipt.3"), "protocol");

        // graph-mismatch: a link another client changed during phase 3.
        let lab = Lab::new(&[]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(3, move || sim.mutate_link(FRONT, 0, 0x1));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, false, None));
        script.extend(phase(2, true, None));
        script.extend(phase(3, false, None));
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert!(!lab.exists("receipt.3"), "graph-mismatch");

        // A mismatching fmt state, a node that cannot be opened, and a
        // failed format read, each after IR phase 2.
        let cases: [(&[&str], Option<u32>, &str, usize); 3] = [
            (
                &["state 2 fmt ov7251_4-0060 0 0x200a 1280x960"],
                None,
                "graph-mismatch",
                6,
            ),
            (
                &["state 2 fmt ov5693_2-0036 0 0x2008 1296x972"],
                None,
                "graph-unreadable",
                5,
            ),
            // Bind reads three subdevice formats; the fourth read is the
            // fmt state's.
            (
                &["state 2 fmt ov7251_4-0060 0 0x200a 640x480"],
                Some(4),
                "graph-unreadable",
                6,
            ),
        ];
        for (states, fail_read, reason, nodes) in cases {
            let lab = Lab::new(states);
            if let Some(n) = fail_read {
                lab.sim
                    .fail_nth(Call::SubdevGFmt, n, FailMode::Before, libc::EIO);
            }
            let line = lab.line("rgb-ir-rgb", "none", &[]);
            let exit = lab
                .run(held_after_phase_2(&line), ScriptedHelper::good())
                .exit();
            assert_held(&lab, exit, reason, nodes);
            assert!(lab.exists("receipt.1"));
            assert!(!lab.exists("receipt.2"), "{states:?}");
        }
    }

    #[test]
    fn a_phase_held_in_finish_or_its_link_readback_has_no_receipt() {
        // finish: the restoring SETUP_LINK of IR phase 2 fails. Bind's
        // enable is the first SETUP_LINK, the restore the second.
        let lab = Lab::new(&[]);
        lab.sim
            .fail_nth(Call::SetupLink, 2, FailMode::Before, libc::EIO);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        assert_held(&lab, exit, "ir-held-at-restore-link", 5);
        assert_eq!(lab.count("jrn remove undo.2"), 0);
        assert!(lab.exists("receipt.1"));
        assert!(!lab.exists("receipt.2"), "finish");

        // The readback after finish: another client enables the IR link
        // after finish restored it and cleared its undo record. Of the
        // TOPOLOGY calls, the opening makes 4, phase 1's after-phase check
        // 4, bind 2 and its enable's readback 2, phase 2's after-phase
        // check 4, finish 2 and its restore's readback 2: the 21st is the
        // readback's after finish.
        let lab = Lab::new(&[]);
        lab.sim.mutate_link_before_nth(
            Call::Topology,
            21,
            "ov7251_4-0060",
            0,
            MEDIA_LNK_FL_ENABLED,
        );
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("jrn remove undo.2"), 1, "finish completed");
        assert!(lab.exists("receipt.1"));
        assert!(!lab.exists("receipt.2"), "link readback");
    }

    #[test]
    fn a_link_changed_before_finish_holds_after_it_without_a_receipt() {
        // Of the TOPOLOGY calls the 17th is finish's read (see
        // `topology_version_changed_before_finish_holds_without_a_link_write`):
        // another client enables the front sensor's link just after the
        // after-phase comparison. finish restores the IR link; the graph
        // compared after it differs in that other link.
        let lab = Lab::new(&[]);
        lab.sim
            .mutate_link_before_nth(Call::Topology, 17, FRONT, 0, MEDIA_LNK_FL_ENABLED);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("jrn remove undo.2"), 1, "finish completed");
        assert!(lab.exists("receipt.1"));
        assert!(!lab.exists("receipt.2"));
        assert_eq!(lab.count("wrk> phase-begin 3"), 0);
    }

    #[test]
    fn failed_receipt_write_after_the_checks_holds() {
        let lab = Lab::new(&[]);
        fs::write(lab.journal_dir.join("receipt.2"), b"left behind\n").unwrap();
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(held_after_phase_2(&line), ScriptedHelper::good())
            .exit();
        // The IR phase finished before the write: only the media nodes stay.
        assert_held(&lab, exit, "receipt-failed", 2);
        let finished = lab.position("jrn remove undo.2");
        assert!(finished < lab.position("wrk> hold receipt-failed"));
        assert_eq!(
            fs::read(lab.journal_dir.join("receipt.2")).unwrap(),
            b"left behind\n"
        );
    }

    #[test]
    fn buffers_fault_refuses_and_closes_the_restored_phase() {
        let lab = Lab::new(&[]);
        lab.sim
            .fail_nth(Call::Reqbufs, 1, FailMode::Before, libc::EIO);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("phase-end 1"),
            reply("phase-confirmed 1"),
        ]);
        script.extend(closing("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-buffers"),
            "{exit:?}"
        );
        // The refusal restored the link, so the phase closes its three
        // nodes before phase-end; the media nodes close at the end.
        let begin = lab.position("wrk> phase-begin 1 ir");
        let end = lab.position("wrk> phase-end 1 ir refused-at-buffers");
        let closes = lab.lines()[begin..end]
            .iter()
            .filter(|l| l.starts_with("dev close"))
            .count();
        assert_eq!(closes, 3);
        assert_eq!(lab.count("dev close"), 5);
        assert!(lab.exists("attempt.refused"));
    }

    #[test]
    fn accept_operation_without_a_good_line_refuses_before_anything() {
        use crate::channel::Channel;
        use crate::testing::pipe;
        use std::io::Write;
        // The end-of-file case expects `channel-error` within 50 ms of the
        // write end's close, so no child of another test may hold a copy of
        // that write end meanwhile.
        let _children = crate::testing::child_lock();
        for case in ["timeout", "unexpected", "end-of-file"] {
            let lab = Lab::new(&[]);
            let (worker_read, mut supervisor_write) = {
                let (r, w) = pipe().unwrap();
                (r, Some(File::from(w)))
            };
            let (_supervisor_read, worker_write) = pipe().unwrap();
            let mut channel = Channel::from_fds(worker_read, worker_write).unwrap();
            channel.set_tape(Arc::clone(&lab.timeline));
            match case {
                "unexpected" => supervisor_write
                    .as_mut()
                    .unwrap()
                    .write_all(b"go\n")
                    .unwrap(),
                "end-of-file" => supervisor_write = None,
                _ => {}
            }
            let result = accept_operation(&mut channel, Duration::from_millis(50));
            let want = match case {
                "timeout" => "operation-timeout",
                "unexpected" => "unexpected-line",
                _ => "channel-error",
            };
            assert_eq!(result.map(|_| ()), Err(want.to_owned()), "{case}");
            let mut sent = vec!["wrk> ready".to_owned()];
            if case == "unexpected" {
                sent.extend([
                    "wrk< go".to_owned(),
                    "wrk> operation-refused unexpected-line".to_owned(),
                ]);
            }
            assert_eq!(lab.lines(), sent, "{case}");
            assert_eq!(lab.count("jrn"), 0);
            assert_eq!(lab.count("dev"), 0);
            drop(supervisor_write);
        }
    }

    #[test]
    fn go_waiting_before_acceptance_refuses_the_operation() {
        use crate::channel::Channel;
        use crate::testing::pipe;
        use std::io::Write;
        let lab = Lab::new(&[]);
        let (worker_read, supervisor_write) = pipe().unwrap();
        let (_supervisor_read, worker_write) = pipe().unwrap();
        let mut channel = Channel::from_fds(worker_read, worker_write).unwrap();
        channel.set_tape(Arc::clone(&lab.timeline));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut supervisor_write = File::from(supervisor_write);
        // The operation line and `go` in one write.
        supervisor_write
            .write_all(format!("{line}\ngo\n").as_bytes())
            .unwrap();
        let result = accept_operation(&mut channel, Duration::from_secs(5));
        assert_eq!(result.map(|_| ()), Err("unexpected-line".to_owned()));
        assert_eq!(
            lab.lines(),
            [
                "wrk> ready".to_owned(),
                format!("wrk< {line}"),
                "wrk< go".to_owned(),
                "wrk> operation-refused unexpected-line".to_owned(),
            ]
        );
        assert_eq!(lab.count("wrk> operation-accepted"), 0);
        assert_eq!(lab.count("wrk> attempt-recorded"), 0);
        assert_eq!(lab.count("jrn"), 0);
        assert_eq!(lab.count("dev"), 0);
    }

    #[test]
    fn failed_strobe_write_refuses_at_arm_and_reports_armed() {
        let lab = Lab::new(&[]);
        // Exposure and gain are the first two s-ctrl calls, the strobe
        // write of 1 the third.
        lab.sim
            .fail_nth(Call::SCtrl, 3, FailMode::Before, libc::EIO);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let mut script = opening(&line);
        script.extend(phase(1, true, Some("00000000000000b5")));
        script.extend(closing("refused"));
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(
            matches!(&exit, Exit::Refused(r) if r == "refused-at-arm"),
            "{exit:?}"
        );
        assert_eq!(armed_line(&lab, 1), "armed 1");
        assert_eq!(lab.sim.strobe(), (0, 0));
    }

    #[test]
    fn failed_disarm_after_a_capture_fault_holds_at_disarm() {
        let lab = Lab::new(&[]);
        // The ninth dequeue is the burst's first frame (see
        // receipt_armed_line_reports_the_strobe_write); the fourth s-ctrl
        // is the disarm after exposure, gain and the strobe write of 1.
        lab.sim
            .fail_nth(Call::Dqbuf, 9, FailMode::Before, libc::EIO);
        lab.sim
            .fail_nth(Call::SCtrl, 4, FailMode::Before, libc::EIO);
        let line = lab.line("ir-rgb-ir", "1", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            ScriptStep::GatedReply {
                prefix: "arm-request 1".into(),
                reply: "clear 1 00000000000000b4".into(),
                after: Duration::from_millis(100),
            },
            expect("arm-recorded 1"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(lab
            .lines()
            .contains(&"wrk> hold ir-held-at-disarm".to_owned()));
        assert_eq!(lab.count("wrk> ports-query"), 0);
        assert_eq!(lab.sim.strobe(), (1, 1));
        assert!(lab.sim.streaming());
        assert_held(&lab, exit, "ir-held-at-disarm", 5);
    }

    #[test]
    fn a_hold_parks_every_open_node() {
        // A hold from bind: the strobe reads 1, so the fault parks the
        // three IR nodes; the operation adds its two media nodes.
        let lab = Lab::new(&[]);
        lab.sim.preset_strobe(1);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "ir-held-at-control-preflight", 5);

        // A hold from burst with the stream still on: the ports are busy,
        // so the operation parks the phase.
        let lab = Lab::new(&[]);
        let line = lab.line("ir-rgb-ir", "none", &[]);
        let mut script = opening(&line);
        script.extend([
            expect("phase-begin 1"),
            expect("ports-query"),
            reply("ports-busy front-port"),
            expect("hold"),
        ]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert!(lab.sim.streaming(), "the stream is live while held");
        assert_eq!(lab.count("dev streamoff"), 0);
        assert_held(&lab, exit, "ir-held-at-ports-idle", 5);
        assert!(!lab.sim.streaming(), "closing the parked nodes stops it");
    }

    #[test]
    fn final_restore_returns_every_link_to_its_record() {
        let state = "state 3 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1";
        let lab = Lab::new(&[state]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(3, move || sim.mutate_link(FRONT, 0, 0x1));
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab.run(whole(&line, RGB_IR_RGB, [None; 3]), helper).exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        let confirmed = lab.position("wrk< phase-confirmed 3");
        let restored = lab.position("wrk> graph-restored");
        let between: Vec<String> = lab.lines()[confirmed..restored]
            .iter()
            .filter(|l| l.starts_with("dev setup-link"))
            .cloned()
            .collect();
        assert_eq!(between, ["dev setup-link 0x0"]);
        assert_eq!(lab.count("dev setup-link"), 3);

        // A restore that fails holds.
        let lab = Lab::new(&[state]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(3, move || sim.mutate_link(FRONT, 0, 0x1));
        lab.sim
            .fail_nth(Call::SetupLink, 3, FailMode::Before, libc::EIO);
        let mut script = whole(&line_for(&lab), RGB_IR_RGB, [None; 3]);
        script.truncate(script.len() - 4);
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        assert_held(&lab, exit, "restore-failed", 2);
        assert_eq!(lab.count("wrk> graph-restored"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    #[test]
    fn final_restore_rereads_the_topology_before_each_write() {
        // Of the TOPOLOGY calls, the 25th to the 28th are phase 3's
        // after-phase check, the 29th and 30th the restore's first read of
        // the CIO2 graph, which finds the link to restore, and the 31st
        // begins the read before its write: the graph changes in between.
        let state = "state 3 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1";
        let lab = Lab::new(&[state]);
        let sim = lab.sim.clone();
        let helper = ScriptedHelper::good().hook(3, move || sim.mutate_link(FRONT, 0, 0x1));
        lab.sim
            .bump_topology_version_before_nth(Call::Topology, 31, "cio2");
        let mut script = whole(&line_for(&lab), RGB_IR_RGB, [None; 3]);
        script.truncate(script.len() - 4);
        script.push(expect("hold"));
        let exit = lab.run(script, helper).exit();
        let mark = lab.position("wrk< phase-confirmed 3");
        assert_eq!(lab.writes_after(mark), Vec::<String>::new());
        // The slice is pinned, so the 31st call cannot move elsewhere
        // unseen: phase 3's after-phase check reads both graphs, the receipt
        // is written, then the restore's first read of the CIO2 graph and
        // the fresh read before its write, which finds the new version.
        let hold = lab.position("wrk> hold graph-mismatch");
        assert_eq!(
            lab.lines()[mark..=hold],
            [
                "wrk< phase-confirmed 3",
                "dev device-info",
                "dev topology",
                "dev topology",
                "dev device-info",
                "dev topology",
                "dev topology",
                "jrn write receipt.3",
                "jrn sync receipt.3",
                "jrn dirsync",
                "dev device-info",
                "dev topology",
                "dev topology",
                "dev device-info",
                "dev topology",
                "dev topology",
                "wrk> hold graph-mismatch",
            ]
        );
        assert_held(&lab, exit, "graph-mismatch", 2);
        assert_eq!(lab.count("wrk> graph-restored"), 0);
        assert!(lab.exists("attempt.unresolved"));
    }

    fn line_for(lab: &Lab) -> String {
        lab.line("rgb-ir-rgb", "none", &[])
    }

    #[test]
    fn receipts_carry_digests_not_pixels() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let exit = lab
            .run(whole(&line, RGB_IR_RGB, [None; 3]), ScriptedHelper::good())
            .exit();
        assert!(matches!(exit, Exit::Complete), "{exit:?}");
        for n in 1..=3u8 {
            let path = lab.journal_dir.join(format!("receipt.{n}"));
            let bytes = fs::read(&path).expect("receipt");
            assert!(
                !bytes.windows(MARKER.len()).any(|w| w == MARKER),
                "receipt.{n} holds pixel bytes"
            );
            let meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
            let text = String::from_utf8(bytes).expect("text");
            for l in text.lines() {
                assert!(
                    !l.is_empty()
                        && l.bytes().all(|b| b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || b" .:_=-".contains(&b)),
                    "receipt.{n}: {l:?}"
                );
            }
            let kind = if n == 2 { "ir" } else { "rgb" };
            let head: Vec<&str> = text.lines().take(3).collect();
            assert_eq!(
                head,
                ["receipt v1", &format!("phase {n} {kind}"), "outcome done"]
            );
        }
        let rgb = fs::read_to_string(lab.journal_dir.join("receipt.1")).unwrap();
        assert!(rgb.contains("\nframes 1\nframe 0 123456789 "), "{rgb}");
        let ir = fs::read_to_string(lab.journal_dir.join("receipt.2")).unwrap();
        for want in ["frames 8", "armed 0", "formats unchecked"] {
            assert!(ir.lines().any(|l| l == want), "{want}: {ir}");
        }
        assert_eq!(ir.lines().filter(|l| l.starts_with("frame ")).count(), 8);
    }

    #[test]
    fn helper_exit_zero_requires_clean_stop_report() {
        for play in [
            Play::MissingStopReport,
            Play::PartialStopReport,
            Play::PartialThenCleanStopReport,
            Play::DuplicateCleanStopReport,
        ] {
            let lab = Lab::new(&[]);
            let line = lab.line("rgb-ir-rgb", "none", &[]);
            let mut script = opening(&line);
            script.extend([expect("phase-begin 1"), expect("hold")]);
            let exit = lab.run(script, ScriptedHelper::new(vec![play])).exit();
            assert_held(&lab, exit, "helper-malformed-output", 2);
            assert_eq!(lab.count("wrk> phase-end"), 0);
            assert!(!lab.exists("receipt.1"));
        }
    }

    #[test]
    fn unreaped_helper_parks_its_pidfd_on_hold() {
        let lab = Lab::new(&[]);
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab
            .run(script, ScriptedHelper::new(vec![Play::UnreapedWithFd]))
            .exit();
        let Exit::Hold { reason, parked } = exit else {
            panic!("expected hold, got {exit:?}");
        };
        assert_eq!(reason, "helper-unreaped");
        assert_eq!(parked.len(), 2);
        assert_eq!(parked.fd_len(), 1);
    }

    #[test]
    fn check_bound_home_enforces_mode_owner_identity_and_emptiness() {
        use super::check_bound_home;
        use crate::reservation::HelperBinding;
        let case = CaseDir::new();
        let home = case.join("helper-home.1");
        DirBuilder::new().mode(0o700).create(&home).unwrap();
        let meta = fs::symlink_metadata(&home).unwrap();
        // SAFETY: geteuid takes no arguments and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let good = HelperBinding {
            path: home.to_str().unwrap().to_owned(),
            major: libc::major(meta.dev()),
            minor: libc::minor(meta.dev()),
            inode: meta.ino(),
            uid,
        };
        assert_eq!(check_bound_home(&good, Some(uid)).unwrap(), home);
        assert!(check_bound_home(&good, Some(uid + 1)).is_err());

        let wrong_ino = HelperBinding {
            inode: meta.ino().wrapping_add(1),
            ..good.clone()
        };
        assert!(check_bound_home(&wrong_ino, Some(uid)).is_err());

        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_bound_home(&good, Some(uid)).is_err());
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

        let stray = home.join("stray");
        fs::write(&stray, b"x").unwrap();
        assert!(check_bound_home(&good, Some(uid)).is_err());
        fs::remove_file(&stray).unwrap();
        assert!(check_bound_home(&good, Some(uid)).is_ok());

        let link = case.join("link");
        std::os::unix::fs::symlink(&home, &link).unwrap();
        let sym = HelperBinding {
            path: link.to_str().unwrap().to_owned(),
            ..good
        };
        assert!(check_bound_home(&sym, Some(uid)).is_err());
    }

    #[test]
    fn supervisor_bound_reservation_uses_prebound_home_and_resets_before_phase_3() {
        // When helper-home bindings exist, missing the bound path on disk fails
        // closed as helper-home-failed without mkdir helper-home in op.journal.
        let lab = Lab::with_text(&[], |t| {
            format!(
                "{t}helper-home 1 /run/book2-lab/journal/helper-home.1 0:1 9001 65532\n\
                 guard-verdict 1 /run/book2-lab/journal/guard-verdict.1 0:1 9002\n"
            )
        });
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let mut script = opening(&line);
        script.extend([expect("phase-begin 1"), expect("hold")]);
        let exit = lab.run(script, ScriptedHelper::good()).exit();
        assert_held(&lab, exit, "helper-home-failed", 2);
        assert_eq!(lab.count("jrn mkdir"), 0);
    }

    #[test]
    fn restore_before_rgb_clears_phase1_front_links_only_when_supervisor_bound() {
        let lab = Lab::new(&[]);
        let mut parsed = parse_reservation(&lab.fixture.text).unwrap();
        let line = lab.line("rgb-ir-rgb", "none", &[]);
        let op = super::parse_operation(&line).unwrap();
        let mut channel = ScriptedSupervisor::start(Vec::new(), lab.clock.clone())
            .unwrap()
            .1;
        let mut helper = ScriptedHelper::good();
        let mut run = super::Run {
            op: &op,
            factory: &lab.sim,
            journal: &lab.journal(),
            clock: &lab.clock,
            helper: &mut helper,
            channel: &mut channel,
            media: parsed
                .media
                .iter()
                .map(|m| super::MediaNode {
                    role: m.role.clone(),
                    version: m.version,
                    node: lab.sim.open_media(m).unwrap(),
                })
                .collect(),
        };
        // Simulate Phase 1 leaving FRONT enabled (0x1):
        lab.sim.mutate_link(FRONT, 0, MEDIA_LNK_FL_ENABLED);
        // Without helper_bindings, restore_before_rgb is a no-op.
        run.restore_before_rgb(&parsed, 3).unwrap();
        assert_eq!(lab.count("dev setup-link 0x0"), 0);
        // With helper_bindings, Phase 3 triggers restore of differing front links.
        parsed.helper_bindings.insert(
            3,
            (
                crate::reservation::HelperBinding {
                    path: "/run/book2-lab/journal/helper-home.3".into(),
                    major: 0,
                    minor: 1,
                    inode: 9003,
                    uid: 65532,
                },
                crate::reservation::HelperBinding {
                    path: "/run/book2-lab/journal/guard-verdict.3".into(),
                    major: 0,
                    minor: 1,
                    inode: 9004,
                    uid: 0,
                },
            ),
        );
        run.restore_before_rgb(&parsed, 3).unwrap();
        assert_eq!(lab.count("dev setup-link 0x0"), 1);
        drop(channel);
    }
}

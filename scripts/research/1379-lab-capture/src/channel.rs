// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The worker's side of the supervisor line protocol: [`WorkerLine`]s out on
//! descriptor 5, [`SupervisorLine`]s in on descriptor 4.
//!
//! A line is lowercase tokens separated by one ASCII space, at most
//! [`MAX_LINE`] bytes of printable ASCII, then one newline. The operation
//! line is the one exception to the lowercase rule: [`SupervisorLine::Operation`]
//! keeps its text for [`crate::operation::parse_operation`].

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::operation::PhaseKind;
use crate::sha256;

#[cfg(test)]
use crate::testing::Timeline;

/// The cap on one line's bytes, the trailing newline not counted.
pub const MAX_LINE: usize = 512;
/// The cap on a `reason` or `step` token.
const MAX_WORD: usize = 64;

/// Why a line could not be sent or received.
#[derive(Debug)]
pub enum ProtocolError {
    /// The descriptor failed; `UnexpectedEof` when the supervisor's end is
    /// closed.
    Io(io::Error),
    /// The line breaks the grammar; the text is a kebab-case reason.
    Malformed(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "supervisor channel: {error}"),
            Self::Malformed(reason) => write!(f, "malformed protocol line: {reason}"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Malformed(_) => None,
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn malformed<T>(reason: &str) -> Result<T, ProtocolError> {
    Err(ProtocolError::Malformed(reason.to_owned()))
}

/// A line the supervisor sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorLine {
    /// The operation line, as received.
    Operation(String),
    /// `go`.
    Go,
    /// `clear <ordinal> <16 hex>`.
    Clear { ordinal: u8, token: u64 },
    /// `deny <ordinal> <reason>`.
    Deny { ordinal: u8, reason: String },
    /// `ports-idle`.
    PortsIdle,
    /// `ports-busy <port>`: any non-empty token, kept as sent.
    PortsBusy { port: String },
    /// `phase-confirmed <ordinal>`.
    PhaseConfirmed { ordinal: u8 },
    /// `hold <reason>`.
    Hold { reason: String },
    /// `released`.
    Released,
}

/// How a phase's own steps ended, the last token of `phase-end`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseOutcome {
    /// `done`.
    Done,
    /// `refused-at-<step>`.
    RefusedAt { step: String },
}

/// A line the worker sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerLine {
    /// `ready`.
    Ready,
    /// `operation-accepted <64 hex>`: the operation line's SHA-256.
    OperationAccepted { digest: [u8; 32] },
    /// `operation-refused <reason>`.
    OperationRefused { reason: String },
    /// `attempt-recorded`.
    AttemptRecorded,
    /// `phase-begin <ordinal> <rgb or ir>`.
    PhaseBegin { ordinal: u8, kind: PhaseKind },
    /// `arm-request <ordinal>`.
    ArmRequest { ordinal: u8 },
    /// `arm-recorded <ordinal> <64 hex>`: the SHA-256 of the bytes of the
    /// `arm.<ordinal>` record.
    ArmRecorded { ordinal: u8, digest: [u8; 32] },
    /// `ports-query`.
    PortsQuery,
    /// `phase-end <ordinal> <rgb or ir> <done or refused-at-step>`.
    PhaseEnd {
        ordinal: u8,
        kind: PhaseKind,
        outcome: PhaseOutcome,
    },
    /// `graph-restored`.
    GraphRestored,
    /// `release-request`.
    ReleaseRequest,
    /// `complete`.
    Complete,
    /// `refused <reason>`.
    Refused { reason: String },
    /// `hold <reason>`.
    Hold { reason: String },
}

/// Parses one supervisor line, without its newline.
///
/// # Errors
///
/// `Malformed` when the line is longer than [`MAX_LINE`] bytes, holds a
/// byte outside printable ASCII, or is not one of the supervisor's lines.
pub fn parse_supervisor_line(line: &str) -> Result<SupervisorLine, ProtocolError> {
    check_line(line.as_bytes())?;
    let tokens: Vec<&str> = line.split(' ').collect();
    let parsed = match tokens.as_slice() {
        ["operation", ..] => SupervisorLine::Operation(line.to_owned()),
        ["go"] => SupervisorLine::Go,
        ["clear", ordinal, token] => SupervisorLine::Clear {
            ordinal: parse_ordinal(ordinal)?,
            token: parse_clearance(token)?,
        },
        ["deny", ordinal, reason] => SupervisorLine::Deny {
            ordinal: parse_ordinal(ordinal)?,
            reason: parse_word(reason, "bad-reason")?,
        },
        ["ports-idle"] => SupervisorLine::PortsIdle,
        ["ports-busy", port] => SupervisorLine::PortsBusy {
            port: parse_port(port)?,
        },
        ["phase-confirmed", ordinal] => SupervisorLine::PhaseConfirmed {
            ordinal: parse_ordinal(ordinal)?,
        },
        ["hold", reason] => SupervisorLine::Hold {
            reason: parse_word(reason, "bad-reason")?,
        },
        ["released"] => SupervisorLine::Released,
        _ => return malformed("unknown-line"),
    };
    Ok(parsed)
}

/// The text of one worker line, without its newline.
///
/// # Errors
///
/// `Malformed` when an ordinal is outside 1 to 3, or a `reason` or `step`
/// does not match `[a-z0-9-]{1,64}`.
pub fn format_worker_line(line: &WorkerLine) -> Result<String, ProtocolError> {
    let text = match line {
        WorkerLine::Ready => "ready".to_owned(),
        WorkerLine::OperationAccepted { digest } => {
            format!("operation-accepted {}", sha256::hex(digest))
        }
        WorkerLine::OperationRefused { reason } => {
            format!("operation-refused {}", word(reason, "bad-reason")?)
        }
        WorkerLine::AttemptRecorded => "attempt-recorded".to_owned(),
        WorkerLine::PhaseBegin { ordinal, kind } => {
            format!("phase-begin {} {}", ordinal_of(*ordinal)?, kind_name(*kind))
        }
        WorkerLine::ArmRequest { ordinal } => format!("arm-request {}", ordinal_of(*ordinal)?),
        WorkerLine::ArmRecorded { ordinal, digest } => format!(
            "arm-recorded {} {}",
            ordinal_of(*ordinal)?,
            sha256::hex(digest)
        ),
        WorkerLine::PortsQuery => "ports-query".to_owned(),
        WorkerLine::PhaseEnd {
            ordinal,
            kind,
            outcome,
        } => {
            let outcome = match outcome {
                PhaseOutcome::Done => "done".to_owned(),
                PhaseOutcome::RefusedAt { step } => {
                    format!("refused-at-{}", word(step, "bad-step")?)
                }
            };
            format!(
                "phase-end {} {} {outcome}",
                ordinal_of(*ordinal)?,
                kind_name(*kind)
            )
        }
        WorkerLine::GraphRestored => "graph-restored".to_owned(),
        WorkerLine::ReleaseRequest => "release-request".to_owned(),
        WorkerLine::Complete => "complete".to_owned(),
        WorkerLine::Refused { reason } => format!("refused {}", word(reason, "bad-reason")?),
        WorkerLine::Hold { reason } => format!("hold {}", word(reason, "bad-reason")?),
    };
    check_line(text.as_bytes())?;
    Ok(text)
}

/// The length and byte rules every line obeys.
fn check_line(bytes: &[u8]) -> Result<(), ProtocolError> {
    if bytes.len() > MAX_LINE {
        return malformed("line-too-long");
    }
    if !bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return malformed("non-printable-byte");
    }
    Ok(())
}

fn is_word(token: &str) -> bool {
    (1..=MAX_WORD).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `token` when it matches `[a-z0-9-]{1,64}`.
fn word<'a>(token: &'a str, reason: &str) -> Result<&'a str, ProtocolError> {
    if is_word(token) {
        Ok(token)
    } else {
        malformed(reason)
    }
}

fn parse_word(token: &str, reason: &str) -> Result<String, ProtocolError> {
    word(token, reason).map(str::to_owned)
}

/// A non-empty token; `check_line` has already refused a non-printable
/// byte and the split a space.
fn parse_port(token: &str) -> Result<String, ProtocolError> {
    if token.is_empty() {
        malformed("bad-port")
    } else {
        Ok(token.to_owned())
    }
}

fn ordinal_of(ordinal: u8) -> Result<u8, ProtocolError> {
    if (1..=3).contains(&ordinal) {
        Ok(ordinal)
    } else {
        malformed("bad-ordinal")
    }
}

fn parse_ordinal(token: &str) -> Result<u8, ProtocolError> {
    match token {
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        _ => malformed("bad-ordinal"),
    }
}

/// Exactly 16 lowercase hex digits.
fn parse_clearance(token: &str) -> Result<u64, ProtocolError> {
    if token.len() != 16 || !token.bytes().all(is_lower_hex) {
        return malformed("bad-clearance");
    }
    u64::from_str_radix(token, 16).or_else(|_| malformed("bad-clearance"))
}

const fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}

const fn kind_name(kind: PhaseKind) -> &'static str {
    match kind {
        PhaseKind::Rgb => "rgb",
        PhaseKind::Ir => "ir",
    }
}

/// The worker's ends of the supervisor channel: lines in on `read`
/// (descriptor 4), lines out on `write` (descriptor 5).
pub struct Channel {
    read: File,
    write: File,
    /// Bytes read but not yet returned as a line.
    buffer: Vec<u8>,
    #[cfg(test)]
    tape: Option<Timeline>,
    #[cfg(test)]
    send_hook: Option<SendHook>,
    /// The `send` call to fail and its errno, counting from 1.
    #[cfg(test)]
    fail_send: Option<(u32, i32)>,
    /// The `send` calls so far.
    #[cfg(test)]
    sends: u32,
}

/// Called by `send` with a line's text before the line is written.
#[cfg(test)]
pub(crate) type SendHook = Box<dyn FnMut(&str) + Send>;

impl Channel {
    /// Wraps the two ends and makes `read` non-blocking.
    ///
    /// # Errors
    ///
    /// The `fcntl` error.
    pub fn from_fds(read: OwnedFd, write: OwnedFd) -> io::Result<Self> {
        let fd = read.as_raw_fd();
        // SAFETY: `fd` is owned by `read`, open for the whole call.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above; F_SETFL takes an int flag argument.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            read: File::from(read),
            write: File::from(write),
            buffer: Vec::new(),
            #[cfg(test)]
            tape: None,
            #[cfg(test)]
            send_hook: None,
            #[cfg(test)]
            fail_send: None,
            #[cfg(test)]
            sends: 0,
        })
    }

    /// Writes `line` and its newline.
    ///
    /// # Errors
    ///
    /// `Malformed` from [`format_worker_line`], or the `write` error; a
    /// supervisor that closed its end gives `BrokenPipe`.
    pub fn send(&mut self, line: &WorkerLine) -> Result<(), ProtocolError> {
        #[cfg(test)]
        {
            self.sends += 1;
            if let Some((n, errno)) = self.fail_send {
                if n == self.sends {
                    return Err(ProtocolError::Io(io::Error::from_raw_os_error(errno)));
                }
            }
        }
        let text = format_worker_line(line)?;
        #[cfg(test)]
        if let Some(hook) = self.send_hook.as_mut() {
            hook(&text);
        }
        let mut bytes = text.clone().into_bytes();
        bytes.push(b'\n');
        self.write.write_all(&bytes)?;
        self.note("wrk>", &text);
        Ok(())
    }

    /// The next supervisor line: one already buffered, else one that arrives
    /// before `timeout` passes in real time. `None` at the deadline, also
    /// when the bytes that complete a line are read only at or after a
    /// positive deadline; those bytes stay buffered. A zero timeout never
    /// waits: it reads again as long as bytes are readable at once and no
    /// whole line is buffered, returns the first line those reads complete,
    /// and `None` once nothing more is readable.
    ///
    /// # Errors
    ///
    /// `Io(UnexpectedEof)` when the supervisor's end is closed before a whole
    /// line arrives, another `Io` for a failed `poll` or `read`, and
    /// `Malformed` for a line [`parse_supervisor_line`] refuses or one that
    /// passes [`MAX_LINE`] bytes before its newline. After a `Malformed`
    /// line the phase's outcome is a hold, because the tail of an oversize
    /// line would parse as a fresh line: the channel may be read again only
    /// by the drain's quiet check ([`Channel::quiet`]) and its
    /// `ports-query`, and anything but `ports-idle` there holds.
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<SupervisorLine>, ProtocolError> {
        let start = Instant::now();
        loop {
            if let Some(text) = self.take_line()? {
                let line = parse_supervisor_line(&text)?;
                self.note("wrk<", &text);
                return Ok(Some(line));
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if !self.wait_readable(remaining)? {
                return Ok(None);
            }
            self.fill()?;
            // Bytes read once a positive deadline has passed are late: a
            // line they complete is not returned, and stays buffered for
            // the next read, where a quiet check refuses it. A zero
            // timeout never waits, so it has no lateness.
            if !timeout.is_zero() && start.elapsed() >= timeout {
                return Ok(None);
            }
        }
    }

    /// Proves that no supervisor line is waiting, before the worker sends a
    /// request: reads with a zero timeout. A line that is waiting, or the
    /// bytes of one not yet ended by its newline, are consumed.
    ///
    /// # Errors
    ///
    /// `Malformed("unexpected-line")` when anything was waiting, and the
    /// errors of [`Channel::recv`] with a zero timeout: `Io(UnexpectedEof)`
    /// when the supervisor's end is closed, another `Io`, or `Malformed`.
    pub fn quiet(&mut self) -> Result<(), ProtocolError> {
        if self.recv(Duration::ZERO)?.is_some() {
            return malformed("unexpected-line");
        }
        if !self.buffer.is_empty() {
            self.buffer.clear();
            return malformed("unexpected-line");
        }
        Ok(())
    }

    /// Whether supervisor bytes are waiting within `timeout`, read nothing.
    #[cfg(test)]
    pub(crate) fn await_input(&self, timeout: Duration) -> bool {
        !self.buffer.is_empty() || self.wait_readable(timeout).unwrap_or(false)
    }

    /// Removes and returns the first whole line in the buffer.
    fn take_line(&mut self) -> Result<Option<String>, ProtocolError> {
        let Some(end) = self.buffer.iter().position(|&b| b == b'\n') else {
            if self.buffer.len() > MAX_LINE {
                self.buffer.clear();
                return malformed("line-too-long");
            }
            return Ok(None);
        };
        let bytes: Vec<u8> = self.buffer.drain(..=end).take(end).collect();
        check_line(&bytes)?;
        // check_line admits printable ASCII only, which is UTF-8.
        String::from_utf8(bytes)
            .map(Some)
            .or_else(|_| malformed("non-printable-byte"))
    }

    /// Whether the read end turns readable (data, end of file or an error)
    /// within `timeout`.
    fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        let start = Instant::now();
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            let millis = remaining.as_micros().div_ceil(1000);
            let millis = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
            let mut pfd = libc::pollfd {
                fd: self.read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is one valid pollfd for the whole call and the
            // descriptor is owned by `self.read`.
            let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                return Ok(false);
            }
            if pfd.revents & libc::POLLNVAL != 0 {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            return Ok(true);
        }
    }

    /// Reads what the pipe holds into the buffer.
    fn fill(&mut self) -> Result<(), ProtocolError> {
        let mut chunk = [0u8; 4096];
        match self.read.read(&mut chunk) {
            Ok(0) => Err(ProtocolError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => {
                self.buffer.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(ProtocolError::Io(error)),
        }
    }

    /// Appends `wrk>` and `wrk<` lines to `tape` from now on.
    #[cfg(test)]
    pub fn set_tape(&mut self, tape: Timeline) {
        self.tape = Some(tape);
    }

    /// Calls `hook` with the text of every line `send` is about to write.
    #[cfg(test)]
    pub(crate) fn set_send_hook(&mut self, hook: SendHook) {
        self.send_hook = Some(hook);
    }

    /// Makes the `n`th `send`, counting from 1, fail with `errno` before
    /// the send hook runs and before anything is written: no tape line, no
    /// script step taken, no gate armed.
    #[cfg(test)]
    pub(crate) fn fail_nth_send(&mut self, n: u32, errno: i32) {
        self.fail_send = Some((n, errno));
    }

    #[cfg(test)]
    fn note(&self, direction: &str, text: &str) {
        if let Some(tape) = self.tape.as_ref() {
            tape.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{direction} {text}"));
        }
    }

    #[cfg(not(test))]
    #[expect(
        clippy::unused_self,
        reason = "the test build records the line on the tape"
    )]
    const fn note(&self, _direction: &str, _text: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{pipe, FakeClock, ScriptStep, ScriptedSupervisor, Timeline};

    const WAIT: Duration = Duration::from_secs(5);

    fn supervisor_samples() -> Vec<(SupervisorLine, String)> {
        let operation = format!("operation v1 route=rgb-ir-rgb nonce={}", "a".repeat(32));
        vec![
            (SupervisorLine::Operation(operation.clone()), operation),
            (SupervisorLine::Go, "go".into()),
            (
                SupervisorLine::Clear {
                    ordinal: 2,
                    token: 0x0123_4567_89ab_cdef,
                },
                "clear 2 0123456789abcdef".into(),
            ),
            (
                SupervisorLine::Deny {
                    ordinal: 3,
                    reason: "operator-stop".into(),
                },
                "deny 3 operator-stop".into(),
            ),
            (SupervisorLine::PortsIdle, "ports-idle".into()),
            (
                SupervisorLine::PortsBusy {
                    port: "ipu3-cio2_1".into(),
                },
                "ports-busy ipu3-cio2_1".into(),
            ),
            (
                SupervisorLine::PhaseConfirmed { ordinal: 1 },
                "phase-confirmed 1".into(),
            ),
            (
                SupervisorLine::Hold {
                    reason: "observer-late".into(),
                },
                "hold observer-late".into(),
            ),
            (SupervisorLine::Released, "released".into()),
        ]
    }

    fn worker_samples() -> Vec<(WorkerLine, String)> {
        let digest = crate::sha256::digest(b"operation");
        let hex = crate::sha256::hex(&digest);
        vec![
            (WorkerLine::Ready, "ready".into()),
            (
                WorkerLine::OperationAccepted { digest },
                format!("operation-accepted {hex}"),
            ),
            (
                WorkerLine::OperationRefused {
                    reason: "bad-nonce".into(),
                },
                "operation-refused bad-nonce".into(),
            ),
            (WorkerLine::AttemptRecorded, "attempt-recorded".into()),
            (
                WorkerLine::PhaseBegin {
                    ordinal: 1,
                    kind: PhaseKind::Rgb,
                },
                "phase-begin 1 rgb".into(),
            ),
            (
                WorkerLine::ArmRequest { ordinal: 2 },
                "arm-request 2".into(),
            ),
            (
                WorkerLine::ArmRecorded { ordinal: 2, digest },
                format!("arm-recorded 2 {hex}"),
            ),
            (WorkerLine::PortsQuery, "ports-query".into()),
            (
                WorkerLine::PhaseEnd {
                    ordinal: 2,
                    kind: PhaseKind::Ir,
                    outcome: PhaseOutcome::Done,
                },
                "phase-end 2 ir done".into(),
            ),
            (
                WorkerLine::PhaseEnd {
                    ordinal: 3,
                    kind: PhaseKind::Rgb,
                    outcome: PhaseOutcome::RefusedAt {
                        step: "helper-2".into(),
                    },
                },
                "phase-end 3 rgb refused-at-helper-2".into(),
            ),
            (WorkerLine::GraphRestored, "graph-restored".into()),
            (WorkerLine::ReleaseRequest, "release-request".into()),
            (WorkerLine::Complete, "complete".into()),
            (
                WorkerLine::Refused {
                    reason: "clearance-denied".into(),
                },
                "refused clearance-denied".into(),
            ),
            (
                WorkerLine::Hold {
                    reason: "ports-busy".into(),
                },
                "hold ports-busy".into(),
            ),
        ]
    }

    /// The text of a supervisor line, the inverse of `parse_supervisor_line`.
    fn format_supervisor_line(line: &SupervisorLine) -> String {
        match line {
            SupervisorLine::Operation(text) => text.clone(),
            SupervisorLine::Go => "go".into(),
            SupervisorLine::Clear { ordinal, token } => format!("clear {ordinal} {token:016x}"),
            SupervisorLine::Deny { ordinal, reason } => format!("deny {ordinal} {reason}"),
            SupervisorLine::PortsIdle => "ports-idle".into(),
            SupervisorLine::PortsBusy { port } => format!("ports-busy {port}"),
            SupervisorLine::PhaseConfirmed { ordinal } => format!("phase-confirmed {ordinal}"),
            SupervisorLine::Hold { reason } => format!("hold {reason}"),
            SupervisorLine::Released => "released".into(),
        }
    }

    /// A channel over two fresh pipes, with the supervisor's ends.
    fn channel() -> (Channel, File, File) {
        let (worker_read, supervisor_write) = pipe().expect("pipe");
        let (supervisor_read, worker_write) = pipe().expect("pipe");
        let channel = Channel::from_fds(worker_read, worker_write).expect("channel");
        (
            channel,
            File::from(supervisor_read),
            File::from(supervisor_write),
        )
    }

    fn lines(tape: &Timeline) -> Vec<String> {
        tape.lock().expect("tape").clone()
    }

    #[test]
    fn every_line_round_trips() {
        let (mut channel, mut from_worker, mut to_worker) = channel();
        let samples = supervisor_samples();
        assert_eq!(samples.len(), 9, "one sample per supervisor variant");
        for (line, text) in samples {
            assert_eq!(format_supervisor_line(&line), text);
            assert_eq!(parse_supervisor_line(&text).expect(&text), line);
            to_worker
                .write_all(format!("{text}\n").as_bytes())
                .expect("write");
            assert_eq!(channel.recv(WAIT).expect(&text), Some(line));
        }

        let samples = worker_samples();
        let mut expected = String::new();
        for (line, text) in &samples {
            assert_eq!(&format_worker_line(line).expect(text), text);
            channel.send(line).expect(text);
            expected.push_str(text);
            expected.push('\n');
        }
        drop(channel);
        let mut received = String::new();
        from_worker.read_to_string(&mut received).expect("read");
        assert_eq!(received, expected);

        for bad in [
            WorkerLine::ArmRequest { ordinal: 0 },
            WorkerLine::ArmRequest { ordinal: 4 },
            WorkerLine::Hold {
                reason: "Upper".into(),
            },
            WorkerLine::Refused { reason: "".into() },
            WorkerLine::Refused {
                reason: "x".repeat(65),
            },
            WorkerLine::PhaseEnd {
                ordinal: 1,
                kind: PhaseKind::Rgb,
                outcome: PhaseOutcome::RefusedAt {
                    step: "has space".into(),
                },
            },
        ] {
            assert!(
                matches!(format_worker_line(&bad), Err(ProtocolError::Malformed(_))),
                "{bad:?}"
            );
        }
        for bad in [
            "",
            "go now",
            "clear 2 7",
            "clear 2 000000000000000G",
            "clear 2 00000000000000AB",
            "clear 4 0000000000000007",
            "deny 1 Bad",
            "hold",
            "hold  x",
            "phase-confirmed 0",
            "ports-busy",
            "ports-busy ",
            "ports-busy a b",
            "ports-busy a\tb",
            "unknown",
        ] {
            assert!(
                matches!(parse_supervisor_line(bad), Err(ProtocolError::Malformed(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn oversize_or_non_printable_line_is_a_protocol_error() {
        let at_cap = format!("operation v1 {}", "x".repeat(MAX_LINE - 13));
        assert_eq!(at_cap.len(), MAX_LINE);
        let over_cap = format!("{at_cap}x");
        let cases: [(&[u8], Option<&str>); 4] = [
            (at_cap.as_bytes(), None),
            (over_cap.as_bytes(), Some("line-too-long")),
            (b"hold a\tb", Some("non-printable-byte")),
            ("hold caf\u{e9}".as_bytes(), Some("non-printable-byte")),
        ];
        for (bytes, refusal) in cases {
            let (mut channel, _from_worker, mut to_worker) = channel();
            to_worker.write_all(bytes).expect("write");
            to_worker.write_all(b"\n").expect("write");
            let got = channel.recv(WAIT);
            match refusal {
                None => assert_eq!(
                    got.expect("at the cap"),
                    Some(SupervisorLine::Operation(at_cap.clone()))
                ),
                Some(reason) => match got {
                    Err(ProtocolError::Malformed(r)) => assert_eq!(r, reason),
                    other => panic!("{reason}: {other:?}"),
                },
            }
            if let Ok(text) = std::str::from_utf8(bytes) {
                assert_eq!(parse_supervisor_line(text).is_ok(), refusal.is_none());
            }
        }

        // A line past the cap is refused before its newline arrives.
        let (mut channel, _from_worker, mut to_worker) = channel();
        to_worker.write_all(over_cap.as_bytes()).expect("write");
        match channel.recv(WAIT) {
            Err(ProtocolError::Malformed(reason)) => assert_eq!(reason, "line-too-long"),
            other => panic!("unterminated long line: {other:?}"),
        }
    }

    #[test]
    fn recv_times_out() {
        let (mut channel, _from_worker, to_worker) = channel();
        let start = Instant::now();
        assert_eq!(channel.recv(Duration::from_millis(20)).expect("recv"), None);
        assert!(start.elapsed() >= Duration::from_millis(20));
        drop(to_worker);
    }

    #[test]
    fn end_of_file_is_an_error_not_a_timeout() {
        let (mut channel, _from_worker, mut to_worker) = channel();
        to_worker.write_all(b"go\n").expect("write");
        drop(to_worker);
        let start = Instant::now();
        assert_eq!(
            channel.recv(WAIT).expect("buffered"),
            Some(SupervisorLine::Go)
        );
        match channel.recv(WAIT) {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            other => panic!("end of file: {other:?}"),
        }
        assert!(start.elapsed() < WAIT);

        // A gated close shows the end of file only once the gate is reached.
        let clock = FakeClock::new();
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![ScriptStep::GatedClose {
                prefix: "ports-query".into(),
                after: Duration::from_millis(50),
            }],
            clock.clone(),
        )
        .expect("supervisor");
        channel.send(&WorkerLine::PortsQuery).expect("send");
        clock.advance_to(Duration::from_millis(40)).expect("before");
        assert_eq!(channel.recv(Duration::from_millis(5)).expect("open"), None);
        clock.advance_to(Duration::from_millis(50)).expect("gate");
        match channel.recv(WAIT) {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            other => panic!("gated close: {other:?}"),
        }
        supervisor.finish(channel);
    }

    #[test]
    fn line_split_across_two_writes_is_one_line() {
        let (mut channel, _from_worker, mut to_worker) = channel();
        to_worker.write_all(b"ports-").expect("write");
        assert!(channel.await_input(WAIT));
        assert_eq!(channel.recv(Duration::from_millis(20)).expect("half"), None);
        to_worker.write_all(b"idle\n").expect("write");
        assert_eq!(
            channel.recv(WAIT).expect("whole"),
            Some(SupervisorLine::PortsIdle)
        );
    }

    #[test]
    fn line_completed_after_a_positive_deadline_is_a_timeout() {
        // `released` arrived without its newline; the newline is in the
        // pipe only once the 1 ns deadline has passed. The wait sees it
        // readable, but the line completes too late: the timeout result,
        // with the bytes left buffered.
        let (mut late, _from_worker, mut to_worker) = channel();
        to_worker.write_all(b"released").expect("write");
        assert!(late.await_input(WAIT));
        assert_eq!(late.recv(Duration::ZERO).expect("partial"), None);
        to_worker.write_all(b"\n").expect("write");
        assert_eq!(
            late.recv(Duration::from_nanos(1)).expect("late"),
            None,
            "a line completed after the deadline is not on time"
        );
        // The next quiet check finds the late line and refuses it.
        match late.quiet() {
            Err(ProtocolError::Malformed(reason)) => assert_eq!(reason, "unexpected-line"),
            other => panic!("quiet after a late line: {other:?}"),
        }

        // The zero-timeout read of a quiet check is unchanged: a line that
        // completes in that read is returned.
        let (mut zero, _from_worker, mut to_worker) = channel();
        to_worker.write_all(b"go\n").expect("write");
        assert!(zero.await_input(WAIT));
        assert_eq!(
            zero.recv(Duration::ZERO).expect("zero"),
            Some(SupervisorLine::Go)
        );
    }

    #[test]
    fn end_of_file_after_a_partial_line_is_an_error() {
        let (mut channel, _from_worker, mut to_worker) = channel();
        to_worker.write_all(b"ports-id").expect("write");
        drop(to_worker);
        match channel.recv(WAIT) {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            other => panic!("end of file in a line: {other:?}"),
        }
    }

    #[test]
    fn worker_tape_is_written_on_the_worker_thread() {
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("arm-request 2".into()),
                ScriptStep::Reply("clear 2 0000000000000007".into()),
            ],
            FakeClock::new(),
        )
        .expect("supervisor");
        let tape = Timeline::default();
        channel.set_tape(tape.clone());
        channel
            .send(&WorkerLine::ArmRequest { ordinal: 2 })
            .expect("send");
        assert_eq!(
            channel.recv(WAIT).expect("recv"),
            Some(SupervisorLine::Clear {
                ordinal: 2,
                token: 7
            })
        );
        assert_eq!(
            lines(&tape),
            ["wrk> arm-request 2", "wrk< clear 2 0000000000000007"]
        );
        assert!(supervisor.log().contains(&"sup arm-request 2".to_owned()));
        supervisor.finish(channel);
        assert_eq!(lines(&tape).len(), 2);
    }

    #[test]
    fn gated_reply_is_written_only_after_the_worker_reaches_the_gate() {
        let clock = FakeClock::new();
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![ScriptStep::GatedReply {
                prefix: "arm-request 2".into(),
                reply: "clear 2 0000000000000007".into(),
                after: Duration::from_millis(100),
            }],
            clock.clone(),
        )
        .expect("supervisor");
        let tape = Timeline::default();
        channel.set_tape(tape.clone());
        channel
            .send(&WorkerLine::ArmRequest { ordinal: 2 })
            .expect("send");
        let mut answered_at = None;
        for step in 1..=20 {
            clock
                .advance_to(Duration::from_millis(step * 10))
                .expect("advance");
            if let Some(line) = channel.recv(Duration::from_millis(5)).expect("recv") {
                assert_eq!(
                    line,
                    SupervisorLine::Clear {
                        ordinal: 2,
                        token: 7
                    }
                );
                answered_at = Some(clock.now());
                break;
            }
            assert_eq!(lines(&tape), ["wrk> arm-request 2"]);
        }
        assert_eq!(answered_at, Some(Duration::from_millis(100)));
        assert_eq!(
            lines(&tape),
            ["wrk> arm-request 2", "wrk< clear 2 0000000000000007"]
        );
        supervisor.finish(channel);
    }

    #[test]
    fn unreleased_gate_fails_the_clock_within_the_watchdog() {
        let clock = FakeClock::new();
        clock.set_watchdog(Duration::from_millis(50));
        // The thread stops at its first step, so it never reaches the gate
        // the worker's line arms.
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ports-query".into()),
                ScriptStep::GatedReply {
                    prefix: "arm-request 1".into(),
                    reply: "clear 1 0000000000000001".into(),
                    after: Duration::from_millis(10),
                },
            ],
            clock.clone(),
        )
        .expect("supervisor");
        channel
            .send(&WorkerLine::ArmRequest { ordinal: 1 })
            .expect("send");
        let start = Instant::now();
        let error = clock
            .advance_to(Duration::from_millis(20))
            .expect_err("unreleased gate");
        let elapsed = start.elapsed();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= Duration::from_millis(50), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        assert_eq!(clock.now(), Duration::ZERO);
        supervisor.finish(channel);

        // A released gate lets the clock through.
        let clock = FakeClock::new();
        clock.set_watchdog(Duration::from_millis(50));
        let gate = clock.arm_gate(Duration::from_millis(30));
        clock.release(gate);
        clock
            .advance_to(Duration::from_millis(40))
            .expect("released");
        assert_eq!(clock.now(), Duration::from_millis(40));
    }

    #[test]
    fn earlier_expect_consumes_its_line_before_a_gate_arms() {
        let clock = FakeClock::new();
        clock.set_watchdog(Duration::from_millis(200));
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ports-query".into()),
                ScriptStep::Reply("ports-idle".into()),
                ScriptStep::GatedReply {
                    prefix: "ports-query".into(),
                    reply: "ports-idle".into(),
                    after: Duration::from_millis(50),
                },
            ],
            clock.clone(),
        )
        .expect("supervisor");

        // The first query satisfies the Expect step and arms nothing.
        channel.send(&WorkerLine::PortsQuery).expect("send");
        assert_eq!(
            channel.recv(WAIT).expect("first"),
            Some(SupervisorLine::PortsIdle)
        );
        let start = Instant::now();
        clock
            .advance_to(Duration::from_millis(100))
            .expect("the first ports-query arms no gate");
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(clock.now(), Duration::from_millis(100));

        // The second query arms the gated step at 100 ms + 50 ms.
        channel.send(&WorkerLine::PortsQuery).expect("send");
        clock
            .advance_to(Duration::from_millis(140))
            .expect("before the gate");
        assert_eq!(channel.recv(Duration::from_millis(5)).expect("open"), None);
        clock
            .advance_to(Duration::from_millis(150))
            .expect("the gate");
        assert_eq!(
            channel.recv(WAIT).expect("second"),
            Some(SupervisorLine::PortsIdle)
        );
        supervisor.finish(channel);
    }

    #[test]
    fn second_answer_in_one_write_is_received_in_order() {
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Stall {
                    prefix: "phase-end 1".into(),
                },
                ScriptStep::Expect("ports-query".into()),
                ScriptStep::Reply("ports-idle\nphase-confirmed 1".into()),
            ],
            FakeClock::new(),
        )
        .expect("supervisor");
        channel
            .send(&WorkerLine::PhaseEnd {
                ordinal: 1,
                kind: PhaseKind::Ir,
                outcome: PhaseOutcome::Done,
            })
            .expect("send");
        channel.send(&WorkerLine::PortsQuery).expect("send");
        assert_eq!(
            channel.recv(WAIT).expect("first"),
            Some(SupervisorLine::PortsIdle)
        );
        // One write put both lines in the buffer, so no wait is needed.
        assert_eq!(
            channel.recv(Duration::ZERO).expect("second"),
            Some(SupervisorLine::PhaseConfirmed { ordinal: 1 })
        );
        supervisor.finish(channel);
    }

    #[test]
    fn quiet_consumes_and_refuses_anything_waiting() {
        // Its zero-timeout read expects the end of file as soon as
        // `to_worker` is dropped, so no child of another test may hold a
        // copy of that write end meanwhile.
        let _children = crate::testing::child_lock();
        let (mut channel, _from_worker, mut to_worker) = channel();
        channel.quiet().expect("nothing waiting");

        to_worker.write_all(b"ports-idle\n").expect("write");
        assert!(channel.await_input(WAIT));
        match channel.quiet() {
            Err(ProtocolError::Malformed(reason)) => assert_eq!(reason, "unexpected-line"),
            other => panic!("a waiting line: {other:?}"),
        }
        channel.quiet().expect("the waiting line was consumed");

        // The bytes of a line without its newline are waiting too.
        to_worker.write_all(b"released").expect("write");
        assert!(channel.await_input(WAIT));
        match channel.quiet() {
            Err(ProtocolError::Malformed(reason)) => assert_eq!(reason, "unexpected-line"),
            other => panic!("a partial line: {other:?}"),
        }
        channel.quiet().expect("the partial line was consumed");

        drop(to_worker);
        match channel.quiet() {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            other => panic!("end of file: {other:?}"),
        }
    }

    #[test]
    fn nth_send_fails_before_the_hook_and_the_write() {
        let clock = FakeClock::new();
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ports-query".into()),
                ScriptStep::Reply("ports-idle".into()),
            ],
            clock,
        )
        .expect("supervisor");
        let tape = Timeline::default();
        channel.set_tape(tape.clone());
        channel.fail_nth_send(1, libc::EPIPE);
        match channel.send(&WorkerLine::PortsQuery) {
            Err(ProtocolError::Io(error)) => assert_eq!(error.raw_os_error(), Some(libc::EPIPE)),
            other => panic!("failed send: {other:?}"),
        }
        assert!(lines(&tape).is_empty());
        // The failed line took no step: the next one satisfies it.
        channel.send(&WorkerLine::PortsQuery).expect("second send");
        assert_eq!(
            channel.recv(WAIT).expect("reply"),
            Some(SupervisorLine::PortsIdle)
        );
        assert_eq!(lines(&tape), ["wrk> ports-query", "wrk< ports-idle"]);
        let log = supervisor.log();
        supervisor.finish(channel);
        assert_eq!(log, ["sup ports-query"]);
    }

    #[test]
    fn finish_stops_a_blocked_script_thread() {
        // Blocked reading a line the worker never sends.
        let (supervisor, channel) = ScriptedSupervisor::start(
            vec![ScriptStep::Expect("ports-query".into())],
            FakeClock::new(),
        )
        .expect("supervisor");
        let start = Instant::now();
        supervisor.finish(channel);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Dropped without `finish` while the channel stays open: the read
        // observes the stop flag.
        let (supervisor, channel) = ScriptedSupervisor::start(
            vec![ScriptStep::Expect("ports-query".into())],
            FakeClock::new(),
        )
        .expect("supervisor");
        let start = Instant::now();
        drop(supervisor);
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(channel);

        // Blocked at a gate the clock never reaches.
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![ScriptStep::GatedReply {
                prefix: "arm-request 1".into(),
                reply: "clear 1 0000000000000001".into(),
                after: Duration::from_millis(100),
            }],
            FakeClock::new(),
        )
        .expect("supervisor");
        channel
            .send(&WorkerLine::ArmRequest { ordinal: 1 })
            .expect("send");
        let start = Instant::now();
        supervisor.finish(channel);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

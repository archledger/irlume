// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#![cfg(test)]

//! Test support shared by every module's tests.

use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::channel::Channel;

/// The shared test timeline: one line per recorded event (`dev`, `wrk>`,
/// `wrk<`, `jrn`, `sup`), in the order the events happened.
pub type Timeline = Arc<Mutex<Vec<String>>>;

// Copied from 1379-stage-a/fixture/src/journal_tests.rs:17-51.

/// A private `0700` case directory under `std::env::temp_dir()`, removed
/// when the test that made it ends. Child processes get only its path, so
/// an interrupted child leaves it intact.
pub struct CaseDir(PathBuf);

impl CaseDir {
    /// The next free case directory under `std::env::temp_dir()`.
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        create_case(&std::env::temp_dir(), &NEXT)
    }
}

impl std::ops::Deref for CaseDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for CaseDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The next free case directory under `base`. A directory left by an earlier
/// process with the same PID is skipped, never reused or removed.
fn create_case(base: &Path, next: &AtomicU64) -> CaseDir {
    for _ in 0..1024 {
        let id = next.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("book2-lab-{}-{id}", process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return CaseDir(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("cannot create lab case {}: {error}", path.display()),
        }
    }
    panic!("no free lab case name under {}", base.display());
}

/// SplitMix64, the seeded generator behind the randomised tests.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    /// The next 64 pseudo-random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// A `pipe2(O_CLOEXEC)` pair: the read end, then the write end.
pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` is two writable ints, as pipe2 requires.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both descriptors are open and nothing else
    // owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The lock every test holds while a child process of this test process is
/// alive or `SIGCHLD`'s disposition is changed: while `SIGCHLD` is ignored,
/// the kernel reaps children itself and `waitpid` fails with `ECHILD`.
pub fn child_lock() -> MutexGuard<'static, ()> {
    static CHILDREN: Mutex<()> = Mutex::new(());
    CHILDREN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long `advance_to` waits for one reached gate to be released.
pub const WATCHDOG: Duration = Duration::from_secs(30);
/// How often the script thread's line read checks its stop flag.
const STOP_POLL: Duration = Duration::from_millis(10);

/// A gate armed on a [`FakeClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateId(usize);

#[derive(Debug)]
struct Gate {
    due: Duration,
    reached: bool,
    released: bool,
}

/// Where the send hook has got to with one script step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepMark {
    /// No sent line has gone to this step yet.
    Open,
    /// An `Expect` or `Stall` step took a sent line.
    Satisfied,
    /// A gated step took a sent line, which armed this gate.
    Armed(GateId),
}

#[derive(Debug)]
struct ClockState {
    now: Duration,
    watchdog: Duration,
    gates: Vec<Gate>,
    /// Per script step of every supervisor on this clock, whether a sent
    /// line has gone to it and the gate it armed; a supervisor owns a run of
    /// slots from its base.
    step_gates: Vec<StepMark>,
}

impl ClockState {
    fn arm(&mut self, due: Duration) -> GateId {
        self.gates.push(Gate {
            due,
            reached: false,
            released: false,
        });
        GateId(self.gates.len() - 1)
    }
}

/// The shared state behind every handle of one [`FakeClock`].
#[derive(Debug)]
pub struct FakeClockInner {
    state: Mutex<ClockState>,
    changed: Condvar,
}

/// Test time that moves only when a test calls [`FakeClock::advance_to`],
/// and stops at each gate until the thread that owns it releases it.
#[derive(Debug, Clone)]
pub struct FakeClock(Arc<FakeClockInner>);

impl FakeClock {
    /// A clock at zero with the [`WATCHDOG`] watchdog.
    pub fn new() -> Self {
        Self(Arc::new(FakeClockInner {
            state: Mutex::new(ClockState {
                now: Duration::ZERO,
                watchdog: WATCHDOG,
                gates: Vec::new(),
                step_gates: Vec::new(),
            }),
            changed: Condvar::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, ClockState> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The accumulated time.
    pub fn now(&self) -> Duration {
        self.lock().now
    }

    /// Sets how long `advance_to` waits for one gate's release.
    pub fn set_watchdog(&self, watchdog: Duration) {
        self.lock().watchdog = watchdog;
    }

    /// A gate that `advance_to` stops at once the clock would reach `due`.
    pub fn arm_gate(&self, due: Duration) -> GateId {
        self.lock().arm(due)
    }

    /// Releases `id`, letting a waiting `advance_to` go on.
    ///
    /// # Panics
    ///
    /// When `id` is not a gate of this clock.
    pub fn release(&self, id: GateId) {
        self.lock().gates[id.0].released = true;
        self.0.changed.notify_all();
    }

    /// Marks every unreleased gate due at or before `target` reached, in
    /// order of due time, and waits for each to be released; then moves the
    /// clock to `target`. A `target` before now leaves the time unchanged.
    ///
    /// # Errors
    ///
    /// `TimedOut` when a reached gate is not released within the watchdog;
    /// the clock then stays where it was.
    pub fn advance_to(&self, target: Duration) -> io::Result<()> {
        let mut state = self.lock();
        loop {
            let next = state
                .gates
                .iter()
                .enumerate()
                .filter(|(_, gate)| !gate.released && gate.due <= target)
                .min_by_key(|(id, gate)| (gate.due, *id))
                .map(|(id, _)| id);
            let Some(id) = next else { break };
            state.gates[id].reached = true;
            self.0.changed.notify_all();
            let start = Instant::now();
            let watchdog = state.watchdog;
            while !state.gates[id].released {
                let remaining = watchdog.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("gate {id} not released within {watchdog:?}"),
                    ));
                }
                state = self
                    .0
                    .changed
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        state.now = state.now.max(target);
        Ok(())
    }
}

/// One step of a [`ScriptedSupervisor`]'s script.
///
/// Every step but `Reply` takes one sent line whose text starts with its
/// prefix: the first such step in script order that has not yet taken one
/// (see [`ScriptedSupervisor::start`]). A gated step arms its gate on it.
#[derive(Debug, Clone)]
pub enum ScriptStep {
    /// Read a worker line starting with this prefix.
    Expect(String),
    /// Write this text and a newline with one `write`; the text may hold
    /// several lines. More than `PIPE_BUF` (4096) bytes with the newline is
    /// a script error: the thread notes it and stops playing.
    Reply(String),
    /// Read a worker line starting with `prefix`; once the gate that line
    /// armed at `now + after` is reached, write `reply` with one `write`,
    /// then release the gate.
    GatedReply {
        prefix: String,
        reply: String,
        after: Duration,
    },
    /// As `GatedReply`, but close the supervisor's write end instead, and
    /// release the gate only once the worker's read end reports hang-up. A
    /// child that another test of this process forks holds a copy of the
    /// write end from its fork until its own close or exec, so the close
    /// takes effect only then; a worker must not resume from the gate
    /// before it has. A stop or the clock's watchdog ends the wait, noted
    /// as `sup! close not confirmed`.
    GatedClose { prefix: String, after: Duration },
    /// Read a worker line starting with `prefix` and write nothing: the step
    /// for a line the worker may send without going on to a gate.
    Stall { prefix: String },
    /// Read a worker line starting with `prefix`; its `send` moves the
    /// clock forward by `by` (through any gate due on the way, as
    /// [`FakeClock::advance_to`] does) before the line is written, so the
    /// worker sees the later time as soon as `send` returns.
    Advance { prefix: String, by: Duration },
    /// Read a worker line starting with `prefix`; its `send` writes `reply`
    /// and a newline to the worker with one `write` before the line is
    /// written, so the reply is waiting as soon as `send` returns. For a
    /// line the worker sends without moving the clock before it reads the
    /// channel again. A reply the pipe does not take whole fails that
    /// `send` with a panic in the test. A script with this step holds a
    /// second handle on the write end until the supervisor stops, so it
    /// must not use `GatedClose`; [`ScriptedSupervisor::start`] panics on a
    /// script with both.
    ReplyOnSend { prefix: String, reply: String },
    /// As `ReplyOnSend`, and the same `send` then moves the clock forward
    /// by `by` as `Advance` does: the reply is waiting and the later time
    /// is seen as soon as `send` returns. It holds the same second handle
    /// on the write end, under the same rule on `GatedClose`.
    ReplyAndAdvanceOnSend {
        prefix: String,
        reply: String,
        by: Duration,
    },
}

/// What the send hook does with a line one script step takes.
#[derive(Debug, Clone)]
enum Take {
    /// `Expect` or `Stall`: only takes it.
    Line,
    /// A gated step: arms its gate this long after now.
    Gate(Duration),
    /// `Advance`: moves the clock this far.
    Advance(Duration),
    /// `ReplyOnSend`: writes these bytes to the worker, then, for
    /// `ReplyAndAdvanceOnSend`, moves the clock this far.
    Reply(Vec<u8>, Option<Duration>),
}

/// The supervisor's side of a [`Channel`], played from a script on its own
/// thread.
pub struct ScriptedSupervisor {
    thread: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    /// The send hook's handle on the write end, for a script with a
    /// `ReplyOnSend` step; closed by the stop, so a channel kept past the
    /// supervisor reads the end of the file.
    hook_write: Arc<Mutex<Option<File>>>,
    /// Set by the script thread once a reply found the pipe full.
    full: Arc<AtomicBool>,
    /// The capacity of the pipe the replies are written to, in bytes.
    capacity: usize,
    clock: FakeClock,
    /// This supervisor's run of step slots on the clock.
    slots: Range<usize>,
    log: Timeline,
}

impl ScriptedSupervisor {
    /// Starts the script thread over two fresh pipes and returns the
    /// worker's [`Channel`]. Its `send` gives each line to the first step,
    /// in script order, that has not yet taken a line and whose prefix the
    /// line starts with; `Reply` steps are skipped. A gated step arms its
    /// gate at `now + after` on that line; an `Expect` or `Stall` step only
    /// takes it, so a later gated step with the same prefix arms on the next
    /// such line. The script thread's own position plays no part.
    ///
    /// # Errors
    ///
    /// The `pipe2`, `fcntl` or thread spawn error.
    ///
    /// # Panics
    ///
    /// When the script has both a `ReplyOnSend` (or
    /// `ReplyAndAdvanceOnSend`) and a `GatedClose` step,
    /// naming both: the send hook's handle on the write end would keep the
    /// worker's file open past the close, and the script would fail later
    /// on a time-out far from its cause.
    pub fn start(script: Vec<ScriptStep>, clock: FakeClock) -> io::Result<(Self, Channel)> {
        let on_send = script.iter().find_map(|step| match step {
            ScriptStep::ReplyOnSend { prefix, .. }
            | ScriptStep::ReplyAndAdvanceOnSend { prefix, .. } => Some(prefix),
            _ => None,
        });
        let close = script.iter().find_map(|step| match step {
            ScriptStep::GatedClose { prefix, .. } => Some(prefix),
            _ => None,
        });
        if let (Some(on_send), Some(close)) = (on_send, close) {
            panic!(
                "a script cannot combine ReplyOnSend {on_send:?} with GatedClose {close:?}: \
                 the send hook's handle on the write end keeps the worker's file open"
            );
        }
        let (worker_read, supervisor_write) = pipe()?;
        let (supervisor_read, worker_write) = pipe()?;
        // For a script with a `GatedClose` step, a duplicate of the worker's
        // read end: the same open file, so it reports hang-up exactly when
        // the worker's would. A read end holds no write end open, and
        // nothing reads from this one. Only such a script keeps it, because
        // a reader left open keeps a reply after the worker's end has gone
        // from failing with `EPIPE`.
        let hangup = if close.is_some() {
            Some(File::from(worker_read.try_clone()?))
        } else {
            None
        };
        let mut channel = Channel::from_fds(worker_read, worker_write)?;
        let reader = LineReader::new(supervisor_read)?;
        set_nonblocking(&supervisor_write)?;
        // The send hook's own handle on the write end, only for a script
        // with a `ReplyOnSend` step: it keeps the write end open, so a
        // `GatedClose` in such a script would not end the worker's file.
        // The stop closes it.
        let hook_write = Arc::new(Mutex::new(
            if script.iter().any(|step| {
                matches!(
                    step,
                    ScriptStep::ReplyOnSend { .. } | ScriptStep::ReplyAndAdvanceOnSend { .. }
                )
            }) {
                Some(File::from(supervisor_write.try_clone()?))
            } else {
                None
            },
        ));
        let hook_writer = Arc::clone(&hook_write);
        // SAFETY: `supervisor_write` is open for the call; F_GETPIPE_SZ
        // takes no argument.
        let capacity = unsafe { libc::fcntl(supervisor_write.as_raw_fd(), libc::F_GETPIPE_SZ) };
        let capacity = usize::try_from(capacity).map_err(|_| io::Error::last_os_error())?;

        let base = {
            let mut state = clock.lock();
            let base = state.step_gates.len();
            state.step_gates.resize(base + script.len(), StepMark::Open);
            base
        };
        // Per step that reads a line: its slot, prefix, and what the send
        // hook does with the line. `Reply` reads nothing.
        let readers: Vec<(usize, String, Take)> = script
            .iter()
            .enumerate()
            .filter_map(|(index, step)| match step {
                ScriptStep::GatedReply { prefix, after, .. }
                | ScriptStep::GatedClose { prefix, after } => {
                    Some((base + index, prefix.clone(), Take::Gate(*after)))
                }
                ScriptStep::Expect(prefix) | ScriptStep::Stall { prefix } => {
                    Some((base + index, prefix.clone(), Take::Line))
                }
                ScriptStep::Advance { prefix, by } => {
                    Some((base + index, prefix.clone(), Take::Advance(*by)))
                }
                ScriptStep::ReplyOnSend { prefix, reply } => Some((
                    base + index,
                    prefix.clone(),
                    Take::Reply(format!("{reply}\n").into_bytes(), None),
                )),
                ScriptStep::ReplyAndAdvanceOnSend { prefix, reply, by } => Some((
                    base + index,
                    prefix.clone(),
                    Take::Reply(format!("{reply}\n").into_bytes(), Some(*by)),
                )),
                ScriptStep::Reply(_) => None,
            })
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let hook_clock = clock.clone();
        let hook_stop = Arc::clone(&stop);
        channel.set_send_hook(Box::new(move |line| {
            let (target, reply) = {
                let mut state = hook_clock.lock();
                // Checked under the clock lock that `shut_down` takes after
                // setting the flag to cancel gates: a hook that sees it
                // clear arms a gate `shut_down` then cancels, and once it is
                // set no step takes a line, so no gate outlives the thread.
                if hook_stop.load(Ordering::SeqCst) {
                    return;
                }
                let mut reply = None;
                let step = readers.iter().find(|(slot, prefix, _)| {
                    state.step_gates[*slot] == StepMark::Open && line.starts_with(prefix.as_str())
                });
                let target = match step {
                    Some((slot, _, Take::Gate(after))) => {
                        let due = state.now + *after;
                        let id = state.arm(due);
                        state.step_gates[*slot] = StepMark::Armed(id);
                        hook_clock.0.changed.notify_all();
                        None
                    }
                    Some((slot, _, Take::Line)) => {
                        state.step_gates[*slot] = StepMark::Satisfied;
                        None
                    }
                    Some((slot, _, Take::Advance(by))) => {
                        state.step_gates[*slot] = StepMark::Satisfied;
                        Some(state.now + *by)
                    }
                    Some((slot, _, Take::Reply(bytes, by))) => {
                        state.step_gates[*slot] = StepMark::Satisfied;
                        reply = Some(bytes);
                        by.map(|by| state.now + by)
                    }
                    None => None,
                };
                (target, reply)
            };
            let writer = hook_writer.lock().unwrap_or_else(PoisonError::into_inner);
            if let (Some(bytes), Some(write)) = (reply, writer.as_ref()) {
                // At most `PIPE_BUF` bytes are written whole or not at all.
                assert!(
                    bytes.len() <= libc::PIPE_BUF,
                    "a ReplyOnSend reply is one atomic write"
                );
                let written = (&*write)
                    .write(bytes)
                    .expect("a ReplyOnSend reply is written");
                assert_eq!(written, bytes.len(), "a ReplyOnSend reply is written whole");
            }
            drop(writer);
            if let Some(target) = target {
                hook_clock
                    .advance_to(target)
                    .expect("an Advance step moves the clock");
            }
        }));

        let log = Timeline::default();
        let full = Arc::new(AtomicBool::new(false));
        let mut run = ScriptRun {
            reader,
            write: Some(File::from(supervisor_write)),
            hangup,
            stop: Arc::clone(&stop),
            full: Arc::clone(&full),
            clock: clock.clone(),
            base,
            log: Arc::clone(&log),
        };
        let slots = base..base + script.len();
        let thread = thread::Builder::new()
            .name("scripted-supervisor".into())
            .spawn(move || run.play(&script))?;
        Ok((
            Self {
                thread: Some(thread),
                stop,
                hook_write,
                full,
                capacity,
                clock,
                slots,
                log,
            },
            channel,
        ))
    }

    /// The thread's own `sup` and `sup!` lines so far.
    pub fn log(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether a reply has found the pipe to the worker full, so the
    /// script thread waited in its interruptible write.
    pub fn found_pipe_full(&self) -> bool {
        self.full.load(Ordering::SeqCst)
    }

    /// The capacity of the pipe to the worker, in bytes.
    pub fn pipe_capacity(&self) -> usize {
        self.capacity
    }

    /// Drops `channel` so the thread sees end of file, stops the thread and
    /// joins it.
    ///
    /// # Panics
    ///
    /// When the script thread panicked.
    pub fn finish(mut self, channel: Channel) {
        drop(channel);
        if let Err(panic) = self.shut_down() {
            std::panic::resume_unwind(panic);
        }
    }

    /// Stops the thread and cancels the gates its steps armed, so a later
    /// `advance_to` on the shared clock does not wait for a thread that has
    /// gone; other supervisors' gates stay armed. Closes the send hook's
    /// handle on the write end, so once the thread has gone a channel kept
    /// past the supervisor reads the end of the file. Joins the thread.
    fn shut_down(&mut self) -> thread::Result<()> {
        self.stop.store(true, Ordering::SeqCst);
        // A send that sees the flag writes nothing, and one that took its
        // line before finds the handle gone and writes nothing either: no
        // reply is owed once the supervisor stops.
        drop(
            self.hook_write
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        {
            // Taken so the notification cannot fall between the thread's
            // check of the flag and its wait.
            let mut state = self.clock.lock();
            for slot in self.slots.clone() {
                if let StepMark::Armed(id) = state.step_gates[slot] {
                    state.gates[id.0].released = true;
                }
            }
            self.clock.0.changed.notify_all();
        }
        self.thread.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for ScriptedSupervisor {
    fn drop(&mut self) {
        let _ = self.shut_down();
    }
}

/// The script thread's state.
struct ScriptRun {
    reader: LineReader,
    write: Option<File>,
    /// A duplicate of the worker's read end, kept for a script with a
    /// `GatedClose` step so a close can wait for its hang-up.
    hangup: Option<File>,
    stop: Arc<AtomicBool>,
    full: Arc<AtomicBool>,
    clock: FakeClock,
    base: usize,
    log: Timeline,
}

impl ScriptRun {
    fn play(&mut self, script: &[ScriptStep]) {
        for (index, step) in script.iter().enumerate() {
            let going_on = match step {
                ScriptStep::Expect(prefix)
                | ScriptStep::Stall { prefix }
                | ScriptStep::Advance { prefix, .. }
                | ScriptStep::ReplyOnSend { prefix, .. }
                | ScriptStep::ReplyAndAdvanceOnSend { prefix, .. } => self.expect(prefix),
                ScriptStep::Reply(text) => self.reply(text),
                ScriptStep::GatedReply { prefix, reply, .. } => {
                    self.expect(prefix) && self.gated(index, Some(reply))
                }
                ScriptStep::GatedClose { prefix, .. } => {
                    self.expect(prefix) && self.gated(index, None)
                }
            };
            if !going_on {
                break;
            }
        }
        // Past the script, or off it: hold both ends open and log whatever
        // else the worker sends until the end of file or the stop flag.
        while let Some(line) = self.reader.read_line(&self.stop) {
            self.note(format!("sup! {line}"));
        }
    }

    fn note(&self, line: String) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    /// Reads one worker line and checks its prefix.
    fn expect(&mut self, prefix: &str) -> bool {
        match self.reader.read_line(&self.stop) {
            Some(line) if line.starts_with(prefix) => {
                self.note(format!("sup {line}"));
                true
            }
            Some(line) => {
                self.note(format!("sup! {line}"));
                false
            }
            None => false,
        }
    }

    /// Writes `text` and a newline with one `write`. The write end is
    /// nonblocking, so a reply of at most `PIPE_BUF` bytes is written whole
    /// or not at all; a full pipe waits, checking the stop flag every
    /// [`STOP_POLL`]. A longer reply cannot be one atomic write and is a
    /// script error, noted as `sup! reply not written`.
    fn reply(&mut self, text: &str) -> bool {
        let bytes = format!("{text}\n");
        if bytes.len() > libc::PIPE_BUF {
            self.note(format!(
                "sup! reply not written: {} bytes is more than one atomic pipe write ({})",
                bytes.len(),
                libc::PIPE_BUF
            ));
            return false;
        }
        loop {
            let Some(write) = self.write.as_mut() else {
                self.note("sup! reply not written: the write end is closed".into());
                return false;
            };
            let error = match write.write(bytes.as_bytes()) {
                Ok(n) if n == bytes.len() => return true,
                Ok(n) => format!("{n} of {} bytes", bytes.len()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.full.store(true, Ordering::SeqCst);
                    if self.stop.load(Ordering::SeqCst) {
                        self.note("sup! reply not written: stopped on a full pipe".into());
                        return false;
                    }
                    let mut pfd = libc::pollfd {
                        fd: write.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let millis =
                        libc::c_int::try_from(STOP_POLL.as_millis()).unwrap_or(libc::c_int::MAX);
                    // SAFETY: `pfd` is one valid pollfd for the whole call and
                    // the descriptor is owned by `write`. Its result is only a
                    // wake: the next write says whether there is room.
                    unsafe { libc::poll(&mut pfd, 1, millis) };
                    continue;
                }
                Err(error) => format!("{error}"),
            };
            self.note(format!("sup! reply not written: {error}"));
            return false;
        }
    }

    /// Waits until the worker's line for step `index` armed its gate and the
    /// clock reached it, writes `reply` or closes the write end, then
    /// releases the gate.
    ///
    /// A close releases the gate only once the worker's read end reports
    /// hang-up ([`ScriptRun::await_hangup`]). Dropping this thread's handle
    /// ends the pipe's last writer only when no other process holds a copy,
    /// and a child that another test of this process forks holds one from
    /// its fork until its own close or exec; a worker resumed from the gate
    /// before then would go on reading a pipe that is still open.
    fn gated(&mut self, index: usize, reply: Option<&str>) -> bool {
        let slot = self.base + index;
        let id = {
            let mut state = self.clock.lock();
            loop {
                if self.stop.load(Ordering::SeqCst) {
                    return false;
                }
                if let StepMark::Armed(id) = state.step_gates[slot] {
                    if state.gates[id.0].reached {
                        break id;
                    }
                }
                state = self
                    .clock
                    .0
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let going_on = match reply {
            Some(text) => self.reply(text),
            None => {
                self.write = None;
                self.await_hangup()
            }
        };
        self.clock.release(id);
        going_on
    }

    /// Waits until the duplicate read end reports `POLLHUP`. The read end of
    /// a pipe made by `pipe2` reports it exactly when the pipe has no open
    /// write file left, in this process or any other (`pipe_poll` in
    /// `fs/pipe.c`: `!pipe->writers`, with the read file's `f_pipe`, 0,
    /// never equal to the anonymous pipe's `w_counter`, 1); the same
    /// condition makes the worker's `read` return the end of file once the
    /// pipe is empty (`pipe_read`). Checks the stop flag every
    /// [`STOP_POLL`] and gives up after the clock's watchdog. `false`, with
    /// a `sup!` line, when it stopped, timed out or the `poll` failed.
    fn await_hangup(&self) -> bool {
        let Some(fd) = self.hangup.as_ref().map(AsRawFd::as_raw_fd) else {
            self.note("sup! close not confirmed: no read end kept".into());
            return false;
        };
        let watchdog = self.clock.lock().watchdog;
        let start = Instant::now();
        loop {
            if self.stop.load(Ordering::SeqCst) {
                self.note("sup! close not confirmed: stopped before the hang-up".into());
                return false;
            }
            let remaining = watchdog.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                self.note(format!(
                    "sup! close not confirmed: no hang-up within {watchdog:?}"
                ));
                return false;
            }
            // No requested events: `poll` reports `POLLHUP` regardless, and
            // a byte the worker has not read yet does not wake it.
            let mut pfd = libc::pollfd {
                fd,
                events: 0,
                revents: 0,
            };
            let millis = STOP_POLL.min(remaining).as_micros().div_ceil(1000);
            let millis = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
            // SAFETY: `pfd` is one valid pollfd for the whole call and the
            // descriptor is owned by `self.hangup`.
            let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.note(format!("sup! close not confirmed: {error}"));
                return false;
            }
            if pfd.revents & libc::POLLHUP != 0 {
                return true;
            }
            if ready > 0 {
                self.note(format!(
                    "sup! close not confirmed: poll revents {:#x}",
                    pfd.revents
                ));
                return false;
            }
        }
    }
}

/// Sets `O_NONBLOCK` on `fd`.
fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    // SAFETY: `fd` is owned by the caller, open for the whole call.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above; F_SETFL takes an int flag argument.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The script thread's line reader on the worker's write pipe.
struct LineReader {
    read: File,
    buffer: Vec<u8>,
}

impl LineReader {
    fn new(read: OwnedFd) -> io::Result<Self> {
        set_nonblocking(&read)?;
        Ok(Self {
            read: File::from(read),
            buffer: Vec::new(),
        })
    }

    /// The next line, or `None` at end of file, on a read error or once
    /// `stop` is set.
    fn read_line(&mut self, stop: &AtomicBool) -> Option<String> {
        loop {
            if let Some(end) = self.buffer.iter().position(|&b| b == b'\n') {
                let bytes: Vec<u8> = self.buffer.drain(..=end).take(end).collect();
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            if stop.load(Ordering::SeqCst) {
                return None;
            }
            let mut pfd = libc::pollfd {
                fd: self.read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = libc::c_int::try_from(STOP_POLL.as_millis()).unwrap_or(libc::c_int::MAX);
            // SAFETY: `pfd` is one valid pollfd for the whole call and the
            // descriptor is owned by `self.read`.
            match unsafe { libc::poll(&mut pfd, 1, millis) } {
                0 => continue,
                ready if ready < 0 => {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return None;
                }
                _ => {}
            }
            let mut chunk = [0u8; 4096];
            match self.read.read(&mut chunk) {
                Ok(0) => return None,
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return None,
            }
        }
    }
}

/// The committed reservation [`reservation`] starts from.
const VALID_B03: &str = include_str!("../fixtures/reservation/valid-b03.txt");

/// A test reservation and the regular file its bind records name.
pub struct LabReservation {
    /// The case directory holding the bound file; removed with it.
    _case: CaseDir,
    /// The reservation text.
    pub text: String,
    /// The one file every bind record names.
    pub bound: PathBuf,
}

/// `valid-b03.txt` with the IR route (`ir ov7251_4-0060 ipu3-csi2_1
/// ipu3-cio2_1 0x200a`, its three grants and `bind-node` records) and the
/// `states` lines, every `bind-media` and `bind-node` record rewritten to
/// name one temporary regular file with its inode and the devnum `0:0`,
/// which `stat` reports as `st_rdev` for a regular file.
///
/// # Panics
///
/// When the bound file cannot be created.
pub fn reservation(states: &[&str]) -> LabReservation {
    use std::os::unix::fs::MetadataExt;
    let case = CaseDir::new();
    let bound = case.join("bound-node");
    fs::write(&bound, b"").expect("bound file");
    let inode = fs::metadata(&bound).expect("bound file").ino();
    let path = bound.to_str().expect("UTF-8 case path").to_owned();
    let mut lines: Vec<String> = Vec::new();
    for line in VALID_B03.lines() {
        let t: Vec<&str> = line.split(' ').collect();
        match t.first() {
            Some(&"bind-media") => {
                lines.push(format!("bind-media {} 0:0 {inode} {} {path}", t[1], t[4]))
            }
            Some(&"bind-node") => {
                lines.push(format!("bind-node {} {} 0:0 {inode} {path}", t[1], t[2]));
            }
            _ => lines.push(line.to_owned()),
        }
    }
    lines.push("ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a".into());
    lines.extend(states.iter().map(|s| (*s).to_owned()));
    for grant in ["ov7251_4-0060", "ipu3-csi2_1", "ipu3-cio2_1"] {
        lines.push(format!("grant {grant}"));
    }
    for (entity, id) in [
        ("ov7251_4-0060", 44),
        ("ipu3-csi2_1", 7),
        ("ipu3-cio2_1", 9),
    ] {
        lines.push(format!("bind-node {entity} {id} 0:0 {inode} {path}"));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    LabReservation {
        _case: case,
        text,
        bound,
    }
}

#[cfg(test)]
mod tests {
    use super::{FakeClock, ScriptStep, ScriptedSupervisor};
    use crate::channel::{ProtocolError, SupervisorLine, WorkerLine};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// How long a test waits for the script thread before it fails.
    const BOUND: Duration = Duration::from_secs(5);

    fn gated(ordinal: u8) -> Vec<ScriptStep> {
        vec![ScriptStep::GatedReply {
            prefix: format!("arm-request {ordinal}"),
            reply: format!("clear {ordinal} 0000000000000001"),
            after: Duration::from_millis(100),
        }]
    }

    #[test]
    fn finished_supervisor_releases_only_its_own_gates() {
        let clock = FakeClock::new();
        clock.set_watchdog(Duration::from_millis(200));
        let (first, mut first_channel) =
            ScriptedSupervisor::start(gated(1), clock.clone()).unwrap();
        let (second, mut second_channel) =
            ScriptedSupervisor::start(gated(2), clock.clone()).unwrap();
        // Gate 0 is the first supervisor's, gate 1 the second's.
        first_channel
            .send(&WorkerLine::ArmRequest { ordinal: 1 })
            .unwrap();
        second_channel
            .send(&WorkerLine::ArmRequest { ordinal: 2 })
            .unwrap();
        first.finish(first_channel);
        {
            let state = clock.lock();
            let released: Vec<bool> = state.gates.iter().map(|gate| gate.released).collect();
            assert_eq!(released, [true, false]);
        }
        // The cancelled gate does not stop the clock; the second
        // supervisor's still answers at its gate.
        clock.advance_to(Duration::from_millis(200)).unwrap();
        assert_eq!(
            second_channel.recv(Duration::from_secs(5)).unwrap(),
            Some(SupervisorLine::Clear {
                ordinal: 2,
                token: 1
            })
        );
        second.finish(second_channel);
    }

    #[test]
    fn reply_on_send_is_waiting_when_send_returns() {
        let clock = FakeClock::new();
        let script = vec![ScriptStep::ReplyOnSend {
            prefix: "arm-request 1".into(),
            reply: "clear 1 0000000000000001".into(),
        }];
        let (supervisor, mut channel) = ScriptedSupervisor::start(script, clock.clone()).unwrap();
        channel
            .send(&WorkerLine::ArmRequest { ordinal: 1 })
            .unwrap();
        // A zero-timeout read finds it at once, and the clock did not move.
        assert_eq!(
            channel.recv(Duration::ZERO).unwrap(),
            Some(SupervisorLine::Clear {
                ordinal: 1,
                token: 1
            })
        );
        assert_eq!(clock.now(), Duration::ZERO);
        supervisor.finish(channel);
    }

    #[test]
    fn a_dropped_supervisor_closes_the_send_hooks_writer() {
        // The send hook's handle on the write end, kept for an unused
        // `ReplyOnSend` step, closes with the supervisor: a channel kept
        // past it reads the end of the file, not a time-out.
        let script = vec![ScriptStep::ReplyOnSend {
            prefix: "arm-request 1".into(),
            reply: "clear 1 0000000000000001".into(),
        }];
        let (supervisor, mut channel) =
            ScriptedSupervisor::start(script, FakeClock::new()).unwrap();
        drop(supervisor);
        let started = Instant::now();
        let result = channel.recv(BOUND);
        assert!(started.elapsed() < BOUND, "recv waited for its time-out");
        match result {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            other => panic!("expected the end of the file, got {other:?}"),
        }
    }

    #[test]
    #[should_panic(
        expected = "a script cannot combine ReplyOnSend \"arm-request 1\" with GatedClose \"stop-report\""
    )]
    fn reply_on_send_with_gated_close_panics_at_start() {
        let script = vec![
            ScriptStep::ReplyOnSend {
                prefix: "arm-request 1".into(),
                reply: "clear 1 0000000000000001".into(),
            },
            ScriptStep::GatedClose {
                prefix: "stop-report".into(),
                after: Duration::from_millis(10),
            },
        ];
        let _ = ScriptedSupervisor::start(script, FakeClock::new());
    }

    #[test]
    fn a_send_after_shut_down_arms_no_gate() {
        let clock = FakeClock::new();
        clock.set_watchdog(Duration::from_millis(200));
        let (supervisor, mut channel) = ScriptedSupervisor::start(gated(1), clock.clone()).unwrap();
        // Dropped while its channel lives: the thread stops and is joined.
        drop(supervisor);
        // The line matches the open gated step; the write may fail, as no
        // one reads the pipe now.
        let _ = channel.send(&WorkerLine::ArmRequest { ordinal: 1 });
        clock
            .advance_to(Duration::from_millis(200))
            .expect("no gate waits for a thread that has gone");
        assert!(
            clock.lock().gates.is_empty(),
            "a gate armed after shut-down"
        );
        drop(channel);
    }

    /// How long [`gated_close_waits_for_a_forked_copy_of_the_write_end`]'s
    /// child holds the write end it inherited, in nanoseconds.
    const HOLD_NANOS: libc::c_long = 200_000_000;

    /// The forked child's whole life: sleeps [`HOLD_NANOS`] by the wall
    /// clock, closing nothing, and exits. Only `nanosleep` and `_exit` run
    /// here, both async-signal-safe, as a child forked from a threaded
    /// process requires.
    fn hold_and_exit() -> ! {
        let mut left = libc::timespec {
            tv_sec: 0,
            tv_nsec: HOLD_NANOS,
        };
        let mut rest = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: both timespecs are valid for the call; an interrupted
        // sleep leaves the time still to sleep in `rest`.
        while unsafe { libc::nanosleep(&left, &mut rest) } != 0 {
            left = rest;
        }
        // SAFETY: `_exit` ends the child at once, running nothing else.
        unsafe { libc::_exit(0) }
    }

    #[test]
    fn gated_close_waits_for_a_forked_copy_of_the_write_end() {
        // A child forked while the gate is armed holds a copy of the write
        // end until it exits, as a child another test forks holds one until
        // its own close or exec. The advance through the gate returns only
        // once that copy is gone, and then the worker reads the end of file
        // at once.
        let hold = Duration::from_nanos(HOLD_NANOS.unsigned_abs());
        let _children = super::child_lock();
        let clock = FakeClock::new();
        let (supervisor, mut channel) = ScriptedSupervisor::start(
            vec![ScriptStep::GatedClose {
                prefix: "ports-query".into(),
                after: Duration::from_millis(50),
            }],
            clock.clone(),
        )
        .unwrap();
        channel.send(&WorkerLine::PortsQuery).unwrap();
        let forked = Instant::now();
        // SAFETY: the child runs only `hold_and_exit`, which calls
        // async-signal-safe functions alone; the parent reaps it below.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            hold_and_exit();
        }
        assert!(pid > 0, "fork: {}", std::io::Error::last_os_error());
        let advanced = clock.advance_to(Duration::from_millis(50));
        let waited = forked.elapsed();
        let read = channel.recv(Duration::ZERO);
        let mut status = 0;
        // SAFETY: `pid` is this process's own child; `status` is writable.
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        supervisor.finish(channel);
        assert_eq!(reaped, pid, "waitpid: {}", std::io::Error::last_os_error());
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "child status {status:#x}"
        );
        advanced.expect("the gate is released");
        assert!(
            waited >= hold,
            "advance_to returned {waited:?} after the fork, before the child's {hold:?} ended; \
             the worker's read then gave {read:?}"
        );
        assert!(waited < BOUND, "{waited:?}");
        match read {
            Err(ProtocolError::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            other => panic!("expected the end of the file at once, got {other:?}"),
        }
    }

    #[test]
    fn reply_beyond_one_atomic_pipe_write_is_a_script_error() {
        // 256 KiB, more than the pipe holds; the worker reads nothing.
        let (supervisor, channel) = ScriptedSupervisor::start(
            vec![ScriptStep::Reply("x".repeat(256 * 1024))],
            FakeClock::new(),
        )
        .unwrap();
        let started = Instant::now();
        let reported = loop {
            let log = supervisor.log();
            if let Some(line) = log.iter().find(|l| l.starts_with("sup! reply not written")) {
                break Some(line.clone());
            }
            if started.elapsed() > BOUND {
                break None;
            }
            thread::sleep(Duration::from_millis(10));
        };
        // Closing the worker's end ends a write that still blocks.
        drop(channel);
        drop(supervisor);
        let reported = reported.expect("the long reply is reported, not left blocking");
        assert!(reported.contains("one atomic pipe write"), "{reported}");
    }

    #[test]
    fn supervisor_stops_while_the_worker_does_not_read() {
        // Replies of 4000 bytes, with the newline, one more than the pipe
        // holds; the worker reads nothing, so the script thread finds the
        // pipe full and waits to write.
        const REPLY: usize = 4000;
        let capacity = ScriptedSupervisor::start(Vec::new(), FakeClock::new())
            .unwrap()
            .0
            .pipe_capacity();
        let script = (0..capacity / REPLY + 1)
            .map(|_| ScriptStep::Reply("y".repeat(REPLY - 1)))
            .collect::<Vec<_>>();
        let replies = script.len();
        let (supervisor, channel) = ScriptedSupervisor::start(script, FakeClock::new()).unwrap();
        assert!(
            replies * REPLY > supervisor.pipe_capacity(),
            "{replies} replies fit a pipe of {} bytes",
            supervisor.pipe_capacity()
        );
        // Wait for the writer's own signal that it reached the full pipe.
        let started = Instant::now();
        while !supervisor.found_pipe_full() {
            if started.elapsed() > BOUND {
                drop(channel);
                drop(supervisor);
                panic!("the script thread never found the pipe full");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let (done, stopped) = mpsc::channel();
        let stopper = thread::spawn(move || {
            drop(supervisor);
            done.send(()).unwrap();
        });
        let in_time = stopped.recv_timeout(BOUND).is_ok();
        // Closing the worker's end ends a write that still blocks.
        drop(channel);
        stopper.join().unwrap();
        assert!(
            in_time,
            "dropping the supervisor waited for a blocked write"
        );
    }
}

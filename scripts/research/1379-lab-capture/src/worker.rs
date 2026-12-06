// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Guest entry logic for `/lab/capture-worker`: accepts one `operation v1`
//! line over the inherited supervisor channel (descriptors 4 and 5), runs
//! the full capture operation, and parks open device/pidfd handles indefinitely
//! on `Exit::Hold` until the supervisor tears down the child.

use std::os::fd::{FromRawFd, OwnedFd};
use std::time::Duration;

use crate::channel::{Channel, WorkerLine};
use crate::dev::sys::SysFactory;
use crate::dev::{Clock, NodeFactory, Parked, SysClock};
use crate::journal::Journal;
use crate::operation::{
    accept_operation, run_operation, Exit, HelperRunner, OperationEnv, OperationIo, SysHelperRunner,
};

/// Descriptor from which `/lab/capture-worker` reads supervisor lines.
pub const READ_FD: i32 = 4;

/// Descriptor to which `/lab/capture-worker` writes worker lines.
pub const WRITE_FD: i32 = 5;

/// Real-time window to receive and accept the initial `operation v1` line.
pub const ACCEPT_WAIT: Duration = Duration::from_secs(10);

/// Exit status when the operation completes cleanly.
pub const EXIT_OK: u8 = 0;

/// Exit status when the operation or initial line is refused cleanly.
pub const EXIT_REFUSED: u8 = 1;

/// Exit status when the inherited supervisor channel descriptors are unusable.
pub const EXIT_PROTOCOL: u8 = 2;

/// Result of running one worker session over a connected [`Channel`].
#[derive(Debug)]
pub enum WorkerOutcome {
    /// The supervisor's initial line could not be accepted.
    AcceptRefused(String),
    /// The accepted operation ran to `Complete`, `Refused`, or `Hold`.
    Finished(Exit),
}

/// Checks whether `fd` refers to an open file descriptor without reading it.
#[must_use]
pub fn fd_open(fd: i32) -> bool {
    // SAFETY: `F_GETFD` takes no pointer and queries descriptor validity safely.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

/// Runs one full capture worker session over `channel`.
pub fn run_with(
    channel: &mut Channel,
    wait: Duration,
    factory: Box<dyn NodeFactory>,
    clock: Box<dyn Clock>,
    helper: Box<dyn HelperRunner>,
) -> WorkerOutcome {
    let operation = match accept_operation(channel, wait) {
        Ok(op) => op,
        Err(reason) => return WorkerOutcome::AcceptRefused(reason),
    };
    let Ok(journal) = Journal::open(&operation.journal) else {
        let reason = "journal-unreadable".to_owned();
        let _ = channel.send(&WorkerLine::Hold {
            reason: reason.clone(),
        });
        return WorkerOutcome::Finished(Exit::Hold {
            reason,
            parked: Parked::new(Vec::new()),
        });
    };
    let env = OperationEnv { operation, factory };
    let mut io = OperationIo {
        journal,
        clock,
        helper,
    };
    WorkerOutcome::Finished(run_operation(&env, &mut io, channel))
}

fn park_forever(parked: Parked) -> ! {
    loop {
        std::hint::black_box(&parked);
        // SAFETY: `pause` takes no pointers and sleeps until signal termination.
        unsafe { libc::pause() };
    }
}

/// Guest entry point for `/lab/capture-worker` using inherited descriptors 4 and 5.
pub fn run_guest() -> u8 {
    if !fd_open(READ_FD) || !fd_open(WRITE_FD) {
        return EXIT_PROTOCOL;
    }
    // SAFETY: both descriptors are verified open and belong exclusively to this
    // process's supervisor channel protocol (read on fd 4, write on fd 5).
    let (read_fd, write_fd) = unsafe {
        (
            OwnedFd::from_raw_fd(READ_FD),
            OwnedFd::from_raw_fd(WRITE_FD),
        )
    };
    let Ok(mut channel) = Channel::from_fds(read_fd, write_fd) else {
        return EXIT_PROTOCOL;
    };
    match run_with(
        &mut channel,
        ACCEPT_WAIT,
        Box::new(SysFactory::new()),
        Box::new(SysClock),
        Box::new(SysHelperRunner),
    ) {
        WorkerOutcome::AcceptRefused(_) | WorkerOutcome::Finished(Exit::Refused(_)) => EXIT_REFUSED,
        WorkerOutcome::Finished(Exit::Complete) => EXIT_OK,
        WorkerOutcome::Finished(Exit::Hold { parked, .. }) => park_forever(parked),
    }
}

#[cfg(test)]
mod tests {
    use super::{fd_open, run_with, WorkerOutcome};
    use crate::dev::fake::Sim;
    use crate::helper::memfd::HelperContract;
    use crate::helper::spawn::{HelperOutcome, HelperSpec};
    use crate::operation::{Exit, HelperRunner};
    use crate::testing::{CaseDir, FakeClock, ScriptStep, ScriptedSupervisor, Timeline};
    use std::fs::DirBuilder;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::Path;
    use std::time::Duration;

    struct NoHelper;
    impl HelperRunner for NoHelper {
        fn run(
            &mut self,
            _spec: &HelperSpec,
            _contract: &HelperContract,
        ) -> io::Result<HelperOutcome> {
            Err(io::Error::other("unexpected helper invocation"))
        }
    }

    fn pipe_fd() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        // SAFETY: `fds` points to a valid 2-element c_int array.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: `pipe2` returned two newly opened descriptors.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn test_line(reservation: &Path, journal: &Path, control_ms: u32) -> String {
        format!(
            "operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef \
             reservation={} journal={} helper=/lab/rgb-helper armed=none \
             rgb-mode=sim-1280x960 rgb-frames=16 rgb-deadline-ms=5000 ir-frames=8 \
             ir-exposure=24 ir-gain=32 ir-first-frame-ms=1000 ir-frame-ms=100 \
             clearance-ms=2000 phase-confirm-ms=5000 ports-ms=2000 control-ms={control_ms} helper-uid=0",
            reservation.display(),
            journal.display(),
        )
    }

    #[test]
    fn fd_open_reports_invalid_vs_open_descriptor() {
        assert!(!fd_open(-1));
        let (r, _w) = pipe_fd();
        assert!(fd_open(r.as_raw_fd()));
    }

    #[test]
    fn run_with_refuses_malformed_initial_line() {
        let clock = FakeClock::new();
        let (sup, mut ch) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ready".into()),
                ScriptStep::Reply("not-an-operation".into()),
                ScriptStep::Expect("operation-refused malformed-line".into()),
            ],
            clock.clone(),
        )
        .unwrap();
        let out = run_with(
            &mut ch,
            Duration::from_secs(1),
            Box::new(Sim::lab(Timeline::default(), clock.clone())),
            Box::new(clock),
            Box::new(NoHelper),
        );
        assert!(matches!(out, WorkerOutcome::AcceptRefused(ref r) if r == "malformed-line"));
        sup.finish(ch);
    }

    #[test]
    fn run_with_holds_when_journal_is_missing() {
        let dir = CaseDir::new();
        let clock = FakeClock::new();
        let line = test_line(&dir.join("res"), &dir.join("missing-journal"), 5000);
        let (sup, mut ch) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ready".into()),
                ScriptStep::Reply(line),
                ScriptStep::Expect("operation-accepted".into()),
                ScriptStep::Expect("hold journal-unreadable".into()),
            ],
            clock.clone(),
        )
        .unwrap();
        let out = run_with(
            &mut ch,
            Duration::from_secs(1),
            Box::new(Sim::lab(Timeline::default(), clock.clone())),
            Box::new(clock),
            Box::new(NoHelper),
        );
        assert!(matches!(
            out,
            WorkerOutcome::Finished(Exit::Hold { ref reason, .. }) if reason == "journal-unreadable"
        ));
        sup.finish(ch);
    }

    #[test]
    fn run_with_refuses_when_go_never_arrives() {
        let dir = CaseDir::new();
        let journal = dir.join("attempt");
        DirBuilder::new().mode(0o700).create(&journal).unwrap();
        let clock = FakeClock::new();
        let line = test_line(&dir.join("res"), &journal, 100);
        let (sup, mut ch) = ScriptedSupervisor::start(
            vec![
                ScriptStep::Expect("ready".into()),
                ScriptStep::Reply(line),
                ScriptStep::Stall {
                    prefix: "operation-accepted".into(),
                },
                ScriptStep::Expect("refused".into()),
            ],
            clock.clone(),
        )
        .unwrap();
        let out = run_with(
            &mut ch,
            Duration::from_secs(1),
            Box::new(Sim::lab(Timeline::default(), clock.clone())),
            Box::new(clock),
            Box::new(NoHelper),
        );
        assert!(matches!(
            out,
            WorkerOutcome::Finished(Exit::Refused(ref r)) if r == "go-missing"
        ));
        sup.finish(ch);
    }
}

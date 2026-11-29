// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Spawning the RGB helper: the checks on its file, the child's steps
//! before `execve`, and the wait behind a pidfd and a deadline.
//!
//! The child gets `/dev/null` on 0 and 1, the stderr pipe on 2, the control
//! socket on 3 and the output memfd on 4, and nothing else. Before `execve`
//! it asks for `SIGKILL` when its parent dies, then exits 127 when its parent
//! is already another process: a parent that died between `fork` and
//! `prctl` would otherwise never send that signal.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use libc::pid_t;

use super::memfd::{HelperContract, OutputMemfd};
use super::protocol::{self, Message};
use crate::operation::RgbMode;

/// How long the launcher waits for the exit after its `SIGKILL`.
pub const KILL_WAIT_MS: u64 = 5000;
/// The exit code of a child that stops before `execve`.
pub const EXIT_BEFORE_EXEC: i32 = 127;
/// The mode the helper and its directory must have, exactly.
pub const HELPER_MODE: u32 = 0o755;
/// The control messages one run may send.
const MAX_MESSAGES: usize = 1024;
/// The datagrams, and the 4 KiB stderr chunks, read per poll wake, so that
/// a helper that floods either cannot keep the deadline from being checked.
const READS_PER_WAKE: usize = 16;
/// The stderr chunks read after the reap: 1 MiB, the default
/// `pipe-max-size`, so a descendant that keeps writing cannot hold it.
const DRAIN_STDERR_CHUNKS: usize = 256;
/// The datagrams read after the reap: one past the cap, so an overflow is
/// still seen.
const DRAIN_MESSAGES: usize = MAX_MESSAGES + 1;
/// The child's descriptors 2, 3 and 4, in this order.
const CHILD_FDS: [RawFd; 3] = [2, 3, 4];
/// The first descriptor the child closes.
const FIRST_CLOSED: RawFd = 5;

/// How to start the helper. The caller creates `helper_home` empty and
/// `0700` before each spawn; nothing here creates or removes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSpec {
    /// The helper executable, an absolute path.
    pub program: PathBuf,
    /// Arguments before the four contract arguments; empty for the real
    /// helper.
    pub prefix_args: Vec<OsString>,
    /// The uid that must own the helper and its directory.
    pub uid: u32,
    /// The helper's `HOME` and `XDG_CONFIG_HOME`.
    pub helper_home: PathBuf,
    /// The pid the child must see as its parent before `execve`: the
    /// worker's own, recorded before the spawn.
    pub expected_parent: pid_t,
}

/// How a helper run ended.
#[derive(Debug)]
pub enum HelperOutcome {
    /// The helper exited with `code`; 0, 2 and 3 are its claims.
    Exited {
        code: u8,
        output: OutputMemfd,
        stderr: Vec<u8>,
        messages: Vec<Message>,
    },
    /// A signal ended the helper.
    Signalled {
        stderr: Vec<u8>,
        messages: Vec<Message>,
    },
    /// The deadline passed; the launcher's `SIGKILL` ended the helper.
    Killed {
        output: OutputMemfd,
        stderr: Vec<u8>,
        messages: Vec<Message>,
    },
    /// The helper had not exited [`KILL_WAIT_MS`] after the `SIGKILL`; it is
    /// left unreaped.
    Unreaped,
}

/// Checks, without following a final symlink, that the helper is a regular
/// file and its directory a directory, both owned by `spec.uid` with mode
/// exactly `0755`.
///
/// # Errors
///
/// `InvalidInput` when `spec.program` is not absolute or has no directory;
/// `PermissionDenied` when a type, owner or mode differs; the error of
/// `fstatat`.
pub fn check_helper(spec: &HelperSpec) -> io::Result<()> {
    let program = &spec.program;
    let directory = program
        .parent()
        .filter(|directory| program.is_absolute() && !directory.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("helper {} is not an absolute file path", program.display()),
            )
        })?;
    require(program, libc::S_IFREG, spec.uid)?;
    require(directory, libc::S_IFDIR, spec.uid)
}

/// `path`'s type is `kind`, its owner `uid` and its mode [`HELPER_MODE`].
fn require(path: &Path, kind: libc::mode_t, uid: u32) -> io::Result<()> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated and `stat` a writable stat buffer, as
    // fstatat requires.
    let got = unsafe {
        libc::fstatat(
            libc::AT_FDCWD,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if got != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded, so it filled `stat`.
    let stat = unsafe { stat.assume_init() };
    let denied = |what: String| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("helper check: {} {what}", path.display()),
        ))
    };
    if stat.st_mode & libc::S_IFMT != kind {
        return denied(format!("has file type {:o}", stat.st_mode & libc::S_IFMT));
    }
    if stat.st_uid != uid {
        return denied(format!("is owned by uid {}, not {uid}", stat.st_uid));
    }
    if stat.st_mode & 0o7777 != HELPER_MODE {
        return denied(format!("has mode {:o}, not 0755", stat.st_mode & 0o7777));
    }
    Ok(())
}

/// Whether this process's parent is `expected`. Async-signal-safe: the
/// child calls it between `fork` and `execve`.
pub fn parent_is(expected: pid_t) -> bool {
    // SAFETY: getppid takes no arguments and cannot fail.
    unsafe { libc::getppid() == expected }
}

/// The token the operation line names `mode` with.
fn mode_token(mode: RgbMode) -> &'static str {
    match mode {
        RgbMode::Sim1280x960 => "sim-1280x960",
        RgbMode::Unit1280x960 => "unit-1280x960",
        RgbMode::Unit640x480 => "unit-640x480",
    }
}

/// Runs the helper under `contract` and waits for it, at most until the
/// contract's deadline, counted from just before the spawn. At the deadline
/// it sends `SIGKILL` through the pidfd and waits [`KILL_WAIT_MS`] more.
/// Keeps the first `stderr_cap` bytes of the helper's stderr. The calling
/// thread is the helper's parent for `PR_SET_PDEATHSIG`, which fires when
/// that thread exits, so the thread must outlive an unreaped helper. The
/// caller must run [`check_helper`] on `spec` first: this function does
/// not check the helper's file.
///
/// # Errors
///
/// `InvalidInput` for a deadline under 1 ms, and while `SIGCHLD` is
/// ignored, before anything is spawned, since the kernel would reap the
/// child behind the pidfd; the error of creating the memfd, socket, pipe or
/// pidfd, or of the spawn. A failed `execve` is no error here: the child
/// has already closed the pipe std reports it through, so it aborts on its
/// own and the run ends [`HelperOutcome::Signalled`]. Once the child is
/// reaped, `InvalidData` for a malformed control message, or the error of
/// a read, in place of the outcome. A child that is still not reaped is
/// [`HelperOutcome::Unreaped`], never an error.
pub fn run_helper(
    spec: &HelperSpec,
    contract: &HelperContract,
    stderr_cap: usize,
) -> io::Result<HelperOutcome> {
    if contract.deadline < Duration::from_millis(1) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper deadline under 1 ms",
        ));
    }
    if sigchld_ignored()? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SIGCHLD is ignored, so the helper would be reaped behind its pidfd",
        ));
    }
    let output = OutputMemfd::create(contract)?;
    let (control, child_control) = seqpacket_pair()?;
    let (stderr_read, child_stderr) = pipe()?;
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.prefix_args)
        .args([
            "--contract".into(),
            contract.id.to_string(),
            "--mode".into(),
            mode_token(contract.mode).into(),
            "--frames".into(),
            contract.frames.to_string(),
            "--deadline-ms".into(),
            contract.deadline.as_millis().to_string(),
        ])
        .env_clear()
        .env("LIBCAMERA_PIPELINES_MATCH_LIST", "ipu3")
        .env("HOME", &spec.helper_home)
        .env("XDG_CONFIG_HOME", &spec.helper_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let sources = [
        child_stderr.as_raw_fd(),
        child_control.as_raw_fd(),
        output.as_fd().as_raw_fd(),
    ];
    let expected = spec.expected_parent;
    // SAFETY: the closure runs in the forked child before execve, where only
    // async-signal-safe calls are sound. before_exec makes only such calls
    // (prctl, fcntl, dup2, close_range, setrlimit, getppid, _exit), touches
    // no lock and no allocation, and copies in only integers.
    unsafe {
        command.pre_exec(move || before_exec(sources, expected));
    }
    let deadline = Instant::now()
        .checked_add(contract.deadline)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "helper deadline"))?;
    let mut child = command.spawn()?;
    drop(child_control);
    drop(child_stderr);
    let pidfd = match pidfd_open(&child) {
        Ok(pidfd) => pidfd,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    let mut reader = Reader {
        control,
        stderr: File::from(stderr_read),
        control_open: true,
        stderr_open: true,
        stderr_cap,
        stderr_bytes: Vec::new(),
        messages: Vec::new(),
        failure: None,
    };
    let exited = reader.until_exit(&pidfd, deadline);
    let killed = !matches!(exited, Ok(true));
    if killed && !kill_and_wait(&pidfd) {
        return Ok(HelperOutcome::Unreaped);
    }
    let status = child.wait()?;
    reader.drain();
    exited?;
    if let Some(failure) = reader.failure {
        return Err(failure);
    }
    let (stderr, messages) = (reader.stderr_bytes, reader.messages);
    if killed {
        return Ok(HelperOutcome::Killed {
            output,
            stderr,
            messages,
        });
    }
    match (status.code(), status.signal()) {
        (Some(code), _) => Ok(HelperOutcome::Exited {
            code: u8::try_from(code).map_err(|_| io::Error::other("helper exit code"))?,
            output,
            stderr,
            messages,
        }),
        (None, Some(_)) => Ok(HelperOutcome::Signalled { stderr, messages }),
        (None, None) => Err(io::Error::other(format!("helper status {status}"))),
    }
}

/// The child's steps before `execve`, in the Formats section's order. Every
/// call is async-signal-safe and nothing allocates or panics. Until the
/// descriptors move, a failure returns its error for std to report; after
/// that the child exits [`EXIT_BEFORE_EXEC`], because std's error channel
/// may by then be closed or sit under a descriptor this moved.
fn before_exec(sources: [RawFd; 3], expected: pid_t) -> io::Result<()> {
    // SAFETY: prctl(PR_SET_PDEATHSIG) takes the signal as an unsigned long
    // and no pointers; it is a plain system call, async-signal-safe.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut moved = [-1; 3];
    for (slot, source) in moved.iter_mut().zip(sources) {
        // Above 4 first, so that no dup2 below lands on a source.
        // SAFETY: F_DUPFD takes an int and no pointers; async-signal-safe.
        *slot = unsafe { libc::fcntl(source, libc::F_DUPFD, FIRST_CLOSED) };
        if *slot < 0 {
            exit_before_exec();
        }
    }
    for (fd, target) in moved.into_iter().zip(CHILD_FDS) {
        loop {
            // SAFETY: dup2 takes two ints and no pointers; async-signal-safe.
            if unsafe { libc::dup2(fd, target) } == target {
                break;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                exit_before_exec();
            }
        }
    }
    // SAFETY: close_range takes integers and no pointers; a plain system
    // call, async-signal-safe.
    let closed = unsafe {
        libc::close_range(
            FIRST_CLOSED as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_UNSHARE as libc::c_int,
        )
    };
    if closed != 0 {
        exit_before_exec();
    }
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is a valid rlimit that outlives the call; setrlimit
    // is a plain system call, async-signal-safe.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        exit_before_exec();
    }
    if !parent_is(expected) {
        exit_before_exec();
    }
    Ok(())
}

fn exit_before_exec() -> ! {
    // SAFETY: _exit is async-signal-safe and runs no destructor or handler.
    unsafe { libc::_exit(EXIT_BEFORE_EXEC) }
}

/// Whether `SIGCHLD` is ignored, or children are reaped without a wait.
fn sigchld_ignored() -> io::Result<bool> {
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: with a null new action, sigaction only writes the current one
    // into `action`, a writable sigaction buffer.
    if unsafe { libc::sigaction(libc::SIGCHLD, ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: sigaction succeeded, so it filled `action`.
    let action = unsafe { action.assume_init() };
    Ok(action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0)
}

/// A `SOCK_SEQPACKET` pair, close-on-exec: the worker's end, the child's.
fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` is two writable ints, as socketpair requires.
    let got = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if got != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socketpair succeeded, so both descriptors are open and nothing
    // else owns them.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// A close-on-exec pipe: the read end, nonblocking, then the write end.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` is two writable ints, as pipe2 requires.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both descriptors are open and nothing else
    // owns them.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: F_GETFL and F_SETFL take an int and no pointers.
    let set = unsafe {
        let flags = libc::fcntl(read.as_raw_fd(), libc::F_GETFL);
        flags >= 0 && libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
    };
    if !set {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}

/// The child's pidfd. The child cannot have been reaped yet: only
/// `Child::wait` reaps it, and `SIGCHLD` is not ignored.
fn pidfd_open(child: &Child) -> io::Result<OwnedFd> {
    let pid = pid_t::try_from(child.id()).map_err(|_| io::Error::other("child pid"))?;
    // SAFETY: pidfd_open takes a pid and flags and no pointers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("pidfd"))?;
    // SAFETY: pidfd_open returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Sends `SIGKILL` through `pidfd` and waits [`KILL_WAIT_MS`] for the exit;
/// whether the child has exited.
fn kill_and_wait(pidfd: &OwnedFd) -> bool {
    // SAFETY: pidfd_send_signal takes the pidfd, the signal, a siginfo
    // pointer that may be null, and flags.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        );
    }
    // A failed send still waits: the child may have exited on its own.
    let until = Instant::now() + Duration::from_millis(KILL_WAIT_MS);
    loop {
        let mut fds = [libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        let ready = poll(&mut fds, until.saturating_duration_since(Instant::now()));
        match ready {
            Ok(0) => return false,
            Ok(_) => return true,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// `poll` on `fds` for at most `timeout`, rounded up to a millisecond.
fn poll(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<usize> {
    let ms = i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
    // SAFETY: `fds` is a writable array of `fds.len()` pollfd structs.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ready as usize)
}

/// What the helper says on its control socket and stderr while it runs.
struct Reader {
    control: OwnedFd,
    stderr: File,
    control_open: bool,
    stderr_open: bool,
    stderr_cap: usize,
    stderr_bytes: Vec<u8>,
    messages: Vec<Message>,
    /// The first malformed message or read error, reported once the child
    /// is reaped.
    failure: Option<io::Error>,
}

impl Reader {
    /// Reads until the pidfd reports the exit (`Ok(true)`) or the deadline
    /// passes (`Ok(false)`).
    ///
    /// # Errors
    ///
    /// The error of `poll`, other than `EINTR`.
    fn until_exit(&mut self, pidfd: &OwnedFd, deadline: Instant) -> io::Result<bool> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let watch = |open: bool, fd: RawFd| libc::pollfd {
                fd: if open { fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            };
            let mut fds = [
                watch(true, pidfd.as_raw_fd()),
                watch(self.control_open, self.control.as_raw_fd()),
                watch(self.stderr_open, self.stderr.as_raw_fd()),
            ];
            match poll(&mut fds, deadline - now) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
            if fds[1].revents != 0 {
                self.read_control(READS_PER_WAKE);
            }
            if fds[2].revents != 0 {
                self.read_stderr(READS_PER_WAKE);
            }
            if fds[0].revents != 0 {
                return Ok(true);
            }
        }
    }

    /// Reads what is left once the child has exited, within a fixed
    /// budget: a descendant may still hold descriptors 2 and 3.
    fn drain(&mut self) {
        self.read_control(DRAIN_MESSAGES);
        self.read_stderr(DRAIN_STDERR_CHUNKS);
    }

    fn fail(&mut self, error: io::Error) {
        self.failure.get_or_insert(error);
    }

    /// Reads at most `budget` waiting control messages; a message of
    /// another length than 32 bytes is malformed.
    fn read_control(&mut self, budget: usize) {
        for _ in 0..budget {
            if !self.control_open {
                return;
            }
            let mut bytes = [0; protocol::LEN];
            // SAFETY: `bytes` is LEN writable bytes; MSG_TRUNC makes recv
            // return the datagram's real length without writing past them.
            let got = unsafe {
                libc::recv(
                    self.control.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            };
            if got < 0 {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::WouldBlock => return,
                    io::ErrorKind::Interrupted => continue,
                    _ => {
                        self.control_open = false;
                        self.fail(error);
                        return;
                    }
                }
            }
            match got as usize {
                // A zero-length datagram reads as the end of the stream
                // too, so the rest of the helper's messages are not read;
                // the operation does not read messages at all.
                0 => self.control_open = false,
                protocol::LEN if self.messages.len() < MAX_MESSAGES => {
                    match protocol::decode(&bytes) {
                        Ok(message) => self.messages.push(message),
                        Err(error) => self.fail(io::Error::new(
                            io::ErrorKind::InvalidData,
                            error.to_string(),
                        )),
                    }
                }
                protocol::LEN => self.fail(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "helper sent too many control messages",
                )),
                other => self.fail(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("helper control message of {other} bytes"),
                )),
            }
        }
    }

    /// Reads at most `budget` chunks of waiting stderr, keeping the first
    /// `stderr_cap` bytes.
    fn read_stderr(&mut self, budget: usize) {
        let mut chunk = [0; 4096];
        for _ in 0..budget {
            if !self.stderr_open {
                return;
            }
            match self.stderr.read(&mut chunk) {
                Ok(0) => self.stderr_open = false,
                Ok(got) => {
                    let room = self.stderr_cap.saturating_sub(self.stderr_bytes.len());
                    self.stderr_bytes.extend_from_slice(&chunk[..got.min(room)]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    self.stderr_open = false;
                    self.fail(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{check_helper, HelperSpec};
    use crate::testing::CaseDir;
    use std::fs::{self, DirBuilder, Permissions};
    use std::io;
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    use std::path::Path;

    fn spec(program: &Path, uid: u32) -> HelperSpec {
        HelperSpec {
            program: program.to_owned(),
            prefix_args: Vec::new(),
            uid,
            helper_home: "/nonexistent".into(),
            expected_parent: 1,
        }
    }

    fn refused(spec: &HelperSpec) -> io::Error {
        let error = check_helper(spec).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        error
    }

    #[test]
    fn helper_path_owner_and_mode_are_checked() {
        // SAFETY: getuid takes no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        let case = CaseDir::new();
        let dir = case.join("bin");
        DirBuilder::new().mode(0o755).create(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let helper = dir.join("helper");
        fs::write(&helper, b"#!/bin/false\n").unwrap();
        fs::set_permissions(&helper, Permissions::from_mode(0o755)).unwrap();
        check_helper(&spec(&helper, uid)).unwrap();

        refused(&spec(&helper, uid + 1));

        let link = dir.join("link");
        symlink(&helper, &link).unwrap();
        refused(&spec(&link, uid));

        for mode in [0o775, 0o750, 0o4755] {
            fs::set_permissions(&helper, Permissions::from_mode(mode)).unwrap();
            refused(&spec(&helper, uid));
        }
        fs::set_permissions(&helper, Permissions::from_mode(0o755)).unwrap();

        for mode in [0o775, 0o700] {
            fs::set_permissions(&dir, Permissions::from_mode(mode)).unwrap();
            refused(&spec(&helper, uid));
        }
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();

        refused(&spec(&dir, uid));
        check_helper(&spec(&helper, uid)).unwrap();

        let error = check_helper(&spec(Path::new("bin/helper"), uid)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

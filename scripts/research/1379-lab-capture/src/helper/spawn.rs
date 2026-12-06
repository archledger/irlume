// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Spawning the RGB helper: the checks on its file, the child's steps
//! before `execve`, and the wait behind a pidfd and a deadline.
//!
//! The child gets `/dev/null` on 0 and 1, the stderr pipe on 2, the control
//! socket on 3 and the output memfd on 4, and nothing else. Before `execve`
//! it asks for `SIGKILL` when its parent dies, then exits 127 when its parent
//! is already another process: a parent that died between `fork` and
//! `prctl` would otherwise never send that signal. It calls `execve` itself,
//! with no shell fallback, and exits 127 when that fails.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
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
    /// left unreaped and `pidfd`, when available, keeps its handle open on
    /// hold.
    Unreaped { pidfd: Option<OwnedFd> },
    /// The helper ran and sent a malformed control record: a datagram of
    /// another length than 32 bytes, an empty one included, one that does
    /// not decode, or more than 1024. Reported once the helper is reaped, in
    /// place of its exit or its kill.
    MalformedControl {
        reason: String,
        stderr: Vec<u8>,
        messages: Vec<Message>,
    },
}

/// What went wrong on the control socket or the stderr pipe.
#[derive(Debug)]
enum Failure {
    /// The helper sent a malformed control record.
    Malformed(String),
    /// A read failed on this side.
    Io(io::Error),
}

/// Checks, without following a final symlink, the helper and its
/// directory, then every directory above them.
///
/// First the helper is a regular file and its directory a directory, both
/// owned by `spec.uid` with mode exactly `0755`. Then each ancestor of the
/// helper's directory, from `/` down: a directory, owned by uid 0 or
/// `spec.uid`, and either not writable by group or others or carrying the
/// sticky bit (`ancestor_refusal`); the first that fails is refused, by
/// name. Together these keep every name on the path from being replaced by
/// any user but root and `spec.uid` between this check and the `execve`
/// that follows it.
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
    require(directory, libc::S_IFDIR, spec.uid)?;
    let mut ancestors: Vec<&Path> = directory.ancestors().skip(1).collect();
    ancestors.reverse();
    for ancestor in ancestors {
        require_ancestor(ancestor, spec.uid)?;
    }
    Ok(())
}

/// `fstatat(AT_SYMLINK_NOFOLLOW)` of `path`.
fn lstat(path: &Path) -> io::Result<libc::stat> {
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
    Ok(unsafe { stat.assume_init() })
}

fn denied(path: &Path, what: String) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("helper check: {} {what}", path.display()),
    ))
}

/// `path`, a directory above the helper's own, passes [`ancestor_refusal`]
/// on its `fstatat(AT_SYMLINK_NOFOLLOW)`.
fn require_ancestor(path: &Path, uid: u32) -> io::Result<()> {
    match ancestor_refusal(&lstat(path)?, uid) {
        Some(what) => denied(path, what),
        None => Ok(()),
    }
}

/// Why a directory above the helper's own, of `stat`, is refused, or
/// `None` when it passes: it must be a directory (a symlink is refused),
/// owned by uid 0 or `uid`, and not writable by group or others unless it
/// is sticky.
///
/// A sticky directory, such as a `/tmp` of mode `1777`, lets other users
/// create names in it but not remove or rename onto one they do not own:
/// only the entry's owner, the directory's owner or a holder of
/// `CAP_FOWNER` may (`__check_sticky` and `may_delete_dentry`,
/// `fs/namei.c:3645-3655` and `:3703-3706` at `988117cc`). The directory's
/// owner is checked here, and the entry below it is the next component of
/// the path, whose owner this same walk, or the check of the helper's
/// directory, requires to be root or `uid`; so no other user can replace
/// it.
fn ancestor_refusal(stat: &libc::stat, uid: u32) -> Option<String> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Some(format!("has file type {:o}", stat.st_mode & libc::S_IFMT));
    }
    if stat.st_uid != 0 && stat.st_uid != uid {
        return Some(format!("is owned by uid {}, not 0 or {uid}", stat.st_uid));
    }
    if stat.st_mode & 0o022 != 0 && stat.st_mode & libc::S_ISVTX == 0 {
        return Some(format!(
            "has mode {:o}, writable by group or others and not sticky",
            stat.st_mode & 0o7777
        ));
    }
    None
}

/// `path`'s type is `kind`, its owner `uid` and its mode [`HELPER_MODE`].
fn require(path: &Path, kind: libc::mode_t, uid: u32) -> io::Result<()> {
    let stat = lstat(path)?;
    if stat.st_mode & libc::S_IFMT != kind {
        return denied(
            path,
            format!("has file type {:o}", stat.st_mode & libc::S_IFMT),
        );
    }
    if stat.st_uid != uid {
        return denied(path, format!("is owned by uid {}, not {uid}", stat.st_uid));
    }
    if stat.st_mode & 0o7777 != HELPER_MODE {
        return denied(
            path,
            format!("has mode {:o}, not 0755", stat.st_mode & 0o7777),
        );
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
/// The output memfd of an `Exited` or `Killed` outcome is sealed against
/// resizing only; [`OutputMemfd::parse`], which may run only now that the
/// pidfd has reported the exit (after the kill wait, for `Killed`), seals
/// it against writing before it reads a byte.
///
/// # Errors
///
/// `InvalidInput` for a deadline under 1 ms, and while `SIGCHLD` is
/// ignored, before anything is spawned, since the kernel would reap the
/// child behind the pidfd; the error of creating the memfd, socket, pipe or
/// pidfd, or of the spawn. A failed `execve` is no error here: the child
/// calls `execve` itself, never a shell, and exits [`EXIT_BEFORE_EXEC`]
/// when it fails, so the run ends `Exited { code: 127, .. }`. Once the
/// child is reaped, the error of a read on this side, in place of the
/// outcome; a malformed control message is no error but
/// [`HelperOutcome::MalformedControl`]. A child that is still not reaped
/// is [`HelperOutcome::Unreaped`], never an error, as is one that
/// `pidfd_open` failed for and that has not exited [`KILL_WAIT_MS`] after
/// its `SIGKILL`.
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
    let image = ExecImage::of(&command)?;
    // SAFETY: the closure runs in the forked child before execve, where only
    // async-signal-safe calls are sound. before_exec and exec_or_exit make
    // only such calls (prctl, fcntl, dup2, close_range, setrlimit, getppid,
    // execve, _exit), touch no lock and no allocation, and read only the
    // integers and the image built before the fork.
    unsafe {
        command.pre_exec(move || {
            before_exec(sources, expected)?;
            exec_or_exit(&image)
        });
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
            return match reap_within(&mut child, Duration::from_millis(KILL_WAIT_MS)) {
                Ok(Some(_)) => Err(error),
                _ => Ok(HelperOutcome::Unreaped { pidfd: None }),
            };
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
    let exited = reader.until_exit(&pidfd, deadline, &mut Instant::now);
    let killed = !matches!(exited, Ok(true));
    if killed && !kill_and_wait(&pidfd) {
        return Ok(HelperOutcome::Unreaped { pidfd: Some(pidfd) });
    }
    let status = child.wait()?;
    reader.drain();
    exited?;
    let (stderr, messages) = (reader.stderr_bytes, reader.messages);
    match reader.failure {
        Some(Failure::Io(error)) => return Err(error),
        Some(Failure::Malformed(reason)) => {
            return Ok(HelperOutcome::MalformedControl {
                reason,
                stderr,
                messages,
            })
        }
        None => {}
    }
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

/// The program, argument vector and environment a [`Command`] was built
/// with, as the NUL-terminated arrays `execve` takes, built before the fork
/// so the child allocates nothing.
///
/// std's child calls `execvp` (`library/std/src/sys/process/unix/unix.rs`
/// at 1.88.0), and glibc's `execvp` runs the file with `/bin/sh` when the
/// kernel refuses it with `ENOEXEC`; the child calls `execve` itself
/// instead, so a file the kernel cannot execute is never run by a shell.
struct ExecImage {
    program: CString,
    /// The strings `argv` and `envp` point into; a `CString` keeps its bytes
    /// on the heap, so moving the vector moves no byte.
    _strings: Vec<CString>,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
}

// SAFETY: the pointers point only into the `CString`s the image owns, which
// nothing mutates or frees while the image lives; the image is read, never
// written, after it is built.
unsafe impl Send for ExecImage {}
// SAFETY: as for `Send`: shared access only reads immutable bytes.
unsafe impl Sync for ExecImage {}

impl ExecImage {
    /// `command`'s program, its arguments after the program as `argv[0]`,
    /// and its environment, which `env_clear` makes exactly the variables
    /// set on it.
    fn of(command: &Command) -> io::Result<Self> {
        let program = CString::new(command.get_program().as_bytes())?;
        let mut strings = vec![program.clone()];
        for arg in command.get_args() {
            strings.push(CString::new(arg.as_bytes())?);
        }
        let argc = strings.len();
        for (key, value) in command.get_envs() {
            let Some(value) = value else { continue };
            let mut entry = key.as_bytes().to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            strings.push(CString::new(entry)?);
        }
        let terminated = |strings: &[CString]| {
            let mut pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
            pointers.push(ptr::null());
            pointers
        };
        Ok(Self {
            argv: terminated(&strings[..argc]),
            envp: terminated(&strings[argc..]),
            program,
            _strings: strings,
        })
    }
}

/// `execve` of `image`; when it returns, the child exits
/// [`EXIT_BEFORE_EXEC`].
fn exec_or_exit(image: &ExecImage) -> ! {
    // SAFETY: the program and every entry of the two NULL-terminated arrays
    // are NUL-terminated strings the image owns; execve is async-signal-safe.
    unsafe {
        libc::execve(
            image.program.as_ptr(),
            image.argv.as_ptr(),
            image.envp.as_ptr(),
        )
    };
    exit_before_exec()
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

/// A `SOCK_SEQPACKET` pair, close-on-exec: the worker's end, with
/// `SO_PASSCRED` set, then the child's. With `SO_PASSCRED` on the receiving
/// end and no control buffer in the read, the kernel sets `MSG_CTRUNC` on
/// every datagram received (`__scm_recv_common`,
/// `net/core/scm.c:528-531` at `988117cc`), while a read that finds the
/// peer shut down returns 0 before that point; this is how
/// [`Reader::read_control`] tells an empty datagram from the end of the
/// stream.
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
    let (worker, child) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let on: libc::c_int = 1;
    // SAFETY: `on` is a readable int of the length given, as SO_PASSCRED
    // takes.
    let set = unsafe {
        libc::setsockopt(
            worker.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&raw const on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((worker, child))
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

/// How long [`reap_within`] sleeps between two `waitpid(WNOHANG)` calls.
const REAP_POLL: Duration = Duration::from_millis(10);

/// Reaps `child`, which has no pidfd, waiting at most `budget`: it polls
/// with `waitpid(WNOHANG)` (`Child::try_wait`) and sleeps [`REAP_POLL`]
/// between polls. Its status, or `None` when it has not exited by then.
///
/// # Errors
///
/// The error of `waitpid`.
fn reap_within(child: &mut Child, budget: Duration) -> io::Result<Option<ExitStatus>> {
    let until = Instant::now() + budget;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(left.min(REAP_POLL));
    }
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
    failure: Option<Failure>,
}

impl Reader {
    /// Reads until the pidfd reports the exit (`Ok(true)`) or the deadline
    /// passes (`Ok(false)`), reading the time from `clock`.
    ///
    /// # Errors
    ///
    /// The error of `poll`, other than `EINTR`.
    fn until_exit(
        &mut self,
        pidfd: &OwnedFd,
        deadline: Instant,
        clock: &mut dyn FnMut() -> Instant,
    ) -> io::Result<bool> {
        loop {
            let now = clock();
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
            // poll rounds its timeout up to a millisecond, so a wake can
            // come at or after the deadline: an exit first seen then is not
            // in time, and what else is ready is left to the drain.
            if clock() >= deadline {
                return Ok(false);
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

    fn fail(&mut self, failure: Failure) {
        self.failure.get_or_insert(failure);
    }

    fn malformed(&mut self, reason: impl Into<String>) {
        self.fail(Failure::Malformed(reason.into()));
    }

    /// Reads at most `budget` waiting control messages; a message of
    /// another length than 32 bytes, an empty one included, is malformed.
    ///
    /// `recvmsg` returns 0 both for an empty datagram and, on a
    /// nonblocking `SOCK_SEQPACKET` socket whose peer has shut down, for
    /// the end of the stream (`__unix_dgram_recvmsg`,
    /// `net/unix/af_unix.c:2606-2611`). For a received datagram the kernel
    /// sets `MSG_CTRUNC` because this end has `SO_PASSCRED` set and the
    /// read supplies no control buffer (`__scm_recv_common`,
    /// `net/core/scm.c:528-531`); the end of the stream returns 0 before
    /// that point, so it never does. No control buffer also means a
    /// descriptor the helper sends is closed by the kernel, never installed
    /// here.
    fn read_control(&mut self, budget: usize) {
        for _ in 0..budget {
            if !self.control_open {
                return;
            }
            let mut bytes = [0; protocol::LEN];
            let mut iov = libc::iovec {
                iov_base: bytes.as_mut_ptr().cast(),
                iov_len: bytes.len(),
            };
            // SAFETY: an all-zero msghdr is valid: no name, no control.
            let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
            header.msg_iov = &raw mut iov;
            header.msg_iovlen = 1;
            // SAFETY: `header` names one iovec of LEN writable bytes and no
            // name or control buffer; MSG_TRUNC makes recvmsg return the
            // datagram's real length without writing past them.
            let got = unsafe {
                libc::recvmsg(
                    self.control.as_raw_fd(),
                    &raw mut header,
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
                        self.fail(Failure::Io(error));
                        return;
                    }
                }
            }
            let datagram = header.msg_flags & libc::MSG_CTRUNC != 0;
            match got as usize {
                0 if !datagram => self.control_open = false,
                protocol::LEN if self.messages.len() < MAX_MESSAGES => {
                    match protocol::decode(&bytes) {
                        Ok(message) => self.messages.push(message),
                        Err(error) => self.malformed(error.to_string()),
                    }
                }
                protocol::LEN => self.malformed("helper sent too many control messages"),
                other => self.malformed(format!("helper control message of {other} bytes")),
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
                    self.fail(Failure::Io(error));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ancestor_refusal, check_helper, pidfd_open, pipe, poll, reap_within, seqpacket_pair,
        HelperSpec, Reader,
    };
    use crate::testing::{child_lock, CaseDir};
    use std::env;
    use std::fs::{self, DirBuilder, File, Permissions};
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::ptr;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// The test that stands in for a child that does not exit.
    const SLEEPER: &str = "helper::spawn::tests::sleeping_child";

    /// In a normal test run it returns at once; launched with
    /// `--sleep-child` it sleeps for a minute.
    #[test]
    fn sleeping_child() {
        if env::args().any(|word| word == "--sleep-child") {
            thread::sleep(Duration::from_secs(60));
        }
    }

    /// This test executable, running [`sleeping_child`] with `words` after
    /// `--`.
    fn child(words: &[&str]) -> Child {
        Command::new(env::current_exe().unwrap())
            .args(["--exact", SLEEPER, "--nocapture", "--"])
            .args(words)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Kills and reaps the child `pid` when dropped, unless the test marked
    /// it reaped, so no failure path, a panic in another thread included,
    /// leaves the child alive.
    struct KillOnDrop {
        pid: libc::pid_t,
        reaped: bool,
    }

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if self.reaped {
                return;
            }
            // SAFETY: kill and waitpid take plain integers and a status
            // pointer that may be null; the pid is this test's own child,
            // not yet reaped, so it cannot name another process.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, ptr::null_mut(), 0);
            }
        }
    }

    #[test]
    fn reap_without_a_pidfd_is_bounded() {
        let _children = child_lock();
        let mut sleeper = child(&["--sleep-child"]);
        let mut guard = KillOnDrop {
            pid: libc::pid_t::try_from(sleeper.id()).unwrap(),
            reaped: false,
        };
        let budget = Duration::from_millis(100);
        let bound = Duration::from_secs(5);
        let (done, result) = mpsc::channel();
        let reaper = thread::spawn(move || {
            let started = Instant::now();
            let got = reap_within(&mut sleeper, budget).map(|status| status.is_some());
            done.send((got, started.elapsed())).unwrap();
            sleeper
        });
        let Ok((got, elapsed)) = result.recv_timeout(bound) else {
            // No report within the bound, or the reaper panicked first: the
            // guard kills and reaps the sleeper before anything else.
            drop(guard);
            let late = result.recv();
            let _ = reaper.join();
            panic!("reap_within did not report within {bound:?}: {late:?}");
        };
        let mut sleeper = reaper.join().unwrap();

        // Killed, the child is reaped within the budget. Both results are
        // taken before any assertion; a reap that did not happen is left to
        // the guard.
        let killed = sleeper.kill();
        let status = reap_within(&mut sleeper, bound);
        guard.reaped = matches!(got, Ok(true)) || matches!(status, Ok(Some(_)));
        drop(guard);
        assert!(matches!(got, Ok(false)), "{got:?}");
        assert!(elapsed >= budget && elapsed < bound, "{elapsed:?}");
        killed.unwrap();
        let status = status.unwrap();
        assert_eq!(status.and_then(|s| s.signal()), Some(libc::SIGKILL));
    }

    /// A reader over a fresh control socket and stderr pipe, and the
    /// helper's ends of both, kept open.
    fn reader() -> (Reader, OwnedFd, OwnedFd) {
        let (control, child_control) = seqpacket_pair().unwrap();
        let (stderr, child_stderr) = pipe().unwrap();
        let reader = Reader {
            control,
            stderr: File::from(stderr),
            control_open: true,
            stderr_open: true,
            stderr_cap: 64,
            stderr_bytes: Vec::new(),
            messages: Vec::new(),
            failure: None,
        };
        (reader, child_control, child_stderr)
    }

    /// A clock that reads `times` in turn, then the last of them.
    fn scripted_clock(times: Vec<Instant>) -> impl FnMut() -> Instant {
        let mut at = 0;
        move || {
            let time = times[at.min(times.len() - 1)];
            at += 1;
            time
        }
    }

    #[test]
    fn exit_first_seen_at_the_deadline_takes_the_timeout_path() {
        let _children = child_lock();
        let mut exited = child(&[]);
        let pidfd = pidfd_open(&exited).unwrap();
        let mut fds = [libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        assert_eq!(poll(&mut fds, Duration::from_secs(30)).unwrap(), 1);

        let deadline = Instant::now() + Duration::from_secs(60);
        let before = deadline - Duration::from_millis(1);
        // The pidfd is ready, and the clock reads the deadline once poll
        // returns: the exit was not seen in time.
        let (mut late, _control, _stderr) = reader();
        let mut clock = scripted_clock(vec![before, deadline]);
        assert!(!late.until_exit(&pidfd, deadline, &mut clock).unwrap());
        // Read before the deadline, the same exit is in time.
        let (mut early, _control, _stderr) = reader();
        let mut clock = scripted_clock(vec![before]);
        assert!(early.until_exit(&pidfd, deadline, &mut clock).unwrap());
        exited.wait().unwrap();
    }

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

        // The file's own owner is checked before any directory above it.
        let text = refused(&spec(&helper, uid + 1)).to_string();
        assert_eq!(
            text,
            format!(
                "helper check: {} is owned by uid {uid}, not {}",
                helper.display(),
                uid + 1
            )
        );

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

    /// `<under>/bin/helper`: a `0755` script in a `0755` directory, `under`
    /// itself created when missing and made `0755`.
    fn helper_under(under: &Path) -> std::path::PathBuf {
        let dir = under.join("bin");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(under, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let helper = dir.join("helper");
        fs::write(&helper, b"#!/bin/false\n").unwrap();
        fs::set_permissions(&helper, Permissions::from_mode(0o755)).unwrap();
        helper
    }

    #[test]
    fn every_directory_above_the_helper_is_checked() {
        // SAFETY: getuid takes no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        let case = CaseDir::new();

        // A symlink above the helper's directory.
        let real = case.join("real");
        DirBuilder::new().mode(0o755).create(&real).unwrap();
        let helper = helper_under(&real);
        check_helper(&spec(&helper, uid)).unwrap();
        let link = case.join("link");
        symlink(&real, &link).unwrap();
        let error = refused(&spec(&link.join("bin/helper"), uid));
        let text = error.to_string();
        assert!(text.contains(&format!("{} ", link.display())), "{text}");
        assert!(text.contains("file type"), "{text}");

        // A directory above it that others can write, without the sticky
        // bit; with it, the same directory passes.
        let open = case.join("open");
        DirBuilder::new().mode(0o755).create(&open).unwrap();
        let helper = helper_under(&open);
        fs::set_permissions(&open, Permissions::from_mode(0o777)).unwrap();
        let text = refused(&spec(&helper, uid)).to_string();
        assert!(text.contains(&format!("{} ", open.display())), "{text}");
        assert!(text.contains("writable"), "{text}");
        fs::set_permissions(&open, Permissions::from_mode(0o775)).unwrap();
        refused(&spec(&helper, uid));
        fs::set_permissions(&open, Permissions::from_mode(0o1777)).unwrap();
        check_helper(&spec(&helper, uid)).unwrap();
        fs::set_permissions(&open, Permissions::from_mode(0o755)).unwrap();
        check_helper(&spec(&helper, uid)).unwrap();
    }

    /// A synthetic `lstat` result of `mode` (type and permission bits)
    /// owned by `owner`, every other field zero.
    fn stat_of(mode: libc::mode_t, owner: u32) -> libc::stat {
        // SAFETY: `libc::stat` is plain integers, for which all zero bytes
        // are a valid value.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        stat.st_mode = mode;
        stat.st_uid = owner;
        stat
    }

    #[test]
    fn an_ancestor_owned_by_another_uid_is_refused() {
        // With the helper and its directory checked first, a directory of
        // another owner above them cannot be reached through `check_helper`
        // by a test that is not root, so the walk's judgement is tested on
        // synthetic `lstat` results, with no such directory on disk.
        let uid = 1000;
        let dir = libc::S_IFDIR;
        assert_eq!(
            ancestor_refusal(&stat_of(dir | 0o755, 1234), uid).as_deref(),
            Some("is owned by uid 1234, not 0 or 1000")
        );
        assert_eq!(ancestor_refusal(&stat_of(dir | 0o755, 0), uid), None);
        assert_eq!(ancestor_refusal(&stat_of(dir | 0o755, uid), uid), None);
        // Neither the sticky bit nor any mode clears another owner.
        assert!(ancestor_refusal(&stat_of(dir | 0o1777, 1234), uid).is_some());
        assert!(ancestor_refusal(&stat_of(dir | 0o700, 1234), uid).is_some());

        // The other two rules, judged the same way.
        assert_eq!(
            ancestor_refusal(&stat_of(libc::S_IFLNK | 0o777, 0), uid).as_deref(),
            Some("has file type 120000")
        );
        for mode in [0o777, 0o775, 0o757, 0o2777] {
            assert_eq!(
                ancestor_refusal(&stat_of(dir | mode, 0), uid).as_deref(),
                Some(
                    format!("has mode {mode:o}, writable by group or others and not sticky")
                        .as_str()
                ),
                "{mode:o}"
            );
        }
        for mode in [0o1777, 0o1775, 0o555, 0o2755] {
            assert_eq!(
                ancestor_refusal(&stat_of(dir | mode, uid), uid),
                None,
                "{mode:o}"
            );
        }
    }
}

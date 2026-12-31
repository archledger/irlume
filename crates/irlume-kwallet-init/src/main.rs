// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Hand a KDE wallet key to `ksecretd` the way `pam_kwallet5` does.
//!
//! `ksecretd` accepts a wallet key exactly once, on a pipe, at startup:
//! `checkPamModule()` runs only when `PAM_KWALLET5_LOGIN` is set, reads
//! `KEY_LEN` bytes in `waitForHash()`, then blocks in `waitForEnvironment()`
//! until something connects to a listening socket and writes `KEY=VALUE` lines.
//! There is no way to hand it a key later: the `pamOpen` D-Bus method belongs to
//! the `kwalletd6` compatibility shim, which translates to the Secret Service,
//! and the Secret Service has no unlock-with-a-raw-hash operation.
//!
//! So this exists as a separate program rather than as code inside
//! `pam_irlume`. The module is loaded into sshd, login and every greeter, and it
//! has no `fork`, no `exec` and no privilege dropping today; this needs all
//! three plus a listening socket. Keeping that in a short-lived helper leaves
//! the module's own blast radius unchanged.
//!
//! Invoked as `irlume-kwallet-init <username> [--strict-runtime]` with the key
//! on **stdin**, never in argv, which is world-readable through `/proc`.
//! The optional argument is a capability handshake: helpers from 0.12.0 through
//! 0.15.0 reject it, and earlier ones ignore it and have no exit 4, so callers
//! can rely on exit 4 meaning only an absent runtime directory.
//!
//! It is launched from the PAM process rather than from `irlumed` on purpose:
//! that places `ksecretd` in the session's cgroup, where `pam_kwallet5` puts it.
//! Spawned from the daemon it would live in `irlumed.service`, and restarting
//! irlume would take the user's wallet daemon down with it.

use irlume_common::helper_priv::{enter_user, harden_process, privileged, User};
use irlume_common::kwallet_wire::{
    KEY_LEN, LOGIN_ENV, SALT_ABSENT_EXIT, SALT_LEN, SESSION_NOT_READY_EXIT, SOCKET_NAME,
};
use std::ffi::{CString, OsString};
use std::io::{Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use zeroize::{Zeroize as _, Zeroizing};

/// Binaries that understand `--pam-login`, most specific first.
///
/// On Fedora 44 the wallet daemon is `ksecretd`; `kwalletd6` there is the
/// Secret Service shim and rejects the option. Distributions still shipping the
/// older KWallet have it on `kwalletd6`/`kwalletd5`. `IRLUME_KSECRETD` overrides
/// the search, which is also how the tests point at a chosen binary.
const CANDIDATES: &[&str] = &[
    "/usr/bin/ksecretd",
    "/usr/bin/kwalletd6",
    "/usr/bin/kwalletd5",
];

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Wallet(OsString),
    ReadSalt(OsString),
}

fn parse_args(mut args: impl Iterator<Item = OsString>) -> Option<Invocation> {
    let user = args.next()?;
    if user == "--read-salt" {
        let user = args.next()?;
        return args.next().is_none().then_some(Invocation::ReadSalt(user));
    }
    // This is an opt-in capability marker, not a different runtime policy.
    // Keep the same strict classification for existing callers too.
    if let Some(option) = args.next() {
        if option != "--strict-runtime" || args.next().is_some() {
            return None;
        }
    }
    Some(Invocation::Wallet(user))
}

fn main() -> std::process::ExitCode {
    if let Err(e) = harden_process() {
        eprintln!("irlume-kwallet-init: {e}");
        return std::process::ExitCode::FAILURE;
    }
    let invocation = parse_args(std::env::args_os().skip(1));
    let Some(invocation) = invocation else {
        eprintln!("usage: irlume-kwallet-init <username> [--strict-runtime]  (key on stdin)");
        return std::process::ExitCode::from(2);
    };
    let user = match invocation {
        Invocation::Wallet(user) => user,
        Invocation::ReadSalt(user) => {
            return match read_salt_mode(&user.to_string_lossy()) {
                Ok(salt) => match write_salt(salt.expose()) {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(_) => std::process::ExitCode::FAILURE,
                },
                Err(SaltReadError::Absent) => std::process::ExitCode::from(SALT_ABSENT_EXIT as u8),
                Err(SaltReadError::Failed) => std::process::ExitCode::FAILURE,
            };
        }
    };
    let user = user.to_string_lossy().into_owned();

    match run(&user) {
        Ok(sock) => {
            // The PAM module needs this in the session environment so Plasma's
            // pam_kwallet_init can find the socket. Printed rather than assumed
            // so the module never has to duplicate the path construction.
            println!("{}", sock.display());
            std::process::ExitCode::SUCCESS
        }
        Err(RunError::NotReady(dir)) => {
            eprintln!(
                "irlume-kwallet-init: {} does not exist; \
                 the session is not far enough along for a wallet",
                dir.display()
            );
            std::process::ExitCode::from(SESSION_NOT_READY_EXIT as u8)
        }
        Err(RunError::Failed(e)) => {
            eprintln!("irlume-kwallet-init: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// A failed [`run`], distinguishing the one retryable cause (the session
/// directory not existing yet) from every other failure.
enum RunError {
    NotReady(PathBuf),
    Failed(String),
}

impl From<String> for RunError {
    fn from(message: String) -> Self {
        RunError::Failed(message)
    }
}

/// The runtime directory the wallet socket lives under, or [`RunError::NotReady`]
/// when logind has not created it yet (a cold-boot first login, during auth).
fn require_runtime_dir(uid: libc::uid_t) -> Result<PathBuf, RunError> {
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    let observed = std::fs::symlink_metadata(&runtime_dir).map(|metadata| metadata.is_dir());
    runtime_dir_status(runtime_dir, observed)
}

fn runtime_dir_status(
    runtime_dir: PathBuf,
    observed: std::io::Result<bool>,
) -> Result<PathBuf, RunError> {
    match observed {
        Ok(true) => Ok(runtime_dir),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(RunError::NotReady(runtime_dir))
        }
        Ok(false) => Err(RunError::Failed(format!(
            "{} is not a runtime directory",
            runtime_dir.display()
        ))),
        Err(error) => Err(RunError::Failed(format!(
            "cannot inspect {}: {error}",
            runtime_dir.display()
        ))),
    }
}

fn write_salt(salt: &[u8]) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    write_salt_to(stdout.lock(), salt)
}

fn write_salt_to(mut out: impl Write, salt: &[u8]) -> std::io::Result<()> {
    out.write_all(salt)?;
    out.flush()
}

fn run(user: &str) -> Result<PathBuf, RunError> {
    // Read the key first. If it is not exactly KEY_LEN bytes, stop before any
    // process is spawned: ksecretd blocks forever on a short key and silently
    // truncates a long one, so neither failure would be visible at a login.
    let mut key = read_wallet_key_from_stdin()?;

    let pw = lookup_user(user)?;
    // Resolved while still privileged: after the drop below, a user-writable
    // PATH or a swapped file could change which program this becomes.
    let exe = wallet_daemon()?;
    // A missing backend is not a retryable cold-session condition.
    let runtime_dir = require_runtime_dir(pw.uid)?;
    let sock_path = runtime_dir.join(SOCKET_NAME);

    // EVERYTHING below runs as the target user. Nothing after this point needs
    // privilege, and doing pathname work as root inside /run/user/<uid>, which
    // that user owns and can rename underneath us, is how KDE shipped
    // CVE-2018-10380: chown() follows a final symlink, so a socket path swapped
    // for a link to /etc/shadow between bind() and chown() hands the file to the
    // attacker. Dropping first removes the primitive rather than racing it.
    enter_user(&pw)?;
    // Re-assert non-dumpability after credential transition in case
    // fs.suid_dumpable reset the dumpable flag during setuid/setgid.
    harden_process()?;

    let listener = bind_listener(&sock_path)?;
    let (read_fd, write_fd) = make_pipe()?;
    // Close-on-exec, so the child end closing is itself the signal that execve
    // succeeded. Without it the parent cannot tell a running wallet daemon from
    // one that died before exec, and it would report success either way.
    let (status_read, status_write) = make_status_pipe()?;

    // Resolved HERE, in the parent, so the child between fork() and execve()
    // does nothing but open/dup2/close/close_range/fcntl/execve on buffers that already
    // exist (#363).
    // It used to call getpwuid, format! and CString::new down there. This
    // process is single-threaded at the fork, which is why that never
    // deadlocked, but getpwuid goes through NSS (dlopen, allocation, locks) and
    // none of it is async-signal-safe, so the old SAFETY comment claimed a
    // property the code did not have and the correctness depended on nobody
    // ever adding a thread above.
    let plan = LaunchPlan::build(&exe, read_fd, listener, &sock_path, &pw)?;

    // SAFETY: the child touches only async-signal-safe calls, because
    // everything it needs was built above. `plan` outlives the fork, and its
    // pointer arrays borrow from CString buffers on the heap, which the child
    // inherits copy-on-write at the same addresses.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(RunError::Failed(format!(
            "fork: {}",
            std::io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        // SAFETY: only async-signal-safe calls and allocation-free key wiping
        // occur in this child. The failure path exits without destructors.
        unsafe {
            libc::close(status_read);
            libc::close(write_fd);
            // The parent alone writes the key to ksecretd. `fork` replicated
            // the allocation into this child but did not inherit its mlock;
            // wipe those bytes before either execve or the `_exit` failure
            // branch. Slice zeroization is allocation-free and does not run a
            // Vec destructor in the post-fork child.
            wipe_fork_child_key(&mut key);
            child_exec(&exe, read_fd, listener, status_write, &plan);
            // Reached on pre-exec or execve failure. The byte distinguishes
            // that from the EOF a successful exec produces.
            let failed = [1u8];
            libc::write(status_write, failed.as_ptr() as *const libc::c_void, 1);
            libc::_exit(127);
        }
    }

    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::close(status_write);
        libc::close(read_fd);
        libc::close(listener);
    }

    // Wait for exec before claiming anything. Reporting success here is not
    // cosmetic: the caller exports PAM_KWALLET5_LOGIN on the strength of it, and
    // that variable makes pam_kwallet5 stand down. A false success therefore
    // leaves the wallet locked AND removes the fallback that would have opened
    // it.
    if let Err(e) = await_exec(status_read) {
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::close(write_fd)
        };
        return Err(RunError::Failed(e));
    }

    // Hand over the key, then get out of the way. ksecretd goes on to block in
    // waitForEnvironment() until Plasma's pam_kwallet_init connects, so we
    // deliberately do NOT wait for it to finish starting.
    write_all(write_fd, &key)?;
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::close(write_fd)
    };
    Ok(sock_path)
}

fn read_wallet_key_from_stdin() -> Result<Zeroizing<Vec<u8>>, String> {
    // Stdin's Read implementation retains a second copy in a global buffer.
    // An unbuffered File reads directly into our protected allocation; cloning
    // its descriptor preserves stdin ownership and closes the copy before fork.
    let input = std::fs::File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("expected {KEY_LEN} bytes of wallet key on stdin: {e}"))?,
    );
    read_wallet_key(input)
}

fn read_wallet_key(mut input: impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut key = Zeroizing::new(vec![0u8; KEY_LEN]);
    // Protect the allocation before input can place even a partial key in it.
    // The lock remains best effort so login behavior is unchanged when the
    // process lacks sufficient RLIMIT_MEMLOCK.
    irlume_common::memlock::lock_slice(&key);
    input
        .read_exact(&mut key)
        .map_err(|e| format!("expected {KEY_LEN} bytes of wallet key on stdin: {e}"))?;
    let mut extra = Zeroizing::new([0u8; 1]);
    loop {
        match input.read(&mut *extra) {
            Ok(0) => return Ok(key),
            Ok(_) => return Err(format!("more than {KEY_LEN} bytes on stdin; refusing")),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("checking wallet key end of input: {error}")),
        }
    }
}

fn wipe_fork_child_key(key: &mut [u8]) {
    key.zeroize();
}

fn make_status_pipe() -> Result<(libc::c_int, libc::c_int), String> {
    let mut fds = [0 as libc::c_int; 2];
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(format!("status pipe: {}", std::io::Error::last_os_error()));
    }
    Ok((fds[0], fds[1]))
}

/// Block until the child either execs (EOF, because the write end was
/// close-on-exec) or reports a pre-exec failure (one byte).
fn await_exec(status_fd: libc::c_int) -> Result<(), String> {
    let mut byte = 0u8;
    loop {
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let n = unsafe { libc::read(status_fd, &mut byte as *mut u8 as *mut libc::c_void, 1) };
        if n == 0 {
            #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
            unsafe {
                libc::close(status_fd)
            };
            return Ok(());
        }
        if n == 1 {
            #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
            unsafe {
                libc::close(status_fd)
            };
            return Err("the wallet daemon failed to start (exec did not happen)".into());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
            unsafe {
                libc::close(status_fd)
            };
            return Err(format!("reading the wallet daemon's start status: {e}"));
        }
    }
}

fn lookup_user(user: &str) -> Result<User, String> {
    irlume_common::helper_priv::lookup_user(user, "refusing to open a wallet for uid 0")
}

const MAX_SALT_BYTES: u64 = 4096;
const SALT_RELPATH: &str = ".local/share/kwalletd/kdewallet.salt";

enum SaltReadError {
    Absent,
    Failed,
}

fn read_salt_mode(user: &str) -> Result<irlume_common::SecretBytes, SaltReadError> {
    let pw = lookup_salt_user(user, lookup_user)?;
    enter_user(&pw).map_err(|_| SaltReadError::Failed)?;
    harden_process().map_err(|_| SaltReadError::Failed)?;
    read_salt_at(&std::path::Path::new(&pw.home).join(SALT_RELPATH))
}

fn lookup_salt_user(
    user: &str,
    lookup: impl FnOnce(&str) -> Result<User, String>,
) -> Result<User, SaltReadError> {
    if user.is_empty()
        || user.len() > 255
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
    {
        return Err(SaltReadError::Failed);
    }
    lookup(user).map_err(|_| SaltReadError::Failed)
}

fn read_salt_at(path: &std::path::Path) -> Result<irlume_common::SecretBytes, SaltReadError> {
    use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                SaltReadError::Absent
            } else {
                SaltReadError::Failed
            }
        })?;
    let meta = file.metadata().map_err(|_| SaltReadError::Failed)?;
    if !meta.file_type().is_file() || meta.file_type().is_fifo() || meta.len() > MAX_SALT_BYTES {
        return Err(SaltReadError::Failed);
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SALT_BYTES)
        .read_to_end(&mut raw)
        .map_err(|_| SaltReadError::Failed)?;
    if raw.len() < SALT_LEN {
        return Err(SaltReadError::Failed);
    }
    raw.truncate(SALT_LEN);
    Ok(irlume_common::SecretBytes::new(raw))
}

fn wallet_daemon() -> Result<CString, String> {
    // The override names a binary this program EXECS while holding the
    // TPM-released wallet key. `secure_getenv` in the PAM parent does not cover
    // it: AT_SECURE is a property of one execve, and this helper is not setuid,
    // so its own AT_SECURE is 0 no matter how the parent was entered. The
    // sibling helper refuses its environment overrides when privileged and this
    // one, which is the one that execs, did not.
    if let Some(over) = std::env::var_os("IRLUME_KSECRETD") {
        if privileged() {
            return Err(
                "IRLUME_KSECRETD is ignored when running privileged; it names a \
                 binary this helper would exec while holding the wallet key"
                    .into(),
            );
        }
        return CString::new(over.as_bytes()).map_err(|_| "IRLUME_KSECRETD has a NUL".into());
    }
    for c in CANDIDATES {
        if std::path::Path::new(c).is_file() {
            return CString::new(*c).map_err(|_| "candidate path has a NUL".to_string());
        }
    }
    Err(format!(
        "no wallet daemon found; looked for {}",
        CANDIDATES.join(", ")
    ))
}

/// Bind and listen on the handoff socket.
///
/// Runs unprivileged, so the socket is created owned by the user and there is
/// no second pathname resolution to race. The previous version bound as root
/// and then chown()ed the path, which follows a final symlink and let the
/// directory's owner redirect it at any root-owned file.
fn bind_listener(path: &std::path::Path) -> Result<libc::c_int, String> {
    let bytes = path.as_os_str().as_bytes();
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= std::mem::size_of_val(&addr.sun_path) {
        return Err(format!("socket path too long: {}", path.display()));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, b) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = *b as libc::c_char;
    }

    // A stale socket from a previous session would make bind() fail with
    // EADDRINUSE. pam_kwallet5 replaces it the same way, and ksecretd uses
    // ReplaceExisting when PAM-launched (KDE BUG 509680), so the newest login
    // wins rather than colliding.
    // A real error here (a directory in the way, EACCES) must not be swallowed:
    // bind() would then fail with EADDRINUSE and the reason would be lost.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("removing the stale {}: {e}", path.display())),
    }

    // SAFETY: addr is fully initialised above and the length is the real size.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", std::io::Error::last_os_error()));
    }
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::close(fd)
        };
        return Err(format!("bind {}: {e}", path.display()));
    }
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::listen(fd, 5) } < 0 {
        let e = std::io::Error::last_os_error();
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::close(fd)
        };
        return Err(format!("listen: {e}"));
    }
    Ok(fd)
}

fn make_pipe() -> Result<(libc::c_int, libc::c_int), String> {
    let mut fds = [0 as libc::c_int; 2];
    // Plain pipe(), not O_CLOEXEC: the read end must survive execve into
    // ksecretd, which is handed its number on the command line.
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    Ok((fds[0], fds[1]))
}

/// Everything `execve` needs, built in the PARENT before `fork`.
///
/// The child of a fork may call only async-signal-safe functions when the
/// parent is multi-threaded, and `getpwuid`, `format!` and `CString::new` are
/// none of those: `getpwuid` goes through NSS, which can `dlopen`, allocate and
/// take locks the child may inherit held. This helper is single-threaded at the
/// fork, so the previous version was not deadlocking, but it depended on that
/// staying true and on a SAFETY comment that was false as written (#363).
///
/// Self-referential by construction: `argv`/`envp` hold pointers into the
/// `CString`s beside them. That is sound because a `CString`'s bytes live on the
/// heap, so moving this struct moves the `Vec` headers and not the buffers the
/// pointers name. Nothing may push to or reallocate the owning vectors after
/// the pointers are taken, which is why they are private and built once.
struct LaunchPlan {
    _argv_owned: Vec<CString>,
    _envp_owned: Vec<CString>,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
}

fn env_entry(what: &str, key: &[u8], value: &[u8]) -> Result<CString, String> {
    let mut bytes = Vec::with_capacity(key.len() + 1 + value.len());
    bytes.extend_from_slice(key);
    bytes.push(b'=');
    bytes.extend_from_slice(value);
    CString::new(bytes).map_err(|e| format!("{what} contains a NUL byte: {e}"))
}

impl LaunchPlan {
    fn build(
        exe: &CString,
        read_fd: libc::c_int,
        listen_fd: libc::c_int,
        sock_path: &std::path::Path,
        pw: &User,
    ) -> Result<Self, String> {
        let cstr = |what: &str, v: String| {
            CString::new(v).map_err(|e| format!("{what} contains a NUL byte: {e}"))
        };

        let argv_owned = vec![
            exe.clone(),
            cstr("argv", "--pam-login".to_string())?,
            cstr("pipe fd", read_fd.to_string())?,
            cstr("socket fd", listen_fd.to_string())?,
        ];

        // Without LOGIN_ENV, ksecretd never calls checkPamModule() and its
        // argument parser rejects --pam-login as an unknown option. Verified: it
        // exits with "Unknown option 'pam-login'" when the variable is absent.
        //
        // The rest of the session environment (bus address, display) arrives
        // later over the socket; ksecretd is written to wait for exactly that.
        // Reuse the already-resolved NSS record and raw Unix HOME bytes instead
        // of re-querying NSS or lossily converting non-UTF-8 paths.
        let envp_owned = vec![
            env_entry(
                "wallet socket path",
                LOGIN_ENV.as_bytes(),
                sock_path.as_os_str().as_bytes(),
            )?,
            cstr(
                "runtime dir",
                format!("XDG_RUNTIME_DIR=/run/user/{}", pw.uid),
            )?,
            env_entry("home directory", b"HOME", pw.home.as_bytes())?,
            env_entry("user name", b"USER", pw.name.as_bytes())?,
        ];

        let mut argv: Vec<*const libc::c_char> = argv_owned.iter().map(|c| c.as_ptr()).collect();
        argv.push(std::ptr::null());
        let mut envp: Vec<*const libc::c_char> = envp_owned.iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());

        Ok(Self {
            _argv_owned: argv_owned,
            _envp_owned: envp_owned,
            argv,
            envp,
        })
    }
}

/// The post-fork child uses only allocation-free operations, POSIX
/// async-signal-safe calls and the Linux close_range syscall. All buffers are
/// built by [`LaunchPlan`] before fork.
///
/// # Safety
///
/// Runs between `fork` and `execve`. Callers must not add anything here that
/// allocates, formats, panics or consults NSS.
unsafe fn child_exec(
    exe: &CString,
    read_fd: libc::c_int,
    listen_fd: libc::c_int,
    status_fd: libc::c_int,
    plan: &LaunchPlan,
) {
    // No privilege drop here: the parent already dropped, before it touched the
    // user-owned runtime directory at all.
    if !isolate_child_fds(read_fd, listen_fd, status_fd) {
        return;
    }
    // Detach the standard streams before exec. The wallet daemon outlives this
    // helper by design, and if it kept our stdout the caller would block: a
    // pipe or a `$(...)` capture waits for EVERY writer to close, not just the
    // process it started. Found by hanging exactly that way in the end-to-end
    // test. ksecretd logs to the journal regardless.
    // SAFETY: the path is static and NUL-terminated; open owns its returned fd.
    let devnull = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
    if devnull < 0 {
        return;
    }
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: both descriptors are valid scalar arguments to dup2.
        if unsafe { libc::dup2(devnull, target) } < 0 {
            return;
        }
    }
    if devnull > libc::STDERR_FILENO {
        // SAFETY: this temporary fd is owned by the child and no longer needed.
        if unsafe { libc::close(devnull) } < 0 {
            return;
        }
    }

    // Both fds are passed by number, so they must not carry CLOEXEC.
    if !set_cloexec(read_fd, false) || !set_cloexec(listen_fd, false) {
        return;
    }

    // SAFETY: the parent constructed these NUL-terminated buffers and pointer
    // arrays; they remain alive in this child until exec or _exit.
    unsafe { libc::execve(exe.as_ptr(), plan.argv.as_ptr(), plan.envp.as_ptr()) };
}

/// Close everything except stdio and the three handoff descriptors with
/// close_range (Linux 5.9+), which covers the whole descriptor table whatever
/// the resource limit; /proc enumeration and an RLIMIT bound do not. An
/// unavailable or blocked syscall refuses the launch, without a partial
/// fallback. See <https://man7.org/linux/man-pages/man2/close_range.2.html>.
fn isolate_child_fds(read_fd: libc::c_int, listen_fd: libc::c_int, status_fd: libc::c_int) -> bool {
    let (mut first, mut middle, mut last) = (read_fd, listen_fd, status_fd);
    // A fixed sorting network cannot allocate, consult NSS or unwind.
    if first > middle {
        std::mem::swap(&mut first, &mut middle);
    }
    if middle > last {
        std::mem::swap(&mut middle, &mut last);
    }
    if first > middle {
        std::mem::swap(&mut first, &mut middle);
    }
    if first <= libc::STDERR_FILENO || first == middle || middle == last {
        return false;
    }
    for fd in [first, middle, last] {
        // SAFETY: F_GETFD inspects only this process's descriptor table.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return false;
        }
    }
    // EOF on this pipe must still mean exec, not descriptor isolation.
    if !set_cloexec(status_fd, true) {
        return false;
    }
    let mut start = 3u32;
    for kept in [first, middle, last] {
        let kept = kept as u32; // All three are positive c_int values above 2.
        if start < kept && !close_fd_range(start, kept - 1) {
            return false;
        }
        start = kept + 1; // c_int::MAX + 1 fits in u32.
    }
    close_fd_range(start, u32::MAX)
}

fn close_fd_range(first: u32, last: u32) -> bool {
    // SAFETY: direct Linux syscall with integer arguments, no userspace memory
    // or libc allocation/locking. The child has its own post-fork fd table.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) == 0 }
}

fn set_cloexec(fd: libc::c_int, enabled: bool) -> bool {
    // SAFETY: F_GETFD inspects only this process's descriptor table.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return false;
    }
    let flags = if enabled {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    // SAFETY: F_SETFD updates flags for this process's descriptor only.
    unsafe { libc::fcntl(fd, libc::F_SETFD, flags) == 0 }
}

fn write_all(fd: libc::c_int, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("write to the wallet daemon: {e}"));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        enter_user, lookup_salt_user, read_salt_at, read_wallet_key, require_runtime_dir,
        wipe_fork_child_key, write_salt_to, LaunchPlan, RunError, User, KEY_LEN, LOGIN_ENV,
        SALT_LEN,
    };
    use irlume_common::helper_priv::{
        classify_enter_user, is_privileged_state, validate_home_dir, verify_credentials,
        EnterUserAction, ProcessPrivilege,
    };
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt as _;

    #[test]
    fn strict_runtime_capability_and_legacy_arguments() {
        let parse = |args: &[&str]| super::parse_args(args.iter().map(std::ffi::OsString::from));
        let wallet = Some(super::Invocation::Wallet("alice".into()));
        assert_eq!(parse(&["alice"]), wallet);
        assert_eq!(parse(&["alice", "--strict-runtime"]), wallet);
        assert_eq!(
            parse(&["--read-salt", "alice"]),
            Some(super::Invocation::ReadSalt("alice".into()))
        );
        for invalid in [
            vec![],
            vec!["--read-salt"],
            vec!["alice", "--unknown"],
            vec!["--strict-runtime", "alice"],
            vec!["alice", "--strict-runtime", "--strict-runtime"],
            vec!["--read-salt", "alice", "--strict-runtime"],
            vec!["alice", "--read-salt"],
            vec!["alice", "bob"],
        ] {
            assert_eq!(parse(&invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn child_exec_keeps_only_wallet_descriptors() {
        check_child_exec(ChildFault::None);
    }

    #[test]
    fn child_exec_refuses_incomplete_isolation() {
        for fault in [
            ChildFault::CloseKey,
            ChildFault::CloseListener,
            ChildFault::DenyCloseRange,
            ChildFault::DenyFcntl,
            ChildFault::DenySetFd,
            ChildFault::DenyOpen,
            ChildFault::DenyDup,
        ] {
            check_child_exec(fault);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ChildFault {
        None,
        CloseKey,
        CloseListener,
        DenyCloseRange,
        DenyFcntl,
        DenySetFd,
        DenyOpen,
        DenyDup,
    }

    fn check_child_exec(fault: ChildFault) {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, OwnedFd};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("irlume-wallet-fds-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let exe_path = root.join("wallet-fds");
        let compiler = std::process::Command::new("cc")
            .args(["-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&exe_path)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/wallet-fds.c"
            ))
            .status()
            .unwrap();
        assert!(compiler.success());
        let exe = CString::new(exe_path.as_os_str().as_bytes()).unwrap();
        let canary = std::fs::File::open("/dev/null").unwrap();
        assert!(super::set_cloexec(canary.as_raw_fd(), false));
        let (read_fd, write_fd) = super::make_pipe().unwrap();
        // SAFETY: each descriptor was newly created and is owned exactly once.
        let (read_fd, write_fd) = unsafe {
            (
                OwnedFd::from_raw_fd(read_fd),
                OwnedFd::from_raw_fd(write_fd),
            )
        };
        let socket = root.join("wallet.socket");
        let listener = super::bind_listener(&socket).unwrap();
        // SAFETY: bind_listener transfers this newly created descriptor.
        let listener = unsafe { OwnedFd::from_raw_fd(listener) };
        let (status_read, status_write) = super::make_status_pipe().unwrap();
        // SAFETY: each descriptor was newly created and is owned exactly once.
        let (status_read, status_write) = unsafe {
            (
                OwnedFd::from_raw_fd(status_read),
                OwnedFd::from_raw_fd(status_write),
            )
        };
        // SAFETY: F_DUPFD duplicates a live fd without CLOEXEC, at a deliberately
        // high number that also checks the unbounded final close range.
        let high = unsafe { libc::fcntl(canary.as_raw_fd(), libc::F_DUPFD, 64) };
        assert!(high >= 64);
        // SAFETY: high is a fresh descriptor owned by this scope.
        let high = unsafe { OwnedFd::from_raw_fd(high) };
        let test_user = User {
            uid: 1000,
            gid: 1000,
            name: CString::new("tester").unwrap(),
            home: "/home/tester".into(),
        };
        let plan = LaunchPlan::build(
            &exe,
            read_fd.as_raw_fd(),
            listener.as_raw_fd(),
            &socket,
            &test_user,
        )
        .unwrap();
        // BPF loads seccomp_data.nr (offset 0) and rejects one chosen syscall.
        // Built before fork; neither allocation nor assertion occurs afterward.
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        ))]
        let dup_syscall = libc::SYS_dup3;
        #[cfg(not(any(
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64"
        )))]
        let dup_syscall = libc::SYS_dup2;
        let denied_syscall = match fault {
            ChildFault::DenyFcntl | ChildFault::DenySetFd => libc::SYS_fcntl,
            ChildFault::DenyOpen => libc::SYS_openat,
            ChildFault::DenyDup => dup_syscall,
            _ => libc::SYS_close_range,
        };
        let mut filter = [
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 3,
                k: denied_syscall as u32,
            },
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                // Low word of seccomp_data.args[1]: fcntl's command argument.
                k: if cfg!(target_endian = "little") {
                    24
                } else {
                    28
                },
            },
            libc::sock_filter {
                // JEQ F_SETFD allows F_GETFD to succeed. JGE 0 matches every
                // command for the other faults, rejecting the whole syscall.
                code: if fault == ChildFault::DenySetFd {
                    0x15
                } else {
                    0x35
                },
                jt: 0,
                jf: 1,
                k: if fault == ChildFault::DenySetFd {
                    libc::F_SETFD as u32
                } else {
                    0
                },
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        let filter_program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // The canary descriptor sits above the new soft limit; the sweep
        // covers the whole table and must close it.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            // SAFETY: getrlimit writes one initialized rlimit through this pointer.
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        limit.rlim_cur = 64;
        // The child uses only prebuilt buffers and async-signal-safe calls.
        // SAFETY: no Rust allocation or unwinding occurs on the child branch.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: the child owns these copies and exits without destructors.
            unsafe {
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                    libc::_exit(121);
                }
                libc::close(status_read.as_raw_fd());
                libc::close(write_fd.as_raw_fd());
                match fault {
                    ChildFault::None => {}
                    ChildFault::CloseKey => {
                        libc::close(read_fd.as_raw_fd());
                    }
                    ChildFault::CloseListener => {
                        libc::close(listener.as_raw_fd());
                    }
                    ChildFault::DenyCloseRange
                    | ChildFault::DenyFcntl
                    | ChildFault::DenySetFd
                    | ChildFault::DenyOpen
                    | ChildFault::DenyDup => {
                        if libc::prctl(
                            libc::PR_SET_NO_NEW_PRIVS,
                            1 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                        ) != 0
                            || libc::prctl(
                                libc::PR_SET_SECCOMP,
                                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                                &filter_program,
                                0 as libc::c_ulong,
                                0 as libc::c_ulong,
                            ) != 0
                        {
                            libc::_exit(120);
                        }
                    }
                }
                super::child_exec(
                    &exe,
                    read_fd.as_raw_fd(),
                    listener.as_raw_fd(),
                    status_write.as_raw_fd(),
                    &plan,
                );
                let failed = [1u8];
                libc::write(status_write.as_raw_fd(), failed.as_ptr().cast(), 1);
                libc::_exit(127);
            }
        }
        drop(status_write);
        drop(listener);
        super::write_all(write_fd.as_raw_fd(), &[0x5a; KEY_LEN]).unwrap();
        drop(write_fd);
        drop(read_fd);
        let exec_result = super::await_exec(status_read.into_raw_fd());
        let mut status = 0;
        // SAFETY: waitpid writes to a valid status and waits for our exact child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        let expected = if fault == ChildFault::None { 0 } else { 127 };
        assert_eq!(
            libc::WEXITSTATUS(status),
            expected,
            "synthetic exec target: {fault:?}"
        );
        assert_eq!(exec_result.is_ok(), fault == ChildFault::None, "{fault:?}");
        // The parent's canary remains open: only the child's copy may close.
        // SAFETY: high remains a live parent-owned descriptor.
        assert!(unsafe { libc::fcntl(high.as_raw_fd(), libc::F_GETFD) } >= 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[ignore = "fresh-exec child invoked by wallet_stdin_does_not_buffer_key_bytes"]
    fn wallet_stdin_child() {
        let error = super::read_wallet_key_from_stdin().expect_err("oversized input must fail");
        assert!(error.contains("more than 56 bytes"));
        let mut remaining: libc::c_int = 0;
        // SAFETY: stdin is the parent-provided pipe and FIONREAD writes one int
        // through this valid pointer; it neither reads key bytes nor owns the fd.
        let result = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::FIONREAD, &mut remaining) };
        assert_eq!(result, 0);
        assert_eq!(
            remaining, 43,
            "only the key and one-byte probe may leave the pipe"
        );
    }

    #[test]
    fn wallet_stdin_does_not_buffer_key_bytes() {
        use std::io::Write as _;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::wallet_stdin_child"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(&[0x5a; 100]).unwrap();
        drop(input);
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn missing_runtime_dir_is_reported_as_not_ready() {
        assert!(matches!(
            require_runtime_dir(libc::uid_t::MAX),
            Err(RunError::NotReady(_))
        ));
    }

    #[test]
    fn only_runtime_directory_absence_is_retryable() {
        use std::io::ErrorKind;
        let path = std::path::PathBuf::from("/synthetic/runtime");
        assert!(super::runtime_dir_status(path.clone(), Ok(true)).is_ok());
        assert!(matches!(
            super::runtime_dir_status(path.clone(), Err(ErrorKind::NotFound.into())),
            Err(RunError::NotReady(_))
        ));
        for observed in [
            Ok(false),
            Err(ErrorKind::PermissionDenied.into()),
            Err(ErrorKind::NotADirectory.into()),
            Err(ErrorKind::Other.into()),
        ] {
            assert!(matches!(
                super::runtime_dir_status(path.clone(), observed),
                Err(RunError::Failed(_))
            ));
        }
    }

    fn check_wallet_key_probe(probe: Vec<std::io::Result<usize>>, success: bool) {
        use std::collections::VecDeque;
        use std::io::Read;

        struct ProbeReader {
            key: std::io::Cursor<[u8; KEY_LEN]>,
            probe: VecDeque<std::io::Result<usize>>,
            requests: Vec<usize>,
        }

        impl Read for ProbeReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.requests.push(buf.len());
                if self.key.position() < KEY_LEN as u64 {
                    return self.key.read(buf);
                }
                assert_eq!(buf.len(), 1, "the trailing probe must stay bounded");
                let result = self.probe.pop_front().expect("unexpected extra read");
                if matches!(result, Ok(1)) {
                    buf[0] = 0x6b;
                }
                result
            }
        }

        let mut input = ProbeReader {
            key: std::io::Cursor::new([0x5a; KEY_LEN]),
            probe: probe.into(),
            requests: Vec::new(),
        };
        let result = read_wallet_key(&mut input);
        assert_eq!(result.is_ok(), success, "probe result must be conclusive");
        assert!(input.probe.is_empty(), "Interrupted must retry the probe");
        assert_eq!(input.requests[0], KEY_LEN);
        assert!(input.requests[1..].iter().all(|size| *size == 1));
        if let Ok(key) = result {
            assert_eq!(&**key, &[0x5a; KEY_LEN]);
        }
    }

    #[test]
    fn wallet_key_probe_rejects_non_eof_errors() {
        use std::io::ErrorKind;
        check_wallet_key_probe(vec![Ok(0)], true);
        check_wallet_key_probe(vec![Ok(1)], false);
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Other,
            ErrorKind::UnexpectedEof,
        ] {
            check_wallet_key_probe(vec![Err(kind.into())], false);
        }
    }

    #[test]
    fn wallet_key_probe_retries_interrupted() {
        use std::io::ErrorKind;
        check_wallet_key_probe(vec![Err(ErrorKind::Interrupted.into()), Ok(0)], true);
        check_wallet_key_probe(vec![Err(ErrorKind::Interrupted.into()), Ok(1)], false);
        check_wallet_key_probe(
            vec![
                Err(ErrorKind::Interrupted.into()),
                Err(ErrorKind::WouldBlock.into()),
            ],
            false,
        );
    }

    #[test]
    fn wallet_key_input_is_exact_and_owned_by_a_wiping_buffer() {
        let exact = vec![0x41; KEY_LEN];
        let key: zeroize::Zeroizing<Vec<u8>> =
            read_wallet_key(std::io::Cursor::new(exact.clone())).unwrap();
        assert_eq!(&**key, &exact);

        let short = read_wallet_key(std::io::Cursor::new(vec![0x42; KEY_LEN - 1]))
            .expect_err("a partial key must fail");
        assert!(short.contains("expected 56 bytes"));

        let oversized = read_wallet_key(std::io::Cursor::new(vec![0x43; KEY_LEN + 1]))
            .expect_err("a 57th byte must fail");
        assert!(oversized.contains("more than 56 bytes"));

        struct FailedRead;
        impl std::io::Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("synthetic input failure"))
            }
        }
        let failed = read_wallet_key(FailedRead).expect_err("input errors must fail");
        assert!(failed.contains("synthetic input failure"));
    }

    #[test]
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "fork/pipe verify child-only zeroization and parent copy-on-write isolation"
    )]
    fn fork_child_wipes_its_key_without_changing_the_parent() {
        use std::io::Read as _;
        use std::os::fd::FromRawFd as _;

        let mut key = vec![0x5a; KEY_LEN];
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::close(fds[0]) };
            wipe_fork_child_key(&mut key);
            unsafe {
                libc::write(fds[1], key.as_ptr().cast(), key.len());
                libc::close(fds[1]);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(fds[1]) };
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut child_key = vec![0xff; KEY_LEN];
        reader.read_exact(&mut child_key).unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        assert_eq!(child_key, vec![0; KEY_LEN]);
        assert_eq!(key, vec![0x5a; KEY_LEN]);
    }

    #[test]
    #[ignore = "fresh-exec child invoked by salt_reader_boundaries"]
    fn salt_reader_child() {
        let path = std::env::var_os("IRLUME_TEST_SALT_PATH").expect("path");
        let expected = std::env::var("IRLUME_TEST_SALT_EXPECT").expect("expectation");
        match (read_salt_at(std::path::Path::new(&path)), expected.as_str()) {
            (Ok(salt), "ok") => assert_eq!(salt.expose(), &[7; SALT_LEN]),
            (Err(super::SaltReadError::Absent), "absent")
            | (Err(super::SaltReadError::Failed), "fail") => {}
            _ => panic!("unexpected salt-read result"),
        }
    }

    #[test]
    #[ignore = "fresh-exec child invoked by broken_reader_is_reported"]
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "pipe setup and ownership transfer require libc/raw-fd calls"
    )]
    fn salt_stdout_child() {
        use std::os::fd::FromRawFd as _;
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::close(fds[0]) }, 0);
        let writer = std::io::BufWriter::with_capacity(SALT_LEN * 2, unsafe {
            std::fs::File::from_raw_fd(fds[1])
        });
        let error = write_salt_to(writer, &[7; SALT_LEN]).expect_err("reader is closed");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn broken_reader_is_reported() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::salt_stdout_child"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn salt_lookup_accepts_the_daemons_machine_account_grammar_only() {
        let expected = User {
            uid: 123,
            gid: 456,
            name: CString::new("host$").unwrap(),
            home: "/synthetic/home".into(),
        };
        let found = lookup_salt_user("host$", |name| {
            assert_eq!(name, "host$");
            Ok(expected)
        })
        .unwrap_or_else(|_| panic!("a daemon-accepted machine account must reach NSS lookup"));
        assert_eq!(found.name.as_bytes(), b"host$");

        for invalid in ["bad/name", "bad\0name", "bad!name"] {
            assert!(
                lookup_salt_user(invalid, |_| panic!("invalid names must not reach NSS")).is_err()
            );
        }
    }

    fn child_result(path: &std::path::Path, expected: &str) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::salt_reader_child"])
            .env("IRLUME_TEST_SALT_PATH", path)
            .env("IRLUME_TEST_SALT_EXPECT", expected)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    #[expect(
        clippy::undocumented_unsafe_blocks,
        reason = "mkfifo has no Rust standard-library wrapper"
    )]
    fn salt_reader_boundaries_run_in_fresh_processes() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let root = std::env::temp_dir().join(format!("irlume-salt-reader-{}", std::process::id()));
        let home = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(outside.join("share/kwalletd")).unwrap();
        symlink(root.join("outside"), home.join(".local")).unwrap();
        let salt = outside.join("share/kwalletd/kdewallet.salt");
        let relocated_salt = home.join(".local/share/kwalletd/kdewallet.salt");
        std::fs::write(&salt, vec![7; SALT_LEN]).unwrap();
        child_result(&relocated_salt, "ok");
        std::fs::set_permissions(root.join("outside"), std::fs::Permissions::from_mode(0o0))
            .unwrap();
        child_result(&salt, "fail");
        std::fs::set_permissions(root.join("outside"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::write(&salt, vec![7; SALT_LEN - 1]).unwrap();
        child_result(&salt, "fail");
        std::fs::write(&salt, vec![7; 4097]).unwrap();
        child_result(&salt, "fail");
        std::fs::remove_file(&salt).unwrap();
        child_result(&salt, "absent");
        symlink("/dev/null", &salt).unwrap();
        child_result(&salt, "fail");
        std::fs::remove_file(&salt).unwrap();
        let c = CString::new(salt.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        child_result(&salt, "fail");
        std::fs::remove_file(&salt).unwrap();
        std::fs::create_dir(&salt).unwrap();
        child_result(&salt, "fail");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn credential_verifier_rejects_retained_or_wrong_identity() {
        let name = std::env::var("USER").unwrap();
        let current = super::lookup_user(&name).unwrap();
        enter_user(&current).expect("self mode must permanently normalize credentials");
        verify_credentials(&current).expect("ordinary login credentials are exact");
        let wrong = User {
            uid: current.uid.wrapping_add(1),
            gid: current.gid,
            name: current.name.clone(),
            home: current.home.clone(),
        };
        assert!(enter_user(&wrong).is_err());
    }

    /// Read back an argv/envp array the way `execve` would: pointers until NULL.
    ///
    /// # Safety
    /// `arr` must be a NUL-terminated array of valid C string pointers.
    unsafe fn read_back(arr: &[*const libc::c_char]) -> Vec<String> {
        let mut out = Vec::new();
        for &p in arr {
            if p.is_null() {
                break;
            }
            out.push(CStr::from_ptr(p).to_string_lossy().into_owned());
        }
        out
    }

    /// The plan the child execs must be complete and NUL-terminated, because
    /// the child can no longer build any of it (#363).
    #[test]
    fn the_plan_carries_a_terminated_argv_and_envp() {
        let exe = CString::new("/usr/bin/kwalletd6").unwrap();
        let user = User {
            uid: 1042,
            gid: 1042,
            name: CString::new("alice").unwrap(),
            home: "/home/alice".into(),
        };
        let plan = LaunchPlan::build(
            &exe,
            7,
            9,
            std::path::Path::new("/run/user/1042/kwallet5.socket"),
            &user,
        )
        .expect("plan builds");

        // SAFETY: both arrays were just built NUL-terminated by `build`.
        let (argv, envp) = unsafe { (read_back(&plan.argv), read_back(&plan.envp)) };

        assert_eq!(
            argv,
            ["/usr/bin/kwalletd6", "--pam-login", "7", "9"],
            "the fd numbers are passed positionally, so their order is the contract"
        );
        assert!(
            plan.argv.last().is_some_and(|p| p.is_null())
                && plan.envp.last().is_some_and(|p| p.is_null()),
            "execve reads until NULL; without it, it walks off the end"
        );
        // ksecretd rejects --pam-login as an unknown option when LOGIN_ENV is
        // absent, so its presence is load-bearing rather than cosmetic.
        assert!(
            envp.iter().any(|e| e.starts_with(&format!("{LOGIN_ENV}="))),
            "wallet socket path missing from envp: {envp:?}"
        );
        assert!(envp.iter().any(|e| e == "XDG_RUNTIME_DIR=/run/user/1042"));
        assert!(envp.iter().any(|e| e == "HOME=/home/alice"));
        assert!(envp.iter().any(|e| e == "USER=alice"));
    }

    #[test]
    fn launch_plan_preserves_raw_non_utf8_home_bytes_without_nss_relookup() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let exe = CString::new("/usr/bin/ksecretd").unwrap();
        let raw_home = b"/home/non-utf8-\xff\xfe-dir";
        let user = User {
            uid: 4_294_967_290,
            gid: 4_294_967_290,
            name: CString::new("unmapped-user").unwrap(),
            home: OsString::from_vec(raw_home.to_vec()),
        };
        let plan = LaunchPlan::build(
            &exe,
            5,
            6,
            std::path::Path::new("/run/user/4294967290/kwallet5.socket"),
            &user,
        )
        .expect("plan builds from already-resolved User without NSS re-lookup");

        let mut expected_home = b"HOME=".to_vec();
        expected_home.extend_from_slice(raw_home);
        let raw_env: Vec<&[u8]> = plan
            ._envp_owned
            .iter()
            .map(|entry| entry.as_bytes())
            .collect();
        assert!(
            raw_env.contains(&expected_home.as_slice()),
            "HOME must preserve raw non-UTF-8 bytes exactly: {raw_env:?}"
        );
        assert!(raw_env.contains(&b"USER=unmapped-user".as_slice()));
    }

    #[test]
    fn validate_home_dir_rejects_empty_and_relative_paths() {
        use std::os::unix::ffi::OsStrExt as _;

        assert!(validate_home_dir(b"", "alice").is_err());
        assert!(validate_home_dir(b"home/alice", "alice").is_err());
        assert!(validate_home_dir(b"./alice", "alice").is_err());
        assert_eq!(
            validate_home_dir(b"/home/alice", "alice").unwrap(),
            std::ffi::OsString::from("/home/alice")
        );
        let non_utf8 = b"/home/al\xffce";
        let resolved = validate_home_dir(non_utf8, "alice").unwrap();
        assert_eq!(resolved.as_bytes(), non_utf8);
    }

    #[test]
    fn enter_user_classification_drops_root_even_with_nonzero_gid() {
        assert_eq!(
            classify_enter_user(0, 0, 0, 0, 1000, 1000),
            EnterUserAction::DropPrivileges
        );
        // Root UID with target user's nonzero GID already set must still drop
        // privileges cleanly instead of failing with mixed credentials.
        assert_eq!(
            classify_enter_user(0, 0, 1000, 1000, 1000, 1000),
            EnterUserAction::DropPrivileges
        );
        assert_eq!(
            classify_enter_user(0, 0, 0, 1000, 1000, 1000),
            EnterUserAction::DropPrivileges
        );
        assert_eq!(
            classify_enter_user(1000, 1000, 1000, 1000, 1000, 1000),
            EnterUserAction::AlreadyTarget
        );
        // Mixed UIDs or wrong non-root credentials must be rejected.
        assert_eq!(
            classify_enter_user(0, 1000, 1000, 1000, 1000, 1000),
            EnterUserAction::Reject
        );
        assert_eq!(
            classify_enter_user(1000, 0, 1000, 1000, 1000, 1000),
            EnterUserAction::Reject
        );
        assert_eq!(
            classify_enter_user(1000, 1000, 0, 1000, 1000, 1000),
            EnterUserAction::Reject
        );
        assert_eq!(
            classify_enter_user(1001, 1001, 1000, 1000, 1000, 1000),
            EnterUserAction::Reject
        );
    }

    #[test]
    #[ignore = "fresh-exec child invoked by harden_process_disables_dumpable_and_core_dumps"]
    fn harden_process_child() {
        super::harden_process().expect("harden_process");
        // SAFETY: PR_GET_DUMPABLE reads only this process's own attribute
        // (padded to 4 variadic c_ulong args for prctl(2)).
        let dumpable = unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        assert_eq!(dumpable, 0, "PR_SET_DUMPABLE must set dumpable to 0");
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `limit` is a valid writable rlimit for getrlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, 0);
        assert_eq!(limit.rlim_max, 0);
    }

    #[test]
    fn harden_process_disables_dumpable_and_core_dumps() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::harden_process_child"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "harden_process_child failed:\n{stdout}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "harden_process_child did not run:\n{stdout}"
        );
    }

    #[test]
    fn privilege_detection_catches_saved_ids_at_secure_and_capabilities() {
        let base = ProcessPrivilege {
            uids: [1000, 1000, 1000],
            gids: [1000, 1000, 1000],
            at_secure: 0,
            cap_eff: 0,
            cap_prm: 0,
            cap_amb: 0,
        };
        assert!(!is_privileged_state(&base));

        for case in [
            ProcessPrivilege {
                uids: [0, 1000, 1000],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 0, 1000],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 1000, 0],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 1001, 1001],
                ..base
            },
            ProcessPrivilege {
                gids: [1000, 1000, 0],
                ..base
            },
            ProcessPrivilege {
                gids: [1000, 1001, 1000],
                ..base
            },
            ProcessPrivilege {
                at_secure: 1,
                ..base
            },
            ProcessPrivilege { cap_eff: 1, ..base },
            ProcessPrivilege { cap_prm: 2, ..base },
            ProcessPrivilege { cap_amb: 4, ..base },
        ] {
            assert!(is_privileged_state(&case));
        }
    }

    /// `argv`/`envp` must point at the `CString`s the plan OWNS, not at
    /// anything temporary.
    ///
    /// The first version of this test moved the plan into a `Box` and compared
    /// the strings read back before and after. That could not fail: if the
    /// pointers ever did dangle it would be reading freed memory, which
    /// typically still shows the old bytes, so it would have "proved"
    /// soundness by committing the undefined behaviour it was checking for
    /// (#363 review).
    ///
    /// Pointer IDENTITY is checkable without dereferencing anything. It catches
    /// the mistake that would actually be made here: building the arrays from a
    /// temporary rather than from the owned vectors. That a `CString`'s heap
    /// buffer does not move when the struct moves is a language guarantee, not
    /// something a test can establish.
    #[test]
    fn the_plans_pointers_name_the_strings_it_owns() {
        let exe = CString::new("/usr/bin/kwalletd6").unwrap();
        let user = User {
            uid: 1042,
            gid: 1042,
            name: CString::new("alice").unwrap(),
            home: "/home/alice".into(),
        };
        let plan = LaunchPlan::build(
            &exe,
            3,
            4,
            std::path::Path::new("/run/user/1042/s.socket"),
            &user,
        )
        .expect("plan builds");

        assert_eq!(
            plan.argv.len(),
            plan._argv_owned.len() + 1,
            "one pointer per owned string, plus the NULL"
        );
        for (i, owned) in plan._argv_owned.iter().enumerate() {
            assert_eq!(plan.argv[i], owned.as_ptr(), "argv[{i}] left its owner");
        }
        for (i, owned) in plan._envp_owned.iter().enumerate() {
            assert_eq!(plan.envp[i], owned.as_ptr(), "envp[{i}] left its owner");
        }
    }
}

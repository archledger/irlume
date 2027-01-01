// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Blocking client for the `irlumed` socket, shared by the CLI (user session)
//! and the PAM module (root, inside the auth stack). One request per
//! connection: send a newline-terminated JSON [`Request`], read a
//! newline-terminated [`Response`]. Opt-in session and guided verification
//! clients also handle bounded progress before their terminal reply.
//!
//! Two protections live here so every caller gets them: a bounded CONNECT
//! timeout (`UnixStream::connect` has none, so a stalled listener could
//! otherwise freeze a login/sudo prompt indefinitely), and zeroizing of the
//! serialized request/response line buffers (they may carry a password or an
//! unsealed secret in transit, before it lands inside a zeroizing `SecretBytes`).

use crate::{Request, Response, SOCKET_PATH};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

mod guidance;
pub use guidance::{
    authenticate_with_brightness_boost, verify_with_detailed_guidance,
    verify_with_detailed_guidance_cancellable, verify_with_guidance,
};
#[cfg(test)]
mod guidance_tests;
mod position_session;
pub use position_session::PositionSession;

/// Bounded wait for the initial connect (distinct from the read timeout, which
/// must be long enough for a camera capture).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Short budgets for the TUI status poll, so a wedged daemon doesn't freeze the
/// UI: fail fast and let the next tick retry.
const POLL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const POLL_RW_TIMEOUT: Duration = Duration::from_millis(1500);
/// Largest response this client will accept. The daemon's own replies are far
/// smaller; the cap exists so a peer that is not the daemon cannot make a
/// client read forever. Matches the daemon's request cap.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// Default read/write timeout for management requests.
const DEFAULT_RW_TIMEOUT: Duration = Duration::from_secs(30);
/// Operator-selected ceiling that also covers a stalled NSS lookup or
/// filesystem without hanging a login session.
const WALLET_SALT_HELPER_TIMEOUT: Duration = Duration::from_secs(15);

/// Read an environment override that must NEVER be honoured in a
/// secure-execution context. `pam_irlume` is linked into setuid-root PAM stacks
/// (notably `/etc/pam.d/sudo` under `--with-sudo`), which inherit the invoking
/// user's environment. If the socket path were taken from `getenv` there, a
/// local user could run `IRLUME_SOCKET=/tmp/evil.sock sudo …`, point the module
/// at a fake daemon that always replies "granted", and get root with no password
/// or face. `secure_getenv` returns NULL under AT_SECURE (setuid/setgid/added
/// capabilities), so in exactly those contexts the compiled default wins, while
/// the daemon (a clean systemd environment) and dev/test clients keep the
/// override.
pub fn secure_env(name: &str) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    // glibc's secure_getenv; not surfaced by the `libc` crate, so declare it
    // (the shipping targets are all glibc: Fedora, Debian/Ubuntu, Arch).
    extern "C" {
        fn secure_getenv(name: *const libc::c_char) -> *mut libc::c_char;
    }
    let key = std::ffi::CString::new(name).ok()?;
    // SAFETY: `key` is a valid NUL-terminated C string. secure_getenv returns a
    // pointer into the environ block (or NULL); we copy the bytes out before
    // returning, so the borrow of environ does not escape this function.
    let ptr = unsafe { secure_getenv(key.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    let bytes = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes().to_vec();
    Some(std::ffi::OsString::from_vec(bytes))
}

/// Resolve the socket path. `IRLUME_SOCKET` overrides it for the daemon and
/// dev/test, but is ignored in a setuid/secure-execution context (via
/// `secure_env`/`secure_getenv`) so a PAM module in a setuid stack cannot be
/// redirected to a rogue daemon.
pub fn socket_path() -> PathBuf {
    secure_env("IRLUME_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(SOCKET_PATH))
}

/// Read the KDE wallet salt through the account-scoped helper.
///
/// `Ok(None)` has one narrow meaning: the helper proved the salt path absent.
/// Permission, type, credential, timeout, malformed-output and execution
/// failures remain errors, so automatic kind selection cannot silently fall
/// back to a login password after a denied KDE lookup.
///
/// # Errors
/// Returns a generic error without the target path or helper output.
pub fn read_wallet_salt(user: &str) -> io::Result<Option<crate::WalletSalt>> {
    read_wallet_salt_with_timeout(user, WALLET_SALT_HELPER_TIMEOUT)
}

fn read_wallet_salt_with_timeout(
    user: &str,
    timeout: Duration,
) -> io::Result<Option<crate::WalletSalt>> {
    read_wallet_salt_with_timeout_and_clock(user, timeout, |_| {}, std::time::Instant::now)
}

fn read_wallet_salt_with_timeout_and_clock(
    user: &str,
    timeout: Duration,
    mut after_poll: impl FnMut(bool),
    mut now: impl FnMut() -> std::time::Instant,
) -> io::Result<Option<crate::WalletSalt>> {
    use std::os::fd::AsRawFd as _;
    use std::process::{Command, Stdio};

    let helper = secure_env("IRLUME_KWALLET_INIT")
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from(crate::KWALLET_INIT_PATH));
    let mut child = Command::new(helper)
        .args(["--read-salt", user])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| wallet_salt_error(io::ErrorKind::Other))?;
    let Some(mut stdout) = child.stdout.take() else {
        kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
        return Err(wallet_salt_error(io::ErrorKind::Other));
    };
    let fd = stdout.as_raw_fd();
    // SAFETY: both fcntl calls operate on the live stdout fd owned above and
    // do not retain pointers or references.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: same owned fd; the only change is adding nonblocking mode.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
        return Err(wallet_salt_error(io::ErrorKind::Other));
    }

    let deadline = now() + timeout;
    let mut output = Zeroizing::new(Vec::with_capacity(crate::kwallet_wire::SALT_LEN));
    let mut chunk = Zeroizing::new([0u8; 64]);
    let status = loop {
        if now() >= deadline {
            kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
            return Err(wallet_salt_error(io::ErrorKind::TimedOut));
        }
        let read = stdout.read(&mut chunk[..]);
        after_poll(matches!(read, Ok(n) if n > 0));
        if now() >= deadline {
            kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
            return Err(wallet_salt_error(io::ErrorKind::TimedOut));
        }
        match read {
            Ok(0) => {
                let waited = try_wait_eintr(&mut child);
                after_poll(false);
                if now() >= deadline {
                    kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
                    return Err(wallet_salt_error(io::ErrorKind::TimedOut));
                }
                match waited {
                    Ok(Some(status)) => break status,
                    Ok(None) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
                        return Err(wallet_salt_error(io::ErrorKind::Other));
                    }
                }
            }
            Ok(n) => {
                if output.len() + n > crate::kwallet_wire::SALT_LEN {
                    kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
                    return Err(wallet_salt_error(io::ErrorKind::InvalidData));
                }
                output.extend_from_slice(&chunk[..n]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if now() >= deadline {
                    kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
                    return Err(wallet_salt_error(io::ErrorKind::TimedOut));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
                return Err(wallet_salt_error(io::ErrorKind::Other));
            }
        }
    };
    if now() >= deadline {
        kill_bounded(&mut child, HELPER_KILL_REAP_TIMEOUT);
        return Err(wallet_salt_error(io::ErrorKind::TimedOut));
    }
    if status.success() && output.len() == crate::kwallet_wire::SALT_LEN {
        return crate::WalletSalt::new(std::mem::take(&mut *output))
            .map(Some)
            .ok_or_else(|| wallet_salt_error(io::ErrorKind::InvalidData));
    }
    if status.code() == Some(crate::kwallet_wire::SALT_ABSENT_EXIT) && output.is_empty() {
        return Ok(None);
    }
    Err(wallet_salt_error(io::ErrorKind::InvalidData))
}

fn wallet_salt_error(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "account-scoped wallet salt lookup failed")
}

/// Default bounded reap window after sending `SIGKILL` to a helper child.
const HELPER_KILL_REAP_TIMEOUT: Duration = Duration::from_millis(200);

/// Poll `child.try_wait()`, retrying on `EINTR` so caught signals such as
/// `SIGCHLD` or `SIGWINCH` do not abort a live child wait.
///
/// # Errors
/// Returns any non-`Interrupted` I/O error reported by `Child::try_wait`
/// (for example `ECHILD` if the child was already reaped externally).
pub fn try_wait_eintr(
    child: &mut std::process::Child,
) -> io::Result<Option<std::process::ExitStatus>> {
    try_wait_eintr_with(|| child.try_wait())
}

fn try_wait_eintr_with<T>(
    mut wait: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<Option<T>> {
    loop {
        match wait() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Compute a finite reap deadline from `start` and `timeout`, falling back to
/// 60 s if `start + timeout` overflows `Instant`.
fn bounded_reap_deadline(
    start: std::time::Instant,
    timeout: Duration,
) -> Option<std::time::Instant> {
    start
        .checked_add(timeout)
        .or_else(|| start.checked_add(Duration::from_secs(60)))
}

/// Request `child`'s termination and reap it if it exits within `timeout`,
/// never waiting without a bound.
///
/// Checks `try_wait()` before sending `SIGKILL` so an already-exited or
/// externally-reaped (`ECHILD`) child never causes a signal to a recycled PID.
///
/// `kill` only queues `SIGKILL`. A child parked in an uninterruptible kernel
/// sleep (a wedged filesystem or dead device) cannot die until that sleep
/// resolves, and a blocking `wait` would defeat the caller's deadline. The
/// short poll reaps the common case without spawning a background thread
/// inside PAM hosts; a child that outlives `timeout` is left for init once the
/// caller exits.
pub fn kill_bounded(child: &mut std::process::Child, timeout: Duration) {
    match try_wait_eintr(child) {
        Ok(None) => {}
        Ok(Some(_)) | Err(_) => return,
    }
    let _ = child.kill();
    let deadline = bounded_reap_deadline(std::time::Instant::now(), timeout);
    loop {
        match try_wait_eintr(child) {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                let Some(deadline) = deadline else {
                    return;
                };
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
    }
}

/// Derive the 56-byte KDE wallet key (`ksecretd` / `pam_kwallet5`) from
/// `secret` and `salt` using PBKDF2-HMAC-SHA512 ([`crate::kwallet_wire::ITERATIONS`]
/// rounds, [`crate::kwallet_wire::KEY_LEN`] output).
///
/// Locks the heap output allocation with [`crate::memlock::lock_slice`] before
/// writing derived key bytes, and resets/zeroizes every SHA-512 compression
/// state and intermediate HMAC buffer on drop.
///
/// # Errors
/// Returns `InvalidInput` if `salt.len() != crate::kwallet_wire::SALT_LEN`.
pub fn derive_kwallet_key(secret: &[u8], salt: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    use sha2::{Digest as _, Sha512};
    use zeroize::Zeroize as _;

    const BLOCK_LEN: usize = 128;
    const DIGEST_LEN: usize = 64;
    const _: () =
        assert!(crate::kwallet_wire::KEY_LEN <= DIGEST_LEN && crate::kwallet_wire::ITERATIONS >= 1);

    struct ResetSha512(Sha512);
    impl Drop for ResetSha512 {
        fn drop(&mut self) {
            // Overwrite both the SHA-512 H-state and the internal partial-block
            // buffer so key-derived state does not linger on the stack.
            self.0.reset();
            self.0.update([0u8; BLOCK_LEN - 1]);
            self.0.reset();
        }
    }

    struct WipeDigest(sha2::digest::Output<Sha512>);
    impl Drop for WipeDigest {
        fn drop(&mut self) {
            self.0.as_mut_slice().zeroize();
        }
    }

    if salt.len() != crate::kwallet_wire::SALT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "wallet salt must be exactly {} bytes, got {}",
                crate::kwallet_wire::SALT_LEN,
                salt.len()
            ),
        ));
    }

    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if secret.len() > BLOCK_LEN {
        let mut long_key = ResetSha512(Sha512::new());
        let mut hashed = WipeDigest(sha2::digest::Output::<Sha512>::default());
        long_key.0.update(secret);
        long_key.0.finalize_into_reset(&mut hashed.0);
        key_block[..DIGEST_LEN].copy_from_slice(hashed.0.as_slice());
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut pad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    for (p, &k) in pad.iter_mut().zip(key_block.iter()) {
        *p ^= k;
    }
    let mut ipad_state = ResetSha512(Sha512::new());
    ipad_state.0.update(pad.as_slice());

    for (p, &k) in pad.iter_mut().zip(key_block.iter()) {
        *p = k ^ 0x5c;
    }
    let mut opad_state = ResetSha512(Sha512::new());
    opad_state.0.update(pad.as_slice());
    drop(pad);
    drop(key_block);

    // Lock the heap allocation (never stack frames) before PBKDF2 writes
    // derived key material, matching `irlume_core::kwallet::derive_key`.
    let mut out = Zeroizing::new(vec![0u8; crate::kwallet_wire::KEY_LEN]);
    crate::memlock::lock_slice(&out);

    let mut inner = ResetSha512(Sha512::new());
    let mut outer = ResetSha512(Sha512::new());
    let mut inner_buf = WipeDigest(sha2::digest::Output::<Sha512>::default());
    let mut u = WipeDigest(sha2::digest::Output::<Sha512>::default());

    inner.0.clone_from(&ipad_state.0);
    inner.0.update(salt);
    inner.0.update(1u32.to_be_bytes());
    inner.0.finalize_into_reset(&mut inner_buf.0);

    outer.0.clone_from(&opad_state.0);
    outer.0.update(inner_buf.0.as_slice());
    outer.0.finalize_into_reset(&mut u.0);
    out.copy_from_slice(&u.0.as_slice()[..crate::kwallet_wire::KEY_LEN]);

    for _ in 1..crate::kwallet_wire::ITERATIONS {
        inner.0.clone_from(&ipad_state.0);
        inner.0.update(u.0.as_slice());
        inner.0.finalize_into_reset(&mut inner_buf.0);

        outer.0.clone_from(&opad_state.0);
        outer.0.update(inner_buf.0.as_slice());
        outer.0.finalize_into_reset(&mut u.0);

        for (a, &b) in out.iter_mut().zip(u.0.as_slice()) {
            *a ^= b;
        }
    }

    Ok(out)
}

/// Send `req` with the default read/write timeout.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn request(req: &Request) -> io::Result<Response> {
    request_with_timeout(req, DEFAULT_RW_TIMEOUT)
}

/// Send a request while allowing a guided operation to cancel.
///
/// Dropping the connection informs the daemon to cancel its pending approval
/// or capture. The flag is checked at least once per 100 ms socket-read slice.
/// It is also checked before connecting and writing the request. Cancellation
/// after a write starts does not guarantee that the daemon has not acted.
///
/// # Errors
/// Returns transport/decoding errors, `ConnectionAborted` on cancellation, or
/// `TimedOut` when the overall reply budget expires.
pub fn request_cancellable(
    req: &Request,
    rw_timeout: Duration,
    cancelled: &std::sync::atomic::AtomicBool,
) -> io::Result<Response> {
    request_with_timeouts_inner(req, CONNECT_TIMEOUT, rw_timeout, Some(cancelled), None)
}

/// A short-budget poll: used by the TUI's periodic status refresh so a busy or
/// wedged daemon (mid-capture, not accepting) fails fast instead of stalling the
/// UI thread for the full connect/read budget on every probe.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn request_poll(req: &Request) -> io::Result<Response> {
    request_with_timeouts(req, POLL_CONNECT_TIMEOUT, POLL_RW_TIMEOUT)
}

/// Provenance of a [`crate::SettingsSnapshot`] returned by [`observe_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsOrigin {
    /// Answered by the running `irlumed` over the Unix socket (reflects root-only
    /// `settings.conf` and daemon-side `IRLUME_*` environment overrides).
    Daemon,
    /// Observed locally in this process because `irlumed` could not be reached.
    LocalDaemonUnavailable,
    /// Observed locally in this process because the running `irlumed` predates
    /// `Request::SettingsStatus` (`Response::Error("bad request")`).
    LocalOlderDaemon,
}

impl SettingsOrigin {
    /// Canonical lowercase slug for JSON and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::LocalDaemonUnavailable => "local_daemon_unavailable",
            Self::LocalOlderDaemon => "local_older_daemon",
        }
    }

    /// Human-readable description of where the settings observation came from.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Daemon => "daemon observed",
            Self::LocalDaemonUnavailable => "local observation; daemon unavailable",
            Self::LocalOlderDaemon => {
                "local observation; running irlumed predates settings status (restart irlumed after upgrade)"
            }
        }
    }
}

/// Query `irlumed` for its non-secret settings snapshot, falling back cleanly
/// to local observation when the daemon is unreachable or predates
/// [`Request::SettingsStatus`].
#[must_use]
pub fn observe_settings() -> (crate::SettingsSnapshot, SettingsOrigin) {
    observe_settings_with(|| request_poll(&Request::SettingsStatus))
}

fn observe_settings_with(
    query: impl FnOnce() -> io::Result<Response>,
) -> (crate::SettingsSnapshot, SettingsOrigin) {
    match query() {
        Ok(Response::SettingsStatus(snapshot)) => (snapshot, SettingsOrigin::Daemon),
        Ok(Response::Error(msg)) if msg == "bad request" => (
            crate::SettingsSnapshot::observe(),
            SettingsOrigin::LocalOlderDaemon,
        ),
        _ => (
            crate::SettingsSnapshot::observe(),
            SettingsOrigin::LocalDaemonUnavailable,
        ),
    }
}

/// Send `req`, allowing `rw_timeout` for the reply (e.g. a longer budget for an
/// unseal that does a full camera capture + liveness + match first).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn request_with_timeout(req: &Request, rw_timeout: Duration) -> io::Result<Response> {
    request_with_timeouts(req, CONNECT_TIMEOUT, rw_timeout)
}

/// Send one observation within a deadline shared with other observations.
///
/// The same deadline covers connection, writing and reading; an expired
/// observation never opens a connection. Existing authentication timeout APIs
/// retain their separate connect/reply budgets.
///
/// # Errors
/// Returns transport/decoding errors or `TimedOut` when the deadline expires.
pub fn request_until(req: &Request, deadline: std::time::Instant) -> io::Result<Response> {
    let remaining = observation_remaining(deadline)?;
    request_with_timeouts_inner(
        req,
        remaining.min(POLL_CONNECT_TIMEOUT),
        remaining,
        None,
        Some(deadline),
    )
}

/// Send one request within a shared `deadline`, using the standard 5-second
/// connect cap (`CONNECT_TIMEOUT`).
///
/// The same monotonic deadline covers connection, non-blocking write
/// (`write_before_deadline`), and reading (`read_reply`); an expired deadline
/// fails with `TimedOut` without opening a connection.
///
/// # Errors
/// Returns transport/decoding errors or `TimedOut` when the deadline expires.
pub fn request_before_deadline(
    req: &Request,
    deadline: std::time::Instant,
) -> io::Result<Response> {
    let _ = observation_remaining(deadline)?;
    let line = serialize_request(req)?;
    let remaining = observation_remaining(deadline)?;
    let stream = connect_with_timeout(&socket_path(), remaining.min(CONNECT_TIMEOUT))
        .map_err(map_connect_failure)?;
    write_before_deadline(&stream, &line, deadline)?;
    read_reply(&stream, req, None, deadline)
}

/// Send `req` with the ordinary bounded connect, then give the write and the
/// read together one monotonic `reply_budget`.
///
/// The budget starts once the connection is open, so a slow connect never
/// takes from it; the connect keeps its own 5 s cap. The request is sent
/// without blocking and the wait for buffer space is a `poll` bounded by the
/// time left, so neither a peer that drains slowly nor one that drains a
/// little at a time can stretch the write. The reply is then read against the
/// same deadline. This is the PAM module's request path.
/// [`request_with_timeout`] keeps its separate write and read timeouts for its
/// other callers.
///
/// # Errors
/// Returns `InvalidInput`, without connecting, for a zero budget or one too
/// large to add to the clock. Otherwise returns connection, transport and
/// decoding errors, or `TimedOut` when the shared budget runs out.
pub fn request_with_reply_budget(req: &Request, reply_budget: Duration) -> io::Result<Response> {
    request_with_reply_budget_and_connect(req, reply_budget, || {
        connect_with_timeout(&socket_path(), CONNECT_TIMEOUT).map_err(map_connect_failure)
    })
}

fn request_with_reply_budget_and_connect(
    req: &Request,
    reply_budget: Duration,
    connect: impl FnOnce() -> io::Result<UnixStream>,
) -> io::Result<Response> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "reply budget must be positive and representable",
        )
    };
    if reply_budget.is_zero()
        || std::time::Instant::now()
            .checked_add(reply_budget)
            .is_none()
    {
        return Err(invalid());
    }
    let line = serialize_request(req)?;
    // Connect outside the budget; the one deadline starts once it is open.
    let stream = connect()?;
    let deadline = std::time::Instant::now()
        .checked_add(reply_budget)
        .ok_or_else(invalid)?;
    write_before_deadline(&stream, &line, deadline)?;
    read_reply(&stream, req, None, deadline)
}

/// Write all of `line` by `deadline`. A blocking `send` re-arms its
/// `SO_SNDTIMEO` for every buffer allocation inside one call, so a peer that
/// drains a little at a time can hold a single call far past any timeout
/// (#1466). Send without blocking instead (std's `UnixStream` write is
/// `send(MSG_NOSIGNAL)`) and wait for space with `poll` against the time left.
fn write_before_deadline(
    stream: &UnixStream,
    line: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let written = write_nonblocking_before_deadline(stream, line, deadline);
    // The reply reader relies on blocking reads with a per-read timeout.
    let restored = stream.set_nonblocking(false);
    written?;
    restored
}

fn write_nonblocking_before_deadline(
    stream: &UnixStream,
    mut pending: &[u8],
    deadline: std::time::Instant,
) -> io::Result<()> {
    while !pending.is_empty() {
        request_remaining(deadline)?;
        match (&*stream).write(pending) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "daemon write stalled",
                ))
            }
            Ok(n) => pending = &pending[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait_writable(stream, deadline)?;
            }
            Err(e) => return Err(map_connect_failure(e)),
        }
    }
    Ok(())
}

/// Wait until `stream` can take more bytes, or until `deadline`.
fn wait_writable(stream: &UnixStream, deadline: std::time::Instant) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    loop {
        let remaining = request_remaining(deadline)?;
        // Round up so the wait never ends just short of the deadline and spins.
        let millis = remaining.as_nanos().div_ceil(1_000_000);
        let timeout = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
        let mut fd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `fd` is one valid, initialized pollfd that outlives the call,
        // and the count passed is 1.
        let rc = unsafe { libc::poll(&mut fd, 1, timeout) };
        if rc > 0 {
            // Writable, or an error or hangup the next send reports.
            return Ok(());
        }
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

fn request_remaining(deadline: std::time::Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "daemon request deadline expired",
        ))
    } else {
        Ok(remaining)
    }
}

fn observation_remaining(deadline: std::time::Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "observation deadline expired",
        ))
    } else {
        Ok(remaining)
    }
}

/// Open a bounded-time connection for a protocol that keeps reading after its
/// first response line (currently the privileged diagnostic trace).
///
/// # Errors
///
/// Returns the same mapped connection/permission failures as [`request`], or a
/// socket timeout configuration failure.
pub fn connect_stream(rw_timeout: Duration) -> io::Result<UnixStream> {
    let stream =
        connect_with_timeout(&socket_path(), CONNECT_TIMEOUT).map_err(map_connect_failure)?;
    stream.set_read_timeout(Some(rw_timeout))?;
    stream.set_write_timeout(Some(rw_timeout))?;
    Ok(stream)
}

/// Read progress and answer merge decisions on the one authorized connection.
/// No automatic retry: a lost final reply must never duplicate enrollment.
///
/// # Errors
/// Returns connection, framing, timeout, cancellation or callback errors.
pub fn enrollment_session(
    req: &Request,
    cancelled: &std::sync::atomic::AtomicBool,
    event: impl FnMut(crate::EnrollmentEvent) -> io::Result<Option<bool>>,
) -> io::Result<Response> {
    enrollment_session_with_connect(req, cancelled, event, || {
        connect_stream(Duration::from_millis(100))
    })
}

fn enrollment_session_with_connect(
    req: &Request,
    cancelled: &std::sync::atomic::AtomicBool,
    mut event: impl FnMut(crate::EnrollmentEvent) -> io::Result<Option<bool>>,
    connect: impl FnOnce() -> io::Result<UnixStream>,
) -> io::Result<Response> {
    if !matches!(
        req,
        Request::EnrollmentSession { .. }
            | Request::BackendProfileMutation {
                mutation: crate::BackendProfileMutation::EnrollmentSession { .. },
                ..
            }
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected enrollment session",
        ));
    }
    check_cancellation(Some(cancelled))?;
    let stream = connect()?;
    let line = serialize_request(req)?;
    check_cancellation(Some(cancelled))?;
    (&stream).write_all(&line)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(380);
    let reader = CancellableReply {
        stream: &stream,
        cancelled,
        deadline,
    };
    let mut reader = std::io::BufReader::new(reader);
    // The scan cap is 30, with one probe/merge and occasional target updates.
    // The daemon's optional 250 ms pump can send many more observations over
    // the 380 s deadline. Once advisory delivery is capped, keep reading
    // under the existing deadline and line-size bound for progress or result.
    let mut mandatory_left = 128_u16;
    let mut advisory_left = 2048_u16;
    while mandatory_left != 0 {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "enrollment cancelled",
            ));
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "enrollment timed out",
            ));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_BYTES as usize));
        std::io::BufRead::read_until(&mut (&mut reader).take(MAX_RESPONSE_BYTES), b'\n', &mut buf)?;
        if buf.len() as u64 >= MAX_RESPONSE_BYTES || !buf.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid enrollment response size",
            ));
        }
        let response: Response = serde_json::from_slice(buf.trim_ascii())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        match response {
            Response::EnrollmentSession(progress) => {
                if matches!(progress, crate::EnrollmentEvent::Framing { .. }) {
                    if advisory_left == 0 {
                        continue;
                    }
                    advisory_left -= 1;
                } else {
                    mandatory_left -= 1;
                }
                let merge = matches!(progress, crate::EnrollmentEvent::Merge { .. });
                let answer = event(progress)?;
                if merge {
                    let accept = answer.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "merge needs a decision")
                    })?;
                    let mut line = serde_json::to_vec(&crate::EnrollmentDecision { accept })?;
                    line.push(b'\n');
                    (&stream).write_all(&line)?;
                } else if answer.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unexpected enrollment decision",
                    ));
                }
            }
            terminal => return Ok(terminal),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many enrollment events",
    ))
}

/// Whether this failure PROVES nobody is listening on the socket.
///
/// The distinction matters wherever "the daemon is not there" licenses an act
/// that would be unsafe if it were: classifying camera nodes is the case that
/// motivated this. A timeout does NOT prove absence. A daemon busy mid-capture
/// is exactly what a timed-out short poll looks like, and that is precisely
/// when it holds the video nodes, so treating a timeout as absence would open
/// the devices at the worst possible moment (#187). EACCES says the same thing
/// from the other side: the socket is there and the daemon is very likely fine,
/// this uid just may not connect.
pub fn proves_daemon_absent(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}

/// Map a connect failure to an actionable message.
///
/// Two cases, and conflating them was a real bug: a user whose uid could not
/// open the socket was told the daemon was down and sent to `systemctl status`
/// on a healthy service.
///
/// "Nobody is listening" is the #1 first-run failure (fresh package install,
/// unit disabled by distro preset policy), so name the daemon and the exact
/// command instead of a raw errno. Covers every errno that case produces across
/// kernels: ENOENT (no socket file), ECONNREFUSED (socket file, no accept),
/// ECONNRESET / EPIPE (stale socket that connects then resets on first I/O,
/// seen on newer kernels).
///
/// EACCES/EPERM means the opposite: the socket is there and the daemon is very
/// likely fine, but this uid may not connect. Say that, and do not suggest
/// `sudo` or a chmod, because both hide whatever set the mode.
fn map_connect_failure(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::NotFound
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe => io::Error::new(
            e.kind(),
            "irlumed is not running; start it with: sudo systemctl enable --now irlumed",
        ),
        io::ErrorKind::PermissionDenied => io::Error::new(
            e.kind(),
            format!(
                "not permitted to connect to irlumed at {} (EACCES); the daemon may be \
                 running fine. Check the socket permissions and, on SELinux systems, the \
                 audit log for a denial.",
                socket_path().display()
            ),
        ),
        _ => e,
    }
}

/// Serialize a request into a buffer that wipes itself on every exit path.
///
/// `SealPassword`, `ResealPassword`, `RecoverySetup` and `RecoveryRestore`
/// carry a `SecretBytes`, and serialization copies those bytes into this buffer
/// as plain JSON. Returning a wiping owner rather than wiping after the send is
/// what covers the error paths: the send is two fallible calls, and an early
/// return from either used to free this buffer with the secret still in it.
fn serialize_request(req: &Request) -> io::Result<Zeroizing<Vec<u8>>> {
    crate::secret_json::to_line(req)
}

fn request_with_timeouts(
    req: &Request,
    connect_timeout: Duration,
    rw_timeout: Duration,
) -> io::Result<Response> {
    request_with_timeouts_inner(req, connect_timeout, rw_timeout, None, None)
}

fn request_with_timeouts_inner(
    req: &Request,
    connect_timeout: Duration,
    rw_timeout: Duration,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
    observation_deadline: Option<std::time::Instant>,
) -> io::Result<Response> {
    request_with_connect(req, rw_timeout, cancelled, observation_deadline, || {
        connect_with_timeout(&socket_path(), connect_timeout).map_err(map_connect_failure)
    })
}

fn request_with_connect(
    req: &Request,
    rw_timeout: Duration,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
    observation_deadline: Option<std::time::Instant>,
    connect: impl FnOnce() -> io::Result<UnixStream>,
) -> io::Result<Response> {
    check_cancellation(cancelled)?;
    let stream = connect()?;
    stream.set_read_timeout(Some(rw_timeout))?;
    stream.set_write_timeout(Some(rw_timeout))?;

    let line = serialize_request(req)?;
    // Map send/first-read failures too, not just connect: on newer kernels
    // (7.1.4-zen, found by the self-hosted runner) a stale socket file CONNECTS
    // successfully and only resets on the first write/read, so a connect-only
    // mapping left a raw ECONNRESET. Before any bytes are exchanged, a reset or
    // broken pipe still means "nobody is really listening".
    //
    // Those two `?` are why `line` is a wiping owner rather than a plain Vec
    // wiped after the writes: either one returns early, and the buffer holding
    // the serialized password would have been freed unwiped on exactly the
    // path the comment above says happens in the field.
    check_cancellation(cancelled)?;
    if let Some(deadline) = observation_deadline {
        let mut pending = line.as_slice();
        while !pending.is_empty() {
            stream.set_write_timeout(Some(observation_remaining(deadline)?))?;
            match (&stream).write(pending) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "daemon write stalled",
                    ))
                }
                Ok(n) => pending = &pending[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_connect_failure(e)),
            }
        }
        observation_remaining(deadline)?;
    } else {
        (&stream).write_all(&line).map_err(map_connect_failure)?;
        (&stream).flush().map_err(map_connect_failure)?;
    }

    let deadline = observation_deadline.unwrap_or_else(|| std::time::Instant::now() + rw_timeout);
    read_reply(&stream, req, cancelled, deadline)
}

/// Read and decode one reply by `deadline`.
fn read_reply(
    stream: &UnixStream,
    req: &Request,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
    deadline: std::time::Instant,
) -> io::Result<Response> {
    // SO_RCVTIMEO restarts on each read. One monotonic reply deadline must
    // cover every partial read, including ordinary PAM requests. Keep the
    // existing wiping framing buffer; an unseal reply can contain a secret.
    let never_cancelled = std::sync::atomic::AtomicBool::new(false);
    let mut reader = CancellableReply {
        stream,
        cancelled: cancelled.unwrap_or(&never_cancelled),
        deadline,
    };
    let response_limit = if matches!(req, Request::ListSplitAuthorizations) {
        crate::split_wire::MAX_SPLIT_RESPONSE_BYTES
    } else {
        MAX_RESPONSE_BYTES
    };
    let buf =
        read_response_line(reader.by_ref().take(response_limit)).map_err(map_connect_failure)?;
    if buf.len() as u64 >= response_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response exceeded the size limit; refusing it",
        ));
    }
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed connection without responding",
        ));
    }
    // The response may carry an unsealed secret. `buf` wipes itself when this
    // frame ends, and by then the bytes live inside a zeroizing `SecretBytes`
    // in the parsed value.
    let response = serde_json::from_slice(buf.trim_ascii())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    reader.check()?;
    Ok(response)
}

struct CancellableReply<'a> {
    stream: &'a UnixStream,
    cancelled: &'a std::sync::atomic::AtomicBool,
    deadline: std::time::Instant,
}

fn check_cancellation(cancelled: Option<&std::sync::atomic::AtomicBool>) -> io::Result<()> {
    if cancelled.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "request cancelled",
        ));
    }
    Ok(())
}

impl CancellableReply<'_> {
    fn check(&self) -> io::Result<()> {
        check_cancellation(Some(self.cancelled))?;
        if std::time::Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "daemon reply timed out",
            ));
        }
        Ok(())
    }
}

impl Read for CancellableReply<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            // Never spend a full cancellation poll after the remaining budget.
            let remaining = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                continue;
            }
            self.stream
                .set_read_timeout(Some(remaining.min(Duration::from_millis(100))))?;
            let result = self.stream.read(buf);
            // A successful blocking read can itself finish after expiry or
            // cancellation. Do not admit those bytes merely because it succeeded.
            self.check()?;
            match result {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
    }
}

/// Read one newline-terminated response line into a buffer that wipes itself,
/// returning it with the newline still attached (like `BufRead::read_line`).
///
/// Not `BufReader::read_line`, and that is the whole point: `BufReader` keeps
/// its own 8 KiB copy of everything it has read, nothing can reach that copy to
/// wipe it, and an `UnsealPassword` response carries the user's login password
/// in cleartext JSON. Zeroizing only the caller's `String` left the secret
/// sitting in the reader's heap until the allocator handed the block out again,
/// which contradicts this module's own promise.
///
/// `src` must already be capped with [`Read::take`]; on hitting the cap this
/// returns whatever arrived, which the caller refuses on length. The buffer is
/// sized up front so no reallocation can strand a half-copy of the response in
/// a freed block. Reading past the newline is harmless and expected: one
/// response per connection, and the stream is dropped immediately after.
fn read_response_line(mut src: impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    /// One page per syscall. The real responses are a few hundred bytes; the
    /// cap only matters for a peer that is not the daemon.
    const CHUNK: usize = 4096;
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_BYTES as usize));
    let mut chunk = Zeroizing::new([0u8; CHUNK]);
    loop {
        let n = match src.read(&mut chunk[..]) {
            Ok(n) => n,
            // `read_line` swallows EINTR too; a signal during a login must not
            // read as a dead daemon.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            // EOF or the `take` cap: no newline is coming.
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            buf.truncate(i + 1);
            return Ok(buf);
        }
    }
}

/// `UnixStream::connect` has no timeout, so a stalled listener (backlog full /
/// `accept()` stuck) would hang the caller. Connect with a nonblocking socket
/// bounded by `timeout` so timed-out probes never leak detached threads or
/// descriptors.
fn connect_with_timeout(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;

    let deadline = std::time::Instant::now() + timeout;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: all-zero unused address bytes are valid for `sockaddr_un`.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid unix socket path",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;

    // SAFETY: `socket` takes constants and returns a new owned descriptor on success.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is newly created above and exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out connecting to irlumed socket",
        )
    };
    let mut backoff = Duration::from_millis(2);

    loop {
        // SAFETY: `address` contains `len` initialized bytes and `fd` stays open.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::from_ref(&address).cast(),
                len as libc::socklen_t,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EISCONN) => break,
            Some(libc::EINTR) => {
                if std::time::Instant::now() >= deadline {
                    return Err(timed_out());
                }
            }
            Some(libc::EINPROGRESS | libc::EALREADY) => {
                if wait_for_connect(&fd, deadline)? {
                    break;
                }
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(timed_out());
                }
                std::thread::sleep(remaining.min(backoff));
                backoff = (backoff * 2).min(Duration::from_millis(10));
            }
            // On Linux AF_UNIX, a full accept backlog returns EAGAIN immediately
            // on O_NONBLOCK without queuing an async connect, leaving the client
            // socket unconnected for retry until the deadline expires.
            Some(libc::EAGAIN) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(timed_out());
                }
                std::thread::sleep(remaining.min(backoff));
                backoff = (backoff * 2).min(Duration::from_millis(10));
            }
            _ => return Err(err),
        }
    }

    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Wait on `poll(POLLOUT)` + `SO_ERROR` after `EINPROGRESS`. Returns `Ok(true)`
/// when connected, `Ok(false)` on transient `EAGAIN` retry, or an error.
fn wait_for_connect(fd: &std::os::fd::OwnedFd, deadline: std::time::Instant) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;

    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out connecting to irlumed socket",
            ));
        }
        let timeout_ms = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` points to one valid `pollfd` for the duration of `poll`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out connecting to irlumed socket",
            ));
        }
        let mut so_error: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is open and `so_error`/`opt_len` match `SO_ERROR`'s `c_int` ABI.
        let gso = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                std::ptr::from_mut(&mut so_error).cast(),
                &mut opt_len,
            )
        };
        if gso != 0 {
            return Err(io::Error::last_os_error());
        }
        return match so_error {
            0 => Ok(true),
            libc::EAGAIN => Ok(false),
            code => Err(io::Error::from_raw_os_error(code)),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv;
    // The test servers still use `BufReader`: they are the peer, not the
    // client, and nothing secret crosses in that direction.
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    /// A per-test socket path in a short temp base (kept short: sun_path is 108 bytes).
    fn sock(tag: &str) -> PathBuf {
        let name = format!("il-cl-{tag}-{}.sock", std::process::id());
        let p = testenv::short_socket_base(name.len()).join(name);
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn expired_observation_deadline_does_not_connect() {
        let _guard = testenv::lock();
        let path = sock("already-expired");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let result = request_until(&Request::Ping, std::time::Instant::now());
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn observation_deadline_is_shared_by_successive_requests() {
        let _guard = testenv::lock();
        let path = sock("shared-deadline");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            for delay in [300, 600] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = String::new();
                BufReader::new(&stream).read_line(&mut request).unwrap();
                std::thread::sleep(Duration::from_millis(delay));
                let _ = stream.write_all(b"\"Pong\"\n");
            }
        });
        let deadline = std::time::Instant::now() + Duration::from_millis(800);
        assert!(matches!(
            request_until(&Request::Ping, deadline),
            Ok(Response::Pong)
        ));
        let result = request_until(&Request::Ping, deadline);
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn ordinary_reply_trickle_cannot_extend_overall_read_budget() {
        let _guard = testenv::lock();
        let path = sock("deadline-trickle");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(&stream).read_line(&mut request).unwrap();
            // Every individual pause fits the 100ms SO_RCVTIMEO, but the
            // complete valid reply exceeds the single request budget.
            for byte in b"\"Pong\"\n" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
        });
        let result = request_with_timeout(&Request::Ping, Duration::from_millis(100));
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(result, Err(ref error) if error.kind() == io::ErrorKind::TimedOut),
            "trickled reply must expire, got {result:?}"
        );
    }

    /// A request far larger than a unix stream send buffer, so the write
    /// cannot complete until the peer drains it.
    fn oversized_request() -> Request {
        Request::Authenticate {
            guidance: false,
            extended_guidance: false,
            structured_errors: false,
            brightness_boost_opt_in: false,
            user: "a".repeat(8 * 1024 * 1024),
            service: None,
            intent_confirmation: None,
        }
    }

    /// How long a test peer waits to be started or released, so a failed
    /// assertion never leaves a thread blocked for good.
    const PEER_CLEANUP: Duration = Duration::from_secs(30);

    /// The time a slow reader takes to drain the request comes out of the
    /// reply budget: the write and the read share one deadline (#1466).
    ///
    /// The peer starts its delay when the connection opens, so the write
    /// cannot finish before `DRAIN_DELAY` after it. A read budget started
    /// after the write would therefore end no sooner than
    /// `DRAIN_DELAY + BUDGET` (3.2 s). One shared deadline ends at `BUDGET`
    /// (2.0 s) plus scheduling jitter. The 2.6 s ceiling sits midway, 0.6 s
    /// from each.
    #[test]
    fn reply_budget_covers_the_write_and_the_read_together() {
        const BUDGET: Duration = Duration::from_secs(2);
        const DRAIN_DELAY: Duration = Duration::from_millis(1200);
        const CEILING: Duration = Duration::from_millis(2600);
        let request = oversized_request();
        let sent = serialize_request(&request).unwrap().len();
        let (stream, peer) = UnixStream::pair().unwrap();
        let (start, start_rx) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            start_rx.recv_timeout(PEER_CLEANUP).unwrap();
            std::thread::sleep(DRAIN_DELAY);
            let mut line = Vec::new();
            BufReader::new(&peer).read_until(b'\n', &mut line).unwrap();
            // Stay silent with the connection open.
            let _ = released.recv_timeout(PEER_CLEANUP);
            line.len()
        });
        // The peer's delay and the timer both start when the connection
        // opens, where the budget starts; serializing 8 MiB is not timed.
        let mut connected = None;
        let result = request_with_reply_budget_and_connect(&request, BUDGET, || {
            start.send(()).unwrap();
            connected = Some(std::time::Instant::now());
            Ok(stream)
        });
        let waited = connected.unwrap().elapsed();
        release.send(()).unwrap();
        assert_eq!(
            server.join().unwrap(),
            sent,
            "the whole request was written"
        );
        assert!(
            matches!(result, Err(ref e) if e.kind() == io::ErrorKind::TimedOut),
            "expected the shared deadline to expire, got {result:?}"
        );
        assert!(waited >= BUDGET, "gave up early: {waited:?}");
        assert!(
            waited < CEILING,
            "write and read had separate budgets: {waited:?}"
        );
    }

    /// A peer that drains a little at a time cannot stretch the write past
    /// the budget. A blocking send re-arms `SO_SNDTIMEO` for every buffer
    /// allocation inside one call. The peer takes at most 16 KiB per read
    /// and sleeps 20 ms after each, so draining the 8 MiB request takes at
    /// least about 10 s; the 3 s ceiling leaves 2 s over the budget.
    #[test]
    fn reply_budget_bounds_a_trickling_reader() {
        const BUDGET: Duration = Duration::from_secs(1);
        const CEILING: Duration = Duration::from_secs(3);
        let request = oversized_request();
        let sent = serialize_request(&request).unwrap().len();
        let (stream, peer) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let until = std::time::Instant::now() + PEER_CLEANUP;
            let mut chunk = vec![0u8; 16 * 1024];
            let mut drained = 0;
            while std::time::Instant::now() < until {
                match (&peer).read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            drained
        });
        let mut connected = None;
        let result = request_with_reply_budget_and_connect(&request, BUDGET, || {
            connected = Some(std::time::Instant::now());
            Ok(stream)
        });
        let waited = connected.unwrap().elapsed();
        let drained = server.join().unwrap();
        assert!(
            matches!(result, Err(ref e) if e.kind() == io::ErrorKind::TimedOut),
            "expected the shared deadline to expire, got {result:?}"
        );
        assert!(waited >= BUDGET, "gave up early: {waited:?}");
        assert!(
            waited < CEILING,
            "the write outlived the budget: {waited:?}"
        );
        assert!(drained < sent, "the write was not cut off: {drained}");
    }

    /// A peer that never reads is held to one budget, not to a write timeout
    /// that a partial write restarts. The error kind is what tells the two
    /// apart: an expired send timeout reports `WouldBlock` (EAGAIN), the
    /// shared deadline `TimedOut`. The ceiling only catches a hang.
    #[test]
    fn reply_budget_bounds_a_peer_that_never_reads() {
        const BUDGET: Duration = Duration::from_secs(1);
        const CEILING: Duration = Duration::from_secs(3);
        let request = oversized_request();
        let (stream, peer) = UnixStream::pair().unwrap();
        let mut connected = None;
        let result = request_with_reply_budget_and_connect(&request, BUDGET, || {
            connected = Some(std::time::Instant::now());
            Ok(stream)
        });
        let waited = connected.unwrap().elapsed();
        drop(peer);
        assert!(
            matches!(result, Err(ref e) if e.kind() == io::ErrorKind::TimedOut),
            "expected the shared deadline to expire, got {result:?}"
        );
        assert!(waited >= BUDGET, "gave up early: {waited:?}");
        assert!(waited < CEILING, "{waited:?}");
    }

    /// The reply budget starts after the connection opens: connect time is
    /// bounded by its own cap and never spends the reply budget. A deadline
    /// started before the 700 ms connect would expire before the reply sent
    /// 500 ms after the request.
    #[test]
    fn reply_budget_starts_after_the_connect() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(5));
        let (stream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(PEER_CLEANUP)).unwrap();
        let server = std::thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(&peer).read_line(&mut line).unwrap();
            std::thread::sleep(Duration::from_millis(500));
            let _ = peer.write_all(b"\"Pong\"\n");
            line
        });
        let result =
            request_with_reply_budget_and_connect(&Request::Ping, Duration::from_secs(1), || {
                std::thread::sleep(Duration::from_millis(700));
                Ok(stream)
            });
        assert_eq!(server.join().unwrap(), "\"Ping\"\n");
        assert!(matches!(result, Ok(Response::Pong)), "got {result:?}");
    }

    /// The public entry point connects at the socket path and holds a silent
    /// daemon to the shared budget.
    #[test]
    fn reply_budget_request_holds_a_silent_daemon_to_the_budget() {
        let _g = testenv::lock();
        let path = sock("budget");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let (release, released) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(PEER_CLEANUP)).unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let _ = released.recv_timeout(PEER_CLEANUP);
            line
        });
        let started = std::time::Instant::now();
        let err =
            request_with_reply_budget(&Request::Ping, Duration::from_millis(400)).unwrap_err();
        let waited = started.elapsed();
        std::env::remove_var("IRLUME_SOCKET");
        release.send(()).unwrap();
        assert_eq!(server.join().unwrap(), "\"Ping\"\n");
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(waited >= Duration::from_millis(400), "{waited:?}");
        assert!(waited < Duration::from_secs(2), "{waited:?}");
    }

    /// A zero budget, or one too large to add to the clock, is refused
    /// without a panic and before any connection is made.
    #[test]
    fn unusable_reply_budgets_are_refused_before_connecting() {
        let _g = testenv::lock();
        let path = sock("bad-budget");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let results = [Duration::ZERO, Duration::MAX]
            .map(|budget| request_with_reply_budget(&Request::Ping, budget));
        std::env::remove_var("IRLUME_SOCKET");
        let accepted = listener.accept();
        let _ = std::fs::remove_file(&path);
        for result in results {
            assert!(
                matches!(result, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput),
                "got {result:?}"
            );
        }
        assert_eq!(accepted.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn cancellation_during_connect_writes_no_request_bytes() {
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let (stream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let result = request_with_connect(
            &Request::Enroll {
                user: "alice".into(),
                profile: Some("main".into()),
                scans: Some(1),
                reset: false,
            },
            Duration::from_secs(1),
            Some(&cancelled),
            None,
            || {
                cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(stream)
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            peer.read(&mut [0u8; 1]).unwrap(),
            0,
            "cancelled request wrote bytes"
        );
    }

    #[test]
    fn enrollment_cancellation_during_connect_writes_no_request_bytes() {
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let (stream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let result = enrollment_session_with_connect(
            &Request::EnrollmentSession {
                user: "alice".into(),
                profile: Some("main".into()),
                scans: 1,
                improve: false,
                viewfinder: false,
            },
            &cancelled,
            |_| panic!("cancelled request emitted an event"),
            || {
                cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(stream)
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            peer.read(&mut [0u8; 1]).unwrap(),
            0,
            "cancelled session wrote bytes"
        );
    }

    #[test]
    fn cancelled_enrollment_requests_do_not_connect() {
        let _guard = testenv::lock();
        let path = sock("cancelled-dispatch");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let cancelled = std::sync::atomic::AtomicBool::new(true);
        let requests = [
            Request::Enroll {
                user: "alice".into(),
                profile: Some("main".into()),
                scans: Some(1),
                reset: false,
            },
            Request::AddScan {
                user: "alice".into(),
                profile: "main".into(),
                scans: None,
                report_enrollment: true,
            },
            Request::RefreshScan {
                user: "alice".into(),
                profile: "main".into(),
                scans: Some(3),
                report_enrollment: true,
            },
            Request::EnrollmentSession {
                user: "alice".into(),
                profile: Some("main".into()),
                scans: 1,
                improve: false,
                viewfinder: false,
            },
        ];
        let results: Vec<_> = requests
            .iter()
            .map(|request| {
                let result = if matches!(request, Request::EnrollmentSession { .. }) {
                    enrollment_session(request, &cancelled, |_| {
                        panic!("cancelled request emitted an event")
                    })
                } else {
                    request_cancellable(request, Duration::from_secs(1), &cancelled)
                };
                (result, listener.accept())
            })
            .collect();
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        for (result, connection) in results {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            assert!(
                matches!(connection, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
                "an already-cancelled enrollment connected to the daemon"
            );
        }
    }

    #[test]
    fn enrollment_cancellation_wins_over_already_buffered_success() {
        let _g = testenv::lock();
        let path = sock("enrollment-cancel");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream
                .write_all(b"{\"EnrollmentSession\":\"Started\"}\n{\"Ok\":\"finished\"}\n")
                .unwrap();
        });
        let stop = std::sync::atomic::AtomicBool::new(false);
        let result = enrollment_session(
            &Request::EnrollmentSession {
                user: "alice".into(),
                profile: None,
                scans: 10,
                improve: false,
                viewfinder: false,
            },
            &stop,
            |_| {
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(None)
            },
        );
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        assert!(
            matches!(result,Err(ref e) if e.kind()==io::ErrorKind::ConnectionAborted),
            "{result:?}"
        );
    }

    #[test]
    fn enrollment_framing_does_not_consume_the_progress_budget() {
        const ADVISORIES: usize = 2_100;
        let (device, peer) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || -> io::Result<()> {
            let mut stream = BufReader::new(peer);
            let mut line = String::new();
            stream.read_line(&mut line)?;
            let mut peer = stream.into_inner();
            peer.write_all(b"{\"EnrollmentSession\":\"Started\"}\n")?;
            for _ in 0..ADVISORIES {
                peer.write_all(b"{\"EnrollmentSession\":{\"Framing\":{\"position\":null,\"sampled_mono_ms\":0}}}\n")?;
            }
            peer.write_all(b"{\"EnrollmentSession\":{\"Progress\":{\"captured\":3,\"target\":3}}}\n{\"Ok\":\"finished\"}\n")
        });
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut framing = 0;
        let mut progress = 0;
        let result = enrollment_session_with_connect(
            &Request::EnrollmentSession {
                user: "alice".into(),
                profile: None,
                scans: 3,
                improve: false,
                viewfinder: true,
            },
            &stop,
            |event| {
                match event {
                    crate::EnrollmentEvent::Framing { .. } => framing += 1,
                    crate::EnrollmentEvent::Progress { captured, .. } => progress = captured,
                    _ => {}
                }
                Ok(None)
            },
            || Ok(device),
        );
        let server_result = server.join().unwrap();
        assert!(
            matches!(result, Ok(Response::Ok(ref message)) if message == "finished"),
            "{result:?}"
        );
        server_result.unwrap();
        assert_eq!((framing, progress), (2048, 3));
    }

    #[test]
    fn enrollment_stream_preserves_coalesced_events_and_scopes_the_decision() {
        let _g = testenv::lock();
        let path = sock("enrollment-stream");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(matches!(
                serde_json::from_str::<Request>(&line).unwrap(),
                Request::EnrollmentSession {
                    scans: 10,
                    improve: false,
                    ..
                }
            ));
            let frames = [
                Response::EnrollmentSession(crate::EnrollmentEvent::Started),
                Response::EnrollmentSession(crate::EnrollmentEvent::Progress {
                    captured: 1,
                    target: 10,
                }),
                Response::EnrollmentSession(crate::EnrollmentEvent::Merge {
                    profile: "Existing".into(),
                    remaining: 9,
                }),
            ];
            let payload = frames
                .iter()
                .map(|v| serde_json::to_string(v).unwrap() + "\n")
                .collect::<String>();
            (&stream).write_all(payload.as_bytes()).unwrap();
            line.clear();
            let received = reader.read_line(&mut line);
            if received.is_err() {
                return false;
            }
            let decision: crate::EnrollmentDecision = serde_json::from_str(&line).unwrap();
            (&stream).write_all(b"{\"Ok\":\"finished\"}\n").unwrap();
            decision.accept
        });
        let stop = std::sync::atomic::AtomicBool::new(false);
        let mut progress = Vec::new();
        let result = enrollment_session(
            &Request::EnrollmentSession {
                user: "alice".into(),
                profile: None,
                scans: 10,
                improve: false,
                viewfinder: false,
            },
            &stop,
            |event| {
                match event {
                    crate::EnrollmentEvent::Started | crate::EnrollmentEvent::Framing { .. } => {}
                    crate::EnrollmentEvent::Progress { captured, target } => {
                        progress.push((captured, target))
                    }
                    crate::EnrollmentEvent::Merge { profile, remaining } => {
                        assert_eq!(profile, "Existing");
                        assert_eq!(remaining, 9);
                        return Ok(Some(true));
                    }
                }
                Ok(None)
            },
        );
        let accepted = server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        assert!(
            matches!(result, Ok(Response::Ok(ref s)) if s == "finished"),
            "{result:?}"
        );
        assert_eq!(progress, vec![(1, 10)]);
        assert!(accepted);
    }

    #[test]
    fn position_viewfinder_connect_uses_the_existing_handshake() {
        let _g = testenv::lock();
        let path = sock("viewfinder");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(b"\"PositionSessionStarted\"\n").unwrap();
            line
        });
        let connected = PositionSession::connect_with_viewfinder(
            "alice",
            &std::sync::atomic::AtomicBool::new(false),
        );
        let received = server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        std::fs::remove_file(path).unwrap();
        assert!(connected.unwrap().is_some());
        assert_eq!(
            received,
            "{\"PositionSession\":{\"user\":\"alice\",\"viewfinder\":true}}\n"
        );
    }

    #[test]
    fn socket_path_honours_the_env_override() {
        let _g = testenv::lock();
        std::env::remove_var("IRLUME_SOCKET");
        assert_eq!(socket_path(), PathBuf::from(SOCKET_PATH));
        std::env::set_var("IRLUME_SOCKET", "/tmp/x.sock");
        assert_eq!(socket_path(), PathBuf::from("/tmp/x.sock"));
        std::env::remove_var("IRLUME_SOCKET");
    }

    #[test]
    fn request_round_trips_against_a_real_socket_server() {
        let _g = testenv::lock();
        let path = sock("rt");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            // The wire format is one newline-terminated JSON request.
            assert!(line.ends_with('\n'), "request must be newline-terminated");
            let req: Request = serde_json::from_str(line.trim()).unwrap();
            match req {
                Request::ListProfiles { user, .. } => assert_eq!(user, "alice"),
                other => panic!("server expected ListProfiles, got {other:?}"),
            }
            let reply = Response::Profiles(vec!["Face Profile 1".into()]);
            let mut out = serde_json::to_vec(&reply).unwrap();
            out.push(b'\n');
            (&stream).write_all(&out).unwrap();
        });

        let resp = request(&Request::ListProfiles {
            user: "alice".into(),
            structured_errors: false,
            handles: false,
            report_backend_generation: false,
        })
        .expect("round trip");
        match resp {
            Response::Profiles(p) => assert_eq!(p, vec!["Face Profile 1".to_string()]),
            other => panic!("expected Profiles, got {other:?}"),
        }
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_daemon_error_names_the_service_and_the_fix() {
        let _g = testenv::lock();
        // Nothing at the path at all: ENOENT.
        let path = sock("gone");
        std::env::set_var("IRLUME_SOCKET", &path);
        let err = request(&Request::Ping).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains(
                "irlumed is not running; start it with: sudo systemctl enable --now irlumed"
            ),
            "got: {err}"
        );
        // A stale socket file nobody listens on: ECONNREFUSED on most kernels;
        // on newer kernels (7.1.4-zen observed) connect() succeeds and the
        // first write/read resets (ECONNRESET) or breaks the pipe (EPIPE). All
        // must yield the same actionable guidance, whichever the kernel picks.
        let stale = sock("stale");
        drop(UnixListener::bind(&stale).unwrap()); // bind then close: file remains
        std::env::set_var("IRLUME_SOCKET", &stale);
        let err = request(&Request::Ping).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ),
            "stale socket must read as nobody-listening, got: {:?}",
            err.kind()
        );
        assert!(
            err.to_string().contains("irlumed is not running"),
            "got: {err}"
        );
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&stale);
    }

    #[test]
    fn server_closing_without_a_reply_is_unexpected_eof() {
        let _g = testenv::lock();
        let path = sock("eof");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            // Drop without answering.
        });
        let err = request(&Request::Ping).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            err.to_string()
                .contains("daemon closed connection without responding"),
            "got: {err}"
        );
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_closed_connection_returns_before_the_read_budget() {
        let _g = testenv::lock();
        let path = sock("closed");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            // Drop without answering: the client reads EOF.
        });
        let started = std::time::Instant::now();
        let err = request_with_timeout(&Request::Ping, Duration::from_secs(25)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(started.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_reset_connection_returns_before_the_read_budget() {
        let _g = testenv::lock();
        let path = sock("reset");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Wait until the request bytes are queued, then close without
            // reading them: Linux resets the peer of a Unix stream closed
            // with unread data.
            let _ = (&stream).read(&mut [0u8; 1]);
        });
        let started = std::time::Instant::now();
        let err = request_with_timeout(&Request::Ping, Duration::from_secs(25)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(started.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_stopped_socket_refuses_at_once() {
        let _g = testenv::lock();
        let path = sock("stopped");
        drop(UnixListener::bind(&path).unwrap()); // bind then close: file remains
        std::env::set_var("IRLUME_SOCKET", &path);
        let started = std::time::Instant::now();
        let err = request_with_timeout(&Request::Ping, Duration::from_secs(25)).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ),
            "got: {:?}",
            err.kind()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_silent_daemon_is_held_exactly_to_the_read_budget() {
        let _g = testenv::lock();
        let path = sock("silent");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let (release, released) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            // Stay silent, holding the connection open, until released.
            let _ = released.recv();
        });
        let started = std::time::Instant::now();
        let err = request_with_timeout(&Request::Ping, Duration::from_millis(400)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(started.elapsed() < Duration::from_secs(2));
        release.send(()).unwrap();
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    /// A `Read` that hands back one scripted answer per call, so the reader's
    /// loop can be driven through short reads and EINTR without a socket.
    struct Scripted(std::vec::IntoIter<io::Result<Vec<u8>>>);

    impl Read for Scripted {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.0.next() {
                Some(Ok(bytes)) => {
                    let n = bytes.len().min(out.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
    }

    fn scripted(steps: Vec<io::Result<Vec<u8>>>) -> Scripted {
        Scripted(steps.into_iter())
    }

    #[test]
    fn the_response_line_stops_at_the_first_newline_and_keeps_it() {
        // `read_line`'s contract, which the callers' length check depends on:
        // the newline counts toward the length, and nothing the peer sends
        // after it becomes part of the response.
        let line = read_response_line(scripted(vec![Ok(b"{\"Ok\":\"hi\"}\nJUNK".to_vec())]))
            .expect("a complete line");
        assert_eq!(&line[..], b"{\"Ok\":\"hi\"}\n");
    }

    #[test]
    fn a_dribbled_response_is_reassembled_across_reads() {
        // A peer that sends a byte at a time is the case `BufReader` used to
        // handle; the loop must keep reading until the newline arrives.
        let steps = b"{\"Ok\":\"hi\"}\n"
            .iter()
            .map(|b| Ok(vec![*b]))
            .collect::<Vec<_>>();
        let line = read_response_line(scripted(steps)).expect("a complete line");
        assert_eq!(&line[..], b"{\"Ok\":\"hi\"}\n");
    }

    #[test]
    fn an_interrupted_read_is_retried_rather_than_reported_as_a_dead_daemon() {
        // EINTR maps to ECONNRESET-shaped advice through `map_connect_failure`
        // at the call site, so swallowing it here is what stops a signal during
        // a login from printing "irlumed is not running".
        let line = read_response_line(scripted(vec![
            Err(io::Error::new(io::ErrorKind::Interrupted, "signal")),
            Ok(b"{\"Ok\":\"hi\"}\n".to_vec()),
        ]))
        .expect("EINTR must not end the read");
        assert_eq!(&line[..], b"{\"Ok\":\"hi\"}\n");
    }

    #[test]
    fn a_read_error_that_is_not_eintr_propagates() {
        let err = read_response_line(scripted(vec![Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "peer went away",
        ))]))
        .expect_err("a reset must not read as a response");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn a_truncated_response_comes_back_whole_for_the_caller_to_judge() {
        // EOF with no newline is not an error here: the caller distinguishes
        // "nothing at all" (UnexpectedEof) from "some bytes, no newline", and
        // it can only do that if it receives the bytes.
        let empty = read_response_line(scripted(vec![])).expect("EOF is not an error");
        assert!(empty.is_empty());
        let partial = read_response_line(scripted(vec![Ok(b"{\"Ok\"".to_vec())]))
            .expect("EOF is not an error");
        assert_eq!(&partial[..], b"{\"Ok\"");
    }

    #[test]
    fn an_oversized_reply_is_refused_by_length_not_read_forever() {
        let _g = testenv::lock();
        for (request, limit) in [
            (Request::Ping, 64 * 1024),
            (Request::ListSplitAuthorizations, 1024 * 1024),
        ] {
            let path = sock("huge");
            let listener = UnixListener::bind(&path).unwrap();
            std::env::set_var("IRLUME_SOCKET", &path);
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                let _ = BufReader::new(&stream).read_line(&mut line);
                // No newline anywhere, more than the cap: the shape a peer that is
                // not the daemon uses to make a client read without end.
                let flood = vec![b'x'; limit * 2];
                let _ = (&stream).write_all(&flood);
            });
            let err = request_with_timeout(&request, Duration::from_secs(5))
                .expect_err("an unbounded reply must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                err.to_string().contains("response exceeded the size limit"),
                "got: {err}"
            );
            let _ = server.join();
            std::env::remove_var("IRLUME_SOCKET");
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn garbage_reply_is_invalid_data_not_a_panic() {
        let _g = testenv::lock();
        let path = sock("bad");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            (&stream).write_all(b"i am not json\n").unwrap();
        });
        let err = request_with_timeout(&Request::Ping, Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
        std::env::remove_var("IRLUME_SOCKET");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn silent_server_times_out_within_the_poll_budget() {
        let _g = testenv::lock();
        let path = sock("silent");
        let listener = UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Read the request, then answer nothing and hold the connection
            // open until the client gives up and drops its end (read -> 0).
            let mut buf = [0u8; 4096];
            while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        });
        let t = std::time::Instant::now();
        let err = request_poll(&Request::Ping).unwrap_err();
        let waited = t.elapsed();
        // SO_RCVTIMEO expiry surfaces as WouldBlock (EAGAIN) on Linux.
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "expected a timeout kind, got {err:?}"
        );
        // It must have waited (at least) the 1500ms poll read budget, i.e. the
        // failure came from the deadline, not an instant error.
        assert!(
            waited >= Duration::from_millis(1400),
            "gave up too early: {waited:?}"
        );
        std::env::remove_var("IRLUME_SOCKET");
        drop(_g); // release the env lock before the blocking join cleanup
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();
    }

    #[test]
    fn stalled_listener_hits_the_bounded_connect_timeout() {
        let _g = testenv::lock();
        let path = sock("backlog");
        // A listener that never accepts, with the smallest backlog Linux
        // allows, so queued fillers exhaust it and further connects BLOCK
        // (the exact hang connect_with_timeout exists to bound).
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_os_str().as_encoded_bytes();
        assert!(bytes.len() < addr.sun_path.len());
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
        // SAFETY: addr is a properly initialized sockaddr_un for `len` bytes.
        let rc = unsafe {
            libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                len as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "bind: {}", io::Error::last_os_error());
        // SAFETY: `fd` is the socket created above and bound on the line before
        // this one, and it stays open for the rest of this function.
        assert_eq!(unsafe { libc::listen(fd, 0) }, 0);

        // Saturate the accept queue. The fillers that no longer fit block in
        // their own threads (detached; they die with the process).
        for _ in 0..4 {
            let p = path.clone();
            std::thread::spawn(move || {
                let _stream = UnixStream::connect(&p);
                std::thread::sleep(Duration::from_secs(30));
            });
        }
        std::thread::sleep(Duration::from_millis(200)); // let the fillers queue up
        std::env::set_var("IRLUME_SOCKET", &path);
        let err = request_poll(&Request::Ping).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            err.to_string().contains("timed out connecting"),
            "got: {err}"
        );
        std::env::remove_var("IRLUME_SOCKET");
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::close(fd)
        };
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn repeated_connect_timeouts_do_not_leak_threads_or_fds() {
        let _g = testenv::lock();
        let path = sock("no-leak");
        // SAFETY: creating an AF_UNIX stream socket with constant flags.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        // SAFETY: zeroed sockaddr_un is valid.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_os_str().as_encoded_bytes();
        assert!(bytes.len() < addr.sun_path.len());
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        // SAFETY: addr is initialized for `len` bytes and fd is open.
        let bind_rc =
            unsafe { libc::bind(fd, std::ptr::from_ref(&addr).cast(), len as libc::socklen_t) };
        assert_eq!(bind_rc, 0);
        // SAFETY: fd is bound and open.
        let listen_rc = unsafe { libc::listen(fd, 1) };
        assert_eq!(listen_rc, 0);

        // Fill the backlog synchronously with nonblocking sockets kept alive here.
        let mut fillers = Vec::new();
        for _ in 0..8 {
            match connect_with_timeout(&path, Duration::from_millis(5)) {
                Ok(s) => fillers.push(s),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => panic!("unexpected filler connect error: {e}"),
            }
        }
        assert!(
            connect_with_timeout(&path, Duration::from_millis(5))
                .expect_err("backlog should be saturated")
                .kind()
                == io::ErrorKind::TimedOut
        );

        // Count only socket descriptors and process threads across 64 timed-out connects
        // so unrelated files opened concurrently by other unit tests or llvm-cov cannot
        // flake the assertion, while a real per-timeout socket/thread leak adds +64.
        let open_sockets = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter(|entry| {
                    std::fs::read_link(entry.path())
                        .ok()
                        .and_then(|target| target.into_os_string().into_string().ok())
                        .is_some_and(|s| s.starts_with("socket:["))
                })
                .count()
        };
        let thread_count = || -> usize {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("Threads:"))
                .and_then(|rest| rest.trim().parse().ok())
                .unwrap()
        };
        let sockets_before = open_sockets();
        let threads_before = thread_count();
        for _ in 0..64 {
            let err = connect_with_timeout(&path, Duration::from_millis(2)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
        let sockets_after = open_sockets();
        let threads_after = thread_count();
        assert!(
            sockets_after < sockets_before + 32,
            "timed-out connects leaked sockets: before={sockets_before}, after={sockets_after}"
        );
        assert!(
            threads_after < threads_before + 32,
            "timed-out connects leaked threads: before={threads_before}, after={threads_after}"
        );

        // Accepting one queued connection unblocks a subsequent connect before its deadline.
        let path_for_accept = path.clone();
        let accept_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            // SAFETY: fd stays open until accept_thread joins.
            let accepted = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            let _ = path_for_accept;
            if accepted >= 0 {
                // SAFETY: accepted is a new fd returned by accept().
                unsafe { libc::close(accepted) };
            }
        });
        let connected = connect_with_timeout(&path, Duration::from_millis(400))
            .expect("connect should succeed once backlog drains");
        drop(connected);
        accept_thread.join().unwrap();
        drop(fillers);
        // SAFETY: fd is owned exclusively by this test and no thread uses it anymore.
        unsafe { libc::close(fd) };
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn request_before_deadline_enforces_shared_deadline_across_connect_write_and_read() {
        let _env = crate::testenv::lock();
        let dir = crate::testenv::short_socket_dir("req-dl", "missing.sock".len());
        let missing = dir.path().join("missing.sock");
        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &missing);

        // 1. An already-expired deadline must return TimedOut without attempting
        // to connect (otherwise connecting to `missing` would return NotFound).
        let expired = std::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(std::time::Instant::now);
        let err = request_before_deadline(&Request::Ping, expired).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // 2. A healthy listener replying before the deadline succeeds.
        let sock = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::env::set_var("IRLUME_SOCKET", &sock);
        let fast_server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line).unwrap();
            let reply = serde_json::to_string(&Response::Pong).unwrap();
            conn.write_all(reply.as_bytes()).unwrap();
            conn.write_all(b"\n").unwrap();
            listener
        });
        let resp = request_before_deadline(
            &Request::Ping,
            std::time::Instant::now() + Duration::from_secs(2),
        )
        .expect("fast reply before deadline must succeed");
        assert!(matches!(resp, Response::Pong));
        let listener = fast_server.join().unwrap();

        // 3. A slow-replying peer that drip-feeds partial bytes past the shared
        // deadline must fail with TimedOut promptly near the deadline.
        let slow_server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&conn).read_line(&mut line);
            // Send a partial JSON byte every 35ms without completing the newline.
            for _ in 0..10 {
                if conn.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
        });
        let started = std::time::Instant::now();
        let err = request_before_deadline(&Request::Ping, started + Duration::from_millis(120))
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(1),
            "shared deadline must bound slow partial reads, elapsed={elapsed:?}"
        );
        slow_server.join().unwrap();

        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
    }

    #[test]
    fn eacces_does_not_claim_the_daemon_is_down() {
        // Regression: a mode-restricted socket made every unprivileged client
        // report "irlumed is not running" and point the user at `systemctl
        // status` for a healthy service. EACCES means the opposite.
        let denied = io::Error::from_raw_os_error(libc::EACCES);
        let mapped = map_connect_failure(denied);
        assert_eq!(mapped.kind(), io::ErrorKind::PermissionDenied);
        let text = mapped.to_string();
        assert!(text.contains("not permitted to connect"), "got: {text}");
        assert!(text.contains("EACCES"), "got: {text}");
        // Must not tell the user to start a running daemon, and must not
        // prescribe sudo or a chmod: both hide whatever set the mode.
        assert!(!text.contains("is not running"), "got: {text}");
        assert!(!text.contains("systemctl enable"), "got: {text}");
        assert!(!text.contains("chmod"), "got: {text}");

        // The no-listener errnos keep their actionable start-the-daemon message.
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            let mapped = map_connect_failure(io::Error::new(kind, "x"));
            assert!(
                mapped.to_string().contains("irlumed is not running"),
                "{kind:?} lost its message"
            );
        }
    }

    #[test]
    fn a_serialized_request_is_owned_by_a_wiping_buffer() {
        // The send is two fallible calls, and `?` on either skips anything
        // written after them, so wiping the buffer after the flush left the
        // secret on the heap on exactly the reset/broken-pipe path this file
        // documents as happening in the field. The wipe therefore has to ride
        // on the type, and the type is what gets pinned: heap hygiene is not
        // observable at runtime, so this stops compiling rather than failing.
        fn accepts_only_a_wiping_serializer(_: fn(&Request) -> io::Result<Zeroizing<Vec<u8>>>) {}
        accepts_only_a_wiping_serializer(serialize_request);

        // The buffer still has to be the wire format the daemon parses: one
        // JSON object, newline-terminated.
        let line = serialize_request(&Request::Ping).expect("Ping serializes");
        assert!(line.ends_with(b"\n"), "requests are newline-terminated");
        assert!(
            serde_json::from_slice::<Request>(&line[..line.len() - 1]).is_ok(),
            "the wiping buffer still carries parseable JSON"
        );
        assert_eq!(line.capacity(), line.len(), "exact-size reservation");

        let secret_req = Request::RecoverySetup {
            user: "alice".into(),
            passphrase: crate::SecretBytes::new(b"synthetic passphrase".to_vec()),
        };
        let secret_line = serialize_request(&secret_req).expect("secret request serializes");
        assert_eq!(
            secret_line.capacity(),
            secret_line.len(),
            "secret-bearing request serializes without reallocation"
        );
    }

    fn salt_helper_script() -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path =
            std::env::temp_dir().join(format!("irlume-wallet-salt-helper-{}", std::process::id()));
        std::fs::write(
            &path,
            r#"#!/bin/sh
test "$1" = --read-salt && test "$#" -eq 2 || exit 9
case "$2" in
  present) printf '%056d' 0 ;;
  absent) exit 3 ;;
  denied) exit 1 ;;
  partial) printf x; exit 1 ;;
  oversized) printf '%057d' 0 ;;
  envcheck) test -z "$IRLUME_WALLET_LEAK" && printf '%056d' 0 ;;
  stalled) printf '%s\n' "$$" > "$0.pid"; exec /usr/bin/sleep 30 ;;
  *) exit 9 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn wallet_salt_helper_contract_is_bounded_and_unambiguous() {
        let _guard = testenv::lock();
        let helper = salt_helper_script();
        std::env::set_var("IRLUME_KWALLET_INIT", &helper);

        let salt = read_wallet_salt_with_timeout("present", Duration::from_secs(2))
            .unwrap()
            .expect("present salt");
        assert_eq!(salt.expose(), &[b'0'; crate::kwallet_wire::SALT_LEN]);
        std::env::set_var("IRLUME_WALLET_LEAK", "must-not-reach-helper");
        assert!(
            read_wallet_salt_with_timeout("envcheck", Duration::from_secs(2))
                .unwrap()
                .is_some()
        );
        std::env::remove_var("IRLUME_WALLET_LEAK");
        assert!(
            read_wallet_salt_with_timeout("absent", Duration::from_secs(2))
                .unwrap()
                .is_none()
        );
        for user in ["denied", "partial", "oversized"] {
            let error = read_wallet_salt_with_timeout(user, Duration::from_secs(2))
                .expect_err("only clean exit 3 with zero output means absent");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!error.to_string().contains(user));
        }
        let started = std::time::Instant::now();
        let error = read_wallet_salt_with_timeout("stalled", Duration::from_millis(150))
            .expect_err("stalled helper must be killed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        let pid: u32 = std::fs::read_to_string(helper.with_extension("pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "ordinary timeout child must be killed and reaped"
        );

        std::env::remove_var("IRLUME_KWALLET_INIT");
        std::fs::remove_file(helper.with_extension("pid")).unwrap();
        std::fs::remove_file(helper).unwrap();
    }

    #[test]
    fn wallet_salt_result_is_not_accepted_after_the_deadline() {
        let _guard = testenv::lock();
        let helper = salt_helper_script();
        std::env::set_var("IRLUME_KWALLET_INIT", &helper);
        let expired = std::rc::Rc::new(std::cell::Cell::new(false));
        let mark_expired = std::rc::Rc::clone(&expired);
        let clock_expired = std::rc::Rc::clone(&expired);
        let start = std::time::Instant::now();
        let error = read_wallet_salt_with_timeout_and_clock(
            "present",
            Duration::from_millis(10),
            |received_bytes| {
                if received_bytes {
                    mark_expired.set(true);
                }
            },
            || {
                if clock_expired.get() {
                    start + Duration::from_millis(50)
                } else {
                    start
                }
            },
        )
        .expect_err("a complete helper result arriving after the budget must be refused");
        assert!(
            expired.get(),
            "the seam must expire only after reading bytes"
        );
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        std::env::remove_var("IRLUME_KWALLET_INIT");
        std::fs::remove_file(helper).unwrap();
    }

    #[test]
    fn kill_bounded_terminates_and_reaps_child_within_timeout() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec sleep 30"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let started = std::time::Instant::now();
        let fallback = bounded_reap_deadline(started, Duration::MAX)
            .expect("Duration::MAX falls back to finite 60 s deadline");
        assert_eq!(fallback.duration_since(started), Duration::from_secs(60));
        kill_bounded(&mut child, Duration::MAX);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "killed child must be reaped"
        );
    }

    #[test]
    fn kill_bounded_skips_kill_for_already_exited_and_echild_processes() {
        // 1. Already-exited (zombie, unreaped) child: `try_wait` reaps it with
        //    exit 0 and skips `kill()`.
        let mut zombie = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn zombie child");
        let zombie_stat = format!("/proc/{}/stat", zombie.id());
        let zombie_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < zombie_deadline {
            if std::fs::read_to_string(&zombie_stat)
                .ok()
                .and_then(|s| {
                    s.rsplit_once(')')
                        .map(|(_, rest)| rest.trim().starts_with('Z'))
                })
                .unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        kill_bounded(&mut zombie, Duration::from_secs(5));
        let status = zombie
            .try_wait()
            .expect("cached exit status after reap")
            .expect("zombie was reaped");
        assert!(status.success(), "zombie should keep exit 0, got {status}");

        // 2. Already-reaped Child (cached status in std): returns immediately.
        let mut waited = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn true child");
        assert!(waited.wait().expect("wait").success());
        let started = std::time::Instant::now();
        kill_bounded(&mut waited, Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_millis(500));

        // 3. Externally reaped PID (ECHILD): `try_wait` errors before `kill`,
        //    so `kill_bounded` returns immediately without signalling the PID.
        let mut external = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn externally reaped child");
        let pid = i32::try_from(external.id()).expect("pid fits i32");
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: `pid` is our own live/zombie direct child and `status` is valid writable storage.
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            assert_eq!(rc, pid, "external waitpid must reap child");
            break;
        }
        assert_eq!(
            external.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        let started = std::time::Instant::now();
        kill_bounded(&mut external, Duration::from_secs(5));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "ECHILD must return immediately without spinning"
        );
    }

    #[test]
    fn derive_kwallet_key_matches_independent_vector_and_validates_salt() {
        let salt: Vec<u8> = (0..crate::kwallet_wire::SALT_LEN as u8).collect();
        let key = derive_kwallet_key(b"kw-orig-pass-5518", &salt).expect("derive");
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f96e0dc4f5b8558f05adbad5ecb040b9cc16573cd2395e0162f0e2597ee3946c\
             e596adeff3a0956bd442250e7149e1cec92269cf93057462"
        );
        // Exercise the key-hashing branch when secret length exceeds SHA-512 block size (128).
        let long_secret = vec![b'k'; 200];
        let long_key = derive_kwallet_key(&long_secret, &salt).expect("derive long secret");
        assert_eq!(long_key.len(), crate::kwallet_wire::KEY_LEN);
        assert_ne!(&*long_key, &*key);

        assert!(derive_kwallet_key(b"pw", &[0u8; crate::kwallet_wire::SALT_LEN - 1]).is_err());
        assert!(derive_kwallet_key(b"pw", &[0u8; crate::kwallet_wire::SALT_LEN + 1]).is_err());
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    #[test]
    fn cancellation_interrupts_a_partial_reply_without_waiting_for_newline() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        writer.write_all(b"{\"unfinished\":").unwrap();
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                cancelled.store(true, Ordering::Relaxed);
            });
            let result = read_response_line(
                CancellableReply {
                    stream: &reader,
                    cancelled: &cancelled,
                    deadline: Instant::now() + Duration::from_secs(2),
                }
                .take(MAX_RESPONSE_BYTES),
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        });
    }

    #[test]
    fn cancellable_reply_decodes_complete_lines_and_enforces_overall_deadline() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        let cancelled = AtomicBool::new(false);
        writer.write_all(b"\"Pong\"\n").unwrap();
        let result = read_response_line(
            CancellableReply {
                stream: &reader,
                cancelled: &cancelled,
                deadline: Instant::now() + Duration::from_secs(2),
            }
            .take(MAX_RESPONSE_BYTES),
        )
        .unwrap();
        assert_eq!(&*result, b"\"Pong\"\n");
        let expired = read_response_line(
            CancellableReply {
                stream: &reader,
                cancelled: &cancelled,
                deadline: Instant::now(),
            }
            .take(MAX_RESPONSE_BYTES),
        );
        assert_eq!(expired.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn observe_settings_uses_daemon_and_falls_back_on_older_or_unavailable_daemon() {
        let daemon_snap = crate::SettingsSnapshot {
            schema_version: crate::SETTINGS_SNAPSHOT_SCHEMA,
            file_state: crate::SettingsFileState::Readable,
            settings: vec![],
        };
        let (got, origin) =
            observe_settings_with(|| Ok(Response::SettingsStatus(daemon_snap.clone())));
        assert_eq!(origin, SettingsOrigin::Daemon);
        assert_eq!(got, daemon_snap);

        let _g = crate::testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-client-settings-fb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var_os("IRLUME_CONFIG_DIR");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let (got_old, origin_old) =
            observe_settings_with(|| Ok(Response::Error("bad request".into())));
        assert_eq!(origin_old, SettingsOrigin::LocalOlderDaemon);
        assert_eq!(got_old.settings.len(), crate::ALL_SETTINGS.len());

        let (got_err, origin_err) = observe_settings_with(|| {
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "not running",
            ))
        });
        assert_eq!(origin_err, SettingsOrigin::LocalDaemonUnavailable);
        assert_eq!(got_err.settings.len(), crate::ALL_SETTINGS.len());

        match prev {
            Some(v) => std::env::set_var("IRLUME_CONFIG_DIR", v),
            None => std::env::remove_var("IRLUME_CONFIG_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_wait_eintr_retries_interrupted_and_preserves_other_errors() {
        let mut attempts = 0usize;
        let status = try_wait_eintr_with(|| {
            attempts += 1;
            if attempts <= 3 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(Some(42u32))
            }
        })
        .expect("EINTR must be retried until wait returns a status");
        assert_eq!(status, Some(42));
        assert_eq!(attempts, 4);

        let mut none_attempts = 0usize;
        let running: Option<u32> = try_wait_eintr_with(|| {
            none_attempts += 1;
            if none_attempts == 1 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(None)
            }
        })
        .expect("EINTR before Ok(None) must retry cleanly");
        assert_eq!(running, None);
        assert_eq!(none_attempts, 2);

        let err = try_wait_eintr_with::<u32>(|| Err(io::Error::from_raw_os_error(libc::ECHILD)))
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));

        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .expect("spawn /bin/true");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let exited = loop {
            match try_wait_eintr(&mut child).expect("try_wait_eintr on live child") {
                Some(status) => break status,
                None => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "/bin/true did not exit within 5 s"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        };
        assert!(exited.success());
    }
}

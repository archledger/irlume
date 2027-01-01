// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Connection-bound password verification. Never occupies the camera worker.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(test)]
use super::pregate;
use super::{operation_authorization::Subject, retry_throttle::recovery::Recovery, Peer};
use irlume_common::{Request, Response};

const HELPER: &str = "/usr/libexec/irlume-password-verify";
const SERVICE: &str = "/etc/pam.d/irlume-retry-reset";
const UNAVAILABLE: &str = "password-only retry recovery is unavailable; use your password for normal login or ask an administrator";
const REFUSED: &str = "password verification failed or was cancelled; retry state unchanged";
const BUDGET: Duration = Duration::from_secs(12);
const REAP_BOUND: Duration = Duration::from_millis(200);

fn available_at(helper: &Path, service: &Path) -> bool {
    if crate::trusted_root_file(helper, true).is_err()
        || crate::trusted_root_file(service, false).is_err()
    {
        return false;
    }
    let Ok(file) = std::fs::File::open(service) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(4097).read_to_end(&mut bytes).is_err() {
        return false;
    }
    if bytes.len() > 4096 {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    supported_service(text)
}

fn supported_service(text: &str) -> bool {
    let rules: Vec<Vec<&str>> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default())
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|l| !l.is_empty())
        .collect();
    rules
        == [
            vec!["auth", "required", "pam_unix.so", "nodelay"],
            vec!["account", "required", "pam_unix.so"],
        ]
}

fn available() -> bool {
    // Keep NoNewPrivileges and existing confinement. An enforcing AppArmor
    // transition needs separate runtime qualification before self-service use.
    if super::apparmor_confinement().is_some_and(|label| label.contains("(enforce)")) {
        return false;
    }
    available_at(Path::new(HELPER), Path::new(SERVICE))
}

fn verify(
    user: &str,
    password: &[u8],
    active: impl Fn() -> bool,
    slot: &mut Option<Slot>,
) -> Result<(), &'static str> {
    if !available() {
        return Err(UNAVAILABLE);
    }
    run_helper(Path::new(HELPER), user, password, BUDGET, active, slot)
}

fn run_helper(
    helper: &Path,
    user: &str,
    password: &[u8],
    budget: Duration,
    active: impl Fn() -> bool,
    slot: &mut Option<Slot>,
) -> Result<(), &'static str> {
    if password.is_empty() || password.len() > 4096 || password.contains(&0) || !active() {
        return Err(REFUSED);
    }
    let mut command = Command::new(helper);
    command
        .arg(user)
        .env_clear()
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::close_fds_above_stdio(&mut command);
    let mut child = command.spawn().map_err(|_| UNAVAILABLE)?;
    let deadline = Instant::now() + budget;
    // Linux pipes accommodate this bounded payload without waiting for the
    // reader; no unbounded stream is accepted. EOF terminates the secret.
    let written = child
        .stdin
        .take()
        .ok_or(REFUSED)
        .and_then(|mut pipe| pipe.write_all(password).map_err(|_| REFUSED));
    if written.is_err() {
        kill_and_reap_bounded(child, slot);
        return Err(REFUSED);
    }
    loop {
        if !active() || Instant::now() >= deadline {
            kill_and_reap_bounded(child, slot);
            return Err(REFUSED);
        }
        match irlume_common::client::try_wait_eintr(&mut child) {
            Ok(Some(status)) => {
                return if status.success() && active() {
                    Ok(())
                } else {
                    Err(REFUSED)
                }
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                kill_and_reap_bounded(child, slot);
                return Err(REFUSED);
            }
        }
    }
}

fn kill_and_reap_bounded(mut child: Child, slot: &mut Option<Slot>) {
    // Only send SIGKILL when the child is still running; an already-exited or
    // reaped child must never be signalled after its PID could be recycled.
    match irlume_common::client::try_wait_eintr(&mut child) {
        Ok(None) => {}
        Ok(Some(_)) | Err(_) => return,
    }
    let _ = child.kill();
    reap_bounded(child, REAP_BOUND, slot);
}

fn reap_bounded(mut child: Child, bound: Duration, slot: &mut Option<Slot>) {
    let deadline = Instant::now().checked_add(bound);
    loop {
        match irlume_common::client::try_wait_eintr(&mut child) {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => return,
        }
        let Some(deadline) = deadline else {
            let guard = slot.take().unwrap_or_else(Slot::reserve_reap);
            irlume_common::process::enqueue_reap_with_guard(child, guard);
            return;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let guard = slot.take().unwrap_or_else(Slot::reserve_reap);
            irlume_common::process::enqueue_reap_with_guard(child, guard);
            return;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

#[cfg(test)]
pub(super) fn dispatch(req: &Request, peer: &Peer, stream: &UnixStream) -> Response {
    dispatch_using(
        req,
        peer,
        stream,
        available(),
        |user, password, active, slot| verify(user, password, active, slot),
    )
}

/// Dispatch `RetryStatus` / `RetryReset` when the caller has already enforced
/// [`crate::pregate`], avoiding a second NSS lookup.
pub(super) fn dispatch_prechecked(req: &Request, peer: &Peer, stream: &UnixStream) -> Response {
    dispatch_using_prechecked(
        req,
        peer,
        stream,
        available(),
        |user, password, active, slot| verify(user, password, active, slot),
    )
}

#[cfg(test)]
fn dispatch_using(
    req: &Request,
    peer: &Peer,
    stream: &UnixStream,
    is_available: bool,
    verifier: impl FnOnce(&str, &[u8], &dyn Fn() -> bool, &mut Option<Slot>) -> Result<(), &'static str>,
) -> Response {
    if let Some(response) = pregate(req, peer) {
        return response;
    }
    dispatch_using_prechecked(req, peer, stream, is_available, verifier)
}

fn dispatch_using_prechecked(
    req: &Request,
    peer: &Peer,
    stream: &UnixStream,
    is_available: bool,
    verifier: impl FnOnce(&str, &[u8], &dyn Fn() -> bool, &mut Option<Slot>) -> Result<(), &'static str>,
) -> Response {
    let (user, reset_password) = match req {
        Request::RetryStatus { user } => (user, None),
        Request::RetryReset { user, password } => (user, Some(password)),
        _ => return Response::Error(UNAVAILABLE.into()),
    };
    // For RetryReset, reject disabled self-service or exhausted helper slots
    // BEFORE locking `<uid>.operation` so disabled/saturated calls never
    // contend with concurrent face authentication.
    let mut slot = if reset_password.is_some() {
        if peer.uid != 0 && !is_available {
            return Response::Error(UNAVAILABLE.into());
        }
        match Slot::acquire() {
            Some(slot) => Some(slot),
            None => {
                return Response::Error(
                    "another retry recovery is pending; try again shortly".into(),
                )
            }
        }
    } else {
        None
    };
    let _gate_uid = match crate::gate_account_uid(req, peer) {
        Ok(held) => held,
        Err(error) => return Response::Error(error.to_string()),
    };
    let account_uid = if peer.uid != 0 {
        Some(peer.uid)
    } else {
        match irlume_core::account::resolve_fresh(user) {
            irlume_core::account::Resolution::Uid(uid) => Some(uid),
            irlume_core::account::Resolution::NoAccount
            | irlume_core::account::Resolution::Unknown => None,
        }
    };
    let _root_uid = if peer.uid == 0 {
        match account_uid
            .map(|uid| irlume_core::account::hold(user, uid))
            .transpose()
        {
            Ok(held) => held,
            Err(error) => return Response::Error(error.to_string()),
        }
    } else {
        None
    };
    let gate = match Recovery::for_account(account_uid) {
        Ok(gate) => gate,
        Err(e) => return Response::Error(e.into()),
    };
    let Some(password) = reset_password else {
        return match gate.status() {
            Ok(s) => Response::RetryStatus {
                face_budget: Some(s.face_budget),
                failures: s.failures,
                cooldown_seconds: s.cooldown_seconds,
                recovery_failures: s.recovery_failures,
                recovery_cooldown_seconds: s.recovery_cooldown_seconds,
                recovery_required: s.recovery_required,
                password_reset_available: is_available,
            },
            Err(e) => Response::Error(e.into()),
        };
    };
    let binding = match Subject::capture(peer) {
        Ok(b) => b,
        Err(_) => return Response::Error(REFUSED.into()),
    };
    let deadline = Instant::now() + BUDGET;
    let active =
        || Instant::now() < deadline && connection_active(stream) && binding.validate(peer).is_ok();
    match gate.reset(peer.uid == 0, active, || {
        verifier(user, password.expose(), &active, &mut slot)
    }) {
        Ok(()) => Response::Ok("face retry state reset".into()),
        Err(e) => Response::Error(e.into()),
    }
}

fn poll_eintr(mut poll_once: impl FnMut() -> std::io::Result<i32>) -> std::io::Result<i32> {
    loop {
        match poll_once() {
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Detect a closed write side even when unconsumed input hides EOF from recv.
/// Recovery clients retain the full connection until the reset response.
fn connection_active(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    let result = poll_eintr(|| {
        fd.revents = 0;
        // SAFETY: fd is one initialized pollfd, held exclusively for this call;
        // stream keeps its descriptor alive and a zero timeout cannot block.
        let rc = unsafe { libc::poll(&mut fd, 1, 0) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    });
    result.is_ok()
        && fd.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0
}

static PENDING: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
struct Slot;
impl Slot {
    fn acquire() -> Option<Self> {
        {
            let mut n = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            if *n < 8 {
                *n += 1;
                return Some(Self);
            }
        }
        // All 8 slots are occupied; sweep any exited children queued while the
        // shared reaper thread failed to start transiently before refusing.
        irlume_common::process::try_reap_pending();
        let mut n = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        if *n >= 8 {
            return None;
        }
        *n += 1;
        Some(Self)
    }

    fn reserve_reap() -> Self {
        let mut n = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        *n += 1;
        Self
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut n = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ordering_tests {
    use super::*;
    use crate::tests::env_lock;

    struct RestoreStateDir {
        old: Option<std::ffi::OsString>,
        dir: std::path::PathBuf,
    }

    impl RestoreStateDir {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            let dir =
                std::env::temp_dir().join(format!("irlume-rr-order-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let old = std::env::var_os("IRLUME_STATE_DIR");
            std::env::set_var("IRLUME_STATE_DIR", &dir);
            Self { old, dir }
        }
    }

    impl Drop for RestoreStateDir {
        fn drop(&mut self) {
            match &self.old {
                Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
                None => std::env::remove_var("IRLUME_STATE_DIR"),
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn poll_eintr_retries_interrupted_and_propagates_other_errors() {
        let mut attempts = 0usize;
        let rc = poll_eintr(|| {
            attempts += 1;
            if attempts <= 2 {
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            } else {
                Ok(0)
            }
        })
        .expect("EINTR must be retried");
        assert_eq!(rc, 0);
        assert_eq!(attempts, 3);

        let err =
            poll_eintr(|| Err(std::io::Error::from(std::io::ErrorKind::InvalidInput))).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let (client, server) = UnixStream::pair().unwrap();
        assert!(connection_active(&server));
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!connection_active(&server));
    }

    #[test]
    fn disabled_or_saturated_retry_reset_refuses_before_acquiring_operation_lock() {
        let _env = env_lock();
        let _dir = RestoreStateDir::new("precheck");
        // SAFETY: geteuid has no preconditions or side effects.
        let uid = unsafe { libc::geteuid() };
        // SAFETY: getegid has no preconditions or side effects.
        let gid = unsafe { libc::getegid() };
        let user = crate::users::name_for_uid(uid).expect("current uid resolves");
        let (_client, server) = UnixStream::pair().unwrap();

        // Hold `<uid>.operation` as if a live face authentication is running.
        let _held = Recovery::for_account(Some(uid)).expect("hold operation lock");

        // 1. Disabled self-service RetryReset (e.g. enforcing AppArmor) must
        //    return UNAVAILABLE without touching `<uid>.operation`.
        let non_root_peer = Peer {
            uid: if uid == 0 { 1000 } else { uid },
            gid,
            pid: std::process::id() as i32,
        };
        let reset_req = Request::RetryReset {
            user: user.clone(),
            password: irlume_common::SecretBytes::new(b"synthetic".to_vec()),
        };
        let disabled =
            dispatch_using_prechecked(&reset_req, &non_root_peer, &server, false, |_, _, _, _| {
                panic!("disabled reset must not invoke verifier")
            });
        assert!(
            matches!(disabled, Response::Error(ref msg) if msg == UNAVAILABLE),
            "expected UNAVAILABLE, got {disabled:?}"
        );

        // 2. Saturated helper slots must fail before touching `<uid>.operation`.
        let _slots: Vec<Slot> = (0..8)
            .map(|_| Slot::acquire().expect("fill all 8 recovery slots"))
            .collect();
        let saturated =
            dispatch_using_prechecked(&reset_req, &non_root_peer, &server, true, |_, _, _, _| {
                panic!("saturated reset must not invoke verifier")
            });
        assert!(
            matches!(
                saturated,
                Response::Error(ref msg)
                    if msg == "another retry recovery is pending; try again shortly"
            ),
            "expected slot-saturation error, got {saturated:?}"
        );
        drop(_slots);

        // 3. RetryStatus on the contended account reports busy (not admin
        //    unavailable).
        let self_peer = Peer {
            uid,
            gid,
            pid: std::process::id() as i32,
        };
        let status = dispatch_using_prechecked(
            &Request::RetryStatus { user },
            &self_peer,
            &server,
            true,
            |_, _, _, _| unreachable!(),
        );
        match status {
            Response::Error(msg) => {
                assert!(msg.contains("busy"), "expected busy error, got: {msg}");
                assert!(
                    !msg.contains("administrator"),
                    "contended RetryStatus must not blame admin setup: {msg}"
                );
            }
            other => panic!("expected busy Response::Error, got {other:?}"),
        }
    }
}

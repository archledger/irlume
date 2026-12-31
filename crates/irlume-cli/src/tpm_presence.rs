// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Whether irlumed has a TPM, as the CLI's reports read it (#1458, #1460).
//!
//! A TPM device node in this process's view answers as it always has. Without
//! one, irlumed may still have a TPM this process cannot see: an explicit
//! `IRLUME_TCTI` transport, for example, or a device node in its own
//! namespace. So irlumed is asked: its
//! root-only `TpmReadiness` reply says whether it read the TPM, and the
//! `RecoveryStatus` reply, open to root or the account, says only whether a
//! TPM is configured. Nothing here opens the TPM, and no reply is taken as a
//! TPM's kind.

use irlume_common::{Request, Response};

/// What the CLI can say about irlumed's TPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TpmPresence {
    /// A TPM device node exists in this process's view. Nothing was read.
    DeviceNode(&'static str),
    /// No device node in this process's view; irlumed read the TPM's
    /// identity, through whatever it is configured with (an explicit
    /// `IRLUME_TCTI` transport, for example, or its own device node).
    ReadByDaemon,
    /// No device node in this process's view; irlumed has a TPM configured
    /// and could not read it, for this reason.
    Unreadable(String),
    /// No device node, and irlumed reports that it has no TPM configured:
    /// neither a device node nor an explicit transport.
    Absent,
    /// No device node in this process's view; irlumed has a TPM configured
    /// (an explicit transport or a device node in its own view), and this
    /// caller could not have it read (`TpmReadiness` is root's).
    ConfiguredUnverified,
    /// No device node in this process's view, and irlumed gave no TPM
    /// answer: not running, refused (an account it will not report on),
    /// too old, or an unexpected reply, for this reason. Not an absence.
    Unanswered(String),
}

/// Classify irlumed's TPM. A device node answers without asking. Otherwise
/// `readiness` is irlumed's reply to `TpmReadiness`; when it fails at the
/// transport layer, return immediately instead of issuing a second RPC. When
/// `TpmReadiness` reached irlumed but returned no read identity or "no TPM"
/// (e.g. non-root refusal or older daemon), `ask` sends `RecoveryStatus` for
/// `user`.
pub(crate) fn classify(
    device: Option<&'static str>,
    user: &str,
    readiness: &std::io::Result<Response>,
    ask: impl FnOnce(&Request) -> std::io::Result<Response>,
) -> TpmPresence {
    if let Some(device) = device {
        return TpmPresence::DeviceNode(device);
    }
    match readiness {
        Ok(Response::TpmReadiness { identity, .. }) => {
            return match identity {
                Ok(_) => TpmPresence::ReadByDaemon,
                Err(reason) if reason == irlume_common::tpm_readiness::NO_TPM_DEVICE => {
                    TpmPresence::Absent
                }
                Err(reason) => TpmPresence::Unreadable(reason.clone()),
            };
        }
        Err(error) if irlume_common::client::proves_daemon_absent(error) => {
            return TpmPresence::Unanswered("irlumed is not running".to_owned());
        }
        Err(error) => {
            return TpmPresence::Unanswered(format!("irlumed's reply could not be read: {error}"));
        }
        Ok(_) => {}
    }
    let request = Request::RecoveryStatus {
        user: user.to_owned(),
    };
    match ask(&request) {
        Ok(Response::RecoveryStatus {
            tpm_present: true, ..
        }) => TpmPresence::ConfiguredUnverified,
        Ok(Response::RecoveryStatus {
            tpm_present: false, ..
        }) => TpmPresence::Absent,
        Ok(Response::Error(error)) => TpmPresence::Unanswered(format!("irlumed: {error}")),
        Ok(Response::OperationError { code, .. }) => {
            TpmPresence::Unanswered(format!("irlumed refused the request ({code:?})"))
        }
        Ok(_) => TpmPresence::Unanswered("irlumed returned an unexpected reply".to_owned()),
        Err(error) if irlume_common::client::proves_daemon_absent(&error) => {
            TpmPresence::Unanswered("irlumed is not running".to_owned())
        }
        Err(error) => {
            TpmPresence::Unanswered(format!("irlumed's reply could not be read: {error}"))
        }
    }
}

/// [`classify`], asking irlumed through `ask` only when there is no device
/// node: `TpmReadiness` first, then `RecoveryStatus` for `user` if needed.
pub(crate) fn ask(
    device: Option<&'static str>,
    user: &str,
    mut ask: impl FnMut(&Request) -> std::io::Result<Response>,
) -> TpmPresence {
    if let Some(device) = device {
        return TpmPresence::DeviceNode(device);
    }
    let readiness = ask(&Request::TpmReadiness);
    classify(None, user, &readiness, ask)
}

/// Bounded alias of [`ask`] for deadline-constrained passive collectors such
/// as `support-report`. [`classify`] short-circuits on every transport error
/// from `TpmReadiness` instead of issuing a second `RecoveryStatus` RPC.
pub(crate) fn ask_bounded(
    device: Option<&'static str>,
    user: &str,
    ask_fn: impl FnMut(&Request) -> std::io::Result<Response>,
) -> TpmPresence {
    ask(device, user, ask_fn)
}

/// [`ask`] for this host: its device node, and irlumed over its socket.
pub(crate) fn of_this_host(user: &str) -> TpmPresence {
    ask(crate::tpm_device(), user, irlume_common::client::request)
}

/// [`ask_bounded`] for this host, sharing `deadline` across every daemon
/// request via `irlume_common::client::request_until`.
pub(crate) fn of_this_host_until(user: &str, deadline: std::time::Instant) -> TpmPresence {
    of_this_host_with(crate::tpm_device(), user, deadline)
}

/// [`of_this_host_until`] with an explicit local device observation so tests
/// can exercise the deadline-bounded socket path even on TPM-equipped hosts.
pub(crate) fn of_this_host_with(
    device: Option<&'static str>,
    user: &str,
    deadline: std::time::Instant,
) -> TpmPresence {
    ask_bounded(device, user, |request| {
        irlume_common::client::request_until(request, deadline)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::tpm_readiness::{TpmIdentity, NO_TPM_DEVICE};

    fn readiness(identity: Result<TpmIdentity, String>) -> std::io::Result<Response> {
        Ok(Response::TpmReadiness {
            identity,
            pcr_bank: Err("not read".into()),
            storage_key: Err("not read".into()),
            lockout: Err("not read".into()),
            da_exempt_key: Err("not read".into()),
            storage_keys: Err("not read".into()),
        })
    }

    fn identity() -> TpmIdentity {
        TpmIdentity {
            manufacturer: "SW".into(),
            vendor: String::new(),
            firmware: (1, 0),
        }
    }

    fn status(tpm_present: bool) -> std::io::Result<Response> {
        Ok(Response::RecoveryStatus {
            encrypted: false,
            recovery_set: false,
            tpm_present,
            key_present: true,
        })
    }

    /// Every reply maps to one presence, and only `TpmReadiness` and
    /// `RecoveryStatus` for the named account are ever sent.
    #[test]
    fn each_reply_has_one_reading_and_a_device_node_asks_nothing() {
        let never = |_: &Request| -> std::io::Result<Response> { panic!("asked irlumed") };
        assert_eq!(
            ask(Some("/dev/tpmrm0"), "alice", never),
            TpmPresence::DeviceNode("/dev/tpmrm0")
        );
        let script = |readiness_reply: fn() -> std::io::Result<Response>,
                      status_reply: fn() -> std::io::Result<Response>| {
            let mut sent = Vec::new();
            let presence = ask(None, "alice", |request: &Request| {
                sent.push(request.clone());
                match request {
                    Request::TpmReadiness => readiness_reply(),
                    Request::RecoveryStatus { user } if user == "alice" => status_reply(),
                    other => panic!("unexpected request {other:?}"),
                }
            });
            (presence, sent.len())
        };
        let unused = || -> std::io::Result<Response> { panic!("RecoveryStatus asked") };
        let denied = || {
            Ok(Response::Error(
                "TPM readiness requires root (peer uid 1000)".into(),
            ))
        };
        let absent = || -> std::io::Result<Response> { Err(std::io::ErrorKind::NotFound.into()) };
        assert_eq!(
            script(|| readiness(Ok(identity())), unused),
            (TpmPresence::ReadByDaemon, 1)
        );
        assert_eq!(
            script(|| readiness(Err(NO_TPM_DEVICE.into())), unused),
            (TpmPresence::Absent, 1)
        );
        assert_eq!(
            script(
                || readiness(Err("synthetic transport failure".into())),
                unused
            ),
            (
                TpmPresence::Unreadable("synthetic transport failure".into()),
                1
            )
        );
        assert_eq!(
            script(denied, || status(true)),
            (TpmPresence::ConfiguredUnverified, 2)
        );
        assert_eq!(script(denied, || status(false)), (TpmPresence::Absent, 2));
        assert_eq!(
            script(
                || Ok(Response::Error("bad request".into())),
                || status(true)
            ),
            (TpmPresence::ConfiguredUnverified, 2)
        );
        assert_eq!(
            script(absent, unused),
            (TpmPresence::Unanswered("irlumed is not running".into()), 1)
        );
        let (timeout_presence, timeout_rpcs) =
            script(|| Err(std::io::ErrorKind::TimedOut.into()), unused);
        assert_eq!(timeout_rpcs, 1);
        assert!(
            matches!(&timeout_presence, TpmPresence::Unanswered(reason) if reason.starts_with("irlumed's reply could not be read")),
            "{timeout_presence:?}"
        );
        assert_eq!(
            script(denied, || Ok(Response::Error(
                "not authorized to query 'alice'".into()
            ))),
            (
                TpmPresence::Unanswered("irlumed: not authorized to query 'alice'".into()),
                2
            )
        );
        assert_eq!(
            script(denied, || Ok(Response::OperationError {
                code: irlume_common::OperationErrorCode::NotAuthorized,
                retryable: false,
                cause: None,
            })),
            (
                TpmPresence::Unanswered("irlumed refused the request (NotAuthorized)".into()),
                2
            )
        );
        assert_eq!(
            script(denied, || Ok(Response::Pong)),
            (
                TpmPresence::Unanswered("irlumed returned an unexpected reply".into()),
                2
            )
        );
        let (presence, _) = script(denied, || Err(std::io::ErrorKind::TimedOut.into()));
        assert!(
            matches!(&presence, TpmPresence::Unanswered(reason) if reason.starts_with("irlumed's reply could not be read")),
            "{presence:?}"
        );
    }
    #[test]
    fn ask_bounded_short_circuits_transport_errors_and_still_falls_back_on_refusal() {
        // Transport timeout or absence must NOT issue a second RecoveryStatus RPC.
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let mut calls = 0usize;
            let presence = ask_bounded(None, "alice", |request| {
                calls += 1;
                assert!(matches!(request, Request::TpmReadiness));
                Err(std::io::Error::from(kind))
            });
            assert_eq!(calls, 1, "transport error {kind:?} must short-circuit");
            assert!(
                matches!(presence, TpmPresence::Unanswered(_)),
                "{presence:?}"
            );
        }

        // Daemon authorization/unsupported reply still falls back to RecoveryStatus.
        let mut calls = Vec::new();
        let presence = ask_bounded(None, "alice", |request| {
            calls.push(request.clone());
            match request {
                Request::TpmReadiness => Ok(Response::Error("bad request".into())),
                Request::RecoveryStatus { user } if user == "alice" => status(true),
                other => panic!("unexpected {other:?}"),
            }
        });
        assert_eq!(presence, TpmPresence::ConfiguredUnverified);
        assert_eq!(calls.len(), 2);
    }

    #[test]
    fn of_this_host_with_bounds_slow_peer_and_issues_at_most_one_rpc() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{mpsc, Arc};
        use std::time::{Duration, Instant};

        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!(
            "irlume-tpm-presence-deadline-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("irlumed.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut held = Vec::new();
            while stop_rx.try_recv().is_err() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        accepted_srv.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut line = String::new();
                        let _ = BufReader::new(&stream).read_line(&mut line);
                        // Deliberately never reply so the client hits its deadline.
                        held.push(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });

        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &sock);

        let started = Instant::now();
        let deadline = started + Duration::from_millis(250);
        let presence = of_this_host_with(None, "alice", deadline);
        let elapsed = started.elapsed();

        // Already-expired deadline must open zero connections.
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let expired_presence = of_this_host_with(None, "alice", expired);

        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let _ = stop_tx.send(());
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(&presence, TpmPresence::Unanswered(reason) if reason.starts_with("irlumed's reply could not be read")),
            "slow peer must return Unanswered: {presence:?}"
        );
        assert!(
            matches!(&expired_presence, TpmPresence::Unanswered(reason) if reason.starts_with("irlumed's reply could not be read")),
            "expired deadline must return Unanswered: {expired_presence:?}"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "slow peer must trigger at most one TpmReadiness RPC and zero RecoveryStatus retries"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline-bounded TPM check must not stall near 35s/70s, elapsed={elapsed:?}"
        );
    }
}

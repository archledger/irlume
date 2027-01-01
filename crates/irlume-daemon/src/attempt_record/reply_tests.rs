// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Instant;

struct ReplyState {
    dir: PathBuf,
    previous: Option<std::ffi::OsString>,
    uid: u32,
    user: String,
}

impl ReplyState {
    // The caller holds the environment write guard through this fixture's Drop.
    fn new(tag: &str) -> Self {
        let previous = std::env::var_os("IRLUME_STATE_DIR");
        let (dir, uid, user) = super::tests::own_state_dir(tag);
        let state = Self {
            dir,
            previous,
            uid,
            user,
        };
        record(
            state.uid,
            &state.user,
            Filed {
                at: unix_now(),
                kind: AttemptKind::Identify,
                surface: AttemptSurface::Other,
                result: AttemptResult::Refused,
                cause: Some(OutcomeCause::NoFace),
                elapsed_ms: 1,
                capture_ms: None,
                camera: None,
            },
        )
        .expect("the throwaway history store must accept its seed");
        assert!(state.saved().record.latest_identify.is_some());
        state
    }

    fn saved(&self) -> Stored {
        store()
            .unwrap()
            .read(self.uid, &self.user)
            .expect("read the throwaway history")
    }

    fn budget(&self) -> u64 {
        // Read only the injected test retry store, never installed state.
        let path = self.dir.join("retry").join(format!("{}.json", self.uid));
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        record["budget"]["unsuccessful_requests"]
            .as_u64()
            .expect("a reserved request has a durable count")
    }

    fn reply(&self, credential: bool) -> crate::WorkerReply {
        let response = if credential {
            crate::Response::PasswordUnsealed {
                secret: irlume_common::SecretBytes::new(b"synthetic dropped reply".to_vec()),
                kind: irlume_common::KeyringSecretKind::LoginPassword,
                uid: None,
            }
        } else {
            crate::Response::AuthResult {
                granted: true,
                score: 1.0,
                live: true,
                reason: "synthetic".into(),
                declined_by_gesture: false,
                refused_by_policy: false,
                situation: String::from(""),
                cause: None,
                tier: None,
            }
        };
        crate::WorkerReply {
            response,
            completion: Some(crate::FaceCompletion {
                written: None,
                face_publication: crate::FacePublicationBoundary::for_user(&self.user),
                // cfg(test) injects this same IRLUME_STATE_DIR and its owner.
                attempt: crate::retry_throttle::FaceAttempt::for_account(Some(self.uid))
                    .expect("reserve only in the throwaway retry store"),
                window: irlume_auth::AuthenticationWindow::for_service(None),
                shared_unlock: None,
                withheld_line: Some(crate::WithheldLine {
                    prefix: "irlumed: synthetic dropped reply: ".into(),
                    notice: false,
                }),
            }),
            filing: Some(Pending::new(
                self.uid,
                self.user.clone(),
                Filed {
                    at: unix_now(),
                    kind: AttemptKind::Authenticate,
                    surface: AttemptSurface::Lock,
                    result: AttemptResult::Granted,
                    cause: None,
                    elapsed_ms: 20,
                    capture_ms: Some(17),
                    camera: None,
                },
            )),
            reply_facts: None,
        }
    }
}

impl Drop for ReplyState {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
            None => std::env::remove_var("IRLUME_STATE_DIR"),
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn notified_reply_and_peer_shutdown_preserve_write_admission_and_history() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::notified_reply_and_peer_shutdown_preserve_write_admission_and_history",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    for early in [true, false] {
        for closed in [false, true] {
            let state = ReplyState::new("notified-tie");
            let before = state.saved().next_seq;
            let (tx, rx, wake) = crate::worker_wait::channel(true);
            let (server, mut client) = UnixStream::pair().unwrap();
            let link = crate::ClientLink::default();
            let stop = crate::arbiter::CancelToken::new();
            assert!(link.claim());
            if early {
                let mut delivery = crate::Delivery::attached(&tx, Instant::now());
                assert!(delivery.send(state.reply(false), &mut None));
            } else {
                link.released();
                tx.send(state.reply(false)).unwrap();
            }
            assert_eq!(state.budget(), 1);
            if closed {
                client.shutdown(std::net::Shutdown::Write).unwrap();
            }
            let result = crate::worker_wait::wait_verification(
                server,
                rx,
                &link,
                &stop,
                wake.unwrap(),
                Instant::now() + std::time::Duration::from_secs(2),
            );
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut client, &mut bytes).unwrap();
            let saved = state.saved();
            assert_eq!(saved.next_seq, before + 1);
            let latest = saved.record.latest_authenticate.unwrap();
            if closed {
                assert_eq!(
                    result.unwrap_err().kind(),
                    std::io::ErrorKind::ConnectionAborted
                );
                assert!(bytes.is_empty());
                assert_eq!(state.budget(), 1);
                assert_eq!(latest.result, AttemptResult::Failed);
                assert_eq!(latest.cause, Some(OutcomeCause::Cancelled));
            } else {
                result.unwrap();
                assert!(crate::is_face_grant(
                    &serde_json::from_slice(&bytes).unwrap()
                ));
                assert_eq!(state.budget(), 0);
                assert_eq!(latest.result, AttemptResult::Granted);
            }
        }
    }
}

#[test]
fn accepted_reply_discarded_without_receiving_is_filed_and_journaled_once() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::accepted_reply_discarded_without_receiving_is_filed_and_journaled_once",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    for (credential, receiver_first) in [(false, true), (true, true), (false, false), (true, false)]
    {
        let state = ReplyState::new("queued-drop");
        let before_seq = state.saved().next_seq;
        let reply = state.reply(credential);
        let (sender, receiver) = mpsc::channel();
        let before_lines = irlume_common::journal_out::emitted_lines();
        assert!(
            sender.send(reply).is_ok(),
            "the reply was accepted, not refused"
        );

        if receiver_first {
            drop(receiver);
            drop(sender);
        } else {
            drop(sender);
            drop(receiver);
        }

        let saved = state.saved();
        assert_eq!(
            (
                saved.next_seq - before_seq,
                irlume_common::journal_out::emitted_lines() - before_lines,
                state.budget(),
            ),
            (1, 1, 1),
            "one cancelled history entry and withheld line, without resetting the charge"
        );
        let latest = saved
            .record
            .latest_authenticate
            .expect("the discarded reply is recorded");
        assert_eq!(latest.result, AttemptResult::Failed);
        assert_eq!(latest.cause, Some(OutcomeCause::Cancelled));
        assert_eq!(latest.capture_ms, Some(17));
    }
}

#[test]
fn written_reply_is_filed_as_granted_once_without_a_withheld_line() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::written_reply_is_filed_as_granted_once_without_a_withheld_line",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    for credential in [false, true] {
        let state = ReplyState::new("written-once");
        let before_seq = state.saved().next_seq;
        let reply = state.reply(credential);
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let before_lines = irlume_common::journal_out::emitted_lines();

        reply.respond(server).unwrap();

        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).unwrap();
        let response: crate::Response = serde_json::from_str(&line).unwrap();
        assert!(crate::is_face_grant(&response));
        let saved = state.saved();
        assert_eq!(
            (
                saved.next_seq - before_seq,
                irlume_common::journal_out::emitted_lines() - before_lines,
                state.budget(),
            ),
            (1, 0, 0),
            "a written grant files once and alone resets its charge"
        );
        let latest = saved.record.latest_authenticate.unwrap();
        assert_eq!(latest.result, AttemptResult::Granted);
        assert_eq!(latest.cause, None);
    }
}

#[test]
fn armed_early_send_error_files_once_before_ordinary_failure() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::armed_early_send_error_files_once_before_ordinary_failure",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    for credential in [false, true] {
        let state = ReplyState::new("armed-failure");
        let before_seq = state.saved().next_seq;
        let mut reply = state.reply(credential);
        let response = reply.response.clone();
        // The actual Delivery::attempt path prepares this history entry.
        reply.filing = None;
        let (sender, receiver, _) = crate::worker_wait::channel(false);
        drop(receiver);
        let mut delivery = crate::Delivery::attached(&sender, Instant::now());
        crate::reset_reply_facts();
        let diagnostics = crate::diagnostics::DiagnosticState::default();
        delivery.attempt = Some((
            crate::AttemptContext {
                uid: state.uid,
                user: state.user.clone(),
                kind: AttemptKind::Authenticate,
                surface: AttemptSurface::Lock,
                started: Instant::now(),
                camera: None,
            },
            diagnostics.begin(irlume_common::diagnostics::OperationClass::Authentication),
        ));
        let mut unsent_completion = None;
        let before_lines = irlume_common::journal_out::emitted_lines();

        assert!(!delivery.send(reply, &mut unsent_completion));

        assert!(delivery.attempt.is_none());
        let ordinary = crate::WorkerReply {
            response,
            completion: unsent_completion,
            filing: None,
            reply_facts: None,
        };
        let mpsc::SendError(mut ordinary) = sender
            .send(ordinary)
            .expect_err("the receiver is still gone");
        // Production relies on Drop; this explicit call also pins idempotence.
        ordinary.journal_unreceived();
        drop(ordinary);
        let saved = state.saved();
        assert_eq!(
            (
                saved.next_seq - before_seq,
                irlume_common::journal_out::emitted_lines() - before_lines,
                state.budget(),
            ),
            (1, 2, 1),
            "an armed send failure files and journals only once"
        );
        let latest = saved.record.latest_authenticate.unwrap();
        assert_eq!(latest.result, AttemptResult::Failed);
        assert_eq!(latest.cause, Some(OutcomeCause::Cancelled));
    }
}

/// Fill the socket's send buffer, as a client that stopped reading does.
fn fill_send_buffer(socket: &UnixStream) {
    let mut socket = socket;
    socket.set_nonblocking(true).unwrap();
    let mut filled = 0usize;
    // Large writes first, then single bytes, until not even one byte fits.
    for chunk in [4096, 1] {
        loop {
            match std::io::Write::write(&mut socket, &[0; 4096][..chunk]) {
                Ok(n) if n != 0 => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                other => panic!("socket fixture {other:?}"),
            }
            assert!(filled < 8_000_000);
        }
    }
    socket.set_nonblocking(false).unwrap();
}

/// Run the waiter for an opted-in verification whose brightness boost the
/// client has already been shown, then hand it the worker's reply. Returns
/// the waiter's result, how long it held the reply and the later bytes.
fn boosted_reply_delivery(
    reply: impl FnOnce() -> crate::WorkerReply,
    connection_timeout: Option<std::time::Duration>,
    slow_reader: bool,
) -> (std::io::Result<()>, std::time::Duration, Vec<u8>) {
    use irlume_common::diagnostics::DiagnosticSink;
    let mut scope = crate::diagnostics::DiagnosticState::default()
        .begin(irlume_common::diagnostics::OperationClass::Authentication);
    let (tx, rx, wake) = crate::worker_wait::channel(true);
    let mut wake = wake.unwrap();
    wake.enable_brightness_boost(&mut scope);
    scope.brightness_boost(true);
    let (server, client) = UnixStream::pair().unwrap();
    server.set_write_timeout(connection_timeout).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let filler = server.try_clone().unwrap();
    let link = crate::ClientLink::default();
    assert!(link.claim());
    let stop = crate::arbiter::CancelToken::new();
    std::thread::scope(|threads| {
        let waiter = threads.spawn(|| {
            crate::worker_wait::wait_verification(
                server,
                rx,
                &link,
                &stop,
                wake,
                Instant::now() + std::time::Duration::from_secs(10),
            )
        });
        let mut reader = BufReader::new(&client);
        let mut shown = String::new();
        reader.read_line(&mut shown).unwrap();
        assert_eq!(shown, "{\"BrightnessBoost\":{\"active\":true}}\n");
        if slow_reader {
            fill_send_buffer(&filler);
        }
        let reply = reply();
        link.released();
        let handed = Instant::now();
        assert!(tx.send(reply).is_ok());
        let result = waiter.join().unwrap();
        let held = handed.elapsed();
        drop(filler);
        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut rest).unwrap();
        (result, held, rest)
    })
}

/// Build the reply under a chosen authentication window.
fn reply_with_window(state: &ReplyState, window_ms: &str) -> crate::WorkerReply {
    let previous = std::env::var_os("IRLUME_GRACE_MS");
    std::env::set_var("IRLUME_GRACE_MS", window_ms);
    let reply = state.reply(false);
    match previous {
        Some(value) => std::env::set_var("IRLUME_GRACE_MS", value),
        None => std::env::remove_var("IRLUME_GRACE_MS"),
    }
    reply
}

/// A shown brightness boost is cleared inside the reply's own admitted
/// write: a grant the final admission withholds leaves no byte after the
/// boost, and a written grant follows its clear in that write.
#[test]
fn boosted_reply_clears_only_inside_its_admitted_write() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::boosted_reply_clears_only_inside_its_admitted_write",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    for expired in [false, true] {
        let state = ReplyState::new("boosted-admission");
        let before = state.saved().next_seq;
        let (result, _, rest) = boosted_reply_delivery(
            || {
                let reply = reply_with_window(&state, if expired { "1" } else { "15000" });
                if expired {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                reply
            },
            None,
            false,
        );
        let saved = state.saved();
        assert_eq!(saved.next_seq, before + 1);
        let latest = saved.record.latest_authenticate.unwrap();
        if expired {
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));
            assert_eq!(state.budget(), 1);
            assert_eq!(latest.result, AttemptResult::Failed);
            assert_eq!(latest.cause, Some(OutcomeCause::TimedOut));
        } else {
            result.unwrap();
            let text = String::from_utf8(rest).unwrap();
            let mut lines = text.lines();
            assert_eq!(
                lines.next(),
                Some("{\"BrightnessBoost\":{\"active\":false}}")
            );
            assert!(crate::is_face_grant(
                &serde_json::from_str(lines.next().unwrap()).unwrap()
            ));
            assert_eq!(lines.next(), None);
            assert_eq!(state.budget(), 0);
            assert_eq!(latest.result, AttemptResult::Granted);
        }
    }
}

/// A client that stopped reading cannot hold a decided grant behind the
/// boost clear for the connection's longer write timeout: the clear shares
/// the reply's write budget, which ends with the authentication window.
#[test]
fn boosted_reply_to_a_stalled_reader_ends_with_its_window() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::boosted_reply_to_a_stalled_reader_ends_with_its_window",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();
    let state = ReplyState::new("boosted-stalled");
    let (result, held, rest) = boosted_reply_delivery(
        || reply_with_window(&state, "800"),
        Some(std::time::Duration::from_secs(4)),
        true,
    );
    assert!(result.is_err());
    assert!(
        held < std::time::Duration::from_millis(2500),
        "the waiter held the grant for {held:?}"
    );
    assert!(rest.iter().all(|byte| *byte == 0), "only the filler");
    assert_eq!(state.budget(), 1);
    let latest = state.saved().record.latest_authenticate.unwrap();
    assert_eq!(latest.result, AttemptResult::Failed);
}

#[test]
fn last_attempts_waits_for_exposed_reply_publication_and_handles_timeout_and_write_failure() {
    if crate::test_support::isolated(
        "attempt_record::reply_tests::last_attempts_waits_for_exposed_reply_publication_and_handles_timeout_and_write_failure",
    ) {
        return;
    }
    let _env = crate::tests::env_lock();

    // 1. Ordering across both grant (with completion/reset) and non-grant replies:
    // the client reads the complete line while the sender is paused between
    // socket write and filing commit; a concurrent LastAttempts load must wait
    // until filing finishes and then observe the new record.
    for with_completion in [true, false] {
        let state = ReplyState::new("reply-ordering");
        let before_seq = state.saved().next_seq;
        let mut reply = state.reply(false);
        if !with_completion {
            reply.completion = None;
        }
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let user = state.user.clone();
        let reader_finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_finished_bg = std::sync::Arc::clone(&reader_finished);

        std::thread::scope(|threads| {
            let sender = threads.spawn(move || {
                reply.respond_after_with_post_write_hook(server, None, || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
            });

            // Wait until the socket write has completed and the sender is gated
            // right before retry-reset and history filing.
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();

            // Client can already read the complete reply line off the socket.
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).unwrap();
            let response: crate::Response = serde_json::from_str(&line).unwrap();
            assert!(crate::is_face_grant(&response));

            // Immediately issue a LastAttempts read on another thread, simulating
            // a client refresh on a second socket right after receiving the reply.
            let reader = threads.spawn(move || {
                let loaded = load(&user).expect("history store must remain readable");
                reader_finished_bg.store(true, std::sync::atomic::Ordering::Release);
                loaded
            });

            // While the sender is still gated before filing, LastAttempts must wait
            // rather than overtaking and returning stale history.
            std::thread::sleep(std::time::Duration::from_millis(60));
            assert!(
                !reader_finished.load(std::sync::atomic::Ordering::Acquire),
                "LastAttempts must wait for pending publication before reading stale history"
            );

            // Release the sender so it runs retry reset + filing commit + guard drop.
            release_tx.send(()).unwrap();
            sender.join().unwrap().unwrap();
            let loaded = reader.join().unwrap();

            let latest = loaded
                .latest_authenticate
                .expect("LastAttempts must see the just-delivered attempt");
            assert_eq!(latest.result, AttemptResult::Granted);
            assert_eq!(latest.seq, before_seq.max(1));
            if with_completion {
                assert_eq!(state.budget(), 0);
            }
        });
        assert!(!has_pending_publication(state.uid));
    }

    // 2. Bounded timeout: a stalled publication never blocks LastAttempts
    // beyond its read-after-write budget, and dropping it clears the wait.
    let timeout_state = ReplyState::new("reply-bounded-wait");
    let guard = register_publication_for_test(timeout_state.uid);
    assert!(has_pending_publication(timeout_state.uid));
    let started = Instant::now();
    let stale =
        load_with_budget_for_test(&timeout_state.user, std::time::Duration::from_millis(80))
            .expect("timeout must still return the readable store");
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(60),
        "reader returned too early while publication was pending: {waited:?}"
    );
    assert!(
        waited < std::time::Duration::from_millis(500),
        "reader exceeded bounded timeout: {waited:?}"
    );
    assert!(stale.latest_authenticate.is_none());
    drop(guard);
    assert!(!has_pending_publication(timeout_state.uid));

    // 3. Cleanup on write failure: if writing or admission fails, the pending
    // registration is always resolved and the undelivered attempt is filed.
    let fail_state = ReplyState::new("reply-write-fail");
    let reply = fail_state.reply(false);
    let (server, client) = UnixStream::pair().unwrap();
    drop(client);
    let err = reply.respond(server).unwrap_err();
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    ));
    assert!(
        !has_pending_publication(fail_state.uid),
        "write failure must clean up pending publication registration"
    );
    assert_eq!(fail_state.budget(), 1);
    let after_fail =
        load_with_budget_for_test(&fail_state.user, std::time::Duration::from_millis(200))
            .expect("history readable after failed write");
    let latest = after_fail
        .latest_authenticate
        .expect("undelivered attempt must be recorded");
    assert_eq!(latest.result, AttemptResult::Failed);
    assert_eq!(latest.cause, Some(OutcomeCause::Cancelled));
}

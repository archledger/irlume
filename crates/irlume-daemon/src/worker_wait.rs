// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Connection-side worker waiting, session pumping and final response.

use super::{
    arbiter::CancelToken, enrollment_session, peer_gone, position_session, ClientLink, Response,
    WorkerReply, CLIENT_ALIVE_POLL,
};
use crate::diagnostics::{OperationScope, VerificationHint};
use irlume_common::AuthGuidance;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

pub(super) struct ReplySender {
    sender: mpsc::Sender<WorkerReply>,
    notify: Weak<Mutex<Option<UnixStream>>>,
}

// A disconnected job can outlive its connection slot in the worker queue.
// The waiter owns both endpoints so the queued sender cannot retain a descriptor.
pub(super) struct Notification {
    reader: UnixStream,
    writer: Arc<Mutex<Option<UnixStream>>>,
    guidance: Option<Arc<VerificationHint>>,
    shown: Option<AuthGuidance>,
    sent_events: usize,
    /// Dedicated notification slot for opt-in display brightness boost
    /// advisories, isolated from `guidance` and `sent_events` so boost frames
    /// never compete with `MAX_GUIDANCE_EVENTS` or the reserved `Clear` slot.
    brightness_boost: Option<Arc<AtomicBool>>,
    boost_shown: bool,
    /// Boost frames written, within the reader's per-request
    /// `MAX_BRIGHTNESS_BOOST_EVENTS`, whose last slot stays free for a clear.
    boost_events: usize,
}

impl Notification {
    pub(super) fn enable_guidance(&mut self, scope: &mut OperationScope, extended: bool) {
        let hint = Arc::new(VerificationHint::new(extended));
        scope.guidance = Some(Arc::clone(&hint));
        self.guidance = Some(hint);
    }

    pub(super) fn enable_brightness_boost(&mut self, scope: &mut OperationScope) {
        let flag = Arc::new(AtomicBool::new(false));
        scope.brightness_boost = Some(Arc::clone(&flag));
        self.brightness_boost = Some(flag);
    }

    fn pump_brightness_boost(&mut self, stream: &UnixStream) -> io::Result<()> {
        let Some(flag) = &self.brightness_boost else {
            return Ok(());
        };
        let desired = flag.load(Ordering::Acquire);
        if self.boost_shown == desired {
            return Ok(());
        }
        // A raise needs a slot for its clear; the reader rejects any frame
        // past the budget, and with it the terminal reply.
        if desired && self.boost_events + 2 > irlume_common::MAX_BRIGHTNESS_BOOST_EVENTS {
            return Ok(());
        }
        if send_brightness_boost(desired, |line| {
            enrollment_session::try_write_optional(stream, line)
        })? {
            self.boost_shown = desired;
            self.boost_events += 1;
        }
        Ok(())
    }

    /// The clear a terminal reply must carry ahead of itself while a boost
    /// is shown. It is written inside that reply's admitted write, so it
    /// shares the reply's admission and write budget and never follows a
    /// withheld reply; the client also clears on a stream end.
    fn terminal_brightness_boost_clear(&self) -> Option<Response> {
        self.boost_shown
            .then_some(Response::BrightnessBoost { active: false })
    }

    fn pump_guidance(&mut self, stream: &UnixStream, now: Instant) -> io::Result<()> {
        let Some(hint) = &self.guidance else {
            return Ok(());
        };
        let extended = hint.is_extended();
        let desired = hint.desired_at(now, self.shown);
        if self.shown == desired {
            return Ok(());
        }
        let event = match desired {
            Some(next) => {
                // Always reserve the final slot of MAX_GUIDANCE_EVENTS for Clear
                // so a busy session never leaves a stale hint without budget.
                if extended && self.sent_events + 1 >= irlume_common::MAX_GUIDANCE_EVENTS {
                    return Ok(());
                }
                next
            }
            None => {
                if extended && self.sent_events >= irlume_common::MAX_GUIDANCE_EVENTS {
                    self.guidance = None;
                    return Ok(());
                }
                AuthGuidance::Clear
            }
        };
        if send_guidance(event, |line| {
            enrollment_session::try_write_optional(stream, line)
        })? {
            self.shown = desired;
            self.sent_events += 1;
            if (!extended && desired.is_none())
                || (extended && self.sent_events >= irlume_common::MAX_GUIDANCE_EVENTS)
            {
                self.guidance = None;
            }
        }
        Ok(())
    }
}

fn send_guidance(
    hint: AuthGuidance,
    write: impl FnOnce(&[u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut line = serde_json::to_vec(&Response::AuthGuidance(hint))?;
    line.push(b'\n');
    match write(&line) {
        Ok(0) => Ok(false),
        // A failed send queued no bytes. Resource pressure can drop a hint,
        // but must not cancel the verification waiting for its terminal reply.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) => Ok(false),
        Err(e) => Err(e),
        Ok(sent) if sent == line.len() => Ok(true),
        // A terminal reply must never be appended to an incomplete JSON line.
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial guidance frame",
        )),
    }
}

fn send_brightness_boost(
    active: bool,
    write: impl FnOnce(&[u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut line = serde_json::to_vec(&Response::BrightnessBoost { active })?;
    line.push(b'\n');
    match write(&line) {
        Ok(0) => Ok(false),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) => Ok(false),
        Err(e) => Err(e),
        Ok(sent) if sent == line.len() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial brightness boost frame",
        )),
    }
}

impl ReplySender {
    fn wake(&self) {
        let Some(writer) = self.notify.upgrade() else {
            return;
        };
        let socket = writer.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(socket) = socket {
            // Closing alone can wait for a forked child's copy. Drop still closes on error.
            let _ = socket.shutdown(std::net::Shutdown::Write);
        }
    }

    pub(super) fn send(&self, reply: WorkerReply) -> Result<(), mpsc::SendError<Box<WorkerReply>>> {
        let result = self.sender.send(reply);
        // Wake after publishing, not when the worker drops the sender after teardown.
        self.wake();
        result.map_err(|error| mpsc::SendError(Box::new(error.0)))
    }
}

impl Drop for ReplySender {
    fn drop(&mut self) {
        self.wake();
    }
}

pub(super) fn channel(notify: bool) -> (ReplySender, Receiver<WorkerReply>, Option<Notification>) {
    let (sender, answer) = mpsc::channel();
    // On descriptor exhaustion the original waiter still handles cancellation.
    let wake = match notify.then(UnixStream::pair) {
        Some(Ok((writer, reader))) => Some(Notification {
            reader,
            writer: Arc::new(Mutex::new(Some(writer))),
            guidance: None,
            shown: None,
            sent_events: 0,
            brightness_boost: None,
            boost_shown: false,
            boost_events: 0,
        }),
        _ => None,
    };
    let notify = wake
        .as_ref()
        .map(|w| Arc::downgrade(&w.writer))
        .unwrap_or_default();
    (ReplySender { sender, notify }, answer, wake)
}

pub(super) fn wait_verification(
    stream: UnixStream,
    answer: Receiver<WorkerReply>,
    link: &ClientLink,
    stop: &CancelToken,
    mut wake: Notification,
    deadline: Instant,
) -> io::Result<()> {
    // Ignore buffered input on the one-request socket. Shutdown still reports RDHUP.
    let mut fds = [stream.as_raw_fd(), wake.reader.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLRDHUP,
        revents: 0,
    });
    loop {
        let now = Instant::now();
        let mut left = deadline.saturating_duration_since(now);
        if wake.guidance.is_some() || wake.brightness_boost.is_some() {
            left = left.min(std::time::Duration::from_millis(100));
            if let Some(hint) = &wake.guidance {
                if let Some(until) = hint.active_until().filter(|until| *until > now) {
                    left = left.min(until.duration_since(now));
                }
            }
        }
        let ms = i32::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
        // SAFETY: both owners keep the descriptors alive and the two records are writable.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
        let interrupted = n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
        // Preserve the normal reply's admission, single write and accounting even on a tie.
        if let Ok(reply) = answer.try_recv() {
            return reply.respond_after(stream, wake.terminal_brightness_boost_clear().as_ref());
        }
        if (interrupted || n == 0) && Instant::now() < deadline {
            if n == 0 && (wake.guidance.is_some() || wake.brightness_boost.is_some()) {
                if peer_gone(&stream) {
                    link.abandon(stop);
                    return Ok(());
                }
                if let Err(error) = wake.pump_guidance(&stream, Instant::now()) {
                    link.abandon(stop);
                    return Err(error);
                }
                if let Err(error) = wake.pump_brightness_boost(&stream) {
                    link.abandon(stop);
                    return Err(error);
                }
            }
            continue;
        }
        if n > 0 && fds[0].revents != 0 && peer_gone(&stream) {
            link.abandon(stop);
            return Ok(());
        }
        link.abandon_timed_out(stop);
        return WorkerReply::from(Response::Error("request did not complete".into()))
            .respond_after(stream, wake.terminal_brightness_boost_clear().as_ref());
    }
}

/// Wait for the worker while checking this connection and pumping session events.
///
/// Polling notices departed clients while waiting for the worker's reply, so
/// their queued work becomes unclaimable or their running job is asked to stop.
///
/// The caller supplies the normal reply deadline; tests can exercise the same
/// expiration branch without waiting the full worker budget.
///
/// # Errors
///
/// Returns a session-pump, response-admission or write error.
pub(super) fn wait_and_respond(
    stream: UnixStream,
    answer: Receiver<WorkerReply>,
    link: &ClientLink,
    stop: &CancelToken,
    mut session_connection: Option<enrollment_session::Connection>,
    mut position_connection: Option<position_session::Connection>,
    deadline: Instant,
) -> io::Result<()> {
    let resp = loop {
        if let Some(connection) = &mut session_connection {
            if let Err(error) = connection.pump(&stream) {
                link.abandon(stop);
                return Err(error);
            }
        }
        if let Some(connection) = &mut position_connection {
            if let Err(error) = connection.pump(&stream) {
                link.abandon(stop);
                return Err(error);
            }
        }
        match answer.recv_timeout(CLIENT_ALIVE_POLL) {
            Ok(resp) => {
                if let Some(connection) = &mut position_connection {
                    connection.pump(&stream)?;
                }
                break resp;
            }
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    // Expiry ends every waiter, not only interactive sessions.
                    // The link asks only its own job to stop, under its lock.
                    link.abandon_timed_out(stop);
                    break Response::Error("request did not complete".into()).into();
                }
                if peer_gone(&stream) {
                    // Cancel only while this link owns the worker. Queued
                    // requests instead become unclaimable.
                    if link.abandon(stop) {
                        irlume_common::dlog!(
                            "client disconnected mid-request; asked the capture to stop"
                        );
                    }
                    return Ok(());
                }
            }
            // A missing worker reply keeps password fallback available.
            Err(RecvTimeoutError::Disconnected) => {
                break Response::Error("request did not complete".into()).into()
            }
        }
    };
    if let Some(connection) = &mut session_connection {
        connection.pump_final(&stream)?;
    }
    resp.respond(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    use std::time::Duration;

    fn read_reply(client: UnixStream) -> Response {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        read_response(&mut BufReader::new(client))
    }

    fn read_response(reader: &mut impl BufRead) -> Response {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("one complete response")
    }

    #[test]
    fn guidance_expires_without_worker_progress_and_keeps_terminal_delivery() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use irlume_common::AuthGuidance;
        let mut scope =
            crate::diagnostics::DiagnosticState::default().begin(OperationClass::Authentication);
        let (tx, rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        wake.enable_guidance(&mut scope, false);
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut reader = BufReader::new(client);
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        std::thread::scope(|s| {
            let waiter = s.spawn(|| {
                wait_verification(
                    server,
                    rx,
                    &link,
                    &stop,
                    wake,
                    Instant::now() + Duration::from_secs(6),
                )
            });
            scope.verification_guidance(Some((
                AuthGuidance::LookTowardCamera,
                Instant::now() + Duration::from_secs(1),
            )));
            assert!(matches!(
                read_response(&mut reader),
                Response::AuthGuidance(AuthGuidance::LookTowardCamera)
            ));
            assert!(matches!(
                read_response(&mut reader),
                Response::AuthGuidance(AuthGuidance::Clear)
            ));
            scope.verification_guidance(Some((
                AuthGuidance::LookTowardCamera,
                Instant::now() + Duration::from_secs(5),
            )));
            tx.send(Response::Error("terminal".into()).into()).unwrap();
            assert!(matches!(read_response(&mut reader),Response::Error(s) if s=="terminal"));
            waiter.join().unwrap().unwrap();
        });
        assert!(!stop.cancel_requested());
    }

    #[test]
    fn guidance_is_request_local_and_does_not_outlive_a_clear() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        let state = crate::diagnostics::DiagnosticState::default();
        let mut scope = state.begin(OperationClass::Authentication);
        let other = state.begin(OperationClass::Authentication);
        let (tx, rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        assert!(!scope.wants_verification_guidance());
        wake.enable_guidance(&mut scope, false);
        assert!(scope.clone().wants_verification_guidance());
        assert!(!other.wants_verification_guidance());
        scope.verification_guidance(Some((
            AuthGuidance::LookTowardCamera,
            Instant::now() + Duration::from_secs(3),
        )));
        scope.verification_guidance(None);
        let (server, client) = UnixStream::pair().unwrap();
        wake.pump_guidance(&server, Instant::now()).unwrap();
        tx.send(Response::Error("terminal".into()).into()).unwrap();
        wait_verification(
            server,
            rx,
            &ClientLink::default(),
            &CancelToken::new(),
            wake,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        assert!(matches!(read_reply(client),Response::Error(s) if s=="terminal"));
    }

    #[test]
    fn guidance_clear_survives_a_new_streak_between_polls() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        let mut scope =
            crate::diagnostics::DiagnosticState::default().begin(OperationClass::Authentication);
        let (_tx, _rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        wake.enable_guidance(&mut scope, false);
        let (server, client) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(client);
        let now = Instant::now();
        let deadline = now + Duration::from_secs(5);
        scope.verification_guidance(Some((AuthGuidance::LookTowardCamera, deadline)));
        wake.pump_guidance(&server, now).unwrap();
        scope.verification_guidance(None);
        scope.verification_guidance(Some((AuthGuidance::LookTowardCamera, deadline)));
        wake.pump_guidance(&server, now).unwrap();
        scope.verification_guidance(Some((AuthGuidance::LookTowardCamera, deadline)));
        wake.pump_guidance(&server, now).unwrap();
        drop(server);
        assert!(matches!(
            read_response(&mut reader),
            Response::AuthGuidance(AuthGuidance::LookTowardCamera)
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::AuthGuidance(AuthGuidance::Clear)
        ));
        assert!(reader.fill_buf().unwrap().is_empty());
    }

    #[test]
    fn guidance_unsent_hint_can_be_replaced_and_disconnect_cancels_under_pressure() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use std::io::{Read, Write};
        let mut scope =
            crate::diagnostics::DiagnosticState::default().begin(OperationClass::Authentication);
        let (_tx, rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        wake.enable_guidance(&mut scope, false);
        let (mut server, mut client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        let fill = |socket: &mut UnixStream| {
            socket.set_nonblocking(true).unwrap();
            let mut filled = 0;
            loop {
                match socket.write(&[0; 4096]) {
                    Ok(n) if n != 0 => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    other => panic!("socket fixture {other:?}"),
                }
                assert!(filled < 2_000_000);
            }
            socket.set_nonblocking(false).unwrap();
            filled
        };
        let filled = fill(&mut server);
        scope.verification_guidance(Some((AuthGuidance::LookTowardCamera, deadline)));
        wake.pump_guidance(&server, Instant::now()).unwrap();
        assert!(wake.shown.is_none());
        scope.verification_guidance(None);
        client.read_exact(&mut vec![0; filled]).unwrap();
        wake.pump_guidance(&server, Instant::now()).unwrap();
        assert!(wake.shown.is_none());
        scope.verification_guidance(Some((AuthGuidance::LookTowardCamera, deadline)));
        wake.pump_guidance(&server, Instant::now()).unwrap();
        assert_eq!(wake.shown, Some(AuthGuidance::LookTowardCamera));
        assert!(matches!(
            read_response(&mut BufReader::new(&client)),
            Response::AuthGuidance(AuthGuidance::LookTowardCamera)
        ));
        fill(&mut server);
        scope.verification_guidance(None);
        wake.pump_guidance(&server, Instant::now()).unwrap();
        assert_eq!(wake.shown, Some(AuthGuidance::LookTowardCamera));
        let link = ClientLink::default();
        assert!(link.claim());
        let stop = CancelToken::new();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        wait_verification(server, rx, &link, &stop, wake, deadline).unwrap();
        assert!(stop.cancel_requested());
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        assert!(rest.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn guidance_resource_pressure_leaves_the_terminal_reply_deliverable() -> io::Result<()> {
        use irlume_common::AuthGuidance::LookTowardCamera;
        for errno in [libc::ENOBUFS, libc::ENOMEM] {
            let (server, client) = UnixStream::pair()?;
            let sent = send_guidance(LookTowardCamera, |_| {
                Err(io::Error::from_raw_os_error(errno))
            })?;
            assert!(!sent);
            WorkerReply::from(Response::Error("terminal".into())).respond(server)?;
            assert!(matches!(read_reply(client), Response::Error(s) if s == "terminal"));
        }
        let broken = send_guidance(LookTowardCamera, |_| Err(io::ErrorKind::BrokenPipe.into()));
        assert_eq!(broken.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        Ok(())
    }

    #[test]
    fn guidance_write_never_blocks_or_continues_after_a_partial_line() {
        use irlume_common::AuthGuidance::LookTowardCamera;
        assert!(!send_guidance(LookTowardCamera, |_| Ok(0)).unwrap());
        assert!(send_guidance(LookTowardCamera, |_| Ok(1)).is_err());
        assert!(send_guidance(LookTowardCamera, |line| Ok(line.len())).unwrap());
    }

    #[test]
    fn legacy_guidance_mode_collapses_detailed_hints_and_keeps_one_show_one_clear() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use irlume_common::AuthGuidance::{CenterFace, Clear, LookTowardCamera, MoveCloser};

        let now = Instant::now();
        let deadline = now + Duration::from_secs(5);

        // Legacy mode (extended = false): ignores non-LookTowardCamera hints,
        // and emits at most one LookTowardCamera and one Clear.
        {
            let mut scope = crate::diagnostics::DiagnosticState::default()
                .begin(OperationClass::Authentication);
            let (_tx, _rx, wake) = channel(true);
            let mut wake = wake.unwrap();
            wake.enable_guidance(&mut scope, false);
            assert!(scope.wants_verification_guidance());
            assert!(!scope.wants_extended_verification_guidance());
            let (server, client) = UnixStream::pair().unwrap();
            let mut reader = BufReader::new(client);

            scope.verification_guidance(Some((MoveCloser, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            scope.verification_guidance(Some((LookTowardCamera, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            scope.verification_guidance(Some((CenterFace, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            // After the one clear, further LookTowardCamera events are ignored.
            scope.verification_guidance(Some((LookTowardCamera, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            drop(server);

            assert!(matches!(
                read_response(&mut reader),
                Response::AuthGuidance(LookTowardCamera)
            ));
            assert!(matches!(
                read_response(&mut reader),
                Response::AuthGuidance(Clear)
            ));
            assert!(reader.fill_buf().unwrap().is_empty());
        }

        // Extended mode (extended = true): streams MoveCloser -> CenterFace -> Clear
        // cleanly, deduplicates identical hints, and allows a later hint after Clear.
        {
            let mut scope = crate::diagnostics::DiagnosticState::default()
                .begin(OperationClass::Authentication);
            let (_tx, _rx, wake) = channel(true);
            let mut wake = wake.unwrap();
            wake.enable_guidance(&mut scope, true);
            assert!(scope.wants_verification_guidance());
            assert!(scope.wants_extended_verification_guidance());
            let (server, client) = UnixStream::pair().unwrap();
            let mut reader = BufReader::new(client);

            scope.verification_guidance(Some((MoveCloser, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            // Duplicate pump emits nothing.
            wake.pump_guidance(&server, now).unwrap();
            scope.verification_guidance(Some((CenterFace, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            scope.verification_guidance(None);
            wake.pump_guidance(&server, now).unwrap();
            scope.verification_guidance(Some((LookTowardCamera, deadline)));
            wake.pump_guidance(&server, now).unwrap();
            drop(server);

            for expected in [MoveCloser, CenterFace, Clear, LookTowardCamera] {
                assert!(matches!(
                    read_response(&mut reader),
                    Response::AuthGuidance(got) if got == expected
                ));
            }
            assert!(reader.fill_buf().unwrap().is_empty());
        }
    }

    #[test]
    fn notified_descriptor_budget_follows_the_waiter_lifetime() {
        if crate::test_support::isolated(
            "worker_wait::tests::notified_descriptor_budget_follows_the_waiter_lifetime",
        ) {
            return;
        }
        let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let capacity = crate::connection_slots::TOTAL;
        let slots = std::sync::Arc::new(crate::connection_slots::ConnectionSlots::new());
        let stop = CancelToken::new();
        let base = count();
        let mut waiting = Vec::new();
        for _ in 0..capacity {
            let slot = slots.take(Some(0)).unwrap();
            let (tx, rx, wake) = channel(true);
            let (server, client) = UnixStream::pair().unwrap();
            waiting.push((slot, tx, rx, wake.unwrap(), server, client));
        }
        assert!(slots.take(Some(0)).is_err());
        // Each test client also lives in this process.
        assert_eq!(count() - base - capacity, 3 * capacity);
        let mut queued = Vec::new();
        for (slot, tx, rx, wake, server, client) in waiting {
            let link = ClientLink::default();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            wait_verification(
                server,
                rx,
                &link,
                &stop,
                wake,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(!link.claim() && !stop.cancel_requested());
            drop(slot);
            queued.push(tx);
        }
        assert_eq!(
            count(),
            base,
            "cancelled links must release both notification descriptors before worker retirement"
        );
        drop(queued);
        assert_eq!(count(), base);
    }

    #[test]
    fn notified_reply_and_sender_loss_do_not_wait_for_inherited_fd_close() {
        for publish in [true, false] {
            let (tx, rx, wake) = channel(true);
            let inherited = wake
                .as_ref()
                .unwrap()
                .writer
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .try_clone()
                .unwrap();
            let (server, client) = UnixStream::pair().unwrap();
            let link = ClientLink::default();
            let stop = CancelToken::new();
            assert!(link.claim());
            if publish {
                tx.send(Response::Ok("fixture".into()).into()).unwrap();
            } else {
                drop(tx);
            }
            let deadline = Instant::now() + Duration::from_millis(500);
            wait_verification(server, rx, &link, &stop, wake.unwrap(), deadline).unwrap();
            assert!(
                Instant::now() < deadline,
                "notification blocked behind duplicated descriptor"
            );
            drop(inherited);
            let reply = read_reply(client);
            if publish {
                assert!(matches!(reply,Response::Ok(s) if s=="fixture"));
            } else {
                assert!(matches!(reply, Response::Error(_)));
            }
            assert_eq!(stop.cancel_requested(), !publish);
        }
    }

    #[test]
    fn notified_timeout_or_sender_loss_never_strands_an_owner() {
        for lost in [false, true] {
            let (tx, rx, wake) = channel(true);
            let (server, client) = UnixStream::pair().unwrap();
            let link = ClientLink::default();
            let stop = CancelToken::new();
            assert!(link.claim());
            let deadline = Instant::now() + Duration::from_millis(if lost { 2000 } else { 10 });
            if lost {
                drop(tx);
            }
            wait_verification(server, rx, &link, &stop, wake.unwrap(), deadline).unwrap();
            assert_eq!(Instant::now() < deadline, lost);
            assert!(stop.cancel_requested());
            assert!(
                matches!(read_reply(client),Response::Error(s) if s=="request did not complete")
            );
            link.released();
            stop.reset();
            assert!(!link.abandon(&stop));
            assert!(!stop.cancel_requested());
        }
    }

    #[test]
    fn notified_wait_expires_a_queued_job_without_stopping_the_owner() {
        let (_tx, rx, wake) = channel(true);
        let (server, client) = UnixStream::pair().unwrap();
        let link = ClientLink::default();
        let stop = CancelToken::new();
        wait_verification(server, rx, &link, &stop, wake.unwrap(), Instant::now()).unwrap();
        assert!(!link.claim());
        assert!(!stop.cancel_requested());
        assert!(matches!(read_reply(client), Response::Error(_)));
    }

    #[test]
    fn waiter_deadline_expiry_classifies_as_failed_not_cancelled() {
        use irlume_common::diagnostics::CategoricalOutcome;

        // wait_and_respond deadline expiry -> TimedOut -> Failed (even if handler returns Cancelled/Error).
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        expire_waiter(&link, &stop, None, None);
        let abandoned = link.released();
        assert_eq!(abandoned, Some(crate::AbandonReason::TimedOut));
        assert_eq!(
            crate::categorical_outcome_for(&Response::Error("interrupted".into()), None, abandoned,),
            CategoricalOutcome::Failed
        );

        // wait_verification deadline expiry -> TimedOut -> Failed.
        let (_tx, rx, wake) = channel(true);
        let (server, client) = UnixStream::pair().unwrap();
        let vlink = ClientLink::default();
        let vstop = CancelToken::new();
        assert!(vlink.claim());
        wait_verification(server, rx, &vlink, &vstop, wake.unwrap(), Instant::now()).unwrap();
        assert!(matches!(
            read_reply(client),
            Response::Error(s) if s == "request did not complete"
        ));
        let vabandoned = vlink.released();
        assert_eq!(vabandoned, Some(crate::AbandonReason::TimedOut));
        assert_eq!(
            crate::categorical_outcome_for(
                &Response::Error("interrupted".into()),
                None,
                vabandoned,
            ),
            CategoricalOutcome::Failed
        );

        // wait_verification genuine client disconnect -> ClientDisconnected -> Cancelled.
        let (_dtx, drx, dwake) = channel(true);
        let (dserver, dclient) = UnixStream::pair().unwrap();
        let dlink = ClientLink::default();
        let dstop = CancelToken::new();
        assert!(dlink.claim());
        drop(dclient);
        wait_verification(
            dserver,
            drx,
            &dlink,
            &dstop,
            dwake.unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let dabandoned = dlink.released();
        assert_eq!(dabandoned, Some(crate::AbandonReason::ClientDisconnected));
        assert_eq!(
            crate::categorical_outcome_for(
                &Response::Error("interrupted".into()),
                None,
                dabandoned,
            ),
            CategoricalOutcome::Cancelled
        );

        // wait_and_respond genuine client disconnect -> ClientDisconnected -> Cancelled.
        let (_otx, orx) = mpsc::channel();
        let (oserver, oclient) = UnixStream::pair().unwrap();
        let olink = ClientLink::default();
        let ostop = CancelToken::new();
        assert!(olink.claim());
        drop(oclient);
        wait_and_respond(
            oserver,
            orx,
            &olink,
            &ostop,
            None,
            None,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let oabandoned = olink.released();
        assert_eq!(oabandoned, Some(crate::AbandonReason::ClientDisconnected));
        assert_eq!(
            crate::categorical_outcome_for(
                &Response::Error("interrupted".into()),
                None,
                oabandoned,
            ),
            CategoricalOutcome::Cancelled
        );
    }

    #[test]
    fn notified_early_and_ordinary_replies_do_not_wait_for_sender_drop() {
        for early in [true, false] {
            let (tx, rx, wake) = channel(true);
            let (server, client) = UnixStream::pair().unwrap();
            let stop = CancelToken::new();
            let link = ClientLink::default();
            assert!(link.claim());
            let reply = Response::Ok("sole reply".into());
            if early {
                let mut delivery = crate::Delivery::attached(&tx, Instant::now());
                assert!(delivery.send(reply.into(), &mut None));
                assert!(delivery.send(Response::Error("duplicate".into()).into(), &mut None));
            } else {
                link.released();
                tx.send(reply.into()).unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            wait_verification(server, rx, &link, &stop, wake.unwrap(), deadline).unwrap();
            assert!(
                Instant::now() < deadline,
                "notification was delayed until the backstop"
            );
            assert!(matches!(read_reply(client),Response::Ok(s) if s=="sole reply"));
            assert!(!stop.cancel_requested());
            drop(tx);
        }
    }

    #[test]
    fn notified_allocation_failure_retains_the_original_waiter() {
        if crate::test_support::isolated(
            "worker_wait::tests::notified_allocation_failure_retains_the_original_waiter",
        ) {
            return;
        }
        let (server, client) = UnixStream::pair().unwrap();
        let mut original = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: original is writable storage for the inherited limits.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) };
        assert_eq!(rc, 0);
        let limit = libc::rlimit {
            rlim_cur: 0,
            ..original
        };
        // SAFETY: limit is initialized; only this isolated child is affected.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        let (tx, rx, wake) = channel(true);
        // SAFETY: restore the saved limits so coverage can open its output at exit.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) };
        assert_eq!(rc, 0);
        assert!(wake.is_none());
        let link = ClientLink::default();
        let stop = CancelToken::new();
        assert!(link.claim());
        tx.send(Response::Ok("fallback".into()).into()).unwrap();
        wait_and_respond(
            server,
            rx,
            &link,
            &stop,
            None,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(read_reply(client),Response::Ok(s) if s=="fallback"));
        assert!(!stop.cancel_requested());
    }

    fn expire_waiter(
        link: &ClientLink,
        stop: &CancelToken,
        session: Option<enrollment_session::Connection>,
        position: Option<position_session::Connection>,
    ) {
        let (reply, answer) = mpsc::channel();
        let (server, client) = UnixStream::pair().unwrap();
        wait_and_respond(
            server,
            answer,
            link,
            stop,
            session,
            position,
            Instant::now(),
        )
        .unwrap();
        // Keep the sender alive through the wait so only Timeout can end it.
        drop(reply);
        assert!(matches!(
            read_reply(client),
            Response::Error(message) if message == "request did not complete"
        ));
    }

    #[test]
    fn expired_ordinary_waiter_abandons_queued_request_without_stopping_owner() {
        let stop = CancelToken::new();
        let owner = ClientLink::default();
        assert!(owner.claim());
        let queued = ClientLink::default();

        expire_waiter(&queued, &stop, None, None);

        assert!(
            !stop.stop_requested(),
            "a queued timeout must not stop the worker's other request"
        );
        assert!(
            !queued.claim(),
            "a timed-out queued request must not become claimable"
        );
        assert!(matches!(*owner.lock(), crate::ClientState::Running));
    }

    #[test]
    fn expired_ordinary_waiter_stops_its_own_running_request() {
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());

        expire_waiter(&link, &stop, None, None);

        assert!(
            stop.cancel_requested(),
            "waiter expiry must cancel its own running request"
        );
        assert!(!link.claim(), "an expired request must not restart");
    }

    #[test]
    fn late_waiter_expiry_does_not_stop_the_next_owner() {
        let stop = CancelToken::new();
        let previous = ClientLink::default();
        assert!(previous.claim());
        previous.released();
        let next = ClientLink::default();
        assert!(next.claim());

        expire_waiter(&previous, &stop, None, None);

        assert!(
            !stop.stop_requested(),
            "late expiry must not stop the next job"
        );
        assert!(!previous.claim());
        assert!(matches!(*next.lock(), crate::ClientState::Running));
    }

    #[test]
    fn session_waiter_expiry_keeps_its_existing_cancellation() {
        for enrollment in [true, false] {
            let stop = CancelToken::new();
            let link = ClientLink::default();
            assert!(link.claim());
            let (_enrollment_worker, session) = if enrollment {
                let (worker, connection) = enrollment_session::channel(stop.clone());
                (Some(worker), Some(connection))
            } else {
                (None, None)
            };
            let (_position_worker, position) = if enrollment {
                (None, None)
            } else {
                let (worker, connection) = position_session::channel(stop.clone());
                (Some(worker), Some(connection))
            };

            expire_waiter(&link, &stop, session, position);

            assert!(stop.cancel_requested());
            assert!(!link.claim());
        }
    }

    #[test]
    fn available_reply_is_written_without_abandoning_its_request() {
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        let (reply, answer) = mpsc::channel();
        assert!(reply.send(Response::Ok("ready".into()).into()).is_ok());
        let (server, client) = UnixStream::pair().unwrap();

        wait_and_respond(server, answer, &link, &stop, None, None, Instant::now()).unwrap();

        assert!(matches!(read_reply(client), Response::Ok(message) if message == "ready"));
        assert!(!stop.stop_requested());
        assert!(matches!(*link.lock(), crate::ClientState::Running));
    }

    #[test]
    fn session_event_is_written_before_an_already_available_reply() {
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        let (worker, connection) = enrollment_session::channel(stop.clone());
        worker.started().unwrap();
        let (reply, answer) = mpsc::channel();
        assert!(reply.send(Response::Ok("ready".into()).into()).is_ok());
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        wait_and_respond(
            server,
            answer,
            &link,
            &stop,
            Some(connection),
            None,
            Instant::now(),
        )
        .unwrap();

        let mut reader = BufReader::new(client);
        assert!(matches!(
            read_response(&mut reader),
            Response::EnrollmentSession(irlume_common::EnrollmentEvent::Started)
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::Ok(message) if message == "ready"
        ));
        assert!(!stop.stop_requested());
        assert!(matches!(*link.lock(), crate::ClientState::Running));
    }

    #[test]
    fn brightness_boost_uses_isolated_slot_and_clears_strictly_before_auth_result() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use irlume_common::AuthGuidance::{CenterFace, MoveCloser};

        let mut scope =
            crate::diagnostics::DiagnosticState::default().begin(OperationClass::Authentication);
        let (tx, rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        assert!(!scope.wants_brightness_boost());
        wake.enable_guidance(&mut scope, true);
        wake.enable_brightness_boost(&mut scope);
        assert!(scope.wants_brightness_boost());

        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(5);

        // Emit BrightnessBoost { active: true } alongside guidance without consuming
        // guidance's sent_events budget.
        scope.brightness_boost(true);
        wake.pump_brightness_boost(&server).unwrap();
        assert_eq!(wake.sent_events, 0);
        assert!(wake.boost_shown);

        scope.verification_guidance(Some((MoveCloser, deadline)));
        wake.pump_guidance(&server, now).unwrap();
        scope.verification_guidance(Some((CenterFace, deadline)));
        wake.pump_guidance(&server, now).unwrap();
        assert_eq!(wake.sent_events, 2);

        // Worker finishes while boost is still active: wait_verification MUST emit
        // BrightnessBoost { active: false } strictly BEFORE terminal AuthResult.
        tx.send(
            Response::AuthResult {
                granted: false,
                score: 0.0,
                live: false,
                reason: "denied".into(),
                refused_by_policy: false,
                declined_by_gesture: false,
                situation: String::new(),
                cause: None,
                tier: None,
            }
            .into(),
        )
        .unwrap();
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        wait_verification(server, rx, &link, &stop, wake, deadline).unwrap();

        let mut reader = BufReader::new(client);
        assert!(matches!(
            read_response(&mut reader),
            Response::BrightnessBoost { active: true }
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::AuthGuidance(MoveCloser)
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::AuthGuidance(CenterFace)
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::BrightnessBoost { active: false }
        ));
        assert!(matches!(
            read_response(&mut reader),
            Response::AuthResult { granted: false, .. }
        ));
    }

    #[test]
    fn brightness_boost_preserves_reserved_clear_slot_at_max_guidance_and_clears_on_drop_and_service_only(
    ) {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use irlume_common::AuthGuidance::{CenterFace, Clear, MoveCloser};
        use irlume_common::MAX_GUIDANCE_EVENTS;

        // 1) Saturating all MAX_GUIDANCE_EVENTS - 1 hints while boost is active
        // must still preserve the reserved AuthGuidance::Clear slot.
        {
            let (_tx, _rx, wake) = channel(true);
            let mut wake = wake.unwrap();
            let mut scope = crate::diagnostics::DiagnosticState::default()
                .begin(OperationClass::Authentication);
            wake.enable_guidance(&mut scope, true);
            wake.enable_brightness_boost(&mut scope);
            let (server, client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let now = Instant::now();
            let deadline = now + Duration::from_secs(5);
            scope.brightness_boost(true);
            wake.pump_brightness_boost(&server).unwrap();
            for i in 0..(MAX_GUIDANCE_EVENTS - 1) {
                let hint = if i % 2 == 0 { MoveCloser } else { CenterFace };
                scope.verification_guidance(Some((hint, deadline)));
                wake.pump_guidance(&server, now).unwrap();
            }
            assert_eq!(wake.sent_events, MAX_GUIDANCE_EVENTS - 1);
            // Reserved slot 32 must still deliver Clear even with boost active.
            scope.verification_guidance(None);
            wake.pump_guidance(&server, now).unwrap();
            assert_eq!(wake.sent_events, MAX_GUIDANCE_EVENTS);
            let mut reader = BufReader::new(client);
            assert!(matches!(
                read_response(&mut reader),
                Response::BrightnessBoost { active: true }
            ));
            for i in 0..(MAX_GUIDANCE_EVENTS - 1) {
                let expected = if i % 2 == 0 { MoveCloser } else { CenterFace };
                assert!(matches!(
                    read_response(&mut reader),
                    Response::AuthGuidance(h) if h == expected
                ));
            }
            assert!(matches!(
                read_response(&mut reader),
                Response::AuthGuidance(Clear)
            ));
        }

        // 2) Service-only boost (guidance: None, brightness_boost: Some) on worker
        // sender drop emits BrightnessBoost { active: false } strictly before Error.
        {
            let (tx, rx, wake) = channel(true);
            let mut wake = wake.unwrap();
            let mut scope = crate::diagnostics::DiagnosticState::default()
                .begin(OperationClass::Authentication);
            wake.enable_brightness_boost(&mut scope);
            assert!(wake.guidance.is_none());
            assert!(wake.brightness_boost.is_some());
            let (server, client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            scope.brightness_boost(true);
            wake.pump_brightness_boost(&server).unwrap();
            drop(tx);
            let stop = CancelToken::new();
            let link = ClientLink::default();
            assert!(link.claim());
            wait_verification(
                server,
                rx,
                &link,
                &stop,
                wake,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            let mut reader = BufReader::new(client);
            assert!(matches!(
                read_response(&mut reader),
                Response::BrightnessBoost { active: true }
            ));
            assert!(matches!(
                read_response(&mut reader),
                Response::BrightnessBoost { active: false }
            ));
            assert!(matches!(read_response(&mut reader), Response::Error(_)));
        }

        // 3) When boost was never shown, the terminal reply carries no clear.
        {
            let (tx, rx, wake) = channel(true);
            let mut wake = wake.unwrap();
            let mut scope = crate::diagnostics::DiagnosticState::default()
                .begin(OperationClass::Authentication);
            wake.enable_brightness_boost(&mut scope);
            let (server, client) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            tx.send(
                Response::AuthResult {
                    granted: true,
                    score: 0.9,
                    live: true,
                    reason: "ok".into(),
                    refused_by_policy: false,
                    declined_by_gesture: false,
                    situation: String::new(),
                    cause: None,
                    tier: None,
                }
                .into(),
            )
            .unwrap();
            let stop = CancelToken::new();
            let link = ClientLink::default();
            assert!(link.claim());
            wait_verification(
                server,
                rx,
                &link,
                &stop,
                wake,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            let mut reader = BufReader::new(client);
            assert!(matches!(
                read_response(&mut reader),
                Response::AuthResult { granted: true, .. }
            ));
        }
    }

    /// The opted-in reader rejects a request's frame past
    /// `MAX_BRIGHTNESS_BOOST_EVENTS` and loses its terminal reply, so the
    /// waiter never sends one, keeping the last slot for the clear.
    #[test]
    fn brightness_boost_frames_stay_within_the_reader_budget_and_end_cleared() {
        use irlume_common::diagnostics::{DiagnosticSink, OperationClass};
        use irlume_common::MAX_BRIGHTNESS_BOOST_EVENTS;

        let mut scope =
            crate::diagnostics::DiagnosticState::default().begin(OperationClass::Authentication);
        let (tx, rx, wake) = channel(true);
        let mut wake = wake.unwrap();
        wake.enable_brightness_boost(&mut scope);
        let (server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for _ in 0..MAX_BRIGHTNESS_BOOST_EVENTS {
            scope.brightness_boost(true);
            wake.pump_brightness_boost(&server).unwrap();
            scope.brightness_boost(false);
            wake.pump_brightness_boost(&server).unwrap();
        }
        // Raised again with no slot left for its clear: never shown.
        scope.brightness_boost(true);
        wake.pump_brightness_boost(&server).unwrap();
        tx.send(Response::Error("denied".into()).into()).unwrap();
        let stop = CancelToken::new();
        let link = ClientLink::default();
        assert!(link.claim());
        wait_verification(
            server,
            rx,
            &link,
            &stop,
            wake,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();

        let mut reader = BufReader::new(client);
        let mut frames = Vec::new();
        let terminal = loop {
            match read_response(&mut reader) {
                Response::BrightnessBoost { active } => frames.push(active),
                other => break other,
            }
        };
        assert!(matches!(terminal, Response::Error(message) if message == "denied"));
        assert_eq!(frames.len(), MAX_BRIGHTNESS_BOOST_EVENTS);
        assert!(frames
            .iter()
            .enumerate()
            .all(|(index, active)| *active == (index % 2 == 0)));
        assert!(reader.fill_buf().unwrap().is_empty());
    }
}

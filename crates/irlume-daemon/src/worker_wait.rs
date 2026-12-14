// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Connection-side worker waiting, session pumping and final response.

use super::{
    arbiter::CancelToken, enrollment_session, peer_gone, position_session, ClientLink, Response,
    WorkerReply, CLIENT_ALIVE_POLL,
};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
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
    wake: Notification,
    deadline: Instant,
) -> io::Result<()> {
    // Ignore buffered input on the one-request socket. Shutdown still reports RDHUP.
    let mut fds = [stream.as_raw_fd(), wake.reader.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLRDHUP,
        revents: 0,
    });
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let ms = i32::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
        // SAFETY: both owners keep the descriptors alive and the two records are writable.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) };
        let interrupted = n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
        // Preserve the normal reply's admission, single write and accounting even on a tie.
        if let Ok(reply) = answer.try_recv() {
            return reply.respond(stream);
        }
        if (interrupted || n == 0) && Instant::now() < deadline {
            continue;
        }
        link.abandon(stop);
        if n > 0 && fds[0].revents != 0 && peer_gone(&stream) {
            return Ok(());
        }
        return WorkerReply::from(Response::Error("request did not complete".into()))
            .respond(stream);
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
                    link.abandon(stop);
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
}

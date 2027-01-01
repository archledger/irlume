// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Bounded interaction on one authorized enrollment connection.
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use irlume_auth::EnrollmentObserver;
use irlume_common::{EnrollmentDecision, EnrollmentEvent, FramingPosition, Response};
use irlume_core::storage::MAX_SCANS_PER_PROFILE;

type FramingSlot = Arc<Mutex<Option<EnrollmentEvent>>>;

struct SeatOwner {
    uid: u32,
    holds_active_seat: Box<dyn Fn(u32) -> Option<bool> + Send>,
}

// A partially written framing line must finish before the next wire line.
// Keep room for all required events while it yields to a slow reader: each
// capture stage can restart once, plus Started and at most two merge prompts.
const GUIDED_EVENT_CAPACITY: usize = 2 * MAX_SCANS_PER_PROFILE + 3;

pub(super) struct Worker {
    events: SyncSender<EnrollmentEvent>,
    decisions: Receiver<bool>,
    stop: super::arbiter::CancelToken,
    revoked: Arc<AtomicBool>,
    deadline: Instant,
    framing: Option<FramingSlot>,
}

pub(super) struct Connection {
    events: Receiver<EnrollmentEvent>,
    decisions: SyncSender<bool>,
    revoked: Arc<AtomicBool>,
    seat_owner: Option<SeatOwner>,
    waiting: bool,
    input: Vec<u8>,
    framing: Option<FramingSlot>,
    optional_tail: Vec<u8>,
}

#[cfg(test)]
pub(super) fn channel(stop: super::arbiter::CancelToken) -> (Worker, Connection) {
    channel_with_framing(stop, false)
}

pub(super) fn channel_with_framing(
    stop: super::arbiter::CancelToken,
    framing: bool,
) -> (Worker, Connection) {
    let (events, read_events) = mpsc::sync_channel(if framing { GUIDED_EVENT_CAPACITY } else { 8 });
    let (decisions, read_decisions) = mpsc::sync_channel(1);
    let framing = framing.then(|| Arc::new(Mutex::new(None)));
    let revoked = Arc::new(AtomicBool::new(false));
    (
        Worker {
            events,
            decisions: read_decisions,
            stop,
            revoked: Arc::clone(&revoked),
            deadline: Instant::now() + super::WORKER_REPLY_TIMEOUT,
            framing: framing.clone(),
        },
        Connection {
            events: read_events,
            decisions,
            revoked,
            seat_owner: None,
            waiting: false,
            input: Vec::new(),
            framing,
            optional_tail: Vec::new(),
        },
    )
}

fn stopped() -> irlume_common::Error {
    irlume_common::Error::Preempted("enrollment stopped; pending scans were not saved".into())
}

impl Worker {
    pub(super) fn started(&self) -> irlume_common::Result<()> {
        self.send(EnrollmentEvent::Started)
    }

    fn send(&self, event: EnrollmentEvent) -> irlume_common::Result<()> {
        self.check()?;
        self.events.try_send(event).map_err(|_| stopped())
    }
}

impl EnrollmentObserver for Worker {
    fn check(&self) -> irlume_common::Result<()> {
        if self.stop.stop_requested()
            || self.revoked.load(Ordering::SeqCst)
            || Instant::now() >= self.deadline
        {
            Err(stopped())
        } else {
            Ok(())
        }
    }

    fn progress(&self, captured: usize, target: usize) -> irlume_common::Result<()> {
        self.send(EnrollmentEvent::Progress { captured, target })
    }

    fn wants_framing(&self) -> bool {
        self.framing.is_some()
    }

    fn framing(&self, position: Option<FramingPosition>) {
        if self.check().is_err() {
            return;
        }
        if let Some(mut slot) = self.framing.as_ref().and_then(|slot| slot.try_lock().ok()) {
            let sampled_mono_ms = irlume_common::enrollment_monotonic_ms();
            *slot = sampled_mono_ms.map(|sampled_mono_ms| EnrollmentEvent::Framing {
                position: position.filter(|position| position.in_bounds()),
                sampled_mono_ms,
            });
        }
    }

    fn confirm_merge(&self, profile: &str, remaining: usize) -> irlume_common::Result<()> {
        self.send(EnrollmentEvent::Merge {
            profile: profile.into(),
            remaining,
        })?;
        let deadline = self.deadline.min(Instant::now() + Duration::from_secs(60));
        loop {
            self.check()?;
            if Instant::now() >= deadline {
                return Err(stopped());
            }
            match self.decisions.recv_timeout(Duration::from_millis(100)) {
                Ok(true) => return self.check(),
                Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => return Err(stopped()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl Connection {
    pub(super) fn with_seat_owner(self, uid: u32) -> Self {
        self.with_seat_check(uid, super::attempt_record::holds_an_active_seat)
    }

    pub(super) fn with_seat_check(
        mut self,
        uid: u32,
        holds_active_seat: impl Fn(u32) -> Option<bool> + Send + 'static,
    ) -> Self {
        if uid != 0 {
            self.seat_owner = Some(SeatOwner {
                uid,
                holds_active_seat: Box::new(holds_active_seat),
            });
        }
        self
    }

    fn check_active_seat(&self) -> io::Result<()> {
        let Some(owner) = &self.seat_owner else {
            return Ok(());
        };
        if (owner.holds_active_seat)(owner.uid) == Some(true) {
            return Ok(());
        }
        self.revoked.store(true, Ordering::SeqCst);
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "enrollment owner no longer holds an active local seat",
        ))
    }

    /// Only the connection thread writes to the socket. A slow reader cannot
    /// hold the camera worker in a write syscall.
    pub(super) fn pump(&mut self, stream: &UnixStream) -> io::Result<()> {
        self.check_active_seat()?;
        self.pump_inner(stream, true)
    }

    pub(super) fn pump_final(&mut self, stream: &UnixStream) -> io::Result<()> {
        self.pump_inner(stream, false)
    }

    fn complete_optional_line(&mut self, mut stream: &UnixStream) -> io::Result<()> {
        if !self.optional_tail.is_empty() {
            stream.write_all(&self.optional_tail)?;
            self.optional_tail.clear();
        }
        Ok(())
    }

    fn pump_inner(&mut self, stream: &UnixStream, allow_optional: bool) -> io::Result<()> {
        if allow_optional {
            if !self.optional_tail.is_empty() {
                let sent = try_write_optional(stream, &self.optional_tail)?;
                self.optional_tail.drain(..sent);
                if !self.optional_tail.is_empty() {
                    // Do not dequeue control events or block on optional
                    // bytes. A later pump resumes this line before any other.
                    return Ok(());
                }
            }
        } else {
            // The final reply already uses the socket's write timeout. Finish
            // any line already started so the final reply stays decodable.
            self.complete_optional_line(stream)?;
        }
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, EnrollmentEvent::Merge { .. }) {
                if self.waiting {
                    return Err(io::Error::other("duplicate merge prompt"));
                }
                self.waiting = true;
                if let Some(mut slot) = self.framing.as_ref().and_then(|slot| slot.try_lock().ok())
                {
                    *slot = None;
                }
            }
            let mut line = serde_json::to_vec(&Response::EnrollmentSession(event))?;
            line.push(b'\n');
            (&*stream).write_all(&line)?;
        }
        if self.waiting {
            let mut bytes = [0u8; 64];
            // SAFETY: stream is a live fd and bytes is writable for its full
            // length. MSG_DONTWAIT affects this receive only.
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    return Ok(());
                }
                return Err(error);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "enrollment client left",
                ));
            }
            self.input.extend_from_slice(&bytes[..n as usize]);
            if self.input.len() > 64 {
                return Err(io::Error::other("oversized enrollment decision"));
            }
            if let Some(end) = self.input.iter().position(|b| *b == b'\n') {
                if end + 1 != self.input.len() {
                    return Err(io::Error::other("extra enrollment decision data"));
                }
                let answer: EnrollmentDecision = serde_json::from_slice(&self.input[..end])?;
                self.decisions
                    .try_send(answer.accept)
                    .map_err(|_| io::Error::other("enrollment no longer awaits a decision"))?;
                self.input.clear();
                self.waiting = false;
            }
        }
        if allow_optional && !self.waiting {
            self.pump_optional(stream);
        }
        Ok(())
    }

    fn pump_optional(&mut self, stream: &UnixStream) {
        let sample = self
            .framing
            .as_ref()
            .and_then(|slot| slot.try_lock().ok())
            .and_then(|mut slot| slot.take());
        let Some(
            event @ EnrollmentEvent::Framing {
                sampled_mono_ms, ..
            },
        ) = sample
        else {
            return;
        };
        let Some(now) = irlume_common::enrollment_monotonic_ms() else {
            return;
        };
        if !irlume_common::enrollment_framing_is_fresh(sampled_mono_ms, now) {
            return;
        }
        if let Ok(mut line) = serde_json::to_vec(&Response::EnrollmentSession(event)) {
            line.push(b'\n');
            // No bytes from this sample are on the wire yet if send fails.
            let sent = try_write_optional(stream, &line).unwrap_or(0);
            if sent != 0 && sent < line.len() {
                self.optional_tail.extend_from_slice(&line[sent..]);
            }
        }
    }
}

pub(super) fn try_write_optional(stream: &UnixStream, line: &[u8]) -> io::Result<usize> {
    // SAFETY: line is valid for the syscall; only this connection writes to
    // the socket. MSG_DONTWAIT affects only this send.
    let sent = unsafe {
        libc::send(
            stream.as_raw_fd(),
            line.as_ptr().cast(),
            line.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if let Ok(sent) = usize::try_from(sent) {
        return Ok(sent);
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_framing_does_not_block_control_events() {
        use irlume_common::FramingPosition;
        use std::io::{BufRead, BufReader};

        let (worker, mut connection) =
            channel_with_framing(super::super::arbiter::CancelToken::new(), true);
        let (mut server, client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        worker.started().unwrap();
        for _ in 0..24 {
            worker.framing(None);
        }
        let expected = FramingPosition {
            x: 5,
            y: 4,
            size: 2,
        };
        worker.framing(Some(expected));
        worker.progress(1, 10).unwrap();
        connection.pump(&server).unwrap();
        let mut reader = BufReader::new(client);
        let mut event = || {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            serde_json::from_str::<Response>(&line).unwrap()
        };
        assert!(matches!(
            event(),
            Response::EnrollmentSession(EnrollmentEvent::Started)
        ));
        assert!(matches!(
            event(),
            Response::EnrollmentSession(EnrollmentEvent::Progress {
                captured: 1,
                target: 10
            })
        ));
        assert!(
            matches!(event(), Response::EnrollmentSession(EnrollmentEvent::Framing { position: Some(p), .. }) if p == expected)
        );

        // Deterministically model a short optional write, then drain a real
        // control event and prove both wire lines are still well-formed.
        server.write_all(b"{\"EnrollmentSession\":").unwrap();
        connection.optional_tail =
            b"{\"Framing\":{\"position\":null,\"sampled_mono_ms\":0}}}\n".to_vec();
        worker.progress(2, 10).unwrap();
        connection.pump_final(&server).unwrap();
        assert!(matches!(
            event(),
            Response::EnrollmentSession(EnrollmentEvent::Framing { position: None, .. })
        ));
        assert!(matches!(
            event(),
            Response::EnrollmentSession(EnrollmentEvent::Progress {
                captured: 2,
                target: 10
            })
        ));
        assert!(connection.optional_tail.is_empty());
    }

    #[test]
    fn enrollment_framing_partial_line_retains_all_progress_under_backpressure() {
        use std::io::{BufRead, BufReader, Read};

        let target = MAX_SCANS_PER_PROFILE;
        let (worker, mut connection) =
            channel_with_framing(super::super::arbiter::CancelToken::new(), true);
        let (mut server, mut client) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let prefix = b"{\"EnrollmentSession\":";
        server.write_all(prefix).unwrap();
        let mut line = vec![0; prefix.len()];
        client.read_exact(&mut line).unwrap();
        assert_eq!(line, prefix);

        let mut filled = 0;
        loop {
            match server.write(&[0_u8; 4096]) {
                Ok(n) if n != 0 => filled += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                other => panic!("unexpected fixture write: {other:?}"),
            }
            assert!(filled < 1_000_000);
        }
        // The prefix is already with the reader; inject a short write's suffix.
        let tail = b"{\"Framing\":{\"position\":null,\"sampled_mono_ms\":0}}}\n";
        connection.optional_tail = tail.to_vec();
        // Capture can report progress again after a concurrent pair failure.
        let progress = (1..target).chain(1..=target);
        for captured in progress.clone() {
            worker
                .progress(captured, target)
                .unwrap_or_else(|error| panic!("lost progress {captured} of {target}: {error}"));
            connection
                .pump(&server)
                .expect("backpressure on an optional tail is not an error");
        }
        worker
            .send(EnrollmentEvent::Merge {
                profile: "fixture".into(),
                remaining: 0,
            })
            .unwrap();
        assert_eq!(connection.optional_tail, tail);

        client.read_exact(&mut vec![0; filled]).unwrap();
        connection.pump(&server).unwrap();
        assert!(connection.optional_tail.is_empty());
        let mut reader = BufReader::new(client);
        reader.read_until(b'\n', &mut line).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Response>(&line).unwrap(),
            Response::EnrollmentSession(EnrollmentEvent::Framing { position: None, .. })
        ));
        for expected in progress {
            line.clear();
            reader.read_until(b'\n', &mut line).unwrap();
            assert!(matches!(
                serde_json::from_slice::<Response>(&line).unwrap(),
                Response::EnrollmentSession(EnrollmentEvent::Progress {
                    captured,
                    target: reported_target
                }) if captured == expected && reported_target == target
            ));
        }
        line.clear();
        reader.read_until(b'\n', &mut line).unwrap();
        assert!(matches!(
            serde_json::from_slice::<Response>(&line).unwrap(),
            Response::EnrollmentSession(EnrollmentEvent::Merge { profile, remaining: 0 })
            if profile == "fixture"
        ));
    }

    #[test]
    fn enrollment_framing_partial_line_reports_a_permanent_write_error() {
        let (worker, mut connection) =
            channel_with_framing(super::super::arbiter::CancelToken::new(), true);
        let (server, client) = UnixStream::pair().unwrap();
        connection.optional_tail = b"null}}\n".to_vec();
        worker.progress(1, 3).unwrap();
        client.shutdown(std::net::Shutdown::Read).unwrap();
        assert!(!super::super::peer_gone(&server));

        let error = connection.pump(&server).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn enrollment_framing_requires_opt_in() {
        let (worker, mut connection) = channel(super::super::arbiter::CancelToken::new());
        worker.framing(None);
        assert!(!worker.wants_framing());
        let (server, mut client) = UnixStream::pair().unwrap();
        connection.pump(&server).unwrap();
        client.set_nonblocking(true).unwrap();
        use std::io::Read;
        assert_eq!(
            client.read(&mut [0_u8; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn enrollment_framing_is_disposable_when_the_socket_is_full() {
        use std::io::Read;
        let (worker, mut connection) =
            channel_with_framing(super::super::arbiter::CancelToken::new(), true);
        let (mut server, mut client) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        server.set_nonblocking(true).unwrap();
        let mut filled = 0;
        let buffer = [0_u8; 4096];
        loop {
            match server.write(&buffer) {
                Ok(n) if n != 0 => filled += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                other => panic!("unexpected synthetic socket write: {other:?}"),
            }
            assert!(filled < 1_000_000, "synthetic socket did not fill");
        }
        worker.framing(None);
        connection.pump(&server).unwrap();
        assert!(connection.optional_tail.is_empty());
        worker.progress(2, 10).unwrap();
        client.read_exact(&mut vec![0; filled]).unwrap();
        server.set_nonblocking(false).unwrap();
        connection.pump(&server).unwrap();
        let expected = b"{\"EnrollmentSession\":{\"Progress\":{\"captured\":2,\"target\":10}}}\n";
        let mut progress = [0; 64];
        client.read_exact(&mut progress[..expected.len()]).unwrap();
        assert_eq!(expected, &progress[..expected.len()]);
    }

    #[test]
    fn merge_decline_and_authentication_preemption_end_the_wait() {
        for accept in [false, true] {
            let stop = super::super::arbiter::CancelToken::new();
            let (worker, connection) = channel(stop.clone());
            if accept {
                stop.request_stop();
            }
            connection.decisions.send(accept).unwrap();
            assert!(worker.confirm_merge("Existing", 9).is_err());
        }
    }

    #[test]
    fn expired_operation_and_full_event_queue_refuse_further_work() {
        let (mut worker, _connection) = channel(super::super::arbiter::CancelToken::new());
        for _ in 0..8 {
            worker.progress(1, 10).unwrap();
        }
        assert!(worker.progress(2, 10).is_err());
        worker.deadline = Instant::now();
        assert!(worker.check().is_err());
    }

    #[test]
    fn extra_decision_fields_are_not_accepted() {
        let (worker, mut connection) = channel(super::super::arbiter::CancelToken::new());
        let (server, mut client) = UnixStream::pair().unwrap();
        worker
            .send(EnrollmentEvent::Merge {
                profile: "Existing".into(),
                remaining: 9,
            })
            .unwrap();
        client
            .write_all(b"{\"accept\":true,\"user\":\"other\"}\n")
            .unwrap();
        assert!(connection.pump(&server).is_err());
        assert!(worker.decisions.try_recv().is_err());
    }

    #[test]
    fn non_root_enrollment_session_is_revoked_when_owner_loses_active_seat() {
        for lost_seat in [Some(false), None] {
            let active = Arc::new(AtomicBool::new(true));
            let seat_flag = Arc::clone(&active);
            let (worker, connection) = channel(super::super::arbiter::CancelToken::new());
            let mut connection = connection.with_seat_check(1000, move |uid| {
                assert_eq!(uid, 1000);
                if seat_flag.load(Ordering::SeqCst) {
                    Some(true)
                } else {
                    lost_seat
                }
            });
            let (server, _client) = UnixStream::pair().unwrap();
            worker.started().unwrap();
            connection.pump(&server).unwrap();
            assert!(worker.check().is_ok());

            active.store(false, Ordering::SeqCst);
            let err = connection
                .pump(&server)
                .expect_err("off-seat enrollment owner must be revoked on pump");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                worker.check().is_err(),
                "worker must stop immediately after seat revocation"
            );
            assert!(worker.progress(1, 5).is_err());
        }
    }

    #[test]
    fn root_enrollment_session_is_exempt_from_seat_revocation() {
        let (worker, connection) = channel(super::super::arbiter::CancelToken::new());
        let mut connection = connection.with_seat_check(0, |_| Some(false));
        let (server, _client) = UnixStream::pair().unwrap();
        worker.started().unwrap();
        connection.pump(&server).unwrap();
        assert!(worker.check().is_ok());
    }
}

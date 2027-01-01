// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! One bounded, explicitly paced framing connection. Socket writes belong to
//! the connection thread; the camera worker only uses nonblocking channels.
use std::cell::Cell;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use irlume_auth::PositionObserver;
use irlume_common::{PositionReport, PositionSessionControl, Response};

struct SeatOwner {
    uid: u32,
    holds_active_seat: Box<dyn Fn(u32) -> Option<bool> + Send>,
}

pub(super) struct Worker {
    commands: Receiver<PositionSessionControl>,
    events: SyncSender<Response>,
    stop: super::arbiter::CancelToken,
    revoked: Arc<AtomicBool>,
    deadline: Instant,
    pending: Cell<bool>,
    processing: Cell<bool>,
    next_sample: Cell<Instant>,
}

pub(super) struct Connection {
    commands: SyncSender<PositionSessionControl>,
    events: Receiver<Response>,
    revoked: Arc<AtomicBool>,
    seat_owner: Option<SeatOwner>,
    input: Vec<u8>,
    waiting: bool,
    finishing: bool,
}

pub(super) fn channel(stop: super::arbiter::CancelToken) -> (Worker, Connection) {
    let (commands, requests) = mpsc::sync_channel(1);
    let (events, replies) = mpsc::sync_channel(1);
    let revoked = Arc::new(AtomicBool::new(false));
    let now = Instant::now();
    (
        Worker {
            commands: requests,
            events,
            stop,
            revoked: Arc::clone(&revoked),
            deadline: now + Duration::from_secs(irlume_common::POSITION_SESSION_SECONDS),
            pending: Cell::new(false),
            processing: Cell::new(false),
            next_sample: Cell::new(now),
        },
        Connection {
            commands,
            events: replies,
            revoked,
            seat_owner: None,
            input: Vec::new(),
            waiting: false,
            finishing: false,
        },
    )
}

fn stopped() -> irlume_common::Error {
    irlume_common::Error::Preempted("framing stopped; restart the guide".into())
}

impl Worker {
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

    pub(super) fn started(&self) -> irlume_common::Result<()> {
        self.check()?;
        self.events
            .try_send(Response::PositionSessionStarted)
            .map_err(|_| stopped())
    }
}

impl PositionObserver for Worker {
    fn next(&self) -> irlume_common::Result<Option<PositionSessionControl>> {
        self.check()?;
        match self.commands.try_recv() {
            Ok(PositionSessionControl::Finish) => return Ok(Some(PositionSessionControl::Finish)),
            Ok(PositionSessionControl::Sample) => {
                if self.pending.replace(true) || self.processing.get() {
                    return Err(stopped());
                }
            }
            Err(TryRecvError::Disconnected) => return Err(stopped()),
            Err(TryRecvError::Empty) => {}
        }
        if self.pending.get() && Instant::now() >= self.next_sample.get() {
            self.pending.set(false);
            self.processing.set(true);
            Ok(Some(PositionSessionControl::Sample))
        } else {
            Ok(None)
        }
    }

    fn report(&self, report: PositionReport) -> irlume_common::Result<()> {
        self.check()?;
        if !self.processing.replace(false) {
            return Err(stopped());
        }
        self.events
            .try_send(Response::Position(report))
            .map_err(|_| stopped())?;
        self.next_sample
            .set(Instant::now() + Duration::from_millis(250));
        Ok(())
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
            "framing owner no longer holds an active local seat",
        ))
    }

    pub(super) fn pump(&mut self, stream: &UnixStream) -> io::Result<()> {
        self.check_active_seat()?;
        while let Ok(event) = self.events.try_recv() {
            if matches!(event, Response::Position(_)) {
                if !self.waiting || self.finishing {
                    return Err(io::Error::other("unsolicited framing report"));
                }
                self.waiting = false;
            }
            let mut line = serde_json::to_vec(&event)?;
            line.push(b'\n');
            (&*stream).write_all(&line)?;
        }
        let mut bytes = [0u8; 64];
        // SAFETY: stream owns a live descriptor and bytes is writable for its
        // full length. MSG_DONTWAIT affects this call only.
        let read = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if read < 0 {
            let error = io::Error::last_os_error();
            return if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                Ok(())
            } else {
                Err(error)
            };
        }
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "framing client left",
            ));
        }
        self.input.extend_from_slice(&bytes[..read as usize]);
        if self.input.len() > 64 {
            return Err(io::Error::other("oversized framing command"));
        }
        if let Some(end) = self.input.iter().position(|b| *b == b'\n') {
            if self.waiting || self.finishing || end + 1 != self.input.len() {
                return Err(io::Error::other("extra framing command"));
            }
            let command: PositionSessionControl = serde_json::from_slice(&self.input[..end])?;
            self.finishing = matches!(command, PositionSessionControl::Finish);
            self.waiting = true;
            self.commands
                .try_send(command)
                .map_err(|_| io::Error::other("framing is no longer waiting"))?;
            self.input.clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_report_needs_a_credit_and_finish_does_not_wait_for_sample_pacing() {
        let (worker, mut connection) = channel(super::super::arbiter::CancelToken::new());
        let (server, mut client) = UnixStream::pair().unwrap();
        assert!(worker.report(PositionReport::default()).is_err());
        client.write_all(b"\"Sample\"\n").unwrap();
        connection.pump(&server).unwrap();
        assert!(matches!(
            worker.next().unwrap(),
            Some(PositionSessionControl::Sample)
        ));
        worker.report(PositionReport::default()).unwrap();
        connection.pump(&server).unwrap();
        assert!(worker.next().unwrap().is_none());
        client.write_all(b"\"Finish\"\n").unwrap();
        connection.pump(&server).unwrap();
        assert!(matches!(
            worker.next().unwrap(),
            Some(PositionSessionControl::Finish)
        ));
    }

    #[test]
    fn expired_preempted_and_disconnected_framing_cannot_request_another_frame() {
        for condition in 0..3 {
            let stop = super::super::arbiter::CancelToken::new();
            let (mut worker, connection) = channel(stop.clone());
            match condition {
                0 => worker.deadline = Instant::now(),
                1 => stop.request_stop(),
                _ => drop(connection),
            }
            assert!(worker.next().is_err());
        }
    }

    #[test]
    fn framing_rejects_pipelined_or_unknown_commands() {
        for input in [
            b"\"Sample\"\n\"Sample\"\n".as_slice(),
            b"{\"Sample\":{\"user\":\"other\"}}\n",
            b"\"Unknown\"\n",
        ] {
            let (_worker, mut connection) = channel(super::super::arbiter::CancelToken::new());
            let (server, mut client) = UnixStream::pair().unwrap();
            client.write_all(input).unwrap();
            assert!(connection.pump(&server).is_err());
        }
    }

    #[test]
    fn non_root_framing_session_is_revoked_when_owner_loses_active_seat() {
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
            let (server, mut client) = UnixStream::pair().unwrap();
            client.write_all(b"\"Sample\"\n").unwrap();
            connection.pump(&server).unwrap();
            assert!(matches!(
                worker.next().unwrap(),
                Some(PositionSessionControl::Sample)
            ));
            worker.report(PositionReport::default()).unwrap();
            connection.pump(&server).unwrap();

            active.store(false, Ordering::SeqCst);
            client.write_all(b"\"Sample\"\n").unwrap();
            let err = connection
                .pump(&server)
                .expect_err("off-seat owner must be revoked on pump");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(
                worker.next().is_err(),
                "worker must stop immediately after seat revocation"
            );
        }
    }

    #[test]
    fn root_framing_session_is_exempt_from_seat_revocation() {
        let (worker, connection) = channel(super::super::arbiter::CancelToken::new());
        let mut connection = connection.with_seat_check(0, |_| Some(false));
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(b"\"Sample\"\n").unwrap();
        connection.pump(&server).unwrap();
        assert!(matches!(
            worker.next().unwrap(),
            Some(PositionSessionControl::Sample)
        ));
    }
}

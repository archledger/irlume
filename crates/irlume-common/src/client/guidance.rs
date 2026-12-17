// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use crate::{AuthGuidance, MAX_GUIDANCE_EVENTS};
use std::time::Instant;

pub(super) fn guided_request(user: String) -> Request {
    Request::VerifyTest {
        guidance: true,
        extended_guidance: false,
        structured_errors: true,
        user,
    }
}

pub(super) fn legacy_guided_request(user: String) -> Request {
    Request::Authenticate {
        guidance: true,
        extended_guidance: false,
        structured_errors: true,
        user,
        service: None,
        intent_confirmation: None,
    }
}

pub(super) fn detailed_guided_request(user: String) -> Request {
    Request::VerifyTest {
        guidance: true,
        extended_guidance: true,
        structured_errors: true,
        user,
    }
}

pub(super) fn legacy_detailed_guided_request(user: String) -> Request {
    Request::Authenticate {
        guidance: true,
        extended_guidance: true,
        structured_errors: true,
        user,
        service: None,
        intent_confirmation: None,
    }
}

/// Verify one account without releasing credentials. The callback receives at
/// most one show and one clear. A final reply or error ends any active hint.
///
/// Sends [`Request::VerifyTest`] first and falls back once to legacy
/// [`Request::Authenticate`] only if an older daemon answers
/// `Response::Error("bad request")` before emitting any guidance frame.
///
/// # Errors
/// Returns transport, deadline or protocol errors. No second scan is attempted.
pub fn verify_with_guidance(
    user: String,
    budget: Duration,
    mut progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid reply budget"))?;
    let (reply, saw_guidance) = send_guided_once(
        &guided_request(user.clone()),
        deadline,
        false,
        &mut progress,
    )?;
    if !saw_guidance && matches!(reply, Response::Error(ref msg) if msg == "bad request") {
        let (fallback, _) =
            send_guided_once(&legacy_guided_request(user), deadline, false, progress)?;
        return Ok(fallback);
    }
    Ok(reply)
}

/// Verify one account without releasing credentials, opting in to prioritized
/// multi-hint coaching transitions capped at [`MAX_GUIDANCE_EVENTS`].
///
/// Consecutive duplicate hints are suppressed and unknown future variants are
/// ignored. A final reply or error ends any active hint. Sends
/// [`Request::VerifyTest`] first and falls back once to legacy
/// [`Request::Authenticate`] only if an older daemon answers
/// `Response::Error("bad request")` before emitting any guidance frame.
///
/// # Errors
/// Returns transport, deadline or protocol errors. No second scan is attempted.
pub fn verify_with_detailed_guidance(
    user: String,
    budget: Duration,
    mut progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid reply budget"))?;
    let (reply, saw_guidance) = send_guided_once(
        &detailed_guided_request(user.clone()),
        deadline,
        true,
        &mut progress,
    )?;
    if !saw_guidance && matches!(reply, Response::Error(ref msg) if msg == "bad request") {
        let (fallback, _) = send_guided_once(
            &legacy_detailed_guided_request(user),
            deadline,
            true,
            progress,
        )?;
        return Ok(fallback);
    }
    Ok(reply)
}

fn send_guided_once(
    request: &Request,
    deadline: Instant,
    detailed: bool,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<(Response, bool)> {
    let line = serialize_request(request)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "daemon reply timed out"))?;
    let stream = connect_with_timeout(&socket_path(), remaining.min(CONNECT_TIMEOUT))
        .map_err(map_connect_failure)?;
    write_before_deadline(&stream, &line, deadline)?;
    read_guided_with_flag(&stream, deadline, detailed, progress)
}

#[cfg(test)]
pub(super) fn read_guided(
    stream: &UnixStream,
    deadline: Instant,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    read_guided_with_flag(stream, deadline, false, progress).map(|(reply, _)| reply)
}

#[cfg(test)]
pub(super) fn read_detailed_guided(
    stream: &UnixStream,
    deadline: Instant,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    read_guided_with_flag(stream, deadline, true, progress).map(|(reply, _)| reply)
}

enum GuidanceReaderState {
    Legacy {
        last: Option<AuthGuidance>,
    },
    Detailed {
        active: Option<AuthGuidance>,
        unknown_active: bool,
        events: usize,
        saw_guidance: bool,
    },
}

impl GuidanceReaderState {
    fn new(detailed: bool) -> Self {
        if detailed {
            Self::Detailed {
                active: None,
                unknown_active: false,
                events: 0,
                saw_guidance: false,
            }
        } else {
            Self::Legacy { last: None }
        }
    }

    fn saw_guidance(&self) -> bool {
        match self {
            Self::Legacy { last } => last.is_some(),
            Self::Detailed { saw_guidance, .. } => *saw_guidance,
        }
    }

    fn accept(
        &mut self,
        hint: AuthGuidance,
        progress: &mut impl FnMut(AuthGuidance),
    ) -> Result<(), ()> {
        match self {
            Self::Legacy { last } => {
                use AuthGuidance::{Clear, LookTowardCamera};
                if !matches!(
                    (*last, hint),
                    (None, LookTowardCamera) | (Some(LookTowardCamera), Clear)
                ) {
                    return Err(());
                }
                *last = Some(hint);
                progress(hint);
                Ok(())
            }
            Self::Detailed {
                active,
                unknown_active,
                events,
                saw_guidance,
            } => {
                *events += 1;
                if *events > MAX_GUIDANCE_EVENTS {
                    return Err(());
                }
                *saw_guidance = true;
                match hint {
                    AuthGuidance::Unknown => {
                        *unknown_active = true;
                        Ok(())
                    }
                    AuthGuidance::Clear => {
                        if active.take().is_some() {
                            *unknown_active = false;
                            progress(AuthGuidance::Clear);
                            Ok(())
                        } else if *unknown_active {
                            *unknown_active = false;
                            Ok(())
                        } else {
                            Err(())
                        }
                    }
                    other => {
                        *unknown_active = false;
                        if *active != Some(other) {
                            *active = Some(other);
                            progress(other);
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    fn finish_detailed(&mut self, progress: &mut impl FnMut(AuthGuidance)) {
        if let Self::Detailed {
            active,
            unknown_active,
            ..
        } = self
        {
            *unknown_active = false;
            if active.take().is_some() {
                progress(AuthGuidance::Clear);
            }
        }
    }
}

fn read_guided_with_flag(
    stream: &UnixStream,
    deadline: Instant,
    detailed: bool,
    mut progress: impl FnMut(AuthGuidance),
) -> io::Result<(Response, bool)> {
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let mut reader = CancellableReply {
        stream,
        deadline,
        cancelled: &cancelled,
    };
    // Keep read-ahead: the terminal frame may arrive with a hint. Bound the
    // entire exchange, including incomplete lines, and wipe it on every exit.
    let mut bytes = Zeroizing::new(vec![0u8; MAX_RESPONSE_BYTES as usize]);
    let (mut start, mut end) = (0, 0);
    let mut state = GuidanceReaderState::new(detailed);
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid verification stream");
    let result = (|| loop {
        let n = reader.read(&mut bytes[end..])?;
        if n == 0 {
            return Err(invalid());
        }
        let previous = end;
        end += n;
        for i in previous..end {
            if bytes[i] != b'\n' {
                continue;
            }
            let reply: Response =
                serde_json::from_slice(&bytes[start..i]).map_err(|_| invalid())?;
            reader.check()?;
            match reply {
                Response::AuthGuidance(hint) => {
                    state.accept(hint, &mut progress).map_err(|()| invalid())?;
                }
                Response::AuthResult { .. }
                | Response::OperationError { .. }
                | Response::Error(_) => return Ok((reply, state.saw_guidance())),
                _ => return Err(invalid()),
            }
            start = i + 1;
        }
        if end == bytes.len() {
            return Err(invalid());
        }
    })();
    state.finish_detailed(&mut progress);
    result
}

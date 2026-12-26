// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use crate::{AuthGuidance, MAX_BRIGHTNESS_BOOST_EVENTS, MAX_GUIDANCE_EVENTS};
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
        brightness_boost_opt_in: false,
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
        brightness_boost_opt_in: false,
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
    progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    let never = std::sync::atomic::AtomicBool::new(false);
    verify_with_detailed_guidance_cancellable(user, budget, &never, progress)
}

/// Cancellable variant of [`verify_with_detailed_guidance`].
///
/// Dropping the socket when `cancelled` becomes `true` instructs the daemon to
/// cancel the active verification session. `cancelled` is checked before
/// connecting, before writing, and at least once per 100 ms socket-read slice.
///
/// # Errors
/// Returns transport, deadline, protocol errors, or `ConnectionAborted` when
/// `cancelled` is set. No second scan is attempted.
pub fn verify_with_detailed_guidance_cancellable(
    user: String,
    budget: Duration,
    cancelled: &std::sync::atomic::AtomicBool,
    mut progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid reply budget"))?;
    let (reply, saw_guidance) = send_guided_once_cancellable(
        &detailed_guided_request(user.clone()),
        deadline,
        true,
        cancelled,
        &mut progress,
    )?;
    if !saw_guidance && matches!(reply, Response::Error(ref msg) if msg == "bad request") {
        let (fallback, _) = send_guided_once_cancellable(
            &legacy_detailed_guided_request(user),
            deadline,
            true,
            cancelled,
            progress,
        )?;
        return Ok(fallback);
    }
    Ok(reply)
}

/// Send an opted-in [`Request::Authenticate`] request and drain advisory
/// verification guidance and [`Response::BrightnessBoost`] frames until the
/// terminal reply.
///
/// Rejects any request other than [`Request::Authenticate`] with
/// `brightness_boost_opt_in: true` (`InvalidInput`). Whenever a boost was
/// raised, invokes `on_brightness_boost(false)` on every exit (terminal reply,
/// EOF, deadline expiry, or protocol error) so callers restore display
/// brightness unconditionally.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] for non-opted-in requests or an
/// invalid budget, and transport, deadline, or protocol errors.
pub fn authenticate_with_brightness_boost(
    request: &Request,
    budget: Duration,
    progress: impl FnMut(AuthGuidance),
    on_brightness_boost: impl FnMut(bool),
) -> io::Result<Response> {
    let detailed = match request {
        Request::Authenticate {
            brightness_boost_opt_in: true,
            guidance,
            extended_guidance,
            ..
        } => *guidance && *extended_guidance,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "authenticate_with_brightness_boost requires Request::Authenticate with brightness_boost_opt_in: true",
            ));
        }
    };
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid reply budget"))?;
    let (reply, _) =
        send_guided_with_boost_once(request, deadline, detailed, progress, on_brightness_boost)?;
    Ok(reply)
}

fn send_guided_once(
    request: &Request,
    deadline: Instant,
    detailed: bool,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<(Response, bool)> {
    let never = std::sync::atomic::AtomicBool::new(false);
    send_guided_once_cancellable(request, deadline, detailed, &never, progress)
}

fn send_guided_once_cancellable(
    request: &Request,
    deadline: Instant,
    detailed: bool,
    cancelled: &std::sync::atomic::AtomicBool,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<(Response, bool)> {
    check_cancellation(Some(cancelled))?;
    let line = serialize_request(request)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "daemon reply timed out"))?;
    let stream = connect_with_timeout(&socket_path(), remaining.min(CONNECT_TIMEOUT))
        .map_err(map_connect_failure)?;
    check_cancellation(Some(cancelled))?;
    write_before_deadline(&stream, &line, deadline)?;
    read_guided_inner(
        &stream,
        deadline,
        detailed,
        false,
        cancelled,
        progress,
        |_| {},
    )
}

fn send_guided_with_boost_once(
    request: &Request,
    deadline: Instant,
    detailed: bool,
    progress: impl FnMut(AuthGuidance),
    on_brightness_boost: impl FnMut(bool),
) -> io::Result<(Response, bool)> {
    let line = serialize_request(request)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "daemon reply timed out"))?;
    let stream = connect_with_timeout(&socket_path(), remaining.min(CONNECT_TIMEOUT))
        .map_err(map_connect_failure)?;
    write_before_deadline(&stream, &line, deadline)?;
    read_guided_with_flag_and_boost(&stream, deadline, detailed, progress, on_brightness_boost)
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

#[cfg(test)]
fn read_guided_with_flag(
    stream: &UnixStream,
    deadline: Instant,
    detailed: bool,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<(Response, bool)> {
    let never = std::sync::atomic::AtomicBool::new(false);
    read_guided_inner(stream, deadline, detailed, false, &never, progress, |_| {})
}

pub(super) fn read_guided_with_flag_and_boost(
    stream: &UnixStream,
    deadline: Instant,
    detailed: bool,
    progress: impl FnMut(AuthGuidance),
    on_brightness_boost: impl FnMut(bool),
) -> io::Result<(Response, bool)> {
    let never = std::sync::atomic::AtomicBool::new(false);
    read_guided_inner(
        stream,
        deadline,
        detailed,
        true,
        &never,
        progress,
        on_brightness_boost,
    )
}

fn read_guided_inner(
    stream: &UnixStream,
    deadline: Instant,
    detailed: bool,
    allow_brightness_boost: bool,
    cancelled: &std::sync::atomic::AtomicBool,
    mut progress: impl FnMut(AuthGuidance),
    mut on_brightness_boost: impl FnMut(bool),
) -> io::Result<(Response, bool)> {
    let mut reader = CancellableReply {
        stream,
        deadline,
        cancelled,
    };
    // Keep read-ahead: the terminal frame may arrive with a hint. Bound the
    // entire exchange, including incomplete lines, and wipe it on every exit.
    let mut bytes = Zeroizing::new(vec![0u8; MAX_RESPONSE_BYTES as usize]);
    let (mut start, mut end) = (0, 0);
    let mut state = GuidanceReaderState::new(detailed);
    let mut boost_active = false;
    let mut boost_events = 0usize;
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
                Response::BrightnessBoost { active } => {
                    if !allow_brightness_boost || boost_events >= MAX_BRIGHTNESS_BOOST_EVENTS {
                        return Err(invalid());
                    }
                    boost_events += 1;
                    // Advisory boost frames live on their own slot and never
                    // consume `GuidanceReaderState`'s MAX_GUIDANCE_EVENTS budget.
                    if boost_active != active {
                        boost_active = active;
                        on_brightness_boost(active);
                    }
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
    if boost_active {
        on_brightness_boost(false);
    }
    state.finish_detailed(&mut progress);
    result
}

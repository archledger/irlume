// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use crate::AuthGuidance;
use std::time::Instant;

pub(super) fn guided_request(user: String) -> Request {
    Request::Authenticate {
        guidance: true,
        structured_errors: true,
        user,
        service: None,
        intent_confirmation: None,
    }
}

/// Verify one account without releasing credentials. The callback receives at
/// most one show and one clear. A final reply or error ends any active hint.
///
/// # Errors
/// Returns transport, deadline or protocol errors. No second scan is attempted.
pub fn verify_with_guidance(
    user: String,
    budget: Duration,
    progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
    let line = serialize_request(&guided_request(user))?;
    let stream =
        connect_with_timeout(&socket_path(), CONNECT_TIMEOUT).map_err(map_connect_failure)?;
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid reply budget"))?;
    write_before_deadline(&stream, &line, deadline)?;
    read_guided(&stream, deadline, progress)
}

pub(super) fn read_guided(
    stream: &UnixStream,
    deadline: Instant,
    mut progress: impl FnMut(AuthGuidance),
) -> io::Result<Response> {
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
    let mut last = None;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid verification stream");
    loop {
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
                    use AuthGuidance::{Clear, LookTowardCamera};
                    if !matches!(
                        (last, hint),
                        (None, LookTowardCamera) | (Some(LookTowardCamera), Clear)
                    ) {
                        return Err(invalid());
                    }
                    last = Some(hint);
                    progress(hint);
                }
                Response::AuthResult { .. }
                | Response::OperationError { .. }
                | Response::Error(_) => return Ok(reply),
                _ => return Err(invalid()),
            }
            start = i + 1;
        }
        if end == bytes.len() {
            return Err(invalid());
        }
    }
}

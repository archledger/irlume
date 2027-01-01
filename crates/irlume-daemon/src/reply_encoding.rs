// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Complete-line preparation before final socket admission.

use irlume_common::Response;
use serde::Serialize;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use zeroize::Zeroizing;

#[derive(Default)]
struct Counter {
    bytes: usize,
}

impl Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn line_storage(json_bytes: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let total = json_bytes
        .checked_add(1)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(total)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    // Reservation and initialization precede any encoded output. The writer
    // below receives only a fixed slice, never the growable Vec.
    bytes.resize(total, 0);
    Ok(bytes)
}

/// Prepare the compact JSON response and its terminating newline.
///
/// Production responses are immutable snapshots. Serialization reads them
/// twice; a changed output length is rejected without growing the output.
/// Same-length changes by a stateful custom serializer are not detected.
///
/// # Errors
///
/// Returns a serialization, length-overflow, allocation or size-mismatch error.
pub(super) fn prepare_line<T: Serialize + ?Sized>(response: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut json = line_storage(json_len(response)?)?;
    encode_line(&mut json, response)?;
    Ok(json)
}

/// Prepare `prelude`'s line followed by `response`'s in one buffer, reserved
/// once at its exact final size, so one write submits both lines and no
/// reallocation copies a secret. Without a prelude this is [`prepare_line`].
///
/// # Errors
///
/// Returns a serialization, length-overflow, allocation or size-mismatch error.
pub(super) fn prepare_lines(
    prelude: Option<&Response>,
    response: &Response,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let Some(prelude) = prelude else {
        return prepare_line(response);
    };
    let overflow = || io::Error::from(io::ErrorKind::InvalidData);
    let first = json_len(prelude)?.checked_add(1).ok_or_else(overflow)?;
    let json = first
        .checked_add(json_len(response)?)
        .ok_or_else(overflow)?;
    // The storage's own final newline ends the response's line.
    let mut lines = line_storage(json)?;
    let (head, tail) = lines.split_at_mut(first);
    encode_line(head, prelude)?;
    encode_line(tail, response)?;
    Ok(lines)
}

fn json_len<T: Serialize + ?Sized>(response: &T) -> io::Result<usize> {
    let mut counter = Counter::default();
    serde_json::to_writer(&mut counter, response)?;
    Ok(counter.bytes)
}

/// Fill `line` with `response`'s JSON and a newline. A length other than
/// the first pass's is rejected without growing anything.
fn encode_line<T: Serialize + ?Sized>(line: &mut [u8], response: &T) -> io::Result<()> {
    let Some((newline, mut remaining)) = line.split_last_mut() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    serde_json::to_writer(&mut remaining, response).map_err(|error| {
        // The fixed sink's I/O failure is an internal size mismatch, not a
        // client socket failure or cancellation.
        if error.is_io() {
            io::ErrorKind::InvalidData.into()
        } else {
            io::Error::from(error)
        }
    })?;
    if !remaining.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    *newline = b'\n';
    Ok(())
}

/// Prepare the complete response before admission and any socket write.
///
/// # Errors
///
/// Returns a preparation, admission, socket-write or flush error.
pub(super) fn respond_admitted(
    stream: UnixStream,
    response: &Response,
    admit: impl FnOnce(&UnixStream) -> io::Result<()>,
) -> io::Result<()> {
    respond_admitted_after(stream, None, response, admit)
}

/// [`respond_admitted`], preceded by a complete nonterminal `prelude` line.
/// Both lines are prepared as one payload before admission and sent by the
/// single write the response alone would get, under the same write timeout:
/// a refused admission sends neither line.
///
/// # Errors
///
/// Returns a preparation, admission, socket-write or flush error.
pub(super) fn respond_admitted_after(
    mut stream: UnixStream,
    prelude: Option<&Response>,
    response: &Response,
    admit: impl FnOnce(&UnixStream) -> io::Result<()>,
) -> io::Result<()> {
    let lines = prepare_lines(prelude, response)?;
    admit(&stream)?;
    stream.write_all(&lines)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::io::Read;

    fn run_socket_case_in_child(case: &str, assertions: impl FnOnce()) {
        const CHILD: &str = "IRLUME_TEST_REPLY_ENCODING_CHILD";
        const CHECKED: &str = "reply-encoding-socket-assertions-complete";
        if std::env::var_os(CHILD).as_deref() == Some(OsStr::new(case)) {
            assertions();
            println!("{CHECKED}");
            return;
        }

        // Even a close-on-exec socket can be inherited while a sibling
        // test's child is between fork and exec. Open this pair only after
        // re-exec, with no other tests running in the child.
        let test = format!("reply_encoding::tests::{case}");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", "--test-threads=1", &test])
            .env(CHILD, case)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains(CHECKED),
            "{test} child failed or did not run the assertions: {}\nstdout: {stdout}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn prepared_reply_is_exact_compact_json_with_one_newline() {
        let response = Response::Ok("quoted\nmessage".into());
        let line = prepare_line(&response).unwrap();
        assert_eq!(&*line, b"{\"Ok\":\"quoted\\nmessage\"}\n");
    }

    #[test]
    fn prepared_lines_are_two_exact_lines_in_one_exact_buffer() {
        let prelude = Response::BrightnessBoost { active: false };
        let response = Response::Ok("quoted\nmessage".into());
        let lines = prepare_lines(Some(&prelude), &response).unwrap();
        assert_eq!(
            &*lines,
            b"{\"BrightnessBoost\":{\"active\":false}}\n{\"Ok\":\"quoted\\nmessage\"}\n"
        );
        assert_eq!(lines.capacity(), lines.len());
        let alone = prepare_lines(None, &response).unwrap();
        assert!(alone.as_slice() == prepare_line(&response).unwrap().as_slice());
    }

    #[test]
    fn admission_refusal_observes_no_response_bytes() {
        run_socket_case_in_child(
            "admission_refusal_observes_no_response_bytes",
            assert_refused_socket,
        );
    }

    fn assert_refused_socket() {
        let response = Response::Ok("not delivered".into());
        let (server, mut client) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let mut admitted = false;

        let error = respond_admitted(server, &response, |_| {
            admitted = true;
            let mut byte = [0u8; 1];
            assert_eq!(
                client.read(&mut byte).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "no response byte precedes admission"
            );
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();

        assert!(admitted);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(client.read(&mut [0u8; 1]).unwrap(), 0);
    }

    #[test]
    fn counter_rejects_overflow_without_changing_its_count() {
        let mut counter = Counter { bytes: usize::MAX };
        let error = counter.write(b"x").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(counter.bytes, usize::MAX);
    }

    #[test]
    fn line_storage_rejects_newline_and_capacity_overflow() {
        assert_eq!(
            line_storage(usize::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // A u8 Vec cannot have capacity above isize::MAX; this fails layout
        // validation without attempting an enormous native allocation.
        assert_eq!(
            line_storage(usize::MAX - 1).unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
    }

    fn byte_payloads() -> [Vec<u8>; 3] {
        [
            Vec::new(),
            (0u8..=u8::MAX).collect(),
            vec![0, 9, 10, 99, 100, 255],
        ]
    }

    fn assert_existing_wire(response: &Response) {
        let mut expected = Zeroizing::new(serde_json::to_vec(response).unwrap());
        expected.push(b'\n');
        assert!(prepare_line(response).unwrap().as_slice() == expected.as_slice());
    }

    #[test]
    fn secret_and_escaped_responses_keep_existing_wire_bytes() {
        for kind in [
            irlume_common::KeyringSecretKind::LoginPassword,
            irlume_common::KeyringSecretKind::KdeWalletKey,
            irlume_common::KeyringSecretKind::GnomeKeyringToken,
        ] {
            for bytes in byte_payloads() {
                for uid in [None, Some(1000)] {
                    assert_existing_wire(&Response::PasswordUnsealed {
                        secret: irlume_common::SecretBytes::new(bytes.clone()),
                        kind,
                        uid,
                    });
                }
            }
        }
        for minted in [false, true] {
            for bytes in byte_payloads() {
                assert_existing_wire(&Response::TokenSealed {
                    token: irlume_common::SecretBytes::new(bytes),
                    minted,
                });
            }
        }
        assert_existing_wire(&Response::Ok(
            "quote \" slash \\ newline\n tab\t nul\0 💡".into(),
        ));
    }

    struct ChangedLength {
        calls: Cell<usize>,
        first: &'static str,
        second: &'static str,
    }

    impl Serialize for ChangedLength {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let call = self.calls.replace(self.calls.get() + 1);
            serializer.serialize_str(if call == 0 { self.first } else { self.second })
        }
    }

    #[test]
    fn changed_second_pass_lengths_are_rejected() {
        for (first, second, kind) in [
            ("longer first pass", "x", io::ErrorKind::InvalidData),
            ("x", "longer second pass", io::ErrorKind::InvalidData),
        ] {
            let changed = ChangedLength {
                calls: Cell::new(0),
                first,
                second,
            };
            let error = prepare_line(&changed).unwrap_err();
            assert_eq!(changed.calls.get(), 2);
            assert_eq!(error.kind(), kind);
        }
    }

    #[test]
    fn successful_admission_observes_no_bytes_then_writes_exact_line() {
        run_socket_case_in_child(
            "successful_admission_observes_no_bytes_then_writes_exact_line",
            assert_admitted_socket,
        );
    }

    fn assert_admitted_socket() {
        let response = Response::TokenSealed {
            token: irlume_common::SecretBytes::new((0u8..=u8::MAX).collect()),
            minted: false,
        };
        let mut expected = Zeroizing::new(serde_json::to_vec(&response).unwrap());
        expected.push(b'\n');
        let (server, mut client) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let mut admitted = false;

        respond_admitted(server, &response, |_| {
            admitted = true;
            assert_eq!(
                client.read(&mut [0u8; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            Ok(())
        })
        .unwrap();

        assert!(admitted);
        let mut received = Zeroizing::new(Vec::new());
        client.read_to_end(&mut received).unwrap();
        assert!(received.as_slice() == expected.as_slice());
    }

    /// What the kernel charges this socket for its unread output, including
    /// each submission's own overhead (Linux `SIOCOUTQ` on a Unix socket).
    fn queued_charge(socket: &UnixStream) -> libc::c_int {
        use std::os::fd::AsRawFd as _;
        let mut charge: libc::c_int = 0;
        // SAFETY: the descriptor stays open for the call and `charge` is a
        // writable c_int, which is what TIOCOUTQ (SIOCOUTQ) stores.
        let status = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &mut charge) };
        assert_eq!(status, 0, "{}", io::Error::last_os_error());
        charge
    }

    #[test]
    fn boosted_reply_is_one_admitted_submission() {
        run_socket_case_in_child(
            "boosted_reply_is_one_admitted_submission",
            assert_one_boosted_submission,
        );
    }

    /// A clear ahead of a reply goes out as one submission of both complete
    /// lines, so it shares the reply's single wait for socket space and can
    /// never leave the reply a second, separate wait.
    fn assert_one_boosted_submission() {
        let prelude = Response::BrightnessBoost { active: false };
        let response = Response::TokenSealed {
            token: irlume_common::SecretBytes::new((0u8..=u8::MAX).collect()),
            minted: false,
        };
        let mut expected = Zeroizing::new(serde_json::to_vec(&prelude).unwrap());
        expected.push(b'\n');
        expected.extend_from_slice(&serde_json::to_vec(&response).unwrap());
        expected.push(b'\n');
        let (control, _control_peer) = UnixStream::pair().unwrap();
        assert_eq!((&control).write(&expected).unwrap(), expected.len());
        let one_submission = queued_charge(&control);

        let (server, mut client) = UnixStream::pair().unwrap();
        let queue = server.try_clone().unwrap();
        client.set_nonblocking(true).unwrap();
        let mut admitted = false;
        respond_admitted_after(server, Some(&prelude), &response, |_| {
            admitted = true;
            assert_eq!(
                client.read(&mut [0u8; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            Ok(())
        })
        .unwrap();

        assert!(admitted);
        assert_eq!(queued_charge(&queue), one_submission, "one submission");
        drop(queue);
        let mut received = Zeroizing::new(Vec::new());
        client.read_to_end(&mut received).unwrap();
        assert!(received.as_slice() == expected.as_slice());
    }
}

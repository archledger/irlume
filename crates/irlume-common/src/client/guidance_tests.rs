// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::guidance::{guided_request, legacy_guided_request, read_guided};
use super::*;
use crate::AuthGuidance::{Clear, LookTowardCamera};
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixListener;
use std::time::Instant;

const SHOW: &[u8] = b"{\"AuthGuidance\":\"LookTowardCamera\"}\n";
const CLEAR: &[u8] = b"{\"AuthGuidance\":\"Clear\"}\n";
const RESULT: &[u8] =
    b"{\"AuthResult\":{\"granted\":true,\"live\":true,\"score\":0.9,\"reason\":\"ok\"}}\n";

#[test]
fn guidance_opts_in_without_changing_legacy_wire() {
    let legacy = r#"{"Authenticate":{"user":"alice","service":null}}"#;
    let req: Request = serde_json::from_str(legacy).unwrap();
    assert!(matches!(
        req,
        Request::Authenticate {
            guidance: false,
            ..
        }
    ));
    assert_eq!(serde_json::to_string(&req).unwrap(), legacy);

    let wire = serialize_request(&guided_request("alice".into())).unwrap();
    assert!(matches!(
        serde_json::from_slice::<Request>(&wire).unwrap(),
        Request::VerifyTest {
            guidance: true,
            extended_guidance: false,
            structured_errors: true,
            ref user,
        } if user == "alice"
    ));

    #[derive(serde::Deserialize)]
    enum Previous {
        Authenticate {
            user: String,
            structured_errors: bool,
        },
    }
    let fallback_wire = serialize_request(&legacy_guided_request("alice".into())).unwrap();
    let Previous::Authenticate {
        user,
        structured_errors,
    } = serde_json::from_slice(&fallback_wire).unwrap();
    assert_eq!(user, "alice");
    assert!(structured_errors);
    assert!(matches!(
        serde_json::from_slice::<Request>(&fallback_wire).unwrap(),
        Request::Authenticate {
            guidance: true,
            service: None,
            intent_confirmation: None,
            ..
        }
    ));
}

#[test]
fn guidance_accepts_coalesced_lines_and_legacy_terminal_without_eof() {
    for (bytes, want) in [
        (RESULT.to_vec(), vec![]),
        ([SHOW, RESULT].concat(), vec![LookTowardCamera]),
        (
            [SHOW, CLEAR, RESULT].concat(),
            vec![LookTowardCamera, Clear],
        ),
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&bytes).unwrap();
        let mut events = vec![];
        let result = read_guided(&client, Instant::now() + Duration::from_secs(2), |hint| {
            events.push(hint)
        })
        .unwrap();
        assert!(matches!(
            result,
            Response::AuthResult {
                granted: true,
                live: true,
                ..
            }
        ));
        assert_eq!(events, want);
    }
}

#[test]
fn guidance_refuses_out_of_order_truncated_and_unexpected_replies() {
    for bytes in [
        [CLEAR, RESULT].concat(),
        [SHOW, SHOW, RESULT].concat(),
        [SHOW, CLEAR, SHOW, RESULT].concat(),
        [SHOW, CLEAR, CLEAR, RESULT].concat(),
        SHOW.to_vec(),
        RESULT[..RESULT.len() - 1].to_vec(),
        [b"\"Pong\"\n".as_slice(), RESULT].concat(),
        [b"not-json\n".as_slice(), RESULT].concat(),
        [vec![b' '; MAX_RESPONSE_BYTES as usize], RESULT.to_vec()].concat(),
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            let _ = peer.write_all(&bytes);
        });
        assert!(read_guided(&client, Instant::now() + Duration::from_secs(2), |_| {}).is_err());
        drop(client);
        sender.join().unwrap();
    }
}

#[test]
fn guidance_keeps_the_partial_terminal_after_progress() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    peer.write_all(&[SHOW, &RESULT[..10]].concat()).unwrap();
    let response = read_guided(&client, Instant::now() + Duration::from_secs(2), |hint| {
        assert_eq!(hint, LookTowardCamera);
        peer.write_all(&RESULT[10..]).unwrap();
    })
    .unwrap();
    assert!(matches!(
        response,
        Response::AuthResult { granted: true, .. }
    ));
}

#[test]
fn guidance_observes_progress_before_result_and_keeps_one_deadline() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    peer.write_all(SHOW).unwrap();
    let mut seen = false;
    let result = read_guided(
        &client,
        Instant::now() + Duration::from_millis(200),
        |hint| {
            assert_eq!(hint, LookTowardCamera);
            seen = true;
        },
    );
    assert!(seen);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[test]
fn verify_with_guidance_falls_back_to_authenticate_on_bad_request() {
    let _guard = crate::testenv::lock();
    let path = std::env::temp_dir().join(format!(
        "irlume-guidance-fallback-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let prev = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", &path);
    let server = std::thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line1).unwrap(),
            Request::VerifyTest {
                guidance: true,
                extended_guidance: false,
                structured_errors: true,
                ref user,
            } if user == "alice"
        ));
        first.write_all(b"{\"Error\":\"bad request\"}\n").unwrap();

        let (mut second, _) = listener.accept().unwrap();
        let mut line2 = String::new();
        BufReader::new(&second).read_line(&mut line2).unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line2).unwrap(),
            Request::Authenticate {
                guidance: true,
                extended_guidance: false,
                brightness_boost_opt_in: false,
                structured_errors: true,
                ref user,
                service: None,
                intent_confirmation: None,
            } if user == "alice"
        ));
        second.write_all(&[SHOW, RESULT].concat()).unwrap();
    });
    let mut hints = vec![];
    let response = verify_with_guidance("alice".into(), Duration::from_secs(2), |hint| {
        hints.push(hint);
    });
    match prev {
        Some(v) => std::env::set_var("IRLUME_SOCKET", v),
        None => std::env::remove_var("IRLUME_SOCKET"),
    }
    let _ = std::fs::remove_file(&path);
    server.join().unwrap();
    let response = response.unwrap();
    assert!(matches!(
        response,
        Response::AuthResult {
            granted: true,
            live: true,
            ..
        }
    ));
    assert_eq!(hints, vec![LookTowardCamera]);
}

#[test]
fn verify_with_guidance_does_not_retry_other_errors_or_after_guidance() {
    let _guard = crate::testenv::lock();
    for (name, reply, expect_hints, expect_err) in [
        (
            "other-error",
            b"{\"Error\":\"busy\"}\n".to_vec(),
            vec![],
            "busy",
        ),
        (
            "after-guidance",
            [SHOW, b"{\"Error\":\"bad request\"}\n".as_slice()].concat(),
            vec![LookTowardCamera],
            "bad request",
        ),
    ] {
        let path = std::env::temp_dir().join(format!(
            "irlume-guidance-noretry-{}-{name}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let prev = std::env::var_os("IRLUME_SOCKET");
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{name}: accept failed: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(&reply).unwrap();
            // No second connection may arrive after these terminal errors.
            std::thread::sleep(Duration::from_millis(40));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "{name} must not open a fallback connection"
            );
        });
        let mut hints = vec![];
        let response = verify_with_guidance("alice".into(), Duration::from_secs(2), |hint| {
            hints.push(hint);
        });
        match prev {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
        let _ = std::fs::remove_file(&path);
        server.join().unwrap();
        let response = response.unwrap();
        assert_eq!(hints, expect_hints, "{name}");
        assert!(
            matches!(response, Response::Error(ref msg) if msg == expect_err),
            "{name}: unexpected {response:?}"
        );
    }
}

#[test]
fn detailed_guidance_streams_multi_transitions_deduplicates_and_bounds_events() {
    use super::guidance::{
        detailed_guided_request, legacy_detailed_guided_request, read_detailed_guided,
    };
    use crate::AuthGuidance::{CenterFace, MoveCloser};

    let wire = serialize_request(&detailed_guided_request("alice".into())).unwrap();
    assert!(matches!(
        serde_json::from_slice::<Request>(&wire).unwrap(),
        Request::VerifyTest {
            guidance: true,
            extended_guidance: true,
            structured_errors: true,
            ref user,
        } if user == "alice"
    ));

    let fallback_wire = serialize_request(&legacy_detailed_guided_request("alice".into())).unwrap();
    assert!(matches!(
        serde_json::from_slice::<Request>(&fallback_wire).unwrap(),
        Request::Authenticate {
            guidance: true,
            extended_guidance: true,
            brightness_boost_opt_in: false,
            structured_errors: true,
            ref user,
            service: None,
            intent_confirmation: None,
        } if user == "alice"
    ));

    // Legacy read_guided still rejects extended variants.
    {
        let (client, mut peer) = UnixStream::pair().unwrap();
        let bytes = [b"{\"AuthGuidance\":\"MoveCloser\"}\n".as_slice(), RESULT].concat();
        let sender = std::thread::spawn(move || {
            let _ = peer.write_all(&bytes);
        });
        assert!(read_guided(&client, Instant::now() + Duration::from_secs(2), |_| {}).is_err());
        drop(client);
        sender.join().unwrap();
    }

    // Detailed reader accepts MoveCloser -> CenterFace -> Clear, suppresses
    // consecutive duplicates, ignores Unknown, and accepts coarse LookTowardCamera.
    const MOVE_CLOSER: &[u8] = b"{\"AuthGuidance\":\"MoveCloser\"}\n";
    const CENTER_FACE: &[u8] = b"{\"AuthGuidance\":\"CenterFace\"}\n";
    const UNKNOWN: &[u8] = b"{\"AuthGuidance\":\"FutureHint\"}\n";
    for (bytes, want) in [
        (
            [MOVE_CLOSER, MOVE_CLOSER, CENTER_FACE, CLEAR, RESULT].concat(),
            vec![MoveCloser, CenterFace, Clear],
        ),
        (
            [SHOW, CLEAR, RESULT].concat(),
            vec![LookTowardCamera, Clear],
        ),
        (
            [UNKNOWN, CLEAR, MOVE_CLOSER, UNKNOWN, CLEAR, RESULT].concat(),
            vec![MoveCloser, Clear],
        ),
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&bytes).unwrap();
        let mut events = vec![];
        let result =
            read_detailed_guided(&client, Instant::now() + Duration::from_secs(2), |hint| {
                events.push(hint)
            })
            .unwrap();
        assert!(matches!(
            result,
            Response::AuthResult {
                granted: true,
                live: true,
                ..
            }
        ));
        assert_eq!(events, want);
    }

    // Rejects Clear when nothing is active, and rejects > MAX_GUIDANCE_EVENTS frames.
    let mut too_many = Vec::new();
    for i in 0..=crate::MAX_GUIDANCE_EVENTS {
        too_many.extend_from_slice(if i % 2 == 0 { MOVE_CLOSER } else { CENTER_FACE });
    }
    too_many.extend_from_slice(RESULT);
    for bytes in [
        [CLEAR, RESULT].concat(),
        [MOVE_CLOSER, CLEAR, CLEAR, RESULT].concat(),
        too_many,
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            let _ = peer.write_all(&bytes);
        });
        let err = read_detailed_guided(&client, Instant::now() + Duration::from_secs(2), |_| {})
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(client);
        sender.join().unwrap();
    }
}

#[test]
fn detailed_guidance_retires_active_hint_on_terminal_reply_and_error() {
    use super::guidance::read_detailed_guided;
    use crate::AuthGuidance::MoveCloser;

    const MOVE_CLOSER: &[u8] = b"{\"AuthGuidance\":\"MoveCloser\"}\n";
    const UNKNOWN: &[u8] = b"{\"AuthGuidance\":\"FutureHint\"}\n";
    const ERR_REPLY: &[u8] = b"{\"Error\":\"busy\"}\n";

    // Terminal replies without a preceding Clear retire an active known hint
    // once; explicit Clear is not duplicated and unknown-only hints emit nothing.
    for (bytes, want) in [
        ([MOVE_CLOSER, RESULT].concat(), vec![MoveCloser, Clear]),
        ([MOVE_CLOSER, ERR_REPLY].concat(), vec![MoveCloser, Clear]),
        (
            [MOVE_CLOSER, CLEAR, RESULT].concat(),
            vec![MoveCloser, Clear],
        ),
        ([UNKNOWN, RESULT].concat(), vec![]),
    ] {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&bytes).unwrap();
        let mut events = vec![];
        let reply =
            read_detailed_guided(&client, Instant::now() + Duration::from_secs(2), |hint| {
                events.push(hint)
            })
            .unwrap();
        assert!(matches!(
            reply,
            Response::AuthResult { .. } | Response::Error(_)
        ));
        assert_eq!(events, want);
    }

    // Stream errors (EOF before terminal reply) also retire an active hint.
    {
        let (client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(MOVE_CLOSER).unwrap();
        drop(peer);
        let mut events = vec![];
        let err = read_detailed_guided(&client, Instant::now() + Duration::from_secs(2), |hint| {
            events.push(hint)
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(events, vec![MoveCloser, Clear]);
    }
}

fn accept_within(listener: &UnixListener, timeout: Duration) -> UnixStream {
    let deadline = Instant::now() + timeout;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for client connection"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream
}

#[test]
fn verify_with_detailed_guidance_falls_back_once_and_accepts_coarse_daemon() {
    let _guard = crate::testenv::lock();
    let path = std::env::temp_dir().join(format!(
        "irlume-detailed-guidance-fallback-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let prev = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", &path);
    let server = std::thread::spawn(move || {
        let timeout = Duration::from_secs(5);
        let mut first = accept_within(&listener, timeout);
        let mut line1 = String::new();
        BufReader::new(&first).read_line(&mut line1).unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line1).unwrap(),
            Request::VerifyTest {
                guidance: true,
                extended_guidance: true,
                structured_errors: true,
                ref user,
            } if user == "alice"
        ));
        first.write_all(b"{\"Error\":\"bad request\"}\n").unwrap();

        let mut second = accept_within(&listener, timeout);
        let mut line2 = String::new();
        BufReader::new(&second).read_line(&mut line2).unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line2).unwrap(),
            Request::Authenticate {
                guidance: true,
                extended_guidance: true,
                brightness_boost_opt_in: false,
                structured_errors: true,
                ref user,
                service: None,
                intent_confirmation: None,
            } if user == "alice"
        ));
        second.write_all(&[SHOW, CLEAR, RESULT].concat()).unwrap();
    });
    let mut hints = vec![];
    let response = verify_with_detailed_guidance("alice".into(), Duration::from_secs(2), |hint| {
        hints.push(hint);
    });
    match prev {
        Some(v) => std::env::set_var("IRLUME_SOCKET", v),
        None => std::env::remove_var("IRLUME_SOCKET"),
    }
    let _ = std::fs::remove_file(&path);
    server.join().unwrap();
    let response = response.unwrap();
    assert!(matches!(
        response,
        Response::AuthResult {
            granted: true,
            live: true,
            ..
        }
    ));
    assert_eq!(hints, vec![LookTowardCamera, Clear]);
}

#[test]
fn brightness_boost_frames_do_not_consume_guidance_budget_and_clear_on_drop() {
    use crate::client::guidance::read_guided_with_flag_and_boost;
    use crate::AuthGuidance::{CenterFace, Clear, MoveCloser};
    use crate::MAX_GUIDANCE_EVENTS;

    let (client, mut server) = UnixStream::pair().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    // Interleave BrightnessBoost true/false with a full MAX_GUIDANCE_EVENTS (32)
    // detailed guidance sequence: 31 alternating hints + 1 Clear = 32 guidance events,
    // plus 2 BrightnessBoost frames that must NOT trip the 32-event ceiling.
    let mut wire = Vec::new();
    wire.extend_from_slice(
        serde_json::to_string(&Response::BrightnessBoost { active: true })
            .unwrap()
            .as_bytes(),
    );
    wire.push(b'\n');
    for i in 0..(MAX_GUIDANCE_EVENTS - 1) {
        let hint = if i % 2 == 0 { MoveCloser } else { CenterFace };
        wire.extend_from_slice(
            serde_json::to_string(&Response::AuthGuidance(hint))
                .unwrap()
                .as_bytes(),
        );
        wire.push(b'\n');
    }
    wire.extend_from_slice(
        serde_json::to_string(&Response::AuthGuidance(Clear))
            .unwrap()
            .as_bytes(),
    );
    wire.push(b'\n');
    wire.extend_from_slice(
        serde_json::to_string(&Response::BrightnessBoost { active: false })
            .unwrap()
            .as_bytes(),
    );
    wire.push(b'\n');
    wire.extend_from_slice(RESULT);
    server.write_all(&wire).unwrap();
    drop(server);

    let mut hints = Vec::new();
    let mut boosts = Vec::new();
    let (reply, saw_guidance) = read_guided_with_flag_and_boost(
        &client,
        deadline,
        true,
        |h| hints.push(h),
        |active| boosts.push(active),
    )
    .expect("interleaved brightness boost must not exceed MAX_GUIDANCE_EVENTS");
    assert!(saw_guidance);
    assert_eq!(hints.len(), MAX_GUIDANCE_EVENTS);
    assert_eq!(hints.last(), Some(&Clear));
    assert_eq!(boosts, vec![true, false]);
    assert!(matches!(reply, Response::AuthResult { granted: true, .. }));

    // Abrupt EOF while boost is active still notifies false on exit.
    let (client2, mut server2) = UnixStream::pair().unwrap();
    let mut wire2 = serde_json::to_vec(&Response::BrightnessBoost { active: true }).unwrap();
    wire2.push(b'\n');
    server2.write_all(&wire2).unwrap();
    drop(server2);
    let mut boosts2 = Vec::new();
    assert!(read_guided_with_flag_and_boost(
        &client2,
        deadline,
        true,
        |_| {},
        |active| boosts2.push(active),
    )
    .is_err());
    assert_eq!(boosts2, vec![true, false]);

    // Legacy / non-opt-in guidance reader rejects unsolicited BrightnessBoost frames.
    let (client3, mut server3) = UnixStream::pair().unwrap();
    let mut wire3 = serde_json::to_vec(&Response::BrightnessBoost { active: true }).unwrap();
    wire3.push(b'\n');
    wire3.extend_from_slice(RESULT);
    server3.write_all(&wire3).unwrap();
    drop(server3);
    let err = super::guidance::read_detailed_guided(&client3, deadline, |_| {}).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn authenticate_with_brightness_boost_round_trips_and_rejects_non_opt_in() {
    let _guard = crate::testenv::lock();

    // Rejects Authenticate without brightness_boost_opt_in: true and non-Authenticate requests.
    let non_opt_in = Request::Authenticate {
        guidance: false,
        extended_guidance: false,
        structured_errors: true,
        brightness_boost_opt_in: false,
        user: "alice".into(),
        service: Some("login".into()),
        intent_confirmation: None,
    };
    assert_eq!(
        authenticate_with_brightness_boost(&non_opt_in, Duration::from_secs(1), |_| {}, |_| {})
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        authenticate_with_brightness_boost(&Request::Ping, Duration::from_secs(1), |_| {}, |_| {})
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );

    let path =
        std::env::temp_dir().join(format!("irlume-boost-client-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let prev = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", &path);

    let server = std::thread::spawn(move || {
        // Connection 1: BrightnessBoost(true) + AuthGuidance + AuthResult (terminal reply restores false).
        let (mut s1, _) = listener.accept().unwrap();
        let mut line1 = String::new();
        BufReader::new(&s1).read_line(&mut line1).unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line1).unwrap(),
            Request::Authenticate {
                brightness_boost_opt_in: true,
                guidance: true,
                extended_guidance: true,
                ..
            }
        ));
        let mut w1 = serde_json::to_vec(&Response::BrightnessBoost { active: true }).unwrap();
        w1.push(b'\n');
        w1.extend_from_slice(SHOW);
        w1.extend_from_slice(RESULT);
        s1.write_all(&w1).unwrap();
        drop(s1);

        // Connection 2: BrightnessBoost(true) followed by abrupt EOF -> restores false on exit.
        let (mut s2, _) = listener.accept().unwrap();
        let mut line2 = String::new();
        BufReader::new(&s2).read_line(&mut line2).unwrap();
        let mut w2 = serde_json::to_vec(&Response::BrightnessBoost { active: true }).unwrap();
        w2.push(b'\n');
        s2.write_all(&w2).unwrap();
        drop(s2);
    });

    let opt_in = Request::Authenticate {
        guidance: true,
        extended_guidance: true,
        structured_errors: true,
        brightness_boost_opt_in: true,
        user: "alice".into(),
        service: Some("login".into()),
        intent_confirmation: None,
    };
    let mut hints = Vec::new();
    let mut boosts = Vec::new();
    let reply = authenticate_with_brightness_boost(
        &opt_in,
        Duration::from_secs(2),
        |h| hints.push(h),
        |b| boosts.push(b),
    )
    .expect("opted-in Authenticate with BrightnessBoost should complete");
    assert!(matches!(reply, Response::AuthResult { granted: true, .. }));
    assert_eq!(hints, vec![LookTowardCamera, Clear]);
    assert_eq!(boosts, vec![true, false]);

    let mut boosts_eof = Vec::new();
    assert!(authenticate_with_brightness_boost(
        &opt_in,
        Duration::from_secs(2),
        |_| {},
        |b| boosts_eof.push(b),
    )
    .is_err());
    assert_eq!(boosts_eof, vec![true, false]);

    server.join().unwrap();
    match prev {
        Some(v) => std::env::set_var("IRLUME_SOCKET", v),
        None => std::env::remove_var("IRLUME_SOCKET"),
    }
    let _ = std::fs::remove_file(&path);
}

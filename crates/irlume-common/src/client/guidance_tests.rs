// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::guidance::{guided_request, read_guided};
use super::*;
use crate::AuthGuidance::{Clear, LookTowardCamera};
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
    #[derive(serde::Deserialize)]
    enum Previous {
        Authenticate {
            user: String,
            structured_errors: bool,
        },
    }
    let wire = serialize_request(&guided_request("alice".into())).unwrap();
    let Previous::Authenticate {
        user,
        structured_errors,
    } = serde_json::from_slice(&wire).unwrap();
    assert_eq!(user, "alice");
    assert!(structured_errors);
    assert!(matches!(
        serde_json::from_slice::<Request>(&wire).unwrap(),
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

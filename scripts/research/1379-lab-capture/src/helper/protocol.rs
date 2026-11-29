// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The control messages the RGB helper sends on its `SOCK_SEQPACKET`
//! socket, descriptor 3: one 32-byte little-endian message per datagram.
//! This rung has no cancellation, so nothing goes from the worker to the
//! helper.

use crate::channel::ProtocolError;

/// The first field of every message.
pub const MAGIC: u32 = 0x424C_4D53;
/// The only version this rung knows.
pub const VERSION: u16 = 1;
/// The bytes in one message.
pub const LEN: usize = 32;

/// `arg` is the stage number; `code` is 0.
pub const KIND_STAGE: u8 = 1;
/// `arg` is the frame count; `code` is 0.
pub const KIND_FRAMES: u8 = 2;
/// `code` is the reason.
pub const KIND_REFUSED: u8 = 3;
/// `code` is 0 when torn down, 1 when partial.
pub const KIND_STOP_REPORT: u8 = 4;

/// One control message: magic, version, then these, then 16 zero bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub kind: u8,
    pub code: u8,
    pub arg: u64,
}

/// The 32 bytes of `message`. Its fields are written as given; only
/// [`decode`] checks them.
pub fn encode(message: &Message) -> [u8; LEN] {
    let mut bytes = [0; LEN];
    bytes[..4].copy_from_slice(&MAGIC.to_le_bytes());
    bytes[4..6].copy_from_slice(&VERSION.to_le_bytes());
    bytes[6] = message.kind;
    bytes[7] = message.code;
    bytes[8..16].copy_from_slice(&message.arg.to_le_bytes());
    bytes
}

/// The message in `bytes`.
///
/// # Errors
///
/// [`ProtocolError::Malformed`] for a wrong magic or version, an unknown
/// kind, a `code` the kind does not allow (nonzero for `stage` and
/// `frames`, above 1 for `stop-report`) or a nonzero padding byte.
pub fn decode(bytes: &[u8; LEN]) -> Result<Message, ProtocolError> {
    let malformed = |reason: &str| Err(ProtocolError::Malformed(reason.to_owned()));
    let [m0, m1, m2, m3, v0, v1, kind, code, a0, a1, a2, a3, a4, a5, a6, a7, padding @ ..] = *bytes;
    if u32::from_le_bytes([m0, m1, m2, m3]) != MAGIC {
        return malformed("helper-message-magic");
    }
    if u16::from_le_bytes([v0, v1]) != VERSION {
        return malformed("helper-message-version");
    }
    let code_allowed = match kind {
        KIND_STAGE | KIND_FRAMES => code == 0,
        KIND_REFUSED => true,
        KIND_STOP_REPORT => code <= 1,
        _ => return malformed("helper-message-kind"),
    };
    if !code_allowed {
        return malformed("helper-message-code");
    }
    if padding != [0; 16] {
        return malformed("helper-message-padding");
    }
    Ok(Message {
        kind,
        code,
        arg: u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        decode, encode, Message, KIND_FRAMES, KIND_REFUSED, KIND_STAGE, KIND_STOP_REPORT, LEN,
        MAGIC, VERSION,
    };
    use crate::channel::ProtocolError;

    fn malformed(bytes: &[u8; LEN]) -> String {
        match decode(bytes) {
            Err(ProtocolError::Malformed(reason)) => reason,
            other => panic!("decoded {other:?}"),
        }
    }

    #[test]
    fn control_messages_round_trip_and_refuse_garbage() {
        let messages = [
            Message {
                kind: KIND_STAGE,
                code: 0,
                arg: 7,
            },
            Message {
                kind: KIND_FRAMES,
                code: 0,
                arg: 16,
            },
            Message {
                kind: KIND_REFUSED,
                code: 200,
                arg: 0,
            },
            Message {
                kind: KIND_STOP_REPORT,
                code: 0,
                arg: 0,
            },
            Message {
                kind: KIND_STOP_REPORT,
                code: 1,
                arg: u64::MAX,
            },
        ];
        for message in messages {
            let bytes = encode(&message);
            assert_eq!(bytes[..4], MAGIC.to_le_bytes());
            assert_eq!(bytes[4..6], VERSION.to_le_bytes());
            assert_eq!(bytes[6], message.kind);
            assert_eq!(bytes[7], message.code);
            assert_eq!(bytes[8..16], message.arg.to_le_bytes());
            assert_eq!(bytes[16..], [0; 16]);
            assert_eq!(decode(&bytes).unwrap(), message);
        }

        let good = encode(&Message {
            kind: KIND_STAGE,
            code: 0,
            arg: 3,
        });
        let mut bytes = good;
        bytes[0] ^= 1;
        assert_eq!(malformed(&bytes), "helper-message-magic");
        let mut bytes = good;
        bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(malformed(&bytes), "helper-message-version");
        for kind in [0, 5, 255] {
            let mut bytes = good;
            bytes[6] = kind;
            assert_eq!(malformed(&bytes), "helper-message-kind");
        }
        for (kind, code) in [(KIND_STAGE, 1), (KIND_FRAMES, 9), (KIND_STOP_REPORT, 2)] {
            let mut bytes = good;
            bytes[6] = kind;
            bytes[7] = code;
            assert_eq!(malformed(&bytes), "helper-message-code");
        }
        for at in 16..LEN {
            let mut bytes = good;
            bytes[at] = 1;
            assert_eq!(malformed(&bytes), "helper-message-padding");
        }
        assert_eq!(malformed(&[0; LEN]), "helper-message-magic");
        assert_eq!(malformed(&[0xff; LEN]), "helper-message-magic");
    }
}

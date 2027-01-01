// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Dedicated recovery passphrase for the per-user template key.
//!
//! This is the deliberate, manual backstop for the cases TPM-sealing cannot
//! cover: Secure Boot turned off, the TPM cleared, a dbx/firmware update that
//! moves the PCRs, or the disk moved to another machine. It is **separate from
//! the login/keyring password** (by design: a user may not want their face
//! template recoverable with the same secret that unlocks their account), and
//! behaves like a BitLocker / LUKS recovery key.
//!
//! The 32-byte template key (see [`crate::template_key`]) is wrapped with a key
//! derived from the passphrase via Argon2id (memory-hard, so an offline attacker
//! holding the on-disk envelope still faces an expensive brute force), then
//! sealed with AES-256-GCM ([`crate::crypto`]). The passphrase itself is never
//! stored.
//!
//! On-disk format (`recovery/<user>.json`):
//! ```json
//! {
//!   "version": 1, "kdf": "argon2id",
//!   "salt": "<base64, 16 bytes>",
//!   "m_cost": 19456, "t_cost": 2, "p_cost": 1,
//!   "wrapped": "<base64: 12-byte nonce ‖ AES-256-GCM ciphertext+tag>"
//! }
//! ```

use crate::crypto;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use irlume_common::{Error, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const SALT_LEN: usize = 16;
// OWASP-recommended Argon2id baseline: 19 MiB, 2 passes, 1 lane. Plenty for a
// rarely-used recovery path. Version 1 writes this tuple, and an envelope is
// read only with it.
const M_COST: u32 = 19_456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const CURRENT_VERSION: u32 = 1;
/// Bounds the standalone recovery JSON, including whitespace and extra fields.
pub(crate) const MAX_RECOVERY_FILE_BYTES: u64 = 4096;
// Shared with the keyring token wrap (64 bytes), not only template keys (32).
const MAX_WRAPPED_SECRET_BYTES: usize = 256;
const GCM_OVERHEAD: usize = 12 + 16;
const MAX_WRAPPED_BYTES: usize = MAX_WRAPPED_SECRET_BYTES + GCM_OVERHEAD;
const MAX_WRAPPED_BASE64: usize = MAX_WRAPPED_BYTES.div_ceil(3) * 4;
const SALT_BASE64_LEN: usize = SALT_LEN.div_ceil(3) * 4;

/// Fewest characters a new recovery passphrase may have. The passphrase is
/// the only secret on the recovery envelope, so it is a recovery key rather
/// than a PIN; 12 characters still allows a memorable phrase. irlumed applies
/// it whenever a passphrase is set ([`crate::template_key::setup_recovery`]),
/// so the TUI and every client get the same floor, and the CLI and TUI check
/// it first so a short entry never leaves them. Reading an envelope has no
/// floor: one set earlier still opens with its passphrase.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Characters in `passphrase`, counted as the CLI and TUI count their text:
/// Unicode scalar values, as [`str::chars`] yields them. A byte that is not
/// part of valid UTF-8 counts one on its own, and the characters around it
/// still count as characters. Reads the borrowed bytes in place; nothing is
/// copied.
#[must_use]
pub fn passphrase_chars(passphrase: &[u8]) -> usize {
    passphrase
        .utf8_chunks()
        .map(|chunk| chunk.valid().chars().count() + chunk.invalid().len())
        .sum()
}

/// Check that `passphrase` may become a new recovery passphrase: not empty,
/// UTF-8 text (the CLI and TUI, which restore with it, read only text), and
/// at least [`MIN_PASSPHRASE_CHARS`] characters ([`passphrase_chars`]).
/// Only setting a passphrase is checked; [`unwrap`] opens an existing
/// envelope whatever its passphrase.
///
/// # Errors
///
/// [`Error::Policy`] when the passphrase is empty, not UTF-8, or shorter
/// than the minimum, which the message names.
pub fn check_new_passphrase(passphrase: &[u8]) -> Result<()> {
    if passphrase.is_empty() {
        return Err(Error::Policy("empty recovery passphrase".into()));
    }
    if std::str::from_utf8(passphrase).is_err() {
        return Err(Error::Policy(
            "recovery passphrase is not UTF-8 text, which `irlume recovery restore` could \
             not enter"
                .into(),
        ));
    }
    if passphrase_chars(passphrase) < MIN_PASSPHRASE_CHARS {
        return Err(Error::Policy(format!(
            "recovery passphrase too short (minimum {MIN_PASSPHRASE_CHARS} characters)"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryEnvelope {
    pub version: u32,
    pub kdf: String,
    pub salt: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub wrapped: String,
    /// The uid of the account a recovery file was written for
    /// ([`crate::account`]); a restore refuses a file recorded for another
    /// uid. Absent in files written before it was recorded, and in the
    /// password wrap inside a keyring envelope, which carries its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

fn allocate_argon2_blocks(block_count: usize) -> Result<Zeroizing<Vec<Block>>> {
    let mut blocks = Zeroizing::new(Vec::<Block>::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|e| Error::Policy(format!("argon2 derive: out of memory ({e})")))?;
    blocks.resize(block_count, Block::new());
    Ok(blocks)
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    require_supported_costs(m, t, p)?;
    let params = Params::new(m, t, p, Some(crypto::KEY_LEN))
        .map_err(|e| Error::Policy(format!("argon2 params: {e}")))?;
    let block_count = params.block_count();
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; crypto::KEY_LEN]);
    // Protect the output allocation before Argon2 writes the derived key into it.
    irlume_common::memlock::lock_slice(&out);
    // Supply a fallibly allocated Zeroizing working matrix so Argon2's 19 MiB
    // state is scrubbed on drop without aborting the process on allocation failure.
    let mut blocks = allocate_argon2_blocks(block_count)?;
    a2.hash_password_into_with_memory(passphrase, salt, &mut out, blocks.as_mut_slice())
        .map_err(|e| Error::Policy(format!("argon2 derive: {e}")))?;
    Ok(out)
}

fn require_supported_costs(m: u32, t: u32, p: u32) -> Result<()> {
    if (m, t, p) != (M_COST, T_COST, P_COST) {
        return Err(Error::Policy("unsupported recovery KDF parameters".into()));
    }
    Ok(())
}

/// Wrap `template_key` under a fresh Argon2id-derived key from `passphrase`.
/// The keyring's login-password wrap shares this function, so the recovery
/// passphrase floor is [`check_new_passphrase`], which
/// [`crate::template_key::setup_recovery`] applies.
///
/// # Errors
/// Returns an error for an empty passphrase, a payload over 256 bytes, or a
/// key-derivation or encryption failure.
pub fn wrap(passphrase: &[u8], template_key: &[u8]) -> Result<RecoveryEnvelope> {
    if passphrase.is_empty() {
        return Err(Error::Policy("empty recovery passphrase".into()));
    }
    if template_key.len() > MAX_WRAPPED_SECRET_BYTES {
        return Err(Error::Policy("recovery payload is too large".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let dk = derive_key(passphrase, &salt, M_COST, T_COST, P_COST)?;
    let wrapped = crypto::encrypt(&dk, template_key)?;
    Ok(RecoveryEnvelope {
        version: CURRENT_VERSION,
        kdf: "argon2id".into(),
        salt: STANDARD.encode(salt),
        m_cost: M_COST,
        t_cost: T_COST,
        p_cost: P_COST,
        wrapped: STANDARD.encode(wrapped),
        uid: None,
    })
}

/// Recover the template key from a recovery envelope and passphrase. Returns a
/// generic error on a wrong passphrase (AES-GCM tag mismatch), indistinguishable
/// from tampering, by design.
///
/// # Errors
/// Returns an error for an unsupported format or KDF tuple, invalid payload
/// lengths/encoding, or failed key derivation or authentication.
pub fn unwrap(passphrase: &[u8], env: &RecoveryEnvelope) -> Result<Zeroizing<Vec<u8>>> {
    unwrap_with(passphrase, env, derive_key)
}

fn unwrap_with(
    passphrase: &[u8],
    env: &RecoveryEnvelope,
    derive: impl FnOnce(&[u8], &[u8], u32, u32, u32) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    if env.version != CURRENT_VERSION {
        return Err(Error::Protocol(format!(
            "unsupported recovery envelope version: {}",
            env.version
        )));
    }
    if env.kdf != "argon2id" {
        return Err(Error::Policy("unsupported recovery KDF".into()));
    }
    require_supported_costs(env.m_cost, env.t_cost, env.p_cost)?;
    // Check encoded lengths before decoding: base64's decoder allocates from
    // the input length. Check decoded lengths too (284 and 285 bytes both
    // encode to 380 characters). None of these failures reaches Argon2.
    if env.salt.len() != SALT_BASE64_LEN || env.wrapped.len() > MAX_WRAPPED_BASE64 {
        return Err(Error::Protocol("invalid recovery payload length".into()));
    }
    let salt = STANDARD
        .decode(&env.salt)
        .map_err(|e| Error::Protocol(format!("bad recovery salt: {e}")))?;
    let wrapped = STANDARD
        .decode(&env.wrapped)
        .map_err(|e| Error::Protocol(format!("bad recovery blob: {e}")))?;
    if salt.len() != SALT_LEN || !(GCM_OVERHEAD..=MAX_WRAPPED_BYTES).contains(&wrapped.len()) {
        return Err(Error::Protocol("invalid recovery payload length".into()));
    }
    let dk = derive(passphrase, &salt, env.m_cost, env.t_cost, env.p_cost)?;
    crypto::decrypt(&dk, &wrapped).map_err(|_| Error::Policy("wrong recovery passphrase".into()))
}

#[cfg(test)]
#[path = "recovery_limits_tests.rs"]
mod limits_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_round_trip() {
        let key = crypto::generate_key();
        let env = wrap(b"correct horse battery staple", &key).unwrap();
        let got = unwrap(b"correct horse battery staple", &env).unwrap();
        assert_eq!(&*got, &*key);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let key = crypto::generate_key();
        let env = wrap(b"right-passphrase", &key).unwrap();
        assert!(unwrap(b"wrong-passphrase", &env).is_err());
    }

    #[test]
    fn empty_passphrase_rejected() {
        let key = crypto::generate_key();
        assert!(wrap(b"", &key).is_err());
    }

    /// A new recovery passphrase needs 12 characters, counted as the CLI
    /// counts them: 11 are refused whatever their byte length, 12 pass.
    #[test]
    fn new_passphrase_floor_counts_characters() {
        assert_eq!(MIN_PASSPHRASE_CHARS, 12);
        assert!(matches!(
            check_new_passphrase(b""),
            Err(Error::Policy(message)) if message == "empty recovery passphrase"
        ));
        // Eleven characters each; the second is 22 bytes.
        for short in [&b"elevenchars"[..], "ééééééééééé".as_bytes()] {
            assert!(
                matches!(
                    check_new_passphrase(short),
                    Err(Error::Policy(message))
                        if message == "recovery passphrase too short (minimum 12 characters)"
                ),
                "{short:?}"
            );
        }
        for enough in [&b"twelve chars"[..], "éééééééééééé".as_bytes()] {
            assert_eq!(passphrase_chars(enough), 12, "{enough:?}");
            assert!(check_new_passphrase(enough).is_ok(), "{enough:?}");
        }
        // Bytes that are not UTF-8 count one each, and the characters around
        // them still count as characters: three 4-byte emoji and one stray
        // byte are four, not 13.
        let mixed = ["😀😀😀".as_bytes(), &[0xff_u8][..]].concat();
        assert_eq!(passphrase_chars(&mixed), 4);
        assert_eq!(passphrase_chars(&[0xff; 12]), 12);
        // A new passphrase must be text, however long.
        let long_mixed = ["twelve chars".as_bytes(), &[0xff_u8][..]].concat();
        for bytes in [&long_mixed[..], &[0xff; 12]] {
            assert!(
                matches!(
                    check_new_passphrase(bytes),
                    Err(Error::Policy(message)) if message.contains("not UTF-8 text")
                ),
                "{bytes:?}"
            );
        }
    }

    /// Only setting a recovery passphrase has the floor. `wrap` also seals
    /// the keyring's login-password wrap, and an envelope set earlier under a
    /// short passphrase must still open with it.
    #[test]
    fn wrap_and_unwrap_take_a_short_passphrase() {
        let key = crypto::generate_key();
        let env = wrap(b"1234", &key).unwrap();
        assert_eq!(&*unwrap(b"1234", &env).unwrap(), &*key);
    }

    #[test]
    fn distinct_salts_across_wraps() {
        let key = crypto::generate_key();
        let a = wrap(b"same-pass", &key).unwrap();
        let b = wrap(b"same-pass", &key).unwrap();
        assert_ne!(a.salt, b.salt, "each wrap must use a fresh salt");
        assert_ne!(a.wrapped, b.wrapped);
    }

    #[test]
    fn unwrap_rejects_unknown_versions_before_payload_processing() {
        for version in [0, 2] {
            let env = RecoveryEnvelope {
                version,
                kdf: "argon2id".into(),
                salt: "not base64".into(),
                m_cost: M_COST,
                t_cost: T_COST,
                p_cost: P_COST,
                wrapped: "not base64".into(),
                uid: None,
            };
            assert!(matches!(
                unwrap(b"passphrase", &env),
                Err(Error::Protocol(message)) if message.contains("unsupported recovery envelope version")
            ));
        }
    }

    #[test]
    fn derive_key_matches_argon2_reference_and_blocks_zeroize() {
        use zeroize::Zeroize as _;

        let passphrase = b"correct horse battery staple";
        let salt = b"0123456789abcdef";
        let got = derive_key(passphrase, salt, M_COST, T_COST, P_COST).unwrap();

        let params = Params::new(M_COST, T_COST, P_COST, Some(crypto::KEY_LEN)).unwrap();
        let reference = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut expected = [0u8; crypto::KEY_LEN];
        reference
            .hash_password_into(passphrase, salt, &mut expected)
            .unwrap();
        assert_eq!(&*got, &expected);

        let mut block = Block::new();
        block.as_mut().fill(0xA5A5_5A5A_DEAD_BEEF);
        assert!(block.as_ref().iter().all(|&w| w != 0));
        block.zeroize();
        assert!(block.as_ref().iter().all(|&w| w == 0));

        assert!(matches!(
            allocate_argon2_blocks(usize::MAX),
            Err(Error::Policy(msg)) if msg.contains("out of memory")
        ));
    }
}

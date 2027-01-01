#![no_main]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//! The sealed-envelope parser and post-load field parsers.
//!
//! The envelope holds the TPM-wrapped release secret and lives on disk as
//! root-only JSON. `SealedEnvelope::load` deserializes bytes with
//! `serde_json::from_slice::<SealedEnvelope>()` and checks `validate_version()`,
//! then `irlumed` runs `strength_rank()`, `Public::unmarshall(&env.public)`,
//! `Private::try_from`, hex decoding on `parent.name`, and RSA SPKI PEM
//! parsing on `PolicyKind::Authorized.pubkey_pem`. Defense in depth: a
//! tampered file must not crash the root daemon, whatever the on-disk
//! permissions. Argon2 on `password_wrap` is skipped to keep fuzzing fast.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(env) = serde_json::from_slice::<irlume_core::envelope::SealedEnvelope>(data) else {
        return;
    };
    // `parse_envelope_fields` exercises `validate_version()`, `strength_rank()`,
    // `Public::unmarshall`, `Private::try_from`, `parent.name` hex decoding,
    // and RSA SPKI PEM / authorized-key parsing without short-circuiting.
    let _ = irlume_core::tpm::parse_envelope_fields(&env);
});

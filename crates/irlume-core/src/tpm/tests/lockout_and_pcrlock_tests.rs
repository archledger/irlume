// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! TPM lockout, prediction-fixture, pcrlock sealing/unsealing, and fault-handling tests.

use super::*;

/// ADR-0034, Phase 3 amendment, condition 1, on swtpm with fake later
/// boots: recovery from two moves of one account left recorded in this
/// boot. The move of alice's template key runs with the state directory
/// refusing the read its directory sync needs: the record write lands
/// and reports an error, so the move stops with its entry recorded and
/// her envelope still under the original key. The move of her login
/// password then runs at a login with the keyring directory refusing the
/// same: the new envelope is visible, and the move's entry stays. Files
/// under the atomic writer's temporary names, written by the test for a
/// PID no process has, lie beside the record and both envelopes. This is
/// the recorded state on a real TPM and real files, not a process kill
/// or a power loss: nothing is lost or rolled back, and the state
/// directory's fsync(2) never runs during the template key's move, nor
/// the keyring directory's during the login password's move. Each start
/// is irlumed's storage-key steps in its order, without its IR
/// compatibility sweep ([`start_in`]). A login is
/// `keyring::reseal_password`, called here without irlumed's checks
/// before it. A restart in this boot moves the template key onto the
/// DA-exempt key, which the stopped move did not, and removes only the
/// template key's entry, keeping the keyring entry of this boot; its
/// census writes no record and marks nothing, and doctor names alice's
/// keyring secret as the move it waits for. The first start in a later
/// boot drops the keyring entry, which names an earlier boot, and marks
/// that later boot, and the start in the boot after retires the original
/// key with one proof and one eviction, leaving the record as the start
/// before wrote it. The temporary files are left as they were. The
/// template key and the login password unseal through the DA-exempt key.
///
/// Fails, with a message, where the process opens a directory without
/// read permission (root, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH): a pass
/// there would say these states were built when they were not.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_moves_left_recorded_in_this_boot_keep_the_original_key_until_a_second_later_boot() {
    use crate::storage_key::{Census, Outcome, Retirement};
    use irlume_common::tpm_readiness::{
        EnvelopeKind, OriginalKey, OriginalKeyEnvelope, OriginalKeyEnvelopes, RetirementWait,
    };
    use serde_json::json;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("moves-left-recorded");
    let _prediction = PredictionFixture::new();
    let state_dir = irlume_common::state_dir();
    let keyring_dir = crate::keyring::keyring_dir();
    // Before any TPM work, so a failure here leaves the swtpm as it was.
    require_read_permission_to_bind(&state_dir);
    require_read_permission_to_bind(&keyring_dir);
    // The moves record this boot's ID, and the restart is in this boot.
    let boot = irlume_common::boot_id().expect("this boot's ID");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4174);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    crate::keyring::seal_password("alice", b"alice-password").expect("arm the password");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let template_path = crate::template_key::key_path("alice");
    let keyring_path = crate::keyring::envelope_path("alice");
    let record_path = state_dir.join("tpm-storage-key");

    // The start-up step persists the DA-exempt key; the next one records
    // the original key as matching today's derivation.
    let persisted = storage_key::ensure_at_start_reporting();
    let recorded = storage_key::ensure_at_start_reporting();
    let record_bytes = std::fs::read(&record_path).unwrap_or_default();
    let before_moves = record_value();
    let old_template = std::fs::read(&template_path).unwrap_or_default();
    // The template key's move, as irlumed's start makes it.
    let template_moved = {
        let _unreadable = crate::testenv::WithoutReadPermission::set(&state_dir);
        crate::template_key::move_to_stronger_policy("alice")
    };
    let after_template = record_value();
    // The login password's move, as a login's reseal makes it.
    let keyring_moved = {
        let _unreadable = crate::testenv::WithoutReadPermission::set(&keyring_dir);
        crate::keyring::reseal_password("alice", b"alice-password", None)
    };
    let template_kept = std::fs::read(&template_path).unwrap_or_default() == old_template;
    let keyring_parent = SealedEnvelope::load(&keyring_path)
        .ok()
        .and_then(|env| env.parent);
    let left = record_value();
    let new_keyring = std::fs::read(&keyring_path).unwrap_or_default();
    // Beside the record, the whole record the start-up step wrote; beside
    // each envelope, the first half of its bytes, which no reader parses.
    let temp_content = [
        record_bytes.clone(),
        old_template[..old_template.len() / 2].to_vec(),
        new_keyring[..new_keyring.len() / 2].to_vec(),
    ];
    let temps = [&record_path, &template_path, &keyring_path]
        .into_iter()
        .zip(&temp_content)
        .map(|(path, bytes)| temp_beside(path, bytes))
        .collect::<Vec<_>>();
    let temp_bytes = || {
        temps
            .iter()
            .map(|temp| temp.as_ref().ok().and_then(|path| std::fs::read(path).ok()))
            .collect::<Vec<_>>()
    };
    let temps_written = temp_bytes();

    // A restart in this boot.
    let restart = start_in(&boot, &["alice"]);
    let template_parent = SealedEnvelope::load(&template_path)
        .ok()
        .and_then(|env| env.parent);
    let reported = storage_key::report();
    // The first start in a later boot, and the start in the boot after.
    let later = start_in(BOOT_B, &["alice"]);
    let after_that = start_in(BOOT_C, &["alice"]);
    let after_retirement = handles();
    let temps_after = temp_bytes();
    // Compared here, so that no assertion prints a secret.
    let unsealed = (
        crate::template_key::load_key("alice")
            .map(|unsealed| unsealed.as_slice() == key.as_slice()),
        crate::keyring::unseal_password("alice")
            .map(|unsealed| unsealed.as_slice() == b"alice-password"),
    );

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    // The state before any recovery.
    assert!(
        matches!(
            persisted.expect("the step"),
            (Some(Outcome::Persisted { handle: PREFERRED }), true)
        ),
        "the start-up step persists the DA-exempt key"
    );
    assert!(
        matches!(
            recorded.expect("the step"),
            (Some(Outcome::Present { .. }), true)
        ),
        "the start that records the original key derived it"
    );
    assert_eq!(
        before_moves["original"]["matched"],
        json!(true),
        "the record keeps the original key as matching: {before_moves}"
    );
    let refused = template_moved.expect_err("a record write that is not durable stops the move");
    assert!(
        matches!(&refused, Error::Io(message) if message.contains("os error 13")),
        "{refused}"
    );
    assert!(
        !old_template.is_empty() && template_kept,
        "the template key's envelope keeps its bytes"
    );
    // A template key's receipt names the backend its store belongs to; a
    // keyring secret is one store and its receipt does not.
    let entry = |kind: &str| match kind {
        "template_key" => {
            json!({ "user": "alice", "kind": kind, "boot_id": boot, "backend": "hybrid" })
        }
        _ => json!({ "user": "alice", "kind": kind, "boot_id": boot }),
    };
    assert_eq!(
        after_template,
        with_field(&before_moves, "moves", json!([entry("template_key")])),
        "the template key's move is recorded with this boot, and nothing else changed"
    );
    assert_eq!(
        keyring_moved.expect("the login's reseal"),
        crate::keyring::Reseal::MovedToDaExemptKey,
        "a move whose new envelope is visible is a move"
    );
    assert_eq!(
        keyring_parent.map(|parent| parent.handle),
        Some(PREFERRED),
        "readers load the keyring envelope from the DA-exempt key"
    );
    assert_eq!(
        left,
        with_field(
            &before_moves,
            "moves",
            json!([entry("template_key"), entry("keyring_secret")])
        ),
        "both moves are recorded with this boot, and nothing else changed"
    );
    assert!(
        serde_json::from_slice::<storage_key::Record>(&record_bytes).is_ok(),
        "the bytes written beside the record parse as a record"
    );
    let unparsed = |half: &Vec<u8>| {
        !half.is_empty() && serde_json::from_slice::<SealedEnvelope>(half).is_err()
    };
    assert!(
        temp_content[1..].iter().all(unparsed),
        "the bytes written beside each envelope are not empty and do not parse as an \
         envelope"
    );
    assert_eq!(
        temps_written,
        temp_content.iter().cloned().map(Some).collect::<Vec<_>>(),
        "the temporary files are in place"
    );
    // A restart in this boot.
    let restart = restart.present(PREFERRED, &[Some(MoveGain::DaExemptKey)]);
    assert_eq!(
        restart.census,
        Census::Unsettled,
        "the keyring entry is this boot's"
    );
    assert_eq!(
        (restart.retirement, restart.calls),
        (None, (0, 0)),
        "nothing is retired, no proof and no eviction"
    );
    assert_eq!(
        restart.saves,
        Vec::<serde_json::Value>::new(),
        "the census writes no record"
    );
    assert_eq!(
        restart.record,
        with_field(&before_moves, "moves", json!([entry("keyring_secret")])),
        "the template key's second move removes its own entry only"
    );
    assert_eq!(
        template_parent.map(|parent| parent.handle),
        Some(PREFERRED),
        "the restart moves the template key onto the DA-exempt key"
    );
    let reported = reported.expect("the report");
    assert_eq!(
        reported.handle,
        Some(PREFERRED),
        "doctor finds the DA-exempt key at its handle"
    );
    let wait = match reported.original_key {
        Some(OriginalKey::Waiting { handle, wait, .. }) if handle == original => Some(wait),
        _ => None,
    };
    assert_eq!(
        wait,
        Some(RetirementWait::UnsettledMoves {
            envelopes: vec![OriginalKeyEnvelope {
                user: "alice".into(),
                kind: EnvelopeKind::KeyringSecret,
            }],
            total: 1,
        }),
        "doctor names the move this boot waits for"
    );
    assert_eq!(
        reported.on_original_key,
        Some(OriginalKeyEnvelopes::default()),
        "doctor finds no envelope under the original key"
    );
    // The first start in a later boot.
    let marked = with_field(&before_moves, "unused_since", json!(BOOT_B));
    let later = later.present(PREFERRED, &[None]);
    assert_eq!(
        later.census,
        Census::Unused {
            since: BOOT_B.into()
        },
        "the first start in boot B marks boot B"
    );
    assert_eq!(
        (later.retirement, later.calls),
        (None, (0, 0)),
        "marked in this boot"
    );
    assert_eq!(
        later.saves,
        [marked.clone()],
        "another boot's entry is dropped, the boot marked"
    );
    assert_eq!(later.record, marked, "the record the census wrote");
    // The start in the boot after.
    let after_that = after_that.present(PREFERRED, &[None]);
    assert_eq!(
        after_that.census,
        Census::Unused {
            since: BOOT_B.into()
        },
        "the mark of boot B stands"
    );
    assert_eq!(
        after_that.retirement,
        Some(Retirement::Retired { handle: original }),
        "the start in boot C retires the original key"
    );
    assert_eq!(after_that.calls, (1, 1), "one proof and one eviction");
    assert_eq!(
        after_that.saves,
        [
            with_field(&marked, "retirement_attempt", json!({ "boot_id": BOOT_C })),
            marked.clone(),
        ],
        "the attempt, then the record as the start before wrote it"
    );
    assert_eq!(
        after_that.record, marked,
        "the record as the start before wrote it"
    );
    assert!(
        !after_retirement.contains(&original) && after_retirement.contains(&PREFERRED),
        "the original key is evicted and the DA-exempt key stays: {after_retirement:x?}"
    );
    assert_eq!(
        temps_after, temps_written,
        "the temporary files are left as they were"
    );
    assert!(
        matches!(unsealed, (Ok(true), Ok(true))),
        "the template key and the login password unseal through the DA-exempt key: \
         {unsealed:?}"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, condition 1, on swtpm with fake boot IDs:
/// recovery from a keyring envelope under the original key while the
/// record says no envelope has been under it since a start in boot A.
/// bob's GNOME keyring token, sealed under the original key before
/// irlumed persisted the DA-exempt key, comes back (the test writes its
/// bytes to its path) after that start marked the key unused. The first
/// start in this boot counts it as in use, clears the mark, and asks for
/// no proof and no eviction; doctor says envelopes wait, and names it.
/// At bob's login after that start, the token's move runs with the state
/// directory refusing the read its directory sync needs: the record
/// write lands and reports an error, so the move stops with its entry
/// recorded with this boot and the token still under the original key,
/// and the login returns the error. This is the recorded state on a real
/// TPM and real files, not a process kill or a power loss: nothing is
/// lost or rolled back, and the state directory's fsync(2) never runs
/// during that move. A restart in this boot and the first start in a
/// later boot each count the token as in use, leave the record as the
/// stopped login wrote it, the entry included, and ask for no proof and
/// no eviction. bob's next login moves the token onto the DA-exempt key,
/// replacing the entry and removing it once the write is durable. The
/// start in the boot after that later boot marks the key unused and,
/// having marked it in its own boot, retires nothing. Each start is
/// irlumed's storage-key steps in its order, without its IR
/// compatibility sweep ([`start_in`]). A login is
/// `keyring::reseal_password`, called here without irlumed's checks
/// before it. The token keeps its kind, uid and recovery wrap, which
/// opens under bob's password, and unseals; alice's template key and
/// login password unseal.
///
/// Fails, with a message, where the process opens a directory without
/// read permission (root, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH): a pass
/// there would say these states were built when they were not.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_keyring_token_under_the_original_key_counts_as_in_use_until_a_login_moves_it() {
    use crate::envelope::SecretKind;
    use crate::keyring::{envelope_path, reseal_password, unseal_password, Reseal};
    use crate::storage_key::Census;
    use irlume_common::tpm_readiness::{
        EnvelopeKind, OriginalKey, OriginalKeyEnvelope, OriginalKeyEnvelopes, RetirementWait,
    };
    use serde_json::json;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("token-under-original");
    let _prediction = PredictionFixture::new();
    let state_dir = irlume_common::state_dir();
    // Before any TPM work, so a failure here leaves the swtpm as it was.
    require_read_permission_to_bind(&state_dir);
    // The login's move records this boot's ID; the first start and the
    // restart are in this boot.
    let boot = irlume_common::boot_id().expect("this boot's ID");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4175);
    let _bob = crate::account::remember("bob", 4176);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    // bob's token, sealed under the original key and held back: on disk
    // now, it would keep boot A's start from marking the key unused.
    let token = b"bob-gnome-keyring-token-for-tests";
    let mut armed = seal_with_pcrs(token, &[7]).expect("seal the token");
    armed.secret = SecretKind::GnomeKeyringToken;
    armed.password_wrap = Some(crate::recovery::wrap(b"bob-password", token).expect("wrap"));
    armed.uid = Some(4176);
    let older = serde_json::to_vec_pretty(&armed).expect("the token's envelope");
    let bob_path = envelope_path("bob");

    let due = retirement_due(b"alice-password");
    let marked = record_value();
    // An older copy of bob's token comes back under the original key.
    let older_written = armed.save(&bob_path);
    let came_back = SealedEnvelope::load(&bob_path)
        .ok()
        .map(|env| env.parent.is_none());
    // The first start in this boot.
    let first = start_in(&boot, &["alice"]);
    let reported = storage_key::report();
    // bob's login, as a login's reseal makes it.
    let stopped_login = {
        let _unreadable = crate::testenv::WithoutReadPermission::set(&state_dir);
        reseal_password("bob", b"bob-password", None)
    };
    let bob_kept = std::fs::read(&bob_path).is_ok_and(|bytes| bytes == older);
    let left = record_value();
    // A restart in this boot, and the first start in a later boot.
    let restart = start_in(&boot, &["alice"]);
    let later = start_in(BOOT_B, &["alice"]);
    // bob's next login, and the start in the boot after.
    let login = reseal_password("bob", b"bob-password", None);
    let after_login = record_value();
    let after_that = start_in(BOOT_C, &["alice"]);
    let token_env = SealedEnvelope::load(&bob_path);
    // Compared here, so that no assertion prints a secret.
    let token_opens = unseal_password("bob").map(|unsealed| unsealed.as_slice() == token);
    let unsealed = (
        crate::template_key::load_key("alice")
            .map(|unsealed| unsealed.as_slice() == key.as_slice()),
        unseal_password("alice").map(|unsealed| unsealed.as_slice() == b"alice-password"),
    );
    let before_cleanup = handles();

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    due.check(PREFERRED);
    // The state before the first start.
    assert_eq!(
        (&marked["version"], &marked["unused_since"]),
        (&json!(1), &json!(BOOT_A)),
        "boot A's record marks the original key unused in boot A: {marked}"
    );
    assert_eq!(
        marked["original"]["matched"],
        json!(true),
        "boot A's record keeps the original key as matching: {marked}"
    );
    assert!(
        older_written.is_ok() && came_back == Some(true),
        "bob's older token is in place, under the original key"
    );
    let unmarked = with_field(&marked, "unused_since", serde_json::Value::Null);
    // The first start in this boot.
    let first = first.present(PREFERRED, &[None]);
    assert_eq!(first.census, Census::InUse, "the token counts as in use");
    assert_eq!(
        (first.retirement, first.calls),
        (None, (0, 0)),
        "nothing is retired, no proof and no eviction"
    );
    assert_eq!(
        first.saves,
        [unmarked.clone()],
        "the census clears the mark"
    );
    assert_eq!(first.record, unmarked, "the record without the mark");
    let reported = reported.expect("the report");
    assert_eq!(
        reported.handle,
        Some(PREFERRED),
        "doctor finds the DA-exempt key at its handle"
    );
    let wait = match reported.original_key {
        Some(OriginalKey::Waiting { handle, wait, .. }) if handle == original => Some(wait),
        _ => None,
    };
    assert_eq!(
        wait,
        Some(RetirementWait::Envelopes),
        "doctor says envelopes wait"
    );
    assert_eq!(
        reported.on_original_key,
        Some(OriginalKeyEnvelopes {
            named: vec![OriginalKeyEnvelope {
                user: "bob".into(),
                kind: EnvelopeKind::KeyringSecret,
            }],
            total: 1,
        }),
        "doctor names bob's token"
    );
    // bob's login.
    let refused = stopped_login.expect_err("a record write that is not durable stops the move");
    assert!(
        matches!(&refused, Error::Io(message) if message.contains("os error 13")),
        "{refused}"
    );
    assert!(bob_kept, "bob's envelope keeps its bytes");
    let entry = json!({ "user": "bob", "kind": "keyring_secret", "boot_id": boot });
    assert_eq!(
        left,
        with_field(&unmarked, "moves", json!([entry])),
        "the move is recorded with this boot, and nothing else changed"
    );
    // A restart in this boot, and the first start in a later boot.
    for (name, start) in [
        ("a restart in this boot", restart),
        ("the first start in boot B", later),
    ] {
        let start = start.present(PREFERRED, &[None]);
        assert_eq!(
            start.census,
            Census::InUse,
            "{name}: the token counts as in use"
        );
        assert_eq!(
            (start.retirement, start.calls),
            (None, (0, 0)),
            "{name}: nothing is retired, no proof and no eviction"
        );
        assert_eq!(
            start.saves,
            Vec::<serde_json::Value>::new(),
            "{name}: the census writes no record"
        );
        assert_eq!(
            start.record, left,
            "{name}: the entry stays while the token is under the original key"
        );
    }
    // bob's next login.
    assert_eq!(
        login.expect("the login's reseal"),
        Reseal::MovedToDaExemptKey,
        "the login moves the token"
    );
    assert_eq!(
        after_login, unmarked,
        "the move replaces the entry and removes it once its write is durable"
    );
    // The start in boot C.
    let marked_in_c = with_field(&unmarked, "unused_since", json!(BOOT_C));
    let after_that = after_that.present(PREFERRED, &[None]);
    assert_eq!(
        after_that.census,
        Census::Unused {
            since: BOOT_C.into()
        },
        "the start in boot C marks boot C"
    );
    assert_eq!(
        (after_that.retirement, after_that.calls),
        (None, (0, 0)),
        "marked in this boot"
    );
    assert_eq!(
        after_that.saves,
        [marked_in_c.clone()],
        "the census writes the mark of boot C"
    );
    assert_eq!(
        after_that.record, marked_in_c,
        "the record the census wrote"
    );
    // bob's token after its move.
    let token_env = token_env.expect("bob's envelope");
    assert_eq!(
        token_env.parent.map(|parent| parent.handle),
        Some(PREFERRED),
        "bob's token is under the DA-exempt key"
    );
    assert_eq!(
        token_env.secret,
        SecretKind::GnomeKeyringToken,
        "the token keeps its kind"
    );
    assert_eq!(token_env.uid, Some(4176), "the token keeps its uid");
    assert!(
        token_env.password_wrap.as_ref().is_some_and(|wrap| {
            crate::recovery::unwrap(b"bob-password", wrap)
                .is_ok_and(|unwrapped| unwrapped.as_slice() == token)
        }),
        "the token's wrap opens under bob's password to the token"
    );
    assert!(
        matches!(token_opens, Ok(true)),
        "the token unseals: {token_opens:?}"
    );
    assert!(
        matches!(unsealed, (Ok(true), Ok(true))),
        "the template key and the login password unseal: {unsealed:?}"
    );
    assert!(
        before_cleanup.contains(&original) && before_cleanup.contains(&PREFERRED),
        "the original key and the DA-exempt key are both still persisted: \
         {before_cleanup:x?}"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment (#1073 item 2), on swtpm: a recorded
/// DA-exempt key with the ROCA fingerprint (a key with the DA-exempt
/// template's shape and another modulus, which the test names weak,
/// since no TPM it reaches generates one), with today's derivation clean,
/// is replaced at the next start by that derivation at the next free
/// handle. The template key sealed under the weak key moves onto the new
/// one at irlumed's start, keeping its key; a keyring password under the
/// weak key whose recorded handle another stack took is released through
/// the superseded key, found by name, and moves at the next login's
/// reseal; new seals go under the new key; the weak key stays persisted,
/// never evicted, and a lockout spares irlume through both. doctor's
/// per-key report lists the weak key with the envelopes still naming it,
/// and as unused across boots once they moved and a start in an earlier
/// boot found none. A second start replaces nothing. With the TPM
/// full, the replacement is refused and recorded, and the weak key stays
/// the parent of new seals.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_weak_da_exempt_key_is_replaced_and_its_envelopes_move() {
    use crate::storage_key::{ensure_at_start_reporting, Outcome};
    use irlume_common::tpm_readiness::RefusalReason;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("replace-weak-key");
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let before = handles();
    assert!(
        !before.contains(&PREFERRED) && !before.contains(&(PREFERRED + 1)),
        "the handles this test uses are taken: {before:x?}"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    let record = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&record_path).expect("record")).expect("json")
    };
    let record_weak = |name: &[u8]| {
        let json = serde_json::json!({
            "version": 1,
            "persisted": {"handle": PREFERRED, "name": storage_key::hex(name)},
        });
        std::fs::write(&record_path, json.to_string()).expect("the record");
    };
    let parent = |path: &std::path::Path| {
        SealedEnvelope::load(path)
            .ok()
            .and_then(|env| env.parent)
            .map(|parent| parent.name)
    };

    persist_child_at(da_exempt_srk_template().expect("template"), PREFERRED);
    let weak = name_at_handle(PREFERRED).expect("the weak key");
    WEAK_NAMES.with(|names| names.borrow_mut().push(weak.clone()));
    record_weak(&weak);
    let _alice = crate::account::remember("alice", 4180);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    let alice = crate::template_key::key_path("alice");
    let sealed_under = parent(&alice);
    // A keyring password under the weak key whose recorded handle another
    // stack took: it loads by name, and a keyring envelope is not
    // repointed at start.
    crate::keyring::seal_password("alice", b"alice-password").expect("arm the password");
    let keyring = crate::keyring::envelope_path("alice");
    let mut stale: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keyring).expect("envelope")).expect("json");
    stale["parent"]["handle"] = serde_json::json!(0x8101_0020_u32);
    std::fs::write(&keyring, serde_json::to_vec(&stale).unwrap()).expect("stale handle");
    let before_replacement = crate::keyring::unseal_password("alice");

    let replaced = ensure_at_start_reporting();
    let after_replacement = record();
    // doctor's per-key report before the envelopes move.
    let keys_before = crate::storage_key::storage_keys(storage_key_check().ok());
    let moved = crate::template_key::move_to_stronger_policy("alice");
    let moved_under = parent(&alice);
    // Credential release before the login's reseal, through the
    // superseded key found by name; then the reseal moves it.
    let released = crate::keyring::unseal_password("alice");
    let login = crate::keyring::reseal_password("alice", b"alice-password", None);
    let keyring_under = parent(&keyring);
    // A same-named copy of the new key, persisted with an authorization
    // value irlume does not hold, at the keyring envelope's own handle:
    // the load goes through the handle the record keeps for the key.
    const COPY: u32 = 0x8101_0012;
    {
        let mut ctx = open_context().expect("context");
        let auth = Auth::try_from(b"someone else's".to_vec()).expect("auth");
        let primary = ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(
                    Hierarchy::Owner,
                    da_exempt_srk_template().expect("the template"),
                    Some(auth),
                    None,
                    None,
                    None,
                )
            })
            .expect("the copy");
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                primary.key_handle.into(),
                Persistent::Persistent(PersistentTpmHandle::new(COPY).expect("handle")),
            )
        })
        .expect("persist the copy");
        let _ = ctx.flush_context(primary.key_handle.into());
    }
    let mut shadowed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keyring).expect("envelope")).expect("json");
    shadowed["parent"]["handle"] = serde_json::json!(COPY);
    std::fs::write(&keyring, serde_json::to_vec(&shadowed).unwrap()).expect("shadowed");
    let through_record = crate::keyring::unseal_password("alice");
    evict_fixture_at(COPY);
    // A start in an earlier (fake) boot finds no envelope naming the weak
    // key: the report then offers it for the manual path.
    const EARLIER_BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";
    let settled = crate::storage_key::settle_at_start_in(Some(EARLIER_BOOT), false);
    let keys_after = crate::storage_key::storage_keys(storage_key_check().ok());
    // An envelope that cannot be read may name the weak key: not unused.
    std::fs::write(crate::keyring::envelope_path("mallory"), b"not an envelope")
        .expect("an unreadable envelope");
    let keys_unreadable = crate::storage_key::storage_keys(storage_key_check().ok());
    // It would also keep doctor's lockout warning, which is checked next.
    std::fs::remove_file(crate::keyring::envelope_path("mallory"))
        .expect("the unreadable envelope is removed");
    let template_key = crate::template_key::load_key("alice");
    let new_seal = seal_with_pcrs(b"a seal after the replacement", &[7]).map(|env| env.parent);
    let spared = lockout_state().map(|l| l.storage_key_no_da);
    let again = ensure_at_start_reporting();
    let weak_stays = name_at_handle(PREFERRED) == Some(weak.clone());

    // The replacement refused for lack of room: the weak key stays.
    let new_key_removed = evict_da_exempt_srks();
    record_weak(&weak);
    let filled = fill_persistent_capacity();
    let full = ensure_at_start_reporting();
    let after_refusal = record();
    let seal_while_refused =
        seal_with_pcrs(b"a seal while the replacement is refused", &[7]).map(|env| env.parent);
    for handle in &filled {
        evict_fixture_at(*handle);
    }

    WEAK_NAMES.with(|names| names.borrow_mut().clear());
    evict_fixture_at(PREFERRED);
    let leftover = evict_da_exempt_srks();
    let after = handles();
    drop(dirs);

    let weak_hex = storage_key::hex(&weak);
    assert_eq!(
        sealed_under.as_deref(),
        Some(weak_hex.as_str()),
        "sealed under the weak key"
    );
    let (outcome, derived) = replaced.expect("the step");
    assert_eq!(
        outcome,
        Some(Outcome::Replaced {
            handle: PREFERRED + 1,
            from: PREFERRED
        })
    );
    assert!(derived, "the replacement derived a key");
    assert_eq!(
        after_replacement["superseded"][0]["name"],
        serde_json::json!(weak_hex)
    );
    assert_eq!(
        after_replacement["persisted"]["handle"],
        serde_json::json!(PREFERRED + 1)
    );
    let new_hex = after_replacement["persisted"]["name"]
        .as_str()
        .expect("the new key")
        .to_owned();
    assert_eq!(moved.expect("the move"), Some(MoveGain::DaExemptKey));
    assert_eq!(moved_under.as_deref(), Some(new_hex.as_str()));
    {
        use irlume_common::tpm_readiness::{StorageKeyCheck, StorageKeyRole};
        let keys_before = keys_before.expect("the per-key report");
        let role = |keys: &[irlume_common::tpm_readiness::StorageKeyEntry], role| {
            keys.iter().find(|entry| entry.role == role).cloned()
        };
        assert!(role(&keys_before, StorageKeyRole::Original).is_some());
        let current = role(&keys_before, StorageKeyRole::DaExempt).expect("the new key");
        assert_eq!(
            (current.handle, current.check),
            (PREFERRED + 1, StorageKeyCheck::Clean)
        );
        let weak_before = role(&keys_before, StorageKeyRole::Superseded).expect("the weak key");
        assert_eq!(weak_before.handle, PREFERRED);
        assert!(matches!(
            weak_before.check,
            StorageKeyCheck::RocaFingerprint {
                handle: PREFERRED,
                ..
            }
        ));
        assert_eq!(
            weak_before
                .envelopes
                .as_ref()
                .map(|envelopes| envelopes.total),
            Some(2),
            "the template key and the keyring password still name it"
        );
        assert!(!weak_before.unused_across_boots);
        assert!(settled.is_ok());
        let keys_after = keys_after.expect("the per-key report");
        let weak_after = role(&keys_after, StorageKeyRole::Superseded).expect("the weak key");
        assert_eq!(
            weak_after
                .envelopes
                .as_ref()
                .map(|envelopes| envelopes.total),
            Some(0)
        );
        assert!(
            weak_after.unused_across_boots,
            "unused since a start in an earlier boot"
        );
        let keys_unreadable = keys_unreadable.expect("the per-key report");
        let weak_unreadable =
            role(&keys_unreadable, StorageKeyRole::Superseded).expect("the weak key");
        assert!(
            !weak_unreadable.unused_across_boots,
            "an unreadable envelope may still name it"
        );
    }
    assert_eq!(
        before_replacement.expect("unseal by name").as_slice(),
        b"alice-password"
    );
    assert_eq!(
        released.expect("the superseded key by name").as_slice(),
        b"alice-password"
    );
    assert_eq!(
        login.expect("the reseal"),
        crate::keyring::Reseal::MovedToDaExemptKey
    );
    assert_eq!(keyring_under.as_deref(), Some(new_hex.as_str()));
    assert_eq!(
        through_record
            .expect("the recorded handle first")
            .as_slice(),
        b"alice-password",
        "a same-named copy irlume cannot use at the envelope's handle does not shadow it"
    );
    assert_eq!(template_key.expect("the key").as_slice(), key.as_slice());
    assert_eq!(
        new_seal.expect("a seal").map(|p| p.name).as_deref(),
        Some(new_hex.as_str()),
        "new seals go under the new key"
    );
    assert!(spared.expect("lockout state"), "a lockout spares irlume");
    assert!(
        matches!(again.expect("the step").0, Some(Outcome::Present { handle }) if handle == PREFERRED + 1),
        "a second start replaces nothing"
    );
    assert!(weak_stays, "the weak key is not evicted");
    assert_eq!(new_key_removed.expect("evict"), vec![PREFERRED + 1]);
    assert!(!filled.is_empty(), "the TPM had room before it was filled");
    assert!(
        matches!(
            full.expect("the step").0,
            Some(Outcome::ReplacementRefused { from: PREFERRED, ref refusal })
                if refusal.reason == RefusalReason::NoSpace
        ),
        "refused for lack of room"
    );
    assert_eq!(
        after_refusal["persisted"]["name"],
        serde_json::json!(weak_hex)
    );
    assert!(after_refusal["replacement_refused"]["boot_id"].is_string());
    assert_eq!(
        seal_while_refused
            .expect("a seal")
            .map(|p| p.name)
            .as_deref(),
        Some(weak_hex.as_str()),
        "the weak key stays the parent of new seals"
    );
    assert_eq!(leftover.expect("evict"), Vec::<u32>::new());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034 §3.3 acceptance on swtpm, recovery by name: a template key
/// and a keyring secret record the DA-exempt key at 0x81010003; the key
/// leaves that handle and another stack's key takes it. irlumed's start
/// persists the key again by the section 3.2 rule (at 0x81010004, the
/// next free handle). The template key then records that handle and
/// opens through it with irlumed's record gone, where its old handle no
/// longer opens it. The keyring envelope is not rewritten at start (its
/// writers are ordered only by irlumed's worker) and opens through
/// irlumed's record of the key. A second start finds nothing to do; with
/// the key gone too, both are reported missing.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_an_envelope_whose_handle_another_stack_took_is_recovered_by_name() {
    use crate::storage_key::{RepointOutcome, Repointed};
    use irlume_common::tpm_readiness::EnvelopeKind;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("repoint");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    // The first seal persists the original key when no earlier test did,
    // so the handles are taken after it.
    let original = seal_with_pcrs(b"on the original key", &[]).expect("seal");
    let before = handles();
    assert!(
        !before.contains(&PREFERRED) && !before.contains(&(PREFERRED + 1)),
        "the handles this test uses are taken: {before:x?}"
    );
    dirs.store("alice", &original);
    let first = crate::storage_key::ensure_at_start();
    let template_path = crate::template_key::key_path("alice");
    let template = seal_with_pcrs(b"a template key", &[]).expect("seal");
    template
        .save(&template_path)
        .expect("save the template key");
    let keyring = seal_with_pcrs(b"a keyring secret", &[]).expect("seal");
    dirs.store("alice", &keyring);
    let keyring_path = crate::keyring::envelope_path("alice");
    let keyring_bytes = std::fs::read(&keyring_path).expect("the keyring envelope");

    let left = evict_da_exempt_srks();
    persist_child_at(srk_template().expect("template"), PREFERRED);
    let again = crate::storage_key::ensure_at_start();
    let repointed = crate::storage_key::repoint_at_start();
    let recorded = SealedEnvelope::load(&template_path);
    let keyring_kept = std::fs::read(&keyring_path).ok() == Some(keyring_bytes);
    let keyring_open = unseal(&keyring);
    std::fs::remove_file(format!("{}/tpm-storage-key", dirs.dir)).expect("drop the record");
    let opened = recorded.as_ref().ok().map(unseal);
    let stale = unseal(&template);
    let nothing = crate::storage_key::repoint_at_start();
    let gone = evict_da_exempt_srks();
    let missing = crate::storage_key::repoint_at_start();
    evict_fixture_at(PREFERRED);
    let after = handles();
    drop(dirs);

    assert_eq!(
        first.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED })
    );
    assert_eq!(template.parent.as_ref().map(|p| p.handle), Some(PREFERRED));
    assert_eq!(left.expect("evict"), vec![PREFERRED]);
    assert_eq!(
        again.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted {
            handle: PREFERRED + 1
        })
    );
    let entry = |kind, from, outcome| Repointed {
        user: "alice".into(),
        kind,
        from,
        outcome,
    };
    assert_eq!(
        repointed.expect("recovery by name"),
        [entry(
            EnvelopeKind::TemplateKey,
            PREFERRED,
            RepointOutcome::Moved(PREFERRED + 1)
        )]
    );
    let recorded = recorded.expect("the template key");
    assert_eq!(
        recorded.parent.as_ref().map(|p| (p.handle, &p.name)),
        template.parent.as_ref().map(|p| (PREFERRED + 1, &p.name)),
        "the handle changes and the name stays"
    );
    assert_eq!(
        opened
            .expect("parsed")
            .expect("it opens by its own handle")
            .as_slice(),
        b"a template key"
    );
    assert!(stale.is_err(), "the old handle holds another stack's key");
    assert!(keyring_kept, "a keyring envelope is not rewritten at start");
    assert_eq!(
        keyring_open
            .expect("it opens through irlumed's record")
            .as_slice(),
        b"a keyring secret"
    );
    assert_eq!(nothing.expect("the next start"), []);
    assert_eq!(gone.expect("evict"), vec![PREFERRED + 1]);
    assert_eq!(
        missing.expect("the step"),
        [
            entry(
                EnvelopeKind::TemplateKey,
                PREFERRED + 1,
                RepointOutcome::Missing
            ),
            entry(
                EnvelopeKind::KeyringSecret,
                PREFERRED,
                RepointOutcome::Missing
            ),
        ]
    );
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034 §3.4 on swtpm: irlumed's start records the original key's
/// TPM name once today's derivation of the original template gives that
/// key, at a start that derived nothing else. A start with no envelope
/// records it too, since the key can outlive the last envelope, and
/// persists no DA-exempt key; the start that persists the DA-exempt key
/// leaves the check to the next one.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_the_original_key_name_is_recorded_at_a_start_that_derives_nothing_else() {
    use crate::storage_key::KeyTpm as _;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("original-record");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    // The first seal persists the original key when no earlier test did,
    // so the handles are taken after it.
    let original = seal_with_pcrs(b"on the original key", &[]).expect("seal");
    let before = handles();
    assert!(
        !before.contains(&PREFERRED),
        "the handle this test uses is taken: {before:x?}"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    let record = || {
        let bytes = std::fs::read(&record_path).expect("record");
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("record json")
    };
    let no_envelope = crate::storage_key::ensure_at_start();
    let without_envelopes = record();
    let after_no_envelope = handles();
    dirs.store("alice", &original);
    std::fs::remove_file(&record_path).expect("drop the record");
    let first = crate::storage_key::ensure_at_start();
    let after_first = record();
    let second = crate::storage_key::ensure_at_start();
    let after_second = record();
    let name = DaExemptKeyTpm::open()
        .and_then(|mut tpm| tpm.name_at(PERSISTENT_SRK_HANDLE))
        .map(|name| name.map(|name| crate::storage_key::hex(&name)));
    let removed = evict_da_exempt_srks();
    let after = handles();
    drop(dirs);

    let name = name.expect("read").expect("the original key");
    let recorded = serde_json::json!({
        "handle": PERSISTENT_SRK_HANDLE, "name": name, "matched": true
    });
    assert_eq!(no_envelope.expect("the step"), None);
    assert_eq!(
        without_envelopes["original"], recorded,
        "{without_envelopes}"
    );
    assert_eq!(
        after_no_envelope, before,
        "no DA-exempt key without an envelope"
    );
    assert_eq!(
        first.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED })
    );
    assert!(
        after_first.get("original").is_none(),
        "the start that derived the DA-exempt key leaves it: {after_first}"
    );
    assert_eq!(
        second.expect("the step"),
        Some(crate::storage_key::Outcome::Present { handle: PREFERRED })
    );
    assert_eq!(after_second["original"], recorded);
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034 acceptance, in a swtpm of its own (the lockout lasts 1000 s
/// on a fresh swtpm, so the shared lane never runs it): with the TPM in
/// dictionary-attack lockout, a seal and an unseal under the DA-exempt key
/// succeed, and an envelope under the original key does not load. A
/// template key and a keyring secret moved at their move points onto the
/// DA-exempt key unseal in lockout, and a template key still on the
/// original key cannot move while it lasts. The moves run before the
/// lockout: irlume never ends one (ADR-0034 §2, the source scan in
/// `tests/no_dictionary_attack_commands.rs`) and a fresh swtpm's lasts
/// 1000 s, and nothing in a move depends on an earlier lockout.
#[test]
#[ignore = "needs a swtpm of its own (IRLUME_TEST_OWN_SWTPM=1 with \
            scripts/with-swtpm.sh); CI runs it so"]
fn tpm_the_da_exempt_key_keeps_irlume_working_through_a_lockout() {
    require_swtpm();
    assert_eq!(
        std::env::var("IRLUME_TEST_OWN_SWTPM").as_deref(),
        Ok("1"),
        "this test puts the TPM in lockout: give it a swtpm of its own"
    );
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("lockout");
    // IRLUME_PCRS=7 and no prediction file: the literal PCR 7 seal, so a
    // move changes only the storage key.
    let _prediction = PredictionFixture::new();
    let _alice = crate::account::remember("alice", 4160);
    let _carol = crate::account::remember("carol", 4161);
    let _dave = crate::account::remember("dave", 4162);
    let old = seal_with_pcrs(b"on the original key", &[7]).expect("seal");
    dirs.store("alice", &old);
    let template_key = crate::crypto::generate_key();
    crate::template_key::reseal_key("carol", &template_key).expect("seal a template key");
    crate::template_key::reseal_key("dave", &crate::crypto::generate_key())
        .expect("seal a template key");
    let dave = crate::template_key::key_path("dave");
    let persisted = crate::storage_key::ensure_at_start().expect("the step");
    let new = seal_with_pcrs(b"on the DA-exempt key", &[]).expect("seal");
    let template_move = crate::template_key::move_to_stronger_policy("carol");
    let keyring_move = crate::keyring::reseal_password("alice", b"on the original key", None);
    let (handle, name) = crate::storage_key::recorded_key().expect("recorded");
    let mut ctx = open_context().expect("context");
    let key = da_exempt_key_at(&mut ctx, handle, &name, true)
        .expect("probe")
        .expect("the DA-exempt key");
    fail_until_lockout(&mut ctx, key);
    drop(ctx);

    let state = lockout_state().expect("lockout state");
    let opened = unseal(&new);
    let during = seal_with_pcrs(b"sealed in lockout", &[]);
    let during_opened = during.as_ref().ok().map(unseal);
    let blocked = unseal(&old);
    let template_opened = crate::template_key::load_key("carol");
    let keyring_opened = crate::keyring::unseal_password("alice");
    let dave_before = std::fs::read(&dave).expect("the template key");
    let stuck = crate::template_key::move_to_stronger_policy("dave");
    let stuck_unchanged = std::fs::read(&dave).expect("the template key") == dave_before;
    drop(dirs);

    assert!(matches!(
        persisted,
        Some(crate::storage_key::Outcome::Persisted { .. })
    ));
    assert!(state.in_lockout, "the TPM is in lockout");
    assert_eq!(
        opened.expect("unseal under the new key").as_slice(),
        b"on the DA-exempt key"
    );
    assert!(during.expect("seal in lockout").parent.is_some());
    assert_eq!(
        during_opened
            .expect("sealed")
            .expect("unseal in lockout")
            .as_slice(),
        b"sealed in lockout"
    );
    assert!(blocked.is_err(), "the original key is blocked in lockout");
    assert_eq!(
        template_move.expect("the startup move"),
        Some(MoveGain::DaExemptKey)
    );
    assert_eq!(
        keyring_move.expect("the reseal"),
        crate::keyring::Reseal::MovedToDaExemptKey
    );
    assert_eq!(
        template_opened
            .expect("the moved template key in lockout")
            .as_slice(),
        template_key.as_slice()
    );
    assert_eq!(
        keyring_opened
            .expect("the moved keyring secret in lockout")
            .as_slice(),
        b"on the original key"
    );
    assert!(
        stuck.is_err() && stuck_unchanged,
        "a key on the original key cannot move in lockout"
    );
}

/// While another key holds irlume's SRK handle, seals use a transient
/// SRK, and a read-only unseal must too: a transient SRK persists
/// nothing. The foreign key stays. Once the handle is free a read-only
/// unseal derives the same SRK transiently, opens the envelope, and
/// persists nothing at the handle.
#[test]
#[ignore = "requires a TPM: real /dev/tpmrm0 (root), or swtpm via IRLUME_TCTI (CI does this)"]
fn a_read_only_unseal_uses_a_transient_srk_while_another_key_holds_the_handle() {
    let secret = b"irlume-read-only-foreign-handle";
    let template = policy_bound_srk_template();
    assert!(
        !is_irlume_srk(&template).expect("identity check"),
        "precondition: irlume must not take the fixture for its SRK"
    );
    plant_foreign_key_at_srk_handle(template);
    let sealed = seal_with_pcrs(secret, &[7]);
    let unsealed = sealed.as_ref().ok().map(unseal_read_only);
    let occupant = evict_persistent_srk();
    remove_foreign_key_at_srk_handle();

    let env = sealed.expect("seal under a transient SRK");
    let got = unsealed
        .expect("sealed")
        .expect("a read-only unseal under a transient SRK");
    assert_eq!(&*got, secret);
    assert_eq!(
        occupant.expect("handle probe"),
        SrkEviction::Foreign,
        "the foreign key stays at the handle"
    );

    // With the handle free, a read-only unseal derives the SRK
    // transiently instead of persisting it.
    assert_eq!(
        &*unseal_read_only(&env).expect("a read-only unseal once the handle is free"),
        secret
    );
    assert_eq!(
        evict_persistent_srk().expect("post-unseal probe"),
        SrkEviction::Absent
    );
}

/// A Tier 1 envelope an earlier release wrote must keep unsealing, so its
/// next verified reseal can move it, while the ladder itself never lands
/// on the signed policy even where the boot chain publishes one.
#[test]
#[ignore = "requires a real TPM + fresh systemd signed-PCR artifacts (UKI/systemd-boot); covers Tier-1 PolicyAuthorize"]
fn seal_unseal_signed_pcr_roundtrip_real_hardware() {
    let secret = b"irlume-keyring-secret-roundtrip!";
    let env = seal_authorized(secret).expect("signed-PCR seal");
    let got = unseal(&env).expect("unseal the signed-PCR envelope");
    assert_eq!(&*got, secret, "signed-PCR round-trip must match");
    let ladder = seal(secret).expect("ladder seal on signed-PCR hardware");
    assert!(
        !matches!(ladder.policy, PolicyKind::Authorized { .. }),
        "the ladder must bind PCR 7 or pcrlock, not PCR 11 alone"
    );
    assert_eq!(&*unseal(&ladder).expect("unseal the ladder seal"), secret);
}

/// #1077: a prediction referencing an unsupported DRTM PCR (17 to 22, which
/// `pcr_slot` refuses, even beside firmware PCR 7) cannot seal and must not
/// report as usable from `PcrlockJson::binding()`, `pcrlock_for_sealing()`,
/// or `pcrlock_seals_here()`. Decided from the file before any TPM is opened.
#[test]
fn a_pcrlock_prediction_no_session_can_replay_does_not_seal() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("pcrlock-unreplayable"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let json = dir.join("pcrlock.json");
    let value = "ab".repeat(32);
    let previous = std::env::var_os("IRLUME_PCRLOCK_JSON");
    std::env::set_var("IRLUME_PCRLOCK_JSON", &json);

    let outcome = std::panic::catch_unwind(|| {
        for drtm_pcr in 17u32..=22 {
            std::fs::write(
                &json,
                format!(
                    r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{value}"]}},{{"pcr":{drtm_pcr},"values":["{value}"]}}],"nvIndex":27981881}}"#
                ),
            )
            .unwrap();
            let (usable, opened_for_sealing) = contexts_opened_during(pcrlock_for_sealing);
            let (seals, opened_seals_here) = contexts_opened_during(pcrlock_seals_here);
            assert_eq!(opened_for_sealing, 0, "PCR {drtm_pcr}");
            assert_eq!(opened_seals_here, 0, "PCR {drtm_pcr}");
            assert!(
                usable.is_none(),
                "unsupported DRTM PCR {drtm_pcr} must not report as usable for sealing"
            );
            assert!(
                !seals.expect("decided without a TPM"),
                "unsupported DRTM PCR {drtm_pcr} must not report pcrlock_seals_here"
            );
        }
    });

    match previous {
        Some(value) => std::env::set_var("IRLUME_PCRLOCK_JSON", value),
        None => std::env::remove_var("IRLUME_PCRLOCK_JSON"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// `unseal_pcrlock()` must verify `pcrlock.json`'s `nvIndex` and reconstruct
/// the super-PCR policy before opening a TPM context, so stale or malformed
/// policy files return a clear `Error::Policy` without touching the TPM.
#[test]
fn unseal_pcrlock_checks_nv_index_and_super_pcr_before_opening_tpm() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("unseal-pcrlock-precheck"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let json = dir.join("pcrlock.json");
    let previous = std::env::var_os("IRLUME_PCRLOCK_JSON");
    std::env::set_var("IRLUME_PCRLOCK_JSON", &json);

    let env = SealedEnvelope {
        version: crate::envelope::CURRENT_VERSION,
        policy: PolicyKind::PcrlockNv {
            nv_index: 0x0180_0001,
        },
        secret: crate::envelope::SecretKind::LoginPassword,
        pcrs: vec![7],
        public: Vec::new(),
        private: Vec::new(),
        pcr_values: Vec::new(),
        password_wrap: None,
        uid: None,
        parent: None,
    };

    let outcome = std::panic::catch_unwind(|| {
        let val = "ab".repeat(32);
        // 1. Mismatched nvIndex in pcrlock.json fails with Error::Policy before open_context().
        std::fs::write(
            &json,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{val}"]}}],"nvIndex":25165826}}"#
            ),
        )
        .unwrap();
        let (res, opened) = contexts_opened_during(|| unseal(&env));
        assert_eq!(opened, 0, "nvIndex mismatch must not open a TPM context");
        match res {
            Err(Error::Policy(msg)) => assert!(
                msg.contains("does not match envelope NV index 0x1800001"),
                "unexpected policy error: {msg}"
            ),
            other => panic!("expected Error::Policy on nvIndex mismatch, got {other:?}"),
        }

        // 2. Matching nvIndex with invalid super-PCR data fails before open_context().
        std::fs::write(
            &json,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{val}"]}},{{"pcr":7,"values":["{val}"]}}],"nvIndex":25165825}}"#
            ),
        )
        .unwrap();
        let (res, opened) = contexts_opened_during(|| unseal(&env));
        assert_eq!(
            opened, 0,
            "super-PCR build failure must not open a TPM context"
        );
        assert!(
            matches!(res, Err(Error::Policy(ref msg)) if msg.contains("more than once")),
            "expected duplicate-PCR Error::Policy before TPM open, got {res:?}"
        );
    });

    match previous {
        Some(value) => std::env::set_var("IRLUME_PCRLOCK_JSON", value),
        None => std::env::remove_var("IRLUME_PCRLOCK_JSON"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// Shared `diagnose_pcrs` dispatch validates envelope version, empty PCR sets,
/// `pcrlock.json` NV index, and `Authorized` SPKI PEM before opening a TPM.
#[test]
fn diagnose_pcrs_validates_policy_inputs_before_opening_tpm() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("diagnose-pcrs-precheck"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let json = dir.join("pcrlock.json");
    let previous = std::env::var_os("IRLUME_PCRLOCK_JSON");
    std::env::set_var("IRLUME_PCRLOCK_JSON", &json);

    let base_env = |policy: PolicyKind, pcrs: Vec<u32>, version: u32| SealedEnvelope {
        version,
        policy,
        secret: crate::envelope::SecretKind::LoginPassword,
        pcrs,
        public: Vec::new(),
        private: Vec::new(),
        pcr_values: Vec::new(),
        password_wrap: None,
        uid: None,
        parent: None,
    };

    let outcome = std::panic::catch_unwind(|| {
        // Unsupported version fails before opening the TPM.
        let bad_ver = base_env(PolicyKind::PcrLiteral, vec![7], 99);
        let (res, opened) = contexts_opened_during(|| diagnose_pcrs(&bad_ver));
        assert_eq!(opened, 0);
        assert!(matches!(res, Err(Error::Protocol(_))));

        // Literal policy with no seal-time PCR values returns empty without opening the TPM.
        let empty_lit = base_env(
            PolicyKind::PcrLiteral,
            vec![7],
            crate::envelope::CURRENT_VERSION,
        );
        let (res, opened) = contexts_opened_during(|| diagnose_pcrs(&empty_lit));
        assert_eq!(opened, 0);
        assert_eq!(res.expect("empty literal"), Vec::<u32>::new());

        // PcrlockNv with mismatched nvIndex fails before opening the TPM.
        let val = "cd".repeat(32);
        std::fs::write(
            &json,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{val}"]}}],"nvIndex":25165826}}"#
            ),
        )
        .unwrap();
        let pcrlock_env = base_env(
            PolicyKind::PcrlockNv {
                nv_index: 0x0180_0001,
            },
            vec![7],
            crate::envelope::CURRENT_VERSION,
        );
        let (res, opened) = contexts_opened_during(|| diagnose_pcrs(&pcrlock_env));
        assert_eq!(opened, 0);
        assert!(matches!(res, Err(Error::Policy(_))));

        // Authorized policy with empty PCR list returns empty without opening the TPM.
        let empty_auth = base_env(
            PolicyKind::Authorized {
                pubkey_pem: "not-a-pem".into(),
                policy_ref: Vec::new(),
            },
            Vec::new(),
            crate::envelope::CURRENT_VERSION,
        );
        let (res, opened) = contexts_opened_during(|| diagnose_pcrs(&empty_auth));
        assert_eq!(opened, 0);
        assert_eq!(res.expect("empty authorized"), Vec::<u32>::new());

        // Authorized policy with non-empty PCR list validates PEM before opening the TPM.
        let bad_auth = base_env(
            PolicyKind::Authorized {
                pubkey_pem: "not-a-pem".into(),
                policy_ref: Vec::new(),
            },
            vec![11],
            crate::envelope::CURRENT_VERSION,
        );
        let (res, opened) = contexts_opened_during(|| diagnose_pcrs(&bad_auth));
        assert_eq!(opened, 0);
        assert!(matches!(res, Err(Error::Policy(_))));
    });

    match previous {
        Some(value) => std::env::set_var("IRLUME_PCRLOCK_JSON", value),
        None => std::env::remove_var("IRLUME_PCRLOCK_JSON"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// `read_pcrlock_json()` reads through `envelope::read_bounded`: a FIFO with
/// no writer fails immediately without blocking, a symlink is not followed,
/// and a file larger than `MAX_PCRLOCK_JSON_BYTES` is refused before parsing.
#[test]
fn read_pcrlock_json_refuses_fifo_symlink_and_oversize_without_blocking() {
    use std::os::unix::ffi::OsStrExt as _;
    use std::time::Duration;

    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("pcrlock-bounded"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let previous = std::env::var_os("IRLUME_PCRLOCK_JSON");

    let outcome = std::panic::catch_unwind(|| {
        let valid = dir.join("valid.json");
        let value = "ab".repeat(32);
        std::fs::write(
            &valid,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{{"pcr":7,"values":["{value}"]}}],"nvIndex":27981881}}"#
            ),
        )
        .unwrap();

        // Symlink to a valid prediction is refused (O_NOFOLLOW).
        let link = dir.join("pcrlock-link.json");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        std::env::set_var("IRLUME_PCRLOCK_JSON", &link);
        match read_pcrlock_json().map(|_| ()) {
            Err(Error::Policy(msg)) => assert!(msg.contains("symbolic link"), "{msg}"),
            other => panic!("expected Policy(symbolic link), got {other:?}"),
        }

        // File above MAX_PCRLOCK_JSON_BYTES is refused without allocating/parsing it.
        let oversize = dir.join("oversize.json");
        let file = std::fs::File::create(&oversize).unwrap();
        file.set_len(MAX_PCRLOCK_JSON_BYTES + 1).unwrap();
        drop(file);
        std::env::set_var("IRLUME_PCRLOCK_JSON", &oversize);
        match read_pcrlock_json().map(|_| ()) {
            Err(Error::Policy(msg)) => assert!(msg.contains("larger than"), "{msg}"),
            other => panic!("expected Policy(larger than), got {other:?}"),
        }

        // FIFO with no writer is refused immediately without blocking.
        let fifo = dir.join("pcrlock.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path live across the call.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        std::env::set_var("IRLUME_PCRLOCK_JSON", &fifo);
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(read_pcrlock_json().map(|_| ()));
        });
        let res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("pcrlock FIFO read must not block");
        handle
            .join()
            .expect("pcrlock reader thread must exit cleanly");
        match res {
            Err(Error::Policy(msg)) => assert!(msg.contains("not a regular file"), "{msg}"),
            other => panic!("expected Policy(not a regular file), got {other:?}"),
        }
    });

    match previous {
        Some(value) => std::env::set_var("IRLUME_PCRLOCK_JSON", value),
        None => std::env::remove_var("IRLUME_PCRLOCK_JSON"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// `unseal_authorized()` must load `tpm2-pcr-signature.json` before calling
/// `open_context()`, so `/dev/tpm0` is never held across filesystem I/O.
#[test]
fn unseal_authorized_loads_signatures_before_opening_tpm() {
    use std::os::unix::ffi::OsStrExt as _;

    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("unseal-auth-preopen"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let previous = std::env::var_os("IRLUME_PCR_SIGNATURE");

    let env: SealedEnvelope = serde_json::from_value(serde_json::json!({
        "version": 1,
        "policy": {"kind": "Authorized", "pubkey_pem": "", "policy_ref": ""},
        "pcrs": [11],
        "public": "",
        "private": ""
    }))
    .expect("authorized envelope fixture");

    let outcome = std::panic::catch_unwind(|| {
        // Absent signature file fails before opening a TPM context.
        std::env::set_var("IRLUME_PCR_SIGNATURE", dir.join("missing.json"));
        let (res, opened) =
            contexts_opened_during(|| unseal_authorized(&env, "", &[], SrkMode::ReadOnly));
        assert_eq!(opened, 0, "TPM must not be opened before signature load");
        assert!(matches!(res, Err(Error::Policy(_))), "got {res:?}");

        // FIFO signature path fails immediately before opening a TPM context.
        let fifo = dir.join("sig.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path live across the call.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        std::env::set_var("IRLUME_PCR_SIGNATURE", &fifo);
        let (res, opened) =
            contexts_opened_during(|| unseal_authorized(&env, "", &[], SrkMode::ReadOnly));
        assert_eq!(opened, 0, "TPM must not be opened before signature load");
        match res {
            Err(Error::Io(msg)) => assert!(msg.contains("not a regular file"), "{msg}"),
            other => panic!("expected Io(not a regular file), got {other:?}"),
        }
    });

    match previous {
        Some(value) => std::env::set_var("IRLUME_PCR_SIGNATURE", value),
        None => std::env::remove_var("IRLUME_PCR_SIGNATURE"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// Only a pcrlock policy covering a firmware-measured PCR is sealed under
/// or counted as an upgrade: one over PCR 15 alone, as a real machine
/// here provisioned, binds less than the literal PCR 7 seal.
#[test]
fn only_a_firmware_binding_pcrlock_policy_is_used_for_sealing() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::path::PathBuf::from(crate::test_tmp_dir("pcrlock-firmware"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let json = dir.join("pcrlock.json");
    let value = "ab".repeat(32);
    std::env::set_var("IRLUME_PCRLOCK_JSON", &json);
    for (pcrs, used) in [
        (&[15][..], false),
        (&[11, 15], false),
        (&[7], true),
        (&[0, 2, 4, 15], true),
    ] {
        let entries: Vec<String> = pcrs
            .iter()
            .map(|pcr| format!(r#"{{"pcr":{pcr},"values":["{value}"]}}"#))
            .collect();
        std::fs::write(
            &json,
            format!(
                r#"{{"pcrBank":"sha256","pcrValues":[{}],"nvIndex":27981881}}"#,
                entries.join(",")
            ),
        )
        .unwrap();
        assert_eq!(pcrlock_provisioned(), Some(27_981_881), "{pcrs:?}");
        assert_eq!(pcrlock_for_sealing().is_some(), used, "{pcrs:?}");
    }
    std::env::remove_var("IRLUME_PCRLOCK_JSON");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reprovisioned_pcrlock_opens_the_upgrade_gate() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let prediction = PredictionFixture::new();
    let old = PredictionFixture::envelope(&[0, 7]);
    prediction.write(&[11, 15]);
    assert!(
        stronger_tier_available_than(&old),
        "current OS-only binding must move to literal PCR 7"
    );
}

#[test]
fn reprovisioned_pcrlock_ranks_both_sides_from_the_same_current_policy() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let prediction = PredictionFixture::new();
    let firmware_record = PredictionFixture::envelope(&[0, 7]);
    let os_record = PredictionFixture::envelope(&[11, 15]);
    let mut literal = PredictionFixture::envelope(&[7]);
    literal.policy = PolicyKind::PcrLiteral;
    for pcrs in [&[7][..], &[0, 7, 15], &[11, 15]] {
        prediction.write(pcrs);
        let firmware = pcrs.contains(&7);
        for old in [&firmware_record, &os_record] {
            assert_eq!(stronger_tier_available_than(old), !firmware);
            assert_eq!(move_gain(&literal, old).is_some(), !firmware);
            assert_eq!(move_gain(old, &literal).is_some(), firmware);
            assert!(move_gain(&firmware_record, old).is_none());
            assert!(move_gain(&os_record, old).is_none());
        }
        assert_eq!(pcrlock_for_sealing().is_some(), firmware);
    }
    // A literal override covering no firmware PCR is not an upgrade from
    // the now OS-only pcrlock binding, and must not start any seal attempt.
    std::env::set_var("IRLUME_PCRS", "11,15");
    literal.pcrs = vec![11, 15];
    assert!(!stronger_tier_available_than(&firmware_record));
    assert!(move_gain(&literal, &firmware_record).is_none());
}

/// ADR-0034 §3.3: a move gains a stronger policy, irlume's DA-exempt
/// storage key under a policy no weaker, or both, and never takes an
/// envelope off that key, even for a stronger policy.
#[test]
fn a_move_gains_the_da_exempt_key_and_never_gives_it_up() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // The record names the key the candidates are under: a move onto
    // another key is none (`an_envelope_on_a_superseded_key_moves_onto_the_recorded_one`).
    let state = crate::test_tmp_dir("move-gain");
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).unwrap();
    let previous = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_STATE_DIR", &state);
    let json = serde_json::json!({
        "version": 1, "persisted": {"handle": 0x8101_0003_u32, "name": "000b00"}
    });
    std::fs::write(format!("{state}/tpm-storage-key"), json.to_string()).unwrap();
    let envelope = |pcrs: &[u32], on_key: bool| {
        let mut env: SealedEnvelope = serde_json::from_value(serde_json::json!({
            "version": 1, "pcrs": pcrs, "public": "", "private": ""
        }))
        .unwrap();
        env.parent = on_key.then(|| ParentKey {
            handle: 0x8101_0003,
            name: "000b00".into(),
        });
        env
    };
    // Literal seals: PCR 7 binds the firmware state, no PCR binds nothing.
    let firmware = |on_key| envelope(&[7], on_key);
    let unbound = |on_key| envelope(&[], on_key);
    let gains = [
        move_gain(&firmware(true), &firmware(false)),
        move_gain(&firmware(true), &unbound(false)),
        move_gain(&firmware(true), &unbound(true)),
        move_gain(&firmware(false), &unbound(false)),
        move_gain(&firmware(true), &firmware(true)),
        move_gain(&firmware(false), &firmware(false)),
        move_gain(&unbound(true), &firmware(false)),
        move_gain(&firmware(false), &unbound(true)),
    ];
    // A candidate under a key the record does not hold.
    let mut elsewhere = firmware(true);
    elsewhere.parent = Some(ParentKey {
        handle: 0x8101_0004,
        name: "000b99".into(),
    });
    let onto_another = [
        move_gain(&elsewhere, &firmware(false)),
        move_gain(&elsewhere, &unbound(true)),
    ];
    match previous {
        Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
    let _ = std::fs::remove_dir_all(&state);

    assert_eq!(gains[0], Some(MoveGain::DaExemptKey));
    assert_eq!(gains[1], Some(MoveGain::Both));
    assert_eq!(gains[2], Some(MoveGain::StrongerPolicy));
    assert_eq!(gains[3], Some(MoveGain::StrongerPolicy));
    assert_eq!(gains[4], None);
    assert_eq!(gains[5], None);
    assert_eq!(
        gains[6], None,
        "a weaker policy is no move, even onto the DA-exempt key"
    );
    assert_eq!(
        gains[7], None,
        "never off the DA-exempt key, even for a stronger policy"
    );
    assert_eq!(
        onto_another,
        [None, None],
        "onto a key the record does not hold, from the original key or for a \
         stronger policy, is no move"
    );
}

/// Being under the original storage key is a reason to move once
/// irlumed recorded the DA-exempt key as persisted (ADR-0034 §3.3), read
/// from the files alone; not for an envelope already on a key, nor for
/// one whose binding is unknown, nor with a record that names no key.
#[test]
fn an_envelope_on_the_original_key_moves_once_the_da_exempt_key_is_recorded() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    // IRLUME_PCRS=7 and no prediction file: nothing stronger than a
    // literal PCR 7 seal is available.
    let prediction = PredictionFixture::new();
    let state = crate::test_tmp_dir("move-available");
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).unwrap();
    let previous = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_STATE_DIR", &state);
    let record = |name: &str| {
        let json = serde_json::json!({
            "version": 1, "persisted": {"handle": 0x8101_0003_u32, "name": name}
        });
        std::fs::write(format!("{state}/tpm-storage-key"), json.to_string()).unwrap();
    };
    let mut original = PredictionFixture::envelope(&[7]);
    original.policy = PolicyKind::PcrLiteral;
    let mut on_key = PredictionFixture::envelope(&[7]);
    on_key.policy = PolicyKind::PcrLiteral;
    on_key.parent = Some(ParentKey {
        handle: 0x8101_0003,
        name: "000b00".into(),
    });
    // Bound to a prediction this host does not have: an unknown rank.
    let unknown = PredictionFixture::envelope(&[7]);
    let available = || {
        [
            move_available(&original),
            move_available(&on_key),
            move_available(&unknown),
        ]
    };

    let without = available();
    record("000b00");
    let with = available();
    record("not hex");
    let not_hex = available();
    match previous {
        Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
    let _ = std::fs::remove_dir_all(&state);
    drop(prediction);

    assert_eq!(without, [false; 3], "no record, nothing stronger");
    assert_eq!(with, [true, false, false]);
    assert_eq!(not_hex, [false; 3], "a record naming no key is none");
}

/// ADR-0034, Phase 3 amendment (#1073 item 2): an envelope under the
/// weak DA-exempt key a replacement superseded has a reason to move, and
/// the move onto the recorded key gains the DA-exempt key; one on the
/// recorded key has none, and a move between two keys neither of which
/// is superseded gains nothing.
#[test]
fn an_envelope_on_a_superseded_key_moves_onto_the_recorded_one() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let prediction = PredictionFixture::new();
    let state = crate::test_tmp_dir("move-off-superseded");
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).unwrap();
    let previous = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_STATE_DIR", &state);
    let json = serde_json::json!({
        "version": 1,
        "persisted": {"handle": 0x8101_0004_u32, "name": "000b11"},
        "superseded": [
            {"handle": 0x8101_0003_u32, "name": "000b00"},
            {"handle": 0x8101_0006_u32, "name": "000b33"},
        ],
    });
    std::fs::write(format!("{state}/tpm-storage-key"), json.to_string()).unwrap();
    let on = |name: &str, handle: u32| {
        let mut env = PredictionFixture::envelope(&[7]);
        env.policy = PolicyKind::PcrLiteral;
        env.parent = Some(ParentKey {
            handle,
            name: name.into(),
        });
        env
    };
    let weak = on("000b00", 0x8101_0003);
    let current = on("000b11", 0x8101_0004);
    let other = on("000b22", 0x8101_0005);
    let available = [move_available(&weak), move_available(&current)];
    let off_weak = move_gain(&current, &weak);
    let back_onto_weak = move_gain(&weak, &current);
    let between_others = move_gain(&other, &current);
    // A candidate sealed under a key a start superseded since: no move.
    let onto_superseded = move_gain(&on("000b33", 0x8101_0006), &weak);
    match previous {
        Some(value) => std::env::set_var("IRLUME_STATE_DIR", value),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
    let _ = std::fs::remove_dir_all(&state);
    drop(prediction);

    assert_eq!(available, [true, false]);
    assert_eq!(off_weak, Some(MoveGain::DaExemptKey));
    assert_eq!(back_onto_weak, None, "never back onto the superseded key");
    assert_eq!(between_others, None);
    assert_eq!(
        onto_superseded, None,
        "a move lands only on the recorded key"
    );
}

#[test]
fn reprovisioned_pcrlock_unknown_binding_never_authorizes_replacement() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _tpm = crate::testenv::NoTpm::set();
    let prediction = PredictionFixture::new();
    let mut literal = PredictionFixture::envelope(&[7]);
    literal.policy = PolicyKind::PcrLiteral;
    let refuse = || {
        for recorded in [&[7][..], &[11, 15]] {
            let old = PredictionFixture::envelope(recorded);
            assert!(!stronger_tier_available_than(&old));
            assert!(move_gain(&literal, &old).is_none());
            assert!(move_gain(&old, &literal).is_none());
        }
    };
    prediction.write(&[11, 15]);
    let valid: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&prediction.path).unwrap()).unwrap();
    let mut variants = Vec::new();
    for nv in [
        serde_json::Value::Null,
        serde_json::json!(PredictionFixture::NV + 1),
        serde_json::json!(u64::MAX),
        serde_json::json!(1),
    ] {
        let mut bad = valid.clone();
        bad["nvIndex"] = nv;
        variants.push(bad);
    }
    let mut missing_nv = valid.clone();
    missing_nv.as_object_mut().unwrap().remove("nvIndex");
    variants.push(missing_nv);
    for (field, value) in [
        ("pcrBank", serde_json::json!("sha1")),
        ("pcrValues", serde_json::json!([])),
        ("pcrValues", serde_json::json!([{"pcr": 11, "values": []}])),
        (
            "pcrValues",
            serde_json::json!([{"pcr": 24, "values": ["ab".repeat(32)]}]),
        ),
        (
            "pcrValues",
            serde_json::json!([{"pcr": 11, "values": ["zz".repeat(32)]}]),
        ),
        (
            "pcrValues",
            serde_json::json!([{"pcr": 11, "values": ["aa"]}]),
        ),
        (
            "pcrValues",
            serde_json::json!([{"pcr": 11, "values": vec!["ab".repeat(32); 32_769]}]),
        ),
        (
            "pcrValues",
            serde_json::json!([
                {"pcr": 11, "values": ["ab".repeat(32)]},
                {"pcr": 11, "values": ["cd".repeat(32)]}
            ]),
        ),
    ] {
        let mut bad = valid.clone();
        bad[field] = value;
        variants.push(bad);
    }
    for bad in variants {
        std::fs::write(&prediction.path, serde_json::to_vec(&bad).unwrap()).unwrap();
        refuse();
    }
    std::fs::write(&prediction.path, b"{broken").unwrap();
    refuse();
    std::fs::remove_file(&prediction.path).unwrap();
    refuse();
    std::fs::create_dir(&prediction.path).unwrap();
    refuse();
    std::fs::remove_dir(&prediction.path).unwrap();

    // 9 and 65 predicted values (depth 2 and depth 3 nested PolicyOR) are valid
    // systemd-pcrlock bindings and must be recognized as usable firmware policies.
    for count in [9usize, 65] {
        let mut multi = valid.clone();
        multi["pcrValues"] =
            serde_json::json!([{"pcr": 7, "values": vec!["ab".repeat(32); count]}]);
        std::fs::write(&prediction.path, serde_json::to_vec(&multi).unwrap()).unwrap();
        assert_eq!(
            pcrlock_for_sealing(),
            Some(PredictionFixture::NV),
            "{count} predicted values must be accepted as a nested PolicyOR binding"
        );
    }
}

/// The upgrade predicate: a signed envelope, or a literal one over no
/// firmware-measured PCR, has a stronger policy to move to when pcrlock
/// is provisioned or the configured literal PCRs bind firmware state (the
/// default PCR 7 does); a literal PCR 7 one only once pcrlock is
/// provisioned; a pcrlock one never, whatever the boot chain publishes.
#[test]
fn upgrades_move_toward_bound_policies_only() {
    let signed = PolicyKind::Authorized {
        pubkey_pem: String::new(),
        policy_ref: Vec::new(),
    }
    .strength_rank();
    let pcrlock = PolicyKind::PcrlockNv { nv_index: 1 }.strength_rank();
    let literal = PolicyKind::PcrLiteral.strength_rank();
    let unbound = 0;
    for provisioned in [false, true] {
        for firmware in [false, true] {
            for weak in [signed, unbound] {
                assert_eq!(
                    stronger_tier_than(weak, || provisioned, || firmware),
                    provisioned || firmware
                );
            }
            assert!(!stronger_tier_than(pcrlock, || provisioned, || firmware));
            assert_eq!(
                stronger_tier_than(literal, || provisioned, || firmware),
                provisioned
            );
        }
    }
}

/// Tier-2 pcrlock seal/unseal without systemd-pcrlock: the test provisions
/// the NV index the way `systemd-pcrlock make-policy` does (owner-hierarchy
/// NV space holding the alg-tagged policy digest of the predicted PCR
/// state) and points IRLUME_PCRLOCK_JSON at a matching prediction. Runs
/// against any TPM; CI uses swtpm. Also proves the drift case: a rewritten
/// policy that no longer matches the live PCRs refuses the unseal.
#[test]
#[ignore = "requires a TPM: real /dev/tpmrm0 (root), or swtpm via IRLUME_TCTI (CI does this)"]
fn seal_unseal_pcrlock_roundtrip_provisioned_nv() {
    let _g = crate::testenv::ENV_LOCK.lock().unwrap();
    const NV_INDEX: u32 = 0x0181_C0DE;
    let secret = b"irlume-pcrlock-roundtrip-secret!";

    // Provisioning moved into PcrlockFixture so the tier-climb tests can
    // establish the same precondition; using it here is what keeps the two
    // honest, since a fixture only this test's twin exercised would drift.
    let fixture = PcrlockFixture::provision(NV_INDEX);

    // #1077: the enrollment preflight's check that the pcrlock rung seals
    // on this boot, without sealing. True for the provisioned policy;
    // false for one naming an index that is not defined (and, below, for
    // a stale one).
    let json = fixture.dir.join("pcrlock.json");
    let firmware = std::fs::read_to_string(&json).unwrap();
    let with_json = |text: &str, name: &str| {
        let path = fixture.dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::env::set_var("IRLUME_PCRLOCK_JSON", &path);
        let answer = pcrlock_seals_here();
        std::env::set_var("IRLUME_PCRLOCK_JSON", &json);
        answer
    };
    assert!(
        pcrlock_seals_here().expect("the pcrlock check"),
        "a working policy"
    );
    let undefined = firmware.replace(
        &format!("\"nvIndex\":{NV_INDEX}"),
        &format!("\"nvIndex\":{}", NV_INDEX + 1),
    );
    assert_ne!(undefined, firmware);
    assert!(
        !with_json(&undefined, "undefined.json").expect("the pcrlock check"),
        "an index that is not defined"
    );

    // Round trip through the public Tier-2 entry points.
    let env = seal_with_pcrlock(secret, NV_INDEX).expect("pcrlock seal");
    assert!(matches!(env.policy, PolicyKind::PcrlockNv { .. }));
    let got = unseal(&env).expect("pcrlock unseal");
    assert_eq!(&*got, secret, "round-trip must match");

    // A healthy current binding does not churn. Reprovisioning the SAME
    // NV index to OS PCRs preserves unseal but changes the upgrade rank.
    assert!(!stronger_tier_available_than(&env));
    fixture.reprovision(&[11, 15]);
    assert_eq!(
        &*unseal(&env).expect("old envelope after reprovision"),
        secret
    );
    assert_eq!(env.pcrs, [7], "recorded PCRs did not change");
    assert!(stronger_tier_available_than(&env));
    let replacement = seal(secret).unwrap();
    assert_eq!(replacement.policy, PolicyKind::PcrLiteral);
    assert!(move_gain(&replacement, &env).is_some());
    assert_eq!(&*unseal(&replacement).unwrap(), secret);

    // Drift: rewrite the NV policy to one the live PCRs cannot satisfy
    // (what a firmware change looks like) and the unseal must refuse.
    use tss_esapi::structures::MaxNvBuffer;
    let mut ctx = open_context().unwrap();
    let nv = nv_index_handle(&mut ctx, NV_INDEX).unwrap();
    let mut bogus = vec![0x00u8, 0x0B];
    bogus.extend_from_slice(&[0xAB; 32]);
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.nv_write(NvAuth::Owner, nv, MaxNvBuffer::try_from(bogus).unwrap(), 0)
    })
    .unwrap();
    drop(ctx);
    let (stale, most_open) = most_contexts_open_during(|| unseal(&env));
    assert!(
        matches!(stale, Err(Error::Tpm(_))),
        "stale policy must not unseal, and with no bound PCR moved it is no drift: {:?}",
        stale.as_ref().err()
    );
    assert_eq!(
        most_open, 1,
        "the refused PolicyAuthorizeNV is diagnosed on its own conversation (#1320)"
    );
    assert!(
        !with_json(&firmware, "stale.json").expect("the pcrlock check"),
        "a stale index: the seal would fall back to the literal policy"
    );

    // Cleanup is the fixture's Drop, which also runs if an assertion above
    // fails; the hand-rolled version here did not.
    drop(fixture);
}

/// Nested balanced 8-way `PolicyOR` trees (> 8 predicted values per PCR,
/// covering depth 2 for 9 branches and depth 3 for 65 branches) round-trip
/// through `pcrlock_seals_here`, `seal_with_pcrlock`, `unseal`, and
/// `diagnose_pcrs` on swtpm, including moving PCR 16 across predicted branches
/// (no false drift) and to an unpredicted value (detected as PCR 16 drift).
#[test]
#[ignore = "needs swtpm (moves PCR 16); scripts/with-swtpm.sh runs it anywhere"]
fn tpm_pcrlock_nested_policy_or_9_and_65_branches_roundtrip() {
    require_swtpm();
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _dirs = StateDirs::new("pcrlock-nested-or");
    const NV_INDEX: u32 = 0x0181_C065;
    let secret = b"irlume-nested-policy-or-secret!!";

    let _reset = Pcr16Reset::new();
    let mut ctx = open_context().expect("tpm context");
    let pcr7: [u8; 32] = read_pcr_values(&mut ctx, &[7]).expect("read pcr 7")[0]
        .value
        .clone()
        .try_into()
        .expect("32-byte sha256");
    let v0: [u8; 32] = read_pcr_values(&mut ctx, &[16]).expect("read pcr 16")[0]
        .value
        .clone()
        .try_into()
        .expect("32-byte sha256");
    drop(ctx);

    let next_pcr = |prev: &[u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(prev);
        h.update([0x16u8; 32]);
        h.finalize().into()
    };
    let v1 = next_pcr(&v0);
    let v2 = next_pcr(&v1);

    let fixture = PcrlockFixture::provision(NV_INDEX);
    for count in [9usize, 65] {
        reset_pcr_16().expect("reset pcr 16");
        let mut values: Vec<[u8; 32]> = (0..count)
            .map(|i| {
                let mut val = [0xa5u8; 32];
                val[..8].copy_from_slice(&(i as u64).to_be_bytes());
                val
            })
            .collect();
        values[0] = v0;
        values[count / 2] = v1;
        values[count - 1] = v2;
        fixture.reprovision_entries(&[(7, vec![pcr7]), (16, values)]);

        // Branch index 0 (initial seal state).
        assert!(
            pcrlock_seals_here().expect("seals at branch 0"),
            "depth check for {count} branches at index 0"
        );
        let env = seal_with_pcrlock(secret, NV_INDEX).expect("pcrlock seal");
        assert_eq!(&*unseal(&env).expect("unseal at branch 0"), secret);
        assert_eq!(
            diagnose_pcrs(&env).expect("diagnose at branch 0"),
            Vec::<u32>::new()
        );

        // Branch index count/2 (live PCR 16 moved from seal value, still predicted).
        extend_pcr_16();
        assert!(
            pcrlock_seals_here().expect("seals at middle branch"),
            "{count} branches at index {}",
            count / 2
        );
        assert_eq!(&*unseal(&env).expect("unseal at middle branch"), secret);
        assert_eq!(
            diagnose_pcrs(&env).expect("diagnose at middle branch"),
            Vec::<u32>::new(),
            "moving to another predicted branch must not report false PCR drift"
        );

        // Branch index count - 1 (last leaf of the balanced tree).
        extend_pcr_16();
        assert!(
            pcrlock_seals_here().expect("seals at last branch"),
            "{count} branches at index {}",
            count - 1
        );
        assert_eq!(&*unseal(&env).expect("unseal at last branch"), secret);
        assert_eq!(
            diagnose_pcrs(&env).expect("diagnose at last branch"),
            Vec::<u32>::new()
        );

        // Unpredicted PCR 16 value: must refuse and diagnose PCR 16 drift.
        extend_pcr_16();
        assert!(
            !pcrlock_seals_here().expect("unpredicted must not seal"),
            "unpredicted PCR 16 must not satisfy {count}-branch policy"
        );
        let err = unseal(&env).expect_err("unpredicted PCR 16 must not unseal");
        assert!(
            is_pcr_mismatch(&err),
            "expected PCR mismatch error: {err:?}"
        );
        assert!(
            err.to_string().contains("[16]"),
            "drift error should name PCR 16: {err}"
        );
        assert_eq!(diagnose_pcrs(&env).expect("diagnose unpredicted"), vec![16]);
    }
    drop(fixture);
}

/// `readiness_snapshot` gathers identity, lockout, storage key, DA-exempt key,
/// and PCR bank readiness over a single TPM context open instead of opening a
/// fresh context per check.
#[test]
#[ignore = "needs swtpm; scripts/with-swtpm.sh runs it anywhere"]
fn tpm_readiness_snapshot_uses_single_context_and_populates_all_sections() {
    require_swtpm();
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _dirs = StateDirs::new("readiness-snapshot");

    let (snapshot, opened) = contexts_opened_during(readiness_snapshot);
    assert_eq!(
        opened, 1,
        "readiness_snapshot must reuse one TPM context across all checks"
    );
    assert!(
        snapshot.identity.is_ok(),
        "identity: {:?}",
        snapshot.identity
    );
    assert!(
        snapshot.pcr_bank.is_ok(),
        "pcr_bank: {:?}",
        snapshot.pcr_bank
    );
    assert!(
        snapshot.storage_key.is_ok(),
        "storage_key: {:?}",
        snapshot.storage_key
    );
    assert!(snapshot.lockout.is_ok(), "lockout: {:?}", snapshot.lockout);
    assert!(
        snapshot.da_exempt_key.is_ok(),
        "da_exempt_key: {:?}",
        snapshot.da_exempt_key
    );
    assert!(
        snapshot.storage_keys.is_ok(),
        "storage_keys: {:?}",
        snapshot.storage_keys
    );
}

/// `handle_present` probes exact persistent and NV handles via single-handle
/// `GetCapability` queries (unaffected by capability list pagination).
#[test]
#[ignore = "needs swtpm; scripts/with-swtpm.sh runs it anywhere"]
fn tpm_handle_present_probes_persistent_and_nv_handles() {
    require_swtpm();
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    const PERSISTENT: u32 = 0x8101_0077;
    const NV_INDEX: u32 = 0x0181_C077;
    evict_fixture_at(PERSISTENT - 1);
    evict_fixture_at(PERSISTENT);

    let p_handle = TpmHandle::Persistent(PersistentTpmHandle::new(PERSISTENT).unwrap());
    let p_lower = TpmHandle::Persistent(PersistentTpmHandle::new(PERSISTENT - 1).unwrap());
    let nv_handle = TpmHandle::NvIndex(NvIndexTpmHandle::new(NV_INDEX).unwrap());
    let nv_lower = TpmHandle::NvIndex(NvIndexTpmHandle::new(NV_INDEX - 1).unwrap());

    let mut ctx = open_context().expect("tpm context");
    assert!(!handle_present(&mut ctx, p_handle).expect("absent persistent"));
    assert!(!handle_present(&mut ctx, nv_handle).expect("absent nv"));
    let (key, _) = create_storage_key(&mut ctx, srk_template().unwrap()).expect("key");
    persist_at(&mut ctx, key, PERSISTENT);
    assert!(handle_present(&mut ctx, p_handle).expect("present persistent"));
    assert!(
        !handle_present(&mut ctx, p_lower).expect("absent lower persistent"),
        "GetCapability returning next higher persistent handle must not false-match"
    );
    drop(ctx);

    let fixture = PcrlockFixture::provision(NV_INDEX);
    let mut ctx = open_context().expect("tpm context");
    assert!(handle_present(&mut ctx, nv_handle).expect("present nv"));
    assert!(
        !handle_present(&mut ctx, nv_lower).expect("absent lower nv"),
        "GetCapability returning next higher NV handle must not false-match"
    );
    drop(ctx);

    drop(fixture);
    evict_fixture_at(PERSISTENT);

    let mut ctx = open_context().expect("tpm context");
    assert!(!handle_present(&mut ctx, p_handle).expect("evicted persistent"));
    assert!(!handle_present(&mut ctx, nv_handle).expect("undefined nv"));
}

/// `policy_aware_err` only attaches the PCR-mismatch marker for `PolicyFail`
/// and `Value`; non-policy errors (Lockout, BadAuth, NvLocked) remain plain
/// `Error::Tpm` even when a bound PCR has moved.
#[test]
#[ignore = "needs swtpm (moves PCR 16); scripts/with-swtpm.sh runs it anywhere"]
fn tpm_policy_aware_err_never_tags_non_policy_errors_as_pcr_mismatch() {
    require_swtpm();
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _dirs = StateDirs::new("policy-aware-err");
    let _reset = Pcr16Reset::new();

    let env = seal_with_pcrs(b"irlume-policy-aware-err-secret!!", &[16]).expect("seal");
    extend_pcr_16();

    let mut ctx = open_context().expect("tpm context");
    for rc in [0x921_u32, 0x0a2, 0x148] {
        let err = policy_aware_err(&mut ctx, tss_esapi::Error::Tss2Error(rc.into()), &env);
        assert!(
            matches!(err, Error::Tpm(_)) && !is_pcr_mismatch(&err),
            "rc {rc:#x} must stay Error::Tpm without PCR mismatch marker: {err:?}"
        );
    }
    let policy_err = policy_aware_err(
        &mut ctx,
        tss_esapi::Error::Tss2Error(0x09d_u32.into()),
        &env,
    );
    assert!(
        is_pcr_mismatch(&policy_err),
        "PolicyFail with drifted PCR 16 must carry PCR mismatch marker: {policy_err:?}"
    );
}

/// The software digests must equal what a trial session produces.
///
/// This is the oracle for #248: the TPM has been computing these all along,
/// so the replacement is only correct if it agrees with the chip on the
/// exact policies this machine seals under. Compares step by step over the
/// real prediction, so a marshalling error in TPML_PCR_SELECTION or a wrong
/// command code shows up as a mismatch rather than as a later unseal
/// failure nobody can attribute.
#[test]
#[ignore = "needs a TPM; CI runs it by name on swtpm and on the real chip \
            (IRLUME_TCTI), and scripts/with-swtpm.sh runs it anywhere"]
fn software_digests_match_a_trial_session() {
    // FAILS rather than skips when the TPM is out of reach. This is the only
    // thing standing behind replacing a TPM computation with arithmetic, and
    // a test that reports success without observing the hardware it is named
    // for is worse than no test: it is already `#[ignore]`, so anyone running
    // it has asked for hardware.
    let mut ctx = open_context().unwrap_or_else(|e| {
        panic!(
            "this test exists to compare software digests against a TPM, and \
             no TPM context could be opened ({e}). Run it with a TPM in reach \
             (scripts/with-swtpm.sh, or IRLUME_TCTI); do not treat this as a skip."
        )
    });

    // A single-value PolicyPCR, the shape the singles group takes.
    let one = pcr_composite_digest(&[[0x11; 32]]).unwrap();
    let steps = vec![PolicyStep::Pcr {
        sel: vec![7],
        digest: one.clone(),
    }];
    assert_eq!(
        software_replay(&steps).unwrap().value(),
        trial_replay(&mut ctx, &steps).unwrap().value(),
        "PolicyPCR over one PCR disagrees with the TPM"
    );

    // Several PCRs in one selection, which is how the singles group is
    // actually issued, and where a bitmap error would show.
    let many = pcr_composite_digest(&[[0x22; 32], [0x33; 32], [0x44; 32]]).unwrap();
    let steps = vec![PolicyStep::Pcr {
        sel: vec![0, 2, 13, 15],
        digest: many.clone(),
    }];
    assert_eq!(
        software_replay(&steps).unwrap().value(),
        trial_replay(&mut ctx, &steps).unwrap().value(),
        "PolicyPCR over a multi-PCR selection disagrees with the TPM"
    );

    // PolicyPCR then PolicyOR then PolicyPCR: the OR resets the running
    // digest, and the prefix continues from the reset value. Getting that
    // wrong is the error that would silently produce an unusable policy.
    let branch_a = software_replay(&[PolicyStep::Pcr {
        sel: vec![5],
        digest: pcr_composite_digest(&[[0xAA; 32]]).unwrap(),
    }])
    .unwrap();
    let branch_b = software_replay(&[PolicyStep::Pcr {
        sel: vec![5],
        digest: pcr_composite_digest(&[[0xBB; 32]]).unwrap(),
    }])
    .unwrap();
    let steps = vec![
        PolicyStep::Pcr {
            sel: vec![7],
            digest: one,
        },
        PolicyStep::Or(vec![branch_a, branch_b]),
        PolicyStep::Pcr {
            sel: vec![1, 3],
            digest: many,
        },
    ];
    assert_eq!(
        software_replay(&steps).unwrap().value(),
        trial_replay(&mut ctx, &steps).unwrap().value(),
        "a PolicyPCR/PolicyOR/PolicyPCR chain disagrees with the TPM"
    );
}

#[test]
#[ignore = "requires real TPM + provisioned systemd-pcrlock policy; run as root"]
fn seal_unseal_pcrlock_roundtrip_real_tpm() {
    let nv_index = pcrlock_provisioned().expect("provisioned pcrlock policy with an NV index");

    let secret = b"irlume-pcrlock-roundtrip-secret!";
    let env = seal_with_pcrlock(secret, nv_index).expect("seal_pcrlock");
    assert!(
        matches!(env.policy, PolicyKind::PcrlockNv { .. }),
        "envelope must be a pcrlock policy"
    );
    let got = unseal(&env).expect("unseal_pcrlock");
    assert_eq!(&*got, secret, "pcrlock round-trip must match");
}

/// The auto-tier ladder in [`seal`] on real hardware: whatever tier it
/// lands on must round-trip. When the pcrlock rung is genuinely usable
/// (provisioned, covering a firmware-measured PCR, AND a direct pcrlock
/// seal round-trips), the ladder must land on Tier 2, whether or not a
/// signed policy exists; over OS-measured PCRs only it must not. When pcrlock is
/// provisioned but broken (e.g. Pop!_OS predicts a PCR 15 the OS never
/// extends, so the policy can never be satisfied), the ladder must NOT
/// land there; falling through to the literal seal is the correct result.
#[test]
#[ignore = "requires real TPM + provisioned systemd-pcrlock policy; run as root"]
fn seal_ladder_lands_on_pcrlock_real_tpm() {
    let nv_index =
        pcrlock_provisioned().expect("test needs a provisioned pcrlock policy with an NV index");
    let secret = b"irlume-auto-ladder-roundtrip-ok!";

    let pcrlock_usable = seal_with_pcrlock(secret, nv_index)
        .ok()
        .and_then(|e| unseal(&e).ok())
        .is_some_and(|rt| rt.as_slice() == secret);

    let env = seal(secret).expect("seal");
    let got = unseal(&env).expect("unseal");
    assert_eq!(&*got, secret, "ladder round-trip must match");

    let landed_pcrlock = matches!(env.policy, PolicyKind::PcrlockNv { .. });
    let binds_firmware = pcrlock_for_sealing().is_some();
    if pcrlock_usable && binds_firmware {
        assert!(
            landed_pcrlock,
            "usable pcrlock: seal() must pick Tier 2, got {:?}",
            env.policy
        );
    }
    if !binds_firmware {
        assert!(
            !landed_pcrlock,
            "a pcrlock policy over no firmware-measured PCR must not be sealed under"
        );
    }
    if !pcrlock_usable {
        assert!(
            !landed_pcrlock,
            "seal() must not land on a pcrlock policy that cannot unseal here"
        );
    }
}

/// Upgrade-path check, run on a box that armed its envelope with an OLDER
/// irlume build: the current build must load and unseal it unchanged.
/// Gated on `IRLUME_UPGRADE_CHECK_USER` naming the user whose envelope to
/// test; needs root (the envelope is 0600 root) and the same TPM/boot
/// state the envelope was sealed under.
#[test]
#[ignore = "upgrade check; run as root with IRLUME_UPGRADE_CHECK_USER set"]
fn unseal_preexisting_user_envelope() {
    let user = std::env::var("IRLUME_UPGRADE_CHECK_USER").expect("IRLUME_UPGRADE_CHECK_USER");
    let secret = crate::keyring::unseal_password(&user).expect("old envelope must unseal");
    assert!(
        !secret.is_empty(),
        "unsealed password must not be empty for '{user}'"
    );
}

/// Durability phase 1: seal a pcrlock envelope and persist it to
/// `$IRLUME_PCRLOCK_ENV_OUT`. Paired with the phase-2 test across a
/// `systemd-pcrlock make-policy` NV rewrite to prove no reseal is needed.
#[test]
#[ignore = "durability phase 1; run as root with IRLUME_PCRLOCK_ENV_OUT set"]
fn pcrlock_seal_to_file() {
    let out = std::env::var("IRLUME_PCRLOCK_ENV_OUT").expect("IRLUME_PCRLOCK_ENV_OUT");
    let nv_index = pcrlock_provisioned().expect("provisioned pcrlock policy with an NV index");
    let env = seal_with_pcrlock(b"durable-across-make-policy!!", nv_index).expect("seal");
    std::fs::write(&out, serde_json::to_vec(&env).expect("ser")).expect("write env");
}

/// Durability phase 2: unseal the envelope written by phase 1, after the NV
/// index was rewritten. Must still release the secret with no reseal.
#[test]
#[ignore = "durability phase 2; run as root with IRLUME_PCRLOCK_ENV_IN set"]
fn pcrlock_unseal_from_file() {
    let inp = std::env::var("IRLUME_PCRLOCK_ENV_IN").expect("IRLUME_PCRLOCK_ENV_IN");
    let raw = std::fs::read(&inp).expect("read env file");
    let env: SealedEnvelope = serde_json::from_slice(&raw).expect("deser env");
    let got = unseal(&env).expect("unseal after make-policy rewrite");
    assert_eq!(
        &*got, b"durable-across-make-policy!!",
        "must survive NV rewrite"
    );
}

/// Seal via the auto-selected tier (`seal`) to `$IRLUME_ENV_OUT`.
#[test]
#[ignore = "fault-injection; run as root with IRLUME_ENV_OUT set"]
fn fault_seal_default_to_file() {
    let out = std::env::var("IRLUME_ENV_OUT").expect("IRLUME_ENV_OUT");
    let env = seal(FAULT_SECRET).expect("seal");
    std::fs::write(&out, serde_json::to_vec(&env).expect("ser")).expect("write");
}

/// Seal a literal `PolicyPCR` over `$IRLUME_TEST_PCRS` (default 7) to
/// `$IRLUME_ENV_OUT` (for the PCR-drift / firmware-update simulation).
#[test]
#[ignore = "fault-injection; run as root with IRLUME_ENV_OUT set"]
fn fault_seal_pcrs_to_file() {
    let out = std::env::var("IRLUME_ENV_OUT").expect("IRLUME_ENV_OUT");
    let pcrs: Vec<u32> = std::env::var("IRLUME_TEST_PCRS")
        .unwrap_or_else(|_| "7".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let env = seal_with_pcrs(FAULT_SECRET, &pcrs).expect("seal_with_pcrs");
    std::fs::write(&out, serde_json::to_vec(&env).expect("ser")).expect("write");
}

/// Seal a Tier-2 pcrlock envelope to `$IRLUME_ENV_OUT`.
#[test]
#[ignore = "fault-injection; run as root with IRLUME_ENV_OUT set"]
fn fault_seal_pcrlock_to_file() {
    let out = std::env::var("IRLUME_ENV_OUT").expect("IRLUME_ENV_OUT");
    let nv_index = pcrlock_provisioned().expect("provisioned pcrlock policy with an NV index");
    let env = seal_with_pcrlock(FAULT_SECRET, nv_index).expect("seal_pcrlock");
    std::fs::write(&out, serde_json::to_vec(&env).expect("ser")).expect("write");
}

/// Assert unseal of `$IRLUME_ENV_IN` fails GRACEFULLY (Err). Passing this
/// test after a fault = fail-safe confirmed (daemon denies -> password).
/// A wrongly SUCCESSFUL unseal (state should have invalidated it) is a
/// security failure and panics loudly.
#[test]
#[ignore = "fault-injection; run as root with IRLUME_ENV_IN set"]
fn fault_unseal_expect_err() {
    let inp = std::env::var("IRLUME_ENV_IN").expect("IRLUME_ENV_IN");
    let raw = std::fs::read(&inp).expect("read env");
    let env: SealedEnvelope = serde_json::from_slice(&raw).expect("deser");
    match unseal(&env) {
        Ok(_) => {
            panic!("SECURITY: unseal SUCCEEDED under injected fault (expected a graceful Err)")
        }
        Err(e) => eprintln!("GRACEFUL-ERR (fail-safe ok): {e}"),
    }
}

/// Assert unseal of `$IRLUME_ENV_IN` succeeds and matches (recovery check).
#[test]
#[ignore = "fault-injection; run as root with IRLUME_ENV_IN set"]
fn fault_unseal_expect_ok() {
    let inp = std::env::var("IRLUME_ENV_IN").expect("IRLUME_ENV_IN");
    let raw = std::fs::read(&inp).expect("read env");
    let env: SealedEnvelope = serde_json::from_slice(&raw).expect("deser");
    let got = unseal(&env).expect("unseal should succeed after recovery");
    assert_eq!(&*got, FAULT_SECRET, "recovered secret must match");
}

/// Corrupt an envelope's sealed private blob (flip bytes) and rewrite it,
/// so a following `fault_unseal_expect_err` exercises the load-failure path.
#[test]
#[ignore = "fault-injection; corrupts $IRLUME_ENV_IN in place"]
fn fault_corrupt_env_blob() {
    let inp = std::env::var("IRLUME_ENV_IN").expect("IRLUME_ENV_IN");
    let raw = std::fs::read(&inp).expect("read env");
    let mut env: SealedEnvelope = serde_json::from_slice(&raw).expect("deser");
    for b in env.private.iter_mut().take(16) {
        *b ^= 0xff;
    }
    std::fs::write(&inp, serde_json::to_vec(&env).expect("ser")).expect("write");
}

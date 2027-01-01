// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! SRK template, foreign-key coexistence, persistent capacity, and storage-key retirement tests.

use super::*;

/// An `IRLUME_SRK_HANDLE` value reads as irlumed reads its own: hex with
/// or without `0x`, and the default for none or one that does not parse.
#[test]
fn an_srk_handle_value_reads_as_irlumed_reads_it() {
    assert_eq!(srk_handle_for(None), PERSISTENT_SRK_HANDLE);
    assert_eq!(srk_handle_for(Some("0x81010010")), 0x8101_0010);
    assert_eq!(srk_handle_for(Some(" 81010010 ")), 0x8101_0010);
    assert_eq!(srk_handle_for(Some("not hex")), PERSISTENT_SRK_HANDLE);
}

/// ADR-0034 §3.2 and #1083 on swtpm, through the real TPM operations: the
/// key is persisted at the preferred handle, found there again with
/// nothing derived, adopted by its name when the record is lost, moved on
/// when another key holds the preferred handle, and refused with
/// `TPM_RC_NV_SPACE` when the TPM is full and `TPM_RC_BAD_AUTH` when an
/// owner authorization is set (`tpm2_changeauth -c o`). swtpm only: it
/// persists keys at fixed handles, fills the TPM and sets an owner
/// authorization, and it refuses any transport but swtpm.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_the_da_exempt_key_is_persisted_found_and_refused() {
    use crate::storage_key::{ensure_with, Outcome, Plan, Record};
    use irlume_common::tpm_readiness::RefusalReason;
    const BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";
    const PREFERRED: u32 = 0x8101_0003;
    assert!(
        std::env::var("IRLUME_TCTI").is_ok_and(|tcti| tcti.starts_with("swtpm:")),
        "this test writes persistent handles: run it on swtpm, never on a real TPM"
    );
    let plan = Ok(Plan {
        preferred: PREFERRED,
        original: 0x8101_0002,
    });
    let step = |record: &Record| {
        let mut tpm = DaExemptKeyTpm::open().expect("context");
        ensure_with(&mut tpm, record, Some(BOOT), &plan).expect("the step runs")
    };
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let before = handles();
    assert!(
        !before.contains(&PREFERRED) && !before.contains(&(PREFERRED + 1)),
        "the handles this test uses are taken: {before:x?}"
    );

    let (record, first) = step(&Record::default());
    let (_, again) = step(&record);
    let (_, adopted) = step(&Record::default());
    let with_key = handles();
    let removed = evict_da_exempt_srks();

    persist_child_at(da_exempt_srk_template().expect("template"), PREFERRED);
    let (_, moved) = step(&Record::default());
    let moved_removed = evict_da_exempt_srks();
    evict_fixture_at(PREFERRED);

    let filled = fill_persistent_capacity();
    let (_, full) = step(&Record::default());
    for handle in &filled {
        evict_fixture_at(*handle);
    }

    set_owner_auth(b"", b"irlume-test-owner");
    let (_, owner) = step(&Record::default());
    set_owner_auth(b"irlume-test-owner", b"");
    let after = handles();

    assert_eq!(first, Outcome::Persisted { handle: PREFERRED });
    assert_eq!(again, Outcome::Present { handle: PREFERRED });
    assert_eq!(adopted, Outcome::Adopted { handle: PREFERRED });
    assert_eq!(
        with_key.len(),
        before.len() + 1,
        "an adoption persists no second copy"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert_eq!(
        moved,
        Outcome::Persisted {
            handle: PREFERRED + 1
        }
    );
    assert_eq!(moved_removed.expect("evict"), vec![PREFERRED + 1]);
    assert!(!filled.is_empty(), "the TPM had room before it was filled");
    let reason = |outcome: &Outcome| match outcome {
        Outcome::Refused(refusal) => refusal.reason,
        other => panic!("not refused: {other:?}"),
    };
    assert_eq!(reason(&full), RefusalReason::NoSpace);
    assert_eq!(reason(&owner), RefusalReason::OwnerAuthorization);
    assert_eq!(after, before, "the test leaves the TPM as it found it");
}

/// #1320: an unseal refused because a bound PCR moved is reported as drift
/// naming that PCR, with the type and text the daemon matches on, and the
/// PCRs are read on the refused conversation: no second TPM context is
/// open beside it. On the raw device a second open meets EBUSY and the
/// TSS logs three TCTI errors. swtpm serves any number of contexts, so
/// the count of contexts open at once is the check.
#[test]
#[ignore = "needs swtpm (moves PCR 16); CI runs it by name on swtpm, and \
            scripts/with-swtpm.sh runs it anywhere"]
fn tpm_a_policy_failure_is_diagnosed_without_a_second_context() {
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _dirs = StateDirs::new("pcr-diagnosis");
    let secret = b"irlume-1320-one-context-diagnosis";
    let reset = Pcr16Reset::new();
    let envelope = seal_with_pcrs(secret, &[16]).expect("seal over PCR 16");
    extend_pcr_16();

    let (refused, most_open) = most_contexts_open_during(|| unseal(&envelope));
    // While PCR 16 is still moved: the public diagnosis, on a conversation
    // of its own.
    let named = diagnose_pcrs(&envelope);
    // PCR 16 back at the value the envelope was sealed to.
    drop(reset);
    let Err(err) = refused else {
        panic!("SECURITY: unseal succeeded with PCR 16 off its sealed value");
    };
    assert!(
        matches!(err, Error::Policy(_)),
        "drift is a policy error: {err:?}"
    );
    assert_eq!(
        err.to_string(),
        "policy: a policy check failed (associated with session number 1): \
         PCR mismatch: [16] changed since seal",
        "drift keeps its text"
    );
    assert!(
        is_pcr_mismatch(&err),
        "the daemon's drift check matches: {err}"
    );
    assert_eq!(
        most_open, 1,
        "the diagnosis opened a second TPM context beside the refused one"
    );
    assert_eq!(
        named.expect("the public diagnosis"),
        [16],
        "the public diagnosis names the moved PCR too"
    );
    assert_eq!(
        &*unseal(&envelope).expect("unseal at the sealed value again"),
        secret
    );
}

/// #1320 at the pcrlock unseal: a `PolicyAuthorizeNV` refused because a
/// predicted PCR moved is reported as drift naming that PCR, and the PCRs
/// are read on the refused conversation. Here the read follows a refused
/// command other than `Unseal`.
#[test]
#[ignore = "needs swtpm (moves PCR 16); CI runs it by name on swtpm, and \
            scripts/with-swtpm.sh runs it anywhere"]
fn tpm_a_refused_pcrlock_policy_names_the_moved_pcr_on_one_context() {
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _dirs = StateDirs::new("pcrlock-diagnosis");
    const NV_INDEX: u32 = 0x0181_C320;
    let secret = b"irlume-1320-pcrlock-one-context!";
    let reset = Pcr16Reset::new();
    let fixture = PcrlockFixture::provision(NV_INDEX);
    // The prediction and the index now bind PCR 16 at its reset value.
    fixture.reprovision(&[16]);
    let envelope = seal_with_pcrlock(secret, NV_INDEX).expect("pcrlock seal");
    assert_eq!(envelope.pcrs, [16], "the envelope records PCR 16");
    assert_eq!(&*unseal(&envelope).expect("unseal before the move"), secret);
    extend_pcr_16();

    let (refused, most_open) = most_contexts_open_during(|| unseal(&envelope));
    // PCR 16 back at the predicted value.
    drop(reset);
    let Err(err) = refused else {
        panic!("SECURITY: pcrlock unseal succeeded with PCR 16 off its predicted value");
    };
    assert!(
        is_pcr_mismatch(&err),
        "a refused PolicyAuthorizeNV with a moved PCR is drift: {err:?}"
    );
    assert!(
        err.to_string()
            .ends_with("PCR mismatch: [16] changed since seal"),
        "drift names PCR 16: {err}"
    );
    assert_eq!(
        most_open, 1,
        "the diagnosis opened a second TPM context beside the refused one"
    );
    assert_eq!(
        &*unseal(&envelope).expect("unseal at the predicted value again"),
        secret
    );
    drop(fixture);
}

/// ADR-0034 §3.3 on swtpm: before irlumed persists the DA-exempt key a
/// seal records no parent and uses the original key; once the start-up
/// step persisted it, new seals record it and unseal through it while an
/// envelope sealed before still unseals through the original key. A
/// lockout spares irlume only once every envelope is on the new key. The
/// envelope's handle is a hint: with the key re-persisted at another
/// handle the recorded key opens it; with the key gone the load fails, and
/// a new seal falls back to the original key.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_new_seals_go_under_the_da_exempt_key_once_it_is_persisted() {
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("seal-parent");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    // The first seal persists the original key when no earlier test did,
    // so the handles are taken after it: what this test must leave as it
    // found is the DA-exempt key's.
    let old = seal_with_pcrs(b"sealed before", &[]).expect("seal");
    let before = handles();
    assert!(
        !before.contains(&PREFERRED) && !before.contains(&(PREFERRED + 1)),
        "the handles this test uses are taken: {before:x?}"
    );
    dirs.store("alice", &old);
    let persisted = crate::storage_key::ensure_at_start();
    let new = seal_with_pcrs(b"sealed after", &[]).expect("seal");
    let new_open = unseal(&new);
    let new_read_only = unseal_read_only(&new);
    let old_open = unseal(&old);
    let spared_mixed = lockout_state().map(|l| l.storage_key_no_da);
    dirs.store("alice", &new);
    let spared_all = lockout_state().map(|l| l.storage_key_no_da);

    let removed = evict_da_exempt_srks();
    persist_child_at(da_exempt_srk_template().expect("template"), PREFERRED);
    let moved = crate::storage_key::ensure_at_start();
    let through_record = unseal(&new);
    let removed_again = evict_da_exempt_srks();
    let gone = unseal(&new);
    let fallback = seal_with_pcrs(b"sealed without it", &[]);
    evict_fixture_at(PREFERRED);
    let after = handles();
    drop(dirs);

    assert!(
        old.parent.is_none(),
        "no parent before the key is persisted"
    );
    assert_eq!(
        persisted.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED })
    );
    let parent = new.parent.clone().expect("a new seal records its parent");
    assert_eq!(parent.handle, PREFERRED);
    assert_eq!(
        new_open.expect("unseal under the new key").as_slice(),
        b"sealed after"
    );
    assert_eq!(
        new_read_only.expect("read-only unseal").as_slice(),
        b"sealed after"
    );
    assert_eq!(
        old_open.expect("the original key still opens").as_slice(),
        b"sealed before"
    );
    assert!(
        !spared_mixed.expect("lockout state"),
        "an envelope on the original key"
    );
    assert!(
        spared_all.expect("lockout state"),
        "every envelope on the new key"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert_eq!(
        moved.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted {
            handle: PREFERRED + 1
        })
    );
    assert_eq!(
        through_record
            .expect("the recorded key opens it at its new handle")
            .as_slice(),
        b"sealed after"
    );
    assert_eq!(removed_again.expect("evict"), vec![PREFERRED + 1]);
    assert!(
        gone.is_err(),
        "no other key opens an envelope with a parent"
    );
    assert!(
        fallback.expect("seal").parent.is_none(),
        "without the key a seal uses the original key"
    );
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// When `evict_control` fails in `load_or_create_srk` (here provoked by
/// targeting a platform-hierarchy persistent handle `0x81800000` with
/// `Provision::Owner`), the freshly derived transient SRK must be flushed
/// before propagating the error so no transient handle slot leaks.
#[test]
#[ignore = "needs swtpm; scripts/with-swtpm.sh runs it anywhere"]
fn tpm_load_or_create_srk_flushes_transient_when_evict_control_fails() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    require_swtpm();

    let dir = std::path::PathBuf::from(crate::test_tmp_dir("srk-evict-fail-flush"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let prev_handle = std::env::var_os("IRLUME_SRK_HANDLE");
    let prev_state = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_SRK_HANDLE", "0x81800000");
    std::env::set_var("IRLUME_STATE_DIR", &dir);

    let outcome = std::panic::catch_unwind(|| {
        let mut ctx = open_context().expect("open swtpm context");
        let before = loaded_handles(&mut ctx, TPM2_HR_TRANSIENT).expect("transient handles before");
        let res = load_or_create_srk(&mut ctx, SrkMode::Initialize);
        match res {
            Err(Error::Tpm(ref msg)) => {
                // `Esys_EvictControl` rejects a platform-range persistent handle
                // (`0x81800000`) under the owner hierarchy with `TPM_RC_VALUE |
                // TPM_RC_1` ("value was out of allowed range") or
                // `TPM_RC_HIERARCHY` depending on TPM/TSS revision. Either way,
                // the error originates from the TPM after `create_srk()` rather
                // than from `persistent_srk_handle()` (`Error::Policy`).
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("out of allowed range") || lower.contains("hierarchy"),
                    "expected TPM refusal from evict_control, got: {msg}"
                );
            }
            other => panic!(
                "evict_control into platform persistent handle range must return TPM error, got: {other:?}"
            ),
        }
        let after = loaded_handles(&mut ctx, TPM2_HR_TRANSIENT).expect("transient handles after");
        assert_eq!(
            after, before,
            "failed evict_control must flush transient SRK instead of leaking a handle"
        );
    });

    match prev_handle {
        Some(v) => std::env::set_var("IRLUME_SRK_HANDLE", v),
        None => std::env::remove_var("IRLUME_SRK_HANDLE"),
    }
    match prev_state {
        Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

/// ADR-0034 §3.3 on swtpm: a template key, a login password and a GNOME
/// keyring token sealed before irlumed persisted the DA-exempt key move
/// onto it at their move points (irlumed's start for the template key, a
/// login's reseal for the keyring), keeping kind, wrap and uid, and still
/// unseal; a second pass finds nothing to move, and a lockout then spares
/// irlume. doctor's report names all three before the moves and none
/// after (§4). The ladder is pinned to the literal PCR 7 seal, so only the
/// storage key changes. Each move clears the record's mark of the
/// original key's disuse before it publishes (the Phase 3 amendment's
/// condition 1), and the census after the moves marks this boot.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_envelopes_on_the_original_key_move_onto_the_da_exempt_key() {
    use crate::envelope::SecretKind;
    use crate::keyring::{envelope_path, reseal_password, unseal_password, Reseal};
    use irlume_common::tpm_readiness::{EnvelopeKind, OriginalKeyEnvelope};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("move-onto-da-exempt");
    // IRLUME_PCRS=7 and no prediction file: the literal PCR 7 seal.
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let _alice = crate::account::remember("alice", 4150);
    let _bob = crate::account::remember("bob", 4151);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did,
    // so the handles are taken after it: what this test must leave as it
    // found is the DA-exempt key's.
    let before = handles();
    assert!(
        !before.contains(&PREFERRED),
        "the handle this test uses is taken: {before:x?}"
    );
    crate::keyring::seal_password("alice", b"alice-password").expect("arm the password");
    let token = b"bob-gnome-keyring-token-for-tests";
    let mut armed = seal_with_pcrs(token, &[7]).expect("seal the token");
    armed.secret = SecretKind::GnomeKeyringToken;
    armed.password_wrap = Some(crate::recovery::wrap(b"bob-password", token).expect("wrap"));
    armed.uid = Some(4151);
    armed.save(&envelope_path("bob")).expect("arm the token");
    let paths = [
        crate::template_key::key_path("alice"),
        envelope_path("alice"),
        envelope_path("bob"),
    ];
    // Read without panicking: the key is evicted before anything is
    // asserted, so a failure leaves the shared swtpm as it was.
    let parents = || {
        paths
            .iter()
            .map(|path| SealedEnvelope::load(path).map(|env| env.parent).ok())
            .collect::<Vec<_>>()
    };
    let sealed_before = parents();
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    let record = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(&record_path).expect("record")).expect("json")
    };
    let mark = |since: &str| {
        let mut value = record();
        value["unused_since"] = serde_json::json!(since);
        std::fs::write(&record_path, serde_json::to_vec(&value).unwrap()).expect("mark");
    };
    const STALE_BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";

    let persisted = crate::storage_key::ensure_at_start();
    let reported_before = crate::storage_key::report();
    mark(STALE_BOOT);
    let template_move = crate::template_key::move_to_stronger_policy("alice");
    let after_template_move = record();
    let template_again = crate::template_key::move_to_stronger_policy("alice");
    mark(STALE_BOOT);
    let template_key = crate::template_key::load_key("alice");
    let password_move = reseal_password("alice", b"alice-password", None);
    let password_again = reseal_password("alice", b"alice-password", None);
    let password = unseal_password("alice");
    let token_move = reseal_password("bob", b"bob-password", None);
    let token_again = reseal_password("bob", b"bob-password", None);
    let token_open = unseal_password("bob");
    let token_env = SealedEnvelope::load(&envelope_path("bob"));
    let moved = parents();
    let after_keyring_moves = record();
    let settled = crate::storage_key::settle_at_start(false);
    let marked = record();
    let reported_after = crate::storage_key::report();
    let spared = lockout_state().map(|l| l.storage_key_no_da);
    let removed = evict_da_exempt_srks();
    let after = handles();
    drop(dirs);

    assert!(
        sealed_before
            .iter()
            .all(|parent| matches!(parent, Some(None))),
        "sealed under the original key: {sealed_before:?}"
    );
    assert_eq!(
        persisted.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED })
    );
    assert_eq!(
        template_move.expect("the startup move"),
        Some(MoveGain::DaExemptKey)
    );
    assert_eq!(template_again.expect("a second start"), None);
    // Each move cleared the mark before it published, and settled its
    // entry once its write was durable.
    for after_move in [&after_template_move, &after_keyring_moves] {
        assert!(after_move.get("unused_since").is_none(), "{after_move}");
        assert!(after_move.get("moves").is_none(), "{after_move}");
    }
    let boot = irlume_common::boot_id();
    let settled = settled
        .expect("the census")
        .expect("a DA-exempt key is recorded");
    assert_eq!(
        settled.census,
        match &boot {
            Some(boot) => crate::storage_key::Census::Unused {
                since: boot.clone()
            },
            None => crate::storage_key::Census::Unsettled,
        }
    );
    assert_eq!(settled.retirement, None, "marked in this boot only");
    assert_eq!(
        marked.get("unused_since").and_then(|v| v.as_str()),
        boot.as_deref()
    );
    assert_eq!(template_key.expect("load").as_slice(), key.as_slice());
    assert_eq!(
        password_move.expect("the reseal"),
        Reseal::MovedToDaExemptKey
    );
    assert_eq!(password_again.expect("a second login"), Reseal::Unchanged);
    assert_eq!(password.expect("unseal").as_slice(), b"alice-password");
    assert_eq!(token_move.expect("the reseal"), Reseal::MovedToDaExemptKey);
    assert_eq!(token_again.expect("a second login"), Reseal::Unchanged);
    assert_eq!(token_open.expect("unseal").as_slice(), token);
    let token_env = token_env.expect("the token envelope");
    assert_eq!(token_env.secret, SecretKind::GnomeKeyringToken);
    assert_eq!(token_env.uid, Some(4151));
    let wrap = token_env.password_wrap.as_ref().expect("the wrap");
    assert_eq!(
        &*crate::recovery::unwrap(b"bob-password", wrap).expect("the wrap opens"),
        token
    );
    assert!(
        moved.iter().all(|parent| matches!(
            parent,
            Some(Some(parent)) if parent.handle == PREFERRED
        )),
        "every envelope on the DA-exempt key: {moved:?}"
    );
    assert!(spared.expect("lockout state"), "a lockout spares irlume");
    // What doctor names (ADR-0034 §4): every envelope before the moves,
    // none after.
    let on_original = |report: Result<irlume_common::tpm_readiness::DaExemptKey>| {
        let report = report.expect("the report");
        assert_eq!(report.handle, Some(PREFERRED));
        report.on_original_key.expect("the list")
    };
    let before_moves = on_original(reported_before);
    let named = |user: &str, kind| OriginalKeyEnvelope {
        user: user.into(),
        kind,
    };
    assert_eq!(
        before_moves.named,
        [
            named("alice", EnvelopeKind::TemplateKey),
            named("alice", EnvelopeKind::KeyringSecret),
            named("bob", EnvelopeKind::KeyringSecret),
        ]
    );
    assert_eq!(before_moves.total, 3);
    let after_moves = on_original(reported_after);
    assert_eq!((after_moves.named.len(), after_moves.total), (0, 0));
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034 Phase 3 acceptance on swtpm, an envelope that comes back:
/// after the envelopes moved onto the DA-exempt key and the original key
/// was retired (evicted here, as the retirement will), an older copy of
/// the template key and the keyring secret, both under the original key,
/// comes back. An authentication before either move point derives
/// nothing, persists nothing and fails, so irlume falls back to the
/// password. irlumed's start moves the template key through one
/// transient derivation of the original key, with nothing persisted at
/// its handle, and leaves the keyring envelope as it is; the next
/// password login's reseal seals that again under the DA-exempt key with
/// no derivation. With another stack's key on the original handle
/// instead, an authentication still derives nothing and the start's move
/// still goes through a transient key, leaving that key in place.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_an_envelope_back_under_a_retired_original_key_moves_at_its_move_point() {
    use crate::keyring::{envelope_path, reseal_password, unseal_password, Reseal};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retired-original-comes-back");
    // IRLUME_PCRS=7 and no prediction file: the literal PCR 7 seal.
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let derived = || ORIGINAL_DERIVATIONS.with(std::cell::Cell::get);
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4160);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    crate::keyring::seal_password("alice", b"alice-password").expect("arm the password");
    // The first seal persists the original key when no earlier test did,
    // so the handles are taken after it.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let paths = [
        crate::template_key::key_path("alice"),
        envelope_path("alice"),
    ];
    let older: Vec<Vec<u8>> = paths
        .iter()
        .map(|path| std::fs::read(path).expect("an older copy"))
        .collect();
    // Read without panicking: the keys are put back before anything is
    // asserted, so a failure leaves the shared swtpm as it was.
    let parents = || {
        paths
            .iter()
            .map(|path| SealedEnvelope::load(path).map(|env| env.parent).ok())
            .collect::<Vec<_>>()
    };
    let account = || crate::account::Account::new("alice");
    let authenticate =
        || crate::template_key::load_key_for_authentication_as("alice", &mut account());

    // Phase 2's moves, then the retirement.
    let persisted = crate::storage_key::ensure_at_start();
    let template_moved = crate::template_key::move_to_stronger_policy("alice");
    let keyring_moved = reseal_password("alice", b"alice-password", None);
    let retired = evict_persistent_srk();
    for (path, bytes) in paths.iter().zip(&older) {
        std::fs::write(path, bytes).expect("an older copy comes back");
    }
    let came_back = parents();

    // An authentication before the move points.
    let at_authentication = derived();
    let template_refused = authenticate();
    let keyring_refused = unseal_password("alice");
    let derived_at_authentication = derived() - at_authentication;
    let after_authentication = handles();

    // irlumed's start.
    let at_start = derived();
    let start_move = crate::template_key::move_to_stronger_policy("alice");
    let derived_at_start = derived() - at_start;
    let after_start = handles();
    let keyring_after_start = std::fs::read(&paths[1]);
    let template_key = authenticate();
    let keyring_before_login = unseal_password("alice");

    // The next password login.
    let at_login = derived();
    let login = reseal_password("alice", b"alice-password", None);
    let derived_at_login = derived() - at_login;
    let password = unseal_password("alice");
    let moved = parents();

    // The same copy comes back with another stack's key on the original
    // handle: the TCG template's noDA key, which is not irlume's shape.
    for (path, bytes) in paths.iter().zip(&older) {
        std::fs::write(path, bytes).expect("an older copy comes back again");
    }
    plant_foreign_key_at_srk_handle(
        storage_key_template(true, PublicKeyRsa::default()).expect("another stack's template"),
    );
    let beside_foreign = derived();
    let foreign_refused = authenticate();
    let foreign_keyring_refused = unseal_password("alice");
    let derived_beside_foreign = derived() - beside_foreign;
    let at_foreign_start = derived();
    let foreign_start = crate::template_key::move_to_stronger_policy("alice");
    let derived_at_foreign_start = derived() - at_foreign_start;
    let foreign_kept = handles().contains(&original);
    remove_foreign_key_at_srk_handle();

    let removed = evict_da_exempt_srks();
    // With no DA-exempt key persisted a seal persists the original key
    // again, as the test found it.
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    assert_eq!(
        persisted.expect("the step"),
        Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED })
    );
    assert_eq!(
        template_moved.expect("the startup move"),
        Some(MoveGain::DaExemptKey)
    );
    assert_eq!(
        keyring_moved.expect("the reseal"),
        Reseal::MovedToDaExemptKey
    );
    assert!(
        matches!(retired.expect("the retirement"), SrkEviction::Evicted),
        "the original key is retired"
    );
    assert_eq!(
        came_back,
        [Some(None), Some(None)],
        "both under the original key"
    );
    let refusal = template_refused.expect_err("no derivation at an authentication");
    assert!(
        refusal
            .to_string()
            .contains("only irlumed's start derives it"),
        "{refusal}"
    );
    assert!(
        keyring_refused.is_err(),
        "the keyring falls back to the password"
    );
    assert_eq!(
        derived_at_authentication, 0,
        "an authentication derives nothing"
    );
    assert!(
        !after_authentication.contains(&original),
        "an authentication persists nothing: {after_authentication:x?}"
    );
    assert_eq!(
        start_move.expect("the start's move"),
        Some(MoveGain::DaExemptKey)
    );
    assert_eq!(
        derived_at_start, 1,
        "one transient derivation of the original key"
    );
    assert!(
        !after_start.contains(&original),
        "the start persists nothing at the original handle: {after_start:x?}"
    );
    assert_eq!(
        keyring_after_start.expect("the keyring envelope"),
        older[1],
        "the start leaves the keyring envelope as it is"
    );
    assert_eq!(
        template_key.expect("the moved key").as_slice(),
        key.as_slice()
    );
    assert!(
        keyring_before_login.is_err(),
        "the keyring waits for a login"
    );
    assert_eq!(login.expect("the reseal"), Reseal::Resealed);
    assert_eq!(derived_at_login, 0, "the reseal derives nothing");
    assert_eq!(password.expect("unseal").as_slice(), b"alice-password");
    assert!(
        moved.iter().all(|parent| matches!(
            parent,
            Some(Some(parent)) if parent.handle == PREFERRED
        )),
        "both on the DA-exempt key: {moved:?}"
    );
    let refusal = foreign_refused.expect_err("no derivation beside another stack's key");
    assert!(
        refusal
            .to_string()
            .contains("only irlumed's start derives it"),
        "{refusal}"
    );
    assert!(
        foreign_keyring_refused.is_err(),
        "the keyring falls back to the password"
    );
    assert_eq!(
        derived_beside_foreign, 0,
        "an authentication derives nothing"
    );
    assert_eq!(
        foreign_start.expect("the start's move"),
        Some(MoveGain::DaExemptKey)
    );
    assert_eq!(derived_at_foreign_start, 1, "one transient derivation");
    assert!(
        foreign_kept,
        "another stack's key stays at the original handle"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok(), "the original key is persisted again");
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, on swtpm with fake boot IDs: a template
/// key moves onto the DA-exempt key, a start records the original key's
/// name as matching today's derivation, a start in boot A marks the key
/// unused, and the first start in boot B proves it by a fresh derivation
/// and evicts it from the TPM. The template key still unseals through
/// the DA-exempt key, which stays; a start that derived a key retires
/// nothing, and so does one whose record was edited to name the original
/// key itself as the DA-exempt key, which lacks that key's shape, or a
/// copy of the DA-exempt key persisted with an authorization value irlume
/// does not hold, which has its name and shape.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_the_original_key_is_retired_at_irlumeds_start_once_proved() {
    use crate::storage_key::{ensure_at_start_reporting, settle_at_start_in, Retirement};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retire-original");
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4170);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );

    let persisted = ensure_at_start_reporting();
    let moved = crate::template_key::move_to_stronger_policy("alice");
    let recorded = ensure_at_start_reporting();
    let quiet = ensure_at_start_reporting();
    // A start in boot A that derived a key marks the key unused, and
    // retires nothing.
    let marked = settle_at_start_in(Some(BOOT_A), true);
    let same_boot = settle_at_start_in(Some(BOOT_A), false);
    // doctor's report, in this boot, which is not fake boot A.
    let reported_waiting = crate::storage_key::report().map(|key| key.original_key);
    let deriving = settle_at_start_in(Some(BOOT_B), true);
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    let kept_record = std::fs::read(&record_path).expect("record");
    let mut edited: serde_json::Value = serde_json::from_slice(&kept_record).expect("json");
    edited["persisted"] = serde_json::json!({
        "handle": original,
        "name": storage_key::hex(&name_at_handle(original).expect("the original key")),
    });
    std::fs::write(&record_path, serde_json::to_vec(&edited).unwrap()).expect("edit");
    let names_itself = settle_at_start_in(Some(BOOT_B), false);
    // A copy of the DA-exempt key persisted with an authorization value
    // irlume does not hold: the same template gives the same name and
    // shape, but irlume cannot seal under it.
    const COPY: u32 = 0x8101_0012;
    let copy_name = {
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
        name_at_handle(COPY).expect("the copy's name")
    };
    edited["persisted"] = serde_json::json!({
        "handle": COPY, "name": storage_key::hex(&copy_name),
    });
    std::fs::write(&record_path, serde_json::to_vec(&edited).unwrap()).expect("edit");
    let names_copy = settle_at_start_in(Some(BOOT_B), false);
    {
        let mut ctx = open_context().expect("context");
        let persistent = PersistentTpmHandle::new(COPY).expect("handle");
        let object = ctx
            .tr_from_tpm_public(TpmHandle::Persistent(persistent))
            .expect("the copy");
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.evict_control(
                Provision::Owner,
                ObjectHandle::from(ESYS_TR::from(object)),
                Persistent::Persistent(persistent),
            )
        })
        .expect("evict the copy");
    }
    std::fs::write(&record_path, &kept_record).expect("restore the record");
    let retired = settle_at_start_in(Some(BOOT_B), false);
    let after_retirement = handles();
    let reported_retired = crate::storage_key::report().map(|key| key.original_key);
    let template_key = crate::template_key::load_key("alice");
    let again = settle_at_start_in(Some(BOOT_C), false);

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    assert!(matches!(
        persisted.expect("the step"),
        (
            Some(crate::storage_key::Outcome::Persisted { handle: PREFERRED }),
            true
        )
    ));
    assert_eq!(moved.expect("the move"), Some(MoveGain::DaExemptKey));
    assert!(
        matches!(
            recorded.expect("the step"),
            (Some(crate::storage_key::Outcome::Present { .. }), true)
        ),
        "the start that records the original key derived it"
    );
    assert!(matches!(quiet.expect("the step"), (Some(_), false)));
    let retirement = |settled: Result<Option<crate::storage_key::Settled>>| {
        settled.expect("the step").expect("recorded").retirement
    };
    assert_eq!(retirement(marked), None, "marked in boot A");
    assert_eq!(retirement(same_boot), None, "not in the boot of the mark");
    assert_eq!(
        retirement(deriving),
        None,
        "not in a start that derived a key"
    );
    assert_eq!(
        retirement(names_itself),
        None,
        "not beside a recorded key without the DA-exempt shape"
    );
    assert_eq!(
        retirement(names_copy),
        None,
        "not beside a recorded key irlume cannot seal under"
    );
    assert_eq!(
        retirement(retired),
        Some(Retirement::Retired { handle: original })
    );
    assert!(
        !after_retirement.contains(&original) && after_retirement.contains(&PREFERRED),
        "the original key is evicted and the DA-exempt key stays: {after_retirement:x?}"
    );
    assert!(
        matches!(
            reported_waiting.expect("the report"),
            Some(irlume_common::tpm_readiness::OriginalKey::Waiting {
                handle,
                wait: irlume_common::tpm_readiness::RetirementWait::NextStart,
                ..
            }) if handle == original
        ),
        "doctor reads the retirement as due at the next start"
    );
    assert_eq!(
        reported_retired.expect("the report"),
        Some(irlume_common::tpm_readiness::OriginalKey::Retired { handle: original })
    );
    assert_eq!(template_key.expect("the key").as_slice(), key.as_slice());
    assert_eq!(retirement(again), None, "nothing left to retire");
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, on swtpm: a key at the original handle
/// that the record kept as matching but today's derivation does not give
/// (a key the test persists with irlume's template shape and another
/// modulus) is never retired; the record then keeps it as not matching,
/// and no later start derives for it. A record edited to name another
/// stack's key there (the TCG template's noDA key), with a child of that
/// key placed beside it, evicts nothing either.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_key_todays_derivation_does_not_give_is_never_retired() {
    use crate::storage_key::{ensure_at_start_reporting, settle_at_start_in, Retirement};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retire-not-reproduced");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let before = handles();
    assert!(
        !before.contains(&PREFERRED),
        "the handle this test uses is taken"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    // An envelope on the DA-exempt key, so the start-up step runs; none
    // is under the original key.
    let on_key = serde_json::json!({
        "version": 1, "pcrs": [7], "public": "", "private": "",
        "parent": {"handle": PREFERRED, "name": "00"}
    });
    std::fs::write(
        format!("{}/template-keys/bob.json", dirs.dir),
        serde_json::to_vec(&on_key).unwrap(),
    )
    .expect("an envelope");

    // A key with irlume's template shape and another modulus.
    plant_foreign_key_at_srk_handle(srk_template().expect("irlume's template"));
    let planted = name_at_handle(original).expect("the planted key");
    let persisted = ensure_at_start_reporting();
    edit_original(&record_path, original, &planted, true);
    let marked = settle_at_start_in(Some(BOOT_A), false);
    let not_reproduced = settle_at_start_in(Some(BOOT_B), false);
    let kept: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).expect("record")).expect("json");
    let later = settle_at_start_in(Some(BOOT_C), false);
    let planted_stays = name_at_handle(original) == Some(planted.clone());
    remove_foreign_key_at_srk_handle();

    // Another stack's key there, the record edited to name it, and a
    // child of it beside the record.
    plant_foreign_key_at_srk_handle(
        storage_key_template(true, PublicKeyRsa::default()).expect("another stack's template"),
    );
    let theirs = name_at_handle(original).expect("their key");
    edit_original(&record_path, original, &theirs, true);
    let child = {
        let mut ctx = open_context().expect("context");
        let parent = TpmHandle::Persistent(persistent_srk_handle().expect("handle"));
        let parent = KeyHandle::from(ESYS_TR::from(
            ctx.tr_from_tpm_public(parent).expect("their key"),
        ));
        let template = sealed_template(Digest::default()).expect("a sealed template");
        let sensitive =
            SensitiveData::try_from(b"a child of their key".to_vec()).expect("sensitive");
        ctx.execute_with_nullauth_session(|ctx| {
            ctx.create(parent, template, None, Some(sensitive), None, None)
        })
        .expect("a child")
    };
    std::fs::write(
        format!("{}/witness", dirs.dir),
        [
            child.out_public.marshall().expect("public"),
            child.out_private.value().to_vec(),
        ]
        .concat(),
    )
    .expect("the child beside the record");
    let edited = settle_at_start_in(Some(BOOT_B), false);
    let theirs_stays = name_at_handle(original) == Some(theirs);
    remove_foreign_key_at_srk_handle();

    let removed = evict_da_exempt_srks();
    let put_back = before
        .contains(&original)
        .then(|| seal_with_pcrs(b"puts the original key back", &[]));
    let after = handles();
    drop(dirs);

    assert!(matches!(
        persisted.expect("the step"),
        (Some(crate::storage_key::Outcome::Persisted { .. }), true)
    ));
    let retirement = |settled: Result<Option<crate::storage_key::Settled>>| {
        settled.expect("the step").expect("recorded").retirement
    };
    assert_eq!(retirement(marked), None);
    assert_eq!(
        retirement(not_reproduced),
        Some(Retirement::NotReproduced { handle: original })
    );
    assert_eq!(kept["original"]["matched"], serde_json::json!(false));
    assert_eq!(retirement(later), None, "nothing is derived for it again");
    assert!(
        planted_stays,
        "the key today's derivation does not give stays"
    );
    assert_eq!(
        retirement(edited),
        None,
        "another stack's key is not retired"
    );
    assert!(theirs_stays, "their key stays");
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_none_or(|put_back| put_back.is_ok()));
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, on swtpm: with an owner authorization
/// set since the original key was recorded, the proof's derivation fails
/// (`TPM_RC_BAD_AUTH`, which the DA-exempt owner hierarchy counts toward
/// no lockout). The key is not retired, the failure is recorded, and a
/// restart in the same boot does not derive again. Once the
/// authorization is cleared, a start in a later boot derives again and
/// retires the key.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_failed_proof_is_recorded_and_tried_again_in_a_later_boot() {
    use crate::storage_key::{ensure_at_start_reporting, settle_at_start_in, Retirement};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retire-failed-proof");
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4171);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);

    let persisted = ensure_at_start_reporting();
    let moved = crate::template_key::move_to_stronger_policy("alice");
    let recorded = ensure_at_start_reporting();
    let marked = settle_at_start_in(Some(BOOT_A), false);
    let (failed, failure_recorded, restart) = {
        let _owner = OwnerAuthorization::set();
        let failed = settle_at_start_in(Some(BOOT_B), false);
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&record_path).expect("record")).expect("json");
        let restart = settle_at_start_in(Some(BOOT_B), false);
        (failed, record, restart)
    };
    let still_there = handles().contains(&original);
    let retried = settle_at_start_in(Some(BOOT_C), false);
    let cleared: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).expect("record")).expect("json");

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    assert!(matches!(
        persisted.expect("the step"),
        (Some(crate::storage_key::Outcome::Persisted { .. }), true)
    ));
    assert_eq!(moved.expect("the move"), Some(MoveGain::DaExemptKey));
    assert!(recorded.is_ok());
    let retirement = |settled: Result<Option<crate::storage_key::Settled>>| {
        settled.expect("the step").expect("recorded").retirement
    };
    assert_eq!(retirement(marked), None);
    let failed = retirement(failed);
    assert!(
        matches!(&failed, Some(Retirement::Failed { handle, .. }) if *handle == original),
        "{failed:?}"
    );
    assert_eq!(
        failure_recorded["retirement_attempt"]["boot_id"],
        serde_json::json!(BOOT_B)
    );
    let restart = retirement(restart);
    assert!(
        matches!(&restart, Some(Retirement::Deferred { .. })),
        "a restart in the same boot derives nothing: {restart:?}"
    );
    assert!(still_there, "a failed proof evicts nothing");
    assert_eq!(
        retirement(retried),
        Some(Retirement::Retired { handle: original })
    );
    assert!(cleared.get("retirement_attempt").is_none(), "{cleared}");
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, on swtpm with fake boot IDs: recovery
/// from a record that holds a retirement attempt of boot B with no
/// failure while the original key is still at its handle, the state a
/// retirement leaves once its attempt is saved and before its proof
/// derives anything. The retirement itself builds it on swtpm, through
/// `settle_in` with a save closure that writes each record as the start
/// does and returns an error once one holds the attempt, so the
/// retirement returns there. This is the recorded state on a real TPM,
/// not a process kill or a power loss. A restart in boot B runs the
/// start-up step, is deferred, and asks for no proof and no eviction.
/// The first start in boot C, after the start-up step, which keeps the
/// attempt, tries the whole retirement again: one proof, one eviction,
/// and the attempt cleared, which leaves the record as the start in boot
/// A wrote it. The template key and the login password moved onto the
/// DA-exempt key still unseal.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_retirement_attempt_left_recorded_before_its_proof_is_retried_in_a_later_boot() {
    use crate::storage_key::{ensure_at_start_reporting, settle_in, Census, Outcome, Retirement};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retire-attempt-before-proof");
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4172);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    // A record that cannot be read or parsed is `Null` here, so it fails
    // an assertion only after the cleanup below.
    let record = || -> serde_json::Value {
        std::fs::read(&record_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .unwrap_or_default()
    };
    let due = retirement_due(b"alice-password");
    let marked = record();

    // Boot B: each record is written, and the save returns an error once
    // the one it wrote holds the attempt, so the retirement returns there.
    let calls = RetirementCalls::default();
    let mut saved = Vec::new();
    let returned = settle_in(
        Some(BOOT_B),
        false,
        || Counted::open(&calls),
        |next| {
            write_record(next)?;
            let next = serde_json::to_value(next).expect("json");
            let attempt = next.get("retirement_attempt").is_some();
            saved.push(next);
            if attempt {
                Err(Error::Io(RETURNED_AFTER_THE_ATTEMPT.into()))
            } else {
                Ok(())
            }
        },
    );
    let left = record();
    let recorded_name = left["original"]["name"]
        .as_str()
        .and_then(irlume_common::decode_hex);
    let at_handle = name_at_handle(original);
    let calls_in_b = calls.get();
    // A restart in boot B, in irlumed's order: the start-up step, then
    // the census and the retirement, told what the step derived
    // (irlumed's repoint and template-key moves between them are not
    // run).
    let ensured_on_restart = ensure_at_start_reporting();
    let derived_on_restart = ensured_on_restart
        .as_ref()
        .map_or(true, |(_, derived)| *derived);
    let restart = settle_in(
        Some(BOOT_B),
        derived_on_restart,
        || Counted::open(&calls),
        write_record,
    );
    let after_restart = (record(), name_at_handle(original), calls.get());
    // The first start in boot C, in irlumed's order: the start-up step,
    // then the census and the retirement, told what the step derived
    // (irlumed's repoint and template-key moves between them are not
    // run).
    let ensured = ensure_at_start_reporting();
    let before_retry = record();
    let derived = ensured.as_ref().map_or(true, |(_, derived)| *derived);
    let mut saved_in_c = Vec::new();
    let retried = settle_in(
        Some(BOOT_C),
        derived,
        || Counted::open(&calls),
        |next| {
            saved_in_c.push(serde_json::to_value(next).expect("json"));
            write_record(next)
        },
    );
    let cleared = record();
    let template_key = crate::template_key::load_key("alice");
    let password = crate::keyring::unseal_password("alice");
    let after_retry = handles();

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    due.check(PREFERRED);
    let settled = |settled: Result<Option<crate::storage_key::Settled>>| {
        settled.expect("the step").expect("recorded")
    };
    let unused_since_a = Census::Unused {
        since: BOOT_A.into(),
    };
    // The state before any recovery.
    let returned = settled(returned);
    assert_eq!(returned.census, unused_since_a);
    assert!(
        matches!(
            &returned.retirement,
            Some(Retirement::Unchecked { detail }) if detail.contains(RETURNED_AFTER_THE_ATTEMPT)
        ),
        "the retirement returned at the attempt's save: {:?}",
        returned.retirement
    );
    assert_eq!(saved.len(), 1, "the attempt was the only record written");
    let attempt_b = serde_json::json!({ "boot_id": BOOT_B });
    assert_eq!(saved[0]["retirement_attempt"], attempt_b);
    assert_eq!(
        left["retirement_attempt"], attempt_b,
        "the attempt is on disk with no failure"
    );
    let mut without_attempt = left.clone();
    without_attempt
        .as_object_mut()
        .expect("an object")
        .remove("retirement_attempt");
    assert_eq!(
        without_attempt, marked,
        "nothing else in the record changed"
    );
    assert_eq!(left["original"]["matched"], serde_json::json!(true));
    assert!(
        at_handle.is_some() && at_handle == recorded_name,
        "the original key the record names is still at its handle"
    );
    assert_eq!(calls_in_b, (0, 0), "no proof and no eviction");
    // A restart in boot B.
    assert!(
        matches!(
            ensured_on_restart.expect("the step"),
            (Some(Outcome::Present { handle }), false) if handle == PREFERRED
        ),
        "the start-up step finds the DA-exempt key and derives nothing"
    );
    let restart = settled(restart).retirement;
    assert!(
        matches!(
            &restart,
            Some(Retirement::Deferred { handle, detail })
                if *handle == original && detail.contains("did not finish")
        ),
        "{restart:?}"
    );
    assert_eq!(
        after_restart,
        (left, recorded_name, (0, 0)),
        "a restart in the same boot changes nothing and asks for no proof and no eviction"
    );
    // The first start in boot C.
    assert!(
        matches!(
            ensured.expect("the step"),
            (Some(Outcome::Present { handle }), false) if handle == PREFERRED
        ),
        "the start-up step finds the DA-exempt key and derives nothing"
    );
    assert_eq!(
        before_retry["retirement_attempt"], attempt_b,
        "the start-up step keeps the attempt"
    );
    let retried = settled(retried);
    assert_eq!(retried.census, unused_since_a);
    assert_eq!(
        retried.retirement,
        Some(Retirement::Retired { handle: original })
    );
    assert_eq!(calls.get(), (1, 1), "one proof and one eviction");
    assert_eq!(saved_in_c.len(), 2, "{saved_in_c:?}");
    assert_eq!(
        saved_in_c[0]["retirement_attempt"],
        serde_json::json!({ "boot_id": BOOT_C }),
        "the retry records its own attempt first"
    );
    assert_eq!(
        saved_in_c[1], marked,
        "the retry's second save writes the record as the start in boot A wrote it"
    );
    assert_eq!(
        cleared, marked,
        "the retry leaves the record as the start in boot A wrote it"
    );
    assert!(
        !after_retry.contains(&original) && after_retry.contains(&PREFERRED),
        "the original key is evicted and the DA-exempt key stays: {after_retry:x?}"
    );
    assert!(
        template_key.expect("the key").as_slice() == key.as_slice(),
        "the template key unseals through the DA-exempt key"
    );
    assert!(
        password.expect("unseal").as_slice() == b"alice-password",
        "the login password unseals through the DA-exempt key"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034, Phase 3 amendment, on swtpm with fake boot IDs: recovery
/// from a record that still holds the retirement attempt of boot B
/// while the original key's handle is empty, the state a retirement
/// leaves once its eviction succeeded and before the save that clears
/// the attempt. The retirement itself builds it on swtpm, through
/// `settle_in`: its proof and eviction run, and the save closure writes
/// the attempt and then refuses the save that clears it, which the
/// retirement ignores. This is the recorded state on a real TPM, not a
/// process kill or a power loss. A restart in boot B and, with the
/// record the retirement left written back, the first start in boot C
/// each run the start-up step, which keeps the attempt, find the handle
/// empty and drop the attempt, asking for no proof and no eviction, and
/// write the record the refused save would have. The template key and
/// the login password moved onto the DA-exempt key still unseal.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_retirement_attempt_left_recorded_after_its_eviction_is_dropped_at_the_next_start() {
    use crate::storage_key::{ensure_at_start_reporting, settle_in, Census, Outcome, Retirement};
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("retire-attempt-after-eviction");
    let _prediction = PredictionFixture::new();
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4173);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let record_path = format!("{}/tpm-storage-key", dirs.dir);
    // A record that cannot be read or parsed is `Null` here, so it fails
    // an assertion only after the cleanup below.
    let record = || -> serde_json::Value {
        std::fs::read(&record_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .unwrap_or_default()
    };
    let due = retirement_due(b"alice-password");

    // Boot B: each record is written, except the one that clears the
    // attempt after a record holding it was written.
    let calls_in_b = RetirementCalls::default();
    let mut saved = Vec::new();
    let evicted = settle_in(
        Some(BOOT_B),
        false,
        || Counted::open(&calls_in_b),
        |next| {
            let value = serde_json::to_value(next).expect("json");
            let clears = value.get("retirement_attempt").is_none()
                && saved
                    .iter()
                    .any(|s: &serde_json::Value| s.get("retirement_attempt").is_some());
            saved.push(value);
            if clears {
                Err(Error::Io(CLEAR_REFUSED.into()))
            } else {
                write_record(next)
            }
        },
    );
    let left = record();
    let left_bytes = std::fs::read(&record_path).unwrap_or_default();
    let at_handle = name_at_handle(original);
    let left_handles = handles();
    // A restart in boot B, in irlumed's order: the start-up step, then
    // the census and the retirement, told what the step derived
    // (irlumed's repoint and template-key moves between them are not
    // run).
    let ensured_on_restart = ensure_at_start_reporting();
    let derived_on_restart = ensured_on_restart
        .as_ref()
        .map_or(true, |(_, derived)| *derived);
    let calls_on_restart = RetirementCalls::default();
    let mut saved_on_restart = Vec::new();
    let restarted = settle_in(
        Some(BOOT_B),
        derived_on_restart,
        || Counted::open(&calls_on_restart),
        |next| {
            saved_on_restart.push(serde_json::to_value(next).expect("json"));
            write_record(next)
        },
    );
    let handles_on_restart = handles();
    // The restart changed no handle and asked for no proof and no
    // eviction (asserted below), so writing back the record the
    // retirement left gives the first start in boot C the state the
    // restart found.
    let left_put_back = std::fs::write(&record_path, &left_bytes);
    // The first start in boot C, in irlumed's order: the start-up step,
    // then the census and the retirement, told what the step derived
    // (irlumed's repoint and template-key moves between them are not
    // run).
    let ensured = ensure_at_start_reporting();
    let before_drop = record();
    let derived = ensured.as_ref().map_or(true, |(_, derived)| *derived);
    let calls_in_c = RetirementCalls::default();
    let mut saved_in_c = Vec::new();
    let dropped = settle_in(
        Some(BOOT_C),
        derived,
        || Counted::open(&calls_in_c),
        |next| {
            saved_in_c.push(serde_json::to_value(next).expect("json"));
            write_record(next)
        },
    );
    let cleared = record();
    let template_key = crate::template_key::load_key("alice");
    let password = crate::keyring::unseal_password("alice");
    let after_drop = handles();

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    due.check(PREFERRED);
    let settled = |settled: Result<Option<crate::storage_key::Settled>>| {
        settled.expect("the step").expect("recorded")
    };
    let unused_since_a = Census::Unused {
        since: BOOT_A.into(),
    };
    // The state before any recovery.
    let evicted = settled(evicted);
    assert_eq!(evicted.census, unused_since_a);
    assert_eq!(
        evicted.retirement,
        Some(Retirement::Retired { handle: original }),
        "retired whatever the clearing save did"
    );
    assert_eq!(calls_in_b.get(), (1, 1), "the real proof and eviction ran");
    let attempt_b = serde_json::json!({ "boot_id": BOOT_B });
    assert_eq!(saved.len(), 2, "{saved:?}");
    assert_eq!(saved[0]["retirement_attempt"], attempt_b);
    assert!(
        saved[1].get("retirement_attempt").is_none(),
        "the refused save would have cleared the attempt"
    );
    assert_eq!(
        left, saved[0],
        "the record on disk is the attempt's, with no failure"
    );
    assert_eq!(at_handle, None, "the original key's handle is empty");
    assert!(
        !left_handles.contains(&original) && left_handles.contains(&PREFERRED),
        "{left_handles:x?}"
    );
    // A restart in boot B.
    assert!(
        matches!(
            ensured_on_restart.expect("the step"),
            (Some(Outcome::Present { handle }), false) if handle == PREFERRED
        ),
        "the start-up step finds the DA-exempt key and derives nothing"
    );
    let restarted = settled(restarted);
    assert_eq!(restarted.census, unused_since_a);
    assert_eq!(
        restarted.retirement, None,
        "a restart in the same boot finds the handle empty"
    );
    assert_eq!(
        calls_on_restart.get(),
        (0, 0),
        "no proof and no eviction at a restart"
    );
    assert_eq!(
        saved_on_restart,
        vec![saved[1].clone()],
        "a restart writes the record the refused save would have"
    );
    assert_eq!(
        handles_on_restart, left_handles,
        "a restart changes no handle"
    );
    assert!(
        left_put_back.is_ok() && !left_bytes.is_empty(),
        "the record the retirement left is back for boot C"
    );
    // The first start in boot C.
    assert!(
        matches!(
            ensured.expect("the step"),
            (Some(Outcome::Present { handle }), false) if handle == PREFERRED
        ),
        "the start-up step finds the DA-exempt key and derives nothing"
    );
    assert_eq!(
        before_drop["retirement_attempt"], attempt_b,
        "the start-up step keeps the attempt"
    );
    let dropped = settled(dropped);
    assert_eq!(dropped.census, unused_since_a);
    assert_eq!(dropped.retirement, None, "nothing left to retire");
    assert_eq!(
        calls_in_c.get(),
        (0, 0),
        "no proof and no eviction once the handle is empty"
    );
    assert_eq!(
        saved_in_c,
        vec![saved[1].clone()],
        "the start in boot C writes the record the refused save would have"
    );
    assert_eq!(cleared, saved[1], "the stale attempt is dropped");
    assert!(
        !after_drop.contains(&original) && after_drop.contains(&PREFERRED),
        "{after_drop:x?}"
    );
    assert!(
        template_key.expect("the key").as_slice() == key.as_slice(),
        "the template key unseals through the DA-exempt key"
    );
    assert!(
        password.expect("unseal").as_slice() == b"alice-password",
        "the login password unseals through the DA-exempt key"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

/// ADR-0034 §3.3 and the Phase 3 amendment, on swtpm with fake later
/// boots: recovery from a record that reads as none. After the
/// envelopes moved onto the DA-exempt key and a start in boot A marked
/// the original key unused, the test writes over the record in two
/// cases, one after the other. The first is boot A's record with a newer
/// release's version, which this release finds after a downgrade or an
/// edit from outside. The second is the first half of boot A's bytes,
/// which does not parse; a file system that does not keep a rename
/// atomic, or an edit from outside, can leave it, and irlume's writer on
/// its own never does. In each case the first start in this boot reads no
/// record: the start-up step derives the DA-exempt key and adopts the
/// copy at its handle by its TPM name, persisting nothing, which counts
/// as a derivation, and writes a record holding that key only, so the
/// census marks this boot and nothing is retired. The first start in a
/// later boot records the original key again, which derives it, and
/// retires nothing. From the record cut short, the start in the boot
/// after retires the key with one proof and one eviction. Each start is
/// irlumed's storage-key steps in its order, without its IR
/// compatibility sweep ([`start_in`]). The template key and the login
/// password unseal through the DA-exempt key after the record is written
/// again and after the retirement. This is the recorded state on a real
/// TPM and real files, not a process kill or a power loss.
#[test]
#[ignore = "needs swtpm; CI runs it by name on swtpm, and scripts/with-swtpm.sh \
            runs it anywhere"]
fn tpm_a_record_that_reads_as_none_is_rebuilt_and_the_retirement_waits_two_more_starts() {
    use crate::storage_key::{Census, Outcome, Retirement};
    use serde_json::json;
    const PREFERRED: u32 = 0x8101_0003;
    require_swtpm();
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dirs = StateDirs::new("record-reads-as-none");
    let _prediction = PredictionFixture::new();
    // The first start of each case is in this boot.
    let boot = irlume_common::boot_id().expect("this boot's ID");
    let handles = || {
        let mut ctx = open_context().expect("context");
        persistent_handles(&mut ctx).expect("handle scan")
    };
    let original = persistent_srk_raw();
    let _alice = crate::account::remember("alice", 4177);
    let key = crate::crypto::generate_key();
    crate::template_key::reseal_key("alice", &key).expect("seal the template key");
    // The first seal persists the original key when no earlier test did.
    let before = handles();
    assert!(
        before.contains(&original) && !before.contains(&PREFERRED),
        "the original key is persisted and the handle this test uses is free: {before:x?}"
    );
    let record_path = irlume_common::state_dir().join("tpm-storage-key");
    // Whether the template key and the login password unseal to what
    // was sealed, compared here so that no assertion prints a secret.
    // `load_key` moves the envelope when a move is available, as the
    // start's move does; each read follows a start whose move found
    // nothing to move (asserted below).
    let unsealed = || {
        (
            crate::template_key::load_key("alice")
                .map(|unsealed| unsealed.as_slice() == key.as_slice()),
            crate::keyring::unseal_password("alice")
                .map(|unsealed| unsealed.as_slice() == b"alice-password"),
        )
    };
    let due = retirement_due(b"alice-password");
    let marked = record_value();
    let due_handles = handles();

    // Boot A's record with a newer release's version.
    let newer =
        serde_json::to_vec_pretty(&with_field(&marked, "version", json!(2))).unwrap_or_default();
    let newer_written = std::fs::write(&record_path, &newer);
    let newer_first = start_in(&boot, &["alice"]);
    let newer_first_handles = handles();
    let newer_first_unsealed = unsealed();
    let newer_later = start_in(BOOT_B, &["alice"]);
    // The first case's starts persisted, evicted and moved nothing
    // (asserted below); this writes over the record they changed. The
    // first half of the bytes boot A wrote, which does not parse.
    let cut = due.written[..due.written.len() / 2].to_vec();
    let cut_written = std::fs::write(&record_path, &cut);
    let cut_first = start_in(&boot, &["alice"]);
    let cut_first_handles = handles();
    let cut_first_unsealed = unsealed();
    let cut_later = start_in(BOOT_B, &["alice"]);
    let cut_after_that = start_in(BOOT_C, &["alice"]);
    let after_retirement = handles();
    let after_retirement_unsealed = unsealed();

    let removed = evict_da_exempt_srks();
    let put_back = seal_with_pcrs(b"puts the original key back", &[]);
    let after = handles();
    drop(dirs);

    due.check(PREFERRED);
    // The state before each case.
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
        newer_written.is_ok() && serde_json::from_slice::<storage_key::Record>(&newer).is_ok(),
        "boot A's record with a newer version is in place, and parses as a record"
    );
    assert!(
        cut_written.is_ok()
            && !cut.is_empty()
            && serde_json::from_slice::<serde_json::Value>(&cut).is_err(),
        "the first half of boot A's record is in place, and does not parse"
    );
    let unused_since_this_boot = Census::Unused {
        since: boot.clone(),
    };
    let rebuilt = json!({
        "version": 1,
        "persisted": marked["persisted"],
        "unused_since": boot,
    });
    let recorded_again = with_field(&rebuilt, "original", marked["original"].clone());
    for (case, first, first_handles, first_unsealed, later) in [
        (
            "a newer release's record",
            newer_first,
            newer_first_handles,
            newer_first_unsealed,
            newer_later,
        ),
        (
            "a record cut short",
            cut_first,
            cut_first_handles,
            cut_first_unsealed,
            cut_later,
        ),
    ] {
        // The first start in this boot.
        let (ensured, first) = first.settled(&[None]);
        assert!(
            matches!(
                ensured.expect("the start-up step"),
                (Some(Outcome::Adopted { handle }), true) if handle == PREFERRED
            ),
            "{case}: the start-up step reads no record, derives the DA-exempt key and \
             adopts the copy at its handle"
        );
        assert_eq!(
            first.census, unused_since_this_boot,
            "{case}: the census marks this boot"
        );
        assert_eq!(
            (first.retirement, first.calls),
            (None, (0, 0)),
            "{case}: no proof and no eviction"
        );
        assert_eq!(
            first.saves,
            [rebuilt.clone()],
            "{case}: the census writes the mark of this boot"
        );
        assert_eq!(
            first.record, rebuilt,
            "{case}: the record holds the DA-exempt key and the mark of this boot only"
        );
        assert_eq!(
            first_handles, due_handles,
            "{case}: nothing is persisted or evicted"
        );
        assert!(
            matches!(first_unsealed, (Ok(true), Ok(true))),
            "{case}: the template key and the login password unseal: {first_unsealed:?}"
        );
        // The first start in boot B.
        let (ensured, later) = later.settled(&[None]);
        assert!(
            matches!(
                ensured.expect("the start-up step"),
                (Some(Outcome::Present { handle }), true) if handle == PREFERRED
            ),
            "{case}: the start-up step finds the DA-exempt key and derives the original key \
             to record it"
        );
        assert_eq!(
            later.census, unused_since_this_boot,
            "{case}: the mark of this boot stands"
        );
        assert_eq!(
            (later.retirement, later.calls),
            (None, (0, 0)),
            "{case}: a start that derived a key retires nothing"
        );
        assert_eq!(
            later.saves,
            Vec::<serde_json::Value>::new(),
            "{case}: the census writes no record"
        );
        assert_eq!(
            later.record, recorded_again,
            "{case}: the original key is recorded again as boot A's record had it"
        );
    }
    // From the record cut short, the start in boot C.
    let after_that = cut_after_that.present(PREFERRED, &[None]);
    assert_eq!(
        after_that.census, unused_since_this_boot,
        "the mark of this boot stands"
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
            with_field(
                &recorded_again,
                "retirement_attempt",
                json!({ "boot_id": BOOT_C })
            ),
            recorded_again.clone(),
        ],
        "the attempt, then the record as the start before wrote it"
    );
    assert_eq!(
        after_that.record, recorded_again,
        "the record as the start before wrote it"
    );
    assert!(
        !after_retirement.contains(&original) && after_retirement.contains(&PREFERRED),
        "the original key is evicted and the DA-exempt key stays: {after_retirement:x?}"
    );
    assert!(
        matches!(after_retirement_unsealed, (Ok(true), Ok(true))),
        "the template key and the login password unseal after the retirement: \
         {after_retirement_unsealed:?}"
    );
    assert_eq!(removed.expect("evict"), vec![PREFERRED]);
    assert!(put_back.is_ok());
    assert_eq!(
        after, before,
        "the test leaves the TPM's handles as it found them"
    );
}

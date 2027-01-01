// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
thread_local! { static TICK: std::cell::Cell<u64> = const { std::cell::Cell::new(100) }; }
static SERIAL: AtomicU64 = AtomicU64::new(0);
fn now() -> io::Result<Tick> {
    Ok(Tick {
        boot: "00000000-0000-0000-0000-000000000001".into(),
        nanos: TICK.get() * NANOS,
    })
}
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "irlume-reset-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn store(&self) -> Store {
        Store {
            parent: self.0.clone(),
            // SAFETY: geteuid has no preconditions.
            owner: unsafe { libc::geteuid() },
        }
    }
    fn identity(&self) -> Account {
        Account {
            uid: 1234,
            name: "fixture".into(),
        }
    }
    fn open(&self) -> Recovery {
        Recovery::begin(self.store(), self.identity(), now, write_atomic_reporting).unwrap()
    }
    fn plant_face(&self) {
        let s = self.store();
        let d = s.lock().unwrap();
        let mut r = Record::empty(&self.identity());
        r.strikes = 4;
        s.commit(&d, &r, write_atomic_reporting).unwrap();
    }
    fn face(&self) -> Record {
        let s = self.store();
        let d = s.lock().unwrap();
        s.read(&d, &self.identity()).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn reset_requires_verified_password_and_preserves_face_on_refusal() {
    let f = Fixture::new();
    f.plant_face();
    let gate = f.open();
    assert!(gate
        .reset(false, || true, || Err("wrong password"))
        .is_err());
    assert_eq!(f.face().strikes, 4);
    gate.reset(false, || true, || Ok(())).unwrap();
    assert_eq!(f.face().strikes, 0);
}

#[test]
fn cumulative_status_does_not_migrate_legacy_and_verified_reset_starts_epoch() {
    let _env = crate::test_support::env_read();
    let f = Fixture::new();
    {
        let gate = f.open();
        assert_eq!(
            gate.status().unwrap().face_budget.unsuccessful_requests,
            None
        );
        assert!(!f.0.join("retry/1234.json").exists());
    }
    f.plant_face();
    let before = std::fs::read(f.0.join("retry/1234.json")).unwrap();
    let gate = f.open();
    assert_eq!(
        gate.status().unwrap().face_budget.unsuccessful_requests,
        None
    );
    assert_eq!(std::fs::read(f.0.join("retry/1234.json")).unwrap(), before);
    gate.reset(false, || true, || Ok(())).unwrap();
    assert_eq!(
        gate.status().unwrap().face_budget.unsuccessful_requests,
        Some(0)
    );
    assert_eq!(f.face().version, 2);
}

#[test]
fn cumulative_face_exhaustion_does_not_exhaust_password_recovery() {
    let _env = crate::test_support::env_read();
    let f = Fixture::new();
    {
        let s = f.store();
        let d = s.lock().unwrap();
        let mut face = Record::reset(&f.identity());
        face.budget.as_mut().unwrap().unsuccessful_requests = FACE_LIMIT;
        s.commit(&d, &face, write_atomic_reporting).unwrap();
    }
    let gate = f.open();
    let status = gate.status().unwrap();
    assert!(status.face_budget.reset_required);
    assert!(!status.recovery_required);
    assert_eq!(status.recovery_failures, 0);
    gate.reset(false, || true, || Err("synthetic refusal"))
        .unwrap_err();
    assert_eq!(
        gate.status().unwrap().face_budget.unsuccessful_requests,
        Some(50)
    );
    gate.reset(false, || true, || Ok(())).unwrap();
    assert_eq!(
        gate.status().unwrap().face_budget.unsuccessful_requests,
        Some(0)
    );
}
#[test]
fn reset_admin_override_does_not_call_password_verifier() {
    let f = Fixture::new();
    f.plant_face();
    f.open()
        .reset(
            true,
            || true,
            || panic!("root override must not call verifier"),
        )
        .unwrap();
    assert_eq!(f.face().strikes, 0);
}
#[test]
fn cancelled_reset_does_not_clear_history() {
    let f = Fixture::new();
    f.plant_face();
    assert!(f
        .open()
        .reset(
            false,
            || false,
            || panic!("inactive request must not verify")
        )
        .is_err());
    assert_eq!(f.face().strikes, 4);
}

#[test]
fn reset_budget_survives_reopen_and_delays_every_attempt_after_five() {
    let f = Fixture::new();
    for n in 1..=50 {
        let gate = f.open();
        assert!(gate.reset(false, || true, || Err("wrong")).is_err());
        assert_eq!(gate.status().unwrap().recovery_failures, n);
        if n >= 5 {
            assert!(gate
                .reset(false, || true, || panic!("cooldown must block verifier"))
                .is_err());
            TICK.set(TICK.get() + 30);
        }
    }
    let gate = f.open();
    assert!(gate.status().unwrap().recovery_required);
    assert!(gate
        .reset(false, || true, || panic!("ceiling must block verifier"))
        .is_err());
    gate.reset(true, || true, || panic!("administrator override"))
        .unwrap();
    assert_eq!(gate.status().unwrap().recovery_failures, 0);
}
#[test]
fn interrupted_verifier_keeps_a_durable_charge() {
    let f = Fixture::new();
    f.plant_face();
    let gate = f.open();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = gate.reset(false, || true, || panic!("interrupted verifier"));
    }));
    assert!(result.is_err());
    drop(gate);
    assert_eq!(f.open().status().unwrap().recovery_failures, 1);
    assert_eq!(f.face().strikes, 4);
}
#[test]
fn face_and_recovery_operations_cannot_overlap() {
    let f = Fixture::new();
    let face = f.store().operation(&f.identity()).unwrap();
    assert!(Recovery::begin(f.store(), f.identity(), now, write_atomic_reporting).is_err());
    drop(face);
    let gate = f.open();
    assert!(f.store().operation(&f.identity()).is_err());
    drop(gate);
    assert!(f.store().operation(&f.identity()).is_ok());
}
fn fail_face(path: &Path, bytes: &[u8], mode: u32) -> io::Result<AtomicWrite> {
    if path.file_name().unwrap() == "1234.json" {
        return Err(io::Error::other("face write failed"));
    }
    write_atomic_reporting(path, bytes, mode)
}
#[test]
fn reset_write_failure_preserves_face_and_does_not_replenish_password_guesses() {
    let f = Fixture::new();
    f.plant_face();
    let gate = Recovery::begin(f.store(), f.identity(), now, fail_face).unwrap();
    assert!(gate.reset(false, || true, || Ok(())).is_err());
    assert_eq!(f.face().strikes, 4);
    assert_eq!(gate.status().unwrap().recovery_failures, 1);
}
#[test]
fn successful_password_with_expired_request_does_not_reset_face() {
    let f = Fixture::new();
    f.plant_face();
    let gate = f.open();
    let calls = std::cell::Cell::new(0);
    assert!(gate
        .reset(
            false,
            || {
                calls.set(calls.get() + 1);
                calls.get() < 3
            },
            || Ok(())
        )
        .is_err());
    assert_eq!(f.face().strikes, 4);
    assert_eq!(gate.status().unwrap().recovery_failures, 1);
}
#[test]
fn malformed_recovery_state_is_never_replaced_with_empty_history() {
    let f = Fixture::new();
    f.plant_face();
    let gate = f.open();
    let dir = gate.store.lock().unwrap();
    write_atomic_reporting(&gate.path(&dir), br#"{"version":99}"#, 0o600).unwrap();
    drop(dir);
    assert!(gate
        .reset(false, || true, || panic!("unsafe state must not verify"))
        .is_err());
    assert!(gate
        .reset(true, || true, || panic!("unsafe state must not verify"))
        .is_err());
    assert_eq!(f.face().strikes, 4);
}

#[test]
fn recovery_cooldown_rearms_after_reboot_without_replenishing_attempts() {
    let f = Fixture::new();
    let gate = f.open();
    for _ in 0..5 {
        assert!(gate.reset(false, || true, || Err("wrong")).is_err());
    }
    let dir = gate.store.lock().unwrap();
    let mut record = gate.read(&dir).unwrap();
    record.cooldown.as_mut().unwrap().boot_id = "00000000-0000-0000-0000-000000000002".into();
    gate.commit(&dir, &record).unwrap();
    drop(dir);
    let status = gate.status().unwrap();
    assert_eq!(status.recovery_failures, 5);
    assert_eq!(status.recovery_cooldown_seconds, 30);
    assert!(gate
        .reset(
            false,
            || true,
            || panic!("reboot must not permit immediate guessing")
        )
        .is_err());
}

fn fail_reservation(_: &Path, _: &[u8], _: u32) -> io::Result<AtomicWrite> {
    Err(io::Error::other("reservation write failed"))
}
#[test]
fn failed_durable_reservation_never_invokes_password_verifier() {
    let f = Fixture::new();
    f.plant_face();
    let gate = Recovery::begin(f.store(), f.identity(), now, fail_reservation).unwrap();
    assert!(gate
        .reset(
            false,
            || true,
            || panic!("unreserved guessing must not run")
        )
        .is_err());
    assert_eq!(f.face().strikes, 4);
    assert_eq!(gate.status().unwrap().recovery_failures, 0);
}

fn fail_cleared_recovery(path: &Path, bytes: &[u8], mode: u32) -> io::Result<AtomicWrite> {
    let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    if path.file_name().unwrap() == "1234.reset.json" && value["failures"] == 0 {
        return Err(io::Error::other("recovery reset failed"));
    }
    write_atomic_reporting(path, bytes, mode)
}
#[test]
fn torn_verified_reset_reports_uncertainty_and_retains_password_charge() {
    let f = Fixture::new();
    f.plant_face();
    let gate = Recovery::begin(f.store(), f.identity(), now, fail_cleared_recovery).unwrap();
    assert_eq!(gate.reset(false, || true, || Ok(())), Err(UNCONFIRMED));
    assert_eq!(f.face().strikes, 0);
    assert_eq!(gate.status().unwrap().recovery_failures, 1);
}

// A duplicate models the shared open file description inherited across fork.
// These tests never wait for another process to exec or hide contention in a retry.
#[test]
fn operation_owner_drop_releases_lock_while_duplicate_remains_open() {
    let f = Fixture::new();
    let operation = f.store().operation(&f.identity()).unwrap();
    let duplicate = operation.try_clone().unwrap();
    assert_eq!(
        f.store().operation(&f.identity()).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(operation);
    let next = f
        .store()
        .operation(&f.identity())
        .expect("owner drop must unlock despite duplicate");
    // Closing an old, released description cannot unlock a new operation owner.
    drop(duplicate);
    assert_eq!(
        f.store().operation(&f.identity()).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(next);
    assert!(f.store().operation(&f.identity()).is_ok());
}

#[test]
fn directory_owner_drop_and_unwind_release_lock_with_duplicate() {
    for unwind in [false, true] {
        let f = Fixture::new();
        let dir = f.store().lock().unwrap();
        let duplicate = dir.try_clone().unwrap();
        let contender = File::open(f.0.join("retry")).unwrap();
        // SAFETY: contender owns a valid, independently opened directory fd.
        let blocked = unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(blocked, -1);
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        if unwind {
            assert!(std::panic::catch_unwind(move || {
                let _dir = dir;
                panic!("synthetic directory-owner unwind");
            })
            .is_err());
        } else {
            drop(dir);
        }
        // Nonblocking: a regression fails immediately instead of deadlocking.
        // SAFETY: contender still owns the same live descriptor.
        let acquired = unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(acquired, 0, "directory owner did not release its flock");
        drop(duplicate);
    }
}

#[test]
fn recovery_owner_unwind_releases_lock_but_keeps_durable_charge_with_duplicate() {
    let f = Fixture::new();
    f.plant_face();
    let gate = f.open();
    let duplicate = gate._operation.try_clone().unwrap();
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = gate.reset(false, || true, || panic!("synthetic interrupted verifier"));
        }))
        .is_err()
    );
    let reopened = f.open();
    assert_eq!(reopened.status().unwrap().recovery_failures, 1);
    assert_eq!(f.face().strikes, 4);
    drop(duplicate);
}

// What a forked child holds of an operation: a duplicate descriptor for the
// same open file description, and a guard acquired by its parent, so an owner
// pid that is not its own. No process is forked: the tests of this binary run
// on several threads, and a forked child keeps a copy of every descriptor they
// have open until it exits, which left a sibling test's peer open and failed
// its read (#1396).
#[test]
fn operation_copy_dropped_with_another_owner_pid_cannot_unlock_active_owner() {
    let f = Fixture::new();
    let operation = f.store().operation(&f.identity()).unwrap();
    let contender = File::open(f.0.join("retry/1234.operation")).unwrap();
    // SAFETY: getppid has no preconditions and never returns this process's pid.
    let owner_pid = unsafe { libc::getppid() };
    let child_copy = RetryLock {
        file: operation.try_clone().unwrap(),
        owner_pid,
    };
    drop(child_copy);
    // SAFETY: contender is a live descriptor of this test, and flock with
    // LOCK_NB is a nonblocking Linux syscall, so a regression fails here
    // instead of blocking.
    let result = unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(
        result, -1,
        "the dropped copy unlocked the active owner's lock"
    );
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        f.store().operation(&f.identity()).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(operation);
    assert!(f.store().operation(&f.identity()).is_ok());
}

#[test]
fn secret_verification_throttles_after_five_failures_and_isolates_scopes() {
    let f = Fixture::new();
    for _ in 0..5 {
        let gate = SecretVerification::begin(
            f.store(),
            f.identity(),
            SecretScope::Recovery,
            now,
            write_atomic_reporting,
        )
        .unwrap();
        gate.reserve_attempt().unwrap();
        gate.record_failure().unwrap();
    }
    // 6th attempt in the Recovery scope must be blocked by the 30s cooldown.
    let gate = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Recovery,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    assert_eq!(gate.reserve_attempt(), Err(SECRET_BLOCKED));
    drop(gate);

    // Succeeding in the Seal scope must NOT clear the Recovery scope cooldown.
    let seal = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Seal,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    seal.reserve_attempt().unwrap();
    seal.record_success().unwrap();
    drop(seal);

    let gate = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Recovery,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    assert_eq!(gate.reserve_attempt(), Err(SECRET_BLOCKED));
}

#[test]
fn release_reservation_undoes_only_pending_attempt_and_preserves_prior_failures() {
    let f = Fixture::new();
    for _ in 0..4 {
        let gate = SecretVerification::begin(
            f.store(),
            f.identity(),
            SecretScope::Seal,
            now,
            write_atomic_reporting,
        )
        .unwrap();
        gate.reserve_attempt().unwrap();
        gate.record_failure().unwrap();
    }
    // Reserve a 5th attempt, then release it as a transient contention error:
    // the 4 prior failures must stay intact without arming a cooldown.
    let transient = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Seal,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    transient.reserve_attempt().unwrap();
    transient.release_reservation().unwrap();
    drop(transient);

    // One more real failure reaches 5 and arms the cooldown.
    let fifth = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Seal,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    fifth.reserve_attempt().unwrap();
    fifth.record_failure().unwrap();
    drop(fifth);

    let blocked = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Seal,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    assert_eq!(blocked.reserve_attempt(), Err(SECRET_BLOCKED));
}

#[test]
fn admin_reset_unblocks_exhausted_secret_verification_while_non_admin_does_not() {
    let f = Fixture::new();
    // Exhaust Recovery scope all the way to the hard LIMIT (50 failures).
    for n in 1..=LIMIT {
        let gate = SecretVerification::begin(
            f.store(),
            f.identity(),
            SecretScope::Recovery,
            now,
            write_atomic_reporting,
        )
        .unwrap();
        gate.reserve_attempt().unwrap();
        gate.record_failure().unwrap();
        if n >= 5 {
            TICK.set(TICK.get() + 30);
        }
    }
    // Also put Seal and Disarm into cooldown.
    for scope in [SecretScope::Seal, SecretScope::Disarm] {
        for _ in 0..5 {
            let gate = SecretVerification::begin(
                f.store(),
                f.identity(),
                scope,
                now,
                write_atomic_reporting,
            )
            .unwrap();
            gate.reserve_attempt().unwrap();
            gate.record_failure().unwrap();
        }
    }
    // Even well past any cooldown window, the LIMIT=50 ceiling stays blocked.
    TICK.set(TICK.get() + 3600);
    {
        let gate = SecretVerification::begin(
            f.store(),
            f.identity(),
            SecretScope::Recovery,
            now,
            write_atomic_reporting,
        )
        .unwrap();
        assert_eq!(gate.reserve_attempt(), Err(SECRET_BLOCKED));
    }

    // Non-admin Recovery::reset(false, ...) must NOT clear SecretVerification.
    f.open().reset(false, || true, || Ok(())).unwrap();
    {
        let gate = SecretVerification::begin(
            f.store(),
            f.identity(),
            SecretScope::Recovery,
            now,
            write_atomic_reporting,
        )
        .unwrap();
        assert_eq!(
            gate.reserve_attempt(),
            Err(SECRET_BLOCKED),
            "non-admin reset must not clear exhausted secret verification"
        );
    }

    // Admin Recovery::reset(true, ...) clears all three SecretVerification scopes.
    f.open()
        .reset(true, || true, || panic!("admin override must not verify"))
        .unwrap();
    for scope in SecretScope::ALL {
        let gate =
            SecretVerification::begin(f.store(), f.identity(), scope, now, write_atomic_reporting)
                .unwrap();
        assert!(
            gate.reserve_attempt().is_ok(),
            "admin reset must unblock {scope:?}"
        );
        gate.record_success().unwrap();
    }
}

fn fail_secret_clear_pre_rename(path: &Path, bytes: &[u8], mode: u32) -> io::Result<AtomicWrite> {
    let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    if path.file_name().unwrap() == "1234.secret-recovery.json" && value["failures"] == 0 {
        return Err(io::Error::other("simulated pre-rename failure"));
    }
    write_atomic_reporting(path, bytes, mode)
}

fn uncertain_secret_clear_dir_sync(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> io::Result<AtomicWrite> {
    let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let res = write_atomic_reporting(path, bytes, mode)?;
    if path.file_name().unwrap() == "1234.secret-recovery.json" && value["failures"] == 0 {
        return Ok(AtomicWrite::VisibleNotDurable(io::Error::other(
            "simulated directory sync uncertainty",
        )));
    }
    Ok(res)
}

fn failing_clock() -> io::Result<Tick> {
    Err(io::Error::other("simulated clock read failure"))
}

#[test]
fn secret_verification_settlement_reports_pre_rename_and_sync_uncertain_failures() {
    // 1. Pre-rename failure on clear after successful verification: returns
    // SettlementStage::Commit, emits one bounded warning, and preserves the
    // conservative pending charge on disk.
    let f = Fixture::new();
    let gate = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Recovery,
        now,
        fail_secret_clear_pre_rename,
    )
    .unwrap();
    gate.reserve_attempt().unwrap();
    let err = gate.record_success().unwrap_err();
    assert_eq!(err, SettlementStage::Commit);
    let line = format_settlement_failure("RecoveryRestore", "clear", SecretScope::Recovery, err);
    assert!(line.contains("RecoveryRestore"));
    assert!(line.contains("secret-recovery"));
    assert!(line.contains("stage=commit"));
    warn_settlement_failure("RecoveryRestore", "clear", SecretScope::Recovery, err);
    drop(gate);

    // Reopen fixture: conservative pending failure from reservation stays on disk.
    let reopened = SecretVerification::begin(
        f.store(),
        f.identity(),
        SecretScope::Recovery,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    let dir = reopened.store.lock().unwrap();
    let stored = reopened.read(&dir).unwrap();
    assert_eq!(stored.failures, 1);
    assert!(stored.pending);
    drop(dir);
    drop(reopened);

    // 2. Uncertain directory sync (VisibleNotDurable) on clear after successful
    // verification: returns SettlementStage::SyncUncertain, emits one warning,
    // and reopening observes the visible cleared state on disk.
    let f2 = Fixture::new();
    let gate2 = SecretVerification::begin(
        f2.store(),
        f2.identity(),
        SecretScope::Recovery,
        now,
        uncertain_secret_clear_dir_sync,
    )
    .unwrap();
    gate2.reserve_attempt().unwrap();
    let err2 = gate2.record_success().unwrap_err();
    assert_eq!(err2, SettlementStage::SyncUncertain);
    let line2 = format_settlement_failure("RecoveryRestore", "clear", SecretScope::Recovery, err2);
    assert!(line2.contains("RecoveryRestore"));
    assert!(line2.contains("secret-recovery"));
    assert!(line2.contains("stage=sync-uncertain"));
    warn_settlement_failure("RecoveryRestore", "clear", SecretScope::Recovery, err2);
    drop(gate2);

    let reopened2 = SecretVerification::begin(
        f2.store(),
        f2.identity(),
        SecretScope::Recovery,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    let dir2 = reopened2.store.lock().unwrap();
    let stored2 = reopened2.read(&dir2).unwrap();
    assert_eq!(stored2.failures, 0);
    assert!(!stored2.pending);
    drop(dir2);
    drop(reopened2);

    // 3. Failure-settlement clock error and admin-clear error report exact stages.
    let f3 = Fixture::new();
    let gate3 = SecretVerification::begin(
        f3.store(),
        f3.identity(),
        SecretScope::Recovery,
        now,
        write_atomic_reporting,
    )
    .unwrap();
    gate3.reserve_attempt().unwrap();
    drop(gate3);

    let broken_clock = SecretVerification::begin(
        f3.store(),
        f3.identity(),
        SecretScope::Recovery,
        failing_clock,
        write_atomic_reporting,
    )
    .unwrap();
    assert_eq!(broken_clock.record_failure(), Err(SettlementStage::Clock));
    drop(broken_clock);

    let admin_fail = SecretVerification::begin(
        f3.store(),
        f3.identity(),
        SecretScope::Recovery,
        now,
        fail_secret_clear_pre_rename,
    )
    .unwrap();
    assert_eq!(admin_fail.clear_existing(), Err(SettlementStage::Commit));
    drop(admin_fail);

    // Admin clear on a missing file succeeds quietly.
    let f4 = Fixture::new();
    let admin_empty = SecretVerification::begin(
        f4.store(),
        f4.identity(),
        SecretScope::Recovery,
        now,
        fail_secret_clear_pre_rename,
    )
    .unwrap();
    assert_eq!(admin_empty.clear_existing(), Ok(()));
}

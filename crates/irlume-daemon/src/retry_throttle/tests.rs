// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use irlume_auth::OutcomeKind as Kind;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};

mod contention;

const BOOT: &str = "00000000-0000-4000-8000-000000000001";
const NEXT_BOOT: &str = "00000000-0000-4000-8000-000000000002";
const POLICY: Policy = Policy {
    limit: 3,
    seconds: 30,
};

fn now() -> io::Result<Tick> {
    Ok(Tick {
        boot: BOOT.into(),
        nanos: 100 * NANOS,
    })
}
fn later() -> io::Result<Tick> {
    Ok(Tick {
        boot: BOOT.into(),
        nanos: 131 * NANOS,
    })
}
fn reboot() -> io::Result<Tick> {
    Ok(Tick {
        boot: NEXT_BOOT.into(),
        nanos: NANOS,
    })
}
fn bad_clock() -> io::Result<Tick> {
    Err(io::Error::other("synthetic clock failure"))
}
fn bad_boot() -> io::Result<Tick> {
    Ok(Tick {
        boot: "invalid".into(),
        nanos: 0,
    })
}
fn overflow() -> io::Result<Tick> {
    Ok(Tick {
        boot: BOOT.into(),
        nanos: u64::MAX,
    })
}
fn before_rename(_: &Path, _: &[u8], _: u32) -> io::Result<AtomicWrite> {
    Err(io::Error::other("synthetic pre-publication failure"))
}
fn after_rename(path: &Path, bytes: &[u8], mode: u32) -> io::Result<AtomicWrite> {
    // Real atomic publication, then inject the writer's uncertain-durability
    // result at its boundary. This tests caller semantics, not kernel fsync faults.
    write_atomic_reporting(path, bytes, mode)?;
    Ok(AtomicWrite::VisibleNotDurable(io::Error::other(
        "synthetic fsync failure",
    )))
}

fn outcome(kind: Kind) -> irlume_auth::Outcome {
    let live = matches!(kind, Kind::Granted | Kind::BelowThreshold);
    irlume_auth::Outcome {
        granted: kind == Kind::Granted,
        live,
        score: if live { 0.5 } else { 0.0 },
        reason: "synthetic outcome; classify by type".into(),
        kind,
        cause: None,
    }
}
fn account_one() -> Account {
    Account {
        uid: 1001,
        name: "synthetic-one".into(),
    }
}

struct Fixture {
    store: Store,
}
impl Fixture {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = std::env::temp_dir().join(format!(
            "irlume-retry-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        Self {
            store: Store {
                parent,
                // SAFETY: geteuid has no preconditions.
                owner: unsafe { libc::geteuid() },
            },
        }
    }
    fn path(&self) -> PathBuf {
        self.store.parent.join("retry/1001.json")
    }
    fn check(&self) -> bool {
        self.store
            .check(&account_one(), POLICY, now, write_atomic_reporting)
            .unwrap()
    }
    fn record(&self, kind: Kind) {
        self.store
            .record(
                &account_one(),
                POLICY,
                &outcome(kind),
                now,
                write_atomic_reporting,
            )
            .unwrap();
    }
    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.path()).unwrap()
    }
    fn saved(&self) -> Record {
        serde_json::from_slice(&self.bytes()).unwrap()
    }
    fn plant(&self, bytes: &[u8]) {
        let dir = self.store.lock().unwrap();
        write_atomic_reporting(&Store::path(&dir, &account_one()), bytes, 0o600).unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.store.parent).unwrap();
    }
}

#[test]
fn cumulative_reservation_survives_abandoned_requests() {
    let f = Fixture::new();
    cumulative::TIME.set(100);
    for _ in 0..50 {
        let attempt = cumulative::start_attempt(&f)
            .unwrap()
            .expect("within budget");
        drop(attempt);
        f.store
            .check(
                &account_one(),
                POLICY,
                cumulative::clock,
                write_atomic_reporting,
            )
            .unwrap();
        cumulative::TIME.set(cumulative::TIME.get() + 31);
    }
    assert!(
        cumulative::start_attempt(&f).unwrap().is_none(),
        "51st abandoned request must not admit face work"
    );
    assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 50);
}

#[test]
fn runtime_unavailable_finishes_reserved_request_with_one_charge_and_strike() {
    let fixture = Fixture::new();
    cumulative::TIME.set(100);
    let attempt = cumulative::start_attempt(&fixture)
        .unwrap()
        .expect("within the durable budget");
    attempt.denied(&outcome(Kind::RuntimeUnavailable)).unwrap();

    let recorded = fixture.saved();
    let budget = recorded.budget.unwrap();
    assert_eq!(budget.unsuccessful_requests, 1);
    assert!(!budget.pending);
    assert_eq!(recorded.strikes, 1);
    assert!(recorded.cooldown.is_none());
    assert!(fixture.store.operation(&account_one()).is_ok());

    let presence = cumulative::start_attempt(&fixture)
        .unwrap()
        .expect("a second reserved request");
    presence.denied(&outcome(Kind::NoFace)).unwrap();
    let recorded = fixture.saved();
    assert_eq!(recorded.budget.unwrap().unsuccessful_requests, 2);
    assert_eq!(
        recorded.strikes, 1,
        "presence neither adds nor clears strikes"
    );
}

// Migrated original consent-throttle regressions: the real persistent store now
// replaces direct inspection/deletion of a process-local map.
#[test]
fn rate_throttle_outcome_classes_preserve_rejection_policy() {
    for (kind, limited) in [
        (Kind::Granted, false),
        (Kind::NoFace, false),
        (Kind::Uncertain, false),
        (Kind::RgbPadPending, false),
        (Kind::SpoofNoIrFace, false),
        (Kind::SetupUnavailable, false),
        (Kind::Spoof, true),
        (Kind::BelowThreshold, true),
        (Kind::DeadlineExpired, true),
        (Kind::RuntimeUnavailable, true),
        (Kind::OtherDeny, true),
    ] {
        let f = Fixture::new();
        let policy = Policy { limit: 1, ..POLICY };
        f.store
            .record(
                &account_one(),
                policy,
                &outcome(kind),
                now,
                write_atomic_reporting,
            )
            .unwrap();
        assert_eq!(
            f.store
                .check(&account_one(), policy, now, write_atomic_reporting)
                .unwrap(),
            limited,
            "{kind:?}"
        );
        if matches!(
            kind,
            Kind::NoFace
                | Kind::Uncertain
                | Kind::RgbPadPending
                | Kind::SpoofNoIrFace
                | Kind::SetupUnavailable
        ) {
            assert!(
                !f.path().exists(),
                "ignored outcomes must not create records"
            );
        }
    }

    // Closed-lid refusals carry OutcomeCause::LidClosed under
    // OutcomeKind::SetupUnavailable and must remain strike-exempt.
    let f = Fixture::new();
    let policy = Policy { limit: 1, ..POLICY };
    let lid_closed = irlume_auth::Outcome {
        cause: Some(irlume_common::OutcomeCause::LidClosed),
        ..outcome(Kind::SetupUnavailable)
    };
    f.store
        .record(
            &account_one(),
            policy,
            &lid_closed,
            now,
            write_atomic_reporting,
        )
        .unwrap();
    assert!(!f
        .store
        .check(&account_one(), policy, now, write_atomic_reporting)
        .unwrap());
    assert!(!f.path().exists());
}

#[test]
fn terminal_diagnostic_classes_preserve_existing_other_deny_accounting() {
    for kind in [Kind::DeadlineExpired, Kind::RuntimeUnavailable] {
        for strikes in [0, 2, 3] {
            let old = Fixture::new();
            let classified = Fixture::new();
            for _ in 0..strikes {
                old.record(Kind::OtherDeny);
                classified.record(Kind::OtherDeny);
            }
            old.record(Kind::OtherDeny);
            classified.record(kind);
            assert_eq!(
                old.bytes(),
                classified.bytes(),
                "{kind:?}, strikes: {strikes}"
            );
            assert_eq!(old.check(), classified.check());
        }
    }
}

#[test]
fn pending_pad_preserves_uncertain_strikes_and_cumulative_request_charge() {
    for strikes in [0, 2, 3] {
        let old = Fixture::new();
        let pending = Fixture::new();
        for _ in 0..strikes {
            old.record(Kind::Spoof);
            pending.record(Kind::Spoof);
        }
        old.record(Kind::Uncertain);
        pending.record(Kind::RgbPadPending);
        if strikes == 0 {
            assert!(!old.path().exists() && !pending.path().exists());
        } else {
            assert_eq!(old.bytes(), pending.bytes());
        }
        assert_eq!(old.check(), pending.check());
    }
    cumulative::TIME.set(100);
    let old = Fixture::new();
    let pending = Fixture::new();
    old.record(Kind::Spoof);
    pending.record(Kind::Spoof);
    for count in 1..=50 {
        cumulative::start_attempt(&old)
            .unwrap()
            .unwrap()
            .denied(&outcome(Kind::Uncertain))
            .unwrap();
        cumulative::start_attempt(&pending)
            .unwrap()
            .unwrap()
            .denied(&outcome(Kind::RgbPadPending))
            .unwrap();
        assert_eq!(old.bytes(), pending.bytes(), "request {count}");
        let saved = pending.saved();
        assert_eq!(
            saved.strikes, 1,
            "incomplete PAD neither adds nor clears strikes"
        );
        let budget = saved.budget.unwrap();
        assert_eq!(budget.unsuccessful_requests, count);
        assert!(!budget.pending);
    }
    assert!(cumulative::start_attempt(&old).unwrap().is_none());
    assert!(cumulative::start_attempt(&pending).unwrap().is_none());
}

#[test]
fn setup_unavailable_preserves_missing_partial_and_cooldown_history() {
    for live in [false, true] {
        for strikes in [0, 2, 3] {
            let f = Fixture::new();
            for _ in 0..strikes {
                f.record(Kind::BelowThreshold);
            }
            let before = (strikes > 0).then(|| f.bytes());
            let refusal = irlume_auth::Outcome {
                // A configuration change can also be caught by the defensive
                // post-match consent check. It must not reset earlier strikes.
                live,
                score: if live { 0.9 } else { 0.0 },
                ..outcome(Kind::SetupUnavailable)
            };
            assert!(!irlume_auth::presence_retryable(&refusal));
            for _ in 0..6 {
                f.store
                    .record(&account_one(), POLICY, &refusal, bad_clock, before_rename)
                    .expect("setup refusal must not reach the clock or writer");
                match &before {
                    Some(bytes) => assert_eq!(&f.bytes(), bytes),
                    None => assert!(!f.path().exists()),
                }
            }
            // Real rejections still consume the original remaining budget.
            for _ in strikes..3 {
                f.record(Kind::Spoof);
            }
            assert!(f.check());
        }
    }
}

#[test]
fn rate_throttle_trips_after_the_limit_and_resets_on_grant() {
    let f = Fixture::new();
    assert!(!f.check());
    f.record(Kind::Spoof);
    f.record(Kind::Spoof);
    assert!(!f.check());
    f.record(Kind::Spoof);
    assert!(f.check());
    f.record(Kind::Granted);
    assert!(!f.check());
    let absent = Fixture::new();
    for _ in 0..10 {
        absent.record(Kind::NoFace);
    }
    assert!(!absent.check());
    assert!(!absent.path().exists());
    f.record(Kind::Spoof);
    let before = f.bytes();
    // Zero no longer bypasses storage: configured policy falls back safely.
    let (safe, invalid_setting) = Policy::parse("0", "30");
    assert!(invalid_setting);
    assert_eq!(safe.limit, 5);
    f.store
        .record(
            &account_one(),
            safe,
            &outcome(Kind::Granted),
            bad_clock,
            before_rename,
        )
        .unwrap_err();
    assert!(f
        .store
        .check(&account_one(), safe, bad_clock, before_rename)
        .is_err());
    assert_eq!(f.bytes(), before, "failed persistence must retain history");
}

mod cumulative {
    use super::*;
    thread_local! { pub(super) static TIME: std::cell::Cell<u64> = const { std::cell::Cell::new(100) }; }
    pub(super) fn clock() -> io::Result<Tick> {
        Ok(Tick {
            boot: BOOT.into(),
            nanos: TIME.get() * NANOS,
        })
    }
    fn store(f: &Fixture) -> Store {
        Store {
            parent: f.store.parent.clone(),
            owner: f.store.owner,
        }
    }
    pub(super) fn start_attempt(f: &Fixture) -> io::Result<Option<FaceAttempt>> {
        FaceAttempt::begin(
            store(f),
            account_one(),
            POLICY,
            clock,
            write_atomic_reporting,
        )
    }

    #[test]
    fn neutral_requests_are_charged_and_fiftieth_success_resets() {
        let f = Fixture::new();
        for n in 1..50 {
            start_attempt(&f)
                .unwrap()
                .unwrap()
                .denied(&outcome(Kind::NoFace))
                .unwrap();
            assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, n);
        }
        let successful = start_attempt(&f).unwrap().unwrap();
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 50);
        successful.delivered().unwrap();
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 0);
        assert!(start_attempt(&f).unwrap().is_some());
    }

    #[test]
    fn reservation_write_failures_never_admit_work() {
        for writer in [before_rename as Writer, after_rename as Writer] {
            let f = Fixture::new();
            assert!(FaceAttempt::begin(store(&f), account_one(), POLICY, clock, writer).is_err());
            if f.path().exists() {
                assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
            }
        }
    }

    #[test]
    fn prospective_migration_preserves_short_history() {
        let f = Fixture::new();
        f.record(Kind::Spoof);
        f.record(Kind::Spoof);
        assert_eq!(f.saved().version, 1);
        assert!(f.saved().budget.is_none());
        let attempt = start_attempt(&f).unwrap().unwrap();
        let saved = f.saved();
        assert_eq!(saved.version, 2);
        assert_eq!(saved.strikes, 2);
        assert_eq!(saved.budget.unwrap().unsuccessful_requests, 1);
        drop(attempt);
    }

    #[test]
    fn owner_blocks_recovery_and_drop_releases_without_reset() {
        let f = Fixture::new();
        let attempt = start_attempt(&f).unwrap().unwrap();
        assert!(f.store.operation(&account_one()).is_err());
        drop(attempt);
        assert!(f.store.operation(&account_one()).is_ok());
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
    }

    #[test]
    fn invalid_configuration_uses_safe_defaults_without_disable() {
        for limit in ["0", "6", "-1", "wat", "4294967296"] {
            let (p, invalid) = Policy::parse(limit, "30");
            assert!(invalid);
            assert_eq!(p.limit, 5);
        }
        for seconds in ["0", "29", "86401", "-1", "18446744073709551616"] {
            let (p, invalid) = Policy::parse("5", seconds);
            assert!(invalid);
            assert_eq!(p.seconds, 30);
        }
        assert_eq!(
            Policy::parse("1", "86400"),
            (
                Policy {
                    limit: 1,
                    seconds: 86400
                },
                false
            )
        );
    }

    fn grant_reply(f: &Fixture) -> crate::WorkerReply {
        crate::WorkerReply {
            response: crate::Response::AuthResult {
                granted: true,
                score: 1.0,
                live: true,
                reason: "synthetic".into(),
                declined_by_gesture: false,
                refused_by_policy: false,
                situation: String::new(),
                cause: None,
                tier: None,
            },
            completion: Some(crate::FaceCompletion {
                written: None,
                face_publication: crate::FacePublicationBoundary::SyntheticReply,
                attempt: start_attempt(f).unwrap().unwrap(),
                window: irlume_auth::AuthenticationWindow::for_service(None),
                shared_unlock: None,
                withheld_line: None,
            }),
            filing: None,
            reply_facts: None,
        }
    }

    fn early_reply(f: &Fixture, credential: bool) -> crate::WorkerReply {
        let mut reply = grant_reply(f);
        if credential {
            reply.response = crate::Response::PasswordUnsealed {
                secret: irlume_common::SecretBytes::new(b"synthetic early reply".to_vec()),
                kind: irlume_common::KeyringSecretKind::LoginPassword,
                uid: None,
            };
        }
        reply
    }

    fn assert_unsent_early_reply_keeps_admission(
        f: &Fixture,
        delivery: &mut crate::Delivery<'_>,
        credential: bool,
    ) {
        let mut prepared = early_reply(f, credential);
        let completed = prepared.completion.take();
        let mut fallback = None;
        delivery.send_or_retain_completion(&prepared.response, completed, &mut fallback);
        assert!(!delivery.delivered);
        let reply = crate::WorkerReply {
            response: prepared.response.clone(),
            completion: fallback,
            filing: None,
            reply_facts: None,
        };
        drop(prepared);
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();

        let error = reply
            .respond(server)
            .expect_err("an unsent early reply must retain final peer admission");

        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        assert!(
            bytes.is_empty(),
            "no grant or credential byte may be written"
        );
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn early_reply_without_channel_retains_admission_and_charge() {
        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::early_reply_without_channel_retains_admission_and_charge",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        for credential in [false, true] {
            let f = Fixture::new();
            let mut delivery = crate::Delivery::none();
            assert_unsent_early_reply_keeps_admission(&f, &mut delivery, credential);
        }
    }

    #[test]
    fn early_reply_on_closed_channel_retains_admission_and_charge() {
        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::early_reply_on_closed_channel_retains_admission_and_charge",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        for credential in [true, false] {
            let f = Fixture::new();
            let (sender, receiver, _) = crate::worker_wait::channel(false);
            drop(receiver);
            let mut delivery = crate::Delivery::attached(&sender, std::time::Instant::now());
            assert_unsent_early_reply_keeps_admission(&f, &mut delivery, credential);
        }
    }

    #[test]
    fn ir_rate_publication_requires_both_worker_completion_and_early_write() {
        let _env = crate::test_support::env_read();
        for (early_write, engine_ok) in [(true, true), (false, true), (true, false)] {
            let f = Fixture::new();
            let mut prepared = grant_reply(&f);
            let (sender, receiver, _) = crate::worker_wait::channel(false);
            let mut delivery = crate::Delivery::attached(&sender, std::time::Instant::now());
            delivery.send_or_retain_completion(
                &prepared.response,
                prepared.completion.take(),
                &mut None,
            );
            let reply = receiver.try_recv().unwrap();
            let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
            let mut write = Some(|| reply.respond(server).unwrap());
            if early_write {
                write.take().unwrap()();
            }
            let released = if engine_ok {
                Ok((outcome(Kind::Granted), Some("checked measurement")))
            } else {
                Err(irlume_common::Error::DeadlineExpired)
            };
            let received = delivery.confirmed_renewal(released);
            if let Some(write) = write {
                write();
            }
            assert_eq!(received.is_ok(), engine_ok);
            assert_eq!(received.ok().flatten().is_some(), early_write && engine_ok);
            assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 0);
        }
    }

    #[test]
    fn ir_rate_acknowledgement_requires_a_written_live_grant() {
        let _env = crate::test_support::env_read();
        for (disconnect, reset_fails, credential) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, false, false),
        ] {
            let f = Fixture::new();
            let mut prepared = early_reply(&f, credential);
            if reset_fails {
                prepared.completion.as_mut().unwrap().attempt.writer = before_rename;
            }
            let (sender, receiver, _) = crate::worker_wait::channel(false);
            let mut delivery = crate::Delivery::attached(&sender, std::time::Instant::now());
            delivery.send_or_retain_completion(
                &prepared.response,
                prepared.completion.take(),
                &mut None,
            );
            assert!(delivery.delivered);
            assert!(
                !delivery.verification_written(),
                "queueing is not a socket acknowledgement"
            );
            let reply = receiver.try_recv().unwrap();
            let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
            if disconnect {
                client.shutdown(std::net::Shutdown::Write).unwrap();
            }
            assert_eq!(reply.respond(server).is_ok(), !disconnect);
            assert_eq!(
                delivery.verification_written(),
                !disconnect && !reset_fails && !credential
            );
        }
    }

    #[test]
    fn early_reply_channel_transfers_completion_until_successful_write() {
        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::early_reply_channel_transfers_completion_until_successful_write",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        for credential in [false, true] {
            let f = Fixture::new();
            let mut prepared = early_reply(&f, credential);
            let completed = prepared.completion.take();
            let (sender, receiver, _) = crate::worker_wait::channel(false);
            let mut delivery = crate::Delivery::attached(&sender, std::time::Instant::now());
            let mut fallback = None;
            delivery.send_or_retain_completion(&prepared.response, completed, &mut fallback);
            assert!(delivery.delivered);
            assert!(fallback.is_none());
            assert!(f.store.operation(&account_one()).is_err());
            assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
            let reply = receiver.try_recv().expect("one early reply");
            assert!(receiver.try_recv().is_err(), "only one reply is queued");
            let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();

            reply.respond(server).unwrap();

            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            let response: crate::Response = serde_json::from_slice(&bytes).unwrap();
            assert!(crate::is_face_grant(&response));
            assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 0);
            assert!(f.store.operation(&account_one()).is_ok());
        }
    }

    #[test]
    fn failed_early_handoff_journals_a_withheld_grant_only_once() {
        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::failed_early_handoff_journals_a_withheld_grant_only_once",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        for credential in [false, true] {
            let f = Fixture::new();
            let mut prepared = early_reply(&f, credential);
            let mut completed = prepared.completion.take();
            completed.as_mut().unwrap().withheld_line = Some(crate::WithheldLine {
                prefix: "irlumed: synthetic: ".into(),
                notice: false,
            });
            let (sender, receiver, _) = crate::worker_wait::channel(false);
            drop(receiver);
            let mut delivery = crate::Delivery::attached(&sender, std::time::Instant::now());
            let mut fallback = None;
            let before = irlume_common::journal_out::emitted_lines();

            delivery.send_or_retain_completion(&prepared.response, completed, &mut fallback);

            assert!(!delivery.delivered);
            let completion = fallback.expect("an unsent reply retains its completion");
            assert!(
                completion.withheld_line.is_none(),
                "the already-journaled line must be consumed"
            );
            assert_eq!(
                irlume_common::journal_out::emitted_lines() - before,
                2,
                "one channel warning and one withheld-grant line"
            );
            let ordinary = crate::WorkerReply {
                response: prepared.response.clone(),
                completion: Some(completion),
                filing: None,
                reply_facts: None,
            };
            // Replay the worker's ordinary failed send on the same channel.
            let std::sync::mpsc::SendError(mut ordinary) = sender
                .send(ordinary)
                .expect_err("the receiver is still gone");
            // Production relies on Drop; this explicit call also pins idempotence.
            ordinary.journal_unreceived();
            drop(ordinary);
            assert_eq!(
                irlume_common::journal_out::emitted_lines() - before,
                2,
                "the ordinary failed send must not duplicate the grant line"
            );
            assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
            assert!(f.store.operation(&account_one()).is_ok());
        }
    }

    #[test]
    fn delivery_success_alone_resets_and_synchronous_return_does_not() {
        let _env = crate::test_support::env_read();
        let f = Fixture::new();
        let reply = grant_reply(&f);
        assert!(f.store.operation(&account_one()).is_err());
        let _response = reply.response.clone();
        drop(reply);
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        let reply = grant_reply(&f);
        let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
        reply.respond(server).unwrap();
        let mut text = String::new();
        (&client).read_to_string(&mut text).unwrap();
        assert!(text.contains("\"granted\":true"));
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 0);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn disconnected_delivery_and_dropped_channel_keep_charge() {
        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::disconnected_delivery_and_dropped_channel_keep_charge",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        let f = Fixture::new();
        let reply = grant_reply(&f);
        let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(client);
        assert!(reply.respond(server).is_err());
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        let (tx, rx) = std::sync::mpsc::channel();
        let reply = grant_reply(&f);
        drop(rx);
        drop(tx.send(reply).unwrap_err());
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 2);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn peer_write_shutdown_cancels_before_first_response_byte() {
        let _env = crate::test_support::env_read();
        let f = Fixture::new();
        let reply = grant_reply(&f);
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(crate::peer_gone(&server));
        assert!(reply.respond(server).is_err());
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).unwrap();
        assert!(bytes.is_empty());
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn peer_write_shutdown_with_pending_input_cancels_before_first_response_byte() {
        use std::io::Write;

        if crate::test_support::isolated(
            "retry_throttle::tests::cumulative::peer_write_shutdown_with_pending_input_cancels_before_first_response_byte",
        ) {
            return;
        }
        let _env = crate::test_support::env_read();
        let f = Fixture::new();
        let reply = grant_reply(&f);
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        client.write_all(b"x").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();

        let result = reply.respond(server);
        let mut bytes = Vec::new();
        // Closing with unread request input may reset instead of ending at EOF.
        // Either way, cancellation must withhold every response byte.
        if let Err(error) = client.read_to_end(&mut bytes) {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        let error = result.expect_err("a cancelled response must not be delivered");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            bytes.is_empty(),
            "cancellation precedes every response byte"
        );
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn ordinary_ok_response_cannot_acknowledge_a_face_token() {
        let _env = crate::test_support::env_read();
        let f = Fixture::new();
        let mut reply = grant_reply(&f);
        reply.response = crate::Response::Ok("diagnostic completed".into());
        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        reply.respond(server).unwrap();
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
    }

    #[test]
    fn expired_reply_sends_no_bytes_and_keeps_reservation() {
        let _env = crate::test_support::env_write();
        let previous = std::env::var_os("IRLUME_GRACE_MS");
        std::env::set_var("IRLUME_GRACE_MS", "1");
        let f = Fixture::new();
        let reply = grant_reply(&f);
        match previous {
            Some(v) => std::env::set_var("IRLUME_GRACE_MS", v),
            None => std::env::remove_var("IRLUME_GRACE_MS"),
        }
        let window = reply.completion.as_ref().unwrap().window;
        while window.check().is_ok() {
            std::thread::yield_now();
        }
        let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(reply.respond(server).is_err());
        let mut bytes = Vec::new();
        (&client).read_to_end(&mut bytes).unwrap();
        assert!(bytes.is_empty());
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn malformed_v2_budget_never_becomes_new_epoch() {
        for budget in [
            r#"{"unsuccessful_requests":51,"pending":false}"#,
            r#"{"unsuccessful_requests":0,"pending":true}"#,
            r#"{"unsuccessful_requests":1}"#,
            r#"{"unsuccessful_requests":1,"pending":false,"extra":0}"#,
        ] {
            let f = Fixture::new();
            let value = format!(
                r#"{{"version":2,"uid":1001,"account":"synthetic-one","strikes":0,"cooldown":null,"budget":{budget}}}"#
            );
            f.plant(value.as_bytes());
            assert!(start_attempt(&f).is_err());
            assert_eq!(f.bytes(), value.as_bytes());
        }
        let f = Fixture::new();
        f.plant(br#"{"version":1,"uid":1001,"account":"synthetic-one","strikes":0,"cooldown":null,"budget":null}"#);
        assert!(start_attempt(&f).is_err());
    }

    #[test]
    fn stalled_partial_response_keeps_charge_and_releases_owner() {
        use std::os::fd::AsRawFd;
        let _env = crate::test_support::env_write();
        let previous = std::env::var_os("IRLUME_GRACE_MS");
        std::env::set_var("IRLUME_GRACE_MS", "500");
        let f = Fixture::new();
        let mut reply = grant_reply(&f);
        match previous {
            Some(v) => std::env::set_var("IRLUME_GRACE_MS", v),
            None => std::env::remove_var("IRLUME_GRACE_MS"),
        }
        if let crate::Response::AuthResult { reason, .. } = &mut reply.response {
            *reason = "synthetic".repeat(32768);
        }
        let (server, client) = std::os::unix::net::UnixStream::pair().unwrap();
        let size: libc::c_int = 4096;
        assert_eq!(
            // SAFETY: server is live and size is a correctly sized integer option.
            unsafe {
                libc::setsockopt(
                    server.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    std::ptr::from_ref(&size).cast(),
                    std::mem::size_of_val(&size) as libc::socklen_t,
                )
            },
            0
        );
        assert!(reply.respond(server).is_err());
        let mut bytes = Vec::new();
        (&client).read_to_end(&mut bytes).unwrap();
        assert!(!bytes.ends_with(b"\n"), "no complete reply was written");
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 1);
        assert!(f.store.operation(&account_one()).is_ok());
    }

    #[test]
    fn reboot_cannot_refill_exhausted_budget_and_other_accounts_stay_independent() {
        let f = Fixture::new();
        for _ in 0..50 {
            start_attempt(&f)
                .unwrap()
                .unwrap()
                .denied(&outcome(Kind::NoFace))
                .unwrap();
        }
        assert!(f
            .store
            .check(&account_one(), POLICY, reboot, write_atomic_reporting)
            .unwrap());
        assert!(FaceAttempt::begin(
            store(&f),
            account_one(),
            POLICY,
            reboot,
            write_atomic_reporting
        )
        .unwrap()
        .is_none());
        let other = Account {
            uid: 1002,
            name: "synthetic-two".into(),
        };
        let granted = FaceAttempt::begin(store(&f), other, POLICY, reboot, write_atomic_reporting)
            .unwrap()
            .unwrap();
        granted.delivered().unwrap();
        assert_eq!(f.saved().budget.unwrap().unsuccessful_requests, 50);
    }

    #[test]
    fn failed_success_reset_keeps_the_durable_reservation() {
        let f = Fixture::new();
        let mut attempt = start_attempt(&f).unwrap().unwrap();
        attempt.writer = before_rename;
        assert!(attempt.delivered().is_err());
        let saved = f.saved().budget.unwrap();
        assert_eq!(saved.unsuccessful_requests, 1);
        assert!(saved.pending);
        assert!(f.store.operation(&account_one()).is_ok());
    }
}

#[test]
fn rate_throttle_restart_preserves_recorded_cooldown() {
    let f = Fixture::new();
    f.record(Kind::Spoof);
    f.record(Kind::Spoof);
    let reopened = Store {
        parent: f.store.parent.clone(),
        owner: f.store.owner,
    };
    assert!(!reopened
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .unwrap());
    reopened
        .record(
            &account_one(),
            POLICY,
            &outcome(Kind::Spoof),
            now,
            write_atomic_reporting,
        )
        .unwrap();
    let before = f.bytes();
    drop(reopened);
    let restarted = Store {
        parent: f.store.parent.clone(),
        owner: f.store.owner,
    };
    assert!(restarted
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .unwrap());
    assert_eq!(
        f.bytes(),
        before,
        "same-boot reopen must not extend cooldown"
    );
}

#[test]
fn expiry_and_boot_change_are_durable_and_conservative() {
    let f = Fixture::new();
    f.record(Kind::Spoof);
    assert!(!f
        .store
        .check(&account_one(), POLICY, reboot, write_atomic_reporting)
        .unwrap());
    assert_eq!(f.saved().strikes, 1, "partial failures survive reboot");
    f.record(Kind::Spoof);
    f.record(Kind::Spoof);
    assert!(f
        .store
        .check(&account_one(), POLICY, reboot, write_atomic_reporting)
        .unwrap());
    let c = f.saved().cooldown.unwrap();
    assert_eq!(c.boot_id, NEXT_BOOT);
    assert_eq!(c.deadline_nanos, 31 * NANOS);
    assert_eq!(c.duration_nanos, 30 * NANOS);
    // Reboot re-arm must retain the original duration after a config change.
    assert!(f
        .store
        .check(
            &account_one(),
            Policy {
                seconds: 0,
                ..POLICY
            },
            reboot,
            write_atomic_reporting
        )
        .unwrap());
    assert_eq!(f.saved().cooldown.unwrap(), c);
    let f = Fixture::new();
    for _ in 0..3 {
        f.record(Kind::Spoof);
    }
    assert!(f
        .store
        .check(&account_one(), POLICY, later, before_rename)
        .is_err());
    assert!(
        f.saved().cooldown.is_some(),
        "failed expiry must not publish a reset"
    );
    assert!(!f
        .store
        .check(&account_one(), POLICY, later, write_atomic_reporting)
        .unwrap());
    assert!(f.saved().cooldown.is_none());
    assert_eq!(f.saved().strikes, 0);
}

#[test]
fn lowered_threshold_does_not_replenish_and_accounts_are_independent() {
    let f = Fixture::new();
    f.record(Kind::Spoof);
    f.record(Kind::Spoof);
    let other = Account {
        uid: 1002,
        name: "synthetic-two".into(),
    };
    assert!(!f
        .store
        .check(&other, POLICY, now, write_atomic_reporting)
        .unwrap());
    assert!(f
        .store
        .check(
            &account_one(),
            Policy { limit: 1, ..POLICY },
            now,
            write_atomic_reporting
        )
        .unwrap());
    assert!(!f
        .store
        .check(&other, POLICY, now, write_atomic_reporting)
        .unwrap());
    // Service/profile are deliberately not inputs: all paths key by account UID.
    let renamed = Account {
        name: "new-owner-of-uid".into(),
        ..account_one()
    };
    assert!(f
        .store
        .check(&renamed, POLICY, now, write_atomic_reporting)
        .is_err());
    assert!(f
        .store
        .record(
            &renamed,
            POLICY,
            &outcome(Kind::Granted),
            now,
            write_atomic_reporting
        )
        .is_err());
}

#[test]
fn invalid_records_never_become_empty_history() {
    let f = Fixture::new();
    f.record(Kind::Spoof);
    let valid = String::from_utf8(f.bytes()).unwrap();
    for bad in [
        "{".into(),
        "[]".into(),
        " ".repeat(4097),
        valid.replace("\"version\":1", "\"version\":2"),
        valid.replace("\"version\":1", "\"version\":1,\"version\":1"),
        valid.replace("\"strikes\":1", "\"strikes\":1,\"unknown\":0"),
        valid.replace("\"uid\":1001", "\"uid\":1002"),
        valid.replace("synthetic-one", "different-user"),
        valid.replace("\"strikes\":1", "\"strikes\":-1"),
        valid.replace("\"strikes\":1", "\"strikes\":4294967296"),
    ] {
        f.plant(bad.as_bytes());
        assert!(
            f.store
                .check(&account_one(), POLICY, now, write_atomic_reporting)
                .is_err(),
            "{bad:.80}"
        );
        assert!(f
            .store
            .record(
                &account_one(),
                POLICY,
                &outcome(Kind::Granted),
                now,
                write_atomic_reporting
            )
            .is_err());
        assert_eq!(f.bytes(), bad.as_bytes());
    }
    f.plant(valid.as_bytes());
    assert!(!f.check(), "repaired state must be re-read");
}

#[test]
fn file_and_directory_trust_checks_reject_unsafe_state() {
    let f = Fixture::new();
    f.record(Kind::Spoof);
    std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let wrong_owner = Store {
        parent: f.store.parent.clone(),
        owner: f.store.owner.wrapping_add(1),
    };
    assert!(wrong_owner
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    let target = f.store.parent.join("target");
    std::fs::rename(f.path(), &target).unwrap();
    symlink(&target, f.path()).unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    assert!(f
        .store
        .record(
            &account_one(),
            POLICY,
            &outcome(Kind::Granted),
            now,
            write_atomic_reporting
        )
        .is_err());
    std::fs::remove_file(f.path()).unwrap();
    std::fs::hard_link(&target, f.path()).unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    std::fs::remove_file(f.path()).unwrap();
    std::fs::create_dir(f.path()).unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    std::fs::remove_dir(f.path()).unwrap();
    std::fs::set_permissions(
        f.store.parent.join("retry"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
    std::fs::remove_dir(f.store.parent.join("retry")).unwrap();
    symlink(&f.store.parent, f.store.parent.join("retry")).unwrap();
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
}

#[test]
fn clocks_and_duration_overflow_fail_without_writing() {
    let f = Fixture::new();
    for clock in [bad_clock as Clock, bad_boot] {
        assert!(f
            .store
            .check(&account_one(), POLICY, clock, write_atomic_reporting)
            .is_err());
        assert!(f
            .store
            .record(
                &account_one(),
                POLICY,
                &outcome(Kind::Granted),
                clock,
                write_atomic_reporting
            )
            .is_err());
        assert!(!f.path().exists());
    }
    let threshold = Policy { limit: 1, ..POLICY };
    assert!(f
        .store
        .record(
            &account_one(),
            threshold,
            &outcome(Kind::Spoof),
            overflow,
            write_atomic_reporting
        )
        .is_err());
    assert!(f
        .store
        .record(
            &account_one(),
            Policy {
                limit: 1,
                seconds: u64::MAX
            },
            &outcome(Kind::Spoof),
            now,
            write_atomic_reporting
        )
        .is_err());
    assert!(!f.path().exists());
    for _ in 0..3 {
        f.record(Kind::Spoof);
    }
    let mut record = f.saved();
    record.cooldown.as_mut().unwrap().deadline_nanos = 200 * NANOS;
    f.plant(&serde_json::to_vec(&record).unwrap());
    assert!(f
        .store
        .check(&account_one(), POLICY, now, write_atomic_reporting)
        .is_err());
}

#[test]
fn publication_failure_preserves_the_actual_visible_state() {
    for writer in [before_rename as Writer, after_rename] {
        let f = Fixture::new();
        f.record(Kind::Spoof);
        assert!(f
            .store
            .record(&account_one(), POLICY, &outcome(Kind::Spoof), now, writer)
            .is_err());
        let expected = if std::ptr::fn_addr_eq(writer, before_rename as Writer) {
            1
        } else {
            2
        };
        assert_eq!(f.saved().strikes, expected);
        // The next operation re-reads and fsyncs the visible file, never a cache.
        assert!(!f.check());
        assert_eq!(f.saved().strikes, expected);
    }
}

#[test]
fn both_completion_paths_refuse_before_grant_or_secret_release_on_failed_commit() {
    for refuse in [
        crate::retry_verify_refusal as fn(&str) -> irlume_common::Response,
        crate::retry_unseal_refusal,
    ] {
        for writer in [before_rename as Writer, after_rename] {
            let f = Fixture::new();
            f.record(Kind::Spoof);
            let released = std::cell::Cell::new(false);
            let withdrawn = std::cell::RefCell::new(Vec::new());
            let response = crate::recorded_face_response(
                || {
                    f.store
                        .record(&account_one(), POLICY, &outcome(Kind::Granted), now, writer)
                        .map_err(|_| UNAVAILABLE)
                },
                refuse,
                || {
                    released.set(true);
                    irlume_common::Response::Ok("synthetic completion".into())
                },
                |why| withdrawn.borrow_mut().push(why.to_string()),
            );
            assert!(
                !released.get(),
                "no grant or password release after failed commit"
            );
            // The refusal is told to the caller to journal (#1135).
            assert_eq!(
                withdrawn.take(),
                vec![format!("refused by the retry accounting ({UNAVAILABLE})")]
            );
            match response {
                irlume_common::Response::AuthResult {
                    granted,
                    declined_by_gesture,
                    refused_by_policy,
                    reason,
                    ..
                } => {
                    assert!(!granted);
                    assert!(!declined_by_gesture);
                    assert!(refused_by_policy);
                    assert_eq!(reason, UNAVAILABLE);
                }
                irlume_common::Response::Error(reason) => assert_eq!(reason, UNAVAILABLE),
                other => panic!("unexpected response {other:?}"),
            }
            // A successful commit permits the continuation and resets history.
            let response = crate::recorded_face_response(
                || {
                    f.store
                        .record(
                            &account_one(),
                            POLICY,
                            &outcome(Kind::Granted),
                            now,
                            write_atomic_reporting,
                        )
                        .map_err(|_| UNAVAILABLE)
                },
                refuse,
                || {
                    released.set(true);
                    irlume_common::Response::Ok("synthetic completion".into())
                },
                |why| withdrawn.borrow_mut().push(why.to_string()),
            );
            assert!(matches!(response, irlume_common::Response::Ok(_)));
            assert!(
                withdrawn.take().is_empty(),
                "a completed reply tells nothing"
            );
            assert!(released.get());
            assert_eq!(f.saved().strikes, 0);
        }
    }
}

#[test]
fn independent_process_reads_the_same_deadline() {
    const CHILD: &str = "IRLUME_RETRY_TEST_CHILD";
    let _guard = crate::test_support::env_read();
    if let Some(parent) = std::env::var_os(CHILD) {
        let store = Store {
            parent: parent.into(),
            // SAFETY: geteuid has no preconditions.
            owner: unsafe { libc::geteuid() },
        };
        assert!(store
            .check(&account_one(), POLICY, now, write_atomic_reporting)
            .unwrap());
        return;
    }
    let f = Fixture::new();
    for _ in 0..3 {
        f.record(Kind::Spoof);
    }
    let bytes = f.bytes();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("retry_throttle::tests::independent_process_reads_the_same_deadline")
        .arg("--exact")
        .env(CHILD, &f.store.parent)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert_eq!(f.bytes(), bytes);
}

#[test]
fn explicit_linux_clock_has_valid_boot_and_monotonic_order() {
    let a = linux_clock().unwrap();
    let b = linux_clock().unwrap();
    assert!(valid_boot(&a.boot));
    assert_eq!(a.boot, b.boot);
    assert!(b.nanos >= a.nanos);
}

#[test]
fn concurrent_writers_do_not_lose_recorded_failures() {
    let f = Fixture::new();
    std::thread::scope(|scope| {
        for _ in 0..12 {
            let store = &f.store;
            scope.spawn(move || {
                store
                    .record(
                        &account_one(),
                        Policy {
                            limit: 100,
                            ..POLICY
                        },
                        &outcome(Kind::Spoof),
                        now,
                        write_atomic_reporting,
                    )
                    .unwrap()
            });
        }
    });
    assert_eq!(f.saved().strikes, 12);
}

#[test]
fn record_owner_and_nested_cooldown_schema_are_checked() {
    let f = Fixture::new();
    for _ in 0..3 {
        f.record(Kind::Spoof);
    }
    let dir = f.store.lock().unwrap();
    let wrong = Store {
        parent: f.store.parent.clone(),
        owner: f.store.owner.wrapping_add(1),
    };
    assert!(wrong.read(&dir, &account_one()).is_err());
    drop(dir);
    let valid = String::from_utf8(f.bytes()).unwrap();
    for bad in [
        valid.replace(
            "\"duration_nanos\":30000000000",
            "\"duration_nanos\":30000000000,\"extra\":1",
        ),
        valid.replace(
            "\"duration_nanos\":30000000000",
            "\"duration_nanos\":1,\"duration_nanos\":2",
        ),
        valid.replace(BOOT, "bad-boot"),
        valid.replace("\"strikes\":0", "\"strikes\":1"),
    ] {
        assert_ne!(bad, valid);
        f.plant(bad.as_bytes());
        assert!(f
            .store
            .check(&account_one(), POLICY, now, write_atomic_reporting)
            .is_err());
    }
}

#[test]
fn authentication_budget_expired_before_commit_preserves_retry_history() {
    let fixture = Fixture::new();
    fixture.record(Kind::Spoof);
    let result = fixture.store.record_if(
        &account_one(),
        POLICY,
        &outcome(Kind::Granted),
        now,
        write_atomic_reporting,
        || false,
    );
    assert!(result.is_err(), "expired success must not commit");
    assert_eq!(fixture.saved().strikes, 1);
}

#[test]
fn release_reservation_undoes_only_pending_reservation_and_preserves_history() {
    let f = Fixture::new();
    let store = || Store {
        parent: f.store.parent.clone(),
        owner: f.store.owner,
    };

    // 1. Clean start: reserving then releasing returns count to 0 with
    //    `pending = false` and leaves no abandoned strike for the next call.
    let first = FaceAttempt::begin(store(), account_one(), POLICY, now, write_atomic_reporting)
        .unwrap()
        .expect("clean account reserves");
    let during = f.saved();
    assert_eq!(during.budget.as_ref().unwrap().unsuccessful_requests, 1);
    assert!(during.budget.as_ref().unwrap().pending);
    first.release_reservation().unwrap();
    let after_clean = f.saved();
    assert_eq!(
        after_clean.budget.as_ref().unwrap().unsuccessful_requests,
        0
    );
    assert!(!after_clean.budget.as_ref().unwrap().pending);
    assert_eq!(after_clean.strikes, 0);
    assert!(after_clean.cooldown.is_none());

    // 2. Prior history: two real failures (2 strikes, 2 unsuccessful requests)
    //    plus one NoFace (still 2 strikes, 3 unsuccessful requests) must all
    //    survive intact when a later reservation is released.
    for kind in [Kind::Spoof, Kind::BelowThreshold, Kind::NoFace] {
        let attempt =
            FaceAttempt::begin(store(), account_one(), POLICY, now, write_atomic_reporting)
                .unwrap()
                .expect("under limit");
        attempt.denied(&outcome(kind)).unwrap();
    }
    let before_release = f.saved();
    assert_eq!(
        before_release
            .budget
            .as_ref()
            .unwrap()
            .unsuccessful_requests,
        3
    );
    assert!(!before_release.budget.as_ref().unwrap().pending);
    assert_eq!(before_release.strikes, 2);
    assert!(before_release.cooldown.is_none());

    // Reserve and release repeatedly past POLICY.limit to verify no counts,
    // strikes, or cooldown accumulate.
    for _ in 0..6 {
        let attempt =
            FaceAttempt::begin(store(), account_one(), POLICY, now, write_atomic_reporting)
                .unwrap()
                .expect("releasing reservation keeps account under limit");
        assert_eq!(f.saved().budget.as_ref().unwrap().unsuccessful_requests, 4);
        assert!(f.saved().budget.as_ref().unwrap().pending);
        attempt.release_reservation().unwrap();
        let after = f.saved();
        assert_eq!(after.budget.as_ref().unwrap().unsuccessful_requests, 3);
        assert!(!after.budget.as_ref().unwrap().pending);
        assert_eq!(after.strikes, 2);
        assert!(after.cooldown.is_none());
    }

    // 3. Tampered / non-pending record fails closed.
    let attempt = FaceAttempt::begin(store(), account_one(), POLICY, now, write_atomic_reporting)
        .unwrap()
        .expect("still under limit");
    let cleared = String::from_utf8(f.bytes())
        .unwrap()
        .replace("\"pending\":true", "\"pending\":false");
    f.plant(cleared.as_bytes());
    assert_eq!(attempt.release_reservation(), Err(UNAVAILABLE));
}

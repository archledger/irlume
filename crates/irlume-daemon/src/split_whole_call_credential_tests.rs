// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

mod credentials {
    use super::*;
    use irlume_camera::contracts::StreamRole;

    fn interrupted_sample(
        mut a: irlume_auth::Assessment,
    ) -> irlume_common::Result<irlume_auth::Assessment> {
        use std::sync::mpsc::{channel, RecvTimeoutError};
        use std::time::Duration;
        let (tx, rx) = channel();
        let (rgb, rgb_queue) = channel();
        let (ir, ir_queue) = channel();
        rgb.send(StreamRole::Rgb).unwrap();
        ir.send(StreamRole::Ir).unwrap();
        let drain = |queue: std::sync::mpsc::Receiver<StreamRole>| {
            let drained = tx.clone();
            move || {
                // Empty queues model bounded device waits. Even a worker
                // running alone cannot exhaust 128 dequeues in two seconds.
                match queue.recv_timeout(Duration::from_millis(25)) {
                    Ok(role) => drained.send(role).unwrap(),
                    Err(RecvTimeoutError::Timeout) => (),
                    Err(RecvTimeoutError::Disconnected) => panic!("queue closed during drain"),
                }
                Ok(())
            }
        };
        irlume_camera::test_support::process_with_pair_drains(
            || {
                let dequeued = || rx.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_ne!(dequeued(), dequeued(), "both queues must drain");
                a.verdict = irlume_liveness::Verdict::Uncertain;
                a
            },
            drain(rgb_queue),
            drain(ir_queue),
        )
    }

    // An ordinary held pair, not a split route. Reuse the arithmetic scans,
    // private retry store, socket and software-TPM fixtures below.
    fn managed_retry(engine: &mut irlume_auth::Engine, entry: Entry) {
        use irlume_auth::test_support::ManagedTiming;
        use irlume_auth::{AuthenticationPurpose, AuthenticationWindow};
        let sb = private_sandbox("managed-retry-delivery");
        let ir = sb.dir.join("synthetic-ir");
        std::fs::write(&ir, []).unwrap();
        engine.set_devices(NO_RGB, ir.to_str().unwrap());
        assert!(engine.ir_available());
        let user = known_user();
        let uid = uid_of(&user);
        let mut enrollment = primary(&user, engine, absent_binding());
        enrollment.camera_binding = None;
        let secret = synthetic_secret();
        let purpose = match entry {
            Entry::Authenticate => AuthenticationPurpose::Verify,
            Entry::UnsealPassword => {
                arm(&user, &secret);
                AuthenticationPurpose::CredentialRelease
            }
        };
        let observer = UnsealObserver::install().unwrap();
        #[derive(Clone, Copy, PartialEq)]
        enum Case {
            Disconnect,
            DifferentIdentity,
            CaptureTimeout,
            LateGrant,
            ExpiredVote,
            Deliver,
        }
        use Case::*;
        for (charge, case) in [
            (1, Disconnect),
            (2, DifferentIdentity),
            (3, CaptureTimeout),
            // Deliver between groups so five failures do not arm cooldown.
            (4, Deliver),
            (1, LateGrant),
            (2, ExpiredVote),
            (3, Deliver),
        ] {
            let before = (observer.calls(), observer.successes());
            let started = std::time::Instant::now();
            let window = AuthenticationWindow::for_service(Some("login"));
            let mut attempt = Some(retry_throttle::FaceAttempt::for_account(uid).unwrap());
            let mut reply = None;
            let mut samples = 0;
            let interrupted = matches!(case, Disconnect | DifferentIdentity);
            let expected = match case {
                Disconnect | DifferentIdentity => 8,
                CaptureTimeout | ExpiredVote => 4,
                LateGrant | Deliver => 5,
            };
            let timing = match case {
                LateGrant => ManagedTiming::BeforeDelivery,
                ExpiredVote => ManagedTiming::AfterFourPending,
                _ => ManagedTiming::InWindow,
            };
            let result = irlume_auth::test_support::managed_pair(
                engine,
                &enrollment,
                purpose,
                window,
                timing,
                || {
                    if case == CaptureTimeout && samples == 4 {
                        return Err(irlume_common::Error::DeadlineExpired);
                    }
                    samples += 1;
                    assert!(samples <= expected, "unexpected extra capture");
                    // A previous grant and a matching interrupted presentation
                    // must not supply the identity for five new nonmatches.
                    let matching = if case == DifferentIdentity {
                        samples <= 3
                    } else {
                        samples == expected
                    };
                    let score = if matching { 0.9 } else { 0.1 };
                    let a = sample(score, score, 0, false);
                    if interrupted && samples == 3 {
                        return interrupted_sample(a);
                    }
                    Ok(a)
                },
                &mut |engine, outcome| {
                    assert!(outcome.live);
                    assert_eq!(outcome.granted, case != DifferentIdentity);
                    if case == DifferentIdentity {
                        assert_eq!(outcome.kind, irlume_auth::OutcomeKind::BelowThreshold);
                    }
                    let retry_attempt = attempt.take().expect("only one decision");
                    let mut completion = None;
                    let response = match entry {
                        Entry::Authenticate => verify_reply(
                            engine,
                            outcome,
                            &user,
                            VerifyReplyInputs {
                                structured_errors: false,
                                account_uid: None,
                                retry_attempt: Some(retry_attempt),
                                shared_unlock: None,
                                window,
                                convenience: false,
                                tier_selected: true,
                                started,
                                peer_uid: 0,
                            },
                            &mut completion,
                        ),
                        Entry::UnsealPassword => unseal_reply(
                            engine,
                            outcome,
                            &user,
                            None,
                            false,
                            window,
                            Some(retry_attempt),
                            started,
                            &mut completion,
                        ),
                    };
                    assert_eq!(is_face_grant(&response), outcome.granted);
                    assert_eq!(completion.is_some(), outcome.granted);
                    reply = Some(WorkerReply {
                        response,
                        completion,
                        filing: None,
                        reply_facts: None,
                    });
                },
            );
            assert_eq!(retry(&sb, &user)["budget"]["unsuccessful_requests"], charge);
            if matches!(case, CaptureTimeout | ExpiredVote | LateGrant) {
                assert!(matches!(result, Err(irlume_common::Error::DeadlineExpired)));
                assert_eq!(samples, expected);
                assert!(reply.is_none() && attempt.is_some(), "no early decision");
                assert_eq!(retry(&sb, &user)["budget"]["pending"], true);
                assert_eq!((observer.calls(), observer.successes()), before);
                continue;
            }
            result.unwrap();
            assert_eq!(samples, expected, "no votes carried across the boundary");
            let reply = reply.expect("one completed decision");
            if case == DifferentIdentity {
                assert!(!is_face_grant(&delivered(reply)));
                assert_eq!((observer.calls(), observer.successes()), before);
                let record = retry(&sb, &user);
                assert_eq!(record["budget"]["unsuccessful_requests"], 2);
                assert_eq!(record["budget"]["pending"], false);
            } else if case == Disconnect {
                let (server, mut client) = UnixStream::pair().unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                assert_eq!(
                    reply.respond(server).unwrap_err().kind(),
                    std::io::ErrorKind::ConnectionAborted
                );
                let mut wire = zeroize::Zeroizing::new(Vec::new());
                client.read_to_end(&mut wire).unwrap();
                assert!(
                    wire.is_empty(),
                    "no grant or credential byte after disconnect"
                );
                assert_eq!(retry(&sb, &user)["budget"]["unsuccessful_requests"], 1);
                assert_eq!(retry(&sb, &user)["budget"]["pending"], true);
            } else {
                let response = delivered(reply);
                match entry {
                    Entry::Authenticate => assert!(matches!(
                        response,
                        Response::AuthResult {
                            granted: true,
                            live: true,
                            ..
                        }
                    )),
                    Entry::UnsealPassword => assert_credential(&response, &secret),
                }
                assert_reset(&sb, &user);
            }
        }
        let unseals = if matches!(entry, Entry::UnsealPassword) {
            3
        } else {
            0
        };
        assert_eq!((observer.calls(), observer.successes()), (unseals, unseals));
        engine.set_devices(NO_RGB, NO_IR);
    }

    #[test]
    fn managed_retry_delivery() {
        let _guard = env_lock();
        let mut engine = engine();
        let _environment = Environment::clear();
        let _no_tpm = irlume_core::template_key::test_support::TpmPresence::force(false);
        managed_retry(&mut engine, Entry::Authenticate);
    }

    #[test]
    #[ignore = "requires disposable swtpm and private devices; never host TPM"]
    fn tpm_managed_retry_delivery() {
        let _guard = env_lock();
        let transport = swtpm_transport();
        let mut engine = engine();
        let _environment = Environment::clear();
        std::env::set_var("IRLUME_TCTI", transport);
        let _present = irlume_core::template_key::test_support::TpmPresence::force(true);
        managed_retry(&mut engine, Entry::UnsealPassword);
    }

    pub(super) fn swtpm_transport() -> String {
        let transport = std::env::var("IRLUME_TCTI")
            .expect("explicit swtpm transport required; no skip or hardware fallback");
        assert!(
            transport.starts_with("swtpm:"),
            "only an explicit software TPM is admitted"
        );
        assert!(
            !std::path::Path::new("/dev/tpm0").exists()
                && !std::path::Path::new("/dev/tpmrm0").exists(),
            "run this lane with private devices, never host TPM nodes"
        );
        transport
    }

    pub(super) fn synthetic_secret() -> irlume_common::SecretBytes {
        irlume_common::SecretBytes::new((0..32).map(|index| b'A' + index % 26).collect())
    }

    pub(super) fn arm(user: &str, secret: &irlume_common::SecretBytes) {
        irlume_core::keyring::seal_secret(
            user,
            secret.expose(),
            irlume_core::envelope::SecretKind::LoginPassword,
        )
        .expect("real software-TPM seal");
        let envelope =
            irlume_core::envelope::SealedEnvelope::load(&irlume_core::keyring::envelope_path(user))
                .unwrap();
        assert_eq!(envelope.uid, Some(uid_of(user).unwrap()));
        assert_eq!(
            envelope.secret,
            irlume_core::envelope::SecretKind::LoginPassword
        );
    }

    pub(super) fn assert_credential(response: &Response, expected: &irlume_common::SecretBytes) {
        let Response::PasswordUnsealed { kind, secret } = response else {
            panic!("expected one actually unsealed credential response");
        };
        assert_eq!(*kind, irlume_common::KeyringSecretKind::LoginPassword);
        // Assertion failures must not print secret bytes.
        assert!(
            secret.expose() == expected.expose(),
            "real unsealed bytes differ from the synthetic sealed bytes"
        );
    }

    pub(super) fn protected_account(
        sb: &Sandbox,
        user: &str,
        engine: &irlume_auth::Engine,
        secondary: bool,
    ) {
        let enrollment = primary(
            user,
            engine,
            if secondary {
                absent_binding()
            } else {
                CameraBinding::Split(key())
            },
        );
        plant_enrollment(sb, user, &enrollment, secondary, true);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(primary_path(sb, user)).unwrap()).unwrap();
        assert!(
            stored["enc"].is_string(),
            "the swtpm lane loads an actual encrypted primary"
        );
        assert!(irlume_core::template_key::key_path(user).exists());
        if secondary {
            let stored: serde_json::Value = serde_json::from_slice(
                &std::fs::read(irlume_core::multi_camera::secondary_store_path(user)).unwrap(),
            )
            .unwrap();
            assert!(
                stored["enc"].is_string(),
                "secondary must use the real retained template key"
            );
        }
    }

    #[test]
    #[ignore = "requires disposable swtpm with explicit IRLUME_TCTI and private devices; never host TPM"]
    fn tpm_split_whole_unseal_releases_once_at_each_skew_and_resets_only_after_delivery() {
        let _guard = env_lock();
        let transport = swtpm_transport();
        let mut engine = engine();
        let _environment = Environment::clear();
        std::env::set_var("IRLUME_TCTI", transport);
        let _present = irlume_core::template_key::test_support::TpmPresence::force(true);
        let user = known_user();
        for pinned in [false, true] {
            for secondary in [false, true] {
                for skew in [2999, 3000, 3001] {
                    for rgb in [0.9, 0.5] {
                        let sb = private_sandbox("split-whole-real-unseal");
                        engine.set_devices(NO_RGB, NO_IR);
                        let camera = camera_fixture();
                        let _admit =
                            camera.admit_split_trust(&[CameraOperationKind::Authentication]);
                        authorize(pinned);
                        protected_account(&sb, &user, &engine, secondary);
                        let secret = synthetic_secret();
                        arm(&user, &secret);
                        let envelope = irlume_core::keyring::envelope_path(&user);
                        let sealed = std::fs::read(&envelope).unwrap();
                        let primary = std::fs::read(primary_path(&sb, &user)).unwrap();
                        let secondary_bytes =
                            std::fs::read(irlume_core::multi_camera::secondary_store_path(&user))
                                .ok();
                        {
                            let observer = UnsealObserver::install().unwrap();
                            let samples =
                                script(CameraOperationKind::Authentication, 5, move |_| {
                                    Ok(sample(rgb, 0.4, skew, true))
                                });
                            assert_refused(
                                worker_reply(Entry::UnsealPassword.request(&user), &mut engine),
                                &sb,
                                &user,
                                &observer,
                            );
                            assert_eq!(
                                samples.calls(),
                                5,
                                "IR identity denial, not pre-capture refusal"
                            );
                        }
                        {
                            let observer = UnsealObserver::install().unwrap();
                            let samples =
                                script(CameraOperationKind::Authentication, 5, move |_| {
                                    Ok(sample(rgb, 0.8, skew, true))
                                });
                            let reply =
                                worker_reply(Entry::UnsealPassword.request(&user), &mut engine);
                            assert_credential(&reply.response, &secret);
                            assert!(reply.completion.is_some());
                            assert_eq!(
                                (observer.calls(), observer.successes()),
                                (1, 1),
                                "one real credential release, distinct from template-key unseals"
                            );
                            assert_eq!(retry(&sb, &user)["budget"]["unsuccessful_requests"], 2);
                            assert_eq!(retry(&sb, &user)["budget"]["pending"], true);
                            assert_credential(&delivered(reply), &secret);
                            assert_reset(&sb, &user);
                            assert_eq!(
                                (observer.calls(), observer.successes()),
                                (1, 1),
                                "responding cannot re-unseal"
                            );
                            assert_eq!(samples.calls(), 5);
                        }
                        assert!(
                            std::fs::read(&envelope).unwrap() == sealed,
                            "credential envelope changed"
                        );
                        assert!(
                            std::fs::read(primary_path(&sb, &user)).unwrap() == primary,
                            "encrypted primary changed"
                        );
                        assert!(
                            std::fs::read(irlume_core::multi_camera::secondary_store_path(&user))
                                .ok()
                                == secondary_bytes,
                            "encrypted secondary changed"
                        );
                        assert_eq!(
                            camera.calls(),
                            vec![lease(CameraOperationKind::Authentication); 2]
                        );
                        assert_eq!(camera.lease_counts_observer()(), (0, 0));
                        assert_eq!((engine.rgb_device(), engine.ir_device()), (NO_RGB, NO_IR));
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "requires disposable swtpm with explicit IRLUME_TCTI and private devices; never host TPM"]
    fn tpm_split_whole_unwritten_credential_keeps_the_charge_after_one_real_release() {
        let _guard = env_lock();
        let transport = swtpm_transport();
        let mut engine = engine();
        let _environment = Environment::clear();
        std::env::set_var("IRLUME_TCTI", transport);
        let _present = irlume_core::template_key::test_support::TpmPresence::force(true);
        let user = known_user();
        for pinned in [false, true] {
            for secondary in [false, true] {
                let sb = private_sandbox("split-whole-unwritten-credential");
                engine.set_devices(NO_RGB, NO_IR);
                let camera = camera_fixture();
                let _admit = camera.admit_split_trust(&[CameraOperationKind::Authentication]);
                authorize(pinned);
                protected_account(&sb, &user, &engine, secondary);
                let secret = synthetic_secret();
                arm(&user, &secret);
                let envelope = irlume_core::keyring::envelope_path(&user);
                let sealed = std::fs::read(&envelope).unwrap();
                let observer = UnsealObserver::install().unwrap();
                let samples = script(CameraOperationKind::Authentication, 5, |_| {
                    Ok(sample(0.5, 0.8, 3000, true))
                });
                let reply = worker_reply(Entry::UnsealPassword.request(&user), &mut engine);
                assert_credential(&reply.response, &secret);
                let (server, client) = UnixStream::pair().unwrap();
                drop(client);
                assert!(reply.respond(server).is_err());
                assert_eq!((observer.calls(), observer.successes()), (1, 1));
                assert_eq!(retry(&sb, &user)["budget"]["unsuccessful_requests"], 1);
                assert_eq!(retry(&sb, &user)["budget"]["pending"], true);
                assert_eq!(samples.calls(), 5);
                assert!(
                    std::fs::read(&envelope).unwrap() == sealed,
                    "credential envelope changed"
                );
                assert_eq!(camera.lease_counts_observer()(), (0, 0));
            }
        }
    }

    #[test]
    #[ignore = "requires disposable swtpm with explicit IRLUME_TCTI and private devices; never host TPM"]
    fn tpm_split_whole_broken_credential_envelope_refuses_release_and_keeps_charge() {
        let _guard = env_lock();
        let transport = swtpm_transport();
        let mut engine = engine();
        let _environment = Environment::clear();
        std::env::set_var("IRLUME_TCTI", transport);
        let _present = irlume_core::template_key::test_support::TpmPresence::force(true);
        let user = known_user();
        for pinned in [false, true] {
            for secondary in [false, true] {
                let sb = private_sandbox("split-whole-broken-credential");
                engine.set_devices(NO_RGB, NO_IR);
                let camera = camera_fixture();
                let _admit = camera.admit_split_trust(&[CameraOperationKind::Authentication]);
                authorize(pinned);
                protected_account(&sb, &user, &engine, secondary);
                let secret = synthetic_secret();
                arm(&user, &secret);
                let envelope = irlume_core::keyring::envelope_path(&user);
                std::fs::write(&envelope, b"not a credential envelope").unwrap();
                let broken = std::fs::read(&envelope).unwrap();
                let primary = std::fs::read(primary_path(&sb, &user)).unwrap();
                let observer = UnsealObserver::install().unwrap();
                let samples = script(CameraOperationKind::Authentication, 5, |_| {
                    Ok(sample(0.5, 0.8, 3001, true))
                });
                let reply = worker_reply(Entry::UnsealPassword.request(&user), &mut engine);
                assert!(!is_face_grant(&reply.response));
                assert!(reply.completion.is_none());
                assert!(!is_face_grant(&delivered(reply)));
                assert_eq!(
                    (observer.calls(), observer.successes()),
                    (1, 0),
                    "face reached the real credential loader, which failed"
                );
                assert_eq!(samples.calls(), 5);
                assert_eq!(retry(&sb, &user)["budget"]["unsuccessful_requests"], 1);
                assert_eq!(retry(&sb, &user)["budget"]["pending"], true);
                assert_eq!(std::fs::read(&envelope).unwrap(), broken);
                assert_eq!(std::fs::read(primary_path(&sb, &user)).unwrap(), primary);
                assert_eq!(camera.lease_counts_observer()(), (0, 0));
            }
        }
    }
}

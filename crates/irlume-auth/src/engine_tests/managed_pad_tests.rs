// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::pair_identity_tests::{
    materialize_synthetic_pair, paired_enrollment, visible_pair_sample,
};
use super::*;
use std::cell::Cell;
use std::time::{Duration, Instant};

#[test]
fn guidance_is_only_committed_on_retry_and_retires_on_fault() {
    use crate::guidance::{Miss, RetryHint};
    use irlume_common::AuthGuidance;
    use std::sync::Mutex;
    #[derive(Default)]
    struct Sink(Mutex<Vec<Option<(AuthGuidance, Instant)>>>);
    impl irlume_common::diagnostics::DiagnosticSink for Sink {
        fn wants_verification_guidance(&self) -> bool {
            true
        }
        fn verification_guidance(&self, state: Option<(AuthGuidance, Instant)>) {
            self.0.lock().unwrap().push(state);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    for (budget, expected) in [(350, false), (400, true)] {
        let sink = Sink::default();
        let start = Instant::now();
        let clock = Cell::new(start);
        let end = start + Duration::from_millis(budget);
        let mut calls = 0;
        let outcome = state.engine.collect_concurrent_with_retry_observer(
            end,
            |engine, hint| {
                calls += 1;
                if calls == 3 {
                    assert_eq!(
                        *sink.0.lock().unwrap(),
                        [Some((AuthGuidance::LookTowardCamera, end))]
                    );
                    return Err(CapturePathError::ConcurrentPair(
                        irlume_common::Error::Hardware("tail".into()),
                    ));
                }
                clock.set(clock.get() + Duration::from_millis(125));
                *hint = Some(RetryHint::Legacy(Miss::Turned));
                let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                engine
                    .prepare_pair_authentication_with(sample, |_, e| {
                        Ok(materialize_synthetic_pair(e))
                    })
                    .map_err(Into::into)
            },
            &sink,
            || clock.get(),
        );
        if expected {
            assert!(matches!(outcome, Err(CapturePathError::ConcurrentPair(_))));
            assert_eq!(
                *sink.0.lock().unwrap(),
                [Some((AuthGuidance::LookTowardCamera, end)), None]
            );
        } else {
            assert!(outcome.is_ok());
            assert_eq!(calls, 2);
            assert!(sink.0.lock().unwrap().is_empty());
        }
    }
}

#[test]
fn detailed_guidance_streams_preemption_and_clears_on_pending_vote_or_fault() {
    use crate::guidance::{CoachingReason, RetryHint};
    use irlume_common::AuthGuidance;
    use std::sync::Mutex;
    #[derive(Default)]
    struct DetailedSink(Mutex<Vec<Option<(AuthGuidance, Instant)>>>);
    impl irlume_common::diagnostics::DiagnosticSink for DetailedSink {
        fn wants_verification_guidance(&self) -> bool {
            true
        }
        fn wants_extended_verification_guidance(&self) -> bool {
            true
        }
        fn verification_guidance(&self, state: Option<(AuthGuidance, Instant)>) {
            self.0.lock().unwrap().push(state);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let sink = DetailedSink::default();
    let start = Instant::now();
    let clock = Cell::new(start);
    let end = start + Duration::from_secs(3);
    let mut calls = 0;
    let outcome = state.engine.collect_concurrent_with_retry_observer(
        end,
        |engine, hint| {
            calls += 1;
            match calls {
                1 => {
                    clock.set(start + Duration::from_millis(200));
                    *hint = Some(RetryHint::Detailed(CoachingReason::MoveCloser));
                    let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    engine
                        .prepare_pair_authentication_with(sample, |_, e| {
                            Ok(materialize_synthetic_pair(e))
                        })
                        .map_err(Into::into)
                }
                2 => {
                    // Still inside the 1000 ms settle window despite >100 ms streak:
                    // MoveCloser remains suppressed.
                    clock.set(start + Duration::from_millis(500));
                    assert!(
                        sink.0.lock().unwrap().is_empty(),
                        "low-priority guidance must stay hidden inside 1000 ms settle window"
                    );
                    *hint = Some(RetryHint::Detailed(CoachingReason::MoveCloser));
                    let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    engine
                        .prepare_pair_authentication_with(sample, |_, e| {
                            Ok(materialize_synthetic_pair(e))
                        })
                        .map_err(Into::into)
                }
                3 => {
                    // Past the 1000 ms settle window, MoveCloser releases with its existing streak.
                    assert!(
                        sink.0.lock().unwrap().is_empty(),
                        "MoveCloser must still be hidden after the 500 ms retry"
                    );
                    clock.set(start + Duration::from_millis(1050));
                    *hint = Some(RetryHint::Detailed(CoachingReason::MoveCloser));
                    let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    engine
                        .prepare_pair_authentication_with(sample, |_, e| {
                            Ok(materialize_synthetic_pair(e))
                        })
                        .map_err(Into::into)
                }
                4 => {
                    // Higher priority SingleFaceOnly preempts immediately inside 600ms freeze.
                    clock.set(start + Duration::from_millis(1160));
                    *hint = Some(RetryHint::Detailed(CoachingReason::SingleFaceOnly));
                    let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    engine
                        .prepare_pair_authentication_with(sample, |_, e| {
                            Ok(materialize_synthetic_pair(e))
                        })
                        .map_err(Into::into)
                }
                5 => {
                    // Spoof terminates immediately and clears active guidance on drop.
                    clock.set(start + Duration::from_millis(1270));
                    *hint = None;
                    let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                    sample.assessment.verdict = Verdict::Spoof;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    engine
                        .prepare_pair_authentication_with(sample, |_, e| {
                            Ok(materialize_synthetic_pair(e))
                        })
                        .map_err(Into::into)
                }
                _ => unreachable!("Spoof terminates the retry loop"),
            }
        },
        &sink,
        || clock.get(),
    );
    assert!(outcome.is_ok());
    assert_eq!(calls, 5);
    assert_eq!(
        *sink.0.lock().unwrap(),
        [
            Some((AuthGuidance::MoveCloser, end)),
            Some((AuthGuidance::SingleFaceOnly, end)),
            None,
        ]
    );
}

#[test]
fn assess_pair_reject_clears_prev_center_for_guidance() {
    use irlume_camera::contracts::StreamRole;
    use irlume_camera::test_support::{
        bound_uniform_frame, uniform_ir_stats, Camera, Endpoint, Guard as CameraGuard,
    };
    use irlume_common::split_key::SplitDomain;
    const RGB: &str = "/dev/irlume-guidance-skew-rgb";
    const IR: &str = "/dev/irlume-guidance-skew-ir";
    let _guard = env_guard();
    let mut state = shared();
    let _camera = CameraGuard::install(&[Camera {
        topology: "/devices/guidance-skew-pair".into(),
        identity: "1234:0099:pair".into(),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: SplitDomain::Usb2,
        ports: vec![1],
        endpoints: vec![
            Endpoint {
                path: RGB.into(),
                formats: vec![*b"YUYV"],
            },
            Endpoint {
                path: IR.into(),
                formats: vec![*b"GREY"],
            },
        ],
    }])
    .expect("install synthetic camera guard");
    let engine = &mut state.engine;
    let operation = engine
        .acquire_account_camera(
            &[RGB, IR],
            irlume_camera::lease::CameraOperationKind::Authentication,
            Duration::from_secs(1),
        )
        .expect("acquire synthetic account camera");
    let t0 = Instant::now();
    let stale = t0 + MAX_CROSS_SPECTRUM_SKEW + Duration::from_secs(2);
    let rgb = bound_uniform_frame(
        operation
            .lease()
            .frame_binding(RGB, StreamRole::Rgb)
            .expect("rgb frame binding"),
        t0,
    );
    let ir = bound_uniform_frame(
        operation
            .lease()
            .frame_binding(IR, StreamRole::Ir)
            .expect("ir frame binding"),
        stale,
    );
    let mut hint = None;
    let mut prev_center = Some((0.5, 0.5));
    let deferred = engine
        .assess_pair_with_guidance(
            PairCapture::Ordinary(rgb, ir, uniform_ir_stats()),
            (Vec::new(), None),
            PairAssessmentContext {
                operation: &operation,
                capture_mode: None,
                sequential: false,
                pair_sequential_retried: false,
                rgb_hard_retried: false,
                held_sessions: true,
                ir_ms: Some(1),
                rgb_pad_score: None,
                ir_to_rgb_registration: None,
                tracked_ir_roi: None,
                allow_proactive_ir_roi: false,
                diagnostics: &(),
            },
            Some(crate::guidance::GuidanceSlot {
                hint: &mut hint,
                prev_center: &mut prev_center,
            }),
        )
        .ok()
        .expect("stale pair rejects cleanly as Uncertain");
    assert_eq!(deferred.assessment.verdict, Verdict::Uncertain);
    assert_eq!(hint, None);
    assert_eq!(
        prev_center, None,
        "EligiblePairEvidence::Reject must clear prev_center so HoldStill never spans a skew gap"
    );
}

#[test]
fn managed_pending_collects_five_fresh_samples_and_materializes_only_the_last() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    // Another transaction's partial vote must not shorten this collection.
    engine.vit_scores.extend([0.2; 4]);
    let mut samples = 0;
    let mut identities = Vec::new();
    let prepared = engine
        .collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let sample = samples;
                samples += 1;
                let evidence = visible_pair_sample(engine, sample, 0.2, false);
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        identities.push(evidence.identity.0.as_ref().unwrap().data[0]);
                        assert_eq!(evidence.identity.1.as_ref().unwrap().data[0], sample);
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            Instant::now,
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();
    assert_eq!(samples, 5);
    assert_eq!(identities, [4]);
    assert!(
        engine.vit_scores.is_empty(),
        "transaction must retire its vote"
    );
    let out = engine
        .finish_pair_authentication(
            &paired_enrollment(),
            AuthenticationPurpose::Verify,
            Some("login"),
            Ok(prepared),
            None,
            &(),
        )
        .unwrap();
    engine.ir_available = previous_ir;
    assert!(
        out.granted,
        "complete concurrent identity must retain its grant arms"
    );
}

#[test]
fn managed_slow_rgb_replay_needs_the_fifth_sample_inside_the_original_budget() {
    // Timing-only fixture from #1399, comment 7066259376, relative to the
    // start of EngineAuthenticate (trace offset 4_558_348 us). The concurrent
    // RGB sample stream delivered about 7.46 fps.
    // These times drive the real collector's clock, not the camera driver.
    const RATE_READY_US: u64 = 9_102_247;
    const PENDING_US: [u64; 4] = [11_178_768, 12_386_845, 13_594_730, 14_802_693];
    const FIFTH_CAPTURE_CUTOFF_US: u64 = 15_070_632;
    // There was no fifth liveness result. The positive control models that
    // round at the observed fourth-round cost and saves startup time only.
    const FIFTH_COMPLETE_US: u64 = PENDING_US[3] + (PENDING_US[3] - PENDING_US[2]);

    struct RestoreIrAvailability<'a> {
        engine: &'a mut Engine,
        previous: bool,
    }

    impl Drop for RestoreIrAvailability<'_> {
        fn drop(&mut self) {
            self.engine.ir_available = self.previous;
        }
    }

    let _guard = env_guard();
    let mut state = shared();
    let restore = RestoreIrAvailability {
        previous: state.engine.ir_available,
        engine: &mut state.engine,
    };
    let engine = &mut *restore.engine;
    engine.ir_available = true;
    for saved_startup_us in [0, 1_500_000] {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(GRACE_WINDOW_MS);
        let at = |elapsed| start + Duration::from_micros(elapsed - saved_startup_us);
        let clock = Cell::new(at(RATE_READY_US));
        let mut capture_calls = 0;
        let mut completed_samples = 0;
        let mut materialized = Vec::new();

        let prepared = engine.collect_concurrent_pending_with(
            deadline,
            |engine| {
                assert!(clock.get() < deadline, "no capture starts after expiry");
                let sample = capture_calls;
                capture_calls += 1;
                match PENDING_US.get(usize::from(sample)) {
                    Some(&elapsed) => clock.set(at(elapsed)),
                    None if saved_startup_us == 0 => {
                        // Replay the capture callback's terminal expiry:
                        // no fifth sample was delivered to liveness or PAD.
                        clock.set(at(FIFTH_CAPTURE_CUTOFF_US));
                        assert!(clock.get() >= deadline);
                        return Err(irlume_common::Error::DeadlineExpired.into());
                    }
                    None => clock.set(at(FIFTH_COMPLETE_US)),
                }
                assert!(clock.get() < deadline);
                completed_samples += 1;
                let evidence = visible_pair_sample(engine, sample, 0.2, false);
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        materialized.push(sample);
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            || clock.get(),
        );
        assert_eq!(capture_calls, 5);
        assert!(engine.vit_scores.is_empty(), "the vote is request-local");
        if saved_startup_us == 0 {
            assert_eq!(completed_samples, 4);
            assert!(
                materialized.is_empty(),
                "partial PAD must not reach identity"
            );
            assert!(matches!(
                &prepared,
                Err(CapturePathError::Other(
                    irlume_common::Error::DeadlineExpired
                ))
            ));
            assert_eq!(engine.last_attempt_facts.rgb_face, None);
        } else {
            assert_eq!(completed_samples, 5);
            assert_eq!(materialized, [4]);
        }
        let outcome = engine.finish_pair_authentication(
            &paired_enrollment(),
            AuthenticationPurpose::Verify,
            Some("kde"),
            prepared,
            None,
            &(),
        );
        if saved_startup_us == 0 {
            assert!(matches!(
                outcome,
                Err(irlume_common::Error::DeadlineExpired)
            ));
        } else {
            assert!(
                outcome.unwrap().granted,
                "the complete, in-budget control must grant"
            );
        }
    }
}

#[test]
fn managed_pending_hard_ir_failure_stops_without_identity_or_a_sixth_sample() {
    let _guard = env_guard();
    let mut state = shared();
    for fail_at in 0..5 {
        let mut samples = 0;
        let prepared = state
            .engine
            .collect_concurrent_pending_with(
                Instant::now() + Duration::from_secs(15),
                |engine| {
                    let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                    if samples == fail_at {
                        evidence.assessment.ir_pad = PadEvidence::InferenceFailed;
                    }
                    samples += 1;
                    engine
                        .prepare_pair_authentication_with(evidence, |_, _| {
                            panic!("identity on failed PAD")
                        })
                        .map_err(CapturePathError::from)
                },
                Instant::now,
            )
            .map_err(CapturePathError::into_inner)
            .unwrap();
        let PreparedPairAuthentication::Refused(outcome) = prepared else {
            panic!("PAD failure admitted");
        };
        assert_eq!(outcome.kind, OutcomeKind::RuntimeUnavailable);
        assert_eq!(samples, fail_at + 1);
        assert!(state.engine.vit_scores.is_empty());
    }
    let mut samples = 0;
    let prepared = state
        .engine
        .collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |_| {
                samples += 1;
                Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                    OutcomeKind::RgbPadPending,
                    "synthetic pending",
                )))
            },
            Instant::now,
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();
    assert_eq!(samples, VIT_PAD_VOTE_N);
    assert!(matches!(
        prepared,
        PreparedPairAuthentication::Refused(Outcome {
            kind: OutcomeKind::RgbPadPending,
            ..
        })
    ));
}

#[test]
fn managed_non_live_ends_the_collection_and_preserves_eager_preparation() {
    let _guard = env_guard();
    let mut state = shared();
    // Non-retryable Spoof still ends the collection immediately after eager
    // preparation, clearing accumulated votes.
    let mut samples = 0;
    let mut identities = 0;
    let prepared = state
        .engine
        .collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                if samples == 1 {
                    evidence.assessment.verdict = Verdict::Spoof;
                }
                samples += 1;
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        identities += 1;
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            Instant::now,
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();
    assert_eq!(samples, 2);
    assert_eq!(identities, 1);
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(state.engine.vit_scores.is_empty());
}

#[test]
fn held_pair_presence_retry_kind_classifies_every_boundary() {
    let base_assessment = |verdict, cause, has_rgb: bool, has_ir: bool, ir_pad| {
        let (_, mut assessment) = pad_matching_fixture(0.2, false);
        assessment.verdict = verdict;
        assessment.deny_cause = cause;
        assessment.embedding = has_rgb.then_some([0.0; 512]);
        assessment.ir_embedding = has_ir.then_some(vec![0.0; 512]);
        assessment.ir_pad = ir_pad;
        PreparedPairAuthentication::Ready(Box::new(assessment))
    };

    // Retryable presence/framing cases (matching `authenticate_qualified_assessment_inner`'s
    // `liveness_deny_kind` classification).
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::Other,
            false,
            false,
            PadEvidence::NotApplicable,
        )),
        Some(OutcomeKind::Uncertain)
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::Other,
            true,
            true,
            PadEvidence::Score(0.1),
        )),
        Some(OutcomeKind::Uncertain)
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Spoof,
            irlume_liveness::DenyCause::NoIrFace,
            true,
            false,
            PadEvidence::NotApplicable,
        )),
        Some(OutcomeKind::SpoofNoIrFace)
    );

    // Must NEVER retry inside the held pair: Live, dark-IR candidate,
    // non-NoIrFace Spoof, ExposureUnmeasurable, required PAD execution failure,
    // or Refused.
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Live,
            irlume_liveness::DenyCause::default(),
            true,
            true,
            PadEvidence::Score(0.1),
        )),
        None
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::Other,
            false,
            true,
            PadEvidence::Score(0.1),
        )),
        None,
        "dark-IR candidates can grant and must exit to admission"
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Spoof,
            irlume_liveness::DenyCause::Other,
            true,
            true,
            PadEvidence::Score(0.1),
        )),
        None,
        "non-NoIrFace spoof must deny immediately"
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::ExposureUnmeasurable,
            true,
            true,
            PadEvidence::Score(0.1),
        )),
        None,
        "unmeasurable exposure is terminal"
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&base_assessment(
            Verdict::Uncertain,
            irlume_liveness::DenyCause::Other,
            true,
            true,
            PadEvidence::InferenceFailed,
        )),
        None,
        "required PAD execution failure stops retries (ADR-0019 / 2026-11-17)"
    );
    assert_eq!(
        managed_pad::held_pair_presence_retry_kind(&PreparedPairAuthentication::Refused(
            Outcome::deny(OutcomeKind::RgbPadPending, "pending")
        )),
        None
    );
}

#[test]
fn managed_presence_retry_reuses_held_pair_and_resets_partial_votes() {
    let _guard = env_guard();
    let mut state = shared();
    let mut arms = 0;
    let mut establishes = 0;
    let mut samples = 0u8;
    let mut identities = 0;
    let start = Instant::now();
    let clock = Cell::new(start);

    let (prepared, existed, release) = managed_pad::with_managed_pair(
        || {
            arms += 1;
            Ok(((), ()))
        },
        |_, _| {
            establishes += 1;
            Ok(())
        },
        |_, _| {
            state.engine.collect_concurrent_pending_with(
                start + Duration::from_secs(15),
                |engine| {
                    let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                    samples += 1;
                    if samples == 3 {
                        // Framing miss after 2 pending votes.
                        evidence.assessment.verdict = Verdict::Uncertain;
                    } else if samples == 4 {
                        // Absent face on the following sample.
                        evidence.identity = (None, None);
                        evidence.assessment.signals = Signals::default();
                        evidence.assessment.verdict = Verdict::Uncertain;
                        evidence.assessment.rgb_pad = PadEvidence::NotApplicable;
                        evidence.assessment.ir_pad = PadEvidence::NotApplicable;
                    }
                    clock.set(clock.get() + Duration::from_millis(200));
                    engine
                        .prepare_pair_authentication_with(evidence, |_, evidence| {
                            identities += 1;
                            Ok(materialize_synthetic_pair(evidence))
                        })
                        .map_err(CapturePathError::from)
                },
                || clock.get(),
            )
        },
        &(),
    );
    assert!(existed);
    assert!(release.is_some());
    assert_eq!(arms, 1, "must not re-arm on presence retries");
    assert_eq!(
        establishes, 1,
        "must not re-establish rate on presence retries"
    );
    // 2 pending + 1 uncertain + 1 no-face + 5 full fresh live samples = 9.
    assert_eq!(samples, 9);
    // Identity ran only on the final live sample (9), not on pending or
    // presence-retry samples (ADR-0020 amendment 2026-12-18).
    assert_eq!(identities, 1);
    let prepared = prepared.map_err(CapturePathError::into_inner).unwrap();
    assert!(matches!(
        prepared,
        PreparedPairAuthentication::Ready(ref a) if a.verdict == Verdict::Live
    ));
    assert!(state.engine.vit_scores.is_empty());
}

#[test]
fn managed_presence_retry_stops_when_remaining_budget_is_below_sample_cost() {
    let _guard = env_guard();
    let mut state = shared();
    let start = Instant::now();
    let deadline = start + Duration::from_millis(900);
    let clock = Cell::new(start);
    let mut samples = 0u8;
    let mut identities = 0usize;

    let prepared = state
        .engine
        .collect_concurrent_pending_with(
            deadline,
            |engine| {
                let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                samples += 1;
                evidence.assessment.verdict = Verdict::Uncertain;
                // Each sample takes 500 ms: after 1 sample, 400 ms < 500 ms remains.
                clock.set(clock.get() + Duration::from_millis(500));
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        identities += 1;
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            || clock.get(),
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();

    assert_eq!(samples, 1, "must settle rather than overrun deadline");
    assert_eq!(
        identities, 0,
        "settled presence refusal must not materialize identity"
    );
    assert!(matches!(
        prepared,
        PreparedPairAuthentication::PresenceRefused {
            ref assessment,
            kind: OutcomeKind::Uncertain,
            ..
        } if assessment.verdict == Verdict::Uncertain
    ));
    assert!(state.engine.vit_scores.is_empty());
}

#[test]
fn managed_transport_or_inference_failure_discards_prepared_evidence_and_facts() {
    let _guard = env_guard();
    let mut state = shared();
    for transport in [false, true] {
        let mut samples = 0;
        let mut identities = 0;
        let result = state.engine.collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let evidence = visible_pair_sample(engine, samples, 0.2, false);
                samples += 1;
                let prepared = engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        identities += 1;
                        if transport {
                            Ok(materialize_synthetic_pair(evidence))
                        } else {
                            Err(irlume_common::Error::Hardware("synthetic inference".into()))
                        }
                    })
                    .map_err(CapturePathError::from)?;
                if samples == 5 {
                    drop(prepared); // Successful work is invalidated by its tail drain.
                    Err(CapturePathError::ConcurrentPair(
                        irlume_common::Error::Hardware("synthetic tail".into()),
                    ))
                } else {
                    Ok(prepared)
                }
            },
            Instant::now,
        );
        assert_eq!(samples, 5);
        assert_eq!(identities, 1);
        assert_eq!(
            matches!(&result, Err(CapturePathError::ConcurrentPair(_))),
            transport
        );
        assert!(result.is_err());
        assert!(state.engine.vit_scores.is_empty());
        assert_eq!(state.engine.last_attempt_facts.rgb_face, None);
    }
}

#[test]
fn managed_completed_pending_at_expiry_and_panic_clear_votes_without_later_work() {
    let _guard = env_guard();
    let mut state = shared();
    let start = Instant::now();
    let clock = Cell::new(start);
    let deadline = start + Duration::from_secs(15);
    let mut samples = 0;
    let result = state.engine.collect_concurrent_pending_with(
        deadline,
        |engine| {
            samples += 1;
            let evidence = visible_pair_sample(engine, 0, 0.2, false);
            let prepared = engine
                .prepare_pair_authentication_with(evidence, |_, _| panic!("pending identity"))
                .map_err(CapturePathError::from);
            clock.set(deadline);
            prepared
        },
        || clock.get(),
    );
    assert_eq!(samples, 1);
    assert!(matches!(
        result,
        Ok(PreparedPairAuthentication::Refused(Outcome {
            kind: OutcomeKind::RgbPadPending,
            ..
        }))
    ));
    assert!(state.engine.vit_scores.is_empty());
    assert!(
        state.engine.last_attempt_facts.rgb_face.is_some(),
        "completed denial retains its own facts"
    );

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        state.engine.collect_concurrent_pending_with(
            deadline,
            |engine| {
                engine.vit_scores.push(0.2);
                engine.last_attempt_facts.rgb_face = Some((0.5, 0.5));
                panic!("synthetic processing panic")
            },
            || start,
        )
    }));
    assert!(panic.is_err());
    assert!(state.engine.vit_scores.is_empty());
    assert_eq!(state.engine.last_attempt_facts.rgb_face, None);
}

fn concurrent_mode() -> CaptureModeSelection {
    CaptureModeSelection {
        sequential: false,
        source: STORED_CAPTURE_MODE_SOURCE,
        runtime_key: Some("synthetic".into()),
        runtime_contract: None,
        qualification_state: irlume_common::diagnostics::QualificationState::QualifiedConcurrent,
        qualification_reason: None,
        authoritative_rate_shortfalls: None,
        latest_attempt_rate_shortfalls: None,
        operation_demoted: Cell::new(false),
    }
}

#[test]
fn ir_rate_renewal_distinguishes_five_callbacks_from_a_completed_visible_vote() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    let mode = concurrent_mode();
    for (misses, dark) in [(0, false), (4, true), (0, true), (1, false)] {
        let mut calls = 0;
        let mut windows = managed_pad::PairWindows::default();
        let start = Instant::now();
        let prepared = engine.collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let mut sample = visible_pair_sample(engine, calls, 0.2, false);
                calls += 1;
                let at = start + Duration::from_millis(u64::from(calls));
                let window = irlume_camera::CaptureWindow { start: at, end: at };
                assert!(windows.advance(window, window));
                if calls <= misses {
                    sample.identity = (None, None);
                    sample.assessment.signals = Signals::default();
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    sample.assessment.ir_pad = PadEvidence::NotApplicable;
                } else if dark && calls == 5 {
                    sample.identity.0 = None;
                    sample.assessment.signals.rgb_face = None;
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    sample.assessment.rgb_frame_mean = 10.0;
                }
                engine
                    .prepare_pair_authentication_with(sample, |_, evidence| {
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            Instant::now,
        );
        let complete_vote = windows.complete_vote(&prepared);
        let outcome = engine.finish_pair_authentication(
            &paired_enrollment(),
            AuthenticationPurpose::Verify,
            None,
            prepared,
            None,
            &(),
        );
        assert!(outcome.as_ref().unwrap().granted);
        assert_eq!(calls, if dark { 5 } else { 5 + misses });
        assert_eq!(
            managed_pad::renewable(
                &mode,
                AuthenticationPurpose::Verify,
                None,
                complete_vote,
                &outcome
            ),
            misses == 0 && !dark,
            "misses={misses} dark={dark}",
        );
    }
    engine.ir_available = previous_ir;
}

#[test]
fn ir_rate_renewal_needs_one_qualified_local_verification() {
    use AuthenticationPurpose::{AppConsent, CredentialRelease, Verify};
    let mut mode = concurrent_mode();
    let grant = Ok(Outcome::grant(1.0, "synthetic match"));
    let denied = Ok(Outcome::deny_live(OutcomeKind::BelowThreshold, 0.0, "miss"));
    let failed = Err(irlume_common::Error::DeadlineExpired);
    for (purpose, service, complete, result, expected) in [
        (Verify, None, true, &grant, true),
        (Verify, Some("login"), true, &grant, true),
        (Verify, Some("kde"), true, &grant, true),
        (Verify, None, false, &grant, false),
        (Verify, None, true, &denied, false),
        (Verify, None, true, &failed, false),
        (Verify, Some("sudo"), true, &grant, false),
        (Verify, Some("unknown-service"), true, &grant, false),
        (AppConsent, Some("polkit-1"), true, &grant, false),
        (CredentialRelease, Some("login"), true, &grant, false),
    ] {
        assert_eq!(
            managed_pad::renewable(&mode, purpose, service, complete, result),
            expected
        );
    }
    mode.source = ENV_CAPTURE_MODE_SOURCE;
    assert!(!managed_pad::renewable(&mode, Verify, None, true, &grant));
    mode.source = STORED_CAPTURE_MODE_SOURCE;
    mode.demote_operation();
    assert!(!managed_pad::renewable(&mode, Verify, None, true, &grant));
}

#[test]
fn managed_eligibility_preserves_authority_models_service_and_window_scope() {
    // (service, local or unknown, credential release, privileged prompt)
    for source in [
        STORED_CAPTURE_MODE_SOURCE,
        ENV_CAPTURE_MODE_SOURCE,
        "default",
        RUNTIME_CAPTURE_MODE_SOURCE,
    ] {
        for (service, local, release, privileged) in [
            (Some("login"), true, true, false),
            (Some("kde-fingerprint"), true, true, false),
            (None, true, false, false),
            (Some("unknown-local-service"), true, false, false),
            (Some("sudo"), false, false, true),
            (Some("polkit-1"), false, false, true),
            (Some("sshd"), false, false, false),
        ] {
            for opt_in in [false, true] {
                let mut mode = concurrent_mode();
                mode.source = source;
                for purpose in [
                    AuthenticationPurpose::Verify,
                    AuthenticationPurpose::CredentialRelease,
                    AuthenticationPurpose::AppConsent,
                ] {
                    let purpose_allowed = match purpose {
                        AuthenticationPurpose::Verify => local || (opt_in && privileged),
                        AuthenticationPurpose::CredentialRelease => release,
                        AuthenticationPurpose::AppConsent => opt_in && privileged,
                    };
                    assert_eq!(
                        crate::managed_pad::eligible_configuration(
                            &mode, true, true, true, 15_000, purpose, service, opt_in
                        ),
                        purpose_allowed
                            && matches!(
                                source,
                                STORED_CAPTURE_MODE_SOURCE | ENV_CAPTURE_MODE_SOURCE
                            ),
                        "{service:?} {purpose:?} opt_in={opt_in} source={source}"
                    );
                }
            }
        }
    }
    // A privileged prompt the setting admits still needs the login window and
    // a concurrent pair.
    let mut mode = concurrent_mode();
    assert!(!crate::managed_pad::eligible_configuration(
        &mode,
        true,
        true,
        true,
        14_999,
        AuthenticationPurpose::Verify,
        Some("sudo"),
        true
    ));
    mode.sequential = true;
    assert!(!crate::managed_pad::eligible_configuration(
        &mode,
        true,
        true,
        true,
        15_000,
        AuthenticationPurpose::AppConsent,
        Some("polkit-1"),
        true
    ));
    let mut mode = concurrent_mode();
    assert!(
        !crate::managed_pad::eligible(
            &mode,
            true,
            true,
            true,
            15_000,
            AuthenticationPurpose::Verify,
            Some("login")
        ),
        "no exact live contract"
    );
    for (ir, rgb_pad, ir_pad, window) in [
        (false, true, true, 15_000),
        (true, false, true, 15_000),
        (true, true, false, 15_000),
        (true, true, true, 14_999),
    ] {
        assert!(!crate::managed_pad::eligible_configuration(
            &mode,
            ir,
            rgb_pad,
            ir_pad,
            window,
            AuthenticationPurpose::Verify,
            Some("login"),
            false
        ));
    }
    mode.qualification_state = irlume_common::diagnostics::QualificationState::MeasuredSequential;
    assert!(!crate::managed_pad::eligible_configuration(
        &mode,
        true,
        true,
        true,
        15_000,
        AuthenticationPurpose::Verify,
        Some("login"),
        false
    ));
    mode.source = ENV_CAPTURE_MODE_SOURCE;
    assert!(crate::managed_pad::eligible_configuration(
        &mode,
        true,
        true,
        true,
        15_000,
        AuthenticationPurpose::Verify,
        Some("login"),
        false
    ));
    mode.operation_demoted.set(true);
    assert!(!crate::managed_pad::eligible_configuration(
        &mode,
        true,
        true,
        true,
        15_000,
        AuthenticationPurpose::Verify,
        Some("login"),
        false
    ));
}

#[test]
fn managed_cancel_between_samples_stops_and_releases_both_owners_without_fallback() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    struct Owner<'a>(&'a Cell<usize>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let signal = Arc::new(AtomicBool::new(false));
    let hook = signal.clone();
    state
        .engine
        .set_request_cancel_signal(Arc::new(move || hook.load(Ordering::SeqCst)));
    let released = Cell::new(0);
    let mut samples = 0;
    let prepared = with_owned_pair((Owner(&released), Owner(&released)), &(), |_, _| {
        state.engine.collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                assert_eq!(released.get(), 0);
                samples += 1;
                let evidence = visible_pair_sample(engine, 0, 0.2, false);
                let result = engine
                    .prepare_pair_authentication_with(evidence, |_, _| panic!("pending identity"))
                    .map_err(CapturePathError::from);
                signal.store(true, Ordering::SeqCst);
                result
            },
            Instant::now,
        )
    });
    state.engine.request_cancelled = None;
    assert_eq!(released.get(), 2);
    let mut fallback = false;
    let result = state.engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        Some("login"),
        prepared,
        Some(&mut fallback),
        &(),
    );
    assert_eq!(samples, 1);
    assert!(!fallback);
    assert!(matches!(result, Err(irlume_common::Error::Preempted(_))));
    assert!(state.engine.vit_scores.is_empty());
    assert_eq!(state.engine.last_attempt_facts.rgb_face, None);
}

#[test]
fn managed_complete_batch_is_one_outer_attempt_and_preserves_final_match_decision() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for matching in [true, false] {
        let started = Instant::now();
        let clock = Cell::new(started);
        let attempts = Cell::new(0);
        let mut samples = 0;
        let mut identities = 0;
        let mut costliest = Duration::ZERO;
        let (result, fallback, _deferred) = engine.authentication_attempt_loop_with(
            started + Duration::from_secs(15),
            15_000,
            &mut costliest,
            |engine| {
                attempts.set(attempts.get() + 1);
                assert_eq!(attempts.get(), 1, "identity decision must not repeat");
                // Includes startup, every sample, processing and owner release.
                clock.set(clock.get() + Duration::from_secs(3));
                let prepared = engine.collect_concurrent_pending_with(
                    started + Duration::from_secs(15),
                    |engine| {
                        let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                        samples += 1;
                        if !matching {
                            evidence.identity.0.as_mut().unwrap().data[1] = 1;
                            evidence.identity.1.as_mut().unwrap().data[1] = 1;
                        }
                        clock.set(clock.get() + Duration::from_millis(400));
                        engine
                            .prepare_pair_authentication_with(evidence, |_, evidence| {
                                identities += 1;
                                Ok(materialize_synthetic_pair(evidence))
                            })
                            .map_err(CapturePathError::from)
                    },
                    || clock.get(),
                );
                (
                    engine.finish_pair_authentication(
                        &paired_enrollment(),
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        prepared,
                        None,
                        &(),
                    ),
                    false,
                    None::<()>,
                )
            },
            || clock.get(),
        );
        assert!(!fallback);
        assert_eq!(samples, 5);
        assert_eq!(identities, 1);
        assert_eq!(costliest, Duration::from_secs(5));
        assert_eq!(
            result.unwrap().kind,
            if matching {
                OutcomeKind::Granted
            } else {
                OutcomeKind::BelowThreshold
            }
        );
    }
    engine.ir_available = previous_ir;
}

#[test]
fn managed_missing_face_retires_votes_before_another_presentation() {
    let _guard = env_guard();
    let mut state = shared();
    // 1. Inside one held pair: 4 pending Live votes followed by a missing-face
    // sample retires all 4 votes so 5 brand-new Live samples (10 total) are
    // required before returning Ready(Live).
    let mut in_pair_samples = 0u8;
    let in_pair = state
        .engine
        .collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let mut evidence = visible_pair_sample(engine, in_pair_samples, 0.2, false);
                in_pair_samples += 1;
                if in_pair_samples == 5 {
                    evidence.identity = (None, None);
                    evidence.assessment.signals = Signals::default();
                    evidence.assessment.verdict = Verdict::Uncertain;
                    evidence.assessment.rgb_pad = PadEvidence::NotApplicable;
                    evidence.assessment.ir_pad = PadEvidence::NotApplicable;
                }
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            Instant::now,
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();
    assert_eq!(in_pair_samples, 10);
    assert!(matches!(
        in_pair,
        PreparedPairAuthentication::Ready(ref a) if a.verdict == Verdict::Live
    ));
    assert!(state.engine.vit_scores.is_empty());

    // 2. When remaining budget cannot fit another sample after the missing
    // face, the held pair settles Uncertain with votes cleared and a later
    // collection still needs all 5 fresh samples.
    let start = Instant::now();
    let deadline = start + Duration::from_millis(550);
    let clock = Cell::new(start);
    let mut samples = 0u8;
    let prepared = state.engine.collect_concurrent_pending_with(
        deadline,
        |engine| {
            let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
            samples += 1;
            if samples == 5 {
                evidence.identity = (None, None);
                evidence.assessment.signals = Signals::default();
                evidence.assessment.verdict = Verdict::Uncertain;
                evidence.assessment.rgb_pad = PadEvidence::NotApplicable;
                evidence.assessment.ir_pad = PadEvidence::NotApplicable;
            }
            clock.set(clock.get() + Duration::from_millis(100));
            engine
                .prepare_pair_authentication_with(evidence, |_, evidence| {
                    Ok(materialize_synthetic_pair(evidence))
                })
                .map_err(CapturePathError::from)
        },
        || clock.get(),
    );
    let result = state
        .engine
        .finish_pair_authentication(
            &paired_enrollment(),
            AuthenticationPurpose::Verify,
            Some("login"),
            prepared,
            None,
            &(),
        )
        .unwrap();
    assert_eq!(samples, 5);
    assert_eq!(result.kind, OutcomeKind::Uncertain);
    assert!(state.engine.vit_scores.is_empty());
    let mut fresh = 0;
    let prepared = state
        .engine
        .collect_concurrent_pending_with(
            Instant::now() + Duration::from_secs(15),
            |engine| {
                let evidence = visible_pair_sample(engine, fresh, 0.2, false);
                fresh += 1;
                engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
            Instant::now,
        )
        .map_err(CapturePathError::into_inner)
        .unwrap();
    assert_eq!(fresh, 5);
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(state.engine.vit_scores.is_empty());
}

#[test]
fn managed_pair_windows_reject_replay_overlap_reversal_and_accept_drain_gaps() {
    use crate::managed_pad::PairWindows;
    use irlume_camera::CaptureWindow;
    let start = Instant::now();
    let window = |a, b| CaptureWindow {
        start: start + Duration::from_millis(a),
        end: start + Duration::from_millis(b),
    };
    for (rgb, ir) in [
        (window(0, 20), window(5, 25)),   // replay
        (window(20, 40), window(30, 50)), // shared RGB endpoint
        (window(21, 40), window(24, 50)), // overlapping IR
        (window(15, 10), window(30, 50)), // reversed window
        (window(30, 50), window(35, 31)), // reversed IR
    ] {
        let mut windows = PairWindows::default();
        assert!(windows.advance(window(0, 20), window(5, 25)));
        assert!(!windows.advance(rgb, ir));
        assert!(
            windows.advance(window(200, 220), window(205, 225)),
            "validated drained frames need not be samples"
        );
    }
    let mut windows = PairWindows::default();
    assert!(
        !windows.advance(window(20, 0), window(5, 25)),
        "first sample must be well ordered"
    );
    assert!(windows.advance(window(0, 20), window(5, 25)));
    assert!(windows.advance(window(21, 41), window(26, 46)));
}

#[test]
fn managed_pair_arms_and_establishes_once_and_releases_before_admission() {
    use crate::managed_pad::with_managed_pair;
    struct Owner<'a>(&'a Cell<usize>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let released = Cell::new(0);
    let armed = Cell::new(0);
    let rate = Cell::new(0);
    let mut samples = 0;
    let (prepared, owned, deferred) = with_managed_pair(
        || {
            armed.set(armed.get() + 1);
            Ok((Owner(&released), Owner(&released)))
        },
        |_, _| {
            assert_eq!(released.get(), 0);
            rate.set(rate.get() + 1);
            Ok(())
        },
        |_, _| {
            state.engine.collect_concurrent_pending_with(
                Instant::now() + Duration::from_secs(15),
                |engine| {
                    assert_eq!(armed.get(), 1);
                    assert_eq!(rate.get(), 1);
                    assert_eq!(released.get(), 0);
                    let sample = visible_pair_sample(engine, samples, 0.2, false);
                    samples += 1;
                    engine
                        .prepare_pair_authentication_with(sample, |_, evidence| {
                            assert_eq!(
                                released.get(),
                                0,
                                "identity processing still owns serviced queues"
                            );
                            Ok(materialize_synthetic_pair(evidence))
                        })
                        .map_err(CapturePathError::from)
                },
                Instant::now,
            )
        },
        &(),
    );
    // ADR-0027: a collected pair comes back deferred, still unreleased, so
    // the decision can be delivered first; the caller's drop releases both.
    assert_eq!(
        (armed.get(), rate.get(), samples, released.get()),
        (1, 1, 5, 0)
    );
    assert!(owned, "an armed pair existed");
    assert!(
        deferred.is_some(),
        "a collected pair is handed back for deferred release"
    );
    drop(deferred);
    assert_eq!(released.get(), 2, "the deferred release drops both owners");
    let previous_ir = state.engine.ir_available;
    state.engine.ir_available = true;
    let result = state.engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        Some("login"),
        prepared,
        None,
        &(),
    );
    state.engine.ir_available = previous_ir;
    assert!(result.unwrap().granted);
}

#[test]
fn managed_pair_releases_on_rate_processing_error_and_panic_without_admission() {
    use crate::managed_pad::with_managed_pair;
    struct Owner<'a>(&'a Cell<usize>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    for fault in ["rate", "processing", "panic"] {
        let released = Cell::new(0);
        let processed = Cell::new(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_managed_pair(
                || Ok((Owner(&released), Owner(&released))),
                |_, _| {
                    if fault == "rate" {
                        Err(CapturePathError::ConcurrentPair(
                            irlume_common::Error::Hardware("rate failure".into()),
                        ))
                    } else {
                        Ok(())
                    }
                },
                |_, _| {
                    processed.set(processed.get() + 1);
                    assert_ne!(fault, "panic", "processing panic");
                    Err::<(), _>(CapturePathError::Other(irlume_common::Error::Hardware(
                        "inference failure".into(),
                    )))
                },
                &(),
            )
        }));
        assert_eq!(released.get(), 2);
        assert_eq!(processed.get(), usize::from(fault != "rate"));
        match result {
            Ok((Err(error), owned, deferred)) => {
                assert_eq!(
                    matches!(error, CapturePathError::ConcurrentPair(_)),
                    fault == "rate"
                );
                assert!(owned, "the failed pair still existed and was released");
                assert!(
                    deferred.is_none(),
                    "an errored pair is released inside, nothing is deferred"
                );
            }
            Err(_) => assert_eq!(fault, "panic"),
            Ok((Ok(_), _, _)) => panic!("failed work admitted"),
        }
    }
}

/// A pair that never armed owned nothing: the caller must not report a
/// finalization interval for a release that did not happen.
#[test]
fn managed_pair_reports_no_owner_when_arming_fails() {
    use crate::managed_pad::with_managed_pair;
    let established = Cell::new(false);
    let (result, owned, deferred) = with_managed_pair(
        || {
            Err::<((), ()), _>(CapturePathError::ConcurrentPair(
                irlume_common::Error::Hardware("first session refused".into()),
            ))
        },
        |_, _| {
            established.set(true);
            Ok(())
        },
        |_, _| Ok(()),
        &(),
    );
    assert!(matches!(result, Err(CapturePathError::ConcurrentPair(_))));
    assert!(!owned);
    assert!(deferred.is_none());
    assert!(!established.get());
}

/// ADR-0027 at the loop, the settling case: a retryable refusal whose retry
/// would not fit keeps its deferral (the final refusal is delivered before
/// the teardown), and the fit question was asked with the release allowance
/// included, so a retry is never admitted on a cost that omits its teardown.
#[test]
fn attempt_loop_keeps_the_deferral_when_a_retry_would_not_fit() {
    use std::cell::Cell;
    struct Owner<'a>(&'a Cell<usize>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let released = Cell::new(0);
    let start = Instant::now();
    let clock = Cell::new(start);
    let rounds = Cell::new(0);
    let mut costliest = Duration::ZERO;
    // 15 s window; the round takes 12 s, leaving 3 s: a retry of 12 s (+ the
    // 1.5 s release allowance) cannot fit, so the loop settles.
    let (result, fallback, deferred) = state.engine.authentication_attempt_loop_with(
        start + Duration::from_secs(15),
        15_000,
        &mut costliest,
        |_| {
            rounds.set(rounds.get() + 1);
            clock.set(clock.get() + Duration::from_secs(12));
            let release = crate::DeferredPairRelease {
                pair: Some((Owner(&released), Owner(&released))),
                diagnostics: &(),
            };
            (
                Ok(Outcome::deny(OutcomeKind::RgbPadPending, "one vote short")),
                false,
                Some(release),
            )
        },
        || clock.get(),
    );
    assert!(!fallback);
    assert_eq!(rounds.get(), 1, "no retry was admitted");
    assert_eq!(result.unwrap().kind, OutcomeKind::RgbPadPending);
    assert_eq!(released.get(), 0, "the settling round kept its deferral");
    drop(deferred.expect("handed back"));
    assert_eq!(released.get(), 2);
}

/// Across several retryable rounds the release is counted once per round,
/// never twice: after round 1 retried (capture 2 s, release 1.5 s), round 2
/// ends with 4 s left; the next retry needs the pending release (1.5 s) plus
/// one capture (2 s) = 3.5 s, so it fits and round 3 runs. Counting the
/// release inside the capture estimate as well (5 s) would have settled
/// with a false refusal.
#[test]
fn attempt_loop_counts_each_rounds_release_once_across_retries() {
    use std::cell::Cell;
    // Dropping an owner takes 750 ms of the scripted clock: a pair release
    // is 1.5 s, and the loop measures it through `now()` like production.
    struct Owner<'a>(&'a Cell<usize>, &'a Cell<Instant>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
            self.1.set(self.1.get() + Duration::from_millis(750));
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let released = Cell::new(0);
    let start = Instant::now();
    let clock = Cell::new(start);
    let rounds = Cell::new(0);
    let mut costliest = Duration::ZERO;
    // Window 10.4 s. Round 1: capture 2 s (t=2), retried, release 1.5 s
    // (t=3.5). Round 2: capture 2 s (t=5.5); 4.9 s left against 1.5 + 2 =
    // 3.5: fits, release (t=7). Round 3: capture 2 s (t=9); 1.4 s left:
    // settle, deferral kept. With the release counted inside the capture
    // estimate as well (1.5 + 3.5 = 5 s), round 2 would have settled.
    let (result, fallback, deferred) = state.engine.authentication_attempt_loop_with(
        start + Duration::from_millis(10_400),
        10_400,
        &mut costliest,
        |_| {
            rounds.set(rounds.get() + 1);
            clock.set(clock.get() + Duration::from_secs(2));
            let release = crate::DeferredPairRelease {
                pair: Some((Owner(&released, &clock), Owner(&released, &clock))),
                diagnostics: &(),
            };
            (
                Ok(Outcome::deny(OutcomeKind::RgbPadPending, "one vote short")),
                false,
                Some(release),
            )
        },
        || clock.get(),
    );
    assert!(!fallback);
    assert_eq!(
        rounds.get(),
        3,
        "round 2 retried because the release was counted once, round 3 settled"
    );
    assert_eq!(result.unwrap().kind, OutcomeKind::RgbPadPending);
    assert_eq!(released.get(), 4, "rounds 1 and 2 released inside the loop");
    assert_eq!(
        state.engine.last_release_cost,
        Some(Duration::from_millis(1500)),
        "the loop measured the release through the clock"
    );
    drop(deferred.expect("round 3 settled with its deferral"));
    assert_eq!(released.get(), 6);
}

/// ADR-0027 at the loop: a final round hands its deferred release back to
/// the caller unreleased; a round the loop retries releases it inside the
/// loop, and the round's measured cost includes that release.
#[test]
fn attempt_loop_defers_release_on_final_rounds_and_releases_retried_rounds_inside() {
    use std::cell::Cell;
    struct Owner<'a>(&'a Cell<usize>);
    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let _guard = env_guard();
    let mut state = shared();
    let released = Cell::new(0);
    let start = Instant::now();
    let clock = Cell::new(start);
    let round = Cell::new(0);
    let mut costliest = Duration::ZERO;
    let (result, fallback, deferred) = state.engine.authentication_attempt_loop_with(
        start + Duration::from_secs(15),
        15_000,
        &mut costliest,
        |_| {
            round.set(round.get() + 1);
            clock.set(clock.get() + Duration::from_secs(1));
            // Round 1: pending PAD (retryable), round 2: a grant (final).
            let outcome = if round.get() == 1 {
                Outcome::deny(OutcomeKind::RgbPadPending, "one vote short")
            } else {
                Outcome::grant(1.0, "synthetic match")
            };
            // Each round's release, seen by the loop through its drop.
            let release = crate::DeferredPairRelease {
                pair: Some((Owner(&released), Owner(&released))),
                diagnostics: &(),
            };
            (Ok(outcome), false, Some(release))
        },
        || clock.get(),
    );
    assert!(!fallback);
    assert_eq!(round.get(), 2);
    assert!(result.unwrap().granted);
    assert_eq!(
        released.get(),
        2,
        "the retried round was released inside the loop, the final one was not"
    );
    let deferred = deferred.expect("the final round hands its release back");
    drop(deferred);
    assert_eq!(
        released.get(),
        4,
        "the caller's drop releases the final pair"
    );
}

#[test]
fn managed_deadline_preserves_completed_hard_refusal_but_never_admits_ready_or_starts_expired() {
    let _guard = env_guard();
    let mut state = shared();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(15);
    for hard_failure in [false, true] {
        let clock = Cell::new(start);
        let mut samples = 0;
        let result = state.engine.collect_concurrent_pending_with(
            deadline,
            |engine| {
                let mut evidence = visible_pair_sample(engine, samples, 0.2, false);
                samples += 1;
                if hard_failure {
                    evidence.assessment.ir_pad = PadEvidence::InferenceFailed;
                }
                let prepared = engine
                    .prepare_pair_authentication_with(evidence, |_, evidence| {
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from);
                if hard_failure || samples == 5 {
                    clock.set(deadline);
                }
                prepared
            },
            || clock.get(),
        );
        if hard_failure {
            assert_eq!(samples, 1);
            assert!(matches!(
                result,
                Ok(PreparedPairAuthentication::Refused(Outcome {
                    kind: OutcomeKind::RuntimeUnavailable,
                    ..
                }))
            ));
            assert!(state.engine.last_attempt_facts.rgb_face.is_some());
        } else {
            assert_eq!(samples, 5);
            assert!(matches!(
                result,
                Err(CapturePathError::Other(
                    irlume_common::Error::DeadlineExpired
                ))
            ));
            assert_eq!(state.engine.last_attempt_facts.rgb_face, None);
        }
        assert!(state.engine.vit_scores.is_empty());
    }
    let result = state.engine.collect_concurrent_pending_with(
        deadline,
        |_| panic!("expired sample must not start"),
        || deadline,
    );
    assert!(matches!(
        result,
        Err(CapturePathError::Other(
            irlume_common::Error::DeadlineExpired
        ))
    ));
    assert!(state.engine.vit_scores.is_empty());
}

#[test]
fn managed_presence_retry_defers_identity_and_preserves_settled_precedence() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    let enrollment = paired_enrollment();

    // 1. Pure presence-retryable refusals defer identity materialization,
    // clear accumulated votes, record attempt facts, and settle identically to
    // eager admission.
    for case in ["lit-uncertain", "spoof-no-ir-face", "no-face"] {
        let make = |engine: &mut Engine| {
            engine.vit_scores.clear();
            engine.vit_pad_votes_deny(0.2);
            engine.vit_pad_votes_deny(0.2);
            let mut sample = visible_pair_sample(engine, 0, 0.2, false);
            match case {
                "lit-uncertain" => {
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.deny_cause = irlume_liveness::DenyCause::Other;
                    sample.assessment.reason = "IR frame blown out".into();
                }
                "spoof-no-ir-face" => {
                    sample.identity.1 = None;
                    sample.assessment.signals.ir_face = None;
                    sample.assessment.verdict = Verdict::Spoof;
                    sample.assessment.deny_cause = irlume_liveness::DenyCause::NoIrFace;
                    sample.assessment.ir_pad = PadEvidence::NotApplicable;
                    sample.assessment.reason = "no face in IR".into();
                }
                "no-face" => {
                    sample.identity = (None, None);
                    sample.assessment.signals = Signals::default();
                    sample.assessment.verdict = Verdict::Uncertain;
                    sample.assessment.deny_cause = irlume_liveness::DenyCause::Other;
                    sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                    sample.assessment.ir_pad = PadEvidence::NotApplicable;
                    sample.assessment.reason = "no face in RGB".into();
                }
                _ => unreachable!(),
            }
            sample
        };

        let sample = make(engine);
        let expected_retry = match case {
            "spoof-no-ir-face" => OutcomeKind::SpoofNoIrFace,
            _ => OutcomeKind::Uncertain,
        };
        let prepared = engine
            .prepare_pair_authentication_with(sample, |_, _| {
                panic!("{case}: pure presence retry must not materialize identity")
            })
            .unwrap();
        assert!(engine.vit_scores.is_empty(), "{case} must clear votes");
        assert_eq!(
            engine.last_attempt_facts.rgb_face.is_some(),
            case != "no-face",
            "{case} must update last_attempt_facts"
        );
        assert_eq!(
            managed_pad::held_pair_presence_retry_kind(&prepared),
            Some(expected_retry),
            "{case} must remain retryable inside held concurrent pair"
        );
        let actual = engine
            .finish_pair_authentication(
                &enrollment,
                AuthenticationPurpose::Verify,
                Some("login"),
                Ok(prepared),
                None,
                &(),
            )
            .unwrap();

        let eager = materialize_synthetic_pair(make(engine));
        let expected = engine
            .authenticate_assessment(
                &enrollment,
                AuthenticationPurpose::Verify,
                Some("login"),
                eager,
                &(),
            )
            .unwrap();
        assert_eq!(
            (
                actual.kind,
                actual.granted,
                actual.live,
                actual.score,
                actual.reason
            ),
            (
                expected.kind,
                expected.granted,
                expected.live,
                expected.score,
                expected.reason
            ),
            "{case}: settled deferred refusal must match eager admission"
        );
    }

    // 2. Dark-IR candidates, terminal spoofs, faceless SpoofNoIrFace,
    // unmeasurable exposure, and recorded PAD execution failures (including
    // non-finite scores and missing-face PAD failures) must still run eager
    // preparation and must never retry inside the held pair.
    for case in [
        "dark-ir",
        "spoof-flat",
        "faceless-spoof-no-ir-face",
        "exposure-unmeasurable",
        "rgb-pad-failed",
        "rgb-pad-unavailable",
        "rgb-pad-nan",
        "ir-pad-failed",
        "ir-pad-unavailable",
        "ir-pad-nan",
        "no-face-ir-pad-failed",
        "no-face-ir-pad-unavailable",
        "no-face-ir-pad-nan",
    ] {
        engine.vit_scores.clear();
        let mut sample = visible_pair_sample(engine, 0, 0.2, false);
        match case {
            "dark-ir" => {
                sample.identity.0 = None;
                sample.assessment.signals.rgb_face = None;
                sample.assessment.verdict = Verdict::Uncertain;
            }
            "spoof-flat" => {
                sample.assessment.verdict = Verdict::Spoof;
                sample.assessment.deny_cause = irlume_liveness::DenyCause::Other;
            }
            "faceless-spoof-no-ir-face" => {
                sample.identity = (None, None);
                sample.assessment.signals = Signals::default();
                sample.assessment.verdict = Verdict::Spoof;
                sample.assessment.deny_cause = irlume_liveness::DenyCause::NoIrFace;
                sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                sample.assessment.ir_pad = PadEvidence::NotApplicable;
            }
            "exposure-unmeasurable" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.deny_cause = irlume_liveness::DenyCause::ExposureUnmeasurable;
            }
            "rgb-pad-failed" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.rgb_pad = PadEvidence::InferenceFailed;
            }
            "rgb-pad-unavailable" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.rgb_pad = PadEvidence::Unavailable;
            }
            "rgb-pad-nan" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.rgb_pad = PadEvidence::Score(f32::NAN);
            }
            "ir-pad-failed" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.ir_pad = PadEvidence::InferenceFailed;
            }
            "ir-pad-unavailable" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.ir_pad = PadEvidence::Unavailable;
            }
            "ir-pad-nan" => {
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.ir_pad = PadEvidence::Score(f32::NAN);
            }
            "no-face-ir-pad-failed" | "no-face-ir-pad-unavailable" | "no-face-ir-pad-nan" => {
                sample.identity = (None, None);
                sample.assessment.signals = Signals::default();
                sample.assessment.verdict = Verdict::Uncertain;
                sample.assessment.rgb_pad = PadEvidence::NotApplicable;
                sample.assessment.ir_pad = match case {
                    "no-face-ir-pad-failed" => PadEvidence::InferenceFailed,
                    "no-face-ir-pad-unavailable" => PadEvidence::Unavailable,
                    _ => PadEvidence::Score(f32::NAN),
                };
            }
            _ => unreachable!(),
        }
        let mut calls = 0;
        let prepared = engine
            .prepare_pair_authentication_with(sample, |_, evidence| {
                calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            })
            .unwrap();
        assert_eq!(calls, 1, "{case} must retain eager identity preparation");
        assert_eq!(
            managed_pad::held_pair_presence_retry_kind(&prepared),
            None,
            "{case} must not retry inside the held concurrent pair"
        );
    }

    // 3. Deadline expiry right after a deferred PresenceRefused still fails
    // with DeadlineExpired, sets TimedOut, and clears votes and attempt facts.
    let start = Instant::now();
    let deadline = start + Duration::from_millis(100);
    let clock = Cell::new(start);
    let mut expired_identities = 0usize;
    let expired = engine.collect_concurrent_pending_with(
        deadline,
        |engine| {
            let mut sample = visible_pair_sample(engine, 0, 0.2, false);
            sample.assessment.verdict = Verdict::Uncertain;
            clock.set(deadline);
            engine
                .prepare_pair_authentication_with(sample, |_, evidence| {
                    expired_identities += 1;
                    Ok(materialize_synthetic_pair(evidence))
                })
                .map_err(CapturePathError::from)
        },
        || clock.get(),
    );
    assert_eq!(expired_identities, 0);
    assert!(matches!(
        expired,
        Err(CapturePathError::Other(
            irlume_common::Error::DeadlineExpired
        ))
    ));
    assert_eq!(
        engine.last_attempt_situation,
        Some(AttemptSituation::TimedOut)
    );
    assert!(engine.vit_scores.is_empty());
    assert_eq!(engine.last_attempt_facts.rgb_face, None);

    // 4. Pinned primary enrollment drift still preempts a settled
    // PresenceRefused outcome at final admission.
    let drifted_path =
        std::env::temp_dir().join(format!("irlume-presence-drift-{}.enc", std::process::id()));
    std::fs::write(&drifted_path, b"changed enrollment bytes").unwrap();
    let previous_primary =
        engine
            .primary_attempt
            .replace(crate::ir_assessment::IrOnlyScope::Primary {
                path: drifted_path.clone(),
                digest: "0".repeat(64),
            });
    let mut drifted_sample = visible_pair_sample(engine, 0, 0.2, false);
    drifted_sample.assessment.verdict = Verdict::Uncertain;
    let prepared = engine
        .prepare_pair_authentication_with(drifted_sample, |_, _| {
            panic!("deferred presence retry must not materialize before boundary check")
        })
        .unwrap();
    let drifted_outcome = engine
        .finish_pair_authentication(
            &enrollment,
            AuthenticationPurpose::Verify,
            Some("login"),
            Ok(prepared),
            None,
            &(),
        )
        .unwrap();
    engine.primary_attempt = previous_primary;
    let _ = std::fs::remove_file(&drifted_path);
    assert_eq!(drifted_outcome.kind, OutcomeKind::OtherDeny);
    assert_eq!(drifted_outcome.cause, Some(OutcomeCause::SetupUnavailable));
    assert!(!drifted_outcome.granted && !drifted_outcome.live);

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_concurrent_washout_clears_probe_frames_and_vit_scores_before_settle_drain() {
    use std::sync::Mutex;

    #[derive(Default)]
    struct TraceSink(Mutex<Vec<irlume_common::diagnostics::TraceEventKind>>);

    impl irlume_common::diagnostics::DiagnosticSink for TraceSink {
        fn emit_trace(&self, kind: irlume_common::diagnostics::TraceEventKind) {
            self.0.lock().unwrap().push(kind);
        }
    }

    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let deadline = start + Duration::from_secs(10);
    let mut pair_log: Vec<&'static str> = Vec::new();
    let mut sample_idx = 0usize;
    let mut roi_calls = 0usize;
    let sink = TraceSink::default();

    let prepared = engine
        .collect_concurrent_with_pair_and_roi(
            &mut pair_log,
            deadline,
            |engine, log, _| {
                sample_idx += 1;
                clock.set(clock.get() + Duration::from_millis(200));
                if sample_idx == 1 {
                    // Simulate a partial ViT vote on a prior live frame before
                    // washout Uncertain arrives with a washout ROI candidate.
                    engine.vit_scores.push(0.2);
                    log.push("burst1_washout");
                    let mut evidence = visible_pair_sample(engine, 1, 0.2, false);
                    evidence.assessment.verdict = Verdict::Uncertain;
                    evidence.assessment.reason = "IR face clipped (28%)".into();
                    evidence.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                        norm_bbox: [0.25, 0.20, 0.75, 0.80],
                        ir_saturated_frac: 0.28,
                        raw_ir_face_brightness: 235.0,
                    });
                    return engine
                        .prepare_pair_authentication_with(evidence, |_, _| {
                            panic!("washout PresenceRefused must defer identity")
                        })
                        .map_err(CapturePathError::from);
                }
                log.push("burst2_post_roi_live");
                assert!(
                    engine.vit_scores.is_empty(),
                    "pre-ROI ViT votes must be cleared before post-ROI burst"
                );
                let evidence = visible_pair_sample(engine, 2, 0.2, false);
                Ok(PreparedPairAuthentication::Ready(Box::new(
                    materialize_synthetic_pair(evidence),
                )))
            },
            |engine, log, cand, settle_cap, clear_guidance| {
                roi_calls += 1;
                assert!(settle_cap <= Duration::from_millis(1_200));
                assert_eq!(cand.norm_bbox, [0.25, 0.20, 0.75, 0.80]);
                // Verify ordering: apply -> clear guidance -> clear retained probes -> clear ViT -> settle drain.
                log.push("roi_apply");
                clear_guidance();
                log.push("clear_retained_probe_frames");
                engine.vit_scores.clear();
                log.push("drain_pair_for_roi_settle");
                // Advance the synthetic clock across a realistic 600 ms settle drain
                // so a subsequent burst < 450 ms after settle completion still respects
                // the post-settle Write #2 cooldown (review finding #4).
                clock.set(clock.get() + Duration::from_millis(600));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
            },
            &sink,
            || clock.get(),
        )
        .ok()
        .expect("washout retry should produce a post-ROI sample");

    assert_eq!(roi_calls, 1);
    assert_eq!(
        pair_log,
        vec![
            "burst1_washout",
            "roi_apply",
            "clear_retained_probe_frames",
            "drain_pair_for_roi_settle",
            "burst2_post_roi_live",
        ]
    );
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    // INV-6: diagnostic trace events carry zero raw/normalized face coordinates.
    let serialized = serde_json::to_string(&*sink.0.lock().unwrap()).unwrap();
    assert!(!serialized.contains("0.25"));
    assert!(!serialized.contains("0.75"));

    // Verify Write #2 cooldown is stamped AFTER settle drain completion:
    // settle takes 600 ms (> 450 ms), burst 2 arrives 200 ms after settle
    // (800 ms after Write #1 start) with an improved + shifted box -> must NOT
    // trigger Write #2 yet; burst 3 arrives 300 ms later (500 ms post-settle) ->
    // triggers Write #2 cleanly.
    engine.vit_scores.clear();
    let cd_start = Instant::now();
    let cd_clock = std::cell::Cell::new(cd_start);
    let cd_deadline = cd_start + Duration::from_secs(12);
    let mut cd_log: Vec<&'static str> = Vec::new();
    let mut cd_idx = 0usize;
    let mut cd_roi_calls = 0usize;
    let _cd_prepared = engine
        .collect_concurrent_with_pair_and_roi(
            &mut cd_log,
            cd_deadline,
            |engine, log, _| {
                cd_idx += 1;
                match cd_idx {
                    1 => {
                        cd_clock.set(cd_clock.get() + Duration::from_millis(200));
                        log.push("b1");
                        let mut ev = visible_pair_sample(engine, 1, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.20, 0.20, 0.60, 0.70],
                            ir_saturated_frac: 0.35,
                            raw_ir_face_brightness: 240.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    2 => {
                        // Only 200 ms after 600 ms settle drain -> inside 450 ms post-settle cooldown.
                        cd_clock.set(cd_clock.get() + Duration::from_millis(200));
                        log.push("b2_cooldown");
                        let mut ev = visible_pair_sample(engine, 2, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.45, 0.20, 0.85, 0.70],
                            ir_saturated_frac: 0.22,
                            raw_ir_face_brightness: 215.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    3 => {
                        // Now 500 ms after settle drain -> outside 450 ms cooldown -> Write #2 allowed.
                        cd_clock.set(cd_clock.get() + Duration::from_millis(300));
                        log.push("b3_write2");
                        let mut ev = visible_pair_sample(engine, 3, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.45, 0.20, 0.85, 0.70],
                            ir_saturated_frac: 0.22,
                            raw_ir_face_brightness: 215.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        cd_clock.set(cd_clock.get() + Duration::from_millis(200));
                        log.push("b4_live");
                        let ev = visible_pair_sample(engine, 4, 0.2, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_engine, log, _cand, _cap, clear_guidance| {
                cd_roi_calls += 1;
                clear_guidance();
                log.push("roi");
                cd_clock.set(cd_clock.get() + Duration::from_millis(600));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
            },
            &sink,
            || cd_clock.get(),
        )
        .ok()
        .expect("cooldown scenario should succeed");
    assert_eq!(cd_roi_calls, 2);
    assert_eq!(
        cd_log,
        vec!["b1", "roi", "b2_cooldown", "b3_write2", "roi", "b4_live"]
    );

    // Existing visible guidance (LookTowardCamera after two absent-face retries)
    // must be cleared before settling when an ROI retry commits, while still
    // suppressing any new advice for that washout sample.
    #[derive(Default)]
    struct GuidanceLog(Mutex<Vec<&'static str>>);
    impl irlume_common::diagnostics::DiagnosticSink for GuidanceLog {
        fn wants_verification_guidance(&self) -> bool {
            true
        }
        fn verification_guidance(&self, state: Option<(irlume_common::AuthGuidance, Instant)>) {
            self.0
                .lock()
                .unwrap()
                .push(if state.is_some() { "show" } else { "clear" });
        }
    }
    let g_sink = GuidanceLog::default();
    let g_start = Instant::now();
    let g_clock = std::cell::Cell::new(g_start);
    let g_deadline = g_start + Duration::from_secs(10);
    let mut g_idx = 0u8;
    let mut g_unit = ();
    let _g_prepared = engine
        .collect_concurrent_with_pair_and_roi(
            &mut g_unit,
            g_deadline,
            |engine, _, hint| {
                g_idx += 1;
                g_clock.set(g_clock.get() + Duration::from_millis(150));
                match g_idx {
                    1 | 2 => {
                        *hint = Some(crate::guidance::RetryHint::Legacy(
                            crate::guidance::Miss::Absent,
                        ));
                        let mut ev = visible_pair_sample(engine, g_idx, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "no face".into();
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    3 => {
                        // User faces camera and triggers washout ROI.
                        *hint = None;
                        let mut ev = visible_pair_sample(engine, 3, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped".into();
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.30,
                            raw_ir_face_brightness: 238.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        let ev = visible_pair_sample(engine, 4, 0.2, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_engine, _, _cand, _cap, clear_guidance| {
                clear_guidance();
                g_sink.0.lock().unwrap().push("settle");
                g_clock.set(g_clock.get() + Duration::from_millis(300));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
            },
            &g_sink,
            || g_clock.get(),
        )
        .ok()
        .expect("guidance clear scenario should succeed");
    assert_eq!(
        *g_sink.0.lock().unwrap(),
        vec!["show", "clear", "settle"],
        "committed ROI retry must clear existing guidance BEFORE settling"
    );

    // Washout ROI must also clear brightness boost (and reset dark streak) BEFORE
    // settling, so neither an active boost survives settling nor a 3-dark + ROI + 1-dark
    // non-consecutive sequence activates boost.
    #[derive(Default)]
    struct BoostOrderSink(Mutex<Vec<&'static str>>);
    impl irlume_common::diagnostics::DiagnosticSink for BoostOrderSink {
        fn wants_brightness_boost(&self) -> bool {
            true
        }
        fn brightness_boost(&self, active: bool) {
            self.0
                .lock()
                .unwrap()
                .push(if active { "boost_on" } else { "boost_off" });
        }
    }

    let make_dark_no_face = |engine: &mut Engine, idx: u8| {
        let mut ev = visible_pair_sample(engine, idx, 0.2, false);
        ev.assessment.verdict = Verdict::Uncertain;
        ev.assessment.reason = "no face detected".into();
        ev.assessment.signals.rgb_face = None;
        ev.assessment.signals.ir_face = None;
        ev.assessment.ir_embedding = None;
        ev.assessment.rgb_frame_mean = 5.0;
        engine
            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
            .map_err(CapturePathError::from)
    };

    // Case A: 4 dark retries activate boost -> washout ROI clears boost BEFORE settle.
    let b_sink = BoostOrderSink::default();
    let b_clock = std::cell::Cell::new(Instant::now());
    let b_deadline = b_clock.get() + Duration::from_secs(15);
    let mut b_idx = 0u8;
    let _ = engine
        .collect_concurrent_with_pair_and_roi(
            &mut (),
            b_deadline,
            |engine, _, _| {
                b_idx += 1;
                b_clock.set(b_clock.get() + Duration::from_millis(120));
                match b_idx {
                    1..=4 => make_dark_no_face(engine, b_idx),
                    5 => {
                        let mut ev = visible_pair_sample(engine, 5, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped (30%)".into();
                        ev.assessment.rgb_frame_mean = 5.0;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.30,
                            raw_ir_face_brightness: 238.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        let ev = visible_pair_sample(engine, 6, 0.2, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_engine, _, _cand, _cap, clear_guidance| {
                clear_guidance();
                b_sink.0.lock().unwrap().push("settle");
                b_clock.set(b_clock.get() + Duration::from_millis(200));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
            },
            &b_sink,
            || b_clock.get(),
        )
        .ok()
        .expect("washout boost clear scenario should succeed");
    assert_eq!(
        *b_sink.0.lock().unwrap(),
        vec!["boost_on", "boost_off", "settle"],
        "committed washout ROI must clear active brightness boost BEFORE settling"
    );

    // Case B: 3 dark retries + 1 dark washout ROI + 1 dark retry must NOT activate boost.
    let s_sink = BoostOrderSink::default();
    let s_clock = std::cell::Cell::new(Instant::now());
    let s_deadline = s_clock.get() + Duration::from_secs(15);
    let mut s_idx = 0u8;
    let _ = engine
        .collect_concurrent_with_pair_and_roi(
            &mut (),
            s_deadline,
            |engine, _, _| {
                s_idx += 1;
                s_clock.set(s_clock.get() + Duration::from_millis(120));
                match s_idx {
                    1..=3 | 5 => make_dark_no_face(engine, s_idx),
                    4 => {
                        let mut ev = visible_pair_sample(engine, 4, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped (30%)".into();
                        ev.assessment.rgb_frame_mean = 5.0;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.30,
                            raw_ir_face_brightness: 238.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        let ev = visible_pair_sample(engine, 6, 0.2, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_engine, _, _cand, _cap, clear_guidance| {
                clear_guidance();
                s_clock.set(s_clock.get() + Duration::from_millis(200));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
            },
            &s_sink,
            || s_clock.get(),
        )
        .ok()
        .expect("washout streak reset scenario should succeed");
    assert!(
        s_sink.0.lock().unwrap().is_empty(),
        "washout ROI must reset dark streak so 3 dark + ROI + 1 dark does not activate boost"
    );

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

struct RestoreAeEnv(Option<std::ffi::OsString>);
impl RestoreAeEnv {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var_os("IRLUME_AE_OSCILLATION_RETRY");
        match val {
            Some(v) => std::env::set_var("IRLUME_AE_OSCILLATION_RETRY", v),
            None => std::env::remove_var("IRLUME_AE_OSCILLATION_RETRY"),
        }
        Self(prev)
    }
}
impl Drop for RestoreAeEnv {
    fn drop(&mut self) {
        match self.0.as_ref() {
            Some(v) => std::env::set_var("IRLUME_AE_OSCILLATION_RETRY", v),
            None => std::env::remove_var("IRLUME_AE_OSCILLATION_RETRY"),
        }
    }
}

#[test]
fn ae_retry_shares_the_held_pair_limit() {
    let _guard = env_guard();
    let _unset = RestoreAeEnv::set(None);
    let mut state = shared();
    let start = Instant::now();
    // A frozen clock isolates the retry ceiling from the request deadline.
    for (jump, pending, expected_calls, expected_resets) in
        [(3, false, 65, 1), (65, false, 65, 0), (65, true, 69, 0)]
    {
        let mut calls = 0;
        let mut resets = 0;
        let result = state.engine.collect_concurrent_with_pair_roi_and_ae(
            &mut (),
            start + Duration::from_secs(10),
            |engine, _, _| {
                calls += 1;
                assert!(calls <= 75, "collector failed to stop");
                let brightness = if calls == jump { 230.0 } else { 80.0 };
                if pending && calls >= jump {
                    engine.last_sample_brightness = Some(ae_convergence::SampleFaceBrightness {
                        rgb: Some(brightness),
                        raw_ir: None,
                    });
                    return Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                        OutcomeKind::RgbPadPending,
                        "pending",
                    )));
                }
                let mut a = materialize_synthetic_pair(visible_pair_sample(engine, 1, 0.2, false));
                a.verdict = Verdict::Uncertain;
                a.raw_rgb_face_brightness = Some(brightness);
                Ok(PreparedPairAuthentication::PresenceRefused {
                    assessment: Box::new(a),
                    kind: OutcomeKind::Uncertain,
                    ir_washout_roi: None,
                })
            },
            |_, _, _, _, _| unreachable!(),
            |_, _| resets += 1,
            &(),
            || start,
            &mut 0,
        );
        assert!(result.is_ok());
        assert_eq!((calls, resets), (expected_calls, expected_resets));
    }
}

#[test]
fn ae_retry_requires_five_fresh_votes_and_precludes_ir_rate_renewal() {
    let _guard = env_guard();
    let _unset = RestoreAeEnv::set(None);
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    let start = Instant::now();
    let mut windows = managed_pad::PairWindows::default();
    let mut calls = 0u8;
    let mut resets = 0;
    let prepared = engine.collect_concurrent_with_pair_roi_and_ae(
        &mut windows,
        start + Duration::from_secs(10),
        |engine, windows, _| {
            calls += 1;
            let at = start + Duration::from_millis(u64::from(calls));
            let window = irlume_camera::CaptureWindow { start: at, end: at };
            assert!(windows.advance(window, window));
            let mut sample = visible_pair_sample(engine, calls, 0.2, false);
            sample.assessment.raw_rgb_face_brightness = Some(if calls == 3 { 230.0 } else { 80.0 });
            if calls == 3 {
                sample.assessment.verdict = Verdict::Uncertain;
            }
            engine
                .prepare_pair_authentication_with(sample, |_, evidence| {
                    Ok(materialize_synthetic_pair(evidence))
                })
                .map_err(CapturePathError::from)
        },
        |_, _, _, _, _| unreachable!(),
        |_, _| resets += 1,
        &(),
        || start,
        &mut 0,
    );
    let complete_vote = windows.complete_vote(&prepared);
    let outcome = engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        None,
        prepared,
        None,
        &(),
    );
    engine.ir_available = previous_ir;
    assert_eq!((calls, resets), (8, 1));
    assert!(outcome.as_ref().unwrap().granted);
    assert!(!complete_vote);
    assert!(!managed_pad::renewable(
        &concurrent_mode(),
        AuthenticationPurpose::Verify,
        None,
        complete_vote,
        &outcome
    ));
}

#[test]
fn managed_collector_ae_oscillation_retry_caps_at_one_respects_roi_and_never_touches_spoof_or_pad_errors(
) {
    let _guard = env_guard();
    let _unset = RestoreAeEnv::set(None);
    let mut s = shared();
    let engine = &mut s.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;

    // 1. PairWindows preserves monotonicity and keeps ADR-0021's exact-5-pair
    // IR-rate renewal invariant intact: advancing past 5 pairs across any retry
    // (including AE oscillation) never satisfies complete_vote.
    let base = Instant::now();
    let mut windows = crate::managed_pad::PairWindows::default();
    let w = |a_ms: u64, b_ms: u64| irlume_camera::CaptureWindow {
        start: base + Duration::from_millis(a_ms),
        end: base + Duration::from_millis(b_ms),
    };
    for i in 0..3u64 {
        assert!(windows.advance(w(i * 10 + 1, i * 10 + 5), w(i * 10 + 1, i * 10 + 5)));
    }
    // Stale/overlapping window MUST still be rejected.
    assert!(!windows.advance(w(20, 25), w(20, 25)));
    for i in 3..8u64 {
        assert!(windows.advance(w(i * 10 + 1, i * 10 + 5), w(i * 10 + 1, i * 10 + 5)));
    }
    let mut live_ready = materialize_synthetic_pair(visible_pair_sample(engine, 1, 0.2, false));
    live_ready.rgb_pad = PadEvidence::Score(0.2);
    let ready_res = Ok(PreparedPairAuthentication::Ready(Box::new(live_ready)));
    assert!(
        !windows.complete_vote(&ready_res),
        "more than VIT_PAD_VOTE_N validated pairs must never satisfy ADR-0021 IR renewal"
    );

    // 2. Oscillating RgbPadPending (sigma > 12.0) triggers exactly 1 ae_oscillation_retry
    // and then recovers on the next clean sample; a second oscillating cycle is capped at 1.
    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let deadline = start + Duration::from_secs(10);
    let mut resets = 0usize;
    let mut calls = 0usize;
    let mut unit = ();
    let res = engine
        .collect_concurrent_with_pair_roi_and_ae(
            &mut unit,
            deadline,
            |engine, _, _| {
                calls += 1;
                clock.set(clock.get() + Duration::from_millis(100));
                let bright = [80.0, 120.0, 160.0, 200.0, 240.0][(calls - 1) % 5];
                engine.last_sample_brightness = Some(crate::ae_convergence::SampleFaceBrightness {
                    rgb: Some(bright),
                    raw_ir: Some(bright),
                });
                Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                    OutcomeKind::RgbPadPending,
                    "pending",
                )))
            },
            |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
            |_engine, _| {
                resets += 1;
            },
            &(),
            || clock.get(),
            &mut 0,
        )
        .ok()
        .expect("oscillating pending should settle cleanly after capped retry");
    assert_eq!(
        resets, 1,
        "AE oscillation retry must be hard-capped at 1 per request"
    );
    assert_eq!(calls, VIT_PAD_VOTE_N * 2);
    assert!(matches!(
        res,
        PreparedPairAuthentication::Refused(Outcome {
            kind: OutcomeKind::RgbPadPending,
            ..
        })
    ));

    // 3. Converged RgbPadPending (sigma <= 12.0) incurs 0 AE-oscillation retries.
    let mut steady_resets = 0usize;
    let mut steady_calls = 0usize;
    let clock2 = std::cell::Cell::new(start);
    let _ = engine
        .collect_concurrent_with_pair_roi_and_ae(
            &mut unit,
            deadline,
            |engine, _, _| {
                steady_calls += 1;
                clock2.set(clock2.get() + Duration::from_millis(100));
                engine.last_sample_brightness = Some(crate::ae_convergence::SampleFaceBrightness {
                    rgb: Some(130.0),
                    raw_ir: Some(140.0),
                });
                Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                    OutcomeKind::RgbPadPending,
                    "pending",
                )))
            },
            |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
            |_, _| steady_resets += 1,
            &(),
            || clock2.get(),
            &mut 0,
        )
        .ok()
        .expect("steady pending should settle");
    assert_eq!(steady_resets, 0);
    assert_eq!(steady_calls, VIT_PAD_VOTE_N);

    // 4. ADR-0048 washout ROI Applied clears brightness tracker and suppresses ae_oscillation_retry
    // on that cycle so pre-ROI oscillation cannot spuriously trigger a retry post-ROI.
    let mut roi_ae_resets = 0usize;
    let mut roi_calls = 0usize;
    let clock3 = std::cell::Cell::new(start);
    let _ = engine
        .collect_concurrent_with_pair_roi_and_ae(
            &mut unit,
            deadline,
            |engine, _, _| {
                roi_calls += 1;
                clock3.set(clock3.get() + Duration::from_millis(100));
                match roi_calls {
                    1 | 2 => {
                        let b = if roi_calls == 1 { 80.0 } else { 150.0 };
                        engine.last_sample_brightness =
                            Some(crate::ae_convergence::SampleFaceBrightness {
                                rgb: Some(b),
                                raw_ir: Some(b),
                            });
                        Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::RgbPadPending,
                            "pending",
                        )))
                    }
                    3 => {
                        let mut ev = visible_pair_sample(engine, 3, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped".into();
                        ev.assessment.raw_ir_face_brightness = Some(240.0);
                        ev.assessment.raw_rgb_face_brightness = Some(230.0);
                        ev.assessment.signals.rgb_face_brightness = 230.0;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.30,
                            raw_ir_face_brightness: 240.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    4 => {
                        let mut ev = visible_pair_sample(engine, 4, 0.2, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "post-roi still framed".into();
                        ev.assessment.raw_ir_face_brightness = Some(135.0);
                        ev.assessment.raw_rgb_face_brightness = Some(135.0);
                        ev.assessment.signals.rgb_face_brightness = 135.0;
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                    _ => {
                        let mut ev = visible_pair_sample(engine, 5, 0.2, false);
                        ev.assessment.raw_ir_face_brightness = Some(135.0);
                        ev.assessment.raw_rgb_face_brightness = Some(135.0);
                        ev.assessment.signals.rgb_face_brightness = 135.0;
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied),
            |_, _| roi_ae_resets += 1,
            &(),
            || clock3.get(),
            &mut 0,
        )
        .ok()
        .expect("ROI scenario should settle");
    assert_eq!(
        roi_ae_resets, 0,
        "ADR-0048 ROI Applied must clear pre-ROI brightness samples and suppress ae_oscillation_retry"
    );

    // 5. Spoof, SpoofNoIrFace, ExposureUnmeasurable, dark-IR, and PAD execution failures
    // NEVER trigger ae_oscillation_retry.
    for case in [
        "spoof",
        "spoof_no_ir",
        "unmeasurable",
        "dark_ir",
        "pad_failure",
    ] {
        let mut bad_resets = 0usize;
        let mut idx = 0usize;
        let clk = std::cell::Cell::new(start);
        let _ = engine
            .collect_concurrent_with_pair_roi_and_ae(
                &mut unit,
                deadline,
                |engine, _, _| {
                    idx += 1;
                    clk.set(clk.get() + Duration::from_millis(100));
                    if idx <= 3 {
                        let b = [70.0, 140.0, 230.0][idx - 1];
                        engine.last_sample_brightness =
                            Some(crate::ae_convergence::SampleFaceBrightness {
                                rgb: Some(b),
                                raw_ir: Some(b),
                            });
                        return Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::RgbPadPending,
                            "pending",
                        )));
                    }
                    let mut a =
                        materialize_synthetic_pair(visible_pair_sample(engine, 4, 0.2, false));
                    a.raw_ir_face_brightness = Some(250.0);
                    a.raw_rgb_face_brightness = Some(250.0);
                    a.signals.rgb_face_brightness = 250.0;
                    match case {
                        "spoof" => {
                            a.verdict = Verdict::Spoof;
                            a.deny_cause = irlume_liveness::DenyCause::Other;
                        }
                        "spoof_no_ir" => {
                            a.verdict = Verdict::Spoof;
                            a.deny_cause = irlume_liveness::DenyCause::NoIrFace;
                            if idx > 4 {
                                a.verdict = Verdict::Spoof;
                                a.deny_cause = irlume_liveness::DenyCause::Other;
                                return Ok(PreparedPairAuthentication::Ready(Box::new(a)));
                            }
                            return Ok(PreparedPairAuthentication::PresenceRefused {
                                assessment: Box::new(a),
                                kind: OutcomeKind::SpoofNoIrFace,
                                ir_washout_roi: None,
                            });
                        }
                        "unmeasurable" => {
                            a.verdict = Verdict::Uncertain;
                            a.deny_cause = irlume_liveness::DenyCause::ExposureUnmeasurable;
                        }
                        "dark_ir" => {
                            a.verdict = Verdict::Uncertain;
                            a.embedding = None;
                            a.ir_embedding = Some(vec![0.1; 512]);
                        }
                        "pad_failure" => {
                            a.verdict = Verdict::Uncertain;
                            a.rgb_pad = PadEvidence::InferenceFailed;
                        }
                        _ => unreachable!(),
                    }
                    Ok(PreparedPairAuthentication::Ready(Box::new(a)))
                },
                |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
                |_, _| bad_resets += 1,
                &(),
                || clk.get(),
                &mut 0,
            )
            .ok()
            .expect("excluded refusal case must return directly");
        assert_eq!(
            bad_resets, 0,
            "{case} must never trigger ae_oscillation_retry"
        );
    }

    // 6. Prior non-AE presence retry still permits one bounded AE-oscillation
    // retry once brightness oscillation is observed (without touching PairWindows).
    {
        let mut prior_resets = 0usize;
        let mut idx = 0usize;
        let clk = std::cell::Cell::new(start);
        let _ = engine
            .collect_concurrent_with_pair_roi_and_ae(
                &mut unit,
                deadline,
                |engine, _, _| {
                    idx += 1;
                    clk.set(clk.get() + Duration::from_millis(100));
                    if idx == 1 {
                        // First miss has only 1 sample (< 3) -> normal presence_retry (presence_retries = 1).
                        let mut a =
                            materialize_synthetic_pair(visible_pair_sample(engine, 1, 0.2, false));
                        a.verdict = Verdict::Uncertain;
                        a.raw_rgb_face_brightness = Some(80.0);
                        a.raw_ir_face_brightness = Some(80.0);
                        return Ok(PreparedPairAuthentication::PresenceRefused {
                            assessment: Box::new(a),
                            kind: OutcomeKind::Uncertain,
                            ir_washout_roi: None,
                        });
                    }
                    if idx == 2 {
                        engine.last_sample_brightness =
                            Some(crate::ae_convergence::SampleFaceBrightness {
                                rgb: Some(150.0),
                                raw_ir: Some(150.0),
                            });
                        return Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::RgbPadPending,
                            "pending",
                        )));
                    }
                    if idx == 3 {
                        // Now [80, 150, 230] oscillates -> AE retry triggers cleanly.
                        let mut a =
                            materialize_synthetic_pair(visible_pair_sample(engine, 3, 0.2, false));
                        a.verdict = Verdict::Uncertain;
                        a.raw_rgb_face_brightness = Some(230.0);
                        a.raw_ir_face_brightness = Some(230.0);
                        return Ok(PreparedPairAuthentication::PresenceRefused {
                            assessment: Box::new(a),
                            kind: OutcomeKind::Uncertain,
                            ir_washout_roi: None,
                        });
                    }
                    let a = materialize_synthetic_pair(visible_pair_sample(engine, 4, 0.2, false));
                    Ok(PreparedPairAuthentication::Ready(Box::new(a)))
                },
                |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
                |_, _| prior_resets += 1,
                &(),
                || clk.get(),
                &mut 0,
            )
            .ok()
            .expect("prior presence retry + AE retry should settle");
        assert_eq!(
            prior_resets, 1,
            "AE retry after a prior non-AE presence retry should fire once"
        );
    }

    // 7. Deadline budget check rejects AE retry when remaining < costliest_sample + 250ms,
    // including when an unsuccessful on_washout_roi call consumes remaining time.
    {
        let tight_deadline = start + Duration::from_millis(675);
        let mut tight_resets = 0usize;
        let mut roi_calls = 0;
        let mut idx = 0usize;
        let clk = std::cell::Cell::new(start);
        let _ = engine
            .collect_concurrent_with_pair_roi_and_ae(
                &mut unit,
                tight_deadline,
                |engine, _, _| {
                    idx += 1;
                    clk.set(clk.get() + Duration::from_millis(100));
                    if idx <= 2 {
                        let b = if idx == 1 { 70.0 } else { 150.0 };
                        engine.last_sample_brightness =
                            Some(crate::ae_convergence::SampleFaceBrightness {
                                rgb: Some(b),
                                raw_ir: Some(b),
                            });
                        return Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::RgbPadPending,
                            "pending",
                        )));
                    }
                    // Rejected ROI takes the budget from 375 ms to 325 ms, below the 350 ms minimum.
                    let mut a =
                        materialize_synthetic_pair(visible_pair_sample(engine, 3, 0.2, false));
                    a.verdict = Verdict::Uncertain;
                    a.raw_ir_face_brightness = Some(240.0);
                    a.raw_rgb_face_brightness = Some(240.0);
                    if idx == 3 {
                        return Ok(PreparedPairAuthentication::PresenceRefused {
                            assessment: Box::new(a),
                            kind: OutcomeKind::Uncertain,
                            ir_washout_roi: Some(crate::ir_washout_roi::IrWashoutCandidate {
                                norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                ir_saturated_frac: 0.30,
                                raw_ir_face_brightness: 240.0,
                            }),
                        });
                    }
                    Ok(PreparedPairAuthentication::Ready(Box::new(a)))
                },
                |_, _, _, _, _| {
                    roi_calls += 1;
                    clk.set(clk.get() + Duration::from_millis(50));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Rejected)
                },
                |_, _| tight_resets += 1,
                &(),
                || clk.get(),
                &mut 0,
            )
            .ok()
            .expect("tight deadline case must settle");
        assert_eq!(roi_calls, 1);
        assert_eq!(
            tight_resets, 0,
            "AE oscillation retry must not fire when remaining < costliest_sample + settle_overhead"
        );
    }

    // 8. Rollback env IRLUME_AE_OSCILLATION_RETRY=0 disables the retry cleanly.
    {
        let _off = RestoreAeEnv::set(Some("0"));
        let mut off_resets = 0usize;
        let mut off_calls = 0usize;
        let clk_off = std::cell::Cell::new(start);
        let _ = engine
            .collect_concurrent_with_pair_roi_and_ae(
                &mut unit,
                deadline,
                |engine, _, _| {
                    off_calls += 1;
                    clk_off.set(clk_off.get() + Duration::from_millis(100));
                    let b = [80.0, 120.0, 160.0, 200.0, 240.0][(off_calls - 1) % 5];
                    engine.last_sample_brightness =
                        Some(crate::ae_convergence::SampleFaceBrightness {
                            rgb: Some(b),
                            raw_ir: Some(b),
                        });
                    Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                        OutcomeKind::RgbPadPending,
                        "pending",
                    )))
                },
                |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
                |_, _| off_resets += 1,
                &(),
                || clk_off.get(),
                &mut 0,
            )
            .ok()
            .expect("rollback disabled should settle");
        assert_eq!(off_resets, 0);
        assert_eq!(off_calls, VIT_PAD_VOTE_N);
    }

    // 9. Request-scoped budget: two back-to-back collections in the same outer
    // authentication request share exposure_retries_used and grant at most 1
    // ae_oscillation_retry total across both collections.
    {
        let mut request_exposure_retries = 0usize;
        let mut total_resets = 0usize;
        let clk_req = std::cell::Cell::new(start);
        for _collection in 0..2 {
            let mut c_calls = 0usize;
            let _ = engine
                .collect_concurrent_with_pair_roi_and_ae(
                    &mut unit,
                    deadline,
                    |engine, _, _| {
                        c_calls += 1;
                        clk_req.set(clk_req.get() + Duration::from_millis(100));
                        let b = [80.0, 120.0, 160.0, 200.0, 240.0][(c_calls - 1) % 5];
                        engine.last_sample_brightness =
                            Some(crate::ae_convergence::SampleFaceBrightness {
                                rgb: Some(b),
                                raw_ir: Some(b),
                            });
                        Ok(PreparedPairAuthentication::Refused(Outcome::deny(
                            OutcomeKind::RgbPadPending,
                            "pending",
                        )))
                    },
                    |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
                    |_, _| total_resets += 1,
                    &(),
                    || clk_req.get(),
                    &mut request_exposure_retries,
                )
                .ok()
                .expect("request-scoped collection should settle");
        }
        assert_eq!(
            request_exposure_retries, 1,
            "shared request-scoped counter must stay at 1"
        );
        assert_eq!(
            total_resets, 1,
            "second collection in the same request must not grant a second ae_oscillation_retry"
        );
    }

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

struct RestoreTrackedRoiEnv(Option<std::ffi::OsString>);
impl RestoreTrackedRoiEnv {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var_os("IRLUME_TRACKED_ROI_DETECT");
        match val {
            Some(v) => std::env::set_var("IRLUME_TRACKED_ROI_DETECT", v),
            None => std::env::remove_var("IRLUME_TRACKED_ROI_DETECT"),
        }
        Self(prev)
    }
}
impl Drop for RestoreTrackedRoiEnv {
    fn drop(&mut self) {
        match self.0.as_ref() {
            Some(v) => std::env::set_var("IRLUME_TRACKED_ROI_DETECT", v),
            None => std::env::remove_var("IRLUME_TRACKED_ROI_DETECT"),
        }
    }
}

fn synth_det(bbox: [f32; 4], score: f32) -> Detection {
    let cx = (bbox[0] + bbox[2]) * 0.5;
    let cy = (bbox[1] + bbox[3]) * 0.5;
    Detection {
        bbox,
        score,
        landmarks: [
            (cx - 20.0, cy - 15.0),
            (cx + 20.0, cy - 15.0),
            (cx, cy),
            (cx - 15.0, cy + 20.0),
            (cx + 15.0, cy + 20.0),
        ],
    }
}

#[test]
fn tracked_roi_option_1a_runs_full_frame_on_vote1_and_vote5_and_roi_on_votes_2_to_4() {
    let t0 = Instant::now();
    let mut slot: Option<managed_pad::TrackedStreamRoi> = None;
    let mut roi_calls = 0usize;
    let mut full_calls = 0usize;

    let boxes = [
        [220.0, 140.0, 420.0, 340.0],
        [222.0, 141.0, 422.0, 341.0],
        [224.0, 142.0, 424.0, 342.0],
        [225.0, 142.0, 425.0, 342.0],
        [226.0, 143.0, 426.0, 343.0],
    ];
    for (vote_idx, bbox) in boxes.into_iter().enumerate() {
        let now = t0 + Duration::from_millis(vote_idx as u64 * 120);
        let outcome = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: vote_idx,
                now,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => {
                    roi_calls += 1;
                    Ok(vec![synth_det(bbox, 0.95)])
                }
                None => {
                    full_calls += 1;
                    Ok(vec![synth_det(bbox, 0.96)])
                }
            },
        )
        .expect("detect succeeds");
        assert_eq!(outcome.faces.len(), 1);
        if vote_idx == 0 || vote_idx == VIT_PAD_VOTE_N - 1 {
            assert!(
                !outcome.used_roi,
                "vote {} must always run full-frame (Option 1A)",
                vote_idx + 1
            );
        } else {
            assert!(
                outcome.used_roi,
                "vote {} should use tracked ROI",
                vote_idx + 1
            );
            let tracked = slot.expect("track retained on ROI hit");
            assert_eq!(
                tracked.last_full_frame, t0,
                "ROI hits must preserve original last_full_frame timestamp"
            );
            assert_eq!(tracked.last_hit, now);
            assert_eq!(tracked.bbox, bbox);
        }
    }
    assert_eq!(full_calls, 2, "only Vote 1 and Vote 5 run full-frame");
    assert_eq!(roi_calls, 3, "Votes 2, 3, and 4 run tracked ROI");
    assert!(
        slot.is_none(),
        "Vote 5 must leave tracked slot cleared after final full-frame pass"
    );
}

#[test]
fn tracked_roi_rejects_mismatched_dims_rotation_and_stale_or_overdue_full_frame() {
    let t0 = Instant::now();
    let track = managed_pad::TrackedStreamRoi {
        bbox: [220.0, 140.0, 420.0, 340.0],
        last_hit: t0 + Duration::from_millis(500),
        last_full_frame: t0,
        width: 640,
        height: 480,
        rotation: SensorRotation::Deg0,
    };

    // Valid on Vote 2 within 1000ms bounds.
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        1,
        640,
        480,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(999),
    )
    .is_some());

    // Vote 1 and Vote 5 always ineligible.
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        0,
        640,
        480,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(600),
    )
    .is_none());
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        VIT_PAD_VOTE_N - 1,
        640,
        480,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(600),
    )
    .is_none());

    // Width/height or rotation mismatch forces full-frame.
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        1,
        1280,
        720,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(600),
    )
    .is_none());
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        1,
        640,
        480,
        SensorRotation::Deg90,
        t0 + Duration::from_millis(600),
    )
    .is_none());

    // Overdue full-frame refresh (>= 1000 ms since last_full_frame) even when last_hit is fresh.
    assert!(managed_pad::eligible_tracked_roi(
        Some(&track),
        true,
        1,
        640,
        480,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(1_000),
    )
    .is_none());

    // Stale last_hit (> 1000 ms) forces full-frame.
    let stale_hit = managed_pad::TrackedStreamRoi {
        last_hit: t0,
        last_full_frame: t0 + Duration::from_millis(500),
        ..track
    };
    assert!(managed_pad::eligible_tracked_roi(
        Some(&stale_hit),
        true,
        1,
        640,
        480,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(1_001),
    )
    .is_none());

    // Extreme sliver whose roi_letterbox_dims returns None must also be
    // ineligible here so eligible_tracked_roi never disagrees with detect_any_roi.
    let sliver = managed_pad::TrackedStreamRoi {
        bbox: [0.0, 0.0, 1000.0, 0.5],
        last_hit: t0,
        last_full_frame: t0,
        width: 1000,
        height: 1,
        rotation: SensorRotation::Deg0,
    };
    assert!(managed_pad::eligible_tracked_roi(
        Some(&sliver),
        true,
        1,
        1000,
        1,
        SensorRotation::Deg0,
        t0 + Duration::from_millis(50),
    )
    .is_none());
}

#[test]
fn tracked_roi_same_frame_fallback_on_zero_faces_multiface_and_interior_edge_drift() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(100);
    let seed = managed_pad::TrackedStreamRoi {
        bbox: [220.0, 140.0, 420.0, 340.0], // 2x ROI: x=120..520, y=40..440
        last_hit: t0,
        last_full_frame: t0,
        width: 640,
        height: 480,
        rotation: SensorRotation::Deg0,
    };

    // 1. Zero faces in ROI -> immediate same-frame full-frame retry + track cleared.
    {
        let mut slot = Some(seed);
        let mut full_called = false;
        let out = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => Ok(Vec::new()),
                None => {
                    full_called = true;
                    Ok(vec![synth_det([200.0, 140.0, 400.0, 340.0], 0.94)])
                }
            },
        )
        .expect("fallback succeeds");
        assert!(full_called);
        assert!(!out.used_roi);
        assert_eq!(out.faces.len(), 1);
        assert!(slot.is_none(), "zero-face ROI fallback must clear track");
    }

    // 2. >1 faces (bystander) in ROI -> immediate same-frame full-frame retry + track cleared.
    {
        let mut slot = Some(seed);
        let mut full_called = false;
        let out = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 2,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => Ok(vec![
                    synth_det([220.0, 140.0, 360.0, 300.0], 0.95),
                    synth_det([370.0, 150.0, 480.0, 290.0], 0.85),
                ]),
                None => {
                    full_called = true;
                    Ok(vec![
                        synth_det([220.0, 140.0, 360.0, 300.0], 0.95),
                        synth_det([370.0, 150.0, 480.0, 290.0], 0.85),
                    ])
                }
            },
        )
        .expect("multiface fallback succeeds");
        assert!(full_called);
        assert!(!out.used_roi);
        assert_eq!(out.faces.len(), 2);
        assert!(slot.is_none(), "multiface ROI fallback must clear track");
    }

    // 3. Interior crop-edge drift (bbox.x0 = 125 <= 120 + 8) -> immediate full-frame retry + track cleared.
    {
        let mut slot = Some(seed);
        let mut full_called = false;
        let out = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => Ok(vec![synth_det([125.0, 140.0, 325.0, 340.0], 0.93)]),
                None => {
                    full_called = true;
                    Ok(vec![synth_det([124.0, 140.0, 324.0, 340.0], 0.95)])
                }
            },
        )
        .expect("drift fallback succeeds");
        assert!(full_called);
        assert!(!out.used_roi);
        assert!((out.faces[0].bbox[0] - 124.0).abs() < 1e-4);
        assert!(
            slot.is_none(),
            "interior edge drift fallback must clear track"
        );
    }

    // 4. Face near true outer frame border (roi.x == 0, bbox.x0 == 1.0) must NOT falsely trigger fallback.
    {
        let border_seed = managed_pad::TrackedStreamRoi {
            bbox: [4.0, 140.0, 164.0, 300.0], // 2x ROI clamps left edge to x=0, right=244
            last_hit: t0,
            last_full_frame: t0,
            width: 640,
            height: 480,
            rotation: SensorRotation::Deg0,
        };
        let mut slot = Some(border_seed);
        let mut full_called = false;
        let out = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(crop) => {
                    assert_eq!(crop.x, 0);
                    Ok(vec![synth_det([1.0, 140.0, 161.0, 300.0], 0.94)])
                }
                None => {
                    full_called = true;
                    unreachable!("outer frame border must not trigger full-frame fallback")
                }
            },
        )
        .expect("outer border roi succeeds");
        assert!(!full_called);
        assert!(out.used_roi);
        assert!(slot.is_some());
    }

    // 5. Any detection error (ROI pass, same-frame fallback pass, or overdue
    // full-frame refresh) clears the tracked slot fail-closed.
    {
        let mut slot = Some(seed);
        let err = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |_| Err(irlume_common::Error::Hardware("synthetic ort error".into())),
        );
        assert!(err.is_err());
        assert!(
            slot.is_none(),
            "ROI detection error must clear tracked slot"
        );
    }
    {
        let mut slot = Some(seed);
        let mut fallback_called = false;
        let err = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => Ok(Vec::new()),
                None => {
                    fallback_called = true;
                    Err(irlume_common::Error::Hardware(
                        "synthetic full-frame fallback error".into(),
                    ))
                }
            },
        );
        assert!(fallback_called);
        assert!(err.is_err());
        assert!(
            slot.is_none(),
            "same-frame full-frame fallback error must leave tracked slot cleared"
        );
    }
    {
        let mut slot = Some(seed);
        let err = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut slot,
                enabled: true,
                vit_scores_len: 1,
                now: t0 + Duration::from_millis(1_200),
            },
            640,
            480,
            SensorRotation::Deg0,
            |crop| {
                assert!(crop.is_none(), "overdue refresh must run full-frame");
                Err(irlume_common::Error::Hardware(
                    "synthetic overdue full-frame error".into(),
                ))
            },
        );
        assert!(err.is_err());
        assert!(
            slot.is_none(),
            "overdue full-frame refresh error must clear tracked slot"
        );
    }
}

#[test]
fn tracked_roi_rollback_env_var_disables_roi_completely() {
    let _guard = env_guard();
    let _unset = RestoreTrackedRoiEnv::set(None);
    assert!(managed_pad::tracked_roi_detect_enabled());
    {
        let _on = RestoreTrackedRoiEnv::set(Some("1"));
        assert!(managed_pad::tracked_roi_detect_enabled());
    }
    {
        let _off = RestoreTrackedRoiEnv::set(Some("0"));
        assert!(!managed_pad::tracked_roi_detect_enabled());
    }
    {
        let _off_ws = RestoreTrackedRoiEnv::set(Some(" 0 "));
        assert!(!managed_pad::tracked_roi_detect_enabled());
    }

    let t0 = Instant::now();
    let mut slot = Some(managed_pad::TrackedStreamRoi {
        bbox: [220.0, 140.0, 420.0, 340.0],
        last_hit: t0,
        last_full_frame: t0,
        width: 640,
        height: 480,
        rotation: SensorRotation::Deg0,
    });
    let mut full_called = false;
    let out = managed_pad::detect_with_tracked_roi(
        managed_pad::TrackedStreamSlot {
            slot: &mut slot,
            enabled: false,
            vit_scores_len: 1,
            now: t0 + Duration::from_millis(50),
        },
        640,
        480,
        SensorRotation::Deg0,
        |crop| match crop {
            Some(_) => unreachable!("disabled rollback valve must never invoke ROI detection"),
            None => {
                full_called = true;
                Ok(vec![synth_det([220.0, 140.0, 420.0, 340.0], 0.95)])
            }
        },
    )
    .expect("disabled fallback succeeds");
    assert!(full_called);
    assert!(!out.used_roi);
    assert!(slot.is_none());
}

#[test]
fn tracked_roi_adr0048_washout_requires_full_frame_single_face_verification() {
    let roi_cand = crate::ir_washout_roi::IrWashoutCandidate {
        norm_bbox: [0.25, 0.20, 0.75, 0.80],
        ir_saturated_frac: 0.30,
        raw_ir_face_brightness: 238.0,
    };

    // 1. Full-frame IR detection passes candidate through without extra verification.
    let mut verified_called = false;
    let kept = managed_pad::verify_roi_washout_candidate(Some(roi_cand), false, || {
        verified_called = true;
        Ok(None)
    })
    .expect("full-frame pass");
    assert!(!verified_called);
    assert_eq!(kept, Some(roi_cand));

    // 2. ROI detection with no candidate skips verification.
    let none = managed_pad::verify_roi_washout_candidate(None, true, || {
        verified_called = true;
        Ok(Some(roi_cand))
    })
    .expect("none pass");
    assert!(!verified_called);
    assert_eq!(none, None);

    // 3. ROI detection with washout candidate + bystander on full-frame -> blocked (None).
    let blocked = managed_pad::verify_roi_washout_candidate(Some(roi_cand), true, || {
        verified_called = true;
        Ok(None)
    })
    .expect("bystander blocked");
    assert!(verified_called);
    assert_eq!(blocked, None);

    // 4. ROI detection with washout candidate + full-frame confirms ir_count == 1 -> allowed.
    let confirmed_cand = crate::ir_washout_roi::IrWashoutCandidate {
        norm_bbox: [0.24, 0.20, 0.74, 0.80],
        ir_saturated_frac: 0.29,
        raw_ir_face_brightness: 236.0,
    };
    let mut confirmed_called = false;
    let allowed = managed_pad::verify_roi_washout_candidate(Some(roi_cand), true, || {
        confirmed_called = true;
        Ok(Some(confirmed_cand))
    })
    .expect("confirmed allowed");
    assert!(confirmed_called);
    assert_eq!(allowed, Some(confirmed_cand));

    // 5. Spatial agreement check rejects a disjoint bystander box even when
    // full-frame returns 1 face, while accepting an overlapping same-face box.
    assert!(managed_pad::full_frame_washout_matches_roi(
        [160.0, 80.0, 480.0, 320.0],
        [168.0, 84.0, 476.0, 316.0],
        640,
        400,
    ));
    assert!(!managed_pad::full_frame_washout_matches_roi(
        [40.0, 80.0, 200.0, 280.0],
        [420.0, 80.0, 580.0, 280.0],
        640,
        400,
    ));
    assert!(!managed_pad::full_frame_washout_matches_roi(
        [160.0, 80.0, 480.0, 320.0],
        [160.0, 80.0, 480.0, 320.0],
        0,
        400,
    ));
}

#[test]
fn tracked_roi_request_local_and_reset_wiring_contract() {
    let lib_src = include_str!("../lib.rs");
    let managed_src = include_str!("../managed_pad.rs");

    // TrackedRoiState must never live on Engine (strictly request-local).
    let engine_start = lib_src
        .find("pub struct Engine {")
        .expect("Engine struct exists");
    let engine_end = lib_src[engine_start..]
        .find("\n}\n")
        .map(|o| engine_start + o)
        .expect("Engine struct end");
    let engine_struct = &lib_src[engine_start..engine_end];
    assert!(
        !engine_struct.contains("TrackedRoiState") && !engine_struct.contains("TrackedStreamRoi"),
        "TrackedRoiState must remain strictly request-local, never on Engine"
    );

    // managed_concurrent_attempt must own TrackedRoiState locally and clear it
    // on both ADR-0048 washout ROI Applied and AE-oscillation reset.
    let attempt_start = managed_src
        .find("    fn managed_concurrent_attempt<'c, 'd>(")
        .expect("managed_concurrent_attempt exists");
    let sample_start = managed_src
        .find("    fn prepare_managed_concurrent_sample(")
        .expect("prepare_managed_concurrent_sample exists");
    let attempt = &managed_src[attempt_start..sample_start];
    assert!(attempt.contains("TrackedRoiState::default()"));
    assert!(
        attempt.matches("tracked_roi.clear();").count() >= 2,
        "managed_concurrent_attempt must clear tracked_roi on washout ROI Applied and AE reset"
    );

    // prepare_managed_concurrent_sample gates ROI on dynamic_shapes() (LiteRT /
    // static fallback safety), clears tracked_roi BEFORE IR whenever RGB lacks a
    // single YuNet face (preventing ADR-0016 Dark-IR grants on ROI IR and
    // cross-stream multi-face leaks), and clears on IR reset, non-Live, and
    // non-RgbPadPending outcomes.
    let sample = &managed_src[sample_start..];
    assert!(
        sample.contains("tracked_roi_detect_enabled() && self.det.dynamic_shapes()"),
        "managed ROI must gate on Detector::dynamic_shapes() to avoid double full-frame inference on LiteRT/static fallback"
    );
    let rgb_det_pos = sample
        .find("detect_rgb_assessment_with_roi(")
        .expect("RGB tracked ROI detection");
    let rgb_clear_guard = sample
        .find("tracked_roi.reset_if_rgb_not_single_face(")
        .expect("RGB non-single-face cross-stream reset guard");
    let assess_call_pos = sample
        .find("self.assess_pair_with_guidance(")
        .expect("IR pair assessment call");
    assert!(
        rgb_det_pos < rgb_clear_guard && rgb_clear_guard < assess_call_pos,
        "RGB zero-face (Dark-IR) / rescue / multi-face must clear tracked_roi BEFORE IR detection runs"
    );
    assert!(sample.contains("ir_requires_roi_reset"));
    assert!(sample.contains("evidence.assessment.verdict != Verdict::Live"));
    assert!(
        sample.matches("tracked_roi.clear();").count() >= 3,
        "prepare_managed_concurrent_sample must clear tracked_roi on Vote 1, IR reset/non-Live, and non-pending results"
    );

    // assess_pair_with_guidance verifies ROI washout candidates via full-frame
    // + spatial agreement before returning ir_washout_roi, sets ir_reset_flag
    // on ir_faces.len() != 1 || ir_rescued, and runs IR ROI fallback before rescue.
    let assess_start = lib_src
        .find("    fn assess_pair_with_guidance(")
        .expect("assess_pair_with_guidance exists");
    let assess_end = lib_src[assess_start..]
        .find("    fn materialize_pair_identity(")
        .map(|o| assess_start + o)
        .expect("materialize_pair_identity follows assess_pair_with_guidance");
    let assess = &lib_src[assess_start..assess_end];
    let ir_skew_guard_pos = assess
        .find("resolve_tracked_ir_slot(")
        .expect("IR stale-pair tracked-ROI guard");
    let ir_roi_pos = assess
        .find("detect_with_tracked_roi(")
        .expect("IR tracked ROI detection");
    let ir_rescue_pos = assess
        .find("rescue_detect_with_ambiguity(")
        .expect("IR BlazeFace rescue");
    assert!(
        ir_skew_guard_pos < ir_roi_pos && ir_roi_pos < ir_rescue_pos,
        "stale-pair IR guard must precede IR ROI detection, which must precede BlazeFace rescue"
    );
    assert!(
        assess.contains("if ir_faces.len() != 1 || ir_rescued"),
        "IR non-single-face or BlazeFace rescue must propagate cross-stream ROI reset"
    );
    assert!(
        assess.contains("verify_roi_washout_candidate("),
        "ADR-0048 washout candidate from ROI IR frame must verify full-frame ir_count == 1"
    );
    assert!(
        assess.contains("full_frame_washout_matches_roi("),
        "ADR-0048 washout full-frame verification must require spatial agreement with the ROI face"
    );
}

#[test]
fn tracked_roi_cross_stream_reset_forces_full_frame_ir_on_dark_ir_and_multiface() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(120);
    let seeded = || managed_pad::TrackedRoiState {
        rgb: Some(managed_pad::TrackedStreamRoi {
            bbox: [220.0, 140.0, 420.0, 340.0],
            last_hit: t0,
            last_full_frame: t0,
            width: 640,
            height: 480,
            rotation: SensorRotation::Deg0,
        }),
        ir: Some(managed_pad::TrackedStreamRoi {
            bbox: [200.0, 120.0, 400.0, 320.0],
            last_hit: t0,
            last_full_frame: t0,
            width: 640,
            height: 400,
            rotation: SensorRotation::Deg0,
        }),
    };

    // 1. Vote 2 lights drop -> RGB sees 0 faces (ADR-0016 Dark-IR candidate):
    // cross-stream reset MUST clear tracked_roi.ir BEFORE IR detection runs so
    // the granting Dark-IR frame ALWAYS runs full-frame IR detection.
    {
        let mut state = seeded();
        assert!(state.reset_if_rgb_not_single_face(&[], None));
        assert!(state.rgb.is_none());
        assert!(state.ir.is_none());
        let mut ir_full_called = false;
        let ir_out = managed_pad::detect_with_tracked_roi(
            managed_pad::TrackedStreamSlot {
                slot: &mut state.ir,
                enabled: true,
                vit_scores_len: 1,
                now: t1,
            },
            640,
            400,
            SensorRotation::Deg0,
            |crop| match crop {
                Some(_) => unreachable!("Dark-IR transition must run full-frame IR detection"),
                None => {
                    ir_full_called = true;
                    Ok(vec![synth_det([200.0, 120.0, 400.0, 320.0], 0.95)])
                }
            },
        )
        .expect("full-frame IR succeeds");
        assert!(ir_full_called);
        assert!(!ir_out.used_roi);
    }

    // 2. RGB sees 2 faces (bystander) -> clears tracked_roi.ir immediately so IR
    // also runs full-frame on the same sample.
    {
        let mut state = seeded();
        let f1 = synth_det([120.0, 100.0, 280.0, 260.0], 0.95);
        let f2 = synth_det([360.0, 100.0, 520.0, 260.0], 0.88);
        assert!(state.reset_if_rgb_not_single_face(&[f1.clone(), f2], Some(&f1)));
        assert!(state.rgb.is_none());
        assert!(state.ir.is_none());
    }

    // 3. RGB BlazeFace rescue (0 YuNet faces, 1 rescued top face) -> clears both.
    {
        let mut state = seeded();
        let rescued = synth_det([220.0, 140.0, 420.0, 340.0], 0.80);
        assert!(state.reset_if_rgb_not_single_face(&[], Some(&rescued)));
        assert!(state.rgb.is_none());
        assert!(state.ir.is_none());
    }

    // 4. Clean single RGB YuNet face preserves both tracks.
    {
        let mut state = seeded();
        let single = synth_det([220.0, 140.0, 420.0, 340.0], 0.96);
        assert!(!state.reset_if_rgb_not_single_face(&[single.clone()], Some(&single)));
        assert!(state.rgb.is_some());
        assert!(state.ir.is_some());
    }

    // 5. Missing rgb_top despite a single RGB list entry still clears both tracks.
    {
        let mut state = seeded();
        let single = synth_det([220.0, 140.0, 420.0, 340.0], 0.96);
        assert!(state.reset_if_rgb_not_single_face(&[single], None));
        assert!(state.rgb.is_none());
        assert!(state.ir.is_none());
    }
}

#[test]
fn tracked_roi_stale_pair_structurally_forces_full_frame_ir() {
    use irlume_camera::contracts::StreamRole;
    use irlume_camera::test_support::{
        bound_uniform_frame, uniform_ir_stats, Camera, Endpoint, Guard as CameraGuard,
    };
    use irlume_common::split_key::SplitDomain;

    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(80);
    let seed = managed_pad::TrackedStreamRoi {
        bbox: [200.0, 120.0, 400.0, 320.0],
        last_hit: t0,
        last_full_frame: t0,
        width: 640,
        height: 480,
        rotation: SensorRotation::Deg0,
    };

    // 1. Fresh concurrent pair with a single RGB face preserves the IR ROI slot.
    {
        let mut ir_slot = Some(seed);
        let mut ir_reset = false;
        let (resolved, flag) = managed_pad::resolve_tracked_ir_slot(
            Some((
                managed_pad::TrackedStreamSlot {
                    slot: &mut ir_slot,
                    enabled: true,
                    vit_scores_len: 1,
                    now: t1,
                },
                &mut ir_reset,
            )),
            MAX_CROSS_SPECTRUM_SKEW,
            MAX_CROSS_SPECTRUM_SKEW,
            1,
            true,
        );
        assert!(resolved.is_some());
        assert!(flag.is_some());
        assert!(ir_slot.is_some());
        assert!(!ir_reset);
    }

    // 2. Stale concurrent pair (> MAX_CROSS_SPECTRUM_SKEW) structurally disables
    // ROI IR, clears the IR slot, and flags cross-stream reset before IR detection.
    {
        let mut ir_slot = Some(seed);
        let mut ir_reset = false;
        let (resolved, flag) = managed_pad::resolve_tracked_ir_slot(
            Some((
                managed_pad::TrackedStreamSlot {
                    slot: &mut ir_slot,
                    enabled: true,
                    vit_scores_len: 1,
                    now: t1,
                },
                &mut ir_reset,
            )),
            MAX_CROSS_SPECTRUM_SKEW + Duration::from_millis(1),
            MAX_CROSS_SPECTRUM_SKEW,
            1,
            true,
        );
        assert!(resolved.is_none());
        assert!(flag.is_some());
        assert!(ir_slot.is_none());
        assert!(ir_reset);
    }

    // 3. Stale sequential pair (> SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW) also
    // forces full-frame IR, while skew between concurrent and sequential limits
    // is permitted only under the sequential budget.
    {
        let mut ir_slot = Some(seed);
        let mut ir_reset = false;
        let mid_skew = MAX_CROSS_SPECTRUM_SKEW + Duration::from_millis(100);
        let (resolved, _) = managed_pad::resolve_tracked_ir_slot(
            Some((
                managed_pad::TrackedStreamSlot {
                    slot: &mut ir_slot,
                    enabled: true,
                    vit_scores_len: 1,
                    now: t1,
                },
                &mut ir_reset,
            )),
            mid_skew,
            SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
            1,
            true,
        );
        assert!(resolved.is_some());
        assert!(ir_slot.is_some());
        assert!(!ir_reset);

        let (resolved_stale, _) = managed_pad::resolve_tracked_ir_slot(
            Some((
                managed_pad::TrackedStreamSlot {
                    slot: &mut ir_slot,
                    enabled: true,
                    vit_scores_len: 1,
                    now: t1,
                },
                &mut ir_reset,
            )),
            SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW + Duration::from_millis(1),
            SEQUENTIAL_MAX_CROSS_SPECTRUM_SKEW,
            1,
            true,
        );
        assert!(resolved_stale.is_none());
        assert!(ir_slot.is_none());
        assert!(ir_reset);
    }

    // 4. End-to-end assess_pair_with_guidance on a skewed/stale pair clears
    // a previously eligible IR ROI slot and sets ir_reset even when RGB has a
    // single face.
    const RGB: &str = "/dev/irlume-roi-skew-rgb";
    const IR: &str = "/dev/irlume-roi-skew-ir";
    let _guard = env_guard();
    let mut state = shared();
    let _camera = CameraGuard::install(&[Camera {
        topology: "/devices/roi-skew-pair".into(),
        identity: "1234:0098:pair".into(),
        fixed: true,
        controller: "0000:00:14.0".into(),
        domain: SplitDomain::Usb2,
        ports: vec![1],
        endpoints: vec![
            Endpoint {
                path: RGB.into(),
                formats: vec![*b"YUYV"],
            },
            Endpoint {
                path: IR.into(),
                formats: vec![*b"GREY"],
            },
        ],
    }])
    .expect("install synthetic camera guard");
    let engine = &mut state.engine;
    let operation = engine
        .acquire_account_camera(
            &[RGB, IR],
            irlume_camera::lease::CameraOperationKind::Authentication,
            Duration::from_secs(1),
        )
        .expect("acquire synthetic account camera");
    let stale = t0 + MAX_CROSS_SPECTRUM_SKEW + Duration::from_secs(2);
    let rgb = bound_uniform_frame(
        operation
            .lease()
            .frame_binding(RGB, StreamRole::Rgb)
            .expect("rgb frame binding"),
        t0,
    );
    let ir = bound_uniform_frame(
        operation
            .lease()
            .frame_binding(IR, StreamRole::Ir)
            .expect("ir frame binding"),
        stale,
    );
    let mut ir_slot = Some(managed_pad::TrackedStreamRoi {
        bbox: [8.0, 8.0, 24.0, 24.0],
        width: ir.width,
        height: ir.height,
        rotation: ir.sensor_rotation(),
        ..seed
    });
    assert!(
        managed_pad::eligible_tracked_roi(
            ir_slot.as_ref(),
            true,
            1,
            ir.width,
            ir.height,
            ir.sensor_rotation(),
            t1,
        )
        .is_some(),
        "seeded IR ROI slot must be eligible before skew check"
    );
    let mut ir_reset = false;
    let rgb_face = synth_det([8.0, 8.0, 24.0, 24.0], 0.96);
    let deferred = engine
        .assess_pair_with_guidance(
            PairCapture::Ordinary(rgb, ir, uniform_ir_stats()),
            (vec![rgb_face.clone()], Some(rgb_face)),
            PairAssessmentContext {
                operation: &operation,
                capture_mode: None,
                sequential: false,
                pair_sequential_retried: false,
                rgb_hard_retried: false,
                held_sessions: true,
                ir_ms: Some(1),
                rgb_pad_score: None,
                ir_to_rgb_registration: None,
                tracked_ir_roi: Some((
                    managed_pad::TrackedStreamSlot {
                        slot: &mut ir_slot,
                        enabled: true,
                        vit_scores_len: 1,
                        now: t1,
                    },
                    &mut ir_reset,
                )),
                allow_proactive_ir_roi: false,
                diagnostics: &(),
            },
            None,
        )
        .ok()
        .expect("stale pair assessment returns cleanly");
    assert_eq!(deferred.assessment.verdict, Verdict::Uncertain);
    assert!(ir_slot.is_none(), "stale pair must clear IR ROI slot");
    assert!(ir_reset, "stale pair must signal cross-stream ROI reset");
}

struct RestoreProactiveRoiEnv {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl RestoreProactiveRoiEnv {
    fn set(key: &'static str, val: Option<&str>) -> Self {
        let prev = std::env::var_os(key);
        match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        Self { key, prev }
    }
}

impl Drop for RestoreProactiveRoiEnv {
    fn drop(&mut self) {
        match self.prev.as_ref() {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

#[test]
fn managed_concurrent_proactive_round1_preserves_vote1_and_grants_in_five_rounds() {
    let _guard = env_guard();
    let _cfg = crate::tests::empty_config_dir();
    let _m = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI", None);
    let _p = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);

    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let deadline = start + Duration::from_secs(12);
    let mut sample_idx = 0usize;
    let mut proactive_calls = 0usize;
    let mut settle_calls = 0usize;
    let mut log: Vec<&'static str> = Vec::new();

    let prepared = engine
        .collect_concurrent_with_pair_roi_full(
            &mut log,
            deadline,
            |engine, log, _, proactive_roi| {
                sample_idx += 1;
                clock.set(clock.get() + Duration::from_millis(150));
                if sample_idx == 1 {
                    assert!(
                        proactive_roi.is_some(),
                        "Round 1 must offer proactive ROI slot"
                    );
                } else {
                    assert!(
                        proactive_roi.is_none(),
                        "Rounds 2..5 must NOT offer proactive ROI slot once attempted"
                    );
                    assert_eq!(
                        engine.vit_scores.len(),
                        sample_idx - 1,
                        "proactive Round-1 ROI must preserve Vote 1 and all subsequent votes"
                    );
                }
                let ev = visible_pair_sample(engine, sample_idx as u8, 0.15, false);
                let res = engine
                    .prepare_pair_authentication_with(ev, |_, e| Ok(materialize_synthetic_pair(e)))
                    .map_err(CapturePathError::from)?;
                if sample_idx == 1 {
                    log.push("round1_pending");
                    if let Some(slot) = proactive_roi {
                        *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.004,
                            raw_ir_face_brightness: 142.0,
                        });
                    }
                }
                Ok(res)
            },
            |engine, log, req, _clear_guidance| match req {
                managed_pad::IrRoiHookRequest::ProactiveApply(cand) => {
                    proactive_calls += 1;
                    assert_eq!(cand.norm_bbox, [0.25, 0.20, 0.75, 0.80]);
                    assert_eq!(
                        engine.vit_scores.len(),
                        1,
                        "Vote 1 must stay intact across proactive apply"
                    );
                    log.push("proactive_apply");
                    clock.set(clock.get() + Duration::from_millis(1));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                }
                managed_pad::IrRoiHookRequest::ReactiveApplyAndSettle { .. }
                | managed_pad::IrRoiHookRequest::ReactiveSettleExisting { .. } => {
                    settle_calls += 1;
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                }
            },
            |_, _| panic!("healthy proactive unlock must not trigger AE oscillation reset"),
            &(),
            || clock.get(),
            &mut 0,
        )
        .ok()
        .expect("5-round proactive unlock should succeed");

    assert_eq!(sample_idx, VIT_PAD_VOTE_N, "must grant in exactly 5 rounds");
    assert_eq!(proactive_calls, 1);
    assert_eq!(
        settle_calls, 0,
        "proactive Round-1 must drain 0 settle frames"
    );
    assert_eq!(log, vec!["round1_pending", "proactive_apply"]);
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_concurrent_proactive_round1_to_clipping_round2_settles_without_false_noop_and_trips_real_noop(
) {
    let _guard = env_guard();
    let _cfg = crate::tests::empty_config_dir();
    let _m = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI", None);
    let _p = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);

    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let deadline = start + Duration::from_secs(15);
    let mut sample_idx = 0usize;
    let mut events: Vec<&'static str> = Vec::new();

    let prepared = engine
        .collect_concurrent_with_pair_roi_full(
            &mut events,
            deadline,
            |engine, events, _, proactive_roi| {
                sample_idx += 1;
                clock.set(clock.get() + Duration::from_millis(200));
                match sample_idx {
                    1 => {
                        events.push("r1_clean");
                        let ev = visible_pair_sample(engine, 1, 0.15, false);
                        let res = engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)?;
                        if let Some(slot) = proactive_roi {
                            *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                ir_saturated_frac: 0.001,
                                raw_ir_face_brightness: 138.0,
                            });
                        }
                        Ok(res)
                    }
                    2 => {
                        // Round 2 still mid-convergence clipping in the same face box:
                        // must settle without rewriting or falsely tripping noop.
                        events.push("r2_clipping_same_box");
                        let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped (18%)".into();
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.26, 0.20, 0.76, 0.80],
                            ir_saturated_frac: 0.18,
                            raw_ir_face_brightness: 235.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    3 => {
                        // Round 3 still clipped with NO improvement over Round 2's
                        // clipped baseline -> optical noop breaker trips and skips ROI.
                        assert!(
                            engine.vit_scores.is_empty(),
                            "reactive settle must clear pre-settle ViT votes"
                        );
                        events.push("r3_clipping_unimproved");
                        let mut ev = visible_pair_sample(engine, 3, 0.15, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.assessment.reason = "IR face clipped (18%)".into();
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.45, 0.20, 0.95, 0.80],
                            ir_saturated_frac: 0.18,
                            raw_ir_face_brightness: 234.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        events.push("r4_live");
                        let ev = visible_pair_sample(engine, sample_idx as u8, 0.15, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |engine, events, req, clear_guidance| match req {
                managed_pad::IrRoiHookRequest::ProactiveApply(_) => {
                    events.push("proactive_apply");
                    clock.set(clock.get() + Duration::from_millis(1));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                }
                managed_pad::IrRoiHookRequest::ReactiveSettleExisting { .. } => {
                    events.push("settle_existing");
                    clear_guidance();
                    engine.vit_scores.clear();
                    clock.set(clock.get() + Duration::from_millis(500));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                }
                managed_pad::IrRoiHookRequest::ReactiveApplyAndSettle { .. } => {
                    events.push("unexpected_rewrite");
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                }
            },
            |_, _| {},
            &(),
            || clock.get(),
            &mut 0,
        )
        .ok()
        .expect("proactive->settle->noop transition should settle cleanly");

    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert_eq!(
        events,
        vec![
            "r1_clean",
            "proactive_apply",
            "r2_clipping_same_box",
            "settle_existing",
            "r3_clipping_unimproved",
            "r4_live",
        ]
    );

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_concurrent_proactive_unsupported_short_circuits_and_rollback_valve_keeps_reactive() {
    let _guard = env_guard();
    let _cfg = crate::tests::empty_config_dir();
    let _m = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI", None);
    let _p = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);

    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    // 1. Unsupported camera short-circuits on Round 1 with zero further probes
    //    even if Round 2 washes out.
    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let deadline = start + Duration::from_secs(12);
    let mut roi_calls = 0usize;
    let mut idx = 0usize;
    let _ = engine
        .collect_concurrent_with_pair_roi_full(
            &mut (),
            deadline,
            |engine, _, _, proactive_roi| {
                idx += 1;
                clock.set(clock.get() + Duration::from_millis(200));
                match idx {
                    1 => {
                        let ev = visible_pair_sample(engine, 1, 0.15, false);
                        let res = engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)?;
                        if let Some(slot) = proactive_roi {
                            *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                ir_saturated_frac: 0.01,
                                raw_ir_face_brightness: 140.0,
                            });
                        }
                        Ok(res)
                    }
                    2 => {
                        let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                        ev.assessment.verdict = Verdict::Uncertain;
                        ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                            norm_bbox: [0.25, 0.20, 0.75, 0.80],
                            ir_saturated_frac: 0.25,
                            raw_ir_face_brightness: 238.0,
                        });
                        engine
                            .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                            .map_err(CapturePathError::from)
                    }
                    _ => {
                        let ev = visible_pair_sample(engine, idx as u8, 0.15, false);
                        Ok(PreparedPairAuthentication::Ready(Box::new(
                            materialize_synthetic_pair(ev),
                        )))
                    }
                }
            },
            |_, _, req, _| {
                roi_calls += 1;
                assert!(matches!(
                    req,
                    managed_pad::IrRoiHookRequest::ProactiveApply(_)
                ));
                Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported)
            },
            |_, _| {},
            &(),
            || clock.get(),
            &mut 0,
        )
        .ok()
        .expect("unsupported camera should settle without further ROI probes");
    assert_eq!(
        roi_calls, 1,
        "Unsupported on Round 1 must short-circuit all later ROI probes"
    );

    // 2. IRLUME_IR_FACE_ROI_PROACTIVE=0 skips Round-1 proactive while keeping
    //    reactive washout active on Round 2.
    {
        let _proactive_off = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("0"));
        engine.vit_scores.clear();
        let clk2 = std::cell::Cell::new(start);
        let mut idx2 = 0usize;
        let mut seen: Vec<&'static str> = Vec::new();
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut seen,
                deadline,
                |engine, _, _, proactive_roi| {
                    idx2 += 1;
                    clk2.set(clk2.get() + Duration::from_millis(200));
                    assert!(
                        proactive_roi.is_none(),
                        "IRLUME_IR_FACE_ROI_PROACTIVE=0 must never offer proactive slot"
                    );
                    match idx2 {
                        1 => {
                            let ev = visible_pair_sample(engine, 1, 0.15, false);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        2 => {
                            let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                            ev.assessment.verdict = Verdict::Uncertain;
                            ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                ir_saturated_frac: 0.25,
                                raw_ir_face_brightness: 238.0,
                            });
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx2 as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, seen, req, clear_guidance| match req {
                    managed_pad::IrRoiHookRequest::ProactiveApply(_) => {
                        seen.push("proactive");
                        Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                    }
                    managed_pad::IrRoiHookRequest::ReactiveApplyAndSettle { .. } => {
                        seen.push("reactive");
                        clear_guidance();
                        Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                    }
                    managed_pad::IrRoiHookRequest::ReactiveSettleExisting { .. } => {
                        seen.push("settle_existing");
                        Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                    }
                },
                |_, _| {},
                &(),
                || clk2.get(),
                &mut 0,
            )
            .ok()
            .expect("reactive fallback should still run when proactive is disabled");
        assert_eq!(seen, vec!["reactive"]);
    }

    // 3. Master IRLUME_IR_FACE_ROI=0 disables both proactive and reactive ROI
    //    (even when IRLUME_IR_FACE_ROI_PROACTIVE=1): Round 1 never offers a
    //    proactive slot, Round 2's Disabled outcome short-circuits the session
    //    breaker without applying/settling, and Round 3 makes zero ROI calls.
    {
        let _master_off = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI", Some("0"));
        let _proactive_on = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("1"));
        engine.vit_scores.clear();
        let clk3 = std::cell::Cell::new(start);
        let mut idx3 = 0usize;
        let mut seen: Vec<&'static str> = Vec::new();
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut seen,
                deadline,
                |engine, _, _, proactive_roi| {
                    idx3 += 1;
                    clk3.set(clk3.get() + Duration::from_millis(200));
                    assert!(
                        proactive_roi.is_none(),
                        "master IRLUME_IR_FACE_ROI=0 must never offer proactive slot"
                    );
                    match idx3 {
                        1 => {
                            let ev = visible_pair_sample(engine, 1, 0.15, false);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        2 | 3 => {
                            let mut ev = visible_pair_sample(engine, idx3 as u8, 0.15, false);
                            ev.assessment.verdict = Verdict::Uncertain;
                            ev.ir_washout_roi = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                ir_saturated_frac: 0.25,
                                raw_ir_face_brightness: 238.0,
                            });
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx3 as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, seen, req, clear_guidance| {
                    if !irlume_camera::ir_roi::ir_face_roi_enabled() {
                        match req {
                            managed_pad::IrRoiHookRequest::ProactiveApply(_) => {
                                seen.push("unexpected_proactive");
                            }
                            managed_pad::IrRoiHookRequest::ReactiveApplyAndSettle { .. } => {
                                seen.push("reactive_disabled");
                            }
                            managed_pad::IrRoiHookRequest::ReactiveSettleExisting { .. } => {
                                seen.push("unexpected_settle_existing");
                            }
                        }
                        return Ok(irlume_camera::ir_roi::RoiApplyOutcome::Disabled);
                    }
                    clear_guidance();
                    seen.push("unexpected_applied");
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                },
                |_, _| {},
                &(),
                || clk3.get(),
                &mut 0,
            )
            .ok()
            .expect("master ROI disable should settle without applying proactive or reactive ROI");
        assert_eq!(
            seen,
            vec!["reactive_disabled"],
            "master IRLUME_IR_FACE_ROI=0 must skip proactive, return Disabled once on reactive washout without applying, and short-circuit later rounds"
        );
    }

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_concurrent_proactive_clear_ir_prevents_pre_roi_spike_from_triggering_ae_retry() {
    let _guard = env_guard();
    let _cfg = crate::tests::empty_config_dir();
    let _m = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI", None);
    let _p = RestoreProactiveRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);
    let _ae = RestoreAeEnv::set(None);

    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    let start = Instant::now();
    let deadline = start + Duration::from_secs(12);

    // 1. Pre-ROI IR brightness spike (245.0) followed by proactive Applied and
    //    steady post-ROI IR samples (110.0, 112.0) must NOT trigger an AE
    //    oscillation retry on Round 3 Uncertain (without clear_ir(),
    //    [245, 110, 112] has sigma ~63.2 > 12.0 and would fire a retry).
    {
        let clock = std::cell::Cell::new(start);
        let mut idx = 0usize;
        let mut ae_resets = 0usize;
        let mut proactive_calls = 0usize;
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut (),
                deadline,
                |engine, _, _, proactive_roi| {
                    idx += 1;
                    clock.set(clock.get() + Duration::from_millis(150));
                    match idx {
                        1 => {
                            let mut ev = visible_pair_sample(engine, 1, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(130.0);
                            ev.assessment.raw_ir_face_brightness = Some(245.0);
                            let res = engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)?;
                            if let Some(slot) = proactive_roi {
                                *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                    norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                    ir_saturated_frac: 0.01,
                                    raw_ir_face_brightness: 245.0,
                                });
                            }
                            Ok(res)
                        }
                        2 => {
                            let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(132.0);
                            ev.assessment.raw_ir_face_brightness = Some(110.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        3 => {
                            let mut a = materialize_synthetic_pair(visible_pair_sample(
                                engine, 3, 0.15, false,
                            ));
                            a.verdict = Verdict::Uncertain;
                            a.raw_rgb_face_brightness = Some(131.0);
                            a.raw_ir_face_brightness = Some(112.0);
                            Ok(PreparedPairAuthentication::PresenceRefused {
                                assessment: Box::new(a),
                                kind: OutcomeKind::Uncertain,
                                ir_washout_roi: None,
                            })
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, _, req, _| {
                    assert!(matches!(
                        req,
                        managed_pad::IrRoiHookRequest::ProactiveApply(_)
                    ));
                    proactive_calls += 1;
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                },
                |_, _| ae_resets += 1,
                &(),
                || clock.get(),
                &mut 0,
            )
            .ok()
            .expect("pre-ROI IR spike cleared by proactive apply should settle");
        assert_eq!(proactive_calls, 1);
        assert_eq!(
            ae_resets, 0,
            "clear_ir() after proactive Applied must prevent stale pre-ROI IR spike from triggering ae_oscillation_retry"
        );
    }

    // 2. RGB oscillation across Round 1..3 IS preserved across proactive
    //    clear_ir() and still triggers the bounded AE oscillation retry.
    {
        engine.vit_scores.clear();
        let clock = std::cell::Cell::new(start);
        let mut idx = 0usize;
        let mut ae_resets = 0usize;
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut (),
                deadline,
                |engine, _, _, proactive_roi| {
                    idx += 1;
                    clock.set(clock.get() + Duration::from_millis(150));
                    match idx {
                        1 => {
                            let mut ev = visible_pair_sample(engine, 1, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(80.0);
                            ev.assessment.raw_ir_face_brightness = Some(245.0);
                            let res = engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)?;
                            if let Some(slot) = proactive_roi {
                                *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                    norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                    ir_saturated_frac: 0.01,
                                    raw_ir_face_brightness: 245.0,
                                });
                            }
                            Ok(res)
                        }
                        2 => {
                            let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(150.0);
                            ev.assessment.raw_ir_face_brightness = Some(110.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        3 => {
                            let mut a = materialize_synthetic_pair(visible_pair_sample(
                                engine, 3, 0.15, false,
                            ));
                            a.verdict = Verdict::Uncertain;
                            a.raw_rgb_face_brightness = Some(230.0);
                            a.raw_ir_face_brightness = Some(112.0);
                            Ok(PreparedPairAuthentication::PresenceRefused {
                                assessment: Box::new(a),
                                kind: OutcomeKind::Uncertain,
                                ir_washout_roi: None,
                            })
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, _, req, _| {
                    assert!(matches!(
                        req,
                        managed_pad::IrRoiHookRequest::ProactiveApply(_)
                    ));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                },
                |_, _| ae_resets += 1,
                &(),
                || clock.get(),
                &mut 0,
            )
            .ok()
            .expect("preserved RGB oscillation should trigger bounded AE retry");
        assert_eq!(
            ae_resets, 1,
            "clear_ir() must preserve Round-1 RGB observations so RGB AE oscillation still triggers"
        );
    }

    // 3. Retained pre-write IR frame selected on Round 2 (240.0) immediately
    //    after proactive Applied followed by steady settled post-ROI samples
    //    (110.0, 112.0) must NOT repopulate the IR window and trigger a
    //    spurious AE retry on Round 4 Uncertain.
    {
        engine.vit_scores.clear();
        let clock = std::cell::Cell::new(start);
        let mut idx = 0usize;
        let mut ae_resets = 0usize;
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut (),
                deadline,
                |engine, _, _, proactive_roi| {
                    idx += 1;
                    clock.set(clock.get() + Duration::from_millis(150));
                    match idx {
                        1 => {
                            let mut ev = visible_pair_sample(engine, 1, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(130.0);
                            ev.assessment.raw_ir_face_brightness = Some(245.0);
                            let res = engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)?;
                            if let Some(slot) = proactive_roi {
                                *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                    norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                    ir_saturated_frac: 0.01,
                                    raw_ir_face_brightness: 245.0,
                                });
                            }
                            Ok(res)
                        }
                        2 => {
                            let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(131.0);
                            ev.assessment.raw_ir_face_brightness = Some(240.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        3 => {
                            let mut ev = visible_pair_sample(engine, 3, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(132.0);
                            ev.assessment.raw_ir_face_brightness = Some(110.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        4 => {
                            let mut a = materialize_synthetic_pair(visible_pair_sample(
                                engine, 4, 0.15, false,
                            ));
                            a.verdict = Verdict::Uncertain;
                            a.raw_rgb_face_brightness = Some(131.0);
                            a.raw_ir_face_brightness = Some(112.0);
                            Ok(PreparedPairAuthentication::PresenceRefused {
                                assessment: Box::new(a),
                                kind: OutcomeKind::Uncertain,
                                ir_washout_roi: None,
                            })
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, _, req, _| {
                    assert!(matches!(
                        req,
                        managed_pad::IrRoiHookRequest::ProactiveApply(_)
                    ));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                },
                |_, _| ae_resets += 1,
                &(),
                || clock.get(),
                &mut 0,
            )
            .ok()
            .expect("retained Round-2 pre-write IR reading must not cause spurious AE retry");
        assert_eq!(
            ae_resets, 0,
            "Round-2 retained pre-write IR reading must be excluded from post-ROI brightness window"
        );
    }

    // 4. Genuine post-ROI IR oscillation across Rounds 3..5 STILL triggers the
    //    bounded AE oscillation retry after the excluded Round-2 sample.
    {
        engine.vit_scores.clear();
        let clock = std::cell::Cell::new(start);
        let mut idx = 0usize;
        let mut ae_resets = 0usize;
        let _ = engine
            .collect_concurrent_with_pair_roi_full(
                &mut (),
                deadline,
                |engine, _, _, proactive_roi| {
                    idx += 1;
                    clock.set(clock.get() + Duration::from_millis(150));
                    match idx {
                        1 => {
                            let mut ev = visible_pair_sample(engine, 1, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(130.0);
                            ev.assessment.raw_ir_face_brightness = Some(245.0);
                            let res = engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)?;
                            if let Some(slot) = proactive_roi {
                                *slot = Some(crate::ir_washout_roi::IrWashoutCandidate {
                                    norm_bbox: [0.25, 0.20, 0.75, 0.80],
                                    ir_saturated_frac: 0.01,
                                    raw_ir_face_brightness: 245.0,
                                });
                            }
                            Ok(res)
                        }
                        2 => {
                            let mut ev = visible_pair_sample(engine, 2, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(131.0);
                            ev.assessment.raw_ir_face_brightness = Some(240.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        3 => {
                            let mut ev = visible_pair_sample(engine, 3, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(131.0);
                            ev.assessment.raw_ir_face_brightness = Some(110.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        4 => {
                            let mut ev = visible_pair_sample(engine, 4, 0.15, false);
                            ev.assessment.raw_rgb_face_brightness = Some(131.0);
                            ev.assessment.raw_ir_face_brightness = Some(220.0);
                            engine
                                .prepare_pair_authentication_with(ev, |_, _| unreachable!())
                                .map_err(CapturePathError::from)
                        }
                        5 => {
                            let mut a = materialize_synthetic_pair(visible_pair_sample(
                                engine, 5, 0.15, false,
                            ));
                            a.verdict = Verdict::Uncertain;
                            a.raw_rgb_face_brightness = Some(131.0);
                            a.raw_ir_face_brightness = Some(115.0);
                            Ok(PreparedPairAuthentication::PresenceRefused {
                                assessment: Box::new(a),
                                kind: OutcomeKind::Uncertain,
                                ir_washout_roi: None,
                            })
                        }
                        _ => {
                            let ev = visible_pair_sample(engine, idx as u8, 0.15, false);
                            Ok(PreparedPairAuthentication::Ready(Box::new(
                                materialize_synthetic_pair(ev),
                            )))
                        }
                    }
                },
                |_, _, req, _| {
                    assert!(matches!(
                        req,
                        managed_pad::IrRoiHookRequest::ProactiveApply(_)
                    ));
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                },
                |_, _| ae_resets += 1,
                &(),
                || clock.get(),
                &mut 0,
            )
            .ok()
            .expect("genuine post-ROI IR oscillation across Rounds 3..5 should trigger retry");
        assert_eq!(
            ae_resets, 1,
            "genuine post-ROI IR oscillation across Rounds 3..5 must still trigger bounded AE retry"
        );
    }

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

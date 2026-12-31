// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use super::*;
use irlume_common::diagnostics::{DiagnosticSink, TraceEventKind, TraceRefusalReason, TraceStage};

#[derive(Debug)]
enum Recorded {
    Trace(TraceEventKind),
    Dropped(&'static str),
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<Recorded>>);

impl DiagnosticSink for RecordingSink {
    fn emit_trace(&self, kind: TraceEventKind) {
        self.0.lock().unwrap().push(Recorded::Trace(kind));
    }
}

impl RecordingSink {
    fn traces(&self) -> Vec<TraceEventKind> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|record| match record {
                Recorded::Trace(event) => Some(event.clone()),
                Recorded::Dropped(_) => None,
            })
            .collect()
    }
}

#[test]
fn rgb_pad_pending_is_distinct_from_liveness_uncertain_and_still_retryable() {
    let rgb = pad_evidence_refusal(PadModality::Rgb, PadEvidence::Pending).unwrap();
    let ir = pad_evidence_refusal(PadModality::Ir, PadEvidence::Pending).unwrap();
    assert_eq!(rgb.kind, OutcomeKind::RgbPadPending);
    assert_eq!(ir.kind, OutcomeKind::Uncertain);
    assert!(presence_retryable(&rgb));
    assert!(!rgb.granted && !rgb.live);
    assert_eq!(rgb.score, 0.0);
    assert_eq!(rgb.reason, "collecting RGB PAD evidence");
    let facts = AttemptFacts::default();
    assert_eq!(
        auth_attempt_situation(rgb.kind, &facts),
        auth_attempt_situation(OutcomeKind::Uncertain, &facts)
    );
}

#[test]
fn pending_rgb_does_not_replace_a_required_ir_refusal() {
    for ir in [
        PadEvidence::Unavailable,
        PadEvidence::InferenceFailed,
        PadEvidence::NotApplicable,
    ] {
        let refusal =
            pad_policy_refusal(PadRequirements::RgbAndIr, PadEvidence::Pending, ir).unwrap();
        assert_eq!(refusal.kind, OutcomeKind::RuntimeUnavailable);
        assert!(!presence_retryable(&refusal));
    }
    let ir_pending = pad_policy_refusal(
        PadRequirements::RgbAndIr,
        PadEvidence::Pending,
        PadEvidence::Pending,
    )
    .unwrap();
    assert_eq!(ir_pending.kind, OutcomeKind::Uncertain);
    assert_eq!(ir_pending.reason, "collecting IR PAD evidence");
}

#[test]
fn ordinary_authentication_traces_the_selected_refusal_without_prose() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    let mut results = Vec::new();
    for ir in [PadEvidence::Score(0.1), PadEvidence::InferenceFailed] {
        engine.vit_scores.clear();
        engine.vit_pad_votes_deny(0.2);
        let (enrollment, mut assessment) = pad_matching_fixture(0.2, false);
        assessment.ir_pad = ir;
        assessment.reason = "private reason canary".into();
        let sink = RecordingSink::default();
        let result = engine.authenticate_assessment(
            &enrollment,
            AuthenticationPurpose::Verify,
            None,
            assessment,
            &sink,
        );
        results.push((result, sink.traces()));
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
    for ((result, traces), expected) in results.into_iter().zip([
        TraceRefusalReason::RgbPadPending,
        TraceRefusalReason::RuntimeUnavailable,
    ]) {
        assert!(!result.unwrap().granted);
        let refusals: Vec<_> = traces
            .iter()
            .filter_map(|event| match event {
                TraceEventKind::AuthenticationRefusal { reason } => Some(*reason),
                _ => None,
            })
            .collect();
        assert_eq!(refusals, [expected]);
        assert!(!serde_json::to_string(&traces)
            .unwrap()
            .contains("private reason canary"));
    }
}

#[test]
fn refusal_trace_uses_only_typed_kinds_and_omits_grants() {
    for (kind, expected) in [
        (
            OutcomeKind::RgbPadPending,
            TraceRefusalReason::RgbPadPending,
        ),
        (OutcomeKind::NoFace, TraceRefusalReason::NoFace),
        (OutcomeKind::Uncertain, TraceRefusalReason::Uncertain),
        (
            OutcomeKind::SpoofNoIrFace,
            TraceRefusalReason::SpoofNoIrFace,
        ),
        (OutcomeKind::Spoof, TraceRefusalReason::Spoof),
        (
            OutcomeKind::BelowThreshold,
            TraceRefusalReason::BelowThreshold,
        ),
        (
            OutcomeKind::SetupUnavailable,
            TraceRefusalReason::SetupUnavailable,
        ),
        (
            OutcomeKind::DeadlineExpired,
            TraceRefusalReason::DeadlineExpired,
        ),
        (
            OutcomeKind::RuntimeUnavailable,
            TraceRefusalReason::RuntimeUnavailable,
        ),
        (OutcomeKind::OtherDeny, TraceRefusalReason::OtherDeny),
    ] {
        for prose in ["collecting RGB PAD evidence", "unrelated private reason"] {
            let sink = RecordingSink::default();
            emit_authentication_refusal(&sink, &Outcome::deny_live(kind, 0.12345, prose));
            let traces = sink.traces();
            assert!(matches!(traces.as_slice(), [
                TraceEventKind::AuthenticationRefusal { reason }
            ] if *reason == expected));
            let json = serde_json::to_value(&traces[0]).unwrap();
            assert_eq!(json.as_object().unwrap().len(), 2);
            assert!(json.get("score").is_none());
            assert!(!json.to_string().contains(prose));
        }
    }
    let sink = RecordingSink::default();
    emit_authentication_refusal(&sink, &Outcome::grant(0.12345, "private grant reason"));
    assert!(sink.traces().is_empty());
}

struct DropStream<'a>(&'a RecordingSink, &'static str);

impl Drop for DropStream<'_> {
    fn drop(&mut self) {
        std::thread::sleep(std::time::Duration::from_millis(1));
        self.0 .0.lock().unwrap().push(Recorded::Dropped(self.1));
    }
}

fn assert_pair_released(sink: &RecordingSink) {
    let recorded = sink.0.lock().unwrap();
    assert!(
        matches!(recorded.as_slice(), [
            Recorded::Dropped("rgb"),
            Recorded::Dropped("ir"),
            Recorded::Trace(TraceEventKind::StageTiming {
                stage: TraceStage::StreamOwnerRelease,
                elapsed_us,
            }),
        ] if *elapsed_us >= 2_000),
        "both owner destructors must complete in the measured release interval: {recorded:?}"
    );
}

/// ADR-0027: the deferred release measures both destructors in one
/// `stream_owner_release` interval, RGB first, exactly like the immediate
/// path; only WHEN it runs changes.
#[test]
fn deferred_release_measures_both_destructors_rgb_first() {
    let sink = RecordingSink::default();
    let release = crate::DeferredPairRelease {
        pair: Some((DropStream(&sink, "rgb"), DropStream(&sink, "ir"))),
        diagnostics: &sink,
    };
    assert!(
        sink.0.lock().unwrap().is_empty(),
        "nothing is released while deferred"
    );
    drop(release);
    assert_pair_released(&sink);
}

/// ADR-0027 at the engine seam: the decision hook runs with the final
/// outcome BEFORE either destructor, the release is then measured, and
/// finalization starts after it. An error result runs no hook and is still
/// released. A hook that panics does not skip the release (the deferred pair
/// is dropped during unwinding), and the outcome is what the hook saw.
#[test]
fn decision_hook_runs_before_the_deferred_release_for_final_outcomes_only() {
    let _guard = env_guard();
    for (name, result) in [
        ("grant", Ok(Outcome::grant(1.0, "synthetic match"))),
        (
            "refusal",
            Ok(Outcome::deny(OutcomeKind::NoFace, "nobody there")),
        ),
        (
            "error",
            Err(irlume_common::Error::Hardware("scripted".into())),
        ),
    ] {
        let mut state = shared();
        let sink = RecordingSink::default();
        let deferred = crate::DeferredPairRelease {
            pair: Some((DropStream(&sink, "rgb"), DropStream(&sink, "ir"))),
            diagnostics: &sink,
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let mut deliver = |_: &Engine, outcome: &Outcome| {
            // Nothing has been released when the hook runs.
            assert!(
                sink.0.lock().unwrap().is_empty(),
                "{name}: hook before any destructor"
            );
            seen.borrow_mut().push(outcome.granted);
        };
        let expected_granted = result.as_ref().ok().map(|o| o.granted);
        let returned = state
            .engine
            .deliver_then_release(result, Some(deferred), &mut deliver);
        assert_eq!(
            returned.as_ref().ok().map(|o| o.granted),
            expected_granted,
            "{name}"
        );
        assert_eq!(
            seen.borrow().as_slice(),
            expected_granted.as_slice(),
            "{name}: the hook ran exactly once for a decision, never for an error"
        );
        assert_pair_released(&sink);
        assert!(
            state.engine.finalization_started.lock().unwrap().is_some(),
            "{name}: finalization is armed after the release"
        );
    }
}

#[test]
fn stream_release_trace_follows_both_destructors_on_success_and_error() {
    for succeed in [true, false] {
        let sink = RecordingSink::default();
        let result = with_owned_pair(
            (DropStream(&sink, "rgb"), DropStream(&sink, "ir")),
            &sink,
            |_, _| {
                assert!(sink.traces().is_empty());
                if succeed {
                    Ok(7)
                } else {
                    Err("assessment error")
                }
            },
        );
        assert_eq!(
            result,
            if succeed {
                Ok(7)
            } else {
                Err("assessment error")
            }
        );
        assert_pair_released(&sink);
    }
}

#[test]
fn stream_release_trace_follows_both_destructors_during_unwind() {
    let sink = RecordingSink::default();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_owned_pair(
            (DropStream(&sink, "rgb"), DropStream(&sink, "ir")),
            &sink,
            |_, _| panic!("synthetic assessment panic"),
        );
    }));
    assert!(result.is_err());
    assert_pair_released(&sink);
}

fn synthetic_identity(landmarks: Landmarks5) -> IdentityImage {
    IdentityImage {
        data: (0..112 * 112 * 3).map(|i| (i % 251) as u8).collect(),
        width: 112,
        height: 112,
        face: Detection {
            bbox: [0.0, 0.0, 111.0, 111.0],
            score: 1.0,
            landmarks,
        },
        rescue_mesh: None,
    }
}

#[test]
fn identity_timing_covers_eager_materialization_and_alignment_failure() {
    let _guard = env_guard();
    let mut state = shared();
    for succeeds in [true, false] {
        let (_, mut assessment) = pad_matching_fixture(0.2, false);
        assessment.embedding = None;
        let landmarks = if succeeds {
            align::ARCFACE_REF_112
        } else {
            [(0.0, 0.0); 5]
        };
        let sink = RecordingSink::default();
        let result = state.engine.materialize_pair_identity(
            DeferredAssessment {
                assessment,
                identity: (
                    Some(synthetic_identity(landmarks)),
                    Some(synthetic_identity(landmarks)),
                ),
                ir_washout_roi: None,
                ir_proactive_roi: None,
                phase2_inputs: None,
            },
            &sink,
        );
        if succeeds {
            let assessment = result.unwrap();
            assert!(assessment.embedding.is_some());
            assert!(assessment.ir_embedding.is_some());
            assert_eq!(assessment.rgb_pad, PadEvidence::Score(0.2));
        } else {
            assert!(matches!(result, Err(irlume_common::Error::Protocol(_))));
        }
        let traces = sink.traces();
        assert!(matches!(
            traces.as_slice(),
            [TraceEventKind::StageTiming {
                stage: TraceStage::IdentityInference,
                ..
            }]
        ));
        let json = serde_json::to_value(&traces[0]).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 3);
        assert!(json["elapsed_us"].is_u64());
    }
}

#[test]
fn identity_timing_preserves_empty_input_and_deadline_refusal() {
    let _guard = env_guard();
    let mut state = shared();
    for expired in [false, true] {
        let (_, mut assessment) = pad_matching_fixture(0.2, false);
        assessment.embedding = None;
        let sink = RecordingSink::default();
        let previous = state.engine.authentication_deadline;
        if expired {
            state.engine.authentication_deadline = Some(std::time::Instant::now());
        }
        let result = state.engine.materialize_pair_identity(
            DeferredAssessment {
                assessment,
                identity: (None, None),
                ir_washout_roi: None,
                ir_proactive_roi: None,
                phase2_inputs: None,
            },
            &sink,
        );
        state.engine.authentication_deadline = previous;
        if expired {
            assert!(matches!(result, Err(irlume_common::Error::DeadlineExpired)));
        } else {
            let assessment = result.unwrap();
            assert!(assessment.embedding.is_none() && assessment.ir_embedding.is_none());
        }
        assert!(matches!(
            sink.traces().as_slice(),
            [TraceEventKind::StageTiming {
                stage: TraceStage::IdentityInference,
                ..
            }]
        ));
    }
}

#[test]
fn materialize_pair_identity_matches_single_spectrum_embeddings_bit_for_bit() {
    let _guard = env_guard();
    let mut state = shared();
    let make_rgb = || synthetic_identity(align::ARCFACE_REF_112);
    let make_ir = || {
        let mut ir = synthetic_identity(align::ARCFACE_REF_112);
        for (idx, px) in ir.data.iter_mut().enumerate() {
            *px = px.wrapping_add((idx % 73) as u8);
        }
        ir
    };

    let make_assessment = || {
        let (_, mut assessment) = pad_matching_fixture(0.2, false);
        assessment.embedding = None;
        assessment.ir_embedding = None;
        assessment
    };

    let sink = RecordingSink::default();
    let rgb_only = state
        .engine
        .materialize_pair_identity(
            DeferredAssessment {
                assessment: make_assessment(),
                identity: (Some(make_rgb()), None),
                ir_washout_roi: None,
                ir_proactive_roi: None,
                phase2_inputs: None,
            },
            &sink,
        )
        .unwrap();
    let ir_only = state
        .engine
        .materialize_pair_identity(
            DeferredAssessment {
                assessment: make_assessment(),
                identity: (None, Some(make_ir())),
                ir_washout_roi: None,
                ir_proactive_roi: None,
                phase2_inputs: None,
            },
            &sink,
        )
        .unwrap();
    let paired = state
        .engine
        .materialize_pair_identity(
            DeferredAssessment {
                assessment: make_assessment(),
                identity: (Some(make_rgb()), Some(make_ir())),
                ir_washout_roi: None,
                ir_proactive_roi: None,
                phase2_inputs: None,
            },
            &sink,
        )
        .unwrap();

    assert_eq!(paired.embedding, rgb_only.embedding);
    assert_eq!(paired.ir_embedding, ir_only.ir_embedding);
}

pub(super) fn visible_pair_sample(
    engine: &mut Engine,
    sample: u8,
    score: f32,
    sequential: bool,
) -> DeferredAssessment<PairIdentity> {
    let deny = engine.vit_pad_votes_deny(score);
    let (_, mut assessment) = pad_matching_fixture(score, deny);
    assessment.embedding = None;
    assessment.signals = Signals {
        rgb_face: Some(irlume_liveness::FaceBox {
            cx: 0.5,
            cy: 0.5,
            score: 0.9,
        }),
        ir_face: Some(irlume_liveness::FaceBox {
            cx: 0.5,
            cy: 0.5,
            score: 0.9,
        }),
        face_frac: 0.3,
        ir_face_brightness: 90.0,
        ir_center_edge_ratio: 1.2,
        ir_eye_glint: Some(220.0),
        ir_ceiling_known: true,
        ir_saturated_frac: Some(0.0),
        rgb_face_brightness: 120.0,
        ..Signals::default()
    };
    assessment.ir_pad = PadEvidence::Score(0.1);
    assessment.sequential_pair = sequential;
    let image = || {
        let mut image = synthetic_identity(align::ARCFACE_REF_112);
        image.data[0] = sample;
        image.data[1] = 0; // synthetic matching identity; separate from sample provenance
        image
    };
    DeferredAssessment {
        assessment,
        identity: (Some(image()), Some(image())),
        ir_washout_roi: None,
        ir_proactive_roi: None,
        phase2_inputs: None,
    }
}

pub(super) fn materialize_synthetic_pair(evidence: DeferredAssessment<PairIdentity>) -> Assessment {
    let mut assessment = evidence.assessment;
    let embedding = |image: IdentityImage| {
        let mut embedding = [0.0; EMBED_DIM];
        embedding[usize::from(image.data[1])] = 1.0;
        embedding
    };
    assessment.embedding = evidence.identity.0.map(embedding);
    assessment.ir_embedding = evidence.identity.1.map(|image| embedding(image).to_vec());
    assessment
}

pub(super) fn paired_enrollment() -> Enrollment {
    let (mut enrollment, _) = pad_matching_fixture(0.2, false);
    let scan = &mut enrollment.profiles[0].scans[0];
    scan.ir = Some(scan.rgb.clone());
    scan.ir_space = Some("raw".into());
    enrollment
}

#[test]
fn ordinary_preparation_materializes_every_sample_before_pad_qualification() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for sequential in [false, true] {
        engine.vit_scores.clear();
        let mut identities = Vec::new();
        for sample in 0..5 {
            let evidence = visible_pair_sample(engine, sample, 0.2, sequential);
            let prepared = engine
                .prepare_ordinary_pair_authentication_with(evidence, |_, evidence| {
                    assert_eq!(evidence.assessment.rgb_pad, PadEvidence::Score(0.2));
                    identities.push(evidence.identity.0.as_ref().unwrap().data[0]);
                    Ok(materialize_synthetic_pair(evidence))
                })
                .unwrap();
            assert_eq!(
                identities.len(),
                usize::from(sample) + 1,
                "ordinary authentication must materialize even incomplete PAD"
            );
            let outcome = engine
                .finish_pair_authentication(
                    &paired_enrollment(),
                    AuthenticationPurpose::Verify,
                    Some("login"),
                    Ok(prepared),
                    None,
                    &(),
                )
                .unwrap();
            assert_eq!(outcome.granted, sample == 4);
            assert_eq!(engine.vit_scores.len(), usize::from(sample) + 1);
            if sample < 4 {
                assert_eq!(outcome.kind, OutcomeKind::RgbPadPending);
            }
        }
        assert_eq!(identities, [0, 1, 2, 3, 4]);
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn ordinary_preparation_preserves_identity_failure_before_pad_refusal() {
    let _guard = env_guard();
    let mut state = shared();
    for ir_pad in [PadEvidence::Score(0.1), PadEvidence::InferenceFailed] {
        state.engine.vit_scores.clear();
        let mut evidence = visible_pair_sample(&mut state.engine, 0, 0.2, false);
        evidence.assessment.ir_pad = ir_pad;
        let prepared = state
            .engine
            .prepare_ordinary_pair_authentication_with(evidence, |_, _| {
                Err(irlume_common::Error::Hardware(
                    "identity inference failed".into(),
                ))
            })
            .map_err(CapturePathError::from);
        let mut fallback = false;
        let result = state.engine.finish_pair_authentication(
            &paired_enrollment(),
            AuthenticationPurpose::Verify,
            Some("login"),
            prepared,
            Some(&mut fallback),
            &(),
        );
        assert!(matches!(
            result,
            Err(irlume_common::Error::Hardware(ref message))
                if message == "identity inference failed"
        ));
        assert!(!fallback, "identity failure must not demote capture");
        assert!(state.engine.vit_scores.is_empty());
    }
}

#[test]
fn managed_preparation_keeps_pending_votes_and_materializes_only_the_final_sample() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for sequential in [false, true] {
        for purpose in [
            AuthenticationPurpose::Verify,
            AuthenticationPurpose::CredentialRelease,
        ] {
            engine.vit_scores.clear();
            let mut materialized = Vec::new();
            let mut admitted = 0;
            for (index, score) in [0.2, 0.2, 0.99, 0.2, 0.2].into_iter().enumerate() {
                let sample = visible_pair_sample(engine, index as u8, score, sequential);
                let prepared = engine
                    .prepare_pair_authentication_with(sample, |_, evidence| {
                        materialized.push(evidence.identity.0.as_ref().unwrap().data[0]);
                        assert_eq!(evidence.identity.1.as_ref().unwrap().data[0], index as u8);
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .unwrap();
                if matches!(prepared, PreparedPairAuthentication::Ready(_)) {
                    admitted += 1;
                }
                let out = engine
                    .finish_pair_authentication(
                        &paired_enrollment(),
                        purpose,
                        Some("login"),
                        Ok(prepared),
                        None,
                        &(),
                    )
                    .unwrap();
                assert_eq!(out.granted, index == 4, "sample {index}: {out:?}");
                assert_eq!(
                    engine.vit_scores.len(),
                    index + 1,
                    "qualification must happen once"
                );
                if index < 4 {
                    assert_eq!(out.kind, OutcomeKind::RgbPadPending);
                    assert!(!out.live && out.score == 0.0);
                    assert!(materialized.is_empty());
                    assert_eq!(engine.last_attempt_facts.rgb_face, Some((0.5, 0.5)));
                }
            }
            assert_eq!(materialized, [4]);
            assert_eq!(admitted, 1);
        }
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_required_pad_refusals_do_not_materialize_identity() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    for (rgb, ir, expected) in [
        (
            PadEvidence::Score(0.2),
            PadEvidence::Unavailable,
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::Score(0.2),
            PadEvidence::InferenceFailed,
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::Score(0.2),
            PadEvidence::NotApplicable,
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::Score(0.2),
            PadEvidence::Pending,
            OutcomeKind::Uncertain,
        ),
        (
            PadEvidence::Unavailable,
            PadEvidence::Score(0.1),
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::InferenceFailed,
            PadEvidence::Score(0.1),
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::NotApplicable,
            PadEvidence::Score(0.1),
            OutcomeKind::RuntimeUnavailable,
        ),
        (
            PadEvidence::Score(f32::NAN),
            PadEvidence::Score(0.1),
            OutcomeKind::RuntimeUnavailable,
        ),
    ] {
        engine.vit_scores.clear();
        let mut sample = visible_pair_sample(engine, 0, 0.2, false);
        sample.assessment.rgb_pad = rgb;
        sample.assessment.ir_pad = ir;
        let prepared = engine
            .prepare_pair_authentication_with(sample, |_, _| {
                panic!("refused PAD must not attempt identity, even if its inputs would fail")
            })
            .unwrap();
        let PreparedPairAuthentication::Refused(out) = prepared else {
            panic!("PAD admitted");
        };
        assert_eq!(out.kind, expected);
        assert!(!out.granted && !out.live && out.score == 0.0);
    }
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_interruption_resets_votes_but_pending_does_not() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    for interruption in [
        "no-face",
        "uncertain",
        "spoof",
        "missing-pad",
        "invalid-pad",
    ] {
        engine.vit_scores.clear();
        for i in 0..4 {
            let sample = visible_pair_sample(engine, i, 0.2, false);
            assert!(matches!(
                engine.prepare_pair_authentication_with(sample, |_, _| panic!("pending identity")),
                Ok(PreparedPairAuthentication::Refused(_))
            ));
        }
        assert_eq!(engine.vit_scores.len(), 4);
        let mut interrupted = visible_pair_sample(engine, 4, 0.2, false);
        match interruption {
            "no-face" => {
                interrupted.identity = (None, None);
                interrupted.assessment.signals.rgb_face = None;
                interrupted.assessment.signals.ir_face = None;
                interrupted.assessment.verdict = Verdict::Uncertain;
                interrupted.assessment.rgb_pad = PadEvidence::NotApplicable;
            }
            "uncertain" => interrupted.assessment.verdict = Verdict::Uncertain,
            "spoof" => interrupted.assessment.verdict = Verdict::Spoof,
            "missing-pad" => interrupted.assessment.rgb_pad = PadEvidence::NotApplicable,
            "invalid-pad" => interrupted.assessment.rgb_pad = PadEvidence::Score(f32::NAN),
            _ => unreachable!(),
        }
        engine
            .prepare_pair_authentication_with(interrupted, |_, evidence| {
                Ok(materialize_synthetic_pair(evidence))
            })
            .unwrap();
        assert!(engine.vit_scores.is_empty(), "interruption {interruption}");
        let sample = visible_pair_sample(engine, 5, 0.2, false);
        assert!(matches!(
            engine.prepare_pair_authentication_with(sample, |_, _| panic!(
                "new presentation identity"
            )),
            Ok(PreparedPairAuthentication::Refused(Outcome {
                kind: OutcomeKind::RgbPadPending,
                ..
            }))
        ));
        assert_eq!(engine.vit_scores.len(), 1);
    }
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_non_live_precedence_matches_eager_admission() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for (verdict, cause, reason) in [
        (
            Verdict::Uncertain,
            irlume_liveness::DenyCause::Other,
            "framing fixture",
        ),
        (
            Verdict::Uncertain,
            irlume_liveness::DenyCause::ExposureUnmeasurable,
            "IR exposure unmeasurable fixture",
        ),
        (
            Verdict::Spoof,
            irlume_liveness::DenyCause::NoIrFace,
            "no face in IR fixture",
        ),
        (
            Verdict::Spoof,
            irlume_liveness::DenyCause::Other,
            "spoof fixture",
        ),
    ] {
        for (rgb, ir) in [(true, true), (true, false), (false, true), (false, false)] {
            let make = |engine: &mut Engine| {
                engine.vit_scores.clear();
                let mut sample = visible_pair_sample(engine, 0, 0.2, false);
                sample.assessment.verdict = verdict;
                sample.assessment.reason = reason.into();
                sample.assessment.deny_cause = cause;
                sample.assessment.ir_pad = PadEvidence::InferenceFailed;
                if !rgb {
                    sample.identity.0 = None;
                    sample.assessment.signals.rgb_face = None;
                }
                if !ir {
                    sample.identity.1 = None;
                    sample.assessment.signals.ir_face = None;
                }
                sample
            };
            let sample = make(engine);
            let mut calls = 0;
            let prepared = engine
                .prepare_pair_authentication_with(sample, |engine, evidence| {
                    calls += 1;
                    assert_eq!(
                        engine.vit_scores.len(),
                        1,
                        "non-Live still materializes before qualification"
                    );
                    Ok(materialize_synthetic_pair(evidence))
                })
                .unwrap();
            let actual = engine
                .finish_pair_authentication(
                    &paired_enrollment(),
                    AuthenticationPurpose::Verify,
                    None,
                    Ok(prepared),
                    None,
                    &(),
                )
                .unwrap();
            let eager = materialize_synthetic_pair(make(engine));
            let expected = engine
                .authenticate_assessment(
                    &paired_enrollment(),
                    AuthenticationPurpose::Verify,
                    None,
                    eager,
                    &(),
                )
                .unwrap();
            assert_eq!(calls, 1);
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
                )
            );
        }
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_dark_routes_keep_eager_identity_and_existing_gate_order() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for (lit, ir_failure, ir_matches, tagged) in [
        (false, false, true, true),
        (true, false, true, true),
        (false, true, true, true),
        (false, false, false, true),
        (false, false, true, false),
        (false, true, true, false),
    ] {
        engine.vit_scores.clear();
        let mut sample = visible_pair_sample(engine, 0, 0.2, true);
        sample.identity.0 = None;
        sample.assessment.signals.rgb_face = None;
        sample.assessment.verdict = Verdict::Uncertain;
        sample.assessment.rgb_pad = PadEvidence::NotApplicable;
        sample.assessment.rgb_frame_mean = if lit {
            irlume_camera::CONCLUSIVE_SCENE_BRIGHTNESS
        } else {
            10.0
        };
        if ir_failure {
            sample.assessment.ir_pad = PadEvidence::InferenceFailed;
        }
        if !ir_matches {
            sample.identity.1.as_mut().unwrap().data[1] = 1;
        }
        let mut calls = 0;
        let prepared = engine
            .prepare_pair_authentication_with(sample, |_, evidence| {
                calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            })
            .unwrap();
        let mut enrollment = paired_enrollment();
        if !tagged {
            enrollment.profiles[0].scans[0].ir_space = None;
        }
        let out = engine
            .finish_pair_authentication(
                &enrollment,
                AuthenticationPurpose::Verify,
                None,
                Ok(prepared),
                None,
                &(),
            )
            .unwrap();
        assert_eq!(calls, 1, "dark identity must remain eager");
        assert_eq!(
            out.granted,
            !lit && !ir_failure && ir_matches && tagged,
            "{out:?}"
        );
        if !tagged {
            assert_eq!(
                out.kind,
                OutcomeKind::OtherDeny,
                "template compatibility precedes dark PAD"
            );
        }
        if lit {
            assert_eq!(out.kind, OutcomeKind::Uncertain);
        }
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_ready_preserves_sequential_identity_restriction() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for sequential in [false, true] {
        engine.vit_scores = vec![0.2; 4];
        let mut sample = visible_pair_sample(engine, 4, 0.2, sequential);
        sample.identity.1.as_mut().unwrap().data[1] = 1;
        let prepared = engine
            .prepare_pair_authentication_with(sample, |_, evidence| {
                assert_eq!(evidence.assessment.sequential_pair, sequential);
                Ok(materialize_synthetic_pair(evidence))
            })
            .unwrap();
        let out = engine
            .finish_pair_authentication(
                &paired_enrollment(),
                AuthenticationPurpose::Verify,
                None,
                Ok(prepared),
                None,
                &(),
            )
            .unwrap();
        assert_eq!(out.granted, !sequential);
        if sequential {
            assert_eq!(out.kind, OutcomeKind::BelowThreshold);
            assert!(!presence_retryable(&out));
        }
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_checks_cancellation_and_deadline_around_identity() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    for cancel in [false, true] {
        for before in [false, true] {
            engine.vit_scores = vec![0.2; 4];
            let sample = visible_pair_sample(engine, 4, 0.2, false);
            let cancelled = Arc::new(AtomicBool::new(cancel && before));
            let signal = cancelled.clone();
            engine.set_request_cancel_signal(Arc::new(move || signal.load(Ordering::SeqCst)));
            engine.authentication_deadline = (!cancel && before).then(std::time::Instant::now);
            let mut calls = 0;
            let prepared = engine
                .prepare_pair_authentication_with(sample, |engine, evidence| {
                    calls += 1;
                    if cancel {
                        cancelled.store(true, Ordering::SeqCst);
                    } else {
                        engine.authentication_deadline = Some(std::time::Instant::now());
                    }
                    Ok(materialize_synthetic_pair(evidence))
                })
                .map_err(CapturePathError::from);
            let mut fallback = false;
            let out = engine.finish_pair_authentication(
                &paired_enrollment(),
                AuthenticationPurpose::Verify,
                None,
                prepared,
                Some(&mut fallback),
                &(),
            );
            engine.request_cancelled = None;
            engine.authentication_deadline = None;
            assert_eq!(calls, usize::from(!before));
            assert!(!fallback);
            assert!(engine.vit_scores.is_empty());
            assert!(if cancel {
                matches!(out, Err(irlume_common::Error::Preempted(_)))
            } else {
                matches!(out, Err(irlume_common::Error::DeadlineExpired))
            });
        }
    }
}

#[test]
fn managed_preparation_required_identity_errors_clear_votes_without_capture_fallback() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    engine.vit_scores = vec![0.2; 4];
    let sample = visible_pair_sample(engine, 4, 0.2, false);
    let mut materialized = 0;
    let prepared = engine
        .prepare_pair_authentication_with(sample, |_, _| {
            materialized += 1;
            Err(irlume_common::Error::Protocol(
                "synthetic identity failure".into(),
            ))
        })
        .map_err(CapturePathError::from);
    let mut fallback = false;
    let result = engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        None,
        prepared,
        Some(&mut fallback),
        &(),
    );
    assert_eq!(materialized, 1);
    assert!(matches!(result, Err(irlume_common::Error::Protocol(_))));
    assert!(!fallback && engine.vit_scores.is_empty());
    engine.vit_scores = vec![0.2; 4];
    let result = engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        None,
        Err(CapturePathError::ConcurrentPair(
            irlume_common::Error::Hardware("synthetic capture failure".into()),
        )),
        Some(&mut fallback),
        &(),
    );
    assert!(matches!(result, Err(irlume_common::Error::Hardware(_))));
    assert!(fallback && engine.vit_scores.is_empty());
}

#[test]
fn held_pair_failures_reach_the_pair_owner_with_the_side_error_payload() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    engine.vit_scores = vec![0.2; 4];
    let evidence = irlume_common::CameraStreamRateEvidence {
        role: "rgb".into(),
        requested_num: 1,
        requested_den: 30,
        accepted_num: 1,
        accepted_den: 15,
        floor_num: 15,
        floor_den: 1,
        tolerance_percent: 98,
        window_count: 30,
        window_span_us: 2_000_000,
        delivered_num: 10,
        delivered_den: 1,
        meets_floor: false,
        sequence_gap: 1,
        cumulative_drops: 2,
        clock: "monotonic".into(),
        source: "end_of_frame".into(),
        latest_timestamp_us: 42,
        stream_epoch: 3,
        fourcc: None,
        width: None,
        height: None,
        parked_startup_buffers: None,
        startup_ms: None,
        ae_warmup_frames: None,
        ae_warmup_ms: None,
    };
    let mut held_pair_failed = false;
    let result = engine.finish_pair_authentication(
        &paired_enrollment(),
        AuthenticationPurpose::Verify,
        None,
        Err(CapturePathError::ConcurrentPair(
            irlume_common::Error::DeliveredRate(Box::new(evidence.clone())),
        )),
        Some(&mut held_pair_failed),
        &(),
    );
    assert!(
        held_pair_failed,
        "the pair owner must learn the pair failed"
    );
    assert!(
        engine.vit_scores.is_empty(),
        "a failed pair clears the votes"
    );
    match result {
        Err(irlume_common::Error::DeliveredRate(got)) => {
            assert_eq!(*got, evidence, "the typed payload must survive unchanged");
        }
        Err(other) => panic!("the side error's class and payload must survive: {other}"),
        Ok(_) => panic!("a failed pair cannot grant"),
    }
}

#[test]
fn a_held_pair_fault_fails_over_and_the_sequential_fallback_grants_inside_the_15s_window() {
    use std::{cell::Cell, time::Duration};
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();
    // The unattended fixture half of the #1033 acceptance: a held pair that
    // faults on one side fails over at once with that side's own error, and
    // the sequential fallback still grants on a face inside the ordinary
    // 15 s window.
    let window = AuthenticationWindow::new(15_000);
    let deadline = window.capture_deadline().unwrap();
    let clock = Cell::new(window.origin());
    let mut costliest = Duration::ZERO;
    let mut mode = unavailable_capture_mode_selection();
    mode.sequential = false;
    let (fault, held_pair_failed, _deferred) = engine.authentication_attempt_loop_with(
        deadline,
        15_000,
        &mut costliest,
        |engine| {
            let mut held_pair_failed = false;
            let out = engine.finish_pair_authentication(
                &paired_enrollment(),
                AuthenticationPurpose::Verify,
                Some("login"),
                Err(CapturePathError::ConcurrentPair(
                    irlume_common::Error::PrivacyShutter("shutter".into()),
                )),
                Some(&mut held_pair_failed),
                &(),
            );
            clock.set(clock.get() + Duration::from_millis(2_000));
            (out, held_pair_failed, None::<()>)
        },
        || clock.get(),
    );
    assert!(
        held_pair_failed,
        "the pair owner must learn the pair failed"
    );
    assert!(
        matches!(fault, Err(irlume_common::Error::PrivacyShutter(_))),
        "the failover carries the side's own error"
    );
    demote_after_concurrent_capture_failure(&mut mode);
    assert!(
        mode.is_sequential(),
        "the failover demotes this context before the sequential retry"
    );
    engine.vit_scores = vec![0.2; 4];
    let (granted, fallback, _deferred) = engine.authentication_attempt_loop_with(
        deadline,
        15_000,
        &mut costliest,
        |engine| {
            let sample = visible_pair_sample(engine, 4, 0.2, true);
            let prepared = engine
                .prepare_pair_authentication_with(sample, |_, evidence| {
                    Ok(materialize_synthetic_pair(evidence))
                })
                .map_err(CapturePathError::from);
            let out = engine.finish_pair_authentication(
                &paired_enrollment(),
                AuthenticationPurpose::Verify,
                Some("login"),
                prepared,
                None,
                &(),
            );
            clock.set(clock.get() + Duration::from_millis(2_000));
            (out, false, None::<()>)
        },
        || clock.get(),
    );
    assert!(
        !fallback,
        "a granted fallback attempt needs no further retry"
    );
    assert_eq!(granted.unwrap().kind, OutcomeKind::Granted);
    assert!(
        clock.get() < deadline,
        "the grant must land inside the 15 s window"
    );
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_admission_and_refusal_follow_stream_owner_release() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for ready in [false, true] {
        engine.vit_scores = vec![0.2; if ready { 4 } else { 0 }];
        let sample = visible_pair_sample(engine, 4, 0.2, false);
        let sink = RecordingSink::default();
        let prepared = with_owned_pair(
            (DropStream(&sink, "rgb"), DropStream(&sink, "ir")),
            &sink,
            |_, _| {
                engine
                    .prepare_pair_authentication_with(sample, |_, evidence| {
                        assert!(ready);
                        assert!(
                            sink.0.lock().unwrap().is_empty(),
                            "materialization still owns streams"
                        );
                        Ok(materialize_synthetic_pair(evidence))
                    })
                    .map_err(CapturePathError::from)
            },
        );
        assert_pair_released(&sink);
        let outcome = engine
            .finish_pair_authentication(
                &paired_enrollment(),
                AuthenticationPurpose::Verify,
                None,
                prepared,
                None,
                &sink,
            )
            .unwrap();
        assert_eq!(outcome.granted, ready);
        let records = sink.0.lock().unwrap();
        assert!(
            matches!(records[3], Recorded::Trace(TraceEventKind::Decision { .. })) && ready
                || matches!(
                    records[3],
                    Recorded::Trace(TraceEventKind::AuthenticationRefusal {
                        reason: TraceRefusalReason::RgbPadPending
                    })
                ) && !ready
        );
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn managed_preparation_retry_loop_reaches_identity_once_and_stops_after_a_match_decision() {
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    for (phase3_val, spoof_attempts) in [(None, 3u8), (Some("0"), 5u8)] {
        let _phase3 = Phase3PadEnvGuard::set(phase3_val);
        for (score, matches, expected) in [
            (0.2, true, OutcomeKind::Granted),
            (0.2, false, OutcomeKind::BelowThreshold),
            (0.99, true, OutcomeKind::Spoof),
        ] {
            engine.vit_scores.clear();
            let started = Instant::now();
            let clock = Cell::new(started);
            let attempts = Cell::new(0);
            let identities = Cell::new(0);
            let mut costliest = Duration::ZERO;
            let (result, fallback, _deferred) = engine.authentication_attempt_loop_with(
                started + Duration::from_secs(15),
                15_000,
                &mut costliest,
                |engine| {
                    let sample_id = attempts.get();
                    assert!(sample_id < 5, "completed admission must not retry");
                    attempts.set(sample_id + 1);
                    let mut sample = visible_pair_sample(engine, sample_id, score, false);
                    if !matches {
                        sample.identity.0.as_mut().unwrap().data[1] = 1;
                        sample.identity.1.as_mut().unwrap().data[1] = 1;
                    }
                    let prepared = engine
                        .prepare_pair_authentication_with(sample, |_, evidence| {
                            identities.set(identities.get() + 1);
                            Ok(materialize_synthetic_pair(evidence))
                        })
                        .map_err(CapturePathError::from);
                    let out = engine.finish_pair_authentication(
                        &paired_enrollment(),
                        AuthenticationPurpose::Verify,
                        Some("login"),
                        prepared,
                        None,
                        &(),
                    );
                    clock.set(clock.get() + Duration::from_millis(1000));
                    (out, false, None::<()>)
                },
                || clock.get(),
            );
            assert!(!fallback);
            assert_eq!(result.unwrap().kind, expected);
            let expected_attempts = if expected == OutcomeKind::Spoof {
                spoof_attempts
            } else {
                5
            };
            assert_eq!(
                attempts.get(),
                expected_attempts,
                "phase3={phase3_val:?} expected={expected:?}"
            );
            // The terminal Spoof remains deliberately eager outside the Live-only optimization.
            assert_eq!(identities.get(), 1);
            assert_eq!(costliest, Duration::from_millis(1000));
        }
    }
    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

#[test]
fn speculative_embedder_and_adapter_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<irlume_vision::Embedder>();
    assert_send::<irlume_vision::Adapter>();
}

#[test]
fn vote4_eligibility_enforces_exact_vote4_own_pad_tight_pair_and_calibrated_ir_floor() {
    let base = || {
        let (_, mut a) = pad_matching_fixture(0.20, false);
        a.verdict = Verdict::Live;
        a.sequential_pair = false;
        a.split_pair = false;
        a.ir_pad = PadEvidence::Score(0.10);
        a.ir_center_edge_ratio = 1.25;
        a
    };

    let ok = base();
    assert!(managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &ok,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));
    assert!(managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &ok,
        PadEvidence::Score(0.20),
        None,
        true,
        true,
    ));

    // Wrong vote count (Votes 1, 2, 3, 5).
    for count in [0, 1, 2, 3, VIT_PAD_VOTE_N] {
        assert!(
            !managed_pad::vote4_eligible_for_speculative(
                count,
                &ok,
                PadEvidence::Score(0.20),
                Some(1.10),
                true,
                true,
            ),
            "count {count} must not stash"
        );
    }

    // Vote-4 own rgb_pad >= VIT_PAD_THRESHOLD, non-finite, or non-Score must NEVER stash
    // (blocks single-frame Vote-4 spoof hiding behind 5-frame median).
    for bad_rgb_pad in [
        PadEvidence::Score(VIT_PAD_THRESHOLD),
        PadEvidence::Score(0.95),
        PadEvidence::Score(f32::NAN),
        PadEvidence::Pending,
        PadEvidence::Unavailable,
        PadEvidence::InferenceFailed,
    ] {
        assert!(!managed_pad::vote4_eligible_for_speculative(
            VIT_PAD_VOTE_N - 1,
            &ok,
            bad_rgb_pad,
            Some(1.10),
            true,
            true,
        ));
    }

    // Bad ir_pad must not stash.
    for bad_ir_pad in [
        PadEvidence::Score(IR_PAD_THRESHOLD),
        PadEvidence::Score(f32::NAN),
        PadEvidence::Pending,
        PadEvidence::Unavailable,
        PadEvidence::InferenceFailed,
        PadEvidence::NotApplicable,
    ] {
        let mut a = base();
        a.ir_pad = bad_ir_pad;
        assert!(!managed_pad::vote4_eligible_for_speculative(
            VIT_PAD_VOTE_N - 1,
            &a,
            PadEvidence::Score(0.20),
            Some(1.10),
            true,
            true,
        ));
    }

    // Temporally skewed or split Vote 4 must not stash (ADR-0014).
    let mut seq = base();
    seq.sequential_pair = true;
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &seq,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));
    let mut split = base();
    split.split_pair = true;
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &split,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));

    // Below user calibrated ir_center_edge_ratio_floor (or NaN) must not stash.
    let mut flat = base();
    flat.ir_center_edge_ratio = 1.09;
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &flat,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));
    flat.ir_center_edge_ratio = f32::NAN;
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &flat,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));

    // Missing RGB or IR face or non-Live verdict must not stash.
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &ok,
        PadEvidence::Score(0.20),
        Some(1.10),
        false,
        true,
    ));
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &ok,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        false,
    ));
    let mut non_live = base();
    non_live.verdict = Verdict::Uncertain;
    assert!(!managed_pad::vote4_eligible_for_speculative(
        VIT_PAD_VOTE_N - 1,
        &non_live,
        PadEvidence::Score(0.20),
        Some(1.10),
        true,
        true,
    ));
}

#[test]
fn vote5_acceptance_enforces_live_tight_pair_and_rgb_ir_iou_floor() {
    let (_, mut live) = pad_matching_fixture(0.20, false);
    live.verdict = Verdict::Live;
    live.sequential_pair = false;
    live.split_pair = false;

    let box_a = [0.20, 0.20, 0.60, 0.60];
    let box_close = [0.22, 0.21, 0.62, 0.61];
    let box_far = [0.65, 0.65, 0.95, 0.95];

    assert!(managed_pad::vote5_accepts_speculative(
        &live, box_a, box_a, box_close, box_close
    ));
    assert!(!managed_pad::vote5_accepts_speculative(
        &live, box_a, box_a, box_far, box_close
    ));
    assert!(!managed_pad::vote5_accepts_speculative(
        &live, box_a, box_a, box_close, box_far
    ));

    let (_, mut skewed) = pad_matching_fixture(0.20, false);
    skewed.verdict = Verdict::Live;
    skewed.sequential_pair = true;
    skewed.split_pair = false;
    assert!(!managed_pad::vote5_accepts_speculative(
        &skewed, box_a, box_a, box_close, box_close
    ));

    let (_, mut spoof) = pad_matching_fixture(0.20, false);
    spoof.verdict = Verdict::Spoof;
    spoof.sequential_pair = false;
    spoof.split_pair = false;
    assert!(!managed_pad::vote5_accepts_speculative(
        &spoof, box_a, box_a, box_close, box_close
    ));

    let (_, mut split) = pad_matching_fixture(0.20, false);
    split.verdict = Verdict::Live;
    split.sequential_pair = false;
    split.split_pair = true;
    assert!(!managed_pad::vote5_accepts_speculative(
        &split, box_a, box_a, box_close, box_close
    ));

    // Exact IoU boundary (0.35), NaN, and degenerate/zero-area boxes.
    let unit = [0.0, 0.0, 1.0, 1.0];
    let exact_35 = [0.0, 0.0, 0.35, 1.0];
    let below_35 = [0.0, 0.0, 0.34, 1.0];
    assert!(managed_pad::vote5_accepts_speculative(
        &live, unit, unit, exact_35, exact_35
    ));
    assert!(!managed_pad::vote5_accepts_speculative(
        &live, unit, unit, below_35, exact_35
    ));
    assert_eq!(
        managed_pad::unit_bbox_iou(unit, [f32::NAN, 0.0, 1.0, 1.0]),
        0.0
    );
    assert_eq!(managed_pad::unit_bbox_iou(unit, [0.5, 0.5, 0.5, 0.8]), 0.0);
    assert_eq!(managed_pad::unit_bbox_iou(unit, [0.8, 0.8, 0.2, 0.2]), 0.0);
}

#[test]
fn speculative_active_check_aborts_on_cancel_and_deadline_only() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let cancelled = Arc::new(AtomicBool::new(false));
    let active = managed_pad::SpeculativeActiveCheck {
        request_cancelled: Some(Arc::new({
            let flag = Arc::clone(&cancelled);
            move || flag.load(Ordering::Relaxed)
        })),
        deadline: Some(Instant::now() + Duration::from_secs(30)),
    };
    assert!(active.check().is_ok());

    cancelled.store(true, Ordering::Relaxed);
    assert!(matches!(
        active.check(),
        Err(irlume_common::Error::Preempted(_))
    ));

    let expired = managed_pad::SpeculativeActiveCheck {
        request_cancelled: None,
        deadline: Some(Instant::now() - Duration::from_millis(1)),
    };
    assert!(matches!(
        expired.check(),
        Err(irlume_common::Error::DeadlineExpired)
    ));
}

#[test]
fn managed_speculative_consumes_on_live_vote5_and_falls_back_or_discards_fail_closed() {
    let _guard = env_guard();
    let mut state = shared();
    let engine = &mut state.engine;
    let previous_ir = engine.ir_available;
    engine.ir_available = true;
    engine.vit_scores.clear();

    // Build 4 pending Live samples; Vote 4 must stash a SpeculativeIdentityCandidate.
    let mut stashed: Option<managed_pad::SpeculativeIdentityCandidate> = None;
    let mut fallback_calls = 0usize;
    for idx in 0..4 {
        let mut sample = visible_pair_sample(engine, idx, 0.20, false);
        sample.assessment.sequential_pair = false;
        sample.assessment.split_pair = false;
        sample.assessment.ir_center_edge_ratio = 1.30;
        let sink = RecordingSink::default();
        let prepared = engine
            .prepare_pair_authentication_with_speculative(
                sample,
                Some(1.10),
                true,
                &mut stashed,
                None,
                &sink,
                |_, evidence| {
                    fallback_calls += 1;
                    Ok(materialize_synthetic_pair(evidence))
                },
            )
            .unwrap();
        assert!(matches!(
            prepared,
            PreparedPairAuthentication::Refused(Outcome {
                kind: OutcomeKind::RgbPadPending,
                ..
            })
        ));
        assert!(sink.traces().is_empty());
        if idx < 3 {
            assert!(stashed.is_none(), "Votes 1-3 must not stash");
        } else {
            assert!(stashed.is_some(), "Vote 4 must stash speculative candidate");
        }
    }
    assert_eq!(fallback_calls, 0);

    // Run real speculative identity pass on Vote 4's candidate and verify exact
    // bit-for-bit parity with Engine::materialize_pair_identity on the same Vote-4 sample.
    let v4_ref_sample = visible_pair_sample(engine, 3, 0.20, false);
    let v4_reference = engine
        .materialize_pair_identity(v4_ref_sample, &())
        .unwrap();
    let candidate = stashed.take().unwrap();
    let active = managed_pad::SpeculativeActiveCheck {
        request_cancelled: None,
        deadline: None,
    };
    let worker_sink = RecordingSink::default();
    let spec_result = managed_pad::run_speculative_pair_identity(
        &mut engine.emb,
        &mut engine.ir_adapter,
        candidate,
        &active,
        &worker_sink,
    );
    assert!(matches!(
        worker_sink.traces().as_slice(),
        [TraceEventKind::StageTiming {
            stage: TraceStage::SpeculativeIdentityInference,
            elapsed_us,
        }] if *elapsed_us == spec_result.elapsed_us
    ));
    let expected_embs = spec_result.outcome.as_ref().unwrap().clone();
    assert_eq!(
        expected_embs.0.map(f32::to_bits),
        v4_reference.embedding.unwrap().map(f32::to_bits),
        "speculative RGB embedding must be bit-identical to materialize_pair_identity"
    );
    assert_eq!(
        expected_embs
            .1
            .iter()
            .map(|v| v.to_bits())
            .collect::<Vec<_>>(),
        v4_reference
            .ir_embedding
            .unwrap()
            .iter()
            .map(|v| v.to_bits())
            .collect::<Vec<_>>(),
        "speculative IR embedding must be bit-identical to materialize_pair_identity"
    );

    // Vote 5 with matching bbox consumes speculative embedding without calling Vote-5 materialize
    // and emits SpeculativeIdentity(Consumed) without duplicating IdentityInference.
    let mut vote5 = visible_pair_sample(engine, 4, 0.20, false);
    vote5.assessment.sequential_pair = false;
    vote5.assessment.split_pair = false;
    vote5.assessment.ir_center_edge_ratio = 1.30;
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            vote5,
            Some(1.10),
            true,
            &mut stashed,
            Some(spec_result),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert_eq!(
        fallback_calls, 0,
        "Vote 5 must consume speculative embedding"
    );
    let PreparedPairAuthentication::Ready(assessment) = prepared else {
        panic!("expected Ready on Vote 5");
    };
    assert_eq!(assessment.embedding, Some(expected_embs.0));
    assert_eq!(assessment.ir_embedding, Some(expected_embs.1.clone()));
    assert!(assessment
        .rgb_pre_norm
        .is_some_and(|n| n.is_finite() && n > 0.0));
    assert!(assessment
        .ir_pre_norm
        .is_some_and(|n| n.is_finite() && n > 0.0));
    assert_eq!(
        assessment.rgb_pre_norm.map(f32::to_bits),
        v4_reference.rgb_pre_norm.map(f32::to_bits),
        "speculative rgb_pre_norm must be bit-identical to materialize_pair_identity"
    );
    assert_eq!(
        assessment.ir_pre_norm.map(f32::to_bits),
        v4_reference.ir_pre_norm.map(f32::to_bits),
        "speculative ir_pre_norm must be bit-identical to materialize_pair_identity"
    );
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Consumed,
        }]
    ));

    // Case B: Vote 5 face shift (IoU < 0.35) discards speculative result and falls back to Vote 5.
    engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
    let mut shifted_v5 = visible_pair_sample(engine, 4, 0.20, false);
    shifted_v5.assessment.sequential_pair = false;
    shifted_v5.assessment.split_pair = false;
    let far_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: [0.80, 0.80, 0.99, 0.99],
        ir_norm_bbox: [0.80, 0.80, 0.99, 0.99],
        outcome: Ok(expected_embs),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 123_456,
    };
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            shifted_v5,
            Some(1.10),
            true,
            &mut stashed,
            Some(far_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert_eq!(fallback_calls, 1, "shifted Vote 5 must fall back cleanly");
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    // Case C: Vote 5 Spoof discards speculative Err without masking Spoof precedence
    // and emits Discarded with no speculative IdentityInference trace.
    engine.vit_scores = vec![0.90, 0.90, 0.90, 0.90];
    let mut spoof_v5 = visible_pair_sample(engine, 4, 0.95, false);
    spoof_v5.assessment.verdict = Verdict::Spoof;
    let err_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        ir_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        outcome: Err(irlume_common::Error::Protocol(
            "stale vote4 align err".into(),
        )),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            spoof_v5,
            Some(1.10),
            true,
            &mut stashed,
            Some(err_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert!(matches!(
        prepared,
        PreparedPairAuthentication::Ready(a) if a.verdict == Verdict::Spoof
    ));
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    // Case D: speculative_enabled = false (IRLUME_SPECULATIVE_IDENTITY=0) never stashes at Vote 4.
    engine.vit_scores = vec![0.20, 0.20, 0.20];
    let mut v4_disabled = visible_pair_sample(engine, 3, 0.20, false);
    v4_disabled.assessment.sequential_pair = false;
    v4_disabled.assessment.split_pair = false;
    v4_disabled.assessment.ir_center_edge_ratio = 1.30;
    let mut stashed_disabled = None;
    let _ = engine
        .prepare_pair_authentication_with_speculative(
            v4_disabled,
            Some(1.10),
            false,
            &mut stashed_disabled,
            None,
            &(),
            |_, evidence| Ok(materialize_synthetic_pair(evidence)),
        )
        .unwrap();
    assert!(stashed_disabled.is_none());

    // Case E: PresenceRefused clears any stashed candidate and discards speculative Err.
    engine.vit_scores = vec![0.20, 0.20, 0.20];
    let mut v4_for_clear = visible_pair_sample(engine, 3, 0.20, false);
    v4_for_clear.assessment.sequential_pair = false;
    v4_for_clear.assessment.split_pair = false;
    v4_for_clear.assessment.ir_center_edge_ratio = 1.30;
    let mut stashed_for_clear = None;
    let _ = engine
        .prepare_pair_authentication_with_speculative(
            v4_for_clear,
            Some(1.10),
            true,
            &mut stashed_for_clear,
            None,
            &(),
            |_, evidence| Ok(materialize_synthetic_pair(evidence)),
        )
        .unwrap();
    assert!(stashed_for_clear.is_some());
    let mut presence_v5 = visible_pair_sample(engine, 4, 0.20, false);
    presence_v5.assessment.verdict = Verdict::Uncertain;
    presence_v5.assessment.deny_cause = irlume_liveness::DenyCause::Other;
    let presence_err_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        ir_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        outcome: Err(irlume_common::Error::Protocol(
            "stale speculative err on presence retry".into(),
        )),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            presence_v5,
            Some(1.10),
            true,
            &mut stashed_for_clear,
            Some(presence_err_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert!(matches!(
        prepared,
        PreparedPairAuthentication::PresenceRefused {
            kind: OutcomeKind::Uncertain,
            ..
        }
    ));
    assert!(
        stashed_for_clear.is_none(),
        "PresenceRefused must clear any stashed candidate"
    );
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    // Case F: Dark-IR (!has_rgb && has_ir) discards speculative Err and keeps eager path.
    engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
    let mut dark_v5 = visible_pair_sample(engine, 4, 0.20, false);
    dark_v5.identity.0 = None;
    let dark_err_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        ir_norm_bbox: [0.0, 0.0, 1.0, 1.0],
        outcome: Err(irlume_common::Error::Protocol(
            "stale speculative err on dark ir".into(),
        )),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let calls_before = fallback_calls;
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            dark_v5,
            Some(1.10),
            true,
            &mut stashed,
            Some(dark_err_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert_eq!(fallback_calls, calls_before + 1);
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    // Case G: Live Vote 5 with speculative non-cancel Err falls back cleanly to Vote-5 materialize,
    // while Preempted propagates immediately, and sequential_pair == true discards speculative Ok.
    let v5_norm_box = {
        let probe = visible_pair_sample(engine, 4, 0.20, false);
        (
            managed_pad::normalized_identity_bbox(probe.identity.0.as_ref().unwrap()).unwrap(),
            managed_pad::normalized_identity_bbox(probe.identity.1.as_ref().unwrap()).unwrap(),
        )
    };
    engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
    let mut live_err_v5 = visible_pair_sample(engine, 4, 0.20, false);
    live_err_v5.assessment.sequential_pair = false;
    live_err_v5.assessment.split_pair = false;
    let live_err_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: v5_norm_box.0,
        ir_norm_bbox: v5_norm_box.1,
        outcome: Err(irlume_common::Error::Protocol("vote4 embed failed".into())),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let calls_before = fallback_calls;
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            live_err_v5,
            Some(1.10),
            true,
            &mut stashed,
            Some(live_err_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert_eq!(fallback_calls, calls_before + 1);
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
    let mut live_cancel_v5 = visible_pair_sample(engine, 4, 0.20, false);
    live_cancel_v5.assessment.sequential_pair = false;
    live_cancel_v5.assessment.split_pair = false;
    let cancel_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: v5_norm_box.0,
        ir_norm_bbox: v5_norm_box.1,
        outcome: Err(irlume_common::Error::Preempted("cancelled".into())),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let cancel_result = engine.prepare_pair_authentication_with_speculative(
        live_cancel_v5,
        Some(1.10),
        true,
        &mut stashed,
        Some(cancel_spec),
        &(),
        |_, evidence| Ok(materialize_synthetic_pair(evidence)),
    );
    assert!(matches!(
        cancel_result,
        Err(irlume_common::Error::Preempted(_))
    ));

    engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
    let mut seq_v5 = visible_pair_sample(engine, 4, 0.20, false);
    seq_v5.assessment.sequential_pair = true;
    seq_v5.assessment.split_pair = false;
    let ok_spec = managed_pad::SpeculativeIdentityResult {
        rgb_norm_bbox: v5_norm_box.0,
        ir_norm_bbox: v5_norm_box.1,
        outcome: Ok(([0.0; 512], vec![0.0; 512])),
        rgb_pre_norm: None,
        ir_pre_norm: None,
        elapsed_us: 10,
    };
    let calls_before = fallback_calls;
    let sink = RecordingSink::default();
    let prepared = engine
        .prepare_pair_authentication_with_speculative(
            seq_v5,
            Some(1.10),
            true,
            &mut stashed,
            Some(ok_spec),
            &sink,
            |_, evidence| {
                fallback_calls += 1;
                Ok(materialize_synthetic_pair(evidence))
            },
        )
        .unwrap();
    assert_eq!(
        fallback_calls,
        calls_before + 1,
        "sequential Vote 5 must discard speculative Ok and materialize Vote 5"
    );
    assert!(matches!(prepared, PreparedPairAuthentication::Ready(_)));
    assert!(matches!(
        sink.traces().as_slice(),
        [TraceEventKind::SpeculativeIdentity {
            outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
        }]
    ));

    // Case I (DIAG-BUG-008): delayed Vote-5 consumption must NOT shift Vote-4
    // worker inference timing to consumption time, for both accepted and
    // discarded work.
    {
        use irlume_common::diagnostics::{DiagnosticSink, SpeculativeIdentityOutcome};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;

        struct ClockedSink {
            clock_us: AtomicU64,
            events: Mutex<Vec<(u64, TraceEventKind)>>,
        }
        impl DiagnosticSink for ClockedSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                let ts = self.clock_us.load(Ordering::SeqCst);
                self.events.lock().unwrap().push((ts, kind));
            }
        }

        let make_candidate = |eng: &mut Engine| -> managed_pad::SpeculativeIdentityCandidate {
            eng.vit_scores = vec![0.20, 0.20, 0.20];
            let mut v4 = visible_pair_sample(eng, 3, 0.20, false);
            v4.assessment.sequential_pair = false;
            v4.assessment.split_pair = false;
            v4.assessment.ir_center_edge_ratio = 1.30;
            let mut stash = None;
            let _ = eng
                .prepare_pair_authentication_with_speculative(
                    v4,
                    Some(1.10),
                    true,
                    &mut stash,
                    None,
                    &(),
                    |_, ev| Ok(materialize_synthetic_pair(ev)),
                )
                .unwrap();
            stash.expect("Vote 4 must stash candidate")
        };

        // Accepted delayed consumption: worker finishes at t=30_000us, Vote-5
        // processing delays until t=70_000us before consuming.
        let sink = ClockedSink {
            clock_us: AtomicU64::new(30_000),
            events: Mutex::new(Vec::new()),
        };
        let candidate = make_candidate(engine);
        let spec_ok = managed_pad::run_speculative_pair_identity(
            &mut engine.emb,
            &mut engine.ir_adapter,
            candidate,
            &active,
            &sink,
        );
        // Simulate Vote-5 capture/detect/liveness running between t=30ms and t=70ms.
        sink.clock_us.store(70_000, Ordering::SeqCst);
        engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
        let mut v5_accept = visible_pair_sample(engine, 4, 0.20, false);
        v5_accept.assessment.sequential_pair = false;
        v5_accept.assessment.split_pair = false;
        v5_accept.assessment.ir_center_edge_ratio = 1.30;
        let mut stash = None;
        let _ = engine
            .prepare_pair_authentication_with_speculative(
                v5_accept,
                Some(1.10),
                true,
                &mut stash,
                Some(spec_ok),
                &sink,
                |_, _| panic!("accepted speculative work must not invoke Vote-5 materialize"),
            )
            .unwrap();
        let accepted_events = sink.events.lock().unwrap().clone();
        assert_eq!(accepted_events.len(), 2, "{accepted_events:?}");
        assert!(
            matches!(
                accepted_events[0],
                (
                    30_000,
                    TraceEventKind::StageTiming {
                        stage: TraceStage::SpeculativeIdentityInference,
                        ..
                    }
                )
            ),
            "worker timing must be stamped at worker completion (30_000us), not consumption (70_000us): {accepted_events:?}"
        );
        assert_eq!(
            accepted_events[1],
            (
                70_000,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                }
            )
        );
        assert!(
            !accepted_events.iter().any(|(_, ev)| matches!(
                ev,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IdentityInference,
                    ..
                }
            )),
            "accepted speculative path must not emit a duplicate IdentityInference: {accepted_events:?}"
        );

        // Discarded delayed consumption: worker finishes at t=30_000us, Vote 5
        // shifts face at t=70_000us, discards speculative work, and runs real
        // Vote-5 materialization at t=90_000us.
        let sink = ClockedSink {
            clock_us: AtomicU64::new(30_000),
            events: Mutex::new(Vec::new()),
        };
        let candidate = make_candidate(engine);
        let mut spec_shift = managed_pad::run_speculative_pair_identity(
            &mut engine.emb,
            &mut engine.ir_adapter,
            candidate,
            &active,
            &sink,
        );
        spec_shift.rgb_norm_bbox = [0.80, 0.80, 0.99, 0.99];
        spec_shift.ir_norm_bbox = [0.80, 0.80, 0.99, 0.99];
        sink.clock_us.store(70_000, Ordering::SeqCst);
        engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
        let mut v5_shift = visible_pair_sample(engine, 4, 0.20, false);
        v5_shift.assessment.sequential_pair = false;
        v5_shift.assessment.split_pair = false;
        let _ = engine
            .prepare_pair_authentication_with_speculative(
                v5_shift,
                Some(1.10),
                true,
                &mut stash,
                Some(spec_shift),
                &sink,
                |_, ev| {
                    sink.clock_us.store(90_000, Ordering::SeqCst);
                    sink.emit_trace(TraceEventKind::StageTiming {
                        stage: TraceStage::IdentityInference,
                        elapsed_us: 20_000,
                    });
                    Ok(materialize_synthetic_pair(ev))
                },
            )
            .unwrap();
        let discarded_events = sink.events.lock().unwrap().clone();
        assert_eq!(discarded_events.len(), 3, "{discarded_events:?}");
        assert!(matches!(
            discarded_events[0],
            (
                30_000,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    ..
                }
            )
        ));
        assert_eq!(
            discarded_events[1],
            (
                70_000,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Discarded,
                }
            )
        );
        assert_eq!(
            discarded_events[2],
            (
                90_000,
                TraceEventKind::StageTiming {
                    stage: TraceStage::IdentityInference,
                    elapsed_us: 20_000,
                }
            )
        );

        // Early exit after worker completion (before prepare_pair_authentication_with_speculative):
        // SpeculativeResultGuard must still pair SpeculativeIdentityInference with Discarded.
        let sink = ClockedSink {
            clock_us: AtomicU64::new(30_000),
            events: Mutex::new(Vec::new()),
        };
        let early_exit_result: Result<(), &'static str> = {
            let candidate = make_candidate(engine);
            let spec_early = managed_pad::run_speculative_pair_identity(
                &mut engine.emb,
                &mut engine.ir_adapter,
                candidate,
                &active,
                &sink,
            );
            let _guard = managed_pad::SpeculativeResultGuard::new(Some(spec_early), &sink);
            sink.clock_us.store(55_000, Ordering::SeqCst);
            Err("cancelled before vote 5 preparation")
        };
        assert!(early_exit_result.is_err());
        let early_events = sink.events.lock().unwrap().clone();
        assert_eq!(early_events.len(), 2, "{early_events:?}");
        assert!(matches!(
            early_events[0],
            (
                30_000,
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    ..
                }
            )
        ));
        assert_eq!(
            early_events[1],
            (
                55_000,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Discarded,
                }
            )
        );

        // Handing off via SpeculativeResultGuard::take must NOT double-emit on drop.
        let sink = ClockedSink {
            clock_us: AtomicU64::new(30_000),
            events: Mutex::new(Vec::new()),
        };
        let candidate = make_candidate(engine);
        let spec_taken = managed_pad::run_speculative_pair_identity(
            &mut engine.emb,
            &mut engine.ir_adapter,
            candidate,
            &active,
            &sink,
        );
        let mut guard = managed_pad::SpeculativeResultGuard::new(Some(spec_taken), &sink);
        sink.clock_us.store(70_000, Ordering::SeqCst);
        engine.vit_scores = vec![0.20, 0.20, 0.20, 0.20];
        let mut v5_taken = visible_pair_sample(engine, 4, 0.20, false);
        v5_taken.assessment.sequential_pair = false;
        v5_taken.assessment.split_pair = false;
        let _ = engine
            .prepare_pair_authentication_with_speculative(
                v5_taken,
                Some(1.10),
                true,
                &mut stash,
                guard.take(),
                &sink,
                |_, _| panic!("must reuse taken speculative identity"),
            )
            .unwrap();
        drop(guard);
        let taken_events = sink.events.lock().unwrap().clone();
        assert_eq!(
            taken_events.len(),
            2,
            "dropping a taken guard must not emit an extra Discarded event: {taken_events:?}"
        );
        assert_eq!(
            taken_events[1],
            (
                70_000,
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Consumed,
                }
            )
        );
    }

    // Case H: IRLUME_SPECULATIVE_IDENTITY rollback valve parsing.
    {
        let prev = std::env::var_os("IRLUME_SPECULATIVE_IDENTITY");
        std::env::remove_var("IRLUME_SPECULATIVE_IDENTITY");
        assert!(managed_pad::speculative_identity_enabled());
        std::env::set_var("IRLUME_SPECULATIVE_IDENTITY", "1");
        assert!(managed_pad::speculative_identity_enabled());
        std::env::set_var("IRLUME_SPECULATIVE_IDENTITY", "0");
        assert!(!managed_pad::speculative_identity_enabled());
        std::env::set_var("IRLUME_SPECULATIVE_IDENTITY", " 0 ");
        assert!(!managed_pad::speculative_identity_enabled());
        match prev {
            Some(v) => std::env::set_var("IRLUME_SPECULATIVE_IDENTITY", v),
            None => std::env::remove_var("IRLUME_SPECULATIVE_IDENTITY"),
        }
    }

    engine.ir_available = previous_ir;
    engine.vit_scores.clear();
}

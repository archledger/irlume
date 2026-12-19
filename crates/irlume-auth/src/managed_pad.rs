// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! One concurrent capture transaction for incomplete ordinary RGB PAD evidence.
//! Processing stays inside active queue servicing; admission follows owner Drop.

use super::*;
use std::time::Instant;

/// Only the ordinary, qualified five-sample verification can renew IR.
pub(super) fn renewable(
    mode: &CaptureModeSelection,
    purpose: AuthenticationPurpose,
    service: Option<&str>,
    complete_vote: bool,
    result: &irlume_common::Result<Outcome>,
) -> bool {
    use irlume_common::pam_service::{classify, ServiceKind};
    purpose == AuthenticationPurpose::Verify
        && (service.is_none()
            || matches!(
                service.and_then(classify),
                Some(ServiceKind::Greeter | ServiceKind::ScreenUnlock)
            ))
        && mode.source == STORED_CAPTURE_MODE_SOURCE
        && mode.qualification_state
            == irlume_common::diagnostics::QualificationState::QualifiedConcurrent
        && !mode.is_sequential()
        && complete_vote
        && result
            .as_ref()
            .is_ok_and(|out| out.granted && out.live && out.kind == OutcomeKind::Granted)
}

pub(super) fn eligible(
    mode: &CaptureModeSelection,
    has_ir: bool,
    has_rgb_pad: bool,
    has_ir_pad: bool,
    window: u64,
    purpose: AuthenticationPurpose,
    service: Option<&str>,
) -> bool {
    mode.runtime_contract.is_some()
        && eligible_configuration(
            mode,
            has_ir,
            has_rgb_pad,
            has_ir_pad,
            window,
            purpose,
            service,
            irlume_common::config::privileged_grouped_pad_evidence_enabled(),
        )
}

// The owner's setting is read by the caller, as for the grouped collector, so
// this stays a pure policy decision testable without a config file.
#[expect(
    clippy::too_many_arguments,
    reason = "the privileged setting is read by the caller so this stays a pure \
              policy decision, testable without a config file on the test host"
)]
pub(super) fn eligible_configuration(
    mode: &CaptureModeSelection,
    has_ir: bool,
    has_rgb_pad: bool,
    has_ir_pad: bool,
    window: u64,
    purpose: AuthenticationPurpose,
    service: Option<&str>,
    privileged_opt_in: bool,
) -> bool {
    let service_kind = service.and_then(irlume_common::pam_service::classify);
    let local_session = matches!(
        service_kind,
        Some(
            irlume_common::pam_service::ServiceKind::Greeter
                | irlume_common::pam_service::ServiceKind::ScreenUnlock
        )
    );
    // `privileged_grouped_pad_evidence` (on by default) admits the privileged
    // prompts here as it does to the grouped collector (ADR-0020 amendment
    // 2026-09-26). Scope only: every sample, threshold and vote count below is
    // the lock screen's. Credential release stays with the local login and
    // lock services.
    let privileged = privileged_opt_in
        && matches!(
            service_kind,
            Some(
                irlume_common::pam_service::ServiceKind::Elevation
                    | irlume_common::pam_service::ServiceKind::AppConsent
            )
        );
    let in_scope = match purpose {
        AuthenticationPurpose::Verify => local_session || privileged || service_kind.is_none(),
        AuthenticationPurpose::CredentialRelease => local_session,
        AuthenticationPurpose::AppConsent => privileged,
    };
    let authority = mode.source == ENV_CAPTURE_MODE_SOURCE
        || (mode.source == STORED_CAPTURE_MODE_SOURCE
            && mode.qualification_state
                == irlume_common::diagnostics::QualificationState::QualifiedConcurrent);
    in_scope
        && authority
        && !mode.is_sequential()
        && !mode.operation_demoted.get()
        && has_ir
        && has_rgb_pad
        && has_ir_pad
        && window >= GRACE_WINDOW_MS
}

/// Votes belong to this transaction, including callback side effects that a
/// failed tail dequeue subsequently invalidates. Never retain them on unwind.
struct CollectionState<'a> {
    engine: &'a mut Engine,
    retain_facts: bool,
}

impl<'a> CollectionState<'a> {
    fn new(engine: &'a mut Engine) -> Self {
        engine.vit_scores.clear();
        engine.last_attempt_facts = AttemptFacts::default();
        engine.last_sample_brightness = None;
        Self {
            engine,
            retain_facts: false,
        }
    }
}

impl Drop for CollectionState<'_> {
    fn drop(&mut self) {
        self.engine.vit_scores.clear();
        self.engine.last_sample_brightness = None;
        if !self.retain_facts {
            self.engine.last_attempt_facts = AttemptFacts::default();
        }
    }
}

/// Underlying tracked delivery validates intentional drain gaps. This adds
/// distinctness of analyzed acquisition windows, not sequence adjacency.
#[derive(Default)]
pub(super) struct PairWindows {
    previous: Option<(irlume_camera::CaptureWindow, irlume_camera::CaptureWindow)>,
    samples: usize,
}

impl PairWindows {
    pub(super) fn advance(
        &mut self,
        rgb: irlume_camera::CaptureWindow,
        ir: irlume_camera::CaptureWindow,
    ) -> bool {
        let ordered = rgb.start <= rgb.end
            && ir.start <= ir.end
            && self.previous.is_none_or(|(previous_rgb, previous_ir)| {
                rgb.start > previous_rgb.end && ir.start > previous_ir.end
            });
        if ordered {
            self.previous = Some((rgb, ir));
            self.samples += 1;
        }
        ordered
    }

    /// Reset the accumulated vote count before starting a fresh 5-sample vote
    /// after an AE-oscillation retry while preserving `previous` so capture
    /// window monotonicity cannot regress across retries.
    pub(super) fn reset_vote_count_preserving_monotonicity(&mut self) {
        self.samples = 0;
    }

    pub(super) fn complete_vote(
        &self,
        prepared: &Result<PreparedPairAuthentication, CapturePathError>,
    ) -> bool {
        // A presence retry clears the vote but not the number of pairs (only
        // the single clean-start AE-oscillation retry resets `samples` when no
        // prior non-AE presence retry occurred). A dark grant can arrive on
        // pair five without ever completing it.
        self.samples == VIT_PAD_VOTE_N
            && matches!(prepared, Ok(PreparedPairAuthentication::Ready(a))
                if a.verdict == Verdict::Live && a.embedding.is_some()
                && matches!(a.rgb_pad, PadEvidence::Score(_)))
    }
}

fn transport_error(
    mode: &CaptureModeSelection,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    reason: RuntimeDegradation,
    error: irlume_common::Error,
) -> CapturePathError {
    if matches!(
        error,
        irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired
    ) {
        return CapturePathError::Other(error);
    }
    emit_capture_fallback(reason, diagnostics);
    if let Some(key) = mode.runtime_key.as_deref() {
        trip_runtime_capture_health(key, reason);
    }
    CapturePathError::ConcurrentPair(error)
}

/// One startup/rate boundary and one owned streaming scope per collection.
/// Dependencies are injectable so real owner and collector behavior can be
/// tested without opening cameras; a result cannot borrow either owner.
///
/// The second value says whether a streaming owner existed, whatever the
/// result: false only when arming itself failed.
///
/// On a collected result the owners are NOT released here: they come back as
/// the third value, a deferred release the caller drops after the decision
/// has been delivered (ADR-0027). On an error they are released here, as
/// before, because the request goes on to a fallback or an error reply and
/// nothing is waiting on the decision.
pub(super) fn with_managed_pair<'d, R, I, T>(
    arm: impl FnOnce() -> Result<(R, I), CapturePathError>,
    establish: impl FnOnce(&mut R, &mut I) -> Result<(), CapturePathError>,
    collect: impl FnOnce(&mut R, &mut I) -> Result<T, CapturePathError>,
    diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
) -> (
    Result<T, CapturePathError>,
    bool,
    Option<DeferredPairRelease<'d, R, I>>,
) {
    let armed = {
        let _timing = TraceStageTimer::new(
            diagnostics,
            irlume_common::diagnostics::TraceStage::StreamArm,
        );
        arm()
    };
    let pair = match armed {
        Ok(pair) => pair,
        Err(error) => return (Err(error), false, None),
    };
    let mut release = DeferredPairRelease {
        pair: Some(pair),
        diagnostics,
    };
    let result = {
        let (rgb, ir) = release
            .pair
            .as_mut()
            .expect("the deferred release holds the armed pair");
        (|| {
            {
                let _timing = TraceStageTimer::new(
                    diagnostics,
                    irlume_common::diagnostics::TraceStage::RateEstablishment,
                );
                establish(rgb, ir)?;
            }
            collect(rgb, ir)
        })()
    };
    if result.is_err() {
        drop(release);
        return (result, true, None);
    }
    (result, true, Some(release))
}

/// Report a capture at its own endpoint, before its caller waits for the peer
/// or drains the pair. Keep milliseconds for existing assessment metadata.
pub(super) fn capture_with_timing<T>(
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    stage: irlume_common::diagnostics::TraceStage,
    capture: impl FnOnce() -> T,
) -> (T, u128) {
    let started = Instant::now();
    let result = capture();
    let elapsed = started.elapsed();
    diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
        stage,
        elapsed_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
    });
    (result, elapsed.as_millis())
}

/// Defensive cap on consecutive presence retries inside one held concurrent
/// pair (ADR-0020 amendment 2026-12-12). Real requests are bounded by the
/// grace deadline and `costliest_sample`; this also guarantees termination
/// under synthetic frozen clocks in unit tests.
const MAX_HELD_PRESENCE_RETRIES: usize = 64;

/// Minimum normalized RGB and IR bounding-box IoU between Vote 4 and Vote 5
/// required to consume an overlapped Vote-4 speculative identity pass
/// (ADR-0020 amendment 2026-12-19, INV-5).
const SPECULATIVE_BBOX_IOU_MIN: f32 = 0.35;

/// Runtime rollback valve for Vote-4 -> Vote-5 overlapped speculative identity
/// inference (ADR-0020 amendment 2026-12-19, INV-8).
pub(super) fn speculative_identity_enabled() -> bool {
    !matches!(
        std::env::var("IRLUME_SPECULATIVE_IDENTITY"),
        Ok(value) if value.trim() == "0"
    )
}

/// Pure normalized bounding-box IoU in `[0.0, 1.0]`. Returns `0.0` on any
/// non-finite coordinate or degenerate box.
pub(super) fn unit_bbox_iou(a: [f32; 4], b: [f32; 4]) -> f32 {
    if a.iter().chain(b.iter()).any(|v| !v.is_finite()) {
        return 0.0;
    }
    let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
    let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
    if area_a <= 0.0 || area_b <= 0.0 {
        return 0.0;
    }
    let ix1 = a[0].max(b[0]);
    let iy1 = a[1].max(b[1]);
    let ix2 = a[2].min(b[2]);
    let iy2 = a[3].min(b[3]);
    let inter = (ix2 - ix1).max(0.0) * (iy2 - iy1).max(0.0);
    let union = area_a + area_b - inter;
    if union <= 0.0 || !union.is_finite() {
        0.0
    } else {
        inter / union
    }
}

pub(super) fn normalized_identity_bbox(image: &IdentityImage) -> Option<[f32; 4]> {
    if image.width == 0 || image.height == 0 {
        return None;
    }
    let w = image.width as f32;
    let h = image.height as f32;
    let b = image.face.bbox;
    let norm = [b[0] / w, b[1] / h, b[2] / w, b[3] / h];
    if norm.iter().any(|v| !v.is_finite()) || norm[2] <= norm[0] || norm[3] <= norm[1] {
        return None;
    }
    Some(norm)
}

/// Request-local Vote-4 identity inputs owned strictly by
/// [`Engine::managed_concurrent_attempt`] (never persisted on [`Engine`]).
pub(super) struct SpeculativeIdentityCandidate {
    pub(super) rgb_image: IdentityImage,
    pub(super) ir_image: IdentityImage,
    pub(super) rgb_norm_bbox: [f32; 4],
    pub(super) ir_norm_bbox: [f32; 4],
}

/// Result of running Vote 4's `glintr100` identity pass across Vote 5's
/// `capture_pair_with` V4L2 I/O wait.
pub(super) struct SpeculativeIdentityResult {
    pub(super) rgb_norm_bbox: [f32; 4],
    pub(super) ir_norm_bbox: [f32; 4],
    pub(super) outcome: irlume_common::Result<(irlume_vision::Embedding, Vec<f32>)>,
    pub(super) elapsed_us: u64,
}

/// Cancellation and deadline check mirrored onto the scoped speculative worker
/// (INV-7: matches `Engine::check_request_active()` verbatim; never aborts on
/// `stop_requested`).
pub(super) struct SpeculativeActiveCheck {
    pub(super) request_cancelled: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
    pub(super) deadline: Option<Instant>,
}

impl SpeculativeActiveCheck {
    pub(super) fn check(&self) -> irlume_common::Result<()> {
        if self
            .request_cancelled
            .as_ref()
            .is_some_and(|signal| signal())
        {
            return Err(irlume_common::Error::Preempted(
                "authentication cancelled".into(),
            ));
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(irlume_common::Error::DeadlineExpired);
        }
        Ok(())
    }
}

/// INV-2 predicate: Vote 4 may stash a speculative identity candidate ONLY when
/// it is the exact 4th vote, passed cross-spectrum liveness, tight pairing
/// (ADR-0014), both RGB and IR face presence, Vote 4's own `rgb_pad` score
/// strictly below [`VIT_PAD_THRESHOLD`], `ir_pad` strictly below
/// [`IR_PAD_THRESHOLD`], and the user's calibrated IR center/edge ratio floor.
pub(super) fn vote4_eligible_for_speculative(
    vit_scores_len: usize,
    assessment: &Assessment,
    raw_rgb_pad: PadEvidence,
    ir_cer_floor: Option<f32>,
    has_rgb: bool,
    has_ir: bool,
) -> bool {
    vit_scores_len == VIT_PAD_VOTE_N - 1
        && assessment.verdict == Verdict::Live
        && !assessment.sequential_posture()
        && has_rgb
        && has_ir
        && matches!(raw_rgb_pad, PadEvidence::Score(p) if p.is_finite() && p < VIT_PAD_THRESHOLD)
        && matches!(assessment.ir_pad, PadEvidence::Score(p) if p.is_finite() && p < IR_PAD_THRESHOLD)
        && ir_cer_floor.is_none_or(|floor| {
            assessment.ir_center_edge_ratio.is_finite() && assessment.ir_center_edge_ratio >= floor
        })
}

/// INV-5 predicate: Vote 5 may consume Vote 4's overlapped identity embeddings
/// ONLY when Vote 5 passed full liveness + 5-frame PAD admission as a tightly
/// paired Live frame with continuous RGB and IR face geometry (`IoU >= 0.35`).
pub(super) fn vote5_accepts_speculative(
    assessment: &Assessment,
    vote4_rgb: [f32; 4],
    vote4_ir: [f32; 4],
    vote5_rgb: [f32; 4],
    vote5_ir: [f32; 4],
) -> bool {
    assessment.verdict == Verdict::Live
        && !assessment.sequential_posture()
        && unit_bbox_iou(vote4_rgb, vote5_rgb) >= SPECULATIVE_BBOX_IOU_MIN
        && unit_bbox_iou(vote4_ir, vote5_ir) >= SPECULATIVE_BBOX_IOU_MIN
}

/// Execute Vote 4's paired ArcFace alignment, batched TTA embedding, and
/// optional IR adapter on disjoint borrows of `Engine::emb` and
/// `Engine::ir_adapter` during Vote 5's `capture_pair_with` V4L2 I/O wait.
pub(super) fn run_speculative_pair_identity(
    emb: &mut irlume_vision::Embedder,
    ir_adapter: &mut Option<irlume_vision::Adapter>,
    candidate: SpeculativeIdentityCandidate,
    active: &SpeculativeActiveCheck,
) -> SpeculativeIdentityResult {
    let started = Instant::now();
    let SpeculativeIdentityCandidate {
        rgb_image,
        ir_image,
        rgb_norm_bbox,
        ir_norm_bbox,
    } = candidate;
    let outcome = (|| {
        active.check()?;
        let rgb_view = align::RgbView {
            data: &rgb_image.data,
            width: rgb_image.width,
            height: rgb_image.height,
        };
        let rgb_chip = align::align_to_arcface(&rgb_view, &rgb_image.face.landmarks)?;
        active.check()?;
        let ir_view = align::RgbView {
            data: &ir_image.data,
            width: ir_image.width,
            height: ir_image.height,
        };
        let ir_chip = align::align_to_arcface(&ir_view, &ir_image.face.landmarks)?;
        active.check()?;
        let (rgb_emb, raw_ir) = emb.embed_pair_with_rgb_tta(&rgb_chip, &ir_chip)?;
        active.check()?;
        let ir_emb = match ir_adapter {
            Some(adapter) => adapter.apply(&raw_ir)?,
            None => raw_ir.to_vec(),
        };
        active.check()?;
        Ok((rgb_emb, ir_emb))
    })();
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    SpeculativeIdentityResult {
        rgb_norm_bbox,
        ir_norm_bbox,
        outcome,
        elapsed_us,
    }
}

fn recorded_pad_execution_failure(evidence: PadEvidence) -> bool {
    match evidence {
        PadEvidence::Unavailable | PadEvidence::InferenceFailed => true,
        PadEvidence::Score(p) => !p.is_finite(),
        PadEvidence::Pending | PadEvidence::NotApplicable => false,
    }
}

/// Shared predicate for pure presence-retryable non-Live refusals that can
/// never grant and carry no recorded PAD execution failure (ADR-0020
/// amendments 2026-12-12 and 2026-12-18).
///
/// Dark-IR candidates (`!has_rgb && has_ir`), Live assessments, non-NoIrFace
/// spoofs, `ExposureUnmeasurable`, and recorded PAD execution failures (including
/// non-finite scores) all return `None`.
pub(super) fn presence_retry_kind_for(
    assessment: &Assessment,
    has_rgb: bool,
    has_ir: bool,
) -> Option<OutcomeKind> {
    if assessment.verdict == Verdict::Live {
        return None;
    }
    if assessment.verdict == Verdict::Spoof
        && assessment.deny_cause != irlume_liveness::DenyCause::NoIrFace
    {
        return None;
    }
    // Dark-IR candidates can grant on the dark path (ADR-0016) and must reach
    // final admission immediately.
    if !has_rgb && has_ir {
        return None;
    }
    let kind = liveness_deny_kind(assessment.verdict, assessment.deny_cause);
    if !matches!(
        kind,
        OutcomeKind::NoFace | OutcomeKind::Uncertain | OutcomeKind::SpoofNoIrFace
    ) {
        return None;
    }
    // `authenticate_qualified_assessment_inner` only maps `SpoofNoIrFace` on
    // the visible RGB path; a faceless `(!has_rgb && !has_ir)` Spoof settles as
    // `NoFace` instead, so keep that defensive shape on the eager path.
    if kind == OutcomeKind::SpoofNoIrFace && !has_rgb {
        return None;
    }
    // Preserve ADR-0019 / ADR-0020 amendment 2026-11-17: a recorded PAD
    // execution failure stops retries immediately and retains eager identity
    // error precedence.
    if recorded_pad_execution_failure(assessment.rgb_pad)
        || recorded_pad_execution_failure(assessment.ir_pad)
    {
        return None;
    }
    Some(kind)
}

/// If `prepared` is a non-Live presence/framing refusal that can never grant
/// and carries no recorded PAD execution failure (including non-finite scores),
/// returns its typed refusal kind so the managed concurrent loop can retry on
/// the already-streaming pair without tearing down and re-establishing both
/// streams.
///
/// Dark-IR candidates (`!has_rgb && has_ir`), Live assessments, non-NoIrFace
/// spoofs, faceless `SpoofNoIrFace`, `ExposureUnmeasurable`, recorded PAD
/// execution failures (including non-finite scores), and `Refused` outcomes
/// all return `None`.
pub(super) fn held_pair_presence_retry_kind(
    prepared: &PreparedPairAuthentication,
) -> Option<OutcomeKind> {
    match prepared {
        PreparedPairAuthentication::PresenceRefused { kind, .. } => Some(*kind),
        PreparedPairAuthentication::Ready(assessment) => presence_retry_kind_for(
            assessment,
            assessment.embedding.is_some(),
            assessment.ir_embedding.is_some(),
        ),
        PreparedPairAuthentication::Refused(_) => None,
    }
}

impl Engine {
    /// Test-facing entry point for [`Self::collect_concurrent_with_retry_observer`]
    /// with a no-op intermediate refusal observer.
    #[cfg(test)]
    pub(super) fn collect_concurrent_pending_with(
        &mut self,
        deadline: Instant,
        mut next: impl FnMut(&mut Self) -> Result<PreparedPairAuthentication, CapturePathError>,
        now: impl FnMut() -> Instant,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        self.collect_concurrent_with_retry_observer(deadline, |engine, _| next(engine), &(), now)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn collect_concurrent_with_retry_observer(
        &mut self,
        deadline: Instant,
        mut next: impl FnMut(
            &mut Self,
            &mut Option<guidance::RetryHint>,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        now: impl FnMut() -> Instant,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        let mut unit = ();
        self.collect_concurrent_with_pair_and_roi(
            &mut unit,
            deadline,
            |engine, _, hint| next(engine, hint),
            |_, _, _, _, _| Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported),
            diagnostics,
            now,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn collect_concurrent_with_pair_and_roi<P>(
        &mut self,
        pair: &mut P,
        deadline: Instant,
        next: impl FnMut(
            &mut Self,
            &mut P,
            &mut Option<guidance::RetryHint>,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
        on_washout_roi: impl FnMut(
            &mut Self,
            &mut P,
            ir_washout_roi::IrWashoutCandidate,
            std::time::Duration,
            &mut dyn FnMut(),
        )
            -> Result<irlume_camera::ir_roi::RoiApplyOutcome, CapturePathError>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        now: impl FnMut() -> Instant,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        self.collect_concurrent_with_pair_roi_and_ae(
            pair,
            deadline,
            next,
            on_washout_roi,
            |_, _, _| {},
            diagnostics,
            now,
            &mut 0,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "managed collector threads injectable pair owner, deadline, capture callback, ADR-0048 ROI hook, AE-oscillation reset hook, diagnostics, clock, and request-scoped AE retry counter"
    )]
    pub(super) fn collect_concurrent_with_pair_roi_and_ae<P>(
        &mut self,
        pair: &mut P,
        deadline: Instant,
        mut next: impl FnMut(
            &mut Self,
            &mut P,
            &mut Option<guidance::RetryHint>,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
        mut on_washout_roi: impl FnMut(
            &mut Self,
            &mut P,
            ir_washout_roi::IrWashoutCandidate,
            std::time::Duration,
            &mut dyn FnMut(),
        ) -> Result<
            irlume_camera::ir_roi::RoiApplyOutcome,
            CapturePathError,
        >,
        mut on_ae_oscillation_reset: impl FnMut(&mut Self, &mut P, bool),
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        mut now: impl FnMut() -> Instant,
        exposure_retries_used: &mut usize,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        let mut hints = diagnostics.wants_verification_guidance().then(|| {
            guidance::ActiveGuidance::new(
                diagnostics,
                self.authentication_deadline
                    .map_or(deadline, |end| end.min(deadline)),
                now(),
            )
        });
        let mut state = CollectionState::new(self);
        let mut roi_session = ir_washout_roi::IrWashoutRoiSession::default();
        let mut brightness_tracker = ae_convergence::DualStreamBrightnessTracker::default();
        let mut pending_samples = 0usize;
        let mut presence_retries = 0usize;
        let mut costliest_sample = std::time::Duration::ZERO;
        loop {
            state.engine.check_request_active()?;
            if now() >= deadline {
                state.engine.last_attempt_situation = Some(AttemptSituation::TimedOut);
                return Err(irlume_common::Error::DeadlineExpired.into());
            }
            let sample_started = now();
            let mut candidate = None;
            let prepared = next(state.engine, pair, &mut candidate)?;
            let sample_cost = now().saturating_duration_since(sample_started);
            costliest_sample = costliest_sample.max(sample_cost);
            let sample_brightness = match &prepared {
                PreparedPairAuthentication::Ready(assessment)
                | PreparedPairAuthentication::PresenceRefused { assessment, .. } => {
                    let _ = state.engine.last_sample_brightness.take();
                    ae_convergence::SampleFaceBrightness::from_assessment(assessment)
                }
                PreparedPairAuthentication::Refused(_) => state
                    .engine
                    .last_sample_brightness
                    .take()
                    .unwrap_or_default(),
            };
            brightness_tracker.observe(sample_brightness);
            state.engine.check_request_cancelled()?;
            let expired = now() >= deadline
                || state
                    .engine
                    .authentication_deadline
                    .is_some_and(|end| Instant::now() >= end);
            if expired {
                // Like the outer retry loop, preserve an already completed
                // denial's accounting. Expiry permits no subsequent sample or
                // identity admission; transport errors never reach this branch.
                if matches!(&prepared, PreparedPairAuthentication::Refused(_)) {
                    state.retain_facts = true;
                    return Ok(prepared);
                }
                state.engine.last_attempt_situation = Some(AttemptSituation::TimedOut);
                return Err(irlume_common::Error::DeadlineExpired.into());
            }
            if matches!(
                &prepared,
                PreparedPairAuthentication::Refused(Outcome {
                    kind: OutcomeKind::RgbPadPending,
                    ..
                })
            ) {
                pending_samples += 1;
                if pending_samples == VIT_PAD_VOTE_N {
                    // Defensive guard: in production, Vote 5 resolves to Ready
                    // rather than RgbPadPending, so AE retries normally trigger
                    // on pre-grant NoFace/Uncertain PresenceRefused below; this
                    // preserves identical protection if a collector holds
                    // pending votes through the full window.
                    let remaining = deadline.saturating_duration_since(now());
                    let min_budget = costliest_sample
                        .saturating_add(ae_convergence::AE_OSCILLATION_SETTLE_OVERHEAD);
                    if ae_convergence::ae_oscillation_retry_enabled()
                        && *exposure_retries_used < ae_convergence::MAX_AE_OSCILLATION_RETRIES
                        && brightness_tracker.is_oscillating()
                        && remaining >= min_budget
                    {
                        *exposure_retries_used += 1;
                        pending_samples = 0;
                        state.engine.vit_scores.clear();
                        on_ae_oscillation_reset(state.engine, pair, presence_retries == 0);
                        let sigma = brightness_tracker.max_sigma().unwrap_or(0.0);
                        brightness_tracker.clear();
                        irlume_common::dlog!(
                            "managed-pad: ae_oscillation_retry (sigma={sigma:.1}, pending_samples={VIT_PAD_VOTE_N}, {}ms left)",
                            remaining.as_millis()
                        );
                        if let Some(hints) = &mut hints {
                            hints.retry(None, now());
                        }
                        emit_authentication_refusal_kind(diagnostics, OutcomeKind::RgbPadPending);
                        state.engine.note_capture_boundary();
                        continue;
                    }
                    state.retain_facts = true;
                    return Ok(prepared);
                }
                if let Some(hints) = &mut hints {
                    hints.retry(None, now());
                }
                emit_authentication_refusal_kind(diagnostics, OutcomeKind::RgbPadPending);
                state.engine.note_capture_boundary();
                continue;
            }
            if let Some(retry_kind) = held_pair_presence_retry_kind(&prepared) {
                // ADR-0013: retire partial votes before another presentation.
                state.engine.vit_scores.clear();
                pending_samples = 0;
                let mut remaining = deadline.saturating_duration_since(now());
                let min_ae_budget =
                    costliest_sample.saturating_add(ae_convergence::AE_OSCILLATION_SETTLE_OVERHEAD);
                let ae_kind_allowed =
                    matches!(retry_kind, OutcomeKind::NoFace | OutcomeKind::Uncertain);
                let mut ae_retry_eligible = ae_kind_allowed
                    && ae_convergence::ae_oscillation_retry_enabled()
                    && *exposure_retries_used < ae_convergence::MAX_AE_OSCILLATION_RETRIES
                    && brightness_tracker.is_oscillating()
                    && remaining >= min_ae_budget;
                let presence_budget_ok = presence_retries < MAX_HELD_PRESENCE_RETRIES
                    && !remaining.is_zero()
                    && remaining >= costliest_sample;
                if !presence_budget_ok && !ae_retry_eligible {
                    state.retain_facts = true;
                    return Ok(prepared);
                }
                let mut roi_applied = false;
                let mut roi_invoked = false;
                if presence_budget_ok {
                    if let PreparedPairAuthentication::PresenceRefused {
                        ir_washout_roi: Some(washout),
                        ..
                    } = &prepared
                    {
                        let roi_now = now();
                        if let Some(settle_cap) =
                            roi_session.should_apply(*washout, roi_now, remaining, costliest_sample)
                        {
                            roi_invoked = true;
                            let mut guidance_cleared = false;
                            let outcome = on_washout_roi(
                                state.engine,
                                pair,
                                *washout,
                                settle_cap,
                                &mut || {
                                    if let Some(hints) = &mut hints {
                                        hints.retry(None, now());
                                        guidance_cleared = true;
                                    }
                                },
                            )?;
                            let post_settle_now = now();
                            let applied =
                                roi_session.record_outcome(*washout, outcome, post_settle_now);
                            if applied {
                                roi_applied = true;
                                // ADR-0048 interaction: discard pre-ROI samples so the
                                // newly settled post-ROI exposure never trips a spurious
                                // AE-oscillation retry.
                                brightness_tracker.clear();
                                if !guidance_cleared {
                                    if let Some(hints) = &mut hints {
                                        hints.retry(None, post_settle_now);
                                    }
                                }
                                state.engine.vit_scores.clear();
                                state.engine.check_request_active()?;
                                if post_settle_now >= deadline {
                                    state.engine.last_attempt_situation =
                                        Some(AttemptSituation::TimedOut);
                                    return Err(irlume_common::Error::DeadlineExpired.into());
                                }
                            } else {
                                state.engine.check_request_active()?;
                                remaining = deadline.saturating_duration_since(post_settle_now);
                                if remaining.is_zero() {
                                    state.engine.last_attempt_situation =
                                        Some(AttemptSituation::TimedOut);
                                    return Err(irlume_common::Error::DeadlineExpired.into());
                                }
                                ae_retry_eligible = ae_kind_allowed
                                    && ae_convergence::ae_oscillation_retry_enabled()
                                    && *exposure_retries_used
                                        < ae_convergence::MAX_AE_OSCILLATION_RETRIES
                                    && brightness_tracker.is_oscillating()
                                    && remaining >= min_ae_budget;
                            }
                        }
                    }
                }
                if !roi_applied && ae_retry_eligible {
                    *exposure_retries_used += 1;
                    on_ae_oscillation_reset(state.engine, pair, presence_retries == 0);
                    let sigma = brightness_tracker.max_sigma().unwrap_or(0.0);
                    brightness_tracker.clear();
                    irlume_common::dlog!(
                        "managed-pad: ae_oscillation_retry after {retry_kind:?} (sigma={sigma:.1}, {}ms left, costliest sample {}ms)",
                        remaining.as_millis(),
                        costliest_sample.as_millis()
                    );
                } else {
                    if roi_invoked && !roi_applied && remaining < costliest_sample {
                        state.retain_facts = true;
                        return Ok(prepared);
                    }
                    presence_retries += 1;
                    irlume_common::dlog!(
                        "managed-pad: held-pair presence retry {presence_retries} after {retry_kind:?} ({}ms left, costliest sample {}ms)",
                        remaining.as_millis(),
                        costliest_sample.as_millis()
                    );
                }
                if !roi_applied {
                    if let Some(hints) = &mut hints {
                        // Only a committed retry, after the final drain, may give advice.
                        hints.retry(
                            candidate.filter(|_| {
                                matches!(retry_kind, OutcomeKind::Uncertain | OutcomeKind::NoFace)
                            }),
                            now(),
                        );
                    }
                }
                emit_authentication_refusal_kind(diagnostics, retry_kind);
                state.engine.note_capture_boundary();
                continue;
            }
            state.retain_facts = true;
            return Ok(prepared);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn authenticate_managed_concurrent_once<'c, 'd>(
        &mut self,
        enrollment: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        cameras: &'c (irlume_camera::RgbCamera, irlume_camera::IrCamera),
        mode: &CaptureModeSelection,
        operation: &irlume_camera::lease::CameraOperationSession,
        deadline: Instant,
        held_pair_failed: &mut bool,
        exposure_retries_used: &mut usize,
        diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> (
        irlume_common::Result<Outcome>,
        Option<DeferredSessionRelease<'c, 'd>>,
    ) {
        // This outer owner also covers setup, stream destruction and admission.
        let mut state = CollectionState::new(self);
        let (result, release) = state.engine.managed_concurrent_attempt(
            enrollment,
            purpose,
            service,
            cameras,
            mode,
            operation,
            deadline,
            held_pair_failed,
            exposure_retries_used,
            diagnostics,
        );
        state.retain_facts = result.is_ok();
        (result, release)
    }

    #[allow(clippy::too_many_arguments)]
    fn managed_concurrent_attempt<'c, 'd>(
        &mut self,
        enrollment: &irlume_core::storage::Enrollment,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        cameras: &'c (irlume_camera::RgbCamera, irlume_camera::IrCamera),
        mode: &CaptureModeSelection,
        operation: &irlume_camera::lease::CameraOperationSession,
        deadline: Instant,
        held_pair_failed: &mut bool,
        exposure_retries_used: &mut usize,
        diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> (
        irlume_common::Result<Outcome>,
        Option<DeferredSessionRelease<'c, 'd>>,
    ) {
        self.emit_capture_setup(diagnostics);
        let mut owned = false;
        let mut release = None;
        let mut windows = PairWindows::default();
        let mut prev_face_center: Option<(f32, f32)> = None;
        let prepared = (|| {
            self.check_request_active()?;
            let control = self.capture_control();
            let (prepared, existed, deferred) = with_managed_pair(
                || {
                    arm_pair_transactionally(
                        || cameras.0.session_with_control(&control),
                        || cameras.1.session_for_pair_with_control(&control),
                    )
                    .map_err(|error| {
                        concurrent_setup_error(
                            Some(mode),
                            diagnostics,
                            RuntimeDegradation::PairArmFailure,
                            error,
                        )
                    })
                },
                |rgb, ir| {
                    rgb.enable_retained_probe_burst();
                    ir.enable_retained_probe_burst();
                    // Each stream's rate evidence follows its own outcome, so
                    // a stream whose window was established before its twin
                    // failed still reports how (ADR-0021 telemetry).
                    let established = irlume_camera::establish_pair_rate(rgb, ir);
                    emit_rate_evidence(
                        diagnostics,
                        [
                            rgb.diagnostic_rate_evidence(),
                            ir.diagnostic_rate_evidence(),
                        ],
                    );
                    established.map_err(|error| {
                        concurrent_setup_error(
                            Some(mode),
                            diagnostics,
                            RuntimeDegradation::PairRateEstablishmentFailure,
                            error,
                        )
                    })
                },
                |rgb, ir| {
                    let registration = crate::calibrated_registration_for_live_pair(
                        enrollment,
                        &self.current_binding(),
                    )
                    .cloned();
                    let ir_cer_floor = enrollment
                        .ir_center_edge_ratio_floor()
                        .filter(|_| self.ir_available);
                    let mut pair = (rgb, ir, None::<SpeculativeIdentityCandidate>, &mut windows);
                    self.collect_concurrent_with_pair_roi_and_ae(
                        &mut pair,
                        deadline,
                        |engine, (rgb, ir, speculative_candidate, windows), hint| {
                            engine.prepare_managed_concurrent_sample(
                                rgb,
                                ir,
                                mode,
                                operation,
                                windows,
                                registration.clone(),
                                ir_cer_floor,
                                speculative_candidate,
                                diagnostics,
                                diagnostics.wants_verification_guidance().then_some(
                                    guidance::GuidanceSlot {
                                        hint,
                                        prev_center: &mut prev_face_center,
                                    },
                                ),
                            )
                        },
                        |engine,
                         (rgb, ir, speculative_candidate, _windows),
                         washout,
                         settle_cap,
                         clear_guidance| {
                            let outcome = ir.apply_face_roi(washout.norm_bbox);
                            if outcome == irlume_camera::ir_roi::RoiApplyOutcome::Applied {
                                // Clear any stale retry guidance (for example an earlier
                                // LookTowardCamera) once ROI retry commits and before
                                // settling, while suppressing new advice for this sample.
                                clear_guidance();
                                rgb.clear_retained_probe_frames();
                                ir.clear_retained_probe_frames();
                                engine.vit_scores.clear();
                                *speculative_candidate = None;
                                let settle_deadline = Instant::now() + settle_cap;
                                irlume_camera::drain_pair_for_roi_settle(rgb, ir, settle_deadline)
                                    .map_err(|error| {
                                        transport_error(
                                            mode,
                                            diagnostics,
                                            RuntimeDegradation::ConcurrentCaptureFailure,
                                            error,
                                        )
                                    })?;
                            }
                            Ok(outcome)
                        },
                        |engine, (rgb, ir, speculative_candidate, windows), reset_windows| {
                            rgb.clear_retained_probe_frames();
                            ir.clear_retained_probe_frames();
                            engine.vit_scores.clear();
                            *speculative_candidate = None;
                            if reset_windows {
                                windows.reset_vote_count_preserving_monotonicity();
                            }
                        },
                        diagnostics,
                        Instant::now,
                        exposure_retries_used,
                    )
                },
                diagnostics,
            );
            owned = existed;
            release = deferred.map(|owners| DeferredSessionRelease {
                owners,
                renewal: None,
            });
            prepared
        })();
        // The processing workers have finished and no frame is dequeued from
        // here on; the streaming owners are held, unused, until the caller
        // has delivered the decision (ADR-0027). Admission and the identity
        // comparison read only what was collected.
        // Finalization starts when the owners are released (schema 4): here
        // only when they were released here, on the error paths; a deferred
        // pair arms it in `deliver_then_release` after its drop.
        if owned && release.is_none() {
            self.arm_finalization();
        }
        if let Err(error) = self.check_request_cancelled() {
            return (Err(error), release);
        }
        if matches!(
            &prepared,
            Ok(PreparedPairAuthentication::Ready(_)
                | PreparedPairAuthentication::PresenceRefused { .. })
        ) {
            if let Err(error) = self.check_request_active() {
                return (Err(error), release);
            }
        }
        let complete_vote = windows.complete_vote(&prepared);
        let outcome = self.finish_pair_authentication(
            enrollment,
            purpose,
            service,
            prepared,
            Some(held_pair_failed),
            diagnostics,
        );
        if renewable(mode, purpose, service, complete_vote, &outcome) {
            if let Some(release) = &mut release {
                release.renewal = release
                    .owners
                    .pair
                    .as_mut()
                    .and_then(|(rgb, ir)| IrRateRenewal::take(rgb, ir));
            }
        }
        (outcome, release)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_managed_concurrent_sample(
        &mut self,
        rgb: &mut irlume_camera::RgbSession<'_>,
        ir: &mut irlume_camera::IrSession<'_>,
        mode: &CaptureModeSelection,
        operation: &irlume_camera::lease::CameraOperationSession,
        windows: &mut PairWindows,
        ir_to_rgb_registration: Option<irlume_core::calib::IrToRgbRegistration>,
        ir_cer_floor: Option<f32>,
        speculative_candidate: &mut Option<SpeculativeIdentityCandidate>,
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        hint: Option<guidance::GuidanceSlot<'_>>,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        let (mut rgb_ms, mut ir_ms) = (0, 0);
        // No recovery within an evidence transaction: either side failing
        // invalidates both, and the existing outer fallback owns any reopen.
        // A non-cancellation side fault revokes that role's ADR-0021 cached
        // rate evidence explicitly (#1033), so the fallback's fresh session
        // for the faulted role cannot admit on a probe contradicted by the
        // fault. A cancellation is not a fault and revokes nothing.
        let fault_revokes_rate_evidence = |error: &irlume_common::Error| {
            !matches!(
                error,
                irlume_common::Error::Preempted(_) | irlume_common::Error::DeadlineExpired
            )
        };
        let speculative_enabled = speculative_identity_enabled();
        let pending_speculative = if speculative_enabled {
            speculative_candidate.take()
        } else {
            *speculative_candidate = None;
            None
        };
        let mut speculative_result: Option<SpeculativeIdentityResult> = None;
        let (rgb_result, ir_result) = std::thread::scope(|scope| {
            let worker = pending_speculative.map(|candidate| {
                let active = SpeculativeActiveCheck {
                    request_cancelled: self.request_cancelled.clone(),
                    deadline: self.authentication_deadline,
                };
                let emb = &mut self.emb;
                let ir_adapter = &mut self.ir_adapter;
                scope.spawn(move || {
                    run_speculative_pair_identity(emb, ir_adapter, candidate, &active)
                })
            });
            let (rgb_result, ir_result) = irlume_camera::capture_pair_with(
                rgb,
                ir,
                |session| {
                    let (frame, elapsed_ms) = capture_with_timing(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::RgbCapture,
                        || {
                            let frame = session.denoised();
                            if let Err(error) = &frame {
                                if fault_revokes_rate_evidence(error) {
                                    session.invalidate_rate_evidence();
                                }
                            }
                            frame
                        },
                    );
                    rgb_ms = elapsed_ms;
                    frame
                },
                |session| {
                    let (frame, elapsed_ms) = capture_with_timing(
                        diagnostics,
                        irlume_common::diagnostics::TraceStage::IrCapture,
                        || {
                            let frame = session.capture_with_stats();
                            if let Err(error) = &frame {
                                if fault_revokes_rate_evidence(error) {
                                    session.invalidate_rate_evidence();
                                }
                            }
                            frame
                        },
                    );
                    ir_ms = elapsed_ms;
                    frame
                },
            );
            if let Some(worker) = worker {
                match worker.join() {
                    Ok(result) => speculative_result = Some(result),
                    Err(_) => {
                        irlume_common::dlog!(
                            "[managed-pad] speculative Vote-4 worker panicked; falling back to Vote-5 materialization"
                        );
                    }
                }
            }
            (rgb_result, ir_result)
        });
        self.check_request_active()?;
        // A simultaneous failure on the other stream cannot hide cancellation.
        let errors = [rgb_result.as_ref().err(), ir_result.as_ref().err()];
        if errors
            .iter()
            .flatten()
            .any(|error| matches!(error, irlume_common::Error::Preempted(_)))
        {
            return Err(irlume_common::Error::Preempted("camera capture cancelled".into()).into());
        }
        if errors
            .iter()
            .flatten()
            .any(|error| matches!(error, irlume_common::Error::DeadlineExpired))
        {
            return Err(irlume_common::Error::DeadlineExpired.into());
        }
        let capture_error = |error| {
            transport_error(
                mode,
                diagnostics,
                RuntimeDegradation::ConcurrentCaptureFailure,
                error,
            )
        };
        let rgb_frame = rgb_result.map_err(capture_error)?;
        let (ir_frame, ir_stats) = ir_result.map_err(capture_error)?;
        let contract = mode.runtime_contract.as_ref().ok_or_else(|| {
            transport_error(
                mode,
                diagnostics,
                RuntimeDegradation::MissingRuntimeContract,
                irlume_common::Error::Hardware("managed pair has no runtime contract".into()),
            )
        })?;
        let events = contract
            .diagnostic_trace_events(&rgb_frame, &ir_frame)
            .map_err(|violation| {
                transport_error(
                    mode,
                    diagnostics,
                    runtime_violation_degradation(violation),
                    irlume_common::Error::Hardware(
                        "managed pair failed its runtime contract".into(),
                    ),
                )
            })?;
        if !windows.advance(rgb_frame.captured, ir_frame.captured) {
            return Err(transport_error(
                mode,
                diagnostics,
                RuntimeDegradation::ContinuityLoss,
                irlume_common::Error::Hardware(
                    "managed pair acquisition windows did not advance".into(),
                ),
            ));
        }
        for event in events {
            diagnostics.emit_trace(event);
        }
        // Transport and inference Results deliberately remain nested. A failed
        // final drain discards prepared identity and the collection guard clears
        // any PAD vote mutated by this callback. Held ownership disables reopen.
        irlume_camera::process_pair_while_draining(rgb, ir, || {
            self.check_request_active()?;
            let detections = self.detect_rgb_assessment(&rgb_frame, Some(rgb_ms), diagnostics)?;
            let evidence = self.assess_pair_with_guidance(
                PairCapture::Ordinary(rgb_frame, ir_frame, ir_stats),
                detections,
                PairAssessmentContext {
                    operation,
                    capture_mode: Some(mode),
                    sequential: false,
                    pair_sequential_retried: false,
                    rgb_hard_retried: false,
                    held_sessions: true,
                    ir_ms: Some(ir_ms),
                    rgb_pad_score: None,
                    ir_to_rgb_registration,
                    diagnostics,
                },
                hint,
            )?;
            self.prepare_pair_authentication_with_speculative(
                evidence,
                ir_cer_floor,
                speculative_enabled,
                speculative_candidate,
                speculative_result,
                diagnostics,
                |engine, evidence| engine.materialize_pair_identity(evidence, diagnostics),
            )
            .map_err(CapturePathError::from)
        })
        .map_err(capture_error)?
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! One concurrent capture transaction for incomplete ordinary RGB PAD evidence.
//! Processing stays inside active queue servicing; admission follows owner Drop.

use super::*;
use std::time::{Duration, Instant};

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
        engine.clear_pad_vote_state();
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
        self.engine.clear_pad_vote_state();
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

    pub(super) fn complete_vote(
        &self,
        prepared: &Result<PreparedPairAuthentication, CapturePathError>,
    ) -> bool {
        // Any retry (presence or AE-oscillation) clears the vote but not the
        // number of pairs, preserving ADR-0021's exact-5-pair IR renewal gate.
        // A dark grant can arrive on pair five without ever completing it.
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

/// Enrollment reference for one authentication attempt loop: either already
/// resolved serially (`Resolved`) or populated once on attempt 1 after
/// post-establish join (`Deferred`, reused across retries per ADR-0025).
pub(crate) enum AttemptEnrollment<'a> {
    Resolved(&'a irlume_core::storage::Enrollment),
    Deferred(&'a mut Option<irlume_core::storage::Enrollment>),
}

impl AttemptEnrollment<'_> {
    pub(crate) fn as_ref(&self) -> Option<&irlume_core::storage::Enrollment> {
        match self {
            Self::Resolved(enrollment) => Some(enrollment),
            Self::Deferred(slot) => slot.as_ref(),
        }
    }

    pub(crate) fn store(&mut self, enrollment: irlume_core::storage::Enrollment) {
        match self {
            Self::Resolved(_) => {}
            Self::Deferred(slot) => **slot = Some(enrollment),
        }
    }
}

/// First-attempt post-establish join handle for overlapped TPM unseal
/// (ADR-0029 amendment 2026-12-19). Passed ONLY on attempt 1 while
/// `PendingEnrollmentLoad` is still in flight; subsequent retries reuse the
/// resolved `Enrollment` with zero second unseal (ADR-0025).
pub(super) struct OverlappedStreamJoin<'a> {
    pub(super) loader_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(super) stop_draining: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(super) finish: &'a mut dyn FnMut(
        &mut Engine,
    ) -> Result<
        irlume_core::storage::Enrollment,
        irlume_common::Result<Outcome>,
    >,
}

/// Internal managed-pair error separating real camera/capture faults from
/// overlapped enrollment-loader aborts, an exhausted startup wait and
/// post-establish authorization stops. Keeping these variants distinct
/// guarantees that none of the latter enters `concurrent_setup_error` or
/// `finish_pair_authentication`, emits `PairArmFailure` or
/// `PairRateEstablishmentFailure` degradation, or trips `held_pair_failed`.
pub(super) enum ManagedPairError {
    Capture(CapturePathError),
    LoaderAborted,
    /// The startup wait, or the post-load service after it, reached the shared
    /// drain bound before the enrollment was ready; neither stream reported a
    /// fault.
    StartupWaitExhausted,
    PostJoinStop(irlume_common::Result<Outcome>),
}

pub(super) fn map_managed_setup_error(
    mode: &CaptureModeSelection,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
    reason: RuntimeDegradation,
    error: irlume_common::Error,
    loader_aborted: bool,
) -> ManagedPairError {
    // Check `loader_aborted` strictly before `concurrent_setup_error` so a
    // background enrollment-loader failure that cuts startup short via
    // `CaptureControl` never emits `PairArmFailure` or
    // `PairRateEstablishmentFailure` degradation or trips runtime capture
    // health (ADR-0029 amendment 2026-12-19). Genuine user cancellation and
    // deadline expiry are checked before returning from
    // `managed_concurrent_pair_transaction`, keeping precedence over
    // `LoaderAborted`.
    if loader_aborted {
        return ManagedPairError::LoaderAborted;
    }
    ManagedPairError::Capture(concurrent_setup_error(
        Some(mode),
        diagnostics,
        reason,
        error,
        auth_first_frame_timeout().is_some(),
    ))
}

/// Classify a startup wait that ended without a stream fault (ADR-0029
/// amendment 2026-12-19).
pub(super) fn startup_wait_result(
    wait: irlume_camera::StartupWait,
    loader_failed: bool,
) -> Result<(), ManagedPairError> {
    match wait {
        irlume_camera::StartupWait::Ready => Ok(()),
        // A loader that has failed meanwhile keeps its own abort and reply.
        irlume_camera::StartupWait::Exhausted if loader_failed => {
            Err(ManagedPairError::LoaderAborted)
        }
        irlume_camera::StartupWait::Exhausted => Err(ManagedPairError::StartupWaitExhausted),
    }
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
pub(super) fn with_managed_pair<'d, R, I, T, E>(
    arm: impl FnOnce() -> Result<(R, I), E>,
    establish: impl FnOnce(&mut R, &mut I) -> Result<(), E>,
    collect: impl FnOnce(&mut R, &mut I) -> Result<T, E>,
    diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
) -> (Result<T, E>, bool, Option<DeferredPairRelease<'d, R, I>>) {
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

/// Maximum age of a tracked face box before forcing a full-frame refresh.
pub(super) const TRACKED_ROI_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(1_000);
/// Maximum interval since the last full-frame detection before forcing a refresh.
pub(super) const TRACKED_ROI_FULL_FRAME_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(1_000);
/// Interior crop-edge margin in full-frame pixels triggering same-frame full-frame retry.
pub(super) const TRACKED_ROI_EDGE_MARGIN_PX: f32 = 8.0;

/// Runtime rollback valve for 2x tracked-ROI YuNet face detection on Votes 2-4
/// of managed concurrent authentication (Option 1A).
pub(super) fn tracked_roi_detect_enabled() -> bool {
    !matches!(
        std::env::var("IRLUME_TRACKED_ROI_DETECT"),
        Ok(value) if value.trim() == "0"
    )
}

/// Per-stream tracked face box and freshness bounds for request-local ROI
/// detection inside [`Engine::managed_concurrent_attempt`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct TrackedStreamRoi {
    pub(super) bbox: [f32; 4],
    pub(super) last_hit: Instant,
    pub(super) last_full_frame: Instant,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) rotation: SensorRotation,
}

/// Request-local RGB and IR tracked-ROI slots owned strictly by
/// [`Engine::managed_concurrent_attempt`] (never persisted on [`Engine`]).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct TrackedRoiState {
    pub(super) rgb: Option<TrackedStreamRoi>,
    pub(super) ir: Option<TrackedStreamRoi>,
}

impl TrackedRoiState {
    pub(super) fn clear(&mut self) {
        self.rgb = None;
        self.ir = None;
    }

    /// Clear both streams whenever RGB lacks an unambiguous single primary
    /// YuNet face (zero-face / ADR-0016 Dark-IR transition, BlazeFace rescue,
    /// or multi-face bystander) so IR runs full-frame on this sample.
    pub(super) fn reset_if_rgb_not_single_face(
        &mut self,
        rgb_faces: &[Detection],
        rgb_top: Option<&Detection>,
    ) -> bool {
        let reset = rgb_faces.len() != 1 || rgb_top.is_none();
        if reset {
            self.clear();
        }
        reset
    }
}

/// Borrowed single-stream tracked-ROI context threaded from
/// [`Engine::prepare_managed_concurrent_sample`] into RGB and IR detection.
pub(super) struct TrackedStreamSlot<'a> {
    pub(super) slot: &'a mut Option<TrackedStreamRoi>,
    pub(super) enabled: bool,
    pub(super) vit_scores_len: usize,
    pub(super) now: Instant,
}

/// Resolve whether IR detection in `assess_pair_with_guidance` may use a
/// tracked ROI or must structurally force full-frame detection.
///
/// Forces full-frame IR and clears any existing IR track (setting `*reset = true`)
/// whenever the initial RGB/IR capture skew exceeds `pairing_limit` (so an
/// ADR-0016 Dark-IR fallback via `EligiblePairEvidence::IrOnly` never consumes
/// an ROI-only IR detection regardless of timeout values or timestamp origin)
/// or whenever RGB lacks an unambiguous single primary face.
pub(super) fn resolve_tracked_ir_slot<'a>(
    tracked_ir_roi: Option<(TrackedStreamSlot<'a>, &'a mut bool)>,
    initial_skew: Duration,
    pairing_limit: Duration,
    rgb_faces_len: usize,
    rgb_top_present: bool,
) -> (Option<TrackedStreamSlot<'a>>, Option<&'a mut bool>) {
    let force_full_frame = initial_skew > pairing_limit || rgb_faces_len != 1 || !rgb_top_present;
    match tracked_ir_roi {
        Some((slot, reset)) if force_full_frame => {
            *slot.slot = None;
            *reset = true;
            (None, Some(reset))
        }
        Some((slot, reset)) => (Some(slot), Some(reset)),
        None => (None, None),
    }
}

/// Outcome of one stream's tracked-ROI or full-frame YuNet detection pass.
pub(super) struct TrackedDetectOutcome {
    pub(super) faces: Vec<Detection>,
    pub(super) used_roi: bool,
}

fn valid_tracked_bbox(bbox: [f32; 4]) -> bool {
    bbox.iter().all(|v| v.is_finite()) && bbox[2] > bbox[0] && bbox[3] > bbox[1]
}

/// Option 1A tracked-ROI eligibility for one stream (`rgb` or `ir`):
/// Vote 1 (`vit_scores_len == 0`) and Vote 5 (`vit_scores_len >= VIT_PAD_VOTE_N - 1`)
/// always run full-frame. Votes 2-4 are ROI-eligible only when enabled, a track
/// exists with matching `(width, height, rotation)`, `now - last_hit <= 1000 ms`,
/// `now - last_full_frame < 1000 ms`, and the resulting crop letterboxes to a
/// tensor strictly smaller than `640x640` (matching `Detector::detect_any_roi`).
pub(super) fn eligible_tracked_roi(
    slot: Option<&TrackedStreamRoi>,
    enabled: bool,
    vit_scores_len: usize,
    width: u32,
    height: u32,
    rotation: SensorRotation,
    now: Instant,
) -> Option<irlume_vision::detect::RoiRect> {
    if !enabled || vit_scores_len == 0 || vit_scores_len >= VIT_PAD_VOTE_N - 1 {
        return None;
    }
    let track = slot?;
    if track.width != width || track.height != height || track.rotation != rotation {
        return None;
    }
    if now.saturating_duration_since(track.last_hit) > TRACKED_ROI_MAX_AGE {
        return None;
    }
    if now.saturating_duration_since(track.last_full_frame) >= TRACKED_ROI_FULL_FRAME_INTERVAL {
        return None;
    }
    let crop = irlume_vision::detect::compute_tracked_roi(track.bbox, width, height)?;
    let (_, tw, th) = irlume_vision::detect::roi_letterbox_dims(crop)?;
    if tw >= irlume_vision::detect::INPUT_SIZE && th >= irlume_vision::detect::INPUT_SIZE {
        return None;
    }
    Some(crop)
}

/// Minimum normalized IoU between an ROI-detected IR face and the full-frame
/// verification face required before permitting an ADR-0048 washout ROI write.
const WASHOUT_FULL_FRAME_IOU_MIN: f32 = 0.30;

/// Run one stream's YuNet detection with Option 1A tracked-ROI acceleration and
/// immediate same-frame full-frame fallback (strictly before BlazeFace rescue).
///
/// `run_detect(Some(crop))` executes ROI detection; `run_detect(None)` executes
/// full-frame detection. If an ROI crop yields `0` faces, `> 1` faces, a
/// degenerate box, or a face within [`TRACKED_ROI_EDGE_MARGIN_PX`] of an
/// interior crop edge, the ROI output is discarded, `*slot` is cleared, and
/// `run_detect(None)` runs immediately on the same frame without re-seeding the
/// track on that fallback frame. Any error from `run_detect` clears `*slot`
/// fail-closed.
pub(super) fn detect_with_tracked_roi(
    ctx: TrackedStreamSlot<'_>,
    width: u32,
    height: u32,
    rotation: SensorRotation,
    mut run_detect: impl FnMut(
        Option<irlume_vision::detect::RoiRect>,
    ) -> irlume_common::Result<Vec<Detection>>,
) -> irlume_common::Result<TrackedDetectOutcome> {
    if !ctx.enabled {
        *ctx.slot = None;
        return Ok(TrackedDetectOutcome {
            faces: run_detect(None)?,
            used_roi: false,
        });
    }
    if let Some(crop) = eligible_tracked_roi(
        ctx.slot.as_ref(),
        ctx.enabled,
        ctx.vit_scores_len,
        width,
        height,
        rotation,
        ctx.now,
    ) {
        let roi_faces = match run_detect(Some(crop)) {
            Ok(faces) => faces,
            Err(err) => {
                *ctx.slot = None;
                return Err(err);
            }
        };
        if roi_faces.len() == 1
            && valid_tracked_bbox(roi_faces[0].bbox)
            && !irlume_vision::detect::touches_interior_crop_edge(
                roi_faces[0].bbox,
                crop,
                width,
                height,
                TRACKED_ROI_EDGE_MARGIN_PX,
            )
        {
            if let Some(track) = ctx.slot.as_mut() {
                track.bbox = roi_faces[0].bbox;
                track.last_hit = ctx.now;
                track.width = width;
                track.height = height;
                track.rotation = rotation;
            }
            return Ok(TrackedDetectOutcome {
                faces: roi_faces,
                used_roi: true,
            });
        }
        *ctx.slot = None;
        let full_faces = run_detect(None)?;
        return Ok(TrackedDetectOutcome {
            faces: full_faces,
            used_roi: false,
        });
    }

    let full_faces = match run_detect(None) {
        Ok(faces) => faces,
        Err(err) => {
            *ctx.slot = None;
            return Err(err);
        }
    };
    if ctx.vit_scores_len < VIT_PAD_VOTE_N - 1
        && full_faces.len() == 1
        && valid_tracked_bbox(full_faces[0].bbox)
    {
        *ctx.slot = Some(TrackedStreamRoi {
            bbox: full_faces[0].bbox,
            last_hit: ctx.now,
            last_full_frame: ctx.now,
            width,
            height,
            rotation,
        });
    } else {
        *ctx.slot = None;
    }
    Ok(TrackedDetectOutcome {
        faces: full_faces,
        used_roi: false,
    })
}

/// Whether a full-frame IR detection spatially matches the ROI-detected IR face
/// (`IoU >= 0.30` in normalized frame coordinates), preventing an ADR-0048
/// washout ROI write from locking onto a disjoint bystander when the original
/// washed-out face drops out at full-frame scale.
pub(super) fn full_frame_washout_matches_roi(
    roi_bbox: [f32; 4],
    full_bbox: [f32; 4],
    width: u32,
    height: u32,
) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    let w = width as f32;
    let h = height as f32;
    let norm_roi = [
        roi_bbox[0] / w,
        roi_bbox[1] / h,
        roi_bbox[2] / w,
        roi_bbox[3] / h,
    ];
    let norm_full = [
        full_bbox[0] / w,
        full_bbox[1] / h,
        full_bbox[2] / w,
        full_bbox[3] / h,
    ];
    unit_bbox_iou(norm_roi, norm_full) >= WASHOUT_FULL_FRAME_IOU_MIN
}

/// Enforce ADR-0048 INV-3 when an IR washout candidate came from a tracked-ROI
/// detection pass: verify full-frame `ir_count == 1` via `verify_full_frame`
/// before permitting `ir.apply_face_roi`.
pub(super) fn verify_roi_washout_candidate(
    candidate: Option<ir_washout_roi::IrWashoutCandidate>,
    ir_used_roi: bool,
    verify_full_frame: impl FnOnce()
        -> irlume_common::Result<Option<ir_washout_roi::IrWashoutCandidate>>,
) -> irlume_common::Result<Option<ir_washout_roi::IrWashoutCandidate>> {
    if !ir_used_roi || candidate.is_none() {
        return Ok(candidate);
    }
    verify_full_frame()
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
    pub(super) rgb_pre_norm: Option<f32>,
    pub(super) ir_pre_norm: Option<f32>,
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
///
/// Emits `TraceStage::SpeculativeIdentityInference` immediately upon worker
/// completion so the trace timestamp reflects actual worker execution rather
/// than later Vote-5 consumption time.
pub(super) fn run_speculative_pair_identity(
    emb: &mut irlume_vision::Embedder,
    ir_adapter: &mut Option<irlume_vision::Adapter>,
    candidate: SpeculativeIdentityCandidate,
    active: &SpeculativeActiveCheck,
    diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
) -> SpeculativeIdentityResult {
    let started = Instant::now();
    let SpeculativeIdentityCandidate {
        rgb_image,
        ir_image,
        rgb_norm_bbox,
        ir_norm_bbox,
    } = candidate;
    let mut rgb_pre_norm = None;
    let mut ir_pre_norm = None;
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
        let (rgb_emb, rgb_norm, raw_ir, ir_norm) =
            emb.embed_pair_with_rgb_tta_with_norms(&rgb_chip, &ir_chip)?;
        active.check()?;
        let ir_emb = match ir_adapter {
            Some(adapter) => adapter.apply(&raw_ir)?,
            None => raw_ir.to_vec(),
        };
        active.check()?;
        rgb_pre_norm = Some(rgb_norm);
        ir_pre_norm = Some(ir_norm);
        Ok((rgb_emb, ir_emb))
    })();
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    diagnostics.emit_trace(irlume_common::diagnostics::TraceEventKind::StageTiming {
        stage: irlume_common::diagnostics::TraceStage::SpeculativeIdentityInference,
        elapsed_us,
    });
    SpeculativeIdentityResult {
        rgb_norm_bbox,
        ir_norm_bbox,
        outcome,
        rgb_pre_norm,
        ir_pre_norm,
        elapsed_us,
    }
}

/// RAII guard for a completed Vote-4 speculative identity result.
///
/// Once the worker emits `TraceStage::SpeculativeIdentityInference`, every
/// exit path before handoff to `prepare_pair_authentication_with_speculative`
/// (cancellation, deadline, capture/drain error, contract violation, or
/// detection/assessment failure) must still pair that timing with
/// `TraceEventKind::SpeculativeIdentity { outcome: Discarded }`.
pub(super) struct SpeculativeResultGuard<'a> {
    result: Option<SpeculativeIdentityResult>,
    diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
}

impl<'a> SpeculativeResultGuard<'a> {
    pub(super) fn new(
        result: Option<SpeculativeIdentityResult>,
        diagnostics: &'a dyn irlume_common::diagnostics::DiagnosticSink,
    ) -> Self {
        Self {
            result,
            diagnostics,
        }
    }

    pub(super) fn take(&mut self) -> Option<SpeculativeIdentityResult> {
        self.result.take()
    }
}

impl Drop for SpeculativeResultGuard<'_> {
    fn drop(&mut self) {
        if self.result.take().is_some() {
            self.diagnostics.emit_trace(
                irlume_common::diagnostics::TraceEventKind::SpeculativeIdentity {
                    outcome: irlume_common::diagnostics::SpeculativeIdentityOutcome::Discarded,
                },
            );
        }
    }
}

fn join_speculative_worker<T>(worker: std::thread::ScopedJoinHandle<'_, T>) -> Option<T> {
    match worker.join() {
        Ok(result) => Some(result),
        Err(_) => {
            irlume_common::dlog!(
                "[managed-pad] speculative Vote-4 worker panicked; falling back to Vote-5 materialization"
            );
            None
        }
    }
}

fn join_speculative_worker_with_drain<T>(
    mut worker: Option<std::thread::ScopedJoinHandle<'_, T>>,
    both_captures_ok: bool,
    drain_while: impl FnOnce(&mut dyn FnMut()) -> irlume_common::Result<()>,
) -> (Option<T>, Option<irlume_common::Error>) {
    let mut speculative_result = None;
    let mut join_drain_error = None;
    if both_captures_ok && worker.as_ref().is_some_and(|handle| !handle.is_finished()) {
        let mut join_once = || {
            if let Some(handle) = worker.take() {
                speculative_result = join_speculative_worker(handle);
            }
        };
        if let Err(error) = drain_while(&mut join_once) {
            join_drain_error = Some(error);
        }
    }
    if let Some(handle) = worker.take() {
        speculative_result = join_speculative_worker(handle);
    }
    (speculative_result, join_drain_error)
}

/// Spawn a Vote-4 speculative identity worker whose return value is already
/// wrapped in [`SpeculativeResultGuard`].
///
/// Wrapping the result inside the worker thread guarantees that even if capture
/// or pair drain panics before `join_speculative_worker_with_drain` joins the
/// handle, `std::thread::scope` dropping the handle still pairs the emitted
/// `SpeculativeIdentityInference` timing with a single `Discarded` event.
fn spawn_guarded_speculative_worker<'scope, 'env, 'd>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
    run_worker: impl FnOnce() -> SpeculativeIdentityResult + Send + 'scope,
) -> std::thread::ScopedJoinHandle<'scope, SpeculativeResultGuard<'d>>
where
    'd: 'scope,
{
    scope.spawn(move || SpeculativeResultGuard::new(Some(run_worker()), diagnostics))
}

pub(crate) fn recorded_pad_execution_failure(evidence: PadEvidence) -> bool {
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

/// Inter-burst native-IR Face-AE ROI request dispatched by the managed
/// concurrent collector between pair samples (ADR-0048 §7, amendment 2026-12-25).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum IrRoiHookRequest {
    /// Round-1 fire-and-forget proactive write (`~1 ms`, zero settle drain,
    /// preserving Vote 1, retained probe frames, speculative state, and
    /// tracked-ROI state).
    ProactiveApply(ir_washout_roi::IrWashoutCandidate),
    /// Reactive washout write (`Write #1` or shifted `Write #2`) followed by a
    /// bounded settle drain.
    ReactiveApplyAndSettle {
        candidate: ir_washout_roi::IrWashoutCandidate,
        settle_cap: std::time::Duration,
    },
    /// Post-proactive reactive settle drain for an already-applied Round-1 ROI
    /// box (within spatial deadband) without issuing a redundant identical
    /// `VIDIOC_S_EXT_CTRLS` write.
    ReactiveSettleExisting {
        candidate: ir_washout_roi::IrWashoutCandidate,
        settle_cap: std::time::Duration,
    },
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
            |_, _| {},
            diagnostics,
            now,
            &mut 0,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::too_many_arguments,
        reason = "test wrapper delegates reactive-only ROI tests to collect_concurrent_with_pair_roi_full"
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
        on_ae_oscillation_reset: impl FnMut(&mut Self, &mut P),
        diagnostics: &dyn irlume_common::diagnostics::DiagnosticSink,
        now: impl FnMut() -> Instant,
        exposure_retries_used: &mut usize,
    ) -> Result<PreparedPairAuthentication, CapturePathError> {
        self.collect_concurrent_with_pair_roi_full(
            pair,
            deadline,
            |engine, pair, hint, _proactive_roi| next(engine, pair, hint),
            |engine, pair, request, clear_guidance| match request {
                IrRoiHookRequest::ReactiveApplyAndSettle {
                    candidate,
                    settle_cap,
                }
                | IrRoiHookRequest::ReactiveSettleExisting {
                    candidate,
                    settle_cap,
                } => on_washout_roi(engine, pair, candidate, settle_cap, clear_guidance),
                IrRoiHookRequest::ProactiveApply(_) => {
                    Ok(irlume_camera::ir_roi::RoiApplyOutcome::Unsupported)
                }
            },
            on_ae_oscillation_reset,
            diagnostics,
            now,
            exposure_retries_used,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "managed collector threads injectable pair owner, deadline, capture callback, ADR-0048 ROI hook, AE-oscillation reset hook, diagnostics, clock, and request-scoped AE retry counter"
    )]
    pub(super) fn collect_concurrent_with_pair_roi_full<P>(
        &mut self,
        pair: &mut P,
        deadline: Instant,
        mut next: impl FnMut(
            &mut Self,
            &mut P,
            &mut Option<guidance::RetryHint>,
            Option<&mut Option<ir_washout_roi::IrWashoutCandidate>>,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
        mut on_roi: impl FnMut(
            &mut Self,
            &mut P,
            IrRoiHookRequest,
            &mut dyn FnMut(),
        )
            -> Result<irlume_camera::ir_roi::RoiApplyOutcome, CapturePathError>,
        mut on_ae_oscillation_reset: impl FnMut(&mut Self, &mut P),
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
        let mut boost = diagnostics
            .wants_brightness_boost()
            .then(|| guidance::BrightnessBoostGuard::new(diagnostics));
        let mut state = CollectionState::new(self);
        let mut roi_session = ir_washout_roi::IrWashoutRoiSession::default();
        let mut brightness_tracker = ae_convergence::DualStreamBrightnessTracker::default();
        let mut skip_next_ir_brightness = false;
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
            let mut proactive_roi = None;
            let allow_proactive_roi = pending_samples == 0 && roi_session.should_apply_proactive();
            let prepared = next(
                state.engine,
                pair,
                &mut candidate,
                allow_proactive_roi.then_some(&mut proactive_roi),
            )?;
            let sample_cost = now().saturating_duration_since(sample_started);
            costliest_sample = costliest_sample.max(sample_cost);
            let mut sample_brightness = match &prepared {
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
            if std::mem::take(&mut skip_next_ir_brightness) {
                sample_brightness.raw_ir = None;
            }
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
                if let Some(boost) = &mut boost {
                    boost.clear();
                }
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
                    if presence_retries < MAX_HELD_PRESENCE_RETRIES
                        && ae_convergence::ae_oscillation_retry_enabled()
                        && *exposure_retries_used < ae_convergence::MAX_AE_OSCILLATION_RETRIES
                        && brightness_tracker.is_oscillating()
                        && remaining >= min_budget
                    {
                        presence_retries += 1;
                        *exposure_retries_used += 1;
                        pending_samples = 0;
                        state.engine.clear_pad_vote_state();
                        on_ae_oscillation_reset(state.engine, pair);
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
                // ADR-0048 amendment 2026-12-25: fire-and-forget proactive
                // Round-1 Face-AE ROI between Vote 1 and Vote 2 (~1 ms write,
                // zero settle drain, zero vote/probe/speculative clears).
                if let Some(proactive_cand) = proactive_roi.take() {
                    if roi_session.should_apply_proactive() {
                        let outcome = on_roi(
                            state.engine,
                            pair,
                            IrRoiHookRequest::ProactiveApply(proactive_cand),
                            &mut || {},
                        )?;
                        let applied_at = now();
                        if roi_session.record_proactive_outcome(proactive_cand, outcome, applied_at)
                        {
                            // Pre-ROI raw IR brightness belongs to the old
                            // exposure; also exclude the immediate next
                            // sample's raw IR reading because proactive apply
                            // preserves retained pre-write frames (and the
                            // first post-write burst may still be transitioning)
                            // while keeping Vote 2 PAD and RGB history intact.
                            brightness_tracker.clear_ir();
                            skip_next_ir_brightness = true;
                        }
                        state.engine.check_request_cancelled()?;
                        if applied_at >= deadline
                            || state
                                .engine
                                .authentication_deadline
                                .is_some_and(|end| Instant::now() >= end)
                        {
                            state.retain_facts = true;
                            return Ok(prepared);
                        }
                    }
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
                state.engine.clear_pad_vote_state();
                pending_samples = 0;
                let mut remaining = deadline.saturating_duration_since(now());
                if presence_retries >= MAX_HELD_PRESENCE_RETRIES
                    || remaining.is_zero()
                    || remaining < costliest_sample
                {
                    state.retain_facts = true;
                    return Ok(prepared);
                }
                let mut roi_applied = false;
                if let PreparedPairAuthentication::PresenceRefused {
                    ir_washout_roi: Some(washout),
                    ..
                } = &prepared
                {
                    let roi_now = now();
                    if let Some(action) =
                        roi_session.plan_reactive(*washout, roi_now, remaining, costliest_sample)
                    {
                        let mut guidance_cleared = false;
                        let mut boost_cleared = false;
                        let (request, is_settle_existing) = match action {
                            ir_washout_roi::RoiReactiveAction::ApplyAndSettle(settle_cap) => (
                                IrRoiHookRequest::ReactiveApplyAndSettle {
                                    candidate: *washout,
                                    settle_cap,
                                },
                                false,
                            ),
                            ir_washout_roi::RoiReactiveAction::SettleExisting(settle_cap) => (
                                IrRoiHookRequest::ReactiveSettleExisting {
                                    candidate: *washout,
                                    settle_cap,
                                },
                                true,
                            ),
                        };
                        let outcome = on_roi(state.engine, pair, request, &mut || {
                            if let Some(hints) = &mut hints {
                                hints.retry(None, now());
                                guidance_cleared = true;
                            }
                            if let Some(boost) = &mut boost {
                                boost.clear();
                                boost_cleared = true;
                            }
                        })?;
                        let post_settle_now = now();
                        roi_applied = if is_settle_existing {
                            if outcome == irlume_camera::ir_roi::RoiApplyOutcome::Applied {
                                roi_session.record_reactive_settle(*washout);
                                true
                            } else {
                                false
                            }
                        } else {
                            roi_session.record_outcome(*washout, outcome, post_settle_now)
                        };
                        if roi_applied {
                            // Pre-ROI samples describe the old exposure.
                            brightness_tracker.clear();
                            if !guidance_cleared {
                                if let Some(hints) = &mut hints {
                                    hints.retry(None, post_settle_now);
                                }
                            }
                            if !boost_cleared {
                                if let Some(boost) = &mut boost {
                                    boost.clear();
                                }
                            }
                            state.engine.clear_pad_vote_state();
                        }
                        state.engine.check_request_active()?;
                        remaining = deadline.saturating_duration_since(post_settle_now);
                        if remaining.is_zero() {
                            state.engine.last_attempt_situation = Some(AttemptSituation::TimedOut);
                            return Err(irlume_common::Error::DeadlineExpired.into());
                        }
                        if !roi_applied && remaining < costliest_sample {
                            state.retain_facts = true;
                            return Ok(prepared);
                        }
                    }
                }
                presence_retries += 1;
                if !roi_applied
                    && matches!(retry_kind, OutcomeKind::NoFace | OutcomeKind::Uncertain)
                    && ae_convergence::ae_oscillation_retry_enabled()
                    && *exposure_retries_used < ae_convergence::MAX_AE_OSCILLATION_RETRIES
                    && brightness_tracker.is_oscillating()
                    && remaining
                        >= costliest_sample
                            .saturating_add(ae_convergence::AE_OSCILLATION_SETTLE_OVERHEAD)
                {
                    *exposure_retries_used += 1;
                    on_ae_oscillation_reset(state.engine, pair);
                    let sigma = brightness_tracker.max_sigma().unwrap_or(0.0);
                    brightness_tracker.clear();
                    irlume_common::dlog!(
                        "managed-pad: ae_oscillation_retry after {retry_kind:?} (sigma={sigma:.1}, {}ms left, costliest sample {}ms)",
                        remaining.as_millis(),
                        costliest_sample.as_millis()
                    );
                } else {
                    irlume_common::dlog!(
                        "managed-pad: held-pair presence retry {presence_retries} after {retry_kind:?} ({}ms left, costliest sample {}ms)",
                        remaining.as_millis(),
                        costliest_sample.as_millis()
                    );
                }
                if !roi_applied {
                    if let (
                        Some(boost),
                        PreparedPairAuthentication::PresenceRefused { assessment, .. }
                        | PreparedPairAuthentication::Ready(assessment),
                    ) = (&mut boost, &prepared)
                    {
                        boost.observe_assessment(assessment);
                    }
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

    /// Shared managed-pair transaction helper used by both production V4L2
    /// sessions ([`Self::managed_concurrent_attempt`]) and deterministic unit
    /// tests exercising `loader_failed` early-cancel, degradation isolation,
    /// and post-establish authorization join without camera hardware.
    #[expect(
        clippy::too_many_arguments,
        reason = "shares managed concurrent pair setup, post-establish join, and teardown across production and unit tests"
    )]
    pub(super) fn managed_concurrent_pair_transaction<'d, R, I>(
        &mut self,
        resolved_enr: &mut AttemptEnrollment<'_>,
        mut overlap_join: Option<OverlappedStreamJoin<'_>>,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        mode: &CaptureModeSelection,
        held_pair_failed: &mut bool,
        diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
        arm_pair: impl FnOnce(&irlume_camera::CaptureControl) -> irlume_common::Result<(R, I)>,
        establish_pair: impl FnOnce(&mut R, &mut I, &dyn Fn() -> bool) -> Result<(), ManagedPairError>,
        serve_pair: impl FnOnce(
            &mut R,
            &mut I,
            &mut dyn FnMut(),
        ) -> irlume_common::Result<irlume_camera::StartupWait>,
        collect_pair: impl FnOnce(
            &mut Self,
            &mut R,
            &mut I,
            &irlume_core::storage::Enrollment,
            &mut PairWindows,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
    ) -> (
        irlume_common::Result<Outcome>,
        Option<DeferredPairRelease<'d, R, I>>,
        bool,
    ) {
        self.emit_capture_setup(diagnostics);
        let mut owned = false;
        let mut release = None;
        let mut windows = PairWindows::default();
        let loader_failed = overlap_join
            .as_ref()
            .map(|join| std::sync::Arc::clone(&join.loader_failed));
        let loader_aborted = || {
            loader_failed
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
        };
        let prepared = (|| {
            self.check_request_active()
                .map_err(|error| ManagedPairError::Capture(error.into()))?;
            let control = match loader_failed.as_ref() {
                Some(flag) => self.capture_control_with_abort(std::sync::Arc::clone(flag)),
                None => self.capture_control(),
            };
            let (prepared, existed, deferred) = with_managed_pair(
                || {
                    arm_pair(&control).map_err(|error| {
                        map_managed_setup_error(
                            mode,
                            diagnostics,
                            RuntimeDegradation::PairArmFailure,
                            error,
                            loader_aborted(),
                        )
                    })
                },
                |rgb, ir| establish_pair(rgb, ir, &loader_aborted),
                |rgb, ir| {
                    // Strictly BEFORE calibrated_registration_for_live_pair,
                    // frame admission, detection, PAD, or matching: join any
                    // in-flight enrollment loader and enforce all authorization,
                    // binding, and policy gates (ADR-0029 amendment 2026-12-19),
                    // while both queues stay serviced with validated discards.
                    if let Some(join) = overlap_join.take() {
                        let mut authorized = None;
                        let served =
                            serve_pair(rgb, ir, &mut || authorized = Some((join.finish)(self)));
                        let enrollment = match authorized
                            .expect("the pair service runs the authorization once")
                        {
                            Ok(enrollment) => enrollment,
                            // A refusal or loader failure ends the request
                            // ahead of a coincident camera fault or exhaustion.
                            Err(stop) => return Err(ManagedPairError::PostJoinStop(stop)),
                        };
                        match served {
                            Ok(irlume_camera::StartupWait::Ready) => {}
                            // The arm keeps cancellation and expiry first.
                            Ok(irlume_camera::StartupWait::Exhausted) => {
                                return Err(ManagedPairError::StartupWaitExhausted);
                            }
                            Err(error) => {
                                if let Err(stop) = self.check_request_active() {
                                    return Err(ManagedPairError::PostJoinStop(Err(stop)));
                                }
                                // A genuine camera fault keeps the authorized
                                // enrollment for the sequential fallback, which
                                // then needs no second unseal.
                                resolved_enr.store(enrollment);
                                emit_capture_context(mode, self.ir_available, diagnostics);
                                return Err(map_managed_setup_error(
                                    mode,
                                    diagnostics,
                                    RuntimeDegradation::PairRateEstablishmentFailure,
                                    error,
                                    false,
                                ));
                            }
                        }
                        resolved_enr.store(enrollment);
                        // Emit deferred capture context and attempt-1
                        // schedule only after post-establish
                        // authorization succeeds, so loader failures or
                        // post-establish refusals never publish support
                        // context or capture schedules for uncaptured
                        // attempts.
                        emit_capture_context(mode, self.ir_available, diagnostics);
                        emit_attempt_schedule(mode, self.ir_available, diagnostics);
                    }
                    let enrollment = resolved_enr
                        .as_ref()
                        .expect("enrollment resolved before frame admission");
                    collect_pair(self, rgb, ir, enrollment, &mut windows)
                        .map_err(ManagedPairError::Capture)
                },
                diagnostics,
            );
            owned = existed;
            release = deferred;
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
            return (Err(error), release, false);
        }
        let prepared = match prepared {
            Ok(prepared) => Ok(prepared),
            Err(ManagedPairError::LoaderAborted) => {
                // Genuine user cancellation and deadline expiry take precedence
                // over `LoaderAborted` (recording `AttemptSituation::TimedOut`
                // on expiry).
                if let Err(error) = self.check_request_active() {
                    return (Err(error), None, false);
                }
                // Sessions already dropped inside `with_managed_pair`,
                // zero degradation telemetry emitted, `*held_pair_failed`
                // stays false: join the loader and return its real result.
                let stop = match overlap_join.take() {
                    Some(join) => match (join.finish)(self) {
                        Ok(_) => Err(irlume_common::Error::Protocol(
                            "enrollment loader aborted camera startup unexpectedly".into(),
                        )),
                        Err(stop) => stop,
                    },
                    None => Err(irlume_common::Error::Protocol(
                        "enrollment loader aborted without join handle".into(),
                    )),
                };
                if matches!(stop, Err(irlume_common::Error::DeadlineExpired)) {
                    self.last_attempt_situation = Some(AttemptSituation::TimedOut);
                }
                return (stop, None, false);
            }
            Err(ManagedPairError::StartupWaitExhausted) => {
                // Cancellation and expiry keep precedence. Sessions already
                // dropped inside `with_managed_pair`, no degradation was
                // recorded and `*held_pair_failed` stays false. A loader still
                // pending after the startup wait is not joined while the
                // caller holds the cameras; the caller releases them before it
                // drains. After the post-load service the load was already
                // joined, and nothing is collected or retried.
                if let Err(error) = self.check_request_active() {
                    return (Err(error), None, false);
                }
                return (
                    Err(irlume_common::Error::EnrollmentWaitExhausted),
                    None,
                    false,
                );
            }
            Err(ManagedPairError::PostJoinStop(stop)) => {
                // Sessions already dropped inside `with_managed_pair`,
                // zero degradation telemetry emitted, `*held_pair_failed`
                // stays false. Preserve `AttemptSituation::TimedOut` when
                // expiry ended the post-establish join.
                if matches!(stop, Err(irlume_common::Error::DeadlineExpired)) {
                    self.last_attempt_situation = Some(AttemptSituation::TimedOut);
                }
                return (stop, None, false);
            }
            Err(ManagedPairError::Capture(error)) => Err(error),
        };
        if matches!(
            &prepared,
            Ok(PreparedPairAuthentication::Ready(_)
                | PreparedPairAuthentication::PresenceRefused { .. })
        ) {
            if let Err(error) = self.check_request_active() {
                return (Err(error), release, false);
            }
        }
        let complete_vote = windows.complete_vote(&prepared);
        let outcome = match prepared {
            Ok(prepared) => {
                let enrollment = resolved_enr
                    .as_ref()
                    .expect("enrollment resolved before decision");
                self.finish_pair_authentication(
                    enrollment,
                    purpose,
                    service,
                    Ok(prepared),
                    Some(held_pair_failed),
                    diagnostics,
                )
            }
            Err(CapturePathError::ConcurrentPair(error)) => {
                self.clear_pad_vote_state();
                *held_pair_failed = true;
                Err(error)
            }
            Err(CapturePathError::Other(error)) => {
                self.clear_pad_vote_state();
                Err(error)
            }
        };
        (outcome, release, complete_vote)
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "test entry point injects arm, establish, and collect closures for overlapped stream startup tests"
    )]
    pub(super) fn authenticate_managed_concurrent_with<'d, R, I>(
        &mut self,
        resolved_enr: &mut Option<irlume_core::storage::Enrollment>,
        overlap_join: Option<OverlappedStreamJoin<'_>>,
        purpose: AuthenticationPurpose,
        service: Option<&str>,
        mode: &CaptureModeSelection,
        held_pair_failed: &mut bool,
        diagnostics: &'d dyn irlume_common::diagnostics::DiagnosticSink,
        arm_pair: impl FnOnce(&irlume_camera::CaptureControl) -> irlume_common::Result<(R, I)>,
        establish_pair: impl FnOnce(&mut R, &mut I, &dyn Fn() -> bool) -> Result<(), ManagedPairError>,
        serve_pair: impl FnOnce(
            &mut R,
            &mut I,
            &mut dyn FnMut(),
        ) -> irlume_common::Result<irlume_camera::StartupWait>,
        collect_pair: impl FnOnce(
            &mut Self,
            &mut R,
            &mut I,
            &irlume_core::storage::Enrollment,
            &mut PairWindows,
        ) -> Result<PreparedPairAuthentication, CapturePathError>,
    ) -> (
        irlume_common::Result<Outcome>,
        Option<DeferredPairRelease<'d, R, I>>,
    ) {
        let mut state = CollectionState::new(self);
        let mut slot = AttemptEnrollment::Deferred(resolved_enr);
        let (result, release, _) = state.engine.managed_concurrent_pair_transaction(
            &mut slot,
            overlap_join,
            purpose,
            service,
            mode,
            held_pair_failed,
            diagnostics,
            arm_pair,
            establish_pair,
            serve_pair,
            collect_pair,
        );
        state.retain_facts = result.is_ok();
        (result, release)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn authenticate_managed_concurrent_once<'c, 'd>(
        &mut self,
        resolved_enr: &mut AttemptEnrollment<'_>,
        overlap_join: Option<OverlappedStreamJoin<'_>>,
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
            resolved_enr,
            overlap_join,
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
        resolved_enr: &mut AttemptEnrollment<'_>,
        overlap_join: Option<OverlappedStreamJoin<'_>>,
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
        let mut prev_face_center: Option<(f32, f32)> = None;
        let stop_draining = overlap_join.as_ref().map(|join| join.stop_draining.clone());
        // One per-queue discard bound covers the startup wait and the
        // post-load authorization service.
        let budget = std::cell::Cell::new(irlume_camera::StartupDrainBudget::default());
        let (outcome, deferred, complete_vote) = self.managed_concurrent_pair_transaction(
            resolved_enr,
            overlap_join,
            purpose,
            service,
            mode,
            held_pair_failed,
            diagnostics,
            |control| {
                arm_pair_transactionally(
                    || cameras.0.session_with_control(control),
                    || cameras.1.session_for_pair_with_control(control),
                )
            },
            |rgb, ir, loader_aborted| {
                rgb.enable_retained_probe_burst();
                ir.enable_retained_probe_burst();
                // Each stream's rate evidence follows its own outcome, so
                // a stream whose window was established before its twin
                // failed still reports how (ADR-0021 telemetry). When rate
                // establishment aborted early because the overlapped
                // enrollment loader failed, suppress partial rate evidence.
                let established = irlume_camera::establish_pair_rate(rgb, ir);
                let established = established.and_then(|()| {
                    stop_draining
                        .as_deref()
                        .map_or(Ok(irlume_camera::StartupWait::Ready), |stop| {
                            let mut left = budget.get();
                            let wait =
                                irlume_camera::discard_pair_until_ready(rgb, ir, stop, &mut left);
                            budget.set(left);
                            wait
                        })
                });
                let loader_failed = loader_aborted();
                let aborted = established.is_err() && loader_failed;
                if !aborted {
                    emit_rate_evidence(
                        diagnostics,
                        [
                            rgb.diagnostic_rate_evidence(),
                            ir.diagnostic_rate_evidence(),
                        ],
                    );
                }
                let wait = established.map_err(|error| {
                    map_managed_setup_error(
                        mode,
                        diagnostics,
                        RuntimeDegradation::PairRateEstablishmentFailure,
                        error,
                        aborted,
                    )
                })?;
                startup_wait_result(wait, loader_failed)
            },
            |rgb, ir, authorize| {
                let mut left = budget.get();
                let ((), served) =
                    irlume_camera::serve_pair_while_authorizing(rgb, ir, &mut left, authorize);
                budget.set(left);
                served
            },
            |engine, rgb, ir, enrollment, windows| {
                let registration = crate::calibrated_registration_for_live_pair(
                    enrollment,
                    &engine.current_binding(),
                )
                .cloned();
                let ir_cer_floor = enrollment
                    .ir_center_edge_ratio_floor()
                    .filter(|_| engine.ir_available);
                let mut pair = (
                    rgb,
                    ir,
                    None::<SpeculativeIdentityCandidate>,
                    TrackedRoiState::default(),
                );
                engine.collect_concurrent_with_pair_roi_full(
                    &mut pair,
                    deadline,
                    |engine, (rgb, ir, speculative_candidate, tracked_roi), hint, proactive_roi| {
                        engine.prepare_managed_concurrent_sample(
                            rgb,
                            ir,
                            mode,
                            operation,
                            windows,
                            registration.clone(),
                            ir_cer_floor,
                            speculative_candidate,
                            tracked_roi,
                            proactive_roi,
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
                     (rgb, ir, speculative_candidate, tracked_roi),
                     request,
                     clear_guidance| match request {
                        IrRoiHookRequest::ProactiveApply(cand) => {
                            // Intentionally preserve retained probe frames in
                            // `ir.stream` so clean unlocks pay zero extra
                            // latency; if pre-ROI retained frames clip on
                            // Round 2, `ReactiveSettleExisting` clears both
                            // rings and drains to convergence.
                            let outcome = ir.apply_face_roi(cand.norm_bbox);
                            emit_ir_face_roi_proactive(diagnostics, outcome);
                            Ok(outcome)
                        }
                        IrRoiHookRequest::ReactiveApplyAndSettle {
                            candidate: washout,
                            settle_cap,
                        } => {
                            let outcome = ir.apply_face_roi(washout.norm_bbox);
                            if outcome == irlume_camera::ir_roi::RoiApplyOutcome::Applied {
                                // Clear any stale retry guidance (for example an earlier
                                // LookTowardCamera) once ROI retry commits and before
                                // settling, while suppressing new advice for this sample.
                                clear_guidance();
                                rgb.clear_retained_probe_frames();
                                ir.clear_retained_probe_frames();
                                engine.clear_pad_vote_state();
                                *speculative_candidate = None;
                                tracked_roi.clear();
                                let settle_deadline = Instant::now() + settle_cap;
                                trace_ir_face_roi_settle(diagnostics, || {
                                    irlume_camera::drain_pair_for_roi_settle(
                                        rgb,
                                        ir,
                                        settle_deadline,
                                    )
                                })
                                .map_err(|error| {
                                    transport_error(
                                        mode,
                                        diagnostics,
                                        RuntimeDegradation::ConcurrentCaptureFailure,
                                        error,
                                    )
                                })?;
                            } else {
                                emit_ir_face_roi(diagnostics, outcome, None);
                            }
                            Ok(outcome)
                        }
                        IrRoiHookRequest::ReactiveSettleExisting {
                            candidate: washout,
                            settle_cap,
                        } => {
                            clear_guidance();
                            rgb.clear_retained_probe_frames();
                            ir.clear_retained_probe_frames();
                            engine.clear_pad_vote_state();
                            *speculative_candidate = None;
                            tracked_roi.clear();
                            ir.refresh_pending_roi_settle_bbox(washout.norm_bbox);
                            let settle_deadline = Instant::now() + settle_cap;
                            trace_ir_face_roi_settle(diagnostics, || {
                                irlume_camera::drain_pair_for_roi_settle(rgb, ir, settle_deadline)
                            })
                            .map_err(|error| {
                                transport_error(
                                    mode,
                                    diagnostics,
                                    RuntimeDegradation::ConcurrentCaptureFailure,
                                    error,
                                )
                            })?;
                            Ok(irlume_camera::ir_roi::RoiApplyOutcome::Applied)
                        }
                    },
                    |engine, (rgb, ir, speculative_candidate, tracked_roi)| {
                        rgb.clear_retained_probe_frames();
                        ir.clear_retained_probe_frames();
                        engine.clear_pad_vote_state();
                        *speculative_candidate = None;
                        tracked_roi.clear();
                    },
                    diagnostics,
                    Instant::now,
                    exposure_retries_used,
                )
            },
        );
        let mut release = deferred.map(|owners| DeferredSessionRelease {
            owners,
            renewal: None,
        });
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
        tracked_roi: &mut TrackedRoiState,
        proactive_roi: Option<&mut Option<ir_washout_roi::IrWashoutCandidate>>,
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
        let mut speculative_result: Option<SpeculativeResultGuard<'_>> = None;
        let mut join_drain_error: Option<irlume_common::Error> = None;
        let (rgb_result, ir_result) = std::thread::scope(|scope| {
            let worker = pending_speculative.map(|candidate| {
                let active = SpeculativeActiveCheck {
                    request_cancelled: self.request_cancelled.clone(),
                    deadline: self.authentication_deadline,
                };
                let emb = &mut self.emb;
                let ir_adapter = &mut self.ir_adapter;
                spawn_guarded_speculative_worker(scope, diagnostics, move || {
                    run_speculative_pair_identity(emb, ir_adapter, candidate, &active, diagnostics)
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
            // When inter-vote drain retention lets `capture_pair_with` return
            // before Vote 4's speculative embedding finishes, keep draining
            // both held V4L2 queues while joining `worker` so neither ring
            // overflows before Vote 5 processing begins.
            let (joined_result, joined_drain_error) = join_speculative_worker_with_drain(
                worker,
                rgb_result.is_ok() && ir_result.is_ok(),
                |join_once| irlume_camera::process_pair_while_draining(rgb, ir, join_once),
            );
            speculative_result = joined_result;
            join_drain_error = joined_drain_error;
            (rgb_result, ir_result)
        });
        // Per-stream drain faults already revoke the faulted role inside
        // `process_pair_while_draining` before cancellation/deadline
        // precedence runs; keep this pair-level revocation for preflight or
        // post-processing lease faults that surface without a stream drain error.
        if let Some(error) = &join_drain_error {
            if fault_revokes_rate_evidence(error) {
                rgb.invalidate_rate_evidence();
                ir.invalidate_rate_evidence();
            }
        }
        self.check_request_active()?;
        // A simultaneous failure on the other stream cannot hide cancellation.
        let errors = [
            rgb_result.as_ref().err(),
            ir_result.as_ref().err(),
            join_drain_error.as_ref(),
        ];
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
        if let Some(error) = join_drain_error {
            return Err(capture_error(error));
        }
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
            let roi_now = Instant::now();
            let vit_scores_len = self.vit_scores.len();
            if vit_scores_len == 0 {
                tracked_roi.clear();
            }
            let roi_enabled = tracked_roi_detect_enabled() && self.det.dynamic_shapes();
            let detections = self.detect_rgb_assessment_with_roi(
                &rgb_frame,
                Some(rgb_ms),
                diagnostics,
                Some(TrackedStreamSlot {
                    slot: &mut tracked_roi.rgb,
                    enabled: roi_enabled,
                    vit_scores_len,
                    now: roi_now,
                }),
            )?;
            // Clear BOTH streams whenever RGB does not have an unambiguous
            // single YuNet face (zero-face / ADR-0016 Dark-IR transition,
            // BlazeFace rescue, or multi-face bystander) so IR runs full-frame
            // on this sample and no stale cross-stream track survives.
            let rgb_reset =
                tracked_roi.reset_if_rgb_not_single_face(&detections.0, detections.1.as_ref());
            let mut ir_requires_roi_reset = false;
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
                    tracked_ir_roi: Some((
                        TrackedStreamSlot {
                            slot: &mut tracked_roi.ir,
                            enabled: roi_enabled,
                            vit_scores_len,
                            now: roi_now,
                        },
                        &mut ir_requires_roi_reset,
                    )),
                    allow_proactive_ir_roi: proactive_roi.is_some() && vit_scores_len == 0,
                    diagnostics,
                },
                hint,
            )?;
            if rgb_reset || ir_requires_roi_reset || evidence.assessment.verdict != Verdict::Live {
                tracked_roi.clear();
            }
            let proactive_candidate = evidence.ir_proactive_roi;
            let prepared = self.prepare_pair_authentication_with_speculative(
                evidence,
                ir_cer_floor,
                speculative_enabled,
                speculative_candidate,
                speculative_result
                    .as_mut()
                    .and_then(SpeculativeResultGuard::take),
                diagnostics,
                |engine, evidence| engine.materialize_pair_identity(evidence, diagnostics),
            )?;
            if matches!(
                &prepared,
                PreparedPairAuthentication::Refused(Outcome {
                    kind: OutcomeKind::RgbPadPending,
                    ..
                })
            ) {
                if let Some(slot) = proactive_roi {
                    *slot = proactive_candidate;
                }
            } else {
                if let Some(slot) = proactive_roi {
                    *slot = None;
                }
                tracked_roi.clear();
            }
            Ok(prepared)
        })
        .map_err(capture_error)?
    }
}

#[cfg(test)]
mod speculative_join_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn slow_in_flight_worker_joins_inside_pair_drain() {
        let (release_tx, release_rx) = mpsc::channel();
        let drain_active = Arc::new(AtomicBool::new(false));
        let worker_saw_drain = Arc::new(AtomicBool::new(false));
        let drain_calls = Arc::new(AtomicUsize::new(0));

        let (result, drain_err) = std::thread::scope(|scope| {
            let draining = Arc::clone(&drain_active);
            let saw = Arc::clone(&worker_saw_drain);
            let worker = scope.spawn(move || {
                release_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("release signal from pair drain");
                saw.store(draining.load(Ordering::Acquire), Ordering::Release);
                7usize
            });
            join_speculative_worker_with_drain(Some(worker), true, |join_once| {
                drain_calls.fetch_add(1, Ordering::AcqRel);
                drain_active.store(true, Ordering::Release);
                release_tx.send(()).expect("signal worker");
                join_once();
                drain_active.store(false, Ordering::Release);
                Ok(())
            })
        });

        assert_eq!(drain_calls.load(Ordering::Acquire), 1);
        assert!(
            worker_saw_drain.load(Ordering::Acquire),
            "cameras must remain drained while an in-flight speculative worker finishes"
        );
        assert_eq!(result, Some(7));
        assert!(drain_err.is_none());
    }

    #[test]
    fn already_finished_worker_skips_pair_drain() {
        let drain_calls = AtomicUsize::new(0);
        let (result, drain_err) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| 11usize);
            let deadline = Instant::now() + WAIT_TIMEOUT;
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(worker.is_finished(), "worker must finish before join");
            join_speculative_worker_with_drain(Some(worker), true, |join_once| {
                drain_calls.fetch_add(1, Ordering::AcqRel);
                join_once();
                Ok(())
            })
        });
        assert_eq!(drain_calls.load(Ordering::Acquire), 0);
        assert_eq!(result, Some(11));
        assert!(drain_err.is_none());
    }

    #[test]
    fn failed_capture_skips_pair_drain_but_still_joins_worker() {
        let drain_calls = AtomicUsize::new(0);
        let (result, drain_err) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                13usize
            });
            join_speculative_worker_with_drain(Some(worker), false, |join_once| {
                drain_calls.fetch_add(1, Ordering::AcqRel);
                join_once();
                Ok(())
            })
        });
        assert_eq!(drain_calls.load(Ordering::Acquire), 0);
        assert_eq!(result, Some(13));
        assert!(drain_err.is_none());
    }

    #[test]
    fn absent_worker_skips_pair_drain() {
        let drain_calls = AtomicUsize::new(0);
        let (result, drain_err): (Option<usize>, _) =
            join_speculative_worker_with_drain(None, true, |join_once| {
                drain_calls.fetch_add(1, Ordering::AcqRel);
                join_once();
                Ok(())
            });
        assert_eq!(drain_calls.load(Ordering::Acquire), 0);
        assert_eq!(result, None);
        assert!(drain_err.is_none());
    }

    #[test]
    fn drain_preflight_error_before_callback_still_joins_worker_and_catches_panic() {
        let (release_tx, release_rx) = mpsc::channel();
        let (result, drain_err) = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                release_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("release signal after preflight refusal");
                19usize
            });
            join_speculative_worker_with_drain(Some(worker), true, |_join_once| {
                release_tx.send(()).expect("signal worker");
                Err(irlume_common::Error::Preempted("cancelled".into()))
            })
        });
        assert_eq!(result, Some(19));
        assert!(matches!(
            drain_err,
            Some(irlume_common::Error::Preempted(_))
        ));

        // Even if the worker panics after drain preflight refuses without running
        // the callback, the fallback join catches the panic cleanly.
        let (release_panic_tx, release_panic_rx) = mpsc::channel();
        let (panic_res, panic_drain_err): (Option<usize>, _) = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                release_panic_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("release signal for panicking worker");
                panic!("simulated worker panic after preflight refusal");
            });
            join_speculative_worker_with_drain(Some(worker), true, |_join_once| {
                release_panic_tx.send(()).expect("signal panicking worker");
                Err(irlume_common::Error::DeadlineExpired)
            })
        });
        assert_eq!(panic_res, None);
        assert!(matches!(
            panic_drain_err,
            Some(irlume_common::Error::DeadlineExpired)
        ));
    }

    #[test]
    fn worker_panic_inside_drain_returns_none_without_unwinding() {
        let (release_tx, release_rx) = mpsc::channel();
        let (result, drain_err): (Option<usize>, _) = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                release_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("release signal from drain");
                panic!("simulated Vote-4 embedding panic");
            });
            join_speculative_worker_with_drain(Some(worker), true, |join_once| {
                release_tx.send(()).expect("signal panicking worker");
                join_once();
                Ok(())
            })
        });
        assert_eq!(result, None);
        assert!(drain_err.is_none());
    }

    #[test]
    fn drain_transport_or_privacy_error_propagates_after_joining_worker() {
        let (release_tx, release_rx) = mpsc::channel();
        let (result, drain_err) = std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                release_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("release signal from drain");
                23usize
            });
            join_speculative_worker_with_drain(Some(worker), true, |join_once| {
                release_tx.send(()).expect("signal worker");
                join_once();
                Err(irlume_common::Error::PrivacyShutter(
                    "/dev/video2: shutter engaged".into(),
                ))
            })
        });
        assert_eq!(result, Some(23));
        assert!(matches!(
            drain_err,
            Some(irlume_common::Error::PrivacyShutter(_))
        ));
    }

    #[test]
    fn capture_or_drain_panic_after_worker_timing_emits_single_discarded_event() {
        use irlume_common::diagnostics::{
            DiagnosticSink, SpeculativeIdentityOutcome, TraceEventKind, TraceStage,
        };
        use std::sync::Mutex;

        #[derive(Default)]
        struct RecordingSink {
            events: Mutex<Vec<TraceEventKind>>,
        }
        impl DiagnosticSink for RecordingSink {
            fn emit_trace(&self, kind: TraceEventKind) {
                self.events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(kind);
            }
        }

        let dummy_result = || SpeculativeIdentityResult {
            rgb_norm_bbox: [0.0, 0.0, 1.0, 1.0],
            ir_norm_bbox: [0.0, 0.0, 1.0, 1.0],
            outcome: Ok(([0.0; 512], vec![0.0; 512])),
            rgb_pre_norm: None,
            ir_pre_norm: None,
            elapsed_us: 12_345,
        };

        // Case 1: worker completes and emits SpeculativeIdentityInference,
        // then capture panics before join_speculative_worker_with_drain runs.
        let sink = RecordingSink::default();
        let (done_tx, done_rx) = mpsc::channel();
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut speculative_result: Option<SpeculativeResultGuard<'_>> = None;
            std::thread::scope(|scope| {
                let sink_ref = &sink;
                let worker = Some(spawn_guarded_speculative_worker(
                    scope,
                    sink_ref,
                    move || {
                        sink_ref.emit_trace(TraceEventKind::StageTiming {
                            stage: TraceStage::SpeculativeIdentityInference,
                            elapsed_us: 12_345,
                        });
                        let res = dummy_result();
                        let _ = done_tx.send(());
                        res
                    },
                ));
                done_rx
                    .recv_timeout(WAIT_TIMEOUT)
                    .expect("worker must emit timing before capture panics");
                if std::hint::black_box(true) {
                    panic!("simulated capture panic");
                }
                let (joined, _) = join_speculative_worker_with_drain(worker, true, |join_once| {
                    join_once();
                    Ok(())
                });
                speculative_result = joined;
            });
            drop(speculative_result);
        }));
        assert!(panic_res.is_err());
        let events = sink.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 12_345,
                },
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Discarded,
                },
            ],
            "capture panic must pair SpeculativeIdentityInference with exactly one Discarded: {events:?}"
        );

        // Case 2: drain callback panics after joining the in-flight worker;
        // must still emit exactly one Discarded (neither zero nor duplicate).
        let sink = RecordingSink::default();
        let (release_tx, release_rx) = mpsc::channel();
        let drain_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut speculative_result: Option<SpeculativeResultGuard<'_>> = None;
            std::thread::scope(|scope| {
                let sink_ref = &sink;
                let worker = Some(spawn_guarded_speculative_worker(
                    scope,
                    sink_ref,
                    move || {
                        release_rx
                            .recv_timeout(WAIT_TIMEOUT)
                            .expect("release from drain");
                        sink_ref.emit_trace(TraceEventKind::StageTiming {
                            stage: TraceStage::SpeculativeIdentityInference,
                            elapsed_us: 23_456,
                        });
                        dummy_result()
                    },
                ));
                let (joined, _) = join_speculative_worker_with_drain(worker, true, |join_once| {
                    release_tx.send(()).expect("signal worker");
                    join_once();
                    panic!("simulated drain panic after join");
                });
                speculative_result = joined;
            });
            drop(speculative_result);
        }));
        assert!(drain_panic.is_err());
        let events = sink.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                TraceEventKind::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    elapsed_us: 23_456,
                },
                TraceEventKind::SpeculativeIdentity {
                    outcome: SpeculativeIdentityOutcome::Discarded,
                },
            ],
            "drain panic after join must emit exactly one Discarded: {events:?}"
        );

        // Case 3: normal return + handoff via take() emits zero extra Discarded
        // on guard drop; normal return without take() emits exactly one.
        let sink = RecordingSink::default();
        let (mut guard, drain_err) = std::thread::scope(|scope| {
            let sink_ref = &sink;
            let worker = Some(spawn_guarded_speculative_worker(
                scope,
                sink_ref,
                move || {
                    sink_ref.emit_trace(TraceEventKind::StageTiming {
                        stage: TraceStage::SpeculativeIdentityInference,
                        elapsed_us: 5_000,
                    });
                    dummy_result()
                },
            ));
            join_speculative_worker_with_drain(worker, true, |join_once| {
                join_once();
                Ok(())
            })
        });
        assert!(drain_err.is_none());
        assert!(guard
            .as_mut()
            .and_then(SpeculativeResultGuard::take)
            .is_some());
        drop(guard);
        assert_eq!(
            sink.events.lock().unwrap().as_slice(),
            &[TraceEventKind::StageTiming {
                stage: TraceStage::SpeculativeIdentityInference,
                elapsed_us: 5_000,
            }]
        );
    }
}

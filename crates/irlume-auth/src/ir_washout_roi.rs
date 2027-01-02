// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Washout-only native-IR UVC 1.50 Face-AE ROI trigger policy and session
//! controller (ADR-0048 §1, §7).

use crate::PadEvidence;
use irlume_camera::ir_roi::RoiApplyOutcome;
use irlume_liveness::Verdict;
use irlume_vision::Detection;
use std::time::{Duration, Instant};

/// Hard per-attempt cap on IR ROI control writes (ADR-0048 §7).
pub(crate) const MAX_ROI_WRITES_PER_ATTEMPT: u8 = 2;
/// Minimum IR face width fraction required before trusting a washout ROI box.
const FACE_FRAC_MIN: f32 = 0.12;
/// Maximum IR face width fraction allowed before treating the face as too close.
const FACE_FRAC_MAX: f32 = 0.75;
/// Spatial deadband for Write #2: only re-aim when overlap drops below 0.75
/// OR center shifts by more than 0.12 of the frame.
const ROI_WRITE2_IOU_MAX: f32 = 0.75;
const ROI_WRITE2_CENTER_SHIFT_MIN: f32 = 0.12;
/// Minimum cooldown between Write #1 and Write #2.
const ROI_WRITE2_COOLDOWN: Duration = Duration::from_millis(450);
/// Hard wall-clock ceiling for each inter-burst settle drain.
const ROI_SETTLE_CAP_MAX: Duration = Duration::from_millis(1_200);
/// Optical no-op circuit breaker floors: if Write #1 fails to lower saturation
/// by at least 1% AND fails to lower raw face brightness by at least 3 luma
/// units, stop issuing further ROI writes for this session.
const ROI_NOOP_SAT_IMPROVEMENT_MIN: f32 = 0.01;
const ROI_NOOP_BRIGHTNESS_DROP_MIN: f32 = 3.0;

/// Private, non-serialized IR washout ROI candidate carried internally between
/// pair assessment and inter-burst retry scheduling (ADR-0048 §1, INV-6).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct IrWashoutCandidate {
    /// Normalized `[x0, y0, x1, y1]` IR face bounding box in `[0.0..=1.0]`.
    pub(crate) norm_bbox: [f32; 4],
    /// Raw unsubtracted clipped fraction inside the IR face box.
    pub(crate) ir_saturated_frac: f32,
    /// Mean luma inside the IR face box computed on the RAW unsubtracted frame.
    pub(crate) raw_ir_face_brightness: f32,
}

/// Inputs required to evaluate ADR-0048 INV-1, INV-2, INV-3, and INV-8.
pub(crate) struct IrWashoutInputs<'a> {
    pub(crate) verdict: Verdict,
    pub(crate) stale_pair: bool,
    pub(crate) rgb_face_present: bool,
    pub(crate) rgb_pad: PadEvidence,
    pub(crate) ir_pad: PadEvidence,
    pub(crate) ir_ceiling_known: bool,
    pub(crate) ir_count: u32,
    pub(crate) ir_top: Option<&'a Detection>,
    pub(crate) ir_dims: (u32, u32),
    pub(crate) face_frac: f32,
    pub(crate) ir_saturated_frac: Option<f32>,
    pub(crate) raw_ir_face_brightness: f32,
}

/// Budget and cancellation hooks for one in-session washout ROI retry inside
/// `Engine::assess_with_fresh_pair_finish` (`enroll` and non-managed concurrent
/// `authenticate_once`; standalone `assess_prepared` passes `None`).
pub(crate) struct FreshPairRoiBudget<'a> {
    pub(crate) deadline: Instant,
    pub(crate) observer: Option<&'a dyn crate::EnrollmentObserver>,
    pub(crate) preempt_on_stop: bool,
}

/// Rollback valve: `IRLUME_IR_FACE_ROI_PROACTIVE=0` (or
/// `ir_face_roi_proactive=0` in `settings.conf`) disables proactive Round-1
/// native-IR Face-AE ROI while keeping reactive washout-only ROI active.
/// `IRLUME_IR_FACE_ROI=0` (or `ir_face_roi=0` in `settings.conf`) disables all
/// native-IR Face-AE ROI, including proactive (ADR-0048 amendment 2026-12-25).
pub(crate) fn ir_face_roi_proactive_enabled() -> bool {
    irlume_camera::ir_roi::ir_face_roi_enabled()
        && irlume_common::settings::ir_face_roi_proactive_enabled()
}

fn pad_execution_failed(evidence: PadEvidence) -> bool {
    match evidence {
        PadEvidence::Unavailable | PadEvidence::InferenceFailed => true,
        PadEvidence::Score(p) => !p.is_finite(),
        PadEvidence::Pending | PadEvidence::NotApplicable => false,
    }
}

fn validated_norm_bbox(ir_top: Option<&Detection>, ir_dims: (u32, u32)) -> Option<[f32; 4]> {
    let face = ir_top?;
    let (ir_w, ir_h) = ir_dims;
    if ir_w == 0 || ir_h == 0 || !irlume_vision::detection_is_finite(face) {
        return None;
    }
    let [x0, y0, x1, y1] = face.bbox;
    let (fw, fh) = (ir_w as f32, ir_h as f32);
    if x0 < 0.0 || y0 < 0.0 || x1 > fw || y1 > fh || x0 >= x1 || y0 >= y1 {
        return None;
    }
    let norm_bbox = [x0 / fw, y0 / fh, x1 / fw, y1 / fh];
    if !norm_bbox
        .iter()
        .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
        || norm_bbox[0] >= norm_bbox[2]
        || norm_bbox[1] >= norm_bbox[3]
    {
        return None;
    }
    Some(norm_bbox)
}

/// Evaluate whether an assessed pair satisfies all ADR-0048 washout-only
/// native-IR trigger invariants (INV-1, INV-2, INV-3, INV-8).
pub(crate) fn ir_washout_roi_candidate(inputs: &IrWashoutInputs<'_>) -> Option<IrWashoutCandidate> {
    // INV-1: Uncertain only (never Live or any Spoof class), non-stale pair,
    // known exposure ceiling (never ExposureUnmeasurable).
    if inputs.verdict != Verdict::Uncertain || inputs.stale_pair || !inputs.ir_ceiling_known {
        return None;
    }
    // INV-8: Exclude single-shot ADR-0016 SecureDark (!has_rgb && has_ir).
    if !inputs.rgb_face_present {
        return None;
    }
    // INV-2: Never fire when either PAD model recorded an execution failure.
    if pad_execution_failed(inputs.rgb_pad) || pad_execution_failed(inputs.ir_pad) {
        return None;
    }
    // INV-3: Single unambiguous native-IR face (including BlazeFace rescue)
    // within [0.12, 0.75] face_frac.
    if inputs.ir_count != 1
        || !inputs.face_frac.is_finite()
        || !(FACE_FRAC_MIN..=FACE_FRAC_MAX).contains(&inputs.face_frac)
    {
        return None;
    }
    // INV-1 & INV-2: Raw unsubtracted clipping strictly above the 10% limit.
    let sat = inputs.ir_saturated_frac?;
    if !sat.is_finite()
        || sat <= irlume_liveness::IR_SATURATED_FRAC_MAX
        || !inputs.raw_ir_face_brightness.is_finite()
    {
        return None;
    }
    let norm_bbox = validated_norm_bbox(inputs.ir_top, inputs.ir_dims)?;
    Some(IrWashoutCandidate {
        norm_bbox,
        ir_saturated_frac: sat,
        raw_ir_face_brightness: inputs.raw_ir_face_brightness,
    })
}

/// Closed `IRLUME_LOG=debug` skip tag for `ir_count != 1` (shared with
/// [`proactive_skip_tag`] so callers can distinguish ambiguous BlazeFace
/// rescues without duplicating the string literal).
pub(crate) const PROACTIVE_SKIP_IR_FACE_COUNT: &str = "ir_face_count";

/// Resolve the closed `IRLUME_LOG=debug` tag for a skipped Round-1 proactive
/// ROI check, mapping synthetic `ir_count = 2` from an ambiguous BlazeFace
/// rescue to `"ambiguous_blaze_rescue"` while preserving earlier gate reasons.
pub(crate) fn proactive_skip_tag(
    reason: &'static str,
    ambiguous_blaze_rescue: bool,
) -> &'static str {
    if ambiguous_blaze_rescue && reason == PROACTIVE_SKIP_IR_FACE_COUNT {
        "ambiguous_blaze_rescue"
    } else {
        reason
    }
}

/// Evaluate whether an assessed pair satisfies all ADR-0048 proactive Round-1
/// native-IR trigger invariants (amendment 2026-12-25), returning a closed,
/// measurement-free `&'static str` gate tag on skip for `IRLUME_LOG=debug`.
///
/// Admits only a clean `Verdict::Live` visible+IR pair (never `Spoof`,
/// `SpoofNoIrFace`, `Uncertain`, `SecureDark`, or `ExposureUnmeasurable`) with
/// `rgb_pad` `Pending` or finite `Score < VIT_PAD_THRESHOLD`, passing finite
/// IR PAD (`< IR_PAD_THRESHOLD`), no PAD execution failure, a single
/// unambiguous native-IR face within `[0.12, 0.75]` `face_frac`, and raw
/// unsubtracted clipping `<= 0.10`. Callers additionally restrict use to
/// managed concurrent authentication and `Request::VerifyTest` on Round 1
/// (`OutcomeKind::RgbPadPending`) before any ROI write has been issued.
pub(crate) fn evaluate_proactive_roi_candidate(
    inputs: &IrWashoutInputs<'_>,
) -> Result<IrWashoutCandidate, &'static str> {
    if !ir_face_roi_proactive_enabled() {
        return Err("disabled");
    }
    // Clean Live pair only, non-stale, known exposure ceiling.
    if inputs.verdict != Verdict::Live {
        return Err("non_live_verdict");
    }
    if inputs.stale_pair {
        return Err("stale_pair");
    }
    if !inputs.ir_ceiling_known {
        return Err("ir_ceiling_unknown");
    }
    // Never fire on ADR-0016 SecureDark (!rgb_face_present).
    if !inputs.rgb_face_present {
        return Err("no_rgb_face");
    }
    // Never fire when either PAD model failed, RGB PAD is not applicable or
    // already at/above VIT_PAD_THRESHOLD, or IR PAD did not produce a passing
    // score below IR_PAD_THRESHOLD.
    match inputs.rgb_pad {
        PadEvidence::Pending => {}
        PadEvidence::Score(p) if p.is_finite() && p < crate::VIT_PAD_THRESHOLD => {}
        PadEvidence::Score(_) => return Err("rgb_pad_not_passing"),
        PadEvidence::Unavailable | PadEvidence::InferenceFailed | PadEvidence::NotApplicable => {
            return Err("rgb_pad_unavailable");
        }
    }
    if pad_execution_failed(inputs.ir_pad) {
        return Err("ir_pad_failed");
    }
    if !matches!(
        inputs.ir_pad,
        PadEvidence::Score(p) if p.is_finite() && p < crate::IR_PAD_THRESHOLD
    ) {
        return Err("ir_pad_not_passing");
    }
    // INV-3: Single unambiguous native-IR face within [0.12, 0.75] face_frac.
    if inputs.ir_count != 1 {
        return Err(PROACTIVE_SKIP_IR_FACE_COUNT);
    }
    if !inputs.face_frac.is_finite() || !(FACE_FRAC_MIN..=FACE_FRAC_MAX).contains(&inputs.face_frac)
    {
        return Err("face_frac_out_of_range");
    }
    // Raw unsubtracted clipping at or below the 10% limit; anything strictly
    // above 10% is handled by the reactive washout path.
    let sat = inputs
        .ir_saturated_frac
        .ok_or("ir_saturated_frac_missing")?;
    if !sat.is_finite() || !(0.0..=irlume_liveness::IR_SATURATED_FRAC_MAX).contains(&sat) {
        return Err("ir_saturated_frac_out_of_range");
    }
    if !inputs.raw_ir_face_brightness.is_finite() {
        return Err("invalid_raw_brightness");
    }
    let norm_bbox = validated_norm_bbox(inputs.ir_top, inputs.ir_dims).ok_or("invalid_bbox")?;
    Ok(IrWashoutCandidate {
        norm_bbox,
        ir_saturated_frac: sat,
        raw_ir_face_brightness: inputs.raw_ir_face_brightness,
    })
}

fn bbox_iou(a: [f32; 4], b: [f32; 4]) -> f32 {
    let ix0 = a[0].max(b[0]);
    let iy0 = a[1].max(b[1]);
    let ix1 = a[2].min(b[2]);
    let iy1 = a[3].min(b[3]);
    let inter = (ix1 - ix0).max(0.0) * (iy1 - iy0).max(0.0);
    let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
    let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
    let union = area_a + area_b - inter;
    if union > 0.0 && union.is_finite() {
        inter / union
    } else {
        0.0
    }
}

fn bbox_center_shift(a: [f32; 4], b: [f32; 4]) -> f32 {
    let acx = (a[0] + a[2]) * 0.5;
    let acy = (a[1] + a[3]) * 0.5;
    let bcx = (b[0] + b[2]) * 0.5;
    let bcy = (b[1] + b[3]) * 0.5;
    (acx - bcx).hypot(acy - bcy)
}

/// Compute the bounded inter-burst settle wall-clock cap
/// `min(1_200 ms, remaining / 3)`, returning `None` when remaining deadline
/// budget cannot fit `settle_cap + costliest_sample`.
pub(crate) fn roi_settle_cap(remaining: Duration, costliest_sample: Duration) -> Option<Duration> {
    let cap = ROI_SETTLE_CAP_MAX.min(remaining / 3);
    if cap.is_zero() || remaining < cap.saturating_add(costliest_sample) {
        return None;
    }
    Some(cap)
}

/// Reactive action planned by [`IrWashoutRoiSession::plan_reactive`] on a
/// clipped washout round (`Uncertain` with `ir_saturated_frac > 0.10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoiReactiveAction {
    /// Issue a V4L2 `CT_REGION_OF_INTEREST` write (`Write #1` on a fresh
    /// session, or `Write #2` after cooldown when the face shifted past
    /// deadband) followed by a bounded settle drain.
    ApplyAndSettle(Duration),
    /// Round 1 already applied a proactive ROI for the same face box (within
    /// spatial deadband) without settling: skip a redundant identical
    /// `VIDIOC_S_EXT_CTRLS` write and run one bounded settle drain, recording
    /// this clipped round as the washout baseline for any later no-op check.
    SettleExisting(Duration),
}

#[derive(Clone, Copy, Debug)]
struct WashoutBaseline {
    ir_saturated_frac: f32,
    raw_ir_face_brightness: f32,
}

#[derive(Clone, Copy, Debug)]
struct AppliedRecord {
    candidate: IrWashoutCandidate,
    applied_at: Instant,
    /// Clipped washout baseline (`Some` after a settled reactive write or
    /// post-proactive settle drain; `None` after an unsettled clean proactive
    /// Round-1 write so mid-convergence Round-2 clipping never compares
    /// against Round 1's clean pre-overshoot saturation).
    washout_baseline: Option<WashoutBaseline>,
}

/// Session-scoped inter-burst controller enforcing proactive Round-1 gating,
/// Write #1/#2 budget, spatial deadband, 450 ms cooldown, and raw-brightness/
/// clipping no-op circuit breaking (ADR-0048 §7, amendment 2026-12-25, INV-4).
#[derive(Default)]
pub(crate) struct IrWashoutRoiSession {
    writes: u8,
    proactive_attempted: bool,
    last_applied: Option<AppliedRecord>,
    circuit_broken: Option<&'static str>,
}

impl IrWashoutRoiSession {
    /// Whether this session may issue a single fire-and-forget proactive
    /// Round-1 ROI write (enabled via settings/env, 0 writes so far, never previously
    /// attempted proactively, and no session circuit breaker tripped).
    pub(crate) fn should_apply_proactive(&self) -> bool {
        ir_face_roi_proactive_enabled()
            && self.circuit_broken.is_none()
            && self.writes == 0
            && !self.proactive_attempted
    }

    /// Record the outcome of a proactive Round-1 fire-and-forget ROI write.
    ///
    /// On `Applied`, records `writes = 1` with `washout_baseline = None` so a
    /// subsequent mid-convergence clipped Round 2 settles cleanly instead of
    /// falsely tripping `roi_circuit_breaker=noop` against Round 1's clean
    /// saturation. On `Unsupported`/`Disabled`/`CircuitBroken`, trips the
    /// session circuit breaker so zero further ROI probes or writes run.
    pub(crate) fn record_proactive_outcome(
        &mut self,
        cand: IrWashoutCandidate,
        outcome: RoiApplyOutcome,
        now: Instant,
    ) -> bool {
        self.proactive_attempted = true;
        match outcome {
            RoiApplyOutcome::Applied => {
                self.writes = self.writes.saturating_add(1);
                self.last_applied = Some(AppliedRecord {
                    candidate: cand,
                    applied_at: now,
                    washout_baseline: None,
                });
                true
            }
            RoiApplyOutcome::Disabled | RoiApplyOutcome::Unsupported => {
                self.circuit_broken = Some("unsupported");
                false
            }
            RoiApplyOutcome::CircuitBroken(reason) => {
                self.circuit_broken = Some(reason);
                false
            }
            RoiApplyOutcome::Rejected | RoiApplyOutcome::Contended => false,
        }
    }

    /// Plan reactive washout recovery on a clipped `Uncertain` round.
    pub(crate) fn plan_reactive(
        &mut self,
        cand: IrWashoutCandidate,
        now: Instant,
        remaining: Duration,
        costliest_sample: Duration,
    ) -> Option<RoiReactiveAction> {
        if self.circuit_broken.is_some() || self.writes >= MAX_ROI_WRITES_PER_ATTEMPT {
            return None;
        }
        if let Some(prev) = self.last_applied {
            let iou = bbox_iou(prev.candidate.norm_bbox, cand.norm_bbox);
            let shift = bbox_center_shift(prev.candidate.norm_bbox, cand.norm_bbox);
            let within_deadband = iou >= ROI_WRITE2_IOU_MAX && shift <= ROI_WRITE2_CENTER_SHIFT_MIN;

            if let Some(baseline) = prev.washout_baseline {
                // Optical no-op/inversion circuit breaker evaluated strictly
                // against a prior clipped washout baseline on raw unsubtracted
                // face brightness and clipping fraction.
                if cand.ir_saturated_frac
                    >= baseline.ir_saturated_frac - ROI_NOOP_SAT_IMPROVEMENT_MIN
                    && cand.raw_ir_face_brightness
                        >= baseline.raw_ir_face_brightness - ROI_NOOP_BRIGHTNESS_DROP_MIN
                {
                    self.circuit_broken = Some("noop");
                    irlume_common::dlog!("ir-roi: roi_circuit_breaker=noop");
                    return None;
                }
                if now.saturating_duration_since(prev.applied_at) < ROI_WRITE2_COOLDOWN {
                    return None;
                }
                if within_deadband {
                    return None;
                }
                return roi_settle_cap(remaining, costliest_sample)
                    .map(RoiReactiveAction::ApplyAndSettle);
            }

            // Prior write was an unsettled clean proactive Round-1 write:
            // never compare against its pre-overshoot saturation.
            if within_deadband {
                return roi_settle_cap(remaining, costliest_sample)
                    .map(RoiReactiveAction::SettleExisting);
            }
            if now.saturating_duration_since(prev.applied_at) < ROI_WRITE2_COOLDOWN {
                return None;
            }
            return roi_settle_cap(remaining, costliest_sample)
                .map(RoiReactiveAction::ApplyAndSettle);
        }
        roi_settle_cap(remaining, costliest_sample).map(RoiReactiveAction::ApplyAndSettle)
    }

    #[cfg(test)]
    pub(crate) fn should_apply(
        &mut self,
        cand: IrWashoutCandidate,
        now: Instant,
        remaining: Duration,
        costliest_sample: Duration,
    ) -> Option<Duration> {
        match self.plan_reactive(cand, now, remaining, costliest_sample) {
            Some(RoiReactiveAction::ApplyAndSettle(cap)) => Some(cap),
            Some(RoiReactiveAction::SettleExisting(_)) | None => None,
        }
    }

    pub(crate) fn record_outcome(
        &mut self,
        cand: IrWashoutCandidate,
        outcome: RoiApplyOutcome,
        now: Instant,
    ) -> bool {
        match outcome {
            RoiApplyOutcome::Applied => {
                self.writes = self.writes.saturating_add(1);
                self.last_applied = Some(AppliedRecord {
                    candidate: cand,
                    applied_at: now,
                    washout_baseline: Some(WashoutBaseline {
                        ir_saturated_frac: cand.ir_saturated_frac,
                        raw_ir_face_brightness: cand.raw_ir_face_brightness,
                    }),
                });
                true
            }
            RoiApplyOutcome::Disabled | RoiApplyOutcome::Unsupported => {
                self.circuit_broken = Some("unsupported");
                false
            }
            RoiApplyOutcome::CircuitBroken(reason) => {
                self.circuit_broken = Some(reason);
                false
            }
            RoiApplyOutcome::Rejected | RoiApplyOutcome::Contended => false,
        }
    }

    /// Record completion of a post-proactive reactive settle drain that did
    /// not issue a second V4L2 write (`RoiReactiveAction::SettleExisting`),
    /// establishing the clipped washout baseline for any subsequent optical
    /// no-op check while preserving the Write #2 budget, the hardware's
    /// actual Round-1 ROI box (`candidate`), and its original write timestamp
    /// (`applied_at`).
    pub(crate) fn record_reactive_settle(&mut self, cand: IrWashoutCandidate) {
        if let Some(prev) = self.last_applied.as_mut() {
            prev.washout_baseline = Some(WashoutBaseline {
                ir_saturated_frac: cand.ir_saturated_frac,
                raw_ir_face_brightness: cand.raw_ir_face_brightness,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn writes(&self) -> u8 {
        self.writes
    }

    #[cfg(test)]
    pub(crate) fn circuit_breaker(&self) -> Option<&'static str> {
        self.circuit_broken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_ir_face() -> Detection {
        Detection {
            score: 0.92,
            bbox: [160.0, 80.0, 480.0, 320.0],
            landmarks: [
                (260.0, 160.0),
                (380.0, 160.0),
                (320.0, 200.0),
                (275.0, 260.0),
                (365.0, 260.0),
            ],
        }
    }

    fn base_washout_inputs(face: &Detection) -> IrWashoutInputs<'_> {
        IrWashoutInputs {
            verdict: Verdict::Uncertain,
            stale_pair: false,
            rgb_face_present: true,
            rgb_pad: PadEvidence::Pending,
            ir_pad: PadEvidence::Score(0.15),
            ir_ceiling_known: true,
            ir_count: 1,
            ir_top: Some(face),
            ir_dims: (640, 400),
            face_frac: 0.50,
            ir_saturated_frac: Some(0.28),
            raw_ir_face_brightness: 232.0,
        }
    }

    #[test]
    fn ir_washout_roi_rejects_spoof_no_ir_face_even_with_rgb_face() {
        let face = valid_ir_face();
        let mut inputs = base_washout_inputs(&face);
        inputs.verdict = Verdict::Spoof;
        assert_eq!(ir_washout_roi_candidate(&inputs), None);

        inputs.verdict = Verdict::Live;
        assert_eq!(ir_washout_roi_candidate(&inputs), None);

        // Policy A permanently blocked: RGB face with no IR face never triggers.
        inputs.verdict = Verdict::Uncertain;
        inputs.ir_count = 0;
        inputs.ir_top = None;
        assert_eq!(ir_washout_roi_candidate(&inputs), None);
    }

    #[test]
    fn ir_washout_roi_rejects_secure_dark_without_rgb_face() {
        let face = valid_ir_face();
        let mut inputs = base_washout_inputs(&face);
        inputs.rgb_face_present = false;
        assert_eq!(ir_washout_roi_candidate(&inputs), None);
    }

    #[test]
    fn ir_washout_roi_rejects_exposure_unmeasurable_stale_pair_and_pad_failure() {
        let face = valid_ir_face();

        let mut unmeasurable = base_washout_inputs(&face);
        unmeasurable.ir_ceiling_known = false;
        assert_eq!(ir_washout_roi_candidate(&unmeasurable), None);

        let mut stale = base_washout_inputs(&face);
        stale.stale_pair = true;
        assert_eq!(ir_washout_roi_candidate(&stale), None);

        let mut not_clipped = base_washout_inputs(&face);
        not_clipped.ir_saturated_frac = Some(irlume_liveness::IR_SATURATED_FRAC_MAX);
        assert_eq!(ir_washout_roi_candidate(&not_clipped), None);

        for bad_pad in [
            PadEvidence::Unavailable,
            PadEvidence::InferenceFailed,
            PadEvidence::Score(f32::NAN),
        ] {
            let mut rgb_fail = base_washout_inputs(&face);
            rgb_fail.rgb_pad = bad_pad;
            assert_eq!(ir_washout_roi_candidate(&rgb_fail), None);

            let mut ir_fail = base_washout_inputs(&face);
            ir_fail.ir_pad = bad_pad;
            assert_eq!(ir_washout_roi_candidate(&ir_fail), None);
        }
    }

    #[test]
    fn ir_washout_roi_rejects_multiface_or_out_of_range_face_frac() {
        let face = valid_ir_face();

        let mut multi = base_washout_inputs(&face);
        multi.ir_count = 2;
        assert_eq!(ir_washout_roi_candidate(&multi), None);

        let mut too_small = base_washout_inputs(&face);
        too_small.face_frac = 0.11;
        assert_eq!(ir_washout_roi_candidate(&too_small), None);

        let mut too_large = base_washout_inputs(&face);
        too_large.face_frac = 0.76;
        assert_eq!(ir_washout_roi_candidate(&too_large), None);
    }

    #[test]
    fn ir_washout_roi_accepts_clipped_uncertain_including_blazeface_rescue_and_uses_raw_brightness()
    {
        // BlazeFace rescue yields ir_count == 1 with ir_top = Some(face),
        // rgb_face_present = true (even when embedding was deferred), and raw
        // unsubtracted brightness distinct from ambient-subtracted brightness.
        let face = valid_ir_face();
        let inputs = base_washout_inputs(&face);
        let cand = ir_washout_roi_candidate(&inputs).expect("valid washout candidate");
        assert_eq!(cand.norm_bbox, [0.25, 0.20, 0.75, 0.80]);
        assert!((cand.ir_saturated_frac - 0.28).abs() < 1e-6);
        assert!((cand.raw_ir_face_brightness - 232.0).abs() < 1e-6);
    }

    #[test]
    fn ir_washout_roi_session_enforces_max_2_writes_deadband_cooldown_and_noop_breaker() {
        let t0 = Instant::now();
        let remaining = Duration::from_secs(6);
        let sample_cost = Duration::from_millis(300);

        let c1 = IrWashoutCandidate {
            norm_bbox: [0.25, 0.20, 0.75, 0.80],
            ir_saturated_frac: 0.30,
            raw_ir_face_brightness: 235.0,
        };

        // 1. Happy Write #1 -> cooldown blocks early Write #2 -> small jitter
        //    blocked by deadband -> shifted & improved box allows Write #2 ->
        //    Write #3 blocked by MAX_ROI_WRITES_PER_ATTEMPT = 2.
        let mut session = IrWashoutRoiSession::default();
        assert_eq!(
            session.should_apply(c1, t0, remaining, sample_cost),
            Some(Duration::from_millis(1_200))
        );
        assert!(session.record_outcome(c1, RoiApplyOutcome::Applied, t0));

        // Cooldown (< 450 ms) blocks Write #2 even with improved clipping + big shift.
        let shifted_improved = IrWashoutCandidate {
            norm_bbox: [0.40, 0.20, 0.90, 0.80],
            ir_saturated_frac: 0.22,
            raw_ir_face_brightness: 215.0,
        };
        assert_eq!(
            session.should_apply(
                shifted_improved,
                t0 + Duration::from_millis(200),
                remaining,
                sample_cost,
            ),
            None
        );

        // After 450 ms cooldown, nearly identical box (IoU >= 0.75, shift <= 0.12)
        // stays blocked by spatial deadband.
        let minor_jitter = IrWashoutCandidate {
            norm_bbox: [0.26, 0.20, 0.76, 0.80],
            ir_saturated_frac: 0.22,
            raw_ir_face_brightness: 215.0,
        };
        assert_eq!(
            session.should_apply(
                minor_jitter,
                t0 + Duration::from_millis(500),
                remaining,
                sample_cost,
            ),
            None
        );

        // Shifted + improved after cooldown allows Write #2.
        assert!(session
            .should_apply(
                shifted_improved,
                t0 + Duration::from_millis(500),
                remaining,
                sample_cost,
            )
            .is_some());
        assert!(session.record_outcome(
            shifted_improved,
            RoiApplyOutcome::Applied,
            t0 + Duration::from_millis(500),
        ));

        // Write #3 always blocked by hard cap of 2.
        let shifted_again = IrWashoutCandidate {
            norm_bbox: [0.05, 0.20, 0.55, 0.80],
            ir_saturated_frac: 0.15,
            raw_ir_face_brightness: 195.0,
        };
        assert_eq!(
            session.should_apply(
                shifted_again,
                t0 + Duration::from_millis(1_200),
                remaining,
                sample_cost,
            ),
            None
        );

        // 2. Optical no-op breaker: Write #1 fails to lower saturation by >= 1%
        //    AND fails to lower raw brightness by >= 3 -> trips "noop" breaker.
        let mut noop_session = IrWashoutRoiSession::default();
        assert!(noop_session
            .should_apply(c1, t0, remaining, sample_cost)
            .is_some());
        assert!(noop_session.record_outcome(c1, RoiApplyOutcome::Applied, t0));
        let unchanged = IrWashoutCandidate {
            norm_bbox: [0.40, 0.20, 0.90, 0.80],
            ir_saturated_frac: 0.295,      // only 0.5% drop (< 1%)
            raw_ir_face_brightness: 233.0, // only 2.0 drop (< 3.0)
        };
        assert_eq!(
            noop_session.should_apply(
                unchanged,
                t0 + Duration::from_millis(600),
                remaining,
                sample_cost,
            ),
            None
        );
        assert_eq!(noop_session.circuit_breaker(), Some("noop"));

        // 3. Insufficient remaining deadline (< settle_cap + costliest_sample) skips.
        let mut tight = IrWashoutRoiSession::default();
        assert_eq!(
            tight.should_apply(
                c1,
                t0,
                Duration::from_millis(500),
                Duration::from_millis(400),
            ),
            None
        );
    }

    struct RestoreRoiEnv {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl RestoreRoiEnv {
        fn set(key: &'static str, val: Option<&str>) -> Self {
            let prev = std::env::var_os(key);
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
            Self { key, prev }
        }
    }

    impl Drop for RestoreRoiEnv {
        fn drop(&mut self) {
            match self.prev.as_ref() {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn base_proactive_inputs(face: &Detection) -> IrWashoutInputs<'_> {
        IrWashoutInputs {
            verdict: Verdict::Live,
            stale_pair: false,
            rgb_face_present: true,
            rgb_pad: PadEvidence::Score(0.12),
            ir_pad: PadEvidence::Score(0.10),
            ir_ceiling_known: true,
            ir_count: 1,
            ir_top: Some(face),
            ir_dims: (640, 400),
            face_frac: 0.40,
            ir_saturated_frac: Some(0.02),
            raw_ir_face_brightness: 145.0,
        }
    }

    #[test]
    fn ir_proactive_roi_env_valves_honor_proactive_and_master_zero_rollback() {
        let _guard = crate::tests::env_guard();
        let _cfg = crate::tests::empty_config_dir();
        let _m = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", None);
        let _p = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);
        assert!(ir_face_roi_proactive_enabled());

        {
            let _p0 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("0"));
            assert!(!ir_face_roi_proactive_enabled());
        }
        {
            let _p0_ws = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some(" 0 "));
            assert!(!ir_face_roi_proactive_enabled());
        }
        {
            let _p1 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("1"));
            assert!(ir_face_roi_proactive_enabled());
            // Master IRLUME_IR_FACE_ROI=0 disables proactive even when proactive=1.
            let _m0 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", Some("0"));
            assert!(!ir_face_roi_proactive_enabled());
        }
    }

    #[test]
    fn ir_proactive_roi_reads_settings_conf_live_with_env_and_master_precedence() {
        let _guard = crate::tests::env_guard();
        let _cfg = crate::tests::empty_config_dir();
        let cfg_dir = std::path::PathBuf::from(
            std::env::var_os("IRLUME_CONFIG_DIR").expect("empty_config_dir sets IRLUME_CONFIG_DIR"),
        );
        let settings_path = cfg_dir.join("settings.conf");
        let _m = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", None);
        let _p = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);
        let face = valid_ir_face();

        // Built-in defaults enable both reactive washout and proactive Round-1 ROI.
        assert!(irlume_camera::ir_roi::ir_face_roi_enabled());
        assert!(ir_face_roi_proactive_enabled());
        assert!(evaluate_proactive_roi_candidate(&base_proactive_inputs(&face)).is_ok());
        assert!(ir_washout_roi_candidate(&base_washout_inputs(&face)).is_some());

        // settings.conf `ir_face_roi_proactive=0` disables proactive while keeping
        // reactive washout-only ROI active.
        std::fs::write(&settings_path, "ir_face_roi_proactive=0\n").unwrap();
        assert!(irlume_camera::ir_roi::ir_face_roi_enabled());
        assert!(!ir_face_roi_proactive_enabled());
        assert_eq!(
            evaluate_proactive_roi_candidate(&base_proactive_inputs(&face)),
            Err("disabled")
        );
        assert!(ir_washout_roi_candidate(&base_washout_inputs(&face)).is_some());
        assert!(!IrWashoutRoiSession::default().should_apply_proactive());

        // IRLUME_IR_FACE_ROI_PROACTIVE=1 overrides settings.conf `ir_face_roi_proactive=0`.
        {
            let _p1 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("1"));
            assert!(ir_face_roi_proactive_enabled());
            assert!(evaluate_proactive_roi_candidate(&base_proactive_inputs(&face)).is_ok());
        }

        // Master `ir_face_roi=0` in settings.conf disables both reactive and proactive,
        // even when `ir_face_roi_proactive=1` in settings.conf or env.
        std::fs::write(&settings_path, "ir_face_roi=0\nir_face_roi_proactive=1\n").unwrap();
        assert!(!irlume_camera::ir_roi::ir_face_roi_enabled());
        assert!(!ir_face_roi_proactive_enabled());
        assert!(irlume_common::settings::ir_face_roi_proactive_enabled());
        assert_eq!(
            evaluate_proactive_roi_candidate(&base_proactive_inputs(&face)),
            Err("disabled")
        );
        {
            let _p1 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("1"));
            assert!(!irlume_camera::ir_roi::ir_face_roi_enabled());
            assert!(!ir_face_roi_proactive_enabled());
        }
        {
            let _m1 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", Some("1"));
            assert!(irlume_camera::ir_roi::ir_face_roi_enabled());
            assert!(ir_face_roi_proactive_enabled());
        }

        // Master `IRLUME_IR_FACE_ROI=0` in env disables both even when settings.conf
        // enables both and `IRLUME_IR_FACE_ROI_PROACTIVE=1`.
        std::fs::write(&settings_path, "ir_face_roi=1\nir_face_roi_proactive=1\n").unwrap();
        assert!(irlume_camera::ir_roi::ir_face_roi_enabled());
        assert!(ir_face_roi_proactive_enabled());
        {
            let _m0 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", Some("0"));
            let _p1 = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("1"));
            assert!(!irlume_camera::ir_roi::ir_face_roi_enabled());
            assert!(!ir_face_roi_proactive_enabled());
            assert_eq!(
                evaluate_proactive_roi_candidate(&base_proactive_inputs(&face)),
                Err("disabled")
            );
        }
    }

    #[test]
    fn ir_proactive_roi_enforces_all_admission_and_rejection_gates() {
        let _guard = crate::tests::env_guard();
        let _cfg = crate::tests::empty_config_dir();
        let _m = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", None);
        let _p = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);
        let face = valid_ir_face();

        // Clean Live pair at sat <= 0.10 (including exact boundary 0.10) is admitted.
        let clean = base_proactive_inputs(&face);
        let cand = evaluate_proactive_roi_candidate(&clean).expect("clean Round-1 pair admitted");
        assert_eq!(cand.norm_bbox, [0.25, 0.20, 0.75, 0.80]);
        assert!((cand.ir_saturated_frac - 0.02).abs() < 1e-6);

        let mut boundary_sat = base_proactive_inputs(&face);
        boundary_sat.ir_saturated_frac = Some(irlume_liveness::IR_SATURATED_FRAC_MAX);
        assert!(evaluate_proactive_roi_candidate(&boundary_sat).is_ok());

        // Pending RGB PAD and passing finite RGB PAD (< VIT_PAD_THRESHOLD)
        // also admitted on clean Live pair.
        let mut pending_rgb = base_proactive_inputs(&face);
        pending_rgb.rgb_pad = PadEvidence::Pending;
        assert!(evaluate_proactive_roi_candidate(&pending_rgb).is_ok());

        let mut passing_rgb = base_proactive_inputs(&face);
        passing_rgb.rgb_pad = PadEvidence::Score(0.54);
        assert!(evaluate_proactive_roi_candidate(&passing_rgb).is_ok());

        // Non-Live verdicts (Spoof, SpoofNoIrFace-style, Uncertain) rejected.
        for bad_verdict in [Verdict::Spoof, Verdict::Uncertain] {
            let mut v = base_proactive_inputs(&face);
            v.verdict = bad_verdict;
            assert_eq!(
                evaluate_proactive_roi_candidate(&v),
                Err("non_live_verdict")
            );
        }

        // Policy A permanently blocked: missing IR face never triggers.
        let mut no_ir = base_proactive_inputs(&face);
        no_ir.ir_count = 0;
        no_ir.ir_top = None;
        assert_eq!(
            evaluate_proactive_roi_candidate(&no_ir),
            Err(PROACTIVE_SKIP_IR_FACE_COUNT)
        );

        // SecureDark (!rgb_face_present) rejected.
        let mut dark = base_proactive_inputs(&face);
        dark.rgb_face_present = false;
        assert_eq!(evaluate_proactive_roi_candidate(&dark), Err("no_rgb_face"));

        // ExposureUnmeasurable (ir_ceiling_known = false) and stale pair rejected.
        let mut unmeasurable = base_proactive_inputs(&face);
        unmeasurable.ir_ceiling_known = false;
        assert_eq!(
            evaluate_proactive_roi_candidate(&unmeasurable),
            Err("ir_ceiling_unknown")
        );

        let mut stale = base_proactive_inputs(&face);
        stale.stale_pair = true;
        assert_eq!(evaluate_proactive_roi_candidate(&stale), Err("stale_pair"));

        // PAD execution failures, non-applicable or failing RGB PAD
        // (>= VIT_PAD_THRESHOLD), and failing/missing IR PAD rejected.
        for (bad_rgb, expected) in [
            (PadEvidence::Unavailable, "rgb_pad_unavailable"),
            (PadEvidence::InferenceFailed, "rgb_pad_unavailable"),
            (PadEvidence::NotApplicable, "rgb_pad_unavailable"),
            (PadEvidence::Score(f32::NAN), "rgb_pad_not_passing"),
            (
                PadEvidence::Score(crate::VIT_PAD_THRESHOLD),
                "rgb_pad_not_passing",
            ),
            (PadEvidence::Score(0.80), "rgb_pad_not_passing"),
        ] {
            let mut rgb_bad = base_proactive_inputs(&face);
            rgb_bad.rgb_pad = bad_rgb;
            assert_eq!(evaluate_proactive_roi_candidate(&rgb_bad), Err(expected));
        }
        for (bad_ir, expected) in [
            (PadEvidence::Unavailable, "ir_pad_failed"),
            (PadEvidence::InferenceFailed, "ir_pad_failed"),
            (PadEvidence::Score(f32::NAN), "ir_pad_failed"),
            (PadEvidence::Pending, "ir_pad_not_passing"),
            (PadEvidence::NotApplicable, "ir_pad_not_passing"),
            (
                PadEvidence::Score(crate::IR_PAD_THRESHOLD),
                "ir_pad_not_passing",
            ),
            (PadEvidence::Score(0.95), "ir_pad_not_passing"),
        ] {
            let mut ir_bad = base_proactive_inputs(&face);
            ir_bad.ir_pad = bad_ir;
            assert_eq!(evaluate_proactive_roi_candidate(&ir_bad), Err(expected));
        }

        // Multi-face, out-of-range face_frac, saturation, brightness, and bbox rejected.
        let mut multi = base_proactive_inputs(&face);
        multi.ir_count = 2;
        assert_eq!(
            evaluate_proactive_roi_candidate(&multi),
            Err(PROACTIVE_SKIP_IR_FACE_COUNT)
        );
        assert_eq!(
            proactive_skip_tag(PROACTIVE_SKIP_IR_FACE_COUNT, true),
            "ambiguous_blaze_rescue"
        );
        assert_eq!(
            proactive_skip_tag(PROACTIVE_SKIP_IR_FACE_COUNT, false),
            "ir_face_count"
        );
        assert_eq!(
            proactive_skip_tag("rgb_pad_not_passing", true),
            "rgb_pad_not_passing"
        );

        for bad_frac in [0.11, 0.76, f32::NAN] {
            let mut frac = base_proactive_inputs(&face);
            frac.face_frac = bad_frac;
            assert_eq!(
                evaluate_proactive_roi_candidate(&frac),
                Err("face_frac_out_of_range")
            );
        }

        // Already-clipping (> 0.10), negative, missing, or NaN saturation rejected.
        for (bad_sat, expected) in [
            (Some(0.11), "ir_saturated_frac_out_of_range"),
            (Some(-0.01), "ir_saturated_frac_out_of_range"),
            (Some(f32::NAN), "ir_saturated_frac_out_of_range"),
            (None, "ir_saturated_frac_missing"),
        ] {
            let mut sat = base_proactive_inputs(&face);
            sat.ir_saturated_frac = bad_sat;
            assert_eq!(evaluate_proactive_roi_candidate(&sat), Err(expected));
        }

        let mut bad_bright = base_proactive_inputs(&face);
        bad_bright.raw_ir_face_brightness = f32::NAN;
        assert_eq!(
            evaluate_proactive_roi_candidate(&bad_bright),
            Err("invalid_raw_brightness")
        );

        let mut bad_bbox = base_proactive_inputs(&face);
        bad_bbox.ir_top = None;
        assert_eq!(
            evaluate_proactive_roi_candidate(&bad_bbox),
            Err("invalid_bbox")
        );

        // Dedicated and master rollback valves reject proactive admission.
        {
            let _off = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", Some("0"));
            assert_eq!(evaluate_proactive_roi_candidate(&clean), Err("disabled"));
        }
        {
            let _master_off = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", Some("0"));
            assert_eq!(evaluate_proactive_roi_candidate(&clean), Err("disabled"));
        }
    }

    #[test]
    fn ir_washout_roi_session_proactive_to_reactive_transitions_avoid_false_noop_and_preserve_real_noop(
    ) {
        let _guard = crate::tests::env_guard();
        let _cfg = crate::tests::empty_config_dir();
        let _m = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", None);
        let _p = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);

        let t0 = Instant::now();
        let remaining = Duration::from_secs(6);
        let sample_cost = Duration::from_millis(300);

        let clean_r1 = IrWashoutCandidate {
            norm_bbox: [0.25, 0.20, 0.75, 0.80],
            ir_saturated_frac: 0.001,
            raw_ir_face_brightness: 140.0,
        };
        let clipped_same_box = IrWashoutCandidate {
            norm_bbox: [0.26, 0.20, 0.76, 0.80],
            ir_saturated_frac: 0.22,
            raw_ir_face_brightness: 235.0,
        };
        let clipped_shifted = IrWashoutCandidate {
            norm_bbox: [0.45, 0.20, 0.95, 0.80],
            ir_saturated_frac: 0.22,
            raw_ir_face_brightness: 235.0,
        };

        // Case B1: Round 1 proactive (sat=0.001) -> Round 2 still clipping in
        // same box (sat=0.22): MUST NOT trip noop against clean Round 1, MUST
        // settle existing ROI without wasting Write #2, and Round 3 unimproved
        // MUST trip noop!
        let mut s_b1 = IrWashoutRoiSession::default();
        assert!(s_b1.should_apply_proactive());
        assert!(s_b1.record_proactive_outcome(clean_r1, RoiApplyOutcome::Applied, t0));
        assert_eq!(s_b1.writes(), 1);
        assert!(!s_b1.should_apply_proactive());

        // Even inside 450 ms, settling an already-applied proactive box runs immediately.
        assert_eq!(
            s_b1.plan_reactive(
                clipped_same_box,
                t0 + Duration::from_millis(250),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::SettleExisting(Duration::from_millis(
                1_200
            )))
        );
        assert_eq!(s_b1.circuit_breaker(), None);
        s_b1.record_reactive_settle(clipped_same_box);
        assert_eq!(
            s_b1.writes(),
            1,
            "SettleExisting must preserve Write #2 budget"
        );

        // Round 3 still clipped with no improvement over Round 2 baseline trips noop.
        let unimproved_r3 = IrWashoutCandidate {
            norm_bbox: [0.45, 0.20, 0.95, 0.80],
            ir_saturated_frac: 0.215,
            raw_ir_face_brightness: 233.0,
        };
        assert_eq!(
            s_b1.plan_reactive(
                unimproved_r3,
                t0 + Duration::from_millis(1_500),
                remaining,
                sample_cost,
            ),
            None
        );
        assert_eq!(s_b1.circuit_breaker(), Some("noop"));

        // Case B1c: After SettleExisting, an improved + shifted Round 3 after
        // cooldown STILL has Write #2 available.
        let mut s_b1c = IrWashoutRoiSession::default();
        assert!(s_b1c.record_proactive_outcome(clean_r1, RoiApplyOutcome::Applied, t0));
        assert!(matches!(
            s_b1c.plan_reactive(
                clipped_same_box,
                t0 + Duration::from_millis(400),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::SettleExisting(_))
        ));
        s_b1c.record_reactive_settle(clipped_same_box);
        let improved_shifted_r3 = IrWashoutCandidate {
            norm_bbox: [0.45, 0.20, 0.95, 0.80],
            ir_saturated_frac: 0.14,
            raw_ir_face_brightness: 210.0,
        };
        assert_eq!(
            s_b1c.plan_reactive(
                improved_shifted_r3,
                t0 + Duration::from_millis(1_400),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::ApplyAndSettle(Duration::from_millis(
                1_200
            )))
        );
        assert!(s_b1c.record_outcome(
            improved_shifted_r3,
            RoiApplyOutcome::Applied,
            t0 + Duration::from_millis(1_900),
        ));
        assert_eq!(s_b1c.writes(), 2);

        // Case B2/B3: Round 1 proactive -> Round 2 shifted past deadband:
        // < 450 ms waits cooldown without tripping noop; >= 450 ms re-aims Write #2.
        let mut s_b2 = IrWashoutRoiSession::default();
        assert!(s_b2.record_proactive_outcome(clean_r1, RoiApplyOutcome::Applied, t0));
        assert_eq!(
            s_b2.plan_reactive(
                clipped_shifted,
                t0 + Duration::from_millis(300),
                remaining,
                sample_cost,
            ),
            None
        );
        assert_eq!(
            s_b2.circuit_breaker(),
            None,
            "cooldown skip on unsettled proactive write must never trip noop"
        );
        assert_eq!(
            s_b2.plan_reactive(
                clipped_shifted,
                t0 + Duration::from_millis(500),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::ApplyAndSettle(Duration::from_millis(
                1_200
            )))
        );
        assert!(s_b2.record_outcome(
            clipped_shifted,
            RoiApplyOutcome::Applied,
            t0 + Duration::from_millis(1_000),
        ));
        assert_eq!(s_b2.writes(), 2);

        // Case C: Non-ROI camera returns Unsupported on Round 1 -> trips session
        // breaker immediately so zero further proactive or reactive probes run.
        let mut s_c = IrWashoutRoiSession::default();
        assert!(s_c.should_apply_proactive());
        assert!(!s_c.record_proactive_outcome(clean_r1, RoiApplyOutcome::Unsupported, t0));
        assert_eq!(s_c.writes(), 0);
        assert_eq!(s_c.circuit_breaker(), Some("unsupported"));
        assert!(!s_c.should_apply_proactive());
        assert_eq!(
            s_c.plan_reactive(
                clipped_same_box,
                t0 + Duration::from_millis(600),
                remaining,
                sample_cost,
            ),
            None
        );

        // Proactive Rejected/Contended marks proactive attempted without
        // breaking reactive washout fallback.
        let mut s_rej = IrWashoutRoiSession::default();
        assert!(!s_rej.record_proactive_outcome(clean_r1, RoiApplyOutcome::Contended, t0));
        assert!(!s_rej.should_apply_proactive());
        assert_eq!(s_rej.circuit_breaker(), None);
        assert_eq!(
            s_rej.plan_reactive(
                clipped_same_box,
                t0 + Duration::from_millis(500),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::ApplyAndSettle(Duration::from_millis(
                1_200
            )))
        );
    }

    #[test]
    fn ir_washout_roi_settle_existing_preserves_round1_box_and_write_timestamp() {
        let _guard = crate::tests::env_guard();
        let _cfg = crate::tests::empty_config_dir();
        let _m = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI", None);
        let _p = RestoreRoiEnv::set("IRLUME_IR_FACE_ROI_PROACTIVE", None);

        let t0 = Instant::now();
        let remaining = Duration::from_secs(6);
        let sample_cost = Duration::from_millis(300);

        // Progressive same-direction drift:
        // B1 = [0.25, 0.20, 0.75, 0.80]
        // B2 = B1 + 0.06  (IoU with B1 = 0.44/0.56 = 0.786 >= 0.75, shift = 0.06 <= 0.12 -> deadband)
        // B3 = B1 + 0.125 (IoU with B2 = 0.435/0.565 = 0.770 >= 0.75, shift from B2 = 0.065 <= 0.12;
        //                  IoU with B1 = 0.375/0.625 = 0.600 < 0.75,  shift from B1 = 0.125 > 0.12)
        let b1 = IrWashoutCandidate {
            norm_bbox: [0.25, 0.20, 0.75, 0.80],
            ir_saturated_frac: 0.002,
            raw_ir_face_brightness: 140.0,
        };
        let b2_clipped = IrWashoutCandidate {
            norm_bbox: [0.31, 0.20, 0.81, 0.80],
            ir_saturated_frac: 0.22,
            raw_ir_face_brightness: 235.0,
        };
        let b3_drifted_improved = IrWashoutCandidate {
            norm_bbox: [0.375, 0.20, 0.875, 0.80],
            ir_saturated_frac: 0.15,
            raw_ir_face_brightness: 215.0,
        };

        // 1. Progressive drift across ProactiveApply -> SettleExisting -> Write #2
        //    must compare B3 against hardware's Round-1 B1 (not B2) AND must
        //    not impose a phantom 450 ms cooldown after SettleExisting when
        //    Write #1 happened >= 450 ms earlier (here 250 ms post-settle,
        //    950 ms post-Write #1).
        let mut session = IrWashoutRoiSession::default();
        assert!(session.record_proactive_outcome(b1, RoiApplyOutcome::Applied, t0));
        assert_eq!(
            session.plan_reactive(
                b2_clipped,
                t0 + Duration::from_millis(250),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::SettleExisting(Duration::from_millis(
                1_200
            )))
        );
        // Suppose SettleExisting completed at t0 + 700 ms; record_reactive_settle
        // updates washout_baseline in place without touching candidate or applied_at.
        session.record_reactive_settle(b2_clipped);
        assert_eq!(
            session.plan_reactive(
                b3_drifted_improved,
                t0 + Duration::from_millis(950),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::ApplyAndSettle(Duration::from_millis(
                1_200
            ))),
            "B3 must re-aim against Round-1 B1 without phantom post-settle cooldown"
        );
        assert!(session.record_outcome(
            b3_drifted_improved,
            RoiApplyOutcome::Applied,
            t0 + Duration::from_millis(1_400),
        ));
        assert_eq!(session.writes(), 2);

        // 2. Cooldown against Round-1 Write #1's actual timestamp still holds
        //    if Round 3 arrives < 450 ms after Write #1.
        let mut fast_settle = IrWashoutRoiSession::default();
        assert!(fast_settle.record_proactive_outcome(b1, RoiApplyOutcome::Applied, t0));
        assert!(matches!(
            fast_settle.plan_reactive(
                b2_clipped,
                t0 + Duration::from_millis(150),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::SettleExisting(_))
        ));
        fast_settle.record_reactive_settle(b2_clipped);
        assert_eq!(
            fast_settle.plan_reactive(
                b3_drifted_improved,
                t0 + Duration::from_millis(400),
                remaining,
                sample_cost,
            ),
            None,
            "Write #2 must still respect 450 ms cooldown from Round-1 Write #1"
        );
        assert_eq!(fast_settle.circuit_breaker(), None);
        assert_eq!(
            fast_settle.plan_reactive(
                b3_drifted_improved,
                t0 + Duration::from_millis(450),
                remaining,
                sample_cost,
            ),
            Some(RoiReactiveAction::ApplyAndSettle(Duration::from_millis(
                1_200
            )))
        );
    }
}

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

fn pad_execution_failed(evidence: PadEvidence) -> bool {
    match evidence {
        PadEvidence::Unavailable | PadEvidence::InferenceFailed => true,
        PadEvidence::Score(p) => !p.is_finite(),
        PadEvidence::Pending | PadEvidence::NotApplicable => false,
    }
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
    let face = inputs.ir_top?;
    let (ir_w, ir_h) = inputs.ir_dims;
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
    Some(IrWashoutCandidate {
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

#[derive(Clone, Copy, Debug)]
struct AppliedRecord {
    candidate: IrWashoutCandidate,
    applied_at: Instant,
}

/// Session-scoped inter-burst controller enforcing Write #1/#2 budget,
/// spatial deadband, 450 ms cooldown, and raw-brightness/clipping no-op
/// circuit breaking (ADR-0048 §7, INV-4).
#[derive(Default)]
pub(crate) struct IrWashoutRoiSession {
    writes: u8,
    last_applied: Option<AppliedRecord>,
    circuit_broken: Option<&'static str>,
}

impl IrWashoutRoiSession {
    pub(crate) fn should_apply(
        &mut self,
        cand: IrWashoutCandidate,
        now: Instant,
        remaining: Duration,
        costliest_sample: Duration,
    ) -> Option<Duration> {
        if self.circuit_broken.is_some() || self.writes >= MAX_ROI_WRITES_PER_ATTEMPT {
            return None;
        }
        if let Some(prev) = self.last_applied {
            // Optical no-op/inversion circuit breaker evaluated on raw
            // unsubtracted face brightness and clipping fraction.
            if cand.ir_saturated_frac
                >= prev.candidate.ir_saturated_frac - ROI_NOOP_SAT_IMPROVEMENT_MIN
                && cand.raw_ir_face_brightness
                    >= prev.candidate.raw_ir_face_brightness - ROI_NOOP_BRIGHTNESS_DROP_MIN
            {
                self.circuit_broken = Some("noop");
                irlume_common::dlog!("ir-roi: roi_circuit_breaker=noop");
                return None;
            }
            if now.saturating_duration_since(prev.applied_at) < ROI_WRITE2_COOLDOWN {
                return None;
            }
            let iou = bbox_iou(prev.candidate.norm_bbox, cand.norm_bbox);
            let shift = bbox_center_shift(prev.candidate.norm_bbox, cand.norm_bbox);
            if iou >= ROI_WRITE2_IOU_MAX && shift <= ROI_WRITE2_CENTER_SHIFT_MIN {
                return None;
            }
        }
        roi_settle_cap(remaining, costliest_sample)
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
}

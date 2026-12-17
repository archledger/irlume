// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::diagnostics::DiagnosticSink;
use irlume_common::AuthGuidance;
use irlume_liveness::{Cues, Signals, Verdict};
use irlume_vision::Detection;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Miss {
    Absent,
    Turned,
}

// Degenerate geometry can produce finite defaults in head_pose. Do not
// advise moving on the strength of one valid axis and one default.
fn usable(face: &Detection) -> bool {
    let [x1, y1, x2, y2] = face.bbox;
    let [left, right, _, ml, mr] = face.landmarks;
    let height = (ml.1 + mr.1 - left.1 - right.1) * 0.5;
    irlume_vision::detection_is_finite(face)
        && (irlume_liveness::MIN_FACE_SCORE..=1.).contains(&face.score)
        && x1 < x2
        && y1 < y2
        && face.landmarks.iter().enumerate().all(|(i, &(x, y))| {
            (x1..=x2).contains(&x)
                && (y1..=y2).contains(&y)
                && face.landmarks[..i]
                    .iter()
                    .all(|&(u, v)| (x - u).hypot(y - v) > 1e-3)
        })
        && (left.0 - right.0).abs() > 1e-3
        && (ml.0 - mr.0).abs() > 1e-3
        && height.is_finite()
        && height > 1e-3
}

pub(super) fn candidate(
    verdict: Verdict,
    cues: &Cues,
    signals: &Signals,
    counts: (u32, u32),
    rgb: (Option<&Detection>, u32, u32),
    ir: (Option<&Detection>, u32, u32),
) -> Option<Miss> {
    match (verdict, counts, rgb.0, ir.0) {
        (Verdict::Uncertain, (0, 0), None, None)
            if signals.rgb_face.is_none() && signals.ir_face.is_none() =>
        {
            Some(Miss::Absent)
        }
        (Verdict::Uncertain, (1, 1), Some(face), Some(infrared))
            if cues.face_in_rgb
                && cues.face_in_ir
                && cues.cross_spectrum_aligned
                && !cues.frontal_ok
                && signals.head_yaw_asym.is_finite()
                && signals.head_pitch_frac.is_finite()
                && irlume_vision::mesh_box_valid(&face.bbox, rgb.1, rgb.2).is_ok()
                && irlume_vision::mesh_box_valid(&infrared.bbox, ir.1, ir.2).is_ok()
                && usable(face) =>
        {
            Some(Miss::Turned)
        }
        _ => None,
    }
}

pub(super) struct Guidance<'a> {
    sink: &'a dyn DiagnosticSink,
    deadline: Instant,
    streak: Option<(Miss, Instant)>,
    visible: bool,
}

impl<'a> Guidance<'a> {
    pub(super) fn new(sink: &'a dyn DiagnosticSink, deadline: Instant) -> Self {
        Self {
            sink,
            deadline,
            streak: None,
            visible: false,
        }
    }

    pub(super) fn retry(&mut self, miss: Option<Miss>, now: Instant) {
        if let (Some((previous, since)), Some(current)) = (self.streak, miss) {
            if previous == current && now < self.deadline {
                if !self.visible
                    && now.saturating_duration_since(since) >= Duration::from_millis(100)
                {
                    self.visible = true;
                    self.sink.verification_guidance(Some((
                        AuthGuidance::LookTowardCamera,
                        self.deadline,
                    )));
                }
                return;
            }
        }
        self.clear();
        self.streak = miss.map(|kind| (kind, now));
    }

    fn clear(&mut self) {
        if std::mem::take(&mut self.visible) {
            self.sink.verification_guidance(None);
        }
    }
}

impl Drop for Guidance<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_liveness::{FaceBox, LivenessGate};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Sink(Mutex<Vec<Option<(AuthGuidance, Instant)>>>);
    impl DiagnosticSink for Sink {
        fn wants_verification_guidance(&self) -> bool {
            true
        }
        fn verification_guidance(&self, state: Option<(AuthGuidance, Instant)>) {
            self.0.lock().unwrap().push(state);
        }
    }

    #[test]
    fn guidance_requires_a_real_orientation_refusal_or_absence() {
        let mut face = Detection {
            score: 0.95,
            bbox: [0., 0., 120., 120.],
            landmarks: [(35., 35.), (75., 35.), (68., 55.), (40., 75.), (70., 75.)],
        };
        let ir = face.clone();
        let evaluate = |s: &Signals, counts, rgb: Option<&Detection>| {
            let (v, c, _) = LivenessGate::new().evaluate(s);
            candidate(
                v,
                &c,
                s,
                counts,
                (rgb, 640, 480),
                (s.ir_face.map(|_| &ir), 320, 340),
            )
        };
        let mut s = Signals::default();
        assert_eq!(evaluate(&s, (0, 0), None), Some(Miss::Absent));
        let off_center = FaceBox {
            cx: 0.75,
            cy: 0.5,
            score: 0.95,
        };
        s.rgb_face = Some(off_center);
        assert_eq!(evaluate(&s, (1, 0), Some(&face)), None);
        s.ir_face = Some(off_center);
        s.ir_ceiling_known = true;
        s.ir_saturated_frac = Some(0.99);
        assert_eq!(evaluate(&s, (1, 1), Some(&face)), None);
        s.ir_saturated_frac = Some(0.);
        s.head_yaw_asym = 0.65;
        assert_eq!(evaluate(&s, (1, 1), Some(&face)), Some(Miss::Turned));
        for counts in [(2, 1), (1, 2), (0, 1)] {
            assert_eq!(evaluate(&s, counts, Some(&face)), None);
        }
        s.ir_face.as_mut().unwrap().cx = 0.1;
        assert_eq!(evaluate(&s, (1, 1), Some(&face)), None);
        s.ir_face = Some(off_center);
        s.head_yaw_asym = f32::NAN;
        assert_eq!(evaluate(&s, (1, 1), Some(&face)), None);
        s.head_yaw_asym = 0.65;
        let mut outside = face.clone();
        outside.bbox[0] += 640.;
        outside.bbox[2] += 640.;
        for point in &mut outside.landmarks {
            point.0 += 640.;
        }
        assert_eq!(evaluate(&s, (1, 1), Some(&outside)), None);
        let (v, c, _) = LivenessGate::new().evaluate(&s);
        for bbox in [
            [320., 0., 390., 70.],
            [40., 75., 50., 10.],
            [0., 0., f32::NAN, 100.],
        ] {
            let malformed = Detection { bbox, ..ir.clone() };
            assert_eq!(
                candidate(
                    v,
                    &c,
                    &s,
                    (1, 1),
                    (Some(&face), 640, 480),
                    (Some(&malformed), 320, 340)
                ),
                None
            );
        }
        face.landmarks[2] = face.landmarks[0];
        assert_eq!(evaluate(&s, (1, 1), Some(&face)), None);
    }

    #[test]
    fn guidance_needs_consecutive_retries_and_clears_once() {
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        {
            let mut hints = Guidance::new(&sink, at(1000));
            for (ms, miss) in [(0, Miss::Turned), (150, Miss::Absent), (249, Miss::Absent)] {
                hints.retry(Some(miss), at(ms));
            }
            assert!(sink.0.lock().unwrap().is_empty());
            hints.retry(Some(Miss::Absent), at(250));
            hints.retry(Some(Miss::Absent), at(400));
            assert_eq!(
                *sink.0.lock().unwrap(),
                [Some((AuthGuidance::LookTowardCamera, at(1000)))]
            );
            hints.retry(None, at(500));
            assert_eq!(
                *sink.0.lock().unwrap(),
                [Some((AuthGuidance::LookTowardCamera, at(1000))), None]
            );
        }
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::LookTowardCamera, at(1000))), None]
        );
    }
}

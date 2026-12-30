// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Rolling 10-frame face-brightness population standard deviation tracker for
//! bounded auto-exposure (AE) convergence retry.
//!
//! Tracks raw face-present brightness samples separately for RGB and raw
//! unsubtracted IR streams using a two-pass `f64` population standard
//! deviation over a 10-sample circular buffer. When auto-exposure is still
//! oscillating (`max(rgb_sigma, ir_sigma) > 12.0` luma), the managed
//! concurrent collector grants at most one bounded exposure-convergence retry
//! on pre-grant non-spoof pending/presence refusals without touching `Spoof`,
//! `ExposureUnmeasurable`, dark-IR candidates, or PAD execution failures.

use std::time::Duration;

/// Circular sample window size for rolling face-brightness variance tracking.
pub(crate) const FACE_BRIGHTNESS_WINDOW_CAP: usize = 10;
/// Minimum valid face-present samples required before reporting a sigma.
pub(crate) const FACE_BRIGHTNESS_MIN_SAMPLES: usize = 3;
/// Population standard deviation threshold (0..=255 luma) above which AE is
/// considered still oscillating.
pub(crate) const AE_OSCILLATION_SIGMA_THRESHOLD: f64 = 12.0;
/// Hard per-request cap on bounded AE-oscillation retries.
pub(crate) const MAX_AE_OSCILLATION_RETRIES: usize = 1;
/// Conservative settle overhead reserved in addition to `costliest_sample`
/// before granting an AE-oscillation retry.
pub(crate) const AE_OSCILLATION_SETTLE_OVERHEAD: Duration = Duration::from_millis(250);

/// Rollback valve: `IRLUME_AE_OSCILLATION_RETRY=0` disables bounded rolling
/// face-brightness sigma AE-convergence retries.
#[must_use]
pub(crate) fn ae_oscillation_retry_enabled() -> bool {
    !matches!(
        std::env::var("IRLUME_AE_OSCILLATION_RETRY"),
        Ok(v) if v.trim() == "0"
    )
}

/// Fixed-capacity circular buffer computing exact two-pass `f64` population
/// standard deviation over recent finite face-present brightness samples.
#[derive(Clone, Debug, Default)]
pub(crate) struct FaceBrightnessWindow {
    samples: [f32; FACE_BRIGHTNESS_WINDOW_CAP],
    next_idx: usize,
    len: usize,
}

impl FaceBrightnessWindow {
    /// Record one finite face-present brightness reading. Non-finite values
    /// are ignored so detector/numerical faults cannot poison the window.
    pub(crate) fn push(&mut self, value: f32) {
        if !value.is_finite() {
            return;
        }
        self.samples[self.next_idx] = value;
        self.next_idx = (self.next_idx + 1) % FACE_BRIGHTNESS_WINDOW_CAP;
        if self.len < FACE_BRIGHTNESS_WINDOW_CAP {
            self.len += 1;
        }
    }

    /// Clear all buffered samples (for example after an ADR-0048 IR ROI write
    /// or after committing an AE-oscillation retry).
    pub(crate) fn clear(&mut self) {
        self.next_idx = 0;
        self.len = 0;
    }

    /// Number of valid samples currently stored (`0..=10`).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Two-pass `f64` population standard deviation over the stored samples, or
    /// `None` when fewer than [`FACE_BRIGHTNESS_MIN_SAMPLES`] valid samples
    /// have been observed.
    #[must_use]
    pub(crate) fn population_sigma(&self) -> Option<f64> {
        if self.len < FACE_BRIGHTNESS_MIN_SAMPLES {
            return None;
        }
        let slice = &self.samples[..self.len];
        let n = self.len as f64;
        let mean = slice.iter().map(|&v| f64::from(v)).sum::<f64>() / n;
        if !mean.is_finite() {
            return None;
        }
        let variance = slice
            .iter()
            .map(|&v| {
                let d = f64::from(v) - mean;
                d * d
            })
            .sum::<f64>()
            / n;
        if !variance.is_finite() {
            return None;
        }
        let sigma = variance.max(0.0).sqrt();
        sigma.is_finite().then_some(sigma)
    }
}

/// Optional face-present brightness observation extracted from a single paired
/// assessment. Missing faces stay `None` (never `0.0` sentinels).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct SampleFaceBrightness {
    pub(crate) rgb: Option<f32>,
    pub(crate) raw_ir: Option<f32>,
}

impl SampleFaceBrightness {
    /// Extract finite face-present RGB and raw unsubtracted IR brightness from
    /// an [`crate::Assessment`]. Uses the measured `Option<f32>` fields directly
    /// so degenerate, off-frame, non-finite, or truncated bboxes never leak a
    /// `0.0` sentinel into the rolling sigma window.
    #[must_use]
    pub(crate) fn from_assessment(assessment: &crate::Assessment) -> Self {
        let rgb = assessment.raw_rgb_face_brightness.filter(|v| v.is_finite());
        let raw_ir = assessment.raw_ir_face_brightness.filter(|v| v.is_finite());
        Self { rgb, raw_ir }
    }
}

/// Paired RGB + raw-IR rolling face-brightness oscillation tracker.
#[derive(Clone, Debug, Default)]
pub(crate) struct DualStreamBrightnessTracker {
    rgb: FaceBrightnessWindow,
    ir: FaceBrightnessWindow,
}

impl DualStreamBrightnessTracker {
    /// Push any present finite RGB and/or raw IR face brightness readings.
    pub(crate) fn observe(&mut self, sample: SampleFaceBrightness) {
        if let Some(rgb) = sample.rgb {
            self.rgb.push(rgb);
        }
        if let Some(ir) = sample.raw_ir {
            self.ir.push(ir);
        }
    }

    /// Clear both stream windows (called after ADR-0048 ROI apply or after
    /// committing a bounded AE-oscillation retry).
    pub(crate) fn clear(&mut self) {
        self.rgb.clear();
        self.ir.clear();
    }

    /// Clear only the raw IR brightness window after a proactive Round-1 IR
    /// Face-AE ROI write so pre-ROI IR samples do not mix with post-ROI IR
    /// exposure while preserving untouched RGB observations.
    pub(crate) fn clear_ir(&mut self) {
        self.ir.clear();
    }

    /// Maximum population sigma across streams that hold at least
    /// [`FACE_BRIGHTNESS_MIN_SAMPLES`] observations.
    #[must_use]
    pub(crate) fn max_sigma(&self) -> Option<f64> {
        match (self.rgb.population_sigma(), self.ir.population_sigma()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether either stream's rolling face-brightness sigma strictly exceeds
    /// [`AE_OSCILLATION_SIGMA_THRESHOLD`].
    #[must_use]
    pub(crate) fn is_oscillating(&self) -> bool {
        self.max_sigma()
            .is_some_and(|sigma| sigma > AE_OSCILLATION_SIGMA_THRESHOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn face_brightness_window_requires_three_samples_and_wraps_circularly() {
        let mut w = FaceBrightnessWindow::default();
        assert_eq!(w.population_sigma(), None);
        w.push(100.0);
        assert_eq!(w.population_sigma(), None);
        w.push(150.0);
        assert_eq!(w.population_sigma(), None);
        w.push(200.0);
        assert_eq!(w.len(), 3);
        let sigma = w.population_sigma().expect("3 samples produce sigma");
        // Population sigma of [100, 150, 200] = sqrt((2500 + 0 + 2500) / 3) = 40.8248...
        assert!((sigma - (5000.0f64 / 3.0).sqrt()).abs() < 1e-9);

        // Push 10 steady values around 120.0 -> old oscillating samples wrap out.
        for _ in 0..FACE_BRIGHTNESS_WINDOW_CAP {
            w.push(120.0);
        }
        assert_eq!(w.len(), FACE_BRIGHTNESS_WINDOW_CAP);
        assert_eq!(w.population_sigma(), Some(0.0));
    }

    #[test]
    fn face_brightness_window_avoids_f32_cancellation_around_210_and_rejects_non_finite() {
        let mut w = FaceBrightnessWindow::default();
        // Constant 210.001 where naive f32 E[x^2] - E[x]^2 suffers catastrophic cancellation.
        for _ in 0..FACE_BRIGHTNESS_WINDOW_CAP {
            w.push(210.001);
        }
        let sigma = w.population_sigma().expect("constant 210.001 sigma");
        assert!(
            sigma.abs() < 1e-12,
            "two-pass f64 sigma must be 0.0 on constant 210.001, got {sigma}"
        );

        // Non-finite pushes must be ignored completely.
        w.push(f32::NAN);
        w.push(f32::INFINITY);
        w.push(f32::NEG_INFINITY);
        assert!(w.population_sigma().unwrap().abs() < 1e-12);
    }

    #[test]
    fn dual_stream_tracker_honors_exact_12_luma_boundary_none_dropout_and_clear() {
        let mut tracker = DualStreamBrightnessTracker::default();
        // Exact sigma == 12.0 on [108, 132, 108, 132] must NOT trigger oscillation (> 12.0).
        for v in [108.0, 132.0, 108.0, 132.0] {
            tracker.observe(SampleFaceBrightness {
                rgb: Some(v),
                raw_ir: None,
            });
        }
        assert!((tracker.max_sigma().unwrap() - 12.0).abs() < 1e-9);
        assert!(!tracker.is_oscillating());

        // Face dropouts (None) must NOT inject 0.0 sentinels into the window.
        for _ in 0..5 {
            tracker.observe(SampleFaceBrightness {
                rgb: None,
                raw_ir: None,
            });
        }
        assert!((tracker.max_sigma().unwrap() - 12.0).abs() < 1e-9);
        assert!(!tracker.is_oscillating());

        // IR ramp [100, 130, 160] has sigma ~ 24.49 > 12.0 -> oscillating.
        for v in [100.0, 130.0, 160.0] {
            tracker.observe(SampleFaceBrightness {
                rgb: None,
                raw_ir: Some(v),
            });
        }
        assert!(tracker.is_oscillating());

        // ADR-0048 ROI apply clears pre-ROI samples cleanly.
        tracker.clear();
        assert_eq!(tracker.max_sigma(), None);
        assert!(!tracker.is_oscillating());
    }

    #[test]
    fn dual_stream_tracker_clear_ir_drops_ir_samples_while_preserving_rgb_oscillation() {
        // 1. Pre-ROI IR oscillation is cleared by clear_ir() while steady RGB
        //    observations remain intact and do not falsely trigger oscillation.
        let mut ir_spike = DualStreamBrightnessTracker::default();
        for (rgb, ir) in [(120.0, 245.0), (122.0, 110.0), (121.0, 112.0)] {
            ir_spike.observe(SampleFaceBrightness {
                rgb: Some(rgb),
                raw_ir: Some(ir),
            });
        }
        assert!(ir_spike.is_oscillating());
        ir_spike.clear_ir();
        assert_eq!(ir_spike.ir.len(), 0);
        assert_eq!(ir_spike.rgb.len(), 3);
        assert_eq!(ir_spike.ir.population_sigma(), None);
        assert!(ir_spike.rgb.population_sigma().is_some());
        assert!(!ir_spike.is_oscillating());

        // Subsequent steady post-ROI IR samples accumulate from zero without
        // mixing with the cleared pre-ROI 245.0 spike.
        for ir in [114.0, 116.0] {
            ir_spike.observe(SampleFaceBrightness {
                rgb: None,
                raw_ir: Some(ir),
            });
        }
        assert_eq!(ir_spike.ir.len(), 2);
        assert_eq!(ir_spike.ir.population_sigma(), None);
        assert!(!ir_spike.is_oscillating());

        // 2. Oscillating RGB samples remain oscillating after clear_ir().
        let mut rgb_osc = DualStreamBrightnessTracker::default();
        for (rgb, ir) in [(80.0, 90.0), (150.0, 170.0), (230.0, 250.0)] {
            rgb_osc.observe(SampleFaceBrightness {
                rgb: Some(rgb),
                raw_ir: Some(ir),
            });
        }
        let rgb_sigma_before = rgb_osc.rgb.population_sigma().expect("rgb sigma");
        rgb_osc.clear_ir();
        assert_eq!(rgb_osc.ir.len(), 0);
        assert_eq!(rgb_osc.rgb.len(), 3);
        assert_eq!(rgb_osc.max_sigma(), Some(rgb_sigma_before));
        assert!(rgb_osc.is_oscillating());
    }

    #[test]
    fn measured_face_brightness_rejects_degenerate_off_frame_nan_and_truncated_inputs() {
        let grey = vec![180u8; 16 * 16];
        let rgb = vec![150u8; 16 * 16 * 3];

        // Valid in-frame box returns exact measured brightness.
        assert_eq!(
            crate::mean_in_bbox_opt(&grey, 16, 16, &[2.0, 2.0, 10.0, 10.0]),
            Some(180.0)
        );
        assert!(
            crate::rgb_luma_stats_opt(&rgb, 16, 16, &[2.0, 2.0, 10.0, 10.0])
                .is_some_and(|(m, _)| (m - 150.0).abs() < 1.0)
        );

        // Zero-area, off-frame, and NaN boxes return None rather than a 0.0 sentinel.
        for bad_box in [
            [4.0, 4.0, 4.0, 10.0],
            [20.0, 20.0, 30.0, 30.0],
            [-10.0, -10.0, -1.0, -1.0],
            [f32::NAN, 2.0, 10.0, 10.0],
            [2.0, 2.0, f32::INFINITY, 10.0],
        ] {
            assert_eq!(crate::mean_in_bbox_opt(&grey, 16, 16, &bad_box), None);
            assert_eq!(crate::rgb_luma_stats_opt(&rgb, 16, 16, &bad_box), None);
        }

        // Truncated buffers also return None.
        assert_eq!(
            crate::mean_in_bbox_opt(&grey[..100], 16, 16, &[2.0, 2.0, 10.0, 10.0]),
            None
        );
        assert_eq!(
            crate::rgb_luma_stats_opt(&rgb[..100], 16, 16, &[2.0, 2.0, 10.0, 10.0]),
            None
        );

        // SampleFaceBrightness::from_assessment keeps None even when rgb_face is Some
        // if raw_rgb_face_brightness was unmeasurable (e.g. off-frame/truncated), and
        // drops non-finite values.
        let mut a = crate::Assessment {
            verdict: irlume_liveness::Verdict::Uncertain,
            reason: "test".into(),
            deny_cause: irlume_liveness::DenyCause::Other,
            embedding: None,
            ir_embedding: None,
            signals: irlume_liveness::Signals {
                rgb_face: Some(irlume_liveness::FaceBox {
                    cx: 0.5,
                    cy: 0.5,
                    score: 0.9,
                }),
                rgb_face_brightness: 0.0,
                ..Default::default()
            },
            ir_center_edge_ratio: 0.0,
            ir_brightness: 0.0,
            raw_rgb_face_brightness: None,
            raw_ir_face_brightness: Some(f32::NAN),
            ir_ambient_share: None,
            rgb_frame_mean: 0.0,
            high_backlighting: false,
            head_yaw_signed: None,
            rgb_sharpness: None,
            rgb_contrast: None,
            shipped_ir_fake: None,
            rgb_pad: crate::PadEvidence::NotApplicable,
            ir_pad: crate::PadEvidence::NotApplicable,
            sequential_pair: false,
            split_pair: false,
            paired_landmarks: None,
            ofiq_quality: None,
            phase2_telemetry: None,
            phase2_photometry_denied: false,
            rgb_pre_norm: None,
            ir_pre_norm: None,
            phase3_telemetry: None,
            phase3_seq_snapshot: None,
            phase4_telemetry: None,
        };
        assert_eq!(
            SampleFaceBrightness::from_assessment(&a),
            SampleFaceBrightness {
                rgb: None,
                raw_ir: None,
            }
        );

        a.raw_rgb_face_brightness = Some(142.0);
        a.raw_ir_face_brightness = Some(196.0);
        assert_eq!(
            SampleFaceBrightness::from_assessment(&a),
            SampleFaceBrightness {
                rgb: Some(142.0),
                raw_ir: Some(196.0),
            }
        );
    }
}

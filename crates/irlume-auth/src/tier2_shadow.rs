// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Standalone optional Tier-2 display-coupled active optics and opportunistic
//! NIR pupillary light reflex (PLR) evaluation seam (`Phase 5A`).
//!
//! Strictly quarantined outside `Engine`, `Assessment`, `Engine::authenticate_for`,
//! PAM, polkit, and wire-protocol paths. Pure deterministic CPU arithmetic
//! (`ADR-0038`, `ADR-0039`) with zero `unsafe`, zero RNG, non-serialized
//! in-memory telemetry, deny-only PAD combination (`ADR-0013`), and
//! `ADR-0008`-clean local debug / offline ablation log formatting.

use std::fmt::Write as _;
use std::sync::OnceLock;

use irlume_core::tier2_challenge::{
    combine_tier2_evidence, CueVerdict, FramePhaseDisposition, PlrAbstainReason, PlrOutcome,
    PlrSample, PlrTraceAnalyzer, PlrTraceConfig, SafetyRejection, SplitPolarity, StimulusPhase,
    StimulusTimingConfig, Tier2AbortReason, Tier2AbstainReason, Tier2ChallengeMode,
    Tier2CombinedDecision, Tier2SafetyPolicy, Tier2SpoofReason, Tier2StimulusScheduler,
    PLR_PEAK_MAX_MS,
};
use irlume_vision::align::{Grey8View, RgbView};
use irlume_vision::pnp::Pose3D;
use irlume_vision::radiometry::{CodeRange, InverseCrfLut, InverseCrfModel};
use irlume_vision::tier2_photometry::{
    evaluate_specdiff_flash, evaluate_split_screen_clr, measure_nir_pupil_dark_flux,
    validate_iris_geometry, ClrFrameInput, ClrStatus, CornealSpecularStatus, NirPupilStatus,
    PhotometryCueAbstain, SpecDiffConfig, SpecDiffStatus, SplitScreenClrConfig,
};

/// Minimum steady post-settle tear-free RGB frames required per active hold window.
const MIN_STEADY_HOLD_FRAMES: usize = 2;

/// Single timestamped RGB frame and associated face geometry for Tier-2 evaluation.
pub struct Tier2RgbFrame<'a> {
    /// Monotonic frame capture timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Interleaved RGB8 frame view.
    pub view: RgbView<'a>,
    /// Face bounding box `[x0, y0, x1, y1]` in pixel coordinates.
    pub bbox: [f32; 4],
    /// Facial mesh landmarks (`>= 468` entries; `478` when iris landmarks are present).
    pub landmarks: &'a [(f32, f32)],
    /// Solved 3D head pose for this frame.
    pub pose: Pose3D,
}

/// Single timestamped 850 nm NIR frame and associated 478-point mesh landmarks.
pub struct Tier2NirFrame<'a> {
    /// Monotonic frame capture timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Single-channel 8-bit NIR frame view.
    pub view: Grey8View<'a>,
    /// 478-point facial mesh landmarks aligned to this NIR frame.
    pub landmarks: &'a [(f32, f32)],
}

/// Complete timestamped Tier-2 active optical challenge sequence.
pub struct Tier2ChallengeSequence<'a> {
    /// Active display challenge mode driving phase timing and cue selection.
    pub mode: Tier2ChallengeMode,
    /// Caller-supplied split-screen polarity nonce bound to `HoldStimulusA`/`HoldStimulusB`.
    pub polarity: SplitPolarity,
    /// Monotonic run start timestamp in milliseconds.
    pub run_start_ms: u64,
    /// Caller-supplied pre-baseline hold jitter in `[66, 166]` ms.
    pub baseline_pre_ms: u64,
    /// Optional ambient room illuminance estimate in lux for NIR PLR gating.
    pub ambient_lux_estimate: Option<f64>,
    /// Timestamped RGB frames spanning the scheduled challenge timeline
    /// (`>= 2` steady post-settle frames per active hold window).
    pub rgb_frames: &'a [Tier2RgbFrame<'a>],
    /// Optional explicit white-flash onset timestamp in milliseconds for NIR PLR.
    pub plr_onset_ms: Option<u64>,
    /// Optional monotonic 850 nm NIR frames spanning baseline and post-onset windows.
    pub plr_nir_frames: &'a [Tier2NirFrame<'a>],
}

/// Configuration bundle for standalone Tier-2 sequence evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Tier2EvaluationConfig {
    /// Static photosensitive safety policy (`enabled: false` by default).
    pub policy: Tier2SafetyPolicy,
    /// Optional timing overrides; when `None`, uses [`StimulusTimingConfig::default_for_mode`].
    pub timing: Option<StimulusTimingConfig>,
    /// Split-screen `C_LR` active 3D photometric stereo configuration.
    pub clr: SplitScreenClrConfig,
    /// Linearized `SpecDiff` white-flash photometry configuration.
    pub specdiff: SpecDiffConfig,
    /// Opportunistic dim-room NIR PLR trace analyzer configuration.
    pub plr: PlrTraceConfig,
}

/// Strictly in-memory, non-serialized Tier-2 evaluation telemetry.
///
/// Never derives `Serialize` or `Deserialize`; never persisted or sent over IPC.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tier2EvaluationTelemetry {
    /// Active challenge mode evaluated.
    pub mode: Tier2ChallengeMode,
    /// Effective split-screen polarity bound to the scheduler run.
    pub polarity: SplitPolarity,
    /// Combined deny-only Tier-2 verdict (`ADR-0013`).
    pub decision: Tier2CombinedDecision,
    /// Hard photosensitive safety rejection reason, if blocked before capture evaluation.
    pub safety_rejection: Option<SafetyRejection>,
    /// Number of RGB frames rejected by pairwise rolling-shutter tear checks.
    pub rolling_shutter_tears_rejected: usize,
    /// `C_LR` 2D-quadratic-residual partial correlation, when `C_LR` ran.
    pub clr_partial_corr: Option<f64>,
    /// `C_LR` nasal-sidewall residual dipole, when `C_LR` ran.
    pub clr_nose_dipole: Option<f64>,
    /// `C_LR` raw non-monotonic nasal-to-cheek contrast reversal, when `C_LR` ran.
    pub clr_raw_cheek_rev: Option<f64>,
    /// `C_LR` widened inner-forehead to nasal-sidewall step ratio, when `C_LR` ran.
    pub clr_fh_ns_ratio: Option<f64>,
    /// `C_LR` outer macro-curvature excess over analytical flat plane, when `C_LR` ran.
    pub clr_outer_excess: Option<f64>,
    /// `C_LR` linear contrast SNR, when `C_LR` ran.
    pub clr_snr: Option<f64>,
    /// `SpecDiff` median relative skin flash modulation `r_flash`, when `SpecDiff` ran.
    pub specdiff_r_flash: Option<f64>,
    /// `SpecDiff` diffuse correlation against viewer normal `n_tilde.z`, when `SpecDiff` ran.
    pub specdiff_diffuse_corr: Option<f64>,
    /// `SpecDiff` image-left corneal specular status, when `SpecDiff` ran.
    pub specdiff_corneal_left: Option<CornealSpecularStatus>,
    /// `SpecDiff` image-right corneal specular status, when `SpecDiff` ran.
    pub specdiff_corneal_right: Option<CornealSpecularStatus>,
    /// Count of clean open-eye NIR samples in the active PLR analysis window.
    pub plr_clean_samples: usize,
    /// Minimum of left and right peak normalized constriction drops, when PLR ran.
    pub plr_peak_drop_min: Option<f64>,
    /// Bilateral PLR Pearson temporal cross-correlation, when PLR ran.
    pub plr_bilateral_corr: Option<f64>,
    /// Minimum of left and right baseline pupil diameters in pixels, when PLR ran.
    pub plr_baseline_pupil_px: Option<f64>,
}

/// Shared exact sRGB inverse-CRF lookup table for Rec.709 hold luminance checks.
fn srgb_lut() -> &'static InverseCrfLut {
    static LUT: OnceLock<InverseCrfLut> = OnceLock::new();
    LUT.get_or_init(|| {
        InverseCrfLut::new(InverseCrfModel::SrgbPiecewise, CodeRange::Full0To255, 0.0)
    })
}

/// Compute linearized Rec.709 face-core mean, top-half mean, and bottom-half mean
/// luma for [`Tier2StimulusScheduler::observe_frame`] rolling-shutter tear checks.
fn compute_face_hold_luma(
    view: &RgbView<'_>,
    bbox: &[f32; 4],
    lut: &InverseCrfLut,
) -> Option<(f64, f64, f64)> {
    if view.width == 0 || view.height == 0 {
        return None;
    }
    let w = usize::try_from(view.width).ok()?;
    let h = usize::try_from(view.height).ok()?;
    let needed = w.checked_mul(h)?.checked_mul(3)?;
    if view.data.len() < needed {
        return None;
    }
    if !bbox.iter().all(|v| v.is_finite()) {
        return None;
    }

    let wf = w as f64;
    let hf = h as f64;
    let bx0 = f64::from(bbox[0]).clamp(0.0, wf);
    let by0 = f64::from(bbox[1]).clamp(0.0, hf);
    let bx1 = f64::from(bbox[2]).clamp(0.0, wf);
    let by1 = f64::from(bbox[3]).clamp(0.0, hf);
    let bw = bx1 - bx0;
    let bh = by1 - by0;
    if !(bw > 2.0 && bh > 2.0) {
        return None;
    }

    let core_x0 = (bx0 + 0.125 * bw).floor().clamp(0.0, wf) as usize;
    let core_x1 = (bx1 - 0.125 * bw).ceil().clamp(0.0, wf) as usize;
    let core_y0 = (by0 + 0.10 * bh).floor().clamp(0.0, hf) as usize;
    let core_y1 = (by1 - 0.10 * bh).ceil().clamp(0.0, hf) as usize;
    let core_w = core_x1.saturating_sub(core_x0);
    let core_h = core_y1.saturating_sub(core_y0);
    if core_w == 0 || core_h < 2 {
        return None;
    }
    let core_area = core_w.checked_mul(core_h)?;
    let mid_y = core_y0 + core_h / 2;
    let step = ((core_area as f64 / 2048.0).sqrt().floor() as usize)
        .clamp(1, 8)
        .min(core_h / 2)
        .max(1);

    let sample_band = |y_start: usize, y_end: usize| -> Option<(f64, usize)> {
        let mut sum = 0.0_f64;
        let mut count = 0usize;
        let mut y = y_start;
        while y < y_end {
            let row = y * w;
            let mut x = core_x0;
            while x < core_x1 {
                let off = (row + x) * 3;
                let r = f64::from(lut.lookup(view.data[off]));
                let g = f64::from(lut.lookup(view.data[off + 1]));
                let b = f64::from(lut.lookup(view.data[off + 2]));
                let y_lin = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                sum += y_lin;
                count += 1;
                x += step;
            }
            y += step;
        }
        (count > 0 && sum.is_finite()).then_some((sum, count))
    };

    let (top_sum, top_count) = sample_band(core_y0, mid_y)?;
    let (bot_sum, bot_count) = sample_band(mid_y, core_y1)?;
    let total_count = top_count.checked_add(bot_count)?;
    if total_count == 0 {
        return None;
    }

    let top_mean = top_sum / (top_count as f64);
    let bot_mean = bot_sum / (bot_count as f64);
    let face_mean = (top_sum + bot_sum) / (total_count as f64);
    (face_mean.is_finite() && top_mean.is_finite() && bot_mean.is_finite())
        .then_some((face_mean, top_mean, bot_mean))
}

/// Check whether a [`StimulusPhase`] represents an active in-flight run.
const fn is_scheduler_active(phase: StimulusPhase) -> bool {
    !matches!(
        phase,
        StimulusPhase::Idle | StimulusPhase::Complete | StimulusPhase::Aborted(_)
    )
}

/// Borrow a zero-copy [`ClrFrameInput`] from a [`Tier2RgbFrame`].
fn to_clr_input<'a>(frame: &Tier2RgbFrame<'a>) -> ClrFrameInput<'a> {
    ClrFrameInput {
        view: RgbView {
            data: frame.view.data,
            width: frame.view.width,
            height: frame.view.height,
        },
        landmarks: frame.landmarks,
    }
}

/// Map vision-local [`PhotometryCueAbstain`] onto core [`Tier2AbstainReason`].
const fn map_photometry_abstain(reason: PhotometryCueAbstain) -> Tier2AbstainReason {
    match reason {
        PhotometryCueAbstain::InvalidInputs => Tier2AbstainReason::CueUnavailable,
        PhotometryCueAbstain::AmbientTooBright => Tier2AbstainReason::AmbientTooBright,
        PhotometryCueAbstain::LowSnrOrDarkSkin => Tier2AbstainReason::LowSnrOrDarkSkin,
        PhotometryCueAbstain::DirectionalAmbientUnsupported => {
            Tier2AbstainReason::DirectionalAmbientUnsupported
        }
        PhotometryCueAbstain::BackgroundUnavailable => Tier2AbstainReason::BackgroundUnavailable,
        PhotometryCueAbstain::AeGainPumpExceeded => Tier2AbstainReason::AeGainPumpExceeded,
        PhotometryCueAbstain::BackgroundSpillNonUniform => {
            Tier2AbstainReason::BackgroundSpillNonUniform
        }
        PhotometryCueAbstain::FaceSpecularClipped => Tier2AbstainReason::FaceSpecularClipped,
        PhotometryCueAbstain::LandmarkDriftOrBlur => Tier2AbstainReason::LandmarkDriftOrBlur,
        PhotometryCueAbstain::InsufficientSkinVertices => {
            Tier2AbstainReason::InsufficientSkinVertices
        }
    }
}

/// Map vision-local [`ClrStatus`] onto core [`CueVerdict`].
const fn map_clr_status(status: ClrStatus) -> CueVerdict {
    match status {
        ClrStatus::LiveConsistent => CueVerdict::LiveConsistent,
        ClrStatus::SpoofPlanarOrCylinder => {
            CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        }
        ClrStatus::SpoofGlossyMirrorStep => {
            CueVerdict::DetectedSpoof(Tier2SpoofReason::GlossyMirrorStepClr)
        }
        ClrStatus::Abstain(reason) => CueVerdict::Abstain(map_photometry_abstain(reason)),
    }
}

/// Map vision-local [`SpecDiffStatus`] onto core [`CueVerdict`].
const fn map_specdiff_status(status: SpecDiffStatus) -> CueVerdict {
    match status {
        SpecDiffStatus::LiveConsistent => CueVerdict::LiveConsistent,
        SpecDiffStatus::SpoofFlatDiffuse => {
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse)
        }
        SpecDiffStatus::SpoofNoCornealCompactness => {
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness)
        }
        SpecDiffStatus::Abstain(reason) => CueVerdict::Abstain(map_photometry_abstain(reason)),
    }
}

/// Build fail-safe telemetry for a preflight safety rejection before capture evaluation.
fn safety_blocked_telemetry(
    mode: Tier2ChallengeMode,
    polarity: SplitPolarity,
    rejection: SafetyRejection,
) -> Tier2EvaluationTelemetry {
    let abstain = CueVerdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(rejection));
    let decision = combine_tier2_evidence(
        abstain,
        abstain,
        PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples),
    );
    Tier2EvaluationTelemetry {
        mode,
        polarity,
        decision,
        safety_rejection: Some(rejection),
        rolling_shutter_tears_rejected: 0,
        clr_partial_corr: None,
        clr_nose_dipole: None,
        clr_raw_cheek_rev: None,
        clr_fh_ns_ratio: None,
        clr_outer_excess: None,
        clr_snr: None,
        specdiff_r_flash: None,
        specdiff_diffuse_corr: None,
        specdiff_corneal_left: None,
        specdiff_corneal_right: None,
        plr_clean_samples: 0,
        plr_peak_drop_min: None,
        plr_bilateral_corr: None,
        plr_baseline_pupil_px: None,
    }
}

/// Build fail-safe telemetry when the stimulus timeline aborts or lacks steady hold frames.
fn timeline_aborted_telemetry(
    mode: Tier2ChallengeMode,
    polarity: SplitPolarity,
    reason: Tier2AbortReason,
    rolling_shutter_tears_rejected: usize,
) -> Tier2EvaluationTelemetry {
    let abstain = CueVerdict::Abstain(Tier2AbstainReason::TimelineAborted(reason));
    let decision = combine_tier2_evidence(
        abstain,
        abstain,
        PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples),
    );
    Tier2EvaluationTelemetry {
        mode,
        polarity,
        decision,
        safety_rejection: None,
        rolling_shutter_tears_rejected,
        clr_partial_corr: None,
        clr_nose_dipole: None,
        clr_raw_cheek_rev: None,
        clr_fh_ns_ratio: None,
        clr_outer_excess: None,
        clr_snr: None,
        specdiff_r_flash: None,
        specdiff_diffuse_corr: None,
        specdiff_corneal_left: None,
        specdiff_corneal_right: None,
        plr_clean_samples: 0,
        plr_peak_drop_min: None,
        plr_bilateral_corr: None,
        plr_baseline_pupil_px: None,
    }
}

/// Resolve the white-flash light onset timestamp in milliseconds for NIR PLR analysis.
///
/// Only `OpportunisticPlrStep` (or an explicit `plr_onset_ms` whose steady hold
/// spans at least `PLR_PEAK_MAX_MS`) yields an onset timestamp; shorter
/// `SpecDiffWhite` and `UnifiedClrAndSpecDiff` holds cannot observe a real PLR peak.
fn resolve_plr_onset_ms(
    seq: &Tier2ChallengeSequence<'_>,
    timing: StimulusTimingConfig,
) -> Option<u64> {
    if seq.mode == Tier2ChallengeMode::OpportunisticPlrStep {
        return Some(
            seq.plr_onset_ms
                .unwrap_or_else(|| seq.run_start_ms.saturating_add(seq.baseline_pre_ms)),
        );
    }
    if seq.mode != Tier2ChallengeMode::SplitScreenClr {
        if let Some(onset) = seq.plr_onset_ms {
            if timing.settle_ms.saturating_add(timing.hold_steady_ms) >= PLR_PEAK_MAX_MS {
                return Some(onset);
            }
        }
    }
    None
}

/// Internal summary of optional NIR PLR evaluation.
struct PlrEvalSummary {
    outcome: PlrOutcome,
    clean_samples: usize,
    peak_drop_min: Option<f64>,
    bilateral_corr: Option<f64>,
    baseline_pupil_px: Option<f64>,
}

/// Evaluate optional 850 nm NIR frames through [`validate_iris_geometry`],
/// [`measure_nir_pupil_dark_flux`], and [`PlrTraceAnalyzer`].
fn evaluate_plr_trace(
    seq: &Tier2ChallengeSequence<'_>,
    config: &PlrTraceConfig,
    timing: StimulusTimingConfig,
) -> PlrEvalSummary {
    let default_summary = PlrEvalSummary {
        outcome: PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples),
        clean_samples: 0,
        peak_drop_min: None,
        bilateral_corr: None,
        baseline_pupil_px: None,
    };
    if seq.plr_nir_frames.is_empty() {
        return default_summary;
    }
    let Some(onset_ms) = resolve_plr_onset_ms(seq, timing) else {
        return default_summary;
    };
    let Some(analyzer) = PlrTraceAnalyzer::new(*config) else {
        return default_summary;
    };

    let mut samples = Vec::with_capacity(seq.plr_nir_frames.len());
    for nir_frame in seq.plr_nir_frames {
        let sample = match validate_iris_geometry(
            nir_frame.landmarks,
            nir_frame.view.width,
            nir_frame.view.height,
        ) {
            Ok(iris_pair) => {
                let flux = measure_nir_pupil_dark_flux(&nir_frame.view, &iris_pair);
                PlrSample {
                    timestamp_ms: nir_frame.timestamp_ms,
                    left_pupil_area_ratio: flux.left.pupil_area_ratio,
                    right_pupil_area_ratio: flux.right.pupil_area_ratio,
                    left_iris_radius_px: flux.left.iris_radius_px,
                    right_iris_radius_px: flux.right.iris_radius_px,
                    left_iris_reflectance: flux.left.iris_reflectance_bar,
                    right_iris_reflectance: flux.right.iris_reflectance_bar,
                    left_pupil_eff_px: flux.left.effective_pupil_diam_px,
                    right_pupil_eff_px: flux.right.effective_pupil_diam_px,
                    left_ear: flux.left.ear,
                    right_ear: flux.right.ear,
                    left_valid: flux.left.status == NirPupilStatus::Valid,
                    right_valid: flux.right.status == NirPupilStatus::Valid,
                }
            }
            Err(_) => PlrSample {
                timestamp_ms: nir_frame.timestamp_ms,
                left_pupil_area_ratio: 0.0,
                right_pupil_area_ratio: 0.0,
                left_iris_radius_px: 0.0,
                right_iris_radius_px: 0.0,
                left_iris_reflectance: 0.0,
                right_iris_reflectance: 0.0,
                left_pupil_eff_px: 0.0,
                right_pupil_eff_px: 0.0,
                left_ear: 0.0,
                right_ear: 0.0,
                left_valid: false,
                right_valid: false,
            },
        };
        samples.push(sample);
    }

    let report = analyzer.analyze(onset_ms, seq.ambient_lux_estimate, &samples);
    let baseline_pupil_px = (report.baseline_pupil_min_px.is_finite()
        && report.baseline_pupil_min_px > 0.0)
        .then_some(report.baseline_pupil_min_px);
    let peak_drop_min = report.peak_time_ms.and_then(|_| {
        let v = report.peak_drop_left.min(report.peak_drop_right);
        v.is_finite().then_some(v)
    });
    let bilateral_corr = report.peak_time_ms.and_then(|_| {
        report
            .bilateral_corr
            .is_finite()
            .then_some(report.bilateral_corr)
    });

    PlrEvalSummary {
        outcome: report.outcome,
        clean_samples: report.clean_sample_count,
        peak_drop_min,
        bilateral_corr,
        baseline_pupil_px,
    }
}

/// Evaluate a complete Tier-2 challenge sequence using a freshly validated
/// [`Tier2StimulusScheduler`] constructed from `config`.
///
/// Enforces all photosensitive safety invariants (`enabled: false` default off,
/// reduced-motion refusal, closed chromaticity polytope, ramp/exposure limits),
/// drives every RGB frame through [`Tier2StimulusScheduler::observe_frame`],
/// binds split-screen holds strictly through [`Tier2StimulusScheduler::polarity`],
/// and combines optical and optional NIR PLR evidence under deny-only `ADR-0013` rules.
#[must_use]
pub fn evaluate_tier2_sequence(
    seq: &Tier2ChallengeSequence<'_>,
    config: &Tier2EvaluationConfig,
) -> Tier2EvaluationTelemetry {
    if let Err(rej) = config.policy.validate() {
        return safety_blocked_telemetry(seq.mode, seq.polarity, rej);
    }
    let timing = config
        .timing
        .unwrap_or_else(|| StimulusTimingConfig::default_for_mode(seq.mode));
    let mut scheduler = match Tier2StimulusScheduler::new(config.policy, seq.mode, timing) {
        Ok(s) => s,
        Err(rej) => return safety_blocked_telemetry(seq.mode, seq.polarity, rej),
    };
    evaluate_tier2_sequence_with_scheduler(seq, &mut scheduler, config)
}

/// Evaluate a Tier-2 challenge sequence against a caller-owned multi-run
/// [`Tier2StimulusScheduler`], preserving cross-run cooldown, rolling 1-second
/// flash history, retry cap, and cumulative active exposure accounting.
///
/// Leaving `config.timing` as `None` retains the scheduler's configured timing.
/// Providing `Some(timing)` that differs from `scheduler.timing()` (including
/// invalid timing overrides) fails closed with
/// [`SafetyRejection::InvalidTimingConfig`].
#[must_use]
pub fn evaluate_tier2_sequence_with_scheduler(
    seq: &Tier2ChallengeSequence<'_>,
    scheduler: &mut Tier2StimulusScheduler,
    config: &Tier2EvaluationConfig,
) -> Tier2EvaluationTelemetry {
    if let Err(rej) = config.policy.validate() {
        return safety_blocked_telemetry(seq.mode, seq.polarity, rej);
    }
    if seq.mode.flash_count() > config.policy.max_flashes_per_challenge {
        return safety_blocked_telemetry(
            seq.mode,
            seq.polarity,
            SafetyRejection::InvalidFlashLimit,
        );
    }
    if config.policy.spatial_light_dark_pairs == 0
        && matches!(
            seq.mode,
            Tier2ChallengeMode::SplitScreenClr | Tier2ChallengeMode::UnifiedClrAndSpecDiff
        )
    {
        return safety_blocked_telemetry(
            seq.mode,
            seq.polarity,
            SafetyRejection::PatternStripeViolation,
        );
    }
    if scheduler.mode() != seq.mode {
        return safety_blocked_telemetry(
            seq.mode,
            seq.polarity,
            SafetyRejection::InvalidTimingConfig,
        );
    }
    if let Some(req_timing) = config.timing {
        if req_timing != scheduler.timing() {
            return safety_blocked_telemetry(
                seq.mode,
                seq.polarity,
                SafetyRejection::InvalidTimingConfig,
            );
        }
    }
    if let Err(rej) = scheduler.update_policy(config.policy) {
        return safety_blocked_telemetry(seq.mode, seq.polarity, rej);
    }
    if let Err(rej) = scheduler.begin_run(seq.run_start_ms, seq.polarity, seq.baseline_pre_ms) {
        return safety_blocked_telemetry(seq.mode, seq.polarity, rej);
    }

    let effective_polarity = scheduler.polarity();
    let lut = srgb_lut();

    let mut base_pre_frames: Vec<&Tier2RgbFrame<'_>> = Vec::new();
    let mut white_frames: Vec<&Tier2RgbFrame<'_>> = Vec::new();
    let mut stim_a_frames: Vec<&Tier2RgbFrame<'_>> = Vec::new();
    let mut stim_b_frames: Vec<&Tier2RgbFrame<'_>> = Vec::new();
    let mut rolling_shutter_tears_rejected = 0usize;
    let mut abort_reason: Option<Tier2AbortReason> = None;
    let mut last_ts = seq.run_start_ms;

    for frame in seq.rgb_frames {
        let luma = compute_face_hold_luma(&frame.view, &frame.bbox, lut);
        let (face_y, top_y, bot_y) = luma.unwrap_or((f64::NAN, f64::NAN, f64::NAN));
        let disp = scheduler.observe_frame(frame.timestamp_ms, face_y, top_y, bot_y);
        last_ts = last_ts.max(frame.timestamp_ms);

        match disp {
            FramePhaseDisposition::DiscardTransition
            | FramePhaseDisposition::AcceptBaselinePost => {}
            FramePhaseDisposition::AcceptBaselinePre => {
                base_pre_frames.push(frame);
            }
            FramePhaseDisposition::AcceptSteadyWhite => {
                white_frames.push(frame);
            }
            FramePhaseDisposition::AcceptSteadyStimulusA => {
                stim_a_frames.push(frame);
            }
            FramePhaseDisposition::AcceptSteadyStimulusB => {
                stim_b_frames.push(frame);
            }
            FramePhaseDisposition::RejectRollingShutterTear => {
                if luma.is_some() {
                    rolling_shutter_tears_rejected =
                        rolling_shutter_tears_rejected.saturating_add(1);
                }
            }
            FramePhaseDisposition::Aborted(reason) => {
                abort_reason = Some(reason);
                break;
            }
        }
    }

    let close_ts = if matches!(seq.mode, Tier2ChallengeMode::OpportunisticPlrStep) {
        seq.plr_nir_frames
            .iter()
            .map(|f| f.timestamp_ms)
            .fold(last_ts, u64::max)
    } else {
        last_ts
    };

    if let Some(reason) = abort_reason {
        if is_scheduler_active(scheduler.phase()) {
            scheduler.abort(close_ts, reason);
        } else if matches!(scheduler.phase(), StimulusPhase::Aborted(_)) {
            scheduler.finalize_aborted_through(close_ts);
        }
        return timeline_aborted_telemetry(
            seq.mode,
            effective_polarity,
            reason,
            rolling_shutter_tears_rejected,
        );
    }

    let holds_sufficient = match seq.mode {
        Tier2ChallengeMode::SplitScreenClr => {
            !base_pre_frames.is_empty()
                && stim_a_frames.len() >= MIN_STEADY_HOLD_FRAMES
                && stim_b_frames.len() >= MIN_STEADY_HOLD_FRAMES
        }
        Tier2ChallengeMode::SpecDiffWhite => {
            !base_pre_frames.is_empty() && white_frames.len() >= MIN_STEADY_HOLD_FRAMES
        }
        Tier2ChallengeMode::UnifiedClrAndSpecDiff => {
            !base_pre_frames.is_empty()
                && white_frames.len() >= MIN_STEADY_HOLD_FRAMES
                && stim_a_frames.len() >= MIN_STEADY_HOLD_FRAMES
                && stim_b_frames.len() >= MIN_STEADY_HOLD_FRAMES
        }
        Tier2ChallengeMode::OpportunisticPlrStep => {
            if seq.rgb_frames.is_empty() {
                let mut nir_gap_exceeded = false;
                for pair in seq.plr_nir_frames.windows(2) {
                    if pair[1].timestamp_ms <= pair[0].timestamp_ms {
                        if is_scheduler_active(scheduler.phase()) {
                            scheduler.abort(close_ts, Tier2AbortReason::NonMonotonicTimestamp);
                        }
                        break;
                    }
                    if pair[1].timestamp_ms - pair[0].timestamp_ms
                        > scheduler.timing().max_frame_gap_ms
                    {
                        nir_gap_exceeded = true;
                        break;
                    }
                }
                if nir_gap_exceeded {
                    if is_scheduler_active(scheduler.phase()) {
                        scheduler.abort(close_ts, Tier2AbortReason::FrameDropoutTimeout);
                    }
                    return timeline_aborted_telemetry(
                        seq.mode,
                        effective_polarity,
                        Tier2AbortReason::FrameDropoutTimeout,
                        rolling_shutter_tears_rejected,
                    );
                }
                !seq.plr_nir_frames.is_empty()
            } else {
                white_frames.len() >= MIN_STEADY_HOLD_FRAMES
            }
        }
    };

    if !holds_sufficient {
        if is_scheduler_active(scheduler.phase()) {
            scheduler.abort(close_ts, Tier2AbortReason::InsufficientSteadyFrames);
        }
        return timeline_aborted_telemetry(
            seq.mode,
            effective_polarity,
            Tier2AbortReason::InsufficientSteadyFrames,
            rolling_shutter_tears_rejected,
        );
    }

    // Close out an in-flight scheduler if the caller stopped feeding RGB frames
    // before the trailing Complete boundary so cooldown and flash/exposure caps
    // remain strictly enforced across consecutive runs. Runs already in
    // RampDown or BaselinePost finish cleanly via complete_early.
    if is_scheduler_active(scheduler.phase()) && !scheduler.complete_early(close_ts) {
        scheduler.abort(close_ts, Tier2AbortReason::CallerAborted);
    }

    let mut clr_verdict = CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable);
    let mut clr_partial_corr = None;
    let mut clr_nose_dipole = None;
    let mut clr_raw_cheek_rev = None;
    let mut clr_fh_ns_ratio = None;
    let mut clr_outer_excess = None;
    let mut clr_snr = None;

    let mut specdiff_verdict = CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable);
    let mut specdiff_r_flash = None;
    let mut specdiff_diffuse_corr = None;
    let mut specdiff_corneal_left = None;
    let mut specdiff_corneal_right = None;

    let run_clr = matches!(
        seq.mode,
        Tier2ChallengeMode::SplitScreenClr | Tier2ChallengeMode::UnifiedClrAndSpecDiff
    );
    let run_specdiff = matches!(
        seq.mode,
        Tier2ChallengeMode::SpecDiffWhite | Tier2ChallengeMode::UnifiedClrAndSpecDiff
    );

    if run_clr || run_specdiff {
        if let Some(ref_frame) = base_pre_frames.first().copied() {
            let base_inputs: Vec<ClrFrameInput<'_>> =
                base_pre_frames.iter().map(|f| to_clr_input(f)).collect();

            if run_clr {
                let stim_a_inputs: Vec<ClrFrameInput<'_>> =
                    stim_a_frames.iter().map(|f| to_clr_input(f)).collect();
                let stim_b_inputs: Vec<ClrFrameInput<'_>> =
                    stim_b_frames.iter().map(|f| to_clr_input(f)).collect();
                let (frames_pos_x, frames_neg_x) = match effective_polarity {
                    SplitPolarity::PosXFirst => (&stim_a_inputs, &stim_b_inputs),
                    SplitPolarity::NegXFirst => (&stim_b_inputs, &stim_a_inputs),
                };
                let report = evaluate_split_screen_clr(
                    &base_inputs,
                    frames_pos_x,
                    frames_neg_x,
                    &ref_frame.bbox,
                    &ref_frame.pose,
                    &config.clr,
                );
                clr_verdict = map_clr_status(report.status);
                if !matches!(report.status, ClrStatus::Abstain(_)) {
                    clr_partial_corr = Some(report.partial_corr);
                    clr_nose_dipole = Some(report.nose_dipole);
                    clr_raw_cheek_rev = Some(report.raw_cheek_reversal);
                    clr_fh_ns_ratio = Some(report.fh_to_nose_step_ratio);
                    clr_outer_excess = Some(report.outer_excess_over_flat);
                    clr_snr = Some(report.snr_clr);
                } else if matches!(
                    report.status,
                    ClrStatus::Abstain(
                        PhotometryCueAbstain::AmbientTooBright
                            | PhotometryCueAbstain::LowSnrOrDarkSkin
                    )
                ) || report.snr_clr > 0.0
                {
                    clr_snr = Some(report.snr_clr);
                }
            }

            if run_specdiff {
                let white_inputs: Vec<ClrFrameInput<'_>> =
                    white_frames.iter().map(|f| to_clr_input(f)).collect();
                let report = evaluate_specdiff_flash(
                    &base_inputs,
                    &white_inputs,
                    &ref_frame.bbox,
                    &ref_frame.pose,
                    &config.specdiff,
                );
                specdiff_verdict = map_specdiff_status(report.status);
                if !matches!(report.status, SpecDiffStatus::Abstain(_)) {
                    specdiff_r_flash = Some(report.r_flash);
                    specdiff_diffuse_corr = Some(report.diffuse_corr_nz);
                    specdiff_corneal_left = Some(report.corneal_left);
                    specdiff_corneal_right = Some(report.corneal_right);
                } else if matches!(
                    report.status,
                    SpecDiffStatus::Abstain(
                        PhotometryCueAbstain::AmbientTooBright
                            | PhotometryCueAbstain::DirectionalAmbientUnsupported
                    )
                ) {
                    specdiff_r_flash = Some(report.r_flash);
                }
            }
        }
    }

    let plr_summary = evaluate_plr_trace(seq, &config.plr, scheduler.timing());
    let decision = combine_tier2_evidence(clr_verdict, specdiff_verdict, plr_summary.outcome);

    Tier2EvaluationTelemetry {
        mode: seq.mode,
        polarity: effective_polarity,
        decision,
        safety_rejection: None,
        rolling_shutter_tears_rejected,
        clr_partial_corr,
        clr_nose_dipole,
        clr_raw_cheek_rev,
        clr_fh_ns_ratio,
        clr_outer_excess,
        clr_snr,
        specdiff_r_flash,
        specdiff_diffuse_corr,
        specdiff_corneal_left,
        specdiff_corneal_right,
        plr_clean_samples: plr_summary.clean_samples,
        plr_peak_drop_min: plr_summary.peak_drop_min,
        plr_bilateral_corr: plr_summary.bilateral_corr,
        plr_baseline_pupil_px: plr_summary.baseline_pupil_px,
    }
}

/// Write a finite-clamped optional float to `out` (`"n/a"` on `None` or non-finite).
fn write_opt_f64(out: &mut String, val: Option<f64>, decimals: usize) {
    let Some(v) = val else {
        out.push_str("n/a");
        return;
    };
    if !v.is_finite() {
        out.push_str("n/a");
        return;
    }
    let limit = if decimals == 1 { 999.9 } else { 999.99 };
    let clamped = v.clamp(-limit, limit);
    let zero_eps = if decimals == 1 { 0.05 } else { 0.005 };
    let normalized = if clamped.abs() < zero_eps {
        0.0
    } else {
        clamped
    };
    if decimals == 1 {
        let _ = write!(out, "{normalized:.1}");
    } else {
        let _ = write!(out, "{normalized:.2}");
    }
}

/// Formats a compact, `ADR-0008`-compliant debug log line for
/// [`Tier2EvaluationTelemetry`].
///
/// **Scope:** Strictly for local `IRLUME_LOG=debug` developer logs and offline
/// ablation traces -- NEVER persisted to share-safe `ADR-0008` support reports
/// or returned in non-root daemon replies. Always starts with `"tier2(shadow): "`,
/// stays strictly under `384` bytes, routes every enum strictly through
/// `.log_tag()`, emits pure ASCII, and contains zero forbidden biometric
/// substrings (`"embedding"`, `"similarity"`, `"cosine"`, `"match"`, `"score"`).
#[must_use]
pub fn format_tier2_telemetry_log(telemetry: &Tier2EvaluationTelemetry) -> String {
    let mut out = String::with_capacity(256);
    let cl = telemetry
        .specdiff_corneal_left
        .map_or("n/a", CornealSpecularStatus::log_tag);
    let cr = telemetry
        .specdiff_corneal_right
        .map_or("n/a", CornealSpecularStatus::log_tag);

    let _ = write!(
        out,
        "tier2(shadow): mode={} pol={} v={} clr={} sd={} plr={} cor={} tear={} r=",
        telemetry.mode.log_tag(),
        telemetry.polarity.log_tag(),
        telemetry.decision.verdict.log_tag(),
        telemetry.decision.clr_verdict.log_tag(),
        telemetry.decision.specdiff_verdict.log_tag(),
        telemetry.decision.plr_outcome.log_tag(),
        u8::from(telemetry.decision.plr_corroborated),
        telemetry.rolling_shutter_tears_rejected,
    );
    write_opt_f64(&mut out, telemetry.clr_partial_corr, 2);
    out.push_str(" dip=");
    write_opt_f64(&mut out, telemetry.clr_nose_dipole, 2);
    out.push_str(" rev=");
    write_opt_f64(&mut out, telemetry.clr_raw_cheek_rev, 2);
    out.push_str(" fn=");
    write_opt_f64(&mut out, telemetry.clr_fh_ns_ratio, 2);
    out.push_str(" ox=");
    write_opt_f64(&mut out, telemetry.clr_outer_excess, 2);
    out.push_str(" snr=");
    write_opt_f64(&mut out, telemetry.clr_snr, 1);
    out.push_str(" rf=");
    write_opt_f64(&mut out, telemetry.specdiff_r_flash, 2);
    out.push_str(" dnz=");
    write_opt_f64(&mut out, telemetry.specdiff_diffuse_corr, 2);
    let _ = write!(
        out,
        " cl={cl} cr={cr} pn={} pd=",
        telemetry.plr_clean_samples
    );
    write_opt_f64(&mut out, telemetry.plr_peak_drop_min, 2);
    out.push_str(" pr=");
    write_opt_f64(&mut out, telemetry.plr_bilateral_corr, 2);
    out.push_str(" dp=");
    write_opt_f64(&mut out, telemetry.plr_baseline_pupil_px, 1);
    if let Some(rej) = telemetry.safety_rejection {
        let _ = write!(out, " rej={}", rej.log_tag());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_core::tier2_challenge::Tier2Verdict;
    use irlume_vision::photometry::PHOTOMETRY_SKIN_MESH;
    use irlume_vision::pnp::{CameraIntrinsics, OfiqHeadPoseQuality};
    use irlume_vision::tier2_photometry::{
        SplitBaselineMode, MEDIAPIPE_LEFT_IRIS, MEDIAPIPE_RIGHT_IRIS, TIER2_MESH_N_IRIS,
    };

    const TEST_LEFT_EYE: [usize; 16] = [
        33, 7, 163, 144, 145, 153, 154, 155, 133, 173, 157, 158, 159, 160, 161, 246,
    ];
    const TEST_RIGHT_EYE: [usize; 16] = [
        362, 382, 381, 380, 374, 373, 390, 249, 263, 466, 388, 387, 386, 385, 384, 398,
    ];

    fn linear_to_srgb_u8(lin: f64) -> u8 {
        let l = lin.clamp(0.0, 1.0);
        let s = if l <= 0.003_130_8 {
            12.92 * l
        } else {
            1.055 * l.powf(1.0 / 2.4) - 0.055
        };
        (s * 255.0).round().clamp(0.0, 255.0) as u8
    }

    fn make_pose(yaw_deg: f32, pitch_deg: f32, z_cm: f32) -> Pose3D {
        Pose3D {
            yaw_deg,
            pitch_deg,
            roll_deg: 0.0,
            translation_cm: [0.0, 0.0, z_cm],
            reproj_rms_px: 0.4,
            ofiq_pose_q: OfiqHeadPoseQuality {
                yaw_q: 100,
                pitch_q: 100,
                roll_q: 100,
            },
            arcface_pose_utility: 1.0,
        }
    }

    fn project_pt(intr: &CameraIntrinsics, pose: &Pose3D, p_w: [f64; 3]) -> (f32, f32) {
        let pc = pose.transform_point_cm(p_w).expect("valid pose");
        let u = intr.fx * (pc[0] / pc[2]) + intr.cx;
        let v = intr.fy * (pc[1] / pc[2]) + intr.cy;
        (u as f32, v as f32)
    }

    fn populate_eye_landmarks(
        lm: &mut [(f32, f32)],
        contour_ids: &[usize; 16],
        iris_ids: &[usize; 5],
        center: [f64; 2],
        half_axes: [f64; 2],
        r_iris: f64,
    ) {
        let [cx, cy] = center;
        let [eye_half_w, eye_half_h] = half_axes;
        for (i, &vid) in contour_ids.iter().enumerate() {
            let theta = if i <= 8 {
                std::f64::consts::PI - (i as f64) * std::f64::consts::PI / 8.0
            } else {
                -((i - 8) as f64) * std::f64::consts::PI / 8.0
            };
            let x = cx + eye_half_w * theta.cos();
            let y = cy + eye_half_h * theta.sin();
            lm[vid] = (x as f32, y as f32);
        }
        if lm.len() >= TIER2_MESH_N_IRIS {
            lm[iris_ids[0]] = (cx as f32, cy as f32);
            lm[iris_ids[1]] = ((cx + r_iris) as f32, cy as f32);
            lm[iris_ids[2]] = (cx as f32, (cy - r_iris) as f32);
            lm[iris_ids[3]] = ((cx - r_iris) as f32, cy as f32);
            lm[iris_ids[4]] = (cx as f32, (cy + r_iris) as f32);
        }
    }

    fn build_synthetic_landmarks(
        width: u32,
        height: u32,
        pose: &Pose3D,
        ear_scale: f64,
        r_iris: f64,
    ) -> (Vec<(f32, f32)>, [f32; 4]) {
        let intr = CameraIntrinsics::default_for_frame(width, height).expect("intrinsics");
        let center = project_pt(&intr, pose, [0.0, 0.0, -5.0]);
        let mut lm = vec![center; TIER2_MESH_N_IRIS];

        for v in &PHOTOMETRY_SKIN_MESH {
            lm[usize::from(v.id)] = project_pt(&intr, pose, v.pos_w);
        }

        let le_outer = project_pt(&intr, pose, [-4.445_859, -2.663_991, -3.173_422]);
        let le_inner = project_pt(&intr, pose, [-1.856_432, -2.585_245, -3.757_904]);
        let re_inner = project_pt(&intr, pose, [1.856_432, -2.585_245, -3.757_904]);
        let re_outer = project_pt(&intr, pose, [4.445_859, -2.663_991, -3.173_422]);

        let le_cx = 0.5 * f64::from(le_outer.0) + 0.5 * f64::from(le_inner.0);
        let le_cy = 0.5 * f64::from(le_outer.1) + 0.5 * f64::from(le_inner.1);
        let le_hw = (0.5 * (f64::from(le_inner.0) - f64::from(le_outer.0)).abs()).max(14.0);
        let re_cx = 0.5 * f64::from(re_inner.0) + 0.5 * f64::from(re_outer.0);
        let re_cy = 0.5 * f64::from(re_inner.1) + 0.5 * f64::from(re_outer.1);
        let re_hw = (0.5 * (f64::from(re_outer.0) - f64::from(re_inner.0)).abs()).max(14.0);
        let sin_3pi8 = (3.0 * std::f64::consts::PI / 8.0).sin();

        populate_eye_landmarks(
            &mut lm,
            &TEST_LEFT_EYE,
            &MEDIAPIPE_LEFT_IRIS,
            [le_cx, le_cy],
            [le_hw, le_hw * ear_scale / sin_3pi8],
            r_iris,
        );
        populate_eye_landmarks(
            &mut lm,
            &TEST_RIGHT_EYE,
            &MEDIAPIPE_RIGHT_IRIS,
            [re_cx, re_cy],
            [re_hw, re_hw * ear_scale / sin_3pi8],
            r_iris,
        );

        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for v in &PHOTOMETRY_SKIN_MESH {
            let (x, y) = lm[usize::from(v.id)];
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
        }
        let pad_x = 0.25 * (max_x - min_x);
        let pad_y = 0.25 * (max_y - min_y);
        let bbox = [
            (min_x - pad_x).max(0.0),
            (min_y - pad_y).max(0.0),
            (max_x + pad_x).min(width as f32),
            (max_y + pad_y).min(height as f32),
        ];
        (lm, bbox)
    }

    fn panel_half_irrad(pos_c: [f64; 3], n_c: [f64; 3], pos_x_half: bool) -> f64 {
        let (x0, x1) = if pos_x_half {
            (0.0, 16.0)
        } else {
            (-16.0, 0.0)
        };
        let (y0, y1) = (0.0, 20.0);
        let dx = (x1 - x0) / 4.0;
        let dy = (y1 - y0) / 4.0;
        let da = dx * dy;
        let mut sum = 0.0;
        for ix in 0..4 {
            let sx = x0 + (ix as f64 + 0.5) * dx;
            for iy in 0..4 {
                let sy = y0 + (iy as f64 + 0.5) * dy;
                let vx = sx - pos_c[0];
                let vy = sy - pos_c[1];
                let vz = -pos_c[2];
                let r2 = vx * vx + vy * vy + vz * vz;
                let r = r2.sqrt();
                let cos_src = (-vz) / r;
                let cos_surf = (vx * n_c[0] + vy * n_c[1] + vz * n_c[2]) / r;
                if cos_src > 0.0 && cos_surf > 0.0 {
                    sum += (cos_src * cos_surf / r2) * da;
                }
            }
        }
        sum
    }

    fn gaussian_blur_grid(grid: &[f64], w: usize, h: usize, sigma: f64) -> Vec<f64> {
        let rad = (3.0 * sigma).ceil() as isize;
        let mut kern = Vec::new();
        let mut ksum = 0.0;
        for k in -rad..=rad {
            let v = (-0.5 * ((k as f64) / sigma).powi(2)).exp();
            kern.push(v);
            ksum += v;
        }
        for v in &mut kern {
            *v /= ksum;
        }
        let mut tmp = vec![0.0_f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kern.iter().enumerate() {
                    let dx = ki as isize - rad;
                    let xx = (x as isize + dx).clamp(0, w as isize - 1) as usize;
                    acc += kv * grid[y * w + xx];
                }
                tmp[y * w + x] = acc;
            }
        }
        let mut out = vec![0.0_f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kern.iter().enumerate() {
                    let dy = ki as isize - rad;
                    let yy = (y as isize + dy).clamp(0, h as isize - 1) as usize;
                    acc += kv * tmp[yy * w + x];
                }
                out[y * w + x] = acc;
            }
        }
        out
    }

    struct UnifiedRgbBuffers {
        width: u32,
        height: u32,
        pose: Pose3D,
        landmarks: Vec<(f32, f32)>,
        bbox: [f32; 4],
        base_rgb: Vec<u8>,
        eq_base_rgb: Vec<u8>,
        white_rgb: Vec<u8>,
        pos_x_rgb: Vec<u8>,
        neg_x_rgb: Vec<u8>,
        torn_rgb: Vec<u8>,
    }

    fn build_live_3d_rgb_buffers() -> UnifiedRgbBuffers {
        let width = 320u32;
        let height = 240u32;
        let w = width as usize;
        let h = height as usize;
        let pose = make_pose(0.0, 0.0, 45.0);
        let (lm, bbox) = build_synthetic_landmarks(width, height, &pose, 0.30, 7.0);

        let rho_skin = 0.45_f64;
        let e_amb = 0.30_f64;
        let e_flash_scale = 0.25_f64;
        let screen_scale = 0.30_f64;
        let bg_lin = 0.08_f64;

        let z_cm = f64::from(pose.translation_cm[2]);
        let e_ref = panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], true)
            + panel_half_irrad([0.0, 0.0, z_cm], [0.0, 0.0, -1.0], false);
        let norm_screen = screen_scale / e_ref.max(1e-9);

        let mut vert_base = [0.0_f64; 82];
        let mut vert_eq_base = [0.0_f64; 82];
        let mut vert_white = [0.0_f64; 82];
        let mut vert_pos = [0.0_f64; 82];
        let mut vert_neg = [0.0_f64; 82];
        let mut v_coords = [(0.0_f64, 0.0_f64); 82];

        for (i, v) in PHOTOMETRY_SKIN_MESH.iter().enumerate() {
            let pc = pose.transform_point_cm(v.pos_w).expect("pose");
            let nc = pose.rotate_normal(v.n_w).expect("rot");
            let nt = [nc[0], -nc[1], -nc[2]];
            let ep = panel_half_irrad(pc, nc, true) * norm_screen;
            let em = panel_half_irrad(pc, nc, false) * norm_screen;
            vert_base[i] = rho_skin * e_amb;
            vert_eq_base[i] = rho_skin * (e_amb + 0.5 * (ep + em));
            vert_white[i] = rho_skin * (e_amb + e_flash_scale * nt[2].max(0.0));
            vert_pos[i] = rho_skin * (e_amb + ep);
            vert_neg[i] = rho_skin * (e_amb + em);
            let (mx, my) = lm[usize::from(v.id)];
            v_coords[i] = (f64::from(mx), f64::from(my));
        }

        let mut base_grid = vec![bg_lin; w * h];
        let mut eq_base_grid = vec![bg_lin; w * h];
        let mut white_grid = vec![bg_lin; w * h];
        let mut pos_grid = vec![bg_lin; w * h];
        let mut neg_grid = vec![bg_lin; w * h];

        let bx0 = (bbox[0].floor() as isize).clamp(0, w as isize - 1) as usize;
        let by0 = (bbox[1].floor() as isize).clamp(0, h as isize - 1) as usize;
        let bx1 = (bbox[2].ceil() as isize).clamp(0, w as isize - 1) as usize;
        let by1 = (bbox[3].ceil() as isize).clamp(0, h as isize - 1) as usize;
        for y in by0..=by1 {
            let yf = y as f64;
            for x in bx0..=bx1 {
                let xf = x as f64;
                let mut best_i = 0usize;
                let mut best_d2 = f64::INFINITY;
                for (i, &(vx, vy)) in v_coords.iter().enumerate() {
                    let d2 = (xf - vx) * (xf - vx) + (yf - vy) * (yf - vy);
                    if d2 < best_d2 {
                        best_d2 = d2;
                        best_i = i;
                    }
                }
                let idx = y * w + x;
                base_grid[idx] = vert_base[best_i];
                eq_base_grid[idx] = vert_eq_base[best_i];
                white_grid[idx] = vert_white[best_i];
                pos_grid[idx] = vert_pos[best_i];
                neg_grid[idx] = vert_neg[best_i];
            }
        }

        // Paint dark brown irises + compact convex corneal reflection on white flash.
        let pair = validate_iris_geometry(&lm, width, height).expect("valid 478-pt iris");
        for eye in [&pair.left, &pair.right] {
            let ox0 = (eye.orbit_bbox[0].floor() as isize - 4).clamp(0, w as isize - 1) as usize;
            let oy0 = (eye.orbit_bbox[1].floor() as isize - 4).clamp(0, h as isize - 1) as usize;
            let ox1 = (eye.orbit_bbox[2].ceil() as isize + 4).clamp(0, w as isize - 1) as usize;
            let oy1 = (eye.orbit_bbox[3].ceil() as isize + 4).clamp(0, h as isize - 1) as usize;
            let pw = ox1 - ox0 + 1;
            let ph = oy1 - oy0 + 1;
            let mut patch_b = vec![0.0_f64; pw * ph];
            let mut patch_w = vec![0.0_f64; pw * ph];
            let cx = eye.center_px[0];
            let cy = eye.center_px[1];
            let eye_a = 0.5 * eye.eye_width_px;
            let eye_b = (cy - eye.upper_lid_y_px).max(1.0);
            for py in 0..ph {
                let y = (oy0 + py) as f64;
                for px in 0..pw {
                    let x = (ox0 + px) as f64;
                    let d = (x - cx).hypot(y - cy);
                    let in_eye = ((x - cx) / eye_a).powi(2) + ((y - cy) / eye_b).powi(2) <= 1.0;
                    let rho = if in_eye {
                        if d <= eye.radius_px {
                            0.08
                        } else {
                            0.65
                        }
                    } else {
                        rho_skin
                    };
                    let yb = rho * e_amb;
                    let mut yw = rho * (e_amb + e_flash_scale);
                    if (x - (cx + 0.5)).abs() <= 1.42 && (y - (cy - 0.3)).abs() <= 0.885 {
                        yw += 0.025 * (e_flash_scale / 0.10);
                    }
                    patch_b[py * pw + px] = yb;
                    patch_w[py * pw + px] = yw;
                }
            }
            let blur_b = gaussian_blur_grid(&patch_b, pw, ph, 0.8);
            let blur_w = gaussian_blur_grid(&patch_w, pw, ph, 0.8);
            for py in 0..ph {
                for px in 0..pw {
                    let idx = (oy0 + py) * w + (ox0 + px);
                    base_grid[idx] = blur_b[py * pw + px];
                    white_grid[idx] = blur_w[py * pw + px];
                }
            }
        }

        let to_rgb = |grid: &[f64]| -> Vec<u8> {
            let mut buf = vec![0u8; w * h * 3];
            for (idx, &val) in grid.iter().enumerate() {
                let u = linear_to_srgb_u8(val);
                let off = idx * 3;
                buf[off] = u;
                buf[off + 1] = u;
                buf[off + 2] = u;
            }
            buf
        };

        // Rolling-shutter tear frame: bright top half, dark bottom half over face bbox.
        let mut torn_grid = pos_grid.clone();
        let mid_y = (by0 + by1) / 2;
        for y in by0..=by1 {
            for x in bx0..=bx1 {
                torn_grid[y * w + x] = if y < mid_y { 0.72 } else { 0.10 };
            }
        }

        UnifiedRgbBuffers {
            width,
            height,
            pose,
            landmarks: lm,
            bbox,
            base_rgb: to_rgb(&base_grid),
            eq_base_rgb: to_rgb(&eq_base_grid),
            white_rgb: to_rgb(&white_grid),
            pos_x_rgb: to_rgb(&pos_grid),
            neg_x_rgb: to_rgb(&neg_grid),
            torn_rgb: to_rgb(&torn_grid),
        }
    }

    fn render_nir_eye_frame(
        width: u32,
        height: u32,
        landmarks: &[(f32, f32)],
        d_pupil: f64,
    ) -> Vec<u8> {
        let pair = validate_iris_geometry(landmarks, width, height).expect("valid iris");
        let w = width as usize;
        let h = height as usize;
        let mut img = vec![150u8; w * h];
        let r_p = 0.5 * d_pupil;

        for eye in [&pair.left, &pair.right] {
            let cx = eye.center_px[0];
            let cy = eye.center_px[1];
            let r_i = eye.radius_px;
            let x0 = ((cx - 2.0 * r_i).floor() as isize).max(0) as usize;
            let x1 = ((cx + 2.0 * r_i).ceil() as isize).min(w as isize - 1) as usize;
            let y0 = ((cy - 2.0 * r_i).floor() as isize).max(0) as usize;
            let y1 = ((cy + 2.0 * r_i).ceil() as isize).min(h as isize - 1) as usize;

            for y in y0..=y1 {
                for x in x0..=x1 {
                    let mut acc = 0.0_f64;
                    for sy in 0..5 {
                        let py = y as f64 - 0.4 + 0.2 * (sy as f64);
                        for sx in 0..5 {
                            let px = x as f64 - 0.4 + 0.2 * (sx as f64);
                            let dp = (px - cx).hypot(py - cy);
                            let di = (px - cx).hypot(py - cy);
                            let v = if dp <= r_p {
                                35.0
                            } else if di <= r_i {
                                130.0
                            } else {
                                155.0
                            };
                            acc += v;
                        }
                    }
                    img[y * w + x] = (acc / 25.0).round().clamp(0.0, 255.0) as u8;
                }
            }

            // Realistic 2x2 Purkinje P1 glint near pupil edge.
            let gx0 = cx.round() as isize + 2;
            let gy0 = cy.round() as isize - 1;
            for dy in 0..=1 {
                for dx in 0..=1 {
                    let xx = gx0 + dx;
                    let yy = gy0 + dy;
                    if xx >= 0 && yy >= 0 && (xx as usize) < w && (yy as usize) < h {
                        img[(yy as usize) * w + (xx as usize)] = 252;
                    }
                }
            }
        }
        img
    }

    fn build_live_plr_nir_buffers(
        width: u32,
        height: u32,
        landmarks: &[(f32, f32)],
        onset_ms: u64,
    ) -> Vec<(u64, Vec<u8>)> {
        // 7.5 fps (133 ms cadence) spanning baseline [-133, +133] and constriction [+266, +1197].
        let offsets: [i64; 11] = [-133, 0, 133, 266, 399, 532, 665, 798, 931, 1064, 1197];
        let mut out = Vec::with_capacity(offsets.len());
        for off in offsets {
            let ts = if off < 0 {
                onset_ms.saturating_sub(off.unsigned_abs())
            } else {
                onset_ms.saturating_add(off as u64)
            };
            let d_pupil = if off <= 150 {
                6.0
            } else if off <= 850 {
                let u = ((off - 150) as f64 / 700.0).clamp(0.0, 1.0);
                6.0 - 1.7 * u
            } else {
                4.3
            };
            out.push((ts, render_nir_eye_frame(width, height, landmarks, d_pupil)));
        }
        out
    }

    fn enabled_config() -> Tier2EvaluationConfig {
        Tier2EvaluationConfig {
            policy: Tier2SafetyPolicy {
                enabled: true,
                ..Tier2SafetyPolicy::default()
            },
            ..Tier2EvaluationConfig::default()
        }
    }

    fn push_rgb<'a>(
        out: &mut Vec<Tier2RgbFrame<'a>>,
        fx: &'a UnifiedRgbBuffers,
        ts: u64,
        buf: &'a [u8],
    ) {
        out.push(Tier2RgbFrame {
            timestamp_ms: ts,
            view: RgbView {
                data: buf,
                width: fx.width,
                height: fx.height,
            },
            bbox: fx.bbox,
            landmarks: &fx.landmarks,
            pose: fx.pose,
        });
    }

    fn build_unified_rgb_timeline<'a>(
        fx: &'a UnifiedRgbBuffers,
        run_start_ms: u64,
        baseline_pre_ms: u64,
        physical_pos_first: bool,
        tear_mode: Option<bool>,
    ) -> Vec<Tier2RgbFrame<'a>> {
        // Default UnifiedClrAndSpecDiff timing: r=40, settle=115, steady=70 (h=185), post=33.
        // BaselinePre: [0, b0)
        // RampUpWhite: [b0, b0+40)
        // HoldWhite: [b0+40, b0+225), steady: [b0+155, b0+225)
        // TransitionToA: [b0+225, b0+265)
        // HoldStimulusA: [b0+265, b0+450), steady: [b0+380, b0+450)
        // TransitionToB: [b0+450, b0+490)
        // HoldStimulusB: [b0+490, b0+675), steady: [b0+605, b0+675)
        // RampDown: [b0+675, b0+715)
        // BaselinePost: [b0+715, b0+748)
        // Complete: >= b0+748
        let b0 = baseline_pre_ms;
        let (buf_a, buf_b) = if physical_pos_first {
            (&fx.pos_x_rgb, &fx.neg_x_rgb)
        } else {
            (&fx.neg_x_rgb, &fx.pos_x_rgb)
        };
        let mut frames = Vec::new();
        push_rgb(&mut frames, fx, run_start_ms, &fx.base_rgb);
        push_rgb(&mut frames, fx, run_start_ms + 33, &fx.base_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 20, &fx.white_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 160, &fx.white_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 193, &fx.white_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 245, buf_a);

        match tear_mode {
            None => {
                push_rgb(&mut frames, fx, run_start_ms + b0 + 385, buf_a);
                push_rgb(&mut frames, fx, run_start_ms + b0 + 418, buf_a);
            }
            Some(true) => {
                // Recoverable tear: 3 frames in HoldStimulusA, middle frame torn, 2 clean survive.
                push_rgb(&mut frames, fx, run_start_ms + b0 + 382, buf_a);
                push_rgb(&mut frames, fx, run_start_ms + b0 + 400, &fx.torn_rgb);
                push_rgb(&mut frames, fx, run_start_ms + b0 + 420, buf_a);
            }
            Some(false) => {
                // Fatal tear: only 2 frames in HoldStimulusA, 2nd torn -> < 2 steady remain.
                push_rgb(&mut frames, fx, run_start_ms + b0 + 385, buf_a);
                push_rgb(&mut frames, fx, run_start_ms + b0 + 418, &fx.torn_rgb);
            }
        }

        push_rgb(&mut frames, fx, run_start_ms + b0 + 470, buf_b);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 610, buf_b);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 643, buf_b);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 695, &fx.base_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 730, &fx.base_rgb);
        push_rgb(&mut frames, fx, run_start_ms + b0 + 760, &fx.base_rgb);
        frames
    }

    #[test]
    fn default_config_blocks_unconditionally_and_preserves_safety_rejection() {
        let fx = build_live_3d_rgb_buffers();
        // Deliberately include a non-monotonic frame to prove zero frames are processed.
        let bad_frames = [
            Tier2RgbFrame {
                timestamp_ms: 2_000,
                view: RgbView {
                    data: &fx.base_rgb,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: fx.bbox,
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
            Tier2RgbFrame {
                timestamp_ms: 1_500,
                view: RgbView {
                    data: &fx.base_rgb,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: fx.bbox,
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
        ];
        let seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: 1_000,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &bad_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };

        let tel_default = evaluate_tier2_sequence(&seq, &Tier2EvaluationConfig::default());
        assert_eq!(
            tel_default.safety_rejection,
            Some(SafetyRejection::DisabledByDefault)
        );
        assert_eq!(
            tel_default.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::DisabledByDefault
            ))
        );
        assert_eq!(tel_default.rolling_shutter_tears_rejected, 0);
        assert!(tel_default.clr_partial_corr.is_none());
        assert!(tel_default.specdiff_r_flash.is_none());
        assert_eq!(tel_default.plr_clean_samples, 0);

        let reduced_motion_cfg = Tier2EvaluationConfig {
            policy: Tier2SafetyPolicy {
                enabled: true,
                reduced_motion_active: true,
                ..Tier2SafetyPolicy::default()
            },
            ..Tier2EvaluationConfig::default()
        };
        let tel_rm = evaluate_tier2_sequence(&seq, &reduced_motion_cfg);
        assert_eq!(
            tel_rm.safety_rejection,
            Some(SafetyRejection::ReducedMotionActive)
        );
        assert_eq!(
            tel_rm.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::ReducedMotionActive
            ))
        );

        let neon_green_cfg = Tier2EvaluationConfig {
            policy: Tier2SafetyPolicy {
                enabled: true,
                stimulus_linear_rgb: [0.0, 1.0, 0.0],
                ..Tier2SafetyPolicy::default()
            },
            ..Tier2EvaluationConfig::default()
        };
        let tel_chroma = evaluate_tier2_sequence(&seq, &neon_green_cfg);
        assert_eq!(
            tel_chroma.safety_rejection,
            Some(SafetyRejection::InvalidChromaticity)
        );
    }

    #[test]
    fn polarity_bound_unified_sequence_accepts_live_3d_and_rejects_inverted_replay_and_tears() {
        let fx = build_live_3d_rgb_buffers();
        let cfg = enabled_config();
        let run_start = 1_000u64;
        let b0 = 100u64;
        let onset = run_start + b0;
        let nir_raw = build_live_plr_nir_buffers(fx.width, fx.height, &fx.landmarks, onset);
        let nir_frames: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .map(|(ts, buf)| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: &fx.landmarks,
            })
            .collect();

        // 1. Matching PosXFirst -> LiveConsistent; default UnifiedClrAndSpecDiff hold (185 ms)
        //    is too short to fabricate PLR corroboration even when plr_onset_ms is provided.
        let rgb_pos = build_unified_rgb_timeline(&fx, run_start, b0, true, None);
        let seq_pos = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: &rgb_pos,
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_frames,
        };
        let tel_pos = evaluate_tier2_sequence(&seq_pos, &cfg);
        assert_eq!(tel_pos.safety_rejection, None);
        assert_eq!(tel_pos.polarity, SplitPolarity::PosXFirst);
        assert_eq!(tel_pos.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(tel_pos.decision.clr_verdict, CueVerdict::LiveConsistent);
        assert_eq!(
            tel_pos.decision.specdiff_verdict,
            CueVerdict::LiveConsistent
        );
        assert_eq!(
            tel_pos.decision.plr_outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );
        assert!(!tel_pos.decision.plr_corroborated);
        assert_eq!(tel_pos.rolling_shutter_tears_rejected, 0);
        assert_eq!(
            tel_pos.specdiff_corneal_left,
            Some(CornealSpecularStatus::CompactCornealSpot)
        );
        assert_eq!(
            tel_pos.specdiff_corneal_right,
            Some(CornealSpecularStatus::CompactCornealSpot)
        );
        assert!(tel_pos.clr_partial_corr.is_some());
        assert!(tel_pos.clr_nose_dipole.is_some());
        assert!(tel_pos.clr_raw_cheek_rev.is_some());
        assert!(tel_pos.clr_fh_ns_ratio.is_some());
        assert!(tel_pos.clr_outer_excess.is_some());
        assert!(tel_pos.clr_snr.is_some());
        assert!(tel_pos.specdiff_r_flash.is_some());
        assert!(tel_pos.specdiff_diffuse_corr.is_some());
        assert_eq!(tel_pos.plr_clean_samples, 0);
        assert!(tel_pos.plr_peak_drop_min.is_none());
        assert!(tel_pos.plr_bilateral_corr.is_none());
        assert!(tel_pos.plr_baseline_pupil_px.is_none());

        // 2. Matching NegXFirst -> LiveConsistent; short UnifiedClrAndSpecDiff never derives PLR.
        let rgb_neg = build_unified_rgb_timeline(&fx, run_start, b0, false, None);
        let seq_neg = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::NegXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: &rgb_neg,
            plr_onset_ms: None,
            plr_nir_frames: &nir_frames,
        };
        let tel_neg = evaluate_tier2_sequence(&seq_neg, &cfg);
        assert_eq!(tel_neg.polarity, SplitPolarity::NegXFirst);
        assert_eq!(tel_neg.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(tel_neg.decision.clr_verdict, CueVerdict::LiveConsistent);
        assert_eq!(
            tel_neg.decision.specdiff_verdict,
            CueVerdict::LiveConsistent
        );
        assert_eq!(
            tel_neg.decision.plr_outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );
        assert!(!tel_neg.decision.plr_corroborated);

        // 3. Single-order video replay: PosXFirst frames under issued NegXFirst polarity
        //    invert C_LR into PlanarOrCylinderClr spoof.
        let seq_replay = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::NegXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: &rgb_pos,
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_frames,
        };
        let tel_replay = evaluate_tier2_sequence(&seq_replay, &cfg);
        assert_eq!(
            tel_replay.decision.verdict,
            Tier2Verdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        );
        assert_eq!(
            tel_replay.decision.clr_verdict,
            CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        );
        assert!(!tel_replay.decision.plr_corroborated);

        // 4. Recoverable mid-hold rolling-shutter tear (2 clean steady frames remain).
        let rgb_tear_rec = build_unified_rgb_timeline(&fx, run_start, b0, true, Some(true));
        let seq_tear_rec = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: &rgb_tear_rec,
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_frames,
        };
        let tel_tear_rec = evaluate_tier2_sequence(&seq_tear_rec, &cfg);
        assert_eq!(tel_tear_rec.rolling_shutter_tears_rejected, 1);
        assert_eq!(tel_tear_rec.decision.verdict, Tier2Verdict::LiveConsistent);

        // 5. Fatal mid-hold rolling-shutter tear (< 2 steady frames remain in HoldStimulusA).
        let rgb_tear_fatal = build_unified_rgb_timeline(&fx, run_start, b0, true, Some(false));
        let seq_tear_fatal = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(60.0),
            rgb_frames: &rgb_tear_fatal,
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_frames,
        };
        let tel_tear_fatal = evaluate_tier2_sequence(&seq_tear_fatal, &cfg);
        assert!(tel_tear_fatal.rolling_shutter_tears_rejected >= 1);
        assert_eq!(
            tel_tear_fatal.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::InsufficientSteadyFrames
            ))
        );
    }

    #[test]
    fn single_mode_sequences_route_clr_specdiff_and_opportunistic_plr_correctly() {
        let fx = build_live_3d_rgb_buffers();
        let cfg = enabled_config();
        let run_start = 2_000u64;
        let b0 = 100u64;

        // SplitScreenClr only.
        let mut clr_frames = Vec::new();
        push_rgb(&mut clr_frames, &fx, run_start, &fx.base_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + 33, &fx.base_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 20, &fx.pos_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 160, &fx.pos_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 193, &fx.pos_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 245, &fx.neg_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 385, &fx.neg_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 418, &fx.neg_x_rgb);
        push_rgb(&mut clr_frames, &fx, run_start + b0 + 530, &fx.base_rgb);

        let clr_seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SplitScreenClr,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &clr_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_clr = evaluate_tier2_sequence(&clr_seq, &cfg);
        assert_eq!(tel_clr.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(tel_clr.decision.clr_verdict, CueVerdict::LiveConsistent);
        assert_eq!(
            tel_clr.decision.specdiff_verdict,
            CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable)
        );
        assert!(tel_clr.clr_partial_corr.is_some());
        assert!(tel_clr.specdiff_r_flash.is_none());
        assert!(!tel_clr.decision.plr_corroborated);

        // SplitScreenClr in EqualFluxNeutral (I_50% pre-baseline; dark BaselinePost ignored):
        // matching polarity passes LiveConsistent, inverted polarity fails PlanarOrCylinderClr.
        let mut eq_cfg = cfg;
        eq_cfg.clr.baseline_mode = SplitBaselineMode::EqualFluxNeutral;
        let mut eq_clr_frames = Vec::new();
        push_rgb(&mut eq_clr_frames, &fx, run_start, &fx.eq_base_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + 33, &fx.eq_base_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 20, &fx.pos_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 160, &fx.pos_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 193, &fx.pos_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 245, &fx.neg_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 385, &fx.neg_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 418, &fx.neg_x_rgb);
        push_rgb(&mut eq_clr_frames, &fx, run_start + b0 + 530, &fx.base_rgb);

        let eq_seq_live = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SplitScreenClr,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &eq_clr_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_eq_live = evaluate_tier2_sequence(&eq_seq_live, &eq_cfg);
        assert_eq!(tel_eq_live.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(tel_eq_live.decision.clr_verdict, CueVerdict::LiveConsistent);
        assert!(tel_eq_live.clr_partial_corr.is_some());
        assert!(tel_eq_live.clr_snr.is_some());

        let eq_seq_inv = Tier2ChallengeSequence {
            polarity: SplitPolarity::NegXFirst,
            ..eq_seq_live
        };
        let tel_eq_inv = evaluate_tier2_sequence(&eq_seq_inv, &eq_cfg);
        assert_eq!(
            tel_eq_inv.decision.verdict,
            Tier2Verdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        );
        assert_eq!(
            tel_eq_inv.decision.clr_verdict,
            CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        );

        // SpecDiffWhite only.
        let mut sd_frames = Vec::new();
        push_rgb(&mut sd_frames, &fx, run_start, &fx.base_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + 33, &fx.base_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 20, &fx.white_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 160, &fx.white_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 193, &fx.white_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 290, &fx.base_rgb);

        let sd_seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &sd_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_sd = evaluate_tier2_sequence(&sd_seq, &cfg);
        assert_eq!(tel_sd.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(
            tel_sd.decision.clr_verdict,
            CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable)
        );
        assert_eq!(tel_sd.decision.specdiff_verdict, CueVerdict::LiveConsistent);
        assert!(tel_sd.clr_partial_corr.is_none());
        assert!(tel_sd.specdiff_r_flash.is_some());

        // OpportunisticPlrStep with NIR-only frames: evaluates PLR cleanly while
        // keeping combined verdict fail-safe Abstain(CueUnavailable).
        let onset = run_start + b0;
        let nir_raw = build_live_plr_nir_buffers(fx.width, fx.height, &fx.landmarks, onset);
        let nir_frames: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .map(|(ts, buf)| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: &fx.landmarks,
            })
            .collect();
        let plr_seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::OpportunisticPlrStep,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &[],
            plr_onset_ms: None,
            plr_nir_frames: &nir_frames,
        };
        let tel_plr = evaluate_tier2_sequence(&plr_seq, &cfg);
        assert_eq!(
            tel_plr.decision.plr_outcome,
            PlrOutcome::LiveReflexConsistent
        );
        assert_eq!(
            tel_plr.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::CueUnavailable)
        );
        assert!(!tel_plr.decision.plr_corroborated);
        assert!(tel_plr.plr_clean_samples >= 5);
        assert!(tel_plr.plr_peak_drop_min.is_some());
        assert!(tel_plr.plr_bilateral_corr.is_some());
        assert!(tel_plr.plr_baseline_pupil_px.is_some());
    }

    #[test]
    fn multi_run_scheduler_enforces_cooldown_across_evaluate_tier2_sequence_with_scheduler() {
        let fx = build_live_3d_rgb_buffers();
        let cfg = enabled_config();
        let mode = Tier2ChallengeMode::UnifiedClrAndSpecDiff;
        let timing = StimulusTimingConfig::default_for_mode(mode);
        let mut scheduler =
            Tier2StimulusScheduler::new(cfg.policy, mode, timing).expect("valid scheduler");

        // Run 1 at t = 1_000 (ends around t = 1_800).
        let rgb_1 = build_unified_rgb_timeline(&fx, 1_000, 100, true, None);
        let seq_1 = Tier2ChallengeSequence {
            mode,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: 1_000,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(80.0),
            rgb_frames: &rgb_1,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_1 = evaluate_tier2_sequence_with_scheduler(&seq_1, &mut scheduler, &cfg);
        assert_eq!(tel_1.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(scheduler.phase(), StimulusPhase::Complete);

        // Run 2 only 500 ms after Run 1 ended -> blocked by CooldownActive (< 3_000 ms).
        let rgb_2 = build_unified_rgb_timeline(&fx, 2_300, 100, false, None);
        let seq_2 = Tier2ChallengeSequence {
            mode,
            polarity: SplitPolarity::NegXFirst,
            run_start_ms: 2_300,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(80.0),
            rgb_frames: &rgb_2,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_2 = evaluate_tier2_sequence_with_scheduler(&seq_2, &mut scheduler, &cfg);
        assert_eq!(
            tel_2.safety_rejection,
            Some(SafetyRejection::CooldownActive)
        );
        assert_eq!(
            tel_2.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::CooldownActive
            ))
        );

        // Run 3 after >= 3_000 ms cooldown (and stopping before Complete to verify clean closeout).
        let mut rgb_3 = build_unified_rgb_timeline(&fx, 5_000, 100, false, None);
        rgb_3.pop(); // stop inside BaselinePost before Complete
        let seq_3 = Tier2ChallengeSequence {
            mode,
            polarity: SplitPolarity::NegXFirst,
            run_start_ms: 5_000,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(80.0),
            rgb_frames: &rgb_3,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_3 = evaluate_tier2_sequence_with_scheduler(&seq_3, &mut scheduler, &cfg);
        assert_eq!(tel_3.safety_rejection, None);
        assert_eq!(tel_3.decision.verdict, Tier2Verdict::LiveConsistent);

        // Run 4 immediately after Run 3 (500 ms) must still hit CooldownActive, NOT RunAlreadyActive.
        let rgb_4 = build_unified_rgb_timeline(&fx, 6_200, 100, true, None);
        let seq_4 = Tier2ChallengeSequence {
            mode,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: 6_200,
            baseline_pre_ms: 100,
            ambient_lux_estimate: Some(80.0),
            rgb_frames: &rgb_4,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_4 = evaluate_tier2_sequence_with_scheduler(&seq_4, &mut scheduler, &cfg);
        assert_eq!(
            tel_4.safety_rejection,
            Some(SafetyRejection::CooldownActive)
        );
    }

    #[test]
    fn format_tier2_telemetry_log_obeys_adr0008_across_every_enum_variant_and_size_cap() {
        const FORBIDDEN: [&str; 5] = ["embedding", "similarity", "cosine", "match", "score"];

        let modes = [
            Tier2ChallengeMode::SplitScreenClr,
            Tier2ChallengeMode::SpecDiffWhite,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            Tier2ChallengeMode::OpportunisticPlrStep,
        ];
        let polarities = [SplitPolarity::PosXFirst, SplitPolarity::NegXFirst];
        let safety_rejections = [
            SafetyRejection::DisabledByDefault,
            SafetyRejection::ReducedMotionActive,
            SafetyRejection::InvalidChromaticity,
            SafetyRejection::RampDurationOutOfBounds,
            SafetyRejection::CooldownTooShort,
            SafetyRejection::CooldownActive,
            SafetyRejection::SessionRetryCapReached,
            SafetyRejection::CumulativeExposureExceeded,
            SafetyRejection::PatternStripeViolation,
            SafetyRejection::InvalidFlashLimit,
            SafetyRejection::InvalidTimingConfig,
            SafetyRejection::RunAlreadyActive,
            SafetyRejection::NonMonotonicStartTime,
            SafetyRejection::BaselineJitterOutOfBounds,
        ];
        let mut abort_reasons = vec![
            Tier2AbortReason::NonMonotonicTimestamp,
            Tier2AbortReason::FrameDropoutTimeout,
            Tier2AbortReason::RollingShutterTear,
            Tier2AbortReason::InsufficientSteadyFrames,
            Tier2AbortReason::CallerAborted,
        ];
        for &rej in &safety_rejections {
            abort_reasons.push(Tier2AbortReason::SafetyBlocked(rej));
        }
        let spoof_reasons = [
            Tier2SpoofReason::PlanarOrCylinderClr,
            Tier2SpoofReason::GlossyMirrorStepClr,
            Tier2SpoofReason::SpecDiffFlatDiffuse,
            Tier2SpoofReason::SpecDiffNoCornealCompactness,
        ];
        let mut abstain_reasons = vec![
            Tier2AbstainReason::AmbientTooBright,
            Tier2AbstainReason::LowSnrOrDarkSkin,
            Tier2AbstainReason::DirectionalAmbientUnsupported,
            Tier2AbstainReason::BackgroundUnavailable,
            Tier2AbstainReason::AeGainPumpExceeded,
            Tier2AbstainReason::BackgroundSpillNonUniform,
            Tier2AbstainReason::FaceSpecularClipped,
            Tier2AbstainReason::LandmarkDriftOrBlur,
            Tier2AbstainReason::InsufficientSkinVertices,
            Tier2AbstainReason::Legacy468OrInvalidIris,
            Tier2AbstainReason::SpectacleGlareOnly,
            Tier2AbstainReason::CueUnavailable,
        ];
        for &rej in &safety_rejections {
            abstain_reasons.push(Tier2AbstainReason::SafetyDisabledOrBlocked(rej));
        }
        for &ab in &abort_reasons {
            abstain_reasons.push(Tier2AbstainReason::TimelineAborted(ab));
        }

        let mut cue_verdicts = vec![CueVerdict::LiveConsistent];
        for &sp in &spoof_reasons {
            cue_verdicts.push(CueVerdict::DetectedSpoof(sp));
        }
        for &ab in &abstain_reasons {
            cue_verdicts.push(CueVerdict::Abstain(ab));
        }

        let plr_outcomes = [
            PlrOutcome::LiveReflexConsistent,
            PlrOutcome::StaticNoReflex,
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
            PlrOutcome::Abstain(PlrAbstainReason::SmallBaselinePupilOrMiosis),
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples),
            PlrOutcome::Abstain(PlrAbstainReason::DazzleSquintOrLidDrift),
            PlrOutcome::Abstain(PlrAbstainReason::IrisRadiusDrift),
            PlrOutcome::Abstain(PlrAbstainReason::CameraAeDrift),
            PlrOutcome::Abstain(PlrAbstainReason::UnstableBaseline),
            PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep),
            PlrOutcome::Abstain(PlrAbstainReason::AmbiguousOrLowSnr),
            PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps),
        ];

        let corneal_statuses = [
            None,
            Some(CornealSpecularStatus::CompactCornealSpot),
            Some(CornealSpecularStatus::BroadOrAbsent),
            Some(CornealSpecularStatus::AbstainSpectacleGlare),
            Some(CornealSpecularStatus::AbstainLightIris),
            Some(CornealSpecularStatus::AbstainEyeClosed),
            Some(CornealSpecularStatus::AbstainLegacy468),
        ];

        let float_payloads: [Option<f64>; 8] = [
            None,
            Some(0.0),
            Some(-0.0),
            Some(-0.0001),
            Some(0.98),
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(f64::MAX),
        ];

        let assert_line_hygiene = |line: &str| {
            assert!(
                line.starts_with("tier2(shadow): "),
                "missing prefix: {line}"
            );
            assert!(
                line.len() < 384,
                "exceeded 384 bytes ({} bytes): {line}",
                line.len()
            );
            assert!(line.is_ascii(), "non-ASCII log line: {line}");
            let lower = line.to_ascii_lowercase();
            for word in FORBIDDEN {
                assert!(
                    !lower.contains(word),
                    "forbidden substring '{word}' found in: {line}"
                );
            }
            assert!(
                !lower.contains("nan") && !lower.contains("inf"),
                "unsanitized non-finite value in: {line}"
            );
            assert!(!line.contains("-0.0"), "negative zero emitted in: {line}");
        };

        // Sweep every enum variant in worst-case combinations with extreme numeric payloads.
        for &mode in &modes {
            for &polarity in &polarities {
                for (i, &cv) in cue_verdicts.iter().enumerate() {
                    let sd_v = cue_verdicts[(i * 7 + 3) % cue_verdicts.len()];
                    let plr = plr_outcomes[i % plr_outcomes.len()];
                    let cl = corneal_statuses[i % corneal_statuses.len()];
                    let cr = corneal_statuses[(i + 2) % corneal_statuses.len()];
                    let rej = if i % 2 == 0 {
                        Some(safety_rejections[i % safety_rejections.len()])
                    } else {
                        None
                    };
                    let fval = float_payloads[i % float_payloads.len()];
                    let tel = Tier2EvaluationTelemetry {
                        mode,
                        polarity,
                        decision: combine_tier2_evidence(cv, sd_v, plr),
                        safety_rejection: rej,
                        rolling_shutter_tears_rejected: if i % 3 == 0 { usize::MAX } else { i },
                        clr_partial_corr: fval,
                        clr_nose_dipole: fval.map(|v| -v),
                        clr_raw_cheek_rev: fval,
                        clr_fh_ns_ratio: fval,
                        clr_outer_excess: fval,
                        clr_snr: fval,
                        specdiff_r_flash: fval,
                        specdiff_diffuse_corr: fval,
                        specdiff_corneal_left: cl,
                        specdiff_corneal_right: cr,
                        plr_clean_samples: if i % 3 == 0 { usize::MAX } else { i },
                        plr_peak_drop_min: fval,
                        plr_bilateral_corr: fval,
                        plr_baseline_pupil_px: fval,
                    };
                    let line = format_tier2_telemetry_log(&tel);
                    assert_line_hygiene(&line);
                }
            }
        }

        // Explicit worst-case byte-length envelope test (longest tags + usize::MAX + -999.99).
        let worst_cv = CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr);
        let worst_tel = Tier2EvaluationTelemetry {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            decision: combine_tier2_evidence(
                worst_cv,
                worst_cv,
                PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps),
            ),
            safety_rejection: Some(SafetyRejection::NonMonotonicStartTime),
            rolling_shutter_tears_rejected: usize::MAX,
            clr_partial_corr: Some(-999.99),
            clr_nose_dipole: Some(-999.99),
            clr_raw_cheek_rev: Some(-999.99),
            clr_fh_ns_ratio: Some(-999.99),
            clr_outer_excess: Some(-999.99),
            clr_snr: Some(-999.9),
            specdiff_r_flash: Some(-999.99),
            specdiff_diffuse_corr: Some(-999.99),
            specdiff_corneal_left: Some(CornealSpecularStatus::CompactCornealSpot),
            specdiff_corneal_right: Some(CornealSpecularStatus::AbstainSpectacleGlare),
            plr_clean_samples: usize::MAX,
            plr_peak_drop_min: Some(-999.99),
            plr_bilateral_corr: Some(-999.99),
            plr_baseline_pupil_px: Some(-999.9),
        };
        let worst_line = format_tier2_telemetry_log(&worst_tel);
        assert_line_hygiene(&worst_line);
    }

    #[test]
    fn timeline_aborts_malformed_frames_and_nir_blink_frame_handling_fail_closed() {
        let fx = build_live_3d_rgb_buffers();
        let cfg = enabled_config();
        let run_start = 3_000u64;
        let b0 = 100u64;

        // Non-monotonic RGB timestamp aborts with NonMonotonicTimestamp.
        let mut non_mono = Vec::new();
        push_rgb(&mut non_mono, &fx, run_start, &fx.base_rgb);
        push_rgb(&mut non_mono, &fx, run_start + 33, &fx.base_rgb);
        push_rgb(&mut non_mono, &fx, run_start + 33, &fx.base_rgb);
        let seq_non_mono = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &non_mono,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_nm = evaluate_tier2_sequence(&seq_non_mono, &cfg);
        assert_eq!(
            tel_nm.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::NonMonotonicTimestamp
            ))
        );

        // Inter-frame gap > 250 ms aborts with FrameDropoutTimeout.
        let mut gap_frames = Vec::new();
        push_rgb(&mut gap_frames, &fx, run_start, &fx.base_rgb);
        push_rgb(&mut gap_frames, &fx, run_start + 400, &fx.white_rgb);
        let seq_gap = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &gap_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_gap = evaluate_tier2_sequence(&seq_gap, &cfg);
        assert_eq!(
            tel_gap.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::FrameDropoutTimeout
            ))
        );

        // Truncated RGB buffer & NaN bbox fail closed with zero panics and zero false tears.
        let tiny_buf = [0u8; 4];
        let malformed_frames = [
            Tier2RgbFrame {
                timestamp_ms: run_start,
                view: RgbView {
                    data: &tiny_buf,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: [f32::NAN, 0.0, 100.0, 100.0],
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
            Tier2RgbFrame {
                timestamp_ms: run_start + b0 + 20,
                view: RgbView {
                    data: &tiny_buf,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: [f32::NAN, 0.0, 100.0, 100.0],
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
            Tier2RgbFrame {
                timestamp_ms: run_start + b0 + 160,
                view: RgbView {
                    data: &tiny_buf,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: [f32::NAN, 0.0, 100.0, 100.0],
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
            Tier2RgbFrame {
                timestamp_ms: run_start + b0 + 193,
                view: RgbView {
                    data: &tiny_buf,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: [f32::NAN, 0.0, 100.0, 100.0],
                landmarks: &fx.landmarks,
                pose: fx.pose,
            },
        ];
        let seq_malformed = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &malformed_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_mal = evaluate_tier2_sequence(&seq_malformed, &cfg);
        assert_eq!(tel_mal.rolling_shutter_tears_rejected, 0);
        assert_eq!(
            tel_mal.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::InsufficientSteadyFrames
            ))
        );

        // Mid-trace invalid 468-pt NIR frame (simulating blink/landmark drop) is kept as an
        // invalid PlrSample so monotonicity and blink-adjacent exclusion still apply.
        let onset = run_start + b0;
        let nir_raw = build_live_plr_nir_buffers(fx.width, fx.height, &fx.landmarks, onset);
        let lm_468 = &fx.landmarks[..468];
        let nir_with_blink: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .enumerate()
            .map(|(idx, (ts, buf))| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: if idx == 5 { lm_468 } else { &fx.landmarks },
            })
            .collect();
        let seq_plr_blink = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::OpportunisticPlrStep,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &[],
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_with_blink,
        };
        let tel_plr_blink = evaluate_tier2_sequence(&seq_plr_blink, &cfg);
        assert_eq!(
            tel_plr_blink.decision.plr_outcome,
            PlrOutcome::LiveReflexConsistent
        );
        assert_eq!(tel_plr_blink.plr_clean_samples, nir_raw.len() - 1);

        // Non-monotonic timestamp on an invalid 468-pt NIR frame must still be detected
        // as NonMonotonicTimestamps (invalid frames are never silently dropped).
        let mut nir_non_mono: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .map(|(ts, buf)| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: &fx.landmarks,
            })
            .collect();
        nir_non_mono[5].timestamp_ms = nir_non_mono[4].timestamp_ms;
        nir_non_mono[5].landmarks = lm_468;
        let seq_plr_non_mono = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::OpportunisticPlrStep,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &[],
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_non_mono,
        };
        let tel_plr_nm = evaluate_tier2_sequence(&seq_plr_non_mono, &cfg);
        assert_eq!(
            tel_plr_nm.decision.plr_outcome,
            PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps)
        );

        // Toggle reduced_motion_active mid-session on a pre-existing enabled scheduler:
        // evaluate_tier2_sequence_with_scheduler must still block unconditionally.
        let mut sched = Tier2StimulusScheduler::new(
            cfg.policy,
            Tier2ChallengeMode::SpecDiffWhite,
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite),
        )
        .expect("valid scheduler");
        let rm_cfg = Tier2EvaluationConfig {
            policy: Tier2SafetyPolicy {
                enabled: true,
                reduced_motion_active: true,
                ..Tier2SafetyPolicy::default()
            },
            ..cfg
        };
        let tel_rm = evaluate_tier2_sequence_with_scheduler(&seq_gap, &mut sched, &rm_cfg);
        assert_eq!(
            tel_rm.safety_rejection,
            Some(SafetyRejection::ReducedMotionActive)
        );

        // Tighten max_flashes_per_challenge mid-session on a 2-flash UnifiedClrAndSpecDiff
        // scheduler: must block with InvalidFlashLimit before starting a run.
        let mut sched_2f = Tier2StimulusScheduler::new(
            cfg.policy,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::UnifiedClrAndSpecDiff),
        )
        .expect("valid 2-flash scheduler");
        let one_flash_cfg = Tier2EvaluationConfig {
            policy: Tier2SafetyPolicy {
                enabled: true,
                max_flashes_per_challenge: 1,
                ..Tier2SafetyPolicy::default()
            },
            ..cfg
        };
        let seq_2f = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &[],
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_flash_cap =
            evaluate_tier2_sequence_with_scheduler(&seq_2f, &mut sched_2f, &one_flash_cfg);
        assert_eq!(
            tel_flash_cap.safety_rejection,
            Some(SafetyRejection::InvalidFlashLimit)
        );
        assert_eq!(
            tel_flash_cap.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::InvalidFlashLimit
            ))
        );
        assert_eq!(sched_2f.phase(), StimulusPhase::Idle);

        // OpportunisticPlrStep closeout accounting on BOTH non-monotonic NIR-only AND
        // partial-RGB + NIR hybrid runs: emitted flash, cumulative_active_ms, and cooldown
        // must always be charged and anchored to the latest NIR timestamp.
        let plr_mode = Tier2ChallengeMode::OpportunisticPlrStep;
        let plr_timing = StimulusTimingConfig::default_for_mode(plr_mode);
        let max_nir_ts = nir_non_mono
            .iter()
            .map(|f| f.timestamp_ms)
            .max()
            .expect("non-empty nir");

        let mut sched_nm_plr =
            Tier2StimulusScheduler::new(cfg.policy, plr_mode, plr_timing).expect("valid plr sched");
        let tel_nm_plr =
            evaluate_tier2_sequence_with_scheduler(&seq_plr_non_mono, &mut sched_nm_plr, &cfg);
        assert_eq!(
            tel_nm_plr.decision.plr_outcome,
            PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps)
        );
        assert_eq!(sched_nm_plr.flashes_in_rolling_second(onset + 100), 1);
        assert!(sched_nm_plr.cumulative_active_ms() > 0);
        let retry_early_nm = Tier2ChallengeSequence {
            run_start_ms: max_nir_ts + 500,
            ..seq_plr_non_mono
        };
        let tel_nm_retry =
            evaluate_tier2_sequence_with_scheduler(&retry_early_nm, &mut sched_nm_plr, &cfg);
        assert_eq!(
            tel_nm_retry.safety_rejection,
            Some(SafetyRejection::CooldownActive)
        );

        // Partial-RGB + NIR hybrid OpportunisticPlrStep (insufficient RGB steady frames):
        // abort must still anchor cooldown & charge flash/exposure at max_nir_ts.
        let mut partial_rgb = Vec::new();
        push_rgb(&mut partial_rgb, &fx, run_start, &fx.base_rgb);
        let seq_hybrid_partial = Tier2ChallengeSequence {
            mode: plr_mode,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &partial_rgb,
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_with_blink,
        };
        let mut sched_hybrid =
            Tier2StimulusScheduler::new(cfg.policy, plr_mode, plr_timing).expect("valid plr sched");
        let tel_hybrid =
            evaluate_tier2_sequence_with_scheduler(&seq_hybrid_partial, &mut sched_hybrid, &cfg);
        assert_eq!(
            tel_hybrid.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::InsufficientSteadyFrames
            ))
        );
        assert_eq!(sched_hybrid.flashes_in_rolling_second(onset + 100), 1);
        assert!(sched_hybrid.cumulative_active_ms() > 0);
        let hybrid_max_nir = nir_with_blink
            .iter()
            .map(|f| f.timestamp_ms)
            .max()
            .expect("non-empty nir");
        let retry_early_hybrid = Tier2ChallengeSequence {
            run_start_ms: hybrid_max_nir + 500,
            ..seq_hybrid_partial
        };
        let tel_hybrid_retry =
            evaluate_tier2_sequence_with_scheduler(&retry_early_hybrid, &mut sched_hybrid, &cfg);
        assert_eq!(
            tel_hybrid_retry.safety_rejection,
            Some(SafetyRejection::CooldownActive)
        );

        // Abstain telemetry omits uncomputed placeholder metrics:
        // 1) SpecDiff BackgroundUnavailable on valid 478-pt face emits cl=n/a cr=n/a (not mesh_468).
        let tight_bbox = [2.0_f32, 2.0, fx.width as f32 - 2.0, fx.height as f32 - 2.0];
        let mut sd_tight = Vec::new();
        for &(ts, buf) in &[
            (run_start, &fx.base_rgb),
            (run_start + 33, &fx.base_rgb),
            (run_start + b0 + 20, &fx.white_rgb),
            (run_start + b0 + 160, &fx.white_rgb),
            (run_start + b0 + 193, &fx.white_rgb),
            (run_start + b0 + 290, &fx.base_rgb),
        ] {
            sd_tight.push(Tier2RgbFrame {
                timestamp_ms: ts,
                view: RgbView {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                bbox: tight_bbox,
                landmarks: &fx.landmarks,
                pose: fx.pose,
            });
        }
        let seq_sd_nobg = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &sd_tight,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_sd_nobg = evaluate_tier2_sequence(&seq_sd_nobg, &cfg);
        assert_eq!(
            tel_sd_nobg.decision.specdiff_verdict,
            CueVerdict::Abstain(Tier2AbstainReason::BackgroundUnavailable)
        );
        assert!(tel_sd_nobg.specdiff_r_flash.is_none());
        assert!(tel_sd_nobg.specdiff_diffuse_corr.is_none());
        assert!(tel_sd_nobg.specdiff_corneal_left.is_none());
        assert!(tel_sd_nobg.specdiff_corneal_right.is_none());
        let nobg_log = format_tier2_telemetry_log(&tel_sd_nobg);
        assert!(nobg_log.contains("cl=n/a cr=n/a"), "log={nobg_log}");

        // 2) C_LR AmbientTooBright (zero flash modulation) omits partial_corr..outer_excess
        //    while retaining computed clr_snr.
        let mut clr_bright = Vec::new();
        for ts in [
            run_start,
            run_start + 33,
            run_start + b0 + 20,
            run_start + b0 + 160,
            run_start + b0 + 193,
            run_start + b0 + 245,
            run_start + b0 + 385,
            run_start + b0 + 418,
            run_start + b0 + 530,
        ] {
            push_rgb(&mut clr_bright, &fx, ts, &fx.base_rgb);
        }
        let seq_clr_bright = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SplitScreenClr,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &clr_bright,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let tel_clr_bright = evaluate_tier2_sequence(&seq_clr_bright, &cfg);
        assert_eq!(
            tel_clr_bright.decision.clr_verdict,
            CueVerdict::Abstain(Tier2AbstainReason::AmbientTooBright)
        );
        assert!(tel_clr_bright.clr_partial_corr.is_none());
        assert!(tel_clr_bright.clr_nose_dipole.is_none());
        assert!(tel_clr_bright.clr_raw_cheek_rev.is_none());
        assert!(tel_clr_bright.clr_fh_ns_ratio.is_none());
        assert!(tel_clr_bright.clr_outer_excess.is_none());
        assert!(tel_clr_bright.clr_snr.is_some());
    }

    #[test]
    fn vision_to_core_enum_mapping_covers_every_variant() {
        assert_eq!(
            map_clr_status(ClrStatus::LiveConsistent),
            CueVerdict::LiveConsistent
        );
        assert_eq!(
            map_clr_status(ClrStatus::SpoofPlanarOrCylinder),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr)
        );
        assert_eq!(
            map_clr_status(ClrStatus::SpoofGlossyMirrorStep),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::GlossyMirrorStepClr)
        );
        assert_eq!(
            map_specdiff_status(SpecDiffStatus::LiveConsistent),
            CueVerdict::LiveConsistent
        );
        assert_eq!(
            map_specdiff_status(SpecDiffStatus::SpoofFlatDiffuse),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse)
        );
        assert_eq!(
            map_specdiff_status(SpecDiffStatus::SpoofNoCornealCompactness),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness)
        );

        let pairs = [
            (
                PhotometryCueAbstain::InvalidInputs,
                Tier2AbstainReason::CueUnavailable,
            ),
            (
                PhotometryCueAbstain::AmbientTooBright,
                Tier2AbstainReason::AmbientTooBright,
            ),
            (
                PhotometryCueAbstain::LowSnrOrDarkSkin,
                Tier2AbstainReason::LowSnrOrDarkSkin,
            ),
            (
                PhotometryCueAbstain::DirectionalAmbientUnsupported,
                Tier2AbstainReason::DirectionalAmbientUnsupported,
            ),
            (
                PhotometryCueAbstain::BackgroundUnavailable,
                Tier2AbstainReason::BackgroundUnavailable,
            ),
            (
                PhotometryCueAbstain::AeGainPumpExceeded,
                Tier2AbstainReason::AeGainPumpExceeded,
            ),
            (
                PhotometryCueAbstain::BackgroundSpillNonUniform,
                Tier2AbstainReason::BackgroundSpillNonUniform,
            ),
            (
                PhotometryCueAbstain::FaceSpecularClipped,
                Tier2AbstainReason::FaceSpecularClipped,
            ),
            (
                PhotometryCueAbstain::LandmarkDriftOrBlur,
                Tier2AbstainReason::LandmarkDriftOrBlur,
            ),
            (
                PhotometryCueAbstain::InsufficientSkinVertices,
                Tier2AbstainReason::InsufficientSkinVertices,
            ),
        ];
        for (src, expected) in pairs {
            assert_eq!(
                map_clr_status(ClrStatus::Abstain(src)),
                CueVerdict::Abstain(expected)
            );
            assert_eq!(
                map_specdiff_status(SpecDiffStatus::Abstain(src)),
                CueVerdict::Abstain(expected)
            );
        }
    }

    #[test]
    fn pam_isolation_and_zero_engine_coupling_invariants() {
        let lib_src = include_str!("lib.rs");
        assert_eq!(
            lib_src.matches("tier2_shadow").count(),
            1,
            "lib.rs must reference tier2_shadow only in `pub mod tier2_shadow;`"
        );
        assert!(lib_src.contains("pub mod tier2_shadow;"));

        let shadow_src = include_str!("tier2_shadow.rs");
        let prod = shadow_src
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .expect("tier2_shadow.rs production section");
        let prod_code: String = prod
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !prod_code.contains("Serialize") && !prod_code.contains("Deserialize"),
            "Tier2EvaluationTelemetry must stay strictly non-serialized in memory"
        );
        assert!(!prod_code.contains("unsafe"), "zero unsafe allowed");
        assert!(!prod_code.contains("#[allow("), "zero #[allow] allowed");
        assert!(!prod_code.contains("#[expect("), "zero #[expect] allowed");
        assert!(
            !prod_code.contains(".unwrap("),
            "zero non-test .unwrap() allowed"
        );
        assert!(
            !prod_code.contains(".expect("),
            "zero non-test .expect() allowed"
        );
        assert!(
            !prod_code.contains("panic!("),
            "zero non-test panic! allowed"
        );
        assert!(
            shadow_src.is_ascii(),
            "tier2_shadow.rs must contain strictly plain ASCII"
        );
    }

    #[test]
    fn reused_scheduler_enforces_updated_policy_plr_abort_accounting_and_30fps_phase_alignment() {
        let fx = build_live_3d_rgb_buffers();
        let base_cfg = enabled_config();

        // 1. Reused scheduler must enforce tightened cooldown and retry limits from config.policy.
        let timing_sd = StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        let mut sched_sd = Tier2StimulusScheduler::new(
            base_cfg.policy,
            Tier2ChallengeMode::SpecDiffWhite,
            timing_sd,
        )
        .expect("specdiff scheduler");
        let run1_frames = {
            let mut v = Vec::new();
            let s = 1_000u64;
            let b0 = 66u64;
            push_rgb(&mut v, &fx, s, &fx.base_rgb);
            push_rgb(&mut v, &fx, s + 33, &fx.base_rgb);
            push_rgb(&mut v, &fx, s + b0 + 160, &fx.white_rgb);
            push_rgb(&mut v, &fx, s + b0 + 193, &fx.white_rgb);
            push_rgb(&mut v, &fx, s + b0 + 320, &fx.base_rgb);
            v
        };
        let run1_seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::SpecDiffWhite,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: 1_000,
            baseline_pre_ms: 66,
            ambient_lux_estimate: None,
            rgb_frames: &run1_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let t1 = evaluate_tier2_sequence_with_scheduler(&run1_seq, &mut sched_sd, &base_cfg);
        assert_eq!(t1.decision.verdict, Tier2Verdict::LiveConsistent);

        fn shift_frames<'a>(frames: &[Tier2RgbFrame<'a>], delta: u64) -> Vec<Tier2RgbFrame<'a>> {
            frames
                .iter()
                .map(|f| Tier2RgbFrame {
                    timestamp_ms: f.timestamp_ms + delta,
                    view: RgbView {
                        data: f.view.data,
                        width: f.view.width,
                        height: f.view.height,
                    },
                    landmarks: f.landmarks,
                    bbox: f.bbox,
                    pose: f.pose,
                })
                .collect()
        }

        let mut tighter_cd_cfg = base_cfg;
        tighter_cd_cfg.policy.min_cooldown_ms = 10_000;
        let run2_frames = shift_frames(&run1_frames, 4_000);
        let run2_seq = Tier2ChallengeSequence {
            run_start_ms: 5_000,
            rgb_frames: &run2_frames,
            ..run1_seq
        };
        let t2 = evaluate_tier2_sequence_with_scheduler(&run2_seq, &mut sched_sd, &tighter_cd_cfg);
        assert_eq!(
            t2.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::CooldownActive
            ))
        );

        let mut zero_retry_cfg = base_cfg;
        zero_retry_cfg.policy.max_retries_per_session = 0;
        let run3_frames = shift_frames(&run1_frames, 20_000);
        let run3_seq = Tier2ChallengeSequence {
            run_start_ms: 21_000,
            rgb_frames: &run3_frames,
            ..run1_seq
        };
        let t3 = evaluate_tier2_sequence_with_scheduler(&run3_seq, &mut sched_sd, &zero_retry_cfg);
        assert_eq!(
            t3.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::SessionRetryCapReached
            ))
        );

        // 1b. Reused scheduler must reject invalid or mismatched `config.timing` overrides
        // while accepting `None` or an exact match with `scheduler.timing()`.
        let mut bad_timing =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        bad_timing.settle_ms = 0;
        let mut bad_timing_cfg = base_cfg;
        bad_timing_cfg.timing = Some(bad_timing);
        let t_bad_timing =
            evaluate_tier2_sequence_with_scheduler(&run3_seq, &mut sched_sd, &bad_timing_cfg);
        assert_eq!(
            t_bad_timing.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::InvalidTimingConfig
            ))
        );

        let mut other_timing =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        other_timing.hold_steady_ms = 80;
        let mut mismatch_timing_cfg = base_cfg;
        mismatch_timing_cfg.timing = Some(other_timing);
        let t_mismatch_timing =
            evaluate_tier2_sequence_with_scheduler(&run3_seq, &mut sched_sd, &mismatch_timing_cfg);
        assert_eq!(
            t_mismatch_timing.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::InvalidTimingConfig
            ))
        );

        let mut matching_timing_cfg = base_cfg;
        matching_timing_cfg.timing = Some(sched_sd.timing());
        let t_match_timing =
            evaluate_tier2_sequence_with_scheduler(&run3_seq, &mut sched_sd, &matching_timing_cfg);
        assert_eq!(
            t_match_timing.decision.verdict,
            Tier2Verdict::LiveConsistent
        );

        // 2. RGB-triggered abort during OpportunisticPlrStep must still account for
        // continuing NIR frames through close_ts (exposure + cooldown anchor).
        let timing_plr =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep);
        let mut sched_plr = Tier2StimulusScheduler::new(
            base_cfg.policy,
            Tier2ChallengeMode::OpportunisticPlrStep,
            timing_plr,
        )
        .expect("plr scheduler");
        let rgb_gap = {
            let mut v = Vec::new();
            push_rgb(&mut v, &fx, 1_000, &fx.base_rgb);
            push_rgb(&mut v, &fx, 1_500, &fx.white_rgb); // 500 ms > 400 ms max_frame_gap_ms
            v
        };
        let nir_buf = vec![120u8; (fx.width * fx.height) as usize];
        let nir_tail = [Tier2NirFrame {
            timestamp_ms: 2_297,
            view: Grey8View {
                data: &nir_buf,
                width: fx.width,
                height: fx.height,
            },
            landmarks: &fx.landmarks,
        }];
        let plr_abort_seq = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::OpportunisticPlrStep,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: 1_000,
            baseline_pre_ms: 100,
            ambient_lux_estimate: None,
            rgb_frames: &rgb_gap,
            plr_onset_ms: Some(1_100),
            plr_nir_frames: &nir_tail,
        };
        let t_abort =
            evaluate_tier2_sequence_with_scheduler(&plr_abort_seq, &mut sched_plr, &base_cfg);
        assert_eq!(
            t_abort.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::FrameDropoutTimeout
            ))
        );
        assert_eq!(sched_plr.cumulative_active_ms(), 1_197);

        let retry_early_seq = Tier2ChallengeSequence {
            run_start_ms: 4_600,
            rgb_frames: &[],
            plr_nir_frames: &[],
            ..plr_abort_seq
        };
        let t_cd =
            evaluate_tier2_sequence_with_scheduler(&retry_early_seq, &mut sched_plr, &base_cfg);
        assert_eq!(
            t_cd.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::SafetyDisabledOrBlocked(
                SafetyRejection::CooldownActive
            ))
        );

        // 3. Uniform 30 fps stream (`start_offset + floor(i * 1000 / 30)` with fixed
        // run_start_ms = 0) must collect >= 2 steady frames in every hold for
        // SplitScreenClr and UnifiedClrAndSpecDiff across capture phases.
        for start_offset in [0u64, 5, 10, 17, 25, 33] {
            let b0 = 66u64;
            let mut clr_30 = Vec::new();
            for i in 0u64..22 {
                let ts = start_offset + (i * 1_000) / 30;
                let dt = ts;
                let buf = if dt < b0 {
                    &fx.base_rgb
                } else if dt < b0 + 40 + 185 {
                    &fx.pos_x_rgb
                } else if dt < b0 + 40 + 185 + 40 + 185 {
                    &fx.neg_x_rgb
                } else {
                    &fx.base_rgb
                };
                push_rgb(&mut clr_30, &fx, ts, buf);
            }
            let seq_clr = Tier2ChallengeSequence {
                mode: Tier2ChallengeMode::SplitScreenClr,
                polarity: SplitPolarity::PosXFirst,
                run_start_ms: 0,
                baseline_pre_ms: b0,
                ambient_lux_estimate: None,
                rgb_frames: &clr_30,
                plr_onset_ms: None,
                plr_nir_frames: &[],
            };
            let rep_clr = evaluate_tier2_sequence(&seq_clr, &base_cfg);
            assert_eq!(
                rep_clr.decision.verdict,
                Tier2Verdict::LiveConsistent,
                "SplitScreenClr 30fps offset={start_offset}: {rep_clr:?}"
            );

            let mut uni_30 = Vec::new();
            for i in 0u64..30 {
                let ts = start_offset + (i * 1_000) / 30;
                let dt = ts;
                let buf = if dt < b0 {
                    &fx.base_rgb
                } else if dt < b0 + 40 + 185 {
                    &fx.white_rgb
                } else if dt < b0 + 40 + 185 + 40 + 185 {
                    &fx.pos_x_rgb
                } else if dt < b0 + 40 + 185 + 40 + 185 + 40 + 185 {
                    &fx.neg_x_rgb
                } else {
                    &fx.base_rgb
                };
                push_rgb(&mut uni_30, &fx, ts, buf);
            }
            let seq_uni = Tier2ChallengeSequence {
                mode: Tier2ChallengeMode::UnifiedClrAndSpecDiff,
                polarity: SplitPolarity::PosXFirst,
                run_start_ms: 0,
                baseline_pre_ms: b0,
                ambient_lux_estimate: None,
                rgb_frames: &uni_30,
                plr_onset_ms: None,
                plr_nir_frames: &[],
            };
            let rep_uni = evaluate_tier2_sequence(&seq_uni, &base_cfg);
            assert_eq!(
                rep_uni.decision.verdict,
                Tier2Verdict::LiveConsistent,
                "UnifiedClrAndSpecDiff 30fps offset={start_offset}: {rep_uni:?}"
            );
        }
    }

    #[test]
    fn phase5b_nir_gap_complete_early_and_long_hold_plr_onset_gating() {
        let fx = build_live_3d_rgb_buffers();
        let cfg = enabled_config();
        let run_start = 5_000u64;
        let b0 = 100u64;
        let onset = run_start + b0;

        // 1. NIR-only OpportunisticPlrStep with pairwise frame gap > max_frame_gap_ms aborts.
        let nir_raw = build_live_plr_nir_buffers(fx.width, fx.height, &fx.landmarks, onset);
        let mut nir_gap: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .map(|(ts, buf)| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: &fx.landmarks,
            })
            .collect();
        let gap_limit =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep)
                .max_frame_gap_ms;
        let prev_ts = nir_gap[nir_gap.len() - 2].timestamp_ms;
        if let Some(last) = nir_gap.last_mut() {
            last.timestamp_ms = prev_ts.saturating_add(gap_limit + 1);
        }
        let seq_nir_gap = Tier2ChallengeSequence {
            mode: Tier2ChallengeMode::OpportunisticPlrStep,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: Some(50.0),
            rgb_frames: &[],
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_gap,
        };
        let mut sched_gap = Tier2StimulusScheduler::new(
            cfg.policy,
            Tier2ChallengeMode::OpportunisticPlrStep,
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep),
        )
        .expect("valid plr scheduler");
        let tel_gap = evaluate_tier2_sequence_with_scheduler(&seq_nir_gap, &mut sched_gap, &cfg);
        assert_eq!(
            tel_gap.decision.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::TimelineAborted(
                Tier2AbortReason::FrameDropoutTimeout
            ))
        );
        assert_eq!(
            sched_gap.phase(),
            StimulusPhase::Aborted(Tier2AbortReason::FrameDropoutTimeout)
        );

        // 2. Stopping RGB capture during BaselinePost completes cleanly via complete_early.
        let mode_sd = Tier2ChallengeMode::SpecDiffWhite;
        let timing_sd = StimulusTimingConfig::default_for_mode(mode_sd);
        let mut sd_frames = Vec::new();
        push_rgb(&mut sd_frames, &fx, run_start, &fx.base_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + 33, &fx.base_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 165, &fx.white_rgb);
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 200, &fx.white_rgb);
        // Advance into BaselinePost (b0 + r + h + r + 5 = 100 + 40 + 185 + 40 + 5 = 370).
        push_rgb(&mut sd_frames, &fx, run_start + b0 + 270, &fx.base_rgb);
        let seq_sd_post = Tier2ChallengeSequence {
            mode: mode_sd,
            polarity: SplitPolarity::PosXFirst,
            run_start_ms: run_start,
            baseline_pre_ms: b0,
            ambient_lux_estimate: None,
            rgb_frames: &sd_frames,
            plr_onset_ms: None,
            plr_nir_frames: &[],
        };
        let mut sched_sd =
            Tier2StimulusScheduler::new(cfg.policy, mode_sd, timing_sd).expect("valid sd sched");
        let tel_sd = evaluate_tier2_sequence_with_scheduler(&seq_sd_post, &mut sched_sd, &cfg);
        assert_eq!(tel_sd.decision.verdict, Tier2Verdict::LiveConsistent);
        assert_eq!(sched_sd.phase(), StimulusPhase::Complete);

        // 3. resolve_plr_onset_ms accepts explicit onset when hold spans >= PLR_PEAK_MAX_MS,
        // and rejects short default SpecDiffWhite / UnifiedClrAndSpecDiff holds.
        let nir_full: Vec<Tier2NirFrame<'_>> = nir_raw
            .iter()
            .map(|(ts, buf)| Tier2NirFrame {
                timestamp_ms: *ts,
                view: Grey8View {
                    data: buf,
                    width: fx.width,
                    height: fx.height,
                },
                landmarks: &fx.landmarks,
            })
            .collect();
        let seq_sd_short = Tier2ChallengeSequence {
            plr_onset_ms: Some(onset),
            plr_nir_frames: &nir_full,
            ..seq_sd_post
        };
        assert_eq!(resolve_plr_onset_ms(&seq_sd_short, timing_sd), None);
        let mut long_timing = timing_sd;
        long_timing.hold_steady_ms = PLR_PEAK_MAX_MS;
        assert_eq!(
            resolve_plr_onset_ms(&seq_sd_short, long_timing),
            Some(onset)
        );
    }
}
